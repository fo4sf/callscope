//! Real-binary integration tests verifying 3-wave structural relocation, vtable diffing,
//! `InlinedIntoCallers` detection, and hook portfolio re-auditing on `fixture_v1.dll -> fixture_v2.dll`
//! against `fixtures/build/fixture_manifest.json`.

use std::path::PathBuf;

use graph::CallGraph;
use hookaudit::{StrategyKind, Verdict};
use pe64::Pe64;
use reloc::{
    precompute_old_hooks, relocate_binaries, relocate_hooks, relocate_hooks_with_precomputed_old,
    relocate_prepared, HookPortfolioReport, HookRelocVerdict, HookSpec, MatchWave,
    PreparedRelocBinary, RelocOptions, RelocReport, RelocStatus, VtableSlotStatus,
};
use rtti::RttiIndex;
use serde_json::Value;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn load_fixtures() -> (Pe64, CallGraph, RttiIndex, Pe64, CallGraph, RttiIndex, Value) {
    let root = workspace_root();
    let v1_path = root.join("fixtures/build/fixture_v1.dll");
    let v2_path = root.join("fixtures/build/fixture_v2.dll");
    let manifest_path = root.join("fixtures/build/fixture_manifest.json");

    let old_pe = Pe64::open(&v1_path).expect("open fixture_v1.dll");
    let new_pe = Pe64::open(&v2_path).expect("open fixture_v2.dll");
    let old_graph = CallGraph::build(&old_pe);
    let new_graph = CallGraph::build(&new_pe);
    let old_rtti = RttiIndex::scan(&old_pe, &old_graph);
    let new_rtti = RttiIndex::scan(&new_pe, &new_graph);

    let manifest_str =
        std::fs::read_to_string(&manifest_path).expect("read fixture_manifest.json");
    let manifest: Value =
        serde_json::from_str(&manifest_str).expect("parse fixture_manifest.json");

    (old_pe, old_graph, old_rtti, new_pe, new_graph, new_rtti, manifest)
}

fn manifest_rva(manifest: &Value, build: &str, group: &str, name: &str) -> u32 {
    manifest[build][group][name]
        .as_u64()
        .unwrap_or_else(|| panic!("missing manifest[{build}][{group}][{name}]")) as u32
}

#[test]
fn stripped_relocation_matches_all_common_functions_and_detects_inlined_mid_beta() {
    let (old_pe, old_graph, old_rtti, new_pe, new_graph, new_rtti, manifest) = load_fixtures();

    // Stripped-binary mode: `use_export_names = false` (default).
    let opts = RelocOptions::default();
    assert!(!opts.use_export_names);

    let report = relocate_binaries(
        &old_pe,
        &old_graph,
        &old_rtti,
        &new_pe,
        &new_graph,
        &new_rtti,
        &opts,
    );

    // Verify every non-ICF common exported function relocates to its exact v2 RVA.
    let expected_common_exports = [
        "DllMain",
        "make_derived",
        "make_leaf",
        "dispatch_all",
        "dispatch_local_leaf",
        "leaf_gamma",
        "entry_alpha",
        "tail_target",
        "tail_caller",
        "callback_add",
        "callback_mul",
        "register_callback",
        "invoke_callback",
        "call_host_bridge",
        "hook_clean_frame",
        "hook_rip_in_prologue",
        "hook_chained_cold",
        "hook_short_leaf",
        "hook_branch_into_prologue",
        "call_inferred_leaf",
    ];

    for name in expected_common_exports {
        let old_rva = manifest_rva(&manifest, "v1", "exports", name);
        let exp_new_rva = manifest_rva(&manifest, "v2", "exports", name);
        assert_ne!(old_rva, exp_new_rva, "{name} should have shifted RVA in v2");
        let got = report.match_for_old(old_rva).unwrap_or_else(|| {
            panic!("missing FunctionMatch for export `{name}` (old_rva=0x{old_rva:x})")
        });
        assert_eq!(
            got.new_rva,
            Some(exp_new_rva),
            "export `{name}` (old=0x{old_rva:x}) relocated to {:?} instead of 0x{exp_new_rva:x}; status={:?}, evidence={:?}",
            got.new_rva,
            got.status,
            got.evidence
        );
    }

    // Verify every non-cold-chunk internal symbol (constructors, virtual methods, adjustor thunks,
    // `_purecall`, and non-.pdata inferred leaf helper) relocates to its exact v2 RVA!
    let expected_internal = [
        "BaseA::BaseA",
        "BaseA::tick",
        "BaseA::tag",
        "BaseA::compute",
        "BaseA::render",
        "BaseB::BaseB",
        "BaseB::render",
        "BaseB::aux",
        "Derived::tick",
        "Derived::tag",
        "Derived::compute",
        "Derived::render",
        "Derived::pure_step",
        "Derived::pure_aux",
        "Derived::aux",
        "Derived::render_thunk_BaseB",
        "LeafDerived::compute",
        "LeafDerived::render",
        "LeafDerived::render_thunk_BaseB",
        "_purecall",
        "inferred_leaf_helper",
    ];

    for name in expected_internal {
        let old_rva = manifest_rva(&manifest, "v1", "internal_symbols", name);
        let exp_new_rva = manifest_rva(&manifest, "v2", "internal_symbols", name);
        let got = report.match_for_old(old_rva).unwrap_or_else(|| {
            panic!("missing FunctionMatch for internal `{name}` (old_rva=0x{old_rva:x})")
        });
        assert_eq!(
            got.new_rva,
            Some(exp_new_rva),
            "internal `{name}` (old=0x{old_rva:x}) relocated to {:?} instead of 0x{exp_new_rva:x}; status={:?}, evidence={:?}",
            got.new_rva,
            got.status,
            got.evidence
        );
    }

    // Verify `dispatch_all` matched in Wave 2 (its masked bytes changed at +0x10 -> +0x18).
    let dispatch_old = manifest_rva(&manifest, "v1", "exports", "dispatch_all");
    assert_eq!(
        report.match_for_old(dispatch_old).unwrap().wave,
        Some(MatchWave::StructuralFingerprint)
    );

    // Verify `mid_beta` is classified as `InlinedIntoCallers` pointing to v2 `entry_alpha`!
    let inlined_exp = &manifest["relocation_expectations"]["inlined_functions"][0];
    let mid_beta_v1 = inlined_exp["v1_rva"].as_u64().unwrap() as u32;
    let entry_alpha_v2 = inlined_exp["v2_caller_rva"].as_u64().unwrap() as u32;

    let mid_match = report
        .match_for_old(mid_beta_v1)
        .expect("mid_beta entry in report");
    assert_eq!(
        mid_match.status,
        RelocStatus::InlinedIntoCallers {
            callers_in_new: vec![entry_alpha_v2]
        },
        "mid_beta status mismatch: {:?}",
        mid_match
    );
    assert!(
        mid_match.confidence >= 0.80,
        "expected strong inlining confidence, got {}",
        mid_match.confidence
    );
    assert_eq!(report.summary.inlined_count, 1);

    // Callerless ICF twins (`icf_twin_a`, `icf_twin_b`) must be reported as `Ambiguous` in stripped mode.
    let icf_a_v1 = manifest_rva(&manifest, "v1", "exports", "icf_twin_a");
    let icf_b_v1 = manifest_rva(&manifest, "v1", "exports", "icf_twin_b");
    let icf_a_v2 = manifest_rva(&manifest, "v2", "exports", "icf_twin_a");
    let icf_b_v2 = manifest_rva(&manifest, "v2", "exports", "icf_twin_b");

    for rva in [icf_a_v1, icf_b_v1] {
        let m = report.match_for_old(rva).expect("icf twin entry");
        match &m.status {
            RelocStatus::Ambiguous { candidates } => {
                let c_rvas: Vec<u32> = candidates.iter().map(|c| c.new_rva).collect();
                assert_eq!(c_rvas.len(), 2);
                assert!(c_rvas.contains(&icf_a_v2));
                assert!(c_rvas.contains(&icf_b_v2));
            }
            other => panic!("expected Ambiguous for callerless ICF twin 0x{rva:x}, got {other:?}"),
        }
    }
    assert_eq!(report.summary.ambiguous_count, 2);
    assert_eq!(report.summary.matched_count, 41);
    assert_eq!(report.summary.unmatched_old_count, 0);
    assert_eq!(report.summary.unmatched_new_count, 9);
    assert_eq!(report.summary.vtable_diff_count, 6);
    assert_eq!(report.summary.vtable_inserted_slot_count, 3);
    assert_eq!(report.summary.vtable_shifted_slot_count, 12);
    assert_eq!(report.summary.vtable_removed_slot_count, 0);

    // With `use_export_names = true`, even callerless ICF twins resolve 1-to-1!
    let exp_report = relocate_binaries(
        &old_pe,
        &old_graph,
        &old_rtti,
        &new_pe,
        &new_graph,
        &new_rtti,
        &RelocOptions {
            use_export_names: true,
            ..RelocOptions::default()
        },
    );
    assert_eq!(exp_report.new_rva_for(icf_a_v1), Some(icf_a_v2));
    assert_eq!(exp_report.new_rva_for(icf_b_v1), Some(icf_b_v2));
    assert_eq!(exp_report.summary.matched_count, 43);
    assert_eq!(exp_report.summary.ambiguous_count, 0);
    assert_eq!(
        exp_report.match_for_old(mid_beta_v1).unwrap().status,
        RelocStatus::InlinedIntoCallers {
            callers_in_new: vec![entry_alpha_v2]
        }
    );

    // JSON serialization round-trip.
    let json = report.to_json_pretty().expect("serialize RelocReport");
    let roundtrip = RelocReport::from_json(&json).expect("deserialize RelocReport");
    assert_eq!(report.summary, roundtrip.summary);
    assert_eq!(report.matches.len(), roundtrip.matches.len());
    assert_eq!(report.vtable_diffs.len(), roundtrip.vtable_diffs.len());
}

#[test]
fn vtable_diffs_detect_6_to_7_expansion_and_slot_shifts() {
    let (old_pe, old_graph, old_rtti, new_pe, new_graph, new_rtti, manifest) = load_fixtures();

    let report = relocate_binaries(
        &old_pe,
        &old_graph,
        &old_rtti,
        &new_pe,
        &new_graph,
        &new_rtti,
        &RelocOptions::default(),
    );

    // BaseA, Derived, and LeafDerived primary vtables all expanded from 6 -> 7 slots
    // with `telemetry` inserted at slot 2, shifting `compute` (2->3), `render` (3->4),
    // and slots 4,5 -> 5,6.
    for cls in ["BaseA", "Derived", "LeafDerived"] {
        let vd = report
            .vtable_diff(cls, 0)
            .unwrap_or_else(|| panic!("missing primary VtableDiff for {cls}"));
        assert_eq!(vd.old_slot_count, 6, "{cls} old slot count");
        assert_eq!(vd.new_slot_count, 7, "{cls} new slot count");
        assert!(vd.has_changes());

        // Slot 0 (tick) & Slot 1 (tag): Unchanged.
        assert_eq!(
            vd.slot_for_old(0).expect("slot 0").status,
            VtableSlotStatus::Unchanged
        );
        assert_eq!(
            vd.slot_for_old(1).expect("slot 1").status,
            VtableSlotStatus::Unchanged
        );

        // New Slot 2 (telemetry): Inserted.
        assert_eq!(
            vd.slot_for_new(2).expect("new slot 2").status,
            VtableSlotStatus::Inserted
        );

        // Old Slot 2 (compute) -> New Slot 3.
        assert_eq!(
            vd.slot_for_old(2).expect("old slot 2").status,
            VtableSlotStatus::SlotShifted {
                old_index: 2,
                new_index: 3
            },
            "{cls}::compute shift mismatch"
        );

        // Old Slot 3 (render) -> New Slot 4.
        assert_eq!(
            vd.slot_for_old(3).expect("old slot 3").status,
            VtableSlotStatus::SlotShifted {
                old_index: 3,
                new_index: 4
            },
            "{cls}::render shift mismatch"
        );

        // Old Slots 4 & 5 -> New Slots 5 & 6.
        assert_eq!(
            vd.slot_for_old(4).expect("old slot 4").status,
            VtableSlotStatus::SlotShifted {
                old_index: 4,
                new_index: 5
            },
            "{cls} slot 4 shift mismatch"
        );
        assert_eq!(
            vd.slot_for_old(5).expect("old slot 5").status,
            VtableSlotStatus::SlotShifted {
                old_index: 5,
                new_index: 6
            },
            "{cls} slot 5 shift mismatch"
        );
    }

    // Verify every expectation in `fixture_manifest.json:relocation_expectations.vtable_slot_shifts`.
    for shift in manifest["relocation_expectations"]["vtable_slot_shifts"]
        .as_array()
        .unwrap()
    {
        let cls = shift["class"].as_str().unwrap();
        let v1_slot = shift["v1_slot"].as_u64().unwrap() as usize;
        let v2_slot = shift["v2_slot"].as_u64().unwrap() as usize;
        let vd = report.vtable_diff(cls, 0).unwrap();
        assert_eq!(
            vd.slot_for_old(v1_slot).unwrap().status,
            VtableSlotStatus::SlotShifted {
                old_index: v1_slot,
                new_index: v2_slot
            }
        );
    }

    // BaseB primary & Derived/LeafDerived secondary (`subobject_offset == 16`) vtables remain 2 -> 2 Unchanged.
    for (cls, off) in [("BaseB", 0u32), ("Derived", 16u32), ("LeafDerived", 16u32)] {
        let vd = report
            .vtable_diff(cls, off)
            .unwrap_or_else(|| panic!("missing VtableDiff for {cls}[+0x{off:x}]"));
        assert_eq!(vd.old_slot_count, 2);
        assert_eq!(vd.new_slot_count, 2);
        assert!(!vd.has_changes(), "{cls}[+0x{off:x}] should be unchanged");
    }
}

#[test]
fn hook_portfolio_reauditor_classifies_all_fixture_expectations() {
    let (old_pe, old_graph, old_rtti, new_pe, new_graph, new_rtti, manifest) = load_fixtures();

    let reloc_report = relocate_binaries(
        &old_pe,
        &old_graph,
        &old_rtti,
        &new_pe,
        &new_graph,
        &new_rtti,
        &RelocOptions::default(),
    );

    let hook_clean_v1 = manifest_rva(&manifest, "v1", "exports", "hook_clean_frame");
    let hook_clean_v2 = manifest_rva(&manifest, "v2", "exports", "hook_clean_frame");
    let leaf_compute_v1 = manifest_rva(&manifest, "v1", "internal_symbols", "LeafDerived::compute");
    let leaf_compute_v2 = manifest_rva(&manifest, "v2", "internal_symbols", "LeafDerived::compute");
    let derived_compute_v1 = manifest_rva(&manifest, "v1", "internal_symbols", "Derived::compute");
    let derived_render_v1 = manifest_rva(&manifest, "v1", "internal_symbols", "Derived::render");
    let derived_thunk_v1 =
        manifest_rva(&manifest, "v1", "internal_symbols", "Derived::render_thunk_BaseB");
    let derived_tick_v1 = manifest_rva(&manifest, "v1", "internal_symbols", "Derived::tick");
    let derived_tick_v2 = manifest_rva(&manifest, "v2", "internal_symbols", "Derived::tick");
    let mid_beta_v1 = manifest_rva(&manifest, "v1", "exports", "mid_beta");
    let entry_alpha_v2 = manifest_rva(&manifest, "v2", "exports", "entry_alpha");
    let leaf_gamma_v1 = manifest_rva(&manifest, "v1", "exports", "leaf_gamma");
    let leaf_gamma_v2 = manifest_rva(&manifest, "v2", "exports", "leaf_gamma");
    let tail_target_v1 = manifest_rva(&manifest, "v1", "exports", "tail_target");
    let callback_add_v1 = manifest_rva(&manifest, "v1", "exports", "callback_add");
    let callback_mul_v1 = manifest_rva(&manifest, "v1", "exports", "callback_mul");
    let hook_rip_v1 = manifest_rva(&manifest, "v1", "exports", "hook_rip_in_prologue");
    let hook_cold_v1 = manifest_rva(&manifest, "v1", "exports", "hook_chained_cold");
    let hook_short_v1 = manifest_rva(&manifest, "v1", "exports", "hook_short_leaf");
    let hook_branch_v1 = manifest_rva(&manifest, "v1", "exports", "hook_branch_into_prologue");
    let icf_a_v1 = manifest_rva(&manifest, "v1", "exports", "icf_twin_a");
    let host_trace_iat_v1 = manifest["v1"]["imports"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["name"] == "host_trace_sink")
        .unwrap()["iat_rva"]
        .as_u64()
        .unwrap() as u32;

    let portfolio = vec![
        // 1. hook_clean_frame (auto strategy) -> PrologueChanged!
        HookSpec {
            name: "hook_clean_frame_auto".into(),
            old_rva: hook_clean_v1,
            strategy: None,
            expected_vtable_class: None,
            expected_slot_index: None,
        },
        // 2. hook_clean_frame (explicit 14B detour) -> PrologueChanged (new RIP-reloc at +9)!
        HookSpec {
            name: "hook_clean_frame_14b".into(),
            old_rva: hook_clean_v1,
            strategy: Some(StrategyKind::InlineDetour14B),
            expected_vtable_class: None,
            expected_slot_index: None,
        },
        // 3. LeafDerived::compute (explicit vtable expectation) -> VtableSlotShifted 2 -> 3!
        HookSpec {
            name: "LeafDerived::compute".into(),
            old_rva: leaf_compute_v1,
            strategy: Some(StrategyKind::VtableSwap),
            expected_vtable_class: Some("LeafDerived".into()),
            expected_slot_index: Some(2),
        },
        // 4. Derived::compute (auto strategy, no explicit class/slot) -> VtableSlotShifted 2 -> 3!
        HookSpec {
            name: "Derived::compute_auto".into(),
            old_rva: derived_compute_v1,
            strategy: None,
            expected_vtable_class: None,
            expected_slot_index: None,
        },
        // 5. Derived::render -> VtableSlotShifted 3 -> 4 (primary BaseA vtable)!
        HookSpec {
            name: "Derived::render".into(),
            old_rva: derived_render_v1,
            strategy: Some(StrategyKind::VtableSwap),
            expected_vtable_class: None,
            expected_slot_index: None,
        },
        // 6. Derived::render_thunk_BaseB -> Safe (secondary BaseB vtable slot 0 unchanged)!
        HookSpec {
            name: "Derived::render_thunk_BaseB".into(),
            old_rva: derived_thunk_v1,
            strategy: Some(StrategyKind::VtableSwap),
            expected_vtable_class: None,
            expected_slot_index: None,
        },
        // 7. mid_beta -> InlinedIntoCallers { callers_in_new: [entry_alpha_v2] }!
        HookSpec {
            name: "mid_beta".into(),
            old_rva: mid_beta_v1,
            strategy: None,
            expected_vtable_class: None,
            expected_slot_index: None,
        },
        // 8. leaf_gamma -> Safe!
        HookSpec {
            name: "leaf_gamma".into(),
            old_rva: leaf_gamma_v1,
            strategy: Some(StrategyKind::InlineDetour5B),
            expected_vtable_class: None,
            expected_slot_index: None,
        },
        // 9. Derived::tick -> Safe (slot 0 -> 0 unchanged)!
        HookSpec {
            name: "Derived::tick".into(),
            old_rva: derived_tick_v1,
            strategy: Some(StrategyKind::VtableSwap),
            expected_vtable_class: Some("Derived".into()),
            expected_slot_index: Some(0),
        },
        // 10. tail_target, callback_add, callback_mul -> Safe!
        HookSpec {
            name: "tail_target".into(),
            old_rva: tail_target_v1,
            strategy: None,
            expected_vtable_class: None,
            expected_slot_index: None,
        },
        HookSpec {
            name: "callback_add".into(),
            old_rva: callback_add_v1,
            strategy: None,
            expected_vtable_class: None,
            expected_slot_index: None,
        },
        HookSpec {
            name: "callback_mul".into(),
            old_rva: callback_mul_v1,
            strategy: None,
            expected_vtable_class: None,
            expected_slot_index: None,
        },
        // 13. hook_rip_in_prologue & hook_chained_cold -> Safe (same prologue structure, only shifted relocs)!
        HookSpec {
            name: "hook_rip_in_prologue".into(),
            old_rva: hook_rip_v1,
            strategy: Some(StrategyKind::InlineDetour5B),
            expected_vtable_class: None,
            expected_slot_index: None,
        },
        HookSpec {
            name: "hook_chained_cold".into(),
            old_rva: hook_cold_v1,
            strategy: Some(StrategyKind::InlineDetour5B),
            expected_vtable_class: None,
            expected_slot_index: None,
        },
        // 15. hook_short_leaf -> UnsafeOnNewBuild (3B < 5B)!
        HookSpec {
            name: "hook_short_leaf".into(),
            old_rva: hook_short_v1,
            strategy: Some(StrategyKind::InlineDetour5B),
            expected_vtable_class: None,
            expected_slot_index: None,
        },
        // 16. hook_branch_into_prologue -> UnsafeOnNewBuild (branch lands inside stolen bytes)!
        HookSpec {
            name: "hook_branch_into_prologue".into(),
            old_rva: hook_branch_v1,
            strategy: Some(StrategyKind::InlineDetour5B),
            expected_vtable_class: None,
            expected_slot_index: None,
        },
        // 17. icf_twin_a (stripped) -> Ambiguous!
        HookSpec {
            name: "icf_twin_a".into(),
            old_rva: icf_a_v1,
            strategy: Some(StrategyKind::InlineDetour5B),
            expected_vtable_class: None,
            expected_slot_index: None,
        },
        // 18. IAT hook `host_trace_sink` -> Safe!
        HookSpec {
            name: "iat_host_trace_sink".into(),
            old_rva: host_trace_iat_v1,
            strategy: Some(StrategyKind::IatHook),
            expected_vtable_class: None,
            expected_slot_index: None,
        },
    ];

    let report = relocate_hooks(
        &old_pe,
        &old_graph,
        &old_rtti,
        &new_pe,
        &new_graph,
        &new_rtti,
        &reloc_report,
        &portfolio,
    );

    // Verify `hook_clean_frame` -> PrologueChanged with exact prologue diff details.
    let hc_auto = report.entry("hook_clean_frame_auto").unwrap();
    assert_eq!(hc_auto.new_rva, Some(hook_clean_v2));
    assert_eq!(hc_auto.verdict, HookRelocVerdict::PrologueChanged);
    let pdiff = hc_auto.prologue_diff.as_ref().expect("PrologueDiff");
    assert_eq!(pdiff.old_prolog_size, 7);
    assert_eq!(pdiff.new_prolog_size, 9);
    // Total fixed stack decrement includes pushed non-volatiles (3*8 + 0x20 = 0x38 -> 4*8 + 0x28 = 0x48).
    assert_eq!(pdiff.old_stack_alloc_bytes, 0x38);
    assert_eq!(pdiff.new_stack_alloc_bytes, 0x48);
    assert_eq!(pdiff.old_verdict_5b, Some(Verdict::Safe));
    assert_eq!(pdiff.new_verdict_5b, Some(Verdict::Caution));
    assert_eq!(pdiff.old_verdict_14b, Some(Verdict::Safe));
    assert_eq!(pdiff.new_verdict_14b, Some(Verdict::Caution));
    assert_eq!(pdiff.old_reloc_count_14b, 0);
    assert_eq!(pdiff.new_reloc_count_14b, 1);

    let hc_14b = report.entry("hook_clean_frame_14b").unwrap();
    assert_eq!(hc_14b.verdict, HookRelocVerdict::PrologueChanged);

    // Verify `LeafDerived::compute`, `Derived::compute` (2 -> 3), and `Derived::render` (3 -> 4).
    let lc = report.entry("LeafDerived::compute").unwrap();
    assert_eq!(lc.new_rva, Some(leaf_compute_v2));
    assert_eq!(
        lc.verdict,
        HookRelocVerdict::VtableSlotShifted {
            class_name: "LeafDerived".into(),
            old_slot: 2,
            new_slot: 3,
        }
    );
    let dc = report.entry("Derived::compute_auto").unwrap();
    assert_eq!(
        dc.verdict,
        HookRelocVerdict::VtableSlotShifted {
            class_name: "Derived".into(),
            old_slot: 2,
            new_slot: 3,
        }
    );
    let dr = report.entry("Derived::render").unwrap();
    assert_eq!(
        dr.verdict,
        HookRelocVerdict::VtableSlotShifted {
            class_name: "Derived".into(),
            old_slot: 3,
            new_slot: 4,
        }
    );

    // Verify `mid_beta` -> InlinedIntoCallers pointing to v2 `entry_alpha`.
    let mb = report.entry("mid_beta").unwrap();
    assert_eq!(mb.new_rva, None);
    assert_eq!(
        mb.verdict,
        HookRelocVerdict::InlinedIntoCallers {
            callers_in_new: vec![entry_alpha_v2]
        }
    );

    // Verify Safe hooks.
    let lg = report.entry("leaf_gamma").unwrap();
    assert_eq!(lg.new_rva, Some(leaf_gamma_v2));
    assert_eq!(lg.verdict, HookRelocVerdict::Safe);

    let dt = report.entry("Derived::tick").unwrap();
    assert_eq!(dt.new_rva, Some(derived_tick_v2));
    assert_eq!(dt.verdict, HookRelocVerdict::Safe);

    for safe_name in [
        "Derived::render_thunk_BaseB",
        "tail_target",
        "callback_add",
        "callback_mul",
        "hook_rip_in_prologue",
        "hook_chained_cold",
        "iat_host_trace_sink",
    ] {
        assert_eq!(
            report.entry(safe_name).unwrap().verdict,
            HookRelocVerdict::Safe,
            "{safe_name} should be Safe"
        );
    }

    // Verify UnsafeOnNewBuild hooks.
    assert!(matches!(
        report.entry("hook_short_leaf").unwrap().verdict,
        HookRelocVerdict::UnsafeOnNewBuild { .. }
    ));
    assert!(matches!(
        report.entry("hook_branch_into_prologue").unwrap().verdict,
        HookRelocVerdict::UnsafeOnNewBuild { .. }
    ));

    // Verify Ambiguous hook.
    assert!(matches!(
        report.entry("icf_twin_a").unwrap().verdict,
        HookRelocVerdict::Ambiguous { ref candidates } if candidates.len() == 2
    ));

    // Verify summary counts add up cleanly.
    assert_eq!(report.summary.total, portfolio.len());
    assert_eq!(report.summary.safe_count, 9);
    assert_eq!(report.summary.prologue_changed_count, 2);
    assert_eq!(report.summary.vtable_slot_shifted_count, 3);
    assert_eq!(report.summary.inlined_count, 1);
    assert_eq!(report.summary.ambiguous_count, 1);
    assert_eq!(report.summary.unsafe_count, 2);
    assert_eq!(report.summary.unmatched_count, 0);

    // JSON round-trip.
    let json = report.to_json_pretty().expect("serialize HookPortfolioReport");
    let parsed = HookPortfolioReport::from_json(&json).expect("deserialize HookPortfolioReport");
    assert_eq!(report.summary, parsed.summary);
    assert_eq!(report.entries.len(), parsed.entries.len());
}

#[test]
fn staged_low_ram_reloc_and_hook_portfolio_match_standard_identically() {
    let (old_pe, old_graph, old_rtti, new_pe, new_graph, new_rtti, manifest) = load_fixtures();

    let portfolio = vec![
        HookSpec {
            name: "entry_alpha".to_string(),
            old_rva: manifest_rva(&manifest, "v1", "exports", "entry_alpha"),
            strategy: Some(StrategyKind::InlineDetour5B),
            expected_vtable_class: None,
            expected_slot_index: None,
        },
        HookSpec {
            name: "mid_beta".to_string(),
            old_rva: manifest_rva(&manifest, "v1", "exports", "mid_beta"),
            strategy: Some(StrategyKind::InlineDetour5B),
            expected_vtable_class: None,
            expected_slot_index: None,
        },
        HookSpec {
            name: "BaseA::compute".to_string(),
            old_rva: old_rtti
                .vtables
                .iter()
                .find(|v| v.class_name == "BaseA" && v.subobject_offset == 0)
                .expect("BaseA primary vtable")
                .slots[2]
                .func_rva,
            strategy: Some(StrategyKind::VtableSwap),
            expected_vtable_class: Some("BaseA".to_string()),
            expected_slot_index: Some(2),
        },
    ];

    // Standard fast path with both PEs live simultaneously.
    let fast_reloc = relocate_binaries(
        &old_pe,
        &old_graph,
        &old_rtti,
        &new_pe,
        &new_graph,
        &new_rtti,
        &RelocOptions::default(),
    );
    let fast_hooks = relocate_hooks(
        &old_pe,
        &old_graph,
        &old_rtti,
        &new_pe,
        &new_graph,
        &new_rtti,
        &fast_reloc,
        &portfolio,
    );

    // Staged low-RAM path: precompute old hooks & PreparedRelocBinary, DROP old_pe + old_graph
    // completely before extracting new_prepared and matching with `low_ram: true`.
    let (old_prepared, precomputed_old_hooks) = {
        let pre_hooks = precompute_old_hooks(&old_pe, &old_graph, &old_rtti, &portfolio);
        let prep = PreparedRelocBinary::extract(&old_pe, &old_graph, old_rtti, true);
        drop(old_pe);
        drop(old_graph);
        (prep, pre_hooks)
    };

    let new_prepared = PreparedRelocBinary::extract(&new_pe, &new_graph, new_rtti.clone(), true);
    let low_ram_opts = RelocOptions {
        low_ram: true,
        ..RelocOptions::default()
    };
    let staged_reloc = relocate_prepared(&old_prepared, &new_prepared, &low_ram_opts);
    let staged_hooks = relocate_hooks_with_precomputed_old(
        old_prepared.rtti(),
        &precomputed_old_hooks,
        &new_pe,
        &new_graph,
        &new_rtti,
        &staged_reloc,
        &portfolio,
    );

    assert_eq!(fast_reloc, staged_reloc, "staged low-RAM RelocReport must match fast path identically");
    assert_eq!(fast_hooks, staged_hooks, "staged low-RAM HookPortfolioReport must match fast path identically");
}

#[test]
fn identical_binary_relocation_matches_100_percent_with_zero_vtable_changes() {
    let (old_pe, old_graph, old_rtti, _, _, _, _) = load_fixtures();
    let report = relocate_binaries(
        &old_pe,
        &old_graph,
        &old_rtti,
        &old_pe,
        &old_graph,
        &old_rtti,
        &RelocOptions::default(),
    );
    assert_eq!(report.summary.matched_count, report.summary.old_function_count);
    assert_eq!(report.summary.ambiguous_count, 0);
    assert_eq!(report.summary.unmatched_old_count, 0);
    assert_eq!(report.summary.inlined_count, 0);
    assert_eq!(report.summary.vtable_shifted_slot_count, 0);
    assert_eq!(report.summary.vtable_removed_slot_count, 0);
    assert_eq!(report.summary.vtable_target_changed_count, 0);
    assert!(report.vtable_diffs.iter().all(|vd| !vd.has_changes()));

    // Verify staged PreparedRelocBinary fast path matches identically too.
    let p1 = PreparedRelocBinary::extract(&old_pe, &old_graph, old_rtti.clone(), false);
    let p2 = PreparedRelocBinary::extract(&old_pe, &old_graph, old_rtti, true);
    let staged = relocate_prepared(&p1, &p2, &RelocOptions::default());
    assert_eq!(report, staged);
}

#[test]
fn one_bit_pe_timestamp_flip_matches_100_percent_with_zero_vtable_changes() {
    let v1_path = workspace_root().join("fixtures/build/fixture_v1.dll");
    let mut bytes = std::fs::read(&v1_path).unwrap();
    let e_lfanew = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
    // Flip 1 bit of COFF FileHeader.TimeDateStamp (offset e_lfanew + 8).
    bytes[e_lfanew + 8] ^= 0x01;

    let old_pe = Pe64::open(&v1_path).unwrap();
    let new_pe = Pe64::from_bytes(bytes).unwrap();
    assert_ne!(old_pe.content_digest(), new_pe.content_digest());

    let old_graph = CallGraph::build(&old_pe);
    let new_graph = CallGraph::build(&new_pe);
    let old_rtti = RttiIndex::scan(&old_pe, &old_graph);
    let new_rtti = RttiIndex::scan(&new_pe, &new_graph);

    let report = relocate_binaries(
        &old_pe,
        &old_graph,
        &old_rtti,
        &new_pe,
        &new_graph,
        &new_rtti,
        &RelocOptions::default(),
    );
    assert_eq!(report.summary.matched_count, report.summary.old_function_count);
    assert_eq!(report.summary.ambiguous_count, 0);
    assert_eq!(report.summary.unmatched_old_count, 0);
    assert_eq!(report.summary.inlined_count, 0);
    assert_eq!(report.summary.vtable_shifted_slot_count, 0);
    assert_eq!(report.summary.vtable_removed_slot_count, 0);
    assert_eq!(report.summary.vtable_target_changed_count, 0);
    assert!(report.vtable_diffs.iter().all(|vd| !vd.has_changes()));

    // Verify staged PreparedRelocBinary fast path matches identically too.
    let p1 = PreparedRelocBinary::extract(&old_pe, &old_graph, old_rtti, false);
    let p2 = PreparedRelocBinary::extract(&new_pe, &new_graph, new_rtti, true);
    let staged = relocate_prepared(&p1, &p2, &RelocOptions::default());
    assert_eq!(report, staged);
}

