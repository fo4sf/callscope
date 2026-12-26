//! Real-binary integration tests for `crates/hookaudit` against the deterministic Win64
//! PE32+ fixtures (`fixtures/build/fixture_v1.dll`, `fixture_v2.dll`, and `fixture_manifest.json`).

use std::path::PathBuf;

use graph::{CallGraph, CodeRefKind};
use hookaudit::{
    audit_callsite, audit_detour, audit_function, generate_signature, scan_pattern, AnchorKind,
    CallsiteKind, ControlFlowHazardKind, DetourKind, HookAuditReport, RelocComplexity, RelocKind,
    SignatureOptions, StrategyKind, StrategyTargets, Verdict,
};
use pe64::{AddrRange, Pe64};
use rtti::RttiIndex;
use serde_json::Value;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn load_manifest() -> Value {
    let path = workspace_root().join("fixtures/build/fixture_manifest.json");
    let text = std::fs::read_to_string(&path).expect("read fixture_manifest.json");
    serde_json::from_str(&text).expect("parse fixture_manifest.json")
}

fn load_fixture(manifest: &Value, key: &str) -> (Pe64, CallGraph, RttiIndex) {
    let dll_rel = manifest[key]["dll_path"].as_str().expect("dll_path");
    let dll_path = workspace_root().join(dll_rel);
    let pe = Pe64::open(&dll_path).expect("Pe64::open fixture DLL");
    let cg = CallGraph::build(&pe);
    let rtti = RttiIndex::scan(&pe, &cg);
    (pe, cg, rtti)
}

fn export_rva(entry: &Value, name: &str) -> u32 {
    entry["exports"][name]
        .as_u64()
        .unwrap_or_else(|| panic!("missing export {name} in manifest")) as u32
}

fn internal_rva(entry: &Value, name: &str) -> u32 {
    entry["internal_symbols"][name]
        .as_u64()
        .unwrap_or_else(|| panic!("missing internal symbol {name} in manifest")) as u32
}

#[test]
fn hook_clean_frame_v1_clean_and_v2_mutated_prologue() {
    let manifest = load_manifest();

    // --- fixture_v1.dll: clean 5B & 14B detours, 0 RIP-relocs, PrologSize=7, unique sig ---
    let (pe_v1, cg_v1, rtti_v1) = load_fixture(&manifest, "v1");
    let v1_rva = manifest["v1"]["hook_cases"]["hook_clean_frame"]["rva"]
        .as_u64()
        .unwrap() as u32;
    let v1_prolog = manifest["v1"]["hook_cases"]["hook_clean_frame"]["prolog_size"]
        .as_u64()
        .unwrap() as u8;

    let report_v1 = audit_function(&pe_v1, &cg_v1, &rtti_v1, v1_rva);
    assert_eq!(report_v1.overall_verdict, Verdict::Safe);
    assert_eq!(
        report_v1.recommended_strategy,
        Some(StrategyKind::InlineDetour5B)
    );

    let d5_v1 = report_v1.detour_5b.as_ref().expect("v1 detour_5b");
    assert_eq!(d5_v1.verdict, Verdict::Safe);
    assert_eq!(d5_v1.steal_len, 7);
    assert!(d5_v1.reloc_patches.is_empty());
    assert!(d5_v1.branch_hazards.is_empty());
    assert_eq!(d5_v1.unwind.prolog_size, v1_prolog);
    assert!(d5_v1.unwind.overlaps_prolog);
    assert!(!d5_v1.unwind.splits_prolog);
    assert_eq!(d5_v1.unwind.overlapping_codes.len(), 4);
    assert!(!d5_v1.liveness.has_non_standard_abi);
    assert_eq!(d5_v1.liveness.entry_live_in_regs, vec!["rcx", "rdx"]);
    assert_eq!(d5_v1.liveness.callee_saved_regs, vec!["rbx", "rdi", "rsi"]);

    let d14_v1 = report_v1.detour_14b.as_ref().expect("v1 detour_14b");
    assert_eq!(d14_v1.verdict, Verdict::Safe);
    assert_eq!(d14_v1.steal_len, 14);
    assert!(d14_v1.reloc_patches.is_empty());
    assert!(d14_v1.branch_hazards.is_empty());
    assert_eq!(d14_v1.unwind.overlapping_codes.len(), 4);

    let sig_v1 = report_v1.signature.as_ref().expect("v1 signature");
    assert!(sig_v1.is_unique);
    assert_eq!(sig_v1.match_count, 1);
    assert_eq!(sig_v1.match_rvas, vec![v1_rva]);
    assert!(sig_v1.duplicate_rvas.is_empty());
    assert_eq!(scan_pattern(&pe_v1, &sig_v1.pattern), vec![v1_rva]);

    // JSON round-trip check on full report.
    let json = report_v1.to_json_pretty().expect("serialize HookAuditReport");
    let roundtrip = HookAuditReport::from_json(&json).expect("deserialize HookAuditReport");
    assert_eq!(roundtrip, report_v1);

    // --- fixture_v2.dll: PrologSize=9, 5B splits prologue, 14B hits RIP-reloc at +9! ---
    let (pe_v2, cg_v2, rtti_v2) = load_fixture(&manifest, "v2");
    let v2_rva = manifest["v2"]["hook_cases"]["hook_clean_frame"]["rva"]
        .as_u64()
        .unwrap() as u32;
    let v2_prolog = manifest["v2"]["hook_cases"]["hook_clean_frame"]["prolog_size"]
        .as_u64()
        .unwrap() as u8;

    let report_v2 = audit_function(&pe_v2, &cg_v2, &rtti_v2, v2_rva);
    assert_eq!(report_v2.overall_verdict, Verdict::Caution);

    let d5_v2 = report_v2.detour_5b.as_ref().expect("v2 detour_5b");
    assert_eq!(d5_v2.verdict, Verdict::Caution);
    assert_eq!(d5_v2.steal_len, 5);
    assert_eq!(d5_v2.unwind.prolog_size, v2_prolog);
    assert!(d5_v2.unwind.splits_prolog, "v2 5B steal_len=5 splits PrologSize=9");
    assert!(d5_v2.reloc_patches.is_empty());

    let d14_v2 = report_v2.detour_14b.as_ref().expect("v2 detour_14b");
    assert_eq!(d14_v2.verdict, Verdict::Caution);
    assert_eq!(d14_v2.steal_len, 16);
    assert!(!d14_v2.unwind.splits_prolog);
    assert_eq!(d14_v2.unwind.overlapping_codes.len(), 5);
    assert_eq!(
        d14_v2.reloc_patches.len(),
        1,
        "v2 hook_clean_frame must detect RIP-reloc at +9 inside 14B window"
    );
    assert_eq!(d14_v2.reloc_patches[0].offset, 9);
    assert_eq!(d14_v2.reloc_patches[0].insn_len, 7);
    assert_eq!(d14_v2.reloc_patches[0].kind, RelocKind::RipRelMemory);
    assert_eq!(d14_v2.reloc_patches[0].mnemonic, "mov");
    assert_eq!(
        pe_v2.read_u32(d14_v2.reloc_patches[0].target_rva),
        Some(0x0000_0001),
        "g_v2_prologue_flag value must match 1"
    );
}

#[test]
fn hook_rip_in_prologue_flags_exact_offsets_and_cross_build_sig() {
    let manifest = load_manifest();
    let (pe_v1, cg_v1, _) = load_fixture(&manifest, "v1");
    let (pe_v2, cg_v2, _) = load_fixture(&manifest, "v2");

    let mut v1_sig_pattern = String::new();
    let mut v2_rip_rva = 0u32;

    for (key, pe, cg) in [("v1", &pe_v1, &cg_v1), ("v2", &pe_v2, &cg_v2)] {
        let rip_rva = manifest[key]["hook_cases"]["hook_rip_in_prologue"]["rva"]
            .as_u64()
            .unwrap() as u32;
        if key == "v2" {
            v2_rip_rva = rip_rva;
        }

        // 5B detour steals `lea rax, [rip + g_rip_anchor_val]` (7B at +0).
        let d5 = audit_detour(pe, cg, rip_rva, DetourKind::Rel32_5B);
        assert_eq!(d5.verdict, Verdict::Caution, "{key}: 5B detour should be Caution");
        assert_eq!(d5.steal_len, 7);
        assert_eq!(d5.reloc_patches.len(), 1);
        assert_eq!(d5.reloc_patches[0].offset, 0);
        assert_eq!(d5.reloc_patches[0].insn_len, 7);
        assert_eq!(d5.reloc_patches[0].kind, RelocKind::RipRelMemory);
        assert_eq!(d5.reloc_patches[0].mnemonic, "lea");
        assert_eq!(d5.reloc_patches[0].complexity, RelocComplexity::SimpleRel32);
        assert_eq!(
            pe.read_u32(d5.reloc_patches[0].target_rva),
            Some(0x1357_2468),
            "{key}: +0 RIP target must be g_rip_anchor_val"
        );

        // 14B detour steals +0 (7B `lea`), +7 (6B `add`), +13 (2B `mov`) = 15B.
        let d14 = audit_detour(pe, cg, rip_rva, DetourKind::Abs64_14B);
        assert_eq!(d14.verdict, Verdict::Caution, "{key}: 14B detour should be Caution");
        assert_eq!(d14.steal_len, 15);
        assert_eq!(d14.reloc_patches.len(), 2);
        assert_eq!(d14.reloc_patches[0].offset, 0);
        assert_eq!(d14.reloc_patches[1].offset, 7);
        assert_eq!(d14.reloc_patches[1].insn_len, 6);
        assert_eq!(d14.reloc_patches[1].kind, RelocKind::RipRelMemory);
        assert_eq!(d14.reloc_patches[1].mnemonic, "add");
        assert_eq!(
            pe.read_u32(d14.reloc_patches[1].target_rva),
            Some(0x2468_1357),
            "{key}: +7 RIP target must be g_rip_anchor_val2"
        );
        // Verify exact adjacency of the two globals in `.rdata`.
        assert_eq!(
            d14.reloc_patches[1].target_rva,
            d14.reloc_patches[0].target_rva + 4
        );
        assert!(!d14.liveness.has_non_standard_abi);

        let sig = generate_signature(pe, cg, rip_rva, &SignatureOptions::default());
        assert!(sig.is_unique, "{key}: hook_rip_in_prologue signature must be unique");
        assert_eq!(sig.match_count, 1);
        assert!(
            sig.pattern.starts_with("48 8D 05 ? ? ? ? 03 0D ? ? ? ?"),
            "{key}: expected masked RIP displacements, got `{}`",
            sig.pattern
        );
        assert_eq!(scan_pattern(pe, &sig.pattern), vec![rip_rva]);
        if key == "v1" {
            v1_sig_pattern = sig.pattern;
        }
    }

    // Cross-build transferability check: v1 masked signature uniquely finds v2 even after RVA shift!
    assert_eq!(scan_pattern(&pe_v2, &v1_sig_pattern), vec![v2_rip_rva]);
}

#[test]
fn hook_short_leaf_and_branch_into_prologue_are_unsafe() {
    let manifest = load_manifest();

    for key in ["v1", "v2"] {
        let (pe, cg, rtti) = load_fixture(&manifest, key);

        // 1. hook_short_leaf (3B: `xor eax, eax; ret`) -> refuses BOTH 5B and 14B!
        let short_rva = manifest[key]["hook_cases"]["hook_short_leaf"]["rva"]
            .as_u64()
            .unwrap() as u32;
        let short_rep = audit_function(&pe, &cg, &rtti, short_rva);
        assert_eq!(short_rep.overall_verdict, Verdict::Unsafe, "{key}: short leaf overall");
        assert_eq!(short_rep.recommended_strategy, None, "{key}: short leaf has no safe strategy");

        for (label, da) in [
            ("5B", short_rep.detour_5b.as_ref().unwrap()),
            ("14B", short_rep.detour_14b.as_ref().unwrap()),
        ] {
            assert_eq!(da.verdict, Verdict::Unsafe, "{key} {label}: must be Unsafe");
            assert!(da.too_short, "{key} {label}: must flag too_short");
            assert_eq!(da.available_bytes, 3, "{key} {label}: exact 3B available");
            assert_eq!(da.steal_len, 3, "{key} {label}: exact 3B decoded");
            assert!(da
                .control_flow_hazards
                .iter()
                .any(|h| h.kind == ControlFlowHazardKind::TooShort && h.fatal));
            assert!(da
                .control_flow_hazards
                .iter()
                .any(|h| h.kind == ControlFlowHazardKind::ReturnInStolenBytes && h.fatal));
        }

        // 2. hook_branch_into_prologue (loop `jg` back to +2) -> Unsafe for BOTH 5B and 14B!
        let br_rva = manifest[key]["hook_cases"]["hook_branch_into_prologue"]["rva"]
            .as_u64()
            .unwrap() as u32;
        let expected_off =
            manifest[key]["hook_cases"]["hook_branch_into_prologue"]["branch_target_offset"]
                .as_u64()
                .unwrap() as usize;
        assert_eq!(expected_off, 2);

        let br_rep = audit_function(&pe, &cg, &rtti, br_rva);
        assert_eq!(br_rep.overall_verdict, Verdict::Unsafe, "{key}: branch into prologue");
        assert_eq!(br_rep.recommended_strategy, None);

        for (label, da) in [
            ("5B", br_rep.detour_5b.as_ref().unwrap()),
            ("14B", br_rep.detour_14b.as_ref().unwrap()),
        ] {
            assert_eq!(da.verdict, Verdict::Unsafe, "{key} {label}: branch hazard must be Unsafe");
            assert_eq!(da.branch_hazards.len(), 1, "{key} {label}: expected 1 branch hazard");
            let bh = &da.branch_hazards[0];
            assert_eq!(bh.from_func_rva, br_rva);
            assert_eq!(bh.target_offset, 2);
            assert_eq!(bh.target_rva, br_rva + 2);
            assert_eq!(bh.kind, CodeRefKind::IntraConditionalBranch);
        }
    }
}

#[test]
fn hook_chained_cold_detects_cold_chunks_and_cold_branch() {
    let manifest = load_manifest();

    for key in ["v1", "v2"] {
        let (pe, cg, rtti) = load_fixture(&manifest, key);
        let case = &manifest[key]["hook_cases"]["hook_chained_cold"];
        let primary_rva = case["primary_rva"].as_u64().unwrap() as u32;
        let cold_rva = case["cold_rva"].as_u64().unwrap() as u32;
        let cold_end = case["cold_end_rva"].as_u64().unwrap() as u32;

        let rep = audit_function(&pe, &cg, &rtti, primary_rva);
        assert_eq!(rep.overall_verdict, Verdict::Caution, "{key}: cold chunks -> Caution");

        let d5 = rep.detour_5b.as_ref().unwrap();
        assert_eq!(d5.verdict, Verdict::Caution);
        assert_eq!(d5.steal_len, 6);
        assert!(d5.unwind.has_cold_chunks, "{key}: must detect cold chunks");
        assert!(!d5.unwind.target_in_cold_chunk);
        assert_eq!(
            d5.unwind.cold_chunks,
            vec![AddrRange::new(cold_rva, cold_end)]
        );
        assert!(!d5.liveness.has_non_standard_abi);

        let d14 = rep.detour_14b.as_ref().unwrap();
        assert_eq!(d14.verdict, Verdict::Caution);
        assert!(d14.unwind.has_cold_chunks);
        // 14B window reaches `je hook_chained_cold_coldpart` (`74 42` at +12).
        assert_eq!(d14.steal_len, 14);
        assert_eq!(d14.reloc_patches.len(), 1);
        assert_eq!(d14.reloc_patches[0].offset, 12);
        assert_eq!(d14.reloc_patches[0].target_rva, cold_rva);
        assert_eq!(d14.reloc_patches[0].kind, RelocKind::ShortCondBranchRel8);
        assert_eq!(
            d14.reloc_patches[0].complexity,
            RelocComplexity::RequiresExpansion
        );

        // Auditing the cold chunk directly detects `target_in_cold_chunk` AND live-in `rsi`!
        let cold_audit = audit_detour(&pe, &cg, cold_rva, DetourKind::Rel32_5B);
        assert!(cold_audit.unwind.has_cold_chunks);
        assert!(cold_audit.unwind.target_in_cold_chunk);
        assert!(cold_audit.is_mid_function);
        assert_eq!(cold_audit.func_primary_rva, Some(primary_rva));
        assert!(
            cold_audit.liveness.has_non_standard_abi
                && cold_audit
                    .liveness
                    .non_standard_live_in_regs
                    .contains(&"rsi".to_string()),
            "{key}: cold chunk reads live-in esi passed from primary chunk"
        );
    }
}

#[test]
fn derived_and_leaf_derived_render_recommend_vtable_swap_with_primary_and_secondary_slots() {
    let manifest = load_manifest();

    for (key, expected_primary_slot) in [("v1", 3usize), ("v2", 4usize)] {
        let (pe, cg, rtti) = load_fixture(&manifest, key);
        let entry = &manifest[key];

        for cls_name in ["Derived", "LeafDerived"] {
            let sym_name = format!("{cls_name}::render");
            let render_rva = internal_rva(entry, &sym_name);
            let cls_manifest = &entry["classes"][cls_name];
            let exp_primary_vt = cls_manifest["vtables"][0]["vtable_rva"].as_u64().unwrap() as u32;
            let exp_secondary_vt =
                cls_manifest["vtables"][1]["vtable_rva"].as_u64().unwrap() as u32;
            let exp_thunk_rva = cls_manifest["adjustor_thunks"][0]["thunk_rva"]
                .as_u64()
                .unwrap() as u32;

            let rep = audit_function(&pe, &cg, &rtti, render_rva);
            assert_eq!(
                rep.recommended_strategy,
                Some(StrategyKind::VtableSwap),
                "{key} {sym_name}: must recommend VtableSwap"
            );
            assert_eq!(rep.overall_verdict, Verdict::Safe);
            assert_eq!(rep.strategies[0].kind, StrategyKind::VtableSwap);
            assert_eq!(rep.strategies[0].rank, 1);

            match &rep.strategies[0].targets {
                StrategyTargets::VtableSlots {
                    slots,
                    primary_count,
                    secondary_count,
                    adjustor_count,
                    non_virtual_direct_callers,
                    addr_taken_sites,
                    non_vtable_data_ptrs,
                } => {
                    assert_eq!(slots.len(), 2, "{key} {sym_name}: primary + secondary slots");
                    assert_eq!(*primary_count, 1);
                    assert_eq!(*secondary_count, 1);
                    assert_eq!(*adjustor_count, 1);
                    assert!(non_virtual_direct_callers.is_empty());
                    assert!(addr_taken_sites.is_empty());
                    assert!(non_vtable_data_ptrs.is_empty());

                    let prim = slots.iter().find(|s| s.is_primary).expect("primary slot");
                    assert_eq!(prim.class_name, cls_name);
                    assert_eq!(prim.vtable_rva, exp_primary_vt);
                    assert_eq!(prim.subobject_offset, 0);
                    assert_eq!(prim.slot_index, expected_primary_slot);
                    assert_eq!(prim.byte_offset, (expected_primary_slot * 8) as u32);
                    assert_eq!(prim.func_rva, render_rva);
                    assert_eq!(prim.resolved_target_rva, render_rva);
                    assert!(!prim.via_adjustor);
                    assert_eq!(prim.adjustor_delta, None);

                    let sec = slots.iter().find(|s| !s.is_primary).expect("secondary slot");
                    assert_eq!(sec.class_name, cls_name);
                    assert_eq!(sec.vtable_rva, exp_secondary_vt);
                    assert_eq!(sec.subobject_offset, 16);
                    assert_eq!(sec.base_subobject.as_deref(), Some("BaseB"));
                    assert_eq!(sec.slot_index, 0);
                    assert_eq!(sec.byte_offset, 0);
                    assert_eq!(sec.func_rva, exp_thunk_rva);
                    assert_eq!(sec.resolved_target_rva, render_rva);
                    assert!(sec.via_adjustor);
                    assert_eq!(sec.adjustor_delta, Some(-16));
                }
                other => panic!("expected VtableSlots target, got {other:?}"),
            }

            // CallsitePatch on render must be Caution because virtual vtable dispatch would bypass it!
            let cs_strat = rep.strategy(StrategyKind::CallsitePatch).unwrap();
            assert_eq!(cs_strat.verdict, Verdict::Caution);
            match &cs_strat.targets {
                StrategyTargets::Callsites {
                    missed_vtable_slots,
                    ..
                } => {
                    assert_eq!(missed_vtable_slots.len(), 2);
                }
                other => panic!("expected Callsites targets, got {other:?}"),
            }
        }

        // Derived::tick is inherited by LeafDerived -> VtableSwap lists BOTH Derived AND LeafDerived!
        let tick_rva = internal_rva(entry, "Derived::tick");
        let tick_rep = audit_function(&pe, &cg, &rtti, tick_rva);
        assert_eq!(tick_rep.recommended_strategy, Some(StrategyKind::VtableSwap));
        match &tick_rep.strategies[0].targets {
            StrategyTargets::VtableSlots { slots, .. } => {
                let classes: Vec<&str> = slots.iter().map(|s| s.class_name.as_str()).collect();
                assert_eq!(classes, vec!["Derived", "LeafDerived"]);
            }
            other => panic!("expected VtableSlots for Derived::tick, got {other:?}"),
        }
    }
}

#[test]
fn icf_twin_a_is_non_unique_with_both_twins_and_anchor_suggestions() {
    let manifest = load_manifest();

    for key in ["v1", "v2"] {
        let (pe, cg, _) = load_fixture(&manifest, key);
        let twin_a = export_rva(&manifest[key], "icf_twin_a");
        let twin_b = export_rva(&manifest[key], "icf_twin_b");

        let sig = generate_signature(&pe, &cg, twin_a, &SignatureOptions::default());
        assert!(!sig.is_unique, "{key}: icf_twin_a must NOT be unique");
        assert_eq!(sig.match_count, 2, "{key}: expected exact 2 ICF matches");
        assert_eq!(sig.match_rvas, vec![twin_a, twin_b]);
        assert_eq!(sig.duplicate_rvas, vec![twin_b]);
        assert_eq!(sig.icf_group_rvas, vec![twin_a, twin_b]);
        assert_eq!(scan_pattern(&pe, &sig.pattern), vec![twin_a, twin_b]);

        // Must provide actionable anchor suggestions (PE export + unique adjacent function).
        assert!(
            !sig.anchor_suggestions.is_empty(),
            "{key}: expected non-empty anchor_suggestions for non-unique ICF twin"
        );
        assert!(
            sig.anchor_suggestions
                .iter()
                .any(|a| a.kind == AnchorKind::ExportSymbol && a.description.contains("icf_twin_a")),
            "{key}: expected ExportSymbol anchor for icf_twin_a"
        );
        let adj = sig
            .anchor_suggestions
            .iter()
            .find(|a| a.kind == AnchorKind::AdjacentFunction)
            .expect("expected verified AdjacentFunction anchor suggestion");
        let adj_pat = adj.pattern.as_deref().expect("adjacent anchor must include unique pattern");
        assert_eq!(scan_pattern(&pe, adj_pat), vec![adj.anchor_rva]);
        assert_eq!(
            (i64::from(adj.anchor_rva) + adj.delta_to_target) as u32,
            twin_a
        );
    }
}

#[test]
fn iat_hook_callsite_patch_and_audit_callsite_end_to_end() {
    let manifest = load_manifest();
    let (pe, cg, rtti) = load_fixture(&manifest, "v1");
    let v1 = &manifest["v1"];

    // 1. IAT slot audit (`synthetic_host.dll!host_trace_sink`) recommends IatHook (`Safe`).
    let host_trace_iat = v1["imports"]
        .as_array()
        .unwrap()
        .iter()
        .find(|imp| imp["name"].as_str() == Some("host_trace_sink"))
        .unwrap()["iat_rva"]
        .as_u64()
        .unwrap() as u32;
    let iat_rep = audit_function(&pe, &cg, &rtti, host_trace_iat);
    assert_eq!(iat_rep.recommended_strategy, Some(StrategyKind::IatHook));
    assert_eq!(iat_rep.overall_verdict, Verdict::Safe);
    assert!(iat_rep.detour_5b.is_none());
    assert!(iat_rep.detour_14b.is_none());
    assert_eq!(
        iat_rep.strategy(StrategyKind::InlineDetour5B).unwrap().verdict,
        Verdict::NotApplicable
    );
    match &iat_rep.strategies[0].targets {
        StrategyTargets::Iat { target } => {
            assert_eq!(target.iat_rva, host_trace_iat);
            assert_eq!(target.display_name, "synthetic_host.dll!host_trace_sink");
            assert_eq!(target.caller_count, 3);
        }
        other => panic!("expected Iat target, got {other:?}"),
    }

    // 2. Non-exported inferred leaf (`inferred_leaf_helper`) recommends CallsitePatch (`Safe`)
    //    and rejects 14B inline detour (10B < 14B)!
    let leaf_rva = v1["inferred_leaf"]["leaf_rva"].as_u64().unwrap() as u32;
    let leaf_caller = v1["inferred_leaf"]["caller_rva"].as_u64().unwrap() as u32;
    let leaf_rep = audit_function(&pe, &cg, &rtti, leaf_rva);
    assert_eq!(leaf_rep.recommended_strategy, Some(StrategyKind::CallsitePatch));
    assert_eq!(leaf_rep.overall_verdict, Verdict::Safe);
    assert_eq!(
        leaf_rep.detour_14b.as_ref().unwrap().verdict,
        Verdict::Unsafe
    );
    assert!(leaf_rep.detour_14b.as_ref().unwrap().too_short);
    match &leaf_rep.strategy(StrategyKind::CallsitePatch).unwrap().targets {
        StrategyTargets::Callsites {
            sites,
            clean_5b_count,
            missed_addr_taken_sites,
            missed_data_ptrs,
            missed_vtable_slots,
            is_exported,
            ..
        } => {
            assert_eq!(sites.len(), 1);
            assert_eq!(sites[0].caller_rva, leaf_caller);
            assert_eq!(*clean_5b_count, 1);
            assert!(missed_addr_taken_sites.is_empty());
            assert!(missed_data_ptrs.is_empty());
            assert!(missed_vtable_slots.is_empty());
            assert!(!is_exported);
        }
        other => panic!("expected Callsites target, got {other:?}"),
    }

    // 3. `audit_callsite` on direct E8 call (`entry_alpha -> mid_beta`).
    let e_to_m = v1["chain_calls"]["entry_to_mid_callsite_rva"]
        .as_u64()
        .unwrap() as u32;
    let mid_beta = export_rva(v1, "mid_beta");
    let cs_direct = audit_callsite(&pe, &cg, &rtti, e_to_m);
    assert_eq!(cs_direct.kind, CallsiteKind::DirectCallRel32);
    assert_eq!(cs_direct.verdict, Verdict::Safe);
    assert_eq!(cs_direct.insn_len, 5);
    assert_eq!(cs_direct.rel32_patch_offset, Some(1));
    assert_eq!(cs_direct.resolved_callee_rva, Some(mid_beta));
    assert!(cs_direct.covers_all_known_callers);

    // 4. `audit_callsite` on sibling E9 tail call (`tail_caller -> tail_target`).
    let tail_jmp = v1["tail_call"]["jmp_rva"].as_u64().unwrap() as u32;
    let tail_target = v1["tail_call"]["target_rva"].as_u64().unwrap() as u32;
    let cs_tail = audit_callsite(&pe, &cg, &rtti, tail_jmp);
    assert_eq!(cs_tail.kind, CallsiteKind::TailJumpRel32);
    assert_eq!(cs_tail.verdict, Verdict::Safe);
    assert_eq!(cs_tail.insn_len, 5);
    assert_eq!(cs_tail.rel32_patch_offset, Some(1));
    assert_eq!(cs_tail.resolved_callee_rva, Some(tail_target));

    // 5. `audit_callsite` on virtual dispatch call inside `dispatch_all`.
    let vcall_site = v1["dispatch_vcalls"][2]["callsite_rva"].as_u64().unwrap() as u32;
    let cs_vcall = audit_callsite(&pe, &cg, &rtti, vcall_site);
    assert_eq!(cs_vcall.kind, CallsiteKind::VtableIndirectCall);
    assert_eq!(cs_vcall.verdict, Verdict::NotApplicable);
    assert!(cs_vcall.vcall.is_some());
    assert!(!cs_vcall.vcall.as_ref().unwrap().candidates.is_empty());

    // 6. `audit_callsite` on IAT indirect call inside `call_host_bridge`.
    let bridge_rva = export_rva(v1, "call_host_bridge");
    let iat_call_site = cg
        .calls_from(bridge_rva)
        .into_iter()
        .find(|e| e.callee_rva == host_trace_iat)
        .expect("call_host_bridge -> host_trace_sink")
        .site_rva;
    let cs_iat = audit_callsite(&pe, &cg, &rtti, iat_call_site);
    assert_eq!(cs_iat.kind, CallsiteKind::IatIndirectCall);
    assert_eq!(cs_iat.verdict, Verdict::Caution);
    assert_eq!(cs_iat.raw_target_rva, Some(host_trace_iat));
    assert_eq!(
        cs_iat.import.as_ref().map(|i| i.display_name()),
        Some("synthetic_host.dll!host_trace_sink".to_string())
    );
}
