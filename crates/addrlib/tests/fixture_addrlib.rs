//! Real-binary integration tests for `crates/addrlib` against the deterministic Win64
//! PE32+ fixture suite (`fixture_v1.dll`, `fixture_v2.dll`, `fixture_v1.versionlib.bin`,
//! `fixture_v1_v2fmt.versionlib.bin`, `fixture_v1_bad.versionlib.bin`, and
//! `fixture_manifest.json`).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

use addrlib::{
    diff_addrlibs, generate_cpp_guard_header, validate_addrlib, verify_contracts, AddrLib,
    AddrLibDiffReport, AddrLibFormat, AddrLibIssue, AddrLibValidationReport, ClassContract,
    ContractManifest, ContractReport, DiffStatus, FunctionContract, IdKind, IssueSeverity,
    RefuseStep, SlotExpectation, CONTRACT_MANIFEST_SCHEMA,
};
use graph::CallGraph;
use hookaudit::{StrategyKind, Verdict};
use pe64::Pe64;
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
fn v5_and_v2_parsers_decode_fixture_identically_and_build_symbol_table() {
    let manifest = load_manifest();
    let v5_path = workspace_root().join(manifest["versionlib"]["v5_path"].as_str().unwrap());
    let v2_path = workspace_root().join(manifest["versionlib"]["v2_path"].as_str().unwrap());

    let lib_v5 = AddrLib::open(&v5_path).expect("open v5 versionlib");
    let lib_v2 = AddrLib::open(&v2_path).expect("open v2 versionlib");

    assert_eq!(lib_v5.format, AddrLibFormat::V5);
    assert_eq!(lib_v2.format, AddrLibFormat::V2);
    assert_eq!(lib_v5.module_name, "fixture_v1.dll");
    assert_eq!(lib_v2.module_name, "fixture_v1.dll");
    assert_eq!(lib_v5.game_version, [1, 0, 0, 0]);
    assert_eq!(lib_v2.game_version, [1, 0, 0, 0]);
    assert_eq!(lib_v5.version_string(), "1.0.0.0");
    assert_eq!(lib_v2.version_string(), "1.0.0.0");
    assert_eq!(lib_v5.pointer_size, 8);
    assert_eq!(lib_v2.pointer_size, 8);
    assert_eq!(lib_v5.len(), 20);
    assert_eq!(lib_v2.len(), 20);

    // 100% identical forward and reverse maps across v5 and v2!
    assert_eq!(lib_v5.id_to_rva, lib_v2.id_to_rva);
    assert_eq!(lib_v5.rva_to_ids, lib_v2.rva_to_ids);

    // Every single entry 1001..=1020 matches fixture_manifest.json ground truth.
    let valid_entries = manifest["versionlib"]["valid_entries"]
        .as_array()
        .expect("valid_entries array");
    assert_eq!(valid_entries.len(), 20);
    for item in valid_entries {
        let id = item["id"].as_u64().unwrap();
        let expected_rva = item["rva"].as_u64().unwrap() as u32;
        assert_eq!(lib_v5.rva_for_id(id), Some(expected_rva), "v5 ID {id}");
        assert_eq!(lib_v2.rva_for_id(id), Some(expected_rva), "v2 ID {id}");
        assert_eq!(lib_v5.ids_for_rva(expected_rva), &[id]);
        assert_eq!(lib_v2.ids_for_rva(expected_rva), &[id]);
    }

    // Verify to_symbol_table: preserves PE exports, adds REL_ID_<id> overlays only where no export exists.
    let (pe_v1, _, _) = load_fixture(&manifest, "v1");
    let syms = lib_v5.to_symbol_table(&pe_v1);
    let entry_alpha_rva = export_rva(&manifest["v1"], "entry_alpha");
    assert_eq!(syms.name_at(entry_alpha_rva), Some("entry_alpha"));
    assert_eq!(
        syms.overlay_name_at(entry_alpha_rva),
        None,
        "exported function should not receive a shadowing REL_ID overlay"
    );

    // Non-exported vtables (IDs 1016..=1020) receive REL_ID_<id> overlays.
    for id in 1016u64..=1020u64 {
        let vt_rva = lib_v5.rva_for_id(id).unwrap();
        let expected = format!("REL_ID_{id}");
        assert_eq!(syms.name_at(vt_rva), Some(expected.as_str()));
        assert_eq!(syms.overlay_name_at(vt_rva), Some(expected.as_str()));
        assert_eq!(syms.rva_by_name(&expected), Some(vt_rva));
    }
    assert_eq!(syms.overlay_len(), 5);
}

#[test]
fn validate_valid_versionlib_and_inferred_leaf_and_rtti_col() {
    let manifest = load_manifest();
    let (pe, cg, rtti) = load_fixture(&manifest, "v1");
    let v5_path = workspace_root().join(manifest["versionlib"]["v5_path"].as_str().unwrap());
    let lib = AddrLib::open(&v5_path).expect("open valid v5 versionlib");

    let report = validate_addrlib(&pe, &cg, &rtti, &lib);
    assert!(report.is_valid(), "expected 0 errors, got {:?}", report.issues);
    assert_eq!(report.error_count, 0);
    assert_eq!(report.warning_count, 0);
    assert_eq!(report.info_count, 0);
    assert!(report.issues.is_empty());
    assert_eq!(report.total_entries, 20);

    // IDs 1001..=1015 are function entries (all .pdata or inferred leaf); IDs 1016..=1020 are Vtables.
    for id in 1001u64..=1015u64 {
        let e = report.entry(id).expect("entry present");
        assert!(
            e.kind.is_function_entry(),
            "ID {id} should be a function entry, got {:?}",
            e.kind
        );
        assert_eq!(e.owning_func_rva, Some(e.rva));
    }
    for id in 1016u64..=1020u64 {
        let e = report.entry(id).expect("entry present");
        assert_eq!(e.kind, IdKind::Vtable, "ID {id} should be Vtable");
        assert!(e.vtable_class.is_some());
    }
    assert_eq!(report.count_of(IdKind::Vtable), 5);
    assert_eq!(
        report.count_of(IdKind::FunctionEntry) + report.count_of(IdKind::InferredLeafEntry),
        15
    );

    // JSON round-trip on validation report.
    let json = report.to_json_pretty().expect("serialize report");
    assert_eq!(
        AddrLibValidationReport::from_json(&json).expect("deserialize report"),
        report
    );

    // Explicitly verify InferredLeafEntry (`inferred_leaf_helper`) and RttiCol (`Derived` / `LeafDerived` COLs).
    let inferred_leaf_rva = manifest["v1"]["inferred_leaf"]["leaf_rva"].as_u64().unwrap() as u32;
    let derived_col_rva = manifest["v1"]["classes"]["Derived"]["vtables"][0]["col_rva"]
        .as_u64()
        .unwrap() as u32;
    let leaf_sec_col_rva = manifest["v1"]["classes"]["LeafDerived"]["vtables"][1]["col_rva"]
        .as_u64()
        .unwrap() as u32;
    let mut extended_entries = lib.id_to_rva.clone();
    extended_entries.insert(2001, inferred_leaf_rva);
    extended_entries.insert(2002, derived_col_rva);
    extended_entries.insert(2003, leaf_sec_col_rva);

    let extended = AddrLib::from_entries(
        AddrLibFormat::V5,
        [1, 0, 0, 0],
        "fixture_v1.dll",
        8,
        extended_entries,
    );
    let ext_report = validate_addrlib(&pe, &cg, &rtti, &extended);
    assert!(ext_report.is_valid(), "extended valid entries must have 0 errors");
    assert_eq!(ext_report.entry(2001).unwrap().kind, IdKind::InferredLeafEntry);
    assert_eq!(ext_report.entry(2002).unwrap().kind, IdKind::RttiCol);
    assert_eq!(
        ext_report.entry(2002).unwrap().vtable_class.as_deref(),
        Some("Derived")
    );
    assert_eq!(ext_report.entry(2003).unwrap().kind, IdKind::RttiCol);
    assert_eq!(
        ext_report.entry(2003).unwrap().vtable_class.as_deref(),
        Some("LeafDerived")
    );
    assert_eq!(ext_report.entry(2003).unwrap().vtable_subobject_offset, Some(16));
}

#[test]
fn validate_bad_versionlib_catches_all_five_planted_faults() {
    let manifest = load_manifest();
    let (pe, cg, rtti) = load_fixture(&manifest, "v1");
    let bad_path = workspace_root().join(manifest["versionlib"]["bad_v5_path"].as_str().unwrap());
    let bad_lib = AddrLib::open(&bad_path).expect("open bad v5 versionlib");

    let entry_alpha_rva = export_rva(&manifest["v1"], "entry_alpha");
    let twin_a_rva = export_rva(&manifest["v1"], "icf_twin_a");
    let twin_b_rva = export_rva(&manifest["v1"], "icf_twin_b");
    let str_rva = manifest["v1"]["strings"]["CALLSCOPE_ANCHOR_ALPHA"]["rva"]
        .as_u64()
        .unwrap() as u32;
    let oob_rva = manifest["v1"]["size_of_image"].as_u64().unwrap() as u32 + 0x10000;

    let report = validate_addrlib(&pe, &cg, &rtti, &bad_lib);
    assert!(!report.is_valid());
    assert_eq!(report.total_entries, 7);
    assert_eq!(report.error_count, 2); // MidFunction(1002) + OutOfImage(1003)
    assert_eq!(report.warning_count, 2); // DuplicateRva(1001,1006) + IcfAliased(1004,1005)
    assert_eq!(report.info_count, 1); // NonCodeDataTarget(1007)

    // Verify per-entry classifications.
    assert_eq!(report.entry(1001).unwrap().kind, IdKind::FunctionEntry);
    assert_eq!(report.entry(1002).unwrap().kind, IdKind::MidFunction);
    assert_eq!(report.entry(1003).unwrap().kind, IdKind::OutOfImage);
    assert_eq!(report.entry(1004).unwrap().kind, IdKind::FunctionEntry);
    assert_eq!(report.entry(1005).unwrap().kind, IdKind::FunctionEntry);
    assert_eq!(report.entry(1006).unwrap().kind, IdKind::FunctionEntry);
    assert_eq!(report.entry(1007).unwrap().kind, IdKind::DataObject);

    // 1. MidFunction (ID 1002 @ entry_alpha + 7)
    assert!(report.issues.contains(&AddrLibIssue::MidFunction {
        id: 1002,
        rva: entry_alpha_rva + 7,
        owning_func_rva: entry_alpha_rva,
        offset_in_func: 7,
    }));

    // 2. OutOfImage (ID 1003 @ size_of_image + 0x10000)
    assert!(report.issues.contains(&AddrLibIssue::OutOfImage {
        id: 1003,
        rva: oob_rva,
    }));

    // 3. IcfAliased (IDs 1004 & 1005 -> icf_twin_a & icf_twin_b)
    let icf_issue = report.issues.iter().find(|i| {
        matches!(
            i,
            AddrLibIssue::IcfAliased { ids, rvas, .. }
                if ids == &vec![1004, 1005] && rvas == &vec![twin_a_rva, twin_b_rva]
        )
    });
    assert!(
        icf_issue.is_some(),
        "expected IcfAliased for 1004/1005 in {:?}",
        report.issues
    );
    assert_eq!(icf_issue.unwrap().severity(), IssueSeverity::Warning);

    // 4. DuplicateRva (IDs 1001 & 1006 both pointing to entry_alpha)
    assert!(report.issues.contains(&AddrLibIssue::DuplicateRva {
        rva: entry_alpha_rva,
        ids: vec![1001, 1006],
    }));

    // 5. NonCodeDataTarget (ID 1007 -> .rdata string CALLSCOPE_ANCHOR_ALPHA)
    assert!(report.issues.contains(&AddrLibIssue::NonCodeDataTarget {
        id: 1007,
        rva: str_rva,
        section: ".rdata".to_string(),
    }));
}

#[test]
fn diff_addrlibs_tracks_added_removed_moved_and_unchanged() {
    let manifest = load_manifest();
    let (pe_v1, _, _) = load_fixture(&manifest, "v1");
    let (pe_v2, _, _) = load_fixture(&manifest, "v2");

    let v5_path = workspace_root().join(manifest["versionlib"]["v5_path"].as_str().unwrap());
    let old_lib = AddrLib::open(&v5_path).expect("open v1 versionlib");

    // Build a v2 AddrLib mapping common IDs to shifted v2 RVAs, removing ID 1002 (`mid_beta`,
    // inlined in v2), adding ID 2000 (`v2_call_telemetry`), and keeping ID 9999 unchanged in both.
    let mut old_with_unchanged = old_lib.id_to_rva.clone();
    old_with_unchanged.insert(9999, 0x2000);
    let old_lib_ext = AddrLib::from_entries(
        AddrLibFormat::V5,
        [1, 0, 0, 0],
        "fixture_v1.dll",
        8,
        old_with_unchanged,
    );

    let mut new_entries = BTreeMap::new();
    new_entries.insert(1001, export_rva(&manifest["v2"], "entry_alpha"));
    // 1002 (`mid_beta`) removed!
    new_entries.insert(1003, export_rva(&manifest["v2"], "leaf_gamma"));
    new_entries.insert(1013, export_rva(&manifest["v2"], "hook_clean_frame"));
    new_entries.insert(2000, export_rva(&manifest["v2"], "v2_call_telemetry"));
    new_entries.insert(9999, 0x2000); // unchanged

    let new_lib = AddrLib::from_entries(
        AddrLibFormat::V2,
        [2, 0, 0, 0],
        "fixture_v2.dll",
        8,
        new_entries,
    );

    let diff = diff_addrlibs(&pe_v1, &old_lib_ext, &pe_v2, &new_lib);
    assert_eq!(diff.added_count, 1);
    assert_eq!(diff.moved_count, 3);
    assert_eq!(diff.unchanged_count, 1);
    assert_eq!(diff.removed_count, 17); // 20 - 3 common = 17 removed

    assert_eq!(diff.added[0].id, 2000);
    assert_eq!(diff.added[0].status, DiffStatus::Added);
    assert_eq!(diff.added[0].new_symbol.as_deref(), Some("v2_call_telemetry"));

    let mid_beta_removed = diff
        .removed
        .iter()
        .find(|e| e.id == 1002)
        .expect("mid_beta ID 1002 must be in removed");
    assert_eq!(mid_beta_removed.old_symbol.as_deref(), Some("mid_beta"));

    let moved_clean = diff
        .moved
        .iter()
        .find(|e| e.id == 1013)
        .expect("hook_clean_frame ID 1013 must be in moved");
    let v1_clean = export_rva(&manifest["v1"], "hook_clean_frame");
    let v2_clean = export_rva(&manifest["v2"], "hook_clean_frame");
    assert_eq!(moved_clean.delta, Some(i64::from(v2_clean) - i64::from(v1_clean)));

    assert_eq!(diff.unchanged[0].id, 9999);
    assert_eq!(diff.unchanged[0].delta, Some(0));

    let json = diff.to_json_pretty().expect("serialize diff");
    assert_eq!(AddrLibDiffReport::from_json(&json).expect("deserialize diff"), diff);
}

fn build_valid_v1_contract_manifest(manifest: &Value) -> ContractManifest {
    let derived_render_rva = internal_rva(&manifest["v1"], "Derived::render");

    ContractManifest {
        schema: CONTRACT_MANIFEST_SCHEMA.to_string(),
        name: "fixture_v1_cleanroom_guards".to_string(),
        module_name: Some("fixture_v1.dll".to_string()),
        functions: vec![
            FunctionContract {
                label: "hook_clean_frame".to_string(),
                id: Some(1013),
                rva: None,
                require_function_entry: true,
                require_hook_strategy: Some(StrategyKind::InlineDetour5B),
                require_unique_sig: true,
                expected_vtable_class: None,
                expected_slot_index: None,
            },
            FunctionContract {
                label: "derived_render".to_string(),
                id: None,
                rva: Some(derived_render_rva),
                require_function_entry: true,
                require_hook_strategy: Some(StrategyKind::VtableSwap),
                require_unique_sig: false,
                expected_vtable_class: Some("Derived".to_string()),
                expected_slot_index: Some(3),
            },
        ],
        classes: vec![
            ClassContract {
                class_name: "BaseA".to_string(),
                vtable_id: Some(1016),
                vtable_rva: None,
                subobject_offset: 0,
                min_slots: 6,
                expected_bases: vec![("BaseA".to_string(), 0)],
                expected_pure_slots: vec![4, 5],
                expected_ctor_ids: vec![],
                slot_checks: vec![
                    SlotExpectation {
                        slot_index: 2,
                        label: "compute".to_string(),
                        expect_pure_stub: Some(false),
                        ..SlotExpectation::default()
                    },
                    SlotExpectation {
                        slot_index: 4,
                        label: "pure_step".to_string(),
                        expect_pure_stub: Some(true),
                        ..SlotExpectation::default()
                    },
                ],
            },
            ClassContract {
                class_name: "Derived".to_string(),
                vtable_id: Some(1017),
                vtable_rva: None,
                subobject_offset: 0,
                min_slots: 6,
                expected_bases: vec![
                    ("Derived".to_string(), 0),
                    ("BaseA".to_string(), 0),
                    ("BaseB".to_string(), 16),
                ],
                expected_pure_slots: vec![],
                expected_ctor_ids: vec![1010], // make_derived
                slot_checks: vec![SlotExpectation {
                    slot_index: 3,
                    label: "render".to_string(),
                    expect_pure_stub: Some(false),
                    require_hook_strategy: Some(StrategyKind::VtableSwap),
                    ..SlotExpectation::default()
                }],
            },
            ClassContract {
                class_name: "Derived".to_string(),
                vtable_id: Some(1018),
                vtable_rva: None,
                subobject_offset: 16,
                min_slots: 2,
                expected_bases: vec![("BaseB".to_string(), 16)],
                expected_pure_slots: vec![],
                expected_ctor_ids: vec![1010],
                slot_checks: vec![SlotExpectation {
                    slot_index: 0,
                    label: "render_thunk_BaseB".to_string(),
                    expect_pure_stub: Some(false),
                    expect_adjustor_delta: Some(-16),
                    expect_same_target_as_primary_slot: Some(3),
                    require_hook_strategy: Some(StrategyKind::VtableSwap),
                    ..SlotExpectation::default()
                }],
            },
            ClassContract {
                class_name: "LeafDerived".to_string(),
                vtable_id: Some(1019),
                vtable_rva: None,
                subobject_offset: 0,
                min_slots: 6,
                expected_bases: vec![
                    ("LeafDerived".to_string(), 0),
                    ("Derived".to_string(), 0),
                    ("BaseA".to_string(), 0),
                    ("BaseB".to_string(), 16),
                ],
                expected_pure_slots: vec![],
                expected_ctor_ids: vec![1011], // make_leaf
                slot_checks: vec![
                    SlotExpectation {
                        slot_index: 2,
                        label: "compute".to_string(),
                        expect_pure_stub: Some(false),
                        ..SlotExpectation::default()
                    },
                    SlotExpectation {
                        slot_index: 3,
                        label: "render".to_string(),
                        expect_pure_stub: Some(false),
                        require_hook_strategy: Some(StrategyKind::VtableSwap),
                        ..SlotExpectation::default()
                    },
                ],
            },
            ClassContract {
                class_name: "LeafDerived".to_string(),
                vtable_id: Some(1020),
                vtable_rva: None,
                subobject_offset: 16,
                min_slots: 2,
                expected_bases: vec![("BaseB".to_string(), 16)],
                expected_pure_slots: vec![],
                expected_ctor_ids: vec![1011],
                slot_checks: vec![SlotExpectation {
                    slot_index: 0,
                    label: "render_thunk_BaseB".to_string(),
                    expect_pure_stub: Some(false),
                    expect_adjustor_delta: Some(-16),
                    expect_same_target_as_primary_slot: Some(3),
                    require_hook_strategy: Some(StrategyKind::VtableSwap),
                    ..SlotExpectation::default()
                }],
            },
        ],
    }
}

#[test]
fn verify_contracts_passes_valid_manifest_and_refuses_broken_invariants() {
    let manifest = load_manifest();
    let (pe_v1, cg_v1, rtti_v1) = load_fixture(&manifest, "v1");
    let v5_path = workspace_root().join(manifest["versionlib"]["v5_path"].as_str().unwrap());
    let lib_v1 = AddrLib::open(&v5_path).expect("open valid v1 versionlib");

    // 1. Valid manifest passes completely!
    let cm = build_valid_v1_contract_manifest(&manifest);
    let cm_json = cm.to_json_pretty().expect("serialize ContractManifest");
    let cm_roundtrip = ContractManifest::from_json(&cm_json).expect("parse ContractManifest");
    assert_eq!(cm_roundtrip, cm);

    let report = verify_contracts(&pe_v1, &cg_v1, &rtti_v1, &lib_v1, &cm);
    assert!(
        report.passed,
        "valid v1 contract manifest should pass, refusals: {:?}",
        report.all_refusals()
    );
    assert_eq!(report.total_contracts, 7);
    assert_eq!(report.passed_contracts, 7);
    assert_eq!(report.failed_contracts, 0);
    assert_eq!(report.failed_checks, 0);

    let clean_res = report.function_result("hook_clean_frame").unwrap();
    assert_eq!(clean_res.requested_strategy_verdict, Some(Verdict::Safe));
    assert_eq!(clean_res.signature_unique, Some(true));

    let rep_json = report.to_json_pretty().expect("serialize ContractReport");
    assert_eq!(
        ContractReport::from_json(&rep_json).expect("deserialize ContractReport"),
        report
    );

    // 2. Broken subobject offset -> SubobjectOffsetMismatch
    let mut bad_offset = ContractManifest::default();
    bad_offset.classes.push(ClassContract {
        class_name: "Derived".into(),
        vtable_id: Some(1017), // primary vtable at offset 0
        subobject_offset: 16,  // intentionally wrong!
        ..ClassContract::default()
    });
    let r = verify_contracts(&pe_v1, &cg_v1, &rtti_v1, &lib_v1, &bad_offset);
    assert!(!r.passed);
    assert_eq!(
        r.class_results[0].first_refusal,
        Some(RefuseStep::SubobjectOffsetMismatch)
    );

    // 3. Broken BaseClassDescriptor mdisp -> BaseClassLayoutMismatch
    let mut bad_base = ContractManifest::default();
    bad_base.classes.push(ClassContract {
        class_name: "Derived".into(),
        vtable_id: Some(1017),
        subobject_offset: 0,
        expected_bases: vec![("BaseB".into(), 24)], // actual is 16
        ..ClassContract::default()
    });
    let r = verify_contracts(&pe_v1, &cg_v1, &rtti_v1, &lib_v1, &bad_base);
    assert!(!r.passed);
    assert_eq!(
        r.class_results[0].first_refusal,
        Some(RefuseStep::BaseClassLayoutMismatch)
    );

    // 4. Broken vtable slot index -> VtableSlotIndexMismatch
    let mut bad_slot_idx = ContractManifest::default();
    bad_slot_idx.functions.push(FunctionContract {
        label: "derived_render_wrong_slot".into(),
        rva: Some(internal_rva(&manifest["v1"], "Derived::render")),
        expected_vtable_class: Some("Derived".into()),
        expected_slot_index: Some(2), // actual is 3 in v1
        ..FunctionContract::default()
    });
    let r = verify_contracts(&pe_v1, &cg_v1, &rtti_v1, &lib_v1, &bad_slot_idx);
    assert!(!r.passed);
    assert_eq!(
        r.function_results[0].first_refusal,
        Some(RefuseStep::VtableSlotIndexMismatch)
    );

    // 5. Broken constructor ID (`entry_alpha` ID 1001 and `make_leaf` ID 1011 on `Derived`) -> ConstructorVtableMismatch
    for wrong_ctor_id in [1001u64, 1011u64] {
        let mut bad_ctor = ContractManifest::default();
        bad_ctor.classes.push(ClassContract {
            class_name: "Derived".into(),
            vtable_id: Some(1017),
            subobject_offset: 0,
            expected_ctor_ids: vec![wrong_ctor_id],
            ..ClassContract::default()
        });
        let r = verify_contracts(&pe_v1, &cg_v1, &rtti_v1, &lib_v1, &bad_ctor);
        assert!(!r.passed);
        assert_eq!(
            r.class_results[0].first_refusal,
            Some(RefuseStep::ConstructorVtableMismatch),
            "wrong ctor ID {wrong_ctor_id} must refuse with ConstructorVtableMismatch"
        );
    }

    // 6. Broken pure slot & adjustor delta -> PureSlotMismatch / SlotAdjustorMismatch
    let mut bad_pure_and_adj = ContractManifest::default();
    bad_pure_and_adj.classes.push(ClassContract {
        class_name: "Derived".into(),
        vtable_id: Some(1017),
        subobject_offset: 0,
        expected_pure_slots: vec![4], // Derived overrides pure virtuals!
        ..ClassContract::default()
    });
    bad_pure_and_adj.classes.push(ClassContract {
        class_name: "Derived".into(),
        vtable_id: Some(1018),
        subobject_offset: 16,
        slot_checks: vec![SlotExpectation {
            slot_index: 0,
            label: "render_thunk".into(),
            expect_adjustor_delta: Some(-8), // actual is -16
            ..SlotExpectation::default()
        }],
        ..ClassContract::default()
    });
    let r = verify_contracts(&pe_v1, &cg_v1, &rtti_v1, &lib_v1, &bad_pure_and_adj);
    assert!(!r.passed);
    assert_eq!(
        r.class_results[0].first_refusal,
        Some(RefuseStep::PureSlotMismatch)
    );
    assert_eq!(
        r.class_results[1].first_refusal,
        Some(RefuseStep::SlotAdjustorMismatch)
    );

    // 7. Hook safety refusals (`Unsafe` on hook_short_leaf / hook_branch_into_prologue,
    //    `Caution` on hook_rip_in_prologue, `SignatureNotUnique` on icf_twin_a).
    let mut bad_hooks = ContractManifest::default();
    bad_hooks.functions.push(FunctionContract {
        label: "short_leaf".into(),
        rva: Some(export_rva(&manifest["v1"], "hook_short_leaf")),
        require_hook_strategy: Some(StrategyKind::InlineDetour5B),
        ..FunctionContract::default()
    });
    bad_hooks.functions.push(FunctionContract {
        label: "branch_into_prologue".into(),
        rva: Some(export_rva(&manifest["v1"], "hook_branch_into_prologue")),
        require_hook_strategy: Some(StrategyKind::InlineDetour14B),
        ..FunctionContract::default()
    });
    bad_hooks.functions.push(FunctionContract {
        label: "rip_in_prologue".into(),
        id: Some(1014),
        require_hook_strategy: Some(StrategyKind::InlineDetour5B),
        ..FunctionContract::default()
    });
    bad_hooks.functions.push(FunctionContract {
        label: "icf_twin_sig".into(),
        rva: Some(export_rva(&manifest["v1"], "icf_twin_a")),
        require_unique_sig: true,
        ..FunctionContract::default()
    });
    let r = verify_contracts(&pe_v1, &cg_v1, &rtti_v1, &lib_v1, &bad_hooks);
    assert!(!r.passed);
    assert_eq!(
        r.function_result("short_leaf").unwrap().first_refusal,
        Some(RefuseStep::HookStrategyUnsafe)
    );
    assert_eq!(
        r.function_result("branch_into_prologue")
            .unwrap()
            .first_refusal,
        Some(RefuseStep::HookStrategyUnsafe)
    );
    assert_eq!(
        r.function_result("rip_in_prologue").unwrap().first_refusal,
        Some(RefuseStep::HookStrategyCaution)
    );
    assert_eq!(
        r.function_result("icf_twin_sig").unwrap().first_refusal,
        Some(RefuseStep::SignatureNotUnique)
    );

    // 8. Bad versionlib IDs (mid-function 1002 & out-of-image 1003) fail closed.
    let bad_path = workspace_root().join(manifest["versionlib"]["bad_v5_path"].as_str().unwrap());
    let bad_lib = AddrLib::open(&bad_path).expect("open bad versionlib");
    let mut bad_ids = ContractManifest::default();
    bad_ids.functions.push(FunctionContract {
        label: "mid_fn".into(),
        id: Some(1002),
        require_function_entry: true,
        ..FunctionContract::default()
    });
    bad_ids.functions.push(FunctionContract {
        label: "oob_fn".into(),
        id: Some(1003),
        require_function_entry: true,
        ..FunctionContract::default()
    });
    let r = verify_contracts(&pe_v1, &cg_v1, &rtti_v1, &bad_lib, &bad_ids);
    assert!(!r.passed);
    assert_eq!(
        r.function_result("mid_fn").unwrap().first_refusal,
        Some(RefuseStep::NotFunctionEntry)
    );
    assert_eq!(
        r.function_result("oob_fn").unwrap().first_refusal,
        Some(RefuseStep::TargetOutOfImage)
    );

    // 9. Cross-build regression check: v1 slot/prologue contract fails closed on fixture_v2.dll!
    let (pe_v2, cg_v2, rtti_v2) = load_fixture(&manifest, "v2");
    let mut v2_entries = BTreeMap::new();
    v2_entries.insert(1013, export_rva(&manifest["v2"], "hook_clean_frame"));
    v2_entries.insert(
        1018,
        manifest["v2"]["classes"]["Derived"]["vtables"][1]["vtable_rva"]
            .as_u64()
            .unwrap() as u32,
    );
    let lib_v2_sub = AddrLib::from_entries(
        AddrLibFormat::V5,
        [2, 0, 0, 0],
        "fixture_v2.dll",
        8,
        v2_entries,
    );
    let mut v1_expectations_on_v2 = ContractManifest::default();
    v1_expectations_on_v2.functions.push(FunctionContract {
        label: "hook_clean_frame".into(),
        id: Some(1013),
        require_hook_strategy: Some(StrategyKind::InlineDetour14B),
        ..FunctionContract::default()
    });
    v1_expectations_on_v2.classes.push(ClassContract {
        class_name: "Derived".into(),
        vtable_id: Some(1018),
        subobject_offset: 16,
        slot_checks: vec![SlotExpectation {
            slot_index: 0,
            label: "render_thunk_BaseB".into(),
            expect_adjustor_delta: Some(-16),
            // In v1 render was slot 3; in v2 telemetry shifted render to slot 4!
            expect_same_target_as_primary_slot: Some(3),
            ..SlotExpectation::default()
        }],
        ..ClassContract::default()
    });
    let v2_rep = verify_contracts(&pe_v2, &cg_v2, &rtti_v2, &lib_v2_sub, &v1_expectations_on_v2);
    assert!(!v2_rep.passed);
    assert_eq!(
        v2_rep
            .function_result("hook_clean_frame")
            .unwrap()
            .first_refusal,
        Some(RefuseStep::HookStrategyCaution)
    );
    assert_eq!(
        v2_rep.class_result("Derived", 16).unwrap().first_refusal,
        Some(RefuseStep::SlotTargetMismatch)
    );
}

#[test]
fn generate_cpp_guard_header_is_cleanroom_leak_free_and_compiles_as_cpp17() {
    let manifest = load_manifest();
    let (pe_v1, cg_v1, rtti_v1) = load_fixture(&manifest, "v1");
    let v5_path = workspace_root().join(manifest["versionlib"]["v5_path"].as_str().unwrap());
    let lib_v1 = AddrLib::open(&v5_path).expect("open valid v1 versionlib");

    let cm = build_valid_v1_contract_manifest(&manifest);
    let report = verify_contracts(&pe_v1, &cg_v1, &rtti_v1, &lib_v1, &cm);
    assert!(report.passed);

    let header = generate_cpp_guard_header(&cm, &report, "callscope::fixture_guards");

    // Structural checks.
    assert!(header.contains("#pragma once"));
    assert!(header.contains("namespace callscope::fixture_guards {"));
    assert!(header.contains("enum class RefuseStep : std::uint32_t"));
    assert!(header.contains("struct ClassContract"));
    assert!(header.contains("struct VtableSlotContract"));
    assert!(header.contains("struct FunctionContract"));
    assert!(header.contains("kVerificationDescriptor"));
    assert!(header.contains("\"Derived\""));
    assert!(header.contains("\"LeafDerived\""));
    assert!(header.contains("\"hook_clean_frame\""));
    assert!(header.contains("1013ULL"));
    assert!(header.contains("1017ULL"));
    assert!(header.contains("-16LL"));

    // Strict clean-room / D-PIP-34 leak audit:
    // ZERO hex literals, ZERO `.dll+` / `.exe+`, ZERO raw RVAs (even for explicit-RVA contracts!),
    // ZERO raw byte sequences, ZERO quoted assembly!
    assert!(
        !header.contains("0x") && !header.contains("0X"),
        "generated C++ header must contain zero hex literals"
    );
    assert!(
        !header.contains(".dll+") && !header.contains(".exe+"),
        "generated C++ header must contain zero module+offset references"
    );
    for forbidden_rva in [
        export_rva(&manifest["v1"], "hook_clean_frame"),
        internal_rva(&manifest["v1"], "Derived::render"),
        export_rva(&manifest["v1"], "make_derived"),
        export_rva(&manifest["v1"], "make_leaf"),
        lib_v1.rva_for_id(1016).unwrap(),
        lib_v1.rva_for_id(1017).unwrap(),
        lib_v1.rva_for_id(1018).unwrap(),
        lib_v1.rva_for_id(1019).unwrap(),
        lib_v1.rva_for_id(1020).unwrap(),
    ] {
        let dec = forbidden_rva.to_string();
        assert!(
            !header.contains(&dec),
            "generated C++ header leaked raw decimal RVA {dec}"
        );
    }
    for forbidden_asm in ["push rbx", "sub rsp", "lea rax", "add rcx", "jmp ", "mov r"] {
        assert!(
            !header.to_ascii_lowercase().contains(forbidden_asm),
            "generated C++ header leaked assembly fragment `{forbidden_asm}`"
        );
    }

    // Syntax + pedantic compile check using g++ or clang++ (-std=c++17 -Wall -Wextra -Wpedantic -Werror).
    let compiler = ["g++", "clang++"]
        .into_iter()
        .find(|bin| Command::new(bin).arg("--version").output().is_ok());

    if let Some(cxx) = compiler {
        let tmp_dir = std::env::temp_dir().join(format!(
            "callscope_addrlib_cpp_test_{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&tmp_dir).expect("create temp dir");
        let hdr_path = tmp_dir.join("fixture_guards.hpp");
        let cpp_path = tmp_dir.join("check_guards.cpp");
        std::fs::write(&hdr_path, &header).expect("write generated header");

        let test_cpp = r#"
#include "fixture_guards.hpp"

using namespace callscope::fixture_guards;

static_assert(kVerificationDescriptor.offline_all_passed);
static_assert(kVerificationDescriptor.function_contract_count == 2);
static_assert(kVerificationDescriptor.class_contract_count == 5);
static_assert(kVerificationDescriptor.vtable_slot_contract_count == 7);
static_assert(kFunctionContracts[0].id == 1013ULL);
static_assert(kFunctionContracts[0].has_id);
static_assert(!kFunctionContracts[1].has_id);
static_assert(kFunctionContracts[1].id == 0ULL);
static_assert(kClassContracts[1].vtable_id == 1017ULL);
static_assert(kClassContracts[2].subobject_offset == 16U);
static_assert(RefuseStepName(RefuseStep::Ok) == "Ok");
static_assert(RefuseStepName(RefuseStep::SubobjectOffsetMismatch) == "SubobjectOffsetMismatch");

int main() {
    const auto ok_res = VerifyAllContractIds([](std::uint64_t id) noexcept {
        return id >= 1001ULL && id <= 1020ULL;
    });
    if (!ok_res.ok()) {
        return 1;
    }
    const auto fail_res = VerifyAllContractIds([](std::uint64_t id) noexcept {
        return id != 1017ULL;
    });
    if (fail_res.step != RefuseStep::IdNotFound || fail_res.contract_name != "Derived") {
        return 2;
    }
    return 0;
}
"#;
        std::fs::write(&cpp_path, test_cpp).expect("write check_guards.cpp");

        let bin_path = tmp_dir.join("check_guards_bin");
        let compile = Command::new(cxx)
            .args([
                "-std=c++17",
                "-Wall",
                "-Wextra",
                "-Wpedantic",
                "-Werror",
                "-I",
                tmp_dir.to_str().unwrap(),
                cpp_path.to_str().unwrap(),
                "-o",
                bin_path.to_str().unwrap(),
            ])
            .output()
            .expect("invoke C++17 compiler");

        let run_ok = if compile.status.success() {
            Command::new(&bin_path)
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        } else {
            false
        };

        let _ = std::fs::remove_dir_all(&tmp_dir);

        assert!(
            compile.status.success(),
            "generated C++17 header failed to compile with {cxx}:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&compile.stdout),
            String::from_utf8_lossy(&compile.stderr),
        );
        assert!(run_ok, "compiled C++17 guard verification test returned non-zero");
    }
}

#[test]
fn validate_invalid_sections_and_additional_contract_refusals_and_refused_cpp_header() {
    let manifest = load_manifest();
    let (pe_v1, cg_v1, rtti_v1) = load_fixture(&manifest, "v1");
    let v5_path = workspace_root().join(manifest["versionlib"]["v5_path"].as_str().unwrap());
    let lib_v1 = AddrLib::open(&v5_path).expect("open valid v1 versionlib");

    // 1. Validate InvalidSection cases: PE header RVA (0x40) and discardable `.reloc` section RVA.
    let reloc_sec = pe_v1
        .section_by_name(".reloc")
        .expect("fixture_v1.dll must have .reloc section");
    let mut bad_sec_entries = BTreeMap::new();
    bad_sec_entries.insert(3001, 0x40); // PE header (no section)
    bad_sec_entries.insert(3002, reloc_sec.virtual_address); // discardable .reloc section
    let bad_sec_lib = AddrLib::from_entries(
        AddrLibFormat::V5,
        [1, 0, 0, 0],
        "fixture_v1.dll",
        8,
        bad_sec_entries,
    );
    let val_rep = validate_addrlib(&pe_v1, &cg_v1, &rtti_v1, &bad_sec_lib);
    assert!(!val_rep.is_valid());
    assert_eq!(val_rep.error_count, 2);
    assert_eq!(val_rep.entry(3001).unwrap().kind, IdKind::InvalidSection);
    assert_eq!(val_rep.entry(3002).unwrap().kind, IdKind::InvalidSection);
    assert_eq!(val_rep.count_of(IdKind::InvalidSection), 2);

    // 2. Remaining RefuseStep variants: MissingTargetSpecifier, IdRvaMismatch,
    //    HookStrategyNotApplicable, VtableMembershipMismatch, RttiClassNotFound,
    //    VtableClassMismatch, InsufficientVtableSlots, SlotOutOfBounds, SlotPureMismatch.
    let mut edge_cm = ContractManifest {
        name: "refusal_coverage".into(),
        module_name: Some("fixture_v1.dll".into()),
        ..ContractManifest::default()
    };
    edge_cm.functions.push(FunctionContract {
        label: "missing_spec".into(),
        ..FunctionContract::default()
    });
    edge_cm.functions.push(FunctionContract {
        label: "id_rva_mismatch".into(),
        id: Some(1001),
        rva: Some(0x1234),
        ..FunctionContract::default()
    });
    edge_cm.functions.push(FunctionContract {
        label: "vtable_swap_on_non_virtual".into(),
        id: Some(1001), // entry_alpha is not virtual
        require_hook_strategy: Some(StrategyKind::VtableSwap),
        ..FunctionContract::default()
    });
    edge_cm.functions.push(FunctionContract {
        label: "wrong_vtable_class".into(),
        id: Some(1001),
        expected_vtable_class: Some("Derived".into()),
        ..FunctionContract::default()
    });
    edge_cm.classes.push(ClassContract {
        class_name: "NonExistentClass".into(),
        ..ClassContract::default()
    });
    edge_cm.classes.push(ClassContract {
        class_name: "BaseA".into(),
        vtable_id: Some(1017), // points to Derived vtable, not BaseA!
        subobject_offset: 0,
        ..ClassContract::default()
    });
    edge_cm.classes.push(ClassContract {
        class_name: "BaseA".into(),
        vtable_id: Some(1016),
        subobject_offset: 0,
        min_slots: 99,
        ..ClassContract::default()
    });
    edge_cm.classes.push(ClassContract {
        class_name: "BaseA".into(),
        vtable_id: Some(1016),
        subobject_offset: 0,
        slot_checks: vec![SlotExpectation {
            slot_index: 42,
            label: "oob_slot".into(),
            ..SlotExpectation::default()
        }],
        ..ClassContract::default()
    });
    edge_cm.classes.push(ClassContract {
        class_name: "BaseA".into(),
        vtable_id: Some(1016),
        subobject_offset: 0,
        slot_checks: vec![SlotExpectation {
            slot_index: 4, // _purecall
            label: "pure_as_concrete".into(),
            expect_pure_stub: Some(false),
            ..SlotExpectation::default()
        }],
        ..ClassContract::default()
    });

    let edge_rep = verify_contracts(&pe_v1, &cg_v1, &rtti_v1, &lib_v1, &edge_cm);
    assert!(!edge_rep.passed);
    assert_eq!(
        edge_rep.function_result("missing_spec").unwrap().first_refusal,
        Some(RefuseStep::MissingTargetSpecifier)
    );
    assert_eq!(
        edge_rep.function_result("id_rva_mismatch").unwrap().first_refusal,
        Some(RefuseStep::IdRvaMismatch)
    );
    assert_eq!(
        edge_rep
            .function_result("vtable_swap_on_non_virtual")
            .unwrap()
            .first_refusal,
        Some(RefuseStep::HookStrategyNotApplicable)
    );
    assert_eq!(
        edge_rep
            .function_result("wrong_vtable_class")
            .unwrap()
            .first_refusal,
        Some(RefuseStep::VtableMembershipMismatch)
    );
    assert_eq!(
        edge_rep.class_results[0].first_refusal,
        Some(RefuseStep::RttiClassNotFound)
    );
    assert_eq!(
        edge_rep.class_results[1].first_refusal,
        Some(RefuseStep::VtableClassMismatch)
    );
    assert_eq!(
        edge_rep.class_results[2].first_refusal,
        Some(RefuseStep::InsufficientVtableSlots)
    );
    assert_eq!(
        edge_rep.class_results[3].first_refusal,
        Some(RefuseStep::SlotOutOfBounds)
    );
    assert_eq!(
        edge_rep.class_results[4].first_refusal,
        Some(RefuseStep::SlotPureMismatch)
    );

    // 3. Emit a C++17 guard header for a REFUSED manifest and confirm it stays leak-free
    //    AND refuses fail-closed at runtime even if all IDs resolve!
    let mut refused_cm = ContractManifest {
        name: "refused_suite".into(),
        module_name: Some("fixture_v1.dll".into()),
        ..ContractManifest::default()
    };
    refused_cm.classes.push(ClassContract {
        class_name: "Derived".into(),
        vtable_id: Some(1017),
        subobject_offset: 16, // mismatch!
        ..ClassContract::default()
    });
    let refused_rep = verify_contracts(&pe_v1, &cg_v1, &rtti_v1, &lib_v1, &refused_cm);
    assert!(!refused_rep.passed);
    let refused_hdr = generate_cpp_guard_header(&refused_cm, &refused_rep, "refused_ns");
    assert!(!refused_hdr.contains("0x") && !refused_hdr.contains("0X"));
    assert!(refused_hdr.contains("RefuseStep::SubobjectOffsetMismatch"));

    if let Some(cxx) = ["g++", "clang++"]
        .into_iter()
        .find(|bin| Command::new(bin).arg("--version").output().is_ok())
    {
        let tmp_dir = std::env::temp_dir().join(format!(
            "callscope_addrlib_refused_cpp_test_{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&tmp_dir).expect("create temp dir");
        let hdr_path = tmp_dir.join("refused_guards.hpp");
        let cpp_path = tmp_dir.join("check_refused.cpp");
        let bin_path = tmp_dir.join("check_refused_bin");
        std::fs::write(&hdr_path, &refused_hdr).expect("write refused header");
        std::fs::write(
            &cpp_path,
            r#"
#include "refused_guards.hpp"

using namespace refused_ns;

static_assert(!kVerificationDescriptor.offline_all_passed);
static_assert(!kClassContracts[0].offline_verified);
static_assert(kClassContracts[0].offline_refusal == RefuseStep::SubobjectOffsetMismatch);

int main() {
    const auto res = VerifyAllContractIds([](std::uint64_t) noexcept { return true; });
    return (res.step == RefuseStep::SubobjectOffsetMismatch && res.contract_name == "Derived") ? 0 : 1;
}
"#,
        )
        .expect("write check_refused.cpp");

        let compile = Command::new(cxx)
            .args([
                "-std=c++17",
                "-Wall",
                "-Wextra",
                "-Wpedantic",
                "-Werror",
                "-I",
                tmp_dir.to_str().unwrap(),
                cpp_path.to_str().unwrap(),
                "-o",
                bin_path.to_str().unwrap(),
            ])
            .output()
            .expect("invoke C++17 compiler");
        let run_ok = compile.status.success()
            && Command::new(&bin_path)
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
        let _ = std::fs::remove_dir_all(&tmp_dir);
        assert!(compile.status.success(), "refused C++17 header compile failed");
        assert!(run_ok, "refused C++17 header must fail closed at runtime");
    }
}

#[test]
fn adjustor_delta_zero_matches_none_and_rejects_nonzero() {
    let root = workspace_root();
    let pe_v1 = Pe64::open(root.join("fixtures/build/fixture_v1.dll")).expect("fixture_v1.dll");
    let cg_v1 = CallGraph::build(&pe_v1);
    let rtti_v1 = RttiIndex::scan(&pe_v1, &cg_v1);
    let lib_v1 =
        AddrLib::open(root.join("fixtures/build/fixture_v1.versionlib.bin")).expect("versionlib");

    // 1. Primary vtable slot with no adjustor (`adjustor_delta == None`) MUST pass `Some(0)`.
    let primary_vt = rtti_v1
        .vtables
        .iter()
        .find(|v| v.class_name == "Derived" && v.is_primary)
        .expect("Derived primary vtable");
    let none_slot = primary_vt
        .slots
        .iter()
        .find(|s| s.adjustor_delta.is_none())
        .expect("primary slot with no adjustor");
    let ok_manifest = ContractManifest {
        name: "adj_zero_ok".into(),
        module_name: Some("fixture_v1.dll".into()),
        classes: vec![ClassContract {
            class_name: "Derived".into(),
            vtable_rva: Some(primary_vt.vtable_rva),
            subobject_offset: primary_vt.subobject_offset,
            slot_checks: vec![SlotExpectation {
                slot_index: none_slot.index,
                label: "no_adjustor".into(),
                expect_adjustor_delta: Some(0),
                require_function_entry: false,
                ..SlotExpectation::default()
            }],
            ..ClassContract::default()
        }],
        ..ContractManifest::default()
    };
    let ok_rep = verify_contracts(&pe_v1, &cg_v1, &rtti_v1, &lib_v1, &ok_manifest);
    assert!(ok_rep.passed, "None adjustor must satisfy Some(0): {ok_rep:?}");

    // 2. Secondary MI vtable slot with non-zero adjustor MUST fail `Some(0)`.
    let sec_vt = rtti_v1
        .vtables
        .iter()
        .find(|v| v.class_name == "Derived" && !v.is_primary)
        .expect("Derived secondary vtable");
    let adj_slot = sec_vt
        .slots
        .iter()
        .find(|s| s.adjustor_delta.is_some_and(|d| d != 0))
        .expect("secondary slot with non-zero adjustor");
    let fail_manifest = ContractManifest {
        name: "adj_zero_fail".into(),
        module_name: Some("fixture_v1.dll".into()),
        classes: vec![ClassContract {
            class_name: "Derived".into(),
            vtable_rva: Some(sec_vt.vtable_rva),
            subobject_offset: sec_vt.subobject_offset,
            slot_checks: vec![SlotExpectation {
                slot_index: adj_slot.index,
                label: "nonzero_adjustor".into(),
                expect_adjustor_delta: Some(0),
                require_function_entry: false,
                ..SlotExpectation::default()
            }],
            ..ClassContract::default()
        }],
        ..ContractManifest::default()
    };
    let fail_rep = verify_contracts(&pe_v1, &cg_v1, &rtti_v1, &lib_v1, &fail_manifest);
    assert!(!fail_rep.passed);
    assert_eq!(
        fail_rep.class_results[0].first_refusal,
        Some(RefuseStep::SlotAdjustorMismatch)
    );
}

