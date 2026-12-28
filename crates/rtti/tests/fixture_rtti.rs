//! Real-binary integration tests for `crates/rtti` against the deterministic Win64 PE32+
//! fixtures (`fixtures/build/fixture_v1.dll`, `fixture_v2.dll`, `synthetic_host.dll`,
//! and `fixture_manifest.json`).

use std::path::PathBuf;

use graph::CallGraph;
use pe64::Pe64;
use rtti::{decode_this_adjustor, extract_papyrus_natives, RttiIndex, VcallConfidence};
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
    assert!(
        path.exists(),
        "missing {} — run `python3 fixtures/build_fixtures.py` before running integration tests (or run `cargo test --workspace --lib` for fixture-free unit tests)",
        path.display()
    );
    let text = std::fs::read_to_string(&path).expect("read fixture_manifest.json");
    serde_json::from_str(&text).expect("parse fixture_manifest.json")
}

fn scan_fixture(manifest: &Value, key: &str) -> (Pe64, CallGraph, RttiIndex) {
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

fn verify_fixture_version(
    manifest: &Value,
    key: &str,
    compute_slot: usize,
    primary_slot_count: usize,
    expected_slot_wide_vcalls: usize,
) {
    let entry = &manifest[key];
    let (pe, _cg, rtti) = scan_fixture(manifest, key);

    // 1. Exact class recovery: all 4 classes (`BaseA`, `BaseB`, `Derived`, `LeafDerived`).
    assert_eq!(rtti.classes.len(), 4, "{key}: expected exactly 4 RTTI classes");
    assert_eq!(rtti.vtables.len(), 6, "{key}: expected 6 vtables (4 primary + 2 secondary)");

    let expected_classes = entry["classes"].as_object().unwrap();
    for (cls_name, expected) in expected_classes {
        let cls = rtti
            .class_by_name(cls_name)
            .unwrap_or_else(|| panic!("{key}: missing class {cls_name}"));
        let mangled = expected["mangled_name"].as_str().unwrap();
        assert_eq!(cls.mangled_name, mangled);
        assert_eq!(cls.demangled_name, *cls_name);
        // Lookup by raw mangled name also works.
        assert_eq!(rtti.class_by_name(mangled), Some(cls));

        assert_eq!(
            cls.type_descriptor_rva,
            expected["type_descriptor_rva"].as_u64().unwrap() as u32,
            "{key}: {cls_name} type_descriptor_rva"
        );
        assert_eq!(
            cls.hierarchy_rva,
            expected["hierarchy_rva"].as_u64().unwrap() as u32,
            "{key}: {cls_name} hierarchy_rva"
        );
        assert_eq!(
            cls.attributes,
            expected["hierarchy_attributes"].as_u64().unwrap() as u32,
            "{key}: {cls_name} hierarchy_attributes"
        );

        // Exact RTTIBaseClassArray recovery (mdisp, pdisp, vdisp, num_contained_bases, attributes).
        let exp_bases = expected["bases"].as_array().unwrap();
        assert_eq!(cls.bases.len(), exp_bases.len(), "{key}: {cls_name} bases len");
        for (actual_b, exp_b) in cls.bases.iter().zip(exp_bases.iter()) {
            assert_eq!(actual_b.mangled_name, exp_b["mangled_name"].as_str().unwrap());
            assert_eq!(actual_b.num_contained_bases, exp_b["num_contained_bases"].as_u64().unwrap() as u32);
            assert_eq!(actual_b.pmd.mdisp, exp_b["mdisp"].as_i64().unwrap() as i32);
            assert_eq!(actual_b.pmd.pdisp, exp_b["pdisp"].as_i64().unwrap() as i32);
            assert_eq!(actual_b.pmd.vdisp, exp_b["vdisp"].as_i64().unwrap() as i32);
            assert_eq!(actual_b.attributes, exp_b["attributes"].as_u64().unwrap() as u32);
        }

        // Exact vtable RVAs, COL RVAs, subobject offsets, and raw slot pointers.
        let exp_vtables = expected["vtables"].as_array().unwrap();
        assert_eq!(cls.vtables.len(), exp_vtables.len(), "{key}: {cls_name} vtable count");
        for (actual_vt, exp_vt) in cls.vtables.iter().zip(exp_vtables.iter()) {
            let exp_vt_rva = exp_vt["vtable_rva"].as_u64().unwrap() as u32;
            let exp_col_rva = exp_vt["col_rva"].as_u64().unwrap() as u32;
            let exp_off = exp_vt["subobject_offset"].as_u64().unwrap() as u32;
            let exp_slots: Vec<u32> = exp_vt["slots"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_u64().unwrap() as u32)
                .collect();

            assert_eq!(actual_vt.vtable_rva, exp_vt_rva, "{key}: {cls_name} vtable_rva");
            assert_eq!(actual_vt.col_rva, exp_col_rva, "{key}: {cls_name} col_rva");
            assert_eq!(actual_vt.subobject_offset, exp_off, "{key}: {cls_name} subobject_offset");
            assert_eq!(actual_vt.is_primary, exp_off == 0);
            if exp_off == 16 {
                assert_eq!(actual_vt.base_subobject.as_deref(), Some("BaseB"));
            }

            let actual_slot_rvas: Vec<u32> = actual_vt.slots.iter().map(|s| s.func_rva).collect();
            assert_eq!(
                actual_slot_rvas, exp_slots,
                "{key}: {cls_name} offset {exp_off} slot pointers"
            );

            // O(1) index lookups by vtable_rva and col_rva match.
            assert_eq!(rtti.vtable_at(exp_vt_rva), Some(actual_vt));
            assert_eq!(rtti.vtable_for_col(exp_col_rva), Some(actual_vt));
        }

        // Exact adjustor thunk decoding check against manifest `adjustor_thunks`.
        for exp_thunk in expected["adjustor_thunks"].as_array().unwrap() {
            let thunk_rva = exp_thunk["thunk_rva"].as_u64().unwrap() as u32;
            let target_rva = exp_thunk["target_rva"].as_u64().unwrap() as u32;
            let disp = exp_thunk["displacement"].as_i64().unwrap();

            let decoded = decode_this_adjustor(&pe, thunk_rva)
                .unwrap_or_else(|| panic!("{key}: failed to decode adjustor at 0x{thunk_rva:x}"));
            assert_eq!(decoded.thunk_rva, thunk_rva);
            assert_eq!(decoded.delta, disp);
            assert_eq!(decoded.target_rva, target_rva);

            let sec_vt = cls.vtable_at_offset(16).expect("secondary vtable at offset 16");
            let slot0 = sec_vt.slot(0).expect("secondary slot 0");
            assert_eq!(slot0.func_rva, thunk_rva);
            assert_eq!(slot0.adjustor_delta, Some(disp));
            assert_eq!(slot0.resolved_target_rva, target_rva);
            assert!(!slot0.is_pure_stub);
        }
    }

    // 2. Inheritance DAG (`direct_bases` and `derived_classes`).
    let base_a = rtti.class_by_name("BaseA").unwrap();
    let base_b = rtti.class_by_name("BaseB").unwrap();
    let derived = rtti.class_by_name("Derived").unwrap();
    let leaf = rtti.class_by_name("LeafDerived").unwrap();

    assert!(base_a.direct_bases.is_empty());
    assert!(base_b.direct_bases.is_empty());
    assert_eq!(derived.direct_bases, vec!["BaseA", "BaseB"]);
    assert_eq!(leaf.direct_bases, vec!["Derived"]);
    assert!(derived.has_multiple_inheritance());
    assert!(leaf.has_multiple_inheritance());
    assert!(!base_a.has_multiple_inheritance());

    assert_eq!(base_a.derived_classes, vec!["Derived", "LeafDerived"]);
    assert_eq!(base_b.derived_classes, vec!["Derived", "LeafDerived"]);
    assert_eq!(derived.derived_classes, vec!["LeafDerived"]);
    assert!(leaf.derived_classes.is_empty());

    assert_eq!(
        rtti.direct_derived_of("BaseA")
            .iter()
            .map(|c| c.demangled_name.as_str())
            .collect::<Vec<_>>(),
        vec!["Derived"]
    );

    // 3. Slot counts & shared `_purecall` pure-virtual stub detection.
    let base_a_vt = base_a.primary_vtable().unwrap();
    assert_eq!(base_a_vt.len(), primary_slot_count);
    let pure_rva = internal_rva(entry, "_purecall");
    for (idx, slot) in base_a_vt.slots.iter().enumerate() {
        let expect_pure = idx >= primary_slot_count - 2;
        assert_eq!(
            slot.is_pure_stub, expect_pure,
            "{key}: BaseA slot {idx} is_pure_stub mismatch"
        );
        if expect_pure {
            assert_eq!(slot.func_rva, pure_rva);
        }
    }
    // Derived & LeafDerived override pure virtuals -> zero pure stubs in their vtables.
    for vt in derived.vtables.iter().chain(leaf.vtables.iter()) {
        assert!(
            vt.slots.iter().all(|s| !s.is_pure_stub),
            "{key}: concrete class {} should have no pure stubs",
            vt.class_name
        );
    }

    // 4. Constructor mapping (`make_derived`, `make_leaf`, `BaseA::BaseA`, `BaseB::BaseB`).
    let make_derived_rva = export_rva(entry, "make_derived");
    let make_leaf_rva = export_rva(entry, "make_leaf");
    let base_a_ctor_rva = internal_rva(entry, "BaseA::BaseA");
    let base_b_ctor_rva = internal_rva(entry, "BaseB::BaseB");

    assert_eq!(rtti.ctors_of("BaseA"), vec![base_a_ctor_rva]);
    assert_eq!(rtti.ctors_of("BaseB"), vec![base_b_ctor_rva]);
    assert_eq!(rtti.ctors_of("Derived"), vec![make_derived_rva]);
    assert_eq!(rtti.ctors_of("LeafDerived"), vec![make_leaf_rva]);
    assert_eq!(
        rtti.classes_for_ctor(make_leaf_rva)
            .iter()
            .map(|c| c.demangled_name.as_str())
            .collect::<Vec<_>>(),
        vec!["LeafDerived"]
    );

    // 5. `vtables_containing_func` (CRITICAL for `hookaudit`):
    //    `Derived::render` appears in BOTH Derived primary vtable (offset 0) AND Derived secondary
    //    vtable (offset 16, via `-16` adjusting thunk)! Same for `LeafDerived::render`!
    let derived_render = internal_rva(entry, "Derived::render");
    let derived_render_thunk = internal_rva(entry, "Derived::render_thunk_BaseB");
    let derived_render_refs = rtti.vtables_containing_func(derived_render);
    assert_eq!(
        derived_render_refs.len(),
        2,
        "{key}: Derived::render must appear in primary and secondary vtables"
    );
    assert_eq!(derived_render_refs[0].class_name, "Derived");
    assert_eq!(derived_render_refs[0].subobject_offset, 0);
    assert_eq!(derived_render_refs[0].slot_index, compute_slot + 1);
    assert!(!derived_render_refs[0].via_adjustor);
    assert_eq!(derived_render_refs[0].adjustor_delta, None);
    assert_eq!(derived_render_refs[0].func_rva, derived_render);

    assert_eq!(derived_render_refs[1].class_name, "Derived");
    assert_eq!(derived_render_refs[1].subobject_offset, 16);
    assert_eq!(derived_render_refs[1].slot_index, 0);
    assert!(derived_render_refs[1].via_adjustor);
    assert_eq!(derived_render_refs[1].adjustor_delta, Some(-16));
    assert_eq!(derived_render_refs[1].func_rva, derived_render_thunk);
    assert_eq!(derived_render_refs[1].resolved_target_rva, derived_render);

    // Querying by the thunk RVA itself also locates the secondary vtable slot.
    let thunk_refs = rtti.vtables_containing_func(derived_render_thunk);
    assert_eq!(thunk_refs.len(), 1);
    assert_eq!(thunk_refs[0].subobject_offset, 16);
    assert_eq!(thunk_refs[0].resolved_target_rva, derived_render);

    let leaf_render = internal_rva(entry, "LeafDerived::render");
    let leaf_render_thunk = internal_rva(entry, "LeafDerived::render_thunk_BaseB");
    let leaf_render_refs = rtti.vtables_containing_func(leaf_render);
    assert_eq!(leaf_render_refs.len(), 2);
    assert_eq!(leaf_render_refs[0].subobject_offset, 0);
    assert!(!leaf_render_refs[0].via_adjustor);
    assert_eq!(leaf_render_refs[1].subobject_offset, 16);
    assert!(leaf_render_refs[1].via_adjustor);
    assert_eq!(leaf_render_refs[1].adjustor_delta, Some(-16));
    assert_eq!(leaf_render_refs[1].func_rva, leaf_render_thunk);

    // Inherited method `Derived::tick` appears in BOTH Derived and LeafDerived primary vtables.
    let derived_tick = internal_rva(entry, "Derived::tick");
    let tick_refs = rtti.vtables_containing_func(derived_tick);
    assert_eq!(tick_refs.len(), 2);
    assert_eq!(tick_refs[0].class_name, "Derived");
    assert_eq!(tick_refs[1].class_name, "LeafDerived");

    // 6. Per-slot Override Matrix (`overrides_for_slot`):
    //    6a) `BaseA::compute` (slot 2 in v1, slot 3 in v2): overridden by Derived AND LeafDerived.
    let compute_ovr = rtti.overrides_for_slot("BaseA", 0, compute_slot);
    assert_eq!(compute_ovr.len(), 3);
    assert_eq!(compute_ovr[0].class_name, "BaseA");
    assert!(compute_ovr[0].is_base && !compute_ovr[0].is_override);
    assert_eq!(compute_ovr[0].resolved_target_rva, internal_rva(entry, "BaseA::compute"));

    assert_eq!(compute_ovr[1].class_name, "Derived");
    assert!(!compute_ovr[1].is_base && compute_ovr[1].is_override);
    assert_eq!(compute_ovr[1].inherited_from, None);
    assert_eq!(compute_ovr[1].resolved_target_rva, internal_rva(entry, "Derived::compute"));

    assert_eq!(compute_ovr[2].class_name, "LeafDerived");
    assert!(!compute_ovr[2].is_base && compute_ovr[2].is_override);
    assert_eq!(compute_ovr[2].inherited_from, None);
    assert_eq!(compute_ovr[2].resolved_target_rva, internal_rva(entry, "LeafDerived::compute"));

    //    6b) `BaseA::tick` (slot 0): Derived overrides BaseA; LeafDerived inherits from Derived.
    let tick_ovr = rtti.overrides_for_slot("BaseA", 0, 0);
    assert_eq!(tick_ovr.len(), 3);
    assert!(tick_ovr[0].is_base);
    assert!(tick_ovr[1].is_override);
    assert!(!tick_ovr[2].is_override);
    assert_eq!(tick_ovr[2].inherited_from.as_deref(), Some("Derived"));
    assert_eq!(tick_ovr[2].resolved_target_rva, derived_tick);

    //    6c) `BaseB::render` (secondary base at mdisp=16 in Derived & LeafDerived):
    //        thunks mapped cleanly back to primary `Derived::render` and `LeafDerived::render`!
    let base_b_render_ovr = rtti.overrides_for_slot("BaseB", 0, 0);
    assert_eq!(base_b_render_ovr.len(), 3);
    assert_eq!(base_b_render_ovr[0].class_name, "BaseB");
    assert_eq!(base_b_render_ovr[0].subobject_offset, 0);
    assert_eq!(base_b_render_ovr[0].resolved_target_rva, internal_rva(entry, "BaseB::render"));
    assert_eq!(base_b_render_ovr[0].adjustor_delta, None);

    assert_eq!(base_b_render_ovr[1].class_name, "Derived");
    assert_eq!(base_b_render_ovr[1].subobject_offset, 16);
    assert!(base_b_render_ovr[1].is_override);
    assert_eq!(base_b_render_ovr[1].func_rva, derived_render_thunk);
    assert_eq!(base_b_render_ovr[1].resolved_target_rva, derived_render);
    assert_eq!(base_b_render_ovr[1].adjustor_delta, Some(-16));

    assert_eq!(base_b_render_ovr[2].class_name, "LeafDerived");
    assert_eq!(base_b_render_ovr[2].subobject_offset, 16);
    assert!(base_b_render_ovr[2].is_override);
    assert_eq!(base_b_render_ovr[2].func_rva, leaf_render_thunk);
    assert_eq!(base_b_render_ovr[2].resolved_target_rva, leaf_render);
    assert_eq!(base_b_render_ovr[2].adjustor_delta, Some(-16));

    //    6d) Pure virtual slot (`pure_step`): BaseA is pure stub, Derived overrides, LeafDerived inherits.
    let pure_ovr = rtti.overrides_for_slot("BaseA", 0, primary_slot_count - 2);
    assert_eq!(pure_ovr.len(), 3);
    assert!(pure_ovr[0].is_pure_stub);
    assert!(!pure_ovr[1].is_pure_stub && pure_ovr[1].is_override);
    assert!(!pure_ovr[2].is_pure_stub && !pure_ovr[2].is_override);
    assert_eq!(pure_ovr[2].inherited_from.as_deref(), Some("Derived"));

    // 7. Virtual Call Resolution (`dispatch_all` and `dispatch_local_leaf`).
    let dispatch_all_rva = export_rva(entry, "dispatch_all");
    let dispatch_all_vcalls = rtti.vcalls_in_func(dispatch_all_rva);
    let exp_dispatch_vcalls = entry["dispatch_vcalls"].as_array().unwrap();
    assert_eq!(
        dispatch_all_vcalls.len(),
        exp_dispatch_vcalls.len(),
        "{key}: dispatch_all vcall resolution count"
    );

    // Every site in `dispatch_all` is `SlotWide` (opaque BaseA* & BaseB* params).
    for vc in &dispatch_all_vcalls {
        assert_eq!(vc.confidence, VcallConfidence::SlotWide);
        assert!(vc.narrowed_class.is_none());
        assert!(!vc.candidates.is_empty());
    }

    // `dispatch_all` compute callsite (`compute_slot * 8`) resolves to BaseA/Derived/LeafDerived::compute.
    let compute_off = (compute_slot as u32) * 8;
    let compute_vc = dispatch_all_vcalls
        .iter()
        .find(|vc| vc.slot_offset == compute_off)
        .expect("dispatch_all compute vcall");
    let mut exp_compute_targets = vec![
        internal_rva(entry, "BaseA::compute"),
        internal_rva(entry, "Derived::compute"),
        internal_rva(entry, "LeafDerived::compute"),
    ];
    exp_compute_targets.sort_unstable();
    assert_eq!(compute_vc.distinct_target_rvas(), exp_compute_targets);

    // `dispatch_all` slot-0 callsites include BOTH primary `tick` AND secondary-base `render`
    // (mapped through adjustor thunks to `Derived::render` and `LeafDerived::render`!).
    let slot0_vc = dispatch_all_vcalls
        .iter()
        .find(|vc| vc.slot_offset == 0)
        .expect("dispatch_all slot 0 vcall");
    let slot0_targets = slot0_vc.distinct_target_rvas();
    assert!(slot0_targets.contains(&derived_tick));
    assert!(slot0_targets.contains(&derived_render));
    assert!(slot0_targets.contains(&leaf_render));

    // `dispatch_local_leaf`: calls `make_leaf` -> virtual `compute` & virtual `tick`.
    // MUST narrow cleanly to `LeafDerived` with `ExactLocal` confidence!
    let dispatch_leaf_rva = export_rva(entry, "dispatch_local_leaf");
    let leaf_vcalls = rtti.vcalls_in_func(dispatch_leaf_rva);
    assert_eq!(
        leaf_vcalls.len(),
        2,
        "{key}: dispatch_local_leaf must have 2 resolved vcalls (compute + tick)"
    );

    let leaf_compute_vc = leaf_vcalls
        .iter()
        .find(|vc| vc.slot_offset == compute_off)
        .expect("dispatch_local_leaf compute vcall");
    assert_eq!(leaf_compute_vc.confidence, VcallConfidence::ExactLocal);
    assert_eq!(leaf_compute_vc.narrowed_class.as_deref(), Some("LeafDerived"));
    assert_eq!(leaf_compute_vc.candidates.len(), 1);
    assert_eq!(leaf_compute_vc.candidates[0].class_name, "LeafDerived");
    assert_eq!(leaf_compute_vc.candidates[0].subobject_offset, 0);
    assert_eq!(
        leaf_compute_vc.candidates[0].resolved_target_rva,
        internal_rva(entry, "LeafDerived::compute")
    );

    let leaf_tick_vc = leaf_vcalls
        .iter()
        .find(|vc| vc.slot_offset == 0)
        .expect("dispatch_local_leaf tick vcall");
    assert_eq!(leaf_tick_vc.confidence, VcallConfidence::ExactLocal);
    assert_eq!(leaf_tick_vc.narrowed_class.as_deref(), Some("LeafDerived"));
    assert_eq!(leaf_tick_vc.candidates.len(), 1);
    assert_eq!(leaf_tick_vc.candidates[0].class_name, "LeafDerived");
    assert_eq!(leaf_tick_vc.candidates[0].subobject_offset, 0);
    assert_eq!(leaf_tick_vc.candidates[0].resolved_target_rva, derived_tick);

    // `vcalls_for_slot` includes both `dispatch_all` and `dispatch_local_leaf` for `compute_off`.
    let slot_vcalls = rtti.vcalls_for_slot(compute_off);
    assert!(slot_vcalls.iter().any(|v| v.caller_rva == dispatch_all_rva));
    assert!(slot_vcalls.iter().any(|v| v.caller_rva == dispatch_leaf_rva));

    // 8. Summary & JSON round-trip check.
    let summary = rtti.summary();
    assert_eq!(summary.class_count, 4);
    assert_eq!(summary.vtable_count, 6);
    assert_eq!(summary.primary_vtable_count, 4);
    assert_eq!(summary.secondary_vtable_count, 2);
    assert_eq!(summary.pure_stub_slot_count, 2);
    assert_eq!(summary.adjustor_thunk_slot_count, 2);
    assert_eq!(summary.mi_class_count, 2);
    assert_eq!(summary.ctor_count, 4);
    assert_eq!(summary.exact_local_vcall_count, 2);
    assert_eq!(summary.slot_wide_vcall_count, expected_slot_wide_vcalls);

    if key == "v2" {
        let tel_rva = export_rva(entry, "v2_call_telemetry");
        let tel_vcalls = rtti.vcalls_in_func(tel_rva);
        assert_eq!(tel_vcalls.len(), 1, "v2_call_telemetry must have 1 recovered vcall");
        let tvc = &tel_vcalls[0];
        assert_eq!(tvc.confidence, VcallConfidence::SlotWide);
        assert!(tvc.is_tail);
        assert_eq!(tvc.slot_offset, 0x10);
        let targets = tvc.distinct_target_rvas();
        for name in ["BaseA::telemetry", "Derived::telemetry"] {
            assert!(
                targets.contains(&internal_rva(entry, name)),
                "v2_call_telemetry targets missing {name}: {targets:?}"
            );
        }
    }

    let pretty = rtti.to_json_pretty().expect("serialize RttiIndex");
    let restored = RttiIndex::from_json(&pretty).expect("deserialize RttiIndex");
    assert_eq!(rtti, restored);
    assert_eq!(restored.ctors_of("LeafDerived"), vec![make_leaf_rva]);
    assert_eq!(restored.vtables_containing_func(leaf_render).len(), 2);
    assert_eq!(
        restored.vcall_at(leaf_compute_vc.site_rva).unwrap().confidence,
        VcallConfidence::ExactLocal
    );
}

#[test]
fn verifies_rtti_vtables_thunks_ctors_and_vcalls_on_v1_and_v2_fixtures() {
    let manifest = load_manifest();

    // v1: BaseA has 6 slots (`compute` at slot 2, `_purecall` at slots 4 & 5).
    verify_fixture_version(&manifest, "v1", 2, 6, 5);

    // v2: BaseA inserts `telemetry` at slot 2 -> 7 slots (`compute` shifts 2 -> 3, `_purecall` 5 & 6).
    // Also recovers `v2_call_telemetry`'s non-CFG virtual tail-call (`mov rax, [rcx]; mov rax, [rax+0x10]; jmp rax`).
    verify_fixture_version(&manifest, "v2", 3, 7, 6);

    // Cross-version verification: confirm `compute` slot shift `2 -> 3` across BaseA/Derived/LeafDerived.
    let (_, _, rtti_v1) = scan_fixture(&manifest, "v1");
    let (_, _, rtti_v2) = scan_fixture(&manifest, "v2");
    for cls_name in ["BaseA", "Derived", "LeafDerived"] {
        let vt1 = rtti_v1.class_by_name(cls_name).unwrap().primary_vtable().unwrap();
        let vt2 = rtti_v2.class_by_name(cls_name).unwrap().primary_vtable().unwrap();
        assert_eq!(vt1.len(), 6, "{cls_name} v1 primary vtable len");
        assert_eq!(vt2.len(), 7, "{cls_name} v2 primary vtable len");
    }

    // Verify `find_classes` supports both substring and regex queries.
    assert_eq!(rtti_v1.find_classes("Base").len(), 2);
    assert_eq!(rtti_v1.find_classes("Derived$").len(), 2);
    assert_eq!(rtti_v1.find_classes("^Leaf").len(), 1);
}

#[test]
fn scans_non_rtti_c_dll_cleanly_without_false_positives() {
    let host_dll = workspace_root().join("fixtures/build/synthetic_host.dll");
    assert!(
        host_dll.exists(),
        "missing {} — run `python3 fixtures/build_fixtures.py` before running integration tests (or run `cargo test --workspace --lib` for fixture-free unit tests)",
        host_dll.display()
    );
    let pe = Pe64::open(&host_dll).expect("open synthetic_host.dll");
    let cg = CallGraph::build(&pe);
    let rtti = RttiIndex::scan(&pe, &cg);
    assert!(rtti.classes.is_empty());
    assert!(rtti.vtables.is_empty());
    assert_eq!(rtti.summary().class_count, 0);
}

#[test]
fn recovers_control_flow_guard_vtable_calls_with_exact_local_narrowing() {
    let manifest = load_manifest();
    let entry = &manifest["v1"];
    let dll_path = workspace_root().join(entry["dll_path"].as_str().unwrap());
    let mut bytes = std::fs::read(&dll_path).expect("read fixture_v1.dll");

    // Patch in-memory PE headers to enable IMAGE_DLLCHARACTERISTICS_GUARD_CF (0x4000) and
    // attach an IMAGE_LOAD_CONFIG_DIRECTORY64 in `.data` padding (RVA 0x2100, raw 0xd00).
    let e_lfanew = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
    let opt = e_lfanew + 24;
    let dll_chars_off = opt + 70;
    let orig_chars = u16::from_le_bytes(bytes[dll_chars_off..dll_chars_off + 2].try_into().unwrap());
    bytes[dll_chars_off..dll_chars_off + 2].copy_from_slice(&(orig_chars | 0x4000).to_le_bytes());

    let image_base = u64::from_le_bytes(bytes[opt + 24..opt + 32].try_into().unwrap());

    // Expand `.data` VirtualSize to 0x200 so RVAs 0x2100..0x21ff are mapped in-section.
    let num_sections = u16::from_le_bytes(bytes[e_lfanew + 6..e_lfanew + 8].try_into().unwrap()) as usize;
    let opt_size = u16::from_le_bytes(bytes[e_lfanew + 20..e_lfanew + 22].try_into().unwrap()) as usize;
    let sec_base = opt + opt_size;
    let mut data_raw = None;
    let mut text_raw = None;
    let mut text_rva = None;
    for i in 0..num_sections {
        let off = sec_base + i * 40;
        let name = std::str::from_utf8(&bytes[off..off + 8])
            .unwrap_or("")
            .trim_end_matches('\0');
        if name == ".data" {
            bytes[off + 8..off + 12].copy_from_slice(&0x200u32.to_le_bytes());
            data_raw = Some(u32::from_le_bytes(bytes[off + 20..off + 24].try_into().unwrap()) as usize);
        } else if name == ".text" {
            text_rva = Some(u32::from_le_bytes(bytes[off + 12..off + 16].try_into().unwrap()));
            text_raw = Some(u32::from_le_bytes(bytes[off + 20..off + 24].try_into().unwrap()) as usize);
        }
    }
    let data_raw = data_raw.expect(".data section");
    let text_raw = text_raw.expect(".text section");
    let text_rva = text_rva.expect(".text rva");

    // DataDirectory[10] = IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG (rva = 0x2100, size = 0x90).
    let load_cfg_dir_off = opt + 112 + 10 * 8;
    bytes[load_cfg_dir_off..load_cfg_dir_off + 4].copy_from_slice(&0x2100u32.to_le_bytes());
    bytes[load_cfg_dir_off + 4..load_cfg_dir_off + 8].copy_from_slice(&0x90u32.to_le_bytes());

    let lc_raw = data_raw + 0x100;
    let check_fptr_rva: u32 = 0x21c0;
    let dispatch_fptr_rva: u32 = 0x21c8;
    bytes[lc_raw..lc_raw + 4].copy_from_slice(&0x90u32.to_le_bytes()); // Size
    bytes[lc_raw + 0x70..lc_raw + 0x78]
        .copy_from_slice(&(image_base + u64::from(check_fptr_rva)).to_le_bytes());
    bytes[lc_raw + 0x78..lc_raw + 0x80]
        .copy_from_slice(&(image_base + u64::from(dispatch_fptr_rva)).to_le_bytes());

    // Rewrite `dispatch_local_leaf` (66 bytes) to call `make_leaf` and perform both CFG idioms:
    //   1) `mov rax, [rdx + 0x10]; call [rip + __guard_dispatch_icall_fptr]` (LeafDerived::compute)
    //   2) `mov rbx, [rdx]; mov rcx, rbx; call [rip + __guard_check_icall_fptr]; mov rcx, rsi; call rbx` (Derived::tick)
    let fn_rva = export_rva(entry, "dispatch_local_leaf");
    let make_leaf_rva = export_rva(entry, "make_leaf");
    let fn_raw = text_raw + (fn_rva - text_rva) as usize;
    let mut code = Vec::with_capacity(66);
    code.push(0x56); // push rsi
    code.extend_from_slice(&[0x48, 0x83, 0xec, 0x20]); // sub rsp, 0x20
    let call_make_next = fn_rva + code.len() as u32 + 5;
    let call_make_rel = (make_leaf_rva as i64 - call_make_next as i64) as i32;
    code.push(0xe8);
    code.extend_from_slice(&call_make_rel.to_le_bytes()); // call make_leaf
    code.extend_from_slice(&[0x48, 0x89, 0xc6]); // mov rsi, rax
    code.extend_from_slice(&[0x48, 0x89, 0xf1]); // mov rcx, rsi
    code.extend_from_slice(&[0x48, 0x8b, 0x11]); // mov rdx, [rcx]
    code.extend_from_slice(&[0x48, 0x8b, 0x42, 0x10]); // mov rax, [rdx + 0x10]
    let dispatch_site_rva = fn_rva + code.len() as u32;
    let dispatch_disp = (dispatch_fptr_rva as i64 - (dispatch_site_rva + 6) as i64) as i32;
    code.extend_from_slice(&[0xff, 0x15]);
    code.extend_from_slice(&dispatch_disp.to_le_bytes()); // call [rip + __guard_dispatch_icall_fptr]
    code.extend_from_slice(&[0x48, 0x8b, 0x16]); // mov rdx, [rsi]
    code.extend_from_slice(&[0x48, 0x8b, 0x1a]); // mov rbx, [rdx]
    code.extend_from_slice(&[0x48, 0x89, 0xd9]); // mov rcx, rbx
    let check_site_rva = fn_rva + code.len() as u32;
    let check_disp = (check_fptr_rva as i64 - (check_site_rva + 6) as i64) as i32;
    code.extend_from_slice(&[0xff, 0x15]);
    code.extend_from_slice(&check_disp.to_le_bytes()); // call [rip + __guard_check_icall_fptr]
    code.extend_from_slice(&[0x48, 0x89, 0xf1]); // mov rcx, rsi
    let checked_call_site_rva = fn_rva + code.len() as u32;
    code.extend_from_slice(&[0xff, 0xd3]); // call rbx
    code.extend_from_slice(&[0x48, 0x83, 0xc4, 0x20]); // add rsp, 0x20
    code.push(0x5e); // pop rsi
    code.push(0xc3); // ret
    assert!(code.len() <= 66, "synthetic CFG body must fit within dispatch_local_leaf");
    code.resize(66, 0x90);
    bytes[fn_raw..fn_raw + 66].copy_from_slice(&code);

    let pe = Pe64::from_bytes(bytes).expect("parse CFG-patched PE64");
    assert!(pe.has_guard_cf());
    assert_eq!(pe.guard_cf_check_fptr_rva, Some(check_fptr_rva));
    assert_eq!(pe.guard_cf_dispatch_fptr_rva, Some(dispatch_fptr_rva));

    let cg = CallGraph::build(&pe);
    let rtti = RttiIndex::scan(&pe, &cg);
    let leaf_vcalls = rtti.vcalls_in_func(fn_rva);
    assert_eq!(
        leaf_vcalls.len(),
        2,
        "expected both CFG dispatch and CFG check+call vcalls to be recovered, got: {leaf_vcalls:?}"
    );

    let dispatch_vc = leaf_vcalls
        .iter()
        .find(|vc| vc.site_rva == dispatch_site_rva)
        .expect("CFG __guard_dispatch_icall_fptr vcall");
    assert_eq!(dispatch_vc.slot_offset, 0x10);
    assert_eq!(dispatch_vc.confidence, VcallConfidence::ExactLocal);
    assert_eq!(dispatch_vc.narrowed_class.as_deref(), Some("LeafDerived"));
    assert_eq!(
        dispatch_vc.candidates[0].resolved_target_rva,
        internal_rva(entry, "LeafDerived::compute")
    );

    let checked_vc = leaf_vcalls
        .iter()
        .find(|vc| vc.site_rva == checked_call_site_rva)
        .expect("CFG __guard_check_icall_fptr + call rbx vcall");
    assert_eq!(checked_vc.slot_offset, 0);
    assert_eq!(checked_vc.confidence, VcallConfidence::ExactLocal);
    assert_eq!(checked_vc.narrowed_class.as_deref(), Some("LeafDerived"));
    assert_eq!(
        checked_vc.candidates[0].resolved_target_rva,
        internal_rva(entry, "Derived::tick")
    );
}

#[test]
fn stored_function_pointer_dispatch_is_not_misclassified_as_vtable_slot() {
    let manifest = load_manifest();
    let entry = &manifest["v1"];
    let dll_path = workspace_root().join(entry["dll_path"].as_str().unwrap());
    let base_bytes = std::fs::read(&dll_path).expect("read fixture_v1.dll");
    let fn_rva = export_rva(entry, "dispatch_local_leaf");
    let make_leaf_rva = export_rva(entry, "make_leaf");

    let e_lfanew = u32::from_le_bytes(base_bytes[0x3c..0x40].try_into().unwrap()) as usize;
    let opt = e_lfanew + 24;
    let image_base = u64::from_le_bytes(base_bytes[opt + 24..opt + 32].try_into().unwrap());
    let num_sections = u16::from_le_bytes(base_bytes[e_lfanew + 6..e_lfanew + 8].try_into().unwrap()) as usize;
    let opt_size = u16::from_le_bytes(base_bytes[e_lfanew + 20..e_lfanew + 22].try_into().unwrap()) as usize;
    let sec_base = opt + opt_size;
    let mut data_raw = 0usize;
    let mut text_raw = 0usize;
    let mut text_rva = 0u32;
    for i in 0..num_sections {
        let off = sec_base + i * 40;
        let name = std::str::from_utf8(&base_bytes[off..off + 8])
            .unwrap_or("")
            .trim_end_matches('\0');
        if name == ".data" {
            data_raw = u32::from_le_bytes(base_bytes[off + 20..off + 24].try_into().unwrap()) as usize;
        } else if name == ".text" {
            text_rva = u32::from_le_bytes(base_bytes[off + 12..off + 16].try_into().unwrap());
            text_raw = u32::from_le_bytes(base_bytes[off + 20..off + 24].try_into().unwrap()) as usize;
        }
    }
    let fn_raw = text_raw + (fn_rva - text_rva) as usize;

    // 1. Stored function pointer (NOT loaded via vtable `mov rdx, [obj]`):
    //    `mov rax, [rdx+0x10]; add rcx, r8; jmp rax`
    //    Must NOT be classified as IndirectCallKind::VtableSlot in either flag-off or flag-on PE.
    let fp_code: [u8; 9] = [
        0x48, 0x8b, 0x42, 0x10, // mov rax, [rdx + 0x10]
        0x4c, 0x01, 0xc1, // add rcx, r8
        0xff, 0xe0, // jmp rax
    ];
    for enable_guard_cf in [false, true] {
        let mut bytes = base_bytes.clone();
        if enable_guard_cf {
            let dll_chars_off = opt + 70;
            let orig_chars = u16::from_le_bytes(bytes[dll_chars_off..dll_chars_off + 2].try_into().unwrap());
            bytes[dll_chars_off..dll_chars_off + 2].copy_from_slice(&(orig_chars | 0x4000).to_le_bytes());
        }
        let mut body = fp_code.to_vec();
        body.resize(66, 0x90);
        bytes[fn_raw..fn_raw + 66].copy_from_slice(&body);

        let pe = Pe64::from_bytes(bytes).expect("parse stored-fn-ptr PE64");
        let cg = CallGraph::build(&pe);
        let rtti = RttiIndex::scan(&pe, &cg);
        let vtable_sites = cg
            .indirect_calls_in(fn_rva)
            .into_iter()
            .filter(|ic| ic.kind == graph::IndirectKind::VtableSlot)
            .count();
        assert_eq!(
            vtable_sites, 0,
            "stored function pointer must not become VtableSlot (guard_cf={enable_guard_cf})"
        );
        assert!(
            rtti.vcalls_in_func(fn_rva).is_empty(),
            "stored function pointer must not yield vcall resolution (guard_cf={enable_guard_cf})"
        );
    }

    // 2. LLVM-style CFG indirect dispatch (`mov r11, [rip+__guard_dispatch_icall_fptr]; call r11`)
    //    must still recover `LeafDerived::compute` with `ExactLocal` confidence.
    let mut llvm_bytes = base_bytes;
    let dll_chars_off = opt + 70;
    let orig_chars = u16::from_le_bytes(llvm_bytes[dll_chars_off..dll_chars_off + 2].try_into().unwrap());
    llvm_bytes[dll_chars_off..dll_chars_off + 2].copy_from_slice(&(orig_chars | 0x4000).to_le_bytes());
    for i in 0..num_sections {
        let off = sec_base + i * 40;
        let name = std::str::from_utf8(&llvm_bytes[off..off + 8])
            .unwrap_or("")
            .trim_end_matches('\0');
        if name == ".data" {
            llvm_bytes[off + 8..off + 12].copy_from_slice(&0x200u32.to_le_bytes());
        }
    }
    let load_cfg_dir_off = opt + 112 + 10 * 8;
    llvm_bytes[load_cfg_dir_off..load_cfg_dir_off + 4].copy_from_slice(&0x2100u32.to_le_bytes());
    llvm_bytes[load_cfg_dir_off + 4..load_cfg_dir_off + 8].copy_from_slice(&0x90u32.to_le_bytes());
    let lc_raw = data_raw + 0x100;
    let check_fptr_rva: u32 = 0x21c0;
    let dispatch_fptr_rva: u32 = 0x21c8;
    llvm_bytes[lc_raw..lc_raw + 4].copy_from_slice(&0x90u32.to_le_bytes());
    llvm_bytes[lc_raw + 0x70..lc_raw + 0x78]
        .copy_from_slice(&(image_base + u64::from(check_fptr_rva)).to_le_bytes());
    llvm_bytes[lc_raw + 0x78..lc_raw + 0x80]
        .copy_from_slice(&(image_base + u64::from(dispatch_fptr_rva)).to_le_bytes());

    let mut code = Vec::with_capacity(66);
    code.push(0x56); // push rsi
    code.extend_from_slice(&[0x48, 0x83, 0xec, 0x20]); // sub rsp, 0x20
    let call_make_rel = (make_leaf_rva as i64 - (fn_rva + code.len() as u32 + 5) as i64) as i32;
    code.push(0xe8);
    code.extend_from_slice(&call_make_rel.to_le_bytes()); // call make_leaf
    code.extend_from_slice(&[0x48, 0x89, 0xc6, 0x48, 0x89, 0xf1, 0x48, 0x8b, 0x11, 0x48, 0x8b, 0x42, 0x10]);
    let mov_r11_rva = fn_rva + code.len() as u32;
    let dispatch_disp = (dispatch_fptr_rva as i64 - (mov_r11_rva + 7) as i64) as i32;
    code.extend_from_slice(&[0x4c, 0x8b, 0x1d]); // mov r11, [rip + __guard_dispatch_icall_fptr]
    code.extend_from_slice(&dispatch_disp.to_le_bytes());
    let call_r11_rva = fn_rva + code.len() as u32;
    code.extend_from_slice(&[0x41, 0xff, 0xd3]); // call r11
    code.extend_from_slice(&[0x48, 0x83, 0xc4, 0x20, 0x5e, 0xc3]); // add rsp, 0x20; pop rsi; ret
    assert!(code.len() <= 66);
    code.resize(66, 0x90);
    llvm_bytes[fn_raw..fn_raw + 66].copy_from_slice(&code);

    let llvm_pe = Pe64::from_bytes(llvm_bytes).expect("parse LLVM CFG PE64");
    let llvm_cg = CallGraph::build(&llvm_pe);
    let llvm_rtti = RttiIndex::scan(&llvm_pe, &llvm_cg);
    let llvm_vcalls = llvm_rtti.vcalls_in_func(fn_rva);
    let vc = llvm_vcalls
        .iter()
        .find(|vc| vc.site_rva == call_r11_rva)
        .expect("LLVM mov r11 / call r11 CFG vcall");
    assert_eq!(vc.slot_offset, 0x10);
    assert_eq!(vc.confidence, VcallConfidence::ExactLocal);
    assert_eq!(vc.narrowed_class.as_deref(), Some("LeafDerived"));
    assert_eq!(
        vc.candidates[0].resolved_target_rva,
        internal_rva(entry, "LeafDerived::compute")
    );
}

#[test]
fn non_cfg_register_loaded_vtable_call_resolves_leaf_derived() {
    let manifest = load_manifest();
    let entry = &manifest["v1"];
    let dll_path = workspace_root().join(entry["dll_path"].as_str().unwrap());
    let mut bytes = std::fs::read(&dll_path).expect("read fixture_v1.dll");
    let fn_rva = export_rva(entry, "dispatch_local_leaf");
    let make_leaf_rva = export_rva(entry, "make_leaf");

    let e_lfanew = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
    let opt = e_lfanew + 24;
    let num_sections = u16::from_le_bytes(bytes[e_lfanew + 6..e_lfanew + 8].try_into().unwrap()) as usize;
    let opt_size = u16::from_le_bytes(bytes[e_lfanew + 20..e_lfanew + 22].try_into().unwrap()) as usize;
    let sec_base = opt + opt_size;
    let mut text_raw = 0usize;
    let mut text_rva = 0u32;
    for i in 0..num_sections {
        let off = sec_base + i * 40;
        let name = std::str::from_utf8(&bytes[off..off + 8])
            .unwrap_or("")
            .trim_end_matches('\0');
        if name == ".text" {
            text_rva = u32::from_le_bytes(bytes[off + 12..off + 16].try_into().unwrap());
            text_raw = u32::from_le_bytes(bytes[off + 20..off + 24].try_into().unwrap()) as usize;
        }
    }
    let fn_raw = text_raw + (fn_rva - text_rva) as usize;

    let mut code = Vec::with_capacity(66);
    code.push(0x56); // push rsi
    code.extend_from_slice(&[0x48, 0x83, 0xec, 0x20]); // sub rsp, 0x20
    let call_make_rel = (make_leaf_rva as i64 - (fn_rva + code.len() as u32 + 5) as i64) as i32;
    code.push(0xe8);
    code.extend_from_slice(&call_make_rel.to_le_bytes()); // call make_leaf
    code.extend_from_slice(&[0x48, 0x89, 0xc6, 0x48, 0x89, 0xf1]); // mov rsi, rax; mov rcx, rsi
    code.extend_from_slice(&[0x48, 0x8b, 0x01]); // mov rax, [rcx]
    code.extend_from_slice(&[0x4c, 0x8b, 0x40, 0x10]); // mov r8, [rax + 0x10]
    let call_r8_rva = fn_rva + code.len() as u32;
    code.extend_from_slice(&[0x41, 0xff, 0xd0]); // call r8
    code.extend_from_slice(&[0x48, 0x83, 0xc4, 0x20, 0x5e, 0xc3]); // add rsp, 0x20; pop rsi; ret
    assert!(code.len() <= 66);
    code.resize(66, 0x90);
    bytes[fn_raw..fn_raw + 66].copy_from_slice(&code);

    let pe = Pe64::from_bytes(bytes).expect("parse non-CFG vcall PE64");
    assert!(!pe.has_guard_cf());
    let cg = CallGraph::build(&pe);
    let rtti = RttiIndex::scan(&pe, &cg);
    let vcalls = rtti.vcalls_in_func(fn_rva);
    let vc = vcalls
        .iter()
        .find(|vc| vc.site_rva == call_r8_rva)
        .expect("non-CFG mov r8, [rax+0x10]; call r8 vcall");
    assert_eq!(vc.slot_offset, 0x10);
    assert_eq!(vc.confidence, VcallConfidence::ExactLocal);
    assert_eq!(vc.narrowed_class.as_deref(), Some("LeafDerived"));
    assert_eq!(
        vc.candidates[0].resolved_target_rva,
        internal_rva(entry, "LeafDerived::compute")
    );
}

#[test]
fn negative_fixture_v1_has_no_papyrus_rtti() {
    let path = workspace_root().join("fixtures/build/fixture_v1.dll");
    let pe = Pe64::open(&path).expect("load fixture_v1.dll");
    let cg = CallGraph::build(&pe);
    let rtti = RttiIndex::scan_without_vcalls(&pe, &cg);
    let report = extract_papyrus_natives(&pe, &cg, &rtti);

    assert_eq!(report.summary.extracted_count, 0);
    assert!(!report.summary.reliable);
    assert_eq!(
        report.summary.reliability_note,
        "no BSScript NativeFunctionBase/NativeFunction RTTI classes found"
    );
    assert!(report.functions.is_empty());
}

