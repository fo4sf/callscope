//! Real-binary integration tests for `crates/rtti` against the deterministic Win64 PE32+
//! fixtures (`fixtures/build/fixture_v1.dll`, `fixture_v2.dll`, `synthetic_host.dll`,
//! and `fixture_manifest.json`).

use std::path::PathBuf;

use graph::CallGraph;
use pe64::Pe64;
use rtti::{decode_this_adjustor, RttiIndex, VcallConfidence};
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

fn verify_fixture_version(manifest: &Value, key: &str, compute_slot: usize, primary_slot_count: usize) {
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
    assert_eq!(summary.slot_wide_vcall_count, 5);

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
    verify_fixture_version(&manifest, "v1", 2, 6);

    // v2: BaseA inserts `telemetry` at slot 2 -> 7 slots (`compute` shifts 2 -> 3, `_purecall` 5 & 6).
    verify_fixture_version(&manifest, "v2", 3, 7);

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
