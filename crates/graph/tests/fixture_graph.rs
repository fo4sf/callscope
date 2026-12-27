//! Real-binary integration tests for `crates/graph` against the deterministic Win64 PE32+
//! fixtures (`fixtures/build/fixture_v1.dll`, `fixture_v2.dll`, and `fixture_manifest.json`).

use std::path::PathBuf;

use graph::{
    CallGraph, CallKind, CodeRefKind, IndirectKind, ThunkTarget, XrefKind,
};
use pe64::Pe64;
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
    let manifest_path = workspace_root().join("fixtures/build/fixture_manifest.json");
    assert!(
        manifest_path.exists(),
        "missing {} — run `python3 fixtures/build_fixtures.py` before running integration tests (or run `cargo test --workspace --lib` for fixture-free unit tests)",
        manifest_path.display()
    );
    let text = std::fs::read_to_string(&manifest_path).expect("read fixture_manifest.json");
    serde_json::from_str(&text).expect("parse fixture_manifest.json")
}

fn open_fixture(manifest: &Value, key: &str) -> (Pe64, CallGraph) {
    let dll_rel = manifest[key]["dll_path"].as_str().expect("dll_path");
    let dll_path = workspace_root().join(dll_rel);
    let pe = Pe64::open(&dll_path).expect("Pe64::open fixture DLL");
    let cg = CallGraph::build(&pe);
    (pe, cg)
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

fn verify_common_fixture_invariants(manifest: &Value, key: &str) {
    let entry = &manifest[key];
    let (pe, cg) = open_fixture(manifest, key);

    // 0. Completeness: every executable export and every internal function symbol in the manifest
    //    must be discovered in `CallGraph`, while data exports (e.g. `g_callback_table`) must not.
    for (name, rva_val) in entry["exports"].as_object().unwrap() {
        let rva = rva_val.as_u64().unwrap() as u32;
        if pe.is_exec_rva(rva) {
            assert!(
                cg.func(rva).is_some(),
                "{key}: executable export {name} at 0x{rva:x} missing from CallGraph"
            );
        } else {
            assert!(
                cg.func(rva).is_none(),
                "{key}: non-code export {name} at 0x{rva:x} should not be a CallGraph function"
            );
        }
    }
    let chained_prim_check = entry["hook_cases"]["hook_chained_cold"]["primary_rva"]
        .as_u64()
        .unwrap() as u32;
    for (name, rva_val) in entry["internal_symbols"].as_object().unwrap() {
        let rva = rva_val.as_u64().unwrap() as u32;
        if name == "hook_chained_cold_coldpart" {
            assert_eq!(
                cg.func_containing(rva).map(|f| f.primary_rva),
                Some(chained_prim_check),
                "{key}: cold chunk {name} must resolve to hook_chained_cold primary_rva"
            );
        } else {
            assert!(
                cg.func(rva).is_some(),
                "{key}: internal function {name} at 0x{rva:x} missing from CallGraph"
            );
        }
    }

    // 1. Tail call: `tail_caller -> tail_target` classified as TailCall.
    let tc = &entry["tail_call"];
    let tail_caller_rva = tc["caller_rva"].as_u64().unwrap() as u32;
    let tail_jmp_rva = tc["jmp_rva"].as_u64().unwrap() as u32;
    let tail_target_rva = tc["target_rva"].as_u64().unwrap() as u32;

    assert!(
        cg.func(tail_caller_rva).is_some(),
        "{key}: tail_caller must be discovered"
    );
    let tail_callers = cg.callers(tail_target_rva);
    let tail_edge = tail_callers
        .iter()
        .find(|e| e.caller_rva == tail_caller_rva)
        .unwrap_or_else(|| panic!("{key}: missing tail_caller -> tail_target edge"));
    assert_eq!(tail_edge.kind, CallKind::TailCall);
    assert_eq!(tail_edge.site_rva, tail_jmp_rva);
    assert_eq!(tail_edge.raw_target_rva, tail_target_rva);
    assert_eq!(tail_edge.callee_rva, tail_target_rva);
    assert!(!tail_edge.via_thunk);

    // 2. `dispatch_all` IAT call to `synthetic_host.dll!host_trace_sink` and virtual calls (VtableSlot).
    let dispatch_rva = export_rva(entry, "dispatch_all");
    let dispatch_calls = cg.calls_from(dispatch_rva);
    let host_sink_edge = dispatch_calls
        .iter()
        .find(|e| {
            e.kind == CallKind::ImportCall
                && e.import
                    .as_ref()
                    .is_some_and(|imp| imp.display_name() == "synthetic_host.dll!host_trace_sink")
        })
        .unwrap_or_else(|| panic!("{key}: dispatch_all missing ImportCall to host_trace_sink"));
    let expected_sink_iat = entry["imports"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["name"].as_str() == Some("host_trace_sink"))
        .unwrap()["iat_rva"]
        .as_u64()
        .unwrap() as u32;
    assert_eq!(host_sink_edge.callee_rva, expected_sink_iat);

    // `callers_of_import` finds dispatch_all, leaf_gamma, and call_host_bridge.
    let sink_callers = cg.callers_of_import("synthetic_host.dll", "host_trace_sink");
    assert!(
        sink_callers.iter().any(|e| e.caller_rva == dispatch_rva),
        "{key}: callers_of_import missing dispatch_all"
    );
    assert!(
        sink_callers
            .iter()
            .any(|e| e.caller_rva == export_rva(entry, "call_host_bridge")),
        "{key}: callers_of_import missing call_host_bridge"
    );

    // Every virtual call in `dispatch_vcalls` is classified as `IndirectKind::VtableSlot`.
    let expected_vcalls = entry["dispatch_vcalls"].as_array().unwrap();
    let dispatch_indirects = cg.indirect_calls_in(dispatch_rva);
    assert_eq!(
        dispatch_indirects.len(),
        expected_vcalls.len(),
        "{key}: dispatch_all vcall count mismatch"
    );
    for vc in expected_vcalls {
        let site_rva = vc["callsite_rva"].as_u64().unwrap() as u32;
        let insn_text = vc["insn"].as_str().unwrap();
        let site = cg
            .indirect_call_at(site_rva)
            .unwrap_or_else(|| panic!("{key}: missing indirect site at 0x{site_rva:x}"));
        assert_eq!(site.caller_rva, dispatch_rva);
        assert_eq!(site.kind, IndirectKind::VtableSlot);
        assert_eq!(site.base_reg.as_deref(), Some("rax"));
        assert!(!site.is_tail);

        let expected_off = if insn_text.contains("+0x18") {
            24
        } else if insn_text.contains("+0x10") {
            16
        } else if insn_text.contains("+0x8") {
            8
        } else {
            0
        };
        assert_eq!(
            site.slot_offset,
            Some(expected_off),
            "{key}: slot offset mismatch at 0x{site_rva:x} ({insn_text})"
        );
    }

    // 3. Callbacks: `invoke_callback` (RegDirect `call rax`), `register_callback` (CodeAddrTaken),
    //    and `g_callback_table` (`DataPtrXref` -> `callback_add`, `callback_mul`).
    let cb = &entry["callbacks"];
    let invoke_rva = cb["invoke_rva"].as_u64().unwrap() as u32;
    let invoke_site_rva = cb["invoke_callsite_rva"].as_u64().unwrap() as u32;
    let register_rva = cb["register_rva"].as_u64().unwrap() as u32;
    let table_rva = cb["table_rva"].as_u64().unwrap() as u32;
    let cb_add_rva = cb["targets"]["callback_add"].as_u64().unwrap() as u32;
    let cb_mul_rva = cb["targets"]["callback_mul"].as_u64().unwrap() as u32;

    let invoke_indirects = cg.indirect_calls_in(invoke_rva);
    assert_eq!(invoke_indirects.len(), 1);
    assert_eq!(invoke_indirects[0].site_rva, invoke_site_rva);
    assert_eq!(invoke_indirects[0].kind, IndirectKind::RegDirect);
    assert_eq!(invoke_indirects[0].base_reg.as_deref(), Some("rax"));
    assert_eq!(invoke_indirects[0].slot_offset, None);
    assert!(!invoke_indirects[0].is_tail);

    let taken_add = cg.addr_taken_by(cb_add_rva);
    assert!(
        taken_add
            .iter()
            .any(|x| x.func_rva == register_rva && x.kind == XrefKind::CodeAddrTaken && x.is_lea),
        "{key}: register_callback must take address of callback_add"
    );
    let taken_mul = cg.addr_taken_by(cb_mul_rva);
    assert!(
        taken_mul
            .iter()
            .any(|x| x.func_rva == register_rva && x.kind == XrefKind::CodeAddrTaken && x.is_lea),
        "{key}: register_callback must take address of callback_mul"
    );

    let ptrs_add = cg.data_ptrs_to(cb_add_rva);
    assert!(
        ptrs_add.iter().any(|p| p.ptr_rva == table_rva),
        "{key}: g_callback_table[0] must point to callback_add"
    );
    let ptrs_mul = cg.data_ptrs_to(cb_mul_rva);
    assert!(
        ptrs_mul.iter().any(|p| p.ptr_rva == table_rva + 8),
        "{key}: g_callback_table[1] must point to callback_mul"
    );

    // 4. Hook chained cold chunk: decoded under primary function & references `CALLSCOPE_COLD_CHUNK`.
    let chained = &entry["hook_cases"]["hook_chained_cold"];
    let chained_prim = chained["primary_rva"].as_u64().unwrap() as u32;
    let chained_cold = chained["cold_rva"].as_u64().unwrap() as u32;
    let chained_cold_end = chained["cold_end_rva"].as_u64().unwrap() as u32;

    let chained_fn = cg
        .func(chained_prim)
        .unwrap_or_else(|| panic!("{key}: missing hook_chained_cold"));
    assert!(chained_fn.has_cold_chunks);
    assert_eq!(chained_fn.chunks.len(), 2);
    assert_eq!(chained_fn.chunks[1].start, chained_cold);
    assert_eq!(chained_fn.chunks[1].end, chained_cold_end);
    assert_eq!(
        cg.func_containing(chained_cold + 4).map(|f| f.primary_rva),
        Some(chained_prim)
    );
    assert!(
        cg.cold_chunk_functions()
            .iter()
            .any(|f| f.primary_rva == chained_prim),
        "{key}: cold_chunk_functions missing hook_chained_cold"
    );
    // Primary -> cold jump is an intra-function branch, NOT a tail call.
    assert!(
        cg.intra_branch_targets(chained_prim).contains(&chained_cold),
        "{key}: hook_chained_cold should have intra-function branch to cold chunk"
    );
    assert!(
        cg.calls_from(chained_prim).is_empty(),
        "{key}: hook_chained_cold primary->cold jump must NOT be misclassified as a call/tail-call"
    );

    // String xref `CALLSCOPE_COLD_CHUNK` inside cold chunk is attributed to primary function!
    let cold_str_xrefs = cg.string_xrefs(&pe, "CALLSCOPE_COLD_CHUNK");
    assert_eq!(cold_str_xrefs.len(), 1);
    assert!(!cold_str_xrefs[0].0.wide);
    assert!(
        cold_str_xrefs[0].1.iter().any(|x| {
            x.func_rva == chained_prim
                && x.site_rva >= chained_cold
                && x.site_rva < chained_cold_end
                && x.kind == XrefKind::StringRef
        }),
        "{key}: CALLSCOPE_COLD_CHUNK xref must belong to hook_chained_cold primary_rva"
    );

    // 5. `hook_branch_into_prologue` vs `hook_clean_frame` prologue code-ref checks.
    let bip = &entry["hook_cases"]["hook_branch_into_prologue"];
    let bip_rva = bip["rva"].as_u64().unwrap() as u32;
    let bip_off = bip["branch_target_offset"].as_u64().unwrap() as u32;
    let refs_5b = cg.code_refs_into_range(bip_rva, bip_rva, bip_rva + 5);
    assert_eq!(refs_5b.len(), 1);
    assert_eq!(refs_5b[0].target_rva, bip_rva + bip_off);
    assert_eq!(refs_5b[0].kind, CodeRefKind::IntraConditionalBranch);

    let clean_rva = entry["hook_cases"]["hook_clean_frame"]["rva"].as_u64().unwrap() as u32;
    assert!(cg.code_refs_into_range(clean_rva, clean_rva, clean_rva + 14).is_empty());

    // 6. Non-`.pdata` inferred leaf function discovery: `inferred_leaf_helper`.
    let leaf_info = &entry["inferred_leaf"];
    let leaf_caller_rva = leaf_info["caller_rva"].as_u64().unwrap() as u32;
    let leaf_rva = leaf_info["leaf_rva"].as_u64().unwrap() as u32;

    assert!(
        pe.func_containing(leaf_rva).is_none(),
        "{key}: precondition check — inferred_leaf_helper has no .pdata entry"
    );
    let leaf_fn = cg
        .func(leaf_rva)
        .unwrap_or_else(|| panic!("{key}: failed to infer non-.pdata leaf at 0x{leaf_rva:x}"));
    assert!(leaf_fn.is_leaf_inferred);
    assert_eq!(leaf_fn.size_bytes, 10);
    assert_eq!(leaf_fn.insn_count, 3);
    assert_eq!(
        cg.func_containing(leaf_rva + 4).map(|f| f.primary_rva),
        Some(leaf_rva)
    );
    let leaf_callers = cg.callers(leaf_rva);
    assert_eq!(leaf_callers.len(), 1);
    assert_eq!(leaf_callers[0].caller_rva, leaf_caller_rva);
    assert_eq!(leaf_callers[0].kind, CallKind::DirectCall);

    // 7. ICF duplicate clustering: `icf_twin_a` & `icf_twin_b`.
    let twins = entry["icf_twins"].as_array().unwrap();
    let twin_rvas: Vec<u32> = twins[0]["rvas"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap() as u32)
        .collect();
    let twin_size = twins[0]["size"].as_u64().unwrap() as usize;

    let exact_group = cg
        .icf_group_for(twin_rvas[0])
        .unwrap_or_else(|| panic!("{key}: icf_twin_a missing exact ICF group"));
    assert_eq!(exact_group.rvas, twin_rvas);
    assert_eq!(exact_group.byte_len, twin_size);
    assert!(!exact_group.masked);
    assert_eq!(
        cg.icf_group_for(twin_rvas[1]).map(|g| g.id),
        Some(exact_group.id)
    );

    // Masked ICF also clusters `BaseA::tag` & `Derived::tag` (same `lea rax, [rip+...]; ret`)!
    let base_a_tag = internal_rva(entry, "BaseA::tag");
    let derived_tag = internal_rva(entry, "Derived::tag");
    let tag_masked = cg
        .masked_icf_group_for(base_a_tag)
        .unwrap_or_else(|| panic!("{key}: BaseA::tag should be in masked_icf_groups"));
    assert!(tag_masked.masked);
    assert!(tag_masked.rvas.contains(&base_a_tag));
    assert!(tag_masked.rvas.contains(&derived_tag));

    // 8. Constructor vtable stores (`make_derived` & `make_leaf`) capture `dest_reg` + `stored_to` offsets 0 and 16.
    let make_derived_rva = export_rva(entry, "make_derived");
    let derived_vt0 = entry["classes"]["Derived"]["vtables"][0]["vtable_rva"]
        .as_u64()
        .unwrap() as u32;
    let derived_vt1 = entry["classes"]["Derived"]["vtables"][1]["vtable_rva"]
        .as_u64()
        .unwrap() as u32;
    let vt0_xref = cg
        .xrefs_to(derived_vt0)
        .into_iter()
        .find(|x| x.func_rva == make_derived_rva && x.is_lea)
        .unwrap_or_else(|| panic!("{key}: make_derived missing lea xref to Derived primary vtable"));
    assert_eq!(vt0_xref.kind, XrefKind::DataRef);
    assert!(vt0_xref.dest_reg.is_some());
    assert_eq!(vt0_xref.stored_to.as_ref().map(|s| s.offset), Some(0));

    let vt1_xref = cg
        .xrefs_to(derived_vt1)
        .into_iter()
        .find(|x| x.func_rva == make_derived_rva && x.is_lea)
        .unwrap_or_else(|| panic!("{key}: make_derived missing lea xref to Derived secondary vtable"));
    assert_eq!(vt1_xref.stored_to.as_ref().map(|s| s.offset), Some(16));

    // 9. MSVC MI `this`-adjustor thunks (`Derived::render_thunk_BaseB`, `LeafDerived::render_thunk_BaseB`).
    for class_name in ["Derived", "LeafDerived"] {
        for adj in entry["classes"][class_name]["adjustor_thunks"]
            .as_array()
            .unwrap()
        {
            let thunk_rva = adj["thunk_rva"].as_u64().unwrap() as u32;
            let target_rva = adj["target_rva"].as_u64().unwrap() as u32;
            let disp = adj["displacement"].as_i64().unwrap();
            let thunk_fn = cg
                .func(thunk_rva)
                .unwrap_or_else(|| panic!("{key}: missing adjustor thunk at 0x{thunk_rva:x}"));
            assert!(thunk_fn.is_thunk);
            assert_eq!(
                thunk_fn.thunk_target,
                Some(ThunkTarget::ThisAdjustor {
                    target_rva,
                    displacement: disp,
                })
            );
        }
    }

    // 10. Full CallGraph JSON round-trip preserves exact equality and working indices.
    let json = cg.to_json().expect("CallGraph::to_json");
    let roundtripped = CallGraph::from_json(&json).expect("CallGraph::from_json");
    assert_eq!(cg, roundtripped);
    assert_eq!(
        roundtripped.func_containing(chained_cold + 4).map(|f| f.primary_rva),
        Some(chained_prim)
    );
}

#[test]
fn fixture_v1_callgraph_matches_manifest() {
    let manifest = load_manifest();
    verify_common_fixture_invariants(&manifest, "v1");

    let entry = &manifest["v1"];
    let (pe, cg) = open_fixture(&manifest, "v1");

    // Direct call chain: `entry_alpha -> mid_beta -> leaf_gamma`.
    let alpha = export_rva(entry, "entry_alpha");
    let beta = export_rva(entry, "mid_beta");
    let gamma = export_rva(entry, "leaf_gamma");

    // Direct callers.
    assert!(cg
        .callers(beta)
        .iter()
        .any(|e| e.caller_rva == alpha && e.kind == CallKind::DirectCall));
    assert!(cg
        .callers(gamma)
        .iter()
        .any(|e| e.caller_rva == beta && e.kind == CallKind::DirectCall));

    // Bounded-depth BFS callees from entry_alpha.
    let depth1 = cg.callees(alpha, 1);
    assert_eq!(depth1.len(), 1);
    assert_eq!(depth1[0].rva, beta);
    assert_eq!(depth1[0].depth, 1);
    assert_eq!(depth1[0].kind, CallKind::DirectCall);

    let depth2 = cg.callees(alpha, 2);
    assert_eq!(depth2.len(), 2);
    assert!(depth2.iter().any(|n| n.rva == beta && n.depth == 1));
    assert!(depth2
        .iter()
        .any(|n| n.rva == gamma && n.depth == 2 && n.via_rva == beta));

    // Shortest path from entry_alpha to leaf_gamma goes through mid_beta.
    assert_eq!(
        cg.shortest_paths(alpha, gamma, 5, 5),
        vec![vec![alpha, beta, gamma]]
    );
    // Respects max_depth cutoff.
    assert!(cg.shortest_paths(alpha, gamma, 1, 5).is_empty());

    // ASCII & UTF-16LE string xrefs (`CALLSCOPE_ANCHOR_ALPHA`, `CALLSCOPE_WIDE_BETA`, `CALLSCOPE_HOOK_TARGET`).
    let alpha_str = cg.string_xrefs(&pe, "CALLSCOPE_ANCHOR_ALPHA");
    assert_eq!(alpha_str.len(), 1);
    assert!(!alpha_str[0].0.wide);
    assert!(alpha_str[0]
        .1
        .iter()
        .any(|x| x.func_rva == alpha && x.kind == XrefKind::StringRef));

    let wide_str = cg.string_xrefs(&pe, "CALLSCOPE_WIDE_BETA");
    assert_eq!(wide_str.len(), 1);
    assert!(wide_str[0].0.wide);
    assert!(wide_str[0]
        .1
        .iter()
        .any(|x| x.func_rva == beta && x.kind == XrefKind::StringRef));

    let hook_str = cg.string_xrefs(&pe, "CALLSCOPE_HOOK_TARGET");
    assert_eq!(hook_str.len(), 1);
    assert!(hook_str[0]
        .1
        .iter()
        .any(|x| x.func_rva == export_rva(entry, "hook_clean_frame")));

    // `vtable_slot_callsites(0x10)` finds both `dispatch_all` and `dispatch_local_leaf` slot-2 vcalls.
    let slot2_calls = cg.vtable_slot_callsites(0x10);
    assert!(slot2_calls
        .iter()
        .any(|c| c.caller_rva == export_rva(entry, "dispatch_all")));
    assert!(slot2_calls
        .iter()
        .any(|c| c.caller_rva == export_rva(entry, "dispatch_local_leaf")));

    // Summary consistency sanity checks.
    let sum = cg.summary();
    assert_eq!(sum.function_count, cg.functions.len());
    assert!(sum.inferred_leaf_count >= 1);
    assert_eq!(sum.cold_chunk_function_count, 1);
    assert!(sum.icf_group_count >= 1);
    assert!(sum.masked_icf_group_count >= 2);
}

#[test]
fn fixture_v2_callgraph_reflects_inlined_mid_beta_and_shifted_vtable_slot() {
    let manifest = load_manifest();
    verify_common_fixture_invariants(&manifest, "v2");

    let entry = &manifest["v2"];
    let (pe, cg) = open_fixture(&manifest, "v2");

    // In v2, `mid_beta` was force-inlined into `entry_alpha`, so `entry_alpha` calls `leaf_gamma` directly
    // and references BOTH `CALLSCOPE_ANCHOR_ALPHA` and `CALLSCOPE_WIDE_BETA`!
    let alpha = export_rva(entry, "entry_alpha");
    let gamma = export_rva(entry, "leaf_gamma");

    assert_eq!(cg.shortest_paths(alpha, gamma, 5, 5), vec![vec![alpha, gamma]]);

    let alpha_strings: Vec<&str> = cg
        .strings_referenced_by(&pe, alpha)
        .into_iter()
        .map(|s| s.value.as_str())
        .collect();
    assert!(alpha_strings.contains(&"CALLSCOPE_ANCHOR_ALPHA"));
    assert!(alpha_strings.contains(&"CALLSCOPE_WIDE_BETA"));

    // In v2, `BaseA::compute` shifted from slot 2 (0x10) -> slot 3 (0x18).
    let slot3_calls = cg.vtable_slot_callsites(0x18);
    assert!(slot3_calls
        .iter()
        .any(|c| c.caller_rva == export_rva(entry, "dispatch_all")));
}

#[test]
fn chunked_low_ram_callgraph_matches_fast_build_bit_for_bit() {
    let manifest = load_manifest();
    for key in ["v1", "v2"] {
        let (pe, fast) = open_fixture(&manifest, key);

        let balanced = CallGraph::build_with_options(
            &pe,
            &graph::GraphBuildOptions {
                batch_size: 4,
                sequential: false,
                include_unreferenced: false,
            },
        );
        let low_ram = CallGraph::build_with_options(
            &pe,
            &graph::GraphBuildOptions {
                batch_size: 3,
                sequential: true,
                include_unreferenced: false,
            },
        );

        for (label, other) in [("balanced", &balanced), ("low_ram", &low_ram)] {
            assert_eq!(fast.functions, other.functions, "{key}/{label}: functions differ");
            assert_eq!(fast.call_edges, other.call_edges, "{key}/{label}: call_edges differ");
            assert_eq!(
                fast.indirect_calls, other.indirect_calls,
                "{key}/{label}: indirect_calls differ"
            );
            assert_eq!(fast.data_xrefs, other.data_xrefs, "{key}/{label}: data_xrefs differ");
            assert_eq!(
                fast.data_ptr_xrefs, other.data_ptr_xrefs,
                "{key}/{label}: data_ptr_xrefs differ"
            );
            assert_eq!(
                fast.intra_branches, other.intra_branches,
                "{key}/{label}: intra_branches differ"
            );
            assert_eq!(fast.icf_groups, other.icf_groups, "{key}/{label}: icf_groups differ");
            assert_eq!(
                fast.masked_icf_groups, other.masked_icf_groups,
                "{key}/{label}: masked_icf_groups differ"
            );
            assert_eq!(fast.summary(), other.summary(), "{key}/{label}: summary differs");
        }

        // Verify in-batch cooperative memory check trips immediately on tiny explicit cap.
        let tiny_guard = pe64::MemoryGuard::from_options(
            pe64::MemoryLimitSpec::Bytes(1),
            pe64::StorageLimitSpec::Unlimited,
            None,
            false,
        );
        let err = CallGraph::build_checked(&pe, &graph::GraphBuildOptions::default(), Some(&tiny_guard))
            .unwrap_err();
        assert_eq!(err.kind, pe64::ResourceKind::Memory);
    }
}

