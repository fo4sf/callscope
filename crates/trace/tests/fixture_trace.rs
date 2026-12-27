use std::path::PathBuf;

use graph::{CallGraph, IndirectKind};
use pe64::Pe64;
use rtti::RttiIndex;
use serde_json::Value;
use trace::{
    merge_trace, parse_trace_jsonl_file, unwind_context, unwind_minidump, ContextAmd64,
    EdgeProvenance, FrameEdgeMatch, MemoryRange, MergedCallGraph, Minidump, MinidumpHeader,
    MinidumpMemory, MinidumpModule, UnwindMethod, UnwindOptions, UnwindStopReason,
    MINIDUMP_SIGNATURE,
};

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn load_manifest() -> Value {
    let path = workspace_root().join("fixtures/build/fixture_manifest.json");
    let raw = std::fs::read_to_string(&path).expect("read fixture_manifest.json");
    serde_json::from_str(&raw).expect("parse fixture_manifest.json")
}

fn export_rva(v1: &Value, name: &str) -> u32 {
    v1["exports"][name]
        .as_u64()
        .unwrap_or_else(|| panic!("missing export {name}")) as u32
}

fn internal_rva(v1: &Value, name: &str) -> u32 {
    v1["internal_symbols"][name]
        .as_u64()
        .unwrap_or_else(|| panic!("missing internal symbol {name}")) as u32
}

#[test]
fn unwinds_fixture_v1_minidump_and_rejects_planted_stale_pointer() {
    let root = workspace_root();
    let manifest = load_manifest();
    let v1 = &manifest["v1"];
    let dmp_meta = &manifest["minidump"];

    let pe = Pe64::open(root.join("fixtures/build/fixture_v1.dll")).expect("open fixture_v1.dll");
    let graph = CallGraph::build(&pe);
    let rtti = RttiIndex::scan(&pe, &graph);
    let dump =
        Minidump::open(root.join("fixtures/build/fixture_v1.dmp")).expect("open fixture_v1.dmp");

    // 1. Verify MDMP header, modules, threads, and Memory64ListStream.
    assert_eq!(dump.header.signature, MINIDUMP_SIGNATURE);
    assert_eq!(dump.modules.len(), 1);
    assert_eq!(
        dump.modules[0].name,
        dmp_meta["module_name"].as_str().unwrap()
    );
    assert_eq!(
        dump.modules[0].base_of_image,
        dmp_meta["module_base"].as_u64().unwrap()
    );
    assert_eq!(dump.modules[0].size_of_image, pe.size_of_image);
    assert_eq!(dump.threads.len(), 1);
    assert_eq!(
        dump.threads[0].thread_id,
        dmp_meta["thread_id"].as_u64().unwrap() as u32
    );

    let initial_rsp = dmp_meta["initial_rsp"].as_u64().unwrap();
    let stale_meta = &dmp_meta["planted_stale_pointer"];
    let stale_stack_va = stale_meta["stack_va"].as_u64().unwrap();
    let stale_target_va = stale_meta["target_va"].as_u64().unwrap();
    let stale_target_rva = stale_meta["target_rva"].as_u64().unwrap() as u32;
    assert_eq!(dump.memory.read_u64(stale_stack_va), Some(stale_target_va));
    assert_eq!(
        dump.threads[0].context.as_ref().unwrap().rsp,
        initial_rsp
    );

    // 2. Run true Win64 .pdata/.xdata virtual stack unwinder.
    let report = unwind_minidump(&pe, &graph, &rtti, &dump, &UnwindOptions::default());
    assert_eq!(
        report.thread_id,
        dmp_meta["thread_id"].as_u64().unwrap() as u32
    );
    assert_eq!(report.module_base_va, pe.image_base);
    assert_eq!(report.stop_reason, UnwindStopReason::NullReturnAddress);

    // 3. Verify EXACT 3 frames `[leaf_gamma, mid_beta, entry_alpha]` match manifest ground truth.
    let expected_frames = dmp_meta["expected_frames"].as_array().unwrap();
    assert_eq!(report.frames.len(), expected_frames.len());
    assert_eq!(report.frames.len(), 3);

    for (frame, exp) in report.frames.iter().zip(expected_frames.iter()) {
        let exp_idx = exp["index"].as_u64().unwrap() as usize;
        let exp_func_name = exp["function"].as_str().unwrap();
        let exp_func_rva = exp["func_rva"].as_u64().unwrap() as u32;
        let exp_rip_rva = exp["rip_rva"].as_u64().unwrap() as u32;
        let exp_rsp = exp["rsp"].as_u64().unwrap();

        assert_eq!(frame.index, exp_idx);
        assert_eq!(frame.symbol_name.as_deref(), Some(exp_func_name));
        assert_eq!(frame.func_primary_rva, Some(exp_func_rva));
        assert_eq!(frame.rva, Some(exp_rip_rva));
        assert_eq!(frame.rip_va, pe.image_base + exp_rip_rva as u64);
        assert_eq!(frame.func_offset, Some(exp_rip_rva - exp_func_rva));
        assert_eq!(frame.rsp, exp_rsp);
        assert_eq!(frame.unwind_method, UnwindMethod::Xdata);
    }

    // 4. Verify return frames back up to exact preceding `call` instructions.
    let chain_calls = &v1["chain_calls"];
    assert_eq!(report.frames[0].callsite_rva, None);
    assert_eq!(
        report.frames[1].callsite_rva,
        Some(chain_calls["mid_to_leaf_callsite_rva"].as_u64().unwrap() as u32)
    );
    assert_eq!(
        report.frames[2].callsite_rva,
        Some(chain_calls["entry_to_mid_callsite_rva"].as_u64().unwrap() as u32)
    );

    // 5. Verify static CallGraph projection (`entry_alpha -> mid_beta -> leaf_gamma`).
    assert!(report.graph_path_verified);
    assert_eq!(report.frame_edges.len(), 2);
    for edge_check in &report.frame_edges {
        assert!(edge_check.verified);
        assert_eq!(edge_check.match_kind, FrameEdgeMatch::StaticDirect);
    }

    // 6. Verify diagnostic comparison catches the planted stale return pointer (`tail_target+4`)!
    assert_eq!(report.raw_stack_scan_candidates.len(), 3);
    assert_eq!(report.rejected_stale_pointers.len(), 1);
    let stale = &report.rejected_stale_pointers[0];
    assert_eq!(stale.stack_va, stale_stack_va);
    assert_eq!(stale.target_va, stale_target_va);
    assert_eq!(stale.target_rva, stale_target_rva);
    assert_eq!(stale.symbol_name.as_deref(), Some("tail_target"));
    assert!(!stale.accepted_by_unwind);

    // Ensure none of the unwound frames were fooled by the stale pointer.
    assert!(report.frames.iter().all(|f| f.rva != Some(stale_target_rva)));

    // 7. Verify full serde JSON round-trip.
    let json = report.to_json().expect("serialize UnwindReport");
    let decoded: trace::UnwindReport = serde_json::from_str(&json).expect("deserialize UnwindReport");
    assert_eq!(decoded, report);
}

#[test]
fn unwinds_chained_cold_chunk_inferred_leaf_and_rtti_vcall_with_external_boundary() {
    let root = workspace_root();
    let manifest = load_manifest();
    let v1 = &manifest["v1"];

    let pe = Pe64::open(root.join("fixtures/build/fixture_v1.dll")).expect("open fixture_v1.dll");
    let graph = CallGraph::build(&pe);
    let rtti = RttiIndex::scan(&pe, &graph);
    let symbols = pe.symbol_table();

    let make_dump = |stack_base: u64, words: &[u64], extra_mod: Option<MinidumpModule>| -> Minidump {
        let mut data = Vec::with_capacity(words.len() * 8);
        for &w in words {
            data.extend_from_slice(&w.to_le_bytes());
        }
        let mut modules = vec![MinidumpModule {
            base_of_image: pe.image_base,
            size_of_image: pe.size_of_image,
            check_sum: 0,
            time_date_stamp: 0,
            name: r"C:\fixture\fixture_v1.dll".to_string(),
        }];
        if let Some(m) = extra_mod {
            modules.push(m);
        }
        Minidump {
            header: MinidumpHeader {
                signature: MINIDUMP_SIGNATURE,
                version: 0xA793,
                number_of_streams: 0,
                stream_directory_rva: 32,
                check_sum: 0,
                time_date_stamp: 0,
                flags: 0,
            },
            directory: Vec::new(),
            modules,
            threads: Vec::new(),
            exception: None,
            memory: MinidumpMemory::from_ranges(vec![MemoryRange {
                start_va: stack_base,
                data,
            }]),
        }
    };

    // Case A: Crash inside `hook_chained_cold_coldpart` (`UNW_FLAG_CHAININFO` -> `hook_chained_cold`).
    // Primary prologue: `push rbx; push rsi; sub rsp, 0x28` => 0x38 bytes (7 qwords) below retaddr.
    let cold_rva = internal_rva(v1, "hook_chained_cold_coldpart");
    let primary_rva = export_rva(v1, "hook_chained_cold");
    let stack_base = 0x7F00_2000_0000u64;
    let dump_cold = make_dump(
        stack_base,
        &[
            0, 0, 0, 0, 0, // 0x28 local alloc
            0x6666,        // saved rsi
            0x3333,        // saved rbx
            0,             // clean null terminator
        ],
        None,
    );
    let mut gprs = [0u64; 16];
    gprs[4] = stack_base;
    let ctx = ContextAmd64::from_gprs(pe.rva_to_va(cold_rva + 7), gprs);
    let rep_cold = unwind_context(
        &pe,
        &graph,
        &rtti,
        &symbols,
        &dump_cold,
        1,
        &ctx,
        pe.image_base,
        Some(r"C:\fixture\fixture_v1.dll".into()),
        &UnwindOptions::default(),
    );
    assert_eq!(rep_cold.frames.len(), 1);
    assert_eq!(rep_cold.frames[0].unwind_method, UnwindMethod::XdataChained);
    assert_eq!(rep_cold.frames[0].func_primary_rva, Some(primary_rva));
    assert_eq!(
        rep_cold.frames[0].symbol_name.as_deref(),
        Some("hook_chained_cold")
    );
    assert_eq!(rep_cold.stop_reason, UnwindStopReason::NullReturnAddress);

    // Case B: Crash inside non-`.pdata` true leaf `inferred_leaf_helper` called by `call_inferred_leaf`.
    // `call_inferred_leaf`: `sub rsp, 0x28` (4B) + `call inferred_leaf_helper` (5B) => return RVA = caller + 9.
    let leaf_rva = internal_rva(v1, "inferred_leaf_helper");
    let caller_rva = export_rva(v1, "call_inferred_leaf");
    let caller_ret_va = pe.rva_to_va(caller_rva + 9);
    let dump_leaf = make_dump(
        stack_base,
        &[
            caller_ret_va, // [rsp] = return address into call_inferred_leaf
            0, 0, 0, 0, 0, // call_inferred_leaf's `sub rsp, 0x28` (5 qwords)
            0,             // terminator
        ],
        None,
    );
    let mut leaf_gprs = [0u64; 16];
    leaf_gprs[4] = stack_base;
    let leaf_ctx = ContextAmd64::from_gprs(pe.rva_to_va(leaf_rva + 4), leaf_gprs);
    let rep_leaf = unwind_context(
        &pe,
        &graph,
        &rtti,
        &symbols,
        &dump_leaf,
        2,
        &leaf_ctx,
        pe.image_base,
        Some(r"C:\fixture\fixture_v1.dll".into()),
        &UnwindOptions::default(),
    );
    assert_eq!(rep_leaf.frames.len(), 2);
    assert_eq!(rep_leaf.frames[0].unwind_method, UnwindMethod::Leaf);
    assert_eq!(rep_leaf.frames[0].func_primary_rva, Some(leaf_rva));
    assert_eq!(rep_leaf.frames[1].unwind_method, UnwindMethod::Xdata);
    assert_eq!(rep_leaf.frames[1].func_primary_rva, Some(caller_rva));
    assert_eq!(
        rep_leaf.frames[1].symbol_name.as_deref(),
        Some("call_inferred_leaf")
    );
    assert_eq!(rep_leaf.frames[1].callsite_rva, Some(caller_rva + 4));
    assert!(rep_leaf.graph_path_verified);
    assert_eq!(rep_leaf.frame_edges[0].match_kind, FrameEdgeMatch::StaticDirect);

    // Case C: Crash inside RTTI virtual method `LeafDerived::compute`, called via vcall from
    // `dispatch_all` (`call [rax+0x10]` at 4408 -> return RVA 4411), called from external kernel32.dll!
    let leaf_compute_rva = internal_rva(v1, "LeafDerived::compute");
    let dispatch_all_rva = export_rva(v1, "dispatch_all");
    let compute_site_rva = 4408u32;
    let compute_ret_va = pe.rva_to_va(compute_site_rva + 3); // `ff 50 10` is 3 bytes
    let kernel32_va = 0x7FF8_1000_1234u64;

    // Inspect exact stack allocation sizes from PE .xdata for LeafDerived::compute and dispatch_all.
    let f0_ui = pe
        .unwind_for_rf(pe.runtime_func_containing(leaf_compute_rva).unwrap())
        .unwrap();
    let f1_ui = pe
        .unwind_for_rf(pe.runtime_func_containing(dispatch_all_rva).unwrap())
        .unwrap();
    let f0_words = (f0_ui.stack_alloc_bytes() / 8) as usize;
    let f1_words = (f1_ui.stack_alloc_bytes() / 8) as usize;

    let mut vcall_stack = vec![0u64; f0_words + 1 + f1_words + 1];
    vcall_stack[f0_words] = compute_ret_va;
    vcall_stack[f0_words + 1 + f1_words] = kernel32_va;

    let dump_vcall = make_dump(
        stack_base,
        &vcall_stack,
        Some(MinidumpModule {
            base_of_image: 0x7FF8_1000_0000,
            size_of_image: 0x0010_0000,
            check_sum: 0,
            time_date_stamp: 0,
            name: r"C:\Windows\System32\kernel32.dll".to_string(),
        }),
    );
    let mut vc_gprs = [0u64; 16];
    vc_gprs[4] = stack_base;
    let vc_ctx = ContextAmd64::from_gprs(
        pe.rva_to_va(leaf_compute_rva + f0_ui.prolog_size as u32 + 2),
        vc_gprs,
    );
    let rep_vc = unwind_context(
        &pe,
        &graph,
        &rtti,
        &symbols,
        &dump_vcall,
        3,
        &vc_ctx,
        pe.image_base,
        Some(r"C:\fixture\fixture_v1.dll".into()),
        &UnwindOptions::default(),
    );
    assert_eq!(rep_vc.frames.len(), 3);
    assert_eq!(rep_vc.frames[0].func_primary_rva, Some(leaf_compute_rva));
    let slot = rep_vc.frames[0]
        .rtti_class_slot
        .as_ref()
        .expect("LeafDerived::compute must have RTTI vtable slot annotation");
    assert_eq!(slot.class_name, "LeafDerived");
    assert_eq!(slot.subobject_offset, 0);
    assert_eq!(slot.slot_index, 2);

    assert_eq!(rep_vc.frames[1].func_primary_rva, Some(dispatch_all_rva));
    assert_eq!(rep_vc.frames[1].callsite_rva, Some(compute_site_rva));
    assert_eq!(
        rep_vc.frame_edges[0].match_kind,
        FrameEdgeMatch::StaticVcallCandidate
    );
    assert!(rep_vc.frame_edges[0].verified);

    assert_eq!(rep_vc.frames[2].unwind_method, UnwindMethod::ExternalModule);
    assert_eq!(
        rep_vc.frames[2].module_name.as_deref(),
        Some(r"C:\Windows\System32\kernel32.dll")
    );
    assert_eq!(rep_vc.stop_reason, UnwindStopReason::ExternalModuleBoundary);
}

#[test]
fn merges_fixture_v1_trace_resolves_indirect_and_rtti_vcalls_and_enables_fused_paths() {
    let root = workspace_root();
    let manifest = load_manifest();
    let v1 = &manifest["v1"];
    let trace_meta = &manifest["trace"];

    let pe = Pe64::open(root.join("fixtures/build/fixture_v1.dll")).expect("open fixture_v1.dll");
    let graph = CallGraph::build(&pe);
    let rtti = RttiIndex::scan(&pe, &graph);

    let trace_edges = parse_trace_jsonl_file(root.join("fixtures/build/fixture_v1.trace.jsonl"))
        .expect("parse fixture_v1.trace.jsonl");
    assert_eq!(
        trace_edges.len(),
        trace_meta["edge_count"].as_u64().unwrap() as usize
    );
    assert_eq!(trace_edges.len(), 6);

    let invoke_rva = export_rva(v1, "invoke_callback");
    let invoke_site = v1["callbacks"]["invoke_callsite_rva"].as_u64().unwrap() as u32;
    let cb_add = export_rva(v1, "callback_add");
    let cb_mul = export_rva(v1, "callback_mul");
    let dispatch_all = export_rva(v1, "dispatch_all");
    let derived_compute = internal_rva(v1, "Derived::compute");
    let leaf_compute = internal_rva(v1, "LeafDerived::compute");
    let base_a_compute = internal_rva(v1, "BaseA::compute");
    let derived_render = internal_rva(v1, "Derived::render");
    let leaf_render = internal_rva(v1, "LeafDerived::render");
    let entry_alpha = export_rva(v1, "entry_alpha");
    let mid_beta = export_rva(v1, "mid_beta");
    let leaf_gamma = export_rva(v1, "leaf_gamma");
    let tail_caller = export_rva(v1, "tail_caller");
    let tail_target = export_rva(v1, "tail_target");
    let hook_clean = export_rva(v1, "hook_clean_frame");

    // Static graph alone CANNOT find a path from `invoke_callback` to `callback_add` (`call rax`).
    assert!(graph.shortest_paths(invoke_rva, cb_add, 8, 1).is_empty());

    // Merge dynamic trace onto static CallGraph + RttiIndex.
    let merged = merge_trace(&pe, &graph, &rtti, &trace_edges);

    // 1. `invoke_callback -> callback_add` & `callback_mul` are `DynamicOnly` newly discovered edges!
    assert_eq!(merged.newly_discovered_edges.len(), 2);
    for (target, exp_count) in [(cb_add, 42u64), (cb_mul, 17u64)] {
        let edge = merged
            .newly_discovered_edges
            .iter()
            .find(|e| e.caller_rva == invoke_rva && e.callee_rva == target)
            .expect("expected DynamicOnly callback edge");
        assert_eq!(edge.site_rva, invoke_site);
        assert_eq!(edge.provenance, EdgeProvenance::DynamicOnly);
        assert_eq!(edge.static_kind, None);
        assert_eq!(edge.indirect_kind, Some(IndirectKind::RegDirect));
        assert_eq!(edge.dynamic_count, exp_count);
    }

    // 2. `resolved_indirect_sites` captures `invoke_callback`'s `RegDirect` site AND `dispatch_all`'s 2 vcall sites!
    assert_eq!(merged.resolved_indirect_sites.len(), 3);
    let invoke_resolved = merged
        .resolved_site(invoke_site)
        .expect("resolved invoke_callback site");
    assert_eq!(invoke_resolved.caller_rva, invoke_rva);
    assert_eq!(
        invoke_resolved.caller_symbol.as_deref(),
        Some("invoke_callback")
    );
    assert_eq!(
        invoke_resolved.static_indirect_kind,
        Some(IndirectKind::RegDirect)
    );
    assert_eq!(invoke_resolved.total_dynamic_count, 59);
    assert_eq!(invoke_resolved.observed_targets.len(), 2);
    assert_eq!(invoke_resolved.observed_targets[0].callee_rva, cb_add);
    assert_eq!(
        invoke_resolved.observed_targets[0].symbol_name.as_deref(),
        Some("callback_add")
    );
    assert_eq!(invoke_resolved.observed_targets[1].callee_rva, cb_mul);
    assert_eq!(
        invoke_resolved.observed_targets[1].symbol_name.as_deref(),
        Some("callback_mul")
    );

    // 3. `dispatch_all` virtual calls upgraded to `StaticAndDynamic` with exact concrete RTTI classes via `rcx_col_rva`!
    let compute_site = 4408u32;
    let render_site = 4423u32;

    let find_edge = |site: u32, callee: u32| {
        merged
            .edges_at_site(site)
            .into_iter()
            .find(|e| e.callee_rva == callee)
            .unwrap_or_else(|| panic!("missing edge at site {site} -> {callee}"))
    };

    let e_der_comp = find_edge(compute_site, derived_compute);
    assert_eq!(e_der_comp.provenance, EdgeProvenance::StaticAndDynamic);
    assert_eq!(
        e_der_comp.static_kind,
        Some(EdgeProvenance::StaticVtableResolved)
    );
    assert_eq!(e_der_comp.dynamic_count, 100);
    assert_eq!(e_der_comp.runtime_rtti_classes.len(), 1);
    assert_eq!(e_der_comp.runtime_rtti_classes[0].class_name, "Derived");
    assert!(e_der_comp.runtime_rtti_classes[0].is_primary);
    assert_eq!(e_der_comp.runtime_rtti_classes[0].subobject_offset, 0);

    let e_leaf_comp = find_edge(compute_site, leaf_compute);
    assert_eq!(e_leaf_comp.provenance, EdgeProvenance::StaticAndDynamic);
    assert_eq!(e_leaf_comp.dynamic_count, 64);
    assert_eq!(e_leaf_comp.runtime_class_names(), vec!["LeafDerived"]);
    assert!(e_leaf_comp.runtime_rtti_classes[0].is_primary);

    // BaseA::compute was statically possible at slot 2, but NEVER hit dynamically -> remains `StaticVtableResolved`!
    let e_base_comp = find_edge(compute_site, base_a_compute);
    assert_eq!(e_base_comp.provenance, EdgeProvenance::StaticVtableResolved);
    assert_eq!(e_base_comp.dynamic_count, 0);
    assert!(e_base_comp.runtime_rtti_classes.is_empty());

    // BaseB secondary COLs (`subobject_offset == 16`, `base_subobject == Some("BaseB")`)!
    let e_der_rend = find_edge(render_site, derived_render);
    assert_eq!(e_der_rend.provenance, EdgeProvenance::StaticAndDynamic);
    assert_eq!(e_der_rend.dynamic_count, 31);
    assert_eq!(e_der_rend.runtime_rtti_classes.len(), 1);
    assert_eq!(e_der_rend.runtime_rtti_classes[0].class_name, "Derived");
    assert!(!e_der_rend.runtime_rtti_classes[0].is_primary);
    assert_eq!(e_der_rend.runtime_rtti_classes[0].subobject_offset, 16);
    assert_eq!(
        e_der_rend.runtime_rtti_classes[0].base_subobject.as_deref(),
        Some("BaseB")
    );

    let e_leaf_rend = find_edge(render_site, leaf_render);
    assert_eq!(e_leaf_rend.provenance, EdgeProvenance::StaticAndDynamic);
    assert_eq!(e_leaf_rend.dynamic_count, 19);
    assert_eq!(e_leaf_rend.runtime_rtti_classes.len(), 1);
    assert_eq!(e_leaf_rend.runtime_rtti_classes[0].class_name, "LeafDerived");
    assert!(!e_leaf_rend.runtime_rtti_classes[0].is_primary);
    assert_eq!(e_leaf_rend.runtime_rtti_classes[0].subobject_offset, 16);
    assert_eq!(
        e_leaf_rend.runtime_rtti_classes[0].base_subobject.as_deref(),
        Some("BaseB")
    );

    // 4. Static direct, tail, and import edges keep their exact provenances.
    assert!(merged
        .callees(entry_alpha)
        .iter()
        .any(|e| e.callee_rva == mid_beta && e.provenance == EdgeProvenance::StaticDirect));
    assert!(merged
        .callees(tail_caller)
        .iter()
        .any(|e| e.callee_rva == tail_target && e.provenance == EdgeProvenance::StaticTail));
    assert!(merged
        .callees(leaf_gamma)
        .iter()
        .any(|e| e.provenance == EdgeProvenance::StaticImport && e.import.is_some()));

    // 5. Fused graph queries: `shortest_path`, `callers`, `callees` now cross `invoke_callback -> callback_add`!
    assert_eq!(
        merged.shortest_path(invoke_rva, cb_add),
        Some(vec![invoke_rva, cb_add])
    );
    assert_eq!(
        merged.shortest_path(invoke_rva, cb_mul),
        Some(vec![invoke_rva, cb_mul])
    );
    let hops = merged
        .shortest_path_with_edges(invoke_rva, cb_add)
        .expect("fused edge path");
    assert_eq!(hops.len(), 1);
    assert_eq!(hops[0].provenance, EdgeProvenance::DynamicOnly);

    assert_eq!(
        merged.shortest_path(entry_alpha, leaf_gamma),
        Some(vec![entry_alpha, mid_beta, leaf_gamma])
    );
    assert_eq!(
        merged.shortest_path(dispatch_all, leaf_render),
        Some(vec![dispatch_all, leaf_render])
    );
    assert!(merged
        .callers(cb_add)
        .iter()
        .any(|e| e.caller_rva == invoke_rva));

    // 6. `dead_or_unobserved_hooks` distinguishes hit vs never-hit hook candidates!
    let hook_list = [cb_add, cb_mul, derived_compute, hook_clean, leaf_gamma];
    let coverage = merged.dead_or_unobserved_hooks(&pe, Some(&hook_list));
    assert_eq!(coverage.total_hooks, 5);
    assert_eq!(coverage.observed_count, 3);
    assert_eq!(coverage.unobserved_count, 2);
    assert_eq!(coverage.observed_rvas, vec![cb_add, cb_mul, derived_compute]);
    assert_eq!(coverage.unobserved_rvas, vec![hook_clean, leaf_gamma]);

    let all_coverage = merged.dead_or_unobserved_hooks(&pe, None);
    assert_eq!(all_coverage.total_hooks, merged.known_functions.len());
    assert!(all_coverage.observed_rvas.contains(&cb_add));
    assert!(all_coverage.unobserved_rvas.contains(&hook_clean));

    // 7. Summary & JSON round-trip with automatic index rebuild.
    let summary = merged.summary();
    assert_eq!(summary.dynamic_only_count, 2);
    assert_eq!(summary.static_and_dynamic_count, 4);
    assert_eq!(summary.total_dynamic_hits, 42 + 17 + 100 + 64 + 31 + 19);
    assert_eq!(summary.resolved_indirect_site_count, 3);
    assert_eq!(summary.runtime_rtti_annotated_edge_count, 4);

    let json = merged.to_json().expect("serialize MergedCallGraph");
    let restored = MergedCallGraph::from_json(&json).expect("deserialize MergedCallGraph");
    assert_eq!(restored, merged);
    assert_eq!(
        restored.shortest_path(invoke_rva, cb_add),
        Some(vec![invoke_rva, cb_add])
    );
    assert!(restored.resolved_site(invoke_site).is_some());
}

#[test]
fn merges_truncated_vcall_site_as_static_and_dynamic_with_full_candidate_count() {
    let root = workspace_root();
    let pe = Pe64::open(root.join("fixtures/build/fixture_v1.dll")).expect("open fixture_v1.dll");
    let graph = CallGraph::build(&pe);
    let rtti = RttiIndex::scan_with_options(
        &pe,
        &graph,
        rtti::RttiScanOptions {
            resolve_vcalls: true,
            max_inline_candidates: 1,
        },
    );

    let vc = rtti
        .vcall_resolutions
        .iter()
        .find(|v| v.candidates_truncated && v.candidate_count() > 1)
        .expect("fixture_v1 should have at least one truncated vcall with cap=1");
    let all_cands = rtti.vcall_candidates(vc);
    let chosen = all_cands
        .last()
        .expect("truncated vcall should expand to full candidates");
    assert!(
        !vc.candidates
            .iter()
            .any(|c| c.resolved_target_rva == chosen.resolved_target_rva),
        "chosen target should be outside inline candidates when truncated"
    );

    let trace_edges = vec![trace::TraceEdge {
        schema: trace::TRACE_EDGE_SCHEMA_V1.to_string(),
        caller_rva: vc.caller_rva,
        callsite_rva: vc.site_rva,
        callee_rva: chosen.resolved_target_rva,
        kind: "virtual_call".to_string(),
        count: 5,
        rcx_col_rva: None,
        note: None,
    }];
    let merged = merge_trace(&pe, &graph, &rtti, &trace_edges);

    let observed = merged
        .edges
        .iter()
        .find(|e| e.site_rva == vc.site_rva && e.callee_rva == chosen.resolved_target_rva)
        .expect("observed edge for truncated vcall target");
    assert_eq!(observed.provenance, EdgeProvenance::StaticAndDynamic);
    assert_eq!(
        observed.static_kind,
        Some(EdgeProvenance::StaticVtableResolved)
    );
    assert!(
        observed.static_rtti_classes.contains(&chosen.class_name),
        "static_rtti_classes {:?} should include {}",
        observed.static_rtti_classes,
        chosen.class_name
    );
    assert!(
        merged.newly_discovered_edges.is_empty(),
        "known RTTI target behind truncated vcall must not be flagged DynamicOnly"
    );

    let site = merged
        .resolved_site(vc.site_rva)
        .expect("resolved indirect site summary");
    assert_eq!(site.static_candidate_count, vc.candidate_count());
    assert!(site.static_candidate_count > 1);
}

#[test]
fn unwind_return_frame_at_func_end_resolves_via_rva_minus_one() {
    let root = workspace_root();
    let pe = Pe64::open(root.join("fixtures/build/fixture_v1.dll")).expect("open fixture_v1.dll");
    let graph = CallGraph::build(&pe);
    let rtti = RttiIndex::scan(&pe, &graph);
    let dump_meta = load_manifest();
    let v1 = &dump_meta["v1"];
    let leaf_rva = export_rva(v1, "leaf_gamma");
    let leaf_rf = pe
        .runtime_func_containing(leaf_rva)
        .expect("leaf_gamma runtime function");
    // Find a `.pdata` function immediately followed by another `.pdata` function with no gap,
    // or fall back to constructing a return address at `rf.end_rva` of any non-empty unwind entry.
    let caller_rf = pe
        .runtime_functions
        .iter()
        .find(|rf| {
            rf.end_rva > rf.begin_rva
                && pe
                    .runtime_func_containing(rf.end_rva)
                    .is_some_and(|next| next.begin_rva == rf.end_rva)
                && pe
                    .unwind_chain_for_rf(rf)
                    .iter()
                    .all(|u| u.codes.is_empty())
        })
        .or_else(|| {
            pe.runtime_functions
                .iter()
                .find(|rf| rf.end_rva > rf.begin_rva)
        })
        .expect("fixture_v1 has runtime functions");

    let base_va = pe.image_base;
    let stack_va = 0x0000_0070_0000_0000u64;
    let caller_ret_va = base_va + u64::from(caller_rf.end_rva);
    // Compute how many bytes `leaf_rf`'s unwind consumes before popping return address.
    let mut probe_regs = [0u64; 16];
    probe_regs[4] = stack_va;
    let leaf_chain = pe.unwind_chain_for_rf(leaf_rf);
    let leaf_prolog = leaf_rf.end_rva - leaf_rf.begin_rva;
    let dummy_mem = MinidumpMemory::from_ranges(vec![MemoryRange {
        start_va: stack_va,
        data: vec![0u8; 0x1000],
    }]);
    let probe = trace::apply_unwind_chain(&leaf_chain, leaf_prolog, &mut probe_regs, &dummy_mem);
    let ret_slot_va = match probe {
        trace::ChainUnwindOutcome::NextRip { ret_slot_va, .. } => ret_slot_va,
        other => panic!("unexpected leaf unwind outcome: {other:?}"),
    };
    let mut stack_data = vec![0u8; 0x1000];
    let ret_off = (ret_slot_va - stack_va) as usize;
    stack_data[ret_off..ret_off + 8].copy_from_slice(&caller_ret_va.to_le_bytes());

    let mut ctx_bytes = vec![0u8; trace::CONTEXT_AMD64_SIZE];
    ctx_bytes[0x30..0x34].copy_from_slice(&0x0010_001Fu32.to_le_bytes());
    ctx_bytes[0x78 + 4 * 8..0x78 + 5 * 8].copy_from_slice(&stack_va.to_le_bytes()); // rsp
    let leaf_rip = base_va + u64::from(leaf_rf.begin_rva + (leaf_rf.end_rva - leaf_rf.begin_rva) / 2);
    ctx_bytes[0xF8..0x100].copy_from_slice(&leaf_rip.to_le_bytes());
    let ctx = ContextAmd64::parse(&ctx_bytes).expect("parse ContextAmd64");

    let dump = Minidump {
        header: MinidumpHeader {
            signature: MINIDUMP_SIGNATURE,
            version: 0,
            number_of_streams: 0,
            stream_directory_rva: 0,
            check_sum: 0,
            time_date_stamp: 0,
            flags: 0,
        },
        directory: Vec::new(),
        modules: vec![MinidumpModule {
            base_of_image: base_va,
            size_of_image: pe.size_of_image,
            check_sum: 0,
            time_date_stamp: 0,
            name: "fixture_v1.dll".to_string(),
        }],
        threads: Vec::new(),
        exception: None,
        memory: MinidumpMemory::from_ranges(vec![MemoryRange {
            start_va: stack_va,
            data: stack_data,
        }]),
    };
    let symbols = pe.symbol_table();
    let report = unwind_context(
        &pe,
        &graph,
        &rtti,
        &symbols,
        &dump,
        1,
        &ctx,
        base_va,
        Some("fixture_v1.dll".to_string()),
        &UnwindOptions {
            max_frames: 2,
            ..UnwindOptions::default()
        },
    );
    assert!(
        report.frames.len() >= 2,
        "expected at least 2 unwound frames, got {:?}",
        report.frames
    );
    let expected_primary = pe
        .func_containing(caller_rf.end_rva.saturating_sub(1))
        .map(|f| f.primary_rva)
        .unwrap_or(caller_rf.begin_rva);
    assert_eq!(
        report.frames[1].func_primary_rva,
        Some(expected_primary),
        "return address at end_rva must resolve caller via rva - 1, not next function"
    );
}

