//! Real-binary integration tests for `crates/export` building a full `callmap.v1`
//! [`CallMapBundle`] across `fixture_v1.dll`, `fixture_v2.dll`, `fixture_v1.dmp`,
//! `fixture_v1.trace.jsonl`, `fixture_v1.versionlib.bin`, `fixture_v1_bad.versionlib.bin`,
//! and `fixture_manifest.json`.

use std::path::PathBuf;

use addrlib::{
    validate_addrlib, verify_contracts, AddrLib, ClassContract, ContractManifest,
    FunctionContract, SlotExpectation, CONTRACT_MANIFEST_SCHEMA,
};
use export::{
    check_clean_room_leaks, export_dot, export_html, export_mermaid_calls, export_mermaid_rtti,
    export_safe_summary_json, export_safe_summary_markdown, CallMapBundle, DiagramOptions,
    SafeSummaryReport, CALLMAP_SCHEMA_V1, SAFE_SUMMARY_SCHEMA_V1,
};
use graph::CallGraph;
use hookaudit::{audit_function, StrategyKind};
use pe64::Pe64;
use reloc::{relocate_binaries, relocate_hooks, HookSpec, RelocOptions};
use rtti::RttiIndex;
use serde_json::Value;
use trace::{merge_trace, parse_trace_jsonl_file, unwind_minidump_with_symbols, Minidump, UnwindOptions};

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
    let raw = std::fs::read_to_string(&path).expect("read fixture_manifest.json");
    serde_json::from_str(&raw).expect("parse fixture_manifest.json")
}

fn manifest_rva(manifest: &Value, build: &str, group: &str, name: &str) -> u32 {
    manifest[build][group][name]
        .as_u64()
        .unwrap_or_else(|| panic!("missing manifest[{build}][{group}][{name}]")) as u32
}

struct FullFixtureContext {
    manifest: Value,
    pe_v1: Pe64,
    graph_v1: CallGraph,
    rtti_v1: RttiIndex,
    bundle: CallMapBundle,
}

fn build_full_fixture_bundle() -> FullFixtureContext {
    let root = workspace_root();
    let manifest = load_manifest();

    let pe_v1 = Pe64::open(root.join("fixtures/build/fixture_v1.dll")).expect("open fixture_v1.dll");
    let pe_v2 = Pe64::open(root.join("fixtures/build/fixture_v2.dll")).expect("open fixture_v2.dll");
    let graph_v1 = CallGraph::build(&pe_v1);
    let graph_v2 = CallGraph::build(&pe_v2);
    let rtti_v1 = RttiIndex::scan(&pe_v1, &graph_v1);
    let rtti_v2 = RttiIndex::scan(&pe_v2, &graph_v2);

    let lib_v5 = AddrLib::open(root.join("fixtures/build/fixture_v1.versionlib.bin"))
        .expect("open fixture_v1.versionlib.bin");
    let symbols = lib_v5.to_symbol_table(&pe_v1);

    let dump = Minidump::open(root.join("fixtures/build/fixture_v1.dmp")).expect("open minidump");
    let unwind = unwind_minidump_with_symbols(
        &pe_v1,
        &graph_v1,
        &rtti_v1,
        &symbols,
        &dump,
        &UnwindOptions::default(),
    );

    let trace_edges = parse_trace_jsonl_file(root.join("fixtures/build/fixture_v1.trace.jsonl"))
        .expect("parse fixture_v1.trace.jsonl");
    let merged_trace = merge_trace(&pe_v1, &graph_v1, &rtti_v1, &trace_edges);

    let hook_targets = [
        manifest_rva(&manifest, "v1", "exports", "hook_clean_frame"),
        manifest_rva(&manifest, "v1", "exports", "hook_rip_in_prologue"),
        manifest_rva(&manifest, "v1", "exports", "hook_short_leaf"),
        manifest_rva(&manifest, "v1", "exports", "hook_branch_into_prologue"),
        manifest_rva(&manifest, "v1", "exports", "hook_chained_cold"),
        manifest_rva(&manifest, "v1", "exports", "icf_twin_a"),
        manifest_rva(&manifest, "v1", "internal_symbols", "Derived::render"),
    ];
    let hook_audits: Vec<_> = hook_targets
        .into_iter()
        .map(|rva| audit_function(&pe_v1, &graph_v1, &rtti_v1, rva))
        .collect();

    let reloc_report = relocate_binaries(
        &pe_v1,
        &graph_v1,
        &rtti_v1,
        &pe_v2,
        &graph_v2,
        &rtti_v2,
        &RelocOptions::default(),
    );

    let portfolio_specs = vec![
        HookSpec {
            name: "hook_clean_frame".to_string(),
            old_rva: manifest_rva(&manifest, "v1", "exports", "hook_clean_frame"),
            strategy: Some(StrategyKind::InlineDetour14B),
            expected_vtable_class: None,
            expected_slot_index: None,
        },
        HookSpec {
            name: "LeafDerived::compute".to_string(),
            old_rva: manifest_rva(&manifest, "v1", "internal_symbols", "LeafDerived::compute"),
            strategy: Some(StrategyKind::VtableSwap),
            expected_vtable_class: Some("LeafDerived".to_string()),
            expected_slot_index: Some(2),
        },
        HookSpec {
            name: "Derived::render".to_string(),
            old_rva: manifest_rva(&manifest, "v1", "internal_symbols", "Derived::render"),
            strategy: Some(StrategyKind::VtableSwap),
            expected_vtable_class: Some("Derived".to_string()),
            expected_slot_index: Some(3),
        },
        HookSpec {
            name: "mid_beta".to_string(),
            old_rva: manifest_rva(&manifest, "v1", "exports", "mid_beta"),
            strategy: None,
            expected_vtable_class: None,
            expected_slot_index: None,
        },
        HookSpec {
            name: "hook_short_leaf".to_string(),
            old_rva: manifest_rva(&manifest, "v1", "exports", "hook_short_leaf"),
            strategy: Some(StrategyKind::InlineDetour5B),
            expected_vtable_class: None,
            expected_slot_index: None,
        },
        HookSpec {
            name: "icf_twin_a".to_string(),
            old_rva: manifest_rva(&manifest, "v1", "exports", "icf_twin_a"),
            strategy: None,
            expected_vtable_class: None,
            expected_slot_index: None,
        },
        HookSpec {
            name: "leaf_gamma".to_string(),
            old_rva: manifest_rva(&manifest, "v1", "exports", "leaf_gamma"),
            strategy: None,
            expected_vtable_class: None,
            expected_slot_index: None,
        },
    ];
    let hook_portfolio = relocate_hooks(
        &pe_v1,
        &graph_v1,
        &rtti_v1,
        &pe_v2,
        &graph_v2,
        &rtti_v2,
        &reloc_report,
        &portfolio_specs,
    );

    let addrlib_validation = validate_addrlib(&pe_v1, &graph_v1, &rtti_v1, &lib_v5);

    let contract_manifest = ContractManifest {
        schema: CONTRACT_MANIFEST_SCHEMA.to_string(),
        name: "fixture_v1_guards".to_string(),
        module_name: Some("fixture_v1.dll".to_string()),
        functions: vec![FunctionContract {
            label: "hook_clean_frame".to_string(),
            id: Some(1013),
            rva: None,
            require_function_entry: true,
            require_hook_strategy: Some(StrategyKind::InlineDetour14B),
            require_unique_sig: true,
            expected_vtable_class: None,
            expected_slot_index: None,
        }],
        classes: vec![
            ClassContract {
                class_name: "Derived".to_string(),
                vtable_id: Some(1017),
                vtable_rva: None,
                subobject_offset: 0,
                min_slots: 6,
                expected_bases: vec![("BaseA".to_string(), 0), ("BaseB".to_string(), 16)],
                expected_pure_slots: Vec::new(),
                expected_ctor_ids: vec![1010],
                slot_checks: Vec::new(),
            },
            ClassContract {
                class_name: "Derived".to_string(),
                vtable_id: Some(1018),
                vtable_rva: None,
                subobject_offset: 16,
                min_slots: 2,
                expected_bases: vec![("BaseA".to_string(), 0), ("BaseB".to_string(), 16)],
                expected_pure_slots: Vec::new(),
                expected_ctor_ids: vec![1010],
                slot_checks: vec![SlotExpectation {
                    slot_index: 0,
                    label: "render_adjustor".to_string(),
                    expected_id: None,
                    expect_pure_stub: Some(false),
                    expect_adjustor_delta: Some(-16),
                    require_function_entry: true,
                    expect_same_target_as_primary_slot: Some(3),
                    require_hook_strategy: Some(StrategyKind::VtableSwap),
                }],
            },
        ],
    };
    let contract_report = verify_contracts(&pe_v1, &graph_v1, &rtti_v1, &lib_v5, &contract_manifest);

    let bundle = CallMapBundle::build("fixture_v1.dll", &pe_v1, &graph_v1, &rtti_v1, &symbols)
        .with_hook_audits(hook_audits)
        .with_reloc(reloc_report)
        .with_hook_portfolio(hook_portfolio)
        .with_unwind(unwind)
        .with_merged_trace(merged_trace)
        .with_addrlib_validation(addrlib_validation)
        .with_contract_report(contract_report);

    FullFixtureContext {
        manifest,
        pe_v1,
        graph_v1,
        rtti_v1,
        bundle,
    }
}

#[test]
fn full_callmap_v1_bundle_builds_and_roundtrips_json_losslessly() {
    let ctx = build_full_fixture_bundle();
    let b = &ctx.bundle;

    assert_eq!(b.schema, CALLMAP_SCHEMA_V1);
    assert_eq!(b.binary_name, "fixture_v1.dll");
    assert_eq!(b.image_base, 0x1_4000_0000);
    assert_eq!(b.functions.len(), ctx.graph_v1.functions.len());
    assert_eq!(b.classes.len(), 4);
    assert_eq!(b.vtables.len(), 6);
    assert_eq!(b.hook_audits.len(), 7);
    assert!(b.reloc.is_some());
    assert!(b.hook_portfolio.is_some());
    assert!(b.unwind.is_some());
    assert!(b.merged_trace.is_some());
    assert!(b.addrlib_validation.is_some());
    assert!(b.contract_report.is_some());
    assert!(b.contract_report.as_ref().unwrap().passed);

    // Verify specific ExportFunction metadata fields populated from PE + CallGraph + Symbols.
    let entry_alpha_rva = manifest_rva(&ctx.manifest, "v1", "exports", "entry_alpha");
    let entry_fn = b.function(entry_alpha_rva).expect("entry_alpha in bundle");
    assert_eq!(entry_fn.name.as_deref(), Some("entry_alpha"));
    assert!(entry_fn.callees_count >= 1);
    assert!(entry_fn.strings.iter().any(|s| s == "CALLSCOPE_ANCHOR_ALPHA"));

    let cold_rva = manifest_rva(&ctx.manifest, "v1", "exports", "hook_chained_cold");
    let cold_fn = b.function(cold_rva).expect("hook_chained_cold in bundle");
    assert!(cold_fn.has_cold_chunks);
    assert!(cold_fn.chunks.len() >= 2);
    assert!(cold_fn.strings.iter().any(|s| s == "CALLSCOPE_COLD_CHUNK"));

    let clean_rva = manifest_rva(&ctx.manifest, "v1", "exports", "hook_clean_frame");
    let clean_fn = b.function(clean_rva).expect("hook_clean_frame in bundle");
    assert_eq!(clean_fn.prolog_size, 7);
    assert!(clean_fn.stack_alloc_bytes > 0);

    let leaf_rva = manifest_rva(&ctx.manifest, "v1", "internal_symbols", "inferred_leaf_helper");
    let leaf_fn = b.function(leaf_rva).expect("inferred_leaf_helper in bundle");
    assert!(leaf_fn.is_leaf_inferred);

    // Compact and pretty JSON round-trip must be 100% lossless.
    let compact = b.to_json().expect("to_json");
    let from_compact = CallMapBundle::from_json(&compact).expect("from_json compact");
    assert_eq!(&from_compact, b);

    let pretty = b.to_json_pretty().expect("to_json_pretty");
    let from_pretty = CallMapBundle::from_json(&pretty).expect("from_json pretty");
    assert_eq!(&from_pretty, b);
}

#[test]
fn dot_and_mermaid_exporters_emit_valid_graphs_with_expected_nodes_edges_and_styles() {
    let ctx = build_full_fixture_bundle();
    let b = &ctx.bundle;

    // 1. Full Graphviz DOT export.
    let dot = export_dot(b, &DiagramOptions::full());
    assert!(dot.starts_with("digraph callscope {\n"));
    assert!(dot.trim_end().ends_with('}'));
    assert_eq!(dot.matches('{').count(), dot.matches('}').count());
    assert!(dot.contains("entry_alpha"));
    assert!(dot.contains("mid_beta"));
    assert!(dot.contains("leaf_gamma"));
    assert!(dot.contains("tail_caller"));
    assert!(dot.contains("tail_target"));
    assert!(dot.contains("synthetic_host.dll!host_trace_sink"));
    assert!(dot.contains("callback_add"));
    assert!(dot.contains("callback_mul"));
    assert!(dot.contains("style=dashed"), "TailCall should render dashed");
    assert!(dot.contains("shape=box"), "ImportCall should use box shape");
    assert!(dot.contains("#14b8a6"), "DynamicOnly should render bold teal");
    assert!(dot.contains("style=bold"), "DynamicOnly should render bold");
    assert!(dot.contains("style=dotted"), "VtableSlot should render dotted");
    assert!(dot.contains("[crash #0]"), "Unwind frame #0 should be highlighted");
    assert!(dot.contains("[crash #1]"), "Unwind frame #1 should be highlighted");
    assert!(dot.contains("[crash #2]"), "Unwind frame #2 should be highlighted");
    assert!(dot.contains("#ef4444"), "Crash stack highlight color should be present");

    // 2. Bounded neighborhood DOT export around entry_alpha (depth 1 -> mid_beta, not leaf_gamma).
    let entry_alpha_rva = manifest_rva(&ctx.manifest, "v1", "exports", "entry_alpha");
    let dot_d1 = export_dot(b, &DiagramOptions::neighborhood(entry_alpha_rva, 1));
    assert!(dot_d1.contains("entry_alpha"));
    assert!(dot_d1.contains("mid_beta"));
    assert!(!dot_d1.contains("leaf_gamma"));
    assert!(!dot_d1.contains("tail_caller"));

    let dot_d2 = export_dot(b, &DiagramOptions::neighborhood(entry_alpha_rva, 2));
    assert!(dot_d2.contains("leaf_gamma"));

    // 3. Mermaid flowchart LR call graph.
    let mmd_calls = export_mermaid_calls(b, &DiagramOptions::full());
    assert!(mmd_calls.starts_with("flowchart LR\n"));
    assert!(!mmd_calls.contains("<br"), "Mermaid labels must avoid raw HTML tags");
    assert!(mmd_calls.contains("entry_alpha"));
    assert!(mmd_calls.contains("tail_caller"));
    assert!(mmd_calls.contains("tail_target"));
    assert!(mmd_calls.contains("-.->|tail|"));
    assert!(mmd_calls.contains("-->|iat|"));
    assert!(mmd_calls.contains("==>|dynamic|"));
    assert!(mmd_calls.contains("vcall"));
    assert!(mmd_calls.contains("classDef crash"));

    let entry_node_prefix = format!("n_{entry_alpha_rva:x}[\"entry_alpha");
    assert!(
        mmd_calls.contains(&entry_node_prefix),
        "expected safe quoted node prefix `{entry_node_prefix}` in Mermaid output"
    );

    // 4. Mermaid RTTI classDiagram.
    let mmd_rtti = export_mermaid_rtti(&ctx.rtti_v1, None);
    assert!(mmd_rtti.starts_with("classDiagram\n"));
    assert!(mmd_rtti.contains("BaseA <|-- Derived"));
    assert!(mmd_rtti.contains("BaseB <|-- Derived"));
    assert!(mmd_rtti.contains("Derived <|-- LeafDerived"));
    assert!(mmd_rtti.contains("offset +0"));
    assert!(mmd_rtti.contains("offset +16"));
    assert!(mmd_rtti.contains("6 slots"));
    assert!(mmd_rtti.contains("2 slots"));
    assert!(mmd_rtti.contains("note for Derived \"MI:"));
    assert!(mmd_rtti.contains("note for LeafDerived \"MI:"));

    // Filtered RTTI diagram.
    let mmd_filtered = export_mermaid_rtti(&ctx.rtti_v1, Some("BaseA"));
    assert!(mmd_filtered.contains("BaseA <|-- Derived"));
    assert!(mmd_filtered.contains("Derived <|-- LeafDerived"));

    let mmd_empty = export_mermaid_rtti(&ctx.rtti_v1, Some("DoesNotExistClass"));
    assert!(mmd_empty.starts_with("classDiagram\n"));
    assert!(!mmd_empty.contains("<|--"));
}

#[test]
fn standalone_html_explorer_is_self_contained_safe_and_contains_all_tabs() {
    let mut ctx = build_full_fixture_bundle();

    // Inject hostile script-closing payload into binary_name and a string xref to prove safe escaping.
    ctx.bundle.binary_name = "fixture_v1.dll</script><script>alert(1)</script>".to_string();
    if let Some(first_fn) = ctx.bundle.functions.first_mut() {
        first_fn
            .strings
            .push("PAYLOAD_</script><!--x-->&end".to_string());
    }

    let html = export_html(&ctx.bundle);

    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.contains("</html>"));
    assert!(!html.contains("http://"), "HTML must have zero external http:// links");
    assert!(!html.contains("https://"), "HTML must have zero external https:// links");
    assert!(!html.contains("<link "), "HTML must have zero external <link> tags");
    assert!(
        !html.contains("<script src="),
        "HTML must have zero external <script src=...> tags"
    );
    assert!(
        !html.contains("<script>alert(1)</script>"),
        "Hostile </script> payload must be safely escaped"
    );

    // Verify all 6 interactive tabs exist.
    for tab in ["functions", "rtti", "hooks", "reloc", "unwind", "addrlib"] {
        assert!(
            html.contains(&format!("data-tab=\"{tab}\"")),
            "missing tab button for {tab}"
        );
        assert!(
            html.contains(&format!("id=\"panel-{tab}\"")),
            "missing tab panel for {tab}"
        );
    }
    assert!(html.contains("id=\"global-search\""));
    assert!(html.contains("id=\"kpi-grid\""));
    assert!(html.contains("buildNeighborhoodSvg"));
    assert!(html.contains("data-copy-target"));

    // Extract embedded JSON script payload and prove lossless CallMapBundle deserialization!
    let marker = "<script id=\"callmap-data\" type=\"application/json\">";
    let start = html.find(marker).expect("embedded callmap-data tag") + marker.len();
    let end = html[start..]
        .find("</script>")
        .expect("closing script tag")
        + start;
    let embedded_json = &html[start..end];
    assert!(
        !embedded_json.contains('<') && !embedded_json.contains('>'),
        "embedded JSON must escape angle brackets"
    );
    let parsed = CallMapBundle::from_json(embedded_json)
        .expect("embedded JSON in standalone HTML must deserialize to CallMapBundle");
    assert_eq!(parsed, ctx.bundle);
}

#[test]
fn safe_summary_json_and_markdown_have_zero_clean_room_leaks_and_capture_metrics() {
    let ctx = build_full_fixture_bundle();
    let safe_json = export_safe_summary_json(&ctx.bundle);
    let safe_md = export_safe_summary_markdown(&ctx.bundle);

    let json_leaks = check_clean_room_leaks(&safe_json);
    assert!(
        json_leaks.is_empty(),
        "export_safe_summary_json leaked prohibited tokens: {json_leaks:?}\nJSON:\n{safe_json}"
    );
    let md_leaks = check_clean_room_leaks(&safe_md);
    assert!(
        md_leaks.is_empty(),
        "export_safe_summary_markdown leaked prohibited tokens: {md_leaks:?}\nMD:\n{safe_md}"
    );

    // Parse back SafeSummaryReport and verify preserved structural/symbolic fidelity.
    let report = SafeSummaryReport::from_json(&safe_json).expect("parse SafeSummaryReport");
    assert_eq!(report.schema, SAFE_SUMMARY_SCHEMA_V1);
    assert_eq!(report.binary_name, "fixture_v1.dll");
    assert_eq!(report.structure.function_count, ctx.graph_v1.functions.len());
    assert!(report.structure.cold_chunk_function_count >= 1);
    assert!(report.structure.icf_group_count >= 1);
    assert_eq!(report.rtti.class_count, 4);
    assert_eq!(report.rtti.vtable_count, 6);
    assert_eq!(report.rtti.mi_class_count, 2);

    let base_a = report
        .rtti
        .classes
        .iter()
        .find(|c| c.name == "BaseA")
        .expect("BaseA in safe summary");
    assert_eq!(base_a.primary_slot_count, 6);
    assert_eq!(base_a.primary_pure_slot_count, 2);

    let derived = report
        .rtti
        .classes
        .iter()
        .find(|c| c.name == "Derived")
        .expect("Derived in safe summary");
    assert!(derived.has_multiple_inheritance);
    assert_eq!(derived.secondary_vtable_count, 1);
    assert_eq!(derived.secondary_vtables[0].base_subobject.as_deref(), Some("BaseB"));
    assert_eq!(derived.secondary_vtables[0].adjustor_slot_count, 1);

    let ha = report.hook_audits.as_ref().expect("hook_audits summary");
    assert_eq!(ha.audited_count, 7);
    assert!(ha.verdict_counts.get("Safe").copied().unwrap_or(0) >= 2);
    assert!(ha.verdict_counts.get("Unsafe").copied().unwrap_or(0) >= 2);
    assert!(ha.recommended_strategy_counts.contains_key("VtableSwap"));

    let rel = report.reloc.as_ref().expect("reloc summary");
    assert!(rel.matched_count >= 40);
    assert_eq!(rel.inlined_count, 1);
    assert!(rel.vtable_inserted_slot_count >= 3);
    assert!(rel.vtable_shifted_slot_count >= 6);
    assert!(
        rel.vtable_slot_shifts
            .iter()
            .any(|s| s.class_name == "BaseA" && s.old_slot_index == Some(2) && s.new_slot_index == Some(3) && s.slot_delta == Some(1)),
        "expected BaseA slot 2 -> 3 (+1) shift in safe reloc summary"
    );

    let hp = report.hook_portfolio.as_ref().expect("hook_portfolio summary");
    assert_eq!(hp.total, 7);
    assert!(hp.prologue_changed_count >= 1);
    assert!(hp.vtable_slot_shifted_count >= 2);
    assert!(hp.inlined_count >= 1);

    let uw = report.unwind.as_ref().expect("unwind summary");
    assert_eq!(uw.frame_count, 3);
    assert!(uw.graph_path_verified);
    assert_eq!(uw.rejected_stale_pointer_count, 1);
    assert_eq!(uw.method_counts.get("Xdata").copied(), Some(3));

    let mt = report.merged_trace.as_ref().expect("merged_trace summary");
    assert!(mt.dynamic_only_count >= 2);
    assert!(mt.static_and_dynamic_count >= 1);

    let av = report
        .addrlib_validation
        .as_ref()
        .expect("addrlib_validation summary");
    assert_eq!(av.format, "V5");
    assert!(av.is_valid);
    assert_eq!(av.total_entries, 20);

    let cr = report.contract_report.as_ref().expect("contract_report summary");
    assert!(cr.passed);
    assert_eq!(cr.total_contracts, 3);
    assert_eq!(cr.failed_contracts, 0);

    // Also prove bad AddrLib + failing ContractReport emit 0 clean-room leaks!
    let root = workspace_root();
    let bad_lib = AddrLib::open(root.join("fixtures/build/fixture_v1_bad.versionlib.bin"))
        .expect("open bad versionlib");
    let bad_validation = validate_addrlib(&ctx.pe_v1, &ctx.graph_v1, &ctx.rtti_v1, &bad_lib);
    assert!(!bad_validation.is_valid());

    let failing_manifest = ContractManifest {
        schema: CONTRACT_MANIFEST_SCHEMA.to_string(),
        name: "failing_suite".to_string(),
        module_name: Some("fixture_v1.dll".to_string()),
        functions: vec![FunctionContract {
            label: "bad_mid_func".to_string(),
            id: Some(1002),
            rva: None,
            require_function_entry: true,
            require_hook_strategy: Some(StrategyKind::InlineDetour5B),
            require_unique_sig: true,
            expected_vtable_class: None,
            expected_slot_index: None,
        }],
        classes: Vec::new(),
    };
    let failing_contract = verify_contracts(
        &ctx.pe_v1,
        &ctx.graph_v1,
        &ctx.rtti_v1,
        &bad_lib,
        &failing_manifest,
    );
    assert!(!failing_contract.passed);

    let bad_bundle = ctx
        .bundle
        .clone()
        .with_addrlib_validation(bad_validation)
        .with_contract_report(failing_contract);
    let bad_json = export_safe_summary_json(&bad_bundle);
    let bad_md = export_safe_summary_markdown(&bad_bundle);
    assert!(
        check_clean_room_leaks(&bad_json).is_empty(),
        "leaks in failing-report safe JSON: {:?}",
        check_clean_room_leaks(&bad_json)
    );
    assert!(
        check_clean_room_leaks(&bad_md).is_empty(),
        "leaks in failing-report safe MD: {:?}",
        check_clean_room_leaks(&bad_md)
    );
    assert!(bad_md.contains("NotFunctionEntry"));

    // Negative check: verify check_clean_room_leaks reliably flags all raw address/tool leaks.
    for probe in [
        "fixture_v1.exe+0x1234",
        "0x140001000",
        "RVA 0x1000",
        "ghidra",
        "IDA",
        "decompiled function",
        "disassembly output",
        "48 8D 05 ? ? ? ?",
        "mov rax, [rcx+0x10]",
    ] {
        assert!(
            !check_clean_room_leaks(probe).is_empty(),
            "check_clean_room_leaks must catch `{probe}`"
        );
    }
}
