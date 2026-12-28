//! Unified `callmap.v1` JSON bundle, Graphviz DOT & Mermaid diagram exporters,
//! self-contained dark-mode single-file HTML5 explorer, and D-PIP-34 clean-room
//! redacted summary exporter for `callscope`.

pub mod bundle;
pub mod diagrams;
pub mod html;
pub mod live_view;
pub mod safe_summary;

pub use bundle::{CallMapBundle, ExportFunction, CALLMAP_SCHEMA_V1};
pub use diagrams::{export_dot, export_mermaid_calls, export_mermaid_rtti, DiagramOptions};
pub use html::{escape_html, escape_json_for_html, export_html};
pub use live_view::{render_live_view_html, render_live_view_html_with_badge};
pub use safe_summary::{
    check_clean_room_leaks, export_safe_summary_json, export_safe_summary_markdown,
    SafeAddrLibSummary, SafeClassSummary, SafeContractSummary, SafeHookAuditSummary,
    SafeHookPortfolioSummary, SafeMergedTraceSummary, SafePortfolioSlotShift, SafeRelocSummary,
    SafeRttiSummary, SafeSecondaryVtableSummary, SafeStructureMetrics, SafeSummaryReport,
    SafeUnwindSummary, SafeVtableSlotShift, SAFE_SUMMARY_SCHEMA_V1,
};

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use graph::{CallEdge, CallGraphSummary, CallKind, ResolvedImport};
    use pe64::{AddrRange, EhKind, PeSummary};
    use rtti::{BaseClassInfo, ClassInfo, Pmd, RttiIndex, RttiSummary, VtableInfo, VtableSlot, CHD_MULTINH};

    use super::*;

    fn synthetic_bundle() -> CallMapBundle {
        let mut symbols = BTreeMap::new();
        symbols.insert(0x1000, "alpha_entry".to_string());
        symbols.insert(0x1100, "beta_mid".to_string());
        symbols.insert(0x1200, "gamma_tail".to_string());

        CallMapBundle {
            schema: CALLMAP_SCHEMA_V1.to_string(),
            binary_name: "synthetic_test.dll".to_string(),
            pe_summary: PeSummary {
                image_base: 0x1_4000_0000,
                size_of_image: 0x8000,
                entry_point_rva: 0x1000,
                timestamp: 0,
                section_count: 4,
                import_count: 1,
                export_count: 3,
                reloc_dir64_count: 2,
                runtime_function_count: 3,
                function_count: 3,
                chained_chunk_count: 0,
                string_count: 1,
                guard_cf: false,
            },
            image_base: 0x1_4000_0000,
            symbols,
            graph_summary: CallGraphSummary {
                function_count: 3,
                pdata_function_count: 3,
                inferred_leaf_count: 0,
                unreferenced_gap_count: 0,
                cold_chunk_function_count: 0,
                thunk_count: 0,
                call_edge_count: 3,
                direct_call_count: 1,
                tail_call_count: 1,
                import_call_count: 1,
                indirect_call_count: 0,
                vtable_slot_call_count: 0,
                data_xref_count: 1,
                string_xref_count: 1,
                code_addr_taken_count: 0,
                data_ptr_xref_count: 0,
                icf_group_count: 0,
                masked_icf_group_count: 0,
            },
            rtti_summary: RttiSummary {
                class_count: 0,
                vtable_count: 0,
                primary_vtable_count: 0,
                secondary_vtable_count: 0,
                total_slot_count: 0,
                pure_stub_slot_count: 0,
                adjustor_thunk_slot_count: 0,
                mi_class_count: 0,
                vi_class_count: 0,
                ctor_count: 0,
                dtor_count: 0,
                vcalls_analyzed: true,
                vcall_count: 0,
                resolved_vcall_count: 0,
                unresolved_empty_vcall_count: 0,
                unique_target_vcall_count: 0,
                multi_target_vcall_count: 0,
                exact_local_vcall_count: 0,
                hierarchy_narrowed_vcall_count: 0,
                slot_wide_vcall_count: 0,
            },
            functions: vec![
                ExportFunction {
                    primary_rva: 0x1000,
                    name: Some("alpha_entry".to_string()),
                    chunks: vec![AddrRange::new(0x1000, 0x1040)],
                    size_bytes: 0x40,
                    insn_count: 12,
                    is_leaf_inferred: false,
                    provenance: graph::FunctionProvenance::Pdata,
                    is_thunk: false,
                    has_cold_chunks: false,
                    icf_group_id: None,
                    prolog_size: 8,
                    stack_alloc_bytes: 40,
                    has_ehandler: false,
                    eh_kind: EhKind::None,
                    callers_count: 0,
                    callees_count: 2,
                    strings: vec!["HELLO_WORLD".to_string()],
                },
                ExportFunction {
                    primary_rva: 0x1100,
                    name: Some("beta_mid".to_string()),
                    chunks: vec![AddrRange::new(0x1100, 0x1130)],
                    size_bytes: 0x30,
                    insn_count: 9,
                    is_leaf_inferred: false,
                    provenance: graph::FunctionProvenance::Pdata,
                    is_thunk: false,
                    has_cold_chunks: false,
                    icf_group_id: None,
                    prolog_size: 4,
                    stack_alloc_bytes: 32,
                    has_ehandler: false,
                    eh_kind: EhKind::None,
                    callers_count: 1,
                    callees_count: 1,
                    strings: Vec::new(),
                },
                ExportFunction {
                    primary_rva: 0x1200,
                    name: Some("gamma_tail".to_string()),
                    chunks: vec![AddrRange::new(0x1200, 0x1220)],
                    size_bytes: 0x20,
                    insn_count: 5,
                    is_leaf_inferred: false,
                    provenance: graph::FunctionProvenance::Pdata,
                    is_thunk: false,
                    has_cold_chunks: false,
                    icf_group_id: None,
                    prolog_size: 0,
                    stack_alloc_bytes: 0,
                    has_ehandler: false,
                    eh_kind: EhKind::None,
                    callers_count: 1,
                    callees_count: 0,
                    strings: Vec::new(),
                },
            ],
            call_edges: vec![
                CallEdge {
                    caller_rva: 0x1000,
                    site_rva: 0x1010,
                    raw_target_rva: 0x1100,
                    callee_rva: 0x1100,
                    kind: CallKind::DirectCall,
                    via_thunk: false,
                    import: None,
                },
                CallEdge {
                    caller_rva: 0x1000,
                    site_rva: 0x1020,
                    raw_target_rva: 0x3000,
                    callee_rva: 0x3000,
                    kind: CallKind::ImportCall,
                    via_thunk: false,
                    import: Some(Box::new(ResolvedImport {
                        iat_rva: 0x3000,
                        dll: "host.dll".to_string(),
                        name: Some("trace_sink".to_string()),
                        ordinal: None,
                    })),
                },
                CallEdge {
                    caller_rva: 0x1100,
                    site_rva: 0x1125,
                    raw_target_rva: 0x1200,
                    callee_rva: 0x1200,
                    kind: CallKind::TailCall,
                    via_thunk: false,
                    import: None,
                },
            ],
            indirect_calls: Vec::new(),
            classes: Vec::new(),
            vtables: Vec::new(),
            vcall_resolutions: Vec::new(),
            hook_audits: Vec::new(),
            reloc: None,
            hook_portfolio: None,
            unwind: None,
            merged_trace: None,
            addrlib_validation: None,
            contract_report: None,
        }
    }

    #[test]
    fn clean_room_leak_detector_catches_all_prohibited_patterns() {
        let leaky_samples = [
            "Crash at game.exe+0x1234",
            "Offset helper.dll+0x1A2B in handler",
            "Preferred base 0x140001000",
            "Target RVA 0x1000",
            "Target RVA 1000",
            "140001250",
            "0000000140001250",
            "180004560",
            "7ff612345678",
            "MyHook140001250",
            "MyFunc140001250",
            "MyHook140001250Bar",
            "MyClass140001250",
            "MyHook_2345678",
            "MyHook2345678",
            "MyHook0x1250",
            "RenderPatch_123456",
            "hook_12a0",
            "Symbol sub_1234 failed",
            "Symbol sub_abc1 failed",
            "Ghidra fn FUN_140001250",
            "Ghidra data DAT_140002000",
            "Ghidra label LAB_140001250",
            "Ghidra thunk THUNK_FUN_140001250",
            "Ghidra ptr PTR_140003000",
            "Ghidra type undefined8",
            "Hook label hook_140001250",
            "Hook label MyHook_0x1250",
            "Custom label MySym_140001250",
            "Custom hex suffix Custom_1a2b3c",
            "Custom trailing hex Custom_12345a",
            "Vtable vtbl_140005000",
            "Analyzed in ghidra script",
            "Exported from IDA Pro database",
            "Run ida64 batch analysis",
            "Output from decompiler pass",
            "Read disassembly listing",
            "Pattern: 48 8D 05 ? ? ? ?",
            "Bytes: 53 56 57 48 83 EC 20",
            "Padding: cc cc cc cc",
            "Insn: mov rax, [rcx+16]",
            "Insn: push rbx; sub rsp, 32",
            "Insn: call qword ptr [rax+16]",
            "Insn: lea rcx, [rip+16]",
        ];

        for sample in leaky_samples {
            let hits = check_clean_room_leaks(sample);
            assert!(
                !hits.is_empty(),
                "expected check_clean_room_leaks to catch: {sample:?}"
            );
        }

        let clean_samples = [
            "fixture_v1.dll validation candidate BaseA Derived LeafDerived",
            "SlotShifted Safe Caution Unsafe NotApplicable CxxFrameHandler4",
            "InlineDetour5B InlineDetour14B VtableSwap CallsitePatch IatHook",
            "Xdata XdataChained Leaf ExternalModule V2 V5 1.0.0.0",
            "Primary slots: 6, secondary vtables: 1, delta +1",
            "hook_clean_frame hook_2024 detour_facade Quest_00012345 build_20261226",
            "Nova_00012345 Dispatch_00012345 Foo<Bar> Sim::Map<Key, Val> 10x20",
            "undefined behavior note without width suffix",
        ];

        for sample in clean_samples {
            let hits = check_clean_room_leaks(sample);
            assert!(
                hits.is_empty(),
                "unexpected false positive on clean text {sample:?}: {hits:?}"
            );
        }
    }

    #[test]
    fn html_escaping_blocks_script_tag_breakout_and_preserves_json_roundtrip() {
        let mut bundle = synthetic_bundle();
        bundle.binary_name = "evil</script><img src=x onerror=alert(1)>.dll".to_string();
        bundle.functions[0]
            .strings
            .push("</script><!-- inject --> & \u{2028}\u{2029}".to_string());

        let html = export_html(&bundle);
        let marker = "<script id=\"callmap-data\" type=\"application/json\">";
        let start = html.find(marker).expect("embedded json script start") + marker.len();
        let end = html[start..]
            .find("</script>")
            .expect("embedded json script close")
            + start;
        let embedded = &html[start..end];

        assert!(!embedded.contains("</script>"));
        assert!(!embedded.contains('<'));
        assert!(!embedded.contains('>'));
        assert!(!html.contains("<img src=x"));
        assert!(!html.contains("http://"));
        assert!(!html.contains("https://"));

        let decoded = CallMapBundle::from_json(embedded).expect("valid embedded CallMapBundle JSON");
        assert_eq!(decoded, bundle);
    }

    #[test]
    fn adversarial_names_and_hook_labels_are_sanitized_in_safe_summary() {
        let mut bundle = synthetic_bundle();
        bundle.binary_name = "ghidra_0x140001000_game.exe+0x1234.dll".to_string();
        bundle.hook_portfolio = Some(reloc::HookPortfolioReport {
            entries: vec![
                reloc::HookRelocEntry {
                    name: "MyHook140001250".to_string(),
                    old_rva: 0x1000,
                    new_rva: Some(0x2000),
                    requested_strategy: None,
                    effective_strategy: None,
                    verdict: reloc::HookRelocVerdict::VtableSlotShifted {
                        class_name: "FUN_140001250".to_string(),
                        old_slot: 2,
                        new_slot: 3,
                    },
                    match_wave: None,
                    match_confidence: 1.0,
                    old_audit: None,
                    new_audit: None,
                    prologue_diff: None,
                    vtable_shifts: Vec::new(),
                    reasons: Vec::new(),
                },
                reloc::HookRelocEntry {
                    name: "MyHook_2345678".to_string(),
                    old_rva: 0x1100,
                    new_rva: Some(0x2100),
                    requested_strategy: None,
                    effective_strategy: None,
                    verdict: reloc::HookRelocVerdict::VtableSlotShifted {
                        class_name: "140001250".to_string(),
                        old_slot: 3,
                        new_slot: 4,
                    },
                    match_wave: None,
                    match_confidence: 1.0,
                    old_audit: None,
                    new_audit: None,
                    prologue_diff: None,
                    vtable_shifts: Vec::new(),
                    reasons: Vec::new(),
                },
                reloc::HookRelocEntry {
                    name: "MyHook_0x1250".to_string(),
                    old_rva: 0x1200,
                    new_rva: Some(0x2200),
                    requested_strategy: None,
                    effective_strategy: None,
                    verdict: reloc::HookRelocVerdict::VtableSlotShifted {
                        class_name: "DAT_140002000".to_string(),
                        old_slot: 4,
                        new_slot: 5,
                    },
                    match_wave: None,
                    match_confidence: 1.0,
                    old_audit: None,
                    new_audit: None,
                    prologue_diff: None,
                    vtable_shifts: Vec::new(),
                    reasons: Vec::new(),
                },
                reloc::HookRelocEntry {
                    name: "hook_2024".to_string(),
                    old_rva: 0x1300,
                    new_rva: Some(0x2300),
                    requested_strategy: None,
                    effective_strategy: None,
                    verdict: reloc::HookRelocVerdict::VtableSlotShifted {
                        class_name: "Quest_00012345".to_string(),
                        old_slot: 5,
                        new_slot: 6,
                    },
                    match_wave: None,
                    match_confidence: 1.0,
                    old_audit: None,
                    new_audit: None,
                    prologue_diff: None,
                    vtable_shifts: Vec::new(),
                    reasons: Vec::new(),
                },
                reloc::HookRelocEntry {
                    name: "detour_facade".to_string(),
                    old_rva: 0x1400,
                    new_rva: Some(0x2400),
                    requested_strategy: None,
                    effective_strategy: None,
                    verdict: reloc::HookRelocVerdict::VtableSlotShifted {
                        class_name: "BaseEntity".to_string(),
                        old_slot: 6,
                        new_slot: 7,
                    },
                    match_wave: None,
                    match_confidence: 1.0,
                    old_audit: None,
                    new_audit: None,
                    prologue_diff: None,
                    vtable_shifts: Vec::new(),
                    reasons: Vec::new(),
                },
            ],
            summary: reloc::HookPortfolioSummary {
                total: 5,
                vtable_slot_shifted_count: 5,
                ..reloc::HookPortfolioSummary::default()
            },
        });
        let json = export_safe_summary_json(&bundle);
        let md = export_safe_summary_markdown(&bundle);

        assert!(!json.contains("140001250"));
        assert!(!json.contains("2345678"));
        assert!(!json.contains("0x1250"));
        assert!(!json.contains("DAT_140002000"));
        assert!(!md.contains("140001250"));
        assert!(!md.contains("2345678"));
        assert!(!md.contains("0x1250"));
        assert!(!md.contains("DAT_140002000"));

        // Harmless symbolic labels must NOT be over-redacted
        assert!(json.contains("hook_2024"));
        assert!(json.contains("Quest_00012345"));
        assert!(json.contains("detour_facade"));
        assert!(md.contains("`hook_2024` (`Quest_00012345`)"));
        assert!(md.contains("`detour_facade` (`BaseEntity`)"));

        assert!(
            check_clean_room_leaks(&json).is_empty(),
            "leaks in safe json: {:?}",
            check_clean_room_leaks(&json)
        );
        assert!(
            check_clean_room_leaks(&md).is_empty(),
            "leaks in safe md: {:?}",
            check_clean_room_leaks(&md)
        );
    }

    #[test]
    fn safe_summary_markdown_wraps_template_class_names_in_backticks() {
        let mut bundle = synthetic_bundle();
        bundle.classes.push(ClassInfo {
            mangled_name: ".?AV?$Foo@VBar@@@@".to_string(),
            demangled_name: "Foo<Bar>".to_string(),
            type_descriptor_rva: 0x2000,
            hierarchy_rva: 0x2100,
            attributes: 0,
            bases: Vec::new(),
            direct_bases: vec!["Sim::Base<int>".to_string()],
            derived_classes: Vec::new(),
            vtables: Vec::new(),
            ctors: Vec::new(),
            dtors: Vec::new(),
        });
        bundle.rtti_summary.class_count = 1;
        bundle.hook_portfolio = Some(reloc::HookPortfolioReport {
            entries: vec![reloc::HookRelocEntry {
                name: "Foo<Bar>::update".to_string(),
                old_rva: 0x1000,
                new_rva: Some(0x2000),
                requested_strategy: None,
                effective_strategy: None,
                verdict: reloc::HookRelocVerdict::VtableSlotShifted {
                    class_name: "Sim::Map<Key, Val>".to_string(),
                    old_slot: 1,
                    new_slot: 2,
                },
                match_wave: None,
                match_confidence: 1.0,
                old_audit: None,
                new_audit: None,
                prologue_diff: None,
                vtable_shifts: Vec::new(),
                reasons: Vec::new(),
            }],
            summary: reloc::HookPortfolioSummary {
                total: 1,
                vtable_slot_shifted_count: 1,
                ..reloc::HookPortfolioSummary::default()
            },
        });

        let md = export_safe_summary_markdown(&bundle);
        assert!(md.contains("| `Foo<Bar>` | `Sim::Base<int>` |"));
        assert!(md.contains("- `Foo<Bar>::update` (`Sim::Map<Key, Val>`): slot 1 -> 2 (+1)"));
        assert!(check_clean_room_leaks(&md).is_empty());
    }

    #[test]
    fn prebuilt_display_names_match_single_lookups() {
        let mut bundle = synthetic_bundle();
        // Without symbols, labels fall through to imports, vtables, slots and `sub_<rva>`.
        for with_symbols in [true, false] {
            if !with_symbols {
                bundle.symbols.clear();
                for f in &mut bundle.functions {
                    f.name = None;
                }
            }
            let mut rvas: Vec<u32> = vec![0, 0x1234_5678];
            rvas.extend(bundle.functions.iter().map(|f| f.primary_rva));
            rvas.extend(bundle.call_edges.iter().map(|e| e.callee_rva));
            for vt in &bundle.vtables {
                rvas.push(vt.vtable_rva);
                rvas.extend(vt.slots.iter().flat_map(|s| [s.func_rva, s.resolved_target_rva]));
            }
            let names = bundle.display_names();
            for rva in rvas {
                assert_eq!(names.get(rva), bundle.display_name(rva), "label for {rva:#x}");
            }
        }
    }

    #[test]
    fn neighborhood_diagram_filters_by_depth_and_styles_edges() {
        let bundle = synthetic_bundle();

        let opts = DiagramOptions::neighborhood(0x1000, 1);
        let dot = export_dot(&bundle, &opts);
        assert!(dot.contains("digraph callscope"));
        assert!(dot.contains("alpha_entry"));
        assert!(dot.contains("beta_mid"));
        assert!(dot.contains("host.dll!trace_sink"));
        assert!(!dot.contains("gamma_tail"), "depth 1 from alpha should omit gamma_tail");

        let full_dot = export_dot(&bundle, &DiagramOptions::full());
        assert!(full_dot.contains("gamma_tail"));
        assert!(full_dot.contains("style=dashed"));
        assert!(full_dot.contains("shape=box"));

        let mmd = export_mermaid_calls(&bundle, &DiagramOptions::full());
        assert!(mmd.starts_with("flowchart LR\n"));
        assert!(mmd.contains("n_1000[\"alpha_entry\"]"));
        assert!(mmd.contains("-.->|tail|"));
        assert!(mmd.contains("-->|iat|"));
    }

    #[test]
    fn mermaid_rtti_handles_clean_and_namespaced_classes() {
        let rtti_json = serde_json::to_string(&serde_json::json!({
            "classes": [
                ClassInfo {
                    mangled_name: ".?AVEntityBase@Sim@@".to_string(),
                    demangled_name: "Sim::EntityBase".to_string(),
                    type_descriptor_rva: 0x2000,
                    hierarchy_rva: 0x2100,
                    attributes: 0,
                    bases: vec![BaseClassInfo {
                        mangled_name: ".?AVEntityBase@Sim@@".to_string(),
                        demangled_name: "Sim::EntityBase".to_string(),
                        type_descriptor_rva: 0x2000,
                        num_contained_bases: 0,
                        pmd: Pmd { mdisp: 0, pdisp: -1, vdisp: 0 },
                        attributes: 0,
                        hierarchy_rva: Some(0x2100),
                    }],
                    direct_bases: Vec::new(),
                    derived_classes: vec!["DerivedEntity".to_string()],
                    vtables: vec![VtableInfo {
                        class_name: "Sim::EntityBase".to_string(),
                        mangled_class_name: ".?AVEntityBase@Sim@@".to_string(),
                        vtable_rva: 0x2200,
                        col_rva: 0x2180,
                        subobject_offset: 0,
                        cd_offset: 0,
                        is_primary: true,
                        base_subobject: None,
                        slots: vec![VtableSlot {
                            index: 0,
                            byte_offset: 0,
                            func_rva: 0x1000,
                            is_pure_stub: false,
                            adjustor_delta: None,
                            resolved_target_rva: 0x1000,
                        }],
                    }],
                    ctors: Vec::new(),
                    dtors: Vec::new(),
                },
                ClassInfo {
                    mangled_name: ".?AVDerivedEntity@@".to_string(),
                    demangled_name: "DerivedEntity".to_string(),
                    type_descriptor_rva: 0x2300,
                    hierarchy_rva: 0x2400,
                    attributes: CHD_MULTINH,
                    bases: vec![
                        BaseClassInfo {
                            mangled_name: ".?AVDerivedEntity@@".to_string(),
                            demangled_name: "DerivedEntity".to_string(),
                            type_descriptor_rva: 0x2300,
                            num_contained_bases: 1,
                            pmd: Pmd { mdisp: 0, pdisp: -1, vdisp: 0 },
                            attributes: 0,
                            hierarchy_rva: Some(0x2400),
                        },
                        BaseClassInfo {
                            mangled_name: ".?AVEntityBase@Sim@@".to_string(),
                            demangled_name: "Sim::EntityBase".to_string(),
                            type_descriptor_rva: 0x2000,
                            num_contained_bases: 0,
                            pmd: Pmd { mdisp: 0, pdisp: -1, vdisp: 0 },
                            attributes: 0,
                            hierarchy_rva: Some(0x2100),
                        },
                    ],
                    direct_bases: vec!["Sim::EntityBase".to_string()],
                    derived_classes: Vec::new(),
                    vtables: Vec::new(),
                    ctors: vec![0x1050],
                    dtors: Vec::new(),
                }
            ],
            "vtables": [],
            "vcall_resolutions": []
        }))
        .unwrap();

        let idx = RttiIndex::from_json(&rtti_json).unwrap();
        let mmd = export_mermaid_rtti(&idx, None);
        assert!(mmd.starts_with("classDiagram\n"));
        assert!(mmd.contains("class Sim__EntityBase[\"Sim::EntityBase\"]"));
        assert!(mmd.contains("Sim__EntityBase <|-- DerivedEntity"));
        assert!(mmd.contains("note for DerivedEntity \"MI:"));
    }

    #[test]
    fn import_root_truncated_vcall_and_safe_summary_breakdowns() {
        let mut bundle = synthetic_bundle();
        // 1. Import-rooted neighborhood around IAT RVA 0x3000 (`host.dll!trace_sink`)
        //    must include incoming edge from `alpha_entry` (0x1000) in both DOT and Mermaid.
        let imp_opts = DiagramOptions::neighborhood(0x3000, 1);
        let imp_dot = export_dot(&bundle, &imp_opts);
        let imp_mmd = export_mermaid_calls(&bundle, &imp_opts);
        assert_eq!(imp_dot.matches(" -> ").count(), 1);
        assert!(imp_dot.contains("fn_1000 -> imp_3000"));
        assert_eq!(imp_mmd.matches("-->").count(), 1);
        assert!(imp_mmd.contains("n_1000 -->|iat| imp_3000"));

        // 2. Truncated vcall site + empty vcall site + unique vcall site + UHANDLER-only function.
        bundle.functions[0].has_ehandler = true;
        bundle.functions[0].eh_kind = EhKind::CxxFrameHandler4;
        bundle.functions[1].has_ehandler = false;
        bundle.functions[1].eh_kind = EhKind::CxxFrameHandler4; // UHANDLER-only

        bundle.vcall_resolutions = vec![
            rtti::VcallResolution {
                caller_rva: 0x1000,
                site_rva: 0x1010,
                slot_offset: 0,
                slot_index: 0,
                base_reg: Some("rax".to_string()),
                is_tail: false,
                confidence: rtti::VcallConfidence::SlotWide,
                narrowed_class: None,
                narrowed_classes: Vec::new(),
                narrowed_roots: Vec::new(),
                candidates: Vec::new(),
                total_candidate_count: 33,
                candidates_truncated: true,
            },
            rtti::VcallResolution {
                caller_rva: 0x1000,
                site_rva: 0x1018,
                slot_offset: 0,
                slot_index: 0,
                base_reg: Some("rax".to_string()),
                is_tail: false,
                confidence: rtti::VcallConfidence::HierarchyNarrowed,
                narrowed_class: None,
                narrowed_classes: vec!["Type0".to_string(), "Type1".to_string()],
                narrowed_roots: vec![
                    rtti::NarrowedRoot {
                        class_name: "Type0".to_string(),
                        subobject_offset: Some(0),
                    },
                    rtti::NarrowedRoot {
                        class_name: "Type1".to_string(),
                        subobject_offset: Some(0),
                    },
                ],
                candidates: Vec::new(),
                total_candidate_count: 50,
                candidates_truncated: true,
            },
            rtti::VcallResolution {
                caller_rva: 0x1100,
                site_rva: 0x1110,
                slot_offset: 8,
                slot_index: 1,
                base_reg: Some("rax".to_string()),
                is_tail: false,
                confidence: rtti::VcallConfidence::SlotWide,
                narrowed_class: None,
                narrowed_classes: Vec::new(),
                narrowed_roots: Vec::new(),
                candidates: Vec::new(),
                total_candidate_count: 0,
                candidates_truncated: false,
            },
            rtti::VcallResolution {
                caller_rva: 0x1100,
                site_rva: 0x1120,
                slot_offset: 16,
                slot_index: 2,
                base_reg: Some("rax".to_string()),
                is_tail: false,
                confidence: rtti::VcallConfidence::ExactLocal,
                narrowed_class: Some("Widget".to_string()),
                narrowed_classes: vec!["Widget".to_string()],
                narrowed_roots: vec![rtti::NarrowedRoot {
                    class_name: "Widget".to_string(),
                    subobject_offset: Some(0),
                }],
                candidates: vec![rtti::VcallCandidate {
                    class_name: "Widget".to_string(),
                    mangled_class_name: ".?AVWidget@@".to_string(),
                    vtable_rva: 0x2000,
                    subobject_offset: 0,
                    func_rva: 0x1200,
                    resolved_target_rva: 0x1200,
                    adjustor_delta: None,
                }],
                total_candidate_count: 1,
                candidates_truncated: false,
            },
        ];
        bundle.rtti_summary.vcall_count = 4;
        bundle.rtti_summary.exact_local_vcall_count = 1;
        bundle.rtti_summary.hierarchy_narrowed_vcall_count = 1;
        bundle.rtti_summary.slot_wide_vcall_count = 2;

        // DOT & Mermaid emit distinct summary nodes for each truncated site in the same function
        // even when both target slot #0 with different omission counts (33 vs 50).
        let full_dot = export_dot(&bundle, &DiagramOptions::full());
        let full_mmd = export_mermaid_calls(&bundle, &DiagramOptions::full());
        assert!(full_dot.contains("vcall_omit_1010_0"));
        assert!(full_dot.contains("33 candidates omitted"));
        assert!(full_dot.contains("vcall_omit_1018_0"));
        assert!(full_dot.contains("50 candidates omitted"));
        assert!(full_mmd.contains("vcall_omit_1010_0"));
        assert!(full_mmd.contains("33 candidates omitted"));
        assert!(full_mmd.contains("vcall_omit_1018_0"));
        assert!(full_mmd.contains("50 candidates omitted"));

        // HTML explorer includes truncated-candidate rendering logic in BOTH Functions and RTTI tabs.
        let html = export_html(&bundle);
        assert!(
            html.matches("candidates omitted").count() >= 2,
            "HTML must render omission labels in both Functions and RTTI tabs"
        );
        assert!(html.contains("no RTTI slot match"));

        // Clean-room summary separates EHANDLER vs UHANDLER-only and RTTI-matched vs empty vcalls.
        let safe = SafeSummaryReport::from_bundle(&bundle);
        assert_eq!(safe.structure.eh_function_count, 1);
        assert_eq!(safe.structure.unwind_handler_only_count, 1);
        assert_eq!(safe.structure.eh_kind_counts.get("CxxFrameHandler4"), Some(&2));
        assert_eq!(safe.rtti.vcall_count, 4);
        assert_eq!(safe.rtti.resolved_vcall_count, 3);
        assert_eq!(safe.rtti.unique_target_vcall_count, 1);
        assert_eq!(safe.rtti.multi_target_vcall_count, 2);
        assert_eq!(safe.rtti.unresolved_empty_vcall_count, 1);

        let md = safe.to_markdown();
        assert!(md.contains("| Exception-Handler Functions (EHANDLER) | 1 |"));
        assert!(md.contains("| Unwind-Only Handler Functions (UHANDLER) | 1 |"));
        assert!(md.contains(
            "Virtual Call Sites (Detected):** 4 (With RTTI targets: 3 [unique: 1, multi: 2], Unmatched/empty: 1;"
        ));
        assert!(
            check_clean_room_leaks(&md).is_empty(),
            "safe summary markdown leaked: {:?}",
            check_clean_room_leaks(&md)
        );
    }

    #[test]
    fn clean_room_auditor_catches_masm_escaped_att_and_new_prefixes() {
        for sample in [
            "140001250h",
            "01234h",
            r"\x48\x89\x5c\x24",
            "mov %rax, %rsp",
            "fcn_140001250",
            "nullsub_1234",
            "xmmword_140002000",
            "MyHook__140001250",
        ] {
            let hits = check_clean_room_leaks(sample);
            assert!(
                !hits.is_empty(),
                "expected clean-room leak auditor to flag {sample:?}"
            );
        }
    }
}

