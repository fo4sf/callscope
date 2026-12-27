//! D-PIP-34 clean-room redacted summary exporter and leak auditor.
//!
//! Produces purely structural, symbolic summaries (JSON and Markdown) stripped of all raw RVAs,
//! virtual addresses, `0x...` hex offsets, `.exe+0x`/`.dll+0x` expressions, byte signatures,
//! x86/x64 assembly instructions, and reverse-engineering tool terms, paired with
//! [`check_clean_room_leaks`] to verify zero leaks deterministically.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::OnceLock;

use addrlib::{AddrLibFormat, IdKind};
use hookaudit::{StrategyKind, Verdict};
use pe64::EhKind;
use regex::Regex;
use reloc::{HookRelocVerdict, VtableSlotStatus};
use serde::{Deserialize, Serialize};
use trace::{UnwindMethod, UnwindStopReason};

use crate::bundle::CallMapBundle;

/// Schema version tag for [`SafeSummaryReport`].
pub const SAFE_SUMMARY_SCHEMA_V1: &str = "callmap.safe_summary.v1";

/// Structural PE, function, call-graph, and exception-handling counts (zero addresses).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafeStructureMetrics {
    pub section_count: usize,
    pub import_count: usize,
    pub export_count: usize,
    pub reloc_dir64_count: usize,
    pub runtime_function_count: usize,
    pub function_count: usize,
    pub pdata_function_count: usize,
    pub inferred_leaf_count: usize,
    pub cold_chunk_function_count: usize,
    pub chained_chunk_count: usize,
    pub thunk_count: usize,
    pub string_count: usize,
    pub call_edge_count: usize,
    pub direct_call_count: usize,
    pub tail_call_count: usize,
    pub import_call_count: usize,
    pub indirect_call_count: usize,
    pub vtable_slot_call_count: usize,
    pub data_xref_count: usize,
    pub string_xref_count: usize,
    pub code_addr_taken_count: usize,
    pub data_ptr_xref_count: usize,
    pub icf_group_count: usize,
    pub masked_icf_group_count: usize,
    pub eh_function_count: usize,
    /// Functions with a non-`None` unwind handler (`UNW_FLAG_UHANDLER`) without `UNW_FLAG_EHANDLER`.
    #[serde(default)]
    pub unwind_handler_only_count: usize,
    pub eh_kind_counts: BTreeMap<String, usize>,
}

fn default_true() -> bool {
    true
}

/// Symbolic summary of one secondary vtable belonging to a multi-inheritance class.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafeSecondaryVtableSummary {
    pub base_subobject: Option<String>,
    pub slot_count: usize,
    pub pure_slot_count: usize,
    pub adjustor_slot_count: usize,
}

/// Symbolic RTTI class hierarchy and slot-count record (no RVAs or raw hex offsets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafeClassSummary {
    pub name: String,
    pub direct_bases: Vec<String>,
    pub derived_classes: Vec<String>,
    pub has_multiple_inheritance: bool,
    pub has_virtual_inheritance: bool,
    pub primary_slot_count: usize,
    pub primary_pure_slot_count: usize,
    pub secondary_vtable_count: usize,
    pub secondary_vtables: Vec<SafeSecondaryVtableSummary>,
    pub ctor_count: usize,
    pub dtor_count: usize,
}

/// Symbolic RTTI & vtable summary metrics plus class hierarchy table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafeRttiSummary {
    pub class_count: usize,
    pub vtable_count: usize,
    pub primary_vtable_count: usize,
    pub secondary_vtable_count: usize,
    pub total_slot_count: usize,
    pub pure_stub_slot_count: usize,
    pub adjustor_thunk_slot_count: usize,
    pub mi_class_count: usize,
    pub vi_class_count: usize,
    pub ctor_count: usize,
    pub dtor_count: usize,
    #[serde(default = "default_true")]
    pub vcalls_analyzed: bool,
    pub vcall_count: usize,
    #[serde(default)]
    pub resolved_vcall_count: usize,
    #[serde(default)]
    pub unresolved_empty_vcall_count: usize,
    #[serde(default)]
    pub unique_target_vcall_count: usize,
    #[serde(default)]
    pub multi_target_vcall_count: usize,
    pub exact_local_vcall_count: usize,
    pub hierarchy_narrowed_vcall_count: usize,
    pub slot_wide_vcall_count: usize,
    pub classes: Vec<SafeClassSummary>,
}

/// Aggregate hook-audit safety verdicts and strategy distributions (no RVAs, signatures, or instructions).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafeHookAuditSummary {
    pub audited_count: usize,
    pub verdict_counts: BTreeMap<String, usize>,
    pub recommended_strategy_counts: BTreeMap<String, usize>,
    pub unique_signature_count: usize,
    pub non_unique_signature_count: usize,
    pub rip_reloc_affected_count: usize,
    pub branch_hazard_affected_count: usize,
    pub unwind_prolog_split_count: usize,
    pub non_standard_abi_count: usize,
}

/// Symbolic vtable slot change entry identified solely by class name and 0-based slot index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafeVtableSlotShift {
    pub class_name: String,
    pub is_primary: bool,
    pub base_subobject: Option<String>,
    pub old_slot_index: Option<usize>,
    pub new_slot_index: Option<usize>,
    pub slot_delta: Option<isize>,
    pub status: String,
}

/// Cross-build relocation status tallies and symbolic vtable slot shift deltas.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafeRelocSummary {
    pub old_function_count: usize,
    pub new_function_count: usize,
    pub matched_count: usize,
    pub wave1_exact_count: usize,
    pub wave2_structural_count: usize,
    pub wave3_propagation_count: usize,
    #[serde(default)]
    pub code_changed_count: usize,
    pub inlined_count: usize,
    pub ambiguous_count: usize,
    pub unmatched_old_count: usize,
    pub unmatched_new_count: usize,
    pub vtable_diff_count: usize,
    pub vtable_shifted_slot_count: usize,
    pub vtable_inserted_slot_count: usize,
    pub vtable_removed_slot_count: usize,
    pub vtable_target_changed_count: usize,
    pub vtable_slot_shifts: Vec<SafeVtableSlotShift>,
}

/// Symbolic vtable slot shift detected during hook portfolio re-audit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafePortfolioSlotShift {
    pub hook_name: String,
    pub class_name: String,
    pub old_slot: usize,
    pub new_slot: usize,
    pub slot_delta: isize,
}

/// Cross-build hook portfolio re-audit tallies (no RVAs or raw prologue dumps).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafeHookPortfolioSummary {
    pub total: usize,
    pub safe_count: usize,
    pub prologue_changed_count: usize,
    pub vtable_slot_shifted_count: usize,
    pub inlined_count: usize,
    pub ambiguous_count: usize,
    pub unmatched_count: usize,
    pub unsafe_count: usize,
    pub shifted_slots: Vec<SafePortfolioSlotShift>,
}

/// Virtual stack-unwind summary counts by unwind method (no RIP/RSP/RBP addresses).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafeUnwindSummary {
    pub frame_count: usize,
    pub graph_path_verified: bool,
    pub verified_edge_count: usize,
    pub unmatched_edge_count: usize,
    pub raw_stack_candidate_count: usize,
    pub rejected_stale_pointer_count: usize,
    pub stop_reason: String,
    pub method_counts: BTreeMap<String, usize>,
}

/// Merged static+dynamic trace edge provenance tallies (no RVAs or raw notes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafeMergedTraceSummary {
    pub total_edge_count: usize,
    pub static_direct_count: usize,
    pub static_tail_count: usize,
    pub static_import_count: usize,
    pub static_vtable_only_count: usize,
    pub static_and_dynamic_count: usize,
    pub dynamic_only_count: usize,
    pub total_dynamic_hits: u64,
    pub resolved_indirect_site_count: usize,
    pub runtime_rtti_annotated_edge_count: usize,
}

/// Address Library structural validation counts by classification and severity (no RVAs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafeAddrLibSummary {
    pub format: String,
    pub game_version: String,
    pub is_valid: bool,
    pub total_entries: usize,
    pub error_count: usize,
    pub warning_count: usize,
    pub info_count: usize,
    pub kind_counts: BTreeMap<String, usize>,
}

/// Declarative fail-closed contract pass and refusal-step tallies (no RVAs or diagnostic details).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafeContractSummary {
    pub manifest_name: String,
    pub passed: bool,
    pub total_contracts: usize,
    pub passed_contracts: usize,
    pub failed_contracts: usize,
    pub total_checks: usize,
    pub passed_checks: usize,
    pub failed_checks: usize,
    pub refuse_step_counts: BTreeMap<String, usize>,
}

/// Complete D-PIP-34 clean-room redacted summary derived from a [`CallMapBundle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafeSummaryReport {
    pub schema: String,
    pub binary_name: String,
    pub structure: SafeStructureMetrics,
    pub rtti: SafeRttiSummary,
    #[serde(default)]
    pub hook_audits: Option<SafeHookAuditSummary>,
    #[serde(default)]
    pub reloc: Option<SafeRelocSummary>,
    #[serde(default)]
    pub hook_portfolio: Option<SafeHookPortfolioSummary>,
    #[serde(default)]
    pub unwind: Option<SafeUnwindSummary>,
    #[serde(default)]
    pub merged_trace: Option<SafeMergedTraceSummary>,
    #[serde(default)]
    pub addrlib_validation: Option<SafeAddrLibSummary>,
    #[serde(default)]
    pub contract_report: Option<SafeContractSummary>,
}

fn eh_kind_name(kind: EhKind) -> &'static str {
    match kind {
        EhKind::None => "None",
        EhKind::CxxFrameHandler3 => "CxxFrameHandler3",
        EhKind::CxxFrameHandler4 => "CxxFrameHandler4",
        EhKind::CScopeTable => "CScopeTable",
        EhKind::Unknown => "Unknown",
    }
}

fn verdict_name(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Safe => "Safe",
        Verdict::Caution => "Caution",
        Verdict::Unsafe => "Unsafe",
        Verdict::NotApplicable => "NotApplicable",
    }
}

fn strategy_name(strategy: StrategyKind) -> &'static str {
    match strategy {
        StrategyKind::IatHook => "IatHook",
        StrategyKind::VtableSwap => "VtableSwap",
        StrategyKind::CallsitePatch => "CallsitePatch",
        StrategyKind::InlineDetour5B => "InlineDetour5B",
        StrategyKind::InlineDetour14B => "InlineDetour14B",
    }
}

fn unwind_method_name(method: UnwindMethod) -> &'static str {
    match method {
        UnwindMethod::Xdata => "Xdata",
        UnwindMethod::XdataChained => "XdataChained",
        UnwindMethod::Leaf => "Leaf",
        UnwindMethod::ExternalModule => "ExternalModule",
    }
}

fn unwind_stop_reason_name(reason: UnwindStopReason) -> &'static str {
    match reason {
        UnwindStopReason::NullReturnAddress => "NullReturnAddress",
        UnwindStopReason::StackReadFailed => "StackReadFailed",
        UnwindStopReason::InvalidReturnAddress => "InvalidReturnAddress",
        UnwindStopReason::ExternalModuleBoundary => "ExternalModuleBoundary",
        UnwindStopReason::NoUnwindInfoNonExec => "NoUnwindInfoNonExec",
        UnwindStopReason::MaxFramesReached => "MaxFramesReached",
        UnwindStopReason::CycleDetected => "CycleDetected",
        UnwindStopReason::NoThreadContext => "NoThreadContext",
    }
}

fn id_kind_name(kind: IdKind) -> &'static str {
    match kind {
        IdKind::FunctionEntry => "FunctionEntry",
        IdKind::InferredLeafEntry => "InferredLeafEntry",
        IdKind::Vtable => "Vtable",
        IdKind::RttiCol => "RttiCol",
        IdKind::DataObject => "DataObject",
        IdKind::MidFunction => "MidFunction",
        IdKind::OutOfImage => "OutOfImage",
        IdKind::InvalidSection => "InvalidSection",
    }
}

fn addrlib_format_name(fmt: AddrLibFormat) -> &'static str {
    match fmt {
        AddrLibFormat::V1 => "V1",
        AddrLibFormat::V2 => "V2",
        AddrLibFormat::V5 => "V5",
    }
}

/// Defensively redact any unexpected raw hex literals, module+offset forms, auto-symbol
/// addresses, or forbidden tool words from symbolic names before inserting into a clean-room
/// summary, while leaving clean C++ identifiers and module filenames intact.
fn sanitize_symbolic_name(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "[unnamed]".to_string();
    }
    if check_clean_room_leaks(trimmed).is_empty() {
        return trimmed.to_string();
    }
    "[redacted]".to_string()
}

/// Render a symbolic identifier as a safe Markdown inline code span so C++ template angle
/// brackets (such as `Foo<Bar>`) are never parsed as HTML, pipe characters cannot break tables,
/// and embedded backticks are safely fenced.
fn md_code_span(s: &str) -> String {
    let single_line = s.replace(['\r', '\n'], " ").replace('|', "\\|");
    let mut max_run = 0usize;
    let mut cur = 0usize;
    for b in single_line.bytes() {
        if b == b'`' {
            cur += 1;
            if cur > max_run {
                max_run = cur;
            }
        } else {
            cur = 0;
        }
    }
    let fence = "`".repeat(max_run + 1);
    if single_line.starts_with('`') || single_line.ends_with('`') {
        format!("{fence} {single_line} {fence}")
    } else {
        format!("{fence}{single_line}{fence}")
    }
}

impl SafeSummaryReport {
    /// Build a strictly clean-room [`SafeSummaryReport`] from a [`CallMapBundle`].
    pub fn from_bundle(bundle: &CallMapBundle) -> Self {
        let mut eh_function_count = 0usize;
        let mut unwind_handler_only_count = 0usize;
        let mut eh_kind_counts: BTreeMap<String, usize> = BTreeMap::new();
        for f in &bundle.functions {
            if f.has_ehandler {
                eh_function_count += 1;
            } else if f.eh_kind != EhKind::None {
                unwind_handler_only_count += 1;
            }
            if f.eh_kind != EhKind::None {
                *eh_kind_counts
                    .entry(eh_kind_name(f.eh_kind).to_string())
                    .or_insert(0) += 1;
            }
        }

        let structure = SafeStructureMetrics {
            section_count: bundle.pe_summary.section_count,
            import_count: bundle.pe_summary.import_count,
            export_count: bundle.pe_summary.export_count,
            reloc_dir64_count: bundle.pe_summary.reloc_dir64_count,
            runtime_function_count: bundle.pe_summary.runtime_function_count,
            function_count: bundle.graph_summary.function_count,
            pdata_function_count: bundle.graph_summary.pdata_function_count,
            inferred_leaf_count: bundle.graph_summary.inferred_leaf_count,
            cold_chunk_function_count: bundle.graph_summary.cold_chunk_function_count,
            chained_chunk_count: bundle.pe_summary.chained_chunk_count,
            thunk_count: bundle.graph_summary.thunk_count,
            string_count: bundle.pe_summary.string_count,
            call_edge_count: bundle.graph_summary.call_edge_count,
            direct_call_count: bundle.graph_summary.direct_call_count,
            tail_call_count: bundle.graph_summary.tail_call_count,
            import_call_count: bundle.graph_summary.import_call_count,
            indirect_call_count: bundle.graph_summary.indirect_call_count,
            vtable_slot_call_count: bundle.graph_summary.vtable_slot_call_count,
            data_xref_count: bundle.graph_summary.data_xref_count,
            string_xref_count: bundle.graph_summary.string_xref_count,
            code_addr_taken_count: bundle.graph_summary.code_addr_taken_count,
            data_ptr_xref_count: bundle.graph_summary.data_ptr_xref_count,
            icf_group_count: bundle.graph_summary.icf_group_count,
            masked_icf_group_count: bundle.graph_summary.masked_icf_group_count,
            eh_function_count,
            unwind_handler_only_count,
            eh_kind_counts,
        };

        let classes: Vec<SafeClassSummary> = bundle
            .classes
            .iter()
            .map(|cls| {
                let primary = cls.primary_vtable();
                let primary_slot_count = primary.map_or(0, |v| v.slots.len());
                let primary_pure_slot_count = primary.map_or(0, |v| {
                    v.slots.iter().filter(|s| s.is_pure_stub).count()
                });
                let secondary_vtables: Vec<SafeSecondaryVtableSummary> = cls
                    .vtables
                    .iter()
                    .filter(|v| !v.is_primary)
                    .map(|v| SafeSecondaryVtableSummary {
                        base_subobject: v
                            .base_subobject
                            .as_deref()
                            .map(sanitize_symbolic_name),
                        slot_count: v.slots.len(),
                        pure_slot_count: v.slots.iter().filter(|s| s.is_pure_stub).count(),
                        adjustor_slot_count: v.slots.iter().filter(|s| s.is_adjustor()).count(),
                    })
                    .collect();

                SafeClassSummary {
                    name: sanitize_symbolic_name(&cls.demangled_name),
                    direct_bases: cls
                        .direct_bases
                        .iter()
                        .map(|b| sanitize_symbolic_name(b))
                        .collect(),
                    derived_classes: cls
                        .derived_classes
                        .iter()
                        .map(|d| sanitize_symbolic_name(d))
                        .collect(),
                    has_multiple_inheritance: cls.has_multiple_inheritance(),
                    has_virtual_inheritance: cls.has_virtual_inheritance(),
                    primary_slot_count,
                    primary_pure_slot_count,
                    secondary_vtable_count: secondary_vtables.len(),
                    secondary_vtables,
                    ctor_count: cls.ctors.len(),
                    dtor_count: cls.dtors.len(),
                }
            })
            .collect();

        let (
            resolved_vcall_count,
            unresolved_empty_vcall_count,
            unique_target_vcall_count,
            multi_target_vcall_count,
        ) = if !bundle.vcall_resolutions.is_empty() {
            let mut resolved = 0usize;
            let mut empty = 0usize;
            let mut unique = 0usize;
            let mut multi = 0usize;
            for vc in &bundle.vcall_resolutions {
                match vc.candidate_count() {
                    0 => empty += 1,
                    1 => {
                        resolved += 1;
                        unique += 1;
                    }
                    _ => {
                        resolved += 1;
                        multi += 1;
                    }
                }
            }
            (resolved, empty, unique, multi)
        } else {
            (
                bundle.rtti_summary.resolved_vcall_count,
                bundle.rtti_summary.unresolved_empty_vcall_count,
                bundle.rtti_summary.unique_target_vcall_count,
                bundle.rtti_summary.multi_target_vcall_count,
            )
        };

        let rtti = SafeRttiSummary {
            class_count: bundle.rtti_summary.class_count,
            vtable_count: bundle.rtti_summary.vtable_count,
            primary_vtable_count: bundle.rtti_summary.primary_vtable_count,
            secondary_vtable_count: bundle.rtti_summary.secondary_vtable_count,
            total_slot_count: bundle.rtti_summary.total_slot_count,
            pure_stub_slot_count: bundle.rtti_summary.pure_stub_slot_count,
            adjustor_thunk_slot_count: bundle.rtti_summary.adjustor_thunk_slot_count,
            mi_class_count: bundle.rtti_summary.mi_class_count,
            vi_class_count: bundle.rtti_summary.vi_class_count,
            ctor_count: bundle.rtti_summary.ctor_count,
            dtor_count: bundle.rtti_summary.dtor_count,
            vcalls_analyzed: bundle.rtti_summary.vcalls_analyzed,
            vcall_count: bundle.rtti_summary.vcall_count,
            resolved_vcall_count,
            unresolved_empty_vcall_count,
            unique_target_vcall_count,
            multi_target_vcall_count,
            exact_local_vcall_count: bundle.rtti_summary.exact_local_vcall_count,
            hierarchy_narrowed_vcall_count: bundle.rtti_summary.hierarchy_narrowed_vcall_count,
            slot_wide_vcall_count: bundle.rtti_summary.slot_wide_vcall_count,
            classes,
        };

        let hook_audits = if bundle.hook_audits.is_empty() {
            None
        } else {
            let mut verdict_counts: BTreeMap<String, usize> = BTreeMap::new();
            let mut recommended_strategy_counts: BTreeMap<String, usize> = BTreeMap::new();
            let mut unique_signature_count = 0usize;
            let mut non_unique_signature_count = 0usize;
            let mut rip_reloc_affected_count = 0usize;
            let mut branch_hazard_affected_count = 0usize;
            let mut unwind_prolog_split_count = 0usize;
            let mut non_standard_abi_count = 0usize;

            for audit in &bundle.hook_audits {
                *verdict_counts
                    .entry(verdict_name(audit.overall_verdict).to_string())
                    .or_insert(0) += 1;
                let strat_label = audit
                    .recommended_strategy
                    .map_or("None", strategy_name)
                    .to_string();
                *recommended_strategy_counts.entry(strat_label).or_insert(0) += 1;

                if let Some(sig) = &audit.signature {
                    if sig.is_unique {
                        unique_signature_count += 1;
                    } else {
                        non_unique_signature_count += 1;
                    }
                }

                let has_rip = audit
                    .detour_5b
                    .as_ref()
                    .is_some_and(|d| !d.reloc_patches.is_empty())
                    || audit
                        .detour_14b
                        .as_ref()
                        .is_some_and(|d| !d.reloc_patches.is_empty());
                if has_rip {
                    rip_reloc_affected_count += 1;
                }

                let has_branch = audit
                    .detour_5b
                    .as_ref()
                    .is_some_and(|d| !d.branch_hazards.is_empty())
                    || audit
                        .detour_14b
                        .as_ref()
                        .is_some_and(|d| !d.branch_hazards.is_empty());
                if has_branch {
                    branch_hazard_affected_count += 1;
                }

                let splits_prolog = audit
                    .detour_5b
                    .as_ref()
                    .is_some_and(|d| d.unwind.splits_prolog)
                    || audit
                        .detour_14b
                        .as_ref()
                        .is_some_and(|d| d.unwind.splits_prolog);
                if splits_prolog {
                    unwind_prolog_split_count += 1;
                }

                let non_std_abi = audit
                    .detour_5b
                    .as_ref()
                    .is_some_and(|d| d.liveness.has_non_standard_abi)
                    || audit
                        .detour_14b
                        .as_ref()
                        .is_some_and(|d| d.liveness.has_non_standard_abi);
                if non_std_abi {
                    non_standard_abi_count += 1;
                }
            }

            Some(SafeHookAuditSummary {
                audited_count: bundle.hook_audits.len(),
                verdict_counts,
                recommended_strategy_counts,
                unique_signature_count,
                non_unique_signature_count,
                rip_reloc_affected_count,
                branch_hazard_affected_count,
                unwind_prolog_split_count,
                non_standard_abi_count,
            })
        };

        let reloc = bundle.reloc.as_ref().map(|r| {
            let mut vtable_slot_shifts = Vec::new();
            for diff in &r.vtable_diffs {
                let class_name = sanitize_symbolic_name(&diff.class_name);
                let base_subobject = diff
                    .base_subobject
                    .as_deref()
                    .map(sanitize_symbolic_name);
                for slot in &diff.slots {
                    let status_name = match slot.status {
                        VtableSlotStatus::Unchanged => continue,
                        VtableSlotStatus::SlotShifted { .. } => "SlotShifted",
                        VtableSlotStatus::TargetChanged => "TargetChanged",
                        VtableSlotStatus::Inserted => "Inserted",
                        VtableSlotStatus::Removed => "Removed",
                    };
                    let delta = match (slot.old_index, slot.new_index) {
                        (Some(o), Some(n)) => Some(n as isize - o as isize),
                        _ => None,
                    };
                    vtable_slot_shifts.push(SafeVtableSlotShift {
                        class_name: class_name.clone(),
                        is_primary: diff.is_primary,
                        base_subobject: base_subobject.clone(),
                        old_slot_index: slot.old_index,
                        new_slot_index: slot.new_index,
                        slot_delta: delta,
                        status: status_name.to_string(),
                    });
                }
            }

            SafeRelocSummary {
                old_function_count: r.summary.old_function_count,
                new_function_count: r.summary.new_function_count,
                matched_count: r.summary.matched_count,
                wave1_exact_count: r.summary.wave1_exact_count,
                wave2_structural_count: r.summary.wave2_structural_count,
                wave3_propagation_count: r.summary.wave3_propagation_count,
                code_changed_count: r.summary.code_changed_count,
                inlined_count: r.summary.inlined_count,
                ambiguous_count: r.summary.ambiguous_count,
                unmatched_old_count: r.summary.unmatched_old_count,
                unmatched_new_count: r.summary.unmatched_new_count,
                vtable_diff_count: r.summary.vtable_diff_count,
                vtable_shifted_slot_count: r.summary.vtable_shifted_slot_count,
                vtable_inserted_slot_count: r.summary.vtable_inserted_slot_count,
                vtable_removed_slot_count: r.summary.vtable_removed_slot_count,
                vtable_target_changed_count: r.summary.vtable_target_changed_count,
                vtable_slot_shifts,
            }
        });

        let hook_portfolio = bundle.hook_portfolio.as_ref().map(|hp| {
            let mut shifted_slots = Vec::new();
            for entry in &hp.entries {
                if let HookRelocVerdict::VtableSlotShifted {
                    class_name,
                    old_slot,
                    new_slot,
                } = &entry.verdict
                {
                    shifted_slots.push(SafePortfolioSlotShift {
                        hook_name: sanitize_symbolic_name(&entry.name),
                        class_name: sanitize_symbolic_name(class_name),
                        old_slot: *old_slot,
                        new_slot: *new_slot,
                        slot_delta: *new_slot as isize - *old_slot as isize,
                    });
                }
            }

            SafeHookPortfolioSummary {
                total: hp.summary.total,
                safe_count: hp.summary.safe_count,
                prologue_changed_count: hp.summary.prologue_changed_count,
                vtable_slot_shifted_count: hp.summary.vtable_slot_shifted_count,
                inlined_count: hp.summary.inlined_count,
                ambiguous_count: hp.summary.ambiguous_count,
                unmatched_count: hp.summary.unmatched_count,
                unsafe_count: hp.summary.unsafe_count,
                shifted_slots,
            }
        });

        let unwind = bundle.unwind.as_ref().map(|u| {
            let mut method_counts: BTreeMap<String, usize> = BTreeMap::new();
            for frame in &u.frames {
                *method_counts
                    .entry(unwind_method_name(frame.unwind_method).to_string())
                    .or_insert(0) += 1;
            }
            let verified_edge_count = u.frame_edges.iter().filter(|e| e.verified).count();
            let unmatched_edge_count = u.frame_edges.len().saturating_sub(verified_edge_count);
            SafeUnwindSummary {
                frame_count: u.frames.len(),
                graph_path_verified: u.graph_path_verified,
                verified_edge_count,
                unmatched_edge_count,
                raw_stack_candidate_count: u.raw_stack_scan_candidates.len(),
                rejected_stale_pointer_count: u.rejected_stale_pointers.len(),
                stop_reason: unwind_stop_reason_name(u.stop_reason).to_string(),
                method_counts,
            }
        });

        let merged_trace = bundle.merged_trace.as_ref().map(|mt| {
            let s = mt.summary();
            SafeMergedTraceSummary {
                total_edge_count: s.total_edge_count,
                static_direct_count: s.static_direct_count,
                static_tail_count: s.static_tail_count,
                static_import_count: s.static_import_count,
                static_vtable_only_count: s.static_vtable_only_count,
                static_and_dynamic_count: s.static_and_dynamic_count,
                dynamic_only_count: s.dynamic_only_count,
                total_dynamic_hits: s.total_dynamic_hits,
                resolved_indirect_site_count: s.resolved_indirect_site_count,
                runtime_rtti_annotated_edge_count: s.runtime_rtti_annotated_edge_count,
            }
        });

        let addrlib_validation = bundle.addrlib_validation.as_ref().map(|av| {
            let mut kind_counts: BTreeMap<String, usize> = BTreeMap::new();
            for (&kind, &count) in &av.kind_counts {
                kind_counts.insert(id_kind_name(kind).to_string(), count);
            }
            let [v0, v1, v2, v3] = av.game_version;
            SafeAddrLibSummary {
                format: addrlib_format_name(av.format).to_string(),
                game_version: format!("{v0}.{v1}.{v2}.{v3}"),
                is_valid: av.is_valid(),
                total_entries: av.total_entries,
                error_count: av.error_count,
                warning_count: av.warning_count,
                info_count: av.info_count,
                kind_counts,
            }
        });

        let contract_report = bundle.contract_report.as_ref().map(|cr| {
            let mut refuse_step_counts: BTreeMap<String, usize> = BTreeMap::new();
            for fr in &cr.function_results {
                for chk in &fr.checks {
                    *refuse_step_counts
                        .entry(chk.refuse_step.variant_name().to_string())
                        .or_insert(0) += 1;
                }
            }
            for cls_res in &cr.class_results {
                for chk in &cls_res.checks {
                    *refuse_step_counts
                        .entry(chk.refuse_step.variant_name().to_string())
                        .or_insert(0) += 1;
                }
            }

            SafeContractSummary {
                manifest_name: sanitize_symbolic_name(&cr.manifest_name),
                passed: cr.passed,
                total_contracts: cr.total_contracts,
                passed_contracts: cr.passed_contracts,
                failed_contracts: cr.failed_contracts,
                total_checks: cr.total_checks,
                passed_checks: cr.passed_checks,
                failed_checks: cr.failed_checks,
                refuse_step_counts,
            }
        });

        Self {
            schema: SAFE_SUMMARY_SCHEMA_V1.to_string(),
            binary_name: sanitize_symbolic_name(&bundle.binary_name),
            structure,
            rtti,
            hook_audits,
            reloc,
            hook_portfolio,
            unwind,
            merged_trace,
            addrlib_validation,
            contract_report,
        }
    }

    /// Serialize this clean-room summary to compact JSON.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    /// Serialize this clean-room summary to pretty-printed JSON.
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Deserialize a [`SafeSummaryReport`] from JSON.
    pub fn from_json(s: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(s)
    }

    /// Format this clean-room summary as Markdown containing only structural metrics,
    /// symbolic class hierarchies, slot counts/deltas, and safety verdicts.
    pub fn to_markdown(&self) -> String {
        let mut out = String::with_capacity(2048);
        let _ = writeln!(
            out,
            "# Clean-Room Structural Summary: {}\n",
            md_code_span(&self.binary_name)
        );
        let _ = writeln!(out, "- **Schema:** `{}`", self.schema);
        let _ = writeln!(
            out,
            "- **Redaction Policy:** Zero-address clean-room summary (D-PIP-34: symbolic metrics, class hierarchies, and verdicts only)\n"
        );

        out.push_str("## Binary & Call Graph Metrics\n\n");
        out.push_str("| Metric | Count |\n| --- | ---: |\n");
        let s = &self.structure;
        let _ = writeln!(out, "| Sections | {} |", s.section_count);
        let _ = writeln!(out, "| Imports | {} |", s.import_count);
        let _ = writeln!(out, "| Exports | {} |", s.export_count);
        let _ = writeln!(out, "| Functions (Total) | {} |", s.function_count);
        let _ = writeln!(out, "| Functions (Exception-Table) | {} |", s.pdata_function_count);
        let _ = writeln!(out, "| Functions (Inferred Leaf) | {} |", s.inferred_leaf_count);
        let _ = writeln!(out, "| Functions with Cold Chunks | {} |", s.cold_chunk_function_count);
        let _ = writeln!(out, "| Chained Cold Chunks | {} |", s.chained_chunk_count);
        let _ = writeln!(out, "| Thunks | {} |", s.thunk_count);
        let _ = writeln!(out, "| Call Edges (Total) | {} |", s.call_edge_count);
        let _ = writeln!(out, "| Direct Calls | {} |", s.direct_call_count);
        let _ = writeln!(out, "| Tail Calls | {} |", s.tail_call_count);
        let _ = writeln!(out, "| Import Calls | {} |", s.import_call_count);
        let _ = writeln!(out, "| Indirect Calls | {} |", s.indirect_call_count);
        let _ = writeln!(out, "| Virtual Slot Calls | {} |", s.vtable_slot_call_count);
        let _ = writeln!(out, "| ICF Clusters (Exact) | {} |", s.icf_group_count);
        let _ = writeln!(out, "| ICF Clusters (Masked) | {} |", s.masked_icf_group_count);
        let _ = writeln!(out, "| String Literals | {} |", s.string_count);
        let _ = writeln!(
            out,
            "| Exception-Handler Functions (EHANDLER) | {} |",
            s.eh_function_count
        );
        if s.unwind_handler_only_count > 0 {
            let _ = writeln!(
                out,
                "| Unwind-Only Handler Functions (UHANDLER) | {} |",
                s.unwind_handler_only_count
            );
        }
        out.push('\n');

        if !s.eh_kind_counts.is_empty() {
            out.push_str("### Exception & Unwind Handler Distribution\n\n");
            for (kind, count) in &s.eh_kind_counts {
                let _ = writeln!(out, "- `{kind}`: {count}");
            }
            out.push('\n');
        }

        out.push_str("## RTTI Class Hierarchy & Vtables\n\n");
        let r = &self.rtti;
        let _ = writeln!(
            out,
            "- **Classes:** {} (MI: {}, VI: {})",
            r.class_count, r.mi_class_count, r.vi_class_count
        );
        let _ = writeln!(
            out,
            "- **Vtables:** {} (Primary: {}, Secondary: {})",
            r.vtable_count, r.primary_vtable_count, r.secondary_vtable_count
        );
        let _ = writeln!(
            out,
            "- **Virtual Slots:** {} (Pure stubs: {}, Adjustor thunks: {})",
            r.total_slot_count, r.pure_stub_slot_count, r.adjustor_thunk_slot_count
        );
        if !r.vcalls_analyzed {
            let _ = writeln!(out, "- **Virtual Call Sites:** not analyzed\n");
        } else {
            let _ = writeln!(
                out,
                "- **Virtual Call Sites (Detected):** {} (With RTTI targets: {} [unique: {}, multi: {}], Unmatched/empty: {}; ExactLocal: {}, HierarchyNarrowed: {}, SlotWide: {})\n",
                r.vcall_count,
                r.resolved_vcall_count,
                r.unique_target_vcall_count,
                r.multi_target_vcall_count,
                r.unresolved_empty_vcall_count,
                r.exact_local_vcall_count,
                r.hierarchy_narrowed_vcall_count,
                r.slot_wide_vcall_count
            );
        }

        if !r.classes.is_empty() {
            out.push_str(
                "| Class | Direct Bases | Primary Slots | Secondary Vtables | Ctors | MI |\n| --- | --- | ---: | ---: | ---: | --- |\n",
            );
            for cls in &r.classes {
                let bases = if cls.direct_bases.is_empty() {
                    "-".to_string()
                } else {
                    cls.direct_bases
                        .iter()
                        .map(|b| md_code_span(b))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                let mi = if cls.has_multiple_inheritance { "Yes" } else { "No" };
                let _ = writeln!(
                    out,
                    "| {} | {} | {} | {} | {} | {} |",
                    md_code_span(&cls.name),
                    bases,
                    cls.primary_slot_count,
                    cls.secondary_vtable_count,
                    cls.ctor_count,
                    mi
                );
            }
            out.push('\n');
        }

        if let Some(ha) = &self.hook_audits {
            out.push_str("## Hook Safety Audit Tallies\n\n");
            let _ = writeln!(out, "- **Targets Audited:** {}", ha.audited_count);
            let _ = writeln!(
                out,
                "- **Unique vs Non-Unique Patterns:** {} unique, {} non-unique",
                ha.unique_signature_count, ha.non_unique_signature_count
            );
            let _ = writeln!(
                out,
                "- **Hazard Counts:** RIP-reloc={}, Branch-hazard={}, Prologue-split={}, Non-standard-ABI={}\n",
                ha.rip_reloc_affected_count,
                ha.branch_hazard_affected_count,
                ha.unwind_prolog_split_count,
                ha.non_standard_abi_count
            );
            out.push_str("### Verdicts\n\n");
            for (verdict, count) in &ha.verdict_counts {
                let _ = writeln!(out, "- `{verdict}`: {count}");
            }
            out.push_str("\n### Recommended Strategies\n\n");
            for (strat, count) in &ha.recommended_strategy_counts {
                let _ = writeln!(out, "- `{strat}`: {count}");
            }
            out.push('\n');
        }

        if let Some(rel) = &self.reloc {
            out.push_str("## Cross-Build Relocation Summary\n\n");
            let _ = writeln!(
                out,
                "- **Functions:** {} old -> {} new | Matched: {} (Wave 1: {}, Wave 2: {}, Wave 3: {})",
                rel.old_function_count,
                rel.new_function_count,
                rel.matched_count,
                rel.wave1_exact_count,
                rel.wave2_structural_count,
                rel.wave3_propagation_count
            );
            let _ = writeln!(
                out,
                "- **Status Tallies:** Code Changed={}, Inlined={}, Ambiguous={}, Unmatched Old={}, Unmatched New={}",
                rel.code_changed_count,
                rel.inlined_count,
                rel.ambiguous_count,
                rel.unmatched_old_count,
                rel.unmatched_new_count
            );
            let _ = writeln!(
                out,
                "- **Vtable Diffs:** {} tables (Shifted: {}, Inserted: {}, Removed: {}, TargetChanged: {})\n",
                rel.vtable_diff_count,
                rel.vtable_shifted_slot_count,
                rel.vtable_inserted_slot_count,
                rel.vtable_removed_slot_count,
                rel.vtable_target_changed_count
            );

            if !rel.vtable_slot_shifts.is_empty() {
                out.push_str(
                    "| Class | Table | Old Slot | New Slot | Delta | Status |\n| --- | --- | ---: | ---: | ---: | --- |\n",
                );
                for shift in &rel.vtable_slot_shifts {
                    let table_kind = if shift.is_primary {
                        "Primary".to_string()
                    } else {
                        match &shift.base_subobject {
                            Some(b) => format!("Secondary ({})", md_code_span(b)),
                            None => "Secondary".to_string(),
                        }
                    };
                    let old_s = shift
                        .old_slot_index
                        .map_or_else(|| "-".to_string(), |i| i.to_string());
                    let new_s = shift
                        .new_slot_index
                        .map_or_else(|| "-".to_string(), |i| i.to_string());
                    let delta_s = shift.slot_delta.map_or_else(
                        || "-".to_string(),
                        |d| {
                            if d > 0 {
                                format!("+{d}")
                            } else {
                                d.to_string()
                            }
                        },
                    );
                    let _ = writeln!(
                        out,
                        "| {} | {} | {} | {} | {} | `{}` |",
                        md_code_span(&shift.class_name),
                        table_kind,
                        old_s,
                        new_s,
                        delta_s,
                        shift.status
                    );
                }
                out.push('\n');
            }
        }

        if let Some(hp) = &self.hook_portfolio {
            out.push_str("## Hook Portfolio Re-Audit\n\n");
            let _ = writeln!(
                out,
                "- **Total Hooks:** {} | Safe={}, PrologueChanged={}, VtableSlotShifted={}, Inlined={}, Ambiguous={}, Unmatched={}, Unsafe={}\n",
                hp.total,
                hp.safe_count,
                hp.prologue_changed_count,
                hp.vtable_slot_shifted_count,
                hp.inlined_count,
                hp.ambiguous_count,
                hp.unmatched_count,
                hp.unsafe_count
            );
            if !hp.shifted_slots.is_empty() {
                for s in &hp.shifted_slots {
                    let sign = if s.slot_delta > 0 { "+" } else { "" };
                    let _ = writeln!(
                        out,
                        "- {} ({}): slot {} -> {} ({}{})",
                        md_code_span(&s.hook_name),
                        md_code_span(&s.class_name),
                        s.old_slot,
                        s.new_slot,
                        sign,
                        s.slot_delta
                    );
                }
                out.push('\n');
            }
        }

        if let Some(u) = &self.unwind {
            out.push_str("## Stack Unwind Summary\n\n");
            let _ = writeln!(
                out,
                "- **Frames Recovered:** {} | Stop Reason: `{}` | Graph Path Verified: {}",
                u.frame_count, u.stop_reason, u.graph_path_verified
            );
            let _ = writeln!(
                out,
                "- **Frame Edges:** {} verified, {} unmatched | Raw Stack Candidates: {} | Rejected Stale Pointers: {}",
                u.verified_edge_count,
                u.unmatched_edge_count,
                u.raw_stack_candidate_count,
                u.rejected_stale_pointer_count
            );
            for (method, count) in &u.method_counts {
                let _ = writeln!(out, "- Method `{method}`: {count}");
            }
            out.push('\n');
        }

        if let Some(mt) = &self.merged_trace {
            out.push_str("## Dynamic Trace Merge Summary\n\n");
            let _ = writeln!(
                out,
                "- **Total Edges:** {} | StaticDirect={}, StaticTail={}, StaticImport={}, StaticVtableOnly={}, StaticAndDynamic={}, DynamicOnly={}",
                mt.total_edge_count,
                mt.static_direct_count,
                mt.static_tail_count,
                mt.static_import_count,
                mt.static_vtable_only_count,
                mt.static_and_dynamic_count,
                mt.dynamic_only_count
            );
            let _ = writeln!(
                out,
                "- **Dynamic Hits:** {} | Resolved Indirect Sites: {} | Runtime-RTTI Edges: {}\n",
                mt.total_dynamic_hits,
                mt.resolved_indirect_site_count,
                mt.runtime_rtti_annotated_edge_count
            );
        }

        if let Some(av) = &self.addrlib_validation {
            out.push_str("## Address Library Validation Summary\n\n");
            let _ = writeln!(
                out,
                "- **Format:** `{}` | Version: `{}` | Valid: {}",
                av.format, av.game_version, av.is_valid
            );
            let _ = writeln!(
                out,
                "- **Entries:** {} | Errors: {}, Warnings: {}, Info: {}",
                av.total_entries, av.error_count, av.warning_count, av.info_count
            );
            for (kind, count) in &av.kind_counts {
                let _ = writeln!(out, "- `{kind}`: {count}");
            }
            out.push('\n');
        }

        if let Some(cr) = &self.contract_report {
            out.push_str("## Declarative Contract Verification Summary\n\n");
            let _ = writeln!(
                out,
                "- **Suite:** {} | Overall Passed: {}",
                md_code_span(&cr.manifest_name),
                cr.passed
            );
            let _ = writeln!(
                out,
                "- **Contracts:** {}/{} passed ({} failed) | **Checks:** {}/{} passed ({} failed)",
                cr.passed_contracts,
                cr.total_contracts,
                cr.failed_contracts,
                cr.passed_checks,
                cr.total_checks,
                cr.failed_checks
            );
            for (step, count) in &cr.refuse_step_counts {
                let _ = writeln!(out, "- `{step}`: {count}");
            }
            out.push('\n');
        }

        out
    }
}

/// Export a D-PIP-34 clean-room redacted JSON summary for `bundle`.
pub fn export_safe_summary_json(bundle: &CallMapBundle) -> String {
    let report = SafeSummaryReport::from_bundle(bundle);
    report
        .to_json_pretty()
        .unwrap_or_else(|_| "{}".to_string())
}

/// Export a D-PIP-34 clean-room redacted Markdown summary for `bundle`.
pub fn export_safe_summary_markdown(bundle: &CallMapBundle) -> String {
    SafeSummaryReport::from_bundle(bundle).to_markdown()
}

struct LeakRule {
    code: &'static str,
    regex: Regex,
}

fn leak_rules() -> &'static [LeakRule] {
    static RULES: OnceLock<Vec<LeakRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            LeakRule {
                code: "LEAK_HARD:module_offset",
                regex: Regex::new(
                    r"(?i)\.(?:exe|dll|sys|ocx|drv|so|dylib)\s*\+\s*(?:0x[0-9a-f]+|[0-9a-f]{4,})",
                )
                .expect("valid module_offset regex"),
            },
            LeakRule {
                code: "LEAK_HARD:hex_literal",
                // Catch standalone `0x...`, underscored `MyHook_0x1250`, and glued `MyHook0x1250`,
                // while leaving dimensions like `10x20` clean.
                regex: Regex::new(
                    r"(?i)(?:(?:^|[^0-9a-z])0x[0-9a-f]+|[a-z]0x[0-9a-f]{3,})(?:$|[^0-9a-z])",
                )
                .expect("valid hex_literal regex"),
            },
            LeakRule {
                code: "LEAK_HARD:win64_va",
                // Catch bare, zero-padded, or name-embedded Win64 image virtual addresses
                // (`14xxxxxxx`, `18xxxxxxx`, `7ffxxxxxxxxx`, e.g. `140001250`, `MyHook140001250`).
                // Case-sensitive so a trailing CamelCase word (`MyHook140001250Bar`) still matches.
                regex: Regex::new(
                    r"(?:^|[^0-9])0*(?:(?:14|18)[0-9a-fA-F]{7}|7[fF]{2}[0-9a-fA-F]{9})(?:$|[^0-9a-fA-F]|[A-F][a-z])",
                )
                .expect("valid win64_va regex"),
            },
            LeakRule {
                code: "LEAK_HARD:addr_label",
                regex: Regex::new(
                    r"(?i)\b(?:rva|va|image_?base)\s*[:=#]?\s*(?:0x)?[0-9a-f]{3,}\b",
                )
                .expect("valid addr_label regex"),
            },
            LeakRule {
                code: "LEAK_HARD:ghidra_type",
                regex: Regex::new(r"(?i)(?:^|[^0-9a-z])undefined(?:1|2|4|8|16)(?:$|[^0-9a-z])")
                    .expect("valid ghidra_type regex"),
            },
            LeakRule {
                code: "LEAK_HARD:ghidra_intrinsic",
                regex: Regex::new(
                    r"\b(?:CONCAT[1-9][0-9]*|SUB[1-9][0-9]*|ZEXT[1-9][0-9]*|SEXT[1-9][0-9]*|CARRY[1-9][0-9]*|SCARRY[1-9][0-9]*|SBORROW[1-9][0-9]*)\s*\(",
                )
                .expect("valid ghidra_intrinsic regex"),
            },
            LeakRule {
                code: "LEAK_HARD:ghidra_var",
                regex: Regex::new(
                    r"\b(?:param_[1-9][0-9]*|extraout_[A-Za-z0-9_]+|unaff_(?:R(?:AX|BX|CX|DX|SI|DI|BP|SP|8|9|1[0-5])|E(?:AX|BX|CX|DX|SI|DI|BP|SP)|XMM(?:1[0-5]|[0-9]))|in_(?:R(?:AX|BX|CX|DX|SI|DI|BP|SP|8|9|1[0-5])|E(?:AX|BX|CX|DX|SI|DI|BP|SP)|XMM(?:1[0-5]|[0-9])|CF|ZF|OF|SF)|(?:[bchilpqsu]|p[bchilpqsu]|pp[bchilpqsu])Var[1-9][0-9]*|a[a-z]Stack_[0-9a-fA-F]+|local_[0-9a-fA-F]{2,})\b",
                )
                .expect("valid ghidra_var regex"),
            },
            LeakRule {
                code: "LEAK_HARD:ghidra_ptr_cast",
                regex: Regex::new(
                    r"\*\s*\(\s*(?:undefined(?:1|2|4|8|16)?|u?longlong|u?int|u?short|byte|code)\s*\*+\s*\)",
                )
                .expect("valid ghidra_ptr_cast regex"),
            },
            LeakRule {
                code: "LEAK_HARD:glued_hook_offset",
                regex: Regex::new(
                    r"(?i)(?:^|[^0-9a-z])[a-z0-9]*(?:hook|detour|trampoline|callsite|thunk|stub|vtable|vtbl|func|addr|offset)[0-9]{5,}(?:$|[^0-9a-z])",
                )
                .expect("valid glued_hook_offset regex"),
            },
            LeakRule {
                code: "LEAK_HARD:asm_insn",
                regex: Regex::new(
                    r"(?i)\b(?:mov(?:zx|sx|sxd|aps|ups|dqa|dqu|ss|sd)?|lea|push|pop|sub|add|xor|and|or|shl|shr|sar|imul|cmp|test|jmp|je|jne|jg|jge|jl|jle|ja|jae|jb|jbe|jz|jnz|call|xchg|cmov[a-z]{1,2})\s+(?:(?:qword|dword|word|byte|xmmword)\s+ptr\s*\[|\[(?:rip|rsp|rbp|rax|rbx|rcx|rdx|rsi|rdi|r[89]|r1[0-5])\b|(?:rax|rbx|rcx|rdx|rsi|rdi|rsp|rbp|eax|ebx|ecx|edx|esi|edi|esp|ebp|r[89]d?|r1[0-5]d?|xmm(?:1[0-5]|[0-9]))\b)",
                )
                .expect("valid asm_insn regex"),
            },
            LeakRule {
                code: "LEAK_HARD:asm_mem_operand",
                regex: Regex::new(
                    r"(?i)(?:\b(?:qword|dword|word|byte|xmmword)\s+ptr\s*\[|\[(?:rip|rsp|rbp|rax|rbx|rcx|rdx|rsi|rdi|r[89]|r1[0-5])\s*[+\-])",
                )
                .expect("valid asm_mem_operand regex"),
            },
            LeakRule {
                code: "LEAK_WORD:re_tool",
                regex: Regex::new(
                    r"(?i)\b(?:decompil\w*|disassembl\w*|ghidra|ida(?:64|pro|free)?|hex-?rays|hexrays|x64dbg|ollydbg|radare2|binary\s*ninja|binja)\b",
                )
                .expect("valid re_tool regex"),
            },
            LeakRule {
                code: "LEAK_HARD:masm_hex",
                regex: Regex::new(r"\b0*[0-9][0-9a-fA-F]{3,}[hH]\b").expect("valid masm_hex regex"),
            },
            LeakRule {
                code: "LEAK_HARD:escaped_hex_bytes",
                regex: Regex::new(r"(?:\\x[0-9a-fA-F]{2}){3,}")
                    .expect("valid escaped_hex_bytes regex"),
            },
            LeakRule {
                code: "LEAK_HARD:att_reg",
                regex: Regex::new(
                    r"(?:^|[^0-9A-Za-z_])%(?:r(?:ax|bx|cx|dx|si|di|bp|sp|ip|8|9|1[0-5])|e(?:ax|bx|cx|dx|si|di|bp|sp))\b",
                )
                .expect("valid att_reg regex"),
            },
        ]
    })
}

fn ident_with_underscore_regex() -> &'static Regex {
    static IDENT_RE: OnceLock<Regex> = OnceLock::new();
    IDENT_RE.get_or_init(|| {
        Regex::new(r"[A-Za-z][A-Za-z0-9]*(?:_+[A-Za-z0-9]+)+")
            .expect("valid ident_with_underscore regex")
    })
}

fn check_underscored_hex_ident(ident: &str, hits: &mut Vec<String>) {
    const DISASM_AUTO_PREFIXES: &[&str] = &[
        "vftable", "xmmword", "nullsub", "qword", "dword", "stru", "vtbl", "word", "byte", "sub",
        "loc", "off", "unk", "fun", "fcn", "dat", "lab", "ptr", "ext",
    ];
    const HOOK_EXACT_PREFIXES: &[&str] = &[
        "hook",
        "patch",
        "detour",
        "trampoline",
        "fn",
        "func",
        "callsite",
        "thunk",
        "stub",
        "vtable",
        "vtbl",
        "sym",
        "addr",
        "offset",
        "rva",
        "va",
    ];
    const HOOK_COMPOUND_SUFFIXES: &[&str] = &[
        "hook",
        "detour",
        "trampoline",
        "callsite",
        "thunk",
        "stub",
        "vtable",
        "vtbl",
        "func",
        "addr",
        "offset",
    ];
    const HOOK_CAMEL_SUFFIXES: &[&str] = &["Patch", "Fn", "Sym", "Rva", "Va"];

    let parts: Vec<&str> = ident.split('_').filter(|s| !s.is_empty()).collect();
    for pair in parts.windows(2) {
        let prev = pair[0];
        let seg = pair[1];
        if prev.is_empty() || seg.len() < 3 || !seg.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let has_digit = seg.bytes().any(|b| b.is_ascii_digit());
        if !has_digit {
            // Pure-letter hex words like `detour_facade` are benign identifiers, not addresses.
            continue;
        }
        let has_hex_alpha = seg
            .bytes()
            .any(|b| matches!(b, b'a'..=b'f' | b'A'..=b'F'));
        let is_mixed_hex = has_digit && has_hex_alpha;
        let prev_low = prev.to_ascii_lowercase();

        if DISASM_AUTO_PREFIXES.contains(&prev_low.as_str()) {
            hits.push(format!("[LEAK_HARD:auto_symbol] matched \"{prev}_{seg}\""));
            continue;
        }

        let is_hook_label = HOOK_EXACT_PREFIXES.contains(&prev_low.as_str())
            || HOOK_COMPOUND_SUFFIXES
                .iter()
                .any(|s| prev_low.ends_with(s))
            || HOOK_CAMEL_SUFFIXES.iter().any(|s| prev.ends_with(s));
        if is_hook_label && (seg.len() >= 5 || (seg.len() >= 4 && is_mixed_hex)) {
            hits.push(format!("[LEAK_HARD:auto_symbol] matched \"{prev}_{seg}\""));
            continue;
        }

        if seg.len() >= 6 && is_mixed_hex {
            hits.push(format!(
                "[LEAK_HARD:embedded_hex_addr] matched \"{prev}_{seg}\""
            ));
        }
    }
}

fn byte_pattern_regex() -> &'static Regex {
    static PAT_RE: OnceLock<Regex> = OnceLock::new();
    PAT_RE.get_or_init(|| {
        Regex::new(
            r"(?:^|[^0-9A-Za-z_])((?:[0-9A-Fa-f]{2}|\?\??)(?:\s+(?:[0-9A-Fa-f]{2}|\?\??)){3,})(?:$|[^0-9A-Za-z_])",
        )
        .expect("valid byte_pattern regex")
    })
}

fn looks_like_byte_signature(seq: &str) -> bool {
    let tokens: Vec<&str> = seq.split_whitespace().collect();
    if tokens.len() < 4 {
        return false;
    }
    let mut hex_count = 0usize;
    let mut has_wildcard = false;
    let mut has_digit = false;
    let mut all_upper_hex = true;
    let mut repeated_pad_count = 0usize;

    for &tok in &tokens {
        if tok == "?" || tok == "??" {
            has_wildcard = true;
        } else if tok.len() == 2 && tok.bytes().all(|b| b.is_ascii_hexdigit()) {
            hex_count += 1;
            if tok.bytes().any(|b| b.is_ascii_digit()) {
                has_digit = true;
            }
            if tok.bytes().any(|b| b.is_ascii_lowercase()) {
                all_upper_hex = false;
            }
            if matches!(
                tok.to_ascii_lowercase().as_str(),
                "cc" | "ff" | "ee" | "dd" | "aa" | "bb"
            ) {
                repeated_pad_count += 1;
            }
        } else {
            return false;
        }
    }

    if hex_count == 0 {
        return false;
    }
    if has_wildcard {
        // E.g. "E9 ? ? ? ?" or "48 8D 05 ? ? ? ?"
        return has_digit || hex_count >= 2 || all_upper_hex;
    }
    has_digit || all_upper_hex || repeated_pad_count >= 3
}

/// Audit `text` against zero-address clean-room (D-PIP-34) redaction rules (`LEAK_HARD`
/// addresses, module+offset expressions, raw byte signatures, x86/x64 assembly operands, and
/// `LEAK_WORD` reverse-engineering tool terms).
///
/// Returns an empty `Vec` iff zero leaks are detected.
pub fn check_clean_room_leaks(text: &str) -> Vec<String> {
    let mut hits = Vec::new();
    for rule in leak_rules() {
        for mat in rule.regex.find_iter(text) {
            hits.push(format!("[{}] matched {:?}", rule.code, mat.as_str()));
        }
    }
    for mat in ident_with_underscore_regex().find_iter(text) {
        check_underscored_hex_ident(mat.as_str(), &mut hits);
    }
    for cap in byte_pattern_regex().captures_iter(text) {
        if let Some(m) = cap.get(1) {
            if looks_like_byte_signature(m.as_str()) {
                hits.push(format!("[LEAK_HARD:byte_signature] matched {:?}", m.as_str()));
            }
        }
    }
    hits
}

#[cfg(test)]
mod ghidra_leak_tests {
    use super::check_clean_room_leaks;

    #[test]
    fn blocks_ghidra_c_pseudocode_idioms() {
        let samples = [
            "val = CONCAT44(hi, lo);",
            "lo = SUB84(x, 0);",
            "wide = ZEXT48(a);",
            "signed_val = SEXT48(a);",
            "cf = CARRY4(a, b);",
            "sc = SCARRY4(a, b);",
            "sb = SBORROW4(a, b);",
            "return param_1 + 1;",
            "uVar3 = uVar3 + 1;",
            "pcVar2 = get_name();",
            "local_48 = 0;",
            "auStack_38 = buf;",
            "extraout_RAX = 1;",
            "in_RCX = arg;",
            "saved = unaff_RBX;",
            "x = *(undefined8 *)(ptr + 8);",
            "fn = *(code **)(vtbl);",
            "val = *(ulonglong *)(base);",
        ];
        for sample in samples {
            let hits = check_clean_room_leaks(sample);
            assert!(
                !hits.is_empty(),
                "expected Ghidra-C leak detection on {sample:?}, got 0 hits"
            );
        }
    }

    #[test]
    fn allows_benign_cpp_and_english_terms() {
        let clean = [
            "param_count is validated before updating local_cache.",
            "Task is in_flight and in_progress; subtotal matches expected total.",
            "Class Avatar1 uses std::uint64_t fields for health.",
            "Carry flag description without intrinsic syntax.",
        ];
        for sample in clean {
            let hits = check_clean_room_leaks(sample);
            assert!(
                hits.is_empty(),
                "unexpected false positive on {sample:?}: {hits:?}"
            );
        }
    }
}
