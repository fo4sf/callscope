//! Cross-build hook portfolio re-auditor comparing old vs. relocated [`hookaudit::HookAuditReport`]
//! and [`VtableDiff`] results to produce actionable [`HookRelocVerdict`] classifications.

use graph::CallGraph;
use hookaudit::{audit_function, DetourAudit, HookAuditReport, StrategyKind, Verdict};
use pe64::Pe64;
use rtti::RttiIndex;
use serde::{Deserialize, Serialize};

use crate::matcher::{MatchWave, RelocReport, RelocStatus};
use crate::vtable::{VtableDiff, VtableSlotDiff, VtableSlotStatus};

/// Single hook specification in an existing mod/tool portfolio to re-audit on a new build.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HookSpec {
    /// Human-readable hook identifier (e.g. `"hook_clean_frame"`, `"LeafDerived::compute"`).
    pub name: String,
    /// Target RVA in the old binary (function entry, virtual target, or IAT slot).
    pub old_rva: u32,
    /// Explicit hook mechanism used by this hook, or `None` to adopt the old build's recommended strategy.
    pub strategy: Option<StrategyKind>,
    /// Optional expected RTTI class name (demangled or mangled) when hooking via vtable slot.
    pub expected_vtable_class: Option<String>,
    /// Optional expected 0-based virtual slot index in `expected_vtable_class` on the old build.
    pub expected_slot_index: Option<usize>,
}

/// Actionable cross-build relocation safety verdict for one [`HookSpec`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HookRelocVerdict {
    /// Target relocated cleanly, strategy remains valid, and prologue/vtable slot are compatible.
    Safe,
    /// Target relocated, but inline detour prologue, stolen bytes, RIP relocations, or `.xdata`
    /// unwind codes changed or degraded on the new build.
    PrologueChanged,
    /// Virtual target relocated, but its RTTI vtable slot shifted from `old_slot` to `new_slot`.
    VtableSlotShifted {
        class_name: String,
        old_slot: usize,
        new_slot: usize,
    },
    /// Target no longer exists as a standalone function because it was inlined into caller(s).
    InlinedIntoCallers { callers_in_new: Vec<u32> },
    /// Target could not be uniquely resolved (e.g. callerless ICF twins).
    Ambiguous { candidates: Vec<u32> },
    /// Target had no confident match in the new build.
    Unmatched,
    /// Target relocated, but the hook strategy is unsafe or inapplicable on the new build.
    UnsafeOnNewBuild { reason: String },
}

/// Structured comparison of 5B and 14B inline detour prologues between old and new builds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrologueDiff {
    pub old_verdict_5b: Option<Verdict>,
    pub new_verdict_5b: Option<Verdict>,
    pub old_verdict_14b: Option<Verdict>,
    pub new_verdict_14b: Option<Verdict>,
    pub old_prolog_size: u8,
    pub new_prolog_size: u8,
    pub old_stack_alloc_bytes: u64,
    pub new_stack_alloc_bytes: u64,
    pub old_steal_len_5b: usize,
    pub new_steal_len_5b: usize,
    pub old_steal_len_14b: usize,
    pub new_steal_len_14b: usize,
    pub old_reloc_count_5b: usize,
    pub new_reloc_count_5b: usize,
    pub old_reloc_count_14b: usize,
    pub new_reloc_count_14b: usize,
    pub unwind_codes_changed: bool,
    pub masked_stolen_bytes_5b_changed: bool,
    pub masked_stolen_bytes_14b_changed: bool,
    pub reloc_layout_5b_changed: bool,
    pub reloc_layout_14b_changed: bool,
    pub changes: Vec<String>,
}

impl PrologueDiff {
    /// True if any prologue aspect affecting the 5-byte inline detour changed.
    pub fn changed_5b(&self) -> bool {
        self.old_verdict_5b != self.new_verdict_5b
            || self.old_steal_len_5b != self.new_steal_len_5b
            || self.masked_stolen_bytes_5b_changed
            || self.reloc_layout_5b_changed
            || self.old_prolog_size != self.new_prolog_size
            || self.old_stack_alloc_bytes != self.new_stack_alloc_bytes
            || self.unwind_codes_changed
    }

    /// True if any prologue aspect affecting the 14-byte inline detour changed.
    pub fn changed_14b(&self) -> bool {
        self.old_verdict_14b != self.new_verdict_14b
            || self.old_steal_len_14b != self.new_steal_len_14b
            || self.masked_stolen_bytes_14b_changed
            || self.reloc_layout_14b_changed
            || self.old_prolog_size != self.new_prolog_size
            || self.old_stack_alloc_bytes != self.new_stack_alloc_bytes
            || self.unwind_codes_changed
    }

    /// True if either the 5B or 14B detour window changed.
    pub fn any_changed(&self) -> bool {
        self.changed_5b() || self.changed_14b()
    }
}

/// Record of one RTTI vtable slot shift affecting a hook target.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VtableShiftNotice {
    pub class_name: String,
    pub subobject_offset: u32,
    pub old_slot: usize,
    pub new_slot: usize,
    pub old_vtable_rva: u32,
    pub new_vtable_rva: u32,
}

/// Re-audit result for a single [`HookSpec`] in [`HookPortfolioReport`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HookRelocEntry {
    pub name: String,
    pub old_rva: u32,
    pub new_rva: Option<u32>,
    pub requested_strategy: Option<StrategyKind>,
    pub effective_strategy: Option<StrategyKind>,
    pub verdict: HookRelocVerdict,
    pub match_wave: Option<MatchWave>,
    pub match_confidence: f64,
    pub old_audit: Option<HookAuditReport>,
    pub new_audit: Option<HookAuditReport>,
    pub prologue_diff: Option<PrologueDiff>,
    pub vtable_shifts: Vec<VtableShiftNotice>,
    pub reasons: Vec<String>,
}

/// Aggregate verdict counters for a [`HookPortfolioReport`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HookPortfolioSummary {
    pub total: usize,
    pub safe_count: usize,
    pub prologue_changed_count: usize,
    pub vtable_slot_shifted_count: usize,
    pub inlined_count: usize,
    pub ambiguous_count: usize,
    pub unmatched_count: usize,
    pub unsafe_count: usize,
}

/// Complete cross-build hook portfolio re-audit report returned by [`relocate_hooks`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HookPortfolioReport {
    pub entries: Vec<HookRelocEntry>,
    pub summary: HookPortfolioSummary,
}

impl HookPortfolioReport {
    /// Look up a re-audited hook entry by `HookSpec::name`.
    pub fn entry(&self, name: &str) -> Option<&HookRelocEntry> {
        self.entries.iter().find(|e| e.name == name)
    }

    /// Look up a re-audited hook entry by `HookSpec::old_rva`.
    pub fn entry_by_old_rva(&self, old_rva: u32) -> Option<&HookRelocEntry> {
        self.entries.iter().find(|e| e.old_rva == old_rva)
    }

    /// Serialize to compact JSON.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    /// Serialize to pretty-printed JSON.
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Deserialize from JSON.
    pub fn from_json(s: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(s)
    }
}

/// Compact pre-computed old-build audit context for one [`HookSpec`].
///
/// Computing these records before dropping the old [`Pe64`] and [`CallGraph`] lets staged
/// low-RAM relocation release the old binary completely before opening the new binary while
/// producing an identical [`HookPortfolioReport`].
#[derive(Debug, Clone)]
pub struct PrecomputedOldHook {
    pub old_audit: HookAuditReport,
    pub old_import: Option<pe64::ImportEntry>,
    pub owner_primary_rva: Option<u32>,
}

/// Pre-audit a hook portfolio against the old binary so `old_pe` and `old_graph` can be
/// dropped before loading the new binary in low-RAM mode.
pub fn precompute_old_hooks(
    old_pe: &Pe64,
    old_graph: &CallGraph,
    old_rtti: &RttiIndex,
    portfolio: &[HookSpec],
) -> Vec<PrecomputedOldHook> {
    portfolio
        .iter()
        .map(|spec| PrecomputedOldHook {
            old_audit: audit_function(old_pe, old_graph, old_rtti, spec.old_rva),
            old_import: old_pe.import_at_iat(spec.old_rva).cloned(),
            owner_primary_rva: old_graph
                .func_containing(spec.old_rva)
                .map(|f| f.primary_rva),
        })
        .collect()
}

/// Re-audit an existing hook portfolio across builds using `reloc_report` and `hookaudit::audit_function`.
#[allow(clippy::too_many_arguments)]
pub fn relocate_hooks(
    old_pe: &Pe64,
    old_graph: &CallGraph,
    old_rtti: &RttiIndex,
    new_pe: &Pe64,
    new_graph: &CallGraph,
    new_rtti: &RttiIndex,
    reloc_report: &RelocReport,
    portfolio: &[HookSpec],
) -> HookPortfolioReport {
    let precomputed = precompute_old_hooks(old_pe, old_graph, old_rtti, portfolio);
    relocate_hooks_with_precomputed_old(
        old_rtti,
        &precomputed,
        new_pe,
        new_graph,
        new_rtti,
        reloc_report,
        portfolio,
    )
}

/// Re-audit an existing hook portfolio using pre-computed old-build hook audits (staged low-RAM path).
#[allow(clippy::too_many_arguments)]
pub fn relocate_hooks_with_precomputed_old(
    old_rtti: &RttiIndex,
    precomputed_old: &[PrecomputedOldHook],
    new_pe: &Pe64,
    new_graph: &CallGraph,
    new_rtti: &RttiIndex,
    reloc_report: &RelocReport,
    portfolio: &[HookSpec],
) -> HookPortfolioReport {
    let mut entries = Vec::with_capacity(portfolio.len());
    let mut summary = HookPortfolioSummary {
        total: portfolio.len(),
        ..HookPortfolioSummary::default()
    };

    for (spec, old_ctx) in portfolio.iter().zip(precomputed_old.iter()) {
        let entry = relocate_single_hook(
            old_rtti,
            old_ctx.clone(),
            new_pe,
            new_graph,
            new_rtti,
            reloc_report,
            spec,
        );
        match entry.verdict {
            HookRelocVerdict::Safe => summary.safe_count += 1,
            HookRelocVerdict::PrologueChanged => summary.prologue_changed_count += 1,
            HookRelocVerdict::VtableSlotShifted { .. } => summary.vtable_slot_shifted_count += 1,
            HookRelocVerdict::InlinedIntoCallers { .. } => summary.inlined_count += 1,
            HookRelocVerdict::Ambiguous { .. } => summary.ambiguous_count += 1,
            HookRelocVerdict::Unmatched => summary.unmatched_count += 1,
            HookRelocVerdict::UnsafeOnNewBuild { .. } => summary.unsafe_count += 1,
        }
        entries.push(entry);
    }

    HookPortfolioReport { entries, summary }
}

#[allow(clippy::too_many_arguments)]
fn relocate_single_hook(
    old_rtti: &RttiIndex,
    old_ctx: PrecomputedOldHook,
    new_pe: &Pe64,
    new_graph: &CallGraph,
    new_rtti: &RttiIndex,
    reloc_report: &RelocReport,
    spec: &HookSpec,
) -> HookRelocEntry {
    let old_audit = old_ctx.old_audit;
    let effective_strategy = spec.strategy.or(old_audit.recommended_strategy);

    // Special case: direct PE IAT slot target (`spec.old_rva` is in `.idata`/`.rdata` IAT).
    if let Some(ref old_imp) = old_ctx.old_import {
        return relocate_iat_hook(
            old_imp,
            old_audit,
            new_pe,
            new_graph,
            new_rtti,
            spec,
            effective_strategy,
        );
    }

    // Look up the target (or its owning function if mid-function) in `reloc_report`.
    let (fmatch, mid_offset) = if let Some(m) = reloc_report.match_for_old(spec.old_rva) {
        (Some(m), 0u32)
    } else if let Some(owner_primary) = old_ctx.owner_primary_rva {
        (
            reloc_report.match_for_old(owner_primary),
            spec.old_rva.saturating_sub(owner_primary),
        )
    } else {
        (None, 0u32)
    };

    let Some(fmatch) = fmatch else {
        return HookRelocEntry {
            name: spec.name.clone(),
            old_rva: spec.old_rva,
            new_rva: None,
            requested_strategy: spec.strategy,
            effective_strategy,
            verdict: HookRelocVerdict::Unmatched,
            match_wave: None,
            match_confidence: 0.0,
            old_audit: Some(old_audit),
            new_audit: None,
            prologue_diff: None,
            vtable_shifts: Vec::new(),
            reasons: vec![format!(
                "old RVA 0x{:x} was not present in relocation report",
                spec.old_rva
            )],
        };
    };

    // Handle non-matched relocation outcomes (`InlinedIntoCallers`, `Ambiguous`, `Unmatched`).
    let (new_primary_rva, match_wave) = match &fmatch.status {
        RelocStatus::Matched { new_rva, wave, .. } => (*new_rva, Some(*wave)),
        RelocStatus::InlinedIntoCallers { callers_in_new } => {
            let mut reasons = fmatch.evidence.clone();
            if reasons.is_empty() {
                reasons.push(format!(
                    "function 0x{:x} was inlined into caller(s)",
                    spec.old_rva
                ));
            }
            return HookRelocEntry {
                name: spec.name.clone(),
                old_rva: spec.old_rva,
                new_rva: None,
                requested_strategy: spec.strategy,
                effective_strategy,
                verdict: HookRelocVerdict::InlinedIntoCallers {
                    callers_in_new: callers_in_new.clone(),
                },
                match_wave: None,
                match_confidence: fmatch.confidence,
                old_audit: Some(old_audit),
                new_audit: None,
                prologue_diff: None,
                vtable_shifts: Vec::new(),
                reasons,
            };
        }
        RelocStatus::Ambiguous { candidates } => {
            let cand_rvas: Vec<u32> = candidates.iter().map(|c| c.new_rva).collect();
            return HookRelocEntry {
                name: spec.name.clone(),
                old_rva: spec.old_rva,
                new_rva: None,
                requested_strategy: spec.strategy,
                effective_strategy,
                verdict: HookRelocVerdict::Ambiguous {
                    candidates: cand_rvas,
                },
                match_wave: None,
                match_confidence: fmatch.confidence,
                old_audit: Some(old_audit),
                new_audit: None,
                prologue_diff: None,
                vtable_shifts: Vec::new(),
                reasons: fmatch.evidence.clone(),
            };
        }
        RelocStatus::Unmatched => {
            return HookRelocEntry {
                name: spec.name.clone(),
                old_rva: spec.old_rva,
                new_rva: None,
                requested_strategy: spec.strategy,
                effective_strategy,
                verdict: HookRelocVerdict::Unmatched,
                match_wave: None,
                match_confidence: 0.0,
                old_audit: Some(old_audit),
                new_audit: None,
                prologue_diff: None,
                vtable_shifts: Vec::new(),
                reasons: vec![format!(
                    "old function 0x{:x} has no match in new build",
                    spec.old_rva
                )],
            };
        }
    };

    let new_target_rva = new_primary_rva.saturating_add(mid_offset);
    let new_audit = audit_function(new_pe, new_graph, new_rtti, new_target_rva);
    let prologue_diff = compute_prologue_diff(&old_audit, &new_audit);

    // Inspect RTTI vtable diffs affecting `spec`.
    let (vtable_shifts, removed_slot_reason, target_changed_reason) =
        collect_vtable_notices(spec, old_rtti, &reloc_report.vtable_diffs);

    let mut reasons = Vec::new();
    let vtable_sensitive = effective_strategy == Some(StrategyKind::VtableSwap)
        || spec.expected_vtable_class.is_some()
        || spec.expected_slot_index.is_some();

    // 1. Check removed vtable slot (when targeting via vtable).
    if vtable_sensitive {
        if let Some(ref rem_reason) = removed_slot_reason {
            reasons.push(rem_reason.clone());
            return HookRelocEntry {
                name: spec.name.clone(),
                old_rva: spec.old_rva,
                new_rva: Some(new_target_rva),
                requested_strategy: spec.strategy,
                effective_strategy,
                verdict: HookRelocVerdict::UnsafeOnNewBuild {
                    reason: rem_reason.clone(),
                },
                match_wave,
                match_confidence: fmatch.confidence,
                old_audit: Some(old_audit),
                new_audit: Some(new_audit),
                prologue_diff: Some(prologue_diff),
                vtable_shifts,
                reasons,
            };
        }
    }

    // 2. Check vtable slot shift (`VtableSlotShifted`).
    if vtable_sensitive && !vtable_shifts.is_empty() {
        let primary_shift = &vtable_shifts[0];
        for sh in &vtable_shifts {
            reasons.push(format!(
                "vtable {}[+0x{:x}] slot shifted {} -> {} (0x{:x} -> 0x{:x})",
                sh.class_name,
                sh.subobject_offset,
                sh.old_slot,
                sh.new_slot,
                sh.old_vtable_rva,
                sh.new_vtable_rva
            ));
        }
        return HookRelocEntry {
            name: spec.name.clone(),
            old_rva: spec.old_rva,
            new_rva: Some(new_target_rva),
            requested_strategy: spec.strategy,
            effective_strategy,
            verdict: HookRelocVerdict::VtableSlotShifted {
                class_name: primary_shift.class_name.clone(),
                old_slot: primary_shift.old_slot,
                new_slot: primary_shift.new_slot,
            },
            match_wave,
            match_confidence: fmatch.confidence,
            old_audit: Some(old_audit),
            new_audit: Some(new_audit),
            prologue_diff: Some(prologue_diff),
            vtable_shifts,
            reasons,
        };
    }

    if vtable_sensitive {
        if let Some(ref tc_reason) = target_changed_reason {
            reasons.push(tc_reason.clone());
            return HookRelocEntry {
                name: spec.name.clone(),
                old_rva: spec.old_rva,
                new_rva: Some(new_target_rva),
                requested_strategy: spec.strategy,
                effective_strategy,
                verdict: HookRelocVerdict::UnsafeOnNewBuild {
                    reason: tc_reason.clone(),
                },
                match_wave,
                match_confidence: fmatch.confidence,
                old_audit: Some(old_audit),
                new_audit: Some(new_audit),
                prologue_diff: Some(prologue_diff),
                vtable_shifts,
                reasons,
            };
        }
    }

    // 3. Check whether the chosen/effective strategy is Unsafe or NotApplicable on the new build.
    if let Some(strat) = effective_strategy {
        if let Some(new_strat) = new_audit.strategy(strat) {
            if !new_strat.verdict.is_usable() {
                let reason = format!(
                    "{strat:?} is {:?} on new build: {}",
                    new_strat.verdict, new_strat.summary
                );
                reasons.push(reason.clone());
                return HookRelocEntry {
                    name: spec.name.clone(),
                    old_rva: spec.old_rva,
                    new_rva: Some(new_target_rva),
                    requested_strategy: spec.strategy,
                    effective_strategy,
                    verdict: HookRelocVerdict::UnsafeOnNewBuild { reason },
                    match_wave,
                    match_confidence: fmatch.confidence,
                    old_audit: Some(old_audit),
                    new_audit: Some(new_audit),
                    prologue_diff: Some(prologue_diff),
                    vtable_shifts,
                    reasons,
                };
            }
        }
    } else if !new_audit.overall_verdict.is_usable() {
        let reason = format!(
            "no usable hook strategy on new build (overall verdict: {:?})",
            new_audit.overall_verdict
        );
        reasons.push(reason.clone());
        return HookRelocEntry {
            name: spec.name.clone(),
            old_rva: spec.old_rva,
            new_rva: Some(new_target_rva),
            requested_strategy: spec.strategy,
            effective_strategy,
            verdict: HookRelocVerdict::UnsafeOnNewBuild { reason },
            match_wave,
            match_confidence: fmatch.confidence,
            old_audit: Some(old_audit),
            new_audit: Some(new_audit),
            prologue_diff: Some(prologue_diff),
            vtable_shifts,
            reasons,
        };
    }

    // 4. Check inline detour prologue changes (`PrologueChanged`).
    let prologue_changed = match (spec.strategy, effective_strategy) {
        (Some(StrategyKind::InlineDetour5B), _) => prologue_diff.changed_5b(),
        (Some(StrategyKind::InlineDetour14B), _) => prologue_diff.changed_14b(),
        (None, Some(StrategyKind::InlineDetour5B | StrategyKind::InlineDetour14B)) => {
            prologue_diff.any_changed()
        }
        _ => false,
    };

    if prologue_changed {
        reasons.extend(prologue_diff.changes.iter().cloned());
        return HookRelocEntry {
            name: spec.name.clone(),
            old_rva: spec.old_rva,
            new_rva: Some(new_target_rva),
            requested_strategy: spec.strategy,
            effective_strategy,
            verdict: HookRelocVerdict::PrologueChanged,
            match_wave,
            match_confidence: fmatch.confidence,
            old_audit: Some(old_audit),
            new_audit: Some(new_audit),
            prologue_diff: Some(prologue_diff),
            vtable_shifts,
            reasons,
        };
    }

    // 5. All checks passed -> Safe!
    reasons.push(format!(
        "relocated 0x{:x} -> 0x{:x} cleanly ({:?})",
        spec.old_rva, new_target_rva, effective_strategy
    ));
    HookRelocEntry {
        name: spec.name.clone(),
        old_rva: spec.old_rva,
        new_rva: Some(new_target_rva),
        requested_strategy: spec.strategy,
        effective_strategy,
        verdict: HookRelocVerdict::Safe,
        match_wave,
        match_confidence: fmatch.confidence,
        old_audit: Some(old_audit),
        new_audit: Some(new_audit),
        prologue_diff: Some(prologue_diff),
        vtable_shifts,
        reasons,
    }
}

/// Handle a [`HookSpec`] pointing directly at a PE Import Address Table slot.
fn relocate_iat_hook(
    old_imp: &pe64::ImportEntry,
    old_audit: HookAuditReport,
    new_pe: &Pe64,
    new_graph: &CallGraph,
    new_rtti: &RttiIndex,
    spec: &HookSpec,
    effective_strategy: Option<StrategyKind>,
) -> HookRelocEntry {
    let matched_imp = new_pe.imports.iter().find(|ni| {
        ni.dll.eq_ignore_ascii_case(&old_imp.dll)
            && ni.name == old_imp.name
            && ni.ordinal == old_imp.ordinal
    });

    let Some(new_imp) = matched_imp else {
        return HookRelocEntry {
            name: spec.name.clone(),
            old_rva: spec.old_rva,
            new_rva: None,
            requested_strategy: spec.strategy,
            effective_strategy,
            verdict: HookRelocVerdict::Unmatched,
            match_wave: None,
            match_confidence: 0.0,
            old_audit: Some(old_audit),
            new_audit: None,
            prologue_diff: None,
            vtable_shifts: Vec::new(),
            reasons: vec![format!(
                "IAT import `{}` not found in new build",
                old_imp.display_name()
            )],
        };
    };

    let new_audit = audit_function(new_pe, new_graph, new_rtti, new_imp.iat_rva);
    let verdict = match new_audit.strategy(StrategyKind::IatHook) {
        Some(s) if s.verdict.is_usable() => HookRelocVerdict::Safe,
        Some(s) => HookRelocVerdict::UnsafeOnNewBuild {
            reason: format!("IatHook is {:?}: {}", s.verdict, s.summary),
        },
        None => HookRelocVerdict::UnsafeOnNewBuild {
            reason: "IatHook assessment unavailable on new build".to_string(),
        },
    };

    HookRelocEntry {
        name: spec.name.clone(),
        old_rva: spec.old_rva,
        new_rva: Some(new_imp.iat_rva),
        requested_strategy: spec.strategy,
        effective_strategy: Some(StrategyKind::IatHook),
        verdict,
        match_wave: Some(MatchWave::ExactAnchor),
        match_confidence: 1.0,
        old_audit: Some(old_audit),
        new_audit: Some(new_audit),
        prologue_diff: None,
        vtable_shifts: Vec::new(),
        reasons: vec![format!(
            "IAT slot `{}` relocated 0x{:x} -> 0x{:x}",
            old_imp.display_name(),
            spec.old_rva,
            new_imp.iat_rva
        )],
    }
}

/// Collect sorted RTTI vtable shift notices (plus any slot removal / target-change reasons)
/// matching `spec`.
fn collect_vtable_notices(
    spec: &HookSpec,
    old_rtti: &RttiIndex,
    vtable_diffs: &[VtableDiff],
) -> (Vec<VtableShiftNotice>, Option<String>, Option<String>) {
    let mut shifts: Vec<(usize, VtableShiftNotice)> = Vec::new();
    let mut removed_reason: Option<String> = None;
    let mut target_changed_reason: Option<String> = None;

    for vd in vtable_diffs {
        if let Some(ref exp_cls) = spec.expected_vtable_class {
            if vd.class_name != *exp_cls && vd.mangled_class_name != *exp_cls {
                continue;
            }
        }

        let base_depth = old_rtti
            .class_by_name(&vd.mangled_class_name)
            .map_or(usize::MAX, |c| c.bases.len());

        for s in &vd.slots {
            if !slot_matches_spec(s, spec) {
                continue;
            }
            match s.status {
                VtableSlotStatus::SlotShifted {
                    old_index,
                    new_index,
                } => {
                    shifts.push((
                        base_depth,
                        VtableShiftNotice {
                            class_name: vd.class_name.clone(),
                            subobject_offset: vd.subobject_offset,
                            old_slot: old_index,
                            new_slot: new_index,
                            old_vtable_rva: vd.old_vtable_rva,
                            new_vtable_rva: vd.new_vtable_rva,
                        },
                    ));
                }
                VtableSlotStatus::Removed => {
                    if removed_reason.is_none() {
                        removed_reason = Some(format!(
                            "vtable {}[+0x{:x}] slot {} was removed in new build",
                            vd.class_name,
                            vd.subobject_offset,
                            s.old_index.unwrap_or(0)
                        ));
                    }
                }
                VtableSlotStatus::TargetChanged => {
                    if spec.expected_vtable_class.is_some()
                        && spec.expected_slot_index.is_some()
                        && target_changed_reason.is_none()
                    {
                        target_changed_reason = Some(format!(
                            "vtable {}[+0x{:x}] slot {} target changed in new build",
                            vd.class_name,
                            vd.subobject_offset,
                            s.old_index.unwrap_or(0)
                        ));
                    }
                }
                VtableSlotStatus::Unchanged | VtableSlotStatus::Inserted => {}
            }
        }
    }

    // Prioritize primary vtables (`subobject_offset == 0`), then base-most defining class,
    // then alphabetical class name.
    shifts.sort_by(|a, b| {
        a.1.subobject_offset
            .cmp(&b.1.subobject_offset)
            .then_with(|| a.0.cmp(&b.0))
            .then_with(|| a.1.class_name.cmp(&b.1.class_name))
            .then_with(|| a.1.old_slot.cmp(&b.1.old_slot))
    });

    let ordered_shifts = shifts.into_iter().map(|(_, n)| n).collect();
    (ordered_shifts, removed_reason, target_changed_reason)
}

fn slot_matches_spec(slot: &VtableSlotDiff, spec: &HookSpec) -> bool {
    let matches_rva = slot.old_func_rva == Some(spec.old_rva)
        || slot.old_resolved_target_rva == Some(spec.old_rva);
    match spec.expected_slot_index {
        Some(exp_idx) => {
            if slot.old_index != Some(exp_idx) {
                return false;
            }
            // If expected_vtable_class is also specified, match by exact slot index (even if caller
            // passed primary target or thunk RVA); otherwise require RVA match too.
            spec.expected_vtable_class.is_some() || matches_rva
        }
        None => matches_rva,
    }
}

/// Mask out RIP-relative displacements / relative branch immediates inside `detour.stolen_bytes`
/// so relocated-but-identical prologues compare equal across shifted image addresses.
fn mask_detour_stolen_bytes(detour: &DetourAudit) -> Vec<u8> {
    let mut bytes = detour.stolen_bytes.clone();
    for patch in &detour.reloc_patches {
        let start = patch.offset.saturating_add(patch.disp_offset);
        let end = start.saturating_add(patch.disp_size).min(bytes.len());
        for b in &mut bytes[start..end] {
            *b = 0;
        }
    }
    bytes
}

/// Structural relocation layout signature of a [`DetourAudit`] (independent of shifted target RVAs).
fn reloc_layout_sig(
    detour: &DetourAudit,
) -> Vec<(usize, usize, hookaudit::RelocKind, hookaudit::RelocComplexity)> {
    detour
        .reloc_patches
        .iter()
        .map(|p| (p.offset, p.insn_len, p.kind, p.complexity))
        .collect()
}

/// Compare old vs. new [`HookAuditReport`] inline detour prologues (`5B` and `14B`) and `.xdata` unwind codes.
fn compute_prologue_diff(old_audit: &HookAuditReport, new_audit: &HookAuditReport) -> PrologueDiff {
    let o5 = old_audit.detour_5b.as_ref();
    let n5 = new_audit.detour_5b.as_ref();
    let o14 = old_audit.detour_14b.as_ref();
    let n14 = new_audit.detour_14b.as_ref();

    let old_prolog_size = o5.or(o14).map_or(0, |d| d.unwind.prolog_size);
    let new_prolog_size = n5.or(n14).map_or(0, |d| d.unwind.prolog_size);
    let old_stack_alloc_bytes = o5.or(o14).map_or(0, |d| d.unwind.stack_alloc_bytes);
    let new_stack_alloc_bytes = n5.or(n14).map_or(0, |d| d.unwind.stack_alloc_bytes);

    let old_steal_len_5b = o5.map_or(0, |d| d.steal_len);
    let new_steal_len_5b = n5.map_or(0, |d| d.steal_len);
    let old_steal_len_14b = o14.map_or(0, |d| d.steal_len);
    let new_steal_len_14b = n14.map_or(0, |d| d.steal_len);

    let old_reloc_count_5b = o5.map_or(0, |d| d.reloc_patches.len());
    let new_reloc_count_5b = n5.map_or(0, |d| d.reloc_patches.len());
    let old_reloc_count_14b = o14.map_or(0, |d| d.reloc_patches.len());
    let new_reloc_count_14b = n14.map_or(0, |d| d.reloc_patches.len());

    let masked_stolen_bytes_5b_changed = match (o5, n5) {
        (Some(a), Some(b)) => mask_detour_stolen_bytes(a) != mask_detour_stolen_bytes(b),
        (None, None) => false,
        _ => true,
    };
    let masked_stolen_bytes_14b_changed = match (o14, n14) {
        (Some(a), Some(b)) => mask_detour_stolen_bytes(a) != mask_detour_stolen_bytes(b),
        (None, None) => false,
        _ => true,
    };

    let reloc_layout_5b_changed = match (o5, n5) {
        (Some(a), Some(b)) => reloc_layout_sig(a) != reloc_layout_sig(b),
        (None, None) => false,
        _ => true,
    };
    let reloc_layout_14b_changed = match (o14, n14) {
        (Some(a), Some(b)) => reloc_layout_sig(a) != reloc_layout_sig(b),
        (None, None) => false,
        _ => true,
    };

    let unwind_codes_changed = match (o14.or(o5), n14.or(n5)) {
        (Some(a), Some(b)) => {
            a.unwind.overlapping_codes != b.unwind.overlapping_codes
                || a.unwind.splits_prolog != b.unwind.splits_prolog
                || a.unwind.has_ehandler != b.unwind.has_ehandler
                || a.unwind.has_cold_chunks != b.unwind.has_cold_chunks
                || a.unwind.frame_reg != b.unwind.frame_reg
        }
        (None, None) => false,
        _ => true,
    };

    let mut changes = Vec::new();
    let old_verdict_5b = o5.map(|d| d.verdict);
    let new_verdict_5b = n5.map(|d| d.verdict);
    let old_verdict_14b = o14.map(|d| d.verdict);
    let new_verdict_14b = n14.map(|d| d.verdict);

    if old_verdict_5b != new_verdict_5b {
        changes.push(format!(
            "detour_5b verdict changed: {:?} -> {:?}",
            old_verdict_5b, new_verdict_5b
        ));
    }
    if old_verdict_14b != new_verdict_14b {
        changes.push(format!(
            "detour_14b verdict changed: {:?} -> {:?}",
            old_verdict_14b, new_verdict_14b
        ));
    }
    if old_prolog_size != new_prolog_size {
        changes.push(format!(
            ".xdata PrologSize changed: {old_prolog_size} -> {new_prolog_size}"
        ));
    }
    if old_stack_alloc_bytes != new_stack_alloc_bytes {
        changes.push(format!(
            ".xdata stack_alloc_bytes changed: 0x{old_stack_alloc_bytes:x} -> 0x{new_stack_alloc_bytes:x}"
        ));
    }
    if unwind_codes_changed {
        changes.push(".xdata unwind codes or prologue-split status changed".to_string());
    }
    if old_steal_len_5b != new_steal_len_5b {
        changes.push(format!(
            "detour_5b steal_len changed: {old_steal_len_5b}B -> {new_steal_len_5b}B"
        ));
    }
    if old_steal_len_14b != new_steal_len_14b {
        changes.push(format!(
            "detour_14b steal_len changed: {old_steal_len_14b}B -> {new_steal_len_14b}B"
        ));
    }
    if reloc_layout_5b_changed {
        changes.push(format!(
            "detour_5b RIP-reloc/branch layout changed ({old_reloc_count_5b} -> {new_reloc_count_5b} patch(es))"
        ));
    }
    if reloc_layout_14b_changed {
        changes.push(format!(
            "detour_14b RIP-reloc/branch layout changed ({old_reloc_count_14b} -> {new_reloc_count_14b} patch(es))"
        ));
    }
    if masked_stolen_bytes_5b_changed {
        changes.push("detour_5b RIP-masked stolen prologue bytes changed".to_string());
    }
    if masked_stolen_bytes_14b_changed {
        changes.push("detour_14b RIP-masked stolen prologue bytes changed".to_string());
    }

    PrologueDiff {
        old_verdict_5b,
        new_verdict_5b,
        old_verdict_14b,
        new_verdict_14b,
        old_prolog_size,
        new_prolog_size,
        old_stack_alloc_bytes,
        new_stack_alloc_bytes,
        old_steal_len_5b,
        new_steal_len_5b,
        old_steal_len_14b,
        new_steal_len_14b,
        old_reloc_count_5b,
        new_reloc_count_5b,
        old_reloc_count_14b,
        new_reloc_count_14b,
        unwind_codes_changed,
        masked_stolen_bytes_5b_changed,
        masked_stolen_bytes_14b_changed,
        reloc_layout_5b_changed,
        reloc_layout_14b_changed,
        changes,
    }
}
