//! Auto hook-strategy ranker (`audit_function`) and single-callsite auditor (`audit_callsite`)
//! combining [`pe64::Pe64`], [`graph::CallGraph`], [`rtti::RttiIndex`], inline detour analysis,
//! and verified-unique signature generation.

use std::collections::HashSet;

use graph::{CallGraph, CallKind, ResolvedImport, ThunkTarget};
use iced_x86::{Decoder, DecoderOptions, FlowControl};
use pe64::Pe64;
use rtti::{RttiIndex, VcallResolution};
use serde::{Deserialize, Serialize};

use crate::detour::{
    audit_detour, check_cave_feasibility, format_insn_intel, BranchHazard, CaveFeasibility,
    DetourAudit, DetourKind, Verdict, DEFAULT_MIN_CAVE_BYTES,
};
use crate::signature::{generate_signature_with_rtti, SignatureOptions, SignatureResult};

/// Hook mechanism evaluated and ranked by [`audit_function`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum StrategyKind {
    /// Swap an 8-byte IAT pointer in `.idata`/`.rdata` (zero code patching).
    IatHook,
    /// Swap 8-byte vtable slot pointer(s) across all primary & secondary RTTI vtables.
    VtableSwap,
    /// Patch direct 5-byte `E8` (`call rel32`) / `E9` (`jmp rel32`) call sites.
    CallsitePatch,
    /// Overwrite entry prologue with a 5-byte `E9 rel32` detour + near trampoline.
    InlineDetour5B,
    /// Overwrite entry prologue with a 14-byte `FF 25` absolute jump + trampoline.
    InlineDetour14B,
}

impl StrategyKind {
    /// Base non-invasiveness tie-break priority (`0` = most preferred among equal verdicts).
    const fn base_priority(self) -> u8 {
        match self {
            StrategyKind::IatHook => 0,
            StrategyKind::VtableSwap => 1,
            StrategyKind::CallsitePatch => 2,
            StrategyKind::InlineDetour5B => 3,
            StrategyKind::InlineDetour14B => 4,
        }
    }
}

/// One primary or secondary RTTI vtable slot that must be updated for a complete [`StrategyKind::VtableSwap`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VtableHookTarget {
    /// Owning complete C++ class name (demangled, e.g. `"Derived"` or `"LeafDerived"`).
    pub class_name: String,
    /// Raw mangled MSVC RTTI class name (e.g. `".?AVDerived@@"`).
    pub mangled_class_name: String,
    /// RVA of `vtable[0]`.
    pub vtable_rva: u32,
    /// RVA of the vtable's `RTTICompleteObjectLocator`.
    pub col_rva: u32,
    /// Byte offset of this subobject inside `class_name` (`0` = primary, `> 0` = secondary MI base).
    pub subobject_offset: u32,
    /// True if `subobject_offset == 0`.
    pub is_primary: bool,
    /// Secondary base subobject class name (e.g. `Some("BaseB")`), or `None` for primary vtables.
    pub base_subobject: Option<String>,
    /// 0-based virtual slot index.
    pub slot_index: usize,
    /// Byte offset inside the vtable (`slot_index * 8`).
    pub byte_offset: u32,
    /// Exact RVA of the 8-byte slot to patch (`vtable_rva + byte_offset`).
    pub slot_rva: u32,
    /// Raw function pointer RVA currently stored in this slot (thunk RVA when `via_adjustor == true`).
    pub func_rva: u32,
    /// Resolved primary target method RVA.
    pub resolved_target_rva: u32,
    /// Signed `this`-pointer byte adjustment if dispatched through an MI adjusting thunk (e.g. `Some(-16)`).
    pub adjustor_delta: Option<i64>,
    /// True if this slot dispatches through an MI `this`-adjusting thunk.
    pub via_adjustor: bool,
    /// True if this slot points to a pure-virtual trap stub (`_purecall`).
    pub is_pure_stub: bool,
}

/// One incoming direct/tail/import call site evaluated by [`StrategyKind::CallsitePatch`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CallsiteTarget {
    /// Primary RVA of the calling function.
    pub caller_rva: u32,
    /// RVA of the `call` or `jmp` instruction.
    pub site_rva: u32,
    /// Raw immediate or IAT target RVA encoded at `site_rva`.
    pub raw_target_rva: u32,
    /// Resolved callee RVA (after thunk unwrapping).
    pub callee_rva: u32,
    /// Encoded instruction byte length.
    pub insn_len: usize,
    /// True if this site is a tail-call `jmp` rather than a `call`.
    pub is_tail_call: bool,
    /// True iff `site_rva` is a clean 5-byte `E8` (`call rel32`) or `E9` (`jmp rel32`) with no mid-insn branch hazards.
    pub is_clean_rel32_5b: bool,
    /// True if the call passes through a transparent thunk.
    pub via_thunk: bool,
    /// Intel-syntax disassembly of the instruction at `site_rva`.
    pub disassembly: String,
}

/// Resolved PE Import Address Table target for [`StrategyKind::IatHook`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IatHookTarget {
    /// RVA of the 8-byte IAT pointer slot.
    pub iat_rva: u32,
    /// Imported DLL name (e.g. `"synthetic_host.dll"`).
    pub dll: String,
    /// Imported symbol name, if imported by name.
    pub name: Option<String>,
    /// Imported ordinal, if imported by ordinal.
    pub ordinal: Option<u16>,
    /// Human-readable `"DLL!Name"` or `"DLL!#Ordinal"` label.
    pub display_name: String,
    /// If the audited RVA was an executable `jmp [rip + iat]` thunk rather than the IAT slot itself.
    pub thunk_rva: Option<u32>,
    /// Number of callers invoking this import in [`CallGraph`].
    pub caller_count: usize,
}

/// Strategy-specific structured target lists attached to a [`StrategyAssessment`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum StrategyTargets {
    None,
    VtableSlots {
        slots: Vec<VtableHookTarget>,
        primary_count: usize,
        secondary_count: usize,
        adjustor_count: usize,
        non_virtual_direct_callers: Vec<u32>,
        addr_taken_sites: Vec<u32>,
        non_vtable_data_ptrs: Vec<u32>,
    },
    Callsites {
        sites: Vec<CallsiteTarget>,
        clean_5b_count: usize,
        non_5b_count: usize,
        missed_addr_taken_sites: Vec<u32>,
        missed_data_ptrs: Vec<u32>,
        missed_vtable_slots: Vec<u32>,
        is_exported: bool,
    },
    Iat {
        target: IatHookTarget,
    },
    InlineDetour {
        detour_kind: DetourKind,
        steal_len: usize,
        reloc_patch_count: usize,
        branch_hazard_count: usize,
    },
}

/// Evaluation and ranking entry for one hook strategy in [`HookAuditReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StrategyAssessment {
    /// Strategy evaluated.
    pub kind: StrategyKind,
    /// Safety & applicability verdict.
    pub verdict: Verdict,
    /// 1-based rank in [`HookAuditReport::strategies`] (`1` = best choice).
    pub rank: usize,
    /// Concise one-line verdict summary.
    pub summary: String,
    /// Concrete technical reasons, warnings, and coverage notes.
    pub reasons: Vec<String>,
    /// Structured target list specific to `kind`.
    pub targets: StrategyTargets,
}

/// Complete hook-site safety, strategy ranking, inline detour, and verified-unique signature
/// report produced by [`audit_function`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookAuditReport {
    /// Audited target RVA.
    pub target_rva: u32,
    /// Preferred virtual address (`pe.rva_to_va(target_rva)`).
    pub target_va: u64,
    /// PE export names pointing to `target_rva`, if any.
    pub export_names: Vec<String>,
    /// Primary entry RVA of the containing function, if `target_rva` lies inside a known function.
    pub func_primary_rva: Option<u32>,
    /// True if `target_rva` is mid-function rather than at the primary entry.
    pub is_mid_function: bool,
    /// Best achievable verdict across all applicable strategies (`Safe`, `Caution`, `Unsafe`, `NotApplicable`).
    pub overall_verdict: Verdict,
    /// Top-ranked usable strategy (`Safe` or `Caution`), or `None` if no strategy is usable.
    pub recommended_strategy: Option<StrategyKind>,
    /// All 5 strategies ranked best-to-worst (`rank == 1..=5`).
    pub strategies: Vec<StrategyAssessment>,
    /// Full 5-byte `rel32` inline detour analysis (`None` for non-executable targets such as IAT slots).
    pub detour_5b: Option<DetourAudit>,
    /// Full 14-byte `abs64` (`ff 25`) inline detour analysis (`None` for non-executable targets).
    pub detour_14b: Option<DetourAudit>,
    /// Verified-unique masked byte signature (when enabled and `target_rva` is executable).
    pub signature: Option<SignatureResult>,
}

impl HookAuditReport {
    /// Look up the [`StrategyAssessment`] for a specific [`StrategyKind`].
    pub fn strategy(&self, kind: StrategyKind) -> Option<&StrategyAssessment> {
        self.strategies.iter().find(|s| s.kind == kind)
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

/// Structural classification of a single instruction site audited by [`audit_callsite`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CallsiteKind {
    /// Clean 5-byte `E8 rel32` direct call instruction.
    DirectCallRel32,
    /// Clean 5-byte `E9 rel32` sibling tail-jump instruction.
    TailJumpRel32,
    /// 2-byte `EB rel8` short tail-jump (too small for in-place 5B `rel32` patch).
    ShortTailJumpRel8,
    /// 6-byte `FF 15 disp32` indirect call through a PE IAT slot (prefer `IatHook`).
    IatIndirectCall,
    /// 6-byte `FF 25 disp32` indirect jump through a PE IAT slot (prefer `IatHook`).
    IatIndirectJump,
    /// Indirect virtual dispatch `call`/`jmp [reg + slot_offset]`.
    VtableIndirectCall,
    /// Non-IAT indirect `call`/`jmp` (register indirect, global func ptr, jump table).
    OtherIndirectCall,
    /// Instruction at `site_rva` is not a call or branch transfer.
    NotACallOrJump,
}

/// Complete audit of a specific `call rel32` / `jmp rel32` (or indirect call) site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallsiteAuditReport {
    /// Audited instruction RVA.
    pub site_rva: u32,
    /// Preferred virtual address (`pe.rva_to_va(site_rva)`).
    pub site_va: u64,
    /// Owning caller function primary RVA, if known.
    pub caller_rva: Option<u32>,
    /// Structural classification of the instruction at `site_rva`.
    pub kind: CallsiteKind,
    /// Safety verdict for patching this specific callsite in place.
    pub verdict: Verdict,
    /// Encoded instruction byte length (`0` if invalid/unmapped).
    pub insn_len: usize,
    /// Raw original instruction bytes.
    pub original_bytes: Vec<u8>,
    /// Intel-syntax disassembly of the instruction at `site_rva`.
    pub disassembly: String,
    /// Byte offset inside the instruction where the patchable `rel32` displacement starts (`Some(1)` for `E8`/`E9`).
    pub rel32_patch_offset: Option<usize>,
    /// Raw immediate or IAT target RVA encoded at `site_rva`.
    pub raw_target_rva: Option<u32>,
    /// Resolved callee RVA after unwrapping transparent thunks.
    pub resolved_callee_rva: Option<u32>,
    /// True if the call traverses a transparent thunk.
    pub via_thunk: bool,
    /// Populated when this site invokes a PE import.
    pub import: Option<ResolvedImport>,
    /// Populated when this site is a virtual call resolved by [`RttiIndex`].
    pub vcall: Option<VcallResolution>,
    /// Mid-instruction branch/code-ref hazards landing inside `(site_rva, site_rva + insn_len)`.
    pub branch_hazards: Vec<BranchHazard>,
    /// ±2 GiB executable cave feasibility relative to `site_rva`.
    pub cave: CaveFeasibility,
    /// Number of OTHER direct callers targeting the same resolved callee.
    pub other_direct_callers_count: usize,
    /// Number of `CodeAddrTaken` sites taking the resolved callee's address.
    pub callee_addr_taken_count: usize,
    /// Number of non-vtable `DIR64` data pointers pointing to the resolved callee.
    pub callee_data_ptr_count: usize,
    /// Number of RTTI vtable slots referencing the resolved callee.
    pub callee_vtable_slot_count: usize,
    /// True if this site is the sole known invocation path for `resolved_callee_rva`.
    pub covers_all_known_callers: bool,
    /// Concrete explanations and recommendations.
    pub reasons: Vec<String>,
}

impl CallsiteAuditReport {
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

/// Evaluate whether `target_rva` is an IAT import slot or an IAT jump thunk (`jmp [rip + iat]`).
fn evaluate_iat_hook(pe: &Pe64, graph: &CallGraph, target_rva: u32) -> (StrategyAssessment, usize) {
    // 1. Direct IAT slot RVA.
    if let Some(imp) = pe.import_at_iat(target_rva) {
        let caller_count = graph.callers(target_rva).len();
        let display = imp.display_name();
        let target = IatHookTarget {
            iat_rva: imp.iat_rva,
            dll: imp.dll.clone(),
            name: imp.name.clone(),
            ordinal: imp.ordinal,
            display_name: display.clone(),
            thunk_rva: None,
            caller_count,
        };
        return (
            StrategyAssessment {
                kind: StrategyKind::IatHook,
                verdict: Verdict::Safe,
                rank: 0,
                summary: format!("Swap IAT slot 0x{:x} for {display}", imp.iat_rva),
                reasons: vec![
                    format!(
                        "target 0x{:x} is the IAT pointer slot for {display} ({caller_count} in-module call site(s))",
                        imp.iat_rva
                    ),
                    "zero code modification, zero trampoline or .xdata unwind impact".to_string(),
                ],
                targets: StrategyTargets::Iat { target },
            },
            0,
        );
    }

    // 2. Graph-recognized IAT jump thunk (`jmp qword ptr [rip + iat]`).
    if let Some(gf) = graph.func(target_rva) {
        if let Some(ThunkTarget::Import(imp)) = &gf.thunk_target {
            let caller_count = graph.callers(imp.iat_rva).len().max(graph.callers(target_rva).len());
            let display = imp.display_name();
            let target = IatHookTarget {
                iat_rva: imp.iat_rva,
                dll: imp.dll.clone(),
                name: imp.name.clone(),
                ordinal: imp.ordinal,
                display_name: display.clone(),
                thunk_rva: Some(target_rva),
                caller_count,
            };
            return (
                StrategyAssessment {
                    kind: StrategyKind::IatHook,
                    verdict: Verdict::Safe,
                    rank: 0,
                    summary: format!(
                        "Swap IAT slot 0x{:x} behind import thunk 0x{:x} ({display})",
                        imp.iat_rva, target_rva
                    ),
                    reasons: vec![
                        format!(
                            "0x{:x} is an IAT jump thunk targeting {display} (IAT slot 0x{:x}, {caller_count} caller(s))",
                            target_rva, imp.iat_rva
                        ),
                        "hooking the IAT slot intercepts both thunked and direct FF 15 calls with zero code patching".to_string(),
                    ],
                    targets: StrategyTargets::Iat { target },
                },
                0,
            );
        }
    }

    // 3. Fallback decode check for an unindexed `jmp qword ptr [rip + iat]` stub.
    if pe.is_exec_rva(target_rva) {
        if let Some(bytes) = pe.slice_rva(target_rva, 8) {
            let mut dec = Decoder::with_ip(64, bytes, pe.rva_to_va(target_rva), DecoderOptions::NONE);
            if dec.can_decode() {
                let insn = dec.decode();
                if !insn.is_invalid()
                    && insn.flow_control() == FlowControl::IndirectBranch
                    && insn.is_ip_rel_memory_operand()
                {
                    if let Some(iat_rva) = pe.va_to_rva(insn.ip_rel_memory_address()) {
                        if let Some(imp) = pe.import_at_iat(iat_rva) {
                            let caller_count = graph.callers(iat_rva).len();
                            let display = imp.display_name();
                            let target = IatHookTarget {
                                iat_rva,
                                dll: imp.dll.clone(),
                                name: imp.name.clone(),
                                ordinal: imp.ordinal,
                                display_name: display.clone(),
                                thunk_rva: Some(target_rva),
                                caller_count,
                            };
                            return (
                                StrategyAssessment {
                                    kind: StrategyKind::IatHook,
                                    verdict: Verdict::Safe,
                                    rank: 0,
                                    summary: format!(
                                        "Swap IAT slot 0x{:x} behind import thunk 0x{:x} ({display})",
                                        iat_rva, target_rva
                                    ),
                                    reasons: vec![format!(
                                        "decoded `jmp [rip+0x{:x}]` targeting PE import {display}",
                                        iat_rva
                                    )],
                                    targets: StrategyTargets::Iat { target },
                                },
                                0,
                            );
                        }
                    }
                }
            }
        }
    }

    (
        StrategyAssessment {
            kind: StrategyKind::IatHook,
            verdict: Verdict::NotApplicable,
            rank: 0,
            summary: "Not an IAT import slot or import thunk".to_string(),
            reasons: vec!["target is not a PE Import Address Table slot or import thunk".to_string()],
            targets: StrategyTargets::None,
        },
        0,
    )
}

/// Evaluate [`StrategyKind::VtableSwap`] by querying every primary and secondary vtable slot
/// referencing `target_rva` (including MI `this`-adjusting thunks and inheriting derived classes).
fn evaluate_vtable_swap(
    graph: &CallGraph,
    rtti: &RttiIndex,
    target_rva: u32,
) -> (StrategyAssessment, usize) {
    let raw_slots = rtti.vtables_containing_func(target_rva);
    if raw_slots.is_empty() {
        return (
            StrategyAssessment {
                kind: StrategyKind::VtableSwap,
                verdict: Verdict::NotApplicable,
                rank: 0,
                summary: "Not referenced by any recovered MSVC RTTI vtable".to_string(),
                reasons: vec![
                    "no primary or secondary RTTI vtable slots reference this RVA".to_string(),
                ],
                targets: StrategyTargets::None,
            },
            0,
        );
    }

    let mut slots = Vec::with_capacity(raw_slots.len());
    let mut covered_slot_rvas: HashSet<u32> = HashSet::with_capacity(raw_slots.len());
    let mut covered_adjustor_rvas: HashSet<u32> = HashSet::new();

    let mut primary_count = 0usize;
    let mut secondary_count = 0usize;
    let mut adjustor_count = 0usize;
    let mut pure_count = 0usize;

    for s in raw_slots {
        let vt = rtti.vtable_at(s.vtable_rva);
        let is_primary = s.subobject_offset == 0;
        let base_subobject = vt.and_then(|v| v.base_subobject.clone());
        let slot_rva = s.vtable_rva.saturating_add(s.byte_offset);
        covered_slot_rvas.insert(slot_rva);
        if s.via_adjustor {
            adjustor_count += 1;
            covered_adjustor_rvas.insert(s.func_rva);
        }
        if is_primary {
            primary_count += 1;
        } else {
            secondary_count += 1;
        }
        if s.is_pure_stub {
            pure_count += 1;
        }
        slots.push(VtableHookTarget {
            class_name: s.class_name,
            mangled_class_name: s.mangled_class_name,
            vtable_rva: s.vtable_rva,
            col_rva: s.col_rva,
            subobject_offset: s.subobject_offset,
            is_primary,
            base_subobject,
            slot_index: s.slot_index,
            byte_offset: s.byte_offset,
            slot_rva,
            func_rva: s.func_rva,
            resolved_target_rva: s.resolved_target_rva,
            adjustor_delta: s.adjustor_delta,
            via_adjustor: s.via_adjustor,
            is_pure_stub: s.is_pure_stub,
        });
    }

    // Detect non-virtual invocation paths that would bypass a vtable-only swap.
    let mut non_virtual_direct_callers: Vec<u32> = graph
        .callers(target_rva)
        .into_iter()
        .filter(|e| !covered_adjustor_rvas.contains(&e.caller_rva))
        .map(|e| e.site_rva)
        .collect();
    non_virtual_direct_callers.sort_unstable();
    non_virtual_direct_callers.dedup();

    let mut addr_taken_sites: Vec<u32> = graph
        .addr_taken_by(target_rva)
        .into_iter()
        .map(|x| x.site_rva)
        .collect();
    addr_taken_sites.sort_unstable();
    addr_taken_sites.dedup();

    let mut non_vtable_data_ptrs: Vec<u32> = graph
        .data_ptrs_to(target_rva)
        .into_iter()
        .filter(|dp| !covered_slot_rvas.contains(&dp.ptr_rva))
        .map(|dp| dp.ptr_rva)
        .collect();
    non_vtable_data_ptrs.sort_unstable();
    non_vtable_data_ptrs.dedup();

    let mut verdict = Verdict::Safe;
    let mut penalty = 0usize;
    let mut reasons = Vec::new();

    let total = slots.len();
    reasons.push(format!(
        "found {total} vtable slot(s) ({primary_count} primary, {secondary_count} secondary) across RTTI hierarchy"
    ));

    if adjustor_count > 0 {
        let deltas: Vec<String> = slots
            .iter()
            .filter_map(|s| {
                s.adjustor_delta.map(|d| {
                    let sub = s.base_subobject.as_deref().unwrap_or("secondary");
                    format!("{}::[{sub} +0x{:x}] delta {d}", s.class_name, s.subobject_offset)
                })
            })
            .collect();
        reasons.push(format!(
            "includes {adjustor_count} MI secondary-base this-adjustor slot(s): {}; patch both primary and secondary slots (applying this-adjustment on secondary slot hooks)",
            deltas.join(", ")
        ));
    }

    if pure_count == total {
        verdict = verdict.worst(Verdict::Caution);
        penalty += 2;
        reasons.push("all referencing vtable slots are pure-virtual trap stubs (_purecall)".to_string());
    }
    if !non_virtual_direct_callers.is_empty() {
        verdict = verdict.worst(Verdict::Caution);
        penalty += non_virtual_direct_callers.len();
        reasons.push(format!(
            "{} direct/devirtualized call site(s) invoke 0x{:x} without virtual dispatch and will bypass a vtable-only swap",
            non_virtual_direct_callers.len(),
            target_rva
        ));
    }
    if !addr_taken_sites.is_empty() {
        verdict = verdict.worst(Verdict::Caution);
        penalty += addr_taken_sites.len();
        reasons.push(format!(
            "{} RIP-relative address-taken reference(s) may invoke target indirectly outside vtables",
            addr_taken_sites.len()
        ));
    }
    if !non_vtable_data_ptrs.is_empty() {
        verdict = verdict.worst(Verdict::Caution);
        penalty += non_vtable_data_ptrs.len();
        reasons.push(format!(
            "{} non-vtable DIR64 data pointer(s) also reference target",
            non_vtable_data_ptrs.len()
        ));
    }

    let summary = if verdict == Verdict::Safe {
        format!(
            "Swap all {total} RTTI vtable slot(s) ({primary_count} primary, {secondary_count} secondary, {adjustor_count} adjustor)"
        )
    } else {
        format!(
            "Swap {total} RTTI vtable slot(s) with caution (additional non-virtual callers/pointers exist)"
        )
    };

    (
        StrategyAssessment {
            kind: StrategyKind::VtableSwap,
            verdict,
            rank: 0,
            summary,
            reasons,
            targets: StrategyTargets::VtableSlots {
                slots,
                primary_count,
                secondary_count,
                adjustor_count,
                non_virtual_direct_callers,
                addr_taken_sites,
                non_vtable_data_ptrs,
            },
        },
        penalty,
    )
}

/// Inspect a single instruction at `site_rva` to determine whether it is a clean 5-byte `E8`/`E9`
/// `rel32` call/jump with no mid-instruction branch hazards.
fn inspect_callsite_encoding(
    pe: &Pe64,
    graph: &CallGraph,
    caller_rva: u32,
    site_rva: u32,
) -> (usize, bool, bool, String) {
    let Some(bytes) = pe.slice_rva(site_rva, 15.min(pe.size_of_image.saturating_sub(site_rva) as usize)) else {
        return (0, false, false, String::new());
    };
    let mut dec = Decoder::with_ip(64, bytes, pe.rva_to_va(site_rva), DecoderOptions::NONE);
    if !dec.can_decode() {
        return (0, false, false, String::new());
    }
    let insn = dec.decode();
    if insn.is_invalid() {
        return (0, false, false, "<invalid>".to_string());
    }
    let len = insn.len();
    let text = format_insn_intel(&insn);
    let first = bytes[0];
    let is_e8_or_e9 = len == 5
        && ((first == 0xE8 && insn.flow_control() == FlowControl::Call)
            || (first == 0xE9 && insn.flow_control() == FlowControl::UnconditionalBranch));
    let has_mid_hazard = len > 1
        && !graph
            .code_refs_into_range(
                caller_rva,
                site_rva.saturating_add(1),
                site_rva.saturating_add(len as u32),
            )
            .is_empty();
    (len, is_e8_or_e9 && !has_mid_hazard, has_mid_hazard, text)
}

/// Evaluate [`StrategyKind::CallsitePatch`] over all direct callers of `target_rva`.
fn evaluate_callsite_patch(
    pe: &Pe64,
    graph: &CallGraph,
    rtti: &RttiIndex,
    target_rva: u32,
) -> (StrategyAssessment, usize) {
    let callers = graph.callers(target_rva);
    if callers.is_empty() {
        return (
            StrategyAssessment {
                kind: StrategyKind::CallsitePatch,
                verdict: Verdict::NotApplicable,
                rank: 0,
                summary: "No direct call or tail-call sites found".to_string(),
                reasons: vec![
                    "no direct E8/E9 or import call edges target this RVA in the static call graph"
                        .to_string(),
                ],
                targets: StrategyTargets::None,
            },
            0,
        );
    }

    let mut sites = Vec::with_capacity(callers.len());
    let mut clean_5b_count = 0usize;
    let mut non_5b_count = 0usize;
    let mut mid_hazard_count = 0usize;
    let mut unreachable_cave_count = 0usize;

    let mut cave_reachable_cache: std::collections::HashMap<u32, bool> =
        std::collections::HashMap::new();
    for edge in callers {
        let (insn_len, is_clean_rel32_5b, has_mid_hazard, disassembly) =
            inspect_callsite_encoding(pe, graph, edge.caller_rva, edge.site_rva);
        if is_clean_rel32_5b {
            clean_5b_count += 1;
            let bucket = edge.site_rva >> 12;
            let reachable = *cave_reachable_cache.entry(bucket).or_insert_with(|| {
                check_cave_feasibility(pe, graph, edge.site_rva, DEFAULT_MIN_CAVE_BYTES)
                    .rel32_reachable
            });
            if !reachable {
                unreachable_cave_count += 1;
            }
        } else {
            non_5b_count += 1;
        }
        if has_mid_hazard {
            mid_hazard_count += 1;
        }
        sites.push(CallsiteTarget {
            caller_rva: edge.caller_rva,
            site_rva: edge.site_rva,
            raw_target_rva: edge.raw_target_rva,
            callee_rva: edge.callee_rva,
            insn_len,
            is_tail_call: matches!(edge.kind, CallKind::TailCall | CallKind::ImportTail),
            is_clean_rel32_5b,
            via_thunk: edge.via_thunk,
            disassembly,
        });
    }

    // Check indirect invocation vectors that a callsite-only patch would miss!
    let mut missed_addr_taken_sites: Vec<u32> = graph
        .addr_taken_by(target_rva)
        .into_iter()
        .map(|x| x.site_rva)
        .collect();
    missed_addr_taken_sites.sort_unstable();
    missed_addr_taken_sites.dedup();

    let vtable_refs = rtti.vtables_containing_func(target_rva);
    let mut missed_vtable_slots: Vec<u32> = vtable_refs
        .iter()
        .map(|s| s.vtable_rva.saturating_add(s.byte_offset))
        .collect();
    missed_vtable_slots.sort_unstable();
    missed_vtable_slots.dedup();
    let vt_slot_set: HashSet<u32> = missed_vtable_slots.iter().copied().collect();

    let mut missed_data_ptrs: Vec<u32> = graph
        .data_ptrs_to(target_rva)
        .into_iter()
        .filter(|dp| !vt_slot_set.contains(&dp.ptr_rva))
        .map(|dp| dp.ptr_rva)
        .collect();
    missed_data_ptrs.sort_unstable();
    missed_data_ptrs.dedup();

    let is_exported = !pe.export_names_at(target_rva).is_empty();

    let mut verdict = Verdict::Safe;
    let mut penalty = 0usize;
    let mut reasons = Vec::new();

    if clean_5b_count == 0 {
        verdict = Verdict::Unsafe;
        penalty += non_5b_count + 4;
        reasons.push(format!(
            "0 of {} caller site(s) use a clean 5-byte E8/E9 rel32 encoding (indirect/IAT or short rel8 sites cannot be patched in place as rel32)",
            sites.len()
        ));
    } else {
        reasons.push(format!(
            "{clean_5b_count}/{} caller site(s) use clean 5-byte E8/E9 rel32 instructions",
            sites.len()
        ));
    }

    if non_5b_count > 0 && clean_5b_count > 0 {
        verdict = verdict.worst(Verdict::Caution);
        penalty += non_5b_count;
        reasons.push(format!(
            "{non_5b_count} caller site(s) are non-5B (e.g. short rel8 jump or indirect call) and cannot be rewritten in place"
        ));
    }
    if mid_hazard_count > 0 {
        verdict = verdict.worst(Verdict::Caution);
        penalty += mid_hazard_count * 2;
        reasons.push(format!(
            "{mid_hazard_count} caller site(s) have a branch/code-ref landing inside instruction bytes"
        ));
    }
    if !missed_addr_taken_sites.is_empty() {
        verdict = verdict.worst(Verdict::Caution);
        penalty += missed_addr_taken_sites.len();
        reasons.push(format!(
            "target address is taken at {} site(s) (`lea [rip+target]`); indirect callers would bypass callsite-only patching",
            missed_addr_taken_sites.len()
        ));
    }
    if !missed_data_ptrs.is_empty() {
        verdict = verdict.worst(Verdict::Caution);
        penalty += missed_data_ptrs.len();
        reasons.push(format!(
            "target is stored in {} DIR64 data pointer table slot(s); table-dispatched calls would bypass callsite-only patching",
            missed_data_ptrs.len()
        ));
    }
    if !missed_vtable_slots.is_empty() {
        verdict = verdict.worst(Verdict::Caution);
        penalty += missed_vtable_slots.len();
        reasons.push(format!(
            "target is referenced by {} RTTI vtable slot(s); virtual dispatch bypasses direct callsite patches (prefer VtableSwap)",
            missed_vtable_slots.len()
        ));
    }
    if unreachable_cave_count > 0 {
        verdict = verdict.worst(Verdict::Caution);
        penalty += unreachable_cave_count;
        reasons.push(format!(
            "{unreachable_cave_count} callsite(s) have no in-module executable cave/slack within ±2 GiB"
        ));
    }
    if is_exported {
        reasons.push(
            "note: target is exported by the PE export directory; external callers via GetProcAddress bypass in-module callsite patches"
                .to_string(),
        );
    }

    let summary = match verdict {
        Verdict::Safe => format!("Patch all {clean_5b_count} clean 5B E8/E9 call site(s)"),
        Verdict::Caution => format!(
            "Patch {clean_5b_count}/{} 5B call site(s) with caution (indirect/virtual/non-5B paths exist)",
            sites.len()
        ),
        _ => "No clean 5B E8/E9 call sites available to patch".to_string(),
    };

    (
        StrategyAssessment {
            kind: StrategyKind::CallsitePatch,
            verdict,
            rank: 0,
            summary,
            reasons,
            targets: StrategyTargets::Callsites {
                sites,
                clean_5b_count,
                non_5b_count,
                missed_addr_taken_sites,
                missed_data_ptrs,
                missed_vtable_slots,
                is_exported,
            },
        },
        penalty,
    )
}

/// Convert a [`DetourAudit`] (or `None` for non-executable targets) into a [`StrategyAssessment`]
/// plus tie-breaking penalty score.
fn assess_inline_detour(
    kind: StrategyKind,
    detour_kind: DetourKind,
    audit: Option<&DetourAudit>,
) -> (StrategyAssessment, usize) {
    let Some(da) = audit else {
        return (
            StrategyAssessment {
                kind,
                verdict: Verdict::NotApplicable,
                rank: 0,
                summary: "Target is non-executable; inline detour not applicable".to_string(),
                reasons: vec!["target RVA is not in an executable section".to_string()],
                targets: StrategyTargets::None,
            },
            0,
        );
    };

    let mut penalty = da.reloc_patches.len()
        + da.branch_hazards.len() * 10
        + da.control_flow_hazards.len() * 2;
    if da.unwind.splits_prolog {
        penalty += 2;
    }
    if da.unwind.has_ehandler || da.unwind.has_uhandler {
        penalty += 1;
    }
    if da.unwind.has_cold_chunks {
        penalty += 1;
    }
    if da.liveness.has_non_standard_abi {
        penalty += 2;
    }
    if da.too_short {
        penalty += 10;
    }

    let label = match detour_kind {
        DetourKind::Rel32_5B => "5B rel32",
        DetourKind::Abs64_14B => "14B abs64",
    };

    let summary = match da.verdict {
        Verdict::Safe => format!(
            "Clean {label} inline detour (steal {}B, 0 relocs, 0 branch hazards)",
            da.steal_len
        ),
        Verdict::Caution => format!(
            "{label} inline detour requires care (steal {}B, {} reloc(s){}{})",
            da.steal_len,
            da.reloc_patches.len(),
            if da.unwind.splits_prolog {
                ", splits .xdata prologue"
            } else {
                ""
            },
            if da.unwind.has_cold_chunks {
                ", chained cold chunks"
            } else {
                ""
            }
        ),
        Verdict::Unsafe => {
            if da.too_short {
                format!(
                    "{label} inline detour unsafe: function too short ({}B < {}B)",
                    da.available_bytes, da.patch_size
                )
            } else if !da.branch_hazards.is_empty() {
                format!(
                    "{label} inline detour unsafe: {} branch hazard(s) land inside stolen {}B",
                    da.branch_hazards.len(),
                    da.steal_len
                )
            } else {
                format!("{label} inline detour unsafe due to fatal control-flow/opcode hazard")
            }
        }
        Verdict::NotApplicable => format!("{label} inline detour not applicable"),
    };

    (
        StrategyAssessment {
            kind,
            verdict: da.verdict,
            rank: 0,
            summary,
            reasons: da.reasons.clone(),
            targets: StrategyTargets::InlineDetour {
                detour_kind,
                steal_len: da.steal_len,
                reloc_patch_count: da.reloc_patches.len(),
                branch_hazard_count: da.branch_hazards.len(),
            },
        },
        penalty,
    )
}

/// Evaluate and rank all 5 hook strategies (`IatHook`, `VtableSwap`, `CallsitePatch`,
/// `InlineDetour5B`, `InlineDetour14B`) for `target_rva`, including full 5B/14B detour audits
/// and a verified-unique masked byte signature using default [`SignatureOptions`].
pub fn audit_function(
    pe: &Pe64,
    graph: &CallGraph,
    rtti: &RttiIndex,
    target_rva: u32,
) -> HookAuditReport {
    audit_function_with_options(pe, graph, rtti, target_rva, Some(&SignatureOptions::default()))
}

/// Same as [`audit_function`], allowing custom [`SignatureOptions`] (or `None` to skip
/// signature scanning during large batch audits).
pub fn audit_function_with_options(
    pe: &Pe64,
    graph: &CallGraph,
    rtti: &RttiIndex,
    target_rva: u32,
    sig_opts: Option<&SignatureOptions>,
) -> HookAuditReport {
    let target_va = pe.rva_to_va(target_rva);
    let export_names: Vec<String> = pe
        .export_names_at(target_rva)
        .into_iter()
        .map(str::to_string)
        .collect();

    let func_primary_rva = graph
        .func_containing(target_rva)
        .map(|f| f.primary_rva)
        .or_else(|| pe.func_containing(target_rva).map(|f| f.primary_rva));
    let is_mid_function = func_primary_rva.is_some_and(|p| p != target_rva);

    let is_exec = pe.is_exec_rva(target_rva);
    let detour_5b = is_exec.then(|| audit_detour(pe, graph, target_rva, DetourKind::Rel32_5B));
    let detour_14b = is_exec.then(|| audit_detour(pe, graph, target_rva, DetourKind::Abs64_14B));
    let signature = if is_exec {
        sig_opts.map(|opts| generate_signature_with_rtti(pe, graph, Some(rtti), target_rva, opts))
    } else {
        None
    };

    let mut ranked: Vec<(StrategyAssessment, usize)> = vec![
        evaluate_iat_hook(pe, graph, target_rva),
        evaluate_vtable_swap(graph, rtti, target_rva),
        evaluate_callsite_patch(pe, graph, rtti, target_rva),
        assess_inline_detour(
            StrategyKind::InlineDetour5B,
            DetourKind::Rel32_5B,
            detour_5b.as_ref(),
        ),
        assess_inline_detour(
            StrategyKind::InlineDetour14B,
            DetourKind::Abs64_14B,
            detour_14b.as_ref(),
        ),
    ];

    // Sort best-to-worst:
    //   1. Better Verdict first (`Safe < Caution < Unsafe < NotApplicable`).
    //   2. Among `Caution` strategies, fewer concrete hazards/relocs first.
    //   3. Non-invasiveness priority (`IatHook < VtableSwap < CallsitePatch < InlineDetour5B < InlineDetour14B`).
    ranked.sort_by(|(a, pen_a), (b, pen_b)| {
        a.verdict
            .cmp(&b.verdict)
            .then_with(|| {
                if a.verdict == Verdict::Caution {
                    pen_a.cmp(pen_b)
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .then_with(|| a.kind.base_priority().cmp(&b.kind.base_priority()))
    });

    let mut strategies = Vec::with_capacity(ranked.len());
    for (idx, (mut s, _)) in ranked.into_iter().enumerate() {
        s.rank = idx + 1;
        strategies.push(s);
    }

    let overall_verdict = strategies
        .first()
        .map_or(Verdict::NotApplicable, |s| s.verdict);
    let recommended_strategy = strategies
        .iter()
        .find(|s| s.verdict.is_usable())
        .map(|s| s.kind);

    HookAuditReport {
        target_rva,
        target_va,
        export_names,
        func_primary_rva,
        is_mid_function,
        overall_verdict,
        recommended_strategy,
        strategies,
        detour_5b,
        detour_14b,
        signature,
    }
}

/// Audit a specific `call rel32` / `jmp rel32` (or indirect call) instruction site at `site_rva`.
pub fn audit_callsite(
    pe: &Pe64,
    graph: &CallGraph,
    rtti: &RttiIndex,
    site_rva: u32,
) -> CallsiteAuditReport {
    let site_va = pe.rva_to_va(site_rva);
    let caller_rva = graph
        .func_containing(site_rva)
        .map(|f| f.primary_rva)
        .or_else(|| pe.func_containing(site_rva).map(|f| f.primary_rva));
    let cave = check_cave_feasibility(pe, graph, site_rva, DEFAULT_MIN_CAVE_BYTES);

    let make_error = |kind: CallsiteKind, verdict: Verdict, reason: String| CallsiteAuditReport {
        site_rva,
        site_va,
        caller_rva,
        kind,
        verdict,
        insn_len: 0,
        original_bytes: Vec::new(),
        disassembly: String::new(),
        rel32_patch_offset: None,
        raw_target_rva: None,
        resolved_callee_rva: None,
        via_thunk: false,
        import: None,
        vcall: None,
        branch_hazards: Vec::new(),
        cave: cave.clone(),
        other_direct_callers_count: 0,
        callee_addr_taken_count: 0,
        callee_data_ptr_count: 0,
        callee_vtable_slot_count: 0,
        covers_all_known_callers: false,
        reasons: vec![reason],
    };

    if !pe.is_exec_rva(site_rva) {
        return make_error(
            CallsiteKind::NotACallOrJump,
            Verdict::NotApplicable,
            format!("site RVA 0x{site_rva:x} is not inside an executable section"),
        );
    }

    let max_read = pe
        .section_of_rva(site_rva)
        .map(|s| {
            let backed_end = s.virtual_address.saturating_add(s.file_backed_size());
            (backed_end.saturating_sub(site_rva) as usize).min(15)
        })
        .unwrap_or(0);
    let Some(bytes) = pe.slice_rva(site_rva, max_read) else {
        return make_error(
            CallsiteKind::NotACallOrJump,
            Verdict::Unsafe,
            format!("unable to read instruction bytes at 0x{site_rva:x}"),
        );
    };

    let mut dec = Decoder::with_ip(64, bytes, site_va, DecoderOptions::NONE);
    if !dec.can_decode() {
        return make_error(
            CallsiteKind::NotACallOrJump,
            Verdict::Unsafe,
            format!("no decodable instruction at 0x{site_rva:x}"),
        );
    }
    let insn = dec.decode();
    if insn.is_invalid() {
        return make_error(
            CallsiteKind::NotACallOrJump,
            Verdict::Unsafe,
            format!("invalid x86-64 instruction at 0x{site_rva:x}"),
        );
    }

    let insn_len = insn.len();
    let original_bytes = bytes[..insn_len].to_vec();
    let disassembly = format_insn_intel(&insn);
    let first = original_bytes[0];

    // Check matching edge in `CallGraph` (for thunk unwrapping and import metadata).
    let graph_edge = caller_rva.and_then(|c| {
        graph
            .calls_from(c)
            .into_iter()
            .find(|e| e.site_rva == site_rva)
    });
    let vcall = rtti.vcall_at(site_rva).cloned();

    // Classify the instruction at `site_rva`.
    let (kind, rel32_patch_offset, raw_target_rva, resolved_callee_rva, via_thunk, import) =
        match insn.flow_control() {
            FlowControl::Call if insn_len == 5 && first == 0xE8 => {
                let raw = pe.va_to_rva(insn.near_branch_target());
                let resolved = graph_edge.map(|e| e.callee_rva).or(raw);
                let via = graph_edge.is_some_and(|e| e.via_thunk);
                let imp = graph_edge.and_then(|e| e.import.as_deref().cloned());
                (
                    CallsiteKind::DirectCallRel32,
                    Some(1),
                    raw,
                    resolved,
                    via,
                    imp,
                )
            }
            FlowControl::UnconditionalBranch if insn_len == 5 && first == 0xE9 => {
                let raw = pe.va_to_rva(insn.near_branch_target());
                let resolved = graph_edge.map(|e| e.callee_rva).or(raw);
                let via = graph_edge.is_some_and(|e| e.via_thunk);
                let imp = graph_edge.and_then(|e| e.import.as_deref().cloned());
                (
                    CallsiteKind::TailJumpRel32,
                    Some(1),
                    raw,
                    resolved,
                    via,
                    imp,
                )
            }
            FlowControl::UnconditionalBranch if insn_len == 2 && first == 0xEB => {
                let raw = pe.va_to_rva(insn.near_branch_target());
                let resolved = graph_edge.map(|e| e.callee_rva).or(raw);
                let via = graph_edge.is_some_and(|e| e.via_thunk);
                let imp = graph_edge.and_then(|e| e.import.as_deref().cloned());
                (
                    CallsiteKind::ShortTailJumpRel8,
                    None,
                    raw,
                    resolved,
                    via,
                    imp,
                )
            }
            FlowControl::IndirectCall => {
                let rip_rva = insn
                    .is_ip_rel_memory_operand()
                    .then(|| pe.va_to_rva(insn.ip_rel_memory_address()))
                    .flatten();
                let imp = rip_rva
                    .and_then(|r| pe.import_at_iat(r))
                    .map(|e| ResolvedImport {
                        iat_rva: e.iat_rva,
                        dll: e.dll.clone(),
                        name: e.name.clone(),
                        ordinal: e.ordinal,
                    });
                if imp.is_some() {
                    (
                        CallsiteKind::IatIndirectCall,
                        None,
                        rip_rva,
                        rip_rva,
                        false,
                        imp,
                    )
                } else if vcall.is_some()
                    || graph
                        .indirect_call_at(site_rva)
                        .is_some_and(|ic| ic.kind == graph::IndirectKind::VtableSlot)
                {
                    (
                        CallsiteKind::VtableIndirectCall,
                        None,
                        None,
                        None,
                        false,
                        None,
                    )
                } else {
                    (
                        CallsiteKind::OtherIndirectCall,
                        None,
                        rip_rva,
                        rip_rva,
                        false,
                        None,
                    )
                }
            }
            FlowControl::IndirectBranch => {
                let rip_rva = insn
                    .is_ip_rel_memory_operand()
                    .then(|| pe.va_to_rva(insn.ip_rel_memory_address()))
                    .flatten();
                let imp = rip_rva
                    .and_then(|r| pe.import_at_iat(r))
                    .map(|e| ResolvedImport {
                        iat_rva: e.iat_rva,
                        dll: e.dll.clone(),
                        name: e.name.clone(),
                        ordinal: e.ordinal,
                    });
                if imp.is_some() {
                    (
                        CallsiteKind::IatIndirectJump,
                        None,
                        rip_rva,
                        rip_rva,
                        false,
                        imp,
                    )
                } else if vcall.is_some()
                    || graph
                        .indirect_call_at(site_rva)
                        .is_some_and(|ic| ic.kind == graph::IndirectKind::VtableSlot)
                {
                    (
                        CallsiteKind::VtableIndirectCall,
                        None,
                        None,
                        None,
                        false,
                        None,
                    )
                } else {
                    (
                        CallsiteKind::OtherIndirectCall,
                        None,
                        rip_rva,
                        rip_rva,
                        false,
                        None,
                    )
                }
            }
            _ => (CallsiteKind::NotACallOrJump, None, None, None, false, None),
        };

    // Check for any branch/code-ref landing strictly inside this instruction's bytes.
    let owner = caller_rva.unwrap_or(site_rva);
    let branch_hazards: Vec<BranchHazard> = if insn_len > 1 {
        graph
            .code_refs_into_range(
                owner,
                site_rva.saturating_add(1),
                site_rva.saturating_add(insn_len as u32),
            )
            .into_iter()
            .map(|cref| BranchHazard {
                from_func_rva: cref.from_func_rva,
                site_rva: cref.site_rva,
                target_rva: cref.target_rva,
                target_offset: (cref.target_rva - site_rva) as usize,
                kind: cref.kind,
            })
            .collect()
    } else {
        Vec::new()
    };

    // Compute callee coverage context.
    let (
        other_direct_callers_count,
        callee_addr_taken_count,
        callee_data_ptr_count,
        callee_vtable_slot_count,
    ) = if let Some(callee) = resolved_callee_rva {
        let other_callers = graph
            .callers(callee)
            .into_iter()
            .filter(|e| e.site_rva != site_rva)
            .count();
        let addr_taken = graph.addr_taken_by(callee).len();
        let vt_refs = rtti.vtables_containing_func(callee);
        let vt_slot_set: HashSet<u32> = vt_refs
            .iter()
            .map(|s| s.vtable_rva.saturating_add(s.byte_offset))
            .collect();
        let non_vt_ptrs = graph
            .data_ptrs_to(callee)
            .into_iter()
            .filter(|dp| !vt_slot_set.contains(&dp.ptr_rva))
            .count();
        (other_callers, addr_taken, non_vt_ptrs, vt_refs.len())
    } else {
        (0, 0, 0, 0)
    };

    let covers_all_known_callers = resolved_callee_rva.is_some()
        && other_direct_callers_count == 0
        && callee_addr_taken_count == 0
        && callee_data_ptr_count == 0
        && callee_vtable_slot_count == 0;

    let mut reasons = Vec::new();
    let verdict = match kind {
        CallsiteKind::DirectCallRel32 | CallsiteKind::TailJumpRel32 => {
            if !branch_hazards.is_empty() {
                reasons.push(format!(
                    "{} branch/code-ref(s) land inside this 5-byte callsite instruction",
                    branch_hazards.len()
                ));
                Verdict::Unsafe
            } else if !cave.rel32_reachable {
                reasons.push(
                    "no in-module executable cave/slack within ±2 GiB for rel32 redirect; requires near VirtualAlloc"
                        .to_string(),
                );
                Verdict::Caution
            } else {
                let verb = if kind == CallsiteKind::TailJumpRel32 {
                    "5B E9 tail-jump rel32"
                } else {
                    "5B E8 call rel32"
                };
                reasons.push(format!(
                    "clean {verb} site (`{disassembly}`); patch 4-byte rel32 at +1"
                ));
                if !covers_all_known_callers {
                    reasons.push(format!(
                        "note: callee also has {other_direct_callers_count} other direct caller(s), {callee_addr_taken_count} addr-taken site(s), {callee_data_ptr_count} non-vtable data ptr(s), and {callee_vtable_slot_count} vtable slot(s)"
                    ));
                }
                Verdict::Safe
            }
        }
        CallsiteKind::ShortTailJumpRel8 => {
            reasons.push(format!(
                "short 2-byte `jmp rel8` (`{disassembly}`) is too narrow for an in-place 5-byte rel32 patch"
            ));
            Verdict::Unsafe
        }
        CallsiteKind::IatIndirectCall | CallsiteKind::IatIndirectJump => {
            let imp_name = import
                .as_ref()
                .map(ResolvedImport::display_name)
                .unwrap_or_else(|| "unknown import".to_string());
            reasons.push(format!(
                "6-byte RIP-relative IAT transfer (`{disassembly}`) to {imp_name}; prefer StrategyKind::IatHook on IAT slot 0x{:x}",
                raw_target_rva.unwrap_or(0)
            ));
            Verdict::Caution
        }
        CallsiteKind::VtableIndirectCall => {
            let cand_count = vcall.as_ref().map_or(0, |v| v.candidates.len());
            reasons.push(format!(
                "indirect virtual call (`{disassembly}`, {cand_count} RTTI candidate(s)); cannot rewrite as rel32 — prefer StrategyKind::VtableSwap"
            ));
            Verdict::NotApplicable
        }
        CallsiteKind::OtherIndirectCall => {
            reasons.push(format!(
                "indirect transfer (`{disassembly}`) cannot be rewritten as a 5-byte rel32 callsite patch"
            ));
            Verdict::NotApplicable
        }
        CallsiteKind::NotACallOrJump => {
            reasons.push(format!(
                "instruction `{disassembly}` at 0x{site_rva:x} is not a call or jump site"
            ));
            Verdict::NotApplicable
        }
    };

    CallsiteAuditReport {
        site_rva,
        site_va,
        caller_rva,
        kind,
        verdict,
        insn_len,
        original_bytes,
        disassembly,
        rel32_patch_offset,
        raw_target_rva,
        resolved_callee_rva,
        via_thunk,
        import,
        vcall,
        branch_hazards,
        cave,
        other_direct_callers_count,
        callee_addr_taken_count,
        callee_data_ptr_count,
        callee_vtable_slot_count,
        covers_all_known_callers,
        reasons,
    }
}
