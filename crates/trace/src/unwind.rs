//! True Win64 `.pdata`/`.xdata` virtual stack unwinder with `UNW_FLAG_CHAININFO`
//! cold-chunk support, leaf-function fallback, raw-stack-scan stale-pointer diagnostics,
//! RTTI vtable-slot annotation, and [`graph::CallGraph`] callsite chain verification.

use std::collections::hash_map::RandomState;

use graph::{CallGraph, CallKind};
use hashbrown::HashSet as FastSet;
use pe64::{Pe64, SymbolTable, UnwindInfo, UnwindOp};
use rtti::{RttiIndex, VtableSlotRef};
use serde::{Deserialize, Serialize};

use crate::mdmp::{ContextAmd64, Minidump, MinidumpException, MinidumpMemory};

const REG_RSP: usize = 4;
const REG_RBP: usize = 5;

/// Configuration options for [`unwind_minidump`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnwindOptions {
    /// Specific OS thread ID to unwind (`None` = prefer exception thread/context, else first thread).
    pub thread_id: Option<u32>,
    /// Explicit runtime base VA override for `pe` (e.g. if ASLR-rebased without module name match).
    pub module_base_override: Option<u64>,
    /// Optional module filename/path hint used to locate `pe` in `dump.modules`.
    pub module_name_hint: Option<String>,
    /// Maximum number of frames to unwind before stopping (`default = 64`).
    pub max_frames: usize,
    /// Maximum number of bytes above initial `RSP` to scan for raw-stack comparison (`default = 4096`).
    pub max_stack_scan_bytes: usize,
}

impl Default for UnwindOptions {
    fn default() -> Self {
        Self {
            thread_id: None,
            module_base_override: None,
            module_name_hint: None,
            max_frames: 64,
            max_stack_scan_bytes: 4096,
        }
    }
}

/// Method used to unwind a recovered stack frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UnwindMethod {
    /// Primary `.pdata`/`.xdata` `UNWIND_INFO` execution.
    Xdata,
    /// `.pdata`/`.xdata` unwinding following one or more `UNW_FLAG_CHAININFO` cold-chunk links.
    XdataChained,
    /// Win64 leaf-function rule (no `.pdata` entry in executable code; return address at `[rsp]`).
    Leaf,
    /// Frame `RIP` landed inside another loaded module outside the analyzed PE image.
    ExternalModule,
}

/// RTTI vtable slot annotation attached to an unwound frame belonging to a virtual method.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FrameRttiSlot {
    pub class_name: String,
    pub vtable_rva: u32,
    pub subobject_offset: u32,
    pub slot_index: usize,
    pub byte_offset: u32,
    pub via_adjustor: bool,
}

/// A single recovered stack frame from Win64 virtual unwinding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnwoundFrame {
    /// 0-based frame index (`0` = innermost/crashing frame, increasing toward callers).
    pub index: usize,
    /// Instruction pointer virtual address (`RIP`) for this frame.
    pub rip_va: u64,
    /// RVA relative to the owning module base, when inside a known module.
    pub rva: Option<u32>,
    /// Loaded module name containing `rip_va`, if known.
    pub module_name: Option<String>,
    /// Primary entry RVA of the owning function in `pe`, if inside `pe`.
    pub func_primary_rva: Option<u32>,
    /// Byte offset `rva - func_primary_rva` within the owning function.
    pub func_offset: Option<u32>,
    /// For return frames (`index > 0`), RVA of the preceding `call` instruction.
    pub callsite_rva: Option<u32>,
    /// Unwind strategy used for this frame.
    pub unwind_method: UnwindMethod,
    /// Export or overlay symbol name for `func_primary_rva`, if available.
    pub symbol_name: Option<String>,
    /// RTTI class/vtable slot metadata if this frame's function belongs to a recovered vtable.
    pub rtti_class_slot: Option<FrameRttiSlot>,
    /// Stack pointer (`RSP`) on entry to this frame's unwind step.
    pub rsp: u64,
    /// Base pointer (`RBP`) on entry to this frame's unwind step.
    pub rbp: u64,
}

/// Reason why stack unwinding terminated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UnwindStopReason {
    /// Cleanly popped a null (`0`) return address terminator.
    NullReturnAddress,
    /// Unable to read stack memory for the return address or machine frame.
    StackReadFailed,
    /// Popped return address did not fall inside valid executable code or any loaded module.
    InvalidReturnAddress,
    /// Reached a frame inside an external module whose `.pdata`/`.xdata` is unavailable.
    ExternalModuleBoundary,
    /// `RIP` fell inside the target PE image outside any `.pdata` entry or executable section.
    NoUnwindInfoNonExec,
    /// Reached `UnwindOptions::max_frames`.
    MaxFramesReached,
    /// Detected a repeated `(rip, rsp)` state or non-progressing stack pointer.
    CycleDetected,
    /// No thread or exception `CONTEXT_AMD64` was found in the minidump.
    NoThreadContext,
}

/// Static verification status of a caller->callee pair between two consecutive unwound frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FrameEdgeMatch {
    /// Exact static direct call at `caller.callsite_rva` targeting `callee.func_primary_rva`.
    StaticDirect,
    /// Static direct call reached `callee` through one or more sibling tail calls (`TailCall`).
    StaticViaTailCall,
    /// Static virtual-call site at `caller.callsite_rva` whose `RttiIndex` candidates include `callee`.
    StaticVcallCandidate,
    /// Static indirect call site (`RegDirect`, `RipMem`, `OtherMem`, or unresolved `VtableSlot`) at `caller.callsite_rva`.
    StaticIndirectSite,
    /// Static call edge exists from `caller` to `callee` in `CallGraph` (callsite not matched exactly).
    StaticFunctionEdge,
    /// No matching static direct, tail, virtual, or indirect call edge was found.
    Unmatched,
}

/// Verification record for one consecutive `(caller_frame -> callee_frame)` edge in an [`UnwindReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameEdgeCheck {
    pub caller_frame_index: usize,
    pub callee_frame_index: usize,
    pub caller_rva: Option<u32>,
    pub callsite_rva: Option<u32>,
    pub callee_rva: Option<u32>,
    pub match_kind: FrameEdgeMatch,
    pub verified: bool,
}

/// Code pointer discovered by a naive raw-stack scan from initial `RSP`,
/// compared against exact `.pdata`/`.xdata` virtual unwinding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackScanCandidate {
    /// Stack virtual address where the pointer was found.
    pub stack_va: u64,
    /// Candidate target code virtual address stored at `[stack_va]`.
    pub target_va: u64,
    /// Target RVA inside `pe`.
    pub target_rva: u32,
    /// Owning function primary RVA in `pe` / `graph`, if known.
    pub func_primary_rva: Option<u32>,
    /// Offset from `func_primary_rva`, if known.
    pub func_offset: Option<u32>,
    /// Export or overlay symbol name for `func_primary_rva`, if available.
    pub symbol_name: Option<String>,
    /// True if bytes immediately preceding `target_rva` decode as a valid x86-64 `call` instruction.
    pub preceded_by_call: bool,
    /// True if `.pdata`/`.xdata` unwinding actually consumed `stack_va` as a real frame return slot.
    pub accepted_by_unwind: bool,
}

/// Complete Win64 minidump virtual unwind report, including raw-stack diagnostic comparison
/// and static [`CallGraph`] projection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnwindReport {
    pub thread_id: u32,
    pub module_base_va: u64,
    pub module_name: Option<String>,
    pub exception: Option<MinidumpException>,
    pub frames: Vec<UnwoundFrame>,
    pub stop_reason: UnwindStopReason,
    pub frame_edges: Vec<FrameEdgeCheck>,
    pub graph_path_verified: bool,
    pub raw_stack_scan_candidates: Vec<StackScanCandidate>,
    pub rejected_stale_pointers: Vec<StackScanCandidate>,
}

impl UnwindReport {
    /// Serialize this report to compact JSON.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    /// Serialize this report to pretty-printed JSON.
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

/// Outcome of applying an `UNWIND_INFO` chain for a single frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainUnwindOutcome {
    /// Successfully recovered the caller's `next_rip` from stack slot `ret_slot_va`.
    NextRip { next_rip: u64, ret_slot_va: u64 },
    /// Required stack memory could not be read.
    StackReadFailed,
}

/// Perform true Win64 `.pdata`/`.xdata` virtual stack unwinding on a parsed [`Minidump`],
/// annotating frames with symbols and RTTI vtable slots, verifying the recovered chain against
/// [`CallGraph`], and comparing against a naive raw-stack pointer scan.
pub fn unwind_minidump(
    pe: &Pe64,
    graph: &CallGraph,
    rtti: &RttiIndex,
    dump: &Minidump,
    opts: &UnwindOptions,
) -> UnwindReport {
    let symbols = pe.symbol_table();
    unwind_minidump_with_symbols(pe, graph, rtti, &symbols, dump, opts)
}

/// Identical to [`unwind_minidump`], accepting an explicit [`SymbolTable`] overlay for
/// symbol name resolution.
pub fn unwind_minidump_with_symbols(
    pe: &Pe64,
    graph: &CallGraph,
    rtti: &RttiIndex,
    symbols: &SymbolTable,
    dump: &Minidump,
    opts: &UnwindOptions,
) -> UnwindReport {
    let Some((thread_id, initial_ctx)) = dump.select_context(opts.thread_id) else {
        return UnwindReport {
            thread_id: opts.thread_id.unwrap_or(0),
            module_base_va: opts.module_base_override.unwrap_or(pe.image_base),
            module_name: None,
            exception: dump.exception.clone(),
            frames: Vec::new(),
            stop_reason: UnwindStopReason::NoThreadContext,
            frame_edges: Vec::new(),
            graph_path_verified: false,
            raw_stack_scan_candidates: Vec::new(),
            rejected_stale_pointers: Vec::new(),
        };
    };

    let (module_base_va, module_name) = resolve_target_module(pe, dump, initial_ctx.rip, opts);

    unwind_context(
        pe,
        graph,
        rtti,
        symbols,
        dump,
        thread_id,
        initial_ctx,
        module_base_va,
        module_name,
        opts,
    )
}

/// Low-level virtual unwinder starting from an explicit [`ContextAmd64`] and [`Minidump`].
#[allow(clippy::too_many_arguments)]
pub fn unwind_context(
    pe: &Pe64,
    graph: &CallGraph,
    rtti: &RttiIndex,
    symbols: &SymbolTable,
    dump: &Minidump,
    thread_id: u32,
    initial_ctx: &ContextAmd64,
    module_base_va: u64,
    module_name: Option<String>,
    opts: &UnwindOptions,
) -> UnwindReport {
    let pe_end_va = module_base_va.saturating_add(pe.size_of_image as u64);
    let max_frames = opts.max_frames.max(1);

    let mut cur_rip = initial_ctx.rip;
    let mut regs = initial_ctx.gprs();

    let mut frames: Vec<UnwoundFrame> = Vec::new();
    let mut consumed_ret_slots: FastSet<u64, RandomState> = FastSet::with_hasher(RandomState::new());
    let mut visited_states: FastSet<(u64, u64), RandomState> =
        FastSet::with_hasher(RandomState::new());
    let mut stop_reason = UnwindStopReason::MaxFramesReached;

    for frame_idx in 0..max_frames {
        let cur_rsp = regs[REG_RSP];
        let cur_rbp = regs[REG_RBP];

        if cur_rip == 0 {
            stop_reason = UnwindStopReason::NullReturnAddress;
            break;
        }
        if !visited_states.insert((cur_rip, cur_rsp)) {
            stop_reason = UnwindStopReason::CycleDetected;
            break;
        }

        // Check whether `cur_rip` lies inside the target PE image.
        let in_target_pe = cur_rip >= module_base_va && cur_rip < pe_end_va;
        if !in_target_pe {
            if let Some(ext_mod) = dump.module_containing(cur_rip) {
                frames.push(UnwoundFrame {
                    index: frame_idx,
                    rip_va: cur_rip,
                    rva: ext_mod.va_to_rva(cur_rip),
                    module_name: Some(ext_mod.name.clone()),
                    func_primary_rva: None,
                    func_offset: None,
                    callsite_rva: None,
                    unwind_method: UnwindMethod::ExternalModule,
                    symbol_name: None,
                    rtti_class_slot: None,
                    rsp: cur_rsp,
                    rbp: cur_rbp,
                });
                stop_reason = UnwindStopReason::ExternalModuleBoundary;
            } else {
                stop_reason = UnwindStopReason::InvalidReturnAddress;
            }
            break;
        }

        let rva = (cur_rip - module_base_va) as u32;

        // For return frames (`frame_idx > 0`), look up `rva - 1` before `rva` because a Win64
        // return address points immediately after `call`, which can equal the next function's
        // `begin_rva` after a `noreturn` call.
        let lookup_rva = if frame_idx > 0 && rva > 0 {
            rva.saturating_sub(1)
        } else {
            rva
        };
        let rf_opt = if frame_idx > 0 && rva > 0 {
            pe.runtime_func_containing(lookup_rva)
                .or_else(|| pe.runtime_func_containing(rva))
        } else {
            pe.runtime_func_containing(rva)
        };

        if let Some(rf) = rf_opt {
            let chain = pe.unwind_chain_for_rf(rf);
            if chain.is_empty() {
                // Corrupt/missing `.xdata` despite `.pdata` entry; treat conservatively as leaf if exec.
                if !pe.is_exec_rva(lookup_rva) && !pe.is_exec_rva(rva) {
                    stop_reason = UnwindStopReason::NoUnwindInfoNonExec;
                    break;
                }
                let primary_rva = pe
                    .func_containing(lookup_rva)
                    .or_else(|| pe.func_containing(rva))
                    .map(|f| f.primary_rva)
                    .unwrap_or(rf.begin_rva);
                let callsite_rva = if frame_idx > 0 {
                    find_preceding_callsite(pe, graph, Some(primary_rva), rva)
                } else {
                    None
                };
                frames.push(build_target_frame(
                    frame_idx,
                    cur_rip,
                    rva,
                    module_name.as_deref(),
                    Some(primary_rva),
                    callsite_rva,
                    UnwindMethod::Leaf,
                    symbols,
                    rtti,
                    cur_rsp,
                    cur_rbp,
                ));
                match unwind_leaf(&mut regs, &dump.memory) {
                    ChainUnwindOutcome::NextRip {
                        next_rip,
                        ret_slot_va,
                    } => {
                        consumed_ret_slots.insert(ret_slot_va);
                        if next_rip == 0 {
                            stop_reason = UnwindStopReason::NullReturnAddress;
                            break;
                        }
                        cur_rip = next_rip;
                    }
                    ChainUnwindOutcome::StackReadFailed => {
                        stop_reason = UnwindStopReason::StackReadFailed;
                        break;
                    }
                }
                continue;
            }

            let is_chained = chain.len() > 1 || chain[0].is_chained();
            let func_lookup = if frame_idx > 0 && rva > rf.begin_rva {
                lookup_rva
            } else {
                rva
            };
            let func_primary_rva = pe
                .func_containing(func_lookup)
                .map(|f| f.primary_rva)
                .or_else(|| {
                    chain
                        .iter()
                        .rev()
                        .find_map(|ui| ui.chain.map(|c| c.begin_rva))
                })
                .unwrap_or(rf.begin_rva);

            let callsite_rva = if frame_idx > 0 {
                find_preceding_callsite(pe, graph, Some(func_primary_rva), rva)
            } else {
                None
            };

            let method = if is_chained {
                UnwindMethod::XdataChained
            } else {
                UnwindMethod::Xdata
            };

            frames.push(build_target_frame(
                frame_idx,
                cur_rip,
                rva,
                module_name.as_deref(),
                Some(func_primary_rva),
                callsite_rva,
                method,
                symbols,
                rtti,
                cur_rsp,
                cur_rbp,
            ));

            let prolog_offset = func_lookup.saturating_sub(rf.begin_rva);
            match apply_unwind_chain(&chain, prolog_offset, &mut regs, &dump.memory) {
                ChainUnwindOutcome::NextRip {
                    next_rip,
                    ret_slot_va,
                } => {
                    consumed_ret_slots.insert(ret_slot_va);
                    if next_rip == 0 {
                        stop_reason = UnwindStopReason::NullReturnAddress;
                        break;
                    }
                    cur_rip = next_rip;
                }
                ChainUnwindOutcome::StackReadFailed => {
                    stop_reason = UnwindStopReason::StackReadFailed;
                    break;
                }
            }
        } else if pe.is_exec_rva(rva) {
            // True Win64 leaf function (no `.pdata` entry): return address sits directly at `[rsp]`.
            let func_primary_rva = graph.func_containing(rva).map(|f| f.primary_rva);
            let callsite_rva = if frame_idx > 0 {
                find_preceding_callsite(pe, graph, func_primary_rva, rva)
            } else {
                None
            };

            frames.push(build_target_frame(
                frame_idx,
                cur_rip,
                rva,
                module_name.as_deref(),
                func_primary_rva,
                callsite_rva,
                UnwindMethod::Leaf,
                symbols,
                rtti,
                cur_rsp,
                cur_rbp,
            ));

            match unwind_leaf(&mut regs, &dump.memory) {
                ChainUnwindOutcome::NextRip {
                    next_rip,
                    ret_slot_va,
                } => {
                    consumed_ret_slots.insert(ret_slot_va);
                    if next_rip == 0 {
                        stop_reason = UnwindStopReason::NullReturnAddress;
                        break;
                    }
                    cur_rip = next_rip;
                }
                ChainUnwindOutcome::StackReadFailed => {
                    stop_reason = UnwindStopReason::StackReadFailed;
                    break;
                }
            }
        } else {
            stop_reason = UnwindStopReason::NoUnwindInfoNonExec;
            break;
        }
    }

    let frame_edges = verify_frame_edges(graph, rtti, &frames);
    let graph_path_verified = !frames.is_empty() && frame_edges.iter().all(|e| e.verified);

    let raw_stack_scan_candidates = scan_raw_stack(
        pe,
        graph,
        symbols,
        &dump.memory,
        initial_ctx.rsp,
        module_base_va,
        opts.max_stack_scan_bytes,
        &consumed_ret_slots,
    );
    let rejected_stale_pointers: Vec<StackScanCandidate> = raw_stack_scan_candidates
        .iter()
        .filter(|c| !c.accepted_by_unwind)
        .cloned()
        .collect();

    UnwindReport {
        thread_id,
        module_base_va,
        module_name,
        exception: dump.exception.clone(),
        frames,
        stop_reason,
        frame_edges,
        graph_path_verified,
        raw_stack_scan_candidates,
        rejected_stale_pointers,
    }
}

/// Apply a Win64 `.xdata` `UNWIND_INFO` chain (`[self, parent, ..., root]`) to `regs` using
/// virtual memory `memory`, returning the next `RIP` and the stack slot VA it was popped from.
///
/// - For `chain[0]`, only codes with `code_offset <= prolog_offset` are executed.
/// - For chained parent entries (`chain[1..]`), all codes are executed unconditionally.
/// - Handles `UWOP_SET_FPREG` (`frame_reg != 0`), `UWOP_ALLOC_SMALL`, `UWOP_ALLOC_LARGE`,
///   `UWOP_PUSH_NONVOL`, `UWOP_SAVE_NONVOL`, `UWOP_SAVE_NONVOL_FAR`, `UWOP_SAVE_XMM128*`,
///   `UWOP_EPILOG`, `UWOP_SPARE_CODE`, and `UWOP_PUSH_MACHFRAME`.
pub fn apply_unwind_chain(
    chain: &[UnwindInfo],
    prolog_offset: u32,
    regs: &mut [u64; 16],
    memory: &MinidumpMemory,
) -> ChainUnwindOutcome {
    let mut mach_frame_result: Option<(u64, u64)> = None;

    for (chain_idx, ui) in chain.iter().enumerate() {
        let effective_prolog_off = if chain_idx == 0 {
            prolog_offset
        } else {
            u32::MAX
        };

        // Determine if this unwind info establishes a frame pointer at/before `effective_prolog_off`.
        let set_fp_pos = ui.codes.iter().position(|c| {
            matches!(c.op, UnwindOp::SetFpReg) && (c.code_offset as u32) <= effective_prolog_off
        });

        // Under Win64 ABI, if `SetFpReg` was emitted after all fixed allocs/pushes (i.e. no active
        // `Alloc*`/`PushNonvol` appears before `SetFpReg` in reverse `.xdata` order), any
        // `UWOP_SAVE_NONVOL*` emitted after `SetFpReg` still addresses relative to the fixed
        // allocation base (`regs[frame_reg] - frame_offset * 16`), even after dynamic `alloca`.
        let fp_base_override: Option<u64> = if ui.frame_reg != 0 && (ui.frame_reg as usize) < 16 {
            if let Some(pos) = set_fp_pos {
                let alloc_or_push_before_fp = ui.codes[..pos].iter().any(|c| {
                    (c.code_offset as u32) <= effective_prolog_off
                        && matches!(
                            c.op,
                            UnwindOp::AllocSmall(_)
                                | UnwindOp::AllocLarge(_)
                                | UnwindOp::PushNonvol(_)
                        )
                });
                if !alloc_or_push_before_fp {
                    Some(
                        regs[ui.frame_reg as usize]
                            .wrapping_sub(ui.frame_offset_bytes() as u64),
                    )
                } else {
                    None
                }
            } else if effective_prolog_off >= ui.prolog_size as u32
                && !ui.codes.iter().any(|c| matches!(c.op, UnwindOp::SetFpReg))
            {
                // Defensive fallback when `frame_reg != 0` without an explicit `UWOP_SET_FPREG` op.
                let restored = regs[ui.frame_reg as usize]
                    .wrapping_sub(ui.frame_offset_bytes() as u64);
                regs[REG_RSP] = restored;
                Some(restored)
            } else {
                None
            }
        } else {
            None
        };

        let mut fp_restored = false;

        for entry in &ui.codes {
            if (entry.code_offset as u32) > effective_prolog_off {
                continue;
            }
            match entry.op {
                UnwindOp::AllocSmall(bytes) | UnwindOp::AllocLarge(bytes) => {
                    regs[REG_RSP] = regs[REG_RSP].wrapping_add(bytes as u64);
                }
                UnwindOp::PushNonvol(reg) => {
                    let saved = memory.read_u64(regs[REG_RSP]);
                    if reg as usize == REG_RSP {
                        if let Some(val) = saved {
                            regs[REG_RSP] = val;
                        } else {
                            regs[REG_RSP] = regs[REG_RSP].wrapping_add(8);
                        }
                    } else {
                        if let Some(val) = saved {
                            if (reg as usize) < 16 {
                                regs[reg as usize] = val;
                            }
                        }
                        regs[REG_RSP] = regs[REG_RSP].wrapping_add(8);
                    }
                }
                UnwindOp::SetFpReg => {
                    if ui.frame_reg != 0 && (ui.frame_reg as usize) < 16 {
                        regs[REG_RSP] = regs[ui.frame_reg as usize]
                            .wrapping_sub(ui.frame_offset_bytes() as u64);
                        fp_restored = true;
                    }
                }
                UnwindOp::SaveNonvol { reg, offset }
                | UnwindOp::SaveNonvolFar { reg, offset } => {
                    let base = if !fp_restored {
                        fp_base_override.unwrap_or(regs[REG_RSP])
                    } else {
                        regs[REG_RSP]
                    };
                    if let Some(val) = memory.read_u64(base.wrapping_add(offset as u64)) {
                        if (reg as usize) < 16 {
                            regs[reg as usize] = val;
                        }
                    }
                }
                UnwindOp::SaveXmm128 { .. }
                | UnwindOp::SaveXmm128Far { .. }
                | UnwindOp::Epilog { .. }
                | UnwindOp::SpareCode => {}
                UnwindOp::PushMachFrame(has_error_code) => {
                    // Machine frame layout on x64:
                    //   no error code: [rsp+0]=RIP, [+8]=CS, [+16]=EFLAGS, [+24]=OldRSP, [+32]=SS
                    //   with error:    [rsp+0]=Err, [+8]=RIP, [+16]=CS, [+24]=EFLAGS, [+32]=OldRSP, [+40]=SS
                    let frame_base = regs[REG_RSP].wrapping_add(if has_error_code { 8 } else { 0 });
                    let Some(mach_rip) = memory.read_u64(frame_base) else {
                        return ChainUnwindOutcome::StackReadFailed;
                    };
                    let Some(mach_rsp) = memory.read_u64(frame_base.wrapping_add(24)) else {
                        return ChainUnwindOutcome::StackReadFailed;
                    };
                    regs[REG_RSP] = mach_rsp;
                    mach_frame_result = Some((mach_rip, frame_base));
                }
            }
        }
    }

    if let Some((next_rip, ret_slot_va)) = mach_frame_result {
        return ChainUnwindOutcome::NextRip {
            next_rip,
            ret_slot_va,
        };
    }

    unwind_leaf(regs, memory)
}

fn unwind_leaf(regs: &mut [u64; 16], memory: &MinidumpMemory) -> ChainUnwindOutcome {
    let ret_slot_va = regs[REG_RSP];
    let Some(next_rip) = memory.read_u64(ret_slot_va) else {
        return ChainUnwindOutcome::StackReadFailed;
    };
    regs[REG_RSP] = regs[REG_RSP].wrapping_add(8);
    ChainUnwindOutcome::NextRip {
        next_rip,
        ret_slot_va,
    }
}

fn resolve_target_module(
    pe: &Pe64,
    dump: &Minidump,
    initial_rip: u64,
    opts: &UnwindOptions,
) -> (u64, Option<String>) {
    if let Some(base) = opts.module_base_override {
        let name = dump
            .modules
            .iter()
            .find(|m| m.base_of_image == base)
            .map(|m| m.name.clone())
            .or_else(|| opts.module_name_hint.clone());
        return (base, name);
    }

    if let Some(hint) = opts.module_name_hint.as_deref() {
        if let Some(m) = dump.module_by_name(hint) {
            return (m.base_of_image, Some(m.name.clone()));
        }
    }

    if let Some(m) = dump
        .modules
        .iter()
        .find(|m| m.base_of_image == pe.image_base && m.size_of_image == pe.size_of_image)
    {
        return (m.base_of_image, Some(m.name.clone()));
    }

    if let Some(m) = dump.module_containing(initial_rip) {
        if m.size_of_image == pe.size_of_image {
            return (m.base_of_image, Some(m.name.clone()));
        }
    }

    let size_matches: Vec<_> = dump
        .modules
        .iter()
        .filter(|m| m.size_of_image == pe.size_of_image)
        .collect();
    if size_matches.len() == 1 {
        return (
            size_matches[0].base_of_image,
            Some(size_matches[0].name.clone()),
        );
    }

    if let Some(m) = dump.modules.iter().find(|m| m.base_of_image == pe.image_base) {
        return (m.base_of_image, Some(m.name.clone()));
    }

    (pe.image_base, None)
}

#[allow(clippy::too_many_arguments)]
fn build_target_frame(
    index: usize,
    rip_va: u64,
    rva: u32,
    module_name: Option<&str>,
    func_primary_rva: Option<u32>,
    callsite_rva: Option<u32>,
    unwind_method: UnwindMethod,
    symbols: &SymbolTable,
    rtti: &RttiIndex,
    rsp: u64,
    rbp: u64,
) -> UnwoundFrame {
    let func_offset = func_primary_rva.map(|p| rva.saturating_sub(p));
    let symbol_name = func_primary_rva.and_then(|p| symbols.name_at(p).map(str::to_string));
    let rtti_class_slot = func_primary_rva.and_then(|p| best_rtti_slot(rtti, p));

    UnwoundFrame {
        index,
        rip_va,
        rva: Some(rva),
        module_name: module_name.map(str::to_string),
        func_primary_rva,
        func_offset,
        callsite_rva,
        unwind_method,
        symbol_name,
        rtti_class_slot,
        rsp,
        rbp,
    }
}

fn best_rtti_slot(rtti: &RttiIndex, func_rva: u32) -> Option<FrameRttiSlot> {
    let mut slots: Vec<VtableSlotRef> = rtti.vtables_containing_func(func_rva);
    if slots.is_empty() {
        return None;
    }

    // Prefer non-adjustor primary vtable slots and the base-most defining class (fewest bases).
    slots.sort_by(|a, b| {
        let a_bases = rtti
            .class_by_name(&a.class_name)
            .map_or(usize::MAX, |c| c.bases.len());
        let b_bases = rtti
            .class_by_name(&b.class_name)
            .map_or(usize::MAX, |c| c.bases.len());
        a.via_adjustor
            .cmp(&b.via_adjustor)
            .then_with(|| a.subobject_offset.cmp(&b.subobject_offset))
            .then_with(|| a_bases.cmp(&b_bases))
            .then_with(|| a.class_name.cmp(&b.class_name))
            .then_with(|| a.slot_index.cmp(&b.slot_index))
    });

    let best = &slots[0];
    Some(FrameRttiSlot {
        class_name: best.class_name.clone(),
        vtable_rva: best.vtable_rva,
        subobject_offset: best.subobject_offset,
        slot_index: best.slot_index,
        byte_offset: best.byte_offset,
        via_adjustor: best.via_adjustor,
    })
}

/// Locate the exact `call` instruction RVA immediately preceding a return address `return_rva`.
///
/// Prefers verified callsites indexed in [`CallGraph`] (zero false alignments), falling back
/// to decoding candidate x86-64 `call` instruction encodings in `pe`.
pub(crate) fn find_preceding_callsite(
    pe: &Pe64,
    graph: &CallGraph,
    func_primary_rva: Option<u32>,
    return_rva: u32,
) -> Option<u32> {
    if let Some(fn_rva) = func_primary_rva {
        for edge in graph.calls_from(fn_rva) {
            if !matches!(edge.kind, CallKind::DirectCall | CallKind::ImportCall) {
                continue;
            }
            if edge.site_rva < return_rva {
                let delta = return_rva - edge.site_rva;
                if delta <= 15 && call_ends_at(pe, edge.site_rva, return_rva) {
                    return Some(edge.site_rva);
                }
            }
        }
        for site in graph.indirect_calls_in(fn_rva) {
            if site.is_tail {
                continue;
            }
            if site.site_rva < return_rva {
                let delta = return_rva - site.site_rva;
                if delta <= 15 && call_ends_at(pe, site.site_rva, return_rva) {
                    return Some(site.site_rva);
                }
            }
        }
    }

    // Fallback: inspect bytes immediately preceding `return_rva` in `pe`.
    // 1. Direct `call rel32` (`E8 <rel32>`, 5 bytes) whose target lands in executable code.
    if return_rva >= 5 {
        let cand = return_rva - 5;
        if let Some(b) = pe.slice_rva(cand, 5) {
            if b[0] == 0xE8 {
                let rel = i32::from_le_bytes([b[1], b[2], b[3], b[4]]);
                let target = (return_rva as i64) + (rel as i64);
                if target >= 0 && target < pe.size_of_image as i64 && pe.is_exec_rva(target as u32)
                {
                    return Some(cand);
                }
            }
        }
    }

    // 2. RIP-relative indirect call (`FF 15 <disp32>`, 6 bytes) targeting readable memory.
    if return_rva >= 6 {
        let cand = return_rva - 6;
        if let Some(b) = pe.slice_rva(cand, 6) {
            if b[0] == 0xFF && b[1] == 0x15 {
                let disp = i32::from_le_bytes([b[2], b[3], b[4], b[5]]);
                let target = (return_rva as i64) + (disp as i64);
                if target >= 0 && target < pe.size_of_image as i64 && pe.is_read_rva(target as u32)
                {
                    return Some(cand);
                }
            }
        }
    }

    // 3. General near indirect `FF /2` call (`2..=11` bytes).
    for back in 2u32..=11 {
        if return_rva < back {
            break;
        }
        let cand = return_rva - back;
        if call_ends_at(pe, cand, return_rva) {
            // Avoid matching stray `0xE8` bytes without valid exec target checked above.
            if pe.read_u8(cand) == Some(0xE8) {
                continue;
            }
            return Some(cand);
        }
    }

    None
}

fn call_ends_at(pe: &Pe64, site_rva: u32, expected_end_rva: u32) -> bool {
    let want = (expected_end_rva - site_rva) as usize;
    let Some(bytes) = pe.slice_rva(site_rva, want) else {
        return false;
    };
    x64_call_insn_len(bytes) == Some(want)
}

/// Compute the exact byte length of an x86-64 near `call` instruction (`0xE8` or `0xFF /2`)
/// starting at `bytes[0]`, returning `None` if `bytes` does not begin with a valid near `call`.
pub(crate) fn x64_call_insn_len(bytes: &[u8]) -> Option<usize> {
    let mut pos = 0usize;
    let mut has_66 = false;
    let mut has_rex = false;

    // Optional legacy prefixes (at most 4 to stay conservative).
    while pos < bytes.len() && pos < 4 {
        match bytes[pos] {
            0x66 => {
                has_66 = true;
                pos += 1;
            }
            0x67 | 0x26 | 0x2E | 0x36 | 0x3E | 0x64 | 0x65 | 0xF2 | 0xF3 => {
                pos += 1;
            }
            _ => break,
        }
    }

    // Optional single REX prefix (`0x40..=0x4F`).
    if pos < bytes.len() && (0x40..=0x4F).contains(&bytes[pos]) {
        has_rex = true;
        pos += 1;
    }

    let op = *bytes.get(pos)?;
    pos += 1;

    match op {
        0xE8 => {
            let imm_len = if has_66 && !has_rex { 2 } else { 4 };
            let total = pos + imm_len;
            (total <= bytes.len()).then_some(total)
        }
        0xFF => {
            let modrm = *bytes.get(pos)?;
            let reg_ext = (modrm >> 3) & 0x07;
            if reg_ext != 2 {
                // Only `/2` is near `call r/m64`.
                return None;
            }
            pos += 1;
            let mod_bits = (modrm >> 6) & 0x03;
            let rm = modrm & 0x07;
            if mod_bits == 3 {
                return Some(pos);
            }
            let has_sib = rm == 4;
            let sib_base = if has_sib {
                let sib = *bytes.get(pos)?;
                pos += 1;
                sib & 0x07
            } else {
                0
            };
            let disp_len = match mod_bits {
                0 => {
                    if (!has_sib && rm == 5) || (has_sib && sib_base == 5) {
                        4
                    } else {
                        0
                    }
                }
                1 => 1,
                2 => 4,
                _ => 0,
            };
            let total = pos + disp_len;
            (total <= bytes.len()).then_some(total)
        }
        _ => None,
    }
}

fn verify_frame_edges(
    graph: &CallGraph,
    rtti: &RttiIndex,
    frames: &[UnwoundFrame],
) -> Vec<FrameEdgeCheck> {
    let mut checks = Vec::with_capacity(frames.len().saturating_sub(1));
    for i in 0..frames.len().saturating_sub(1) {
        let callee = &frames[i];
        let caller = &frames[i + 1];

        let match_kind = classify_frame_edge(graph, rtti, caller, callee);
        let verified = match_kind != FrameEdgeMatch::Unmatched;
        checks.push(FrameEdgeCheck {
            caller_frame_index: caller.index,
            callee_frame_index: callee.index,
            caller_rva: caller.func_primary_rva,
            callsite_rva: caller.callsite_rva,
            callee_rva: callee.func_primary_rva,
            match_kind,
            verified,
        });
    }
    checks
}

fn classify_frame_edge(
    graph: &CallGraph,
    rtti: &RttiIndex,
    caller: &UnwoundFrame,
    callee: &UnwoundFrame,
) -> FrameEdgeMatch {
    let (Some(caller_fn), Some(callee_fn)) = (caller.func_primary_rva, callee.func_primary_rva)
    else {
        return FrameEdgeMatch::Unmatched;
    };

    if let Some(site) = caller.callsite_rva {
        // 1. Exact static direct call at `site`.
        for edge in graph.calls_from(caller_fn) {
            if edge.site_rva == site {
                if edge.callee_rva == callee_fn || edge.raw_target_rva == callee_fn {
                    return FrameEdgeMatch::StaticDirect;
                }
                if reachable_via_tail_calls(graph, edge.callee_rva, callee_fn, 4) {
                    return FrameEdgeMatch::StaticViaTailCall;
                }
            }
        }

        // 2. Static virtual call resolution at `site` via RTTI.
        if let Some(vc) = rtti.vcall_at(site) {
            if rtti.vcall_matches_target(vc, callee_fn) {
                return FrameEdgeMatch::StaticVcallCandidate;
            }
        }

        // 3. Any other static indirect call site at `site` (e.g. `call rax`, `call [rip+...]`).
        if graph.indirect_call_at(site).is_some() {
            return FrameEdgeMatch::StaticIndirectSite;
        }
    }

    // 4. Function-level static call match fallback.
    if graph
        .calls_from(caller_fn)
        .iter()
        .any(|e| e.callee_rva == callee_fn || e.raw_target_rva == callee_fn)
    {
        return FrameEdgeMatch::StaticFunctionEdge;
    }

    FrameEdgeMatch::Unmatched
}

fn reachable_via_tail_calls(
    graph: &CallGraph,
    start_rva: u32,
    target_rva: u32,
    max_hops: usize,
) -> bool {
    let mut frontier = vec![start_rva];
    let mut visited: FastSet<u32, RandomState> = FastSet::with_hasher(RandomState::new());
    visited.insert(start_rva);

    for _ in 0..max_hops {
        let mut next = Vec::new();
        for cur in frontier {
            for edge in graph.calls_from(cur) {
                if edge.kind == CallKind::TailCall {
                    if edge.callee_rva == target_rva || edge.raw_target_rva == target_rva {
                        return true;
                    }
                    if visited.insert(edge.callee_rva) {
                        next.push(edge.callee_rva);
                    }
                }
            }
        }
        if next.is_empty() {
            break;
        }
        frontier = next;
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn scan_raw_stack(
    pe: &Pe64,
    graph: &CallGraph,
    symbols: &SymbolTable,
    memory: &MinidumpMemory,
    initial_rsp: u64,
    module_base_va: u64,
    max_scan_bytes: usize,
    consumed_ret_slots: &FastSet<u64, RandomState>,
) -> Vec<StackScanCandidate> {
    let Some(range) = memory.range_containing(initial_rsp) else {
        return Vec::new();
    };
    let pe_end_va = module_base_va.saturating_add(pe.size_of_image as u64);
    let scan_end = range
        .end_va()
        .min(initial_rsp.saturating_add(max_scan_bytes as u64));

    let mut out = Vec::new();
    let mut stack_va = initial_rsp;
    while stack_va.saturating_add(8) <= scan_end {
        if let Some(target_va) = memory.read_u64(stack_va) {
            if target_va >= module_base_va && target_va < pe_end_va {
                let target_rva = (target_va - module_base_va) as u32;
                if pe.is_exec_rva(target_rva) {
                    let func_primary_rva = pe
                        .func_containing(target_rva)
                        .map(|f| f.primary_rva)
                        .or_else(|| graph.func_containing(target_rva).map(|f| f.primary_rva));
                    let func_offset = func_primary_rva.map(|p| target_rva.saturating_sub(p));
                    let symbol_name =
                        func_primary_rva.and_then(|p| symbols.name_at(p).map(str::to_string));
                    let preceded_by_call =
                        find_preceding_callsite(pe, graph, func_primary_rva, target_rva).is_some();
                    let accepted_by_unwind = consumed_ret_slots.contains(&stack_va);

                    out.push(StackScanCandidate {
                        stack_va,
                        target_va,
                        target_rva,
                        func_primary_rva,
                        func_offset,
                        symbol_name,
                        preceded_by_call,
                        accepted_by_unwind,
                    });
                }
            }
        }
        stack_va = stack_va.saturating_add(8);
    }

    out
}
