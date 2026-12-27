//! Win64 prologue & stolen-byte detour analyzer (`5B rel32` and `14B abs64 ff 25`),
//! RIP-relative relocation detector, branch-into-stolen-bytes crash detector,
//! `.xdata` unwind integrity verifier, Win64 ABI / LTCG register liveness auditor,
//! hotpatch padding inspector, and ±2 GiB executable cave feasibility scanner.

use std::collections::BTreeSet;

use graph::{CallGraph, CodeRefKind};
use iced_x86::{
    Code, Decoder, DecoderOptions, FlowControl, Formatter, Instruction, InstructionInfoFactory,
    IntelFormatter, Mnemonic, OpAccess, OpKind, Register,
};
use pe64::{reg_name, AddrRange, EhKind, Pe64, UnwindInfo, UnwindOp};
use serde::{Deserialize, Serialize};

/// Minimum contiguous slack run (in bytes) considered a usable inline trampoline code cave.
pub const DEFAULT_MIN_CAVE_BYTES: u32 = 16;

/// Signed 32-bit `rel32` maximum positive reach (`+2 GiB - 1`).
const REL32_MAX_DIST: i64 = i32::MAX as i64;
/// Signed 32-bit `rel32` maximum negative reach (`-2 GiB`).
const REL32_MIN_DIST: i64 = i32::MIN as i64;

/// Maximum bytes to look back before `target_rva` when checking hotpatch padding.
const MAX_HOTPATCH_LOOKBACK: usize = 64;

/// Maximum instructions evaluated during entry register liveness analysis.
const MAX_LIVENESS_INSNS: usize = 64;

/// Safety verdict for a detour audit, hook strategy, or callsite audit.
///
/// Ordered from best (`Safe`) to least applicable (`NotApplicable`) so sorting ranks
/// safe strategies ahead of caution/unsafe/inapplicable ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Verdict {
    /// Clean and safe to apply without relocation hazards, split unwind prologues, or crashes.
    Safe,
    /// Usable with care (e.g. RIP-relative relocation required, split `.xdata` prologue,
    /// C++ EH / cold chunks present, LTCG custom ABI registers, or partial caller coverage).
    Caution,
    /// High crash risk or structurally impossible (e.g. function `< patch_size`, branch lands
    /// inside overwritten bytes, trap/invalid opcode, or stealing past terminator).
    Unsafe,
    /// Strategy does not apply to this target (e.g. `VtableSwap` on a non-virtual function).
    NotApplicable,
}

impl Verdict {
    /// True iff `self == Verdict::Safe`.
    pub const fn is_safe(self) -> bool {
        matches!(self, Verdict::Safe)
    }

    /// True iff this strategy/detour can be applied (`Safe` or `Caution`).
    pub const fn is_usable(self) -> bool {
        matches!(self, Verdict::Safe | Verdict::Caution)
    }

    /// Combine two operational safety verdicts, returning the more severe one
    /// (`Unsafe > Caution > Safe`, ignoring `NotApplicable` unless both are `NotApplicable`).
    pub const fn worst(self, other: Self) -> Self {
        match (self, other) {
            (Verdict::Unsafe, _) | (_, Verdict::Unsafe) => Verdict::Unsafe,
            (Verdict::Caution, _) | (_, Verdict::Caution) => Verdict::Caution,
            (Verdict::Safe, _) | (_, Verdict::Safe) => Verdict::Safe,
            (Verdict::NotApplicable, Verdict::NotApplicable) => Verdict::NotApplicable,
        }
    }
}

/// Inline detour patch encoding variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DetourKind {
    /// 5-byte relative jump (`E9 rel32`) requiring a trampoline/cave within ±2 GiB.
    Rel32_5B,
    /// 14-byte absolute indirect jump (`FF 25 00 00 00 00 <u64>`), unrestricted 64-bit reach.
    Abs64_14B,
}

impl DetourKind {
    /// Minimum number of entry bytes overwritten by this detour encoding (`5` or `14`).
    pub const fn patch_size(self) -> usize {
        match self {
            DetourKind::Rel32_5B => 5,
            DetourKind::Abs64_14B => 14,
        }
    }

    /// True if this encoding requires a trampoline/stub within ±2 GiB of the target RVA.
    pub const fn requires_near_cave(self) -> bool {
        matches!(self, DetourKind::Rel32_5B)
    }
}

/// One decoded instruction captured inside the minimal stolen-byte prefix.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct StolenInsn {
    /// Byte offset from `target_rva`.
    pub offset: usize,
    /// RVA of this instruction.
    pub rva: u32,
    /// Encoded instruction byte length.
    pub len: usize,
    /// Raw encoded instruction bytes.
    pub bytes: Vec<u8>,
    /// Canonical lowercase mnemonic (e.g. `"push"`, `"sub"`, `"lea"`, `"jg"`).
    pub mnemonic: String,
    /// Formatted Intel-syntax disassembly text.
    pub text: String,
    /// True if this instruction uses RIP-relative memory addressing (`[rip + disp32]`).
    pub is_ip_rel: bool,
    /// True if this instruction is a branch or call instruction.
    pub is_branch_or_call: bool,
}

/// Classification of a RIP-relative or near-branch operand inside stolen bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RelocKind {
    /// RIP-relative data/code memory operand (`[rip + disp32]`, e.g. `lea`, `mov`, `add`).
    RipRelMemory,
    /// RIP-relative indirect call (`call qword ptr [rip + disp32]`).
    RipRelIndirectCall,
    /// RIP-relative indirect jump (`jmp qword ptr [rip + disp32]`).
    RipRelIndirectJump,
    /// Direct relative call (`call rel32`).
    NearCallRel32,
    /// Direct relative unconditional jump (`jmp rel32`).
    NearJumpRel32,
    /// Short 8-bit relative unconditional jump (`jmp rel8`) requiring expansion.
    ShortJumpRel8,
    /// Near 32-bit relative conditional branch (`jcc rel32`).
    NearCondBranchRel32,
    /// Short 8-bit relative conditional branch (`jcc rel8`, `jrcxz`, `loop`) requiring expansion.
    ShortCondBranchRel8,
}

/// Trampoline relocation effort required to preserve a stolen RIP-relative or branch instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RelocComplexity {
    /// Simple 32-bit signed displacement patching suffices when the trampoline lies within ±2 GiB.
    SimpleRel32,
    /// Instruction must be expanded/rewritten (e.g. `rel8` -> `rel32` or inverted branch + abs64 stub).
    RequiresExpansion,
}

/// Structured relocation record for a RIP-relative memory operand or branch inside stolen bytes.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RelocPatch {
    /// Byte offset from `target_rva` where this instruction starts.
    pub offset: usize,
    /// Encoded length of this instruction in bytes.
    pub insn_len: usize,
    /// Relocation operand kind.
    pub kind: RelocKind,
    /// Resolved target RVA inside the PE image (`0` if target VA falls outside image bounds).
    pub target_rva: u32,
    /// Resolved preferred-base target VA.
    pub target_va: u64,
    /// Canonical lowercase instruction mnemonic (e.g. `"lea"`, `"mov"`, `"add"`, `"je"`).
    pub mnemonic: String,
    /// Full Intel-syntax instruction disassembly.
    pub text: String,
    /// Byte offset of the displacement or branch immediate within the instruction.
    pub disp_offset: usize,
    /// Byte width of the displacement or branch immediate (`1`, `2`, or `4`).
    pub disp_size: usize,
    /// Whether simple `rel32` adjustment suffices or instruction expansion is required.
    pub complexity: RelocComplexity,
    /// True if `target_rva` lands inside the stolen range `[target_rva, target_rva + steal_len)`.
    pub targets_stolen_range: bool,
}

/// Fatal branch/call/code-ref hazard landing strictly inside overwritten detour bytes
/// `(target_rva, target_rva + steal_len)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BranchHazard {
    /// Owning function RVA emitting the branch/call/lea.
    pub from_func_rva: u32,
    /// RVA of the referencing instruction.
    pub site_rva: u32,
    /// Landing RVA inside `(target_rva, target_rva + steal_len)`.
    pub target_rva: u32,
    /// Byte offset relative to detour `target_rva` (`>= 1 && < steal_len`).
    pub target_offset: usize,
    /// Reference classification from [`graph::CodeRefKind`].
    pub kind: CodeRefKind,
}

/// Specific instruction or control-flow hazard found inside stolen bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ControlFlowHazardKind {
    /// Function/chunk contains fewer bytes than `patch_size`.
    TooShort,
    /// Undecodable/invalid instruction encountered before covering `patch_size`.
    InvalidInstruction,
    /// Trap/padding instruction (`int3` / `ud2`) encountered inside stolen bytes.
    TrapInstruction,
    /// `ret` instruction encountered inside stolen bytes.
    ReturnInStolenBytes,
    /// Unconditional `jmp` encountered strictly before `patch_size` was covered.
    UnconditionalJumpBeforePatchEnd,
    /// Indirect jump (`jmp reg` / `jmp [mem]`) encountered inside stolen bytes.
    IndirectJumpInStolenBytes,
    /// Short `rel8` branch (`jcc rel8` / `jmp rel8` / `jrcxz` / `loop`) requires expansion.
    ShortBranchNeedsExpansion,
    /// Direct `call` inside stolen bytes pushes a return address inside the trampoline.
    CallInStolenBytes,
}

/// Detailed control-flow or encoding hazard inside the stolen window.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ControlFlowHazard {
    /// Byte offset from `target_rva`.
    pub offset: usize,
    /// RVA of the hazardous instruction (or `target_rva` for truncation).
    pub rva: u32,
    /// Hazard category.
    pub kind: ControlFlowHazardKind,
    /// True if this hazard makes the inline detour [`Verdict::Unsafe`].
    pub fatal: bool,
    /// Human-readable explanation.
    pub detail: String,
}

/// An `.xdata` `UNWIND_CODE` entry overlapped by the detour's stolen bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnwindOverlap {
    /// Prologue byte offset (`UNWIND_CODE::CodeOffset`).
    pub code_offset: u8,
    /// Human-readable unwind operation description (e.g. `"UWOP_PUSH_NONVOL(rbx)"`).
    pub op_description: String,
    /// Raw decoded [`pe64::UnwindOp`].
    pub op: UnwindOp,
}

/// `.xdata` / `.pdata` unwind integrity report for an inline detour site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnwindAudit {
    /// True if `target_rva` is covered by a `.pdata` `FunctionRecord`.
    pub has_pdata: bool,
    /// True if `.xdata` `UNWIND_INFO` was decoded for the containing function.
    pub has_unwind_info: bool,
    /// `UNWIND_INFO::PrologSize` in bytes (`0` for leaf functions without `.xdata` prologues).
    pub prolog_size: u8,
    /// Total fixed stack allocation bytes computed from `.xdata` unwind codes.
    pub stack_alloc_bytes: u64,
    /// Frame pointer register name if `frame_reg != 0` (e.g. `Some("rbp")`).
    pub frame_reg: Option<String>,
    /// True if `[target_rva, target_rva + steal_len)` intersects `[primary_rva, primary_rva + prolog_size)`.
    pub overlaps_prolog: bool,
    /// True if the detour splits `.xdata`'s prologue mid-way (jump-back lands strictly inside
    /// `[primary_rva, primary_rva + prolog_size)`, or target begins mid-prologue).
    pub splits_prolog: bool,
    /// All `.xdata` prologue unwind codes overlapping the stolen range.
    pub overlapping_codes: Vec<UnwindOverlap>,
    /// True if `UNW_FLAG_EHANDLER` is set.
    pub has_ehandler: bool,
    /// True if `UNW_FLAG_UHANDLER` is set.
    pub has_uhandler: bool,
    /// Classified Win64 exception handler kind (`None`, `CxxFrameHandler3`, `CxxFrameHandler4`, `CScopeTable`, `Unknown`).
    pub eh_kind: EhKind,
    /// Exception handler RVA if present.
    pub handler_rva: Option<u32>,
    /// True if the function has chained cold/split chunks (`UNW_FLAG_CHAININFO`).
    pub has_cold_chunks: bool,
    /// Non-contiguous chained cold chunks belonging to this function.
    pub cold_chunks: Vec<AddrRange>,
    /// True if `target_rva` itself lies inside a chained cold chunk instead of the primary chunk.
    pub target_in_cold_chunk: bool,
}

/// Win64 ABI and LTCG custom calling-convention register liveness report at `target_rva`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LivenessAudit {
    /// Canonical register names read before being written at entry (excluding prologue non-volatile saves
    /// and stack-alignment dummy pushes).
    pub entry_live_in_regs: Vec<String>,
    /// Non-volatile registers saved in the prologue (`push` / stack spill) prior to clobbering.
    pub callee_saved_regs: Vec<String>,
    /// Subset of `entry_live_in_regs` outside standard Win64 ABI argument registers
    /// (`rcx`, `rdx`, `r8`, `r9`, `xmm0..3`), flagging custom LTCG parameters or live `rax`/`r10`/`r11`.
    pub non_standard_live_in_regs: Vec<String>,
    /// True if `non_standard_live_in_regs` is non-empty.
    pub has_non_standard_abi: bool,
    /// Number of instructions inspected during entry liveness traversal.
    pub inspected_insns: usize,
}

/// Summary of `0xCC`/`0x90` hotpatch padding immediately preceding `target_rva`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotpatchPadding {
    /// Count of contiguous `0xCC`/`0x90` padding bytes immediately preceding `target_rva`
    /// inside the same executable section (excluding bytes inside other functions' chunks).
    pub preceding_pad_bytes: usize,
    /// Padding byte immediately before `target_rva` (`Some(0xCC)` or `Some(0x90)`), if any.
    pub pad_byte: Option<u8>,
    /// True if `>= 5` bytes of preceding padding exist AND the first instruction at `target_rva`
    /// is at least 2 bytes (allowing a 2-byte `EB F9` short hotpatch jump into a 5-byte `E9` stub).
    pub supports_short_hotpatch_5b: bool,
    /// True if `>= 14` bytes of preceding padding exist AND the first instruction at `target_rva`
    /// is at least 2 bytes (allowing a 2-byte short jump into a 14-byte `FF 25` stub).
    pub supports_hotpatch_14b: bool,
}

/// A contiguous `0xCC`/`0x90` code cave found inside an executable section within ±2 GiB.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaveMatch {
    /// Executable section name (e.g. `".text"`).
    pub section: String,
    /// Start RVA of the free slack run.
    pub rva: u32,
    /// Length of the slack run in bytes.
    pub size: u32,
    /// Signed byte offset from `target_rva + 5` to `rva`.
    pub distance_from_target: i64,
    /// Dominant fill byte (`0xCC` or `0x90`).
    pub fill_byte: u8,
}

/// ±2 GiB executable cave & trampoline bridging feasibility report for `rel32` detours.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaveFeasibility {
    /// True if at least one `0xCC`/`0x90` slack run `>= min_cave_bytes` exists in an executable
    /// section within ±2 GiB of `target_rva`.
    pub has_in_section_cave: bool,
    /// True if an executable section has `>= min_cave_bytes` of 4 KiB page-tail slack within ±2 GiB.
    pub has_section_tail_slack: bool,
    /// True if `rel32` ±2 GiB trampoline bridging is feasible in-module (either via an in-section
    /// `0xCC`/`0x90` cave or executable section page-tail slack).
    pub rel32_reachable: bool,
    /// Nearest `0xCC`/`0x90` cave within ±2 GiB, if any.
    pub nearest_cave: Option<CaveMatch>,
    /// Number of `0xCC`/`0x90` caves (`>= min_cave_bytes`) within ±2 GiB.
    pub cave_count: usize,
    /// Largest `0xCC`/`0x90` cave size found within ±2 GiB (`0` if none).
    pub largest_cave_size: u32,
    /// Available 4 KiB page-tail slack bytes in the nearest reachable executable section.
    pub section_tail_slack_bytes: u32,
    /// RVA of the nearest executable section page-tail slack (`>= min_cave_bytes`), if any.
    pub nearest_section_tail_rva: Option<u32>,
}

/// Complete prologue, stolen-byte, relocation, branch-hazard, `.xdata` unwind, ABI liveness,
/// hotpatch-padding, and ±2 GiB cave audit for a single Win64 inline detour target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetourAudit {
    /// Audited target RVA.
    pub target_rva: u32,
    /// Preferred virtual address (`pe.rva_to_va(target_rva)`).
    pub target_va: u64,
    /// Owning function's primary entry RVA (`Some(rva)` if contained in a known function).
    pub func_primary_rva: Option<u32>,
    /// True if `target_rva` is strictly inside a function rather than at its primary entry.
    pub is_mid_function: bool,
    /// Detour patch encoding (`Rel32_5B` or `Abs64_14B`).
    pub kind: DetourKind,
    /// Minimum bytes required by `kind` (`5` or `14`).
    pub patch_size: usize,
    /// Maximum contiguous bytes available from `target_rva` to the end of its containing chunk/section.
    pub available_bytes: usize,
    /// Minimal whole-instruction stolen byte count covering `patch_size` (or total decoded bytes if `too_short`).
    pub steal_len: usize,
    /// True if the function/chunk ended before `patch_size` bytes could be stolen.
    pub too_short: bool,
    /// Aggregate safety verdict for this detour encoding.
    pub verdict: Verdict,
    /// Decoded instructions covered by `steal_len`.
    pub stolen_insns: Vec<StolenInsn>,
    /// Concatenated raw stolen bytes (`len == steal_len`).
    pub stolen_bytes: Vec<u8>,
    /// Every RIP-relative memory operand or branch inside the stolen bytes.
    pub reloc_patches: Vec<RelocPatch>,
    /// Fatal branches/calls/code-refs landing inside `(target_rva, target_rva + steal_len)`.
    pub branch_hazards: Vec<BranchHazard>,
    /// Intra-function branches looping back to `target_rva + 0` (hook re-entry caution).
    pub entry_loop_branches: Vec<u32>,
    /// Instruction-level control-flow and encoding hazards inside stolen bytes.
    pub control_flow_hazards: Vec<ControlFlowHazard>,
    /// `.xdata` / `.pdata` unwind and cold-chunk integrity assessment.
    pub unwind: UnwindAudit,
    /// Win64 ABI and LTCG entry register liveness report.
    pub liveness: LivenessAudit,
    /// Preceding `0xCC`/`0x90` hotpatch padding report.
    pub hotpatch: HotpatchPadding,
    /// Executable ±2 GiB code-cave feasibility report.
    pub cave: CaveFeasibility,
    /// Human-readable audit explanations for the assigned `verdict`.
    pub reasons: Vec<String>,
}

impl DetourAudit {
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

/// Format an `iced_x86::Instruction` into Intel syntax.
pub(crate) fn format_insn_intel(insn: &Instruction) -> String {
    let mut formatter = IntelFormatter::new();
    let mut out = String::new();
    formatter.format(insn, &mut out);
    out
}

/// Canonical lowercase mnemonic string (e.g. `"lea"`, `"mov"`, `"jg"`).
pub(crate) fn mnemonic_name(m: Mnemonic) -> String {
    format!("{m:?}").to_ascii_lowercase()
}

/// Format a decoded [`pe64::UnwindOp`] into a concise human-readable label.
fn describe_unwind_op(op: UnwindOp) -> String {
    match op {
        UnwindOp::PushNonvol(r) => format!("UWOP_PUSH_NONVOL({})", reg_name(r)),
        UnwindOp::AllocLarge(n) => format!("UWOP_ALLOC_LARGE(0x{n:x})"),
        UnwindOp::AllocSmall(n) => format!("UWOP_ALLOC_SMALL(0x{n:x})"),
        UnwindOp::SetFpReg => "UWOP_SET_FPREG".to_string(),
        UnwindOp::SaveNonvol { reg, offset } => {
            format!("UWOP_SAVE_NONVOL({}, +0x{offset:x})", reg_name(reg))
        }
        UnwindOp::SaveNonvolFar { reg, offset } => {
            format!("UWOP_SAVE_NONVOL_FAR({}, +0x{offset:x})", reg_name(reg))
        }
        UnwindOp::Epilog { flags, size } => {
            format!("UWOP_EPILOG(flags=0x{flags:x}, size={size})")
        }
        UnwindOp::SpareCode => "UWOP_SPARE_CODE".to_string(),
        UnwindOp::SaveXmm128 { reg, offset } => {
            format!("UWOP_SAVE_XMM128(xmm{reg}, +0x{offset:x})")
        }
        UnwindOp::SaveXmm128Far { reg, offset } => {
            format!("UWOP_SAVE_XMM128_FAR(xmm{reg}, +0x{offset:x})")
        }
        UnwindOp::PushMachFrame(err) => format!("UWOP_PUSH_MACHFRAME(err={err})"),
    }
}

/// Determine the containing chunk end RVA and owning primary function RVA for `target_rva`.
pub(crate) fn resolve_chunk_bounds(
    pe: &Pe64,
    graph: &CallGraph,
    target_rva: u32,
) -> (Option<u32>, u32) {
    if let Some(gf) = graph.func_containing(target_rva) {
        if let Some(chunk) = gf.chunks.iter().find(|c| c.contains(target_rva)) {
            return (Some(gf.primary_rva), chunk.end);
        }
        return (Some(gf.primary_rva), gf.primary_end());
    }
    if let Some(pf) = pe.func_containing(target_rva) {
        if let Some(chunk) = pf.chunks.iter().find(|c| c.contains(target_rva)) {
            return (Some(pf.primary_rva), chunk.end);
        }
        return (Some(pf.primary_rva), pf.primary_end);
    }
    let mut sec_end = pe
        .section_of_rva(target_rva)
        .map(|s| s.virtual_address.saturating_add(s.file_backed_size()))
        .unwrap_or(target_rva);
    for gf in &graph.functions {
        for ch in &gf.chunks {
            if ch.start > target_rva && ch.start < sec_end {
                sec_end = ch.start;
            }
        }
    }
    for pf in &pe.functions {
        for ch in &pf.chunks {
            if ch.start > target_rva && ch.start < sec_end {
                sec_end = ch.start;
            }
        }
    }
    (None, sec_end)
}

/// Inspect contiguous `0xCC`/`0x90` hotpatch padding immediately preceding `target_rva`.
pub fn check_hotpatch_padding(pe: &Pe64, graph: &CallGraph, target_rva: u32) -> HotpatchPadding {
    let Some(sec) = pe.section_of_rva(target_rva) else {
        return HotpatchPadding {
            preceding_pad_bytes: 0,
            pad_byte: None,
            supports_short_hotpatch_5b: false,
            supports_hotpatch_14b: false,
        };
    };
    if !sec.is_exec() {
        return HotpatchPadding {
            preceding_pad_bytes: 0,
            pad_byte: None,
            supports_short_hotpatch_5b: false,
            supports_hotpatch_14b: false,
        };
    }

    let mut pad_count = 0usize;
    let mut first_pad_byte = None;
    let mut cur = target_rva;
    while cur > sec.virtual_address && pad_count < MAX_HOTPATCH_LOOKBACK {
        cur -= 1;
        // Stop if this preceding byte belongs to another function's body.
        if graph.func_containing(cur).is_some() || pe.func_containing(cur).is_some() {
            break;
        }
        let Some(b) = pe.read_u8(cur) else {
            break;
        };
        if b == 0xCC || b == 0x90 {
            if first_pad_byte.is_none() {
                first_pad_byte = Some(b);
            }
            pad_count += 1;
        } else {
            break;
        }
    }

    // Short 2-byte `EB xx` hotpatch jump requires the entry instruction itself to be >= 2 bytes
    // (or >= 2 bytes available without colliding with a branch into +1) and enough slack before entry.
    let first_insn_at_least_2b = pe
        .slice_rva(target_rva, 15.min(sec.rva_end().saturating_sub(target_rva) as usize))
        .map(|bytes| {
            let mut dec = Decoder::with_ip(64, bytes, pe.rva_to_va(target_rva), DecoderOptions::NONE);
            if dec.can_decode() {
                let insn = dec.decode();
                !insn.is_invalid() && insn.len() >= 2 && insn.flow_control() != FlowControl::Return
            } else {
                false
            }
        })
        .unwrap_or(false);

    HotpatchPadding {
        preceding_pad_bytes: pad_count,
        pad_byte: first_pad_byte,
        supports_short_hotpatch_5b: pad_count >= 5 && first_insn_at_least_2b,
        supports_hotpatch_14b: pad_count >= 14 && first_insn_at_least_2b,
    }
}

/// Free space for trampolines in the executable sections of one image. Finding it means scanning
/// all code, so callers with many targets build this once.
pub(crate) struct CaveMap<'a> {
    /// `0xCC`/`0x90` runs outside known functions: `(section, rva, size, fill byte)`.
    runs: Vec<(&'a str, u32, u32, u8)>,
    /// Page-tail slack after each section: `(rva, size)`.
    tails: Vec<(u32, u32)>,
}

impl<'a> CaveMap<'a> {
    pub(crate) fn build(pe: &'a Pe64, graph: &CallGraph, min_cave_bytes: u32) -> Self {
        let min_bytes = min_cave_bytes.max(1);
        let mut runs = Vec::new();
        let mut tails = Vec::new();
        for sec in pe.exec_sections() {
            let bytes = pe.section_bytes(sec);
            let base_rva = sec.virtual_address;

            // 1. Scan contiguous 0xCC / 0x90 runs outside known function chunks.
            let mut i = 0usize;
            while i < bytes.len() {
                let start = i;
                let mut cc_cnt = 0usize;
                let mut nop_cnt = 0usize;
                while i < bytes.len() && (bytes[i] == 0xCC || bytes[i] == 0x90) {
                    let rva = base_rva.saturating_add(i as u32);
                    if graph.func_containing(rva).is_some() || pe.func_containing(rva).is_some() {
                        break;
                    }
                    if bytes[i] == 0xCC {
                        cc_cnt += 1;
                    } else {
                        nop_cnt += 1;
                    }
                    i += 1;
                }
                let run_len = (i - start) as u32;
                if run_len >= min_bytes {
                    let fill_byte = if cc_cnt >= nop_cnt { 0xCC } else { 0x90 };
                    let cave_rva = base_rva.saturating_add(start as u32);
                    runs.push((sec.name.as_str(), cave_rva, run_len, fill_byte));
                }
                if i == start {
                    // Not slack, or a byte inside a function chunk; advance past it.
                    i += 1;
                }
            }

            // 2. Executable section 4 KiB page-tail slack (`[va + mapped_size, align_up(4096))`),
            //    clamped to the next section start and `pe.size_of_image`.
            let mapped_end = sec.rva_end();
            let next_sec_rva = pe
                .sections
                .iter()
                .filter_map(|s| (s.virtual_address >= mapped_end).then_some(s.virtual_address))
                .min()
                .unwrap_or(pe.size_of_image);
            let limit_end = pe.size_of_image.min(next_sec_rva);
            let page_aligned_end = ((mapped_end.saturating_add(0xFFF)) & !0xFFF).min(limit_end);
            let tail_slack = page_aligned_end.saturating_sub(mapped_end);
            if tail_slack >= min_bytes {
                tails.push((mapped_end, tail_slack));
            }
        }
        Self { runs, tails }
    }

    /// Distance from the end of a 5-byte `rel32` jump at `target_rva`, if it can be encoded.
    fn distance(target_rva: u32, cave_rva: u32) -> Option<i64> {
        let dist = i64::from(cave_rva) - (i64::from(target_rva) + 5);
        (REL32_MIN_DIST..=REL32_MAX_DIST).contains(&dist).then_some(dist)
    }

    /// Same as [`CaveFeasibility::rel32_reachable`] of [`CaveMap::feasibility`], but cheap.
    pub(crate) fn rel32_reachable(&self, target_rva: u32) -> bool {
        let runs = self.runs.iter().map(|r| r.1);
        let tails = self.tails.iter().map(|t| t.0);
        runs.chain(tails)
            .any(|rva| Self::distance(target_rva, rva).is_some())
    }

    pub(crate) fn feasibility(&self, target_rva: u32) -> CaveFeasibility {
        let mut cave_count = 0usize;
        let mut largest_cave_size = 0u32;
        let mut nearest_cave: Option<CaveMatch> = None;
        for &(section, rva, size, fill_byte) in &self.runs {
            let Some(dist) = Self::distance(target_rva, rva) else {
                continue;
            };
            cave_count += 1;
            largest_cave_size = largest_cave_size.max(size);
            let is_nearer = nearest_cave.as_ref().is_none_or(|cur| {
                (dist.abs(), rva) < (cur.distance_from_target.abs(), cur.rva)
            });
            if is_nearer {
                nearest_cave = Some(CaveMatch {
                    section: section.to_string(),
                    rva,
                    size,
                    distance_from_target: dist,
                    fill_byte,
                });
            }
        }
        let nearest_tail = self
            .tails
            .iter()
            .filter_map(|&(rva, size)| Some((Self::distance(target_rva, rva)?.abs(), rva, size)))
            .min_by_key(|&(dist, ..)| dist);

        let has_in_section_cave = cave_count > 0;
        let has_section_tail_slack = nearest_tail.is_some();
        CaveFeasibility {
            has_in_section_cave,
            has_section_tail_slack,
            rel32_reachable: has_in_section_cave || has_section_tail_slack,
            nearest_cave,
            cave_count,
            largest_cave_size,
            section_tail_slack_bytes: nearest_tail.map_or(0, |(_, _, size)| size),
            nearest_section_tail_rva: nearest_tail.map(|(_, rva, _)| rva),
        }
    }
}

/// Scan executable sections for free `0xCC`/`0x90` slack runs `>= min_cave_bytes` (excluding bytes
/// inside known function chunks) and 4 KiB section page-tail slack within ±2 GiB of `target_rva`.
pub fn check_cave_feasibility(
    pe: &Pe64,
    graph: &CallGraph,
    target_rva: u32,
    min_cave_bytes: u32,
) -> CaveFeasibility {
    CaveMap::build(pe, graph, min_cave_bytes).feasibility(target_rva)
}

/// Canonical architectural register metadata for Win64 ABI liveness tracking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RegClass {
    /// Standard Win64 ABI argument register (`rcx`, `rdx`, `r8`, `r9`, `xmm0..3`).
    StandardWin64Arg,
    /// Volatile non-argument register (`rax`, `r10`, `r11`, `xmm4`, `xmm5`).
    VolatileNonArg,
    /// Non-volatile callee-saved register (`rbx`, `rbp`, `rsi`, `rdi`, `r12..r15`, `xmm6..15`).
    NonVolatile,
}

#[derive(Debug, Clone, Copy)]
struct CanonReg {
    id: u8,
    name: &'static str,
    class: RegClass,
    full_write_width: bool,
}

/// Map an `iced_x86::Register` to its canonical 64-bit GPR or 128-bit XMM register descriptor.
/// Returns `None` for stack/IP/segment/control/debug/flag registers.
fn canonicalize_register(reg: Register) -> Option<CanonReg> {
    use RegClass::*;
    let (id, name, class, full_write_width) = match reg {
        Register::RAX | Register::EAX => (0, "rax", VolatileNonArg, true),
        Register::AX | Register::AL | Register::AH => (0, "rax", VolatileNonArg, false),

        Register::RCX | Register::ECX => (1, "rcx", StandardWin64Arg, true),
        Register::CX | Register::CL | Register::CH => (1, "rcx", StandardWin64Arg, false),

        Register::RDX | Register::EDX => (2, "rdx", StandardWin64Arg, true),
        Register::DX | Register::DL | Register::DH => (2, "rdx", StandardWin64Arg, false),

        Register::RBX | Register::EBX => (3, "rbx", NonVolatile, true),
        Register::BX | Register::BL | Register::BH => (3, "rbx", NonVolatile, false),

        Register::RBP | Register::EBP => (4, "rbp", NonVolatile, true),
        Register::BP | Register::BPL => (4, "rbp", NonVolatile, false),

        Register::RSI | Register::ESI => (5, "rsi", NonVolatile, true),
        Register::SI | Register::SIL => (5, "rsi", NonVolatile, false),

        Register::RDI | Register::EDI => (6, "rdi", NonVolatile, true),
        Register::DI | Register::DIL => (6, "rdi", NonVolatile, false),

        Register::R8 | Register::R8D => (7, "r8", StandardWin64Arg, true),
        Register::R8W | Register::R8L => (7, "r8", StandardWin64Arg, false),

        Register::R9 | Register::R9D => (8, "r9", StandardWin64Arg, true),
        Register::R9W | Register::R9L => (8, "r9", StandardWin64Arg, false),

        Register::R10 | Register::R10D => (9, "r10", VolatileNonArg, true),
        Register::R10W | Register::R10L => (9, "r10", VolatileNonArg, false),

        Register::R11 | Register::R11D => (10, "r11", VolatileNonArg, true),
        Register::R11W | Register::R11L => (10, "r11", VolatileNonArg, false),

        Register::R12 | Register::R12D => (11, "r12", NonVolatile, true),
        Register::R12W | Register::R12L => (11, "r12", NonVolatile, false),

        Register::R13 | Register::R13D => (12, "r13", NonVolatile, true),
        Register::R13W | Register::R13L => (12, "r13", NonVolatile, false),

        Register::R14 | Register::R14D => (13, "r14", NonVolatile, true),
        Register::R14W | Register::R14L => (13, "r14", NonVolatile, false),

        Register::R15 | Register::R15D => (14, "r15", NonVolatile, true),
        Register::R15W | Register::R15L => (14, "r15", NonVolatile, false),

        Register::XMM0 | Register::YMM0 | Register::ZMM0 => (16, "xmm0", StandardWin64Arg, true),
        Register::XMM1 | Register::YMM1 | Register::ZMM1 => (17, "xmm1", StandardWin64Arg, true),
        Register::XMM2 | Register::YMM2 | Register::ZMM2 => (18, "xmm2", StandardWin64Arg, true),
        Register::XMM3 | Register::YMM3 | Register::ZMM3 => (19, "xmm3", StandardWin64Arg, true),
        Register::XMM4 | Register::YMM4 | Register::ZMM4 => (20, "xmm4", VolatileNonArg, true),
        Register::XMM5 | Register::YMM5 | Register::ZMM5 => (21, "xmm5", VolatileNonArg, true),
        Register::XMM6 | Register::YMM6 | Register::ZMM6 => (22, "xmm6", NonVolatile, true),
        Register::XMM7 | Register::YMM7 | Register::ZMM7 => (23, "xmm7", NonVolatile, true),
        Register::XMM8 | Register::YMM8 | Register::ZMM8 => (24, "xmm8", NonVolatile, true),
        Register::XMM9 | Register::YMM9 | Register::ZMM9 => (25, "xmm9", NonVolatile, true),
        Register::XMM10 | Register::YMM10 | Register::ZMM10 => (26, "xmm10", NonVolatile, true),
        Register::XMM11 | Register::YMM11 | Register::ZMM11 => (27, "xmm11", NonVolatile, true),
        Register::XMM12 | Register::YMM12 | Register::ZMM12 => (28, "xmm12", NonVolatile, true),
        Register::XMM13 | Register::YMM13 | Register::ZMM13 => (29, "xmm13", NonVolatile, true),
        Register::XMM14 | Register::YMM14 | Register::ZMM14 => (30, "xmm14", NonVolatile, true),
        Register::XMM15 | Register::YMM15 | Register::ZMM15 => (31, "xmm15", NonVolatile, true),
        _ => return None,
    };
    Some(CanonReg {
        id,
        name,
        class,
        full_write_width,
    })
}

/// Detect x86-64 self-zeroing idioms (`xor r, r`, `sub r, r`, `pxor x, x`, `vpxor x, y, y`, etc.),
/// returning the canonical register ID that is purely written (zeroed) without being live-in.
fn zeroing_idiom_reg(insn: &Instruction) -> Option<CanonReg> {
    let m = insn.mnemonic();
    let is_zero_op = matches!(
        m,
        Mnemonic::Xor
            | Mnemonic::Sub
            | Mnemonic::Pxor
            | Mnemonic::Xorps
            | Mnemonic::Xorpd
            | Mnemonic::Vpxor
            | Mnemonic::Vpxord
            | Mnemonic::Vpxorq
            | Mnemonic::Vxorps
            | Mnemonic::Vxorpd
    );
    if !is_zero_op {
        return None;
    }
    match insn.op_count() {
        2 if insn.op0_kind() == OpKind::Register
            && insn.op1_kind() == OpKind::Register
            && insn.op0_register() == insn.op1_register() =>
        {
            canonicalize_register(insn.op0_register())
        }
        3 if insn.op0_kind() == OpKind::Register
            && insn.op1_kind() == OpKind::Register
            && insn.op2_kind() == OpKind::Register
            && insn.op1_register() == insn.op2_register() =>
        {
            canonicalize_register(insn.op0_register())
        }
        _ => None,
    }
}

/// True if `insn` is a Win64 prologue stack save of a non-volatile register (`push rbx`,
/// `mov [rsp+off], rbx`, `mov [rax+off], rbx` where `rax` aliases `rsp`, `movaps [rsp+off], xmm6`),
/// returning that register.
fn prologue_nonvol_save_reg(insn: &Instruction, rsp_aliases: u32) -> Option<CanonReg> {
    if insn.mnemonic() == Mnemonic::Push
        && insn.op_count() == 1
        && insn.op0_kind() == OpKind::Register
    {
        let cr = canonicalize_register(insn.op0_register())?;
        if cr.class == RegClass::NonVolatile {
            return Some(cr);
        }
    }
    let is_store = matches!(
        insn.mnemonic(),
        Mnemonic::Mov
            | Mnemonic::Movaps
            | Mnemonic::Movups
            | Mnemonic::Movdqa
            | Mnemonic::Movdqu
            | Mnemonic::Vmovaps
            | Mnemonic::Vmovups
            | Mnemonic::Vmovdqa
            | Mnemonic::Vmovdqu
    );
    if is_store
        && insn.op_count() == 2
        && insn.op0_kind() == OpKind::Memory
        && insn.op1_kind() == OpKind::Register
        && insn.memory_index() == Register::None
    {
        let base = insn.memory_base();
        let base_is_stack = matches!(base, Register::RSP | Register::RBP)
            || canonicalize_register(base).is_some_and(|b| (rsp_aliases & (1u32 << b.id)) != 0);
        if base_is_stack {
            let cr = canonicalize_register(insn.op1_register())?;
            if cr.class == RegClass::NonVolatile {
                return Some(cr);
            }
        }
    }
    None
}

/// True if `insn` copies `rsp` (or `lea reg, [rsp + disp]`) into a 64-bit register, returning that register.
fn rsp_alias_def_reg(insn: &Instruction) -> Option<CanonReg> {
    if insn.op_count() != 2 || insn.op0_kind() != OpKind::Register {
        return None;
    }
    let dst = canonicalize_register(insn.op0_register())?;
    if !dst.full_write_width {
        return None;
    }
    let is_mov_rsp = insn.mnemonic() == Mnemonic::Mov
        && insn.op1_kind() == OpKind::Register
        && insn.op1_register() == Register::RSP;
    let is_lea_rsp = insn.mnemonic() == Mnemonic::Lea
        && insn.op1_kind() == OpKind::Memory
        && insn.memory_base() == Register::RSP
        && insn.memory_index() == Register::None;
    if is_mov_rsp || is_lea_rsp {
        Some(dst)
    } else {
        None
    }
}

/// True if `insn` is a 1-byte LLVM/MSVC dummy stack-alignment `push rax` (or `push <vol_reg>`)
/// encoded as `UWOP_ALLOC_SMALL(8)` in `.xdata`, or `push rax` immediately followed by writing `rax`.
fn is_dummy_stack_alloc_push(
    insn: &Instruction,
    insn_end_offset: usize,
    unwind: Option<&UnwindInfo>,
    next_insn: Option<&Instruction>,
) -> bool {
    if insn.mnemonic() != Mnemonic::Push
        || insn.op_count() != 1
        || insn.op0_kind() != OpKind::Register
    {
        return false;
    }
    let Some(cr) = canonicalize_register(insn.op0_register()) else {
        return false;
    };
    if cr.class == RegClass::NonVolatile {
        return false;
    }
    // Authoritative `.xdata` proof: `push <volatile_reg>` encoded as `UWOP_ALLOC_SMALL(8)`.
    if let Some(ui) = unwind {
        if ui.codes.iter().any(|c| {
            usize::from(c.code_offset) == insn_end_offset && matches!(c.op, UnwindOp::AllocSmall(8))
        }) {
            return true;
        }
    }
    // Heuristic fallback for non-.pdata functions: `push rax` at entry immediately followed by
    // unconditionally writing `rax`/`eax` (classic 1-byte `sub rsp, 8` idiom).
    if cr.id == 0 && insn_end_offset <= 16 {
        if let Some(next) = next_insn {
            if matches!(
                next.mnemonic(),
                Mnemonic::Mov | Mnemonic::Lea | Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd
            ) && next.op_count() >= 2
                && next.op0_kind() == OpKind::Register
            {
                if let Some(nc) = canonicalize_register(next.op0_register()) {
                    if nc.id == 0 && nc.full_write_width {
                        return true;
                    }
                }
            }
            if let Some(zc) = zeroing_idiom_reg(next) {
                if zc.id == 0 {
                    return true;
                }
            }
        }
    }
    false
}

/// Decode entry instructions starting at `target_rva` to determine which registers are read before
/// being written (`entry_live_in_regs`) and flag any non-standard Win64 ABI / LTCG live-in registers.
pub fn audit_entry_liveness(pe: &Pe64, graph: &CallGraph, target_rva: u32) -> LivenessAudit {
    let empty = LivenessAudit {
        entry_live_in_regs: Vec::new(),
        callee_saved_regs: Vec::new(),
        non_standard_live_in_regs: Vec::new(),
        has_non_standard_abi: false,
        inspected_insns: 0,
    };
    if !pe.is_exec_rva(target_rva) {
        return empty;
    }

    let (primary_rva, chunk_end) = resolve_chunk_bounds(pe, graph, target_rva);
    let avail = chunk_end.saturating_sub(target_rva) as usize;
    if avail == 0 {
        return empty;
    }
    let slice_len = avail.min(256);
    let Some(bytes) = pe.slice_rva(target_rva, slice_len) else {
        return empty;
    };

    let unwind_info = if primary_rva == Some(target_rva) {
        pe.func_containing(target_rva).and_then(|f| f.unwind.as_ref())
    } else {
        None
    };

    // Decode linear instruction list for the chunk slice so we can index forward jump targets cleanly.
    let base_va = pe.rva_to_va(target_rva);
    let mut decoder = Decoder::with_ip(64, bytes, base_va, DecoderOptions::NONE);
    let mut insns: Vec<(usize, Instruction)> = Vec::new();
    let mut offset_to_idx: hashbrown::HashMap<
        usize,
        usize,
        std::collections::hash_map::RandomState,
    > = hashbrown::HashMap::with_hasher(std::collections::hash_map::RandomState::new());

    while decoder.can_decode() && insns.len() < MAX_LIVENESS_INSNS * 2 {
        let insn = decoder.decode();
        let off = (insn.ip() - base_va) as usize;
        offset_to_idx.insert(off, insns.len());
        insns.push((off, insn));
        if insn.is_invalid()
            || insn.code() == Code::Int3
            || matches!(
                insn.mnemonic(),
                Mnemonic::Int | Mnemonic::Ud0 | Mnemonic::Ud1 | Mnemonic::Ud2 | Mnemonic::Hlt
            )
        {
            break;
        }
    }

    if insns.is_empty() {
        return empty;
    }

    let mut info_factory = InstructionInfoFactory::new();
    let mut live_in: BTreeSet<&'static str> = BTreeSet::new();
    let mut non_standard: BTreeSet<&'static str> = BTreeSet::new();
    let mut callee_saved: BTreeSet<&'static str> = BTreeSet::new();

    // Bounded forward CFG walk (stopping at calls, returns, indirect branches, and backward loops).
    // State = (insn_index, defined_reg_bitmask, rsp_aliases_bitmask).
    let mut stack: Vec<(usize, u32, u32)> = vec![(0, 0u32, 0u32)];
    let mut visited: hashbrown::HashSet<
        (usize, u32, u32),
        std::collections::hash_map::RandomState,
    > = hashbrown::HashSet::with_hasher(std::collections::hash_map::RandomState::new());
    let mut steps = 0usize;

    while let Some((mut idx, mut defined, mut rsp_aliases)) = stack.pop() {
        while idx < insns.len() && steps < MAX_LIVENESS_INSNS {
            if !visited.insert((idx, defined, rsp_aliases)) {
                break;
            }
            let (off, insn) = insns[idx];
            if insn.is_invalid()
                || insn.code() == Code::Int3
                || matches!(
                    insn.mnemonic(),
                    Mnemonic::Int | Mnemonic::Ud0 | Mnemonic::Ud1 | Mnemonic::Ud2 | Mnemonic::Hlt
                )
            {
                break;
            }
            steps += 1;

            let next_insn = insns.get(idx + 1).map(|(_, i)| i);
            let end_off = off + insn.len();

            // 1. Dummy stack-alignment `push rax` / `UWOP_ALLOC_SMALL(8)`.
            if is_dummy_stack_alloc_push(&insn, end_off, unwind_info, next_insn) {
                idx += 1;
                continue;
            }

            // 2. Non-volatile register prologue save (`push rbx`, `mov [rsp+off], rbx`,
            //    or MSVC `mov rax, rsp; mov [rax+off], rbx`).
            if let Some(saved) = prologue_nonvol_save_reg(&insn, rsp_aliases) {
                let bit = 1u32 << saved.id;
                if (defined & bit) == 0 {
                    callee_saved.insert(saved.name);
                    // Note: saving does NOT define the register; if later read before write,
                    // it will still be caught as live-in!
                    idx += 1;
                    continue;
                }
            }

            // 3. Zeroing idiom (`xor eax, eax`, `pxor xmm0, xmm0`, ...): pure write, no read.
            if let Some(zeroed) = zeroing_idiom_reg(&insn) {
                if zeroed.full_write_width {
                    let bit = 1u32 << zeroed.id;
                    defined |= bit;
                    rsp_aliases &= !bit;
                }
                idx += 1;
                continue;
            }

            // 4. Inspect reads and writes via `InstructionInfoFactory`.
            let info = info_factory.info(&insn);
            let mut newly_defined = 0u32;
            let mut written_any = 0u32;

            for used in info.used_registers() {
                let Some(cr) = canonicalize_register(used.register()) else {
                    continue;
                };
                let bit = 1u32 << cr.id;
                let is_read = matches!(
                    used.access(),
                    OpAccess::Read
                        | OpAccess::CondRead
                        | OpAccess::ReadWrite
                        | OpAccess::ReadCondWrite
                );
                let is_uncond_write =
                    matches!(used.access(), OpAccess::Write | OpAccess::ReadWrite);
                let is_any_write = matches!(
                    used.access(),
                    OpAccess::Write
                        | OpAccess::CondWrite
                        | OpAccess::ReadWrite
                        | OpAccess::ReadCondWrite
                );

                if is_read && (defined & bit) == 0 {
                    live_in.insert(cr.name);
                    if cr.class != RegClass::StandardWin64Arg {
                        non_standard.insert(cr.name);
                    }
                }
                if is_uncond_write && cr.full_write_width {
                    newly_defined |= bit;
                }
                if is_any_write {
                    written_any |= bit;
                }
            }

            defined |= newly_defined;
            rsp_aliases &= !written_any;
            if let Some(alias_dst) = rsp_alias_def_reg(&insn) {
                rsp_aliases |= 1u32 << alias_dst.id;
            }

            // 5. Advance control flow (stop at calls/returns/indirect jumps/backward loops).
            match insn.flow_control() {
                FlowControl::Next => {
                    idx += 1;
                }
                FlowControl::ConditionalBranch => {
                    let target_va = insn.near_branch_target();
                    if target_va > insn.ip() {
                        let target_off = (target_va - base_va) as usize;
                        if let Some(&target_idx) = offset_to_idx.get(&target_off) {
                            if stack.len() < 8 {
                                stack.push((target_idx, defined, rsp_aliases));
                            }
                        }
                    }
                    // Continue fallthrough path.
                    idx += 1;
                }
                FlowControl::UnconditionalBranch => {
                    let target_va = insn.near_branch_target();
                    if target_va > insn.ip() {
                        let target_off = (target_va - base_va) as usize;
                        if let Some(&target_idx) = offset_to_idx.get(&target_off) {
                            idx = target_idx;
                            continue;
                        }
                    }
                    break;
                }
                FlowControl::Call
                | FlowControl::IndirectCall
                | FlowControl::Return
                | FlowControl::IndirectBranch
                | FlowControl::Interrupt
                | FlowControl::Exception
                | FlowControl::XbeginXabortXend => break,
            }
        }
    }

    LivenessAudit {
        entry_live_in_regs: live_in.into_iter().map(str::to_string).collect(),
        callee_saved_regs: callee_saved.into_iter().map(str::to_string).collect(),
        has_non_standard_abi: !non_standard.is_empty(),
        non_standard_live_in_regs: non_standard.into_iter().map(str::to_string).collect(),
        inspected_insns: steps,
    }
}

/// Perform `.xdata` / `.pdata` unwind integrity verification for a detour at `target_rva`
/// stealing `steal_len` bytes.
fn build_unwind_audit(
    pe: &Pe64,
    graph: &CallGraph,
    target_rva: u32,
    steal_len: usize,
) -> UnwindAudit {
    let pe_func = pe.func_containing(target_rva);
    let gf = graph.func_containing(target_rva);

    let (has_cold_chunks, cold_chunks, target_in_cold_chunk) = if let Some(pf) = pe_func {
        let cold: Vec<AddrRange> = pf.chunks.iter().skip(1).copied().collect();
        let in_cold = cold.iter().any(|c| c.contains(target_rva));
        (!cold.is_empty(), cold, in_cold)
    } else if let Some(g) = gf {
        let cold: Vec<AddrRange> = g.chunks.iter().skip(1).copied().collect();
        let in_cold = cold.iter().any(|c| c.contains(target_rva));
        (!cold.is_empty(), cold, in_cold)
    } else {
        (false, Vec::new(), false)
    };

    let Some(pf) = pe_func else {
        return UnwindAudit {
            has_pdata: false,
            has_unwind_info: false,
            prolog_size: 0,
            stack_alloc_bytes: 0,
            frame_reg: None,
            overlaps_prolog: false,
            splits_prolog: false,
            overlapping_codes: Vec::new(),
            has_ehandler: false,
            has_uhandler: false,
            eh_kind: EhKind::None,
            handler_rva: None,
            has_cold_chunks,
            cold_chunks,
            target_in_cold_chunk,
        };
    };

    let Some(ui) = pf.unwind.as_ref() else {
        return UnwindAudit {
            has_pdata: true,
            has_unwind_info: false,
            prolog_size: 0,
            stack_alloc_bytes: 0,
            frame_reg: None,
            overlaps_prolog: false,
            splits_prolog: false,
            overlapping_codes: Vec::new(),
            has_ehandler: false,
            has_uhandler: false,
            eh_kind: EhKind::None,
            handler_rva: None,
            has_cold_chunks,
            cold_chunks,
            target_in_cold_chunk,
        };
    };

    let primary_rva = pf.primary_rva;
    let prolog_end = primary_rva.saturating_add(u32::from(ui.prolog_size));
    let steal_start = target_rva;
    let steal_end = target_rva.saturating_add(steal_len as u32);

    let overlaps_prolog =
        ui.prolog_size > 0 && steal_len > 0 && steal_start < prolog_end && steal_end > primary_rva;

    let splits_prolog = if !overlaps_prolog {
        false
    } else if target_rva == primary_rva {
        // Jump-back lands strictly inside `[primary_rva, primary_rva + prolog_size)`.
        steal_end < prolog_end
    } else {
        // Mid-prologue hook splits `.xdata` prologue by definition.
        true
    };

    let mut overlapping_codes = Vec::new();
    for entry in &ui.codes {
        // `UWOP_EPILOG` (UNWIND_INFO v2) encodes epilog length in `code_offset`, not a prologue offset.
        if matches!(entry.op, UnwindOp::Epilog { .. } | UnwindOp::SpareCode) {
            continue;
        }
        if entry.code_offset == 0 {
            continue;
        }
        let op_end_rva = primary_rva.saturating_add(u32::from(entry.code_offset));
        if op_end_rva > steal_start && op_end_rva <= steal_end {
            overlapping_codes.push(UnwindOverlap {
                code_offset: entry.code_offset,
                op_description: describe_unwind_op(entry.op),
                op: entry.op,
            });
        }
    }
    overlapping_codes.sort_unstable_by_key(|c| c.code_offset);

    let frame_reg = if ui.frame_reg != 0 {
        Some(reg_name(ui.frame_reg).to_string())
    } else {
        None
    };

    UnwindAudit {
        has_pdata: true,
        has_unwind_info: true,
        prolog_size: ui.prolog_size,
        stack_alloc_bytes: ui.stack_alloc_bytes(),
        frame_reg,
        overlaps_prolog,
        splits_prolog,
        overlapping_codes,
        has_ehandler: ui.has_ehandler(),
        has_uhandler: ui.has_uhandler(),
        eh_kind: ui.eh_kind,
        handler_rva: ui.handler_rva,
        has_cold_chunks,
        cold_chunks,
        target_in_cold_chunk,
    }
}

/// Audit an inline detour (`5B rel32` or `14B abs64 ff 25`) at `target_rva`.
pub fn audit_detour(
    pe: &Pe64,
    graph: &CallGraph,
    target_rva: u32,
    kind: DetourKind,
) -> DetourAudit {
    let patch_size = kind.patch_size();
    let target_va = pe.rva_to_va(target_rva);
    let (func_primary_rva, chunk_end) = resolve_chunk_bounds(pe, graph, target_rva);
    let is_mid_function = func_primary_rva.is_some_and(|p| p != target_rva);

    let hotpatch = check_hotpatch_padding(pe, graph, target_rva);
    let cave = check_cave_feasibility(pe, graph, target_rva, DEFAULT_MIN_CAVE_BYTES);

    // Reject non-executable or non-file-backed targets immediately.
    if !pe.is_exec_rva(target_rva) {
        let unwind = build_unwind_audit(pe, graph, target_rva, 0);
        let liveness = audit_entry_liveness(pe, graph, target_rva);
        return DetourAudit {
            target_rva,
            target_va,
            func_primary_rva,
            is_mid_function,
            kind,
            patch_size,
            available_bytes: 0,
            steal_len: 0,
            too_short: true,
            verdict: Verdict::Unsafe,
            stolen_insns: Vec::new(),
            stolen_bytes: Vec::new(),
            reloc_patches: Vec::new(),
            branch_hazards: Vec::new(),
            entry_loop_branches: Vec::new(),
            control_flow_hazards: vec![ControlFlowHazard {
                offset: 0,
                rva: target_rva,
                kind: ControlFlowHazardKind::TooShort,
                fatal: true,
                detail: format!(
                    "target RVA 0x{target_rva:x} is not inside an executable section"
                ),
            }],
            unwind,
            liveness,
            hotpatch,
            cave,
            reasons: vec![format!(
                "target RVA 0x{target_rva:x} is not inside an executable section"
            )],
        };
    }

    let available_bytes = chunk_end.saturating_sub(target_rva) as usize;
    let decode_cap = available_bytes.min(64);
    let code_slice = pe.slice_rva(target_rva, decode_cap).unwrap_or(&[]);

    let mut decoder = Decoder::with_ip(64, code_slice, target_va, DecoderOptions::NONE);
    let mut stolen_insns = Vec::new();
    let mut stolen_bytes = Vec::new();
    let mut reloc_patches = Vec::new();
    let mut control_flow_hazards = Vec::new();

    let mut steal_len = 0usize;
    let mut too_short = false;
    let mut saw_fatal_cf = false;
    let mut max_fwd_target_rva = 0u32;

    while steal_len < patch_size {
        if !decoder.can_decode() {
            too_short = true;
            break;
        }
        let insn = decoder.decode();
        let offset = (insn.ip() - target_va) as usize;
        let len = insn.len();
        if offset + len > code_slice.len() {
            too_short = true;
            break;
        }
        let insn_rva = target_rva.saturating_add(offset as u32);
        let raw = code_slice[offset..offset + len].to_vec();
        let text = format_insn_intel(&insn);
        let mnem = mnemonic_name(insn.mnemonic());

        let is_ip_rel = insn.is_ip_rel_memory_operand();
        let fc = insn.flow_control();
        let is_branch_or_call = matches!(
            fc,
            FlowControl::UnconditionalBranch
                | FlowControl::ConditionalBranch
                | FlowControl::IndirectBranch
                | FlowControl::Call
                | FlowControl::IndirectCall
        );

        stolen_insns.push(StolenInsn {
            offset,
            rva: insn_rva,
            len,
            bytes: raw.clone(),
            mnemonic: mnem.clone(),
            text: text.clone(),
            is_ip_rel,
            is_branch_or_call,
        });
        stolen_bytes.extend_from_slice(&raw);
        steal_len += len;

        // 1. Invalid / trap instruction checks.
        if insn.is_invalid() {
            saw_fatal_cf = true;
            control_flow_hazards.push(ControlFlowHazard {
                offset,
                rva: insn_rva,
                kind: ControlFlowHazardKind::InvalidInstruction,
                fatal: true,
                detail: format!("invalid x86-64 instruction at +{offset} (0x{insn_rva:x})"),
            });
            break;
        }
        if insn.code() == Code::Int3
            || matches!(
                insn.mnemonic(),
                Mnemonic::Int | Mnemonic::Ud0 | Mnemonic::Ud1 | Mnemonic::Ud2 | Mnemonic::Hlt
            )
        {
            saw_fatal_cf = true;
            control_flow_hazards.push(ControlFlowHazard {
                offset,
                rva: insn_rva,
                kind: ControlFlowHazardKind::TrapInstruction,
                fatal: true,
                detail: format!(
                    "trap/padding instruction `{text}` inside stolen bytes at +{offset}"
                ),
            });
            break;
        }

        let offsets = decoder.get_constant_offsets(&insn);

        // 2. RIP-relative memory operand check (`[rip + disp32]`).
        if is_ip_rel {
            let mem_va = insn.ip_rel_memory_address();
            let mem_rva = pe.va_to_rva(mem_va).unwrap_or(0);
            let reloc_kind = match fc {
                FlowControl::IndirectCall => RelocKind::RipRelIndirectCall,
                FlowControl::IndirectBranch => RelocKind::RipRelIndirectJump,
                _ => RelocKind::RipRelMemory,
            };
            reloc_patches.push(RelocPatch {
                offset,
                insn_len: len,
                kind: reloc_kind,
                target_rva: mem_rva,
                target_va: mem_va,
                mnemonic: mnem.clone(),
                text: text.clone(),
                disp_offset: offsets.displacement_offset(),
                disp_size: offsets.displacement_size(),
                complexity: RelocComplexity::SimpleRel32,
                targets_stolen_range: false, // backfilled after final `steal_len` is known
            });
        }

        // 3. Control-flow & near-branch checks.
        let next_rva = target_rva.saturating_add(steal_len as u32);
        match fc {
            FlowControl::Return => {
                let stealing_past = steal_len < patch_size;
                if stealing_past {
                    saw_fatal_cf = true;
                }
                control_flow_hazards.push(ControlFlowHazard {
                    offset,
                    rva: insn_rva,
                    kind: ControlFlowHazardKind::ReturnInStolenBytes,
                    fatal: stealing_past,
                    detail: if stealing_past {
                        format!(
                            "`{text}` at +{offset} terminates control flow before {patch_size}B patch window completes"
                        )
                    } else {
                        format!("`{text}` at +{offset} ends stolen instruction window")
                    },
                });
                if stealing_past && next_rva >= max_fwd_target_rva {
                    too_short = true;
                    break;
                }
            }
            FlowControl::UnconditionalBranch => {
                let br_va = insn.near_branch_target();
                let br_rva = pe.va_to_rva(br_va).unwrap_or(0);
                if br_rva > insn_rva && br_rva > max_fwd_target_rva {
                    max_fwd_target_rva = br_rva;
                }
                let is_short = offsets.immediate_size() == 1;
                let (rkind, complexity) = if is_short {
                    (RelocKind::ShortJumpRel8, RelocComplexity::RequiresExpansion)
                } else {
                    (RelocKind::NearJumpRel32, RelocComplexity::SimpleRel32)
                };
                reloc_patches.push(RelocPatch {
                    offset,
                    insn_len: len,
                    kind: rkind,
                    target_rva: br_rva,
                    target_va: br_va,
                    mnemonic: mnem.clone(),
                    text: text.clone(),
                    disp_offset: offsets.immediate_offset(),
                    disp_size: offsets.immediate_size(),
                    complexity,
                    targets_stolen_range: false,
                });
                if is_short {
                    control_flow_hazards.push(ControlFlowHazard {
                        offset,
                        rva: insn_rva,
                        kind: ControlFlowHazardKind::ShortBranchNeedsExpansion,
                        fatal: false,
                        detail: format!(
                            "short unconditional branch `{text}` at +{offset} requires rel8->rel32/abs64 expansion"
                        ),
                    });
                }
                if steal_len < patch_size {
                    saw_fatal_cf = true;
                    control_flow_hazards.push(ControlFlowHazard {
                        offset,
                        rva: insn_rva,
                        kind: ControlFlowHazardKind::UnconditionalJumpBeforePatchEnd,
                        fatal: true,
                        detail: format!(
                            "unconditional jump `{text}` at +{offset} ends control flow before {patch_size}B patch window completes"
                        ),
                    });
                    if next_rva >= max_fwd_target_rva {
                        too_short = true;
                        break;
                    }
                }
            }
            FlowControl::ConditionalBranch => {
                let br_va = insn.near_branch_target();
                let br_rva = pe.va_to_rva(br_va).unwrap_or(0);
                if br_rva > insn_rva && br_rva > max_fwd_target_rva {
                    max_fwd_target_rva = br_rva;
                }
                let is_short = offsets.immediate_size() <= 1;
                let (rkind, complexity) = if is_short {
                    (
                        RelocKind::ShortCondBranchRel8,
                        RelocComplexity::RequiresExpansion,
                    )
                } else {
                    (
                        RelocKind::NearCondBranchRel32,
                        RelocComplexity::SimpleRel32,
                    )
                };
                reloc_patches.push(RelocPatch {
                    offset,
                    insn_len: len,
                    kind: rkind,
                    target_rva: br_rva,
                    target_va: br_va,
                    mnemonic: mnem.clone(),
                    text: text.clone(),
                    disp_offset: offsets.immediate_offset(),
                    disp_size: offsets.immediate_size(),
                    complexity,
                    targets_stolen_range: false,
                });
                if is_short {
                    control_flow_hazards.push(ControlFlowHazard {
                        offset,
                        rva: insn_rva,
                        kind: ControlFlowHazardKind::ShortBranchNeedsExpansion,
                        fatal: false,
                        detail: format!(
                            "short conditional branch `{text}` at +{offset} requires rel8->rel32/abs64 expansion"
                        ),
                    });
                }
            }
            FlowControl::XbeginXabortXend if offsets.immediate_size() >= 4 => {
                let br_va = insn.near_branch_target();
                let br_rva = pe.va_to_rva(br_va).unwrap_or(0);
                if br_rva > insn_rva && br_rva > max_fwd_target_rva {
                    max_fwd_target_rva = br_rva;
                }
                reloc_patches.push(RelocPatch {
                    offset,
                    insn_len: len,
                    kind: RelocKind::NearCondBranchRel32,
                    target_rva: br_rva,
                    target_va: br_va,
                    mnemonic: mnem.clone(),
                    text: text.clone(),
                    disp_offset: offsets.immediate_offset(),
                    disp_size: offsets.immediate_size(),
                    complexity: RelocComplexity::SimpleRel32,
                    targets_stolen_range: false,
                });
            }
            FlowControl::Call => {
                let br_va = insn.near_branch_target();
                let br_rva = pe.va_to_rva(br_va).unwrap_or(0);
                reloc_patches.push(RelocPatch {
                    offset,
                    insn_len: len,
                    kind: RelocKind::NearCallRel32,
                    target_rva: br_rva,
                    target_va: br_va,
                    mnemonic: mnem.clone(),
                    text: text.clone(),
                    disp_offset: offsets.immediate_offset(),
                    disp_size: offsets.immediate_size(),
                    complexity: RelocComplexity::SimpleRel32,
                    targets_stolen_range: false,
                });
                control_flow_hazards.push(ControlFlowHazard {
                    offset,
                    rva: insn_rva,
                    kind: ControlFlowHazardKind::CallInStolenBytes,
                    fatal: false,
                    detail: format!(
                        "direct call `{text}` at +{offset} will push a trampoline return address"
                    ),
                });
            }
            FlowControl::IndirectBranch => {
                let stealing_past = steal_len < patch_size;
                if stealing_past {
                    saw_fatal_cf = true;
                }
                control_flow_hazards.push(ControlFlowHazard {
                    offset,
                    rva: insn_rva,
                    kind: ControlFlowHazardKind::IndirectJumpInStolenBytes,
                    fatal: stealing_past,
                    detail: format!(
                        "indirect jump `{text}` inside stolen bytes at +{offset}"
                    ),
                });
            }
            _ => {}
        }
    }

    if steal_len < patch_size {
        too_short = true;
    }
    if too_short {
        control_flow_hazards.push(ControlFlowHazard {
            offset: steal_len,
            rva: target_rva.saturating_add(steal_len as u32),
            kind: ControlFlowHazardKind::TooShort,
            fatal: true,
            detail: format!(
                "function/chunk only has {available_bytes}B available (decoded {steal_len}B), smaller than required {patch_size}B detour"
            ),
        });
    }

    // Backfill `targets_stolen_range` on relocation patches now that final `steal_len` is known.
    let steal_end_rva = target_rva.saturating_add(steal_len as u32);
    for patch in &mut reloc_patches {
        patch.targets_stolen_range =
            patch.target_rva >= target_rva && patch.target_rva < steal_end_rva;
    }

    // Branch-into-stolen-bytes crash detector (`target_rva + 1 .. target_rva + steal_len`).
    let owner_rva = func_primary_rva.unwrap_or(target_rva);
    let mut branch_hazards: Vec<BranchHazard> = if steal_len > 1 {
        graph
            .code_refs_into_range(
                owner_rva,
                target_rva.saturating_add(1),
                target_rva.saturating_add(steal_len as u32),
            )
            .into_iter()
            .map(|cref| BranchHazard {
                from_func_rva: cref.from_func_rva,
                site_rva: cref.site_rva,
                target_rva: cref.target_rva,
                target_offset: (cref.target_rva - target_rva) as usize,
                kind: cref.kind,
            })
            .collect()
    } else {
        Vec::new()
    };
    let mut interior_reasons: Vec<String> = Vec::new();
    for interior_rva in target_rva.saturating_add(1)..steal_end_rva {
        let off = (interior_rva - target_rva) as usize;
        if graph.func(interior_rva).is_some() || pe.func_by_primary(interior_rva).is_some() {
            interior_reasons.push(format!(
                "function entry at 0x{interior_rva:x} lies inside stolen bytes at +{off}"
            ));
        }
        for dp in graph.data_ptrs_to(interior_rva) {
            branch_hazards.push(BranchHazard {
                from_func_rva: 0,
                site_rva: dp.ptr_rva,
                target_rva: interior_rva,
                target_offset: off,
                kind: CodeRefKind::ExternalCodeAddrTaken,
            });
        }
        let exps = pe.export_names_at(interior_rva);
        if !exps.is_empty() {
            interior_reasons.push(format!(
                "exported entry `{}` at 0x{interior_rva:x} lies inside stolen bytes at +{off}",
                exps[0]
            ));
        }
        if pe.entry_point_rva == interior_rva && interior_rva != 0 {
            interior_reasons.push(format!(
                "PE entry point 0x{interior_rva:x} lies inside stolen bytes at +{off}"
            ));
        }
    }
    for patch in &reloc_patches {
        if patch.targets_stolen_range && patch.target_rva > target_rva {
            let kind = match patch.kind {
                RelocKind::ShortCondBranchRel8 | RelocKind::NearCondBranchRel32 => {
                    CodeRefKind::IntraConditionalBranch
                }
                RelocKind::ShortJumpRel8 | RelocKind::NearJumpRel32 => {
                    CodeRefKind::IntraUnconditionalBranch
                }
                _ => continue,
            };
            branch_hazards.push(BranchHazard {
                from_func_rva: owner_rva,
                site_rva: target_rva.saturating_add(patch.offset as u32),
                target_rva: patch.target_rva,
                target_offset: (patch.target_rva - target_rva) as usize,
                kind,
            });
        }
    }
    branch_hazards.sort_unstable_by_key(|h| (h.target_offset, h.site_rva, h.from_func_rva));
    branch_hazards.dedup();

    // Check intra-function loops back to `target_rva + 0` (causes hook re-entry per iteration).
    let mut entry_loop_branches: Vec<u32> = graph
        .intra_branches_in(owner_rva)
        .into_iter()
        .filter(|b| b.target_rva == target_rva)
        .map(|b| b.site_rva)
        .collect();
    entry_loop_branches.sort_unstable();
    entry_loop_branches.dedup();

    // Unwind & liveness audits.
    let unwind = build_unwind_audit(pe, graph, target_rva, steal_len);
    let liveness = audit_entry_liveness(pe, graph, target_rva);

    // Assemble verdict and human-readable reasons.
    let mut verdict = Verdict::Safe;
    let mut reasons = Vec::new();

    if too_short {
        verdict = verdict.worst(Verdict::Unsafe);
        reasons.push(format!(
            "target is too short ({available_bytes}B available) for {patch_size}B inline detour"
        ));
    }
    if saw_fatal_cf {
        verdict = verdict.worst(Verdict::Unsafe);
        for hz in control_flow_hazards.iter().filter(|h| h.fatal && h.kind != ControlFlowHazardKind::TooShort) {
            reasons.push(hz.detail.clone());
        }
    }
    if !interior_reasons.is_empty() {
        verdict = verdict.worst(Verdict::Unsafe);
        reasons.extend(interior_reasons);
    }
    if !branch_hazards.is_empty() {
        verdict = verdict.worst(Verdict::Unsafe);
        for bh in &branch_hazards {
            reasons.push(format!(
                "{:?} at 0x{:x} jumps into stolen bytes at +{} (0x{:x})",
                bh.kind, bh.site_rva, bh.target_offset, bh.target_rva
            ));
        }
    }

    if !reloc_patches.is_empty() {
        verdict = verdict.worst(Verdict::Caution);
        let expansion_count = reloc_patches
            .iter()
            .filter(|p| p.complexity == RelocComplexity::RequiresExpansion)
            .count();
        if expansion_count > 0 {
            reasons.push(format!(
                "{} RIP-relative/branch relocation(s) in stolen {steal_len}B ({expansion_count} require instruction expansion)",
                reloc_patches.len()
            ));
        } else {
            reasons.push(format!(
                "{} RIP-relative/branch relocation(s) in stolen {steal_len}B require trampoline rel32 fixup",
                reloc_patches.len()
            ));
        }
    }

    if unwind.splits_prolog {
        verdict = verdict.worst(Verdict::Caution);
        reasons.push(format!(
            "stolen {steal_len}B splits .xdata prologue ({}B) mid-way; jump-back lands inside unwind prologue",
            unwind.prolog_size
        ));
    }
    if unwind.has_ehandler || unwind.has_uhandler {
        verdict = verdict.worst(Verdict::Caution);
        reasons.push(format!(
            "function registers Win64 exception/unwind handler ({:?})",
            unwind.eh_kind
        ));
    }
    if unwind.has_cold_chunks {
        verdict = verdict.worst(Verdict::Caution);
        reasons.push(format!(
            "function has {} chained UNW_FLAG_CHAININFO cold chunk(s)",
            unwind.cold_chunks.len()
        ));
    }
    if unwind.target_in_cold_chunk {
        verdict = verdict.worst(Verdict::Caution);
        reasons.push("target lies inside a chained cold chunk rather than primary entry".to_string());
    } else if is_mid_function {
        verdict = verdict.worst(Verdict::Caution);
        reasons.push(format!(
            "mid-function hook inside function 0x{:x}",
            owner_rva
        ));
    }
    if liveness.has_non_standard_abi {
        verdict = verdict.worst(Verdict::Caution);
        reasons.push(format!(
            "non-standard Win64 ABI / LTCG live-in register(s) detected: {}",
            liveness.non_standard_live_in_regs.join(", ")
        ));
    }
    if !entry_loop_branches.is_empty() {
        verdict = verdict.worst(Verdict::Caution);
        reasons.push(format!(
            "{} intra-function branch(es) loop back to target entry (+0); hook will re-fire per iteration",
            entry_loop_branches.len()
        ));
    }
    for hz in control_flow_hazards.iter().filter(|h| !h.fatal) {
        verdict = verdict.worst(Verdict::Caution);
        reasons.push(hz.detail.clone());
    }
    if kind.requires_near_cave() && !cave.rel32_reachable {
        verdict = verdict.worst(Verdict::Caution);
        reasons.push(
            "no in-module executable cave or section page-tail slack found within ±2 GiB; requires external near VirtualAlloc"
                .to_string(),
        );
    }

    if reasons.is_empty() {
        reasons.push(format!(
            "clean {steal_len}B stolen prefix with 0 RIP-relocations, 0 branch hazards, intact .xdata unwind, and standard Win64 ABI"
        ));
    }

    DetourAudit {
        target_rva,
        target_va,
        func_primary_rva,
        is_mid_function,
        kind,
        patch_size,
        available_bytes,
        steal_len,
        too_short,
        verdict,
        stolen_insns,
        stolen_bytes,
        reloc_patches,
        branch_hazards,
        entry_loop_branches,
        control_flow_hazards,
        unwind,
        liveness,
        hotpatch,
        cave,
        reasons,
    }
}
