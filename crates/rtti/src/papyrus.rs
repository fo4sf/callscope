//! Pure-Rust Fallout 4 Papyrus native-function registration extractor and cross-build join helper.
//!
//! Zero hardcoded retail RVAs or game strings are used. Discovery relies solely on public F4SE
//! (`f4se/PapyrusNativeFunctions.h`, `PapyrusNativeFunctionDef_Base.inl`) and CommonLibF4
//! (`BSScriptUtil.h`) ABI facts:
//! - RTTI hierarchy: `BSScript::IFunction` <- `BSScript::NF_util::NativeFunctionBase` (size `0x50`)
//!   <- `BSScript::NativeFunction0..10` / `LatentNativeFunction0..10` / `NativeFunction<...>`
//!   (callback pointer stored at `+0x50`; scanned in `[0x48..=0x70]`).
//! - `NativeFunctionBase::ctor(this=rcx, fnName=rdx, className=r8, isStatic=r9d, numParams=[rsp+0x20])`.
//! - Optional helper bind wrappers forwarding incoming Win64 parameter slots into
//!   `NativeFunctionBase::ctor` (`rdx`/`r8`) and `[obj + 0x48..=0x70]`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use graph::{CallGraph, CallKind, ThunkTarget, XrefKind};
use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess,
    OpKind, Register,
};
use pe64::{AddrRange, Pe64};
use serde::{Deserialize, Serialize};

use crate::RttiIndex;

const CB_OFFSET_MIN: i64 = 0x48;
const CB_OFFSET_MAX: i64 = 0x70;
const CB_OFFSET_PREFERRED: i64 = 0x50;
const DIRECT_LOOKAHEAD_INSNS: usize = 48;
const MAX_HELPER_INSNS: usize = 512;
const MAX_REG_FUNC_INSNS: usize = 65_536;
const MAX_HELPER_ROUNDS: usize = 3;
const MAX_PAPYRUS_IDENT_LEN: usize = 128;

const RAX_IDX: usize = 0;
const RCX_IDX: usize = 1;
const RDX_IDX: usize = 2;
const R8_IDX: usize = 8;
const R9_IDX: usize = 9;
const VOLATILE_MASK: u16 = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 8) | (1 << 9) | (1 << 10) | (1 << 11);
const VOLATILE_REGS: [usize; 7] = [0, 1, 2, 8, 9, 10, 11];

/// Structural classification of an extracted Papyrus native callback function.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PapyrusCallbackKind {
    RealFunction,
    SmallWrapper,
    Thunk,
    Unknown,
}

/// Code pattern through which a Papyrus native registration was recovered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PapyrusExtractionPattern {
    DirectNativeFunctionCtor,
    HelperBindCall,
}

/// One recovered Papyrus native function binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PapyrusNativeFunction {
    pub script_class: String,
    pub function_name: String,
    /// Qualified Papyrus name in `ScriptClass.FunctionName` form.
    pub full_name: String,
    pub callback_rva: u32,
    pub callback_rva_hex: String,
    pub callback_kind: PapyrusCallbackKind,
    pub callback_insn_count: u32,
    pub callback_size_bytes: u32,
    pub wrapped_target_rva: Option<u32>,
    pub wrapped_target_rva_hex: Option<String>,
    pub reg_site_rva: u32,
    pub reg_site_rva_hex: String,
    pub reg_func_rva: u32,
    pub pattern: PapyrusExtractionPattern,
    pub is_latent: bool,
}

/// Aggregate discovery and extraction summary for [`extract_papyrus_natives`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PapyrusScanSummary {
    pub native_base_classes_found: usize,
    pub native_derived_classes_found: usize,
    pub ctor_or_helper_targets: usize,
    pub candidate_call_sites: usize,
    pub extracted_count: usize,
    pub unique_functions: usize,
    pub unique_classes: usize,
    pub real_function_count: usize,
    pub small_wrapper_count: usize,
    pub thunk_count: usize,
    pub unknown_kind_count: usize,
    pub skipped_missing_strings: usize,
    pub skipped_missing_callback: usize,
    pub skipped_ambiguous: usize,
    pub reliable: bool,
    pub reliability_note: String,
}

/// Complete report emitted by [`extract_papyrus_natives`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PapyrusScanReport {
    pub summary: PapyrusScanSummary,
    pub functions: Vec<PapyrusNativeFunction>,
}

/// One uniquely matched Papyrus native function pair across two builds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PapyrusSharedPair {
    pub script_class: String,
    pub function_name: String,
    pub full_name: String,
    pub source_rva: u32,
    pub source_rva_hex: String,
    pub source_kind: PapyrusCallbackKind,
    pub target_rva: u32,
    pub target_rva_hex: String,
    pub target_kind: PapyrusCallbackKind,
}

/// Result of joining two [`PapyrusScanReport`]s by case-insensitive `(script_class, function_name)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PapyrusJoinReport {
    pub source_found: usize,
    pub target_found: usize,
    pub shared_count: usize,
    pub source_only: usize,
    pub target_only: usize,
    pub pairs: Vec<PapyrusSharedPair>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ParamSlot {
    Reg(u8),
    /// Byte displacement relative to callee entry `RSP` (e.g. `0x28` for the 5th Win64 arg).
    Stack(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrackedVal {
    Unknown,
    StringRva(u32),
    CodeRva(u32),
    VtableRva(u32),
    Param(ParamSlot),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HelperSignature {
    fn_slot: ParamSlot,
    class_slot: ParamSlot,
    cb_slot: ParamSlot,
    vtable_rva: u32,
    is_latent: bool,
}

struct RawRegistration {
    fn_name: String,
    class_name: String,
    callback_rva: u32,
    reg_site_rva: u32,
    reg_func_rva: u32,
    pattern: PapyrusExtractionPattern,
    is_latent: bool,
}

struct ScanCtx<'a> {
    pe: &'a Pe64,
    graph: &'a CallGraph,
    rtti: &'a RttiIndex,
    native_vtables: HashMap<u32, bool>,
    base_ctor_rvas: HashSet<u32>,
    helper_sigs: HashMap<u32, HelperSignature>,
}

#[derive(Clone)]
struct RegState {
    regs: [TrackedVal; 16],
    alias_id: [u32; 16],
    next_alias: u32,
    /// Stack slots keyed by canonical byte offset relative to function-entry `RSP`.
    stack: HashMap<i64, TrackedVal>,
    /// Cumulative bytes subtracted from function-entry `RSP` (`rsp == entry_rsp - sp_delta`).
    sp_delta: i64,
    sp_delta_known: bool,
    /// Canonical offset of `RBP` relative to function-entry `RSP`, if frame-pointer linked.
    rbp_offset: Option<i64>,
    in_helper: bool,
}

impl RegState {
    fn new(in_helper: bool) -> Self {
        let mut regs = [TrackedVal::Unknown; 16];
        if in_helper {
            regs[RCX_IDX] = TrackedVal::Param(ParamSlot::Reg(0));
            regs[RDX_IDX] = TrackedVal::Param(ParamSlot::Reg(1));
            regs[R8_IDX] = TrackedVal::Param(ParamSlot::Reg(2));
            regs[R9_IDX] = TrackedVal::Param(ParamSlot::Reg(3));
        }
        let mut alias_id = [0u32; 16];
        for (i, slot) in alias_id.iter_mut().enumerate() {
            *slot = (i + 1) as u32;
        }
        Self {
            regs,
            alias_id,
            next_alias: 17,
            stack: HashMap::new(),
            sp_delta: 0,
            sp_delta_known: true,
            rbp_offset: None,
            in_helper,
        }
    }

    fn fresh_alias(&mut self) -> u32 {
        let id = self.next_alias;
        self.next_alias = self.next_alias.wrapping_add(1).max(1);
        id
    }

    fn set_reg_val(&mut self, idx: usize, val: TrackedVal) {
        self.regs[idx] = val;
        self.alias_id[idx] = self.fresh_alias();
        if idx == 5 {
            self.rbp_offset = None;
        }
    }

    fn copy_reg(&mut self, dst: usize, src: usize) {
        self.regs[dst] = self.regs[src];
        self.alias_id[dst] = self.alias_id[src];
        if dst == 5 {
            self.rbp_offset = if src == 4 && self.sp_delta_known {
                Some(-self.sp_delta)
            } else if src == 5 {
                self.rbp_offset
            } else {
                None
            };
        }
    }

    fn clear_reg(&mut self, idx: usize) {
        self.set_reg_val(idx, TrackedVal::Unknown);
    }

    fn on_call(&mut self) {
        for &idx in &VOLATILE_REGS {
            self.clear_reg(idx);
        }
    }

    fn reset_volatile_for_chunk(&mut self) {
        self.on_call();
        self.sp_delta = 0;
        self.sp_delta_known = false;
        self.rbp_offset = None;
    }

    fn get_reg(&self, reg: Register) -> TrackedVal {
        gp_index(reg).map_or(TrackedVal::Unknown, |i| self.regs[i])
    }

    fn resolve_param_at_call(&self, slot: ParamSlot) -> TrackedVal {
        match slot {
            ParamSlot::Reg(0) => self.regs[RCX_IDX],
            ParamSlot::Reg(1) => self.regs[RDX_IDX],
            ParamSlot::Reg(2) => self.regs[R8_IDX],
            ParamSlot::Reg(3) => self.regs[R9_IDX],
            ParamSlot::Reg(_) => TrackedVal::Unknown,
            ParamSlot::Stack(entry_disp) => {
                if !self.sp_delta_known {
                    return TrackedVal::Unknown;
                }
                // Callee entry `[rsp + entry_disp]` maps to caller pre-call `[rsp + entry_disp - 8]`.
                let caller_disp = i64::from(entry_disp) - 8;
                let canonical = caller_disp - self.sp_delta;
                self.stack.get(&canonical).copied().unwrap_or(TrackedVal::Unknown)
            }
        }
    }

    fn canonical_stack_slot(&self, insn: &Instruction) -> Option<i64> {
        if insn.memory_index() != Register::None {
            return None;
        }
        let disp = insn.memory_displacement64() as i64;
        match insn.memory_base() {
            Register::RSP => self.sp_delta_known.then_some(disp - self.sp_delta),
            Register::RBP => self.rbp_offset.map(|off| off + disp),
            _ => None,
        }
    }

    fn read_stack_slot(&self, canonical: i64) -> TrackedVal {
        if let Some(&val) = self.stack.get(&canonical) {
            return val;
        }
        if self.in_helper
            && self.sp_delta_known
            && (0x28..=0x48).contains(&canonical)
            && canonical % 8 == 0
        {
            return TrackedVal::Param(ParamSlot::Stack(canonical as u32));
        }
        TrackedVal::Unknown
    }

    fn this_alias_mask(&self) -> u16 {
        let target = self.alias_id[RCX_IDX];
        let mut mask = 0u16;
        for (i, &id) in self.alias_id.iter().enumerate() {
            if id == target {
                mask |= 1 << i;
            }
        }
        mask
    }

    /// Apply one decoded instruction's register/stack effects to `self`.
    /// Returns optional memory store metadata `(is_obj_vtable_or_cb_store)`.
    fn step_insn(
        &mut self,
        ctx: &ScanCtx<'_>,
        insn: &Instruction,
        info_factory: &mut InstructionInfoFactory,
    ) {
        let mnemonic = insn.mnemonic();
        match mnemonic {
            Mnemonic::Push => {
                if self.sp_delta_known {
                    self.sp_delta = self.sp_delta.saturating_add(8);
                    let val = if insn.op0_kind() == OpKind::Register {
                        self.get_reg(insn.op0_register())
                    } else {
                        TrackedVal::Unknown
                    };
                    self.stack.insert(-self.sp_delta, val);
                }
                return;
            }
            Mnemonic::Pop => {
                if insn.op0_kind() == OpKind::Register {
                    if let Some(dst) = gp_index(insn.op0_register()) {
                        let val = if self.sp_delta_known {
                            self.stack
                                .get(&(-self.sp_delta))
                                .copied()
                                .unwrap_or(TrackedVal::Unknown)
                        } else {
                            TrackedVal::Unknown
                        };
                        self.set_reg_val(dst, val);
                    }
                }
                if self.sp_delta_known {
                    self.sp_delta = self.sp_delta.saturating_sub(8);
                }
                return;
            }
            Mnemonic::Sub if insn.op0_kind() == OpKind::Register && insn.op0_register() == Register::RSP => {
                if let Some(imm) = op1_signed_imm(insn) {
                    if self.sp_delta_known {
                        self.sp_delta = self.sp_delta.saturating_add(imm);
                    }
                } else {
                    self.sp_delta_known = false;
                }
                return;
            }
            Mnemonic::Add if insn.op0_kind() == OpKind::Register && insn.op0_register() == Register::RSP => {
                if let Some(imm) = op1_signed_imm(insn) {
                    if self.sp_delta_known {
                        self.sp_delta = self.sp_delta.saturating_sub(imm);
                    }
                } else {
                    self.sp_delta_known = false;
                }
                return;
            }
            Mnemonic::Lea if insn.op0_kind() == OpKind::Register && insn.op1_kind() == OpKind::Memory => {
                if let Some(dst) = gp_index(insn.op0_register()) {
                    if insn.is_ip_rel_memory_operand() {
                        let target_va = insn.ip_rel_memory_address();
                        let val = ctx
                            .pe
                            .va_to_rva(target_va)
                            .map_or(TrackedVal::Unknown, |rva| classify_rip_target(ctx, rva));
                        self.set_reg_val(dst, val);
                        return;
                    }
                    if dst == 5
                        && insn.memory_base() == Register::RSP
                        && insn.memory_index() == Register::None
                        && self.sp_delta_known
                    {
                        let disp = insn.memory_displacement64() as i64;
                        self.set_reg_val(dst, TrackedVal::Unknown);
                        self.rbp_offset = Some(disp - self.sp_delta);
                        return;
                    }
                    if dst == 4 {
                        if insn.memory_base() == Register::RBP
                            && insn.memory_index() == Register::None
                        {
                            if let Some(rbp_off) = self.rbp_offset {
                                let disp = insn.memory_displacement64() as i64;
                                self.sp_delta = -(rbp_off + disp);
                                self.sp_delta_known = true;
                                return;
                            }
                        }
                        self.sp_delta_known = false;
                        return;
                    }
                    if insn.memory_index() == Register::None
                        && insn.memory_displacement64() == 0
                    {
                        if let Some(src) = gp_index(insn.memory_base()) {
                            self.copy_reg(dst, src);
                            return;
                        }
                    }
                    self.clear_reg(dst);
                    return;
                }
            }
            Mnemonic::Mov => {
                match (insn.op0_kind(), insn.op1_kind()) {
                    (OpKind::Register, OpKind::Register) => {
                        let dst_reg = insn.op0_register();
                        let src_reg = insn.op1_register();
                        if let Some(dst) = gp_index(dst_reg) {
                            if dst == 4 {
                                if src_reg == Register::RBP {
                                    if let Some(rbp_off) = self.rbp_offset {
                                        self.sp_delta = -rbp_off;
                                        self.sp_delta_known = true;
                                    } else {
                                        self.sp_delta_known = false;
                                    }
                                } else {
                                    self.sp_delta_known = false;
                                }
                                return;
                            }
                            if dst_reg.size() >= 4 && src_reg.size() >= 4 {
                                if let Some(src) = gp_index(src_reg) {
                                    self.copy_reg(dst, src);
                                    return;
                                }
                            }
                            self.clear_reg(dst);
                            return;
                        }
                    }
                    (OpKind::Register, OpKind::Memory) => {
                        if let Some(dst) = gp_index(insn.op0_register()) {
                            let val = if insn.op0_register().size() >= 4 {
                                self.canonical_stack_slot(insn)
                                    .map_or(TrackedVal::Unknown, |slot| self.read_stack_slot(slot))
                            } else {
                                TrackedVal::Unknown
                            };
                            self.set_reg_val(dst, val);
                            return;
                        }
                    }
                    (OpKind::Memory, OpKind::Register) => {
                        if let Some(slot) = self.canonical_stack_slot(insn) {
                            let val = if insn.op1_register().size() >= 4 {
                                self.get_reg(insn.op1_register())
                            } else {
                                TrackedVal::Unknown
                            };
                            self.stack.insert(slot, val);
                        }
                        return;
                    }
                    (OpKind::Memory, _) => {
                        if let Some(slot) = self.canonical_stack_slot(insn) {
                            self.stack.insert(slot, TrackedVal::Unknown);
                        }
                        return;
                    }
                    (OpKind::Register, _) => {
                        if let Some(dst) = gp_index(insn.op0_register()) {
                            self.clear_reg(dst);
                        }
                        return;
                    }
                    _ => {}
                }
            }
            _ => {}
        }

        // Conservative fallback for any other instruction: clear written GP regs and stack slot.
        let info = info_factory.info(insn);
        for used in info.used_registers() {
            if matches!(
                used.access(),
                OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
            ) {
                let reg = used.register();
                if reg == Register::RSP {
                    self.sp_delta_known = false;
                } else if let Some(idx) = gp_index(reg) {
                    self.clear_reg(idx);
                }
            }
        }
        if insn.op0_kind() == OpKind::Memory {
            if let Some(slot) = self.canonical_stack_slot(insn) {
                self.stack.insert(slot, TrackedVal::Unknown);
            }
        }
    }
}

fn gp_index(reg: Register) -> Option<usize> {
    match reg.full_register() {
        Register::RAX => Some(0),
        Register::RCX => Some(1),
        Register::RDX => Some(2),
        Register::RBX => Some(3),
        Register::RSP => Some(4),
        Register::RBP => Some(5),
        Register::RSI => Some(6),
        Register::RDI => Some(7),
        Register::R8 => Some(8),
        Register::R9 => Some(9),
        Register::R10 => Some(10),
        Register::R11 => Some(11),
        Register::R12 => Some(12),
        Register::R13 => Some(13),
        Register::R14 => Some(14),
        Register::R15 => Some(15),
        _ => None,
    }
}

fn op1_signed_imm(insn: &Instruction) -> Option<i64> {
    match insn.op1_kind() {
        OpKind::Immediate8 => Some(insn.immediate8() as i64),
        OpKind::Immediate8to16 => Some(insn.immediate8to16() as i64),
        OpKind::Immediate8to32 => Some(insn.immediate8to32() as i64),
        OpKind::Immediate8to64 => Some(insn.immediate8to64()),
        OpKind::Immediate16 => Some(insn.immediate16() as i64),
        OpKind::Immediate32 => Some(insn.immediate32() as i64),
        OpKind::Immediate32to64 => Some(insn.immediate32to64()),
        OpKind::Immediate64 => Some(insn.immediate64() as i64),
        _ => None,
    }
}

fn is_papyrus_ident(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_PAPYRUS_IDENT_LEN {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b':')
}

fn is_string_scannable_section(name: &str) -> bool {
    !matches!(
        name,
        ".pdata" | ".xdata" | ".reloc" | ".rsrc" | ".debug" | ".didat"
    )
}

fn read_papyrus_string(pe: &Pe64, rtti: &RttiIndex, rva: u32) -> Option<String> {
    if rtti.vtable_at(rva).is_some() {
        return None;
    }
    if let Some(lit) = pe.string_at(rva) {
        return (!lit.wide && is_papyrus_ident(&lit.value)).then(|| lit.value.clone());
    }
    // Fallback for short (1..=3 byte) NUL-terminated ASCII identifiers omitted by `pe.string_at`
    // (which enforces MIN_STRING_CHARS = 4).
    let sec = pe.section_of_rva(rva)?;
    if sec.is_exec() || !sec.is_read() || !is_string_scannable_section(&sec.name) {
        return None;
    }
    let mut bytes = Vec::with_capacity(16);
    for off in 0..=MAX_PAPYRUS_IDENT_LEN as u32 {
        let b = pe.read_u8(rva.checked_add(off)?)?;
        if b == 0 {
            let s = std::str::from_utf8(&bytes).ok()?;
            return is_papyrus_ident(s).then(|| s.to_string());
        }
        if !b.is_ascii_alphanumeric() && b != b'_' && b != b':' {
            return None;
        }
        bytes.push(b);
    }
    None
}

fn classify_rip_target(ctx: &ScanCtx<'_>, rva: u32) -> TrackedVal {
    if ctx.native_vtables.contains_key(&rva) {
        return TrackedVal::VtableRva(rva);
    }
    if ctx.rtti.vtable_at(rva).is_some() {
        return TrackedVal::Unknown;
    }
    if ctx.graph.func(rva).is_some() || ctx.pe.is_exec_rva(rva) {
        return TrackedVal::CodeRva(rva);
    }
    if read_papyrus_string(ctx.pe, ctx.rtti, rva).is_some() {
        return TrackedVal::StringRva(rva);
    }
    TrackedVal::Unknown
}

fn is_native_function_class_name(demangled: &str) -> bool {
    let tail = demangled.rsplit("::").next().unwrap_or(demangled);
    let core = tail.split('<').next().unwrap_or(tail);
    if core == "NativeFunction" || core == "LatentNativeFunction" {
        return true;
    }
    if let Some(rest) = core
        .strip_prefix("LatentNativeFunction")
        .or_else(|| core.strip_prefix("NativeFunction"))
    {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

fn is_latent_class(demangled: &str, mangled: &str, bases: &[crate::BaseClassInfo]) -> bool {
    demangled.contains("LatentNativeFunction")
        || mangled.contains("LatentNativeFunction")
        || bases
            .iter()
            .any(|b| b.demangled_name.contains("LatentNativeFunction"))
}

fn decode_chunk(pe: &Pe64, chunk: AddrRange, max_insns: usize) -> Vec<(u32, Instruction)> {
    let mut out = Vec::new();
    let len = chunk.len() as usize;
    let Some(bytes) = pe.slice_rva(chunk.start, len) else {
        return out;
    };
    let mut decoder = Decoder::with_ip(64, bytes, pe.rva_to_va(chunk.start), DecoderOptions::NONE);
    while decoder.can_decode() && out.len() < max_insns {
        let rva = chunk.start + decoder.position() as u32;
        let insn = decoder.decode();
        if !insn.is_invalid() {
            out.push((rva, insn));
        }
    }
    out
}

fn match_obj_store(state: &RegState, insn: &Instruction) -> Option<(usize, i64, TrackedVal)> {
    if insn.mnemonic() != Mnemonic::Mov
        || insn.op0_kind() != OpKind::Memory
        || insn.op1_kind() != OpKind::Register
        || insn.memory_index() != Register::None
    {
        return None;
    }
    let base_reg = insn.memory_base();
    if base_reg == Register::RSP || (base_reg == Register::RBP && state.rbp_offset.is_some()) {
        return None;
    }
    let base_idx = gp_index(base_reg)?;
    let off = insn.memory_displacement64() as i64;
    let val = if insn.op1_register().size() >= 4 {
        state.get_reg(insn.op1_register())
    } else {
        TrackedVal::Unknown
    };
    Some((base_idx, off, val))
}

fn build_site_callee_map(graph: &CallGraph, func_rva: u32) -> HashMap<u32, u32> {
    let mut map = HashMap::new();
    for edge in graph.calls_from(func_rva) {
        if matches!(edge.kind, CallKind::DirectCall | CallKind::TailCall) {
            map.insert(edge.site_rva, edge.callee_rva);
        }
    }
    map
}

fn call_target_at(
    pe: &Pe64,
    site_to_callee: &HashMap<u32, u32>,
    site_rva: u32,
    insn: &Instruction,
) -> Option<u32> {
    if let Some(&callee) = site_to_callee.get(&site_rva) {
        return Some(callee);
    }
    if insn.flow_control() == FlowControl::Call {
        return pe.va_to_rva(insn.near_branch_target());
    }
    None
}

fn analyze_helper(
    ctx: &ScanCtx<'_>,
    helper_rva: u32,
    allow_chained_helpers: bool,
) -> Option<HelperSignature> {
    let func = ctx.graph.func(helper_rva)?;
    let site_to_callee = build_site_callee_map(ctx.graph, helper_rva);
    let mut state = RegState::new(true);
    let mut info_factory = InstructionInfoFactory::new();

    let mut base_calls: Vec<(ParamSlot, ParamSlot)> = Vec::new();
    let mut chained_matches: Vec<HelperSignature> = Vec::new();
    let mut vt_stores: Vec<(u32, bool)> = Vec::new();
    let mut vt_loads: Vec<(u32, bool)> = Vec::new();
    let mut cb_stores: Vec<(i64, ParamSlot)> = Vec::new();

    let mut budget = MAX_HELPER_INSNS;
    for (chunk_idx, &chunk) in func.chunks.iter().enumerate() {
        if budget == 0 {
            break;
        }
        if chunk_idx > 0 {
            state.reset_volatile_for_chunk();
        }
        let insns = decode_chunk(ctx.pe, chunk, budget);
        budget = budget.saturating_sub(insns.len());
        for (site_rva, insn) in insns {
            if let Some(target) = call_target_at(ctx.pe, &site_to_callee, site_rva, &insn) {
                if ctx.base_ctor_rvas.contains(&target) {
                    if let (TrackedVal::Param(fn_s), TrackedVal::Param(cls_s)) =
                        (state.regs[RDX_IDX], state.regs[R8_IDX])
                    {
                        base_calls.push((fn_s, cls_s));
                    }
                } else if allow_chained_helpers {
                    if let Some(inner) = ctx.helper_sigs.get(&target) {
                        if let (
                            TrackedVal::Param(fn_s),
                            TrackedVal::Param(cls_s),
                            TrackedVal::Param(cb_s),
                        ) = (
                            state.resolve_param_at_call(inner.fn_slot),
                            state.resolve_param_at_call(inner.class_slot),
                            state.resolve_param_at_call(inner.cb_slot),
                        ) {
                            chained_matches.push(HelperSignature {
                                fn_slot: fn_s,
                                class_slot: cls_s,
                                cb_slot: cb_s,
                                vtable_rva: inner.vtable_rva,
                                is_latent: inner.is_latent,
                            });
                        }
                    }
                }
                state.on_call();
                continue;
            }

            if insn.mnemonic() == Mnemonic::Lea && insn.is_ip_rel_memory_operand() {
                if let Some(rva) = ctx.pe.va_to_rva(insn.ip_rel_memory_address()) {
                    if let Some(&is_latent) = ctx.native_vtables.get(&rva) {
                        vt_loads.push((rva, is_latent));
                    }
                }
            }

            if let Some((_base, off, val)) = match_obj_store(&state, &insn) {
                match val {
                    TrackedVal::VtableRva(vt_rva) if off == 0 => {
                        let is_latent = ctx.native_vtables.get(&vt_rva).copied().unwrap_or(false);
                        vt_stores.push((vt_rva, is_latent));
                    }
                    TrackedVal::Param(slot) if (CB_OFFSET_MIN..=CB_OFFSET_MAX).contains(&off) => {
                        cb_stores.push((off, slot));
                    }
                    _ => {}
                }
            }

            if matches!(
                insn.flow_control(),
                FlowControl::Call | FlowControl::IndirectCall
            ) {
                state.on_call();
            } else {
                state.step_insn(ctx, &insn, &mut info_factory);
            }
        }
    }

    if !base_calls.is_empty() {
        let first_pair = base_calls[0];
        if base_calls.iter().any(|&p| p != first_pair) {
            return None;
        }
        let (fn_slot, class_slot) = first_pair;
        if fn_slot == class_slot {
            return None;
        }
        let (vtable_rva, is_latent) = vt_stores
            .first()
            .copied()
            .or_else(|| vt_loads.first().copied())?;

        // Prefer stores at `+0x50`; otherwise require a unique param slot in `[0x48..=0x70]`.
        let preferred: HashSet<ParamSlot> = cb_stores
            .iter()
            .filter(|&&(off, s)| off == CB_OFFSET_PREFERRED && s != fn_slot && s != class_slot)
            .map(|&(_, s)| s)
            .collect();
        let cb_slot = if preferred.len() == 1 {
            *preferred.iter().next()?
        } else {
            let fallback: HashSet<ParamSlot> = cb_stores
                .iter()
                .filter(|&&(_, s)| s != fn_slot && s != class_slot)
                .map(|&(_, s)| s)
                .collect();
            if fallback.len() != 1 {
                return None;
            }
            *fallback.iter().next()?
        };

        return Some(HelperSignature {
            fn_slot,
            class_slot,
            cb_slot,
            vtable_rva,
            is_latent,
        });
    }

    if allow_chained_helpers && !chained_matches.is_empty() {
        let first = chained_matches[0];
        if first.fn_slot == first.class_slot
            || first.fn_slot == first.cb_slot
            || first.class_slot == first.cb_slot
        {
            return None;
        }
        if chained_matches
            .iter()
            .all(|m| m.fn_slot == first.fn_slot && m.class_slot == first.class_slot && m.cb_slot == first.cb_slot)
        {
            return Some(first);
        }
    }

    None
}

enum LookaheadOutcome {
    Resolved { is_latent: bool, callback_rva: u32 },
    Missing,
    Ambiguous,
}

fn scan_direct_lookahead(
    ctx: &ScanCtx<'_>,
    base_state: &RegState,
    insns: &[(u32, Instruction)],
    site_to_callee: &HashMap<u32, u32>,
) -> LookaheadOutcome {
    let mut look = base_state.clone();
    let mut info_factory = InstructionInfoFactory::new();
    let pre_this_mask = look.this_alias_mask();
    look.on_call();
    let mut obj_mask = (pre_this_mask & !VOLATILE_MASK) | (1 << RAX_IDX);

    let mut vt_obj: Option<(u32, bool)> = None;
    let mut vt_any: Option<(u32, bool)> = None;
    let mut cb_obj: Vec<(i64, u32)> = Vec::new();
    let mut cb_any: Vec<(i64, u32)> = Vec::new();

    for (site_rva, insn) in insns.iter().take(DIRECT_LOOKAHEAD_INSNS) {
        if insn.flow_control() == FlowControl::Return {
            break;
        }
        if let Some(target) = call_target_at(ctx.pe, site_to_callee, *site_rva, insn) {
            if ctx.base_ctor_rvas.contains(&target) || ctx.helper_sigs.contains_key(&target) {
                break;
            }
            look.on_call();
            obj_mask &= !VOLATILE_MASK;
            continue;
        }
        if insn.flow_control() == FlowControl::IndirectCall {
            look.on_call();
            obj_mask &= !VOLATILE_MASK;
            continue;
        }

        if let Some((base_idx, off, val)) = match_obj_store(&look, insn) {
            let on_obj = (obj_mask & (1 << base_idx)) != 0;
            match val {
                TrackedVal::VtableRva(vt_rva) if off == 0 => {
                    let is_latent = ctx.native_vtables.get(&vt_rva).copied().unwrap_or(false);
                    if on_obj {
                        vt_obj = Some((vt_rva, is_latent));
                    } else if vt_any.is_none() {
                        vt_any = Some((vt_rva, is_latent));
                    }
                }
                TrackedVal::CodeRva(cb_rva) if (CB_OFFSET_MIN..=CB_OFFSET_MAX).contains(&off) => {
                    if on_obj {
                        cb_obj.push((off, cb_rva));
                    } else {
                        cb_any.push((off, cb_rva));
                    }
                }
                _ => {}
            }
        }

        // Update obj_mask before stepping so copy detection inspects the pre-step register mask.
        let next_obj_mask = update_obj_mask(obj_mask, insn, &mut info_factory);
        look.step_insn(ctx, insn, &mut info_factory);
        obj_mask = next_obj_mask;
    }

    let Some((_vt_rva, is_latent)) = vt_obj.or(vt_any) else {
        return LookaheadOutcome::Missing;
    };

    let cbs = if !cb_obj.is_empty() { cb_obj } else { cb_any };
    if cbs.is_empty() {
        return LookaheadOutcome::Missing;
    }

    let preferred: HashSet<u32> = cbs
        .iter()
        .filter(|&&(off, _)| off == CB_OFFSET_PREFERRED)
        .map(|&(_, rva)| rva)
        .collect();
    let chosen = if !preferred.is_empty() {
        preferred
    } else {
        cbs.into_iter().map(|(_, rva)| rva).collect()
    };

    if chosen.len() > 1 {
        return LookaheadOutcome::Ambiguous;
    }
    LookaheadOutcome::Resolved {
        is_latent,
        callback_rva: *chosen.iter().next().expect("non-empty set"),
    }
}

fn update_obj_mask(mut mask: u16, insn: &Instruction, info_factory: &mut InstructionInfoFactory) -> u16 {
    if insn.mnemonic() == Mnemonic::Mov
        && insn.op0_kind() == OpKind::Register
        && insn.op1_kind() == OpKind::Register
        && insn.op0_register().size() >= 4
        && insn.op1_register().size() >= 4
    {
        if let (Some(dst), Some(src)) = (gp_index(insn.op0_register()), gp_index(insn.op1_register()))
        {
            if (mask & (1 << src)) != 0 {
                mask |= 1 << dst;
            } else {
                mask &= !(1 << dst);
            }
            return mask;
        }
    }
    let info = info_factory.info(insn);
    for used in info.used_registers() {
        if matches!(
            used.access(),
            OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
        ) {
            if let Some(idx) = gp_index(used.register()) {
                mask &= !(1 << idx);
            }
        }
    }
    mask
}

fn classify_callback(
    pe: &Pe64,
    graph: &CallGraph,
    callback_rva: u32,
) -> (PapyrusCallbackKind, u32, u32, Option<u32>) {
    let Some(gf) = graph.func(callback_rva) else {
        return (PapyrusCallbackKind::Unknown, 0, 0, None);
    };

    if gf.is_thunk {
        let target = match gf.thunk_target.as_ref() {
            Some(ThunkTarget::Function(t)) => Some(*t),
            Some(ThunkTarget::ThisAdjustor { target_rva, .. }) => Some(*target_rva),
            Some(ThunkTarget::Import(_)) => None,
            None => graph
                .calls_from(callback_rva)
                .into_iter()
                .find(|e| matches!(e.kind, CallKind::DirectCall | CallKind::TailCall))
                .map(|e| e.callee_rva)
                .or_else(|| decode_single_jmp_target(pe, callback_rva)),
        };
        return (
            PapyrusCallbackKind::Thunk,
            gf.insn_count,
            gf.size_bytes,
            target,
        );
    }

    if gf.insn_count <= 25 {
        let mut internal_callees: HashSet<u32> = HashSet::new();
        for edge in graph.calls_from(callback_rva) {
            if matches!(edge.kind, CallKind::DirectCall | CallKind::TailCall) {
                internal_callees.insert(edge.callee_rva);
            }
        }
        let indirect_count = graph.indirect_calls_in(callback_rva).len();
        if internal_callees.len() == 1 {
            let target = *internal_callees.iter().next().expect("len == 1");
            return (
                PapyrusCallbackKind::SmallWrapper,
                gf.insn_count,
                gf.size_bytes,
                Some(target),
            );
        }
        if internal_callees.is_empty() && indirect_count == 1 {
            return (
                PapyrusCallbackKind::SmallWrapper,
                gf.insn_count,
                gf.size_bytes,
                None,
            );
        }
    }

    (
        PapyrusCallbackKind::RealFunction,
        gf.insn_count,
        gf.size_bytes,
        None,
    )
}

fn decode_single_jmp_target(pe: &Pe64, rva: u32) -> Option<u32> {
    let bytes = pe.slice_rva(rva, 15)?;
    let mut decoder = Decoder::with_ip(64, bytes, pe.rva_to_va(rva), DecoderOptions::NONE);
    let insn = decoder.decode();
    if insn.flow_control() == FlowControl::UnconditionalBranch {
        pe.va_to_rva(insn.near_branch_target())
    } else {
        None
    }
}

/// Extract Papyrus native function registrations from `pe` using `graph` and `rtti`.
pub fn extract_papyrus_natives(pe: &Pe64, graph: &CallGraph, rtti: &RttiIndex) -> PapyrusScanReport {
    // Step A: RTTI discovery of NativeFunctionBase and derived NativeFunction/LatentNativeFunction.
    let mut base_classes = Vec::new();
    let mut base_names: HashSet<&str> = HashSet::new();
    let mut base_ctor_rvas: HashSet<u32> = HashSet::new();

    for cls in &rtti.classes {
        let strict_base_has_nfb = cls
            .bases
            .iter()
            .skip(1)
            .any(|b| b.demangled_name.contains("NativeFunctionBase"));
        if cls.demangled_name.contains("NativeFunctionBase") && !strict_base_has_nfb {
            base_classes.push(cls);
            base_names.insert(cls.demangled_name.as_str());
            base_names.insert(cls.mangled_name.as_str());
            for &ctor in &cls.ctors {
                base_ctor_rvas.insert(ctor);
            }
        }
    }

    let mut derived_classes = Vec::new();
    let mut native_vtables: HashMap<u32, bool> = HashMap::new();
    let mut derived_ctor_rvas: HashSet<u32> = HashSet::new();

    for cls in &rtti.classes {
        if base_names.contains(cls.demangled_name.as_str()) {
            continue;
        }
        let inherits_base = cls.bases.iter().skip(1).any(|b| {
            base_names.contains(b.demangled_name.as_str())
                || base_names.contains(b.mangled_name.as_str())
                || b.demangled_name.contains("NativeFunctionBase")
        });
        if inherits_base || is_native_function_class_name(&cls.demangled_name) {
            let is_latent = is_latent_class(&cls.demangled_name, &cls.mangled_name, &cls.bases);
            for vt in &cls.vtables {
                if vt.is_primary {
                    native_vtables.insert(vt.vtable_rva, is_latent);
                }
            }
            for &ctor in &cls.ctors {
                derived_ctor_rvas.insert(ctor);
            }
            derived_classes.push(cls);
        }
    }

    if base_classes.is_empty() && derived_classes.is_empty() {
        return PapyrusScanReport {
            summary: PapyrusScanSummary {
                native_base_classes_found: 0,
                native_derived_classes_found: 0,
                ctor_or_helper_targets: 0,
                candidate_call_sites: 0,
                extracted_count: 0,
                unique_functions: 0,
                unique_classes: 0,
                real_function_count: 0,
                small_wrapper_count: 0,
                thunk_count: 0,
                unknown_kind_count: 0,
                skipped_missing_strings: 0,
                skipped_missing_callback: 0,
                skipped_ambiguous: 0,
                reliable: false,
                reliability_note: "no BSScript NativeFunctionBase/NativeFunction RTTI classes found"
                    .to_string(),
            },
            functions: Vec::new(),
        };
    }

    let mut ctx = ScanCtx {
        pe,
        graph,
        rtti,
        native_vtables,
        base_ctor_rvas,
        helper_sigs: HashMap::new(),
    };

    // Step B: Discover helper bind wrappers and derived constructors forwarding Win64 params.
    let mut candidate_helpers: BTreeSet<u32> = derived_ctor_rvas.iter().copied().collect();
    for &vt_rva in ctx.native_vtables.keys() {
        for xref in graph.xrefs_to(vt_rva) {
            if xref.kind != XrefKind::DataRef {
                continue;
            }
            let calls_base = graph
                .calls_from(xref.func_rva)
                .into_iter()
                .any(|e| ctx.base_ctor_rvas.contains(&e.callee_rva));
            if calls_base {
                candidate_helpers.insert(xref.func_rva);
            }
        }
    }

    let mut newly_found: Vec<u32> = Vec::new();
    for helper_rva in candidate_helpers {
        if ctx.base_ctor_rvas.contains(&helper_rva) {
            continue;
        }
        if let Some(sig) = analyze_helper(&ctx, helper_rva, false) {
            ctx.helper_sigs.insert(helper_rva, sig);
            newly_found.push(helper_rva);
        }
    }

    // Bounded fixed-point propagation for thin wrappers forwarding params to a discovered helper.
    for _ in 0..MAX_HELPER_ROUNDS {
        if newly_found.is_empty() {
            break;
        }
        let mut next_candidates = BTreeSet::new();
        for h in newly_found.drain(..) {
            for edge in graph.callers(h) {
                if !ctx.helper_sigs.contains_key(&edge.caller_rva)
                    && !ctx.base_ctor_rvas.contains(&edge.caller_rva)
                {
                    next_candidates.insert(edge.caller_rva);
                }
            }
        }
        for caller_rva in next_candidates {
            if let Some(sig) = analyze_helper(&ctx, caller_rva, true) {
                ctx.helper_sigs.insert(caller_rva, sig);
                newly_found.push(caller_rva);
            }
        }
    }

    let ctor_or_helper_targets = ctx.base_ctor_rvas.len() + ctx.helper_sigs.len();

    // Step C: Bounded intra-function tracking across functions calling base ctors or helpers.
    let mut candidate_funcs: BTreeSet<u32> = BTreeSet::new();
    for &target in ctx.base_ctor_rvas.iter().chain(ctx.helper_sigs.keys()) {
        for edge in graph.callers(target) {
            if !ctx.helper_sigs.contains_key(&edge.caller_rva)
                && !ctx.base_ctor_rvas.contains(&edge.caller_rva)
            {
                candidate_funcs.insert(edge.caller_rva);
            }
        }
    }

    let mut candidate_call_sites = 0usize;
    let mut skipped_missing_strings = 0usize;
    let mut skipped_missing_callback = 0usize;
    let mut skipped_ambiguous = 0usize;
    let mut raw_records: Vec<RawRegistration> = Vec::new();
    let mut info_factory = InstructionInfoFactory::new();

    for reg_func_rva in candidate_funcs {
        let Some(func) = graph.func(reg_func_rva) else {
            continue;
        };
        let site_to_callee = build_site_callee_map(graph, reg_func_rva);
        let mut state = RegState::new(false);
        let mut budget = MAX_REG_FUNC_INSNS;

        for (chunk_idx, &chunk) in func.chunks.iter().enumerate() {
            if budget == 0 {
                break;
            }
            if chunk_idx > 0 {
                state.reset_volatile_for_chunk();
            }
            let insns = decode_chunk(pe, chunk, budget);
            budget = budget.saturating_sub(insns.len());

            for (idx, (site_rva, insn)) in insns.iter().enumerate() {
                if let Some(target) = call_target_at(pe, &site_to_callee, *site_rva, insn) {
                    if let Some(&sig) = ctx.helper_sigs.get(&target) {
                        candidate_call_sites += 1;
                        let fn_val = state.resolve_param_at_call(sig.fn_slot);
                        let cls_val = state.resolve_param_at_call(sig.class_slot);
                        let cb_val = state.resolve_param_at_call(sig.cb_slot);
                        let (fn_opt, cls_opt) = match (fn_val, cls_val) {
                            (TrackedVal::StringRva(fn_rva), TrackedVal::StringRva(cls_rva)) => (
                                read_papyrus_string(pe, rtti, fn_rva),
                                read_papyrus_string(pe, rtti, cls_rva),
                            ),
                            _ => (None, None),
                        };
                        match (fn_opt, cls_opt) {
                            (Some(fn_name), Some(class_name)) => match cb_val {
                                TrackedVal::CodeRva(callback_rva) => {
                                    raw_records.push(RawRegistration {
                                        fn_name,
                                        class_name,
                                        callback_rva,
                                        reg_site_rva: *site_rva,
                                        reg_func_rva,
                                        pattern: PapyrusExtractionPattern::HelperBindCall,
                                        is_latent: sig.is_latent,
                                    });
                                }
                                _ => skipped_missing_callback += 1,
                            },
                            _ => skipped_missing_strings += 1,
                        }
                        state.on_call();
                        continue;
                    }

                    if ctx.base_ctor_rvas.contains(&target) {
                        candidate_call_sites += 1;
                        let (fn_opt, cls_opt) = match (state.regs[RDX_IDX], state.regs[R8_IDX]) {
                            (TrackedVal::StringRva(fn_rva), TrackedVal::StringRva(cls_rva)) => (
                                read_papyrus_string(pe, rtti, fn_rva),
                                read_papyrus_string(pe, rtti, cls_rva),
                            ),
                            _ => (None, None),
                        };
                        match (fn_opt, cls_opt) {
                            (Some(fn_name), Some(class_name)) => {
                                match scan_direct_lookahead(
                                    &ctx,
                                    &state,
                                    &insns[idx + 1..],
                                    &site_to_callee,
                                ) {
                                    LookaheadOutcome::Resolved {
                                        is_latent,
                                        callback_rva,
                                    } => {
                                        raw_records.push(RawRegistration {
                                            fn_name,
                                            class_name,
                                            callback_rva,
                                            reg_site_rva: *site_rva,
                                            reg_func_rva,
                                            pattern:
                                                PapyrusExtractionPattern::DirectNativeFunctionCtor,
                                            is_latent,
                                        });
                                    }
                                    LookaheadOutcome::Ambiguous => skipped_ambiguous += 1,
                                    LookaheadOutcome::Missing => skipped_missing_callback += 1,
                                }
                            }
                            _ => skipped_missing_strings += 1,
                        }
                        state.on_call();
                        continue;
                    }

                    state.on_call();
                    continue;
                }

                if insn.flow_control() == FlowControl::IndirectCall {
                    state.on_call();
                } else {
                    state.step_insn(&ctx, insn, &mut info_factory);
                }
            }
        }
    }

    // Step D: Per-function order disambiguation, deduplication, classification, and summary.
    let mut by_func: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
    for (idx, rec) in raw_records.iter().enumerate() {
        by_func.entry(rec.reg_func_rva).or_default().push(idx);
    }
    for indices in by_func.values() {
        let mut fn_counts: HashMap<String, usize> = HashMap::new();
        let mut class_counts: HashMap<String, usize> = HashMap::new();
        for &idx in indices {
            *fn_counts
                .entry(raw_records[idx].fn_name.to_ascii_lowercase())
                .or_default() += 1;
            *class_counts
                .entry(raw_records[idx].class_name.to_ascii_lowercase())
                .or_default() += 1;
        }
        let max_fn_freq = fn_counts.values().copied().max().unwrap_or(0);
        let max_class_freq = class_counts.values().copied().max().unwrap_or(0);
        let distinct_classes = class_counts.len();
        if max_fn_freq >= 3 && distinct_classes >= 2 && max_fn_freq > max_class_freq {
            for &idx in indices {
                let rec = &mut raw_records[idx];
                std::mem::swap(&mut rec.class_name, &mut rec.fn_name);
            }
        }
    }

    raw_records.sort_by(|a, b| {
        a.class_name
            .cmp(&b.class_name)
            .then_with(|| a.fn_name.cmp(&b.fn_name))
            .then_with(|| a.callback_rva.cmp(&b.callback_rva))
            .then_with(|| a.reg_site_rva.cmp(&b.reg_site_rva))
    });

    let mut seen: HashSet<(String, String, u32)> = HashSet::new();
    let mut functions = Vec::new();
    let mut unique_funcs: HashSet<(String, String)> = HashSet::new();
    let mut unique_classes: HashSet<String> = HashSet::new();
    let mut real_function_count = 0usize;
    let mut small_wrapper_count = 0usize;
    let mut thunk_count = 0usize;
    let mut unknown_kind_count = 0usize;

    for rec in raw_records {
        let cls_ci = rec.class_name.to_ascii_lowercase();
        let fn_ci = rec.fn_name.to_ascii_lowercase();
        if !seen.insert((cls_ci.clone(), fn_ci.clone(), rec.callback_rva)) {
            continue;
        }

        let (callback_kind, callback_insn_count, callback_size_bytes, wrapped_target_rva) =
            classify_callback(pe, graph, rec.callback_rva);
        match callback_kind {
            PapyrusCallbackKind::RealFunction => real_function_count += 1,
            PapyrusCallbackKind::SmallWrapper => small_wrapper_count += 1,
            PapyrusCallbackKind::Thunk => thunk_count += 1,
            PapyrusCallbackKind::Unknown => unknown_kind_count += 1,
        }

        unique_classes.insert(cls_ci.clone());
        unique_funcs.insert((cls_ci, fn_ci));

        let full_name = format!("{}.{}", rec.class_name, rec.fn_name);
        functions.push(PapyrusNativeFunction {
            script_class: rec.class_name,
            function_name: rec.fn_name,
            full_name,
            callback_rva: rec.callback_rva,
            callback_rva_hex: format!("0x{:x}", rec.callback_rva),
            callback_kind,
            callback_insn_count,
            callback_size_bytes,
            wrapped_target_rva,
            wrapped_target_rva_hex: wrapped_target_rva.map(|t| format!("0x{t:x}")),
            reg_site_rva: rec.reg_site_rva,
            reg_site_rva_hex: format!("0x{:x}", rec.reg_site_rva),
            reg_func_rva: rec.reg_func_rva,
            pattern: rec.pattern,
            is_latent: rec.is_latent,
        });
    }

    let extracted_count = functions.len();
    let reliable = extracted_count > 0 && extracted_count.saturating_mul(2) >= candidate_call_sites;
    let reliability_note = if reliable {
        format!(
            "extracted {extracted_count} registrations from {candidate_call_sites} candidate call sites (>= 50% yield)"
        )
    } else if extracted_count == 0 {
        format!(
            "extracted 0 registrations from {candidate_call_sites} candidate call sites ({ctor_or_helper_targets} ctor/helper targets)"
        )
    } else {
        format!(
            "low extraction yield: {extracted_count} of {candidate_call_sites} candidate call sites (< 50% yield)"
        )
    };

    PapyrusScanReport {
        summary: PapyrusScanSummary {
            native_base_classes_found: base_classes.len(),
            native_derived_classes_found: derived_classes.len(),
            ctor_or_helper_targets,
            candidate_call_sites,
            extracted_count,
            unique_functions: unique_funcs.len(),
            unique_classes: unique_classes.len(),
            real_function_count,
            small_wrapper_count,
            thunk_count,
            unknown_kind_count,
            skipped_missing_strings,
            skipped_missing_callback,
            skipped_ambiguous,
            reliable,
            reliability_note,
        },
        functions,
    }
}

/// Join two [`PapyrusScanReport`]s with case-insensitive 1:1 unique matching on
/// `(script_class, function_name)`, skipping ambiguous duplicates on either side.
pub fn join_papyrus_natives(
    source: &PapyrusScanReport,
    target: &PapyrusScanReport,
) -> PapyrusJoinReport {
    let mut src_groups: BTreeMap<(String, String), Vec<&PapyrusNativeFunction>> = BTreeMap::new();
    for f in &source.functions {
        src_groups
            .entry((
                f.script_class.to_ascii_lowercase(),
                f.function_name.to_ascii_lowercase(),
            ))
            .or_default()
            .push(f);
    }

    let mut tgt_groups: BTreeMap<(String, String), Vec<&PapyrusNativeFunction>> = BTreeMap::new();
    for f in &target.functions {
        tgt_groups
            .entry((
                f.script_class.to_ascii_lowercase(),
                f.function_name.to_ascii_lowercase(),
            ))
            .or_default()
            .push(f);
    }

    let mut pairs = Vec::new();
    for (key, src_entries) in &src_groups {
        if src_entries.len() != 1 {
            continue;
        }
        let Some(tgt_entries) = tgt_groups.get(key) else {
            continue;
        };
        if tgt_entries.len() != 1 {
            continue;
        }
        let src = src_entries[0];
        let tgt = tgt_entries[0];
        pairs.push(PapyrusSharedPair {
            script_class: src.script_class.clone(),
            function_name: src.function_name.clone(),
            full_name: src.full_name.clone(),
            source_rva: src.callback_rva,
            source_rva_hex: src.callback_rva_hex.clone(),
            source_kind: src.callback_kind,
            target_rva: tgt.callback_rva,
            target_rva_hex: tgt.callback_rva_hex.clone(),
            target_kind: tgt.callback_kind,
        });
    }

    pairs.sort_by(|a, b| {
        a.script_class
            .cmp(&b.script_class)
            .then_with(|| a.function_name.cmp(&b.function_name))
            .then_with(|| a.source_rva.cmp(&b.source_rva))
            .then_with(|| a.target_rva.cmp(&b.target_rva))
    });

    let source_found = src_groups.len();
    let target_found = tgt_groups.len();
    let shared_count = pairs.len();
    PapyrusJoinReport {
        source_found,
        target_found,
        shared_count,
        source_only: source_found.saturating_sub(shared_count),
        target_only: target_found.saturating_sub(shared_count),
        pairs,
    }
}

/// Render a [`PapyrusJoinReport`] as `source_rva,target_rva,name` CSV compatible with
/// `reloc::parse_known_pairs`.
///
/// Duplicate `source_rva` entries mapping to conflicting `target_rva`s are omitted, and duplicate
/// aliases sharing the same `(source_rva, target_rva)` emit the deterministic first row so the
/// output satisfies `reloc::parse_known_pairs`'s unique-`source_rva` requirement.
pub fn render_known_pairs_csv(join: &PapyrusJoinReport) -> String {
    let mut target_by_src: HashMap<u32, Option<u32>> = HashMap::new();
    for pair in &join.pairs {
        target_by_src
            .entry(pair.source_rva)
            .and_modify(|existing| {
                if *existing != Some(pair.target_rva) {
                    *existing = None;
                }
            })
            .or_insert(Some(pair.target_rva));
    }

    let mut out = String::from("source_rva,target_rva,name\n");
    let mut emitted_src: HashSet<u32> = HashSet::new();
    for pair in &join.pairs {
        if target_by_src.get(&pair.source_rva) == Some(&Some(pair.target_rva))
            && emitted_src.insert(pair.source_rva)
        {
            out.push_str(&format!(
                "0x{:x},0x{:x},{}\n",
                pair.source_rva, pair.target_rva, pair.full_name
            ));
        }
    }
    out
}

/// Render a [`PapyrusScanReport`] as a sorted `"0x{rva:x}" -> "Papyrus::{class}::{func}"` map,
/// keeping the deterministic first name on colliding callback RVAs.
pub fn render_symbols_json(report: &PapyrusScanReport) -> BTreeMap<String, String> {
    let mut refs: Vec<&PapyrusNativeFunction> = report.functions.iter().collect();
    refs.sort_by(|a, b| {
        a.script_class
            .cmp(&b.script_class)
            .then_with(|| a.function_name.cmp(&b.function_name))
            .then_with(|| a.callback_rva.cmp(&b.callback_rva))
    });
    let mut map = BTreeMap::new();
    for f in refs {
        map.entry(format!("0x{:x}", f.callback_rva))
            .or_insert_with(|| format!("Papyrus::{}::{}", f.script_class, f.function_name));
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BCD_HASPCHD;
    use graph::CallGraph;
    use pe64::{
        DOS_MAGIC, IMAGE_FILE_MACHINE_AMD64, IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA,
        IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE, PE32PLUS_MAGIC,
        PE_SIGNATURE,
    };

    const IMG_BASE: u64 = 0x1_4000_0000;
    const TEXT_RVA: u32 = 0x1000;
    const TEXT_SIZE: usize = 0x1000;
    const RDATA_RVA: u32 = 0x2000;
    const RDATA_SIZE: usize = 0x1000;
    const PDATA_RVA: u32 = 0x3000;
    const PDATA_SIZE: usize = 0x400;
    const XDATA_RVA: u32 = 0x4000;
    const XDATA_SIZE: usize = 0x200;

    fn build_large_synthetic_pe(
        text: &[u8],
        rdata: &[u8],
        pdata_entries: &[(u32, u32, u32)],
        xdata: &[u8],
    ) -> Pe64 {
        assert!(text.len() <= TEXT_SIZE);
        assert!(rdata.len() <= RDATA_SIZE);
        assert!(pdata_entries.len() * 12 <= PDATA_SIZE);
        assert!(xdata.len() <= XDATA_SIZE);

        let text_raw = 0x400usize;
        let rdata_raw = text_raw + TEXT_SIZE;
        let pdata_raw = rdata_raw + RDATA_SIZE;
        let xdata_raw = pdata_raw + PDATA_SIZE;
        let total_size = xdata_raw + XDATA_SIZE;

        let mut buf = vec![0u8; total_size];
        buf[0..2].copy_from_slice(&DOS_MAGIC.to_le_bytes());
        buf[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        buf[0x80..0x84].copy_from_slice(&PE_SIGNATURE.to_le_bytes());

        let coff = 0x84;
        buf[coff..coff + 2].copy_from_slice(&IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
        buf[coff + 2..coff + 4].copy_from_slice(&4u16.to_le_bytes());
        buf[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes());

        let opt = coff + 20;
        buf[opt..opt + 2].copy_from_slice(&PE32PLUS_MAGIC.to_le_bytes());
        buf[opt + 16..opt + 20].copy_from_slice(&TEXT_RVA.to_le_bytes());
        buf[opt + 24..opt + 32].copy_from_slice(&IMG_BASE.to_le_bytes());
        buf[opt + 56..opt + 60].copy_from_slice(&0x5000u32.to_le_bytes());
        buf[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes());
        buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());

        let pdata_bytes_len = (pdata_entries.len() * 12) as u32;
        let exc_dir = opt + 112 + 3 * 8;
        if pdata_bytes_len > 0 {
            buf[exc_dir..exc_dir + 4].copy_from_slice(&PDATA_RVA.to_le_bytes());
            buf[exc_dir + 4..exc_dir + 8].copy_from_slice(&pdata_bytes_len.to_le_bytes());
        }

        let sec_base = opt + 240;
        let write_sec = |buf: &mut [u8],
                         idx: usize,
                         name: &[u8],
                         vsize: u32,
                         vaddr: u32,
                         rsize: u32,
                         rptr: u32,
                         chars: u32| {
            let s = sec_base + idx * 40;
            buf[s..s + name.len()].copy_from_slice(name);
            buf[s + 8..s + 12].copy_from_slice(&vsize.to_le_bytes());
            buf[s + 12..s + 16].copy_from_slice(&vaddr.to_le_bytes());
            buf[s + 16..s + 20].copy_from_slice(&rsize.to_le_bytes());
            buf[s + 20..s + 24].copy_from_slice(&rptr.to_le_bytes());
            buf[s + 36..s + 40].copy_from_slice(&chars.to_le_bytes());
        };
        write_sec(
            &mut buf,
            0,
            b".text",
            TEXT_SIZE as u32,
            TEXT_RVA,
            TEXT_SIZE as u32,
            text_raw as u32,
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
        );
        write_sec(
            &mut buf,
            1,
            b".rdata",
            RDATA_SIZE as u32,
            RDATA_RVA,
            RDATA_SIZE as u32,
            rdata_raw as u32,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        );
        write_sec(
            &mut buf,
            2,
            b".pdata",
            PDATA_SIZE as u32,
            PDATA_RVA,
            PDATA_SIZE as u32,
            pdata_raw as u32,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        );
        write_sec(
            &mut buf,
            3,
            b".xdata",
            XDATA_SIZE as u32,
            XDATA_RVA,
            XDATA_SIZE as u32,
            xdata_raw as u32,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        );

        buf[text_raw..text_raw + text.len()].copy_from_slice(text);
        buf[rdata_raw..rdata_raw + rdata.len()].copy_from_slice(rdata);
        for (i, &(b, e, u)) in pdata_entries.iter().enumerate() {
            let off = pdata_raw + i * 12;
            buf[off..off + 4].copy_from_slice(&b.to_le_bytes());
            buf[off + 4..off + 8].copy_from_slice(&e.to_le_bytes());
            buf[off + 8..off + 12].copy_from_slice(&u.to_le_bytes());
        }
        buf[xdata_raw..xdata_raw + xdata.len()].copy_from_slice(xdata);

        Pe64::from_bytes(buf).expect("valid synthetic PE64")
    }

    struct TextAsm {
        buf: Vec<u8>,
        cursor: usize,
    }

    impl TextAsm {
        fn new() -> Self {
            Self {
                buf: vec![0xCCu8; TEXT_SIZE],
                cursor: 0,
            }
        }

        fn align_at(&mut self, rva: u32) {
            self.cursor = (rva - TEXT_RVA) as usize;
        }

        fn cur_rva(&self) -> u32 {
            TEXT_RVA + self.cursor as u32
        }

        fn emit(&mut self, bytes: &[u8]) {
            self.buf[self.cursor..self.cursor + bytes.len()].copy_from_slice(bytes);
            self.cursor += bytes.len();
        }

        fn lea_rip(&mut self, opcode_modrm: [u8; 3], target_rva: u32) {
            let next_rva = self.cur_rva() + 7;
            let disp = (target_rva as i64 - next_rva as i64) as i32;
            let d = disp.to_le_bytes();
            self.emit(&[
                opcode_modrm[0],
                opcode_modrm[1],
                opcode_modrm[2],
                d[0],
                d[1],
                d[2],
                d[3],
            ]);
        }

        fn lea_rax_rip(&mut self, target_rva: u32) {
            self.lea_rip([0x48, 0x8D, 0x05], target_rva);
        }

        fn lea_rdx_rip(&mut self, target_rva: u32) {
            self.lea_rip([0x48, 0x8D, 0x15], target_rva);
        }

        fn lea_r8_rip(&mut self, target_rva: u32) {
            self.lea_rip([0x4C, 0x8D, 0x05], target_rva);
        }

        fn lea_r9_rip(&mut self, target_rva: u32) {
            self.lea_rip([0x4C, 0x8D, 0x0D], target_rva);
        }

        fn lea_r14_rip(&mut self, target_rva: u32) {
            self.lea_rip([0x4C, 0x8D, 0x35], target_rva);
        }

        fn call_rel(&mut self, target_rva: u32) {
            let next_rva = self.cur_rva() + 5;
            let disp = (target_rva as i64 - next_rva as i64) as i32;
            let d = disp.to_le_bytes();
            self.emit(&[0xE8, d[0], d[1], d[2], d[3]]);
        }

        fn jmp_rel(&mut self, target_rva: u32) {
            let next_rva = self.cur_rva() + 5;
            let disp = (target_rva as i64 - next_rva as i64) as i32;
            let d = disp.to_le_bytes();
            self.emit(&[0xE9, d[0], d[1], d[2], d[3]]);
        }

        fn emit_real_body(&mut self, ret_val: u32) {
            for _ in 0..26 {
                self.emit(&[0x90]); // nop
            }
            let v = ret_val.to_le_bytes();
            self.emit(&[0xB8, v[0], v[1], v[2], v[3], 0xC3]); // mov eax, imm; ret
        }
    }

    fn write_rdata_u32(rdata: &mut [u8], rva: u32, v: u32) {
        let o = (rva - RDATA_RVA) as usize;
        rdata[o..o + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn write_rdata_i32(rdata: &mut [u8], rva: u32, v: i32) {
        let o = (rva - RDATA_RVA) as usize;
        rdata[o..o + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn write_rdata_u64(rdata: &mut [u8], rva: u32, v: u64) {
        let o = (rva - RDATA_RVA) as usize;
        rdata[o..o + 8].copy_from_slice(&v.to_le_bytes());
    }

    fn write_rdata_cstr(rdata: &mut [u8], rva: u32, s: &str) {
        let o = (rva - RDATA_RVA) as usize;
        rdata[o..o + s.len()].copy_from_slice(s.as_bytes());
        rdata[o + s.len()] = 0;
    }

    struct RttiEntrySpec<'a> {
        mangled: &'a str,
        td_rva: u32,
        chd_rva: u32,
        bca_rva: u32,
        bcd_rva: u32,
        col_rva: u32,
        vt_rva: u32,
        slot0_rva: u32,
    }

    fn write_rtti_class(
        rdata: &mut [u8],
        spec: &RttiEntrySpec<'_>,
        chain_bcd_rvas: &[u32],
    ) {
        write_rdata_u64(rdata, spec.vt_rva - 8, IMG_BASE + spec.col_rva as u64);
        write_rdata_u64(rdata, spec.vt_rva, IMG_BASE + spec.slot0_rva as u64);

        write_rdata_cstr(rdata, spec.td_rva + 16, spec.mangled);

        write_rdata_u32(rdata, spec.col_rva, 1);
        write_rdata_u32(rdata, spec.col_rva + 4, 0);
        write_rdata_u32(rdata, spec.col_rva + 8, 0);
        write_rdata_u32(rdata, spec.col_rva + 12, spec.td_rva);
        write_rdata_u32(rdata, spec.col_rva + 16, spec.chd_rva);
        write_rdata_u32(rdata, spec.col_rva + 20, spec.col_rva);

        write_rdata_u32(rdata, spec.chd_rva, 0);
        write_rdata_u32(rdata, spec.chd_rva + 4, 0);
        write_rdata_u32(rdata, spec.chd_rva + 8, chain_bcd_rvas.len() as u32);
        write_rdata_u32(rdata, spec.chd_rva + 12, spec.bca_rva);

        for (idx, &bcd_rva) in chain_bcd_rvas.iter().enumerate() {
            write_rdata_u32(rdata, spec.bca_rva + (idx as u32) * 4, bcd_rva);
        }

        write_rdata_u32(rdata, spec.bcd_rva, spec.td_rva);
        write_rdata_u32(rdata, spec.bcd_rva + 4, (chain_bcd_rvas.len() - 1) as u32);
        write_rdata_i32(rdata, spec.bcd_rva + 8, 0);
        write_rdata_i32(rdata, spec.bcd_rva + 12, -1);
        write_rdata_i32(rdata, spec.bcd_rva + 16, 0);
        write_rdata_u32(rdata, spec.bcd_rva + 20, BCD_HASPCHD);
        write_rdata_u32(rdata, spec.bcd_rva + 24, spec.chd_rva);
    }

    fn build_papyrus_fixture_pe() -> Pe64 {
        const VT_IFUNC: u32 = 0x2008;
        const VT_BASE: u32 = 0x2028;
        const VT_NF0: u32 = 0x2048;
        const VT_LATENT1: u32 = 0x2068;

        const STR_ACTOR: u32 = 0x2800;
        const STR_IS_DEAD: u32 = 0x2820;
        const STR_GET_HEALTH: u32 = 0x2840;
        const STR_RESET_AI: u32 = 0x2860;
        const STR_GAME: u32 = 0x2880;
        const STR_WAIT_GAME_TIME: u32 = 0x28A0;
        const STR_UI: u32 = 0x28C0;
        const STR_LOG: u32 = 0x28D0;
        const STR_WIDGET: u32 = 0x28E0;
        const STR_SHOW: u32 = 0x2900;
        const STR_HIDE: u32 = 0x2910;
        const STR_CLOSE: u32 = 0x2920;

        let mut rdata = vec![0u8; RDATA_SIZE];
        let spec_ifunc = RttiEntrySpec {
            mangled: ".?AVIFunction@BSScript@@",
            td_rva: 0x2100,
            chd_rva: 0x2300,
            bca_rva: 0x2400,
            bcd_rva: 0x2500,
            col_rva: 0x2600,
            vt_rva: VT_IFUNC,
            slot0_rva: 0x1010,
        };
        let spec_base = RttiEntrySpec {
            mangled: ".?AVNativeFunctionBase@NF_util@BSScript@@",
            td_rva: 0x2160,
            chd_rva: 0x2320,
            bca_rva: 0x2420,
            bcd_rva: 0x2520,
            col_rva: 0x2620,
            vt_rva: VT_BASE,
            slot0_rva: 0x1010,
        };
        let spec_nf0 = RttiEntrySpec {
            mangled: ".?AVNativeFunction0@BSScript@@",
            td_rva: 0x21C0,
            chd_rva: 0x2340,
            bca_rva: 0x2440,
            bcd_rva: 0x2540,
            col_rva: 0x2640,
            vt_rva: VT_NF0,
            slot0_rva: 0x1010,
        };
        let spec_latent1 = RttiEntrySpec {
            mangled: ".?AVLatentNativeFunction1@BSScript@@",
            td_rva: 0x2220,
            chd_rva: 0x2360,
            bca_rva: 0x2460,
            bcd_rva: 0x2560,
            col_rva: 0x2660,
            vt_rva: VT_LATENT1,
            slot0_rva: 0x1010,
        };

        write_rtti_class(&mut rdata, &spec_ifunc, &[spec_ifunc.bcd_rva]);
        write_rtti_class(
            &mut rdata,
            &spec_base,
            &[spec_base.bcd_rva, spec_ifunc.bcd_rva],
        );
        write_rtti_class(
            &mut rdata,
            &spec_nf0,
            &[spec_nf0.bcd_rva, spec_base.bcd_rva, spec_ifunc.bcd_rva],
        );
        write_rtti_class(
            &mut rdata,
            &spec_latent1,
            &[spec_latent1.bcd_rva, spec_base.bcd_rva, spec_ifunc.bcd_rva],
        );

        write_rdata_cstr(&mut rdata, STR_ACTOR, "Actor");
        write_rdata_cstr(&mut rdata, STR_IS_DEAD, "IsDead");
        write_rdata_cstr(&mut rdata, STR_GET_HEALTH, "GetHealth");
        write_rdata_cstr(&mut rdata, STR_RESET_AI, "ResetAI");
        write_rdata_cstr(&mut rdata, STR_GAME, "Game");
        write_rdata_cstr(&mut rdata, STR_WAIT_GAME_TIME, "WaitGameTime");
        write_rdata_cstr(&mut rdata, STR_UI, "UI");
        write_rdata_cstr(&mut rdata, STR_LOG, "Log");
        write_rdata_cstr(&mut rdata, STR_WIDGET, "Widget");
        write_rdata_cstr(&mut rdata, STR_SHOW, "Show");
        write_rdata_cstr(&mut rdata, STR_HIDE, "Hide");
        write_rdata_cstr(&mut rdata, STR_CLOSE, "Close");

        const FN_BASE_CTOR: u32 = 0x1000;
        const FN_STUB_SLOT0: u32 = 0x1010;
        const FN_REAL_CB: u32 = 0x1020;
        const FN_REAL_TARGET: u32 = 0x1050;
        const FN_SMALL_WRAPPER: u32 = 0x1080;
        const FN_THUNK_CB: u32 = 0x1090;
        const FN_LATENT_CB: u32 = 0x10A0;
        const FN_INDIRECT_WRAPPER: u32 = 0x10D0;
        const FN_BIND_HELPER: u32 = 0x1100;
        const FN_BIND_STACK_HELPER: u32 = 0x1150;
        const FN_REG_ACTOR: u32 = 0x1200;
        const FN_REG_GAME: u32 = 0x1300;
        const FN_REG_SWAPPED: u32 = 0x1400;

        let mut asm = TextAsm::new();
        let mut pdata = Vec::new();

        asm.align_at(FN_BASE_CTOR);
        asm.lea_rax_rip(VT_BASE);
        asm.emit(&[0x48, 0x89, 0x01]);
        asm.emit(&[0x48, 0x89, 0xC8]);
        asm.emit(&[0xC3]);
        pdata.push((FN_BASE_CTOR, asm.cur_rva(), XDATA_RVA));

        asm.align_at(FN_STUB_SLOT0);
        asm.emit(&[0xC3]);
        pdata.push((FN_STUB_SLOT0, asm.cur_rva(), XDATA_RVA));

        asm.align_at(FN_REAL_CB);
        asm.emit_real_body(1);
        pdata.push((FN_REAL_CB, asm.cur_rva(), XDATA_RVA));

        asm.align_at(FN_REAL_TARGET);
        asm.emit_real_body(2);
        pdata.push((FN_REAL_TARGET, asm.cur_rva(), XDATA_RVA));

        asm.align_at(FN_SMALL_WRAPPER);
        asm.emit(&[0x48, 0x83, 0xEC, 0x28]);
        asm.call_rel(FN_REAL_TARGET);
        asm.emit(&[0x48, 0x83, 0xC4, 0x28]);
        asm.emit(&[0xC3]);
        pdata.push((FN_SMALL_WRAPPER, asm.cur_rva(), XDATA_RVA));

        asm.align_at(FN_THUNK_CB);
        asm.jmp_rel(FN_REAL_TARGET);
        pdata.push((FN_THUNK_CB, asm.cur_rva(), XDATA_RVA));

        asm.align_at(FN_LATENT_CB);
        asm.emit_real_body(3);
        pdata.push((FN_LATENT_CB, asm.cur_rva(), XDATA_RVA));

        asm.align_at(FN_INDIRECT_WRAPPER);
        asm.emit(&[0x48, 0x83, 0xEC, 0x28]);
        asm.emit(&[0x48, 0x8B, 0x01]);
        asm.emit(&[0xFF, 0x50, 0x10]);
        asm.emit(&[0x48, 0x83, 0xC4, 0x28]);
        asm.emit(&[0xC3]);
        pdata.push((FN_INDIRECT_WRAPPER, asm.cur_rva(), XDATA_RVA));

        // 0x1100: BindNativeHelper(rcx=vm/obj, rdx=class, r8=fn, r9=cb)
        asm.align_at(FN_BIND_HELPER);
        asm.emit(&[0x53]);
        asm.emit(&[0x48, 0x83, 0xEC, 0x20]);
        asm.emit(&[0x48, 0x89, 0xCB]);
        asm.emit(&[0x49, 0x89, 0xD4]);
        asm.emit(&[0x4D, 0x89, 0xC5]);
        asm.emit(&[0x4D, 0x89, 0xCE]);
        asm.emit(&[0x48, 0x89, 0xD9]);
        asm.emit(&[0x4C, 0x89, 0xEA]);
        asm.emit(&[0x4D, 0x89, 0xE0]);
        asm.call_rel(FN_BASE_CTOR);
        asm.lea_rax_rip(VT_LATENT1);
        asm.emit(&[0x48, 0x89, 0x03]);
        asm.emit(&[0x4C, 0x89, 0x73, 0x50]);
        asm.emit(&[0x48, 0x83, 0xC4, 0x20]);
        asm.emit(&[0x5B]);
        asm.emit(&[0xC3]);
        pdata.push((FN_BIND_HELPER, asm.cur_rva(), XDATA_RVA));

        // 0x1150: BindNativeStackHelper(rcx=obj, rdx=fn, r8=class, r9=isStatic, [rsp+0x28]=cb)
        asm.align_at(FN_BIND_STACK_HELPER);
        asm.emit(&[0x53]);
        asm.emit(&[0x48, 0x83, 0xEC, 0x20]);
        asm.emit(&[0x48, 0x89, 0xCB]);
        asm.emit(&[0x4C, 0x8B, 0x74, 0x24, 0x50]);
        asm.call_rel(FN_BASE_CTOR);
        asm.lea_rax_rip(VT_NF0);
        asm.emit(&[0x48, 0x89, 0x03]);
        asm.emit(&[0x4C, 0x89, 0x73, 0x50]);
        asm.emit(&[0x48, 0x83, 0xC4, 0x20]);
        asm.emit(&[0x5B]);
        asm.emit(&[0xC3]);
        pdata.push((FN_BIND_STACK_HELPER, asm.cur_rva(), XDATA_RVA));

        // 0x1200: RegisterActorFunctions (DirectNativeFunctionCtor x3)
        asm.align_at(FN_REG_ACTOR);
        asm.emit(&[0x53]);
        asm.emit(&[0x48, 0x83, 0xEC, 0x20]);
        asm.emit(&[0x48, 0x89, 0xCB]);

        asm.lea_rdx_rip(STR_IS_DEAD);
        asm.lea_r8_rip(STR_ACTOR);
        asm.emit(&[0x48, 0x89, 0xD9]);
        asm.call_rel(FN_BASE_CTOR);
        asm.lea_rax_rip(VT_NF0);
        asm.emit(&[0x48, 0x89, 0x03]);
        asm.lea_rax_rip(FN_REAL_CB);
        asm.emit(&[0x48, 0x89, 0x43, 0x50]);

        asm.lea_rdx_rip(STR_GET_HEALTH);
        asm.lea_r8_rip(STR_ACTOR);
        asm.emit(&[0x48, 0x89, 0xD9]);
        asm.call_rel(FN_BASE_CTOR);
        asm.emit(&[0x48, 0x89, 0xC6]);
        asm.lea_rax_rip(VT_NF0);
        asm.emit(&[0x48, 0x89, 0x06]);
        asm.lea_rax_rip(FN_SMALL_WRAPPER);
        asm.emit(&[0x48, 0x89, 0x46, 0x50]);

        asm.lea_r14_rip(FN_THUNK_CB);
        asm.lea_rdx_rip(STR_RESET_AI);
        asm.lea_r8_rip(STR_ACTOR);
        asm.emit(&[0x48, 0x89, 0xD9]);
        asm.call_rel(FN_BASE_CTOR);
        asm.lea_rax_rip(VT_NF0);
        asm.emit(&[0x48, 0x89, 0x03]);
        asm.emit(&[0x4C, 0x89, 0x73, 0x50]);

        asm.emit(&[0x48, 0x83, 0xC4, 0x20]);
        asm.emit(&[0x5B]);
        asm.emit(&[0xC3]);
        pdata.push((FN_REG_ACTOR, asm.cur_rva(), XDATA_RVA));

        // 0x1300: RegisterGameFunctions (HelperBindCall x2: register-arg + stack-arg)
        asm.align_at(FN_REG_GAME);
        asm.emit(&[0x48, 0x83, 0xEC, 0x38]);
        asm.lea_rdx_rip(STR_GAME);
        asm.lea_r8_rip(STR_WAIT_GAME_TIME);
        asm.lea_r9_rip(FN_LATENT_CB);
        asm.call_rel(FN_BIND_HELPER);
        asm.lea_rax_rip(FN_INDIRECT_WRAPPER);
        asm.emit(&[0x48, 0x89, 0x44, 0x24, 0x20]);
        asm.lea_rdx_rip(STR_LOG);
        asm.lea_r8_rip(STR_UI);
        asm.emit(&[0x41, 0xB9, 0x01, 0x00, 0x00, 0x00]);
        asm.call_rel(FN_BIND_STACK_HELPER);
        asm.emit(&[0x48, 0x83, 0xC4, 0x38]);
        asm.emit(&[0xC3]);
        pdata.push((FN_REG_GAME, asm.cur_rva(), XDATA_RVA));

        // 0x1400: RegisterSwappedFunctions (3 direct calls with rdx="Widget", r8=method -> swapped!)
        asm.align_at(FN_REG_SWAPPED);
        asm.emit(&[0x53]);
        asm.emit(&[0x48, 0x83, 0xEC, 0x20]);
        asm.emit(&[0x48, 0x89, 0xCB]);
        for &method_rva in &[STR_SHOW, STR_HIDE, STR_CLOSE] {
            asm.lea_rdx_rip(STR_WIDGET);
            asm.lea_r8_rip(method_rva);
            asm.emit(&[0x48, 0x89, 0xD9]);
            asm.call_rel(FN_BASE_CTOR);
            asm.lea_rax_rip(VT_NF0);
            asm.emit(&[0x48, 0x89, 0x03]);
            asm.lea_rax_rip(FN_REAL_CB);
            asm.emit(&[0x48, 0x89, 0x43, 0x50]);
        }
        asm.emit(&[0x48, 0x83, 0xC4, 0x20]);
        asm.emit(&[0x5B]);
        asm.emit(&[0xC3]);
        pdata.push((FN_REG_SWAPPED, asm.cur_rva(), XDATA_RVA));

        let xdata = [0x01u8, 0x00, 0x00, 0x00];
        build_large_synthetic_pe(&asm.buf, &rdata, &pdata, &xdata)
    }

    #[test]
    fn synthetic_papyrus_direct_helper_stack_and_order_swap() {
        let pe = build_papyrus_fixture_pe();
        let cg = CallGraph::build(&pe);
        let rtti = RttiIndex::scan(&pe, &cg);
        let report = extract_papyrus_natives(&pe, &cg, &rtti);

        assert!(report.summary.reliable, "note: {}", report.summary.reliability_note);
        assert_eq!(report.summary.native_base_classes_found, 1);
        assert_eq!(report.summary.native_derived_classes_found, 2);
        assert_eq!(report.summary.ctor_or_helper_targets, 3);
        assert_eq!(report.summary.candidate_call_sites, 8);
        assert_eq!(report.summary.extracted_count, 8);
        assert_eq!(report.summary.unique_classes, 4);
        assert_eq!(report.summary.unique_functions, 8);
        assert_eq!(report.summary.real_function_count, 5);
        assert_eq!(report.summary.small_wrapper_count, 2);
        assert_eq!(report.summary.thunk_count, 1);
        assert_eq!(report.summary.unknown_kind_count, 0);
        assert_eq!(report.summary.skipped_missing_strings, 0);
        assert_eq!(report.summary.skipped_missing_callback, 0);

        let by_name = |name: &str| {
            report
                .functions
                .iter()
                .find(|f| f.full_name == name)
                .unwrap_or_else(|| panic!("missing {name} in {:?}", report.functions))
        };

        let is_dead = by_name("Actor.IsDead");
        assert_eq!(is_dead.callback_rva, 0x1020);
        assert_eq!(is_dead.callback_rva_hex, "0x1020");
        assert_eq!(is_dead.callback_kind, PapyrusCallbackKind::RealFunction);
        assert_eq!(is_dead.wrapped_target_rva, None);
        assert_eq!(is_dead.pattern, PapyrusExtractionPattern::DirectNativeFunctionCtor);
        assert!(!is_dead.is_latent);

        let get_health = by_name("Actor.GetHealth");
        assert_eq!(get_health.callback_rva, 0x1080);
        assert_eq!(get_health.callback_kind, PapyrusCallbackKind::SmallWrapper);
        assert_eq!(get_health.wrapped_target_rva, Some(0x1050));
        assert_eq!(get_health.wrapped_target_rva_hex.as_deref(), Some("0x1050"));
        assert!(!get_health.is_latent);

        let reset_ai = by_name("Actor.ResetAI");
        assert_eq!(reset_ai.callback_rva, 0x1090);
        assert_eq!(reset_ai.callback_kind, PapyrusCallbackKind::Thunk);
        assert_eq!(reset_ai.wrapped_target_rva, Some(0x1050));
        assert_eq!(reset_ai.wrapped_target_rva_hex.as_deref(), Some("0x1050"));

        let wait_game_time = by_name("Game.WaitGameTime");
        assert_eq!(wait_game_time.callback_rva, 0x10A0);
        assert_eq!(wait_game_time.callback_kind, PapyrusCallbackKind::RealFunction);
        assert_eq!(wait_game_time.pattern, PapyrusExtractionPattern::HelperBindCall);
        assert!(wait_game_time.is_latent);

        let ui_log = by_name("UI.Log");
        assert_eq!(ui_log.callback_rva, 0x10D0);
        assert_eq!(ui_log.callback_kind, PapyrusCallbackKind::SmallWrapper);
        assert_eq!(ui_log.wrapped_target_rva, None);
        assert_eq!(ui_log.pattern, PapyrusExtractionPattern::HelperBindCall);
        assert!(!ui_log.is_latent);

        for method in ["Show", "Hide", "Close"] {
            let entry = by_name(&format!("Widget.{method}"));
            assert_eq!(entry.script_class, "Widget");
            assert_eq!(entry.function_name, method);
            assert_eq!(entry.callback_rva, 0x1020);
        }

        let names: Vec<&str> = report.functions.iter().map(|f| f.full_name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "Actor.GetHealth",
                "Actor.IsDead",
                "Actor.ResetAI",
                "Game.WaitGameTime",
                "UI.Log",
                "Widget.Close",
                "Widget.Hide",
                "Widget.Show",
            ]
        );
    }

    #[test]
    fn negative_fixture_v1_has_no_papyrus_rtti() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/build/fixture_v1.dll");
        let pe = Pe64::open(path).expect("load fixture_v1.dll");
        let cg = CallGraph::build(&pe);
        let rtti = RttiIndex::scan_without_vcalls(&pe, &cg);
        let report = extract_papyrus_natives(&pe, &cg, &rtti);

        assert_eq!(report.summary.extracted_count, 0);
        assert!(!report.summary.reliable);
        assert_eq!(
            report.summary.reliability_note,
            "no BSScript NativeFunctionBase/NativeFunction RTTI classes found"
        );
        assert!(report.functions.is_empty());
    }

    #[test]
    fn join_csv_and_symbols_json_handle_case_duplicates_and_collisions() {
        let mk = |class: &str, func: &str, rva: u32, kind: PapyrusCallbackKind| {
            PapyrusNativeFunction {
                script_class: class.to_string(),
                function_name: func.to_string(),
                full_name: format!("{class}.{func}"),
                callback_rva: rva,
                callback_rva_hex: format!("0x{rva:x}"),
                callback_kind: kind,
                callback_insn_count: 10,
                callback_size_bytes: 32,
                wrapped_target_rva: None,
                wrapped_target_rva_hex: None,
                reg_site_rva: 0x1200,
                reg_site_rva_hex: "0x1200".to_string(),
                reg_func_rva: 0x1100,
                pattern: PapyrusExtractionPattern::DirectNativeFunctionCtor,
                is_latent: false,
            }
        };

        let empty_summary = PapyrusScanSummary {
            native_base_classes_found: 1,
            native_derived_classes_found: 1,
            ctor_or_helper_targets: 1,
            candidate_call_sites: 4,
            extracted_count: 4,
            unique_functions: 4,
            unique_classes: 2,
            real_function_count: 4,
            small_wrapper_count: 0,
            thunk_count: 0,
            unknown_kind_count: 0,
            skipped_missing_strings: 0,
            skipped_missing_callback: 0,
            skipped_ambiguous: 0,
            reliable: true,
            reliability_note: "ok".to_string(),
        };

        let source = PapyrusScanReport {
            summary: empty_summary.clone(),
            functions: vec![
                mk("Actor", "IsDead", 0x1000, PapyrusCallbackKind::RealFunction),
                mk("Actor", "DupFn", 0x1010, PapyrusCallbackKind::RealFunction),
                mk("Game", "AliasA", 0x1020, PapyrusCallbackKind::SmallWrapper),
                mk("Game", "AliasB", 0x1020, PapyrusCallbackKind::SmallWrapper),
                mk("UI", "OnlySrc", 0x1030, PapyrusCallbackKind::Thunk),
            ],
        };
        let target = PapyrusScanReport {
            summary: empty_summary,
            functions: vec![
                mk("actor", "isdead", 0x2000, PapyrusCallbackKind::RealFunction),
                mk("Actor", "DupFn", 0x2010, PapyrusCallbackKind::RealFunction),
                mk("Actor", "DupFn", 0x2014, PapyrusCallbackKind::RealFunction),
                mk("Game", "AliasA", 0x2020, PapyrusCallbackKind::SmallWrapper),
                mk("Game", "AliasB", 0x2024, PapyrusCallbackKind::SmallWrapper),
                mk("UI", "OnlyTgt", 0x2030, PapyrusCallbackKind::RealFunction),
            ],
        };

        let join = join_papyrus_natives(&source, &target);
        assert_eq!(join.source_found, 5);
        assert_eq!(join.target_found, 5);
        assert_eq!(join.shared_count, 3);
        assert_eq!(join.source_only, 2);
        assert_eq!(join.target_only, 2);
        assert_eq!(join.pairs[0].full_name, "Actor.IsDead");
        assert_eq!(join.pairs[0].source_rva, 0x1000);
        assert_eq!(join.pairs[0].target_rva, 0x2000);

        let csv = render_known_pairs_csv(&join);
        assert_eq!(csv, "source_rva,target_rva,name\n0x1000,0x2000,Actor.IsDead\n");

        let syms = render_symbols_json(&source);
        assert_eq!(syms.get("0x1000").map(String::as_str), Some("Papyrus::Actor::IsDead"));
        assert_eq!(syms.get("0x1020").map(String::as_str), Some("Papyrus::Game::AliasA"));
        assert_eq!(syms.len(), 4);
    }
}
