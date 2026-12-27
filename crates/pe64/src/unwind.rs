//! Win64 `.pdata` (`RUNTIME_FUNCTION`) and `.xdata` (`UNWIND_INFO`) decoding,
//! exception handler classification, and global `UNW_FLAG_CHAININFO` inversion.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::Pe64;

/// No exception or termination handler.
pub const UNW_FLAG_NHANDLER: u8 = 0x00;
/// Function has an exception handler (`__CxxFrameHandler*`, `__C_specific_handler`, etc.).
pub const UNW_FLAG_EHANDLER: u8 = 0x01;
/// Function has a termination (unwind) handler.
pub const UNW_FLAG_UHANDLER: u8 = 0x02;
/// Trailing data is a chained `RUNTIME_FUNCTION` describing the parent frame/chunk.
pub const UNW_FLAG_CHAININFO: u8 = 0x04;

/// Standard Win64 x64 integer register names indexed by `UNWIND_CODE` `OpInfo` (`0..=15`).
pub const X64_REG_NAMES: [&str; 16] = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15",
];

/// Map a Win64 unwind register index (`0..=15`) to its canonical lowercase register name.
pub fn reg_name(reg: u8) -> &'static str {
    X64_REG_NAMES.get(reg as usize).copied().unwrap_or("unknown")
}

/// Half-open RVA range `[start, end)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AddrRange {
    pub start: u32,
    pub end: u32,
}

impl AddrRange {
    /// Create a new half-open RVA range `[start, end)`.
    pub const fn new(start: u32, end: u32) -> Self {
        Self { start, end }
    }

    /// Length of the range in bytes (`end.saturating_sub(start)`).
    pub const fn len(&self) -> u32 {
        self.end.saturating_sub(self.start)
    }

    /// True if `start >= end`.
    pub const fn is_empty(&self) -> bool {
        self.start >= self.end
    }

    /// True if `start <= rva < end`.
    pub const fn contains(&self, rva: u32) -> bool {
        rva >= self.start && rva < self.end
    }
}

/// A single 12-byte `.pdata` `RUNTIME_FUNCTION` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RuntimeFunction {
    pub begin_rva: u32,
    pub end_rva: u32,
    pub unwind_info_rva: u32,
}

impl RuntimeFunction {
    /// Byte size of this runtime function chunk (`end_rva.saturating_sub(begin_rva)`).
    pub const fn len(&self) -> u32 {
        self.end_rva.saturating_sub(self.begin_rva)
    }

    /// True if `begin_rva >= end_rva`.
    pub const fn is_empty(&self) -> bool {
        self.begin_rva >= self.end_rva
    }

    /// True if `begin_rva <= rva < end_rva`.
    pub const fn contains(&self, rva: u32) -> bool {
        rva >= self.begin_rva && rva < self.end_rva
    }

    /// Return this runtime function's `[begin_rva, end_rva)` as an [`AddrRange`].
    pub const fn range(&self) -> AddrRange {
        AddrRange {
            start: self.begin_rva,
            end: self.end_rva,
        }
    }
}

/// Decoded Win64 `UWOP_*` unwind operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UnwindOp {
    /// `UWOP_PUSH_NONVOL` (opcode 0, 1 slot): push integer register (`0..=15`).
    PushNonvol(u8),
    /// `UWOP_ALLOC_LARGE` (opcode 1, 2 or 3 slots): allocate `u32` bytes on stack.
    AllocLarge(u32),
    /// `UWOP_ALLOC_SMALL` (opcode 2, 1 slot): allocate `8..=128` bytes on stack (`info * 8 + 8`).
    AllocSmall(u32),
    /// `UWOP_SET_FPREG` (opcode 3, 1 slot): establish frame pointer (`frame_reg = RSP + frame_offset * 16`).
    SetFpReg,
    /// `UWOP_SAVE_NONVOL` (opcode 4, 2 slots): save integer register at scaled byte `offset`.
    SaveNonvol { reg: u8, offset: u32 },
    /// `UWOP_SAVE_NONVOL_FAR` (opcode 5, 3 slots): save integer register at unscaled 32-bit byte `offset`.
    SaveNonvolFar { reg: u8, offset: u32 },
    /// `UWOP_EPILOG` (opcode 6, 1 slot, UNWIND_INFO v2): epilog descriptor (`flags = info`, `size = code_offset`).
    Epilog { flags: u8, size: u8 },
    /// `UWOP_SPARE_CODE` (opcode 7, 3 slots): reserved spare unwind code.
    SpareCode,
    /// `UWOP_SAVE_XMM128` (opcode 8, 2 slots): save 128-bit XMM register at scaled byte `offset` (`slot * 16`).
    SaveXmm128 { reg: u8, offset: u32 },
    /// `UWOP_SAVE_XMM128_FAR` (opcode 9, 3 slots): save 128-bit XMM register at unscaled 32-bit byte `offset`.
    SaveXmm128Far { reg: u8, offset: u32 },
    /// `UWOP_PUSH_MACHFRAME` (opcode 10, 1 slot): hardware exception frame (`true` if error code pushed).
    PushMachFrame(bool),
}

/// A decoded `UNWIND_CODE` entry with its prologue byte offset and operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct UnwindCodeEntry {
    pub code_offset: u8,
    pub op: UnwindOp,
}

/// Classified Win64 exception handler kind for an `UNWIND_INFO` record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EhKind {
    None,
    CxxFrameHandler3,
    CxxFrameHandler4,
    CScopeTable,
    Unknown,
}

/// Decoded `.xdata` `UNWIND_INFO` structure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnwindInfo {
    pub version: u8,
    pub flags: u8,
    pub prolog_size: u8,
    pub frame_reg: u8,
    pub frame_offset: u8,
    pub codes: Vec<UnwindCodeEntry>,
    pub handler_rva: Option<u32>,
    pub chain: Option<RuntimeFunction>,
    pub eh_kind: EhKind,
    pub eh_data_rva: Option<u32>,
}

impl UnwindInfo {
    /// True if `UNW_FLAG_EHANDLER` is set.
    pub const fn has_ehandler(&self) -> bool {
        (self.flags & UNW_FLAG_EHANDLER) != 0
    }

    /// True if `UNW_FLAG_UHANDLER` is set.
    pub const fn has_uhandler(&self) -> bool {
        (self.flags & UNW_FLAG_UHANDLER) != 0
    }

    /// True if `UNW_FLAG_CHAININFO` is set.
    pub const fn is_chained(&self) -> bool {
        (self.flags & UNW_FLAG_CHAININFO) != 0
    }

    /// Scaled byte offset of the frame pointer (`frame_offset * 16`).
    pub const fn frame_offset_bytes(&self) -> u32 {
        (self.frame_offset as u32) * 16
    }

    /// Total fixed stack decrement performed by this unwind record's prologue ops
    /// (pushes + small/large allocations).
    pub fn stack_alloc_bytes(&self) -> u64 {
        let mut total = 0u64;
        for entry in &self.codes {
            match entry.op {
                UnwindOp::PushNonvol(_) => total += 8,
                UnwindOp::AllocSmall(n) | UnwindOp::AllocLarge(n) => total += n as u64,
                _ => {}
            }
        }
        total
    }

    /// Non-volatile integer registers pushed via `UWOP_PUSH_NONVOL`, in unwind-code order.
    pub fn pushed_nonvol_regs(&self) -> Vec<u8> {
        self.codes
            .iter()
            .filter_map(|c| match c.op {
                UnwindOp::PushNonvol(r) => Some(r),
                _ => None,
            })
            .collect()
    }
}

/// A logical Win64 function reconstructed from `.pdata` + global `UNW_FLAG_CHAININFO` inversion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionRecord {
    pub primary_rva: u32,
    pub primary_end: u32,
    /// `chunks[0]` is always the primary range `[primary_rva, primary_end)`;
    /// `chunks[1..]` are all transitively chained cold/split ranges sorted by start RVA.
    pub chunks: Vec<AddrRange>,
    pub unwind: Option<UnwindInfo>,
    pub is_leaf_inferred: bool,
}

impl FunctionRecord {
    /// Byte size of the primary entry chunk.
    pub const fn primary_size(&self) -> u32 {
        self.primary_end.saturating_sub(self.primary_rva)
    }

    /// Total byte size across the primary chunk and all chained cold/split chunks.
    pub fn total_size(&self) -> u32 {
        self.chunks.iter().map(AddrRange::len).sum()
    }

    /// True if this function has one or more chained cold/split chunks.
    pub fn has_cold_chunks(&self) -> bool {
        self.chunks.len() > 1
    }

    /// True if `rva` falls inside the primary chunk or any chained cold/split chunk.
    pub fn contains_rva(&self, rva: u32) -> bool {
        self.chunks.iter().any(|c| c.contains(rva))
    }
}

const UWOP_PUSH_NONVOL: u8 = 0;
const UWOP_ALLOC_LARGE: u8 = 1;
const UWOP_ALLOC_SMALL: u8 = 2;
const UWOP_SET_FPREG: u8 = 3;
const UWOP_SAVE_NONVOL: u8 = 4;
const UWOP_SAVE_NONVOL_FAR: u8 = 5;
const UWOP_EPILOG: u8 = 6;
const UWOP_SPARE_CODE: u8 = 7;
const UWOP_SAVE_XMM128: u8 = 8;
const UWOP_SAVE_XMM128_FAR: u8 = 9;
const UWOP_PUSH_MACHFRAME: u8 = 10;

const MAX_CHAIN_DEPTH: usize = 64;

/// Decode the `UNWIND_INFO` associated with a `RuntimeFunction`, following any
/// bit-0 indirect `RUNTIME_FUNCTION` pointer with cycle protection.
pub(crate) fn decode_unwind_for_rf(pe: &Pe64, rf: &RuntimeFunction) -> Option<UnwindInfo> {
    let mut cur_rf = *rf;
    let mut visited_indirect = HashSet::new();

    for _ in 0..MAX_CHAIN_DEPTH {
        if (cur_rf.unwind_info_rva & 1) == 0 {
            break;
        }
        let target_rf_rva = cur_rf.unwind_info_rva & !1;
        if !visited_indirect.insert(target_rf_rva) {
            return None;
        }
        let begin_rva = pe.read_u32(target_rf_rva)?;
        let end_rva = pe.read_u32(target_rf_rva.checked_add(4)?)?;
        let unwind_info_rva = pe.read_u32(target_rf_rva.checked_add(8)?)?;
        cur_rf = RuntimeFunction {
            begin_rva,
            end_rva,
            unwind_info_rva,
        };
    }

    if (cur_rf.unwind_info_rva & 1) != 0 {
        return None;
    }

    decode_unwind_at(pe, cur_rf.unwind_info_rva, &cur_rf)
}

/// Decode `UNWIND_INFO` starting at `unwind_rva` (must be even / direct RVA).
pub(crate) fn decode_unwind_at(
    pe: &Pe64,
    unwind_rva: u32,
    owner_rf: &RuntimeFunction,
) -> Option<UnwindInfo> {
    let hdr = pe.slice_rva(unwind_rva, 4)?;
    let version = hdr[0] & 0x07;
    let flags = (hdr[0] >> 3) & 0x1F;
    let prolog_size = hdr[1];
    let count_of_codes = hdr[2] as usize;
    let frame_reg = hdr[3] & 0x0F;
    let frame_offset = (hdr[3] >> 4) & 0x0F;

    if version == 0 {
        return None;
    }

    let codes_rva = unwind_rva.checked_add(4)?;
    let raw_codes = pe.slice_rva(codes_rva, count_of_codes * 2)?;

    let mut codes = Vec::with_capacity(count_of_codes);
    let mut idx = 0usize;
    while idx < count_of_codes {
        let off = idx * 2;
        let code_offset = raw_codes[off];
        let op_and_info = raw_codes[off + 1];
        let op_code = op_and_info & 0x0F;
        let op_info = (op_and_info >> 4) & 0x0F;

        let read_slot = |slot_idx: usize| -> Option<u16> {
            if slot_idx < count_of_codes {
                let s = slot_idx * 2;
                Some(u16::from_le_bytes([raw_codes[s], raw_codes[s + 1]]))
            } else {
                None
            }
        };

        let (op, consumed) = match op_code {
            UWOP_PUSH_NONVOL => (UnwindOp::PushNonvol(op_info), 1),
            UWOP_ALLOC_LARGE => {
                if op_info == 0 {
                    let Some(s1) = read_slot(idx + 1) else {
                        break;
                    };
                    (UnwindOp::AllocLarge((s1 as u32) * 8), 2)
                } else if op_info == 1 {
                    let (Some(s1), Some(s2)) = (read_slot(idx + 1), read_slot(idx + 2)) else {
                        break;
                    };
                    let size = (s1 as u32) | ((s2 as u32) << 16);
                    (UnwindOp::AllocLarge(size), 3)
                } else {
                    break;
                }
            }
            UWOP_ALLOC_SMALL => (UnwindOp::AllocSmall((op_info as u32) * 8 + 8), 1),
            UWOP_SET_FPREG => (UnwindOp::SetFpReg, 1),
            UWOP_SAVE_NONVOL => {
                let Some(s1) = read_slot(idx + 1) else {
                    break;
                };
                (
                    UnwindOp::SaveNonvol {
                        reg: op_info,
                        offset: (s1 as u32) * 8,
                    },
                    2,
                )
            }
            UWOP_SAVE_NONVOL_FAR => {
                let (Some(s1), Some(s2)) = (read_slot(idx + 1), read_slot(idx + 2)) else {
                    break;
                };
                let offset = (s1 as u32) | ((s2 as u32) << 16);
                (
                    UnwindOp::SaveNonvolFar {
                        reg: op_info,
                        offset,
                    },
                    3,
                )
            }
            UWOP_EPILOG => (
                UnwindOp::Epilog {
                    flags: op_info,
                    size: code_offset,
                },
                1,
            ),
            UWOP_SPARE_CODE => {
                // Historically 3 slots (header + 2 extra slots) in Windows RtlVirtualUnwind.
                // Advance safely even if a truncated table has fewer slots remaining.
                let slots = 3.min(count_of_codes - idx);
                (UnwindOp::SpareCode, slots)
            }
            UWOP_SAVE_XMM128 => {
                let Some(s1) = read_slot(idx + 1) else {
                    break;
                };
                (
                    UnwindOp::SaveXmm128 {
                        reg: op_info,
                        offset: (s1 as u32) * 16,
                    },
                    2,
                )
            }
            UWOP_SAVE_XMM128_FAR => {
                let (Some(s1), Some(s2)) = (read_slot(idx + 1), read_slot(idx + 2)) else {
                    break;
                };
                let offset = (s1 as u32) | ((s2 as u32) << 16);
                (
                    UnwindOp::SaveXmm128Far {
                        reg: op_info,
                        offset,
                    },
                    3,
                )
            }
            UWOP_PUSH_MACHFRAME => (UnwindOp::PushMachFrame(op_info != 0), 1),
            _ => break,
        };

        codes.push(UnwindCodeEntry { code_offset, op });
        idx += consumed;
    }

    // Trailing data is 4-byte aligned (if count_of_codes is odd, 2 bytes of padding follow).
    let aligned_slots = (count_of_codes + 1) & !1;
    let tail_rva = unwind_rva.checked_add(4 + (aligned_slots as u32) * 2)?;

    let mut handler_rva = None;
    let mut chain = None;
    let mut eh_kind = EhKind::None;
    let mut eh_data_rva = None;

    if (flags & UNW_FLAG_CHAININFO) != 0 {
        if let Some(tail) = pe.slice_rva(tail_rva, 12) {
            let begin_rva = u32::from_le_bytes([tail[0], tail[1], tail[2], tail[3]]);
            let end_rva = u32::from_le_bytes([tail[4], tail[5], tail[6], tail[7]]);
            let chained_unwind_rva = u32::from_le_bytes([tail[8], tail[9], tail[10], tail[11]]);
            chain = Some(RuntimeFunction {
                begin_rva,
                end_rva,
                unwind_info_rva: chained_unwind_rva,
            });
        }
    } else if (flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER)) != 0 {
        if let Some(h_rva) = pe.read_u32(tail_rva) {
            handler_rva = Some(h_rva);
            let data_rva = tail_rva.checked_add(4);
            eh_data_rva = data_rva;
            eh_kind = classify_eh_handler(pe, h_rva, data_rva, owner_rf);
        }
    }

    Some(UnwindInfo {
        version,
        flags,
        prolog_size,
        frame_reg,
        frame_offset,
        codes,
        handler_rva,
        chain,
        eh_kind,
        eh_data_rva,
    })
}

/// Resolve the full unwind chain for a `RuntimeFunction`, returning `[self_unwind, parent, ..., root]`
/// in unwind-application order, with cycle protection.
pub(crate) fn unwind_chain_for_rf(pe: &Pe64, rf: &RuntimeFunction) -> Vec<UnwindInfo> {
    let mut out = Vec::new();
    let mut visited = HashSet::new();
    let mut cur = *rf;

    for _ in 0..MAX_CHAIN_DEPTH {
        let key = (cur.begin_rva, cur.end_rva, cur.unwind_info_rva);
        if !visited.insert(key) {
            break;
        }
        let Some(info) = decode_unwind_for_rf(pe, &cur) else {
            break;
        };
        let next = info.chain;
        out.push(info);
        match next {
            Some(chained_rf) => cur = chained_rf,
            None => break,
        }
    }

    out
}

/// Classify a Win64 exception handler via import thunk / export name and language-specific data signatures.
fn classify_eh_handler(
    pe: &Pe64,
    handler_rva: u32,
    eh_data_rva: Option<u32>,
    owner_rf: &RuntimeFunction,
) -> EhKind {
    // 1. Check import thunk or export name at handler_rva (following up to 2 direct JMP stubs).
    if let Some(name) = resolve_handler_name(pe, handler_rva) {
        if let Some(kind) = classify_handler_name(&name) {
            return kind;
        }
    }

    // 2. Inspect language-specific handler data structure (works for statically linked CRT too).
    if let Some(data_rva) = eh_data_rva {
        // Check __CxxFrameHandler3 FuncInfo magic: u32 RVA at eh_data_rva -> magicNumber.
        if let Some(func_info_rva) = pe.read_u32(data_rva) {
            if let Some(magic) = pe.read_u32(func_info_rva) {
                let masked = magic & 0x1FFF_FFFF;
                if matches!(masked, 0x1993_0520..=0x1993_0522) {
                    return EhKind::CxxFrameHandler3;
                }
            }
        }

        // Check C_SCOPE_TABLE: u32 count followed by `count` * 16-byte scope records
        // `(BeginAddress, EndAddress, HandlerAddress, JumpTarget)`.
        if is_plausible_c_scope_table(pe, data_rva, owner_rf) {
            return EhKind::CScopeTable;
        }
    }

    EhKind::Unknown
}

fn classify_handler_name(name: &str) -> Option<EhKind> {
    if name.contains("CxxFrameHandler4") || name.contains("GSHandlerCheck_EH4") {
        Some(EhKind::CxxFrameHandler4)
    } else if name.contains("CxxFrameHandler") || name.contains("GSHandlerCheck_EH") {
        Some(EhKind::CxxFrameHandler3)
    } else if name.contains("C_specific_handler") || name.contains("GSHandlerCheck_SEH") {
        Some(EhKind::CScopeTable)
    } else {
        None
    }
}

fn resolve_handler_name(pe: &Pe64, mut rva: u32) -> Option<String> {
    for _ in 0..3 {
        // Direct export match (e.g., VCRUNTIME140.dll itself or exported handler).
        if let Some(indices) = pe.export_by_rva.get(&rva) {
            for &idx in indices {
                if let Some(name) = pe.exports.get(idx).and_then(|e| e.name.as_deref()) {
                    return Some(name.to_string());
                }
            }
        }

        // Check RIP-relative indirect JMP to IAT: `FF 25 <disp32>` or `48 FF 25 <disp32>`.
        let bytes = pe.slice_rva(rva, 7).or_else(|| pe.slice_rva(rva, 6));
        if let Some(b) = bytes {
            if b.len() >= 6 && b[0] == 0xFF && b[1] == 0x25 {
                let disp = i32::from_le_bytes([b[2], b[3], b[4], b[5]]);
                let iat_rva = (rva as i64 + 6 + disp as i64) as u32;
                if let Some(imp) = pe.import_at_iat(iat_rva) {
                    if let Some(name) = &imp.name {
                        return Some(name.clone());
                    }
                }
                return None;
            }
            if b.len() >= 7 && b[0] == 0x48 && b[1] == 0xFF && b[2] == 0x25 {
                let disp = i32::from_le_bytes([b[3], b[4], b[5], b[6]]);
                let iat_rva = (rva as i64 + 7 + disp as i64) as u32;
                if let Some(imp) = pe.import_at_iat(iat_rva) {
                    if let Some(name) = &imp.name {
                        return Some(name.clone());
                    }
                }
                return None;
            }
            // Direct relative JMP stub (e.g., incremental linking ILT): `E9 <rel32>`.
            if b.len() >= 5 && b[0] == 0xE9 {
                let rel = i32::from_le_bytes([b[1], b[2], b[3], b[4]]);
                let next = rva as i64 + 5 + rel as i64;
                if next >= 0 && next < pe.size_of_image as i64 {
                    rva = next as u32;
                    continue;
                }
            }
        }
        break;
    }
    None
}

fn is_plausible_c_scope_table(pe: &Pe64, data_rva: u32, owner_rf: &RuntimeFunction) -> bool {
    let Some(count) = pe.read_u32(data_rva) else {
        return false;
    };
    if count == 0 || count > 256 {
        return false;
    }
    let Some(table_bytes) = pe.slice_rva(data_rva.saturating_add(4), (count as usize) * 16) else {
        return false;
    };
    for i in 0..(count as usize) {
        let base = i * 16;
        let begin = u32::from_le_bytes([
            table_bytes[base],
            table_bytes[base + 1],
            table_bytes[base + 2],
            table_bytes[base + 3],
        ]);
        let end = u32::from_le_bytes([
            table_bytes[base + 4],
            table_bytes[base + 5],
            table_bytes[base + 6],
            table_bytes[base + 7],
        ]);
        let handler = u32::from_le_bytes([
            table_bytes[base + 8],
            table_bytes[base + 9],
            table_bytes[base + 10],
            table_bytes[base + 11],
        ]);
        if begin >= end {
            return false;
        }
        if begin < owner_rf.begin_rva || end > owner_rf.end_rva {
            return false;
        }
        // Handler is either 0, 1 (EXCEPTION_EXECUTE_HANDLER), or an RVA inside the image.
        if handler > 1 && handler >= pe.size_of_image {
            return false;
        }
    }
    true
}

/// Follow any bit-0 indirect `RUNTIME_FUNCTION` pointer chain to the target `RuntimeFunction`.
fn resolve_indirect_rf(pe: &Pe64, rf: &RuntimeFunction) -> Option<RuntimeFunction> {
    if (rf.unwind_info_rva & 1) == 0 {
        return None;
    }
    let mut cur = *rf;
    let mut visited = HashSet::new();
    for _ in 0..MAX_CHAIN_DEPTH {
        if (cur.unwind_info_rva & 1) == 0 {
            return Some(cur);
        }
        let target_rf_rva = cur.unwind_info_rva & !1;
        if !visited.insert(target_rf_rva) {
            return None;
        }
        let begin_rva = pe.read_u32(target_rf_rva)?;
        let end_rva = pe.read_u32(target_rf_rva.checked_add(4)?)?;
        let unwind_info_rva = pe.read_u32(target_rf_rva.checked_add(8)?)?;
        cur = RuntimeFunction {
            begin_rva,
            end_rva,
            unwind_info_rva,
        };
    }
    None
}

/// Parse `.pdata` runtime functions and perform global `UNW_FLAG_CHAININFO` inversion to
/// construct [`FunctionRecord`]s and sorted lookup indices.
pub(crate) fn build_function_table(
    pe: &Pe64,
    runtime_functions: &[RuntimeFunction],
) -> (Vec<FunctionRecord>, Vec<(AddrRange, usize)>, Vec<u32>) {
    // Map begin_rva -> index in runtime_functions for fast chain target resolution.
    let mut rf_by_begin: HashMap<u32, usize> = HashMap::with_capacity(runtime_functions.len());
    for (idx, rf) in runtime_functions.iter().enumerate() {
        rf_by_begin.entry(rf.begin_rva).or_insert(idx);
    }

    // Decode all RuntimeFunctions once, also tracking bit-0 indirect targets.
    let indirect_targets: Vec<Option<RuntimeFunction>> = runtime_functions
        .iter()
        .map(|rf| resolve_indirect_rf(pe, rf))
        .collect();
    let decoded: Vec<Option<UnwindInfo>> = runtime_functions
        .iter()
        .map(|rf| decode_unwind_for_rf(pe, rf))
        .collect();

    // Resolve each RF transitively to its root primary RuntimeFunction (with cycle protection).
    // A primary RF has no UNW_FLAG_CHAININFO and no bit-0 indirection to another RF.
    struct Acc {
        primary_end: u32,
        unwind: Option<UnwindInfo>,
        cold_chunks: Vec<AddrRange>,
    }

    let mut primaries: HashMap<u32, Acc> = HashMap::new();

    // First pass: register all non-chained, non-indirect RFs as primaries.
    for (idx, rf) in runtime_functions.iter().enumerate() {
        let info = decoded[idx].as_ref();
        let is_chained = info.is_some_and(UnwindInfo::is_chained);
        let is_indirect = indirect_targets[idx].is_some();
        if !is_chained && !is_indirect {
            primaries.entry(rf.begin_rva).or_insert_with(|| Acc {
                primary_end: rf.end_rva,
                unwind: info.cloned(),
                cold_chunks: Vec::new(),
            });
        }
    }

    // Second pass: transitively resolve all chained and bit-0 indirect RFs to their root primary.
    for (idx, rf) in runtime_functions.iter().enumerate() {
        let indirect = indirect_targets[idx];
        let info = decoded[idx].as_ref();
        let is_chained = info.is_some_and(UnwindInfo::is_chained);
        if !is_chained && indirect.is_none() {
            continue;
        }

        let mut visited: HashSet<(u32, u32, u32)> = HashSet::new();
        visited.insert((rf.begin_rva, rf.end_rva, rf.unwind_info_rva));

        let mut cur_chain = if let Some(target_rf) = indirect {
            Some(target_rf)
        } else {
            info.and_then(|i| i.chain)
        };
        let mut root_rf: Option<RuntimeFunction> = None;
        let mut root_unwind: Option<UnwindInfo> = None;
        let mut hit_cycle = false;

        for _ in 0..MAX_CHAIN_DEPTH {
            let Some(next_rf) = cur_chain else {
                break;
            };
            let key = (next_rf.begin_rva, next_rf.end_rva, next_rf.unwind_info_rva);
            if !visited.insert(key) {
                // Cycle detected — stop without looping forever and avoid duplicating chunks.
                hit_cycle = true;
                break;
            }

            // Prefer the already-decoded entry from `.pdata` if present and matching.
            let next_info = rf_by_begin
                .get(&next_rf.begin_rva)
                .and_then(|&rf_idx| {
                    let cand = &runtime_functions[rf_idx];
                    if cand.unwind_info_rva == next_rf.unwind_info_rva {
                        decoded[rf_idx].clone()
                    } else {
                        None
                    }
                })
                .or_else(|| decode_unwind_for_rf(pe, &next_rf));

            match next_info {
                Some(ref ni) if ni.is_chained() && ni.chain.is_some() => {
                    root_rf = Some(next_rf);
                    root_unwind = Some(ni.clone());
                    cur_chain = ni.chain;
                }
                other => {
                    root_rf = Some(next_rf);
                    root_unwind = other;
                    break;
                }
            }
        }

        if !hit_cycle {
            if let Some(root) = root_rf {
                if root.begin_rva != rf.begin_rva && root.end_rva > root.begin_rva {
                    let entry = primaries.entry(root.begin_rva).or_insert_with(|| Acc {
                        primary_end: root.end_rva,
                        unwind: root_unwind,
                        cold_chunks: Vec::new(),
                    });
                    entry.cold_chunks.push(rf.range());
                } else {
                    // Self-cycle or degenerate chain: preserve as standalone primary so the code isn't lost.
                    primaries.entry(rf.begin_rva).or_insert_with(|| Acc {
                        primary_end: rf.end_rva,
                        unwind: info.cloned(),
                        cold_chunks: Vec::new(),
                    });
                }
                continue;
            }
        }
        // Broken, empty, or cyclic chain: preserve as standalone primary so the code range remains discoverable without overlapping cold chunks.
        primaries.entry(rf.begin_rva).or_insert_with(|| Acc {
            primary_end: rf.end_rva,
            unwind: info.cloned(),
            cold_chunks: Vec::new(),
        });
    }

    // Build sorted FunctionRecord list.
    let mut functions: Vec<FunctionRecord> = primaries
        .into_iter()
        .map(|(primary_rva, mut acc)| {
            acc.cold_chunks.sort();
            acc.cold_chunks.dedup();
            let primary_range = AddrRange::new(primary_rva, acc.primary_end);
            let mut chunks = Vec::with_capacity(1 + acc.cold_chunks.len());
            chunks.push(primary_range);
            for chunk in acc.cold_chunks {
                if chunk != primary_range {
                    chunks.push(chunk);
                }
            }
            FunctionRecord {
                primary_rva,
                primary_end: acc.primary_end,
                chunks,
                unwind: acc.unwind,
                is_leaf_inferred: false,
            }
        })
        .collect();

    functions.sort_by_key(|f| f.primary_rva);

    // Build flattened chunk index sorted by (start, end) + prefix max end for O(log N) lookup.
    let mut chunk_index: Vec<(AddrRange, usize)> = Vec::new();
    for (func_idx, func) in functions.iter().enumerate() {
        for &chunk in &func.chunks {
            chunk_index.push((chunk, func_idx));
        }
    }
    chunk_index.sort_by_key(|&(range, _)| (range.start, range.end));

    let mut prefix_max_end = Vec::with_capacity(chunk_index.len());
    let mut running_max = 0u32;
    for &(range, _) in &chunk_index {
        if range.end > running_max {
            running_max = range.end;
        }
        prefix_max_end.push(running_max);
    }

    (functions, chunk_index, prefix_max_end)
}
