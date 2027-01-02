//! Lexicographic x86-64 machine-code distance scoring backed by `iced-x86`.

use std::fmt;

use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};
use serde::{Deserialize, Serialize};

/// Lexicographic distance tuple comparing a candidate x86-64 sequence to a target.
///
/// Field ordering matches the refinement hierarchy: instruction ordering first,
/// then byte size, stack frame slot displacements, callee-saved registers,
/// volatile/evaluation registers (including unscaled SIB base/index order swaps),
/// and finally raw differing bytes outside relocation masks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DistanceTuple {
    pub order: u32,
    pub size: u32,
    pub slots: u32,
    pub regs_local: u32,
    pub regs_eval: u32,
    pub bytes: u32,
}

impl DistanceTuple {
    pub const ZERO: Self = Self {
        order: 0,
        size: 0,
        slots: 0,
        regs_local: 0,
        regs_eval: 0,
        bytes: 0,
    };

    /// Returns `true` only when every distance component is zero.
    pub fn is_exact(&self) -> bool {
        *self == Self::ZERO
    }

    /// Formats the canonical single-line summary.
    pub fn display_line(&self) -> String {
        format!(
            "DISTANCE order={} size={} slots={} regs_local={} regs_eval={} bytes={}",
            self.order, self.size, self.slots, self.regs_local, self.regs_eval, self.bytes
        )
    }
}

impl fmt::Display for DistanceTuple {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "DISTANCE order={} size={} slots={} regs_local={} regs_eval={} bytes={}",
            self.order, self.size, self.slots, self.regs_local, self.regs_eval, self.bytes
        )
    }
}

/// Detailed report produced by [`compute_x64_distance`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistanceReport {
    pub distance: DistanceTuple,
    pub exact: bool,
    pub display: String,
    pub target_len: usize,
    pub cand_len: usize,
    pub target_insns: usize,
    pub cand_insns: usize,
    pub paired_insns: usize,
    pub masked_bytes: usize,
    pub sib_swaps: u32,
    pub first_diff_offset: Option<usize>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShapeKind {
    None,
    Reg,
    Mem,
    Imm,
    Branch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct InsnShape {
    mnemonic: Mnemonic,
    op_count: u8,
    ops: [ShapeKind; 5],
}

impl InsnShape {
    fn from_insn(insn: &Instruction) -> Self {
        let count = insn.op_count().min(5) as usize;
        let mut ops = [ShapeKind::None; 5];
        for (i, slot) in ops.iter_mut().enumerate().take(count) {
            *slot = shape_kind(insn.op_kind(i as u32));
        }
        Self {
            mnemonic: insn.mnemonic(),
            op_count: insn.op_count().min(u8::MAX as u32) as u8,
            ops,
        }
    }
}

fn shape_kind(kind: OpKind) -> ShapeKind {
    match kind {
        OpKind::Register => ShapeKind::Reg,
        OpKind::Memory | OpKind::MemorySegSI | OpKind::MemorySegESI | OpKind::MemorySegRSI
        | OpKind::MemorySegDI | OpKind::MemorySegEDI | OpKind::MemorySegRDI
        | OpKind::MemoryESDI | OpKind::MemoryESEDI | OpKind::MemoryESRDI => ShapeKind::Mem,
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
        | OpKind::FarBranch16 | OpKind::FarBranch32 => ShapeKind::Branch,
        OpKind::Immediate8 | OpKind::Immediate8_2nd | OpKind::Immediate16
        | OpKind::Immediate32 | OpKind::Immediate64 | OpKind::Immediate8to16
        | OpKind::Immediate8to32 | OpKind::Immediate8to64 | OpKind::Immediate32to64 => ShapeKind::Imm,
    }
}

fn decode_x64(bytes: &[u8]) -> Vec<Instruction> {
    let mut decoder = Decoder::with_ip(64, bytes, 0, DecoderOptions::NONE);
    let mut insns = Vec::new();
    while decoder.can_decode() {
        insns.push(decoder.decode());
    }
    insns
}

/// Standard Levenshtein edit distance over instruction shape tokens.
fn shape_edit_distance(a: &[InsnShape], b: &[InsnShape]) -> u32 {
    if a.is_empty() {
        return b.len().min(u32::MAX as usize) as u32;
    }
    if b.is_empty() {
        return a.len().min(u32::MAX as usize) as u32;
    }
    let (short, long) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    let mut prev: Vec<usize> = (0..=short.len()).collect();
    let mut curr = vec![0usize; short.len() + 1];
    for (i, li) in long.iter().enumerate() {
        curr[0] = i + 1;
        for (j, sj) in short.iter().enumerate() {
            let cost = usize::from(li != sj);
            let del = prev[j + 1] + 1;
            let ins = curr[j] + 1;
            let sub = prev[j] + cost;
            curr[j + 1] = del.min(ins).min(sub);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[short.len()].min(u32::MAX as usize) as u32
}

fn is_stack_reg(reg: Register) -> bool {
    matches!(reg.full_register(), Register::RSP | Register::RBP)
}

fn is_callee_saved_reg(reg: Register) -> bool {
    if reg == Register::None {
        return false;
    }
    if reg.is_vector_register() {
        return (6..=15).contains(&reg.number());
    }
    matches!(
        reg.full_register(),
        Register::RBX
            | Register::RBP
            | Register::RDI
            | Register::RSI
            | Register::R12
            | Register::R13
            | Register::R14
            | Register::R15
    )
}

fn is_volatile_reg(reg: Register) -> bool {
    if reg == Register::None {
        return false;
    }
    if reg.is_vector_register() {
        return reg.number() <= 5;
    }
    matches!(
        reg.full_register(),
        Register::RAX
            | Register::RCX
            | Register::RDX
            | Register::R8
            | Register::R9
            | Register::R10
            | Register::R11
    )
}

fn classify_reg_mismatch(a: Register, b: Register, regs_local: &mut u32, regs_eval: &mut u32) {
    if a == b {
        return;
    }
    if is_callee_saved_reg(a) || is_callee_saved_reg(b) {
        *regs_local = regs_local.saturating_add(1);
    } else if is_volatile_reg(a) || is_volatile_reg(b) {
        *regs_eval = regs_eval.saturating_add(1);
    }
}

fn is_unscaled_sib_swap(t: &Instruction, c: &Instruction) -> bool {
    t.memory_index_scale() == 1
        && c.memory_index_scale() == 1
        && t.memory_base() != Register::None
        && t.memory_index() != Register::None
        && t.memory_base() == c.memory_index()
        && t.memory_index() == c.memory_base()
        && t.memory_displacement64() == c.memory_displacement64()
        && t.memory_base() != t.memory_index()
}

/// Compute the lexicographic x86-64 distance between `target_bytes` and `cand_bytes`.
///
/// Byte offsets listed in `reloc_mask` are ignored during raw byte comparison over
/// `min(target_bytes.len(), cand_bytes.len())`.
pub fn compute_x64_distance(
    target_bytes: &[u8],
    cand_bytes: &[u8],
    reloc_mask: &[usize],
) -> DistanceReport {
    let target_insns = decode_x64(target_bytes);
    let cand_insns = decode_x64(cand_bytes);

    let target_shapes: Vec<InsnShape> = target_insns.iter().map(InsnShape::from_insn).collect();
    let cand_shapes: Vec<InsnShape> = cand_insns.iter().map(InsnShape::from_insn).collect();

    let order = shape_edit_distance(&target_shapes, &cand_shapes);
    let size = target_bytes
        .len()
        .abs_diff(cand_bytes.len())
        .min(u32::MAX as usize) as u32;

    let paired_insns = target_insns.len().min(cand_insns.len());
    let mut slots = 0u32;
    let mut regs_local = 0u32;
    let mut regs_eval = 0u32;
    let mut sib_swaps = 0u32;
    let mut notes = Vec::new();

    for idx in 0..paired_insns {
        let t = &target_insns[idx];
        let c = &cand_insns[idx];
        let op_count = t.op_count().min(c.op_count());
        let mut sib_swap_counted = false;

        for op in 0..op_count {
            let tk = shape_kind(t.op_kind(op));
            let ck = shape_kind(c.op_kind(op));
            match (tk, ck) {
                (ShapeKind::Reg, ShapeKind::Reg) => {
                    classify_reg_mismatch(
                        t.op_register(op),
                        c.op_register(op),
                        &mut regs_local,
                        &mut regs_eval,
                    );
                }
                (ShapeKind::Mem, ShapeKind::Mem) => {
                    if is_unscaled_sib_swap(t, c) {
                        if !sib_swap_counted {
                            regs_eval = regs_eval.saturating_add(1);
                            sib_swaps = sib_swaps.saturating_add(1);
                            sib_swap_counted = true;
                        }
                        continue;
                    }
                    let t_base = t.memory_base();
                    let c_base = c.memory_base();
                    let t_index = t.memory_index();
                    let c_index = c.memory_index();
                    let t_stack = is_stack_reg(t_base);
                    let c_stack = is_stack_reg(c_base);

                    if t_stack && c_stack {
                        if t_base != c_base || t.memory_displacement64() != c.memory_displacement64() {
                            slots = slots.saturating_add(1);
                        }
                    } else if t_stack != c_stack {
                        slots = slots.saturating_add(1);
                    }

                    if !(t_stack && c_stack) {
                        classify_reg_mismatch(t_base, c_base, &mut regs_local, &mut regs_eval);
                    }
                    classify_reg_mismatch(t_index, c_index, &mut regs_local, &mut regs_eval);
                }
                _ => {}
            }
        }
    }

    let min_len = target_bytes.len().min(cand_bytes.len());
    let mut masked = vec![false; min_len];
    let mut masked_bytes = 0usize;
    for &offset in reloc_mask {
        if offset < min_len && !masked[offset] {
            masked[offset] = true;
            masked_bytes += 1;
        }
    }

    let mut raw_diffs = 0usize;
    let mut first_diff_offset = None;
    for i in 0..min_len {
        if !masked[i] && target_bytes[i] != cand_bytes[i] {
            raw_diffs += 1;
            if first_diff_offset.is_none() {
                first_diff_offset = Some(i);
            }
        }
    }
    if first_diff_offset.is_none() && target_bytes.len() != cand_bytes.len() {
        first_diff_offset = Some(min_len);
    }
    let bytes = raw_diffs
        .saturating_add(target_bytes.len().abs_diff(cand_bytes.len()))
        .min(u32::MAX as usize) as u32;

    if sib_swaps > 0 {
        notes.push(format!("{sib_swaps} unscaled SIB base/index swap(s)"));
    }
    if masked_bytes > 0 {
        notes.push(format!("{masked_bytes} relocation-masked byte(s) ignored"));
    }

    let distance = DistanceTuple {
        order,
        size,
        slots,
        regs_local,
        regs_eval,
        bytes,
    };
    let exact = distance.is_exact();
    let display = distance.display_line();

    DistanceReport {
        distance,
        exact,
        display,
        target_len: target_bytes.len(),
        cand_len: cand_bytes.len(),
        target_insns: target_insns.len(),
        cand_insns: cand_insns.len(),
        paired_insns,
        masked_bytes,
        sib_swaps,
        first_diff_offset,
        notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_match_produces_all_zero_distance() {
        // mov eax, [rcx+8]; ret
        let code = [0x8B, 0x41, 0x08, 0xC3];
        let report = compute_x64_distance(&code, &code, &[]);
        assert!(report.exact);
        assert_eq!(report.distance, DistanceTuple::ZERO);
        assert_eq!(report.first_diff_offset, None);
        assert_eq!(
            report.display,
            "DISTANCE order=0 size=0 slots=0 regs_local=0 regs_eval=0 bytes=0"
        );
        assert_eq!(report.distance.to_string(), report.display);
    }

    #[test]
    fn unscaled_sib_swap_scores_as_regs_eval_and_bytes_only() {
        // mov eax, [rbx+rax-1] vs mov eax, [rax+rbx-1]
        let target = [0x8B, 0x44, 0x03, 0xFF];
        let cand = [0x8B, 0x44, 0x18, 0xFF];
        let report = compute_x64_distance(&target, &cand, &[]);
        assert!(!report.exact);
        assert_eq!(report.distance.order, 0);
        assert_eq!(report.distance.size, 0);
        assert_eq!(report.distance.slots, 0);
        assert_eq!(report.distance.regs_local, 0);
        assert_eq!(report.distance.regs_eval, 1);
        assert_eq!(report.distance.bytes, 1);
        assert_eq!(report.sib_swaps, 1);
        assert_eq!(report.first_diff_offset, Some(2));
    }

    #[test]
    fn callee_saved_register_swap_increments_regs_local() {
        // mov rbx, r12 vs mov r13, r12
        let target = [0x4C, 0x89, 0xE3];
        let cand = [0x4D, 0x89, 0xE5];
        let report = compute_x64_distance(&target, &cand, &[]);
        assert!(!report.exact);
        assert_eq!(report.distance.order, 0);
        assert_eq!(report.distance.size, 0);
        assert_eq!(report.distance.slots, 0);
        assert!(report.distance.regs_local > 0);
        assert_eq!(report.distance.regs_eval, 0);
        assert!(report.distance.bytes > 0);
    }

    #[test]
    fn callee_saved_xmm_register_swap_increments_regs_local() {
        // movaps xmm6, xmm0 vs movaps xmm7, xmm0
        let target = [0x0F, 0x28, 0xF0];
        let cand = [0x0F, 0x28, 0xF8];
        let report = compute_x64_distance(&target, &cand, &[]);
        assert_eq!(report.distance.order, 0);
        assert_eq!(report.distance.regs_local, 1);
        assert_eq!(report.distance.regs_eval, 0);
    }

    #[test]
    fn volatile_register_swap_increments_regs_eval() {
        // mov eax, ecx vs mov edx, ecx
        let target = [0x89, 0xC8];
        let cand = [0x89, 0xCA];
        let report = compute_x64_distance(&target, &cand, &[]);
        assert_eq!(report.distance.order, 0);
        assert_eq!(report.distance.size, 0);
        assert_eq!(report.distance.slots, 0);
        assert_eq!(report.distance.regs_local, 0);
        assert_eq!(report.distance.regs_eval, 1);
        assert_eq!(report.distance.bytes, 1);
    }

    #[test]
    fn stack_slot_displacement_diff_increments_slots() {
        // mov eax, [rsp+0x20] vs mov eax, [rsp+0x28]
        let target = [0x8B, 0x44, 0x24, 0x20];
        let cand = [0x8B, 0x44, 0x24, 0x28];
        let report = compute_x64_distance(&target, &cand, &[]);
        assert!(!report.exact);
        assert_eq!(report.distance.order, 0);
        assert_eq!(report.distance.size, 0);
        assert_eq!(report.distance.slots, 1);
        assert_eq!(report.distance.regs_local, 0);
        assert_eq!(report.distance.regs_eval, 0);
        assert_eq!(report.distance.bytes, 1);
    }

    #[test]
    fn size_diff_is_reported_in_size_and_bytes() {
        // nop; ret vs nop; nop; ret
        let target = [0x90, 0xC3];
        let cand = [0x90, 0x90, 0xC3];
        let report = compute_x64_distance(&target, &cand, &[]);
        assert!(!report.exact);
        assert_eq!(report.distance.order, 1);
        assert_eq!(report.distance.size, 1);
        assert!(report.distance.bytes >= 1);
    }

    #[test]
    fn instruction_reorder_increments_order() {
        // add eax, 1; sub ecx, 2; ret vs sub ecx, 2; add eax, 1; ret
        let target = [0x83, 0xC0, 0x01, 0x83, 0xE9, 0x02, 0xC3];
        let cand = [0x83, 0xE9, 0x02, 0x83, 0xC0, 0x01, 0xC3];
        let report = compute_x64_distance(&target, &cand, &[]);
        assert!(!report.exact);
        assert!(report.distance.order > 0);
        assert_eq!(report.distance.size, 0);
        assert!(report.distance.bytes > 0);
    }

    #[test]
    fn reloc_mask_ignores_masked_bytes_only() {
        // call rel32; ret
        let target = [0xE8, 0x11, 0x22, 0x33, 0x44, 0xC3];
        let cand = [0xE8, 0xAA, 0xBB, 0xCC, 0xDD, 0xC3];
        let masked = compute_x64_distance(&target, &cand, &[1, 2, 3, 4, 4, 99]);
        assert!(masked.exact);
        assert_eq!(masked.masked_bytes, 4);
        assert_eq!(masked.distance.bytes, 0);

        let partial = compute_x64_distance(&target, &cand, &[1, 2, 3]);
        assert!(!partial.exact);
        assert_eq!(partial.masked_bytes, 3);
        assert_eq!(partial.distance.bytes, 1);
        assert_eq!(partial.first_diff_offset, Some(4));
    }

    #[test]
    fn lexicographic_ordering_prioritizes_higher_fields() {
        let worse_order = DistanceTuple {
            order: 1,
            size: 0,
            slots: 0,
            regs_local: 0,
            regs_eval: 0,
            bytes: 0,
        };
        let worse_bytes = DistanceTuple {
            order: 0,
            size: 0,
            slots: 0,
            regs_local: 0,
            regs_eval: 0,
            bytes: 99,
        };
        let worse_eval = DistanceTuple {
            order: 0,
            size: 0,
            slots: 0,
            regs_local: 0,
            regs_eval: 1,
            bytes: 0,
        };
        let worse_local = DistanceTuple {
            order: 0,
            size: 0,
            slots: 0,
            regs_local: 1,
            regs_eval: 0,
            bytes: 0,
        };
        assert!(DistanceTuple::ZERO < worse_bytes);
        assert!(worse_bytes < worse_eval);
        assert!(worse_eval < worse_local);
        assert!(worse_local < worse_order);
    }
}
