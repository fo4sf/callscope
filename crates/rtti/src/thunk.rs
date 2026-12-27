//! MSVC x64 `this`-adjusting thunk (`WBA` adjustor) decoder and pure-virtual stub inspector.
//!
//! Decodes secondary-base multiple-inheritance adjusting thunks emitted by MSVC and `clang-cl`:
//! - `add rcx, -imm` (`48 83 c1 <imm8>` / `48 81 c1 <imm32>`)
//! - `sub rcx, imm` (`48 83 e9 <imm8>` / `48 81 e9 <imm32>`)
//! - `lea rcx, [rcx + disp]` (`48 8d 49 <disp8>` / `48 8d 89 <disp32>`)
//!
//! followed by `jmp rel32`, `jmp rel8`, or `jmp qword ptr [rip + disp32]`.
//!
//! Classes with virtual bases use `vtordisp` thunks, which first subtract a displacement stored
//! just before the virtual base (`movsxd rax, [rcx - 4]; sub rcx, rax`). The `vtordispex` variant
//! then also adds an offset read from the vbtable.

use std::collections::HashSet;

use graph::{CallGraph, ThunkTarget};
use iced_x86::{Code, Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};
use pe64::Pe64;
use serde::{Deserialize, Serialize};

/// Maximum transparent `jmp` hops followed when unwrapping incremental-link (ILT) stubs.
const MAX_TRANSPARENT_HOPS: usize = 8;

/// Decoded MSVC multiple-inheritance `this`-pointer adjusting thunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ThisAdjustor {
    /// Entry RVA of the adjusting thunk (as stored in the secondary vtable slot).
    pub thunk_rva: u32,
    /// Signed byte adjustment applied to `rcx` (`this`), e.g. `-16`. For `vtordisp` thunks this
    /// is the constant part, which may be `0`; the rest is only known at run time.
    pub delta: i64,
    /// Resolved target method RVA (or indirect slot RVA in raw-slice mode for `jmp [rip+disp]`).
    pub target_rva: u32,
}

/// Extract a signed 64-bit immediate from operand `op_idx`, if present.
#[inline]
fn signed_immediate(insn: &Instruction, op_idx: u32) -> Option<i64> {
    match insn.op_kind(op_idx) {
        OpKind::Immediate8 => Some(insn.immediate8() as i64),
        OpKind::Immediate8_2nd => Some(insn.immediate8_2nd() as i64),
        OpKind::Immediate16 => Some(insn.immediate16() as i64),
        OpKind::Immediate32 => Some(insn.immediate32() as i64),
        OpKind::Immediate64 => Some(insn.immediate64() as i64),
        OpKind::Immediate8to16 => Some(insn.immediate8to16() as i64),
        OpKind::Immediate8to32 => Some(insn.immediate8to32() as i64),
        OpKind::Immediate8to64 => Some(insn.immediate8to64()),
        OpKind::Immediate32to64 => Some(insn.immediate32to64()),
        _ => None,
    }
}

/// Extract the signed byte delta applied to `rcx` by an adjustment instruction
/// (`add rcx, imm`, `sub rcx, imm`, or `lea rcx, [rcx + disp]`).
fn extract_rcx_delta(insn: &Instruction) -> Option<i64> {
    let delta = match insn.mnemonic() {
        Mnemonic::Add
            if insn.op_count() == 2
                && insn.op_kind(0) == OpKind::Register
                && insn.op_register(0) == Register::RCX =>
        {
            signed_immediate(insn, 1)?
        }
        Mnemonic::Sub
            if insn.op_count() == 2
                && insn.op_kind(0) == OpKind::Register
                && insn.op_register(0) == Register::RCX =>
        {
            signed_immediate(insn, 1)?.checked_neg()?
        }
        Mnemonic::Lea
            if insn.op_count() == 2
                && insn.op_kind(0) == OpKind::Register
                && insn.op_register(0) == Register::RCX
                && insn.op_kind(1) == OpKind::Memory
                && insn.memory_base() == Register::RCX
                && insn.memory_index() == Register::None =>
        {
            insn.memory_displacement64() as i64
        }
        _ => return None,
    };

    if delta == 0 {
        return None;
    }
    Some(delta)
}

/// Decode the `this` adjustment at the start of a thunk, returning its constant part and the
/// first instruction after it.
fn decode_adjustment(decoder: &mut Decoder<'_>) -> Option<(i64, Instruction)> {
    let mut next = || {
        let insn = decoder.can_decode().then(|| decoder.decode())?;
        (!insn.is_invalid()).then_some(insn)
    };
    // `op reg, qword/dword ptr [base + disp]`
    let is_load = |insn: &Instruction, mnemonic, reg, base| {
        insn.mnemonic() == mnemonic
            && insn.op_kind(0) == OpKind::Register
            && insn.op_register(0) == reg
            && insn.op_kind(1) == OpKind::Memory
            && insn.memory_base() == base
            && insn.memory_index() == Register::None
    };

    let first = next()?;
    if let Some(delta) = extract_rcx_delta(&first) {
        return Some((delta, next()?));
    }
    if !is_load(&first, Mnemonic::Movsxd, Register::RAX, Register::RCX)
        || first.memory_displacement64() as i64 >= 0
    {
        return None;
    }
    let sub = next()?;
    if sub.code() != Code::Sub_r64_rm64 && sub.code() != Code::Sub_rm64_r64
        || sub.op_kind(0) != OpKind::Register
        || sub.op_kind(1) != OpKind::Register
        || sub.op_register(0) != Register::RCX
        || sub.op_register(1) != Register::RAX
    {
        return None;
    }
    let third = next()?;
    if let Some(delta) = extract_rcx_delta(&third) {
        return Some((delta, next()?));
    }
    if !is_load(&third, Mnemonic::Mov, Register::RAX, Register::RCX) {
        return Some((0, third));
    }
    // `vtordispex`: `mov rax, [rcx + vbptr]; movsxd rax, [rax + n]; lea rcx, [rcx + rax + disp]`
    let offset = next()?;
    let lea = next()?;
    let adds_offset = lea.mnemonic() == Mnemonic::Lea
        && lea.op_register(0) == Register::RCX
        && matches!(
            (lea.memory_base(), lea.memory_index()),
            (Register::RCX, Register::RAX) | (Register::RAX, Register::RCX)
        )
        && lea.memory_index_scale() == 1;
    if !is_load(&offset, Mnemonic::Movsxd, Register::RAX, Register::RAX) || !adds_offset {
        return None;
    }
    Some((lea.memory_displacement64() as i64, next()?))
}

/// Read up to `max_bytes` contiguous bytes starting at `rva` inside its containing executable section.
fn read_exec_window(pe: &Pe64, rva: u32, max_bytes: usize) -> Option<&[u8]> {
    let sec = pe.section_of_rva(rva)?;
    if !sec.is_exec() {
        return None;
    }
    let backed_end = sec.virtual_address.saturating_add(sec.file_backed_size());
    let avail = (backed_end.saturating_sub(rva) as usize).min(max_bytes);
    if avail == 0 {
        return None;
    }
    pe.slice_rva(rva, avail)
}

/// Unwrap leading/trailing transparent `jmp rel32` / `jmp rel8` hops (e.g. incremental link stubs).
fn unwrap_transparent_jmps(pe: &Pe64, start_rva: u32) -> u32 {
    let mut cur = start_rva;
    let mut visited = HashSet::new();
    for _ in 0..MAX_TRANSPARENT_HOPS {
        if !visited.insert(cur) {
            break;
        }
        let Some(bytes) = read_exec_window(pe, cur, 16) else {
            break;
        };
        let mut decoder = Decoder::with_ip(64, bytes, pe.rva_to_va(cur), DecoderOptions::NONE);
        let insn = decoder.decode();
        if insn.is_invalid() || insn.flow_control() != FlowControl::UnconditionalBranch {
            break;
        }
        let Some(next) = pe.va_to_rva(insn.near_branch_target()) else {
            break;
        };
        if next == cur || !pe.is_exec_rva(next) {
            break;
        }
        cur = next;
    }
    cur
}

/// Decode an MSVC x64 `this`-adjusting thunk directly from a raw byte slice starting at `rva`.
///
/// Supports `add rcx, -imm`, `sub rcx, imm`, and `lea rcx, [rcx + disp]` followed by
/// `jmp rel32`, `jmp rel8`, or `jmp qword ptr [rip + disp32]`. For `jmp [rip + disp32]`
/// without a [`Pe64`] image to dereference the pointer slot, `target_rva` is set to the
/// RIP-relative pointer slot RVA.
pub fn decode_this_adjustor_bytes(
    bytes: &[u8],
    rva: u32,
    image_base: u64,
) -> Option<ThisAdjustor> {
    if bytes.len() < 4 {
        return None;
    }
    let start_va = image_base.wrapping_add(rva as u64);
    let mut decoder = Decoder::with_ip(64, bytes, start_va, DecoderOptions::NONE);

    let (delta, second) = decode_adjustment(&mut decoder)?;

    let target_va = match second.flow_control() {
        FlowControl::UnconditionalBranch => second.near_branch_target(),
        FlowControl::IndirectBranch if second.is_ip_rel_memory_operand() => {
            second.ip_rel_memory_address()
        }
        _ => return None,
    };

    let rel = target_va.checked_sub(image_base)?;
    let target_rva = u32::try_from(rel).ok()?;
    if target_rva == rva {
        return None;
    }

    Some(ThisAdjustor {
        thunk_rva: rva,
        delta,
        target_rva,
    })
}

/// Decode an MSVC x64 `this`-adjusting thunk at `rva` inside `pe`.
///
/// Supports `add rcx, -imm`, `sub rcx, imm`, and `lea rcx, [rcx + disp]` followed by
/// `jmp rel32`, `jmp rel8`, or `jmp qword ptr [rip + disp32]`, and unwraps transparent
/// incremental-link `jmp` hops before or after the adjustment.
pub fn decode_this_adjustor(pe: &Pe64, rva: u32) -> Option<ThisAdjustor> {
    if !pe.is_exec_rva(rva) {
        return None;
    }

    let cur_rva = unwrap_transparent_jmps(pe, rva);
    let bytes = read_exec_window(pe, cur_rva, 32)?;
    let mut decoder = Decoder::with_ip(64, bytes, pe.rva_to_va(cur_rva), DecoderOptions::NONE);

    let (delta, second) = decode_adjustment(&mut decoder)?;

    let target_rva = match second.flow_control() {
        FlowControl::UnconditionalBranch => {
            let raw_target = pe.va_to_rva(second.near_branch_target())?;
            if raw_target == cur_rva || !pe.is_exec_rva(raw_target) {
                return None;
            }
            unwrap_transparent_jmps(pe, raw_target)
        }
        FlowControl::IndirectBranch if second.is_ip_rel_memory_operand() => {
            let slot_rva = pe.va_to_rva(second.ip_rel_memory_address())?;
            if let Some(target_va) = pe.read_u64(slot_rva) {
                if let Some(deref_rva) = pe.va_to_rva(target_va) {
                    if pe.is_exec_rva(deref_rva) && deref_rva != cur_rva {
                        unwrap_transparent_jmps(pe, deref_rva)
                    } else if pe.import_at_iat(slot_rva).is_some() {
                        slot_rva
                    } else {
                        return None;
                    }
                } else if pe.import_at_iat(slot_rva).is_some() {
                    slot_rva
                } else {
                    return None;
                }
            } else if pe.import_at_iat(slot_rva).is_some() {
                slot_rva
            } else {
                return None;
            }
        }
        _ => return None,
    };

    Some(ThisAdjustor {
        thunk_rva: rva,
        delta,
        target_rva,
    })
}

/// Resolve a vtable slot target using both [`decode_this_adjustor`] and `graph`'s pre-analyzed
/// [`ThunkTarget`], returning `(adjustor_delta, resolved_target_rva)`.
pub(crate) fn resolve_slot_target(
    pe: &Pe64,
    graph: &CallGraph,
    func_rva: u32,
) -> (Option<i64>, u32) {
    if let Some(adj) = decode_this_adjustor(pe, func_rva) {
        // Also unwrap if `graph` resolved the target as a transparent JMP thunk.
        let final_target = match graph.func(adj.target_rva).and_then(|f| f.thunk_target.as_ref()) {
            Some(ThunkTarget::Function(unwrapped)) => *unwrapped,
            _ => adj.target_rva,
        };
        return (Some(adj.delta), final_target);
    }

    if let Some(func) = graph.func(func_rva) {
        match &func.thunk_target {
            Some(ThunkTarget::ThisAdjustor {
                target_rva,
                displacement,
            }) => return (Some(*displacement), *target_rva),
            Some(ThunkTarget::Function(unwrapped)) => return (None, *unwrapped),
            _ => {}
        }
    }

    (None, func_rva)
}

#[inline]
fn is_purecall_symbol_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "_purecall"
        || lower == "__cxa_pure_virtual"
        || lower.contains("_purecall")
        || lower.contains("pure_virtual")
}

/// True if `rva` is definitively a pure-virtual call stub (`_purecall` / `__cxa_pure_virtual`
/// export or import thunk, or a trap stub starting with `ud2` / `int3` / `int 0x29` / `hlt`).
pub(crate) fn is_definitive_purecall_stub(pe: &Pe64, graph: &CallGraph, rva: u32) -> bool {
    // 1. Export name check (both raw and unwrapped).
    if pe
        .export_names_at(rva)
        .into_iter()
        .any(is_purecall_symbol_name)
    {
        return true;
    }
    let unwrapped = unwrap_transparent_jmps(pe, rva);
    if unwrapped != rva
        && pe
            .export_names_at(unwrapped)
            .into_iter()
            .any(is_purecall_symbol_name)
    {
        return true;
    }

    // 2. Graph thunk / tiny stub calling `_purecall` or `__cxa_pure_virtual` import.
    if let Some(func) = graph.func(rva) {
        if let Some(ThunkTarget::Import(imp)) = &func.thunk_target {
            if imp.name.as_deref().is_some_and(is_purecall_symbol_name) {
                return true;
            }
        }
        if func.size_bytes <= 48 && graph.intra_branches_in(rva).is_empty() {
            for edge in graph.calls_from(rva) {
                if let Some(imp) = &edge.import {
                    if imp.name.as_deref().is_some_and(is_purecall_symbol_name) {
                        return true;
                    }
                }
                if pe
                    .export_names_at(edge.callee_rva)
                    .into_iter()
                    .any(is_purecall_symbol_name)
                {
                    return true;
                }
            }
        }
    }

    // 3. Direct instruction inspection for unconditional trap / `__fastfail` stubs
    //    (`ud2`, `int3`, `int 0x29`, `hlt`, or `mov ecx, imm; int 0x29`).
    let Some(bytes) = read_exec_window(pe, unwrapped, 24) else {
        return false;
    };
    let mut decoder = Decoder::with_ip(64, bytes, pe.rva_to_va(unwrapped), DecoderOptions::NONE);
    let mut insn = Instruction::default();
    for _ in 0..4 {
        if !decoder.can_decode() {
            break;
        }
        decoder.decode_out(&mut insn);
        if insn.is_invalid() {
            break;
        }
        match insn.code() {
            Code::Ud2 | Code::Int3 | Code::Hlt => return true,
            Code::Int_imm8 if insn.immediate8() == 0x29 => return true,
            _ => {}
        }
        // Check direct `jmp [rip + iat]` to `_purecall` if not indexed in `graph`.
        if insn.flow_control() == FlowControl::IndirectBranch && insn.is_ip_rel_memory_operand() {
            if let Some(iat_rva) = pe.va_to_rva(insn.ip_rel_memory_address()) {
                if let Some(imp) = pe.import_at_iat(iat_rva) {
                    if imp.name.as_deref().is_some_and(is_purecall_symbol_name) {
                        return true;
                    }
                }
            }
            break;
        }
        // Any return or branch means this is not a straight-line immediate trap stub.
        if !matches!(insn.flow_control(), FlowControl::Next) {
            break;
        }
    }

    false
}

/// True if the function at `rva` returns or leaves through a tail jump somewhere, so it cannot be
/// a pure-virtual abort stub. Functions that cannot be decoded count as returning.
pub(crate) fn can_return(pe: &Pe64, graph: &CallGraph, rva: u32) -> bool {
    /// Enough for any abort stub: it only looks up a handler and calls `abort`.
    const MAX_STUB_BYTES: u32 = 256;
    let rva = unwrap_transparent_jmps(pe, rva);
    let size = graph.func(rva).map_or(0, |f| f.size_bytes);
    if size == 0 || size > MAX_STUB_BYTES {
        return true;
    }
    let Some(bytes) = pe.slice_rva(rva, size as usize) else {
        return true;
    };
    let decoder = Decoder::with_ip(64, bytes, pe.rva_to_va(rva), DecoderOptions::NONE);
    decoder.into_iter().any(|insn| match insn.flow_control() {
        FlowControl::Return | FlowControl::IndirectBranch => true,
        FlowControl::UnconditionalBranch => pe
            .va_to_rva(insn.near_branch_target())
            .is_none_or(|target| !(rva..rva + size).contains(&target)),
        _ => insn.is_invalid(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0x1_4000_0000;

    #[test]
    fn decodes_vtordisp_thunks_of_virtual_bases() {
        const VTORDISP: [u8; 7] = [0x48, 0x63, 0x41, 0xFC, 0x48, 0x2B, 0xC8];
        const JMP: [u8; 5] = [0xE9, 0x20, 0x00, 0x00, 0x00];
        // Between the vtordisp and the jump: nothing, `sub rcx, 16`, or the `vtordispex` lookup
        // `mov rax, [rcx-24]; movsxd rax, [rax+8]; lea rcx, [rcx+rax+32]`.
        let ex: &[u8] = &[
            0x48, 0x8B, 0x41, 0xE8, 0x48, 0x63, 0x40, 0x08, 0x48, 0x8D, 0x4C, 0x01, 0x20,
        ];
        let cases: [(&[u8], i64); 3] = [(&[], 0), (&[0x48, 0x83, 0xE9, 0x10], -16), (ex, 32)];
        for (middle, delta) in cases {
            let bytes = [&VTORDISP, middle, &JMP].concat();
            let adj = decode_this_adjustor_bytes(&bytes, 0x1000, BASE).expect("vtordisp thunk");
            assert_eq!(adj.delta, delta);
            assert_eq!(adj.target_rva, 0x1000 + bytes.len() as u32 + 0x20);
        }
        // A plain load through `this` is not a thunk.
        let getter = [&VTORDISP[..4], &JMP].concat();
        assert!(decode_this_adjustor_bytes(&getter, 0x1000, BASE).is_none());
    }

    #[test]
    fn decodes_add_rcx_neg_imm8_and_imm32_adjustors() {
        // Fixture exact bytes: `48 83 c1 f0 e9 97 ff ff ff` (`add rcx, -16; jmp -0x69`)
        // At thunk_rva = 0x1480 (5248), next_ip after jmp = 0x1489, target = 0x1489 - 0x69 = 0x1420 (5152).
        let bytes_imm8 = [0x48, 0x83, 0xC1, 0xF0, 0xE9, 0x97, 0xFF, 0xFF, 0xFF];
        let adj = decode_this_adjustor_bytes(&bytes_imm8, 0x1480, BASE).expect("add imm8 thunk");
        assert_eq!(adj.thunk_rva, 0x1480);
        assert_eq!(adj.delta, -16);
        assert_eq!(adj.target_rva, 0x1420);

        // `add rcx, -256` (`48 81 c1 00 ff ff ff`) + `jmp rel32` (+0x20 from next_ip 0x200c -> 0x202c)
        let bytes_imm32 = [
            0x48, 0x81, 0xC1, 0x00, 0xFF, 0xFF, 0xFF, // add rcx, -0x100 (7B)
            0xE9, 0x20, 0x00, 0x00, 0x00, // jmp +0x20 (5B)
        ];
        let adj32 =
            decode_this_adjustor_bytes(&bytes_imm32, 0x2000, BASE).expect("add imm32 thunk");
        assert_eq!(adj32.delta, -256);
        assert_eq!(adj32.target_rva, 0x202C);
    }

    #[test]
    fn decodes_sub_rcx_imm8_and_imm32_adjustors() {
        // `sub rcx, 16` (`48 83 e9 10`) + `jmp rel32` (+0x40 from next_ip 0x3009 -> 0x3049)
        let bytes_imm8 = [0x48, 0x83, 0xE9, 0x10, 0xE9, 0x40, 0x00, 0x00, 0x00];
        let adj = decode_this_adjustor_bytes(&bytes_imm8, 0x3000, BASE).expect("sub imm8 thunk");
        assert_eq!(adj.delta, -16);
        assert_eq!(adj.target_rva, 0x3049);

        // `sub rcx, 0x120` (`48 81 e9 20 01 00 00`) + `jmp rel8` (+0x10 from next_ip 0x3109 -> 0x3119)
        let bytes_imm32 = [
            0x48, 0x81, 0xE9, 0x20, 0x01, 0x00, 0x00, // sub rcx, 0x120 (7B)
            0xEB, 0x10, // jmp rel8 +0x10 (2B)
        ];
        let adj32 =
            decode_this_adjustor_bytes(&bytes_imm32, 0x3100, BASE).expect("sub imm32 thunk");
        assert_eq!(adj32.delta, -0x120);
        assert_eq!(adj32.target_rva, 0x3119);
    }

    #[test]
    fn decodes_lea_rcx_and_rip_indirect_jmp_adjustors() {
        // `lea rcx, [rcx - 0x20]` (`48 8d 49 e0`) + `jmp qword ptr [rip + 0x1000]` (`ff 25 00 10 00 00`)
        // At 0x4000: lea is 4B (0x4000..0x4004), jmp is 6B (0x4004..0x400A) -> target slot = 0x500A
        let bytes = [
            0x48, 0x8D, 0x49, 0xE0, // lea rcx, [rcx - 32]
            0xFF, 0x25, 0x00, 0x10, 0x00, 0x00, // jmp qword ptr [rip + 0x1000]
        ];
        let adj = decode_this_adjustor_bytes(&bytes, 0x4000, BASE).expect("lea + jmp [rip] thunk");
        assert_eq!(adj.delta, -32);
        assert_eq!(adj.target_rva, 0x500A);
    }

    #[test]
    fn rejects_non_adjustor_functions() {
        // Normal function `push rbx; sub rsp, 0x20; ret`
        let normal = [0x53, 0x48, 0x83, 0xEC, 0x20, 0xC3];
        assert!(decode_this_adjustor_bytes(&normal, 0x1000, BASE).is_none());

        // `add rdx, -16; jmp target` (wrong register, not `rcx`)
        let wrong_reg = [0x48, 0x83, 0xC2, 0xF0, 0xE9, 0x10, 0x00, 0x00, 0x00];
        assert!(decode_this_adjustor_bytes(&wrong_reg, 0x1000, BASE).is_none());

        // `add rcx, 0; jmp target` (zero delta)
        let zero_delta = [0x48, 0x83, 0xC1, 0x00, 0xE9, 0x10, 0x00, 0x00, 0x00];
        assert!(decode_this_adjustor_bytes(&zero_delta, 0x1000, BASE).is_none());
    }
}
