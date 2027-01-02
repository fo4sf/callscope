//! Symbol RVA suggestion helper for `--suggest-symbols` in `callscope work verify`.
//!
//! Computes implied target RVAs from unmapped `call rel32`, `jmp rel32`, and
//! RIP-relative memory operands at matching instruction boundaries without
//! executing any binary or modifying the target image.
use serde::Serialize;

/// A suggested target RVA inferred from an unmapped call or RIP-relative site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SymbolSuggestion {
    /// Byte offset of the instruction inside the function span.
    pub site_offset: usize,
    /// Kind of reference (`"call_rel32"`, `"jmp_rel32"`, `"jcc_rel32"`, or `"rip_rel"`).
    pub kind: &'static str,
    /// Implied target RVA relative to the PE image base.
    pub implied_target_rva: u32,
    /// Hex-formatted target RVA (`0x...`).
    pub implied_target_rva_hex: String,
    /// Short neutral explanation of how the suggestion was derived.
    pub note: String,
}

/// Extracted executable code slice and relocation byte offsets from a COFF object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoffCodeSlice {
    pub code: Vec<u8>,
    pub reloc_mask: Vec<usize>,
}

#[derive(Debug, Clone, Copy)]
struct RipRelSite {
    offset: usize,
    insn_len: usize,
    disp_offset: usize,
    kind: &'static str,
    disp: i32,
}

fn read_i32_le(bytes: &[u8], off: usize) -> Option<i32> {
    let slice: [u8; 4] = bytes.get(off..off + 4)?.try_into().ok()?;
    Some(i32::from_le_bytes(slice))
}

fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    let slice: [u8; 2] = bytes.get(off..off + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(slice))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let slice: [u8; 4] = bytes.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(slice))
}

/// Compute `(func_rva + offset + insn_len) + disp32`, returning `None` on overflow.
fn resolve_rva(func_rva: u32, offset: usize, insn_len: usize, disp: i32) -> Option<u32> {
    let next_rva = u64::from(func_rva)
        .checked_add(offset as u64)?
        .checked_add(insn_len as u64)?;
    let target = (next_rva as i128).checked_add(i128::from(disp))?;
    u32::try_from(target).ok()
}

/// Decode a single x86-64 `call rel32`, `jmp rel32`, `jcc rel32`, or RIP-relative
/// memory-operand instruction at `offset`.
fn parse_rip_rel_at(bytes: &[u8], offset: usize) -> Option<RipRelSite> {
    let mut i = offset;
    if i >= bytes.len() {
        return None;
    }

    // Direct relative control-flow instructions (`E8`, `E9`, `0F 80..=8F`).
    match bytes[i] {
        0xE8 => {
            let disp = read_i32_le(bytes, i + 1)?;
            return Some(RipRelSite {
                offset,
                insn_len: 5,
                disp_offset: i + 1,
                kind: "call_rel32",
                disp,
            });
        }
        0xE9 => {
            let disp = read_i32_le(bytes, i + 1)?;
            return Some(RipRelSite {
                offset,
                insn_len: 5,
                disp_offset: i + 1,
                kind: "jmp_rel32",
                disp,
            });
        }
        0x0F if bytes.get(i + 1).is_some_and(|&b| (0x80..=0x8F).contains(&b)) => {
            let disp = read_i32_le(bytes, i + 2)?;
            return Some(RipRelSite {
                offset,
                insn_len: 6,
                disp_offset: i + 2,
                kind: "jcc_rel32",
                disp,
            });
        }
        _ => {}
    }

    // Skip legacy operand-size / repeat prefixes (66, F2, F3).
    while i < bytes.len() && matches!(bytes[i], 0x66 | 0xF2 | 0xF3) {
        i += 1;
    }
    // Skip optional REX prefix (40..=4F).
    if i < bytes.len() && (0x40..=0x4F).contains(&bytes[i]) {
        i += 1;
    }
    if i >= bytes.len() {
        return None;
    }

    let op1 = bytes[i];
    i += 1;
    let (is_two_byte, op) = if op1 == 0x0F {
        let op2 = *bytes.get(i)?;
        i += 1;
        (true, op2)
    } else {
        (false, op1)
    };

    // Determine whether this opcode uses a ModRM byte with RIP-relative displacement,
    // and how many immediate bytes follow the disp32.
    let imm_len = if !is_two_byte {
        match op {
            0x01 | 0x03 | 0x09 | 0x0B | 0x11 | 0x13 | 0x19 | 0x1B | 0x21 | 0x23 | 0x29 | 0x2B
            | 0x31 | 0x33 | 0x39 | 0x3B | 0x85 | 0x86 | 0x87 | 0x88 | 0x89 | 0x8A | 0x8B | 0x8D
            | 0xFF => 0,
            0x80 | 0x82 | 0x83 | 0xC0 | 0xC1 | 0xC6 => 1,
            0x81 | 0xC7 => 4,
            _ => return None,
        }
    } else {
        match op {
            0x10 | 0x11 | 0x12 | 0x13 | 0x14 | 0x15 | 0x16 | 0x17 | 0x28 | 0x29 | 0x2A | 0x2C
            | 0x2D | 0x2E | 0x2F | 0x51..=0x5F | 0x6E | 0x6F | 0x7E | 0x7F | 0xAF | 0xB6 | 0xB7
            | 0xBE | 0xBF => 0,
            0x70 | 0xC2 | 0xC6 => 1,
            _ => return None,
        }
    };

    let modrm = *bytes.get(i)?;
    // x64 RIP-relative addressing is mod=00, rm=101 (`(modrm & 0xC7) == 0x05`).
    if (modrm & 0xC7) != 0x05 {
        return None;
    }
    let disp_offset = i + 1;
    let disp = read_i32_le(bytes, disp_offset)?;
    let insn_len = (disp_offset + 4 + imm_len) - offset;
    if offset + insn_len > bytes.len() {
        return None;
    }
    Some(RipRelSite {
        offset,
        insn_len,
        disp_offset,
        kind: "rip_rel",
        disp,
    })
}

fn spans_reloc(reloc_mask: &[usize], disp_offset: usize) -> bool {
    reloc_mask
        .iter()
        .any(|&off| off >= disp_offset && off < disp_offset + 4)
}

/// Suggest implied target RVAs where a non-exact candidate shares a call or
/// RIP-relative instruction boundary with the target function bytes.
pub fn suggest_symbols(
    func_rva: u32,
    target_bytes: &[u8],
    cand_bytes: &[u8],
    cand_reloc_mask: &[usize],
) -> Vec<SymbolSuggestion> {
    let mut suggestions = Vec::new();
    let func_end = u64::from(func_rva) + target_bytes.len() as u64;
    let limit = target_bytes.len().min(cand_bytes.len());
    let mut offset = 0usize;

    while offset < limit {
        if let (Some(t_site), Some(c_site)) = (
            parse_rip_rel_at(target_bytes, offset),
            parse_rip_rel_at(cand_bytes, offset),
        ) {
            let same_shape = t_site.kind == c_site.kind
                && t_site.insn_len == c_site.insn_len
                && t_site.disp_offset == c_site.disp_offset;
            let disp_differs = t_site.disp != c_site.disp;
            let is_reloc = spans_reloc(cand_reloc_mask, c_site.disp_offset);

            if same_shape && (disp_differs || is_reloc) {
                if let Some(target_rva) =
                    resolve_rva(func_rva, t_site.offset, t_site.insn_len, t_site.disp)
                {
                    let is_internal_jump = t_site.kind == "jcc_rel32"
                        && u64::from(target_rva) >= u64::from(func_rva)
                        && u64::from(target_rva) < func_end;
                    if !is_internal_jump {
                        let note = if is_reloc {
                            format!(
                                "candidate relocation at +0x{:x} matches target {}",
                                c_site.disp_offset, t_site.kind
                            )
                        } else {
                            format!(
                                "candidate displacement differs at +0x{:x} (target 0x{:08x} vs cand 0x{:08x})",
                                c_site.disp_offset, t_site.disp as u32, c_site.disp as u32
                            )
                        };
                        suggestions.push(SymbolSuggestion {
                            site_offset: t_site.offset,
                            kind: t_site.kind,
                            implied_target_rva: target_rva,
                            implied_target_rva_hex: format!("0x{target_rva:08x}"),
                            note,
                        });
                    }
                }
            }
            offset += t_site.insn_len;
            continue;
        }
        offset += 1;
    }

    suggestions
}

/// Extract the first executable section's raw bytes and relocation byte mask
/// from a standard COFF object file (without executing any code).
pub fn extract_coff_code_and_relocs(obj: &[u8]) -> Option<CoffCodeSlice> {
    if obj.len() < 20 {
        return None;
    }
    let num_sections = usize::from(read_u16_le(obj, 2)?);
    let size_opt_header = usize::from(read_u16_le(obj, 16)?);
    let sec_table_off = 20usize.checked_add(size_opt_header)?;
    const IMAGE_SCN_CNT_CODE: u32 = 0x0000_0020;
    const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;

    for idx in 0..num_sections {
        let off = sec_table_off.checked_add(idx.checked_mul(40)?)?;
        if off + 40 > obj.len() {
            return None;
        }
        let raw_size = read_u32_le(obj, off + 16)? as usize;
        let raw_ptr = read_u32_le(obj, off + 20)? as usize;
        let reloc_ptr = read_u32_le(obj, off + 24)? as usize;
        let num_relocs = usize::from(read_u16_le(obj, off + 32)?);
        let chars = read_u32_le(obj, off + 36)?;
        if (chars & (IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE)) == 0 || raw_size == 0 {
            continue;
        }
        let end = raw_ptr.checked_add(raw_size)?;
        let code = obj.get(raw_ptr..end)?.to_vec();
        let mut reloc_mask = Vec::new();
        for r in 0..num_relocs {
            let roff = reloc_ptr.checked_add(r.checked_mul(10)?)?;
            if roff + 10 > obj.len() {
                break;
            }
            let vaddr = read_u32_le(obj, roff)? as usize;
            if vaddr + 4 <= code.len() {
                for b in 0..4 {
                    reloc_mask.push(vaddr + b);
                }
            }
        }
        reloc_mask.sort_unstable();
        reloc_mask.dedup();
        return Some(CoffCodeSlice { code, reloc_mask });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suggests_call_rel32_positive_and_negative() {
        // E8 00 00 00 00 (placeholder) vs E8 10 00 00 00 -> next=0x1005, target=0x1015
        let target = [0xE8, 0x10, 0x00, 0x00, 0x00, 0xC3];
        let cand = [0xE8, 0x00, 0x00, 0x00, 0x00, 0xC3];
        let out = suggest_symbols(0x1000, &target, &cand, &[1, 2, 3, 4]);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].site_offset, 0);
        assert_eq!(out[0].kind, "call_rel32");
        assert_eq!(out[0].implied_target_rva, 0x1015);
        assert_eq!(out[0].implied_target_rva_hex, "0x00001015");

        // Negative disp: -0x20 -> 0x1005 - 0x20 = 0x0FE5
        let neg_disp = (-0x20i32).to_le_bytes();
        let target_neg = [0xE8, neg_disp[0], neg_disp[1], neg_disp[2], neg_disp[3]];
        let cand_neg = [0xE8, 0x00, 0x00, 0x00, 0x00];
        let out_neg = suggest_symbols(0x1000, &target_neg, &cand_neg, &[]);
        assert_eq!(out_neg.len(), 1);
        assert_eq!(out_neg[0].implied_target_rva, 0x0FE5);
    }

    #[test]
    fn suggests_rip_relative_mov_lea_and_imm() {
        // mov rax, [rip + 0x200] -> 48 8B 05 00 02 00 00 (len 7, next = 0x2007, target = 0x2207)
        let target_mov = [0x48, 0x8B, 0x05, 0x00, 0x02, 0x00, 0x00];
        let cand_mov = [0x48, 0x8B, 0x05, 0x00, 0x00, 0x00, 0x00];
        let out = suggest_symbols(0x2000, &target_mov, &cand_mov, &[3, 4, 5, 6]);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].kind, "rip_rel");
        assert_eq!(out[0].implied_target_rva, 0x2207);

        // cmp dword ptr [rip + 0x10], 1 -> 83 3D 10 00 00 00 01 (len 7, next = 0x3007, target = 0x3017)
        let target_cmp = [0x83, 0x3D, 0x10, 0x00, 0x00, 0x00, 0x01];
        let cand_cmp = [0x83, 0x3D, 0x00, 0x00, 0x00, 0x00, 0x01];
        let out_cmp = suggest_symbols(0x3000, &target_cmp, &cand_cmp, &[]);
        assert_eq!(out_cmp.len(), 1);
        assert_eq!(out_cmp[0].implied_target_rva, 0x3017);

        // movss xmm0, [rip + 0x40] -> F3 0F 10 05 40 00 00 00 (len 8, next = 0x4008, target = 0x4048)
        let target_sse = [0xF3, 0x0F, 0x10, 0x05, 0x40, 0x00, 0x00, 0x00];
        let cand_sse = [0xF3, 0x0F, 0x10, 0x05, 0x00, 0x00, 0x00, 0x00];
        let out_sse = suggest_symbols(0x4000, &target_sse, &cand_sse, &[]);
        assert_eq!(out_sse.len(), 1);
        assert_eq!(out_sse[0].implied_target_rva, 0x4048);
    }

    #[test]
    fn identical_bytes_without_relocs_emit_no_suggestions() {
        let code = [0x48, 0x8B, 0x05, 0x10, 0x00, 0x00, 0x00, 0xE8, 0x04, 0x00, 0x00, 0x00];
        assert!(suggest_symbols(0x1000, &code, &code, &[]).is_empty());
    }

    #[test]
    fn extracts_code_and_relocs_from_synthetic_coff() {
        let mut obj = vec![0u8; 20 + 40 + 6 + 10];
        // Machine AMD64, 1 section, 0 opt header.
        obj[0..2].copy_from_slice(&0x8664u16.to_le_bytes());
        obj[2..4].copy_from_slice(&1u16.to_le_bytes());
        // Section header at 20.
        obj[20..25].copy_from_slice(b".text");
        obj[20 + 16..20 + 20].copy_from_slice(&6u32.to_le_bytes()); // SizeOfRawData
        obj[20 + 20..20 + 24].copy_from_slice(&60u32.to_le_bytes()); // PointerToRawData
        obj[20 + 24..20 + 28].copy_from_slice(&66u32.to_le_bytes()); // PointerToRelocations
        obj[20 + 32..20 + 34].copy_from_slice(&1u16.to_le_bytes()); // NumberOfRelocations
        obj[20 + 36..20 + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // CODE|EXEC|READ
        // Code: call rel32 + ret
        obj[60..66].copy_from_slice(&[0xE8, 0x00, 0x00, 0x00, 0x00, 0xC3]);
        // Relocation at offset 1.
        obj[66..70].copy_from_slice(&1u32.to_le_bytes());
        let extracted = extract_coff_code_and_relocs(&obj).unwrap();
        assert_eq!(extracted.code, vec![0xE8, 0x00, 0x00, 0x00, 0x00, 0xC3]);
        assert_eq!(extracted.reloc_mask, vec![1, 2, 3, 4]);
    }
}
