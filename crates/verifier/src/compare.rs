//! Compare one isolated MSVC /Gy function, without loading, linking or running it.
//! This deliberately small subset of Microsoft's PE/COFF format has no fallback
//! that ignores fixups. "exact" describes the code span only, excluding unwind
//! metadata, other sections and evidence of semantic equivalence.
//! Format reference: https://learn.microsoft.com/windows/win32/debug/pe-format
use std::collections::{BTreeMap, BTreeSet};

pub fn compare(
    obj: &[u8],
    symbol: &str,
    expected: &[u8],
    address: u64,
    bindings: &BTreeMap<String, u64>,
) -> &'static str {
    match check(obj, symbol, expected, address, bindings) {
        Some(true) => "exact",
        Some(false) => "mismatch",
        None => "unsupported",
    }
}

// Offsets within fixed-width records, only called after checking record size.
fn word(record: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([record[at], record[at + 1]])
}

fn dword(record: &[u8], at: usize) -> u32 {
    u32::from(word(record, at)) | (u32::from(word(record, at + 2)) << 16)
}

fn name<'a>(record: &'a [u8], strings: &'a [u8]) -> Option<&'a str> {
    let bytes = if dword(record, 0) == 0 {
        let start = dword(record, 4) as usize;
        if start < 4 || (start != 4 && *strings.get(start - 1)? != 0) {
            return None;
        }
        let tail = strings.get(start..)?;
        &tail[..tail.iter().take(4096).position(|&b| b == 0)?]
    } else {
        let short = &record[..8];
        let n = short.iter().position(|&b| b == 0).unwrap_or(8);
        if short[n..].iter().any(|&b| b != 0) {
            return None;
        }
        &short[..n]
    };
    (!bytes.is_empty()).then_some(std::str::from_utf8(bytes).ok()?)
}

struct Text<'a> {
    number: usize,
    name: &'a str,
    code: &'a [u8],
    relocations: &'a [u8],
}

// Multiple /Gy functions can have identically named sections. Select by
// the operator's symbol, never by code length, section order or byte match.
fn target_section(records: &[u8], strings: &[u8], symbol: &str) -> Option<usize> {
    let mut primary = records.as_chunks::<18>().0.iter();
    let mut selected = None;
    let mut budget = records.len().checked_add(strings.len())?;
    while let Some(record) = primary.next() {
        let label = name(record, strings)?;
        budget = budget.checked_sub(label.len())?;
        let aux = record[17] as usize;
        if label == symbol {
            if selected.is_some() || dword(record, 8) != 0 || word(record, 14) != 0x20
                || record[16] != 2 || aux != 0
            {
                return None;
            }
            selected = Some(word(record, 12) as usize);
        }
        if aux > 0 {
            primary.nth(aux - 1)?;
        }
    }
    selected
}

fn text_section<'a>(before_symbols: &'a [u8], sections: &'a [u8], selected: usize) -> Option<Text<'a>> {
    let mut ranges = Vec::new();
    let mut part = |start: u32, len: usize| -> Option<&'a [u8]> {
        if len == 0 {
            return (start == 0).then_some(&[]);
        }
        let start = start as usize;
        let end = start.checked_add(len)?;
        ranges.push((start, end));
        before_symbols.get(start..end)
    };
    let mut text = None;
    for (index, section) in sections.as_chunks::<40>().0.iter().enumerate() {
        let flags = dword(section, 36);
        // No loaded images, line-number records or extended relocation counts.
        if dword(section, 8) != 0
            || dword(section, 12) != 0
            || dword(section, 28) != 0
            || word(section, 34) != 0
            || flags & 0x0100_0000 != 0
        {
            return None;
        }
        let raw = dword(section, 20);
        let len = dword(section, 16) as usize;
        let n = word(section, 32) as usize;
        if raw == 0 && flags & 0x80 != 0 && flags & 0x2000_0020 == 0
            && n == 0 && dword(section, 24) == 0
        {
            continue; // uninitialized data has no file range
        }
        let code = part(raw, len)?;
        let relocations = part(dword(section, 24), n * 10)?;
        if flags & 0x2000_0020 == 0 {
            continue;
        }
        // Still check flags and all file ranges of sibling COMDATs.
        if flags & !0x00f0_0000 != 0x6000_1020
            || flags & 0x00f0_0000 == 0x00f0_0000
            || code.is_empty()
        {
            return None;
        }
        let section_name = name(section, &[])?;
        if section_name != ".text" && !section_name.starts_with(".text$") {
            return None;
        }
        if index + 1 != selected {
            continue;
        }
        text = Some(Text {
            number: index + 1,
            name: section_name,
            code,
            relocations,
        });
    }
    ranges.sort_unstable();
    let mut last_end = 20 + sections.len();
    for (start, end) in ranges {
        if start < last_end {
            return None;
        }
        last_end = end;
    }
    text
}

fn check(
    obj: &[u8],
    symbol: &str,
    expected: &[u8],
    address: u64,
    bindings: &BTreeMap<String, u64>,
) -> Option<bool> {
    let header = obj.get(..20)?;
    // Ordinary AMD64 COFF only. Reject bigobj, import libraries and PE images.
    if word(header, 0) != 0x8664 || dword(header, 16) != 0 || expected.is_empty() {
        return None;
    }
    let count = word(header, 2) as usize;
    if count > i16::MAX as usize {
        return None;
    }
    let sym_start = dword(header, 8) as usize;
    let sym_bytes = (dword(header, 12) as usize).checked_mul(18)?;
    let before = obj.get(..sym_start)?;
    let records = obj.get(sym_start..)?.get(..sym_bytes)?;
    let strings = obj.get(sym_start.checked_add(sym_bytes)?..)?;
    if dword(strings.get(..4)?, 0) as usize != strings.len() {
        return None;
    }
    let selected = target_section(records, strings, symbol)?;
    let text = text_section(before, before.get(20..20 + count * 40)?, selected)?;

    // Walk primary records only. Auxiliary records have indices too, but can
    // never stand in for an external symbol referenced by a relocation.
    let mut primary = records.as_chunks::<18>().0.iter().enumerate();
    let mut section_def = false;
    let mut function = false;
    let mut externals = BTreeMap::new();
    let mut seen = BTreeSet::new();
    // Charge repeated references to long string-table names against the input
    // length, bounding the cost of name parsing even on malformed records.
    let mut name_budget = obj.len();
    while let Some((index, record)) = primary.next() {
        let label = name(record, strings)?;
        name_budget = name_budget.checked_sub(label.len())?;
        let value = dword(record, 8);
        let section = word(record, 12) as usize;
        let kind = word(record, 14);
        let class = record[16];
        let auxiliary_count = record[17] as usize;
        if section > count && !matches!(section, 0xfffe | 0xffff) {
            return None;
        }
        let aux = if auxiliary_count == 0 {
            None
        } else {
            Some(primary.nth(auxiliary_count - 1)?.1)
        };
        if section == text.number {
            // MSVC can mark the exclusive end of a function with a local
            // $LN<number> label. It contributes no bytes and cannot be a
            // relocation target. Keep the bounds strict for other labels.
            let pos = value as usize;
            let end_label = pos == text.code.len() && label.strip_prefix("$LN")
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
            if function && class == 6 && kind == 0 && auxiliary_count == 0
                && label.starts_with("$LN") && (pos < text.code.len() || end_label)
                && !bindings.contains_key(label)
            {
                continue;
            }
            // Require a section definition and one function at offset zero.
            if value != 0 {
                return None;
            }
            if !section_def {
                let def = aux?;
                if (label, kind, class, auxiliary_count) != (text.name, 0, 3, 1)
                    || dword(def, 0) as usize != text.code.len()
                    || word(def, 4) as usize * 10 != text.relocations.len()
                    || word(def, 6) != 0
                    || def[14] != 1 // IMAGE_COMDAT_SELECT_NODUPLICATES
                {
                    return None;
                }
                section_def = true;
            } else if !function && (label, kind, class, auxiliary_count) == (symbol, 0x20, 2, 0) {
                function = true;
            } else {
                return None;
            }
        } else if label == symbol {
            return None;
        }
        if let Some(&target) = bindings.get(label) {
            if !seen.insert(label) {
                return None;
            }
            if section == 0
                && value == 0
                && class == 2
                && matches!(kind, 0 | 0x20)
                && auxiliary_count == 0
            {
                externals.insert(index, target);
            }
        }
    }
    if !function {
        return None;
    }

    address.checked_add(text.code.len() as u64)?;
    let mut same = text.code.len() == expected.len();
    let mut cursor = 0;
    let mut instruction_end = 0;
    for entry in text.relocations.as_chunks::<10>().0 {
        let offset = dword(entry, 0) as usize;
        let index = dword(entry, 4) as usize;
        // IMAGE_REL_AMD64_REL32, or REL32_1 to REL32_5 when an immediate of
        // that many bytes ends the instruction. Ordered and never overlapping.
        let trailing = usize::from(word(entry, 8)).checked_sub(4).filter(|n| *n <= 5)?;
        if offset < instruction_end {
            return None;
        }
        let end = offset.checked_add(4)?;
        instruction_end = end.checked_add(trailing)?;
        if instruction_end > text.code.len() {
            return None;
        }
        let addend = i32::from_le_bytes(text.code.get(offset..end)?.try_into().ok()?);
        let destination = externals.get(&index)?.checked_add_signed(i64::from(addend))?;
        let after = address.checked_add(instruction_end as u64)?;
        let delta = i32::try_from(i128::from(destination) - i128::from(after)).ok()?;
        same &= expected.get(cursor..offset) == Some(&text.code[cursor..offset])
            && expected.get(offset..end) == Some(&delta.to_le_bytes()[..]);
        cursor = end;
    }
    Some(same && expected.get(cursor..) == Some(&text.code[cursor..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Construct an object from scratch. Use an out-of-line name for the
    // function, an inline name for the undefined external and one aux record.
    const FN: &str = "sample_function";
    const CODE: usize = 60;
    fn fixture(code: &[u8], relocs: &[u32]) -> Vec<u8> {
        let symbols = CODE + code.len() + 10 * relocs.len();
        let strings = symbols + 4 * 18;
        let mut b = vec![0; strings + 5 + FN.len()];
        b[..2].copy_from_slice(&0x8664u16.to_le_bytes());
        b[2] = 1;
        b[8..12].copy_from_slice(&(symbols as u32).to_le_bytes());
        b[12] = 4;
        b[20..28].copy_from_slice(b".text$mn");
        b[36] = code.len() as u8;
        b[40] = CODE as u8;
        if !relocs.is_empty() {
            b[44] = (CODE + code.len()) as u8;
            b[52] = relocs.len() as u8;
        }
        b[56..60].copy_from_slice(&0x6050_1020u32.to_le_bytes());
        b[CODE..CODE + code.len()].copy_from_slice(code);
        for (index, offset) in relocs.iter().enumerate() {
            let start = CODE + code.len() + index * 10;
            b[start..start + 4].copy_from_slice(&offset.to_le_bytes());
            b[start + 4] = 2;
            b[start + 8] = 4;
        }
        let table = &mut b[symbols..strings];
        table[..8].copy_from_slice(b".text$mn");
        table[12] = 1;
        table[16] = 3;
        table[17] = 1;
        table[18] = code.len() as u8;
        table[22] = relocs.len() as u8;
        table[32] = 1;
        table[36..41].copy_from_slice(b"other");
        table[50] = 0x20;
        table[52] = 2;
        table[58] = 4;
        table[66] = 1;
        table[68] = 0x20;
        table[70] = 2;
        b[strings] = (5 + FN.len()) as u8;
        b[strings + 4..strings + 4 + FN.len()].copy_from_slice(FN.as_bytes());
        b
    }

    #[test]
    fn local_metadata_label_is_not_another_function() {
        let mut obj = fixture(&[1, 2], &[]);
        let at = CODE + 2 + 4 * 18;
        let mut label = [0u8; 18];
        label[..4].copy_from_slice(b"$LN1");
        label[12] = 1;
        label[16] = 6;
        obj.splice(at..at, label);
        obj[12] = 5;
        let check = |b: &[u8]| compare(b, FN, &[1, 2], 100, &BTreeMap::new());
        assert_eq!(check(&obj), "exact");
        obj[at + 8] = 2; // exclusive end of a two-byte function
        assert_eq!(check(&obj), "exact");
        assert_eq!(compare(&obj, FN, &[1, 3], 100, &BTreeMap::new()), "mismatch");
        assert_eq!(compare(&obj, FN, &[1], 100, &BTreeMap::new()), "mismatch");
        for (offset, value) in [(0, b'A'), (3, b'x'), (3, 0), (8, 3), (14, 0x20), (16, 2), (17, 1)] {
            let mut bad = obj.clone();
            bad[at + offset] = value;
            assert_eq!(check(&bad), "unsupported");
        }
        assert_eq!(compare(&obj, FN, &[1, 2], 100, &BTreeMap::from([("$LN1".into(), 5)])), "unsupported");
    }

    #[test]
    fn end_label_cannot_bind_a_relocation() {
        let mut obj = fixture(&[0; 4], &[0]);
        let at = CODE + 4 + 10 + 4 * 18;
        let mut label = [0u8; 18];
        label[..4].copy_from_slice(b"$LN6");
        label[8] = 4;
        label[12] = 1;
        label[16] = 6;
        obj.splice(at..at, label);
        obj[12] = 5;
        let pins = BTreeMap::from([("other".into(), 104)]);
        assert_eq!(compare(&obj, FN, &[0; 4], 100, &pins), "exact");
        obj[CODE + 4 + 4] = 4; // relocation now names the local end label
        assert_eq!(compare(&obj, FN, &[0; 4], 100, &pins), "unsupported");
    }

    #[test]
    fn same_sized_sibling_cannot_replace_the_pinned_function() {
        // Two independent /Gy sections with identical section names.
        let mut obj = fixture(&[1, 2], &[]);
        let header = obj[20..60].to_vec();
        obj.splice(20..20, header);
        obj[2] = 2;
        obj[40] = 100;
        obj[80] = 102;
        obj.splice(102..102, [3, 4]);
        obj[8] = 104;
        let sym = 104;
        let mut sibling = obj[sym..sym+36].to_vec();
        sibling[12] = 2;
        obj.splice(sym..sym, sibling);
        obj[12] = 6;
        obj[sym + 4 * 18 + 12] = 2; // define "other" in section 2
        let check = |s, bytes: &[u8]| compare(&obj, s, bytes, 0, &BTreeMap::new());
        assert_eq!(check(FN, &[1, 2]), "exact");
        assert_eq!(check(FN, &[3, 4]), "mismatch");
        assert_eq!(check("other", &[3, 4]), "exact");
        assert_eq!(check("missing", &[1, 2]), "unsupported");
        obj[80] = 101; // overlapping sibling
        assert_eq!(compare(&obj, FN, &[1, 2], 0, &BTreeMap::new()), "unsupported");
    }

    #[test]
    fn isolated_code_and_whole_extent_required() {
        let obj = fixture(&[1, 2, 3], &[]);
        let check = |name, bytes: &[u8]| compare(&obj, name, bytes, 0, &BTreeMap::new());
        assert_eq!(check(FN, &[1, 2, 3]), "exact");
        assert_eq!(check(FN, &[1, 2, 4]), "mismatch");
        assert_eq!(check(FN, &[1, 2]), "mismatch");
        assert_eq!(check(FN, &[1, 2, 3, 4]), "mismatch");
        assert_eq!(check("other", &[1, 2, 3]), "unsupported");
        assert_eq!(check(FN, &[]), "unsupported");
    }

    #[test]
    fn relocation_uses_absolute_pin_and_signed_addend() {
        let obj = fixture(&[1, 0, 0, 0, 0, 255, 255, 255, 255, 2], &[1, 5]);
        let want = [1, 5, 0, 0, 0, 0, 0, 0, 0, 2];
        let verify = |pin| {
            compare(&obj, FN, &want, 100, &BTreeMap::from([("other".into(), pin)]))
        };
        assert_eq!(verify(110), "exact");
        assert_eq!(verify(111), "mismatch");
        assert_eq!(verify(105 + i32::MAX as u64), "mismatch");
        assert_eq!(verify(106 + i32::MAX as u64), "unsupported");
        assert_eq!(verify(u64::MAX), "unsupported");
        assert_eq!(verify(0), "unsupported");
        assert_eq!(compare(&obj, FN, &want, 100, &BTreeMap::new()), "unsupported");
        let pinned = BTreeMap::from([("other".into(), 100)]);
        assert_eq!(compare(&obj, FN, &want, 100, &pinned), "mismatch");
        let mut backwards = [1, 251, 255, 255, 255, 246, 255, 255, 255, 2];
        assert_eq!(compare(&obj, FN, &backwards, 100, &pinned), "exact");
        backwards[9] = 0;
        assert_eq!(compare(&obj, FN, &backwards, 100, &pinned), "mismatch");
        assert_eq!(compare(&obj, FN, &want, u64::MAX, &pinned), "unsupported");
    }

    #[test]
    fn trailing_immediates_move_the_relative_base_and_stay_compared() {
        // compare dword ptr [other+8], immediate, for each immediate length
        for trailing in 0..=5u8 {
            let mut code = vec![0x81, 8, 0, 0, 0];
            code.extend((0..trailing).map(|n| 0x70 + n));
            let mut obj = fixture(&code, &[1]);
            obj[CODE + code.len() + 8] = 4 + trailing;
            let mut want = code.clone();
            want[1..5].copy_from_slice(&(300 + 8 - (100 + 5 + i32::from(trailing))).to_le_bytes());
            let pinned = BTreeMap::from([("other".into(), 300)]);
            let verdict = |obj: &[u8], want: &[u8]| compare(obj, FN, want, 100, &pinned);
            assert_eq!(verdict(&obj, &want), "exact");
            for at in 0..want.len() {
                let mut wrong = want.clone();
                wrong[at] ^= 1;
                assert_eq!(verdict(&obj, &wrong), "mismatch", "byte {at}");
            }
            // The same bytes under a different type, or without room for the immediate.
            let mut other = obj.clone();
            other[CODE + code.len() + 8] = if trailing == 0 { 5 } else { 3 + trailing };
            assert_eq!(verdict(&other, &want), if trailing == 0 { "unsupported" } else { "mismatch" });
            for kind in [3, 10, 11] {
                other[CODE + code.len() + 8] = kind;
                assert_eq!(verdict(&other, &want), "unsupported");
            }
        }
        // A second reference may not start inside the first one's immediate.
        let code = [0x81, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut obj = fixture(&code, &[1, 6]);
        assert_eq!(compare(&obj, FN, &code, 100, &BTreeMap::from([("other".into(), 105)])), "mismatch");
        obj[CODE + code.len() + 8] = 6;
        assert_eq!(compare(&obj, FN, &code, 100, &BTreeMap::from([("other".into(), 105)])), "unsupported");
    }

    #[test]
    fn reject_ambiguous_symbols_and_malformed_layouts() {
        let data = [1, 2, 3];
        let obj = fixture(&data, &[]);
        let verdict = |b: &[u8]| compare(b, FN, &data, 0, &BTreeMap::new());
        for i in 0..obj.len() {
            assert_eq!(verdict(&obj[..i]), "unsupported");
        }
        let sym = CODE + data.len();
        for (at, byte) in [
            (0, 0), (16, 1), (40, 59), (40, 64), (57, 0), (59, 0xe0),
            (sym + 17, 255), (sym + 18, 2), (sym + 32, 2), (sym + 58, 3),
            (sym + 62, 1), (sym + 68, 0), (sym + 70, 3), (obj.len() - 1, 1)
        ] {
            let mut altered = obj.clone();
            altered[at] = byte;
            assert_eq!(verdict(&altered), "unsupported", "offset {at}");
        }
        let mut duplicate = obj;
        duplicate.copy_within(sym + 54..sym + 72, sym + 36);
        assert_eq!(verdict(&duplicate), "unsupported");
    }

    #[test]
    fn reject_overlaps_aux_indices_and_unknown_relocations() {
        let code = [0; 8];
        let verify = |b: &[u8]| compare(b, FN, &code, 0, &BTreeMap::from([("other".into(), 4)]));
        for offsets in [&[1, 1][..], &[0, 3], &[5], &[u32::MAX]] {
            assert_eq!(verify(&fixture(&code, offsets)), "unsupported");
        }
        let obj = fixture(&code, &[0]);
        assert_eq!(verify(&obj), "exact");
        // Even an all-zero displacement needs proof of its resolved value.
        assert_eq!(compare(&obj, FN, &code, 0, &BTreeMap::new()), "unsupported");
        let reloc = CODE + code.len();
        for (at, byte) in [
            (44, CODE as u8), (52, 2), (reloc + 4, 1), (reloc + 4, 3), (reloc + 4, 4),
            (reloc + 8, 0), (reloc + 8, 3), (reloc + 8, 0x0a), (reloc + 8, 0x0b), (reloc + 10 + 52, 105),
        ] {
            let mut altered = obj.clone();
            altered[at] = byte;
            assert_eq!(verify(&altered), "unsupported", "offset {at}");
        }
    }
}
