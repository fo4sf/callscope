//! Win64 cross-build structural function matcher, RTTI vtable diffing engine,
//! `InlinedIntoCallers` detector, and hook portfolio re-auditor for `callscope`.

pub mod features;
pub mod hook_reloc;
pub mod matcher;
pub mod rosetta;
pub mod vtable;

pub use hook_reloc::{
    precompute_old_hooks, relocate_hooks, relocate_hooks_with_precomputed_old, HookPortfolioReport,
    HookPortfolioSummary, HookRelocEntry, HookRelocVerdict, HookSpec, PrecomputedOldHook,
    PrologueDiff, VtableShiftNotice,
};
pub use matcher::{
    relocate_binaries, relocate_prepared, AmbiguousCandidate, AnchorKind, FunctionMatch, MatchWave,
    PreparedRelocBinary, RelocOptions, RelocReport, RelocStatus, RelocSummary,
};
pub use rosetta::{
    evaluate_rosetta_pairs, parse_known_pairs, rosetta_match_combined, rosetta_match_prepared,
    DisagreeEvalCounts, EvalLevelCounts, KnownPair, PreparedRosettaBinary, PreparedRosettaFunc,
    RelocPick, RosettaAgreement, RosettaCandidate, RosettaConfidence, RosettaEvalReport,
    RosettaMatch, RosettaOptions, RosettaReport, RosettaSummary,
};
pub use vtable::{VtableDiff, VtableSlotDiff, VtableSlotStatus};

#[cfg(test)]
mod tests {
    use super::*;
    use graph::CallGraph;
    use hookaudit::StrategyKind;
    use pe64::{
        Pe64, DOS_MAGIC, IMAGE_DIRECTORY_ENTRY_BASERELOC, IMAGE_DIRECTORY_ENTRY_EXCEPTION,
        IMAGE_FILE_MACHINE_AMD64, IMAGE_REL_BASED_DIR64, IMAGE_SCN_CNT_CODE,
        IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, PE32PLUS_MAGIC,
        PE_SIGNATURE,
    };
    use rtti::RttiIndex;

    const TEST_IMAGE_BASE: u64 = 0x0001_4000_0000;
    const TEXT_RVA: u32 = 0x1000;
    const RDATA_RVA: u32 = 0x2000;
    const PDATA_RVA: u32 = 0x3000;
    const RELOC_RVA: u32 = 0x4000;

    fn write_u16(buf: &mut [u8], off: usize, v: u16) {
        buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn write_u32(buf: &mut [u8], off: usize, v: u32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn write_u64(buf: &mut [u8], off: usize, v: u64) {
        buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }

    /// Build a minimal valid Win64 PE32+ image in memory with `.text`, `.rdata`, `.pdata`, and `.reloc`.
    fn build_synthetic_pe(
        text: &[u8],
        rdata: &[u8],
        pdata_entries: &[(u32, u32, u32)],
        dir64_relocs: &[u32],
    ) -> Pe64 {
        let mut pdata = Vec::new();
        for &(b, e, u) in pdata_entries {
            pdata.extend_from_slice(&b.to_le_bytes());
            pdata.extend_from_slice(&e.to_le_bytes());
            pdata.extend_from_slice(&u.to_le_bytes());
        }

        let mut reloc_bytes = Vec::new();
        let mut sorted_relocs = dir64_relocs.to_vec();
        sorted_relocs.sort_unstable();
        let mut idx = 0usize;
        while idx < sorted_relocs.len() {
            let page = sorted_relocs[idx] & !0xFFF;
            let mut entries = Vec::new();
            while idx < sorted_relocs.len() && (sorted_relocs[idx] & !0xFFF) == page {
                let off = (sorted_relocs[idx] & 0xFFF) as u16;
                entries.push((IMAGE_REL_BASED_DIR64 << 12) | off);
                idx += 1;
            }
            if entries.len() % 2 == 1 {
                entries.push(0);
            }
            let block_size = (8 + entries.len() * 2) as u32;
            reloc_bytes.extend_from_slice(&page.to_le_bytes());
            reloc_bytes.extend_from_slice(&block_size.to_le_bytes());
            for e in entries {
                reloc_bytes.extend_from_slice(&e.to_le_bytes());
            }
        }

        let mut img = vec![0u8; 0x1800];
        let text_raw_ptr = 0x400u32;
        let text_raw_sz = 0x800u32;
        let rdata_raw_ptr = 0xC00u32;
        let rdata_raw_sz = 0x800u32;
        let pdata_raw_ptr = 0x1400u32;
        let pdata_raw_sz = 0x200u32;
        let reloc_raw_ptr = 0x1600u32;
        let reloc_raw_sz = 0x200u32;

        assert!(text.len() <= text_raw_sz as usize);
        assert!(rdata.len() <= rdata_raw_sz as usize);
        assert!(pdata.len() <= pdata_raw_sz as usize);
        assert!(reloc_bytes.len() <= reloc_raw_sz as usize);

        img[text_raw_ptr as usize..text_raw_ptr as usize + text.len()].copy_from_slice(text);
        img[rdata_raw_ptr as usize..rdata_raw_ptr as usize + rdata.len()].copy_from_slice(rdata);
        img[pdata_raw_ptr as usize..pdata_raw_ptr as usize + pdata.len()].copy_from_slice(&pdata);
        img[reloc_raw_ptr as usize..reloc_raw_ptr as usize + reloc_bytes.len()]
            .copy_from_slice(&reloc_bytes);

        write_u16(&mut img, 0, DOS_MAGIC);
        let pe_off = 0x80usize;
        write_u32(&mut img, 0x3C, pe_off as u32);
        write_u32(&mut img, pe_off, PE_SIGNATURE);

        // COFF FileHeader
        let coff = pe_off + 4;
        write_u16(&mut img, coff, IMAGE_FILE_MACHINE_AMD64);
        write_u16(&mut img, coff + 2, 4); // NumberOfSections
        write_u16(&mut img, coff + 16, 240); // SizeOfOptionalHeader
        write_u16(&mut img, coff + 18, 0x2022); // DLL | EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

        // OptionalHeader (PE32+)
        let opt = coff + 20;
        write_u16(&mut img, opt, PE32PLUS_MAGIC);
        write_u32(&mut img, opt + 16, 0); // AddressOfEntryPoint = 0 (no entry-point anchor shortcut)
        write_u64(&mut img, opt + 24, TEST_IMAGE_BASE);
        write_u32(&mut img, opt + 32, 0x1000); // SectionAlignment
        write_u32(&mut img, opt + 36, 0x200); // FileAlignment
        write_u32(&mut img, opt + 56, 0x5000); // SizeOfImage
        write_u32(&mut img, opt + 60, 0x400); // SizeOfHeaders
        write_u32(&mut img, opt + 108, 16); // NumberOfRvaAndSizes

        let dd = opt + 112;
        if !pdata.is_empty() {
            write_u32(&mut img, dd + IMAGE_DIRECTORY_ENTRY_EXCEPTION * 8, PDATA_RVA);
            write_u32(
                &mut img,
                dd + IMAGE_DIRECTORY_ENTRY_EXCEPTION * 8 + 4,
                pdata.len() as u32,
            );
        }
        if !reloc_bytes.is_empty() {
            write_u32(&mut img, dd + IMAGE_DIRECTORY_ENTRY_BASERELOC * 8, RELOC_RVA);
            write_u32(
                &mut img,
                dd + IMAGE_DIRECTORY_ENTRY_BASERELOC * 8 + 4,
                reloc_bytes.len() as u32,
            );
        }

        struct SecDef {
            name: &'static [u8; 8],
            vsz: u32,
            vaddr: u32,
            rsz: u32,
            rptr: u32,
            chars: u32,
        }

        // Section headers
        let sec = opt + 240;
        let sections = [
            SecDef {
                name: b".text\0\0\0",
                vsz: text_raw_sz,
                vaddr: TEXT_RVA,
                rsz: text_raw_sz,
                rptr: text_raw_ptr,
                chars: IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
            },
            SecDef {
                name: b".rdata\0\0",
                vsz: rdata_raw_sz,
                vaddr: RDATA_RVA,
                rsz: rdata_raw_sz,
                rptr: rdata_raw_ptr,
                chars: IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            },
            SecDef {
                name: b".pdata\0\0",
                vsz: pdata_raw_sz,
                vaddr: PDATA_RVA,
                rsz: pdata_raw_sz,
                rptr: pdata_raw_ptr,
                chars: IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            },
            SecDef {
                name: b".reloc\0\0",
                vsz: reloc_raw_sz,
                vaddr: RELOC_RVA,
                rsz: reloc_raw_sz,
                rptr: reloc_raw_ptr,
                chars: IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            },
        ];

        for (i, def) in sections.iter().enumerate() {
            let s = sec + i * 40;
            img[s..s + 8].copy_from_slice(def.name);
            write_u32(&mut img, s + 8, def.vsz);
            write_u32(&mut img, s + 12, def.vaddr);
            write_u32(&mut img, s + 16, def.rsz);
            write_u32(&mut img, s + 20, def.rptr);
            write_u32(&mut img, s + 36, def.chars);
        }

        Pe64::from_bytes(img).expect("synthetic PE should parse cleanly")
    }

    /// Encode `lea rax, [rip + disp32]` targeting `target_rva` inside a function starting at `func_rva`.
    fn emit_lea_rax_rip(buf: &mut Vec<u8>, func_rva: u32, target_rva: u32) {
        let insn_rva = func_rva + buf.len() as u32;
        let next_rva = insn_rva + 7;
        let disp = (target_rva as i64 - next_rva as i64) as i32;
        buf.extend_from_slice(&[0x48, 0x8D, 0x05]);
        buf.extend_from_slice(&disp.to_le_bytes());
    }

    /// Encode `call rel32` targeting `target_rva` inside a function starting at `func_rva`.
    fn emit_call_rel32(buf: &mut Vec<u8>, func_rva: u32, target_rva: u32) {
        let insn_rva = func_rva + buf.len() as u32;
        let next_rva = insn_rva + 5;
        let disp = (target_rva as i64 - next_rva as i64) as i32;
        buf.push(0xE8);
        buf.extend_from_slice(&disp.to_le_bytes());
    }

    /// Test Wave 3 call-graph propagation resolving two byte-identical ICF twins via their
    /// distinct Wave-1-anchored callers, while a callerless ICF pair remains `Ambiguous`.
    #[test]
    fn wave3_resolves_icf_twins_via_unique_callers_and_flags_callerless_ambiguous() {
        // Shared `.rdata`: empty unwind record at +0, string A at +0x20, string B at +0x40.
        let make_rdata = || {
            let mut rdata = vec![0u8; 0x100];
            rdata[0..4].copy_from_slice(&[0x01, 0x00, 0x00, 0x00]); // UNWIND_INFO version=1 leaf
            rdata[0x20..0x20 + 18].copy_from_slice(b"UNIQUE_CALLER_ONE\0");
            rdata[0x40..0x40 + 18].copy_from_slice(b"UNIQUE_CALLER_TWO\0");
            rdata
        };

        // Identical 13-byte ICF body: `mov eax, ecx; imul eax, eax, 0x29; add eax, edx; xor eax, 0x11223344; ret`
        let icf_body: [u8; 13] = [
            0x89, 0xC8, // mov eax, ecx
            0x6B, 0xC0, 0x29, // imul eax, eax, 0x29
            0x01, 0xD0, // add eax, edx
            0x35, 0x44, 0x33, 0x22, 0x11, // xor eax, 0x11223344
            0xC3, // ret
        ];
        // Second callerless ICF pair body (distinct constant 0x55667788).
        let orphan_icf_body: [u8; 13] = [
            0x89, 0xC8, 0x6B, 0xC0, 0x31, 0x01, 0xD0, 0x35, 0x88, 0x77, 0x66, 0x55, 0xC3,
        ];

        // Build OLD binary:
        //   0x1000: twin_a (called by caller_1)
        //   0x1020: twin_b (called by caller_2)
        //   0x1040: caller_1 (refs "UNIQUE_CALLER_ONE", calls twin_a)
        //   0x1070: caller_2 (refs "UNIQUE_CALLER_TWO", calls twin_b)
        //   0x10A0: orphan_a (callerless ICF twin)
        //   0x10C0: orphan_b (callerless ICF twin)
        let mut old_text = vec![0xCCu8; 0x100];
        old_text[0x00..0x0D].copy_from_slice(&icf_body);
        old_text[0x20..0x2D].copy_from_slice(&icf_body);

        let mut c1 = Vec::new();
        c1.extend_from_slice(&[0x48, 0x83, 0xEC, 0x28]); // sub rsp, 0x28
        emit_lea_rax_rip(&mut c1, TEXT_RVA + 0x40, RDATA_RVA + 0x20);
        emit_call_rel32(&mut c1, TEXT_RVA + 0x40, TEXT_RVA);
        c1.extend_from_slice(&[0x48, 0x83, 0xC4, 0x28, 0xC3]);
        old_text[0x40..0x40 + c1.len()].copy_from_slice(&c1);

        let mut c2 = Vec::new();
        c2.extend_from_slice(&[0x48, 0x83, 0xEC, 0x28]);
        emit_lea_rax_rip(&mut c2, TEXT_RVA + 0x70, RDATA_RVA + 0x40);
        emit_call_rel32(&mut c2, TEXT_RVA + 0x70, TEXT_RVA + 0x20);
        c2.extend_from_slice(&[0x48, 0x83, 0xC4, 0x28, 0xC3]);
        old_text[0x70..0x70 + c2.len()].copy_from_slice(&c2);

        old_text[0xA0..0xAD].copy_from_slice(&orphan_icf_body);
        old_text[0xC0..0xCD].copy_from_slice(&orphan_icf_body);

        let old_pdata = [
            (TEXT_RVA, TEXT_RVA + 0x0D, RDATA_RVA),
            (TEXT_RVA + 0x20, TEXT_RVA + 0x2D, RDATA_RVA),
            (TEXT_RVA + 0x40, TEXT_RVA + 0x40 + c1.len() as u32, RDATA_RVA),
            (TEXT_RVA + 0x70, TEXT_RVA + 0x70 + c2.len() as u32, RDATA_RVA),
            (TEXT_RVA + 0xA0, TEXT_RVA + 0xAD, RDATA_RVA),
            (TEXT_RVA + 0xC0, TEXT_RVA + 0xCD, RDATA_RVA),
        ];

        // Build NEW binary with REVERSED twin positions so naive address order would fail!
        //   0x1020: twin_b_new (called by caller_2_new)
        //   0x1050: twin_a_new (called by caller_1_new)
        //   0x1080: caller_2_new (refs "UNIQUE_CALLER_TWO", calls 0x1020)
        //   0x10B0: caller_1_new (refs "UNIQUE_CALLER_ONE", calls 0x1050)
        //   0x10E0: orphan_new_1
        //   0x1100: orphan_new_2
        let mut new_text = vec![0xCCu8; 0x140];
        new_text[0x20..0x2D].copy_from_slice(&icf_body);
        new_text[0x50..0x5D].copy_from_slice(&icf_body);

        let mut nc2 = Vec::new();
        nc2.extend_from_slice(&[0x48, 0x83, 0xEC, 0x28]);
        emit_lea_rax_rip(&mut nc2, TEXT_RVA + 0x80, RDATA_RVA + 0x40);
        emit_call_rel32(&mut nc2, TEXT_RVA + 0x80, TEXT_RVA + 0x20);
        nc2.extend_from_slice(&[0x48, 0x83, 0xC4, 0x28, 0xC3]);
        new_text[0x80..0x80 + nc2.len()].copy_from_slice(&nc2);

        let mut nc1 = Vec::new();
        nc1.extend_from_slice(&[0x48, 0x83, 0xEC, 0x28]);
        emit_lea_rax_rip(&mut nc1, TEXT_RVA + 0xB0, RDATA_RVA + 0x20);
        emit_call_rel32(&mut nc1, TEXT_RVA + 0xB0, TEXT_RVA + 0x50);
        nc1.extend_from_slice(&[0x48, 0x83, 0xC4, 0x28, 0xC3]);
        new_text[0xB0..0xB0 + nc1.len()].copy_from_slice(&nc1);

        new_text[0xE0..0xED].copy_from_slice(&orphan_icf_body);
        new_text[0x100..0x10D].copy_from_slice(&orphan_icf_body);

        let new_pdata = [
            (TEXT_RVA + 0x20, TEXT_RVA + 0x2D, RDATA_RVA),
            (TEXT_RVA + 0x50, TEXT_RVA + 0x5D, RDATA_RVA),
            (TEXT_RVA + 0x80, TEXT_RVA + 0x80 + nc2.len() as u32, RDATA_RVA),
            (TEXT_RVA + 0xB0, TEXT_RVA + 0xB0 + nc1.len() as u32, RDATA_RVA),
            (TEXT_RVA + 0xE0, TEXT_RVA + 0xED, RDATA_RVA),
            (TEXT_RVA + 0x100, TEXT_RVA + 0x10D, RDATA_RVA),
        ];

        let old_pe = build_synthetic_pe(&old_text, &make_rdata(), &old_pdata, &[]);
        let new_pe = build_synthetic_pe(&new_text, &make_rdata(), &new_pdata, &[]);
        let old_graph = CallGraph::build(&old_pe);
        let new_graph = CallGraph::build(&new_pe);
        let old_rtti = RttiIndex::scan(&old_pe, &old_graph);
        let new_rtti = RttiIndex::scan(&new_pe, &new_graph);

        let report = relocate_binaries(
            &old_pe,
            &old_graph,
            &old_rtti,
            &new_pe,
            &new_graph,
            &new_rtti,
            &RelocOptions::default(),
        );

        // Callers match in Wave 1 via unique string anchors.
        assert_eq!(report.new_rva_for(TEXT_RVA + 0x40), Some(TEXT_RVA + 0xB0));
        assert_eq!(report.new_rva_for(TEXT_RVA + 0x70), Some(TEXT_RVA + 0x80));

        // ICF twins with unique callers resolve accurately to their swapped RVAs in Wave 3!
        let m_a = report.match_for_old(TEXT_RVA).expect("twin_a match");
        let m_b = report.match_for_old(TEXT_RVA + 0x20).expect("twin_b match");
        assert_eq!(m_a.new_rva, Some(TEXT_RVA + 0x50));
        assert_eq!(m_a.wave, Some(MatchWave::CallgraphPropagation));
        assert_eq!(m_b.new_rva, Some(TEXT_RVA + 0x20));
        assert_eq!(m_b.wave, Some(MatchWave::CallgraphPropagation));

        // Callerless ICF twins are honestly reported as Ambiguous!
        let m_oa = report.match_for_old(TEXT_RVA + 0xA0).expect("orphan_a");
        let m_ob = report.match_for_old(TEXT_RVA + 0xC0).expect("orphan_b");
        assert!(matches!(
            &m_oa.status,
            RelocStatus::Ambiguous { candidates } if candidates.len() == 2
        ));
        assert!(matches!(
            &m_ob.status,
            RelocStatus::Ambiguous { candidates } if candidates.len() == 2
        ));

        // Hook portfolio reports Ambiguous for orphan_a and Safe for twin_a.
        let hook_rep = relocate_hooks(
            &old_pe,
            &old_graph,
            &old_rtti,
            &new_pe,
            &new_graph,
            &new_rtti,
            &report,
            &[
                HookSpec {
                    name: "twin_a".into(),
                    old_rva: TEXT_RVA,
                    strategy: Some(StrategyKind::InlineDetour5B),
                    expected_vtable_class: None,
                    expected_slot_index: None,
                },
                HookSpec {
                    name: "orphan_a".into(),
                    old_rva: TEXT_RVA + 0xA0,
                    strategy: Some(StrategyKind::InlineDetour5B),
                    expected_vtable_class: None,
                    expected_slot_index: None,
                },
            ],
        );
        assert_eq!(
            hook_rep.entry("twin_a").unwrap().verdict,
            HookRelocVerdict::Safe
        );
        assert!(matches!(
            hook_rep.entry("orphan_a").unwrap().verdict,
            HookRelocVerdict::Ambiguous { ref candidates } if candidates.len() == 2
        ));

        // JSON round-trip check.
        let json = report.to_json().expect("serialize RelocReport");
        let parsed = RelocReport::from_json(&json).expect("deserialize RelocReport");
        assert_eq!(report.summary, parsed.summary);
        let hjson = hook_rep.to_json().expect("serialize HookPortfolioReport");
        let hparsed = HookPortfolioReport::from_json(&hjson).expect("deserialize HookPortfolioReport");
        assert_eq!(hook_rep.summary, hparsed.summary);
    }

    /// Test Wave 3 `data_ptr_xref` table propagation resolving an ICF twin via its sibling slot
    /// in a relocated callback pointer table.
    #[test]
    fn wave3_propagates_across_data_ptr_xref_table() {
        let mut old_rdata = vec![0u8; 0x100];
        old_rdata[0..4].copy_from_slice(&[0x01, 0x00, 0x00, 0x00]);
        // Callback table at RDATA + 0x20: [anchor_fn (0x1000), icf_a (0x1020)]
        write_u64(&mut old_rdata, 0x20, TEST_IMAGE_BASE + u64::from(TEXT_RVA));
        write_u64(
            &mut old_rdata,
            0x28,
            TEST_IMAGE_BASE + u64::from(TEXT_RVA + 0x20),
        );

        let mut new_rdata = vec![0u8; 0x100];
        new_rdata[0..4].copy_from_slice(&[0x01, 0x00, 0x00, 0x00]);
        // Shifted callback table at RDATA + 0x60: [anchor_fn_new (0x1060), icf_a_new (0x1040)]
        write_u64(
            &mut new_rdata,
            0x60,
            TEST_IMAGE_BASE + u64::from(TEXT_RVA + 0x60),
        );
        write_u64(
            &mut new_rdata,
            0x68,
            TEST_IMAGE_BASE + u64::from(TEXT_RVA + 0x40),
        );

        let anchor_body: [u8; 10] = [
            0x89, 0xC8, // mov eax, ecx
            0x05, 0xEF, 0xBE, 0xAD, 0xDE, // add eax, 0xDEADBEEF
            0x83, 0xF0, 0x17, // xor eax, 0x17
        ];
        let mut anchor_fn = anchor_body.to_vec();
        anchor_fn.push(0xC3);

        let icf_body: [u8; 13] = [
            0x89, 0xC8, 0x6B, 0xC0, 0x1D, 0x01, 0xD0, 0x35, 0x21, 0x43, 0x65, 0x87, 0xC3,
        ];

        // Old: anchor at 0x1000, icf_a (in table) at 0x1020, icf_b (not in table) at 0x1040
        let mut old_text = vec![0xCCu8; 0x100];
        old_text[0x00..0x0B].copy_from_slice(&anchor_fn);
        old_text[0x20..0x2D].copy_from_slice(&icf_body);
        old_text[0x40..0x4D].copy_from_slice(&icf_body);
        let old_pdata = [
            (TEXT_RVA, TEXT_RVA + 0x0B, RDATA_RVA),
            (TEXT_RVA + 0x20, TEXT_RVA + 0x2D, RDATA_RVA),
            (TEXT_RVA + 0x40, TEXT_RVA + 0x4D, RDATA_RVA),
        ];

        // New: icf_b_new at 0x1010, icf_a_new (in table) at 0x1040, anchor_new at 0x1060
        let mut new_text = vec![0xCCu8; 0x100];
        new_text[0x10..0x1D].copy_from_slice(&icf_body);
        new_text[0x40..0x4D].copy_from_slice(&icf_body);
        new_text[0x60..0x6B].copy_from_slice(&anchor_fn);
        let new_pdata = [
            (TEXT_RVA + 0x10, TEXT_RVA + 0x1D, RDATA_RVA),
            (TEXT_RVA + 0x40, TEXT_RVA + 0x4D, RDATA_RVA),
            (TEXT_RVA + 0x60, TEXT_RVA + 0x6B, RDATA_RVA),
        ];

        let old_pe = build_synthetic_pe(
            &old_text,
            &old_rdata,
            &old_pdata,
            &[RDATA_RVA + 0x20, RDATA_RVA + 0x28],
        );
        let new_pe = build_synthetic_pe(
            &new_text,
            &new_rdata,
            &new_pdata,
            &[RDATA_RVA + 0x60, RDATA_RVA + 0x68],
        );
        let old_graph = CallGraph::build(&old_pe);
        let new_graph = CallGraph::build(&new_pe);
        let old_rtti = RttiIndex::scan(&old_pe, &old_graph);
        let new_rtti = RttiIndex::scan(&new_pe, &new_graph);

        let report = relocate_binaries(
            &old_pe,
            &old_graph,
            &old_rtti,
            &new_pe,
            &new_graph,
            &new_rtti,
            &RelocOptions::default(),
        );

        assert_eq!(report.new_rva_for(TEXT_RVA), Some(TEXT_RVA + 0x60));
        let m_tbl_icf = report
            .match_for_old(TEXT_RVA + 0x20)
            .expect("table ICF twin matched");
        assert_eq!(m_tbl_icf.new_rva, Some(TEXT_RVA + 0x40));
        assert_eq!(m_tbl_icf.wave, Some(MatchWave::CallgraphPropagation));
    }

    /// Test Wave 2 structural + IDF constant matching when register allocation shifts bytes.
    #[test]
    fn wave2_matches_register_reallocated_function_by_structural_and_idf_constants() {
        let mut rdata = vec![0u8; 0x40];
        rdata[0..4].copy_from_slice(&[0x01, 0x00, 0x00, 0x00]);

        // Old: uses ecx/eax with magic constant 0x13572468 and 0x76543210.
        // mov eax, ecx; xor eax, 0x13572468; add eax, edx; xor eax, 0x76543210; ret
        let old_fn: Vec<u8> = vec![
            0x89, 0xC8, // mov eax, ecx
            0x35, 0x68, 0x24, 0x57, 0x13, // xor eax, 0x13572468
            0x01, 0xD0, // add eax, edx
            0x35, 0x10, 0x32, 0x54, 0x76, // xor eax, 0x76543210
            0xC3, // ret
        ];

        // New: uses r8d/eax (different registers -> masked bytes differ!) with same mnemonics & constants.
        // mov r8d, ecx; xor r8d, 0x13572468; add r8d, edx; xor r8d, 0x76543210; mov eax, r8d; ret
        let new_fn: Vec<u8> = vec![
            0x41, 0x89, 0xC8, // mov r8d, ecx
            0x41, 0x81, 0xF0, 0x68, 0x24, 0x57, 0x13, // xor r8d, 0x13572468
            0x41, 0x01, 0xD0, // add r8d, edx
            0x41, 0x81, 0xF0, 0x10, 0x32, 0x54, 0x76, // xor r8d, 0x76543210
            0x44, 0x89, 0xC0, // mov eax, r8d
            0xC3, // ret
        ];

        // Add an unrelated distractor function in new build.
        let distractor: Vec<u8> = vec![
            0x89, 0xCA, 0x69, 0xD2, 0x33, 0x00, 0x00, 0x00, 0x8D, 0x42, 0x19, 0xC3,
        ];

        let mut old_text = vec![0xCCu8; 0x80];
        old_text[0..old_fn.len()].copy_from_slice(&old_fn);
        let mut new_text = vec![0xCCu8; 0x80];
        new_text[0x00..distractor.len()].copy_from_slice(&distractor);
        new_text[0x20..0x20 + new_fn.len()].copy_from_slice(&new_fn);

        let old_pe = build_synthetic_pe(
            &old_text,
            &rdata,
            &[(TEXT_RVA, TEXT_RVA + old_fn.len() as u32, RDATA_RVA)],
            &[],
        );
        let new_pe = build_synthetic_pe(
            &new_text,
            &rdata,
            &[
                (TEXT_RVA, TEXT_RVA + distractor.len() as u32, RDATA_RVA),
                (
                    TEXT_RVA + 0x20,
                    TEXT_RVA + 0x20 + new_fn.len() as u32,
                    RDATA_RVA,
                ),
            ],
            &[],
        );

        let old_graph = CallGraph::build(&old_pe);
        let new_graph = CallGraph::build(&new_pe);
        let old_rtti = RttiIndex::scan(&old_pe, &old_graph);
        let new_rtti = RttiIndex::scan(&new_pe, &new_graph);

        let report = relocate_binaries(
            &old_pe,
            &old_graph,
            &old_rtti,
            &new_pe,
            &new_graph,
            &new_rtti,
            &RelocOptions::default(),
        );

        let m = report.match_for_old(TEXT_RVA).expect("matched in wave 2");
        assert_eq!(m.new_rva, Some(TEXT_RVA + 0x20));
        assert_eq!(m.wave, Some(MatchWave::StructuralFingerprint));
        assert!(m.confidence >= 0.70, "confidence={}", m.confidence);
    }

    /// Test Wave 1 string-xref caller-dominance conflict resolution + `InlinedIntoCallers`
    /// vs. genuinely removed/deleted function (`Unmatched`, NOT falsely inlined).
    #[test]
    fn wave1_caller_dominance_separates_inlined_callee_from_deleted_function() {
        let make_rdata = || {
            let mut rdata = vec![0u8; 0x100];
            rdata[0..4].copy_from_slice(&[0x01, 0x00, 0x00, 0x00]);
            rdata[0x20..0x20 + 18].copy_from_slice(b"OUTER_CALLER_STR1\0");
            rdata[0x40..0x40 + 18].copy_from_slice(b"INLINED_CALLEE_S2\0");
            rdata[0x60..0x60 + 18].copy_from_slice(b"DELETED_FUNC_STR3\0");
            rdata
        };

        // Leaf function present in both builds (constant 0x114477AA).
        let leaf: [u8; 10] = [
            0x89, 0xC8, // mov eax, ecx
            0x05, 0xAA, 0x77, 0x44, 0x11, // add eax, 0x114477AA
            0x83, 0xF0, 0x23, // xor eax, 0x23
        ];
        let mut leaf_fn = leaf.to_vec();
        leaf_fn.push(0xC3);

        // Old binary:
        //   0x1000: leaf
        //   0x1020: callee (refs INLINED_CALLEE_S2, xor 0x336699CC, calls leaf)
        //   0x1060: outer  (refs OUTER_CALLER_STR1, calls callee)
        //   0x10A0: deleted_fn (refs DELETED_FUNC_STR3, xor 0xAABBCCDD, ret)
        let mut old_text = vec![0xCCu8; 0x140];
        old_text[0x00..leaf_fn.len()].copy_from_slice(&leaf_fn);

        let mut callee = Vec::new();
        callee.extend_from_slice(&[0x48, 0x83, 0xEC, 0x28]);
        emit_lea_rax_rip(&mut callee, TEXT_RVA + 0x20, RDATA_RVA + 0x40);
        callee.extend_from_slice(&[0x81, 0xF1, 0xCC, 0x99, 0x66, 0x33]); // xor ecx, 0x336699CC
        emit_call_rel32(&mut callee, TEXT_RVA + 0x20, TEXT_RVA);
        callee.extend_from_slice(&[0x48, 0x83, 0xC4, 0x28, 0xC3]);
        old_text[0x20..0x20 + callee.len()].copy_from_slice(&callee);

        let mut outer = Vec::new();
        outer.extend_from_slice(&[0x48, 0x83, 0xEC, 0x28]);
        emit_lea_rax_rip(&mut outer, TEXT_RVA + 0x60, RDATA_RVA + 0x20);
        emit_call_rel32(&mut outer, TEXT_RVA + 0x60, TEXT_RVA + 0x20);
        outer.extend_from_slice(&[0x48, 0x83, 0xC4, 0x28, 0xC3]);
        old_text[0x60..0x60 + outer.len()].copy_from_slice(&outer);

        let mut deleted = Vec::new();
        emit_lea_rax_rip(&mut deleted, TEXT_RVA + 0xA0, RDATA_RVA + 0x60);
        deleted.extend_from_slice(&[0x35, 0xDD, 0xCC, 0xBB, 0xAA, 0xC3]);
        old_text[0xA0..0xA0 + deleted.len()].copy_from_slice(&deleted);

        let old_pdata = [
            (TEXT_RVA, TEXT_RVA + leaf_fn.len() as u32, RDATA_RVA),
            (
                TEXT_RVA + 0x20,
                TEXT_RVA + 0x20 + callee.len() as u32,
                RDATA_RVA,
            ),
            (
                TEXT_RVA + 0x60,
                TEXT_RVA + 0x60 + outer.len() as u32,
                RDATA_RVA,
            ),
            (
                TEXT_RVA + 0xA0,
                TEXT_RVA + 0xA0 + deleted.len() as u32,
                RDATA_RVA,
            ),
        ];

        // New binary:
        //   0x1010: leaf_new
        //   0x1040: outer_new (absorbed callee: refs BOTH OUTER_CALLER_STR1 & INLINED_CALLEE_S2,
        //           contains 0x336699CC, and calls leaf_new directly!)
        //   (deleted_fn is completely absent!)
        let mut new_text = vec![0xCCu8; 0x140];
        new_text[0x10..0x10 + leaf_fn.len()].copy_from_slice(&leaf_fn);

        let mut outer_new = Vec::new();
        outer_new.extend_from_slice(&[0x48, 0x83, 0xEC, 0x28]);
        emit_lea_rax_rip(&mut outer_new, TEXT_RVA + 0x40, RDATA_RVA + 0x20);
        emit_lea_rax_rip(&mut outer_new, TEXT_RVA + 0x40, RDATA_RVA + 0x40);
        outer_new.extend_from_slice(&[0x81, 0xF1, 0xCC, 0x99, 0x66, 0x33]);
        emit_call_rel32(&mut outer_new, TEXT_RVA + 0x40, TEXT_RVA + 0x10);
        outer_new.extend_from_slice(&[0x48, 0x83, 0xC4, 0x28, 0xC3]);
        new_text[0x40..0x40 + outer_new.len()].copy_from_slice(&outer_new);

        let new_pdata = [
            (
                TEXT_RVA + 0x10,
                TEXT_RVA + 0x10 + leaf_fn.len() as u32,
                RDATA_RVA,
            ),
            (
                TEXT_RVA + 0x40,
                TEXT_RVA + 0x40 + outer_new.len() as u32,
                RDATA_RVA,
            ),
        ];

        let old_pe = build_synthetic_pe(&old_text, &make_rdata(), &old_pdata, &[]);
        let new_pe = build_synthetic_pe(&new_text, &make_rdata(), &new_pdata, &[]);
        let old_graph = CallGraph::build(&old_pe);
        let new_graph = CallGraph::build(&new_pe);
        let old_rtti = RttiIndex::scan(&old_pe, &old_graph);
        let new_rtti = RttiIndex::scan(&new_pe, &new_graph);

        let report = relocate_binaries(
            &old_pe,
            &old_graph,
            &old_rtti,
            &new_pe,
            &new_graph,
            &new_rtti,
            &RelocOptions::default(),
        );

        // `outer` dominates `callee` in string-conflict resolution -> matches `outer_new`.
        assert_eq!(report.new_rva_for(TEXT_RVA + 0x60), Some(TEXT_RVA + 0x40));
        // `callee` is detected as `InlinedIntoCallers { callers_in_new: [outer_new] }`.
        assert_eq!(
            report.match_for_old(TEXT_RVA + 0x20).unwrap().status,
            RelocStatus::InlinedIntoCallers {
                callers_in_new: vec![TEXT_RVA + 0x40]
            }
        );
        // `deleted_fn` is cleanly `Unmatched` (not falsely inlined).
        assert_eq!(
            report.match_for_old(TEXT_RVA + 0xA0).unwrap().status,
            RelocStatus::Unmatched
        );

        // Hook portfolio reports `Unmatched` on `deleted_fn` and non-existent RVA `0xDEAD`.
        let hooks = relocate_hooks(
            &old_pe,
            &old_graph,
            &old_rtti,
            &new_pe,
            &new_graph,
            &new_rtti,
            &report,
            &[
                HookSpec {
                    name: "deleted_fn".into(),
                    old_rva: TEXT_RVA + 0xA0,
                    strategy: None,
                    expected_vtable_class: None,
                    expected_slot_index: None,
                },
                HookSpec {
                    name: "missing_rva".into(),
                    old_rva: 0xDEAD,
                    strategy: None,
                    expected_vtable_class: None,
                    expected_slot_index: None,
                },
            ],
        );
        assert_eq!(
            hooks.entry("deleted_fn").unwrap().verdict,
            HookRelocVerdict::Unmatched
        );
        assert_eq!(
            hooks.entry("missing_rva").unwrap().verdict,
            HookRelocVerdict::Unmatched
        );
    }

    /// Test `RelocOptions` symbol hints disambiguating callerless ICF twins while `use_export_names == false`.
    #[test]
    fn symbol_hints_disambiguate_callerless_icf_without_exports() {
        let mut rdata = vec![0u8; 0x40];
        rdata[0..4].copy_from_slice(&[0x01, 0x00, 0x00, 0x00]);
        let icf: [u8; 13] = [
            0x89, 0xC8, 0x6B, 0xC0, 0x29, 0x01, 0xD0, 0x35, 0x44, 0x33, 0x22, 0x11, 0xC3,
        ];

        let mut text = vec![0xCCu8; 0x60];
        text[0x00..0x0D].copy_from_slice(&icf);
        text[0x20..0x2D].copy_from_slice(&icf);
        let pdata = [
            (TEXT_RVA, TEXT_RVA + 0x0D, RDATA_RVA),
            (TEXT_RVA + 0x20, TEXT_RVA + 0x2D, RDATA_RVA),
        ];

        let old_pe = build_synthetic_pe(&text, &rdata, &pdata, &[]);
        let new_pe = build_synthetic_pe(&text, &rdata, &pdata, &[]);
        let old_graph = CallGraph::build(&old_pe);
        let new_graph = CallGraph::build(&new_pe);
        let old_rtti = RttiIndex::scan(&old_pe, &old_graph);
        let new_rtti = RttiIndex::scan(&new_pe, &new_graph);

        let mut opts = RelocOptions::default();
        // Deliberately cross-map old 0x1000 -> new 0x1020 and old 0x1020 -> new 0x1000 via hints.
        opts.old_symbol_hints.insert(TEXT_RVA, "alpha_icf".into());
        opts.old_symbol_hints
            .insert(TEXT_RVA + 0x20, "beta_icf".into());
        opts.new_symbol_hints
            .insert(TEXT_RVA + 0x20, "alpha_icf".into());
        opts.new_symbol_hints.insert(TEXT_RVA, "beta_icf".into());

        let report = relocate_binaries(
            &old_pe,
            &old_graph,
            &old_rtti,
            &new_pe,
            &new_graph,
            &new_rtti,
            &opts,
        );
        assert_eq!(report.new_rva_for(TEXT_RVA), Some(TEXT_RVA + 0x20));
        assert_eq!(report.new_rva_for(TEXT_RVA + 0x20), Some(TEXT_RVA));
        assert_eq!(
            report.match_for_old(TEXT_RVA).unwrap().status,
            RelocStatus::Matched {
                new_rva: TEXT_RVA + 0x20,
                wave: MatchWave::ExactAnchor,
                anchor: Some(AnchorKind::SymbolHint),
            }
        );
    }

    /// Test `vtable::align_all_vtables` handling `Removed` slots, downward `SlotShifted` (-1),
    /// `TargetChanged` slots, and secondary vtable `subobject_offset` shifts (`16 -> 24`).
    #[test]
    fn vtable_diff_handles_removed_target_changed_and_subobject_offset_shift() {
        use rtti::{ClassInfo, VtableInfo, VtableSlot};

        let mut rdata = vec![0u8; 0x40];
        rdata[0..4].copy_from_slice(&[0x01, 0x00, 0x00, 0x00]);

        // Four distinct leaf methods: m0 (0x11111111), m1 (0x22222222), m2 (0x33333333), m3 (0x44444444)
        // Plus replacement m1_new (0x99887766) with different structure & constant.
        let make_fn = |c: u32| -> [u8; 10] {
            let b = c.to_le_bytes();
            [0x89, 0xC8, 0x35, b[0], b[1], b[2], b[3], 0x83, 0xC0, 0x19]
        };
        let mut old_text = vec![0xCCu8; 0x100];
        let mut new_text = vec![0xCCu8; 0x100];
        for (idx, c) in [0x1111_1111u32, 0x2222_2222, 0x3333_3333, 0x4444_4444]
            .into_iter()
            .enumerate()
        {
            let off = idx * 0x20;
            old_text[off..off + 10].copy_from_slice(&make_fn(c));
            old_text[off + 10] = 0xC3;
        }
        // In new binary: m0 at 0x00, m1_replaced at 0x20 (completely different insns + constant),
        // m3 at 0x40 (m2 was REMOVED so m3 shifts 3 -> 2!).
        new_text[0x00..0x0A].copy_from_slice(&make_fn(0x1111_1111));
        new_text[0x0A] = 0xC3;
        // m1_replaced: `imul eax, ecx, 0x77; sub eax, edx; add eax, 0x55AA66BB; ret`
        let m1_rep: [u8; 13] = [
            0x6B, 0xC1, 0x77, 0x29, 0xD0, 0x05, 0xBB, 0x66, 0xAA, 0x55, 0x83, 0xF0, 0x31,
        ];
        new_text[0x20..0x2D].copy_from_slice(&m1_rep);
        new_text[0x2D] = 0xC3;
        new_text[0x40..0x4A].copy_from_slice(&make_fn(0x4444_4444));
        new_text[0x4A] = 0xC3;

        let old_pe = build_synthetic_pe(
            &old_text,
            &rdata,
            &[
                (TEXT_RVA, TEXT_RVA + 11, RDATA_RVA),
                (TEXT_RVA + 0x20, TEXT_RVA + 0x20 + 11, RDATA_RVA),
                (TEXT_RVA + 0x40, TEXT_RVA + 0x40 + 11, RDATA_RVA),
                (TEXT_RVA + 0x60, TEXT_RVA + 0x60 + 11, RDATA_RVA),
            ],
            &[],
        );
        let new_pe = build_synthetic_pe(
            &new_text,
            &rdata,
            &[
                (TEXT_RVA, TEXT_RVA + 11, RDATA_RVA),
                (TEXT_RVA + 0x20, TEXT_RVA + 0x20 + 14, RDATA_RVA),
                (TEXT_RVA + 0x40, TEXT_RVA + 0x40 + 11, RDATA_RVA),
            ],
            &[],
        );
        let old_graph = CallGraph::build(&old_pe);
        let new_graph = CallGraph::build(&new_pe);

        let slot = |index: usize, rva: u32| VtableSlot {
            index,
            byte_offset: (index * 8) as u32,
            func_rva: rva,
            is_pure_stub: false,
            adjustor_delta: None,
            resolved_target_rva: rva,
        };

        // Construct synthetic RttiIndex via JSON deserialization so internal indices initialize cleanly.
        let make_rtti = |primary_slots: Vec<VtableSlot>, sec_offset: u32| -> RttiIndex {
            let primary = VtableInfo {
                class_name: "Widget".into(),
                mangled_class_name: ".?AVWidget@@".into(),
                vtable_rva: 0x2000,
                col_rva: 0x2100,
                subobject_offset: 0,
                cd_offset: 0,
                is_primary: true,
                base_subobject: None,
                slots: primary_slots,
            };
            let secondary = VtableInfo {
                class_name: "Widget".into(),
                mangled_class_name: ".?AVWidget@@".into(),
                vtable_rva: 0x2200,
                col_rva: 0x2300,
                subobject_offset: sec_offset,
                cd_offset: 0,
                is_primary: false,
                base_subobject: Some("Mixin".into()),
                slots: vec![slot(0, TEXT_RVA)],
            };
            let cls = ClassInfo {
                mangled_name: ".?AVWidget@@".into(),
                demangled_name: "Widget".into(),
                type_descriptor_rva: 0x2400,
                hierarchy_rva: 0x2500,
                attributes: 1,
                bases: Vec::new(),
                direct_bases: Vec::new(),
                derived_classes: Vec::new(),
                vtables: vec![primary.clone(), secondary.clone()],
                ctors: Vec::new(),
                dtors: Vec::new(),
            };
            let raw = serde_json::json!({
                "classes": [cls],
                "vtables": [primary, secondary],
                "vcall_resolutions": []
            });
            RttiIndex::from_json(&raw.to_string()).expect("deserialize synthetic RttiIndex")
        };

        let old_rtti = make_rtti(
            vec![
                slot(0, TEXT_RVA),
                slot(1, TEXT_RVA + 0x20),
                slot(2, TEXT_RVA + 0x40),
                slot(3, TEXT_RVA + 0x60),
            ],
            16,
        );
        let new_rtti = make_rtti(
            vec![
                slot(0, TEXT_RVA),
                slot(1, TEXT_RVA + 0x20),
                slot(2, TEXT_RVA + 0x40),
            ],
            24,
        );

        let report = relocate_binaries(
            &old_pe,
            &old_graph,
            &old_rtti,
            &new_pe,
            &new_graph,
            &new_rtti,
            &RelocOptions::default(),
        );

        let vd_primary = report.vtable_diff("Widget", 0).expect("primary Widget diff");
        assert_eq!(vd_primary.old_slot_count, 4);
        assert_eq!(vd_primary.new_slot_count, 3);
        assert_eq!(
            vd_primary.slot_for_old(0).unwrap().status,
            VtableSlotStatus::Unchanged
        );
        assert_eq!(
            vd_primary.slot_for_old(3).unwrap().status,
            VtableSlotStatus::SlotShifted {
                old_index: 3,
                new_index: 2,
            }
        );
        // Between anchors (0->0) and (3->2), old slots {1, 2} vs new slot {1} yield 1 TargetChanged + 1 Removed!
        let tc_count = vd_primary
            .slots
            .iter()
            .filter(|s| s.status == VtableSlotStatus::TargetChanged)
            .count();
        let rem_count = vd_primary
            .slots
            .iter()
            .filter(|s| s.status == VtableSlotStatus::Removed)
            .count();
        assert_eq!(tc_count, 1);
        assert_eq!(rem_count, 1);

        // Secondary vtable matched across `subobject_offset` shift `16 -> 24` via `base_subobject == "Mixin"`!
        let vd_sec = report
            .vtable_diff("Widget", 16)
            .expect("secondary Widget diff");
        assert_eq!(vd_sec.new_subobject_offset, 24);
        assert!(vd_sec.has_changes());

        // Hook targeting the removed slot reports `UnsafeOnNewBuild` (or `Unmatched` if function itself removed).
        let removed_old_rva = vd_primary
            .slots
            .iter()
            .find(|s| s.status == VtableSlotStatus::Removed)
            .unwrap()
            .old_func_rva
            .unwrap();
        // Force a matched report entry for the removed slot's function to specifically test `UnsafeOnNewBuild` on removed vtable slot.
        let mut fake_report = report.clone();
        if let Some(m) = fake_report
            .matches
            .iter_mut()
            .find(|m| m.old_rva == removed_old_rva)
        {
            m.new_rva = Some(TEXT_RVA);
            m.status = RelocStatus::Matched {
                new_rva: TEXT_RVA,
                wave: MatchWave::ExactAnchor,
                anchor: None,
            };
        }
        let hrep = relocate_hooks(
            &old_pe,
            &old_graph,
            &old_rtti,
            &new_pe,
            &new_graph,
            &new_rtti,
            &fake_report,
            &[HookSpec {
                name: "removed_vslot".into(),
                old_rva: removed_old_rva,
                strategy: Some(StrategyKind::VtableSwap),
                expected_vtable_class: Some("Widget".into()),
                expected_slot_index: vd_primary
                    .slots
                    .iter()
                    .find(|s| s.status == VtableSlotStatus::Removed)
                    .unwrap()
                    .old_index,
            }],
        );
        assert!(matches!(
            hrep.entry("removed_vslot").unwrap().verdict,
            HookRelocVerdict::UnsafeOnNewBuild { ref reason } if reason.contains("removed")
        ));
    }

    #[test]
    fn code_changed_flag_marks_modified_matched_function() {
        let mut rdata = vec![0u8; 0x100];
        rdata[0..4].copy_from_slice(&[0x01, 0x00, 0x00, 0x00]);
        rdata[0x20..0x20 + 11].copy_from_slice(b"ANCHOR_ONE\0");
        rdata[0x40..0x40 + 11].copy_from_slice(b"ANCHOR_TWO\0");

        let make_pe = |fn1_imm: u32| {
            let mut text = vec![0xCCu8; 0x80];
            let mut f0 = Vec::new();
            emit_lea_rax_rip(&mut f0, TEXT_RVA, RDATA_RVA + 0x20);
            f0.extend_from_slice(&[0xB8]);
            f0.extend_from_slice(&0x1111_1111u32.to_le_bytes());
            f0.push(0xC3);
            text[0x00..f0.len()].copy_from_slice(&f0);

            let mut f1 = Vec::new();
            emit_lea_rax_rip(&mut f1, TEXT_RVA + 0x40, RDATA_RVA + 0x40);
            f1.extend_from_slice(&[0xB8]);
            f1.extend_from_slice(&fn1_imm.to_le_bytes());
            f1.push(0xC3);
            text[0x40..0x40 + f1.len()].copy_from_slice(&f1);

            let pdata = [
                (TEXT_RVA, TEXT_RVA + f0.len() as u32, RDATA_RVA),
                (TEXT_RVA + 0x40, TEXT_RVA + 0x40 + f1.len() as u32, RDATA_RVA),
            ];
            build_synthetic_pe(&text, &rdata, &pdata, &[])
        };

        let old_pe = make_pe(0x2222_2222);
        let new_pe = make_pe(0x2222_2223);
        let old_g = CallGraph::build(&old_pe);
        let new_g = CallGraph::build(&new_pe);
        let old_r = RttiIndex::scan(&old_pe, &old_g);
        let new_r = RttiIndex::scan(&new_pe, &new_g);
        let rep = relocate_binaries(&old_pe, &old_g, &old_r, &new_pe, &new_g, &new_r, &RelocOptions::default());

        assert_eq!(rep.summary.matched_count, 2);
        assert_eq!(rep.summary.code_changed_count, 1);
        assert!(!rep.match_for_old(TEXT_RVA).unwrap().code_changed);
        assert!(rep.match_for_old(TEXT_RVA + 0x40).unwrap().code_changed);
        assert_eq!(rep.code_changed_matches().len(), 1);
    }

    #[test]
    fn bracketed_exact_tiebreaker_resolves_separated_twins_keeps_adjacent_ambiguous() {
        let mut rdata = vec![0u8; 0x120];
        rdata[0..4].copy_from_slice(&[0x01, 0x00, 0x00, 0x00]);
        for (i, s) in [b"BRK_ZERO\0", b"BRK_ONE_\0", b"BRK_TWO_\0", b"BRK_THRE\0"]
            .iter()
            .enumerate()
        {
            let off = 0x20 + i * 0x20;
            rdata[off..off + s.len()].copy_from_slice(*s);
        }

        let sep_twin: [u8; 13] = [
            0x89, 0xC8, 0x6B, 0xC0, 0x29, 0x01, 0xD0, 0x35, 0x44, 0x33, 0x22, 0x11, 0xC3,
        ];
        let adj_twin: [u8; 13] = [
            0x89, 0xC8, 0x6B, 0xC0, 0x31, 0x01, 0xD0, 0x35, 0x88, 0x77, 0x66, 0x55, 0xC3,
        ];

        let make_pe = |shift: u32| {
            let mut text = vec![0xCCu8; 0x160];
            let mut pdata = Vec::new();
            let place_anchor = |text: &mut [u8], pdata: &mut Vec<(u32, u32, u32)>, off: u32, str_off: u32| {
                let mut code = Vec::new();
                emit_lea_rax_rip(&mut code, TEXT_RVA + shift + off, RDATA_RVA + str_off);
                code.push(0xC3);
                let start = (shift + off) as usize;
                text[start..start + code.len()].copy_from_slice(&code);
                pdata.push((
                    TEXT_RVA + shift + off,
                    TEXT_RVA + shift + off + code.len() as u32,
                    RDATA_RVA,
                ));
            };
            let place_raw = |text: &mut [u8], pdata: &mut Vec<(u32, u32, u32)>, off: u32, body: &[u8]| {
                let start = (shift + off) as usize;
                text[start..start + body.len()].copy_from_slice(body);
                pdata.push((
                    TEXT_RVA + shift + off,
                    TEXT_RVA + shift + off + body.len() as u32,
                    RDATA_RVA,
                ));
            };

            place_anchor(&mut text, &mut pdata, 0x00, 0x20);
            place_raw(&mut text, &mut pdata, 0x20, &sep_twin);
            place_anchor(&mut text, &mut pdata, 0x40, 0x40);
            place_raw(&mut text, &mut pdata, 0x60, &sep_twin);
            place_anchor(&mut text, &mut pdata, 0x80, 0x60);
            place_raw(&mut text, &mut pdata, 0xA0, &adj_twin);
            place_raw(&mut text, &mut pdata, 0xC0, &adj_twin);
            place_anchor(&mut text, &mut pdata, 0xE0, 0x80);

            build_synthetic_pe(&text, &rdata, &pdata, &[])
        };

        let old_pe = make_pe(0x00);
        let new_pe = make_pe(0x20);
        let old_g = CallGraph::build(&old_pe);
        let new_g = CallGraph::build(&new_pe);
        let old_r = RttiIndex::scan(&old_pe, &old_g);
        let new_r = RttiIndex::scan(&new_pe, &new_g);
        let rep = relocate_binaries(&old_pe, &old_g, &old_r, &new_pe, &new_g, &new_r, &RelocOptions::default());

        assert_eq!(rep.new_rva_for(TEXT_RVA + 0x20), Some(TEXT_RVA + 0x40));
        assert_eq!(rep.new_rva_for(TEXT_RVA + 0x60), Some(TEXT_RVA + 0x80));
        assert!(matches!(
            rep.match_for_old(TEXT_RVA + 0xA0).unwrap().status,
            RelocStatus::Ambiguous { .. }
        ));
        assert!(matches!(
            rep.match_for_old(TEXT_RVA + 0xC0).unwrap().status,
            RelocStatus::Ambiguous { .. }
        ));
    }

    #[test]
    fn strong_standalone_candidate_prevents_false_inlined_flag() {
        let mut rdata = vec![0u8; 0x100];
        rdata[0..4].copy_from_slice(&[0x01, 0x00, 0x00, 0x00]);
        rdata[0x20..0x20 + 14].copy_from_slice(b"INLINE_CALLER\0");
        rdata[0x40..0x40 + 11].copy_from_slice(b"CALLEE_STR\0");

        // OLD: caller at 0x1000 calls callee at 0x1040 (which refs CALLEE_STR).
        let mut old_text = vec![0xCCu8; 0x100];
        let mut old_callee = Vec::new();
        emit_lea_rax_rip(&mut old_callee, TEXT_RVA + 0x40, RDATA_RVA + 0x40);
        old_callee.extend_from_slice(&[0xB8, 0x44, 0x44, 0x33, 0x33, 0xC3]);
        old_text[0x40..0x40 + old_callee.len()].copy_from_slice(&old_callee);

        let mut old_caller = Vec::new();
        old_caller.extend_from_slice(&[0x48, 0x83, 0xEC, 0x28]);
        emit_lea_rax_rip(&mut old_caller, TEXT_RVA, RDATA_RVA + 0x20);
        emit_call_rel32(&mut old_caller, TEXT_RVA, TEXT_RVA + 0x40);
        old_caller.extend_from_slice(&[0x48, 0x83, 0xC4, 0x28, 0xC3]);
        old_text[0x00..old_caller.len()].copy_from_slice(&old_caller);

        let old_pdata = [
            (TEXT_RVA, TEXT_RVA + old_caller.len() as u32, RDATA_RVA),
            (TEXT_RVA + 0x40, TEXT_RVA + 0x40 + old_callee.len() as u32, RDATA_RVA),
        ];

        // NEW: caller absorbs CALLEE_STR and grows, while TWO identical standalone copies of
        // callee still exist (so old callee is an unmatched strong tie >= 0.85, NOT inlined).
        let mut new_text = vec![0xCCu8; 0x120];
        let mut new_caller = Vec::new();
        new_caller.extend_from_slice(&[0x48, 0x83, 0xEC, 0x28]);
        emit_lea_rax_rip(&mut new_caller, TEXT_RVA, RDATA_RVA + 0x20);
        emit_lea_rax_rip(&mut new_caller, TEXT_RVA, RDATA_RVA + 0x40);
        new_caller.extend_from_slice(&[0xB8, 0x44, 0x44, 0x33, 0x33, 0x48, 0x83, 0xC4, 0x28, 0xC3]);
        new_text[0x00..new_caller.len()].copy_from_slice(&new_caller);

        let mut nc1 = Vec::new();
        emit_lea_rax_rip(&mut nc1, TEXT_RVA + 0x60, RDATA_RVA + 0x40);
        nc1.extend_from_slice(&[0xB8, 0x44, 0x44, 0x33, 0x33, 0xC3]);
        new_text[0x60..0x60 + nc1.len()].copy_from_slice(&nc1);

        let mut nc2 = Vec::new();
        emit_lea_rax_rip(&mut nc2, TEXT_RVA + 0xA0, RDATA_RVA + 0x40);
        nc2.extend_from_slice(&[0xB8, 0x44, 0x44, 0x33, 0x33, 0xC3]);
        new_text[0xA0..0xA0 + nc2.len()].copy_from_slice(&nc2);

        let new_pdata = [
            (TEXT_RVA, TEXT_RVA + new_caller.len() as u32, RDATA_RVA),
            (TEXT_RVA + 0x60, TEXT_RVA + 0x60 + nc1.len() as u32, RDATA_RVA),
            (TEXT_RVA + 0xA0, TEXT_RVA + 0xA0 + nc2.len() as u32, RDATA_RVA),
        ];

        let old_pe = build_synthetic_pe(&old_text, &rdata, &old_pdata, &[]);
        let new_pe = build_synthetic_pe(&new_text, &rdata, &new_pdata, &[]);
        let old_g = CallGraph::build(&old_pe);
        let new_g = CallGraph::build(&new_pe);
        let old_r = RttiIndex::scan(&old_pe, &old_g);
        let new_r = RttiIndex::scan(&new_pe, &new_g);
        let rep = relocate_binaries(&old_pe, &old_g, &old_r, &new_pe, &new_g, &new_r, &RelocOptions::default());

        assert_eq!(rep.new_rva_for(TEXT_RVA), Some(TEXT_RVA));
        let callee_m = rep.match_for_old(TEXT_RVA + 0x40).unwrap();
        assert!(
            !matches!(callee_m.status, RelocStatus::InlinedIntoCallers { .. }),
            "callee with strong standalone copies must not be flagged InlinedIntoCallers: {callee_m:?}"
        );
        assert!(matches!(callee_m.status, RelocStatus::Ambiguous { .. }));
    }

    #[test]
    fn shape_hash_ignores_small_negative_constants_and_keeps_large_immediates() {
        let mut rdata = vec![0u8; 0x40];
        rdata[0..4].copy_from_slice(&[0x01, 0x00, 0x00, 0x00]);

        let mut text = vec![0xCCu8; 0x100];
        let mut pdata = Vec::new();
        let mut add_fn = |off: u32, code: &[u8]| {
            let start = off as usize;
            text[start..start + code.len()].copy_from_slice(code);
            pdata.push((TEXT_RVA + off, TEXT_RVA + off + code.len() as u32, RDATA_RVA));
        };

        // Shared tail-call target at 0xC0: `ret`.
        add_fn(0xC0, &[0xC3]);

        // Sign-extended Immediate8to64: `add rcx, -0x18; jmp 0x10C0` vs `add rcx, -0x20; jmp 0x10C0`.
        let mut f_add18 = vec![0x48, 0x83, 0xC1, 0xE8];
        let disp1 = ((TEXT_RVA + 0xC0) as i64 - (TEXT_RVA + 4 + 5) as i64) as i32;
        f_add18.push(0xE9);
        f_add18.extend_from_slice(&disp1.to_le_bytes());
        add_fn(0x00, &f_add18);

        let mut f_add20 = vec![0x48, 0x83, 0xC1, 0xE0];
        let disp2 = ((TEXT_RVA + 0xC0) as i64 - (TEXT_RVA + 0x20 + 4 + 5) as i64) as i32;
        f_add20.push(0xE9);
        f_add20.extend_from_slice(&disp2.to_le_bytes());
        add_fn(0x20, &f_add20);

        // 32-bit negative Immediate32: `mov eax, -0x18; ret` vs `mov eax, -0x20; ret`.
        add_fn(0x40, &[0xB8, 0xE8, 0xFF, 0xFF, 0xFF, 0xC3]);
        add_fn(0x60, &[0xB8, 0xE0, 0xFF, 0xFF, 0xFF, 0xC3]);

        // Large 32-bit Immediate32: `mov eax, 0x12345678; ret` vs `mov eax, 0x87654321; ret`.
        add_fn(0x80, &[0xB8, 0x78, 0x56, 0x34, 0x12, 0xC3]);
        add_fn(0xA0, &[0xB8, 0x21, 0x43, 0x65, 0x87, 0xC3]);

        let pe = build_synthetic_pe(&text, &rdata, &pdata, &[]);
        let graph = CallGraph::build(&pe);
        let feats = features::BinaryFeatures::extract_checked(&pe, &graph, 64, None)
            .expect("feature extraction");

        assert_eq!(
            feats.get(TEXT_RVA).unwrap().shape_hash,
            feats.get(TEXT_RVA + 0x20).unwrap().shape_hash,
            "add rcx, -0x18 and add rcx, -0x20 must share shape_hash"
        );
        assert_eq!(
            feats.get(TEXT_RVA + 0x40).unwrap().shape_hash,
            feats.get(TEXT_RVA + 0x60).unwrap().shape_hash,
            "mov eax, -0x18 and mov eax, -0x20 must share shape_hash"
        );
        assert_ne!(
            feats.get(TEXT_RVA + 0x80).unwrap().shape_hash,
            feats.get(TEXT_RVA + 0xA0).unwrap().shape_hash,
            "large constants 0x12345678 and 0x87654321 must yield distinct shape_hash values"
        );
    }
}

