//! Win64 hook-site safety, prologue & stolen-byte detour analyzer, `.xdata` unwind
//! integrity verifier, Win64 ABI / LTCG register liveness auditor, auto hook-strategy
//! ranker, and verified-unique masked byte signature emitter for `callscope`.

pub mod detour;
pub mod signature;
pub mod strategy;

pub use detour::{
    audit_detour, audit_entry_liveness, check_cave_feasibility, check_hotpatch_padding,
    BranchHazard, CaveFeasibility, CaveMatch, ControlFlowHazard, ControlFlowHazardKind,
    DetourAudit, DetourKind, HotpatchPadding, LivenessAudit, RelocComplexity, RelocKind,
    RelocPatch, StolenInsn, UnwindAudit, UnwindOverlap, Verdict, DEFAULT_MIN_CAVE_BYTES,
};
pub use signature::{
    generate_signature, generate_signature_with_rtti, parse_pattern, scan_parsed_pattern,
    scan_pattern, AnchorKind, AnchorSuggestion, ParsedPattern, PatternError, SignatureOptions,
    SignatureResult,
};
pub use strategy::{
    audit_callsite, audit_function, audit_function_with_options, CallsiteAuditReport, CallsiteKind,
    CallsiteTarget, HookAuditReport, IatHookTarget, StrategyAssessment, StrategyKind,
    StrategyTargets, VtableHookTarget,
};

#[cfg(test)]
mod tests {
    use super::*;
    use graph::CallGraph;
    use pe64::{
        Pe64, DOS_MAGIC, IMAGE_DIRECTORY_ENTRY_BASERELOC, IMAGE_DIRECTORY_ENTRY_EXCEPTION,
        IMAGE_DIRECTORY_ENTRY_IMPORT, IMAGE_FILE_MACHINE_AMD64, IMAGE_REL_BASED_DIR64,
        IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_MEM_EXECUTE,
        IMAGE_SCN_MEM_READ, PE32PLUS_MAGIC, PE_SIGNATURE,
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
        import_dir: Option<(u32, u32)>,
    ) -> Pe64 {
        let mut pdata = Vec::new();
        for &(b, e, u) in pdata_entries {
            pdata.extend_from_slice(&b.to_le_bytes());
            pdata.extend_from_slice(&e.to_le_bytes());
            pdata.extend_from_slice(&u.to_le_bytes());
        }

        // Build base relocation blocks (one block per 4 KiB page).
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

        // File layout: headers 0x200, .text 0x400..0xC00, .rdata 0xC00..0x1400,
        // .pdata 0x1400..0x1600, .reloc 0x1600..0x1800.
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

        // DOS header
        write_u16(&mut img, 0, DOS_MAGIC);
        let pe_off = 0x80usize;
        write_u32(&mut img, 0x3C, pe_off as u32);
        write_u32(&mut img, pe_off, PE_SIGNATURE);

        // COFF header
        let coff = pe_off + 4;
        write_u16(&mut img, coff, IMAGE_FILE_MACHINE_AMD64);
        write_u16(&mut img, coff + 2, 4); // 4 sections
        let opt_size = 240u16; // 112 + 16*8
        write_u16(&mut img, coff + 16, opt_size);
        write_u16(&mut img, coff + 18, 0x2022); // EXECUTABLE | DLL

        // Optional header (PE32+)
        let opt = pe_off + 24;
        write_u16(&mut img, opt, PE32PLUS_MAGIC);
        write_u32(&mut img, opt + 16, TEXT_RVA); // entry_point_rva
        write_u64(&mut img, opt + 24, TEST_IMAGE_BASE);
        write_u32(&mut img, opt + 56, 0x5000); // size_of_image
        write_u32(&mut img, opt + 60, 0x200); // size_of_headers
        write_u32(&mut img, opt + 108, 16); // NumberOfRvaAndSizes

        let dd_base = opt + 112;
        if let Some((imp_rva, imp_sz)) = import_dir {
            write_u32(&mut img, dd_base + IMAGE_DIRECTORY_ENTRY_IMPORT * 8, imp_rva);
            write_u32(&mut img, dd_base + IMAGE_DIRECTORY_ENTRY_IMPORT * 8 + 4, imp_sz);
        }
        if !pdata.is_empty() {
            write_u32(&mut img, dd_base + IMAGE_DIRECTORY_ENTRY_EXCEPTION * 8, PDATA_RVA);
            write_u32(
                &mut img,
                dd_base + IMAGE_DIRECTORY_ENTRY_EXCEPTION * 8 + 4,
                pdata.len() as u32,
            );
        }
        if !reloc_bytes.is_empty() {
            write_u32(&mut img, dd_base + IMAGE_DIRECTORY_ENTRY_BASERELOC * 8, RELOC_RVA);
            write_u32(
                &mut img,
                dd_base + IMAGE_DIRECTORY_ENTRY_BASERELOC * 8 + 4,
                reloc_bytes.len() as u32,
            );
        }

        // Section headers
        let secs_base = opt + opt_size as usize;
        let write_sec = |buf: &mut [u8],
                         idx: usize,
                         name: &[u8],
                         vsize: u32,
                         va: u32,
                         rsize: u32,
                         rptr: u32,
                         chars: u32| {
            let s = secs_base + idx * 40;
            buf[s..s + name.len()].copy_from_slice(name);
            write_u32(buf, s + 8, vsize);
            write_u32(buf, s + 12, va);
            write_u32(buf, s + 16, rsize);
            write_u32(buf, s + 20, rptr);
            write_u32(buf, s + 36, chars);
        };

        write_sec(
            &mut img,
            0,
            b".text",
            (text.len() as u32).max(16),
            TEXT_RVA,
            text_raw_sz,
            text_raw_ptr,
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
        );
        write_sec(
            &mut img,
            1,
            b".rdata",
            (rdata.len() as u32).max(16),
            RDATA_RVA,
            rdata_raw_sz,
            rdata_raw_ptr,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        );
        write_sec(
            &mut img,
            2,
            b".pdata",
            (pdata.len() as u32).max(12),
            PDATA_RVA,
            pdata_raw_sz,
            pdata_raw_ptr,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        );
        write_sec(
            &mut img,
            3,
            b".reloc",
            (reloc_bytes.len() as u32).max(8),
            RELOC_RVA,
            reloc_raw_sz,
            reloc_raw_ptr,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        );

        Pe64::from_bytes(img).expect("build synthetic Pe64")
    }

    #[test]
    fn ltcg_register_liveness_and_dummy_push_rax() {
        let mut text = vec![0xCCu8; 0x100];
        // Func 1 @ +0x00 (20B): standard Win64 prologue with callee-saved rbx + zeroing xor eax, eax
        //   push rbx (53)
        //   sub rsp, 0x20 (48 83 EC 20)
        //   xor eax, eax (31 C0)
        //   mov rbx, rcx (48 89 CB)
        //   add eax, edx (01 D0)
        //   add rsp, 0x20 (48 83 C4 20)
        //   pop rbx (5B)
        //   ret (C3)
        let f_std: &[u8] = &[
            0x53, 0x48, 0x83, 0xEC, 0x20, 0x31, 0xC0, 0x48, 0x89, 0xCB, 0x01, 0xD0, 0x48, 0x83,
            0xC4, 0x20, 0x5B, 0xC3,
        ];
        text[0x00..f_std.len()].copy_from_slice(f_std);

        // Func 2 @ +0x30 (11B): custom LTCG ABI reading r10, r11, and unsaved rbx before write!
        //   mov eax, r10d (44 89 D0)
        //   add eax, r11d (44 01 D8)
        //   add eax, ebx  (01 D8)
        //   add eax, ecx  (01 C8)
        //   ret           (C3)
        let f_ltcg: &[u8] = &[0x44, 0x89, 0xD0, 0x44, 0x01, 0xD8, 0x01, 0xD8, 0x01, 0xC8, 0xC3];
        text[0x30..0x30 + f_ltcg.len()].copy_from_slice(f_ltcg);

        // Func 3 @ +0x60 (7B): LLVM/MSVC stack-alignment dummy `push rax` + `mov eax, [rcx+8]; pop rcx; ret`
        let f_dummy: &[u8] = &[0x50, 0x8B, 0x41, 0x08, 0x59, 0xC3];
        text[0x60..0x60 + f_dummy.len()].copy_from_slice(f_dummy);

        // Minimal .xdata in .rdata
        let mut rdata = vec![0u8; 0x40];
        // Unwind @ RDATA_RVA+0x00: PrologSize=5 (push rbx + sub rsp, 0x20)
        rdata[0x00..0x08].copy_from_slice(&[0x01, 0x05, 0x02, 0x00, 0x05, 0x32, 0x01, 0x30]);
        // Unwind @ RDATA_RVA+0x10: leaf (PrologSize=0)
        rdata[0x10..0x14].copy_from_slice(&[0x01, 0x00, 0x00, 0x00]);
        // Unwind @ RDATA_RVA+0x20: PrologSize=1, UWOP_ALLOC_SMALL(8) at code_offset=1 (`push rax`)
        rdata[0x20..0x28].copy_from_slice(&[0x01, 0x01, 0x01, 0x00, 0x01, 0x02, 0x00, 0x00]);

        let pdata = [
            (TEXT_RVA, TEXT_RVA + f_std.len() as u32, RDATA_RVA),
            (
                TEXT_RVA + 0x30,
                TEXT_RVA + 0x30 + f_ltcg.len() as u32,
                RDATA_RVA + 0x10,
            ),
            (
                TEXT_RVA + 0x60,
                TEXT_RVA + 0x60 + f_dummy.len() as u32,
                RDATA_RVA + 0x20,
            ),
        ];

        let pe = build_synthetic_pe(&text, &rdata, &pdata, &[], None);
        let cg = CallGraph::build(&pe);

        // 1. Standard Win64 ABI function: zero false positives!
        let std_audit = audit_detour(&pe, &cg, TEXT_RVA, DetourKind::Rel32_5B);
        assert_eq!(std_audit.verdict, Verdict::Safe);
        assert_eq!(std_audit.liveness.entry_live_in_regs, vec!["rcx", "rdx"]);
        assert_eq!(std_audit.liveness.callee_saved_regs, vec!["rbx"]);
        assert!(!std_audit.liveness.has_non_standard_abi);
        assert!(std_audit.liveness.non_standard_live_in_regs.is_empty());

        // 2. Custom LTCG ABI function: flags rbx, r10, r11 and escalates verdict to Caution!
        let ltcg_audit = audit_detour(&pe, &cg, TEXT_RVA + 0x30, DetourKind::Rel32_5B);
        assert_eq!(ltcg_audit.verdict, Verdict::Caution);
        assert!(ltcg_audit.liveness.has_non_standard_abi);
        assert_eq!(
            ltcg_audit.liveness.non_standard_live_in_regs,
            vec!["r10", "r11", "rbx"]
        );
        assert!(ltcg_audit
            .reasons
            .iter()
            .any(|r| r.contains("LTCG") && r.contains("r10")));

        // 3. Dummy `push rax` (`UWOP_ALLOC_SMALL(8)`) is NOT falsely flagged as live-in `rax`!
        let dummy_live = audit_entry_liveness(&pe, &cg, TEXT_RVA + 0x60);
        assert_eq!(dummy_live.entry_live_in_regs, vec!["rcx"]);
        assert!(!dummy_live.has_non_standard_abi);
    }

    #[test]
    fn hotpatch_padding_caves_eh_handler_and_short_jcc_expansion() {
        let mut text = vec![0x90u8; 0x120];
        // Leave 0x00..0x20 as 32 bytes of 0xCC padding immediately before func @ +0x20!
        for b in &mut text[0x00..0x20] {
            *b = 0xCC;
        }
        // Func @ +0x20 (24B):
        //   test ecx, ecx      (85 C9)       0..2
        //   jz +6              (74 06)       2..4  <- short jcc rel8 inside 5B window!
        //   mov eax, ecx       (89 C8)       4..6
        //   add eax, 0x1234    (05 34 12 00 00) 6..11
        //   ret                (C3)          11..12
        //   xor eax, eax       (31 C0)       12..14
        //   ret                (C3)          14..15
        let f_short_jcc: &[u8] = &[
            0x85, 0xC9, 0x74, 0x06, 0x89, 0xC8, 0x05, 0x34, 0x12, 0x00, 0x00, 0xC3, 0x31, 0xC0,
            0xC3,
        ];
        text[0x20..0x20 + f_short_jcc.len()].copy_from_slice(f_short_jcc);
        // Leave 0x40..0x100 as 0x90 cave (192 bytes of NOP slack in `.text`).

        // .xdata with UNW_FLAG_EHANDLER (flags=1, version=1 -> byte 0 = 0x09) + PrologSize=10
        // + 1 unwind code at off 10 (UWOP_ALLOC_SMALL(0x28)=0x42) + handler RVA.
        let mut rdata = vec![0u8; 0x40];
        rdata[0x00..0x0C].copy_from_slice(&[
            0x09, 0x0A, 0x01, 0x00, // ver=1, flags=EHANDLER(1), prolog_size=10, count=1
            0x0A, 0x42, 0x00, 0x00, // code_offset=10 UWOP_ALLOC_SMALL(0x28) + pad
            0x00, 0x10, 0x00, 0x00, // handler_rva = 0x1000
        ]);

        let pdata = [(
            TEXT_RVA + 0x20,
            TEXT_RVA + 0x20 + f_short_jcc.len() as u32,
            RDATA_RVA,
        )];
        let pe = build_synthetic_pe(&text, &rdata, &pdata, &[], None);
        let cg = CallGraph::build(&pe);

        let a5 = audit_detour(&pe, &cg, TEXT_RVA + 0x20, DetourKind::Rel32_5B);
        assert_eq!(a5.steal_len, 6);
        assert_eq!(a5.verdict, Verdict::Caution);

        // Hotpatch padding check (32 bytes of 0xCC preceding +0x20, first insn is 2B `test ecx, ecx`).
        assert_eq!(a5.hotpatch.preceding_pad_bytes, 32);
        assert_eq!(a5.hotpatch.pad_byte, Some(0xCC));
        assert!(a5.hotpatch.supports_short_hotpatch_5b);
        assert!(a5.hotpatch.supports_hotpatch_14b);

        // In-section 0xCC / 0x90 code caves detected within ±2 GiB.
        assert!(a5.cave.has_in_section_cave);
        assert!(a5.cave.cave_count >= 2);
        assert!(a5.cave.largest_cave_size >= 192);
        assert!(a5.cave.nearest_cave.is_some());

        // Short `jz rel8` flagged as requiring expansion.
        assert_eq!(a5.reloc_patches.len(), 1);
        assert_eq!(a5.reloc_patches[0].offset, 2);
        assert_eq!(a5.reloc_patches[0].kind, RelocKind::ShortCondBranchRel8);
        assert_eq!(
            a5.reloc_patches[0].complexity,
            RelocComplexity::RequiresExpansion
        );
        assert!(a5
            .control_flow_hazards
            .iter()
            .any(|h| h.kind == ControlFlowHazardKind::ShortBranchNeedsExpansion));

        // Unwind check: EHANDLER detected AND 6B < 10B prolog_size -> splits_prolog!
        assert!(a5.unwind.has_ehandler);
        assert!(a5.unwind.splits_prolog);
        assert_eq!(a5.unwind.prolog_size, 10);
    }

    #[test]
    fn dir64_reloc_masking_and_icf_caller_anchor_and_iat_thunk() {
        let mut text = vec![0xCCu8; 0x200];

        // 1. Function with `mov rax, imm64` relocated via DIR64 @ +0x00 (16B):
        //    48 B8 <8-byte VA> (10B), 48 83 C0 01 (4B), C3 (1B)
        let mut f_dir64 = vec![0x48, 0xB8];
        f_dir64.extend_from_slice(&(TEST_IMAGE_BASE + RDATA_RVA as u64).to_le_bytes());
        f_dir64.extend_from_slice(&[0x48, 0x83, 0xC0, 0x01, 0xC3]);
        text[0x00..f_dir64.len()].copy_from_slice(&f_dir64);

        // 2. Two ICF-identical functions @ +0x40 and +0x60 (13B each) called by distinct callers!
        let twin_body: &[u8] = &[
            0x89, 0xC8, 0x6B, 0xC0, 0x1D, 0x01, 0xD0, 0x35, 0x77, 0x66, 0x55, 0x44, 0xC3,
        ];
        text[0x40..0x40 + twin_body.len()].copy_from_slice(twin_body);
        text[0x60..0x60 + twin_body.len()].copy_from_slice(twin_body);

        // Caller A @ +0x80 (18B): sub rsp, 0x28; mov ecx, 0x11111111; call twin_a (+0x40); add rsp, 0x28; ret
        //   48 83 EC 28 (4B)
        //   B9 11 11 11 11 (5B)
        //   E8 <rel32> (5B at +0x89, next=+0x8E, target=+0x40 -> rel32 = -0x4E)
        //   48 83 C4 28 (4B)
        //   C3 (1B)
        let rel_a = (0x40i32 - 0x8Ei32).to_le_bytes();
        let caller_a: Vec<u8> = vec![
            0x48, 0x83, 0xEC, 0x28, 0xB9, 0x11, 0x11, 0x11, 0x11, 0xE8, rel_a[0], rel_a[1],
            rel_a[2], rel_a[3], 0x48, 0x83, 0xC4, 0x28, 0xC3,
        ];
        text[0x80..0x80 + caller_a.len()].copy_from_slice(&caller_a);

        // 3. IAT jump thunk @ +0xC0: `jmp qword ptr [rip + disp32]` targeting IAT slot at RDATA_RVA + 0x40
        //    insn at TEXT_RVA + 0xC0, len 6, next = TEXT_RVA + 0xC6 -> disp = (RDATA_RVA+0x40) - (TEXT_RVA+0xC6)
        let iat_rva = RDATA_RVA + 0x40;
        let disp_iat = ((iat_rva as i32) - ((TEXT_RVA + 0xC6) as i32)).to_le_bytes();
        let iat_thunk: [u8; 6] = [0xFF, 0x25, disp_iat[0], disp_iat[1], disp_iat[2], disp_iat[3]];
        text[0xC0..0xC6].copy_from_slice(&iat_thunk);

        // Build minimal Import Directory in `.rdata`:
        //   +0x00: unwind info (leaf)
        //   +0x10: IMAGE_IMPORT_DESCRIPTOR (20B) + 20B NUL terminator
        //   +0x40: IAT (FirstThunk) [8B thunk ptr to Hint/Name, 8B NUL]
        //   +0x50: ILT (OriginalFirstThunk) [8B thunk ptr to Hint/Name, 8B NUL]
        //   +0x60: DLL name "mock.dll\0"
        //   +0x70: Hint(2B)=0 + "mock_import\0"
        let mut rdata = vec![0u8; 0x100];
        rdata[0x00..0x04].copy_from_slice(&[0x01, 0x00, 0x00, 0x00]);
        write_u32(&mut rdata, 0x10, RDATA_RVA + 0x50); // OriginalFirstThunk
        write_u32(&mut rdata, 0x10 + 12, RDATA_RVA + 0x60); // Name
        write_u32(&mut rdata, 0x10 + 16, iat_rva); // FirstThunk (IAT)
        write_u64(&mut rdata, 0x40, u64::from(RDATA_RVA + 0x70));
        write_u64(&mut rdata, 0x50, u64::from(RDATA_RVA + 0x70));
        rdata[0x60..0x69].copy_from_slice(b"mock.dll\0");
        rdata[0x72..0x7E].copy_from_slice(b"mock_import\0");

        let pdata = [
            (TEXT_RVA, TEXT_RVA + f_dir64.len() as u32, RDATA_RVA),
            (
                TEXT_RVA + 0x40,
                TEXT_RVA + 0x40 + twin_body.len() as u32,
                RDATA_RVA,
            ),
            (
                TEXT_RVA + 0x60,
                TEXT_RVA + 0x60 + twin_body.len() as u32,
                RDATA_RVA,
            ),
            (
                TEXT_RVA + 0x80,
                TEXT_RVA + 0x80 + caller_a.len() as u32,
                RDATA_RVA,
            ),
            (TEXT_RVA + 0xC0, TEXT_RVA + 0xC6, RDATA_RVA),
        ];

        // DIR64 relocation at TEXT_RVA + 2 (the 8-byte immediate inside `mov rax, imm64`).
        let pe = build_synthetic_pe(
            &text,
            &rdata,
            &pdata,
            &[TEXT_RVA + 2],
            Some((RDATA_RVA + 0x10, 40)),
        );
        let cg = CallGraph::build(&pe);
        let rtti = RttiIndex::scan(&pe, &cg);

        // Verify DIR64 relocation bytes are masked to `?` and signature uniquely matches!
        let sig_dir64 = generate_signature(&pe, &cg, TEXT_RVA, &SignatureOptions::default());
        assert!(sig_dir64.is_unique);
        assert_eq!(sig_dir64.match_count, 1);
        assert_eq!(sig_dir64.wildcard_bytes, 8);
        assert!(sig_dir64.pattern.starts_with("48 B8 ? ? ? ? ? ? ? ?"));
        assert_eq!(scan_pattern(&pe, &sig_dir64.pattern), vec![TEXT_RVA]);

        // Verify ICF twin reports non-unique (match_count == 2) + CallerSite anchor with unique sig!
        let sig_twin = generate_signature(&pe, &cg, TEXT_RVA + 0x40, &SignatureOptions::default());
        assert!(!sig_twin.is_unique);
        assert_eq!(sig_twin.match_count, 2);
        assert_eq!(sig_twin.match_rvas, vec![TEXT_RVA + 0x40, TEXT_RVA + 0x60]);
        assert_eq!(sig_twin.duplicate_rvas, vec![TEXT_RVA + 0x60]);
        let caller_anchor = sig_twin
            .anchor_suggestions
            .iter()
            .find(|a| a.kind == AnchorKind::CallerSite)
            .expect("expected CallerSite anchor suggestion");
        assert!(caller_anchor.pattern.is_some());
        let anchor_matches = scan_pattern(&pe, caller_anchor.pattern.as_deref().unwrap());
        assert_eq!(anchor_matches, vec![caller_anchor.anchor_rva]);

        // Verify IAT thunk audit recommends StrategyKind::IatHook!
        let iat_report = audit_function(&pe, &cg, &rtti, TEXT_RVA + 0xC0);
        assert_eq!(iat_report.recommended_strategy, Some(StrategyKind::IatHook));
        assert_eq!(iat_report.overall_verdict, Verdict::Safe);
        let iat_strat = iat_report.strategy(StrategyKind::IatHook).unwrap();
        match &iat_strat.targets {
            StrategyTargets::Iat { target } => {
                assert_eq!(target.iat_rva, iat_rva);
                assert_eq!(target.thunk_rva, Some(TEXT_RVA + 0xC0));
                assert_eq!(target.display_name, "mock.dll!mock_import");
            }
            other => panic!("expected Iat target, got {other:?}"),
        }

        // Verify audit_callsite on caller_a's E8 call to twin_a + JSON round-trip!
        let cs = audit_callsite(&pe, &cg, &rtti, TEXT_RVA + 0x89);
        assert_eq!(cs.kind, CallsiteKind::DirectCallRel32);
        assert_eq!(cs.verdict, Verdict::Safe);
        assert_eq!(cs.rel32_patch_offset, Some(1));
        assert_eq!(cs.resolved_callee_rva, Some(TEXT_RVA + 0x40));
        assert!(cs.covers_all_known_callers);

        // JSON round-trips on all major report structs.
        let report_json = iat_report.to_json_pretty().unwrap();
        assert_eq!(HookAuditReport::from_json(&report_json).unwrap(), iat_report);
        let cs_json = cs.to_json_pretty().unwrap();
        assert_eq!(CallsiteAuditReport::from_json(&cs_json).unwrap(), cs);
        let sig_json = sig_twin.to_json_pretty().unwrap();
        assert_eq!(SignatureResult::from_json(&sig_json).unwrap(), sig_twin);
    }

    #[test]
    fn msvc_rsp_alias_spill_and_callsite_indirect_caller_caution() {
        let mut text = vec![0xCCu8; 0x100];
        // Func 1 @ +0x00 (24B): MSVC /O2 prologue `mov rax, rsp; mov [rax+8], rbx; mov [rax+10h], rsi; mov eax, ecx; ret`
        //   48 8B C4          mov rax, rsp
        //   48 89 58 08       mov [rax+8], rbx
        //   48 89 70 10       mov [rax+16], rsi
        //   89 C8             mov eax, ecx
        //   01 D0             add eax, edx
        //   C3                ret
        let f_msvc: &[u8] = &[
            0x48, 0x8B, 0xC4, 0x48, 0x89, 0x58, 0x08, 0x48, 0x89, 0x70, 0x10, 0x89, 0xC8, 0x01,
            0xD0, 0xC3,
        ];
        text[0x00..f_msvc.len()].copy_from_slice(f_msvc);

        // Func 2 @ +0x40 (20B): calls Func 1 via E8 AND takes its address via `lea rax, [rip+f_msvc]`!
        //   48 83 EC 28          sub rsp, 0x28          (+0x40..+0x44)
        //   E8 <rel32 to +0x00>  call f_msvc            (+0x44..+0x49, next=+0x49 -> -0x49)
        //   48 8D 05 <disp32>    lea rax, [rip+f_msvc]  (+0x49..+0x50, next=+0x50 -> -0x50)
        //   48 83 C4 28          add rsp, 0x28          (+0x50..+0x54)
        //   C3                   ret                    (+0x54..+0x55)
        let call_rel = (-0x49i32).to_le_bytes();
        let lea_disp = (-0x50i32).to_le_bytes();
        let caller: Vec<u8> = vec![
            0x48, 0x83, 0xEC, 0x28, 0xE8, call_rel[0], call_rel[1], call_rel[2], call_rel[3],
            0x48, 0x8D, 0x05, lea_disp[0], lea_disp[1], lea_disp[2], lea_disp[3], 0x48, 0x83,
            0xC4, 0x28, 0xC3,
        ];
        text[0x40..0x40 + caller.len()].copy_from_slice(&caller);

        // Put a DIR64 function pointer table entry in `.rdata` +0x10 pointing to f_msvc!
        let mut rdata = vec![0u8; 0x40];
        rdata[0x00..0x04].copy_from_slice(&[0x01, 0x00, 0x00, 0x00]);
        write_u64(&mut rdata, 0x10, TEST_IMAGE_BASE + TEXT_RVA as u64);

        let pdata = [
            (TEXT_RVA, TEXT_RVA + f_msvc.len() as u32, RDATA_RVA),
            (TEXT_RVA + 0x40, TEXT_RVA + 0x40 + caller.len() as u32, RDATA_RVA),
        ];
        let pe = build_synthetic_pe(&text, &rdata, &pdata, &[RDATA_RVA + 0x10], None);
        let cg = CallGraph::build(&pe);
        let rtti = RttiIndex::scan(&pe, &cg);

        // 1. MSVC `mov rax, rsp; mov [rax+8], rbx; mov [rax+16], rsi` has zero LTCG false positives!
        let live = audit_entry_liveness(&pe, &cg, TEXT_RVA);
        assert_eq!(live.callee_saved_regs, vec!["rbx", "rsi"]);
        assert_eq!(live.entry_live_in_regs, vec!["rcx", "rdx"]);
        assert!(!live.has_non_standard_abi);

        // 2. CallsitePatch on f_msvc is Caution because addr_taken_by AND data_ptrs_to exist!
        let rep = audit_function(&pe, &cg, &rtti, TEXT_RVA);
        let cs_strat = rep.strategy(StrategyKind::CallsitePatch).unwrap();
        assert_eq!(cs_strat.verdict, Verdict::Caution);
        match &cs_strat.targets {
            StrategyTargets::Callsites {
                clean_5b_count,
                missed_addr_taken_sites,
                missed_data_ptrs,
                ..
            } => {
                assert_eq!(*clean_5b_count, 1);
                assert_eq!(missed_addr_taken_sites, &vec![TEXT_RVA + 0x49]);
                assert_eq!(missed_data_ptrs, &vec![RDATA_RVA + 0x10]);
            }
            other => panic!("expected Callsites targets, got {other:?}"),
        }
    }

    #[test]
    fn pattern_parser_edge_cases() {
        assert_eq!(parse_pattern("   "), Err(PatternError::EmptyPattern));
        assert_eq!(parse_pattern("? ?? ?"), Err(PatternError::AllWildcards));
        assert!(matches!(
            parse_pattern("48 ZZ 89"),
            Err(PatternError::InvalidToken(_))
        ));
        assert!(matches!(
            parse_pattern("48 123"),
            Err(PatternError::InvalidToken(_))
        ));

        let pat = parse_pattern("? ?? 48 8d 05 ? ? ? ?").unwrap();
        assert_eq!(pat.len(), 9);
        assert_eq!(pat.solid_count(), 3);
        assert_eq!(pat.wildcard_count(), 6);
        assert_eq!(pat.format_ida(), "? ? 48 8D 05 ? ? ? ?");
    }

    #[test]
    fn interior_data_ptr_and_xbegin_signature_masking() {
        let mut text = vec![0xCCu8; 0x100];
        // Func 1 @ +0x00 (16B): starts with `xbegin +0x06` (`C7 F8 06 00 00 00`), followed by body.
        //   0x00: C7 F8 06 00 00 00    xbegin +6
        //   0x06: 48 89 5C 24 08       mov [rsp+8], rbx
        //   0x0B: 48 83 EC 20          sub rsp, 0x20
        //   0x0F: C3                   ret
        let f_xbegin: &[u8] = &[
            0xC7, 0xF8, 0x06, 0x00, 0x00, 0x00, 0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x83, 0xEC,
            0x20, 0xC3,
        ];
        text[0x00..f_xbegin.len()].copy_from_slice(f_xbegin);

        // DIR64 pointer in `.rdata` +0x10 pointing to `TEXT_RVA + 2` (inside 5B stolen prefix!).
        let mut rdata = vec![0u8; 0x40];
        write_u64(&mut rdata, 0x10, TEST_IMAGE_BASE + (TEXT_RVA + 2) as u64);

        let pdata = [
            (TEXT_RVA, TEXT_RVA + f_xbegin.len() as u32, RDATA_RVA),
            (TEXT_RVA + 2, TEXT_RVA + f_xbegin.len() as u32, RDATA_RVA),
        ];
        let pe = build_synthetic_pe(&text, &rdata, &pdata, &[RDATA_RVA + 0x10], None);
        let cg = CallGraph::build(&pe);

        let audit = audit_detour(&pe, &cg, TEXT_RVA, DetourKind::Rel32_5B);
        assert_eq!(audit.verdict, Verdict::Unsafe);
        assert!(
            audit
                .branch_hazards
                .iter()
                .any(|h| h.target_rva == TEXT_RVA + 2),
            "expected interior data-ptr hazard at TEXT_RVA + 2, got branch={:?}",
            audit.branch_hazards
        );
        assert!(
            audit.reasons.iter().any(|r| r.contains("function entry")),
            "expected interior function entry reason, got reasons={:?}",
            audit.reasons
        );

        let sig = generate_signature(&pe, &cg, TEXT_RVA, &SignatureOptions::default());
        assert!(
            sig.pattern.starts_with("C7 F8 ? ? ? ?"),
            "expected xbegin rel32 displacement masked, got {:?}",
            sig.pattern
        );
    }
}
