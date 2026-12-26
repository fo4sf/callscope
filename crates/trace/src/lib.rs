//! Win64 `MDMP` minidump parsing, true `.pdata`/`.xdata` virtual stack unwinding,
//! and dynamic `trace.edge.v1` indirect-call trace merging onto [`graph::CallGraph`]
//! and [`rtti::RttiIndex`].

pub mod mdmp;
pub mod merge;
pub mod unwind;

use std::fmt;

pub use mdmp::{
    ContextAmd64, MemoryRange, Minidump, MinidumpDirectoryEntry, MinidumpException,
    MinidumpHeader, MinidumpMemory, MinidumpModule, MinidumpThread, CONTEXT_AMD64_SIZE,
    MINIDUMP_SIGNATURE, STREAM_EXCEPTION, STREAM_MEMORY64_LIST, STREAM_MEMORY_LIST,
    STREAM_MODULE_LIST, STREAM_THREAD_LIST,
};
pub use merge::{
    merge_trace, parse_trace_jsonl, parse_trace_jsonl_file, EdgeProvenance, HookCoverageReport,
    HookObservation, MergedCallGraph, MergedEdge, MergedGraphSummary, ObservedTarget,
    ResolvedIndirectSite, RuntimeRttiClass, TraceEdge, TRACE_EDGE_SCHEMA_V1,
};
pub use unwind::{
    apply_unwind_chain, unwind_context, unwind_minidump, unwind_minidump_with_symbols,
    ChainUnwindOutcome, FrameEdgeCheck, FrameEdgeMatch, FrameRttiSlot, StackScanCandidate,
    UnwindMethod, UnwindOptions, UnwindReport, UnwindStopReason, UnwoundFrame,
};

/// Errors produced while parsing Windows `MDMP` minidumps or `trace.edge.v1` JSONL files.
#[derive(Debug)]
pub enum TraceError {
    /// Underlying filesystem I/O failure.
    Io(std::io::Error),
    /// Malformed, truncated, or invalid Windows `MDMP` structure.
    InvalidMinidump(String),
    /// Malformed JSON on a specific 1-based line of a JSONL trace file.
    JsonlParse {
        line: usize,
        source: serde_json::Error,
    },
    /// Unexpected `schema` field on a specific 1-based line of a JSONL trace file.
    InvalidSchema {
        line: usize,
        expected: String,
        found: String,
    },
}

impl fmt::Display for TraceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::InvalidMinidump(msg) => write!(f, "invalid minidump: {msg}"),
            Self::JsonlParse { line, source } => {
                write!(f, "trace JSONL parse error on line {line}: {source}")
            }
            Self::InvalidSchema {
                line,
                expected,
                found,
            } => write!(
                f,
                "invalid trace schema on line {line}: expected {expected:?}, got {found:?}"
            ),
        }
    }
}

impl std::error::Error for TraceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::JsonlParse { source, .. } => Some(source),
            _ => None,
        }
    }
}

impl From<std::io::Error> for TraceError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pe64::{EhKind, RuntimeFunction, UnwindCodeEntry, UnwindInfo, UnwindOp, UNW_FLAG_CHAININFO};

    fn make_context_bytes(rip: u64, gprs: [u64; 16]) -> Vec<u8> {
        let mut ctx = vec![0u8; CONTEXT_AMD64_SIZE];
        // ContextFlags = CONTEXT_AMD64_FULL (0x10001F), MxCsr = 0x1F80
        ctx[0x30..0x34].copy_from_slice(&0x0010_001Fu32.to_le_bytes());
        ctx[0x34..0x38].copy_from_slice(&0x1F80u32.to_le_bytes());
        ctx[0x44..0x48].copy_from_slice(&0x202u32.to_le_bytes());
        for (i, val) in gprs.iter().enumerate() {
            let off = 0x78 + i * 8;
            ctx[off..off + 8].copy_from_slice(&val.to_le_bytes());
        }
        ctx[0xF8..0x100].copy_from_slice(&rip.to_le_bytes());
        ctx
    }

    fn encode_minidump_string(s: &str) -> Vec<u8> {
        let units: Vec<u16> = s.encode_utf16().collect();
        let byte_len = (units.len() * 2) as u32;
        let mut out = Vec::with_capacity(4 + byte_len as usize + 2);
        out.extend_from_slice(&byte_len.to_le_bytes());
        for u in units {
            out.extend_from_slice(&u.to_le_bytes());
        }
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    fn build_synthetic_mdmp(
        use_mem_list: bool,
        use_mem64_list: bool,
        include_exception: bool,
    ) -> Vec<u8> {
        let mut buf = Vec::new();
        let mut streams: Vec<(u32, u32, u32)> = Vec::new();

        // Reserve header (32B) + up to 5 directory entries (60B) = 0x60 bytes.
        buf.resize(0x60, 0);

        // Module name string
        let mod_name_rva = buf.len() as u32;
        buf.extend_from_slice(&encode_minidump_string(r"C:\test\alpha.dll"));

        // ModuleListStream (1 module)
        let mod_list_rva = buf.len() as u32;
        buf.extend_from_slice(&1u32.to_le_bytes());
        let mut mod_rec = [0u8; 108];
        mod_rec[0..8].copy_from_slice(&0x0001_4000_0000u64.to_le_bytes());
        mod_rec[8..12].copy_from_slice(&0x10000u32.to_le_bytes());
        mod_rec[12..16].copy_from_slice(&0x1234u32.to_le_bytes());
        mod_rec[16..20].copy_from_slice(&0x5678u32.to_le_bytes());
        mod_rec[20..24].copy_from_slice(&mod_name_rva.to_le_bytes());
        buf.extend_from_slice(&mod_rec);
        streams.push((STREAM_MODULE_LIST, 4 + 108, mod_list_rva));

        // Thread context
        let mut thread_gprs = [0u64; 16];
        for (i, slot) in thread_gprs.iter_mut().enumerate() {
            *slot = 0xA000 + i as u64;
        }
        thread_gprs[4] = 0x7F00_0000_1000; // rsp
        thread_gprs[5] = 0x7F00_0000_1040; // rbp
        let ctx_rva = buf.len() as u32;
        let ctx_bytes = make_context_bytes(0x0001_4000_1234, thread_gprs);
        buf.extend_from_slice(&ctx_bytes);

        // ThreadListStream (1 thread)
        let thread_list_rva = buf.len() as u32;
        buf.extend_from_slice(&1u32.to_le_bytes());
        let mut th = [0u8; 48];
        th[0..4].copy_from_slice(&0x42u32.to_le_bytes()); // thread_id
        th[16..24].copy_from_slice(&0x7F00_0000_0000u64.to_le_bytes()); // teb
        th[40..44].copy_from_slice(&(CONTEXT_AMD64_SIZE as u32).to_le_bytes());
        th[44..48].copy_from_slice(&ctx_rva.to_le_bytes());
        buf.extend_from_slice(&th);
        streams.push((STREAM_THREAD_LIST, 4 + 48, thread_list_rva));

        if include_exception {
            let mut exc_gprs = thread_gprs;
            exc_gprs[4] = 0x7F00_0000_1008;
            let exc_ctx_rva = buf.len() as u32;
            buf.extend_from_slice(&make_context_bytes(0x0001_4000_5678, exc_gprs));

            let exc_rva = buf.len() as u32;
            let mut exc = [0u8; 168];
            exc[0..4].copy_from_slice(&0x42u32.to_le_bytes()); // thread_id
            exc[8..12].copy_from_slice(&0xC000_0005u32.to_le_bytes()); // ACCESS_VIOLATION
            exc[24..32].copy_from_slice(&0x0001_4000_5678u64.to_le_bytes()); // exception_address
            exc[32..36].copy_from_slice(&2u32.to_le_bytes()); // number_parameters
            exc[40..48].copy_from_slice(&0u64.to_le_bytes()); // read AV
            exc[48..56].copy_from_slice(&0xDEAD_BEEFu64.to_le_bytes()); // fault addr
            exc[160..164].copy_from_slice(&(CONTEXT_AMD64_SIZE as u32).to_le_bytes());
            exc[164..168].copy_from_slice(&exc_ctx_rva.to_le_bytes());
            buf.extend_from_slice(&exc);
            streams.push((STREAM_EXCEPTION, 168, exc_rva));
        }

        if use_mem_list {
            let mem_data_rva = buf.len() as u32;
            buf.extend_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
            buf.extend_from_slice(&0x8877_6655_4433_2211u64.to_le_bytes());

            let mem_list_rva = buf.len() as u32;
            buf.extend_from_slice(&1u32.to_le_bytes());
            buf.extend_from_slice(&0x7F00_0000_1000u64.to_le_bytes());
            buf.extend_from_slice(&16u32.to_le_bytes());
            buf.extend_from_slice(&mem_data_rva.to_le_bytes());
            streams.push((STREAM_MEMORY_LIST, 4 + 16, mem_list_rva));
        }

        if use_mem64_list {
            let mem64_data_rva = buf.len() as u64;
            buf.extend_from_slice(&0xAABB_CCDD_EEFF_0011u64.to_le_bytes());
            buf.extend_from_slice(&0x2233_4455_6677_8899u64.to_le_bytes());

            let mem64_list_rva = buf.len() as u32;
            // 2 ranges: first contiguous after MemoryList (0x1010..0x1018), second separate (0x2000..0x2008)
            buf.extend_from_slice(&2u64.to_le_bytes());
            buf.extend_from_slice(&mem64_data_rva.to_le_bytes());
            buf.extend_from_slice(&0x7F00_0000_1010u64.to_le_bytes());
            buf.extend_from_slice(&8u64.to_le_bytes());
            buf.extend_from_slice(&0x7F00_0000_2000u64.to_le_bytes());
            buf.extend_from_slice(&8u64.to_le_bytes());
            streams.push((STREAM_MEMORY64_LIST, 16 + 32, mem64_list_rva));
        }

        // Write header at 0x00 and directory at 0x20.
        buf[0..4].copy_from_slice(&MINIDUMP_SIGNATURE.to_le_bytes());
        buf[4..8].copy_from_slice(&0x0000_A793u32.to_le_bytes());
        buf[8..12].copy_from_slice(&(streams.len() as u32).to_le_bytes());
        buf[12..16].copy_from_slice(&32u32.to_le_bytes());

        for (i, (stype, sz, rva)) in streams.iter().enumerate() {
            let off = 32 + i * 12;
            buf[off..off + 4].copy_from_slice(&stype.to_le_bytes());
            buf[off + 4..off + 8].copy_from_slice(&sz.to_le_bytes());
            buf[off + 8..off + 12].copy_from_slice(&rva.to_le_bytes());
        }

        buf
    }

    #[test]
    fn mdmp_parses_memory_list_memory64_list_and_exception_stream() {
        let bytes = build_synthetic_mdmp(true, true, true);
        let dump = Minidump::parse(&bytes).expect("valid synthetic MDMP");

        assert_eq!(dump.header.signature, MINIDUMP_SIGNATURE);
        assert_eq!(dump.modules.len(), 1);
        assert_eq!(dump.modules[0].name, r"C:\test\alpha.dll");
        assert_eq!(dump.modules[0].short_name(), "alpha.dll");
        assert_eq!(dump.modules[0].base_of_image, 0x0001_4000_0000);
        assert_eq!(dump.modules[0].size_of_image, 0x10000);

        assert_eq!(dump.threads.len(), 1);
        assert_eq!(dump.threads[0].thread_id, 0x42);
        let tctx = dump.threads[0].context.as_ref().unwrap();
        assert_eq!(tctx.rip, 0x0001_4000_1234);
        assert_eq!(tctx.rsp, 0x7F00_0000_1000);
        assert_eq!(tctx.rbp, 0x7F00_0000_1040);

        let exc = dump.exception.as_ref().expect("exception stream present");
        assert_eq!(exc.thread_id, 0x42);
        assert_eq!(exc.exception_code, 0xC000_0005);
        assert_eq!(exc.exception_address, 0x0001_4000_5678);
        assert_eq!(exc.parameters, vec![0, 0xDEAD_BEEF]);

        // `select_context(None)` prefers exception context over thread context.
        let (tid, sel) = dump.select_context(None).unwrap();
        assert_eq!(tid, 0x42);
        assert_eq!(sel.rip, 0x0001_4000_5678);

        // Adjacent ranges from MemoryList (0x1000..0x1010) and Memory64List (0x1010..0x1018)
        // coalesce so a read spanning the boundary succeeds seamlessly!
        assert_eq!(
            dump.memory.read_u64(0x7F00_0000_1000),
            Some(0x1122_3344_5566_7788)
        );
        assert_eq!(
            dump.memory.read_u64(0x7F00_0000_1008),
            Some(0x8877_6655_4433_2211)
        );
        assert_eq!(
            dump.memory.read_u64(0x7F00_0000_1010),
            Some(0xAABB_CCDD_EEFF_0011)
        );
        assert_eq!(
            dump.memory.read_bytes(0x7F00_0000_100C, 8).unwrap().len(),
            8
        );
        assert_eq!(
            dump.memory.read_u64(0x7F00_0000_2000),
            Some(0x2233_4455_6677_8899)
        );
        assert_eq!(dump.memory.read_u64(0x7F00_0000_1800), None);
    }

    #[test]
    fn mdmp_rejects_bad_signature_and_truncation() {
        assert!(Minidump::parse(&[0u8; 8]).is_err());
        let mut bad = build_synthetic_mdmp(true, false, false);
        bad[0] = b'X';
        assert!(Minidump::parse(&bad).is_err());
    }

    fn make_stack(base_va: u64, words: &[u64]) -> MinidumpMemory {
        let mut data = Vec::with_capacity(words.len() * 8);
        for &w in words {
            data.extend_from_slice(&w.to_le_bytes());
        }
        MinidumpMemory::from_ranges(vec![MemoryRange {
            start_va: base_va,
            data,
        }])
    }

    fn empty_unwind_info(prolog_size: u8, frame_reg: u8, frame_offset: u8) -> UnwindInfo {
        UnwindInfo {
            version: 1,
            flags: 0,
            prolog_size,
            frame_reg,
            frame_offset,
            codes: Vec::new(),
            handler_rva: None,
            chain: None,
            eh_kind: EhKind::None,
            eh_data_rva: None,
        }
    }

    #[test]
    fn unwind_applies_prolog_offset_save_nonvol_alloc_large_and_xmm() {
        // Prologue:
        //   off 1: push rbx (reg 3)
        //   off 2: push rsi (reg 6)
        //   off 9: sub rsp, 0x100 (AllocLarge(256))
        //   off 14: mov [rsp + 0x20], r12 (SaveNonvol(12, 0x20))
        //   off 19: mov [rsp + 0x40], r13 (SaveNonvolFar(13, 0x40))
        //   off 24: movaps [rsp + 0x80], xmm6 (SaveXmm128 — no rsp change)
        let mut ui = empty_unwind_info(24, 0, 0);
        ui.codes = vec![
            UnwindCodeEntry {
                code_offset: 24,
                op: UnwindOp::SaveXmm128 {
                    reg: 6,
                    offset: 0x80,
                },
            },
            UnwindCodeEntry {
                code_offset: 19,
                op: UnwindOp::SaveNonvolFar {
                    reg: 13,
                    offset: 0x40,
                },
            },
            UnwindCodeEntry {
                code_offset: 14,
                op: UnwindOp::SaveNonvol {
                    reg: 12,
                    offset: 0x20,
                },
            },
            UnwindCodeEntry {
                code_offset: 9,
                op: UnwindOp::AllocLarge(0x100),
            },
            UnwindCodeEntry {
                code_offset: 2,
                op: UnwindOp::PushNonvol(6),
            },
            UnwindCodeEntry {
                code_offset: 1,
                op: UnwindOp::PushNonvol(3),
            },
        ];

        let base = 0x7000_0000u64;
        // 0x100 bytes = 32 qwords, plus 2 pushed regs + 1 ret addr = 35 qwords.
        let mut words = vec![0u64; 40];
        words[0x20 / 8] = 0x1212_1212; // saved r12
        words[0x40 / 8] = 0x1313_1313; // saved r13
        words[32] = 0x6666_6666; // pushed rsi
        words[33] = 0x3333_3333; // pushed rbx
        words[34] = 0x0001_4000_9999; // return address
        let mem = make_stack(base, &words);

        // Full body unwind (`prolog_offset = 30 > 24`): all codes execute.
        let mut regs = [0u64; 16];
        regs[4] = base;
        let out = apply_unwind_chain(&[ui.clone()], 30, &mut regs, &mem);
        assert_eq!(
            out,
            ChainUnwindOutcome::NextRip {
                next_rip: 0x0001_4000_9999,
                ret_slot_va: base + 34 * 8,
            }
        );
        assert_eq!(regs[3], 0x3333_3333);
        assert_eq!(regs[6], 0x6666_6666);
        assert_eq!(regs[12], 0x1212_1212);
        assert_eq!(regs[13], 0x1313_1313);
        assert_eq!(regs[4], base + 35 * 8);

        // Mid-prologue unwind (`prolog_offset = 2`): only `PushNonvol(6)` & `PushNonvol(3)` apply!
        let mid_mem = make_stack(base, &[0xAAAA, 0xBBBB, 0x0001_4000_7777]);
        let mut mid_regs = [0u64; 16];
        mid_regs[4] = base;
        let mid_out = apply_unwind_chain(&[ui], 2, &mut mid_regs, &mid_mem);
        assert_eq!(
            mid_out,
            ChainUnwindOutcome::NextRip {
                next_rip: 0x0001_4000_7777,
                ret_slot_va: base + 16,
            }
        );
        assert_eq!(mid_regs[6], 0xAAAA);
        assert_eq!(mid_regs[3], 0xBBBB);
        assert_eq!(mid_regs[4], base + 24);
    }

    #[test]
    fn unwind_handles_frame_pointer_restore_across_dynamic_alloca() {
        // Prologue:
        //   off 1: push rbp (reg 5)
        //   off 2: push rbx (reg 3)
        //   off 6: sub rsp, 0x40
        //   off 11: lea rbp, [rsp + 0x20] -> frame_reg=5, frame_offset=2 (0x20)
        //   off 16: mov [rsp + 0x38], r14 (SaveNonvol after SetFpReg)
        // Body: dynamic `alloca(0x80)` lowered RSP well below fixed allocation!
        let mut ui = empty_unwind_info(16, 5, 2);
        ui.codes = vec![
            UnwindCodeEntry {
                code_offset: 16,
                op: UnwindOp::SaveNonvol {
                    reg: 14,
                    offset: 0x38,
                },
            },
            UnwindCodeEntry {
                code_offset: 11,
                op: UnwindOp::SetFpReg,
            },
            UnwindCodeEntry {
                code_offset: 6,
                op: UnwindOp::AllocSmall(0x40),
            },
            UnwindCodeEntry {
                code_offset: 2,
                op: UnwindOp::PushNonvol(3),
            },
            UnwindCodeEntry {
                code_offset: 1,
                op: UnwindOp::PushNonvol(5),
            },
        ];

        let fixed_rsp = 0x8000_0200u64;
        let mut words = vec![0u64; 16];
        words[0x38 / 8] = 0x1414_1414; // saved r14 at fixed_rsp + 0x38
        words[8] = 0x3030_3030; // pushed rbx at fixed_rsp + 0x40
        words[9] = 0x5050_5050; // caller's rbp at fixed_rsp + 0x48
        words[10] = 0x0001_4000_CAFE; // return address at fixed_rsp + 0x50
        let mem = make_stack(fixed_rsp, &words);

        let mut regs = [0u64; 16];
        regs[4] = fixed_rsp - 0x80; // RSP modified by dynamic alloca!
        regs[5] = fixed_rsp + 0x20; // RBP anchored at fixed_rsp + frame_offset*16

        let out = apply_unwind_chain(&[ui], 40, &mut regs, &mem);
        assert_eq!(
            out,
            ChainUnwindOutcome::NextRip {
                next_rip: 0x0001_4000_CAFE,
                ret_slot_va: fixed_rsp + 0x50,
            }
        );
        assert_eq!(regs[14], 0x1414_1414);
        assert_eq!(regs[3], 0x3030_3030);
        assert_eq!(regs[5], 0x5050_5050);
        assert_eq!(regs[4], fixed_rsp + 0x58);
    }

    #[test]
    fn unwind_handles_push_machframe_and_chained_cold_chunk() {
        // 1. UWOP_PUSH_MACHFRAME with and without error code.
        for has_err in [false, true] {
            let mut ui = empty_unwind_info(4, 0, 0);
            ui.codes = vec![UnwindCodeEntry {
                code_offset: 2,
                op: UnwindOp::PushMachFrame(has_err),
            }];
            let base = 0x9000_0000u64;
            let words: Vec<u64> = if has_err {
                vec![
                    0xDEAD,        // error code
                    0x0001_4000_BEEF,  // RIP
                    0x33,          // CS
                    0x202,         // EFLAGS
                    0x9000_0800,   // OldRSP
                    0x2B,          // SS
                ]
            } else {
                vec![0x0001_4000_BEEF, 0x33, 0x202, 0x9000_0800, 0x2B]
            };
            let mem = make_stack(base, &words);
            let mut regs = [0u64; 16];
            regs[4] = base;

            let out = apply_unwind_chain(&[ui], 10, &mut regs, &mem);
            let expected_slot = base + if has_err { 8 } else { 0 };
            assert_eq!(
                out,
                ChainUnwindOutcome::NextRip {
                    next_rip: 0x0001_4000_BEEF,
                    ret_slot_va: expected_slot,
                }
            );
            assert_eq!(regs[4], 0x9000_0800);
        }

        // 2. Chained cold chunk (`prolog_offset = 0` inside cold chunk still applies ALL parent codes).
        let mut cold_ui = empty_unwind_info(0, 0, 0);
        cold_ui.flags = UNW_FLAG_CHAININFO;
        cold_ui.chain = Some(RuntimeFunction {
            begin_rva: 0x1000,
            end_rva: 0x1040,
            unwind_info_rva: 0x2000,
        });
        let mut parent_ui = empty_unwind_info(8, 0, 0);
        parent_ui.codes = vec![
            UnwindCodeEntry {
                code_offset: 8,
                op: UnwindOp::AllocSmall(0x20),
            },
            UnwindCodeEntry {
                code_offset: 1,
                op: UnwindOp::PushNonvol(3),
            },
        ];

        let base = 0x9100_0000u64;
        let mem = make_stack(base, &[0, 0, 0, 0, 0x3333, 0x0001_4000_4444]);
        let mut regs = [0u64; 16];
        regs[4] = base;
        let out = apply_unwind_chain(&[cold_ui, parent_ui], 0, &mut regs, &mem);
        assert_eq!(
            out,
            ChainUnwindOutcome::NextRip {
                next_rip: 0x0001_4000_4444,
                ret_slot_va: base + 40,
            }
        );
        assert_eq!(regs[3], 0x3333);
        assert_eq!(regs[4], base + 48);
    }

    #[test]
    fn x64_call_length_decoder_handles_common_encodings() {
        use unwind::x64_call_insn_len;
        // E8 rel32 -> 5 bytes
        assert_eq!(x64_call_insn_len(&[0xE8, 0x11, 0x22, 0x33, 0x44]), Some(5));
        // FF 15 disp32 -> 6 bytes
        assert_eq!(
            x64_call_insn_len(&[0xFF, 0x15, 0x10, 0x20, 0x30, 0x40]),
            Some(6)
        );
        // 48 FF 15 disp32 -> 7 bytes
        assert_eq!(
            x64_call_insn_len(&[0x48, 0xFF, 0x15, 0x10, 0x20, 0x30, 0x40]),
            Some(7)
        );
        // FF D0 (call rax) -> 2 bytes
        assert_eq!(x64_call_insn_len(&[0xFF, 0xD0]), Some(2));
        // 41 FF D0 (call r8) -> 3 bytes
        assert_eq!(x64_call_insn_len(&[0x41, 0xFF, 0xD0]), Some(3));
        // FF 10 (call [rax]) -> 2 bytes
        assert_eq!(x64_call_insn_len(&[0xFF, 0x10]), Some(2));
        // FF 50 10 (call [rax+0x10]) -> 3 bytes
        assert_eq!(x64_call_insn_len(&[0xFF, 0x50, 0x10]), Some(3));
        // FF 54 C8 10 (call [rax+rcx*8+0x10]) -> 4 bytes
        assert_eq!(x64_call_insn_len(&[0xFF, 0x54, 0xC8, 0x10]), Some(4));
        // FF E0 (jmp rax, /4 != /2) -> None
        assert_eq!(x64_call_insn_len(&[0xFF, 0xE0]), None);
    }

    #[test]
    fn trace_jsonl_parser_validates_schema_and_lines() {
        let ok = r#"
{"schema":"trace.edge.v1","caller_rva":100,"callsite_rva":110,"callee_rva":200,"kind":"indirect_call","count":7,"rcx_col_rva":null,"note":"a -> b"}

{"schema":"trace.edge.v1","caller_rva":300,"callsite_rva":320,"callee_rva":400,"kind":"virtual_call","count":3,"rcx_col_rva":1200}
"#;
        let parsed = parse_trace_jsonl(ok).expect("valid trace jsonl");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].note.as_deref(), Some("a -> b"));
        assert_eq!(parsed[1].rcx_col_rva, Some(1200));
        assert_eq!(parsed[1].note, None);

        let bad_schema = r#"{"schema":"trace.edge.v99","caller_rva":1,"callsite_rva":2,"callee_rva":3,"kind":"indirect_call","count":1}"#;
        assert!(matches!(
            parse_trace_jsonl(bad_schema),
            Err(TraceError::InvalidSchema { line: 1, .. })
        ));

        let bad_json = "{not json}";
        assert!(matches!(
            parse_trace_jsonl(bad_json),
            Err(TraceError::JsonlParse { line: 1, .. })
        ));
    }
}
