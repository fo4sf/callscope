//! Filtering of newly discovered callee RVAs reported by the native decompiler worker.

use std::collections::{BTreeMap, BTreeSet};

use graph::CallGraph;
use iced_x86::{Decoder, DecoderOptions, Formatter, IntelFormatter, Instruction};
use pe64::Pe64;
use serde::{Deserialize, Serialize};

use crate::disasm::check_target_unpacked;
use crate::pool::DecompiledFunction;

/// Candidate function entry discovered by Ghidra control-flow/call recovery and validated by
/// `iced-x86` against executable, unpacked sections.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredFunctionCandidate {
    pub rva: u32,
    pub rva_hex: String,
    pub discovered_from_rvas: Vec<u32>,
    pub first_insn: String,
}

/// Filter `discovered_callees` emitted across a batch of decompiled functions.
///
/// Rejects RVAs that:
/// - fall outside executable sections or inside packed/high-entropy sections (unless `force_packed`)
/// - match an existing function entry or interior byte of any known function
/// - begin on `0xCC` (`int3`) or `0x90` (`nop`) padding
/// - fail to decode a valid non-`INVALID` x86-64 instruction via `iced-x86`
pub fn filter_discovered_functions(
    pe: &Pe64,
    graph: &CallGraph,
    results: &[DecompiledFunction],
    force_packed: bool,
) -> Vec<DiscoveredFunctionCandidate> {
    let mut by_target: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
    for res in results {
        for &callee in &res.discovered_callees {
            by_target.entry(callee).or_default().insert(res.primary_rva);
        }
    }

    let mut formatter = IntelFormatter::new();
    formatter.options_mut().set_hex_prefix("0x");
    formatter.options_mut().set_hex_suffix("");
    formatter.options_mut().set_uppercase_hex(false);

    let mut out = Vec::new();
    let mut text_buf = String::new();
    for (rva, callers) in by_target {
        let Some(sec) = pe.section_of_rva(rva) else {
            continue;
        };
        if !sec.is_exec() {
            continue;
        }
        if check_target_unpacked(pe, rva, force_packed).is_err() {
            continue;
        }
        if graph.func(rva).is_some() || graph.func_containing(rva).is_some() {
            continue;
        }
        let Some(bytes) = pe.slice_rva(rva, 16) else {
            continue;
        };
        let Some(&first_byte) = bytes.first() else {
            continue;
        };
        if first_byte == 0xCC || first_byte == 0x90 {
            continue;
        }
        let mut decoder = Decoder::with_ip(64, bytes, pe.rva_to_va(rva), DecoderOptions::NONE);
        let mut insn = Instruction::default();
        decoder.decode_out(&mut insn);
        if insn.is_invalid() {
            continue;
        }
        text_buf.clear();
        formatter.format(&insn, &mut text_buf);
        out.push(DiscoveredFunctionCandidate {
            rva,
            rva_hex: format!("0x{rva:x}"),
            discovered_from_rvas: callers.into_iter().collect(),
            first_insn: text_buf.clone(),
        });
    }
    out
}
