//! Annotated Intel-syntax Win64 disassembly backed by `iced-x86`.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt::{self, Write as _};

use graph::{CallEdge, CallGraph, CallKind, DataXref, IndirectCallSite, XrefKind};
use iced_x86::{Decoder, DecoderOptions, FlowControl, Formatter, IntelFormatter, Instruction, Mnemonic};
use pe64::{AddrRange, EhKind, Pe64, SymbolTable, UnwindInfo};
use rtti::{RttiIndex, VcallResolution, VtableSlotRef};
use serde::{Deserialize, Serialize};

/// Controls for [`disassemble_function`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DumpOptions {
    /// Optional cap on emitted instructions (`None` emits all instructions across all chunks).
    pub max_insns: Option<usize>,
    /// Include hex-encoded raw instruction bytes on each line.
    pub include_raw_bytes: bool,
    /// Allow disassembling sections flagged as packed or high-entropy (bypass fail-closed check).
    pub force_packed: bool,
}

/// Errors returned by [`check_target_unpacked`] and [`disassemble_function`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DumpError {
    /// Target section matches a packer signature or exceeds the high-entropy threshold.
    PackedOrEncrypted { section: String, reason: String },
    /// No discovered function owns the requested RVA.
    FunctionNotFound(u32),
    /// General disassembly error.
    Message(String),
}

impl fmt::Display for DumpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PackedOrEncrypted { section, reason } => write!(
                f,
                "refusing to dump target in `{section}` ({reason}); unpack the binary or pass `--force-packed` to override"
            ),
            Self::FunctionNotFound(rva) => {
                write!(f, "no discovered function found at or containing 0x{rva:x}")
            }
            Self::Message(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for DumpError {}

/// Single annotated instruction in a [`DisassembledChunk`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisassembledInsn {
    pub rva: u32,
    pub rva_hex: String,
    pub va: u64,
    pub va_hex: String,
    pub len: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_bytes: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

/// Contiguous primary or chained cold chunk inside a [`DisassembledFunction`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisassembledChunk {
    pub chunk_index: usize,
    pub is_cold: bool,
    pub start_rva: u32,
    pub end_rva: u32,
    pub start_rva_hex: String,
    pub end_rva_hex: String,
    pub insns: Vec<DisassembledInsn>,
}

/// Complete labeled disassembly record for one Win64 function.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisassembledFunction {
    pub primary_rva: u32,
    pub primary_rva_hex: String,
    pub va: u64,
    pub va_hex: String,
    pub name: String,
    pub provenance: String,
    pub size_bytes: u32,
    pub insn_count: u32,
    pub emitted_insns: usize,
    pub truncated: bool,
    pub has_cold_chunks: bool,
    pub prolog_size: u8,
    pub stack_alloc_bytes: u64,
    pub frame_reg: Option<String>,
    pub eh_kind: String,
    pub callers_count: usize,
    pub callees_count: usize,
    pub vtable_slots: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    pub chunks: Vec<DisassembledChunk>,
}

/// Fail-closed check ensuring `rva` lies inside an unencrypted, unpacked section unless
/// `force_packed` is explicitly set.
pub fn check_target_unpacked(pe: &Pe64, rva: u32, force_packed: bool) -> Result<(), DumpError> {
    if force_packed {
        return Ok(());
    }
    let Some(idx) = pe.section_index_of_rva(rva) else {
        return Err(DumpError::Message(format!(
            "RVA 0x{rva:x} is not mapped to any PE section"
        )));
    };
    if let Some(reason) = pe.is_section_packed_at(idx) {
        return Err(DumpError::PackedOrEncrypted {
            section: pe.sections[idx].name.clone(),
            reason: reason.to_string(),
        });
    }
    Ok(())
}

fn label_for_rva(rva: u32, pe: &Pe64, rtti: &RttiIndex, symbols: &SymbolTable) -> String {
    if let Some(name) = symbols.name_at(rva) {
        return name.to_string();
    }
    if let Some(imp) = pe.import_at_iat(rva) {
        return imp.display_name();
    }
    if let Some(vt) = rtti.vtable_at(rva) {
        return match &vt.base_subobject {
            Some(base) => format!("{}::`vftable'{{for `{base}`}}", vt.class_name),
            None => format!("{}::`vftable'", vt.class_name),
        };
    }
    format!("sub_{rva:x}")
}

fn format_bytes_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 3);
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn escape_preview(raw: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (i, ch) in raw.chars().enumerate() {
        if i >= max_chars {
            out.push_str("...");
            break;
        }
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn format_vtable_slot_ref(sr: &VtableSlotRef) -> String {
    let base = if sr.subobject_offset > 0 {
        format!("{}[+0x{:x}]", sr.class_name, sr.subobject_offset)
    } else {
        sr.class_name.clone()
    };
    let mut suffix = String::new();
    if sr.is_pure_stub {
        suffix.push_str(" pure");
    }
    if let Some(d) = sr.adjustor_delta {
        let _ = write!(suffix, " this{d:+}");
    }
    format!("{base}::slot_{} (+0x{:x}){suffix}", sr.slot_index, sr.byte_offset)
}

fn format_vcall_comment(vc: &VcallResolution, pe: &Pe64, rtti: &RttiIndex, symbols: &SymbolTable) -> String {
    let roots = if !vc.narrowed_classes.is_empty() {
        format!(" [{}]", vc.narrowed_classes.join(", "))
    } else if let Some(nc) = &vc.narrowed_class {
        format!(" [{nc}]")
    } else {
        String::new()
    };
    let total = vc.total_candidate_count.max(vc.candidates.len());
    let sample: Vec<String> = vc
        .candidates
        .iter()
        .take(3)
        .map(|c| {
            format!(
                "{}->{}",
                c.class_name,
                label_for_rva(c.resolved_target_rva, pe, rtti, symbols)
            )
        })
        .collect();
    let cand_str = if sample.is_empty() {
        format!("{total} candidate(s)")
    } else if total > sample.len() {
        format!("{} (+{} more)", sample.join(", "), total - sample.len())
    } else {
        sample.join(", ")
    };
    format!(
        "vcall [{:?}{roots}] slot {} (+0x{:x}): {cand_str}",
        vc.confidence, vc.slot_index, vc.slot_offset
    )
}

fn eh_kind_name(eh: EhKind) -> String {
    format!("{eh:?}")
}

/// Disassemble `primary_rva` (or any RVA contained in a discovered function) with full
/// intra-function labels and static graph / RTTI / string comments.
pub fn disassemble_function(
    pe: &Pe64,
    graph: &CallGraph,
    rtti: &RttiIndex,
    symbols: &SymbolTable,
    target_rva: u32,
    opts: &DumpOptions,
) -> Result<DisassembledFunction, DumpError> {
    let gf = graph
        .func(target_rva)
        .or_else(|| graph.func_containing(target_rva))
        .ok_or(DumpError::FunctionNotFound(target_rva))?;

    for chunk in &gf.chunks {
        check_target_unpacked(pe, chunk.start, opts.force_packed)?;
    }

    let primary_rva = gf.primary_rva;
    let va = pe.rva_to_va(primary_rva);
    let name = label_for_rva(primary_rva, pe, rtti, symbols);

    let unwind: Option<&UnwindInfo> = pe
        .func_by_primary(primary_rva)
        .and_then(|rec| rec.unwind.as_ref());
    let prolog_size = unwind.map_or(0, |u| u.prolog_size);
    let stack_alloc_bytes = unwind.map_or(0, UnwindInfo::stack_alloc_bytes);
    let frame_reg = unwind
        .filter(|u| u.frame_reg != 0)
        .map(|u| pe64::reg_name(u.frame_reg).to_string());
    let eh_kind = eh_kind_name(unwind.map_or(EhKind::None, |u| u.eh_kind));

    let vtable_slots: Vec<String> = rtti
        .vtables_containing_func(primary_rva)
        .iter()
        .map(format_vtable_slot_ref)
        .collect();

    // Pass 1: discover all intra-function branch targets for `loc_<rva>:` labels.
    let mut labels = BTreeSet::new();
    for chunk in &gf.chunks {
        let len = chunk.end.saturating_sub(chunk.start) as usize;
        let Some(bytes) = pe.slice_rva(chunk.start, len) else {
            continue;
        };
        let mut decoder = Decoder::with_ip(64, bytes, pe.rva_to_va(chunk.start), DecoderOptions::NONE);
        let mut insn = Instruction::default();
        while decoder.can_decode() {
            decoder.decode_out(&mut insn);
            if matches!(
                insn.flow_control(),
                FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch
            ) {
                if let Some(tgt_rva) = pe.va_to_rva(insn.near_branch_target()) {
                    if tgt_rva != primary_rva && gf.contains_rva(tgt_rva) {
                        labels.insert(tgt_rva);
                    }
                }
            }
        }
    }

    // Index static annotations by instruction site RVA.
    let mut calls_by_site: HashMap<u32, Vec<&CallEdge>> = HashMap::new();
    for edge in graph.calls_from(primary_rva) {
        calls_by_site.entry(edge.site_rva).or_default().push(edge);
    }
    let mut indirect_by_site: HashMap<u32, Vec<&IndirectCallSite>> = HashMap::new();
    for ic in graph.indirect_calls_in(primary_rva) {
        indirect_by_site.entry(ic.site_rva).or_default().push(ic);
    }
    let mut xrefs_by_site: HashMap<u32, Vec<&DataXref>> = HashMap::new();
    for xr in graph.xrefs_from(primary_rva) {
        xrefs_by_site.entry(xr.site_rva).or_default().push(xr);
    }

    // Pass 2: format instructions with IntelFormatter + semantic comments.
    let mut formatter = IntelFormatter::new();
    formatter.options_mut().set_hex_prefix("0x");
    formatter.options_mut().set_hex_suffix("");
    formatter.options_mut().set_uppercase_hex(false);

    let mut chunks = Vec::with_capacity(gf.chunks.len());
    let mut emitted_insns = 0usize;
    let mut truncated = false;
    let mut text_buf = String::new();

    for (chunk_idx, chunk) in gf.chunks.iter().enumerate() {
        let len = chunk.end.saturating_sub(chunk.start) as usize;
        let bytes = pe.slice_rva(chunk.start, len).unwrap_or(&[]);
        let mut decoder = Decoder::with_ip(64, bytes, pe.rva_to_va(chunk.start), DecoderOptions::NONE);
        let mut insn = Instruction::default();
        let mut insns = Vec::new();

        while decoder.can_decode() {
            if let Some(max) = opts.max_insns {
                if emitted_insns >= max {
                    truncated = true;
                    break;
                }
            }
            decoder.decode_out(&mut insn);
            let insn_va = insn.ip();
            let insn_rva = pe.va_to_rva(insn_va).unwrap_or(chunk.start);
            let insn_len = insn.len();
            let rel_off = insn_rva.saturating_sub(chunk.start) as usize;
            let raw_bytes = if opts.include_raw_bytes {
                bytes
                    .get(rel_off..rel_off.saturating_add(insn_len))
                    .map(format_bytes_hex)
            } else {
                None
            };

            text_buf.clear();
            formatter.format(&insn, &mut text_buf);

            let mut comments = Vec::new();

            if let Some(edges) = calls_by_site.get(&insn_rva) {
                for e in edges {
                    let target_lbl = match &e.import {
                        Some(imp) => imp.display_name(),
                        None => label_for_rva(e.callee_rva, pe, rtti, symbols),
                    };
                    let mut tags = Vec::new();
                    if matches!(e.kind, CallKind::TailCall | CallKind::ImportTail) {
                        tags.push("tail");
                    }
                    if e.via_thunk {
                        tags.push("via thunk");
                    }
                    if tags.is_empty() {
                        comments.push(target_lbl);
                    } else {
                        comments.push(format!("{target_lbl} [{}]", tags.join(", ")));
                    }
                }
            }

            if let Some(vc) = rtti.vcall_at(insn_rva) {
                comments.push(format_vcall_comment(vc, pe, rtti, symbols));
            } else if let Some(ics) = indirect_by_site.get(&insn_rva) {
                for ic in ics {
                    let tail = if ic.is_tail { " [tail]" } else { "" };
                    let extra = match (ic.base_reg.as_deref(), ic.slot_offset) {
                        (Some(reg), Some(off)) => format!(" ({reg}+0x{off:x})"),
                        (Some(reg), None) => format!(" ({reg})"),
                        _ => String::new(),
                    };
                    comments.push(format!("indirect {:?}{extra}{tail}", ic.kind));
                }
            }

            if let Some(xrs) = xrefs_by_site.get(&insn_rva) {
                for xr in xrs {
                    match xr.kind {
                        XrefKind::StringRef => {
                            if let Some(lit) = pe.string_at(xr.target_rva) {
                                comments.push(format!("\"{}\"", escape_preview(&lit.value, 64)));
                            }
                        }
                        XrefKind::CodeAddrTaken => {
                            let lbl = label_for_rva(xr.target_rva, pe, rtti, symbols);
                            comments.push(format!("&{lbl}"));
                        }
                        XrefKind::DataRef => {
                            if let Some(vt) = rtti.vtable_at(xr.target_rva) {
                                let lbl = match &vt.base_subobject {
                                    Some(base) => {
                                        format!("{}::`vftable'{{for `{base}`}}", vt.class_name)
                                    }
                                    None => format!("{}::`vftable'", vt.class_name),
                                };
                                comments.push(lbl);
                            } else if let Some(sym) = symbols.name_at(xr.target_rva) {
                                comments.push(sym.to_string());
                            }
                        }
                    }
                }
            }

            if matches!(
                insn.flow_control(),
                FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch
            ) {
                if let Some(tgt_rva) = pe.va_to_rva(insn.near_branch_target()) {
                    if tgt_rva != primary_rva && gf.contains_rva(tgt_rva) {
                        comments.push(format!("-> loc_{tgt_rva:x}"));
                    }
                }
            }

            let comment = if comments.is_empty() {
                None
            } else {
                Some(comments.join(" | "))
            };
            let label = labels.contains(&insn_rva).then(|| format!("loc_{insn_rva:x}"));

            insns.push(DisassembledInsn {
                rva: insn_rva,
                rva_hex: format!("0x{insn_rva:x}"),
                va: insn_va,
                va_hex: format!("0x{insn_va:x}"),
                len: insn_len,
                raw_bytes,
                label,
                text: text_buf.clone(),
                comment,
            });
            emitted_insns += 1;
        }

        chunks.push(DisassembledChunk {
            chunk_index: chunk_idx,
            is_cold: chunk_idx > 0,
            start_rva: chunk.start,
            end_rva: chunk.end,
            start_rva_hex: format!("0x{:x}", chunk.start),
            end_rva_hex: format!("0x{:x}", chunk.end),
            insns,
        });
        if truncated {
            break;
        }
    }

    Ok(DisassembledFunction {
        primary_rva,
        primary_rva_hex: format!("0x{primary_rva:x}"),
        va,
        va_hex: format!("0x{va:x}"),
        name,
        provenance: gf.provenance.as_str().to_string(),
        size_bytes: gf.size_bytes,
        insn_count: gf.insn_count,
        emitted_insns,
        truncated,
        has_cold_chunks: gf.has_cold_chunks,
        prolog_size,
        stack_alloc_bytes,
        frame_reg,
        eh_kind,
        callers_count: graph.callers(primary_rva).len(),
        callees_count: graph.calls_from(primary_rva).len(),
        vtable_slots,
        notes: Vec::new(),
        chunks,
    })
}

/// Cached call annotation supplied to [`disassemble_cached_function`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedCallAnnotation {
    pub target_label: String,
    pub is_tail: bool,
    pub via_thunk: bool,
}

/// Cached indirect call annotation supplied to [`disassemble_cached_function`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedIndirectAnnotation {
    pub kind: String,
    pub base_reg: Option<String>,
    pub slot_offset: Option<u32>,
    pub is_tail: bool,
}

/// Single-function inputs loaded from `callmap.sqlite.v1` for [`disassemble_cached_function`].
#[derive(Debug, Clone)]
pub struct CachedFuncDisasmInput {
    pub primary_rva: u32,
    pub name: String,
    pub provenance: String,
    pub size_bytes: u32,
    pub insn_count: u32,
    pub has_cold_chunks: bool,
    pub prolog_size: u8,
    pub stack_alloc_bytes: u64,
    pub eh_kind: String,
    pub callers_count: usize,
    pub callees_count: usize,
    pub chunks: Vec<AddrRange>,
    pub vtable_slots: Vec<String>,
    pub calls_by_site: HashMap<u32, Vec<CachedCallAnnotation>>,
    pub indirect_by_site: HashMap<u32, Vec<CachedIndirectAnnotation>>,
    pub vcalls_by_site: HashMap<u32, String>,
    pub known_functions: HashSet<u32>,
    pub vtable_labels: HashMap<u32, String>,
    pub symbol_labels: HashMap<u32, String>,
    pub code_labels: HashMap<u32, String>,
}

/// Collect deduplicated RIP-relative target RVAs referenced by non-NOP instructions in `chunks`.
pub fn collect_rip_rel_targets(pe: &Pe64, chunks: &[AddrRange]) -> Vec<u32> {
    let mut seen = BTreeSet::new();
    for chunk in chunks {
        let len = chunk.end.saturating_sub(chunk.start) as usize;
        let Some(bytes) = pe.slice_rva(chunk.start, len) else {
            continue;
        };
        let mut decoder = Decoder::with_ip(64, bytes, pe.rva_to_va(chunk.start), DecoderOptions::NONE);
        let mut insn = Instruction::default();
        while decoder.can_decode() {
            decoder.decode_out(&mut insn);
            if insn.is_ip_rel_memory_operand() && insn.mnemonic() != Mnemonic::Nop {
                if let Some(tgt_rva) = pe.va_to_rva(insn.ip_rel_memory_address()) {
                    seen.insert(tgt_rva);
                }
            }
        }
    }
    seen.into_iter().collect()
}

/// Disassemble one function using slice-only `Pe64` reads and cached metadata annotations,
/// matching [`disassemble_function`]'s output shape and comment ordering.
pub fn disassemble_cached_function(
    pe: &Pe64,
    input: &CachedFuncDisasmInput,
    opts: &DumpOptions,
) -> Result<DisassembledFunction, DumpError> {
    if input.chunks.is_empty() {
        return Err(DumpError::FunctionNotFound(input.primary_rva));
    }
    for chunk in &input.chunks {
        check_target_unpacked(pe, chunk.start, opts.force_packed)?;
    }

    let primary_rva = input.primary_rva;
    let va = pe.rva_to_va(primary_rva);
    let contains_rva = |rva: u32| input.chunks.iter().any(|c| c.start <= rva && rva < c.end);

    let unwind: Option<&UnwindInfo> = pe
        .func_by_primary(primary_rva)
        .and_then(|rec| rec.unwind.as_ref());
    let prolog_size = unwind.map_or(input.prolog_size, |u| u.prolog_size);
    let stack_alloc_bytes = unwind.map_or(input.stack_alloc_bytes, UnwindInfo::stack_alloc_bytes);
    let frame_reg = unwind
        .filter(|u| u.frame_reg != 0)
        .map(|u| pe64::reg_name(u.frame_reg).to_string());
    let eh_kind = unwind
        .map(|u| eh_kind_name(u.eh_kind))
        .unwrap_or_else(|| input.eh_kind.clone());

    // Pass 1: discover all intra-function branch targets for `loc_<rva>:` labels.
    let mut labels = BTreeSet::new();
    for chunk in &input.chunks {
        let len = chunk.end.saturating_sub(chunk.start) as usize;
        let Some(bytes) = pe.slice_rva(chunk.start, len) else {
            continue;
        };
        let mut decoder = Decoder::with_ip(64, bytes, pe.rva_to_va(chunk.start), DecoderOptions::NONE);
        let mut insn = Instruction::default();
        while decoder.can_decode() {
            decoder.decode_out(&mut insn);
            if matches!(
                insn.flow_control(),
                FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch
            ) {
                if let Some(tgt_rva) = pe.va_to_rva(insn.near_branch_target()) {
                    if tgt_rva != primary_rva && contains_rva(tgt_rva) {
                        labels.insert(tgt_rva);
                    }
                }
            }
        }
    }

    // Pass 2: format instructions with IntelFormatter + cached semantic comments.
    let mut formatter = IntelFormatter::new();
    formatter.options_mut().set_hex_prefix("0x");
    formatter.options_mut().set_hex_suffix("");
    formatter.options_mut().set_uppercase_hex(false);

    let mut chunks = Vec::with_capacity(input.chunks.len());
    let mut emitted_insns = 0usize;
    let mut truncated = false;
    let mut text_buf = String::new();

    for (chunk_idx, chunk) in input.chunks.iter().enumerate() {
        let len = chunk.end.saturating_sub(chunk.start) as usize;
        let bytes = pe.slice_rva(chunk.start, len).unwrap_or(&[]);
        let mut decoder = Decoder::with_ip(64, bytes, pe.rva_to_va(chunk.start), DecoderOptions::NONE);
        let mut insn = Instruction::default();
        let mut insns = Vec::new();

        while decoder.can_decode() {
            if let Some(max) = opts.max_insns {
                if emitted_insns >= max {
                    truncated = true;
                    break;
                }
            }
            decoder.decode_out(&mut insn);
            let insn_va = insn.ip();
            let insn_rva = pe.va_to_rva(insn_va).unwrap_or(chunk.start);
            let insn_len = insn.len();
            let rel_off = insn_rva.saturating_sub(chunk.start) as usize;
            let raw_bytes = if opts.include_raw_bytes {
                bytes
                    .get(rel_off..rel_off.saturating_add(insn_len))
                    .map(format_bytes_hex)
            } else {
                None
            };

            text_buf.clear();
            formatter.format(&insn, &mut text_buf);

            let mut comments = Vec::new();

            if let Some(edges) = input.calls_by_site.get(&insn_rva) {
                for e in edges {
                    let mut tags = Vec::new();
                    if e.is_tail {
                        tags.push("tail");
                    }
                    if e.via_thunk {
                        tags.push("via thunk");
                    }
                    if tags.is_empty() {
                        comments.push(e.target_label.clone());
                    } else {
                        comments.push(format!("{} [{}]", e.target_label, tags.join(", ")));
                    }
                }
            }

            if let Some(vc_comment) = input.vcalls_by_site.get(&insn_rva) {
                comments.push(vc_comment.clone());
            } else if let Some(ics) = input.indirect_by_site.get(&insn_rva) {
                for ic in ics {
                    let tail = if ic.is_tail { " [tail]" } else { "" };
                    let extra = match (ic.base_reg.as_deref(), ic.slot_offset) {
                        (Some(reg), Some(off)) => format!(" ({reg}+0x{off:x})"),
                        (Some(reg), None) => format!(" ({reg})"),
                        _ => String::new(),
                    };
                    comments.push(format!("indirect {}{extra}{tail}", ic.kind));
                }
            }

            if insn.is_ip_rel_memory_operand() && insn.mnemonic() != Mnemonic::Nop {
                if let Some(tgt_rva) = pe.va_to_rva(insn.ip_rel_memory_address()) {
                    let flow = insn.flow_control();
                    if matches!(flow, FlowControl::IndirectCall | FlowControl::IndirectBranch) {
                        if pe.import_at_iat(tgt_rva).is_none() {
                            if let Some(vt) = input.vtable_labels.get(&tgt_rva) {
                                comments.push(vt.clone());
                            } else if let Some(sym) = input.symbol_labels.get(&tgt_rva) {
                                comments.push(sym.clone());
                            }
                        }
                    } else if !matches!(
                        flow,
                        FlowControl::Call
                            | FlowControl::ConditionalBranch
                            | FlowControl::UnconditionalBranch
                    ) {
                        if let Some(lit) = pe.string_at(tgt_rva) {
                            comments.push(format!("\"{}\"", escape_preview(&lit.value, 64)));
                        } else if input.known_functions.contains(&tgt_rva)
                            || (insn.mnemonic() == Mnemonic::Lea && pe.is_exec_rva(tgt_rva))
                        {
                            let lbl = input
                                .code_labels
                                .get(&tgt_rva)
                                .cloned()
                                .unwrap_or_else(|| format!("sub_{tgt_rva:x}"));
                            comments.push(format!("&{lbl}"));
                        } else if let Some(vt) = input.vtable_labels.get(&tgt_rva) {
                            comments.push(vt.clone());
                        } else if let Some(sym) = input.symbol_labels.get(&tgt_rva) {
                            comments.push(sym.clone());
                        }
                    }
                }
            }

            if matches!(
                insn.flow_control(),
                FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch
            ) {
                if let Some(tgt_rva) = pe.va_to_rva(insn.near_branch_target()) {
                    if tgt_rva != primary_rva && contains_rva(tgt_rva) {
                        comments.push(format!("-> loc_{tgt_rva:x}"));
                    }
                }
            }

            let comment = if comments.is_empty() {
                None
            } else {
                Some(comments.join(" | "))
            };
            let label = labels.contains(&insn_rva).then(|| format!("loc_{insn_rva:x}"));

            insns.push(DisassembledInsn {
                rva: insn_rva,
                rva_hex: format!("0x{insn_rva:x}"),
                va: insn_va,
                va_hex: format!("0x{insn_va:x}"),
                len: insn_len,
                raw_bytes,
                label,
                text: text_buf.clone(),
                comment,
            });
            emitted_insns += 1;
        }

        chunks.push(DisassembledChunk {
            chunk_index: chunk_idx,
            is_cold: chunk_idx > 0,
            start_rva: chunk.start,
            end_rva: chunk.end,
            start_rva_hex: format!("0x{:x}", chunk.start),
            end_rva_hex: format!("0x{:x}", chunk.end),
            insns,
        });
        if truncated {
            break;
        }
    }

    Ok(DisassembledFunction {
        primary_rva,
        primary_rva_hex: format!("0x{primary_rva:x}"),
        va,
        va_hex: format!("0x{va:x}"),
        name: input.name.clone(),
        provenance: input.provenance.clone(),
        size_bytes: input.size_bytes,
        insn_count: input.insn_count,
        emitted_insns,
        truncated,
        has_cold_chunks: input.has_cold_chunks,
        prolog_size,
        stack_alloc_bytes,
        frame_reg,
        eh_kind,
        callers_count: input.callers_count,
        callees_count: input.callees_count,
        vtable_slots: input.vtable_slots.clone(),
        notes: Vec::new(),
        chunks,
    })
}

/// Render a [`DisassembledFunction`] as Ghidra/IDA-style annotated Intel assembly text.
pub fn render_disasm_text(func: &DisassembledFunction) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "; ===========================================================================");
    let _ = writeln!(
        out,
        "; Function: {} ({} / {})",
        func.name, func.primary_rva_hex, func.va_hex
    );
    let frame = match &func.frame_reg {
        Some(r) => format!("frame={r}"),
        None => "frame=none".to_string(),
    };
    let _ = writeln!(
        out,
        "; Provenance: {} | Size: {} B | Insns: {} | Chunks: {} | Callers: {} | Callees: {}",
        func.provenance,
        func.size_bytes,
        func.insn_count,
        func.chunks.len(),
        func.callers_count,
        func.callees_count
    );
    let _ = writeln!(
        out,
        "; Unwind: prolog={} B | stack=0x{:x} | {frame} | EH: {}",
        func.prolog_size, func.stack_alloc_bytes, func.eh_kind
    );
    if !func.vtable_slots.is_empty() {
        let _ = writeln!(out, "; Vtable slots: {}", func.vtable_slots.join(", "));
    }
    for note in &func.notes {
        let _ = writeln!(out, "; Note: {note}");
    }
    let _ = writeln!(out, "; ===========================================================================");

    let has_bytes = func
        .chunks
        .iter()
        .flat_map(|c| &c.insns)
        .any(|i| i.raw_bytes.is_some());

    for chunk in &func.chunks {
        if chunk.is_cold {
            let _ = writeln!(
                out,
                "\n; --- cold chunk #{} ({}..{}) ---",
                chunk.chunk_index, chunk.start_rva_hex, chunk.end_rva_hex
            );
        }
        for insn in &chunk.insns {
            if let Some(lbl) = &insn.label {
                let _ = writeln!(out, "{lbl}:");
            }
            if has_bytes {
                let b = insn.raw_bytes.as_deref().unwrap_or("");
                let _ = write!(out, "  {:<12} {:<8} {:<24} {:<36}", insn.va_hex, insn.rva_hex, b, insn.text);
            } else {
                let _ = write!(out, "  {:<12} {:<8} {:<36}", insn.va_hex, insn.rva_hex, insn.text);
            }
            if let Some(cmt) = &insn.comment {
                let _ = writeln!(out, " ; {cmt}");
            } else {
                out.push('\n');
            }
        }
    }
    if func.truncated {
        let _ = writeln!(
            out,
            "; ... truncated after {} instruction(s) (pass higher --max-insns to see more)",
            func.emitted_insns
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use pe64::{
        IMAGE_FILE_MACHINE_AMD64, IMAGE_SCN_CNT_CODE, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ,
        PE32PLUS_MAGIC,
    };

    fn build_synthetic_pe(sections: &[(&str, u32, u32, Vec<u8>)]) -> Vec<u8> {
        let e_lfanew = 0x80usize;
        let opt_size = 0xF0usize;
        let sec_table_off = e_lfanew + 24 + opt_size;
        let headers_raw_end = (sec_table_off + sections.len() * 40 + 0x1FF) & !0x1FF;

        let mut buf = vec![0u8; headers_raw_end];
        buf[0..2].copy_from_slice(b"MZ");
        buf[0x3C..0x40].copy_from_slice(&(e_lfanew as u32).to_le_bytes());
        buf[e_lfanew..e_lfanew + 4].copy_from_slice(b"PE\0\0");
        let coff = e_lfanew + 4;
        buf[coff..coff + 2].copy_from_slice(&IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
        buf[coff + 2..coff + 4].copy_from_slice(&(sections.len() as u16).to_le_bytes());
        buf[coff + 16..coff + 18].copy_from_slice(&(opt_size as u16).to_le_bytes());
        buf[coff + 18..coff + 20].copy_from_slice(&0x0022u16.to_le_bytes());

        let opt = coff + 20;
        buf[opt..opt + 2].copy_from_slice(&PE32PLUS_MAGIC.to_le_bytes());
        buf[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
        buf[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
        buf[opt + 60..opt + 64].copy_from_slice(&(headers_raw_end as u32).to_le_bytes());
        buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());

        let mut max_end = headers_raw_end as u32;
        for (i, (name, rva, chars, data)) in sections.iter().enumerate() {
            let raw_ptr = buf.len() as u32;
            let aligned_len = (data.len() + 0x1FF) & !0x1FF;
            buf.extend_from_slice(data);
            buf.resize(raw_ptr as usize + aligned_len, 0);

            let s = sec_table_off + i * 40;
            let name_bytes = name.as_bytes();
            let copy_len = name_bytes.len().min(8);
            buf[s..s + copy_len].copy_from_slice(&name_bytes[..copy_len]);
            buf[s + 8..s + 12].copy_from_slice(&(data.len() as u32).to_le_bytes());
            buf[s + 12..s + 16].copy_from_slice(&rva.to_le_bytes());
            buf[s + 16..s + 20].copy_from_slice(&(aligned_len as u32).to_le_bytes());
            buf[s + 20..s + 24].copy_from_slice(&raw_ptr.to_le_bytes());
            buf[s + 36..s + 40].copy_from_slice(&chars.to_le_bytes());
            let end = (rva + data.len() as u32 + 0xFFF) & !0xFFF;
            if end > max_end {
                max_end = end;
            }
        }
        buf[opt + 56..opt + 60].copy_from_slice(&max_end.to_le_bytes());
        buf
    }

    #[test]
    fn check_target_unpacked_repeated_and_fail_closed() {
        let mut seed = 0x1234_5678_9ABC_DEF0u64;
        let high_ent: Vec<u8> = (0..0x2000)
            .map(|_| {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                (seed >> 56) as u8
            })
            .collect();
        let exec = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE;
        let raw = build_synthetic_pe(&[
            (".text", 0x1000, exec, vec![0x90u8; 0x2000]),
            (".enc", 0x3000, exec, high_ent),
            (".bind", 0x5000, exec, vec![0xC3u8; 0x200]),
        ]);
        let pe = Pe64::from_bytes(raw).expect("parse synthetic PE");

        for _ in 0..1_000 {
            check_target_unpacked(&pe, 0x1000, false).expect(".text should be unpacked");
            let enc_err = check_target_unpacked(&pe, 0x3000, false)
                .expect_err("high-entropy .enc must be refused");
            assert!(
                matches!(enc_err, DumpError::PackedOrEncrypted { ref section, ref reason }
                    if section == ".enc" && reason.contains("high entropy")),
                "unexpected error: {enc_err:?}"
            );
            let bind_err = check_target_unpacked(&pe, 0x5000, false)
                .expect_err(".bind must be refused");
            assert!(
                matches!(bind_err, DumpError::PackedOrEncrypted { ref section, ref reason }
                    if section == ".bind" && reason.contains("SteamStub")),
                "unexpected error: {bind_err:?}"
            );
        }

        check_target_unpacked(&pe, 0x3000, true).expect("force_packed overrides .enc");
        check_target_unpacked(&pe, 0x5000, true).expect("force_packed overrides .bind");
        assert!(matches!(
            check_target_unpacked(&pe, 0x9000, false),
            Err(DumpError::Message(_))
        ));
    }
}
