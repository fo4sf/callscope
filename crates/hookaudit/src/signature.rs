//! Verified-unique IDA-style masked byte signature generator and parallel executable-section
//! pattern scanner built on `iced-x86` [`iced_x86::ConstantOffsets`], [`pe64::Pe64`],
//! [`graph::CallGraph`], and optional [`rtti::RttiIndex`].

use std::fmt;

use graph::CallGraph;
use iced_x86::{Code, Decoder, DecoderOptions, FlowControl};
use pe64::Pe64;
use rayon::prelude::*;
use rtti::RttiIndex;
use serde::{Deserialize, Serialize};

use crate::detour::resolve_chunk_bounds;

/// Parallel chunk size (64 KiB) used when scanning large executable sections with `rayon`.
const PAR_SCAN_CHUNK_BYTES: usize = 64 * 1024;

/// Maximum match RVAs stored in [`SignatureResult::match_rvas`] to prevent runaway JSON output
/// on pathological patterns.
const MAX_STORED_MATCH_RVAS: usize = 256;

/// Configuration options for [`generate_signature`] and [`generate_signature_with_rtti`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureOptions {
    /// Minimum prefix length in bytes before declaring a match unique (default: `12`).
    pub min_len: usize,
    /// Maximum prefix length in bytes to emit (default: `64`).
    pub max_len: usize,
    /// If true, also mask 4-byte and 8-byte non-branch immediate constants (default: `false`;
    /// `DIR64`-relocated and absolute VA immediates are always masked regardless).
    pub mask_large_immediates: bool,
    /// If true, also mask non-RIP memory displacements such as stack/struct offsets (default: `false`;
    /// opcodes, ModRM, and stack offsets remain solid by default).
    pub mask_memory_displacements: bool,
    /// Stop growing the signature at the end of the containing function chunk instead of bleeding
    /// into padding or adjacent functions (default: `true`).
    pub stop_at_chunk_end: bool,
    /// Maximum number of [`AnchorSuggestion`] entries generated when `is_unique == false` (default: `8`).
    pub max_anchor_suggestions: usize,
}

impl Default for SignatureOptions {
    fn default() -> Self {
        Self {
            min_len: 12,
            max_len: 64,
            mask_large_immediates: false,
            mask_memory_displacements: false,
            stop_at_chunk_end: true,
            max_anchor_suggestions: 8,
        }
    }
}

/// Errors returned by [`parse_pattern`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatternError {
    EmptyPattern,
    AllWildcards,
    InvalidToken(String),
}

impl fmt::Display for PatternError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PatternError::EmptyPattern => write!(f, "byte pattern is empty"),
            PatternError::AllWildcards => {
                write!(f, "byte pattern contains only wildcards and no solid bytes")
            }
            PatternError::InvalidToken(tok) => {
                write!(f, "invalid IDA byte pattern token: `{tok}`")
            }
        }
    }
}

impl std::error::Error for PatternError {}

/// Parsed IDA-style masked byte pattern (`Some(byte)` = exact match, `None` = wildcard `?`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ParsedPattern {
    pub bytes: Vec<Option<u8>>,
}

impl ParsedPattern {
    /// Create a [`ParsedPattern`] from raw masked byte entries.
    pub fn from_bytes(bytes: Vec<Option<u8>>) -> Self {
        Self { bytes }
    }

    /// Pattern length in bytes.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// True if empty.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Number of solid (exact) bytes.
    pub fn solid_count(&self) -> usize {
        self.bytes.iter().filter(|b| b.is_some()).count()
    }

    /// Number of wildcard (`?`) bytes.
    pub fn wildcard_count(&self) -> usize {
        self.bytes.iter().filter(|b| b.is_none()).count()
    }

    /// Format as an uppercase IDA-style space-separated pattern (e.g. `"48 8D 05 ? ? ? ?"`).
    pub fn format_ida(&self) -> String {
        let mut out = String::with_capacity(self.bytes.len() * 3);
        for (i, b) in self.bytes.iter().enumerate() {
            if i > 0 {
                out.push(' ');
            }
            match b {
                Some(v) => {
                    use std::fmt::Write as _;
                    let _ = write!(out, "{v:02X}");
                }
                None => out.push('?'),
            }
        }
        out
    }
}

/// Parse an IDA-style masked byte pattern string (accepts `?` and `??` wildcards and uppercase/lowercase hex).
pub fn parse_pattern(pattern_str: &str) -> Result<ParsedPattern, PatternError> {
    let mut bytes = Vec::new();
    let mut has_solid = false;

    for tok in pattern_str.split_whitespace() {
        if tok == "?" || tok == "??" {
            bytes.push(None);
        } else if tok.len() == 2 {
            let v = u8::from_str_radix(tok, 16)
                .map_err(|_| PatternError::InvalidToken(tok.to_string()))?;
            bytes.push(Some(v));
            has_solid = true;
        } else {
            return Err(PatternError::InvalidToken(tok.to_string()));
        }
    }

    if bytes.is_empty() {
        return Err(PatternError::EmptyPattern);
    }
    if !has_solid {
        return Err(PatternError::AllWildcards);
    }

    Ok(ParsedPattern { bytes })
}

/// Scan ALL executable sections of `pe` for every occurrence of `pat`, returning sorted match RVAs.
///
/// Uses a fast solid-byte prefilter and parallelizes large executable sections via `rayon`.
pub fn scan_parsed_pattern(pe: &Pe64, pat: &ParsedPattern) -> Vec<u32> {
    let pat_len = pat.bytes.len();
    if pat_len == 0 {
        return Vec::new();
    }

    let solid_positions: Vec<(usize, u8)> = pat
        .bytes
        .iter()
        .enumerate()
        .filter_map(|(i, b)| b.map(|v| (i, v)))
        .collect();
    if solid_positions.is_empty() {
        return Vec::new();
    }

    let (first_off, first_val) = solid_positions[0];
    let (last_off, last_val) = solid_positions[solid_positions.len() - 1];
    let rest = if solid_positions.len() > 2 {
        &solid_positions[1..solid_positions.len() - 1]
    } else {
        &[]
    };

    let exec_secs = pe.exec_sections();
    if exec_secs.is_empty() {
        return Vec::new();
    }

    // Build parallel scan tasks: (section_rva, slice, start_offset_within_slice, end_start_exclusive).
    let mut tasks: Vec<(u32, &[u8], usize, usize)> = Vec::new();
    for sec in exec_secs {
        let data = pe.section_bytes(sec);
        if data.len() < pat_len {
            continue;
        }
        let max_start = data.len() - pat_len + 1;
        if max_start <= PAR_SCAN_CHUNK_BYTES {
            tasks.push((sec.virtual_address, data, 0, max_start));
        } else {
            let mut s = 0usize;
            while s < max_start {
                let e = (s + PAR_SCAN_CHUNK_BYTES).min(max_start);
                tasks.push((sec.virtual_address, data, s, e));
                s = e;
            }
        }
    }

    let mut matches: Vec<u32> = if tasks.len() == 1 {
        let (base_rva, data, start, end) = tasks[0];
        scan_slice_range(
            base_rva, data, start, end, first_off, first_val, last_off, last_val, rest,
        )
    } else {
        tasks
            .into_par_iter()
            .flat_map_iter(|(base_rva, data, start, end)| {
                scan_slice_range(
                    base_rva, data, start, end, first_off, first_val, last_off, last_val, rest,
                )
            })
            .collect()
    };

    matches.sort_unstable();
    matches
}

#[allow(clippy::too_many_arguments)]
#[inline]
fn scan_slice_range(
    base_rva: u32,
    data: &[u8],
    start: usize,
    end: usize,
    first_off: usize,
    first_val: u8,
    last_off: usize,
    last_val: u8,
    rest: &[(usize, u8)],
) -> Vec<u32> {
    let mut found = Vec::new();
    let mut pos = start;
    while pos < end {
        if data[pos + first_off] == first_val && data[pos + last_off] == last_val {
            let mut ok = true;
            for &(off, val) in rest {
                if data[pos + off] != val {
                    ok = false;
                    break;
                }
            }
            if ok {
                found.push(base_rva.saturating_add(pos as u32));
            }
        }
        pos += 1;
    }
    found
}

/// Scan ALL executable sections of `pe` for an IDA-style masked byte pattern string
/// (e.g. `"48 89 5C 24 ? 48 8D 05 ? ? ? ?"`), returning sorted matching RVAs.
///
/// Returns an empty `Vec` if `pattern_str` is empty, malformed, or all wildcards.
pub fn scan_pattern(pe: &Pe64, pattern_str: &str) -> Vec<u32> {
    match parse_pattern(pattern_str) {
        Ok(pat) => scan_parsed_pattern(pe, &pat),
        Err(_) => Vec::new(),
    }
}

/// Category of an alternative resolution anchor emitted when a direct function-body signature
/// is non-unique (e.g. ICF byte-identical twins).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AnchorKind {
    /// Unique signature at a direct `call rel32` / `jmp rel32` caller site targeting the function.
    CallerSite,
    /// Unique string literal referenced by the function or one of its callers.
    StringXref,
    /// MSVC RTTI vtable slot (class + primary/secondary subobject offset + slot index).
    VtableSlot,
    /// `DIR64` data-section function pointer table entry pointing to the function.
    DataPointerTable,
    /// Unique signature at a `lea reg, [rip+target]` address-taken site.
    AddrTakenSite,
    /// Exported PE symbol resolvable cleanly by name via the export directory.
    ExportSymbol,
    /// Adjacent unique function in the same executable section with fixed byte delta to target.
    AdjacentFunction,
}

/// Actionable alternative anchoring strategy suggested when a function signature is non-unique.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorSuggestion {
    /// Anchor strategy category.
    pub kind: AnchorKind,
    /// RVA of the anchor site (caller site, string RVA, vtable slot RVA, export RVA, or neighbor RVA).
    pub anchor_rva: u32,
    /// Signed byte delta from `anchor_rva` to `target_rva` (when positionally related; `0` otherwise).
    pub delta_to_target: i64,
    /// Optional verified-unique IDA-style signature at the anchor site.
    pub pattern: Option<String>,
    /// Human-readable guidance explaining how to resolve `target_rva` from this anchor.
    pub description: String,
}

/// Verified IDA-style masked byte signature result for a target RVA.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureResult {
    /// Target RVA for which the signature was generated.
    pub target_rva: u32,
    /// IDA-style space-separated masked byte pattern (e.g. `"53 56 57 48 83 EC 20 48 8B D9 8B F2"`).
    pub pattern: String,
    /// Byte length of `pattern`.
    pub byte_len: usize,
    /// Number of solid (exact) bytes in `pattern`.
    pub solid_bytes: usize,
    /// Number of masked (`?`) wildcard bytes in `pattern`.
    pub wildcard_bytes: usize,
    /// Number of decoded x86-64 instructions covered by `pattern`.
    pub insn_count: usize,
    /// Total matches found across ALL executable sections of the PE image.
    pub match_count: usize,
    /// True iff `match_count == 1` and the sole match is `target_rva`.
    pub is_unique: bool,
    /// Sorted matching RVAs across executable sections (capped at 256 entries).
    pub match_rvas: Vec<u32>,
    /// Matching RVAs other than `target_rva` (non-empty when `match_count >= 2`).
    pub duplicate_rvas: Vec<u32>,
    /// Exact ICF duplicate cluster RVAs from `CallGraph::icf_group_for`, if any.
    pub icf_group_rvas: Vec<u32>,
    /// RIP-masked ICF duplicate cluster RVAs from `CallGraph::masked_icf_group_for`, if any.
    pub masked_icf_group_rvas: Vec<u32>,
    /// Actionable caller/string/vtable/export/neighbor anchor suggestions when `is_unique == false`.
    pub anchor_suggestions: Vec<AnchorSuggestion>,
}

impl SignatureResult {
    /// Serialize to compact JSON.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    /// Serialize to pretty-printed JSON.
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Deserialize from JSON.
    pub fn from_json(s: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(s)
    }
}

/// Decoded masked instruction stream prefix starting at `start_rva`.
struct MaskedPrefix {
    bytes: Vec<Option<u8>>,
    /// Cumulative byte lengths at each decoded instruction boundary (`boundaries[k]` after `k+1` insns).
    boundaries: Vec<usize>,
}

/// Decode and mask up to `max_len` bytes starting at `start_rva`, using `iced-x86`
/// [`iced_x86::ConstantOffsets`] and `pe.is_dir64_reloc`.
fn build_masked_prefix(
    pe: &Pe64,
    graph: &CallGraph,
    start_rva: u32,
    opts: &SignatureOptions,
) -> MaskedPrefix {
    if !pe.is_exec_rva(start_rva) || opts.max_len == 0 {
        return MaskedPrefix {
            bytes: Vec::new(),
            boundaries: Vec::new(),
        };
    }

    let (owner_rva, chunk_end) = resolve_chunk_bounds(pe, graph, start_rva);
    let sec_end = pe
        .section_of_rva(start_rva)
        .map(|s| s.virtual_address.saturating_add(s.file_backed_size()))
        .unwrap_or(start_rva);

    let limit_end = if opts.stop_at_chunk_end && chunk_end > start_rva {
        chunk_end.min(sec_end)
    } else {
        sec_end
    };

    let avail = (limit_end.saturating_sub(start_rva) as usize).min(opts.max_len.saturating_add(15));
    let Some(raw) = pe.slice_rva(start_rva, avail) else {
        return MaskedPrefix {
            bytes: Vec::new(),
            boundaries: Vec::new(),
        };
    };

    let owner_chunks = owner_rva
        .and_then(|p| graph.func(p))
        .map(|f| f.chunks.as_slice())
        .unwrap_or(&[]);

    let base_va = pe.rva_to_va(start_rva);
    let mut decoder = Decoder::with_ip(64, raw, base_va, DecoderOptions::NONE);
    let mut out: Vec<Option<u8>> = Vec::with_capacity(opts.max_len);
    let mut boundaries: Vec<usize> = Vec::new();

    while decoder.can_decode() && out.len() < opts.max_len {
        let insn = decoder.decode();
        if insn.is_invalid() {
            break;
        }
        let off = (insn.ip() - base_va) as usize;
        let len = insn.len();
        if off + len > raw.len() {
            break;
        }
        // Stop before bleeding into inter-function `int3` padding if we already have bytes.
        if insn.code() == Code::Int3 && !out.is_empty() {
            break;
        }
        // Keep signatures strictly within `opts.max_len` unless this is the very first instruction.
        if out.len() + len > opts.max_len && !out.is_empty() {
            break;
        }

        let insn_rva = start_rva.saturating_add(off as u32);
        let insn_bytes = &raw[off..off + len];
        let mut solid = vec![true; len];
        let coff = decoder.get_constant_offsets(&insn);

        // 1. Always mask RIP-relative memory displacements (`[rip + disp32]`);
        //    optionally mask non-RIP memory displacements when configured.
        if coff.has_displacement()
            && (insn.is_ip_rel_memory_operand() || opts.mask_memory_displacements)
        {
            mask_span(&mut solid, coff.displacement_offset(), coff.displacement_size());
        }

        // 2. Always mask near-branch `rel32` offsets (`call rel32`, `jmp rel32`, `jcc rel32`),
        //    and mask `rel8` branch offsets whenever the branch leaves the function's chunks.
        let fc = insn.flow_control();
        let is_near_branch = matches!(
            fc,
            FlowControl::Call | FlowControl::UnconditionalBranch | FlowControl::ConditionalBranch
        ) || (fc == FlowControl::XbeginXabortXend && coff.immediate_size() >= 4);
        if is_near_branch && coff.has_immediate() {
            let imm_sz = coff.immediate_size();
            let target_rva = pe.va_to_rva(insn.near_branch_target());
            let leaves_func = match target_rva {
                Some(t) if !owner_chunks.is_empty() => !owner_chunks.iter().any(|c| c.contains(t)),
                _ => true,
            };
            if imm_sz >= 4 || leaves_func {
                mask_span(&mut solid, coff.immediate_offset(), imm_sz);
            }
        } else if coff.has_immediate() {
            let imm_sz = coff.immediate_size();
            // Mask absolute 64-bit in-image VA immediates (e.g. `mov rax, imm64`),
            // and optionally 4+/8-byte constants when `mask_large_immediates` is enabled.
            if (imm_sz == 8 && pe.va_to_rva(insn.immediate64()).is_some())
                || (opts.mask_large_immediates && imm_sz >= 4)
            {
                mask_span(&mut solid, coff.immediate_offset(), imm_sz);
            }
        }

        if opts.mask_large_immediates && coff.has_immediate2() && coff.immediate_size2() >= 4 {
            mask_span(&mut solid, coff.immediate_offset2(), coff.immediate_size2());
        }

        // 3. Always mask any `IMAGE_REL_BASED_DIR64` relocation overlapping this instruction.
        for i in 0..len {
            if pe.is_dir64_reloc(insn_rva.saturating_add(i as u32)) {
                mask_span(&mut solid, i, 8);
            }
        }

        for (i, &b) in insn_bytes.iter().enumerate() {
            out.push(if solid[i] { Some(b) } else { None });
        }
        boundaries.push(out.len());
    }

    MaskedPrefix {
        bytes: out,
        boundaries,
    }
}

#[inline]
fn mask_span(solid: &mut [bool], start: usize, len: usize) {
    let end = start.saturating_add(len).min(solid.len());
    for slot in solid.iter_mut().take(end).skip(start) {
        *slot = false;
    }
}

/// Find the shortest verified-unique masked signature prefix for `target_rva` without generating
/// recursive anchor suggestions (used internally by both [`generate_signature_with_rtti`] and
/// anchor-site signature verification).
fn generate_core_signature(
    pe: &Pe64,
    graph: &CallGraph,
    target_rva: u32,
    opts: &SignatureOptions,
) -> (ParsedPattern, usize, Vec<u32>) {
    let prefix = build_masked_prefix(pe, graph, target_rva, opts);
    if prefix.bytes.is_empty() {
        return (ParsedPattern::from_bytes(Vec::new()), 0, Vec::new());
    }

    let min_len = opts.min_len.max(1).min(opts.max_len.max(1));
    let mut candidate_indices: Vec<usize> = prefix
        .boundaries
        .iter()
        .enumerate()
        .filter_map(|(idx, &b_len)| if b_len >= min_len { Some(idx) } else { None })
        .collect();

    // If the entire function chunk is shorter than `min_len`, test its complete length.
    if candidate_indices.is_empty() && !prefix.boundaries.is_empty() {
        candidate_indices.push(prefix.boundaries.len() - 1);
    }

    let mut last_pat = ParsedPattern::from_bytes(Vec::new());
    let mut last_insns = 0usize;
    let mut last_matches = Vec::new();

    for idx in candidate_indices {
        let len = prefix.boundaries[idx];
        let pat = ParsedPattern::from_bytes(prefix.bytes[..len].to_vec());
        if pat.solid_count() == 0 {
            continue;
        }
        let matches = scan_parsed_pattern(pe, &pat);
        if matches.len() == 1 && matches[0] == target_rva {
            return (pat, idx + 1, matches);
        }
        last_pat = pat;
        last_insns = idx + 1;
        last_matches = matches;
    }

    (last_pat, last_insns, last_matches)
}

/// Generate a verified-unique IDA-style masked byte signature for `target_rva` across all
/// executable sections in `pe`, with automatic ICF duplicate detection and anchor suggestions.
pub fn generate_signature(
    pe: &Pe64,
    graph: &CallGraph,
    target_rva: u32,
    opts: &SignatureOptions,
) -> SignatureResult {
    generate_signature_with_rtti(pe, graph, None, target_rva, opts)
}

/// Same as [`generate_signature`], additionally leveraging `rtti` (when `Some`) to emit
/// primary/secondary vtable slot anchors when `target_rva`'s body is non-unique.
pub fn generate_signature_with_rtti(
    pe: &Pe64,
    graph: &CallGraph,
    rtti: Option<&RttiIndex>,
    target_rva: u32,
    opts: &SignatureOptions,
) -> SignatureResult {
    let icf_group_rvas = graph
        .icf_group_for(target_rva)
        .map(|g| g.rvas.clone())
        .unwrap_or_default();
    let masked_icf_group_rvas = graph
        .masked_icf_group_for(target_rva)
        .map(|g| g.rvas.clone())
        .unwrap_or_default();

    let (pat, insn_count, matches) = generate_core_signature(pe, graph, target_rva, opts);
    let match_count = matches.len();
    let is_unique = match_count == 1 && matches.first().copied() == Some(target_rva);

    let stored_matches: Vec<u32> = matches.iter().copied().take(MAX_STORED_MATCH_RVAS).collect();
    let duplicate_rvas: Vec<u32> = stored_matches
        .iter()
        .copied()
        .filter(|&r| r != target_rva)
        .collect();

    let anchor_suggestions = if is_unique || opts.max_anchor_suggestions == 0 {
        Vec::new()
    } else {
        build_anchor_suggestions(pe, graph, rtti, target_rva, opts)
    };

    SignatureResult {
        target_rva,
        pattern: pat.format_ida(),
        byte_len: pat.len(),
        solid_bytes: pat.solid_count(),
        wildcard_bytes: pat.wildcard_count(),
        insn_count,
        match_count,
        is_unique,
        match_rvas: stored_matches,
        duplicate_rvas,
        icf_group_rvas,
        masked_icf_group_rvas,
        anchor_suggestions,
    }
}

/// Build concrete, verified alternative anchor suggestions (caller sites, string xrefs, vtable
/// slots, `DIR64` pointer tables, address-taken sites, PE exports, and unique adjacent functions)
/// when a function body cannot be uniquely matched directly (e.g. ICF twins or tiny stubs).
fn build_anchor_suggestions(
    pe: &Pe64,
    graph: &CallGraph,
    rtti: Option<&RttiIndex>,
    target_rva: u32,
    opts: &SignatureOptions,
) -> Vec<AnchorSuggestion> {
    let cap = opts.max_anchor_suggestions;
    let mut out = Vec::new();
    let anchor_opts = SignatureOptions {
        min_len: opts.min_len.clamp(8, 16),
        max_len: opts.max_len.min(48),
        mask_large_immediates: opts.mask_large_immediates,
        mask_memory_displacements: opts.mask_memory_displacements,
        stop_at_chunk_end: true,
        max_anchor_suggestions: 0,
    };

    // 1. Direct caller-site anchors (`call rel32` / `jmp rel32`).
    for edge in graph.callers(target_rva) {
        if out.len() >= cap {
            break;
        }
        let (site_pat, _, site_matches) =
            generate_core_signature(pe, graph, edge.site_rva, &anchor_opts);
        let site_unique =
            site_matches.len() == 1 && site_matches.first().copied() == Some(edge.site_rva);
        let (caller_pat, _, caller_matches) = if !site_unique {
            generate_core_signature(pe, graph, edge.caller_rva, &anchor_opts)
        } else {
            (ParsedPattern::from_bytes(Vec::new()), 0, Vec::new())
        };
        let caller_unique =
            caller_matches.len() == 1 && caller_matches.first().copied() == Some(edge.caller_rva);

        let (anchor_rva, pattern, desc) = if site_unique {
            (
                edge.site_rva,
                Some(site_pat.format_ida()),
                format!(
                    "Anchor on {:?} site at 0x{:x} (inside caller 0x{:x}) and follow rel32 operand to 0x{:x}",
                    edge.kind, edge.site_rva, edge.caller_rva, target_rva
                ),
            )
        } else if caller_unique {
            let call_off = i64::from(edge.site_rva) - i64::from(edge.caller_rva);
            (
                edge.caller_rva,
                Some(caller_pat.format_ida()),
                format!(
                    "Anchor on unique caller 0x{:x}, step +0x{:x} to {:?} site 0x{:x}, and resolve rel32 target 0x{:x}",
                    edge.caller_rva, call_off, edge.kind, edge.site_rva, target_rva
                ),
            )
        } else {
            (
                edge.site_rva,
                None,
                format!(
                    "Resolve via {:?} site at 0x{:x} inside caller 0x{:x}",
                    edge.kind, edge.site_rva, edge.caller_rva
                ),
            )
        };

        out.push(AnchorSuggestion {
            kind: AnchorKind::CallerSite,
            anchor_rva,
            delta_to_target: i64::from(target_rva) - i64::from(anchor_rva),
            pattern,
            description: desc,
        });
    }

    // 2. String-xref anchors (referenced directly by `target_rva` or by its callers).
    for lit in graph.strings_referenced_by(pe, target_rva) {
        if out.len() >= cap {
            break;
        }
        out.push(AnchorSuggestion {
            kind: AnchorKind::StringXref,
            anchor_rva: lit.rva,
            delta_to_target: 0,
            pattern: None,
            description: format!(
                "Anchor via string xref {:?} at 0x{:x} referenced inside target function",
                lit.value, lit.rva
            ),
        });
    }
    for edge in graph.callers(target_rva) {
        if out.len() >= cap {
            break;
        }
        for lit in graph.strings_referenced_by(pe, edge.caller_rva) {
            if out.len() >= cap {
                break;
            }
            out.push(AnchorSuggestion {
                kind: AnchorKind::StringXref,
                anchor_rva: lit.rva,
                delta_to_target: 0,
                pattern: None,
                description: format!(
                    "Anchor via string xref {:?} at 0x{:x} in caller 0x{:x}, then follow call at 0x{:x}",
                    lit.value, lit.rva, edge.caller_rva, edge.site_rva
                ),
            });
        }
    }

    // 3. RTTI vtable slot anchors (or raw `DIR64` data pointer anchors when RTTI is not supplied).
    if let Some(rtti_idx) = rtti {
        for slot in rtti_idx.vtables_containing_func(target_rva) {
            if out.len() >= cap {
                break;
            }
            let slot_rva = slot.vtable_rva.saturating_add(slot.byte_offset);
            let adj_note = match slot.adjustor_delta {
                Some(d) => format!(" (via this-adjustor delta {d})"),
                None => String::new(),
            };
            out.push(AnchorSuggestion {
                kind: AnchorKind::VtableSlot,
                anchor_rva: slot_rva,
                delta_to_target: 0,
                pattern: None,
                description: format!(
                    "Resolve via RTTI vtable {} [subobject +0x{:x}] slot {} (+0x{:x}) at 0x{:x}{adj_note}",
                    slot.class_name, slot.subobject_offset, slot.slot_index, slot.byte_offset, slot_rva
                ),
            });
        }
    } else {
        for dp in graph.data_ptrs_to(target_rva) {
            if out.len() >= cap {
                break;
            }
            out.push(AnchorSuggestion {
                kind: AnchorKind::DataPointerTable,
                anchor_rva: dp.ptr_rva,
                delta_to_target: 0,
                pattern: None,
                description: format!(
                    "Resolve via DIR64 data pointer slot at 0x{:x} pointing to 0x{:x}",
                    dp.ptr_rva, target_rva
                ),
            });
        }
    }

    // 4. Address-taken (`lea reg, [rip + target]`) site anchors.
    for xref in graph.addr_taken_by(target_rva) {
        if out.len() >= cap {
            break;
        }
        let (xpat, _, xmatches) = generate_core_signature(pe, graph, xref.site_rva, &anchor_opts);
        let pattern = if xmatches.len() == 1 && xmatches[0] == xref.site_rva {
            Some(xpat.format_ida())
        } else {
            None
        };
        out.push(AnchorSuggestion {
            kind: AnchorKind::AddrTakenSite,
            anchor_rva: xref.site_rva,
            delta_to_target: i64::from(target_rva) - i64::from(xref.site_rva),
            pattern,
            description: format!(
                "Anchor on RIP-relative address-taken instruction at 0x{:x} in function 0x{:x}",
                xref.site_rva, xref.func_rva
            ),
        });
    }

    // 5. PE export symbol anchors (immune to ICF body collisions).
    for name in pe.export_names_at(target_rva) {
        if out.len() >= cap {
            break;
        }
        out.push(AnchorSuggestion {
            kind: AnchorKind::ExportSymbol,
            anchor_rva: target_rva,
            delta_to_target: 0,
            pattern: None,
            description: format!(
                "Resolve uniquely by PE export name `{name}` (RVA 0x{:x})",
                target_rva
            ),
        });
    }

    // 6. Adjacent unique function anchor (fallback especially valuable for uncalled ICF twins).
    if out.len() < cap {
        let target_sec_va = pe.section_of_rva(target_rva).map(|s| s.virtual_address);
        // Find insertion position in sorted `graph.functions`.
        let pos = graph
            .functions
            .partition_point(|f| f.primary_rva < target_rva);

        let mut neighbor_candidates: Vec<u32> = Vec::new();
        // Search up to 3 preceding and 3 following functions in the same section.
        for back in 1..=3 {
            if pos >= back {
                let rva = graph.functions[pos - back].primary_rva;
                if rva != target_rva {
                    neighbor_candidates.push(rva);
                }
            }
        }
        for fwd in 0..=3 {
            if let Some(f) = graph.functions.get(pos + fwd) {
                if f.primary_rva != target_rva {
                    neighbor_candidates.push(f.primary_rva);
                }
            }
        }
        neighbor_candidates
            .sort_unstable_by_key(|&r| (i64::from(target_rva) - i64::from(r)).unsigned_abs());
        neighbor_candidates.dedup();

        for nb_rva in neighbor_candidates {
            if out.len() >= cap {
                break;
            }
            if pe.section_of_rva(nb_rva).map(|s| s.virtual_address) != target_sec_va {
                continue;
            }
            // Skip other members of the same ICF cluster.
            if graph
                .icf_group_for(target_rva)
                .is_some_and(|g| g.rvas.contains(&nb_rva))
            {
                continue;
            }
            let (nb_pat, _, nb_matches) =
                generate_core_signature(pe, graph, nb_rva, &anchor_opts);
            if nb_matches.len() == 1 && nb_matches[0] == nb_rva {
                let delta = i64::from(target_rva) - i64::from(nb_rva);
                let extra_str = graph
                    .strings_referenced_by(pe, nb_rva)
                    .first()
                    .map(|s| format!(" (references string {:?})", s.value))
                    .unwrap_or_default();
                out.push(AnchorSuggestion {
                    kind: AnchorKind::AdjacentFunction,
                    anchor_rva: nb_rva,
                    delta_to_target: delta,
                    pattern: Some(nb_pat.format_ida()),
                    description: format!(
                        "Anchor on adjacent unique function at 0x{:x}{extra_str} with delta {:+#x} to target 0x{:x}",
                        nb_rva, delta, target_rva
                    ),
                });
                // One verified adjacent neighbor anchor suffices unless more room is needed.
                break;
            }
        }
    }

    out
}
