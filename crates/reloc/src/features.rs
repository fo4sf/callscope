//! Parallel per-function feature extraction, `.xdata` unwind signatures,
//! normalized mnemonic histograms, and IDF-weighted constant fingerprinting.

use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, BTreeSet};

use graph::{mask_chunk_rip_bytes, CallGraph, CallKind, GraphFunction, IndirectKind};
use hashbrown::HashMap as FastMap;
use iced_x86::{Decoder, DecoderOptions, Mnemonic, OpKind, Register};
use pe64::Pe64;
use rayon::prelude::*;

/// Fast `hashbrown::HashMap` with explicit `RandomState` hasher (required when
/// `hashbrown` is built with `default-features = false`).
pub(crate) type FastU32Map<V> = FastMap<u32, V, RandomState>;

#[inline]
pub(crate) fn new_u32_map<V>(cap: usize) -> FastU32Map<V> {
    FastMap::with_capacity_and_hasher(cap, RandomState::new())
}

/// Compact `.xdata` unwind profile for structural matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct UnwindSignature {
    pub has_unwind: bool,
    pub prolog_size: u8,
    pub stack_alloc_bytes: u64,
    pub pushed_nonvol_count: u8,
    pub has_frame_reg: bool,
    pub has_ehandler: bool,
    pub has_uhandler: bool,
    pub has_cold_chunks: bool,
}

/// Precomputed structural, byte-signature, CFG, unwind, and semantic features for one function.
#[derive(Debug, Clone)]
pub(crate) struct FunctionFeatures {
    pub primary_rva: u32,
    pub size_bytes: u32,
    pub insn_count: u32,
    pub is_leaf_inferred: bool,
    pub is_thunk: bool,
    /// Number of executable chunks hashed into `masked_digest`.
    pub masked_chunk_count: u32,
    /// Total byte length across all RIP-masked chunks.
    pub masked_len: usize,
    /// Primary 64-bit FNV-1a hash of chunk-segmented RIP-masked bytes (equal to `masked_digest[0]`).
    pub masked_hash: u64,
    /// Compact 256-bit four-lane digest over chunk-segmented RIP-masked bytes (zero heap retention
    /// of duplicated `.text` machine code).
    pub masked_digest: [u64; 4],
    pub mnemonic_hist: BTreeMap<u16, u32>,
    pub mnemonic_bigrams: BTreeMap<u32, u32>,
    pub intra_branch_count: u32,
    pub cond_branch_count: u32,
    pub basic_block_count: u32,
    pub direct_call_count: u32,
    pub tail_call_count: u32,
    pub import_call_count: u32,
    pub vtable_call_count: u32,
    pub other_indirect_call_count: u32,
    pub unwind: UnwindSignature,
    pub imports: BTreeMap<String, u32>,
    pub strings: BTreeSet<(bool, String)>,
    pub constants: BTreeMap<u64, u32>,
}

/// True when two functions have identical non-empty chunk-segmented RIP-masked machine code.
#[inline]
pub(crate) fn exact_masked_equal(a: &FunctionFeatures, b: &FunctionFeatures) -> bool {
    a.masked_len > 0
        && a.masked_len == b.masked_len
        && a.masked_chunk_count == b.masked_chunk_count
        && a.masked_digest == b.masked_digest
}

/// Binary-wide feature index for all functions in one PE image.
pub(crate) struct BinaryFeatures {
    pub by_rva: FastU32Map<FunctionFeatures>,
    pub ordered_rvas: Vec<u32>,
}

impl BinaryFeatures {
    /// Extract features for every function in `graph` in parallel via `rayon`.
    pub(crate) fn extract(pe: &Pe64, graph: &CallGraph) -> Self {
        Self::extract_with_options(pe, graph, false)
    }

    /// Extract features for every function in `graph`, optionally running sequentially
    /// to avoid multi-thread scratch allocations and intermediate `Vec<FunctionFeatures>` spikes
    /// on low-RAM machines.
    pub(crate) fn extract_with_options(pe: &Pe64, graph: &CallGraph, sequential: bool) -> Self {
        let count = graph.functions.len();
        let mut by_rva = new_u32_map(count);
        let mut ordered_rvas = Vec::with_capacity(count);

        if sequential {
            for func in &graph.functions {
                let feat = extract_function_features(pe, graph, func);
                ordered_rvas.push(feat.primary_rva);
                by_rva.insert(feat.primary_rva, feat);
            }
        } else {
            let extracted: Vec<FunctionFeatures> = graph
                .functions
                .par_iter()
                .map(|func| extract_function_features(pe, graph, func))
                .collect();
            for feat in extracted {
                ordered_rvas.push(feat.primary_rva);
                by_rva.insert(feat.primary_rva, feat);
            }
        }
        ordered_rvas.sort_unstable();
        Self {
            by_rva,
            ordered_rvas,
        }
    }

    #[inline]
    pub(crate) fn get(&self, rva: u32) -> Option<&FunctionFeatures> {
        self.by_rva.get(&rva)
    }
}

/// Inverse-document-frequency (IDF) weights for non-trivial immediate constants
/// computed across the combined old + new function corpus.
pub(crate) struct IdfTable {
    weights: FastMap<u64, f64, RandomState>,
    default_weight: f64,
}

impl IdfTable {
    pub(crate) fn build(old: &BinaryFeatures, new: &BinaryFeatures) -> Self {
        let total_docs = (old.ordered_rvas.len() + new.ordered_rvas.len()).max(1) as f64;
        let mut doc_freq: FastMap<u64, u32, RandomState> =
            FastMap::with_capacity_and_hasher(256, RandomState::new());

        for feat in old.by_rva.values().chain(new.by_rva.values()) {
            for &c in feat.constants.keys() {
                *doc_freq.entry(c).or_insert(0) += 1;
            }
        }

        let mut weights: FastMap<u64, f64, RandomState> =
            FastMap::with_capacity_and_hasher(doc_freq.len(), RandomState::new());
        for (c, df) in doc_freq {
            let idf = ((total_docs + 1.0) / (df as f64 + 1.0)).ln() + 1.0;
            let width_scale = constant_width_bonus(c);
            weights.insert(c, idf * width_scale);
        }

        let default_weight = ((total_docs + 1.0) / 2.0).ln() + 1.0;
        Self {
            weights,
            default_weight,
        }
    }

    #[inline]
    pub(crate) fn weight(&self, constant: u64) -> f64 {
        self.weights
            .get(&constant)
            .copied()
            .unwrap_or_else(|| self.default_weight * constant_width_bonus(constant))
    }
}

#[inline]
fn constant_width_bonus(c: u64) -> f64 {
    let abs_val = (c as i64).unsigned_abs().min(c);
    if abs_val >= 0x1_0000 {
        1.5
    } else if abs_val >= 0x100 {
        1.2
    } else {
        0.8
    }
}

/// True if `raw_u64` is a trivial small constant (`-7..=7` in 32-bit or 64-bit signed form).
#[inline]
fn is_trivial_constant(raw_u64: u64) -> bool {
    if raw_u64 < 8 {
        return true;
    }
    let s64 = raw_u64 as i64;
    if (-7..=7).contains(&s64) {
        return true;
    }
    if raw_u64 <= u32::MAX as u64 {
        let s32 = (raw_u64 as u32) as i32;
        if (-7..=7).contains(&s32) {
            return true;
        }
    }
    false
}

/// Canonical import display key (`dll!name` or `dll!#ord`, lowercase DLL name).
pub(crate) fn canonical_import_key(imp: &graph::ResolvedImport) -> String {
    let dll = imp.dll.to_ascii_lowercase();
    match (&imp.name, imp.ordinal) {
        (Some(name), _) => format!("{dll}!{name}"),
        (None, Some(ord)) => format!("{dll}!#{ord}"),
        (None, None) => format!("{dll}!iat_0x{:x}", imp.iat_rva),
    }
}

/// Deterministic four-lane 256-bit streaming digest over chunk-segmented RIP-masked bytes.
///
/// Lane 0 matches the historical 64-bit FNV-1a `masked_hash`; lanes 1..3 use independent
/// seeds, multipliers, and bit rotations so exact masked equality checks need zero retained
/// `.text` buffers.
struct MaskedDigest256 {
    h0: u64,
    h1: u64,
    h2: u64,
    h3: u64,
}

impl MaskedDigest256 {
    #[inline]
    fn new() -> Self {
        Self {
            h0: 0xcbf2_9ce4_8422_2325,
            h1: 0x9e37_79b9_7f4a_7c15,
            h2: 0x243f_6a88_85a3_08d3,
            h3: 0xb7e1_5162_8aed_2a6a,
        }
    }

    #[inline]
    fn write_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            let v = u64::from(b);
            self.h0 ^= v;
            self.h0 = self.h0.wrapping_mul(0x0100_0000_01b3);
            self.h1 = (self.h1 ^ v).wrapping_mul(0x94d0_49bb_1331_11eb).rotate_left(13);
            self.h2 = (self.h2 ^ v).wrapping_mul(0xbf58_476d_1ce4_e5b9).rotate_left(27);
            self.h3 = (self.h3 ^ v).wrapping_mul(0x2545_f491_4f6c_dd1d).rotate_left(31);
        }
    }

    #[inline]
    fn write_chunk(&mut self, chunk: &[u8]) {
        self.write_bytes(&(chunk.len() as u32).to_le_bytes());
        self.write_bytes(chunk);
    }

    #[inline]
    fn finish(self) -> [u64; 4] {
        [self.h0, self.h1, self.h2, self.h3]
    }
}

/// Extract all structural, mnemonic, CFG, unwind, import, string, and constant features
/// for a single [`GraphFunction`].
fn extract_function_features(
    pe: &Pe64,
    graph: &CallGraph,
    func: &GraphFunction,
) -> FunctionFeatures {
    let mut digest = MaskedDigest256::new();
    let mut masked_chunk_count = 0u32;
    let mut masked_len = 0usize;
    let mut mnemonic_hist: BTreeMap<u16, u32> = BTreeMap::new();
    let mut mnemonic_bigrams: BTreeMap<u32, u32> = BTreeMap::new();
    let mut constants: BTreeMap<u64, u32> = BTreeMap::new();

    for &chunk in &func.chunks {
        let Some(bytes) = pe.slice_rva(chunk.start, chunk.len() as usize) else {
            continue;
        };
        let chunk_va = pe.rva_to_va(chunk.start);
        let masked = mask_chunk_rip_bytes(bytes, chunk_va, pe.image_base, &func.chunks);
        masked_len += masked.len();
        masked_chunk_count = masked_chunk_count.saturating_add(1);
        digest.write_chunk(&masked);
        drop(masked);

        let mut decoder = Decoder::with_ip(64, bytes, chunk_va, DecoderOptions::NONE);
        let mut prev_mnem: Option<u16> = None;
        while decoder.can_decode() {
            let insn = decoder.decode();
            if insn.is_invalid() {
                break;
            }
            let mnem = insn.mnemonic();
            // Skip pure alignment padding at tail if present.
            if matches!(mnem, Mnemonic::Nop | Mnemonic::Int3) {
                continue;
            }
            let m_id = mnem as u16;
            *mnemonic_hist.entry(m_id).or_insert(0) += 1;
            if let Some(pm) = prev_mnem {
                let bigram = (u32::from(pm) << 16) | u32::from(m_id);
                *mnemonic_bigrams.entry(bigram).or_insert(0) += 1;
            }
            prev_mnem = Some(m_id);

            // Extract non-trivial immediate constants (excluding stack-frame rsp adjustments & ret imm).
            let is_stack_frame_arith = matches!(mnem, Mnemonic::Add | Mnemonic::Sub)
                && insn.op_count() >= 1
                && insn.op0_register() == Register::RSP;

            if !is_stack_frame_arith && mnem != Mnemonic::Ret {
                for op_idx in 0..insn.op_count() {
                    let raw = match insn.op_kind(op_idx) {
                        OpKind::Immediate8 => Some(u64::from(insn.immediate8())),
                        OpKind::Immediate8_2nd => Some(u64::from(insn.immediate8_2nd())),
                        OpKind::Immediate16 => Some(u64::from(insn.immediate16())),
                        OpKind::Immediate32 => Some(u64::from(insn.immediate32())),
                        OpKind::Immediate64 => Some(insn.immediate64()),
                        OpKind::Immediate8to16 => Some(i64::from(insn.immediate8to16()) as u64),
                        OpKind::Immediate8to32 => Some(i64::from(insn.immediate8to32()) as u64),
                        OpKind::Immediate8to64 => Some(insn.immediate8to64() as u64),
                        OpKind::Immediate32to64 => Some(insn.immediate32to64() as u64),
                        _ => None,
                    };
                    if let Some(val) = raw {
                        if !is_trivial_constant(val) {
                            *constants.entry(val).or_insert(0) += 1;
                        }
                    }
                }
            }

            // Capture arithmetic constants folded into non-RIP, non-stack `lea` displacements
            // (e.g., `lea eax, [rdx + 0x202]`).
            if mnem == Mnemonic::Lea
                && !insn.is_ip_rel_memory_operand()
                && !matches!(insn.memory_base(), Register::RSP | Register::RBP)
            {
                let disp = insn.memory_displacement64();
                if !is_trivial_constant(disp) {
                    *constants.entry(disp).or_insert(0) += 1;
                }
            }
        }
    }

    let masked_digest = digest.finish();
    let masked_hash = masked_digest[0];

    // Intra-function branches & approximate basic block count.
    let branches = graph.intra_branches_in(func.primary_rva);
    let intra_branch_count = branches.len() as u32;
    let cond_branch_count = branches.iter().filter(|b| b.is_conditional).count() as u32;
    let mut bb_starts: BTreeSet<u32> = BTreeSet::new();
    for c in &func.chunks {
        bb_starts.insert(c.start);
    }
    for b in &branches {
        bb_starts.insert(b.target_rva);
        // Instruction following a branch starts a new block.
        bb_starts.insert(b.site_rva.saturating_add(1));
    }
    let basic_block_count = bb_starts.len().max(1) as u32;

    // Outgoing direct / tail / import calls.
    let mut direct_call_count = 0u32;
    let mut tail_call_count = 0u32;
    let mut import_call_count = 0u32;
    let mut imports: BTreeMap<String, u32> = BTreeMap::new();
    for edge in graph.calls_from(func.primary_rva) {
        match edge.kind {
            CallKind::DirectCall => direct_call_count += 1,
            CallKind::TailCall => tail_call_count += 1,
            CallKind::ImportCall | CallKind::ImportTail => {
                import_call_count += 1;
                if let Some(ref imp) = edge.import {
                    *imports.entry(canonical_import_key(imp)).or_insert(0) += 1;
                }
            }
        }
    }

    // Indirect / virtual call counts.
    let mut vtable_call_count = 0u32;
    let mut other_indirect_call_count = 0u32;
    for ic in graph.indirect_calls_in(func.primary_rva) {
        match ic.kind {
            IndirectKind::VtableSlot => vtable_call_count += 1,
            IndirectKind::RipMem | IndirectKind::RegDirect | IndirectKind::OtherMem => {
                other_indirect_call_count += 1;
            }
        }
    }

    // `.xdata` unwind signature.
    let unwind = if let Some(rec) = pe.func_by_primary(func.primary_rva) {
        if let Some(ref u) = rec.unwind {
            UnwindSignature {
                has_unwind: true,
                prolog_size: u.prolog_size,
                stack_alloc_bytes: u.stack_alloc_bytes(),
                pushed_nonvol_count: u.pushed_nonvol_regs().len().min(u8::MAX as usize) as u8,
                has_frame_reg: u.frame_reg != 0,
                has_ehandler: u.has_ehandler(),
                has_uhandler: u.has_uhandler(),
                has_cold_chunks: func.has_cold_chunks,
            }
        } else {
            UnwindSignature {
                has_cold_chunks: func.has_cold_chunks,
                ..UnwindSignature::default()
            }
        }
    } else {
        UnwindSignature {
            has_cold_chunks: func.has_cold_chunks,
            ..UnwindSignature::default()
        }
    };

    // Referenced string literals.
    let strings: BTreeSet<(bool, String)> = graph
        .strings_referenced_by(pe, func.primary_rva)
        .into_iter()
        .map(|s| (s.wide, s.value.clone()))
        .collect();

    FunctionFeatures {
        primary_rva: func.primary_rva,
        size_bytes: func.size_bytes,
        insn_count: func.insn_count,
        is_leaf_inferred: func.is_leaf_inferred,
        is_thunk: func.is_thunk,
        masked_chunk_count,
        masked_len,
        masked_hash,
        masked_digest,
        mnemonic_hist,
        mnemonic_bigrams,
        intra_branch_count,
        cond_branch_count,
        basic_block_count,
        direct_call_count,
        tail_call_count,
        import_call_count,
        vtable_call_count,
        other_indirect_call_count,
        unwind,
        imports,
        strings,
        constants,
    }
}

/// True if two functions both reference strings or imports yet have zero overlap in them
/// (prevents false masked-byte matches between tiny wrappers targeting different strings/imports).
pub(crate) fn has_hard_semantic_conflict(a: &FunctionFeatures, b: &FunctionFeatures) -> bool {
    if !a.strings.is_empty() && !b.strings.is_empty() && a.strings.is_disjoint(&b.strings) {
        return true;
    }
    if !a.imports.is_empty()
        && !b.imports.is_empty()
        && !a.imports.keys().any(|k| b.imports.contains_key(k))
    {
        return true;
    }
    false
}

/// Cosine similarity between two `BTreeMap<K, u32>` histograms.
fn cosine_u32<K: Ord>(a: &BTreeMap<K, u32>, b: &BTreeMap<K, u32>) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let mut dot = 0.0f64;
    let mut norm_a = 0.0f64;
    let mut norm_b = 0.0f64;
    for (k, &va) in a {
        let fa = f64::from(va);
        norm_a += fa * fa;
        if let Some(&vb) = b.get(k) {
            dot += fa * f64::from(vb);
        }
    }
    for &vb in b.values() {
        let fb = f64::from(vb);
        norm_b += fb * fb;
    }
    let denom = norm_a.sqrt() * norm_b.sqrt();
    if denom == 0.0 {
        0.0
    } else {
        (dot / denom).clamp(0.0, 1.0)
    }
}

/// IDF-weighted cosine similarity between two constant histograms.
pub(crate) fn constant_idf_similarity(
    a: &BTreeMap<u64, u32>,
    b: &BTreeMap<u64, u32>,
    idf: &IdfTable,
) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let mut dot = 0.0f64;
    let mut norm_a = 0.0f64;
    let mut norm_b = 0.0f64;
    for (&k, &va) in a {
        let w = idf.weight(k);
        let fa = w * f64::from(va);
        norm_a += fa * fa;
        if let Some(&vb) = b.get(&k) {
            dot += fa * (w * f64::from(vb));
        }
    }
    for (&k, &vb) in b {
        let w = idf.weight(k);
        let fb = w * f64::from(vb);
        norm_b += fb * fb;
    }
    let denom = norm_a.sqrt() * norm_b.sqrt();
    if denom == 0.0 {
        0.0
    } else {
        (dot / denom).clamp(0.0, 1.0)
    }
}

/// Ratio similarity `min(a, b) / max(a, b)` with `(0, 0) -> 1.0`.
#[inline]
fn ratio_sim(a: u64, b: u64) -> f64 {
    if a == b {
        1.0
    } else {
        let mx = a.max(b) as f64;
        if mx == 0.0 {
            1.0
        } else {
            (a.min(b) as f64) / mx
        }
    }
}

/// `.xdata` unwind profile similarity in `[0.0, 1.0]`.
fn unwind_similarity(a: &UnwindSignature, b: &UnwindSignature) -> f64 {
    let mut score = 0.0f64;
    let mut weight = 0.0f64;

    // Presence of unwind record.
    weight += 0.15;
    if a.has_unwind == b.has_unwind {
        score += 0.15;
    }

    // Stack allocation bytes.
    weight += 0.25;
    score += 0.25 * ratio_sim(a.stack_alloc_bytes, b.stack_alloc_bytes);

    // Pushed non-volatile register count.
    weight += 0.20;
    score += 0.20
        * ratio_sim(
            u64::from(a.pushed_nonvol_count),
            u64::from(b.pushed_nonvol_count),
        );

    // Prolog size.
    weight += 0.10;
    score += 0.10 * ratio_sim(u64::from(a.prolog_size), u64::from(b.prolog_size));

    // Frame reg / exception handler / unwind handler / cold chunks.
    weight += 0.30;
    let mut flags_match = 0.0;
    if a.has_frame_reg == b.has_frame_reg {
        flags_match += 0.25;
    }
    if a.has_ehandler == b.has_ehandler {
        flags_match += 0.25;
    }
    if a.has_uhandler == b.has_uhandler {
        flags_match += 0.25;
    }
    if a.has_cold_chunks == b.has_cold_chunks {
        flags_match += 0.25;
    }
    score += 0.30 * flags_match;

    (score / weight).clamp(0.0, 1.0)
}

/// CFG branch & call-profile similarity in `[0.0, 1.0]`.
fn cfg_profile_similarity(a: &FunctionFeatures, b: &FunctionFeatures) -> f64 {
    let dims = [
        ratio_sim(u64::from(a.basic_block_count), u64::from(b.basic_block_count)),
        ratio_sim(u64::from(a.intra_branch_count), u64::from(b.intra_branch_count)),
        ratio_sim(u64::from(a.cond_branch_count), u64::from(b.cond_branch_count)),
        ratio_sim(u64::from(a.direct_call_count), u64::from(b.direct_call_count)),
        ratio_sim(u64::from(a.tail_call_count), u64::from(b.tail_call_count)),
        ratio_sim(u64::from(a.import_call_count), u64::from(b.import_call_count)),
        ratio_sim(u64::from(a.vtable_call_count), u64::from(b.vtable_call_count)),
        ratio_sim(
            u64::from(a.other_indirect_call_count),
            u64::from(b.other_indirect_call_count),
        ),
    ];
    let sum: f64 = dims.iter().sum();
    (sum / dims.len() as f64).clamp(0.0, 1.0)
}

/// Jaccard similarity between two string literal sets.
fn string_set_similarity(a: &BTreeSet<(bool, String)>, b: &BTreeSet<(bool, String)>) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let inter = a.intersection(b).count() as f64;
    let union = a.union(b).count() as f64;
    if union == 0.0 {
        0.0
    } else {
        (inter / union).clamp(0.0, 1.0)
    }
}

/// Compute composite Wave 2 structural + `.xdata` unwind + IDF-weighted constant similarity
/// between two functions in `[0.0, 1.0]`.
pub(crate) fn structural_similarity(
    a: &FunctionFeatures,
    b: &FunctionFeatures,
    idf: &IdfTable,
) -> f64 {
    // Exact chunk-segmented RIP-masked byte equality (when semantically compatible).
    if exact_masked_equal(a, b) && !has_hard_semantic_conflict(a, b) {
        return 0.99;
    }

    let mut total_score = 0.0f64;
    let mut total_weight = 0.0f64;

    // 1. Normalized mnemonic histogram (register-independent).
    let mnem_sim = cosine_u32(&a.mnemonic_hist, &b.mnemonic_hist);
    total_score += 0.26 * mnem_sim;
    total_weight += 0.26;

    // 2. Mnemonic bigram sequence structure.
    if !a.mnemonic_bigrams.is_empty() || !b.mnemonic_bigrams.is_empty() {
        let bi_sim = cosine_u32(&a.mnemonic_bigrams, &b.mnemonic_bigrams);
        total_score += 0.18 * bi_sim;
        total_weight += 0.18;
    }

    // 3. Size & instruction count ratio.
    let size_sim = 0.5 * ratio_sim(u64::from(a.size_bytes), u64::from(b.size_bytes))
        + 0.5 * ratio_sim(u64::from(a.insn_count), u64::from(b.insn_count));
    total_score += 0.14 * size_sim;
    total_weight += 0.14;

    // 4. CFG / branch / call-profile counts.
    let cfg_sim = cfg_profile_similarity(a, b);
    total_score += 0.14 * cfg_sim;
    total_weight += 0.14;

    // 5. `.xdata` unwind signature.
    let unw_sim = unwind_similarity(&a.unwind, &b.unwind);
    total_score += 0.12 * unw_sim;
    total_weight += 0.12;

    // 6. IDF-weighted rare immediate / LEA constants (active whenever either has constants).
    if !a.constants.is_empty() || !b.constants.is_empty() {
        let c_sim = constant_idf_similarity(&a.constants, &b.constants, idf);
        total_score += 0.30 * c_sim;
        total_weight += 0.30;
    }

    // 7. Import-call target multiset (active whenever either calls imports).
    if !a.imports.is_empty() || !b.imports.is_empty() {
        let imp_sim = cosine_u32(&a.imports, &b.imports);
        total_score += 0.25 * imp_sim;
        total_weight += 0.25;
    }

    // 8. Referenced string literals (active whenever either references strings).
    if !a.strings.is_empty() || !b.strings.is_empty() {
        let str_sim = string_set_similarity(&a.strings, &b.strings);
        total_score += 0.30 * str_sim;
        total_weight += 0.30;
    }

    // Penalize thunkness mismatch and slight mismatch for `.pdata` vs inferred-leaf status.
    let mut final_score = if total_weight > 0.0 {
        total_score / total_weight
    } else {
        0.0
    };
    if a.is_thunk != b.is_thunk {
        final_score *= 0.65;
    }
    if a.is_leaf_inferred != b.is_leaf_inferred {
        final_score *= 0.92;
    }

    final_score.clamp(0.0, 1.0)
}
