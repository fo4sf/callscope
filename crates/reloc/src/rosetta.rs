//! Cross-game structural "Rosetta Stone" matcher (e.g., Fallout 4 / CE1 -> Starfield / CE2).
//!
//! Matches named functions across divergent compiler/engine builds where raw instruction bytes
//! do not match, using compiler-resilient anchors: MSVC RTTI vtable slots, rare string xrefs,
//! RTTI class references, rare import names, and 1-hop call-graph neighborhood propagation.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::time::Instant;

use graph::{CallGraph, XrefKind};
use pe64::{Pe64, SymbolTable};
use rtti::RttiIndex;
use serde::{Deserialize, Serialize};

use crate::matcher::{AnchorKind, MatchWave, RelocReport, RelocStatus};
use crate::vtable::{VtableDiff, VtableSlotStatus};

const HIGH_CONF_SCORE: f64 = 0.65;
const HIGH_CONF_MARGIN: f64 = 0.10;
const MAX_STRING_CHARS: usize = 256;

/// Extracted compiler-resilient feature summary for one function.
#[derive(Debug, Clone)]
pub struct PreparedRosettaFunc {
    pub primary_rva: u32,
    pub size_bytes: u32,
    pub insn_count: u32,
    pub name: Option<String>,
    pub vtable_slots: Vec<(String, u32, usize)>,
    pub rtti_refs: Vec<String>,
    pub strings: Vec<String>,
    pub imports: Vec<String>,
    pub callees: Vec<u32>,
    pub callers: Vec<u32>,
}

/// Compact cross-game snapshot extracted from one PE image before releasing full PE memory.
#[derive(Debug, Clone)]
pub struct PreparedRosettaBinary {
    pub funcs: Vec<PreparedRosettaFunc>,
    pub rva_to_idx: HashMap<u32, usize>,
    pub rtti_class_names: BTreeSet<String>,
}

impl PreparedRosettaBinary {
    /// Extract a compact [`PreparedRosettaBinary`] from a loaded PE, call graph, RTTI index,
    /// and symbol overlay.
    pub fn extract(
        pe: &Pe64,
        graph: &CallGraph,
        rtti: &RttiIndex,
        symbols: &SymbolTable,
        use_export_names: bool,
    ) -> Self {
        let mut funcs = Vec::with_capacity(graph.functions.len());
        let mut rva_to_idx = HashMap::with_capacity(graph.functions.len());
        let mut rtti_class_names = BTreeSet::new();

        for cls in &rtti.classes {
            rtti_class_names.insert(cls.demangled_name.clone());
        }

        for gf in &graph.functions {
            let rva = gf.primary_rva;
            let name = symbols
                .overlay_name_at(rva)
                .map(ToOwned::to_owned)
                .or_else(|| {
                    if use_export_names {
                        symbols.name_at(rva).map(ToOwned::to_owned)
                    } else {
                        None
                    }
                });

            let mut vtable_slots = Vec::new();
            let mut seen_vt = HashSet::new();
            for sr in rtti.vtables_containing_func(rva) {
                let key = (sr.class_name, sr.subobject_offset, sr.slot_index);
                if seen_vt.insert(key.clone()) {
                    vtable_slots.push(key);
                }
            }

            let mut rtti_ref_set = BTreeSet::new();
            let mut string_set = BTreeSet::new();
            for xr in graph.xrefs_from(rva) {
                match xr.kind {
                    XrefKind::DataRef => {
                        if let Some(vt) = rtti.vtable_at(xr.target_rva) {
                            rtti_ref_set.insert(vt.class_name.clone());
                        }
                    }
                    XrefKind::StringRef => {
                        if let Some(lit) = pe.string_at(xr.target_rva) {
                            let trimmed = lit.value.trim();
                            if trimmed.len() >= 4 {
                                let capped: String =
                                    trimmed.chars().take(MAX_STRING_CHARS).collect();
                                string_set.insert(capped);
                            }
                        }
                    }
                    XrefKind::CodeAddrTaken => {}
                }
            }
            for vc in rtti.vcalls_in_func(rva) {
                if !vc.narrowed_classes.is_empty() {
                    for nc in &vc.narrowed_classes {
                        rtti_ref_set.insert(nc.clone());
                    }
                } else if let Some(nc) = &vc.narrowed_class {
                    rtti_ref_set.insert(nc.clone());
                }
            }

            let mut import_set = BTreeSet::new();
            let mut callee_set = BTreeSet::new();
            for edge in graph.calls_from(rva) {
                if let Some(imp) = &edge.import {
                    import_set.insert(imp.display_name().to_ascii_lowercase());
                    if let Some(n) = &imp.name {
                        let bare = n.trim().to_ascii_lowercase();
                        if !bare.is_empty() {
                            import_set.insert(bare);
                        }
                    }
                } else if graph.func(edge.callee_rva).is_some() {
                    callee_set.insert(edge.callee_rva);
                }
            }

            let mut caller_set = BTreeSet::new();
            for edge in graph.callers(rva) {
                if graph.func(edge.caller_rva).is_some() {
                    caller_set.insert(edge.caller_rva);
                }
            }

            let idx = funcs.len();
            rva_to_idx.insert(rva, idx);
            funcs.push(PreparedRosettaFunc {
                primary_rva: rva,
                size_bytes: gf.size_bytes,
                insn_count: gf.insn_count,
                name,
                vtable_slots,
                rtti_refs: rtti_ref_set.into_iter().collect(),
                strings: string_set.into_iter().collect(),
                imports: import_set.into_iter().collect(),
                callees: callee_set.into_iter().collect(),
                callers: caller_set.into_iter().collect(),
            });
        }

        Self {
            funcs,
            rva_to_idx,
            rtti_class_names,
        }
    }

    pub fn function_count(&self) -> usize {
        self.funcs.len()
    }

    /// Deterministically label unnamed functions that occupy an RTTI vtable slot so PE
    /// executables without export tables can be matched out of the box with `--use-rtti`.
    ///
    /// Uses decimal subobject/slot formatting (`Class::slot_N` or `Class::sub<off>_slot_N`)
    /// with no hex literals so `--seed-map` stays clean-room compliant under D-PIP-34.
    pub fn apply_rtti_vtable_names(&mut self) {
        for f in &mut self.funcs {
            if f.name.is_some() || f.vtable_slots.is_empty() {
                continue;
            }
            if let Some((class_name, subobject_offset, slot_index)) = f
                .vtable_slots
                .iter()
                .min_by_key(|(cls, off, slot)| (*off, *slot, cls.as_str()))
            {
                f.name = Some(if *subobject_offset == 0 {
                    format!("{class_name}::slot_{slot_index}")
                } else {
                    format!("{class_name}::sub{subobject_offset}_slot_{slot_index}")
                });
            }
        }
    }
}

/// Configuration for [`rosetta_match_prepared`].
#[derive(Debug, Clone)]
pub struct RosettaOptions {
    pub filter: Option<String>,
    pub include_unnamed: bool,
    pub matched_only: bool,
    pub limit: Option<usize>,
    pub min_score: f64,
    pub top_k: usize,
    pub max_string_df: usize,
    pub max_import_df: usize,
    pub max_rtti_df: usize,
    pub max_candidates_per_source: usize,
}

impl Default for RosettaOptions {
    fn default() -> Self {
        Self {
            filter: None,
            include_unnamed: false,
            matched_only: false,
            limit: None,
            min_score: 0.45,
            top_k: 3,
            max_string_df: 24,
            max_import_df: 64,
            max_rtti_df: 64,
            max_candidates_per_source: 256,
        }
    }
}

/// One ranked target function candidate for a source function.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RosettaCandidate {
    pub target_rva: u32,
    pub target_rva_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_name: Option<String>,
    pub score: f64,
    pub signals: Vec<String>,
}

/// Combined confidence tier for a [`RosettaMatch`].
///
/// Standalone [`rosetta_match_prepared`] never emits [`RosettaConfidence::High`]; `High` is
/// assigned only by [`rosetta_match_combined`] when `reloc` and Rosetta agree on a unique 1:1
/// target.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum RosettaConfidence {
    High,
    Medium,
    #[default]
    Low,
    None,
}

/// Agreement classification between `reloc` and Rosetta on one source function.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RosettaAgreement {
    BothAgree,
    RelocOnly,
    Disagree,
    #[default]
    RosettaOnly,
    Unmatched,
}

/// Relocation engine pick attached to a [`RosettaMatch`] when `reloc` matched the source.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RelocPick {
    pub target_rva: u32,
    pub target_rva_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_name: Option<String>,
    pub score: f64,
    pub wave: MatchWave,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub anchor_kind: Option<AnchorKind>,
    pub evidence: String,
}

/// Cross-game match record for one source function.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RosettaMatch {
    pub source_rva: u32,
    pub source_rva_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_name: Option<String>,
    #[serde(default)]
    pub confidence: RosettaConfidence,
    #[serde(default)]
    pub agreement: RosettaAgreement,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_rva: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_rva_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_name: Option<String>,
    pub top_score: f64,
    pub margin: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reloc_pick: Option<RelocPick>,
    pub candidates: Vec<RosettaCandidate>,
}

/// Aggregate summary for a [`RosettaReport`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RosettaSummary {
    pub source_evaluated: usize,
    pub matched_high_confidence: usize,
    #[serde(default)]
    pub matched_medium_confidence: usize,
    #[serde(default)]
    pub matched_low_confidence: usize,
    pub matched_candidates: usize,
    pub unmatched: usize,
    #[serde(default)]
    pub both_agree: usize,
    #[serde(default)]
    pub reloc_only: usize,
    #[serde(default)]
    pub disagree: usize,
    #[serde(default)]
    pub rosetta_only: usize,
    #[serde(default)]
    pub target_conflicts_demoted: usize,
    pub shared_rtti_classes: usize,
    pub shared_rare_strings: usize,
    pub elapsed_ms: u64,
}

/// Complete output of [`rosetta_match_prepared`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RosettaReport {
    pub summary: RosettaSummary,
    pub matches: Vec<RosettaMatch>,
}

fn idf_weight(df: usize, total_funcs: usize) -> f64 {
    let n = total_funcs.max(1) as f64;
    ((n + 1.0) / (df as f64 + 1.0)).ln() + 1.0
}

fn preview_signal_str(s: &str) -> String {
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if i >= 40 {
            out.push_str("...");
            break;
        }
        if ch.is_control() {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}

fn bare_import_key(raw: &str) -> bool {
    !raw.contains('!')
}

type AlignedSlotMap<'d> = HashMap<(&'d str, u32, usize), (u32, usize, bool)>;

struct ScoreContext<'a, 't, 'd> {
    tgt_n: usize,
    exact_slot_idx: &'a HashMap<(&'t str, u32, usize), Vec<usize>>,
    aligned_vtables: Option<&'a HashSet<(&'d str, u32)>>,
    aligned_slots: Option<&'a AlignedSlotMap<'d>>,
    str_df: &'a HashMap<&'t str, usize>,
    rtti_df: &'a HashMap<&'t str, usize>,
    imp_df: &'a HashMap<&'t str, usize>,
    opts: &'a RosettaOptions,
}

fn score_pair(
    src: &PreparedRosettaFunc,
    tgt: &PreparedRosettaFunc,
    tgt_idx: usize,
    ctx: &ScoreContext<'_, '_, '_>,
) -> (f64, Vec<String>) {
    let ScoreContext {
        tgt_n,
        exact_slot_idx,
        aligned_vtables,
        aligned_slots,
        str_df,
        rtti_df,
        imp_df,
        opts,
    } = *ctx;
    let mut signals = Vec::new();
    let mut score = 0.0f64;
    let mut has_semantic = false;

    // 1. Exact or shifted RTTI vtable slot ownership (reuse reloc.vtable_diffs when present).
    let mut best_vt_score = 0.0f64;
    let mut best_vt_signal: Option<String> = None;
    for (sc, soff, sidx) in &src.vtable_slots {
        if aligned_vtables.is_some_and(|s| s.contains(&(sc.as_str(), *soff))) {
            let Some(&(aligned_off, aligned_idx, is_strong)) =
                aligned_slots.and_then(|m| m.get(&(sc.as_str(), *soff, *sidx)))
            else {
                continue;
            };
            for (tc, toff, tidx) in &tgt.vtable_slots {
                if sc != tc || *toff != aligned_off || *tidx != aligned_idx {
                    continue;
                }
                let (val, sig) = if is_strong {
                    let unique_bonus = exact_slot_idx
                        .get(&(tc.as_str(), *toff, *tidx))
                        .is_some_and(|v| v.len() == 1 && v[0] == tgt_idx);
                    let val = if unique_bonus { 0.70 } else { 0.60 };
                    let sig = if sidx == tidx {
                        format!("vtable:{sc}::slot_{sidx}")
                    } else {
                        format!("vtable_aligned:{sc}::slot_{sidx}->{tidx}")
                    };
                    (val, sig)
                } else {
                    (0.38, format!("vtable_changed:{sc}::slot_{sidx}->{tidx}"))
                };
                if val > best_vt_score {
                    best_vt_score = val;
                    best_vt_signal = Some(sig);
                }
            }
            continue;
        }
        for (tc, toff, tidx) in &tgt.vtable_slots {
            if sc != tc {
                continue;
            }
            if soff == toff && sidx == tidx {
                let unique_bonus = exact_slot_idx
                    .get(&(sc.as_str(), *soff, *sidx))
                    .is_some_and(|v| v.len() == 1 && v[0] == tgt_idx);
                let val = if unique_bonus { 0.70 } else { 0.60 };
                if val > best_vt_score {
                    best_vt_score = val;
                    best_vt_signal = Some(format!("vtable:{sc}::slot_{sidx}"));
                }
            } else {
                let diff = sidx.abs_diff(*tidx);
                if diff <= 8 {
                    let val = 0.38 / (1.0 + 0.25 * diff as f64);
                    if val > best_vt_score {
                        best_vt_score = val;
                        best_vt_signal = Some(format!("vtable_shifted:{sc}::slot_{sidx}->{tidx}"));
                    }
                }
            }
        }
    }
    if let Some(sig) = best_vt_signal {
        score += best_vt_score;
        signals.push(sig);
        has_semantic = true;
    }

    // 2. Shared rare string references (IDF-weighted + unique long-string bonus).
    if !src.strings.is_empty() && !tgt.strings.is_empty() {
        let tgt_strs: HashSet<&str> = tgt.strings.iter().map(String::as_str).collect();
        let mut total_idf = 0.0f64;
        let mut matched_idf = 0.0f64;
        let mut unique_long_bonus = 0.0f64;
        let mut matched_str_signals = Vec::new();
        for s in &src.strings {
            let Some(&df) = str_df.get(s.as_str()) else {
                continue;
            };
            if df > opts.max_string_df {
                continue;
            }
            let w = idf_weight(df, tgt_n);
            total_idf += w;
            if tgt_strs.contains(s.as_str()) {
                matched_idf += w;
                if df == 1 && s.len() >= 8 {
                    unique_long_bonus = 0.15;
                }
                if matched_str_signals.len() < 3 {
                    matched_str_signals.push(format!("string:{}", preview_signal_str(s)));
                }
            }
        }
        if matched_idf > 0.0 && total_idf > 0.0 {
            let ratio = (matched_idf / total_idf).clamp(0.0, 1.0);
            let s_val = (0.45 * ratio + unique_long_bonus).min(0.55);
            score += s_val;
            signals.extend(matched_str_signals);
            has_semantic = true;
        }
    }

    // 3. Shared RTTI class references (IDF-weighted).
    if !src.rtti_refs.is_empty() && !tgt.rtti_refs.is_empty() {
        let tgt_refs: HashSet<&str> = tgt.rtti_refs.iter().map(String::as_str).collect();
        let mut total_idf = 0.0f64;
        let mut matched_idf = 0.0f64;
        let mut matched_rtti_signals = Vec::new();
        for cls in &src.rtti_refs {
            let Some(&df) = rtti_df.get(cls.as_str()) else {
                continue;
            };
            if df > opts.max_rtti_df {
                continue;
            }
            let w = idf_weight(df, tgt_n);
            total_idf += w;
            if tgt_refs.contains(cls.as_str()) {
                matched_idf += w;
                if matched_rtti_signals.len() < 3 {
                    matched_rtti_signals.push(format!("rtti:{cls}"));
                }
            }
        }
        if matched_idf > 0.0 && total_idf > 0.0 {
            score += (0.25 * (matched_idf / total_idf)).min(0.25);
            signals.extend(matched_rtti_signals);
            has_semantic = true;
        }
    }

    // 4. Shared rare imports (prefer bare function name so DLL renames across SDKs still match).
    if !src.imports.is_empty() && !tgt.imports.is_empty() {
        let tgt_imps: HashSet<&str> = tgt
            .imports
            .iter()
            .map(String::as_str)
            .filter(|k| bare_import_key(k))
            .collect();
        let mut total_idf = 0.0f64;
        let mut matched_idf = 0.0f64;
        let mut matched_imp_signals = Vec::new();
        for imp in &src.imports {
            if !bare_import_key(imp) {
                continue;
            }
            let Some(&df) = imp_df.get(imp.as_str()) else {
                continue;
            };
            if df > opts.max_import_df {
                continue;
            }
            let w = idf_weight(df, tgt_n);
            total_idf += w;
            if tgt_imps.contains(imp.as_str()) {
                matched_idf += w;
                if matched_imp_signals.len() < 3 {
                    matched_imp_signals.push(format!("import:{imp}"));
                }
            }
        }
        if matched_idf > 0.0 && total_idf > 0.0 {
            score += (0.15 * (matched_idf / total_idf)).min(0.15);
            signals.extend(matched_imp_signals);
            has_semantic = true;
        }
    }

    // 5. Structural size proximity tie-breaker only when at least one semantic signal matched.
    if has_semantic && src.size_bytes > 0 && tgt.size_bytes > 0 {
        let lo = src.size_bytes.min(tgt.size_bytes) as f64;
        let hi = src.size_bytes.max(tgt.size_bytes) as f64;
        score += 0.05 * (lo / hi);
    }

    (score.clamp(0.0, 1.0), signals)
}

/// Match eligible functions from `source` onto `target` using inverted anchor indexes and
/// 1-hop call-graph neighborhood propagation (never quadratic all-pairs).
pub fn rosetta_match_prepared(
    source: &PreparedRosettaBinary,
    target: &PreparedRosettaBinary,
    opts: &RosettaOptions,
) -> RosettaReport {
    rosetta_match_prepared_inner(source, target, None, opts)
}

fn rosetta_match_prepared_inner(
    source: &PreparedRosettaBinary,
    target: &PreparedRosettaBinary,
    vtable_diffs: Option<&[VtableDiff]>,
    opts: &RosettaOptions,
) -> RosettaReport {
    let t0 = Instant::now();
    let tgt_n = target.funcs.len();

    let mut aligned_vtables_map: HashSet<(&str, u32)> = HashSet::new();
    let mut aligned_slots_map: AlignedSlotMap<'_> = HashMap::new();
    let has_aligned_diffs = if let Some(diffs) = vtable_diffs {
        for vd in diffs {
            aligned_vtables_map.insert((vd.class_name.as_str(), vd.subobject_offset));
            for sd in &vd.slots {
                if sd.is_pure_stub {
                    continue;
                }
                if let (Some(oi), Some(ni)) = (sd.old_index, sd.new_index) {
                    let is_strong = matches!(
                        sd.status,
                        VtableSlotStatus::Unchanged | VtableSlotStatus::SlotShifted { .. }
                    );
                    aligned_slots_map.insert(
                        (vd.class_name.as_str(), vd.subobject_offset, oi),
                        (vd.new_subobject_offset, ni, is_strong),
                    );
                }
            }
        }
        !diffs.is_empty()
    } else {
        false
    };
    let aligned_vtables = has_aligned_diffs.then_some(&aligned_vtables_map);
    let aligned_slots = has_aligned_diffs.then_some(&aligned_slots_map);

    // Build inverted indexes on target.
    let mut exact_slot_idx: HashMap<(&str, u32, usize), Vec<usize>> = HashMap::new();
    let mut class_vtable_idx: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut string_idx: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut rtti_ref_idx: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut import_idx: HashMap<&str, Vec<usize>> = HashMap::new();

    for (ti, tf) in target.funcs.iter().enumerate() {
        for (cls, off, slot) in &tf.vtable_slots {
            exact_slot_idx
                .entry((cls.as_str(), *off, *slot))
                .or_default()
                .push(ti);
            class_vtable_idx.entry(cls.as_str()).or_default().push(ti);
        }
        for s in &tf.strings {
            string_idx.entry(s.as_str()).or_default().push(ti);
        }
        for r in &tf.rtti_refs {
            rtti_ref_idx.entry(r.as_str()).or_default().push(ti);
        }
        for imp in &tf.imports {
            if bare_import_key(imp) {
                import_idx.entry(imp.as_str()).or_default().push(ti);
            }
        }
    }

    let str_df: HashMap<&str, usize> = string_idx.iter().map(|(&k, v)| (k, v.len())).collect();
    let rtti_df: HashMap<&str, usize> = rtti_ref_idx.iter().map(|(&k, v)| (k, v.len())).collect();
    let imp_df: HashMap<&str, usize> = import_idx.iter().map(|(&k, v)| (k, v.len())).collect();

    // Summary stats for shared RTTI classes and shared rare strings across the two binaries.
    let shared_rtti_classes = source
        .rtti_class_names
        .intersection(&target.rtti_class_names)
        .count();
    let mut src_rare_strs = HashSet::new();
    for sf in &source.funcs {
        for s in &sf.strings {
            if str_df
                .get(s.as_str())
                .is_some_and(|&df| df <= opts.max_string_df)
            {
                src_rare_strs.insert(s.as_str());
            }
        }
    }
    let shared_rare_strings = src_rare_strs.len();

    let filter_lc = opts.filter.as_deref().map(str::to_ascii_lowercase);
    let eligible: Vec<usize> = source
        .funcs
        .iter()
        .enumerate()
        .filter(|(_, sf)| {
            if !opts.include_unnamed && sf.name.is_none() {
                return false;
            }
            if let Some(pat) = &filter_lc {
                let rva_hex = format!("0x{:x}", sf.primary_rva);
                let name_hit = sf
                    .name
                    .as_deref()
                    .is_some_and(|n| n.to_ascii_lowercase().contains(pat));
                if !name_hit && !rva_hex.contains(pat) {
                    return false;
                }
            }
            true
        })
        .map(|(i, _)| i)
        .collect();

    let score_ctx = ScoreContext {
        tgt_n,
        exact_slot_idx: &exact_slot_idx,
        aligned_vtables,
        aligned_slots,
        str_df: &str_df,
        rtti_df: &rtti_df,
        imp_df: &imp_df,
        opts,
    };

    // Pass 1: Direct anchor scoring with bounded candidate sets sorted by rarest posting list.
    let mut pass1_scores: HashMap<usize, BTreeMap<usize, (f64, Vec<String>)>> = HashMap::new();
    let mut pass1_anchors: HashMap<u32, u32> = HashMap::new(); // src_rva -> tgt_rva

    for &si in &eligible {
        let sf = &source.funcs[si];
        let mut postings: Vec<&[usize]> = Vec::new();
        for (cls, off, slot) in &sf.vtable_slots {
            if aligned_vtables.is_some_and(|s| s.contains(&(cls.as_str(), *off))) {
                if let Some(&(new_off, new_slot, _)) =
                    aligned_slots.and_then(|m| m.get(&(cls.as_str(), *off, *slot)))
                {
                    if let Some(v) = exact_slot_idx.get(&(cls.as_str(), new_off, new_slot)) {
                        postings.push(v.as_slice());
                    }
                }
            } else if let Some(v) = exact_slot_idx.get(&(cls.as_str(), *off, *slot)) {
                postings.push(v.as_slice());
            }
            if let Some(v) = class_vtable_idx.get(cls.as_str()) {
                if v.len() <= opts.max_candidates_per_source {
                    postings.push(v.as_slice());
                }
            }
        }
        for s in &sf.strings {
            if let Some(v) = string_idx.get(s.as_str()) {
                if v.len() <= opts.max_string_df {
                    postings.push(v.as_slice());
                }
            }
        }
        for r in &sf.rtti_refs {
            if let Some(v) = rtti_ref_idx.get(r.as_str()) {
                if v.len() <= opts.max_rtti_df {
                    postings.push(v.as_slice());
                }
            }
        }
        for imp in &sf.imports {
            if bare_import_key(imp) {
                if let Some(v) = import_idx.get(imp.as_str()) {
                    if v.len() <= opts.max_import_df {
                        postings.push(v.as_slice());
                    }
                }
            }
        }

        // Prioritize rarest signals first so high-leverage candidates never get truncated.
        postings.sort_by_key(|p| p.len());
        let mut cands = Vec::new();
        let mut seen_cand = HashSet::new();
        'gather: for list in postings {
            for &ti in list {
                if seen_cand.insert(ti) {
                    cands.push(ti);
                    if cands.len() >= opts.max_candidates_per_source {
                        break 'gather;
                    }
                }
            }
        }

        let mut scored_map = BTreeMap::new();
        let mut best_scores: Vec<(f64, u32)> = Vec::new();
        for ti in cands {
            let (sc, sigs) = score_pair(sf, &target.funcs[ti], ti, &score_ctx);
            if sc > 0.0 {
                best_scores.push((sc, target.funcs[ti].primary_rva));
                scored_map.insert(ti, (sc, sigs));
            }
        }
        best_scores.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        if let Some(&(top_s, top_rva)) = best_scores.first() {
            let second_s = best_scores.get(1).map_or(0.0, |p| p.0);
            if top_s >= HIGH_CONF_SCORE && (top_s - second_s) >= HIGH_CONF_MARGIN {
                pass1_anchors.insert(sf.primary_rva, top_rva);
            }
        }
        pass1_scores.insert(si, scored_map);
    }

    // Pass 2: 1-hop call-graph neighborhood propagation from strong Pass 1 anchors.
    let mut matches = Vec::with_capacity(eligible.len());
    let mut matched_candidates = 0usize;
    let mut unmatched = 0usize;

    for &si in &eligible {
        let sf = &source.funcs[si];
        let mut cand_map = pass1_scores.remove(&si).unwrap_or_default();

        // Collect anchored 1-hop source neighbors and their target neighborhood, skipping huge hubs.
        let mut anchored_neighbor_count = 0usize;
        let mut neighbor_candidates: HashMap<usize, Vec<String>> = HashMap::new();

        for (is_callee, nlist) in [(true, &sf.callees), (false, &sf.callers)] {
            for &nrva in nlist {
                let Some(&t_anchor_rva) = pass1_anchors.get(&nrva) else {
                    continue;
                };
                let Some(&t_anchor_idx) = target.rva_to_idx.get(&t_anchor_rva) else {
                    continue;
                };
                let tf_anchor = &target.funcs[t_anchor_idx];
                // If source calls anchor, target should call anchor_target (i.e. appear in anchor_target.callers).
                let tgt_nb_rvas = if is_callee {
                    &tf_anchor.callers
                } else {
                    &tf_anchor.callees
                };
                if tgt_nb_rvas.is_empty() || tgt_nb_rvas.len() > opts.max_candidates_per_source {
                    continue;
                }
                let n_label = source
                    .rva_to_idx
                    .get(&nrva)
                    .and_then(|&idx| source.funcs[idx].name.clone())
                    .unwrap_or_else(|| format!("sub_{nrva:x}"));
                let mut found_any = false;
                for &tr in tgt_nb_rvas {
                    if let Some(&ti) = target.rva_to_idx.get(&tr) {
                        found_any = true;
                        if cand_map.contains_key(&ti)
                            || neighbor_candidates.len() < opts.max_candidates_per_source
                        {
                            neighbor_candidates
                                .entry(ti)
                                .or_default()
                                .push(n_label.clone());
                        }
                    }
                }
                if found_any {
                    anchored_neighbor_count += 1;
                }
            }
        }

        if anchored_neighbor_count > 0 {
            let denom = anchored_neighbor_count as f64;
            for (ti, nb_labels) in neighbor_candidates {
                let matched_count = nb_labels.len();
                let entry = cand_map.entry(ti).or_insert_with(|| {
                    let (base_sc, base_sigs) =
                        score_pair(sf, &target.funcs[ti], ti, &score_ctx);
                    (base_sc, base_sigs)
                });
                let boost = 0.22 * (matched_count as f64 / denom).clamp(0.0, 1.0);
                entry.0 = (entry.0 + boost).clamp(0.0, 1.0);
                for lbl in nb_labels.into_iter().take(3) {
                    entry.1.push(format!("neighbor:{lbl}"));
                }
            }
        }

        let mut all_scores: Vec<(f64, u32)> = cand_map
            .iter()
            .map(|(&ti, &(sc, _))| {
                let rounded = (sc * 10_000.0).round() / 10_000.0;
                (rounded, target.funcs[ti].primary_rva)
            })
            .collect();
        all_scores.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        let second_unfiltered_score = all_scores.get(1).map_or(0.0, |p| p.0);

        let mut ranked: Vec<RosettaCandidate> = cand_map
            .into_iter()
            .filter(|(_, (sc, _))| *sc >= opts.min_score)
            .map(|(ti, (sc, sigs))| RosettaCandidate {
                target_rva: target.funcs[ti].primary_rva,
                target_rva_hex: format!("0x{:x}", target.funcs[ti].primary_rva),
                target_name: target.funcs[ti].name.clone(),
                score: (sc * 10_000.0).round() / 10_000.0,
                signals: sigs,
            })
            .collect();
        ranked.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| a.target_rva.cmp(&b.target_rva))
        });
        ranked.truncate(opts.top_k.max(1));

        let (top_score, margin, confidence, agreement, target_rva, target_rva_hex, target_name) =
            match ranked.first() {
                Some(c0) => (
                    c0.score,
                    ((c0.score - second_unfiltered_score).max(0.0) * 10_000.0).round() / 10_000.0,
                    RosettaConfidence::Low,
                    RosettaAgreement::RosettaOnly,
                    Some(c0.target_rva),
                    Some(c0.target_rva_hex.clone()),
                    c0.target_name.clone(),
                ),
                None => (
                    0.0,
                    0.0,
                    RosettaConfidence::None,
                    RosettaAgreement::Unmatched,
                    None,
                    None,
                    None,
                ),
            };

        if ranked.is_empty() {
            unmatched += 1;
        } else {
            matched_candidates += 1;
        }

        if !opts.matched_only || !ranked.is_empty() {
            matches.push(RosettaMatch {
                source_rva: sf.primary_rva,
                source_rva_hex: format!("0x{:x}", sf.primary_rva),
                source_name: sf.name.clone(),
                confidence,
                agreement,
                target_rva,
                target_rva_hex,
                target_name,
                top_score,
                margin,
                reloc_pick: None,
                candidates: ranked,
            });
        }
    }

    matches.sort_by(|a, b| {
        b.top_score
            .total_cmp(&a.top_score)
            .then_with(|| a.source_rva.cmp(&b.source_rva))
    });
    if let Some(lim) = opts.limit {
        matches.truncate(lim);
    }

    RosettaReport {
        summary: RosettaSummary {
            source_evaluated: eligible.len(),
            matched_high_confidence: 0,
            matched_medium_confidence: 0,
            matched_low_confidence: matched_candidates,
            matched_candidates,
            unmatched,
            both_agree: 0,
            reloc_only: 0,
            disagree: 0,
            rosetta_only: matched_candidates,
            target_conflicts_demoted: 0,
            shared_rtti_classes,
            shared_rare_strings,
            elapsed_ms: t0.elapsed().as_millis() as u64,
        },
        matches,
    }
}

/// Combine standalone Rosetta candidates with a [`RelocReport`] using Rule B
/// (`rosetta_ans = candidates.first().map(|c| c.target_rva)` at or above `opts.min_score`).
///
/// Confidence tiers:
/// - `High` (`BothAgree`): `reloc` and Rosetta agree on a target, and no other `High` match
///   claims the same `target_rva` (colliding `High` matches are demoted to `Low`).
/// - `Medium` (`RelocOnly`): only `reloc` matched the source.
/// - `Low` (`Disagree`): `reloc` and Rosetta picked different targets (`target_rva` is cleared
///   while both picks remain visible).
/// - `Low` (`RosettaOnly`): only Rosetta returned a candidate.
/// - `None` (`Unmatched`): neither engine matched the source.
pub fn rosetta_match_combined(
    source: &PreparedRosettaBinary,
    target: &PreparedRosettaBinary,
    reloc: &RelocReport,
    opts: &RosettaOptions,
) -> RosettaReport {
    let t0 = Instant::now();
    let inner_opts = RosettaOptions {
        matched_only: false,
        limit: None,
        ..opts.clone()
    };
    let mut base = rosetta_match_prepared_inner(source, target, Some(&reloc.vtable_diffs), &inner_opts);

    for m in &mut base.matches {
        let reloc_pick = reloc.match_for_old(m.source_rva).and_then(|rm| match rm.status {
            RelocStatus::Matched { wave, anchor, .. } => {
                let r_tgt = rm.new_rva?;
                let target_name = target
                    .rva_to_idx
                    .get(&r_tgt)
                    .and_then(|&idx| target.funcs[idx].name.clone());
                Some(RelocPick {
                    target_rva: r_tgt,
                    target_rva_hex: format!("0x{r_tgt:x}"),
                    target_name,
                    score: rm.confidence,
                    wave,
                    anchor_kind: anchor,
                    evidence: rm.evidence.join("; "),
                })
            }
            _ => None,
        });

        let rosetta_ans = m.candidates.first().map(|c| c.target_rva);
        match (reloc_pick, rosetta_ans) {
            (Some(rp), Some(t)) if rp.target_rva == t => {
                let c0 = &m.candidates[0];
                m.confidence = RosettaConfidence::High;
                m.agreement = RosettaAgreement::BothAgree;
                m.target_rva = Some(t);
                m.target_rva_hex = Some(c0.target_rva_hex.clone());
                m.target_name = c0.target_name.clone().or_else(|| rp.target_name.clone());
                m.reloc_pick = Some(rp);
            }
            (Some(rp), None) => {
                m.confidence = RosettaConfidence::Medium;
                m.agreement = RosettaAgreement::RelocOnly;
                m.target_rva = Some(rp.target_rva);
                m.target_rva_hex = Some(rp.target_rva_hex.clone());
                m.target_name = rp.target_name.clone();
                m.top_score = rp.score;
                m.margin = 0.0;
                m.reloc_pick = Some(rp);
                m.candidates.clear();
            }
            (Some(rp), Some(_)) => {
                m.confidence = RosettaConfidence::Low;
                m.agreement = RosettaAgreement::Disagree;
                m.target_rva = None;
                m.target_rva_hex = None;
                m.target_name = None;
                m.reloc_pick = Some(rp);
            }
            (None, Some(t)) => {
                let c0 = &m.candidates[0];
                m.confidence = RosettaConfidence::Low;
                m.agreement = RosettaAgreement::RosettaOnly;
                m.target_rva = Some(t);
                m.target_rva_hex = Some(c0.target_rva_hex.clone());
                m.target_name = c0.target_name.clone();
                m.reloc_pick = None;
            }
            (None, None) => {
                m.confidence = RosettaConfidence::None;
                m.agreement = RosettaAgreement::Unmatched;
                m.target_rva = None;
                m.target_rva_hex = None;
                m.target_name = None;
                m.top_score = 0.0;
                m.margin = 0.0;
                m.reloc_pick = None;
            }
        }
    }

    // 1:1 target collision guard across High matches: demote every colliding source to Low
    // while keeping agreement=BothAgree and target_rva visible for review.
    let mut high_target_counts: HashMap<u32, usize> = HashMap::new();
    for m in &base.matches {
        if m.confidence == RosettaConfidence::High {
            if let Some(t) = m.target_rva {
                *high_target_counts.entry(t).or_insert(0) += 1;
            }
        }
    }
    let mut target_conflicts_demoted = 0usize;
    for m in &mut base.matches {
        if m.confidence == RosettaConfidence::High
            && m.target_rva
                .is_some_and(|t| high_target_counts.get(&t).copied().unwrap_or(0) > 1)
        {
            m.confidence = RosettaConfidence::Low;
            target_conflicts_demoted += 1;
        }
    }

    let mut matched_high_confidence = 0usize;
    let mut matched_medium_confidence = 0usize;
    let mut matched_low_confidence = 0usize;
    let mut unmatched = 0usize;
    let mut both_agree = 0usize;
    let mut reloc_only = 0usize;
    let mut disagree = 0usize;
    let mut rosetta_only = 0usize;

    for m in &base.matches {
        match m.confidence {
            RosettaConfidence::High => matched_high_confidence += 1,
            RosettaConfidence::Medium => matched_medium_confidence += 1,
            RosettaConfidence::Low => matched_low_confidence += 1,
            RosettaConfidence::None => unmatched += 1,
        }
        match m.agreement {
            RosettaAgreement::BothAgree => both_agree += 1,
            RosettaAgreement::RelocOnly => reloc_only += 1,
            RosettaAgreement::Disagree => disagree += 1,
            RosettaAgreement::RosettaOnly => rosetta_only += 1,
            RosettaAgreement::Unmatched => {}
        }
    }

    base.matches.sort_by(|a, b| {
        a.confidence
            .cmp(&b.confidence)
            .then_with(|| b.top_score.total_cmp(&a.top_score))
            .then_with(|| a.source_rva.cmp(&b.source_rva))
    });

    let summary = RosettaSummary {
        source_evaluated: base.matches.len(),
        matched_high_confidence,
        matched_medium_confidence,
        matched_low_confidence,
        matched_candidates: matched_high_confidence
            + matched_medium_confidence
            + matched_low_confidence,
        unmatched,
        both_agree,
        reloc_only,
        disagree,
        rosetta_only,
        target_conflicts_demoted,
        shared_rtti_classes: base.summary.shared_rtti_classes,
        shared_rare_strings: base.summary.shared_rare_strings,
        elapsed_ms: t0.elapsed().as_millis() as u64,
    };

    if opts.matched_only {
        base.matches
            .retain(|m| m.confidence != RosettaConfidence::None);
    }
    if let Some(lim) = opts.limit {
        base.matches.truncate(lim);
    }

    RosettaReport {
        summary,
        matches: base.matches,
    }
}

/// One ground-truth `(source_rva, target_rva)` pair for Rosetta evaluation.
///
/// `target_rva == None` represents a confirmed "no match" source function.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownPair {
    pub source_rva: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_rva: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Right, wrong, and no-answer counts for one evaluation bucket.
///
/// For level buckets in [`RosettaEvalReport`], `right + wrong + no_answer == total_pairs`, where
/// `no_answer` counts all pairs that did not produce a single target answer in that bucket.
/// On `target_rva == None` ("no match") ground-truth pairs, any claimed target is counted as
/// `wrong`, while abstaining counts as `no_answer` so precision is not inflated.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvalLevelCounts {
    pub right: usize,
    pub wrong: usize,
    pub no_answer: usize,
}

impl EvalLevelCounts {
    /// Total pairs for which this bucket produced a single target answer (`right + wrong`).
    pub fn answered(&self) -> usize {
        self.right + self.wrong
    }
}

/// Breakdown of `Disagree` pairs where `reloc` and Rosetta chose different targets.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisagreeEvalCounts {
    pub total: usize,
    pub reloc_right: usize,
    pub rosetta_right: usize,
    pub neither_right: usize,
}

/// Evaluation summary of a [`RosettaReport`] against ground-truth [`KnownPair`] entries.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RosettaEvalReport {
    pub total_pairs: usize,
    pub high: EvalLevelCounts,
    pub medium: EvalLevelCounts,
    pub low: EvalLevelCounts,
    pub low_rosetta_only: EvalLevelCounts,
    pub low_disagree: DisagreeEvalCounts,
    /// Pairs with no combined match (source absent from report, or `Unmatched` / `None`).
    pub no_answer: usize,
    /// Raw `reloc_pick` accuracy across all evaluated pairs, independent of Rosetta.
    pub reloc_raw: EvalLevelCounts,
}

fn parse_rva_u32(raw: &str) -> Result<u32, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("empty RVA".to_string());
    }
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).map_err(|e| format!("invalid hex RVA '{s}': {e}"))
    } else {
        s.parse::<u32>()
            .map_err(|e| format!("invalid decimal RVA '{s}': {e}"))
    }
}

fn is_no_match_token(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "" | "none" | "null" | "-"
    )
}

fn parse_json_rva(val: &serde_json::Value, field: &str) -> Result<u32, String> {
    match val {
        serde_json::Value::Number(n) => {
            let v = n
                .as_u64()
                .ok_or_else(|| format!("'{field}' must be an unsigned integer"))?;
            u32::try_from(v).map_err(|_| format!("'{field}' value {v} overflows u32"))
        }
        serde_json::Value::String(s) => parse_rva_u32(s).map_err(|e| format!("'{field}': {e}")),
        _ => Err(format!("'{field}' must be an integer or string")),
    }
}

fn parse_known_pairs_json(content: &str) -> Result<Vec<KnownPair>, String> {
    let root: serde_json::Value =
        serde_json::from_str(content).map_err(|e| format!("invalid JSON: {e}"))?;
    let items = match &root {
        serde_json::Value::Array(arr) => arr.as_slice(),
        serde_json::Value::Object(map) => map
            .get("pairs")
            .and_then(serde_json::Value::as_array)
            .map(Vec::as_slice)
            .ok_or_else(|| "JSON object must contain a 'pairs' array".to_string())?,
        _ => return Err("JSON must be an array or an object with a 'pairs' array".to_string()),
    };

    let mut pairs = Vec::with_capacity(items.len());
    let mut seen = HashSet::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let entry_no = idx + 1;
        let obj = item
            .as_object()
            .ok_or_else(|| format!("pair {entry_no}: expected JSON object"))?;
        let src_val = obj
            .get("source_rva")
            .ok_or_else(|| format!("pair {entry_no}: missing 'source_rva'"))?;
        let source_rva =
            parse_json_rva(src_val, "source_rva").map_err(|e| format!("pair {entry_no}: {e}"))?;
        if !seen.insert(source_rva) {
            return Err(format!(
                "pair {entry_no}: duplicate source_rva 0x{source_rva:x}"
            ));
        }

        let target_rva = match obj.get("target_rva") {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::String(s)) if is_no_match_token(s) => None,
            Some(v) => Some(
                parse_json_rva(v, "target_rva").map_err(|e| format!("pair {entry_no}: {e}"))?,
            ),
        };

        let label = match obj.get("label").or_else(|| obj.get("name")) {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::String(s)) => {
                let t = s.trim();
                if t.is_empty() {
                    None
                } else {
                    Some(t.to_string())
                }
            }
            Some(_) => {
                return Err(format!(
                    "pair {entry_no}: 'label'/'name' must be a string or null"
                ));
            }
        };

        pairs.push(KnownPair {
            source_rva,
            target_rva,
            label,
        });
    }
    Ok(pairs)
}

/// Parse ground-truth `(source_rva, target_rva[, label])` pairs from JSON or CSV/TSV/whitespace
/// text, rejecting malformed rows and duplicate `source_rva` entries.
pub fn parse_known_pairs(content: &str) -> Result<Vec<KnownPair>, String> {
    let stripped = content.strip_prefix('\u{feff}').unwrap_or(content);
    let trimmed_doc = stripped.trim_start();
    if trimmed_doc.starts_with('[') || trimmed_doc.starts_with('{') {
        return parse_known_pairs_json(trimmed_doc);
    }

    let mut pairs = Vec::new();
    let mut seen = HashSet::new();
    let mut saw_data_row = false;

    for (idx, raw_line) in stripped.lines().enumerate() {
        let lineno = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let (src_tok, tgt_tok, label_tok) = if line.contains(',') {
            let mut it = line.splitn(3, ',');
            let s = it.next().unwrap_or_default();
            let t = it
                .next()
                .ok_or_else(|| format!("line {lineno}: missing target_rva column"))?;
            (s, t, it.next())
        } else if line.contains('\t') {
            let mut it = line.splitn(3, '\t');
            let s = it.next().unwrap_or_default();
            let t = it
                .next()
                .ok_or_else(|| format!("line {lineno}: missing target_rva column"))?;
            (s, t, it.next())
        } else {
            let s_end = line
                .find(char::is_whitespace)
                .ok_or_else(|| format!("line {lineno}: missing target_rva column"))?;
            let s = &line[..s_end];
            let rest = line[s_end..].trim_start();
            if let Some(t_end) = rest.find(char::is_whitespace) {
                let t = &rest[..t_end];
                let lbl = rest[t_end..].trim_start();
                (s, t, Some(lbl))
            } else {
                (s, rest, None)
            }
        };

        if !saw_data_row {
            let hdr = src_tok.trim().to_ascii_lowercase();
            if matches!(hdr.as_str(), "source_rva" | "old_rva" | "src_rva") {
                saw_data_row = true;
                continue;
            }
        }
        saw_data_row = true;

        let source_rva =
            parse_rva_u32(src_tok).map_err(|e| format!("line {lineno}: source_rva: {e}"))?;
        if !seen.insert(source_rva) {
            return Err(format!(
                "line {lineno}: duplicate source_rva 0x{source_rva:x}"
            ));
        }
        let target_rva = if is_no_match_token(tgt_tok) {
            None
        } else {
            Some(parse_rva_u32(tgt_tok).map_err(|e| format!("line {lineno}: target_rva: {e}"))?)
        };
        let label = label_tok.and_then(|l| {
            let t = l.trim();
            if t.is_empty() {
                None
            } else {
                Some(t.to_string())
            }
        });

        pairs.push(KnownPair {
            source_rva,
            target_rva,
            label,
        });
    }

    Ok(pairs)
}

/// Evaluate a [`RosettaReport`] against ground-truth [`KnownPair`] entries.
pub fn evaluate_rosetta_pairs(pairs: &[KnownPair], report: &RosettaReport) -> RosettaEvalReport {
    let mut by_src: HashMap<u32, &RosettaMatch> = HashMap::with_capacity(report.matches.len());
    for m in &report.matches {
        by_src.entry(m.source_rva).or_insert(m);
    }

    let total_pairs = pairs.len();
    let mut high = EvalLevelCounts::default();
    let mut medium = EvalLevelCounts::default();
    let mut low = EvalLevelCounts::default();
    let mut low_rosetta_only = EvalLevelCounts::default();
    let mut low_disagree = DisagreeEvalCounts::default();
    let mut no_answer = 0usize;
    let mut reloc_raw = EvalLevelCounts::default();

    for pair in pairs {
        let Some(&m) = by_src.get(&pair.source_rva) else {
            no_answer += 1;
            continue;
        };

        if let Some(rp) = &m.reloc_pick {
            if Some(rp.target_rva) == pair.target_rva {
                reloc_raw.right += 1;
            } else {
                reloc_raw.wrong += 1;
            }
        }

        match m.confidence {
            RosettaConfidence::High => {
                if let Some(t) = m.target_rva {
                    if Some(t) == pair.target_rva {
                        high.right += 1;
                    } else {
                        high.wrong += 1;
                    }
                } else {
                    no_answer += 1;
                }
            }
            RosettaConfidence::Medium => {
                if let Some(t) = m.target_rva {
                    if Some(t) == pair.target_rva {
                        medium.right += 1;
                    } else {
                        medium.wrong += 1;
                    }
                } else {
                    no_answer += 1;
                }
            }
            RosettaConfidence::Low => match m.agreement {
                RosettaAgreement::Disagree => {
                    low_disagree.total += 1;
                    let reloc_ok = m
                        .reloc_pick
                        .as_ref()
                        .is_some_and(|rp| Some(rp.target_rva) == pair.target_rva);
                    let rosetta_ok = m
                        .candidates
                        .first()
                        .is_some_and(|c| Some(c.target_rva) == pair.target_rva);
                    if reloc_ok {
                        low_disagree.reloc_right += 1;
                    } else if rosetta_ok {
                        low_disagree.rosetta_right += 1;
                    } else {
                        low_disagree.neither_right += 1;
                    }
                }
                RosettaAgreement::RosettaOnly => {
                    if let Some(t) = m.target_rva {
                        if Some(t) == pair.target_rva {
                            low.right += 1;
                            low_rosetta_only.right += 1;
                        } else {
                            low.wrong += 1;
                            low_rosetta_only.wrong += 1;
                        }
                    } else {
                        no_answer += 1;
                    }
                }
                RosettaAgreement::Unmatched => {
                    no_answer += 1;
                }
                RosettaAgreement::BothAgree | RosettaAgreement::RelocOnly => {
                    if let Some(t) = m.target_rva {
                        if Some(t) == pair.target_rva {
                            low.right += 1;
                        } else {
                            low.wrong += 1;
                        }
                    } else {
                        no_answer += 1;
                    }
                }
            },
            RosettaConfidence::None => {
                no_answer += 1;
            }
        }
    }

    high.no_answer = total_pairs - high.answered();
    medium.no_answer = total_pairs - medium.answered();
    low.no_answer = total_pairs - low.answered();
    low_rosetta_only.no_answer = total_pairs - low_rosetta_only.answered();
    reloc_raw.no_answer = total_pairs - reloc_raw.answered();

    RosettaEvalReport {
        total_pairs,
        high,
        medium,
        low,
        low_rosetta_only,
        low_disagree,
        no_answer,
        reloc_raw,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_func(rva: u32, size_bytes: u32, name: Option<&str>, slots: &[(&str, u32, usize)]) -> PreparedRosettaFunc {
        PreparedRosettaFunc {
            primary_rva: rva,
            size_bytes,
            insn_count: 1,
            name: name.map(ToOwned::to_owned),
            vtable_slots: slots
                .iter()
                .map(|&(c, off, idx)| (c.to_owned(), off, idx))
                .collect(),
            rtti_refs: Vec::new(),
            strings: Vec::new(),
            imports: Vec::new(),
            callees: Vec::new(),
            callers: Vec::new(),
        }
    }

    fn mk_binary(funcs: Vec<PreparedRosettaFunc>) -> PreparedRosettaBinary {
        let rva_to_idx = funcs
            .iter()
            .enumerate()
            .map(|(i, f)| (f.primary_rva, i))
            .collect();
        PreparedRosettaBinary {
            funcs,
            rva_to_idx,
            rtti_class_names: BTreeSet::new(),
        }
    }

    /// Source scores exactly 0.70 against target 0x2000 (unique Alpha slot, no size bonus),
    /// 0.65 against target 0x2100 (shared Beta slot 0.60 + size proximity 0.05), and 0.60
    /// against target 0x2200 (shared Beta slot, no size bonus).
    fn margin_fixture() -> (PreparedRosettaBinary, PreparedRosettaBinary) {
        let source = mk_binary(vec![mk_func(
            0x1000,
            100,
            Some("Widget::work"),
            &[("Alpha", 0, 0), ("Beta", 0, 0)],
        )]);
        let target = mk_binary(vec![
            mk_func(0x2000, 0, Some("tgt_top"), &[("Alpha", 0, 0)]),
            mk_func(0x2100, 100, Some("tgt_second"), &[("Beta", 0, 0)]),
            mk_func(0x2200, 0, Some("tgt_third"), &[("Beta", 0, 0)]),
        ]);
        (source, target)
    }

    #[test]
    fn margin_includes_runner_up_filtered_by_min_score() {
        let (source, target) = margin_fixture();
        let opts = RosettaOptions {
            min_score: 0.68,
            top_k: 3,
            ..RosettaOptions::default()
        };
        let report = rosetta_match_prepared(&source, &target, &opts);
        assert_eq!(report.matches.len(), 1);
        let m = &report.matches[0];
        assert_eq!(m.candidates.len(), 1);
        assert_eq!(m.top_score, 0.70);
        assert_eq!(m.margin, 0.05, "runner-up at 0.65 below min_score 0.68 must set margin=0.05");
        assert_eq!(report.summary.matched_high_confidence, 0);
    }

    #[test]
    fn margin_includes_runner_up_truncated_by_top_k() {
        let (source, target) = margin_fixture();
        let opts = RosettaOptions {
            min_score: 0.45,
            top_k: 1,
            ..RosettaOptions::default()
        };
        let report = rosetta_match_prepared(&source, &target, &opts);
        assert_eq!(report.matches.len(), 1);
        let m = &report.matches[0];
        assert_eq!(m.candidates.len(), 1);
        assert_eq!(m.top_score, 0.70);
        assert_eq!(m.margin, 0.05, "runner-up at 0.65 past top_k=1 must set margin=0.05");
        assert_eq!(report.summary.matched_high_confidence, 0);
    }

    fn mk_reloc_match(
        old_rva: u32,
        new_rva: u32,
        wave: MatchWave,
        anchor: Option<AnchorKind>,
        confidence: f64,
        evidence: &[&str],
    ) -> crate::matcher::FunctionMatch {
        crate::matcher::FunctionMatch {
            old_rva,
            new_rva: Some(new_rva),
            status: RelocStatus::Matched {
                new_rva,
                wave,
                anchor,
            },
            wave: Some(wave),
            confidence,
            old_size_bytes: 32,
            new_size_bytes: Some(32),
            code_changed: false,
            evidence: evidence.iter().map(|s| (*s).to_string()).collect(),
        }
    }

    fn mk_reloc_report(mut matches: Vec<crate::matcher::FunctionMatch>) -> RelocReport {
        matches.sort_by_key(|m| m.old_rva);
        RelocReport {
            old_image_base: 0x1_4000_0000,
            new_image_base: 0x1_4000_0000,
            use_export_names: false,
            matches,
            vtable_diffs: Vec::new(),
            unmatched_new_functions: Vec::new(),
            summary: crate::matcher::RelocSummary::default(),
        }
    }

    #[test]
    fn standalone_never_marks_high_confidence() {
        let source = mk_binary(vec![
            mk_func(0x1000, 100, Some("Alpha::slot0"), &[("Alpha", 0, 0)]),
            mk_func(0x1010, 100, Some("UnmatchedFn"), &[]),
        ]);
        let target = mk_binary(vec![mk_func(
            0x2000,
            100,
            Some("tgt_alpha"),
            &[("Alpha", 0, 0)],
        )]);
        let report = rosetta_match_prepared(&source, &target, &RosettaOptions::default());
        assert_eq!(report.summary.source_evaluated, 2);
        assert_eq!(report.summary.matched_high_confidence, 0);
        assert_eq!(report.summary.matched_medium_confidence, 0);
        assert_eq!(report.summary.matched_low_confidence, 1);
        assert_eq!(report.summary.matched_candidates, 1);
        assert_eq!(report.summary.unmatched, 1);
        assert_eq!(report.summary.both_agree, 0);
        assert_eq!(report.summary.reloc_only, 0);
        assert_eq!(report.summary.disagree, 0);
        assert_eq!(report.summary.rosetta_only, 1);
        assert_eq!(report.summary.target_conflicts_demoted, 0);

        let m_hit = report.matches.iter().find(|m| m.source_rva == 0x1000).unwrap();
        assert_eq!(m_hit.confidence, RosettaConfidence::Low);
        assert_eq!(m_hit.agreement, RosettaAgreement::RosettaOnly);
        assert_eq!(m_hit.target_rva, Some(0x2000));
        assert_eq!(m_hit.target_rva_hex.as_deref(), Some("0x2000"));
        assert_eq!(m_hit.target_name.as_deref(), Some("tgt_alpha"));
        assert!(m_hit.reloc_pick.is_none());

        let m_miss = report.matches.iter().find(|m| m.source_rva == 0x1010).unwrap();
        assert_eq!(m_miss.confidence, RosettaConfidence::None);
        assert_eq!(m_miss.agreement, RosettaAgreement::Unmatched);
        assert_eq!(m_miss.target_rva, None);
        assert_eq!(m_miss.target_rva_hex, None);
        assert_eq!(m_miss.target_name, None);
        assert!(m_miss.reloc_pick.is_none());
    }

    #[test]
    fn backward_compat_deserialize_old_rosetta_report() {
        let old_json = r#"{
            "summary": {
                "source_evaluated": 1,
                "matched_high_confidence": 1,
                "matched_candidates": 1,
                "unmatched": 0,
                "shared_rtti_classes": 2,
                "shared_rare_strings": 3,
                "elapsed_ms": 4
            },
            "matches": [
                {
                    "source_rva": 4096,
                    "source_rva_hex": "0x1000",
                    "source_name": "Foo",
                    "top_score": 0.75,
                    "margin": 0.25,
                    "candidates": [
                        {
                            "target_rva": 8192,
                            "target_rva_hex": "0x2000",
                            "target_name": "Bar",
                            "score": 0.75,
                            "signals": ["vtable:Foo::slot_0"]
                        }
                    ]
                }
            ]
        }"#;
        let report: RosettaReport = serde_json::from_str(old_json).expect("deserialize old json");
        assert_eq!(report.summary.matched_medium_confidence, 0);
        assert_eq!(report.summary.matched_low_confidence, 0);
        assert_eq!(report.summary.both_agree, 0);
        assert_eq!(report.summary.reloc_only, 0);
        assert_eq!(report.summary.disagree, 0);
        assert_eq!(report.summary.rosetta_only, 0);
        assert_eq!(report.summary.target_conflicts_demoted, 0);
        assert_eq!(report.matches[0].confidence, RosettaConfidence::Low);
        assert_eq!(report.matches[0].agreement, RosettaAgreement::RosettaOnly);
        assert_eq!(report.matches[0].target_rva, None);
        assert_eq!(report.matches[0].reloc_pick, None);
    }

    #[test]
    fn combined_all_five_states_rule_b_matched_only_and_limit() {
        let mut rule_b_src = mk_func(0x1050, 0, Some("RuleBWeak"), &[]);
        rule_b_src.strings = vec!["SHARED_RULE_B_STR".to_string()];
        let mut rule_b_tgt = mk_func(0x2050, 0, Some("tgt_rule_b"), &[]);
        rule_b_tgt.strings = vec!["SHARED_RULE_B_STR".to_string()];
        let mut rule_b_decoy = mk_func(0x2060, 0, Some("tgt_rule_b_decoy"), &[]);
        rule_b_decoy.strings = vec!["SHARED_RULE_B_STR".to_string()];

        let source = mk_binary(vec![
            mk_func(0x1000, 100, Some("BothAgreeFn"), &[("Alpha", 0, 0)]),
            mk_func(0x1010, 100, Some("RelocOnlyFn"), &[]),
            mk_func(0x1020, 100, Some("DisagreeFn"), &[("Beta", 0, 0)]),
            mk_func(0x1030, 100, Some("RosettaOnlyFn"), &[("Gamma", 0, 0)]),
            mk_func(0x1040, 100, Some("UnmatchedFn"), &[]),
            rule_b_src,
        ]);
        let target = mk_binary(vec![
            mk_func(0x2000, 100, Some("tgt_both"), &[("Alpha", 0, 0)]),
            mk_func(0x2010, 100, Some("tgt_reloc_only"), &[]),
            mk_func(0x2020, 100, Some("tgt_disagree_reloc"), &[]),
            mk_func(0x2030, 100, Some("tgt_disagree_rosetta"), &[("Beta", 0, 0)]),
            mk_func(0x2040, 100, Some("tgt_rosetta_only"), &[("Gamma", 0, 0)]),
            rule_b_tgt,
            rule_b_decoy,
        ]);

        let reloc = mk_reloc_report(vec![
            mk_reloc_match(
                0x1000,
                0x2000,
                MatchWave::ExactAnchor,
                Some(AnchorKind::RttiVtableSlot),
                0.99,
                &["rtti_slot"],
            ),
            mk_reloc_match(
                0x1010,
                0x2010,
                MatchWave::StructuralFingerprint,
                None,
                0.8234,
                &["cfg", "xdata"],
            ),
            mk_reloc_match(
                0x1020,
                0x2020,
                MatchWave::CallgraphPropagation,
                None,
                0.88,
                &["caller_edge"],
            ),
            // Matched status with new_rva == None must be ignored.
            crate::matcher::FunctionMatch {
                old_rva: 0x1030,
                new_rva: None,
                status: RelocStatus::Matched {
                    new_rva: 0x2040,
                    wave: MatchWave::ExactAnchor,
                    anchor: Some(AnchorKind::UniqueStringXref),
                },
                wave: Some(MatchWave::ExactAnchor),
                confidence: 0.95,
                old_size_bytes: 32,
                new_size_bytes: None,
                code_changed: false,
                evidence: vec!["missing_new_rva".to_string()],
            },
            // Rule B: Rosetta top candidate is 0.45 (< 0.65, >= 0.45) and agrees with reloc.
            mk_reloc_match(
                0x1050,
                0x2050,
                MatchWave::ExactAnchor,
                Some(AnchorKind::UniqueStringXref),
                0.97,
                &["str"],
            ),
        ]);

        let full = rosetta_match_combined(&source, &target, &reloc, &RosettaOptions::default());
        assert_eq!(full.summary.source_evaluated, 6);
        assert_eq!(full.summary.matched_high_confidence, 2);
        assert_eq!(full.summary.matched_medium_confidence, 1);
        assert_eq!(full.summary.matched_low_confidence, 2);
        assert_eq!(full.summary.matched_candidates, 5);
        assert_eq!(full.summary.unmatched, 1);
        assert_eq!(full.summary.both_agree, 2);
        assert_eq!(full.summary.reloc_only, 1);
        assert_eq!(full.summary.disagree, 1);
        assert_eq!(full.summary.rosetta_only, 1);
        assert_eq!(full.summary.target_conflicts_demoted, 0);

        // Sort order: High (desc score), Medium, Low (desc score), None.
        let ordered: Vec<(u32, RosettaConfidence, RosettaAgreement)> = full
            .matches
            .iter()
            .map(|m| (m.source_rva, m.confidence, m.agreement))
            .collect();
        assert_eq!(
            ordered,
            vec![
                (0x1000, RosettaConfidence::High, RosettaAgreement::BothAgree),
                (0x1050, RosettaConfidence::High, RosettaAgreement::BothAgree),
                (0x1010, RosettaConfidence::Medium, RosettaAgreement::RelocOnly),
                (0x1020, RosettaConfidence::Low, RosettaAgreement::Disagree),
                (0x1030, RosettaConfidence::Low, RosettaAgreement::RosettaOnly),
                (0x1040, RosettaConfidence::None, RosettaAgreement::Unmatched),
            ]
        );

        let m_both = &full.matches[0];
        assert_eq!(m_both.target_rva, Some(0x2000));
        assert_eq!(m_both.target_rva_hex.as_deref(), Some("0x2000"));
        assert_eq!(m_both.target_name.as_deref(), Some("tgt_both"));
        assert_eq!(m_both.reloc_pick.as_ref().unwrap().target_rva, 0x2000);
        assert_eq!(
            m_both.reloc_pick.as_ref().unwrap().anchor_kind,
            Some(AnchorKind::RttiVtableSlot)
        );

        let m_rule_b = &full.matches[1];
        assert!(
            m_rule_b.top_score >= 0.45 && m_rule_b.top_score < HIGH_CONF_SCORE,
            "expected Rule B weak score in [0.45, 0.65), got {}",
            m_rule_b.top_score
        );

        let m_reloc = &full.matches[2];
        assert_eq!(m_reloc.target_rva, Some(0x2010));
        assert_eq!(m_reloc.target_rva_hex.as_deref(), Some("0x2010"));
        assert_eq!(m_reloc.target_name.as_deref(), Some("tgt_reloc_only"));
        assert_eq!(m_reloc.top_score, 0.8234);
        assert_eq!(m_reloc.margin, 0.0);
        assert!(m_reloc.candidates.is_empty());
        assert_eq!(
            m_reloc.reloc_pick.as_ref().unwrap().evidence,
            "cfg; xdata"
        );

        let m_dis = &full.matches[3];
        assert_eq!(m_dis.target_rva, None);
        assert_eq!(m_dis.target_rva_hex, None);
        assert_eq!(m_dis.target_name, None);
        assert_eq!(m_dis.reloc_pick.as_ref().unwrap().target_rva, 0x2020);
        assert_eq!(m_dis.candidates[0].target_rva, 0x2030);

        let m_ros = &full.matches[4];
        assert_eq!(m_ros.target_rva, Some(0x2040));
        assert_eq!(m_ros.target_name.as_deref(), Some("tgt_rosetta_only"));
        assert!(m_ros.reloc_pick.is_none());

        let m_un = &full.matches[5];
        assert_eq!(m_un.target_rva, None);
        assert_eq!(m_un.top_score, 0.0);
        assert_eq!(m_un.margin, 0.0);
        assert!(m_un.reloc_pick.is_none());

        // matched_only=true must retain RelocOnly and drop Unmatched while preserving summary.
        let matched_only = rosetta_match_combined(
            &source,
            &target,
            &reloc,
            &RosettaOptions {
                matched_only: true,
                limit: Some(3),
                ..RosettaOptions::default()
            },
        );
        assert_eq!(matched_only.matches.len(), 3);
        assert!(matched_only
            .matches
            .iter()
            .any(|m| m.agreement == RosettaAgreement::RelocOnly));
        assert_eq!(matched_only.summary.unmatched, 1);
        assert_eq!(matched_only.summary.source_evaluated, 6);
    }

    #[test]
    fn combined_high_collision_guard_demotes_all_conflicting_sources() {
        let source = mk_binary(vec![
            mk_func(0x1000, 100, Some("SrcA"), &[("Alpha", 0, 0)]),
            mk_func(0x1010, 100, Some("SrcB"), &[("Alpha", 0, 0)]),
        ]);
        let target = mk_binary(vec![mk_func(
            0x2000,
            100,
            Some("tgt_shared"),
            &[("Alpha", 0, 0)],
        )]);
        let reloc = mk_reloc_report(vec![
            mk_reloc_match(
                0x1000,
                0x2000,
                MatchWave::ExactAnchor,
                Some(AnchorKind::RttiVtableSlot),
                0.98,
                &["a"],
            ),
            mk_reloc_match(
                0x1010,
                0x2000,
                MatchWave::ExactAnchor,
                Some(AnchorKind::RttiVtableSlot),
                0.97,
                &["b"],
            ),
        ]);

        let report = rosetta_match_combined(&source, &target, &reloc, &RosettaOptions::default());
        assert_eq!(report.summary.matched_high_confidence, 0);
        assert_eq!(report.summary.matched_low_confidence, 2);
        assert_eq!(report.summary.both_agree, 2);
        assert_eq!(report.summary.target_conflicts_demoted, 2);
        for m in &report.matches {
            assert_eq!(m.confidence, RosettaConfidence::Low);
            assert_eq!(m.agreement, RosettaAgreement::BothAgree);
            assert_eq!(m.target_rva, Some(0x2000));
        }
    }

    #[test]
    fn parse_known_pairs_formats_and_errors() {
        let csv = "\u{feff}# comment line\r\n\r\nsource_rva,target_rva,name\r\n0x1000,0x2000,Foo,Bar\r\n4112,8208,DecPair\r\n0x1020,none,NoMatchNone\r\n0x1030,null,NoMatchNull\r\n0x1040,-,NoMatchDash\r\n0x1050,,NoMatchEmpty\r\n";
        let pairs = parse_known_pairs(csv).expect("parse csv");
        assert_eq!(
            pairs,
            vec![
                KnownPair {
                    source_rva: 0x1000,
                    target_rva: Some(0x2000),
                    label: Some("Foo,Bar".to_string()),
                },
                KnownPair {
                    source_rva: 4112,
                    target_rva: Some(8208),
                    label: Some("DecPair".to_string()),
                },
                KnownPair {
                    source_rva: 0x1020,
                    target_rva: None,
                    label: Some("NoMatchNone".to_string()),
                },
                KnownPair {
                    source_rva: 0x1030,
                    target_rva: None,
                    label: Some("NoMatchNull".to_string()),
                },
                KnownPair {
                    source_rva: 0x1040,
                    target_rva: None,
                    label: Some("NoMatchDash".to_string()),
                },
                KnownPair {
                    source_rva: 0x1050,
                    target_rva: None,
                    label: Some("NoMatchEmpty".to_string()),
                },
            ]
        );

        let tsv = "old_rva\tnew_rva\tlabel\n0x10\t0x20\tTabFn\n";
        assert_eq!(
            parse_known_pairs(tsv).expect("parse tsv"),
            vec![KnownPair {
                source_rva: 0x10,
                target_rva: Some(0x20),
                label: Some("TabFn".to_string()),
            }]
        );

        let ws = "src_rva target_rva\n0x30 0x40 Space Fn\n";
        assert_eq!(
            parse_known_pairs(ws).expect("parse whitespace"),
            vec![KnownPair {
                source_rva: 0x30,
                target_rva: Some(0x40),
                label: Some("Space Fn".to_string()),
            }]
        );

        let json_arr = r#"[
            {"source_rva": 4096, "target_rva": "0x2000", "label": "LblA"},
            {"source_rva": "0x1010", "target_rva": null, "name": "NameB"}
        ]"#;
        assert_eq!(
            parse_known_pairs(json_arr).expect("parse json array"),
            vec![
                KnownPair {
                    source_rva: 0x1000,
                    target_rva: Some(0x2000),
                    label: Some("LblA".to_string()),
                },
                KnownPair {
                    source_rva: 0x1010,
                    target_rva: None,
                    label: Some("NameB".to_string()),
                },
            ]
        );

        let json_obj = r#"{"pairs": [{"source_rva": "0x50", "target_rva": 96}]}"#;
        assert_eq!(
            parse_known_pairs(json_obj).expect("parse json object"),
            vec![KnownPair {
                source_rva: 0x50,
                target_rva: Some(96),
                label: None,
            }]
        );

        assert!(parse_known_pairs("0x1000,0x2000\n0x1000,0x3000\n")
            .unwrap_err()
            .contains("line 2"));
        assert!(parse_known_pairs(
            r#"[{"source_rva": "0x10", "target_rva": "0x20"},{"source_rva": 16, "target_rva": "0x30"}]"#
        )
        .unwrap_err()
        .contains("duplicate"));
        assert!(parse_known_pairs("0x1000,0x2000\nbad_rva,0x3000\n")
            .unwrap_err()
            .contains("line 2"));
        assert!(parse_known_pairs("0x1000\n")
            .unwrap_err()
            .contains("line 1"));
    }

    #[test]
    fn evaluate_rosetta_pairs_all_levels_disagree_and_no_match() {
        let mk_cand = |target_rva: u32| RosettaCandidate {
            target_rva,
            target_rva_hex: format!("0x{target_rva:x}"),
            target_name: None,
            score: 0.7,
            signals: Vec::new(),
        };
        let mk_pick = |target_rva: u32| RelocPick {
            target_rva,
            target_rva_hex: format!("0x{target_rva:x}"),
            target_name: None,
            score: 0.9,
            wave: MatchWave::ExactAnchor,
            anchor_kind: Some(AnchorKind::UniqueStringXref),
            evidence: "sig".to_string(),
        };
        let mk_match = |source_rva: u32,
                        confidence: RosettaConfidence,
                        agreement: RosettaAgreement,
                        target_rva: Option<u32>,
                        reloc_pick: Option<RelocPick>,
                        candidates: Vec<RosettaCandidate>| RosettaMatch {
            source_rva,
            source_rva_hex: format!("0x{source_rva:x}"),
            source_name: None,
            confidence,
            agreement,
            target_rva,
            target_rva_hex: target_rva.map(|t| format!("0x{t:x}")),
            target_name: None,
            top_score: 0.7,
            margin: 0.1,
            reloc_pick,
            candidates,
        };

        let report = RosettaReport {
            summary: RosettaSummary::default(),
            matches: vec![
                // High right
                mk_match(1, RosettaConfidence::High, RosettaAgreement::BothAgree, Some(101), Some(mk_pick(101)), vec![mk_cand(101)]),
                // High wrong (truth 999)
                mk_match(2, RosettaConfidence::High, RosettaAgreement::BothAgree, Some(102), Some(mk_pick(102)), vec![mk_cand(102)]),
                // Medium right
                mk_match(3, RosettaConfidence::Medium, RosettaAgreement::RelocOnly, Some(103), Some(mk_pick(103)), vec![]),
                // Low RosettaOnly right
                mk_match(4, RosettaConfidence::Low, RosettaAgreement::RosettaOnly, Some(104), None, vec![mk_cand(104)]),
                // Low RosettaOnly wrong (truth 998)
                mk_match(5, RosettaConfidence::Low, RosettaAgreement::RosettaOnly, Some(105), None, vec![mk_cand(105)]),
                // Low Disagree: reloc right
                mk_match(6, RosettaConfidence::Low, RosettaAgreement::Disagree, None, Some(mk_pick(106)), vec![mk_cand(906)]),
                // Low Disagree: rosetta right
                mk_match(7, RosettaConfidence::Low, RosettaAgreement::Disagree, None, Some(mk_pick(907)), vec![mk_cand(107)]),
                // Low Disagree: neither right
                mk_match(8, RosettaConfidence::Low, RosettaAgreement::Disagree, None, Some(mk_pick(908)), vec![mk_cand(808)]),
                // Demoted BothAgree right
                mk_match(9, RosettaConfidence::Low, RosettaAgreement::BothAgree, Some(109), Some(mk_pick(109)), vec![mk_cand(109)]),
                // Unmatched on real pair
                mk_match(10, RosettaConfidence::None, RosettaAgreement::Unmatched, None, None, vec![]),
                // Unmatched on no-match pair (target_rva = None) -> no_answer
                mk_match(12, RosettaConfidence::None, RosettaAgreement::Unmatched, None, None, vec![]),
                // High on no-match pair (target_rva = None) -> wrong!
                mk_match(13, RosettaConfidence::High, RosettaAgreement::BothAgree, Some(113), Some(mk_pick(113)), vec![mk_cand(113)]),
            ],
        };
        let pairs = vec![
            KnownPair { source_rva: 1, target_rva: Some(101), label: None },
            KnownPair { source_rva: 2, target_rva: Some(999), label: None },
            KnownPair { source_rva: 3, target_rva: Some(103), label: None },
            KnownPair { source_rva: 4, target_rva: Some(104), label: None },
            KnownPair { source_rva: 5, target_rva: Some(998), label: None },
            KnownPair { source_rva: 6, target_rva: Some(106), label: None },
            KnownPair { source_rva: 7, target_rva: Some(107), label: None },
            KnownPair { source_rva: 8, target_rva: Some(108), label: None },
            KnownPair { source_rva: 9, target_rva: Some(109), label: None },
            KnownPair { source_rva: 10, target_rva: Some(110), label: None },
            KnownPair { source_rva: 11, target_rva: Some(111), label: None }, // absent
            KnownPair { source_rva: 12, target_rva: None, label: None },
            KnownPair { source_rva: 13, target_rva: None, label: None },
        ];

        let eval = evaluate_rosetta_pairs(&pairs, &report);
        assert_eq!(eval.total_pairs, 13);
        assert_eq!(eval.high, EvalLevelCounts { right: 1, wrong: 2, no_answer: 10 });
        assert_eq!(eval.high.answered(), 3);
        assert_eq!(eval.medium, EvalLevelCounts { right: 1, wrong: 0, no_answer: 12 });
        assert_eq!(eval.low, EvalLevelCounts { right: 2, wrong: 1, no_answer: 10 });
        assert_eq!(eval.low_rosetta_only, EvalLevelCounts { right: 1, wrong: 1, no_answer: 11 });
        assert_eq!(
            eval.low_disagree,
            DisagreeEvalCounts {
                total: 3,
                reloc_right: 1,
                rosetta_right: 1,
                neither_right: 1,
            }
        );
        assert_eq!(eval.no_answer, 3); // sources 10, 11, 12
        assert_eq!(eval.reloc_raw, EvalLevelCounts { right: 4, wrong: 4, no_answer: 5 });
        for lvl in [eval.high, eval.medium, eval.low, eval.low_rosetta_only, eval.reloc_raw] {
            assert_eq!(lvl.right + lvl.wrong + lvl.no_answer, eval.total_pairs);
        }
    }

    #[test]
    fn combined_reuses_vtable_diffs_shifted_removed_changed_and_pure() {
        use crate::vtable::{VtableDiff, VtableSlotDiff, VtableSlotStatus};

        let mk_slot = |old_index: Option<usize>,
                       new_index: Option<usize>,
                       old_rva: Option<u32>,
                       new_rva: Option<u32>,
                       is_pure_stub: bool,
                       status: VtableSlotStatus| VtableSlotDiff {
            old_index,
            new_index,
            old_byte_offset: old_index.map(|i| (i * 8) as u32),
            new_byte_offset: new_index.map(|i| (i * 8) as u32),
            old_func_rva: old_rva,
            new_func_rva: new_rva,
            old_resolved_target_rva: old_rva,
            new_resolved_target_rva: new_rva,
            old_adjustor_delta: None,
            new_adjustor_delta: None,
            is_pure_stub,
            similarity: if matches!(status, VtableSlotStatus::Inserted | VtableSlotStatus::Removed) {
                0.0
            } else {
                0.90
            },
            status,
        };

        // Class `Widget` gained a new slot at index 1 (shifting old 1->2, 2->3), removed old 3,
        // changed target at slot 0, and kept a _purecall stub at slot 4.
        let source = mk_binary(vec![
            mk_func(0x1000, 0, Some("Widget::changed_0"), &[("Widget", 0, 0)]),
            mk_func(0x1010, 100, Some("Widget::slot_1"), &[("Widget", 0, 1)]),
            mk_func(0x1020, 100, Some("Widget::slot_2"), &[("Widget", 0, 2)]),
            mk_func(0x1030, 100, Some("Widget::removed_3"), &[("Widget", 0, 3)]),
            mk_func(0x1040, 16, Some("Widget::pure_4"), &[("Widget", 0, 4)]),
        ]);
        let target = mk_binary(vec![
            mk_func(0x2000, 0, Some("tgt_changed_0"), &[("Widget", 0, 0)]),
            mk_func(0x2010, 100, Some("tgt_inserted_1"), &[("Widget", 0, 1)]),
            mk_func(0x2020, 100, Some("tgt_shifted_from_1"), &[("Widget", 0, 2)]),
            mk_func(0x2030, 100, Some("tgt_shifted_from_2"), &[("Widget", 0, 3)]),
            mk_func(0x2040, 16, Some("tgt_pure_4"), &[("Widget", 0, 4)]),
        ]);

        let mut reloc = mk_reloc_report(vec![
            mk_reloc_match(
                0x1010,
                0x2020,
                MatchWave::ExactAnchor,
                Some(AnchorKind::RttiVtableSlot),
                0.99,
                &["rtti_slot_shifted_1_to_2"],
            ),
            mk_reloc_match(
                0x1020,
                0x2030,
                MatchWave::ExactAnchor,
                Some(AnchorKind::RttiVtableSlot),
                0.99,
                &["rtti_slot_shifted_2_to_3"],
            ),
        ]);
        reloc.vtable_diffs.push(VtableDiff {
            class_name: "Widget".to_string(),
            mangled_class_name: ".?AVWidget@@".to_string(),
            subobject_offset: 0,
            new_subobject_offset: 0,
            is_primary: true,
            base_subobject: None,
            old_vtable_rva: 0x3000,
            new_vtable_rva: 0x4000,
            old_col_rva: 0x3100,
            new_col_rva: 0x4100,
            old_slot_count: 5,
            new_slot_count: 5,
            slots: vec![
                mk_slot(
                    Some(0),
                    Some(0),
                    Some(0x1000),
                    Some(0x2000),
                    false,
                    VtableSlotStatus::TargetChanged,
                ),
                mk_slot(
                    None,
                    Some(1),
                    None,
                    Some(0x2010),
                    false,
                    VtableSlotStatus::Inserted,
                ),
                mk_slot(
                    Some(1),
                    Some(2),
                    Some(0x1010),
                    Some(0x2020),
                    false,
                    VtableSlotStatus::SlotShifted {
                        old_index: 1,
                        new_index: 2,
                    },
                ),
                mk_slot(
                    Some(2),
                    Some(3),
                    Some(0x1020),
                    Some(0x2030),
                    false,
                    VtableSlotStatus::SlotShifted {
                        old_index: 2,
                        new_index: 3,
                    },
                ),
                mk_slot(
                    Some(3),
                    None,
                    Some(0x1030),
                    None,
                    false,
                    VtableSlotStatus::Removed,
                ),
                mk_slot(
                    Some(4),
                    Some(4),
                    Some(0x1040),
                    Some(0x2040),
                    true,
                    VtableSlotStatus::Unchanged,
                ),
            ],
        });

        let report = rosetta_match_combined(&source, &target, &reloc, &RosettaOptions::default());

        // 1. Shifted old slot_1 -> new slot_2 (must NOT match inserted neighbor at new slot_1).
        let m1 = report
            .matches
            .iter()
            .find(|m| m.source_rva == 0x1010)
            .expect("Widget::slot_1");
        assert_eq!(m1.confidence, RosettaConfidence::High, "slot_1: {m1:?}");
        assert_eq!(m1.agreement, RosettaAgreement::BothAgree, "slot_1: {m1:?}");
        assert_eq!(m1.target_rva, Some(0x2020), "slot_1: {m1:?}");
        assert!(
            m1.top_score >= 0.70,
            "expected slot_1 top_score >= 0.70, got {m1:?}"
        );
        assert!(
            m1.candidates[0]
                .signals
                .iter()
                .any(|s| s == "vtable_aligned:Widget::slot_1->2"),
            "expected vtable_aligned:Widget::slot_1->2, got {:?}",
            m1.candidates[0].signals
        );

        // 2. Shifted old slot_2 -> new slot_3.
        let m2 = report
            .matches
            .iter()
            .find(|m| m.source_rva == 0x1020)
            .expect("Widget::slot_2");
        assert_eq!(m2.confidence, RosettaConfidence::High, "slot_2: {m2:?}");
        assert_eq!(m2.agreement, RosettaAgreement::BothAgree, "slot_2: {m2:?}");
        assert_eq!(m2.target_rva, Some(0x2030), "slot_2: {m2:?}");
        assert!(
            m2.candidates[0]
                .signals
                .iter()
                .any(|s| s == "vtable_aligned:Widget::slot_2->3"),
            "expected vtable_aligned:Widget::slot_2->3, got {:?}",
            m2.candidates[0].signals
        );

        // 3. Removed old slot_3 must NOT match new slot_3 via raw slot index.
        let m3 = report
            .matches
            .iter()
            .find(|m| m.source_rva == 0x1030)
            .expect("Widget::removed_3");
        assert_eq!(m3.confidence, RosettaConfidence::None, "removed_3: {m3:?}");
        assert_eq!(m3.agreement, RosettaAgreement::Unmatched, "removed_3: {m3:?}");
        assert_eq!(m3.target_rva, None, "removed_3: {m3:?}");
        assert!(m3.candidates.is_empty(), "removed_3: {m3:?}");

        // 4. TargetChanged old slot_0 stays below default min_score=0.45 when uncorroborated.
        let m0 = report
            .matches
            .iter()
            .find(|m| m.source_rva == 0x1000)
            .expect("Widget::changed_0");
        assert_eq!(m0.confidence, RosettaConfidence::None, "changed_0: {m0:?}");
        assert_eq!(m0.target_rva, None, "changed_0: {m0:?}");
        assert!(m0.candidates.is_empty(), "changed_0: {m0:?}");

        // 5. Pure-call stub at slot_4 is skipped and scores 0.0.
        let m4 = report
            .matches
            .iter()
            .find(|m| m.source_rva == 0x1040)
            .expect("Widget::pure_4");
        assert_eq!(m4.confidence, RosettaConfidence::None, "pure_4: {m4:?}");
        assert!(m4.candidates.is_empty(), "pure_4: {m4:?}");

        // Verify TargetChanged exact score is 0.38 with vtable_changed: signal when min_score is lowered.
        let low_opts = RosettaOptions {
            min_score: 0.25,
            ..RosettaOptions::default()
        };
        let low_report = rosetta_match_combined(&source, &target, &reloc, &low_opts);
        let m0_low = low_report
            .matches
            .iter()
            .find(|m| m.source_rva == 0x1000)
            .expect("Widget::changed_0 (low min_score)");
        assert_eq!(m0_low.candidates.len(), 1, "changed_0 low: {m0_low:?}");
        assert_eq!(m0_low.candidates[0].target_rva, 0x2000);
        assert!(
            (m0_low.candidates[0].score - 0.38).abs() < 1e-6,
            "expected TargetChanged score 0.38, got {}",
            m0_low.candidates[0].score
        );
        assert!(
            m0_low.candidates[0]
                .signals
                .iter()
                .any(|s| s == "vtable_changed:Widget::slot_0->0"),
            "expected vtable_changed:Widget::slot_0->0, got {:?}",
            m0_low.candidates[0].signals
        );

        // Standalone rosetta_match_prepared (no vtable_diffs) still uses raw slot matching.
        let standalone = rosetta_match_prepared(&source, &target, &RosettaOptions::default());
        let s1 = standalone
            .matches
            .iter()
            .find(|m| m.source_rva == 0x1010)
            .expect("standalone slot_1");
        assert_eq!(s1.candidates.first().map(|c| c.target_rva), Some(0x2010));
    }
}
