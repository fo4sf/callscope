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

/// Cross-game match record for one source function.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RosettaMatch {
    pub source_rva: u32,
    pub source_rva_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_name: Option<String>,
    pub top_score: f64,
    pub margin: f64,
    pub candidates: Vec<RosettaCandidate>,
}

/// Aggregate summary for a [`RosettaReport`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RosettaSummary {
    pub source_evaluated: usize,
    pub matched_high_confidence: usize,
    pub matched_candidates: usize,
    pub unmatched: usize,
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

struct ScoreContext<'a, 't> {
    tgt_n: usize,
    exact_slot_idx: &'a HashMap<(&'t str, u32, usize), Vec<usize>>,
    str_df: &'a HashMap<&'t str, usize>,
    rtti_df: &'a HashMap<&'t str, usize>,
    imp_df: &'a HashMap<&'t str, usize>,
    opts: &'a RosettaOptions,
}

fn score_pair(
    src: &PreparedRosettaFunc,
    tgt: &PreparedRosettaFunc,
    tgt_idx: usize,
    ctx: &ScoreContext<'_, '_>,
) -> (f64, Vec<String>) {
    let ScoreContext {
        tgt_n,
        exact_slot_idx,
        str_df,
        rtti_df,
        imp_df,
        opts,
    } = *ctx;
    let mut signals = Vec::new();
    let mut score = 0.0f64;
    let mut has_semantic = false;

    // 1. Exact or shifted RTTI vtable slot ownership.
    let mut best_vt_score = 0.0f64;
    let mut best_vt_signal: Option<String> = None;
    for (sc, soff, sidx) in &src.vtable_slots {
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
    let t0 = Instant::now();
    let tgt_n = target.funcs.len();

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
            if let Some(v) = exact_slot_idx.get(&(cls.as_str(), *off, *slot)) {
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
    let mut matched_high_confidence = 0usize;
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

        let (top_score, margin) = match ranked.first() {
            Some(c0) => (
                c0.score,
                ((c0.score - second_unfiltered_score).max(0.0) * 10_000.0).round() / 10_000.0,
            ),
            None => (0.0, 0.0),
        };

        if ranked.is_empty() {
            unmatched += 1;
        } else {
            matched_candidates += 1;
            if top_score >= HIGH_CONF_SCORE && margin >= HIGH_CONF_MARGIN {
                matched_high_confidence += 1;
            }
        }

        if !opts.matched_only || !ranked.is_empty() {
            matches.push(RosettaMatch {
                source_rva: sf.primary_rva,
                source_rva_hex: format!("0x{:x}", sf.primary_rva),
                source_name: sf.name.clone(),
                top_score,
                margin,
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
            matched_high_confidence,
            matched_candidates,
            unmatched,
            shared_rtti_classes,
            shared_rare_strings,
            elapsed_ms: t0.elapsed().as_millis() as u64,
        },
        matches,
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
}

