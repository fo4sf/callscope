//! RTTI class/vtable pairing, weighted monotonic (LCS / Needleman-Wunsch) slot alignment,
//! and structured per-slot vtable diffing (`Unchanged`, `SlotShifted`, `TargetChanged`,
//! `Inserted`, `Removed`).

use std::collections::{BTreeMap, BTreeSet};

use indexmap::IndexMap;
use rtti::{ClassInfo, RttiIndex, VtableInfo, VtableSlot};
use serde::{Deserialize, Serialize};

use crate::features::{structural_similarity, BinaryFeatures, FastU32Map, IdfTable};

/// Minimum pairwise slot similarity for two vtable slots to be aligned as the same
/// logical virtual method during monotonic DP alignment.
const SLOT_ALIGN_FLOOR: f64 = 0.50;

/// Minimum pairwise slot similarity required to emit a Wave 1 RTTI function anchor vote.
const ANCHOR_VOTE_MIN_SIM: f64 = 0.72;

/// Diff status of a single slot in a [`VtableDiff`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VtableSlotStatus {
    /// Same logical method at the same 0-based slot index.
    Unchanged,
    /// Same logical method shifted from `old_index` to `new_index` (e.g. `2 -> 3`).
    SlotShifted { old_index: usize, new_index: usize },
    /// Same logical slot position, but the target implementation was replaced or
    /// switched between inherited and overridden methods.
    TargetChanged,
    /// Brand-new virtual slot inserted in the new build (no old counterpart).
    Inserted,
    /// Virtual slot removed in the new build (no new counterpart).
    Removed,
}

/// Per-slot alignment and diff entry inside a [`VtableDiff`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VtableSlotDiff {
    /// 0-based slot index in the old vtable (`None` for [`VtableSlotStatus::Inserted`]).
    pub old_index: Option<usize>,
    /// 0-based slot index in the new vtable (`None` for [`VtableSlotStatus::Removed`]).
    pub new_index: Option<usize>,
    /// Byte offset (`old_index * 8`) in the old vtable.
    pub old_byte_offset: Option<u32>,
    /// Byte offset (`new_index * 8`) in the new vtable.
    pub new_byte_offset: Option<u32>,
    /// Raw slot function pointer RVA in the old vtable (thunk RVA for MI adjustors).
    pub old_func_rva: Option<u32>,
    /// Raw slot function pointer RVA in the new vtable (thunk RVA for MI adjustors).
    pub new_func_rva: Option<u32>,
    /// Resolved target method RVA in the old build (unwrapping MI adjustor thunks).
    pub old_resolved_target_rva: Option<u32>,
    /// Resolved target method RVA in the new build (unwrapping MI adjustor thunks).
    pub new_resolved_target_rva: Option<u32>,
    /// Signed `this`-pointer displacement if the old slot was an MI adjustor thunk.
    pub old_adjustor_delta: Option<i64>,
    /// Signed `this`-pointer displacement if the new slot is an MI adjustor thunk.
    pub new_adjustor_delta: Option<i64>,
    /// True if the aligned slot(s) refer to a pure-virtual trap stub (`_purecall`).
    pub is_pure_stub: bool,
    /// Computed slot similarity in `[0.0, 1.0]` (`0.0` for `Inserted` / `Removed`).
    pub similarity: f64,
    /// Slot diff classification.
    pub status: VtableSlotStatus,
}

/// Complete cross-build diff for one matched `(class_name, subobject_offset)` vtable pair.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VtableDiff {
    /// Demangled complete C++ class name (e.g. `"BaseA"`, `"Derived"`, `"LeafDerived"`).
    pub class_name: String,
    /// Mangled MSVC RTTI name (e.g. `".?AVBaseA@@"`).
    pub mangled_class_name: String,
    /// Subobject byte offset in the old build (`0` = primary, `> 0` = secondary MI base).
    pub subobject_offset: u32,
    /// Subobject byte offset in the new build (normally equal to `subobject_offset`).
    pub new_subobject_offset: u32,
    /// True if this is the primary vtable (`subobject_offset == 0`).
    pub is_primary: bool,
    /// Secondary base subobject name (e.g. `Some("BaseB")`), or `None` for primary vtables.
    pub base_subobject: Option<String>,
    /// RVA of `vtable[0]` in the old build.
    pub old_vtable_rva: u32,
    /// RVA of `vtable[0]` in the new build.
    pub new_vtable_rva: u32,
    /// RVA of the `RTTICompleteObjectLocator` in the old build.
    pub old_col_rva: u32,
    /// RVA of the `RTTICompleteObjectLocator` in the new build.
    pub new_col_rva: u32,
    /// Total slot count in the old vtable.
    pub old_slot_count: usize,
    /// Total slot count in the new vtable.
    pub new_slot_count: usize,
    /// Ordered per-slot alignment and diff entries.
    pub slots: Vec<VtableSlotDiff>,
}

impl VtableDiff {
    /// Find the diff entry corresponding to `old_index` in the old vtable.
    pub fn slot_for_old(&self, old_index: usize) -> Option<&VtableSlotDiff> {
        self.slots.iter().find(|s| s.old_index == Some(old_index))
    }

    /// Find the diff entry corresponding to `new_index` in the new vtable.
    pub fn slot_for_new(&self, new_index: usize) -> Option<&VtableSlotDiff> {
        self.slots.iter().find(|s| s.new_index == Some(new_index))
    }

    /// True if any slot shifted, changed target, was inserted, or was removed, or if the
    /// subobject offset shifted.
    pub fn has_changes(&self) -> bool {
        self.subobject_offset != self.new_subobject_offset
            || self
                .slots
                .iter()
                .any(|s| !matches!(s.status, VtableSlotStatus::Unchanged))
    }

    /// Return all slots whose status is [`VtableSlotStatus::SlotShifted`].
    pub fn shifted_slots(&self) -> Vec<&VtableSlotDiff> {
        self.slots
            .iter()
            .filter(|s| matches!(s.status, VtableSlotStatus::SlotShifted { .. }))
            .collect()
    }
}

/// Matched RTTI class pair (`old_class`, `new_class`) in base-before-derived order.
pub(crate) struct MatchedClassPair<'a> {
    pub old_class: &'a ClassInfo,
    pub new_class: &'a ClassInfo,
}

/// Output of vtable alignment: complete `VtableDiff`s plus high-confidence Wave 1 anchor votes
/// and matched-class ctor/dtor pairs.
pub(crate) struct VtableAlignmentResult {
    pub diffs: Vec<VtableDiff>,
    /// Candidate `(old_rva, new_rva, confidence, reason)` pairs voted by aligned vtable slots.
    pub slot_anchors: Vec<(u32, u32, f64, String)>,
    /// Candidate `(old_rva, new_rva, confidence, reason)` pairs from unique 1-to-1 ctors/dtors.
    pub ctor_dtor_anchors: Vec<(u32, u32, f64, String)>,
}

/// Pair RTTI classes between `old_rtti` and `new_rtti` by mangled name (with unique
/// demangled-name fallback), sorted topologically base-before-derived.
pub(crate) fn match_rtti_classes<'a>(
    old_rtti: &'a RttiIndex,
    new_rtti: &'a RttiIndex,
) -> Vec<MatchedClassPair<'a>> {
    let mut new_by_mangled: IndexMap<&str, &'a ClassInfo> = IndexMap::new();
    for cls in &new_rtti.classes {
        new_by_mangled.entry(cls.mangled_name.as_str()).or_insert(cls);
    }

    let mut pairs: Vec<MatchedClassPair<'a>> = Vec::new();
    let mut matched_old: BTreeSet<&str> = BTreeSet::new();
    let mut matched_new: BTreeSet<&str> = BTreeSet::new();

    // Primary match: exact mangled MSVC RTTI TypeDescriptor name.
    for old_cls in &old_rtti.classes {
        if let Some(&new_cls) = new_by_mangled.get(old_cls.mangled_name.as_str()) {
            if matched_new.insert(new_cls.mangled_name.as_str()) {
                matched_old.insert(old_cls.mangled_name.as_str());
                pairs.push(MatchedClassPair { old_class: old_cls, new_class: new_cls });
            }
        }
    }

    // Fallback: unique demangled name match among remaining unmatched classes.
    let mut old_by_demangled: IndexMap<&str, Vec<&'a ClassInfo>> = IndexMap::new();
    for old_cls in &old_rtti.classes {
        if !matched_old.contains(old_cls.mangled_name.as_str()) {
            old_by_demangled
                .entry(old_cls.demangled_name.as_str())
                .or_default()
                .push(old_cls);
        }
    }
    let mut new_by_demangled: IndexMap<&str, Vec<&'a ClassInfo>> = IndexMap::new();
    for new_cls in &new_rtti.classes {
        if !matched_new.contains(new_cls.mangled_name.as_str()) {
            new_by_demangled
                .entry(new_cls.demangled_name.as_str())
                .or_default()
                .push(new_cls);
        }
    }
    for (demangled, old_list) in old_by_demangled {
        if old_list.len() == 1 {
            if let Some(new_list) = new_by_demangled.get(demangled) {
                if new_list.len() == 1 {
                    pairs.push(MatchedClassPair {
                        old_class: old_list[0],
                        new_class: new_list[0],
                    });
                }
            }
        }
    }

    // Sort base-before-derived so parent vtable slot alignments guide derived classes.
    pairs.sort_by(|a, b| {
        a.old_class
            .bases
            .len()
            .cmp(&b.old_class.bases.len())
            .then_with(|| a.old_class.demangled_name.cmp(&b.old_class.demangled_name))
            .then_with(|| a.old_class.mangled_name.cmp(&b.old_class.mangled_name))
    });

    pairs
}

/// Pair vtables within a matched class pair by `subobject_offset`, falling back to
/// unique `base_subobject` name if a secondary subobject offset shifted.
fn pair_class_vtables<'a>(
    old_cls: &'a ClassInfo,
    new_cls: &'a ClassInfo,
) -> Vec<(&'a VtableInfo, &'a VtableInfo)> {
    let mut paired = Vec::new();
    let mut used_old = vec![false; old_cls.vtables.len()];
    let mut used_new = vec![false; new_cls.vtables.len()];

    // Pass 1: exact subobject_offset match (0 -> 0, 16 -> 16, ...).
    for (oi, ovt) in old_cls.vtables.iter().enumerate() {
        if let Some((ni, nvt)) = new_cls
            .vtables
            .iter()
            .enumerate()
            .find(|(ni, nvt)| !used_new[*ni] && nvt.subobject_offset == ovt.subobject_offset)
        {
            used_old[oi] = true;
            used_new[ni] = true;
            paired.push((ovt, nvt));
        }
    }

    // Pass 2: secondary vtables whose subobject_offset shifted, paired by unique base_subobject name.
    for (oi, ovt) in old_cls.vtables.iter().enumerate() {
        if used_old[oi] {
            continue;
        }
        let Some(ref base_name) = ovt.base_subobject else {
            continue;
        };
        let matching_new: Vec<(usize, &VtableInfo)> = new_cls
            .vtables
            .iter()
            .enumerate()
            .filter(|(ni, nvt)| {
                !used_new[*ni] && nvt.base_subobject.as_deref() == Some(base_name.as_str())
            })
            .collect();
        if matching_new.len() == 1 {
            let (ni, nvt) = matching_new[0];
            used_old[oi] = true;
            used_new[ni] = true;
            paired.push((ovt, nvt));
        }
    }

    paired
}

/// Compute all [`VtableDiff`]s and Wave 1 RTTI vtable/ctor/dtor anchor candidates.
///
/// `known_old_to_new` and `known_new_to_old` hold already-established matches (e.g., from
/// symbol hints / unique strings in Wave 1, or the complete match map during the final diff pass).
#[allow(clippy::too_many_arguments)]
pub(crate) fn align_all_vtables(
    old_rtti: &RttiIndex,
    new_rtti: &RttiIndex,
    old_feats: &BinaryFeatures,
    new_feats: &BinaryFeatures,
    idf: &IdfTable,
    known_old_to_new: &FastU32Map<u32>,
    known_new_to_old: &FastU32Map<u32>,
    old_names: &BTreeMap<u32, String>,
    new_names: &BTreeMap<u32, String>,
    cross_game: bool,
) -> VtableAlignmentResult {
    let class_pairs = match_rtti_classes(old_rtti, new_rtti);

    // Local working map seeded from `known_old_to_new` so parent vtable alignments immediately
    // reinforce inherited methods in derived classes during the same pass.
    let mut local_old_to_new = known_old_to_new.clone();
    let mut local_new_to_old = known_new_to_old.clone();

    // Parent vtable slot transition hints: `(class_demangled, subobject_key) -> (old_idx -> new_idx)`.
    // `subobject_key` is `""` for primary vtable or `base_subobject` name for secondary vtables.
    let mut class_slot_maps: BTreeMap<(String, String), BTreeMap<usize, usize>> = BTreeMap::new();

    // Vote aggregator: `old_rva -> BTreeMap<new_rva, (best_sim, vote_count, reason)>`.
    let mut raw_votes: BTreeMap<u32, BTreeMap<u32, (f64, usize, String)>> = BTreeMap::new();
    let mut diffs = Vec::new();
    let mut ctor_dtor_anchors = Vec::new();

    for pair in &class_pairs {
        let vt_pairs = pair_class_vtables(pair.old_class, pair.new_class);

        for (old_vt, new_vt) in vt_pairs {
            // Find any base class slot-mapping hint for this vtable.
            let sub_key = old_vt.base_subobject.clone().unwrap_or_default();
            let base_hint = find_parent_slot_hint(pair.old_class, &sub_key, &class_slot_maps);

            let diff = align_single_vtable(
                old_vt,
                new_vt,
                old_feats,
                new_feats,
                idf,
                &local_old_to_new,
                &local_new_to_old,
                old_names,
                new_names,
                base_hint,
                cross_game,
            );

            // Record slot transition map for derived classes.
            let mut slot_map = BTreeMap::new();
            for s in &diff.slots {
                if let (Some(oi), Some(ni)) = (s.old_index, s.new_index) {
                    if matches!(
                        s.status,
                        VtableSlotStatus::Unchanged | VtableSlotStatus::SlotShifted { .. }
                    ) {
                        slot_map.insert(oi, ni);
                    }
                }
            }
            class_slot_maps.insert((pair.old_class.demangled_name.clone(), sub_key), slot_map);

            // Accumulate Wave 1 anchor votes from high-confidence aligned slots.
            for s in &diff.slots {
                if !matches!(
                    s.status,
                    VtableSlotStatus::Unchanged | VtableSlotStatus::SlotShifted { .. }
                ) || s.similarity < ANCHOR_VOTE_MIN_SIM
                {
                    continue;
                }
                if let (Some(old_target), Some(new_target)) =
                    (s.old_resolved_target_rva, s.new_resolved_target_rva)
                {
                    let reason = format!(
                        "RTTI vtable {}[+0x{:x}] slot {} -> {}",
                        diff.class_name,
                        diff.subobject_offset,
                        s.old_index.unwrap_or(0),
                        s.new_index.unwrap_or(0)
                    );
                    record_vote(&mut raw_votes, old_target, new_target, s.similarity, &reason);

                    // Propagate strong non-pure votes immediately to local maps for derived classes.
                    if !s.is_pure_stub
                        && s.similarity >= 0.85
                        && !local_old_to_new.contains_key(&old_target)
                        && !local_new_to_old.contains_key(&new_target)
                    {
                        local_old_to_new.insert(old_target, new_target);
                        local_new_to_old.insert(new_target, old_target);
                    }
                }

                // Also vote for MI `this`-adjustor thunks themselves when both slots wrap thunks.
                if let (Some(old_fn), Some(new_fn), Some(old_t), Some(new_t)) = (
                    s.old_func_rva,
                    s.new_func_rva,
                    s.old_resolved_target_rva,
                    s.new_resolved_target_rva,
                ) {
                    if old_fn != old_t
                        && new_fn != new_t
                        && s.old_adjustor_delta.is_some()
                        && s.old_adjustor_delta == s.new_adjustor_delta
                    {
                        let reason = format!(
                            "RTTI adjustor thunk {}[+0x{:x}] slot {} (delta={})",
                            diff.class_name,
                            diff.subobject_offset,
                            s.old_index.unwrap_or(0),
                            s.old_adjustor_delta.unwrap_or(0)
                        );
                        record_vote(&mut raw_votes, old_fn, new_fn, s.similarity, &reason);
                    }
                }
            }

            diffs.push(diff);
        }

        // Unique 1-to-1 RTTI constructor & destructor anchors per matched class.
        if pair.old_class.ctors.len() == 1 && pair.new_class.ctors.len() == 1 {
            let old_c = pair.old_class.ctors[0];
            let new_c = pair.new_class.ctors[0];
            let sim = pair_struct_sim(old_c, new_c, old_feats, new_feats, idf);
            if sim >= 0.40 {
                ctor_dtor_anchors.push((
                    old_c,
                    new_c,
                    sim.clamp(0.95, 0.99),
                    format!("RTTI unique constructor of {}", pair.old_class.demangled_name),
                ));
            }
        }
        if pair.old_class.dtors.len() == 1 && pair.new_class.dtors.len() == 1 {
            let old_d = pair.old_class.dtors[0];
            let new_d = pair.new_class.dtors[0];
            let sim = pair_struct_sim(old_d, new_d, old_feats, new_feats, idf);
            if sim >= 0.40 {
                ctor_dtor_anchors.push((
                    old_d,
                    new_d,
                    sim.clamp(0.95, 0.99),
                    format!("RTTI unique destructor of {}", pair.old_class.demangled_name),
                ));
            }
        }
    }

    // Resolve aggregated vtable-slot votes deterministically: accept consistent 1-to-1 mappings.
    let slot_anchors = resolve_consistent_votes(raw_votes);

    // Sort vtable diffs deterministically by `(class_name, subobject_offset, old_vtable_rva)`.
    diffs.sort_by(|a, b| {
        a.class_name
            .cmp(&b.class_name)
            .then_with(|| a.subobject_offset.cmp(&b.subobject_offset))
            .then_with(|| a.old_vtable_rva.cmp(&b.old_vtable_rva))
    });

    VtableAlignmentResult {
        diffs,
        slot_anchors,
        ctor_dtor_anchors,
    }
}

fn find_parent_slot_hint<'a>(
    old_cls: &ClassInfo,
    sub_key: &str,
    class_slot_maps: &'a BTreeMap<(String, String), BTreeMap<usize, usize>>,
) -> Option<&'a BTreeMap<usize, usize>> {
    // Check direct bases first (for primary vtables, primary base is `direct_bases[0]`;
    // for secondary vtables, match `sub_key` or direct base's own primary vtable).
    for base in &old_cls.direct_bases {
        if let Some(m) = class_slot_maps.get(&(base.clone(), sub_key.to_string())) {
            if !m.is_empty() {
                return Some(m);
            }
        }
    }
    if !sub_key.is_empty() {
        if let Some(m) = class_slot_maps.get(&(sub_key.to_string(), String::new())) {
            if !m.is_empty() {
                return Some(m);
            }
        }
    }
    None
}

fn record_vote(
    votes: &mut BTreeMap<u32, BTreeMap<u32, (f64, usize, String)>>,
    old_rva: u32,
    new_rva: u32,
    sim: f64,
    reason: &str,
) {
    let entry = votes
        .entry(old_rva)
        .or_default()
        .entry(new_rva)
        .or_insert_with(|| (0.0, 0, reason.to_string()));
    if sim > entry.0 {
        entry.0 = sim;
        entry.2 = reason.to_string();
    }
    entry.1 += 1;
}

fn resolve_consistent_votes(
    raw_votes: BTreeMap<u32, BTreeMap<u32, (f64, usize, String)>>,
) -> Vec<(u32, u32, f64, String)> {
    // For each `old_rva`, pick its unique (or strongly dominant) target `new_rva`.
    let mut best_for_old: BTreeMap<u32, (u32, f64, usize, String)> = BTreeMap::new();
    for (old_rva, targets) in raw_votes {
        let mut sorted: Vec<(u32, f64, usize, String)> = targets
            .into_iter()
            .map(|(new_rva, (sim, count, reason))| (new_rva, sim, count, reason))
            .collect();
        sorted.sort_by(|a, b| {
            b.2.cmp(&a.2)
                .then_with(|| b.1.total_cmp(&a.1))
                .then_with(|| a.0.cmp(&b.0))
        });
        if sorted.len() == 1 {
            best_for_old.insert(old_rva, sorted.remove(0));
        } else if sorted.len() >= 2 {
            // Require clear majority & confidence lead if conflicting vtable votes occurred.
            if sorted[0].2 > sorted[1].2 && sorted[0].1 >= sorted[1].1 {
                best_for_old.insert(old_rva, sorted.remove(0));
            }
        }
    }

    // Ensure 1-to-1 reverse uniqueness on `new_rva` too.
    let mut reverse: BTreeMap<u32, Vec<(u32, f64, usize, String)>> = BTreeMap::new();
    for (old_rva, (new_rva, sim, count, reason)) in best_for_old {
        reverse
            .entry(new_rva)
            .or_default()
            .push((old_rva, sim, count, reason));
    }

    let mut resolved = Vec::new();
    for (new_rva, mut claimants) in reverse {
        claimants.sort_by(|a, b| {
            b.2.cmp(&a.2)
                .then_with(|| b.1.total_cmp(&a.1))
                .then_with(|| a.0.cmp(&b.0))
        });
        if claimants.len() == 1 {
            let (old_rva, sim, _, reason) = claimants.remove(0);
            resolved.push((old_rva, new_rva, sim.clamp(0.95, 1.0), reason));
        } else if claimants.len() >= 2 && claimants[0].1 - claimants[1].1 >= 0.15 {
            let (old_rva, sim, _, reason) = claimants.remove(0);
            resolved.push((old_rva, new_rva, sim.clamp(0.92, 0.99), reason));
        }
    }
    resolved.sort_by_key(|&(old_rva, _, _, _)| old_rva);
    resolved
}

fn pair_struct_sim(
    old_rva: u32,
    new_rva: u32,
    old_feats: &BinaryFeatures,
    new_feats: &BinaryFeatures,
    idf: &IdfTable,
) -> f64 {
    match (old_feats.get(old_rva), new_feats.get(new_rva)) {
        (Some(of), Some(nf)) => structural_similarity(of, nf, idf),
        _ => 0.0,
    }
}

/// Pairwise similarity between two vtable slots in `[0.0, 1.0]`.
#[allow(clippy::too_many_arguments)]
fn compute_slot_similarity(
    old_s: &VtableSlot,
    new_s: &VtableSlot,
    old_feats: &BinaryFeatures,
    new_feats: &BinaryFeatures,
    idf: &IdfTable,
    known_old_to_new: &FastU32Map<u32>,
    known_new_to_old: &FastU32Map<u32>,
    old_names: &BTreeMap<u32, String>,
    new_names: &BTreeMap<u32, String>,
    base_hint: Option<&BTreeMap<usize, usize>>,
    cross_game: bool,
) -> f64 {
    // Pure virtual stubs (`_purecall`).
    if old_s.is_pure_stub && new_s.is_pure_stub {
        let mut s = 0.85;
        if base_hint.and_then(|m| m.get(&old_s.index)) == Some(&new_s.index) {
            s = 0.92;
        }
        return s;
    }
    if old_s.is_pure_stub != new_s.is_pure_stub {
        return 0.05;
    }

    let old_t = old_s.resolved_target_rva;
    let new_t = new_s.resolved_target_rva;

    // Known function match (exact anchor or parent vtable match).
    if let Some(&mapped_new) = known_old_to_new.get(&old_t) {
        if mapped_new == new_t {
            return if old_s.adjustor_delta == new_s.adjustor_delta {
                1.0
            } else {
                0.96
            };
        }
        // `old_t` is already matched to a different function in the new binary.
        return 0.08;
    }
    if let Some(&mapped_old) = known_new_to_old.get(&new_t) {
        if mapped_old != old_t {
            return 0.08;
        }
    }

    // Explicit symbol / export name hint (when supplied).
    if let (Some(on), Some(nn)) = (old_names.get(&old_t), new_names.get(&new_t)) {
        if on == nn {
            return 0.99;
        }
    }

    let mut sim = if old_feats.get(old_t).is_some() && new_feats.get(new_t).is_some() {
        pair_struct_sim(old_t, new_t, old_feats, new_feats, idf)
    } else if old_feats.get(old_s.func_rva).is_some() && new_feats.get(new_s.func_rva).is_some() {
        pair_struct_sim(old_s.func_rva, new_s.func_rva, old_feats, new_feats, idf)
    } else if !cross_game && old_t == new_t && old_s.func_rva == new_s.func_rva {
        0.90
    } else {
        0.0
    };

    // Adjustor thunk consistency.
    if old_s.is_adjustor() != new_s.is_adjustor() {
        sim *= 0.70;
    } else if old_s.is_adjustor() && old_s.adjustor_delta == new_s.adjustor_delta {
        sim = (sim + 0.03).min(0.99);
    }

    // Gentle layout hint from aligned base class vtable (e.g. BaseA's `2 -> 3` shift).
    if base_hint.and_then(|m| m.get(&old_s.index)) == Some(&new_s.index) && sim >= 0.42 {
        sim = (sim + 0.08).min(0.98);
    }

    sim.clamp(0.0, 1.0)
}

/// Align one matched `(old_vt, new_vt)` pair via weighted monotonic DP (LCS / Needleman-Wunsch)
/// and classify every slot as `Unchanged`, `SlotShifted`, `TargetChanged`, `Inserted`, or `Removed`.
#[allow(clippy::too_many_arguments)]
fn align_single_vtable(
    old_vt: &VtableInfo,
    new_vt: &VtableInfo,
    old_feats: &BinaryFeatures,
    new_feats: &BinaryFeatures,
    idf: &IdfTable,
    known_old_to_new: &FastU32Map<u32>,
    known_new_to_old: &FastU32Map<u32>,
    old_names: &BTreeMap<u32, String>,
    new_names: &BTreeMap<u32, String>,
    base_hint: Option<&BTreeMap<usize, usize>>,
    cross_game: bool,
) -> VtableDiff {
    let m = old_vt.slots.len();
    let n = new_vt.slots.len();

    // Build M x N similarity matrix.
    let mut sim = vec![vec![0.0f64; n]; m];
    for (i, os) in old_vt.slots.iter().enumerate() {
        for (j, ns) in new_vt.slots.iter().enumerate() {
            sim[i][j] = compute_slot_similarity(
                os,
                ns,
                old_feats,
                new_feats,
                idf,
                known_old_to_new,
                known_new_to_old,
                old_names,
                new_names,
                base_hint,
                cross_game,
            );
        }
    }

    // Weighted LCS / Needleman-Wunsch DP over pairs meeting `SLOT_ALIGN_FLOOR`.
    let scale = m.max(n).max(1) as f64;
    let mut dp = vec![vec![0.0f64; n + 1]; m + 1];
    // Choice codes: 0 = match (i, j), 1 = skip old i, 2 = skip new j.
    let mut choice = vec![vec![1u8; n + 1]; m + 1];

    for i in (0..m).rev() {
        for j in (0..n).rev() {
            let skip_old = dp[i + 1][j];
            let skip_new = dp[i][j + 1];
            let (mut best, mut best_ch) = if skip_old >= skip_new {
                (skip_old, 1u8)
            } else {
                (skip_new, 2u8)
            };

            if sim[i][j] >= SLOT_ALIGN_FLOOR {
                let prox = 1.0 - (i as f64 - j as f64).abs() / scale;
                let gain = (sim[i][j] - SLOT_ALIGN_FLOOR + 0.15) + 0.015 * prox;
                let take = gain + dp[i + 1][j + 1];
                if take > best {
                    best = take;
                    best_ch = 0u8;
                }
            }
            dp[i][j] = best;
            choice[i][j] = best_ch;
        }
    }

    // Backtrack aligned anchor pairs `(old_idx, new_idx)`.
    let mut anchors: Vec<(usize, usize)> = Vec::new();
    let (mut i, mut j) = (0usize, 0usize);
    while i < m && j < n {
        match choice[i][j] {
            0 => {
                anchors.push((i, j));
                i += 1;
                j += 1;
            }
            1 => i += 1,
            _ => j += 1,
        }
    }

    // Emit diff entries by walking gaps between consecutive anchor pairs.
    let mut slots = Vec::with_capacity(m.max(n));
    let mut prev_old = 0usize;
    let mut prev_new = 0usize;

    for (ai, aj) in anchors.into_iter().chain(std::iter::once((m, n))) {
        emit_gap_diffs(
            &old_vt.slots[prev_old..ai],
            &new_vt.slots[prev_new..aj],
            prev_old,
            prev_new,
            &sim,
            &mut slots,
        );

        if ai < m && aj < n {
            let os = &old_vt.slots[ai];
            let ns = &new_vt.slots[aj];
            let status = if ai == aj {
                VtableSlotStatus::Unchanged
            } else {
                VtableSlotStatus::SlotShifted {
                    old_index: ai,
                    new_index: aj,
                }
            };
            slots.push(VtableSlotDiff {
                old_index: Some(ai),
                new_index: Some(aj),
                old_byte_offset: Some(os.byte_offset),
                new_byte_offset: Some(ns.byte_offset),
                old_func_rva: Some(os.func_rva),
                new_func_rva: Some(ns.func_rva),
                old_resolved_target_rva: Some(os.resolved_target_rva),
                new_resolved_target_rva: Some(ns.resolved_target_rva),
                old_adjustor_delta: os.adjustor_delta,
                new_adjustor_delta: ns.adjustor_delta,
                is_pure_stub: os.is_pure_stub && ns.is_pure_stub,
                similarity: sim[ai][aj],
                status,
            });
        }

        prev_old = ai.saturating_add(1);
        prev_new = aj.saturating_add(1);
    }

    VtableDiff {
        class_name: old_vt.class_name.clone(),
        mangled_class_name: old_vt.mangled_class_name.clone(),
        subobject_offset: old_vt.subobject_offset,
        new_subobject_offset: new_vt.subobject_offset,
        is_primary: old_vt.is_primary,
        base_subobject: old_vt.base_subobject.clone(),
        old_vtable_rva: old_vt.vtable_rva,
        new_vtable_rva: new_vt.vtable_rva,
        old_col_rva: old_vt.col_rva,
        new_col_rva: new_vt.col_rva,
        old_slot_count: m,
        new_slot_count: n,
        slots,
    }
}

/// Emit `TargetChanged`, `Inserted`, and `Removed` entries for an unaligned gap between anchors.
fn emit_gap_diffs(
    old_gap: &[VtableSlot],
    new_gap: &[VtableSlot],
    old_base: usize,
    new_base: usize,
    sim: &[Vec<f64>],
    out: &mut Vec<VtableSlotDiff>,
) {
    let go = old_gap.len();
    let gn = new_gap.len();
    if go == 0 && gn == 0 {
        return;
    }

    // Pure insertion gap (e.g. `BaseA::telemetry` inserted at slot 2).
    if go == 0 {
        for ns in new_gap {
            out.push(make_inserted_diff(ns));
        }
        return;
    }

    // Pure removal gap.
    if gn == 0 {
        for os in old_gap {
            out.push(make_removed_diff(os));
        }
        return;
    }

    // Mixed gap: pair `min(go, gn)` positions monotonically as `TargetChanged`, maximizing similarity,
    // and emit leftover positions as `Removed` or `Inserted`.
    let pairs = go.min(gn);
    // DP over `(o_pos, n_pos, matched_so_far)` — gaps in real vtables are small, so cap exact DP
    // and fall back to linear prefix pairing if a pathological giant gap occurs.
    if go <= 32 && gn <= 32 {
        let mut dp = vec![vec![vec![-1.0f64; pairs + 1]; gn + 1]; go + 1];
        let mut act = vec![vec![vec![1u8; pairs + 1]; gn + 1]; go + 1];
        for row in &mut dp {
            for cell in row {
                cell[0] = 0.0;
            }
        }
        for o in (0..go).rev() {
            for n in (0..gn).rev() {
                for k in 1..=pairs {
                    let mut best = dp[o + 1][n][k];
                    let mut best_a = 1u8;
                    if dp[o][n + 1][k] > best {
                        best = dp[o][n + 1][k];
                        best_a = 2u8;
                    }
                    if dp[o + 1][n + 1][k - 1] >= 0.0 {
                        let cand = sim[old_base + o][new_base + n] + dp[o + 1][n + 1][k - 1];
                        if cand > best {
                            best = cand;
                            best_a = 0u8;
                        }
                    }
                    dp[o][n][k] = best;
                    act[o][n][k] = best_a;
                }
            }
        }

        let (mut o, mut n, mut k) = (0usize, 0usize, pairs);
        while o < go || n < gn {
            if k == 0 {
                while o < go {
                    out.push(make_removed_diff(&old_gap[o]));
                    o += 1;
                }
                while n < gn {
                    out.push(make_inserted_diff(&new_gap[n]));
                    n += 1;
                }
                break;
            }
            if o < go && n < gn {
                match act[o][n][k] {
                    0 => {
                        let os = &old_gap[o];
                        let ns = &new_gap[n];
                        out.push(make_target_changed_diff(
                            os,
                            ns,
                            sim[old_base + o][new_base + n],
                        ));
                        o += 1;
                        n += 1;
                        k -= 1;
                    }
                    1 => {
                        out.push(make_removed_diff(&old_gap[o]));
                        o += 1;
                    }
                    _ => {
                        out.push(make_inserted_diff(&new_gap[n]));
                        n += 1;
                    }
                }
            } else if o < go {
                out.push(make_removed_diff(&old_gap[o]));
                o += 1;
            } else {
                out.push(make_inserted_diff(&new_gap[n]));
                n += 1;
            }
        }
    } else {
        for idx in 0..pairs {
            out.push(make_target_changed_diff(
                &old_gap[idx],
                &new_gap[idx],
                sim[old_base + idx][new_base + idx],
            ));
        }
        for os in &old_gap[pairs..] {
            out.push(make_removed_diff(os));
        }
        for ns in &new_gap[pairs..] {
            out.push(make_inserted_diff(ns));
        }
    }
}

fn make_target_changed_diff(os: &VtableSlot, ns: &VtableSlot, similarity: f64) -> VtableSlotDiff {
    VtableSlotDiff {
        old_index: Some(os.index),
        new_index: Some(ns.index),
        old_byte_offset: Some(os.byte_offset),
        new_byte_offset: Some(ns.byte_offset),
        old_func_rva: Some(os.func_rva),
        new_func_rva: Some(ns.func_rva),
        old_resolved_target_rva: Some(os.resolved_target_rva),
        new_resolved_target_rva: Some(ns.resolved_target_rva),
        old_adjustor_delta: os.adjustor_delta,
        new_adjustor_delta: ns.adjustor_delta,
        is_pure_stub: os.is_pure_stub && ns.is_pure_stub,
        similarity,
        status: VtableSlotStatus::TargetChanged,
    }
}

fn make_inserted_diff(ns: &VtableSlot) -> VtableSlotDiff {
    VtableSlotDiff {
        old_index: None,
        new_index: Some(ns.index),
        old_byte_offset: None,
        new_byte_offset: Some(ns.byte_offset),
        old_func_rva: None,
        new_func_rva: Some(ns.func_rva),
        old_resolved_target_rva: None,
        new_resolved_target_rva: Some(ns.resolved_target_rva),
        old_adjustor_delta: None,
        new_adjustor_delta: ns.adjustor_delta,
        is_pure_stub: ns.is_pure_stub,
        similarity: 0.0,
        status: VtableSlotStatus::Inserted,
    }
}

fn make_removed_diff(os: &VtableSlot) -> VtableSlotDiff {
    VtableSlotDiff {
        old_index: Some(os.index),
        new_index: None,
        old_byte_offset: Some(os.byte_offset),
        new_byte_offset: None,
        old_func_rva: Some(os.func_rva),
        new_func_rva: None,
        old_resolved_target_rva: Some(os.resolved_target_rva),
        new_resolved_target_rva: None,
        old_adjustor_delta: os.adjustor_delta,
        new_adjustor_delta: None,
        is_pure_stub: os.is_pure_stub,
        similarity: 0.0,
        status: VtableSlotStatus::Removed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::features::new_u32_map;

    #[test]
    fn unindexed_slot_same_rva_fallback_respects_cross_game() {
        let old_slot = VtableSlot {
            index: 0,
            byte_offset: 0,
            func_rva: 0x4000,
            is_pure_stub: false,
            adjustor_delta: None,
            resolved_target_rva: 0x4000,
        };
        let new_slot = old_slot.clone();
        let empty_feats = BinaryFeatures {
            by_rva: new_u32_map(0),
            ordered_rvas: Vec::new(),
        };
        let idf = IdfTable::build(&empty_feats, &empty_feats);
        let empty_map = new_u32_map(0);
        let empty_names = BTreeMap::new();

        let sim_same = compute_slot_similarity(
            &old_slot,
            &new_slot,
            &empty_feats,
            &empty_feats,
            &idf,
            &empty_map,
            &empty_map,
            &empty_names,
            &empty_names,
            None,
            false,
        );
        let sim_cross = compute_slot_similarity(
            &old_slot,
            &new_slot,
            &empty_feats,
            &empty_feats,
            &idf,
            &empty_map,
            &empty_map,
            &empty_names,
            &empty_names,
            None,
            true,
        );
        assert_eq!(sim_same, 0.90);
        assert_eq!(sim_cross, 0.0);

        // Verify propagation through align_all_vtables.
        let vt = VtableInfo {
            class_name: "Widget".into(),
            mangled_class_name: ".?AVWidget@@".into(),
            vtable_rva: 0x5000,
            col_rva: 0x5100,
            subobject_offset: 0,
            cd_offset: 0,
            is_primary: true,
            base_subobject: None,
            slots: vec![old_slot],
        };
        let cls = ClassInfo {
            mangled_name: ".?AVWidget@@".into(),
            demangled_name: "Widget".into(),
            type_descriptor_rva: 0x5200,
            hierarchy_rva: 0x5300,
            attributes: 1,
            bases: Vec::new(),
            direct_bases: Vec::new(),
            derived_classes: Vec::new(),
            vtables: vec![vt.clone()],
            ctors: Vec::new(),
            dtors: Vec::new(),
        };
        let raw = serde_json::json!({
            "classes": [cls],
            "vtables": [vt],
            "vcall_resolutions": []
        })
        .to_string();
        let rtti = RttiIndex::from_json(&raw).expect("synthetic RttiIndex");

        let res_same = align_all_vtables(
            &rtti,
            &rtti,
            &empty_feats,
            &empty_feats,
            &idf,
            &empty_map,
            &empty_map,
            &empty_names,
            &empty_names,
            false,
        );
        assert_eq!(res_same.diffs[0].slots[0].similarity, 0.90);
        assert_eq!(res_same.slot_anchors.len(), 1);

        let res_cross = align_all_vtables(
            &rtti,
            &rtti,
            &empty_feats,
            &empty_feats,
            &idf,
            &empty_map,
            &empty_map,
            &empty_names,
            &empty_names,
            true,
        );
        assert!(res_cross.slot_anchors.is_empty());
        assert!(res_cross
            .diffs[0]
            .slots
            .iter()
            .all(|s| s.similarity == 0.0));
    }
}
