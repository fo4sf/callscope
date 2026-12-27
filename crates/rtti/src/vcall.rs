//! Per-slot override matrix construction and intra-function virtual call resolution.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

use graph::{CallGraph, IndirectCallSite, IndirectKind};
use pe64::{MemoryGuard, MemoryLimitExceeded, Pe64};

use crate::dataflow::{Dataflow, GlobalEffects, GlobalFacts, VtableScope};
use rayon::prelude::*;

use crate::{
    ClassInfo, NarrowedRoot, SlotOverride, VcallCandidate, VcallConfidence, VcallResolution,
    VtableInfo, DEFAULT_MAX_INLINE_VCALL_CANDIDATES,
};

/// Largest function (in instructions) considered a factory when summarizing callers of constructors.
const MAX_FACTORY_INSNS: u32 = 200;
/// Rounds of summarizing constructors, factories and global variables.
const SUMMARY_ROUNDS: usize = 6;

/// Number of virtual call sites resolved between live memory-cap checks.
const GUARD_CHECK_INTERVAL: usize = 512;

// ---------------------------------------------------------------------------
// Per-Slot Override Matrix
// ---------------------------------------------------------------------------

/// Compute the inheritance & override matrix for `(root_idx, subobject_offset, slot_index)`,
/// listing the root class and every derived class (in topological inheritance order) that
/// inherits or overrides the slot, mapping secondary-base `this`-adjusting thunks back to
/// their primary implementation.
pub(crate) fn compute_overrides_for_slot(
    classes: &[ClassInfo],
    root_idx: usize,
    subobject_offset: u32,
    slot_index: usize,
) -> Vec<SlotOverride> {
    let root = &classes[root_idx];
    let class_by_demangled: HashMap<&str, usize> = classes
        .iter()
        .enumerate()
        .map(|(i, c)| (c.demangled_name.as_str(), i))
        .collect();

    // Collect `root_idx` + every class that derives (directly or transitively) from `root`.
    let mut participants: HashSet<usize> = HashSet::new();
    participants.insert(root_idx);
    for (idx, cls) in classes.iter().enumerate() {
        if idx != root_idx
            && cls
                .bases
                .iter()
                .skip(1)
                .any(|b| b.mangled_name == root.mangled_name)
        {
            participants.insert(idx);
        }
    }

    // Compute shortest inheritance depth from `root_idx` via BFS over `direct_bases` edges.
    let mut direct_children: HashMap<usize, Vec<usize>> = HashMap::new();
    for &idx in &participants {
        if idx == root_idx {
            continue;
        }
        for parent_name in &classes[idx].direct_bases {
            if let Some(&p_idx) = class_by_demangled.get(parent_name.as_str()) {
                if participants.contains(&p_idx) {
                    direct_children.entry(p_idx).or_default().push(idx);
                }
            }
        }
    }

    let mut depth: HashMap<usize, usize> = HashMap::new();
    let mut queue = VecDeque::new();
    depth.insert(root_idx, 0);
    queue.push_back(root_idx);
    while let Some(cur) = queue.pop_front() {
        let d = depth[&cur];
        if let Some(children) = direct_children.get(&cur) {
            for &ch in children {
                if let std::collections::hash_map::Entry::Vacant(e) = depth.entry(ch) {
                    e.insert(d + 1);
                    queue.push_back(ch);
                }
            }
        }
    }

    let mut ordered: Vec<usize> = participants.into_iter().collect();
    ordered.sort_unstable_by(|&a, &b| {
        let da = depth.get(&a).copied().unwrap_or(usize::MAX);
        let db = depth.get(&b).copied().unwrap_or(usize::MAX);
        da.cmp(&db)
            .then_with(|| classes[a].demangled_name.cmp(&classes[b].demangled_name))
            .then_with(|| classes[a].mangled_name.cmp(&classes[b].mangled_name))
    });

    // Track `(resolved_target_rva, is_pure_stub, defining_class_name)` per class index.
    let mut resolved_state: HashMap<usize, (u32, bool, String)> = HashMap::new();
    let mut out = Vec::new();

    for c_idx in ordered {
        let cls = &classes[c_idx];
        // Prefer the vtable labeled with the root's name when a virtual base leaves a choice.
        let Some((_, vt)) = corresponding_vtables(cls, root, subobject_offset)
            .min_by_key(|(_, v)| v.base_subobject.as_deref() != Some(root.demangled_name.as_str()))
        else {
            continue;
        };
        let Some(slot) = vt.slots.get(slot_index) else {
            continue;
        };

        if c_idx == root_idx {
            resolved_state.insert(
                c_idx,
                (
                    slot.resolved_target_rva,
                    slot.is_pure_stub,
                    cls.demangled_name.clone(),
                ),
            );
            out.push(SlotOverride {
                class_name: cls.demangled_name.clone(),
                mangled_class_name: cls.mangled_name.clone(),
                vtable_rva: vt.vtable_rva,
                subobject_offset: vt.subobject_offset,
                slot_index,
                func_rva: slot.func_rva,
                resolved_target_rva: slot.resolved_target_rva,
                adjustor_delta: slot.adjustor_delta,
                is_pure_stub: slot.is_pure_stub,
                is_base: true,
                is_override: false,
                inherited_from: None,
            });
        } else {
            // Check direct parents inside the hierarchy first; fall back to root if direct parent
            // lacked its own vtable.
            let mut inherited_definer: Option<String> = None;
            let mut saw_parent_state = false;

            for parent_name in &cls.direct_bases {
                if let Some(&p_idx) = class_by_demangled.get(parent_name.as_str()) {
                    if let Some((p_target, p_pure, p_definer)) = resolved_state.get(&p_idx) {
                        saw_parent_state = true;
                        if *p_target == slot.resolved_target_rva && *p_pure == slot.is_pure_stub {
                            inherited_definer = Some(p_definer.clone());
                            break;
                        }
                    }
                }
            }
            if !saw_parent_state {
                if let Some((r_target, r_pure, r_definer)) = resolved_state.get(&root_idx) {
                    if *r_target == slot.resolved_target_rva && *r_pure == slot.is_pure_stub {
                        inherited_definer = Some(r_definer.clone());
                    }
                }
            }

            let is_override = inherited_definer.is_none();
            let definer = inherited_definer
                .clone()
                .unwrap_or_else(|| cls.demangled_name.clone());
            resolved_state.insert(c_idx, (slot.resolved_target_rva, slot.is_pure_stub, definer));

            out.push(SlotOverride {
                class_name: cls.demangled_name.clone(),
                mangled_class_name: cls.mangled_name.clone(),
                vtable_rva: vt.vtable_rva,
                subobject_offset: vt.subobject_offset,
                slot_index,
                func_rva: slot.func_rva,
                resolved_target_rva: slot.resolved_target_rva,
                adjustor_delta: slot.adjustor_delta,
                is_pure_stub: slot.is_pure_stub,
                is_base: false,
                is_override,
                inherited_from: inherited_definer,
            });
        }
    }

    out
}

/// True if `cls` keeps the vtable at `offset` at the same place in every derived class, i.e. it
/// does not belong to a virtual base.
fn has_fixed_position(cls: &ClassInfo, offset: u32) -> bool {
    offset == 0
        || cls
            .bases
            .iter()
            .skip(1)
            .any(|b| b.pmd.pdisp < 0 && u32::try_from(b.pmd.mdisp) == Ok(offset))
}

/// Vtables (with their index) inside `cls` that a `root` pointer to the subobject at
/// `root_offset` can refer to.
///
/// Non-virtual bases have a known position. RTTI does not record where virtual bases end up in a
/// derived class, so every vtable that belongs to one is returned then.
pub(crate) fn corresponding_vtables<'a>(
    cls: &'a ClassInfo,
    root: &'a ClassInfo,
    root_offset: u32,
) -> impl Iterator<Item = (usize, &'a VtableInfo)> {
    let is_root = cls.mangled_name == root.mangled_name;
    let root_is_fixed = has_fixed_position(root, root_offset);
    cls.vtables.iter().enumerate().filter(move |(_, vt)| {
        if is_root {
            return vt.subobject_offset == root_offset;
        }
        let mut entries = cls.bases.iter().skip(1);
        entries.any(|b| {
            b.mangled_name == root.mangled_name
                && if root_is_fixed && b.pmd.pdisp < 0 {
                    u32::try_from(b.pmd.mdisp)
                        .ok()
                        .and_then(|m| m.checked_add(root_offset))
                        == Some(vt.subobject_offset)
                } else {
                    !has_fixed_position(cls, vt.subobject_offset)
                }
        })
    })
}

// ---------------------------------------------------------------------------
// Intra-Function Abstract Interpretation & Virtual Call Resolution
// ---------------------------------------------------------------------------

/// Precomputed slot-wide resolution entry for a single vtable `slot_index`.
enum SlotWideEntry {
    /// Small candidate count (`<= max_inline_candidates`): full sorted candidates cached once.
    Inline(Vec<VcallCandidate>),
    /// Large candidate count (`> max_inline_candidates`): omit per-site candidate clones and
    /// record only the exact distinct candidate count (`RttiIndex::slot_wide_candidates` expands on demand).
    Truncated(usize),
}

/// Precomputed RTTI metadata used while resolving virtual call sites.
struct ResolveCtx<'a> {
    classes: &'a [ClassInfo],
    vtable_by_rva: HashMap<u32, (usize, u32)>,
    method_owner: HashMap<u32, (usize, u32)>,
    descendants_by_class: Vec<Vec<usize>>,
    slot_wide_cache: HashMap<usize, SlotWideEntry>,
    max_inline_candidates: usize,
}

impl<'a> ResolveCtx<'a> {
    fn new(
        classes: &'a [ClassInfo],
        queried_slots: &HashSet<usize>,
        max_inline_candidates: usize,
    ) -> Self {
        let mut vtable_by_rva = HashMap::new();
        let mut method_holders: HashMap<u32, Vec<(usize, u32)>> = HashMap::new();
        let mut class_by_mangled: HashMap<&str, usize> = HashMap::with_capacity(classes.len());

        for (c_idx, cls) in classes.iter().enumerate() {
            class_by_mangled.insert(cls.mangled_name.as_str(), c_idx);
            for vt in &cls.vtables {
                vtable_by_rva.insert(vt.vtable_rva, (c_idx, vt.subobject_offset));
                for slot in &vt.slots {
                    if !slot.is_pure_stub && slot.adjustor_delta.is_none() {
                        method_holders
                            .entry(slot.resolved_target_rva)
                            .or_default()
                            .push((c_idx, vt.subobject_offset));
                    }
                }
            }
        }

        // Precompute `descendants_by_class[root_idx]` once (O(C * avg_bases)) instead of scanning
        // all classes linearly per virtual call site.
        let mut descendants_by_class: Vec<Vec<usize>> = vec![Vec::new(); classes.len()];
        for (c_idx, cls) in classes.iter().enumerate() {
            for b in cls.bases.iter().skip(1) {
                if let Some(&base_idx) = class_by_mangled.get(b.mangled_name.as_str()) {
                    if base_idx != c_idx {
                        descendants_by_class[base_idx].push(c_idx);
                    }
                }
            }
        }
        for list in &mut descendants_by_class {
            list.sort_unstable();
            list.dedup();
        }

        // Determine a unique hierarchy root `(class_idx, subobject_offset)` for functions that
        // belong to a single class hierarchy's vtables (so `this` in `rcx` at entry is known).
        // A true common ancestor must have the fewest `bases` among all holders, avoiding O(H^2)
        // scans on shared stubs referenced by thousands of unrelated classes.
        let mut method_owner = HashMap::new();
        for (func_rva, mut holders) in method_holders {
            holders.sort_unstable();
            holders.dedup();
            if holders.len() == 1 {
                method_owner.insert(func_rva, holders[0]);
            } else {
                let min_bases = holders
                    .iter()
                    .map(|&(idx, _)| classes[idx].bases.len())
                    .min()
                    .unwrap_or(0);
                let root_opt = holders
                    .iter()
                    .copied()
                    .filter(|&(idx, _)| classes[idx].bases.len() == min_bases)
                    .find(|&(cand_idx, _)| {
                        let cand_mangled = &classes[cand_idx].mangled_name;
                        holders.iter().all(|&(other_idx, _)| {
                            other_idx == cand_idx
                                || classes[other_idx]
                                    .bases
                                    .iter()
                                    .skip(1)
                                    .any(|b| b.mangled_name == *cand_mangled)
                        })
                    });
                if let Some(root) = root_opt {
                    method_owner.insert(func_rva, root);
                }
            }
        }

        // Precompute `slot_wide_cache` ONCE across all classes for each distinct queried slot index.
        let slot_wide_cache = build_slot_wide_cache(classes, queried_slots, max_inline_candidates);

        Self {
            classes,
            vtable_by_rva,
            method_owner,
            descendants_by_class,
            slot_wide_cache,
            max_inline_candidates,
        }
    }

    /// Candidates for a set of proven vtables: exact scopes contribute only their own class,
    /// others also every derived class. Returns the scopes that contributed as well.
    fn candidates_for_scopes(
        &self,
        scopes: &[VtableScope],
        slot_index: usize,
    ) -> (Vec<VcallCandidate>, usize, bool, Vec<VtableScope>) {
        let mut refs: Vec<(usize, usize)> = Vec::new();
        let mut seen: HashSet<(&str, u32, u32)> = HashSet::new();
        let mut used = Vec::new();
        for scope in scopes {
            let root = &self.classes[scope.class_idx];
            let derived: &[usize] = if scope.exact {
                &[]
            } else {
                &self.descendants_by_class[scope.class_idx]
            };
            let mut matched = false;
            for c_idx in std::iter::once(scope.class_idx).chain(derived.iter().copied()) {
                let cls = &self.classes[c_idx];
                for (vt_idx, vt) in corresponding_vtables(cls, root, scope.subobject_offset) {
                    let Some(slot) = vt.slots.get(slot_index).filter(|s| !s.is_pure_stub) else {
                        continue;
                    };
                    matched = true;
                    if seen.insert((
                        cls.demangled_name.as_str(),
                        vt.subobject_offset,
                        slot.resolved_target_rva,
                    )) {
                        refs.push((c_idx, vt_idx));
                    }
                }
            }
            if matched {
                used.push(*scope);
            }
        }
        let (candidates, total, truncated) =
            materialize_bounded_refs(self.classes, refs, slot_index, self.max_inline_candidates);
        (candidates, total, truncated, used)
    }

    fn resolve_single_site(
        &self,
        site: &IndirectCallSite,
        proven: Option<&[VtableScope]>,
    ) -> Option<VcallResolution> {
        let raw_off = site.slot_offset?;
        if raw_off < 0 || raw_off % 8 != 0 {
            return None;
        }
        let slot_offset = u32::try_from(raw_off).ok()?;
        let slot_index = (slot_offset / 8) as usize;

        // Tier 1: vtables proven by dataflow at `site.site_rva`.
        if let Some(scopes) = proven {
            let (candidates, total, truncated, used) =
                self.candidates_for_scopes(scopes, slot_index);
            if total > 0 {
                let mut narrowed_classes: Vec<String> = used
                    .iter()
                    .map(|s| self.classes[s.class_idx].demangled_name.clone())
                    .collect();
                narrowed_classes.sort();
                narrowed_classes.dedup();
                let mut narrowed_roots: Vec<NarrowedRoot> = used
                    .iter()
                    .map(|s| NarrowedRoot {
                        class_name: self.classes[s.class_idx].demangled_name.clone(),
                        subobject_offset: Some(s.subobject_offset),
                    })
                    .collect();
                narrowed_roots.sort();
                narrowed_roots.dedup();
                let is_exact = scopes.len() == 1 && scopes[0].exact;
                return Some(VcallResolution {
                    caller_rva: site.caller_rva,
                    site_rva: site.site_rva,
                    slot_offset,
                    slot_index,
                    base_reg: site.base_reg.clone(),
                    is_tail: site.is_tail,
                    confidence: if is_exact {
                        VcallConfidence::ExactLocal
                    } else {
                        VcallConfidence::HierarchyNarrowed
                    },
                    narrowed_class: (narrowed_classes.len() == 1)
                        .then(|| narrowed_classes[0].clone()),
                    narrowed_classes,
                    narrowed_roots,
                    candidates,
                    total_candidate_count: total,
                    candidates_truncated: truncated,
                });
            }
        }

        // Tier 2: O(1) lookup from precomputed bounded slot-wide cache.
        let (candidates, total_candidate_count, candidates_truncated) =
            match self.slot_wide_cache.get(&slot_index) {
                Some(SlotWideEntry::Inline(cands)) => (cands.clone(), cands.len(), false),
                Some(SlotWideEntry::Truncated(total)) => (Vec::new(), *total, true),
                None => (Vec::new(), 0, false),
            };
        Some(VcallResolution {
            caller_rva: site.caller_rva,
            site_rva: site.site_rva,
            slot_offset,
            slot_index,
            base_reg: site.base_reg.clone(),
            is_tail: site.is_tail,
            confidence: VcallConfidence::SlotWide,
            narrowed_class: None,
            narrowed_classes: Vec::new(),
            narrowed_roots: Vec::new(),
            candidates,
            total_candidate_count,
            candidates_truncated,
        })
    }
}

fn make_candidate_from_classes(
    classes: &[ClassInfo],
    class_idx: usize,
    vt: &VtableInfo,
    slot_index: usize,
    allow_pure: bool,
) -> Option<VcallCandidate> {
    let slot = vt.slots.get(slot_index)?;
    if slot.is_pure_stub && !allow_pure {
        return None;
    }
    let cls = &classes[class_idx];
    Some(VcallCandidate {
        class_name: cls.demangled_name.clone(),
        mangled_class_name: cls.mangled_name.clone(),
        vtable_rva: vt.vtable_rva,
        subobject_offset: vt.subobject_offset,
        func_rva: slot.func_rva,
        resolved_target_rva: slot.resolved_target_rva,
        adjustor_delta: slot.adjustor_delta,
    })
}

/// Sort compact `(class_idx, vt_idx)` candidate references deterministically, truncate to
/// `max_inline_candidates` BEFORE allocating `VcallCandidate` strings, and return
/// `(candidates, total_count, truncated)`.
fn materialize_bounded_refs(
    classes: &[ClassInfo],
    mut refs: Vec<(usize, usize)>,
    slot_index: usize,
    max_inline_candidates: usize,
) -> (Vec<VcallCandidate>, usize, bool) {
    let total = refs.len();
    let truncated = total > max_inline_candidates;
    refs.sort_unstable_by(|&(c1, v1), &(c2, v2)| {
        let cls1 = &classes[c1];
        let cls2 = &classes[c2];
        let vt1 = &cls1.vtables[v1];
        let vt2 = &cls2.vtables[v2];
        let t1 = vt1.slots[slot_index].resolved_target_rva;
        let t2 = vt2.slots[slot_index].resolved_target_rva;
        cls1.demangled_name
            .cmp(&cls2.demangled_name)
            .then_with(|| vt1.subobject_offset.cmp(&vt2.subobject_offset))
            .then_with(|| t1.cmp(&t2))
            .then_with(|| vt1.vtable_rva.cmp(&vt2.vtable_rva))
    });
    if truncated {
        refs.truncate(max_inline_candidates);
    }
    let mut out = Vec::with_capacity(refs.len());
    for (c_idx, vt_idx) in refs {
        let vt = &classes[c_idx].vtables[vt_idx];
        if let Some(cand) = make_candidate_from_classes(classes, c_idx, vt, slot_index, true) {
            out.push(cand);
        }
    }
    (out, total, truncated)
}

/// Precompute `SlotWideEntry` once for every `slot_index` referenced by at least one vcall site.
/// Slots exceeding `max_inline_candidates` record only their exact distinct candidate count and
/// allocate zero `VcallCandidate` structs.
fn build_slot_wide_cache(
    classes: &[ClassInfo],
    queried_slots: &HashSet<usize>,
    max_inline_candidates: usize,
) -> HashMap<usize, SlotWideEntry> {
    if queried_slots.is_empty() || classes.is_empty() {
        return HashMap::new();
    }

    // Track per-slot distinct non-pure and pure refs using zero-copy `(&str, u32, u32)` keys.
    struct SlotAccum<'a> {
        non_pure_seen: HashSet<(&'a str, u32, u32)>,
        non_pure_refs: Vec<(usize, usize)>,
        pure_seen: HashSet<(&'a str, u32, u32)>,
        pure_refs: Vec<(usize, usize)>,
    }

    let mut accums: HashMap<usize, SlotAccum<'_>> = HashMap::with_capacity(queried_slots.len());
    for &slot_idx in queried_slots {
        accums.insert(
            slot_idx,
            SlotAccum {
                non_pure_seen: HashSet::new(),
                non_pure_refs: Vec::new(),
                pure_seen: HashSet::new(),
                pure_refs: Vec::new(),
            },
        );
    }

    for (c_idx, cls) in classes.iter().enumerate() {
        for (vt_idx, vt) in cls.vtables.iter().enumerate() {
            for (slot_idx, slot) in vt.slots.iter().enumerate() {
                let Some(acc) = accums.get_mut(&slot_idx) else {
                    continue;
                };
                let key = (
                    cls.demangled_name.as_str(),
                    vt.subobject_offset,
                    slot.resolved_target_rva,
                );
                if !slot.is_pure_stub {
                    if acc.non_pure_seen.insert(key) && acc.non_pure_refs.len() <= max_inline_candidates {
                        acc.non_pure_refs.push((c_idx, vt_idx));
                    }
                } else if acc.non_pure_seen.is_empty()
                    && acc.pure_seen.insert(key)
                    && acc.pure_refs.len() <= max_inline_candidates
                {
                    acc.pure_refs.push((c_idx, vt_idx));
                }
            }
        }
    }

    let mut cache = HashMap::with_capacity(accums.len());
    for (slot_idx, acc) in accums {
        let (total, refs) = if !acc.non_pure_seen.is_empty() {
            (acc.non_pure_seen.len(), acc.non_pure_refs)
        } else {
            (acc.pure_seen.len(), acc.pure_refs)
        };
        if total == 0 {
            continue;
        }
        if total > max_inline_candidates {
            cache.insert(slot_idx, SlotWideEntry::Truncated(total));
        } else {
            let (cands, _, _) = materialize_bounded_refs(classes, refs, slot_idx, usize::MAX);
            cache.insert(slot_idx, SlotWideEntry::Inline(cands));
        }
    }
    cache
}

/// On-demand full slot-wide candidate computation across all classes at `slot_index`.
pub(crate) fn slot_wide_candidates_for_classes(
    classes: &[ClassInfo],
    slot_index: usize,
) -> Vec<VcallCandidate> {
    let mut non_pure_refs = Vec::new();
    let mut seen: HashSet<(&str, u32, u32)> = HashSet::new();

    for (c_idx, cls) in classes.iter().enumerate() {
        for (vt_idx, vt) in cls.vtables.iter().enumerate() {
            if let Some(slot) = vt.slots.get(slot_index) {
                if !slot.is_pure_stub
                    && seen.insert((
                        cls.demangled_name.as_str(),
                        vt.subobject_offset,
                        slot.resolved_target_rva,
                    ))
                {
                    non_pure_refs.push((c_idx, vt_idx));
                }
            }
        }
    }

    if !non_pure_refs.is_empty() {
        return materialize_bounded_refs(classes, non_pure_refs, slot_index, usize::MAX).0;
    }

    let mut pure_refs = Vec::new();
    for (c_idx, cls) in classes.iter().enumerate() {
        for (vt_idx, vt) in cls.vtables.iter().enumerate() {
            if let Some(slot) = vt.slots.get(slot_index) {
                if seen.insert((
                    cls.demangled_name.as_str(),
                    vt.subobject_offset,
                    slot.resolved_target_rva,
                )) {
                    pure_refs.push((c_idx, vt_idx));
                }
            }
        }
    }
    materialize_bounded_refs(classes, pure_refs, slot_index, usize::MAX).0
}

/// On-demand full hierarchy candidate computation for `root_idx` and all its derived classes.
#[allow(dead_code)]
pub(crate) fn hierarchy_candidates_for_class(
    classes: &[ClassInfo],
    root_idx: usize,
    root_subobj_offset: Option<u32>,
    slot_index: usize,
) -> Vec<VcallCandidate> {
    hierarchy_candidates_for_classes(classes, &[(root_idx, root_subobj_offset)], slot_index)
}

/// On-demand full hierarchy candidate computation across one or more `(root_idx, subobj_offset)`
/// scopes and all of their derived classes, applying the same non-pure stub exclusion and
/// corresponding-vtable matching as [`resolve_vcalls`].
pub(crate) fn hierarchy_candidates_for_classes(
    classes: &[ClassInfo],
    root_scopes: &[(usize, Option<u32>)],
    slot_index: usize,
) -> Vec<VcallCandidate> {
    if root_scopes.is_empty() {
        return Vec::new();
    }
    let mut refs = Vec::new();
    let mut seen: HashSet<(&str, u32, u32)> = HashSet::new();

    for &(root_idx, root_subobj_offset) in root_scopes {
        let Some(root) = classes.get(root_idx) else {
            continue;
        };
        for (c_idx, cls) in classes.iter().enumerate() {
            let is_root = c_idx == root_idx;
            let in_hierarchy = is_root
                || cls
                    .bases
                    .iter()
                    .skip(1)
                    .any(|b| b.mangled_name == root.mangled_name);
            if !in_hierarchy {
                continue;
            }
            let mut add = |(vt_idx, vt): (usize, &VtableInfo)| {
                if let Some(slot) = vt.slots.get(slot_index).filter(|s| !s.is_pure_stub) {
                    if seen.insert((
                        cls.demangled_name.as_str(),
                        vt.subobject_offset,
                        slot.resolved_target_rva,
                    )) {
                        refs.push((c_idx, vt_idx));
                    }
                }
            };
            match root_subobj_offset {
                Some(off) => corresponding_vtables(cls, root, off).for_each(&mut add),
                None => cls.vtables.iter().enumerate().for_each(&mut add),
            }
        }
    }

    materialize_bounded_refs(classes, refs, slot_index, usize::MAX).0
}

/// Resolve every [`IndirectKind::VtableSlot`] indirect call/jump site in `graph` against the
/// recovered RTTI class/vtable hierarchy using [`DEFAULT_MAX_INLINE_VCALL_CANDIDATES`].
pub fn resolve_vcalls(
    pe: &Pe64,
    graph: &CallGraph,
    classes: &[ClassInfo],
) -> Vec<VcallResolution> {
    resolve_vcalls_with_limit(pe, graph, classes, DEFAULT_MAX_INLINE_VCALL_CANDIDATES, None)
        .expect("resolution without a memory guard cannot exceed a limit")
}

/// Prepare the dataflow with summaries of the functions that install vtables, so callers know
/// which object a constructor or factory call produces.
fn build_dataflow<'a>(
    pe: &'a Pe64,
    graph: &'a CallGraph,
    classes: &'a [ClassInfo],
    ctx: &'a ResolveCtx<'a>,
    guard: Option<&MemoryGuard>,
) -> Result<Dataflow<'a>, MemoryLimitExceeded> {
    let mut installers: Vec<u32> = ctx
        .vtable_by_rva
        .keys()
        .flat_map(|&vtable_rva| graph.xrefs_to(vtable_rva))
        .filter(|xref| xref.is_lea)
        .map(|xref| xref.func_rva)
        .collect();
    installers.sort_unstable();
    installers.dedup();

    let mut dataflow = Dataflow {
        pe,
        graph,
        classes,
        vtable_by_rva: &ctx.vtable_by_rva,
        method_owner: &ctx.method_owner,
        summaries: HashMap::new(),
        globals: GlobalFacts::default(),
        vtable_users: installers.iter().copied().collect(),
    };
    // Every write to a global variable, or `None` when its address is taken.
    let writers = |address: i64| -> Option<Vec<u32>> {
        let xrefs = graph.xrefs_to(pe.va_to_rva(address as u64)?);
        if xrefs.iter().any(|x| x.is_lea) {
            return None;
        }
        Some(xrefs.iter().filter(|x| x.is_write).map(|x| x.site_rva).collect())
    };
    // Each round lets facts travel one step: constructor, factory or accessor, their caller.
    // After the first, only functions with changed inputs are analyzed again.
    let mut analyzed: HashSet<u32> = installers.iter().copied().collect();
    let mut effects: HashMap<u32, GlobalEffects> = HashMap::new();
    let mut pending = installers;
    for _ in 0..SUMMARY_ROUNDS {
        if let Some(g) = guard {
            g.check("while summarizing constructors")?;
        }
        let results: Vec<_> = pending
            .par_iter()
            .map(|&rva| (rva, dataflow.summarize(rva)))
            .collect();
        let mut next: HashSet<u32> = HashSet::new();
        for (rva, (summary, effect)) in results {
            if dataflow.summaries.get(&rva) != summary.as_ref() {
                // Small callers may pass the object on, so they are worth summarizing too.
                next.extend(graph.callers(rva).iter().map(|e| e.caller_rva).filter(|rva| {
                    analyzed.contains(rva)
                        || graph.func(*rva).is_some_and(|f| f.insn_count <= MAX_FACTORY_INSNS)
                }));
                match summary {
                    Some(summary) => dataflow.summaries.insert(rva, summary),
                    None => dataflow.summaries.remove(&rva),
                };
            }
            // A pointer variable can only be trusted once all functions writing it are analyzed.
            let variables = effect.stores.iter().filter(|(_, _, stored)| {
                stored.as_ref().is_some_and(|vtables| !vtables.is_empty())
            });
            for variable in variables.filter_map(|(_, addr, _)| pe.va_to_rva(*addr as u64)) {
                let writers = graph.xrefs_to(variable).into_iter().filter(|x| x.is_write);
                next.extend(writers.map(|x| x.func_rva).filter(|rva| !analyzed.contains(rva)));
            }
            effects.insert(rva, effect);
        }
        let globals = dataflow.global_facts(effects.values(), writers);
        let changed = dataflow.globals.differing_addresses(&globals);
        for rva in changed.into_iter().filter_map(|addr| pe.va_to_rva(addr as u64)) {
            let users = graph.xrefs_to(rva).into_iter().map(|x| x.func_rva);
            next.extend(users.filter(|rva| {
                analyzed.contains(rva)
                    || graph.func(*rva).is_some_and(|f| f.insn_count <= MAX_FACTORY_INSNS)
            }));
        }
        dataflow.globals = globals;
        analyzed.extend(&next);
        pending = next.into_iter().collect();
        if pending.is_empty() {
            break;
        }
    }
    let globals = dataflow.globals.addresses();
    let global_users = globals
        .filter_map(|address| pe.va_to_rva(address as u64))
        .flat_map(|rva| graph.xrefs_to(rva))
        .map(|xref| xref.func_rva);
    dataflow.vtable_users.extend(global_users);
    Ok(dataflow)
}

/// Resolve every [`IndirectKind::VtableSlot`] indirect call/jump site in `graph` in parallel
/// with an explicit inline candidate cap `max_inline_candidates`.
pub(crate) fn resolve_vcalls_with_limit(
    pe: &Pe64,
    graph: &CallGraph,
    classes: &[ClassInfo],
    max_inline_candidates: usize,
    guard: Option<&MemoryGuard>,
) -> Result<Vec<VcallResolution>, MemoryLimitExceeded> {
    let vcall_sites: Vec<&IndirectCallSite> = graph
        .all_indirect_calls()
        .iter()
        .filter(|s| s.kind == IndirectKind::VtableSlot)
        .collect();

    if vcall_sites.is_empty() {
        return Ok(Vec::new());
    }

    // Group sites by `caller_rva` (so each function is decoded & analyzed once) and collect
    // the exact set of distinct `slot_index` values needed for the slot-wide cache.
    let mut sites_by_caller: HashMap<u32, Vec<&IndirectCallSite>> = HashMap::new();
    let mut queried_slots: HashSet<usize> = HashSet::new();
    for site in vcall_sites {
        if let Some(raw_off) = site.slot_offset {
            if raw_off >= 0 && raw_off % 8 == 0 {
                if let Ok(slot_offset) = u32::try_from(raw_off) {
                    queried_slots.insert((slot_offset / 8) as usize);
                }
            }
        }
        sites_by_caller
            .entry(site.caller_rva)
            .or_default()
            .push(site);
    }

    let ctx = ResolveCtx::new(classes, &queried_slots, max_inline_candidates);

    let dataflow = build_dataflow(pe, graph, classes, &ctx, guard)?;

    let caller_groups: Vec<(u32, Vec<&IndirectCallSite>)> = sites_by_caller.into_iter().collect();
    // Check the memory cap from inside the parallel loop: this stage can grow far beyond what the
    // call graph needed, and a single obfuscated function can hold tens of thousands of sites.
    let sites_done = AtomicUsize::new(0);
    let limit_error: OnceLock<MemoryLimitExceeded> = OnceLock::new();
    let within_limit = || {
        if let Some(g) = guard {
            if limit_error.get().is_none()
                && sites_done
                    .fetch_add(1, Ordering::Relaxed)
                    .is_multiple_of(GUARD_CHECK_INTERVAL)
            {
                if let Err(e) = g.check("while resolving virtual calls") {
                    let _ = limit_error.set(e);
                }
            }
        }
        limit_error.get().is_none()
    };
    let mut resolutions: Vec<VcallResolution> = caller_groups
        .par_iter()
        .flat_map_iter(|(caller_rva, sites)| {
            if limit_error.get().is_some() {
                return Vec::new();
            }
            let target_set: HashMap<u32, bool> =
                sites.iter().map(|s| (s.site_rva, s.rip_target.is_some())).collect();
            let proven = dataflow.vtables_at_sites(*caller_rva, &target_set);
            sites
                .iter()
                .take_while(|_| within_limit())
                .filter_map(|site| ctx.resolve_single_site(site, proven.get(&site.site_rva).map(|s| &**s)))
                .collect::<Vec<_>>()
        })
        .collect();
    if let Some(e) = limit_error.into_inner() {
        return Err(e);
    }

    resolutions.par_sort_unstable_by_key(|r| (r.caller_rva, r.site_rva));
    Ok(resolutions)
}
