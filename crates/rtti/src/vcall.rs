//! Per-slot override matrix construction and intra-function virtual call resolution.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

use graph::{CallEdge, CallGraph, GraphFunction, IndirectCallSite, IndirectKind};
use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};
use pe64::{AddrRange, MemoryGuard, MemoryLimitExceeded, Pe64};
use rayon::prelude::*;

use crate::{
    ClassInfo, NarrowedRoot, SlotOverride, VcallCandidate, VcallConfidence, VcallResolution,
    VtableInfo, DEFAULT_MAX_INLINE_VCALL_CANDIDATES,
};

/// Maximum basic-block visits per function during CFG dataflow to bound worst-case latency.
const MAX_CFG_VISITS: usize = 128;

/// Longest possible x86-64 instruction in bytes.
const MAX_INSN_LEN: usize = 15;

/// Number of virtual call sites resolved between live memory-cap checks.
const GUARD_CHECK_INTERVAL: usize = 512;

/// Class (and optionally one of its subobject vtables) a call site's object may belong to.
type ClassHint = (usize, Option<u32>);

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
        let Some(vt) = find_corresponding_vtable(cls, root, c_idx == root_idx, subobject_offset)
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

/// Find the vtable inside `cls` corresponding to `(root, subobject_offset)`.
/// For a derived class `cls`, adds `root`'s `mdisp` inside `cls` to `subobject_offset`.
pub(crate) fn find_corresponding_vtable<'a>(
    cls: &'a ClassInfo,
    root: &ClassInfo,
    is_root: bool,
    root_subobject_offset: u32,
) -> Option<&'a VtableInfo> {
    if is_root {
        return cls
            .vtables
            .iter()
            .find(|v| v.subobject_offset == root_subobject_offset);
    }

    // Non-virtual base (`pdisp < 0`): shift `root_subobject_offset` by `mdisp`.
    if let Some(base_entry) = cls
        .bases
        .iter()
        .skip(1)
        .find(|b| b.mangled_name == root.mangled_name && b.pmd.pdisp < 0)
    {
        if let Some(target_off) = u32::try_from(base_entry.pmd.mdisp)
            .ok()
            .and_then(|m| m.checked_add(root_subobject_offset))
        {
            if let Some(vt) = cls.vtables.iter().find(|v| v.subobject_offset == target_off) {
                return Some(vt);
            }
        }
    }

    // Virtual base (`pdisp >= 0`): match secondary vtable labeled with `root.demangled_name`.
    if root_subobject_offset == 0 {
        if let Some(vt) = cls
            .vtables
            .iter()
            .find(|v| v.base_subobject.as_deref() == Some(root.demangled_name.as_str()))
        {
            return Some(vt);
        }
    }

    if let Some(base_entry) = cls
        .bases
        .iter()
        .skip(1)
        .find(|b| b.mangled_name == root.mangled_name)
    {
        if base_entry.pmd.pdisp >= 0 || base_entry.pmd.mdisp != 0 {
            return None;
        }
    }

    cls.vtables
        .iter()
        .find(|v| v.subobject_offset == root_subobject_offset)
}

// ---------------------------------------------------------------------------
// Intra-Function Abstract Interpretation & Virtual Call Resolution
// ---------------------------------------------------------------------------

/// Abstract value tracked per 64-bit GPR and stack slot during intra-function analysis.
#[derive(Debug, Clone, PartialEq, Eq)]
enum AbsVal {
    /// Unknown pointer carrying an alias token (e.g. entry `rcx` buffer copied into `rdi`).
    Alias(u32),
    /// Address of a local stack object (`lea reg, [rsp + rsp_offset]`).
    StackAddr { rsp_offset: i64, alias: u32 },
    /// Pointer to an object of `class_idx` at `offset` (`exact` for local ctor/vtable store,
    /// non-exact for a method's opaque `this` parameter).
    Instance {
        class_idx: usize,
        offset: u32,
        exact: bool,
    },
    /// Vtable pointer of `(class_idx, subobject_offset)`.
    Vptr {
        class_idx: usize,
        subobject_offset: u32,
        exact: bool,
    },
    /// Union of multiple possible object instances across converging control-flow paths.
    MultiInstance(Vec<(usize, u32)>),
    /// Union of multiple possible vtable pointers across converging control-flow paths.
    MultiVptr(Vec<(usize, u32)>),
    /// Loaded virtual method function pointer from `[vptr + slot_offset]`.
    SlotFnPtr {
        class_idx: usize,
        subobject_offset: u32,
        slot_offset: u32,
        exact: bool,
    },
    /// Union of multiple loaded virtual method function pointers from the same `slot_offset`.
    MultiSlotFnPtr {
        entries: Vec<(usize, u32)>,
        slot_offset: u32,
    },
}

impl AbsVal {
    fn join(a: &Self, b: &Self) -> Option<Self> {
        if a == b {
            return Some(a.clone());
        }
        match (a, b) {
            (
                AbsVal::Vptr {
                    class_idx: c1,
                    subobject_offset: o1,
                    ..
                },
                AbsVal::Vptr {
                    class_idx: c2,
                    subobject_offset: o2,
                    ..
                },
            ) => {
                if c1 == c2 && o1 == o2 {
                    Some(AbsVal::Vptr {
                        class_idx: *c1,
                        subobject_offset: *o1,
                        exact: false,
                    })
                } else {
                    let mut v = vec![(*c1, *o1), (*c2, *o2)];
                    v.sort_unstable();
                    v.dedup();
                    Some(AbsVal::MultiVptr(v))
                }
            }
            (AbsVal::MultiVptr(list), AbsVal::Vptr { class_idx, subobject_offset, .. })
            | (AbsVal::Vptr { class_idx, subobject_offset, .. }, AbsVal::MultiVptr(list)) => {
                let mut v = list.clone();
                v.push((*class_idx, *subobject_offset));
                v.sort_unstable();
                v.dedup();
                Some(AbsVal::MultiVptr(v))
            }
            (AbsVal::MultiVptr(l1), AbsVal::MultiVptr(l2)) => {
                let mut v = l1.clone();
                v.extend_from_slice(l2);
                v.sort_unstable();
                v.dedup();
                Some(AbsVal::MultiVptr(v))
            }
            (
                AbsVal::SlotFnPtr {
                    class_idx: c1,
                    subobject_offset: o1,
                    slot_offset: s1,
                    ..
                },
                AbsVal::SlotFnPtr {
                    class_idx: c2,
                    subobject_offset: o2,
                    slot_offset: s2,
                    ..
                },
            ) if s1 == s2 => {
                if c1 == c2 && o1 == o2 {
                    Some(AbsVal::SlotFnPtr {
                        class_idx: *c1,
                        subobject_offset: *o1,
                        slot_offset: *s1,
                        exact: false,
                    })
                } else {
                    let mut v = vec![(*c1, *o1), (*c2, *o2)];
                    v.sort_unstable();
                    v.dedup();
                    Some(AbsVal::MultiSlotFnPtr {
                        entries: v,
                        slot_offset: *s1,
                    })
                }
            }
            (
                AbsVal::MultiSlotFnPtr {
                    entries,
                    slot_offset: s1,
                },
                AbsVal::SlotFnPtr {
                    class_idx,
                    subobject_offset,
                    slot_offset: s2,
                    ..
                },
            )
            | (
                AbsVal::SlotFnPtr {
                    class_idx,
                    subobject_offset,
                    slot_offset: s2,
                    ..
                },
                AbsVal::MultiSlotFnPtr {
                    entries,
                    slot_offset: s1,
                },
            ) if s1 == s2 => {
                let mut v = entries.clone();
                v.push((*class_idx, *subobject_offset));
                v.sort_unstable();
                v.dedup();
                Some(AbsVal::MultiSlotFnPtr {
                    entries: v,
                    slot_offset: *s1,
                })
            }
            (
                AbsVal::MultiSlotFnPtr {
                    entries: e1,
                    slot_offset: s1,
                },
                AbsVal::MultiSlotFnPtr {
                    entries: e2,
                    slot_offset: s2,
                },
            ) if s1 == s2 => {
                let mut v = e1.clone();
                v.extend_from_slice(e2);
                v.sort_unstable();
                v.dedup();
                Some(AbsVal::MultiSlotFnPtr {
                    entries: v,
                    slot_offset: *s1,
                })
            }
            (
                AbsVal::Instance {
                    class_idx: c1,
                    offset: o1,
                    ..
                },
                AbsVal::Instance {
                    class_idx: c2,
                    offset: o2,
                    ..
                },
            ) => {
                if c1 == c2 && o1 == o2 {
                    Some(AbsVal::Instance {
                        class_idx: *c1,
                        offset: *o1,
                        exact: false,
                    })
                } else {
                    let mut v = vec![(*c1, *o1), (*c2, *o2)];
                    v.sort_unstable();
                    v.dedup();
                    Some(AbsVal::MultiInstance(v))
                }
            }
            (AbsVal::MultiInstance(list), AbsVal::Instance { class_idx, offset, .. })
            | (AbsVal::Instance { class_idx, offset, .. }, AbsVal::MultiInstance(list)) => {
                let mut v = list.clone();
                v.push((*class_idx, *offset));
                v.sort_unstable();
                v.dedup();
                Some(AbsVal::MultiInstance(v))
            }
            (AbsVal::MultiInstance(l1), AbsVal::MultiInstance(l2)) => {
                let mut v = l1.clone();
                v.extend_from_slice(l2);
                v.sort_unstable();
                v.dedup();
                Some(AbsVal::MultiInstance(v))
            }
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct AbstractState {
    regs: HashMap<Register, AbsVal>,
    stack: HashMap<i64, AbsVal>,
}

impl AbstractState {
    fn join_with(&mut self, incoming: &Self) -> bool {
        let mut changed = false;

        let prev_regs = std::mem::take(&mut self.regs);
        for (reg, old_val) in prev_regs {
            if let Some(inc_val) = incoming.regs.get(&reg) {
                if let Some(joined) = AbsVal::join(&old_val, inc_val) {
                    if joined != old_val {
                        changed = true;
                    }
                    self.regs.insert(reg, joined);
                } else {
                    changed = true;
                }
            } else {
                changed = true;
            }
        }

        let prev_stack = std::mem::take(&mut self.stack);
        for (off, old_val) in prev_stack {
            if let Some(inc_val) = incoming.stack.get(&off) {
                if let Some(joined) = AbsVal::join(&old_val, inc_val) {
                    if joined != old_val {
                        changed = true;
                    }
                    self.stack.insert(off, joined);
                } else {
                    changed = true;
                }
            } else {
                changed = true;
            }
        }

        changed
    }

    fn clobber_win64_volatile(&mut self) {
        for reg in [
            Register::RAX,
            Register::RCX,
            Register::RDX,
            Register::R8,
            Register::R9,
            Register::R10,
            Register::R11,
        ] {
            self.regs.remove(&reg);
        }
    }

    fn shift_stack(&mut self, delta: i64) {
        if delta == 0 {
            return;
        }
        if !self.stack.is_empty() {
            let old = std::mem::take(&mut self.stack);
            for (off, val) in old {
                if let Some(new_off) = off.checked_add(delta) {
                    self.stack.insert(new_off, val);
                }
            }
        }
        self.regs.retain(|_, val| {
            if let AbsVal::StackAddr { rsp_offset, .. } = val {
                if let Some(new_off) = rsp_offset.checked_add(delta) {
                    *rsp_offset = new_off;
                    true
                } else {
                    false
                }
            } else {
                true
            }
        });
    }

    fn upgrade_alias(&mut self, token: u32, replacement: &AbsVal) {
        for val in self.regs.values_mut() {
            match val {
                AbsVal::Alias(t) if *t == token => *val = replacement.clone(),
                AbsVal::StackAddr { alias, .. } if *alias == token => *val = replacement.clone(),
                _ => {}
            }
        }
        for val in self.stack.values_mut() {
            match val {
                AbsVal::Alias(t) if *t == token => *val = replacement.clone(),
                AbsVal::StackAddr { alias, .. } if *alias == token => *val = replacement.clone(),
                _ => {}
            }
        }
    }
}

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
    pe: &'a Pe64,
    graph: &'a CallGraph,
    classes: &'a [ClassInfo],
    vtable_by_rva: HashMap<u32, (usize, u32)>,
    ctor_to_classes: HashMap<u32, Vec<usize>>,
    method_owner: HashMap<u32, (usize, u32)>,
    descendants_by_class: Vec<Vec<usize>>,
    slot_wide_cache: HashMap<usize, SlotWideEntry>,
    max_inline_candidates: usize,
}

impl<'a> ResolveCtx<'a> {
    fn new(
        pe: &'a Pe64,
        graph: &'a CallGraph,
        classes: &'a [ClassInfo],
        queried_slots: &HashSet<usize>,
        max_inline_candidates: usize,
    ) -> Self {
        let mut vtable_by_rva = HashMap::new();
        let mut ctor_to_classes: HashMap<u32, Vec<usize>> = HashMap::new();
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
            for &ctor_rva in &cls.ctors {
                ctor_to_classes.entry(ctor_rva).or_default().push(c_idx);
            }
        }
        for list in ctor_to_classes.values_mut() {
            list.sort_unstable();
            list.dedup();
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
            pe,
            graph,
            classes,
            vtable_by_rva,
            ctor_to_classes,
            method_owner,
            descendants_by_class,
            slot_wide_cache,
            max_inline_candidates,
        }
    }

    fn signed_imm(insn: &Instruction, op_idx: u32) -> Option<i64> {
        match insn.op_kind(op_idx) {
            OpKind::Immediate8 => Some(insn.immediate8() as i64),
            OpKind::Immediate8_2nd => Some(insn.immediate8_2nd() as i64),
            OpKind::Immediate16 => Some(insn.immediate16() as i64),
            OpKind::Immediate32 => Some(insn.immediate32() as i64),
            OpKind::Immediate64 => Some(insn.immediate64() as i64),
            OpKind::Immediate8to16 => Some(insn.immediate8to16() as i64),
            OpKind::Immediate8to32 => Some(insn.immediate8to32() as i64),
            OpKind::Immediate8to64 => Some(insn.immediate8to64()),
            OpKind::Immediate32to64 => Some(insn.immediate32to64()),
            _ => None,
        }
    }

    /// Run CFG-aware forward abstract interpretation on `func_rva` and return the observed
    /// abstract value of the vptr base register at each `VtableSlot` call site in `func_rva`.
    fn analyze_function_vcalls(
        &self,
        func_rva: u32,
        target_sites: &HashMap<u32, (bool, Option<u32>)>,
    ) -> HashMap<u32, AbsVal> {
        let Some(func) = self.graph.func(func_rva) else {
            return HashMap::new();
        };

        // Direct call edges ordered by site for resolved callee lookup.
        let mut calls = self.graph.calls_from(func_rva);
        if !calls.is_sorted_by_key(|e| e.site_rva) {
            calls.sort_by_key(|e| e.site_rva);
        }

        // Only `MAX_CFG_VISITS` blocks are ever interpreted, so keep just the block boundaries and
        // decode a block's instructions when it is visited. Obfuscated images can declare
        // functions with tens of millions of instructions.
        let blocks = self.basic_blocks(func);
        if blocks.is_empty() {
            return HashMap::new();
        }
        let block_at = |rva: u32| blocks.binary_search_by_key(&rva, |b| b.start).ok();
        let entry_idx = block_at(func_rva).unwrap_or(0);

        // Initial entry state:
        // - If `func_rva` is a known virtual method of class `C`, `rcx` starts as non-exact `Instance`.
        // - Otherwise `rcx` starts as `Alias(1)` (so `mov rdi, rcx; call make_leaf` propagates to `rdi`!).
        let mut entry_state = AbstractState::default();
        if let Some(&(owner_cls, owner_off)) = self.method_owner.get(&func_rva) {
            entry_state.regs.insert(
                Register::RCX,
                AbsVal::Instance {
                    class_idx: owner_cls,
                    offset: owner_off,
                    exact: false,
                },
            );
        } else {
            entry_state.regs.insert(Register::RCX, AbsVal::Alias(1));
        }

        let mut in_states: HashMap<usize, AbstractState> = HashMap::new();
        in_states.insert(entry_idx, entry_state);
        let mut insns: Vec<(u32, Instruction)> = Vec::new();

        let mut worklist: VecDeque<usize> = VecDeque::new();
        worklist.push_back(entry_idx);
        let mut visits = 0usize;
        let mut next_alias_id: u32 = 16;

        let mut observed_at_site: HashMap<u32, Option<AbsVal>> = HashMap::new();

        while let Some(b_idx) = worklist.pop_front() {
            visits += 1;
            if visits > MAX_CFG_VISITS {
                break;
            }
            let Some(mut state) = in_states.get(&b_idx).cloned() else {
                continue;
            };
            self.decode_block(blocks[b_idx], &mut insns);

            for &(rva, ref insn) in &insns {
                // Record abstract value at any queried `VtableSlot` site BEFORE stepping the call.
                if let Some(&(is_cfg, expected_slot)) = target_sites.get(&rva) {
                    let is_reg_or_cfg = is_cfg || insn.op_kind(0) == OpKind::Register;
                    let base = if is_cfg {
                        Register::RAX
                    } else if insn.op_kind(0) == OpKind::Register {
                        insn.op_register(0).full_register()
                    } else if insn.is_ip_rel_memory_operand() {
                        Register::RAX
                    } else {
                        insn.memory_base().full_register()
                    };
                    let val = state.regs.get(&base).and_then(|raw| {
                        if is_reg_or_cfg {
                            match raw {
                                AbsVal::SlotFnPtr {
                                    class_idx,
                                    subobject_offset,
                                    slot_offset,
                                    exact,
                                } if expected_slot.is_none_or(|s| s == *slot_offset) => {
                                    Some(AbsVal::Vptr {
                                        class_idx: *class_idx,
                                        subobject_offset: *subobject_offset,
                                        exact: *exact,
                                    })
                                }
                                AbsVal::MultiSlotFnPtr {
                                    entries,
                                    slot_offset,
                                } if expected_slot.is_none_or(|s| s == *slot_offset) => {
                                    Some(AbsVal::MultiVptr(entries.clone()))
                                }
                                _ => None,
                            }
                        } else {
                            match raw {
                                AbsVal::Vptr { .. } | AbsVal::MultiVptr(_) => Some(raw.clone()),
                                _ => None,
                            }
                        }
                    });
                    observed_at_site
                        .entry(rva)
                        .and_modify(|prev| {
                            *prev = match (prev.as_ref(), val.as_ref()) {
                                (Some(a), Some(b)) => AbsVal::join(a, b),
                                _ => None,
                            };
                        })
                        .or_insert(val);
                }

                self.step_instruction(rva, insn, &calls, &mut state, &mut next_alias_id);
            }

            // Propagate out-state to successor basic blocks.
            let Some((_, last_insn)) = insns.last() else {
                continue;
            };
            let mut succs: Vec<usize> = Vec::new();
            let fallthrough_next = || {
                (b_idx + 1 < blocks.len() && blocks[b_idx + 1].start == blocks[b_idx].end)
                    .then_some(b_idx + 1)
            };
            match last_insn.flow_control() {
                FlowControl::Return | FlowControl::IndirectBranch | FlowControl::Exception => {}
                FlowControl::UnconditionalBranch => {
                    if let Some(t_rva) = self.pe.va_to_rva(last_insn.near_branch_target()) {
                        if let Some(sb) = block_at(t_rva) {
                            succs.push(sb);
                        }
                    }
                }
                FlowControl::ConditionalBranch => {
                    if let Some(t_rva) = self.pe.va_to_rva(last_insn.near_branch_target()) {
                        if let Some(sb) = block_at(t_rva) {
                            succs.push(sb);
                        }
                    }
                    if let Some(nb) = fallthrough_next() {
                        succs.push(nb);
                    }
                }
                _ => {
                    if let Some(nb) = fallthrough_next() {
                        succs.push(nb);
                    }
                }
            }

            for sb in succs {
                match in_states.entry(sb) {
                    Entry::Vacant(slot) => {
                        slot.insert(state.clone());
                        worklist.push_back(sb);
                    }
                    Entry::Occupied(mut existing) => {
                        if existing.get_mut().join_with(&state) {
                            worklist.push_back(sb);
                        }
                    }
                }
            }
        }

        observed_at_site
            .into_iter()
            .filter_map(|(rva, v)| v.map(|val| (rva, val)))
            .collect()
    }

    /// Split `func` into basic blocks ordered by RVA.
    fn basic_blocks(&self, func: &GraphFunction) -> Vec<AddrRange> {
        let mut chunks: Vec<AddrRange> = func
            .chunks
            .iter()
            .copied()
            .filter(|c| self.pe.slice_rva(c.start, c.len() as usize).is_some())
            .collect();
        chunks.sort_unstable_by_key(|c| (c.start, c.end));

        // Block leaders besides fall-through: chunk starts and intra-function branch targets.
        let mut leaders = self.graph.intra_branch_targets(func.primary_rva);
        leaders.extend(chunks.iter().map(|c| c.start));
        leaders.sort_unstable();
        leaders.dedup();

        // Decode overlapping chunks once.
        let mut runs: Vec<AddrRange> = Vec::with_capacity(chunks.len());
        for chunk in chunks {
            match runs.last_mut() {
                Some(prev) if chunk.start < prev.end => prev.end = prev.end.max(chunk.end),
                _ => runs.push(chunk),
            }
        }

        let mut blocks: Vec<AddrRange> = Vec::new();
        let mut insn = Instruction::default();
        for run in runs {
            let Some(bytes) = self.pe.slice_rva(run.start, run.len() as usize) else {
                continue;
            };
            let mut decoder =
                Decoder::with_ip(64, bytes, self.pe.rva_to_va(run.start), DecoderOptions::NONE);
            let mut next_leader = leaders.partition_point(|&l| l < run.start);
            let mut starts_block = true;
            while decoder.can_decode() {
                let rva = run.start + decoder.position() as u32;
                decoder.decode_out(&mut insn);
                if insn.is_invalid() {
                    continue;
                }
                while leaders.get(next_leader).is_some_and(|&l| l < rva) {
                    next_leader += 1;
                }
                let end = rva + insn.len() as u32;
                match blocks.last_mut() {
                    Some(block) if !starts_block && leaders.get(next_leader) != Some(&rva) => {
                        block.end = end;
                    }
                    _ => blocks.push(AddrRange::new(rva, end)),
                }
                starts_block = matches!(
                    insn.flow_control(),
                    FlowControl::UnconditionalBranch
                        | FlowControl::ConditionalBranch
                        | FlowControl::Return
                        | FlowControl::IndirectBranch
                        | FlowControl::Exception
                );
            }
        }
        blocks
    }

    /// Decode the valid instructions of one block produced by [`Self::basic_blocks`].
    fn decode_block(&self, block: AddrRange, out: &mut Vec<(u32, Instruction)>) {
        out.clear();
        // Give the decoder the same lookahead it had when the block boundaries were found, so
        // skipped invalid instructions near the end have the same length.
        let len = block.len() as usize;
        let Some(bytes) = self
            .pe
            .slice_rva(block.start, len + MAX_INSN_LEN)
            .or_else(|| self.pe.slice_rva(block.start, len))
        else {
            return;
        };
        let mut decoder =
            Decoder::with_ip(64, bytes, self.pe.rva_to_va(block.start), DecoderOptions::NONE);
        while decoder.can_decode() {
            let rva = block.start + decoder.position() as u32;
            if rva >= block.end {
                break;
            }
            let insn = decoder.decode();
            if !insn.is_invalid() {
                out.push((rva, insn));
            }
        }
    }

    fn step_instruction(
        &self,
        rva: u32,
        insn: &Instruction,
        calls: &[&CallEdge],
        state: &mut AbstractState,
        next_alias_id: &mut u32,
    ) {
        match insn.flow_control() {
            FlowControl::Call => {
                let callee = calls[..calls.partition_point(|e| e.site_rva <= rva)]
                    .last()
                    .filter(|e| e.site_rva == rva)
                    .map(|e| e.callee_rva)
                    .or_else(|| self.pe.va_to_rva(insn.near_branch_target()));
                if let Some(callee_rva) = callee {
                    if let Some(ctor_classes) = self.ctor_to_classes.get(&callee_rva) {
                        if ctor_classes.len() == 1 {
                            let c_idx = ctor_classes[0];
                            let inst = AbsVal::Instance {
                                class_idx: c_idx,
                                offset: 0,
                                exact: true,
                            };
                            // Upgrade aliases of `rcx` (Win64 `this` / placement buffer).
                            match state.regs.get(&Register::RCX).cloned() {
                                Some(AbsVal::Alias(tok)) => {
                                    state.upgrade_alias(tok, &inst);
                                }
                                Some(AbsVal::StackAddr { rsp_offset, alias }) => {
                                    for vt in &self.classes[c_idx].vtables {
                                        if let Some(slot_off) =
                                            rsp_offset.checked_add(vt.subobject_offset as i64)
                                        {
                                            state.stack.insert(
                                                slot_off,
                                                AbsVal::Vptr {
                                                    class_idx: c_idx,
                                                    subobject_offset: vt.subobject_offset,
                                                    exact: true,
                                                },
                                            );
                                        }
                                    }
                                    state.upgrade_alias(alias, &inst);
                                }
                                _ => {}
                            }
                            state.clobber_win64_volatile();
                            state.regs.insert(Register::RAX, inst);
                            return;
                        } else if ctor_classes.len() > 1 {
                            let multi = AbsVal::MultiInstance(
                                ctor_classes.iter().map(|&c| (c, 0)).collect(),
                            );
                            state.clobber_win64_volatile();
                            state.regs.insert(Register::RAX, multi);
                            return;
                        }
                    }
                }
                state.clobber_win64_volatile();
                return;
            }
            FlowControl::IndirectCall => {
                // `__guard_check_icall_fptr` preserves all registers except R10/R11 under x64 CFG.
                if insn.op_kind(0) == OpKind::Memory && insn.is_ip_rel_memory_operand() {
                    let target = self.pe.va_to_rva(insn.ip_rel_memory_address());
                    if target.is_some() && target == self.pe.guard_cf_check_fptr_rva {
                        state.regs.remove(&Register::R10);
                        state.regs.remove(&Register::R11);
                        return;
                    }
                }
                state.clobber_win64_volatile();
                return;
            }
            _ => {}
        }

        // Track stack pointer adjustments (`sub rsp, imm`, `add rsp, imm`, `push`, `pop`).
        match insn.mnemonic() {
            Mnemonic::Sub
                if insn.op_count() == 2
                    && insn.op_kind(0) == OpKind::Register
                    && insn.op_register(0) == Register::RSP =>
            {
                if let Some(imm) = Self::signed_imm(insn, 1) {
                    state.shift_stack(imm);
                }
                return;
            }
            Mnemonic::Add
                if insn.op_count() == 2
                    && insn.op_kind(0) == OpKind::Register
                    && insn.op_register(0) == Register::RSP =>
            {
                if let Some(imm) = Self::signed_imm(insn, 1) {
                    state.shift_stack(imm.wrapping_neg());
                }
                return;
            }
            Mnemonic::Push => {
                state.shift_stack(8);
                return;
            }
            Mnemonic::Pop => {
                state.shift_stack(-8);
                if insn.op_count() >= 1 && insn.op_kind(0) == OpKind::Register {
                    state.regs.remove(&insn.op_register(0).full_register());
                }
                return;
            }
            Mnemonic::Nop | Mnemonic::Cmp | Mnemonic::Test => return,
            _ => {}
        }

        // `lea dst, [...]`
        if insn.mnemonic() == Mnemonic::Lea
            && insn.op_count() == 2
            && insn.op_kind(0) == OpKind::Register
            && insn.op_kind(1) == OpKind::Memory
        {
            let dst = insn.op_register(0).full_register();
            if insn.is_ip_rel_memory_operand() {
                if let Some(target_rva) = self.pe.va_to_rva(insn.ip_rel_memory_address()) {
                    if let Some(&(class_idx, subobject_offset)) = self.vtable_by_rva.get(&target_rva)
                    {
                        state.regs.insert(
                            dst,
                            AbsVal::Vptr {
                                class_idx,
                                subobject_offset,
                                exact: true,
                            },
                        );
                        return;
                    }
                }
                state.regs.remove(&dst);
                return;
            }

            let base = insn.memory_base().full_register();
            let index = insn.memory_index();
            let disp = insn.memory_displacement64() as i64;
            if index == Register::None {
                if base == Register::RSP {
                    let alias = *next_alias_id;
                    *next_alias_id = next_alias_id.wrapping_add(1);
                    state.regs.insert(
                        dst,
                        AbsVal::StackAddr {
                            rsp_offset: disp,
                            alias,
                        },
                    );
                    return;
                }
                match state.regs.get(&base).cloned() {
                    Some(AbsVal::Instance {
                        class_idx,
                        offset,
                        exact,
                    }) => {
                        if let Some(new_off) = (offset as i64)
                            .checked_add(disp)
                            .and_then(|v| u32::try_from(v).ok())
                        {
                            state.regs.insert(
                                dst,
                                AbsVal::Instance {
                                    class_idx,
                                    offset: new_off,
                                    exact,
                                },
                            );
                            return;
                        }
                    }
                    Some(AbsVal::StackAddr { rsp_offset, alias }) => {
                        if let Some(new_off) = rsp_offset.checked_add(disp) {
                            let new_alias = if disp == 0 {
                                alias
                            } else {
                                let a = *next_alias_id;
                                *next_alias_id = next_alias_id.wrapping_add(1);
                                a
                            };
                            state.regs.insert(
                                dst,
                                AbsVal::StackAddr {
                                    rsp_offset: new_off,
                                    alias: new_alias,
                                },
                            );
                            return;
                        }
                    }
                    Some(val) if disp == 0 => {
                        state.regs.insert(dst, val);
                        return;
                    }
                    _ => {}
                }
            }
            state.regs.remove(&dst);
            return;
        }

        // `mov ...`
        if insn.mnemonic() == Mnemonic::Mov && insn.op_count() == 2 {
            match (insn.op_kind(0), insn.op_kind(1)) {
                // `mov dst, src`
                (OpKind::Register, OpKind::Register) => {
                    let dst_reg = insn.op_register(0);
                    let src_reg = insn.op_register(1);
                    let dst = dst_reg.full_register();
                    let src = src_reg.full_register();
                    if dst_reg.size() == 8 && src_reg.size() == 8 {
                        if let Some(val) = state.regs.get(&src).cloned() {
                            state.regs.insert(dst, val);
                        } else {
                            state.regs.remove(&dst);
                        }
                    } else {
                        state.regs.remove(&dst);
                    }
                    return;
                }
                // `mov [mem], src`
                (OpKind::Memory, OpKind::Register) => {
                    let base = insn.memory_base().full_register();
                    let index = insn.memory_index();
                    let disp = insn.memory_displacement64() as i64;
                    let src = insn.op_register(1).full_register();
                    if index == Register::None {
                        if base == Register::RSP {
                            if let Some(val) = state.regs.get(&src).cloned() {
                                state.stack.insert(disp, val);
                            } else {
                                state.stack.remove(&disp);
                            }
                            return;
                        }
                        // Direct vtable store `mov [obj + off], vptr` (inlined constructor!).
                        if let Some(AbsVal::Vptr {
                            class_idx,
                            subobject_offset,
                            exact: true,
                        }) = state.regs.get(&src).cloned()
                        {
                            if disp == subobject_offset as i64 {
                                let inst = AbsVal::Instance {
                                    class_idx,
                                    offset: 0,
                                    exact: true,
                                };
                                match state.regs.get(&base).cloned() {
                                    Some(AbsVal::Alias(tok)) => {
                                        state.upgrade_alias(tok, &inst);
                                    }
                                    Some(AbsVal::StackAddr { rsp_offset, alias }) => {
                                        if let Some(slot_off) = rsp_offset.checked_add(disp) {
                                            state.stack.insert(
                                                slot_off,
                                                AbsVal::Vptr {
                                                    class_idx,
                                                    subobject_offset,
                                                    exact: true,
                                                },
                                            );
                                        }
                                        state.upgrade_alias(alias, &inst);
                                    }
                                    _ => {
                                        state.regs.insert(base, inst);
                                    }
                                }
                            }
                        }
                    }
                    return;
                }
                // `mov dst, [mem]`
                (OpKind::Register, OpKind::Memory) => {
                    let dst_reg = insn.op_register(0);
                    let dst = dst_reg.full_register();
                    if dst_reg.size() != 8 {
                        state.regs.remove(&dst);
                        return;
                    }
                    let base = insn.memory_base().full_register();
                    let index = insn.memory_index();
                    let disp = insn.memory_displacement64() as i64;
                    if index == Register::None && !insn.is_ip_rel_memory_operand() {
                        if base == Register::RSP {
                            if let Some(val) = state.stack.get(&disp).cloned() {
                                state.regs.insert(dst, val);
                            } else {
                                state.regs.remove(&dst);
                            }
                            return;
                        }
                        match state.regs.get(&base).cloned() {
                            Some(AbsVal::Instance {
                                class_idx,
                                offset,
                                exact,
                            }) => {
                                if disp == 0 {
                                    state.regs.insert(
                                        dst,
                                        AbsVal::Vptr {
                                            class_idx,
                                            subobject_offset: offset,
                                            exact,
                                        },
                                    );
                                    return;
                                } else if let Some(sec_off) = (offset as i64)
                                    .checked_add(disp)
                                    .and_then(|v| u32::try_from(v).ok())
                                {
                                    // Direct load of a secondary base vptr (`mov rax, [obj + 0x10]`).
                                    if self.classes[class_idx]
                                        .vtables
                                        .iter()
                                        .any(|v| v.subobject_offset == sec_off)
                                    {
                                        state.regs.insert(
                                            dst,
                                            AbsVal::Vptr {
                                                class_idx,
                                                subobject_offset: sec_off,
                                                exact,
                                            },
                                        );
                                        return;
                                    }
                                }
                            }
                            Some(AbsVal::MultiInstance(list)) if disp == 0 => {
                                state.regs.insert(dst, AbsVal::MultiVptr(list));
                                return;
                            }
                            Some(AbsVal::Vptr {
                                class_idx,
                                subobject_offset,
                                exact,
                            }) if disp >= 0 && disp % 8 == 0 => {
                                if let Ok(slot_offset) = u32::try_from(disp) {
                                    state.regs.insert(
                                        dst,
                                        AbsVal::SlotFnPtr {
                                            class_idx,
                                            subobject_offset,
                                            slot_offset,
                                            exact,
                                        },
                                    );
                                    return;
                                }
                            }
                            Some(AbsVal::MultiVptr(list)) if disp >= 0 && disp % 8 == 0 => {
                                if let Ok(slot_offset) = u32::try_from(disp) {
                                    state.regs.insert(
                                        dst,
                                        AbsVal::MultiSlotFnPtr {
                                            entries: list,
                                            slot_offset,
                                        },
                                    );
                                    return;
                                }
                            }
                            _ => {}
                        }
                    }
                    state.regs.remove(&dst);
                    return;
                }
                _ => {}
            }
        }

        // Any other instruction modifying register operand 0 invalidates it.
        if insn.op_count() >= 1 && insn.op_kind(0) == OpKind::Register {
            state.regs.remove(&insn.op_register(0).full_register());
        }
    }

    /// Build a [`VcallCandidate`] from `(class_idx, vtable, slot_index)` if the slot exists.
    fn make_candidate(
        &self,
        class_idx: usize,
        vt: &VtableInfo,
        slot_index: usize,
        allow_pure: bool,
    ) -> Option<VcallCandidate> {
        make_candidate_from_classes(self.classes, class_idx, vt, slot_index, allow_pure)
    }

    /// Collect bounded candidates for `root_idx` (at `root_subobj_offset`, or any vtable if `None`)
    /// and all of `root_idx`'s precomputed derived classes, returning
    /// `(inline_candidates, total_distinct_count, truncated)`.
    fn candidates_for_hierarchy_bounded(
        &self,
        root_idx: usize,
        root_subobj_offset: Option<u32>,
        slot_index: usize,
    ) -> (Vec<VcallCandidate>, usize, bool) {
        let root = &self.classes[root_idx];
        let mut refs: Vec<(usize, usize)> = Vec::new();
        let mut seen: HashSet<(&str, u32, u32)> = HashSet::new();

        for c_idx in std::iter::once(root_idx).chain(self.descendants_by_class[root_idx].iter().copied()) {
            let cls = &self.classes[c_idx];
            let is_root = c_idx == root_idx;
            if let Some(off) = root_subobj_offset {
                if let Some(vt) = find_corresponding_vtable(cls, root, is_root, off) {
                    if let Some(slot) = vt.slots.get(slot_index) {
                        if !slot.is_pure_stub {
                            if let Some(vt_idx) = cls.vtables.iter().position(|v| v.vtable_rva == vt.vtable_rva) {
                                if seen.insert((cls.demangled_name.as_str(), vt.subobject_offset, slot.resolved_target_rva)) {
                                    refs.push((c_idx, vt_idx));
                                }
                            }
                        }
                    }
                }
            } else {
                for (vt_idx, vt) in cls.vtables.iter().enumerate() {
                    if let Some(slot) = vt.slots.get(slot_index) {
                        if !slot.is_pure_stub
                            && seen.insert((cls.demangled_name.as_str(), vt.subobject_offset, slot.resolved_target_rva))
                        {
                            refs.push((c_idx, vt_idx));
                        }
                    }
                }
            }
        }

        materialize_bounded_refs(self.classes, refs, slot_index, self.max_inline_candidates)
    }

    /// Collect function-level local hints (calls to known constructors or `lea` refs to known
    /// vtables) with the first site at which each one appears, sorted by hint. Computed once per
    /// caller; a hint applies to the call sites after it when register-level dataflow could not
    /// prove exact provenance.
    fn function_local_class_hints(&self, caller_rva: u32) -> Vec<(ClassHint, u32)> {
        let mut hints: Vec<(ClassHint, u32)> = Vec::new();

        for edge in self.graph.calls_from(caller_rva) {
            if let Some(ctor_classes) = self.ctor_to_classes.get(&edge.callee_rva) {
                for &c_idx in ctor_classes {
                    hints.push(((c_idx, None), edge.site_rva));
                }
            }
        }

        for xref in self.graph.xrefs_from(caller_rva) {
            if xref.is_lea {
                if let Some(&(c_idx, sub_off)) = self.vtable_by_rva.get(&xref.target_rva) {
                    hints.push(((c_idx, Some(sub_off)), xref.site_rva));
                }
            }
        }

        hints.sort_unstable();
        hints.dedup_by_key(|(hint, _)| *hint);
        hints
    }

    fn resolve_single_site(
        &self,
        site: &IndirectCallSite,
        observed: Option<&AbsVal>,
        local_hints: &[(ClassHint, u32)],
    ) -> Option<VcallResolution> {
        let raw_off = site.slot_offset?;
        if raw_off < 0 || raw_off % 8 != 0 {
            return None;
        }
        let slot_offset = u32::try_from(raw_off).ok()?;
        let slot_index = (slot_offset / 8) as usize;

        // Tier 1: Dataflow-tracked exact or hierarchy-scoped vptr at `site.site_rva`.
        if let Some(abs) = observed {
            match abs {
                AbsVal::Vptr {
                    class_idx,
                    subobject_offset,
                    exact: true,
                } => {
                    let cls = &self.classes[*class_idx];
                    if let Some(vt) = cls
                        .vtables
                        .iter()
                        .find(|v| v.subobject_offset == *subobject_offset)
                    {
                        if let Some(cand) = self.make_candidate(*class_idx, vt, slot_index, false) {
                            let name = cls.demangled_name.clone();
                            return Some(VcallResolution {
                                caller_rva: site.caller_rva,
                                site_rva: site.site_rva,
                                slot_offset,
                                slot_index,
                                base_reg: site.base_reg.clone(),
                                is_tail: site.is_tail,
                                confidence: VcallConfidence::ExactLocal,
                                narrowed_class: Some(name.clone()),
                                narrowed_classes: vec![name.clone()],
                                narrowed_roots: vec![NarrowedRoot {
                                    class_name: name,
                                    subobject_offset: Some(*subobject_offset),
                                }],
                                candidates: vec![cand],
                                total_candidate_count: 1,
                                candidates_truncated: false,
                            });
                        }
                    }
                }
                AbsVal::Vptr {
                    class_idx,
                    subobject_offset,
                    exact: false,
                } => {
                    let (cands, total_count, truncated) = self.candidates_for_hierarchy_bounded(
                        *class_idx,
                        Some(*subobject_offset),
                        slot_index,
                    );
                    if total_count > 0 {
                        let name = self.classes[*class_idx].demangled_name.clone();
                        return Some(VcallResolution {
                            caller_rva: site.caller_rva,
                            site_rva: site.site_rva,
                            slot_offset,
                            slot_index,
                            base_reg: site.base_reg.clone(),
                            is_tail: site.is_tail,
                            confidence: VcallConfidence::HierarchyNarrowed,
                            narrowed_class: Some(name.clone()),
                            narrowed_classes: vec![name.clone()],
                            narrowed_roots: vec![NarrowedRoot {
                                class_name: name,
                                subobject_offset: Some(*subobject_offset),
                            }],
                            candidates: cands,
                            total_candidate_count: total_count,
                            candidates_truncated: truncated,
                        });
                    }
                }
                AbsVal::MultiVptr(pairs) => {
                    let mut refs: Vec<(usize, usize)> = Vec::new();
                    let mut seen: HashSet<(&str, u32, u32)> = HashSet::new();
                    for &(c_idx, sub_off) in pairs {
                        let cls = &self.classes[c_idx];
                        if let Some((vt_idx, vt)) = cls
                            .vtables
                            .iter()
                            .enumerate()
                            .find(|(_, v)| v.subobject_offset == sub_off)
                        {
                            if let Some(slot) = vt.slots.get(slot_index) {
                                if !slot.is_pure_stub
                                    && seen.insert((
                                        cls.demangled_name.as_str(),
                                        vt.subobject_offset,
                                        slot.resolved_target_rva,
                                    ))
                                {
                                    refs.push((c_idx, vt_idx));
                                }
                            }
                        }
                    }
                    if !refs.is_empty() {
                        let mut narrowed_classes: Vec<String> = refs
                            .iter()
                            .map(|&(ci, _)| self.classes[ci].demangled_name.clone())
                            .collect();
                        narrowed_classes.sort();
                        narrowed_classes.dedup();
                        let mut narrowed_roots: Vec<NarrowedRoot> = refs
                            .iter()
                            .map(|&(ci, vi)| NarrowedRoot {
                                class_name: self.classes[ci].demangled_name.clone(),
                                subobject_offset: Some(self.classes[ci].vtables[vi].subobject_offset),
                            })
                            .collect();
                        narrowed_roots.sort();
                        narrowed_roots.dedup();
                        let unique_class = if narrowed_classes.len() == 1 {
                            Some(narrowed_classes[0].clone())
                        } else {
                            None
                        };
                        let (cands, total_count, truncated) = materialize_bounded_refs(
                            self.classes,
                            refs,
                            slot_index,
                            self.max_inline_candidates,
                        );
                        return Some(VcallResolution {
                            caller_rva: site.caller_rva,
                            site_rva: site.site_rva,
                            slot_offset,
                            slot_index,
                            base_reg: site.base_reg.clone(),
                            is_tail: site.is_tail,
                            confidence: VcallConfidence::HierarchyNarrowed,
                            narrowed_class: unique_class,
                            narrowed_classes,
                            narrowed_roots,
                            candidates: cands,
                            total_candidate_count: total_count,
                            candidates_truncated: truncated,
                        });
                    }
                }
                _ => {}
            }
        }

        // Tier 2: Function-level local narrowing (preceding ctor calls or vtable `lea` refs).
        let hints: Vec<ClassHint> = local_hints
            .iter()
            .filter(|&&(_, first_site)| first_site < site.site_rva)
            .map(|&(hint, _)| hint)
            .collect();
        if !hints.is_empty() {
            let mut refs: Vec<(usize, usize)> = Vec::new();
            let mut seen: HashSet<(&str, u32, u32)> = HashSet::new();
            let mut hint_classes: HashSet<usize> = HashSet::new();
            let mut hint_scopes: Vec<(usize, Option<u32>)> = Vec::new();
            for (root_idx, off_opt) in hints {
                let root = &self.classes[root_idx];
                let mut matched_root = false;
                for c_idx in std::iter::once(root_idx)
                    .chain(self.descendants_by_class[root_idx].iter().copied())
                {
                    let cls = &self.classes[c_idx];
                    let is_root = c_idx == root_idx;
                    if let Some(off) = off_opt {
                        if let Some(vt) = find_corresponding_vtable(cls, root, is_root, off) {
                            if let Some(slot) = vt.slots.get(slot_index) {
                                if !slot.is_pure_stub {
                                    matched_root = true;
                                    if let Some(vt_idx) = cls
                                        .vtables
                                        .iter()
                                        .position(|v| v.vtable_rva == vt.vtable_rva)
                                    {
                                        if seen.insert((
                                            cls.demangled_name.as_str(),
                                            vt.subobject_offset,
                                            slot.resolved_target_rva,
                                        )) {
                                            refs.push((c_idx, vt_idx));
                                        }
                                    }
                                }
                            }
                        }
                    } else {
                        for (vt_idx, vt) in cls.vtables.iter().enumerate() {
                            if let Some(slot) = vt.slots.get(slot_index) {
                                if !slot.is_pure_stub {
                                    matched_root = true;
                                    if seen.insert((
                                        cls.demangled_name.as_str(),
                                        vt.subobject_offset,
                                        slot.resolved_target_rva,
                                    )) {
                                        refs.push((c_idx, vt_idx));
                                    }
                                }
                            }
                        }
                    }
                }
                if matched_root {
                    hint_classes.insert(root_idx);
                    hint_scopes.push((root_idx, off_opt));
                }
            }
            if !refs.is_empty() {
                let (cands, total_count, truncated) = materialize_bounded_refs(
                    self.classes,
                    refs,
                    slot_index,
                    self.max_inline_candidates,
                );
                let mut narrowed_classes: Vec<String> = hint_classes
                    .iter()
                    .map(|&ci| self.classes[ci].demangled_name.clone())
                    .collect();
                narrowed_classes.sort();
                narrowed_classes.dedup();
                let mut narrowed_roots: Vec<NarrowedRoot> = hint_scopes
                    .into_iter()
                    .map(|(ci, off_opt)| NarrowedRoot {
                        class_name: self.classes[ci].demangled_name.clone(),
                        subobject_offset: off_opt,
                    })
                    .collect();
                narrowed_roots.sort();
                narrowed_roots.dedup();
                let narrowed_class = if narrowed_classes.len() == 1 {
                    Some(narrowed_classes[0].clone())
                } else {
                    None
                };
                return Some(VcallResolution {
                    caller_rva: site.caller_rva,
                    site_rva: site.site_rva,
                    slot_offset,
                    slot_index,
                    base_reg: site.base_reg.clone(),
                    is_tail: site.is_tail,
                    confidence: VcallConfidence::HierarchyNarrowed,
                    narrowed_class,
                    narrowed_classes,
                    narrowed_roots,
                    candidates: cands,
                    total_candidate_count: total_count,
                    candidates_truncated: truncated,
                });
            }
        }

        // Tier 3: O(1) lookup from precomputed bounded slot-wide cache.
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
            if let Some(off) = root_subobj_offset {
                if let Some(vt) = find_corresponding_vtable(cls, root, is_root, off) {
                    if let Some(slot) = vt.slots.get(slot_index) {
                        if !slot.is_pure_stub {
                            if let Some(vt_idx) =
                                cls.vtables.iter().position(|v| v.vtable_rva == vt.vtable_rva)
                            {
                                if seen.insert((
                                    cls.demangled_name.as_str(),
                                    vt.subobject_offset,
                                    slot.resolved_target_rva,
                                )) {
                                    refs.push((c_idx, vt_idx));
                                }
                            }
                        }
                    }
                }
            } else {
                for (vt_idx, vt) in cls.vtables.iter().enumerate() {
                    if let Some(slot) = vt.slots.get(slot_index) {
                        if !slot.is_pure_stub
                            && seen.insert((
                                cls.demangled_name.as_str(),
                                vt.subobject_offset,
                                slot.resolved_target_rva,
                            ))
                        {
                            refs.push((c_idx, vt_idx));
                        }
                    }
                }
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

    let ctx = ResolveCtx::new(pe, graph, classes, &queried_slots, max_inline_candidates);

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
            let target_sites: HashMap<u32, (bool, Option<u32>)> = sites
                .iter()
                .map(|s| {
                    let slot = s.slot_offset.and_then(|o| u32::try_from(o).ok());
                    (s.site_rva, (s.rip_target.is_some(), slot))
                })
                .collect();
            let observed = ctx.analyze_function_vcalls(*caller_rva, &target_sites);
            let hints = ctx.function_local_class_hints(*caller_rva);
            sites
                .iter()
                .take_while(|_| within_limit())
                .filter_map(|site| {
                    ctx.resolve_single_site(site, observed.get(&site.site_rva), &hints)
                })
                .collect::<Vec<_>>()
        })
        .collect();
    if let Some(e) = limit_error.into_inner() {
        return Err(e);
    }

    resolutions.par_sort_unstable_by_key(|r| (r.caller_rva, r.site_rva));
    Ok(resolutions)
}
