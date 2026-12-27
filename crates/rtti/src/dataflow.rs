//! Forward dataflow over one function that proves which vtables a virtual call can use.
//!
//! The analysis tracks *objects* instead of registers: registers and stack slots hold pointers
//! into numbered objects, and a small abstract memory records the vtable pointers stored in each
//! object. Every alias of an object therefore sees a vtable store, whichever register it used.
//! Whatever cannot be proven is dropped, so a missing result means "unknown", never a guess.

use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ops::Range;
use std::sync::Arc;

use graph::{CallEdge, CallGraph, GraphFunction};
use iced_x86::{
    ConditionCode, Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register,
};
use pe64::{AddrRange, Pe64};

use crate::ClassInfo;

/// Maximum basic-block visits per function. Functions that do not converge within this budget
/// yield no result, because a partially propagated state could still claim too much.
const MAX_BLOCK_VISITS: usize = 16_384;
/// Smaller budget for summaries: constructors, factories and accessors are short, and a larger
/// one changed no result on real games.
const MAX_SUMMARY_VISITS: usize = 1024;
/// Largest set of alternative vtables tracked for one pointer before giving up on it.
const MAX_ALTERNATIVES: usize = 16;
/// Functions up to this many instructions stay decoded while they are analyzed. Obfuscated images
/// can declare functions with tens of millions of them.
const MAX_CACHED_INSNS: usize = 8192;
/// Longest possible x86-64 instruction in bytes.
const MAX_INSN_LEN: usize = 15;
/// Win64 shadow space above the stack pointer that every callee may overwrite.
const SHADOW_SPACE: i64 = 32;

/// One vtable a pointer may refer to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct VtableScope {
    pub class_idx: usize,
    pub subobject_offset: u32,
    /// `true` when the object is exactly this class, `false` when it may be a derived class.
    pub exact: bool,
}

/// Object identity: a fixed object, the instruction that produced it, or a merge point.
type ObjId = u64;
const STACK: ObjId = 0;
const FIRST_PARAM: ObjId = 1;
/// All global data as one object; offsets are virtual addresses.
const GLOBALS: ObjId = 5;
const MERGE_FLAG: ObjId = 1 << 63;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Value {
    Null,
    /// Pointer `offset` bytes into object `obj`.
    Ptr { obj: ObjId, offset: i64 },
    /// Vtable pointer (or a slot loaded from it), sorted and deduplicated.
    Vtable(Scopes),
}

/// Vtables of one object, by offset from the pointer in question.
type ObjectVtables = Vec<(i64, Scopes)>;
/// Alternative vtables, sorted and deduplicated; shared because states are copied a lot.
type Scopes = Arc<[VtableScope]>;

/// What is known about memory: `(object, offset)` slots sorted by key. Most functions track a
/// handful of slots, so a flat list is cheaper to copy, compare and merge than a map.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Memory(Vec<((ObjId, i64), Value)>);

impl Memory {
    fn find(&self, key: (ObjId, i64)) -> Result<usize, usize> {
        self.0.binary_search_by_key(&key, |(k, _)| *k)
    }

    fn get(&self, key: (ObjId, i64)) -> Option<&Value> {
        self.find(key).ok().map(|i| &self.0[i].1)
    }

    fn insert(&mut self, key: (ObjId, i64), value: Value) {
        match self.find(key) {
            Ok(i) => self.0[i].1 = value,
            Err(i) => self.0.insert(i, (key, value)),
        }
    }

    fn retain(&mut self, mut keep: impl FnMut((ObjId, i64), &Value) -> bool) {
        self.0.retain(|(k, v)| keep(*k, v));
    }

    /// Remove slots of `obj` with offsets in `range`.
    fn remove_range(&mut self, obj: ObjId, range: Range<i64>) {
        let start = self.0.partition_point(|(k, _)| *k < (obj, range.start));
        let end = self.0.partition_point(|(k, _)| *k < (obj, range.end));
        self.0.drain(start..end.max(start));
    }

    fn remove_object(&mut self, obj: ObjId) {
        let start = self.0.partition_point(|(k, _)| k.0 < obj);
        let end = self.0.partition_point(|(k, _)| k.0 <= obj);
        self.0.drain(start..end);
    }

    fn object(&self, obj: ObjId) -> &[((ObjId, i64), Value)] {
        let start = self.0.partition_point(|(k, _)| k.0 < obj);
        let end = self.0.partition_point(|(k, _)| k.0 <= obj);
        &self.0[start..end]
    }

    fn values(&self) -> impl Iterator<Item = &Value> {
        self.0.iter().map(|(_, v)| v)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct State {
    regs: [Option<Value>; 16],
    /// Stack pointer relative to the current frame origin; `None` when unknown.
    sp: Option<i64>,
    mem: Memory,
    /// Stack offsets that other code may know the address of, and so may write to.
    escaped: Range<i64>,
    /// End of this function's local variables; the caller's frame follows.
    locals_end: i64,
}

/// What calling a function does to the object passed in `rcx`, and what it returns.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct CallSummary {
    /// Vtables stored into the `rcx` object, by offset from `rcx`.
    this_vtables: ObjectVtables,
    returned: Returned,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
enum Returned {
    #[default]
    Unknown,
    /// `rcx` itself plus an offset, as constructors do.
    This(i64),
    /// Another object holding these vtables, by offset from the returned pointer.
    Object(ObjectVtables),
    /// The address of a global, as accessors of function-local statics do.
    Global(i64),
}

/// What one function does to global data.
#[derive(Debug, Default)]
pub(crate) struct GlobalEffects {
    /// Vtables written directly into global objects, by address.
    vtables: Vec<(i64, Vec<VtableScope>)>,
    /// Pointers stored into global variables: `(site, variable address, stored object)`.
    /// The object is `None` when unknown and empty for null.
    pub stores: Vec<(u32, i64, Option<ObjectVtables>)>,
}

/// Whole-program knowledge about global data, combined from every function's [`GlobalEffects`].
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct GlobalFacts {
    /// Vtable at the given address of a global object.
    vtables: HashMap<i64, Scopes>,
    /// Objects a global pointer variable refers to whenever it is not null.
    pointees: HashMap<i64, ObjectVtables>,
}

impl GlobalFacts {
    /// Addresses of all globals something is known about.
    pub(crate) fn addresses(&self) -> impl Iterator<Item = i64> + '_ {
        self.vtables.keys().chain(self.pointees.keys()).copied()
    }

    /// Addresses for which `self` and `other` say something different.
    pub(crate) fn differing_addresses(&self, other: &Self) -> Vec<i64> {
        fn diff<T: PartialEq>(a: &HashMap<i64, T>, b: &HashMap<i64, T>, out: &mut Vec<i64>) {
            out.extend(a.iter().filter(|(k, v)| b.get(*k) != Some(*v)).map(|(k, _)| *k));
            out.extend(b.keys().filter(|k| !a.contains_key(*k)));
        }
        let mut out = Vec::new();
        diff(&self.vtables, &other.vtables, &mut out);
        diff(&self.pointees, &other.pointees, &mut out);
        out
    }
}

/// Inputs shared by all analyzed functions.
pub(crate) struct Dataflow<'a> {
    pub pe: &'a Pe64,
    pub graph: &'a CallGraph,
    pub classes: &'a [ClassInfo],
    pub vtable_by_rva: &'a HashMap<u32, (usize, u32)>,
    /// `(class, subobject offset)` that `this` points to on entry, for known virtual methods.
    pub method_owner: &'a HashMap<u32, (usize, u32)>,
    pub summaries: HashMap<u32, CallSummary>,
    pub globals: GlobalFacts,
    /// Functions that refer to a vtable or to a global with known vtables.
    pub vtable_users: HashSet<u32>,
}

fn gpr(reg: Register) -> Option<usize> {
    let full = reg.full_register();
    full.is_gpr64().then(|| full.number())
}
const RAX: usize = 0;
const RCX: usize = 1;
const RSP: usize = 4;
const VOLATILE: [usize; 7] = [0, 1, 2, 8, 9, 10, 11];
const ARGS: [usize; 4] = [1, 2, 8, 9];

/// Join two vtable sets; `None` when the union is too large to be useful.
fn join_scopes(a: &Scopes, b: &Scopes) -> Option<Scopes> {
    if a == b {
        return Some(a.clone());
    }
    let mut all: Vec<VtableScope> = a.iter().chain(b.iter()).copied().collect();
    // `exact: false` sorts first and covers the exact entry of the same class.
    all.sort_unstable();
    all.dedup_by_key(|s| (s.class_idx, s.subobject_offset));
    (all.len() <= MAX_ALTERNATIVES).then(|| all.into())
}

/// Vtables of the object `ptr` points to, by offset from `ptr`.
fn vtables_at(mem: &Memory, obj: ObjId, offset: i64) -> ObjectVtables {
    mem.object(obj)
        .iter()
        .filter_map(|&((_, off), ref value)| match value {
            Value::Vtable(scopes) => Some((off.wrapping_sub(offset), scopes.clone())),
            _ => None,
        })
        .collect()
}

/// Vtables present at the same offset of two objects.
fn join_vtables(
    a: &[(i64, Scopes)],
    b: &[(i64, Scopes)],
) -> ObjectVtables {
    a.iter()
        .filter_map(|(off, scopes)| {
            let (_, other) = b.iter().find(|(o, _)| o == off)?;
            Some((*off, join_scopes(scopes, other)?))
        })
        .collect()
}

/// Objects created by merging two different pointers, with the vtables both sides agree on.
type Merges = Vec<(ObjId, ObjectVtables)>;

/// Nothing on the stack is known to other code.
const NOTHING_ESCAPED: Range<i64> = Range {
    start: i64::MAX,
    end: i64::MIN,
};

fn stack_offset(value: Option<&Value>) -> Option<i64> {
    match value {
        Some(Value::Ptr { obj: STACK, offset }) => Some(*offset),
        _ => None,
    }
}

/// Merge one register or slot of two states.
fn join_value(
    (a, a_mem): (&Value, &Memory),
    (b, b_mem): (&Value, &Memory),
    merge_id: ObjId,
    merges: &mut Merges,
) -> Option<Value> {
    match (a, b) {
        _ if a == b => Some(a.clone()),
        // Calling through null crashes, so the other path decides.
        (Value::Null, other) | (other, Value::Null) => Some(other.clone()),
        (Value::Vtable(x), Value::Vtable(y)) => join_scopes(x, y).map(Value::Vtable),
        (Value::Ptr { obj: ao, offset: ai }, Value::Ptr { obj: bo, offset: bi }) => {
            let merged = join_vtables(
                &vtables_at(a_mem, *ao, *ai),
                &vtables_at(b_mem, *bo, *bi),
            );
            merges.push((merge_id, merged));
            Some(Value::Ptr { obj: merge_id, offset: 0 })
        }
        _ => None,
    }
}

impl State {
    /// Nothing is known.
    fn unknown() -> Self {
        State {
            regs: Default::default(),
            sp: None,
            mem: Memory::default(),
            escaped: i64::MIN..i64::MAX,
            locals_end: i64::MAX,
        }
    }

    /// Other code may learn the stack address `value` holds. The size of the variable there is
    /// unknown, so all local variables from that address on count as exposed.
    fn escape(&mut self, value: Option<&Value>) {
        if let Some(offset) = stack_offset(value) {
            let end = if offset < self.locals_end {
                self.locals_end
            } else {
                i64::MAX
            };
            self.escaped = self.escaped.start.min(offset)..self.escaped.end.max(end);
        }
    }

    /// Forget pointer variables that a write through a pointer to `target` may have changed.
    /// Vtable pointers stay: the type of a live object only changes through constructors and
    /// destructors.
    fn forget_aliases(&mut self, target: Option<ObjId>) {
        let escaped = self.escaped.clone();
        self.mem.retain(|(obj, offset), v| {
            matches!(v, Value::Vtable(_))
                || Some(obj) == target
                || (obj == STACK && !escaped.contains(&offset))
        });
    }

    /// Effects of an instruction that writes `size` bytes to its memory operand.
    fn store_unknown(&mut self, insn: &Instruction, size: i64) {
        let at = address(insn, self);
        if let Some((obj, offset)) = at {
            self.invalidate(obj, offset, size);
        }
        // Pointer variables are 8 bytes, so narrower writes cannot change them.
        if size < 8 {
            return;
        }
        match at {
            Some((STACK, offset)) if !self.escaped.contains(&offset) => {}
            Some((obj, _)) => self.forget_aliases(Some(obj)),
            None => {
                // An array element: any pointer variable of the array may be the one written.
                let base = gpr(insn.memory_base()).and_then(|r| self.get(r));
                match base {
                    Some(Value::Ptr { obj: STACK, offset }) => {
                        let start = offset.wrapping_add(insn.memory_displacement64() as i64);
                        self.mem.retain(|(obj, off), v| {
                            obj != STACK || off < start || matches!(v, Value::Vtable(_))
                        });
                    }
                    _ => self.forget_aliases(None),
                }
            }
        }
    }

    /// Forget everything known about the stack, e.g. after a dynamic stack allocation.
    fn reset_stack(&mut self, sp: Option<i64>) {
        self.sp = sp;
        // Offsets now count from elsewhere, so exposed addresses can be anywhere.
        self.locals_end = i64::MAX;
        if self.escaped != NOTHING_ESCAPED {
            self.escaped = i64::MIN..i64::MAX;
        }
        self.forget_object(STACK);
    }

    /// Drop an object: its contents and every pointer to it.
    fn forget_object(&mut self, id: ObjId) {
        let refers = |v: &Value| matches!(v, Value::Ptr { obj, .. } if *obj == id);
        for reg in &mut self.regs {
            if reg.as_ref().is_some_and(refers) {
                *reg = None;
            }
        }
        self.mem.retain(|(obj, _), v| obj != id && !refers(v));
    }

    /// Apply the outcome "`obj` is null" of a null check.
    fn assume_null(&mut self, id: ObjId) {
        self.mem.remove_object(id);
        let slots = self.mem.0.iter_mut().map(|(_, v)| v);
        for value in self.regs.iter_mut().flatten().chain(slots) {
            if matches!(value, Value::Ptr { obj, .. } if *obj == id) {
                *value = Value::Null;
            }
        }
    }

    /// New object produced by the instruction at `rva`. Earlier objects from the same
    /// instruction (a previous loop iteration) are no longer distinguishable, so drop them.
    fn fresh_object(&mut self, rva: u32) -> Value {
        let obj = u64::from(rva) | (1 << 32);
        self.forget_object(obj);
        Value::Ptr { obj, offset: 0 }
    }

    fn set_vtables(&mut self, obj: ObjId, offset: i64, vtables: &[(i64, Scopes)]) {
        for (off, scopes) in vtables {
            self.mem
                .insert((obj, offset.wrapping_add(*off)), Value::Vtable(scopes.clone()));
        }
    }

    /// Install merged objects, replacing whatever an earlier merge at the same point recorded.
    fn apply_merges(&mut self, merges: Merges) {
        for (id, vtables) in merges {
            self.mem.remove_object(id);
            self.set_vtables(id, 0, &vtables);
        }
    }

    /// Forget tracked 8-byte slots overlapping `size` bytes at `(obj, offset)`.
    fn invalidate(&mut self, obj: ObjId, offset: i64, size: i64) {
        let range = offset.saturating_sub(7)..offset.saturating_add(size.max(1));
        self.mem.remove_range(obj, range);
    }

    fn store(&mut self, obj: ObjId, offset: i64, value: Option<Value>) {
        self.invalidate(obj, offset, 8);
        if let Some(value) = value {
            self.mem.insert((obj, offset), value);
        }
    }

    /// Effects of any call on registers and on memory the callee may legitimately write.
    fn clobber_for_call(&mut self) {
        for arg in ARGS {
            let value = self.regs[arg].take();
            self.escape(value.as_ref());
        }
        if let Some(sp) = self.sp {
            self.invalidate(STACK, sp, SHADOW_SPACE);
        }
        self.forget_aliases(None);
        for reg in VOLATILE {
            self.regs[reg] = None;
        }
    }

    /// Merge `other` into `self` at block `block`; returns whether `self` changed.
    fn join_with(&mut self, other: &Self, block: usize) -> bool {
        if self == other {
            return false;
        }
        let mut a = Cow::Borrowed(&*self);
        let mut b = Cow::Borrowed(other);
        if a.sp != b.sp {
            a.to_mut().reset_stack(None);
            b.to_mut().reset_stack(None);
        }
        let merge_base = MERGE_FLAG | ((block as u64) << 33);
        let mut merges = Merges::new();
        let mut regs: [Option<Value>; 16] = Default::default();
        for (i, slot) in regs.iter_mut().enumerate() {
            if let (Some(x), Some(y)) = (&a.regs[i], &b.regs[i]) {
                *slot = join_value((x, &a.mem), (y, &b.mem), merge_base | i as u64, &mut merges);
            }
        }
        let mut mem = Memory::default();
        // An object only one side knows (the other has null there, or never created it) keeps its
        // contents. Parameters are exempt: summaries read them even when no register holds them.
        // A vtable in a global object is kept too, since the object is unusable without it.
        let knows = |s: &State, id: ObjId| {
            let refers = |v: &Value| matches!(v, Value::Ptr { obj, .. } if *obj == id);
            id <= GLOBALS
                || !s.mem.object(id).is_empty()
                || s.regs.iter().flatten().any(refers)
                || s.mem.values().any(refers)
        };
        for &(key, ref value) in &b.mem.0 {
            let is_global_vtable = key.0 == GLOBALS && matches!(value, Value::Vtable(_));
            if a.mem.get(key).is_none() && (is_global_vtable || !knows(&a, key.0)) {
                mem.insert(key, value.clone());
            }
        }
        for &((obj, off), ref x) in &a.mem.0 {
            let Some(y) = b.mem.get((obj, off)) else {
                let is_global_vtable = obj == GLOBALS && matches!(x, Value::Vtable(_));
                if is_global_vtable || !knows(&b, obj) {
                    mem.insert((obj, off), x.clone());
                }
                continue;
            };
            // Only pointers spilled to the stack get a merged identity.
            let merge_id = merge_base | (1 << 32) | u64::from(off as u32);
            let both_ptr = matches!((x, y), (Value::Ptr { .. }, Value::Ptr { .. }));
            if obj != STACK && both_ptr && x != y {
                continue;
            }
            if let Some(v) = join_value((x, &a.mem), (y, &b.mem), merge_id, &mut merges) {
                mem.insert((obj, off), v);
            }
        }
        let mut joined = State {
            regs,
            sp: a.sp,
            mem,
            escaped: a.escaped.start.min(b.escaped.start)..a.escaped.end.max(b.escaped.end),
            locals_end: a.locals_end.max(b.locals_end),
        };
        // A stack address that is no longer recognizable as one may reach other code unnoticed.
        for (i, merged) in joined.regs.clone().iter().enumerate() {
            for old in [&a.regs[i], &b.regs[i]] {
                if old != merged {
                    joined.escape(old.as_ref());
                }
            }
        }
        joined.apply_merges(merges);
        let changed = joined != *self;
        *self = joined;
        changed
    }
}

/// Result of analyzing one function.
struct FunctionResult {
    /// Proven vtables at each requested call site.
    sites: HashMap<u32, Scopes>,
    /// Joined state at the function's returns; `None` when some path leaves another way.
    exit: Option<State>,
    effects: GlobalEffects,
}

/// Global writes seen while stepping through a function.
#[derive(Default)]
struct GlobalWrites {
    vtables: HashMap<i64, Vec<VtableScope>>,
    /// By site: variable address, stored value and what it pointed to at that moment.
    stores: HashMap<u32, (i64, Option<Value>, ObjectVtables)>,
}

impl GlobalWrites {
    fn store(&mut self, site: u32, address: i64, value: Option<&Value>, state: &State) {
        if let Some(Value::Vtable(scopes)) = value {
            self.vtable(address, scopes);
        }
        let pointee = match value {
            Some(Value::Ptr { obj, offset }) => vtables_at(&state.mem, *obj, *offset),
            _ => ObjectVtables::new(),
        };
        self.stores.insert(site, (address, value.cloned(), pointee));
    }

    fn vtable(&mut self, address: i64, scopes: &[VtableScope]) {
        let known = self.vtables.entry(address).or_default();
        known.extend_from_slice(scopes);
        known.sort_unstable();
        known.dedup();
    }
}

impl Dataflow<'_> {
    /// Vtables each requested virtual call site can dispatch through, where provable. `sites` maps
    /// call sites to whether they call through `__guard_dispatch_icall_fptr`.
    pub(crate) fn vtables_at_sites(
        &self,
        func_rva: u32,
        sites: &HashMap<u32, bool>,
    ) -> HashMap<u32, Scopes> {
        // Most functions never come across a known vtable, so there is nothing to prove.
        let may_see_vtable = self.vtable_users.contains(&func_rva)
            || self.method_owner.contains_key(&func_rva)
            || self
                .graph
                .calls_from(func_rva)
                .iter()
                .any(|call| self.summaries.contains_key(&call.callee_rva));
        if !may_see_vtable {
            return HashMap::new();
        }
        self.analyze(func_rva, sites, self.entry_state(func_rva, true))
            .map(|r| r.sites)
            .unwrap_or_default()
    }

    /// Summarize constructors, destructors, factories and accessors so callers can apply their
    /// effect, along with what the function stores into global data.
    pub(crate) fn summarize(&self, func_rva: u32) -> (Option<CallSummary>, GlobalEffects) {
        let Some(result) = self.analyze(func_rva, &HashMap::new(), self.entry_state(func_rva, false))
        else {
            return (None, GlobalEffects::default());
        };
        let Some(exit) = result.exit else {
            return (None, result.effects);
        };
        let this_vtables = vtables_at(&exit.mem, FIRST_PARAM, 0);
        let returned = match exit.regs[RAX] {
            Some(Value::Ptr { obj: FIRST_PARAM, offset }) => Returned::This(offset),
            Some(Value::Ptr { obj: GLOBALS, offset }) => Returned::Global(offset),
            Some(Value::Ptr { obj, offset }) if obj != STACK => {
                let vtables = vtables_at(&exit.mem, obj, offset);
                if vtables.is_empty() {
                    Returned::Unknown
                } else {
                    Returned::Object(vtables)
                }
            }
            _ => Returned::Unknown,
        };
        let summary = CallSummary {
            this_vtables,
            returned,
        };
        (
            (summary != CallSummary::default()).then_some(summary),
            result.effects,
        )
    }

    /// Combine the global effects of all analyzed functions. `writers` lists every instruction
    /// that writes a variable, or `None` if its address is taken and it can change unseen.
    pub(crate) fn global_facts<'e>(
        &self,
        effects: impl Iterator<Item = &'e GlobalEffects>,
        writers: impl Fn(i64) -> Option<Vec<u32>>,
    ) -> GlobalFacts {
        let mut vtables: HashMap<i64, Vec<VtableScope>> = HashMap::new();
        let mut stores: HashMap<i64, HashMap<u32, Option<&ObjectVtables>>> = HashMap::new();
        for effect in effects {
            for (address, scopes) in &effect.vtables {
                vtables.entry(*address).or_default().extend(scopes);
            }
            for (site, address, stored) in &effect.stores {
                stores
                    .entry(*address)
                    .or_default()
                    .insert(*site, stored.as_ref());
            }
        }
        vtables.retain(|_, scopes| {
            scopes.sort_unstable();
            scopes.dedup();
            // Constructors and destructors pass through base-class vtables on the way.
            if let Some(&whole) = scopes.iter().find(|s| self.derives_from_all(s, scopes)) {
                *scopes = vec![whole];
            }
            // The most derived constructor may have gone unseen, so only trust a class as the
            // exact one when nothing derives from it.
            for scope in scopes.iter_mut() {
                scope.exact &= self.classes[scope.class_idx].derived_classes.is_empty();
            }
            scopes.len() <= MAX_ALTERNATIVES
        });

        let pointees = stores
            .into_iter()
            .filter_map(|(address, by_site)| {
                // The image must not preset the variable, and every write must be understood.
                let rva = self.pe.va_to_rva(address as u64)?;
                if self.pe.read_u64(rva).is_some_and(|v| v != 0) {
                    return None;
                }
                let mut joined: Option<ObjectVtables> = None;
                for site in writers(address)? {
                    let stored = (*by_site.get(&site)?)?;
                    if stored.is_empty() {
                        continue;
                    }
                    joined = Some(match joined {
                        Some(j) => join_vtables(&j, stored),
                        None => stored.clone(),
                    });
                }
                let mut vtables = joined.filter(|v| !v.is_empty())?;
                // The object may be stored while a base class is still being constructed, and
                // code outside the call graph may assign a derived one.
                for (_, scopes) in &mut vtables {
                    let widen = |s: &VtableScope| VtableScope { exact: false, ..*s };
                    *scopes = scopes.iter().map(widen).collect();
                }
                Some((address, vtables))
            })
            .collect();
        GlobalFacts {
            vtables: vtables.into_iter().map(|(a, s)| (a, s.into())).collect(),
            pointees,
        }
    }

    fn derives_from_all(&self, scope: &VtableScope, others: &[VtableScope]) -> bool {
        let bases = &self.classes[scope.class_idx].bases;
        others.iter().all(|o| {
            let name = &self.classes[o.class_idx].mangled_name;
            o == scope
                || (o.class_idx != scope.class_idx && bases.iter().any(|b| b.mangled_name == *name))
        })
    }

    /// Value of a global that this function has not written itself.
    fn load_global(&self, address: i64, site: u32, state: &mut State) -> Value {
        if let Some(scopes) = self.globals.vtables.get(&address) {
            return Value::Vtable(scopes.clone());
        }
        let object = state.fresh_object(site);
        if let (Some(vtables), Value::Ptr { obj, .. }) =
            (self.globals.pointees.get(&address), &object)
        {
            state.set_vtables(*obj, 0, vtables);
        }
        object
    }

    /// State on entry; `typed_this` also applies what is known about `this` in virtual methods.
    fn entry_state(&self, func_rva: u32, typed_this: bool) -> State {
        let mut state = State {
            regs: Default::default(),
            sp: Some(0),
            mem: Memory::default(),
            escaped: NOTHING_ESCAPED,
            locals_end: 0,
        };
        for (i, reg) in ARGS.into_iter().enumerate() {
            state.regs[reg] = Some(Value::Ptr {
                obj: FIRST_PARAM + i as u64,
                offset: 0,
            });
        }
        let owner = self.method_owner.get(&func_rva).filter(|_| typed_this);
        if let Some(&(class_idx, this_offset)) = owner {
            let class = &self.classes[class_idx];
            // Virtual bases move in derived classes, so only the entry subobject is certain then.
            let has_virtual_base = class.bases.iter().any(|b| b.pmd.pdisp != -1);
            for vt in &class.vtables {
                if vt.subobject_offset == this_offset || !has_virtual_base {
                    let scope = VtableScope {
                        class_idx,
                        subobject_offset: vt.subobject_offset,
                        exact: false,
                    };
                    let offset = i64::from(vt.subobject_offset) - i64::from(this_offset);
                    state
                        .mem
                        .insert((FIRST_PARAM, offset), Value::Vtable([scope].into()));
                }
            }
        }
        state
    }

    fn analyze(
        &self,
        func_rva: u32,
        sites: &HashMap<u32, bool>,
        entry_state: State,
    ) -> Option<FunctionResult> {
        let func = self.graph.func(func_rva)?;
        let mut calls = self.graph.calls_from(func_rva);
        if !calls.is_sorted_by_key(|e| e.site_rva) {
            calls.sort_by_key(|e| e.site_rva);
        }

        let (blocks, cached) = basic_blocks(self.pe, self.graph, func)?;
        let block_at = |rva: u32| blocks.binary_search_by_key(&rva, |b| b.start).ok();
        let entry = block_at(func_rva)?;

        let mut in_states: Vec<Option<Box<State>>> = vec![None; blocks.len()];
        in_states[entry] = Some(Box::new(entry_state));
        // Lowest address first: predecessors usually come first, so states settle quickly.
        let mut worklist = BTreeSet::from([entry]);
        let mut decoded: Vec<(u32, Instruction)> = Vec::new();
        let mut observed: HashMap<u32, Option<Scopes>> =
            HashMap::new();
        let mut exit: Option<State> = None;
        let mut leaves_otherwise = false;
        let mut writes = GlobalWrites::default();
        // State before `switch` jump tables, whose targets are not in the graph.
        let mut at_jump_table: Option<State> = None;
        let has_handler = self
            .pe
            .func_containing(func_rva)
            .and_then(|f| f.unwind.as_ref())
            .is_some_and(|u| u.handler_rva.is_some());
        let mut unreached = 0usize;
        let mut visits = 0usize;
        let max_visits = if sites.is_empty() {
            MAX_SUMMARY_VISITS
        } else {
            MAX_BLOCK_VISITS
        };

        loop {
            let Some(block) = worklist.pop_first() else {
                // Blocks without a known predecessor are `switch` cases or exception
                // continuations. Analyze them too, assuming no more than is certain: they may
                // flow into blocks whose result would otherwise be too optimistic.
                while unreached < blocks.len() && in_states[unreached].is_some() {
                    unreached += 1;
                }
                if unreached == blocks.len() {
                    break;
                }
                let state = at_jump_table
                    .clone()
                    .filter(|_| !has_handler)
                    .unwrap_or_else(State::unknown);
                in_states[unreached] = Some(Box::new(state));
                worklist.insert(unreached);
                continue;
            };
            visits += 1;
            if visits > max_visits {
                return None;
            }
            let mut state = State::clone(in_states[block].as_ref()?);
            let insns = match &cached {
                Some(all) => {
                    let start = all.partition_point(|(rva, _)| *rva < blocks[block].start);
                    let len = all[start..].partition_point(|(rva, _)| *rva < blocks[block].end);
                    &all[start..start + len]
                }
                None => {
                    decode_block(self.pe, blocks[block], &mut decoded);
                    &decoded[..]
                }
            };
            for (rva, insn) in insns {
                let is_indirect = matches!(
                    insn.flow_control(),
                    FlowControl::IndirectCall | FlowControl::IndirectBranch
                );
                if let Some(&via_guard) = is_indirect.then(|| sites.get(rva)).flatten() {
                    // The guard dispatch function takes the real target in rax.
                    let reg = if via_guard { Some(RAX) } else { dispatch_register(insn) };
                    let found = reg
                        .and_then(|reg| match &state.regs[reg] {
                            Some(Value::Vtable(scopes)) => Some(scopes.clone()),
                            _ => None,
                        });
                    observed
                        .entry(*rva)
                        .and_modify(|prev| {
                            *prev = match (prev.as_ref(), found.as_ref()) {
                                (Some(a), Some(b)) => join_scopes(a, b),
                                _ => None,
                            };
                        })
                        .or_insert(found);
                }
                self.step(*rva, insn, &calls, &mut state, &mut writes);
            }

            let Some((last_rva, last)) = insns.last() else {
                continue;
            };
            let next = blocks
                .get(block + 1)
                .is_some_and(|b| b.start == blocks[block].end)
                .then_some(block + 1);
            // `test p, p` / `cmp p, 0` followed by `je` or `jne`: which successor sees null.
            let null_check = match last.condition_code() {
                ConditionCode::e => Some(0),
                ConditionCode::ne => Some(1),
                _ => None,
            }
            .and_then(|edge| {
                let (_, check) = insns.len().checked_sub(2).and_then(|i| insns.get(i))?;
                Some((edge, null_checked_object(check, &state)?))
            });
            let target = || {
                self.pe
                    .va_to_rva(last.near_branch_target())
                    .and_then(block_at)
            };
            let mut tail_callee = None;
            let mut is_tail_call = false;
            let successors = match last.flow_control() {
                FlowControl::Return => [None, None],
                FlowControl::IndirectBranch => {
                    is_tail_call = sites.contains_key(last_rva)
                        || (last.op_kind(0) == OpKind::Memory
                            && last.memory_index() == Register::None);
                    if !is_tail_call {
                        leaves_otherwise = true;
                        match &mut at_jump_table {
                            Some(joined) => {
                                joined.join_with(&state, blocks.len() + 1);
                            }
                            None => at_jump_table = Some(state),
                        }
                        continue;
                    }
                    [None, None]
                }
                FlowControl::Exception => [None, None],
                FlowControl::UnconditionalBranch => {
                    let target = target();
                    if target.is_none() {
                        is_tail_call = true;
                        tail_callee = self.pe.va_to_rva(last.near_branch_target());
                    }
                    [target, None]
                }
                FlowControl::ConditionalBranch => [target(), next],
                _ => [next, None],
            };
            if is_tail_call {
                self.step_call(*last_rva, tail_callee, &mut state, &mut writes);
            }
            if is_tail_call || last.flow_control() == FlowControl::Return {
                match &mut exit {
                    Some(joined) => {
                        joined.join_with(&state, blocks.len());
                    }
                    None => exit = Some(state),
                }
                continue;
            }
            for (edge, succ) in successors.into_iter().enumerate() {
                let Some(succ) = succ else { continue };
                let mut out = Cow::Borrowed(&state);
                if let Some((_, obj)) = null_check.filter(|&(null_edge, _)| null_edge == edge) {
                    out.to_mut().assume_null(obj);
                }
                let changed = match &mut in_states[succ] {
                    Some(known) => known.join_with(&out, succ),
                    unvisited => {
                        *unvisited = Some(Box::new(out.into_owned()));
                        true
                    }
                };
                if changed {
                    worklist.insert(succ);
                }
            }
        }

        // Judge stored objects by their final state: constructors may publish `this` early.
        let stores = writes
            .stores
            .into_iter()
            .map(|(site, (address, value, at_store))| {
                let stored = match value {
                    Some(Value::Null) => Some(ObjectVtables::new()),
                    Some(Value::Ptr { obj, offset }) if obj != GLOBALS && obj != STACK => exit
                        .as_ref()
                        .map(|e| vtables_at(&e.mem, obj, offset))
                        .filter(|v| !v.is_empty())
                        .or(Some(at_store))
                        .filter(|v| !v.is_empty()),
                    _ => None,
                };
                (site, address, stored)
            })
            .collect();
        Some(FunctionResult {
            effects: GlobalEffects {
                vtables: writes.vtables.into_iter().collect(),
                stores,
            },
            sites: observed
                .into_iter()
                .filter_map(|(rva, scopes)| Some((rva, scopes?)))
                .collect(),
            exit: exit.filter(|_| !leaves_otherwise),
        })
    }

    fn vtable_scope(&self, rva: u32) -> Option<Value> {
        let &(class_idx, subobject_offset) = self.vtable_by_rva.get(&rva)?;
        let scope = VtableScope {
            class_idx,
            subobject_offset,
            exact: true,
        };
        Some(Value::Vtable([scope].into()))
    }

    fn step_call(
        &self,
        rva: u32,
        callee: Option<u32>,
        state: &mut State,
        writes: &mut GlobalWrites,
    ) {
        let this = state.regs[RCX].clone();
        state.clobber_for_call();
        let summary = callee.and_then(|c| self.summaries.get(&c));
        if let (Some(s), Some(Value::Ptr { obj, offset })) = (summary, &this) {
            state.set_vtables(*obj, *offset, &s.this_vtables);
            if *obj == GLOBALS {
                for (off, scopes) in &s.this_vtables {
                    writes.vtable(offset.wrapping_add(*off), scopes);
                }
            }
        }
        let result = match (summary.map(|s| &s.returned), this) {
            (Some(Returned::This(delta)), Some(Value::Ptr { obj, offset })) => Value::Ptr {
                obj,
                offset: offset.wrapping_add(*delta),
            },
            (Some(Returned::This(delta)), _) => {
                let value = state.fresh_object(rva);
                if let (Value::Ptr { obj, .. }, Some(s)) = (&value, summary) {
                    state.set_vtables(*obj, delta.wrapping_neg(), &s.this_vtables);
                }
                value
            }
            (Some(Returned::Object(vtables)), _) => {
                let value = state.fresh_object(rva);
                if let Value::Ptr { obj, .. } = &value {
                    state.set_vtables(*obj, 0, vtables);
                }
                value
            }
            (Some(Returned::Global(address)), _) => Value::Ptr {
                obj: GLOBALS,
                offset: *address,
            },
            _ => state.fresh_object(rva),
        };
        state.regs[RAX] = Some(result);
    }

    fn step(
        &self,
        rva: u32,
        insn: &Instruction,
        calls: &[&CallEdge],
        state: &mut State,
        writes: &mut GlobalWrites,
    ) {
        match insn.flow_control() {
            FlowControl::Call => {
                let callee = calls[..calls.partition_point(|e| e.site_rva <= rva)]
                    .last()
                    .filter(|e| e.site_rva == rva)
                    .map(|e| e.callee_rva)
                    .or_else(|| self.pe.va_to_rva(insn.near_branch_target()));
                return self.step_call(rva, callee, state, writes);
            }
            FlowControl::IndirectCall => {
                // `__guard_check_icall_fptr` preserves all registers except r10 and r11.
                if insn.op_kind(0) == OpKind::Memory && insn.is_ip_rel_memory_operand() {
                    let target = self.pe.va_to_rva(insn.ip_rel_memory_address());
                    if target.is_some() && target == self.pe.guard_cf_check_fptr_rva {
                        state.regs[10] = None;
                        state.regs[11] = None;
                        return;
                    }
                }
                return self.step_call(rva, None, state, writes);
            }
            _ => {}
        }

        let op_reg = |i: u32| {
            (insn.op_count() > i && insn.op_kind(i) == OpKind::Register)
                .then(|| insn.op_register(i))
        };
        let op_mem = |i: u32| insn.op_count() > i && insn.op_kind(i) == OpKind::Memory;
        let dst = op_reg(0).and_then(gpr);
        let dst_is_64 = op_reg(0).is_some_and(|r| r.is_gpr64());

        match insn.mnemonic() {
            Mnemonic::Nop | Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Bt | Mnemonic::Ucomiss
            | Mnemonic::Comiss | Mnemonic::Ucomisd | Mnemonic::Comisd | Mnemonic::Ptest => {}
            Mnemonic::Push => {
                let value = op_reg(0)
                    .filter(|r| r.is_gpr64())
                    .and_then(gpr)
                    .and_then(|r| state.get(r));
                if let Some(sp) = state.sp {
                    state.sp = Some(sp - 8);
                    state.escape(value.as_ref());
                    state.store(STACK, sp - 8, value);
                }
            }
            Mnemonic::Pop => {
                let value = state.sp.and_then(|sp| state.mem.get((STACK, sp)).cloned());
                state.sp = state.sp.map(|sp| sp + 8);
                if let Some(r) = dst {
                    state.set(r, value);
                }
            }
            Mnemonic::Leave => {
                let value = state.regs[5].clone();
                state.set(RSP, value);
                let saved = state.sp.and_then(|sp| state.mem.get((STACK, sp)).cloned());
                state.sp = state.sp.map(|sp| sp + 8);
                state.regs[5] = saved;
            }
            Mnemonic::Xor | Mnemonic::Sub if dst.is_some() && op_reg(0) == op_reg(1) => {
                if let Some(r) = dst {
                    state.set(r, Some(Value::Null));
                }
            }
            Mnemonic::Add | Mnemonic::Sub | Mnemonic::Inc | Mnemonic::Dec if dst.is_some() => {
                let delta = match insn.mnemonic() {
                    Mnemonic::Inc => Some(1),
                    Mnemonic::Dec => Some(-1),
                    Mnemonic::Add => signed_immediate(insn),
                    _ => signed_immediate(insn).map(i64::wrapping_neg),
                };
                let Some(r) = dst else { return };
                let value = match (state.get(r), delta) {
                    (Some(Value::Ptr { obj, offset }), Some(d)) if dst_is_64 => Some(Value::Ptr {
                        obj,
                        offset: offset.wrapping_add(d),
                    }),
                    _ => None,
                };
                if value.is_none() && r != RSP {
                    let operands = [state.get(r), op_reg(1).and_then(gpr).and_then(|s| state.get(s))];
                    operands.iter().for_each(|v| state.escape(v.as_ref()));
                }
                state.set(r, value);
            }
            Mnemonic::Lea => {
                let Some(r) = dst else { return };
                let value = if !dst_is_64 {
                    None
                } else {
                    let vtable = insn
                        .is_ip_rel_memory_operand()
                        .then(|| self.pe.va_to_rva(insn.ip_rel_memory_address()))
                        .flatten()
                        .and_then(|target| self.vtable_scope(target));
                    vtable.or_else(|| {
                        address(insn, state).map(|(obj, offset)| Value::Ptr { obj, offset })
                    })
                };
                if value.is_none() {
                    let base = gpr(insn.memory_base()).and_then(|b| state.get(b));
                    state.escape(base.as_ref());
                }
                state.set(r, value);
            }
            Mnemonic::Mov if insn.op_count() == 2 => self.step_mov(rva, insn, state, writes),
            Mnemonic::Xchg if dst.is_some() && op_reg(1).is_some() => {
                let (Some(a), Some(b)) = (dst, op_reg(1).and_then(gpr)) else {
                    return;
                };
                let (x, y) = (state.get(a), state.get(b));
                state.set(a, y.filter(|_| dst_is_64));
                state.set(b, x.filter(|_| dst_is_64));
            }
            _ if insn.flow_control() == FlowControl::Next && insn.condition_code() as u32 != 0
                && dst.is_some() && insn.op_count() == 2 =>
            {
                // `cmovcc dst, src`
                let Some(r) = dst else { return };
                let src = match op_reg(1).and_then(gpr) {
                    Some(s) => state.get(s),
                    None => address(insn, state).and_then(|at| state.mem.get(at).cloned()),
                };
                let mut merges = Merges::new();
                let merged = match (state.get(r), src) {
                    (Some(x), Some(y)) if dst_is_64 => join_value(
                        (&x, &state.mem),
                        (&y, &state.mem),
                        MERGE_FLAG | (1 << 62) | u64::from(rva),
                        &mut merges,
                    ),
                    _ => None,
                };
                state.apply_merges(merges);
                state.escape(state.get(r).as_ref());
                state.escape(op_reg(1).and_then(gpr).and_then(|s| state.get(s)).as_ref());
                state.set(r, merged);
            }
            _ => {
                if op_mem(0) {
                    state.store_unknown(insn, insn.memory_size().size() as i64);
                }
                for reg in [op_reg(0), op_reg(1).filter(|_| insn.mnemonic() == Mnemonic::Xadd)] {
                    if let Some(r) = reg.and_then(gpr) {
                        state.set(r, None);
                    }
                }
                if writes_implicit_registers(insn) {
                    for r in [0, 1, 2, 3, 6, 7] {
                        state.regs[r] = None;
                    }
                }
            }
        }
    }

    fn step_mov(
        &self,
        rva: u32,
        insn: &Instruction,
        state: &mut State,
        writes: &mut GlobalWrites,
    ) {
        match (insn.op_kind(0), insn.op_kind(1)) {
            (OpKind::Register, OpKind::Register) => {
                let Some(dst) = gpr(insn.op_register(0)) else {
                    return;
                };
                let value = gpr(insn.op_register(1)).and_then(|src| state.get(src));
                // Only a full copy keeps a pointer; a 32-bit copy of zero is still zero.
                let keep = insn.op_register(0).is_gpr64()
                    || (insn.op_register(0).is_gpr32() && value == Some(Value::Null));
                state.set(dst, value.filter(|_| keep));
            }
            (OpKind::Memory, OpKind::Register) => {
                let src = insn.op_register(1);
                let value = gpr(src).filter(|_| src.is_gpr64()).and_then(|r| state.get(r));
                match address(insn, state) {
                    Some((obj, offset)) if src.is_gpr64() => {
                        if obj == GLOBALS {
                            writes.store(rva, offset, value.as_ref(), state);
                        }
                        if !matches!(value, Some(Value::Vtable(_))) {
                            state.store_unknown(insn, 8);
                            state.escape(value.as_ref());
                        }
                        state.store(obj, offset, value);
                    }
                    Some(_) => state.store_unknown(insn, insn.memory_size().size() as i64),
                    // Vtable store through an untracked pointer: start tracking that object.
                    None => {
                        let base = gpr(insn.memory_base());
                        if let (Some(v @ Value::Vtable(_)), Some(base), Register::None) =
                            (value, base, insn.memory_index())
                        {
                            if base != RSP {
                                let object = state.fresh_object(rva);
                                if let Value::Ptr { obj, .. } = object {
                                    let disp = insn.memory_displacement64() as i64;
                                    state.mem.insert((obj, disp), v);
                                }
                                state.regs[base] = Some(object);
                            }
                        } else {
                            state.escape(gpr(src).and_then(|r| state.get(r)).as_ref());
                            state.store_unknown(insn, insn.memory_size().size() as i64);
                        }
                    }
                }
            }
            (OpKind::Register, OpKind::Memory) => {
                let Some(dst) = gpr(insn.op_register(0)) else {
                    return;
                };
                let is_64 = insn.op_register(0).is_gpr64();
                // `mov rax, [vtable + slot]` ahead of a call through a register or a guard thunk.
                let slot_load = gpr(insn.memory_base())
                    .filter(|_| {
                        let disp = insn.memory_displacement64() as i64;
                        insn.memory_index() == Register::None && disp >= 0 && disp % 8 == 0
                    })
                    .and_then(|base| state.get(base))
                    .filter(|v| matches!(v, Value::Vtable(_)));
                let value = if !is_64 {
                    None
                } else if slot_load.is_some() {
                    slot_load
                } else {
                    let at = address(insn, state);
                    match at.and_then(|at| state.mem.get(at).cloned()) {
                        Some(known) => Some(known),
                        None => Some(match at {
                            Some((GLOBALS, address)) => self.load_global(address, rva, state),
                            _ => state.fresh_object(rva),
                        }),
                    }
                };
                state.set(dst, value);
            }
            (OpKind::Register, _) => {
                if let Some(dst) = gpr(insn.op_register(0)) {
                    let zero = signed_immediate(insn) == Some(0);
                    state.set(dst, zero.then_some(Value::Null));
                }
            }
            (OpKind::Memory, _) => {
                let at = address(insn, state);
                let size = insn.memory_size().size() as i64;
                state.store_unknown(insn, size);
                if let Some((obj, offset)) = at.filter(|_| size == 8) {
                    if signed_immediate(insn) == Some(0) {
                        if obj == GLOBALS {
                            writes.store(rva, offset, Some(&Value::Null), state);
                        }
                        state.store(obj, offset, Some(Value::Null));
                    }
                }
            }
            _ => {}
        }
    }
}

impl State {
    /// Register value; `rsp` reads as a pointer into the stack.
    fn get(&self, reg: usize) -> Option<Value> {
        if reg == RSP {
            return self.sp.map(|offset| Value::Ptr { obj: STACK, offset });
        }
        self.regs[reg].clone()
    }

    fn set(&mut self, reg: usize, value: Option<Value>) {
        if reg != RSP {
            self.regs[reg] = value;
        } else if let Some(Value::Ptr { obj: STACK, offset }) = value {
            self.sp = Some(offset);
        } else {
            // Dynamic allocation or realignment: start a new frame origin.
            self.reset_stack(Some(0));
        }
    }
}

/// Object and offset addressed by the memory operand, if its base is a tracked pointer.
fn address(insn: &Instruction, state: &State) -> Option<(ObjId, i64)> {
    if insn.memory_index() != Register::None {
        return None;
    }
    if insn.is_ip_rel_memory_operand() {
        return Some((GLOBALS, insn.ip_rel_memory_address() as i64));
    }
    match state.get(gpr(insn.memory_base())?)? {
        Value::Ptr { obj, offset } => {
            Some((obj, offset.wrapping_add(insn.memory_displacement64() as i64)))
        }
        _ => None,
    }
}

/// Object whose address `insn` compares with zero. Only whole objects qualify: a pointer into the
/// middle of one is not null when the object is.
fn null_checked_object(insn: &Instruction, state: &State) -> Option<ObjId> {
    let is_zero_check = match insn.mnemonic() {
        Mnemonic::Test => {
            insn.op_kind(1) == OpKind::Register && insn.op_register(0) == insn.op_register(1)
        }
        Mnemonic::Cmp => signed_immediate(insn) == Some(0),
        _ => false,
    };
    if !is_zero_check {
        return None;
    }
    let value = match insn.op_kind(0) {
        OpKind::Register if insn.op_register(0).is_gpr64() => state.get(gpr(insn.op_register(0))?),
        OpKind::Memory if insn.memory_size().size() == 8 => {
            state.mem.get(address(insn, state)?).cloned()
        }
        _ => None,
    };
    match value {
        Some(Value::Ptr { obj, offset: 0 }) if obj != STACK && obj != GLOBALS => Some(obj),
        _ => None,
    }
}

/// Register holding the vtable (or loaded slot) at a virtual call instruction.
fn dispatch_register(insn: &Instruction) -> Option<usize> {
    if insn.op_kind(0) == OpKind::Register {
        gpr(insn.op_register(0))
    } else if insn.is_ip_rel_memory_operand() {
        // `call [__guard_dispatch_icall_fptr]` takes its target in `rax`.
        Some(RAX)
    } else {
        gpr(insn.memory_base())
    }
}

fn signed_immediate(insn: &Instruction) -> Option<i64> {
    (insn.op_count() > 1)
        .then(|| insn.try_immediate(1).ok())
        .flatten()
        .map(|v| v as i64)
}

/// Instructions that write general-purpose registers they do not name as the first operand.
fn writes_implicit_registers(insn: &Instruction) -> bool {
    insn.is_string_instruction()
        || insn.has_rep_prefix()
        || insn.has_repne_prefix()
        || matches!(
            insn.mnemonic(),
            Mnemonic::Mul
                | Mnemonic::Imul
                | Mnemonic::Div
                | Mnemonic::Idiv
                | Mnemonic::Cdq
                | Mnemonic::Cqo
                | Mnemonic::Cwd
                | Mnemonic::Cdqe
                | Mnemonic::Cwde
                | Mnemonic::Cbw
                | Mnemonic::Cpuid
                | Mnemonic::Rdtsc
                | Mnemonic::Rdtscp
                | Mnemonic::Xgetbv
                | Mnemonic::Cmpxchg
                | Mnemonic::Cmpxchg8b
                | Mnemonic::Cmpxchg16b
                | Mnemonic::Syscall
        ) && !(insn.mnemonic() == Mnemonic::Imul && insn.op_count() > 1)
}

/// Split `func` into basic blocks ordered by RVA, or `None` if there are too many to analyze.
/// Also returns its valid instructions unless there are more than [`MAX_CACHED_INSNS`].
#[allow(clippy::type_complexity)]
fn basic_blocks(
    pe: &Pe64,
    graph: &CallGraph,
    func: &GraphFunction,
) -> Option<(Vec<AddrRange>, Option<Vec<(u32, Instruction)>>)> {
    let mut chunks: Vec<AddrRange> = func
        .chunks
        .iter()
        .copied()
        .filter(|c| pe.slice_rva(c.start, c.len() as usize).is_some())
        .collect();
    chunks.sort_unstable_by_key(|c| (c.start, c.end));

    // Block leaders besides fall-through: chunk starts and intra-function branch targets.
    let mut leaders = graph.intra_branch_targets(func.primary_rva);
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
    let mut cached = Some(Vec::with_capacity(
        (func.insn_count as usize).min(MAX_CACHED_INSNS),
    ));
    let mut insn = Instruction::default();
    for run in runs {
        let Some(bytes) = pe.slice_rva(run.start, run.len() as usize) else {
            continue;
        };
        let mut decoder =
            Decoder::with_ip(64, bytes, pe.rva_to_va(run.start), DecoderOptions::NONE);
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
            match &mut cached {
                Some(all) if all.len() < MAX_CACHED_INSNS => all.push((rva, insn)),
                _ => cached = None,
            }
            let end = rva + insn.len() as u32;
            match blocks.last_mut() {
                Some(block) if !starts_block && leaders.get(next_leader) != Some(&rva) => {
                    block.end = end;
                }
                _ => {
                    if blocks.len() == MAX_BLOCK_VISITS {
                        return None;
                    }
                    blocks.push(AddrRange::new(rva, end));
                }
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
    Some((blocks, cached))
}

/// Decode the valid instructions of one block produced by [`basic_blocks`].
fn decode_block(pe: &Pe64, block: AddrRange, out: &mut Vec<(u32, Instruction)>) {
    out.clear();
    // Give the decoder the same lookahead it had when the block boundaries were found, so
    // skipped invalid instructions near the end have the same length.
    let len = block.len() as usize;
    let Some(bytes) = pe
        .slice_rva(block.start, len + MAX_INSN_LEN)
        .or_else(|| pe.slice_rva(block.start, len))
    else {
        return;
    };
    let mut decoder = Decoder::with_ip(64, bytes, pe.rva_to_va(block.start), DecoderOptions::NONE);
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
