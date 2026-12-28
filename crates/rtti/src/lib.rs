//! MSVC x64 RTTI scanner, vtable hierarchy reconstructor, `this`-adjusting thunk decoder,
//! per-slot override matrix, constructor/destructor vtable-store mapper, and virtual call resolver.

pub mod demangle;
mod dataflow;
mod dtor;
pub mod papyrus;
mod scanner;
pub mod thunk;
pub mod vcall;

use std::collections::hash_map::RandomState;

use graph::CallGraph;
use hashbrown::HashMap as FastMap;
use pe64::{MemoryGuard, MemoryLimitExceeded, Pe64};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

pub use demangle::{demangle_rtti_name, demangle_rtti_type, DemangledType, TypeKind};
pub use papyrus::{
    extract_papyrus_natives, join_papyrus_natives, render_known_pairs_csv, render_symbols_json,
    PapyrusCallbackKind, PapyrusExtractionPattern, PapyrusJoinReport, PapyrusNativeFunction,
    PapyrusScanReport, PapyrusScanSummary, PapyrusSharedPair,
};
pub use thunk::{decode_this_adjustor, decode_this_adjustor_bytes, ThisAdjustor};
pub use vcall::{corresponding_vtables, has_fixed_position, resolve_vcalls};

type U32Map<V> = FastMap<u32, V, RandomState>;
type StrMap<V> = FastMap<String, V, RandomState>;

#[inline]
fn new_u32_map<V>(cap: usize) -> U32Map<V> {
    FastMap::with_capacity_and_hasher(cap, RandomState::new())
}

#[inline]
fn new_str_map<V>(cap: usize) -> StrMap<V> {
    FastMap::with_capacity_and_hasher(cap, RandomState::new())
}

/// `RTTIClassHierarchyDescriptor::attributes` flag: class uses multiple inheritance.
pub const CHD_MULTINH: u32 = 0x01;
/// `RTTIClassHierarchyDescriptor::attributes` flag: class uses virtual inheritance.
pub const CHD_VIRTINH: u32 = 0x02;
/// `RTTIClassHierarchyDescriptor::attributes` flag: class hierarchy has ambiguous bases.
pub const CHD_AMBIGUOUS: u32 = 0x04;

/// `RTTIBaseClassDescriptor::attributes` flag: base is not visible.
pub const BCD_NOTVISIBLE: u32 = 0x01;
/// `RTTIBaseClassDescriptor::attributes` flag: base is ambiguous.
pub const BCD_AMBIGUOUS: u32 = 0x02;
/// `RTTIBaseClassDescriptor::attributes` flag: base is privately inherited.
pub const BCD_PRIVORPROTINCOMPOBJ: u32 = 0x04;
/// `RTTIBaseClassDescriptor::attributes` flag: base is private or protected.
pub const BCD_PRIVORPROTBASE: u32 = 0x08;
/// `RTTIBaseClassDescriptor::attributes` flag: base is virtually inherited.
pub const BCD_VBOFCONTOBJ: u32 = 0x10;
/// `RTTIBaseClassDescriptor::attributes` flag: base is non-polymorphic.
pub const BCD_NONPOLYMORPHIC: u32 = 0x20;
/// `RTTIBaseClassDescriptor::attributes` flag: `pClassDescriptor` field is present.
pub const BCD_HASPCHD: u32 = 0x40;

/// MSVC pointer-to-member displacement (`PMD`) describing a base subobject's layout offset.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Pmd {
    /// Member displacement (byte offset of non-virtual base subobject inside complete object).
    pub mdisp: i32,
    /// Vbtable pointer displacement (`-1` if this base is not a virtual base).
    pub pdisp: i32,
    /// Offset inside the vbtable for virtual bases (`0` for non-virtual bases).
    pub vdisp: i32,
}

/// Parsed entry from an MSVC `RTTIBaseClassArray` (`RTTIBaseClassDescriptor`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BaseClassInfo {
    /// Raw mangled MSVC RTTI name (e.g. `".?AVBaseB@@"`).
    pub mangled_name: String,
    /// Demangled readable C++ name (e.g. `"BaseB"`).
    pub demangled_name: String,
    /// RVA of this base class's `TypeDescriptor`.
    pub type_descriptor_rva: u32,
    /// Number of nested base descriptors immediately following this entry in the preorder DFS array.
    pub num_contained_bases: u32,
    /// Subobject displacement (`mdisp`, `pdisp`, `vdisp`).
    pub pmd: Pmd,
    /// Raw `RTTIBaseClassDescriptor::attributes` bitmask.
    pub attributes: u32,
    /// Optional RVA to this base class's `RTTIClassHierarchyDescriptor` (present when `BCD_HASPCHD` is set).
    pub hierarchy_rva: Option<u32>,
}

impl BaseClassInfo {
    /// True if this base is virtually inherited (`pmd.pdisp >= 0` or `BCD_VBOFCONTOBJ` set).
    pub const fn is_virtual(&self) -> bool {
        self.pmd.pdisp >= 0 || (self.attributes & BCD_VBOFCONTOBJ) != 0
    }

    /// True if this base is marked ambiguous (`BCD_AMBIGUOUS`).
    pub const fn is_ambiguous(&self) -> bool {
        (self.attributes & BCD_AMBIGUOUS) != 0
    }

    /// True if this base is privately or protectedly inherited.
    pub const fn is_private_or_protected(&self) -> bool {
        (self.attributes & (BCD_PRIVORPROTINCOMPOBJ | BCD_PRIVORPROTBASE)) != 0
    }
}

/// A single virtual method slot inside a recovered [`VtableInfo`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VtableSlot {
    /// 0-based virtual slot index (`0, 1, 2, ...`).
    pub index: usize,
    /// Byte offset from `vtable_rva` (`index * 8`).
    pub byte_offset: u32,
    /// Raw function pointer RVA stored in this vtable slot.
    pub func_rva: u32,
    /// True if this slot targets a shared pure-virtual stub (`_purecall` / `__cxa_pure_virtual` / trap).
    pub is_pure_stub: bool,
    /// Signed `this`-pointer byte adjustment if this slot is an MI adjusting thunk (e.g. `Some(-16)`).
    pub adjustor_delta: Option<i64>,
    /// Final resolved method target RVA (unwrapping `this`-adjustor or transparent JMP thunks;
    /// equals `func_rva` for normal direct slots).
    pub resolved_target_rva: u32,
}

impl VtableSlot {
    /// True if this slot is a multiple-inheritance `this`-adjusting thunk.
    pub const fn is_adjustor(&self) -> bool {
        self.adjustor_delta.is_some()
    }
}

/// A recovered primary or secondary MSVC x64 virtual method table (`vftable`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VtableInfo {
    /// Demangled name of the owning complete class (e.g. `"Derived"`).
    pub class_name: String,
    /// Raw mangled RTTI name of the owning complete class (e.g. `".?AVDerived@@"`).
    pub mangled_class_name: String,
    /// RVA of `vtable[0]` (immediately following the 8-byte COL pointer at `vtable_rva - 8`).
    pub vtable_rva: u32,
    /// RVA of this vtable's `RTTICompleteObjectLocator`.
    pub col_rva: u32,
    /// Byte offset of this vtable's subobject within the complete class (`0` = primary, `> 0` = secondary).
    pub subobject_offset: u32,
    /// Constructor displacement offset (`RTTICompleteObjectLocator::cdOffset`).
    pub cd_offset: u32,
    /// True if `subobject_offset == 0`.
    pub is_primary: bool,
    /// Demangled name of the secondary base subobject at `subobject_offset` (e.g. `Some("BaseB")`),
    /// or `None` for primary vtables.
    pub base_subobject: Option<String>,
    /// Ordered virtual method slots (`vtable[0..N]`).
    pub slots: Vec<VtableSlot>,
}

impl VtableInfo {
    /// Look up the virtual slot at 0-based `index`.
    pub fn slot(&self, index: usize) -> Option<&VtableSlot> {
        self.slots.get(index)
    }

    /// Look up the virtual slot at byte offset `byte_offset` (must be a multiple of 8).
    pub fn slot_at_offset(&self, byte_offset: u32) -> Option<&VtableSlot> {
        if !byte_offset.is_multiple_of(8) {
            return None;
        }
        self.slots.get((byte_offset / 8) as usize)
    }

    /// Number of slots in this vtable.
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    /// True if this vtable has zero slots.
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }
}

/// Complete recovered RTTI class record including inheritance DAG, vtables, and ctors/dtors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassInfo {
    /// Raw mangled MSVC RTTI name (e.g. `".?AVDerived@@"`).
    pub mangled_name: String,
    /// Clean demangled C++ name (e.g. `"Derived"`).
    pub demangled_name: String,
    /// RVA of this class's `TypeDescriptor`.
    pub type_descriptor_rva: u32,
    /// RVA of this class's `RTTIClassHierarchyDescriptor` (`0` if synthesized without CHD).
    pub hierarchy_rva: u32,
    /// Raw `RTTIClassHierarchyDescriptor::attributes` (`CHD_MULTINH`, `CHD_VIRTINH`, `CHD_AMBIGUOUS`).
    pub attributes: u32,
    /// Complete MSVC preorder DFS `RTTIBaseClassArray` (index 0 is self, followed by all bases).
    pub bases: Vec<BaseClassInfo>,
    /// Demangled names of direct (immediate) parent classes in declaration order.
    pub direct_bases: Vec<String>,
    /// Sorted demangled names of all classes deriving (directly or transitively) from this class.
    pub derived_classes: Vec<String>,
    /// All recovered vtables belonging to this class, sorted by `(subobject_offset, vtable_rva)`.
    pub vtables: Vec<VtableInfo>,
    /// Sorted primary RVAs of functions identified as constructors installing this class's vtable(s).
    pub ctors: Vec<u32>,
    /// Sorted primary RVAs of functions identified as destructors: they install this class's
    /// vtable(s) in `this`, or are the deleting destructor in its vtables.
    pub dtors: Vec<u32>,
}

impl ClassInfo {
    /// Return the primary vtable (`subobject_offset == 0`), if present.
    pub fn primary_vtable(&self) -> Option<&VtableInfo> {
        self.vtables.iter().find(|v| v.subobject_offset == 0)
    }

    /// Return the vtable at exact `subobject_offset` (e.g. `0` or `16`), if present.
    pub fn vtable_at_offset(&self, subobject_offset: u32) -> Option<&VtableInfo> {
        self.vtables
            .iter()
            .find(|v| v.subobject_offset == subobject_offset)
    }

    /// True if `CHD_MULTINH` is set on the class hierarchy descriptor.
    pub const fn has_multiple_inheritance(&self) -> bool {
        (self.attributes & CHD_MULTINH) != 0
    }

    /// True if `CHD_VIRTINH` is set on the class hierarchy descriptor.
    pub const fn has_virtual_inheritance(&self) -> bool {
        (self.attributes & CHD_VIRTINH) != 0
    }

    /// True if `CHD_AMBIGUOUS` is set on the class hierarchy descriptor.
    pub const fn is_ambiguous(&self) -> bool {
        (self.attributes & CHD_AMBIGUOUS) != 0
    }
}

/// Reference to a vtable slot pointing to a queried function (either directly or via an
/// MI `this`-adjusting thunk / transparent JMP thunk). Used by `hookaudit` to locate every
/// primary and secondary vtable entry referencing a target method.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VtableSlotRef {
    /// Demangled class name owning the vtable.
    pub class_name: String,
    /// Raw mangled class name.
    pub mangled_class_name: String,
    /// RVA of the vtable (`vtable[0]`).
    pub vtable_rva: u32,
    /// RVA of the vtable's `RTTICompleteObjectLocator`.
    pub col_rva: u32,
    /// Subobject offset of the vtable inside `class_name` (`0` = primary, `> 0` = secondary).
    pub subobject_offset: u32,
    /// 0-based virtual slot index.
    pub slot_index: usize,
    /// Byte offset inside the vtable (`slot_index * 8`).
    pub byte_offset: u32,
    /// Raw function pointer RVA stored in the slot (thunk RVA when `via_adjustor` is true).
    pub func_rva: u32,
    /// Resolved primary target method RVA.
    pub resolved_target_rva: u32,
    /// Signed `this`-adjustment delta if referenced through an MI adjusting thunk.
    pub adjustor_delta: Option<i64>,
    /// True if this vtable slot reaches `resolved_target_rva` through a `this`-adjusting thunk.
    pub via_adjustor: bool,
    /// True if this slot is flagged as a pure-virtual stub.
    pub is_pure_stub: bool,
}

/// One class's entry in the per-slot inheritance & override matrix returned by
/// [`RttiIndex::overrides_for_slot`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SlotOverride {
    /// Demangled class name (root queried class or a derived class).
    pub class_name: String,
    /// Raw mangled class name.
    pub mangled_class_name: String,
    /// RVA of this class's vtable containing the slot.
    pub vtable_rva: u32,
    /// Subobject offset of that vtable inside `class_name` (e.g. `0` or `16`).
    pub subobject_offset: u32,
    /// 0-based virtual slot index.
    pub slot_index: usize,
    /// Raw function pointer RVA in the vtable slot (may be an adjusting thunk).
    pub func_rva: u32,
    /// Resolved primary method RVA (secondary-base adjusting thunks mapped back to primary method).
    pub resolved_target_rva: u32,
    /// Signed `this`-adjustment delta if dispatched through an MI adjusting thunk.
    pub adjustor_delta: Option<i64>,
    /// True if this slot points to a pure-virtual stub (`_purecall`).
    pub is_pure_stub: bool,
    /// True if this row is the queried root/base class itself.
    pub is_base: bool,
    /// True if `class_name` overrides its parent class's implementation at this slot.
    pub is_override: bool,
    /// If inherited unchanged from an ancestor, the demangled name of the defining ancestor.
    pub inherited_from: Option<String>,
}

/// Confidence level of a statically resolved virtual call site ([`VcallResolution`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum VcallConfidence {
    /// Intra-function dataflow resolved the exact concrete class and subobject vtable
    /// (e.g. from a local constructor call or direct vtable store into the object).
    ExactLocal,
    /// Narrowed to a specific class hierarchy or bounded set of local classes
    /// (e.g. virtual method `this` pointer, converging local branches, or function-level ctor hint).
    HierarchyNarrowed,
    /// Unconstrained slot-wide candidates across all classes possessing a valid slot at `slot_offset`.
    SlotWide,
}

/// One candidate target implementation for a virtual call site.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VcallCandidate {
    /// Demangled class name providing this candidate slot.
    pub class_name: String,
    /// Raw mangled class name.
    pub mangled_class_name: String,
    /// RVA of the vtable containing this candidate slot.
    pub vtable_rva: u32,
    /// Subobject offset of that vtable (`0` = primary, `> 0` = secondary).
    pub subobject_offset: u32,
    /// Raw function pointer RVA stored in the slot (may be an MI adjusting thunk).
    pub func_rva: u32,
    /// Resolved primary target method RVA (unwrapping adjusting/transparent thunks).
    pub resolved_target_rva: u32,
    /// Signed `this`-adjustment delta if dispatched through an MI adjusting thunk.
    pub adjustor_delta: Option<i64>,
}

/// Default upper bound on inline `VcallCandidate` entries retained per [`VcallResolution`].
///
/// Small binaries and narrow hierarchies retain every candidate inline (`candidates_truncated == false`).
/// On large RTTI-heavy binaries (thousands of classes), wide `SlotWide` sites omit inline clones
/// (`candidates` empty, `total_candidate_count` populated, `candidates_truncated == true`) and wide
/// `HierarchyNarrowed` sites cap inline entries at this limit, preventing multi-gigabyte RAM blowups
/// while keeping full candidates available on demand via [`RttiIndex::vcall_candidates`].
pub const DEFAULT_MAX_INLINE_VCALL_CANDIDATES: usize = 32;

/// Configuration for [`RttiIndex::scan_with_options`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RttiScanOptions {
    /// If `true`, run intra-function virtual call resolution for all `VtableSlot` sites.
    /// Set to `false` for commands that only inspect classes, vtables, ctors/dtors, or relocations.
    pub resolve_vcalls: bool,
    /// Maximum inline candidates retained per [`VcallResolution`] before truncating.
    pub max_inline_candidates: usize,
}

impl Default for RttiScanOptions {
    fn default() -> Self {
        Self {
            resolve_vcalls: true,
            max_inline_candidates: DEFAULT_MAX_INLINE_VCALL_CANDIDATES,
        }
    }
}

/// A narrowed root class scope optionally constrained to a specific subobject vtable offset
/// inside that root class (e.g. `subobject_offset: Some(0)` distinguishes a primary base
/// vtable from an unrelated secondary base vtable in derived multiple-inheritance classes).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct NarrowedRoot {
    /// Demangled root class name.
    pub class_name: String,
    /// Optional subobject vtable offset within `class_name` (`None` = any vtable of `class_name`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subobject_offset: Option<u32>,
}

/// Static resolution result for a single [`graph::IndirectKind::VtableSlot`] call/jump site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VcallResolution {
    /// Primary RVA of the calling function.
    pub caller_rva: u32,
    /// RVA of the indirect `call`/`jmp [reg + slot_offset]` instruction.
    pub site_rva: u32,
    /// Vtable byte offset (`0, 8, 16, 24, ...`).
    pub slot_offset: u32,
    /// 0-based virtual slot index (`slot_offset / 8`).
    pub slot_index: usize,
    /// Base register holding the vtable pointer (e.g. `"rax"`).
    pub base_reg: Option<String>,
    /// True if the call site is an indirect tail `jmp` rather than `call`.
    pub is_tail: bool,
    /// Resolution confidence level.
    pub confidence: VcallConfidence,
    /// Narrowed concrete or root class name when `confidence != SlotWide` and a single class applies.
    pub narrowed_class: Option<String>,
    /// All narrowed concrete or root class names when `confidence != SlotWide` (preserves every
    /// eligible root when multiple local hints or converging branches narrow the call site).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub narrowed_classes: Vec<String>,
    /// Exact narrowed root scopes preserving per-root subobject vtable offsets so on-demand
    /// expansion, trace merging, and SQLite queries never leak unrelated MI secondary vtables.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub narrowed_roots: Vec<NarrowedRoot>,
    /// Distinct candidate target implementations grouped by `(class_name, subobject_offset, resolved_target_rva)`.
    /// May be truncated or empty on large binaries when `candidates_truncated == true`.
    pub candidates: Vec<VcallCandidate>,
    /// Total distinct candidates matching this site before any inline truncation cap.
    #[serde(default)]
    pub total_candidate_count: usize,
    /// True if `candidates` was truncated or omitted to bound memory usage.
    #[serde(default)]
    pub candidates_truncated: bool,
}

impl VcallResolution {
    /// Total number of matching candidates (accounting for truncation).
    pub fn candidate_count(&self) -> usize {
        self.total_candidate_count.max(self.candidates.len())
    }

    /// Return all narrowed root class names for this site, falling back to `narrowed_class`
    /// when deserialized from older bundles that predate `narrowed_classes`.
    pub fn narrowed_root_classes(&self) -> Vec<&str> {
        if !self.narrowed_classes.is_empty() {
            self.narrowed_classes.iter().map(String::as_str).collect()
        } else if !self.narrowed_roots.is_empty() {
            let mut out = Vec::new();
            for r in &self.narrowed_roots {
                if !out.contains(&r.class_name.as_str()) {
                    out.push(r.class_name.as_str());
                }
            }
            out
        } else if let Some(single) = self.narrowed_class.as_deref() {
            vec![single]
        } else {
            Vec::new()
        }
    }

    /// Return exact per-root narrowed scopes (preserving subobject vtable offsets when present,
    /// or falling back to unconstrained `subobject_offset: None` for older bundles).
    pub fn narrowed_root_scopes(&self) -> Vec<NarrowedRoot> {
        if !self.narrowed_roots.is_empty() {
            return self.narrowed_roots.clone();
        }
        self.narrowed_root_classes()
            .into_iter()
            .map(|name| NarrowedRoot {
                class_name: name.to_string(),
                subobject_offset: None,
            })
            .collect()
    }

    /// Return the sorted, deduplicated list of distinct `resolved_target_rva`s among inline `candidates`.
    pub fn distinct_target_rvas(&self) -> Vec<u32> {
        let mut rvas: Vec<u32> = self
            .candidates
            .iter()
            .map(|c| c.resolved_target_rva)
            .collect();
        rvas.sort_unstable();
        rvas.dedup();
        rvas
    }

    /// Return the deduplicated class names present in inline `candidates` in candidate order.
    pub fn class_names(&self) -> Vec<&str> {
        let mut out = Vec::new();
        for c in &self.candidates {
            if !out.contains(&c.class_name.as_str()) {
                out.push(c.class_name.as_str());
            }
        }
        out
    }
}

fn default_true() -> bool {
    true
}

/// Compact serializable summary statistics for an [`RttiIndex`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RttiSummary {
    pub class_count: usize,
    pub vtable_count: usize,
    pub primary_vtable_count: usize,
    pub secondary_vtable_count: usize,
    pub total_slot_count: usize,
    pub pure_stub_slot_count: usize,
    pub adjustor_thunk_slot_count: usize,
    pub mi_class_count: usize,
    pub vi_class_count: usize,
    pub ctor_count: usize,
    pub dtor_count: usize,
    /// True if intra-function virtual call resolution ran during this scan.
    /// `false` when scanned via [`RttiIndex::scan_without_vcalls`].
    #[serde(default = "default_true")]
    pub vcalls_analyzed: bool,
    pub vcall_count: usize,
    /// Virtual call sites matching at least one RTTI candidate (`candidate_count() > 0`).
    #[serde(default)]
    pub resolved_vcall_count: usize,
    /// Virtual call sites detected in code whose slot matched zero RTTI candidates.
    #[serde(default)]
    pub unresolved_empty_vcall_count: usize,
    /// Virtual call sites resolving to a single candidate (`candidate_count() == 1`).
    #[serde(default)]
    pub unique_target_vcall_count: usize,
    /// Virtual call sites matching multiple candidates (`candidate_count() > 1`).
    #[serde(default)]
    pub multi_target_vcall_count: usize,
    pub exact_local_vcall_count: usize,
    pub hierarchy_narrowed_vcall_count: usize,
    pub slot_wide_vcall_count: usize,
}

/// Deserialization projection used to rebuild transient lookup maps automatically on `Deserialize`.
#[derive(Deserialize)]
struct RttiIndexSerialized {
    classes: Vec<ClassInfo>,
    vtables: Vec<VtableInfo>,
    vcall_resolutions: Vec<VcallResolution>,
    #[serde(default = "default_true")]
    vcalls_analyzed: bool,
}

/// Complete recovered MSVC x64 RTTI class hierarchy, vtable directory, adjusting-thunk map,
/// constructor/destructor mapping, and statically resolved virtual call database.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(from = "RttiIndexSerialized")]
pub struct RttiIndex {
    /// All recovered RTTI classes sorted deterministically by `(demangled_name, mangled_name)`.
    pub classes: Vec<ClassInfo>,
    /// All recovered primary & secondary vtables sorted by `vtable_rva`.
    pub vtables: Vec<VtableInfo>,
    /// All resolved [`graph::IndirectKind::VtableSlot`] call sites sorted by `(caller_rva, site_rva)`.
    pub vcall_resolutions: Vec<VcallResolution>,
    /// True if virtual call resolution ran during scanning (`false` for [`RttiIndex::scan_without_vcalls`]).
    #[serde(default = "default_true")]
    pub vcalls_analyzed: bool,

    #[serde(skip)]
    class_by_demangled: StrMap<usize>,
    #[serde(skip)]
    class_by_mangled: StrMap<usize>,
    #[serde(skip)]
    vtable_by_rva: U32Map<usize>,
    #[serde(skip)]
    vtable_by_col: U32Map<usize>,
    /// Compact `(vt_idx, slot_idx)` references per function RVA (avoids cloning class-name strings).
    #[serde(skip)]
    slots_by_func: U32Map<Vec<(u32, u32)>>,
    #[serde(skip)]
    vcalls_by_func: U32Map<Vec<usize>>,
    #[serde(skip)]
    vcalls_by_slot: U32Map<Vec<usize>>,
    #[serde(skip)]
    vcall_by_site: U32Map<usize>,
    #[serde(skip)]
    classes_by_ctor: U32Map<Vec<usize>>,
}

impl PartialEq for RttiIndex {
    fn eq(&self, other: &Self) -> bool {
        self.classes == other.classes
            && self.vtables == other.vtables
            && self.vcall_resolutions == other.vcall_resolutions
            && self.vcalls_analyzed == other.vcalls_analyzed
    }
}

impl Eq for RttiIndex {}

impl From<RttiIndexSerialized> for RttiIndex {
    fn from(raw: RttiIndexSerialized) -> Self {
        let mut idx = Self {
            classes: raw.classes,
            vtables: raw.vtables,
            vcall_resolutions: raw.vcall_resolutions,
            vcalls_analyzed: raw.vcalls_analyzed,
            class_by_demangled: new_str_map(0),
            class_by_mangled: new_str_map(0),
            vtable_by_rva: new_u32_map(0),
            vtable_by_col: new_u32_map(0),
            slots_by_func: new_u32_map(0),
            vcalls_by_func: new_u32_map(0),
            vcalls_by_slot: new_u32_map(0),
            vcall_by_site: new_u32_map(0),
            classes_by_ctor: new_u32_map(0),
        };
        idx.rebuild_indices();
        idx
    }
}

impl RttiIndex {
    /// Scan a Win64 PE32+ image and its static [`CallGraph`] to recover all MSVC x64 RTTI
    /// classes, inheritance hierarchies, primary/secondary vtables, `this`-adjusting thunks,
    /// shared pure-virtual stubs, constructor/destructor mappings, and virtual call resolutions.
    pub fn scan(pe: &Pe64, graph: &CallGraph) -> Self {
        Self::scan_with_options(pe, graph, RttiScanOptions::default())
    }

    /// Scan RTTI classes, vtables, and ctor/dtor mappings without running virtual-call dataflow
    /// resolution (ideal for commands like `rtti`, `reloc`, `funcs`, `callers`, `sig`).
    pub fn scan_without_vcalls(pe: &Pe64, graph: &CallGraph) -> Self {
        Self::scan_with_options(
            pe,
            graph,
            RttiScanOptions {
                resolve_vcalls: false,
                ..RttiScanOptions::default()
            },
        )
    }

    /// Scan a Win64 PE32+ image and [`CallGraph`] with explicit [`RttiScanOptions`].
    pub fn scan_with_options(pe: &Pe64, graph: &CallGraph, opts: RttiScanOptions) -> Self {
        Self::scan_checked(pe, graph, opts, None)
            .expect("scan without a memory guard cannot exceed a limit")
    }

    /// Like [`Self::scan_with_options`], but stops with [`MemoryLimitExceeded`] as soon as the
    /// explicit memory cap of `guard` is exceeded instead of only after the scan has finished.
    pub fn scan_checked(
        pe: &Pe64,
        graph: &CallGraph,
        opts: RttiScanOptions,
        guard: Option<&MemoryGuard>,
    ) -> Result<Self, MemoryLimitExceeded> {
        let check = |stage: &str| guard.map_or(Ok(()), |g| g.check(stage).map(|_| ()));
        let (classes, vtables) = scanner::scan_rtti(pe, graph);
        check("after scanning RTTI classes")?;
        let vcall_resolutions = if opts.resolve_vcalls {
            vcall::resolve_vcalls_with_limit(pe, graph, &classes, opts.max_inline_candidates, guard)?
        } else {
            Vec::new()
        };

        let mut index = Self {
            classes,
            vtables,
            vcall_resolutions,
            vcalls_analyzed: opts.resolve_vcalls,
            class_by_demangled: new_str_map(0),
            class_by_mangled: new_str_map(0),
            vtable_by_rva: new_u32_map(0),
            vtable_by_col: new_u32_map(0),
            slots_by_func: new_u32_map(0),
            vcalls_by_func: new_u32_map(0),
            vcalls_by_slot: new_u32_map(0),
            vcall_by_site: new_u32_map(0),
            classes_by_ctor: new_u32_map(0),
        };
        check("after resolving virtual calls")?;
        index.rebuild_indices();
        Ok(index)
    }

    /// Re-run virtual call resolution using this index's recovered class/vtable metadata.
    pub fn resolve_vcalls(&self, pe: &Pe64, graph: &CallGraph) -> Vec<VcallResolution> {
        vcall::resolve_vcalls(pe, graph, &self.classes)
    }

    /// Rebuild all transient O(1) lookup indices from the primary serialized vectors.
    fn rebuild_indices(&mut self) {
        self.class_by_demangled = new_str_map(self.classes.len());
        self.class_by_mangled = new_str_map(self.classes.len());
        self.classes_by_ctor = new_u32_map(self.classes.len());

        for (idx, cls) in self.classes.iter().enumerate() {
            self.class_by_demangled
                .entry(cls.demangled_name.clone())
                .or_insert(idx);
            self.class_by_mangled
                .entry(cls.mangled_name.clone())
                .or_insert(idx);
            for &ctor_rva in &cls.ctors {
                self.classes_by_ctor.entry(ctor_rva).or_default().push(idx);
            }
        }

        self.vtable_by_rva = new_u32_map(self.vtables.len());
        self.vtable_by_col = new_u32_map(self.vtables.len());
        self.slots_by_func = new_u32_map(self.vtables.len().saturating_mul(4));

        for (vt_idx, vt) in self.vtables.iter().enumerate() {
            self.vtable_by_rva.insert(vt.vtable_rva, vt_idx);
            self.vtable_by_col.entry(vt.col_rva).or_insert(vt_idx);

            let vt_u32 = vt_idx as u32;
            for (slot_pos, slot) in vt.slots.iter().enumerate() {
                let pair = (vt_u32, slot_pos as u32);
                self.slots_by_func
                    .entry(slot.func_rva)
                    .or_default()
                    .push(pair);
                if slot.resolved_target_rva != slot.func_rva {
                    self.slots_by_func
                        .entry(slot.resolved_target_rva)
                        .or_default()
                        .push(pair);
                }
            }
        }

        for list in self.slots_by_func.values_mut() {
            list.sort_unstable();
            list.dedup();
        }

        self.vcalls_by_func = new_u32_map(self.vcall_resolutions.len());
        self.vcalls_by_slot = new_u32_map(16);
        self.vcall_by_site = new_u32_map(self.vcall_resolutions.len());

        for (idx, res) in self.vcall_resolutions.iter().enumerate() {
            self.vcalls_by_func
                .entry(res.caller_rva)
                .or_default()
                .push(idx);
            self.vcalls_by_slot
                .entry(res.slot_offset)
                .or_default()
                .push(idx);
            self.vcall_by_site.insert(res.site_rva, idx);
        }
    }

    /// Serialize this RTTI index to compact JSON.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    /// Serialize this RTTI index to pretty-printed JSON.
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Deserialize an RTTI index from JSON, automatically rebuilding all O(1) query indices.
    pub fn from_json(s: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(s)
    }

    /// Return aggregate summary statistics for this RTTI index.
    pub fn summary(&self) -> RttiSummary {
        let primary_vtable_count = self.vtables.iter().filter(|v| v.is_primary).count();
        let secondary_vtable_count = self.vtables.len().saturating_sub(primary_vtable_count);
        let mut total_slot_count = 0usize;
        let mut pure_stub_slot_count = 0usize;
        let mut adjustor_thunk_slot_count = 0usize;
        for vt in &self.vtables {
            total_slot_count += vt.slots.len();
            for s in &vt.slots {
                if s.is_pure_stub {
                    pure_stub_slot_count += 1;
                }
                if s.adjustor_delta.is_some() {
                    adjustor_thunk_slot_count += 1;
                }
            }
        }
        let mi_class_count = self
            .classes
            .iter()
            .filter(|c| c.has_multiple_inheritance())
            .count();
        let vi_class_count = self
            .classes
            .iter()
            .filter(|c| c.has_virtual_inheritance())
            .count();
        let ctor_count: usize = self.classes.iter().map(|c| c.ctors.len()).sum();
        let dtor_count: usize = self.classes.iter().map(|c| c.dtors.len()).sum();
        let mut resolved_vcall_count = 0usize;
        let mut unresolved_empty_vcall_count = 0usize;
        let mut unique_target_vcall_count = 0usize;
        let mut multi_target_vcall_count = 0usize;
        let mut exact_local_vcall_count = 0usize;
        let mut hierarchy_narrowed_vcall_count = 0usize;
        let mut slot_wide_vcall_count = 0usize;
        for v in &self.vcall_resolutions {
            match v.candidate_count() {
                0 => unresolved_empty_vcall_count += 1,
                1 => {
                    resolved_vcall_count += 1;
                    unique_target_vcall_count += 1;
                }
                _ => {
                    resolved_vcall_count += 1;
                    multi_target_vcall_count += 1;
                }
            }
            match v.confidence {
                VcallConfidence::ExactLocal => exact_local_vcall_count += 1,
                VcallConfidence::HierarchyNarrowed => hierarchy_narrowed_vcall_count += 1,
                VcallConfidence::SlotWide => slot_wide_vcall_count += 1,
            }
        }

        RttiSummary {
            class_count: self.classes.len(),
            vtable_count: self.vtables.len(),
            primary_vtable_count,
            secondary_vtable_count,
            total_slot_count,
            pure_stub_slot_count,
            adjustor_thunk_slot_count,
            mi_class_count,
            vi_class_count,
            ctor_count,
            dtor_count,
            vcalls_analyzed: self.vcalls_analyzed,
            vcall_count: self.vcall_resolutions.len(),
            resolved_vcall_count,
            unresolved_empty_vcall_count,
            unique_target_vcall_count,
            multi_target_vcall_count,
            exact_local_vcall_count,
            hierarchy_narrowed_vcall_count,
            slot_wide_vcall_count,
        }
    }

    // -----------------------------------------------------------------------
    // Class & Hierarchy Queries
    // -----------------------------------------------------------------------

    /// O(1) lookup of a [`ClassInfo`] by either its demangled name (e.g. `"Derived"`)
    /// or its raw mangled MSVC RTTI name (e.g. `".?AVDerived@@"`).
    pub fn class_by_name(&self, name_or_mangled: &str) -> Option<&ClassInfo> {
        self.class_index_by_name(name_or_mangled)
            .and_then(|idx| self.classes.get(idx))
    }

    fn class_index_by_name(&self, name_or_mangled: &str) -> Option<usize> {
        self.class_by_demangled
            .get(name_or_mangled)
            .copied()
            .or_else(|| self.class_by_mangled.get(name_or_mangled).copied())
    }

    /// Find all classes whose demangled or mangled name matches `pattern` (case-insensitive
    /// substring OR compiled regex match when `pattern` is a valid regular expression).
    pub fn find_classes(&self, pattern: &str) -> Vec<&ClassInfo> {
        let lower = pattern.to_ascii_lowercase();
        let compiled = RegexBuilder::new(pattern).case_insensitive(true).build().ok();
        self.classes
            .iter()
            .filter(|cls| {
                cls.demangled_name.to_ascii_lowercase().contains(&lower)
                    || cls.mangled_name.to_ascii_lowercase().contains(&lower)
                    || compiled.as_ref().is_some_and(|re| {
                        re.is_match(&cls.demangled_name) || re.is_match(&cls.mangled_name)
                    })
            })
            .collect()
    }

    /// Find all classes whose demangled or mangled name matches a precompiled [`Regex`].
    pub fn find_classes_regex(&self, re: &Regex) -> Vec<&ClassInfo> {
        self.classes
            .iter()
            .filter(|cls| re.is_match(&cls.demangled_name) || re.is_match(&cls.mangled_name))
            .collect()
    }

    /// Return all direct (immediate) subclasses of `class_name`.
    pub fn direct_derived_of(&self, class_name: &str) -> Vec<&ClassInfo> {
        let Some(root) = self.class_by_name(class_name) else {
            return Vec::new();
        };
        self.classes
            .iter()
            .filter(|cls| {
                cls.direct_bases
                    .iter()
                    .any(|b| b == &root.demangled_name)
            })
            .collect()
    }

    /// Return sorted primary RVAs of all constructors installing `class_name`'s vtable(s).
    pub fn ctors_of(&self, class_name: &str) -> Vec<u32> {
        self.class_by_name(class_name)
            .map(|c| c.ctors.clone())
            .unwrap_or_default()
    }

    /// Return sorted primary RVAs of all destructors installing `class_name`'s vtable(s).
    pub fn dtors_of(&self, class_name: &str) -> Vec<u32> {
        self.class_by_name(class_name)
            .map(|c| c.dtors.clone())
            .unwrap_or_default()
    }

    /// Return all classes for which `ctor_rva` is recorded as a constructor.
    pub fn classes_for_ctor(&self, ctor_rva: u32) -> Vec<&ClassInfo> {
        self.classes_by_ctor
            .get(&ctor_rva)
            .map(|indices| indices.iter().map(|&i| &self.classes[i]).collect())
            .unwrap_or_default()
    }

    // -----------------------------------------------------------------------
    // Vtable & Override Queries
    // -----------------------------------------------------------------------

    /// O(1) lookup of a [`VtableInfo`] by its exact `vtable_rva` (`vtable[0]`).
    pub fn vtable_at(&self, vtable_rva: u32) -> Option<&VtableInfo> {
        self.vtable_by_rva
            .get(&vtable_rva)
            .and_then(|&idx| self.vtables.get(idx))
    }

    /// O(1) lookup of a [`VtableInfo`] by its `RTTICompleteObjectLocator` RVA (`col_rva`).
    pub fn vtable_for_col(&self, col_rva: u32) -> Option<&VtableInfo> {
        self.vtable_by_col
            .get(&col_rva)
            .and_then(|&idx| self.vtables.get(idx))
    }

    /// Return EVERY primary & secondary vtable slot referencing `func_rva` — both direct slot
    /// entries (`slot.func_rva == func_rva`) and secondary-base MI `this`-adjusting thunk slots
    /// whose resolved target is `func_rva` (`slot.resolved_target_rva == func_rva`).
    pub fn vtables_containing_func(&self, func_rva: u32) -> Vec<VtableSlotRef> {
        let Some(pairs) = self.slots_by_func.get(&func_rva) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(pairs.len());
        for &(vt_idx, slot_pos) in pairs {
            if let Some(vt) = self.vtables.get(vt_idx as usize) {
                if let Some(slot) = vt.slots.get(slot_pos as usize) {
                    out.push(VtableSlotRef {
                        class_name: vt.class_name.clone(),
                        mangled_class_name: vt.mangled_class_name.clone(),
                        vtable_rva: vt.vtable_rva,
                        col_rva: vt.col_rva,
                        subobject_offset: vt.subobject_offset,
                        slot_index: slot.index,
                        byte_offset: slot.byte_offset,
                        func_rva: slot.func_rva,
                        resolved_target_rva: slot.resolved_target_rva,
                        adjustor_delta: slot.adjustor_delta,
                        via_adjustor: slot.adjustor_delta.is_some(),
                        is_pure_stub: slot.is_pure_stub,
                    });
                }
            }
        }
        out.sort_unstable_by(|a, b| {
            a.class_name
                .cmp(&b.class_name)
                .then_with(|| a.subobject_offset.cmp(&b.subobject_offset))
                .then_with(|| a.vtable_rva.cmp(&b.vtable_rva))
                .then_with(|| a.slot_index.cmp(&b.slot_index))
        });
        out.dedup_by_key(|r| (r.vtable_rva, r.slot_index));
        out
    }

    /// Compute the per-slot inheritance and override matrix for `(class_name, subobject_offset, slot_index)`,
    /// listing the base implementation and every derived class that inherits or overrides that slot
    /// (mapping secondary-base adjusting thunks back to their primary implementation).
    pub fn overrides_for_slot(
        &self,
        class_name: &str,
        subobject_offset: u32,
        slot_index: usize,
    ) -> Vec<SlotOverride> {
        let Some(root_idx) = self.class_index_by_name(class_name) else {
            return Vec::new();
        };
        vcall::compute_overrides_for_slot(&self.classes, root_idx, subobject_offset, slot_index)
    }

    // -----------------------------------------------------------------------
    // Virtual Call Resolution Queries
    // -----------------------------------------------------------------------

    /// Return all resolved virtual call sites targeting byte offset `slot_offset` (e.g. `0`, `8`, `16`).
    pub fn vcalls_for_slot(&self, slot_offset: u32) -> Vec<&VcallResolution> {
        self.vcalls_by_slot
            .get(&slot_offset)
            .map(|indices| indices.iter().map(|&i| &self.vcall_resolutions[i]).collect())
            .unwrap_or_default()
    }

    /// Return all resolved virtual call sites originating inside `func_rva`.
    pub fn vcalls_in_func(&self, func_rva: u32) -> Vec<&VcallResolution> {
        self.vcalls_by_func
            .get(&func_rva)
            .map(|indices| indices.iter().map(|&i| &self.vcall_resolutions[i]).collect())
            .unwrap_or_default()
    }

    /// O(1) lookup of a resolved virtual call site by its instruction `site_rva`.
    pub fn vcall_at(&self, site_rva: u32) -> Option<&VcallResolution> {
        self.vcall_by_site
            .get(&site_rva)
            .and_then(|&idx| self.vcall_resolutions.get(idx))
    }

    /// Compute the full sorted list of slot-wide candidate implementations across all classes
    /// possessing a valid slot at `slot_index` on demand.
    pub fn slot_wide_candidates(&self, slot_index: usize) -> Vec<VcallCandidate> {
        vcall::slot_wide_candidates_for_classes(&self.classes, slot_index)
    }

    /// Return the full candidate list for `vc`, expanding truncated `SlotWide` or
    /// single/multi-root `HierarchyNarrowed` entries on demand while preserving per-root
    /// subobject vtable offsets.
    pub fn vcall_candidates(&self, vc: &VcallResolution) -> Vec<VcallCandidate> {
        if !vc.candidates_truncated {
            return vc.candidates.clone();
        }
        match vc.confidence {
            VcallConfidence::SlotWide => self.slot_wide_candidates(vc.slot_index),
            VcallConfidence::HierarchyNarrowed => {
                let root_scopes: Vec<(usize, Option<u32>)> = vc
                    .narrowed_root_scopes()
                    .into_iter()
                    .filter_map(|scope| {
                        self.class_index_by_name(&scope.class_name)
                            .map(|idx| (idx, scope.subobject_offset))
                    })
                    .collect();
                if !root_scopes.is_empty() {
                    return vcall::hierarchy_candidates_for_classes(
                        &self.classes,
                        &root_scopes,
                        vc.slot_index,
                    );
                }
                vc.candidates.clone()
            }
            VcallConfidence::ExactLocal => vc.candidates.clone(),
        }
    }

    fn slot_has_non_pure_candidate(&self, slot_index: usize) -> bool {
        self.vtables
            .iter()
            .any(|vt| vt.slots.get(slot_index).is_some_and(|s| !s.is_pure_stub))
    }

    fn vtable_matches_any_root_scope(
        &self,
        vt: &VtableInfo,
        scopes: &[(&ClassInfo, Option<u32>)],
    ) -> bool {
        let Some(cls) = self.class_by_name(&vt.mangled_class_name) else {
            return false;
        };
        for &(root, off_opt) in scopes {
            let is_root = cls.mangled_name == root.mangled_name;
            let in_hierarchy = is_root
                || cls
                    .bases
                    .iter()
                    .skip(1)
                    .any(|b| b.mangled_name == root.mangled_name);
            if !in_hierarchy {
                continue;
            }
            match off_opt {
                Some(off) => {
                    if vcall::corresponding_vtables(cls, root, off)
                        .any(|(_, cv)| cv.vtable_rva == vt.vtable_rva)
                    {
                        return true;
                    }
                }
                None => return true,
            }
        }
        false
    }

    /// Return the sorted, deduplicated demangled class names whose slot at `vc.slot_index`
    /// legitimately dispatches to `target_rva` (direct or via adjustor thunk), applying the
    /// exact same multi-root hierarchy, per-root subobject offset, and pure-stub exclusion
    /// rules as virtual call resolution.
    pub fn vcall_matching_classes(&self, vc: &VcallResolution, target_rva: u32) -> Vec<String> {
        let mut matched: Vec<String> = vc
            .candidates
            .iter()
            .filter(|c| c.resolved_target_rva == target_rva || c.func_rva == target_rva)
            .map(|c| c.class_name.clone())
            .collect();
        if !vc.candidates_truncated {
            matched.sort();
            matched.dedup();
            return matched;
        }
        let Some(pairs) = self.slots_by_func.get(&target_rva) else {
            matched.sort();
            matched.dedup();
            return matched;
        };
        match vc.confidence {
            VcallConfidence::SlotWide => {
                let mut has_non_pure_global: Option<bool> = None;
                for &(vt_idx, slot_pos) in pairs {
                    let Some(vt) = self.vtables.get(vt_idx as usize) else {
                        continue;
                    };
                    let Some(slot) = vt.slots.get(slot_pos as usize) else {
                        continue;
                    };
                    if slot.index != vc.slot_index {
                        continue;
                    }
                    if slot.is_pure_stub {
                        let any_non_pure = *has_non_pure_global
                            .get_or_insert_with(|| self.slot_has_non_pure_candidate(vc.slot_index));
                        if any_non_pure {
                            continue;
                        }
                    }
                    matched.push(vt.class_name.clone());
                }
            }
            VcallConfidence::HierarchyNarrowed => {
                let scopes: Vec<(&ClassInfo, Option<u32>)> = vc
                    .narrowed_root_scopes()
                    .into_iter()
                    .filter_map(|scope| {
                        self.class_by_name(&scope.class_name)
                            .map(|cls| (cls, scope.subobject_offset))
                    })
                    .collect();
                if !scopes.is_empty() {
                    for &(vt_idx, slot_pos) in pairs {
                        let Some(vt) = self.vtables.get(vt_idx as usize) else {
                            continue;
                        };
                        let Some(slot) = vt.slots.get(slot_pos as usize) else {
                            continue;
                        };
                        if slot.index != vc.slot_index || slot.is_pure_stub {
                            continue;
                        }
                        if self.vtable_matches_any_root_scope(vt, &scopes) {
                            matched.push(vt.class_name.clone());
                        }
                    }
                }
            }
            VcallConfidence::ExactLocal => {}
        }
        matched.sort();
        matched.dedup();
        matched
    }

    /// Fast check whether `target_rva` is a valid candidate target (direct or via adjustor thunk)
    /// for `vc`, handling truncated `SlotWide` and single/multi-root `HierarchyNarrowed` sites
    /// accurately while applying the exact same pure-stub exclusion rules as virtual call resolution.
    pub fn vcall_matches_target(&self, vc: &VcallResolution, target_rva: u32) -> bool {
        if vc
            .candidates
            .iter()
            .any(|c| c.resolved_target_rva == target_rva || c.func_rva == target_rva)
        {
            return true;
        }
        if !vc.candidates_truncated {
            return false;
        }
        !self.vcall_matching_classes(vc, target_rva).is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pe64::{
        DOS_MAGIC, IMAGE_FILE_MACHINE_AMD64, IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA,
        IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE, PE32PLUS_MAGIC,
        PE_SIGNATURE,
    };

    const IMG_BASE: u64 = 0x1_4000_0000;

    /// Build a minimal valid PE32+ image in memory for synthetic RTTI unit tests.
    /// Layout:
    /// - Headers: file 0x000..0x400
    /// - `.text`  RVA 0x1000 (0x400B, file 0x400..0x800)
    /// - `.rdata` RVA 0x2000 (0x400B, file 0x800..0xC00)
    /// - `.pdata` RVA 0x3000 (0x200B, file 0xC00..0xE00)
    /// - `.xdata` RVA 0x4000 (0x200B, file 0xE00..0x1000)
    fn build_synthetic_pe(
        text: &[u8],
        rdata: &[u8],
        pdata_entries: &[(u32, u32, u32)],
        xdata: &[u8],
    ) -> Pe64 {
        let mut buf = vec![0u8; 0x1000];
        buf[0..2].copy_from_slice(&DOS_MAGIC.to_le_bytes());
        buf[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        buf[0x80..0x84].copy_from_slice(&PE_SIGNATURE.to_le_bytes());

        let coff = 0x84;
        buf[coff..coff + 2].copy_from_slice(&IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
        buf[coff + 2..coff + 4].copy_from_slice(&4u16.to_le_bytes());
        buf[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes());

        let opt = coff + 20;
        buf[opt..opt + 2].copy_from_slice(&PE32PLUS_MAGIC.to_le_bytes());
        buf[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[opt + 24..opt + 32].copy_from_slice(&IMG_BASE.to_le_bytes());
        buf[opt + 56..opt + 60].copy_from_slice(&0x5000u32.to_le_bytes());
        buf[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes());
        buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());

        let pdata_bytes_len = (pdata_entries.len() * 12) as u32;
        let exc_dir = opt + 112 + 3 * 8;
        if pdata_bytes_len > 0 {
            buf[exc_dir..exc_dir + 4].copy_from_slice(&0x3000u32.to_le_bytes());
            buf[exc_dir + 4..exc_dir + 8].copy_from_slice(&pdata_bytes_len.to_le_bytes());
        }

        let sec_base = opt + 240;
        let write_sec = |buf: &mut [u8],
                         idx: usize,
                         name: &[u8],
                         vsize: u32,
                         vaddr: u32,
                         rsize: u32,
                         rptr: u32,
                         chars: u32| {
            let s = sec_base + idx * 40;
            buf[s..s + name.len()].copy_from_slice(name);
            buf[s + 8..s + 12].copy_from_slice(&vsize.to_le_bytes());
            buf[s + 12..s + 16].copy_from_slice(&vaddr.to_le_bytes());
            buf[s + 16..s + 20].copy_from_slice(&rsize.to_le_bytes());
            buf[s + 20..s + 24].copy_from_slice(&rptr.to_le_bytes());
            buf[s + 36..s + 40].copy_from_slice(&chars.to_le_bytes());
        };
        write_sec(
            &mut buf,
            0,
            b".text",
            0x400,
            0x1000,
            0x400,
            0x400,
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
        );
        write_sec(
            &mut buf,
            1,
            b".rdata",
            0x400,
            0x2000,
            0x400,
            0x800,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        );
        write_sec(
            &mut buf,
            2,
            b".pdata",
            0x200,
            0x3000,
            0x200,
            0xC00,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        );
        write_sec(
            &mut buf,
            3,
            b".xdata",
            0x200,
            0x4000,
            0x200,
            0xE00,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        );

        buf[0x400..0x400 + text.len()].copy_from_slice(text);
        buf[0x800..0x800 + rdata.len()].copy_from_slice(rdata);
        for (i, &(b, e, u)) in pdata_entries.iter().enumerate() {
            let off = 0xC00 + i * 12;
            buf[off..off + 4].copy_from_slice(&b.to_le_bytes());
            buf[off + 4..off + 8].copy_from_slice(&e.to_le_bytes());
            buf[off + 8..off + 12].copy_from_slice(&u.to_le_bytes());
        }
        buf[0xE00..0xE00 + xdata.len()].copy_from_slice(xdata);

        Pe64::from_bytes(buf).expect("valid synthetic PE64")
    }

    #[test]
    fn synthetic_rtti_dtor_stack_vcall_and_json_roundtrip() {
        // Synthetic single-inheritance hierarchy: `Child : Parent`
        // Methods in `.text`:
        //   0x1000: Parent::~Parent (slot 0 of Parent) — stores Parent vtable (0x2008) into [rcx], ret
        //   0x1020: Parent::foo     (slot 1 of Parent) — mov eax, 1; ret
        //   0x1040: Child::~Child   (slot 0 of Child)  — stores Child vtable (0x2028) then Parent vtable (0x2008), ret
        //   0x1070: Child::foo      (slot 1 of Child)  — mov eax, 2; ret
        //   0x1090: Child::Child    (ctor)             — stores Child vtable (0x2028) into [rcx], mov rax, rcx, ret
        //   0x10B0: caller_stack    — allocates Child on stack, calls Child::Child, then virtual call slot 1!
        let mut text = vec![0xCCu8; 0x200];

        // 0x1000 (Parent::~Parent): lea rax, [rip + (0x2008 - 0x1007)]; mov [rcx], rax; ret
        let d_p_dtor = (0x2008i32 - 0x1007i32).to_le_bytes();
        text[0x00..0x0B].copy_from_slice(&[
            0x48, 0x8D, 0x05, d_p_dtor[0], d_p_dtor[1], d_p_dtor[2], d_p_dtor[3],
            0x48, 0x89, 0x01, // mov [rcx], rax
            0xC3, // ret
        ]);

        // 0x1020 (Parent::foo): mov eax, 1; ret
        text[0x20..0x26].copy_from_slice(&[0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3]);

        // 0x1040 (Child::~Child): lea rax, [rip+ChildVt]; mov [rcx], rax; lea rax, [rip+ParentVt]; mov [rcx], rax; ret
        let d_c_vt = (0x2028i32 - 0x1047i32).to_le_bytes();
        let d_p_vt = (0x2008i32 - 0x1051i32).to_le_bytes();
        text[0x40..0x55].copy_from_slice(&[
            0x48, 0x8D, 0x05, d_c_vt[0], d_c_vt[1], d_c_vt[2], d_c_vt[3], // 0x1040..0x1047
            0x48, 0x89, 0x01, // 0x1047..0x104A
            0x48, 0x8D, 0x05, d_p_vt[0], d_p_vt[1], d_p_vt[2], d_p_vt[3], // 0x104A..0x1051
            0x48, 0x89, 0x01, // 0x1051..0x1054
            0xC3, // 0x1054
        ]);

        // 0x1070 (Child::foo): mov eax, 2; ret
        text[0x70..0x76].copy_from_slice(&[0xB8, 0x02, 0x00, 0x00, 0x00, 0xC3]);

        // 0x1090 (Child::Child): lea rax, [rip+ChildVt]; mov [rcx], rax; mov rax, rcx; ret
        let d_ctor_vt = (0x2028i32 - 0x1097i32).to_le_bytes();
        text[0x90..0x9E].copy_from_slice(&[
            0x48, 0x8D, 0x05, d_ctor_vt[0], d_ctor_vt[1], d_ctor_vt[2], d_ctor_vt[3],
            0x48, 0x89, 0x01, // mov [rcx], rax
            0x48, 0x89, 0xC8, // mov rax, rcx
            0xC3, // ret
        ]);

        // 0x10B0 (caller_stack):
        //   0x10B0: sub rsp, 0x38               (48 83 ec 38) -> 4B (0x10B4)
        //   0x10B4: lea rcx, [rsp+0x20]         (48 8d 4c 24 20) -> 5B (0x10B9)
        //   0x10B9: call 0x1090 (Child::Child)  (e8 d2 ff ff ff) -> 5B (0x10BE)
        //   0x10BE: mov rax, [rsp+0x20]         (48 8b 44 24 20) -> 5B (0x10C3)
        //   0x10C3: lea rcx, [rsp+0x20]         (48 8d 4c 24 20) -> 5B (0x10C8)
        //   0x10C8: call qword ptr [rax+0x8]    (ff 50 08) -> 3B (0x10CB)
        //   0x10CB: add rsp, 0x38; ret          (48 83 c4 38 c3) -> 5B (0x10D0)
        let call_rel = (0x1090i32 - 0x10BEi32).to_le_bytes();
        text[0xB0..0xD0].copy_from_slice(&[
            0x48, 0x83, 0xEC, 0x38,
            0x48, 0x8D, 0x4C, 0x24, 0x20,
            0xE8, call_rel[0], call_rel[1], call_rel[2], call_rel[3],
            0x48, 0x8B, 0x44, 0x24, 0x20,
            0x48, 0x8D, 0x4C, 0x24, 0x20,
            0xFF, 0x50, 0x08,
            0x48, 0x83, 0xC4, 0x38,
            0xC3,
        ]);

        // `.rdata` layout (base RVA 0x2000):
        //   0x2000: Parent COL ptr -> 0x2100
        //   0x2008: Parent vtable[0]=0x1000, [1]=0x1020
        //   0x2020: Child  COL ptr -> 0x2120
        //   0x2028: Child  vtable[0]=0x1040, [1]=0x1070
        //   0x2080: TypeDescriptor Parent (".?AVParent@@\0")
        //   0x20C0: TypeDescriptor Child  (".?AVChild@@\0")
        //   0x2100: Parent COL (24B)
        //   0x2120: Child  COL (24B)
        //   0x2140: Parent CHD (16B) -> BCA at 0x2160 (1 entry: 0x2180)
        //   0x2150: Child  CHD (16B) -> BCA at 0x2170 (2 entries: 0x21A0, 0x2180)
        //   0x2180: Parent BCD (28B)
        //   0x21A0: Child  BCD (28B)
        let mut rdata = vec![0u8; 0x300];
        let write_u32 = |buf: &mut [u8], rva: u32, v: u32| {
            let o = (rva - 0x2000) as usize;
            buf[o..o + 4].copy_from_slice(&v.to_le_bytes());
        };
        let write_i32 = |buf: &mut [u8], rva: u32, v: i32| {
            let o = (rva - 0x2000) as usize;
            buf[o..o + 4].copy_from_slice(&v.to_le_bytes());
        };
        let write_u64 = |buf: &mut [u8], rva: u32, v: u64| {
            let o = (rva - 0x2000) as usize;
            buf[o..o + 8].copy_from_slice(&v.to_le_bytes());
        };

        // Vtables (placed back-to-back with a zero separator)
        write_u64(&mut rdata, 0x2000, IMG_BASE + 0x2100);
        write_u64(&mut rdata, 0x2008, IMG_BASE + 0x1000);
        write_u64(&mut rdata, 0x2010, IMG_BASE + 0x1020);
        write_u64(&mut rdata, 0x2020, IMG_BASE + 0x2120);
        write_u64(&mut rdata, 0x2028, IMG_BASE + 0x1040);
        write_u64(&mut rdata, 0x2030, IMG_BASE + 0x1070);

        // TypeDescriptors
        let p_name = b".?AVParent@@\0";
        rdata[0x80 + 16..0x80 + 16 + p_name.len()].copy_from_slice(p_name);
        let c_name = b".?AVChild@@\0";
        rdata[0xC0 + 16..0xC0 + 16 + c_name.len()].copy_from_slice(c_name);

        // Parent COL at 0x2100
        write_u32(&mut rdata, 0x2100, 1);
        write_u32(&mut rdata, 0x2104, 0);
        write_u32(&mut rdata, 0x2108, 0);
        write_u32(&mut rdata, 0x210C, 0x2080);
        write_u32(&mut rdata, 0x2110, 0x2140);
        write_u32(&mut rdata, 0x2114, 0x2100);

        // Child COL at 0x2120
        write_u32(&mut rdata, 0x2120, 1);
        write_u32(&mut rdata, 0x2124, 0);
        write_u32(&mut rdata, 0x2128, 0);
        write_u32(&mut rdata, 0x212C, 0x20C0);
        write_u32(&mut rdata, 0x2130, 0x2150);
        write_u32(&mut rdata, 0x2134, 0x2120);

        // Parent CHD at 0x2140
        write_u32(&mut rdata, 0x2140, 0);
        write_u32(&mut rdata, 0x2144, 0);
        write_u32(&mut rdata, 0x2148, 1);
        write_u32(&mut rdata, 0x214C, 0x2160);
        write_u32(&mut rdata, 0x2160, 0x2180);

        // Child CHD at 0x2150
        write_u32(&mut rdata, 0x2150, 0);
        write_u32(&mut rdata, 0x2154, 0);
        write_u32(&mut rdata, 0x2158, 2);
        write_u32(&mut rdata, 0x215C, 0x2170);
        write_u32(&mut rdata, 0x2170, 0x21A0);
        write_u32(&mut rdata, 0x2174, 0x2180);

        // Parent BCD at 0x2180
        write_u32(&mut rdata, 0x2180, 0x2080);
        write_u32(&mut rdata, 0x2184, 0);
        write_i32(&mut rdata, 0x2188, 0);
        write_i32(&mut rdata, 0x218C, -1);
        write_i32(&mut rdata, 0x2190, 0);
        write_u32(&mut rdata, 0x2194, BCD_HASPCHD);
        write_u32(&mut rdata, 0x2198, 0x2140);

        // Child BCD at 0x21A0
        write_u32(&mut rdata, 0x21A0, 0x20C0);
        write_u32(&mut rdata, 0x21A4, 1);
        write_i32(&mut rdata, 0x21A8, 0);
        write_i32(&mut rdata, 0x21AC, -1);
        write_i32(&mut rdata, 0x21B0, 0);
        write_u32(&mut rdata, 0x21B4, BCD_HASPCHD);
        write_u32(&mut rdata, 0x21B8, 0x2150);

        let xdata = [0x01u8, 0x00, 0x00, 0x00];
        let pdata = [
            (0x1000, 0x100B, 0x4000),
            (0x1020, 0x1026, 0x4000),
            (0x1040, 0x1055, 0x4000),
            (0x1070, 0x1076, 0x4000),
            (0x1090, 0x109E, 0x4000),
            (0x10B0, 0x10D0, 0x4000),
        ];

        let pe = build_synthetic_pe(&text, &rdata, &pdata, &xdata);
        let cg = CallGraph::build(&pe);
        let rtti = RttiIndex::scan(&pe, &cg);

        assert_eq!(rtti.classes.len(), 2);
        let parent = rtti.class_by_name("Parent").expect("Parent class");
        let child = rtti.class_by_name(".?AVChild@@").expect("Child class");
        assert_eq!(child.direct_bases, vec!["Parent"]);
        assert_eq!(parent.derived_classes, vec!["Child"]);
        assert_eq!(rtti.direct_derived_of("Parent").len(), 1);

        // Virtual destructors detected in `dtors`, constructor in `ctors`.
        assert_eq!(parent.dtors, vec![0x1000]);
        assert!(parent.ctors.is_empty());
        assert_eq!(child.dtors, vec![0x1040]);
        assert_eq!(child.ctors, vec![0x1090]);
        assert_eq!(rtti.ctors_of("Child"), vec![0x1090]);
        assert_eq!(rtti.dtors_of("Child"), vec![0x1040]);

        // Stack-allocated object vcall narrows cleanly to Child::foo (`ExactLocal`).
        let vcalls = rtti.vcalls_in_func(0x10B0);
        assert_eq!(vcalls.len(), 1);
        assert_eq!(vcalls[0].site_rva, 0x10C8);
        assert_eq!(vcalls[0].slot_offset, 8);
        assert_eq!(vcalls[0].confidence, VcallConfidence::ExactLocal);
        assert_eq!(vcalls[0].narrowed_class.as_deref(), Some("Child"));
        assert_eq!(vcalls[0].distinct_target_rvas(), vec![0x1070]);

        // Regex search works via `find_classes` & `find_classes_regex`.
        assert_eq!(rtti.find_classes("^Ch.*d$").len(), 1);
        let re = Regex::new("Parent|Child").unwrap();
        assert_eq!(rtti.find_classes_regex(&re).len(), 2);

        // JSON serde round-trip preserves full equality AND rebuilt query indices.
        let json = rtti.to_json_pretty().expect("serialize RttiIndex");
        let restored = RttiIndex::from_json(&json).expect("deserialize RttiIndex");
        assert_eq!(rtti, restored);
        assert_eq!(restored.vtable_at(0x2028).unwrap().class_name, "Child");
        assert_eq!(restored.vtable_for_col(0x2120).unwrap().vtable_rva, 0x2028);
        assert_eq!(restored.vtables_containing_func(0x1070).len(), 1);
        assert_eq!(restored.vcall_at(0x10C8).unwrap().confidence, VcallConfidence::ExactLocal);
    }

    /// Code, `.rdata` and function table of a hierarchy `Child : Parent` plus an unrelated class
    /// `Other`; tests add their callers from 0x1090 on.
    /// - 0x1000: Parent::Parent (ctor -> 0x2008)
    /// - 0x1020: Child::Child   (ctor -> 0x2028)
    /// - 0x1040: Parent::foo    (slot 0 of Parent)
    /// - 0x1050: Child::foo     (slot 0 of Child)
    /// - 0x1060: Other::foo     (slot 0 of Other)
    /// - 0x1070: Parent::bar    (slot 1 of Parent & Child) — calls `this->foo()` (slot 0)!
    #[allow(clippy::type_complexity)]
    fn parent_child_other_image() -> (Vec<u8>, Vec<u8>, Vec<(u32, u32, u32)>) {
        let mut text = vec![0xCCu8; 0x200];

        // 0x1000: Parent::Parent
        let d_p = (0x2008i32 - 0x1007i32).to_le_bytes();
        text[0x00..0x0E].copy_from_slice(&[
            0x48, 0x8D, 0x05, d_p[0], d_p[1], d_p[2], d_p[3], 0x48, 0x89, 0x01, 0x48, 0x89, 0xC8,
            0xC3,
        ]);

        // 0x1020: Child::Child
        let d_c = (0x2028i32 - 0x1027i32).to_le_bytes();
        text[0x20..0x2E].copy_from_slice(&[
            0x48, 0x8D, 0x05, d_c[0], d_c[1], d_c[2], d_c[3], 0x48, 0x89, 0x01, 0x48, 0x89, 0xC8,
            0xC3,
        ]);

        // 0x1040, 0x1050, 0x1060: leaf methods returning 1, 2, 3
        text[0x40..0x46].copy_from_slice(&[0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3]);
        text[0x50..0x56].copy_from_slice(&[0xB8, 0x02, 0x00, 0x00, 0x00, 0xC3]);
        text[0x60..0x66].copy_from_slice(&[0xB8, 0x03, 0x00, 0x00, 0x00, 0xC3]);

        // 0x1070: Parent::bar(this = rcx) -> `sub rsp, 0x28; mov rax, [rcx]; call [rax]; add rsp, 0x28; ret`
        //   0x1070: 48 83 ec 28 (4B -> 0x1074)
        //   0x1074: 48 8b 01    (3B -> 0x1077)
        //   0x1077: ff 10       (2B -> 0x1079)
        //   0x1079: 48 83 c4 28 c3 (5B -> 0x107E)
        text[0x70..0x7E].copy_from_slice(&[
            0x48, 0x83, 0xEC, 0x28, 0x48, 0x8B, 0x01, 0xFF, 0x10, 0x48, 0x83, 0xC4, 0x28, 0xC3,
        ]);

        let mut rdata = vec![0u8; 0x300];
        let write_u32 = |buf: &mut [u8], rva: u32, v: u32| {
            let o = (rva - 0x2000) as usize;
            buf[o..o + 4].copy_from_slice(&v.to_le_bytes());
        };
        let write_i32 = |buf: &mut [u8], rva: u32, v: i32| {
            let o = (rva - 0x2000) as usize;
            buf[o..o + 4].copy_from_slice(&v.to_le_bytes());
        };
        let write_u64 = |buf: &mut [u8], rva: u32, v: u64| {
            let o = (rva - 0x2000) as usize;
            buf[o..o + 8].copy_from_slice(&v.to_le_bytes());
        };

        // Vtables: Parent (0x2008), Child (0x2028), Other (0x2048)
        write_u64(&mut rdata, 0x2000, IMG_BASE + 0x2100);
        write_u64(&mut rdata, 0x2008, IMG_BASE + 0x1040);
        write_u64(&mut rdata, 0x2010, IMG_BASE + 0x1070);

        write_u64(&mut rdata, 0x2020, IMG_BASE + 0x2120);
        write_u64(&mut rdata, 0x2028, IMG_BASE + 0x1050);
        write_u64(&mut rdata, 0x2030, IMG_BASE + 0x1070);

        write_u64(&mut rdata, 0x2040, IMG_BASE + 0x2140);
        write_u64(&mut rdata, 0x2048, IMG_BASE + 0x1060);

        // TypeDescriptors: Parent (0x2080), Child (0x20A0), Other (0x20C0)
        for (off, name) in [
            (0x80usize, b".?AVParent@@\0".as_slice()),
            (0xA0usize, b".?AVChild@@\0".as_slice()),
            (0xC0usize, b".?AVOther@@\0".as_slice()),
        ] {
            rdata[off + 16..off + 16 + name.len()].copy_from_slice(name);
        }

        // COLs: Parent 0x2100, Child 0x2120, Other 0x2140
        for (col, td, chd) in [
            (0x2100u32, 0x2080u32, 0x2160u32),
            (0x2120, 0x20A0, 0x2170),
            (0x2140, 0x20C0, 0x2180),
        ] {
            write_u32(&mut rdata, col, 1);
            write_u32(&mut rdata, col + 12, td);
            write_u32(&mut rdata, col + 16, chd);
            write_u32(&mut rdata, col + 20, col);
        }

        // CHDs + BCAs
        write_u32(&mut rdata, 0x2168, 1);
        write_u32(&mut rdata, 0x216C, 0x2190);
        write_u32(&mut rdata, 0x2190, 0x21C0);

        write_u32(&mut rdata, 0x2178, 2);
        write_u32(&mut rdata, 0x217C, 0x21A0);
        write_u32(&mut rdata, 0x21A0, 0x21E0);
        write_u32(&mut rdata, 0x21A4, 0x21C0);

        write_u32(&mut rdata, 0x2188, 1);
        write_u32(&mut rdata, 0x218C, 0x21B0);
        write_u32(&mut rdata, 0x21B0, 0x2200);

        // BCDs: Parent (0x21C0), Child (0x21E0), Other (0x2200)
        for (bcd, td, contained, chd) in [
            (0x21C0u32, 0x2080u32, 0u32, 0x2160u32),
            (0x21E0, 0x20A0, 1, 0x2170),
            (0x2200, 0x20C0, 0, 0x2180),
        ] {
            write_u32(&mut rdata, bcd, td);
            write_u32(&mut rdata, bcd + 4, contained);
            write_i32(&mut rdata, bcd + 8, 0);
            write_i32(&mut rdata, bcd + 12, -1);
            write_i32(&mut rdata, bcd + 16, 0);
            write_u32(&mut rdata, bcd + 20, BCD_HASPCHD);
            write_u32(&mut rdata, bcd + 24, chd);
        }

        let pdata = vec![
            (0x1000, 0x100E, 0x4000),
            (0x1020, 0x102E, 0x4000),
            (0x1040, 0x1046, 0x4000),
            (0x1050, 0x1056, 0x4000),
            (0x1060, 0x1066, 0x4000),
            (0x1070, 0x107E, 0x4000),
        ];
        (text, rdata, pdata)
    }

    #[test]
    fn synthetic_branch_join_and_method_this_narrowing() {
        // 0x1090: `if (edx == 0) rax = Parent::Parent(rcx); else rax = Child::Child(rcx); call [vptr]`
        let (mut text, rdata, mut pdata) = parent_child_other_image();
        pdata.push((0x1090, 0x10B1, 0x4000));

        // 0x1090: branch_join(rcx=buf, edx=flag):
        //   0x1090: sub rsp, 0x28         (4B -> 0x1094)
        //   0x1094: test edx, edx         (2B -> 0x1096)
        //   0x1096: jz +7 (-> 0x109F)     (2B -> 0x1098)
        //   0x1098: call 0x1000 (Parent)  (5B -> 0x109D)
        //   0x109D: jmp +5 (-> 0x10A4)    (2B -> 0x109F)
        //   0x109F: call 0x1020 (Child)   (5B -> 0x10A4)
        //   0x10A4: mov rcx, rax          (3B -> 0x10A7)
        //   0x10A7: mov rax, [rax]        (3B -> 0x10AA)
        //   0x10AA: call qword ptr [rax]  (2B -> 0x10AC)
        //   0x10AC: add rsp, 0x28; ret    (5B -> 0x10B1)
        let call_p = (0x1000i32 - 0x109Di32).to_le_bytes();
        let call_c = (0x1020i32 - 0x10A4i32).to_le_bytes();
        text[0x90..0xB1].copy_from_slice(&[
            0x48, 0x83, 0xEC, 0x28, // sub rsp, 0x28
            0x85, 0xD2, // test edx, edx
            0x74, 0x07, // jz 0x109F
            0xE8, call_p[0], call_p[1], call_p[2], call_p[3], // call Parent::Parent
            0xEB, 0x05, // jmp 0x10A4
            0xE8, call_c[0], call_c[1], call_c[2], call_c[3], // call Child::Child
            0x48, 0x89, 0xC1, // mov rcx, rax
            0x48, 0x8B, 0x00, // mov rax, [rax]
            0xFF, 0x10, // call [rax]
            0x48, 0x83, 0xC4, 0x28, 0xC3, // add rsp, 0x28; ret
        ]);

        let xdata = [0x01u8, 0x00, 0x00, 0x00];
        let pe = build_synthetic_pe(&text, &rdata, &pdata, &xdata);
        let cg = CallGraph::build(&pe);
        let rtti = RttiIndex::scan(&pe, &cg);

        // 1. `Parent::bar` calling `this->foo()` narrows to `{Parent, Child}`, excluding `Other`!
        let this_vc = rtti.vcall_at(0x1077).expect("Parent::bar vcall");
        assert_eq!(this_vc.confidence, VcallConfidence::HierarchyNarrowed);
        assert_eq!(this_vc.narrowed_class.as_deref(), Some("Parent"));
        assert_eq!(this_vc.distinct_target_rvas(), vec![0x1040, 0x1050]);

        // 2. Converging if/else branch produces `HierarchyNarrowed` with BOTH `Parent::foo` and
        //    `Child::foo` (NOT false `ExactLocal` and NOT including unrelated `Other::foo`)!
        let join_vc = rtti.vcall_at(0x10AA).expect("branch_join vcall");
        assert_eq!(join_vc.confidence, VcallConfidence::HierarchyNarrowed);
        assert_eq!(join_vc.distinct_target_rvas(), vec![0x1040, 0x1050]);
    }

    /// `call`/`jmp` with a rel32 operand placed at `at`.
    fn rel32(opcode: u8, at: u32, target: u32) -> [u8; 5] {
        let d = (target as i32 - (at as i32 + 5)).to_le_bytes();
        [opcode, d[0], d[1], d[2], d[3]]
    }

    #[test]
    fn vcalls_follow_the_called_object_not_other_objects_in_the_function() {
        let (mut text, rdata, mut pdata) = parent_child_other_image();
        let mut add = |at: u32, code: &[&[u8]]| {
            let code = code.concat();
            let start = (at - 0x1000) as usize;
            text[start..start + code.len()].copy_from_slice(&code);
            pdata.push((at, at + code.len() as u32, 0x4000));
        };

        // `Child local; param->foo();` says nothing about `param`.
        add(0x1090, &[
            &[0x53, 0x48, 0x83, 0xEC, 0x30], // push rbx; sub rsp, 0x30
            &[0x48, 0x89, 0xCB],             // mov rbx, rcx
            &[0x48, 0x8D, 0x4C, 0x24, 0x20], // lea rcx, [rsp+0x20]
            &rel32(0xE8, 0x109D, 0x1020),    // call Child::Child
            &[0x48, 0x89, 0xD9],             // mov rcx, rbx
            &[0x48, 0x8B, 0x01, 0xFF, 0x10], // mov rax, [rcx]; call [rax]
            &[0x48, 0x83, 0xC4, 0x30, 0x5B, 0xC3], // add rsp, 0x30; pop rbx; ret
        ]);

        // `Child* p = alloc(); if (p) new (p) Child; p->foo();` with `p` kept on the stack. The
        // null path must not hide the type.
        add(0x10C0, &[
            &[0x48, 0x83, 0xEC, 0x38],                   // sub rsp, 0x38
            &rel32(0xE8, 0x10C4, 0x1060),                // call (unknown allocator)
            &[0x48, 0x89, 0x44, 0x24, 0x20],             // mov [rsp+0x20], rax
            &[0x48, 0x83, 0x7C, 0x24, 0x20, 0x00],       // cmp qword ptr [rsp+0x20], 0
            &[0x74, 0x0A],                               // je +10
            &[0x48, 0x8B, 0x4C, 0x24, 0x20],             // mov rcx, [rsp+0x20]
            &rel32(0xE8, 0x10DB, 0x1020),                // call Child::Child
            &[0x48, 0x8B, 0x4C, 0x24, 0x20],             // mov rcx, [rsp+0x20]
            &[0x48, 0x8B, 0x01, 0xFF, 0x10],             // mov rax, [rcx]; call [rax]
            &[0x48, 0x83, 0xC4, 0x38, 0xC3],             // add rsp, 0x38; ret
        ]);

        // `instance()`: `if (!g) g = new Child; return g;` with `g` at 0x4100.
        let g = |next: u32| (0x4100 - next as i32).to_le_bytes();
        add(0x1100, &[
            &[0x48, 0x83, 0xEC, 0x28],       // sub rsp, 0x28
            &[0x48, 0x8B, 0x05], &g(0x110B), // mov rax, [rip+g]
            &[0x48, 0x85, 0xC0, 0x75, 0x14], // test rax, rax; jne +20
            &rel32(0xE8, 0x1110, 0x1060),    // call (unknown allocator)
            &[0x48, 0x89, 0xC1],             // mov rcx, rax
            &rel32(0xE8, 0x1118, 0x1020),    // call Child::Child
            &[0x48, 0x89, 0x05], &g(0x1124), // mov [rip+g], rax
            &[0x48, 0x83, 0xC4, 0x28, 0xC3], // add rsp, 0x28; ret
        ]);
        // `instance()->foo()`
        add(0x1140, &[
            &[0x48, 0x83, 0xEC, 0x28],       // sub rsp, 0x28
            &rel32(0xE8, 0x1144, 0x1100),    // call instance
            &[0x48, 0x89, 0xC1],             // mov rcx, rax
            &[0x48, 0x8B, 0x00, 0xFF, 0x10], // mov rax, [rax]; call [rax]
            &[0x48, 0x83, 0xC4, 0x28, 0xC3], // add rsp, 0x28; ret
        ]);

        // `Holder h; h.p = new Child; other(...); h.p->foo();`. When `other` receives `&h`, it may
        // replace `h.p`, although `p` is not the first field.
        let mut holder = |at: u32, argument: &[u8]| {
            let call = at + 22 + argument.len() as u32;
            add(at, &[
                &[0x48, 0x83, 0xEC, 0x38],       // sub rsp, 0x38
                &rel32(0xE8, at + 4, 0x1060),    // call (unknown allocator)
                &[0x48, 0x89, 0xC1],             // mov rcx, rax
                &rel32(0xE8, at + 12, 0x1020),   // call Child::Child
                &[0x48, 0x89, 0x44, 0x24, 0x28], // mov [rsp+0x28], rax
                argument,
                &rel32(0xE8, call, 0x1060),      // call (unknown function)
                &[0x48, 0x8B, 0x4C, 0x24, 0x28], // mov rcx, [rsp+0x28]
                &[0x48, 0x8B, 0x01, 0xFF, 0x10], // mov rax, [rcx]; call [rax]
                &[0x48, 0x83, 0xC4, 0x38, 0xC3], // add rsp, 0x38; ret
            ]);
        };
        holder(0x1180, &[0x48, 0x8D, 0x4C, 0x24, 0x20]); // lea rcx, [rsp+0x20]
        holder(0x11C0, &[0x33, 0xC9]); // xor ecx, ecx

        let pe = build_synthetic_pe(&text, &rdata, &pdata, &[0x01, 0x00, 0x00, 0x00]);
        let cg = CallGraph::build(&pe);
        let rtti = RttiIndex::scan(&pe, &cg);
        let resolved = |func: u32| {
            let sites = rtti.vcalls_in_func(func);
            assert_eq!(sites.len(), 1, "virtual calls in 0x{func:x}");
            (sites[0].confidence, sites[0].distinct_target_rvas())
        };

        let all = vec![0x1040, 0x1050, 0x1060];
        assert_eq!(resolved(0x1090), (VcallConfidence::SlotWide, all.clone()));
        assert_eq!(resolved(0x1180), (VcallConfidence::SlotWide, all));
        assert_eq!(resolved(0x11C0), (VcallConfidence::ExactLocal, vec![0x1050]));
        assert_eq!(resolved(0x10C0), (VcallConfidence::ExactLocal, vec![0x1050]));
        assert_eq!(resolved(0x1140), (VcallConfidence::HierarchyNarrowed, vec![0x1050]));
    }

    #[test]
    fn only_functions_that_never_return_can_be_pure_stubs() {
        let (mut text, rdata, mut pdata) = parent_child_other_image();
        // Like the CRT's `_purecall`: call a handler, then abort.
        text[0x90..0x94].copy_from_slice(&[0x48, 0x83, 0xEC, 0x28]);
        text[0x94..0x99].copy_from_slice(&rel32(0xE8, 0x1094, 0x1060));
        text[0x99..0x9E].copy_from_slice(&rel32(0xE8, 0x1099, 0x1060));
        pdata.push((0x1090, 0x109F, 0x4000));
        // A method that only forwards to another one.
        text[0xA0..0xA5].copy_from_slice(&rel32(0xE9, 0x10A0, 0x1060));
        pdata.push((0x10A0, 0x10A5, 0x4000));

        let pe = build_synthetic_pe(&text, &rdata, &pdata, &[0x01, 0x00, 0x00, 0x00]);
        let cg = CallGraph::build(&pe);
        assert!(!thunk::can_return(&pe, &cg, 0x1090));
        assert!(thunk::can_return(&pe, &cg, 0x1040));
        assert!(thunk::can_return(&pe, &cg, 0x10A0));
    }

    #[test]
    fn destructors_are_recognized_without_a_vtable_store() {
        let (mut text, mut rdata, mut pdata) = parent_child_other_image();
        // Child's deleting destructor, whose vtable store was optimized away.
        let dtor = [
            &[0x53, 0x48, 0x83, 0xEC, 0x20][..], // push rbx; sub rsp, 0x20
            &[0x48, 0x8B, 0xD9],                 // mov rbx, rcx
            &[0xF6, 0xC2, 0x01, 0x74, 0x0A],     // test dl, 1; je +10
            &[0xBA, 0x08, 0x00, 0x00, 0x00],     // mov edx, 8
            &rel32(0xE8, 0x10A2, 0x1060),        // call operator delete
            &[0x48, 0x8B, 0xC3],                 // mov rax, rbx
            &[0x48, 0x83, 0xC4, 0x20, 0x5B, 0xC3], // add rsp, 0x20; pop rbx; ret
        ]
        .concat();
        text[0x90..0x90 + dtor.len()].copy_from_slice(&dtor);
        pdata.push((0x1090, 0x1090 + dtor.len() as u32, 0x4000));
        // `Parent* Parent::clone()` installs a vtable too, but in a new object.
        let vtable = (0x2008i32 - 0x10D0).to_le_bytes();
        let clone = [
            &[0x48, 0x83, 0xEC, 0x28][..], // sub rsp, 0x28
            &rel32(0xE8, 0x10C4, 0x1060),  // call operator new
            &[0x48, 0x8D, 0x0D],           // lea rcx, [rip+vtable]
            &vtable,
            &[0x48, 0x89, 0x08],             // mov [rax], rcx
            &[0x48, 0x83, 0xC4, 0x28, 0xC3], // add rsp, 0x28; ret
        ]
        .concat();
        text[0xC0..0xC0 + clone.len()].copy_from_slice(&clone);
        pdata.push((0x10C0, 0x10C0 + clone.len() as u32, 0x4000));
        rdata[0x30..0x38].copy_from_slice(&(IMG_BASE + 0x1090).to_le_bytes());
        rdata[0x10..0x18].copy_from_slice(&(IMG_BASE + 0x10C0).to_le_bytes());

        let pe = build_synthetic_pe(&text, &rdata, &pdata, &[0x01, 0x00, 0x00, 0x00]);
        let rtti = RttiIndex::scan(&pe, &CallGraph::build(&pe));
        assert_eq!(rtti.dtors_of("Child"), vec![0x1090]);
        assert!(rtti.dtors_of("Parent").is_empty());
        assert_eq!(rtti.ctors_of("Parent"), vec![0x1000, 0x10C0]);
    }

    #[test]
    fn virtual_bases_match_every_vtable_they_may_own() {
        let base = |name: &str, mdisp: i32, pdisp: i32| BaseClassInfo {
            mangled_name: name.to_string(),
            demangled_name: name.to_string(),
            type_descriptor_rva: 0,
            num_contained_bases: 0,
            pmd: Pmd { mdisp, pdisp, vdisp: 0 },
            attributes: 0,
            hierarchy_rva: None,
        };
        let class = |name: &str, bases: Vec<BaseClassInfo>, offsets: &[u32]| ClassInfo {
            mangled_name: name.to_string(),
            demangled_name: name.to_string(),
            type_descriptor_rva: 0,
            hierarchy_rva: 0,
            attributes: 0,
            bases,
            direct_bases: Vec::new(),
            derived_classes: Vec::new(),
            vtables: offsets
                .iter()
                .map(|&offset| VtableInfo {
                    class_name: name.to_string(),
                    mangled_class_name: name.to_string(),
                    vtable_rva: offset,
                    col_rva: 0,
                    subobject_offset: offset,
                    cd_offset: 0,
                    is_primary: offset == 0,
                    base_subobject: None,
                    slots: Vec::new(),
                })
                .collect(),
            ctors: Vec::new(),
            dtors: Vec::new(),
        };
        let fixed = class("Fixed", vec![base("Fixed", 0, -1)], &[0]);
        let shared = class("Virtual", vec![base("Virtual", 0, -1)], &[0]);
        // `Fixed` always sits at 16; `Virtual` owns the vtable at 40 or 56.
        let bases = vec![base("D", 0, -1), base("Fixed", 16, -1), base("Virtual", 0, 8)];
        let derived = class("D", bases, &[0, 16, 40, 56]);

        let offsets = |root: &ClassInfo, offset: u32| -> Vec<u32> {
            vcall::corresponding_vtables(&derived, root, offset)
                .map(|(_, vt)| vt.subobject_offset)
                .collect()
        };
        assert_eq!(offsets(&fixed, 0), vec![16]);
        assert_eq!(offsets(&shared, 0), vec![40, 56]);
        assert_eq!(offsets(&derived, 56), vec![56]);
    }

    #[test]
    fn bounded_slot_wide_truncation_on_demand_expansion_and_scan_without_vcalls() {
        // Construct a synthetic PE with 3 classes sharing slot 0 + an opaque SlotWide caller.
        // Scan with `max_inline_candidates = 2` to exercise truncation, on-demand expansion,
        // `vcall_matches_target`, and `scan_without_vcalls`.
        let mut text = vec![0xCCu8; 0x100];
        // Three distinct slot-0 methods at 0x1000, 0x1010, 0x1020.
        for (i, off) in [0x00usize, 0x10, 0x20].into_iter().enumerate() {
            text[off..off + 6].copy_from_slice(&[0xB8, (i as u8) + 1, 0x00, 0x00, 0x00, 0xC3]);
        }
        // Opaque SlotWide caller at 0x1040: `mov rax, [rcx]; call [rax]; ret`
        text[0x40..0x46].copy_from_slice(&[0x48, 0x8B, 0x01, 0xFF, 0x10, 0xC3]);

        let mut rdata = vec![0u8; 0x300];
        let write_u32 = |buf: &mut [u8], rva: u32, v: u32| {
            let o = (rva - 0x2000) as usize;
            buf[o..o + 4].copy_from_slice(&v.to_le_bytes());
        };
        let write_i32 = |buf: &mut [u8], rva: u32, v: i32| {
            let o = (rva - 0x2000) as usize;
            buf[o..o + 4].copy_from_slice(&v.to_le_bytes());
        };
        let write_u64 = |buf: &mut [u8], rva: u32, v: u64| {
            let o = (rva - 0x2000) as usize;
            buf[o..o + 8].copy_from_slice(&v.to_le_bytes());
        };

        for (i, (name, fn_rva)) in [
            (b".?AVAlpha@@\0".as_slice(), 0x1000u32),
            (b".?AVBeta@@\0".as_slice(), 0x1010u32),
            (b".?AVGamma@@\0".as_slice(), 0x1020u32),
        ]
        .into_iter()
        .enumerate()
        {
            let i_u32 = i as u32;
            let vt_ptr = 0x2000 + i_u32 * 0x18;
            let td = 0x2060 + i_u32 * 0x30;
            let col = 0x2100 + i_u32 * 0x20;
            let chd = 0x2180 + i_u32 * 0x18;
            let bca = 0x21E0 + i_u32 * 0x10;
            let bcd = 0x2220 + i_u32 * 0x20;

            write_u64(&mut rdata, vt_ptr, IMG_BASE + u64::from(col));
            write_u64(&mut rdata, vt_ptr + 8, IMG_BASE + u64::from(fn_rva));
            let td_off = (td - 0x2000) as usize;
            rdata[td_off + 16..td_off + 16 + name.len()].copy_from_slice(name);
            write_u32(&mut rdata, col, 1);
            write_u32(&mut rdata, col + 12, td);
            write_u32(&mut rdata, col + 16, chd);
            write_u32(&mut rdata, col + 20, col);
            write_u32(&mut rdata, chd + 8, 1);
            write_u32(&mut rdata, chd + 12, bca);
            write_u32(&mut rdata, bca, bcd);
            write_u32(&mut rdata, bcd, td);
            write_i32(&mut rdata, bcd + 12, -1);
            write_u32(&mut rdata, bcd + 20, BCD_HASPCHD);
            write_u32(&mut rdata, bcd + 24, chd);
        }

        let xdata = [0x01u8, 0x00, 0x00, 0x00];
        let pdata = [
            (0x1000, 0x1006, 0x4000),
            (0x1010, 0x1016, 0x4000),
            (0x1020, 0x1026, 0x4000),
            (0x1040, 0x1046, 0x4000),
        ];

        let pe = build_synthetic_pe(&text, &rdata, &pdata, &xdata);
        let cg = CallGraph::build(&pe);

        // 1. `scan_without_vcalls` recovers all 3 classes/vtables while skipping vcall resolution.
        let rtti_no_vc = RttiIndex::scan_without_vcalls(&pe, &cg);
        assert_eq!(rtti_no_vc.classes.len(), 3);
        assert_eq!(rtti_no_vc.vtables.len(), 3);
        assert!(rtti_no_vc.vcall_resolutions.is_empty());
        assert!(!rtti_no_vc.vcalls_analyzed);
        assert!(!rtti_no_vc.summary().vcalls_analyzed);

        // 2. Bounded scan (`max_inline_candidates = 2`) truncates the 3-candidate SlotWide site
        //    without allocating inline clones, while preserving exact count and O(1) lookup.
        let rtti_capped = RttiIndex::scan_with_options(
            &pe,
            &cg,
            RttiScanOptions {
                resolve_vcalls: true,
                max_inline_candidates: 2,
            },
        );
        let sum_capped = rtti_capped.summary();
        assert!(rtti_capped.vcalls_analyzed);
        assert!(sum_capped.vcalls_analyzed);
        assert_eq!(sum_capped.vcall_count, 1);
        assert_eq!(sum_capped.resolved_vcall_count, 1);
        assert_eq!(sum_capped.multi_target_vcall_count, 1);
        assert_eq!(sum_capped.unique_target_vcall_count, 0);
        assert_eq!(sum_capped.unresolved_empty_vcall_count, 0);
        let vc = rtti_capped.vcall_at(0x1043).expect("SlotWide vcall");
        assert_eq!(vc.confidence, VcallConfidence::SlotWide);
        assert!(vc.candidates_truncated);
        assert!(vc.candidates.is_empty(), "wide SlotWide should omit inline clones");
        assert_eq!(vc.total_candidate_count, 3);
        assert_eq!(vc.candidate_count(), 3);
        assert!(rtti_capped.vcall_matches_target(vc, 0x1000));
        assert!(rtti_capped.vcall_matches_target(vc, 0x1010));
        assert!(rtti_capped.vcall_matches_target(vc, 0x1020));
        assert!(!rtti_capped.vcall_matches_target(vc, 0x1040));

        // An explicit memory cap stops the scan itself, not only the stages around it.
        let guard = |spec| MemoryGuard::from_spec(spec, None);
        let tiny = guard(pe64::MemoryLimitSpec::Bytes(1));
        let options = RttiScanOptions::default();
        assert!(RttiIndex::scan_checked(&pe, &cg, options, Some(&tiny)).is_err());
        let unlimited = guard(pe64::MemoryLimitSpec::Unlimited);
        let checked = RttiIndex::scan_checked(&pe, &cg, options, Some(&unlimited)).unwrap();
        assert_eq!(checked, RttiIndex::scan(&pe, &cg));

        // 3. On-demand expansion returns all 3 sorted candidates matching uncapped scan.
        let expanded = rtti_capped.vcall_candidates(vc);
        assert_eq!(expanded.len(), 3);
        assert_eq!(expanded[0].class_name, "Alpha");
        assert_eq!(expanded[1].class_name, "Beta");
        assert_eq!(expanded[2].class_name, "Gamma");

        // 4. Stress-check `resolve_vcalls` directly with 2,000 synthetic classes: must stay
        //    compact (0 inline SlotWide clones) and report exact count 2,000.
        let synthetic_classes: Vec<ClassInfo> = (0..2000u32)
            .map(|i| {
                let name = format!("StressClass{i:04}");
                let mangled = format!(".?AV{name}@@");
                let vt_rva = 0x2000 + i * 0x10;
                ClassInfo {
                    mangled_name: mangled.clone(),
                    demangled_name: name.clone(),
                    type_descriptor_rva: vt_rva,
                    hierarchy_rva: 0,
                    attributes: 0,
                    bases: Vec::new(),
                    direct_bases: Vec::new(),
                    derived_classes: Vec::new(),
                    vtables: vec![VtableInfo {
                        class_name: name,
                        mangled_class_name: mangled,
                        vtable_rva: vt_rva,
                        col_rva: vt_rva,
                        subobject_offset: 0,
                        cd_offset: 0,
                        is_primary: true,
                        base_subobject: None,
                        slots: vec![VtableSlot {
                            index: 0,
                            byte_offset: 0,
                            func_rva: 0x1100 + i * 4,
                            is_pure_stub: false,
                            adjustor_delta: None,
                            resolved_target_rva: 0x1100 + i * 4,
                        }],
                    }],
                    ctors: Vec::new(),
                    dtors: Vec::new(),
                }
            })
            .collect();
        let stress_vcalls = resolve_vcalls(&pe, &cg, &synthetic_classes);
        assert_eq!(stress_vcalls.len(), 1);
        assert!(stress_vcalls[0].candidates_truncated);
        assert!(stress_vcalls[0].candidates.is_empty());
        assert_eq!(stress_vcalls[0].total_candidate_count, 2000);
    }

    #[test]
    fn multi_root_hierarchy_truncation_and_pure_stub_exclusion() {
        let mk_cls = |name: &str, base: Option<&str>, vt_rva: u32, fn_rva: u32, is_pure: bool| {
            let mangled = format!(".?AV{name}@@");
            let mut bases = vec![BaseClassInfo {
                mangled_name: mangled.clone(),
                demangled_name: name.to_string(),
                type_descriptor_rva: vt_rva,
                num_contained_bases: u32::from(base.is_some()),
                pmd: Pmd { mdisp: 0, pdisp: -1, vdisp: 0 },
                attributes: 0,
                hierarchy_rva: Some(vt_rva),
            }];
            let mut direct_bases = Vec::new();
            if let Some(b) = base {
                bases.push(BaseClassInfo {
                    mangled_name: format!(".?AV{b}@@"),
                    demangled_name: b.to_string(),
                    type_descriptor_rva: 0,
                    num_contained_bases: 0,
                    pmd: Pmd { mdisp: 0, pdisp: -1, vdisp: 0 },
                    attributes: 0,
                    hierarchy_rva: None,
                });
                direct_bases.push(b.to_string());
            }
            ClassInfo {
                mangled_name: mangled.clone(),
                demangled_name: name.to_string(),
                type_descriptor_rva: vt_rva,
                hierarchy_rva: vt_rva,
                attributes: 0,
                bases,
                direct_bases,
                derived_classes: Vec::new(),
                vtables: vec![VtableInfo {
                    class_name: name.to_string(),
                    mangled_class_name: mangled,
                    vtable_rva: vt_rva,
                    col_rva: vt_rva,
                    subobject_offset: 0,
                    cd_offset: 0,
                    is_primary: true,
                    base_subobject: None,
                    slots: vec![VtableSlot {
                        index: 0,
                        byte_offset: 0,
                        func_rva: fn_rva,
                        is_pure_stub: is_pure,
                        adjustor_delta: None,
                        resolved_target_rva: fn_rva,
                    }],
                }],
                ctors: Vec::new(),
                dtors: Vec::new(),
            }
        };

        let mut classes = vec![
            mk_cls("RootA", None, 0x2000, 0x1000, false),
            mk_cls("DerA0", Some("RootA"), 0x2010, 0x1010, false),
            mk_cls("DerA1", Some("RootA"), 0x2020, 0x1020, false),
            mk_cls("RootB", None, 0x2030, 0x1030, false),
            mk_cls("DerB0", Some("RootB"), 0x2040, 0x1040, false),
            mk_cls("TrapCls", None, 0x2050, 0x1050, true),
        ];
        // Give `DerA1` a secondary MI vtable at subobject_offset +0x8 for an unrelated base `Other`
        // whose slot 0 points to `0x1099`. Calling through `RootA` (+0x0) must NEVER include `0x1099`.
        classes[2].vtables.push(VtableInfo {
            class_name: "DerA1".to_string(),
            mangled_class_name: ".?AVDerA1@@".to_string(),
            vtable_rva: 0x2028,
            col_rva: 0x2028,
            subobject_offset: 8,
            cd_offset: 0,
            is_primary: false,
            base_subobject: Some("Other".to_string()),
            slots: vec![VtableSlot {
                index: 0,
                byte_offset: 0,
                func_rva: 0x1099,
                is_pure_stub: false,
                adjustor_delta: None,
                resolved_target_rva: 0x1099,
            }],
        });
        let vtables: Vec<VtableInfo> = classes.iter().flat_map(|c| c.vtables.clone()).collect();
        let multi_vc = VcallResolution {
            caller_rva: 0x1500,
            site_rva: 0x1508,
            slot_offset: 0,
            slot_index: 0,
            base_reg: Some("rax".to_string()),
            is_tail: false,
            confidence: VcallConfidence::HierarchyNarrowed,
            narrowed_class: None,
            narrowed_classes: vec!["RootA".to_string(), "RootB".to_string()],
            narrowed_roots: vec![
                NarrowedRoot {
                    class_name: "RootA".to_string(),
                    subobject_offset: Some(0),
                },
                NarrowedRoot {
                    class_name: "RootB".to_string(),
                    subobject_offset: Some(0),
                },
            ],
            candidates: Vec::new(),
            total_candidate_count: 5,
            candidates_truncated: true,
        };
        let slot_wide_vc = VcallResolution {
            caller_rva: 0x1600,
            site_rva: 0x1608,
            slot_offset: 0,
            slot_index: 0,
            base_reg: Some("rax".to_string()),
            is_tail: false,
            confidence: VcallConfidence::SlotWide,
            narrowed_class: None,
            narrowed_classes: Vec::new(),
            narrowed_roots: Vec::new(),
            candidates: Vec::new(),
            total_candidate_count: 6,
            candidates_truncated: true,
        };
        let json = serde_json::to_string(&serde_json::json!({
            "classes": classes,
            "vtables": vtables,
            "vcall_resolutions": [multi_vc, slot_wide_vc],
            "vcalls_analyzed": true,
        }))
        .unwrap();
        let idx = RttiIndex::from_json(&json).unwrap();

        let vc_m = idx.vcall_at(0x1508).unwrap();
        let expanded = idx.vcall_candidates(vc_m);
        assert_eq!(expanded.len(), 5);
        assert!(idx.vcall_matches_target(vc_m, 0x1020));
        assert!(idx.vcall_matches_target(vc_m, 0x1040));
        assert_eq!(idx.vcall_matching_classes(vc_m, 0x1020), vec!["DerA1"]);
        assert!(!idx.vcall_matches_target(vc_m, 0x1050));
        // Secondary vtable method `0x1099` on `DerA1` (+0x8) MUST be excluded!
        assert!(!idx.vcall_matches_target(vc_m, 0x1099));
        assert!(idx.vcall_matching_classes(vc_m, 0x1099).is_empty());
        assert!(!expanded.iter().any(|c| c.resolved_target_rva == 0x1099));

        let vc_s = idx.vcall_at(0x1608).unwrap();
        assert!(idx.vcall_matches_target(vc_s, 0x1020));
        assert!(!idx.vcall_matches_target(vc_s, 0x1050));
        assert!(idx.vcall_matching_classes(vc_s, 0x1050).is_empty());
        assert!(!idx
            .vcall_candidates(vc_s)
            .iter()
            .any(|c| c.resolved_target_rva == 0x1050));
    }
}
