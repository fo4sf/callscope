//! Static Win64 call-graph, control-flow, indirect-call, RIP-relative cross-reference,
//! global pointer-table, and ICF duplicate-clustering engine built on [`pe64`] and [`iced_x86`].

pub mod decode;
pub mod icf;

use std::collections::{HashMap, HashSet, VecDeque};
use std::collections::hash_map::RandomState;

use hashbrown::HashMap as FastMap;
use pe64::{AddrRange, Pe64, StringLiteral};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};

pub use decode::mask_chunk_rip_bytes;
pub use icf::mask_rip_bytes;

/// Maximum byte size of trivial stubs ignored during ICF duplicate clustering
/// (functions with `size_bytes <= 3`, such as `ret` or `xor eax, eax; ret`, are excluded).
pub const TRIVIAL_ICF_MAX_BYTES: usize = 3;

type U32Map<V> = FastMap<u32, V, RandomState>;

#[inline]
fn new_u32_map<V>(cap: usize) -> U32Map<V> {
    FastMap::with_capacity_and_hasher(cap, RandomState::new())
}

/// Classification of a resolved direct, tail, or import call edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum CallKind {
    /// Direct `call rel32` to a function (or unwrapped through a transparent `jmp rel32` thunk).
    DirectCall,
    /// Inter-function tail call (`jmp rel32`/`jmp rel8` exiting the owning function's chunks to another function entry).
    TailCall,
    /// Indirect `call qword ptr [rip+disp32]` through a known IAT slot,
    /// or a direct `call rel32` unwrapped through an IAT `jmp [rip+disp32]` thunk.
    ImportCall,
    /// Indirect `jmp qword ptr [rip+disp32]` through a known IAT slot,
    /// or a tail `jmp rel32` unwrapped through an IAT `jmp [rip+disp32]` thunk.
    ImportTail,
}

/// Summary of a resolved PE import target attached to an import edge or thunk.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ResolvedImport {
    pub iat_rva: u32,
    pub dll: String,
    pub name: Option<String>,
    pub ordinal: Option<u16>,
}

impl ResolvedImport {
    /// Human-readable `"DLL!Name"` or `"DLL!#Ordinal"` label.
    pub fn display_name(&self) -> String {
        match (&self.name, self.ordinal) {
            (Some(n), _) => format!("{}!{}", self.dll, n),
            (None, Some(ord)) => format!("{}!#{}", self.dll, ord),
            (None, None) => format!("{}!?", self.dll),
        }
    }
}

/// Thunk target classification for a [`GraphFunction`] with `is_thunk == true`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ThunkTarget {
    /// Transparent `jmp rel32`/`jmp rel8` thunk unwrapped to its final function RVA.
    Function(u32),
    /// IAT `jmp qword ptr [rip+disp32]` import thunk (directly or via transparent JMP chain).
    Import(ResolvedImport),
    /// MSVC multiple-inheritance `this`-adjustor thunk (`add/sub/lea rcx, disp; jmp target`).
    ThisAdjustor { target_rva: u32, displacement: i64 },
}

/// Discovery source of a [`GraphFunction`].
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum FunctionProvenance {
    /// Entry listed in PE `.pdata` (`RUNTIME_FUNCTION`).
    #[default]
    Pdata,
    /// Non-forwarder PE export.
    Export,
    /// PE optional-header entry point (`AddressOfEntryPoint`).
    EntryPoint,
    /// Exception handler referenced from `.xdata`.
    EhHandler,
    /// `GuardCFFunctionTable` (`GFIDS`) entry from Load Config.
    Gfids,
    /// Leaf referenced by a direct call/jump, `lea`, or `DIR64` data pointer (or transitively from one).
    ReferencedLeaf,
    /// Unreferenced function found by scanning uncovered executable-section gaps.
    UnreferencedGap,
}

impl FunctionProvenance {
    /// Stable lowercase provenance tag used in CLI output and SQLite caches.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pdata => "pdata",
            Self::Export => "export",
            Self::EntryPoint => "entry_point",
            Self::EhHandler => "eh_handler",
            Self::Gfids => "gfids",
            Self::ReferencedLeaf => "referenced_leaf",
            Self::UnreferencedGap => "unreferenced_gap",
        }
    }
}

/// A function node in [`CallGraph`], representing either a `.pdata` function (including all
/// chained cold/split chunks from `UNW_FLAG_CHAININFO`) or an inferred non-`.pdata` leaf function.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphFunction {
    /// Primary entry RVA of the function.
    pub primary_rva: u32,
    /// All RVA ranges belonging to this function (`chunks[0]` is primary; `chunks[1..]` are cold chunks).
    pub chunks: Vec<AddrRange>,
    /// True if this function had no `.pdata` entry and was discovered via call/export/pointer analysis.
    pub is_leaf_inferred: bool,
    /// Discovery source for this function entry.
    #[serde(default)]
    pub provenance: FunctionProvenance,
    /// True if this function is a transparent JMP thunk, IAT thunk, or `this`-adjustor thunk.
    pub is_thunk: bool,
    /// Target metadata when `is_thunk` is true.
    pub thunk_target: Option<ThunkTarget>,
    /// Total byte length across all chunks of this function.
    pub size_bytes: u32,
    /// Total decoded x86-64 instructions across all chunks of this function.
    pub insn_count: u32,
    /// True if this function has one or more non-contiguous chained cold/split chunks.
    pub has_cold_chunks: bool,
    /// Exact byte-identical ICF cluster ID (index into [`CallGraph::icf_groups`]), if any.
    pub icf_group_id: Option<usize>,
    /// RIP-displacement-masked ICF cluster ID (index into [`CallGraph::masked_icf_groups`]), if any.
    pub masked_icf_group_id: Option<usize>,
}

impl GraphFunction {
    /// Exclusive end RVA of the primary chunk (`chunks[0].end`, or `primary_rva` if empty).
    pub fn primary_end(&self) -> u32 {
        self.chunks
            .first()
            .map_or(self.primary_rva, |c| c.end)
    }

    /// Byte size of the primary entry chunk.
    pub fn primary_size(&self) -> u32 {
        self.chunks.first().map_or(0, AddrRange::len)
    }

    /// True if `rva` falls inside the primary chunk or any chained cold chunk of this function.
    pub fn contains_rva(&self, rva: u32) -> bool {
        self.chunks.iter().any(|c| c.contains(rva))
    }
}

/// A directed call or tail-call edge in [`CallGraph`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CallEdge {
    /// Primary RVA of the calling function (even when `site_rva` lies inside a cold chunk).
    pub caller_rva: u32,
    /// RVA of the `call` or `jmp` instruction.
    pub site_rva: u32,
    /// Raw immediate or IAT target RVA encoded at `site_rva` before thunk unwrapping.
    pub raw_target_rva: u32,
    /// Resolved callee RVA after unwrapping transparent JMP/IAT thunks (IAT slot RVA for imports).
    pub callee_rva: u32,
    /// Edge classification (`DirectCall`, `TailCall`, `ImportCall`, `ImportTail`).
    pub kind: CallKind,
    /// True if `raw_target_rva` was unwrapped through a transparent JMP or IAT thunk.
    pub via_thunk: bool,
    /// Populated when this edge targets a PE import.
    pub import: Option<Box<ResolvedImport>>,
}

/// Structural classification of a non-IAT indirect `call` or `jmp` instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum IndirectKind {
    /// Virtual-dispatch memory operand `call/jmp [reg + disp]` where `reg != rsp`,
    /// no index register, and `disp >= 0 && disp % 8 == 0` (e.g. `[rax]`, `[rax+0x10]`).
    VtableSlot,
    /// Non-IAT global function pointer `call/jmp qword ptr [rip + disp32]`.
    RipMem,
    /// Direct register indirect `call/jmp reg` (e.g. `call rax`).
    RegDirect,
    /// Any other memory-indirect call/jump (indexed, stack-relative, negative/unaligned displacement).
    OtherMem,
}

/// A classified non-IAT indirect `call` or `jmp` instruction site.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IndirectCallSite {
    /// Primary RVA of the owning function.
    pub caller_rva: u32,
    /// RVA of the indirect `call`/`jmp` instruction.
    pub site_rva: u32,
    /// Structural classification of the indirect operand.
    pub kind: IndirectKind,
    /// Base register name (e.g. `"rax"`, `"rip"`) or direct register for [`IndirectKind::RegDirect`].
    pub base_reg: Option<String>,
    /// Vtable byte offset (`disp >= 0 && disp % 8 == 0`) when `kind == IndirectKind::VtableSlot`.
    pub slot_offset: Option<i64>,
    /// Resolved target RVA when `kind == IndirectKind::RipMem`.
    pub rip_target: Option<u32>,
    /// True if the instruction is an indirect `jmp` (tail call / jump table) rather than `call`.
    pub is_tail: bool,
}

/// Classification of a RIP-relative cross-reference (`DataXref`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum XrefKind {
    /// Targets a pre-scanned ASCII or UTF-16LE [`StringLiteral`] in `pe.string_at(target_rva)`.
    StringRef,
    /// Takes the address of a function (e.g. `lea reg, [rip + callback_rva]`).
    CodeAddrTaken,
    /// General `.rdata`/`.data` reference (e.g. vtable pointer in a constructor, or global variable).
    DataRef,
}

/// Captures a nearby `mov [base_reg + offset], dest_reg` instruction writing a RIP-relative
/// loaded value into an object or struct field (used by `rtti` to detect vtable stores in constructors).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct StoreTarget {
    /// RVA of the storing `mov` instruction.
    pub store_rva: u32,
    /// Base register of the memory destination (e.g. `"rcx"`, `"rsi"`, `"rax"`).
    pub base_reg: String,
    /// Signed byte offset from `base_reg` (e.g. `0` for primary vtable, `16` for secondary MI vtable).
    pub offset: i64,
}

/// A RIP-relative cross-reference emitted by an instruction inside a decoded function.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DataXref {
    /// Primary RVA of the owning function (even when `site_rva` lies in a cold chunk).
    pub func_rva: u32,
    /// RVA of the RIP-relative instruction.
    pub site_rva: u32,
    /// Resolved target RVA inside the PE image.
    pub target_rva: u32,
    /// Classification (`StringRef`, `CodeAddrTaken`, `DataRef`).
    pub kind: XrefKind,
    /// True if the instruction is `lea reg, [rip + disp]`.
    pub is_lea: bool,
    /// True if the instruction writes to `[rip + disp]` (operand 0 is the RIP-relative memory operand).
    pub is_write: bool,
    /// Destination register name when loading into a register (`lea`/`mov reg, [rip+disp]`).
    pub dest_reg: Option<String>,
    /// Nearby store of `dest_reg` into `[base_reg + offset]`, if detected within the lookahead window.
    pub stored_to: Option<Box<StoreTarget>>,
}

/// A 64-bit pointer stored in `.rdata`/`.data` (via `IMAGE_REL_BASED_DIR64`) pointing to a known function entry
/// (e.g. callback dispatch tables and vtable slots).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DataPtrXref {
    /// RVA of the 8-byte pointer slot in `.rdata`/`.data`.
    pub ptr_rva: u32,
    /// Primary RVA of the referenced function.
    pub target_rva: u32,
}

/// An intra-function branch (`jcc` or internal `jmp`) targeting an address inside the same function.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct IntraBranch {
    /// Primary RVA of the owning function.
    pub func_rva: u32,
    /// RVA of the branch instruction.
    pub site_rva: u32,
    /// Target RVA inside one of the owning function's chunks.
    pub target_rva: u32,
    /// True for conditional branches (`jcc`), false for unconditional internal `jmp`.
    pub is_conditional: bool,
}

/// Classification of a code reference landing inside a queried RVA window ([`CallGraph::code_refs_into_range`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum CodeRefKind {
    IntraConditionalBranch,
    IntraUnconditionalBranch,
    ExternalDirectCall,
    ExternalTailCall,
    ExternalCodeAddrTaken,
}

/// A branch, call, or code-address reference landing inside a queried RVA range (used by `hookaudit`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CodeRef {
    pub from_func_rva: u32,
    pub site_rva: u32,
    pub target_rva: u32,
    pub kind: CodeRefKind,
}

/// A node discovered during bounded-depth BFS callee traversal ([`CallGraph::callees`]).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ReachableNode {
    /// Callee function primary RVA (or IAT slot RVA for imports).
    pub rva: u32,
    /// Shortest hop depth from the query root (`1..=max_depth`).
    pub depth: usize,
    /// Edge kind that first discovered this node.
    pub kind: CallKind,
    /// Immediate caller RVA on the BFS discovery path.
    pub via_rva: u32,
    /// Populated when this reachable node is a PE import.
    pub import: Option<ResolvedImport>,
}

/// A deterministic cluster of two or more non-trivial (`> 3B`) functions sharing identical
/// raw bytes (`masked == false`) or identical RIP-displacement-masked bytes (`masked == true`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IcfGroup {
    /// Deterministic 0-based group ID within its cluster list.
    pub id: usize,
    /// Sorted primary RVAs of all functions in this cluster (`len >= 2`).
    pub rvas: Vec<u32>,
    /// Total byte length of each function in this cluster.
    pub byte_len: usize,
    /// True for [`CallGraph::masked_icf_groups`], false for exact [`CallGraph::icf_groups`].
    pub masked: bool,
}

/// Compact serializable summary statistics of a [`CallGraph`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallGraphSummary {
    pub function_count: usize,
    pub pdata_function_count: usize,
    pub inferred_leaf_count: usize,
    #[serde(default)]
    pub unreferenced_gap_count: usize,
    pub cold_chunk_function_count: usize,
    pub thunk_count: usize,
    pub call_edge_count: usize,
    pub direct_call_count: usize,
    pub tail_call_count: usize,
    pub import_call_count: usize,
    pub indirect_call_count: usize,
    pub vtable_slot_call_count: usize,
    pub data_xref_count: usize,
    pub string_xref_count: usize,
    pub code_addr_taken_count: usize,
    pub data_ptr_xref_count: usize,
    pub icf_group_count: usize,
    pub masked_icf_group_count: usize,
}

/// Deserialization projection used to rebuild transient lookup indices automatically on `Deserialize`.
#[derive(Deserialize)]
struct CallGraphSerialized {
    functions: Vec<GraphFunction>,
    call_edges: Vec<CallEdge>,
    indirect_calls: Vec<IndirectCallSite>,
    data_xrefs: Vec<DataXref>,
    data_ptr_xrefs: Vec<DataPtrXref>,
    intra_branches: Vec<IntraBranch>,
    icf_groups: Vec<IcfGroup>,
    masked_icf_groups: Vec<IcfGroup>,
}

/// Compact Compressed-Sparse-Row (`u32` key -> flat `Vec<u32>` value slice) index that
/// eliminates per-key heap `Vec` allocations on large binaries.
#[derive(Debug, Clone)]
struct CsrIndex {
    ranges: U32Map<(u32, u32)>,
    values: Vec<u32>,
}

impl Default for CsrIndex {
    fn default() -> Self {
        Self {
            ranges: new_u32_map(0),
            values: Vec::new(),
        }
    }
}

impl CsrIndex {
    fn build(estimated_keys: usize, total_entries: usize, mut iter_pairs: impl FnMut(&mut dyn FnMut(u32, u32))) -> Self {
        if total_entries == 0 {
            return Self::default();
        }
        // Pass 1: count occurrences per key.
        let mut counts: U32Map<u32> = new_u32_map(estimated_keys);
        iter_pairs(&mut |k, _| {
            *counts.entry(k).or_insert(0) += 1;
        });

        // Pass 2: assign contiguous ranges and track write cursors.
        let mut ranges: U32Map<(u32, u32)> = new_u32_map(counts.len());
        let mut cursors: U32Map<u32> = new_u32_map(counts.len());
        let mut offset = 0u32;
        for (k, count) in counts {
            let end = offset.saturating_add(count);
            ranges.insert(k, (offset, end));
            cursors.insert(k, offset);
            offset = end;
        }

        // Pass 3: scatter values into the flat backing buffer.
        let mut values = vec![0u32; offset as usize];
        iter_pairs(&mut |k, v| {
            if let Some(pos) = cursors.get_mut(&k) {
                let idx = *pos as usize;
                if idx < values.len() {
                    values[idx] = v;
                }
                *pos += 1;
            }
        });

        Self { ranges, values }
    }

    #[inline]
    fn get(&self, key: u32) -> &[u32] {
        match self.ranges.get(&key) {
            Some(&(start, end)) => &self.values[start as usize..end as usize],
            None => &[],
        }
    }
}

/// Build a contiguous `(start, end)` slice-range map over a primary slice already sorted by `key_fn`.
fn build_sorted_range_map<T>(items: &[T], estimated_keys: usize, key_fn: impl Fn(&T) -> u32) -> U32Map<(u32, u32)> {
    let mut map = new_u32_map(estimated_keys.min(items.len()));
    let mut i = 0usize;
    while i < items.len() {
        let k = key_fn(&items[i]);
        let start = i as u32;
        i += 1;
        while i < items.len() && key_fn(&items[i]) == k {
            i += 1;
        }
        map.insert(k, (start, i as u32));
    }
    map
}

/// Complete static Win64 call graph, indirect-call table, RIP-relative xref database,
/// global pointer-table index, intra-function branch table, and ICF duplicate clusters.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(from = "CallGraphSerialized")]
pub struct CallGraph {
    /// All discovered functions (`.pdata` + inferred leaves), sorted by `primary_rva`.
    pub functions: Vec<GraphFunction>,
    /// All resolved direct, tail, and import call edges, sorted deterministically.
    pub call_edges: Vec<CallEdge>,
    /// All classified non-IAT indirect calls and jumps, sorted deterministically.
    pub indirect_calls: Vec<IndirectCallSite>,
    /// All RIP-relative data/string/code-addr-taken xrefs, sorted deterministically.
    pub data_xrefs: Vec<DataXref>,
    /// All `DIR64` pointer-table references from `.rdata`/`.data` to function entries.
    pub data_ptr_xrefs: Vec<DataPtrXref>,
    /// All intra-function branches (`jcc` / internal `jmp`), sorted deterministically.
    pub intra_branches: Vec<IntraBranch>,
    /// Exact byte-identical ICF duplicate clusters (`> 3B`).
    pub icf_groups: Vec<IcfGroup>,
    /// RIP-displacement-masked ICF duplicate clusters (`> 3B`).
    pub masked_icf_groups: Vec<IcfGroup>,

    #[serde(skip)]
    func_by_primary: U32Map<usize>,
    #[serde(skip)]
    chunk_index: Vec<(AddrRange, usize)>,
    #[serde(skip)]
    chunk_prefix_max_end: Vec<u32>,
    #[serde(skip)]
    outgoing_calls: U32Map<(u32, u32)>,
    #[serde(skip)]
    incoming_calls: CsrIndex,
    #[serde(skip)]
    indirect_by_func: U32Map<(u32, u32)>,
    #[serde(skip)]
    indirect_by_site: U32Map<usize>,
    #[serde(skip)]
    xrefs_by_target: CsrIndex,
    #[serde(skip)]
    xrefs_by_func: U32Map<(u32, u32)>,
    #[serde(skip)]
    data_ptrs_by_target: CsrIndex,
    #[serde(skip)]
    intra_branches_by_func: U32Map<(u32, u32)>,
}

impl PartialEq for CallGraph {
    fn eq(&self, other: &Self) -> bool {
        self.functions == other.functions
            && self.call_edges == other.call_edges
            && self.indirect_calls == other.indirect_calls
            && self.data_xrefs == other.data_xrefs
            && self.data_ptr_xrefs == other.data_ptr_xrefs
            && self.intra_branches == other.intra_branches
            && self.icf_groups == other.icf_groups
            && self.masked_icf_groups == other.masked_icf_groups
    }
}

impl Eq for CallGraph {}

impl From<CallGraphSerialized> for CallGraph {
    fn from(raw: CallGraphSerialized) -> Self {
        let mut graph = Self {
            functions: raw.functions,
            call_edges: raw.call_edges,
            indirect_calls: raw.indirect_calls,
            data_xrefs: raw.data_xrefs,
            data_ptr_xrefs: raw.data_ptr_xrefs,
            intra_branches: raw.intra_branches,
            icf_groups: raw.icf_groups,
            masked_icf_groups: raw.masked_icf_groups,
            func_by_primary: new_u32_map(0),
            chunk_index: Vec::new(),
            chunk_prefix_max_end: Vec::new(),
            outgoing_calls: new_u32_map(0),
            incoming_calls: CsrIndex::default(),
            indirect_by_func: new_u32_map(0),
            indirect_by_site: new_u32_map(0),
            xrefs_by_target: CsrIndex::default(),
            xrefs_by_func: new_u32_map(0),
            data_ptrs_by_target: CsrIndex::default(),
            intra_branches_by_func: new_u32_map(0),
        };
        graph.rebuild_indices();
        graph
    }
}

/// Execution controls for [`CallGraph::build_with_options`] / [`CallGraph::build_checked`],
/// guaranteeing bit-for-bit identical call-graph results across batch sizes and threading modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GraphBuildOptions {
    /// Decode functions in bounded batches of `batch_size` (default: `4096`) instead of holding
    /// all intermediate decoded-function buffers in RAM simultaneously.
    pub batch_size: usize,
    /// Run leaf scanning, instruction decoding, and ICF hashing sequentially to minimize
    /// transient multi-thread scratch allocations (`--low-ram`).
    pub sequential: bool,
    /// Scan uncovered executable-section gaps for unreferenced non-`.pdata` leaf functions
    /// (default: `false`; opt in via `--include-unreferenced`).
    pub include_unreferenced: bool,
}

impl Default for GraphBuildOptions {
    fn default() -> Self {
        Self {
            batch_size: 4096,
            sequential: false,
            include_unreferenced: false,
        }
    }
}

impl GraphBuildOptions {
    /// Construct build options tuned for a [`pe64::MemoryProfile`].
    pub fn for_profile(profile: pe64::MemoryProfile) -> Self {
        Self {
            batch_size: profile.decode_batch_size(),
            sequential: profile.sequential_decode(),
            include_unreferenced: false,
        }
    }
}

impl CallGraph {
    /// Build a complete static Win64 [`CallGraph`] from a parsed [`Pe64`] image using
    /// bounded-batch `rayon` parallel x86-64 decoding via [`iced_x86`].
    pub fn build(pe: &Pe64) -> Self {
        Self::build_with_options(pe, &GraphBuildOptions::default())
    }

    /// Build a complete static Win64 [`CallGraph`] with explicit batch/sequential controls.
    ///
    /// Every [`GraphBuildOptions`] configuration produces bit-for-bit identical tables and indices.
    pub fn build_with_options(pe: &Pe64, opts: &GraphBuildOptions) -> Self {
        Self::build_checked(pe, opts, None)
            .expect("CallGraph::build_with_options without guard cannot exceed memory limit")
    }

    /// Build a complete static Win64 [`CallGraph`], cooperatively checking `guard` after every
    /// decoded function batch and before ICF clustering so explicit `--max-ram` caps stop near
    /// the budget instead of waiting for the entire binary to finish decoding.
    pub fn build_checked(
        pe: &Pe64,
        opts: &GraphBuildOptions,
        guard: Option<&pe64::MemoryGuard>,
    ) -> Result<Self, pe64::MemoryLimitExceeded> {
        if let Some(g) = guard {
            g.check("before function discovery")?;
        }
        // Phase 1 & 2: Collect all `.pdata` functions (primary + cold chunks) and discover
        // non-`.pdata` leaf functions via call scanning + fixed-point bounding.
        let func_specs = decode::discover_all_functions_with_options(
            pe,
            opts.sequential,
            opts.include_unreferenced,
        );
        let all_func_entries: HashSet<u32> = func_specs.iter().map(|f| f.primary_rva).collect();
        if let Some(g) = guard {
            g.check("after function discovery")?;
        }

        // Phase 3: Always decode in bounded batches so we never double-buffer all decoded
        // functions in RAM at once, checking `--max-ram` cooperatively after every batch.
        let chunk_len = opts.batch_size.max(1);
        let mut functions = Vec::with_capacity(func_specs.len());
        let mut raw_calls = Vec::new();
        let mut indirect_calls = Vec::new();
        let mut data_xrefs = Vec::new();
        let mut intra_branches = Vec::new();
        let mut raw_thunks: HashMap<u32, decode::ImmediateThunk> = HashMap::new();

        for (batch_idx, batch) in func_specs.chunks(chunk_len).enumerate() {
            let decoded_batch: Vec<decode::DecodedFunction> = if opts.sequential {
                batch
                    .iter()
                    .map(|spec| decode::decode_function(pe, spec, &all_func_entries))
                    .collect()
            } else {
                batch
                    .par_iter()
                    .map(|spec| decode::decode_function(pe, spec, &all_func_entries))
                    .collect()
            };

            for d in decoded_batch {
                if let Some(t) = d.raw_thunk {
                    raw_thunks.insert(d.primary_rva, t);
                }
                let has_cold_chunks = d.chunks.len() > 1;
                functions.push(GraphFunction {
                    primary_rva: d.primary_rva,
                    chunks: d.chunks,
                    is_leaf_inferred: d.is_leaf_inferred,
                    provenance: d.provenance,
                    is_thunk: false,
                    thunk_target: None,
                    size_bytes: d.size_bytes,
                    insn_count: d.insn_count,
                    has_cold_chunks,
                    icf_group_id: None,
                    masked_icf_group_id: None,
                });
                raw_calls.extend(d.raw_calls);
                indirect_calls.extend(d.indirect_calls);
                data_xrefs.extend(d.data_xrefs);
                intra_branches.extend(d.intra_branches);
            }

            if let Some(g) = guard {
                g.check(&format!("while decoding call graph (batch {})", batch_idx + 1))?;
            }
        }
        drop(func_specs);

        // Phase 4: Resolve transitive transparent JMP and IAT thunks.
        let resolved_thunks = decode::resolve_thunks_map(&raw_thunks);
        drop(raw_thunks);

        if !resolved_thunks.is_empty() {
            for func in &mut functions {
                if let Some(target) = resolved_thunks.get(&func.primary_rva) {
                    func.is_thunk = true;
                    func.thunk_target = Some(target.clone());
                }
            }
        }

        let mut call_edges = Vec::with_capacity(raw_calls.len());
        for raw_call in &raw_calls {
            call_edges.push(decode::finalize_call_edge(pe, raw_call, &resolved_thunks));
        }
        drop(raw_calls);
        drop(resolved_thunks);

        // Phase 5: Scan `pe.relocs_dir64` in readable data sections for pointers to known functions.
        let mut data_ptr_xrefs = Vec::new();
        for &ptr_rva in &pe.relocs_dir64 {
            let Some(sec) = pe.section_of_rva(ptr_rva) else {
                continue;
            };
            if !sec.is_read() || sec.is_exec() || sec.is_discardable() {
                continue;
            }
            if let Some(va) = pe.read_u64(ptr_rva) {
                if let Some(target_rva) = pe.va_to_rva(va) {
                    if all_func_entries.contains(&target_rva) {
                        data_ptr_xrefs.push(DataPtrXref {
                            ptr_rva,
                            target_rva,
                        });
                    }
                }
            }
        }
        drop(all_func_entries);

        // Phase 6: Deterministic sorting of all primary tables.
        functions.sort_unstable_by_key(|f| f.primary_rva);
        call_edges.sort_unstable_by_key(|e| (e.caller_rva, e.site_rva, e.callee_rva, e.kind));
        indirect_calls.sort_unstable_by_key(|c| (c.caller_rva, c.site_rva));
        data_xrefs.sort_unstable_by_key(|x| (x.func_rva, x.site_rva, x.target_rva, x.kind));
        data_ptr_xrefs.sort_unstable();
        data_ptr_xrefs.dedup();
        intra_branches.par_sort_unstable();
        intra_branches.dedup();
        call_edges.shrink_to_fit();
        indirect_calls.shrink_to_fit();
        data_xrefs.shrink_to_fit();
        data_ptr_xrefs.shrink_to_fit();
        intra_branches.shrink_to_fit();

        if let Some(g) = guard {
            g.check("before ICF clustering")?;
        }

        // Phase 7: Exact & RIP-displacement-masked ICF duplicate clustering.
        let icf = icf::compute_icf_groups_with_options(pe, &functions, opts.sequential);
        for func in &mut functions {
            func.icf_group_id = icf.exact_by_rva.get(&func.primary_rva).copied();
            func.masked_icf_group_id = icf.masked_by_rva.get(&func.primary_rva).copied();
        }

        if let Some(g) = guard {
            g.check("before building call-graph indices")?;
        }

        let mut graph = Self {
            functions,
            call_edges,
            indirect_calls,
            data_xrefs,
            data_ptr_xrefs,
            intra_branches,
            icf_groups: icf.exact_groups,
            masked_icf_groups: icf.masked_groups,
            func_by_primary: new_u32_map(0),
            chunk_index: Vec::new(),
            chunk_prefix_max_end: Vec::new(),
            outgoing_calls: new_u32_map(0),
            incoming_calls: CsrIndex::default(),
            indirect_by_func: new_u32_map(0),
            indirect_by_site: new_u32_map(0),
            xrefs_by_target: CsrIndex::default(),
            xrefs_by_func: new_u32_map(0),
            data_ptrs_by_target: CsrIndex::default(),
            intra_branches_by_func: new_u32_map(0),
        };
        graph.rebuild_indices();
        Ok(graph)
    }

    /// Rebuild all transient O(1) / O(log N) query indices from the primary vectors.
    fn rebuild_indices(&mut self) {
        // Ensure primary tables are sorted by their owning function RVA so slice-range maps
        // are always valid even after deserializing externally produced JSON.
        if !self.call_edges.is_sorted_by_key(|e| e.caller_rva) {
            self.call_edges
                .sort_unstable_by_key(|e| (e.caller_rva, e.site_rva, e.callee_rva, e.kind));
        }
        if !self.indirect_calls.is_sorted_by_key(|c| c.caller_rva) {
            self.indirect_calls
                .sort_unstable_by_key(|c| (c.caller_rva, c.site_rva));
        }
        if !self.data_xrefs.is_sorted_by_key(|x| x.func_rva) {
            self.data_xrefs
                .sort_unstable_by_key(|x| (x.func_rva, x.site_rva, x.target_rva, x.kind));
        }
        if !self.intra_branches.is_sorted_by_key(|b| b.func_rva) {
            self.intra_branches.sort_unstable();
        }

        // The indices are independent of each other, so build them concurrently.
        let functions = &self.functions;
        let call_edges = &self.call_edges;
        let indirect_calls = &self.indirect_calls;
        let data_xrefs = &self.data_xrefs;
        let data_ptr_xrefs = &self.data_ptr_xrefs;
        let intra_branches = &self.intra_branches;

        let func_by_primary = &mut self.func_by_primary;
        let chunk_index = &mut self.chunk_index;
        let chunk_prefix_max_end = &mut self.chunk_prefix_max_end;
        let outgoing_calls = &mut self.outgoing_calls;
        let incoming_calls = &mut self.incoming_calls;
        let indirect_by_func = &mut self.indirect_by_func;
        let indirect_by_site = &mut self.indirect_by_site;
        let xrefs_by_target = &mut self.xrefs_by_target;
        let xrefs_by_func = &mut self.xrefs_by_func;
        let data_ptrs_by_target = &mut self.data_ptrs_by_target;
        let intra_branches_by_func = &mut self.intra_branches_by_func;

        rayon::scope(|s| {
            s.spawn(move |_| {
                *func_by_primary = new_u32_map(functions.len());
                chunk_index.clear();
                for (idx, func) in functions.iter().enumerate() {
                    func_by_primary.insert(func.primary_rva, idx);
                    for &chunk in &func.chunks {
                        chunk_index.push((chunk, idx));
                    }
                }
                chunk_index.sort_unstable_by_key(|(r, idx)| (r.start, r.end, *idx));
                *chunk_prefix_max_end = Vec::with_capacity(chunk_index.len());
                let mut max_end = 0u32;
                for &(range, _) in chunk_index.iter() {
                    max_end = max_end.max(range.end);
                    chunk_prefix_max_end.push(max_end);
                }
            });
            s.spawn(move |_| {
                *outgoing_calls =
                    build_sorted_range_map(call_edges, functions.len(), |e| e.caller_rva);
            });
            s.spawn(move |_| {
                *incoming_calls = CsrIndex::build(functions.len(), call_edges.len(), |emit| {
                    for (idx, edge) in call_edges.iter().enumerate() {
                        let i = idx as u32;
                        emit(edge.callee_rva, i);
                        // Also index by raw thunk RVA so callers of a thunk itself are directly queryable.
                        if edge.via_thunk && edge.raw_target_rva != edge.callee_rva {
                            emit(edge.raw_target_rva, i);
                        }
                    }
                });
            });
            s.spawn(move |_| {
                *indirect_by_func =
                    build_sorted_range_map(indirect_calls, indirect_calls.len(), |c| c.caller_rva);
            });
            s.spawn(move |_| {
                *indirect_by_site = new_u32_map(indirect_calls.len());
                for (idx, site) in indirect_calls.iter().enumerate() {
                    indirect_by_site.insert(site.site_rva, idx);
                }
            });
            s.spawn(move |_| {
                *xrefs_by_target =
                    CsrIndex::build((data_xrefs.len() / 2).max(16), data_xrefs.len(), |emit| {
                        for (idx, xref) in data_xrefs.iter().enumerate() {
                            emit(xref.target_rva, idx as u32);
                        }
                    });
            });
            s.spawn(move |_| {
                *xrefs_by_func =
                    build_sorted_range_map(data_xrefs, functions.len(), |x| x.func_rva);
            });
            s.spawn(move |_| {
                *data_ptrs_by_target = CsrIndex::build(
                    (data_ptr_xrefs.len() / 2).max(16),
                    data_ptr_xrefs.len(),
                    |emit| {
                        for (idx, dp) in data_ptr_xrefs.iter().enumerate() {
                            emit(dp.target_rva, idx as u32);
                        }
                    },
                );
            });
            s.spawn(move |_| {
                *intra_branches_by_func =
                    build_sorted_range_map(intra_branches, functions.len(), |b| b.func_rva);
            });
        });
    }

    /// Serialize this call graph to compact JSON.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    /// Serialize this call graph to pretty-printed JSON.
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Deserialize a call graph from JSON, automatically rebuilding all query indices.
    pub fn from_json(s: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(s)
    }

    /// Return aggregate summary statistics for this call graph.
    pub fn summary(&self) -> CallGraphSummary {
        let inferred_leaf_count = self.functions.iter().filter(|f| f.is_leaf_inferred).count();
        let unreferenced_gap_count = self
            .functions
            .iter()
            .filter(|f| f.provenance == FunctionProvenance::UnreferencedGap)
            .count();
        let cold_chunk_function_count = self.functions.iter().filter(|f| f.has_cold_chunks).count();
        let thunk_count = self.functions.iter().filter(|f| f.is_thunk).count();
        let direct_call_count = self
            .call_edges
            .iter()
            .filter(|e| e.kind == CallKind::DirectCall)
            .count();
        let tail_call_count = self
            .call_edges
            .iter()
            .filter(|e| e.kind == CallKind::TailCall)
            .count();
        let import_call_count = self
            .call_edges
            .iter()
            .filter(|e| matches!(e.kind, CallKind::ImportCall | CallKind::ImportTail))
            .count();
        let vtable_slot_call_count = self
            .indirect_calls
            .iter()
            .filter(|c| c.kind == IndirectKind::VtableSlot)
            .count();
        let string_xref_count = self
            .data_xrefs
            .iter()
            .filter(|x| x.kind == XrefKind::StringRef)
            .count();
        let code_addr_taken_count = self
            .data_xrefs
            .iter()
            .filter(|x| x.kind == XrefKind::CodeAddrTaken)
            .count();

        CallGraphSummary {
            function_count: self.functions.len(),
            pdata_function_count: self.functions.len().saturating_sub(inferred_leaf_count),
            inferred_leaf_count,
            unreferenced_gap_count,
            cold_chunk_function_count,
            thunk_count,
            call_edge_count: self.call_edges.len(),
            direct_call_count,
            tail_call_count,
            import_call_count,
            indirect_call_count: self.indirect_calls.len(),
            vtable_slot_call_count,
            data_xref_count: self.data_xrefs.len(),
            string_xref_count,
            code_addr_taken_count,
            data_ptr_xref_count: self.data_ptr_xrefs.len(),
            icf_group_count: self.icf_groups.len(),
            masked_icf_group_count: self.masked_icf_groups.len(),
        }
    }

    // -----------------------------------------------------------------------
    // Function lookups
    // -----------------------------------------------------------------------

    /// O(1) lookup of a [`GraphFunction`] by its exact primary entry RVA.
    pub fn func(&self, primary_rva: u32) -> Option<&GraphFunction> {
        self.func_by_primary
            .get(&primary_rva)
            .and_then(|&idx| self.functions.get(idx))
    }

    /// True if `rva` is the exact primary entry RVA of a known function (`.pdata` or inferred leaf).
    pub fn is_function_entry(&self, rva: u32) -> bool {
        self.func_by_primary.contains_key(&rva)
    }

    /// O(log N) lookup of the [`GraphFunction`] whose primary chunk or chained cold chunks contain `rva`.
    pub fn func_containing(&self, rva: u32) -> Option<&GraphFunction> {
        let mut idx = self.chunk_index.partition_point(|(r, _)| r.start <= rva);
        while idx > 0 {
            idx -= 1;
            if self.chunk_prefix_max_end[idx] <= rva {
                break;
            }
            let (range, func_idx) = self.chunk_index[idx];
            if range.contains(rva) {
                return Some(&self.functions[func_idx]);
            }
        }
        None
    }

    /// Return all functions that have one or more chained cold/split chunks (`UNW_FLAG_CHAININFO`).
    pub fn cold_chunk_functions(&self) -> Vec<&GraphFunction> {
        self.functions
            .iter()
            .filter(|f| f.has_cold_chunks)
            .collect()
    }

    /// Return all non-`.pdata` leaf functions discovered via static analysis.
    pub fn inferred_leaf_functions(&self) -> Vec<&GraphFunction> {
        self.functions
            .iter()
            .filter(|f| f.is_leaf_inferred)
            .collect()
    }

    /// Return all thunk functions (transparent JMP thunks, IAT thunks, and `this`-adjustor thunks).
    pub fn thunk_functions(&self) -> Vec<&GraphFunction> {
        self.functions.iter().filter(|f| f.is_thunk).collect()
    }

    // -----------------------------------------------------------------------
    // Call edges, callers, callees, and shortest paths
    // -----------------------------------------------------------------------

    /// Return all outgoing [`CallEdge`]s emitted by `caller_rva` (primary + all cold chunks).
    pub fn calls_from(&self, caller_rva: u32) -> Vec<&CallEdge> {
        self.outgoing_calls
            .get(&caller_rva)
            .map(|&(start, end)| {
                self.call_edges[start as usize..end as usize]
                    .iter()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Return all incoming [`CallEdge`]s targeting `target_rva` (direct calls, tail calls,
    /// thunk-unwrapped calls, and IAT import calls).
    pub fn callers(&self, target_rva: u32) -> Vec<&CallEdge> {
        self.incoming_calls
            .get(target_rva)
            .iter()
            .map(|&i| &self.call_edges[i as usize])
            .collect()
    }

    /// Return all import call/tail edges targeting `dll!name` (ASCII case-insensitive DLL match,
    /// exact symbol name match).
    pub fn callers_of_import(&self, dll: &str, name: &str) -> Vec<&CallEdge> {
        self.call_edges
            .iter()
            .filter(|edge| {
                edge.import.as_ref().is_some_and(|imp| {
                    imp.dll.eq_ignore_ascii_case(dll) && imp.name.as_deref() == Some(name)
                })
            })
            .collect()
    }

    /// Return all `CodeAddrTaken` RIP-relative xrefs taking the address of `target_rva`
    /// (e.g. `lea reg, [rip + callback_fn]`).
    pub fn addr_taken_by(&self, target_rva: u32) -> Vec<&DataXref> {
        self.xrefs_by_target
            .get(target_rva)
            .iter()
            .map(|&i| &self.data_xrefs[i as usize])
            .filter(|x| x.kind == XrefKind::CodeAddrTaken)
            .collect()
    }

    /// Return all `DIR64` data pointer table entries pointing to `target_rva`
    /// (e.g. `g_callback_table` entries or vtable slots).
    pub fn data_ptrs_to(&self, target_rva: u32) -> Vec<&DataPtrXref> {
        self.data_ptrs_by_target
            .get(target_rva)
            .iter()
            .map(|&i| &self.data_ptr_xrefs[i as usize])
            .collect()
    }

    /// Bounded-depth BFS returning all callees reachable from `func_rva` within `1..=max_depth` hops,
    /// sorted deterministically by `(depth, rva)`.
    pub fn callees(&self, func_rva: u32, max_depth: usize) -> Vec<ReachableNode> {
        if max_depth == 0 {
            return Vec::new();
        }

        let mut results = Vec::new();
        let mut seen_target: HashSet<u32> = HashSet::new();
        let mut expanded: HashSet<u32> = HashSet::new();
        let mut queue: VecDeque<(u32, usize)> = VecDeque::new();

        expanded.insert(func_rva);
        queue.push_back((func_rva, 0));

        while let Some((cur, depth)) = queue.pop_front() {
            if depth >= max_depth {
                continue;
            }
            for edge in self.calls_from(cur) {
                let target = edge.callee_rva;
                if seen_target.insert(target) {
                    results.push(ReachableNode {
                        rva: target,
                        depth: depth + 1,
                        kind: edge.kind,
                        via_rva: cur,
                        import: edge.import.as_deref().cloned(),
                    });
                    if depth + 1 < max_depth && expanded.insert(target) {
                        queue.push_back((target, depth + 1));
                    }
                }
            }
        }

        results.sort_unstable_by_key(|n| (n.depth, n.rva));
        results
    }

    /// Compute up to `max_paths` lexicographically sorted shortest call paths from `src_rva`
    /// to `dst_rva` with hop length `<= max_depth`.
    pub fn shortest_paths(
        &self,
        src_rva: u32,
        dst_rva: u32,
        max_depth: usize,
        max_paths: usize,
    ) -> Vec<Vec<u32>> {
        if max_paths == 0 {
            return Vec::new();
        }
        if src_rva == dst_rva {
            return vec![vec![src_rva]];
        }
        if max_depth == 0 {
            return Vec::new();
        }

        let mut dist: HashMap<u32, usize> = HashMap::new();
        let mut preds: HashMap<u32, Vec<u32>> = HashMap::new();
        let mut queue: VecDeque<u32> = VecDeque::new();
        let mut found_depth: Option<usize> = None;

        dist.insert(src_rva, 0);
        queue.push_back(src_rva);

        while let Some(u) = queue.pop_front() {
            let d = dist[&u];
            if let Some(fd) = found_depth {
                if d >= fd {
                    continue;
                }
            }
            if d >= max_depth {
                continue;
            }

            // Collect deduplicated sorted neighbors for deterministic expansion.
            let mut neighbors: Vec<u32> = self
                .calls_from(u)
                .into_iter()
                .map(|e| e.callee_rva)
                .collect();
            neighbors.sort_unstable();
            neighbors.dedup();

            for v in neighbors {
                match dist.get(&v).copied() {
                    None => {
                        let nd = d + 1;
                        dist.insert(v, nd);
                        preds.entry(v).or_default().push(u);
                        if v == dst_rva {
                            found_depth = Some(nd);
                        } else if nd < max_depth && found_depth.is_none_or(|fd| nd < fd) {
                            queue.push_back(v);
                        }
                    }
                    Some(existing_d) if existing_d == d + 1 => {
                        preds.entry(v).or_default().push(u);
                    }
                    _ => {}
                }
            }
        }

        if found_depth.is_none() {
            return Vec::new();
        }

        // Build the minimal forward shortest-path DAG reachable backwards from `dst_rva`.
        let mut forward_dag: HashMap<u32, Vec<u32>> = HashMap::new();
        let mut back_visited: HashSet<u32> = HashSet::new();
        let mut back_queue: VecDeque<u32> = VecDeque::new();
        back_visited.insert(dst_rva);
        back_queue.push_back(dst_rva);

        while let Some(v) = back_queue.pop_front() {
            if let Some(ps) = preds.get(&v) {
                for &u in ps {
                    forward_dag.entry(u).or_default().push(v);
                    if back_visited.insert(u) {
                        back_queue.push_back(u);
                    }
                }
            }
        }
        for nexts in forward_dag.values_mut() {
            nexts.sort_unstable();
            nexts.dedup();
        }

        // Enumerate up to `max_paths` paths forward in lexicographic order.
        let mut out = Vec::new();
        let mut current = vec![src_rva];
        enumerate_dag_paths(
            src_rva,
            dst_rva,
            &forward_dag,
            &mut current,
            &mut out,
            max_paths,
        );
        out
    }

    // -----------------------------------------------------------------------
    // Data & String Xrefs
    // -----------------------------------------------------------------------

    /// Return all RIP-relative [`DataXref`]s referencing `target_rva`.
    pub fn xrefs_to(&self, target_rva: u32) -> Vec<&DataXref> {
        self.xrefs_by_target
            .get(target_rva)
            .iter()
            .map(|&i| &self.data_xrefs[i as usize])
            .collect()
    }

    /// Return all RIP-relative [`DataXref`]s originating inside `func_rva` (primary + cold chunks).
    pub fn xrefs_from(&self, func_rva: u32) -> Vec<&DataXref> {
        self.xrefs_by_func
            .get(&func_rva)
            .map(|&(start, end)| {
                self.data_xrefs[start as usize..end as usize]
                    .iter()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Find all pre-scanned strings containing `substr` (case-sensitive) paired with all
    /// RIP-relative [`DataXref`]s targeting each string.
    pub fn string_xrefs<'a>(
        &'a self,
        pe: &Pe64,
        substr: &str,
    ) -> Vec<(StringLiteral, Vec<&'a DataXref>)> {
        pe.find_strings(substr)
            .into_iter()
            .map(|lit| (lit.clone(), self.xrefs_to(lit.rva)))
            .collect()
    }

    /// Find all pre-scanned strings containing `substr` (ASCII case-insensitive) paired with all
    /// RIP-relative [`DataXref`]s targeting each string.
    pub fn string_xrefs_ci<'a>(
        &'a self,
        pe: &Pe64,
        substr: &str,
    ) -> Vec<(StringLiteral, Vec<&'a DataXref>)> {
        pe.find_strings_ci(substr)
            .into_iter()
            .map(|lit| (lit.clone(), self.xrefs_to(lit.rva)))
            .collect()
    }

    /// Return all unique [`StringLiteral`]s referenced via RIP-relative xrefs inside `func_rva`.
    pub fn strings_referenced_by<'a>(&self, pe: &'a Pe64, func_rva: u32) -> Vec<&'a StringLiteral> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for xref in self.xrefs_from(func_rva) {
            if xref.kind == XrefKind::StringRef && seen.insert(xref.target_rva) {
                if let Some(lit) = pe.string_at(xref.target_rva) {
                    out.push(lit);
                }
            }
        }
        out.sort_unstable_by_key(|s| s.rva);
        out
    }

    // -----------------------------------------------------------------------
    // Indirect Calls & Virtual Dispatch
    // -----------------------------------------------------------------------

    /// Return all classified non-IAT indirect calls/jumps inside `func_rva`.
    pub fn indirect_calls_in(&self, func_rva: u32) -> Vec<&IndirectCallSite> {
        self.indirect_by_func
            .get(&func_rva)
            .map(|&(start, end)| {
                self.indirect_calls[start as usize..end as usize]
                    .iter()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// O(1) lookup of an [`IndirectCallSite`] by its instruction RVA.
    pub fn indirect_call_at(&self, site_rva: u32) -> Option<&IndirectCallSite> {
        self.indirect_by_site
            .get(&site_rva)
            .and_then(|&idx| self.indirect_calls.get(idx))
    }

    /// Return a slice of all classified non-IAT indirect calls/jumps in the image.
    pub fn all_indirect_calls(&self) -> &[IndirectCallSite] {
        &self.indirect_calls
    }

    /// Return all virtual-dispatch indirect call/jump sites (`IndirectKind::VtableSlot`)
    /// matching byte offset `slot_offset` (e.g. `0`, `8`, `16`, `24`).
    pub fn vtable_slot_callsites(&self, slot_offset: i64) -> Vec<&IndirectCallSite> {
        self.indirect_calls
            .iter()
            .filter(|c| c.kind == IndirectKind::VtableSlot && c.slot_offset == Some(slot_offset))
            .collect()
    }

    // -----------------------------------------------------------------------
    // Intra-Function Branches & Hook-Audit Helpers
    // -----------------------------------------------------------------------

    /// Return all intra-function branch instructions (`jcc` / internal `jmp`) inside `func_rva`.
    pub fn intra_branches_in(&self, func_rva: u32) -> Vec<&IntraBranch> {
        self.intra_branches_by_func
            .get(&func_rva)
            .map(|&(start, end)| {
                self.intra_branches[start as usize..end as usize]
                    .iter()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Return the sorted, deduplicated set of all intra-function branch target RVAs inside `func_rva`.
    pub fn intra_branch_targets(&self, func_rva: u32) -> Vec<u32> {
        let mut targets: Vec<u32> = self
            .intra_branches_in(func_rva)
            .into_iter()
            .map(|b| b.target_rva)
            .collect();
        targets.sort_unstable();
        targets.dedup();
        targets
    }

    /// Return all code references landing inside the half-open window `[start_rva, end_rva)`
    /// for `func_rva` — specifically:
    /// - Every intra-function branch inside `func_rva` targeting `[start_rva, end_rva)`
    ///   (including loops back to offset `0` or mid-prologue offsets like `+2`), AND
    /// - Every external direct call, tail call, or `CodeAddrTaken` targeting a strictly interior
    ///   address `rva != func_rva` inside `[start_rva, end_rva)`.
    ///
    /// Designed for `hookaudit` prologue steal-window validation (e.g. 5-byte / 14-byte detours).
    pub fn code_refs_into_range(
        &self,
        func_rva: u32,
        start_rva: u32,
        end_rva: u32,
    ) -> Vec<CodeRef> {
        if start_rva >= end_rva {
            return Vec::new();
        }

        let mut refs = Vec::new();

        // 1. Intra-function branches inside `func_rva` targeting `[start_rva, end_rva)`.
        for br in self.intra_branches_in(func_rva) {
            if br.target_rva >= start_rva && br.target_rva < end_rva {
                refs.push(CodeRef {
                    from_func_rva: br.func_rva,
                    site_rva: br.site_rva,
                    target_rva: br.target_rva,
                    kind: if br.is_conditional {
                        CodeRefKind::IntraConditionalBranch
                    } else {
                        CodeRefKind::IntraUnconditionalBranch
                    },
                });
            }
        }

        // 2. External calls/tail-calls/addr-taken targeting strictly interior addresses (`!= func_rva`).
        if end_rva - start_rva <= 256 {
            for rva in start_rva..end_rva {
                if rva == func_rva {
                    continue;
                }
                for edge in self.callers(rva) {
                    let target = if edge.callee_rva == rva {
                        edge.callee_rva
                    } else {
                        edge.raw_target_rva
                    };
                    let kind = match edge.kind {
                        CallKind::TailCall | CallKind::ImportTail => CodeRefKind::ExternalTailCall,
                        CallKind::DirectCall | CallKind::ImportCall => {
                            CodeRefKind::ExternalDirectCall
                        }
                    };
                    refs.push(CodeRef {
                        from_func_rva: edge.caller_rva,
                        site_rva: edge.site_rva,
                        target_rva: target,
                        kind,
                    });
                }
                for xref in self.addr_taken_by(rva) {
                    refs.push(CodeRef {
                        from_func_rva: xref.func_rva,
                        site_rva: xref.site_rva,
                        target_rva: xref.target_rva,
                        kind: CodeRefKind::ExternalCodeAddrTaken,
                    });
                }
            }
        } else {
            for edge in &self.call_edges {
                let hit = if edge.callee_rva >= start_rva
                    && edge.callee_rva < end_rva
                    && edge.callee_rva != func_rva
                {
                    Some(edge.callee_rva)
                } else if edge.raw_target_rva >= start_rva
                    && edge.raw_target_rva < end_rva
                    && edge.raw_target_rva != func_rva
                {
                    Some(edge.raw_target_rva)
                } else {
                    None
                };
                if let Some(target_rva) = hit {
                    let kind = match edge.kind {
                        CallKind::TailCall | CallKind::ImportTail => CodeRefKind::ExternalTailCall,
                        CallKind::DirectCall | CallKind::ImportCall => {
                            CodeRefKind::ExternalDirectCall
                        }
                    };
                    refs.push(CodeRef {
                        from_func_rva: edge.caller_rva,
                        site_rva: edge.site_rva,
                        target_rva,
                        kind,
                    });
                }
            }
            for xref in &self.data_xrefs {
                if xref.kind == XrefKind::CodeAddrTaken
                    && xref.target_rva >= start_rva
                    && xref.target_rva < end_rva
                    && xref.target_rva != func_rva
                {
                    refs.push(CodeRef {
                        from_func_rva: xref.func_rva,
                        site_rva: xref.site_rva,
                        target_rva: xref.target_rva,
                        kind: CodeRefKind::ExternalCodeAddrTaken,
                    });
                }
            }
        }

        refs.sort_unstable();
        refs.dedup();
        refs
    }

    // -----------------------------------------------------------------------
    // ICF Duplicate Clustering
    // -----------------------------------------------------------------------

    /// Return all exact byte-identical ICF duplicate groups (`byte_len > 3`).
    pub fn icf_groups(&self) -> &[IcfGroup] {
        &self.icf_groups
    }

    /// Return all RIP-displacement-masked ICF duplicate groups (`byte_len > 3`).
    pub fn masked_icf_groups(&self) -> &[IcfGroup] {
        &self.masked_icf_groups
    }

    /// Return the exact ICF duplicate group containing `primary_rva`, if any.
    pub fn icf_group_for(&self, primary_rva: u32) -> Option<&IcfGroup> {
        let group_id = self.func(primary_rva)?.icf_group_id?;
        self.icf_groups.get(group_id)
    }

    /// Return the RIP-displacement-masked ICF duplicate group containing `primary_rva`, if any.
    pub fn masked_icf_group_for(&self, primary_rva: u32) -> Option<&IcfGroup> {
        let group_id = self.func(primary_rva)?.masked_icf_group_id?;
        self.masked_icf_groups.get(group_id)
    }
}

fn enumerate_dag_paths(
    cur: u32,
    dst: u32,
    dag: &HashMap<u32, Vec<u32>>,
    path: &mut Vec<u32>,
    out: &mut Vec<Vec<u32>>,
    max_paths: usize,
) {
    if out.len() >= max_paths {
        return;
    }
    if cur == dst {
        out.push(path.clone());
        return;
    }
    if let Some(nexts) = dag.get(&cur) {
        for &n in nexts {
            if out.len() >= max_paths {
                break;
            }
            path.push(n);
            enumerate_dag_paths(n, dst, dag, path, out, max_paths);
            path.pop();
        }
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

    /// Construct a minimal valid synthetic PE32+ image in memory for focused unit tests.
    /// Layout:
    ///   - Headers: 0x000..0x200
    ///   - `.text`  at RVA 0x1000 (file 0x200..0x600)
    ///   - `.rdata` at RVA 0x2000 (file 0x600..0xA00)
    ///   - `.pdata` at RVA 0x3000 (file 0xA00..0xC00)
    ///   - `.xdata` at RVA 0x4000 (file 0xC00..0xE00)
    fn build_synthetic_pe(
        text: &[u8],
        rdata: &[u8],
        pdata_entries: &[(u32, u32, u32)],
        xdata: &[u8],
        entry_point_rva: u32,
    ) -> Pe64 {
        let image_base: u64 = 0x1_4000_0000;
        let mut buf = vec![0u8; 0xE00];

        // DOS header
        buf[0..2].copy_from_slice(&DOS_MAGIC.to_le_bytes());
        let e_lfanew: u32 = 0x80;
        buf[0x3C..0x40].copy_from_slice(&e_lfanew.to_le_bytes());

        // PE signature
        let pe_off = e_lfanew as usize;
        buf[pe_off..pe_off + 4].copy_from_slice(&PE_SIGNATURE.to_le_bytes());

        // COFF header (20B)
        let coff = pe_off + 4;
        buf[coff..coff + 2].copy_from_slice(&IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
        buf[coff + 2..coff + 4].copy_from_slice(&4u16.to_le_bytes()); // 4 sections
        let size_of_opt: u16 = 240;
        buf[coff + 16..coff + 18].copy_from_slice(&size_of_opt.to_le_bytes());

        // Optional header (PE32+)
        let opt = coff + 20;
        buf[opt..opt + 2].copy_from_slice(&PE32PLUS_MAGIC.to_le_bytes());
        buf[opt + 16..opt + 20].copy_from_slice(&entry_point_rva.to_le_bytes());
        buf[opt + 24..opt + 32].copy_from_slice(&image_base.to_le_bytes());
        buf[opt + 56..opt + 60].copy_from_slice(&0x5000u32.to_le_bytes()); // SizeOfImage
        buf[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfHeaders
        buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes

        // Exception directory (index 3 -> .pdata)
        let pdata_bytes_len = (pdata_entries.len() * 12) as u32;
        let exc_dir = opt + 112 + 3 * 8;
        if pdata_bytes_len > 0 {
            buf[exc_dir..exc_dir + 4].copy_from_slice(&0x3000u32.to_le_bytes());
            buf[exc_dir + 4..exc_dir + 8].copy_from_slice(&pdata_bytes_len.to_le_bytes());
        }

        // Section headers (4 * 40B starting at opt + 240 = 0x188)
        let sec_base = opt + size_of_opt as usize;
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
            0x200,
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
        );
        write_sec(
            &mut buf,
            1,
            b".rdata",
            0x400,
            0x2000,
            0x400,
            0x600,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        );
        write_sec(
            &mut buf,
            2,
            b".pdata",
            0x200,
            0x3000,
            0x200,
            0xA00,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        );
        write_sec(
            &mut buf,
            3,
            b".xdata",
            0x200,
            0x4000,
            0x200,
            0xC00,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        );

        buf[0x200..0x200 + text.len()].copy_from_slice(text);
        buf[0x600..0x600 + rdata.len()].copy_from_slice(rdata);
        for (i, &(b, e, u)) in pdata_entries.iter().enumerate() {
            let off = 0xA00 + i * 12;
            buf[off..off + 4].copy_from_slice(&b.to_le_bytes());
            buf[off + 4..off + 8].copy_from_slice(&e.to_le_bytes());
            buf[off + 8..off + 12].copy_from_slice(&u.to_le_bytes());
        }
        buf[0xC00..0xC00 + xdata.len()].copy_from_slice(xdata);

        Pe64::from_bytes(buf).expect("valid synthetic PE64")
    }

    #[test]
    fn unwraps_transparent_jmp_thunk_chain_and_tracks_diamond_shortest_paths() {
        // Layout in .text (base RVA 0x1000):
        //   0x1000 (src):    call 0x1020 (left); call 0x1040 (thunk -> right); ret
        //   0x1020 (left):   call 0x1060 (dst); ret
        //   0x1040 (thunk):  jmp 0x1050 (right)
        //   0x1050 (right):  call 0x1060 (dst); ret
        //   0x1060 (dst):    mov eax, 42; ret
        let mut text = vec![0xCCu8; 0x100];

        // 0x1000: e8 1b 00 00 00 (call 0x1020); e8 36 00 00 00 (call 0x1040); c3
        text[0x00..0x0B].copy_from_slice(&[
            0xE8, 0x1B, 0x00, 0x00, 0x00, // call 0x1020
            0xE8, 0x36, 0x00, 0x00, 0x00, // call 0x1040 (thunk)
            0xC3, // ret
        ]);
        // 0x1020: e8 3b 00 00 00 (call 0x1060); c3
        text[0x20..0x26].copy_from_slice(&[0xE8, 0x3B, 0x00, 0x00, 0x00, 0xC3]);
        // 0x1040 (thunk): e9 0b 00 00 00 (jmp 0x1050)
        text[0x40..0x45].copy_from_slice(&[0xE9, 0x0B, 0x00, 0x00, 0x00]);
        // 0x1050 (right): e8 0b 00 00 00 (call 0x1060); c3
        text[0x50..0x56].copy_from_slice(&[0xE8, 0x0B, 0x00, 0x00, 0x00, 0xC3]);
        // 0x1060 (dst): b8 2a 00 00 00 c3
        text[0x60..0x66].copy_from_slice(&[0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3]);

        let xdata = [0x01u8, 0x00, 0x00, 0x00];
        let pdata = [
            (0x1000, 0x100B, 0x4000),
            (0x1020, 0x1026, 0x4000),
            (0x1040, 0x1045, 0x4000),
            (0x1050, 0x1056, 0x4000),
            (0x1060, 0x1066, 0x4000),
        ];

        let pe = build_synthetic_pe(&text, &[], &pdata, &xdata, 0x1000);
        let cg = CallGraph::build(&pe);

        // Thunk 0x1040 is identified as transparent JMP thunk -> 0x1050.
        let thunk_fn = cg.func(0x1040).expect("thunk func");
        assert!(thunk_fn.is_thunk);
        assert_eq!(thunk_fn.thunk_target, Some(ThunkTarget::Function(0x1050)));

        // Direct call from 0x1000 -> 0x1040 unwraps to callee 0x1050 while preserving raw_target 0x1040.
        let calls = cg.calls_from(0x1000);
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[1].raw_target_rva, 0x1040);
        assert_eq!(calls[1].callee_rva, 0x1050);
        assert!(calls[1].via_thunk);
        assert_eq!(calls[1].kind, CallKind::DirectCall);

        // Both shortest paths through left (0x1020) and unwrapped right (0x1050) have length 2!
        let paths = cg.shortest_paths(0x1000, 0x1060, 4, 10);
        assert_eq!(
            paths,
            vec![vec![0x1000, 0x1020, 0x1060], vec![0x1000, 0x1050, 0x1060]]
        );

        // max_paths truncation respects lexicographic order.
        assert_eq!(
            cg.shortest_paths(0x1000, 0x1060, 4, 1),
            vec![vec![0x1000, 0x1020, 0x1060]]
        );

        // Serde JSON roundtrip preserves full equality AND rebuilt query indices.
        let json = cg.to_json().expect("serialize CallGraph");
        let restored = CallGraph::from_json(&json).expect("deserialize CallGraph");
        assert_eq!(cg, restored);
        assert_eq!(restored.shortest_paths(0x1000, 0x1060, 4, 10), paths);
        assert_eq!(restored.func_containing(0x1063).map(|f| f.primary_rva), Some(0x1060));
    }

    #[test]
    fn classifies_all_indirect_call_kinds_and_nearby_vtable_store() {
        // .text (0x1000):
        //   0x1000: lea rax, [rip + 0x0FF9]  -> RVA 0x2000 (vtable in .rdata)  (7B: 0x1000..0x1007)
        //   0x1007: mov [rcx + 0x10], rax                                      (4B: 0x1007..0x100B)
        //   0x100B: call qword ptr [rax + 0x18]  -> VtableSlot (offset 24)     (3B: 0x100B..0x100E)
        //   0x100E: call qword ptr [rip + 0x0FEC] -> RVA 0x2000 (RipMem)       (6B: 0x100E..0x1014)
        //   0x1014: call r10                      -> RegDirect                 (3B: 0x1014..0x1017)
        //   0x1017: call qword ptr [rsp + 0x20]   -> OtherMem (stack slot)     (4B: 0x1017..0x101B)
        //   0x101B: jmp qword ptr [rax + rcx*8]   -> OtherMem (indexed, tail)  (3B: 0x101B..0x101E)
        let mut text = vec![0xCCu8; 0x40];
        let code: &[u8] = &[
            0x48, 0x8D, 0x05, 0xF9, 0x0F, 0x00, 0x00, // 0x1000: lea rax, [rip+0xFF9] -> 0x2000
            0x48, 0x89, 0x41, 0x10, // 0x1007: mov [rcx+0x10], rax
            0xFF, 0x50, 0x18, // 0x100B: call [rax+0x18]
            0xFF, 0x15, 0xEC, 0x0F, 0x00, 0x00, // 0x100E: call [rip+0xFEC] -> 0x2000
            0x41, 0xFF, 0xD2, // 0x1014: call r10
            0xFF, 0x54, 0x24, 0x20, // 0x1017: call [rsp+0x20]
            0xFF, 0x24, 0xC8, // 0x101B: jmp [rax+rcx*8]
        ];
        text[..code.len()].copy_from_slice(code);

        let rdata = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let xdata = [0x01u8, 0x00, 0x00, 0x00];
        let pdata = [(0x1000, 0x1000 + code.len() as u32, 0x4000)];

        let pe = build_synthetic_pe(&text, &rdata, &pdata, &xdata, 0x1000);
        let cg = CallGraph::build(&pe);

        // Verify RIP-relative lea + nearby store detection.
        let xrefs = cg.xrefs_to(0x2000);
        let lea_xref = xrefs.iter().find(|x| x.is_lea).expect("lea xref to 0x2000");
        assert_eq!(lea_xref.kind, XrefKind::DataRef);
        assert_eq!(lea_xref.dest_reg.as_deref(), Some("rax"));
        assert_eq!(
            lea_xref.stored_to.as_deref(),
            Some(&StoreTarget {
                store_rva: 0x1007,
                base_reg: "rcx".to_string(),
                offset: 0x10,
            })
        );

        // Verify all 5 indirect call/jump sites.
        let indirects = cg.indirect_calls_in(0x1000);
        assert_eq!(indirects.len(), 5);

        assert_eq!(indirects[0].site_rva, 0x100B);
        assert_eq!(indirects[0].kind, IndirectKind::VtableSlot);
        assert_eq!(indirects[0].base_reg.as_deref(), Some("rax"));
        assert_eq!(indirects[0].slot_offset, Some(24));
        assert!(!indirects[0].is_tail);

        assert_eq!(indirects[1].site_rva, 0x100E);
        assert_eq!(indirects[1].kind, IndirectKind::RipMem);
        assert_eq!(indirects[1].rip_target, Some(0x2000));
        assert!(!indirects[1].is_tail);

        assert_eq!(indirects[2].site_rva, 0x1014);
        assert_eq!(indirects[2].kind, IndirectKind::RegDirect);
        assert_eq!(indirects[2].base_reg.as_deref(), Some("r10"));
        assert!(!indirects[2].is_tail);

        assert_eq!(indirects[3].site_rva, 0x1017);
        assert_eq!(indirects[3].kind, IndirectKind::OtherMem);
        assert_eq!(indirects[3].base_reg.as_deref(), Some("rsp"));
        assert_eq!(indirects[3].slot_offset, None);

        assert_eq!(indirects[4].site_rva, 0x101B);
        assert_eq!(indirects[4].kind, IndirectKind::OtherMem);
        assert!(indirects[4].is_tail);

        assert_eq!(cg.vtable_slot_callsites(24).len(), 1);
        assert!(cg.indirect_call_at(0x1014).is_some());
    }

    #[test]
    fn clusters_exact_and_rip_masked_icf_and_ignores_trivial_stubs() {
        // Two 3-byte trivial stubs (`xor eax, eax; ret`) -> MUST be ignored by ICF clustering.
        // Two identical 8-byte RIP-relative functions referencing different `.rdata` slots ->
        //   NOT in exact `icf_groups`, MUST be in `masked_icf_groups`.
        // Two byte-identical 6-byte functions (`mov eax, 0x12345678; ret`) ->
        //   in BOTH exact `icf_groups` and `masked_icf_groups`.
        let mut text = vec![0xCCu8; 0x80];

        // 0x1000 & 0x1010: trivial 3B stubs (xor eax, eax; ret)
        text[0x00..0x03].copy_from_slice(&[0x31, 0xC0, 0xC3]);
        text[0x10..0x13].copy_from_slice(&[0x31, 0xC0, 0xC3]);

        // 0x1020: lea rax, [rip+0x0FD9] (-> 0x2000); ret (8B)
        text[0x20..0x28].copy_from_slice(&[0x48, 0x8D, 0x05, 0xD9, 0x0F, 0x00, 0x00, 0xC3]);
        // 0x1030: lea rax, [rip+0x0FD9] (-> 0x2010); ret (8B, different disp32 if targeting 0x2020!)
        text[0x30..0x38].copy_from_slice(&[0x48, 0x8D, 0x05, 0xE9, 0x0F, 0x00, 0x00, 0xC3]);

        // 0x1040 & 0x1050: exact 6B twins (mov eax, 0x12345678; ret)
        text[0x40..0x46].copy_from_slice(&[0xB8, 0x78, 0x56, 0x34, 0x12, 0xC3]);
        text[0x50..0x56].copy_from_slice(&[0xB8, 0x78, 0x56, 0x34, 0x12, 0xC3]);

        let xdata = [0x01u8, 0x00, 0x00, 0x00];
        let pdata = [
            (0x1000, 0x1003, 0x4000),
            (0x1010, 0x1013, 0x4000),
            (0x1020, 0x1028, 0x4000),
            (0x1030, 0x1038, 0x4000),
            (0x1040, 0x1046, 0x4000),
            (0x1050, 0x1056, 0x4000),
        ];

        let pe = build_synthetic_pe(&text, &[], &pdata, &xdata, 0x1000);
        let cg = CallGraph::build(&pe);

        // Trivial 3B stubs are ignored.
        assert!(cg.icf_group_for(0x1000).is_none());
        assert!(cg.masked_icf_group_for(0x1000).is_none());

        // Exact ICF contains ONLY [0x1040, 0x1050].
        assert_eq!(cg.icf_groups().len(), 1);
        assert_eq!(cg.icf_groups()[0].rvas, vec![0x1040, 0x1050]);
        assert_eq!(cg.icf_groups()[0].byte_len, 6);
        assert!(!cg.icf_groups()[0].masked);

        // Masked ICF contains BOTH [0x1020, 0x1030] (8B) and [0x1040, 0x1050] (6B).
        assert_eq!(cg.masked_icf_groups().len(), 2);
        assert_eq!(cg.masked_icf_groups()[0].rvas, vec![0x1020, 0x1030]);
        assert_eq!(cg.masked_icf_groups()[0].byte_len, 8);
        assert!(cg.masked_icf_groups()[0].masked);
        assert_eq!(cg.masked_icf_groups()[1].rvas, vec![0x1040, 0x1050]);
    }

    /// Build a synthetic PE64 with an Import Directory in `.rdata` (RVA 0x2000) exporting a single
    /// import `test_host.dll!my_import` at IAT slot RVA `0x2100`.
    fn build_synthetic_pe_with_import(
        text: &[u8],
        pdata_entries: &[(u32, u32, u32)],
        xdata: &[u8],
        entry_point_rva: u32,
    ) -> Pe64 {
        let mut rdata = vec![0u8; 0x200];
        // IMAGE_IMPORT_DESCRIPTOR (20B at 0x2000) + 20B zero terminator at 0x2014:
        //   OriginalFirstThunk = 0x2080 (ILT)
        //   Name               = 0x20C0 ("test_host.dll\0")
        //   FirstThunk         = 0x2100 (IAT)
        rdata[0x00..0x04].copy_from_slice(&0x2080u32.to_le_bytes());
        rdata[0x0C..0x10].copy_from_slice(&0x20C0u32.to_le_bytes());
        rdata[0x10..0x14].copy_from_slice(&0x2100u32.to_le_bytes());
        // ILT entry (8B at 0x2080) -> Hint/Name at 0x20E0, followed by 8B zero terminator
        rdata[0x80..0x88].copy_from_slice(&0x20E0u64.to_le_bytes());
        // IAT entry (8B at 0x2100) -> Hint/Name at 0x20E0, followed by 8B zero terminator
        rdata[0x100..0x108].copy_from_slice(&0x20E0u64.to_le_bytes());
        // DLL name at 0x20C0
        let dll = b"test_host.dll\0";
        rdata[0xC0..0xC0 + dll.len()].copy_from_slice(dll);
        // IMAGE_IMPORT_BY_NAME at 0x20E0: hint=0 (2B) + "my_import\0"
        let sym = b"my_import\0";
        rdata[0xE2..0xE2 + sym.len()].copy_from_slice(sym);

        let pe_no_dir = build_synthetic_pe(text, &rdata, pdata_entries, xdata, entry_point_rva);
        let mut raw = pe_no_dir.raw_bytes().to_vec();
        // Patch Import Directory (data directory index 1) at opt + 112 + 8 = 0x80 + 24 + 120 = 0x110.
        let imp_dir = 0x80 + 24 + 112 + 8;
        raw[imp_dir..imp_dir + 4].copy_from_slice(&0x2000u32.to_le_bytes());
        raw[imp_dir + 4..imp_dir + 8].copy_from_slice(&40u32.to_le_bytes());
        Pe64::from_bytes(raw).expect("valid synthetic PE64 with imports")
    }

    #[test]
    fn unwraps_iat_thunks_and_chained_jmp_to_iat_thunks() {
        // .text (0x1000):
        //   0x1000 (caller_direct_thunk): call 0x1040 (iat_thunk); ret
        //   0x1010 (caller_chain_thunk):  call 0x1030 (jmp_thunk -> iat_thunk); ret
        //   0x1020 (tail_to_iat_thunk):   jmp  0x1040 (iat_thunk)
        //   0x1030 (jmp_thunk):           jmp  0x1040 (iat_thunk)
        //   0x1040 (iat_thunk):           jmp  qword ptr [rip + 0x10BA] (-> IAT 0x2100)
        //   (No .pdata for iat_thunk 0x1040 -> also verifies inferred IAT thunk discovery!)
        let mut text = vec![0xCCu8; 0x80];
        // 0x1000: call 0x1040 (next_ip = 0x1005 -> disp = 0x3B); ret
        text[0x00..0x06].copy_from_slice(&[0xE8, 0x3B, 0x00, 0x00, 0x00, 0xC3]);
        // 0x1010: call 0x1030 (next_ip = 0x1015 -> disp = 0x1B); ret
        text[0x10..0x16].copy_from_slice(&[0xE8, 0x1B, 0x00, 0x00, 0x00, 0xC3]);
        // 0x1020: nop; jmp 0x1040 (next_ip = 0x1026 -> disp = 0x1A) -> non-thunk tail caller
        text[0x20..0x26].copy_from_slice(&[0x90, 0xE9, 0x1A, 0x00, 0x00, 0x00]);
        // 0x1030: jmp 0x1040 (next_ip = 0x1035 -> disp = 0x0B)
        text[0x30..0x35].copy_from_slice(&[0xE9, 0x0B, 0x00, 0x00, 0x00]);
        // 0x1040: jmp qword ptr [rip + 0x10BA] (next_ip = 0x1046 -> 0x1046 + 0x10BA = 0x2100)
        text[0x40..0x46].copy_from_slice(&[0xFF, 0x25, 0xBA, 0x10, 0x00, 0x00]);

        let xdata = [0x01u8, 0x00, 0x00, 0x00];
        let pdata = [
            (0x1000, 0x1006, 0x4000),
            (0x1010, 0x1016, 0x4000),
            (0x1020, 0x1026, 0x4000),
            (0x1030, 0x1035, 0x4000),
        ];

        let pe = build_synthetic_pe_with_import(&text, &pdata, &xdata, 0x1000);
        assert!(pe.import_at_iat(0x2100).is_some());

        let cg = CallGraph::build(&pe);

        // Inferred IAT thunk at 0x1040 is discovered and classified as ThunkTarget::Import.
        let iat_thunk = cg.func(0x1040).expect("inferred IAT thunk at 0x1040");
        assert!(iat_thunk.is_leaf_inferred);
        assert!(iat_thunk.is_thunk);
        assert!(matches!(iat_thunk.thunk_target, Some(ThunkTarget::Import(_))));

        // Direct call through IAT thunk unwraps to ImportCall.
        let e0 = &cg.calls_from(0x1000)[0];
        assert_eq!(e0.kind, CallKind::ImportCall);
        assert_eq!(e0.raw_target_rva, 0x1040);
        assert_eq!(e0.callee_rva, 0x2100);
        assert!(e0.via_thunk);
        assert_eq!(
            e0.import.as_deref().map(ResolvedImport::display_name).as_deref(),
            Some("test_host.dll!my_import")
        );

        // Chained call through jmp_thunk -> iat_thunk unwraps transitively to ImportCall.
        let e1 = &cg.calls_from(0x1010)[0];
        assert_eq!(e1.kind, CallKind::ImportCall);
        assert_eq!(e1.raw_target_rva, 0x1030);
        assert_eq!(e1.callee_rva, 0x2100);
        assert!(e1.via_thunk);

        // Tail jump to IAT thunk unwraps to ImportTail.
        let e2 = &cg.calls_from(0x1020)[0];
        assert_eq!(e2.kind, CallKind::ImportTail);
        assert_eq!(e2.raw_target_rva, 0x1040);
        assert_eq!(e2.callee_rva, 0x2100);
        assert!(e2.via_thunk);

        // Case-insensitive DLL lookup finds all import callers (including the thunks themselves).
        let imp_callers = cg.callers_of_import("TEST_HOST.DLL", "my_import");
        assert!(imp_callers.iter().any(|e| e.caller_rva == 0x1000));
        assert!(imp_callers.iter().any(|e| e.caller_rva == 0x1010));
        assert!(imp_callers.iter().any(|e| e.caller_rva == 0x1020));
        // Direct callers lookup works on BOTH IAT slot 0x2100 AND raw thunk 0x1040.
        assert!(cg.callers(0x2100).iter().any(|e| e.caller_rva == 0x1000));
        assert!(cg.callers(0x1040).iter().any(|e| e.caller_rva == 0x1000));
    }

    #[test]
    fn bounds_inferred_leaf_across_early_ret_and_discovers_transitive_leaf() {
        // .text (0x1000):
        //   0x1000 (root, .pdata): call 0x1020 (leaf_a); ret
        //   0x1020 (leaf_a, NO .pdata):
        //     test ecx, ecx      ; 85 c9       (0x1020..0x1022)
        //     jz   +0x06         ; 74 06       (0x1022..0x1024 -> target 0x102A!)
        //     mov  eax, 1        ; b8 01000000 (0x1024..0x1029)
        //     ret                ; c3          (0x1029..0x102A -> EARLY ret, must NOT stop!)
        //     call 0x1040        ; e8 11000000 (0x102A..0x102F -> transitive leaf_b!)
        //     ret                ; c3          (0x102F..0x1030 -> real end!)
        //   0x1040 (leaf_b, NO .pdata):
        //     lea eax, [rcx+5]   ; 8d 41 05
        //     ret                ; c3
        let mut text = vec![0xCCu8; 0x60];
        text[0x00..0x06].copy_from_slice(&[0xE8, 0x1B, 0x00, 0x00, 0x00, 0xC3]);
        text[0x20..0x30].copy_from_slice(&[
            0x85, 0xC9, // test ecx, ecx
            0x74, 0x06, // jz 0x102A
            0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
            0xC3, // early ret
            0xE8, 0x11, 0x00, 0x00, 0x00, // call 0x1040
            0xC3, // final ret
        ]);
        text[0x40..0x44].copy_from_slice(&[0x8D, 0x41, 0x05, 0xC3]);

        let xdata = [0x01u8, 0x00, 0x00, 0x00];
        let pdata = [(0x1000, 0x1006, 0x4000)];
        let pe = build_synthetic_pe(&text, &[], &pdata, &xdata, 0x1000);
        let cg = CallGraph::build(&pe);

        let leaf_a = cg.func(0x1020).expect("inferred leaf_a");
        assert!(leaf_a.is_leaf_inferred);
        assert_eq!(leaf_a.size_bytes, 16, "must include block after early ret");
        assert_eq!(leaf_a.primary_end(), 0x1030);

        let leaf_b = cg.func(0x1040).expect("transitively inferred leaf_b");
        assert!(leaf_b.is_leaf_inferred);
        assert_eq!(leaf_b.size_bytes, 4);

        assert_eq!(
            cg.shortest_paths(0x1000, 0x1040, 4, 5),
            vec![vec![0x1000, 0x1020, 0x1040]]
        );
    }

    #[test]
    fn handles_recursion_and_thunk_cycles_without_infinite_loops() {
        // Mutual recursion: 0x1000 <-> 0x1020, self-recursion: 0x1000 -> 0x1000,
        // and cyclic transparent thunks: 0x1040 <-> 0x1050.
        let mut text = vec![0xCCu8; 0x80];
        // 0x1000: call 0x1000; call 0x1020; ret
        text[0x00..0x0B].copy_from_slice(&[
            0xE8, 0xFB, 0xFF, 0xFF, 0xFF, // call 0x1000 (self)
            0xE8, 0x16, 0x00, 0x00, 0x00, // call 0x1020
            0xC3,
        ]);
        // 0x1020: call 0x1000; ret
        text[0x20..0x26].copy_from_slice(&[0xE8, 0xDB, 0xFF, 0xFF, 0xFF, 0xC3]);
        // 0x1040: jmp 0x1050
        text[0x40..0x45].copy_from_slice(&[0xE9, 0x0B, 0x00, 0x00, 0x00]);
        // 0x1050: jmp 0x1040
        text[0x50..0x55].copy_from_slice(&[0xE9, 0xEB, 0xFF, 0xFF, 0xFF]);

        let xdata = [0x01u8, 0x00, 0x00, 0x00];
        let pdata = [
            (0x1000, 0x100B, 0x4000),
            (0x1020, 0x1026, 0x4000),
            (0x1040, 0x1045, 0x4000),
            (0x1050, 0x1055, 0x4000),
        ];
        let pe = build_synthetic_pe(&text, &[], &pdata, &xdata, 0x1000);
        let cg = CallGraph::build(&pe);

        let reachable = cg.callees(0x1000, 10);
        assert_eq!(reachable.len(), 2);
        assert!(reachable.iter().any(|n| n.rva == 0x1000 && n.depth == 1));
        assert!(reachable.iter().any(|n| n.rva == 0x1020 && n.depth == 1));
        assert_eq!(cg.shortest_paths(0x1000, 0x1000, 5, 5), vec![vec![0x1000]]);
        assert_eq!(
            cg.shortest_paths(0x1000, 0x1020, 5, 5),
            vec![vec![0x1000, 0x1020]]
        );
        // Thunk cycle resolves cleanly without hanging.
        assert!(cg.func(0x1040).unwrap().is_thunk);
        assert!(cg.func(0x1050).unwrap().is_thunk);
    }

    #[test]
    fn code_refs_into_range_tracks_intra_branches_and_excludes_entry_calls() {
        // 0x1000 (caller): call 0x1020 (normal entry call to target); ret
        // 0x1020 (target):
        //   0x1020: dec ecx      ; ff c9  (2B)
        //   0x1022: jnz 0x1020   ; 75 fc  (2B -> intra-function branch back to offset +0!)
        //   0x1024: ret          ; c3     (1B)
        let mut text = vec![0xCCu8; 0x40];
        text[0x00..0x06].copy_from_slice(&[0xE8, 0x1B, 0x00, 0x00, 0x00, 0xC3]);
        text[0x20..0x25].copy_from_slice(&[0xFF, 0xC9, 0x75, 0xFC, 0xC3]);

        let xdata = [0x01u8, 0x00, 0x00, 0x00];
        let pdata = [(0x1000, 0x1006, 0x4000), (0x1020, 0x1025, 0x4000)];
        let pe = build_synthetic_pe(&text, &[], &pdata, &xdata, 0x1000);
        let cg = CallGraph::build(&pe);

        let refs = cg.code_refs_into_range(0x1020, 0x1020, 0x1025);
        // Only the intra-function loop back to 0x1020 is reported; normal external `call 0x1020` is NOT.
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].from_func_rva, 0x1020);
        assert_eq!(refs[0].site_rva, 0x1022);
        assert_eq!(refs[0].target_rva, 0x1020);
        assert_eq!(refs[0].kind, CodeRefKind::IntraConditionalBranch);
    }

    #[test]
    fn discovers_padded_gap_leaves_and_rejects_zero_or_privileged_bytes() {
        let mut text = vec![0xCCu8; 0x100];
        // 0x1010 (preceded by 0xCC padding): valid leaf `mov eax, ecx; add eax, 5; ret`.
        text[0x10..0x16].copy_from_slice(&[0x89, 0xC8, 0x83, 0xC0, 0x05, 0xC3]);
        // 0x1020 (preceded by 0xCC): privileged `cli; ret` — must reject.
        text[0x20..0x22].copy_from_slice(&[0xFA, 0xC3]);
        // 0x1030 (preceded by 0xCC): privileged `hlt; ret` — must reject.
        text[0x30..0x32].copy_from_slice(&[0xF4, 0xC3]);
        // 0x1040..0x1060: 0x00 zero padding followed by `mov eax, ecx; ret` at 0x1060 — must reject.
        text[0x40..0x60].fill(0x00);
        text[0x60..0x63].copy_from_slice(&[0x89, 0xC8, 0xC3]);
        // 0x1070 (preceded by 0x90 padding): valid leaf `sub rsp, 0x28; add rsp, 0x28; ret`.
        text[0x63..0x70].fill(0x90);
        text[0x70..0x79].copy_from_slice(&[0x48, 0x83, 0xEC, 0x28, 0x48, 0x83, 0xC4, 0x28, 0xC3]);

        let pe = build_synthetic_pe(&text, &[], &[], &[], 0);
        let default_cg = CallGraph::build(&pe);
        assert!(default_cg.func(0x1010).is_none());
        assert!(default_cg.func(0x1070).is_none());
        assert_eq!(default_cg.summary().unreferenced_gap_count, 0);

        let cg = CallGraph::build_with_options(
            &pe,
            &GraphBuildOptions {
                include_unreferenced: true,
                ..GraphBuildOptions::default()
            },
        );
        assert!(cg
            .func(0x1010)
            .is_some_and(|f| f.is_leaf_inferred && f.provenance == FunctionProvenance::UnreferencedGap));
        assert!(cg
            .func(0x1070)
            .is_some_and(|f| f.is_leaf_inferred && f.provenance == FunctionProvenance::UnreferencedGap));
        assert_eq!(cg.summary().unreferenced_gap_count, 2);
        assert!(cg.func(0x1020).is_none());
        assert!(cg.func(0x1030).is_none());
        assert!(cg.func(0x1040).is_none());
        assert!(cg.func(0x1060).is_none());
    }

    #[test]
    fn classifies_non_cfg_register_loaded_vtable_call_and_rejects_stack_or_single_deref() {
        let mut text = vec![0xCCu8; 0x60];
        // 0x1000: mov rax, [rcx]; mov r8, [rax+0x48]; call r8; ret
        text[0x00..0x0B].copy_from_slice(&[
            0x48, 0x8B, 0x01, // mov rax, [rcx]
            0x4C, 0x8B, 0x40, 0x48, // mov r8, [rax+0x48]
            0x41, 0xFF, 0xD0, // call r8
            0xC3, // ret
        ]);
        // 0x1020: mov rax, [rdx+0x10]; jmp rax (single deref stored fn ptr -> RegDirect)
        text[0x20..0x26].copy_from_slice(&[
            0x48, 0x8B, 0x42, 0x10, // mov rax, [rdx+0x10]
            0xFF, 0xE0, // jmp rax
        ]);
        // 0x1040: mov rax, [rsp+0x20]; mov r8, [rax+0x10]; call r8; ret (stack base -> RegDirect)
        text[0x40..0x4D].copy_from_slice(&[
            0x48, 0x8B, 0x44, 0x24, 0x20, // mov rax, [rsp+0x20]
            0x4C, 0x8B, 0x40, 0x10, // mov r8, [rax+0x10]
            0x41, 0xFF, 0xD0, // call r8
            0xC3, // ret
        ]);

        let xdata = [0x01u8, 0x00, 0x00, 0x00];
        let pdata = [
            (0x1000, 0x100B, 0x4000),
            (0x1020, 0x1026, 0x4000),
            (0x1040, 0x104D, 0x4000),
        ];
        let pe = build_synthetic_pe(&text, &[], &pdata, &xdata, 0x1000);
        let cg = CallGraph::build(&pe);

        let v1 = cg.indirect_calls_in(0x1000);
        assert_eq!(v1.len(), 1);
        assert_eq!(v1[0].kind, IndirectKind::VtableSlot);
        assert_eq!(v1[0].base_reg.as_deref(), Some("rax"));
        assert_eq!(v1[0].slot_offset, Some(0x48));

        let v2 = cg.indirect_calls_in(0x1020);
        assert_eq!(v2.len(), 1);
        assert_eq!(v2[0].kind, IndirectKind::RegDirect);

        let v3 = cg.indirect_calls_in(0x1040);
        assert_eq!(v3.len(), 1);
        assert_eq!(v3[0].kind, IndirectKind::RegDirect);
    }
}
