//! Dynamic `trace.edge.v1` JSONL parser and static+dynamic call-graph merger with
//! edge provenance classification, RTTI `rcx_col_rva` concrete-class annotation,
//! indirect-callsite resolution summaries, hook coverage reporting, and fused path queries.

use std::collections::hash_map::RandomState;
use std::collections::VecDeque;
use std::fs;
use std::path::Path;

use graph::{CallGraph, CallKind, IndirectKind, ResolvedImport};
use hashbrown::{HashMap as FastMap, HashSet as FastSet};
use pe64::Pe64;
use rtti::RttiIndex;
use serde::{Deserialize, Serialize};

use crate::TraceError;

/// Expected `schema` field on every line of a `trace.edge.v1` JSONL file.
pub const TRACE_EDGE_SCHEMA_V1: &str = "trace.edge.v1";

type U32Map<V> = FastMap<u32, V, RandomState>;
type EdgeKey = (u32, u32, u32);
type EdgeMap<V> = FastMap<EdgeKey, V, RandomState>;

#[inline]
fn new_u32_map<V>(cap: usize) -> U32Map<V> {
    FastMap::with_capacity_and_hasher(cap, RandomState::new())
}

#[inline]
fn new_edge_map<V>(cap: usize) -> EdgeMap<V> {
    FastMap::with_capacity_and_hasher(cap, RandomState::new())
}

/// One dynamically observed call edge parsed from a `trace.edge.v1` JSONL line.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TraceEdge {
    pub schema: String,
    pub caller_rva: u32,
    pub callsite_rva: u32,
    pub callee_rva: u32,
    pub kind: String,
    pub count: u64,
    #[serde(default)]
    pub rcx_col_rva: Option<u32>,
    #[serde(default)]
    pub note: Option<String>,
}

/// Parse a `trace.edge.v1` JSONL string into [`TraceEdge`] records, skipping blank lines
/// and validating the `schema` tag on every record.
pub fn parse_trace_jsonl(input: &str) -> Result<Vec<TraceEdge>, TraceError> {
    let mut edges = Vec::new();
    for (idx, raw_line) in input.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let edge: TraceEdge =
            serde_json::from_str(line).map_err(|source| TraceError::JsonlParse {
                line: line_no,
                source,
            })?;
        if edge.schema != TRACE_EDGE_SCHEMA_V1 {
            return Err(TraceError::InvalidSchema {
                line: line_no,
                expected: TRACE_EDGE_SCHEMA_V1.to_string(),
                found: edge.schema,
            });
        }
        edges.push(edge);
    }
    Ok(edges)
}

/// Read and parse a `trace.edge.v1` JSONL file from disk.
pub fn parse_trace_jsonl_file(path: impl AsRef<Path>) -> Result<Vec<TraceEdge>, TraceError> {
    let content = fs::read_to_string(path.as_ref())?;
    parse_trace_jsonl(&content)
}

/// Provenance classification of an edge in [`MergedCallGraph`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum EdgeProvenance {
    /// Static direct `call rel32` (not observed in dynamic trace).
    StaticDirect,
    /// Static inter-function tail `jmp` (not observed in dynamic trace).
    StaticTail,
    /// Static IAT import `call`/`jmp` (not observed in dynamic trace).
    StaticImport,
    /// Static virtual-call candidate recovered via RTTI (not observed in dynamic trace).
    StaticVtableResolved,
    /// Present in static `CallGraph` / `RttiIndex` AND confirmed by dynamic trace observation.
    StaticAndDynamic,
    /// Discovered solely by dynamic trace (absent from static direct/tail/import/vtable edges).
    DynamicOnly,
}

impl EdgeProvenance {
    /// True if this edge has static evidence in `CallGraph` or `RttiIndex`.
    pub const fn is_static(&self) -> bool {
        !matches!(self, Self::DynamicOnly)
    }

    /// True if this edge was observed in the dynamic trace.
    pub const fn is_dynamic(&self) -> bool {
        matches!(self, Self::StaticAndDynamic | Self::DynamicOnly)
    }
}

/// Concrete runtime C++ class resolved from a dynamic trace edge's `rcx_col_rva`
/// via [`RttiIndex::vtable_for_col`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RuntimeRttiClass {
    /// `RTTICompleteObjectLocator` RVA captured at runtime from `*(rcx) - 8`.
    pub col_rva: u32,
    /// Vtable RVA associated with `col_rva`.
    pub vtable_rva: u32,
    /// Exact demangled concrete runtime class name (e.g. `"Derived"`, `"LeafDerived"`).
    pub class_name: String,
    /// Raw mangled MSVC RTTI name (e.g. `".?AVLeafDerived@@"`).
    pub mangled_class_name: String,
    /// Subobject byte offset (`0` = primary vtable, `> 0` = secondary MI base subobject).
    pub subobject_offset: u32,
    /// True if `subobject_offset == 0`.
    pub is_primary: bool,
    /// Demangled secondary base subobject name when `subobject_offset > 0` (e.g. `Some("BaseB")`).
    pub base_subobject: Option<String>,
    /// Number of dynamic trace hits observed with this exact concrete `col_rva`.
    pub observed_count: u64,
}

/// A fused static+dynamic directed call edge inside [`MergedCallGraph`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergedEdge {
    pub caller_rva: u32,
    pub site_rva: u32,
    pub callee_rva: u32,
    pub provenance: EdgeProvenance,
    /// Original static provenance before dynamic confirmation (`None` for `DynamicOnly`).
    pub static_kind: Option<EdgeProvenance>,
    /// Static indirect-call classification at `site_rva`, if `site_rva` is an indirect site.
    pub indirect_kind: Option<IndirectKind>,
    /// Static PE import metadata when this edge targets an IAT slot.
    pub import: Option<ResolvedImport>,
    /// Total dynamically observed execution count (`0` for purely static edges).
    pub dynamic_count: u64,
    /// Distinct dynamic trace `kind` labels recorded for this edge.
    pub dynamic_kinds: Vec<String>,
    /// Static candidate class names from [`RttiIndex::vcall_resolutions`].
    pub static_rtti_classes: Vec<String>,
    /// Concrete runtime class annotations resolved from `rcx_col_rva` via `RttiIndex::vtable_for_col`.
    pub runtime_rtti_classes: Vec<RuntimeRttiClass>,
    /// Any `rcx_col_rva` values from the trace that could not be matched in `RttiIndex`.
    pub unresolved_col_rvas: Vec<u32>,
    /// Dynamic trace notes attached to this edge.
    pub notes: Vec<String>,
}

impl MergedEdge {
    /// Return the deduplicated concrete runtime class names resolved from `rcx_col_rva`.
    pub fn runtime_class_names(&self) -> Vec<&str> {
        let mut names = Vec::new();
        for cls in &self.runtime_rtti_classes {
            if !names.contains(&cls.class_name.as_str()) {
                names.push(cls.class_name.as_str());
            }
        }
        names
    }
}

/// One dynamically observed callee target at a resolved indirect callsite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedTarget {
    pub callee_rva: u32,
    pub symbol_name: Option<String>,
    pub count: u64,
    pub provenance: EdgeProvenance,
    pub runtime_rtti_classes: Vec<RuntimeRttiClass>,
    pub notes: Vec<String>,
}

/// Summary of an indirect call site (`call rax`, `call [rax+off]`, etc.) resolved or narrowed
/// by dynamic trace observations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedIndirectSite {
    pub caller_rva: u32,
    pub caller_symbol: Option<String>,
    pub site_rva: u32,
    pub static_indirect_kind: Option<IndirectKind>,
    pub static_slot_offset: Option<i64>,
    pub static_candidate_count: usize,
    pub total_dynamic_count: u64,
    pub observed_targets: Vec<ObservedTarget>,
}

/// Observation status of a single candidate hook target RVA.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookObservation {
    pub hook_rva: u32,
    pub symbol_name: Option<String>,
    pub observed: bool,
    pub dynamic_incoming_count: u64,
    pub dynamic_outgoing_count: u64,
    pub static_caller_count: usize,
    pub dynamic_caller_count: usize,
}

/// Report classifying candidate hook RVAs into dynamically observed vs dead/unobserved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookCoverageReport {
    pub total_hooks: usize,
    pub observed_count: usize,
    pub unobserved_count: usize,
    pub entries: Vec<HookObservation>,
    pub observed_rvas: Vec<u32>,
    pub unobserved_rvas: Vec<u32>,
}

/// Summary metrics for a [`MergedCallGraph`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergedGraphSummary {
    pub total_edge_count: usize,
    pub static_direct_count: usize,
    pub static_tail_count: usize,
    pub static_import_count: usize,
    pub static_vtable_only_count: usize,
    pub static_and_dynamic_count: usize,
    pub dynamic_only_count: usize,
    pub total_dynamic_hits: u64,
    pub resolved_indirect_site_count: usize,
    pub runtime_rtti_annotated_edge_count: usize,
}

#[derive(Deserialize)]
struct MergedCallGraphSerialized {
    edges: Vec<MergedEdge>,
    resolved_indirect_sites: Vec<ResolvedIndirectSite>,
    newly_discovered_edges: Vec<MergedEdge>,
    known_functions: Vec<u32>,
}

/// Fused static + dynamic call graph combining [`CallGraph`], [`RttiIndex`], and runtime
/// `trace.edge.v1` observations, with `O(1)` caller/callee indices and shortest-path queries.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(from = "MergedCallGraphSerialized")]
pub struct MergedCallGraph {
    /// All fused edges sorted deterministically by `(caller_rva, site_rva, callee_rva)`.
    pub edges: Vec<MergedEdge>,
    /// Indirect callsites that received dynamic target observations, sorted by `(caller_rva, site_rva)`.
    pub resolved_indirect_sites: Vec<ResolvedIndirectSite>,
    /// All [`EdgeProvenance::DynamicOnly`] edges absent from static direct/tail/import/vtable edges.
    pub newly_discovered_edges: Vec<MergedEdge>,
    /// Sorted unique set of all known function RVAs across static analysis and dynamic trace.
    pub known_functions: Vec<u32>,

    #[serde(skip)]
    outgoing: U32Map<Vec<usize>>,
    #[serde(skip)]
    incoming: U32Map<Vec<usize>>,
    #[serde(skip)]
    by_site: U32Map<Vec<usize>>,
    #[serde(skip)]
    resolved_site_by_rva: U32Map<usize>,
}

impl From<MergedCallGraphSerialized> for MergedCallGraph {
    fn from(raw: MergedCallGraphSerialized) -> Self {
        Self::from_parts(
            raw.edges,
            raw.resolved_indirect_sites,
            raw.newly_discovered_edges,
            raw.known_functions,
        )
    }
}

impl PartialEq for MergedCallGraph {
    fn eq(&self, other: &Self) -> bool {
        self.edges == other.edges
            && self.resolved_indirect_sites == other.resolved_indirect_sites
            && self.newly_discovered_edges == other.newly_discovered_edges
            && self.known_functions == other.known_functions
    }
}

impl Eq for MergedCallGraph {}

impl MergedCallGraph {
    fn from_parts(
        edges: Vec<MergedEdge>,
        resolved_indirect_sites: Vec<ResolvedIndirectSite>,
        newly_discovered_edges: Vec<MergedEdge>,
        known_functions: Vec<u32>,
    ) -> Self {
        let mut outgoing = new_u32_map(known_functions.len());
        let mut incoming = new_u32_map(known_functions.len());
        let mut by_site = new_u32_map(edges.len());

        for (idx, edge) in edges.iter().enumerate() {
            outgoing
                .entry(edge.caller_rva)
                .or_insert_with(Vec::new)
                .push(idx);
            incoming
                .entry(edge.callee_rva)
                .or_insert_with(Vec::new)
                .push(idx);
            by_site
                .entry(edge.site_rva)
                .or_insert_with(Vec::new)
                .push(idx);
        }

        let mut resolved_site_by_rva = new_u32_map(resolved_indirect_sites.len());
        for (idx, site) in resolved_indirect_sites.iter().enumerate() {
            resolved_site_by_rva.insert(site.site_rva, idx);
        }

        Self {
            edges,
            resolved_indirect_sites,
            newly_discovered_edges,
            known_functions,
            outgoing,
            incoming,
            by_site,
            resolved_site_by_rva,
        }
    }

    /// Return all fused incoming edges whose target is `target_rva`.
    pub fn callers(&self, target_rva: u32) -> Vec<&MergedEdge> {
        self.incoming
            .get(&target_rva)
            .map(|indices| indices.iter().map(|&i| &self.edges[i]).collect())
            .unwrap_or_default()
    }

    /// Return all fused outgoing edges originating from `func_rva`.
    pub fn callees(&self, func_rva: u32) -> Vec<&MergedEdge> {
        self.outgoing
            .get(&func_rva)
            .map(|indices| indices.iter().map(|&i| &self.edges[i]).collect())
            .unwrap_or_default()
    }

    /// Return all fused edges originating at exact callsite `site_rva`.
    pub fn edges_at_site(&self, site_rva: u32) -> Vec<&MergedEdge> {
        self.by_site
            .get(&site_rva)
            .map(|indices| indices.iter().map(|&i| &self.edges[i]).collect())
            .unwrap_or_default()
    }

    /// Look up the [`ResolvedIndirectSite`] record for `site_rva`, if dynamically observed.
    pub fn resolved_site(&self, site_rva: u32) -> Option<&ResolvedIndirectSite> {
        self.resolved_site_by_rva
            .get(&site_rva)
            .and_then(|&i| self.resolved_indirect_sites.get(i))
    }

    /// Compute a shortest path `[src_rva, ..., dst_rva]` across the fused static+dynamic graph.
    pub fn shortest_path(&self, src_rva: u32, dst_rva: u32) -> Option<Vec<u32>> {
        self.shortest_path_max_depth(src_rva, dst_rva, usize::MAX)
    }

    /// Compute a shortest path `[src_rva, ..., dst_rva]` bounded to at most `max_depth` edges.
    pub fn shortest_path_max_depth(
        &self,
        src_rva: u32,
        dst_rva: u32,
        max_depth: usize,
    ) -> Option<Vec<u32>> {
        if src_rva == dst_rva {
            return Some(vec![src_rva]);
        }
        if max_depth == 0 {
            return None;
        }

        let mut parent: U32Map<u32> = new_u32_map(64);
        let mut depth: U32Map<usize> = new_u32_map(64);
        let mut queue = VecDeque::new();

        depth.insert(src_rva, 0);
        queue.push_back(src_rva);

        while let Some(u) = queue.pop_front() {
            let d = depth[&u];
            if d >= max_depth {
                continue;
            }
            let Some(edge_indices) = self.outgoing.get(&u) else {
                continue;
            };

            let mut neighbors: Vec<u32> = edge_indices
                .iter()
                .map(|&idx| self.edges[idx].callee_rva)
                .collect();
            neighbors.sort_unstable();
            neighbors.dedup();

            for v in neighbors {
                if depth.contains_key(&v) {
                    continue;
                }
                parent.insert(v, u);
                if v == dst_rva {
                    let mut path = vec![dst_rva];
                    let mut cur = dst_rva;
                    while let Some(&prev) = parent.get(&cur) {
                        path.push(prev);
                        cur = prev;
                    }
                    path.reverse();
                    return Some(path);
                }
                depth.insert(v, d + 1);
                queue.push_back(v);
            }
        }

        None
    }

    /// Compute a shortest path from `src_rva` to `dst_rva` returning the exact [`MergedEdge`]
    /// hops along the path.
    pub fn shortest_path_with_edges(
        &self,
        src_rva: u32,
        dst_rva: u32,
    ) -> Option<Vec<&MergedEdge>> {
        let nodes = self.shortest_path(src_rva, dst_rva)?;
        let mut hops = Vec::with_capacity(nodes.len().saturating_sub(1));
        for pair in nodes.windows(2) {
            let (u, v) = (pair[0], pair[1]);
            let best = self
                .outgoing
                .get(&u)?
                .iter()
                .map(|&idx| &self.edges[idx])
                .filter(|e| e.callee_rva == v)
                .min_by_key(|e| (edge_hop_rank(e.provenance), e.site_rva))?;
            hops.push(best);
        }
        Some(hops)
    }

    /// Analyze a list of candidate hook RVAs (or all known functions when `hook_rvas` is `None`)
    /// to flag which targets were observed dynamically vs never hit (`dead_or_unobserved`).
    pub fn dead_or_unobserved_hooks(
        &self,
        pe: &Pe64,
        hook_rvas: Option<&[u32]>,
    ) -> HookCoverageReport {
        let symbols = pe.symbol_table();
        self.dead_or_unobserved_hooks_with_symbols(&symbols, hook_rvas)
    }

    /// Identical to [`Self::dead_or_unobserved_hooks`], accepting an explicit [`pe64::SymbolTable`].
    pub fn dead_or_unobserved_hooks_with_symbols(
        &self,
        symbols: &pe64::SymbolTable,
        hook_rvas: Option<&[u32]>,
    ) -> HookCoverageReport {
        let mut targets: Vec<u32> = match hook_rvas {
            Some(list) => {
                let mut seen: FastSet<u32, RandomState> = FastSet::with_hasher(RandomState::new());
                list.iter().copied().filter(|&r| seen.insert(r)).collect()
            }
            None => self.known_functions.clone(),
        };
        if hook_rvas.is_none() {
            targets.sort_unstable();
            targets.dedup();
        }

        let mut entries = Vec::with_capacity(targets.len());
        let mut observed_rvas = Vec::new();
        let mut unobserved_rvas = Vec::new();

        for hook_rva in targets {
            let incoming = self.callers(hook_rva);
            let outgoing = self.callees(hook_rva);

            let dynamic_incoming_count: u64 = incoming
                .iter()
                .fold(0u64, |acc, e| acc.saturating_add(e.dynamic_count));
            let dynamic_outgoing_count: u64 = outgoing
                .iter()
                .fold(0u64, |acc, e| acc.saturating_add(e.dynamic_count));

            let mut static_callers: FastSet<u32, RandomState> =
                FastSet::with_hasher(RandomState::new());
            let mut dynamic_callers: FastSet<u32, RandomState> =
                FastSet::with_hasher(RandomState::new());
            for e in &incoming {
                if e.provenance.is_static() {
                    static_callers.insert(e.caller_rva);
                }
                if e.provenance.is_dynamic() {
                    dynamic_callers.insert(e.caller_rva);
                }
            }

            let observed = dynamic_incoming_count > 0 || dynamic_outgoing_count > 0;
            if observed {
                observed_rvas.push(hook_rva);
            } else {
                unobserved_rvas.push(hook_rva);
            }

            entries.push(HookObservation {
                hook_rva,
                symbol_name: symbols.name_at(hook_rva).map(str::to_string),
                observed,
                dynamic_incoming_count,
                dynamic_outgoing_count,
                static_caller_count: static_callers.len(),
                dynamic_caller_count: dynamic_callers.len(),
            });
        }

        HookCoverageReport {
            total_hooks: entries.len(),
            observed_count: observed_rvas.len(),
            unobserved_count: unobserved_rvas.len(),
            entries,
            observed_rvas,
            unobserved_rvas,
        }
    }

    /// Compute summary metrics across the fused static+dynamic graph.
    pub fn summary(&self) -> MergedGraphSummary {
        let mut s = MergedGraphSummary {
            total_edge_count: self.edges.len(),
            static_direct_count: 0,
            static_tail_count: 0,
            static_import_count: 0,
            static_vtable_only_count: 0,
            static_and_dynamic_count: 0,
            dynamic_only_count: 0,
            total_dynamic_hits: 0,
            resolved_indirect_site_count: self.resolved_indirect_sites.len(),
            runtime_rtti_annotated_edge_count: 0,
        };

        for e in &self.edges {
            match e.provenance {
                EdgeProvenance::StaticDirect => s.static_direct_count += 1,
                EdgeProvenance::StaticTail => s.static_tail_count += 1,
                EdgeProvenance::StaticImport => s.static_import_count += 1,
                EdgeProvenance::StaticVtableResolved => s.static_vtable_only_count += 1,
                EdgeProvenance::StaticAndDynamic => s.static_and_dynamic_count += 1,
                EdgeProvenance::DynamicOnly => s.dynamic_only_count += 1,
            }
            s.total_dynamic_hits = s.total_dynamic_hits.saturating_add(e.dynamic_count);
            if !e.runtime_rtti_classes.is_empty() {
                s.runtime_rtti_annotated_edge_count += 1;
            }
        }
        s
    }

    /// Serialize the merged call graph to compact JSON.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    /// Serialize the merged call graph to pretty-printed JSON.
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Deserialize a [`MergedCallGraph`] from JSON, automatically rebuilding `O(1)` lookup indices.
    pub fn from_json(s: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(s)
    }
}

fn edge_hop_rank(p: EdgeProvenance) -> u8 {
    match p {
        EdgeProvenance::StaticAndDynamic => 0,
        EdgeProvenance::StaticDirect => 1,
        EdgeProvenance::DynamicOnly => 2,
        EdgeProvenance::StaticTail => 3,
        EdgeProvenance::StaticVtableResolved => 4,
        EdgeProvenance::StaticImport => 5,
    }
}

/// Fuse static [`CallGraph`] edges and [`RttiIndex`] virtual-call candidates with runtime
/// `trace.edge.v1` observations into a unified [`MergedCallGraph`].
pub fn merge_trace(
    pe: &Pe64,
    graph: &CallGraph,
    rtti: &RttiIndex,
    edges: &[TraceEdge],
) -> MergedCallGraph {
    let symbols = pe.symbol_table();

    let mut edge_map: EdgeMap<MergedEdge> =
        new_edge_map(graph.call_edges.len() + edges.len() + 32);
    let mut known_fn_set: FastSet<u32, RandomState> =
        FastSet::with_capacity_and_hasher(graph.functions.len() + 16, RandomState::new());

    for f in &graph.functions {
        known_fn_set.insert(f.primary_rva);
    }

    // 1. Seed all static direct / tail / import edges from `CallGraph`.
    for ce in &graph.call_edges {
        known_fn_set.insert(ce.caller_rva);
        if ce.import.is_none() {
            known_fn_set.insert(ce.callee_rva);
        }
        let prov = match ce.kind {
            CallKind::DirectCall => EdgeProvenance::StaticDirect,
            CallKind::TailCall => EdgeProvenance::StaticTail,
            CallKind::ImportCall | CallKind::ImportTail => EdgeProvenance::StaticImport,
        };
        let key = (ce.caller_rva, ce.site_rva, ce.callee_rva);
        edge_map.entry(key).or_insert_with(|| MergedEdge {
            caller_rva: ce.caller_rva,
            site_rva: ce.site_rva,
            callee_rva: ce.callee_rva,
            provenance: prov,
            static_kind: Some(prov),
            indirect_kind: None,
            import: ce.import.clone(),
            dynamic_count: 0,
            dynamic_kinds: Vec::new(),
            static_rtti_classes: Vec::new(),
            runtime_rtti_classes: Vec::new(),
            unresolved_col_rvas: Vec::new(),
            notes: Vec::new(),
        });
    }

    // 2. Seed all statically resolved virtual-call candidates from `RttiIndex`.
    for vc in &rtti.vcall_resolutions {
        known_fn_set.insert(vc.caller_rva);
        for cand in &vc.candidates {
            known_fn_set.insert(cand.resolved_target_rva);
            let key = (vc.caller_rva, vc.site_rva, cand.resolved_target_rva);
            let entry = edge_map.entry(key).or_insert_with(|| MergedEdge {
                caller_rva: vc.caller_rva,
                site_rva: vc.site_rva,
                callee_rva: cand.resolved_target_rva,
                provenance: EdgeProvenance::StaticVtableResolved,
                static_kind: Some(EdgeProvenance::StaticVtableResolved),
                indirect_kind: Some(IndirectKind::VtableSlot),
                import: None,
                dynamic_count: 0,
                dynamic_kinds: Vec::new(),
                static_rtti_classes: Vec::new(),
                runtime_rtti_classes: Vec::new(),
                unresolved_col_rvas: Vec::new(),
                notes: Vec::new(),
            });
            if !entry.static_rtti_classes.contains(&cand.class_name) {
                entry.static_rtti_classes.push(cand.class_name.clone());
            }
        }
    }

    // 3. Merge dynamic `trace.edge.v1` observations and resolve `rcx_col_rva` via RTTI.
    let mut dynamic_sites: FastSet<u32, RandomState> = FastSet::with_hasher(RandomState::new());

    for te in edges {
        let caller_rva = if te.caller_rva != 0 {
            graph
                .func_containing(te.caller_rva)
                .map(|f| f.primary_rva)
                .unwrap_or(te.caller_rva)
        } else {
            graph
                .func_containing(te.callsite_rva)
                .map(|f| f.primary_rva)
                .unwrap_or(0)
        };
        let site_rva = te.callsite_rva;

        // If a trace recorded an MI adjustor thunk RVA at a known vcall site, match the
        // resolved primary target entry when present.
        let mut callee_rva = te.callee_rva;
        if !edge_map.contains_key(&(caller_rva, site_rva, callee_rva)) {
            if let Some(vc) = rtti.vcall_at(site_rva) {
                if let Some(cand) = vc.candidates.iter().find(|c| c.func_rva == callee_rva) {
                    callee_rva = cand.resolved_target_rva;
                } else if vc.candidates_truncated {
                    if let Some(slot_ref) = rtti
                        .vtables_containing_func(callee_rva)
                        .into_iter()
                        .find(|s| s.func_rva == callee_rva && s.slot_index == vc.slot_index)
                    {
                        callee_rva = slot_ref.resolved_target_rva;
                    }
                }
            }
        }

        known_fn_set.insert(caller_rva);
        known_fn_set.insert(callee_rva);

        let static_indirect = graph.indirect_call_at(site_rva);
        let is_indirect_or_vcall = static_indirect.is_some()
            || rtti.vcall_at(site_rva).is_some()
            || te.kind == "indirect_call"
            || te.kind == "virtual_call";
        if is_indirect_or_vcall {
            dynamic_sites.insert(site_rva);
        }

        let key = (caller_rva, site_rva, callee_rva);
        let entry = edge_map.entry(key).or_insert_with(|| {
            // For truncated (>32 candidate) vcall sites we deliberately omit seeding all
            // untraced Cartesian pairs in `edge_map`; instead verify each observed dynamic edge
            // directly against RTTI in O(1)/O(H) so known static targets stay `StaticAndDynamic`.
            if let Some(vc) = rtti.vcall_at(site_rva) {
                if vc.candidates_truncated && rtti.vcall_matches_target(vc, callee_rva) {
                    let mut matched_classes: Vec<String> = rtti
                        .vtables_containing_func(callee_rva)
                        .into_iter()
                        .filter(|s| s.slot_index == vc.slot_index)
                        .filter(|s| {
                            if vc.confidence != rtti::VcallConfidence::HierarchyNarrowed {
                                return true;
                            }
                            let Some(root_name) = vc.narrowed_class.as_deref() else {
                                return true;
                            };
                            let Some(root) = rtti.class_by_name(root_name) else {
                                return true;
                            };
                            s.mangled_class_name == root.mangled_name
                                || rtti.class_by_name(&s.mangled_class_name).is_some_and(|c| {
                                    c.bases
                                        .iter()
                                        .skip(1)
                                        .any(|b| b.mangled_name == root.mangled_name)
                                })
                        })
                        .map(|s| s.class_name)
                        .collect();
                    matched_classes.sort();
                    matched_classes.dedup();
                    return MergedEdge {
                        caller_rva,
                        site_rva,
                        callee_rva,
                        provenance: EdgeProvenance::StaticAndDynamic,
                        static_kind: Some(EdgeProvenance::StaticVtableResolved),
                        indirect_kind: Some(IndirectKind::VtableSlot),
                        import: None,
                        dynamic_count: 0,
                        dynamic_kinds: Vec::new(),
                        static_rtti_classes: matched_classes,
                        runtime_rtti_classes: Vec::new(),
                        unresolved_col_rvas: Vec::new(),
                        notes: Vec::new(),
                    };
                }
            }
            MergedEdge {
                caller_rva,
                site_rva,
                callee_rva,
                provenance: EdgeProvenance::DynamicOnly,
                static_kind: None,
                indirect_kind: static_indirect.map(|s| s.kind),
                import: None,
                dynamic_count: 0,
                dynamic_kinds: Vec::new(),
                static_rtti_classes: Vec::new(),
                runtime_rtti_classes: Vec::new(),
                unresolved_col_rvas: Vec::new(),
                notes: Vec::new(),
            }
        });

        if entry.static_kind.is_some() {
            entry.provenance = EdgeProvenance::StaticAndDynamic;
        }
        entry.dynamic_count = entry.dynamic_count.saturating_add(te.count);

        if !te.kind.is_empty() && !entry.dynamic_kinds.contains(&te.kind) {
            entry.dynamic_kinds.push(te.kind.clone());
        }
        if let Some(note) = te.note.as_deref() {
            if !note.is_empty() && !entry.notes.iter().any(|n| n == note) {
                entry.notes.push(note.to_string());
            }
        }

        if let Some(col_rva) = te.rcx_col_rva {
            if let Some(vt) = rtti.vtable_for_col(col_rva) {
                if let Some(existing) = entry
                    .runtime_rtti_classes
                    .iter_mut()
                    .find(|c| c.col_rva == col_rva)
                {
                    existing.observed_count = existing.observed_count.saturating_add(te.count);
                } else {
                    entry.runtime_rtti_classes.push(RuntimeRttiClass {
                        col_rva,
                        vtable_rva: vt.vtable_rva,
                        class_name: vt.class_name.clone(),
                        mangled_class_name: vt.mangled_class_name.clone(),
                        subobject_offset: vt.subobject_offset,
                        is_primary: vt.is_primary,
                        base_subobject: vt.base_subobject.clone(),
                        observed_count: te.count,
                    });
                }
            } else if !entry.unresolved_col_rvas.contains(&col_rva) {
                entry.unresolved_col_rvas.push(col_rva);
            }
        }
    }

    // 4. Finalize deterministic sorting across edges and nested metadata.
    let mut merged_edges: Vec<MergedEdge> = edge_map.into_values().collect();
    for edge in &mut merged_edges {
        edge.static_rtti_classes.sort();
        edge.dynamic_kinds.sort();
        edge.runtime_rtti_classes.sort_by(|a, b| {
            a.class_name
                .cmp(&b.class_name)
                .then_with(|| a.subobject_offset.cmp(&b.subobject_offset))
                .then_with(|| a.col_rva.cmp(&b.col_rva))
        });
        edge.unresolved_col_rvas.sort_unstable();
    }
    merged_edges.sort_by_key(|e| (e.caller_rva, e.site_rva, e.callee_rva));

    let newly_discovered_edges: Vec<MergedEdge> = merged_edges
        .iter()
        .filter(|e| e.provenance == EdgeProvenance::DynamicOnly)
        .cloned()
        .collect();

    // 5. Build `resolved_indirect_sites` summaries for every dynamically observed indirect site.
    let mut site_list: Vec<u32> = dynamic_sites.into_iter().collect();
    site_list.sort_unstable();

    let mut resolved_indirect_sites = Vec::with_capacity(site_list.len());
    for site_rva in site_list {
        let dyn_edges: Vec<&MergedEdge> = merged_edges
            .iter()
            .filter(|e| e.site_rva == site_rva && e.provenance.is_dynamic())
            .collect();
        if dyn_edges.is_empty() {
            continue;
        }
        let caller_rva = dyn_edges[0].caller_rva;
        let static_site = graph.indirect_call_at(site_rva);
        let static_vcall = rtti.vcall_at(site_rva);

        let mut observed_targets: Vec<ObservedTarget> = dyn_edges
            .iter()
            .map(|e| ObservedTarget {
                callee_rva: e.callee_rva,
                symbol_name: symbols.name_at(e.callee_rva).map(str::to_string),
                count: e.dynamic_count,
                provenance: e.provenance,
                runtime_rtti_classes: e.runtime_rtti_classes.clone(),
                notes: e.notes.clone(),
            })
            .collect();
        observed_targets.sort_by(|a, b| {
            b.count
                .cmp(&a.count)
                .then_with(|| a.callee_rva.cmp(&b.callee_rva))
        });

        let total_dynamic_count = observed_targets
            .iter()
            .fold(0u64, |acc, t| acc.saturating_add(t.count));

        resolved_indirect_sites.push(ResolvedIndirectSite {
            caller_rva,
            caller_symbol: symbols.name_at(caller_rva).map(str::to_string),
            site_rva,
            static_indirect_kind: static_site.map(|s| s.kind),
            static_slot_offset: static_site.and_then(|s| s.slot_offset),
            static_candidate_count: static_vcall.map_or(0, |vc| vc.candidate_count()),
            total_dynamic_count,
            observed_targets,
        });
    }
    resolved_indirect_sites.sort_by_key(|s| (s.caller_rva, s.site_rva));

    let mut known_functions: Vec<u32> = known_fn_set.into_iter().collect();
    known_functions.sort_unstable();

    MergedCallGraph::from_parts(
        merged_edges,
        resolved_indirect_sites,
        newly_discovered_edges,
        known_functions,
    )
}
