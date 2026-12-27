//! Unified `callmap.v1` analysis bundle schema combining PE32+, static call graph,
//! MSVC x64 RTTI/vtables, hook safety audits, cross-build relocation, crash unwind,
//! dynamic trace merge, Address Library validation, and contract verification reports.

use std::collections::{BTreeMap, HashMap};

use addrlib::{AddrLibValidationReport, ContractReport};
use graph::{CallEdge, CallGraph, CallGraphSummary, IndirectCallSite};
use hookaudit::HookAuditReport;
use indexmap::IndexSet;
use pe64::{AddrRange, EhKind, Pe64, PeSummary, SymbolTable, UnwindInfo};
use reloc::{HookPortfolioReport, RelocReport};
use rtti::{ClassInfo, RttiIndex, RttiSummary, VcallResolution, VtableInfo};
use serde::{Deserialize, Serialize};
use trace::{MergedCallGraph, UnwindReport};

/// Canonical schema version identifier for [`CallMapBundle`].
pub const CALLMAP_SCHEMA_V1: &str = "callmap.v1";

fn default_schema() -> String {
    CALLMAP_SCHEMA_V1.to_string()
}

/// Flattened, self-contained per-function record exported inside [`CallMapBundle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportFunction {
    /// Primary entry RVA of the function.
    pub primary_rva: u32,
    /// Resolved symbol or PE export name at `primary_rva`, if known.
    pub name: Option<String>,
    /// All RVA ranges belonging to this function (`chunks[0]` is primary; `chunks[1..]` are cold chunks).
    pub chunks: Vec<AddrRange>,
    /// Total byte length across all chunks.
    pub size_bytes: u32,
    /// Total decoded x86-64 instructions across all chunks.
    pub insn_count: u32,
    /// True if this function lacked `.pdata` and was inferred from call/export/pointer discovery.
    pub is_leaf_inferred: bool,
    /// Discovery source of this function entry.
    #[serde(default)]
    pub provenance: graph::FunctionProvenance,
    /// True if this function is a transparent JMP, IAT, or `this`-adjustor thunk.
    pub is_thunk: bool,
    /// True if this function has one or more non-contiguous `UNW_FLAG_CHAININFO` cold chunks.
    pub has_cold_chunks: bool,
    /// Exact byte-identical ICF cluster ID, if participating in an ICF cluster.
    pub icf_group_id: Option<usize>,
    /// Win64 `.xdata` `UNWIND_INFO::PrologSize` in bytes (`0` for leaf functions without `.xdata`).
    pub prolog_size: u8,
    /// Fixed prologue stack allocation computed from `.xdata` unwind codes (`0` if absent).
    pub stack_alloc_bytes: u64,
    /// True if `.xdata` specifies `UNW_FLAG_EHANDLER`.
    pub has_ehandler: bool,
    /// Classified Win64 exception handler kind (`None`, `CxxFrameHandler3`, `CxxFrameHandler4`, etc.).
    pub eh_kind: EhKind,
    /// Number of incoming static call/tail edges targeting this function.
    pub callers_count: usize,
    /// Number of outgoing static call/tail/import edges emitted by this function.
    pub callees_count: usize,
    /// Distinct ASCII / UTF-16LE string literals referenced by this function (in deterministic order).
    pub strings: Vec<String>,
}

impl ExportFunction {
    /// Human-readable function display label (`name` if known, otherwise `sub_<rva_hex>`).
    pub fn display_name(&self) -> String {
        self.name
            .clone()
            .unwrap_or_else(|| format!("sub_{:x}", self.primary_rva))
    }

    /// Exclusive end RVA of the primary chunk (`chunks[0].end`, or `primary_rva` if empty).
    pub fn primary_end(&self) -> u32 {
        self.chunks.first().map_or(self.primary_rva, |c| c.end)
    }

    /// True if `rva` falls inside any chunk of this function.
    pub fn contains_rva(&self, rva: u32) -> bool {
        self.chunks.iter().any(|c| c.contains(rva))
    }
}

/// Label for a vtable itself (`slot == None`) or for one of its slots.
fn vtable_label(vt: &VtableInfo, slot: Option<usize>) -> String {
    match (slot, &vt.base_subobject) {
        (None, Some(base)) => format!("{}::`vftable'{{for `{base}`}}", vt.class_name),
        (None, None) => format!("{}::`vftable'", vt.class_name),
        (Some(slot), Some(base)) => format!("{}[{base}]::slot_{slot}", vt.class_name),
        (Some(slot), None) => format!("{}::slot_{slot}", vt.class_name),
    }
}

/// Prebuilt label lookup returned by [`CallMapBundle::display_names`].
pub(crate) struct DisplayNames<'a> {
    bundle: &'a CallMapBundle,
    imports: HashMap<u32, &'a graph::ResolvedImport>,
    vtable_entries: HashMap<u32, (&'a VtableInfo, Option<usize>)>,
}

impl DisplayNames<'_> {
    pub(crate) fn get(&self, rva: u32) -> String {
        if let Some(name) = self.bundle.symbol_name(rva) {
            name.to_string()
        } else if let Some(imp) = self.imports.get(&rva) {
            imp.display_name()
        } else if let Some(&(vt, slot)) = self.vtable_entries.get(&rva) {
            vtable_label(vt, slot)
        } else {
            format!("sub_{rva:x}")
        }
    }
}

/// Unified `callmap.v1` analysis bundle aggregating core PE32+, static call graph,
/// MSVC RTTI/vtable recovery, and optional hook-audit, relocation, unwind, dynamic-trace,
/// Address Library, and contract-verification artifacts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CallMapBundle {
    /// Schema tag (`"callmap.v1"`).
    #[serde(default = "default_schema")]
    pub schema: String,
    /// Display filename or module name of the analyzed binary (e.g. `"fixture_v1.dll"`).
    pub binary_name: String,
    /// Compact PE32+ image summary.
    pub pe_summary: PeSummary,
    /// Preferred 64-bit PE image base (`OptionalHeader::ImageBase`).
    pub image_base: u64,
    /// Resolved display symbol name per RVA (merged `SymbolTable` overlay + PE exports).
    #[serde(default)]
    pub symbols: BTreeMap<u32, String>,
    /// Static call-graph summary metrics.
    pub graph_summary: CallGraphSummary,
    /// MSVC x64 RTTI and vtable recovery summary metrics.
    pub rtti_summary: RttiSummary,
    /// All discovered functions sorted ascending by `primary_rva`.
    pub functions: Vec<ExportFunction>,
    /// All resolved direct, tail, and import call edges.
    pub call_edges: Vec<CallEdge>,
    /// All classified non-IAT indirect call/jump sites.
    pub indirect_calls: Vec<IndirectCallSite>,
    /// All recovered MSVC x64 RTTI classes and inheritance metadata.
    pub classes: Vec<ClassInfo>,
    /// All recovered primary and secondary vtables.
    pub vtables: Vec<VtableInfo>,
    /// All static virtual call resolutions.
    pub vcall_resolutions: Vec<VcallResolution>,
    /// Optional per-target hook safety audits.
    #[serde(default)]
    pub hook_audits: Vec<HookAuditReport>,
    /// Optional cross-build function and vtable relocation report.
    #[serde(default)]
    pub reloc: Option<RelocReport>,
    /// Optional cross-build hook portfolio re-audit report.
    #[serde(default)]
    pub hook_portfolio: Option<HookPortfolioReport>,
    /// Optional Win64 minidump virtual stack unwind report.
    #[serde(default)]
    pub unwind: Option<UnwindReport>,
    /// Optional fused static + dynamic trace call graph.
    #[serde(default)]
    pub merged_trace: Option<MergedCallGraph>,
    /// Optional Address Library validation report.
    #[serde(default)]
    pub addrlib_validation: Option<AddrLibValidationReport>,
    /// Optional declarative fail-closed contract verification report.
    #[serde(default)]
    pub contract_report: Option<ContractReport>,
}

impl CallMapBundle {
    /// Construct a core `callmap.v1` bundle from parsed PE32+, static call graph,
    /// RTTI index, and symbol table overlay.
    pub fn build(
        binary_name: impl Into<String>,
        pe: &Pe64,
        graph: &CallGraph,
        rtti: &RttiIndex,
        symbols: &SymbolTable,
    ) -> Self {
        let mut sym_map: BTreeMap<u32, String> = BTreeMap::new();
        for (rva, name) in symbols.all_symbols() {
            sym_map.insert(rva, name.to_string());
        }
        for exp in &pe.exports {
            if exp.forwarder.is_some() || exp.rva == 0 {
                continue;
            }
            if let Some(name) = &exp.name {
                sym_map.entry(exp.rva).or_insert_with(|| name.clone());
            }
        }

        let mut functions = Vec::with_capacity(graph.functions.len());
        for gf in &graph.functions {
            let unwind: Option<&UnwindInfo> = pe
                .func_by_primary(gf.primary_rva)
                .and_then(|rec| rec.unwind.as_ref());

            let prolog_size = unwind.map_or(0, |u| u.prolog_size);
            let stack_alloc_bytes = unwind.map_or(0, UnwindInfo::stack_alloc_bytes);
            let has_ehandler = unwind.is_some_and(UnwindInfo::has_ehandler);
            let eh_kind = unwind.map_or(EhKind::None, |u| u.eh_kind);

            let mut seen_strings = IndexSet::new();
            for lit in graph.strings_referenced_by(pe, gf.primary_rva) {
                seen_strings.insert(lit.value.clone());
            }
            let strings: Vec<String> = seen_strings.into_iter().collect();

            functions.push(ExportFunction {
                primary_rva: gf.primary_rva,
                name: sym_map.get(&gf.primary_rva).cloned(),
                chunks: gf.chunks.clone(),
                size_bytes: gf.size_bytes,
                insn_count: gf.insn_count,
                is_leaf_inferred: gf.is_leaf_inferred,
                provenance: gf.provenance,
                is_thunk: gf.is_thunk,
                has_cold_chunks: gf.has_cold_chunks,
                icf_group_id: gf.icf_group_id,
                prolog_size,
                stack_alloc_bytes,
                has_ehandler,
                eh_kind,
                callers_count: graph.callers(gf.primary_rva).len(),
                callees_count: graph.calls_from(gf.primary_rva).len(),
                strings,
            });
        }
        functions.sort_by_key(|f| f.primary_rva);

        Self {
            schema: CALLMAP_SCHEMA_V1.to_string(),
            binary_name: binary_name.into(),
            pe_summary: pe.summary(),
            image_base: pe.image_base,
            symbols: sym_map,
            graph_summary: graph.summary(),
            rtti_summary: rtti.summary(),
            functions,
            call_edges: graph.call_edges.clone(),
            indirect_calls: graph.indirect_calls.clone(),
            classes: rtti.classes.clone(),
            vtables: rtti.vtables.clone(),
            vcall_resolutions: rtti.vcall_resolutions.clone(),
            hook_audits: Vec::new(),
            reloc: None,
            hook_portfolio: None,
            unwind: None,
            merged_trace: None,
            addrlib_validation: None,
            contract_report: None,
        }
    }

    /// Attach per-target [`HookAuditReport`] results.
    pub fn with_hook_audits(mut self, hook_audits: Vec<HookAuditReport>) -> Self {
        self.hook_audits = hook_audits;
        self
    }

    /// Attach a cross-build [`RelocReport`].
    pub fn with_reloc(mut self, reloc: RelocReport) -> Self {
        self.reloc = Some(reloc);
        self
    }

    /// Attach a cross-build [`HookPortfolioReport`].
    pub fn with_hook_portfolio(mut self, hook_portfolio: HookPortfolioReport) -> Self {
        self.hook_portfolio = Some(hook_portfolio);
        self
    }

    /// Attach a Win64 minidump [`UnwindReport`].
    pub fn with_unwind(mut self, unwind: UnwindReport) -> Self {
        self.unwind = Some(unwind);
        self
    }

    /// Attach a fused static + dynamic [`MergedCallGraph`].
    pub fn with_merged_trace(mut self, merged_trace: MergedCallGraph) -> Self {
        self.merged_trace = Some(merged_trace);
        self
    }

    /// Attach an [`AddrLibValidationReport`].
    pub fn with_addrlib_validation(
        mut self,
        addrlib_validation: AddrLibValidationReport,
    ) -> Self {
        self.addrlib_validation = Some(addrlib_validation);
        self
    }

    /// Attach a declarative [`ContractReport`].
    pub fn with_contract_report(mut self, contract_report: ContractReport) -> Self {
        self.contract_report = Some(contract_report);
        self
    }

    /// Look up an [`ExportFunction`] by exact `primary_rva`.
    pub fn function(&self, primary_rva: u32) -> Option<&ExportFunction> {
        self.functions
            .binary_search_by_key(&primary_rva, |f| f.primary_rva)
            .ok()
            .map(|idx| &self.functions[idx])
    }

    /// Look up a resolved symbol name for `rva`, if present.
    pub fn symbol_name(&self, rva: u32) -> Option<&str> {
        self.symbols.get(&rva).map(String::as_str).or_else(|| {
            self.function(rva)
                .and_then(|f| f.name.as_deref())
        })
    }

    /// Resolve a human-readable display label for `rva` (symbol table, export, vtable slot
    /// descriptor, import target, or fallback `sub_<rva_hex>`).
    pub fn display_name(&self, rva: u32) -> String {
        if let Some(name) = self.symbol_name(rva) {
            return name.to_string();
        }
        if let Some(edge) = self
            .call_edges
            .iter()
            .find(|e| e.callee_rva == rva && e.import.is_some())
        {
            if let Some(imp) = &edge.import {
                return imp.display_name();
            }
        }
        for vt in &self.vtables {
            if vt.vtable_rva == rva {
                return vtable_label(vt, None);
            }
            for slot in &vt.slots {
                if slot.resolved_target_rva == rva || slot.func_rva == rva {
                    return vtable_label(vt, Some(slot.index));
                }
            }
        }
        format!("sub_{rva:x}")
    }

    /// Index every label source once, for callers that label many addresses.
    /// [`DisplayNames::get`] returns the same label as [`Self::display_name`].
    pub(crate) fn display_names(&self) -> DisplayNames<'_> {
        let mut imports = HashMap::new();
        for edge in &self.call_edges {
            if let Some(imp) = edge.import.as_deref() {
                imports.entry(edge.callee_rva).or_insert(imp);
            }
        }
        let mut vtable_entries = HashMap::new();
        for vt in &self.vtables {
            vtable_entries.entry(vt.vtable_rva).or_insert((vt, None));
            for slot in &vt.slots {
                for rva in [slot.resolved_target_rva, slot.func_rva] {
                    vtable_entries.entry(rva).or_insert((vt, Some(slot.index)));
                }
            }
        }
        DisplayNames {
            bundle: self,
            imports,
            vtable_entries,
        }
    }

    /// Serialize this bundle to compact JSON.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    /// Serialize this bundle to pretty-printed JSON.
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Stream this bundle as compact JSON directly into `writer` (avoids buffering a giant
    /// multi-hundred-MB `String` in RAM on large binaries).
    pub fn write_json<W: std::io::Write>(&self, writer: W) -> Result<(), serde_json::Error> {
        serde_json::to_writer(writer, self)
    }

    /// Stream this bundle as pretty-printed JSON directly into `writer` (avoids buffering a
    /// giant multi-hundred-MB `String` in RAM on large binaries).
    pub fn write_json_pretty<W: std::io::Write>(&self, writer: W) -> Result<(), serde_json::Error> {
        serde_json::to_writer_pretty(writer, self)
    }

    /// Deserialize a [`CallMapBundle`] from JSON.
    pub fn from_json(s: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(s)
    }
}
