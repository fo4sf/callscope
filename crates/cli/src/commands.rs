//! Target resolution and execution of all 18 `callscope` subcommands.

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::fs;
use std::mem::ManuallyDrop;
use std::path::{Path, PathBuf};

use addrlib::{
    diff_addrlibs, diff_addrlibs_from_snapshot, generate_cpp_guard_header, scan_plugin_sources,
    validate_addrlib, verify_contracts, AddrLib, AddrLibDiffReport, AddrLibFormat, AddrLibIssue,
    AddrLibValidationReport, ContractManifest, ContractReport, IssueSeverity, OldAddrLibSnapshot,
    PluginScanReport, ScanOptions,
};
use db::{
    append_progress_event, decode_utf8_no_bom, import_c2scope_json_detailed, ingest_bundle_json,
    parse_u64_addr, read_all_progress_events, summarize_progress, write_cache_db_direct,
    AddNoteRequest, CacheDb, CacheEdgeBrief, CacheFunctionCatalogRow, CarryOverRequest,
    CarryOverSummary, DbError, FinishStatus, ImportSymbolsRequest, MapConfidence, MapDb,
    MapEntityKind, ProgressEvent, ProgressLogWriter, RosettaSeedRequest, RosettaSeedSummary,
    SetNameRequest,
};
use decomp::{
    check_target_unpacked, collect_rip_rel_targets, disassemble_cached_function,
    disassemble_function, filter_discovered_functions, locate_worker, render_disasm_text,
    CachedCallAnnotation, CachedFuncDisasmInput, CachedIndirectAnnotation, DecompBatchSummary,
    DecompError, DecompPool, DecompPoolConfig, DecompStatus, DecompiledFunction,
    DisassembledFunction, DiscoveredFunctionCandidate, DumpError, DumpOptions,
};
use export::{
    check_clean_room_leaks, export_dot, export_html, export_mermaid_calls, export_mermaid_rtti,
    export_safe_summary_json, export_safe_summary_markdown, CallMapBundle, DiagramOptions,
};
use graph::{
    CallEdge, CallGraph, CallGraphSummary, CallKind, DataPtrXref, DataXref, GraphBuildOptions,
    IndirectKind, ReachableNode, XrefKind,
};
use hookaudit::{
    audit_callsite, audit_function, generate_signature_with_rtti, parse_pattern,
    scan_parsed_pattern, CallsiteAuditReport, DetourAudit, HookAuditReport, SignatureOptions,
    StrategyKind, StrategyTargets, Verdict,
};
use pe64::{
    format_bytes, EhKind, MemoryBudgetSnapshot, MemoryGuard, MemoryLimitExceeded, MemoryProfile,
    Pe64, PeSummary, ResourceWriteError, SectionInfo, SymbolTable, UnwindInfo,
};
use reloc::{
    evaluate_rosetta_pairs, parse_known_pairs, precompute_old_hooks, relocate_binaries,
    relocate_hooks, relocate_hooks_with_precomputed_old, relocate_prepared, rosetta_match_combined,
    rosetta_match_prepared, HookPortfolioReport, HookRelocVerdict, HookSpec, PreparedRelocBinary,
    PreparedRosettaBinary, RelocOptions, RelocReport, RelocStatus, RosettaAgreement,
    RosettaConfidence, RosettaOptions, RosettaReport, VtableDiff, VtableSlotStatus,
};
use rtti::{
    extract_papyrus_natives, join_papyrus_natives, render_known_pairs_csv, render_symbols_json,
    ClassInfo, NarrowedRoot, PapyrusCallbackKind, PapyrusExtractionPattern, PapyrusJoinReport,
    PapyrusScanReport, PapyrusScanSummary, RttiIndex, RttiScanOptions, RttiSummary, SlotOverride,
    VcallCandidate, VcallConfidence, VcallResolution, VtableInfo, VtableSlotRef,
};
use serde::Serialize;
use serde_json::Value;
use trace::{
    merge_trace, parse_trace_jsonl_file, unwind_minidump_with_symbols, EdgeProvenance,
    HookCoverageReport, MergedCallGraph, MergedEdge, MergedGraphSummary, Minidump, UnwindOptions,
    UnwindReport,
};

use crate::args::{
    parse_u32_auto, AddrlibCheckArgs, CalleesArgs, CallersArgs, Command, DbArgs, DumpArgs,
    ExportArgs, FuncsArgs, GlobalOpts, HookArgs, InfoArgs, MapArgs, MergeTraceArgs, PapyrusArgs,
    PathArgs, ProgressArgs, RelocArgs, RosettaArgs, RosettaEvalArgs, RttiArgs, ScanContractsArgs,
    SigArgs, UnwindDumpArgs, UpdateCheckArgs, VcallArgs, ViewArgs, XrefsArgs,
};
use crate::format::{
    display_name, escape_display_string, fmt_eh_kind, fmt_hex_bytes, fmt_opt_rva, fmt_rva,
    fmt_section_perms, fmt_signed_hex, fmt_va, opt_symbol_name, truncate_str, write_kv,
    write_section, Align, Table,
};
use crate::server::{build_snapshot_html, run_server_blocking, LiveViewConfig, PeViewSeed};

/// Error returned by CLI command execution, distinguishing memory budget limits (exit code 3)
/// from general CLI/parse/I/O errors (exit code 1).
#[derive(Debug)]
pub enum CommandError {
    Message(String),
    MemoryLimit(MemoryLimitExceeded),
}

impl From<String> for CommandError {
    fn from(s: String) -> Self {
        Self::Message(s)
    }
}

impl From<MemoryLimitExceeded> for CommandError {
    fn from(e: MemoryLimitExceeded) -> Self {
        Self::MemoryLimit(e)
    }
}

impl From<DbError> for CommandError {
    fn from(e: DbError) -> Self {
        match e {
            DbError::MemoryLimit(lim) => Self::MemoryLimit(lim),
            other => Self::Message(other.to_string()),
        }
    }
}

/// Result of running a CLI subcommand, pairing rendered output with an exit code.
#[derive(Debug, Clone)]
pub struct CommandOutcome {
    pub output: String,
    pub exit_code: u8,
    pub already_written_to_out: bool,
}

impl CommandOutcome {
    fn ok(output: String) -> Self {
        Self {
            output,
            exit_code: 0,
            already_written_to_out: false,
        }
    }

    fn with_code(output: String, exit_code: u8) -> Self {
        Self {
            output,
            exit_code,
            already_written_to_out: false,
        }
    }

    fn already_written(exit_code: u8) -> Self {
        Self {
            output: String::new(),
            exit_code,
            already_written_to_out: true,
        }
    }
}

/// Shared static analysis state loaded for a single target PE32+ image.
pub struct AnalysisContext {
    pub pe: Pe64,
    pub graph: CallGraph,
    pub rtti: RttiIndex,
    pub symbols: SymbolTable,
    pub addrlib: Option<AddrLib>,
    /// Labels already built. Tables repeat them, and naming a function shared by thousands of
    /// vtables is slow.
    labels: RefCell<HashMap<u32, String>>,
}

impl AnalysisContext {
    pub fn load(
        pe_path: &Path,
        global: &GlobalOpts,
        guard: &MemoryGuard,
    ) -> Result<ManuallyDrop<Self>, CommandError> {
        Self::load_with_vcalls(pe_path, global, true, guard)
    }

    pub fn load_without_vcalls(
        pe_path: &Path,
        global: &GlobalOpts,
        guard: &MemoryGuard,
    ) -> Result<ManuallyDrop<Self>, CommandError> {
        Self::load_with_vcalls(pe_path, global, false, guard)
    }

    pub fn load_with_vcalls(
        pe_path: &Path,
        global: &GlobalOpts,
        resolve_vcalls: bool,
        guard: &MemoryGuard,
    ) -> Result<ManuallyDrop<Self>, CommandError> {
        // Commands on one image need it until they finish. Freeing millions of small allocations
        // right before the process exits only costs time.
        Self::load_with_profile(pe_path, global, resolve_vcalls, guard, None).map(ManuallyDrop::new)
    }

    pub fn load_with_profile(
        pe_path: &Path,
        global: &GlobalOpts,
        resolve_vcalls: bool,
        guard: &MemoryGuard,
        profile_override: Option<MemoryProfile>,
    ) -> Result<Self, CommandError> {
        let profile = profile_override.unwrap_or_else(|| guard.select_profile());
        let decode_seq = guard.decode_sequential();
        guard.check(&format!("before loading PE `{}`", pe_path.display()))?;
        if profile_override.is_none() && profile == MemoryProfile::LowRam {
            eprintln!(
                "[memory] using `low-ram` profile for `{}` (1024-fn {} decode batches)",
                pe_path.display(),
                if decode_seq { "sequential" } else { "parallel" }
            );
        }

        let pe = Pe64::open(pe_path)
            .map_err(|e| format!("failed to load PE `{}`: {e}", pe_path.display()))?;
        guard.check(&format!("after loading PE `{}`", pe_path.display()))?;

        let mut graph_opts = GraphBuildOptions::for_profile(profile);
        graph_opts.sequential = decode_seq;
        graph_opts.include_unreferenced = global.include_unreferenced;
        let graph = CallGraph::build_checked(&pe, &graph_opts, Some(guard))?;
        guard.check(&format!(
            "after building call graph for `{}`",
            pe_path.display()
        ))?;

        let rtti = RttiIndex::scan_checked(
            &pe,
            &graph,
            RttiScanOptions {
                resolve_vcalls,
                ..RttiScanOptions::default()
            },
            Some(guard),
        )?;
        guard.check(&format!("after scanning RTTI for `{}`", pe_path.display()))?;

        let mut symbols = pe.symbol_table();
        if let Some(map_path) = &global.map {
            let map_db = MapDb::open_readonly(map_path).map_err(|e| {
                format!("failed to open map DB `{}`: {e}", map_path.display())
            })?;
            let sha = pe.sha256_hex();
            for (rva, name, _) in map_db
                .symbols_for_build(&sha, MapConfidence::AiGuess)
                .map_err(|e| format!("failed to read map DB `{}`: {e}", map_path.display()))?
            {
                symbols.insert(rva, name);
            }
        }
        for sym_path in &global.symbols {
            symbols.load_file(sym_path).map_err(|e| {
                format!(
                    "failed to load symbol overlay `{}`: {e}",
                    sym_path.display()
                )
            })?;
        }
        let addrlib = match &global.addrlib {
            Some(path) => Some(AddrLib::open(path).map_err(|e| {
                format!("failed to load Address Library `{}`: {e}", path.display())
            })?),
            None => None,
        };
        guard.check("after loading symbols/addrlib")?;
        Ok(Self {
            pe,
            graph,
            rtti,
            symbols,
            addrlib,
            labels: RefCell::default(),
        })
    }

    fn resolve(&self, spec: &str) -> Result<u32, String> {
        resolve_target(
            &self.pe,
            &self.graph,
            &self.rtti,
            &self.symbols,
            self.addrlib.as_ref(),
            spec,
        )
    }

    fn label(&self, rva: u32) -> String {
        self.labels
            .borrow_mut()
            .entry(rva)
            .or_insert_with(|| {
                display_name(rva, &self.pe, &self.rtti, &self.symbols, self.addrlib.as_ref())
            })
            .clone()
    }

    fn opt_label(&self, rva: u32) -> Option<String> {
        opt_symbol_name(rva, &self.pe, &self.rtti, &self.symbols, self.addrlib.as_ref())
    }
}

/// Resolve a user-supplied target specifier into a PE RVA.
///
/// Supported forms:
/// - Hex RVA: `0x1230` or bare hex `1230`
/// - Hex VA: `0x140001230` or bare hex `140001230` (auto-subtracts `pe.image_base`)
/// - Address Library ID: `id:1001` (requires `--addrlib <versionlib.bin>`)
/// - Symbol overlay / PE export / demangled `Class::method` name (`entry_alpha`, `hook_clean_frame`)
/// - PE import (`dll!name` or unique import name, returning the IAT slot RVA)
/// - RTTI symbolic names (`Derived::vftable`, `Derived::vftable[BaseB]`, `Derived::slot_2`, `Derived[BaseB]::slot_0`)
/// - Synthesized `sub_<hex>` / `dat_<hex>` labels, or `<base>+0x<off>` relative offsets
pub fn resolve_target(
    pe: &Pe64,
    graph: &CallGraph,
    rtti: &RttiIndex,
    symbols: &SymbolTable,
    addrlib: Option<&AddrLib>,
    spec: &str,
) -> Result<u32, String> {
    let s = spec.trim();
    if s.is_empty() {
        return Err("empty target specifier".to_string());
    }

    // 1. Address Library ID (`id:1001` / `ID:1001`).
    if let Some(rest) = s.strip_prefix("id:").or_else(|| s.strip_prefix("ID:")) {
        let lib = addrlib.ok_or_else(|| {
            format!("target `{s}` uses an Address Library ID; pass `--addrlib <versionlib.bin>`")
        })?;
        let id = parse_u64_auto(rest)
            .ok_or_else(|| format!("invalid Address Library ID `{rest}` in `{s}`"))?;
        return lib
            .rva_for_id(id)
            .ok_or_else(|| format!("Address Library ID {id} not found in loaded versionlib"));
    }

    // 2. Explicit 0x-prefixed hex RVA or VA.
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return parse_hex_addr(pe, hex, s);
    }

    // 3. Exact symbol overlay or PE export match (takes precedence over bare hex so names like `dead` resolve).
    if let Some(rva) = symbols.rva_by_name(s) {
        return Ok(rva);
    }

    // 4. PE import (`dll!name`, `dll!#ord`, or unique bare import name -> IAT slot RVA).
    if let Some(rva) = resolve_import_spec(pe, s)? {
        return Ok(rva);
    }

    // 5. RTTI symbolic targets (`Class::vftable`, `Class::slot_N`, `Class[Base]::slot_N`, `Class::COL`).
    if let Some(rva) = resolve_rtti_spec(rtti, s)? {
        return Ok(rva);
    }

    // 6. Synthesized `sub_<hex>` / `dat_<hex>` label.
    if let Some(hex) = s.strip_prefix("sub_").or_else(|| s.strip_prefix("dat_")) {
        if !hex.is_empty() && hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return parse_hex_addr(pe, hex, s);
        }
    }

    // 7. Bare hex RVA or VA (e.g. `1230` or `140001230`).
    if s.chars().all(|c| c.is_ascii_hexdigit()) {
        return parse_hex_addr(pe, s, s);
    }

    // 8. Relative expression `<base>+<offset>` (e.g. `entry_alpha+0x18`).
    if let Some(plus_pos) = s.rfind('+') {
        let base_str = s[..plus_pos].trim();
        let off_str = s[plus_pos + 1..].trim();
        if !base_str.is_empty() && !off_str.is_empty() {
            if let Some(off) = parse_u32_opt(off_str) {
                let base_rva = resolve_target(pe, graph, rtti, symbols, addrlib, base_str)?;
                let sum = base_rva.checked_add(off).ok_or_else(|| {
                    format!("offset overflow resolving `{s}` from base {}", fmt_rva(base_rva))
                })?;
                if !pe.contains_rva(sum) {
                    return Err(format!(
                        "resolved address {} from `{s}` is outside image bounds (size {})",
                        fmt_rva(sum),
                        fmt_rva(pe.size_of_image)
                    ));
                }
                return Ok(sum);
            }
        }
    }

    // 9. Case-insensitive symbol match (preferring exact function entries if ties exist).
    let lower = s.to_ascii_lowercase();
    let ci_matches: Vec<(u32, &str)> = symbols
        .all_symbols()
        .into_iter()
        .filter(|(_, name)| name.to_ascii_lowercase() == lower)
        .collect();
    if ci_matches.len() == 1 {
        return Ok(ci_matches[0].0);
    }
    if ci_matches.len() > 1 {
        let func_only: Vec<(u32, &str)> = ci_matches
            .iter()
            .copied()
            .filter(|(rva, _)| graph.is_function_entry(*rva))
            .collect();
        if func_only.len() == 1 {
            return Ok(func_only[0].0);
        }
        let list: Vec<String> = ci_matches
            .iter()
            .take(5)
            .map(|(r, n)| format!("{n} ({})", fmt_rva(*r)))
            .collect();
        return Err(format!(
            "ambiguous target `{s}` matches multiple symbols: {}",
            list.join(", ")
        ));
    }

    Err(format!(
        "could not resolve target `{s}` (expected hex RVA/VA, `id:<N>`, export/symbol, or RTTI Class::slot_N)"
    ))
}

fn parse_u64_auto(s: &str) -> Option<u64> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

fn parse_u32_opt(s: &str) -> Option<u32> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u32>().ok()
    }
}

fn parse_hex_addr(pe: &Pe64, hex: &str, raw_spec: &str) -> Result<u32, String> {
    let val = u64::from_str_radix(hex, 16)
        .map_err(|_| format!("invalid hexadecimal address `{raw_spec}`"))?;
    if val >= pe.image_base {
        pe.va_to_rva(val).ok_or_else(|| {
            format!(
                "VA {} (`{raw_spec}`) is outside PE image [{}, {})",
                fmt_va(val),
                fmt_va(pe.image_base),
                fmt_va(pe.image_base.saturating_add(u64::from(pe.size_of_image)))
            )
        })
    } else {
        let rva = u32::try_from(val).map_err(|_| {
            format!(
                "address `{raw_spec}` exceeds 32-bit RVA range and is below image base {}",
                fmt_va(pe.image_base)
            )
        })?;
        if !pe.contains_rva(rva) {
            return Err(format!(
                "RVA {} (`{raw_spec}`) is outside PE image bounds (size {})",
                fmt_rva(rva),
                fmt_rva(pe.size_of_image)
            ));
        }
        Ok(rva)
    }
}

fn resolve_import_spec(pe: &Pe64, spec: &str) -> Result<Option<u32>, String> {
    if let Some((dll_part, sym_part)) = spec.split_once('!') {
        let dll_lower = dll_part.to_ascii_lowercase();
        let sym_trimmed = sym_part.trim();
        let matches: Vec<u32> = pe
            .imports
            .iter()
            .filter(|imp| {
                let dll_eq = imp.dll.to_ascii_lowercase() == dll_lower
                    || imp
                        .dll
                        .to_ascii_lowercase()
                        .strip_suffix(".dll")
                        .is_some_and(|stem| stem == dll_lower);
                if !dll_eq {
                    return false;
                }
                if let Some(ord_str) = sym_trimmed.strip_prefix('#') {
                    ord_str
                        .parse::<u16>()
                        .ok()
                        .is_some_and(|ord| imp.ordinal == Some(ord))
                } else {
                    imp.name.as_deref() == Some(sym_trimmed)
                }
            })
            .map(|imp| imp.iat_rva)
            .collect();
        return match matches.len() {
            0 => Ok(None),
            1 => Ok(Some(matches[0])),
            _ => Err(format!("ambiguous import target `{spec}`")),
        };
    }

    // Bare unique import name (e.g. `host_trace_sink`).
    let bare: Vec<u32> = pe
        .imports
        .iter()
        .filter(|imp| imp.name.as_deref() == Some(spec))
        .map(|imp| imp.iat_rva)
        .collect();
    if bare.len() == 1 {
        return Ok(Some(bare[0]));
    }
    Ok(None)
}

fn resolve_rtti_spec(rtti: &RttiIndex, spec: &str) -> Result<Option<u32>, String> {
    let Some((lhs, rhs)) = spec.rsplit_once("::") else {
        return Ok(None);
    };
    // Parse optional `[Base]` or `[+0x10]` subobject selector on either lhs or rhs.
    let (class_part, lhs_sub) = split_bracket_selector(lhs);
    let (member_part, rhs_sub) = split_bracket_selector(rhs);
    let sub_sel = lhs_sub.or(rhs_sub);

    let Some(cls) = rtti.class_by_name(class_part) else {
        return Ok(None);
    };

    fn pick_vtable<'a>(cls: &'a ClassInfo, sel: Option<&str>) -> Result<&'a VtableInfo, String> {
        match sel {
            None => cls.primary_vtable().or_else(|| cls.vtables.first()).ok_or_else(|| {
                format!("RTTI class `{}` has no recovered vtables", cls.demangled_name)
            }),
            Some(s) => {
                if let Some(off) = parse_u32_opt(s.trim_start_matches('+')) {
                    cls.vtable_at_offset(off).ok_or_else(|| {
                        format!(
                            "RTTI class `{}` has no vtable at subobject offset +0x{off:x}",
                            cls.demangled_name
                        )
                    })
                } else {
                    cls.vtables
                        .iter()
                        .find(|v| {
                            v.base_subobject
                                .as_deref()
                                .is_some_and(|b| b.eq_ignore_ascii_case(s))
                                || (v.is_primary
                                    && cls
                                        .direct_bases
                                        .first()
                                        .is_some_and(|b| b.eq_ignore_ascii_case(s)))
                                || (v.is_primary && cls.demangled_name.eq_ignore_ascii_case(s))
                        })
                        .ok_or_else(|| {
                            format!(
                                "RTTI class `{}` has no vtable matching subobject `{s}`",
                                cls.demangled_name
                            )
                        })
                }
            }
        }
    }

    if matches!(
        member_part,
        "vftable" | "`vftable'" | "vtable" | "VFTABLE"
    ) {
        let vt = pick_vtable(cls, sub_sel)?;
        return Ok(Some(vt.vtable_rva));
    }

    if matches!(member_part, "COL" | "col" | "CompleteObjectLocator") {
        let vt = pick_vtable(cls, sub_sel)?;
        return Ok(Some(vt.col_rva));
    }

    if let Some(idx_str) = member_part
        .strip_prefix("slot_")
        .or_else(|| member_part.strip_prefix("slot"))
    {
        if let Ok(idx) = idx_str.parse::<usize>() {
            let vt = pick_vtable(cls, sub_sel)?;
            let slot = vt.slot(idx).ok_or_else(|| {
                format!(
                    "vtable slot {idx} out of bounds for `{}` ({} slots)",
                    cls.demangled_name,
                    vt.len()
                )
            })?;
            return Ok(Some(slot.resolved_target_rva));
        }
    }

    Ok(None)
}

fn split_bracket_selector(s: &str) -> (&str, Option<&str>) {
    if let Some(open) = s.find('[') {
        if let Some(close) = s.rfind(']') {
            if close > open {
                return (&s[..open], Some(&s[open + 1..close]));
            }
        }
    }
    (s, None)
}

/// Dispatch a parsed [`Command`] with [`GlobalOpts`] and active [`MemoryGuard`].
pub fn execute(
    command: Command,
    global: &GlobalOpts,
    guard: &MemoryGuard,
) -> Result<CommandOutcome, CommandError> {
    match command {
        Command::Sysinfo => cmd_sysinfo(global, guard),
        Command::Info(args) => cmd_info(&args, global, guard),
        Command::Funcs(args) => cmd_funcs(&args, global, guard),
        Command::Callers(args) => cmd_callers(&args, global, guard),
        Command::Callees(args) => cmd_callees(&args, global, guard),
        Command::Path(args) => cmd_path(&args, global, guard),
        Command::Xrefs(args) => cmd_xrefs(&args, global, guard),
        Command::Rtti(args) => cmd_rtti(&args, global, guard),
        Command::Vcall(args) => cmd_vcall(&args, global, guard),
        Command::Hook(args) => cmd_hook(&args, global, guard),
        Command::Sig(args) => cmd_sig(&args, global, guard),
        Command::Reloc(args) => cmd_reloc(&args, global, guard),
        Command::UnwindDump(args) => cmd_unwind_dump(&args, global, guard),
        Command::MergeTrace(args) => cmd_merge_trace(&args, global, guard),
        Command::AddrlibCheck(args) => cmd_addrlib_check(&args, global, guard),
        Command::ScanContracts(args) => cmd_scan_contracts(&args, global, guard),
        Command::UpdateCheck(args) => cmd_update_check(&args, global, guard),
        Command::Export(args) => cmd_export(&args, global, guard),
        Command::Db(args) => cmd_db(&args, global, guard),
        Command::Map(args) => cmd_map(&args, global, guard),
        Command::Dump(args) => cmd_dump(&args, global, guard),
        Command::Rosetta(args) => cmd_rosetta(&args, global, guard),
        Command::RosettaEval(args) => cmd_rosetta_eval(&args, global, guard),
        Command::Papyrus(args) => cmd_papyrus(&args, global, guard),
        Command::View(args) => cmd_view(&args, global, guard),
        Command::Progress(args) => cmd_progress(&args, global, guard),
    }
}

fn to_pretty_json<T: Serialize>(value: &T) -> Result<String, String> {
    serde_json::to_string_pretty(value)
        .map_err(|e| format!("failed to serialize JSON output: {e}"))
}

fn map_write_err(err: ResourceWriteError) -> CommandError {
    match err {
        ResourceWriteError::Limit(lim) => CommandError::MemoryLimit(lim),
        ResourceWriteError::Io { path, source } => {
            CommandError::Message(format!("failed to write `{}`: {source}", path.display()))
        }
    }
}

fn write_artifact_file(
    guard: &MemoryGuard,
    path: &Path,
    content: &str,
) -> Result<usize, CommandError> {
    guard
        .write_file_checked(path, content.as_bytes())
        .map_err(map_write_err)?;
    Ok(content.len())
}

fn write_bundle_json_streaming(
    guard: &MemoryGuard,
    path: &Path,
    bundle: &CallMapBundle,
) -> Result<usize, CommandError> {
    let before = guard.disk_bytes_written();
    let mut writer = guard.create_limited_writer(path).map_err(map_write_err)?;
    if let Err(e) = bundle.write_json_pretty(&mut writer) {
        if let Some(lim) = writer.take_limit_error() {
            return Err(CommandError::MemoryLimit(lim));
        }
        return Err(CommandError::Message(format!(
            "failed to serialize callmap.v1 bundle to `{}`: {e}",
            path.display()
        )));
    }
    writer.commit().map_err(map_write_err)?;
    let bytes = guard.disk_bytes_written().saturating_sub(before) as usize;
    Ok(bytes)
}

// ============================================================================
// Flexible Hook Portfolio Loader
// ============================================================================

fn parse_strategy_str(s: &str) -> Result<StrategyKind, String> {
    match s.trim() {
        "IatHook" | "iat_hook" | "iat" | "IAT" => Ok(StrategyKind::IatHook),
        "VtableSwap" | "vtable_swap" | "vtable" => Ok(StrategyKind::VtableSwap),
        "CallsitePatch" | "callsite_patch" | "callsite" => Ok(StrategyKind::CallsitePatch),
        "InlineDetour5B" | "inline_detour_5b" | "inline_5b" | "5b" | "5B" => {
            Ok(StrategyKind::InlineDetour5B)
        }
        "InlineDetour14B" | "inline_detour_14b" | "inline_14b" | "14b" | "14B" => {
            Ok(StrategyKind::InlineDetour14B)
        }
        other => Err(format!("unknown hook strategy `{other}`")),
    }
}

fn load_hook_specs(path: &Path, ctx: &AnalysisContext) -> Result<Vec<HookSpec>, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read hooks file `{}`: {e}", path.display()))?;
    if let Ok(specs) = serde_json::from_str::<Vec<HookSpec>>(&raw) {
        return Ok(specs);
    }

    let val: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("failed to parse hooks JSON `{}`: {e}", path.display()))?;
    let items = if let Some(arr) = val.as_array() {
        arr
    } else if let Some(arr) = val.get("hooks").and_then(Value::as_array) {
        arr
    } else {
        return Err(format!(
            "hooks JSON `{}` must be an array or `{{\"hooks\": [...]}}`",
            path.display()
        ));
    };

    let mut out = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let obj = item.as_object().ok_or_else(|| {
            format!("hook entry #{i} in `{}` must be a JSON object", path.display())
        })?;
        let old_rva = if let Some(v) = obj.get("old_rva").or_else(|| obj.get("rva")) {
            resolve_json_rva(v, ctx, i)?
        } else if let Some(t) = obj.get("target").and_then(Value::as_str) {
            ctx.resolve(t)
                .map_err(|e| format!("hook entry #{i} target `{t}`: {e}"))?
        } else if let Some(id_val) = obj.get("id").and_then(Value::as_u64) {
            ctx.resolve(&format!("id:{id_val}"))
                .map_err(|e| format!("hook entry #{i} id {id_val}: {e}"))?
        } else if let Some(name) = obj.get("name").and_then(Value::as_str) {
            ctx.resolve(name)
                .map_err(|e| format!("hook entry #{i} name `{name}`: {e}"))?
        } else {
            return Err(format!(
                "hook entry #{i} is missing `old_rva`, `rva`, `target`, or `id`"
            ));
        };

        let name = obj
            .get("name")
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .unwrap_or_else(|| ctx.label(old_rva));

        let strategy = match obj.get("strategy") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(parse_strategy_str(s)?),
            Some(other) => {
                return Err(format!(
                    "hook entry #{i} has invalid `strategy` value `{other}`"
                ));
            }
        };

        let expected_vtable_class = obj
            .get("expected_vtable_class")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let expected_slot_index = obj
            .get("expected_slot_index")
            .and_then(Value::as_u64)
            .map(|n| n as usize);

        out.push(HookSpec {
            name,
            old_rva,
            strategy,
            expected_vtable_class,
            expected_slot_index,
        });
    }

    Ok(out)
}

fn load_hook_rvas(path: &Path, ctx: &AnalysisContext) -> Result<Vec<u32>, String> {
    if let Ok(specs) = load_hook_specs(path, ctx) {
        return Ok(specs.into_iter().map(|s| s.old_rva).collect());
    }
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read hooks file `{}`: {e}", path.display()))?;
    let val: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("failed to parse hooks JSON `{}`: {e}", path.display()))?;
    let items = if let Some(arr) = val.as_array() {
        arr
    } else if let Some(arr) = val.get("hooks").and_then(Value::as_array) {
        arr
    } else {
        return Err(format!(
            "hooks JSON `{}` must be an array of HookSpec/RVAs or `{{\"hooks\": [...]}}`",
            path.display()
        ));
    };
    let mut rvas = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        rvas.push(resolve_json_rva(item, ctx, i)?);
    }
    Ok(rvas)
}

fn resolve_json_rva(v: &Value, ctx: &AnalysisContext, idx: usize) -> Result<u32, String> {
    if let Some(n) = v.as_u64() {
        if n >= ctx.pe.image_base {
            ctx.pe.va_to_rva(n).ok_or_else(|| {
                format!("hook entry #{idx} VA {} is out of image bounds", fmt_va(n))
            })
        } else {
            u32::try_from(n).map_err(|_| format!("hook entry #{idx} RVA {n} overflows u32"))
        }
    } else if let Some(s) = v.as_str() {
        ctx.resolve(s)
            .map_err(|e| format!("hook entry #{idx} address `{s}`: {e}"))
    } else {
        Err(format!("hook entry #{idx} has unsupported address `{v}`"))
    }
}

// ============================================================================
// 0. sysinfo
// ============================================================================

#[derive(Serialize)]
struct SysinfoOutput {
    schema: &'static str,
    version: &'static str,
    os: &'static str,
    arch: &'static str,
    plain_english_summary: String,
    memory: MemoryBudgetSnapshot,
}

fn guard_cf_vcall_warning(pe: &Pe64, graph: &CallGraph) -> Option<String> {
    if pe.has_guard_cf() {
        let graph_sum = graph.summary();
        let non_vtable = graph_sum
            .indirect_call_count
            .saturating_sub(graph_sum.vtable_slot_call_count);
        if non_vtable == 0 {
            return None;
        }
        return Some(format!(
            "Control Flow Guard (IMAGE_DLLCHARACTERISTICS_GUARD_CF) is enabled: {} indirect call(s) remain non-vtable ({} vtable slot call(s) recovered); CFG dispatch indirections beyond intra-block slot loads may undercount virtual calls",
            non_vtable, graph_sum.vtable_slot_call_count
        ));
    }
    let cfg_sites = graph
        .indirect_calls
        .iter()
        .filter(|ic| {
            ic.rip_target.is_some()
                && (ic.rip_target == pe.guard_cf_dispatch_fptr_rva
                    || ic.rip_target == pe.guard_cf_check_fptr_rva)
        })
        .count();
    if cfg_sites == 0 {
        return None;
    }
    Some(format!(
        "Control Flow Guard flag is not set in DllCharacteristics, but {cfg_sites} indirect call(s) reference LoadConfig CFG check/dispatch pointers; partial CFG indirections beyond intra-block slot loads may undercount virtual calls"
    ))
}

fn render_memory_budget_section(out: &mut String, snap: &MemoryBudgetSnapshot) {
    write_section(out, "Memory & Hardware Budget");
    match (snap.system_total_bytes, snap.system_available_bytes) {
        (Some(tot), Some(avail)) => {
            write_kv(
                out,
                "System RAM",
                format!("{} total / {} available", format_bytes(tot), format_bytes(avail)),
            );
        }
        _ => write_kv(out, "System RAM", "unavailable on this platform"),
    }
    if let Some(cg) = snap.cgroup_limit_bytes {
        write_kv(out, "Container Limit", format_bytes(cg));
    }
    match (snap.storage_total_bytes, snap.storage_available_bytes) {
        (Some(tot), Some(avail)) => {
            write_kv(
                out,
                "Disk Storage",
                format!("{} free / {} total", format_bytes(avail), format_bytes(tot)),
            );
        }
        _ => write_kv(out, "Disk Storage", "unavailable on this platform"),
    }
    write_kv(
        out,
        "Active --max-ram",
        format!(
            "{} (mode: {}, enforcement: {})",
            snap.effective_limit_human,
            snap.mode,
            if snap.mode == "auto" {
                "adaptive (auto-scales without refusing)"
            } else if snap.mode == "unlimited" {
                "off"
            } else {
                "cooperative live-rss cap (exit 3)"
            }
        ),
    );
    write_kv(
        out,
        "Active --max-disk",
        format!(
            "{} (mode: {})",
            snap.effective_storage_limit_human, snap.storage_mode
        ),
    );
    write_kv(out, "Execution Profile", snap.profile.to_string());
    write_kv(
        out,
        "Worker Threads",
        format!(
            "{} active / {} CPU threads detected",
            snap.effective_threads, snap.cpu_threads
        ),
    );
    match (snap.process_rss_bytes, snap.process_peak_rss_bytes) {
        (Some(rss), Some(peak)) => write_kv(
            out,
            "Process RSS",
            format!("{} current / {} peak", format_bytes(rss), format_bytes(peak)),
        ),
        (Some(rss), None) => write_kv(out, "Process RSS", format_bytes(rss)),
        _ => {}
    }
}

fn format_guard_progress_line(prefix: &str, guard: &MemoryGuard) -> String {
    let snap = guard.snapshot();
    let disk_note = if snap.storage_mode == "unlimited" {
        String::new()
    } else {
        format!(", max-disk: {}", snap.effective_storage_limit_human)
    };
    match (snap.system_total_bytes, snap.system_available_bytes) {
        (Some(tot), Some(avail)) => format!(
            "[{prefix}] budget: RAM {} (mode: {}, profile: {}, system {} total / {} avail, {} threads{disk_note})",
            snap.effective_limit_human,
            snap.mode,
            snap.profile,
            format_bytes(tot),
            format_bytes(avail),
            snap.effective_threads
        ),
        _ => format!(
            "[{prefix}] budget: RAM {} (mode: {}, profile: {}, {} threads{disk_note})",
            snap.effective_limit_human, snap.mode, snap.profile, snap.effective_threads
        ),
    }
}

fn cmd_sysinfo(
    global: &GlobalOpts,
    guard: &MemoryGuard,
) -> Result<CommandOutcome, CommandError> {
    let probe_path = global
        .out
        .as_deref()
        .unwrap_or_else(|| Path::new("."));
    let snap = guard.snapshot_for_path(probe_path);
    let disk_clause = match (snap.storage_available_bytes, snap.storage_total_bytes) {
        (Some(avail), Some(tot)) => format!(
            ", {} free / {} total disk storage",
            format_bytes(avail),
            format_bytes(tot)
        ),
        _ => String::new(),
    };
    let plain_english_summary = match (snap.system_total_bytes, snap.system_available_bytes) {
        (Some(tot), Some(avail)) => format!(
            "Detected {} of system RAM ({} available){disk_clause}, and {} logical CPU thread(s). \
             Active limits: --max-ram {} (mode: {}, profile: {}), --max-disk {} (mode: {}), {} worker thread(s). \
             Agents and users can override limits directly via --max-ram, --max-disk/--max-storage, --threads, and --low-ram.",
            format_bytes(tot),
            format_bytes(avail),
            snap.cpu_threads,
            snap.effective_limit_human,
            snap.mode,
            snap.profile,
            snap.effective_storage_limit_human,
            snap.storage_mode,
            snap.effective_threads,
        ),
        _ => format!(
            "Detected {} logical CPU thread(s){disk_clause} (OS memory query unavailable). \
             Active limits: --max-ram {} (mode: {}, profile: {}), --max-disk {} (mode: {}), {} worker thread(s).",
            snap.cpu_threads,
            snap.effective_limit_human,
            snap.mode,
            snap.profile,
            snap.effective_storage_limit_human,
            snap.storage_mode,
            snap.effective_threads,
        ),
    };

    let payload = SysinfoOutput {
        schema: "callscope.sysinfo.v1",
        version: env!("CARGO_PKG_VERSION"),
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        plain_english_summary,
        memory: snap,
    };

    if global.json {
        return Ok(CommandOutcome::ok(to_pretty_json(&payload)?));
    }

    let mut out = String::new();
    write_section(&mut out, "Plain-English Summary");
    let _ = writeln!(out, "  {}", payload.plain_english_summary);
    render_memory_budget_section(&mut out, &payload.memory);
    write_kv(
        &mut out,
        "Override Flags",
        "--max-ram auto|16G|4096M|75%|unlimited, --max-disk/--max-storage unlimited|500M|2G|50%, --low-ram, --threads N (or CALLSCOPE_MAX_RAM / CALLSCOPE_MAX_DISK / CALLSCOPE_MAX_STORAGE / CALLSCOPE_LOW_RAM / CALLSCOPE_THREADS)",
    );
    Ok(CommandOutcome::ok(out))
}

// ============================================================================
// 1. info
// ============================================================================

#[derive(Serialize)]
struct InfoOutput {
    binary: String,
    pe: PeSummary,
    eh_function_count: usize,
    max_exec_entropy: f64,
    warnings: Vec<String>,
    sections: Vec<SectionInfo>,
    graph: CallGraphSummary,
    rtti: RttiSummary,
    memory: MemoryBudgetSnapshot,
}

fn validate_cache_sha(actual_sha: &str, cache_path: &Path) -> Result<CacheDb, CommandError> {
    let cache = CacheDb::open_readonly(cache_path)
        .map_err(|e| format!("failed to open cache `{}`: {e}", cache_path.display()))?;
    match cache.pe_sha256()? {
        Some(stored) if stored.eq_ignore_ascii_case(actual_sha) => Ok(cache),
        Some(stored) => Err(CommandError::Message(format!(
            "cache `{}` PE SHA-256 mismatch (expected {actual_sha}, cache has {stored}); rebuild with `callscope export --sqlite`",
            cache_path.display()
        ))),
        None => Err(CommandError::Message(format!(
            "cache `{}` has no `pe_sha256` metadata; rebuild with `callscope export --sqlite`",
            cache_path.display()
        ))),
    }
}

fn open_validated_cache(pe_path: &Path, cache_path: &Path) -> Result<CacheDb, CommandError> {
    let bytes = fs::read(pe_path)
        .map_err(|e| format!("failed to read PE `{}` for cache check: {e}", pe_path.display()))?;
    let actual_sha = pe64::sha256_hex(&bytes);
    drop(bytes);
    validate_cache_sha(&actual_sha, cache_path)
}

fn cmd_info(
    args: &InfoArgs,
    global: &GlobalOpts,
    guard: &MemoryGuard,
) -> Result<CommandOutcome, CommandError> {
    if let Some(cache_path) = &global.cache {
        if global.symbols.is_empty() && global.map.is_none() && global.addrlib.is_none() {
            let _ = open_validated_cache(&args.pe, cache_path)?;
            return cmd_db(&DbArgs::Stats { db: cache_path.clone() }, global, guard);
        }
    }
    let ctx = AnalysisContext::load(&args.pe, global, guard)?;
    let pe_sum = ctx.pe.summary();
    let graph_sum = ctx.graph.summary();
    let rtti_sum = ctx.rtti.summary();
    let eh_function_count = ctx
        .pe
        .functions
        .iter()
        .filter(|f| f.unwind.as_ref().is_some_and(UnwindInfo::has_ehandler))
        .count();

    let max_exec_entropy = ctx.pe.max_exec_entropy();
    let mut warnings = ctx.pe.detect_packing_warnings();
    if let Some(cfg_warn) = guard_cf_vcall_warning(&ctx.pe, &ctx.graph) {
        warnings.push(cfg_warn);
    }
    let total_call_sites = graph_sum
        .call_edge_count
        .saturating_add(graph_sum.indirect_call_count);
    if graph_sum.function_count >= 1000
        && total_call_sites.saturating_mul(10) < graph_sum.function_count
    {
        warnings.push(format!(
            "unusually sparse call graph ({} direct/import edges, {} indirect calls across {} functions); executable code may be encrypted, packed, or obfuscated",
            graph_sum.call_edge_count, graph_sum.indirect_call_count, graph_sum.function_count
        ));
    }
    for w in &warnings {
        eprintln!("warning: {w}");
    }

    let memory = guard.snapshot_for_path(global.out.as_deref().unwrap_or_else(|| Path::new(".")));
    let payload = InfoOutput {
        binary: args.pe.display().to_string(),
        pe: pe_sum.clone(),
        eh_function_count,
        max_exec_entropy,
        warnings: warnings.clone(),
        sections: ctx.pe.sections.clone(),
        graph: graph_sum.clone(),
        rtti: rtti_sum.clone(),
        memory: memory.clone(),
    };

    if global.json {
        return Ok(CommandOutcome::ok(to_pretty_json(&payload)?));
    }

    let mut out = String::new();
    write_section(&mut out, &format!("PE32+ Summary: {}", args.pe.display()));
    write_kv(&mut out, "ImageBase", fmt_va(pe_sum.image_base));
    write_kv(
        &mut out,
        "SizeOfImage",
        format!("{} ({} bytes)", fmt_rva(pe_sum.size_of_image), pe_sum.size_of_image),
    );
    write_kv(
        &mut out,
        "EntryPoint",
        format!("{} ({})", fmt_rva(pe_sum.entry_point_rva), ctx.label(pe_sum.entry_point_rva)),
    );
    write_kv(&mut out, "Timestamp", format!("0x{:08x}", pe_sum.timestamp));
    write_kv(&mut out, "Exports / Imports", format!("{} / {}", pe_sum.export_count, pe_sum.import_count));
    write_kv(&mut out, "DIR64 Relocs", pe_sum.reloc_dir64_count);
    write_kv(&mut out, "Strings", pe_sum.string_count);
    if pe_sum.guard_cf {
        write_kv(&mut out, "Control Flow Guard", "enabled (IMAGE_DLLCHARACTERISTICS_GUARD_CF)");
    }
    write_kv(
        &mut out,
        ".pdata / Functions",
        format!(
            "{} RFs -> {} primary ({} chained cold chunks, {} with EH)",
            pe_sum.runtime_function_count,
            pe_sum.function_count,
            pe_sum.chained_chunk_count,
            eh_function_count
        ),
    );

    if !warnings.is_empty() {
        write_section(&mut out, &format!("Warnings ({})", warnings.len()));
        for w in &warnings {
            let _ = writeln!(out, "  ! {w}");
        }
    }

    write_section(&mut out, &format!("Sections ({})", ctx.pe.sections.len()));
    let mut sec_tbl = Table::new(&[
        ("Name", Align::Left),
        ("VAddr", Align::Right),
        ("VSize", Align::Right),
        ("RawPtr", Align::Right),
        ("RawSize", Align::Right),
        ("Perms", Align::Left),
        ("Entropy", Align::Right),
        ("Chars", Align::Right),
    ]);
    for sec in &ctx.pe.sections {
        sec_tbl.push_row([
            sec.name.clone(),
            fmt_rva(sec.virtual_address),
            fmt_rva(sec.virtual_size),
            fmt_rva(sec.raw_ptr),
            fmt_rva(sec.raw_size),
            fmt_section_perms(sec),
            format!("{:.2}", ctx.pe.section_entropy(sec)),
            format!("0x{:08x}", sec.characteristics),
        ]);
    }
    out.push_str(&sec_tbl.render());

    write_section(&mut out, "RTTI & Vtable Summary");
    write_kv(
        &mut out,
        "Classes",
        format!(
            "{} (MI: {}, VI: {})",
            rtti_sum.class_count, rtti_sum.mi_class_count, rtti_sum.vi_class_count
        ),
    );
    write_kv(
        &mut out,
        "Vtables",
        format!(
            "{} (primary: {}, secondary: {})",
            rtti_sum.vtable_count, rtti_sum.primary_vtable_count, rtti_sum.secondary_vtable_count
        ),
    );
    write_kv(
        &mut out,
        "Vtable Slots",
        format!(
            "{} (pure stubs: {}, adjustors: {})",
            rtti_sum.total_slot_count,
            rtti_sum.pure_stub_slot_count,
            rtti_sum.adjustor_thunk_slot_count
        ),
    );
    write_kv(
        &mut out,
        "Ctors / Dtors",
        format!("{} / {}", rtti_sum.ctor_count, rtti_sum.dtor_count),
    );
    write_kv(
        &mut out,
        "Virtual Calls",
        format!(
            "{} detected ({} with RTTI targets [unique: {}, multi: {}], {} empty; ExactLocal: {}, Hierarchy: {}, SlotWide: {})",
            rtti_sum.vcall_count,
            rtti_sum.resolved_vcall_count,
            rtti_sum.unique_target_vcall_count,
            rtti_sum.multi_target_vcall_count,
            rtti_sum.unresolved_empty_vcall_count,
            rtti_sum.exact_local_vcall_count,
            rtti_sum.hierarchy_narrowed_vcall_count,
            rtti_sum.slot_wide_vcall_count
        ),
    );

    write_section(&mut out, "Call Graph Summary");
    write_kv(
        &mut out,
        "Functions",
        format!(
            "{} (.pdata: {}, inferred leaf: {}, cold: {}, thunks: {})",
            graph_sum.function_count,
            graph_sum.pdata_function_count,
            graph_sum.inferred_leaf_count,
            graph_sum.cold_chunk_function_count,
            graph_sum.thunk_count
        ),
    );
    write_kv(
        &mut out,
        "Call Edges",
        format!(
            "{} (direct: {}, tail: {}, import: {})",
            graph_sum.call_edge_count,
            graph_sum.direct_call_count,
            graph_sum.tail_call_count,
            graph_sum.import_call_count
        ),
    );
    write_kv(
        &mut out,
        "Indirect Calls",
        format!(
            "{} (vtable slot: {})",
            graph_sum.indirect_call_count, graph_sum.vtable_slot_call_count
        ),
    );
    write_kv(
        &mut out,
        "Xrefs",
        format!(
            "RIP: {} (strings: {}, addr_taken: {}), DIR64 ptrs: {}",
            graph_sum.data_xref_count,
            graph_sum.string_xref_count,
            graph_sum.code_addr_taken_count,
            graph_sum.data_ptr_xref_count
        ),
    );
    write_kv(
        &mut out,
        "ICF Clusters",
        format!(
            "{} exact, {} RIP-masked",
            graph_sum.icf_group_count, graph_sum.masked_icf_group_count
        ),
    );

    render_memory_budget_section(&mut out, &payload.memory);

    Ok(CommandOutcome::ok(out))
}

// ============================================================================
// 2. funcs
// ============================================================================

#[derive(Serialize)]
struct FuncRow {
    primary_rva: u32,
    va: u64,
    size_bytes: u32,
    insn_count: u32,
    chunk_count: usize,
    has_cold_chunks: bool,
    is_leaf_inferred: bool,
    is_thunk: bool,
    icf_group_id: Option<usize>,
    masked_icf_group_id: Option<usize>,
    prolog_size: u8,
    stack_alloc_bytes: u64,
    frame_reg: Option<String>,
    has_ehandler: bool,
    eh_kind: EhKind,
    name: String,
    symbol_name: Option<String>,
}

#[derive(Serialize)]
struct FuncsOutput {
    total_functions: usize,
    total_matched: usize,
    returned: usize,
    functions: Vec<FuncRow>,
}

fn cmd_funcs(
    args: &FuncsArgs,
    global: &GlobalOpts,
    guard: &MemoryGuard,
) -> Result<CommandOutcome, CommandError> {
    if let Some(cache_path) = &global.cache {
        if global.symbols.is_empty() && global.map.is_none() && global.addrlib.is_none() {
            let cache = open_validated_cache(&args.pe, cache_path)?;
            let rows = cache.funcs(
                args.filter.as_deref(),
                args.cold_only,
                args.leaf_only,
                args.icf_only,
                args.limit,
            )?;
            if global.json {
                return Ok(CommandOutcome::ok(to_pretty_json(&serde_json::json!({
                    "cached": true,
                    "functions": rows,
                }))?));
            }
            let mut tbl = Table::new(&[
                ("RVA", Align::Left),
                ("Name", Align::Left),
                ("Size", Align::Right),
                ("Insns", Align::Right),
                ("Callers", Align::Right),
                ("Callees", Align::Right),
                ("EH", Align::Left),
            ]);
            for f in &rows {
                tbl.push_row([
                    f.rva_hex.clone(),
                    f.display_name.clone(),
                    f.size_bytes.to_string(),
                    f.insn_count.to_string(),
                    f.callers_count.to_string(),
                    f.callees_count.to_string(),
                    f.eh_kind.clone(),
                ]);
            }
            return Ok(CommandOutcome::ok(format!(
                "Functions ({}, cached):\n{}",
                rows.len(),
                tbl.render()
            )));
        }
    }
    let ctx = AnalysisContext::load_without_vcalls(&args.pe, global, guard)?;
    let filter_lower = args.filter.as_ref().map(|f| f.to_ascii_lowercase());

    let mut rows = Vec::new();
    for gf in &ctx.graph.functions {
        if args.cold_only && !gf.has_cold_chunks {
            continue;
        }
        if args.leaf_only && !gf.is_leaf_inferred {
            continue;
        }
        if args.icf_only && gf.icf_group_id.is_none() {
            continue;
        }

        let name = ctx.label(gf.primary_rva);
        let symbol_name = ctx.opt_label(gf.primary_rva);
        if let Some(pat) = &filter_lower {
            let rva_hex = fmt_rva(gf.primary_rva);
            let matched = name.to_ascii_lowercase().contains(pat)
                || rva_hex.to_ascii_lowercase().contains(pat)
                || symbol_name
                    .as_deref()
                    .is_some_and(|s| s.to_ascii_lowercase().contains(pat));
            if !matched {
                continue;
            }
        }

        let unwind = ctx
            .pe
            .func_by_primary(gf.primary_rva)
            .and_then(|rec| rec.unwind.as_ref());
        let prolog_size = unwind.map_or(0, |u| u.prolog_size);
        let stack_alloc_bytes = unwind.map_or(0, UnwindInfo::stack_alloc_bytes);
        let frame_reg = unwind
            .filter(|u| u.frame_reg != 0)
            .map(|u| pe64::reg_name(u.frame_reg).to_string());
        let has_ehandler = unwind.is_some_and(UnwindInfo::has_ehandler);
        let eh_kind = unwind.map_or(EhKind::None, |u| u.eh_kind);

        rows.push(FuncRow {
            primary_rva: gf.primary_rva,
            va: ctx.pe.rva_to_va(gf.primary_rva),
            size_bytes: gf.size_bytes,
            insn_count: gf.insn_count,
            chunk_count: gf.chunks.len(),
            has_cold_chunks: gf.has_cold_chunks,
            is_leaf_inferred: gf.is_leaf_inferred,
            is_thunk: gf.is_thunk,
            icf_group_id: gf.icf_group_id,
            masked_icf_group_id: gf.masked_icf_group_id,
            prolog_size,
            stack_alloc_bytes,
            frame_reg,
            has_ehandler,
            eh_kind,
            name,
            symbol_name,
        });
    }

    let total_matched = rows.len();
    if let Some(limit) = args.limit {
        rows.truncate(limit);
    }
    let returned = rows.len();

    let payload = FuncsOutput {
        total_functions: ctx.graph.functions.len(),
        total_matched,
        returned,
        functions: rows,
    };

    if global.json {
        return Ok(CommandOutcome::ok(to_pretty_json(&payload)?));
    }

    let mut out = String::new();
    write_section(
        &mut out,
        &format!(
            "Functions ({} shown / {} matched / {} total)",
            payload.returned, payload.total_matched, payload.total_functions
        ),
    );
    if payload.functions.is_empty() {
        out.push_str("  (no matching functions)\n");
        return Ok(CommandOutcome::ok(out));
    }

    let mut tbl = Table::new(&[
        ("RVA", Align::Right),
        ("Size", Align::Right),
        ("Insns", Align::Right),
        ("Chunks", Align::Right),
        ("Prolog", Align::Right),
        ("Stack", Align::Right),
        ("EH", Align::Left),
        ("Flags", Align::Left),
        ("Name", Align::Left),
    ]);
    for f in &payload.functions {
        let mut flags = Vec::new();
        if f.is_leaf_inferred {
            flags.push("LEAF".to_string());
        }
        if f.has_cold_chunks {
            flags.push(format!("COLD({})", f.chunk_count - 1));
        }
        if f.is_thunk {
            flags.push("THUNK".to_string());
        }
        if let Some(gid) = f.icf_group_id {
            flags.push(format!("ICF#{gid}"));
        }
        let frame_str = if f.stack_alloc_bytes > 0 {
            match &f.frame_reg {
                Some(r) => format!("0x{:x}({r})", f.stack_alloc_bytes),
                None => format!("0x{:x}", f.stack_alloc_bytes),
            }
        } else {
            "-".to_string()
        };
        tbl.push_row([
            fmt_rva(f.primary_rva),
            f.size_bytes.to_string(),
            f.insn_count.to_string(),
            f.chunk_count.to_string(),
            if f.prolog_size > 0 {
                format!("{}B", f.prolog_size)
            } else {
                "-".to_string()
            },
            frame_str,
            fmt_eh_kind(f.eh_kind).to_string(),
            if flags.is_empty() {
                "-".to_string()
            } else {
                flags.join(",")
            },
            f.name.clone(),
        ]);
    }
    out.push_str(&tbl.render());
    Ok(CommandOutcome::ok(out))
}

// ============================================================================
// 3. callers
// ============================================================================

#[derive(Serialize)]
struct CallerEdgeRow {
    caller_rva: u32,
    caller_name: String,
    site_rva: u32,
    kind: CallKind,
    via_thunk: bool,
}

#[derive(Serialize)]
struct AddrTakenRow {
    func_rva: u32,
    func_name: String,
    site_rva: u32,
    is_lea: bool,
    dest_reg: Option<String>,
}

#[derive(Serialize)]
struct DataPtrRow {
    ptr_rva: u32,
    section: Option<String>,
    symbol_name: Option<String>,
}

#[derive(Serialize)]
struct CallersOutput {
    target_rva: u32,
    target_va: u64,
    target_name: String,
    direct_callers: Vec<CallerEdgeRow>,
    tail_callers: Vec<CallerEdgeRow>,
    addr_taken_by: Vec<AddrTakenRow>,
    data_ptrs_to: Vec<DataPtrRow>,
    vtable_slots: Vec<VtableSlotRef>,
}

fn cmd_callers(
    args: &CallersArgs,
    global: &GlobalOpts,
    guard: &MemoryGuard,
) -> Result<CommandOutcome, CommandError> {
    if let Some(cache_path) = &global.cache {
        if global.symbols.is_empty() && global.map.is_none() && global.addrlib.is_none() {
            let _ = open_validated_cache(&args.pe, cache_path)?;
            return cmd_db(
                &DbArgs::Callers {
                    target: args.target.clone(),
                    db: cache_path.clone(),
                },
                global,
                guard,
            );
        }
    }
    let ctx = AnalysisContext::load_without_vcalls(&args.pe, global, guard)?;
    let target_rva = ctx.resolve(&args.target)?;

    let mut direct_callers = Vec::new();
    let mut tail_callers = Vec::new();
    for edge in ctx.graph.callers(target_rva) {
        let row = CallerEdgeRow {
            caller_rva: edge.caller_rva,
            caller_name: ctx.label(edge.caller_rva),
            site_rva: edge.site_rva,
            kind: edge.kind,
            via_thunk: edge.via_thunk,
        };
        match edge.kind {
            CallKind::DirectCall | CallKind::ImportCall => direct_callers.push(row),
            CallKind::TailCall | CallKind::ImportTail => tail_callers.push(row),
        }
    }

    let addr_taken_by: Vec<AddrTakenRow> = ctx
        .graph
        .addr_taken_by(target_rva)
        .into_iter()
        .map(|x| AddrTakenRow {
            func_rva: x.func_rva,
            func_name: ctx.label(x.func_rva),
            site_rva: x.site_rva,
            is_lea: x.is_lea,
            dest_reg: x.dest_reg.clone(),
        })
        .collect();

    let data_ptrs_to: Vec<DataPtrRow> = ctx
        .graph
        .data_ptrs_to(target_rva)
        .into_iter()
        .map(|p| DataPtrRow {
            ptr_rva: p.ptr_rva,
            section: ctx.pe.section_of_rva(p.ptr_rva).map(|s| s.name.clone()),
            symbol_name: ctx.opt_label(p.ptr_rva),
        })
        .collect();

    let vtable_slots = ctx.rtti.vtables_containing_func(target_rva);

    let payload = CallersOutput {
        target_rva,
        target_va: ctx.pe.rva_to_va(target_rva),
        target_name: ctx.label(target_rva),
        direct_callers,
        tail_callers,
        addr_taken_by,
        data_ptrs_to,
        vtable_slots,
    };

    if global.json {
        return Ok(CommandOutcome::ok(to_pretty_json(&payload)?));
    }

    let mut out = String::new();
    write_section(
        &mut out,
        &format!(
            "Callers & References to {} ({} / {})",
            payload.target_name,
            fmt_rva(payload.target_rva),
            fmt_va(payload.target_va)
        ),
    );

    render_caller_table(&mut out, "Direct Callers", &payload.direct_callers);
    render_caller_table(&mut out, "Tail Callers", &payload.tail_callers);

    write_section(
        &mut out,
        &format!("Address Taken By ({})", payload.addr_taken_by.len()),
    );
    if payload.addr_taken_by.is_empty() {
        out.push_str("  (none)\n");
    } else {
        let mut tbl = Table::new(&[
            ("Func RVA", Align::Right),
            ("Site RVA", Align::Right),
            ("Reg", Align::Left),
            ("Function", Align::Left),
        ]);
        for x in &payload.addr_taken_by {
            tbl.push_row([
                fmt_rva(x.func_rva),
                fmt_rva(x.site_rva),
                x.dest_reg.clone().unwrap_or_else(|| "-".to_string()),
                x.func_name.clone(),
            ]);
        }
        out.push_str(&tbl.render());
    }

    write_section(
        &mut out,
        &format!("DIR64 Data Pointers ({})", payload.data_ptrs_to.len()),
    );
    if payload.data_ptrs_to.is_empty() {
        out.push_str("  (none)\n");
    } else {
        let mut tbl = Table::new(&[
            ("Ptr RVA", Align::Right),
            ("Section", Align::Left),
            ("Label", Align::Left),
        ]);
        for p in &payload.data_ptrs_to {
            tbl.push_row([
                fmt_rva(p.ptr_rva),
                p.section.clone().unwrap_or_else(|| "-".to_string()),
                p.symbol_name.clone().unwrap_or_else(|| "-".to_string()),
            ]);
        }
        out.push_str(&tbl.render());
    }

    write_section(
        &mut out,
        &format!("RTTI Vtable Slots ({})", payload.vtable_slots.len()),
    );
    if payload.vtable_slots.is_empty() {
        out.push_str("  (none)\n");
    } else {
        let mut tbl = Table::new(&[
            ("Class", Align::Left),
            ("SubObj", Align::Right),
            ("Vtable", Align::Right),
            ("Slot", Align::Right),
            ("Func RVA", Align::Right),
            ("Adjustor", Align::Right),
        ]);
        for s in &payload.vtable_slots {
            tbl.push_row([
                s.class_name.clone(),
                format!("+0x{:x}", s.subobject_offset),
                fmt_rva(s.vtable_rva),
                format!("#{} (+0x{:x})", s.slot_index, s.byte_offset),
                fmt_rva(s.func_rva),
                s.adjustor_delta
                    .map(fmt_signed_hex)
                    .unwrap_or_else(|| "-".to_string()),
            ]);
        }
        out.push_str(&tbl.render());
    }

    Ok(CommandOutcome::ok(out))
}

fn render_caller_table(out: &mut String, heading: &str, rows: &[CallerEdgeRow]) {
    write_section(out, &format!("{heading} ({})", rows.len()));
    if rows.is_empty() {
        out.push_str("  (none)\n");
        return;
    }
    let mut tbl = Table::new(&[
        ("Caller RVA", Align::Right),
        ("Site RVA", Align::Right),
        ("Kind", Align::Left),
        ("Thunk", Align::Left),
        ("Caller", Align::Left),
    ]);
    for c in rows {
        tbl.push_row([
            fmt_rva(c.caller_rva),
            fmt_rva(c.site_rva),
            format!("{:?}", c.kind),
            if c.via_thunk { "yes" } else { "no" }.to_string(),
            c.caller_name.clone(),
        ]);
    }
    out.push_str(&tbl.render());
}

// ============================================================================
// 4. callees
// ============================================================================

#[derive(Serialize)]
struct CalleeRow {
    depth: usize,
    rva: u32,
    name: String,
    kind: CallKind,
    via_rva: u32,
    via_name: String,
    import: Option<String>,
}

#[derive(Serialize)]
struct IndirectSiteRow {
    site_rva: u32,
    kind: IndirectKind,
    base_reg: Option<String>,
    slot_offset: Option<i64>,
    rip_target: Option<u32>,
    is_tail: bool,
    vcall: Option<VcallResolution>,
}

#[derive(Serialize)]
struct CalleesOutput {
    target_rva: u32,
    target_va: u64,
    target_name: String,
    max_depth: usize,
    callees: Vec<CalleeRow>,
    indirect_sites: Vec<IndirectSiteRow>,
}

fn cmd_callees(
    args: &CalleesArgs,
    global: &GlobalOpts,
    guard: &MemoryGuard,
) -> Result<CommandOutcome, CommandError> {
    if let Some(cache_path) = &global.cache {
        if global.symbols.is_empty() && global.map.is_none() && global.addrlib.is_none() {
            let _ = open_validated_cache(&args.pe, cache_path)?;
            return cmd_db(
                &DbArgs::Callees {
                    target: args.target.clone(),
                    db: cache_path.clone(),
                    depth: args.depth,
                },
                global,
                guard,
            );
        }
    }
    let ctx = AnalysisContext::load(&args.pe, global, guard)?;
    let target_rva = ctx.resolve(&args.target)?;

    let reachable: Vec<ReachableNode> = ctx.graph.callees(target_rva, args.depth);
    let callees: Vec<CalleeRow> = reachable
        .into_iter()
        .map(|n| {
            let imp_name = n.import.as_ref().map(|i| i.display_name());
            let name = imp_name.clone().unwrap_or_else(|| ctx.label(n.rva));
            CalleeRow {
                depth: n.depth,
                rva: n.rva,
                name,
                kind: n.kind,
                via_rva: n.via_rva,
                via_name: ctx.label(n.via_rva),
                import: imp_name,
            }
        })
        .collect();

    let indirect_sites: Vec<IndirectSiteRow> = ctx
        .graph
        .indirect_calls_in(target_rva)
        .into_iter()
        .map(|s| IndirectSiteRow {
            site_rva: s.site_rva,
            kind: s.kind,
            base_reg: s.base_reg.clone(),
            slot_offset: s.slot_offset,
            rip_target: s.rip_target,
            is_tail: s.is_tail,
            vcall: ctx.rtti.vcall_at(s.site_rva).cloned(),
        })
        .collect();

    let payload = CalleesOutput {
        target_rva,
        target_va: ctx.pe.rva_to_va(target_rva),
        target_name: ctx.label(target_rva),
        max_depth: args.depth,
        callees,
        indirect_sites,
    };

    if global.json {
        return Ok(CommandOutcome::ok(to_pretty_json(&payload)?));
    }

    let mut out = String::new();
    write_section(
        &mut out,
        &format!(
            "Callees of {} ({}) up to depth {}",
            payload.target_name,
            fmt_rva(payload.target_rva),
            payload.max_depth
        ),
    );
    if payload.callees.is_empty() {
        out.push_str("  (no direct/tail/import callees)\n");
    } else {
        let mut tbl = Table::new(&[
            ("Depth", Align::Right),
            ("Callee RVA", Align::Right),
            ("Kind", Align::Left),
            ("Via", Align::Left),
            ("Callee", Align::Left),
        ]);
        for c in &payload.callees {
            tbl.push_row([
                c.depth.to_string(),
                fmt_rva(c.rva),
                format!("{:?}", c.kind),
                format!("{} ({})", c.via_name, fmt_rva(c.via_rva)),
                c.name.clone(),
            ]);
        }
        out.push_str(&tbl.render());
    }

    write_section(
        &mut out,
        &format!(
            "Indirect & Virtual Call Sites in {} ({})",
            payload.target_name,
            payload.indirect_sites.len()
        ),
    );
    if payload.indirect_sites.is_empty() {
        out.push_str("  (none)\n");
    } else {
        let mut tbl = Table::new(&[
            ("Site RVA", Align::Right),
            ("Kind", Align::Left),
            ("Operand", Align::Left),
            ("Confidence", Align::Left),
            ("Candidates", Align::Left),
        ]);
        for s in &payload.indirect_sites {
            let op = match s.kind {
                IndirectKind::VtableSlot => format!(
                    "[{} + 0x{:x}]",
                    s.base_reg.as_deref().unwrap_or("?"),
                    s.slot_offset.unwrap_or(0)
                ),
                IndirectKind::RipMem => format!("[rip -> {}]", fmt_opt_rva(s.rip_target)),
                IndirectKind::RegDirect => s.base_reg.clone().unwrap_or_else(|| "reg".to_string()),
                IndirectKind::OtherMem => s.base_reg.clone().unwrap_or_else(|| "[mem]".to_string()),
            };
            let (conf, cands) = match &s.vcall {
                Some(vc) => {
                    let c_list: Vec<String> = vc
                        .candidates
                        .iter()
                        .take(4)
                        .map(|c| {
                            format!(
                                "{}::slot_{}({})",
                                c.class_name,
                                vc.slot_index,
                                fmt_rva(c.resolved_target_rva)
                            )
                        })
                        .collect();
                    let suffix = if vc.candidates.len() > 4 {
                        format!(" +{} more", vc.candidates.len() - 4)
                    } else {
                        String::new()
                    };
                    (format!("{:?}", vc.confidence), format!("{}{suffix}", c_list.join(", ")))
                }
                None => ("-".to_string(), "-".to_string()),
            };
            tbl.push_row([
                fmt_rva(s.site_rva),
                format!("{:?}{}", s.kind, if s.is_tail { " (tail)" } else { "" }),
                op,
                conf,
                cands,
            ]);
        }
        out.push_str(&tbl.render());
    }

    Ok(CommandOutcome::ok(out))
}

// ============================================================================
// 5. path
// ============================================================================

#[derive(Serialize)]
struct PathHop {
    from_rva: u32,
    from_name: String,
    to_rva: u32,
    to_name: String,
    site_rva: Option<u32>,
    kind: String,
    dynamic_count: Option<u64>,
    runtime_classes: Vec<String>,
}

#[derive(Serialize)]
struct PathEntry {
    length: usize,
    nodes: Vec<u32>,
    node_names: Vec<String>,
    hops: Vec<PathHop>,
}

#[derive(Serialize)]
struct PathOutput {
    from_rva: u32,
    from_name: String,
    to_rva: u32,
    to_name: String,
    max_depth: usize,
    max_paths: usize,
    used_trace: bool,
    found: bool,
    paths: Vec<PathEntry>,
}

fn cmd_path(
    args: &PathArgs,
    global: &GlobalOpts,
    guard: &MemoryGuard,
) -> Result<CommandOutcome, CommandError> {
    let ctx = AnalysisContext::load_with_vcalls(&args.pe, global, args.trace.is_some(), guard)?;
    let from_rva = ctx.resolve(&args.from)?;
    let to_rva = ctx.resolve(&args.to)?;

    let mut path_entries = Vec::new();
    let used_trace = args.trace.is_some();

    if let Some(trace_path) = &args.trace {
        let edges = parse_trace_jsonl_file(trace_path)
            .map_err(|e| format!("failed to parse trace `{}`: {e}", trace_path.display()))?;
        let merged = merge_trace(&ctx.pe, &ctx.graph, &ctx.rtti, &edges);
        let raw_paths = merged_shortest_paths(&merged, from_rva, to_rva, args.max_depth, args.max_paths);
        for nodes in raw_paths {
            let mut hops = Vec::with_capacity(nodes.len().saturating_sub(1));
            for pair in nodes.windows(2) {
                let (u, v) = (pair[0], pair[1]);
                let best = best_merged_edge(&merged, u, v);
                let (site_rva, kind, dynamic_count, runtime_classes) = match best {
                    Some(e) => (
                        Some(e.site_rva),
                        format!("{:?}", e.provenance),
                        (e.dynamic_count > 0).then_some(e.dynamic_count),
                        e.runtime_class_names()
                            .into_iter()
                            .map(ToString::to_string)
                            .collect(),
                    ),
                    None => (None, "Unknown".to_string(), None, Vec::new()),
                };
                hops.push(PathHop {
                    from_rva: u,
                    from_name: ctx.label(u),
                    to_rva: v,
                    to_name: ctx.label(v),
                    site_rva,
                    kind,
                    dynamic_count,
                    runtime_classes,
                });
            }
            let node_names = nodes.iter().map(|&r| ctx.label(r)).collect();
            path_entries.push(PathEntry {
                length: hops.len(),
                nodes,
                node_names,
                hops,
            });
        }
    } else {
        let raw_paths = ctx
            .graph
            .shortest_paths(from_rva, to_rva, args.max_depth, args.max_paths);
        for nodes in raw_paths {
            let mut hops = Vec::with_capacity(nodes.len().saturating_sub(1));
            for pair in nodes.windows(2) {
                let (u, v) = (pair[0], pair[1]);
                let edge: Option<&CallEdge> = ctx
                    .graph
                    .calls_from(u)
                    .into_iter()
                    .find(|e| e.callee_rva == v);
                let (site_rva, kind) = match edge {
                    Some(e) => (Some(e.site_rva), format!("{:?}", e.kind)),
                    None => (None, "DirectCall".to_string()),
                };
                hops.push(PathHop {
                    from_rva: u,
                    from_name: ctx.label(u),
                    to_rva: v,
                    to_name: ctx.label(v),
                    site_rva,
                    kind,
                    dynamic_count: None,
                    runtime_classes: Vec::new(),
                });
            }
            let node_names = nodes.iter().map(|&r| ctx.label(r)).collect();
            path_entries.push(PathEntry {
                length: hops.len(),
                nodes,
                node_names,
                hops,
            });
        }
    }

    let payload = PathOutput {
        from_rva,
        from_name: ctx.label(from_rva),
        to_rva,
        to_name: ctx.label(to_rva),
        max_depth: args.max_depth,
        max_paths: args.max_paths,
        used_trace,
        found: !path_entries.is_empty(),
        paths: path_entries,
    };

    if global.json {
        return Ok(CommandOutcome::ok(to_pretty_json(&payload)?));
    }

    let mut out = String::new();
    let mode_tag = if payload.used_trace {
        "static + dynamic trace"
    } else {
        "static"
    };
    write_section(
        &mut out,
        &format!(
            "Call Paths ({mode_tag}): {} ({}) -> {} ({})",
            payload.from_name,
            fmt_rva(payload.from_rva),
            payload.to_name,
            fmt_rva(payload.to_rva)
        ),
    );
    if payload.paths.is_empty() {
        let _ = writeln!(
            out,
            "  No path found within max depth {} (mode: {mode_tag}).",
            payload.max_depth
        );
        return Ok(CommandOutcome::ok(out));
    }

    for (idx, p) in payload.paths.iter().enumerate() {
        let chain: Vec<String> = p
            .nodes
            .iter()
            .zip(&p.node_names)
            .map(|(&r, n)| format!("{n} ({})", fmt_rva(r)))
            .collect();
        let _ = writeln!(out, "  Path #{} ({} hops): {}", idx + 1, p.length, chain.join(" -> "));
        for h in &p.hops {
            let mut extra = format!("@ {} [{}]", fmt_opt_rva(h.site_rva), h.kind);
            if let Some(cnt) = h.dynamic_count {
                let _ = write!(extra, " hits={cnt}");
            }
            if !h.runtime_classes.is_empty() {
                let _ = write!(extra, " rtti=[{}]", h.runtime_classes.join(", "));
            }
            let _ = writeln!(out, "    {} -> {}  {extra}", h.from_name, h.to_name);
        }
    }

    Ok(CommandOutcome::ok(out))
}

fn edge_provenance_rank(p: EdgeProvenance) -> u8 {
    match p {
        EdgeProvenance::StaticAndDynamic => 0,
        EdgeProvenance::StaticDirect => 1,
        EdgeProvenance::StaticTail => 2,
        EdgeProvenance::StaticImport => 3,
        EdgeProvenance::DynamicOnly => 4,
        EdgeProvenance::StaticVtableResolved => 5,
    }
}

fn best_merged_edge(merged: &MergedCallGraph, u: u32, v: u32) -> Option<&MergedEdge> {
    merged
        .callees(u)
        .into_iter()
        .filter(|e| e.callee_rva == v)
        .min_by_key(|e| (edge_provenance_rank(e.provenance), e.site_rva))
}

/// Bounded shortest-paths search over `MergedCallGraph` returning up to `max_paths` shortest paths
/// (with hop length `<= max_depth`).
fn merged_shortest_paths(
    merged: &MergedCallGraph,
    src: u32,
    dst: u32,
    max_depth: usize,
    max_paths: usize,
) -> Vec<Vec<u32>> {
    if max_paths == 0 {
        return Vec::new();
    }
    if src == dst {
        return vec![vec![src]];
    }
    if max_depth == 0 {
        return Vec::new();
    }
    // Verify reachability and shortest hop count via MergedCallGraph's O(V+E) BFS first.
    let Some(first) = merged.shortest_path_max_depth(src, dst, max_depth) else {
        return Vec::new();
    };
    if max_paths == 1 {
        return vec![first];
    }

    let mut results = Vec::new();
    let mut best_len: Option<usize> = None;
    let mut queue: VecDeque<Vec<u32>> = VecDeque::new();
    queue.push_back(vec![src]);

    while let Some(path) = queue.pop_front() {
        let depth = path.len() - 1;
        if let Some(limit) = best_len {
            if depth >= limit {
                continue;
            }
        }
        if depth >= max_depth {
            continue;
        }
        let u = *path.last().unwrap_or(&src);
        let mut neighbors: Vec<u32> = merged.callees(u).into_iter().map(|e| e.callee_rva).collect();
        neighbors.sort_unstable();
        neighbors.dedup();

        for v in neighbors {
            if path.contains(&v) {
                continue;
            }
            let mut next = path.clone();
            next.push(v);
            if v == dst {
                best_len = Some(next.len() - 1);
                results.push(next);
                if results.len() >= max_paths {
                    return results;
                }
            } else {
                queue.push_back(next);
            }
        }
    }

    if results.is_empty() {
        results.push(first);
    }
    results
}

// ============================================================================
// 6. xrefs
// ============================================================================

#[derive(Serialize)]
struct StringXrefHit {
    string_rva: u32,
    wide: bool,
    value: String,
    xrefs: Vec<XrefEntryRow>,
}

#[derive(Serialize)]
struct XrefEntryRow {
    func_rva: u32,
    func_name: String,
    site_rva: u32,
    target_rva: u32,
    target_name: String,
    kind: XrefKind,
    is_lea: bool,
    is_write: bool,
    dest_reg: Option<String>,
    string_value: Option<String>,
}

#[derive(Serialize)]
struct StringXrefsOutput {
    mode: &'static str,
    query: String,
    matches: Vec<StringXrefHit>,
}

#[derive(Serialize)]
struct TargetXrefsOutput {
    mode: &'static str,
    target_rva: u32,
    target_va: u64,
    target_name: String,
    string_at_target: Option<String>,
    incoming_rip_xrefs: Vec<XrefEntryRow>,
    incoming_dir64_ptrs: Vec<DataPtrRow>,
    outgoing_rip_xrefs: Vec<XrefEntryRow>,
}

fn format_xref_row(x: &DataXref, ctx: &AnalysisContext) -> XrefEntryRow {
    let string_value = ctx.pe.string_at(x.target_rva).map(|s| s.value.clone());
    XrefEntryRow {
        func_rva: x.func_rva,
        func_name: ctx.label(x.func_rva),
        site_rva: x.site_rva,
        target_rva: x.target_rva,
        target_name: ctx.label(x.target_rva),
        kind: x.kind,
        is_lea: x.is_lea,
        is_write: x.is_write,
        dest_reg: x.dest_reg.clone(),
        string_value,
    }
}

fn cmd_xrefs(
    args: &XrefsArgs,
    global: &GlobalOpts,
    guard: &MemoryGuard,
) -> Result<CommandOutcome, CommandError> {
    if let (Some(cache_path), Some(substr)) = (&global.cache, &args.string_substr) {
        if global.symbols.is_empty() && global.map.is_none() && global.addrlib.is_none() {
            let cache = open_validated_cache(&args.pe, cache_path)?;
            let hits = cache.strings_matching(substr)?;
            if global.json {
                return Ok(CommandOutcome::ok(to_pretty_json(&serde_json::json!({
                    "mode": "string",
                    "cached": true,
                    "query": substr,
                    "matches": hits,
                }))?));
            }
            let mut tbl = Table::new(&[
                ("Func RVA", Align::Left),
                ("Function", Align::Left),
                ("String", Align::Left),
            ]);
            for h in &hits {
                tbl.push_row([h.func_rva_hex.clone(), h.func_name.clone(), h.value.clone()]);
            }
            return Ok(CommandOutcome::ok(format!(
                "String xrefs matching {:?} ({}, cached):\n{}",
                substr,
                hits.len(),
                tbl.render()
            )));
        }
    }
    let ctx = AnalysisContext::load_without_vcalls(&args.pe, global, guard)?;

    if let Some(substr) = &args.string_substr {
        let raw_hits = ctx.graph.string_xrefs_ci(&ctx.pe, substr);
        let matches: Vec<StringXrefHit> = raw_hits
            .into_iter()
            .map(|(lit, refs)| StringXrefHit {
                string_rva: lit.rva,
                wide: lit.wide,
                value: lit.value,
                xrefs: refs.into_iter().map(|x| format_xref_row(x, &ctx)).collect(),
            })
            .collect();

        let payload = StringXrefsOutput {
            mode: "string",
            query: substr.clone(),
            matches,
        };
        if global.json {
            return Ok(CommandOutcome::ok(to_pretty_json(&payload)?));
        }

        let mut out = String::new();
        write_section(
            &mut out,
            &format!(
                "String Xrefs matching {:?} ({} strings)",
                payload.query,
                payload.matches.len()
            ),
        );
        if payload.matches.is_empty() {
            out.push_str("  (no matching strings)\n");
            return Ok(CommandOutcome::ok(out));
        }
        for hit in &payload.matches {
            let enc = if hit.wide { "UTF-16LE" } else { "ASCII" };
            let _ = writeln!(
                out,
                "  {} [{}] \"{}\"",
                fmt_rva(hit.string_rva),
                enc,
                escape_display_string(&hit.value)
            );
            if hit.xrefs.is_empty() {
                out.push_str("    (no RIP-relative code xrefs)\n");
            } else {
                let mut tbl = Table::new(&[
                    ("Func RVA", Align::Right),
                    ("Site RVA", Align::Right),
                    ("Op", Align::Left),
                    ("Reg", Align::Left),
                    ("Function", Align::Left),
                ]);
                for x in &hit.xrefs {
                    tbl.push_row([
                        fmt_rva(x.func_rva),
                        fmt_rva(x.site_rva),
                        xref_op_label(x),
                        x.dest_reg.clone().unwrap_or_else(|| "-".to_string()),
                        x.func_name.clone(),
                    ]);
                }
                out.push_str(&tbl.render());
            }
        }
        return Ok(CommandOutcome::ok(out));
    }

    let spec = args
        .target
        .as_deref()
        .ok_or_else(|| "missing <target> or --string <substr>".to_string())?;
    let target_rva = ctx.resolve(spec)?;
    let incoming_rip_xrefs: Vec<XrefEntryRow> = ctx
        .graph
        .xrefs_to(target_rva)
        .into_iter()
        .map(|x| format_xref_row(x, &ctx))
        .collect();
    let incoming_dir64_ptrs: Vec<DataPtrRow> = ctx
        .graph
        .data_ptrs_to(target_rva)
        .into_iter()
        .map(|p: &DataPtrXref| DataPtrRow {
            ptr_rva: p.ptr_rva,
            section: ctx.pe.section_of_rva(p.ptr_rva).map(|s| s.name.clone()),
            symbol_name: ctx.opt_label(p.ptr_rva),
        })
        .collect();
    let outgoing_rip_xrefs: Vec<XrefEntryRow> = ctx
        .graph
        .xrefs_from(target_rva)
        .into_iter()
        .map(|x| format_xref_row(x, &ctx))
        .collect();

    let payload = TargetXrefsOutput {
        mode: "target",
        target_rva,
        target_va: ctx.pe.rva_to_va(target_rva),
        target_name: ctx.label(target_rva),
        string_at_target: ctx.pe.string_at(target_rva).map(|s| s.value.clone()),
        incoming_rip_xrefs,
        incoming_dir64_ptrs,
        outgoing_rip_xrefs,
    };

    if global.json {
        return Ok(CommandOutcome::ok(to_pretty_json(&payload)?));
    }

    let mut out = String::new();
    write_section(
        &mut out,
        &format!(
            "Xrefs for {} ({} / {})",
            payload.target_name,
            fmt_rva(payload.target_rva),
            fmt_va(payload.target_va)
        ),
    );
    if let Some(s) = &payload.string_at_target {
        write_kv(&mut out, "String Literal", format!("\"{}\"", escape_display_string(s)));
    }

    write_section(
        &mut out,
        &format!("Incoming RIP-Relative Xrefs ({})", payload.incoming_rip_xrefs.len()),
    );
    if payload.incoming_rip_xrefs.is_empty() {
        out.push_str("  (none)\n");
    } else {
        let mut tbl = Table::new(&[
            ("Func RVA", Align::Right),
            ("Site RVA", Align::Right),
            ("Kind", Align::Left),
            ("Op", Align::Left),
            ("Function", Align::Left),
        ]);
        for x in &payload.incoming_rip_xrefs {
            tbl.push_row([
                fmt_rva(x.func_rva),
                fmt_rva(x.site_rva),
                format!("{:?}", x.kind),
                xref_op_label(x),
                x.func_name.clone(),
            ]);
        }
        out.push_str(&tbl.render());
    }

    write_section(
        &mut out,
        &format!("Incoming DIR64 Pointer Xrefs ({})", payload.incoming_dir64_ptrs.len()),
    );
    if payload.incoming_dir64_ptrs.is_empty() {
        out.push_str("  (none)\n");
    } else {
        let mut tbl = Table::new(&[
            ("Ptr RVA", Align::Right),
            ("Section", Align::Left),
            ("Label", Align::Left),
        ]);
        for p in &payload.incoming_dir64_ptrs {
            tbl.push_row([
                fmt_rva(p.ptr_rva),
                p.section.clone().unwrap_or_else(|| "-".to_string()),
                p.symbol_name.clone().unwrap_or_else(|| "-".to_string()),
            ]);
        }
        out.push_str(&tbl.render());
    }

    if !payload.outgoing_rip_xrefs.is_empty() {
        write_section(
            &mut out,
            &format!("Outgoing RIP-Relative Xrefs ({})", payload.outgoing_rip_xrefs.len()),
        );
        let mut tbl = Table::new(&[
            ("Site RVA", Align::Right),
            ("Target RVA", Align::Right),
            ("Kind", Align::Left),
            ("Op", Align::Left),
            ("Target / String", Align::Left),
        ]);
        for x in &payload.outgoing_rip_xrefs {
            let desc = match &x.string_value {
                Some(s) => format!("\"{}\"", truncate_str(&escape_display_string(s), 48)),
                None => x.target_name.clone(),
            };
            tbl.push_row([
                fmt_rva(x.site_rva),
                fmt_rva(x.target_rva),
                format!("{:?}", x.kind),
                xref_op_label(x),
                desc,
            ]);
        }
        out.push_str(&tbl.render());
    }

    Ok(CommandOutcome::ok(out))
}

fn xref_op_label(x: &XrefEntryRow) -> String {
    if x.is_lea {
        "lea".to_string()
    } else if x.is_write {
        "write".to_string()
    } else {
        "read".to_string()
    }
}

// ============================================================================
// 7. rtti
// ============================================================================

#[derive(Serialize)]
struct RttiOverridesOutput {
    mode: &'static str,
    class_name: String,
    subobject_offset: u32,
    slot_index: usize,
    overrides: Vec<SlotOverride>,
}

#[derive(Serialize)]
struct RttiVtableOutput {
    mode: &'static str,
    vtable: VtableInfo,
}

#[derive(Serialize)]
struct RttiClassesOutput {
    mode: &'static str,
    summary: RttiSummary,
    classes: Vec<ClassInfo>,
}

fn parse_slot_index_arg(s: &str) -> Result<usize, String> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        let byte_off = u32::from_str_radix(hex, 16)
            .map_err(|_| format!("invalid hex slot offset `{s}`"))?;
        if !byte_off.is_multiple_of(8) {
            return Err(format!("vtable byte offset `{s}` must be a multiple of 8"));
        }
        Ok((byte_off / 8) as usize)
    } else {
        let idx = t
            .trim_start_matches('#')
            .parse::<usize>()
            .map_err(|_| format!("invalid slot index `{s}`"))?;
        Ok(idx)
    }
}

fn cmd_rtti(
    args: &RttiArgs,
    global: &GlobalOpts,
    guard: &MemoryGuard,
) -> Result<CommandOutcome, CommandError> {
    if let (Some(cache_path), Some(cls_pat)) = (&global.cache, &args.class_pat) {
        if args.vtable.is_none()
            && args.overrides.is_none()
            && args.subobject_offset.is_none()
            && global.symbols.is_empty()
            && global.map.is_none()
            && global.addrlib.is_none()
        {
            let _ = open_validated_cache(&args.pe, cache_path)?;
            return cmd_db(
                &DbArgs::Class {
                    pattern: cls_pat.clone(),
                    db: cache_path.clone(),
                },
                global,
                guard,
            );
        }
    }
    let ctx = AnalysisContext::load_without_vcalls(&args.pe, global, guard)?;

    // Mode 1: --overrides <class> <slot>
    if let Some((cls_name, slot_str)) = &args.overrides {
        let cls = ctx
            .rtti
            .class_by_name(cls_name)
            .ok_or_else(|| format!("RTTI class `{cls_name}` not found"))?;
        let slot_index = parse_slot_index_arg(slot_str)?;
        let subobject_offset = args.subobject_offset.unwrap_or(0);
        let overrides = ctx
            .rtti
            .overrides_for_slot(&cls.demangled_name, subobject_offset, slot_index);
        let payload = RttiOverridesOutput {
            mode: "overrides",
            class_name: cls.demangled_name.clone(),
            subobject_offset,
            slot_index,
            overrides,
        };
        if global.json {
            return Ok(CommandOutcome::ok(to_pretty_json(&payload)?));
        }

        let mut out = String::new();
        write_section(
            &mut out,
            &format!(
                "RTTI Override Matrix: {}[+0x{:x}] slot #{} (+0x{:x})",
                payload.class_name,
                payload.subobject_offset,
                payload.slot_index,
                payload.slot_index * 8
            ),
        );
        if payload.overrides.is_empty() {
            out.push_str("  (no vtable entries at this subobject offset / slot)\n");
            return Ok(CommandOutcome::ok(out));
        }
        let mut tbl = Table::new(&[
            ("Class", Align::Left),
            ("Vtable", Align::Right),
            ("SubObj", Align::Right),
            ("Func RVA", Align::Right),
            ("Resolved", Align::Right),
            ("Adjustor", Align::Right),
            ("Status", Align::Left),
            ("Symbol", Align::Left),
        ]);
        for row in &payload.overrides {
            let status = if row.is_pure_stub {
                "PURE".to_string()
            } else if row.is_base {
                "BASE".to_string()
            } else if row.is_override {
                "OVERRIDE".to_string()
            } else if let Some(anc) = &row.inherited_from {
                format!("INHERITED({anc})")
            } else {
                "INHERITED".to_string()
            };
            tbl.push_row([
                row.class_name.clone(),
                fmt_rva(row.vtable_rva),
                format!("+0x{:x}", row.subobject_offset),
                fmt_rva(row.func_rva),
                fmt_rva(row.resolved_target_rva),
                row.adjustor_delta
                    .map(fmt_signed_hex)
                    .unwrap_or_else(|| "-".to_string()),
                status,
                ctx.label(row.resolved_target_rva),
            ]);
        }
        out.push_str(&tbl.render());
        return Ok(CommandOutcome::ok(out));
    }

    // Mode 2: --vtable <rva>
    if let Some(vt_spec) = &args.vtable {
        let vt_rva = ctx.resolve(vt_spec)?;
        let vt = ctx
            .rtti
            .vtable_at(vt_rva)
            .or_else(|| ctx.rtti.vtable_for_col(vt_rva))
            .ok_or_else(|| {
                format!(
                    "no RTTI vtable or COL found at {} (`{vt_spec}`)",
                    fmt_rva(vt_rva)
                )
            })?
            .clone();
        let payload = RttiVtableOutput {
            mode: "vtable",
            vtable: vt,
        };
        if global.json {
            return Ok(CommandOutcome::ok(to_pretty_json(&payload)?));
        }
        let mut out = String::new();
        render_vtable(&mut out, &payload.vtable, &ctx);
        return Ok(CommandOutcome::ok(out));
    }

    // Mode 3: All classes or filtered by --class / --subobject-offset.
    let mut classes: Vec<ClassInfo> = match &args.class_pat {
        Some(pat) => ctx
            .rtti
            .find_classes(pat)
            .into_iter()
            .cloned()
            .collect(),
        None => ctx.rtti.classes.clone(),
    };
    if let Some(sub_off) = args.subobject_offset {
        for c in &mut classes {
            c.vtables.retain(|v| v.subobject_offset == sub_off);
        }
        classes.retain(|c| !c.vtables.is_empty());
    }

    let payload = RttiClassesOutput {
        mode: "classes",
        summary: ctx.rtti.summary(),
        classes,
    };

    if global.json {
        return Ok(CommandOutcome::ok(to_pretty_json(&payload)?));
    }

    let mut out = String::new();
    write_section(
        &mut out,
        &format!(
            "MSVC x64 RTTI Classes ({} shown / {} total)",
            payload.classes.len(),
            payload.summary.class_count
        ),
    );
    if payload.classes.is_empty() {
        out.push_str("  (no matching RTTI classes)\n");
        return Ok(CommandOutcome::ok(out));
    }

    for cls in &payload.classes {
        let mut badges = Vec::new();
        if cls.has_multiple_inheritance() {
            badges.push("MI");
        }
        if cls.has_virtual_inheritance() {
            badges.push("VI");
        }
        if cls.is_ambiguous() {
            badges.push("AMBIG");
        }
        let badge_str = if badges.is_empty() {
            String::new()
        } else {
            format!(" [{}]", badges.join(","))
        };
        let bases = if cls.direct_bases.is_empty() {
            String::new()
        } else {
            format!(" : {}", cls.direct_bases.join(", "))
        };
        let _ = writeln!(
            out,
            "\nclass {}{bases}{badge_str}  (mangled: {})",
            cls.demangled_name, cls.mangled_name
        );
        if !cls.derived_classes.is_empty() {
            let _ = writeln!(out, "  Derived: {}", cls.derived_classes.join(", "));
        }
        if !cls.ctors.is_empty() {
            let ctors: Vec<String> = cls
                .ctors
                .iter()
                .map(|&r| format!("{} ({})", ctx.label(r), fmt_rva(r)))
                .collect();
            let _ = writeln!(out, "  Ctors:   {}", ctors.join(", "));
        }
        if !cls.dtors.is_empty() {
            let dtors: Vec<String> = cls
                .dtors
                .iter()
                .map(|&r| format!("{} ({})", ctx.label(r), fmt_rva(r)))
                .collect();
            let _ = writeln!(out, "  Dtors:   {}", dtors.join(", "));
        }
        for vt in &cls.vtables {
            render_vtable(&mut out, vt, &ctx);
        }
    }

    Ok(CommandOutcome::ok(out))
}

fn render_vtable(out: &mut String, vt: &VtableInfo, ctx: &AnalysisContext) {
    let sub_label = match &vt.base_subobject {
        Some(base) => format!("secondary for {base} (+0x{:x})", vt.subobject_offset),
        None => format!("primary (+0x{:x})", vt.subobject_offset),
    };
    let _ = writeln!(
        out,
        "  Vtable {} @ {} (COL {}, {sub_label}, {} slots)",
        vt.class_name,
        fmt_rva(vt.vtable_rva),
        fmt_rva(vt.col_rva),
        vt.slots.len()
    );
    let mut tbl = Table::new(&[
        ("Slot", Align::Right),
        ("Offset", Align::Right),
        ("Func RVA", Align::Right),
        ("Resolved", Align::Right),
        ("Flags", Align::Left),
        ("Symbol", Align::Left),
    ]);
    for slot in &vt.slots {
        let mut flags = Vec::new();
        if slot.is_pure_stub {
            flags.push("PURE".to_string());
        }
        if let Some(delta) = slot.adjustor_delta {
            flags.push(format!("ADJ({delta:+})"));
        }
        tbl.push_row([
            format!("#{}", slot.index),
            format!("+0x{:x}", slot.byte_offset),
            fmt_rva(slot.func_rva),
            fmt_rva(slot.resolved_target_rva),
            if flags.is_empty() {
                "-".to_string()
            } else {
                flags.join(",")
            },
            ctx.label(slot.resolved_target_rva),
        ]);
    }
    out.push_str(&tbl.render());
}

// ============================================================================
// 8. vcall
// ============================================================================

#[derive(Serialize)]
struct VcallOutput<'a> {
    count: usize,
    slot_offset_filter: Option<u32>,
    func_filter: Option<u32>,
    class_filter: Option<String>,
    guard_cf: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    warnings: Vec<String>,
    vcalls: Vec<Cow<'a, VcallResolution>>,
}

fn parse_vcall_slot_offset(rtti: &RttiIndex, raw: &str) -> Result<u32, String> {
    let t = raw.trim();
    if let Some(idx_str) = t.strip_prefix("idx:").or_else(|| t.strip_prefix('#')) {
        let idx = parse_u32_auto(idx_str, "--slot")?;
        return idx
            .checked_mul(8)
            .ok_or_else(|| format!("slot index `{raw}` overflows u32 byte offset"));
    }
    if let Some(hex) = t
        .trim_start_matches('+')
        .strip_prefix("0x")
        .or_else(|| t.trim_start_matches('+').strip_prefix("0X"))
    {
        let off = u32::from_str_radix(hex, 16)
            .map_err(|_| format!("invalid hex slot offset `{raw}`"))?;
        if !off.is_multiple_of(8) {
            return Err(format!("vtable byte offset `{raw}` must be a multiple of 8"));
        }
        return Ok(off);
    }
    let n = t
        .parse::<u32>()
        .map_err(|_| format!("invalid --slot value `{raw}`"))?;
    if n == 0 {
        return Ok(0);
    }
    if !n.is_multiple_of(8) {
        return n
            .checked_mul(8)
            .ok_or_else(|| format!("slot index `{raw}` overflows u32 byte offset"));
    }
    // Divisible by 8 and >= 8: prefer byte offset if present in vcalls, else index * 8 if present,
    // else treat as byte offset.
    if !rtti.vcalls_for_slot(n).is_empty() {
        Ok(n)
    } else if let Some(scaled) = n.checked_mul(8) {
        if !rtti.vcalls_for_slot(scaled).is_empty() {
            Ok(scaled)
        } else {
            Ok(n)
        }
    } else {
        Ok(n)
    }
}

/// Matching candidates listed per truncated site by `vcall --class`.
const MAX_CLASS_MATCHES_PER_SITE: usize = 32;
/// Matching candidates listed across all truncated sites by `vcall --class`.
const MAX_CLASS_MATCHES_TOTAL: usize = 250_000;
/// Number of collected call sites between live memory-cap checks.
const VCALL_GUARD_INTERVAL: usize = 1024;
/// Narrowed class names shown per row in the `vcall` text table.
const MAX_NARROWED_IN_TABLE: usize = 8;

fn cmd_vcall(
    args: &VcallArgs,
    global: &GlobalOpts,
    guard: &MemoryGuard,
) -> Result<CommandOutcome, CommandError> {
    let ctx = AnalysisContext::load(&args.pe, global, guard)?;

    let slot_offset_filter = match &args.slot {
        Some(s) => Some(parse_vcall_slot_offset(&ctx.rtti, s)?),
        None => None,
    };
    let func_filter = match &args.func {
        Some(f) => {
            let rva = ctx.resolve(f)?;
            Some(
                ctx.graph
                    .func_containing(rva)
                    .map_or(rva, |gf| gf.primary_rva),
            )
        }
        None => None,
    };
    let class_lower = args.class_pat.as_ref().map(|c| c.to_ascii_lowercase());
    // Sites with the same confidence, scope and slot share one (potentially huge) expansion:
    // the number of matching classes plus the first few of them.
    type ExpansionKey = (VcallConfidence, Vec<NarrowedRoot>, usize);
    let mut class_matches: HashMap<ExpansionKey, (usize, Vec<VcallCandidate>)> = HashMap::new();
    let mut expanded_total = 0usize;
    let mut sites_without_list = 0usize;

    let mut vcalls: Vec<Cow<'_, VcallResolution>> = Vec::new();
    for vc in &ctx.rtti.vcall_resolutions {
        if slot_offset_filter.is_some_and(|off| vc.slot_offset != off)
            || func_filter.is_some_and(|fn_rva| vc.caller_rva != fn_rva)
        {
            continue;
        }
        if vcalls.len().is_multiple_of(VCALL_GUARD_INTERVAL) {
            guard.check("while collecting virtual call sites")?;
        }
        let Some(pat) = &class_lower else {
            if func_filter.is_some() && vc.candidates_truncated {
                let mut out_vc = vc.clone();
                let mut expanded = ctx.rtti.vcall_candidates(vc);
                let total = out_vc.candidate_count().max(expanded.len());
                expanded.truncate(256);
                out_vc.total_candidate_count = total;
                out_vc.candidates = expanded;
                out_vc.candidates_truncated = out_vc.candidates.len() < total;
                vcalls.push(Cow::Owned(out_vc));
            } else {
                vcalls.push(Cow::Borrowed(vc));
            }
            continue;
        };

        let class_hit = |c: &VcallCandidate| {
            c.class_name.to_ascii_lowercase().contains(pat)
                || c.mangled_class_name.to_ascii_lowercase().contains(pat)
        };
        let narrowed_hit = vc
            .narrowed_root_classes()
            .iter()
            .any(|n| n.to_ascii_lowercase().contains(pat));
        if !vc.candidates_truncated {
            if narrowed_hit || vc.candidates.iter().any(class_hit) {
                vcalls.push(Cow::Borrowed(vc));
            }
            continue;
        }
        let (match_count, matched) = class_matches
            .entry((vc.confidence, vc.narrowed_root_scopes(), vc.slot_index))
            .or_insert_with(|| {
                let mut all = ctx.rtti.vcall_candidates(vc);
                all.retain(class_hit);
                let count = all.len();
                all.truncate(MAX_CLASS_MATCHES_PER_SITE);
                all.shrink_to_fit();
                (count, all)
            });
        if *match_count == 0 {
            if narrowed_hit {
                vcalls.push(Cow::Borrowed(vc));
            }
            continue;
        }
        let mut out_vc = vc.clone();
        let total = out_vc.candidate_count().max(*match_count);
        // A broad pattern can match thousands of classes at each of 100,000+ sites. Every site is
        // still reported with its exact count, but only a bounded number of candidates is copied.
        out_vc.candidates = if expanded_total + matched.len() <= MAX_CLASS_MATCHES_TOTAL {
            expanded_total += matched.len();
            matched.clone()
        } else {
            sites_without_list += 1;
            Vec::new()
        };
        out_vc.total_candidate_count = total;
        out_vc.candidates_truncated = out_vc.candidates.len() < total;
        vcalls.push(Cow::Owned(out_vc));
    }

    let mut warnings = Vec::new();
    if let Some(w) = guard_cf_vcall_warning(&ctx.pe, &ctx.graph) {
        eprintln!("warning: {w}");
        warnings.push(w);
    }
    if sites_without_list > 0 {
        let w = format!(
            "`--class` pattern is very broad: {sites_without_list} matching call site(s) are listed with candidate counts only; use a more specific --class, --slot or --func to list their candidates"
        );
        eprintln!("warning: {w}");
        warnings.push(w);
    }

    let payload = VcallOutput {
        count: vcalls.len(),
        slot_offset_filter,
        func_filter,
        class_filter: args.class_pat.clone(),
        guard_cf: ctx.pe.has_guard_cf(),
        warnings,
        vcalls,
    };

    if global.json {
        return Ok(CommandOutcome::ok(to_pretty_json(&payload)?));
    }

    let mut out = String::new();
    if !payload.warnings.is_empty() {
        write_section(&mut out, &format!("Warnings ({})", payload.warnings.len()));
        for w in &payload.warnings {
            let _ = writeln!(out, "  ! {w}");
        }
    }
    write_section(
        &mut out,
        &format!("Resolved Virtual Call Sites ({})", payload.count),
    );
    if payload.vcalls.is_empty() {
        out.push_str("  (no matching virtual call sites)\n");
        return Ok(CommandOutcome::ok(out));
    }

    let mut tbl = Table::new(&[
        ("Caller", Align::Left),
        ("Site RVA", Align::Right),
        ("Slot", Align::Right),
        ("Reg", Align::Left),
        ("Confidence", Align::Left),
        ("Narrowed", Align::Left),
        ("Candidates", Align::Left),
    ]);
    for vc in &payload.vcalls {
        let conf_str = match vc.confidence {
            VcallConfidence::ExactLocal => "ExactLocal",
            VcallConfidence::HierarchyNarrowed => "HierarchyNarrowed",
            VcallConfidence::SlotWide => "SlotWide",
        };
        let mut cands: Vec<String> = vc
            .candidates
            .iter()
            .map(|c| {
                let sym = ctx.label(c.resolved_target_rva);
                let adj = c
                    .adjustor_delta
                    .map(|d| format!(" adj:{d:+}"))
                    .unwrap_or_default();
                format!(
                    "{}[+0x{:x}]->{sym}({}{adj})",
                    c.class_name,
                    c.subobject_offset,
                    fmt_rva(c.resolved_target_rva)
                )
            })
            .collect();
        if vc.candidates_truncated {
            let total = vc.candidate_count();
            if cands.is_empty() {
                cands.push(format!(
                    "({total} candidates omitted; filter with --class or --func)"
                ));
            } else {
                let omitted = total.saturating_sub(cands.len());
                cands.push(format!("... (+{omitted} more, {total} total)"));
            }
        }
        let narrowed_roots = vc.narrowed_root_classes();
        let narrowed_display = if narrowed_roots.is_empty() {
            "-".to_string()
        } else {
            // One very long cell would pad this column in every row; `--json` lists them all.
            let shown = narrowed_roots.len().min(MAX_NARROWED_IN_TABLE);
            let mut text = narrowed_roots[..shown].join(", ");
            if narrowed_roots.len() > shown {
                let _ = write!(text, ", ... (+{} more)", narrowed_roots.len() - shown);
            }
            text
        };
        tbl.push_row([
            format!("{} ({})", ctx.label(vc.caller_rva), fmt_rva(vc.caller_rva)),
            fmt_rva(vc.site_rva),
            format!("#{} (+0x{:x})", vc.slot_index, vc.slot_offset),
            vc.base_reg.clone().unwrap_or_else(|| "-".to_string()),
            conf_str.to_string(),
            narrowed_display,
            cands.join("; "),
        ]);
    }
    out.push_str(&tbl.render());
    Ok(CommandOutcome::ok(out))
}

// ============================================================================
// 9. hook
// ============================================================================

fn cmd_hook(
    args: &HookArgs,
    global: &GlobalOpts,
    guard: &MemoryGuard,
) -> Result<CommandOutcome, CommandError> {
    let ctx = AnalysisContext::load_with_vcalls(&args.pe, global, args.callsite, guard)?;
    let target_rva = ctx.resolve(&args.target)?;

    if args.callsite {
        let report = audit_callsite(&ctx.pe, &ctx.graph, &ctx.rtti, target_rva);
        if global.json {
            return Ok(CommandOutcome::ok(
                report
                    .to_json_pretty()
                    .map_err(|e| format!("failed to serialize callsite report: {e}"))?,
            ));
        }
        return Ok(CommandOutcome::ok(render_callsite_audit(&report, &ctx)));
    }

    let report = audit_function(&ctx.pe, &ctx.graph, &ctx.rtti, target_rva);
    if global.json {
        return Ok(CommandOutcome::ok(
            report
                .to_json_pretty()
                .map_err(|e| format!("failed to serialize hookaudit report: {e}"))?,
        ));
    }

    Ok(CommandOutcome::ok(render_hook_audit(&report, &ctx)))
}

fn verdict_tag(v: Verdict) -> &'static str {
    match v {
        Verdict::Safe => "SAFE",
        Verdict::Caution => "CAUTION",
        Verdict::Unsafe => "UNSAFE",
        Verdict::NotApplicable => "N/A",
    }
}

fn render_callsite_audit(r: &CallsiteAuditReport, ctx: &AnalysisContext) -> String {
    let mut out = String::new();
    write_section(
        &mut out,
        &format!(
            "Callsite Hook Audit: {} ({})",
            fmt_rva(r.site_rva),
            fmt_va(r.site_va)
        ),
    );
    write_kv(&mut out, "Verdict", verdict_tag(r.verdict));
    write_kv(&mut out, "Kind", format!("{:?}", r.kind));
    write_kv(
        &mut out,
        "Caller",
        r.caller_rva
            .map(|c| format!("{} ({})", ctx.label(c), fmt_rva(c)))
            .unwrap_or_else(|| "-".to_string()),
    );
    write_kv(
        &mut out,
        "Instruction",
        format!("{} [{}]", r.disassembly, fmt_hex_bytes(&r.original_bytes)),
    );
    write_kv(
        &mut out,
        "Rel32 Patch Offset",
        r.rel32_patch_offset
            .map(|o| format!("+{o}"))
            .unwrap_or_else(|| "-".to_string()),
    );
    write_kv(
        &mut out,
        "Resolved Callee",
        r.resolved_callee_rva
            .map(|c| format!("{} ({})", ctx.label(c), fmt_rva(c)))
            .unwrap_or_else(|| "-".to_string()),
    );
    if let Some(imp) = &r.import {
        write_kv(&mut out, "Import", imp.display_name());
    }
    write_kv(
        &mut out,
        "Caller Coverage",
        format!(
            "covers_all={} (other_direct={}, addr_taken={}, data_ptrs={}, vtable_slots={})",
            r.covers_all_known_callers,
            r.other_direct_callers_count,
            r.callee_addr_taken_count,
            r.callee_data_ptr_count,
            r.callee_vtable_slot_count
        ),
    );
    write_kv(
        &mut out,
        "±2GiB Cave",
        format!(
            "reachable={} (caves={}, tail_slack={}B)",
            r.cave.rel32_reachable, r.cave.cave_count, r.cave.section_tail_slack_bytes
        ),
    );
    if !r.branch_hazards.is_empty() {
        write_kv(&mut out, "Branch Hazards", r.branch_hazards.len());
    }
    if !r.reasons.is_empty() {
        write_section(&mut out, "Reasons");
        for reason in &r.reasons {
            let _ = writeln!(out, "  - {reason}");
        }
    }
    out
}

fn render_hook_audit(r: &HookAuditReport, ctx: &AnalysisContext) -> String {
    let mut out = String::new();
    let label = ctx.label(r.target_rva);
    write_section(
        &mut out,
        &format!(
            "Hook Safety Audit: {label} ({} / {})",
            fmt_rva(r.target_rva),
            fmt_va(r.target_va)
        ),
    );
    write_kv(&mut out, "Overall Verdict", verdict_tag(r.overall_verdict));
    write_kv(
        &mut out,
        "Recommended",
        r.recommended_strategy
            .map(|s| format!("{s:?}"))
            .unwrap_or_else(|| "None".to_string()),
    );
    if !r.export_names.is_empty() {
        write_kv(&mut out, "Exports", r.export_names.join(", "));
    }
    if let Some(p) = r.func_primary_rva {
        write_kv(
            &mut out,
            "Owning Function",
            format!(
                "{} ({}){}",
                ctx.label(p),
                fmt_rva(p),
                if r.is_mid_function { " [MID-FUNCTION]" } else { "" }
            ),
        );
    }

    // Ranked Strategies
    write_section(&mut out, "Ranked Hook Strategies");
    let mut stbl = Table::new(&[
        ("Rank", Align::Right),
        ("Strategy", Align::Left),
        ("Verdict", Align::Left),
        ("Summary", Align::Left),
    ]);
    for s in &r.strategies {
        stbl.push_row([
            format!("#{}", s.rank),
            format!("{:?}", s.kind),
            verdict_tag(s.verdict).to_string(),
            s.summary.clone(),
        ]);
    }
    out.push_str(&stbl.render());

    // Strategy-specific targets (VtableSwap / CallsitePatch / IatHook)
    for s in &r.strategies {
        match &s.targets {
            StrategyTargets::VtableSlots { slots, .. } if !slots.is_empty() => {
                write_section(&mut out, &format!("VtableSwap Targets ({})", slots.len()));
                let mut tbl = Table::new(&[
                    ("Class", Align::Left),
                    ("SubObj", Align::Right),
                    ("Slot RVA", Align::Right),
                    ("Slot", Align::Right),
                    ("Func RVA", Align::Right),
                    ("Adjustor", Align::Right),
                ]);
                for vt in slots {
                    tbl.push_row([
                        vt.class_name.clone(),
                        format!("+0x{:x}", vt.subobject_offset),
                        fmt_rva(vt.slot_rva),
                        format!("#{} (+0x{:x})", vt.slot_index, vt.byte_offset),
                        fmt_rva(vt.func_rva),
                        vt.adjustor_delta
                            .map(fmt_signed_hex)
                            .unwrap_or_else(|| "-".to_string()),
                    ]);
                }
                out.push_str(&tbl.render());
            }
            StrategyTargets::Callsites { sites, .. } if !sites.is_empty() => {
                write_section(&mut out, &format!("CallsitePatch Targets ({})", sites.len()));
                let mut tbl = Table::new(&[
                    ("Caller", Align::Left),
                    ("Site RVA", Align::Right),
                    ("Len", Align::Right),
                    ("Clean5B", Align::Left),
                    ("Instruction", Align::Left),
                ]);
                for cs in sites {
                    tbl.push_row([
                        ctx.label(cs.caller_rva),
                        fmt_rva(cs.site_rva),
                        format!("{}B", cs.insn_len),
                        if cs.is_clean_rel32_5b { "yes" } else { "no" }.to_string(),
                        cs.disassembly.clone(),
                    ]);
                }
                out.push_str(&tbl.render());
            }
            StrategyTargets::Iat { target } => {
                write_section(&mut out, "IAT Hook Target");
                write_kv(&mut out, "Import", &target.display_name);
                write_kv(&mut out, "IAT Slot RVA", fmt_rva(target.iat_rva));
                write_kv(&mut out, "Callers", target.caller_count);
            }
            _ => {}
        }
    }

    if let Some(d5) = &r.detour_5b {
        render_detour_section(&mut out, "Inline Detour 5B (rel32 E9)", d5, ctx);
    }
    if let Some(d14) = &r.detour_14b {
        render_detour_section(&mut out, "Inline Detour 14B (abs64 FF 25)", d14, ctx);
    }

    if let Some(sig) = &r.signature {
        write_section(&mut out, "Verified Masked Byte Signature");
        write_kv(&mut out, "Pattern", &sig.pattern);
        write_kv(
            &mut out,
            "Length",
            format!(
                "{}B ({} solid, {} wildcard, {} insns)",
                sig.byte_len, sig.solid_bytes, sig.wildcard_bytes, sig.insn_count
            ),
        );
        write_kv(
            &mut out,
            "Uniqueness",
            if sig.is_unique {
                "UNIQUE (1 match in executable sections)".to_string()
            } else {
                format!("NON-UNIQUE ({} matches)", sig.match_count)
            },
        );
        if !sig.anchor_suggestions.is_empty() {
            let _ = writeln!(out, "  Anchor Suggestions:");
            for a in &sig.anchor_suggestions {
                let pat = a
                    .pattern
                    .as_deref()
                    .map(|p| format!("  sig=\"{p}\""))
                    .unwrap_or_default();
                let _ = writeln!(
                    out,
                    "    [{:?}] @ {} (delta {:+}): {}{pat}",
                    a.kind,
                    fmt_rva(a.anchor_rva),
                    a.delta_to_target,
                    a.description
                );
            }
        }
    }

    out
}

fn render_detour_section(out: &mut String, title: &str, d: &DetourAudit, ctx: &AnalysisContext) {
    write_section(out, title);
    write_kv(out, "Verdict", verdict_tag(d.verdict));
    write_kv(
        out,
        "Stolen Bytes",
        format!(
            "{}B / {}B available (patch {}B, too_short={})",
            d.steal_len, d.available_bytes, d.patch_size, d.too_short
        ),
    );
    write_kv(
        out,
        ".xdata Unwind",
        format!(
            "pdata={} prolog={}B stack=0x{:x} frame={} overlaps={} splits={} eh={} cold={}",
            d.unwind.has_pdata,
            d.unwind.prolog_size,
            d.unwind.stack_alloc_bytes,
            d.unwind.frame_reg.as_deref().unwrap_or("-"),
            d.unwind.overlaps_prolog,
            d.unwind.splits_prolog,
            fmt_eh_kind(d.unwind.eh_kind),
            d.unwind.has_cold_chunks
        ),
    );
    write_kv(
        out,
        "Register Liveness",
        format!(
            "live_in=[{}] callee_saved=[{}] non_std=[{}]",
            d.liveness.entry_live_in_regs.join(","),
            d.liveness.callee_saved_regs.join(","),
            d.liveness.non_standard_live_in_regs.join(",")
        ),
    );
    write_kv(
        out,
        "Hotpatch / Cave",
        format!(
            "pad={}B (hp5={}, hp14={}); ±2GiB cave reachable={} (caves={}, largest={}B, tail={}B)",
            d.hotpatch.preceding_pad_bytes,
            d.hotpatch.supports_short_hotpatch_5b,
            d.hotpatch.supports_hotpatch_14b,
            d.cave.rel32_reachable,
            d.cave.cave_count,
            d.cave.largest_cave_size,
            d.cave.section_tail_slack_bytes
        ),
    );

    if !d.stolen_insns.is_empty() {
        let mut itbl = Table::new(&[
            ("Off", Align::Right),
            ("RVA", Align::Right),
            ("Bytes", Align::Left),
            ("Disassembly", Align::Left),
        ]);
        for insn in &d.stolen_insns {
            itbl.push_row([
                format!("+{}", insn.offset),
                fmt_rva(insn.rva),
                fmt_hex_bytes(&insn.bytes),
                insn.text.clone(),
            ]);
        }
        out.push_str(&itbl.render());
    }

    if !d.reloc_patches.is_empty() {
        let _ = writeln!(out, "  RIP / Branch Relocations ({}):", d.reloc_patches.len());
        let mut rtbl = Table::new(&[
            ("Off", Align::Right),
            ("Kind", Align::Left),
            ("Target", Align::Right),
            ("Disp", Align::Left),
            ("Effort", Align::Left),
            ("Instruction", Align::Left),
        ]);
        for p in &d.reloc_patches {
            rtbl.push_row([
                format!("+{}", p.offset),
                format!("{:?}", p.kind),
                format!("{} ({})", fmt_rva(p.target_rva), ctx.label(p.target_rva)),
                format!("+{}/{}B", p.disp_offset, p.disp_size),
                format!("{:?}", p.complexity),
                p.text.clone(),
            ]);
        }
        out.push_str(&rtbl.render());
    }

    if !d.branch_hazards.is_empty() {
        let _ = writeln!(
            out,
            "  Branch-Into-Stolen-Bytes Hazards ({}):",
            d.branch_hazards.len()
        );
        for bh in &d.branch_hazards {
            let _ = writeln!(
                out,
                "    [{:?}] from {} @ {} -> landing +{} ({})",
                bh.kind,
                ctx.label(bh.from_func_rva),
                fmt_rva(bh.site_rva),
                bh.target_offset,
                fmt_rva(bh.target_rva)
            );
        }
    }

    if !d.control_flow_hazards.is_empty() {
        let _ = writeln!(out, "  Control-Flow Hazards:");
        for h in &d.control_flow_hazards {
            let _ = writeln!(
                out,
                "    +{} ({}) [{:?}, fatal={}]: {}",
                h.offset,
                fmt_rva(h.rva),
                h.kind,
                h.fatal,
                h.detail
            );
        }
    }

    if !d.reasons.is_empty() {
        let _ = writeln!(out, "  Audit Notes:");
        for r in &d.reasons {
            let _ = writeln!(out, "    - {r}");
        }
    }
}

// ============================================================================
// 10. sig
// ============================================================================

#[derive(Serialize)]
struct SigScanHit {
    rva: u32,
    va: u64,
    section: Option<String>,
    func_primary_rva: Option<u32>,
    func_offset: Option<u32>,
    func_name: Option<String>,
}

#[derive(Serialize)]
struct SigScanOutput {
    mode: &'static str,
    pattern: String,
    byte_len: usize,
    solid_bytes: usize,
    wildcard_bytes: usize,
    match_count: usize,
    matches: Vec<SigScanHit>,
}

fn cmd_sig(
    args: &SigArgs,
    global: &GlobalOpts,
    guard: &MemoryGuard,
) -> Result<CommandOutcome, CommandError> {
    let ctx = AnalysisContext::load_without_vcalls(&args.pe, global, guard)?;

    if let Some(pat_str) = &args.scan {
        let parsed = parse_pattern(pat_str)
            .map_err(|e| format!("invalid IDA byte pattern `{pat_str}`: {e}"))?;
        let rvas = scan_parsed_pattern(&ctx.pe, &parsed);
        let matches: Vec<SigScanHit> = rvas
            .into_iter()
            .map(|rva| {
                let func = ctx.graph.func_containing(rva);
                let func_primary_rva = func.map(|f| f.primary_rva);
                let func_offset = func_primary_rva.map(|p| rva.saturating_sub(p));
                let func_name = func_primary_rva.map(|p| ctx.label(p));
                SigScanHit {
                    rva,
                    va: ctx.pe.rva_to_va(rva),
                    section: ctx.pe.section_of_rva(rva).map(|s| s.name.clone()),
                    func_primary_rva,
                    func_offset,
                    func_name,
                }
            })
            .collect();

        let payload = SigScanOutput {
            mode: "scan",
            pattern: parsed.format_ida(),
            byte_len: parsed.len(),
            solid_bytes: parsed.solid_count(),
            wildcard_bytes: parsed.wildcard_count(),
            match_count: matches.len(),
            matches,
        };
        if global.json {
            return Ok(CommandOutcome::ok(to_pretty_json(&payload)?));
        }

        let mut out = String::new();
        write_section(
            &mut out,
            &format!("Pattern Scan ({} matches)", payload.match_count),
        );
        write_kv(&mut out, "Pattern", &payload.pattern);
        write_kv(
            &mut out,
            "Stats",
            format!(
                "{}B ({} solid, {} wildcard)",
                payload.byte_len, payload.solid_bytes, payload.wildcard_bytes
            ),
        );
        if payload.matches.is_empty() {
            out.push_str("  (no matches in executable sections)\n");
        } else {
            let mut tbl = Table::new(&[
                ("RVA", Align::Right),
                ("VA", Align::Right),
                ("Section", Align::Left),
                ("Function + Offset", Align::Left),
            ]);
            for m in &payload.matches {
                let fn_col = match (&m.func_name, m.func_offset) {
                    (Some(name), Some(0)) => name.clone(),
                    (Some(name), Some(off)) => format!("{name}+0x{off:x}"),
                    _ => "-".to_string(),
                };
                tbl.push_row([
                    fmt_rva(m.rva),
                    fmt_va(m.va),
                    m.section.clone().unwrap_or_else(|| "-".to_string()),
                    fn_col,
                ]);
            }
            out.push_str(&tbl.render());
        }
        return Ok(CommandOutcome::ok(out));
    }

    let spec = args
        .target
        .as_deref()
        .ok_or_else(|| "missing <target> or --scan <pattern>".to_string())?;
    let target_rva = ctx.resolve(spec)?;
    let opts = SignatureOptions {
        min_len: args.min_len,
        max_len: args.max_len,
        ..SignatureOptions::default()
    };
    let sig = generate_signature_with_rtti(&ctx.pe, &ctx.graph, Some(&ctx.rtti), target_rva, &opts);

    if global.json {
        return Ok(CommandOutcome::ok(
            sig.to_json_pretty()
                .map_err(|e| format!("failed to serialize signature result: {e}"))?,
        ));
    }

    let mut out = String::new();
    write_section(
        &mut out,
        &format!(
            "Masked Byte Signature: {} ({})",
            ctx.label(sig.target_rva),
            fmt_rva(sig.target_rva)
        ),
    );
    write_kv(&mut out, "Pattern", &sig.pattern);
    write_kv(
        &mut out,
        "Length",
        format!(
            "{}B ({} solid, {} wildcard, {} insns)",
            sig.byte_len, sig.solid_bytes, sig.wildcard_bytes, sig.insn_count
        ),
    );
    write_kv(
        &mut out,
        "Matches",
        format!(
            "{} ({})",
            sig.match_count,
            if sig.is_unique { "UNIQUE" } else { "NON-UNIQUE" }
        ),
    );
    if !sig.duplicate_rvas.is_empty() {
        let dups: Vec<String> = sig
            .duplicate_rvas
            .iter()
            .map(|&r| format!("{} ({})", fmt_rva(r), ctx.label(r)))
            .collect();
        write_kv(&mut out, "Duplicate RVAs", dups.join(", "));
    }
    if !sig.icf_group_rvas.is_empty() {
        let grp: Vec<String> = sig
            .icf_group_rvas
            .iter()
            .map(|&r| format!("{} ({})", fmt_rva(r), ctx.label(r)))
            .collect();
        write_kv(&mut out, "ICF Group", grp.join(", "));
    }
    if !sig.anchor_suggestions.is_empty() {
        write_section(
            &mut out,
            &format!("Anchor Suggestions ({})", sig.anchor_suggestions.len()),
        );
        let mut tbl = Table::new(&[
            ("Kind", Align::Left),
            ("Anchor RVA", Align::Right),
            ("Delta", Align::Right),
            ("Pattern", Align::Left),
            ("Description", Align::Left),
        ]);
        for a in &sig.anchor_suggestions {
            tbl.push_row([
                format!("{:?}", a.kind),
                fmt_rva(a.anchor_rva),
                fmt_signed_hex(a.delta_to_target),
                a.pattern.clone().unwrap_or_else(|| "-".to_string()),
                a.description.clone(),
            ]);
        }
        out.push_str(&tbl.render());
    }

    Ok(CommandOutcome::ok(out))
}

// ============================================================================
// 11. reloc
// ============================================================================

#[derive(Serialize)]
struct RelocCommandOutput {
    reloc: RelocReport,
    hook_portfolio: Option<HookPortfolioReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    carry_over: Option<CarryOverSummary>,
}

fn collect_overlay_hints(symbols: &SymbolTable) -> BTreeMap<u32, String> {
    let mut map = BTreeMap::new();
    for (rva, _) in symbols.all_symbols() {
        if let Some(overlay) = symbols.overlay_name_at(rva) {
            map.insert(rva, overlay.to_string());
        }
    }
    map
}

fn cmd_reloc(
    args: &RelocArgs,
    global: &GlobalOpts,
    guard: &MemoryGuard,
) -> Result<CommandOutcome, CommandError> {
    let profile = guard.select_profile();
    eprintln!("{}", format_guard_progress_line("reloc", guard));

    let mut old_global = global.clone();
    old_global.symbols.extend(args.old_symbols.iter().cloned());
    let t_old = std::time::Instant::now();
    eprintln!("[reloc] loading old PE: {}...", args.old_pe.display());
    let old_ctx = AnalysisContext::load_with_profile(
        &args.old_pe,
        &old_global,
        false,
        guard,
        Some(profile),
    )?;
    eprintln!(
        "[reloc] old PE ready ({} funcs, {} RTTI classes) in {:.2}s",
        old_ctx.graph.functions.len(),
        old_ctx.rtti.classes.len(),
        t_old.elapsed().as_secs_f64()
    );

    let old_symbol_hints = collect_overlay_hints(&old_ctx.symbols);
    let hook_specs: Option<Vec<HookSpec>> = match &args.hooks {
        Some(path) => Some(load_hook_specs(path, &old_ctx)?),
        None => None,
    };

    let new_global = GlobalOpts {
        symbols: args.new_symbols.clone(),
        map: global.map.clone(),
        cache: None,
        addrlib: None,
        max_ram: global.max_ram,
        max_disk: global.max_disk,
        low_ram: global.low_ram,
        threads: global.threads,
        include_unreferenced: global.include_unreferenced,
        json: global.json,
        out: None,
    };

    // Precompute human-table labels for old functions only when human text output is requested,
    // so we can always release `old_ctx` completely before loading `new_pe`.
    let old_labels: BTreeMap<u32, String> = if !global.json {
        old_ctx
            .graph
            .functions
            .iter()
            .map(|f| (f.primary_rva, old_ctx.label(f.primary_rva)))
            .collect()
    } else {
        BTreeMap::new()
    };

    let old_sha256 = args.carry_over.as_ref().map(|_| old_ctx.pe.sha256_hex());

    let pre_hooks = match &hook_specs {
        Some(specs) => precompute_old_hooks(&old_ctx.pe, &old_ctx.graph, &old_ctx.rtti, specs),
        None => Vec::new(),
    };
    let t_prep = std::time::Instant::now();
    let old_prepared = PreparedRelocBinary::extract_checked(
        &old_ctx.pe,
        &old_ctx.graph,
        old_ctx.rtti,
        profile.decode_batch_size(),
        Some(guard),
    )?;
    drop(old_ctx.pe);
    drop(old_ctx.graph);
    drop(old_ctx.symbols);
    drop(old_ctx.addrlib);
    eprintln!(
        "[reloc] staged old PE snapshot ({} funcs) in {:.2}s; released old PE before loading new PE",
        old_prepared.function_count(),
        t_prep.elapsed().as_secs_f64()
    );
    guard.check("after staging old PE for reloc")?;

    let t_new = std::time::Instant::now();
    eprintln!("[reloc] loading new PE: {}...", args.new_pe.display());
    let new_ctx = AnalysisContext::load_with_profile(
        &args.new_pe,
        &new_global,
        false,
        guard,
        Some(profile),
    )?;
    eprintln!(
        "[reloc] new PE ready ({} funcs, {} RTTI classes) in {:.2}s",
        new_ctx.graph.functions.len(),
        new_ctx.rtti.classes.len(),
        t_new.elapsed().as_secs_f64()
    );

    let new_symbol_hints = collect_overlay_hints(&new_ctx.symbols);
    let AnalysisContext {
        pe: new_pe,
        graph: new_graph,
        rtti: new_rtti,
        symbols: new_symbols,
        addrlib: new_addrlib,
        ..
    } = new_ctx;
    let new_rtti_for_hooks = if hook_specs.is_some() {
        Some(new_rtti.clone())
    } else {
        None
    };

    let new_prepared = PreparedRelocBinary::extract_checked(
        &new_pe,
        &new_graph,
        new_rtti,
        profile.decode_batch_size(),
        Some(guard),
    )?;
    let opts = RelocOptions {
        use_export_names: args.use_exports,
        cross_game: args.cross_game,
        old_symbol_hints,
        new_symbol_hints,
        progress: true,
        low_ram: profile == MemoryProfile::LowRam,
        ..RelocOptions::default()
    };
    let reloc_report = relocate_prepared(&old_prepared, &new_prepared, &opts);
    drop(new_prepared);
    guard.check("after relocation")?;

    let hook_portfolio = match (&hook_specs, &new_rtti_for_hooks) {
        (Some(specs), Some(nr)) => Some(relocate_hooks_with_precomputed_old(
            old_prepared.rtti(),
            &pre_hooks,
            &new_pe,
            &new_graph,
            nr,
            &reloc_report,
            specs,
        )),
        _ => None,
    };

    // Precompute any inlined caller display labels needed for text mode before dropping new PE.
    let mut inlined_caller_labels: std::collections::HashMap<u32, String> =
        std::collections::HashMap::new();
    if !global.json {
        let label_new = |rva: u32| -> String {
            if let Some(s) = new_symbols.name_at(rva) {
                return s.to_string();
            }
            if let Some(nr) = new_rtti_for_hooks.as_ref() {
                if let Some(vt) = nr.vtable_at(rva) {
                    return format!("vtable_{}", vt.class_name);
                }
            }
            if let Some(imp) = new_pe.import_at_iat(rva) {
                return imp.display_name();
            }
            format!("sub_{rva:x}")
        };
        for m in &reloc_report.matches {
            if let RelocStatus::InlinedIntoCallers { callers_in_new } = &m.status {
                for &r in callers_in_new {
                    inlined_caller_labels.entry(r).or_insert_with(|| label_new(r));
                }
            }
        }
    }

    let new_meta_for_map = args.carry_over.as_ref().map(|_| {
        (
            new_pe.sha256_hex(),
            new_pe.image_base,
            new_pe.timestamp,
            new_pe.size_of_image,
        )
    });

    // Release staged snapshots and full new PE before building output buffers.
    drop(old_prepared);
    drop(new_rtti_for_hooks);
    drop(new_addrlib);
    drop(new_symbols);
    drop(new_graph);
    drop(new_pe);

    let carry_over = if let (Some(map_path), Some(old_sha), Some((new_sha, new_ib, new_ts, new_sz))) =
        (&args.carry_over, old_sha256, new_meta_for_map)
    {
        let mut map_db = MapDb::open_or_create(map_path)?;
        let batch_id = args
            .batch
            .clone()
            .unwrap_or_else(|| crate::args::fresh_batch("reloc"));
        let agent_id = args
            .agent
            .clone()
            .unwrap_or_else(|| "callscope".to_string());
        let new_label = args.new_label.clone().unwrap_or_else(|| {
            args.new_pe
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("new_build")
                .to_string()
        });
        let req = CarryOverRequest {
            old_pe_sha256: old_sha,
            new_pe_sha256: new_sha,
            new_label,
            new_image_base: new_ib,
            new_timestamp: new_ts,
            new_size_of_image: new_sz,
            min_score: args.min_score_bp as f64 / 10_000.0,
            include_ai_guess: args.include_ai_guess,
            agent_id,
            batch_id,
        };
        Some(map_db.apply_reloc_carry_over(&req, &reloc_report)?)
    } else {
        None
    };

    let payload = RelocCommandOutput {
        reloc: reloc_report,
        hook_portfolio,
        carry_over,
    };

    if global.json {
        if let Some(out_path) = &global.out {
            let mut writer = guard.create_limited_writer(out_path).map_err(|e| match e {
                ResourceWriteError::Limit(lim) => CommandError::MemoryLimit(lim),
                ResourceWriteError::Io { path, source } => CommandError::Message(format!(
                    "failed to open output `{}`: {source}",
                    path.display()
                )),
            })?;
            let write_res = serde_json::to_writer_pretty(&mut writer, &payload).and_then(|()| {
                use std::io::Write as _;
                writer.write_all(b"\n").map_err(serde_json::Error::io)
            });
            if let Err(err) = write_res {
                if let Some(limit) = writer.take_limit_error() {
                    return Err(CommandError::MemoryLimit(limit));
                }
                return Err(CommandError::Message(format!(
                    "failed to write reloc JSON to `{}`: {err}",
                    out_path.display()
                )));
            }
            writer.commit().map_err(|e| match e {
                ResourceWriteError::Limit(lim) => CommandError::MemoryLimit(lim),
                ResourceWriteError::Io { path, source } => CommandError::Message(format!(
                    "failed to finalize output `{}`: {source}",
                    path.display()
                )),
            })?;
            return Ok(CommandOutcome::already_written(0));
        }
        return Ok(CommandOutcome::ok(to_pretty_json(&payload)?));
    }

    let mut out = String::new();
    let s = &payload.reloc.summary;
    write_section(
        &mut out,
        &format!(
            "Cross-Build Relocation: {} -> {}",
            args.old_pe.display(),
            args.new_pe.display()
        ),
    );
    write_kv(
        &mut out,
        "Mode",
        match (payload.reloc.use_export_names, args.cross_game) {
            (true, true) => "export-assisted (cross-game)",
            (true, false) => "export-assisted",
            (false, true) => "stripped structural (cross-game)",
            (false, false) => "stripped structural",
        },
    );
    write_kv(
        &mut out,
        "Functions (old -> new)",
        format!("{} -> {}", s.old_function_count, s.new_function_count),
    );
    write_kv(
        &mut out,
        "Matched",
        format!(
            "{} (Wave1: {}, Wave2: {}, Wave3: {})",
            s.matched_count,
            s.wave1_exact_count,
            s.wave2_structural_count,
            s.wave3_propagation_count
        ),
    );
    write_kv(&mut out, "Code Changed", s.code_changed_count.to_string());
    write_kv(
        &mut out,
        "Inlined / Ambig / Unm",
        format!(
            "inlined={}, ambiguous={}, unmatched_old={}, unmatched_new={}",
            s.inlined_count, s.ambiguous_count, s.unmatched_old_count, s.unmatched_new_count
        ),
    );
    write_kv(
        &mut out,
        "Vtable Diffs",
        format!(
            "{} vtables (shifted={}, inserted={}, removed={}, target_changed={})",
            s.vtable_diff_count,
            s.vtable_shifted_slot_count,
            s.vtable_inserted_slot_count,
            s.vtable_removed_slot_count,
            s.vtable_target_changed_count
        ),
    );
    if let Some(co) = &payload.carry_over {
        write_kv(
            &mut out,
            "Map Carry-Over",
            format!(
                "carried={} (ai_guess={}), unchanged={}, skipped(confirmed={}, ai_guess={}, low_score={}, non_matched={}, unmapped_old={}), batch={}",
                co.carried_over,
                co.carried_ai_guess,
                co.unchanged,
                co.skipped_confirmed,
                co.skipped_ai_guess,
                co.skipped_low_score,
                co.skipped_non_matched,
                co.skipped_unmapped_old,
                co.batch_id
            ),
        );
    }

    write_section(
        &mut out,
        &format!("Function Relocation Matches ({})", payload.reloc.matches.len()),
    );
    let truncate_cell = |text: &str, max_chars: usize| -> String {
        if text.chars().count() <= max_chars {
            return text.to_string();
        }
        let keep = max_chars.saturating_sub(3);
        let mut s: String = text.chars().take(keep).collect();
        s.push_str("...");
        s
    };
    let mut ftbl = Table::new(&[
        ("Old RVA", Align::Right),
        ("Old Name", Align::Left),
        ("New RVA", Align::Right),
        ("Status", Align::Left),
        ("Conf", Align::Right),
        ("Size", Align::Right),
    ]);
    for m in &payload.reloc.matches {
        let status_str = match &m.status {
            RelocStatus::Matched { wave, anchor, .. } => match anchor {
                Some(a) => format!("{wave:?}({a:?})"),
                None => format!("{wave:?}"),
            },
            RelocStatus::InlinedIntoCallers { callers_in_new } => {
                let cs: Vec<String> = callers_in_new
                    .iter()
                    .map(|&r| {
                        let lbl = inlined_caller_labels
                            .get(&r)
                            .map(String::as_str)
                            .unwrap_or("sub");
                        format!("{lbl}({})", fmt_rva(r))
                    })
                    .collect();
                format!("INLINED -> [{}]", cs.join(", "))
            }
            RelocStatus::Ambiguous { candidates } => {
                let cs: Vec<String> = candidates
                    .iter()
                    .map(|c| format!("{}({:.2})", fmt_rva(c.new_rva), c.score))
                    .collect();
                format!("AMBIGUOUS [{}]", cs.join(", "))
            }
            RelocStatus::Unmatched => "UNMATCHED".to_string(),
        };
        let sz = match m.new_size_bytes {
            Some(ns) => format!("{}->{}", m.old_size_bytes, ns),
            None => format!("{}->-", m.old_size_bytes),
        };
        let old_label = old_labels
            .get(&m.old_rva)
            .map(String::as_str)
            .unwrap_or("");
        let old_name_cell = if old_label.is_empty() {
            format!("sub_{:x}", m.old_rva)
        } else {
            truncate_cell(old_label, 64)
        };
        ftbl.push_row([
            fmt_rva(m.old_rva),
            old_name_cell,
            fmt_opt_rva(m.new_rva),
            truncate_cell(&status_str, 72),
            format!("{:.2}", m.confidence),
            sz,
        ]);
    }
    out.push_str(&ftbl.render());

    if s.code_changed_count > 0 {
        let changed = payload.reloc.code_changed_matches();
        write_section(
            &mut out,
            &format!("Modified Matched Functions ({})", changed.len()),
        );
        let mut ctbl = Table::new(&[
            ("Old RVA", Align::Right),
            ("Old Name", Align::Left),
            ("New RVA", Align::Right),
            ("Size", Align::Right),
            ("Conf", Align::Right),
        ]);
        for m in changed.iter().take(50) {
            let old_label = old_labels
                .get(&m.old_rva)
                .map(String::as_str)
                .unwrap_or("");
            let old_name_cell = if old_label.is_empty() {
                format!("sub_{:x}", m.old_rva)
            } else {
                truncate_cell(old_label, 64)
            };
            let sz = match m.new_size_bytes {
                Some(ns) => format!("{}->{}", m.old_size_bytes, ns),
                None => format!("{}->-", m.old_size_bytes),
            };
            ctbl.push_row([
                fmt_rva(m.old_rva),
                old_name_cell,
                fmt_opt_rva(m.new_rva),
                sz,
                format!("{:.2}", m.confidence),
            ]);
        }
        out.push_str(&ctbl.render());
        if changed.len() > 50 {
            let _ = writeln!(
                out,
                "  ... and {} more modified matched function(s)",
                changed.len() - 50
            );
        }
    }

    if !payload.reloc.vtable_diffs.is_empty() {
        write_section(
            &mut out,
            &format!("RTTI Vtable Diffs ({})", payload.reloc.vtable_diffs.len()),
        );
        for vd in &payload.reloc.vtable_diffs {
            render_vtable_diff(&mut out, vd);
        }
    }

    if let Some(hp) = &payload.hook_portfolio {
        let hs = &hp.summary;
        write_section(
            &mut out,
            &format!(
                "Hook Portfolio Re-Audit ({} hooks: safe={}, prolog_chg={}, vtbl_shift={}, inlined={}, ambig={}, unm={}, unsafe={})",
                hs.total,
                hs.safe_count,
                hs.prologue_changed_count,
                hs.vtable_slot_shifted_count,
                hs.inlined_count,
                hs.ambiguous_count,
                hs.unmatched_count,
                hs.unsafe_count
            ),
        );
        let mut htbl = Table::new(&[
            ("Hook", Align::Left),
            ("Old RVA", Align::Right),
            ("New RVA", Align::Right),
            ("Strategy", Align::Left),
            ("Verdict", Align::Left),
            ("Detail", Align::Left),
        ]);
        for e in &hp.entries {
            let v_str = match &e.verdict {
                HookRelocVerdict::Safe => "Safe".to_string(),
                HookRelocVerdict::PrologueChanged => "PrologueChanged".to_string(),
                HookRelocVerdict::VtableSlotShifted {
                    class_name,
                    old_slot,
                    new_slot,
                } => format!("VtableSlotShifted({class_name} #{old_slot}->#{new_slot})"),
                HookRelocVerdict::InlinedIntoCallers { callers_in_new } => {
                    let cs: Vec<String> = callers_in_new.iter().map(|&r| fmt_rva(r)).collect();
                    format!("InlinedIntoCallers([{}])", cs.join(","))
                }
                HookRelocVerdict::Ambiguous { candidates } => {
                    let cs: Vec<String> = candidates.iter().map(|&r| fmt_rva(r)).collect();
                    format!("Ambiguous([{}])", cs.join(","))
                }
                HookRelocVerdict::Unmatched => "Unmatched".to_string(),
                HookRelocVerdict::UnsafeOnNewBuild { reason } => {
                    format!("UnsafeOnNewBuild({reason})")
                }
            };
            htbl.push_row([
                e.name.clone(),
                fmt_rva(e.old_rva),
                fmt_opt_rva(e.new_rva),
                e.effective_strategy
                    .map(|st| format!("{st:?}"))
                    .unwrap_or_else(|| "-".to_string()),
                v_str,
                e.reasons.first().cloned().unwrap_or_else(|| "-".to_string()),
            ]);
        }
        out.push_str(&htbl.render());
    }

    Ok(CommandOutcome::ok(out))
}

fn render_vtable_diff(out: &mut String, vd: &VtableDiff) {
    let sub = match &vd.base_subobject {
        Some(b) => format!("+0x{:x} ({b})", vd.subobject_offset),
        None => format!("+0x{:x} (primary)", vd.subobject_offset),
    };
    let _ = writeln!(
        out,
        "  {} [{sub}] {} ({} slots) -> {} ({} slots) {}",
        vd.class_name,
        fmt_rva(vd.old_vtable_rva),
        vd.old_slot_count,
        fmt_rva(vd.new_vtable_rva),
        vd.new_slot_count,
        if vd.has_changes() { "[CHANGED]" } else { "[UNCHANGED]" }
    );
    if !vd.has_changes() {
        return;
    }
    let mut tbl = Table::new(&[
        ("Old Slot", Align::Right),
        ("New Slot", Align::Right),
        ("Old Func", Align::Right),
        ("New Func", Align::Right),
        ("Status", Align::Left),
    ]);
    for sl in &vd.slots {
        let st = match sl.status {
            VtableSlotStatus::Unchanged => "Unchanged".to_string(),
            VtableSlotStatus::SlotShifted { old_index, new_index } => {
                format!("SlotShifted (#{old_index} -> #{new_index})")
            }
            VtableSlotStatus::TargetChanged => "TargetChanged".to_string(),
            VtableSlotStatus::Inserted => "Inserted".to_string(),
            VtableSlotStatus::Removed => "Removed".to_string(),
        };
        tbl.push_row([
            sl.old_index
                .map(|i| format!("#{i}"))
                .unwrap_or_else(|| "-".to_string()),
            sl.new_index
                .map(|i| format!("#{i}"))
                .unwrap_or_else(|| "-".to_string()),
            fmt_opt_rva(sl.old_func_rva),
            fmt_opt_rva(sl.new_func_rva),
            st,
        ]);
    }
    out.push_str(&tbl.render());
}

// ============================================================================
// 12. unwind-dump
// ============================================================================

fn cmd_unwind_dump(
    args: &UnwindDumpArgs,
    global: &GlobalOpts,
    guard: &MemoryGuard,
) -> Result<CommandOutcome, CommandError> {
    let ctx = AnalysisContext::load(&args.pe, global, guard)?;
    let dump = Minidump::open(&args.dump)
        .map_err(|e| format!("failed to parse minidump `{}`: {e}", args.dump.display()))?;
    let opts = UnwindOptions {
        thread_id: args.thread,
        ..UnwindOptions::default()
    };
    let report = unwind_minidump_with_symbols(
        &ctx.pe,
        &ctx.graph,
        &ctx.rtti,
        &ctx.symbols,
        &dump,
        &opts,
    );

    if global.json {
        return Ok(CommandOutcome::ok(
            report
                .to_json_pretty()
                .map_err(|e| format!("failed to serialize unwind report: {e}"))?,
        ));
    }

    Ok(CommandOutcome::ok(render_unwind_report(&report, &ctx)))
}

fn render_unwind_report(r: &UnwindReport, ctx: &AnalysisContext) -> String {
    let mut out = String::new();
    write_section(
        &mut out,
        &format!("Win64 Minidump Stack Unwind (TID {})", r.thread_id),
    );
    write_kv(
        &mut out,
        "Module",
        format!(
            "{} @ {}",
            r.module_name.as_deref().unwrap_or("<unknown>"),
            fmt_va(r.module_base_va)
        ),
    );
    if let Some(ex) = &r.exception {
        write_kv(
            &mut out,
            "Exception",
            format!(
                "code=0x{:08x} @ {} (TID {})",
                ex.exception_code,
                fmt_va(ex.exception_address),
                ex.thread_id
            ),
        );
    }
    write_kv(&mut out, "Stop Reason", format!("{:?}", r.stop_reason));
    write_kv(&mut out, "Graph Path Verified", r.graph_path_verified);
    write_kv(
        &mut out,
        "Stack Scan Diagnostics",
        format!(
            "{} raw candidates, {} rejected stale pointers",
            r.raw_stack_scan_candidates.len(),
            r.rejected_stale_pointers.len()
        ),
    );

    write_section(&mut out, &format!("Unwound Stack Frames ({})", r.frames.len()));
    let mut ftbl = Table::new(&[
        ("#", Align::Right),
        ("RIP VA", Align::Right),
        ("RVA", Align::Right),
        ("Function + Offset", Align::Left),
        ("Callsite", Align::Right),
        ("Method", Align::Left),
        ("RTTI Slot", Align::Left),
        ("RSP", Align::Right),
    ]);
    for f in &r.frames {
        let fn_str = match (&f.symbol_name, f.func_primary_rva, f.func_offset) {
            (Some(sym), _, Some(off)) => format!("{sym}+0x{off:x}"),
            (Some(sym), _, None) => sym.clone(),
            (None, Some(pr), Some(off)) => format!("{}+0x{off:x}", ctx.label(pr)),
            (None, Some(pr), None) => ctx.label(pr),
            (None, None, _) => f
                .module_name
                .clone()
                .unwrap_or_else(|| "<unknown>".to_string()),
        };
        let rtti_str = match &f.rtti_class_slot {
            Some(rs) => format!(
                "{}[+0x{:x}]::slot_{}{}",
                rs.class_name,
                rs.subobject_offset,
                rs.slot_index,
                if rs.via_adjustor { " (adj)" } else { "" }
            ),
            None => "-".to_string(),
        };
        ftbl.push_row([
            format!("#{}", f.index),
            fmt_va(f.rip_va),
            fmt_opt_rva(f.rva),
            fn_str,
            fmt_opt_rva(f.callsite_rva),
            format!("{:?}", f.unwind_method),
            rtti_str,
            fmt_va(f.rsp),
        ]);
    }
    out.push_str(&ftbl.render());

    if !r.frame_edges.is_empty() {
        write_section(
            &mut out,
            &format!("Call-Graph Edge Verification ({})", r.frame_edges.len()),
        );
        let mut etbl = Table::new(&[
            ("Frames", Align::Left),
            ("Caller -> Callee", Align::Left),
            ("Callsite", Align::Right),
            ("MatchKind", Align::Left),
            ("Verified", Align::Left),
        ]);
        for e in &r.frame_edges {
            let caller_lbl = e
                .caller_rva
                .map(|rva| ctx.label(rva))
                .unwrap_or_else(|| "?".to_string());
            let callee_lbl = e
                .callee_rva
                .map(|rva| ctx.label(rva))
                .unwrap_or_else(|| "?".to_string());
            etbl.push_row([
                format!("#{} -> #{}", e.caller_frame_index, e.callee_frame_index),
                format!("{caller_lbl} -> {callee_lbl}"),
                fmt_opt_rva(e.callsite_rva),
                format!("{:?}", e.match_kind),
                if e.verified { "OK" } else { "UNVERIFIED" }.to_string(),
            ]);
        }
        out.push_str(&etbl.render());
    }

    if !r.rejected_stale_pointers.is_empty() {
        write_section(
            &mut out,
            &format!(
                "Rejected Stale Stack Pointers ({})",
                r.rejected_stale_pointers.len()
            ),
        );
        let mut stbl = Table::new(&[
            ("Stack VA", Align::Right),
            ("Target VA", Align::Right),
            ("RVA", Align::Right),
            ("Function + Offset", Align::Left),
            ("AfterCall", Align::Left),
        ]);
        for sp in &r.rejected_stale_pointers {
            let fn_str = match (&sp.symbol_name, sp.func_primary_rva, sp.func_offset) {
                (Some(sym), _, Some(off)) => format!("{sym}+0x{off:x}"),
                (Some(sym), _, None) => sym.clone(),
                (None, Some(pr), Some(off)) => format!("{}+0x{off:x}", ctx.label(pr)),
                _ => "-".to_string(),
            };
            stbl.push_row([
                fmt_va(sp.stack_va),
                fmt_va(sp.target_va),
                fmt_rva(sp.target_rva),
                fn_str,
                if sp.preceded_by_call { "yes" } else { "no" }.to_string(),
            ]);
        }
        out.push_str(&stbl.render());
    }

    out
}

// ============================================================================
// 13. merge-trace
// ============================================================================

#[derive(Serialize)]
struct MergeTraceOutput {
    summary: MergedGraphSummary,
    merged: MergedCallGraph,
    hook_coverage: Option<HookCoverageReport>,
}

fn cmd_merge_trace(
    args: &MergeTraceArgs,
    global: &GlobalOpts,
    guard: &MemoryGuard,
) -> Result<CommandOutcome, CommandError> {
    let ctx = AnalysisContext::load(&args.pe, global, guard)?;
    let trace_edges = parse_trace_jsonl_file(&args.trace)
        .map_err(|e| format!("failed to parse trace `{}`: {e}", args.trace.display()))?;
    let merged = merge_trace(&ctx.pe, &ctx.graph, &ctx.rtti, &trace_edges);
    let summary = merged.summary();

    let hook_coverage = match &args.hooks {
        Some(path) => {
            let hook_rvas = load_hook_rvas(path, &ctx)?;
            Some(merged.dead_or_unobserved_hooks_with_symbols(&ctx.symbols, Some(&hook_rvas)))
        }
        None => None,
    };

    let payload = MergeTraceOutput {
        summary,
        merged,
        hook_coverage,
    };

    if global.json {
        return Ok(CommandOutcome::ok(to_pretty_json(&payload)?));
    }

    let mut out = String::new();
    let s = &payload.summary;
    write_section(
        &mut out,
        &format!("Dynamic Trace Merge: {}", args.trace.display()),
    );
    write_kv(
        &mut out,
        "Merged Edges",
        format!(
            "{} total (StaticDirect={}, StaticTail={}, StaticImport={}, VtableOnly={}, Static+Dyn={}, DynOnly={})",
            s.total_edge_count,
            s.static_direct_count,
            s.static_tail_count,
            s.static_import_count,
            s.static_vtable_only_count,
            s.static_and_dynamic_count,
            s.dynamic_only_count
        ),
    );
    write_kv(&mut out, "Total Dynamic Hits", s.total_dynamic_hits);
    write_kv(
        &mut out,
        "Resolved Indirect Sites",
        s.resolved_indirect_site_count,
    );
    write_kv(
        &mut out,
        "RTTI-Annotated Edges",
        s.runtime_rtti_annotated_edge_count,
    );

    write_section(
        &mut out,
        &format!(
            "Resolved Indirect & Virtual Call Sites ({})",
            payload.merged.resolved_indirect_sites.len()
        ),
    );
    if payload.merged.resolved_indirect_sites.is_empty() {
        out.push_str("  (none)\n");
    } else {
        let mut tbl = Table::new(&[
            ("Caller", Align::Left),
            ("Site RVA", Align::Right),
            ("StaticKind", Align::Left),
            ("Hits", Align::Right),
            ("Observed Targets & Concrete Runtime RTTI", Align::Left),
        ]);
        for site in &payload.merged.resolved_indirect_sites {
            let targets: Vec<String> = site
                .observed_targets
                .iter()
                .map(|t| {
                    let sym = t
                        .symbol_name
                        .clone()
                        .unwrap_or_else(|| ctx.label(t.callee_rva));
                    let rtti_cls: Vec<String> = t
                        .runtime_rtti_classes
                        .iter()
                        .map(|rc| match &rc.base_subobject {
                            Some(base) => {
                                format!("{}[+0x{:x}:{base}]", rc.class_name, rc.subobject_offset)
                            }
                            None => rc.class_name.clone(),
                        })
                        .collect();
                    if rtti_cls.is_empty() {
                        format!(
                            "{sym}({}) x{} [{:?}]",
                            fmt_rva(t.callee_rva),
                            t.count,
                            t.provenance
                        )
                    } else {
                        format!(
                            "{sym}({}) x{} [{:?}] rtti=[{}]",
                            fmt_rva(t.callee_rva),
                            t.count,
                            t.provenance,
                            rtti_cls.join(",")
                        )
                    }
                })
                .collect();
            let kind_str = match (site.static_indirect_kind, site.static_slot_offset) {
                (Some(k), Some(off)) => format!("{k:?}(+0x{off:x})"),
                (Some(k), None) => format!("{k:?}"),
                (None, _) => "-".to_string(),
            };
            tbl.push_row([
                site.caller_symbol
                    .clone()
                    .unwrap_or_else(|| ctx.label(site.caller_rva)),
                fmt_rva(site.site_rva),
                kind_str,
                site.total_dynamic_count.to_string(),
                targets.join("; "),
            ]);
        }
        out.push_str(&tbl.render());
    }

    if !payload.merged.newly_discovered_edges.is_empty() {
        write_section(
            &mut out,
            &format!(
                "Newly Discovered Dynamic-Only Edges ({})",
                payload.merged.newly_discovered_edges.len()
            ),
        );
        let mut tbl = Table::new(&[
            ("Caller", Align::Left),
            ("Site RVA", Align::Right),
            ("Callee", Align::Left),
            ("Hits", Align::Right),
            ("Notes", Align::Left),
        ]);
        for e in &payload.merged.newly_discovered_edges {
            tbl.push_row([
                format!("{} ({})", ctx.label(e.caller_rva), fmt_rva(e.caller_rva)),
                fmt_rva(e.site_rva),
                format!("{} ({})", ctx.label(e.callee_rva), fmt_rva(e.callee_rva)),
                e.dynamic_count.to_string(),
                e.notes.join("; "),
            ]);
        }
        out.push_str(&tbl.render());
    }

    if let Some(cov) = &payload.hook_coverage {
        write_section(
            &mut out,
            &format!(
                "Hook Coverage ({} observed / {} unobserved / {} total)",
                cov.observed_count, cov.unobserved_count, cov.total_hooks
            ),
        );
        let mut tbl = Table::new(&[
            ("Hook RVA", Align::Right),
            ("Symbol", Align::Left),
            ("Status", Align::Left),
            ("Dyn In", Align::Right),
            ("Dyn Out", Align::Right),
            ("Static Callers", Align::Right),
        ]);
        for h in &cov.entries {
            tbl.push_row([
                fmt_rva(h.hook_rva),
                h.symbol_name
                    .clone()
                    .unwrap_or_else(|| ctx.label(h.hook_rva)),
                if h.observed { "OBSERVED" } else { "UNOBSERVED" }.to_string(),
                h.dynamic_incoming_count.to_string(),
                h.dynamic_outgoing_count.to_string(),
                h.static_caller_count.to_string(),
            ]);
        }
        out.push_str(&tbl.render());
    }

    Ok(CommandOutcome::ok(out))
}

// ============================================================================
// 14. addrlib-check
// ============================================================================

#[derive(Serialize)]
struct VersionPinMismatch {
    plugin: String,
    file: String,
    line: usize,
    pinned_version: String,
    target_version: String,
}

#[derive(Serialize)]
struct AddrlibCheckOutput {
    validation: AddrLibValidationReport,
    contracts: Option<ContractReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scan: Option<PluginScanReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    version_pin_mismatches: Vec<VersionPinMismatch>,
    diff: Option<AddrLibDiffReport>,
    cpp_out: Option<String>,
    passed: bool,
}

fn load_and_merge_contracts(
    contracts_path: Option<&Path>,
    scan_paths: &[std::path::PathBuf],
    variant: addrlib::RelocVariant,
    default_module: Option<&str>,
) -> Result<(Option<ContractManifest>, Option<PluginScanReport>), String> {
    let scanned = if !scan_paths.is_empty() {
        let refs: Vec<&Path> = scan_paths.iter().map(PathBuf::as_path).collect();
        let opts = ScanOptions {
            manifest_name: None,
            module_name: default_module.map(ToString::to_string),
            variant,
            include_explicit_offsets: true,
        };
        Some(scan_plugin_sources(&refs, &opts).map_err(|e| format!("failed to scan plugin sources: {e}"))?)
    } else {
        None
    };

    let explicit = match contracts_path {
        Some(path) => Some(ContractManifest::open(path).map_err(|e| {
            format!(
                "failed to parse contract manifest `{}`: {e}",
                path.display()
            )
        })?),
        None => None,
    };

    let merged = match (explicit, scanned.as_ref().map(|s| s.manifest.clone())) {
        (Some(mut a), Some(b)) => {
            if a.name.is_empty() {
                a.name = b.name;
            }
            if a.module_name.is_none() {
                a.module_name = b.module_name;
            }
            for fc in b.functions {
                let dup = a
                    .functions
                    .iter()
                    .any(|e| e.id == fc.id && e.rva == fc.rva && e.label == fc.label);
                if !dup {
                    a.functions.push(fc);
                }
            }
            for cc in b.classes {
                let dup = a.classes.iter().any(|e| {
                    e.class_name == cc.class_name
                        && e.subobject_offset == cc.subobject_offset
                        && e.vtable_id == cc.vtable_id
                });
                if !dup {
                    a.classes.push(cc);
                }
            }
            Some(a)
        }
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    Ok((merged, scanned))
}

fn check_version_pins_against(
    scan: Option<&PluginScanReport>,
    target_version: [u32; 4],
) -> Vec<VersionPinMismatch> {
    let Some(report) = scan else {
        return Vec::new();
    };
    if target_version == [0, 0, 0, 0] {
        return Vec::new();
    }
    let target_str = format!(
        "{}.{}.{}.{}",
        target_version[0], target_version[1], target_version[2], target_version[3]
    );
    let mut out = Vec::new();
    for pin in &report.version_pins {
        if pin.version != target_version {
            out.push(VersionPinMismatch {
                plugin: pin.plugin.clone(),
                file: pin.file.clone(),
                line: pin.line,
                pinned_version: pin.version_string.clone(),
                target_version: target_str.clone(),
            });
        }
    }
    out
}

fn cmd_addrlib_check(
    args: &AddrlibCheckArgs,
    global: &GlobalOpts,
    guard: &MemoryGuard,
) -> Result<CommandOutcome, CommandError> {
    let ctx = AnalysisContext::load_without_vcalls(&args.pe, global, guard)?;
    let lib = AddrLib::open(&args.versionlib).map_err(|e| {
        format!(
            "failed to load Address Library `{}`: {e}",
            args.versionlib.display()
        )
    })?;

    let validation = validate_addrlib(&ctx.pe, &ctx.graph, &ctx.rtti, &lib);

    let diff = match &args.diff {
        Some((new_pe_path, new_lib_path)) => {
            guard.check(&format!(
                "before loading diff PE `{}`",
                new_pe_path.display()
            ))?;
            let new_pe = Pe64::open(new_pe_path).map_err(|e| {
                format!("failed to load new PE `{}`: {e}", new_pe_path.display())
            })?;
            let new_lib = AddrLib::open(new_lib_path).map_err(|e| {
                format!(
                    "failed to load new Address Library `{}`: {e}",
                    new_lib_path.display()
                )
            })?;
            guard.check("after loading diff PE for addrlib-check")?;
            Some(diff_addrlibs(&ctx.pe, &lib, &new_pe, &new_lib))
        }
        None => None,
    };

    let (manifest_opt, scan_report) = load_and_merge_contracts(
        args.contracts.as_deref(),
        &args.scan,
        args.variant,
        Some(&lib.module_name),
    )?;
    let version_pin_mismatches = check_version_pins_against(scan_report.as_ref(), lib.game_version);

    let mut cpp_out_written: Option<String> = None;
    let contracts = match manifest_opt {
        Some(manifest) => {
            let report = verify_contracts(&ctx.pe, &ctx.graph, &ctx.rtti, &lib, &manifest);
            if let Some(cpp_path) = &args.cpp_out {
                let ns = args
                    .namespace
                    .as_deref()
                    .unwrap_or("callscope::contracts");
                let header = generate_cpp_guard_header(&manifest, &report, ns);
                write_artifact_file(guard, cpp_path, &header)?;
                cpp_out_written = Some(cpp_path.display().to_string());
            }
            Some(report)
        }
        None => None,
    };

    let contracts_failed = contracts.as_ref().is_some_and(|c| !c.passed);
    let version_pin_failed = !version_pin_mismatches.is_empty();
    let validation_failed = !validation.is_valid();
    let passed = !contracts_failed && !version_pin_failed && !validation_failed;
    let exit_code = if contracts_failed || version_pin_failed {
        2
    } else if validation_failed {
        1
    } else {
        0
    };

    let payload = AddrlibCheckOutput {
        validation,
        contracts,
        scan: scan_report,
        version_pin_mismatches,
        diff,
        cpp_out: cpp_out_written,
        passed,
    };

    if global.json {
        return Ok(CommandOutcome::with_code(
            to_pretty_json(&payload)?,
            exit_code,
        ));
    }

    let mut out = String::new();
    let v = &payload.validation;
    let ver = format!(
        "{}.{}.{}.{}",
        v.game_version[0], v.game_version[1], v.game_version[2], v.game_version[3]
    );
    write_section(
        &mut out,
        &format!(
            "Address Library Validation: {} ({:?}, {}, v{ver})",
            args.versionlib.display(),
            v.format,
            v.module_name
        ),
    );
    write_kv(&mut out, "Status", if v.is_valid() { "VALID" } else { "INVALID (ERRORS)" });
    write_kv(&mut out, "Total Entries", v.total_entries);
    write_kv(
        &mut out,
        "Diagnostics",
        format!(
            "errors={}, warnings={}, info={}",
            v.error_count, v.warning_count, v.info_count
        ),
    );
    if !v.kind_counts.is_empty() {
        let kinds: Vec<String> = v
            .kind_counts
            .iter()
            .map(|(k, c)| format!("{k:?}={c}"))
            .collect();
        write_kv(&mut out, "Classifications", kinds.join(", "));
    }

    if !v.issues.is_empty() {
        write_section(&mut out, &format!("Validation Issues ({})", v.issues.len()));
        let mut itbl = Table::new(&[
            ("Severity", Align::Left),
            ("Kind", Align::Left),
            ("Details", Align::Left),
        ]);
        for issue in &v.issues {
            let sev = match issue.severity() {
                IssueSeverity::Error => "ERROR",
                IssueSeverity::Warning => "WARN",
                IssueSeverity::Info => "INFO",
            };
            let (kind, detail) = format_addrlib_issue(issue);
            itbl.push_row([sev.to_string(), kind.to_string(), detail]);
        }
        out.push_str(&itbl.render());
    }

    if let Some(cr) = &payload.contracts {
        write_section(
            &mut out,
            &format!(
                "Contract Verification: {} ({})",
                cr.manifest_name,
                if cr.passed { "PASSED" } else { "REFUSED (FAIL-CLOSED)" }
            ),
        );
        write_kv(
            &mut out,
            "Contracts",
            format!(
                "{}/{} passed ({} failed)",
                cr.passed_contracts, cr.total_contracts, cr.failed_contracts
            ),
        );
        write_kv(
            &mut out,
            "Checks",
            format!(
                "{}/{} passed ({} failed)",
                cr.passed_checks, cr.total_checks, cr.failed_checks
            ),
        );

        let mut ctbl = Table::new(&[
            ("Contract", Align::Left),
            ("Target", Align::Right),
            ("Result", Align::Left),
            ("RefuseStep", Align::Left),
        ]);
        for fr in &cr.function_results {
            ctbl.push_row([
                format!("fn:{}", fr.label),
                fmt_opt_rva(fr.resolved_rva),
                if fr.passed { "PASS" } else { "REFUSE" }.to_string(),
                fr.first_refusal
                    .map(|r| format!("{} ({})", r.variant_name(), r.code()))
                    .unwrap_or_else(|| "Ok (0)".to_string()),
            ]);
        }
        for cl in &cr.class_results {
            ctbl.push_row([
                format!("class:{}[+0x{:x}]", cl.class_name, cl.subobject_offset),
                fmt_opt_rva(cl.resolved_vtable_rva),
                if cl.passed { "PASS" } else { "REFUSE" }.to_string(),
                cl.first_refusal
                    .map(|r| format!("{} ({})", r.variant_name(), r.code()))
                    .unwrap_or_else(|| "Ok (0)".to_string()),
            ]);
        }
        out.push_str(&ctbl.render());

        let refusals = cr.all_refusals();
        if !refusals.is_empty() {
            let _ = writeln!(out, "  Refusal Details ({}):", refusals.len());
            for (lbl, step, detail) in refusals {
                let _ = writeln!(out, "    [{lbl}] {} ({}): {detail}", step.variant_name(), step.code());
            }
        }
    }

    if !payload.version_pin_mismatches.is_empty() {
        write_section(
            &mut out,
            &format!(
                "Runtime Version Pin Mismatches ({} — REFUSED)",
                payload.version_pin_mismatches.len()
            ),
        );
        let mut vtbl = Table::new(&[
            ("Plugin", Align::Left),
            ("Location", Align::Left),
            ("Pinned", Align::Left),
            ("Target Build", Align::Left),
        ]);
        for m in &payload.version_pin_mismatches {
            vtbl.push_row([
                m.plugin.clone(),
                format!("{}:{}", m.file, m.line),
                m.pinned_version.clone(),
                m.target_version.clone(),
            ]);
        }
        out.push_str(&vtbl.render());
    }

    if let Some(cpp) = &payload.cpp_out {
        write_section(&mut out, "C++17 Guard Header");
        write_kv(&mut out, "Written", cpp);
    }

    if let Some(d) = &payload.diff {
        write_section(
            &mut out,
            &format!(
                "Address Library Diff ({} -> {})",
                d.old_module_name, d.new_module_name
            ),
        );
        write_kv(
            &mut out,
            "Counts",
            format!(
                "old={}, new={} | moved={}, added={}, removed={}, unchanged={}",
                d.old_count,
                d.new_count,
                d.moved_count,
                d.added_count,
                d.removed_count,
                d.unchanged_count
            ),
        );
        let mut dtbl = Table::new(&[
            ("ID", Align::Right),
            ("Status", Align::Left),
            ("Old RVA", Align::Right),
            ("New RVA", Align::Right),
            ("Delta", Align::Right),
            ("Symbol", Align::Left),
        ]);
        for e in d
            .moved
            .iter()
            .chain(d.added.iter())
            .chain(d.removed.iter())
        {
            dtbl.push_row([
                e.id.to_string(),
                format!("{:?}", e.status),
                fmt_opt_rva(e.old_rva),
                fmt_opt_rva(e.new_rva),
                e.delta
                    .map(fmt_signed_hex)
                    .unwrap_or_else(|| "-".to_string()),
                e.new_symbol
                    .clone()
                    .or_else(|| e.old_symbol.clone())
                    .unwrap_or_else(|| "-".to_string()),
            ]);
        }
        if !dtbl.is_empty() {
            out.push_str(&dtbl.render());
        }
    }

    Ok(CommandOutcome::with_code(out, exit_code))
}

fn format_addrlib_issue(issue: &AddrLibIssue) -> (&'static str, String) {
    match issue {
        AddrLibIssue::OutOfImage { id, rva } => {
            ("OutOfImage", format!("id:{id} -> {} outside image", fmt_rva(*rva)))
        }
        AddrLibIssue::MidFunction {
            id,
            rva,
            owning_func_rva,
            offset_in_func,
        } => (
            "MidFunction",
            format!(
                "id:{id} -> {} lands +0x{offset_in_func:x} inside function {}",
                fmt_rva(*rva),
                fmt_rva(*owning_func_rva)
            ),
        ),
        AddrLibIssue::DuplicateRva { rva, ids } => {
            let list: Vec<String> = ids.iter().map(ToString::to_string).collect();
            ("DuplicateRva", format!("{} aliased by IDs [{}]", fmt_rva(*rva), list.join(", ")))
        }
        AddrLibIssue::IcfAliased {
            ids,
            rvas,
            icf_group_id,
        } => {
            let id_list: Vec<String> = ids.iter().map(ToString::to_string).collect();
            let rva_list: Vec<String> = rvas.iter().map(|&r| fmt_rva(r)).collect();
            (
                "IcfAliased",
                format!(
                    "ICF#{icf_group_id}: IDs [{}] -> RVAs [{}]",
                    id_list.join(", "),
                    rva_list.join(", ")
                ),
            )
        }
        AddrLibIssue::NonCodeDataTarget { id, rva, section } => (
            "NonCodeDataTarget",
            format!("id:{id} -> {} in data section `{section}`", fmt_rva(*rva)),
        ),
        AddrLibIssue::InvalidSection {
            id,
            rva,
            section,
            reason,
        } => (
            "InvalidSection",
            format!(
                "id:{id} -> {} ({}): {reason}",
                fmt_rva(*rva),
                section.as_deref().unwrap_or("unmapped")
            ),
        ),
    }
}

// ============================================================================
// 15. scan-contracts
// ============================================================================

#[derive(Serialize)]
struct ScanContractsOutput {
    #[serde(flatten)]
    report: PluginScanReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    contracts_out: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hooks_out: Option<String>,
}

fn cmd_scan_contracts(
    args: &ScanContractsArgs,
    global: &GlobalOpts,
    guard: &MemoryGuard,
) -> Result<CommandOutcome, CommandError> {
    guard.check("before scanning plugin sources")?;
    let refs: Vec<&Path> = args.paths.iter().map(PathBuf::as_path).collect();
    let opts = ScanOptions {
        manifest_name: args.name.clone(),
        module_name: args.module_name.clone(),
        variant: args.variant,
        include_explicit_offsets: args.include_explicit_offsets,
    };

    let report = scan_plugin_sources(&refs, &opts)
        .map_err(|e| format!("failed to scan plugin sources: {e}"))?;

    let mut contracts_out_written = None;
    if let Some(path) = &args.contracts_out {
        let json = report
            .manifest
            .to_json_pretty()
            .map_err(|e| format!("failed to serialize contract manifest: {e}"))?;
        write_artifact_file(guard, path, &json)?;
        contracts_out_written = Some(path.display().to_string());
    }

    let mut hooks_out_written = None;
    if let Some(path) = &args.hooks_out {
        let json = to_pretty_json(&report.hook_portfolio)?;
        write_artifact_file(guard, path, &json)?;
        hooks_out_written = Some(path.display().to_string());
    }

    let payload = ScanContractsOutput {
        report,
        contracts_out: contracts_out_written,
        hooks_out: hooks_out_written,
    };

    if global.json {
        return Ok(CommandOutcome::ok(to_pretty_json(&payload)?));
    }

    let r = &payload.report;
    let mut out = String::new();
    write_section(&mut out, "Plain-English Summary");
    let _ = writeln!(out, "  {}", r.plain_english_summary);

    write_section(
        &mut out,
        &format!(
            "Plugin Contract Scan ({} file(s), {} plugin(s), {} unique ID(s))",
            r.files_scanned, r.plugin_count, r.unique_id_count
        ),
    );
    write_kv(&mut out, "Suite Name", &r.manifest.name);
    if let Some(m) = &r.manifest.module_name {
        write_kv(&mut out, "Target Module", m);
    }
    write_kv(
        &mut out,
        "Synthesized Contracts",
        format!(
            "{} function/data, {} RTTI class/vtable, {} hook portfolio entries",
            r.manifest.functions.len(),
            r.manifest.classes.len(),
            r.hook_portfolio.hooks.len()
        ),
    );
    if let Some(p) = &payload.contracts_out {
        write_kv(&mut out, "Manifest Written", p);
    }
    if let Some(p) = &payload.hooks_out {
        write_kv(&mut out, "Hooks Written", p);
    }

    if !r.plugins.is_empty() {
        write_section(&mut out, &format!("Scanned Plugins ({})", r.plugins.len()));
        let mut ptbl = Table::new(&[
            ("Plugin", Align::Left),
            ("Files", Align::Right),
            ("IDs", Align::Right),
            ("Funcs", Align::Right),
            ("Vtables", Align::Right),
            ("RTTI", Align::Right),
            ("Data", Align::Right),
            ("Hooks", Align::Right),
            ("Version Pin(s)", Align::Left),
        ]);
        for p in &r.plugins {
            ptbl.push_row([
                p.plugin.clone(),
                p.files_scanned.to_string(),
                p.unique_id_count.to_string(),
                p.function_count.to_string(),
                p.vtable_count.to_string(),
                p.rtti_count.to_string(),
                p.data_count.to_string(),
                p.hook_site_count.to_string(),
                if p.runtime_versions.is_empty() {
                    "-".to_string()
                } else {
                    p.runtime_versions.join(", ")
                },
            ]);
        }
        out.push_str(&ptbl.render());
    }

    if !r.manifest.classes.is_empty() {
        write_section(
            &mut out,
            &format!("RTTI / Vtable Contracts ({})", r.manifest.classes.len()),
        );
        let mut ctbl = Table::new(&[
            ("Class", Align::Left),
            ("Vtable ID", Align::Right),
            ("SubObj", Align::Right),
            ("MinSlots", Align::Right),
            ("Pinned Slots", Align::Left),
        ]);
        for c in &r.manifest.classes {
            let slots: Vec<String> = c
                .slot_checks
                .iter()
                .map(|s| format!("#{}(0x{:x}:{})", s.slot_index, s.slot_index, s.label))
                .collect();
            ctbl.push_row([
                c.class_name.clone(),
                c.vtable_id
                    .map(|id| id.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                format!("+0x{:x}", c.subobject_offset),
                c.min_slots.to_string(),
                if slots.is_empty() {
                    "-".to_string()
                } else {
                    slots.join(", ")
                },
            ]);
        }
        out.push_str(&ctbl.render());
    }

    if !r.manifest.functions.is_empty() {
        write_section(
            &mut out,
            &format!("Function & Data Contracts ({})", r.manifest.functions.len()),
        );
        let mut ftbl = Table::new(&[
            ("Label", Align::Left),
            ("ID / RVA", Align::Right),
            ("Kind", Align::Left),
            ("Hook Strategy", Align::Left),
            ("Vtable Slot", Align::Left),
        ]);
        for f in &r.manifest.functions {
            let target = match (f.id, f.rva) {
                (Some(id), _) => format!("id:{id}"),
                (None, Some(rva)) => fmt_rva(rva),
                (None, None) => "-".to_string(),
            };
            let vslot = match (&f.expected_vtable_class, f.expected_slot_index) {
                (Some(cls), Some(idx)) => format!("{cls}::slot_{idx} (0x{idx:x})"),
                _ => "-".to_string(),
            };
            ftbl.push_row([
                f.label.clone(),
                target,
                if f.require_function_entry {
                    "Function"
                } else {
                    "Data/RTTI"
                }
                .to_string(),
                f.require_hook_strategy
                    .map(|s| format!("{s:?}"))
                    .unwrap_or_else(|| "-".to_string()),
                vslot,
            ]);
        }
        out.push_str(&ftbl.render());
    }

    Ok(CommandOutcome::ok(out))
}

// ============================================================================
// 16. update-check
// ============================================================================

#[derive(Serialize)]
struct FunctionUpdateImpact {
    label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    old_rva: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reloc_new_rva: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    new_addrlib_rva: Option<u32>,
    status: String,
    safe: bool,
    #[serde(default)]
    code_changed: bool,
    detail: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    plugins: Vec<String>,
}

#[derive(Serialize)]
struct CodeChangedFunction {
    old_rva: u32,
    new_rva: u32,
    name: String,
    old_size_bytes: u32,
    new_size_bytes: u32,
    confidence: f64,
}

#[derive(Serialize)]
struct ClassUpdateImpact {
    class_name: String,
    subobject_offset: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    vtable_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    old_slot_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    new_slot_count: Option<usize>,
    shifted_slots: Vec<String>,
    removed_slots: Vec<usize>,
    inserted_slots: Vec<usize>,
    target_changed_slots: Vec<usize>,
    status: String,
    safe: bool,
    detail: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    plugins: Vec<String>,
}

#[derive(Serialize)]
struct PluginUpdateStatus {
    plugin: String,
    status: String,
    safe: bool,
    checked_contracts: usize,
    issues: Vec<String>,
}

#[derive(Serialize)]
struct UpdateCheckOutput {
    schema: &'static str,
    verdict: &'static str,
    passed: bool,
    plain_english_summary: String,
    old_binary: String,
    new_binary: String,
    reloc_summary: reloc::RelocSummary,
    #[serde(skip_serializing_if = "Option::is_none")]
    old_addrlib_validation: Option<AddrLibValidationReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    new_addrlib_validation: Option<AddrLibValidationReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    addrlib_diff: Option<AddrLibDiffReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    new_contracts: Option<ContractReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    version_pin_mismatches: Vec<VersionPinMismatch>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    function_impacts: Vec<FunctionUpdateImpact>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    code_changed_functions: Vec<CodeChangedFunction>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    class_impacts: Vec<ClassUpdateImpact>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    plugin_impacts: Vec<PluginUpdateStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hook_portfolio: Option<HookPortfolioReport>,
    changed_vtable_diffs: Vec<VtableDiff>,
    breaking_reasons: Vec<String>,
}

fn cmd_update_check(
    args: &UpdateCheckArgs,
    global: &GlobalOpts,
    guard: &MemoryGuard,
) -> Result<CommandOutcome, CommandError> {
    let old_name = args
        .old_pe
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("old.exe")
        .to_string();
    let new_name = args
        .new_pe
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("new.exe")
        .to_string();

    let profile = guard.select_profile();
    eprintln!(
        "{}",
        format_guard_progress_line("update-check", guard)
    );

    // Load/scan plugin contracts first (lightweight source/JSON only) so we can resolve
    // old contract RVAs and hook specs before dropping the old PE + CallGraph.
    let (manifest_opt, scan_report) = load_and_merge_contracts(
        args.contracts.as_deref(),
        &args.scan,
        args.variant,
        Some(&new_name),
    )?;

    let old_addrlib_path = args.old_addrlib.as_ref().or(global.addrlib.as_ref());
    let mut old_global = global.clone();
    old_global.addrlib = old_addrlib_path.cloned();
    old_global.symbols.extend(args.old_symbols.iter().cloned());

    let t_old = std::time::Instant::now();
    eprintln!("[update-check] loading old PE: {}...", args.old_pe.display());
    let old_ctx = AnalysisContext::load_with_profile(
        &args.old_pe,
        &old_global,
        false,
        guard,
        Some(profile),
    )?;
    eprintln!(
        "[update-check] old PE ready ({} funcs, {} RTTI classes) in {:.2}s",
        old_ctx.graph.functions.len(),
        old_ctx.rtti.classes.len(),
        t_old.elapsed().as_secs_f64()
    );

    // 1. Old-side Address Library validation & compact diff snapshot.
    let old_addrlib_validation = old_ctx
        .addrlib
        .as_ref()
        .map(|lib| validate_addrlib(&old_ctx.pe, &old_ctx.graph, &old_ctx.rtti, lib));
    let old_addrlib_snap = old_ctx
        .addrlib
        .as_ref()
        .map(|lib| OldAddrLibSnapshot::capture(&old_ctx.pe, lib));

    // Resolve old contract RVAs and ICF flags before dropping old_ctx.
    let mut contract_old_rvas: Vec<Option<u32>> = Vec::new();
    let mut contract_old_is_icf: Vec<bool> = Vec::new();
    if let Some(manifest) = &manifest_opt {
        contract_old_rvas.reserve(manifest.functions.len());
        contract_old_is_icf.reserve(manifest.functions.len());
        for fc in &manifest.functions {
            let old_rva = fc
                .id
                .and_then(|id| old_ctx.addrlib.as_ref().and_then(|lib| lib.rva_for_id(id)))
                .or(fc.rva);
            let is_icf = old_rva
                .and_then(|r| old_ctx.graph.func_containing(r))
                .is_some_and(|f| f.icf_group_id.is_some());
            contract_old_rvas.push(old_rva);
            contract_old_is_icf.push(is_icf);
        }
    }

    // Build unified hook portfolio from explicit `--hooks` plus any hook-annotated contracts.
    let mut hook_specs: Vec<HookSpec> = match &args.hooks {
        Some(path) => load_hook_specs(path, &old_ctx)?,
        None => Vec::new(),
    };
    let mut seen_hook_rvas: BTreeSet<u32> = hook_specs.iter().map(|h| h.old_rva).collect();
    if let Some(manifest) = &manifest_opt {
        for (fc, &old_rva) in manifest.functions.iter().zip(contract_old_rvas.iter()) {
            if fc.require_hook_strategy.is_none() && fc.expected_slot_index.is_none() {
                continue;
            }
            if let Some(rva) = old_rva {
                if seen_hook_rvas.insert(rva) {
                    hook_specs.push(HookSpec {
                        name: fc.label.clone(),
                        old_rva: rva,
                        strategy: fc.require_hook_strategy,
                        expected_vtable_class: fc.expected_vtable_class.clone(),
                        expected_slot_index: fc.expected_slot_index,
                    });
                }
            }
        }
    }

    let old_symbol_hints = collect_overlay_hints(&old_ctx.symbols);
    let new_global = GlobalOpts {
        symbols: args.new_symbols.clone(),
        map: global.map.clone(),
        cache: None,
        addrlib: args.new_addrlib.clone(),
        max_ram: global.max_ram,
        max_disk: global.max_disk,
        low_ram: global.low_ram,
        threads: global.threads,
        include_unreferenced: global.include_unreferenced,
        json: global.json,
        out: None,
    };

    // Always stage compact old-PE relocation features and release old_pe + old_graph before
    // opening new_pe from disk (parallel feature extraction, lower peak RAM in all modes).
    let pre_hooks = if hook_specs.is_empty() {
        Vec::new()
    } else {
        precompute_old_hooks(&old_ctx.pe, &old_ctx.graph, &old_ctx.rtti, &hook_specs)
    };
    let t_prep = std::time::Instant::now();
    let old_prepared = PreparedRelocBinary::extract_checked(
        &old_ctx.pe,
        &old_ctx.graph,
        old_ctx.rtti,
        profile.decode_batch_size(),
        Some(guard),
    )?;
    drop(old_ctx.pe);
    drop(old_ctx.graph);
    drop(old_ctx.symbols);
    drop(old_ctx.addrlib);
    eprintln!(
        "[update-check] staged old PE snapshot ({} funcs) in {:.2}s; released old PE before loading new PE",
        old_prepared.function_count(),
        t_prep.elapsed().as_secs_f64()
    );
    guard.check("after staging old PE for update-check")?;

    let t_new = std::time::Instant::now();
    eprintln!("[update-check] loading new PE: {}...", args.new_pe.display());
    let new_ctx = AnalysisContext::load_with_profile(
        &args.new_pe,
        &new_global,
        false,
        guard,
        Some(profile),
    )?;
    eprintln!(
        "[update-check] new PE ready ({} funcs, {} RTTI classes) in {:.2}s",
        new_ctx.graph.functions.len(),
        new_ctx.rtti.classes.len(),
        t_new.elapsed().as_secs_f64()
    );

    let new_prepared = PreparedRelocBinary::extract_checked(
        &new_ctx.pe,
        &new_ctx.graph,
        new_ctx.rtti.clone(),
        profile.decode_batch_size(),
        Some(guard),
    )?;
    let reloc_opts = RelocOptions {
        use_export_names: args.use_exports,
        old_symbol_hints,
        new_symbol_hints: collect_overlay_hints(&new_ctx.symbols),
        progress: true,
        low_ram: profile == MemoryProfile::LowRam,
        ..RelocOptions::default()
    };
    let reloc_report = relocate_prepared(&old_prepared, &new_prepared, &reloc_opts);
    drop(new_prepared);
    guard.check("after relocation in update-check")?;

    let hook_portfolio = if !hook_specs.is_empty() {
        Some(relocate_hooks_with_precomputed_old(
            old_prepared.rtti(),
            &pre_hooks,
            &new_ctx.pe,
            &new_ctx.graph,
            &new_ctx.rtti,
            &reloc_report,
            &hook_specs,
        ))
    } else {
        None
    };

    // New-side Address Library validation, diff, version pins, and contracts.
    let new_addrlib_validation = new_ctx
        .addrlib
        .as_ref()
        .map(|lib| validate_addrlib(&new_ctx.pe, &new_ctx.graph, &new_ctx.rtti, lib));
    let addrlib_diff = match (old_addrlib_snap.as_ref(), new_ctx.addrlib.as_ref()) {
        (Some(osnap), Some(nlib)) => Some(diff_addrlibs_from_snapshot(osnap, &new_ctx.pe, nlib)),
        _ => None,
    };
    let version_pin_mismatches = new_ctx
        .addrlib
        .as_ref()
        .map(|nlib| check_version_pins_against(scan_report.as_ref(), nlib.game_version))
        .unwrap_or_default();
    let new_contracts = match (manifest_opt.as_ref(), new_ctx.addrlib.as_ref()) {
        (Some(manifest), Some(nlib)) => Some(verify_contracts(
            &new_ctx.pe,
            &new_ctx.graph,
            &new_ctx.rtti,
            nlib,
            manifest,
        )),
        _ => None,
    };

    // Fast lookup maps for impact classification.
    let reloc_by_old: BTreeMap<u32, &reloc::FunctionMatch> = reloc_report
        .matches
        .iter()
        .map(|m| (m.old_rva, m))
        .collect();
    let hook_by_old_rva: BTreeMap<u32, &reloc::HookRelocEntry> = hook_portfolio
        .as_ref()
        .map(|hp| hp.entries.iter().map(|e| (e.old_rva, e)).collect())
        .unwrap_or_default();

    // Plugin provenance lookup (from `--scan`, if used).
    let mut plugins_by_id: BTreeMap<u64, BTreeSet<String>> = BTreeMap::new();
    let mut plugins_by_label: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut plugins_by_class: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    if let Some(sr) = &scan_report {
        for r in &sr.references {
            if let Some(id) = r.id {
                plugins_by_id
                    .entry(id)
                    .or_default()
                    .insert(r.plugin.clone());
            }
            plugins_by_label
                .entry(r.label.clone())
                .or_default()
                .insert(r.plugin.clone());
            if let Some(cls) = &r.rtti_class {
                plugins_by_class
                    .entry(cls.clone())
                    .or_default()
                    .insert(r.plugin.clone());
            }
        }
    }

    // 6. Compute per-contract impact matrix (functions + classes).
    let mut function_impacts = Vec::new();
    let mut class_impacts = Vec::new();
    let mut breaking_reasons: Vec<String> = Vec::new();
    let mut unverified_reasons: Vec<String> = Vec::new();

    if let Some(manifest) = &manifest_opt {
        for (idx, fc) in manifest.functions.iter().enumerate() {
            let old_rva = contract_old_rvas.get(idx).copied().flatten();
            let old_is_icf = contract_old_is_icf.get(idx).copied().unwrap_or(false);
            let new_addrlib_rva = fc
                .id
                .and_then(|id| new_ctx.addrlib.as_ref().and_then(|lib| lib.rva_for_id(id)));
            let reloc_m = old_rva.and_then(|r| reloc_by_old.get(&r).copied());
            let reloc_new_rva = reloc_m.and_then(|m| m.new_rva);
            let new_cr = new_contracts
                .as_ref()
                .and_then(|cr| cr.function_result(&fc.label));
            let hook_e = old_rva.and_then(|r| hook_by_old_rva.get(&r).copied());

            let plugins: Vec<String> = fc
                .id
                .and_then(|id| plugins_by_id.get(&id))
                .or_else(|| plugins_by_label.get(&fc.label))
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default();

            let (status, safe, detail) = classify_function_impact(
                fc,
                old_rva,
                old_is_icf,
                new_addrlib_rva,
                reloc_m,
                new_cr,
                hook_e,
                &new_ctx,
            );
            if !safe {
                let msg = format!("fn `{}`: {} ({})", fc.label, status, detail);
                if status == "Unverified" || status == "Unresolved" {
                    unverified_reasons.push(msg);
                } else {
                    breaking_reasons.push(msg);
                }
            }
            function_impacts.push(FunctionUpdateImpact {
                label: fc.label.clone(),
                id: fc.id,
                old_rva,
                reloc_new_rva,
                new_addrlib_rva,
                status,
                safe,
                code_changed: reloc_m.is_some_and(|m| m.code_changed),
                detail,
                plugins,
            });
        }

        for cc in &manifest.classes {
            let new_cr = new_contracts
                .as_ref()
                .and_then(|cr| cr.class_result(&cc.class_name, cc.subobject_offset));
            let vd = reloc_report.vtable_diff(&cc.class_name, cc.subobject_offset);

            let mut shifted_slots = Vec::new();
            let mut removed_slots = Vec::new();
            let mut inserted_slots = Vec::new();
            let mut target_changed_slots = Vec::new();
            if let Some(vdiff) = vd {
                for sl in &vdiff.slots {
                    match sl.status {
                        VtableSlotStatus::SlotShifted {
                            old_index,
                            new_index,
                        } => shifted_slots.push(format!("#{old_index}->#{new_index}")),
                        VtableSlotStatus::Removed => {
                            if let Some(oi) = sl.old_index {
                                removed_slots.push(oi);
                            }
                        }
                        VtableSlotStatus::Inserted => {
                            if let Some(ni) = sl.new_index {
                                inserted_slots.push(ni);
                            }
                        }
                        VtableSlotStatus::TargetChanged => {
                            if let Some(oi) = sl.old_index.or(sl.new_index) {
                                target_changed_slots.push(oi);
                            }
                        }
                        VtableSlotStatus::Unchanged => {}
                    }
                }
            }

            let plugins: Vec<String> = cc
                .vtable_id
                .and_then(|id| plugins_by_id.get(&id))
                .or_else(|| plugins_by_class.get(&cc.class_name))
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default();

            let (status, safe, detail) = if let Some(cr) = new_cr {
                if !cr.passed {
                    let ref_str = cr
                        .first_refusal
                        .map(|r| format!("{} ({})", r.variant_name(), r.code()))
                        .unwrap_or_else(|| "Refused".to_string());
                    let msg = cr
                        .checks
                        .iter()
                        .find(|c| !c.passed)
                        .map(|c| c.detail.clone())
                        .unwrap_or_else(|| ref_str.clone());
                    ("ContractRefused".to_string(), false, format!("{ref_str}: {msg}"))
                } else if vd.is_some_and(|v| v.subobject_offset != v.new_subobject_offset) {
                    let vdiff = vd.unwrap();
                    (
                        "SubobjectOffsetShifted".to_string(),
                        false,
                        format!(
                            "subobject offset shifted +0x{:x} -> +0x{:x}",
                            vdiff.subobject_offset, vdiff.new_subobject_offset
                        ),
                    )
                } else if !shifted_slots.is_empty() || !removed_slots.is_empty() {
                    (
                        "VtableSlotShifted".to_string(),
                        false,
                        format!(
                            "vtable slots shifted/removed: shifted=[{}], removed={removed_slots:?}",
                            shifted_slots.join(", ")
                        ),
                    )
                } else if vd.is_some_and(|v| cc.min_slots > 0 && v.new_slot_count < cc.min_slots) {
                    let vdiff = vd.unwrap();
                    (
                        "VtableShrunk".to_string(),
                        false,
                        format!(
                            "new vtable has {} slot(s), fewer than required {}",
                            vdiff.new_slot_count,
                            cc.min_slots
                        ),
                    )
                } else if !inserted_slots.is_empty() {
                    (
                        "Safe".to_string(),
                        true,
                        format!(
                            "contracts passed; {} slot(s) appended at tail",
                            inserted_slots.len()
                        ),
                    )
                } else {
                    ("Safe".to_string(), true, "vtable layout & contracts intact".to_string())
                }
            } else if let Some(vdiff) = vd {
                if vdiff.subobject_offset != vdiff.new_subobject_offset {
                    (
                        "SubobjectOffsetShifted".to_string(),
                        false,
                        format!(
                            "subobject offset shifted +0x{:x} -> +0x{:x}",
                            vdiff.subobject_offset, vdiff.new_subobject_offset
                        ),
                    )
                } else if !shifted_slots.is_empty() || !removed_slots.is_empty() {
                    (
                        "VtableSlotShifted".to_string(),
                        false,
                        format!(
                            "slots changed ({} -> {} slots): shifted=[{}], removed={removed_slots:?}",
                            vdiff.old_slot_count,
                            vdiff.new_slot_count,
                            shifted_slots.join(", ")
                        ),
                    )
                } else if cc.min_slots > 0 && vdiff.new_slot_count < cc.min_slots {
                    (
                        "VtableShrunk".to_string(),
                        false,
                        format!(
                            "new vtable has {} slot(s), fewer than required {}",
                            vdiff.new_slot_count,
                            cc.min_slots
                        ),
                    )
                } else if !target_changed_slots.is_empty() {
                    (
                        "Safe".to_string(),
                        true,
                        format!(
                            "slot indices intact ({} -> {} slots); {} slot target(s) updated",
                            vdiff.old_slot_count,
                            vdiff.new_slot_count,
                            target_changed_slots.len()
                        ),
                    )
                } else if !inserted_slots.is_empty() {
                    (
                        "Safe".to_string(),
                        true,
                        format!(
                            "existing slot indices intact; {} slot(s) appended ({} -> {})",
                            inserted_slots.len(),
                            vdiff.old_slot_count,
                            vdiff.new_slot_count
                        ),
                    )
                } else {
                    (
                        "Safe".to_string(),
                        true,
                        format!("vtable unchanged ({} slots)", vdiff.new_slot_count),
                    )
                }
            } else if let Some(new_cls) = new_ctx.rtti.class_by_name(&cc.class_name) {
                let matching_vt = new_cls
                    .vtables
                    .iter()
                    .find(|v| v.subobject_offset == cc.subobject_offset);
                if let Some(vt) = matching_vt {
                    if cc.min_slots > 0 && vt.slots.len() < cc.min_slots {
                        (
                            "VtableShrunk".to_string(),
                            false,
                            format!(
                                "new vtable has {} slot(s), fewer than required {}",
                                vt.slots.len(),
                                cc.min_slots
                            ),
                        )
                    } else if cc.vtable_id.is_some() && new_ctx.addrlib.is_none() {
                        (
                            "Unverified".to_string(),
                            false,
                            "RTTI vtable present, but vtable ID requires --new-addrlib to verify"
                                .to_string(),
                        )
                    } else {
                        ("Safe".to_string(), true, "RTTI class and vtable present".to_string())
                    }
                } else {
                    (
                        "VtableMissing".to_string(),
                        false,
                        format!(
                            "RTTI class `{}` has no vtable at +0x{:x} in new binary",
                            cc.class_name, cc.subobject_offset
                        ),
                    )
                }
            } else {
                (
                    "RttiClassMissing".to_string(),
                    false,
                    format!("RTTI class `{}` not found in new binary", cc.class_name),
                )
            };

            if !safe {
                let msg = format!(
                    "class `{}[+0x{:x}]`: {} ({})",
                    cc.class_name, cc.subobject_offset, status, detail
                );
                if status == "Unverified" {
                    unverified_reasons.push(msg);
                } else {
                    breaking_reasons.push(msg);
                }
            }
            class_impacts.push(ClassUpdateImpact {
                class_name: cc.class_name.clone(),
                subobject_offset: cc.subobject_offset,
                vtable_id: cc.vtable_id,
                old_slot_count: vd.map(|v| v.old_slot_count),
                new_slot_count: vd.map(|v| v.new_slot_count),
                shifted_slots,
                removed_slots,
                inserted_slots,
                target_changed_slots,
                status,
                safe,
                detail,
                plugins,
            });
        }
    }

    // 7. Add explicit hook-portfolio failures (for hooks supplied via `--hooks` not already covered).
    let covered_hook_names: BTreeSet<String> =
        function_impacts.iter().map(|f| f.label.clone()).collect();
    if let Some(hp) = &hook_portfolio {
        for e in &hp.entries {
            if !matches!(e.verdict, HookRelocVerdict::Safe)
                && !covered_hook_names.contains(&e.name)
            {
                breaking_reasons.push(format!(
                    "hook `{}`: {}",
                    e.name,
                    format_hook_verdict_short(&e.verdict)
                ));
            }
        }
    }

    // 8. Version-pin mismatches and new Address Library validation errors.
    for vm in &version_pin_mismatches {
        breaking_reasons.push(format!(
            "plugin `{}` ({}:{}): runtime pin {} != target {}",
            vm.plugin, vm.file, vm.line, vm.pinned_version, vm.target_version
        ));
    }
    if let Some(nv) = &new_addrlib_validation {
        if !nv.is_valid() {
            breaking_reasons.push(format!(
                "new Address Library `{}` has {} validation error(s)",
                nv.module_name, nv.error_count
            ));
        }
    }

    // 9. Per-plugin impact rollup (when `--scan` was used).
    let mut plugin_impacts = Vec::new();
    if let Some(sr) = &scan_report {
        for p in &sr.plugins {
            let mut breaking_issues = Vec::new();
            let mut unverified_issues = Vec::new();
            let mut checked = 0usize;
            for vm in version_pin_mismatches.iter().filter(|m| m.plugin == p.plugin) {
                breaking_issues.push(format!(
                    "version pin {} != {} ({}:{})",
                    vm.pinned_version, vm.target_version, vm.file, vm.line
                ));
            }
            for fi in function_impacts
                .iter()
                .filter(|f| f.plugins.iter().any(|n| n == &p.plugin))
            {
                checked += 1;
                if !fi.safe {
                    let item = format!("fn {}: {} ({})", fi.label, fi.status, fi.detail);
                    if fi.status == "Unverified" || fi.status == "Unresolved" {
                        unverified_issues.push(item);
                    } else {
                        breaking_issues.push(item);
                    }
                }
            }
            for ci in class_impacts
                .iter()
                .filter(|c| c.plugins.iter().any(|n| n == &p.plugin))
            {
                checked += 1;
                if !ci.safe {
                    let item = format!(
                        "class {}[+0x{:x}]: {} ({})",
                        ci.class_name, ci.subobject_offset, ci.status, ci.detail
                    );
                    if ci.status == "Unverified" {
                        unverified_issues.push(item);
                    } else {
                        breaking_issues.push(item);
                    }
                }
            }
            let (status, safe, mut issues) = if !breaking_issues.is_empty() {
                breaking_issues.extend(unverified_issues);
                ("ACTION_REQUIRED".to_string(), false, breaking_issues)
            } else if checked == 0 {
                unverified_reasons.push(format!(
                    "plugin `{}`: 0 contracts found to verify",
                    p.plugin
                ));
                (
                    "INCONCLUSIVE".to_string(),
                    false,
                    vec!["0 contracts checked for this plugin".to_string()],
                )
            } else if !unverified_issues.is_empty() {
                ("INCONCLUSIVE".to_string(), false, unverified_issues)
            } else {
                ("SAFE".to_string(), true, Vec::new())
            };
            issues.shrink_to_fit();
            plugin_impacts.push(PluginUpdateStatus {
                plugin: p.plugin.clone(),
                status,
                safe,
                checked_contracts: checked,
                issues,
            });
        }
    }

    // 10. Clean 3-state verdict: SAFE / INCONCLUSIVE / ACTION_REQUIRED.
    let hook_count = hook_portfolio.as_ref().map(|h| h.summary.total).unwrap_or(0);
    let checked_contracts = function_impacts.len() + class_impacts.len() + hook_count;
    let scoped = manifest_opt.is_some() || args.hooks.is_some();

    if !scoped {
        if reloc_report.summary.inlined_count > 0 {
            breaking_reasons.push(format!(
                "{} function(s) were inlined into callers on the new build",
                reloc_report.summary.inlined_count
            ));
        }
        if reloc_report.summary.vtable_shifted_slot_count > 0
            || reloc_report.summary.vtable_removed_slot_count > 0
        {
            breaking_reasons.push(format!(
                "{} vtable slot(s) shifted and {} removed across {} vtable(s)",
                reloc_report.summary.vtable_shifted_slot_count,
                reloc_report.summary.vtable_removed_slot_count,
                reloc_report.summary.vtable_diff_count
            ));
        }
        if reloc_report.summary.old_function_count == 0 {
            unverified_reasons.push(
                "0 functions discovered in old binary; cannot certify update safe".to_string(),
            );
        }
        let unm_or_ambig = reloc_report
            .summary
            .unmatched_old_count
            .saturating_add(reloc_report.summary.ambiguous_count);
        if unm_or_ambig > 0 {
            unverified_reasons.push(format!(
                "{unm_or_ambig} old function(s) remain unmatched ({}) or ambiguous ({}); cannot certify whole-binary update safe",
                reloc_report.summary.unmatched_old_count,
                reloc_report.summary.ambiguous_count
            ));
        }
        if reloc_report.summary.code_changed_count > 0 {
            unverified_reasons.push(format!(
                "{} matched function(s) have modified code or referenced features; cannot certify whole-binary update safe",
                reloc_report.summary.code_changed_count
            ));
        }
    } else if checked_contracts == 0 {
        unverified_reasons.push(
            "0 plugin contracts or hooks were found to check; cannot certify update safe"
                .to_string(),
        );
    }

    let code_changed_functions: Vec<CodeChangedFunction> = reloc_report
        .code_changed_matches()
        .into_iter()
        .take(100)
        .filter_map(|m| {
            let new_rva = m.new_rva?;
            let name = reloc_opts
                .old_symbol_hints
                .get(&m.old_rva)
                .cloned()
                .unwrap_or_else(|| format!("sub_{:x}", m.old_rva));
            Some(CodeChangedFunction {
                old_rva: m.old_rva,
                new_rva,
                name,
                old_size_bytes: m.old_size_bytes,
                new_size_bytes: m.new_size_bytes.unwrap_or(0),
                confidence: m.confidence,
            })
        })
        .collect();

    let changed_vtable_diffs: Vec<VtableDiff> = reloc_report
        .vtable_diffs
        .iter()
        .filter(|vd| vd.has_changes())
        .cloned()
        .collect();

    let (verdict, passed, exit_code) = if !breaking_reasons.is_empty() {
        ("ACTION_REQUIRED", false, 2)
    } else if !unverified_reasons.is_empty() {
        breaking_reasons = unverified_reasons;
        ("INCONCLUSIVE", false, 2)
    } else {
        ("SAFE", true, 0)
    };

    let plain_english_summary = build_update_plain_english(
        verdict,
        &old_name,
        &new_name,
        &reloc_report.summary,
        &function_impacts,
        &class_impacts,
        &plugin_impacts,
        hook_portfolio.as_ref(),
        &breaking_reasons,
    );

    let payload = UpdateCheckOutput {
        schema: "callscope.update_check.v1",
        verdict,
        passed,
        plain_english_summary,
        old_binary: old_name,
        new_binary: new_name,
        reloc_summary: reloc_report.summary,
        old_addrlib_validation,
        new_addrlib_validation,
        addrlib_diff,
        new_contracts,
        version_pin_mismatches,
        function_impacts,
        code_changed_functions,
        class_impacts,
        plugin_impacts,
        hook_portfolio,
        changed_vtable_diffs,
        breaking_reasons,
    };

    if global.json {
        return Ok(CommandOutcome::with_code(
            to_pretty_json(&payload)?,
            exit_code,
        ));
    }

    let mut out = String::new();
    let banner = match payload.verdict {
        "SAFE" => "SAFE TO SHIP",
        "INCONCLUSIVE" => "INCONCLUSIVE",
        _ => "ACTION REQUIRED",
    };
    write_section(
        &mut out,
        &format!(
            "Update Check Verdict: {} ({} -> {})",
            banner, payload.old_binary, payload.new_binary
        ),
    );
    let _ = writeln!(out, "  {}", payload.plain_english_summary);

    if !payload.plugin_impacts.is_empty() {
        write_section(
            &mut out,
            &format!("Plugin Impact Summary ({})", payload.plugin_impacts.len()),
        );
        let mut ptbl = Table::new(&[
            ("Plugin", Align::Left),
            ("Status", Align::Left),
            ("Checked", Align::Right),
            ("Findings", Align::Left),
        ]);
        for p in &payload.plugin_impacts {
            ptbl.push_row([
                p.plugin.clone(),
                p.status.clone(),
                p.checked_contracts.to_string(),
                if p.issues.is_empty() {
                    "all checks passed".to_string()
                } else {
                    p.issues.join("; ")
                },
            ]);
        }
        out.push_str(&ptbl.render());
    }

    if !payload.breaking_reasons.is_empty() {
        write_section(
            &mut out,
            &format!("Action Items ({})", payload.breaking_reasons.len()),
        );
        for reason in &payload.breaking_reasons {
            let _ = writeln!(out, "  - {reason}");
        }
    }

    if !payload.function_impacts.is_empty() {
        write_section(
            &mut out,
            &format!("Tracked Function & Data Contracts ({})", payload.function_impacts.len()),
        );
        let mut ftbl = Table::new(&[
            ("Contract", Align::Left),
            ("ID", Align::Right),
            ("Old RVA", Align::Right),
            ("New (Reloc)", Align::Right),
            ("New (AddrLib)", Align::Right),
            ("Status", Align::Left),
            ("Detail", Align::Left),
        ]);
        for f in &payload.function_impacts {
            ftbl.push_row([
                f.label.clone(),
                f.id.map(|i| i.to_string()).unwrap_or_else(|| "-".to_string()),
                fmt_opt_rva(f.old_rva),
                fmt_opt_rva(f.reloc_new_rva),
                fmt_opt_rva(f.new_addrlib_rva),
                f.status.clone(),
                f.detail.clone(),
            ]);
        }
        out.push_str(&ftbl.render());
    }

    if !payload.code_changed_functions.is_empty() {
        write_section(
            &mut out,
            &format!(
                "Modified Matched Functions ({} of {})",
                payload.code_changed_functions.len(),
                payload.reloc_summary.code_changed_count
            ),
        );
        let mut mtbl = Table::new(&[
            ("Old RVA", Align::Right),
            ("Name", Align::Left),
            ("New RVA", Align::Right),
            ("Size", Align::Right),
            ("Conf", Align::Right),
        ]);
        for cf in &payload.code_changed_functions {
            mtbl.push_row([
                fmt_rva(cf.old_rva),
                cf.name.clone(),
                fmt_rva(cf.new_rva),
                format!("{}->{}", cf.old_size_bytes, cf.new_size_bytes),
                format!("{:.2}", cf.confidence),
            ]);
        }
        out.push_str(&mtbl.render());
    }

    if !payload.class_impacts.is_empty() {
        write_section(
            &mut out,
            &format!("Tracked RTTI / Vtable Contracts ({})", payload.class_impacts.len()),
        );
        let mut ctbl = Table::new(&[
            ("Class", Align::Left),
            ("SubObj", Align::Right),
            ("Slots", Align::Right),
            ("Status", Align::Left),
            ("Detail", Align::Left),
        ]);
        for c in &payload.class_impacts {
            let slots_str = match (c.old_slot_count, c.new_slot_count) {
                (Some(o), Some(n)) => format!("{o}->{n}"),
                (None, Some(n)) => format!("?->{n}"),
                (Some(o), None) => format!("{o}->?"),
                (None, None) => "-".to_string(),
            };
            ctbl.push_row([
                c.class_name.clone(),
                format!("+0x{:x}", c.subobject_offset),
                slots_str,
                c.status.clone(),
                c.detail.clone(),
            ]);
        }
        out.push_str(&ctbl.render());
    }

    if let Some(hp) = &payload.hook_portfolio {
        let hs = &hp.summary;
        write_section(
            &mut out,
            &format!(
                "Hook Portfolio Re-Audit ({} hooks: safe={}, prolog_chg={}, vtbl_shift={}, inlined={}, ambig={}, unm={}, unsafe={})",
                hs.total,
                hs.safe_count,
                hs.prologue_changed_count,
                hs.vtable_slot_shifted_count,
                hs.inlined_count,
                hs.ambiguous_count,
                hs.unmatched_count,
                hs.unsafe_count
            ),
        );
        let mut htbl = Table::new(&[
            ("Hook", Align::Left),
            ("Old RVA", Align::Right),
            ("New RVA", Align::Right),
            ("Verdict", Align::Left),
            ("Detail", Align::Left),
        ]);
        for e in &hp.entries {
            htbl.push_row([
                e.name.clone(),
                fmt_rva(e.old_rva),
                fmt_opt_rva(e.new_rva),
                format_hook_verdict_short(&e.verdict),
                e.reasons.first().cloned().unwrap_or_else(|| "-".to_string()),
            ]);
        }
        out.push_str(&htbl.render());
    }

    if !payload.changed_vtable_diffs.is_empty() {
        write_section(
            &mut out,
            &format!(
                "Changed RTTI Vtables Across Build ({})",
                payload.changed_vtable_diffs.len()
            ),
        );
        for vd in &payload.changed_vtable_diffs {
            render_vtable_diff(&mut out, vd);
        }
    }

    Ok(CommandOutcome::with_code(out, exit_code))
}

#[allow(clippy::too_many_arguments)]
fn classify_function_impact(
    fc: &addrlib::FunctionContract,
    old_rva: Option<u32>,
    old_is_icf: bool,
    new_addrlib_rva: Option<u32>,
    reloc_m: Option<&reloc::FunctionMatch>,
    new_cr: Option<&addrlib::FunctionContractResult>,
    hook_e: Option<&reloc::HookRelocEntry>,
    new_ctx: &AnalysisContext,
) -> (String, bool, String) {
    // 1. Fail-closed contract verification on the new build takes highest priority.
    if let Some(cr) = new_cr {
        if !cr.passed {
            let step = cr
                .first_refusal
                .map(|r| format!("{} ({})", r.variant_name(), r.code()))
                .unwrap_or_else(|| "Refused".to_string());
            let msg = cr
                .checks
                .iter()
                .find(|c| !c.passed)
                .map(|c| c.detail.clone())
                .unwrap_or_else(|| step.clone());
            return ("ContractRefused".to_string(), false, format!("{step}: {msg}"));
        }
    }

    // 2. Hook re-audit verdict (catches PrologueChanged, VtableSlotShifted, Inlined, Unsafe).
    if let Some(he) = hook_e {
        match &he.verdict {
            HookRelocVerdict::Safe => {}
            HookRelocVerdict::PrologueChanged => {
                let reason = he
                    .reasons
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "inline detour prologue changed".to_string());
                return ("PrologueChanged".to_string(), false, reason);
            }
            HookRelocVerdict::VtableSlotShifted {
                class_name,
                old_slot,
                new_slot,
            } => {
                return (
                    "VtableSlotShifted".to_string(),
                    false,
                    format!("{class_name} slot shifted #{old_slot} -> #{new_slot}"),
                );
            }
            HookRelocVerdict::InlinedIntoCallers { callers_in_new } => {
                let cs: Vec<String> = callers_in_new
                    .iter()
                    .map(|&r| format!("{}({})", new_ctx.label(r), fmt_rva(r)))
                    .collect();
                return (
                    "Inlined".to_string(),
                    false,
                    format!("inlined into [{}]", cs.join(", ")),
                );
            }
            HookRelocVerdict::Ambiguous { candidates } => {
                return (
                    "Ambiguous".to_string(),
                    false,
                    format!("ambiguous across {} candidate(s)", candidates.len()),
                );
            }
            HookRelocVerdict::Unmatched => {
                return (
                    "Unmatched".to_string(),
                    false,
                    "no confident match in new binary".to_string(),
                );
            }
            HookRelocVerdict::UnsafeOnNewBuild { reason } => {
                return ("HookUnsafe".to_string(), false, reason.clone());
            }
        }
    }

    // 3. Structural relocation status & cross-check with new Address Library.
    if let Some(m) = reloc_m {
        match &m.status {
            RelocStatus::InlinedIntoCallers { callers_in_new } => {
                let cs: Vec<String> = callers_in_new
                    .iter()
                    .map(|&r| format!("{}({})", new_ctx.label(r), fmt_rva(r)))
                    .collect();
                return (
                    "Inlined".to_string(),
                    false,
                    format!("inlined into [{}]", cs.join(", ")),
                );
            }
            RelocStatus::Matched { wave, .. } => {
                if let (Some(al_rva), Some(rel_rva)) = (new_addrlib_rva, m.new_rva) {
                    if fc.require_function_entry
                        && al_rva != rel_rva
                        && m.confidence >= 0.85
                        && !old_is_icf
                    {
                        return (
                            "AddrlibRelocMismatch".to_string(),
                            false,
                            format!(
                                "new addrlib maps to {}, but reloc ({wave:?}, conf {:.2}) matched {}",
                                fmt_rva(al_rva),
                                m.confidence,
                                fmt_rva(rel_rva)
                            ),
                        );
                    }
                    return (
                        "Safe".to_string(),
                        true,
                        format!("verified by new addrlib + reloc ({wave:?}, conf {:.2})", m.confidence),
                    );
                }
                return (
                    "Safe".to_string(),
                    true,
                    format!("relocated cleanly ({wave:?}, conf {:.2})", m.confidence),
                );
            }
            RelocStatus::Ambiguous { candidates } => {
                if new_cr.is_some_and(|c| c.passed) {
                    return (
                        "Safe".to_string(),
                        true,
                        "verified by new addrlib (structural reloc saw ICF/ambiguous twins)"
                            .to_string(),
                    );
                }
                return (
                    "Ambiguous".to_string(),
                    false,
                    format!("ambiguous across {} candidate(s)", candidates.len()),
                );
            }
            RelocStatus::Unmatched => {
                if new_cr.is_some_and(|c| c.passed) {
                    return (
                        "Safe".to_string(),
                        true,
                        "verified by new addrlib (structural reloc did not match)".to_string(),
                    );
                }
                return (
                    "Unmatched".to_string(),
                    false,
                    "no confident match in new binary".to_string(),
                );
            }
        }
    }

    // 4. Data/RTTI contract (not in function graph) or ID only verified via new Address Library.
    if new_cr.is_some_and(|c| c.passed) {
        return (
            "Safe".to_string(),
            true,
            if fc.require_function_entry {
                "verified by new addrlib".to_string()
            } else {
                "data/RTTI target verified by new addrlib".to_string()
            },
        );
    }

    if old_rva.is_some() && !fc.require_function_entry {
        return (
            "Unverified".to_string(),
            false,
            "data/RTTI entry present in old build but unverified on new build (provide --new-addrlib)"
                .to_string(),
        );
    }

    (
        "Unresolved".to_string(),
        false,
        "provide --old-addrlib and/or --new-addrlib to resolve this ID".to_string(),
    )
}

fn format_hook_verdict_short(v: &HookRelocVerdict) -> String {
    match v {
        HookRelocVerdict::Safe => "Safe".to_string(),
        HookRelocVerdict::PrologueChanged => "PrologueChanged".to_string(),
        HookRelocVerdict::VtableSlotShifted {
            class_name,
            old_slot,
            new_slot,
        } => format!("VtableSlotShifted({class_name} #{old_slot}->#{new_slot})"),
        HookRelocVerdict::InlinedIntoCallers { callers_in_new } => {
            format!("InlinedIntoCallers({} caller(s))", callers_in_new.len())
        }
        HookRelocVerdict::Ambiguous { candidates } => {
            format!("Ambiguous({} candidates)", candidates.len())
        }
        HookRelocVerdict::Unmatched => "Unmatched".to_string(),
        HookRelocVerdict::UnsafeOnNewBuild { reason } => format!("Unsafe({reason})"),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_update_plain_english(
    verdict: &str,
    old_name: &str,
    new_name: &str,
    reloc_sum: &reloc::RelocSummary,
    fn_impacts: &[FunctionUpdateImpact],
    cls_impacts: &[ClassUpdateImpact],
    plugin_impacts: &[PluginUpdateStatus],
    hook_portfolio: Option<&HookPortfolioReport>,
    breaking_reasons: &[String],
) -> String {
    let hook_cnt = hook_portfolio.map(|h| h.summary.total).unwrap_or(0);
    let pct = if reloc_sum.old_function_count > 0 {
        (reloc_sum.matched_count as f64 / reloc_sum.old_function_count as f64) * 100.0
    } else {
        100.0
    };
    let bg_changes = if reloc_sum.code_changed_count > 0
        || reloc_sum.inlined_count > 0
        || reloc_sum.vtable_shifted_slot_count > 0
        || reloc_sum.vtable_removed_slot_count > 0
    {
        format!(
            " Whole-binary relocation also saw {} modified, {} inlined function(s), {} shifted and {} removed vtable slot(s) outside checked contracts.",
            reloc_sum.code_changed_count,
            reloc_sum.inlined_count,
            reloc_sum.vtable_shifted_slot_count,
            reloc_sum.vtable_removed_slot_count
        )
    } else {
        String::new()
    };

    if verdict == "SAFE" {
        if !plugin_impacts.is_empty() {
            format!(
                "SAFE TO SHIP: Checked {} plugin(s), {} function/data contract(s), {} RTTI vtable contract(s), and {hook_cnt} hook(s) from {old_name} to {new_name} — all checked items passed (relocated {}/{} functions, {pct:.1}%).{bg_changes}",
                plugin_impacts.len(),
                fn_impacts.len(),
                cls_impacts.len(),
                reloc_sum.matched_count,
                reloc_sum.old_function_count,
            )
        } else if !fn_impacts.is_empty() || !cls_impacts.is_empty() || hook_cnt > 0 {
            format!(
                "SAFE TO SHIP: All {} function/data contract(s), {} RTTI vtable contract(s), and {hook_cnt} hook(s) verified cleanly from {old_name} to {new_name} (relocated {}/{} functions, {pct:.1}%).{bg_changes}",
                fn_impacts.len(),
                cls_impacts.len(),
                reloc_sum.matched_count,
                reloc_sum.old_function_count,
            )
        } else {
            format!(
                "SAFE TO SHIP: Relocated {}/{} functions ({pct:.1}%) from {old_name} to {new_name} with {} modified, {} inlined, {} shifted, and {} removed RTTI vtable slot(s).",
                reloc_sum.matched_count,
                reloc_sum.old_function_count,
                reloc_sum.code_changed_count,
                reloc_sum.inlined_count,
                reloc_sum.vtable_shifted_slot_count,
                reloc_sum.vtable_removed_slot_count,
            )
        }
    } else if verdict == "INCONCLUSIVE" {
        let preview: Vec<&str> = breaking_reasons.iter().take(3).map(String::as_str).collect();
        format!(
            "INCONCLUSIVE: Cannot certify {old_name} -> {new_name} safe (relocated {}/{} functions, {pct:.1}%; {} modified, {} inlined, {} shifted vtable slots). Reason(s): {}.",
            reloc_sum.matched_count,
            reloc_sum.old_function_count,
            reloc_sum.code_changed_count,
            reloc_sum.inlined_count,
            reloc_sum.vtable_shifted_slot_count,
            preview.join("; "),
        )
    } else {
        let broken_plugins: Vec<&str> = plugin_impacts
            .iter()
            .filter(|p| !p.safe)
            .map(|p| p.plugin.as_str())
            .collect();
        let ok_plugins = plugin_impacts.iter().filter(|p| p.safe).count();
        let plugin_clause = if !plugin_impacts.is_empty() {
            format!(
                " {} plugin(s) need fixes ({}), while {ok_plugins} plugin(s) look safe.",
                broken_plugins.len(),
                broken_plugins.join(", ")
            )
        } else {
            String::new()
        };
        let preview: Vec<&str> = breaking_reasons.iter().take(3).map(String::as_str).collect();
        let more = if breaking_reasons.len() > 3 {
            format!(" (+{} more)", breaking_reasons.len() - 3)
        } else {
            String::new()
        };
        format!(
            "ACTION REQUIRED: Found {} breaking change(s) from {old_name} to {new_name}.{plugin_clause} Top issue(s): {}{more}.",
            breaking_reasons.len(),
            preview.join("; ")
        )
    }
}

// ============================================================================
// 17. export
// ============================================================================

#[derive(Serialize)]
struct ExportedArtifact {
    kind: String,
    path: String,
    bytes: usize,
    clean_room_leaks: Option<usize>,
}

#[derive(Serialize)]
struct ExportOutput {
    binary: String,
    artifacts: Vec<ExportedArtifact>,
    hook_audit_count: usize,
    has_reloc: bool,
    has_hook_portfolio: bool,
    has_unwind: bool,
    has_merged_trace: bool,
    has_addrlib_validation: bool,
    has_contract_report: bool,
}

fn render_export_output(
    payload: &ExportOutput,
    global: &GlobalOpts,
) -> Result<CommandOutcome, CommandError> {
    if global.json {
        return Ok(CommandOutcome::ok(to_pretty_json(payload)?));
    }

    let mut out = String::new();
    write_section(
        &mut out,
        &format!(
            "Exported {} Artifact(s) for {}",
            payload.artifacts.len(),
            payload.binary
        ),
    );
    let mut tbl = Table::new(&[
        ("Artifact", Align::Left),
        ("Bytes", Align::Right),
        ("CleanRoom", Align::Left),
        ("Path", Align::Left),
    ]);
    for a in &payload.artifacts {
        let cr = match a.clean_room_leaks {
            Some(0) => "PASS (0 leaks)".to_string(),
            Some(n) => format!("FAIL ({n})"),
            None => "-".to_string(),
        };
        tbl.push_row([a.kind.clone(), a.bytes.to_string(), cr, a.path.clone()]);
    }
    out.push_str(&tbl.render());

    Ok(CommandOutcome::ok(out))
}

fn cmd_export(
    args: &ExportArgs,
    global: &GlobalOpts,
    guard: &MemoryGuard,
) -> Result<CommandOutcome, CommandError> {
    // Freed step by step below to keep the export small.
    let ctx = ManuallyDrop::into_inner(AnalysisContext::load(&args.pe, global, guard)?);
    let binary_name = args
        .pe
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("binary.dll")
        .to_string();

    // Optional hook audits from --hook-targets (or from --hooks when no --reloc-with).
    let mut audited_rvas = BTreeSet::new();
    let mut hook_audits = Vec::new();
    for spec in &args.hook_targets {
        let rva = ctx.resolve(spec)?;
        if audited_rvas.insert(rva) {
            hook_audits.push(audit_function(&ctx.pe, &ctx.graph, &ctx.rtti, rva));
        }
    }
    if hook_audits.is_empty() && args.reloc_with.is_none() {
        if let Some(hooks_path) = &args.hooks {
            let specs = load_hook_specs(hooks_path, &ctx)?;
            for s in specs {
                if audited_rvas.insert(s.old_rva) {
                    hook_audits.push(audit_function(&ctx.pe, &ctx.graph, &ctx.rtti, s.old_rva));
                }
            }
        }
    }

    let mut artifacts = Vec::new();
    let low_ram = guard.select_profile() == MemoryProfile::LowRam;
    if let Some(sqlite_path) = &args.sqlite {
        write_cache_db_direct(
            sqlite_path,
            &binary_name,
            &ctx.pe,
            &ctx.graph,
            &ctx.rtti,
            &ctx.symbols,
            &hook_audits,
            low_ram,
            Some(guard),
        )?;
        let bytes = fs::metadata(sqlite_path)
            .map(|m| m.len() as usize)
            .unwrap_or(0);
        artifacts.push(ExportedArtifact {
            kind: "sqlite (callmap.sqlite.v1)".to_string(),
            path: sqlite_path.display().to_string(),
            bytes,
            clean_room_leaks: None,
        });
    }

    // Fast path: skip building `CallMapBundle` completely when only `--sqlite` was requested.
    if !args.has_bundle_output() {
        let mut unsupported = Vec::new();
        if args.reloc_with.is_some() {
            unsupported.push("--reloc-with");
        }
        if args.dump.is_some() {
            unsupported.push("--dump");
        }
        if args.trace.is_some() {
            unsupported.push("--trace");
        }
        if args.contracts.is_some() {
            unsupported.push("--contracts");
        }
        if !unsupported.is_empty() {
            return Err(CommandError::Message(format!(
                "{} cannot be used with `--sqlite` alone because those enrichment reports are not stored in the core SQLite cache yet; pass a bundle/report flag (`--bundle`, `--html`, or `--safe-summary-*`) as well",
                unsupported.join(", ")
            )));
        }
        let payload = ExportOutput {
            binary: binary_name,
            artifacts,
            hook_audit_count: hook_audits.len(),
            has_reloc: false,
            has_hook_portfolio: false,
            has_unwind: false,
            has_merged_trace: false,
            has_addrlib_validation: false,
            has_contract_report: false,
        };
        return render_export_output(&payload, global);
    }

    let mut bundle = CallMapBundle::build(
        &binary_name,
        &ctx.pe,
        &ctx.graph,
        &ctx.rtti,
        &ctx.symbols,
    );
    guard.check("after building callmap.v1 bundle")?;

    if !hook_audits.is_empty() {
        bundle = bundle.with_hook_audits(hook_audits);
    }

    // Optional cross-build relocation (+ hook portfolio).
    if let Some(new_pe_path) = &args.reloc_with {
        let reloc_profile = guard.select_profile();
        guard.check(&format!(
            "before loading new PE `{}` for export reloc",
            new_pe_path.display()
        ))?;
        let new_pe = Pe64::open(new_pe_path)
            .map_err(|e| format!("failed to load new PE `{}`: {e}", new_pe_path.display()))?;
        let mut reloc_graph_opts = GraphBuildOptions::for_profile(reloc_profile);
        reloc_graph_opts.sequential = guard.decode_sequential();
        reloc_graph_opts.include_unreferenced = global.include_unreferenced;
        let new_graph = CallGraph::build_checked(&new_pe, &reloc_graph_opts, Some(guard))?;
        let new_rtti = RttiIndex::scan_checked(
            &new_pe,
            &new_graph,
            RttiScanOptions {
                resolve_vcalls: false,
                ..RttiScanOptions::default()
            },
            Some(guard),
        )?;
        guard.check("after loading new PE for export reloc")?;
        let reloc_opts = RelocOptions {
            use_export_names: args.use_exports,
            old_symbol_hints: collect_overlay_hints(&ctx.symbols),
            low_ram: reloc_profile == MemoryProfile::LowRam,
            ..RelocOptions::default()
        };
        let reloc_report = relocate_binaries(
            &ctx.pe,
            &ctx.graph,
            &ctx.rtti,
            &new_pe,
            &new_graph,
            &new_rtti,
            &reloc_opts,
        );
        if let Some(hooks_path) = &args.hooks {
            let specs = load_hook_specs(hooks_path, &ctx)?;
            let portfolio = relocate_hooks(
                &ctx.pe,
                &ctx.graph,
                &ctx.rtti,
                &new_pe,
                &new_graph,
                &new_rtti,
                &reloc_report,
                &specs,
            );
            bundle = bundle.with_hook_portfolio(portfolio);
        }
        bundle = bundle.with_reloc(reloc_report);
        guard.check("after export relocation")?;
    }

    // Optional Win64 minidump unwind.
    if let Some(dump_path) = &args.dump {
        let dump = Minidump::open(dump_path)
            .map_err(|e| format!("failed to parse minidump `{}`: {e}", dump_path.display()))?;
        let unwind_report = unwind_minidump_with_symbols(
            &ctx.pe,
            &ctx.graph,
            &ctx.rtti,
            &ctx.symbols,
            &dump,
            &UnwindOptions::default(),
        );
        bundle = bundle.with_unwind(unwind_report);
    }

    // Optional trace merge.
    if let Some(trace_path) = &args.trace {
        let edges = parse_trace_jsonl_file(trace_path)
            .map_err(|e| format!("failed to parse trace `{}`: {e}", trace_path.display()))?;
        let merged = merge_trace(&ctx.pe, &ctx.graph, &ctx.rtti, &edges);
        bundle = bundle.with_merged_trace(merged);
    }

    // Optional Address Library validation (when global --addrlib supplied).
    if let Some(lib) = &ctx.addrlib {
        let val = validate_addrlib(&ctx.pe, &ctx.graph, &ctx.rtti, lib);
        bundle = bundle.with_addrlib_validation(val);
    }

    // Optional declarative contracts.
    if let Some(contracts_path) = &args.contracts {
        let manifest = ContractManifest::open(contracts_path).map_err(|e| {
            format!(
                "failed to parse contract manifest `{}`: {e}",
                contracts_path.display()
            )
        })?;
        let fallback_lib;
        let lib_ref = match &ctx.addrlib {
            Some(l) => l,
            None => {
                fallback_lib = AddrLib::from_entries(
                    AddrLibFormat::V5,
                    [0; 4],
                    &binary_name,
                    8,
                    BTreeMap::new(),
                );
                &fallback_lib
            }
        };
        let crep = verify_contracts(&ctx.pe, &ctx.graph, &ctx.rtti, lib_ref, &manifest);
        bundle = bundle.with_contract_report(crep);
    }

    // Build DiagramOptions for DOT / Mermaid call diagrams.
    let mut diag_opts = match &args.root {
        Some(root_spec) => {
            let root_rva = ctx.resolve(root_spec)?;
            DiagramOptions::neighborhood(root_rva, args.depth)
        }
        None => DiagramOptions::full(),
    };
    diag_opts.title = Some(binary_name.clone());
    if let Some(max_nodes) = args.max_nodes {
        diag_opts = diag_opts.with_max_nodes(max_nodes);
    }

    // Release raw PE/graph/symbols before streaming large JSON/HTML exports to disk,
    // retaining only `rtti` for optional `--mermaid-rtti`.
    let rtti_for_mermaid = ctx.rtti;
    drop(ctx.pe);
    drop(ctx.graph);
    drop(ctx.symbols);
    drop(ctx.addrlib);

    if let Some(path) = &args.bundle {
        let bytes = write_bundle_json_streaming(guard, path, &bundle)?;
        artifacts.push(ExportedArtifact {
            kind: "bundle (callmap.v1)".to_string(),
            path: path.display().to_string(),
            bytes,
            clean_room_leaks: None,
        });
    }

    if let Some(path) = &args.html {
        let text = export_html(&bundle);
        let bytes = write_artifact_file(guard, path, &text)?;
        artifacts.push(ExportedArtifact {
            kind: "html (standalone explorer)".to_string(),
            path: path.display().to_string(),
            bytes,
            clean_room_leaks: None,
        });
    }

    if let Some(path) = &args.dot {
        let text = export_dot(&bundle, &diag_opts);
        let bytes = write_artifact_file(guard, path, &text)?;
        artifacts.push(ExportedArtifact {
            kind: "dot (Graphviz)".to_string(),
            path: path.display().to_string(),
            bytes,
            clean_room_leaks: None,
        });
    }

    if let Some(path) = &args.mermaid_calls {
        let text = export_mermaid_calls(&bundle, &diag_opts);
        let bytes = write_artifact_file(guard, path, &text)?;
        artifacts.push(ExportedArtifact {
            kind: "mermaid-calls".to_string(),
            path: path.display().to_string(),
            bytes,
            clean_room_leaks: None,
        });
    }

    if let Some(path) = &args.mermaid_rtti {
        let text = export_mermaid_rtti(&rtti_for_mermaid, args.class_filter.as_deref());
        let bytes = write_artifact_file(guard, path, &text)?;
        artifacts.push(ExportedArtifact {
            kind: "mermaid-rtti".to_string(),
            path: path.display().to_string(),
            bytes,
            clean_room_leaks: None,
        });
    }

    if let Some(path) = &args.safe_summary_md {
        let text = export_safe_summary_markdown(&bundle);
        let leaks = check_clean_room_leaks(&text);
        if !leaks.is_empty() {
            return Err(CommandError::Message(format!(
                "D-PIP-34 clean-room leak detected in safe summary Markdown: {}",
                leaks.join("; ")
            )));
        }
        let bytes = write_artifact_file(guard, path, &text)?;
        artifacts.push(ExportedArtifact {
            kind: "safe-summary-md".to_string(),
            path: path.display().to_string(),
            bytes,
            clean_room_leaks: Some(0),
        });
    }

    if let Some(path) = &args.safe_summary_json {
        let text = export_safe_summary_json(&bundle);
        let leaks = check_clean_room_leaks(&text);
        if !leaks.is_empty() {
            return Err(CommandError::Message(format!(
                "D-PIP-34 clean-room leak detected in safe summary JSON: {}",
                leaks.join("; ")
            )));
        }
        let bytes = write_artifact_file(guard, path, &text)?;
        artifacts.push(ExportedArtifact {
            kind: "safe-summary-json".to_string(),
            path: path.display().to_string(),
            bytes,
            clean_room_leaks: Some(0),
        });
    }

    let payload = ExportOutput {
        binary: binary_name,
        artifacts,
        hook_audit_count: bundle.hook_audits.len(),
        has_reloc: bundle.reloc.is_some(),
        has_hook_portfolio: bundle.hook_portfolio.is_some(),
        has_unwind: bundle.unwind.is_some(),
        has_merged_trace: bundle.merged_trace.is_some(),
        has_addrlib_validation: bundle.addrlib_validation.is_some(),
        has_contract_report: bundle.contract_report.is_some(),
    };

    render_export_output(&payload, global)
}

fn cmd_db(
    args: &DbArgs,
    global: &GlobalOpts,
    guard: &MemoryGuard,
) -> Result<CommandOutcome, CommandError> {
    match args {
        DbArgs::Ingest { bundle, db } => {
            let low_ram = guard.select_profile() == MemoryProfile::LowRam;
            let stats = ingest_bundle_json(bundle, db, low_ram, Some(guard))?;
            if global.json {
                return Ok(CommandOutcome::ok(to_pretty_json(&stats)?));
            }
            let mut out = String::new();
            let _ = writeln!(
                out,
                "Ingested {} ({}, base={}) -> {}",
                stats.binary_name, stats.schema, stats.image_base_hex, stats.db_path
            );
            for (name, val) in [
                ("symbols", stats.counts.symbols),
                ("functions", stats.counts.functions),
                ("call_edges", stats.counts.call_edges),
                ("indirect_calls", stats.counts.indirect_calls),
                ("classes", stats.counts.classes),
                ("vtables", stats.counts.vtables),
                ("vtable_slots", stats.counts.vtable_slots),
                ("vcall_resolutions", stats.counts.vcall_resolutions),
                ("hook_audits", stats.counts.hook_audits),
                ("strings", stats.counts.strings),
            ] {
                let _ = writeln!(out, "  {name:<18} {val}");
            }
            Ok(CommandOutcome::ok(out))
        }
        DbArgs::Stats { db } => {
            let cache = CacheDb::open_readonly(db)?;
            let data = cache.stats()?;
            if global.json {
                return Ok(CommandOutcome::ok(to_pretty_json(&data)?));
            }
            let mut out = String::new();
            let _ = writeln!(
                out,
                "Binary: {}  Schema: {}  ImageBase: {}",
                data.binary_name, data.schema, data.image_base_hex
            );
            out.push_str("Table Counts:\n");
            for (name, val) in [
                ("functions", data.counts.functions),
                ("call_edges", data.counts.call_edges),
                ("indirect_calls", data.counts.indirect_calls),
                ("classes", data.counts.classes),
                ("vtables", data.counts.vtables),
                ("vtable_slots", data.counts.vtable_slots),
                ("vcall_resolutions", data.counts.vcall_resolutions),
                ("hook_audits", data.counts.hook_audits),
                ("strings", data.counts.strings),
                ("symbols", data.counts.symbols),
            ] {
                let _ = writeln!(out, "  {name:<18} {val}");
            }
            if !data.eh_kinds.is_empty() {
                let parts: Vec<String> = data
                    .eh_kinds
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect();
                let _ = writeln!(out, "EH Kinds: {}", parts.join(", "));
            }
            if !data.hook_verdicts.is_empty() {
                let parts: Vec<String> = data
                    .hook_verdicts
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect();
                let _ = writeln!(out, "Hook Verdicts: {}", parts.join(", "));
            }
            if !data.optional_sections.is_empty() {
                let _ = writeln!(
                    out,
                    "Optional Sections: {}",
                    data.optional_sections.join(", ")
                );
            }
            Ok(CommandOutcome::ok(out))
        }
        DbArgs::Search { query, db, limit } => {
            let cache = CacheDb::open_readonly(db)?;
            let data = cache.search(query, *limit)?;
            if global.json {
                return Ok(CommandOutcome::ok(to_pretty_json(&data)?));
            }
            let mut out = String::new();
            let _ = writeln!(out, "Search {:?} (limit={}):", data.query, data.limit);
            let _ = writeln!(out, "\nFunctions ({}):", data.functions.len());
            if !data.functions.is_empty() {
                let mut tbl = Table::new(&[
                    ("RVA", Align::Left),
                    ("Name", Align::Left),
                    ("Size", Align::Right),
                    ("Insns", Align::Right),
                    ("Callers", Align::Right),
                    ("Callees", Align::Right),
                    ("EH", Align::Left),
                ]);
                for f in &data.functions {
                    tbl.push_row([
                        f.rva_hex.clone(),
                        f.display_name.clone(),
                        f.size_bytes.to_string(),
                        f.insn_count.to_string(),
                        f.callers_count.to_string(),
                        f.callees_count.to_string(),
                        f.eh_kind.clone(),
                    ]);
                }
                out.push_str(&tbl.render());
            }
            let _ = writeln!(out, "\nClasses ({}):", data.classes.len());
            if !data.classes.is_empty() {
                let mut tbl = Table::new(&[
                    ("Class", Align::Left),
                    ("Bases", Align::Left),
                    ("Derived", Align::Left),
                    ("Vtables", Align::Right),
                    ("MI", Align::Left),
                ]);
                for c in &data.classes {
                    let bases = if c.direct_bases.is_empty() {
                        "-".to_string()
                    } else {
                        c.direct_bases.join(", ")
                    };
                    let derived = if c.derived_classes.is_empty() {
                        "-".to_string()
                    } else {
                        c.derived_classes.join(", ")
                    };
                    tbl.push_row([
                        c.demangled_name.clone(),
                        bases,
                        derived,
                        c.vtable_count.to_string(),
                        if c.has_multiple_inheritance {
                            "yes".to_string()
                        } else {
                            "no".to_string()
                        },
                    ]);
                }
                out.push_str(&tbl.render());
            }
            let _ = writeln!(out, "\nString Xrefs ({}):", data.strings.len());
            if !data.strings.is_empty() {
                let mut tbl = Table::new(&[
                    ("Func RVA", Align::Left),
                    ("Function", Align::Left),
                    ("String", Align::Left),
                ]);
                for s in &data.strings {
                    tbl.push_row([s.func_rva_hex.clone(), s.func_name.clone(), s.value.clone()]);
                }
                out.push_str(&tbl.render());
            }
            Ok(CommandOutcome::ok(out))
        }
        DbArgs::Callers { target, db } => {
            let cache = CacheDb::open_readonly(db)?;
            let data = cache.callers(target)?;
            if global.json {
                return Ok(CommandOutcome::ok(to_pretty_json(&data)?));
            }
            let mut out = String::new();
            let _ = writeln!(
                out,
                "Callers of {} ({}):",
                data.target_name, data.target_rva_hex
            );
            let _ = writeln!(
                out,
                "\nDirect / Tail / Import Edges ({}):",
                data.direct_callers.len()
            );
            if !data.direct_callers.is_empty() {
                let mut tbl = Table::new(&[
                    ("Caller RVA", Align::Left),
                    ("Caller", Align::Left),
                    ("Site RVA", Align::Left),
                    ("Kind", Align::Left),
                    ("Via Thunk", Align::Left),
                ]);
                for c in &data.direct_callers {
                    tbl.push_row([
                        c.caller_rva_hex.clone(),
                        c.caller_name.clone(),
                        c.site_rva_hex.clone(),
                        c.kind.clone(),
                        if c.via_thunk { "yes" } else { "no" }.to_string(),
                    ]);
                }
                out.push_str(&tbl.render());
            }
            if !data.vtable_slots.is_empty() {
                let _ = writeln!(out, "\nVtable Slots ({}):", data.vtable_slots.len());
                let mut tbl = Table::new(&[
                    ("Class", Align::Left),
                    ("Table", Align::Left),
                    ("Slot", Align::Left),
                    ("Vtable RVA", Align::Left),
                    ("Adjustor", Align::Left),
                ]);
                for s in &data.vtable_slots {
                    let table = if s.is_primary {
                        "primary".to_string()
                    } else if let Some(b) = &s.base_subobject {
                        format!("secondary({b})")
                    } else {
                        format!("secondary({})", s.subobject_offset)
                    };
                    tbl.push_row([
                        s.class_name.clone(),
                        table,
                        format!("{} (+0x{:x})", s.slot_index, s.byte_offset),
                        s.vtable_rva_hex.clone(),
                        s.adjustor_delta
                            .map_or_else(|| "-".to_string(), |d| d.to_string()),
                    ]);
                }
                out.push_str(&tbl.render());
            }
            if !data.vcall_callers.is_empty() {
                let _ = writeln!(out, "\nResolved Vcall Sites ({}):", data.vcall_callers.len());
                let mut tbl = Table::new(&[
                    ("Caller RVA", Align::Left),
                    ("Caller", Align::Left),
                    ("Site RVA", Align::Left),
                    ("Slot", Align::Left),
                    ("Confidence", Align::Left),
                    ("Matched Classes", Align::Left),
                ]);
                for v in &data.vcall_callers {
                    tbl.push_row([
                        v.caller_rva_hex.clone(),
                        v.caller_name.clone(),
                        v.site_rva_hex.clone(),
                        format!("{} (+0x{:x})", v.slot_index, v.slot_offset),
                        v.confidence.clone(),
                        v.matched_classes.join(", "),
                    ]);
                }
                out.push_str(&tbl.render());
            }
            Ok(CommandOutcome::ok(out))
        }
        DbArgs::Callees { target, db, depth } => {
            let cache = CacheDb::open_readonly(db)?;
            let data = cache.callees(target, *depth)?;
            if global.json {
                return Ok(CommandOutcome::ok(to_pretty_json(&data)?));
            }
            let mut out = String::new();
            let _ = writeln!(
                out,
                "Callees of {} ({}, depth={}):",
                data.target_name, data.target_rva_hex, data.depth
            );
            let _ = writeln!(
                out,
                "\nDirect / Tail / Import Callees ({}):",
                data.direct_callees.len()
            );
            if !data.direct_callees.is_empty() {
                let mut tbl = Table::new(&[
                    ("Depth", Align::Right),
                    ("Site RVA", Align::Left),
                    ("Callee RVA", Align::Left),
                    ("Callee", Align::Left),
                    ("Kind", Align::Left),
                    ("Via Thunk", Align::Left),
                ]);
                for c in &data.direct_callees {
                    tbl.push_row([
                        c.depth.to_string(),
                        c.site_rva_hex.clone(),
                        c.callee_rva_hex.clone(),
                        c.callee_name.clone(),
                        c.kind.clone(),
                        if c.via_thunk { "yes" } else { "no" }.to_string(),
                    ]);
                }
                out.push_str(&tbl.render());
            }
            if !data.indirect_calls.is_empty() {
                let _ = writeln!(out, "\nIndirect Call Sites ({}):", data.indirect_calls.len());
                let mut tbl = Table::new(&[
                    ("Site RVA", Align::Left),
                    ("Kind", Align::Left),
                    ("Reg", Align::Left),
                    ("Slot Offset", Align::Left),
                    ("Tail", Align::Left),
                ]);
                for ic in &data.indirect_calls {
                    tbl.push_row([
                        ic.site_rva_hex.clone(),
                        ic.kind.clone(),
                        ic.base_reg.clone().unwrap_or_else(|| "-".to_string()),
                        ic.slot_offset
                            .map_or_else(|| "-".to_string(), |o| format!("+0x{o:x}")),
                        if ic.is_tail { "yes" } else { "no" }.to_string(),
                    ]);
                }
                out.push_str(&tbl.render());
            }
            if !data.vcall_resolutions.is_empty() {
                let _ = writeln!(out, "\nVcall Resolutions ({}):", data.vcall_resolutions.len());
                let mut tbl = Table::new(&[
                    ("Site RVA", Align::Left),
                    ("Slot", Align::Left),
                    ("Confidence", Align::Left),
                    ("Narrowed", Align::Left),
                    ("Candidates", Align::Left),
                ]);
                for vc in &data.vcall_resolutions {
                    let listed: Vec<String> = vc
                        .candidates
                        .iter()
                        .take(4)
                        .map(|c| format!("{}->{}", c.class_name, c.target_name))
                        .collect();
                    let cand_text = if vc.candidates_truncated {
                        if listed.is_empty() {
                            format!("({} candidates omitted)", vc.candidate_count)
                        } else {
                            let omitted = vc.candidate_count.saturating_sub(listed.len());
                            format!(
                                "{} (+{omitted} more, {} total)",
                                listed.join(", "),
                                vc.candidate_count
                            )
                        }
                    } else if vc.candidates.len() > 4 {
                        format!(
                            "{} (+{} more)",
                            listed.join(", "),
                            vc.candidates.len() - 4
                        )
                    } else if listed.is_empty() {
                        "(0 candidates)".to_string()
                    } else {
                        listed.join(", ")
                    };
                    let narrowed = if vc.narrowed_classes.is_empty() {
                        "-".to_string()
                    } else {
                        vc.narrowed_classes.join(", ")
                    };
                    tbl.push_row([
                        vc.site_rva_hex.clone(),
                        format!("{} (+0x{:x})", vc.slot_index, vc.slot_offset),
                        vc.confidence.clone(),
                        narrowed,
                        cand_text,
                    ]);
                }
                out.push_str(&tbl.render());
            }
            Ok(CommandOutcome::ok(out))
        }
        DbArgs::Class { pattern, db } => {
            let cache = CacheDb::open_readonly(db)?;
            let data = cache.query_class(pattern)?;
            if global.json {
                return Ok(CommandOutcome::ok(to_pretty_json(&data)?));
            }
            if data.classes.is_empty() {
                return Ok(CommandOutcome::ok(format!(
                    "No classes matching {:?}",
                    data.pattern
                )));
            }
            let mut out = String::new();
            for cls in &data.classes {
                let bases = if cls.direct_bases.is_empty() {
                    "-".to_string()
                } else {
                    cls.direct_bases.join(", ")
                };
                let derived = if cls.derived_classes.is_empty() {
                    "-".to_string()
                } else {
                    cls.derived_classes.join(", ")
                };
                let mut flags = Vec::new();
                if cls.has_multiple_inheritance {
                    flags.push("MI");
                }
                if cls.has_virtual_inheritance {
                    flags.push("VI");
                }
                let flag_str = if flags.is_empty() {
                    String::new()
                } else {
                    format!(" [{}]", flags.join(","))
                };
                let _ = writeln!(
                    out,
                    "Class {} ({}){flag_str}",
                    cls.demangled_name, cls.mangled_name
                );
                let _ = writeln!(
                    out,
                    "  Direct bases: {bases} | Derived: {derived} | Ctors: {} | Dtors: {}",
                    cls.ctors.len(),
                    cls.dtors.len()
                );
                for vt in &cls.vtables {
                    let kind = if vt.is_primary {
                        "primary".to_string()
                    } else {
                        format!(
                            "secondary({}, +0x{:x})",
                            vt.base_subobject.as_deref().unwrap_or("?"),
                            vt.subobject_offset
                        )
                    };
                    let _ = writeln!(
                        out,
                        "  Vtable {} ({kind}, {} slots):",
                        vt.vtable_rva_hex, vt.slot_count
                    );
                    let mut tbl = Table::new(&[
                        ("Slot", Align::Right),
                        ("Off", Align::Left),
                        ("Func RVA", Align::Left),
                        ("Resolved RVA", Align::Left),
                        ("Target", Align::Left),
                        ("Notes", Align::Left),
                    ]);
                    for s in &vt.slots {
                        let mut notes = Vec::new();
                        if s.is_pure_stub {
                            notes.push("pure".to_string());
                        }
                        if let Some(d) = s.adjustor_delta {
                            notes.push(format!("this{d:+}"));
                        }
                        tbl.push_row([
                            s.slot_index.to_string(),
                            format!("+0x{:x}", s.byte_offset),
                            s.func_rva_hex.clone(),
                            s.resolved_target_rva_hex.clone(),
                            s.target_name.clone(),
                            if notes.is_empty() {
                                "-".to_string()
                            } else {
                                notes.join(" ")
                            },
                        ]);
                    }
                    out.push_str(&tbl.render());
                }
                out.push('\n');
            }
            Ok(CommandOutcome::ok(out))
        }
        DbArgs::Hooks { db, verdict } => {
            let cache = CacheDb::open_readonly(db)?;
            let data = cache.hooks(verdict.as_deref())?;
            if global.json {
                return Ok(CommandOutcome::ok(to_pretty_json(&data)?));
            }
            let mut out = String::new();
            let label = match &data.verdict_filter {
                Some(v) => format!(" (verdict={v})"),
                None => String::new(),
            };
            let _ = writeln!(out, "Hook Audits{label}: {}", data.count);
            if !data.hook_audits.is_empty() {
                let mut tbl = Table::new(&[
                    ("Target RVA", Align::Left),
                    ("Name", Align::Left),
                    ("Verdict", Align::Left),
                    ("Strategy", Align::Left),
                    ("5B", Align::Left),
                    ("14B", Align::Left),
                    ("Sig Unique", Align::Left),
                ]);
                for h in &data.hook_audits {
                    let sig = match h.signature_is_unique {
                        Some(true) => "yes",
                        Some(false) => "no",
                        None => "-",
                    };
                    tbl.push_row([
                        h.target_rva_hex.clone(),
                        h.target_name.clone(),
                        h.overall_verdict.clone(),
                        h.recommended_strategy
                            .clone()
                            .unwrap_or_else(|| "-".to_string()),
                        h.detour_5b_verdict
                            .clone()
                            .unwrap_or_else(|| "-".to_string()),
                        h.detour_14b_verdict
                            .clone()
                            .unwrap_or_else(|| "-".to_string()),
                        sig.to_string(),
                    ]);
                }
                out.push_str(&tbl.render());
            }
            Ok(CommandOutcome::ok(out))
        }
        DbArgs::Sql { query, db } => {
            let data = CacheDb::query_sql(db, query)?;
            if global.json {
                return Ok(CommandOutcome::ok(to_pretty_json(&data)?));
            }
            if data.columns.is_empty() {
                return Ok(CommandOutcome::ok("(0 rows)".to_string()));
            }
            let headers: Vec<(&str, Align)> =
                data.columns.iter().map(|c| (c.as_str(), Align::Left)).collect();
            let mut tbl = Table::new(&headers);
            for row in &data.rows {
                let cells: Vec<String> = data
                    .columns
                    .iter()
                    .map(|c| match row.get(c) {
                        None | Some(Value::Null) => String::new(),
                        Some(Value::String(s)) => s.clone(),
                        Some(v) => v.to_string(),
                    })
                    .collect();
                tbl.push_row(cells);
            }
            Ok(CommandOutcome::ok(tbl.render()))
        }
    }
}

// ============================================================================
// 20. map
// ============================================================================

struct PeBuildMeta {
    sha256: String,
    label: String,
    image_base: u64,
    timestamp: u32,
    size_of_image: u32,
}

fn default_build_label(pe_path: &Path, label_opt: Option<&str>) -> String {
    if let Some(l) = label_opt {
        return l.to_string();
    }
    pe_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown")
        .to_string()
}

fn read_pe_build_meta(pe_path: &Path, label_opt: Option<&str>) -> Result<PeBuildMeta, CommandError> {
    let pe = Pe64::open(pe_path)
        .map_err(|e| format!("failed to load PE `{}`: {e}", pe_path.display()))?;
    Ok(PeBuildMeta {
        sha256: pe.sha256_hex(),
        label: default_build_label(pe_path, label_opt),
        image_base: pe.image_base,
        timestamp: pe.timestamp,
        size_of_image: pe.size_of_image,
    })
}

fn resolve_pe_meta_and_rva(
    pe_path: &Path,
    target: &str,
    label_opt: Option<&str>,
    map_path: &Path,
    global: &GlobalOpts,
    guard: &MemoryGuard,
) -> Result<(PeBuildMeta, u32), CommandError> {
    let trimmed = target.trim();
    if let Some(hex_body) = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")) {
        let val = u64::from_str_radix(hex_body, 16)
            .map_err(|_| format!("invalid hex target `{target}`"))?;
        let pe = Pe64::open(pe_path)
            .map_err(|e| format!("failed to load PE `{}`: {e}", pe_path.display()))?;
        let rva_u64 = if val >= pe.image_base {
            val - pe.image_base
        } else {
            val
        };
        let rva = u32::try_from(rva_u64)
            .map_err(|_| format!("target `{target}` exceeds 32-bit RVA range"))?;
        let meta = PeBuildMeta {
            sha256: pe.sha256_hex(),
            label: default_build_label(pe_path, label_opt),
            image_base: pe.image_base,
            timestamp: pe.timestamp,
            size_of_image: pe.size_of_image,
        };
        return Ok((meta, rva));
    }

    let mut load_global = global.clone();
    load_global.map = if map_path.exists() {
        Some(map_path.to_path_buf())
    } else {
        None
    };
    let ctx = AnalysisContext::load_without_vcalls(pe_path, &load_global, guard)?;
    let rva = resolve_target(
        &ctx.pe,
        &ctx.graph,
        &ctx.rtti,
        &ctx.symbols,
        ctx.addrlib.as_ref(),
        target,
    )?;
    let meta = PeBuildMeta {
        sha256: ctx.pe.sha256_hex(),
        label: default_build_label(pe_path, label_opt),
        image_base: ctx.pe.image_base,
        timestamp: ctx.pe.timestamp,
        size_of_image: ctx.pe.size_of_image,
    };
    Ok((meta, rva))
}

fn cmd_map(
    args: &MapArgs,
    global: &GlobalOpts,
    guard: &MemoryGuard,
) -> Result<CommandOutcome, CommandError> {
    match args {
        MapArgs::Init { map, game } => {
            let db = MapDb::init(map, game.as_deref())?;
            let meta = db.meta()?;
            if global.json {
                return Ok(CommandOutcome::ok(to_pretty_json(&serde_json::json!({
                    "map": map.display().to_string(),
                    "journal_mode": db.journal_mode()?,
                    "meta": meta,
                }))?));
            }
            let mut out = String::new();
            write_section(&mut out, "Map Initialized");
            write_kv(&mut out, "Path", map.display().to_string());
            write_kv(&mut out, "Schema", meta.get("map_schema").cloned().unwrap_or_default());
            if let Some(g) = meta.get("game_id") {
                write_kv(&mut out, "Game", g.clone());
            }
            write_kv(&mut out, "Journal Mode", db.journal_mode()?);
            Ok(CommandOutcome::ok(out))
        }
        MapArgs::RegisterBuild { map, pe, label } => {
            let meta = read_pe_build_meta(pe, label.as_deref())?;
            let mut db = MapDb::open_or_create(map)?;
            let rec = db.register_build(
                &meta.label,
                &meta.sha256,
                meta.image_base,
                meta.timestamp,
                meta.size_of_image,
            )?;
            if global.json {
                return Ok(CommandOutcome::ok(to_pretty_json(&rec)?));
            }
            let mut out = String::new();
            write_section(&mut out, "Build Registered");
            write_kv(&mut out, "Build ID", rec.build_id);
            write_kv(&mut out, "Label", rec.label);
            write_kv(&mut out, "SHA-256", rec.pe_sha256);
            write_kv(&mut out, "ImageBase", format!("0x{:x}", rec.image_base));
            write_kv(&mut out, "SizeOfImage", format!("0x{:x}", rec.size_of_image));
            Ok(CommandOutcome::ok(out))
        }
        MapArgs::SetName {
            map,
            pe,
            target,
            name,
            kind,
            signature,
            confidence,
            agent,
            batch,
            evidence,
            label,
            force,
        } => {
            let kind = MapEntityKind::parse(kind)?;
            let confidence = MapConfidence::parse(confidence)?;
            let (meta, rva) =
                resolve_pe_meta_and_rva(pe, target, label.as_deref(), map, global, guard)?;
            let mut db = MapDb::open_or_create(map)?;
            let outcome = db.set_name(&SetNameRequest {
                pe_sha256: meta.sha256,
                build_label: Some(meta.label),
                image_base: meta.image_base,
                timestamp: meta.timestamp,
                size_of_image: meta.size_of_image,
                rva,
                kind,
                name: name.clone(),
                signature: signature.clone(),
                confidence,
                agent_id: agent.clone(),
                batch_id: batch.clone(),
                evidence_ref: evidence.clone(),
                force: *force,
            })?;
            if global.json {
                let mut reply = serde_json::json!(outcome);
                reply["batch_id"] = serde_json::json!(batch);
                return Ok(CommandOutcome::ok(to_pretty_json(&reply)?));
            }
            Ok(CommandOutcome::ok(format!(
                "[{}] entity {} {} -> `{}` ({}) [build={} batch={}]\n",
                outcome.action,
                outcome.entity_id,
                outcome.rva_hex,
                outcome.name,
                outcome.confidence,
                outcome.build_id,
                batch
            )))
        }
        MapArgs::ImportSymbols {
            map,
            pe,
            symbols_file,
            kind,
            confidence,
            agent,
            batch,
            evidence,
            label,
            force,
            dry_run,
        } => {
            let kind = MapEntityKind::parse(kind)?;
            let confidence = MapConfidence::parse(confidence)?;
            guard.check("map import-symbols (before PE header read)")?;
            let meta = read_pe_build_meta(pe, label.as_deref())?;
            let mut symtab = SymbolTable::new(meta.image_base);
            symtab.load_file(symbols_file).map_err(|e| {
                format!(
                    "failed to load symbols from `{}`: {e}",
                    symbols_file.display()
                )
            })?;
            let entries: Vec<(u32, String)> = symtab
                .overlay_symbols()
                .into_iter()
                .map(|(rva, name)| (rva, name.to_string()))
                .collect();
            guard.check("map import-symbols")?;
            let req = ImportSymbolsRequest {
                pe_sha256: meta.sha256,
                build_label: Some(meta.label),
                image_base: meta.image_base,
                timestamp: meta.timestamp,
                size_of_image: meta.size_of_image,
                kind,
                confidence,
                agent_id: agent.clone(),
                batch_id: batch.clone(),
                evidence_ref: evidence.clone(),
                force: *force,
                dry_run: *dry_run,
            };
            let mut db = if *dry_run {
                MapDb::open_import_preview(map)?
            } else {
                MapDb::open_or_create(map)?
            };
            let summary = db.import_symbols(&req, &entries)?;
            if global.json {
                return Ok(CommandOutcome::ok(to_pretty_json(&summary)?));
            }
            let mut out = String::new();
            write_section(
                &mut out,
                if summary.dry_run {
                    "Symbol Import (Dry Run)"
                } else {
                    "Symbol Import"
                },
            );
            write_kv(&mut out, "Build ID", &summary.build_id);
            write_kv(&mut out, "Batch ID", &summary.batch_id);
            if summary.dry_run {
                write_kv(&mut out, "Dry Run", "true (no changes written)");
            }
            write_kv(&mut out, "Total Input", summary.total_input);
            write_kv(&mut out, "Inserted", summary.inserted);
            write_kv(&mut out, "Updated", summary.updated);
            write_kv(&mut out, "Reconfirmed", summary.reconfirmed);
            write_kv(&mut out, "Unchanged", summary.unchanged);
            write_kv(
                &mut out,
                "Skipped Placeholders",
                summary.skipped_placeholders,
            );
            write_kv(
                &mut out,
                "Skipped Higher Conf",
                summary.skipped_higher_confidence,
            );
            write_kv(
                &mut out,
                "Skipped Out of Range",
                summary.skipped_out_of_range,
            );
            write_kv(&mut out, "Skipped Duplicates", summary.skipped_duplicates);
            if !summary.dry_run && (summary.inserted + summary.updated) > 0 {
                let _ = writeln!(
                    out,
                    "Rollback with: callscope map rollback --map {} --batch {}",
                    map.display(),
                    summary.batch_id
                );
            }
            Ok(CommandOutcome::ok(out))
        }
        MapArgs::Note {
            map,
            pe,
            target,
            entity,
            body,
            kind,
            confidence,
            agent,
            batch,
            evidence,
            label,
        } => {
            let kind = MapEntityKind::parse(kind)?;
            let confidence = MapConfidence::parse(confidence)?;
            let req = if let Some(eid) = entity {
                AddNoteRequest {
                    entity_id: Some(*eid),
                    pe_sha256: None,
                    build_label: None,
                    image_base: 0,
                    timestamp: 0,
                    size_of_image: 0,
                    rva: None,
                    kind,
                    body: body.clone(),
                    confidence,
                    agent_id: agent.clone(),
                    batch_id: batch.clone(),
                    evidence_ref: evidence.clone(),
                }
            } else {
                let pe_path = pe
                    .as_ref()
                    .ok_or_else(|| "`map note` requires `<pe> <target>` or `--entity <id>`".to_string())?;
                let tgt = target
                    .as_deref()
                    .ok_or_else(|| "`map note` requires `<pe> <target>` or `--entity <id>`".to_string())?;
                let (meta, rva) =
                    resolve_pe_meta_and_rva(pe_path, tgt, label.as_deref(), map, global, guard)?;
                AddNoteRequest {
                    entity_id: None,
                    pe_sha256: Some(meta.sha256),
                    build_label: Some(meta.label),
                    image_base: meta.image_base,
                    timestamp: meta.timestamp,
                    size_of_image: meta.size_of_image,
                    rva: Some(rva),
                    kind,
                    body: body.clone(),
                    confidence,
                    agent_id: agent.clone(),
                    batch_id: batch.clone(),
                    evidence_ref: evidence.clone(),
                }
            };
            let mut db = MapDb::open_or_create(map)?;
            let note = db.add_note(&req)?;
            if global.json {
                return Ok(CommandOutcome::ok(to_pretty_json(&note)?));
            }
            Ok(CommandOutcome::ok(format!(
                "Added note #{} on entity {} ({}, batch={})\n",
                note.note_id, note.entity_id, note.confidence, note.batch_id
            )))
        }
        MapArgs::List {
            map,
            pe,
            min_confidence,
            limit,
        } => {
            let db = MapDb::open_readonly(map)?;
            let sha = match pe {
                Some(pe_path) => Some(read_pe_build_meta(pe_path, None)?.sha256),
                None => None,
            };
            let min_c = match min_confidence {
                Some(raw) => Some(MapConfidence::parse(raw)?),
                None => None,
            };
            let entries = db.list_entries(sha.as_deref(), min_c, *limit)?;
            if global.json {
                return Ok(CommandOutcome::ok(to_pretty_json(&entries)?));
            }
            let mut out = String::new();
            let _ = writeln!(out, "Map Entries ({}):", entries.len());
            if !entries.is_empty() {
                let mut tbl = Table::new(&[
                    ("ID", Align::Right),
                    ("Kind", Align::Left),
                    ("RVA", Align::Left),
                    ("Name", Align::Left),
                    ("Conf", Align::Left),
                    ("Agent", Align::Left),
                    ("Batch", Align::Left),
                ]);
                for e in &entries {
                    tbl.push_row([
                        e.entity_id.to_string(),
                        e.kind.to_string(),
                        e.rva_hex.clone().unwrap_or_else(|| "-".to_string()),
                        e.name.clone(),
                        e.effective_confidence.to_string(),
                        e.agent_id.clone(),
                        e.batch_id.clone(),
                    ]);
                }
                out.push_str(&tbl.render());
            }
            Ok(CommandOutcome::ok(out))
        }
        MapArgs::Show {
            map,
            pe,
            target,
            entity,
        } => {
            let db = MapDb::open_readonly(map)?;
            let detail = if let Some(eid) = entity {
                db.show_entity(*eid)?
            } else {
                let pe_path = pe
                    .as_ref()
                    .ok_or_else(|| "`map show` requires `<pe> <target>` or `--entity <id>`".to_string())?;
                let tgt = target
                    .as_deref()
                    .ok_or_else(|| "`map show` requires `<pe> <target>` or `--entity <id>`".to_string())?;
                let (meta, rva) =
                    resolve_pe_meta_and_rva(pe_path, tgt, None, map, global, guard)?;
                db.show_by_anchor(&meta.sha256, rva)?
            };
            if global.json {
                return Ok(CommandOutcome::ok(to_pretty_json(&detail)?));
            }
            let mut out = String::new();
            write_section(&mut out, &format!("Entity #{}", detail.entity_id));
            write_kv(&mut out, "Kind", detail.kind.to_string());
            write_kv(
                &mut out,
                "Name",
                detail.name.clone().unwrap_or_else(|| "-".to_string()),
            );
            if let Some(sig) = &detail.signature {
                write_kv(&mut out, "Signature", sig.clone());
            }
            if let Some(conf) = detail.claim_confidence {
                write_kv(&mut out, "Confidence", conf.to_string());
            }
            if let Some(st) = &detail.status {
                write_kv(&mut out, "Status", st.clone());
            }
            if !detail.anchors.is_empty() {
                let _ = writeln!(out, "Anchors ({}):", detail.anchors.len());
                for a in &detail.anchors {
                    let _ = writeln!(
                        out,
                        "  {} ({}) {} [{} {} batch={}]",
                        a.build_label, a.build_id, a.rva_hex, a.confidence, a.status, a.batch_id
                    );
                }
            }
            if !detail.notes.is_empty() {
                let _ = writeln!(out, "Notes ({}):", detail.notes.len());
                for n in &detail.notes {
                    let _ = writeln!(
                        out,
                        "  #{} [{} {}] {}",
                        n.note_id, n.confidence, n.agent_id, n.body
                    );
                }
            }
            if !detail.history.is_empty() {
                let _ = writeln!(out, "History ({}):", detail.history.len());
                for h in &detail.history {
                    let _ = writeln!(
                        out,
                        "  #{} {} {} -> {} ({}, batch={})",
                        h.id,
                        h.action,
                        h.prev_name.as_deref().unwrap_or("-"),
                        h.new_name,
                        h.new_confidence,
                        h.batch_id
                    );
                }
            }
            Ok(CommandOutcome::ok(out))
        }
        MapArgs::History {
            map,
            entity,
            batch,
            limit,
        } => {
            let db = MapDb::open_readonly(map)?;
            let rows = db.history(*entity, batch.as_deref(), *limit)?;
            if global.json {
                return Ok(CommandOutcome::ok(to_pretty_json(&rows)?));
            }
            let mut out = String::new();
            let _ = writeln!(out, "Claim History ({}):", rows.len());
            if !rows.is_empty() {
                let mut tbl = Table::new(&[
                    ("ID", Align::Right),
                    ("Entity", Align::Right),
                    ("Action", Align::Left),
                    ("Prev", Align::Left),
                    ("New", Align::Left),
                    ("Conf", Align::Left),
                    ("Batch", Align::Left),
                ]);
                for r in &rows {
                    tbl.push_row([
                        r.id.to_string(),
                        r.entity_id.to_string(),
                        r.action.clone(),
                        r.prev_name.clone().unwrap_or_else(|| "-".to_string()),
                        r.new_name.clone(),
                        r.new_confidence.to_string(),
                        r.batch_id.clone(),
                    ]);
                }
                out.push_str(&tbl.render());
            }
            Ok(CommandOutcome::ok(out))
        }
        MapArgs::Rollback { map, batch, agent, legacy_replay, confirm_legacy_order } => {
            if !map.is_file() {
                return Err(CommandError::Message("rollback requires an existing map".into()));
            }
            let mut db = MapDb::open_for_rollback(map)?;
            let summary = if *confirm_legacy_order {
                let path = legacy_replay.as_deref().ok_or_else(|| {
                    CommandError::Message("--confirm-legacy-order requires --legacy-replay".into())
                })?;
                db.rollback_with_confirmed_replay(batch, agent, path)?
            } else {
                db.rollback_with_replay(batch, agent, legacy_replay.as_deref())?
            };
            if global.json {
                return Ok(CommandOutcome::ok(to_pretty_json(&summary)?));
            }
            if summary.skipped_import {
                return Ok(CommandOutcome::ok(format!(
                    "No edits to undo for batch `{batch}`: import skipped by the confidence guard.\n"
                )));
            }
            Ok(CommandOutcome::ok(format!(
                "Rolled back batch `{}`: claims_reverted={}, anchors_reverted={}, notes_retracted={}\n",
                summary.batch_id,
                summary.claims_reverted,
                summary.anchors_reverted,
                summary.notes_retracted
            )))
        }
        MapArgs::ExportSymbols {
            map,
            pe,
            min_confidence,
        } => {
            let min_c = MapConfidence::parse(min_confidence)?;
            let meta = read_pe_build_meta(pe, None)?;
            let db = MapDb::open_readonly(map)?;
            let syms = db.symbols_for_build(&meta.sha256, min_c)?;
            let mut obj: BTreeMap<String, String> = BTreeMap::new();
            for (rva, name, _) in syms {
                obj.insert(format!("0x{rva:x}"), name);
            }
            Ok(CommandOutcome::ok(to_pretty_json(&obj)?))
        }
        MapArgs::ExportJsonl { map, clean_room } => {
            let db = MapDb::open_readonly(map)?;
            let jsonl = db.export_jsonl(*clean_room)?;
            if *clean_room {
                let leaks = check_clean_room_leaks(&jsonl);
                if !leaks.is_empty() {
                    return Err(CommandError::Message(format!(
                        "refusing to emit clean-room JSONL: detected {} potential leak(s): {}",
                        leaks.len(),
                        leaks.iter().take(5).cloned().collect::<Vec<_>>().join(", ")
                    )));
                }
            }
            Ok(CommandOutcome::ok(jsonl))
        }
    }
}

// ============================================================================
// 21. dump
// ============================================================================

#[derive(Serialize)]
struct DumpCommandOutput {
    mode: String,
    count: usize,
    functions: Vec<DisassembledFunction>,
}

#[derive(Serialize)]
struct DumpCOutput {
    mode: String,
    count: usize,
    summary: DecompBatchSummary,
    functions: Vec<DecompiledFunction>,
    #[serde(skip_serializing_if = "Option::is_none")]
    discovered_candidates: Option<Vec<DiscoveredFunctionCandidate>>,
}

#[derive(Serialize)]
struct DumpBothEntry {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    notes: Vec<String>,
    asm: DisassembledFunction,
    decomp: DecompiledFunction,
}

#[derive(Serialize)]
struct DumpBothOutput {
    mode: String,
    count: usize,
    summary: DecompBatchSummary,
    functions: Vec<DumpBothEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    discovered_candidates: Option<Vec<DiscoveredFunctionCandidate>>,
}

fn map_decomp_err(err: DecompError) -> CommandError {
    match err {
        DecompError::MemoryLimit(lim) => CommandError::MemoryLimit(lim),
        other => CommandError::Message(other.to_string()),
    }
}

fn format_decomp_text(
    f: &DecompiledFunction,
    notes: &[String],
    include_header: bool,
) -> String {
    let mut out = String::new();
    if include_header {
        let _ = writeln!(out, "// ===========================================================================");
        let _ = writeln!(out, "// Function: {} ({} / {})", f.name, f.primary_rva_hex, f.va_hex);
        for n in notes {
            let _ = writeln!(out, "// Note: {n}");
        }
        let _ = writeln!(out, "// Status: {:?} | Elapsed: {} ms", f.status, f.elapsed_ms);
        if let Some(canon) = f.deduped_from_rva {
            let _ = writeln!(out, "// Exact-ICF twin of 0x{canon:x}");
        }
        let _ = writeln!(out, "// ===========================================================================");
    }
    match &f.c_code {
        Some(code) => {
            out.push_str(code);
            if !code.ends_with('\n') {
                out.push('\n');
            }
        }
        None => {
            let msg = f.error.as_deref().unwrap_or("no decompiled C emitted");
            let _ = writeln!(out, "// [decompile {:?}] {msg}", f.status);
        }
    }
    for w in &f.warnings {
        let _ = writeln!(out, "// Warning: {w}");
    }
    out
}

fn cmd_dump_cached(
    args: &DumpArgs,
    global: &GlobalOpts,
    guard: &MemoryGuard,
    cache_path: &Path,
) -> Result<CommandOutcome, CommandError> {
    guard.check(&format!("before loading PE `{}`", args.pe.display()))?;
    let pe = Pe64::open(&args.pe)
        .map_err(|e| format!("failed to load PE `{}`: {e}", args.pe.display()))?;
    guard.check(&format!("after loading PE `{}`", args.pe.display()))?;
    let pe_sha = pe.sha256_hex();
    let cache = validate_cache_sha(&pe_sha, cache_path)?;

    let mut symbols = pe.symbol_table();
    let map_info = match &global.map {
        Some(map_path) => {
            let db = MapDb::open_readonly(map_path).map_err(|e| {
                format!("failed to open map DB `{}`: {e}", map_path.display())
            })?;
            for (rva, name, _) in db
                .symbols_for_build(&pe_sha, MapConfidence::AiGuess)
                .map_err(|e| format!("failed to read map DB `{}`: {e}", map_path.display()))?
            {
                symbols.insert(rva, name);
            }
            Some((db, pe_sha.clone()))
        }
        None => None,
    };
    for sym_path in &global.symbols {
        symbols.load_file(sym_path).map_err(|e| {
            format!(
                "failed to load symbol overlay `{}`: {e}",
                sym_path.display()
            )
        })?;
    }

    let mut target_rvas = Vec::new();
    let mut seen_rvas = BTreeSet::new();
    for target in &args.targets {
        let rva = if let Some(sym_rva) = symbols.rva_by_name(target) {
            cache
                .function_dump(sym_rva)?
                .map_or(sym_rva, |f| f.primary_rva)
        } else {
            cache.resolve_function_rva(target)?
        };
        if seen_rvas.insert(rva) {
            target_rvas.push(rva);
        }
    }
    if args.all || args.filter.is_some() {
        let filter_lc = args.filter.as_deref().map(str::to_ascii_lowercase);
        for row in cache.funcs(None, false, false, false, None)? {
            if let Some(pat) = &filter_lc {
                let lbl = symbols
                    .name_at(row.primary_rva)
                    .unwrap_or(&row.display_name)
                    .to_ascii_lowercase();
                let rva_hex = format!("0x{:x}", row.primary_rva);
                if !lbl.contains(pat) && !rva_hex.contains(pat) {
                    continue;
                }
            }
            if seen_rvas.insert(row.primary_rva) {
                target_rvas.push(row.primary_rva);
            }
        }
    }
    if let Some(lim) = args.limit {
        target_rvas.truncate(lim);
    }

    let mut dumps = Vec::with_capacity(target_rvas.len());
    for &rva in &target_rvas {
        let dump = cache
            .function_dump(rva)?
            .ok_or_else(|| CommandError::Message(DumpError::FunctionNotFound(rva).to_string()))?;
        for chunk in &dump.chunks {
            check_target_unpacked(&pe, chunk.start, args.force_packed)
                .map_err(|e: DumpError| CommandError::Message(e.to_string()))?;
        }
        dumps.push(dump);
    }

    let collect_notes = |primary_rva: u32| -> Result<Vec<String>, CommandError> {
        let mut out = Vec::new();
        if let Some((db, sha)) = &map_info {
            let notes = db.notes_for_anchor(sha, primary_rva)?;
            for n in notes {
                out.push(format!("[{} | {}] {}", n.confidence, n.agent_id, n.body));
            }
        }
        Ok(out)
    };

    let resolve_label = |rva: u32| -> Result<String, CommandError> {
        if let Some(name) = symbols.name_at(rva) {
            return Ok(name.to_string());
        }
        if let Some(imp) = pe.import_at_iat(rva) {
            return Ok(imp.display_name());
        }
        if let Some(lbl) = cache.label_at(rva)? {
            return Ok(lbl);
        }
        Ok(format!("sub_{rva:x}"))
    };

    let dump_opts = DumpOptions {
        max_insns: args.max_insns,
        include_raw_bytes: args.raw_bytes,
        force_packed: args.force_packed,
    };

    let mut log = match &args.progress_log {
        Some(path) => Some(ProgressLogWriter::open(path)?),
        None => None,
    };
    let mut functions = Vec::with_capacity(dumps.len());
    for dump in dumps {
        let t0 = std::time::Instant::now();
        let name = resolve_label(dump.primary_rva)?;
        let vtable_slots = dump
            .vtable_slots
            .iter()
            .map(|sr| {
                let base = if sr.subobject_offset > 0 {
                    format!("{}[+0x{:x}]", sr.class_name, sr.subobject_offset)
                } else {
                    sr.class_name.clone()
                };
                let mut suffix = String::new();
                if sr.is_pure_stub {
                    suffix.push_str(" pure");
                }
                if let Some(d) = sr.adjustor_delta {
                    let _ = write!(suffix, " this{d:+}");
                }
                format!("{base}::slot_{} (+0x{:x}){suffix}", sr.slot_index, sr.byte_offset)
            })
            .collect();

        let mut calls_by_site: HashMap<u32, Vec<CachedCallAnnotation>> = HashMap::new();
        for e in &dump.call_edges {
            let target_label = match &e.import_display {
                Some(imp) => imp.clone(),
                None => resolve_label(e.callee_rva)?,
            };
            calls_by_site
                .entry(e.site_rva)
                .or_default()
                .push(CachedCallAnnotation {
                    target_label,
                    is_tail: matches!(e.kind.as_str(), "TailCall" | "ImportTail"),
                    via_thunk: e.via_thunk,
                });
        }

        let mut indirect_by_site: HashMap<u32, Vec<CachedIndirectAnnotation>> = HashMap::new();
        for ic in &dump.indirect_calls {
            indirect_by_site
                .entry(ic.site_rva)
                .or_default()
                .push(CachedIndirectAnnotation {
                    kind: ic.kind.clone(),
                    base_reg: ic.base_reg.clone(),
                    slot_offset: ic.slot_offset,
                    is_tail: ic.is_tail,
                });
        }

        let mut vcalls_by_site = HashMap::new();
        for vc in &dump.vcalls {
            let roots = if !vc.narrowed_classes.is_empty() {
                format!(" [{}]", vc.narrowed_classes.join(", "))
            } else if let Some(nc) = &vc.narrowed_class {
                format!(" [{nc}]")
            } else {
                String::new()
            };
            let total = vc.candidate_count.max(vc.candidates.len());
            let mut sample = Vec::new();
            for c in vc.candidates.iter().take(3) {
                sample.push(format!(
                    "{}->{}",
                    c.class_name,
                    resolve_label(c.resolved_target_rva)?
                ));
            }
            let cand_str = if sample.is_empty() {
                format!("{total} candidate(s)")
            } else if total > sample.len() {
                format!("{} (+{} more)", sample.join(", "), total - sample.len())
            } else {
                sample.join(", ")
            };
            vcalls_by_site.insert(
                vc.site_rva,
                format!(
                    "vcall [{}{roots}] slot {} (+0x{:x}): {cand_str}",
                    vc.confidence, vc.slot_index, vc.slot_offset
                ),
            );
        }

        let mut known_functions = HashSet::new();
        let mut vtable_labels = HashMap::new();
        let mut symbol_labels = HashMap::new();
        let mut code_labels = HashMap::new();
        for tgt_rva in collect_rip_rel_targets(&pe, &dump.chunks) {
            if cache.has_function(tgt_rva)? {
                known_functions.insert(tgt_rva);
            }
            if let Some(vt) = cache.vtable_label_at(tgt_rva)? {
                vtable_labels.insert(tgt_rva, vt);
            }
            if let Some(sym) = symbols.name_at(tgt_rva) {
                let s = sym.to_string();
                symbol_labels.insert(tgt_rva, s.clone());
                code_labels.insert(tgt_rva, s);
            } else if let Some(imp) = pe.import_at_iat(tgt_rva) {
                code_labels.insert(tgt_rva, imp.display_name());
            } else if let Some(lbl) = cache.label_at(tgt_rva)? {
                if !vtable_labels.contains_key(&tgt_rva) {
                    symbol_labels.insert(tgt_rva, lbl.clone());
                }
                code_labels.insert(tgt_rva, lbl);
            }
        }

        let size_bytes = dump.size_bytes;
        let input = CachedFuncDisasmInput {
            primary_rva: dump.primary_rva,
            name,
            provenance: dump.provenance,
            size_bytes: dump.size_bytes,
            insn_count: dump.insn_count,
            has_cold_chunks: dump.has_cold_chunks,
            prolog_size: dump.prolog_size,
            stack_alloc_bytes: dump.stack_alloc_bytes,
            eh_kind: dump.eh_kind,
            callers_count: dump.callers_count,
            callees_count: dump.callees_count,
            chunks: dump.chunks,
            vtable_slots,
            calls_by_site,
            indirect_by_site,
            vcalls_by_site,
            known_functions,
            vtable_labels,
            symbol_labels,
            code_labels,
        };
        let mut dis = disassemble_cached_function(&pe, &input, &dump_opts)
            .map_err(|e: DumpError| CommandError::Message(e.to_string()))?;
        let elapsed_ms = t0.elapsed().as_millis() as u64;
        dis.notes = collect_notes(dis.primary_rva)?;
        if let Some(log) = &mut log {
            let status = if dis.emitted_insns > 0 {
                FinishStatus::Disassembled
            } else {
                FinishStatus::Failed
            };
            let mut ev = ProgressEvent::new(dis.primary_rva, status);
            ev.name = Some(dis.name.clone());
            ev.size_bytes = Some(size_bytes);
            ev.tool = Some("callscope-disasm".to_string());
            ev.elapsed_ms = Some(elapsed_ms);
            ev.note = Some(format!("emitted {} instructions (asm mode)", dis.emitted_insns));
            log.append(&ev)?;
        }
        functions.push(dis);
    }

    if global.json {
        let payload = DumpCommandOutput {
            mode: "asm".to_string(),
            count: functions.len(),
            functions,
        };
        return Ok(CommandOutcome::ok(to_pretty_json(&payload)?));
    }
    let mut out = String::new();
    for (i, f) in functions.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        out.push_str(&render_disasm_text(f));
    }
    Ok(CommandOutcome::ok(out))
}

fn cmd_dump(
    args: &DumpArgs,
    global: &GlobalOpts,
    guard: &MemoryGuard,
) -> Result<CommandOutcome, CommandError> {
    let mode = args.mode.trim().to_ascii_lowercase();
    if !matches!(mode.as_str(), "asm" | "c" | "both") {
        return Err(CommandError::Message(format!(
            "invalid `--mode` value `{mode}` for `dump` (supported: asm, c, both)"
        )));
    }
    if let Some(cache_path) = &global.cache {
        if mode == "asm" && global.addrlib.is_none() {
            return cmd_dump_cached(args, global, guard, cache_path);
        }
        let _ = open_validated_cache(&args.pe, cache_path)?;
    }

    let ctx = AnalysisContext::load(&args.pe, global, guard)?;
    let map_info = match &global.map {
        Some(map_path) => {
            let db = MapDb::open_readonly(map_path).map_err(|e| {
                format!("failed to open map DB `{}`: {e}", map_path.display())
            })?;
            Some((db, ctx.pe.sha256_hex()))
        }
        None => None,
    };

    // Resolve target list from explicit specifiers, --filter, and/or --all.
    let mut target_rvas = Vec::new();
    let mut seen_rvas = BTreeSet::new();
    for target in &args.targets {
        let rva = resolve_target(
            &ctx.pe,
            &ctx.graph,
            &ctx.rtti,
            &ctx.symbols,
            ctx.addrlib.as_ref(),
            target,
        )?;
        let primary = ctx
            .graph
            .func(rva)
            .or_else(|| ctx.graph.func_containing(rva))
            .map_or(rva, |gf| gf.primary_rva);
        if seen_rvas.insert(primary) {
            target_rvas.push(primary);
        }
    }
    if args.all || args.filter.is_some() {
        let filter_lc = args.filter.as_deref().map(str::to_ascii_lowercase);
        for gf in &ctx.graph.functions {
            if let Some(pat) = &filter_lc {
                let lbl = ctx.label(gf.primary_rva).to_ascii_lowercase();
                let rva_hex = format!("0x{:x}", gf.primary_rva);
                if !lbl.contains(pat) && !rva_hex.contains(pat) {
                    continue;
                }
            }
            if seen_rvas.insert(gf.primary_rva) {
                target_rvas.push(gf.primary_rva);
            }
        }
    }
    if let Some(lim) = args.limit {
        target_rvas.truncate(lim);
    }

    // Enforce fail-closed packed refusal BEFORE locating/spawning any decompiler worker.
    for &rva in &target_rvas {
        if let Some(gf) = ctx.graph.func(rva).or_else(|| ctx.graph.func_containing(rva)) {
            for chunk in &gf.chunks {
                check_target_unpacked(&ctx.pe, chunk.start, args.force_packed)
                    .map_err(|e: DumpError| CommandError::Message(e.to_string()))?;
            }
        } else {
            check_target_unpacked(&ctx.pe, rva, args.force_packed)
                .map_err(|e: DumpError| CommandError::Message(e.to_string()))?;
        }
    }

    let collect_notes = |primary_rva: u32| -> Result<Vec<String>, CommandError> {
        let mut out = Vec::new();
        if let Some((db, sha)) = &map_info {
            let notes = db.notes_for_anchor(sha, primary_rva)?;
            for n in notes {
                out.push(format!("[{} | {}] {}", n.confidence, n.agent_id, n.body));
            }
        }
        Ok(out)
    };

    let dump_opts = DumpOptions {
        max_insns: args.max_insns,
        include_raw_bytes: args.raw_bytes,
        force_packed: args.force_packed,
    };

    if mode == "asm" {
        let mut functions = Vec::with_capacity(target_rvas.len());
        let mut log = match &args.progress_log {
            Some(path) => Some(ProgressLogWriter::open(path)?),
            None => None,
        };
        for &rva in &target_rvas {
            let t0 = std::time::Instant::now();
            let mut dis = disassemble_function(
                &ctx.pe,
                &ctx.graph,
                &ctx.rtti,
                &ctx.symbols,
                rva,
                &dump_opts,
            )
            .map_err(|e: DumpError| CommandError::Message(e.to_string()))?;
            let elapsed_ms = t0.elapsed().as_millis() as u64;
            dis.notes = collect_notes(dis.primary_rva)?;
            if let Some(log) = &mut log {
                let status = if dis.emitted_insns > 0 {
                    FinishStatus::Disassembled
                } else {
                    FinishStatus::Failed
                };
                let mut ev = ProgressEvent::new(dis.primary_rva, status);
                ev.name = Some(dis.name.clone());
                ev.size_bytes = ctx.graph.func(dis.primary_rva).map(|gf| gf.size_bytes);
                ev.tool = Some("callscope-disasm".to_string());
                ev.elapsed_ms = Some(elapsed_ms);
                ev.note = Some(format!("emitted {} instructions (asm mode)", dis.emitted_insns));
                log.append(&ev)?;
            }
            functions.push(dis);
        }
        if global.json {
            let payload = DumpCommandOutput {
                mode,
                count: functions.len(),
                functions,
            };
            return Ok(CommandOutcome::ok(to_pretty_json(&payload)?));
        }
        let mut out = String::new();
        for (i, f) in functions.iter().enumerate() {
            if i > 0 {
                out.push('\n');
            }
            out.push_str(&render_disasm_text(f));
        }
        return Ok(CommandOutcome::ok(out));
    }

    // Native C++ decompiler modes (`c` or `both`).
    let worker_bin =
        locate_worker(args.worker.as_deref(), args.sleigh_dir.as_deref()).map_err(map_decomp_err)?;
    let mut pool_cfg = DecompPoolConfig::new(worker_bin);
    pool_cfg.workers = args.workers;
    pool_cfg.timeout_ms = args.timeout_ms;
    pool_cfg.max_timeout_ms = args.max_timeout_ms;
    pool_cfg.adaptive_timeout = !args.fixed_timeout;
    pool_cfg.recycle_after = args.recycle_after;
    pool_cfg.force_packed = args.force_packed;
    // Open the log before any worker starts, so that an unwritable path stops the run at once.
    let log_sink = match &args.progress_log {
        Some(path) => Some(std::sync::Arc::new(ProgressLogSink::new(
            ProgressLogWriter::open(path)?,
        ))),
        None => None,
    };
    // In both mode the worker has only completed the C half. Log one combined
    // row once disassembly has actually run, including when the C job failed.
    if let Some(sink) = log_sink.as_ref().filter(|_| mode == "c") {
        let sink = std::sync::Arc::clone(sink);
        let sizes: HashMap<u32, u32> = ctx
            .graph
            .functions
            .iter()
            .map(|gf| (gf.primary_rva, gf.size_bytes))
            .collect();
        pool_cfg.on_function_done = Some(std::sync::Arc::new(move |df: &DecompiledFunction| {
            sink.append(&decomp_progress_event(
                df,
                sizes.get(&df.primary_rva).copied(),
            ));
        }));
    }

    let (decompiled, summary) = DecompPool::decompile_batch(
        &ctx.pe,
        &args.pe,
        &ctx.graph,
        &ctx.rtti,
        &ctx.symbols,
        &target_rvas,
        &pool_cfg,
        Some(guard),
    )
    .map_err(map_decomp_err)?;

    // The decompiled output is still printed when the log could not be written, but the run fails.
    let finish = |output: String| {
        let log_error = log_sink.as_ref().and_then(|s| s.first_error());
        if let Some(e) = &log_error {
            eprintln!("error: some results are missing from the progress log: {e}");
        }
        CommandOutcome::with_code(output, u8::from(log_error.is_some()))
    };

    let discovered_candidates = if args.discover {
        Some(filter_discovered_functions(
            &ctx.pe,
            &ctx.graph,
            &decompiled,
            args.force_packed,
        ))
    } else {
        None
    };

    if mode == "c" {
        if global.json {
            let payload = DumpCOutput {
                mode,
                count: decompiled.len(),
                summary,
                functions: decompiled,
                discovered_candidates,
            };
            return Ok(finish(to_pretty_json(&payload)?));
        }
        let mut out = String::new();
        for (i, f) in decompiled.iter().enumerate() {
            if i > 0 {
                out.push('\n');
            }
            let notes = collect_notes(f.primary_rva)?;
            out.push_str(&format_decomp_text(f, &notes, true));
        }
        let _ = writeln!(
            out,
            "\n// Summary: requested={} ok={} deduped_icf={} timed_out={} crashed={} errors={} workers={} recycles={} peak_worker_rss={} elapsed_ms={}",
            summary.requested,
            summary.succeeded,
            summary.deduped_icf,
            summary.timed_out,
            summary.crashed,
            summary.errors,
            summary.workers_used,
            summary.worker_recycles,
            format_bytes(summary.peak_worker_rss_bytes),
            summary.total_elapsed_ms
        );
        if let Some(cands) = &discovered_candidates {
            let _ = writeln!(out, "// Discovered candidates ({}):", cands.len());
            for c in cands {
                let _ = writeln!(out, "//   {} ({})", c.rva_hex, c.first_insn);
            }
        }
        return Ok(finish(out));
    }

    // `mode == "both"`
    let mut entries = Vec::with_capacity(decompiled.len());
    for df in decompiled {
        let mut dis = disassemble_function(
            &ctx.pe,
            &ctx.graph,
            &ctx.rtti,
            &ctx.symbols,
            df.primary_rva,
            &dump_opts,
        )
        .map_err(|e: DumpError| CommandError::Message(e.to_string()))?;
        let notes = collect_notes(dis.primary_rva)?;
        dis.notes = notes.clone();
        if let Some(sink) = &log_sink {
            let mut ev = decomp_progress_event(&df, Some(dis.size_bytes));
            ev.asm_output = dis.emitted_insns > 0;
            sink.append(&ev);
        }
        entries.push(DumpBothEntry {
            notes,
            asm: dis,
            decomp: df,
        });
    }

    if global.json {
        let payload = DumpBothOutput {
            mode,
            count: entries.len(),
            summary,
            functions: entries,
            discovered_candidates,
        };
        return Ok(finish(to_pretty_json(&payload)?));
    }

    let mut out = String::new();
    for (i, e) in entries.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        out.push_str(&render_disasm_text(&e.asm));
        out.push_str("// --- Decompiled C (callscope-decomp / Ghidra 12.2) ---\n");
        let show_status = !matches!(e.decomp.status, DecompStatus::Ok);
        if show_status {
            let _ = writeln!(out, "// Status: {:?}", e.decomp.status);
        }
        out.push_str(&format_decomp_text(&e.decomp, &e.notes, false));
    }
    let _ = writeln!(
        out,
        "\n// Summary: requested={} ok={} deduped_icf={} timed_out={} crashed={} errors={} workers={} recycles={} peak_worker_rss={} elapsed_ms={}",
        summary.requested,
        summary.succeeded,
        summary.deduped_icf,
        summary.timed_out,
        summary.crashed,
        summary.errors,
        summary.workers_used,
        summary.worker_recycles,
        format_bytes(summary.peak_worker_rss_bytes),
        summary.total_elapsed_ms
    );
    if let Some(cands) = &discovered_candidates {
        let _ = writeln!(out, "// Discovered candidates ({}):", cands.len());
        for c in cands {
            let _ = writeln!(out, "//   {} ({})", c.rva_hex, c.first_insn);
        }
    }
    Ok(finish(out))
}

// ============================================================================
// 22. rosetta & 23. rosetta-eval
// ============================================================================

#[derive(Serialize)]
struct RosettaCommandOutput {
    rosetta: RosettaReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    seed: Option<RosettaSeedSummary>,
}

struct RosettaPairSpec<'a> {
    source_pe: &'a Path,
    target_pe: &'a Path,
    source_map: Option<&'a Path>,
    source_symbols: &'a [PathBuf],
    target_symbols: &'a [PathBuf],
    use_exports: bool,
    use_rtti: bool,
    rosetta_only: bool,
    need_target_meta: bool,
}

type TargetBuildMeta = (String, u64, u32, u32);

/// Execute Rosetta matching (combined with cross-game stripped `reloc` unless `rosetta_only`)
/// with strict sequential low-RAM staging so only one full PE image is resident at a time.
fn run_rosetta_pair(
    spec: &RosettaPairSpec<'_>,
    opts: &RosettaOptions,
    global: &GlobalOpts,
    guard: &MemoryGuard,
) -> Result<(RosettaReport, Option<TargetBuildMeta>), CommandError> {
    let profile = guard.select_profile();

    // 1. Load source PE, extract compact Rosetta (and optional reloc) features, then release PE.
    let mut source_global = global.clone();
    source_global.map = spec
        .source_map
        .map(Path::to_path_buf)
        .or_else(|| global.map.clone());
    source_global
        .symbols
        .extend(spec.source_symbols.iter().cloned());
    let t_src = std::time::Instant::now();
    eprintln!("[rosetta] loading source PE: {}...", spec.source_pe.display());
    let source_ctx = AnalysisContext::load_with_profile(
        spec.source_pe,
        &source_global,
        true,
        guard,
        Some(profile),
    )?;
    let mut source_rosetta = PreparedRosettaBinary::extract(
        &source_ctx.pe,
        &source_ctx.graph,
        &source_ctx.rtti,
        &source_ctx.symbols,
        spec.use_exports,
    );
    if spec.use_rtti {
        source_rosetta.apply_rtti_vtable_names();
    }
    let src_rtti_len = source_ctx.rtti.classes.len();
    let source_reloc = if !spec.rosetta_only {
        let AnalysisContext {
            pe,
            graph,
            rtti,
            symbols,
            addrlib,
            labels,
        } = source_ctx;
        let prepared = PreparedRelocBinary::extract_checked(
            &pe,
            &graph,
            rtti,
            profile.decode_batch_size(),
            Some(guard),
        )?;
        drop(pe);
        drop(graph);
        drop(symbols);
        drop(addrlib);
        drop(labels);
        Some(prepared)
    } else {
        drop(source_ctx);
        None
    };
    eprintln!(
        "[rosetta] staged source PE ({} funcs, {} RTTI classes) in {:.2}s; released before loading target",
        source_rosetta.function_count(),
        src_rtti_len,
        t_src.elapsed().as_secs_f64()
    );
    guard.check("after staging source PE for rosetta")?;

    // 2. Load target PE cleanly (never overlay source map onto target).
    let target_global = GlobalOpts {
        symbols: spec.target_symbols.to_vec(),
        map: None,
        cache: None,
        addrlib: None,
        max_ram: global.max_ram,
        max_disk: global.max_disk,
        low_ram: global.low_ram,
        threads: global.threads,
        include_unreferenced: global.include_unreferenced,
        json: global.json,
        out: None,
    };
    let t_tgt = std::time::Instant::now();
    eprintln!("[rosetta] loading target PE: {}...", spec.target_pe.display());
    let target_ctx = AnalysisContext::load_with_profile(
        spec.target_pe,
        &target_global,
        true,
        guard,
        Some(profile),
    )?;
    let target_meta = if spec.need_target_meta {
        Some((
            target_ctx.pe.sha256_hex(),
            target_ctx.pe.image_base,
            target_ctx.pe.timestamp,
            target_ctx.pe.size_of_image,
        ))
    } else {
        None
    };
    let mut target_rosetta = PreparedRosettaBinary::extract(
        &target_ctx.pe,
        &target_ctx.graph,
        &target_ctx.rtti,
        &target_ctx.symbols,
        spec.use_exports,
    );
    if spec.use_rtti {
        target_rosetta.apply_rtti_vtable_names();
    }
    let tgt_rtti_len = target_ctx.rtti.classes.len();
    let target_reloc = if !spec.rosetta_only {
        let AnalysisContext {
            pe,
            graph,
            rtti,
            symbols,
            addrlib,
            labels,
        } = target_ctx;
        let prepared = PreparedRelocBinary::extract_checked(
            &pe,
            &graph,
            rtti,
            profile.decode_batch_size(),
            Some(guard),
        )?;
        drop(pe);
        drop(graph);
        drop(symbols);
        drop(addrlib);
        drop(labels);
        Some(prepared)
    } else {
        drop(target_ctx);
        None
    };
    eprintln!(
        "[rosetta] staged target PE ({} funcs, {} RTTI classes) in {:.2}s",
        target_rosetta.function_count(),
        tgt_rtti_len,
        t_tgt.elapsed().as_secs_f64()
    );

    let rosetta = if let (Some(src_reloc), Some(tgt_reloc)) = (source_reloc, target_reloc) {
        let reloc_opts = RelocOptions {
            cross_game: true,
            use_export_names: false,
            progress: true,
            low_ram: profile == MemoryProfile::LowRam,
            ..RelocOptions::default()
        };
        let reloc_report = relocate_prepared(&src_reloc, &tgt_reloc, &reloc_opts);
        drop(src_reloc);
        drop(tgt_reloc);
        rosetta_match_combined(&source_rosetta, &target_rosetta, &reloc_report, opts)
    } else {
        rosetta_match_prepared(&source_rosetta, &target_rosetta, opts)
    };
    drop(source_rosetta);
    drop(target_rosetta);
    guard.check("after rosetta matching")?;

    Ok((rosetta, target_meta))
}

fn cmd_rosetta(
    args: &RosettaArgs,
    global: &GlobalOpts,
    guard: &MemoryGuard,
) -> Result<CommandOutcome, CommandError> {
    eprintln!("{}", format_guard_progress_line("rosetta", guard));

    let spec = RosettaPairSpec {
        source_pe: &args.source_pe,
        target_pe: &args.target_pe,
        source_map: args.source_map.as_deref(),
        source_symbols: &args.source_symbols,
        target_symbols: &args.target_symbols,
        use_exports: args.use_exports,
        use_rtti: args.use_rtti,
        rosetta_only: args.rosetta_only,
        need_target_meta: args.seed_map.is_some(),
    };
    let opts = RosettaOptions {
        filter: args.filter.clone(),
        include_unnamed: args.include_unnamed,
        matched_only: args.matched_only,
        limit: args.limit,
        min_score: args.min_score_bp as f64 / 10_000.0,
        top_k: args.top_k,
        ..RosettaOptions::default()
    };
    let (rosetta, target_meta) = run_rosetta_pair(&spec, &opts, global, guard)?;

    let seed = if let (Some(map_path), Some((tgt_sha, tgt_ib, tgt_ts, tgt_sz))) =
        (&args.seed_map, target_meta)
    {
        let mut map_db = MapDb::open_or_create(map_path)?;
        let batch_id = args
            .batch
            .clone()
            .unwrap_or_else(|| crate::args::fresh_batch("rosetta-seed"));
        let agent_id = args
            .agent
            .clone()
            .unwrap_or_else(|| "callscope-rosetta".to_string());
        let target_label = args.target_label.clone().unwrap_or_else(|| {
            args.target_pe
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("target_build")
                .to_string()
        });
        let req = RosettaSeedRequest {
            target_pe_sha256: tgt_sha,
            target_label,
            target_image_base: tgt_ib,
            target_timestamp: tgt_ts,
            target_size_of_image: tgt_sz,
            min_score: args.seed_min_score_bp as f64 / 10_000.0,
            min_margin: args.seed_min_margin_bp as f64 / 10_000.0,
            agent_id,
            batch_id,
        };
        Some(map_db.seed_rosetta_guesses(&req, &rosetta)?)
    } else {
        None
    };

    let payload = RosettaCommandOutput { rosetta, seed };
    if global.json {
        return Ok(CommandOutcome::ok(to_pretty_json(&payload)?));
    }

    let mut out = String::new();
    let s = &payload.rosetta.summary;
    write_section(
        &mut out,
        &format!(
            "Rosetta Stone Match: {} -> {}",
            args.source_pe.display(),
            args.target_pe.display()
        ),
    );
    write_kv(
        &mut out,
        "Mode",
        if args.rosetta_only {
            "rosetta-only"
        } else {
            "combined (reloc cross-game + rosetta)"
        },
    );
    write_kv(&mut out, "Source Evaluated", s.source_evaluated.to_string());
    write_kv(
        &mut out,
        "Matches (High / Med / Low / Unm)",
        format!(
            "{} / {} / {} / {}",
            s.matched_high_confidence,
            s.matched_medium_confidence,
            s.matched_low_confidence,
            s.unmatched
        ),
    );
    write_kv(
        &mut out,
        "Agreement (Both / Reloc / Dis / Ros)",
        format!(
            "{} / {} / {} / {}",
            s.both_agree, s.reloc_only, s.disagree, s.rosetta_only
        ),
    );
    if !args.rosetta_only {
        out.push_str(
            "  Warning: Medium (reloc_only) matches are unreliable between different games and are never saved automatically.\n",
        );
    }
    if s.target_conflicts_demoted > 0 {
        write_kv(
            &mut out,
            "Target Conflicts Demoted",
            s.target_conflicts_demoted.to_string(),
        );
    }
    write_kv(
        &mut out,
        "Shared RTTI / Rare Strings",
        format!("{} / {}", s.shared_rtti_classes, s.shared_rare_strings),
    );
    write_kv(&mut out, "Elapsed", format!("{} ms", s.elapsed_ms));
    if let Some(sd) = &payload.seed {
        write_kv(
            &mut out,
            "Map Seeded (ai_guess)",
            format!(
                "seeded={}, skipped(not_high={}, target_conflict={}, existing={}, low_score={}, ambiguous={}, unnamed={}), batch={}",
                sd.seeded,
                sd.skipped_not_high,
                sd.skipped_target_conflict,
                sd.skipped_existing,
                sd.skipped_low_score,
                sd.skipped_ambiguous,
                sd.skipped_unnamed,
                sd.batch_id
            ),
        );
    }

    if !payload.rosetta.matches.is_empty() {
        let header = if payload.rosetta.matches.len() < s.source_evaluated {
            format!(
                "Ranked Candidates ({} shown of {} evaluated)",
                payload.rosetta.matches.len(),
                s.source_evaluated
            )
        } else {
            format!("Ranked Candidates ({})", payload.rosetta.matches.len())
        };
        write_section(&mut out, &header);
        let mut tbl = Table::new(&[
            ("Tier", Align::Left),
            ("Src RVA", Align::Right),
            ("Source Name", Align::Left),
            ("Target RVA", Align::Right),
            ("Score", Align::Right),
            ("Margin", Align::Right),
            ("Signals", Align::Left),
        ]);
        for m in &payload.rosetta.matches {
            let src_name = m.source_name.as_deref().unwrap_or("-");
            match (m.confidence, m.agreement) {
                (RosettaConfidence::High, RosettaAgreement::BothAgree) => {
                    let tgt = m
                        .target_rva_hex
                        .as_deref()
                        .or_else(|| m.candidates.first().map(|c| c.target_rva_hex.as_str()))
                        .unwrap_or("-");
                    let ros_sig = m
                        .candidates
                        .first()
                        .map(|c| c.signals.join(", "))
                        .unwrap_or_default();
                    let signals = match &m.reloc_pick {
                        Some(rp) if !ros_sig.is_empty() => {
                            format!("reloc={:.3} | {ros_sig}", rp.score)
                        }
                        Some(rp) => format!("reloc={:.3} ({})", rp.score, rp.evidence),
                        None => ros_sig,
                    };
                    tbl.push_row([
                        "high:both_agree".to_string(),
                        m.source_rva_hex.clone(),
                        truncate_str(src_name, 36),
                        tgt.to_string(),
                        format!("{:.3}", m.top_score),
                        format!("{:.3}", m.margin),
                        truncate_str(&signals, 64),
                    ]);
                }
                (RosettaConfidence::Low, RosettaAgreement::BothAgree) => {
                    let tgt = m
                        .target_rva_hex
                        .as_deref()
                        .or_else(|| m.candidates.first().map(|c| c.target_rva_hex.as_str()))
                        .unwrap_or("-");
                    let ros_sig = m
                        .candidates
                        .first()
                        .map(|c| c.signals.join(", "))
                        .unwrap_or_default();
                    let signals = if ros_sig.is_empty() {
                        "target collision".to_string()
                    } else {
                        format!("target collision | {ros_sig}")
                    };
                    tbl.push_row([
                        "low:both_agree*".to_string(),
                        m.source_rva_hex.clone(),
                        truncate_str(src_name, 36),
                        tgt.to_string(),
                        format!("{:.3}", m.top_score),
                        format!("{:.3}", m.margin),
                        truncate_str(&signals, 64),
                    ]);
                }
                (RosettaConfidence::Medium, RosettaAgreement::RelocOnly) => {
                    let tgt = m
                        .target_rva_hex
                        .as_deref()
                        .or_else(|| m.reloc_pick.as_ref().map(|rp| rp.target_rva_hex.as_str()))
                        .unwrap_or("-");
                    let score = m.reloc_pick.as_ref().map_or(m.top_score, |rp| rp.score);
                    let signals = match &m.reloc_pick {
                        Some(rp) if !rp.evidence.is_empty() => {
                            format!("reloc({:?}): {}", rp.wave, rp.evidence)
                        }
                        Some(rp) => format!("reloc({:?})", rp.wave),
                        None => "reloc_only".to_string(),
                    };
                    tbl.push_row([
                        "med:reloc_only".to_string(),
                        m.source_rva_hex.clone(),
                        truncate_str(src_name, 36),
                        tgt.to_string(),
                        format!("{score:.3}"),
                        "-".to_string(),
                        truncate_str(&signals, 64),
                    ]);
                }
                (_, RosettaAgreement::Disagree) => {
                    let rp_hex = m
                        .reloc_pick
                        .as_ref()
                        .map_or("-", |rp| rp.target_rva_hex.as_str());
                    let rp_score = m.reloc_pick.as_ref().map_or(0.0, |rp| rp.score);
                    let rp_ev = m.reloc_pick.as_ref().map_or("", |rp| rp.evidence.as_str());
                    let c0 = m.candidates.first();
                    let ros_hex = c0.map_or("-", |c| c.target_rva_hex.as_str());
                    let ros_score = c0.map_or(m.top_score, |c| c.score);
                    let ros_sig = c0.map(|c| c.signals.join(", ")).unwrap_or_default();
                    let signals = format!("reloc: {rp_ev} | ros: {ros_sig}");
                    tbl.push_row([
                        "low:disagree".to_string(),
                        m.source_rva_hex.clone(),
                        truncate_str(src_name, 36),
                        format!("reloc={rp_hex}/ros={ros_hex}"),
                        format!("r:{rp_score:.2}/s:{ros_score:.2}"),
                        format!("{:.3}", m.margin),
                        truncate_str(&signals, 64),
                    ]);
                }
                (_, RosettaAgreement::RosettaOnly) => {
                    if let Some(c0) = m.candidates.first() {
                        tbl.push_row([
                            "low:rosetta_only".to_string(),
                            m.source_rva_hex.clone(),
                            truncate_str(src_name, 36),
                            c0.target_rva_hex.clone(),
                            format!("{:.3}", c0.score),
                            format!("{:.3}", m.margin),
                            truncate_str(&c0.signals.join(", "), 64),
                        ]);
                    } else {
                        tbl.push_row([
                            "low:rosetta_only".to_string(),
                            m.source_rva_hex.clone(),
                            truncate_str(src_name, 36),
                            m.target_rva_hex.clone().unwrap_or_else(|| "-".to_string()),
                            format!("{:.3}", m.top_score),
                            format!("{:.3}", m.margin),
                            "(no candidate)".to_string(),
                        ]);
                    }
                }
                _ => {
                    tbl.push_row([
                        "none:unmatched".to_string(),
                        m.source_rva_hex.clone(),
                        truncate_str(src_name, 36),
                        "-".to_string(),
                        "0.000".to_string(),
                        "0.000".to_string(),
                        "(no candidate)".to_string(),
                    ]);
                }
            }
        }
        out.push_str(&tbl.render());
    }

    Ok(CommandOutcome::ok(out))
}

fn fmt_precision(right: usize, wrong: usize) -> String {
    let answered = right + wrong;
    if answered == 0 {
        "-".to_string()
    } else {
        format!("{:.1}%", (100.0 * right as f64) / answered as f64)
    }
}

fn load_rosetta_report_file(path: &Path) -> Result<RosettaReport, CommandError> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read rosetta report `{}`: {e}", path.display()))?;
    let val: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("failed to parse rosetta report JSON `{}`: {e}", path.display()))?;
    if let Some(inner) = val.get("rosetta") {
        serde_json::from_value::<RosettaReport>(inner.clone()).map_err(|e| {
            format!(
                "failed to deserialize `rosetta` field in `{}`: {e}",
                path.display()
            )
            .into()
        })
    } else {
        serde_json::from_value::<RosettaReport>(val).map_err(|e| {
            format!(
                "failed to deserialize RosettaReport from `{}`: {e}",
                path.display()
            )
            .into()
        })
    }
}

fn cmd_rosetta_eval(
    args: &RosettaEvalArgs,
    global: &GlobalOpts,
    guard: &MemoryGuard,
) -> Result<CommandOutcome, CommandError> {
    let pairs_raw = fs::read_to_string(&args.pairs)
        .map_err(|e| format!("failed to read pairs file `{}`: {e}", args.pairs.display()))?;
    let pairs = parse_known_pairs(&pairs_raw)
        .map_err(|e| format!("failed to parse pairs file `{}`: {e}", args.pairs.display()))?;

    let report = if let Some(report_path) = &args.report {
        load_rosetta_report_file(report_path)?
    } else {
        let source_pe = args
            .source_pe
            .as_deref()
            .ok_or_else(|| "missing `<source_pe>` argument".to_string())?;
        let target_pe = args
            .target_pe
            .as_deref()
            .ok_or_else(|| "missing `<target_pe>` argument".to_string())?;
        eprintln!("{}", format_guard_progress_line("rosetta-eval", guard));
        let spec = RosettaPairSpec {
            source_pe,
            target_pe,
            source_map: args.source_map.as_deref(),
            source_symbols: &args.source_symbols,
            target_symbols: &args.target_symbols,
            use_exports: args.use_exports,
            use_rtti: args.use_rtti,
            rosetta_only: args.rosetta_only,
            need_target_meta: false,
        };
        let opts = RosettaOptions {
            filter: None,
            include_unnamed: true,
            matched_only: false,
            limit: None,
            min_score: args.min_score_bp as f64 / 10_000.0,
            top_k: args.top_k,
            ..RosettaOptions::default()
        };
        run_rosetta_pair(&spec, &opts, global, guard)?.0
    };

    let eval = evaluate_rosetta_pairs(&pairs, &report);
    if global.json {
        return Ok(CommandOutcome::ok(to_pretty_json(&eval)?));
    }

    let mut out = String::new();
    write_section(&mut out, "Rosetta Evaluation");
    write_kv(&mut out, "Total Known Pairs", eval.total_pairs.to_string());
    let mut tbl = Table::new(&[
        ("Bucket", Align::Left),
        ("Right", Align::Right),
        ("Wrong", Align::Right),
        ("No Answer", Align::Right),
        ("Precision", Align::Right),
    ]);
    for (label, c) in [
        ("High (both agree)", eval.high),
        ("Medium (reloc_only, unreliable cross-game)", eval.medium),
        ("Low (rosetta only)", eval.low_rosetta_only),
        ("Low (overall)", eval.low),
        ("reloc raw (reference)", eval.reloc_raw),
    ] {
        tbl.push_row([
            label.to_string(),
            c.right.to_string(),
            c.wrong.to_string(),
            c.no_answer.to_string(),
            fmt_precision(c.right, c.wrong),
        ]);
    }
    out.push_str(&tbl.render());
    write_kv(
        &mut out,
        "Low (disagree)",
        format!(
            "total={}, reloc_right={}, rosetta_right={}, neither_right={}",
            eval.low_disagree.total,
            eval.low_disagree.reloc_right,
            eval.low_disagree.rosetta_right,
            eval.low_disagree.neither_right
        ),
    );
    write_kv(&mut out, "No answer (overall)", eval.no_answer.to_string());

    Ok(CommandOutcome::ok(out))
}

// ============================================================================
// 24. papyrus (Step 3)
// ============================================================================

const PAPYRUS_TIER_A_BANNER: &str =
    "[LOCAL-ONLY — D-PIP-34 Tier A: contains raw RVAs; share only summary counts]";

#[derive(Serialize)]
struct PapyrusJoinCommandOutput {
    source_summary: PapyrusScanSummary,
    target_summary: PapyrusScanSummary,
    join: PapyrusJoinReport,
}

fn fmt_papyrus_kind(kind: PapyrusCallbackKind) -> &'static str {
    match kind {
        PapyrusCallbackKind::RealFunction => "real_function",
        PapyrusCallbackKind::SmallWrapper => "small_wrapper",
        PapyrusCallbackKind::Thunk => "thunk",
        PapyrusCallbackKind::Unknown => "unknown",
    }
}

fn fmt_papyrus_pattern(pattern: PapyrusExtractionPattern) -> &'static str {
    match pattern {
        PapyrusExtractionPattern::DirectNativeFunctionCtor => "direct_native_function_ctor",
        PapyrusExtractionPattern::HelperBindCall => "helper_bind_call",
    }
}

fn print_packing_warnings(pe: &Pe64) {
    for w in pe.detect_packing_warnings() {
        eprintln!("warning: {w}");
    }
}

fn apply_papyrus_filter_limit(
    report: &mut PapyrusScanReport,
    filter: Option<&str>,
    limit: Option<usize>,
) {
    if let Some(pat) = filter {
        let pat_lower = pat.to_ascii_lowercase();
        report.functions.retain(|f| {
            f.full_name.to_ascii_lowercase().contains(&pat_lower)
                || f.callback_rva_hex.to_ascii_lowercase().contains(&pat_lower)
        });
    }
    if let Some(n) = limit {
        report.functions.truncate(n);
    }
}

fn apply_papyrus_join_filter_limit(
    join: &mut PapyrusJoinReport,
    filter: Option<&str>,
    limit: Option<usize>,
) {
    if let Some(pat) = filter {
        let pat_lower = pat.to_ascii_lowercase();
        join.pairs.retain(|p| {
            p.full_name.to_ascii_lowercase().contains(&pat_lower)
                || p.source_rva_hex.to_ascii_lowercase().contains(&pat_lower)
                || p.target_rva_hex.to_ascii_lowercase().contains(&pat_lower)
        });
    }
    if let Some(n) = limit {
        join.pairs.truncate(n);
    }
}

fn write_papyrus_symbols(
    guard: &MemoryGuard,
    sym_path: &Path,
    report: &PapyrusScanReport,
) -> Result<(), CommandError> {
    let json = to_pretty_json(&render_symbols_json(report))?;
    write_artifact_file(guard, sym_path, &json)?;
    Ok(())
}

fn cmd_papyrus(
    args: &PapyrusArgs,
    global: &GlobalOpts,
    guard: &MemoryGuard,
) -> Result<CommandOutcome, CommandError> {
    let profile = guard.select_profile();
    eprintln!("{}", format_guard_progress_line("papyrus", guard));

    let Some(target_pe) = &args.join else {
        // Single-PE extraction mode.
        let ctx = AnalysisContext::load_with_profile(
            &args.pe,
            global,
            false,
            guard,
            Some(profile),
        )?;
        print_packing_warnings(&ctx.pe);
        let mut report = extract_papyrus_natives(&ctx.pe, &ctx.graph, &ctx.rtti);
        drop(ctx);

        if let Some(sym_path) = &args.out_symbols {
            write_papyrus_symbols(guard, sym_path, &report)?;
        }

        let total_extracted = report.functions.len();
        apply_papyrus_filter_limit(&mut report, args.filter.as_deref(), args.limit);

        if global.json {
            return Ok(CommandOutcome::ok(to_pretty_json(&report)?));
        }

        let s = &report.summary;
        let mut out = String::new();
        let _ = writeln!(out, "{PAPYRUS_TIER_A_BANNER}");
        write_section(
            &mut out,
            &format!("Papyrus Native Functions: {}", args.pe.display()),
        );
        write_kv(
            &mut out,
            "NativeFunctionBase / Derived RTTI",
            format!(
                "{} / {}",
                s.native_base_classes_found, s.native_derived_classes_found
            ),
        );
        write_kv(
            &mut out,
            "Ctor/Helper Targets",
            s.ctor_or_helper_targets.to_string(),
        );
        write_kv(&mut out, "Candidate Sites", s.candidate_call_sites.to_string());
        write_kv(&mut out, "Extracted", s.extracted_count.to_string());
        write_kv(
            &mut out,
            "Unique Classes / Functions",
            format!("{} / {}", s.unique_classes, s.unique_functions),
        );
        write_kv(
            &mut out,
            "Kinds (real / small_wrapper / thunk / unknown)",
            format!(
                "{} / {} / {} / {}",
                s.real_function_count,
                s.small_wrapper_count,
                s.thunk_count,
                s.unknown_kind_count
            ),
        );
        write_kv(
            &mut out,
            "Skipped (missing_strings / missing_callback / ambiguous)",
            format!(
                "{} / {} / {}",
                s.skipped_missing_strings, s.skipped_missing_callback, s.skipped_ambiguous
            ),
        );
        write_kv(&mut out, "Reliable", s.reliable.to_string());
        write_kv(&mut out, "Note", s.reliability_note.clone());

        if !report.functions.is_empty() {
            let header = if report.functions.len() < total_extracted {
                format!(
                    "Functions ({} shown of {} extracted)",
                    report.functions.len(),
                    total_extracted
                )
            } else {
                format!("Functions ({})", report.functions.len())
            };
            write_section(&mut out, &header);
            let mut tbl = Table::new(&[
                ("Class.Func", Align::Left),
                ("Callback RVA", Align::Right),
                ("Kind", Align::Left),
                ("Insns", Align::Right),
                ("Wrapped", Align::Right),
                ("Pattern", Align::Left),
                ("Latent", Align::Left),
            ]);
            for f in &report.functions {
                tbl.push_row([
                    f.full_name.clone(),
                    f.callback_rva_hex.clone(),
                    fmt_papyrus_kind(f.callback_kind).to_string(),
                    f.callback_insn_count.to_string(),
                    f.wrapped_target_rva_hex
                        .clone()
                        .unwrap_or_else(|| "-".to_string()),
                    fmt_papyrus_pattern(f.pattern).to_string(),
                    if f.is_latent { "yes" } else { "no" }.to_string(),
                ]);
            }
            out.push_str(&tbl.render());
        }

        return Ok(CommandOutcome::ok(out));
    };

    // Dual-PE `--join <target_pe>` mode with sequential staging to bound peak RAM.
    let source_ctx =
        AnalysisContext::load_with_profile(&args.pe, global, false, guard, Some(profile))?;
    print_packing_warnings(&source_ctx.pe);
    let src_rep = extract_papyrus_natives(&source_ctx.pe, &source_ctx.graph, &source_ctx.rtti);
    drop(source_ctx);
    guard.check("after extracting source Papyrus natives")?;

    let target_global = GlobalOpts {
        symbols: vec![],
        map: None,
        cache: None,
        addrlib: None,
        max_ram: global.max_ram,
        max_disk: global.max_disk,
        low_ram: global.low_ram,
        threads: global.threads,
        include_unreferenced: global.include_unreferenced,
        json: global.json,
        out: None,
    };
    let target_ctx = AnalysisContext::load_with_profile(
        target_pe,
        &target_global,
        false,
        guard,
        Some(profile),
    )?;
    print_packing_warnings(&target_ctx.pe);
    let tgt_rep = extract_papyrus_natives(&target_ctx.pe, &target_ctx.graph, &target_ctx.rtti);
    drop(target_ctx);
    guard.check("after extracting target Papyrus natives")?;

    let mut join = join_papyrus_natives(&src_rep, &tgt_rep);
    if let Some(pairs_path) = &args.out_pairs {
        let csv = render_known_pairs_csv(&join);
        write_artifact_file(guard, pairs_path, &csv)?;
    }
    if let Some(sym_path) = &args.out_symbols {
        write_papyrus_symbols(guard, sym_path, &src_rep)?;
    }

    let total_pairs = join.pairs.len();
    apply_papyrus_join_filter_limit(&mut join, args.filter.as_deref(), args.limit);

    let payload = PapyrusJoinCommandOutput {
        source_summary: src_rep.summary,
        target_summary: tgt_rep.summary,
        join,
    };
    if global.json {
        return Ok(CommandOutcome::ok(to_pretty_json(&payload)?));
    }

    let mut out = String::new();
    let _ = writeln!(out, "{PAPYRUS_TIER_A_BANNER}");
    write_section(
        &mut out,
        &format!(
            "Papyrus Native Function Join: {} -> {}",
            args.pe.display(),
            target_pe.display()
        ),
    );
    write_kv(
        &mut out,
        "Source Extracted / Reliable",
        format!(
            "{} / {}",
            payload.source_summary.extracted_count, payload.source_summary.reliable
        ),
    );
    write_kv(
        &mut out,
        "Target Extracted / Reliable",
        format!(
            "{} / {}",
            payload.target_summary.extracted_count, payload.target_summary.reliable
        ),
    );
    write_kv(
        &mut out,
        "Source Found / Target Found",
        format!("{} / {}", payload.join.source_found, payload.join.target_found),
    );
    write_kv(
        &mut out,
        "Shared (1:1 unique)",
        payload.join.shared_count.to_string(),
    );
    write_kv(
        &mut out,
        "Source Only / Target Only",
        format!("{} / {}", payload.join.source_only, payload.join.target_only),
    );

    if !payload.join.pairs.is_empty() {
        let header = if payload.join.pairs.len() < total_pairs {
            format!(
                "Shared Pairs ({} shown of {} shared)",
                payload.join.pairs.len(),
                total_pairs
            )
        } else {
            format!("Shared Pairs ({})", payload.join.pairs.len())
        };
        write_section(&mut out, &header);
        let mut tbl = Table::new(&[
            ("Class.Func", Align::Left),
            ("Source RVA", Align::Right),
            ("Source Kind", Align::Left),
            ("Target RVA", Align::Right),
            ("Target Kind", Align::Left),
        ]);
        for p in &payload.join.pairs {
            tbl.push_row([
                p.full_name.clone(),
                p.source_rva_hex.clone(),
                fmt_papyrus_kind(p.source_kind).to_string(),
                p.target_rva_hex.clone(),
                fmt_papyrus_kind(p.target_kind).to_string(),
            ]);
        }
        out.push_str(&tbl.render());
    }

    Ok(CommandOutcome::ok(out))
}

/// Progress log used by `dump --mode c|both`. Workers append from several threads, and cannot
/// return an error themselves, so the first one is kept for the end of the run.
struct ProgressLogSink {
    state: std::sync::Mutex<(ProgressLogWriter, Option<String>)>,
}

impl ProgressLogSink {
    fn new(writer: ProgressLogWriter) -> Self {
        Self {
            state: std::sync::Mutex::new((writer, None)),
        }
    }

    fn append(&self, ev: &ProgressEvent) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let (writer, first_error) = &mut *state;
        if let Err(e) = writer.append(ev) {
            first_error.get_or_insert_with(|| e.to_string());
        }
    }

    fn first_error(&self) -> Option<String> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .1
            .clone()
    }
}

/// Describe one finished decompiler job as a progress row.
fn decomp_progress_event(df: &DecompiledFunction, size_bytes: Option<u32>) -> ProgressEvent {
    let is_icf_twin = df.deduped_from_rva.is_some();
    let has_code = df.c_code.as_deref().is_some_and(|c| !c.trim().is_empty());
    let (status, cause, note) = match df.status {
        DecompStatus::Ok if has_code => (FinishStatus::Decompiled, None, df.signature.clone()),
        DecompStatus::Ok => (
            FinishStatus::Failed,
            Some("decomp_error"),
            Some("Worker returned no C output".into()),
        ),
        DecompStatus::DedupedIcf { canonical_rva } if has_code => (
            FinishStatus::Decompiled,
            None,
            Some(format!("ICF twin of 0x{canonical_rva:x}")),
        ),
        // Defensive fallback if a caller passes DedupedIcf without code.
        DecompStatus::DedupedIcf { canonical_rva } => (
            FinishStatus::Failed,
            Some("icf_source_failed"),
            Some(format!(
                "ICF twin of 0x{canonical_rva:x}, which failed: {}",
                df.error.as_deref().unwrap_or("no code was produced")
            )),
        ),
        DecompStatus::TimedOut => (
            FinishStatus::Failed,
            Some(if is_icf_twin {
                "icf_source_failed"
            } else {
                "timeout"
            }),
            df.error.clone(),
        ),
        DecompStatus::Crashed => (
            FinishStatus::Failed,
            Some(if is_icf_twin {
                "icf_source_failed"
            } else {
                "crashed"
            }),
            df.error.clone(),
        ),
        DecompStatus::Error => (
            FinishStatus::Failed,
            Some(if is_icf_twin {
                "icf_source_failed"
            } else {
                "decomp_error"
            }),
            df.error.clone(),
        ),
    };
    let mut ev = ProgressEvent::new(df.primary_rva, status);
    ev.c_output = status == FinishStatus::Decompiled;
    ev.name = Some(df.name.clone());
    ev.size_bytes = size_bytes;
    ev.diff_cause = cause.map(ToOwned::to_owned);
    ev.tool = Some("callscope-dump".to_string());
    ev.agent = df.worker_pid.map(|pid| format!("worker-{pid}"));
    ev.elapsed_ms = Some(df.elapsed_ms);
    ev.note = note;
    ev
}

fn build_pe_view_seed(
    pe_path: &Path,
    global: &GlobalOpts,
    guard: &MemoryGuard,
) -> Result<PeViewSeed, CommandError> {
    // Do not overlay `--map` statically onto PE symbols; `view` loads and watches `--map` live.
    let mut load_global = global.clone();
    load_global.map = None;
    let ctx = AnalysisContext::load_with_profile(pe_path, &load_global, false, guard, None)?;
    print_packing_warnings(&ctx.pe);
    let pe_sha256 = Some(ctx.pe.sha256_hex());
    let binary_name = pe_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| pe_path.display().to_string());

    // Sort vtables deterministically (primary first, lowest subobject offset, class name, RVA)
    // to match CacheDb::live_catalog's class ownership order.
    let mut sorted_vtables: Vec<&VtableInfo> = ctx.rtti.vtables.iter().collect();
    sorted_vtables.sort_by(|a, b| {
        b.is_primary
            .cmp(&a.is_primary)
            .then_with(|| a.subobject_offset.cmp(&b.subobject_offset))
            .then_with(|| a.class_name.cmp(&b.class_name))
            .then_with(|| a.vtable_rva.cmp(&b.vtable_rva))
    });

    let mut class_by_rva: HashMap<u32, String> = HashMap::new();
    let mut vtable_slots: HashMap<u32, Vec<String>> = HashMap::new();
    for vt in sorted_vtables {
        for slot in &vt.slots {
            let target = slot.resolved_target_rva;
            class_by_rva
                .entry(target)
                .or_insert_with(|| vt.class_name.clone());
            let lbl = if vt.subobject_offset == 0 {
                format!("{}::slot_{}", vt.class_name, slot.index)
            } else {
                format!(
                    "{}+0x{:x}::slot_{}",
                    vt.class_name, vt.subobject_offset, slot.index
                )
            };
            let list = vtable_slots.entry(target).or_default();
            if list.len() < 32 {
                list.push(lbl);
            }
        }
    }

    let mut functions = Vec::with_capacity(ctx.graph.functions.len());
    for gf in &ctx.graph.functions {
        let name = ctx.symbols.name_at(gf.primary_rva).map(ToOwned::to_owned);
        let disp = name
            .clone()
            .unwrap_or_else(|| format!("sub_{:x}", gf.primary_rva));
        functions.push(CacheFunctionCatalogRow {
            primary_rva: gf.primary_rva,
            name,
            display_name: disp,
            size_bytes: gf.size_bytes,
            insn_count: gf.insn_count,
            is_thunk: gf.is_thunk,
            has_cold_chunks: gf.chunks.len() > 1,
            callers_count: ctx.graph.callers(gf.primary_rva).len() as u32,
            callees_count: ctx.graph.callees(gf.primary_rva, 1).len() as u32,
            provenance: gf.provenance.as_str().to_string(),
            class_name: class_by_rva.get(&gf.primary_rva).cloned(),
        });
    }

    let mut edges_by_caller: HashMap<u32, Vec<CacheEdgeBrief>> = HashMap::new();
    let mut edges_by_callee: HashMap<u32, Vec<CacheEdgeBrief>> = HashMap::new();
    for edge in &ctx.graph.call_edges {
        let callee_disp = edge
            .import
            .as_ref()
            .map(|imp| imp.display_name())
            .or_else(|| ctx.symbols.name_at(edge.callee_rva).map(ToOwned::to_owned))
            .unwrap_or_else(|| format!("sub_{:x}", edge.callee_rva));
        let caller_disp = ctx
            .symbols
            .name_at(edge.caller_rva)
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("sub_{:x}", edge.caller_rva));
        let list_out = edges_by_caller.entry(edge.caller_rva).or_default();
        if list_out.len() < 40 {
            list_out.push(CacheEdgeBrief {
                rva: edge.callee_rva,
                rva_hex: format!("0x{:x}", edge.callee_rva),
                display_name: callee_disp,
                kind: format!("{:?}", edge.kind),
            });
        }
        let list_in = edges_by_callee.entry(edge.callee_rva).or_default();
        if list_in.len() < 40 {
            list_in.push(CacheEdgeBrief {
                rva: edge.caller_rva,
                rva_hex: format!("0x{:x}", edge.caller_rva),
                display_name: caller_disp,
                kind: format!("{:?}", edge.kind),
            });
        }
    }

    Ok(PeViewSeed {
        binary_name,
        image_base: ctx.pe.image_base,
        pe_sha256,
        functions,
        edges_by_caller,
        edges_by_callee,
        vtable_slots,
    })
}

fn cmd_view(
    args: &ViewArgs,
    global: &GlobalOpts,
    guard: &MemoryGuard,
) -> Result<CommandOutcome, CommandError> {
    // With `--db`, the function list comes from the database and `--pe` only says which program it is.
    let pe_sha256 = match (&args.db, &args.pe) {
        (Some(_), Some(pe_path)) => Some(read_pe_build_meta(pe_path, None)?.sha256),
        _ => None,
    };
    let cfg = LiveViewConfig {
        db: args.db.clone(),
        map: args.map.clone().or_else(|| global.map.clone()),
        progress: args.progress.clone(),
        c2_json: args.c2_json.clone(),
        pe: args.pe.clone(),
        pe_sha256,
        bind: args.bind.clone(),
        allow_lan: args.allow_lan,
        port: args.port,
        poll_ms: args.poll_ms,
        open_browser: args.open,
        snapshot_include_unstarted: args.snapshot_include_unstarted,
    };

    let pe_seed = if cfg.db.is_none() {
        if let Some(pe_path) = &cfg.pe {
            Some(build_pe_view_seed(pe_path, global, guard)?)
        } else {
            None
        }
    } else {
        None
    };

    if let Some(snap_path) = &args.snapshot_html {
        let html = build_snapshot_html(&cfg, pe_seed).map_err(CommandError::Message)?;
        if html.len() > 50 * 1024 * 1024 {
            eprintln!(
                "warning: offline snapshot HTML is {} ({} bytes), which may be slow to open in a browser; omit --snapshot-include-unstarted or use `callscope view` live mode for very large binaries",
                format_bytes(html.len() as u64),
                html.len()
            );
        }
        guard
            .write_file_checked(snap_path, html.as_bytes())
            .map_err(map_write_err)?;
        if global.json {
            return Ok(CommandOutcome::ok(to_pretty_json(&serde_json::json!({
                "snapshot_html": snap_path.display().to_string(),
                "bytes": html.len(),
            }))?));
        }
        return Ok(CommandOutcome::ok(format!(
            "Wrote offline live-view snapshot to {} ({} bytes)\n",
            snap_path.display(),
            html.len()
        )));
    }

    run_server_blocking(cfg, pe_seed).map_err(CommandError::Message)?;
    Ok(CommandOutcome::ok(String::new()))
}

fn cmd_progress(
    args: &ProgressArgs,
    global: &GlobalOpts,
    _guard: &MemoryGuard,
) -> Result<CommandOutcome, CommandError> {
    match args {
        ProgressArgs::Log {
            file,
            rva,
            status,
            name,
            class_name,
            size_bytes,
            matched_bytes,
            diff_bytes,
            diff_insns,
            cause,
            tool,
            agent,
            compiler,
            elapsed_ms,
            note,
        } => {
            // Hexadecimal with or without `0x`, like `dump`, the log file and `import-c2`.
            let parsed_rva = u32::try_from(parse_u64_addr(rva, true)?)
                .map_err(|_| format!("`<rva>` {rva} does not fit in 32 bits"))?;
            let parsed_status = FinishStatus::parse(status)?;
            let mut ev = ProgressEvent::new(parsed_rva, parsed_status);
            ev.name = name.clone();
            ev.class_name = class_name.clone();
            ev.size_bytes = *size_bytes;
            ev.matched_bytes = *matched_bytes;
            ev.diff_bytes = *diff_bytes;
            ev.diff_insns = *diff_insns;
            ev.diff_cause = cause.clone();
            ev.tool = tool.clone();
            ev.agent = agent.clone();
            ev.compiler = compiler.clone();
            ev.elapsed_ms = *elapsed_ms;
            ev.note = note.clone();
            ev = ev.normalize();
            append_progress_event(file, &ev)?;
            if global.json {
                return Ok(CommandOutcome::ok(to_pretty_json(&ev)?));
            }
            Ok(CommandOutcome::ok(format!(
                "logged {} {} -> {} (byte_match={})\n",
                ev.rva_hex,
                ev.name.as_deref().unwrap_or(""),
                ev.status.as_str(),
                ev.byte_match
                    .map(|b| if b { "true" } else { "false" })
                    .unwrap_or("n/a")
            )))
        }
        ProgressArgs::ImportC2 {
            input,
            out_file,
            image_base,
            compiler,
            tool,
        } => {
            let bytes = fs::read(input).map_err(|e| {
                CommandError::Message(format!("failed to read `{}`: {e}", input.display()))
            })?;
            let text = decode_utf8_no_bom(&bytes)?;
            let (events, skipped) = import_c2scope_json_detailed(
                text,
                *image_base,
                compiler.as_deref(),
                tool.as_deref(),
            )?;
            let mut log = ProgressLogWriter::open(out_file)?;
            let written = log.write_batch(&events)?;
            let summary = summarize_progress(&events);
            if global.json {
                return Ok(CommandOutcome::ok(to_pretty_json(&serde_json::json!({
                    "imported": written,
                    "skipped": skipped,
                    "out_file": out_file.display().to_string(),
                    "summary": summary,
                }))?));
            }
            let skipped_note = if skipped > 0 {
                format!(", skipped={skipped}")
            } else {
                String::new()
            };
            Ok(CommandOutcome::ok(format!(
                "Imported {} event(s) from {} into {} (byte_exact={} near_miss={} build_error={} failed={}{})\n",
                written,
                input.display(),
                out_file.display(),
                summary.byte_exact + summary.byte_exact_asm,
                summary.near_miss,
                summary.build_error,
                summary.failed,
                skipped_note,
            )))
        }
        ProgressArgs::Summary { file } => {
            if !file.exists() {
                return Err(CommandError::Message(format!(
                    "progress log `{}` does not exist",
                    file.display()
                )));
            }
            let (events, skipped_lines) = read_all_progress_events(file)?;
            if events.is_empty() && skipped_lines > 0 {
                return Err(CommandError::Message(format!(
                    "`{}` is not a readable progress log: none of its {skipped_lines} lines could be used",
                    file.display()
                )));
            }
            let mut summary = summarize_progress(&events);
            summary.skipped_lines = skipped_lines;
            if global.json {
                return Ok(CommandOutcome::ok(to_pretty_json(&summary)?));
            }
            let mut out = String::new();
            write_section(&mut out, "Progress Summary");
            write_kv(&mut out, "File", file.display().to_string());
            write_kv(&mut out, "Total Events", summary.total_events.to_string());
            if skipped_lines > 0 {
                write_kv(
                    &mut out,
                    "Skipped Lines",
                    format!("{skipped_lines} (unreadable, not counted below)"),
                );
            }
            write_kv(
                &mut out,
                "Tracked Functions",
                summary.tracked_functions.to_string(),
            );
            write_kv(
                &mut out,
                "Assembly Output",
                format!("{} ({} bytes)", summary.with_disassembly, summary.with_disassembly_bytes),
            );
            write_kv(
                &mut out,
                "C Output",
                format!("{} ({} bytes)", summary.with_c_output, summary.with_c_output_bytes),
            );
            write_kv(
                &mut out,
                "With Source",
                format!("{} ({:.1}% of tracked)", summary.with_source, summary.drafted_pct),
            );
            write_kv(
                &mut out,
                "Compared",
                format!("{} ({:.1}% of tracked)", summary.match_checked, summary.compared_pct),
            );
            write_kv(
                &mut out,
                "Byte-Exact",
                format!(
                    "{} (asm/goto: {})",
                    summary.byte_exact + summary.byte_exact_asm,
                    summary.byte_exact_asm
                ),
            );
            write_kv(
                &mut out,
                "Not Byte-Exact",
                format!(
                    "{} (near={} equiv={} build={})",
                    summary.not_byte_exact,
                    summary.near_miss,
                    summary.equiv_nonmatching,
                    summary.build_error
                ),
            );
            write_kv(
                &mut out,
                "Exact Rate (compared)",
                format!("{:.1}%", summary.byte_exact_rate_pct),
            );
            write_kv(&mut out, "Drafts Not Compared", summary.decompiled.to_string());
            write_kv(&mut out, "Tool Failed", summary.failed.to_string());
            write_kv(&mut out, "In Progress", summary.in_progress.to_string());
            Ok(CommandOutcome::ok(out))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bracket_selector_splits_cleanly() {
        assert_eq!(split_bracket_selector("Derived[BaseB]"), ("Derived", Some("BaseB")));
        assert_eq!(split_bracket_selector("vftable[+0x10]"), ("vftable", Some("+0x10")));
        assert_eq!(split_bracket_selector("Derived"), ("Derived", None));
    }

    #[test]
    fn strategy_parser_handles_canonical_and_short_forms() {
        assert_eq!(parse_strategy_str("VtableSwap").unwrap(), StrategyKind::VtableSwap);
        assert_eq!(parse_strategy_str("inline_14b").unwrap(), StrategyKind::InlineDetour14B);
        assert_eq!(parse_strategy_str("iat").unwrap(), StrategyKind::IatHook);
        assert!(parse_strategy_str("bogus").is_err());
    }

    fn temp_file(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("callscope_cmd_{}_{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir.join("log.jsonl")
    }

    fn run_args(args: &[&str]) -> Result<CommandOutcome, CommandError> {
        let crate::args::CliAction::Run { global, command } =
            crate::args::parse_args(args.iter().copied()).unwrap()
        else {
            panic!("expected a command");
        };
        execute(*command, &global, &MemoryGuard::from_spec(pe64::MemoryLimitSpec::Auto, Some(1)))
    }

    #[test]
    fn progress_log_reads_bare_addresses_as_hex() {
        let path = temp_file("hex");
        let p = path.to_str().unwrap();
        for rva in ["1180", "0x1180", "1a"] {
            assert!(run_args(&["progress", "log", p, rva, "byte_exact"]).is_ok());
        }
        assert!(run_args(&["progress", "log", p, "0x100000000", "byte_exact"]).is_err());
        let text = fs::read_to_string(&path).unwrap();
        let rvas: Vec<u64> = text
            .lines()
            .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()["rva"].as_u64().unwrap())
            .collect();
        assert_eq!(rvas, [0x1180, 0x1180, 0x1a]);
    }

    #[test]
    fn progress_summary_counts_unreadable_lines_instead_of_stopping() {
        let path = temp_file("bad");
        let p = path.to_str().unwrap();
        fs::write(&path, "{\"rva\":\"0x10\",\"status\":\"byte_exact\"}\n{broken\nnot json\n").unwrap();
        let json = run_args(&["progress", "summary", p, "--json"]).expect("summary").output;
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!((v["byte_exact"].as_u64(), v["skipped_lines"].as_u64()), (Some(1), Some(2)));
        let text = run_args(&["progress", "summary", p]).expect("summary").output;
        assert!(text.contains("Skipped Lines"), "{text}");
        fs::write(&path, "not a log\nat all\n").unwrap();
        assert!(run_args(&["progress", "summary", p]).is_err(), "nothing was readable");
    }

    #[test]
    fn c_output_requires_nonempty_code_and_a_successful_worker_result() {
        for (status, code, has_c) in [
            (DecompStatus::Ok, Some("void f() {}"), true),
            (DecompStatus::Ok, Some(" \n"), false),
            (DecompStatus::Ok, None, false),
            (DecompStatus::TimedOut, Some("partial"), false),
            (DecompStatus::DedupedIcf { canonical_rva: 1 }, Some(" "), false),
        ] {
            let ev = decomp_progress_event(&finished(status, code), Some(17));
            assert_eq!(ev.c_output, has_c);
            assert!(!ev.asm_output);
            assert_eq!(ev.status == FinishStatus::Failed, !has_c);
            assert_eq!(ev.byte_match, None);
        }
    }

    fn finished(status: DecompStatus, c_code: Option<&str>) -> DecompiledFunction {
        DecompiledFunction {
            primary_rva: 0x2000,
            primary_rva_hex: "0x2000".to_string(),
            va: 0x1_4000_2000,
            va_hex: "0x140002000".to_string(),
            name: "sub_2000".to_string(),
            status,
            c_code: c_code.map(ToOwned::to_owned),
            signature: None,
            param_count: None,
            discovered_callees: Vec::new(),
            c_ranges: Vec::new(),
            switch_tables: Vec::new(),
            warnings: Vec::new(),
            elapsed_ms: 1,
            deduped_from_rva: None,
            worker_pid: None,
            error: c_code.is_none().then(|| "timed out after 5 s".to_string()),
        }
    }

    #[test]
    fn copies_of_a_failed_function_are_logged_as_failed() {
        let twin = DecompStatus::DedupedIcf { canonical_rva: 0x1000 };
        let ok = decomp_progress_event(&finished(twin.clone(), Some("int f();")), Some(8));
        assert_eq!(ok.status, FinishStatus::Decompiled);
        assert_eq!(ok.diff_cause, None);
        assert!(ok.note.as_deref().unwrap_or("").contains("0x1000"));

        let failed_legacy = decomp_progress_event(&finished(twin, None), Some(8));
        assert_eq!(failed_legacy.status, FinishStatus::Failed);
        assert_eq!(failed_legacy.diff_cause.as_deref(), Some("icf_source_failed"));
        let note = failed_legacy.note.unwrap();
        assert!(note.contains("0x1000") && note.contains("timed out"), "{note}");

        let mut twin_timeout = finished(DecompStatus::TimedOut, None);
        twin_timeout.deduped_from_rva = Some(0x1000);
        let failed_pool = decomp_progress_event(&twin_timeout, Some(8));
        assert_eq!(failed_pool.status, FinishStatus::Failed);
        assert_eq!(failed_pool.diff_cause.as_deref(), Some("icf_source_failed"));

        let direct_timeout = decomp_progress_event(&finished(DecompStatus::TimedOut, None), Some(8));
        assert_eq!(direct_timeout.status, FinishStatus::Failed);
        assert_eq!(direct_timeout.diff_cause.as_deref(), Some("timeout"));
    }

    #[test]
    fn progress_summary_fails_on_missing_file() {
        let missing = temp_file("missing_summary");
        let _ = fs::remove_file(&missing);
        let err = run_args(&["progress", "summary", missing.to_str().unwrap()])
            .expect_err("missing log must fail");
        match err {
            CommandError::Message(msg) => assert!(msg.contains("does not exist"), "{msg}"),
            other => panic!("expected CommandError::Message, got {other:?}"),
        }
    }

    #[test]
    fn progress_log_sink_reports_write_errors() {
        let path = temp_file("sink");
        let dir = path.parent().unwrap();
        assert!(ProgressLogWriter::open(dir).is_err(), "a folder is not a log");

        let sink = ProgressLogSink::new(ProgressLogWriter::open(&path).expect("open"));
        sink.append(&ProgressEvent::new(1, FinishStatus::Decompiled));
        assert!(sink.first_error().is_none());

        // A file that can only be read stands in for a disk that fills up.
        let read_only = fs::File::open(&path).unwrap();
        let sink = ProgressLogSink::new(ProgressLogWriter::from_file(&path, read_only));
        sink.append(&ProgressEvent::new(2, FinishStatus::Decompiled));
        assert!(sink.first_error().is_some());
    }
}
