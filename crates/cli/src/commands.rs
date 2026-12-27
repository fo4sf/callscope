//! Target resolution and execution of all 15 `callscope` subcommands.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use addrlib::{
    diff_addrlibs, generate_cpp_guard_header, validate_addrlib, verify_contracts, AddrLib,
    AddrLibDiffReport, AddrLibFormat, AddrLibIssue, AddrLibValidationReport, ContractManifest,
    ContractReport, IssueSeverity,
};
use export::{
    check_clean_room_leaks, export_dot, export_html, export_mermaid_calls, export_mermaid_rtti,
    export_safe_summary_json, export_safe_summary_markdown, CallMapBundle, DiagramOptions,
};
use graph::{
    CallEdge, CallGraph, CallGraphSummary, CallKind, DataPtrXref, DataXref, IndirectKind,
    ReachableNode, XrefKind,
};
use hookaudit::{
    audit_callsite, audit_function, generate_signature_with_rtti, parse_pattern,
    scan_parsed_pattern, CallsiteAuditReport, DetourAudit, HookAuditReport, SignatureOptions,
    StrategyKind, StrategyTargets, Verdict,
};
use pe64::{EhKind, Pe64, PeSummary, SectionInfo, SymbolTable, UnwindInfo};
use reloc::{
    relocate_binaries, relocate_hooks, HookPortfolioReport, HookRelocVerdict, HookSpec,
    RelocOptions, RelocReport, RelocStatus, VtableDiff, VtableSlotStatus,
};
use rtti::{
    ClassInfo, RttiIndex, RttiSummary, SlotOverride, VcallConfidence, VcallResolution, VtableInfo,
    VtableSlotRef,
};
use serde::Serialize;
use serde_json::Value;
use trace::{
    merge_trace, parse_trace_jsonl_file, unwind_minidump_with_symbols, EdgeProvenance,
    HookCoverageReport, MergedCallGraph, MergedEdge, MergedGraphSummary, Minidump, UnwindOptions,
    UnwindReport,
};

use crate::args::{
    parse_u32_auto, AddrlibCheckArgs, CalleesArgs, CallersArgs, Command, ExportArgs, FuncsArgs,
    GlobalOpts, HookArgs, InfoArgs, MergeTraceArgs, PathArgs, RelocArgs, RttiArgs, SigArgs,
    UnwindDumpArgs, VcallArgs, XrefsArgs,
};
use crate::format::{
    display_name, escape_display_string, fmt_eh_kind, fmt_hex_bytes, fmt_opt_rva, fmt_rva,
    fmt_section_perms, fmt_signed_hex, fmt_va, opt_symbol_name, truncate_str, write_kv,
    write_section, Align, Table,
};

/// Result of running a CLI subcommand, pairing rendered output with an exit code.
#[derive(Debug, Clone)]
pub struct CommandOutcome {
    pub output: String,
    pub exit_code: u8,
}

impl CommandOutcome {
    fn ok(output: String) -> Self {
        Self {
            output,
            exit_code: 0,
        }
    }

    fn with_code(output: String, exit_code: u8) -> Self {
        Self { output, exit_code }
    }
}

/// Shared static analysis state loaded for a single target PE32+ image.
pub struct AnalysisContext {
    pub pe: Pe64,
    pub graph: CallGraph,
    pub rtti: RttiIndex,
    pub symbols: SymbolTable,
    pub addrlib: Option<AddrLib>,
}

impl AnalysisContext {
    pub fn load(pe_path: &Path, global: &GlobalOpts) -> Result<Self, String> {
        Self::load_with_vcalls(pe_path, global, true)
    }

    pub fn load_without_vcalls(pe_path: &Path, global: &GlobalOpts) -> Result<Self, String> {
        Self::load_with_vcalls(pe_path, global, false)
    }

    pub fn load_with_vcalls(
        pe_path: &Path,
        global: &GlobalOpts,
        resolve_vcalls: bool,
    ) -> Result<Self, String> {
        let pe = Pe64::open(pe_path)
            .map_err(|e| format!("failed to load PE `{}`: {e}", pe_path.display()))?;
        let graph = CallGraph::build(&pe);
        let rtti = if resolve_vcalls {
            RttiIndex::scan(&pe, &graph)
        } else {
            RttiIndex::scan_without_vcalls(&pe, &graph)
        };
        let mut symbols = pe.symbol_table();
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
        Ok(Self {
            pe,
            graph,
            rtti,
            symbols,
            addrlib,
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
        display_name(rva, &self.pe, &self.rtti, &self.symbols, self.addrlib.as_ref())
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

/// Dispatch a parsed [`Command`] with [`GlobalOpts`].
pub fn execute(command: Command, global: &GlobalOpts) -> Result<CommandOutcome, String> {
    match command {
        Command::Info(args) => cmd_info(&args, global),
        Command::Funcs(args) => cmd_funcs(&args, global),
        Command::Callers(args) => cmd_callers(&args, global),
        Command::Callees(args) => cmd_callees(&args, global),
        Command::Path(args) => cmd_path(&args, global),
        Command::Xrefs(args) => cmd_xrefs(&args, global),
        Command::Rtti(args) => cmd_rtti(&args, global),
        Command::Vcall(args) => cmd_vcall(&args, global),
        Command::Hook(args) => cmd_hook(&args, global),
        Command::Sig(args) => cmd_sig(&args, global),
        Command::Reloc(args) => cmd_reloc(&args, global),
        Command::UnwindDump(args) => cmd_unwind_dump(&args, global),
        Command::MergeTrace(args) => cmd_merge_trace(&args, global),
        Command::AddrlibCheck(args) => cmd_addrlib_check(&args, global),
        Command::Export(args) => cmd_export(&args, global),
    }
}

fn to_pretty_json<T: Serialize>(value: &T) -> Result<String, String> {
    serde_json::to_string_pretty(value)
        .map_err(|e| format!("failed to serialize JSON output: {e}"))
}

fn write_artifact_file(path: &Path, content: &str) -> Result<usize, String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                format!("failed to create directory `{}`: {e}", parent.display())
            })?;
        }
    }
    fs::write(path, content)
        .map_err(|e| format!("failed to write `{}`: {e}", path.display()))?;
    Ok(content.len())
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
}

fn cmd_info(args: &InfoArgs, global: &GlobalOpts) -> Result<CommandOutcome, String> {
    let ctx = AnalysisContext::load(&args.pe, global)?;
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

    let payload = InfoOutput {
        binary: args.pe.display().to_string(),
        pe: pe_sum.clone(),
        eh_function_count,
        max_exec_entropy,
        warnings: warnings.clone(),
        sections: ctx.pe.sections.clone(),
        graph: graph_sum.clone(),
        rtti: rtti_sum.clone(),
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

fn cmd_funcs(args: &FuncsArgs, global: &GlobalOpts) -> Result<CommandOutcome, String> {
    let ctx = AnalysisContext::load_without_vcalls(&args.pe, global)?;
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

fn cmd_callers(args: &CallersArgs, global: &GlobalOpts) -> Result<CommandOutcome, String> {
    let ctx = AnalysisContext::load_without_vcalls(&args.pe, global)?;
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

fn cmd_callees(args: &CalleesArgs, global: &GlobalOpts) -> Result<CommandOutcome, String> {
    let ctx = AnalysisContext::load(&args.pe, global)?;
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

fn cmd_path(args: &PathArgs, global: &GlobalOpts) -> Result<CommandOutcome, String> {
    let ctx = AnalysisContext::load_with_vcalls(&args.pe, global, args.trace.is_some())?;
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

fn cmd_xrefs(args: &XrefsArgs, global: &GlobalOpts) -> Result<CommandOutcome, String> {
    let ctx = AnalysisContext::load_without_vcalls(&args.pe, global)?;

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

fn cmd_rtti(args: &RttiArgs, global: &GlobalOpts) -> Result<CommandOutcome, String> {
    let ctx = AnalysisContext::load_without_vcalls(&args.pe, global)?;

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
struct VcallOutput {
    count: usize,
    slot_offset_filter: Option<u32>,
    func_filter: Option<u32>,
    class_filter: Option<String>,
    vcalls: Vec<VcallResolution>,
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

fn cmd_vcall(args: &VcallArgs, global: &GlobalOpts) -> Result<CommandOutcome, String> {
    let ctx = AnalysisContext::load(&args.pe, global)?;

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

    let vcalls: Vec<VcallResolution> = ctx
        .rtti
        .vcall_resolutions
        .iter()
        .filter_map(|vc| {
            if let Some(off) = slot_offset_filter {
                if vc.slot_offset != off {
                    return None;
                }
            }
            if let Some(fn_rva) = func_filter {
                if vc.caller_rva != fn_rva {
                    return None;
                }
            }
            if let Some(pat) = &class_lower {
                let narrowed_hit = vc
                    .narrowed_root_classes()
                    .iter()
                    .any(|n| n.to_ascii_lowercase().contains(pat));
                if !vc.candidates_truncated {
                    let cand_hit = vc.candidates.iter().any(|c| {
                        c.class_name.to_ascii_lowercase().contains(pat)
                            || c.mangled_class_name.to_ascii_lowercase().contains(pat)
                    });
                    if !narrowed_hit && !cand_hit {
                        return None;
                    }
                    return Some(vc.clone());
                }
                let matched: Vec<_> = ctx
                    .rtti
                    .vcall_candidates(vc)
                    .into_iter()
                    .filter(|c| {
                        c.class_name.to_ascii_lowercase().contains(pat)
                            || c.mangled_class_name.to_ascii_lowercase().contains(pat)
                    })
                    .collect();
                if !narrowed_hit && matched.is_empty() {
                    return None;
                }
                let mut out_vc = vc.clone();
                if !matched.is_empty() {
                    let total = out_vc.candidate_count().max(matched.len());
                    out_vc.total_candidate_count = total;
                    out_vc.candidates = matched;
                    out_vc.candidates_truncated = out_vc.candidates.len() < total;
                }
                return Some(out_vc);
            }
            if func_filter.is_some() && vc.candidates_truncated {
                let mut out_vc = vc.clone();
                let mut expanded = ctx.rtti.vcall_candidates(vc);
                let total = out_vc.candidate_count().max(expanded.len());
                expanded.truncate(256);
                out_vc.total_candidate_count = total;
                out_vc.candidates = expanded;
                out_vc.candidates_truncated = out_vc.candidates.len() < total;
                return Some(out_vc);
            }
            Some(vc.clone())
        })
        .collect();

    let payload = VcallOutput {
        count: vcalls.len(),
        slot_offset_filter,
        func_filter,
        class_filter: args.class_pat.clone(),
        vcalls,
    };

    if global.json {
        return Ok(CommandOutcome::ok(to_pretty_json(&payload)?));
    }

    let mut out = String::new();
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
            narrowed_roots.join(", ")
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

fn cmd_hook(args: &HookArgs, global: &GlobalOpts) -> Result<CommandOutcome, String> {
    let ctx = AnalysisContext::load_with_vcalls(&args.pe, global, args.callsite)?;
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

fn cmd_sig(args: &SigArgs, global: &GlobalOpts) -> Result<CommandOutcome, String> {
    let ctx = AnalysisContext::load_without_vcalls(&args.pe, global)?;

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

fn cmd_reloc(args: &RelocArgs, global: &GlobalOpts) -> Result<CommandOutcome, String> {
    let mut old_global = global.clone();
    old_global.symbols.extend(args.old_symbols.iter().cloned());
    let t_old = std::time::Instant::now();
    eprintln!("[reloc] loading old PE: {}...", args.old_pe.display());
    let old_ctx = AnalysisContext::load_without_vcalls(&args.old_pe, &old_global)?;
    eprintln!(
        "[reloc] old PE ready ({} funcs, {} RTTI classes) in {:.2}s",
        old_ctx.graph.functions.len(),
        old_ctx.rtti.classes.len(),
        t_old.elapsed().as_secs_f64()
    );

    let new_global = GlobalOpts {
        symbols: args.new_symbols.clone(),
        addrlib: None,
        json: global.json,
        out: None,
    };
    let t_new = std::time::Instant::now();
    eprintln!("[reloc] loading new PE: {}...", args.new_pe.display());
    let new_ctx = AnalysisContext::load_without_vcalls(&args.new_pe, &new_global)?;
    eprintln!(
        "[reloc] new PE ready ({} funcs, {} RTTI classes) in {:.2}s",
        new_ctx.graph.functions.len(),
        new_ctx.rtti.classes.len(),
        t_new.elapsed().as_secs_f64()
    );

    let opts = RelocOptions {
        use_export_names: args.use_exports,
        old_symbol_hints: collect_overlay_hints(&old_ctx.symbols),
        new_symbol_hints: collect_overlay_hints(&new_ctx.symbols),
        progress: true,
        ..RelocOptions::default()
    };

    let reloc_report = relocate_binaries(
        &old_ctx.pe,
        &old_ctx.graph,
        &old_ctx.rtti,
        &new_ctx.pe,
        &new_ctx.graph,
        &new_ctx.rtti,
        &opts,
    );

    let hook_portfolio = match &args.hooks {
        Some(path) => {
            let specs = load_hook_specs(path, &old_ctx)?;
            Some(relocate_hooks(
                &old_ctx.pe,
                &old_ctx.graph,
                &old_ctx.rtti,
                &new_ctx.pe,
                &new_ctx.graph,
                &new_ctx.rtti,
                &reloc_report,
                &specs,
            ))
        }
        None => None,
    };

    let payload = RelocCommandOutput {
        reloc: reloc_report,
        hook_portfolio,
    };

    if global.json {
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
        if payload.reloc.use_export_names {
            "export-assisted"
        } else {
            "stripped structural"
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

    write_section(
        &mut out,
        &format!("Function Relocation Matches ({})", payload.reloc.matches.len()),
    );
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
                    .map(|&r| format!("{}({})", new_ctx.label(r), fmt_rva(r)))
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
        ftbl.push_row([
            fmt_rva(m.old_rva),
            old_ctx.label(m.old_rva),
            fmt_opt_rva(m.new_rva),
            status_str,
            format!("{:.2}", m.confidence),
            sz,
        ]);
    }
    out.push_str(&ftbl.render());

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

fn cmd_unwind_dump(args: &UnwindDumpArgs, global: &GlobalOpts) -> Result<CommandOutcome, String> {
    let ctx = AnalysisContext::load(&args.pe, global)?;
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

fn cmd_merge_trace(args: &MergeTraceArgs, global: &GlobalOpts) -> Result<CommandOutcome, String> {
    let ctx = AnalysisContext::load(&args.pe, global)?;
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
struct AddrlibCheckOutput {
    validation: AddrLibValidationReport,
    contracts: Option<ContractReport>,
    diff: Option<AddrLibDiffReport>,
    cpp_out: Option<String>,
    passed: bool,
}

fn cmd_addrlib_check(
    args: &AddrlibCheckArgs,
    global: &GlobalOpts,
) -> Result<CommandOutcome, String> {
    let ctx = AnalysisContext::load_without_vcalls(&args.pe, global)?;
    let lib = AddrLib::open(&args.versionlib).map_err(|e| {
        format!(
            "failed to load Address Library `{}`: {e}",
            args.versionlib.display()
        )
    })?;

    let validation = validate_addrlib(&ctx.pe, &ctx.graph, &ctx.rtti, &lib);

    let diff = match &args.diff {
        Some((new_pe_path, new_lib_path)) => {
            let new_pe = Pe64::open(new_pe_path).map_err(|e| {
                format!("failed to load new PE `{}`: {e}", new_pe_path.display())
            })?;
            let new_lib = AddrLib::open(new_lib_path).map_err(|e| {
                format!(
                    "failed to load new Address Library `{}`: {e}",
                    new_lib_path.display()
                )
            })?;
            Some(diff_addrlibs(&ctx.pe, &lib, &new_pe, &new_lib))
        }
        None => None,
    };

    let mut cpp_out_written: Option<String> = None;
    let contracts = match &args.contracts {
        Some(manifest_path) => {
            let manifest = ContractManifest::open(manifest_path).map_err(|e| {
                format!(
                    "failed to parse contract manifest `{}`: {e}",
                    manifest_path.display()
                )
            })?;
            let report = verify_contracts(&ctx.pe, &ctx.graph, &ctx.rtti, &lib, &manifest);
            if let Some(cpp_path) = &args.cpp_out {
                let ns = args
                    .namespace
                    .as_deref()
                    .unwrap_or("callscope::contracts");
                let header = generate_cpp_guard_header(&manifest, &report, ns);
                write_artifact_file(cpp_path, &header)?;
                cpp_out_written = Some(cpp_path.display().to_string());
            }
            Some(report)
        }
        None => None,
    };

    let contracts_failed = contracts.as_ref().is_some_and(|c| !c.passed);
    let validation_failed = !validation.is_valid();
    let passed = !contracts_failed && !validation_failed;
    let exit_code = if contracts_failed {
        2
    } else if validation_failed {
        1
    } else {
        0
    };

    let payload = AddrlibCheckOutput {
        validation,
        contracts,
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
// 15. export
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

fn cmd_export(args: &ExportArgs, global: &GlobalOpts) -> Result<CommandOutcome, String> {
    let ctx = AnalysisContext::load(&args.pe, global)?;
    let binary_name = args
        .pe
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("binary.dll")
        .to_string();

    let mut bundle = CallMapBundle::build(
        &binary_name,
        &ctx.pe,
        &ctx.graph,
        &ctx.rtti,
        &ctx.symbols,
    );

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
    if !hook_audits.is_empty() {
        bundle = bundle.with_hook_audits(hook_audits);
    }

    // Optional cross-build relocation (+ hook portfolio).
    if let Some(new_pe_path) = &args.reloc_with {
        let new_pe = Pe64::open(new_pe_path)
            .map_err(|e| format!("failed to load new PE `{}`: {e}", new_pe_path.display()))?;
        let new_graph = CallGraph::build(&new_pe);
        let new_rtti = RttiIndex::scan_without_vcalls(&new_pe, &new_graph);
        let reloc_opts = RelocOptions {
            use_export_names: args.use_exports,
            old_symbol_hints: collect_overlay_hints(&ctx.symbols),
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

    let mut artifacts = Vec::new();

    if let Some(path) = &args.bundle {
        let text = bundle
            .to_json_pretty()
            .map_err(|e| format!("failed to serialize callmap.v1 bundle: {e}"))?;
        let bytes = write_artifact_file(path, &text)?;
        artifacts.push(ExportedArtifact {
            kind: "bundle (callmap.v1)".to_string(),
            path: path.display().to_string(),
            bytes,
            clean_room_leaks: None,
        });
    }

    if let Some(path) = &args.html {
        let text = export_html(&bundle);
        let bytes = write_artifact_file(path, &text)?;
        artifacts.push(ExportedArtifact {
            kind: "html (standalone explorer)".to_string(),
            path: path.display().to_string(),
            bytes,
            clean_room_leaks: None,
        });
    }

    if let Some(path) = &args.dot {
        let text = export_dot(&bundle, &diag_opts);
        let bytes = write_artifact_file(path, &text)?;
        artifacts.push(ExportedArtifact {
            kind: "dot (Graphviz)".to_string(),
            path: path.display().to_string(),
            bytes,
            clean_room_leaks: None,
        });
    }

    if let Some(path) = &args.mermaid_calls {
        let text = export_mermaid_calls(&bundle, &diag_opts);
        let bytes = write_artifact_file(path, &text)?;
        artifacts.push(ExportedArtifact {
            kind: "mermaid-calls".to_string(),
            path: path.display().to_string(),
            bytes,
            clean_room_leaks: None,
        });
    }

    if let Some(path) = &args.mermaid_rtti {
        let text = export_mermaid_rtti(&ctx.rtti, args.class_filter.as_deref());
        let bytes = write_artifact_file(path, &text)?;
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
            return Err(format!(
                "D-PIP-34 clean-room leak detected in safe summary Markdown: {}",
                leaks.join("; ")
            ));
        }
        let bytes = write_artifact_file(path, &text)?;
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
            return Err(format!(
                "D-PIP-34 clean-room leak detected in safe summary JSON: {}",
                leaks.join("; ")
            ));
        }
        let bytes = write_artifact_file(path, &text)?;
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

    if global.json {
        return Ok(CommandOutcome::ok(to_pretty_json(&payload)?));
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
}
