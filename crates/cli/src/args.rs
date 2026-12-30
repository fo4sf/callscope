//! Zero-dependency command-line argument parser and help text for `callscope`.

use std::path::PathBuf;

use addrlib::RelocVariant;
use pe64::{MemoryLimitSpec, StorageLimitSpec};

/// Global options accepted before or after any subcommand.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GlobalOpts {
    /// Symbol overlay files (`--symbols <file>`, repeatable).
    pub symbols: Vec<PathBuf>,
    /// Address Library binary (`--addrlib <versionlib.bin>`).
    pub addrlib: Option<PathBuf>,
    /// Clean-room portable annotation map DB (`--map <game>.map.sqlite3`) overlaid onto symbols.
    pub map: Option<PathBuf>,
    /// Pre-built `callmap.sqlite.v1` analysis cache (`--cache <cache.sqlite3>`) reused after SHA-256 check.
    pub cache: Option<PathBuf>,
    /// Optional cooperative memory ceiling (`--max-ram auto|8G|4096M|50%|unlimited`; falls back to `CALLSCOPE_MAX_RAM`, then `auto`).
    pub max_ram: Option<MemoryLimitSpec>,
    /// Optional output storage cap (`--max-disk` / `--max-storage unlimited|500M|2G|50%`; falls back to `CALLSCOPE_MAX_DISK` / `CALLSCOPE_MAX_STORAGE`).
    pub max_disk: Option<StorageLimitSpec>,
    /// Smaller decode batches & fewer threads (`--low-ram`; also `CALLSCOPE_LOW_RAM=1`).
    pub low_ram: bool,
    /// Optional worker thread override (`--threads <N|auto>`; falls back to `CALLSCOPE_THREADS`, then `auto`).
    pub threads: Option<usize>,
    /// Scan uncovered executable-section gaps for unreferenced non-`.pdata` leaf functions (`--include-unreferenced`).
    pub include_unreferenced: bool,
    /// Emit structured JSON output instead of human-readable tables.
    pub json: bool,
    /// Write primary command output to `<file>` instead of stdout.
    pub out: Option<PathBuf>,
}

/// Top-level parsed CLI invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliAction {
    Help(Option<String>),
    Version,
    Work {
        global: GlobalOpts,
        args: Vec<String>,
    },
    Run {
        global: GlobalOpts,
        command: Box<Command>,
    },
}

/// All `callscope` subcommands with strongly typed arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Sysinfo,
    Info(InfoArgs),
    Funcs(FuncsArgs),
    Callers(CallersArgs),
    Callees(CalleesArgs),
    Path(PathArgs),
    Xrefs(XrefsArgs),
    Rtti(RttiArgs),
    Vcall(VcallArgs),
    Hook(HookArgs),
    Sig(SigArgs),
    Reloc(RelocArgs),
    UnwindDump(UnwindDumpArgs),
    MergeTrace(MergeTraceArgs),
    AddrlibCheck(AddrlibCheckArgs),
    ScanContracts(ScanContractsArgs),
    UpdateCheck(UpdateCheckArgs),
    Export(Box<ExportArgs>),
    Db(DbArgs),
    Map(MapArgs),
    Dump(DumpArgs),
    Rosetta(RosettaArgs),
    RosettaEval(RosettaEvalArgs),
    Papyrus(PapyrusArgs),
    View(ViewArgs),
    Progress(ProgressArgs),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InfoArgs {
    pub pe: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FuncsArgs {
    pub pe: PathBuf,
    pub filter: Option<String>,
    pub cold_only: bool,
    pub leaf_only: bool,
    pub icf_only: bool,
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallersArgs {
    pub pe: PathBuf,
    pub target: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalleesArgs {
    pub pe: PathBuf,
    pub target: String,
    pub depth: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathArgs {
    pub pe: PathBuf,
    pub from: String,
    pub to: String,
    pub max_depth: usize,
    pub max_paths: usize,
    pub trace: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XrefsArgs {
    pub pe: PathBuf,
    pub target: Option<String>,
    pub string_substr: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RttiArgs {
    pub pe: PathBuf,
    pub class_pat: Option<String>,
    pub vtable: Option<String>,
    pub overrides: Option<(String, String)>,
    pub subobject_offset: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VcallArgs {
    pub pe: PathBuf,
    pub slot: Option<String>,
    pub func: Option<String>,
    pub class_pat: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookArgs {
    pub pe: PathBuf,
    pub target: String,
    pub callsite: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigArgs {
    pub pe: PathBuf,
    pub target: Option<String>,
    pub scan: Option<String>,
    pub min_len: usize,
    pub max_len: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelocArgs {
    pub old_pe: PathBuf,
    pub new_pe: PathBuf,
    pub hooks: Option<PathBuf>,
    pub use_exports: bool,
    pub cross_game: bool,
    pub old_symbols: Vec<PathBuf>,
    pub new_symbols: Vec<PathBuf>,
    pub carry_over: Option<PathBuf>,
    pub min_score_bp: u32,
    pub include_ai_guess: bool,
    pub agent: Option<String>,
    pub batch: Option<String>,
    pub new_label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnwindDumpArgs {
    pub pe: PathBuf,
    pub dump: PathBuf,
    pub thread: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeTraceArgs {
    pub pe: PathBuf,
    pub trace: PathBuf,
    pub hooks: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddrlibCheckArgs {
    pub pe: PathBuf,
    pub versionlib: PathBuf,
    pub contracts: Option<PathBuf>,
    pub scan: Vec<PathBuf>,
    pub variant: RelocVariant,
    pub cpp_out: Option<PathBuf>,
    pub namespace: Option<String>,
    pub diff: Option<(PathBuf, PathBuf)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanContractsArgs {
    pub paths: Vec<PathBuf>,
    pub contracts_out: Option<PathBuf>,
    pub hooks_out: Option<PathBuf>,
    pub name: Option<String>,
    pub module_name: Option<String>,
    pub variant: RelocVariant,
    pub include_explicit_offsets: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateCheckArgs {
    pub old_pe: PathBuf,
    pub new_pe: PathBuf,
    pub contracts: Option<PathBuf>,
    pub scan: Vec<PathBuf>,
    pub old_addrlib: Option<PathBuf>,
    pub new_addrlib: Option<PathBuf>,
    pub hooks: Option<PathBuf>,
    pub old_symbols: Vec<PathBuf>,
    pub new_symbols: Vec<PathBuf>,
    pub use_exports: bool,
    pub variant: RelocVariant,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportArgs {
    pub pe: PathBuf,
    pub sqlite: Option<PathBuf>,
    pub bundle: Option<PathBuf>,
    pub html: Option<PathBuf>,
    pub dot: Option<PathBuf>,
    pub mermaid_calls: Option<PathBuf>,
    pub mermaid_rtti: Option<PathBuf>,
    pub safe_summary_md: Option<PathBuf>,
    pub safe_summary_json: Option<PathBuf>,
    pub root: Option<String>,
    pub depth: usize,
    pub max_nodes: Option<usize>,
    pub class_filter: Option<String>,
    pub hook_targets: Vec<String>,
    pub reloc_with: Option<PathBuf>,
    pub use_exports: bool,
    pub hooks: Option<PathBuf>,
    pub dump: Option<PathBuf>,
    pub trace: Option<PathBuf>,
    pub contracts: Option<PathBuf>,
}

impl ExportArgs {
    /// Returns true if any bundle-dependent artifact path was requested.
    pub fn has_bundle_output(&self) -> bool {
        self.bundle.is_some()
            || self.html.is_some()
            || self.dot.is_some()
            || self.mermaid_calls.is_some()
            || self.mermaid_rtti.is_some()
            || self.safe_summary_md.is_some()
            || self.safe_summary_json.is_some()
    }

    /// Returns true if at least one output artifact path was requested.
    pub fn has_any_output(&self) -> bool {
        self.sqlite.is_some() || self.has_bundle_output()
    }
}

/// Subcommands under `callscope db`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DbArgs {
    Ingest {
        bundle: PathBuf,
        db: PathBuf,
    },
    Stats {
        db: PathBuf,
    },
    Search {
        query: String,
        db: PathBuf,
        limit: usize,
    },
    Callers {
        target: String,
        db: PathBuf,
    },
    Callees {
        target: String,
        db: PathBuf,
        depth: usize,
    },
    Class {
        pattern: String,
        db: PathBuf,
    },
    Hooks {
        db: PathBuf,
        verdict: Option<String>,
    },
    Sql {
        query: String,
        db: PathBuf,
    },
}

/// Subcommands under `callscope map`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MapArgs {
    Init {
        map: PathBuf,
        game: Option<String>,
    },
    RegisterBuild {
        map: PathBuf,
        pe: PathBuf,
        label: Option<String>,
    },
    SetName {
        map: PathBuf,
        pe: PathBuf,
        target: String,
        name: String,
        kind: String,
        signature: Option<String>,
        confidence: String,
        agent: String,
        batch: String,
        evidence: String,
        label: Option<String>,
        force: bool,
    },
    ImportSymbols {
        map: PathBuf,
        pe: PathBuf,
        symbols_file: PathBuf,
        kind: String,
        confidence: String,
        agent: String,
        batch: String,
        evidence: String,
        label: Option<String>,
        force: bool,
        dry_run: bool,
    },
    Note {
        map: PathBuf,
        pe: Option<PathBuf>,
        target: Option<String>,
        entity: Option<i64>,
        body: String,
        kind: String,
        confidence: String,
        agent: String,
        batch: String,
        evidence: String,
        label: Option<String>,
    },
    List {
        map: PathBuf,
        pe: Option<PathBuf>,
        min_confidence: Option<String>,
        limit: usize,
    },
    Show {
        map: PathBuf,
        pe: Option<PathBuf>,
        target: Option<String>,
        entity: Option<i64>,
    },
    History {
        map: PathBuf,
        entity: Option<i64>,
        batch: Option<String>,
        limit: usize,
    },
    Rollback {
        map: PathBuf,
        batch: String,
        agent: String,
        legacy_replay: Option<PathBuf>,
        confirm_legacy_order: bool,
    },
    ExportSymbols {
        map: PathBuf,
        pe: PathBuf,
        min_confidence: String,
    },
    ExportJsonl {
        map: PathBuf,
        clean_room: bool,
    },
}

/// Arguments for `callscope dump`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DumpArgs {
    pub pe: PathBuf,
    pub targets: Vec<String>,
    pub mode: String,
    pub raw_bytes: bool,
    pub max_insns: Option<usize>,
    pub force_packed: bool,
    pub timeout_ms: u64,
    pub max_timeout_ms: u64,
    pub fixed_timeout: bool,
    pub workers: Option<usize>,
    pub recycle_after: usize,
    pub worker: Option<PathBuf>,
    pub sleigh_dir: Option<PathBuf>,
    pub discover: bool,
    pub filter: Option<String>,
    pub all: bool,
    pub limit: Option<usize>,
    pub progress_log: Option<PathBuf>,
}

/// Arguments for `callscope rosetta`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosettaArgs {
    pub source_pe: PathBuf,
    pub target_pe: PathBuf,
    pub source_map: Option<PathBuf>,
    pub source_symbols: Vec<PathBuf>,
    pub target_symbols: Vec<PathBuf>,
    pub use_exports: bool,
    pub use_rtti: bool,
    pub rosetta_only: bool,
    pub include_unnamed: bool,
    pub matched_only: bool,
    pub limit: Option<usize>,
    pub filter: Option<String>,
    pub min_score_bp: u32,
    pub seed_min_score_bp: u32,
    pub seed_min_margin_bp: u32,
    pub top_k: usize,
    pub seed_map: Option<PathBuf>,
    pub target_label: Option<String>,
    pub agent: Option<String>,
    pub batch: Option<String>,
}

/// Arguments for `callscope rosetta-eval`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosettaEvalArgs {
    pub pairs: PathBuf,
    pub report: Option<PathBuf>,
    pub source_pe: Option<PathBuf>,
    pub target_pe: Option<PathBuf>,
    pub source_map: Option<PathBuf>,
    pub source_symbols: Vec<PathBuf>,
    pub target_symbols: Vec<PathBuf>,
    pub use_exports: bool,
    pub use_rtti: bool,
    pub rosetta_only: bool,
    pub min_score_bp: u32,
    pub top_k: usize,
}

/// Arguments for `callscope papyrus`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PapyrusArgs {
    pub pe: PathBuf,
    pub join: Option<PathBuf>,
    pub out_pairs: Option<PathBuf>,
    pub out_symbols: Option<PathBuf>,
    pub filter: Option<String>,
    pub limit: Option<usize>,
}

/// Arguments for `callscope view`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewArgs {
    pub db: Option<PathBuf>,
    pub map: Option<PathBuf>,
    pub progress: Option<PathBuf>,
    pub c2_json: Option<PathBuf>,
    pub pe: Option<PathBuf>,
    pub bind: String,
    pub allow_lan: bool,
    pub port: u16,
    pub poll_ms: u64,
    pub open: bool,
    pub snapshot_html: Option<PathBuf>,
    pub snapshot_include_unstarted: bool,
}

/// Subcommands for `callscope progress`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProgressArgs {
    Log {
        file: PathBuf,
        rva: String,
        status: String,
        name: Option<String>,
        class_name: Option<String>,
        size_bytes: Option<u32>,
        matched_bytes: Option<u32>,
        diff_bytes: Option<u32>,
        diff_insns: Option<u32>,
        cause: Option<String>,
        tool: Option<String>,
        agent: Option<String>,
        compiler: Option<String>,
        elapsed_ms: Option<u64>,
        note: Option<String>,
    },
    ImportC2 {
        input: PathBuf,
        out_file: PathBuf,
        image_base: u64,
        compiler: Option<String>,
        tool: Option<String>,
    },
    Summary {
        file: PathBuf,
    },
}

/// Cursor over raw argument strings supporting `--flag=value` and `--flag value`.
struct ArgCursor {
    args: Vec<String>,
    idx: usize,
}

impl ArgCursor {
    fn new(args: Vec<String>) -> Self {
        Self { args, idx: 0 }
    }

    fn peek(&self) -> Option<&str> {
        self.args.get(self.idx).map(String::as_str)
    }

    fn next(&mut self) -> Option<String> {
        if self.idx < self.args.len() {
            let item = self.args[self.idx].clone();
            self.idx += 1;
            Some(item)
        } else {
            None
        }
    }

    /// Take the value for a single-argument option, accepting inline `inline_val` from `--opt=val`
    /// or the next CLI token.
    fn take_value(&mut self, flag: &str, inline_val: Option<String>) -> Result<String, String> {
        if let Some(v) = inline_val {
            return Ok(v);
        }
        self.next()
            .ok_or_else(|| format!("missing value for option `{flag}`"))
    }
}

/// Split `--option=value` into `("--option", Some("value"))`; plain flags yield `(raw, None)`.
fn split_flag(raw: &str) -> (&str, Option<String>) {
    if raw.starts_with("--") {
        if let Some(pos) = raw.find('=') {
            return (&raw[..pos], Some(raw[pos + 1..].to_string()));
        }
    }
    (raw, None)
}

/// Parse an unsigned 32-bit integer accepting decimal or `0x`-prefixed hexadecimal.
pub fn parse_u32_auto(s: &str, label: &str) -> Result<u32, String> {
    let trimmed = s.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16)
            .map_err(|_| format!("invalid hex value `{s}` for {label}"))
    } else {
        trimmed
            .parse::<u32>()
            .map_err(|_| format!("invalid integer value `{s}` for {label}"))
    }
}

/// Parse an unsigned `usize` accepting decimal or `0x`-prefixed hexadecimal.
pub fn parse_usize_auto(s: &str, label: &str) -> Result<usize, String> {
    let trimmed = s.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        usize::from_str_radix(hex, 16)
            .map_err(|_| format!("invalid hex value `{s}` for {label}"))
    } else {
        trimmed
            .parse::<usize>()
            .map_err(|_| format!("invalid integer value `{s}` for {label}"))
    }
}

/// Try to consume a global option (`--symbols`, `--addrlib`, `--max-ram`, `--threads`, `--json`, `--out`).
/// Returns `Ok(true)` if consumed, `Ok(false)` if not a global option.
fn try_parse_global_flag(
    flag: &str,
    inline: Option<String>,
    cur: &mut ArgCursor,
    global: &mut GlobalOpts,
) -> Result<bool, String> {
    match flag {
        "--symbols" => {
            let val = cur.take_value("--symbols", inline)?;
            global.symbols.push(PathBuf::from(val));
            Ok(true)
        }
        "--addrlib" => {
            let val = cur.take_value("--addrlib", inline)?;
            global.addrlib = Some(PathBuf::from(val));
            Ok(true)
        }
        "--map" => {
            let val = cur.take_value("--map", inline)?;
            global.map = Some(PathBuf::from(val));
            Ok(true)
        }
        "--cache" => {
            let val = cur.take_value("--cache", inline)?;
            global.cache = Some(PathBuf::from(val));
            Ok(true)
        }
        "--max-ram" => {
            let val = cur.take_value("--max-ram", inline)?;
            global.max_ram = Some(MemoryLimitSpec::parse(&val)?);
            Ok(true)
        }
        "--max-disk" | "--max-storage" => {
            let val = cur.take_value(flag, inline)?;
            global.max_disk = Some(StorageLimitSpec::parse(&val)?);
            Ok(true)
        }
        "--threads" => {
            let val = cur.take_value("--threads", inline)?;
            let trimmed = val.trim();
            if trimmed.eq_ignore_ascii_case("auto") {
                global.threads = None;
            } else {
                let n = parse_usize_auto(trimmed, "--threads")?;
                if n == 0 {
                    return Err("`--threads` must be >= 1 (or `auto`)".to_string());
                }
                global.threads = Some(n);
            }
            Ok(true)
        }
        "--low-ram" => {
            if inline.is_some() {
                return Err("`--low-ram` does not accept a value".to_string());
            }
            global.low_ram = true;
            Ok(true)
        }
        "--include-unreferenced" => {
            if inline.is_some() {
                return Err("`--include-unreferenced` does not accept a value".to_string());
            }
            global.include_unreferenced = true;
            Ok(true)
        }
        "--json" => {
            if inline.is_some() {
                return Err("`--json` does not accept a value".to_string());
            }
            global.json = true;
            Ok(true)
        }
        "--out" => {
            let val = cur.take_value("--out", inline)?;
            global.out = Some(PathBuf::from(val));
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// Parse raw CLI arguments (excluding `argv[0]`).
pub fn parse_args<I, S>(iter: I) -> Result<CliAction, String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let raw: Vec<String> = iter.into_iter().map(Into::into).collect();
    if raw.is_empty() {
        return Err("no subcommand provided (run `callscope --help` for usage)".to_string());
    }

    let mut cur = ArgCursor::new(raw);
    let mut global = GlobalOpts::default();

    // Parse any global options or top-level flags appearing before the subcommand.
    let subcmd = loop {
        let Some(tok) = cur.next() else {
            return Err("missing subcommand (run `callscope --help` for usage)".to_string());
        };
        let (flag, inline) = split_flag(&tok);
        match flag {
            "-h" | "--help" => return Ok(CliAction::Help(None)),
            "-V" | "--version" => return Ok(CliAction::Version),
            "help" => {
                let topic = cur.next();
                return Ok(CliAction::Help(topic));
            }
            _ if flag.starts_with('-') => {
                if !try_parse_global_flag(flag, inline, &mut cur, &mut global)? {
                    return Err(format!(
                        "unknown global option `{tok}` (run `callscope --help`)"
                    ));
                }
            }
            _ => break tok,
        }
    };

    // Quick scan for `-h`/`--help` anywhere in the remaining subcommand args (before `--`).
    {
        let mut scan_idx = cur.idx;
        while let Some(arg) = cur.args.get(scan_idx) {
            if arg == "--" {
                break;
            }
            if arg == "-h" || arg == "--help" {
                return Ok(CliAction::Help(Some(subcmd)));
            }
            scan_idx += 1;
        }
    }

    if subcmd == "work" {
        let mut args = Vec::new();
        while let Some(arg) = cur.next() {
            let (flag, inline) = split_flag(&arg);
            if !try_parse_global_flag(flag, inline, &mut cur, &mut global)? {
                args.push(arg);
            }
        }
        if global.out.is_some() || global.map.is_some() || global.addrlib.is_some()
            || !global.symbols.is_empty() || global.include_unreferenced
        {
            return Err("work requires a separate --queue file and prints to stdout".into());
        }
        return Ok(CliAction::Work { global, args });
    }

    let command = match subcmd.as_str() {
        "sysinfo" => parse_sysinfo(&mut cur, &mut global)?,
        "info" => parse_info(&mut cur, &mut global)?,
        "funcs" => parse_funcs(&mut cur, &mut global)?,
        "callers" => parse_callers(&mut cur, &mut global)?,
        "callees" => parse_callees(&mut cur, &mut global)?,
        "path" => parse_path(&mut cur, &mut global)?,
        "xrefs" => parse_xrefs(&mut cur, &mut global)?,
        "rtti" => parse_rtti(&mut cur, &mut global)?,
        "vcall" => parse_vcall(&mut cur, &mut global)?,
        "hook" => parse_hook(&mut cur, &mut global)?,
        "sig" => parse_sig(&mut cur, &mut global)?,
        "reloc" => parse_reloc(&mut cur, &mut global)?,
        "unwind-dump" => parse_unwind_dump(&mut cur, &mut global)?,
        "merge-trace" => parse_merge_trace(&mut cur, &mut global)?,
        "addrlib-check" => parse_addrlib_check(&mut cur, &mut global)?,
        "scan-contracts" => parse_scan_contracts(&mut cur, &mut global)?,
        "update-check" => parse_update_check(&mut cur, &mut global)?,
        "export" => parse_export(&mut cur, &mut global)?,
        "db" => parse_db(&mut cur, &mut global)?,
        "map" => parse_map(&mut cur, &mut global)?,
        "dump" => parse_dump(&mut cur, &mut global)?,
        "rosetta" => parse_rosetta(&mut cur, &mut global)?,
        "rosetta-eval" => parse_rosetta_eval(&mut cur, &mut global)?,
        "papyrus" => parse_papyrus(&mut cur, &mut global)?,
        "view" => parse_view(&mut cur, &mut global)?,
        "progress" => parse_progress(&mut cur, &mut global)?,
        other => {
            return Err(format!(
                "unknown subcommand `{other}` (run `callscope --help` for available subcommands)"
            ));
        }
    };

    if !global.json {
        if let Some(out_path) = &global.out {
            if out_path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
            {
                global.json = true;
            }
        }
    }

    Ok(CliAction::Run {
        global,
        command: Box::new(command),
    })
}

fn require_no_extra_positionals(
    subcmd: &str,
    positionals: &[String],
    max: usize,
) -> Result<(), String> {
    if positionals.len() > max {
        return Err(format!(
            "`{subcmd}` received unexpected extra argument `{}`",
            positionals[max]
        ));
    }
    Ok(())
}

fn parse_sysinfo(cur: &mut ArgCursor, global: &mut GlobalOpts) -> Result<Command, String> {
    let mut pos = Vec::new();
    let mut literal = false;
    while let Some(tok) = cur.next() {
        if !literal && tok == "--" {
            literal = true;
            continue;
        }
        if !literal && tok.starts_with('-') {
            let (flag, inline) = split_flag(&tok);
            if try_parse_global_flag(flag, inline, cur, global)? {
                continue;
            }
            return Err(format!("unknown option `{tok}` for `sysinfo`"));
        }
        pos.push(tok);
    }
    require_no_extra_positionals("sysinfo", &pos, 0)?;
    Ok(Command::Sysinfo)
}

fn parse_info(cur: &mut ArgCursor, global: &mut GlobalOpts) -> Result<Command, String> {
    let mut pos = Vec::new();
    let mut literal = false;
    while let Some(tok) = cur.next() {
        if !literal && tok == "--" {
            literal = true;
            continue;
        }
        if !literal && tok.starts_with('-') {
            let (flag, inline) = split_flag(&tok);
            if try_parse_global_flag(flag, inline, cur, global)? {
                continue;
            }
            return Err(format!("unknown option `{tok}` for `info`"));
        }
        pos.push(tok);
    }
    require_no_extra_positionals("info", &pos, 1)?;
    let pe = pos
        .into_iter()
        .next()
        .ok_or_else(|| "usage: callscope info <pe>".to_string())?;
    Ok(Command::Info(InfoArgs {
        pe: PathBuf::from(pe),
    }))
}

fn parse_funcs(cur: &mut ArgCursor, global: &mut GlobalOpts) -> Result<Command, String> {
    let mut pos = Vec::new();
    let mut filter = None;
    let mut cold_only = false;
    let mut leaf_only = false;
    let mut icf_only = false;
    let mut limit = None;
    let mut literal = false;

    while let Some(tok) = cur.next() {
        if !literal && tok == "--" {
            literal = true;
            continue;
        }
        if !literal && tok.starts_with('-') {
            let (flag, inline) = split_flag(&tok);
            if try_parse_global_flag(flag, inline.clone(), cur, global)? {
                continue;
            }
            match flag {
                "--filter" => filter = Some(cur.take_value("--filter", inline)?),
                "--cold-only" => {
                    if inline.is_some() {
                        return Err("`--cold-only` does not accept a value".to_string());
                    }
                    cold_only = true;
                }
                "--leaf-only" => {
                    if inline.is_some() {
                        return Err("`--leaf-only` does not accept a value".to_string());
                    }
                    leaf_only = true;
                }
                "--icf-only" => {
                    if inline.is_some() {
                        return Err("`--icf-only` does not accept a value".to_string());
                    }
                    icf_only = true;
                }
                "--limit" => {
                    let v = cur.take_value("--limit", inline)?;
                    limit = Some(parse_usize_auto(&v, "--limit")?);
                }
                _ => return Err(format!("unknown option `{tok}` for `funcs`")),
            }
            continue;
        }
        pos.push(tok);
    }

    require_no_extra_positionals("funcs", &pos, 1)?;
    let pe = pos
        .into_iter()
        .next()
        .ok_or_else(|| "usage: callscope funcs <pe> [options]".to_string())?;
    Ok(Command::Funcs(FuncsArgs {
        pe: PathBuf::from(pe),
        filter,
        cold_only,
        leaf_only,
        icf_only,
        limit,
    }))
}

fn parse_callers(cur: &mut ArgCursor, global: &mut GlobalOpts) -> Result<Command, String> {
    let mut pos = Vec::new();
    let mut literal = false;
    while let Some(tok) = cur.next() {
        if !literal && tok == "--" {
            literal = true;
            continue;
        }
        if !literal && tok.starts_with('-') {
            let (flag, inline) = split_flag(&tok);
            if try_parse_global_flag(flag, inline, cur, global)? {
                continue;
            }
            return Err(format!("unknown option `{tok}` for `callers`"));
        }
        pos.push(tok);
    }
    require_no_extra_positionals("callers", &pos, 2)?;
    if pos.len() < 2 {
        return Err("usage: callscope callers <pe> <target>".to_string());
    }
    Ok(Command::Callers(CallersArgs {
        pe: PathBuf::from(&pos[0]),
        target: pos[1].clone(),
    }))
}

fn parse_callees(cur: &mut ArgCursor, global: &mut GlobalOpts) -> Result<Command, String> {
    let mut pos = Vec::new();
    let mut depth = 2usize;
    let mut literal = false;
    while let Some(tok) = cur.next() {
        if !literal && tok == "--" {
            literal = true;
            continue;
        }
        if !literal && tok.starts_with('-') {
            let (flag, inline) = split_flag(&tok);
            if try_parse_global_flag(flag, inline.clone(), cur, global)? {
                continue;
            }
            match flag {
                "--depth" => {
                    let v = cur.take_value("--depth", inline)?;
                    depth = parse_usize_auto(&v, "--depth")?;
                }
                _ => return Err(format!("unknown option `{tok}` for `callees`")),
            }
            continue;
        }
        pos.push(tok);
    }
    require_no_extra_positionals("callees", &pos, 2)?;
    if pos.len() < 2 {
        return Err("usage: callscope callees <pe> <target> [--depth N]".to_string());
    }
    Ok(Command::Callees(CalleesArgs {
        pe: PathBuf::from(&pos[0]),
        target: pos[1].clone(),
        depth,
    }))
}

fn parse_path(cur: &mut ArgCursor, global: &mut GlobalOpts) -> Result<Command, String> {
    let mut pos = Vec::new();
    let mut max_depth = 8usize;
    let mut max_paths = 5usize;
    let mut trace = None;
    let mut literal = false;

    while let Some(tok) = cur.next() {
        if !literal && tok == "--" {
            literal = true;
            continue;
        }
        if !literal && tok.starts_with('-') {
            let (flag, inline) = split_flag(&tok);
            if try_parse_global_flag(flag, inline.clone(), cur, global)? {
                continue;
            }
            match flag {
                "--max-depth" => {
                    let v = cur.take_value("--max-depth", inline)?;
                    max_depth = parse_usize_auto(&v, "--max-depth")?;
                }
                "--max-paths" => {
                    let v = cur.take_value("--max-paths", inline)?;
                    max_paths = parse_usize_auto(&v, "--max-paths")?;
                }
                "--trace" => {
                    let v = cur.take_value("--trace", inline)?;
                    trace = Some(PathBuf::from(v));
                }
                _ => return Err(format!("unknown option `{tok}` for `path`")),
            }
            continue;
        }
        pos.push(tok);
    }
    require_no_extra_positionals("path", &pos, 3)?;
    if pos.len() < 3 {
        return Err(
            "usage: callscope path <pe> <from> <to> [--max-depth N] [--max-paths N] [--trace <trace.jsonl>]"
                .to_string(),
        );
    }
    Ok(Command::Path(PathArgs {
        pe: PathBuf::from(&pos[0]),
        from: pos[1].clone(),
        to: pos[2].clone(),
        max_depth,
        max_paths,
        trace,
    }))
}

fn parse_xrefs(cur: &mut ArgCursor, global: &mut GlobalOpts) -> Result<Command, String> {
    let mut pos = Vec::new();
    let mut string_substr = None;
    let mut literal = false;

    while let Some(tok) = cur.next() {
        if !literal && tok == "--" {
            literal = true;
            continue;
        }
        if !literal && tok.starts_with('-') {
            let (flag, inline) = split_flag(&tok);
            if try_parse_global_flag(flag, inline.clone(), cur, global)? {
                continue;
            }
            match flag {
                "--string" => {
                    string_substr = Some(cur.take_value("--string", inline)?);
                }
                _ => return Err(format!("unknown option `{tok}` for `xrefs`")),
            }
            continue;
        }
        pos.push(tok);
    }

    if pos.is_empty() {
        return Err("usage: callscope xrefs <pe> (<target> | --string <substr>)".to_string());
    }
    require_no_extra_positionals("xrefs", &pos, 2)?;
    let pe = PathBuf::from(&pos[0]);
    let target = pos.get(1).cloned();

    if target.is_some() && string_substr.is_some() {
        return Err("`xrefs` accepts either `<target>` or `--string <substr>`, not both".to_string());
    }
    if target.is_none() && string_substr.is_none() {
        return Err("usage: callscope xrefs <pe> (<target> | --string <substr>)".to_string());
    }

    Ok(Command::Xrefs(XrefsArgs {
        pe,
        target,
        string_substr,
    }))
}

fn parse_rtti(cur: &mut ArgCursor, global: &mut GlobalOpts) -> Result<Command, String> {
    let mut pos = Vec::new();
    let mut class_pat = None;
    let mut vtable = None;
    let mut overrides = None;
    let mut subobject_offset = None;
    let mut literal = false;

    while let Some(tok) = cur.next() {
        if !literal && tok == "--" {
            literal = true;
            continue;
        }
        if !literal && tok.starts_with('-') {
            let (flag, inline) = split_flag(&tok);
            if try_parse_global_flag(flag, inline.clone(), cur, global)? {
                continue;
            }
            match flag {
                "--class" => class_pat = Some(cur.take_value("--class", inline)?),
                "--vtable" => vtable = Some(cur.take_value("--vtable", inline)?),
                "--overrides" => {
                    let cls = cur.take_value("--overrides", inline)?;
                    let slot = cur
                        .next()
                        .ok_or_else(|| "missing <slot> value for `--overrides <class> <slot>`".to_string())?;
                    overrides = Some((cls, slot));
                }
                "--subobject-offset" => {
                    let v = cur.take_value("--subobject-offset", inline)?;
                    subobject_offset = Some(parse_u32_auto(&v, "--subobject-offset")?);
                }
                _ => return Err(format!("unknown option `{tok}` for `rtti`")),
            }
            continue;
        }
        pos.push(tok);
    }

    require_no_extra_positionals("rtti", &pos, 1)?;
    let pe = pos
        .into_iter()
        .next()
        .ok_or_else(|| "usage: callscope rtti <pe> [options]".to_string())?;
    Ok(Command::Rtti(RttiArgs {
        pe: PathBuf::from(pe),
        class_pat,
        vtable,
        overrides,
        subobject_offset,
    }))
}

fn parse_vcall(cur: &mut ArgCursor, global: &mut GlobalOpts) -> Result<Command, String> {
    let mut pos = Vec::new();
    let mut slot = None;
    let mut func = None;
    let mut class_pat = None;
    let mut literal = false;

    while let Some(tok) = cur.next() {
        if !literal && tok == "--" {
            literal = true;
            continue;
        }
        if !literal && tok.starts_with('-') {
            let (flag, inline) = split_flag(&tok);
            if try_parse_global_flag(flag, inline.clone(), cur, global)? {
                continue;
            }
            match flag {
                "--slot" => slot = Some(cur.take_value("--slot", inline)?),
                "--func" => func = Some(cur.take_value("--func", inline)?),
                "--class" => class_pat = Some(cur.take_value("--class", inline)?),
                _ => return Err(format!("unknown option `{tok}` for `vcall`")),
            }
            continue;
        }
        pos.push(tok);
    }

    require_no_extra_positionals("vcall", &pos, 1)?;
    let pe = pos
        .into_iter()
        .next()
        .ok_or_else(|| "usage: callscope vcall <pe> [--slot N] [--func <target>] [--class <pat>]".to_string())?;
    Ok(Command::Vcall(VcallArgs {
        pe: PathBuf::from(pe),
        slot,
        func,
        class_pat,
    }))
}

fn parse_hook(cur: &mut ArgCursor, global: &mut GlobalOpts) -> Result<Command, String> {
    let mut pos = Vec::new();
    let mut callsite = false;
    let mut literal = false;

    while let Some(tok) = cur.next() {
        if !literal && tok == "--" {
            literal = true;
            continue;
        }
        if !literal && tok.starts_with('-') {
            let (flag, inline) = split_flag(&tok);
            if try_parse_global_flag(flag, inline.clone(), cur, global)? {
                continue;
            }
            match flag {
                "--callsite" => {
                    if inline.is_some() {
                        return Err("`--callsite` does not accept a value".to_string());
                    }
                    callsite = true;
                }
                _ => return Err(format!("unknown option `{tok}` for `hook`")),
            }
            continue;
        }
        pos.push(tok);
    }

    require_no_extra_positionals("hook", &pos, 2)?;
    if pos.len() < 2 {
        return Err("usage: callscope hook <pe> <target> [--callsite]".to_string());
    }
    Ok(Command::Hook(HookArgs {
        pe: PathBuf::from(&pos[0]),
        target: pos[1].clone(),
        callsite,
    }))
}

fn parse_sig(cur: &mut ArgCursor, global: &mut GlobalOpts) -> Result<Command, String> {
    let mut pos = Vec::new();
    let mut scan = None;
    let mut min_len = 12usize;
    let mut max_len = 64usize;
    let mut literal = false;

    while let Some(tok) = cur.next() {
        if !literal && tok == "--" {
            literal = true;
            continue;
        }
        if !literal && tok.starts_with('-') {
            let (flag, inline) = split_flag(&tok);
            if try_parse_global_flag(flag, inline.clone(), cur, global)? {
                continue;
            }
            match flag {
                "--scan" => scan = Some(cur.take_value("--scan", inline)?),
                "--min-len" => {
                    let v = cur.take_value("--min-len", inline)?;
                    min_len = parse_usize_auto(&v, "--min-len")?;
                }
                "--max-len" => {
                    let v = cur.take_value("--max-len", inline)?;
                    max_len = parse_usize_auto(&v, "--max-len")?;
                }
                _ => return Err(format!("unknown option `{tok}` for `sig`")),
            }
            continue;
        }
        pos.push(tok);
    }

    if pos.is_empty() {
        return Err(
            "usage: callscope sig <pe> (<target> | --scan <pattern>) [--min-len N] [--max-len N]"
                .to_string(),
        );
    }
    require_no_extra_positionals("sig", &pos, 2)?;
    let pe = PathBuf::from(&pos[0]);
    let target = pos.get(1).cloned();

    if target.is_some() && scan.is_some() {
        return Err("`sig` accepts either `<target>` or `--scan <pattern>`, not both".to_string());
    }
    if target.is_none() && scan.is_none() {
        return Err(
            "usage: callscope sig <pe> (<target> | --scan <pattern>) [--min-len N] [--max-len N]"
                .to_string(),
        );
    }
    if min_len == 0 || max_len == 0 || min_len > max_len {
        return Err(format!(
            "invalid signature length bounds: --min-len ({min_len}) must be 1..=--max-len ({max_len})"
        ));
    }

    Ok(Command::Sig(SigArgs {
        pe,
        target,
        scan,
        min_len,
        max_len,
    }))
}

fn parse_min_score_bp(raw: &str) -> Result<u32, String> {
    let val: f64 = raw
        .parse()
        .map_err(|_| format!("invalid `--min-score` value `{raw}` (expected number in 0.0..=1.0)"))?;
    if !val.is_finite() || !(0.0..=1.0).contains(&val) {
        return Err(format!(
            "invalid `--min-score` value `{raw}` (must be between 0.0 and 1.0)"
        ));
    }
    Ok((val * 10_000.0).round() as u32)
}

fn parse_reloc(cur: &mut ArgCursor, global: &mut GlobalOpts) -> Result<Command, String> {
    let mut pos = Vec::new();
    let mut hooks = None;
    let mut use_exports = false;
    let mut cross_game = false;
    let mut old_symbols = Vec::new();
    let mut new_symbols = Vec::new();
    let mut carry_over = None;
    let mut min_score_bp = 7000u32;
    let mut include_ai_guess = false;
    let mut agent = None;
    let mut batch = None;
    let mut new_label = None;
    let mut literal = false;

    while let Some(tok) = cur.next() {
        if !literal && tok == "--" {
            literal = true;
            continue;
        }
        if !literal && tok.starts_with('-') {
            let (flag, inline) = split_flag(&tok);
            if try_parse_global_flag(flag, inline.clone(), cur, global)? {
                continue;
            }
            match flag {
                "--hooks" => hooks = Some(PathBuf::from(cur.take_value("--hooks", inline)?)),
                "--use-exports" => {
                    if inline.is_some() {
                        return Err("`--use-exports` does not accept a value".to_string());
                    }
                    use_exports = true;
                }
                "--cross-game" => {
                    if inline.is_some() {
                        return Err("`--cross-game` does not accept a value".to_string());
                    }
                    cross_game = true;
                }
                "--old-symbols" => {
                    old_symbols.push(PathBuf::from(cur.take_value("--old-symbols", inline)?));
                }
                "--new-symbols" => {
                    new_symbols.push(PathBuf::from(cur.take_value("--new-symbols", inline)?));
                }
                "--carry-over" => {
                    carry_over = Some(PathBuf::from(cur.take_value("--carry-over", inline)?));
                }
                "--min-score" => {
                    let v = cur.take_value("--min-score", inline)?;
                    min_score_bp = parse_min_score_bp(&v)?;
                }
                "--include-ai-guess" => {
                    if inline.is_some() {
                        return Err("`--include-ai-guess` does not accept a value".to_string());
                    }
                    include_ai_guess = true;
                }
                "--agent" => {
                    agent = Some(cur.take_value("--agent", inline)?);
                }
                "--batch" => {
                    batch = Some(cur.take_value("--batch", inline)?);
                }
                "--new-label" => {
                    new_label = Some(cur.take_value("--new-label", inline)?);
                }
                _ => return Err(format!("unknown option `{tok}` for `reloc`")),
            }
            continue;
        }
        pos.push(tok);
    }

    require_no_extra_positionals("reloc", &pos, 2)?;
    if pos.len() < 2 {
        return Err(
            "usage: callscope reloc <old_pe> <new_pe> [--hooks <hooks.json>] [--use-exports] [--cross-game] [--old-symbols <file>] [--new-symbols <file>] [--carry-over <map.sqlite3>] [--min-score <0..=1>] [--include-ai-guess] [--agent <id>] [--batch <id>] [--new-label <label>]"
                .to_string(),
        );
    }
    Ok(Command::Reloc(RelocArgs {
        old_pe: PathBuf::from(&pos[0]),
        new_pe: PathBuf::from(&pos[1]),
        hooks,
        use_exports,
        cross_game,
        old_symbols,
        new_symbols,
        carry_over,
        min_score_bp,
        include_ai_guess,
        agent,
        batch,
        new_label,
    }))
}

fn parse_unwind_dump(cur: &mut ArgCursor, global: &mut GlobalOpts) -> Result<Command, String> {
    let mut pos = Vec::new();
    let mut thread = None;
    let mut literal = false;

    while let Some(tok) = cur.next() {
        if !literal && tok == "--" {
            literal = true;
            continue;
        }
        if !literal && tok.starts_with('-') {
            let (flag, inline) = split_flag(&tok);
            if try_parse_global_flag(flag, inline.clone(), cur, global)? {
                continue;
            }
            match flag {
                "--thread" => {
                    let v = cur.take_value("--thread", inline)?;
                    thread = Some(parse_u32_auto(&v, "--thread")?);
                }
                _ => return Err(format!("unknown option `{tok}` for `unwind-dump`")),
            }
            continue;
        }
        pos.push(tok);
    }

    require_no_extra_positionals("unwind-dump", &pos, 2)?;
    if pos.len() < 2 {
        return Err("usage: callscope unwind-dump <pe> <dump.dmp> [--thread <tid>]".to_string());
    }
    Ok(Command::UnwindDump(UnwindDumpArgs {
        pe: PathBuf::from(&pos[0]),
        dump: PathBuf::from(&pos[1]),
        thread,
    }))
}

fn parse_merge_trace(cur: &mut ArgCursor, global: &mut GlobalOpts) -> Result<Command, String> {
    let mut pos = Vec::new();
    let mut hooks = None;
    let mut literal = false;

    while let Some(tok) = cur.next() {
        if !literal && tok == "--" {
            literal = true;
            continue;
        }
        if !literal && tok.starts_with('-') {
            let (flag, inline) = split_flag(&tok);
            if try_parse_global_flag(flag, inline.clone(), cur, global)? {
                continue;
            }
            match flag {
                "--hooks" => hooks = Some(PathBuf::from(cur.take_value("--hooks", inline)?)),
                _ => return Err(format!("unknown option `{tok}` for `merge-trace`")),
            }
            continue;
        }
        pos.push(tok);
    }

    require_no_extra_positionals("merge-trace", &pos, 2)?;
    if pos.len() < 2 {
        return Err(
            "usage: callscope merge-trace <pe> <trace.jsonl> [--hooks <hooks.json>]".to_string(),
        );
    }
    Ok(Command::MergeTrace(MergeTraceArgs {
        pe: PathBuf::from(&pos[0]),
        trace: PathBuf::from(&pos[1]),
        hooks,
    }))
}

fn parse_addrlib_check(cur: &mut ArgCursor, global: &mut GlobalOpts) -> Result<Command, String> {
    let mut pos = Vec::new();
    let mut contracts = None;
    let mut scan = Vec::new();
    let mut variant = RelocVariant::Ae;
    let mut cpp_out = None;
    let mut namespace = None;
    let mut diff = None;
    let mut literal = false;

    while let Some(tok) = cur.next() {
        if !literal && tok == "--" {
            literal = true;
            continue;
        }
        if !literal && tok.starts_with('-') {
            let (flag, inline) = split_flag(&tok);
            if try_parse_global_flag(flag, inline.clone(), cur, global)? {
                continue;
            }
            match flag {
                "--contracts" => {
                    contracts = Some(PathBuf::from(cur.take_value("--contracts", inline)?));
                }
                "--scan" => {
                    scan.push(PathBuf::from(cur.take_value("--scan", inline)?));
                }
                "--variant" => {
                    let v = cur.take_value("--variant", inline)?;
                    variant = RelocVariant::parse(&v)?;
                }
                "--cpp-out" => {
                    cpp_out = Some(PathBuf::from(cur.take_value("--cpp-out", inline)?));
                }
                "--namespace" => {
                    namespace = Some(cur.take_value("--namespace", inline)?);
                }
                "--diff" => {
                    let new_pe = PathBuf::from(cur.take_value("--diff", inline)?);
                    let new_lib = PathBuf::from(cur.next().ok_or_else(|| {
                        "missing <new_versionlib.bin> for `--diff <new_pe> <new_versionlib.bin>`"
                            .to_string()
                    })?);
                    diff = Some((new_pe, new_lib));
                }
                _ => return Err(format!("unknown option `{tok}` for `addrlib-check`")),
            }
            continue;
        }
        pos.push(tok);
    }

    require_no_extra_positionals("addrlib-check", &pos, 2)?;
    if pos.len() < 2 {
        return Err(
            "usage: callscope addrlib-check <pe> <versionlib.bin> [--contracts <manifest.json>] [--scan <plugin_dir>] [--variant se|ae|vr] [--cpp-out <header.hpp>] [--namespace <ns>] [--diff <new_pe> <new_versionlib.bin>]"
                .to_string(),
        );
    }
    if cpp_out.is_some() && contracts.is_none() && scan.is_empty() {
        return Err("`--cpp-out` requires `--contracts <manifest.json>` or `--scan <plugin_dir>`".to_string());
    }

    Ok(Command::AddrlibCheck(AddrlibCheckArgs {
        pe: PathBuf::from(&pos[0]),
        versionlib: PathBuf::from(&pos[1]),
        contracts,
        scan,
        variant,
        cpp_out,
        namespace,
        diff,
    }))
}

fn parse_scan_contracts(cur: &mut ArgCursor, global: &mut GlobalOpts) -> Result<Command, String> {
    let mut pos = Vec::new();
    let mut contracts_out = None;
    let mut hooks_out = None;
    let mut name = None;
    let mut module_name = None;
    let mut variant = RelocVariant::Ae;
    let mut include_explicit_offsets = true;
    let mut literal = false;

    while let Some(tok) = cur.next() {
        if !literal && tok == "--" {
            literal = true;
            continue;
        }
        if !literal && tok.starts_with('-') {
            let (flag, inline) = split_flag(&tok);
            if try_parse_global_flag(flag, inline.clone(), cur, global)? {
                continue;
            }
            match flag {
                "--contracts-out" => {
                    contracts_out = Some(PathBuf::from(cur.take_value("--contracts-out", inline)?));
                }
                "--hooks-out" => {
                    hooks_out = Some(PathBuf::from(cur.take_value("--hooks-out", inline)?));
                }
                "--name" => {
                    name = Some(cur.take_value("--name", inline)?);
                }
                "--module" => {
                    module_name = Some(cur.take_value("--module", inline)?);
                }
                "--variant" => {
                    let v = cur.take_value("--variant", inline)?;
                    variant = RelocVariant::parse(&v)?;
                }
                "--no-explicit-offsets" => {
                    if inline.is_some() {
                        return Err("`--no-explicit-offsets` does not accept a value".to_string());
                    }
                    include_explicit_offsets = false;
                }
                _ => return Err(format!("unknown option `{tok}` for `scan-contracts`")),
            }
            continue;
        }
        pos.push(tok);
    }

    if pos.is_empty() {
        return Err(
            "usage: callscope scan-contracts <path...> [--contracts-out <manifest.json>] [--hooks-out <hooks.json>] [--name <suite>] [--module <exe>] [--variant se|ae|vr] [--no-explicit-offsets]"
                .to_string(),
        );
    }

    Ok(Command::ScanContracts(ScanContractsArgs {
        paths: pos.into_iter().map(PathBuf::from).collect(),
        contracts_out,
        hooks_out,
        name,
        module_name,
        variant,
        include_explicit_offsets,
    }))
}

fn parse_update_check(cur: &mut ArgCursor, global: &mut GlobalOpts) -> Result<Command, String> {
    let mut pos = Vec::new();
    let mut contracts = None;
    let mut scan = Vec::new();
    let mut old_addrlib = None;
    let mut new_addrlib = None;
    let mut hooks = None;
    let mut old_symbols = Vec::new();
    let mut new_symbols = Vec::new();
    let mut use_exports = false;
    let mut variant = RelocVariant::Ae;
    let mut literal = false;

    while let Some(tok) = cur.next() {
        if !literal && tok == "--" {
            literal = true;
            continue;
        }
        if !literal && tok.starts_with('-') {
            let (flag, inline) = split_flag(&tok);
            if try_parse_global_flag(flag, inline.clone(), cur, global)? {
                continue;
            }
            match flag {
                "--contracts" => {
                    contracts = Some(PathBuf::from(cur.take_value("--contracts", inline)?));
                }
                "--scan" => {
                    scan.push(PathBuf::from(cur.take_value("--scan", inline)?));
                }
                "--old-addrlib" => {
                    old_addrlib = Some(PathBuf::from(cur.take_value("--old-addrlib", inline)?));
                }
                "--new-addrlib" => {
                    new_addrlib = Some(PathBuf::from(cur.take_value("--new-addrlib", inline)?));
                }
                "--hooks" => {
                    hooks = Some(PathBuf::from(cur.take_value("--hooks", inline)?));
                }
                "--old-symbols" => {
                    old_symbols.push(PathBuf::from(cur.take_value("--old-symbols", inline)?));
                }
                "--new-symbols" => {
                    new_symbols.push(PathBuf::from(cur.take_value("--new-symbols", inline)?));
                }
                "--use-exports" => {
                    if inline.is_some() {
                        return Err("`--use-exports` does not accept a value".to_string());
                    }
                    use_exports = true;
                }
                "--variant" => {
                    let v = cur.take_value("--variant", inline)?;
                    variant = RelocVariant::parse(&v)?;
                }
                _ => return Err(format!("unknown option `{tok}` for `update-check`")),
            }
            continue;
        }
        pos.push(tok);
    }

    require_no_extra_positionals("update-check", &pos, 2)?;
    if pos.len() < 2 {
        return Err(
            "usage: callscope update-check <old_pe> <new_pe> [--contracts <manifest.json>] [--scan <plugin_dir>] [--old-addrlib <old.bin>] [--new-addrlib <new.bin>] [--hooks <hooks.json>] [--use-exports] [--variant se|ae|vr]"
                .to_string(),
        );
    }

    Ok(Command::UpdateCheck(UpdateCheckArgs {
        old_pe: PathBuf::from(&pos[0]),
        new_pe: PathBuf::from(&pos[1]),
        contracts,
        scan,
        old_addrlib,
        new_addrlib,
        hooks,
        old_symbols,
        new_symbols,
        use_exports,
        variant,
    }))
}

fn parse_export(cur: &mut ArgCursor, global: &mut GlobalOpts) -> Result<Command, String> {
    let mut pos = Vec::new();
    let mut sqlite = None;
    let mut bundle = None;
    let mut html = None;
    let mut dot = None;
    let mut mermaid_calls = None;
    let mut mermaid_rtti = None;
    let mut safe_summary_md = None;
    let mut safe_summary_json = None;
    let mut root = None;
    let mut depth = 3usize;
    let mut max_nodes = None;
    let mut class_filter = None;
    let mut hook_targets = Vec::new();
    let mut reloc_with = None;
    let mut use_exports = false;
    let mut hooks = None;
    let mut dump = None;
    let mut trace = None;
    let mut contracts = None;
    let mut literal = false;

    while let Some(tok) = cur.next() {
        if !literal && tok == "--" {
            literal = true;
            continue;
        }
        if !literal && tok.starts_with('-') {
            let (flag, inline) = split_flag(&tok);
            if try_parse_global_flag(flag, inline.clone(), cur, global)? {
                continue;
            }
            match flag {
                "--sqlite" => sqlite = Some(PathBuf::from(cur.take_value("--sqlite", inline)?)),
                "--bundle" => bundle = Some(PathBuf::from(cur.take_value("--bundle", inline)?)),
                "--html" => html = Some(PathBuf::from(cur.take_value("--html", inline)?)),
                "--dot" => dot = Some(PathBuf::from(cur.take_value("--dot", inline)?)),
                "--mermaid-calls" => {
                    mermaid_calls = Some(PathBuf::from(cur.take_value("--mermaid-calls", inline)?));
                }
                "--mermaid-rtti" => {
                    mermaid_rtti = Some(PathBuf::from(cur.take_value("--mermaid-rtti", inline)?));
                }
                "--safe-summary-md" => {
                    safe_summary_md =
                        Some(PathBuf::from(cur.take_value("--safe-summary-md", inline)?));
                }
                "--safe-summary-json" => {
                    safe_summary_json =
                        Some(PathBuf::from(cur.take_value("--safe-summary-json", inline)?));
                }
                "--root" => root = Some(cur.take_value("--root", inline)?),
                "--depth" => {
                    let v = cur.take_value("--depth", inline)?;
                    depth = parse_usize_auto(&v, "--depth")?;
                }
                "--max-nodes" => {
                    let v = cur.take_value("--max-nodes", inline)?;
                    max_nodes = Some(parse_usize_auto(&v, "--max-nodes")?);
                }
                "--class" => class_filter = Some(cur.take_value("--class", inline)?),
                "--hook-targets" => {
                    let list = cur.take_value("--hook-targets", inline)?;
                    for item in list.split(',') {
                        let trimmed = item.trim();
                        if !trimmed.is_empty() {
                            hook_targets.push(trimmed.to_string());
                        }
                    }
                }
                "--reloc-with" => {
                    reloc_with = Some(PathBuf::from(cur.take_value("--reloc-with", inline)?));
                }
                "--use-exports" => {
                    if inline.is_some() {
                        return Err("`--use-exports` does not accept a value".to_string());
                    }
                    use_exports = true;
                }
                "--hooks" => hooks = Some(PathBuf::from(cur.take_value("--hooks", inline)?)),
                "--dump" => dump = Some(PathBuf::from(cur.take_value("--dump", inline)?)),
                "--trace" => trace = Some(PathBuf::from(cur.take_value("--trace", inline)?)),
                "--contracts" => {
                    contracts = Some(PathBuf::from(cur.take_value("--contracts", inline)?));
                }
                _ => return Err(format!("unknown option `{tok}` for `export`")),
            }
            continue;
        }
        pos.push(tok);
    }

    require_no_extra_positionals("export", &pos, 1)?;
    let pe = pos
        .into_iter()
        .next()
        .ok_or_else(|| "usage: callscope export <pe> [export options]".to_string())?;

    let args = ExportArgs {
        pe: PathBuf::from(pe),
        sqlite,
        bundle,
        html,
        dot,
        mermaid_calls,
        mermaid_rtti,
        safe_summary_md,
        safe_summary_json,
        root,
        depth,
        max_nodes,
        class_filter,
        hook_targets,
        reloc_with,
        use_exports,
        hooks,
        dump,
        trace,
        contracts,
    };

    if !args.has_any_output() {
        return Err(
            "`export` requires at least one output flag (--sqlite, --bundle, --html, --dot, --mermaid-calls, --mermaid-rtti, --safe-summary-md, --safe-summary-json)"
                .to_string(),
        );
    }

    // Consume any remaining unused check cleanly (peek is used in tests if needed)
    let _ = cur.peek();
    Ok(Command::Export(Box::new(args)))
}

fn parse_db(cur: &mut ArgCursor, global: &mut GlobalOpts) -> Result<Command, String> {
    let action = cur.next().ok_or_else(|| {
        "usage: callscope db <ingest|stats|search|callers|callees|class|hooks|sql> [options]"
            .to_string()
    })?;
    let mut pos = Vec::new();
    let mut db: Option<PathBuf> = None;
    let mut limit = 25usize;
    let mut depth = 1usize;
    let mut verdict: Option<String> = None;
    let mut literal = false;

    while let Some(tok) = cur.next() {
        if !literal && tok == "--" {
            literal = true;
            continue;
        }
        if !literal && tok.starts_with('-') {
            let (flag, inline) = split_flag(&tok);
            if try_parse_global_flag(flag, inline.clone(), cur, global)? {
                continue;
            }
            match flag {
                "--db" => db = Some(PathBuf::from(cur.take_value("--db", inline)?)),
                "--limit" if action == "search" => {
                    let v = cur.take_value("--limit", inline)?;
                    limit = parse_usize_auto(&v, "--limit")?;
                }
                "--depth" if action == "callees" => {
                    let v = cur.take_value("--depth", inline)?;
                    depth = parse_usize_auto(&v, "--depth")?;
                }
                "--verdict" if action == "hooks" => {
                    verdict = Some(cur.take_value("--verdict", inline)?);
                }
                _ => return Err(format!("unknown option `{tok}` for `db {action}`")),
            }
            continue;
        }
        pos.push(tok);
    }

    let db_path = db.ok_or_else(|| format!("`db {action}` requires `--db <path>`"))?;
    let cmd = match action.as_str() {
        "ingest" => {
            require_no_extra_positionals("db ingest", &pos, 1)?;
            let bundle = pos
                .into_iter()
                .next()
                .ok_or_else(|| "usage: callscope db ingest <bundle.json> --db <path>".to_string())?;
            DbArgs::Ingest {
                bundle: PathBuf::from(bundle),
                db: db_path,
            }
        }
        "stats" => {
            require_no_extra_positionals("db stats", &pos, 0)?;
            DbArgs::Stats { db: db_path }
        }
        "search" => {
            require_no_extra_positionals("db search", &pos, 1)?;
            let query = pos
                .into_iter()
                .next()
                .ok_or_else(|| "usage: callscope db search <query> --db <path> [--limit N]".to_string())?;
            DbArgs::Search {
                query,
                db: db_path,
                limit,
            }
        }
        "callers" => {
            require_no_extra_positionals("db callers", &pos, 1)?;
            let target = pos
                .into_iter()
                .next()
                .ok_or_else(|| "usage: callscope db callers <target> --db <path>".to_string())?;
            DbArgs::Callers {
                target,
                db: db_path,
            }
        }
        "callees" => {
            require_no_extra_positionals("db callees", &pos, 1)?;
            let target = pos
                .into_iter()
                .next()
                .ok_or_else(|| {
                    "usage: callscope db callees <target> --db <path> [--depth N]".to_string()
                })?;
            DbArgs::Callees {
                target,
                db: db_path,
                depth,
            }
        }
        "class" => {
            require_no_extra_positionals("db class", &pos, 1)?;
            let pattern = pos
                .into_iter()
                .next()
                .ok_or_else(|| "usage: callscope db class <pattern> --db <path>".to_string())?;
            DbArgs::Class {
                pattern,
                db: db_path,
            }
        }
        "hooks" => {
            require_no_extra_positionals("db hooks", &pos, 0)?;
            DbArgs::Hooks {
                db: db_path,
                verdict,
            }
        }
        "sql" => {
            require_no_extra_positionals("db sql", &pos, 1)?;
            let query = pos
                .into_iter()
                .next()
                .ok_or_else(|| "usage: callscope db sql \"<SELECT ...>\" --db <path>".to_string())?;
            DbArgs::Sql { query, db: db_path }
        }
        other => {
            return Err(format!(
                "unknown `db` subcommand `{other}` (expected: ingest, stats, search, callers, callees, class, hooks, sql)"
            ));
        }
    };
    Ok(Command::Db(cmd))
}

fn parse_i64_pos(s: &str, label: &str) -> Result<i64, String> {
    s.parse::<i64>()
        .map_err(|_| format!("invalid integer `{s}` for `{label}`"))
}

/// A command is an independent undo unit unless the caller explicitly groups
/// it. The suffix is opaque, carries no build address and conveys no ordering.
pub(crate) fn fresh_batch(prefix: &str) -> String {
    use std::hash::{BuildHasher, RandomState};
    use std::sync::atomic::{AtomicU64, Ordering};
    static SERIAL: AtomicU64 = AtomicU64::new(0);
    let serial = SERIAL.fetch_add(1, Ordering::Relaxed);
    let seed = (std::process::id(), std::time::SystemTime::now(), serial);
    let nonce = RandomState::new().hash_one(seed);
    format_batch(prefix, nonce, serial)
}

fn format_batch(prefix: &str, nonce: u64, serial: u64) -> String {
    // Hex or decimal noise can look like a Win64 VA to the export guard.
    // Keep all 64 bits per field using an alphabet outside the hex range.
    let mut id = String::from(prefix);
    for value in [nonce, serial] {
        id.push('-');
        for byte in value.to_be_bytes() {
            id.push(char::from(b'g' + (byte >> 4)));
            id.push(char::from(b'g' + (byte & 15)));
        }
    }
    id
}

fn parse_map(cur: &mut ArgCursor, global: &mut GlobalOpts) -> Result<Command, String> {
    // Allow global flags such as `--map <path>` either before or after `<action>`.
    let mut action: Option<String> = None;
    while let Some(tok) = cur.next() {
        if tok.starts_with('-') {
            let (flag, inline) = split_flag(&tok);
            if try_parse_global_flag(flag, inline, cur, global)? {
                continue;
            }
            return Err(format!("unknown option `{tok}` before `map` action"));
        }
        action = Some(tok);
        break;
    }
    let action = action.ok_or_else(|| {
        "usage: callscope map <init|register-build|set-name|import-symbols|note|list|show|history|rollback|export-symbols|export-jsonl> --map <path> [options]"
            .to_string()
    })?;

    let mut pos = Vec::new();
    let mut game: Option<String> = None;
    let mut pe_flag: Option<PathBuf> = None;
    let mut label: Option<String> = None;
    let mut kind = "function".to_string();
    let mut signature: Option<String> = None;
    let mut confidence = "ai_guess".to_string();
    let mut agent = "cli".to_string();
    let mut batch: Option<String> = None;
    let mut evidence: Option<String> = None;
    let mut legacy_replay = None;
    let mut confirm_legacy_order = false;
    let mut force = false;
    let mut dry_run = false;
    let mut entity: Option<i64> = None;
    let mut min_confidence: Option<String> = None;
    let mut limit = 100usize;
    let mut clean_room = false;
    let mut literal = false;

    while let Some(tok) = cur.next() {
        if !literal && tok == "--" {
            literal = true;
            continue;
        }
        if !literal && tok.starts_with('-') {
            let (flag, inline) = split_flag(&tok);
            if try_parse_global_flag(flag, inline.clone(), cur, global)? {
                continue;
            }
            match flag {
                "--legacy-replay" if action == "rollback" => {
                    if legacy_replay.is_some() {
                        return Err("supply only one `--legacy-replay` map".into());
                    }
                    legacy_replay = Some(PathBuf::from(cur.take_value("--legacy-replay", inline)?));
                }
                "--confirm-legacy-order" if action == "rollback" => {
                    if inline.is_some() || confirm_legacy_order {
                        return Err("supply `--confirm-legacy-order` once without a value".into());
                    }
                    confirm_legacy_order = true;
                }
                "--game" if action == "init" => {
                    game = Some(cur.take_value("--game", inline)?);
                }
                "--pe" if matches!(action.as_str(), "list" | "show" | "note") => {
                    pe_flag = Some(PathBuf::from(cur.take_value("--pe", inline)?));
                }
                "--label"
                    if matches!(
                        action.as_str(),
                        "register-build" | "set-name" | "import-symbols" | "note"
                    ) =>
                {
                    label = Some(cur.take_value("--label", inline)?);
                }
                "--kind" if matches!(action.as_str(), "set-name" | "import-symbols" | "note") => {
                    kind = cur.take_value("--kind", inline)?;
                }
                "--signature" if action == "set-name" => {
                    signature = Some(cur.take_value("--signature", inline)?);
                }
                "--confidence"
                    if matches!(action.as_str(), "set-name" | "import-symbols" | "note") =>
                {
                    confidence = cur.take_value("--confidence", inline)?;
                }
                "--agent"
                    if matches!(
                        action.as_str(),
                        "set-name" | "import-symbols" | "note" | "rollback"
                    ) =>
                {
                    agent = cur.take_value("--agent", inline)?;
                }
                "--batch"
                    if matches!(
                        action.as_str(),
                        "set-name" | "import-symbols" | "note" | "history" | "rollback"
                    ) =>
                {
                    batch = Some(cur.take_value("--batch", inline)?);
                }
                "--evidence"
                    if matches!(action.as_str(), "set-name" | "import-symbols" | "note") =>
                {
                    evidence = Some(cur.take_value("--evidence", inline)?);
                }
                "--force" if matches!(action.as_str(), "set-name" | "import-symbols") => {
                    if inline.is_some() {
                        return Err("`--force` does not accept a value".to_string());
                    }
                    force = true;
                }
                "--dry-run" if action == "import-symbols" => {
                    if inline.is_some() {
                        return Err("`--dry-run` does not accept a value".to_string());
                    }
                    dry_run = true;
                }
                "--entity" if matches!(action.as_str(), "note" | "show" | "history") => {
                    let v = cur.take_value("--entity", inline)?;
                    entity = Some(parse_i64_pos(&v, "--entity")?);
                }
                "--min-confidence" if matches!(action.as_str(), "list" | "export-symbols") => {
                    min_confidence = Some(cur.take_value("--min-confidence", inline)?);
                }
                "--limit" if matches!(action.as_str(), "list" | "history") => {
                    let v = cur.take_value("--limit", inline)?;
                    limit = parse_usize_auto(&v, "--limit")?;
                }
                "--clean-room" if action == "export-jsonl" => {
                    if inline.is_some() {
                        return Err("`--clean-room` does not accept a value".to_string());
                    }
                    clean_room = true;
                }
                _ => return Err(format!("unknown option `{tok}` for `map {action}`")),
            }
            continue;
        }
        pos.push(tok);
    }

    let map_path = global
        .map
        .clone()
        .ok_or_else(|| format!("`map {action}` requires `--map <path>`"))?;

    let cmd = match action.as_str() {
        "init" => {
            require_no_extra_positionals("map init", &pos, 0)?;
            MapArgs::Init {
                map: map_path,
                game,
            }
        }
        "register-build" => {
            require_no_extra_positionals("map register-build", &pos, 1)?;
            let pe = pos.into_iter().next().ok_or_else(|| {
                "usage: callscope map register-build <pe> --map <path> [--label <label>]"
                    .to_string()
            })?;
            MapArgs::RegisterBuild {
                map: map_path,
                pe: PathBuf::from(pe),
                label,
            }
        }
        "set-name" => {
            require_no_extra_positionals("map set-name", &pos, 3)?;
            if pos.len() < 3 {
                return Err(
                    "usage: callscope map set-name <pe> <target> <name> --map <path> [--kind <function|class|vtable|global>] [--signature <sig>] [--confidence <ai_guess|carried_over|confirmed>] [--agent <id>] [--batch <id>] [--evidence <ref>] [--label <label>] [--force]"
                        .to_string(),
                );
            }
            MapArgs::SetName {
                map: map_path,
                pe: PathBuf::from(&pos[0]),
                target: pos[1].clone(),
                name: pos[2].clone(),
                kind,
                signature,
                confidence,
                agent,
                batch: batch.unwrap_or_else(|| fresh_batch("manual")),
                evidence: evidence.unwrap_or_else(|| "manual".to_string()),
                label,
                force,
            }
        }
        "import-symbols" => {
            require_no_extra_positionals("map import-symbols", &pos, 2)?;
            if pos.len() < 2 {
                return Err(
                    "usage: callscope map import-symbols <pe> <file> --map <path> [--kind <function|class|vtable|global>] [--confidence <ai_guess|carried_over|confirmed>] [--agent <id>] [--batch <id>] [--evidence <ref>] [--label <label>] [--force] [--dry-run]"
                        .to_string(),
                );
            }
            MapArgs::ImportSymbols {
                map: map_path,
                pe: PathBuf::from(&pos[0]),
                symbols_file: PathBuf::from(&pos[1]),
                kind,
                confidence,
                agent,
                batch: batch.unwrap_or_else(|| fresh_batch("import-symbols")),
                evidence: evidence.unwrap_or_else(|| "symbol-import".to_string()),
                label,
                force,
                dry_run,
            }
        }
        "note" => {
            let note_evidence = evidence.unwrap_or_else(|| "manual".to_string());
            if let Some(eid) = entity {
                require_no_extra_positionals("map note", &pos, 1)?;
                let body = pos.into_iter().next().ok_or_else(|| {
                    "usage: callscope map note --entity <id> <body> --map <path>".to_string()
                })?;
                MapArgs::Note {
                    map: map_path,
                    pe: pe_flag,
                    target: None,
                    entity: Some(eid),
                    body,
                    kind,
                    confidence,
                    agent,
                    batch: batch.unwrap_or_else(|| fresh_batch("note")),
                    evidence: note_evidence,
                    label,
                }
            } else {
                require_no_extra_positionals("map note", &pos, 3)?;
                if pos.len() < 3 {
                    return Err(
                        "usage: callscope map note (<pe> <target> | --entity <id>) <body> --map <path> [--confidence <...>] [--agent <id>] [--batch <id>] [--evidence <ref>]"
                            .to_string(),
                    );
                }
                MapArgs::Note {
                    map: map_path,
                    pe: Some(PathBuf::from(&pos[0])),
                    target: Some(pos[1].clone()),
                    entity: None,
                    body: pos[2].clone(),
                    kind,
                    confidence,
                    agent,
                    batch: batch.unwrap_or_else(|| fresh_batch("note")),
                    evidence: note_evidence,
                    label,
                }
            }
        }
        "list" => {
            require_no_extra_positionals("map list", &pos, 1)?;
            let pe = pe_flag.or_else(|| pos.into_iter().next().map(PathBuf::from));
            MapArgs::List {
                map: map_path,
                pe,
                min_confidence,
                limit,
            }
        }
        "show" => {
            if let Some(eid) = entity {
                require_no_extra_positionals("map show", &pos, 0)?;
                MapArgs::Show {
                    map: map_path,
                    pe: pe_flag,
                    target: None,
                    entity: Some(eid),
                }
            } else {
                require_no_extra_positionals("map show", &pos, 2)?;
                if pos.len() < 2 {
                    return Err(
                        "usage: callscope map show (<pe> <target> | --entity <id>) --map <path>"
                            .to_string(),
                    );
                }
                MapArgs::Show {
                    map: map_path,
                    pe: Some(PathBuf::from(&pos[0])),
                    target: Some(pos[1].clone()),
                    entity: None,
                }
            }
        }
        "history" => {
            require_no_extra_positionals("map history", &pos, 0)?;
            MapArgs::History {
                map: map_path,
                entity,
                batch,
                limit,
            }
        }
        "rollback" => {
            require_no_extra_positionals("map rollback", &pos, 1)?;
            if confirm_legacy_order && legacy_replay.is_none() {
                return Err("`--confirm-legacy-order` requires `--legacy-replay`".into());
            }
            let batch_id = batch
                .or_else(|| pos.into_iter().next())
                .ok_or_else(|| {
                    "usage: callscope map rollback --batch <batch_id> --map <path> [--agent <id>]"
                        .to_string()
                })?;
            MapArgs::Rollback {
                map: map_path,
                batch: batch_id,
                agent,
                legacy_replay,
                confirm_legacy_order,
            }
        }
        "export-symbols" => {
            require_no_extra_positionals("map export-symbols", &pos, 1)?;
            let pe = pos.into_iter().next().ok_or_else(|| {
                "usage: callscope map export-symbols <pe> --map <path> [--min-confidence <ai_guess|carried_over|confirmed>]"
                    .to_string()
            })?;
            MapArgs::ExportSymbols {
                map: map_path,
                pe: PathBuf::from(pe),
                min_confidence: min_confidence.unwrap_or_else(|| "ai_guess".to_string()),
            }
        }
        "export-jsonl" => {
            require_no_extra_positionals("map export-jsonl", &pos, 0)?;
            MapArgs::ExportJsonl {
                map: map_path,
                clean_room,
            }
        }
        other => {
            return Err(format!(
                "unknown `map` subcommand `{other}` (expected: init, register-build, set-name, import-symbols, note, list, show, history, rollback, export-symbols, export-jsonl)"
            ));
        }
    };
    Ok(Command::Map(cmd))
}

fn parse_dump(cur: &mut ArgCursor, global: &mut GlobalOpts) -> Result<Command, String> {
    let mut pos = Vec::new();
    let mut mode = "asm".to_string();
    let mut raw_bytes = false;
    let mut max_insns: Option<usize> = None;
    let mut force_packed = false;
    let mut timeout_ms = 15_000u64;
    let mut max_timeout_ms = 120_000u64;
    let mut fixed_timeout = false;
    let mut workers: Option<usize> = None;
    let mut recycle_after = 500usize;
    let mut worker: Option<PathBuf> = None;
    let mut sleigh_dir: Option<PathBuf> = None;
    let mut discover = false;
    let mut filter: Option<String> = None;
    let mut all = false;
    let mut limit: Option<usize> = None;
    let mut progress_log: Option<PathBuf> = None;
    let mut literal = false;

    while let Some(tok) = cur.next() {
        if !literal && tok == "--" {
            literal = true;
            continue;
        }
        if !literal && tok.starts_with('-') {
            let (flag, inline) = split_flag(&tok);
            if try_parse_global_flag(flag, inline.clone(), cur, global)? {
                continue;
            }
            match flag {
                "--mode" => mode = cur.take_value("--mode", inline)?,
                "--raw-bytes" => {
                    if inline.is_some() {
                        return Err("`--raw-bytes` does not accept a value".to_string());
                    }
                    raw_bytes = true;
                }
                "--max-insns" => {
                    let v = cur.take_value("--max-insns", inline)?;
                    max_insns = Some(parse_usize_auto(&v, "--max-insns")?);
                }
                "--force-packed" => {
                    if inline.is_some() {
                        return Err("`--force-packed` does not accept a value".to_string());
                    }
                    force_packed = true;
                }
                "--timeout-ms" => {
                    let v = cur.take_value("--timeout-ms", inline)?;
                    timeout_ms = v
                        .parse::<u64>()
                        .map_err(|_| format!("invalid integer `{v}` for `--timeout-ms`"))?;
                    if timeout_ms == 0 {
                        return Err("`--timeout-ms` must be greater than 0".to_string());
                    }
                }
                "--max-timeout-ms" => {
                    let v = cur.take_value("--max-timeout-ms", inline)?;
                    max_timeout_ms = v
                        .parse::<u64>()
                        .map_err(|_| format!("invalid integer `{v}` for `--max-timeout-ms`"))?;
                    if max_timeout_ms == 0 {
                        return Err("`--max-timeout-ms` must be greater than 0".to_string());
                    }
                }
                "--fixed-timeout" => {
                    if inline.is_some() {
                        return Err("`--fixed-timeout` does not accept a value".to_string());
                    }
                    fixed_timeout = true;
                }
                "--workers" => {
                    let v = cur.take_value("--workers", inline)?;
                    let n = parse_usize_auto(&v, "--workers")?;
                    if n == 0 {
                        return Err("`--workers` must be greater than 0".to_string());
                    }
                    workers = Some(n);
                }
                "--recycle-after" => {
                    let v = cur.take_value("--recycle-after", inline)?;
                    recycle_after = parse_usize_auto(&v, "--recycle-after")?;
                }
                "--worker" => {
                    worker = Some(PathBuf::from(cur.take_value("--worker", inline)?));
                }
                "--sleigh-dir" => {
                    sleigh_dir = Some(PathBuf::from(cur.take_value("--sleigh-dir", inline)?));
                }
                "--discover" => {
                    if inline.is_some() {
                        return Err("`--discover` does not accept a value".to_string());
                    }
                    discover = true;
                }
                "--filter" => {
                    filter = Some(cur.take_value("--filter", inline)?);
                }
                "--all" => {
                    if inline.is_some() {
                        return Err("`--all` does not accept a value".to_string());
                    }
                    all = true;
                }
                "--limit" => {
                    let v = cur.take_value("--limit", inline)?;
                    limit = Some(parse_usize_auto(&v, "--limit")?);
                }
                "--progress-log" => {
                    progress_log = Some(PathBuf::from(cur.take_value("--progress-log", inline)?));
                }
                _ => return Err(format!("unknown option `{tok}` for `dump`")),
            }
            continue;
        }
        pos.push(tok);
    }

    if pos.is_empty() || (pos.len() == 1 && !all && filter.is_none()) {
        return Err(
            "usage: callscope dump <pe> (<target...> | --all | --filter <pat>) [--mode asm|c|both] [--raw-bytes] [--max-insns N] [--force-packed] [--timeout-ms MS] [--max-timeout-ms MS] [--fixed-timeout] [--workers N] [--recycle-after N] [--worker <path>] [--sleigh-dir <dir>] [--discover] [--limit N] [--progress-log <file.jsonl>]"
                .to_string(),
        );
    }
    let pe = PathBuf::from(pos.remove(0));
    Ok(Command::Dump(DumpArgs {
        pe,
        targets: pos,
        mode,
        raw_bytes,
        max_insns,
        force_packed,
        timeout_ms,
        max_timeout_ms,
        fixed_timeout,
        workers,
        recycle_after,
        worker,
        sleigh_dir,
        discover,
        filter,
        all,
        limit,
        progress_log,
    }))
}

fn parse_bp_unit(raw: &str, flag: &str) -> Result<u32, String> {
    let val: f64 = raw
        .parse()
        .map_err(|_| format!("invalid `{flag}` value `{raw}` (expected number in 0.0..=1.0)"))?;
    if !val.is_finite() || !(0.0..=1.0).contains(&val) {
        return Err(format!(
            "invalid `{flag}` value `{raw}` (must be between 0.0 and 1.0)"
        ));
    }
    Ok((val * 10_000.0).round() as u32)
}

fn parse_rosetta(cur: &mut ArgCursor, global: &mut GlobalOpts) -> Result<Command, String> {
    let mut pos = Vec::new();
    let mut source_map = None;
    let mut source_symbols = Vec::new();
    let mut target_symbols = Vec::new();
    let mut use_exports = false;
    let mut use_rtti = false;
    let mut rosetta_only = false;
    let mut include_unnamed = false;
    let mut matched_only = false;
    let mut limit = None;
    let mut filter = None;
    let mut min_score_bp = 4500u32;
    let mut seed_min_score_bp = 6000u32;
    let mut seed_min_margin_bp = 0u32;
    let mut top_k = 3usize;
    let mut seed_map = None;
    let mut target_label = None;
    let mut agent = None;
    let mut batch = None;
    let mut literal = false;

    while let Some(tok) = cur.next() {
        if !literal && tok == "--" {
            literal = true;
            continue;
        }
        if !literal && tok.starts_with('-') {
            let (flag, inline) = split_flag(&tok);
            if try_parse_global_flag(flag, inline.clone(), cur, global)? {
                continue;
            }
            match flag {
                "--source-map" => {
                    source_map = Some(PathBuf::from(cur.take_value("--source-map", inline)?));
                }
                "--source-symbols" => {
                    source_symbols.push(PathBuf::from(cur.take_value("--source-symbols", inline)?));
                }
                "--target-symbols" => {
                    target_symbols.push(PathBuf::from(cur.take_value("--target-symbols", inline)?));
                }
                "--use-exports" => {
                    if inline.is_some() {
                        return Err("`--use-exports` does not accept a value".to_string());
                    }
                    use_exports = true;
                }
                "--use-rtti" => {
                    if inline.is_some() {
                        return Err("`--use-rtti` does not accept a value".to_string());
                    }
                    use_rtti = true;
                }
                "--rosetta-only" => {
                    if inline.is_some() {
                        return Err("`--rosetta-only` does not accept a value".to_string());
                    }
                    rosetta_only = true;
                }
                "--include-unnamed" => {
                    if inline.is_some() {
                        return Err("`--include-unnamed` does not accept a value".to_string());
                    }
                    include_unnamed = true;
                }
                "--matched-only" => {
                    if inline.is_some() {
                        return Err("`--matched-only` does not accept a value".to_string());
                    }
                    matched_only = true;
                }
                "--limit" => {
                    let v = cur.take_value("--limit", inline)?;
                    limit = Some(parse_usize_auto(&v, "--limit")?);
                }
                "--filter" => filter = Some(cur.take_value("--filter", inline)?),
                "--min-score" => {
                    let v = cur.take_value("--min-score", inline)?;
                    min_score_bp = parse_bp_unit(&v, "--min-score")?;
                }
                "--seed-min-score" => {
                    let v = cur.take_value("--seed-min-score", inline)?;
                    seed_min_score_bp = parse_bp_unit(&v, "--seed-min-score")?;
                }
                "--seed-min-margin" => {
                    let v = cur.take_value("--seed-min-margin", inline)?;
                    seed_min_margin_bp = parse_bp_unit(&v, "--seed-min-margin")?;
                }
                "--top" => {
                    let v = cur.take_value("--top", inline)?;
                    top_k = parse_usize_auto(&v, "--top")?;
                    if top_k == 0 {
                        return Err("`--top` must be greater than 0".to_string());
                    }
                }
                "--seed-map" => {
                    seed_map = Some(PathBuf::from(cur.take_value("--seed-map", inline)?));
                }
                "--target-label" => {
                    target_label = Some(cur.take_value("--target-label", inline)?);
                }
                "--agent" => agent = Some(cur.take_value("--agent", inline)?),
                "--batch" => batch = Some(cur.take_value("--batch", inline)?),
                _ => return Err(format!("unknown option `{tok}` for `rosetta`")),
            }
            continue;
        }
        pos.push(tok);
    }

    require_no_extra_positionals("rosetta", &pos, 2)?;
    if pos.len() < 2 {
        return Err(
            "usage: callscope rosetta <source_pe> <target_pe> [--source-map <map.sqlite3>] [--source-symbols <file>] [--target-symbols <file>] [--use-exports] [--use-rtti] [--rosetta-only] [--include-unnamed] [--matched-only] [--limit N] [--filter <pat>] [--min-score <0..=1>] [--top N] [--seed-map <target.map.sqlite3>] [--seed-min-score <0..=1>] [--seed-min-margin <0..=1>] [--target-label <label>] [--agent <id>] [--batch <id>]"
                .to_string(),
        );
    }

    Ok(Command::Rosetta(RosettaArgs {
        source_pe: PathBuf::from(&pos[0]),
        target_pe: PathBuf::from(&pos[1]),
        source_map,
        source_symbols,
        target_symbols,
        use_exports,
        use_rtti,
        rosetta_only,
        include_unnamed,
        matched_only,
        limit,
        filter,
        min_score_bp,
        seed_min_score_bp,
        seed_min_margin_bp,
        top_k,
        seed_map,
        target_label,
        agent,
        batch,
    }))
}

fn parse_rosetta_eval(cur: &mut ArgCursor, global: &mut GlobalOpts) -> Result<Command, String> {
    let mut pos = Vec::new();
    let mut pairs = None;
    let mut report = None;
    let mut source_map = None;
    let mut source_symbols = Vec::new();
    let mut target_symbols = Vec::new();
    let mut use_exports = false;
    let mut use_rtti = false;
    let mut rosetta_only = false;
    let mut min_score_bp = 4500u32;
    let mut top_k = 3usize;
    let mut saw_min_score = false;
    let mut saw_top = false;
    let mut literal = false;

    while let Some(tok) = cur.next() {
        if !literal && tok == "--" {
            literal = true;
            continue;
        }
        if !literal && tok.starts_with('-') {
            let (flag, inline) = split_flag(&tok);
            if try_parse_global_flag(flag, inline.clone(), cur, global)? {
                continue;
            }
            match flag {
                "--pairs" => {
                    pairs = Some(PathBuf::from(cur.take_value("--pairs", inline)?));
                }
                "--report" => {
                    report = Some(PathBuf::from(cur.take_value("--report", inline)?));
                }
                "--source-map" => {
                    source_map = Some(PathBuf::from(cur.take_value("--source-map", inline)?));
                }
                "--source-symbols" => {
                    source_symbols.push(PathBuf::from(cur.take_value("--source-symbols", inline)?));
                }
                "--target-symbols" => {
                    target_symbols.push(PathBuf::from(cur.take_value("--target-symbols", inline)?));
                }
                "--use-exports" => {
                    if inline.is_some() {
                        return Err("`--use-exports` does not accept a value".to_string());
                    }
                    use_exports = true;
                }
                "--use-rtti" => {
                    if inline.is_some() {
                        return Err("`--use-rtti` does not accept a value".to_string());
                    }
                    use_rtti = true;
                }
                "--rosetta-only" => {
                    if inline.is_some() {
                        return Err("`--rosetta-only` does not accept a value".to_string());
                    }
                    rosetta_only = true;
                }
                "--min-score" => {
                    let v = cur.take_value("--min-score", inline)?;
                    min_score_bp = parse_bp_unit(&v, "--min-score")?;
                    saw_min_score = true;
                }
                "--top" => {
                    let v = cur.take_value("--top", inline)?;
                    top_k = parse_usize_auto(&v, "--top")?;
                    if top_k == 0 {
                        return Err("`--top` must be greater than 0".to_string());
                    }
                    saw_top = true;
                }
                _ => return Err(format!("unknown option `{tok}` for `rosetta-eval`")),
            }
            continue;
        }
        pos.push(tok);
    }

    require_no_extra_positionals("rosetta-eval", &pos, 2)?;
    let usage = "usage: callscope rosetta-eval --pairs <file> (--report <rosetta.json> | <source_pe> <target_pe> [--source-map <db>] [--source-symbols <f>] [--target-symbols <f>] [--use-exports] [--use-rtti] [--rosetta-only] [--min-score <0..=1>] [--top <N>]) [--json] [--out <file>]";
    let Some(pairs) = pairs else {
        return Err(format!("missing required `--pairs <file>`\n{usage}"));
    };

    let (source_pe, target_pe) = if report.is_some() {
        if !pos.is_empty() {
            return Err(format!(
                "`--report` cannot be combined with positional PE arguments\n{usage}"
            ));
        }
        if source_map.is_some()
            || !source_symbols.is_empty()
            || !target_symbols.is_empty()
            || use_exports
            || use_rtti
            || rosetta_only
            || saw_min_score
            || saw_top
        {
            return Err(format!(
                "`--report` cannot be combined with dual-PE matching options\n{usage}"
            ));
        }
        (None, None)
    } else if pos.len() == 2 {
        (Some(PathBuf::from(&pos[0])), Some(PathBuf::from(&pos[1])))
    } else {
        return Err(format!(
            "pass either `--report <rosetta.json>` or `<source_pe> <target_pe>`\n{usage}"
        ));
    };

    Ok(Command::RosettaEval(RosettaEvalArgs {
        pairs,
        report,
        source_pe,
        target_pe,
        source_map,
        source_symbols,
        target_symbols,
        use_exports,
        use_rtti,
        rosetta_only,
        min_score_bp,
        top_k,
    }))
}

fn parse_papyrus(cur: &mut ArgCursor, global: &mut GlobalOpts) -> Result<Command, String> {
    let mut pos = Vec::new();
    let mut join = None;
    let mut out_pairs = None;
    let mut out_symbols = None;
    let mut filter = None;
    let mut limit = None;
    let mut literal = false;

    while let Some(tok) = cur.next() {
        if !literal && tok == "--" {
            literal = true;
            continue;
        }
        if !literal && tok.starts_with('-') {
            let (flag, inline) = split_flag(&tok);
            if try_parse_global_flag(flag, inline.clone(), cur, global)? {
                continue;
            }
            match flag {
                "--join" => join = Some(PathBuf::from(cur.take_value("--join", inline)?)),
                "--out-pairs" => {
                    out_pairs = Some(PathBuf::from(cur.take_value("--out-pairs", inline)?));
                }
                "--out-symbols" => {
                    out_symbols = Some(PathBuf::from(cur.take_value("--out-symbols", inline)?));
                }
                "--filter" => filter = Some(cur.take_value("--filter", inline)?),
                "--limit" => {
                    let v = cur.take_value("--limit", inline)?;
                    limit = Some(parse_usize_auto(&v, "--limit")?);
                }
                _ => return Err(format!("unknown option `{tok}` for `papyrus`")),
            }
            continue;
        }
        pos.push(tok);
    }

    let usage = "usage: callscope papyrus <pe> [--join <target_pe>] [--out-pairs <csv>] [--out-symbols <json>] [--filter <pat>] [--limit N] [--json] [--out <file>]";
    require_no_extra_positionals("papyrus", &pos, 1)?;
    let pe = pos
        .into_iter()
        .next()
        .ok_or_else(|| format!("missing required `<pe>` argument\n{usage}"))?;
    if out_pairs.is_some() && join.is_none() {
        return Err(format!(
            "`--out-pairs` requires `--join <target_pe>`\n{usage}"
        ));
    }

    Ok(Command::Papyrus(PapyrusArgs {
        pe: PathBuf::from(pe),
        join,
        out_pairs,
        out_symbols,
        filter,
        limit,
    }))
}

fn parse_view(cur: &mut ArgCursor, global: &mut GlobalOpts) -> Result<Command, String> {
    let mut db = None;
    let mut map = None;
    let mut progress = None;
    let mut c2_json = None;
    let mut pe = None;
    let mut bind = "127.0.0.1".to_string();
    let mut allow_lan = false;
    let mut port = 7842u16;
    let mut poll_ms = 500u64;
    let mut open = false;
    let mut snapshot_html = None;
    let mut snapshot_include_unstarted = false;
    let mut literal = false;

    while let Some(tok) = cur.next() {
        if !literal && tok == "--" {
            literal = true;
            continue;
        }
        if !literal && tok.starts_with('-') {
            let (flag, inline) = split_flag(&tok);
            // Note: `--map` is explicitly consumed by `view` as the watched map DB.
            if flag != "--map" && try_parse_global_flag(flag, inline.clone(), cur, global)? {
                continue;
            }
            match flag {
                "--db" => db = Some(PathBuf::from(cur.take_value("--db", inline)?)),
                "--map" => map = Some(PathBuf::from(cur.take_value("--map", inline)?)),
                "--progress" => {
                    progress = Some(PathBuf::from(cur.take_value("--progress", inline)?));
                }
                "--c2-json" => {
                    c2_json = Some(PathBuf::from(cur.take_value("--c2-json", inline)?));
                }
                "--pe" => pe = Some(PathBuf::from(cur.take_value("--pe", inline)?)),
                "--bind" => bind = cur.take_value("--bind", inline)?,
                "--allow-lan" => {
                    if inline.is_some() {
                        return Err("`--allow-lan` does not accept a value".to_string());
                    }
                    allow_lan = true;
                }
                "--port" => {
                    let v = cur.take_value("--port", inline)?;
                    port = v
                        .parse::<u16>()
                        .map_err(|_| format!("invalid port `{v}` for `--port` (expected 0..=65535)"))?;
                }
                "--poll-ms" => {
                    let v = cur.take_value("--poll-ms", inline)?;
                    poll_ms = v
                        .parse::<u64>()
                        .map_err(|_| format!("invalid integer `{v}` for `--poll-ms`"))?;
                    if poll_ms < 25 {
                        return Err("`--poll-ms` must be at least 25".to_string());
                    }
                }
                "--open" => {
                    if inline.is_some() {
                        return Err("`--open` does not accept a value".to_string());
                    }
                    open = true;
                }
                "--snapshot-html" => {
                    snapshot_html = Some(PathBuf::from(cur.take_value("--snapshot-html", inline)?));
                }
                "--snapshot-include-unstarted" => {
                    if inline.is_some() {
                        return Err(
                            "`--snapshot-include-unstarted` does not accept a value".to_string()
                        );
                    }
                    snapshot_include_unstarted = true;
                }
                _ => return Err(format!("unknown option `{tok}` for `view`")),
            }
            continue;
        }
        return Err(format!("unexpected positional argument `{tok}` for `view`"));
    }

    // Inherit a global `--map` passed before `view`, and clear `global.map` so `--pe`
    // loading never statically bakes map names into the PE catalog as "unmapped".
    if map.is_none() {
        map = global.map.take();
    } else {
        global.map = None;
    }

    if db.is_none() && map.is_none() && progress.is_none() && c2_json.is_none() && pe.is_none() {
        return Err(
            "usage: callscope view needs at least one of --db, --map, --progress, --c2-json, or --pe"
                .to_string(),
        );
    }

    Ok(Command::View(ViewArgs {
        db,
        map,
        progress,
        c2_json,
        pe,
        bind,
        allow_lan,
        port,
        poll_ms,
        open,
        snapshot_html,
        snapshot_include_unstarted,
    }))
}

fn parse_progress(cur: &mut ArgCursor, global: &mut GlobalOpts) -> Result<Command, String> {
    let Some(action) = cur.next() else {
        return Err(
            "usage: callscope progress <log | import-c2 | summary> [args...]".to_string(),
        );
    };
    let mut pos = Vec::new();
    let mut name = None;
    let mut class_name = None;
    let mut size_bytes = None;
    let mut matched_bytes = None;
    let mut diff_bytes = None;
    let mut diff_insns = None;
    let mut cause = None;
    let mut tool = None;
    let mut agent = None;
    let mut compiler = None;
    let mut elapsed_ms = None;
    let mut note = None;
    let mut out_file = None;
    let mut image_base = 0u64;
    let mut literal = false;

    while let Some(tok) = cur.next() {
        if !literal && tok == "--" {
            literal = true;
            continue;
        }
        if !literal && tok.starts_with('-') {
            let (flag, inline) = split_flag(&tok);
            // For `import-c2`, `--out` / `--ledger` specifies the JSONL ledger destination.
            if action == "import-c2" && (flag == "--out" || flag == "--ledger") {
                out_file = Some(PathBuf::from(cur.take_value(flag, inline)?));
                continue;
            }
            if try_parse_global_flag(flag, inline.clone(), cur, global)? {
                continue;
            }
            match flag {
                "--name" if action == "log" => name = Some(cur.take_value("--name", inline)?),
                "--class" if action == "log" => {
                    class_name = Some(cur.take_value("--class", inline)?);
                }
                "--size" if action == "log" => {
                    let v = cur.take_value("--size", inline)?;
                    size_bytes = Some(parse_u32_auto(&v, "--size")?);
                }
                "--matched-bytes" if action == "log" => {
                    let v = cur.take_value("--matched-bytes", inline)?;
                    matched_bytes = Some(parse_u32_auto(&v, "--matched-bytes")?);
                }
                "--diff-bytes" if action == "log" => {
                    let v = cur.take_value("--diff-bytes", inline)?;
                    diff_bytes = Some(parse_u32_auto(&v, "--diff-bytes")?);
                }
                "--diff-insns" if action == "log" => {
                    let v = cur.take_value("--diff-insns", inline)?;
                    diff_insns = Some(parse_u32_auto(&v, "--diff-insns")?);
                }
                "--cause" if action == "log" => cause = Some(cur.take_value("--cause", inline)?),
                "--tool" if matches!(action.as_str(), "log" | "import-c2") => {
                    tool = Some(cur.take_value("--tool", inline)?);
                }
                "--agent" if action == "log" => agent = Some(cur.take_value("--agent", inline)?),
                "--compiler" if matches!(action.as_str(), "log" | "import-c2") => {
                    compiler = Some(cur.take_value("--compiler", inline)?);
                }
                "--elapsed-ms" if action == "log" => {
                    let v = cur.take_value("--elapsed-ms", inline)?;
                    elapsed_ms = Some(
                        v.parse::<u64>()
                            .map_err(|_| format!("invalid integer `{v}` for `--elapsed-ms`"))?,
                    );
                }
                "--note" if action == "log" => note = Some(cur.take_value("--note", inline)?),
                "--image-base" if action == "import-c2" => {
                    let v = cur.take_value("--image-base", inline)?;
                    image_base = db::parse_u64_addr(&v, true)
                        .map_err(|_| format!("invalid hex `--image-base` value `{v}`"))?;
                }
                _ => return Err(format!("unknown option `{tok}` for `progress {action}`")),
            }
            continue;
        }
        pos.push(tok);
    }

    let cmd = match action.as_str() {
        "log" => {
            if pos.len() != 3 {
                return Err(
                    "usage: callscope progress log <file.jsonl> <rva> <status> [options]"
                        .to_string(),
                );
            }
            ProgressArgs::Log {
                file: PathBuf::from(&pos[0]),
                rva: pos[1].clone(),
                status: pos[2].clone(),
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
            }
        }
        "import-c2" => {
            if pos.len() != 1 {
                return Err(
                    "usage: callscope progress import-c2 <c2.json> --out <file.jsonl> --image-base <va>"
                        .to_string(),
                );
            }
            let out_path = out_file.ok_or_else(|| {
                "missing required `--out <file.jsonl>` for `progress import-c2`".to_string()
            })?;
            ProgressArgs::ImportC2 {
                input: PathBuf::from(&pos[0]),
                out_file: out_path,
                image_base,
                compiler,
                tool,
            }
        }
        "summary" => {
            if pos.len() != 1 {
                return Err("usage: callscope progress summary <file.jsonl> [--json]".to_string());
            }
            ProgressArgs::Summary {
                file: PathBuf::from(&pos[0]),
            }
        }
        other => {
            return Err(format!(
                "unknown `progress` subcommand `{other}` (expected: log, import-c2, summary)"
            ));
        }
    };
    Ok(Command::Progress(cmd))
}

/// Render top-level or per-subcommand usage help text.
pub fn format_help(subcommand: Option<&str>) -> String {
    match subcommand {
        Some("work") => crate::work::HELP.to_string(),
        Some("sysinfo") => "\
callscope sysinfo [--max-ram <budget>] [--max-disk <budget>] [--max-storage <budget>] [--threads <N|auto>] [--low-ram] [--json]

Inspect detected host/container RAM (total & available), free/total storage on the
target filesystem, logical CPU threads, live process RSS, and active `--max-ram` /
`--max-disk` (`--max-storage`) budgets."
            .to_string(),
        Some("info") => "\
callscope info <pe> [global options]

Display PE32+ image headers, sections, .pdata/.xdata/cold-chunk summary,
MSVC x64 RTTI/vtable summary, static call-graph summary, and active memory budget."
            .to_string(),
        Some("funcs") => "\
callscope funcs <pe> [--filter <pat>] [--cold-only] [--leaf-only] [--icf-only] [--limit N]

List discovered functions with RVA, size, instruction count, cold chunks,
.xdata frame/EH info, ICF cluster, and symbol name."
            .to_string(),
        Some("callers") => "\
callscope callers <pe> <target>

Show direct callers, tail callers, addr_taken_by callbacks, DIR64 data_ptrs_to
tables, and RTTI vtable slots referencing <target>."
            .to_string(),
        Some("callees") => "\
callscope callees <pe> <target> [--depth N]

BFS reachable callees up to depth N (default: 2) plus indirect/virtual call sites
inside <target>."
            .to_string(),
        Some("path") => "\
callscope path <pe> <from> <to> [--max-depth N] [--max-paths N] [--trace <trace.jsonl>]

Find shortest call path(s) connecting <from> to <to>. When --trace is supplied,
merges trace.edge.v1 runtime edges onto the static graph before searching."
            .to_string(),
        Some("xrefs") => "\
callscope xrefs <pe> (<target> | --string <substr>)

Inspect RIP-relative code/data/string cross-references and DIR64 pointer xrefs."
            .to_string(),
        Some("rtti") => "\
callscope rtti <pe> [--class <pat>] [--vtable <rva>] [--overrides <class> <slot>] [--subobject-offset <n>]

Inspect MSVC x64 RTTI class hierarchies, primary & secondary vtables, pure-virtual
stubs, this-adjustor thunks, constructors, and per-slot override matrices."
            .to_string(),
        Some("vcall") => "\
callscope vcall <pe> [--slot <byte_off_or_idx>] [--func <target>] [--class <pat>]

List statically resolved virtual call sites with confidence (ExactLocal,
HierarchyNarrowed, SlotWide) and concrete candidate methods.
--slot accepts hex byte offset (0x10), index (2 or idx:2), or decimal byte offset."
            .to_string(),
        Some("hook") => "\
callscope hook <pe> <target> [--callsite]

Run full hookaudit safety analysis (ranked strategies, 5B/14B detour stolen bytes,
RIP-relocs, branch hazards, .xdata unwind overlap, LTCG liveness, cave feasibility,
and verified-unique masked signature), or audit a single call site with --callsite."
            .to_string(),
        Some("sig") => "\
callscope sig <pe> (<target> | --scan <pattern>) [--min-len N] [--max-len N]

Emit a verified-unique IDA-style masked byte signature (or ICF anchor suggestions),
or scan an IDA pattern (e.g. \"48 8D 05 ? ? ? ?\") across all executable sections."
            .to_string(),
        Some("reloc") => "\
callscope reloc <old_pe> <new_pe> [--hooks <hooks.json>] [--use-exports] [--cross-game] [--old-symbols <file>] [--new-symbols <file>] [--carry-over <map.sqlite3>] [--min-score <0..=1>] [--include-ai-guess] [--agent <id>] [--batch <id>] [--new-label <label>]

Run 3-wave stripped/hinted cross-build relocation, RTTI vtable slot diffs, optional
hook portfolio re-audit, and optional version-portable map carry-over (--carry-over).
Pass --cross-game to disable same-RVA matching fallbacks for cross-game comparisons."
            .to_string(),
        Some("unwind-dump") => "\
callscope unwind-dump <pe> <dump.dmp> [--thread <tid>]

Perform true Win64 .pdata/.xdata minidump stack unwinding with RTTI slot annotation,
static call-graph edge verification, and rejected stale pointer diagnostics."
            .to_string(),
        Some("merge-trace") => "\
callscope merge-trace <pe> <trace.jsonl> [--hooks <hooks.json>]

Fuse trace.edge.v1 indirect/virtual edges onto the static graph, inspect resolved
indirect sites and concrete runtime RTTI classes, and report optional hook coverage."
            .to_string(),
        Some("addrlib-check") => "\
callscope addrlib-check <pe> <versionlib.bin> [--contracts <manifest.json>] [--scan <plugin_dir>] [--variant se|ae|vr] [--cpp-out <header.hpp>] [--namespace <ns>] [--diff <new_pe> <new_versionlib.bin>]

Validate Address Library v2/v5 mappings against PE/.pdata/RTTI/vtables, run
fail-closed declarative contract verification (from --contracts and/or on-the-fly
--scan of C++/CommonLib plugin source trees, exiting non-zero on error/refusal),
and optionally emit a clean-room C++17 guard header."
            .to_string(),
        Some("scan-contracts") => "\
callscope scan-contracts <path...> [--contracts-out <manifest.json>] [--hooks-out <hooks.json>] [--name <suite>] [--module <exe>] [--variant se|ae|vr] [--no-explicit-offsets]

Scan C++/CommonLib/Script-Extender plugin source files or directories for Address
Library IDs (REL::ID, RelocationID, VariantID, kIds tables, constexpr ID constants),
RTTI vtable/slot bindings, runtime version pins, and hook call sites. Emits a
plain-English summary plus optional fail-closed contract manifest (--contracts-out)
and hook portfolio JSON (--hooks-out)."
            .to_string(),
        Some("update-check") => "\
callscope update-check <old_pe> <new_pe> [--contracts <manifest.json>] [--scan <plugin_dir>] [--old-addrlib <old.bin>] [--new-addrlib <new.bin>] [--hooks <hooks.json>] [--old-symbols <file>] [--new-symbols <file>] [--use-exports] [--variant se|ae|vr]

Unified \"did the game update break our plugins?\" fail-closed checker. Combines
cross-build relocation, RTTI vtable slot diffing, Address Library validation/diffing,
plugin source scanning (--scan), contract verification (--contracts), runtime version
pin checking, and hook portfolio re-auditing into one report with a plain-English
3-state verdict: SAFE (exit 0), INCONCLUSIVE (exit 2), or ACTION_REQUIRED (exit 2)."
            .to_string(),
        Some("export") => "\
callscope export <pe> [output flags] [enrichment flags]

Export any combination of callmap.v1 JSON, standalone HTML5 explorer, Graphviz DOT,
Mermaid call/RTTI diagrams, and D-PIP-34 clean-room safe summaries in one command.

Output flags:
  --sqlite <out.sqlite3>         Direct indexed callmap.sqlite.v1 cache (skips JSON bundle build)
  --bundle <out.json>            Unified callmap.v1 JSON bundle
  --html <out.html>              Self-contained single-file HTML5 explorer
  --dot <out.dot>                Graphviz DOT call graph
  --mermaid-calls <out.mmd>      Mermaid flowchart LR call graph
  --mermaid-rtti <out.mmd>       Mermaid classDiagram RTTI hierarchy
  --safe-summary-md <out.md>     D-PIP-34 clean-room redacted Markdown summary
  --safe-summary-json <out.json> D-PIP-34 clean-room redacted JSON summary

Diagram & enrichment flags:
  --root <target>                Center DOT/Mermaid call diagram around target
  --depth N                      Neighborhood depth around --root (default: 3)
  --max-nodes N                  Cap diagram node count
  --class <pat>                  Filter RTTI classDiagram to matching classes
  --hook-targets <t1,t2,...>     Targets to run hookaudit on (repeatable)
  --reloc-with <new_pe>          Attach cross-build relocation diff vs <new_pe>
  --use-exports                  Allow PE export names as Wave 1 reloc anchors
  --hooks <hooks.json>           Hook portfolio JSON (for reloc/hook audits)
  --dump <dump.dmp>              Attach Win64 minidump virtual unwind
  --trace <trace.jsonl>          Attach merged trace.edge.v1 call graph
  --contracts <manifest.json>    Attach declarative contract verification report"
            .to_string(),
        Some("db") => "\
callscope db <action> --db <cache.sqlite3> [options]

Ingest and query callmap.sqlite.v1 SQLite caches directly in Rust (no Python required).

Actions:
  ingest <bundle.json> --db <path>                   Ingest a callmap.v1 JSON bundle into SQLite
  stats --db <path>                                  Show metadata, table counts, EH kinds, hook verdicts
  search <query> --db <path> [--limit N]             Search functions, RTTI classes, and string xrefs
  callers <target> --db <path>                       List direct callers, vtable slots, and vcalls
  callees <target> --db <path> [--depth N]           BFS direct callees plus indirect/virtual call sites
  class <pattern> --db <path>                        Show RTTI class hierarchy, ctors/dtors, and vtables
  hooks --db <path> [--verdict Safe|Caution|Unsafe|NotApplicable]
                                                     List audited hook targets
  sql \"<SELECT ...>\" --db <path>                     Run an authorizer-guarded read-only SQL query"
            .to_string(),
        Some("map") => "\
callscope map <action> --map <game.map.sqlite3> [options]

Manage a version-portable, clean-room WAL-mode annotation map (callscope.map.v1)
with confidence tiers (confirmed > carried_over > ai_guess), audit history, and
atomic batch rollback. Never stores game bytes, disassembly, or decompiled C.

Actions:
  init [--game <id>]                                 Create/initialize a map database
  register-build <pe> [--label <label>]              Register a PE build by SHA-256
  set-name <pe> <target> <name> [flags]              Record/upgrade a name claim & anchor
  import-symbols <pe> <file> [flags]                 Bulk-import JSON/c2builds/JSONL/CSV symbols in one transaction
                                                     (--confidence, --batch, --agent, --evidence, --kind, --label, --force, --dry-run)
  note (<pe> <target> | --entity <id>) <body>        Attach a clean-room note
  list [--pe <pe>] [--min-confidence <c>] [--limit N]
                                                     List active named entities
  show (<pe> <target> | --entity <id>)               Show claim, anchors, notes, and history
  history [--entity <id>] [--batch <id>] [--limit N] Inspect claim audit history
  Writes generate a fresh batch ID unless you supply --batch. Save the ID for rollback.
  rollback --batch <id> [--agent <id>] [--legacy-replay <map> [--confirm-legacy-order]]
                                                    Undo one batch. Supply a fresh map replayed
                                                    from trusted ordered inputs only for ambiguous legacy edits.
                                                    When the last two legacy operations tie, work on a copy
                                                    and confirm only after independently verifying the order.
  export-symbols <pe> [--min-confidence <c>]         Export { \"0x...\": \"name\" } JSON overlay
  export-jsonl [--clean-room]                        Export deterministic JSONL (leak-checked with --clean-room)"
            .to_string(),
        Some("dump") => "\
callscope dump <pe> (<target...> | --all | --filter <pat>) [--mode asm|c|both] [options]

Emit labeled Intel-syntax Win64 disassembly (iced-x86) and/or native C++ Ghidra 12.2
decompilation (callscope-decomp, zero Java/Python) with cold-chunk headers,
call/tail/import/vcall/string/vtable annotations, lazy RTTI C types, and optional
--map note overlays. Native analysis shares work only for repeated requests to
the same entry. Different entries with identical bytes are analyzed separately.
Refuses packed/high-entropy sections unless --force-packed is passed.

Options:
  --mode asm|c|both        Output mode (default: asm)
  --all                    Select all discovered functions in the binary
  --filter <pat>           Select functions whose name/RVA contains <pat> (case-insensitive)
  --limit <N>              Cap selected function count (applied after targets/--all/--filter)
  --raw-bytes              Include hex instruction bytes in asm output
  --max-insns <N>          Cap emitted asm instructions per function
  --force-packed           Override fail-closed packed/high-entropy section refusal
  --timeout-ms <ms>        Base per-function decompiler timeout (default: 15000)
  --max-timeout-ms <ms>    Ceiling for size-scaled decompiler timeout (default: 120000)
  --fixed-timeout          Disable size-scaled timeout; always use --timeout-ms
  --workers <N>            Worker process count (default: auto from RAM & cores)
  --recycle-after <N>      Recycle each worker after N functions (default: 500; 0 disables)
  --worker <path>          Explicit path to callscope-decomp executable
  --sleigh-dir <dir>       Explicit path to compiled Win64 SLEIGH specs directory
  --discover               Validate and report newly discovered callee RVAs
  --progress-log <file>    Append callscope.progress.v1 JSONL events as each function finishes"
            .to_string(),
        Some("rosetta") => "\
callscope rosetta <source_pe> <target_pe> [options]

Cross-game \"Rosetta Stone\" structural matcher (e.g., Fallout 4 -> Starfield).
Combines cross-game `reloc` (stripped, same-RVA fallbacks disabled) with Rosetta
anchors (RTTI vtable slots, rare strings, RTTI class refs, rare imports, 1-hop
call-graph neighbors) to assign confidence tiers:
  High (both_agree)    Both engines pick the same target (unique 1:1)
  Medium (reloc_only)  Only reloc matched the source (unreliable between different games; never saved automatically)
  Low (disagree)       Engines picked different targets (both shown, no final target)
  Low (rosetta_only)   Only Rosetta matched (or --rosetta-only mode)

Options:
  --source-map <map.sqlite3>   Overlay names from a callscope.map.v1 source map
  --source-symbols <file>      Source symbol overlay (repeatable)
  --target-symbols <file>      Target symbol overlay (repeatable)
  --use-exports                Include PE export names as source/target Rosetta anchors
  --use-rtti                   Auto-label unnamed RTTI vtable methods (Class::slot_N)
  --rosetta-only               Skip reloc combination (every match is Low / rosetta_only)
  --include-unnamed            Also evaluate unnamed source functions
  --matched-only               Omit unmatched source rows from output (summary keeps full counts)
  --limit <N>                  Cap emitted rows after sorting by confidence then score
  --filter <pat>               Filter source functions by name or hex RVA substring
  --min-score <0..=1>          Minimum Rosetta candidate score to display (default: 0.45)
  --top <N>                    Max Rosetta candidates per source function (default: 3)
  --seed-map <target.sqlite3>  Seed unique High (both_agree) matches as ai_guess into target map
  --seed-min-score <0..=1>     Min score floor for seeding; only High (both_agree) matches meeting it are saved (always as ai_guess, never confirmed) (default: 0.60)
  --seed-min-margin <0..=1>    Optional extra min margin floor for seeding (default: 0.0)
  --target-label <label>       Build label for target PE when seeding
  --agent <id>                 Attribution agent ID (default: callscope-rosetta)
  --batch <id>                 Attribution batch ID (default: fresh ID for each seed)"
            .to_string(),
        Some("rosetta-eval") => "\
callscope rosetta-eval --pairs <file> (--report <rosetta.json> | <source_pe> <target_pe> [options]) [--json] [--out <file>]

Evaluate a Rosetta report (from --report or computed directly from <source_pe> <target_pe>)
against ground-truth known pairs (JSON or CSV/TSV/whitespace), printing right/wrong/no_answer
and precision for High (both_agree), Medium (reloc_only), Low (rosetta_only / overall / disagree),
and raw reloc reference.

Options:
  --pairs <file>               Ground-truth pairs file (required)
  --report <rosetta.json>      Existing rosetta --json output (mutually exclusive with PEs)
  --source-map <map.sqlite3>   Overlay names from a callscope.map.v1 source map (dual-PE mode)
  --source-symbols <file>      Source symbol overlay, repeatable (dual-PE mode)
  --target-symbols <file>      Target symbol overlay, repeatable (dual-PE mode)
  --use-exports                Include PE export names as Rosetta anchors (dual-PE mode)
  --use-rtti                   Auto-label unnamed RTTI vtable methods (dual-PE mode)
  --rosetta-only               Skip reloc combination (dual-PE mode)
  --min-score <0..=1>          Minimum Rosetta candidate score (default: 0.45, dual-PE mode)
  --top <N>                    Max Rosetta candidates per source function (default: 3, dual-PE mode)"
            .to_string(),
        Some("papyrus") => "\
callscope papyrus <pe> [--join <target_pe>] [--out-pairs <csv>] [--out-symbols <json>] [--filter <pat>] [--limit N] [--json] [--out <file>]

Extract Fallout 4 Papyrus native-function registrations (ScriptClass.FunctionName ->
callback RVA) from MSVC x64 RTTI and constructor/helper call patterns. Optionally
join two builds with --join <target_pe> by case-insensitive 1:1 unique name.

NOTE (D-PIP-34 Tier A / local-only): Outputs containing raw RVAs are local-only
and must never be committed or shared; share only aggregate summary counts.

Options:
  --join <target_pe>           Join source and target Papyrus native registrations 1:1
  --out-pairs <csv>            Write shared pairs CSV (requires --join); feeds directly into
                               `callscope rosetta-eval --pairs <csv>`
  --out-symbols <json>         Write `0x<rva> -> Papyrus::<class>::<func>` JSON map;
                               feeds directly into `callscope --symbols <json>`
  --filter <pat>               Filter displayed rows by name or RVA substring (summary keeps full counts)
  --limit <N>                  Cap displayed rows (summary keeps full counts)"
            .to_string(),
        Some("view") => "\
callscope view [--db <cache.sqlite3>] [--map <game.map.sqlite3>] [--progress <progress.jsonl>] [--c2-json <file.json>] [--pe <game.exe>] [--bind <ip>] [--allow-lan] [--port <N>] [--poll-ms <MS>] [--open] [--snapshot-html <out.html>] [--snapshot-include-unstarted]

Start a local-only loopback HTTP + SSE live progress dashboard showing mapping
confidence, decompilation completions, and whether each finished function is
byte-for-byte exact or not. Use --snapshot-html to emit a self-contained offline
HTML file instead of starting a server.

The page tracks assembly and C output independently since the last reset. The same
function can have both. Compared counts checks and byte-exact shows the share of
those checks that matched. A generic draft alone does not prove C output. A draft or a tool
failure never replaces a check result. Between --progress and --c2-json, a check beats a
draft; otherwise the --c2-json file wins.

NOTE (D-PIP-34 Tier A / local-only): Binds to 127.0.0.1 by default. Never expose
raw RVAs or game names publicly; use the Copy Safe Summary button or /api/safe-summary.

Options:
  --db <cache.sqlite3>          Load function catalog, edges, and vtables from SQLite cache
  --map <game.map.sqlite3>      Watch live WAL updates from a callscope.map.v1 annotation map
  --progress <progress.jsonl>   Tail append-only callscope.progress.v1 JSONL events live
  --c2-json <file.json>         Watch a c2scope JSON result file (x64check / lbench64 / now.json)
  --pe <game.exe>               Load function catalog directly from a PE32+; with --db, only
                                identifies the program so that --map uses the right names
  --bind <ip>                   Bind address (default: 127.0.0.1)
  --allow-lan                   Allow a --bind address that other computers can reach. The page
                                has no password: anyone who can reach it can read everything
  --port <N>                    Listen port (default: 7842; pass 0 for ephemeral port)
  --poll-ms <MS>                Poll interval in milliseconds (default: 500)
  --open                        Open the dashboard URL in the default browser
  --snapshot-html <out.html>    Write a standalone offline HTML snapshot and exit
  --snapshot-include-unstarted  Include untouched unstarted rows in --snapshot-html (larger output)"
            .to_string(),
        Some("progress") => "\
callscope progress <log | import-c2 | summary> [args...]

Manage append-only callscope.progress.v1 JSONL ledgers consumed by `callscope view`.

Subcommands:
  log <file.jsonl> <rva> <status> [--name <n>] [--class <c>] [--size N]
      [--matched-bytes N] [--diff-bytes N] [--diff-insns N] [--cause <tag>]
      [--tool <t>] [--agent <a>] [--compiler <c2>] [--elapsed-ms MS] [--note <text>]
      <rva> is always hexadecimal: 1180 and 0x1180 are the same function.
      Status `unstarted` takes back the results logged so far for that function.
  import-c2 <c2.json> --out <file.jsonl> --image-base <va> [--compiler <c2>] [--tool <t>]
      --image-base is hexadecimal with or without 0x (e.g. 140000000 or 0x140000000).
  summary <file.jsonl> [--json]"
            .to_string(),
        _ => format!(
            "\
callscope {version} — Win64 PE32+ call-graph, RTTI, hook-audit, relocation, unwind & Address Library analyzer

USAGE:
  callscope [global options] <subcommand> [args...]
  On Windows, double-click callscope.exe to open the live page for the progress.jsonl next to
  it, or drop files onto it (.jsonl, .json, a callscope database or map, the program).

GLOBAL OPTIONS:
  --symbols <file>           Load symbol overlay (JSON/JSONL/CSV/TSV/c2builds; repeatable)
  --map <map.sqlite3>        Overlay active names/notes from a callscope.map.v1 SQLite map
  --cache <cache.sqlite3>    Reuse a callmap.sqlite.v1 cache after verifying PE SHA-256 (skips rebuild)
  --addrlib <versionlib.bin> Load Address Library v1/v2/v5 for id:<N> target resolution
  --max-ram <budget>         Memory target/cap: auto (default), 16G, 4096M, 75%, unlimited
                             (cooperative RSS cap checked during decode batches & stages; exit code 3; CALLSCOPE_MAX_RAM)
  --max-disk <budget>        Max total output storage written to disk: unlimited (default), 500M, 2G, 50%
  --max-storage <budget>     Alias for --max-disk (exit code 3, cleans up partial files; CALLSCOPE_MAX_DISK/CALLSCOPE_MAX_STORAGE)
  --low-ram                  Smaller decode batches; sequential decode unless --threads N (>1) enables parallel decode (CALLSCOPE_LOW_RAM=1)
  --threads <N|auto>         Worker threads (default: auto / scales to hardware; also CALLSCOPE_THREADS)
  --include-unreferenced     Also scan uncovered executable gaps for unreferenced non-.pdata leaf functions
  --json                     Emit structured JSON output
  --out <file>               Write output to file instead of stdout (auto-enables --json for *.json)
  -h, --help                 Show help (global or per-subcommand)
  -V, --version              Show version

TARGET SPECIFIERS (<target>, <from>, <to>):
  0x1250 | 1250              Hex RVA
  0x140001250                Hex VA (auto-subtracts PE ImageBase)
  id:1001                    Address Library ID (requires --addrlib)
  entry_alpha                PE export, loaded symbol, dll!import, or Class::method / Class::slot_N

SUBCOMMANDS:
  sysinfo        Show detected system RAM, free disk space, CPU threads, active mode, and resource budgets
  info           PE32+ summary, sections, .pdata/.xdata, RTTI, and graph overview
  funcs          List functions with filters (--filter, --cold-only, --leaf-only, --icf-only)
  callers        Direct/tail callers, addr_taken_by, data_ptrs_to, and vtable slots
  callees        BFS callees up to --depth N plus indirect/virtual call sites
  path           Shortest call path(s) between functions (supports --trace)
  xrefs          RIP-relative code/data/string xrefs and DIR64 pointer xrefs
  rtti           MSVC x64 RTTI class hierarchies, vtables, adjustors, and override matrices
  vcall          Resolved virtual call sites with confidence and concrete candidates
  hook           Full hookaudit report (or single callsite audit with --callsite)
  sig            Emit verified-unique masked signature or scan an IDA byte pattern
  reloc          3-wave cross-build relocation (--cross-game), vtable diffs, hook re-audit, --carry-over
  rosetta        Cross-game Rosetta Stone matcher (combined with reloc, or --rosetta-only) + map seeding
  rosetta-eval   Evaluate a Rosetta report or PE pair against ground-truth known pairs
  papyrus        Extract/join Papyrus native registrations (Tier A local-only RVAs; --out-pairs, --out-symbols)
  unwind-dump    True Win64 .pdata/.xdata minidump stack unwind with stale-pointer diagnostics
  merge-trace    Fuse trace.edge.v1 runtime edges onto static graph with RTTI annotation
  addrlib-check  Validate Address Library v1/v2/v5, verify fail-closed contracts, emit C++17 guard
  scan-contracts Scan C++/CommonLib plugin source trees into contract manifests & hook portfolios
  update-check   Unified game-update check (SAFE / INCONCLUSIVE / ACTION_REQUIRED + plain-English summary)
  export         Export SQLite cache, callmap.v1 JSON, HTML, DOT, Mermaid, and safe summaries
  db             Ingest and query callmap.sqlite.v1 SQLite caches directly (no Python)
  map            Manage version-portable clean-room annotation maps (callscope.map.v1)
  work           Coordinate local agent leases, handoffs and review in a separate queue
  dump           Labeled Intel disassembly and/or native Ghidra 12.2 C decompilation (--progress-log)
  progress       Append, import c2scope JSON, and summarize callscope.progress.v1 JSONL ledgers
  view           Live loopback HTTP+SSE interactive mapping & decomp progress view (or --snapshot-html)

Run `callscope <subcommand> --help` for subcommand details.",
            version = env!("CARGO_PKG_VERSION")
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn automatic_batches_cannot_resemble_exported_addresses() {
        let leaks = |id: &str| {
            export::check_clean_room_leaks(&serde_json::json!({"batch_id": id}).to_string())
        };
        let nonce = 0x15d5_fd01_8af4_0414;
        assert!(leaks("rosetta-seed-15d5fd018af40414-0")
            .iter()
            .any(|issue| issue.contains("win64_va")));
        let mut ids = std::collections::HashSet::new();
        for prefix in ["rosetta-seed", "manual", "note", "reloc", "import-symbols"] {
            for value in [nonce, 0x140001250, 0x7ff001234567, 0, u64::MAX] {
                for serial in [0, 1, 140001250, u64::MAX] {
                    let id = format_batch(prefix, value, serial);
                    assert!(id.starts_with(&format!("{prefix}-")));
                    assert!(leaks(&id).is_empty(), "{id}");
                    assert!(ids.insert(id));
                }
            }
        }
    }

    #[test]
    fn parses_global_flags_before_and_after_subcommand() {
        let act = parse_args([
            "--json",
            "--max-ram",
            "16G",
            "--max-storage",
            "500M",
            "--low-ram",
            "--symbols",
            "a.json",
            "funcs",
            "bin.dll",
            "--symbols=b.csv",
            "--addrlib",
            "v.bin",
            "--threads=16",
            "--cold-only",
            "--limit=10",
            "--out",
            "out.json",
        ])
        .unwrap();

        match act {
            CliAction::Run { global, command } => {
                assert!(global.json);
                assert_eq!(global.max_ram, Some(MemoryLimitSpec::Bytes(16 * pe64::GIB)));
                assert_eq!(
                    global.max_disk,
                    Some(StorageLimitSpec::Bytes(500 * pe64::MIB))
                );
                assert!(global.low_ram);
                assert_eq!(global.threads, Some(16));
                assert_eq!(global.symbols, vec![PathBuf::from("a.json"), PathBuf::from("b.csv")]);
                assert_eq!(global.addrlib, Some(PathBuf::from("v.bin")));
                assert_eq!(global.out, Some(PathBuf::from("out.json")));
                match *command {
                    Command::Funcs(f) => {
                        assert_eq!(f.pe, PathBuf::from("bin.dll"));
                        assert!(f.cold_only);
                        assert!(!f.leaf_only);
                        assert_eq!(f.limit, Some(10));
                    }
                    other => panic!("unexpected command: {other:?}"),
                }
            }
            other => panic!("unexpected action: {other:?}"),
        }
    }

    #[test]
    fn out_json_extension_infers_json_mode() {
        match parse_args(["reloc", "old.exe", "new.exe", "--out", "report.json"]).unwrap() {
            CliAction::Run { global, .. } => {
                assert!(global.json, "--out *.json should auto-enable --json");
                assert_eq!(global.out, Some(PathBuf::from("report.json")));
            }
            other => panic!("unexpected action: {other:?}"),
        }
        match parse_args(["reloc", "old.exe", "new.exe", "--out", "REPORT.JSON"]).unwrap() {
            CliAction::Run { global, .. } => {
                assert!(global.json, "--out *.JSON should auto-enable --json");
            }
            other => panic!("unexpected action: {other:?}"),
        }
        match parse_args(["reloc", "old.exe", "new.exe", "--out", "report.txt"]).unwrap() {
            CliAction::Run { global, .. } => {
                assert!(!global.json, "--out *.txt should remain human-readable text");
            }
            other => panic!("unexpected action: {other:?}"),
        }
    }

    #[test]
    fn parses_subcommand_help_and_version() {
        assert_eq!(
            parse_args(["--version"]).unwrap(),
            CliAction::Version
        );
        assert_eq!(
            parse_args(["rtti", "--help"]).unwrap(),
            CliAction::Help(Some("rtti".to_string()))
        );
        assert_eq!(
            parse_args(["help", "export"]).unwrap(),
            CliAction::Help(Some("export".to_string()))
        );
    }

    #[test]
    fn rejects_invalid_combinations() {
        assert!(parse_args(["xrefs", "a.dll", "foo", "--string", "bar"]).is_err());
        assert!(parse_args(["sig", "a.dll", "foo", "--scan", "48 83"]).is_err());
        assert!(parse_args(["addrlib-check", "a.dll", "v.bin", "--cpp-out", "g.hpp"]).is_err());
        assert!(parse_args(["export", "a.dll"]).is_err());
    }

    #[test]
    fn parses_dump_adaptive_timeout_flags() {
        match parse_args(["dump", "a.dll", "--all"]).unwrap() {
            CliAction::Run { command, .. } => match *command {
                Command::Dump(d) => {
                    assert_eq!(d.timeout_ms, 15_000);
                    assert_eq!(d.max_timeout_ms, 120_000);
                    assert!(!d.fixed_timeout);
                }
                other => panic!("unexpected command: {other:?}"),
            },
            other => panic!("unexpected action: {other:?}"),
        }

        match parse_args([
            "dump",
            "a.dll",
            "--all",
            "--max-timeout-ms",
            "90000",
            "--fixed-timeout",
        ])
        .unwrap()
        {
            CliAction::Run { command, .. } => match *command {
                Command::Dump(d) => {
                    assert_eq!(d.max_timeout_ms, 90_000);
                    assert!(d.fixed_timeout);
                }
                other => panic!("unexpected command: {other:?}"),
            },
            other => panic!("unexpected action: {other:?}"),
        }

        match parse_args(["dump", "a.dll", "--all", "--max-timeout-ms=45000"]).unwrap() {
            CliAction::Run { command, .. } => match *command {
                Command::Dump(d) => assert_eq!(d.max_timeout_ms, 45_000),
                other => panic!("unexpected command: {other:?}"),
            },
            other => panic!("unexpected action: {other:?}"),
        }

        assert!(parse_args(["dump", "a.dll", "--all", "--max-timeout-ms", "0"]).is_err());
        assert!(parse_args(["dump", "a.dll", "--all", "--max-timeout-ms", "abc"]).is_err());
        assert!(parse_args(["dump", "a.dll", "--all", "--fixed-timeout=1"]).is_err());
    }

    #[test]
    fn parses_reloc_cross_game_flag() {
        match parse_args(["reloc", "old.dll", "new.dll"]).unwrap() {
            CliAction::Run { command, .. } => match *command {
                Command::Reloc(r) => assert!(!r.cross_game),
                other => panic!("unexpected command: {other:?}"),
            },
            other => panic!("unexpected action: {other:?}"),
        }
        match parse_args(["reloc", "old.dll", "new.dll", "--cross-game"]).unwrap() {
            CliAction::Run { command, .. } => match *command {
                Command::Reloc(r) => assert!(r.cross_game),
                other => panic!("unexpected command: {other:?}"),
            },
            other => panic!("unexpected action: {other:?}"),
        }
        assert!(parse_args(["reloc", "old.dll", "new.dll", "--cross-game=1"]).is_err());
    }

    #[test]
    fn parses_rosetta_only_and_default_seed_gates() {
        match parse_args(["rosetta", "src.dll", "tgt.dll"]).unwrap() {
            CliAction::Run { command, .. } => match *command {
                Command::Rosetta(r) => {
                    assert!(!r.rosetta_only);
                    assert_eq!(r.seed_min_score_bp, 6000);
                    assert_eq!(r.seed_min_margin_bp, 0);
                }
                other => panic!("unexpected command: {other:?}"),
            },
            other => panic!("unexpected action: {other:?}"),
        }
        match parse_args(["rosetta", "src.dll", "tgt.dll", "--seed-min-score", "0.0"]).unwrap() {
            CliAction::Run { command, .. } => match *command {
                Command::Rosetta(r) => {
                    assert_eq!(r.seed_min_score_bp, 0);
                    assert_eq!(r.seed_min_margin_bp, 0);
                }
                other => panic!("unexpected command: {other:?}"),
            },
            other => panic!("unexpected action: {other:?}"),
        }
        match parse_args([
            "rosetta",
            "src.dll",
            "tgt.dll",
            "--rosetta-only",
            "--seed-min-score",
            "0.75",
            "--seed-min-margin=0.10",
        ])
        .unwrap()
        {
            CliAction::Run { command, .. } => match *command {
                Command::Rosetta(r) => {
                    assert!(r.rosetta_only);
                    assert_eq!(r.seed_min_score_bp, 7500);
                    assert_eq!(r.seed_min_margin_bp, 1000);
                }
                other => panic!("unexpected command: {other:?}"),
            },
            other => panic!("unexpected action: {other:?}"),
        }
        assert!(parse_args(["rosetta", "src.dll", "tgt.dll", "--rosetta-only=1"]).is_err());

        let help = format_help(Some("rosetta"));
        assert!(
            help.contains("0.60"),
            "rosetta --help missing default 0.60:\n{help}"
        );
        assert!(
            help.contains("unreliable"),
            "rosetta --help missing unreliable warning:\n{help}"
        );
        assert!(
            help.contains("never saved automatically"),
            "rosetta --help missing 'never saved automatically':\n{help}"
        );
    }

    #[test]
    fn parses_rosetta_eval_modes_and_rejects_invalid_mixes() {
        match parse_args(["rosetta-eval", "--pairs", "pairs.csv", "--report", "r.json"]).unwrap() {
            CliAction::Run { command, .. } => match *command {
                Command::RosettaEval(e) => {
                    assert_eq!(e.pairs, PathBuf::from("pairs.csv"));
                    assert_eq!(e.report, Some(PathBuf::from("r.json")));
                    assert_eq!(e.source_pe, None);
                    assert_eq!(e.target_pe, None);
                }
                other => panic!("unexpected command: {other:?}"),
            },
            other => panic!("unexpected action: {other:?}"),
        }
        match parse_args([
            "rosetta-eval",
            "src.dll",
            "tgt.dll",
            "--pairs",
            "pairs.csv",
            "--use-exports",
            "--rosetta-only",
            "--min-score=0.5",
            "--top",
            "5",
        ])
        .unwrap()
        {
            CliAction::Run { command, .. } => match *command {
                Command::RosettaEval(e) => {
                    assert_eq!(e.pairs, PathBuf::from("pairs.csv"));
                    assert_eq!(e.report, None);
                    assert_eq!(e.source_pe, Some(PathBuf::from("src.dll")));
                    assert_eq!(e.target_pe, Some(PathBuf::from("tgt.dll")));
                    assert!(e.use_exports);
                    assert!(e.rosetta_only);
                    assert_eq!(e.min_score_bp, 5000);
                    assert_eq!(e.top_k, 5);
                }
                other => panic!("unexpected command: {other:?}"),
            },
            other => panic!("unexpected action: {other:?}"),
        }
        assert!(parse_args(["rosetta-eval", "--report", "r.json"]).is_err());
        assert!(parse_args([
            "rosetta-eval",
            "src.dll",
            "tgt.dll",
            "--pairs",
            "pairs.csv",
            "--report",
            "r.json",
        ])
        .is_err());
        assert!(parse_args([
            "rosetta-eval",
            "--pairs",
            "pairs.csv",
            "--report",
            "r.json",
            "--use-exports",
        ])
        .is_err());
        assert!(parse_args([
            "rosetta-eval",
            "--pairs",
            "pairs.csv",
            "--report",
            "r.json",
            "--min-score",
            "0.5",
        ])
        .is_err());
        assert!(parse_args([
            "rosetta-eval",
            "--pairs",
            "pairs.csv",
            "--report",
            "r.json",
            "--top",
            "2",
        ])
        .is_err());
        assert!(parse_args(["rosetta-eval", "src.dll", "--pairs", "pairs.csv"]).is_err());
        assert!(parse_args(["rosetta-eval", "--pairs", "pairs.csv"]).is_err());
        assert!(parse_args(["rosetta-eval", "src.dll", "tgt.dll", "--pairs", "p.csv", "--rosetta-only=1"]).is_err());
    }

    #[test]
    fn parses_papyrus_flags_and_rejects_out_pairs_without_join() {
        match parse_args(["papyrus", "fo4.exe"]).unwrap() {
            CliAction::Run { global, command } => {
                assert!(!global.json);
                match *command {
                    Command::Papyrus(p) => {
                        assert_eq!(p.pe, PathBuf::from("fo4.exe"));
                        assert_eq!(p.join, None);
                        assert_eq!(p.out_pairs, None);
                        assert_eq!(p.out_symbols, None);
                        assert_eq!(p.filter, None);
                        assert_eq!(p.limit, None);
                    }
                    other => panic!("unexpected command: {other:?}"),
                }
            }
            other => panic!("unexpected action: {other:?}"),
        }

        match parse_args([
            "papyrus",
            "src.exe",
            "--join",
            "tgt.exe",
            "--out-pairs",
            "pairs.csv",
            "--out-symbols=syms.json",
            "--filter",
            "Actor.",
            "--limit",
            "10",
            "--json",
            "--out",
            "report.json",
        ])
        .unwrap()
        {
            CliAction::Run { global, command } => {
                assert!(global.json);
                assert_eq!(global.out, Some(PathBuf::from("report.json")));
                match *command {
                    Command::Papyrus(p) => {
                        assert_eq!(p.pe, PathBuf::from("src.exe"));
                        assert_eq!(p.join, Some(PathBuf::from("tgt.exe")));
                        assert_eq!(p.out_pairs, Some(PathBuf::from("pairs.csv")));
                        assert_eq!(p.out_symbols, Some(PathBuf::from("syms.json")));
                        assert_eq!(p.filter.as_deref(), Some("Actor."));
                        assert_eq!(p.limit, Some(10));
                    }
                    other => panic!("unexpected command: {other:?}"),
                }
            }
            other => panic!("unexpected action: {other:?}"),
        }

        // --out-pairs requires --join
        let err = parse_args(["papyrus", "src.exe", "--out-pairs", "pairs.csv"]).unwrap_err();
        assert!(
            err.contains("--join"),
            "expected --join error message, got: {err}"
        );
        // Require exactly 1 positional <pe>
        assert!(parse_args(["papyrus"]).is_err());
        assert!(parse_args(["papyrus", "a.exe", "b.exe"]).is_err());
        // Unknown flag
        assert!(parse_args(["papyrus", "a.exe", "--bogus"]).is_err());
    }

    #[test]
    fn parses_view_progress_and_dump_progress_log_flags() {
        match parse_args([
            "view",
            "--db",
            "game.sqlite3",
            "--map",
            "game.map.sqlite3",
            "--progress",
            "prog.jsonl",
            "--c2-json",
            "now.json",
            "--pe",
            "game.exe",
            "--port",
            "0",
            "--poll-ms",
            "100",
            "--open",
            "--snapshot-html",
            "snap.html",
        ])
        .unwrap()
        {
            CliAction::Run { command, .. } => match *command {
                Command::View(v) => {
                    assert_eq!(v.db, Some(PathBuf::from("game.sqlite3")));
                    assert_eq!(v.map, Some(PathBuf::from("game.map.sqlite3")));
                    assert_eq!(v.progress, Some(PathBuf::from("prog.jsonl")));
                    assert_eq!(v.c2_json, Some(PathBuf::from("now.json")));
                    assert_eq!(v.pe, Some(PathBuf::from("game.exe")));
                    assert_eq!(v.bind, "127.0.0.1");
                    assert_eq!(v.port, 0);
                    assert_eq!(v.poll_ms, 100);
                    assert!(v.open);
                    assert_eq!(v.snapshot_html, Some(PathBuf::from("snap.html")));
                    assert!(!v.snapshot_include_unstarted);
                }
                other => panic!("unexpected command: {other:?}"),
            },
            other => panic!("unexpected action: {other:?}"),
        }
        assert!(parse_args(["view"]).is_err());

        // Global --map placed before `view` is inherited into ViewArgs.map and cleared from global.
        match parse_args([
            "--map",
            "pre.map.sqlite3",
            "view",
            "--pe",
            "game.exe",
            "--allow-lan",
            "--snapshot-include-unstarted",
        ])
        .unwrap()
        {
            CliAction::Run { global, command } => {
                assert_eq!(global.map, None);
                match *command {
                    Command::View(v) => {
                        assert_eq!(v.map, Some(PathBuf::from("pre.map.sqlite3")));
                        assert!(v.allow_lan);
                        assert!(v.snapshot_include_unstarted);
                    }
                    other => panic!("unexpected command: {other:?}"),
                }
            }
            other => panic!("unexpected action: {other:?}"),
        }
        assert!(parse_args(["view", "--pe", "a.exe", "--snapshot-include-unstarted=1"]).is_err());

        match parse_args([
            "progress",
            "log",
            "prog.jsonl",
            "0x1000",
            "byte_exact",
            "--name",
            "Actor::Tick",
            "--class",
            "Actor",
            "--size",
            "64",
            "--diff-insns",
            "0",
            "--agent",
            "agent-a",
        ])
        .unwrap()
        {
            CliAction::Run { command, .. } => match *command {
                Command::Progress(ProgressArgs::Log {
                    file,
                    rva,
                    status,
                    name,
                    class_name,
                    size_bytes,
                    diff_insns,
                    agent,
                    ..
                }) => {
                    assert_eq!(file, PathBuf::from("prog.jsonl"));
                    assert_eq!(rva, "0x1000");
                    assert_eq!(status, "byte_exact");
                    assert_eq!(name.as_deref(), Some("Actor::Tick"));
                    assert_eq!(class_name.as_deref(), Some("Actor"));
                    assert_eq!(size_bytes, Some(64));
                    assert_eq!(diff_insns, Some(0));
                    assert_eq!(agent.as_deref(), Some("agent-a"));
                }
                other => panic!("unexpected command: {other:?}"),
            },
            other => panic!("unexpected action: {other:?}"),
        }

        match parse_args([
            "progress",
            "import-c2",
            "lbench.json",
            "--out",
            "prog.jsonl",
            "--image-base",
            "0x140000000",
            "--compiler",
            "19.29",
        ])
        .unwrap()
        {
            CliAction::Run { command, .. } => match *command {
                Command::Progress(ProgressArgs::ImportC2 {
                    input,
                    out_file,
                    image_base,
                    compiler,
                    ..
                }) => {
                    assert_eq!(input, PathBuf::from("lbench.json"));
                    assert_eq!(out_file, PathBuf::from("prog.jsonl"));
                    assert_eq!(image_base, 0x1_4000_0000);
                    assert_eq!(compiler.as_deref(), Some("19.29"));
                }
                other => panic!("unexpected command: {other:?}"),
            },
            other => panic!("unexpected action: {other:?}"),
        }

        // Bare hex --image-base (without 0x) parses as hex, not decimal.
        match parse_args([
            "progress",
            "import-c2",
            "lbench.json",
            "--out",
            "prog.jsonl",
            "--image-base",
            "140000000",
        ])
        .unwrap()
        {
            CliAction::Run { command, .. } => match *command {
                Command::Progress(ProgressArgs::ImportC2 { image_base, .. }) => {
                    assert_eq!(image_base, 0x1_4000_0000);
                }
                other => panic!("unexpected command: {other:?}"),
            },
            other => panic!("unexpected action: {other:?}"),
        }
        // Flags for `log` are rejected on `summary`.
        assert!(parse_args(["progress", "summary", "prog.jsonl", "--diff-bytes", "4"]).is_err());

        match parse_args([
            "dump",
            "fixture.dll",
            "--all",
            "--mode",
            "asm",
            "--progress-log",
            "prog.jsonl",
        ])
        .unwrap()
        {
            CliAction::Run { command, .. } => match *command {
                Command::Dump(d) => {
                    assert_eq!(d.progress_log, Some(PathBuf::from("prog.jsonl")));
                }
                other => panic!("unexpected command: {other:?}"),
            },
            other => panic!("unexpected action: {other:?}"),
        }
    }

    #[test]
    fn parses_map_import_symbols_defaults_flags_and_errors() {
        // Default values for `map import-symbols`.
        match parse_args([
            "map",
            "import-symbols",
            "game.exe",
            "syms.json",
            "--map",
            "game.map.sqlite3",
        ])
        .unwrap()
        {
            CliAction::Run { command, .. } => match *command {
                Command::Map(MapArgs::ImportSymbols {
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
                }) => {
                    assert_eq!(map, PathBuf::from("game.map.sqlite3"));
                    assert_eq!(pe, PathBuf::from("game.exe"));
                    assert_eq!(symbols_file, PathBuf::from("syms.json"));
                    assert_eq!(kind, "function");
                    assert_eq!(confidence, "ai_guess");
                    assert_eq!(agent, "cli");
                    assert!(batch.starts_with("import-symbols-"));
                    assert_eq!(evidence, "symbol-import");
                    assert_eq!(label, None);
                    assert!(!force);
                    assert!(!dry_run);
                }
                other => panic!("unexpected command: {other:?}"),
            },
            other => panic!("unexpected action: {other:?}"),
        }

        // Evidence is still "manual", but unrelated edits get distinct IDs.
        match parse_args([
            "map",
            "set-name",
            "game.exe",
            "0x1000",
            "Foo::Bar",
            "--map",
            "game.map.sqlite3",
        ])
        .unwrap()
        {
            CliAction::Run { command, .. } => match *command {
                Command::Map(MapArgs::SetName {
                    batch, evidence, ..
                }) => {
                    assert!(batch.starts_with("manual-"));
                    assert_eq!(evidence, "manual");
                }
                other => panic!("unexpected command: {other:?}"),
            },
            other => panic!("unexpected action: {other:?}"),
        }

        // All explicit flags for `map import-symbols`.
        match parse_args([
            "map",
            "import-symbols",
            "game.exe",
            "syms.csv",
            "--map",
            "game.map.sqlite3",
            "--kind",
            "class",
            "--confidence",
            "confirmed",
            "--agent",
            "importer",
            "--batch",
            "b1",
            "--evidence",
            "pdb-public",
            "--label",
            "v1",
            "--force",
            "--dry-run",
        ])
        .unwrap()
        {
            CliAction::Run { command, .. } => match *command {
                Command::Map(MapArgs::ImportSymbols {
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
                }) => {
                    assert_eq!(map, PathBuf::from("game.map.sqlite3"));
                    assert_eq!(pe, PathBuf::from("game.exe"));
                    assert_eq!(symbols_file, PathBuf::from("syms.csv"));
                    assert_eq!(kind, "class");
                    assert_eq!(confidence, "confirmed");
                    assert_eq!(agent, "importer");
                    assert_eq!(batch, "b1");
                    assert_eq!(evidence, "pdb-public");
                    assert_eq!(label.as_deref(), Some("v1"));
                    assert!(force);
                    assert!(dry_run);
                }
                other => panic!("unexpected command: {other:?}"),
            },
            other => panic!("unexpected action: {other:?}"),
        }

        // Pre-subcommand `--map` (both before `map` and between `map` and `import-symbols`).
        match parse_args([
            "--map",
            "pre.map.sqlite3",
            "map",
            "import-symbols",
            "game.exe",
            "syms.json",
        ])
        .unwrap()
        {
            CliAction::Run { command, .. } => match *command {
                Command::Map(MapArgs::ImportSymbols { map, .. }) => {
                    assert_eq!(map, PathBuf::from("pre.map.sqlite3"));
                }
                other => panic!("unexpected command: {other:?}"),
            },
            other => panic!("unexpected action: {other:?}"),
        }
        match parse_args([
            "map",
            "--map",
            "mid.map.sqlite3",
            "import-symbols",
            "game.exe",
            "syms.json",
        ])
        .unwrap()
        {
            CliAction::Run { command, .. } => match *command {
                Command::Map(MapArgs::ImportSymbols { map, .. }) => {
                    assert_eq!(map, PathBuf::from("mid.map.sqlite3"));
                }
                other => panic!("unexpected command: {other:?}"),
            },
            other => panic!("unexpected action: {other:?}"),
        }

        // Missing positional arguments, extra positional, missing --map, invalid flag values.
        assert!(parse_args(["map", "import-symbols", "game.exe", "--map", "m.sqlite3"]).is_err());
        assert!(parse_args(["map", "import-symbols", "--map", "m.sqlite3"]).is_err());
        assert!(parse_args([
            "map",
            "import-symbols",
            "game.exe",
            "a.json",
            "b.json",
            "--map",
            "m.sqlite3",
        ])
        .is_err());
        assert!(parse_args(["map", "import-symbols", "game.exe", "a.json"]).is_err());
        assert!(parse_args([
            "map",
            "import-symbols",
            "game.exe",
            "a.json",
            "--map",
            "m.sqlite3",
            "--dry-run=1",
        ])
        .is_err());
        assert!(parse_args([
            "map",
            "set-name",
            "game.exe",
            "0x1000",
            "Foo",
            "--map",
            "m.sqlite3",
            "--dry-run",
        ])
        .is_err());

        let help = format_help(Some("map"));
        assert!(
            help.contains("import-symbols <pe> <file>"),
            "map --help missing import-symbols:\n{help}"
        );
    }

    #[test]
    fn map_rollback_requires_explicit_confirmation_and_replay_together() {
        let base = ["map", "rollback", "--map", "copy.db", "--batch", "rename"];
        let parse = |extra: &[&str]| parse_args(base.into_iter().chain(extra.iter().copied()));
        for (args, expected) in [
            (vec!["--legacy-replay", "fresh.db"], false),
            (vec!["--confirm-legacy-order", "--legacy-replay", "fresh.db"], true),
        ] {
            let CliAction::Run { command, .. } = parse(&args).unwrap() else { panic!() };
            let Command::Map(MapArgs::Rollback { confirm_legacy_order, legacy_replay, .. }) =
                *command else { panic!() };
            assert_eq!(confirm_legacy_order, expected);
            assert_eq!(legacy_replay, Some(PathBuf::from("fresh.db")));
        }
        assert!(parse(&["--confirm-legacy-order"]).is_err());
        assert!(parse(&["--legacy-replay", "fresh.db", "--confirm-legacy-order=false"]).is_err());
        assert!(parse(&["--legacy-replay", "a", "--legacy-replay", "b"]).is_err());
        assert!(parse(&["--legacy-replay", "a", "--confirm-legacy-order", "--confirm-legacy-order"]).is_err());
        assert!(parse_args(["map", "history", "--map", "a", "--confirm-legacy-order"]).is_err());
        assert!(format_help(Some("map")).contains("--confirm-legacy-order"));
    }

    #[test]
    fn global_cache_flag_parses_before_and_after_subcommand() {
        for argv in [
            vec!["--cache", "bin.sqlite3", "info", "a.dll"],
            vec!["info", "a.dll", "--cache", "bin.sqlite3"],
            vec!["funcs", "a.dll", "--cache=bin.sqlite3", "--leaf-only"],
        ] {
            let CliAction::Run { global, .. } = parse_args(argv).unwrap() else { panic!() };
            assert_eq!(global.cache, Some(PathBuf::from("bin.sqlite3")));
        }
        assert!(format_help(None).contains("--cache <cache.sqlite3>"));
    }
}
