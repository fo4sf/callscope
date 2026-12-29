//! Seed local queue entries from executable .pdata records and graph-bounded exports.
use std::collections::BTreeMap;
use std::path::Path;

use db::work::{self, Function};
use db::DbError;
use graph::{CallGraph, FunctionProvenance, GraphBuildOptions};
use pe64::{MemoryGuard, Pe64};
use serde_json::{json, Value};

use super::invalid;

// Bound each --all transaction and the number of expanded queue rows in memory.
// Explicit --limit pages keep their original single-transaction semantics.
const BATCH_SIZE: usize = 1_000;

struct Options<'a> {
    pe: &'a Path,
    queue: &'a Path,
    agent: &'a str,
    min_size: u32,
    max_size: u32,
    limit: Option<usize>,
    offset: usize,
    named_only: bool,
    checkable_only: bool,
    dry_run: bool,
    force_packed: bool,
}

fn parse(args: &[String]) -> Result<Options<'_>, DbError> {
    let mut args = args.iter().map(String::as_str);
    let pe = args.next().filter(|s| !s.starts_with("--") && !s.trim().is_empty())
        .ok_or_else(|| invalid("discover requires a PE path first"))?;
    let mut flags = BTreeMap::new();
    while let Some(arg) = args.next() {
        let (key, inline) = arg.split_once('=').map_or((arg, None), |(k, v)| (k, Some(v)));
        let value = match key {
            "--named-only" | "--checkable-only" | "--dry-run" | "--force-packed" | "--all"
                if inline.is_none() => "true",
            "--queue" | "--agent" | "--min-size" | "--max-size" | "--limit" | "--offset" => {
                inline.or_else(|| args.next()).filter(|v| !v.trim().is_empty() && !v.starts_with("--"))
                    .ok_or_else(|| invalid("missing discover option value"))?
            }
            _ => return Err(invalid("unexpected discover option, see 'callscope work --help'")),
        };
        if flags.insert(key, value).is_some() {
            return Err(invalid("repeated discover option"));
        }
    }
    let queue = flags.remove("--queue").ok_or_else(|| invalid("--queue is required"))?;
    let agent = flags.remove("--agent").ok_or_else(|| invalid("--agent is required"))?;
    if !work::identifier(agent) || !export::check_clean_room_leaks(agent).is_empty() {
        return Err(invalid("a valid symbolic --agent identifier is required"));
    }
    let number = |key: &str, default| {
        flags.get(key).map_or(Ok(default), |s| s.parse::<u32>()
            .map_err(|_| DbError::Message(format!("invalid {key}"))))
    };
    let min_size = number("--min-size", 1)?;
    let max_size = number("--max-size", u32::MAX)?;
    let all = flags.contains_key("--all");
    if all && flags.contains_key("--limit") {
        return Err(invalid("use either --all or --limit"));
    }
    let limit = number("--limit", 100)? as usize;
    if min_size == 0 || max_size < min_size || limit == 0 {
        return Err(invalid("require 1 <= --min-size <= --max-size and --limit >= 1"));
    }
    Ok(Options {
        pe: Path::new(pe),
        queue: Path::new(queue),
        agent,
        min_size,
        max_size,
        limit: (!all).then_some(limit),
        offset: number("--offset", 0)? as usize,
        named_only: flags.contains_key("--named-only"),
        checkable_only: flags.contains_key("--checkable-only"),
        dry_run: flags.contains_key("--dry-run"),
        force_packed: flags.contains_key("--force-packed"),
    })
}

// Only PE export identifiers are eligible as names. Never use debug symbols,
// string references, disassembly, or the input filename as queue text.
fn symbolic(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.$?@".contains(&b))
        && export::check_clean_room_leaks(name).is_empty()
}

struct Candidate {
    size: u32,
    rva: u32,
    name: Option<String>,
    origin: &'static str,
}

fn candidates(
    pe: &Pe64,
    options: &Options<'_>,
    guard: &MemoryGuard,
) -> Result<(usize, Vec<Candidate>), DbError> {
    let mut discovered = 0usize;
    let mut entries = Vec::new();
    let mut consider = |rva: u32, size: u32, origin: &'static str| -> Result<(), DbError> {
        if size == 0 || !pe.is_exec_rva(rva) || pe.slice_rva(rva, size as usize).is_none() {
            return Ok(());
        }
        discovered += 1;
        if discovered.is_multiple_of(4096) {
            guard.check("collecting work candidates")?;
        }
        if (!options.checkable_only || origin == "pdata")
            && (options.min_size..=options.max_size).contains(&size)
        {
            let name = pe.export_names_at(rva).into_iter().filter(|n| symbolic(n)).min();
            if !options.named_only || name.is_some() {
                entries.push(Candidate { size, rva, name: name.map(str::to_owned), origin });
            }
        }
        Ok(())
    };
    // Keep the primary contiguous span. Never treat split ranges as one
    // block of bytes, or silently certify the primary as the whole function.
    for f in &pe.functions {
        let origin = if f.has_cold_chunks() { "pdata_multi" } else { "pdata" };
        consider(f.primary_rva, f.primary_size(), origin)?;
    }

    // Only unbounded exports require instruction analysis. Aliases and
    // exported .pdata entries already have one canonical primary RVA.
    if !options.checkable_only
        && pe.export_by_rva.keys().any(|&rva| pe.is_exec_rva(rva) && pe.func_containing(rva).is_none())
    {
        let mut config = GraphBuildOptions::for_profile(guard.select_profile());
        config.sequential = guard.decode_sequential();
        let graph = rayon::ThreadPoolBuilder::new()
            .num_threads(guard.effective_threads())
            .build()
            .map_err(|e| DbError::Message(format!("cannot start discovery threads: {e}")))?
            .install(|| CallGraph::build_checked(pe, &config, Some(guard)))?;
        for f in &graph.functions {
            if f.provenance == FunctionProvenance::Export {
                let origin = if f.has_cold_chunks { "export_multi" } else { "export" };
                consider(f.primary_rva, f.primary_size(), origin)?;
            }
        }
    }
    entries.sort_unstable_by_key(|c| (c.size, c.rva));
    Ok((discovered, entries))
}

fn resume_error(error: DbError, offset: usize, inserted: usize) -> DbError {
    let context = format!(
        "discovery stopped after {inserted} insertions. Retry with the same PE and filters at --offset {offset}"
    );
    match error {
        DbError::MemoryLimit(mut e) => {
            e.stage = format!("{} ({context})", e.stage);
            DbError::MemoryLimit(e)
        }
        e => DbError::Message(format!("{context}. {e}")),
    }
}

pub(super) fn run(args: &[String], guard: &MemoryGuard) -> Result<Value, DbError> {
    let options = parse(args)?;
    guard.check("before loading work PE")?;
    let pe = Pe64::open(options.pe).map_err(|e| DbError::Message(format!("cannot load work PE: {e}")))?;
    guard.check("after loading work PE")?;
    if !options.force_packed && (0..pe.sections.len()).any(|i| pe.is_section_packed_at(i).is_some()) {
        return Err(invalid("packed or high-entropy PE refused, use --force-packed to override"));
    }
    let sha256 = pe.sha256_hex();
    let (discovered, entries) = candidates(&pe, &options, guard)?;
    drop(pe);
    let eligible = entries.len();
    let width = options.limit.unwrap_or(BATCH_SIZE);
    let mut entries = entries.into_iter().skip(options.offset).take(options.limit.unwrap_or(eligible));
    let selected = entries.len();
    let mut preview = Vec::new();
    let mut selected_bytes = 0u64;
    let mut inserted = 0;
    let end = options.offset + selected;
    let batches = selected.div_ceil(width);
    guard.check("after selecting work queue page")?;
    for batch in 0..batches {
        let mut publish = || -> Result<usize, DbError> {
            guard.check("preparing work queue batch")?;
            let mut rows = Vec::new();
            for (i, c) in entries.by_ref().take(width).enumerate() {
                if i > 0 && i.is_multiple_of(4096) {
                    guard.check("preparing work queue page")?;
                }
                selected_bytes += u64::from(c.size);
                if options.dry_run && preview.len() == 10 {
                    continue;
                }
                let f = Function {
                    sha256: sha256.clone(),
                    rva: c.rva,
                    size: c.size,
                    name: c.name,
                    origin: c.origin.to_owned(),
                };
                if preview.len() < 10 {
                    preview.push(json!({"task": f.key(), "size": f.size, "origin": f.origin, "name": f.name}));
                }
                rows.push(f);
            }
            if options.dry_run {
                Ok(0)
            } else {
                work::seed_functions(options.queue, options.agent, &rows, guard)
            }
        };
        inserted += publish().map_err(|e| {
            if options.limit.is_none() && !options.dry_run {
                resume_error(e, options.offset + batch * width, inserted)
            } else {
                e
            }
        })?;
    }
    Ok(json!({
        "op": "discover", "sha256": sha256, "dry_run": options.dry_run,
        "checkable_only": options.checkable_only,
        "discovered": discovered, "eligible": eligible, "selected": selected,
        "all": options.limit.is_none(), "selected_bytes": selected_bytes,
        "batches": batches,
        "inserted": inserted, "limit": options.limit, "offset": options.offset,
        "next_offset": (end < eligible).then_some(end), "preview": preview,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(extra: &str) -> Vec<String> {
        format!("sample.dll --queue tasks.db --agent=Scout {extra}")
            .split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn discover_bounds_and_switches() {
        let base = args("");
        let opt = parse(&base).unwrap();
        assert_eq!((opt.min_size, opt.max_size, opt.limit, opt.offset), (1, u32::MAX, Some(100), 0));
        assert!(!opt.dry_run && !opt.force_packed && !opt.named_only);
        let page = args("--dry-run --named-only --offset=2 --limit 3 --min-size 5 --max-size=5");
        let opt = parse(&page).unwrap();
        assert_eq!((opt.min_size, opt.max_size, opt.limit, opt.offset), (5, 5, Some(3), 2));
        assert!(opt.dry_run && opt.named_only);
        assert_eq!(parse(&args("--all --offset 3")).unwrap().limit, None);
        for bad in ["--min-size 6 --max-size 5", "--limit 0", "--offset -1", "--limit",
            "--all --limit 500", "--all=true", "--all --all",
            "--dry-run --dry-run", "--force-packed=false", "--agent duplicate", "--unknown"] {
            assert!(parse(&args(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn discover_symbolic_export_names_only() {
        assert!(symbolic("?Example@Class@@QEAAHXZ"));
        for bad in ["", "mov rax, rbx", "FUN_140001250", "param_1", "path/file", "a\nb"] {
            assert!(!symbolic(bad), "{bad}");
        }
    }

    #[test]
    fn discover_orders_primary_ranges_and_exports_without_alias_duplicates() {
        // One synthetic executable section. Two runtime functions, two names
        // for the first one, one ordinal-only export, and an unrelated entry.
        let mut buf = vec![0u8; 0x400];
        buf[..2].copy_from_slice(b"MZ");
        buf[0x84..0x86].copy_from_slice(&pe64::IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
        buf[0x86] = 1;
        buf[0x94] = 240;
        buf[0x98..0x9a].copy_from_slice(&pe64::PE32PLUS_MAGIC.to_le_bytes());
        buf[0x188..0x18d].copy_from_slice(b".text");
        for (pos, value) in [
            (0x3c, 0x80), (0x80, pe64::PE_SIGNATURE), (0xa8, 0x1030),
            (0xd0, 0x2000), (0xd4, 0x200), (0x104, 16),
            (0x108, 0x1080), (0x10c, 128), (0x120, 0x1040), (0x124, 24),
            (0x190, 0x200), (0x194, 0x1000), (0x198, 0x200), (0x19c, 0x200),
            (0x1ac, pe64::IMAGE_SCN_MEM_EXECUTE | pe64::IMAGE_SCN_MEM_READ),
            (0x240, 0x1000), (0x244, 0x1003), (0x248, 0x1060),
            (0x24c, 0x1010), (0x250, 0x1011), (0x254, 0x1060),
            (0x294, 2), (0x298, 2), (0x29c, 0x10b0), (0x2a0, 0x10b8), (0x2a4, 0x10c0),
            (0x2b0, 0x1000), (0x2b4, 0x1020), (0x2b8, 0x10d0), (0x2bc, 0x10d8),
        ] {
            buf[pos..pos + 4].copy_from_slice(&value.to_le_bytes());
        }
        buf[0x260] = 1;
        buf[0x200..0x203].copy_from_slice(&[0x31, 0xc0, 0xc3]);
        for pos in [0x210, 0x220, 0x230] {
            buf[pos] = 0xc3;
        }
        buf[0x2d0..0x2d3].copy_from_slice(b"Zed");
        buf[0x2d8..0x2dd].copy_from_slice(b"Alpha");
        let pe = Pe64::from_bytes(buf).unwrap();
        let guard = MemoryGuard::from_spec(pe64::MemoryLimitSpec::Auto, Some(1));
        let (count, rows) = candidates(&pe, &parse(&args("")).unwrap(), &guard).unwrap();
        assert_eq!(count, 3);
        assert_eq!(rows.iter().map(|r| (r.rva, r.size, r.origin)).collect::<Vec<_>>(),
            [(0x1010, 1, "pdata"), (0x1020, 1, "export"), (0x1000, 3, "pdata")]);
        let filtered = args("--named-only --min-size 3 --max-size 3");
        let (_, only) = candidates(&pe, &parse(&filtered).unwrap(), &guard).unwrap();
        assert_eq!(only.len(), 1);
        assert_eq!(only[0].name.as_deref(), Some("Alpha"));
        let checked = args("--checkable-only");
        let (_, rows) = candidates(&pe, &parse(&checked).unwrap(), &guard).unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|r| r.origin == "pdata"));
    }
}
