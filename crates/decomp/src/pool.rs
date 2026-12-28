//! Multi-worker decompilation pool with timeouts, crash recovery, recycling,
//! exact-ICF deduplication, and child-inclusive `MemoryGuard` RSS accounting.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

use graph::{CallGraph, GraphFunction};
use pe64::{MemoryGuard, MemoryLimitExceeded, MemoryProfile, Pe64, ResourceKind, SymbolTable};
use rtti::RttiIndex;
use serde::{Deserialize, Serialize};

use crate::disasm::{check_target_unpacked, DumpError};
use crate::types::build_rtti_context_for_func;
use crate::worker::{
    CRange, DecompError, DecompWorker, RegisterSymbolsPayload, SymbolDataEntry, SymbolFuncEntry,
    SymbolImportEntry, WorkerBinary, WorkerCallError, SYNTHETIC_IMPORT_BASE_VA,
};

const MIB: u64 = 1024 * 1024;
const DEFAULT_MAX_WORKER_RSS_BYTES: u64 = 512 * MIB;
const LOW_RAM_MAX_WORKER_RSS_BYTES: u64 = 256 * MIB;
const EST_RAM_PER_WORKER_BYTES: u64 = 256 * MIB;

/// Optional thread-safe callback fired as each function finishes decompilation (and for ICF clones).
pub type ProgressCallback = Arc<dyn Fn(&DecompiledFunction) + Send + Sync>;

/// Scheduler and safety configuration for [`DecompPool::decompile_batch`].
#[derive(Clone)]
pub struct DecompPoolConfig {
    pub worker_bin: WorkerBinary,
    pub workers: Option<usize>,
    pub timeout_ms: u64,
    pub max_timeout_ms: u64,
    pub adaptive_timeout: bool,
    pub recycle_after: usize,
    pub max_worker_rss_bytes: u64,
    pub force_packed: bool,
    pub on_function_done: Option<ProgressCallback>,
}

impl std::fmt::Debug for DecompPoolConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecompPoolConfig")
            .field("worker_bin", &self.worker_bin)
            .field("workers", &self.workers)
            .field("timeout_ms", &self.timeout_ms)
            .field("max_timeout_ms", &self.max_timeout_ms)
            .field("adaptive_timeout", &self.adaptive_timeout)
            .field("recycle_after", &self.recycle_after)
            .field("max_worker_rss_bytes", &self.max_worker_rss_bytes)
            .field("force_packed", &self.force_packed)
            .field("on_function_done", &self.on_function_done.is_some())
            .finish()
    }
}

impl DecompPoolConfig {
    pub fn new(worker_bin: WorkerBinary) -> Self {
        Self {
            worker_bin,
            workers: None,
            timeout_ms: 15_000,
            max_timeout_ms: 120_000,
            adaptive_timeout: true,
            recycle_after: 500,
            max_worker_rss_bytes: DEFAULT_MAX_WORKER_RSS_BYTES,
            force_packed: false,
            on_function_done: None,
        }
    }
}

/// Compute the per-function decompiler timeout in milliseconds.
///
/// Functions up to 1,000 effective instructions (`max(insn_count, size_bytes / 4)`) keep
/// `cfg.timeout_ms`. Larger functions add 15 ms per instruction above the knee plus
/// 2,000 ms per extra non-contiguous chunk, capped at `cfg.max_timeout_ms.max(cfg.timeout_ms)`.
pub fn compute_timeout_ms(cfg: &DecompPoolConfig, gf: Option<&GraphFunction>) -> u64 {
    if !cfg.adaptive_timeout {
        return cfg.timeout_ms;
    }
    let Some(gf) = gf else {
        return cfg.timeout_ms;
    };
    let ceiling = cfg.max_timeout_ms.max(cfg.timeout_ms);
    let eff_insns = u64::from(gf.insn_count).max(u64::from(gf.size_bytes) / 4);
    const KNEE_INSNS: u64 = 1_000;
    if eff_insns <= KNEE_INSNS {
        return cfg.timeout_ms;
    }
    let extra_ms = (eff_insns - KNEE_INSNS)
        .saturating_mul(15)
        .saturating_add((gf.chunks.len().saturating_sub(1) as u64).saturating_mul(2_000));
    cfg.timeout_ms.saturating_add(extra_ms).min(ceiling)
}

/// Outcome status for a single decompiled function entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecompStatus {
    Ok,
    TimedOut,
    Crashed,
    Error,
    DedupedIcf { canonical_rva: u32 },
}

/// Recovered indirect jump/switch table metadata inside a decompiled function.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwitchTableInfo {
    pub site_rva: u32,
    pub site_rva_hex: String,
    pub targets: Vec<u32>,
}

/// Decompilation output and metadata for one requested function.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecompiledFunction {
    pub primary_rva: u32,
    pub primary_rva_hex: String,
    pub va: u64,
    pub va_hex: String,
    pub name: String,
    pub status: DecompStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub c_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub param_count: Option<usize>,
    /// Observed block coverage for this RVA. Empty if unavailable or deduplicated.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub c_ranges: Vec<CRange>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub discovered_callees: Vec<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub switch_tables: Vec<SwitchTableInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    pub elapsed_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deduped_from_rva: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub worker_pid: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Aggregate pool execution metrics for a batch.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecompBatchSummary {
    pub requested: usize,
    pub succeeded: usize,
    pub deduped_icf: usize,
    pub timed_out: usize,
    pub crashed: usize,
    pub errors: usize,
    pub workers_used: usize,
    pub worker_recycles: usize,
    pub peak_worker_rss_bytes: u64,
    pub total_elapsed_ms: u64,
}

/// Multi-worker native Ghidra decompilation pool.
pub struct DecompPool;

fn display_label_for_rva(rva: u32, pe: &Pe64, rtti: &RttiIndex, symbols: &SymbolTable) -> String {
    if let Some(name) = symbols.name_at(rva) {
        return name.to_string();
    }
    if let Some(imp) = pe.import_at_iat(rva) {
        return imp.display_name();
    }
    if let Some(vt) = rtti.vtable_at(rva) {
        return match &vt.base_subobject {
            Some(base) => format!("{}::vftable_{base}", vt.class_name),
            None => format!("{}::vftable", vt.class_name),
        };
    }
    format!("sub_{rva:x}")
}

fn build_symbols_payload(
    pe: &Pe64,
    graph: &CallGraph,
    rtti: &RttiIndex,
    symbols: &SymbolTable,
) -> RegisterSymbolsPayload {
    let mut payload = RegisterSymbolsPayload::default();
    let mut seen_funcs = HashSet::new();

    for gf in &graph.functions {
        if let Some(name) = symbols.name_at(gf.primary_rva) {
            seen_funcs.insert(gf.primary_rva);
            payload.funcs.push(SymbolFuncEntry {
                va: pe.rva_to_va(gf.primary_rva),
                name: name.to_string(),
                noreturn: false,
            });
        }
    }
    for (idx, imp) in pe.imports.iter().enumerate() {
        payload.imports.push(SymbolImportEntry {
            iat_va: pe.rva_to_va(imp.iat_rva),
            ref_va: SYNTHETIC_IMPORT_BASE_VA + (idx as u64) * 0x10,
            name: imp.display_name(),
        });
    }

    let mut seen_data = HashSet::new();
    for vt in &rtti.vtables {
        if seen_data.insert(vt.vtable_rva) {
            let vname = match &vt.base_subobject {
                Some(b) => format!("{}::vftable_{b}", vt.class_name),
                None => format!("{}::vftable", vt.class_name),
            };
            let is_ro = pe.section_of_rva(vt.vtable_rva).is_none_or(|s| !s.is_write());
            payload.data.push(SymbolDataEntry {
                va: pe.rva_to_va(vt.vtable_rva),
                name: vname,
                size: 8,
                readonly: is_ro,
            });
        }
    }
    // Overlay and export names are unique and sorted by RVA. Classify each
    // once so non-code names never enter the function deduplication set.
    let names = symbols.all_symbols();
    for (i, &(rva, name)) in names.iter().enumerate() {
        if seen_funcs.contains(&rva) {
            continue;
        }
        let Some(sec) = pe.section_of_rva(rva) else {
            continue;
        };
        if sec.is_exec() {
            payload.funcs.push(SymbolFuncEntry {
                va: pe.rva_to_va(rva),
                name: name.to_string(),
                noreturn: false,
            });
        } else if !seen_data.contains(&rva) && pe.import_at_iat(rva).is_none() {
            // Overlays lack widths. Bound the worker's eight-byte default so
            // an earlier symbol cannot hide a nearby name in queryContainer.
            let end = names.get(i + 1).map_or(sec.rva_end(), |&(next, _)| next.min(sec.rva_end()));
            payload.data.push(SymbolDataEntry {
                va: pe.rva_to_va(rva),
                name: name.to_string(),
                size: (end - rva).min(8),
                readonly: !sec.is_write(),
            });
        }
    }

    payload
}

fn choose_worker_count(
    cfg: &DecompPoolConfig,
    guard: Option<&MemoryGuard>,
    unique_count: usize,
) -> usize {
    if unique_count == 0 {
        return 0;
    }
    if let Some(req) = cfg.workers {
        return req.max(1).min(unique_count);
    }
    let by_batch = unique_count.div_ceil(8).max(1);
    let Some(g) = guard else {
        let hw = thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        return hw.min(by_batch).max(1).min(unique_count);
    };
    let snap = g.snapshot();
    let hw = snap.effective_threads.max(1);
    let avail_for_decomp = snap
        .effective_limit_bytes
        .map(|lim| lim.saturating_sub(snap.process_rss_bytes.unwrap_or(0)))
        .or(snap.system_available_bytes);
    let by_ram = match avail_for_decomp {
        Some(bytes) => ((bytes / EST_RAM_PER_WORKER_BYTES) as usize).max(1),
        None => hw,
    };
    hw.min(by_ram).min(by_batch).max(1).min(unique_count)
}

fn map_dump_err(err: DumpError) -> DecompError {
    match err {
        DumpError::PackedOrEncrypted { section, reason } => {
            DecompError::PackedOrEncrypted { section, reason }
        }
        DumpError::FunctionNotFound(rva) => DecompError::FunctionNotFound(rva),
        DumpError::Message(msg) => DecompError::Message(msg),
    }
}

impl DecompPool {
    /// Decompile `target_rvas` across a managed pool of native `callscope-decomp` workers.
    ///
    /// Enforces fail-closed packed checks before spawning any worker, deduplicates exact-ICF
    /// twins, recycles workers on count/RSS limits, recovers from timeouts/crashes, and tracks
    /// combined parent + child worker RSS against `guard`.
    #[allow(clippy::too_many_arguments)]
    pub fn decompile_batch(
        pe: &Pe64,
        pe_path: &Path,
        graph: &CallGraph,
        rtti: &RttiIndex,
        symbols: &SymbolTable,
        target_rvas: &[u32],
        cfg: &DecompPoolConfig,
        guard: Option<&MemoryGuard>,
    ) -> Result<(Vec<DecompiledFunction>, DecompBatchSummary), DecompError> {
        let t_start = Instant::now();
        let mut summary = DecompBatchSummary {
            requested: target_rvas.len(),
            ..DecompBatchSummary::default()
        };
        if target_rvas.is_empty() {
            return Ok((Vec::new(), summary));
        }

        // 1. Validate every target and enforce fail-closed packed refusal BEFORE spawning workers.
        let mut resolved_primaries = Vec::with_capacity(target_rvas.len());
        let mut names_by_rva: HashMap<u32, String> = HashMap::new();
        for &raw_rva in target_rvas {
            let gf = graph
                .func(raw_rva)
                .or_else(|| graph.func_containing(raw_rva))
                .ok_or(DecompError::FunctionNotFound(raw_rva))?;
            for chunk in &gf.chunks {
                check_target_unpacked(pe, chunk.start, cfg.force_packed).map_err(map_dump_err)?;
            }
            let primary = gf.primary_rva;
            resolved_primaries.push(primary);
            names_by_rva
                .entry(primary)
                .or_insert_with(|| display_label_for_rva(primary, pe, rtti, symbols));
        }

        // 2. Exact-ICF canonical deduplication: dispatch only the lowest RVA per ICF group.
        let mut icf_canonical: HashMap<usize, u32> = HashMap::new();
        let mut canonical_for_pos: Vec<u32> = Vec::with_capacity(resolved_primaries.len());
        let mut unique_queue = VecDeque::new();
        let mut queued_set = HashSet::new();
        for &primary in &resolved_primaries {
            let canonical = if let Some(gid) = graph.func(primary).and_then(|f| f.icf_group_id) {
                let entry = icf_canonical.entry(gid).or_insert(primary);
                if primary < *entry {
                    *entry = primary;
                }
                *entry
            } else {
                primary
            };
            canonical_for_pos.push(canonical);
            if queued_set.insert(canonical) {
                unique_queue.push_back(canonical);
            }
        }
        // If a later element lowered the canonical RVA, normalize canonical_for_pos + queue.
        let mut normalized_queue = VecDeque::new();
        let mut normalized_seen = HashSet::new();
        for (i, &orig_primary) in resolved_primaries.iter().enumerate() {
            let canonical = if let Some(gid) = graph.func(orig_primary).and_then(|f| f.icf_group_id) {
                *icf_canonical.get(&gid).unwrap_or(&orig_primary)
            } else {
                orig_primary
            };
            canonical_for_pos[i] = canonical;
            if normalized_seen.insert(canonical) {
                normalized_queue.push_back(canonical);
            }
        }
        unique_queue = normalized_queue;

        let max_worker_rss = if guard.is_some_and(|g| g.select_profile() == MemoryProfile::LowRam) {
            cfg.max_worker_rss_bytes.min(LOW_RAM_MAX_WORKER_RSS_BYTES)
        } else {
            cfg.max_worker_rss_bytes
        };
        let worker_count = choose_worker_count(cfg, guard, unique_queue.len());
        summary.workers_used = worker_count;

        let init_timeout_ms = cfg.timeout_ms.max(15_000);
        let bulk_syms = Arc::new(build_symbols_payload(pe, graph, rtti, symbols));
        let queue = Arc::new(Mutex::new(unique_queue));
        let results_map: Arc<Mutex<HashMap<u32, DecompiledFunction>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let recycles = Arc::new(AtomicUsize::new(0));
        let peak_rss = Arc::new(AtomicU64::new(0));
        let abort_flag = Arc::new(AtomicBool::new(false));
        let mem_limit_hit: Arc<Mutex<Option<MemoryLimitExceeded>>> = Arc::new(Mutex::new(None));
        let fatal_spawn_err: Arc<Mutex<Option<DecompError>>> = Arc::new(Mutex::new(None));
        let live_rss_slots: Arc<Vec<AtomicU64>> =
            Arc::new((0..worker_count).map(|_| AtomicU64::new(0)).collect());

        // Spawn worker 0 synchronously on the caller thread so broken worker binaries fail loudly
        // before spinning up additional threads.
        let first_worker = DecompWorker::spawn(&cfg.worker_bin, pe_path, &bulk_syms, init_timeout_ms)?;
        live_rss_slots[0].store(first_worker.last_rss_bytes, Ordering::Relaxed);
        update_peak_rss(&live_rss_slots, &peak_rss);
        let mut first_opt = Some(first_worker);

        thread::scope(|scope| {
            let mut handles = Vec::with_capacity(worker_count);
            for slot_idx in 0..worker_count {
                let mut pre_spawned = if slot_idx == 0 { first_opt.take() } else { None };
                let q = Arc::clone(&queue);
                let rm = Arc::clone(&results_map);
                let recycles = Arc::clone(&recycles);
                let peak_rss = Arc::clone(&peak_rss);
                let abort_flag = Arc::clone(&abort_flag);
                let mem_limit_hit = Arc::clone(&mem_limit_hit);
                let fatal_spawn_err = Arc::clone(&fatal_spawn_err);
                let live_rss_slots = Arc::clone(&live_rss_slots);
                let bulk_syms = Arc::clone(&bulk_syms);
                let on_done = cfg.on_function_done.clone();
                let names_ref = &names_by_rva;

                handles.push(scope.spawn(move || {
                    let mut worker: Option<DecompWorker> = pre_spawned.take();
                    let mut sent_types: HashSet<String> = HashSet::new();

                    while !abort_flag.load(Ordering::Relaxed) {
                        let next_rva = {
                            let Ok(mut guard_q) = q.lock() else {
                                break;
                            };
                            guard_q.pop_front()
                        };
                        let Some(rva) = next_rva else {
                            break;
                        };

                        if let Some(g) = guard {
                            if let Some(lim_err) = check_child_inclusive_rss(g, &live_rss_slots, rva) {
                                if let Ok(mut slot) = mem_limit_hit.lock() {
                                    if slot.is_none() {
                                        *slot = Some(lim_err);
                                    }
                                }
                                abort_flag.store(true, Ordering::Relaxed);
                                break;
                            }
                        }

                        if worker.is_none() {
                            match DecompWorker::spawn(
                                &cfg.worker_bin,
                                pe_path,
                                &bulk_syms,
                                init_timeout_ms,
                            ) {
                                Ok(w) => {
                                    sent_types.clear();
                                    live_rss_slots[slot_idx]
                                        .store(w.last_rss_bytes, Ordering::Relaxed);
                                    update_peak_rss(&live_rss_slots, &peak_rss);
                                    worker = Some(w);
                                }
                                Err(err) => {
                                    if let Ok(mut slot) = fatal_spawn_err.lock() {
                                        if slot.is_none() {
                                            *slot = Some(err);
                                        }
                                    }
                                    abort_flag.store(true, Ordering::Relaxed);
                                    break;
                                }
                            }
                        }

                        let va = pe.rva_to_va(rva);
                        let name = names_ref
                            .get(&rva)
                            .cloned()
                            .unwrap_or_else(|| format!("sub_{rva:x}"));
                        let type_ctx = build_rtti_context_for_func(rtti, symbols, rva, &mut sent_types);

                        let gf = graph.func(rva);
                        let job_timeout_ms = compute_timeout_ms(cfg, gf);
                        let call_t0 = Instant::now();
                        let w = worker.as_mut().expect("worker initialized");
                        let rpc = w.decompile_one(
                            va,
                            &name,
                            &type_ctx.c_decls,
                            type_ctx.prototype.as_deref(),
                            job_timeout_ms,
                        );
                        let wall_ms = call_t0.elapsed().as_millis() as u64;

                        let mut should_recycle = false;
                        let rec = match rpc {
                            Ok(reply) => {
                                live_rss_slots[slot_idx]
                                    .store(reply.rss_bytes, Ordering::Relaxed);
                                update_peak_rss(&live_rss_slots, &peak_rss);

                                if let Some(w_ref) = worker.as_ref() {
                                    if (cfg.recycle_after > 0
                                        && w_ref.jobs_completed >= cfg.recycle_after)
                                        || reply.rss_bytes > max_worker_rss
                                    {
                                        should_recycle = true;
                                    }
                                }

                                let switch_tables = reply
                                    .switch_tables
                                    .into_iter()
                                    .map(|sw| SwitchTableInfo {
                                        site_rva: sw.site_rva,
                                        site_rva_hex: format!("0x{:x}", sw.site_rva),
                                        targets: sw.targets,
                                    })
                                    .collect();
                                DecompiledFunction {
                                    primary_rva: rva,
                                    primary_rva_hex: format!("0x{rva:x}"),
                                    va,
                                    va_hex: format!("0x{va:x}"),
                                    name,
                                    status: if reply.ok {
                                        DecompStatus::Ok
                                    } else {
                                        DecompStatus::Error
                                    },
                                    c_code: reply.c_code,
                                    signature: reply.signature,
                                    param_count: reply.param_count,
                                    c_ranges: reply.c_ranges,
                                    discovered_callees: reply.discovered_callees,
                                    switch_tables,
                                    warnings: reply.warnings,
                                    elapsed_ms: reply.elapsed_ms.max(wall_ms),
                                    deduped_from_rva: None,
                                    worker_pid: Some(reply.pid),
                                    error: reply.error,
                                }
                            }
                            Err(WorkerCallError::TimedOut) => {
                                let dead = worker.take().expect("worker present");
                                let dead_pid = dead.pid;
                                dead.kill();
                                live_rss_slots[slot_idx].store(0, Ordering::Relaxed);
                                sent_types.clear();
                                recycles.fetch_add(1, Ordering::Relaxed);
                                DecompiledFunction {
                                    primary_rva: rva,
                                    primary_rva_hex: format!("0x{rva:x}"),
                                    va,
                                    va_hex: format!("0x{va:x}"),
                                    name,
                                    status: DecompStatus::TimedOut,
                                    c_code: None,
                                    signature: None,
                                    param_count: None,
                                    c_ranges: Vec::new(),
                                    discovered_callees: Vec::new(),
                                    switch_tables: Vec::new(),
                                    warnings: Vec::new(),
                                    elapsed_ms: wall_ms,
                                    deduped_from_rva: None,
                                    worker_pid: Some(dead_pid),
                                    error: Some(match gf {
                                        Some(f) => format!(
                                            "decompilation timed out after {} ms ({} insns, {} bytes)",
                                            job_timeout_ms, f.insn_count, f.size_bytes
                                        ),
                                        None => {
                                            format!("decompilation timed out after {job_timeout_ms} ms")
                                        }
                                    }),
                                }
                            }
                            Err(WorkerCallError::Crashed(msg)) => {
                                let dead = worker.take().expect("worker present");
                                let dead_pid = dead.pid;
                                dead.kill();
                                live_rss_slots[slot_idx].store(0, Ordering::Relaxed);
                                sent_types.clear();
                                recycles.fetch_add(1, Ordering::Relaxed);
                                DecompiledFunction {
                                    primary_rva: rva,
                                    primary_rva_hex: format!("0x{rva:x}"),
                                    va,
                                    va_hex: format!("0x{va:x}"),
                                    name,
                                    status: DecompStatus::Crashed,
                                    c_code: None,
                                    signature: None,
                                    param_count: None,
                                    c_ranges: Vec::new(),
                                    discovered_callees: Vec::new(),
                                    switch_tables: Vec::new(),
                                    warnings: Vec::new(),
                                    elapsed_ms: wall_ms,
                                    deduped_from_rva: None,
                                    worker_pid: Some(dead_pid),
                                    error: Some(format!("worker crashed: {msg}")),
                                }
                            }
                        };

                        if let Some(cb) = &on_done {
                            cb(&rec);
                        }
                        if let Ok(mut map_g) = rm.lock() {
                            map_g.insert(rva, rec);
                        }

                        if should_recycle {
                            if let Some(old_w) = worker.take() {
                                old_w.shutdown();
                                live_rss_slots[slot_idx].store(0, Ordering::Relaxed);
                                sent_types.clear();
                                recycles.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }

                    if let Some(w) = worker.take() {
                        w.shutdown();
                        live_rss_slots[slot_idx].store(0, Ordering::Relaxed);
                    }
                }));
            }
            for h in handles {
                let _ = h.join();
            }
        });

        if let Some(lim_err) = mem_limit_hit.lock().ok().and_then(|mut s| s.take()) {
            return Err(DecompError::MemoryLimit(lim_err));
        }
        if let Some(spawn_err) = fatal_spawn_err.lock().ok().and_then(|mut s| s.take()) {
            return Err(spawn_err);
        }

        // 3. Reassemble in the exact requested order, cloning canonical results for ICF twins.
        let map_guard = results_map
            .lock()
            .map_err(|_| DecompError::Message("worker result mutex poisoned".to_string()))?;
        let mut ordered = Vec::with_capacity(resolved_primaries.len());
        for (i, &primary) in resolved_primaries.iter().enumerate() {
            let canonical = canonical_for_pos[i];
            let Some(base) = map_guard.get(&canonical) else {
                summary.errors += 1;
                let missing = DecompiledFunction {
                    primary_rva: primary,
                    primary_rva_hex: format!("0x{primary:x}"),
                    va: pe.rva_to_va(primary),
                    va_hex: format!("0x{:x}", pe.rva_to_va(primary)),
                    name: names_by_rva
                        .get(&primary)
                        .cloned()
                        .unwrap_or_else(|| format!("sub_{primary:x}")),
                    status: DecompStatus::Error,
                    c_code: None,
                    signature: None,
                    param_count: None,
                    c_ranges: Vec::new(),
                    discovered_callees: Vec::new(),
                    switch_tables: Vec::new(),
                    warnings: Vec::new(),
                    elapsed_ms: 0,
                    deduped_from_rva: None,
                    worker_pid: None,
                    error: Some("missing worker result".to_string()),
                };
                if let Some(cb) = &cfg.on_function_done {
                    cb(&missing);
                }
                ordered.push(missing);
                continue;
            };

            if primary == canonical {
                // Canonical function (or duplicate of it in target_rvas): never self-dedup.
                match base.status {
                    DecompStatus::Ok => summary.succeeded += 1,
                    DecompStatus::TimedOut => summary.timed_out += 1,
                    DecompStatus::Crashed => summary.crashed += 1,
                    DecompStatus::Error => summary.errors += 1,
                    DecompStatus::DedupedIcf { .. } => summary.deduped_icf += 1,
                }
                ordered.push(base.clone());
            } else if base.status == DecompStatus::Ok {
                summary.deduped_icf += 1;
                let mut cloned = base.clone();
                cloned.primary_rva = primary;
                cloned.primary_rva_hex = format!("0x{primary:x}");
                cloned.va = pe.rva_to_va(primary);
                cloned.va_hex = format!("0x{:x}", cloned.va);
                cloned.name = names_by_rva
                    .get(&primary)
                    .cloned()
                    .unwrap_or_else(|| format!("sub_{primary:x}"));
                cloned.status = DecompStatus::DedupedIcf {
                    canonical_rva: canonical,
                };
                cloned.deduped_from_rva = Some(canonical);
                // No worker analyzed this twin. The ranges belong to the canonical RVA.
                cloned.c_ranges.clear();
                cloned.elapsed_ms = 0;
                if let Some(cb) = &cfg.on_function_done {
                    cb(&cloned);
                }
                ordered.push(cloned);
            } else {
                // Canonical function failed: propagate its failure status instead of falsely
                // reporting the ICF twin as a successful ICF deduplication.
                match base.status {
                    DecompStatus::TimedOut => summary.timed_out += 1,
                    DecompStatus::Crashed => summary.crashed += 1,
                    DecompStatus::Error | DecompStatus::Ok | DecompStatus::DedupedIcf { .. } => {
                        summary.errors += 1;
                    }
                }
                let mut cloned = base.clone();
                cloned.primary_rva = primary;
                cloned.primary_rva_hex = format!("0x{primary:x}");
                cloned.va = pe.rva_to_va(primary);
                cloned.va_hex = format!("0x{:x}", cloned.va);
                cloned.name = names_by_rva
                    .get(&primary)
                    .cloned()
                    .unwrap_or_else(|| format!("sub_{primary:x}"));
                cloned.status = base.status.clone();
                cloned.c_code = None;
                cloned.deduped_from_rva = Some(canonical);
                cloned.elapsed_ms = 0;
                let base_err = base
                    .error
                    .as_deref()
                    .unwrap_or("canonical function failed");
                cloned.error = Some(format!(
                    "ICF twin of canonical 0x{canonical:x} which failed: {base_err}"
                ));
                if let Some(cb) = &cfg.on_function_done {
                    cb(&cloned);
                }
                ordered.push(cloned);
            }
        }

        summary.worker_recycles = recycles.load(Ordering::Relaxed);
        summary.peak_worker_rss_bytes = peak_rss.load(Ordering::Relaxed);
        summary.total_elapsed_ms = t_start.elapsed().as_millis() as u64;
        Ok((ordered, summary))
    }
}

fn update_peak_rss(slots: &[AtomicU64], peak: &AtomicU64) {
    let total: u64 = slots
        .iter()
        .map(|s| s.load(Ordering::Relaxed))
        .fold(0u64, u64::saturating_add);
    let mut cur = peak.load(Ordering::Relaxed);
    while total > cur {
        match peak.compare_exchange_weak(cur, total, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(next) => cur = next,
        }
    }
}

fn check_child_inclusive_rss(
    guard: &MemoryGuard,
    slots: &[AtomicU64],
    next_rva: u32,
) -> Option<MemoryLimitExceeded> {
    if !guard.enforces_live_cap() {
        return None;
    }
    let snap = guard.snapshot();
    let limit = snap.effective_limit_bytes?;
    let parent_rss = snap.process_rss_bytes.unwrap_or(0);
    let children_rss: u64 = slots
        .iter()
        .map(|s| s.load(Ordering::Relaxed))
        .fold(0u64, u64::saturating_add);
    let combined = parent_rss.saturating_add(children_rss);
    if combined > limit {
        return Some(MemoryLimitExceeded {
            kind: ResourceKind::Memory,
            stage: format!("decomp pool before 0x{next_rva:x} (parent+workers)"),
            current_rss_bytes: combined,
            projected_bytes: combined,
            limit_bytes: limit,
            mode: snap.mode,
            system_total_bytes: snap.system_total_bytes,
            system_available_bytes: snap.system_available_bytes,
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use graph::FunctionProvenance;
    use pe64::AddrRange;

    use super::*;

    fn test_cfg() -> DecompPoolConfig {
        DecompPoolConfig::new(WorkerBinary {
            bin_path: PathBuf::from("mock-worker"),
            sleigh_dir: PathBuf::from("mock-sleigh"),
        })
    }

    fn make_fn(insn_count: u32, size_bytes: u32, chunk_count: usize) -> GraphFunction {
        let chunks = (0..chunk_count)
            .map(|i| {
                let start = 0x1000u32 + (i as u32) * 0x1000;
                AddrRange::new(start, start + 0x20)
            })
            .collect();
        GraphFunction {
            primary_rva: 0x1000,
            chunks,
            is_leaf_inferred: false,
            provenance: FunctionProvenance::Pdata,
            is_thunk: false,
            thunk_target: None,
            size_bytes,
            insn_count,
            has_cold_chunks: chunk_count > 1,
            icf_group_id: None,
            masked_icf_group_id: None,
        }
    }

    #[test]
    fn compute_timeout_scales_with_function_size_and_chunks() {
        let cfg = test_cfg();
        assert_eq!(cfg.timeout_ms, 15_000);
        assert_eq!(cfg.max_timeout_ms, 120_000);
        assert!(cfg.adaptive_timeout);

        assert_eq!(compute_timeout_ms(&cfg, None), 15_000);
        for insns in [0u32, 500, 1_000] {
            let gf = make_fn(insns, 0, 1);
            assert_eq!(compute_timeout_ms(&cfg, Some(&gf)), 15_000);
        }
        assert_eq!(compute_timeout_ms(&cfg, Some(&make_fn(2_000, 0, 1))), 30_000);
        assert_eq!(compute_timeout_ms(&cfg, Some(&make_fn(4_000, 0, 1))), 60_000);
        // OpenMW largest function (9,168 insns) clears ~28s with wide margin up to ceiling.
        assert_eq!(
            compute_timeout_ms(&cfg, Some(&make_fn(9_168, 0, 1))),
            120_000
        );
        // size_bytes-only fallback: 8,000 / 4 = 2,000 effective insns -> 30,000 ms.
        assert_eq!(compute_timeout_ms(&cfg, Some(&make_fn(0, 8_000, 1))), 30_000);
        // Multi-chunk bonus: +2,000 ms per extra chunk above 1.
        assert_eq!(compute_timeout_ms(&cfg, Some(&make_fn(2_000, 0, 3))), 34_000);
    }

    #[test]
    fn compute_timeout_respects_ceiling_floor_and_fixed_mode() {
        let mut cfg = test_cfg();
        cfg.max_timeout_ms = 40_000;
        assert_eq!(compute_timeout_ms(&cfg, Some(&make_fn(4_000, 0, 1))), 40_000);

        cfg.max_timeout_ms = 5_000;
        assert_eq!(compute_timeout_ms(&cfg, Some(&make_fn(4_000, 0, 1))), 15_000);

        cfg.max_timeout_ms = 120_000;
        cfg.adaptive_timeout = false;
        assert_eq!(compute_timeout_ms(&cfg, Some(&make_fn(9_168, 0, 3))), 15_000);
    }
}
