//! Pure-Rust loopback HTTP + SSE live progress server for `callscope view`.
//!
//! Serves an embedded offline HTML5 dashboard (`export::render_live_view_html`)
//! alongside live JSON endpoints and a Server-Sent Events stream backed by:
//! - an optional `callmap.sqlite.v1` cache (`--db`) or in-memory PE catalog (`--pe`),
//! - an optional `callscope.map.v1` WAL SQLite map (`--map`),
//! - an optional `callscope.progress.v1` JSONL ledger (`--progress`), and
//! - an optional `c2scope` verification JSON file (`--c2-json`).
//!
//! Zero external HTTP crates are required; binds to `127.0.0.1` by default and
//! marks all views `[LOCAL-ONLY]`.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::io::{self, BufRead, BufReader, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime};

use db::{
    import_c2scope_json, parse_u64_addr, CacheDb, CacheEdgeBrief, CacheFunctionCatalogRow,
    CacheFunctionDetail, FinishStatus, MapDb, MapLiveAnchor, NoteRecord,
    ProgressEvent, ProgressTailer,
};
use export::{check_clean_room_leaks, render_live_view_html};
use serde::Serialize;
use serde_json::json;

const MAX_FEED_EVENTS: usize = 500;
const MAX_CONCURRENT_CONNS: usize = 32;
const MAX_CONCURRENT_SSE: usize = 16;
const MAX_TIMELINE_PER_FUNC: usize = 64;

/// Configuration for the loopback HTTP/SSE live view server and snapshot builder.
#[derive(Debug, Clone)]
pub struct LiveViewConfig {
    pub db: Option<PathBuf>,
    pub map: Option<PathBuf>,
    pub progress: Option<PathBuf>,
    pub c2_json: Option<PathBuf>,
    pub pe: Option<PathBuf>,
    pub bind: String,
    pub port: u16,
    pub poll_ms: u64,
    pub open_browser: bool,
}

impl Default for LiveViewConfig {
    fn default() -> Self {
        Self {
            db: None,
            map: None,
            progress: None,
            c2_json: None,
            pe: None,
            bind: "127.0.0.1".to_string(),
            port: 7842,
            poll_ms: 500,
            open_browser: false,
        }
    }
}

/// Optional in-memory PE catalog seed built by `commands.rs` when `--pe` is passed without `--db`.
#[derive(Debug, Clone, Default)]
pub struct PeViewSeed {
    pub binary_name: String,
    pub image_base: u64,
    pub pe_sha256: Option<String>,
    pub functions: Vec<CacheFunctionCatalogRow>,
    pub edges_by_caller: HashMap<u32, Vec<CacheEdgeBrief>>,
    pub edges_by_callee: HashMap<u32, Vec<CacheEdgeBrief>>,
    pub vtable_slots: HashMap<u32, Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStamp {
    exists: bool,
    len: u64,
    modified: Option<SystemTime>,
}

fn file_stamp(path: &Path) -> FileStamp {
    match fs::metadata(path) {
        Ok(m) => FileStamp {
            exists: true,
            len: m.len(),
            modified: m.modified().ok(),
        },
        Err(_) => FileStamp {
            exists: false,
            len: 0,
            modified: None,
        },
    }
}

#[derive(Debug, Clone, Default, Serialize)]
struct ClassRow {
    class_name: String,
    total: usize,
    byte_exact: usize,
    byte_exact_asm: usize,
    not_byte_exact: usize,
    decompiled: usize,
    in_progress: usize,
    mapped: usize,
    total_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
struct MergedFunctionRow {
    rva: u32,
    rva_hex: String,
    va_hex: String,
    name: String,
    class_name: Option<String>,
    size_bytes: u32,
    insn_count: u32,
    callers_count: u32,
    callees_count: u32,
    map_confidence: Option<String>,
    map_agent: Option<String>,
    map_note_count: usize,
    status: FinishStatus,
    byte_match: Option<bool>,
    diff_bytes: Option<u32>,
    diff_insns: Option<u32>,
    diff_cause: Option<String>,
    agent: Option<String>,
    tool: Option<String>,
    compiler: Option<String>,
    elapsed_ms: Option<u64>,
    updated_at_utc: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct OverviewPayload {
    binary_name: String,
    image_base_hex: String,
    revision: u64,
    total_events: usize,
    total_functions: usize,
    total_bytes: u64,
    status_counts: BTreeMap<String, usize>,
    status_bytes: BTreeMap<String, u64>,
    map_counts: BTreeMap<String, usize>,
    map_bytes: BTreeMap<String, u64>,
    classes: Vec<ClassRow>,
    by_cause: BTreeMap<String, usize>,
    build_id: Option<String>,
    build_label: Option<String>,
}

struct InnerState {
    binary_name: String,
    image_base: u64,
    pe_sha256: Option<String>,
    build_id: Option<String>,
    build_label: Option<String>,
    revision: u64,
    total_events: usize,
    catalog: BTreeMap<u32, CacheFunctionCatalogRow>,
    pe_seed: Option<PeViewSeed>,
    map_anchors: HashMap<u32, MapLiveAnchor>,
    latest_events: HashMap<u32, ProgressEvent>,
    timelines: HashMap<u32, VecDeque<ProgressEvent>>,
    c2_events: HashMap<u32, ProgressEvent>,
    feed: VecDeque<ProgressEvent>,
    recent_rvas: Vec<String>,
}

type MapWatermark = (i64, i64, i64, i64);

impl InnerState {
    fn from_sources(
        cfg: &LiveViewConfig,
        pe_seed: Option<PeViewSeed>,
    ) -> Result<(Self, Option<MapWatermark>, FileStamp), String> {
        let mut binary_name = String::new();
        let mut image_base = 0u64;
        let mut pe_sha256 = None;
        let mut catalog = BTreeMap::new();

        if let Some(db_path) = &cfg.db {
            let db = CacheDb::open_readonly(db_path)
                .map_err(|e| format!("failed to open cache DB `{}`: {e}", db_path.display()))?;
            let cat = db
                .live_catalog()
                .map_err(|e| format!("failed to read cache catalog: {e}"))?;
            binary_name = cat.binary_name;
            image_base = cat.image_base;
            pe_sha256 = cat.pe_sha256;
            for row in cat.functions {
                catalog.insert(row.primary_rva, row);
            }
        } else if let Some(seed) = &pe_seed {
            binary_name = seed.binary_name.clone();
            image_base = seed.image_base;
            pe_sha256 = seed.pe_sha256.clone();
            for row in &seed.functions {
                catalog.insert(row.primary_rva, row.clone());
            }
        }

        if binary_name.is_empty() {
            binary_name = cfg
                .map
                .as_ref()
                .or(cfg.progress.as_ref())
                .or(cfg.c2_json.as_ref())
                .and_then(|p| p.file_name())
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "CallScope Live".to_string());
        }

        let mut state = Self {
            binary_name,
            image_base,
            pe_sha256,
            build_id: None,
            build_label: None,
            revision: 1,
            total_events: 0,
            catalog,
            pe_seed,
            map_anchors: HashMap::new(),
            latest_events: HashMap::new(),
            timelines: HashMap::new(),
            c2_events: HashMap::new(),
            feed: VecDeque::new(),
            recent_rvas: Vec::new(),
        };

        let mut map_watermark = None;
        if let Some(map_path) = &cfg.map {
            if map_path.exists() {
                map_watermark = state.reload_map(map_path).ok().flatten();
            }
        }

        let c2_stamp = cfg
            .c2_json
            .as_deref()
            .map(file_stamp)
            .unwrap_or(FileStamp {
                exists: false,
                len: 0,
                modified: None,
            });
        if let Some(c2_path) = &cfg.c2_json {
            if c2_path.exists() {
                let _ = state.reload_c2(c2_path);
            }
        }

        Ok((state, map_watermark, c2_stamp))
    }

    fn reload_map(&mut self, map_path: &Path) -> Result<Option<(i64, i64, i64, i64)>, String> {
        let db = MapDb::open_readonly(map_path)
            .map_err(|e| format!("failed to open map DB `{}`: {e}", map_path.display()))?;
        let wm = db.change_watermark().ok();
        let snap_opt = db
            .live_snapshot(self.pe_sha256.as_deref(), 50)
            .map_err(|e| format!("failed to read map snapshot: {e}"))?;
        let Some(snap) = snap_opt else {
            return Ok(wm);
        };
        if self.image_base == 0 && snap.image_base > 0 {
            self.image_base = snap.image_base;
        }
        self.build_id = Some(snap.build_id);
        self.build_label = Some(snap.build_label);
        self.map_anchors.clear();
        for a in snap.anchors {
            self.recent_rvas.push(format!("0x{:x}", a.rva));
            self.map_anchors.insert(a.rva, a);
        }
        if self.recent_rvas.len() > 24 {
            let drain = self.recent_rvas.len() - 24;
            self.recent_rvas.drain(..drain);
        }
        Ok(wm)
    }

    fn reload_c2(&mut self, c2_path: &Path) -> Result<usize, String> {
        let text = fs::read_to_string(c2_path)
            .map_err(|e| format!("failed to read c2scope JSON `{}`: {e}", c2_path.display()))?;
        let events = import_c2scope_json(&text, self.image_base, None, None)
            .map_err(|e| format!("failed to parse c2scope JSON: {e}"))?;
        let mut changed = 0usize;
        for ev in events {
            let same_as_prev = self.c2_events.get(&ev.rva).is_some_and(|prev| {
                prev.status == ev.status
                    && prev.diff_bytes == ev.diff_bytes
                    && prev.diff_insns == ev.diff_insns
                    && prev.diff_cause == ev.diff_cause
                    && prev.note == ev.note
            });
            if !same_as_prev {
                self.c2_events.insert(ev.rva, ev.clone());
                self.record_event(ev);
                changed += 1;
            }
        }
        Ok(changed)
    }

    fn reset_progress_events(&mut self) {
        self.latest_events.clear();
        self.timelines.clear();
        self.feed.clear();
        self.total_events = 0;
        let c2_snapshot: Vec<ProgressEvent> = self.c2_events.values().cloned().collect();
        for ev in c2_snapshot {
            self.record_event(ev);
        }
    }

    fn record_event(&mut self, ev: ProgressEvent) {
        self.total_events += 1;
        let rva_hex = ev.rva_hex.clone();
        let tl = self.timelines.entry(ev.rva).or_default();
        tl.push_back(ev.clone());
        while tl.len() > MAX_TIMELINE_PER_FUNC {
            tl.pop_front();
        }
        self.latest_events.insert(ev.rva, ev.clone());
        self.feed.push_front(ev);
        while self.feed.len() > MAX_FEED_EVENTS {
            self.feed.pop_back();
        }
        if !self.recent_rvas.iter().any(|r| r == &rva_hex) {
            self.recent_rvas.push(rva_hex);
            if self.recent_rvas.len() > 24 {
                self.recent_rvas.remove(0);
            }
        }
    }

    fn merged_rows(&self) -> Vec<MergedFunctionRow> {
        let mut rvas: BTreeMap<u32, ()> = BTreeMap::new();
        for &r in self.catalog.keys() {
            rvas.insert(r, ());
        }
        for &r in self.map_anchors.keys() {
            rvas.insert(r, ());
        }
        for &r in self.latest_events.keys() {
            rvas.insert(r, ());
        }

        let mut rows = Vec::with_capacity(rvas.len());
        for rva in rvas.into_keys() {
            let cat = self.catalog.get(&rva);
            let map = self.map_anchors.get(&rva);
            let ev = self.latest_events.get(&rva);

            let name = map
                .map(|m| m.name.clone())
                .or_else(|| ev.and_then(|e| e.name.clone()))
                .or_else(|| cat.map(|c| c.display_name.clone()))
                .unwrap_or_else(|| format!("sub_{rva:x}"));
            let class_name = cat
                .and_then(|c| c.class_name.clone())
                .or_else(|| ev.and_then(|e| e.class_name.clone()));
            let size_bytes = cat
                .map(|c| c.size_bytes)
                .or_else(|| ev.and_then(|e| e.size_bytes))
                .unwrap_or(0);
            let insn_count = cat.map(|c| c.insn_count).unwrap_or(0);
            let status = ev.map(|e| e.status).unwrap_or(FinishStatus::Unstarted);
            let va = self.image_base.saturating_add(u64::from(rva));

            rows.push(MergedFunctionRow {
                rva,
                rva_hex: format!("0x{rva:x}"),
                va_hex: if self.image_base > 0 {
                    format!("0x{va:x}")
                } else {
                    String::new()
                },
                name,
                class_name,
                size_bytes,
                insn_count,
                callers_count: cat.map(|c| c.callers_count).unwrap_or(0),
                callees_count: cat.map(|c| c.callees_count).unwrap_or(0),
                map_confidence: map.map(|m| m.confidence.as_str().to_string()),
                map_agent: map.map(|m| m.agent_id.clone()),
                map_note_count: map.map(|m| m.note_count).unwrap_or(0),
                status,
                byte_match: ev.and_then(|e| e.byte_match).or_else(|| status.byte_match()),
                diff_bytes: ev.and_then(|e| e.diff_bytes),
                diff_insns: ev.and_then(|e| e.diff_insns),
                diff_cause: ev.and_then(|e| e.diff_cause.clone()),
                agent: ev.and_then(|e| e.agent.clone()),
                tool: ev.and_then(|e| e.tool.clone()),
                compiler: ev.and_then(|e| e.compiler.clone()),
                elapsed_ms: ev.and_then(|e| e.elapsed_ms),
                updated_at_utc: ev
                    .map(|e| e.timestamp_utc.clone())
                    .or_else(|| map.map(|m| m.updated_at_utc.clone())),
            });
        }
        rows
    }

    fn overview(&self) -> OverviewPayload {
        let rows = self.merged_rows();
        let mut status_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut status_bytes: BTreeMap<String, u64> = BTreeMap::new();
        let mut map_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut map_bytes: BTreeMap<String, u64> = BTreeMap::new();
        let mut by_cause: BTreeMap<String, usize> = BTreeMap::new();
        let mut class_map: BTreeMap<String, ClassRow> = BTreeMap::new();
        let mut total_bytes = 0u64;

        for st in [
            "byte_exact",
            "byte_exact_asm",
            "equiv_nonmatching",
            "near_miss",
            "decompiled",
            "in_progress",
            "build_error",
            "failed",
            "unstarted",
        ] {
            status_counts.insert(st.to_string(), 0);
            status_bytes.insert(st.to_string(), 0);
        }
        for mc in ["confirmed", "carried_over", "ai_guess", "unmapped"] {
            map_counts.insert(mc.to_string(), 0);
            map_bytes.insert(mc.to_string(), 0);
        }

        for r in &rows {
            let sz = u64::from(r.size_bytes);
            total_bytes += sz;
            let st_key = r.status.as_str().to_string();
            *status_counts.entry(st_key.clone()).or_insert(0) += 1;
            *status_bytes.entry(st_key).or_insert(0) += sz;

            let mc_key = r
                .map_confidence
                .clone()
                .unwrap_or_else(|| "unmapped".to_string());
            *map_counts.entry(mc_key.clone()).or_insert(0) += 1;
            *map_bytes.entry(mc_key).or_insert(0) += sz;

            if matches!(
                r.status,
                FinishStatus::NearMiss
                    | FinishStatus::EquivNonmatching
                    | FinishStatus::BuildError
                    | FinishStatus::Failed
            ) {
                if let Some(c) = &r.diff_cause {
                    *by_cause.entry(c.clone()).or_insert(0) += 1;
                }
            }

            let cls_key = r
                .class_name
                .clone()
                .unwrap_or_else(|| "(no class)".to_string());
            let cr = class_map.entry(cls_key.clone()).or_insert_with(|| ClassRow {
                class_name: cls_key,
                ..Default::default()
            });
            cr.total += 1;
            cr.total_bytes += sz;
            if r.map_confidence.is_some() {
                cr.mapped += 1;
            }
            match r.status {
                FinishStatus::ByteExact => cr.byte_exact += 1,
                FinishStatus::ByteExactAsm => cr.byte_exact_asm += 1,
                FinishStatus::NearMiss
                | FinishStatus::EquivNonmatching
                | FinishStatus::BuildError
                | FinishStatus::Failed => cr.not_byte_exact += 1,
                FinishStatus::Decompiled => cr.decompiled += 1,
                FinishStatus::InProgress => cr.in_progress += 1,
                FinishStatus::Unstarted => {}
            }
        }

        let mut classes: Vec<ClassRow> = class_map.into_values().collect();
        classes.sort_by(|a, b| {
            let a_done = a.byte_exact + a.byte_exact_asm + a.not_byte_exact + a.decompiled;
            let b_done = b.byte_exact + b.byte_exact_asm + b.not_byte_exact + b.decompiled;
            b_done
                .cmp(&a_done)
                .then_with(|| b.total.cmp(&a.total))
                .then_with(|| a.class_name.cmp(&b.class_name))
        });
        classes.truncate(250);

        OverviewPayload {
            binary_name: self.binary_name.clone(),
            image_base_hex: if self.image_base > 0 {
                format!("0x{:x}", self.image_base)
            } else {
                String::new()
            },
            revision: self.revision,
            total_events: self.total_events,
            total_functions: rows.len(),
            total_bytes,
            status_counts,
            status_bytes,
            map_counts,
            map_bytes,
            classes,
            by_cause,
            build_id: self.build_id.clone(),
            build_label: self.build_label.clone(),
        }
    }

    fn safe_summary(&self) -> Result<(String, serde_json::Value), String> {
        let ov = self.overview();
        let exact = ov.status_counts.get("byte_exact").copied().unwrap_or(0)
            + ov.status_counts.get("byte_exact_asm").copied().unwrap_or(0);
        let exact_asm = ov.status_counts.get("byte_exact_asm").copied().unwrap_or(0);
        let near = ov.status_counts.get("near_miss").copied().unwrap_or(0);
        let equiv = ov
            .status_counts
            .get("equiv_nonmatching")
            .copied()
            .unwrap_or(0);
        let decomp = ov.status_counts.get("decompiled").copied().unwrap_or(0);
        let working = ov.status_counts.get("in_progress").copied().unwrap_or(0);
        let build_err = ov.status_counts.get("build_error").copied().unwrap_or(0);
        let failed = ov.status_counts.get("failed").copied().unwrap_or(0);
        let unstarted = ov.status_counts.get("unstarted").copied().unwrap_or(0);
        let checked = exact + near + equiv + build_err + failed;
        let exact_rate_pct = if checked > 0 {
            (exact as f64 / checked as f64) * 100.0
        } else {
            0.0
        };
        let conf = ov.map_counts.get("confirmed").copied().unwrap_or(0);
        let carry = ov.map_counts.get("carried_over").copied().unwrap_or(0);
        let ai = ov.map_counts.get("ai_guess").copied().unwrap_or(0);

        let md = format!(
            "# CallScope Clean-Room Progress Summary\n\
             - Tracked functions: {}\n\
             - Total code bytes: {}\n\
             - Byte-exact: {} (with asm/goto: {})\n\
             - Not byte-exact: {} (near miss: {}, equiv non-matching: {}, build error: {}, failed: {})\n\
             - Byte-exact rate (of checked): {:.1}%\n\
             - Drafts ready: {}\n\
             - In progress: {}\n\
             - Unstarted: {}\n\
             - Mapped names: {} (confirmed: {}, carried over: {}, ai_guess: {})\n",
            ov.total_functions,
            ov.total_bytes,
            exact,
            exact_asm,
            near + equiv + build_err + failed,
            near,
            equiv,
            build_err,
            failed,
            exact_rate_pct,
            decomp,
            working,
            unstarted,
            conf + carry + ai,
            conf,
            carry,
            ai,
        );

        let mut safe_causes: BTreeMap<String, usize> = BTreeMap::new();
        for (k, &v) in &ov.by_cause {
            let safe_key = if check_clean_room_leaks(k).is_empty() {
                k.clone()
            } else {
                "other".to_string()
            };
            *safe_causes.entry(safe_key).or_insert(0) += v;
        }

        let payload = json!({
            "schema": "callscope.progress.safe_summary.v1",
            "tracked_functions": ov.total_functions,
            "total_code_bytes": ov.total_bytes,
            "byte_exact": exact,
            "byte_exact_asm": exact_asm,
            "near_miss": near,
            "equiv_nonmatching": equiv,
            "build_error": build_err,
            "failed": failed,
            "byte_exact_rate_pct": exact_rate_pct,
            "drafts_ready": decomp,
            "in_progress": working,
            "unstarted": unstarted,
            "mapped_confirmed": conf,
            "mapped_carried_over": carry,
            "mapped_ai_guess": ai,
            "by_cause": safe_causes,
            "markdown": md,
        });

        let payload_str = serde_json::to_string(&payload)
            .map_err(|e| format!("failed to serialize safe summary: {e}"))?;
        let leaks = check_clean_room_leaks(&payload_str);
        if !leaks.is_empty() {
            return Err(format!(
                "clean-room leak guard blocked safe summary: {}",
                leaks.join(", ")
            ));
        }
        Ok((md, payload))
    }
}

/// Shared state driving the live server endpoints and background polling thread.
struct SharedServer {
    cfg: LiveViewConfig,
    inner: RwLock<InnerState>,
    notifier: (Mutex<u64>, Condvar),
    shutdown: AtomicBool,
    active_conns: AtomicUsize,
    active_sse: AtomicUsize,
}

impl SharedServer {
    fn bump_revision(&self) {
        let rev = {
            let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
            g.revision += 1;
            g.revision
        };
        let (lock, cv) = &self.notifier;
        if let Ok(mut n) = lock.lock() {
            *n = rev;
            cv.notify_all();
        }
    }
}

/// Running loopback live-view server handle (used for clean shutdown in tests).
pub struct RunningServer {
    addr: SocketAddr,
    shared: Arc<SharedServer>,
    accept_thread: Option<JoinHandle<()>>,
    watch_thread: Option<JoinHandle<()>>,
}

impl RunningServer {
    #[cfg(test)]
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    #[cfg(test)]
    pub fn shutdown(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        self.shared.shutdown.store(true, Ordering::SeqCst);
        let (lock, cv) = &self.shared.notifier;
        if let Ok(mut n) = lock.lock() {
            *n = n.wrapping_add(1);
            cv.notify_all();
        }
        if let Some(h) = self.watch_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.accept_thread.take() {
            let _ = h.join();
        }
    }
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

/// Build a self-contained offline snapshot HTML file from `cfg` without starting a server.
pub fn build_snapshot_html(
    cfg: &LiveViewConfig,
    pe_seed: Option<PeViewSeed>,
) -> Result<String, String> {
    let (mut inner, _, _) = InnerState::from_sources(cfg, pe_seed)?;
    if let Some(prog_path) = &cfg.progress {
        if prog_path.exists() {
            let mut tailer = ProgressTailer::new(prog_path);
            let (evs, _) = tailer
                .poll()
                .map_err(|e| format!("failed to read progress log: {e}"))?;
            for ev in evs {
                inner.record_event(ev);
            }
        }
    }
    let title = inner.binary_name.clone();
    let overview = inner.overview();
    let functions = inner.merged_rows();
    let feed: Vec<ProgressEvent> = inner.feed.iter().cloned().collect();
    let snap = json!({
        "overview": overview,
        "functions": functions,
        "feed": feed,
    });
    let snap_json = serde_json::to_string(&snap)
        .map_err(|e| format!("failed to serialize snapshot JSON: {e}"))?;
    Ok(render_live_view_html(Some(&snap_json), &title))
}

/// Start the loopback live-view server and return immediately with its bound address and threads.
pub fn start_server(
    cfg: LiveViewConfig,
    pe_seed: Option<PeViewSeed>,
) -> Result<RunningServer, String> {
    let (mut inner, init_map_watermark, init_c2_stamp) = InnerState::from_sources(&cfg, pe_seed)?;
    let mut tailer = cfg.progress.as_ref().map(ProgressTailer::new);
    if let Some(t) = tailer.as_mut() {
        if let Ok((evs, _)) = t.poll() {
            for ev in evs {
                inner.record_event(ev);
            }
        }
    }

    let bind_addr = format!("{}:{}", cfg.bind, cfg.port);
    let listener = TcpListener::bind(&bind_addr)
        .map_err(|e| format!("failed to bind live view server on `{bind_addr}`: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("failed to read bound address: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("failed to configure nonblocking listener: {e}"))?;

    let init_rev = inner.revision;
    let shared = Arc::new(SharedServer {
        cfg: cfg.clone(),
        inner: RwLock::new(inner),
        notifier: (Mutex::new(init_rev), Condvar::new()),
        shutdown: AtomicBool::new(false),
        active_conns: AtomicUsize::new(0),
        active_sse: AtomicUsize::new(0),
    });

    // Background polling thread for JSONL tail, c2scope JSON, and WAL map updates.
    let watch_shared = Arc::clone(&shared);
    let watch_thread = thread::spawn(move || {
        let mut last_map_watermark = init_map_watermark;
        let mut last_c2_stamp = init_c2_stamp;
        let poll_dur = Duration::from_millis(watch_shared.cfg.poll_ms.max(25));

        while !watch_shared.shutdown.load(Ordering::Relaxed) {
            thread::sleep(poll_dur);
            if watch_shared.shutdown.load(Ordering::Relaxed) {
                break;
            }
            let mut changed = false;

            // 1. Tail progress JSONL ledger.
            if let Some(t) = tailer.as_mut() {
                if let Ok((evs, was_reset)) = t.poll() {
                    if was_reset || !evs.is_empty() {
                        let mut g = watch_shared.inner.write().unwrap_or_else(|e| e.into_inner());
                        if was_reset {
                            g.reset_progress_events();
                        }
                        for ev in evs {
                            g.record_event(ev);
                        }
                        changed = true;
                    }
                }
            }

            // 2. Watch c2scope JSON file mtime/len (deduplicates unchanged entries).
            if let Some(c2_path) = &watch_shared.cfg.c2_json {
                let st = file_stamp(c2_path);
                if st != last_c2_stamp {
                    last_c2_stamp = st;
                    if c2_path.exists() {
                        let mut g = watch_shared.inner.write().unwrap_or_else(|e| e.into_inner());
                        if let Ok(n) = g.reload_c2(c2_path) {
                            if n > 0 {
                                changed = true;
                            }
                        }
                    }
                }
            }

            // 3. Poll MapDb cross-connection watermark directly so WAL updates are detected even
            // when file mtime/len stay constant on Windows or Linux.
            if let Some(map_path) = &watch_shared.cfg.map {
                if map_path.exists() {
                    if let Ok(db) = MapDb::open_readonly(map_path) {
                        let wm = db.change_watermark().ok();
                        drop(db);
                        if wm != last_map_watermark {
                            let mut g = watch_shared.inner.write().unwrap_or_else(|e| e.into_inner());
                            if let Ok(new_wm) = g.reload_map(map_path) {
                                last_map_watermark = new_wm;
                                changed = true;
                            }
                        }
                    }
                }
            }

            if changed {
                watch_shared.bump_revision();
            }
        }
    });

    // Accept loop thread.
    let accept_shared = Arc::clone(&shared);
    let accept_thread = thread::spawn(move || {
        while !accept_shared.shutdown.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _peer)) => {
                    if accept_shared.active_conns.load(Ordering::Relaxed) >= MAX_CONCURRENT_CONNS {
                        let mut s = stream;
                        let _ = write_http_response(
                            &mut s,
                            "503 Service Unavailable",
                            "application/json",
                            br#"{"error":"server busy"}"#,
                        );
                        continue;
                    }
                    let conn_shared = Arc::clone(&accept_shared);
                    conn_shared.active_conns.fetch_add(1, Ordering::Relaxed);
                    thread::spawn(move || {
                        let _ = handle_connection(stream, &conn_shared);
                        conn_shared.active_conns.fetch_sub(1, Ordering::Relaxed);
                    });
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(50));
                }
                Err(_) => {
                    thread::sleep(Duration::from_millis(50));
                }
            }
        }
    });

    Ok(RunningServer {
        addr,
        shared,
        accept_thread: Some(accept_thread),
        watch_thread: Some(watch_thread),
    })
}

/// Start the server, print the `[LOCAL-ONLY]` URL, and block until process exit.
pub fn run_server_blocking(
    cfg: LiveViewConfig,
    pe_seed: Option<PeViewSeed>,
) -> Result<(), String> {
    let open = cfg.open_browser;
    let server = start_server(cfg, pe_seed)?;
    let url = server.url();
    println!("[LOCAL-ONLY] CallScope Live View listening on {url}");
    println!("Press Ctrl+C to stop.");
    let _ = io::stdout().flush();

    if open {
        open_in_browser(&url);
    }

    while !server.shared.shutdown.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(250));
    }
    Ok(())
}

fn open_in_browser(url: &str) {
    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("cmd")
            .args(["/C", "start", "", url])
            .spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg(url).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    }
}

fn handle_connection(mut stream: TcpStream, shared: &SharedServer) -> io::Result<()> {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }
    // Drain request headers (capped so malicious clients cannot stall).
    let mut header_count = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        header_count += 1;
        if header_count > 128 {
            return write_http_response(
                &mut stream,
                "431 Request Header Fields Too Large",
                "text/plain; charset=utf-8",
                b"too many headers",
            );
        }
    }

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("/");
    if method != "GET" && method != "HEAD" {
        return write_http_response(
            &mut stream,
            "405 Method Not Allowed",
            "application/json",
            br#"{"error":"only GET allowed"}"#,
        );
    }

    let (path, query_str) = raw_target
        .split_once('?')
        .map_or((raw_target, ""), |(p, q)| (p, q));
    let query = parse_query(query_str);

    match path {
        "/" | "/index.html" => {
            let title = shared
                .inner
                .read()
                .map(|g| g.binary_name.clone())
                .unwrap_or_else(|_| "CallScope Live".to_string());
            let html = render_live_view_html(None, &title);
            write_http_response(&mut stream, "200 OK", "text/html; charset=utf-8", html.as_bytes())
        }
        "/api/overview" => {
            let ov = shared.inner.read().unwrap_or_else(|e| e.into_inner()).overview();
            let body = serde_json::to_vec(&ov).unwrap_or_else(|_| b"{}".to_vec());
            write_http_response(&mut stream, "200 OK", "application/json", &body)
        }
        "/api/functions" => {
            let body = handle_api_functions(shared, &query);
            write_http_response(&mut stream, "200 OK", "application/json", &body)
        }
        "/api/feed" => {
            let limit = query
                .get("limit")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(80)
                .clamp(1, MAX_FEED_EVENTS);
            let events: Vec<ProgressEvent> = shared
                .inner
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .feed
                .iter()
                .take(limit)
                .cloned()
                .collect();
            let body = serde_json::to_vec(&json!({ "events": events }))
                .unwrap_or_else(|_| b"{}".to_vec());
            write_http_response(&mut stream, "200 OK", "application/json", &body)
        }
        "/api/safe-summary" => {
            let res = shared.inner.read().unwrap_or_else(|e| e.into_inner()).safe_summary();
            match res {
                Ok((_, payload)) => {
                    let body = serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec());
                    write_http_response(&mut stream, "200 OK", "application/json", &body)
                }
                Err(msg) => {
                    let body = serde_json::to_vec(&json!({ "error": msg }))
                        .unwrap_or_else(|_| b"{}".to_vec());
                    write_http_response(
                        &mut stream,
                        "500 Internal Server Error",
                        "application/json",
                        &body,
                    )
                }
            }
        }
        "/api/events" => handle_sse(stream, shared),
        p if p.starts_with("/api/function/") => {
            let raw_rva = pct_decode(&p["/api/function/".len()..]);
            let Ok(addr) = parse_u64_addr(&raw_rva, true) else {
                return write_http_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    br#"{"error":"invalid rva"}"#,
                );
            };
            let Ok(rva) = u32::try_from(addr) else {
                return write_http_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    br#"{"error":"rva out of range"}"#,
                );
            };
            let (status, body) = handle_api_function_detail(shared, rva);
            write_http_response(&mut stream, status, "application/json", &body)
        }
        _ => write_http_response(
            &mut stream,
            "404 Not Found",
            "application/json",
            br#"{"error":"not found"}"#,
        ),
    }
}

fn handle_api_functions(shared: &SharedServer, query: &HashMap<String, String>) -> Vec<u8> {
    let filter = query.get("filter").map(String::as_str).unwrap_or("all");
    let q = query
        .get("q")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let cls_filter = query
        .get("class")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let cause_filter = query
        .get("cause")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let sort_key = query.get("sort").map(String::as_str).unwrap_or("rva");
    let desc = query.get("dir").is_some_and(|d| d == "desc");
    let offset = query
        .get("offset")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);
    let limit = query
        .get("limit")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(50)
        .clamp(1, 500);

    let mut rows: Vec<MergedFunctionRow> = shared
        .inner
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .merged_rows()
        .into_iter()
        .filter(|r| match filter {
            "all" | "" => true,
            "byte_exact_any" => r.status.is_byte_exact(),
            "not_byte_exact" => r.status.byte_match() == Some(false),
            "near_miss" => r.status == FinishStatus::NearMiss,
            "equiv_nonmatching" => r.status == FinishStatus::EquivNonmatching,
            "decompiled" => r.status == FinishStatus::Decompiled,
            "in_progress" => r.status == FinishStatus::InProgress,
            "failed_any" => matches!(r.status, FinishStatus::Failed | FinishStatus::BuildError),
            "mapped" => r.map_confidence.is_some(),
            "conf_confirmed" => r.map_confidence.as_deref() == Some("confirmed"),
            "conf_carried_over" => r.map_confidence.as_deref() == Some("carried_over"),
            "conf_ai_guess" => r.map_confidence.as_deref() == Some("ai_guess"),
            "conf_unmapped" => r.map_confidence.is_none(),
            other if other.starts_with("st_") => r.status.as_str() == &other[3..],
            _ => true,
        })
        .filter(|r| {
            if cls_filter.is_empty() {
                return true;
            }
            let c = r.class_name.as_deref().unwrap_or("(no class)");
            c == cls_filter
        })
        .filter(|r| {
            if cause_filter.is_empty() {
                return true;
            }
            r.diff_cause.as_deref() == Some(cause_filter.as_str())
        })
        .filter(|r| {
            if q.is_empty() {
                return true;
            }
            r.rva_hex.to_ascii_lowercase().contains(&q)
                || r.name.to_ascii_lowercase().contains(&q)
                || r.class_name
                    .as_deref()
                    .is_some_and(|s| s.to_ascii_lowercase().contains(&q))
                || r.diff_cause
                    .as_deref()
                    .is_some_and(|s| s.to_ascii_lowercase().contains(&q))
                || r.agent
                    .as_deref()
                    .is_some_and(|s| s.to_ascii_lowercase().contains(&q))
                || r.status.as_str().contains(&q)
        })
        .collect();

    rows.sort_by(|a, b| {
        let ord = match sort_key {
            "name" => a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()),
            "class" => a.class_name.cmp(&b.class_name),
            "map" => a.map_confidence.cmp(&b.map_confidence),
            "status" => a.status.as_str().cmp(b.status.as_str()),
            "byte_match" => a.byte_match.cmp(&b.byte_match),
            "size" => a.size_bytes.cmp(&b.size_bytes),
            "diff" => {
                let da = a.diff_insns.or(a.diff_bytes).unwrap_or(0);
                let db = b.diff_insns.or(b.diff_bytes).unwrap_or(0);
                da.cmp(&db)
            }
            "cause" => a.diff_cause.cmp(&b.diff_cause),
            _ => a.rva.cmp(&b.rva),
        };
        if desc {
            ord.reverse()
        } else {
            ord
        }
        .then_with(|| a.rva.cmp(&b.rva))
    });

    let total = rows.len();
    let page_rows: Vec<MergedFunctionRow> = rows.into_iter().skip(offset).take(limit).collect();
    serde_json::to_vec(&json!({
        "total": total,
        "offset": offset,
        "limit": limit,
        "rows": page_rows,
    }))
    .unwrap_or_else(|_| b"{}".to_vec())
}

fn handle_api_function_detail(shared: &SharedServer, rva: u32) -> (&'static str, Vec<u8>) {
    let (row_opt, timeline, build_id_opt, pe_seed_detail) = {
        let g = shared.inner.read().unwrap_or_else(|e| e.into_inner());
        let row_opt = g.merged_rows().into_iter().find(|r| r.rva == rva);
        let timeline: Vec<ProgressEvent> = g
            .timelines
            .get(&rva)
            .map(|dq| dq.iter().rev().cloned().collect())
            .unwrap_or_default();
        let build_id_opt = g.build_id.clone();
        let pe_seed_detail = g.pe_seed.as_ref().map(|seed| {
            (
                seed.edges_by_callee.get(&rva).cloned().unwrap_or_default(),
                seed.edges_by_caller.get(&rva).cloned().unwrap_or_default(),
                seed.vtable_slots.get(&rva).cloned().unwrap_or_default(),
            )
        });
        (row_opt, timeline, build_id_opt, pe_seed_detail)
    };

    let Some(row) = row_opt else {
        return ("404 Not Found", br#"{"error":"function not found"}"#.to_vec());
    };

    let (mut callers, mut callees, mut vtable_slots) =
        pe_seed_detail.unwrap_or_else(|| (Vec::new(), Vec::new(), Vec::new()));

    if let Some(db_path) = &shared.cfg.db {
        if let Ok(db) = CacheDb::open_readonly(db_path) {
            if let Ok(Some(CacheFunctionDetail {
                callers: c,
                callees: e,
                vtable_slots: v,
                ..
            })) = db.function_detail(rva, 40)
            {
                callers = c;
                callees = e;
                vtable_slots = v;
            }
        }
    }

    let mut notes: Vec<NoteRecord> = Vec::new();
    let mut map_history_len = 0usize;
    if let (Some(map_path), Some(bid)) = (&shared.cfg.map, &build_id_opt) {
        if let Ok(db) = MapDb::open_readonly(map_path) {
            if let Ok(Some(detail)) = db.show_by_build_anchor(bid, rva) {
                notes = detail.notes;
                map_history_len = detail.history.len();
            }
        }
    }

    let payload = json!({
        "rva": row.rva,
        "rva_hex": row.rva_hex,
        "va_hex": row.va_hex,
        "name": row.name,
        "class_name": row.class_name,
        "size_bytes": row.size_bytes,
        "insn_count": row.insn_count,
        "map_confidence": row.map_confidence,
        "map_agent": row.map_agent,
        "map_history_count": map_history_len,
        "status": row.status,
        "byte_match": row.byte_match,
        "diff_bytes": row.diff_bytes,
        "diff_insns": row.diff_insns,
        "diff_cause": row.diff_cause,
        "agent": row.agent,
        "tool": row.tool,
        "compiler": row.compiler,
        "elapsed_ms": row.elapsed_ms,
        "timeline": timeline,
        "notes": notes,
        "callers": callers,
        "callees": callees,
        "vtable_slots": vtable_slots,
    });
    (
        "200 OK",
        serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec()),
    )
}

fn handle_sse(mut stream: TcpStream, shared: &SharedServer) -> io::Result<()> {
    if shared.active_sse.fetch_add(1, Ordering::Relaxed) >= MAX_CONCURRENT_SSE {
        shared.active_sse.fetch_sub(1, Ordering::Relaxed);
        return write_http_response(
            &mut stream,
            "503 Service Unavailable",
            "text/plain; charset=utf-8",
            b"too many SSE clients",
        );
    }
    struct SseGuard<'a>(&'a AtomicUsize);
    impl Drop for SseGuard<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::Relaxed);
        }
    }
    let _guard = SseGuard(&shared.active_sse);

    let header = "HTTP/1.1 200 OK\r\n\
                  Content-Type: text/event-stream; charset=utf-8\r\n\
                  Cache-Control: no-cache\r\n\
                  Connection: keep-alive\r\n\
                  X-Accel-Buffering: no\r\n\r\n";
    stream.write_all(header.as_bytes())?;
    stream.flush()?;

    let mut last_rev = {
        let g = shared.inner.read().unwrap_or_else(|e| e.into_inner());
        let msg = json!({
            "revision": g.revision,
            "recent_rvas": g.recent_rvas,
        });
        write!(stream, "event: update\ndata: {msg}\n\n")?;
        stream.flush()?;
        g.revision
    };

    let (lock, cv) = &shared.notifier;
    while !shared.shutdown.load(Ordering::Relaxed) {
        let guard = match lock.lock() {
            Ok(g) => g,
            Err(_) => break,
        };
        let (guard, timeout_res) = match cv.wait_timeout(guard, Duration::from_secs(15)) {
            Ok(pair) => pair,
            Err(_) => break,
        };
        let cur_rev = *guard;
        drop(guard);
        if shared.shutdown.load(Ordering::Relaxed) {
            break;
        }
        if cur_rev != last_rev {
            last_rev = cur_rev;
            let recent_rvas = shared
                .inner
                .read()
                .map(|g| g.recent_rvas.clone())
                .unwrap_or_default();
            let msg = json!({
                "revision": cur_rev,
                "recent_rvas": recent_rvas,
            });
            if write!(stream, "event: update\ndata: {msg}\n\n").is_err() || stream.flush().is_err() {
                break;
            }
        } else if timeout_res.timed_out()
            && (stream.write_all(b": keepalive\n\n").is_err() || stream.flush().is_err())
        {
            break;
        }
    }
    Ok(())
}

fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> io::Result<()> {
    let header = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

fn pct_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_query(raw: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        out.insert(pct_decode(k), pct_decode(v));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use db::{append_progress_event, MapConfidence, MapEntityKind, SetNameRequest};
    use std::io::Read as _;
    use std::sync::atomic::AtomicU64;

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "callscope_server_{}_{}_{}",
            std::process::id(),
            id,
            tag
        ));
        let _ = fs::create_dir_all(&dir);
        dir
    }

    fn http_get(addr: SocketAddr, path: &str) -> (String, String) {
        let mut s = TcpStream::connect(addr).expect("connect");
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        write!(s, "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .unwrap();
        s.flush().unwrap();
        let mut buf = String::new();
        s.read_to_string(&mut buf).unwrap();
        let (hdr, body) = buf.split_once("\r\n\r\n").unwrap();
        (hdr.to_string(), body.to_string())
    }

    #[test]
    fn live_server_streams_progress_map_updates_and_clean_safe_summary() {
        let dir = temp_dir("live");
        let map_path = dir.join("test.map.sqlite3");
        let prog_path = dir.join("progress.jsonl");
        let sha = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

        let mut map = MapDb::init(&map_path, Some("synthetic")).unwrap();
        map.register_build("b1", sha, 0x1_4000_0000, 1, 0x8000)
            .unwrap();

        let seed = PeViewSeed {
            binary_name: "synthetic_view.dll".to_string(),
            image_base: 0x1_4000_0000,
            pe_sha256: Some(sha.to_string()),
            functions: vec![
                CacheFunctionCatalogRow {
                    primary_rva: 0x1000,
                    name: Some("Widget::Draw".to_string()),
                    display_name: "Widget::Draw".to_string(),
                    size_bytes: 96,
                    insn_count: 24,
                    is_thunk: false,
                    has_cold_chunks: false,
                    callers_count: 0,
                    callees_count: 1,
                    provenance: "pdata".to_string(),
                    class_name: Some("Widget".to_string()),
                },
                CacheFunctionCatalogRow {
                    primary_rva: 0x1100,
                    name: None,
                    display_name: "sub_1100".to_string(),
                    size_bytes: 32,
                    insn_count: 8,
                    is_thunk: false,
                    has_cold_chunks: false,
                    callers_count: 1,
                    callees_count: 0,
                    provenance: "pdata".to_string(),
                    class_name: None,
                },
            ],
            edges_by_caller: HashMap::new(),
            edges_by_callee: HashMap::new(),
            vtable_slots: HashMap::new(),
        };

        let cfg = LiveViewConfig {
            map: Some(map_path.clone()),
            progress: Some(prog_path.clone()),
            port: 0,
            poll_ms: 40,
            ..Default::default()
        };
        let srv = start_server(cfg, Some(seed)).expect("start server");
        let addr = srv.addr();

        let (hdr, html) = http_get(addr, "/");
        assert!(hdr.starts_with("HTTP/1.1 200 OK"));
        assert!(html.contains("LOCAL-ONLY"));
        assert!(html.contains("synthetic_view.dll"));

        let (_, ov0_s) = http_get(addr, "/api/overview");
        let ov0: serde_json::Value = serde_json::from_str(&ov0_s).unwrap();
        assert_eq!(ov0["total_functions"].as_u64(), Some(2));
        assert_eq!(ov0["status_counts"]["byte_exact"].as_u64(), Some(0));

        let read_sse_event = |stream: &mut TcpStream, mut carry: String| -> (String, String) {
            let mut buf = [0u8; 1024];
            loop {
                if let Some(pos) = carry.find("event: update") {
                    if let Some(end) = carry[pos..].find("\n\n") {
                        let frame = carry[pos..pos + end + 2].to_string();
                        let rest = carry[pos + end + 2..].to_string();
                        return (frame, rest);
                    }
                }
                let n = stream.read(&mut buf).unwrap();
                assert!(n > 0, "SSE closed before event: update ({carry:?})");
                carry.push_str(&String::from_utf8_lossy(&buf[..n]));
            }
        };

        // Open SSE stream before appending an update.
        let mut sse = TcpStream::connect(addr).unwrap();
        sse.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        write!(
            sse,
            "GET /api/events HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: text/event-stream\r\n\r\n"
        )
        .unwrap();
        sse.flush().unwrap();
        let (init_frame, sse_carry) = read_sse_event(&mut sse, String::new());
        assert!(init_frame.contains("event: update"));

        // Append progress event and update WAL map.
        let mut ev = ProgressEvent::new(0x1000, FinishStatus::ByteExact);
        ev.diff_bytes = Some(0);
        ev.tool = Some("unit-test".to_string());
        append_progress_event(&prog_path, &ev).unwrap();
        map.set_name(&SetNameRequest {
            pe_sha256: sha.to_string(),
            build_label: Some("b1".to_string()),
            image_base: 0x1_4000_0000,
            timestamp: 1,
            size_of_image: 0x8000,
            rva: 0x1100,
            kind: MapEntityKind::Function,
            name: "Widget::Helper".to_string(),
            signature: None,
            confidence: MapConfidence::Confirmed,
            agent_id: "tester".to_string(),
            batch_id: "b1".to_string(),
            evidence_ref: "test".to_string(),
            force: false,
        })
        .unwrap();

        // Read SSE update notification.
        let (upd_frame, _sse_carry) = read_sse_event(&mut sse, sse_carry);
        assert!(upd_frame.contains("event: update"), "got: {upd_frame}");
        drop(sse);

        // Wait briefly if map WAL polled slightly after JSONL.
        let mut saw_map = false;
        for _ in 0..20 {
            let (_, fn_s) = http_get(addr, "/api/functions?filter=mapped");
            let fn_j: serde_json::Value = serde_json::from_str(&fn_s).unwrap();
            if fn_j["total"].as_u64() == Some(1) {
                saw_map = true;
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        assert!(saw_map, "expected live map update to appear");

        let (_, det_s) = http_get(addr, "/api/function/0x1000");
        let det: serde_json::Value = serde_json::from_str(&det_s).unwrap();
        assert_eq!(det["status"].as_str(), Some("byte_exact"));
        assert_eq!(det["byte_match"].as_bool(), Some(true));
        assert_eq!(det["timeline"].as_array().unwrap().len(), 1);

        let (ss_hdr, ss_body) = http_get(addr, "/api/safe-summary");
        assert!(ss_hdr.starts_with("HTTP/1.1 200 OK"));
        assert_eq!(check_clean_room_leaks(&ss_body), Vec::<String>::new());
        let ss: serde_json::Value = serde_json::from_str(&ss_body).unwrap();
        assert_eq!(ss["byte_exact"].as_u64(), Some(1));
        assert_eq!(ss["mapped_confirmed"].as_u64(), Some(1));

        srv.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }
}
