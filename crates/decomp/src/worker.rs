//! Persistent out-of-process NDJSON client for the native C++ `callscope-decomp` worker.

use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use pe64::MemoryLimitExceeded;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// NDJSON protocol version spoken between `callscope` and `callscope-decomp`.
pub const PROTOCOL_VERSION: &str = "callscope.decomp.v1";

/// Base synthetic address used to represent IAT imports as `nocode` external call targets
/// (placed outside canonical Win64 user-mode ASLR ImageBase ranges such as `0x7FF...`).
pub const SYNTHETIC_IMPORT_BASE_VA: u64 = 0xFFFF_FF00_0000_0000;

/// Errors returned by worker lookup, protocol exchange, and pool scheduling.
#[derive(Debug, Clone)]
pub enum DecompError {
    WorkerNotFound(String),
    PackedOrEncrypted { section: String, reason: String },
    FunctionNotFound(u32),
    MemoryLimit(MemoryLimitExceeded),
    Message(String),
}

impl std::fmt::Display for DecompError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WorkerNotFound(msg) => f.write_str(msg),
            Self::PackedOrEncrypted { section, reason } => write!(
                f,
                "refusing to decompile target in `{section}` ({reason}); unpack the binary or pass `--force-packed` to override"
            ),
            Self::FunctionNotFound(rva) => {
                write!(f, "no discovered function found at or containing 0x{rva:x}")
            }
            Self::MemoryLimit(lim) => write!(f, "{lim}"),
            Self::Message(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for DecompError {}

/// Resolved path pair for the native `callscope-decomp` executable and its SLEIGH directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerBinary {
    pub bin_path: PathBuf,
    pub sleigh_dir: PathBuf,
}

fn worker_exe_name() -> &'static str {
    if cfg!(windows) {
        "callscope-decomp.exe"
    } else {
        "callscope-decomp"
    }
}

fn is_valid_sleigh_dir(dir: &Path) -> bool {
    dir.join("x86.ldefs").is_file() && dir.join("x86-64.sla").is_file()
}

/// Locate the native `callscope-decomp` executable and its compiled SLEIGH spec directory.
pub fn locate_worker(
    explicit_bin: Option<&Path>,
    explicit_sleigh: Option<&Path>,
) -> Result<WorkerBinary, DecompError> {
    let exe_name = worker_exe_name();
    let bin_path = if let Some(p) = explicit_bin {
        if !p.is_file() {
            return Err(DecompError::WorkerNotFound(format!(
                "decompiler worker not found at `{}`",
                p.display()
            )));
        }
        p.to_path_buf()
    } else if let Ok(env_bin) = std::env::var("CALLSCOPE_DECOMP_BIN") {
        let p = PathBuf::from(env_bin);
        if !p.is_file() {
            return Err(DecompError::WorkerNotFound(format!(
                "CALLSCOPE_DECOMP_BIN points to missing file `{}`",
                p.display()
            )));
        }
        p
    } else {
        let mut candidates = Vec::new();
        if let Ok(cur_exe) = std::env::current_exe() {
            if let Some(parent) = cur_exe.parent() {
                candidates.push(parent.join(exe_name));
                candidates.push(parent.join("worker-build").join(exe_name));
            }
            let mut dir_opt = cur_exe.parent();
            for _ in 0..8 {
                if let Some(d) = dir_opt {
                    candidates.push(d.join("worker-build").join(exe_name));
                    candidates.push(d.join("worker-build").join("Release").join(exe_name));
                    candidates.push(d.join("target").join("worker-build").join(exe_name));
                    candidates.push(
                        d.join("target")
                            .join("worker-build")
                            .join("Release")
                            .join(exe_name),
                    );
                    candidates.push(d.join("target").join("release").join(exe_name));
                    dir_opt = d.parent();
                } else {
                    break;
                }
            }
        }
        if let Ok(cwd) = std::env::current_dir() {
            candidates.push(cwd.join("target").join("worker-build").join(exe_name));
            candidates.push(
                cwd.join("target")
                    .join("worker-build")
                    .join("Release")
                    .join(exe_name),
            );
            candidates.push(cwd.join("target").join("release").join(exe_name));
        }
        candidates.into_iter().find(|p| p.is_file()).ok_or_else(|| {
            DecompError::WorkerNotFound(format!(
                "native decompiler worker `{exe_name}` not found; build it with `cmake -S worker -B target/worker-build -DCMAKE_BUILD_TYPE=Release && cmake --build target/worker-build` or pass `--worker <path>`"
            ))
        })?
    };

    let sleigh_dir = if let Some(s) = explicit_sleigh {
        if !is_valid_sleigh_dir(s) {
            return Err(DecompError::WorkerNotFound(format!(
                "SLEIGH directory `{}` is missing x86.ldefs or x86-64.sla",
                s.display()
            )));
        }
        s.to_path_buf()
    } else if let Ok(env_s) = std::env::var("CALLSCOPE_SLEIGH_DIR") {
        let s = PathBuf::from(env_s);
        if !is_valid_sleigh_dir(&s) {
            return Err(DecompError::WorkerNotFound(format!(
                "CALLSCOPE_SLEIGH_DIR `{}` is missing x86.ldefs or x86-64.sla",
                s.display()
            )));
        }
        s
    } else {
        let mut s_candidates = Vec::new();
        if let Some(parent) = bin_path.parent() {
            s_candidates.push(parent.join("sleigh"));
            s_candidates.push(parent.join("..").join("sleigh"));
        }
        s_candidates
            .into_iter()
            .find(|d| is_valid_sleigh_dir(d))
            .ok_or_else(|| {
                DecompError::WorkerNotFound(format!(
                    "SLEIGH specs (x86.ldefs + x86-64.sla) not found beside `{}`; pass `--sleigh-dir <dir>`",
                    bin_path.display()
                ))
            })?
    };

    Ok(WorkerBinary {
        bin_path,
        sleigh_dir,
    })
}

/// Bulk function entry sent once to a newly spawned worker.
#[derive(Debug, Clone, Serialize)]
pub struct SymbolFuncEntry {
    pub va: u64,
    pub name: String,
    pub noreturn: bool,
}

/// Bulk IAT import entry sent once to a newly spawned worker.
#[derive(Debug, Clone, Serialize)]
pub struct SymbolImportEntry {
    pub iat_va: u64,
    pub ref_va: u64,
    pub name: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub noreturn: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sites: Vec<ImportSite>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ImportSite {
    pub caller_va: u64,
    pub site_va: u64,
}

/// Bulk data/vtable symbol entry sent once to a newly spawned worker.
#[derive(Debug, Clone, Serialize)]
pub struct SymbolDataEntry {
    pub va: u64,
    pub name: String,
    pub size: u32,
    pub readonly: bool,
}

/// Bulk symbol registration table shared across pool workers.
#[derive(Debug, Clone, Default, Serialize)]
pub struct RegisterSymbolsPayload {
    pub funcs: Vec<SymbolFuncEntry>,
    pub imports: Vec<SymbolImportEntry>,
    pub data: Vec<SymbolDataEntry>,
}

/// Raw switch-table record returned by the worker for one `BRANCHIND`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawSwitchTable {
    pub site_rva: u32,
    pub targets: Vec<u32>,
}

/// Half-open RVA interval `[start_rva, end_rva)` covered by the decompiler's basic blocks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CRange {
    pub start_rva: u32,
    pub end_rva: u32,
}

/// Parsed response for a single `decompile` worker RPC.
#[derive(Debug, Clone, Default)]
pub struct DecompWorkerReply {
    pub ok: bool,
    pub pid: u64,
    pub rss_bytes: u64,
    pub elapsed_ms: u64,
    pub c_code: Option<String>,
    pub signature: Option<String>,
    pub param_count: Option<usize>,
    pub c_ranges: Vec<CRange>,
    pub discovered_callees: Vec<u32>,
    pub switch_tables: Vec<RawSwitchTable>,
    pub warnings: Vec<String>,
    pub error: Option<String>,
}

/// Failure modes for an individual worker RPC.
#[derive(Debug, Clone)]
pub enum WorkerCallError {
    TimedOut,
    Crashed(String),
}

/// Live handle to one persistent `callscope-decomp` child process.
pub struct DecompWorker {
    child: Child,
    stdin: Option<ChildStdin>,
    rx: Receiver<Result<String, String>>,
    _reader: Option<JoinHandle<()>>,
    stderr_tail: Arc<Mutex<VecDeque<u8>>>,
    next_id: u64,
    pub pid: u64,
    pub last_rss_bytes: u64,
    pub jobs_completed: usize,
    shut_down: bool,
}

impl DecompWorker {
    /// Spawn `wb`, send `init` for `pe_path`, and bulk-register `symbols`.
    pub fn spawn(
        wb: &WorkerBinary,
        pe_path: &Path,
        symbols: &RegisterSymbolsPayload,
        init_timeout_ms: u64,
    ) -> Result<Self, DecompError> {
        let mut child = Command::new(&wb.bin_path)
            .arg("--sleigh-dir")
            .arg(&wb.sleigh_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                DecompError::Message(format!(
                    "failed to spawn decompiler worker `{}`: {e}",
                    wb.bin_path.display()
                ))
            })?;

        let pid = u64::from(child.id());
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| DecompError::Message("failed to open worker stdin".to_string()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| DecompError::Message("failed to open worker stdout".to_string()))?;
        let stderr = child.stderr.take();

        let (tx, rx) = mpsc::channel();
        let reader = thread::spawn(move || {
            let mut br = BufReader::new(stdout);
            let mut line = String::new();
            loop {
                line.clear();
                match br.read_line(&mut line) {
                    Ok(0) => break,
                    Ok(_) => {
                        let trimmed = line.trim_end_matches(['\r', '\n']).to_string();
                        if tx.send(Ok(trimmed)).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(Err(e.to_string()));
                        break;
                    }
                }
            }
        });

        let stderr_tail = Arc::new(Mutex::new(VecDeque::with_capacity(4096)));
        if let Some(mut se) = stderr {
            let tail = Arc::clone(&stderr_tail);
            thread::spawn(move || {
                let mut buf = [0u8; 1024];
                loop {
                    match se.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if let Ok(mut guard) = tail.lock() {
                                for &b in &buf[..n] {
                                    if guard.len() >= 4096 {
                                        guard.pop_front();
                                    }
                                    guard.push_back(b);
                                }
                            }
                        }
                    }
                }
            });
        }

        let mut worker = Self {
            child,
            stdin: Some(stdin),
            rx,
            _reader: Some(reader),
            stderr_tail,
            next_id: 1,
            pid,
            last_rss_bytes: 0,
            jobs_completed: 0,
            shut_down: false,
        };

        let init_req = json!({
            "cmd": "init",
            "pe_path": pe_path.display().to_string(),
            "sleigh_dir": wb.sleigh_dir.display().to_string(),
        });
        let init_val = worker
            .call_raw(init_req, init_timeout_ms)
            .map_err(|e| DecompError::Message(format!("worker init failed: {}", worker.describe_err(e))))?;
        if !init_val.get("ok").and_then(Value::as_bool).unwrap_or(false) {
            let msg = init_val
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("unknown init error");
            return Err(DecompError::Message(format!("worker init rejected: {msg}")));
        }
        worker.update_meta(&init_val);

        if !symbols.funcs.is_empty() || !symbols.imports.is_empty() || !symbols.data.is_empty() {
            let sym_req = json!({
                "cmd": "register_symbols",
                "funcs": symbols.funcs,
                "imports": symbols.imports,
                "data": symbols.data,
            });
            let sym_val = worker.call_raw(sym_req, init_timeout_ms.max(30_000)).map_err(|e| {
                DecompError::Message(format!(
                    "worker register_symbols failed: {}",
                    worker.describe_err(e)
                ))
            })?;
            if sym_val.get("ok").and_then(Value::as_bool) != Some(true) {
                let msg = sym_val.get("error").and_then(Value::as_str).unwrap_or("unknown error");
                return Err(DecompError::Message(format!("worker register_symbols rejected: {msg}")));
            }
            worker.update_meta(&sym_val);
        }

        Ok(worker)
    }

    fn describe_err(&self, err: WorkerCallError) -> String {
        match err {
            WorkerCallError::TimedOut => "timed out".to_string(),
            WorkerCallError::Crashed(msg) => {
                let tail = self
                    .stderr_tail
                    .lock()
                    .ok()
                    .map(|q| {
                        let bytes: Vec<u8> = q.iter().copied().collect();
                        String::from_utf8_lossy(&bytes).trim().to_string()
                    })
                    .unwrap_or_default();
                if tail.is_empty() {
                    msg
                } else {
                    format!("{msg} (stderr: {tail})")
                }
            }
        }
    }

    fn update_meta(&mut self, val: &Value) {
        if let Some(pid) = val.get("pid").and_then(Value::as_u64) {
            if pid > 0 {
                self.pid = pid;
            }
        }
        if let Some(rss) = val.get("rss_bytes").and_then(Value::as_u64) {
            self.last_rss_bytes = rss;
        }
    }

    fn call_raw(&mut self, mut req: Value, timeout_ms: u64) -> Result<Value, WorkerCallError> {
        let id = self.next_id;
        self.next_id += 1;
        if let Some(obj) = req.as_object_mut() {
            obj.insert("id".to_string(), json!(id));
        }
        let mut line = serde_json::to_string(&req)
            .map_err(|e| WorkerCallError::Crashed(format!("serialize failed: {e}")))?;
        line.push('\n');

        let stdin = self
            .stdin
            .as_mut()
            .ok_or_else(|| WorkerCallError::Crashed("worker stdin closed".to_string()))?;
        stdin
            .write_all(line.as_bytes())
            .and_then(|()| stdin.flush())
            .map_err(|e| WorkerCallError::Crashed(format!("worker write failed: {e}")))?;

        let raw_line = match self.rx.recv_timeout(Duration::from_millis(timeout_ms)) {
            Ok(Ok(l)) => l,
            Ok(Err(e)) => return Err(WorkerCallError::Crashed(format!("worker read error: {e}"))),
            Err(RecvTimeoutError::Timeout) => return Err(WorkerCallError::TimedOut),
            Err(RecvTimeoutError::Disconnected) => {
                return Err(WorkerCallError::Crashed("worker exited unexpectedly".to_string()));
            }
        };

        serde_json::from_str::<Value>(&raw_line)
            .map_err(|e| WorkerCallError::Crashed(format!("invalid worker JSON reply: {e}")))
    }

    /// Decompile a single function by VA with optional lazy RTTI C declarations and prototype hint.
    ///
    /// Explicit signatures on registered functions, including callee declarations
    /// in `c_decls`, can persist across requests. Use a fresh worker when comparing
    /// independent signature hypotheses.
    pub fn decompile_one(
        &mut self,
        va: u64,
        name: &str,
        c_decls: &str,
        proto: Option<&str>,
        timeout_ms: u64,
    ) -> Result<DecompWorkerReply, WorkerCallError> {
        let req = json!({
            "cmd": "decompile",
            "va": va,
            "name": name,
            "c_decls": c_decls,
            "proto": proto.unwrap_or(""),
        });
        let val = self.call_raw(req, timeout_ms)?;
        self.update_meta(&val);
        self.jobs_completed += 1;

        let ok = val.get("ok").and_then(Value::as_bool).unwrap_or(false);
        let elapsed_ms = val.get("elapsed_ms").and_then(Value::as_u64).unwrap_or(0);
        let warnings = val
            .get("warnings")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default();

        if ok {
            // Older workers omit coverage. Never substitute the disassembler's chunks.
            let c_ranges = val
                .get("c_ranges")
                .and_then(|v| Vec::<CRange>::deserialize(v).ok())
                .filter(|ranges| ranges.iter().all(|r| r.start_rva < r.end_rva))
                .unwrap_or_default();
            let discovered_callees = val
                .get("discovered_callees")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_u64().and_then(|n| u32::try_from(n).ok()))
                        .collect()
                })
                .unwrap_or_default();
            let switch_tables = val
                .get("switch_tables")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|item| {
                            serde_json::from_value::<RawSwitchTable>(item.clone()).ok()
                        })
                        .collect()
                })
                .unwrap_or_default();
            Ok(DecompWorkerReply {
                ok: true,
                pid: self.pid,
                rss_bytes: self.last_rss_bytes,
                elapsed_ms,
                c_code: val.get("c_code").and_then(Value::as_str).map(ToOwned::to_owned),
                signature: val
                    .get("signature")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                param_count: val
                    .get("param_count")
                    .and_then(Value::as_u64)
                    .map(|n| n as usize),
                c_ranges,
                discovered_callees,
                switch_tables,
                warnings,
                error: None,
            })
        } else {
            Ok(DecompWorkerReply {
                ok: false,
                pid: self.pid,
                rss_bytes: self.last_rss_bytes,
                elapsed_ms,
                warnings,
                error: val
                    .get("error")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
                    .or_else(|| Some("worker returned error".to_string())),
                ..DecompWorkerReply::default()
            })
        }
    }

    /// Forcefully terminate and reap this worker process.
    pub fn kill(mut self) {
        self.shut_down = true;
        drop(self.stdin.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    /// Gracefully send `shutdown`, falling back to kill if unresponsive.
    pub fn shutdown(mut self) {
        if self.shut_down {
            return;
        }
        self.shut_down = true;
        let _ = self.call_raw(json!({ "cmd": "shutdown" }), 2_000);
        drop(self.stdin.take());
        match self.child.try_wait() {
            Ok(Some(_)) => {}
            _ => {
                let _ = self.child.kill();
                let _ = self.child.wait();
            }
        }
    }
}

impl Drop for DecompWorker {
    fn drop(&mut self) {
        if !self.shut_down {
            drop(self.stdin.take());
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}
