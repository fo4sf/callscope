//! Cross-platform system RAM, disk/storage space, live RSS detection, and
//! agent-controllable `--max-ram` / `--max-disk` resource budgets (zero external crates).
//!
//! - **Linux:** `/proc/meminfo`, cgroup v2/v1 limits, `/proc/self/status` (`VmRSS`/`VmHWM`),
//!   and `statvfs` for target filesystem free/total storage.
//! - **Windows:** `GlobalMemoryStatusEx`, `K32GetProcessMemoryInfo`, and `GetDiskFreeSpaceExW`
//!   directly from `kernel32.dll` (zero `VCRUNTIME140.dll` or third-party DLL dependencies).

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

/// 1 KiB in bytes.
pub const KIB: u64 = 1024;
/// 1 MiB in bytes.
pub const MIB: u64 = 1024 * 1024;
/// 1 GiB in bytes.
pub const GIB: u64 = 1024 * 1024 * 1024;

/// Minimum auto-computed RAM target (512 MiB) for small CI/container hosts.
const AUTO_MIN_FLOOR_BYTES: u64 = 512 * MIB;
/// Maximum OS headroom reserved when computing the `--max-ram auto` target.
const AUTO_OS_RESERVE_CAP_BYTES: u64 = 2 * GIB;

/// Snapshot of host/container RAM and live process memory usage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemMemoryInfo {
    /// Effective total physical RAM in bytes (capped by cgroup limit when containerized).
    pub total_bytes: u64,
    /// Currently available RAM in bytes (capped by remaining cgroup allowance when containerized).
    pub available_bytes: u64,
    /// Detected container/cgroup memory limit in bytes, if lower than host RAM.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cgroup_limit_bytes: Option<u64>,
    /// Current resident memory (RSS / Working Set) of this `callscope` process in bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_rss_bytes: Option<u64>,
    /// Peak resident memory (VmHWM / PeakWorkingSetSize) observed so far in bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_peak_rss_bytes: Option<u64>,
    /// Logical CPU hardware threads detected on this machine.
    pub cpu_threads: usize,
}

/// Snapshot of free and total disk/storage space for a target path's filesystem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageSpaceInfo {
    /// Existing directory queried for filesystem capacity.
    pub path: String,
    /// Total filesystem capacity in bytes.
    pub total_bytes: u64,
    /// Bytes available to the current non-privileged user.
    pub available_bytes: u64,
}

/// Lean execution mode for `callscope`.
///
/// Both modes use chunked `CallGraph` decoding and staged old-PE unloading during two-build
/// relocation so every machine benefits from lower peak RAM by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MemoryProfile {
    /// Default mode: parallel 4096-function chunked decode using all configured worker threads,
    /// compact 256-bit `reloc` digests, staged old-PE unloading, and streaming JSON export.
    Default,
    /// Tightest footprint (`--low-ram`, or auto on `< 4 GiB` RAM / explicit `< 1 GiB` cap):
    /// 1024-function sequential decode batches and default `min(cpu, 2)` worker threads unless
    /// overridden via `--threads`.
    LowRam,
}

impl MemoryProfile {
    /// Bounded `CallGraph` function decode batch size (always batched).
    pub const fn decode_batch_size(self) -> usize {
        match self {
            MemoryProfile::Default => 4096,
            MemoryProfile::LowRam => 1024,
        }
    }

    /// True if `CallGraph` function decoding should run sequentially per batch to avoid
    /// multi-thread decoder scratch spikes.
    pub const fn sequential_decode(self) -> bool {
        matches!(self, MemoryProfile::LowRam)
    }

    /// Canonical display name.
    pub const fn as_str(self) -> &'static str {
        match self {
            MemoryProfile::Default => "default",
            MemoryProfile::LowRam => "low-ram",
        }
    }
}

impl fmt::Display for MemoryProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Parsed value of `--max-ram` / `CALLSCOPE_MAX_RAM`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MemoryLimitSpec {
    /// Detect system RAM and scale gracefully without refusing work.
    #[default]
    Auto,
    /// Disable all RAM budget checks.
    Unlimited,
    /// Explicit cooperative RAM ceiling in bytes.
    Bytes(u64),
    /// Explicit cooperative RAM ceiling as a percentage (`1..=100`) of total system RAM.
    Percent(u8),
}

impl MemoryLimitSpec {
    /// True if the user or agent supplied a concrete ceiling (`Bytes` or `Percent`).
    pub const fn is_explicit_cap(self) -> bool {
        matches!(self, MemoryLimitSpec::Bytes(_) | MemoryLimitSpec::Percent(_))
    }

    /// Parse a human- or agent-supplied `--max-ram` specification.
    ///
    /// Accepted forms: `auto`, `unlimited`/`off`/`none`/`0`, `75%`, bare GiB (`8`, `16`),
    /// or suffixed sizes (`16G`, `4096M`, `1.5GB`, `512MiB`, `1024K`, `1B`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        if s.is_empty() {
            return Err("empty --max-ram value (expected e.g. `auto`, `16G`, `4096M`, `75%`, or `unlimited`)".to_string());
        }
        let lower = s.to_ascii_lowercase();
        if lower == "auto" {
            return Ok(MemoryLimitSpec::Auto);
        }
        if matches!(lower.as_str(), "unlimited" | "none" | "off" | "0") {
            return Ok(MemoryLimitSpec::Unlimited);
        }
        if let Some(pct_str) = lower.strip_suffix('%') {
            let pct = parse_percent(pct_str, "--max-ram", raw)?;
            return Ok(MemoryLimitSpec::Percent(pct));
        }
        let bytes = parse_byte_size(&lower, "--max-ram", raw)?;
        Ok(MemoryLimitSpec::Bytes(bytes))
    }
}

impl fmt::Display for MemoryLimitSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MemoryLimitSpec::Auto => write!(f, "auto"),
            MemoryLimitSpec::Unlimited => write!(f, "unlimited"),
            MemoryLimitSpec::Bytes(b) => write!(f, "{}", format_bytes(*b)),
            MemoryLimitSpec::Percent(p) => write!(f, "{p}%"),
        }
    }
}

/// Parsed value of `--max-disk` / `--max-storage` / `CALLSCOPE_MAX_DISK` / `CALLSCOPE_MAX_STORAGE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StorageLimitSpec {
    /// No artificial cap on output bytes written to disk.
    #[default]
    Unlimited,
    /// Exact cap on total output bytes written by this `callscope` invocation.
    Bytes(u64),
    /// Percentage (`1..=100`) of currently available free space on the output filesystem.
    Percent(u8),
}

impl StorageLimitSpec {
    /// True if a concrete storage cap is configured.
    pub const fn is_capped(self) -> bool {
        !matches!(self, StorageLimitSpec::Unlimited)
    }

    /// Parse a human- or agent-supplied `--max-disk` / `--max-storage` specification.
    ///
    /// Accepted forms: `unlimited`/`off`/`none`/`0`/`auto`, `50%` (of available free disk space),
    /// bare GiB (`2`, `10`), or suffixed sizes (`500M`, `2G`, `100MB`, `1024K`, `1B`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        if s.is_empty() {
            return Err("empty --max-disk value (expected e.g. `unlimited`, `500M`, `2G`, or `50%`)".to_string());
        }
        let lower = s.to_ascii_lowercase();
        if matches!(lower.as_str(), "unlimited" | "none" | "off" | "0" | "auto") {
            return Ok(StorageLimitSpec::Unlimited);
        }
        if let Some(pct_str) = lower.strip_suffix('%') {
            let pct = parse_percent(pct_str, "--max-disk", raw)?;
            return Ok(StorageLimitSpec::Percent(pct));
        }
        let bytes = parse_byte_size(&lower, "--max-disk", raw)?;
        Ok(StorageLimitSpec::Bytes(bytes))
    }
}

impl fmt::Display for StorageLimitSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StorageLimitSpec::Unlimited => write!(f, "unlimited"),
            StorageLimitSpec::Bytes(b) => write!(f, "{}", format_bytes(*b)),
            StorageLimitSpec::Percent(p) => write!(f, "{p}%"),
        }
    }
}

fn parse_percent(pct_str: &str, flag: &str, raw: &str) -> Result<u8, String> {
    let pct: u8 = pct_str
        .trim()
        .parse()
        .map_err(|_| format!("invalid {flag} percentage `{raw}` (expected 1%..100%)"))?;
    if pct == 0 || pct > 100 {
        return Err(format!(
            "invalid {flag} percentage `{raw}` (must be between 1% and 100%)"
        ));
    }
    Ok(pct)
}

fn parse_byte_size(lower: &str, flag: &str, raw: &str) -> Result<u64, String> {
    let split_idx = lower
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(lower.len());
    let num_part = lower[..split_idx].trim();
    let unit_part = lower[split_idx..].trim();
    if num_part.is_empty() {
        return Err(format!(
            "invalid {flag} value `{raw}` (expected e.g. `16G`, `512M`, `75%`, or `unlimited`)"
        ));
    }
    let val: f64 = num_part
        .parse()
        .map_err(|_| format!("invalid numeric value in {flag} `{raw}`"))?;
    if !val.is_finite() || val <= 0.0 {
        return Err(format!("{flag} value `{raw}` must be greater than 0"));
    }
    let mult: f64 = match unit_part {
        "" | "g" | "gb" | "gib" => GIB as f64,
        "m" | "mb" | "mib" => MIB as f64,
        "k" | "kb" | "kib" => KIB as f64,
        "b" | "byte" | "bytes" => 1.0,
        "t" | "tb" | "tib" => (GIB as f64) * 1024.0,
        other => {
            return Err(format!(
                "unknown unit `{other}` in {flag} `{raw}` (use B, K/KB/KiB, M/MB/MiB, G/GB/GiB, T/TB/TiB, or %)"
            ));
        }
    };
    let scaled = val * mult;
    if !scaled.is_finite() || scaled < 1.0 || scaled > (u64::MAX as f64) {
        return Err(format!("{flag} value `{raw}` is out of range"));
    }
    Ok(scaled.round() as u64)
}

/// Resource dimension whose user/agent-configured ceiling was hit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ResourceKind {
    Memory,
    /// The whole system is about to run out of RAM (`--max-ram auto`).
    SystemMemory,
    Storage,
}

/// Clean fail-closed error returned when an explicit `--max-ram` or `--max-disk` ceiling is exceeded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryLimitExceeded {
    pub kind: ResourceKind,
    pub stage: String,
    pub current_rss_bytes: u64,
    pub projected_bytes: u64,
    pub limit_bytes: u64,
    pub mode: String,
    pub system_total_bytes: Option<u64>,
    pub system_available_bytes: Option<u64>,
}

impl fmt::Display for MemoryLimitExceeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kind {
            ResourceKind::Memory => {
                let sys_note = match (self.system_total_bytes, self.system_available_bytes) {
                    (Some(tot), Some(avail)) => {
                        format!(" (system RAM: {} total, {} available)", format_bytes(tot), format_bytes(avail))
                    }
                    _ => String::new(),
                };
                write!(
                    f,
                    "memory limit exceeded at {stage}: process RSS {cur} exceeded --max-ram {lim} (mode: {mode}){sys}. \
                     Re-run with `--low-ram`, a higher `--max-ram` (e.g. `--max-ram auto` or `--max-ram unlimited`), or fewer `--threads`.",
                    stage = self.stage,
                    cur = format_bytes(self.current_rss_bytes),
                    lim = format_bytes(self.limit_bytes),
                    mode = self.mode,
                    sys = sys_note,
                )
            }
            ResourceKind::SystemMemory => write!(
                f,
                "stopped {stage} to keep the system responsive: only {avail} of {tot} RAM is still available (minimum {min}) and callscope is using {cur}. \
                 Close other programs and re-run, or set `--max-ram unlimited` to continue regardless.",
                stage = self.stage,
                avail = format_bytes(self.system_available_bytes.unwrap_or(0)),
                tot = format_bytes(self.system_total_bytes.unwrap_or(0)),
                min = format_bytes(self.limit_bytes),
                cur = format_bytes(self.current_rss_bytes),
            ),
            ResourceKind::Storage => {
                let disk_note = match (self.system_total_bytes, self.system_available_bytes) {
                    (Some(tot), Some(avail)) => {
                        format!(" (filesystem: {} free / {} total)", format_bytes(avail), format_bytes(tot))
                    }
                    _ => String::new(),
                };
                write!(
                    f,
                    "storage limit exceeded while writing {stage}: {proj} total output bytes would exceed --max-disk {lim} (mode: {mode}){disk}. \
                     Raise `--max-disk` / `--max-storage` (or set `--max-disk unlimited`) or omit large artifacts like `--bundle`.",
                    stage = self.stage,
                    proj = format_bytes(self.projected_bytes),
                    lim = format_bytes(self.limit_bytes),
                    mode = self.mode,
                    disk = disk_note,
                )
            }
        }
    }
}

impl std::error::Error for MemoryLimitExceeded {}

/// Error returned by checked output file writers (`MemoryGuard::write_file_checked` / `LimitedFileWriter`).
#[derive(Debug)]
pub enum ResourceWriteError {
    Limit(MemoryLimitExceeded),
    Io { path: PathBuf, source: io::Error },
}

impl fmt::Display for ResourceWriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ResourceWriteError::Limit(e) => write!(f, "{e}"),
            ResourceWriteError::Io { path, source } => {
                write!(f, "failed to write `{}`: {source}", path.display())
            }
        }
    }
}

impl std::error::Error for ResourceWriteError {}

/// Serializable summary of detected hardware memory, storage, active mode, and limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryBudgetSnapshot {
    pub mode: String,
    pub profile: MemoryProfile,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_limit_bytes: Option<u64>,
    pub effective_limit_human: String,
    pub storage_mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_storage_limit_bytes: Option<u64>,
    pub effective_storage_limit_human: String,
    pub disk_bytes_written: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system_total_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system_available_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cgroup_limit_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub storage_total_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub storage_available_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_rss_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_peak_rss_bytes: Option<u64>,
    pub cpu_threads: usize,
    pub effective_threads: usize,
}

/// Agent- and user-controllable resource budget for RAM (`--max-ram`), storage (`--max-disk` /
/// `--max-storage`), and worker threads (`--threads`).
///
/// - Under default `--max-ram auto`, `callscope` never refuses work: every run uses chunked
///   graph decoding and staged old-PE unloading automatically, stepping to [`MemoryProfile::LowRam`]
///   on `< 4 GiB` machines.
/// - When an explicit `--max-ram <size|%>` cap is supplied, cooperative RSS checks run both
///   between pipeline stages and after every decoded `CallGraph` batch, stopping cleanly with
///   exit code `3` and zero partial output files.
/// - When `--max-disk` / `--max-storage` is supplied, total output bytes written across all files
///   are strictly bounded with zero partial files left behind on abort.
#[derive(Debug, Clone)]
pub struct MemoryGuard {
    pub spec: MemoryLimitSpec,
    pub limit_bytes: Option<u64>,
    pub storage_spec: StorageLimitSpec,
    pub system: Option<SystemMemoryInfo>,
    pub requested_threads: Option<usize>,
    pub low_ram: bool,
    bytes_written: Arc<AtomicU64>,
}

impl MemoryGuard {
    /// Construct a guard with default unlimited storage and live hardware detection.
    pub fn from_spec(spec: MemoryLimitSpec, requested_threads: Option<usize>) -> Self {
        Self::from_options(spec, StorageLimitSpec::Unlimited, requested_threads, false)
    }

    /// Construct a guard with explicit RAM, storage, thread, and `--low-ram` options.
    pub fn from_options(
        spec: MemoryLimitSpec,
        storage_spec: StorageLimitSpec,
        requested_threads: Option<usize>,
        low_ram: bool,
    ) -> Self {
        let system = detect_system_memory();
        Self::from_options_with_system(spec, storage_spec, system, requested_threads, low_ram)
    }

    /// Deterministic constructor with injected [`SystemMemoryInfo`] (for unit tests).
    pub fn from_options_with_system(
        spec: MemoryLimitSpec,
        storage_spec: StorageLimitSpec,
        system: Option<SystemMemoryInfo>,
        requested_threads: Option<usize>,
        low_ram: bool,
    ) -> Self {
        let limit_bytes = match spec {
            MemoryLimitSpec::Unlimited => None,
            MemoryLimitSpec::Bytes(b) => Some(b),
            MemoryLimitSpec::Percent(pct) => system
                .as_ref()
                .map(|s| ((s.total_bytes as u128 * pct as u128) / 100) as u64)
                .map(|b| b.max(1)),
            MemoryLimitSpec::Auto => system.as_ref().map(compute_auto_budget_bytes),
        };
        Self {
            spec,
            limit_bytes,
            storage_spec,
            system,
            requested_threads,
            low_ram,
            bytes_written: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Select execution profile without speculative file-size heuristics:
    /// - `LowRam` only if `--low-ram` was requested, or `--max-ram auto` on host RAM `< 4 GiB`.
    /// - `Default` otherwise (already uses bounded 4096-fn decoding and staged dual-PE unloading).
    pub fn select_profile(&self) -> MemoryProfile {
        if self.low_ram {
            return MemoryProfile::LowRam;
        }
        if matches!(self.spec, MemoryLimitSpec::Auto)
            && self.system.as_ref().is_some_and(|s| s.total_bytes < 4 * GIB)
        {
            return MemoryProfile::LowRam;
        }
        MemoryProfile::Default
    }

    /// True if call-graph decoding should run sequentially instead of in parallel batches.
    /// Respects explicit `--threads N` (`N > 1`) even under `--low-ram`.
    pub fn decode_sequential(&self) -> bool {
        self.select_profile() == MemoryProfile::LowRam
            && self.requested_threads.is_none_or(|t| t <= 1)
    }

    /// True if live RSS checks should stop execution with [`MemoryLimitExceeded`].
    pub const fn enforces_live_cap(&self) -> bool {
        self.limit_bytes.is_some() && self.spec.is_explicit_cap()
    }

    /// Resolve worker thread count for the global Rayon pool.
    ///
    /// Explicit `--threads N` always wins; otherwise `LowRam` defaults to `min(cpu, 2)` and
    /// `Default` uses all logical CPU threads.
    pub fn effective_threads(&self) -> usize {
        let cpu = self
            .system
            .as_ref()
            .map(|s| s.cpu_threads)
            .unwrap_or_else(detected_cpu_threads)
            .max(1);
        if let Some(req) = self.requested_threads {
            return req.max(1);
        }
        match self.select_profile() {
            MemoryProfile::LowRam => cpu.min(2),
            MemoryProfile::Default => cpu,
        }
    }

    /// Resolve effective byte cap for output files targeting `path` (or `None` when unlimited).
    pub fn effective_storage_limit_bytes(
        &self,
        path: &Path,
    ) -> (Option<u64>, Option<StorageSpaceInfo>) {
        let info = detect_storage_space(path);
        let written = self.disk_bytes_written();
        let lim = match self.storage_spec {
            StorageLimitSpec::Unlimited => None,
            StorageLimitSpec::Bytes(b) => Some(b),
            StorageLimitSpec::Percent(pct) => info
                .as_ref()
                .map(|s| {
                    let baseline = s.available_bytes.saturating_add(written);
                    ((baseline as u128 * pct as u128) / 100) as u64
                })
                .map(|b| b.max(1)),
        };
        (lim, info)
    }

    /// Total output bytes written so far through this guard.
    pub fn disk_bytes_written(&self) -> u64 {
        self.bytes_written.load(Ordering::Relaxed)
    }

    /// Produce a serializable snapshot of RAM, disk space, active mode, and budgets.
    pub fn snapshot(&self) -> MemoryBudgetSnapshot {
        self.snapshot_for_path(Path::new("."))
    }

    /// Produce a snapshot probing storage capacity on `disk_probe_path`.
    pub fn snapshot_for_path(&self, disk_probe_path: &Path) -> MemoryBudgetSnapshot {
        let profile = self.select_profile();
        let (rss, peak) = current_process_memory_bytes();
        let cpu_threads = self
            .system
            .as_ref()
            .map(|s| s.cpu_threads)
            .unwrap_or_else(detected_cpu_threads);
        let (storage_lim, storage_info) = self.effective_storage_limit_bytes(disk_probe_path);
        MemoryBudgetSnapshot {
            mode: self.spec.to_string(),
            profile,
            effective_limit_bytes: self.limit_bytes,
            effective_limit_human: self
                .limit_bytes
                .map(format_bytes)
                .unwrap_or_else(|| "unlimited".to_string()),
            storage_mode: self.storage_spec.to_string(),
            effective_storage_limit_bytes: storage_lim,
            effective_storage_limit_human: storage_lim
                .map(format_bytes)
                .unwrap_or_else(|| "unlimited".to_string()),
            disk_bytes_written: self.disk_bytes_written(),
            system_total_bytes: self.system.as_ref().map(|s| s.total_bytes),
            system_available_bytes: self.system.as_ref().map(|s| s.available_bytes),
            cgroup_limit_bytes: self.system.as_ref().and_then(|s| s.cgroup_limit_bytes),
            storage_total_bytes: storage_info.as_ref().map(|s| s.total_bytes),
            storage_available_bytes: storage_info.as_ref().map(|s| s.available_bytes),
            process_rss_bytes: rss.or_else(|| self.system.as_ref().and_then(|s| s.process_rss_bytes)),
            process_peak_rss_bytes: peak
                .or_else(|| self.system.as_ref().and_then(|s| s.process_peak_rss_bytes)),
            cpu_threads,
            effective_threads: self.effective_threads(),
        }
    }

    /// Cooperative live RSS check at `stage`.
    ///
    /// Under default `--max-ram auto`, only stops when the whole system is about to run out of RAM
    /// and this process holds a relevant part of it.
    /// Under an explicit `--max-ram <size|%>`, returns `Err(MemoryLimitExceeded)` as soon as RSS
    /// exceeds the cap.
    pub fn check(&self, stage: &str) -> Result<Option<u64>, MemoryLimitExceeded> {
        if self.spec == MemoryLimitSpec::Auto {
            let (rss_opt, _) = current_process_memory_bytes();
            if let (Some(rss), Some(now)) = (rss_opt, detect_system_memory()) {
                if must_stop_for_system(now.total_bytes, now.available_bytes, rss) {
                    return Err(MemoryLimitExceeded {
                        kind: ResourceKind::SystemMemory,
                        stage: stage.to_string(),
                        current_rss_bytes: rss,
                        projected_bytes: rss,
                        limit_bytes: system_reserve_bytes(now.total_bytes),
                        mode: self.spec.to_string(),
                        system_total_bytes: Some(now.total_bytes),
                        system_available_bytes: Some(now.available_bytes),
                    });
                }
            }
        }
        if !self.enforces_live_cap() {
            return Ok(None);
        }
        let Some(limit) = self.limit_bytes else {
            return Ok(None);
        };
        let (rss_opt, _) = current_process_memory_bytes();
        if let Some(rss) = rss_opt {
            if rss > limit {
                return Err(MemoryLimitExceeded {
                    kind: ResourceKind::Memory,
                    stage: stage.to_string(),
                    current_rss_bytes: rss,
                    projected_bytes: rss,
                    limit_bytes: limit,
                    mode: self.spec.to_string(),
                    system_total_bytes: self.system.as_ref().map(|s| s.total_bytes),
                    system_available_bytes: self.system.as_ref().map(|s| s.available_bytes),
                });
            }
        }
        Ok(rss_opt)
    }

    /// Check whether writing `additional_bytes` to `path` stays within `--max-disk`.
    pub fn check_storage_write(
        &self,
        path: &Path,
        additional_bytes: u64,
    ) -> Result<(), MemoryLimitExceeded> {
        if !self.storage_spec.is_capped() {
            return Ok(());
        }
        let (Some(limit), storage_info) = self.effective_storage_limit_bytes(path) else {
            return Ok(());
        };
        let written = self.disk_bytes_written();
        let projected = written.saturating_add(additional_bytes);
        if projected > limit {
            return Err(MemoryLimitExceeded {
                kind: ResourceKind::Storage,
                stage: format!("`{}`", path.display()),
                current_rss_bytes: written,
                projected_bytes: projected,
                limit_bytes: limit,
                mode: self.storage_spec.to_string(),
                system_total_bytes: storage_info.as_ref().map(|s| s.total_bytes),
                system_available_bytes: storage_info.as_ref().map(|s| s.available_bytes),
            });
        }
        Ok(())
    }

    /// Write an entire buffer to `path`, enforcing `--max-disk` before creating or modifying the file.
    pub fn write_file_checked(&self, path: &Path, data: &[u8]) -> Result<(), ResourceWriteError> {
        let len = data.len() as u64;
        self.check_storage_write(path, len)
            .map_err(ResourceWriteError::Limit)?;
        let mut writer = self.create_limited_writer(path)?;
        if let Err(source) = writer.write_all(data) {
            return Err(match writer.take_limit_error() {
                Some(limit) => ResourceWriteError::Limit(limit),
                None => ResourceWriteError::Io {
                    path: path.to_path_buf(),
                    source,
                },
            });
        }
        writer.commit()
    }

    /// Create a streaming buffered file writer that enforces `--max-disk` on every write chunk
    /// and automatically deletes the partial file if aborted before [`LimitedFileWriter::commit`].
    ///
    /// An existing file at `path` is only replaced once `commit` succeeds: new content goes to a
    /// temporary sibling first, so hitting a limit or running out of disk space leaves the old
    /// file untouched. Existing Windows executables and DLLs are never overwritten.
    pub fn create_limited_writer(
        &self,
        path: &Path,
    ) -> Result<LimitedFileWriter<'_>, ResourceWriteError> {
        // Reject immediately if cumulative output is already over cap.
        self.check_storage_write(path, 0)
            .map_err(ResourceWriteError::Limit)?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|source| ResourceWriteError::Io {
                    path: parent.to_path_buf(),
                    source,
                })?;
            }
        }
        let (limit_bytes, storage_info) = self.effective_storage_limit_bytes(path);
        let (file, destination) =
            open_output(path).map_err(|source| ResourceWriteError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        Ok(LimitedFileWriter {
            guard: self,
            path: path.to_path_buf(),
            destination,
            writer: Some(BufWriter::with_capacity(64 * 1024, file)),
            limit_bytes,
            storage_info,
            limit_error: None,
            file_bytes: 0,
            committed: false,
            cleaned_up: false,
        })
    }
}

/// Where an in-progress output file lives until it is committed.
enum OutputDestination {
    /// Newly created file at the requested path; removed again if the write is aborted.
    New,
    /// Temporary sibling that replaces the existing regular file `target` on commit.
    Replace { temp: PathBuf, target: PathBuf },
    /// Existing device or pipe (`NUL`, `/dev/stdout`): written directly and never removed.
    Special,
}

/// Open `path` for output without truncating anything that already exists there.
fn open_output(path: &Path) -> io::Result<(File, OutputDestination)> {
    let existing = match fs::metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok((File::create(path)?, OutputDestination::New));
        }
        // Some devices reject metadata queries but can still be opened for writing.
        Err(_) => return Ok((File::create(path)?, OutputDestination::Special)),
    };
    if !existing.is_file() {
        return Ok((File::create(path)?, OutputDestination::Special));
    }

    // Follow symlinks so the real file is replaced instead of the link.
    let target = fs::canonicalize(path)?;
    if !has_report_extension(&target) && starts_with_mz(&target)? {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to overwrite an existing Windows executable or DLL; choose another output path",
        ));
    }
    // Fail now, as a plain overwrite would, if the existing file is read-only.
    if existing.permissions().readonly() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }

    let (file, temp) = create_temp_sibling(&target)?;
    if let Err(e) = fs::set_permissions(&temp, existing.permissions()) {
        drop(file);
        let _ = fs::remove_file(&temp);
        return Err(e);
    }
    Ok((file, OutputDestination::Replace { temp, target }))
}

/// Known text outputs are replaced without looking inside: on Windows, opening a large existing
/// report makes antivirus software scan all of it first, which can take many seconds.
fn has_report_extension(path: &Path) -> bool {
    path.extension().and_then(|e| e.to_str()).is_some_and(|ext| {
        ["json", "jsonl", "html", "htm", "md", "txt", "dot", "mmd", "csv", "log"]
            .iter()
            .any(|known| ext.eq_ignore_ascii_case(known))
    })
}

fn starts_with_mz(path: &Path) -> io::Result<bool> {
    let mut magic = Vec::with_capacity(2);
    File::open(path)?.take(2).read_to_end(&mut magic)?;
    Ok(magic == b"MZ")
}

fn create_temp_sibling(target: &Path) -> io::Result<(File, PathBuf)> {
    let pid = std::process::id();
    let mut attempt = 0u32;
    loop {
        let temp = target.with_file_name(format!(".callscope-{pid}-{attempt}.tmp"));
        match OpenOptions::new().write(true).create_new(true).open(&temp) {
            Ok(file) => return Ok((file, temp)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && attempt < 1000 => attempt += 1,
            Err(e) => return Err(e),
        }
    }
}

/// Streaming [`Write`] handle enforcing `--max-disk` / `--max-storage` with automatic cleanup
/// of partial files if the storage limit is exceeded or an error occurs before [`Self::commit`].
pub struct LimitedFileWriter<'a> {
    guard: &'a MemoryGuard,
    path: PathBuf,
    destination: OutputDestination,
    writer: Option<BufWriter<File>>,
    limit_bytes: Option<u64>,
    storage_info: Option<StorageSpaceInfo>,
    limit_error: Option<MemoryLimitExceeded>,
    file_bytes: u64,
    committed: bool,
    cleaned_up: bool,
}

impl<'a> LimitedFileWriter<'a> {
    /// Extract the structured [`MemoryLimitExceeded`] error if writing aborted due to `--max-disk`.
    pub fn take_limit_error(&mut self) -> Option<MemoryLimitExceeded> {
        self.limit_error.take()
    }

    /// Flush all buffered bytes and mark the output file complete so it is kept on disk.
    pub fn commit(mut self) -> Result<(), ResourceWriteError> {
        if let Some(err) = self.limit_error.take() {
            self.cleanup_partial();
            return Err(ResourceWriteError::Limit(err));
        }
        // `take` closes the file before the rename.
        let result = self
            .writer
            .take()
            .map_or(Ok(()), |mut w| w.flush())
            .and_then(|()| match &self.destination {
                OutputDestination::Replace { temp, target } => fs::rename(temp, target),
                OutputDestination::New | OutputDestination::Special => Ok(()),
            });
        if let Err(source) = result {
            self.cleanup_partial();
            return Err(ResourceWriteError::Io {
                path: self.path.clone(),
                source,
            });
        }
        self.committed = true;
        Ok(())
    }

    fn cleanup_partial(&mut self) {
        if self.cleaned_up {
            return;
        }
        self.cleaned_up = true;
        // Discard buffered bytes instead of flushing them into a file about to be removed.
        if let Some(w) = self.writer.take() {
            drop(w.into_parts());
        }
        match &self.destination {
            OutputDestination::New => {
                let _ = fs::remove_file(&self.path);
                if self.file_bytes > 0 {
                    let prev = self.file_bytes;
                    self.file_bytes = 0;
                    self.guard
                        .bytes_written
                        .try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                            Some(cur.saturating_sub(prev))
                        })
                        .ok();
                }
            }
            OutputDestination::Replace { temp, .. } => {
                let _ = fs::remove_file(temp);
                if self.file_bytes > 0 {
                    let prev = self.file_bytes;
                    self.file_bytes = 0;
                    self.guard
                        .bytes_written
                        .try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                            Some(cur.saturating_sub(prev))
                        })
                        .ok();
                }
            }
            OutputDestination::Special => {}
        }
    }
}

impl Write for LimitedFileWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(limit) = self.limit_bytes {
            let written = self.guard.disk_bytes_written();
            let projected = written.saturating_add(buf.len() as u64);
            if projected > limit {
                let err = MemoryLimitExceeded {
                    kind: ResourceKind::Storage,
                    stage: format!("`{}`", self.path.display()),
                    current_rss_bytes: written,
                    projected_bytes: projected,
                    limit_bytes: limit,
                    mode: self.guard.storage_spec.to_string(),
                    system_total_bytes: self.storage_info.as_ref().map(|s| s.total_bytes),
                    system_available_bytes: self.storage_info.as_ref().map(|s| s.available_bytes),
                };
                let msg = err.to_string();
                self.limit_error = Some(err);
                self.cleanup_partial();
                return Err(io::Error::other(msg));
            }
        }
        let Some(w) = self.writer.as_mut() else {
            return Err(io::Error::other("writer already closed"));
        };
        let n = w.write(buf)?;
        let added = n as u64;
        self.file_bytes = self.file_bytes.saturating_add(added);
        self.guard
            .bytes_written
            .fetch_add(added, Ordering::Relaxed);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(w) = self.writer.as_mut() {
            w.flush()
        } else {
            Ok(())
        }
    }
}

impl Drop for LimitedFileWriter<'_> {
    fn drop(&mut self) {
        if !self.committed {
            self.cleanup_partial();
        }
    }
}

/// RAM that `--max-ram auto` always leaves to the rest of the system: 1/32 of it, but at least
/// 256 MiB and at most 512 MiB.
fn system_reserve_bytes(total: u64) -> u64 {
    (total / 32).clamp(256 * MIB, 512 * MIB)
}

/// True if continuing risks an unresponsive system and stopping would noticeably help. A small
/// job never stops just because other programs already use most of the RAM.
fn must_stop_for_system(total: u64, available: u64, process_rss: u64) -> bool {
    let reserve = system_reserve_bytes(total);
    available < reserve && process_rss > reserve
}

/// Compute the automatic `--max-ram auto` target from detected host/container RAM:
/// `min(50% of total RAM, available RAM - min(2 GiB, 25% of total))`, with a `512 MiB` floor.
pub fn compute_auto_budget_bytes(info: &SystemMemoryInfo) -> u64 {
    let total = info.total_bytes;
    if total == 0 {
        return AUTO_MIN_FLOOR_BYTES;
    }
    let half_total = total / 2;
    let reserve = (total / 4).min(AUTO_OS_RESERVE_CAP_BYTES);
    let avail_budget = info.available_bytes.saturating_sub(reserve);
    let max_safe = total.saturating_sub(reserve).max(1);
    let floor = AUTO_MIN_FLOOR_BYTES.min(max_safe);
    half_total.min(avail_budget).max(floor)
}

/// Format a byte count into a readable binary-unit string (`B`, `KiB`, `MiB`, `GiB`).
pub fn format_bytes(bytes: u64) -> String {
    if bytes >= GIB {
        format!("{:.2} GiB", bytes as f64 / GIB as f64)
    } else if bytes >= MIB {
        format!("{:.1} MiB", bytes as f64 / MIB as f64)
    } else if bytes >= KIB {
        format!("{:.1} KiB", bytes as f64 / KIB as f64)
    } else {
        format!("{bytes} B")
    }
}

/// Return the number of logical CPU threads detected on this system (at least 1).
pub fn detected_cpu_threads() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
}

/// Detect host/container system RAM and current process RSS on Linux and Windows.
pub fn detect_system_memory() -> Option<SystemMemoryInfo> {
    let cpu_threads = detected_cpu_threads();
    let (rss, peak) = current_process_memory_bytes();

    #[cfg(target_os = "linux")]
    {
        let (host_total, host_avail) = read_linux_proc_meminfo()?;
        let (cgroup_lim, cgroup_cur) = read_linux_cgroup_memory();
        let (total_bytes, available_bytes, cgroup_limit_bytes) = match cgroup_lim {
            Some(lim) if lim > 0 && lim < host_total => {
                let cgroup_avail = cgroup_cur
                    .map(|cur| lim.saturating_sub(cur))
                    .unwrap_or(lim);
                (lim, host_avail.min(cgroup_avail), Some(lim))
            }
            _ => (host_total, host_avail, None),
        };
        Some(SystemMemoryInfo {
            total_bytes,
            available_bytes,
            cgroup_limit_bytes,
            process_rss_bytes: rss,
            process_peak_rss_bytes: peak,
            cpu_threads,
        })
    }

    #[cfg(windows)]
    {
        let (total_bytes, available_bytes) = read_windows_system_memory()?;
        Some(SystemMemoryInfo {
            total_bytes,
            available_bytes,
            cgroup_limit_bytes: None,
            process_rss_bytes: rss,
            process_peak_rss_bytes: peak,
            cpu_threads,
        })
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (cpu_threads, rss, peak);
        None
    }
}

/// Sample `(current_rss_bytes, peak_rss_bytes)` of the running process.
pub fn current_process_memory_bytes() -> (Option<u64>, Option<u64>) {
    #[cfg(target_os = "linux")]
    {
        read_linux_proc_self_rss()
    }

    #[cfg(windows)]
    {
        read_windows_process_memory()
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    {
        (None, None)
    }
}

/// Detect free and total disk space for the filesystem containing `path` (walking up to the
/// nearest existing ancestor directory, falling back to `.`).
pub fn detect_storage_space(path: &Path) -> Option<StorageSpaceInfo> {
    let mut probe = if path.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        path.to_path_buf()
    };
    while !probe.is_dir() {
        match probe.parent() {
            Some(p) if !p.as_os_str().is_empty() => probe = p.to_path_buf(),
            _ => {
                probe = PathBuf::from(".");
                break;
            }
        }
    }

    #[cfg(all(target_os = "linux", target_pointer_width = "64"))]
    {
        let (total_bytes, available_bytes) = read_linux_statvfs(&probe)?;
        Some(StorageSpaceInfo {
            path: probe.display().to_string(),
            total_bytes,
            available_bytes,
        })
    }

    #[cfg(windows)]
    {
        let (total_bytes, available_bytes) = read_windows_disk_space(&probe)?;
        Some(StorageSpaceInfo {
            path: probe.display().to_string(),
            total_bytes,
            available_bytes,
        })
    }

    #[cfg(not(any(all(target_os = "linux", target_pointer_width = "64"), windows)))]
    {
        let _ = probe;
        None
    }
}

#[cfg(target_os = "linux")]
fn read_linux_proc_meminfo() -> Option<(u64, u64)> {
    let text = fs::read_to_string("/proc/meminfo").ok()?;
    let mut total_kb: Option<u64> = None;
    let mut avail_kb: Option<u64> = None;
    let mut free_kb: Option<u64> = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kb = rest.split_whitespace().next().and_then(|v| v.parse().ok());
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kb = rest.split_whitespace().next().and_then(|v| v.parse().ok());
        } else if let Some(rest) = line.strip_prefix("MemFree:") {
            free_kb = rest.split_whitespace().next().and_then(|v| v.parse().ok());
        }
    }
    let total = total_kb?.saturating_mul(KIB);
    let avail = avail_kb.or(free_kb).unwrap_or(0).saturating_mul(KIB);
    Some((total, avail))
}

#[cfg(target_os = "linux")]
fn read_linux_cgroup_memory() -> (Option<u64>, Option<u64>) {
    // Walk cgroup v2 hierarchy from `/proc/self/cgroup` (`0::<slice>`) up to `/sys/fs/cgroup`.
    if let Ok(cg_text) = fs::read_to_string("/proc/self/cgroup") {
        if let Some(rel) = cg_text
            .lines()
            .find_map(|line| line.strip_prefix("0::"))
            .map(str::trim)
        {
            let root = Path::new("/sys/fs/cgroup");
            let mut cur = if rel.is_empty() || rel == "/" {
                root.to_path_buf()
            } else {
                root.join(rel.trim_start_matches('/'))
            };
            let mut best: Option<(u64, Option<u64>)> = None;
            loop {
                if let Ok(raw_max) = fs::read_to_string(cur.join("memory.max")) {
                    let t = raw_max.trim();
                    if t != "max" {
                        if let Ok(limit) = t.parse::<u64>() {
                            let current = fs::read_to_string(cur.join("memory.current"))
                                .ok()
                                .and_then(|s| s.trim().parse::<u64>().ok());
                            if best.is_none_or(|(b, _)| limit < b) {
                                best = Some((limit, current));
                            }
                        }
                    }
                }
                if cur == root {
                    break;
                }
                match cur.parent() {
                    Some(p) if p.starts_with(root) => cur = p.to_path_buf(),
                    _ => break,
                }
            }
            if let Some(found) = best {
                return (Some(found.0), found.1);
            }
        }
    }
    if let Ok(raw_max) = fs::read_to_string("/sys/fs/cgroup/memory.max") {
        let t = raw_max.trim();
        if t != "max" {
            if let Ok(limit) = t.parse::<u64>() {
                let current = fs::read_to_string("/sys/fs/cgroup/memory.current")
                    .ok()
                    .and_then(|s| s.trim().parse::<u64>().ok());
                return (Some(limit), current);
            }
        }
    }
    if let Ok(raw_lim) = fs::read_to_string("/sys/fs/cgroup/memory/memory.limit_in_bytes") {
        if let Ok(limit) = raw_lim.trim().parse::<u64>() {
            if limit < (1u64 << 60) {
                let current = fs::read_to_string("/sys/fs/cgroup/memory/memory.usage_in_bytes")
                    .ok()
                    .and_then(|s| s.trim().parse::<u64>().ok());
                return (Some(limit), current);
            }
        }
    }
    (None, None)
}

#[cfg(target_os = "linux")]
fn read_linux_proc_self_rss() -> (Option<u64>, Option<u64>) {
    let Ok(text) = fs::read_to_string("/proc/self/status") else {
        return (None, None);
    };
    let mut rss: Option<u64> = None;
    let mut hwm: Option<u64> = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            rss = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok())
                .map(|kb| kb.saturating_mul(KIB));
        } else if let Some(rest) = line.strip_prefix("VmHWM:") {
            hwm = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok())
                .map(|kb| kb.saturating_mul(KIB));
        }
    }
    (rss, hwm)
}

#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
#[repr(C)]
#[allow(dead_code)]
struct LinuxStatvfs64 {
    f_bsize: u64,
    f_frsize: u64,
    f_blocks: u64,
    f_bfree: u64,
    f_bavail: u64,
    _rest: [u64; 11],
}

#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
extern "C" {
    fn statvfs(path: *const core::ffi::c_char, buf: *mut LinuxStatvfs64) -> i32;
}

#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
fn read_linux_statvfs(path: &Path) -> Option<(u64, u64)> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let cpath = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut st = LinuxStatvfs64 {
        f_bsize: 0,
        f_frsize: 0,
        f_blocks: 0,
        f_bfree: 0,
        f_bavail: 0,
        _rest: [0; 11],
    };
    let rc = unsafe { statvfs(cpath.as_ptr(), &mut st) };
    if rc != 0 || st.f_blocks == 0 {
        return None;
    }
    let unit = if st.f_frsize > 0 {
        st.f_frsize
    } else {
        st.f_bsize
    };
    Some((
        st.f_blocks.saturating_mul(unit),
        st.f_bavail.saturating_mul(unit),
    ))
}

#[cfg(windows)]
#[repr(C)]
#[allow(dead_code)]
struct MemoryStatusEx {
    dw_length: u32,
    dw_memory_load: u32,
    ull_total_phys: u64,
    ull_avail_phys: u64,
    ull_total_page_file: u64,
    ull_avail_page_file: u64,
    ull_total_virtual: u64,
    ull_avail_virtual: u64,
    ull_avail_extended_virtual: u64,
}

#[cfg(windows)]
#[repr(C)]
#[allow(dead_code)]
struct ProcessMemoryCounters {
    cb: u32,
    page_fault_count: u32,
    peak_working_set_size: usize,
    working_set_size: usize,
    quota_peak_paged_pool_usage: usize,
    quota_paged_pool_usage: usize,
    quota_peak_non_paged_pool_usage: usize,
    quota_non_paged_pool_usage: usize,
    pagefile_usage: usize,
    peak_pagefile_usage: usize,
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
    fn GetCurrentProcess() -> *mut core::ffi::c_void;
    fn K32GetProcessMemoryInfo(
        process: *mut core::ffi::c_void,
        ppsmem_counters: *mut ProcessMemoryCounters,
        cb: u32,
    ) -> i32;
    fn GetDiskFreeSpaceExW(
        lp_directory_name: *const u16,
        lp_free_bytes_available_to_caller: *mut u64,
        lp_total_number_of_bytes: *mut u64,
        lp_total_number_of_free_bytes: *mut u64,
    ) -> i32;
}

#[cfg(windows)]
fn read_windows_system_memory() -> Option<(u64, u64)> {
    let mut st = MemoryStatusEx {
        dw_length: std::mem::size_of::<MemoryStatusEx>() as u32,
        dw_memory_load: 0,
        ull_total_phys: 0,
        ull_avail_phys: 0,
        ull_total_page_file: 0,
        ull_avail_page_file: 0,
        ull_total_virtual: 0,
        ull_avail_virtual: 0,
        ull_avail_extended_virtual: 0,
    };
    let ok = unsafe { GlobalMemoryStatusEx(&mut st) };
    if ok == 0 || st.ull_total_phys == 0 {
        None
    } else {
        Some((st.ull_total_phys, st.ull_avail_phys))
    }
}

#[cfg(windows)]
fn read_windows_process_memory() -> (Option<u64>, Option<u64>) {
    let mut pmc = ProcessMemoryCounters {
        cb: std::mem::size_of::<ProcessMemoryCounters>() as u32,
        page_fault_count: 0,
        peak_working_set_size: 0,
        working_set_size: 0,
        quota_peak_paged_pool_usage: 0,
        quota_paged_pool_usage: 0,
        quota_peak_non_paged_pool_usage: 0,
        quota_non_paged_pool_usage: 0,
        pagefile_usage: 0,
        peak_pagefile_usage: 0,
    };
    let ok = unsafe {
        K32GetProcessMemoryInfo(
            GetCurrentProcess(),
            &mut pmc,
            std::mem::size_of::<ProcessMemoryCounters>() as u32,
        )
    };
    if ok == 0 {
        (None, None)
    } else {
        (
            Some(pmc.working_set_size as u64),
            Some(pmc.peak_working_set_size as u64),
        )
    }
}

#[cfg(windows)]
fn read_windows_disk_space(path: &Path) -> Option<(u64, u64)> {
    use std::os::windows::ffi::OsStrExt;
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    // UNC share roots (`\\server\share`) require a trailing backslash for GetDiskFreeSpaceExW.
    if wide.starts_with(&[b'\\' as u16, b'\\' as u16])
        && !matches!(wide.last().copied(), Some(b) if b == b'\\' as u16 || b == b'/' as u16)
    {
        wide.push(b'\\' as u16);
    }
    wide.push(0);
    let mut avail: u64 = 0;
    let mut total: u64 = 0;
    let mut total_free: u64 = 0;
    let ok = unsafe {
        GetDiskFreeSpaceExW(wide.as_ptr(), &mut avail, &mut total, &mut total_free)
    };
    if ok == 0 || total == 0 {
        None
    } else {
        Some((total, avail))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ram_and_storage_specs_and_rejects_invalid() {
        assert_eq!(MemoryLimitSpec::parse("auto").unwrap(), MemoryLimitSpec::Auto);
        assert_eq!(
            MemoryLimitSpec::parse("unlimited").unwrap(),
            MemoryLimitSpec::Unlimited
        );
        assert_eq!(MemoryLimitSpec::parse("8").unwrap(), MemoryLimitSpec::Bytes(8 * GIB));
        assert_eq!(
            MemoryLimitSpec::parse("16G").unwrap(),
            MemoryLimitSpec::Bytes(16 * GIB)
        );
        assert_eq!(
            MemoryLimitSpec::parse("1.5GB").unwrap(),
            MemoryLimitSpec::Bytes(1536 * MIB)
        );
        assert_eq!(
            MemoryLimitSpec::parse("512m").unwrap(),
            MemoryLimitSpec::Bytes(512 * MIB)
        );
        assert_eq!(MemoryLimitSpec::parse("75%").unwrap(), MemoryLimitSpec::Percent(75));
        assert!(MemoryLimitSpec::parse("0%").is_err());
        assert!(MemoryLimitSpec::parse("101%").is_err());
        assert!(MemoryLimitSpec::parse("12X").is_err());

        assert_eq!(
            StorageLimitSpec::parse("unlimited").unwrap(),
            StorageLimitSpec::Unlimited
        );
        assert_eq!(
            StorageLimitSpec::parse("500M").unwrap(),
            StorageLimitSpec::Bytes(500 * MIB)
        );
        assert_eq!(
            StorageLimitSpec::parse("25%").unwrap(),
            StorageLimitSpec::Percent(25)
        );
        assert!(StorageLimitSpec::parse("0%").is_err());
        assert!(StorageLimitSpec::parse("bogus").is_err());
    }

    #[test]
    fn profiles_and_budgets_scale_cleanly_without_speculative_refusal() {
        let desktop_32g = SystemMemoryInfo {
            total_bytes: 32 * GIB,
            available_bytes: 28 * GIB,
            cgroup_limit_bytes: None,
            process_rss_bytes: None,
            process_peak_rss_bytes: None,
            cpu_threads: 32,
        };
        let g = MemoryGuard::from_options_with_system(
            MemoryLimitSpec::Auto,
            StorageLimitSpec::Unlimited,
            Some(desktop_32g.clone()),
            None,
            false,
        );
        assert_eq!(g.limit_bytes, Some(16 * GIB));
        assert_eq!(g.select_profile(), MemoryProfile::Default);
        assert_eq!(g.effective_threads(), 32);
        assert!(!g.enforces_live_cap());

        // Weak 2 GiB machine automatically selects LowRam without refusing work.
        let weak_2g = SystemMemoryInfo {
            total_bytes: 2 * GIB,
            available_bytes: GIB,
            cgroup_limit_bytes: None,
            process_rss_bytes: None,
            process_peak_rss_bytes: None,
            cpu_threads: 4,
        };
        let g_weak = MemoryGuard::from_options_with_system(
            MemoryLimitSpec::Auto,
            StorageLimitSpec::Unlimited,
            Some(weak_2g),
            None,
            false,
        );
        assert_eq!(g_weak.select_profile(), MemoryProfile::LowRam);
        assert_eq!(g_weak.effective_threads(), 2);
        assert!(!g_weak.enforces_live_cap());

        // A small explicit cap alone does not slow the run down.
        let g_capped = MemoryGuard::from_options_with_system(
            MemoryLimitSpec::Bytes(512 * MIB),
            StorageLimitSpec::Unlimited,
            Some(desktop_32g.clone()),
            None,
            false,
        );
        assert_eq!(g_capped.select_profile(), MemoryProfile::Default);
        assert_eq!(g_capped.effective_threads(), 32);
        assert!(g_capped.enforces_live_cap());

        // Explicit --threads always overrides profile default.
        let g_override = MemoryGuard::from_options_with_system(
            MemoryLimitSpec::Bytes(512 * MIB),
            StorageLimitSpec::Bytes(100 * MIB),
            Some(desktop_32g),
            Some(6),
            true,
        );
        assert_eq!(g_override.select_profile(), MemoryProfile::LowRam);
        assert_eq!(g_override.effective_threads(), 6);
        assert!(g_override.enforces_live_cap());
    }

    #[test]
    fn auto_mode_stops_only_when_the_system_runs_out_of_ram_because_of_us() {
        // Plenty left, or exactly the reserve.
        assert!(!must_stop_for_system(16 * GIB, 2 * GIB, 8 * GIB));
        assert!(!must_stop_for_system(16 * GIB, 512 * MIB, 8 * GIB));
        // Nearly out of RAM and we are a large part of it.
        assert!(must_stop_for_system(16 * GIB, 500 * MIB, 8 * GIB));
        assert!(must_stop_for_system(4 * GIB, 200 * MIB, GIB));
        // Nearly out of RAM, but stopping a small job would not help.
        assert!(!must_stop_for_system(16 * GIB, 100 * MIB, 200 * MIB));
    }

    #[test]
    fn live_detection_ram_and_storage_enforcement_work() {
        let mem = detect_system_memory().expect("RAM detection should succeed on Linux/Windows");
        assert!(mem.total_bytes > 0);
        assert!(mem.cpu_threads >= 1);

        let disk = detect_storage_space(Path::new(".")).expect("storage detection should succeed");
        assert!(disk.total_bytes > 0);

        let tiny_ram = MemoryGuard::from_options(
            MemoryLimitSpec::Bytes(1),
            StorageLimitSpec::Unlimited,
            None,
            false,
        );
        let err = tiny_ram.check("unit test").unwrap_err();
        assert_eq!(err.kind, ResourceKind::Memory);

        // Storage limit enforcement: reject upfront & clean up partial streaming writes.
        let dir = std::env::temp_dir().join(format!(
            "callscope_storage_guard_{}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);
        let capped = MemoryGuard::from_options(
            MemoryLimitSpec::Auto,
            StorageLimitSpec::Bytes(64),
            None,
            false,
        );
        let ok_file = dir.join("small.txt");
        capped.write_file_checked(&ok_file, &[b'a'; 32]).unwrap();
        assert_eq!(capped.disk_bytes_written(), 32);

        // Next 40 bytes would exceed 64B cumulative cap -> refused before writing.
        let blocked_file = dir.join("blocked.txt");
        let err = capped
            .write_file_checked(&blocked_file, &[b'b'; 40])
            .unwrap_err();
        assert!(matches!(
            err,
            ResourceWriteError::Limit(MemoryLimitExceeded {
                kind: ResourceKind::Storage,
                ..
            })
        ));
        assert!(!blocked_file.exists());

        // Streaming writer exceeding remaining 32B deletes its partial file cleanly.
        let stream_file = dir.join("stream_overflow.txt");
        {
            let mut w = capped.create_limited_writer(&stream_file).unwrap();
            assert!(w.write_all(&[b'c'; 64]).is_err());
            let lim = w.take_limit_error().expect("expected storage limit error");
            assert_eq!(lim.kind, ResourceKind::Storage);
        }
        assert!(
            !stream_file.exists(),
            "aborted streaming writer must remove partial file"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn existing_output_survives_aborted_write_and_executables_are_never_overwritten() {
        let dir = std::env::temp_dir().join(format!(
            "callscope_safe_output_{}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let entries = || fs::read_dir(&dir).unwrap().count();
        let guard = |cap| {
            MemoryGuard::from_options(MemoryLimitSpec::Auto, cap, None, false)
        };

        // Exceeding the cap keeps the previous file and leaves no temporary file behind.
        let report = dir.join("report.json");
        fs::write(&report, b"previous report").unwrap();
        let capped = guard(StorageLimitSpec::Bytes(64));
        {
            let mut w = capped.create_limited_writer(&report).unwrap();
            w.write_all(&[b'x'; 40]).unwrap();
            assert!(w.write_all(&[b'x'; 40]).is_err());
        }
        assert_eq!(fs::read(&report).unwrap(), b"previous report");
        assert_eq!(entries(), 1);

        // Dropping a writer without committing keeps it too.
        let unlimited = guard(StorageLimitSpec::Unlimited);
        {
            let mut w = unlimited.create_limited_writer(&report).unwrap();
            w.write_all(b"unfinished").unwrap();
        }
        assert_eq!(fs::read(&report).unwrap(), b"previous report");
        assert_eq!(entries(), 1);

        // A committed write replaces it.
        unlimited.write_file_checked(&report, b"new").unwrap();
        assert_eq!(fs::read(&report).unwrap(), b"new");
        assert_eq!(entries(), 1);

        // Executable inputs must not be replaced by a report.
        let exe = dir.join("game.exe");
        fs::write(&exe, b"MZ fake image").unwrap();
        let err = unlimited.write_file_checked(&exe, b"report").unwrap_err();
        assert!(err.to_string().contains("refusing to overwrite"));
        assert!(unlimited.create_limited_writer(&exe).is_err());
        assert_eq!(fs::read(&exe).unwrap(), b"MZ fake image");
        assert_eq!(entries(), 2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn max_ram_900m_stays_default_low_ram_threads_parallel_and_storage_on_file() {
        let g_900 = MemoryGuard::from_options(
            MemoryLimitSpec::Bytes(900 * 1024 * 1024),
            StorageLimitSpec::Unlimited,
            None,
            false,
        );
        assert_eq!(g_900.select_profile(), MemoryProfile::Default);

        let g_lr_seq = MemoryGuard::from_options(
            MemoryLimitSpec::Auto,
            StorageLimitSpec::Unlimited,
            None,
            true,
        );
        assert!(g_lr_seq.decode_sequential());
        let g_lr_one = MemoryGuard::from_options(
            MemoryLimitSpec::Auto,
            StorageLimitSpec::Unlimited,
            Some(1),
            true,
        );
        assert!(g_lr_one.decode_sequential());
        let g_lr_par = MemoryGuard::from_options(
            MemoryLimitSpec::Auto,
            StorageLimitSpec::Unlimited,
            Some(4),
            true,
        );
        assert_eq!(g_lr_par.select_profile(), MemoryProfile::LowRam);
        assert!(!g_lr_par.decode_sequential());

        let dir = std::env::temp_dir().join(format!(
            "callscope_storage_file_{}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("existing.json");
        fs::write(&file, b"{}").unwrap();
        let info = detect_storage_space(&file).expect("storage space info for existing file");
        assert!(info.total_bytes > 0);
        let _ = fs::remove_dir_all(&dir);
    }
}
