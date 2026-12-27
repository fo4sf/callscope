//! Cross-platform system RAM detection, adaptive auto-budgeting, and fail-closed
//! `--max-ram` memory guard for `callscope` (zero external dependencies).
//!
//! - **Linux:** reads `/proc/meminfo` (`MemTotal`, `MemAvailable`), cgroup v2/v1 limits
//!   (`/sys/fs/cgroup/memory.max`, `/sys/fs/cgroup/memory/memory.limit_in_bytes`), and
//!   `/proc/self/status` (`VmRSS`, `VmHWM`).
//! - **Windows:** calls `GlobalMemoryStatusEx` and `K32GetProcessMemoryInfo` directly from
//!   `kernel32.dll` (zero `VCRUNTIME` or third-party DLL dependencies).

use std::fmt;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// 1 KiB in bytes.
pub const KIB: u64 = 1024;
/// 1 MiB in bytes.
pub const MIB: u64 = 1024 * 1024;
/// 1 GiB in bytes.
pub const GIB: u64 = 1024 * 1024 * 1024;

/// Minimum auto-computed RAM floor (512 MiB) so tiny test/CI containers can analyze small files.
const AUTO_MIN_FLOOR_BYTES: u64 = 512 * MIB;
/// Headroom reserved for the OS and other running applications under `--max-ram auto`.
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

/// Adaptive execution profile trading peak memory vs. speed while producing
/// bit-for-bit identical analysis output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MemoryProfile {
    /// Full speed: full thread pool, parallel graph decode, parallel feature extraction.
    Fast,
    /// Medium footprint: chunked graph decode (4096-function batches), capped worker threads,
    /// staged dual-PE relocation (drops old PE/graph before loading new PE), streaming JSON export.
    Balanced,
    /// Minimum footprint for large `.exe`s on low-RAM machines: small chunked graph decode
    /// (1024-function batches), sequential decode/ICF/feature passes to avoid per-thread scratch
    /// spikes, staged dual-PE drop, and streaming disk export.
    LowRam,
}

impl MemoryProfile {
    /// Recommended function batch size for chunked graph decoding (`None` = whole-binary parallel).
    pub fn decode_batch_size(self) -> Option<usize> {
        match self {
            MemoryProfile::Fast => None,
            MemoryProfile::Balanced => Some(4096),
            MemoryProfile::LowRam => Some(1024),
        }
    }

    /// True if decode/ICF/reloc passes should run sequentially to avoid multi-thread scratch spikes.
    pub fn sequential_passes(self) -> bool {
        matches!(self, MemoryProfile::LowRam)
    }

    /// True if dual-PE operations (`reloc`, `update-check`) should drop the old PE and call graph
    /// completely before loading the new PE from disk.
    pub fn staged_dual_pe(self) -> bool {
        !matches!(self, MemoryProfile::Fast)
    }
}

impl fmt::Display for MemoryProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MemoryProfile::Fast => write!(f, "fast"),
            MemoryProfile::Balanced => write!(f, "balanced"),
            MemoryProfile::LowRam => write!(f, "low-ram"),
        }
    }
}

/// User- or agent-specified memory budget parsed from `--max-ram` / `CALLSCOPE_MAX_RAM`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MemoryLimitSpec {
    /// Scan host/container RAM and pick a safe automatic target (scales down to low-RAM mode
    /// automatically on weak systems without refusing work).
    #[default]
    Auto,
    /// Explicit byte ceiling (e.g. `8`, `8G`, `4096M`, `1.5GiB`).
    Bytes(u64),
    /// Percentage of detected total system RAM (`1..=100`, e.g. `50%`, `75%`).
    Percent(u8),
    /// Disable the memory guard (`unlimited`, `off`, `none`, `0`).
    Unlimited,
}

impl MemoryLimitSpec {
    /// True if the user/agent set an explicit numeric or percentage cap (`Bytes` or `Percent`).
    pub fn is_explicit_cap(self) -> bool {
        matches!(self, Self::Bytes(_) | Self::Percent(_))
    }

    /// Parse a `--max-ram` / `CALLSCOPE_MAX_RAM` value.
    ///
    /// Accepted forms (case-insensitive):
    /// - `auto` — scan system RAM and compute a safe automatic target
    /// - `unlimited`, `off`, `none`, `0` — disable the memory guard
    /// - `<1..=100>%` — percentage of detected total system RAM (e.g. `50%`, `75%`)
    /// - `<number>` — bare number treated as GiB (e.g. `8` = `8 GiB`, `1.5` = `1.5 GiB`)
    /// - `<number><unit>` — `B`, `K`/`KB`/`KiB`, `M`/`MB`/`MiB`, `G`/`GB`/`GiB`, `T`/`TB`/`TiB`
    pub fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        if s.is_empty() {
            return Err("empty value for `--max-ram` (expected e.g. `auto`, `8G`, `4096M`, `50%`, or `unlimited`)".to_string());
        }
        let low = s.to_ascii_lowercase();
        match low.as_str() {
            "auto" => return Ok(Self::Auto),
            "unlimited" | "off" | "none" | "0" => return Ok(Self::Unlimited),
            _ => {}
        }

        if let Some(pct_str) = low.strip_suffix('%') {
            let pct: u8 = pct_str.trim().parse().map_err(|_| {
                format!("invalid percentage `{raw}` for `--max-ram` (expected 1%..100%)")
            })?;
            if pct == 0 || pct > 100 {
                return Err(format!(
                    "percentage `{raw}` for `--max-ram` must be between 1% and 100%"
                ));
            }
            return Ok(Self::Percent(pct));
        }

        // Split numeric prefix from optional unit suffix.
        let split_idx = low
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(low.len());
        let num_str = low[..split_idx].trim();
        let unit_str = low[split_idx..].trim();
        if num_str.is_empty() {
            return Err(format!(
                "invalid `--max-ram` value `{raw}` (expected `auto`, `unlimited`, `50%`, `8`, `8G`, `4096M`, etc.)"
            ));
        }
        let val: f64 = num_str.parse().map_err(|_| {
            format!("invalid numeric size `{raw}` for `--max-ram`")
        })?;
        if !val.is_finite() || val < 0.0 {
            return Err(format!("invalid negative or non-finite `--max-ram` value `{raw}`"));
        }
        if val == 0.0 {
            return Ok(Self::Unlimited);
        }

        let multiplier: f64 = match unit_str {
            // Bare number defaults to GiB (e.g. `--max-ram 8` -> 8 GiB).
            "" | "g" | "gb" | "gib" => GIB as f64,
            "m" | "mb" | "mib" => MIB as f64,
            "k" | "kb" | "kib" => KIB as f64,
            "t" | "tb" | "tib" => (GIB as f64) * 1024.0,
            "b" => 1.0,
            other => {
                return Err(format!(
                    "unknown memory unit `{other}` in `--max-ram {raw}` (supported: B, K/KB/KiB, M/MB/MiB, G/GB/GiB, T/TB/TiB, %)"
                ));
            }
        };

        let bytes_f = (val * multiplier).round();
        if !bytes_f.is_finite() || bytes_f < 1.0 || bytes_f > (u64::MAX as f64) {
            return Err(format!("`--max-ram {raw}` overflows valid byte range"));
        }
        Ok(Self::Bytes(bytes_f as u64))
    }
}

impl fmt::Display for MemoryLimitSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MemoryLimitSpec::Auto => write!(f, "auto"),
            MemoryLimitSpec::Bytes(b) => write!(f, "{}", format_bytes(*b)),
            MemoryLimitSpec::Percent(p) => write!(f, "{p}%"),
            MemoryLimitSpec::Unlimited => write!(f, "unlimited"),
        }
    }
}

/// Structured, plain-English error returned when a strict or explicit `--max-ram` cap is exceeded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryLimitExceeded {
    pub stage: String,
    pub current_rss_bytes: u64,
    pub estimated_additional_bytes: u64,
    pub projected_bytes: u64,
    pub limit_bytes: u64,
    pub mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system_total_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system_available_bytes: Option<u64>,
}

impl fmt::Display for MemoryLimitExceeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sys_note = match (self.system_total_bytes, self.system_available_bytes) {
            (Some(tot), Some(avail)) => format!(
                " (system RAM: {} total, {} available)",
                format_bytes(tot),
                format_bytes(avail)
            ),
            _ => String::new(),
        };
        if self.estimated_additional_bytes > 0 {
            write!(
                f,
                "memory limit exceeded {stage}: projected working set {proj} (current RSS {cur} + estimated {est}) exceeds --max-ram {mode} limit of {lim}{sys}. \
                 Re-run with `--low-ram` (slower, lower peak memory), a higher `--max-ram` (e.g. `16G`, `75%`, or `unlimited`), or lower `--threads`.",
                stage = self.stage,
                proj = format_bytes(self.projected_bytes),
                cur = format_bytes(self.current_rss_bytes),
                est = format_bytes(self.estimated_additional_bytes),
                mode = self.mode,
                lim = format_bytes(self.limit_bytes),
                sys = sys_note,
            )
        } else {
            write!(
                f,
                "memory limit exceeded {stage}: current process RSS {cur} exceeds --max-ram {mode} limit of {lim}{sys}. \
                 Re-run with `--low-ram` (slower, lower peak memory), a higher `--max-ram` (e.g. `16G`, `75%`, or `unlimited`), or lower `--threads`.",
                stage = self.stage,
                cur = format_bytes(self.current_rss_bytes),
                mode = self.mode,
                lim = format_bytes(self.limit_bytes),
                sys = sys_note,
            )
        }
    }
}

impl std::error::Error for MemoryLimitExceeded {}

/// Serializable summary of detected hardware memory, active execution profile, and limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryBudgetSnapshot {
    pub mode: String,
    pub profile: MemoryProfile,
    pub strict: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_limit_bytes: Option<u64>,
    pub effective_limit_human: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system_total_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system_available_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cgroup_limit_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_rss_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_peak_rss_bytes: Option<u64>,
    pub cpu_threads: usize,
    pub effective_threads: usize,
}

/// Active memory budget & adaptive scaling controller checked at pipeline boundaries.
///
/// By default (`--max-ram auto`, `strict = false`), weaker / low-RAM machines are **never**
/// refused work: [`MemoryGuard::select_profile`] steps down to [`MemoryProfile::Balanced`] or
/// [`MemoryProfile::LowRam`] so large `.exe` files finish cleanly (just taking longer).
///
/// Hard enforcement (`Err(MemoryLimitExceeded)`, CLI exit code `3`) activates when:
/// - the user/agent explicitly sets a numeric or percentage `--max-ram` cap and live RSS exceeds it, OR
/// - `--strict-max-ram` (`strict = true`) is passed (enforcing both pre-flight estimates and live RSS).
#[derive(Debug, Clone)]
pub struct MemoryGuard {
    pub spec: MemoryLimitSpec,
    pub limit_bytes: Option<u64>,
    pub system: Option<SystemMemoryInfo>,
    pub requested_threads: Option<usize>,
    pub low_ram: bool,
    pub strict: bool,
}

impl MemoryGuard {
    /// Construct a guard by scanning live host/container memory and applying `spec`.
    pub fn from_spec(spec: MemoryLimitSpec, requested_threads: Option<usize>) -> Self {
        Self::from_options(spec, requested_threads, false, false)
    }

    /// Construct a guard with full CLI/env options (`--max-ram`, `--threads`, `--low-ram`, `--strict-max-ram`).
    pub fn from_options(
        spec: MemoryLimitSpec,
        requested_threads: Option<usize>,
        low_ram: bool,
        strict: bool,
    ) -> Self {
        let system = detect_system_memory();
        Self::from_options_with_system(spec, system, requested_threads, low_ram, strict)
    }

    /// Construct a guard from an explicit [`SystemMemoryInfo`] (deterministic tests).
    pub fn from_spec_with_system(
        spec: MemoryLimitSpec,
        system: Option<SystemMemoryInfo>,
        requested_threads: Option<usize>,
    ) -> Self {
        Self::from_options_with_system(spec, system, requested_threads, false, false)
    }

    /// Construct a guard with full options and an explicit [`SystemMemoryInfo`].
    pub fn from_options_with_system(
        spec: MemoryLimitSpec,
        system: Option<SystemMemoryInfo>,
        requested_threads: Option<usize>,
        low_ram: bool,
        strict: bool,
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
            system,
            requested_threads,
            low_ram,
            strict,
        }
    }

    /// Select the execution [`MemoryProfile`] for a workload whose target PE file(s) total
    /// `workload_pe_bytes` on disk (pass `0` for a hardware-only default profile).
    pub fn select_profile(&self, workload_pe_bytes: u64) -> MemoryProfile {
        if self.low_ram {
            return MemoryProfile::LowRam;
        }
        let headroom = self
            .limit_bytes
            .or_else(|| self.system.as_ref().map(|s| s.available_bytes));
        let Some(h) = headroom else {
            return MemoryProfile::Fast;
        };

        // Conservative multipliers for full parallel peak vs. balanced chunked/staged peak.
        let fast_est = workload_pe_bytes.saturating_mul(10);
        let balanced_est = workload_pe_bytes.saturating_mul(6);

        if h < 2 * GIB || (workload_pe_bytes > 0 && h < balanced_est) {
            MemoryProfile::LowRam
        } else if h < 4 * GIB || (workload_pe_bytes > 0 && h < fast_est) {
            MemoryProfile::Balanced
        } else {
            MemoryProfile::Fast
        }
    }

    /// Default execution profile based on detected hardware memory and configured budget.
    pub fn default_profile(&self) -> MemoryProfile {
        self.select_profile(0)
    }

    /// True if live RSS breaches should fail closed with [`MemoryLimitExceeded`].
    pub fn enforces_live_cap(&self) -> bool {
        self.limit_bytes.is_some() && (self.strict || self.spec.is_explicit_cap())
    }

    /// True if pre-flight working-set estimates should refuse work before loading a PE.
    ///
    /// Only enabled with `--strict-max-ram` so weaker machines always attempt `LowRam` mode
    /// instead of getting prematurely refused before trying!
    pub fn enforces_preflight_cap(&self) -> bool {
        self.limit_bytes.is_some() && self.strict
    }

    /// Resolve effective worker thread count for the global Rayon pool.
    ///
    /// - Uses all logical CPU threads on high-RAM systems (e.g. 32 threads on a 32 GiB / 7950X3D rig).
    /// - Respects explicit `--threads N` unconditionally.
    /// - Scales down automatically in `LowRam` (max 2 threads) and `Balanced` (max 8 threads)
    ///   profiles to avoid 32-thread concurrent decode scratch spikes on low-RAM machines.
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
        match self.default_profile() {
            MemoryProfile::LowRam => cpu.min(2),
            MemoryProfile::Balanced => cpu.min(8),
            MemoryProfile::Fast => cpu,
        }
    }

    /// Produce a current snapshot of system memory, active profile, limit, and live process RSS.
    pub fn snapshot(&self) -> MemoryBudgetSnapshot {
        self.snapshot_for_profile(self.default_profile())
    }

    /// Produce a snapshot tagged with the concrete `profile` chosen for a workload.
    pub fn snapshot_for_profile(&self, profile: MemoryProfile) -> MemoryBudgetSnapshot {
        let (rss, peak) = current_process_memory_bytes();
        let cpu_threads = self
            .system
            .as_ref()
            .map(|s| s.cpu_threads)
            .unwrap_or_else(detected_cpu_threads);
        MemoryBudgetSnapshot {
            mode: self.spec.to_string(),
            profile,
            strict: self.strict,
            effective_limit_bytes: self.limit_bytes,
            effective_limit_human: self
                .limit_bytes
                .map(format_bytes)
                .unwrap_or_else(|| "unlimited".to_string()),
            system_total_bytes: self.system.as_ref().map(|s| s.total_bytes),
            system_available_bytes: self.system.as_ref().map(|s| s.available_bytes),
            cgroup_limit_bytes: self.system.as_ref().and_then(|s| s.cgroup_limit_bytes),
            process_rss_bytes: rss.or_else(|| self.system.as_ref().and_then(|s| s.process_rss_bytes)),
            process_peak_rss_bytes: peak
                .or_else(|| self.system.as_ref().and_then(|s| s.process_peak_rss_bytes)),
            cpu_threads,
            effective_threads: self.effective_threads(),
        }
    }

    /// Check live process RSS against the active budget at `stage`.
    ///
    /// Under default `--max-ram auto` (without `--strict-max-ram`), returns `Ok(rss)` without
    /// refusing work so low-RAM machines can finish big `.exe`s in `LowRam` mode.
    /// Under an explicit `--max-ram <size|%>` or `--strict-max-ram`, returns `Err` cleanly
    /// if live RSS exceeds `limit_bytes`.
    pub fn check(&self, stage: &str) -> Result<Option<u64>, MemoryLimitExceeded> {
        let (rss_opt, _) = current_process_memory_bytes();
        if !self.enforces_live_cap() {
            return Ok(rss_opt);
        }
        let Some(limit) = self.limit_bytes else {
            return Ok(rss_opt);
        };
        if let Some(rss) = rss_opt {
            if rss > limit {
                return Err(self.make_error(stage, rss, 0, rss, limit));
            }
        }
        Ok(rss_opt)
    }

    /// Check projected memory (`current_rss + estimated_additional_bytes`) before a large step.
    ///
    /// Enforced only when `--strict-max-ram` is enabled; otherwise callers step down via
    /// [`MemoryGuard::select_profile`] instead of refusing work upfront.
    pub fn check_preflight(
        &self,
        stage: &str,
        estimated_additional_bytes: u64,
    ) -> Result<(), MemoryLimitExceeded> {
        if !self.enforces_preflight_cap() {
            return Ok(());
        }
        let Some(limit) = self.limit_bytes else {
            return Ok(());
        };
        let (rss_opt, _) = current_process_memory_bytes();
        let cur = rss_opt.unwrap_or(0);
        let projected = cur.saturating_add(estimated_additional_bytes);
        if projected > limit {
            return Err(self.make_error(stage, cur, estimated_additional_bytes, projected, limit));
        }
        Ok(())
    }

    /// Pre-flight check a target PE file size before reading it from disk into memory.
    ///
    /// - When `--strict-max-ram` is set, fails early if `current_rss + file_len * multiplier`
    ///   exceeds `limit_bytes`.
    /// - Otherwise, checks live RSS (for explicit `--max-ram`) and returns the chosen
    ///   [`MemoryProfile`] so callers automatically switch into chunked/staged `LowRam` mode
    ///   on weaker systems instead of refusing the file.
    pub fn check_pe_file(
        &self,
        stage: &str,
        path: &Path,
        working_set_multiplier: u64,
    ) -> Result<MemoryProfile, MemoryLimitExceeded> {
        let file_len = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        let profile = self.select_profile(file_len);
        self.check(stage)?;
        if self.enforces_preflight_cap() {
            if let Some(limit) = self.limit_bytes {
                let est = file_len.saturating_mul(working_set_multiplier.max(1));
                let (rss_opt, _) = current_process_memory_bytes();
                let cur = rss_opt.unwrap_or(0);
                let projected = cur.saturating_add(est);
                if projected > limit {
                    return Err(self.make_error(stage, cur, est, projected, limit));
                }
            }
        }
        Ok(profile)
    }

    fn make_error(
        &self,
        stage: &str,
        current_rss_bytes: u64,
        estimated_additional_bytes: u64,
        projected_bytes: u64,
        limit_bytes: u64,
    ) -> MemoryLimitExceeded {
        MemoryLimitExceeded {
            stage: stage.to_string(),
            current_rss_bytes,
            estimated_additional_bytes,
            projected_bytes,
            limit_bytes,
            mode: self.spec.to_string(),
            system_total_bytes: self.system.as_ref().map(|s| s.total_bytes),
            system_available_bytes: self.system.as_ref().map(|s| s.available_bytes),
        }
    }
}

/// Compute the automatic `--max-ram auto` target from detected host/container RAM:
///
/// - Reserves `min(2 GiB, 25% of total)` headroom for the OS and running applications.
/// - Targets `min(50% of total RAM, available RAM - OS reserve)`.
/// - Applies a `512 MiB` floor (capped at `total - OS reserve` on tiny systems) so small
///   binaries and tests continue smoothly while large desktop rigs (e.g. 32 GiB -> 16 GiB auto)
///   get generous headroom automatically.
pub fn compute_auto_budget_bytes(info: &SystemMemoryInfo) -> u64 {
    let total = info.total_bytes;
    if total == 0 {
        return AUTO_MIN_FLOOR_BYTES;
    }
    let os_reserve = (total / 4).min(AUTO_OS_RESERVE_CAP_BYTES);
    let max_safe = total.saturating_sub(os_reserve).max(1);
    let half_total = total / 2;
    let avail_budget = info.available_bytes.saturating_sub(os_reserve);
    let target = half_total.min(avail_budget);
    target.max(AUTO_MIN_FLOOR_BYTES.min(max_safe)).min(max_safe)
}

/// Format a byte count into a clean human-readable binary unit string (`GiB`, `MiB`, `KiB`, `B`).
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

/// Detect logical CPU hardware threads on the current host.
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
    // cgroup v2 unified hierarchy
    if let Ok(raw_max) = fs::read_to_string("/sys/fs/cgroup/memory.max") {
        let trimmed = raw_max.trim();
        if trimmed != "max" {
            if let Ok(limit) = trimmed.parse::<u64>() {
                let current = fs::read_to_string("/sys/fs/cgroup/memory.current")
                    .ok()
                    .and_then(|s| s.trim().parse::<u64>().ok());
                return (Some(limit), current);
            }
        }
    }
    // cgroup v1 fallback
    if let Ok(raw_lim) = fs::read_to_string("/sys/fs/cgroup/memory/memory.limit_in_bytes") {
        if let Ok(limit) = raw_lim.trim().parse::<u64>() {
            // cgroup v1 uses huge sentinel (~9e18) when unlimited.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_max_ram_spec_forms_and_rejects_invalid() {
        assert_eq!(MemoryLimitSpec::parse("auto").unwrap(), MemoryLimitSpec::Auto);
        assert_eq!(MemoryLimitSpec::parse("AUTO").unwrap(), MemoryLimitSpec::Auto);
        assert_eq!(
            MemoryLimitSpec::parse("unlimited").unwrap(),
            MemoryLimitSpec::Unlimited
        );
        assert_eq!(
            MemoryLimitSpec::parse("off").unwrap(),
            MemoryLimitSpec::Unlimited
        );
        assert_eq!(
            MemoryLimitSpec::parse("0").unwrap(),
            MemoryLimitSpec::Unlimited
        );
        assert_eq!(
            MemoryLimitSpec::parse("8").unwrap(),
            MemoryLimitSpec::Bytes(8 * GIB)
        );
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
        assert_eq!(
            MemoryLimitSpec::parse("4096MiB").unwrap(),
            MemoryLimitSpec::Bytes(4 * GIB)
        );
        assert_eq!(
            MemoryLimitSpec::parse("50%").unwrap(),
            MemoryLimitSpec::Percent(50)
        );
        assert_eq!(
            MemoryLimitSpec::parse("75%").unwrap(),
            MemoryLimitSpec::Percent(75)
        );

        for bad in ["", "0%", "101%", "-8G", "12XB", "notanumber"] {
            assert!(
                MemoryLimitSpec::parse(bad).is_err(),
                "expected `{bad}` to be rejected"
            );
        }
    }

    #[test]
    fn auto_and_percent_budgets_scale_cleanly_with_hardware() {
        // 32 GiB DDR5 desktop with 32 threads (e.g. Ryzen 9 7950X3D)
        let desktop_32g_idle = SystemMemoryInfo {
            total_bytes: 32 * GIB,
            available_bytes: 26 * GIB,
            cgroup_limit_bytes: None,
            process_rss_bytes: Some(16 * MIB),
            process_peak_rss_bytes: Some(16 * MIB),
            cpu_threads: 32,
        };
        let g_auto = MemoryGuard::from_spec_with_system(
            MemoryLimitSpec::Auto,
            Some(desktop_32g_idle.clone()),
            None,
        );
        assert_eq!(g_auto.limit_bytes, Some(16 * GIB));
        assert_eq!(g_auto.effective_threads(), 32);
        assert_eq!(g_auto.select_profile(150 * MIB), MemoryProfile::Fast);
        assert_eq!(g_auto.select_profile(300 * MIB), MemoryProfile::Fast);

        // Explicit `--low-ram` forces LowRam even on a 32 GiB desktop.
        let g_forced_low = MemoryGuard::from_options_with_system(
            MemoryLimitSpec::Auto,
            Some(desktop_32g_idle.clone()),
            None,
            true,
            false,
        );
        assert_eq!(g_forced_low.select_profile(10 * MIB), MemoryProfile::LowRam);
        assert_eq!(g_forced_low.effective_threads(), 2);

        // Same 32 GiB machine under heavy background load (only 10 GiB free -> backs off to 8 GiB!)
        let desktop_32g_busy = SystemMemoryInfo {
            available_bytes: 10 * GIB,
            ..desktop_32g_idle.clone()
        };
        let g_busy = MemoryGuard::from_spec_with_system(
            MemoryLimitSpec::Auto,
            Some(desktop_32g_busy),
            None,
        );
        assert_eq!(g_busy.limit_bytes, Some(8 * GIB));
        assert_eq!(g_busy.select_profile(150 * MIB), MemoryProfile::Fast);
        assert_eq!(g_busy.select_profile(1024 * MIB), MemoryProfile::Balanced);

        // Explicit 75% on 32 GiB -> 24 GiB
        let g_pct = MemoryGuard::from_spec_with_system(
            MemoryLimitSpec::Percent(75),
            Some(desktop_32g_idle.clone()),
            None,
        );
        assert_eq!(g_pct.limit_bytes, Some(24 * GIB));

        // Tight explicit 1 GiB cap on 32-thread CPU selects LowRam + caps auto threads to 2 unless user overrides
        let g_tight = MemoryGuard::from_spec_with_system(
            MemoryLimitSpec::Bytes(GIB),
            Some(desktop_32g_idle.clone()),
            None,
        );
        assert_eq!(g_tight.default_profile(), MemoryProfile::LowRam);
        assert_eq!(g_tight.effective_threads(), 2);
        let g_override = MemoryGuard::from_spec_with_system(
            MemoryLimitSpec::Bytes(GIB),
            Some(desktop_32g_idle),
            Some(12),
        );
        assert_eq!(g_override.effective_threads(), 12);

        // 8 GiB laptop with 5 GiB free -> reserves 2 GiB -> 3 GiB budget -> Balanced on 150 MiB, LowRam on 600 MiB
        let laptop_8g = SystemMemoryInfo {
            total_bytes: 8 * GIB,
            available_bytes: 5 * GIB,
            cgroup_limit_bytes: None,
            process_rss_bytes: None,
            process_peak_rss_bytes: None,
            cpu_threads: 8,
        };
        let g_8g =
            MemoryGuard::from_spec_with_system(MemoryLimitSpec::Auto, Some(laptop_8g), None);
        assert_eq!(g_8g.limit_bytes, Some(3 * GIB));
        assert_eq!(g_8g.select_profile(150 * MIB), MemoryProfile::Balanced);
        assert_eq!(g_8g.select_profile(600 * MIB), MemoryProfile::LowRam);

        // 4 GiB weak machine with 2 GiB free -> auto selects LowRam and NEVER refuses work by default!
        let weak_4g = SystemMemoryInfo {
            total_bytes: 4 * GIB,
            available_bytes: 2 * GIB,
            cgroup_limit_bytes: None,
            process_rss_bytes: None,
            process_peak_rss_bytes: None,
            cpu_threads: 4,
        };
        let g_4g = MemoryGuard::from_spec_with_system(MemoryLimitSpec::Auto, Some(weak_4g), None);
        assert_eq!(g_4g.limit_bytes, Some(GIB));
        assert_eq!(g_4g.select_profile(200 * MIB), MemoryProfile::LowRam);
        assert!(!g_4g.enforces_live_cap());
        assert!(!g_4g.enforces_preflight_cap());
        assert!(g_4g.check_preflight("weak machine auto", 4 * GIB).is_ok());
    }

    #[test]
    fn live_detection_and_guard_enforcement_work() {
        let info = detect_system_memory().expect("system RAM detection should succeed on Linux/Windows");
        assert!(info.total_bytes > 0);
        assert!(info.cpu_threads >= 1);
        let (rss, _) = current_process_memory_bytes();
        assert!(rss.is_some_and(|b| b > 0));

        // Explicit 1-byte limit MUST fail cleanly in live check with plain-English actionable message.
        let tiny = MemoryGuard::from_spec(MemoryLimitSpec::Bytes(1), None);
        let err = tiny
            .check("during unit test")
            .expect_err("1-byte limit should fail");
        let msg = err.to_string();
        assert!(msg.contains("memory limit exceeded during unit test"));
        assert!(msg.contains("--max-ram"));
        assert!(msg.contains("--low-ram"));

        // Non-strict explicit cap does not fail at preflight before attempting LowRam mode.
        let small_soft = MemoryGuard::from_spec(MemoryLimitSpec::Bytes(64 * MIB), None);
        assert!(small_soft
            .check_preflight("non-strict preflight", 512 * MIB)
            .is_ok());

        // Strict mode (`--strict-max-ram`) DOES stop cleanly at preflight before allocating.
        let small_strict =
            MemoryGuard::from_options(MemoryLimitSpec::Bytes(64 * MIB), None, false, true);
        let pf = small_strict
            .check_preflight("before loading synthetic giant binary", 512 * MIB)
            .expect_err("512 MiB strict preflight should exceed 64 MiB budget");
        assert!(pf.to_string().contains("projected working set"));

        // Auto without strict never refuses weak machines at live check even with synthetic tiny limit.
        let tiny_auto = MemoryGuard::from_options_with_system(
            MemoryLimitSpec::Auto,
            Some(SystemMemoryInfo {
                total_bytes: 16 * MIB,
                available_bytes: 8 * MIB,
                cgroup_limit_bytes: None,
                process_rss_bytes: None,
                process_peak_rss_bytes: None,
                cpu_threads: 2,
            }),
            None,
            false,
            false,
        );
        assert!(tiny_auto.check("auto non-strict").is_ok());

        // Unlimited never fails.
        let unl = MemoryGuard::from_spec(MemoryLimitSpec::Unlimited, None);
        assert!(unl.check("unlimited").is_ok());
        assert!(unl.check_preflight("unlimited", u64::MAX / 2).is_ok());
    }
}
