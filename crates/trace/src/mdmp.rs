//! Pure-Rust Windows `MDMP` (`0x504D444D`) minidump parser supporting
//! `ThreadListStream` (3), `ModuleListStream` (4), `MemoryListStream` (5),
//! `ExceptionStream` (6), and `Memory64ListStream` (9).

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::TraceError;

/// Little-endian `"MDMP"` signature (`0x504D444D`) at offset 0 of a Windows minidump.
pub const MINIDUMP_SIGNATURE: u32 = 0x504D_444D;

/// `MINIDUMP_STREAM_TYPE::ThreadListStream` (3).
pub const STREAM_THREAD_LIST: u32 = 3;
/// `MINIDUMP_STREAM_TYPE::ModuleListStream` (4).
pub const STREAM_MODULE_LIST: u32 = 4;
/// `MINIDUMP_STREAM_TYPE::MemoryListStream` (5).
pub const STREAM_MEMORY_LIST: u32 = 5;
/// `MINIDUMP_STREAM_TYPE::ExceptionStream` (6).
pub const STREAM_EXCEPTION: u32 = 6;
/// `MINIDUMP_STREAM_TYPE::Memory64ListStream` (9).
pub const STREAM_MEMORY64_LIST: u32 = 9;

/// Standard size in bytes of `CONTEXT` on AMD64 (`0x4D0`).
pub const CONTEXT_AMD64_SIZE: usize = 1232;
/// Minimum byte length of an AMD64 `CONTEXT` needed to read all 16 GPRs and `Rip`.
const CONTEXT_AMD64_MIN_SIZE: usize = 0x100;

const MINIDUMP_HEADER_SIZE: usize = 32;
const MINIDUMP_DIRECTORY_SIZE: usize = 12;
const MINIDUMP_THREAD_SIZE: usize = 48;
const MINIDUMP_MODULE_SIZE: usize = 108;
const MINIDUMP_MEMORY_DESCRIPTOR_SIZE: usize = 16;
const MINIDUMP_MEMORY_DESCRIPTOR64_SIZE: usize = 16;
const MINIDUMP_EXCEPTION_STREAM_SIZE: usize = 168;

/// Parsed 32-byte `MINIDUMP_HEADER`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MinidumpHeader {
    pub signature: u32,
    pub version: u32,
    pub number_of_streams: u32,
    pub stream_directory_rva: u32,
    pub check_sum: u32,
    pub time_date_stamp: u32,
    pub flags: u64,
}

/// One 12-byte entry from the minidump stream directory (`MINIDUMP_DIRECTORY`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MinidumpDirectoryEntry {
    pub stream_type: u32,
    pub data_size: u32,
    pub rva: u32,
}

/// Parsed loaded module from `ModuleListStream` (stream 4, 108-byte packed `MINIDUMP_MODULE`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MinidumpModule {
    pub base_of_image: u64,
    pub size_of_image: u32,
    pub check_sum: u32,
    pub time_date_stamp: u32,
    pub name: String,
}

impl MinidumpModule {
    /// Exclusive end VA of this module (`base_of_image + size_of_image`).
    pub const fn end_va(&self) -> u64 {
        self.base_of_image.saturating_add(self.size_of_image as u64)
    }

    /// True if `va` falls within `[base_of_image, base_of_image + size_of_image)`.
    pub const fn contains_va(&self, va: u64) -> bool {
        va >= self.base_of_image && va < self.end_va()
    }

    /// Convert a virtual address inside this module into an RVA.
    pub fn va_to_rva(&self, va: u64) -> Option<u32> {
        if self.contains_va(va) {
            u32::try_from(va - self.base_of_image).ok()
        } else {
            None
        }
    }

    /// Return the filename component after the last `\` or `/`.
    pub fn short_name(&self) -> &str {
        self.name
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(self.name.as_str())
    }
}

/// Decoded AMD64 `CONTEXT` (1232 bytes) integer register state and `Rip`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextAmd64 {
    pub context_flags: u32,
    pub mx_csr: u32,
    pub eflags: u32,
    pub rip: u64,
    pub rax: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rbx: u64,
    pub rsp: u64,
    pub rbp: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
}

impl ContextAmd64 {
    /// Parse an AMD64 `CONTEXT` byte slice (typically 1232 bytes; requires at least `0x100` bytes).
    pub fn parse(bytes: &[u8]) -> Result<Self, TraceError> {
        if bytes.len() < CONTEXT_AMD64_MIN_SIZE {
            return Err(TraceError::InvalidMinidump(format!(
                "CONTEXT_AMD64 too small: {} bytes (need at least {})",
                bytes.len(),
                CONTEXT_AMD64_MIN_SIZE
            )));
        }

        let context_flags = read_u32_le(bytes, 0x30)?;
        let mx_csr = read_u32_le(bytes, 0x34)?;
        let eflags = read_u32_le(bytes, 0x44)?;
        let mut gprs = [0u64; 16];
        for (idx, slot) in gprs.iter_mut().enumerate() {
            *slot = read_u64_le(bytes, 0x78 + idx * 8)?;
        }
        let rip = read_u64_le(bytes, 0xF8)?;

        Ok(Self {
            context_flags,
            mx_csr,
            eflags,
            rip,
            rax: gprs[0],
            rcx: gprs[1],
            rdx: gprs[2],
            rbx: gprs[3],
            rsp: gprs[4],
            rbp: gprs[5],
            rsi: gprs[6],
            rdi: gprs[7],
            r8: gprs[8],
            r9: gprs[9],
            r10: gprs[10],
            r11: gprs[11],
            r12: gprs[12],
            r13: gprs[13],
            r14: gprs[14],
            r15: gprs[15],
        })
    }

    /// Construct a [`ContextAmd64`] from `rip` and the 16 Win64 GPRs in ABI order (`rax..=r15`).
    pub const fn from_gprs(rip: u64, gprs: [u64; 16]) -> Self {
        Self {
            context_flags: 0,
            mx_csr: 0,
            eflags: 0,
            rip,
            rax: gprs[0],
            rcx: gprs[1],
            rdx: gprs[2],
            rbx: gprs[3],
            rsp: gprs[4],
            rbp: gprs[5],
            rsi: gprs[6],
            rdi: gprs[7],
            r8: gprs[8],
            r9: gprs[9],
            r10: gprs[10],
            r11: gprs[11],
            r12: gprs[12],
            r13: gprs[13],
            r14: gprs[14],
            r15: gprs[15],
        }
    }

    /// Return the 16 general-purpose registers ordered by Win64 unwind register index (`0=rax..15=r15`).
    pub const fn gprs(&self) -> [u64; 16] {
        [
            self.rax, self.rcx, self.rdx, self.rbx, self.rsp, self.rbp, self.rsi, self.rdi,
            self.r8, self.r9, self.r10, self.r11, self.r12, self.r13, self.r14, self.r15,
        ]
    }

    /// Read a GPR by Win64 unwind register index (`0..=15`).
    pub const fn reg(&self, idx: u8) -> Option<u64> {
        match idx {
            0 => Some(self.rax),
            1 => Some(self.rcx),
            2 => Some(self.rdx),
            3 => Some(self.rbx),
            4 => Some(self.rsp),
            5 => Some(self.rbp),
            6 => Some(self.rsi),
            7 => Some(self.rdi),
            8 => Some(self.r8),
            9 => Some(self.r9),
            10 => Some(self.r10),
            11 => Some(self.r11),
            12 => Some(self.r12),
            13 => Some(self.r13),
            14 => Some(self.r14),
            15 => Some(self.r15),
            _ => None,
        }
    }
}

/// Parsed thread entry from `ThreadListStream` (stream 3, 48-byte `MINIDUMP_THREAD`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MinidumpThread {
    pub thread_id: u32,
    pub suspend_count: u32,
    pub priority_class: u32,
    pub priority: u32,
    pub teb: u64,
    pub stack_start_va: u64,
    pub stack_size: u32,
    pub context: Option<ContextAmd64>,
}

/// Parsed exception record from `ExceptionStream` (stream 6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MinidumpException {
    pub thread_id: u32,
    pub exception_code: u32,
    pub exception_flags: u32,
    pub exception_address: u64,
    pub parameters: Vec<u64>,
    pub context: Option<ContextAmd64>,
}

/// A contiguous captured virtual memory region inside a minidump.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryRange {
    pub start_va: u64,
    pub data: Vec<u8>,
}

impl MemoryRange {
    /// Exclusive end VA of this memory region (`start_va + data.len()`).
    pub fn end_va(&self) -> u64 {
        self.start_va.saturating_add(self.data.len() as u64)
    }

    /// Length of this memory region in bytes.
    pub fn len(&self) -> usize {
        self.data.len()
    }

    /// True if this memory region contains zero bytes.
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// True if `va` falls within `[start_va, end_va())`.
    pub fn contains_va(&self, va: u64) -> bool {
        va >= self.start_va && va < self.end_va()
    }
}

/// Unified virtual memory view merging `MemoryListStream` (stream 5),
/// `Memory64ListStream` (stream 9), and thread stack memory descriptors.
///
/// Ranges are sorted, deduplicated, and coalesced when adjacent so every lookup is `O(log N)`
/// and contiguous reads succeed across adjacent descriptors.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MinidumpMemory {
    ranges: Vec<MemoryRange>,
}

impl MinidumpMemory {
    /// Build a unified [`MinidumpMemory`] from raw `(priority, start_va, bytes)` regions.
    /// Lower priority values win on overlapping byte ranges.
    pub fn from_ranges(ranges: Vec<MemoryRange>) -> Self {
        let prioritized: Vec<(u8, u64, Vec<u8>)> = ranges
            .into_iter()
            .filter(|r| !r.data.is_empty())
            .map(|r| (0, r.start_va, r.data))
            .collect();
        Self::from_prioritized(prioritized)
    }

    fn from_prioritized(mut entries: Vec<(u8, u64, Vec<u8>)>) -> Self {
        // Lower priority number wins on overlapping bytes, so apply highest priority first.
        entries.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| b.2.len().cmp(&a.2.len()))
        });

        let mut placed: Vec<MemoryRange> = Vec::new();
        for (_prio, start_va, data) in entries {
            if data.is_empty() {
                continue;
            }
            let Some(end_va) = start_va.checked_add(data.len() as u64) else {
                continue;
            };
            let mut cur = start_va;
            let mut idx = placed.partition_point(|r| r.end_va() <= start_va);
            while cur < end_va {
                if let Some(existing) = placed.get(idx) {
                    if existing.start_va >= end_va {
                        let off = (cur - start_va) as usize;
                        placed.insert(
                            idx,
                            MemoryRange {
                                start_va: cur,
                                data: data[off..].to_vec(),
                            },
                        );
                        break;
                    }
                    if existing.start_va > cur {
                        let seg_end = existing.start_va.min(end_va);
                        let lo = (cur - start_va) as usize;
                        let hi = (seg_end - start_va) as usize;
                        placed.insert(
                            idx,
                            MemoryRange {
                                start_va: cur,
                                data: data[lo..hi].to_vec(),
                            },
                        );
                        idx += 1;
                        cur = seg_end;
                    }
                    let ex_end = placed[idx].end_va();
                    if ex_end > cur {
                        cur = ex_end;
                    }
                    idx += 1;
                } else {
                    let off = (cur - start_va) as usize;
                    placed.push(MemoryRange {
                        start_va: cur,
                        data: data[off..].to_vec(),
                    });
                    cur = end_va;
                }
            }
        }

        // Coalesce directly adjacent ranges.
        let mut merged: Vec<MemoryRange> = Vec::with_capacity(placed.len());
        for range in placed {
            if let Some(last) = merged.last_mut() {
                if last.end_va() == range.start_va {
                    last.data.extend_from_slice(&range.data);
                    continue;
                }
            }
            merged.push(range);
        }

        Self { ranges: merged }
    }

    /// Return all normalized, disjoint, sorted captured memory ranges.
    pub fn ranges(&self) -> &[MemoryRange] {
        &self.ranges
    }

    /// Total number of captured bytes across all ranges.
    pub fn total_bytes(&self) -> usize {
        self.ranges.iter().map(MemoryRange::len).sum()
    }

    /// Find the memory range containing `va` in `O(log N)`.
    pub fn range_containing(&self, va: u64) -> Option<&MemoryRange> {
        let idx = self.ranges.partition_point(|r| r.start_va <= va);
        if idx == 0 {
            return None;
        }
        let range = &self.ranges[idx - 1];
        if range.contains_va(va) {
            Some(range)
        } else {
            None
        }
    }

    /// Read a contiguous slice of `len` bytes starting at virtual address `va`.
    pub fn read_bytes(&self, va: u64, len: usize) -> Option<&[u8]> {
        if len == 0 {
            return Some(&[]);
        }
        let range = self.range_containing(va)?;
        let offset = usize::try_from(va - range.start_va).ok()?;
        let end = offset.checked_add(len)?;
        range.data.get(offset..end)
    }

    /// Read a little-endian `u8` at `va`.
    pub fn read_u8(&self, va: u64) -> Option<u8> {
        self.read_bytes(va, 1).map(|b| b[0])
    }

    /// Read a little-endian `u16` at `va`.
    pub fn read_u16(&self, va: u64) -> Option<u16> {
        self.read_bytes(va, 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
    }

    /// Read a little-endian `u32` at `va`.
    pub fn read_u32(&self, va: u64) -> Option<u32> {
        self.read_bytes(va, 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// Read a little-endian `u64` at `va`.
    pub fn read_u64(&self, va: u64) -> Option<u64> {
        self.read_bytes(va, 8)
            .map(|b| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    }
}

/// Complete parsed Windows `MDMP` minidump.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Minidump {
    pub header: MinidumpHeader,
    pub directory: Vec<MinidumpDirectoryEntry>,
    pub modules: Vec<MinidumpModule>,
    pub threads: Vec<MinidumpThread>,
    pub exception: Option<MinidumpException>,
    pub memory: MinidumpMemory,
}

impl Minidump {
    /// Open and parse a Windows `MDMP` minidump file from disk.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, TraceError> {
        let bytes = fs::read(path.as_ref())?;
        Self::parse(&bytes)
    }

    /// Parse a Windows `MDMP` minidump from an in-memory byte slice.
    pub fn parse(bytes: &[u8]) -> Result<Self, TraceError> {
        if bytes.len() < MINIDUMP_HEADER_SIZE {
            return Err(TraceError::InvalidMinidump(format!(
                "minidump too small for header: {} bytes",
                bytes.len()
            )));
        }

        let signature = read_u32_le(bytes, 0)?;
        if signature != MINIDUMP_SIGNATURE {
            return Err(TraceError::InvalidMinidump(format!(
                "invalid MDMP signature: 0x{signature:08X} (expected 0x{MINIDUMP_SIGNATURE:08X})"
            )));
        }

        let header = MinidumpHeader {
            signature,
            version: read_u32_le(bytes, 4)?,
            number_of_streams: read_u32_le(bytes, 8)?,
            stream_directory_rva: read_u32_le(bytes, 12)?,
            check_sum: read_u32_le(bytes, 16)?,
            time_date_stamp: read_u32_le(bytes, 20)?,
            flags: read_u64_le(bytes, 24)?,
        };

        let dir_start = header.stream_directory_rva as usize;
        let dir_count = header.number_of_streams as usize;
        let dir_bytes = dir_count
            .checked_mul(MINIDUMP_DIRECTORY_SIZE)
            .ok_or_else(|| TraceError::InvalidMinidump("stream directory size overflow".into()))?;
        let dir_end = dir_start
            .checked_add(dir_bytes)
            .ok_or_else(|| TraceError::InvalidMinidump("stream directory offset overflow".into()))?;
        if dir_end > bytes.len() {
            return Err(TraceError::InvalidMinidump(format!(
                "stream directory [{dir_start}..{dir_end}) exceeds file length {}",
                bytes.len()
            )));
        }

        let mut directory = Vec::with_capacity(dir_count);
        for i in 0..dir_count {
            let off = dir_start + i * MINIDUMP_DIRECTORY_SIZE;
            directory.push(MinidumpDirectoryEntry {
                stream_type: read_u32_le(bytes, off)?,
                data_size: read_u32_le(bytes, off + 4)?,
                rva: read_u32_le(bytes, off + 8)?,
            });
        }

        let mut modules = Vec::new();
        let mut threads = Vec::new();
        let mut exception = None;
        let mut raw_mem_entries: Vec<(u8, u64, Vec<u8>)> = Vec::new();

        for entry in &directory {
            if entry.stream_type == 0 || entry.data_size == 0 {
                continue;
            }
            let stream_slice = slice_location(bytes, entry.rva, entry.data_size)?;
            match entry.stream_type {
                STREAM_MODULE_LIST => {
                    modules = parse_module_list(bytes, stream_slice)?;
                }
                STREAM_THREAD_LIST => {
                    let (parsed_threads, thread_stacks) = parse_thread_list(bytes, stream_slice)?;
                    threads = parsed_threads;
                    // Thread stack descriptors act as lowest-priority fallback memory ranges
                    // if MemoryList / Memory64List do not already provide them.
                    for (va, data) in thread_stacks {
                        raw_mem_entries.push((2, va, data));
                    }
                }
                STREAM_MEMORY_LIST => {
                    let ranges = parse_memory_list(bytes, stream_slice)?;
                    for (va, data) in ranges {
                        raw_mem_entries.push((1, va, data));
                    }
                }
                STREAM_MEMORY64_LIST => {
                    let ranges = parse_memory64_list(bytes, stream_slice)?;
                    for (va, data) in ranges {
                        raw_mem_entries.push((0, va, data));
                    }
                }
                STREAM_EXCEPTION => {
                    exception = Some(parse_exception_stream(bytes, stream_slice)?);
                }
                _ => {}
            }
        }

        let memory = MinidumpMemory::from_prioritized(raw_mem_entries);

        Ok(Self {
            header,
            directory,
            modules,
            threads,
            exception,
            memory,
        })
    }

    /// Find the loaded module containing virtual address `va`.
    pub fn module_containing(&self, va: u64) -> Option<&MinidumpModule> {
        self.modules.iter().find(|m| m.contains_va(va))
    }

    /// Find the first loaded module matching `name` (case-insensitive full path or basename).
    pub fn module_by_name(&self, name: &str) -> Option<&MinidumpModule> {
        let needle = name.to_ascii_lowercase();
        let needle_base = needle.rsplit(['\\', '/']).next().unwrap_or(needle.as_str());
        self.modules.iter().find(|m| {
            m.name.eq_ignore_ascii_case(&needle) || m.short_name().eq_ignore_ascii_case(needle_base)
        })
    }

    /// Look up a thread by its OS thread ID.
    pub fn thread_by_id(&self, thread_id: u32) -> Option<&MinidumpThread> {
        self.threads.iter().find(|t| t.thread_id == thread_id)
    }

    /// Select the primary thread: the exception thread if present, otherwise the first thread.
    pub fn primary_thread(&self) -> Option<&MinidumpThread> {
        if let Some(exc) = &self.exception {
            if let Some(t) = self.thread_by_id(exc.thread_id) {
                return Some(t);
            }
        }
        self.threads.first()
    }

    /// Select the `(thread_id, &ContextAmd64)` to unwind.
    ///
    /// - If `thread_id` is `Some(tid)`, uses the exception context if it matches `tid`,
    ///   otherwise uses that thread's context from `ThreadListStream`.
    /// - If `thread_id` is `None`, prefers the `ExceptionStream` context if present,
    ///   then the exception thread's context, then the first thread with a valid context.
    pub fn select_context(&self, thread_id: Option<u32>) -> Option<(u32, &ContextAmd64)> {
        if let Some(tid) = thread_id {
            if let Some(exc) = &self.exception {
                if exc.thread_id == tid {
                    if let Some(ctx) = exc.context.as_ref() {
                        return Some((tid, ctx));
                    }
                }
            }
            return self
                .thread_by_id(tid)
                .and_then(|t| t.context.as_ref().map(|c| (t.thread_id, c)));
        }

        if let Some(exc) = &self.exception {
            if let Some(ctx) = exc.context.as_ref() {
                return Some((exc.thread_id, ctx));
            }
            if let Some(t) = self.thread_by_id(exc.thread_id) {
                if let Some(ctx) = t.context.as_ref() {
                    return Some((t.thread_id, ctx));
                }
            }
        }

        self.threads
            .iter()
            .find_map(|t| t.context.as_ref().map(|c| (t.thread_id, c)))
    }
}

fn parse_module_list(
    file: &[u8],
    stream: &[u8],
) -> Result<Vec<MinidumpModule>, TraceError> {
    if stream.len() < 4 {
        return Err(TraceError::InvalidMinidump(
            "ModuleListStream shorter than 4 bytes".into(),
        ));
    }
    let count = read_u32_le(stream, 0)? as usize;
    let needed = count
        .checked_mul(MINIDUMP_MODULE_SIZE)
        .and_then(|n| n.checked_add(4))
        .ok_or_else(|| TraceError::InvalidMinidump("ModuleListStream size overflow".into()))?;
    if needed > stream.len() {
        return Err(TraceError::InvalidMinidump(format!(
            "ModuleListStream truncated: need {needed} bytes for {count} modules, got {}",
            stream.len()
        )));
    }

    let mut modules = Vec::with_capacity(count);
    for i in 0..count {
        let base = 4 + i * MINIDUMP_MODULE_SIZE;
        let base_of_image = read_u64_le(stream, base)?;
        let size_of_image = read_u32_le(stream, base + 8)?;
        let check_sum = read_u32_le(stream, base + 12)?;
        let time_date_stamp = read_u32_le(stream, base + 16)?;
        let module_name_rva = read_u32_le(stream, base + 20)?;
        let name = read_minidump_string(file, module_name_rva)?;

        modules.push(MinidumpModule {
            base_of_image,
            size_of_image,
            check_sum,
            time_date_stamp,
            name,
        });
    }
    Ok(modules)
}

#[allow(clippy::type_complexity)]
fn parse_thread_list(
    file: &[u8],
    stream: &[u8],
) -> Result<(Vec<MinidumpThread>, Vec<(u64, Vec<u8>)>), TraceError> {
    if stream.len() < 4 {
        return Err(TraceError::InvalidMinidump(
            "ThreadListStream shorter than 4 bytes".into(),
        ));
    }
    let count = read_u32_le(stream, 0)? as usize;
    let needed = count
        .checked_mul(MINIDUMP_THREAD_SIZE)
        .and_then(|n| n.checked_add(4))
        .ok_or_else(|| TraceError::InvalidMinidump("ThreadListStream size overflow".into()))?;
    if needed > stream.len() {
        return Err(TraceError::InvalidMinidump(format!(
            "ThreadListStream truncated: need {needed} bytes for {count} threads, got {}",
            stream.len()
        )));
    }

    let mut threads = Vec::with_capacity(count);
    let mut stacks = Vec::new();
    for i in 0..count {
        let base = 4 + i * MINIDUMP_THREAD_SIZE;
        let thread_id = read_u32_le(stream, base)?;
        let suspend_count = read_u32_le(stream, base + 4)?;
        let priority_class = read_u32_le(stream, base + 8)?;
        let priority = read_u32_le(stream, base + 12)?;
        let teb = read_u64_le(stream, base + 16)?;
        let stack_start_va = read_u64_le(stream, base + 24)?;
        let stack_size = read_u32_le(stream, base + 32)?;
        let stack_rva = read_u32_le(stream, base + 36)?;
        let ctx_size = read_u32_le(stream, base + 40)?;
        let ctx_rva = read_u32_le(stream, base + 44)?;

        if stack_size > 0 && stack_rva > 0 {
            if let Ok(stack_bytes) = slice_location(file, stack_rva, stack_size) {
                stacks.push((stack_start_va, stack_bytes.to_vec()));
            }
        }

        let context = if ctx_size > 0 && ctx_rva > 0 {
            let ctx_bytes = slice_location(file, ctx_rva, ctx_size)?;
            Some(ContextAmd64::parse(ctx_bytes)?)
        } else {
            None
        };

        threads.push(MinidumpThread {
            thread_id,
            suspend_count,
            priority_class,
            priority,
            teb,
            stack_start_va,
            stack_size,
            context,
        });
    }

    Ok((threads, stacks))
}

fn parse_memory_list(file: &[u8], stream: &[u8]) -> Result<Vec<(u64, Vec<u8>)>, TraceError> {
    if stream.len() < 4 {
        return Err(TraceError::InvalidMinidump(
            "MemoryListStream shorter than 4 bytes".into(),
        ));
    }
    let count = read_u32_le(stream, 0)? as usize;
    let needed = count
        .checked_mul(MINIDUMP_MEMORY_DESCRIPTOR_SIZE)
        .and_then(|n| n.checked_add(4))
        .ok_or_else(|| TraceError::InvalidMinidump("MemoryListStream size overflow".into()))?;
    if needed > stream.len() {
        return Err(TraceError::InvalidMinidump(format!(
            "MemoryListStream truncated: need {needed} bytes for {count} ranges, got {}",
            stream.len()
        )));
    }

    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let base = 4 + i * MINIDUMP_MEMORY_DESCRIPTOR_SIZE;
        let start_va = read_u64_le(stream, base)?;
        let data_size = read_u32_le(stream, base + 8)?;
        let data_rva = read_u32_le(stream, base + 12)?;
        if data_size == 0 {
            continue;
        }
        let slice = slice_location(file, data_rva, data_size)?;
        out.push((start_va, slice.to_vec()));
    }
    Ok(out)
}

fn parse_memory64_list(file: &[u8], stream: &[u8]) -> Result<Vec<(u64, Vec<u8>)>, TraceError> {
    if stream.len() < 16 {
        return Err(TraceError::InvalidMinidump(
            "Memory64ListStream shorter than 16 bytes".into(),
        ));
    }
    let count_u64 = read_u64_le(stream, 0)?;
    let count = usize::try_from(count_u64).map_err(|_| {
        TraceError::InvalidMinidump("Memory64ListStream range count overflow".into())
    })?;
    let mut cur_file_rva = read_u64_le(stream, 8)?;

    let needed = count
        .checked_mul(MINIDUMP_MEMORY_DESCRIPTOR64_SIZE)
        .and_then(|n| n.checked_add(16))
        .ok_or_else(|| TraceError::InvalidMinidump("Memory64ListStream size overflow".into()))?;
    if needed > stream.len() {
        return Err(TraceError::InvalidMinidump(format!(
            "Memory64ListStream truncated: need {needed} bytes for {count} ranges, got {}",
            stream.len()
        )));
    }

    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let base = 16 + i * MINIDUMP_MEMORY_DESCRIPTOR64_SIZE;
        let start_va = read_u64_le(stream, base)?;
        let data_size = read_u64_le(stream, base + 8)?;
        let start_off = usize::try_from(cur_file_rva).map_err(|_| {
            TraceError::InvalidMinidump("Memory64ListStream file offset overflow".into())
        })?;
        let size_usize = usize::try_from(data_size).map_err(|_| {
            TraceError::InvalidMinidump("Memory64ListStream range size overflow".into())
        })?;
        let end_off = start_off.checked_add(size_usize).ok_or_else(|| {
            TraceError::InvalidMinidump("Memory64ListStream range end overflow".into())
        })?;
        if end_off > file.len() {
            return Err(TraceError::InvalidMinidump(format!(
                "Memory64ListStream range {i} [{start_off}..{end_off}) exceeds file length {}",
                file.len()
            )));
        }
        if size_usize > 0 {
            out.push((start_va, file[start_off..end_off].to_vec()));
        }
        cur_file_rva = cur_file_rva.checked_add(data_size).ok_or_else(|| {
            TraceError::InvalidMinidump("Memory64ListStream cursor overflow".into())
        })?;
    }
    Ok(out)
}

fn parse_exception_stream(file: &[u8], stream: &[u8]) -> Result<MinidumpException, TraceError> {
    if stream.len() < MINIDUMP_EXCEPTION_STREAM_SIZE {
        return Err(TraceError::InvalidMinidump(format!(
            "ExceptionStream too small: {} bytes (need {})",
            stream.len(),
            MINIDUMP_EXCEPTION_STREAM_SIZE
        )));
    }
    let thread_id = read_u32_le(stream, 0)?;
    let exception_code = read_u32_le(stream, 8)?;
    let exception_flags = read_u32_le(stream, 12)?;
    let exception_address = read_u64_le(stream, 24)?;
    let num_params = (read_u32_le(stream, 32)? as usize).min(15);

    let mut parameters = Vec::with_capacity(num_params);
    for i in 0..num_params {
        parameters.push(read_u64_le(stream, 40 + i * 8)?);
    }

    let ctx_size = read_u32_le(stream, 160)?;
    let ctx_rva = read_u32_le(stream, 164)?;
    let context = if ctx_size > 0 && ctx_rva > 0 {
        let ctx_bytes = slice_location(file, ctx_rva, ctx_size)?;
        Some(ContextAmd64::parse(ctx_bytes)?)
    } else {
        None
    };

    Ok(MinidumpException {
        thread_id,
        exception_code,
        exception_flags,
        exception_address,
        parameters,
        context,
    })
}

fn read_minidump_string(file: &[u8], rva: u32) -> Result<String, TraceError> {
    let start = rva as usize;
    let len_bytes = read_u32_le(file, start)? as usize;
    let str_start = start
        .checked_add(4)
        .ok_or_else(|| TraceError::InvalidMinidump("MINIDUMP_STRING offset overflow".into()))?;
    let str_end = str_start
        .checked_add(len_bytes)
        .ok_or_else(|| TraceError::InvalidMinidump("MINIDUMP_STRING length overflow".into()))?;
    if str_end > file.len() {
        return Err(TraceError::InvalidMinidump(format!(
            "MINIDUMP_STRING [{str_start}..{str_end}) exceeds file length {}",
            file.len()
        )));
    }
    let raw = &file[str_start..str_end];
    let mut units: Vec<u16> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect();
    while units.last() == Some(&0) {
        units.pop();
    }
    Ok(String::from_utf16_lossy(&units))
}

fn slice_location(file: &[u8], rva: u32, size: u32) -> Result<&[u8], TraceError> {
    let start = rva as usize;
    let end = start
        .checked_add(size as usize)
        .ok_or_else(|| TraceError::InvalidMinidump("MINIDUMP_LOCATION overflow".into()))?;
    file.get(start..end).ok_or_else(|| {
        TraceError::InvalidMinidump(format!(
            "MINIDUMP_LOCATION [{start}..{end}) exceeds file length {}",
            file.len()
        ))
    })
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, TraceError> {
    let slice = bytes.get(offset..offset + 4).ok_or_else(|| {
        TraceError::InvalidMinidump(format!("truncated u32 read at offset {offset}"))
    })?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(bytes: &[u8], offset: usize) -> Result<u64, TraceError> {
    let slice = bytes.get(offset..offset + 8).ok_or_else(|| {
        TraceError::InvalidMinidump(format!("truncated u64 read at offset {offset}"))
    })?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_prioritized_preserves_higher_priority_and_coalesces_adjacent() {
        // Priority 2 (lower precedence) spans [0x1000..0x1010) and is inserted BEFORE priority 0.
        // Priority 0 (higher precedence) overrides [0x1004..0x100A).
        // Priority 1 adds an adjacent range [0x1010..0x1014).
        let low = vec![0x22u8; 16];
        let high = vec![0x99u8; 6];
        let adj = vec![0x44u8; 4];

        let mem = MinidumpMemory::from_prioritized(vec![
            (2, 0x1000, low),
            (0, 0x1004, high),
            (1, 0x1010, adj),
            (1, 0x1008, vec![0x55u8; 4]), // overlaps both prio 0 ([8..10)) and prio 2 ([10..12))
        ]);

        assert_eq!(mem.ranges().len(), 1, "adjacent ranges should coalesce");
        let full = mem.read_bytes(0x1000, 20).expect("coalesced 20-byte range");
        assert_eq!(&full[0..4], &[0x22; 4]); // uncovered prefix from prio 2
        assert_eq!(&full[4..10], &[0x99; 6]); // prio 0 beats prio 1 and prio 2
        assert_eq!(&full[10..12], &[0x55; 2]); // prio 1 beats prio 2 in uncovered gap
        assert_eq!(&full[12..16], &[0x22; 4]); // uncovered suffix from prio 2
        assert_eq!(&full[16..20], &[0x44; 4]); // adjacent range coalesced
    }
}
