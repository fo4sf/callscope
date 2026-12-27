//! Clean-room Win64 PE32+ parser, `.pdata`/`.xdata` unwind engine, string scanner,
//! and symbol overlay for `callscope`.

pub mod memory;
pub mod sha256;
pub mod strings;
pub mod symbols;
pub mod unwind;

use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

pub use memory::{
    compute_auto_budget_bytes, current_process_memory_bytes, detect_storage_space,
    detect_system_memory, detected_cpu_threads, format_bytes, LimitedFileWriter,
    MemoryBudgetSnapshot, MemoryGuard, MemoryLimitExceeded, MemoryLimitSpec, MemoryProfile,
    ResourceKind, ResourceWriteError, StorageLimitSpec, StorageSpaceInfo, SystemMemoryInfo, GIB,
    KIB, MIB,
};
pub use sha256::{sha256_bytes, sha256_hex};
pub use strings::StringLiteral;
pub use symbols::SymbolTable;
pub use unwind::{
    reg_name, AddrRange, EhKind, FunctionRecord, RuntimeFunction, UnwindCodeEntry, UnwindInfo,
    UnwindOp, UNW_FLAG_CHAININFO, UNW_FLAG_EHANDLER, UNW_FLAG_NHANDLER, UNW_FLAG_UHANDLER,
    X64_REG_NAMES,
};

/// DOS header magic `"MZ"` (`0x5A4D`).
pub const DOS_MAGIC: u16 = 0x5A4D;
/// PE signature `"PE\0\0"` (`0x00004550`).
pub const PE_SIGNATURE: u32 = 0x0000_4550;
/// PE32+ optional header magic (`0x020B`).
pub const PE32PLUS_MAGIC: u16 = 0x020B;
/// COFF machine type for AMD64 / x86-64 (`0x8664`).
pub const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
/// Optional header `DllCharacteristics` flag indicating Control Flow Guard (`0x4000`).
pub const IMAGE_DLLCHARACTERISTICS_GUARD_CF: u16 = 0x4000;

/// Section characteristic flags (Microsoft PE/COFF specification).
pub const IMAGE_SCN_CNT_CODE: u32 = 0x0000_0020;
pub const IMAGE_SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;
pub const IMAGE_SCN_CNT_UNINITIALIZED_DATA: u32 = 0x0000_0080;
pub const IMAGE_SCN_MEM_DISCARDABLE: u32 = 0x0200_0000;
pub const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
pub const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
pub const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

/// PE data directory indices.
pub const IMAGE_DIRECTORY_ENTRY_EXPORT: usize = 0;
pub const IMAGE_DIRECTORY_ENTRY_IMPORT: usize = 1;
pub const IMAGE_DIRECTORY_ENTRY_RESOURCE: usize = 2;
pub const IMAGE_DIRECTORY_ENTRY_EXCEPTION: usize = 3;
pub const IMAGE_DIRECTORY_ENTRY_SECURITY: usize = 4;
pub const IMAGE_DIRECTORY_ENTRY_BASERELOC: usize = 5;
pub const IMAGE_DIRECTORY_ENTRY_DEBUG: usize = 6;
pub const IMAGE_DIRECTORY_ENTRY_TLS: usize = 9;
pub const IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG: usize = 10;
pub const IMAGE_DIRECTORY_ENTRY_IAT: usize = 12;
pub const IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT: usize = 13;

/// Base relocation type `IMAGE_REL_BASED_DIR64` (`10`).
pub const IMAGE_REL_BASED_DIR64: u16 = 10;

/// Load Config `GuardFlags` bit indicating the image was built with CFG instrumentation.
pub const IMAGE_GUARD_CF_INSTRUMENTED: u32 = 0x0000_0100;

/// Load Config `GuardFlags` bit indicating `GuardCFFunctionTable` (`GFIDS`) is present.
pub const IMAGE_GUARD_CF_FUNCTION_TABLE_PRESENT: u32 = 0x0000_0400;

/// Bit shift for extra per-entry stride bytes in `GuardCFFunctionTable`.
pub const IMAGE_GUARD_CF_FUNCTION_TABLE_SIZE_SHIFT: u32 = 28;

/// Bit mask for extra per-entry stride bytes in `GuardCFFunctionTable`.
pub const IMAGE_GUARD_CF_FUNCTION_TABLE_SIZE_MASK: u32 = 0xF000_0000;

const IMAGE_ORDINAL_FLAG64: u64 = 1u64 << 63;
const MAX_IMPORT_DESCRIPTORS: usize = 4096;
const MAX_THUNKS_PER_DLL: usize = 65_536;

/// Errors returned while loading or parsing a Win64 PE32+ binary or symbol overlay.
#[derive(Debug)]
pub enum PeError {
    Io(std::io::Error),
    TooSmall { needed: usize, actual: usize },
    InvalidDosMagic(u16),
    InvalidPeSignature(u32),
    InvalidOptionalMagic(u16),
    UnsupportedMachine(u16),
    InvalidSectionTable(String),
    CorruptStructure(String),
    SymbolParse(String),
}

impl fmt::Display for PeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PeError::Io(e) => write!(f, "I/O error: {e}"),
            PeError::TooSmall { needed, actual } => {
                write!(f, "PE buffer too small: need {needed} bytes, got {actual}")
            }
            PeError::InvalidDosMagic(m) => {
                write!(f, "invalid DOS magic: expected 0x5A4D (MZ), got 0x{m:04X}")
            }
            PeError::InvalidPeSignature(s) => {
                write!(
                    f,
                    "invalid PE signature: expected 0x00004550 (PE\\0\\0), got 0x{s:08X}"
                )
            }
            PeError::InvalidOptionalMagic(m) => {
                write!(
                    f,
                    "invalid optional header magic: expected 0x020B (PE32+), got 0x{m:04X}"
                )
            }
            PeError::UnsupportedMachine(m) => {
                write!(
                    f,
                    "unsupported COFF machine: expected 0x8664 (AMD64), got 0x{m:04X}"
                )
            }
            PeError::InvalidSectionTable(msg) => write!(f, "invalid section table: {msg}"),
            PeError::CorruptStructure(msg) => write!(f, "corrupt PE structure: {msg}"),
            PeError::SymbolParse(msg) => write!(f, "symbol overlay parse error: {msg}"),
        }
    }
}

impl std::error::Error for PeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            PeError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for PeError {
    fn from(err: std::io::Error) -> Self {
        PeError::Io(err)
    }
}

/// An 8-byte PE optional header `IMAGE_DATA_DIRECTORY`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DataDirectory {
    pub rva: u32,
    pub size: u32,
}

impl DataDirectory {
    /// True if both `rva` and `size` are non-zero.
    pub const fn is_present(&self) -> bool {
        self.rva != 0 && self.size != 0
    }
}

/// Parsed PE32+ section header metadata.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SectionInfo {
    pub name: String,
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_ptr: u32,
    pub raw_size: u32,
    pub characteristics: u32,
}

impl SectionInfo {
    /// True if `IMAGE_SCN_MEM_EXECUTE` is set.
    pub const fn is_exec(&self) -> bool {
        (self.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0
    }

    /// True if `IMAGE_SCN_MEM_READ` is set.
    pub const fn is_read(&self) -> bool {
        (self.characteristics & IMAGE_SCN_MEM_READ) != 0
    }

    /// True if `IMAGE_SCN_MEM_WRITE` is set.
    pub const fn is_write(&self) -> bool {
        (self.characteristics & IMAGE_SCN_MEM_WRITE) != 0
    }

    /// True if `IMAGE_SCN_MEM_DISCARDABLE` is set.
    pub const fn is_discardable(&self) -> bool {
        (self.characteristics & IMAGE_SCN_MEM_DISCARDABLE) != 0
    }

    /// Virtual mapped size (`virtual_size` if non-zero, otherwise `raw_size`).
    pub const fn mapped_size(&self) -> u32 {
        if self.virtual_size > 0 {
            self.virtual_size
        } else {
            self.raw_size
        }
    }

    /// File-backed byte span inside the virtual section (`min(raw_size, virtual_size)` if `virtual_size > 0`).
    pub const fn file_backed_size(&self) -> u32 {
        if self.virtual_size > 0 && self.virtual_size < self.raw_size {
            self.virtual_size
        } else {
            self.raw_size
        }
    }

    /// Exclusive end RVA (`virtual_address + mapped_size`).
    pub const fn rva_end(&self) -> u32 {
        self.virtual_address.saturating_add(self.mapped_size())
    }

    /// True if `rva` falls within `[virtual_address, virtual_address + mapped_size)`.
    pub const fn contains_rva(&self, rva: u32) -> bool {
        rva >= self.virtual_address && (rva - self.virtual_address) < self.mapped_size()
    }
}

/// An imported symbol from either the standard Import Directory or Delay-Load Import Directory.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ImportEntry {
    pub iat_rva: u32,
    pub dll: String,
    pub name: Option<String>,
    pub ordinal: Option<u16>,
}

impl ImportEntry {
    /// Human-readable `"DLL!Name"` or `"DLL!#Ordinal"` label.
    pub fn display_name(&self) -> String {
        match (&self.name, self.ordinal) {
            (Some(n), _) => format!("{}!{}", self.dll, n),
            (None, Some(ord)) => format!("{}!#{}", self.dll, ord),
            (None, None) => format!("{}!?", self.dll),
        }
    }
}

/// An exported symbol from `IMAGE_DIRECTORY_ENTRY_EXPORT`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ExportEntry {
    pub rva: u32,
    pub name: Option<String>,
    pub ordinal: u16,
    pub forwarder: Option<String>,
}

/// Compact serializable summary of a parsed PE32+ image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeSummary {
    pub image_base: u64,
    pub size_of_image: u32,
    pub entry_point_rva: u32,
    pub timestamp: u32,
    pub section_count: usize,
    pub import_count: usize,
    pub export_count: usize,
    pub reloc_dir64_count: usize,
    pub runtime_function_count: usize,
    pub function_count: usize,
    pub chained_chunk_count: usize,
    pub string_count: usize,
    /// True if `DllCharacteristics` advertises `IMAGE_DLLCHARACTERISTICS_GUARD_CF` (`0x4000`).
    #[serde(default)]
    pub guard_cf: bool,
}

/// Parsed Win64 PE32+ image with pre-indexed sections, imports, exports, `DIR64` relocations,
/// `.pdata`/`.xdata` unwind metadata, global `UNW_FLAG_CHAININFO`-inverted functions, and strings.
#[derive(Debug, Clone)]
pub struct Pe64 {
    bytes: Vec<u8>,
    pub image_base: u64,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub entry_point_rva: u32,
    pub timestamp: u32,
    pub characteristics: u16,
    pub subsystem: u16,
    pub dll_characteristics: u16,
    pub data_directories: Vec<DataDirectory>,
    pub sections: Vec<SectionInfo>,
    pub imports: Vec<ImportEntry>,
    pub import_by_iat: HashMap<u32, usize>,
    pub exports: Vec<ExportEntry>,
    pub export_by_rva: HashMap<u32, Vec<usize>>,
    pub relocs_dir64: Vec<u32>,
    pub runtime_functions: Vec<RuntimeFunction>,
    pub functions: Vec<FunctionRecord>,
    pub strings: Vec<StringLiteral>,
    pub strings_by_rva: HashMap<u32, usize>,
    /// RVA of `IMAGE_LOAD_CONFIG_DIRECTORY64.GuardCFCheckFunctionPointer` (when present).
    pub guard_cf_check_fptr_rva: Option<u32>,
    /// RVA of `IMAGE_LOAD_CONFIG_DIRECTORY64.GuardCFDispatchFunctionPointer` (when present).
    pub guard_cf_dispatch_fptr_rva: Option<u32>,
    /// Value of `IMAGE_LOAD_CONFIG_DIRECTORY64.GuardFlags` (when present).
    pub guard_flags: Option<u32>,
    /// Sorted, deduplicated executable RVAs listed in `GuardCFFunctionTable` (`GFIDS`).
    pub guard_cf_function_rvas: Vec<u32>,
    rf_prefix_max_end: Vec<u32>,
    chunk_index: Vec<(AddrRange, usize)>,
    chunk_prefix_max_end: Vec<u32>,
    section_entropies: Vec<OnceLock<f64>>,
    section_packed: Vec<OnceLock<Option<String>>>,
    #[cfg(test)]
    entropy_computes: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl Pe64 {
    /// Open and parse a PE32+ file from disk.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, PeError> {
        let bytes = fs::read(path.as_ref())?;
        Self::from_bytes(bytes)
    }

    /// Parse a Win64 PE32+ image from an in-memory byte vector.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, PeError> {
        if bytes.len() < 0x40 {
            return Err(PeError::TooSmall {
                needed: 0x40,
                actual: bytes.len(),
            });
        }

        let dos_magic = read_u16_at(&bytes, 0)?;
        if dos_magic != DOS_MAGIC {
            return Err(PeError::InvalidDosMagic(dos_magic));
        }

        let e_lfanew = read_u32_at(&bytes, 0x3C)? as usize;
        let coff_end = e_lfanew.checked_add(24).ok_or_else(|| {
            PeError::CorruptStructure("e_lfanew integer overflow".into())
        })?;
        if coff_end > bytes.len() {
            return Err(PeError::TooSmall {
                needed: coff_end,
                actual: bytes.len(),
            });
        }

        let pe_sig = read_u32_at(&bytes, e_lfanew)?;
        if pe_sig != PE_SIGNATURE {
            return Err(PeError::InvalidPeSignature(pe_sig));
        }

        // COFF File Header (20 bytes at e_lfanew + 4)
        let coff = e_lfanew + 4;
        let machine = read_u16_at(&bytes, coff)?;
        if machine != IMAGE_FILE_MACHINE_AMD64 {
            return Err(PeError::UnsupportedMachine(machine));
        }
        let number_of_sections = read_u16_at(&bytes, coff + 2)? as usize;
        let timestamp = read_u32_at(&bytes, coff + 4)?;
        let ptr_to_symtab = read_u32_at(&bytes, coff + 8)?;
        let num_symbols = read_u32_at(&bytes, coff + 12)?;
        let size_of_opt = read_u16_at(&bytes, coff + 16)? as usize;
        let characteristics = read_u16_at(&bytes, coff + 18)?;

        // Optional Header (PE32+ minimum 112 bytes before data directories)
        let opt = e_lfanew + 24;
        if size_of_opt < 112 {
            return Err(PeError::CorruptStructure(format!(
                "optional header too small for PE32+: {size_of_opt} < 112"
            )));
        }
        let opt_end = opt.checked_add(size_of_opt).ok_or_else(|| {
            PeError::CorruptStructure("optional header size overflow".into())
        })?;
        if opt_end > bytes.len() {
            return Err(PeError::TooSmall {
                needed: opt_end,
                actual: bytes.len(),
            });
        }

        let opt_magic = read_u16_at(&bytes, opt)?;
        if opt_magic != PE32PLUS_MAGIC {
            return Err(PeError::InvalidOptionalMagic(opt_magic));
        }

        let entry_point_rva = read_u32_at(&bytes, opt + 16)?;
        let image_base = read_u64_at(&bytes, opt + 24)?;
        let size_of_image = read_u32_at(&bytes, opt + 56)?;
        let size_of_headers = read_u32_at(&bytes, opt + 60)?;
        let subsystem = read_u16_at(&bytes, opt + 68)?;
        let dll_characteristics = read_u16_at(&bytes, opt + 70)?;
        let num_rva_and_sizes = read_u32_at(&bytes, opt + 108)? as usize;

        let max_dirs_in_opt = (size_of_opt - 112) / 8;
        let dir_count = num_rva_and_sizes.min(max_dirs_in_opt).min(16);
        let mut data_directories = Vec::with_capacity(dir_count);
        for i in 0..dir_count {
            let d_off = opt + 112 + i * 8;
            let rva = read_u32_at(&bytes, d_off)?;
            let size = read_u32_at(&bytes, d_off + 4)?;
            data_directories.push(DataDirectory { rva, size });
        }

        // Section Table (40 bytes per section starting right after Optional Header)
        let sec_table_start = opt_end;
        let sec_table_bytes = number_of_sections.checked_mul(40).ok_or_else(|| {
            PeError::InvalidSectionTable("section table size overflow".into())
        })?;
        let sec_table_end = sec_table_start.checked_add(sec_table_bytes).ok_or_else(|| {
            PeError::InvalidSectionTable("section table end overflow".into())
        })?;
        if sec_table_end > bytes.len() {
            return Err(PeError::InvalidSectionTable(format!(
                "section table ends at 0x{sec_table_end:x}, beyond file size 0x{:x}",
                bytes.len()
            )));
        }

        // Optional COFF string table (for GNU ld `/N` long section names).
        let coff_strtab_off = if ptr_to_symtab != 0 && num_symbols != 0 {
            (ptr_to_symtab as usize).checked_add((num_symbols as usize).saturating_mul(18))
        } else {
            None
        };

        let mut sections = Vec::with_capacity(number_of_sections);
        for i in 0..number_of_sections {
            let s_off = sec_table_start + i * 40;
            let name = decode_section_name(&bytes, s_off, coff_strtab_off);
            let virtual_size = read_u32_at(&bytes, s_off + 8)?;
            let virtual_address = read_u32_at(&bytes, s_off + 12)?;
            let raw_size = read_u32_at(&bytes, s_off + 16)?;
            let raw_ptr = read_u32_at(&bytes, s_off + 20)?;
            let sec_chars = read_u32_at(&bytes, s_off + 36)?;
            sections.push(SectionInfo {
                name,
                virtual_address,
                virtual_size,
                raw_ptr,
                raw_size,
                characteristics: sec_chars,
            });
        }

        let section_count = sections.len();
        let section_entropies = (0..section_count).map(|_| OnceLock::new()).collect();
        let section_packed = (0..section_count).map(|_| OnceLock::new()).collect();

        let mut pe = Self {
            bytes,
            image_base,
            size_of_image,
            size_of_headers,
            entry_point_rva,
            timestamp,
            characteristics,
            subsystem,
            dll_characteristics,
            data_directories,
            sections,
            imports: Vec::new(),
            import_by_iat: HashMap::new(),
            exports: Vec::new(),
            export_by_rva: HashMap::new(),
            relocs_dir64: Vec::new(),
            runtime_functions: Vec::new(),
            functions: Vec::new(),
            strings: Vec::new(),
            strings_by_rva: HashMap::new(),
            guard_cf_check_fptr_rva: None,
            guard_cf_dispatch_fptr_rva: None,
            guard_flags: None,
            guard_cf_function_rvas: Vec::new(),
            rf_prefix_max_end: Vec::new(),
            chunk_index: Vec::new(),
            chunk_prefix_max_end: Vec::new(),
            section_entropies,
            section_packed,
            #[cfg(test)]
            entropy_computes: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        };

        // Parse directories in dependency order:
        // 1. Imports & exports (needed by unwind EH handler classifier).
        pe.parse_imports();
        pe.parse_delay_imports();
        pe.parse_exports();
        // 2. Base relocations (DIR64) & Load Config (Control Flow Guard pointers).
        pe.parse_relocs();
        pe.parse_load_config();
        // 3. .pdata + .xdata unwind metadata & global UNW_FLAG_CHAININFO inversion.
        pe.parse_pdata_and_functions();
        // 4. Read-only ASCII & UTF-16LE string literal scan.
        let (strings, strings_by_rva) = strings::scan_strings(&pe);
        pe.strings = strings;
        pe.strings_by_rva = strings_by_rva;

        Ok(pe)
    }

    /// Raw on-disk PE file bytes.
    pub fn raw_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// True if `DllCharacteristics` sets `IMAGE_DLLCHARACTERISTICS_GUARD_CF` (`0x4000`).
    /// Does not trigger on default CRT Load Config guard pointers when `/guard:cf` is off.
    pub const fn has_guard_cf(&self) -> bool {
        (self.dll_characteristics & IMAGE_DLLCHARACTERISTICS_GUARD_CF) != 0
    }

    /// True if `IMAGE_LOAD_CONFIG_DIRECTORY64.GuardFlags` sets `IMAGE_GUARD_CF_INSTRUMENTED` (`0x100`).
    pub const fn has_guard_cf_instrumented(&self) -> bool {
        match self.guard_flags {
            Some(flags) => (flags & IMAGE_GUARD_CF_INSTRUMENTED) != 0,
            None => false,
        }
    }

    /// Compute `(byte_len, 256-bit four-lane content digest)` over the raw PE image bytes so
    /// two-build tools can detect byte-identical binaries even after unloading the old `Pe64`.
    pub fn content_digest(&self) -> (u64, [u64; 4]) {
        const SEEDS: [u64; 4] = [
            0xcbf2_9ce4_8422_2325,
            0x8422_2325_cbf2_9ce4,
            0x9e37_79b9_7f4a_7c15,
            0xd1b5_4a32_d192_ed03,
        ];
        const PRIMES: [u64; 4] = [
            0x0000_0100_0000_01b3,
            0x0000_0100_0000_01d5,
            0x94d0_49bb_1331_11eb,
            0xbf58_476d_1ce4_e5b9,
        ];
        let mut h = SEEDS;
        let bytes = &self.bytes;
        let (chunks, remainder) = bytes.as_chunks::<8>();
        for &chunk in chunks {
            let word = u64::from_le_bytes(chunk);
            for i in 0..4 {
                h[i] ^= word.rotate_left((i as u32) * 13);
                h[i] = h[i].wrapping_mul(PRIMES[i]);
            }
        }
        for &b in remainder {
            for i in 0..4 {
                h[i] ^= u64::from(b);
                h[i] = h[i].wrapping_mul(PRIMES[i]);
            }
        }
        (bytes.len() as u64, h)
    }

    fn parse_load_config(&mut self) {
        let Some(dir) = self.data_directory(IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG) else {
            return;
        };
        if !dir.is_present() {
            return;
        }
        let Some(cfg_size) = self.read_u32(dir.rva) else {
            return;
        };
        let eff_size = cfg_size;
        // IMAGE_LOAD_CONFIG_DIRECTORY64:
        //   0x70: GuardCFCheckFunctionPointer (u64 VA)
        //   0x78: GuardCFDispatchFunctionPointer (u64 VA)
        //   0x90: GuardFlags (u32)
        if eff_size >= 0x78 {
            if let Some(va) = dir.rva.checked_add(0x70).and_then(|r| self.read_u64(r)) {
                if va != 0 {
                    self.guard_cf_check_fptr_rva = self.va_to_rva(va);
                }
            }
        }
        if eff_size >= 0x80 {
            if let Some(va) = dir.rva.checked_add(0x78).and_then(|r| self.read_u64(r)) {
                if va != 0 {
                    self.guard_cf_dispatch_fptr_rva = self.va_to_rva(va);
                }
            }
        }
        if eff_size >= 0x94 {
            self.guard_flags = dir.rva.checked_add(0x90).and_then(|r| self.read_u32(r));
            if let Some(flags) = self.guard_flags {
                if (flags & IMAGE_GUARD_CF_FUNCTION_TABLE_PRESENT) != 0 {
                    let table_va = dir.rva.checked_add(0x80).and_then(|r| self.read_u64(r));
                    let table_count = dir.rva.checked_add(0x88).and_then(|r| self.read_u64(r));
                    if let (Some(va), Some(raw_count)) = (table_va, table_count) {
                        if va != 0 && raw_count > 0 {
                            let stride = 4usize
                                + (((flags & IMAGE_GUARD_CF_FUNCTION_TABLE_SIZE_MASK)
                                    >> IMAGE_GUARD_CF_FUNCTION_TABLE_SIZE_SHIFT)
                                    as usize);
                            if let Some(table_rva) = self.va_to_rva(va) {
                                if let Some(sec) = self.section_of_rva(table_rva) {
                                    let sec_bytes = self.section_bytes(sec);
                                    if let Some(off) = table_rva.checked_sub(sec.virtual_address) {
                                        let off = off as usize;
                                        if let Some(avail) = sec_bytes.len().checked_sub(off) {
                                            let max_by_section = avail / stride;
                                            let count = (raw_count as usize)
                                                .min(1_000_000)
                                                .min(max_by_section);
                                            let mut rvas = Vec::with_capacity(count.min(4096));
                                            for i in 0..count {
                                                let pos = off + i * stride;
                                                let rva = u32::from_le_bytes([
                                                    sec_bytes[pos],
                                                    sec_bytes[pos + 1],
                                                    sec_bytes[pos + 2],
                                                    sec_bytes[pos + 3],
                                                ]);
                                                if self.is_exec_rva(rva) {
                                                    rvas.push(rva);
                                                }
                                            }
                                            rvas.sort_unstable();
                                            rvas.dedup();
                                            self.guard_cf_function_rvas = rvas;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Shannon entropy threshold (bits/byte, max 8.0) above which an executable section is flagged
/// as potentially encrypted, compressed, or packed (e.g. SteamStub/DRM/UPX).
pub const HIGH_ENTROPY_THRESHOLD: f64 = 7.2;

/// Minimum file-backed byte length before an executable section's entropy triggers a warning.
pub const MIN_ENTROPY_WARN_BYTES: usize = 4096;

/// Compute the base-2 Shannon entropy of `bytes` in `[0.0, 8.0]` bits per byte.
pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn known_packer_section_hint(name: &str) -> Option<&'static str> {
    let lower = name.trim_matches('\0').to_ascii_lowercase();
    match lower.as_str() {
        ".bind" => Some("SteamStub / DRM wrapper"),
        "upx0" | "upx1" | "upx2" | ".upx0" | ".upx1" => Some("UPX packer"),
        ".vmp0" | ".vmp1" | ".vmp2" => Some("VMProtect"),
        ".themida" | ".winlice" => Some("Themida / WinLicense"),
        ".enigma1" | ".enigma2" => Some("Enigma Protector"),
        ".aspack" | ".adata" => Some("ASPack"),
        ".petite" => Some("Petite packer"),
        ".mpress1" | ".mpress2" => Some("MPRESS packer"),
        ".packed" | ".stub" => Some("custom packer / wrapper stub"),
        _ => None,
    }
}

impl Pe64 {
    /// Compute the lowercase hex FIPS 180-4 SHA-256 digest of this PE image's raw bytes.
    ///
    /// Computed lazily on demand so ordinary scans pay zero hashing cost.
    pub fn sha256_hex(&self) -> String {
        sha256_hex(&self.bytes)
    }

    fn section_index(&self, sec: &SectionInfo) -> Option<usize> {
        let idx = self
            .sections
            .iter()
            .position(|s| std::ptr::eq(s, sec))
            .or_else(|| self.sections.iter().position(|s| s == sec))?;
        (idx < self.section_entropies.len() && idx < self.section_packed.len()).then_some(idx)
    }

    fn compute_section_entropy(&self, raw: &[u8]) -> f64 {
        #[cfg(test)]
        self.entropy_computes
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        shannon_entropy(raw)
    }

    fn compute_section_packed(&self, sec: &SectionInfo) -> Option<String> {
        if let Some(hint) = known_packer_section_hint(&sec.name) {
            return Some(format!(
                "section `{}` matches a common wrapper/packer signature ({hint})",
                sec.name
            ));
        }
        let raw = self.section_bytes(sec);
        if sec.is_exec() && raw.len() >= MIN_ENTROPY_WARN_BYTES {
            let ent = self.section_entropy(sec);
            if ent >= HIGH_ENTROPY_THRESHOLD {
                return Some(format!(
                    "executable section `{}` has high entropy ({ent:.2} bits/byte >= {HIGH_ENTROPY_THRESHOLD:.2})",
                    sec.name
                ));
            }
        }
        None
    }

    /// Return `Some(reason)` if `self.sections[idx]` matches a known wrapper/packer section name
    /// OR is an executable section with high entropy (`>= HIGH_ENTROPY_THRESHOLD` over at least
    /// `MIN_ENTROPY_WARN_BYTES` bytes). Results are lazily cached per section so repeated
    /// unpacked-section checks allocate nothing.
    ///
    /// Returns `None` if `idx` is out of bounds for `self.sections` or the internal cache (e.g. if
    /// `pub sections` was mutated after parsing).
    pub fn is_section_packed_at(&self, idx: usize) -> Option<&str> {
        let sec = self.sections.get(idx)?;
        let cell = self.section_packed.get(idx)?;
        cell.get_or_init(|| self.compute_section_packed(sec))
            .as_deref()
    }

    /// Return `Some(reason)` if `sec` matches a known wrapper/packer section name OR is an
    /// executable section with high entropy (`>= HIGH_ENTROPY_THRESHOLD` over at least
    /// `MIN_ENTROPY_WARN_BYTES` bytes).
    pub fn is_section_likely_packed(&self, sec: &SectionInfo) -> Option<String> {
        if let Some(idx) = self.section_index(sec) {
            return self.is_section_packed_at(idx).map(str::to_owned);
        }
        self.compute_section_packed(sec)
    }

    /// Return the base-2 Shannon entropy (bits/byte, `0.0..=8.0`) of `sec`'s file-backed bytes.
    pub fn section_entropy(&self, sec: &SectionInfo) -> f64 {
        if let Some(idx) = self.section_index(sec) {
            let cached_sec = &self.sections[idx];
            return *self.section_entropies[idx]
                .get_or_init(|| self.compute_section_entropy(self.section_bytes(cached_sec)));
        }
        self.compute_section_entropy(self.section_bytes(sec))
    }

    /// Return the highest Shannon entropy across all non-empty executable sections (or `0.0`).
    pub fn max_exec_entropy(&self) -> f64 {
        self.sections
            .iter()
            .filter(|s| s.is_exec())
            .map(|s| self.section_entropy(s))
            .fold(0.0f64, f64::max)
    }

    /// Inspect executable section entropy and section names for signs of encryption, DRM
    /// wrapping (e.g. SteamStub `.bind`), or binary packing.
    pub fn detect_packing_warnings(&self) -> Vec<String> {
        let mut warnings = Vec::new();
        let exec_bytes: usize = self
            .sections
            .iter()
            .filter(|s| s.is_exec())
            .map(|s| self.section_bytes(s).len())
            .sum();
        for sec in &self.sections {
            let raw = self.section_bytes(sec);
            if sec.is_exec() && raw.len() >= MIN_ENTROPY_WARN_BYTES {
                let ent = self.section_entropy(sec);
                if ent >= HIGH_ENTROPY_THRESHOLD && raw.len() < exec_bytes / 20 {
                    // E.g. the SteamStub `.bind` loader next to a large, readable `.text`.
                    warnings.push(format!(
                        "small executable section `{}` has high entropy ({ent:.2} bits/byte >= {HIGH_ENTROPY_THRESHOLD:.2}) but holds only {:.1}% of the code; that section may be encrypted or packed, other sections are judged separately",
                        sec.name,
                        raw.len() as f64 * 100.0 / exec_bytes as f64
                    ));
                } else if ent >= HIGH_ENTROPY_THRESHOLD {
                    warnings.push(format!(
                        "executable section `{}` has high entropy ({ent:.2} bits/byte >= {HIGH_ENTROPY_THRESHOLD:.2}); code may be encrypted, compressed, or packed and static call analysis may be incomplete",
                        sec.name
                    ));
                }
            }
            if let Some(hint) = known_packer_section_hint(&sec.name) {
                warnings.push(format!(
                    "section `{}` matches a common wrapper/packer signature ({hint}); static disassembly may not reflect runtime unpacked code",
                    sec.name
                ));
            }
        }
        warnings
    }
}

impl Pe64 {
    /// Return a serializable summary of this PE image.
    pub fn summary(&self) -> PeSummary {
        let chained_chunk_count = self
            .functions
            .iter()
            .map(|f| f.chunks.len().saturating_sub(1))
            .sum();
        PeSummary {
            image_base: self.image_base,
            size_of_image: self.size_of_image,
            entry_point_rva: self.entry_point_rva,
            timestamp: self.timestamp,
            section_count: self.sections.len(),
            import_count: self.imports.len(),
            export_count: self.exports.len(),
            reloc_dir64_count: self.relocs_dir64.len(),
            runtime_function_count: self.runtime_functions.len(),
            function_count: self.functions.len(),
            chained_chunk_count,
            string_count: self.strings.len(),
            guard_cf: self.has_guard_cf(),
        }
    }

    /// Return the data directory at `index`, if present in the optional header.
    pub fn data_directory(&self, index: usize) -> Option<DataDirectory> {
        self.data_directories.get(index).copied()
    }

    /// True if `rva < size_of_image`.
    pub const fn contains_rva(&self, rva: u32) -> bool {
        rva < self.size_of_image
    }

    /// Convert a virtual address (VA) within `[image_base, image_base + size_of_image)` to an RVA.
    pub fn va_to_rva(&self, va: u64) -> Option<u32> {
        if va < self.image_base {
            return None;
        }
        let delta = va - self.image_base;
        if delta >= self.size_of_image as u64 {
            return None;
        }
        u32::try_from(delta).ok()
    }

    /// Convert an RVA to a preferred-base virtual address (VA).
    pub const fn rva_to_va(&self, rva: u32) -> u64 {
        self.image_base.wrapping_add(rva as u64)
    }

    /// Find the index in `self.sections` whose virtual range contains `rva`.
    pub fn section_index_of_rva(&self, rva: u32) -> Option<usize> {
        self.sections.iter().position(|s| s.contains_rva(rva))
    }

    /// Find the section whose virtual range contains `rva`.
    pub fn section_of_rva(&self, rva: u32) -> Option<&SectionInfo> {
        self.section_index_of_rva(rva)
            .map(|idx| &self.sections[idx])
    }

    /// Find the first section matching `name` exactly (e.g. `".text"`, `".rdata"`).
    pub fn section_by_name(&self, name: &str) -> Option<&SectionInfo> {
        self.sections.iter().find(|s| s.name == name)
    }

    /// All executable sections (`IMAGE_SCN_MEM_EXECUTE`).
    pub fn exec_sections(&self) -> Vec<&SectionInfo> {
        self.sections.iter().filter(|s| s.is_exec()).collect()
    }

    /// All readable, non-executable, non-discardable data sections (e.g. `.rdata`, `.data`).
    pub fn data_sections(&self) -> Vec<&SectionInfo> {
        self.sections
            .iter()
            .filter(|s| s.is_read() && !s.is_exec() && !s.is_discardable())
            .collect()
    }

    /// All read-only, non-writable, non-executable, non-discardable sections (e.g. `.rdata`).
    pub fn rodata_sections(&self) -> Vec<&SectionInfo> {
        self.sections
            .iter()
            .filter(|s| s.is_read() && !s.is_write() && !s.is_exec() && !s.is_discardable())
            .collect()
    }

    /// True if `rva` lies inside an executable section.
    pub fn is_exec_rva(&self, rva: u32) -> bool {
        self.section_of_rva(rva).is_some_and(SectionInfo::is_exec)
    }

    /// True if `rva` lies inside a readable section.
    pub fn is_read_rva(&self, rva: u32) -> bool {
        self.section_of_rva(rva).is_some_and(SectionInfo::is_read)
    }

    /// Return the file-backed raw byte slice of `sec`, bounded by `min(raw_size, virtual_size)`
    /// (when `virtual_size > 0`) and the file length.
    pub fn section_bytes(&self, sec: &SectionInfo) -> &[u8] {
        let start = sec.raw_ptr as usize;
        if start >= self.bytes.len() {
            return &[];
        }
        let max_len = sec.file_backed_size() as usize;
        let end = start.saturating_add(max_len).min(self.bytes.len());
        &self.bytes[start..end]
    }

    /// Translate an RVA to a file offset within the raw PE bytes, or `None` if unmapped / `.bss`.
    pub fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        if let Some(sec) = self.section_of_rva(rva) {
            let rel = rva - sec.virtual_address;
            if rel < sec.file_backed_size() {
                let off = (sec.raw_ptr as usize).checked_add(rel as usize)?;
                if off < self.bytes.len() {
                    return Some(off);
                }
            }
            return None;
        }
        if rva < self.size_of_headers && (rva as usize) < self.bytes.len() {
            return Some(rva as usize);
        }
        None
    }

    /// Return the remaining contiguous file-backed byte slice starting at `rva` within its
    /// containing section (or PE header), never crossing section boundaries.
    fn slice_from_rva(&self, rva: u32) -> Option<&[u8]> {
        if let Some(sec) = self.section_of_rva(rva) {
            let rel = (rva - sec.virtual_address) as usize;
            let backed = sec.file_backed_size() as usize;
            if rel > backed {
                return None;
            }
            let start = (sec.raw_ptr as usize).checked_add(rel)?;
            let sec_end = (sec.raw_ptr as usize)
                .checked_add(backed)?
                .min(self.bytes.len());
            if start <= sec_end {
                return Some(&self.bytes[start..sec_end]);
            }
            return None;
        }
        if rva < self.size_of_headers {
            let start = rva as usize;
            let end = (self.size_of_headers as usize).min(self.bytes.len());
            if start <= end {
                return Some(&self.bytes[start..end]);
            }
        }
        None
    }

    /// Safely slice `len` contiguous bytes starting at `rva` within the containing section.
    pub fn slice_rva(&self, rva: u32, len: usize) -> Option<&[u8]> {
        let rem = self.slice_from_rva(rva)?;
        if len <= rem.len() {
            Some(&rem[..len])
        } else {
            None
        }
    }

    /// Read a little-endian `u8` at `rva`.
    pub fn read_u8(&self, rva: u32) -> Option<u8> {
        self.slice_rva(rva, 1).map(|s| s[0])
    }

    /// Read a little-endian `u16` at `rva`.
    pub fn read_u16(&self, rva: u32) -> Option<u16> {
        self.slice_rva(rva, 2)
            .map(|s| u16::from_le_bytes([s[0], s[1]]))
    }

    /// Read a little-endian `u32` at `rva`.
    pub fn read_u32(&self, rva: u32) -> Option<u32> {
        self.slice_rva(rva, 4)
            .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    /// Read a little-endian `u64` at `rva`.
    pub fn read_u64(&self, rva: u32) -> Option<u64> {
        self.slice_rva(rva, 8)
            .map(|s| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
    }

    /// Read a little-endian `i32` at `rva`.
    pub fn read_i32(&self, rva: u32) -> Option<i32> {
        self.slice_rva(rva, 4)
            .map(|s| i32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    /// Read a little-endian `i64` at `rva`.
    pub fn read_i64(&self, rva: u32) -> Option<i64> {
        self.slice_rva(rva, 8)
            .map(|s| i64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
    }

    /// Read a NUL-terminated C string at `rva` of length at most `max_len` bytes.
    pub fn read_cstr(&self, rva: u32, max_len: usize) -> Option<String> {
        let rem = self.slice_from_rva(rva)?;
        let search_len = rem.len().min(max_len.saturating_add(1));
        let nul_pos = rem[..search_len].iter().position(|&b| b == 0)?;
        if nul_pos > max_len {
            return None;
        }
        Some(String::from_utf8_lossy(&rem[..nul_pos]).into_owned())
    }

    /// Read a NUL-terminated UTF-16LE string at `rva` of length at most `max_chars` UTF-16 code units.
    pub fn read_utf16_str(&self, rva: u32, max_chars: usize) -> Option<String> {
        let rem = self.slice_from_rva(rva)?;
        let max_units = (rem.len() / 2).min(max_chars.saturating_add(1));
        let mut units = Vec::new();
        let mut found_nul = false;
        for i in 0..max_units {
            let u = u16::from_le_bytes([rem[i * 2], rem[i * 2 + 1]]);
            if u == 0 {
                found_nul = true;
                break;
            }
            if units.len() >= max_chars {
                return None;
            }
            units.push(u);
        }
        if !found_nul {
            return None;
        }
        String::from_utf16(&units).ok()
    }

    /// Look up an imported symbol by its IAT slot RVA.
    pub fn import_at_iat(&self, iat_rva: u32) -> Option<&ImportEntry> {
        self.import_by_iat
            .get(&iat_rva)
            .and_then(|&idx| self.imports.get(idx))
    }

    /// Return all exported symbol names pointing to `rva`.
    pub fn export_names_at(&self, rva: u32) -> Vec<&str> {
        self.export_by_rva
            .get(&rva)
            .map(|indices| {
                indices
                    .iter()
                    .filter_map(|&idx| self.exports.get(idx)?.name.as_deref())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Find the first export entry matching `name`.
    pub fn export_by_name(&self, name: &str) -> Option<&ExportEntry> {
        self.exports
            .iter()
            .find(|e| e.name.as_deref() == Some(name))
    }

    /// Fast O(log N) check whether `rva` is a `IMAGE_REL_BASED_DIR64` relocation target.
    pub fn is_dir64_reloc(&self, rva: u32) -> bool {
        self.relocs_dir64.binary_search(&rva).is_ok()
    }

    /// Return a sorted slice of all `DIR64` relocation RVAs in the half-open range `[start_rva, end_rva)`.
    pub fn relocs_in_range(&self, start_rva: u32, end_rva: u32) -> &[u32] {
        if start_rva >= end_rva {
            return &[];
        }
        let lo = self.relocs_dir64.partition_point(|&r| r < start_rva);
        let hi = self.relocs_dir64.partition_point(|&r| r < end_rva);
        &self.relocs_dir64[lo..hi]
    }

    /// Fast O(log N) lookup of the `.pdata` `RuntimeFunction` containing `rva`.
    pub fn runtime_func_containing(&self, rva: u32) -> Option<&RuntimeFunction> {
        let mut idx = self
            .runtime_functions
            .partition_point(|rf| rf.begin_rva <= rva);
        while idx > 0 {
            idx -= 1;
            if self.rf_prefix_max_end[idx] <= rva {
                break;
            }
            let rf = &self.runtime_functions[idx];
            if rf.contains(rva) {
                return Some(rf);
            }
        }
        None
    }

    /// Fast O(log N) lookup of the logical [`FunctionRecord`] containing `rva`
    /// (searches both primary ranges and all chained cold/split chunks).
    pub fn func_containing(&self, rva: u32) -> Option<&FunctionRecord> {
        let mut idx = self.chunk_index.partition_point(|(r, _)| r.start <= rva);
        while idx > 0 {
            idx -= 1;
            if self.chunk_prefix_max_end[idx] <= rva {
                break;
            }
            let (range, func_idx) = self.chunk_index[idx];
            if range.contains(rva) {
                return Some(&self.functions[func_idx]);
            }
        }
        None
    }

    /// Fast O(log N) lookup of a [`FunctionRecord`] by its exact primary entry RVA.
    pub fn func_by_primary(&self, rva: u32) -> Option<&FunctionRecord> {
        self.functions
            .binary_search_by_key(&rva, |f| f.primary_rva)
            .ok()
            .map(|idx| &self.functions[idx])
    }

    /// Decode the `.xdata` [`UnwindInfo`] for a given [`RuntimeFunction`].
    pub fn unwind_for_rf(&self, rf: &RuntimeFunction) -> Option<UnwindInfo> {
        unwind::decode_unwind_for_rf(self, rf)
    }

    /// Decode the full chain of `.xdata` [`UnwindInfo`] records for a [`RuntimeFunction`]
    /// in unwind-application order (`[self, parent, ..., root]`), with cycle protection.
    pub fn unwind_chain_for_rf(&self, rf: &RuntimeFunction) -> Vec<UnwindInfo> {
        unwind::unwind_chain_for_rf(self, rf)
    }

    /// Look up a pre-scanned [`StringLiteral`] starting at `rva`.
    pub fn string_at(&self, rva: u32) -> Option<&StringLiteral> {
        self.strings_by_rva
            .get(&rva)
            .and_then(|&idx| self.strings.get(idx))
    }

    /// Find all pre-scanned strings containing `substr` (case-sensitive).
    pub fn find_strings(&self, substr: &str) -> Vec<&StringLiteral> {
        self.strings
            .iter()
            .filter(|s| s.value.contains(substr))
            .collect()
    }

    /// Find all pre-scanned strings containing `substr` (ASCII case-insensitive).
    pub fn find_strings_ci(&self, substr: &str) -> Vec<&StringLiteral> {
        let needle = substr.to_ascii_lowercase();
        self.strings
            .iter()
            .filter(|s| s.value.to_ascii_lowercase().contains(&needle))
            .collect()
    }

    /// Build a [`SymbolTable`] pre-populated with this PE's `image_base` and export names.
    pub fn symbol_table(&self) -> SymbolTable {
        SymbolTable::from_pe(self)
    }

    fn parse_imports(&mut self) {
        let Some(dir) = self.data_directory(IMAGE_DIRECTORY_ENTRY_IMPORT) else {
            return;
        };
        if !dir.is_present() {
            return;
        }

        for i in 0..MAX_IMPORT_DESCRIPTORS {
            let desc_rva = match dir.rva.checked_add((i * 20) as u32) {
                Some(r) => r,
                None => break,
            };
            let Some(desc) = self.slice_rva(desc_rva, 20) else {
                break;
            };
            let orig_first_thunk = u32::from_le_bytes([desc[0], desc[1], desc[2], desc[3]]);
            let name_rva = u32::from_le_bytes([desc[12], desc[13], desc[14], desc[15]]);
            let first_thunk = u32::from_le_bytes([desc[16], desc[17], desc[18], desc[19]]);

            if orig_first_thunk == 0 && name_rva == 0 && first_thunk == 0 {
                break;
            }
            let dll = self.read_cstr(name_rva, 512).unwrap_or_default();
            let lookup_rva = if orig_first_thunk != 0 {
                orig_first_thunk
            } else {
                first_thunk
            };
            self.parse_thunk_table(&dll, lookup_rva, first_thunk);
        }
    }

    fn parse_delay_imports(&mut self) {
        let Some(dir) = self.data_directory(IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT) else {
            return;
        };
        if !dir.is_present() {
            return;
        }

        for i in 0..MAX_IMPORT_DESCRIPTORS {
            let desc_rva = match dir.rva.checked_add((i * 32) as u32) {
                Some(r) => r,
                None => break,
            };
            let Some(desc) = self.slice_rva(desc_rva, 32) else {
                break;
            };
            let gr_attrs = u32::from_le_bytes([desc[0], desc[1], desc[2], desc[3]]);
            let raw_name = u32::from_le_bytes([desc[4], desc[5], desc[6], desc[7]]);
            let raw_iat = u32::from_le_bytes([desc[12], desc[13], desc[14], desc[15]]);
            let raw_int = u32::from_le_bytes([desc[16], desc[17], desc[18], desc[19]]);

            if raw_name == 0 && raw_iat == 0 && raw_int == 0 {
                break;
            }

            let is_rva = (gr_attrs & 1) != 0;
            let to_rva = |v: u32| -> u32 {
                if v == 0 || is_rva {
                    v
                } else {
                    v.wrapping_sub(self.image_base as u32)
                }
            };

            let name_rva = to_rva(raw_name);
            let iat_rva = to_rva(raw_iat);
            let int_rva = to_rva(raw_int);
            let dll = self.read_cstr(name_rva, 512).unwrap_or_default();
            let lookup_rva = if int_rva != 0 { int_rva } else { iat_rva };
            self.parse_thunk_table(&dll, lookup_rva, iat_rva);
        }
    }

    fn parse_thunk_table(&mut self, dll: &str, lookup_rva: u32, iat_base_rva: u32) {
        if lookup_rva == 0 || iat_base_rva == 0 {
            return;
        }
        for i in 0..MAX_THUNKS_PER_DLL {
            let delta = (i as u32).saturating_mul(8);
            let Some(thunk_rva) = lookup_rva.checked_add(delta) else {
                break;
            };
            let Some(iat_rva) = iat_base_rva.checked_add(delta) else {
                break;
            };
            let Some(thunk) = self.read_u64(thunk_rva) else {
                break;
            };
            if thunk == 0 {
                break;
            }

            let (name, ordinal) = if (thunk & IMAGE_ORDINAL_FLAG64) != 0 {
                (None, Some((thunk & 0xFFFF) as u16))
            } else {
                let hint_name_rva = (thunk & 0x7FFF_FFFF) as u32;
                let sym_name = hint_name_rva
                    .checked_add(2)
                    .and_then(|r| self.read_cstr(r, 1024));
                (sym_name, None)
            };

            let idx = self.imports.len();
            self.imports.push(ImportEntry {
                iat_rva,
                dll: dll.to_string(),
                name,
                ordinal,
            });
            self.import_by_iat.entry(iat_rva).or_insert(idx);
        }
    }

    fn parse_exports(&mut self) {
        let Some(dir) = self.data_directory(IMAGE_DIRECTORY_ENTRY_EXPORT) else {
            return;
        };
        if !dir.is_present() {
            return;
        }
        let Some(hdr) = self.slice_rva(dir.rva, 40) else {
            return;
        };
        let ordinal_base = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);
        let num_functions = u32::from_le_bytes([hdr[20], hdr[21], hdr[22], hdr[23]]) as usize;
        let num_names = u32::from_le_bytes([hdr[24], hdr[25], hdr[26], hdr[27]]) as usize;
        let addr_of_funcs = u32::from_le_bytes([hdr[28], hdr[29], hdr[30], hdr[31]]);
        let addr_of_names = u32::from_le_bytes([hdr[32], hdr[33], hdr[34], hdr[35]]);
        let addr_of_name_ords = u32::from_le_bytes([hdr[36], hdr[37], hdr[38], hdr[39]]);

        // Cap against obviously corrupt counts.
        let num_functions = num_functions.min(262_144);
        let num_names = num_names.min(262_144);

        let mut names_by_eat_idx: HashMap<usize, Vec<String>> = HashMap::new();
        for i in 0..num_names {
            let Some(name_rva) = addr_of_names
                .checked_add((i * 4) as u32)
                .and_then(|r| self.read_u32(r))
            else {
                break;
            };
            let Some(eat_idx) = addr_of_name_ords
                .checked_add((i * 2) as u32)
                .and_then(|r| self.read_u16(r))
            else {
                break;
            };
            if let Some(name) = self.read_cstr(name_rva, 1024) {
                names_by_eat_idx
                    .entry(eat_idx as usize)
                    .or_default()
                    .push(name);
            }
        }

        let dir_end = dir.rva.saturating_add(dir.size);
        for eat_idx in 0..num_functions {
            let Some(func_rva) = addr_of_funcs
                .checked_add((eat_idx * 4) as u32)
                .and_then(|r| self.read_u32(r))
            else {
                break;
            };
            if func_rva == 0 {
                continue;
            }
            let ordinal = ordinal_base.wrapping_add(eat_idx as u32) as u16;
            let is_forwarder = func_rva >= dir.rva && func_rva < dir_end;
            let forwarder = if is_forwarder {
                self.read_cstr(func_rva, 512)
            } else {
                None
            };
            let entry_rva = if is_forwarder { 0 } else { func_rva };

            if let Some(names) = names_by_eat_idx.remove(&eat_idx) {
                for name in names {
                    let idx = self.exports.len();
                    self.exports.push(ExportEntry {
                        rva: entry_rva,
                        name: Some(name),
                        ordinal,
                        forwarder: forwarder.clone(),
                    });
                    if !is_forwarder {
                        self.export_by_rva.entry(entry_rva).or_default().push(idx);
                    }
                }
            } else {
                let idx = self.exports.len();
                self.exports.push(ExportEntry {
                    rva: entry_rva,
                    name: None,
                    ordinal,
                    forwarder,
                });
                if !is_forwarder {
                    self.export_by_rva.entry(entry_rva).or_default().push(idx);
                }
            }
        }
    }

    fn parse_relocs(&mut self) {
        let Some(dir) = self.data_directory(IMAGE_DIRECTORY_ENTRY_BASERELOC) else {
            return;
        };
        if !dir.is_present() {
            return;
        }
        let Some(rem) = self.slice_from_rva(dir.rva) else {
            return;
        };
        let blob = &rem[..rem.len().min(dir.size as usize)];

        let mut relocs = Vec::new();
        let mut pos = 0usize;
        while pos + 8 <= blob.len() {
            let page_rva =
                u32::from_le_bytes([blob[pos], blob[pos + 1], blob[pos + 2], blob[pos + 3]]);
            let block_size = u32::from_le_bytes([
                blob[pos + 4],
                blob[pos + 5],
                blob[pos + 6],
                blob[pos + 7],
            ]) as usize;
            if block_size < 8 || pos.checked_add(block_size).is_none_or(|end| end > blob.len()) {
                break;
            }
            let entry_count = (block_size - 8) / 2;
            for i in 0..entry_count {
                let off = pos + 8 + i * 2;
                let word = u16::from_le_bytes([blob[off], blob[off + 1]]);
                let rtype = word >> 12;
                let roff = (word & 0x0FFF) as u32;
                if rtype == IMAGE_REL_BASED_DIR64 {
                    if let Some(target_rva) = page_rva.checked_add(roff) {
                        relocs.push(target_rva);
                    }
                }
            }
            pos += block_size;
        }

        relocs.sort_unstable();
        relocs.dedup();
        self.relocs_dir64 = relocs;
    }

    fn parse_pdata_and_functions(&mut self) {
        // Prefer IMAGE_DIRECTORY_ENTRY_EXCEPTION; fall back to `.pdata` section if directory is absent.
        let pdata_slice: Option<&[u8]> = self
            .data_directory(IMAGE_DIRECTORY_ENTRY_EXCEPTION)
            .filter(DataDirectory::is_present)
            .and_then(|dir| {
                let rem = self.slice_from_rva(dir.rva)?;
                Some(&rem[..rem.len().min(dir.size as usize)])
            })
            .or_else(|| {
                self.section_by_name(".pdata")
                    .map(|sec| self.section_bytes(sec))
            });

        let mut rfs = Vec::new();
        if let Some(blob) = pdata_slice {
            let count = blob.len() / 12;
            rfs.reserve(count);
            for i in 0..count {
                let off = i * 12;
                let begin_rva = u32::from_le_bytes([
                    blob[off],
                    blob[off + 1],
                    blob[off + 2],
                    blob[off + 3],
                ]);
                let end_rva = u32::from_le_bytes([
                    blob[off + 4],
                    blob[off + 5],
                    blob[off + 6],
                    blob[off + 7],
                ]);
                let unwind_info_rva = u32::from_le_bytes([
                    blob[off + 8],
                    blob[off + 9],
                    blob[off + 10],
                    blob[off + 11],
                ]);
                if begin_rva == 0 && end_rva == 0 {
                    continue;
                }
                if end_rva <= begin_rva {
                    continue;
                }
                rfs.push(RuntimeFunction {
                    begin_rva,
                    end_rva,
                    unwind_info_rva,
                });
            }
        }

        rfs.sort_by_key(|rf| (rf.begin_rva, rf.end_rva));
        let mut rf_prefix_max_end = Vec::with_capacity(rfs.len());
        let mut max_end = 0u32;
        for rf in &rfs {
            if rf.end_rva > max_end {
                max_end = rf.end_rva;
            }
            rf_prefix_max_end.push(max_end);
        }

        self.runtime_functions = rfs;
        self.rf_prefix_max_end = rf_prefix_max_end;

        let rfs_snapshot = self.runtime_functions.clone();
        let (functions, chunk_index, chunk_prefix_max_end) =
            unwind::build_function_table(self, &rfs_snapshot);
        self.functions = functions;
        self.chunk_index = chunk_index;
        self.chunk_prefix_max_end = chunk_prefix_max_end;
    }
}

fn read_u16_at(bytes: &[u8], off: usize) -> Result<u16, PeError> {
    let end = off + 2;
    if end > bytes.len() {
        return Err(PeError::TooSmall {
            needed: end,
            actual: bytes.len(),
        });
    }
    Ok(u16::from_le_bytes([bytes[off], bytes[off + 1]]))
}

fn read_u32_at(bytes: &[u8], off: usize) -> Result<u32, PeError> {
    let end = off + 4;
    if end > bytes.len() {
        return Err(PeError::TooSmall {
            needed: end,
            actual: bytes.len(),
        });
    }
    Ok(u32::from_le_bytes([
        bytes[off],
        bytes[off + 1],
        bytes[off + 2],
        bytes[off + 3],
    ]))
}

fn read_u64_at(bytes: &[u8], off: usize) -> Result<u64, PeError> {
    let end = off + 8;
    if end > bytes.len() {
        return Err(PeError::TooSmall {
            needed: end,
            actual: bytes.len(),
        });
    }
    Ok(u64::from_le_bytes([
        bytes[off],
        bytes[off + 1],
        bytes[off + 2],
        bytes[off + 3],
        bytes[off + 4],
        bytes[off + 5],
        bytes[off + 6],
        bytes[off + 7],
    ]))
}

fn decode_section_name(bytes: &[u8], s_off: usize, coff_strtab_off: Option<usize>) -> String {
    let raw = &bytes[s_off..s_off + 8];
    let nul = raw.iter().position(|&b| b == 0).unwrap_or(8);
    let short = String::from_utf8_lossy(&raw[..nul]).into_owned();
    if let (Some(rest), Some(strtab)) = (short.strip_prefix('/'), coff_strtab_off) {
        if let Ok(offset) = rest.parse::<usize>() {
            if let Some(pos) = strtab.checked_add(offset) {
                if pos < bytes.len() {
                    let tail = &bytes[pos..bytes.len().min(pos + 256)];
                    if let Some(end) = tail.iter().position(|&b| b == 0) {
                        return String::from_utf8_lossy(&tail[..end]).into_owned();
                    }
                }
            }
        }
    }
    short
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal synthetic Win64 PE32+ image builder for exhaustive offline unit testing.
    struct SyntheticPeBuilder {
        image_base: u64,
        entry_point_rva: u32,
        timestamp: u32,
        dirs: [DataDirectory; 16],
        sections: Vec<(String, u32, u32, Vec<u8>)>, // (name, rva, characteristics, data)
    }

    impl SyntheticPeBuilder {
        fn new() -> Self {
            Self {
                image_base: 0x1_4000_0000,
                entry_point_rva: 0x1000,
                timestamp: 0x6500_0001,
                dirs: [DataDirectory::default(); 16],
                sections: Vec::new(),
            }
        }

        fn add_section(&mut self, name: &str, rva: u32, chars: u32, data: Vec<u8>) -> &mut Self {
            self.sections.push((name.to_string(), rva, chars, data));
            self
        }

        fn set_dir(&mut self, idx: usize, rva: u32, size: u32) -> &mut Self {
            self.dirs[idx] = DataDirectory { rva, size };
            self
        }

        fn build(&self) -> Vec<u8> {
            let e_lfanew = 0x80usize;
            let opt_size = 240usize; // 112 + 16 * 8
            let sec_table_off = e_lfanew + 24 + opt_size;
            let sec_table_end = sec_table_off + self.sections.len() * 40;
            let headers_size = align_up(sec_table_end, 0x200);

            let mut file_offsets = Vec::with_capacity(self.sections.len());
            let mut cur_raw = headers_size;
            let mut max_rva = headers_size as u32;

            for (_, rva, _, data) in &self.sections {
                file_offsets.push(cur_raw);
                let raw_sz = align_up(data.len().max(1), 0x200);
                cur_raw += raw_sz;
                let end_rva = align_up((*rva as usize) + data.len().max(1), 0x1000) as u32;
                if end_rva > max_rva {
                    max_rva = end_rva;
                }
            }

            let mut buf = vec![0u8; cur_raw];
            // DOS header
            buf[0..2].copy_from_slice(&DOS_MAGIC.to_le_bytes());
            buf[0x3C..0x40].copy_from_slice(&(e_lfanew as u32).to_le_bytes());

            // PE signature
            buf[e_lfanew..e_lfanew + 4].copy_from_slice(&PE_SIGNATURE.to_le_bytes());

            // COFF header
            let coff = e_lfanew + 4;
            buf[coff..coff + 2].copy_from_slice(&IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
            buf[coff + 2..coff + 4].copy_from_slice(&(self.sections.len() as u16).to_le_bytes());
            buf[coff + 4..coff + 8].copy_from_slice(&self.timestamp.to_le_bytes());
            buf[coff + 16..coff + 18].copy_from_slice(&(opt_size as u16).to_le_bytes());
            buf[coff + 18..coff + 20].copy_from_slice(&0x2022u16.to_le_bytes());

            // Optional header PE32+
            let opt = e_lfanew + 24;
            buf[opt..opt + 2].copy_from_slice(&PE32PLUS_MAGIC.to_le_bytes());
            buf[opt + 16..opt + 20].copy_from_slice(&self.entry_point_rva.to_le_bytes());
            buf[opt + 24..opt + 32].copy_from_slice(&self.image_base.to_le_bytes());
            buf[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
            buf[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
            buf[opt + 56..opt + 60].copy_from_slice(&max_rva.to_le_bytes());
            buf[opt + 60..opt + 64].copy_from_slice(&(headers_size as u32).to_le_bytes());
            buf[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes()); // CUI
            buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
            for (i, d) in self.dirs.iter().enumerate() {
                let off = opt + 112 + i * 8;
                buf[off..off + 4].copy_from_slice(&d.rva.to_le_bytes());
                buf[off + 4..off + 8].copy_from_slice(&d.size.to_le_bytes());
            }

            // Section headers + raw bytes
            for (idx, (name, rva, chars, data)) in self.sections.iter().enumerate() {
                let s_off = sec_table_off + idx * 40;
                let nb = name.as_bytes();
                let nlen = nb.len().min(8);
                buf[s_off..s_off + nlen].copy_from_slice(&nb[..nlen]);
                let raw_ptr = file_offsets[idx];
                let raw_sz = align_up(data.len().max(1), 0x200) as u32;
                buf[s_off + 8..s_off + 12].copy_from_slice(&(data.len() as u32).to_le_bytes());
                buf[s_off + 12..s_off + 16].copy_from_slice(&rva.to_le_bytes());
                buf[s_off + 16..s_off + 20].copy_from_slice(&raw_sz.to_le_bytes());
                buf[s_off + 20..s_off + 24].copy_from_slice(&(raw_ptr as u32).to_le_bytes());
                buf[s_off + 36..s_off + 40].copy_from_slice(&chars.to_le_bytes());
                buf[raw_ptr..raw_ptr + data.len()].copy_from_slice(data);
            }

            buf
        }
    }

    fn align_up(v: usize, align: usize) -> usize {
        (v + align - 1) & !(align - 1)
    }

    fn put_u16(buf: &mut [u8], off: usize, v: u16) {
        buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }

    fn put_u32(buf: &mut [u8], off: usize, v: u32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn put_u64(buf: &mut [u8], off: usize, v: u64) {
        buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }

    #[test]
    fn rejects_invalid_headers() {
        assert!(matches!(Pe64::from_bytes(vec![0; 10]), Err(PeError::TooSmall { .. })));

        let mut bad_dos = vec![0u8; 0x200];
        bad_dos[0..2].copy_from_slice(b"NO");
        assert!(matches!(
            Pe64::from_bytes(bad_dos),
            Err(PeError::InvalidDosMagic(_))
        ));

        let mut b = SyntheticPeBuilder::new();
        b.add_section(".text", 0x1000, IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE, vec![0xC3; 16]);
        let mut raw = b.build();
        // Corrupt PE signature
        raw[0x80] = b'X';
        assert!(matches!(
            Pe64::from_bytes(raw.clone()),
            Err(PeError::InvalidPeSignature(_))
        ));

        // Corrupt machine to x86 (0x014C)
        let mut raw_x86 = b.build();
        raw_x86[0x84..0x86].copy_from_slice(&0x014Cu16.to_le_bytes());
        assert!(matches!(
            Pe64::from_bytes(raw_x86),
            Err(PeError::UnsupportedMachine(0x014C))
        ));

        // Corrupt optional magic to PE32 (0x010B)
        let mut raw_pe32 = b.build();
        raw_pe32[0x98..0x9A].copy_from_slice(&0x010Bu16.to_le_bytes());
        assert!(matches!(
            Pe64::from_bytes(raw_pe32),
            Err(PeError::InvalidOptionalMagic(0x010B))
        ));
    }

    #[test]
    fn parses_sections_rva_va_helpers_and_strings() {
        let mut rdata = vec![0u8; 0x200];
        // ASCII at 0x2000: "CALLSCOPE_ALPHA\0"
        let s1 = b"CALLSCOPE_ALPHA\0";
        rdata[0..s1.len()].copy_from_slice(s1);
        // Short 3-char ASCII right before UTF-16LE (tests the boundary guard!)
        rdata[0x20..0x24].copy_from_slice(b"XYZ\0");
        // UTF-16LE at 0x2024: "WIDE_BETA\0"
        let wide_str = "WIDE_BETA";
        let mut pos = 0x24usize;
        for u in wide_str.encode_utf16() {
            put_u16(&mut rdata, pos, u);
            pos += 2;
        }
        put_u16(&mut rdata, pos, 0);

        // Numeric reads at 0x2080
        put_u32(&mut rdata, 0x80, 0xDEAD_BEEF);
        put_u64(&mut rdata, 0x88, 0x0123_4567_89AB_CDEF);
        rdata[0x90..0x94].copy_from_slice(&(-42i32).to_le_bytes());

        let mut b = SyntheticPeBuilder::new();
        b.add_section(
            ".text",
            0x1000,
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            vec![0x90, 0xC3, 0xCC, 0xCC],
        )
        .add_section(
            ".rdata",
            0x2000,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            rdata,
        )
        .add_section(
            ".data",
            0x3000,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            b"DATA_SECTION_STR\0".to_vec(),
        );

        let pe = Pe64::from_bytes(b.build()).expect("valid PE64");
        assert_eq!(pe.image_base, 0x1_4000_0000);
        assert_eq!(pe.entry_point_rva, 0x1000);
        assert_eq!(pe.timestamp, 0x6500_0001);
        assert_eq!(pe.exec_sections().len(), 1);
        assert_eq!(pe.data_sections().len(), 2);
        assert_eq!(pe.rodata_sections().len(), 1);

        assert_eq!(pe.va_to_rva(0x1_4000_2000), Some(0x2000));
        assert_eq!(pe.va_to_rva(0x1_3FFF_FFFF), None);
        assert_eq!(pe.va_to_rva(0x1_4000_0000 + pe.size_of_image as u64), None);
        assert_eq!(pe.rva_to_va(0x2000), 0x1_4000_2000);

        assert_eq!(pe.read_u8(0x1001), Some(0xC3));
        assert_eq!(pe.read_u32(0x2080), Some(0xDEAD_BEEF));
        assert_eq!(pe.read_u64(0x2088), Some(0x0123_4567_89AB_CDEF));
        assert_eq!(pe.read_i32(0x2090), Some(-42));
        assert_eq!(pe.read_cstr(0x2000, 64).as_deref(), Some("CALLSCOPE_ALPHA"));
        assert_eq!(pe.read_utf16_str(0x2024, 64).as_deref(), Some("WIDE_BETA"));

        // String scanner verification (including the short-ASCII-before-UTF-16LE boundary!)
        assert_eq!(
            pe.string_at(0x2000),
            Some(&StringLiteral {
                rva: 0x2000,
                value: "CALLSCOPE_ALPHA".into(),
                wide: false,
            })
        );
        assert_eq!(
            pe.string_at(0x2024),
            Some(&StringLiteral {
                rva: 0x2024,
                value: "WIDE_BETA".into(),
                wide: true,
            })
        );
        assert!(pe.string_at(0x2022).is_none());
        assert_eq!(pe.find_strings("DATA_SECTION").len(), 1);
        assert_eq!(pe.find_strings_ci("wide_beta").len(), 1);
    }

    #[test]
    fn parses_standard_and_delay_imports_exports_and_dir64_relocs() {
        let mut rdata = vec![0u8; 0x800];
        let rdata_base = 0x2000u32;

        // --- Standard Import Directory at 0x2000 (1 descriptor + null terminator = 40 bytes) ---
        // Descriptor 0: ILT at 0x2040, IAT at 0x2060, DLL name at 0x2080 ("KERNEL32.dll\0")
        put_u32(&mut rdata, 0x00, rdata_base + 0x40); // OriginalFirstThunk
        put_u32(&mut rdata, 0x0C, rdata_base + 0x80); // Name
        put_u32(&mut rdata, 0x10, rdata_base + 0x60); // FirstThunk (IAT)
        // ILT entries: [0] named "CreateFileW" (Hint/Name at 0x20A0), [1] ordinal #42
        put_u64(&mut rdata, 0x40, (rdata_base + 0xA0) as u64);
        put_u64(&mut rdata, 0x48, IMAGE_ORDINAL_FLAG64 | 42);
        put_u64(&mut rdata, 0x50, 0);
        rdata[0x80..0x8D].copy_from_slice(b"KERNEL32.dll\0");
        put_u16(&mut rdata, 0xA0, 7); // hint
        rdata[0xA2..0xAE].copy_from_slice(b"CreateFileW\0");

        // --- Delay Import Directory at 0x2100 (1 descriptor + null = 64 bytes) ---
        put_u32(&mut rdata, 0x100, 1); // grAttrs = dlattrRva
        put_u32(&mut rdata, 0x104, rdata_base + 0x180); // dll name
        put_u32(&mut rdata, 0x10C, rdata_base + 0x160); // delay IAT
        put_u32(&mut rdata, 0x110, rdata_base + 0x140); // delay INT
        put_u64(&mut rdata, 0x140, (rdata_base + 0x1A0) as u64);
        put_u64(&mut rdata, 0x148, 0);
        rdata[0x180..0x18B].copy_from_slice(b"USER32.dll\0");
        put_u16(&mut rdata, 0x1A0, 1);
        rdata[0x1A2..0x1AE].copy_from_slice(b"MessageBoxW\0");

        // --- Export Directory at 0x2200 (size 0x120) ---
        // 3 EAT entries (base ordinal 10):
        //   eat[0] = 0x1010 -> named "Alpha" AND alias "AlphaAlias"
        //   eat[1] = 0x1040 -> ordinal-only (#11)
        //   eat[2] = 0x22C0 (inside export dir!) -> forwarder "NTDLL.RtlZeroMemory", named "FwdZero"
        put_u32(&mut rdata, 0x210, 10); // OrdinalBase
        put_u32(&mut rdata, 0x214, 3); // NumberOfFunctions
        put_u32(&mut rdata, 0x218, 3); // NumberOfNames
        put_u32(&mut rdata, 0x21C, rdata_base + 0x240); // EAT
        put_u32(&mut rdata, 0x220, rdata_base + 0x250); // ENT
        put_u32(&mut rdata, 0x224, rdata_base + 0x260); // EOT
        // EAT
        put_u32(&mut rdata, 0x240, 0x1010);
        put_u32(&mut rdata, 0x244, 0x1040);
        put_u32(&mut rdata, 0x248, rdata_base + 0x2C0);
        // ENT
        put_u32(&mut rdata, 0x250, rdata_base + 0x270); // "Alpha"
        put_u32(&mut rdata, 0x254, rdata_base + 0x280); // "AlphaAlias"
        put_u32(&mut rdata, 0x258, rdata_base + 0x290); // "FwdZero"
        // EOT
        put_u16(&mut rdata, 0x260, 0);
        put_u16(&mut rdata, 0x262, 0);
        put_u16(&mut rdata, 0x264, 2);
        // Strings
        rdata[0x270..0x276].copy_from_slice(b"Alpha\0");
        rdata[0x280..0x28B].copy_from_slice(b"AlphaAlias\0");
        rdata[0x290..0x298].copy_from_slice(b"FwdZero\0");
        rdata[0x2C0..0x2D4].copy_from_slice(b"NTDLL.RtlZeroMemory\0");

        // --- Base Relocations (.reloc at 0x3000) ---
        // Block 1: page 0x2000, size 16 -> DIR64 +0x10, DIR64 +0x28, ABSOLUTE (type 0) +0x00, DIR64 +0x08
        let mut reloc = vec![0u8; 28];
        put_u32(&mut reloc, 0, 0x2000);
        put_u32(&mut reloc, 4, 16);
        put_u16(&mut reloc, 8, (IMAGE_REL_BASED_DIR64 << 12) | 0x010);
        put_u16(&mut reloc, 10, (IMAGE_REL_BASED_DIR64 << 12) | 0x028);
        put_u16(&mut reloc, 12, 0x0000); // padding ABSOLUTE
        put_u16(&mut reloc, 14, (IMAGE_REL_BASED_DIR64 << 12) | 0x008);
        // Block 2: page 0x4000, size 12 -> DIR64 +0x100, HIGHLOW (type 3, ignored) +0x108
        put_u32(&mut reloc, 16, 0x4000);
        put_u32(&mut reloc, 20, 12);
        put_u16(&mut reloc, 24, (IMAGE_REL_BASED_DIR64 << 12) | 0x100);
        put_u16(&mut reloc, 26, (3u16 << 12) | 0x108);

        let mut b = SyntheticPeBuilder::new();
        b.add_section(
            ".text",
            0x1000,
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            vec![0xC3; 0x100],
        )
        .add_section(".rdata", rdata_base, IMAGE_SCN_MEM_READ, rdata)
        .add_section(
            ".reloc",
            0x3000,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_DISCARDABLE,
            reloc,
        )
        .set_dir(IMAGE_DIRECTORY_ENTRY_EXPORT, rdata_base + 0x200, 0x120)
        .set_dir(IMAGE_DIRECTORY_ENTRY_IMPORT, rdata_base, 40)
        .set_dir(IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT, rdata_base + 0x100, 64)
        .set_dir(IMAGE_DIRECTORY_ENTRY_BASERELOC, 0x3000, 28);

        let pe = Pe64::from_bytes(b.build()).expect("valid PE64");

        // Imports (standard + delay)
        assert_eq!(pe.imports.len(), 3);
        let imp0 = pe.import_at_iat(0x2060).expect("CreateFileW IAT");
        assert_eq!(imp0.dll, "KERNEL32.dll");
        assert_eq!(imp0.name.as_deref(), Some("CreateFileW"));
        assert_eq!(imp0.display_name(), "KERNEL32.dll!CreateFileW");

        let imp1 = pe.import_at_iat(0x2068).expect("ordinal IAT");
        assert_eq!(imp1.name, None);
        assert_eq!(imp1.ordinal, Some(42));
        assert_eq!(imp1.display_name(), "KERNEL32.dll!#42");

        let imp2 = pe.import_at_iat(0x2160).expect("delay IAT");
        assert_eq!(imp2.dll, "USER32.dll");
        assert_eq!(imp2.name.as_deref(), Some("MessageBoxW"));

        // Exports (aliases + ordinal-only + forwarder)
        assert_eq!(pe.exports.len(), 4);
        assert_eq!(pe.export_names_at(0x1010), vec!["Alpha", "AlphaAlias"]);
        assert_eq!(pe.export_by_rva.get(&0x1040).map(Vec::len), Some(1));
        let fwd = pe.export_by_name("FwdZero").expect("forwarder export");
        assert_eq!(fwd.forwarder.as_deref(), Some("NTDLL.RtlZeroMemory"));
        assert_eq!(fwd.rva, 0);

        // DIR64 Relocations
        assert_eq!(pe.relocs_dir64, vec![0x2008, 0x2010, 0x2028, 0x4100]);
        assert!(pe.is_dir64_reloc(0x2010));
        assert!(!pe.is_dir64_reloc(0x4108));
        assert_eq!(pe.relocs_in_range(0x2008, 0x2028), &[0x2008, 0x2010]);
        assert_eq!(pe.relocs_in_range(0x2000, 0x3000), &[0x2008, 0x2010, 0x2028]);
    }

    #[test]
    fn decodes_all_unwind_ops_eh_kinds_and_transitive_chaininfo_with_cycle_guard() {
        // .text at 0x1000:
        //   0x1000..0x1080: primary func A (tests ALL 11 UWOP opcodes!)
        //   0x1100..0x1140: cold chunk B -> chains to A
        //   0x1200..0x1230: cold chunk C -> chains to B (transitive -> A!)
        //   0x1300..0x1340: cyclic chunk X -> chains to Y
        //   0x1340..0x1380: cyclic chunk Y -> chains to X (cycle protection!)
        //   0x1400..0x1480: EH func with __CxxFrameHandler3 (via FuncInfo magic)
        //   0x1500..0x1580: EH func with __CxxFrameHandler4 (via IAT JMP thunk!)
        //   0x1600..0x1680: EH func with C_SCOPE_TABLE
        //   0x1700..0x1706: IAT JMP thunk `FF 25 <disp32>` -> IAT slot at 0x2060 (__CxxFrameHandler4)
        let mut text = vec![0x90u8; 0x800];
        // At RVA 0x1700 (offset 0x700): `FF 25 <disp32>` where next RIP = 0x1706, target IAT = 0x2060
        let disp = (0x2060i64 - 0x1706i64) as i32;
        text[0x700] = 0xFF;
        text[0x701] = 0x25;
        text[0x702..0x706].copy_from_slice(&disp.to_le_bytes());

        // .rdata at 0x2000: import table with VCRUNTIME140_1.dll!__CxxFrameHandler4 at IAT 0x2060
        let mut rdata = vec![0u8; 0x200];
        put_u32(&mut rdata, 0x00, 0x2040); // ILT
        put_u32(&mut rdata, 0x0C, 0x2080); // DLL name
        put_u32(&mut rdata, 0x10, 0x2060); // IAT
        put_u64(&mut rdata, 0x40, 0x20A0);
        rdata[0x80..0x93].copy_from_slice(b"VCRUNTIME140_1.dll\0");
        put_u16(&mut rdata, 0xA0, 0);
        rdata[0xA2..0xB5].copy_from_slice(b"__CxxFrameHandler4\0");

        // .xdata at 0x3000
        let mut xdata = vec![0u8; 0x400];
        let xbase = 0x3000u32;

        // 1) UNWIND_INFO for Func A at 0x3000 — exercises ALL 11 UWOP opcodes (21 slots total, odd -> 2B pad):
        //    version=2, flags=0, prolog_size=0x30, frame_reg=5 (rbp), frame_offset=2 (32B)
        let mut u = Vec::<u16>::new();
        let make_code = |off: u8, op: u8, info: u8| -> u16 {
            u16::from_le_bytes([off, (op & 0x0F) | ((info & 0x0F) << 4)])
        };
        // 0: UWOP_EPILOG (1 slot): flags=1, size=6
        u.push(make_code(6, 6, 1));
        // 1: UWOP_PUSH_NONVOL (1 slot): rbx (3)
        u.push(make_code(1, 0, 3));
        // 2: UWOP_ALLOC_SMALL (1 slot): info=3 -> 32 bytes
        u.push(make_code(5, 2, 3));
        // 3: UWOP_ALLOC_LARGE info=0 (2 slots): 64 * 8 = 512 bytes
        u.push(make_code(9, 1, 0));
        u.push(64);
        // 4: UWOP_ALLOC_LARGE info=1 (3 slots): 0x0002_1000 bytes
        u.push(make_code(16, 1, 1));
        u.push(0x1000);
        u.push(0x0002);
        // 5: UWOP_SET_FPREG (1 slot)
        u.push(make_code(20, 3, 0));
        // 6: UWOP_SAVE_NONVOL (2 slots): rsi (6), offset 4 * 8 = 32
        u.push(make_code(24, 4, 6));
        u.push(4);
        // 7: UWOP_SAVE_NONVOL_FAR (3 slots): rdi (7), offset 0x0001_0020
        u.push(make_code(28, 5, 7));
        u.push(0x0020);
        u.push(0x0001);
        // 8: UWOP_SPARE_CODE (3 slots)
        u.push(make_code(30, 7, 0));
        u.push(0);
        u.push(0);
        // 9: UWOP_SAVE_XMM128 (2 slots): xmm6 (6), offset 3 * 16 = 48
        u.push(make_code(34, 8, 6));
        u.push(3);
        // 10: UWOP_SAVE_XMM128_FAR (3 slots): xmm7 (7), offset 0x0001_0100
        u.push(make_code(40, 9, 7));
        u.push(0x0100);
        u.push(0x0001);
        // 11: UWOP_PUSH_MACHFRAME (1 slot): errcode=true (info=1)
        u.push(make_code(44, 10, 1));

        assert_eq!(u.len(), 23); // odd slot count
        xdata[0] = 2u8; // version=2, flags=0
        xdata[1] = 0x30;
        xdata[2] = u.len() as u8;
        xdata[3] = 5u8 | (2u8 << 4); // rbp, offset=2 (32B)
        for (i, &slot) in u.iter().enumerate() {
            put_u16(&mut xdata, 4 + i * 2, slot);
        }

        // 2) Cold chunk B UNWIND_INFO at 0x3080 (UNW_FLAG_CHAININFO -> A)
        xdata[0x80] = 1 | (UNW_FLAG_CHAININFO << 3);
        xdata[0x81] = 0;
        xdata[0x82] = 0;
        xdata[0x83] = 0;
        put_u32(&mut xdata, 0x84, 0x1000);
        put_u32(&mut xdata, 0x88, 0x1080);
        put_u32(&mut xdata, 0x8C, xbase);

        // 3) Cold chunk C UNWIND_INFO at 0x30A0 (UNW_FLAG_CHAININFO -> B, with 1 code so odd padding tested!)
        xdata[0xA0] = 1 | (UNW_FLAG_CHAININFO << 3);
        xdata[0xA1] = 4;
        xdata[0xA2] = 1; // 1 code -> padded to 2 slots (4 bytes), tail at 0xA8
        xdata[0xA3] = 0;
        put_u16(&mut xdata, 0xA4, make_code(4, 2, 0)); // AllocSmall(8)
        put_u32(&mut xdata, 0xA8, 0x1100);
        put_u32(&mut xdata, 0xAC, 0x1140);
        put_u32(&mut xdata, 0xB0, xbase + 0x80);

        // 4) Cyclic X (0x30C0) <-> Y (0x30E0)
        xdata[0xC0] = 1 | (UNW_FLAG_CHAININFO << 3);
        put_u32(&mut xdata, 0xC4, 0x1340);
        put_u32(&mut xdata, 0xC8, 0x1380);
        put_u32(&mut xdata, 0xCC, xbase + 0xE0);

        xdata[0xE0] = 1 | (UNW_FLAG_CHAININFO << 3);
        put_u32(&mut xdata, 0xE4, 0x1300);
        put_u32(&mut xdata, 0xE8, 0x1340);
        put_u32(&mut xdata, 0xEC, xbase + 0xC0);

        // 5) FH3 UNWIND_INFO at 0x3100 (handler 0x1750 unknown static, eh_data -> FuncInfo at 0x3120 with magic 0x19930522)
        xdata[0x100] = 1 | (UNW_FLAG_EHANDLER << 3);
        put_u32(&mut xdata, 0x104, 0x1750);
        put_u32(&mut xdata, 0x108, xbase + 0x120); // FuncInfo RVA
        put_u32(&mut xdata, 0x120, 0x1993_0522); // EH_MAGIC_NUMBER3

        // 6) FH4 UNWIND_INFO at 0x3140 (handler 0x1700 -> IAT JMP thunk to __CxxFrameHandler4!)
        xdata[0x140] = 1 | (UNW_FLAG_EHANDLER << 3);
        put_u32(&mut xdata, 0x144, 0x1700);
        put_u32(&mut xdata, 0x148, xbase + 0x160);

        // 7) C_SCOPE_TABLE UNWIND_INFO at 0x3180 (handler 0x1760 static, 1 scope record inside 0x1600..0x1680)
        xdata[0x180] = 1 | (UNW_FLAG_EHANDLER << 3);
        put_u32(&mut xdata, 0x184, 0x1760);
        put_u32(&mut xdata, 0x188, 1); // count = 1
        put_u32(&mut xdata, 0x18C, 0x1610); // begin
        put_u32(&mut xdata, 0x190, 0x1650); // end
        put_u32(&mut xdata, 0x194, 1); // EXCEPTION_EXECUTE_HANDLER
        put_u32(&mut xdata, 0x198, 0x1654); // target

        // .pdata at 0x4000 (8 RuntimeFunctions, deliberately unsorted to test sorting)
        let rfs_raw: [(u32, u32, u32); 8] = [
            (0x1200, 0x1230, xbase + 0xA0), // C -> B -> A
            (0x1000, 0x1080, xbase),        // A (primary)
            (0x1100, 0x1140, xbase + 0x80), // B -> A
            (0x1300, 0x1340, xbase + 0xC0), // cyclic X
            (0x1340, 0x1380, xbase + 0xE0), // cyclic Y
            (0x1400, 0x1480, xbase + 0x100), // FH3
            (0x1500, 0x1580, xbase + 0x140), // FH4
            (0x1600, 0x1680, xbase + 0x180), // CScopeTable
        ];
        let mut pdata = vec![0u8; rfs_raw.len() * 12];
        for (i, &(beg, end, unw)) in rfs_raw.iter().enumerate() {
            put_u32(&mut pdata, i * 12, beg);
            put_u32(&mut pdata, i * 12 + 4, end);
            put_u32(&mut pdata, i * 12 + 8, unw);
        }

        let mut b = SyntheticPeBuilder::new();
        b.add_section(
            ".text",
            0x1000,
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            text,
        )
        .add_section(".rdata", 0x2000, IMAGE_SCN_MEM_READ, rdata)
        .add_section(".xdata", xbase, IMAGE_SCN_MEM_READ, xdata)
        .add_section(".pdata", 0x4000, IMAGE_SCN_MEM_READ, pdata)
        .set_dir(IMAGE_DIRECTORY_ENTRY_IMPORT, 0x2000, 40)
        .set_dir(IMAGE_DIRECTORY_ENTRY_EXCEPTION, 0x4000, (rfs_raw.len() * 12) as u32);

        let pe = Pe64::from_bytes(b.build()).expect("valid PE64");

        // Verify Func A unwind decoding of ALL 11 opcodes
        let fn_a = pe.func_by_primary(0x1000).expect("Func A");
        let uw = fn_a.unwind.as_ref().expect("Func A unwind");
        assert_eq!(uw.version, 2);
        assert_eq!(uw.prolog_size, 0x30);
        assert_eq!(uw.frame_reg, 5);
        assert_eq!(uw.frame_offset_bytes(), 32);
        assert_eq!(
            uw.codes,
            vec![
                UnwindCodeEntry { code_offset: 6, op: UnwindOp::Epilog { flags: 1, size: 6 } },
                UnwindCodeEntry { code_offset: 1, op: UnwindOp::PushNonvol(3) },
                UnwindCodeEntry { code_offset: 5, op: UnwindOp::AllocSmall(32) },
                UnwindCodeEntry { code_offset: 9, op: UnwindOp::AllocLarge(512) },
                UnwindCodeEntry { code_offset: 16, op: UnwindOp::AllocLarge(0x0002_1000) },
                UnwindCodeEntry { code_offset: 20, op: UnwindOp::SetFpReg },
                UnwindCodeEntry { code_offset: 24, op: UnwindOp::SaveNonvol { reg: 6, offset: 32 } },
                UnwindCodeEntry {
                    code_offset: 28,
                    op: UnwindOp::SaveNonvolFar { reg: 7, offset: 0x0001_0020 }
                },
                UnwindCodeEntry { code_offset: 30, op: UnwindOp::SpareCode },
                UnwindCodeEntry { code_offset: 34, op: UnwindOp::SaveXmm128 { reg: 6, offset: 48 } },
                UnwindCodeEntry {
                    code_offset: 40,
                    op: UnwindOp::SaveXmm128Far { reg: 7, offset: 0x0001_0100 }
                },
                UnwindCodeEntry { code_offset: 44, op: UnwindOp::PushMachFrame(true) },
            ]
        );
        assert_eq!(uw.pushed_nonvol_regs(), vec![3]);
        assert_eq!(uw.stack_alloc_bytes(), 8 + 32 + 512 + 0x0002_1000);

        // Verify transitive UNW_FLAG_CHAININFO inversion: A owns [0x1000..0x1080, 0x1100..0x1140, 0x1200..0x1230]
        assert_eq!(
            fn_a.chunks,
            vec![
                AddrRange::new(0x1000, 0x1080),
                AddrRange::new(0x1100, 0x1140),
                AddrRange::new(0x1200, 0x1230),
            ]
        );
        assert!(fn_a.has_cold_chunks());
        assert_eq!(fn_a.total_size(), 0x80 + 0x40 + 0x30);
        // Lookup inside cold chunk C maps straight back to primary Func A!
        assert_eq!(pe.func_containing(0x1210).map(|f| f.primary_rva), Some(0x1000));
        assert_eq!(pe.func_containing(0x1120).map(|f| f.primary_rva), Some(0x1000));
        assert!(pe.func_containing(0x1090).is_none());

        // Verify unwind chain for cold chunk C: [C, B, A]
        let rf_c = pe.runtime_func_containing(0x1210).expect("RF C");
        assert_eq!(rf_c.begin_rva, 0x1200);
        let chain = pe.unwind_chain_for_rf(rf_c);
        assert_eq!(chain.len(), 3);
        assert_eq!(chain[0].codes, vec![UnwindCodeEntry { code_offset: 4, op: UnwindOp::AllocSmall(8) }]);
        assert!(chain[1].is_chained());
        assert!(!chain[2].is_chained());

        // Verify cycle protection didn't hang and preserved cyclic code discoverability
        assert!(pe.func_containing(0x1310).is_some());
        let rf_x = pe.runtime_func_containing(0x1310).expect("RF X");
        assert_eq!(pe.unwind_chain_for_rf(rf_x).len(), 2);

        // Verify EH handler classifications
        let fn_fh3 = pe.func_by_primary(0x1400).expect("FH3");
        assert_eq!(fn_fh3.unwind.as_ref().unwrap().eh_kind, EhKind::CxxFrameHandler3);
        let fn_fh4 = pe.func_by_primary(0x1500).expect("FH4");
        assert_eq!(fn_fh4.unwind.as_ref().unwrap().eh_kind, EhKind::CxxFrameHandler4);
        let fn_seh = pe.func_by_primary(0x1600).expect("SEH");
        assert_eq!(fn_seh.unwind.as_ref().unwrap().eh_kind, EhKind::CScopeTable);

        // Verify serde roundtrip of key public API structs
        let json = serde_json::to_string(fn_a).expect("serialize FunctionRecord");
        let roundtrip: FunctionRecord = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(&roundtrip, fn_a);
    }

    #[test]
    fn symbol_table_loads_all_formats_and_falls_back_to_exports() {
        // Minimal PE with one export at 0x1000 ("ExportedInit") and one at 0x1050 ("ExportedOnly")
        let mut rdata = vec![0u8; 0x100];
        put_u32(&mut rdata, 0x10, 1);
        put_u32(&mut rdata, 0x14, 2);
        put_u32(&mut rdata, 0x18, 2);
        put_u32(&mut rdata, 0x1C, 0x2040);
        put_u32(&mut rdata, 0x20, 0x2050);
        put_u32(&mut rdata, 0x24, 0x2060);
        put_u32(&mut rdata, 0x40, 0x1000);
        put_u32(&mut rdata, 0x44, 0x1050);
        put_u32(&mut rdata, 0x50, 0x2070);
        put_u32(&mut rdata, 0x54, 0x2080);
        put_u16(&mut rdata, 0x60, 0);
        put_u16(&mut rdata, 0x62, 1);
        rdata[0x70..0x7D].copy_from_slice(b"ExportedInit\0");
        rdata[0x80..0x8D].copy_from_slice(b"ExportedOnly\0");

        let mut b = SyntheticPeBuilder::new();
        b.add_section(".text", 0x1000, IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE, vec![0xC3; 0x100])
            .add_section(".rdata", 0x2000, IMAGE_SCN_MEM_READ, rdata)
            .set_dir(IMAGE_DIRECTORY_ENTRY_EXPORT, 0x2000, 0x100);
        let pe = Pe64::from_bytes(b.build()).expect("valid PE");

        let mut syms = pe.symbol_table();
        assert_eq!(syms.name_at(0x1000), Some("ExportedInit"));
        assert_eq!(syms.name_at(0x1050), Some("ExportedOnly"));
        assert_eq!(syms.rva_by_name("ExportedOnly"), Some(0x1050));

        // (a) Simple JSON map (both full VA and RVA) — overrides ExportedInit!
        let n1 = syms
            .load_json_str(r#"{"0x140001000": "CustomInit", "0x2000": "GlobalTable"}"#)
            .expect("simple json");
        assert_eq!(n1, 2);
        assert_eq!(syms.name_at(0x1000), Some("CustomInit"));
        assert_eq!(syms.name_at(0x2000), Some("GlobalTable"));
        assert_eq!(syms.rva_by_name("CustomInit"), Some(0x1000));
        // Fallback still works for non-overridden export
        assert_eq!(syms.name_at(0x1050), Some("ExportedOnly"));

        // (b) c2scope tools/c2builds/*.json format
        let c2_json = r#"{
            "version": "19.29.30159-x64",
            "image_base": "10000000",
            "functions": {
                "@Color@4": ["4a8722", 839, "pdb", "?Color@@YIXPAUtagFUNC@@@Z"],
                "@AddrModes@4": ["164170", 944, "pdb", "?AddrModes@@YIXPAUtagFUNC@@@Z"]
            }
        }"#;
        let n2 = syms.load_json_str(c2_json).expect("c2builds json");
        assert_eq!(n2, 2);
        assert_eq!(syms.name_at(0x4a8722), Some("@Color@4"));
        assert_eq!(syms.rva_by_name("@Color@4"), Some(0x4a8722));
        assert_eq!(syms.rva_by_name("?Color@@YIXPAUtagFUNC@@@Z"), Some(0x4a8722));

        // (c) CSV and JSONL
        let csv = "rva,name\n0x3000,CsvFuncA\n0x140003040,\"CsvFuncB\"\n";
        assert_eq!(syms.load_csv_str(csv).expect("csv"), 2);
        assert_eq!(syms.name_at(0x3000), Some("CsvFuncA"));
        assert_eq!(syms.name_at(0x3040), Some("CsvFuncB"));

        let jsonl = "{\"rva\": \"0x4000\", \"name\": \"JsonlOne\"}\n{\"0x140004080\": \"JsonlTwo\"}\n";
        assert_eq!(syms.load_jsonl_str(jsonl).expect("jsonl"), 2);
        assert_eq!(syms.name_at(0x4000), Some("JsonlOne"));
        assert_eq!(syms.name_at(0x4080), Some("JsonlTwo"));
    }

    #[test]
    fn handles_bss_unbacked_tail_and_section_boundary_isolation() {
        let mut b = SyntheticPeBuilder::new();
        b.add_section(
            ".text",
            0x1000,
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            vec![0x90, 0x90, 0x90, 0xC3],
        )
        .add_section(
            ".data",
            0x2000,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            vec![0x11, 0x22, 0x33, 0x44],
        );
        let mut raw = b.build();
        // Expand .data virtual_size to 0x1000 while raw_size remains 0x200 -> .bss unbacked tail at 0x2200..0x3000.
        // Section header 1 (.data) is at e_lfanew(0x80) + 24 + opt_size(240) + 40 = 0x1B0; virtual_size at +8.
        let sec1_off = 0x80 + 24 + 240 + 40;
        raw[sec1_off + 8..sec1_off + 12].copy_from_slice(&0x1000u32.to_le_bytes());

        let pe = Pe64::from_bytes(raw).expect("valid PE");
        // Slice inside .text works up to 4 bytes, fails on 5 bytes (must not bleed into file alignment padding!)
        assert_eq!(pe.slice_rva(0x1000, 4), Some(&[0x90, 0x90, 0x90, 0xC3][..]));
        assert_eq!(pe.slice_rva(0x1000, 5), None);
        // .data file-backed start works
        assert_eq!(pe.read_u32(0x2000), Some(0x4433_2211));
        // .data unbacked .bss tail is inside the section virtually, but not file-backed
        assert_eq!(pe.section_of_rva(0x2500).map(|s| s.name.as_str()), Some(".data"));
        assert_eq!(pe.rva_to_offset(0x2500), None);
        assert_eq!(pe.slice_rva(0x2500, 4), None);
    }

    #[test]
    fn supports_bit0_indirect_rf_and_pdata_section_fallback() {
        // Test BOTH:
        // 1) Exception directory deliberately left zeroed -> falls back to `.pdata` section!
        // 2) RF[1] uses bit-0 indirect pointer into RF[0] in `.pdata`!
        let mut xdata = vec![0u8; 0x40];
        xdata[0] = 1; // version=1, flags=0
        xdata[1] = 4; // prolog_size=4
        xdata[2] = 1; // 1 code: AllocSmall(16) -> op=2, info=1
        xdata[3] = 0;
        put_u16(&mut xdata, 4, u16::from_le_bytes([4, 2 | (1 << 4)]));

        let mut pdata = vec![0u8; 24];
        // RF[0] at RVA 0x4000: primary [0x1000, 0x1040) -> unwind 0x3000
        put_u32(&mut pdata, 0, 0x1000);
        put_u32(&mut pdata, 4, 0x1040);
        put_u32(&mut pdata, 8, 0x3000);
        // RF[1] at RVA 0x400C: cold [0x1200, 0x1220) -> indirect bit-0 pointer to RF[0] (0x4000 | 1)
        put_u32(&mut pdata, 12, 0x1200);
        put_u32(&mut pdata, 16, 0x1220);
        put_u32(&mut pdata, 20, 0x4001);

        let mut b = SyntheticPeBuilder::new();
        b.add_section(
            ".text",
            0x1000,
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            vec![0xC3; 0x300],
        )
        .add_section(".xdata", 0x3000, IMAGE_SCN_MEM_READ, xdata)
        .add_section(".pdata", 0x4000, IMAGE_SCN_MEM_READ, pdata);
        // Note: NOT setting IMAGE_DIRECTORY_ENTRY_EXCEPTION!

        let pe = Pe64::from_bytes(b.build()).expect("valid PE");
        assert_eq!(pe.runtime_functions.len(), 2);
        assert_eq!(pe.functions.len(), 1);
        let f = pe.func_by_primary(0x1000).expect("primary func");
        assert_eq!(
            f.chunks,
            vec![AddrRange::new(0x1000, 0x1040), AddrRange::new(0x1200, 0x1220)]
        );
        assert_eq!(pe.func_containing(0x1210).map(|x| x.primary_rva), Some(0x1000));
        let rf_cold = pe.runtime_func_containing(0x1210).expect("cold rf");
        let uw = pe.unwind_for_rf(rf_cold).expect("indirect unwind");
        assert_eq!(uw.codes, vec![UnwindCodeEntry { code_offset: 4, op: UnwindOp::AllocSmall(16) }]);
    }

    #[test]
    fn opens_pe_and_loads_symbol_files_from_disk() {
        let mut b = SyntheticPeBuilder::new();
        b.add_section(
            ".text",
            0x1000,
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            vec![0xC3; 0x20],
        );
        let raw = b.build();

        let dir = std::env::temp_dir().join(format!("callscope_pe64_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let pe_path = dir.join("tiny.dll");
        let json_path = dir.join("syms.json");
        let csv_path = dir.join("syms.csv");
        let jsonl_path = dir.join("syms.jsonl");

        fs::write(&pe_path, &raw).expect("write pe");
        fs::write(&json_path, r#"{"0x1000": "EntryFn"}"#).expect("write json");
        fs::write(&csv_path, "name,rva\nHelperFn,0x1010\n").expect("write csv");
        fs::write(&jsonl_path, "{\"va\":\"0x140001018\",\"symbol\":\"TailFn\"}\n").expect("write jsonl");

        let pe = Pe64::open(&pe_path).expect("Pe64::open");
        let mut syms = pe.symbol_table();
        assert_eq!(syms.load_file(&json_path).expect("load json"), 1);
        assert_eq!(syms.load_file(&csv_path).expect("load csv"), 1);
        assert_eq!(syms.load_file(&jsonl_path).expect("load jsonl"), 1);
        assert_eq!(syms.name_at(0x1000), Some("EntryFn"));
        assert_eq!(syms.name_at(0x1010), Some("HelperFn"));
        assert_eq!(syms.name_at(0x1018), Some("TailFn"));
        assert_eq!(syms.overlay_len(), 3);
        assert_eq!(
            syms.all_symbols(),
            vec![(0x1000, "EntryFn"), (0x1010, "HelperFn"), (0x1018, "TailFn")]
        );

        let summary = pe.summary();
        let summary_json = serde_json::to_string(&summary).expect("serialize summary");
        let summary_rt: PeSummary = serde_json::from_str(&summary_json).expect("deserialize summary");
        assert_eq!(summary_rt, summary);
        assert_eq!(reg_name(3), "rbx");
        assert_eq!(reg_name(99), "unknown");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_high_entropy_and_packer_sections() {
        assert_eq!(shannon_entropy(&[]), 0.0);
        assert_eq!(shannon_entropy(&[0x90u8; 4096]), 0.0);

        let uniform: Vec<u8> = (0..8192).map(|i| (i & 0xFF) as u8).collect();
        let ent = shannon_entropy(&uniform);
        assert!(
            (ent - 8.0).abs() < 1e-9,
            "uniform byte distribution should have entropy 8.0, got {ent}"
        );

        // Clean low-entropy executable section produces no warnings.
        let mut clean_b = SyntheticPeBuilder::new();
        clean_b.add_section(
            ".text",
            0x1000,
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            vec![0x90u8; 8192],
        );
        let clean_pe = Pe64::from_bytes(clean_b.build()).expect("clean PE");
        assert!(clean_pe.detect_packing_warnings().is_empty());
        assert_eq!(clean_pe.max_exec_entropy(), 0.0);

        // Encrypted-like high-entropy `.text` + SteamStub `.bind` section triggers both warnings.
        let mut packed_b = SyntheticPeBuilder::new();
        packed_b.add_section(
            ".text",
            0x1000,
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            uniform,
        );
        packed_b.add_section(
            ".bind",
            0x4000,
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            vec![0xC3u8; 0x200],
        );
        let packed_pe = Pe64::from_bytes(packed_b.build()).expect("packed PE");
        assert!(packed_pe.max_exec_entropy() >= 7.99);
        let warnings = packed_pe.detect_packing_warnings();
        assert_eq!(warnings.len(), 2, "expected high-entropy + .bind warnings: {warnings:?}");
        assert!(warnings.iter().any(|w| w.contains("high entropy")));
        assert!(warnings.iter().any(|w| w.contains("SteamStub")));

        // Encrypted wrapper stub next to a much larger readable `.text`: the warning must not
        // suggest that the whole program is unreadable.
        let mut stub_b = SyntheticPeBuilder::new();
        stub_b.add_section(
            ".text",
            0x1000,
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            vec![0x90u8; 0x40000],
        );
        stub_b.add_section(
            ".bind",
            0x42000,
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            (0..8192).map(|i| (i & 0xFF) as u8).collect(),
        );
        let stub_pe = Pe64::from_bytes(stub_b.build()).expect("stub PE");
        let warnings = stub_pe.detect_packing_warnings();
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(warnings[0].contains("small executable section `.bind`"));
        assert!(!warnings[0].contains("static call analysis may be incomplete"));
    }

    #[test]
    fn load_config_cfg_pointers_without_dll_flag_is_not_guard_cf() {
        let mut b = SyntheticPeBuilder::new();
        b.add_section(
            ".text",
            0x1000,
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            vec![0xC3u8; 0x100],
        );
        let mut rdata = vec![0u8; 0x200];
        let image_base = 0x1_4000_0000u64;
        let check_fptr_rva = 0x2100u32;
        let dispatch_fptr_rva = 0x2108u32;
        // IMAGE_LOAD_CONFIG_DIRECTORY64 at .rdata+0x00 (RVA 0x2000), size 0x94
        rdata[0..4].copy_from_slice(&0x94u32.to_le_bytes());
        rdata[0x70..0x78]
            .copy_from_slice(&(image_base + u64::from(check_fptr_rva)).to_le_bytes());
        rdata[0x78..0x80]
            .copy_from_slice(&(image_base + u64::from(dispatch_fptr_rva)).to_le_bytes());
        rdata[0x90..0x94].copy_from_slice(&IMAGE_GUARD_CF_INSTRUMENTED.to_le_bytes());
        b.add_section(
            ".rdata",
            0x2000,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            rdata,
        );
        b.set_dir(IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG, 0x2000, 0x94);
        let raw = b.build();

        let pe = Pe64::from_bytes(raw.clone()).expect("flag-off LoadConfig PE");
        assert!(!pe.has_guard_cf());
        assert_eq!(pe.guard_cf_check_fptr_rva, Some(check_fptr_rva));
        assert_eq!(pe.guard_cf_dispatch_fptr_rva, Some(dispatch_fptr_rva));
        assert!(pe.has_guard_cf_instrumented());

        // Clear IMAGE_GUARD_CF_INSTRUMENTED bit and verify has_guard_cf_instrumented() reflects it.
        let mut uninstr = raw;
        let e_lfanew = u32::from_le_bytes(uninstr[0x3c..0x40].try_into().unwrap()) as usize;
        let opt = e_lfanew + 24;
        let opt_size = u16::from_le_bytes(uninstr[e_lfanew + 20..e_lfanew + 22].try_into().unwrap()) as usize;
        let rdata_sec = opt + opt_size + 40;
        let rdata_raw = u32::from_le_bytes(uninstr[rdata_sec + 20..rdata_sec + 24].try_into().unwrap()) as usize;
        uninstr[rdata_raw + 0x90..rdata_raw + 0x94].copy_from_slice(&0u32.to_le_bytes());
        let pe_uninstr = Pe64::from_bytes(uninstr).expect("uninstrumented LoadConfig PE");
        assert!(!pe_uninstr.has_guard_cf());
        assert!(!pe_uninstr.has_guard_cf_instrumented());
    }

    #[test]
    fn guard_cf_function_table_parsed_with_stride_and_filtered() {
        let mut b = SyntheticPeBuilder::new();
        b.add_section(
            ".text",
            0x1000,
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            vec![0xC3u8; 0x100],
        );
        let mut rdata = vec![0u8; 0x200];
        let image_base = 0x1_4000_0000u64;
        let table_rva = 0x2100u32;
        let flags = IMAGE_GUARD_CF_FUNCTION_TABLE_PRESENT
            | (1u32 << IMAGE_GUARD_CF_FUNCTION_TABLE_SIZE_SHIFT); // stride = 4 + 1 = 5 bytes
        rdata[0..4].copy_from_slice(&0x94u32.to_le_bytes());
        rdata[0x80..0x88].copy_from_slice(&(image_base + u64::from(table_rva)).to_le_bytes());
        rdata[0x88..0x90].copy_from_slice(&5u64.to_le_bytes());
        rdata[0x90..0x94].copy_from_slice(&flags.to_le_bytes());

        // 5 entries of 5 bytes each (RVA + 1 metadata byte): unsorted, dup, and non-exec (.rdata).
        let entries: [(u32, u8); 5] = [
            (0x1040, 0x00),
            (0x1010, 0x01),
            (0x2050, 0x00), // non-exec (.rdata) — must be filtered out
            (0x1040, 0x02), // duplicate — must be deduplicated
            (0x1020, 0x00),
        ];
        for (idx, (rva, meta)) in entries.into_iter().enumerate() {
            let off = 0x100 + idx * 5;
            rdata[off..off + 4].copy_from_slice(&rva.to_le_bytes());
            rdata[off + 4] = meta;
        }
        b.add_section(
            ".rdata",
            0x2000,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            rdata,
        );
        b.set_dir(IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG, 0x2000, 0x94);
        let pe = Pe64::from_bytes(b.build()).expect("GFIDS PE");
        assert_eq!(pe.guard_cf_function_rvas, vec![0x1010, 0x1020, 0x1040]);
    }

    #[test]
    fn is_section_likely_packed_and_sha256_work() {
        let mut b = SyntheticPeBuilder::new();
        // Normal low-entropy .text.
        b.add_section(
            ".text",
            0x1000,
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            vec![0x90u8; 0x2000],
        );
        // Pseudo-random high-entropy executable section (>= 4 KiB).
        let mut seed = 0x1234_5678_9ABC_DEF0u64;
        let high_ent: Vec<u8> = (0..0x2000)
            .map(|_| {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                (seed >> 56) as u8
            })
            .collect();
        b.add_section(
            ".enc",
            0x3000,
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            high_ent,
        );
        // Known packer section name (.bind).
        b.add_section(
            ".bind",
            0x5000,
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            vec![0xC3u8; 0x200],
        );
        let raw = b.build();
        let expected_sha = sha256_hex(&raw);
        let pe = Pe64::from_bytes(raw).expect("synthetic packed PE");
        assert_eq!(pe.sha256_hex(), expected_sha);
        assert!(pe.is_section_likely_packed(pe.section_of_rva(0x1000).unwrap()).is_none());
        assert!(pe.is_section_likely_packed(pe.section_of_rva(0x3000).unwrap()).is_some());
        assert!(pe.is_section_likely_packed(pe.section_of_rva(0x5000).unwrap()).is_some());
    }

    #[test]
    fn entropy_cached_once_per_section_and_traits_preserved() {
        use std::sync::atomic::Ordering;

        fn assert_traits<T: fmt::Debug + Clone + Send + Sync>() {}
        assert_traits::<Pe64>();

        let mut b = SyntheticPeBuilder::new();
        b.add_section(
            ".text",
            0x1000,
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            vec![0x90u8; 0x2000],
        );
        let mut seed = 0xDEAD_BEEF_CAFE_BABEu64;
        let high_ent: Vec<u8> = (0..0x2000)
            .map(|_| {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                (seed >> 56) as u8
            })
            .collect();
        b.add_section(
            ".enc",
            0x3000,
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            high_ent,
        );
        b.add_section(
            ".bind",
            0x5000,
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            vec![0xC3u8; 0x200],
        );

        let pe = Pe64::from_bytes(b.build()).expect("synthetic PE");
        let text = &pe.sections[0];
        let enc = &pe.sections[1];
        let bind = &pe.sections[2];
        let text_clone = text.clone();
        let enc_clone = enc.clone();
        let bind_clone = bind.clone();

        for _ in 0..1_000 {
            assert!(pe.is_section_likely_packed(text).is_none());
            assert!(pe.is_section_likely_packed(&text_clone).is_none());
            assert_eq!(pe.section_entropy(text), pe.section_entropy(&text_clone));
            assert_eq!(pe.section_entropy(enc), pe.section_entropy(&enc_clone));
            assert_eq!(pe.section_entropy(bind), pe.section_entropy(&bind_clone));
            let enc_reason = pe.is_section_likely_packed(enc);
            assert!(enc_reason.is_some());
            assert_eq!(enc_reason, pe.is_section_likely_packed(&enc_clone));
            let bind_reason = pe.is_section_likely_packed(bind);
            assert!(bind_reason.is_some());
            assert_eq!(bind_reason, pe.is_section_likely_packed(&bind_clone));
            assert_eq!(pe.detect_packing_warnings().len(), 2);
        }

        // Cloned Pe64 preserves initialized caches without recomputing entropy.
        let pe_clone = pe.clone();
        assert_eq!(pe_clone.section_entropy(text), pe.section_entropy(text));
        assert_eq!(
            pe_clone.is_section_likely_packed(enc),
            pe.is_section_likely_packed(enc)
        );
        assert_eq!(pe_clone.detect_packing_warnings().len(), 2);

        let computes = pe.entropy_computes.load(Ordering::Relaxed);
        assert_eq!(
            computes,
            pe.sections.len(),
            "expected shannon_entropy to run exactly once per section ({}), ran {computes} times",
            pe.sections.len()
        );
    }

    #[test]
    fn section_cache_index_and_mutated_sections_safe() {
        use std::sync::atomic::Ordering;

        let mut b = SyntheticPeBuilder::new();
        b.add_section(
            ".text",
            0x1000,
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            vec![0x90u8; 0x2000],
        );
        let mut seed = 0x1234_5678_9ABC_DEF0u64;
        let high_ent: Vec<u8> = (0..0x2000)
            .map(|_| {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                (seed >> 56) as u8
            })
            .collect();
        b.add_section(
            ".enc",
            0x3000,
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            high_ent,
        );
        b.add_section(
            ".bind",
            0x5000,
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            vec![0xC3u8; 0x2000],
        );

        let mut pe = Pe64::from_bytes(b.build()).expect("synthetic PE");
        assert_eq!(pe.section_index_of_rva(0x1000), Some(0));
        assert_eq!(pe.section_index_of_rva(0x3010), Some(1));
        assert_eq!(pe.section_index_of_rva(0x5000), Some(2));
        assert_eq!(pe.section_index_of_rva(0x9000), None);

        // Known packer section name short-circuits without computing entropy.
        assert!(pe
            .is_section_packed_at(2)
            .is_some_and(|r| r.contains("SteamStub")));
        assert_eq!(pe.entropy_computes.load(Ordering::Relaxed), 0);

        assert!(pe.is_section_packed_at(0).is_none());
        assert!(pe
            .is_section_packed_at(1)
            .is_some_and(|r| r.contains("high entropy")));
        assert!(pe.is_section_packed_at(99).is_none());
        assert_eq!(pe.entropy_computes.load(Ordering::Relaxed), 2);

        // Mutating pub sections beyond cache length must not panic and keeps is_section_likely_packed fail-closed.
        let extra = SectionInfo {
            name: ".bind".to_string(),
            virtual_address: 0x7000,
            virtual_size: 0x200,
            raw_ptr: pe.sections[0].raw_ptr,
            raw_size: 0x200,
            characteristics: IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
        };
        let extra_idx = pe.sections.len();
        pe.sections.push(extra);
        assert!(pe.is_section_packed_at(extra_idx).is_none());
        let _ = pe.section_entropy(&pe.sections[extra_idx]);
        assert!(pe
            .is_section_likely_packed(&pe.sections[extra_idx])
            .is_some_and(|r| r.contains("SteamStub")));
    }
}
