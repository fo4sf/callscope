//! Labeled x86-64 disassembly (`iced-x86`) and managed out-of-process native Ghidra 12.2
//! decompilation worker pool for `callscope`.

pub mod disasm;
pub mod discovery;
pub mod distance;
pub mod pool;
pub mod types;
pub mod worker;

pub use disasm::{
    check_target_unpacked, collect_rip_rel_targets, disassemble_cached_function,
    disassemble_function, render_disasm_text, CachedCallAnnotation, CachedFuncDisasmInput,
    CachedIndirectAnnotation, DisassembledChunk, DisassembledFunction, DisassembledInsn, DumpError,
    DumpOptions,
};
pub use discovery::{filter_discovered_functions, DiscoveredFunctionCandidate};
pub use distance::{compute_x64_distance, DistanceReport, DistanceTuple};
pub use pool::{
    DecompBatchSummary, DecompPool, DecompPoolConfig, DecompStatus, DecompiledFunction,
    ProgressCallback, SwitchTableInfo,
};
pub use types::{build_rtti_context_for_func, sanitize_c_ident, RttiTypeContext};
pub use worker::{
    locate_worker, CRange, DecompError, DecompWorker, DecompWorkerReply, RawSwitchTable,
    RegisterSymbolsPayload, SymbolDataEntry, SymbolFuncEntry, SymbolImportEntry, WorkerBinary,
    WorkerCallError, PROTOCOL_VERSION, SYNTHETIC_IMPORT_BASE_VA,
};
