//! Pure-Rust labeled x86-64 disassembly dumper (`iced-x86`) enriched with `callscope`
//! call-graph edges, RTTI vtable/vcall annotations, `.xdata` frame info, and symbols.

pub mod disasm;

pub use disasm::{
    check_target_unpacked, disassemble_function, render_disasm_text, DisassembledChunk,
    DisassembledFunction, DisassembledInsn, DumpError, DumpOptions,
};
