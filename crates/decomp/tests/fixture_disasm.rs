//! Integration tests for labeled `iced-x86` disassembly (`crates/decomp`).

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use decomp::{check_target_unpacked, disassemble_function, render_disasm_text, DumpError, DumpOptions};
use graph::CallGraph;
use pe64::Pe64;
use rtti::RttiIndex;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn fixture(name: &str) -> PathBuf {
    workspace_root().join("fixtures").join("build").join(name)
}

fn temp_dir(label: &str) -> PathBuf {
    let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "callscope_decomp_test_{}_{}_{}",
        std::process::id(),
        n,
        label
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn export_rva(pe: &Pe64, name: &str) -> u32 {
    pe.exports
        .iter()
        .find(|e| e.name.as_deref() == Some(name) && e.forwarder.is_none())
        .unwrap_or_else(|| panic!("missing export `{name}`"))
        .rva
}

#[test]
fn fixture_v1_labeled_disasm_annotations_and_cold_chunks() {
    let pe = Pe64::open(fixture("fixture_v1.dll")).expect("open fixture_v1.dll");
    let graph = CallGraph::build(&pe);
    let rtti = RttiIndex::scan(&pe, &graph);
    let symbols = pe.symbol_table();

    let opts = DumpOptions::default();

    // dispatch_all: calls + virtual calls + readable disassembly.
    let dispatch_rva = export_rva(&pe, "dispatch_all");
    let dispatch = disassemble_function(&pe, &graph, &rtti, &symbols, dispatch_rva, &opts)
        .expect("disassemble dispatch_all");
    assert_eq!(dispatch.name, "dispatch_all");
    assert!(dispatch.emitted_insns > 0);
    assert!(!dispatch.truncated);
    let dispatch_txt = render_disasm_text(&dispatch);
    assert!(dispatch_txt.contains("dispatch_all"));
    assert!(dispatch_txt.contains("Unwind:"));

    // hook_chained_cold: UNW_FLAG_CHAININFO cold chunks render with cold chunk header.
    let cold_rva = export_rva(&pe, "hook_chained_cold");
    let cold = disassemble_function(&pe, &graph, &rtti, &symbols, cold_rva, &opts)
        .expect("disassemble hook_chained_cold");
    assert!(cold.has_cold_chunks, "hook_chained_cold should have cold chunks");
    assert!(cold.chunks.len() >= 2);
    let cold_txt = render_disasm_text(&cold);
    assert!(cold_txt.contains("cold chunk"), "expected cold chunk header in:\n{cold_txt}");

    // entry_alpha: raw bytes + max_insns truncation.
    let alpha_rva = export_rva(&pe, "entry_alpha");
    let alpha_trunc = disassemble_function(
        &pe,
        &graph,
        &rtti,
        &symbols,
        alpha_rva,
        &DumpOptions {
            max_insns: Some(2),
            include_raw_bytes: true,
            force_packed: false,
        },
    )
    .expect("disassemble entry_alpha");
    assert_eq!(alpha_trunc.emitted_insns, 2);
    assert!(alpha_trunc.truncated);
    assert!(alpha_trunc.chunks[0].insns[0].raw_bytes.is_some());
    let alpha_txt = render_disasm_text(&alpha_trunc);
    assert!(alpha_txt.contains("truncated after 2 instruction(s)"));

    // call_host_bridge: resolves cleanly.
    let bridge_rva = export_rva(&pe, "call_host_bridge");
    let bridge = disassemble_function(&pe, &graph, &rtti, &symbols, bridge_rva, &opts)
        .expect("disassemble call_host_bridge");
    assert!(bridge.emitted_insns > 0);
}

#[test]
fn packed_section_refused_unless_forced() {
    let dir = temp_dir("packed");
    let mut bytes = fs::read(fixture("fixture_v1.dll")).expect("read fixture");

    // Rename `.text` section header to `UPX0` so packer detection triggers fail-closed.
    let e_lfanew = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
    let num_sections = u16::from_le_bytes(bytes[e_lfanew + 6..e_lfanew + 8].try_into().unwrap()) as usize;
    let opt_size = u16::from_le_bytes(bytes[e_lfanew + 20..e_lfanew + 22].try_into().unwrap()) as usize;
    let sec_base = e_lfanew + 24 + opt_size;
    let mut renamed = false;
    for i in 0..num_sections {
        let off = sec_base + i * 40;
        let name = std::str::from_utf8(&bytes[off..off + 8])
            .unwrap_or("")
            .trim_end_matches('\0');
        if name == ".text" {
            bytes[off..off + 8].copy_from_slice(b"UPX0\0\0\0\0");
            renamed = true;
            break;
        }
    }
    assert!(renamed, "must locate .text section header");

    let packed_path = dir.join("packed.dll");
    fs::write(&packed_path, &bytes).expect("write packed dll");

    let pe = Pe64::open(&packed_path).expect("open packed dll");
    let graph = CallGraph::build(&pe);
    let rtti = RttiIndex::scan(&pe, &graph);
    let symbols = pe.symbol_table();
    let alpha_rva = export_rva(&pe, "entry_alpha");

    let err = check_target_unpacked(&pe, alpha_rva, false).expect_err("must refuse packed section");
    assert!(matches!(err, DumpError::PackedOrEncrypted { ref section, .. } if section == "UPX0"));

    let dis_err = disassemble_function(&pe, &graph, &rtti, &symbols, alpha_rva, &DumpOptions::default())
        .expect_err("disassemble must refuse packed section");
    assert!(matches!(dis_err, DumpError::PackedOrEncrypted { .. }));

    // --force-packed overrides cleanly.
    let dis_ok = disassemble_function(
        &pe,
        &graph,
        &rtti,
        &symbols,
        alpha_rva,
        &DumpOptions {
            force_packed: true,
            ..DumpOptions::default()
        },
    )
    .expect("force_packed must succeed");
    assert!(dis_ok.emitted_insns > 0);

    let _ = fs::remove_dir_all(&dir);
}
