//! Integration verification of `pe64` against the real Clang+ld Win64 PE32+ fixtures
//! (`fixtures/build/fixture_v1.dll` and `fixtures/build/fixture_v2.dll`), when built.

use std::path::PathBuf;

use pe64::{AddrRange, Pe64};
use serde_json::Value;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn verify_fixture_build(manifest: &Value, key: &str) {
    let root = workspace_root();
    let entry = &manifest[key];
    let dll_rel = entry["dll_path"].as_str().expect("dll_path");
    let dll_path = root.join(dll_rel);

    let pe = Pe64::open(&dll_path).expect("Pe64::open real fixture DLL");

    assert_eq!(pe.image_base, manifest["image_base"].as_u64().unwrap());
    assert_eq!(pe.size_of_image, entry["size_of_image"].as_u64().unwrap() as u32);
    assert_eq!(
        pe.entry_point_rva,
        entry["entry_point_rva"].as_u64().unwrap() as u32
    );

    // Exports match manifest ground truth
    let expected_exports = entry["exports"].as_object().expect("exports object");
    assert_eq!(pe.exports.len(), expected_exports.len());
    let syms = pe.symbol_table();
    for (name, rva_val) in expected_exports {
        let expected_rva = rva_val.as_u64().expect("export rva") as u32;
        let exp = pe
            .export_by_name(name)
            .unwrap_or_else(|| panic!("{key}: missing export {name}"));
        assert_eq!(exp.rva, expected_rva, "{key}: export {name} rva mismatch");
        assert_eq!(syms.rva_by_name(name), Some(expected_rva));
    }

    // Imports match manifest ground truth
    let expected_imports = entry["imports"].as_array().expect("imports array");
    assert_eq!(pe.imports.len(), expected_imports.len());
    for imp in expected_imports {
        let iat_rva = imp["iat_rva"].as_u64().unwrap() as u32;
        let dll = imp["dll"].as_str().unwrap();
        let name = imp["name"].as_str();
        let got = pe
            .import_at_iat(iat_rva)
            .unwrap_or_else(|| panic!("{key}: missing import at IAT 0x{iat_rva:x}"));
        assert_eq!(got.dll, dll);
        assert_eq!(got.name.as_deref(), name);
    }

    // Base relocations (DIR64) count matches manifest
    assert_eq!(
        pe.relocs_dir64.len(),
        entry["dir64_reloc_count"].as_u64().unwrap() as usize
    );

    // .pdata count matches manifest
    assert_eq!(
        pe.runtime_functions.len(),
        entry["pdata_count"].as_u64().unwrap() as usize
    );

    // Hook-safety cases: verify real .xdata unwind info and UNW_FLAG_CHAININFO global inversion
    let hook_clean = &entry["hook_cases"]["hook_clean_frame"];
    let clean_rva = hook_clean["rva"].as_u64().unwrap() as u32;
    let clean_prolog = hook_clean["prolog_size"].as_u64().unwrap() as u8;
    let clean_fn = pe.func_by_primary(clean_rva).expect("hook_clean_frame");
    let clean_uw = clean_fn.unwind.as_ref().expect("hook_clean_frame unwind");
    assert_eq!(clean_uw.prolog_size, clean_prolog);
    assert!(!clean_uw.codes.is_empty());

    let chained = &entry["hook_cases"]["hook_chained_cold"];
    let prim_rva = chained["primary_rva"].as_u64().unwrap() as u32;
    let prim_end = chained["primary_end_rva"].as_u64().unwrap() as u32;
    let cold_rva = chained["cold_rva"].as_u64().unwrap() as u32;
    let cold_end = chained["cold_end_rva"].as_u64().unwrap() as u32;

    let chained_fn = pe
        .func_by_primary(prim_rva)
        .expect("hook_chained_cold primary");
    assert_eq!(
        chained_fn.chunks,
        vec![
            AddrRange::new(prim_rva, prim_end),
            AddrRange::new(cold_rva, cold_end),
        ]
    );
    assert!(chained_fn.has_cold_chunks());
    // Cold chunk address must resolve straight back to primary function!
    assert_eq!(
        pe.func_containing(cold_rva + 4).map(|f| f.primary_rva),
        Some(prim_rva)
    );
    // Unwind chain from cold chunk must have length 2 ([cold, primary])
    let cold_rf = pe
        .runtime_func_containing(cold_rva + 4)
        .expect("cold runtime function");
    assert_eq!(pe.unwind_chain_for_rf(cold_rf).len(), 2);

    // Read-only ASCII and UTF-16LE string scanner matches exact manifest RVAs
    let expected_strings = entry["strings"].as_object().expect("strings object");
    for (text, info) in expected_strings {
        let rva = info["rva"].as_u64().unwrap() as u32;
        let wide = info["wide"].as_bool().unwrap();
        let lit = pe
            .string_at(rva)
            .unwrap_or_else(|| panic!("{key}: missing string {text:?} at 0x{rva:x}"));
        assert_eq!(lit.value, *text);
        assert_eq!(lit.wide, wide);
        assert!(!pe.find_strings(text).is_empty());
    }
}

#[test]
fn parses_real_fixture_v1_and_v2_dlls_matching_manifest() {
    let manifest_path = workspace_root().join("fixtures/build/fixture_manifest.json");
    assert!(
        manifest_path.exists(),
        "missing {} — run `python3 fixtures/build_fixtures.py` before running integration tests (or run `cargo test --workspace --lib` for fixture-free unit tests)",
        manifest_path.display()
    );
    let text = std::fs::read_to_string(&manifest_path).expect("read fixture_manifest.json");
    let manifest: Value = serde_json::from_str(&text).expect("parse fixture_manifest.json");

    verify_fixture_build(&manifest, "v1");
    verify_fixture_build(&manifest, "v2");
}
