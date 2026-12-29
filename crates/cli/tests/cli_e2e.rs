//! End-to-end integration tests invoking the compiled `callscope` binary across all 15
//! subcommands against the deterministic Win64 PE32+ fixture suite.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use addrlib::{
    AddrLib, AddrLibFormat, ClassContract, ContractManifest, FunctionContract, SlotExpectation,
};
use export::{check_clean_room_leaks, CallMapBundle, CALLMAP_SCHEMA_V1, SAFE_SUMMARY_SCHEMA_V1};
use hookaudit::StrategyKind;
use reloc::HookSpec;
use serde_json::{json, Value};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_callscope")
}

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

fn load_manifest() -> Value {
    let raw = fs::read_to_string(fixture("fixture_manifest.json"))
        .expect("fixture_manifest.json must exist");
    serde_json::from_str(&raw).expect("valid fixture_manifest.json")
}

fn temp_dir(label: &str) -> PathBuf {
    let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "callscope_cli_e2e_{}_{}_{}",
        std::process::id(),
        n,
        label
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn run_cli<I, S>(args: I) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    Command::new(bin_path())
        .args(args)
        .output()
        .expect("failed to spawn callscope binary")
}

fn assert_ok(out: &Output, ctx: &str) -> String {
    assert!(
        out.status.success(),
        "{ctx} failed (status {:?})\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout.clone()).expect("UTF-8 stdout")
}

fn assert_json_ok(out: &Output, ctx: &str) -> Value {
    let stdout = assert_ok(out, ctx);
    serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("{ctx}: invalid JSON ({e})\nstdout:\n{stdout}");
    })
}

fn write_internal_symbols_file(dir: &Path, manifest: &Value, version: &str) -> PathBuf {
    let syms = manifest[version]["internal_symbols"]
        .as_object()
        .expect("internal_symbols object");
    let mut map = serde_json::Map::new();
    for (name, rva) in syms {
        let rva_u64 = rva.as_u64().expect("rva u64");
        map.insert(format!("0x{rva_u64:x}"), Value::String(name.clone()));
    }
    let path = dir.join(format!("symbols_{version}.json"));
    fs::write(&path, serde_json::to_string_pretty(&map).unwrap()).expect("write symbols");
    path
}

fn manifest_rva(manifest: &Value, version: &str, group: &str, name: &str) -> u32 {
    manifest[version][group][name]
        .as_u64()
        .unwrap_or_else(|| panic!("missing manifest[{version}][{group}][{name}]")) as u32
}

// ============================================================================
// Help, Version, Global Options, Target Resolution, and Error Exit Codes
// ============================================================================

#[test]
fn help_version_and_error_exit_codes() {
    let v = assert_ok(&run_cli(["--version"]), "--version");
    let expected = format!("callscope {}", env!("CARGO_PKG_VERSION"));
    assert!(v.contains(&expected), "unexpected version: {v} (expected {expected})");

    let h = assert_ok(&run_cli(["--help"]), "--help");
    for sub in [
        "info",
        "funcs",
        "callers",
        "callees",
        "path",
        "xrefs",
        "rtti",
        "vcall",
        "hook",
        "sig",
        "reloc",
        "unwind-dump",
        "merge-trace",
        "addrlib-check",
        "export",
    ] {
        assert!(h.contains(sub), "help missing subcommand `{sub}`");
        let sub_h = assert_ok(&run_cli([sub, "--help"]), &format!("{sub} --help"));
        assert!(
            sub_h.contains(sub),
            "`{sub} --help` should mention `{sub}`: {sub_h}"
        );
    }

    // No args -> non-zero exit
    let no_args = run_cli::<[&str; 0], &str>([]);
    assert!(!no_args.status.success());

    // Unknown subcommand -> non-zero exit
    let bad_sub = run_cli(["bogus-subcmd"]);
    assert!(!bad_sub.status.success());

    // `id:1001` without --addrlib -> non-zero exit with helpful hint
    let no_lib = run_cli([
        "callers",
        fixture("fixture_v1.dll").to_str().unwrap(),
        "id:1001",
    ]);
    assert!(!no_lib.status.success());
    let stderr = String::from_utf8_lossy(&no_lib.stderr);
    assert!(
        stderr.contains("--addrlib"),
        "expected --addrlib hint, got: {stderr}"
    );

    // Invalid IDA byte pattern -> non-zero exit
    let bad_pat = run_cli([
        "sig",
        fixture("fixture_v1.dll").to_str().unwrap(),
        "--scan",
        "ZZ GG",
    ]);
    assert!(!bad_pat.status.success());
}

#[test]
fn target_resolution_hex_va_addrlib_symbol_and_out_file() {
    let manifest = load_manifest();
    let dir = temp_dir("target_resolve");
    let v1 = fixture("fixture_v1.dll");
    let v5_lib = fixture("fixture_v1.versionlib.bin");
    let v2_lib = fixture("fixture_v1_v2fmt.versionlib.bin");
    let sym_file = write_internal_symbols_file(&dir, &manifest, "v1");

    let entry_alpha_rva = manifest_rva(&manifest, "v1", "exports", "entry_alpha");
    let image_base = manifest["image_base"].as_u64().unwrap();
    let entry_alpha_va = image_base + u64::from(entry_alpha_rva);

    // 1. Hex RVA with 0x prefix
    let j1 = assert_json_ok(
        &run_cli([
            "--json",
            "callers",
            v1.to_str().unwrap(),
            &format!("0x{entry_alpha_rva:x}"),
        ]),
        "hex 0x RVA",
    );
    assert_eq!(j1["target_rva"].as_u64(), Some(u64::from(entry_alpha_rva)));

    // 2. Bare hex RVA without 0x prefix
    let j2 = assert_json_ok(
        &run_cli([
            "callers",
            v1.to_str().unwrap(),
            &format!("{entry_alpha_rva:x}"),
            "--json",
        ]),
        "bare hex RVA",
    );
    assert_eq!(j2["target_rva"].as_u64(), Some(u64::from(entry_alpha_rva)));

    // 3. Hex VA auto-subtracting ImageBase
    let j3 = assert_json_ok(
        &run_cli([
            "callers",
            v1.to_str().unwrap(),
            &format!("0x{entry_alpha_va:x}"),
            "--json",
        ]),
        "hex VA",
    );
    assert_eq!(j3["target_rva"].as_u64(), Some(u64::from(entry_alpha_rva)));

    // 4. Address Library ID id:1001 with v5 AND v2 format files
    for (label, lib_path) in [("v5", &v5_lib), ("v2", &v2_lib)] {
        let j = assert_json_ok(
            &run_cli([
                "--addrlib",
                lib_path.to_str().unwrap(),
                "--json",
                "callers",
                v1.to_str().unwrap(),
                "id:1001",
            ]),
            &format!("id:1001 ({label})"),
        );
        assert_eq!(j["target_rva"].as_u64(), Some(u64::from(entry_alpha_rva)));
        assert_eq!(j["target_name"].as_str(), Some("entry_alpha"));
    }

    // 5. Demangled Class::method via --symbols overlay + --out file capture
    let derived_render_rva = manifest_rva(&manifest, "v1", "internal_symbols", "Derived::render");
    let out_file = dir.join("nested").join("callers_render.json");
    let out = run_cli([
        "callers",
        v1.to_str().unwrap(),
        "Derived::render",
        "--symbols",
        sym_file.to_str().unwrap(),
        "--json",
        "--out",
        out_file.to_str().unwrap(),
    ]);
    let stdout = assert_ok(&out, "callers --out");
    assert!(stdout.trim().is_empty(), "stdout should be empty when --out is set");
    let written: Value = serde_json::from_str(&fs::read_to_string(&out_file).unwrap()).unwrap();
    assert_eq!(
        written["target_rva"].as_u64(),
        Some(u64::from(derived_render_rva))
    );
    assert_eq!(written["target_name"].as_str(), Some("Derived::render"));
    assert!(
        written["vtable_slots"].as_array().unwrap().len() >= 2,
        "Derived::render should appear in primary and secondary vtable slots"
    );

    // 6. RTTI symbolic targets without --symbols: Derived::slot_2 and Derived::vftable[BaseB]
    let derived_compute_rva = manifest_rva(&manifest, "v1", "internal_symbols", "Derived::compute");
    let j_slot = assert_json_ok(
        &run_cli(["callers", v1.to_str().unwrap(), "Derived::slot_2", "--json"]),
        "RTTI Derived::slot_2",
    );
    assert_eq!(
        j_slot["target_rva"].as_u64(),
        Some(u64::from(derived_compute_rva))
    );

    let j_off = assert_json_ok(
        &run_cli(["xrefs", v1.to_str().unwrap(), "entry_alpha+0x18", "--json"]),
        "symbol+offset entry_alpha+0x18",
    );
    assert_eq!(
        j_off["target_rva"].as_u64(),
        Some(u64::from(entry_alpha_rva + 0x18))
    );

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// Subcommands 1..6: info, funcs, callers, callees, path, xrefs
// ============================================================================

#[test]
fn e2e_info_and_funcs() {
    let v1 = fixture("fixture_v1.dll");
    let v1_s = v1.to_str().unwrap();

    // 1. info (human + json)
    let info_txt = assert_ok(&run_cli(["info", v1_s]), "info human");
    assert!(info_txt.contains("PE32+ Summary"));
    assert!(info_txt.contains(".text"));
    assert!(info_txt.contains("RTTI & Vtable Summary"));
    assert!(info_txt.contains("Call Graph Summary"));

    let info_json = assert_json_ok(&run_cli(["info", v1_s, "--json"]), "info json");
    assert_eq!(info_json["pe"]["export_count"].as_u64(), Some(24));
    assert_eq!(info_json["pe"]["import_count"].as_u64(), Some(2));
    assert_eq!(info_json["pe"]["runtime_function_count"].as_u64(), Some(30));
    assert_eq!(info_json["rtti"]["class_count"].as_u64(), Some(4));
    assert_eq!(info_json["rtti"]["vtable_count"].as_u64(), Some(6));
    assert!(info_json["graph"]["cold_chunk_function_count"].as_u64().unwrap() >= 1);

    // 2. funcs (human + filters + json)
    let funcs_txt = assert_ok(&run_cli(["funcs", v1_s, "--limit", "5"]), "funcs human");
    assert!(funcs_txt.contains("Functions (5 shown"));

    let cold_json = assert_json_ok(
        &run_cli(["funcs", v1_s, "--cold-only", "--json"]),
        "funcs --cold-only",
    );
    let cold_fns = cold_json["functions"].as_array().unwrap();
    assert_eq!(cold_fns.len(), 1);
    assert_eq!(cold_fns[0]["name"].as_str(), Some("hook_chained_cold"));
    assert_eq!(cold_fns[0]["has_cold_chunks"].as_bool(), Some(true));

    let leaf_json = assert_json_ok(
        &run_cli(["funcs", v1_s, "--leaf-only", "--json"]),
        "funcs --leaf-only",
    );
    assert!(!leaf_json["functions"].as_array().unwrap().is_empty());

    let icf_json = assert_json_ok(
        &run_cli(["funcs", v1_s, "--icf-only", "--json"]),
        "funcs --icf-only",
    );
    let icf_names: Vec<&str> = icf_json["functions"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["name"].as_str())
        .collect();
    assert!(icf_names.contains(&"icf_twin_a"));
    assert!(icf_names.contains(&"icf_twin_b"));

    let filt_json = assert_json_ok(
        &run_cli(["funcs", v1_s, "--filter", "hook_", "--json"]),
        "funcs --filter",
    );
    assert!(filt_json["total_matched"].as_u64().unwrap() >= 5);
}

#[test]
fn e2e_callers_callees_path_and_xrefs() {
    let v1 = fixture("fixture_v1.dll");
    let trace_file = fixture("fixture_v1.trace.jsonl");
    let v1_s = v1.to_str().unwrap();

    // 3. callers (direct, tail, addr_taken_by, data_ptrs_to)
    let callers_txt = assert_ok(&run_cli(["callers", v1_s, "callback_add"]), "callers human");
    assert!(callers_txt.contains("register_callback"));
    assert!(callers_txt.contains("g_callback_table"));

    let callers_json = assert_json_ok(
        &run_cli(["callers", v1_s, "callback_add", "--json"]),
        "callers json",
    );
    assert_eq!(callers_json["addr_taken_by"].as_array().unwrap().len(), 1);
    assert_eq!(callers_json["data_ptrs_to"].as_array().unwrap().len(), 1);

    let tail_json = assert_json_ok(
        &run_cli(["callers", v1_s, "tail_target", "--json"]),
        "callers tail_target",
    );
    assert_eq!(
        tail_json["tail_callers"][0]["caller_name"].as_str(),
        Some("tail_caller")
    );

    // 4. callees (depth 1 vs depth 2 + indirect vcalls)
    let callees_txt = assert_ok(
        &run_cli(["callees", v1_s, "entry_alpha", "--depth", "2"]),
        "callees human",
    );
    assert!(callees_txt.contains("mid_beta"));
    assert!(callees_txt.contains("leaf_gamma"));

    let callees_d1 = assert_json_ok(
        &run_cli(["callees", v1_s, "entry_alpha", "--depth", "1", "--json"]),
        "callees depth 1",
    );
    let d1_names: Vec<&str> = callees_d1["callees"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["name"].as_str())
        .collect();
    assert!(d1_names.contains(&"mid_beta"));
    assert!(!d1_names.contains(&"leaf_gamma"));

    let dispatch_callees = assert_json_ok(
        &run_cli(["callees", v1_s, "dispatch_all", "--json"]),
        "callees dispatch_all",
    );
    assert!(
        dispatch_callees["indirect_sites"].as_array().unwrap().len() >= 5,
        "dispatch_all should list its 5 virtual call sites"
    );

    // 5. path (static + merged runtime trace!)
    let path_txt = assert_ok(
        &run_cli(["path", v1_s, "entry_alpha", "leaf_gamma"]),
        "path static human",
    );
    assert!(path_txt.contains("entry_alpha"));
    assert!(path_txt.contains("mid_beta"));
    assert!(path_txt.contains("leaf_gamma"));

    let path_static_none = assert_json_ok(
        &run_cli(["path", v1_s, "invoke_callback", "callback_add", "--json"]),
        "path static disconnected",
    );
    assert_eq!(path_static_none["found"].as_bool(), Some(false));

    let path_traced = assert_json_ok(
        &run_cli([
            "path",
            v1_s,
            "invoke_callback",
            "callback_add",
            "--trace",
            trace_file.to_str().unwrap(),
            "--json",
        ]),
        "path with --trace",
    );
    assert_eq!(path_traced["found"].as_bool(), Some(true));
    assert_eq!(path_traced["used_trace"].as_bool(), Some(true));
    assert_eq!(path_traced["paths"][0]["length"].as_u64(), Some(1));
    assert_eq!(
        path_traced["paths"][0]["hops"][0]["kind"].as_str(),
        Some("DynamicOnly")
    );
    assert_eq!(
        path_traced["paths"][0]["hops"][0]["dynamic_count"].as_u64(),
        Some(42)
    );

    // 6. xrefs (ASCII string, UTF-16LE string, and target xrefs)
    let xrefs_str_txt = assert_ok(
        &run_cli(["xrefs", v1_s, "--string", "CALLSCOPE_ANCHOR_ALPHA"]),
        "xrefs string human",
    );
    assert!(xrefs_str_txt.contains("CALLSCOPE_ANCHOR_ALPHA"));
    assert!(xrefs_str_txt.contains("entry_alpha"));

    let xrefs_wide = assert_json_ok(
        &run_cli(["xrefs", v1_s, "--string", "CALLSCOPE_WIDE_BETA", "--json"]),
        "xrefs wide string",
    );
    assert_eq!(xrefs_wide["matches"][0]["wide"].as_bool(), Some(true));
    assert_eq!(
        xrefs_wide["matches"][0]["xrefs"][0]["func_name"].as_str(),
        Some("mid_beta")
    );

    let xrefs_tgt = assert_json_ok(
        &run_cli(["xrefs", v1_s, "callback_add", "--json"]),
        "xrefs target",
    );
    assert_eq!(xrefs_tgt["incoming_rip_xrefs"].as_array().unwrap().len(), 1);
    assert_eq!(xrefs_tgt["incoming_dir64_ptrs"].as_array().unwrap().len(), 1);
}

// ============================================================================
// Subcommands 7..10: rtti, vcall, hook, sig
// ============================================================================

#[test]
fn e2e_rtti_and_vcall() {
    let v1 = fixture("fixture_v1.dll");
    let v5_lib = fixture("fixture_v1.versionlib.bin");
    let v1_s = v1.to_str().unwrap();

    // 7. rtti (all classes, --class, --subobject-offset, --vtable via id:, --overrides)
    let rtti_txt = assert_ok(&run_cli(["rtti", v1_s]), "rtti human");
    assert!(rtti_txt.contains("class BaseA"));
    assert!(rtti_txt.contains("class Derived"));
    assert!(rtti_txt.contains("class LeafDerived"));
    assert!(rtti_txt.contains("PURE"));
    assert!(rtti_txt.contains("ADJ(-16)"));

    let rtti_sec = assert_json_ok(
        &run_cli(["rtti", v1_s, "--subobject-offset", "16", "--json"]),
        "rtti secondary vtables",
    );
    let sec_classes: Vec<&str> = rtti_sec["classes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["demangled_name"].as_str())
        .collect();
    assert_eq!(sec_classes, vec!["Derived", "LeafDerived"]);

    let rtti_vt = assert_json_ok(
        &run_cli([
            "--addrlib",
            v5_lib.to_str().unwrap(),
            "rtti",
            v1_s,
            "--vtable",
            "id:1018",
            "--json",
        ]),
        "rtti --vtable id:1018",
    );
    assert_eq!(rtti_vt["vtable"]["class_name"].as_str(), Some("Derived"));
    assert_eq!(rtti_vt["vtable"]["subobject_offset"].as_u64(), Some(16));
    assert_eq!(
        rtti_vt["vtable"]["slots"][0]["adjustor_delta"].as_i64(),
        Some(-16)
    );

    let rtti_ovr = assert_json_ok(
        &run_cli(["rtti", v1_s, "--overrides", "BaseA", "2", "--json"]),
        "rtti --overrides",
    );
    let ovrs = rtti_ovr["overrides"].as_array().unwrap();
    assert_eq!(ovrs.len(), 3);
    assert_eq!(ovrs[0]["class_name"].as_str(), Some("BaseA"));
    assert_eq!(ovrs[0]["is_base"].as_bool(), Some(true));
    assert_eq!(ovrs[1]["class_name"].as_str(), Some("Derived"));
    assert_eq!(ovrs[1]["is_override"].as_bool(), Some(true));
    assert_eq!(ovrs[2]["class_name"].as_str(), Some("LeafDerived"));
    assert_eq!(ovrs[2]["is_override"].as_bool(), Some(true));

    // 8. vcall (all, --slot hex & idx, --func, --class)
    let vcall_txt = assert_ok(&run_cli(["vcall", v1_s]), "vcall human");
    assert!(vcall_txt.contains("ExactLocal"));
    assert!(vcall_txt.contains("SlotWide"));

    let vcall_exact = assert_json_ok(
        &run_cli([
            "vcall",
            v1_s,
            "--func",
            "dispatch_local_leaf",
            "--slot",
            "0x10",
            "--json",
        ]),
        "vcall ExactLocal",
    );
    assert_eq!(vcall_exact["count"].as_u64(), Some(1));
    assert_eq!(
        vcall_exact["vcalls"][0]["confidence"].as_str(),
        Some("ExactLocal")
    );
    assert_eq!(
        vcall_exact["vcalls"][0]["narrowed_class"].as_str(),
        Some("LeafDerived")
    );

    // Passing slot index `2` matches byte offset `0x10` as well
    let vcall_by_idx = assert_json_ok(
        &run_cli([
            "vcall",
            v1_s,
            "--func",
            "dispatch_local_leaf",
            "--slot",
            "2",
            "--class",
            "LeafDerived",
            "--json",
        ]),
        "vcall slot index 2",
    );
    assert_eq!(vcall_by_idx["count"].as_u64(), Some(1));
}

#[test]
fn e2e_hook_and_sig() {
    let manifest = load_manifest();
    let dir = temp_dir("hook_sig");
    let v1 = fixture("fixture_v1.dll");
    let v2 = fixture("fixture_v2.dll");
    let v1_s = v1.to_str().unwrap();
    let v2_s = v2.to_str().unwrap();
    let sym_v1 = write_internal_symbols_file(&dir, &manifest, "v1");

    // 9. hook: clean frame, RIP-in-prologue, short leaf, branch hazard, vtable swap, IAT, and --callsite
    let hook_clean_txt = assert_ok(&run_cli(["hook", v1_s, "hook_clean_frame"]), "hook human");
    assert!(hook_clean_txt.contains("Overall Verdict"));
    assert!(hook_clean_txt.contains("SAFE"));
    assert!(hook_clean_txt.contains("Verified Masked Byte Signature"));

    let hook_clean = assert_json_ok(
        &run_cli(["hook", v1_s, "hook_clean_frame", "--json"]),
        "hook clean json",
    );
    assert_eq!(hook_clean["overall_verdict"].as_str(), Some("Safe"));
    assert_eq!(
        hook_clean["detour_5b"]["reloc_patches"].as_array().unwrap().len(),
        0
    );

    let hook_rip = assert_json_ok(
        &run_cli(["hook", v1_s, "hook_rip_in_prologue", "--json"]),
        "hook rip json",
    );
    assert!(
        hook_rip["detour_14b"]["reloc_patches"].as_array().unwrap().len() >= 2,
        "hook_rip_in_prologue should detect both RIP-rel instructions"
    );

    let hook_short = assert_json_ok(
        &run_cli(["hook", v1_s, "hook_short_leaf", "--json"]),
        "hook short leaf json",
    );
    assert_eq!(hook_short["overall_verdict"].as_str(), Some("Unsafe"));
    assert_eq!(hook_short["detour_5b"]["too_short"].as_bool(), Some(true));

    let hook_branch = assert_json_ok(
        &run_cli(["hook", v1_s, "hook_branch_into_prologue", "--json"]),
        "hook branch hazard json",
    );
    assert_eq!(hook_branch["overall_verdict"].as_str(), Some("Unsafe"));
    assert!(
        !hook_branch["detour_5b"]["branch_hazards"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    let hook_vtable = assert_json_ok(
        &run_cli([
            "hook",
            v1_s,
            "Derived::render",
            "--symbols",
            sym_v1.to_str().unwrap(),
            "--json",
        ]),
        "hook Derived::render",
    );
    assert_eq!(
        hook_vtable["recommended_strategy"].as_str(),
        Some("VtableSwap")
    );

    let hook_iat = assert_json_ok(
        &run_cli(["hook", v1_s, "synthetic_host.dll!host_trace_sink", "--json"]),
        "hook IAT",
    );
    assert_eq!(hook_iat["recommended_strategy"].as_str(), Some("IatHook"));

    let callsite_rva = manifest["v1"]["chain_calls"]["entry_to_mid_callsite_rva"]
        .as_u64()
        .unwrap();
    let hook_cs_txt = assert_ok(
        &run_cli([
            "hook",
            v1_s,
            &format!("0x{callsite_rva:x}"),
            "--callsite",
        ]),
        "hook --callsite human",
    );
    assert!(hook_cs_txt.contains("DirectCallRel32"));

    let hook_cs = assert_json_ok(
        &run_cli([
            "hook",
            v1_s,
            &format!("0x{callsite_rva:x}"),
            "--callsite",
            "--json",
        ]),
        "hook --callsite json",
    );
    assert_eq!(hook_cs["kind"].as_str(), Some("DirectCallRel32"));
    assert_eq!(hook_cs["verdict"].as_str(), Some("Safe"));

    // 10. sig: emit unique signature, scan cross-build on v2, and ICF anchor suggestions
    let sig_rip = assert_json_ok(
        &run_cli([
            "sig",
            v1_s,
            "hook_rip_in_prologue",
            "--min-len",
            "12",
            "--max-len",
            "32",
            "--json",
        ]),
        "sig hook_rip_in_prologue",
    );
    assert_eq!(sig_rip["is_unique"].as_bool(), Some(true));
    let pattern = sig_rip["pattern"].as_str().unwrap();
    assert!(pattern.contains('?'), "RIP-relative bytes should be masked: {pattern}");

    let scan_v2_txt = assert_ok(
        &run_cli(["sig", v2_s, "--scan", pattern]),
        "sig --scan human",
    );
    assert!(scan_v2_txt.contains("hook_rip_in_prologue"));

    let scan_v2 = assert_json_ok(
        &run_cli(["sig", v2_s, "--scan", pattern, "--json"]),
        "sig --scan json",
    );
    assert_eq!(scan_v2["match_count"].as_u64(), Some(1));
    assert_eq!(
        scan_v2["matches"][0]["func_name"].as_str(),
        Some("hook_rip_in_prologue")
    );

    let sig_icf_txt = assert_ok(&run_cli(["sig", v1_s, "icf_twin_a"]), "sig icf human");
    assert!(sig_icf_txt.contains("NON-UNIQUE"));
    assert!(sig_icf_txt.contains("Anchor Suggestions"));

    let sig_icf = assert_json_ok(
        &run_cli(["sig", v1_s, "icf_twin_a", "--json"]),
        "sig icf json",
    );
    assert_eq!(sig_icf["is_unique"].as_bool(), Some(false));
    assert_eq!(sig_icf["match_count"].as_u64(), Some(2));
    assert!(!sig_icf["anchor_suggestions"].as_array().unwrap().is_empty());

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// Subcommands 11..13: reloc, unwind-dump, merge-trace
// ============================================================================

#[test]
fn e2e_reloc_with_hook_portfolio() {
    let manifest = load_manifest();
    let dir = temp_dir("reloc");
    let v1 = fixture("fixture_v1.dll");
    let v2 = fixture("fixture_v2.dll");
    let v1_s = v1.to_str().unwrap();
    let v2_s = v2.to_str().unwrap();

    let hook_clean_rva = manifest_rva(&manifest, "v1", "exports", "hook_clean_frame");
    let mid_beta_rva = manifest_rva(&manifest, "v1", "exports", "mid_beta");
    let leaf_gamma_rva = manifest_rva(&manifest, "v1", "exports", "leaf_gamma");
    let short_leaf_rva = manifest_rva(&manifest, "v1", "exports", "hook_short_leaf");
    let icf_a_rva = manifest_rva(&manifest, "v1", "exports", "icf_twin_a");
    let leaf_compute_rva = manifest_rva(&manifest, "v1", "internal_symbols", "LeafDerived::compute");

    let specs = vec![
        HookSpec {
            name: "leaf_gamma".to_string(),
            old_rva: leaf_gamma_rva,
            strategy: None,
            expected_vtable_class: None,
            expected_slot_index: None,
        },
        HookSpec {
            name: "hook_clean_frame".to_string(),
            old_rva: hook_clean_rva,
            strategy: Some(StrategyKind::InlineDetour14B),
            expected_vtable_class: None,
            expected_slot_index: None,
        },
        HookSpec {
            name: "LeafDerived::compute".to_string(),
            old_rva: leaf_compute_rva,
            strategy: Some(StrategyKind::VtableSwap),
            expected_vtable_class: Some("LeafDerived".to_string()),
            expected_slot_index: Some(2),
        },
        HookSpec {
            name: "mid_beta".to_string(),
            old_rva: mid_beta_rva,
            strategy: None,
            expected_vtable_class: None,
            expected_slot_index: None,
        },
        HookSpec {
            name: "hook_short_leaf".to_string(),
            old_rva: short_leaf_rva,
            strategy: Some(StrategyKind::InlineDetour5B),
            expected_vtable_class: None,
            expected_slot_index: None,
        },
        HookSpec {
            name: "icf_twin_a".to_string(),
            old_rva: icf_a_rva,
            strategy: None,
            expected_vtable_class: None,
            expected_slot_index: None,
        },
    ];
    let hooks_path = dir.join("hooks.json");
    fs::write(&hooks_path, serde_json::to_string_pretty(&specs).unwrap()).unwrap();

    // Stripped mode (default) human + JSON
    let reloc_txt = assert_ok(
        &run_cli([
            "reloc",
            v1_s,
            v2_s,
            "--hooks",
            hooks_path.to_str().unwrap(),
        ]),
        "reloc human",
    );
    assert!(reloc_txt.contains("stripped structural"));
    assert!(reloc_txt.contains("PrologueChanged"));
    assert!(reloc_txt.contains("VtableSlotShifted"));
    assert!(reloc_txt.contains("InlinedIntoCallers"));

    let reloc_json = assert_json_ok(
        &run_cli([
            "reloc",
            v1_s,
            v2_s,
            "--hooks",
            hooks_path.to_str().unwrap(),
            "--json",
        ]),
        "reloc json",
    );
    assert_eq!(reloc_json["reloc"]["use_export_names"].as_bool(), Some(false));
    assert_eq!(reloc_json["reloc"]["summary"]["inlined_count"].as_u64(), Some(1));
    assert!(
        reloc_json["reloc"]["summary"]["vtable_shifted_slot_count"]
            .as_u64()
            .unwrap()
            >= 3
    );

    let hp_sum = &reloc_json["hook_portfolio"]["summary"];
    assert_eq!(hp_sum["total"].as_u64(), Some(6));
    assert_eq!(hp_sum["safe_count"].as_u64(), Some(1));
    assert_eq!(hp_sum["prologue_changed_count"].as_u64(), Some(1));
    assert_eq!(hp_sum["vtable_slot_shifted_count"].as_u64(), Some(1));
    assert_eq!(hp_sum["inlined_count"].as_u64(), Some(1));
    assert_eq!(hp_sum["unsafe_count"].as_u64(), Some(1));
    assert_eq!(hp_sum["ambiguous_count"].as_u64(), Some(1));

    // Export-assisted mode resolves ICF twins cleanly (0 ambiguous)
    let reloc_exp = assert_json_ok(
        &run_cli(["reloc", v1_s, v2_s, "--use-exports", "--json"]),
        "reloc --use-exports",
    );
    assert_eq!(reloc_exp["reloc"]["use_export_names"].as_bool(), Some(true));
    assert_eq!(reloc_exp["reloc"]["summary"]["ambiguous_count"].as_u64(), Some(0));

    // Explicit --old-symbols / --new-symbols hints also disambiguate ICF twins in stripped mode
    let old_icf_sym = dir.join("old_icf.json");
    let new_icf_sym = dir.join("new_icf.json");
    fs::write(
        &old_icf_sym,
        serde_json::to_string(&json!({
            format!("0x{:x}", manifest_rva(&manifest, "v1", "exports", "icf_twin_a")): "twin_alpha",
            format!("0x{:x}", manifest_rva(&manifest, "v1", "exports", "icf_twin_b")): "twin_beta",
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        &new_icf_sym,
        serde_json::to_string(&json!({
            format!("0x{:x}", manifest_rva(&manifest, "v2", "exports", "icf_twin_a")): "twin_alpha",
            format!("0x{:x}", manifest_rva(&manifest, "v2", "exports", "icf_twin_b")): "twin_beta",
        }))
        .unwrap(),
    )
    .unwrap();
    let reloc_hinted = assert_json_ok(
        &run_cli([
            "reloc",
            v1_s,
            v2_s,
            "--old-symbols",
            old_icf_sym.to_str().unwrap(),
            "--new-symbols",
            new_icf_sym.to_str().unwrap(),
            "--json",
        ]),
        "reloc --old-symbols --new-symbols",
    );
    assert_eq!(reloc_hinted["reloc"]["use_export_names"].as_bool(), Some(false));
    assert_eq!(
        reloc_hinted["reloc"]["summary"]["ambiguous_count"].as_u64(),
        Some(0)
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_unwind_dump_and_merge_trace() {
    let dir = temp_dir("unwind_trace");
    let v1 = fixture("fixture_v1.dll");
    let dmp = fixture("fixture_v1.dmp");
    let trace_file = fixture("fixture_v1.trace.jsonl");
    let v1_s = v1.to_str().unwrap();

    // 12. unwind-dump (human + json + --thread)
    let unwind_txt = assert_ok(
        &run_cli(["unwind-dump", v1_s, dmp.to_str().unwrap(), "--thread", "4096"]),
        "unwind-dump human",
    );
    assert!(unwind_txt.contains("leaf_gamma"));
    assert!(unwind_txt.contains("mid_beta"));
    assert!(unwind_txt.contains("entry_alpha"));
    assert!(unwind_txt.contains("Rejected Stale Stack Pointers (1)"));
    assert!(unwind_txt.contains("tail_target"));

    let unwind_json = assert_json_ok(
        &run_cli(["unwind-dump", v1_s, dmp.to_str().unwrap(), "--json"]),
        "unwind-dump json",
    );
    assert_eq!(unwind_json["thread_id"].as_u64(), Some(4096));
    assert_eq!(unwind_json["graph_path_verified"].as_bool(), Some(true));
    let frames = unwind_json["frames"].as_array().unwrap();
    assert_eq!(frames.len(), 3);
    assert_eq!(frames[0]["symbol_name"].as_str(), Some("leaf_gamma"));
    assert_eq!(frames[1]["symbol_name"].as_str(), Some("mid_beta"));
    assert_eq!(frames[2]["symbol_name"].as_str(), Some("entry_alpha"));
    assert_eq!(
        unwind_json["rejected_stale_pointers"].as_array().unwrap().len(),
        1
    );

    // 13. merge-trace (human + json + --hooks coverage)
    let hooks_path = dir.join("trace_hooks.json");
    fs::write(
        &hooks_path,
        serde_json::to_string_pretty(&json!(["callback_add", "hook_clean_frame"])).unwrap(),
    )
    .unwrap();

    let merge_txt = assert_ok(
        &run_cli([
            "merge-trace",
            v1_s,
            trace_file.to_str().unwrap(),
            "--hooks",
            hooks_path.to_str().unwrap(),
        ]),
        "merge-trace human",
    );
    assert!(merge_txt.contains("invoke_callback"));
    assert!(merge_txt.contains("LeafDerived"));
    assert!(merge_txt.contains("BaseB"));
    assert!(merge_txt.contains("OBSERVED"));
    assert!(merge_txt.contains("UNOBSERVED"));

    let merge_json = assert_json_ok(
        &run_cli([
            "merge-trace",
            v1_s,
            trace_file.to_str().unwrap(),
            "--hooks",
            hooks_path.to_str().unwrap(),
            "--json",
        ]),
        "merge-trace json",
    );
    assert_eq!(merge_json["summary"]["dynamic_only_count"].as_u64(), Some(2));
    assert_eq!(
        merge_json["summary"]["resolved_indirect_site_count"].as_u64(),
        Some(3)
    );
    assert_eq!(
        merge_json["summary"]["runtime_rtti_annotated_edge_count"].as_u64(),
        Some(4)
    );
    assert_eq!(
        merge_json["hook_coverage"]["observed_count"].as_u64(),
        Some(1)
    );
    assert_eq!(
        merge_json["hook_coverage"]["unobserved_count"].as_u64(),
        Some(1)
    );

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// Subcommand 14: addrlib-check (v5, v2, bad v5, contracts pass/fail, cpp-out, diff)
// ============================================================================

fn build_passing_contract_manifest() -> ContractManifest {
    ContractManifest {
        schema: addrlib::CONTRACT_MANIFEST_SCHEMA.to_string(),
        name: "fixture_v1_cli_contracts".to_string(),
        module_name: Some("fixture_v1.dll".to_string()),
        functions: vec![FunctionContract {
            label: "hook_clean_frame".to_string(),
            id: Some(1013),
            rva: None,
            require_function_entry: true,
            require_hook_strategy: Some(StrategyKind::InlineDetour5B),
            require_unique_sig: true,
            expected_vtable_class: None,
            expected_slot_index: None,
        }],
        classes: vec![
            ClassContract {
                class_name: "Derived".to_string(),
                vtable_id: Some(1017),
                vtable_rva: None,
                subobject_offset: 0,
                min_slots: 6,
                expected_bases: vec![("BaseA".to_string(), 0), ("BaseB".to_string(), 16)],
                expected_pure_slots: Vec::new(),
                expected_ctor_ids: vec![1010],
                slot_checks: vec![SlotExpectation {
                    slot_index: 3,
                    label: "render".to_string(),
                    expected_id: None,
                    expect_pure_stub: Some(false),
                    expect_adjustor_delta: None,
                    require_function_entry: true,
                    expect_same_target_as_primary_slot: None,
                    require_hook_strategy: Some(StrategyKind::VtableSwap),
                }],
            },
            ClassContract {
                class_name: "Derived".to_string(),
                vtable_id: Some(1018),
                vtable_rva: None,
                subobject_offset: 16,
                min_slots: 2,
                expected_bases: vec![("BaseB".to_string(), 16)],
                expected_pure_slots: Vec::new(),
                expected_ctor_ids: vec![1010],
                slot_checks: vec![SlotExpectation {
                    slot_index: 0,
                    label: "render_thunk".to_string(),
                    expected_id: None,
                    expect_pure_stub: Some(false),
                    expect_adjustor_delta: Some(-16),
                    require_function_entry: true,
                    expect_same_target_as_primary_slot: Some(3),
                    require_hook_strategy: None,
                }],
            },
        ],
    }
}

#[test]
fn e2e_addrlib_check_validation_contracts_cpp_and_diff() {
    let manifest = load_manifest();
    let dir = temp_dir("addrlib");
    let v1 = fixture("fixture_v1.dll");
    let v2 = fixture("fixture_v2.dll");
    let v5_lib = fixture("fixture_v1.versionlib.bin");
    let v2_lib = fixture("fixture_v1_v2fmt.versionlib.bin");
    let bad_lib = fixture("fixture_v1_bad.versionlib.bin");

    // 1. Valid v5 & v2 both pass with exit 0
    for (label, lib_path) in [("v5", &v5_lib), ("v2", &v2_lib)] {
        let j = assert_json_ok(
            &run_cli([
                "addrlib-check",
                v1.to_str().unwrap(),
                lib_path.to_str().unwrap(),
                "--json",
            ]),
            &format!("addrlib-check valid {label}"),
        );
        assert_eq!(j["passed"].as_bool(), Some(true));
        assert_eq!(j["validation"]["error_count"].as_u64(), Some(0));
        assert_eq!(j["validation"]["total_entries"].as_u64(), Some(20));
    }

    // 2. Bad v5 reports all 5 planted faults AND exits non-zero
    let bad_out = run_cli([
        "addrlib-check",
        v1.to_str().unwrap(),
        bad_lib.to_str().unwrap(),
        "--json",
    ]);
    assert!(
        !bad_out.status.success(),
        "addrlib-check must exit non-zero on fixture_v1_bad.versionlib.bin"
    );
    let bad_json: Value = serde_json::from_slice(&bad_out.stdout).expect("valid JSON on failure");
    assert_eq!(bad_json["passed"].as_bool(), Some(false));
    assert_eq!(bad_json["validation"]["error_count"].as_u64(), Some(2));
    assert_eq!(bad_json["validation"]["warning_count"].as_u64(), Some(2));
    assert_eq!(bad_json["validation"]["info_count"].as_u64(), Some(1));

    // 3. Passing declarative contracts + clean-room C++17 guard header generation
    let pass_manifest_path = dir.join("contracts_pass.json");
    let pass_manifest = build_passing_contract_manifest();
    fs::write(&pass_manifest_path, pass_manifest.to_json_pretty().unwrap()).unwrap();
    let cpp_out = dir.join("guards.hpp");

    let pass_txt = assert_ok(
        &run_cli([
            "addrlib-check",
            v1.to_str().unwrap(),
            v5_lib.to_str().unwrap(),
            "--contracts",
            pass_manifest_path.to_str().unwrap(),
            "--cpp-out",
            cpp_out.to_str().unwrap(),
            "--namespace",
            "mygame::guards",
        ]),
        "addrlib-check contracts pass",
    );
    assert!(pass_txt.contains("PASSED"));
    assert!(cpp_out.exists(), "C++17 guard header must be written");
    let cpp_text = fs::read_to_string(&cpp_out).unwrap();
    assert!(cpp_text.contains("namespace mygame::guards"));
    assert!(cpp_text.contains("enum class RefuseStep"));
    assert!(cpp_text.contains("VerifyAllContractIds"));
    assert!(
        !cpp_text.contains("0x"),
        "C++17 guard header must contain zero raw hex literals"
    );

    // 4. Failing contract MUST refuse fail-closed with non-zero exit code
    let mut fail_manifest = build_passing_contract_manifest();
    fail_manifest.classes[1].slot_checks[0].expect_adjustor_delta = Some(-32); // wrong delta!
    let fail_manifest_path = dir.join("contracts_fail.json");
    fs::write(&fail_manifest_path, fail_manifest.to_json_pretty().unwrap()).unwrap();

    let fail_out = run_cli([
        "addrlib-check",
        v1.to_str().unwrap(),
        v5_lib.to_str().unwrap(),
        "--contracts",
        fail_manifest_path.to_str().unwrap(),
        "--json",
    ]);
    assert!(
        !fail_out.status.success(),
        "addrlib-check must exit non-zero when a contract refuses"
    );
    let fail_json: Value = serde_json::from_slice(&fail_out.stdout).expect("valid JSON on refusal");
    assert_eq!(fail_json["passed"].as_bool(), Some(false));
    assert_eq!(fail_json["contracts"]["passed"].as_bool(), Some(false));
    assert!(fail_json["contracts"]["failed_contracts"].as_u64().unwrap() >= 1);

    // 5. --diff comparing v1 versionlib vs synthetic v2 versionlib
    let mut v2_entries = std::collections::BTreeMap::new();
    v2_entries.insert(1001, manifest_rva(&manifest, "v2", "exports", "entry_alpha"));
    v2_entries.insert(1003, manifest_rva(&manifest, "v2", "exports", "leaf_gamma"));
    v2_entries.insert(1013, manifest_rva(&manifest, "v2", "exports", "hook_clean_frame"));
    v2_entries.insert(1099, manifest_rva(&manifest, "v2", "exports", "tail_target"));
    let v2_addrlib = AddrLib::from_entries(
        AddrLibFormat::V5,
        [2, 0, 0, 0],
        "fixture_v2.dll",
        8,
        v2_entries,
    );
    let v2_lib_path = dir.join("fixture_v2.versionlib.bin");
    fs::write(&v2_lib_path, v2_addrlib.encode_v5().unwrap()).unwrap();

    let diff_json = assert_json_ok(
        &run_cli([
            "addrlib-check",
            v1.to_str().unwrap(),
            v5_lib.to_str().unwrap(),
            "--diff",
            v2.to_str().unwrap(),
            v2_lib_path.to_str().unwrap(),
            "--json",
        ]),
        "addrlib-check --diff",
    );
    assert_eq!(diff_json["diff"]["moved_count"].as_u64(), Some(3));
    assert_eq!(diff_json["diff"]["added_count"].as_u64(), Some(1));
    assert_eq!(diff_json["diff"]["removed_count"].as_u64(), Some(17));

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// Subcommand 15: export (ALL 7 outputs + ALL enrichments in one command!)
// ============================================================================

#[test]
fn e2e_export_all_artifacts_and_enrichments() {
    let manifest = load_manifest();
    let dir = temp_dir("export_all");
    let v1 = fixture("fixture_v1.dll");
    let v2 = fixture("fixture_v2.dll");
    let dmp = fixture("fixture_v1.dmp");
    let trace_file = fixture("fixture_v1.trace.jsonl");
    let v5_lib = fixture("fixture_v1.versionlib.bin");

    let hooks_path = dir.join("hooks.json");
    let specs = vec![
        HookSpec {
            name: "hook_clean_frame".to_string(),
            old_rva: manifest_rva(&manifest, "v1", "exports", "hook_clean_frame"),
            strategy: Some(StrategyKind::InlineDetour14B),
            expected_vtable_class: None,
            expected_slot_index: None,
        },
        HookSpec {
            name: "mid_beta".to_string(),
            old_rva: manifest_rva(&manifest, "v1", "exports", "mid_beta"),
            strategy: None,
            expected_vtable_class: None,
            expected_slot_index: None,
        },
    ];
    fs::write(&hooks_path, serde_json::to_string_pretty(&specs).unwrap()).unwrap();

    let contracts_path = dir.join("contracts.json");
    fs::write(
        &contracts_path,
        build_passing_contract_manifest().to_json_pretty().unwrap(),
    )
    .unwrap();

    let bundle_out = dir.join("callmap.json");
    let html_out = dir.join("explorer.html");
    let dot_out = dir.join("calls.dot");
    let mmd_calls_out = dir.join("calls.mmd");
    let mmd_rtti_out = dir.join("rtti.mmd");
    let safe_md_out = dir.join("safe_summary.md");
    let safe_json_out = dir.join("safe_summary.json");

    let export_json = assert_json_ok(
        &run_cli([
            "--addrlib",
            v5_lib.to_str().unwrap(),
            "--json",
            "export",
            v1.to_str().unwrap(),
            "--bundle",
            bundle_out.to_str().unwrap(),
            "--html",
            html_out.to_str().unwrap(),
            "--dot",
            dot_out.to_str().unwrap(),
            "--mermaid-calls",
            mmd_calls_out.to_str().unwrap(),
            "--mermaid-rtti",
            mmd_rtti_out.to_str().unwrap(),
            "--safe-summary-md",
            safe_md_out.to_str().unwrap(),
            "--safe-summary-json",
            safe_json_out.to_str().unwrap(),
            "--root",
            "id:1001",
            "--depth",
            "3",
            "--hook-targets",
            "hook_clean_frame,hook_rip_in_prologue,hook_short_leaf",
            "--reloc-with",
            v2.to_str().unwrap(),
            "--hooks",
            hooks_path.to_str().unwrap(),
            "--dump",
            dmp.to_str().unwrap(),
            "--trace",
            trace_file.to_str().unwrap(),
            "--contracts",
            contracts_path.to_str().unwrap(),
        ]),
        "export all artifacts",
    );

    assert_eq!(export_json["artifacts"].as_array().unwrap().len(), 7);
    assert_eq!(export_json["hook_audit_count"].as_u64(), Some(3));
    assert_eq!(export_json["has_reloc"].as_bool(), Some(true));
    assert_eq!(export_json["has_hook_portfolio"].as_bool(), Some(true));
    assert_eq!(export_json["has_unwind"].as_bool(), Some(true));
    assert_eq!(export_json["has_merged_trace"].as_bool(), Some(true));
    assert_eq!(export_json["has_addrlib_validation"].as_bool(), Some(true));
    assert_eq!(export_json["has_contract_report"].as_bool(), Some(true));

    // 1. Validate callmap.v1 JSON bundle round-trip
    let bundle_raw = fs::read_to_string(&bundle_out).unwrap();
    let bundle = CallMapBundle::from_json(&bundle_raw).expect("valid CallMapBundle");
    assert_eq!(bundle.schema, CALLMAP_SCHEMA_V1);
    assert_eq!(bundle.hook_audits.len(), 3);
    assert!(bundle.reloc.is_some());
    assert!(bundle.hook_portfolio.is_some());
    assert!(bundle.unwind.is_some());
    assert!(bundle.merged_trace.is_some());
    assert!(bundle.addrlib_validation.is_some());
    assert!(bundle.contract_report.is_some());

    // 2. Validate standalone HTML5 explorer (zero external CDN URLs)
    let html = fs::read_to_string(&html_out).unwrap();
    assert!(html.contains("<!DOCTYPE html>"));
    assert!(html.contains("fixture_v1.dll"));
    assert!(!html.contains("https://"));
    assert!(!html.contains("http://"));

    // 3. Validate Graphviz DOT & Mermaid diagrams
    let dot = fs::read_to_string(&dot_out).unwrap();
    assert!(dot.contains("digraph"));
    assert!(dot.contains("entry_alpha"));
    assert!(dot.contains("leaf_gamma"));

    let mmd_calls = fs::read_to_string(&mmd_calls_out).unwrap();
    assert!(mmd_calls.contains("flowchart LR"));
    assert!(mmd_calls.contains("entry_alpha"));

    let mmd_rtti = fs::read_to_string(&mmd_rtti_out).unwrap();
    assert!(mmd_rtti.contains("classDiagram"));
    assert!(mmd_rtti.contains("BaseA <|-- Derived"));
    assert!(mmd_rtti.contains("BaseB <|-- Derived"));
    assert!(mmd_rtti.contains("Derived <|-- LeafDerived"));

    // 4. Validate D-PIP-34 clean-room safe summaries have ZERO leaks
    let safe_md = fs::read_to_string(&safe_md_out).unwrap();
    assert!(
        check_clean_room_leaks(&safe_md).is_empty(),
        "safe_summary.md must have 0 clean-room leaks"
    );
    let safe_json_raw = fs::read_to_string(&safe_json_out).unwrap();
    assert!(
        check_clean_room_leaks(&safe_json_raw).is_empty(),
        "safe_summary.json must have 0 clean-room leaks"
    );
    let safe_val: Value = serde_json::from_str(&safe_json_raw).unwrap();
    assert_eq!(safe_val["schema"].as_str(), Some(SAFE_SUMMARY_SCHEMA_V1));

    // Also verify human-readable terminal table for `export`
    let human_bundle = dir.join("human_bundle.json");
    let export_txt = assert_ok(
        &run_cli([
            "export",
            v1.to_str().unwrap(),
            "--bundle",
            human_bundle.to_str().unwrap(),
        ]),
        "export human",
    );
    assert!(export_txt.contains("Exported 1 Artifact(s)"));
    assert!(export_txt.contains("bundle (callmap.v1)"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_out_json_auto_mode_reloc_progress_and_info_entropy_fields() {
    let v1 = fixture("fixture_v1.dll");
    let v2 = fixture("fixture_v2.dll");
    let dir = temp_dir("v013_ergonomics");

    // 1. `reloc --out report.json` WITHOUT explicit `--json` must write valid JSON (not a text table)
    //    AND emit progress lines to stderr while leaving stdout empty.
    let out_json = dir.join("auto_reloc.json");
    let output = run_cli([
        "reloc",
        v1.to_str().unwrap(),
        v2.to_str().unwrap(),
        "--out",
        out_json.to_str().unwrap(),
    ]);
    let stdout = assert_ok(&output, "reloc --out *.json");
    assert!(
        stdout.trim().is_empty(),
        "stdout should be empty when --out is set"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("[reloc]"),
        "reloc should emit progress lines to stderr, got: {stderr}"
    );
    let parsed: Value = serde_json::from_str(&fs::read_to_string(&out_json).unwrap())
        .expect("--out *.json must produce valid JSON even without explicit --json");
    assert!(parsed["reloc"]["summary"]["matched_count"].as_u64().unwrap_or(0) > 0);

    // 2. `info --json` exposes `max_exec_entropy`, `warnings` (empty on clean fixture),
    //    and `rtti.vcalls_analyzed == true`.
    let info_json = assert_json_ok(
        &run_cli(["info", v1.to_str().unwrap(), "--json"]),
        "info entropy json",
    );
    assert!(info_json["max_exec_entropy"].is_f64());
    assert!(info_json["warnings"].as_array().is_some_and(Vec::is_empty));
    assert_eq!(info_json["rtti"]["vcalls_analyzed"].as_bool(), Some(true));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_v014_import_root_tsv_commas_and_vcalls_analyzed_flag() {
    let v1 = fixture("fixture_v1.dll");
    let dir = temp_dir("v014_regressions");

    // 1. `rtti --json` skips vcall resolution and explicitly flags `summary.vcalls_analyzed == false`.
    let rtti_json = assert_json_ok(
        &run_cli(["rtti", v1.to_str().unwrap(), "--json"]),
        "rtti vcalls_analyzed json",
    );
    assert_eq!(rtti_json["summary"]["vcalls_analyzed"].as_bool(), Some(false));

    // 2. Import-rooted neighborhood diagrams (`--root synthetic_host.dll!host_trace_sink --depth 1`)
    //    must include all 3 direct callers in both DOT and Mermaid outputs.
    let dot_path = dir.join("import_root.dot");
    let mmd_path = dir.join("import_root.mmd");
    assert_json_ok(
        &run_cli([
            "export",
            v1.to_str().unwrap(),
            "--root",
            "synthetic_host.dll!host_trace_sink",
            "--depth",
            "1",
            "--dot",
            dot_path.to_str().unwrap(),
            "--mermaid-calls",
            mmd_path.to_str().unwrap(),
            "--json",
        ]),
        "export import-rooted diagrams",
    );
    let dot = fs::read_to_string(&dot_path).unwrap();
    let mmd = fs::read_to_string(&mmd_path).unwrap();
    assert_eq!(
        dot.matches(" -> ").count(),
        3,
        "import-rooted DOT should contain 3 incoming caller edges, got:\n{dot}"
    );
    assert_eq!(
        mmd.matches("-->").count(),
        3,
        "import-rooted Mermaid should contain 3 incoming caller edges, got:\n{mmd}"
    );

    // 3. TSV symbol tables containing commas (`Example(int, double)`, `Example<T, U>`) parse cleanly.
    let callers_json = assert_json_ok(
        &run_cli(["callers", v1.to_str().unwrap(), "entry_alpha", "--json"]),
        "callers entry_alpha",
    );
    let target_rva = callers_json["target_rva"].as_u64().unwrap();
    let tsv_path = dir.join("symbols.tsv");
    for sym_name in ["Example(int)", "Example(int, double)", "Example<T, U>"] {
        fs::write(&tsv_path, format!("rva\tname\n{target_rva}\t{sym_name}\n")).unwrap();
        let funcs_json = assert_json_ok(
            &run_cli([
                "funcs",
                v1.to_str().unwrap(),
                "--symbols",
                tsv_path.to_str().unwrap(),
                "--filter",
                "Example",
                "--json",
            ]),
            &format!("funcs TSV {sym_name}"),
        );
        let funcs = funcs_json["functions"].as_array().unwrap();
        assert_eq!(funcs.len(), 1);
        assert_eq!(funcs[0]["name"].as_str(), Some(sym_name));
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_scan_contracts_and_addrlib_check_scan() {
    let v1 = fixture("fixture_v1.dll");
    let v5_lib = fixture("fixture_v1.versionlib.bin");
    let dir = temp_dir("scan_contracts");

    // Create a realistic synthetic plugin tree matching fixture_v1.versionlib.bin (v1.0.0.0).
    let plugin_src = dir.join("DemoPlugin").join("src");
    fs::create_dir_all(&plugin_src).unwrap();
    fs::write(
        plugin_src.join("main.cpp"),
        r#"
constexpr REL::Version kRuntime{ 1, 0, 0, 0 };
constexpr std::uint32_t kEntryAlphaId = 1001; // ID::entry_alpha
constexpr std::uint32_t kHookCleanId = 1013;  // ID::hook_clean_frame

struct Id { const char* name; std::uint32_t id; const char* note; };
constexpr std::array<Id, 3> kIds{ {
    { "Derived.vtable.primary", 1017, "VTABLE_Derived, checked by RTTI" }, // +0x0, 6 slots
    { "Derived.vtable.BaseB", 1018, "VTABLE_Derived[1], checked by RTTI" }, // +0x10, 2 slots
    { "leaf_gamma", 1003, "libxse" },
} };

void init() {
    auto fn = REL::ID(kEntryAlphaId).offset();
    REL::Relocation<std::uintptr_t> clean{ REL::ID(kHookCleanId) };
    trampoline.write_branch<5>(clean.address(), &MyHook);
}
"#,
    )
    .unwrap();

    let contracts_out = dir.join("scanned_contracts.json");
    let hooks_out = dir.join("scanned_hooks.json");

    // 1. Human-readable scan-contracts emits Plain-English Summary & writes manifest + hooks JSON.
    let txt = assert_ok(
        &run_cli([
            "scan-contracts",
            dir.to_str().unwrap(),
            "--contracts-out",
            contracts_out.to_str().unwrap(),
            "--hooks-out",
            hooks_out.to_str().unwrap(),
        ]),
        "scan-contracts human",
    );
    assert!(txt.contains("Plain-English Summary"));
    assert!(txt.contains("DemoPlugin"));
    assert!(txt.contains("1.0.0.0"));
    assert!(contracts_out.exists());
    assert!(hooks_out.exists());

    // 2. JSON output verifies synthesized contracts and hook portfolio.
    let scanned_json = assert_json_ok(
        &run_cli(["scan-contracts", dir.to_str().unwrap(), "--json"]),
        "scan-contracts json",
    );
    assert_eq!(scanned_json["plugin_count"].as_u64(), Some(1));
    assert_eq!(scanned_json["unique_id_count"].as_u64(), Some(5));
    assert_eq!(
        scanned_json["manifest"]["classes"].as_array().unwrap().len(),
        2
    );
    assert_eq!(
        scanned_json["hook_portfolio"]["hooks"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // 3. `addrlib-check --scan <dir>` verifies the scanned plugin tree directly against fixture_v1.dll!
    let check_ok = assert_json_ok(
        &run_cli([
            "addrlib-check",
            v1.to_str().unwrap(),
            v5_lib.to_str().unwrap(),
            "--scan",
            dir.to_str().unwrap(),
            "--json",
        ]),
        "addrlib-check --scan pass",
    );
    assert_eq!(check_ok["passed"].as_bool(), Some(true));
    assert_eq!(check_ok["contracts"]["passed"].as_bool(), Some(true));
    assert_eq!(check_ok["contracts"]["total_contracts"].as_u64(), Some(5));

    // 4. Changing the plugin's runtime version pin to 9.9.9.0 MUST fail closed on `addrlib-check --scan`!
    let mismatch_dir = dir.join("WrongVersionPlugin").join("src");
    fs::create_dir_all(&mismatch_dir).unwrap();
    fs::write(
        mismatch_dir.join("main.cpp"),
        r#"
constexpr REL::Version kRuntime{ 9, 9, 9, 0 };
void init() { auto x = REL::ID(1001).offset(); }
"#,
    )
    .unwrap();
    let check_bad = run_cli([
        "addrlib-check",
        v1.to_str().unwrap(),
        v5_lib.to_str().unwrap(),
        "--scan",
        mismatch_dir.to_str().unwrap(),
        "--json",
    ]);
    assert!(
        !check_bad.status.success(),
        "addrlib-check --scan must exit non-zero when runtime version pin mismatches"
    );
    let check_bad_json: Value = serde_json::from_slice(&check_bad.stdout).unwrap();
    assert_eq!(check_bad_json["passed"].as_bool(), Some(false));
    assert_eq!(
        check_bad_json["version_pin_mismatches"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_update_check_pass_and_action_required() {
    let manifest = load_manifest();
    let v1 = fixture("fixture_v1.dll");
    let v2 = fixture("fixture_v2.dll");
    let v1_lib = fixture("fixture_v1.versionlib.bin");
    let dir = temp_dir("update_check");

    // Build a valid v2 Address Library (version 2.0.0.0) mapping unchanged/relocated functions.
    let mut v2_entries = std::collections::BTreeMap::new();
    v2_entries.insert(1001, manifest_rva(&manifest, "v2", "exports", "entry_alpha"));
    v2_entries.insert(1003, manifest_rva(&manifest, "v2", "exports", "leaf_gamma"));
    v2_entries.insert(1013, manifest_rva(&manifest, "v2", "exports", "hook_clean_frame"));
    let v2_addrlib = AddrLib::from_entries(
        AddrLibFormat::V5,
        [2, 0, 0, 0],
        "fixture_v2.dll",
        8,
        v2_entries,
    );
    let v2_lib = dir.join("fixture_v2.versionlib.bin");
    fs::write(&v2_lib, v2_addrlib.encode_v5().unwrap()).unwrap();

    // 1. SAFE TO SHIP scenario: SafePlugin pinned to 2.0.0.0 using entry_alpha (1001) & leaf_gamma (1003).
    let safe_root = dir.join("safe_plugins");
    let safe_src = safe_root.join("SafePlugin").join("src");
    fs::create_dir_all(&safe_src).unwrap();
    fs::write(
        safe_src.join("main.cpp"),
        r#"
constexpr REL::Version kRuntime{ 2, 0, 0, 0 };
void init() {
    auto a = REL::ID(1001).offset(); // ID::entry_alpha
    auto b = REL::ID(1003).offset(); // ID::leaf_gamma
}
"#,
    )
    .unwrap();

    let safe_txt = assert_ok(
        &run_cli([
            "update-check",
            v1.to_str().unwrap(),
            v2.to_str().unwrap(),
            "--old-addrlib",
            v1_lib.to_str().unwrap(),
            "--new-addrlib",
            v2_lib.to_str().unwrap(),
            "--scan",
            safe_root.to_str().unwrap(),
        ]),
        "update-check safe human",
    );
    assert!(safe_txt.contains("SAFE TO SHIP"));
    assert!(safe_txt.contains("SafePlugin"));

    let safe_json = assert_json_ok(
        &run_cli([
            "update-check",
            v1.to_str().unwrap(),
            v2.to_str().unwrap(),
            "--old-addrlib",
            v1_lib.to_str().unwrap(),
            "--new-addrlib",
            v2_lib.to_str().unwrap(),
            "--scan",
            safe_root.to_str().unwrap(),
            "--json",
        ]),
        "update-check safe json",
    );
    assert_eq!(safe_json["verdict"].as_str(), Some("SAFE"));
    assert_eq!(safe_json["passed"].as_bool(), Some(true));
    assert_eq!(safe_json["plugin_impacts"][0]["status"].as_str(), Some("SAFE"));

    // 2. Patch-day ACTION REQUIRED scenario (NO --new-addrlib yet!):
    //    - SafePlugin only touches leaf_gamma (1003) -> SAFE
    //    - BrokenPlugin touches mid_beta (1002 -> inlined in v2!), hooks hook_clean_frame (1013 ->
    //      14B prologue mutated in v2!), and depends on Derived primary vtable (1017 -> slots shifted!)
    let mixed_root = dir.join("mixed_plugins");
    let p_safe = mixed_root.join("SafePlugin").join("src");
    let p_broken = mixed_root.join("BrokenPlugin").join("src");
    fs::create_dir_all(&p_safe).unwrap();
    fs::create_dir_all(&p_broken).unwrap();
    fs::write(
        p_safe.join("main.cpp"),
        r#"
constexpr REL::Version kRuntime{ 1, 0, 0, 0 };
void init() { auto b = REL::ID(1003).offset(); } // ID::leaf_gamma
"#,
    )
    .unwrap();
    fs::write(
        p_broken.join("main.cpp"),
        r#"
constexpr REL::Version kRuntime{ 1, 0, 0, 0 };
struct Id { const char* name; std::uint32_t id; const char* note; };
constexpr std::array<Id, 2> kIds{ {
    { "mid_beta", 1002, "libxse" },
    { "Derived.vtable.primary", 1017, "VTABLE_Derived, checked by RTTI" },
} };
void install() {
    REL::Relocation<std::uintptr_t> clean{ REL::ID(1013) }; // ID::hook_clean_frame
    trampoline.write_branch<6>(clean.address(), &HookFn);
}
"#,
    )
    .unwrap();

    let broken_out = run_cli([
        "update-check",
        v1.to_str().unwrap(),
        v2.to_str().unwrap(),
        "--old-addrlib",
        v1_lib.to_str().unwrap(),
        "--scan",
        mixed_root.to_str().unwrap(),
        "--json",
    ]);
    assert!(
        !broken_out.status.success(),
        "update-check must exit non-zero when plugins break on new build"
    );
    let broken_json: Value = serde_json::from_slice(&broken_out.stdout)
        .expect("valid JSON even on ACTION_REQUIRED exit");
    assert_eq!(broken_json["verdict"].as_str(), Some("ACTION_REQUIRED"));
    assert_eq!(broken_json["passed"].as_bool(), Some(false));

    let plugins = broken_json["plugin_impacts"].as_array().unwrap();
    let safe_p = plugins
        .iter()
        .find(|p| p["plugin"].as_str() == Some("SafePlugin"))
        .unwrap();
    let broken_p = plugins
        .iter()
        .find(|p| p["plugin"].as_str() == Some("BrokenPlugin"))
        .unwrap();
    assert_eq!(safe_p["safe"].as_bool(), Some(true));
    assert_eq!(broken_p["safe"].as_bool(), Some(false));

    let fn_impacts = broken_json["function_impacts"].as_array().unwrap();
    assert!(
        fn_impacts
            .iter()
            .any(|f| f["label"].as_str() == Some("mid_beta") && f["status"].as_str() == Some("Inlined")),
        "mid_beta must be flagged Inlined, got: {fn_impacts:?}"
    );
    assert!(
        fn_impacts.iter().any(|f| f["id"].as_u64() == Some(1013)
            && f["status"].as_str() == Some("PrologueChanged")),
        "hook_clean_frame (1013) must be flagged PrologueChanged, got: {fn_impacts:?}"
    );
    let cls_impacts = broken_json["class_impacts"].as_array().unwrap();
    assert!(
        cls_impacts.iter().any(|c| c["class_name"].as_str() == Some("Derived")
            && c["status"].as_str() == Some("VtableSlotShifted")),
        "Derived vtable must be flagged VtableSlotShifted, got: {cls_impacts:?}"
    );

    // 3. With --new-addrlib (v2.0.0.0) against SafePlugin pinned to 1.0.0.0 -> flags version pin mismatch!
    let pin_out = run_cli([
        "update-check",
        v1.to_str().unwrap(),
        v2.to_str().unwrap(),
        "--old-addrlib",
        v1_lib.to_str().unwrap(),
        "--new-addrlib",
        v2_lib.to_str().unwrap(),
        "--scan",
        p_safe.to_str().unwrap(),
        "--json",
    ]);
    assert!(!pin_out.status.success());
    let pin_json: Value = serde_json::from_slice(&pin_out.stdout).unwrap();
    assert_eq!(
        pin_json["version_pin_mismatches"].as_array().unwrap().len(),
        1
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_sysinfo_memory_and_storage_limits() {
    let dir = temp_dir("memory_storage");
    let manifest = load_manifest();
    let v1 = fixture("fixture_v1.dll");
    let v2 = fixture("fixture_v2.dll");
    let v1_lib = fixture("fixture_v1.versionlib.bin");
    let mut v2_entries = std::collections::BTreeMap::new();
    v2_entries.insert(1001, manifest_rva(&manifest, "v2", "exports", "entry_alpha"));
    v2_entries.insert(1003, manifest_rva(&manifest, "v2", "exports", "leaf_gamma"));
    v2_entries.insert(1013, manifest_rva(&manifest, "v2", "exports", "hook_clean_frame"));
    let v2_addrlib = AddrLib::from_entries(
        AddrLibFormat::V5,
        [2, 0, 0, 0],
        "fixture_v2.dll",
        8,
        v2_entries,
    );
    let v2_lib = dir.join("fixture_v2.versionlib.bin");
    fs::write(&v2_lib, v2_addrlib.encode_v5().unwrap()).unwrap();
    let v1_s = v1.to_str().unwrap();
    let v2_s = v2.to_str().unwrap();

    // 1. `sysinfo` human + JSON reports detected RAM, disk storage, CPU threads, and active limits.
    let sys_txt = assert_ok(&run_cli(["sysinfo"]), "sysinfo human");
    assert!(sys_txt.contains("Plain-English Summary"));
    assert!(sys_txt.contains("Memory & Hardware Budget"));
    assert!(sys_txt.contains("Execution Profile"));

    let sys_json = assert_json_ok(&run_cli(["sysinfo", "--json"]), "sysinfo json");
    assert_eq!(sys_json["schema"].as_str(), Some("callscope.sysinfo.v1"));
    assert_eq!(sys_json["memory"]["mode"].as_str(), Some("auto"));
    assert_eq!(sys_json["memory"]["storage_mode"].as_str(), Some("unlimited"));
    assert!(
        sys_json["memory"]["system_total_bytes"].as_u64().unwrap_or(0) > 0,
        "system_total_bytes must be detected"
    );
    assert!(
        sys_json["memory"]["storage_total_bytes"].as_u64().unwrap_or(0) > 0,
        "storage_total_bytes must be detected"
    );
    assert!(
        sys_json["memory"]["cpu_threads"].as_u64().unwrap_or(0) >= 1,
        "cpu_threads must be >= 1"
    );

    // 2. Explicit CLI overrides (`--max-ram 75% --max-disk 512M --threads 2 --low-ram`) and env vars.
    let sys_override = assert_json_ok(
        &run_cli([
            "sysinfo",
            "--max-ram",
            "75%",
            "--max-disk",
            "512M",
            "--threads",
            "2",
            "--low-ram",
            "--json",
        ]),
        "sysinfo override",
    );
    assert_eq!(sys_override["memory"]["mode"].as_str(), Some("75%"));
    assert_eq!(sys_override["memory"]["storage_mode"].as_str(), Some("512.0 MiB"));
    assert_eq!(
        sys_override["memory"]["effective_storage_limit_bytes"].as_u64(),
        Some(512 * 1024 * 1024)
    );
    assert_eq!(sys_override["memory"]["profile"].as_str(), Some("low-ram"));
    assert_eq!(sys_override["memory"]["effective_threads"].as_u64(), Some(2));

    let sys_storage_alias = assert_json_ok(
        &run_cli(["sysinfo", "--max-storage", "256M", "--json"]),
        "sysinfo --max-storage alias",
    );
    assert_eq!(
        sys_storage_alias["memory"]["effective_storage_limit_bytes"].as_u64(),
        Some(256 * 1024 * 1024)
    );

    let env_out = Command::new(bin_path())
        .args(["sysinfo", "--json"])
        .env("CALLSCOPE_MAX_RAM", "50%")
        .env("CALLSCOPE_MAX_STORAGE", "128M")
        .env("CALLSCOPE_LOW_RAM", "1")
        .env("CALLSCOPE_THREADS", "2")
        .output()
        .expect("spawn sysinfo with env vars");
    let sys_env = assert_json_ok(&env_out, "sysinfo env overrides");
    assert_eq!(sys_env["memory"]["mode"].as_str(), Some("50%"));
    assert_eq!(
        sys_env["memory"]["effective_storage_limit_bytes"].as_u64(),
        Some(128 * 1024 * 1024)
    );
    assert_eq!(sys_env["memory"]["profile"].as_str(), Some("low-ram"));
    assert_eq!(sys_env["memory"]["effective_threads"].as_u64(), Some(2));

    // 3. `info` default vs `--low-ram`: identical PE/graph/RTTI results, profile recorded accurately.
    let info_human = assert_ok(&run_cli(["info", v1_s]), "info human");
    assert!(info_human.contains("Memory & Hardware Budget"));
    let info_def = assert_json_ok(&run_cli(["info", v1_s, "--json"]), "info default json");
    let info_low_out = run_cli(["info", v1_s, "--low-ram", "--json"]);
    let info_low = assert_json_ok(&info_low_out, "info low-ram json");
    assert_eq!(info_low["memory"]["profile"].as_str(), Some("low-ram"));
    assert_eq!(info_def["pe"], info_low["pe"]);
    assert_eq!(info_def["graph"], info_low["graph"]);
    assert_eq!(info_def["rtti"], info_low["rtti"]);

    // 4. `reloc` default vs `--low-ram`: always-staged old-PE drop produces bit-for-bit identical report!
    let reloc_def_out = run_cli(["reloc", v1_s, v2_s, "--json"]);
    let reloc_def = assert_json_ok(&reloc_def_out, "reloc default");
    let reloc_low_out = run_cli(["reloc", v1_s, v2_s, "--low-ram", "--json"]);
    let reloc_low = assert_json_ok(&reloc_low_out, "reloc low-ram");
    assert_eq!(
        reloc_def, reloc_low,
        "`reloc --low-ram` staged execution must produce identical output to default mode"
    );
    let reloc_def_stderr = String::from_utf8_lossy(&reloc_def_out.stderr);
    assert!(
        reloc_def_stderr.contains("released old PE before loading new PE"),
        "expected always-staged old PE release log on stderr, got:\n{reloc_def_stderr}"
    );

    // 5. `update-check` default vs `--low-ram` (with both old + new addrlib + `--scan`): identical output!
    let uc_scan_dir = dir.join("uc_plugins");
    let uc_plugin = uc_scan_dir.join("DemoPlugin").join("src");
    fs::create_dir_all(&uc_plugin).unwrap();
    fs::write(
        uc_plugin.join("main.cpp"),
        r#"
constexpr REL::Version kRuntime{ 1, 0, 0, 0 };
void init() { auto a = REL::ID(1003).offset(); auto b = REL::ID(1002).offset(); }
"#,
    )
    .unwrap();
    let uc_def_out = run_cli([
        "update-check",
        v1_s,
        v2_s,
        "--old-addrlib",
        v1_lib.to_str().unwrap(),
        "--new-addrlib",
        v2_lib.to_str().unwrap(),
        "--scan",
        uc_scan_dir.to_str().unwrap(),
        "--json",
    ]);
    let uc_low_out = run_cli([
        "update-check",
        v1_s,
        v2_s,
        "--old-addrlib",
        v1_lib.to_str().unwrap(),
        "--new-addrlib",
        v2_lib.to_str().unwrap(),
        "--scan",
        uc_scan_dir.to_str().unwrap(),
        "--low-ram",
        "--json",
    ]);
    assert_eq!(
        uc_def_out.status.code(),
        Some(2),
        "expected ACTION_REQUIRED exit code 2, stderr:\n{}",
        String::from_utf8_lossy(&uc_def_out.stderr)
    );
    assert_eq!(uc_def_out.status.code(), uc_low_out.status.code());
    let uc_def: Value = serde_json::from_slice(&uc_def_out.stdout).expect("uc_def json");
    let uc_low: Value = serde_json::from_slice(&uc_low_out.stdout).expect("uc_low json");
    assert_eq!(
        uc_def, uc_low,
        "`update-check --low-ram` staged execution must match default mode identically"
    );
    let uc_def_stderr = String::from_utf8_lossy(&uc_def_out.stderr);
    assert!(
        uc_def_stderr.contains("released old PE before loading new PE"),
        "expected staged old PE release log in update-check stderr, got:\n{uc_def_stderr}"
    );
    // Whole-binary update-check with --old-addrlib (no --scan) must still flag inlines/vtable shifts.
    let uc_whole_out = run_cli([
        "update-check",
        v1_s,
        v2_s,
        "--old-addrlib",
        v1_lib.to_str().unwrap(),
        "--low-ram",
        "--json",
    ]);
    assert_eq!(uc_whole_out.status.code(), Some(2));
    let uc_whole: Value = serde_json::from_slice(&uc_whole_out.stdout).expect("uc_whole json");
    assert_eq!(uc_whole["verdict"].as_str(), Some("ACTION_REQUIRED"));
    assert_eq!(uc_whole["passed"].as_bool(), Some(false));

    // 6. Streaming `--bundle` export under `--low-ram` matches default export identically.
    let bundle_def = dir.join("default.callmap.json");
    let bundle_low = dir.join("low.callmap.json");
    assert_ok(
        &run_cli([
            "export",
            v1_s,
            "--bundle",
            bundle_def.to_str().unwrap(),
            "--json",
        ]),
        "export bundle default",
    );
    assert_ok(
        &run_cli([
            "export",
            v1_s,
            "--bundle",
            bundle_low.to_str().unwrap(),
            "--low-ram",
            "--json",
        ]),
        "export bundle low-ram",
    );
    let b_def_raw = fs::read_to_string(&bundle_def).unwrap();
    let b_low_raw = fs::read_to_string(&bundle_low).unwrap();
    assert_eq!(b_def_raw, b_low_raw, "streaming low-ram bundle JSON must match default mode");
    let parsed_bundle = CallMapBundle::from_json(&b_low_raw).expect("valid streamed callmap.v1");
    assert_eq!(parsed_bundle.schema, CALLMAP_SCHEMA_V1);

    // 7. Explicit `--max-ram 1B` exits cleanly with code 3 and writes no partial `--out` file.
    let blocked_out_path = dir.join("should_not_exist.json");
    let capped_out = run_cli([
        "info",
        v1_s,
        "--max-ram",
        "1B",
        "--out",
        blocked_out_path.to_str().unwrap(),
    ]);
    assert_eq!(
        capped_out.status.code(),
        Some(3),
        "explicit --max-ram 1B breach must exit with code 3; stderr:\n{}",
        String::from_utf8_lossy(&capped_out.stderr)
    );
    let cap_err = String::from_utf8_lossy(&capped_out.stderr);
    assert!(cap_err.contains("memory limit exceeded"));
    assert!(cap_err.contains("--low-ram"));
    assert!(
        !blocked_out_path.exists(),
        "no partial --out file should be written on memory limit abort"
    );

    // 8. Explicit `--max-disk 32B` on `--out` exits cleanly with code 3 and writes no partial file.
    let disk_out_path = dir.join("disk_capped.json");
    let disk_cap = run_cli([
        "info",
        v1_s,
        "--json",
        "--max-disk",
        "32B",
        "--out",
        disk_out_path.to_str().unwrap(),
    ]);
    assert_eq!(
        disk_cap.status.code(),
        Some(3),
        "explicit --max-disk 32B breach must exit with code 3; stderr:\n{}",
        String::from_utf8_lossy(&disk_cap.stderr)
    );
    let disk_err = String::from_utf8_lossy(&disk_cap.stderr);
    assert!(
        disk_err.contains("storage limit exceeded"),
        "expected storage limit message, got:\n{disk_err}"
    );
    assert!(
        !disk_out_path.exists(),
        "no partial --out file should remain after --max-disk abort"
    );

    // 9. Explicit `--max-storage 64B` on streaming `--bundle` aborts with code 3 and deletes partial file.
    let stream_bundle_path = dir.join("stream_capped.callmap.json");
    let stream_cap = run_cli([
        "export",
        v1_s,
        "--bundle",
        stream_bundle_path.to_str().unwrap(),
        "--max-storage",
        "64B",
    ]);
    assert_eq!(
        stream_cap.status.code(),
        Some(3),
        "explicit --max-storage 64B streaming bundle breach must exit with code 3; stderr:\n{}",
        String::from_utf8_lossy(&stream_cap.stderr)
    );
    let stream_err = String::from_utf8_lossy(&stream_cap.stderr);
    assert!(
        stream_err.contains("storage limit exceeded"),
        "expected storage limit message, got:\n{stream_err}"
    );
    assert!(
        !stream_bundle_path.exists(),
        "partial streaming bundle must be removed on --max-storage abort"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_v018_identical_reloc_update_check_inconclusive_and_guard_cf() {
    let manifest = load_manifest();
    let dir = temp_dir("v018_fixes");
    let v1 = fixture("fixture_v1.dll");
    let v2 = fixture("fixture_v2.dll");
    let host = fixture("synthetic_host.dll");
    let v1_lib = fixture("fixture_v1.versionlib.bin");
    let v1_s = v1.to_str().unwrap();
    let v2_s = v2.to_str().unwrap();
    let host_s = host.to_str().unwrap();

    // 1. Byte-identical `reloc` fast path: 100% matched, 0 ambiguous, 0 vtable diffs.
    let v1_copy = dir.join("fixture_v1_copy.dll");
    fs::copy(&v1, &v1_copy).unwrap();
    let v1_copy_s = v1_copy.to_str().unwrap();
    let id_reloc = assert_json_ok(
        &run_cli(["reloc", v1_s, v1_copy_s, "--json"]),
        "identical reloc json",
    );
    assert_eq!(
        id_reloc["reloc"]["summary"]["matched_count"].as_u64(),
        id_reloc["reloc"]["summary"]["old_function_count"].as_u64()
    );
    assert_eq!(id_reloc["reloc"]["summary"]["ambiguous_count"].as_u64(), Some(0));
    assert_eq!(id_reloc["reloc"]["summary"]["unmatched_old_count"].as_u64(), Some(0));
    assert_eq!(id_reloc["reloc"]["summary"]["unmatched_new_count"].as_u64(), Some(0));
    assert_eq!(id_reloc["reloc"]["summary"]["vtable_shifted_slot_count"].as_u64(), Some(0));
    assert_eq!(id_reloc["reloc"]["summary"]["vtable_inserted_slot_count"].as_u64(), Some(0));
    assert_eq!(id_reloc["reloc"]["summary"]["vtable_removed_slot_count"].as_u64(), Some(0));
    assert_eq!(id_reloc["reloc"]["summary"]["vtable_target_changed_count"].as_u64(), Some(0));
    assert!(
        id_reloc["reloc"]["vtable_diffs"]
            .as_array()
            .unwrap()
            .iter()
            .all(|d| d["slots"]
                .as_array()
                .unwrap()
                .iter()
                .all(|s| s["status"].as_str() == Some("Unchanged"))),
        "byte-identical binary must have zero vtables with slot changes"
    );

    // 2. Byte-identical whole-binary `update-check`: SAFE (exit 0).
    let id_uc = assert_json_ok(
        &run_cli(["update-check", v1_s, v1_copy_s, "--json"]),
        "identical update-check json",
    );
    assert_eq!(id_uc["verdict"].as_str(), Some("SAFE"));
    assert_eq!(id_uc["passed"].as_bool(), Some(true));
    assert!(id_uc["plain_english_summary"]
        .as_str()
        .unwrap()
        .contains("SAFE"));

    // 3. `update-check` with empty `--scan` directory -> INCONCLUSIVE (exit 2), NEVER SAFE!
    let empty_scan = dir.join("empty_scan");
    fs::create_dir_all(&empty_scan).unwrap();
    let empty_scan_out = run_cli([
        "update-check",
        v1_s,
        v1_copy_s,
        "--old-addrlib",
        v1_lib.to_str().unwrap(),
        "--scan",
        empty_scan.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(empty_scan_out.status.code(), Some(2));
    let empty_scan_json: Value = serde_json::from_slice(&empty_scan_out.stdout).unwrap();
    assert_eq!(empty_scan_json["verdict"].as_str(), Some("INCONCLUSIVE"));
    assert_eq!(empty_scan_json["passed"].as_bool(), Some(false));
    assert!(empty_scan_json["plain_english_summary"]
        .as_str()
        .unwrap()
        .contains("INCONCLUSIVE"));

    // 4. `update-check` with empty `--contracts` manifest -> INCONCLUSIVE (exit 2).
    let empty_contracts = dir.join("empty_contracts.json");
    fs::write(
        &empty_contracts,
        r#"{"schema":"callscope.contracts.v1","functions":[],"classes":[]}"#,
    )
    .unwrap();
    let empty_ct_out = run_cli([
        "update-check",
        v1_s,
        v1_copy_s,
        "--old-addrlib",
        v1_lib.to_str().unwrap(),
        "--contracts",
        empty_contracts.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(empty_ct_out.status.code(), Some(2));
    let empty_ct_json: Value = serde_json::from_slice(&empty_ct_out.stdout).unwrap();
    assert_eq!(empty_ct_json["verdict"].as_str(), Some("INCONCLUSIVE"));
    assert_eq!(empty_ct_json["passed"].as_bool(), Some(false));

    // 5. `update-check` comparing unrelated binaries (`fixture_v1.dll` -> `synthetic_host.dll`)
    //    must report INCONCLUSIVE (or ACTION_REQUIRED), NEVER SAFE!
    let unrelated_out = run_cli(["update-check", v1_s, host_s, "--json"]);
    assert_eq!(
        unrelated_out.status.code(),
        Some(2),
        "unrelated binary pair must not return SAFE exit 0"
    );
    let unrelated_json: Value = serde_json::from_slice(&unrelated_out.stdout).unwrap();
    assert_ne!(unrelated_json["verdict"].as_str(), Some("SAFE"));
    assert_eq!(unrelated_json["passed"].as_bool(), Some(false));
    assert!(!unrelated_json["plain_english_summary"]
        .as_str()
        .unwrap()
        .starts_with("SAFE"));

    // 6. Control Flow Guard binary: `info` & `vcall` surface `guard_cf: true`, emit explicit
    //    GuardCF warnings when non-vtable indirect calls remain, and recover CFG virtual calls!
    let mut cfg_bytes = fs::read(&v1).unwrap();
    let e_lfanew = u32::from_le_bytes(cfg_bytes[0x3c..0x40].try_into().unwrap()) as usize;
    let opt = e_lfanew + 24;
    let orig_chars = u16::from_le_bytes(cfg_bytes[opt + 70..opt + 72].try_into().unwrap());
    cfg_bytes[opt + 70..opt + 72].copy_from_slice(&(orig_chars | 0x4000).to_le_bytes());
    let image_base = u64::from_le_bytes(cfg_bytes[opt + 24..opt + 32].try_into().unwrap());
    let num_sections = u16::from_le_bytes(cfg_bytes[e_lfanew + 6..e_lfanew + 8].try_into().unwrap()) as usize;
    let opt_size = u16::from_le_bytes(cfg_bytes[e_lfanew + 20..e_lfanew + 22].try_into().unwrap()) as usize;
    let sec_base = opt + opt_size;
    let mut data_raw = 0usize;
    let mut text_raw = 0usize;
    let mut text_rva = 0u32;
    for i in 0..num_sections {
        let off = sec_base + i * 40;
        let name = std::str::from_utf8(&cfg_bytes[off..off + 8])
            .unwrap_or("")
            .trim_end_matches('\0');
        if name == ".data" {
            cfg_bytes[off + 8..off + 12].copy_from_slice(&0x200u32.to_le_bytes());
            data_raw = u32::from_le_bytes(cfg_bytes[off + 20..off + 24].try_into().unwrap()) as usize;
        } else if name == ".text" {
            text_rva = u32::from_le_bytes(cfg_bytes[off + 12..off + 16].try_into().unwrap());
            text_raw = u32::from_le_bytes(cfg_bytes[off + 20..off + 24].try_into().unwrap()) as usize;
        }
    }
    let load_cfg_dir_off = opt + 112 + 10 * 8;
    cfg_bytes[load_cfg_dir_off..load_cfg_dir_off + 4].copy_from_slice(&0x2100u32.to_le_bytes());
    cfg_bytes[load_cfg_dir_off + 4..load_cfg_dir_off + 8].copy_from_slice(&0x90u32.to_le_bytes());
    let lc_raw = data_raw + 0x100;
    let check_fptr_rva: u32 = 0x21c0;
    let dispatch_fptr_rva: u32 = 0x21c8;
    cfg_bytes[lc_raw..lc_raw + 4].copy_from_slice(&0x90u32.to_le_bytes());
    cfg_bytes[lc_raw + 0x70..lc_raw + 0x78]
        .copy_from_slice(&(image_base + u64::from(check_fptr_rva)).to_le_bytes());
    cfg_bytes[lc_raw + 0x78..lc_raw + 0x80]
        .copy_from_slice(&(image_base + u64::from(dispatch_fptr_rva)).to_le_bytes());

    let fn_rva = manifest_rva(&manifest, "v1", "exports", "dispatch_local_leaf");
    let make_leaf_rva = manifest_rva(&manifest, "v1", "exports", "make_leaf");
    let fn_raw = text_raw + (fn_rva - text_rva) as usize;
    let mut code = Vec::with_capacity(66);
    code.push(0x56);
    code.extend_from_slice(&[0x48, 0x83, 0xec, 0x20]);
    let call_make_rel = (make_leaf_rva as i64 - (fn_rva + code.len() as u32 + 5) as i64) as i32;
    code.push(0xe8);
    code.extend_from_slice(&call_make_rel.to_le_bytes());
    code.extend_from_slice(&[0x48, 0x89, 0xc6, 0x48, 0x89, 0xf1, 0x48, 0x8b, 0x11, 0x48, 0x8b, 0x42, 0x10]);
    let dispatch_disp = (dispatch_fptr_rva as i64 - (fn_rva + code.len() as u32 + 6) as i64) as i32;
    code.extend_from_slice(&[0xff, 0x15]);
    code.extend_from_slice(&dispatch_disp.to_le_bytes());
    code.extend_from_slice(&[0x48, 0x8b, 0x16, 0x48, 0x8b, 0x1a, 0x48, 0x89, 0xd9]);
    let check_disp = (check_fptr_rva as i64 - (fn_rva + code.len() as u32 + 6) as i64) as i32;
    code.extend_from_slice(&[0xff, 0x15]);
    code.extend_from_slice(&check_disp.to_le_bytes());
    code.extend_from_slice(&[0x48, 0x89, 0xf1, 0xff, 0xd3, 0x48, 0x83, 0xc4, 0x20, 0x5e, 0xc3]);
    code.resize(66, 0x90);
    cfg_bytes[fn_raw..fn_raw + 66].copy_from_slice(&code);

    let cfg_dll = dir.join("fixture_v1_cfg.dll");
    fs::write(&cfg_dll, &cfg_bytes).unwrap();
    let cfg_s = cfg_dll.to_str().unwrap();

    let cfg_info = assert_json_ok(&run_cli(["info", cfg_s, "--json"]), "cfg info json");
    assert_eq!(cfg_info["pe"]["guard_cf"].as_bool(), Some(true));
    assert!(
        cfg_info["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("Control Flow Guard")),
        "info must emit GuardCF warning when non-vtable indirect calls remain, got: {:?}",
        cfg_info["warnings"]
    );

    let cfg_vcall = assert_json_ok(
        &run_cli(["vcall", cfg_s, "--func", "dispatch_local_leaf", "--json"]),
        "cfg vcall json",
    );
    assert_eq!(cfg_vcall["guard_cf"].as_bool(), Some(true));
    assert_eq!(cfg_vcall["count"].as_u64(), Some(2));
    assert!(
        cfg_vcall["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("Control Flow Guard")),
        "vcall must emit GuardCF warning"
    );

    // Sanity check `update-check` on `fixture_v1 -> fixture_v2` with no flags still reports ACTION_REQUIRED.
    let v1_v2_uc = run_cli(["update-check", v1_s, v2_s, "--json"]);
    assert_eq!(v1_v2_uc.status.code(), Some(2));
    let v1_v2_json: Value = serde_json::from_slice(&v1_v2_uc.stdout).unwrap();
    assert_eq!(v1_v2_json["verdict"].as_str(), Some("ACTION_REQUIRED"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v019_regressions_timestamp_flip_streaming_reloc_and_guard_cf() {
    let dir = temp_dir("v019_regressions");
    let v1 = fixture("fixture_v1.dll");
    let v1_s = v1.to_str().unwrap();

    // 1. Flip 1 bit in COFF TimeDateStamp (`e_lfanew + 8`).
    let mut flipped_bytes = fs::read(&v1).unwrap();
    let e_lfanew = u32::from_le_bytes(flipped_bytes[0x3c..0x40].try_into().unwrap()) as usize;
    flipped_bytes[e_lfanew + 8] ^= 0x01;
    let flipped = dir.join("fixture_v1_flipped.dll");
    fs::write(&flipped, &flipped_bytes).unwrap();
    let flipped_s = flipped.to_str().unwrap();

    // `reloc --json` (stdout) vs `reloc --json --out` (streamed file) must match 100% identically.
    let stdout_res = run_cli(["reloc", v1_s, flipped_s, "--json"]);
    let stdout_json = assert_json_ok(&stdout_res, "timestamp-flip reloc stdout json");
    assert_eq!(
        stdout_json["reloc"]["summary"]["matched_count"].as_u64(),
        stdout_json["reloc"]["summary"]["old_function_count"].as_u64()
    );
    assert_eq!(stdout_json["reloc"]["summary"]["ambiguous_count"].as_u64(), Some(0));
    assert_eq!(
        stdout_json["reloc"]["summary"]["vtable_shifted_slot_count"].as_u64(),
        Some(0)
    );

    let streamed_path = dir.join("reloc_streamed.json");
    let streamed_res = run_cli([
        "reloc",
        v1_s,
        flipped_s,
        "--json",
        "--out",
        streamed_path.to_str().unwrap(),
    ]);
    assert!(
        streamed_res.status.success(),
        "streamed reloc failed: stderr={}",
        String::from_utf8_lossy(&streamed_res.stderr)
    );
    let streamed_json: Value =
        serde_json::from_slice(&fs::read(&streamed_path).unwrap()).unwrap();
    assert_eq!(stdout_json, streamed_json, "streamed --out JSON must equal stdout JSON");

    // `--max-storage 64B` on streamed `reloc --json --out` must exit 3 and clean up partial output.
    let tiny_path = dir.join("reloc_too_big.json");
    let cap_res = run_cli([
        "reloc",
        v1_s,
        flipped_s,
        "--json",
        "--out",
        tiny_path.to_str().unwrap(),
        "--max-storage",
        "64B",
    ]);
    assert_eq!(cap_res.status.code(), Some(3));
    assert!(
        !tiny_path.exists(),
        "partial streamed reloc file must be removed when --max-storage is exceeded"
    );

    // `update-check` on 1-bit timestamp-flipped PE -> SAFE (exit 0).
    let uc_json = assert_json_ok(
        &run_cli(["update-check", v1_s, flipped_s, "--json"]),
        "timestamp-flip update-check json",
    );
    assert_eq!(uc_json["verdict"].as_str(), Some("SAFE"));
    assert_eq!(uc_json["passed"].as_bool(), Some(true));
    assert_eq!(uc_json["reloc_summary"]["code_changed_count"].as_u64(), Some(0));

    // 2. Empty `--hooks []` -> INCONCLUSIVE (exit 2), NEVER SAFE!
    let empty_hooks = dir.join("empty_hooks.json");
    fs::write(&empty_hooks, r#"{"hooks": []}"#).unwrap();
    let hooks_out = run_cli([
        "update-check",
        v1_s,
        flipped_s,
        "--hooks",
        empty_hooks.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(hooks_out.status.code(), Some(2));
    let hooks_json: Value = serde_json::from_slice(&hooks_out.stdout).unwrap();
    assert_eq!(hooks_json["verdict"].as_str(), Some("INCONCLUSIVE"));
    assert_eq!(hooks_json["passed"].as_bool(), Some(false));

    // 3. Flag-off LoadConfig-only PE (CFG pointers populated, DllCharacteristics & 0x4000 == 0,
    //    zero code sites referencing the CFG pointers): `pe.guard_cf` must be false and no
    //    IMAGE_DLLCHARACTERISTICS_GUARD_CF / Control Flow Guard warning may be emitted.
    let mut lc_bytes = fs::read(&v1).unwrap();
    let opt = e_lfanew + 24;
    let image_base = u64::from_le_bytes(lc_bytes[opt + 24..opt + 32].try_into().unwrap());
    let num_sections = u16::from_le_bytes(lc_bytes[e_lfanew + 6..e_lfanew + 8].try_into().unwrap()) as usize;
    let opt_size = u16::from_le_bytes(lc_bytes[e_lfanew + 20..e_lfanew + 22].try_into().unwrap()) as usize;
    let sec_base = opt + opt_size;
    let mut data_raw = 0usize;
    for i in 0..num_sections {
        let off = sec_base + i * 40;
        let name = std::str::from_utf8(&lc_bytes[off..off + 8])
            .unwrap_or("")
            .trim_end_matches('\0');
        if name == ".data" {
            lc_bytes[off + 8..off + 12].copy_from_slice(&0x200u32.to_le_bytes());
            data_raw = u32::from_le_bytes(lc_bytes[off + 20..off + 24].try_into().unwrap()) as usize;
        }
    }
    let load_cfg_dir_off = opt + 112 + 10 * 8;
    lc_bytes[load_cfg_dir_off..load_cfg_dir_off + 4].copy_from_slice(&0x2100u32.to_le_bytes());
    lc_bytes[load_cfg_dir_off + 4..load_cfg_dir_off + 8].copy_from_slice(&0x94u32.to_le_bytes());
    let lc_raw = data_raw + 0x100;
    lc_bytes[lc_raw..lc_raw + 4].copy_from_slice(&0x94u32.to_le_bytes());
    lc_bytes[lc_raw + 0x70..lc_raw + 0x78].copy_from_slice(&(image_base + 0x21c0).to_le_bytes());
    lc_bytes[lc_raw + 0x78..lc_raw + 0x80].copy_from_slice(&(image_base + 0x21c8).to_le_bytes());
    lc_bytes[lc_raw + 0x90..lc_raw + 0x94].copy_from_slice(&0x100u32.to_le_bytes());
    let lc_dll = dir.join("fixture_v1_flag_off_lc.dll");
    fs::write(&lc_dll, &lc_bytes).unwrap();
    let lc_s = lc_dll.to_str().unwrap();

    let lc_info = assert_json_ok(&run_cli(["info", lc_s, "--json"]), "flag-off LoadConfig info");
    assert_eq!(lc_info["pe"]["guard_cf"].as_bool(), Some(false));
    assert!(
        !lc_info["warnings"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|w| {
                let s = w.as_str().unwrap_or("");
                s.contains("IMAGE_DLLCHARACTERISTICS_GUARD_CF") || s.contains("Control Flow Guard")
            }),
        "flag-off LoadConfig-only PE must not emit GuardCF warning: {:?}",
        lc_info["warnings"]
    );

    let lc_vcall = assert_json_ok(&run_cli(["vcall", lc_s, "--json"]), "flag-off LoadConfig vcall");
    assert_eq!(lc_vcall["guard_cf"].as_bool(), Some(false));
    assert!(
        !lc_vcall["warnings"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|w| {
                let s = w.as_str().unwrap_or("");
                s.contains("IMAGE_DLLCHARACTERISTICS_GUARD_CF") || s.contains("Control Flow Guard")
            }),
        "flag-off LoadConfig-only PE must not emit GuardCF warning in vcall: {:?}",
        lc_vcall["warnings"]
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v0110_code_changed_triggers_inconclusive_while_timestamp_flip_stays_safe() {
    let dir = temp_dir("v0110_code_changed");
    let v1 = fixture("fixture_v1.dll");
    let v1_s = v1.to_str().unwrap();
    let manifest = load_manifest();
    let target_rva = manifest["v1"]["exports"]["leaf_gamma"]
        .as_u64()
        .expect("leaf_gamma export RVA") as u32;

    // Flip 1 bit in a non-prologue immediate byte inside `leaf_gamma` (`add edi, 0x27182818`).
    let mut edited_bytes = fs::read(&v1).unwrap();
    let e_lfanew = u32::from_le_bytes(edited_bytes[0x3c..0x40].try_into().unwrap()) as usize;
    let opt = e_lfanew + 24;
    let num_sections =
        u16::from_le_bytes(edited_bytes[e_lfanew + 6..e_lfanew + 8].try_into().unwrap()) as usize;
    let opt_size =
        u16::from_le_bytes(edited_bytes[e_lfanew + 20..e_lfanew + 22].try_into().unwrap()) as usize;
    let sec_base = opt + opt_size;
    let mut text_raw = 0usize;
    let mut text_rva = 0u32;
    for i in 0..num_sections {
        let off = sec_base + i * 40;
        let name = std::str::from_utf8(&edited_bytes[off..off + 8])
            .unwrap_or("")
            .trim_end_matches('\0');
        if name == ".text" {
            text_rva = u32::from_le_bytes(edited_bytes[off + 12..off + 16].try_into().unwrap());
            text_raw = u32::from_le_bytes(edited_bytes[off + 20..off + 24].try_into().unwrap()) as usize;
        }
    }
    let patch_off = text_raw + (target_rva - text_rva) as usize + 14;
    assert_eq!(edited_bytes[patch_off - 2..patch_off], [0x81, 0xC7]);
    edited_bytes[patch_off] ^= 0x01;
    let edited = dir.join("fixture_v1_edited.dll");
    fs::write(&edited, &edited_bytes).unwrap();
    let edited_s = edited.to_str().unwrap();

    let reloc_json = assert_json_ok(
        &run_cli(["reloc", v1_s, edited_s, "--json"]),
        "code_changed reloc json",
    );
    assert!(
        reloc_json["reloc"]["summary"]["code_changed_count"]
            .as_u64()
            .unwrap_or(0)
            >= 1,
        "expected code_changed_count >= 1: {}",
        reloc_json["reloc"]["summary"]
    );

    let uc_out = run_cli(["update-check", v1_s, edited_s, "--json"]);
    assert_eq!(uc_out.status.code(), Some(2));
    let uc_json: Value = serde_json::from_slice(&uc_out.stdout).unwrap();
    assert_eq!(uc_json["verdict"].as_str(), Some("INCONCLUSIVE"));
    assert_eq!(uc_json["passed"].as_bool(), Some(false));
    assert!(
        uc_json["code_changed_functions"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "code_changed_functions must be populated: {uc_json}"
    );
    let summary_text = uc_json["plain_english_summary"].as_str().unwrap_or("");
    assert!(
        summary_text.contains("modified"),
        "plain_english_summary must mention modified code: {summary_text}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn milestone_1a_export_sqlite_db_subcommands_and_include_unreferenced() {
    let dir = temp_dir("milestone_1a_db");
    let v1 = fixture("fixture_v1.dll");
    let v1_s = v1.to_str().unwrap();
    let direct_db = dir.join("direct.sqlite3");
    let direct_db_s = direct_db.to_str().unwrap();
    let bundle_json = dir.join("bundle.json");
    let bundle_json_s = bundle_json.to_str().unwrap();
    let ingested_db = dir.join("ingested.sqlite3");
    let ingested_db_s = ingested_db.to_str().unwrap();

    // Direct export --sqlite skips callmap.v1 JSON bundle build.
    let exp = assert_json_ok(
        &run_cli([
            "export",
            v1_s,
            "--sqlite",
            direct_db_s,
            "--hook-targets",
            "entry_alpha",
            "--json",
        ]),
        "export --sqlite",
    );
    assert_eq!(exp["artifacts"].as_array().map(Vec::len), Some(1));
    assert_eq!(exp["hook_audit_count"].as_u64(), Some(1));
    assert!(direct_db.exists());

    // Also test db ingest round-trip.
    assert_json_ok(
        &run_cli(["export", v1_s, "--bundle", bundle_json_s, "--json"]),
        "export --bundle",
    );
    let ing = assert_json_ok(
        &run_cli(["db", "ingest", bundle_json_s, "--db", ingested_db_s, "--json"]),
        "db ingest",
    );
    assert_eq!(ing["schema"].as_str(), Some(CALLMAP_SCHEMA_V1));

    // All 7 query actions via CLI --json.
    let st = assert_json_ok(&run_cli(["db", "stats", "--db", direct_db_s, "--json"]), "db stats");
    assert!(st["counts"]["functions"].as_u64().unwrap_or(0) > 0);
    let sr = assert_json_ok(
        &run_cli(["db", "search", "entry_alpha", "--db", direct_db_s, "--limit", "5", "--json"]),
        "db search",
    );
    assert!(!sr["functions"].as_array().unwrap().is_empty());
    let cr = assert_json_ok(
        &run_cli(["db", "callers", "leaf_gamma", "--db", direct_db_s, "--json"]),
        "db callers",
    );
    assert!(!cr["direct_callers"].as_array().unwrap().is_empty());
    let ce = assert_json_ok(
        &run_cli(["db", "callees", "dispatch_all", "--db", direct_db_s, "--depth", "2", "--json"]),
        "db callees",
    );
    assert!(!ce["direct_callees"].as_array().unwrap().is_empty());
    let cl = assert_json_ok(
        &run_cli(["db", "class", "Derived", "--db", direct_db_s, "--json"]),
        "db class",
    );
    assert!(cl["match_count"].as_u64().unwrap_or(0) >= 1);
    let hk = assert_json_ok(
        &run_cli(["db", "hooks", "--db", direct_db_s, "--json"]),
        "db hooks",
    );
    assert_eq!(hk["count"].as_u64(), Some(1));
    let sq = assert_json_ok(
        &run_cli([
            "db",
            "sql",
            "SELECT display_name FROM functions WHERE name = 'entry_alpha'",
            "--db",
            direct_db_s,
            "--json",
        ]),
        "db sql",
    );
    assert_eq!(sq["row_count"].as_u64(), Some(1));

    // Read-only rejection via CLI.
    let bad_sql = run_cli(["db", "sql", "DROP TABLE functions", "--db", direct_db_s]);
    assert!(!bad_sql.status.success());

    // --include-unreferenced flag accepted cleanly and reports unreferenced_gap_count.
    let info_default = assert_json_ok(&run_cli(["info", v1_s, "--json"]), "info default");
    let info_inc = assert_json_ok(
        &run_cli(["info", "--include-unreferenced", v1_s, "--json"]),
        "info --include-unreferenced",
    );
    assert_eq!(info_default["graph"]["unreferenced_gap_count"].as_u64(), Some(0));
    assert!(
        info_inc["graph"]["function_count"].as_u64().unwrap_or(0)
            >= info_default["graph"]["function_count"].as_u64().unwrap_or(0)
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn milestone_1b_map_carry_over_overlay_and_dump() {
    let dir = temp_dir("milestone_1b");
    let v1 = fixture("fixture_v1.dll");
    let v2 = fixture("fixture_v2.dll");
    let v1_s = v1.to_str().unwrap();
    let v2_s = v2.to_str().unwrap();
    let map_path = dir.join("game.map.sqlite3");
    let map_s = map_path.to_str().unwrap();

    // 1. Initialize map & register build.
    let init_j = assert_json_ok(
        &run_cli(["map", "init", "--map", map_s, "--game", "fixture", "--json"]),
        "map init",
    );
    assert_eq!(init_j["journal_mode"].as_str(), Some("wal"));

    let reg_j = assert_json_ok(
        &run_cli([
            "map",
            "register-build",
            v1_s,
            "--map",
            map_s,
            "--label",
            "v1",
            "--json",
        ]),
        "map register-build",
    );
    assert!(!reg_j["pe_sha256"].as_str().unwrap_or("").is_empty());

    // 2. set-name, note, list, show, history.
    let set_j = assert_json_ok(
        &run_cli([
            "map",
            "set-name",
            v1_s,
            "entry_alpha",
            "FixtureAlphaRenamed",
            "--map",
            map_s,
            "--confidence",
            "confirmed",
            "--agent",
            "tester",
            "--batch",
            "seed-1",
            "--evidence",
            "fixture-export",
            "--json",
        ]),
        "map set-name",
    );
    let eid = set_j["entity_id"].as_i64().unwrap();

    assert_json_ok(
        &run_cli([
            "map",
            "note",
            v1_s,
            "entry_alpha",
            "Root fixture entry point",
            "--map",
            map_s,
            "--confidence",
            "confirmed",
            "--agent",
            "tester",
            "--batch",
            "seed-1",
            "--json",
        ]),
        "map note",
    );

    let list_j = assert_json_ok(
        &run_cli(["map", "list", "--map", map_s, "--pe", v1_s, "--json"]),
        "map list",
    );
    assert_eq!(list_j.as_array().map(Vec::len), Some(1));
    assert_eq!(list_j[0]["name"].as_str(), Some("FixtureAlphaRenamed"));

    let show_j = assert_json_ok(
        &run_cli([
            "map",
            "show",
            "--entity",
            &eid.to_string(),
            "--map",
            map_s,
            "--json",
        ]),
        "map show",
    );
    assert_eq!(show_j["notes"].as_array().map(Vec::len), Some(1));

    let hist_j = assert_json_ok(
        &run_cli(["map", "history", "--map", map_s, "--batch", "seed-1", "--json"]),
        "map history",
    );
    assert_eq!(hist_j.as_array().map(Vec::len), Some(1));

    // 3. export-symbols & clean-room export-jsonl.
    let sym_j = assert_json_ok(
        &run_cli([
            "map",
            "export-symbols",
            v1_s,
            "--map",
            map_s,
            "--min-confidence",
            "confirmed",
        ]),
        "map export-symbols",
    );
    assert!(sym_j
        .as_object()
        .unwrap()
        .values()
        .any(|v| v.as_str() == Some("FixtureAlphaRenamed")));

    let clean_jsonl = assert_ok(
        &run_cli(["map", "export-jsonl", "--map", map_s, "--clean-room"]),
        "map export-jsonl --clean-room",
    );
    assert!(clean_jsonl.contains("FixtureAlphaRenamed"));
    assert!(!clean_jsonl.contains("anchors"));

    // Fail-closed leak check: note containing Ghidra-C idiom must refuse --clean-room export.
    let leaky_map = dir.join("leaky.map.sqlite3");
    let leaky_s = leaky_map.to_str().unwrap();
    assert_json_ok(
        &run_cli([
            "map",
            "set-name",
            v1_s,
            "entry_alpha",
            "LeakyCheckTarget",
            "--map",
            leaky_s,
            "--confidence",
            "confirmed",
            "--agent",
            "tester",
            "--batch",
            "leak-1",
            "--json",
        ]),
        "leaky map set-name",
    );
    assert_json_ok(
        &run_cli([
            "map",
            "note",
            v1_s,
            "entry_alpha",
            "Suspicious snippet: val = CONCAT44(hi, lo);",
            "--map",
            leaky_s,
            "--confidence",
            "ai_guess",
            "--agent",
            "tester",
            "--batch",
            "leak-1",
            "--json",
        ]),
        "leaky map note",
    );
    let leak_out = run_cli(["map", "export-jsonl", "--map", leaky_s, "--clean-room"]);
    assert!(
        !leak_out.status.success(),
        "export-jsonl --clean-room must refuse Ghidra-C idioms"
    );
    let leak_stderr = String::from_utf8_lossy(&leak_out.stderr);
    assert!(
        leak_stderr.contains("ghidra_intrinsic"),
        "expected ghidra_intrinsic in stderr, got: {leak_stderr}"
    );

    // 4. reloc --carry-over populates v2 build as carried_over.
    let reloc_j = assert_json_ok(
        &run_cli([
            "reloc",
            v1_s,
            v2_s,
            "--use-exports",
            "--carry-over",
            map_s,
            "--batch",
            "reloc-v1-v2",
            "--json",
        ]),
        "reloc --carry-over",
    );
    assert_eq!(reloc_j["carry_over"]["carried_over"].as_u64(), Some(1));

    let v2_syms = assert_json_ok(
        &run_cli([
            "map",
            "list",
            "--map",
            map_s,
            "--pe",
            v2_s,
            "--min-confidence",
            "carried_over",
            "--json",
        ]),
        "map list v2",
    );
    assert_eq!(v2_syms.as_array().map(Vec::len), Some(1));
    assert_eq!(v2_syms[0]["effective_confidence"].as_str(), Some("carried_over"));

    // 5. --map overlay shows renamed symbol in `funcs` and note in `dump`.
    let funcs_j = assert_json_ok(
        &run_cli([
            "funcs",
            v1_s,
            "--map",
            map_s,
            "--filter",
            "FixtureAlphaRenamed",
            "--json",
        ]),
        "funcs --map overlay",
    );
    assert!(!funcs_j["functions"].as_array().unwrap().is_empty());

    let dump_j = assert_json_ok(
        &run_cli([
            "dump",
            v1_s,
            "entry_alpha",
            "hook_chained_cold",
            "--map",
            map_s,
            "--raw-bytes",
            "--json",
        ]),
        "dump --json",
    );
    assert_eq!(dump_j["mode"].as_str(), Some("asm"));
    assert_eq!(dump_j["count"].as_u64(), Some(2));
    assert_eq!(dump_j["functions"][0]["name"].as_str(), Some("FixtureAlphaRenamed"));
    assert!(dump_j["functions"][0]["notes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|n| n.as_str().unwrap_or("").contains("Root fixture entry point")));
    assert_eq!(dump_j["functions"][1]["has_cold_chunks"].as_bool(), Some(true));

    let dump_txt = assert_ok(
        &run_cli(["dump", v1_s, "hook_chained_cold", "--map", map_s]),
        "dump text",
    );
    assert!(dump_txt.contains("cold chunk"));

    // 6. --mode c and --mode both fail cleanly when worker binary is unavailable.
    for m in ["c", "both"] {
        let out = run_cli([
            "dump",
            v1_s,
            "entry_alpha",
            "--mode",
            m,
            "--worker",
            "/nonexistent/callscope-decomp",
        ]);
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("not found"), "unexpected stderr: {stderr}");
    }

    // 7. Packed section fails closed unless --force-packed is passed.
    let mut bytes = fs::read(&v1).unwrap();
    let e_lfanew = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
    let num_sections = u16::from_le_bytes(bytes[e_lfanew + 6..e_lfanew + 8].try_into().unwrap()) as usize;
    let opt_size = u16::from_le_bytes(bytes[e_lfanew + 20..e_lfanew + 22].try_into().unwrap()) as usize;
    let sec_base = e_lfanew + 24 + opt_size;
    for i in 0..num_sections {
        let off = sec_base + i * 40;
        if std::str::from_utf8(&bytes[off..off + 8])
            .unwrap_or("")
            .trim_end_matches('\0')
            == ".text"
        {
            bytes[off..off + 8].copy_from_slice(b"UPX0\0\0\0\0");
            break;
        }
    }
    let packed = dir.join("packed.dll");
    fs::write(&packed, &bytes).unwrap();
    let packed_fail = run_cli(["dump", packed.to_str().unwrap(), "entry_alpha"]);
    assert!(!packed_fail.status.success());
    let packed_ok = assert_ok(
        &run_cli(["dump", packed.to_str().unwrap(), "entry_alpha", "--force-packed"]),
        "dump --force-packed",
    );
    assert!(packed_ok.contains("entry_alpha"));

    // 8. rollback removes reloc-v1-v2 carry-over batch.
    let rb_j = assert_json_ok(
        &run_cli([
            "map",
            "rollback",
            "--batch",
            "reloc-v1-v2",
            "--map",
            map_s,
            "--agent",
            "tester",
            "--json",
        ]),
        "map rollback",
    );
    assert_eq!(rb_j["anchors_reverted"].as_u64(), Some(1));

    let _ = fs::remove_dir_all(&dir);
}

/// Whether the native decompiler worker was built. Panics when it is required but missing.
fn native_worker_is_built() -> bool {
    let required = std::env::var("CALLSCOPE_REQUIRE_NATIVE_DECOMP").as_deref() == Ok("1");
    let worker_exe = if cfg!(windows) {
        "callscope-decomp.exe"
    } else {
        "callscope-decomp"
    };
    let wb_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("target")
        .join("worker-build");
    let worker_candidates = [
        wb_dir.join(worker_exe),
        wb_dir.join("Release").join(worker_exe),
    ];
    if !worker_candidates.iter().any(|p| p.is_file()) {
        if required {
            panic!(
                "CALLSCOPE_REQUIRE_NATIVE_DECOMP=1 but {} missing under {}",
                worker_exe,
                wb_dir.display()
            );
        }
        eprintln!("[cli_e2e] skipping native dump test (worker not built)");
        return false;
    }
    true
}

#[test]
fn native_dump_reuses_scoped_functions_with_the_same_basename() {
    if !native_worker_is_built() {
        return;
    }

    let manifest = load_manifest();
    let alpha = manifest_rva(&manifest, "v1", "exports", "entry_alpha");
    let gamma = manifest_rva(&manifest, "v1", "exports", "leaf_gamma");
    let symbols = temp_dir("scoped_dump").join("symbols.json");
    let overlay = serde_json::json!({
        (format!("0x{alpha:x}")): "Demo::Update",
        (format!("0x{gamma:x}")): "Other::Update",
    });
    fs::write(&symbols, overlay.to_string()).unwrap();

    // One worker registers both names before decompiling either target.
    let out = run_cli([
        "dump",
        fixture("fixture_v1.dll").to_str().unwrap(),
        "Demo::Update",
        "Other::Update",
        "--symbols",
        symbols.to_str().unwrap(),
        "--mode",
        "c",
        "--workers",
        "1",
        "--json",
    ]);
    let dump = assert_json_ok(&out, "dump scoped symbols");
    assert_eq!(dump["summary"]["succeeded"], 2);
    // A successful dump can still carry an overlap warning in the emitted C.
    for stream in [&out.stdout, &out.stderr] {
        assert!(!String::from_utf8_lossy(stream).contains("overlaps object"));
    }
    let functions = dump["functions"].as_array().unwrap();
    for (rva, name) in [(alpha, "Demo::Update"), (gamma, "Other::Update")] {
        let f = functions.iter().find(|f| f["primary_rva"] == rva).unwrap();
        assert_eq!(f["name"], name);
        let code = f["c_code"].as_str().expect("native C output");
        let (declaration, body) = code.split_once('{').expect("function definition");
        assert!(declaration.contains("Update"));
        assert!(!body.trim_end().trim_end_matches('}').trim().is_empty());
    }
}

#[test]
fn milestone_2a_native_dump_c_and_both() {
    if !native_worker_is_built() {
        return;
    }

    let dir = temp_dir("milestone_2a");
    let v1 = fixture("fixture_v1.dll");
    let v1_s = v1.to_str().unwrap();
    let map_path = dir.join("m2a.map.sqlite3");
    let map_s = map_path.to_str().unwrap();

    // Seed renamed symbol + note.
    assert_json_ok(
        &run_cli([
            "map",
            "set-name",
            v1_s,
            "entry_alpha",
            "AlphaDecompTarget",
            "--map",
            map_s,
            "--confidence",
            "confirmed",
            "--agent",
            "tester",
            "--batch",
            "seed",
            "--json",
        ]),
        "m2a set-name",
    );
    assert_json_ok(
        &run_cli([
            "map",
            "note",
            v1_s,
            "entry_alpha",
            "Top-level entry verified for decomp",
            "--map",
            map_s,
            "--confidence",
            "confirmed",
            "--agent",
            "tester",
            "--batch",
            "seed",
            "--json",
        ]),
        "m2a note",
    );

    // 1. dump --mode c --json with --map overlay.
    let c_j = assert_json_ok(
        &run_cli([
            "dump",
            v1_s,
            "entry_alpha",
            "dispatch_all",
            "--mode",
            "c",
            "--map",
            map_s,
            "--json",
        ]),
        "dump --mode c --json",
    );
    assert_eq!(c_j["mode"].as_str(), Some("c"));
    assert_eq!(c_j["count"].as_u64(), Some(2));
    assert_eq!(c_j["summary"]["succeeded"].as_u64(), Some(2));
    assert_eq!(c_j["functions"][0]["name"].as_str(), Some("AlphaDecompTarget"));
    assert!(c_j["functions"][0]["c_code"]
        .as_str()
        .unwrap_or("")
        .contains('{'));

    // 2. dump --mode both text includes asm, C pseudocode, and --map note.
    let both_txt = assert_ok(
        &run_cli(["dump", v1_s, "entry_alpha", "--mode", "both", "--map", map_s]),
        "dump --mode both",
    );
    assert!(both_txt.contains("Function: AlphaDecompTarget"));
    assert!(both_txt.contains("Top-level entry verified for decomp"));
    assert!(both_txt.contains("Decompiled C (callscope-decomp / Ghidra 12.2)"));
    assert!(both_txt.contains('{'));

    // 3. dump --all --mode c --workers 2 --discover --json.
    let all_j = assert_json_ok(
        &run_cli([
            "dump",
            v1_s,
            "--all",
            "--mode",
            "c",
            "--workers",
            "2",
            "--discover",
            "--json",
        ]),
        "dump --all --mode c --workers 2 --discover",
    );
    let req = all_j["summary"]["requested"].as_u64().unwrap_or(0);
    let ok = all_j["summary"]["succeeded"].as_u64().unwrap_or(0);
    let dedup = all_j["summary"]["deduped_icf"].as_u64().unwrap_or(0);
    assert!(req > 0);
    assert_eq!(ok + dedup, req, "unexpected summary: {}", all_j["summary"]);
    assert!(all_j["discovered_candidates"].is_array());

    // 4. Packed UPX0 binary refused BEFORE spawning worker on --mode c.
    let mut bytes = fs::read(&v1).unwrap();
    let e_lfanew = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
    let num_sections = u16::from_le_bytes(bytes[e_lfanew + 6..e_lfanew + 8].try_into().unwrap()) as usize;
    let opt_size = u16::from_le_bytes(bytes[e_lfanew + 20..e_lfanew + 22].try_into().unwrap()) as usize;
    let sec_base = e_lfanew + 24 + opt_size;
    for i in 0..num_sections {
        let off = sec_base + i * 40;
        if std::str::from_utf8(&bytes[off..off + 8])
            .unwrap_or("")
            .trim_end_matches('\0')
            == ".text"
        {
            bytes[off..off + 8].copy_from_slice(b"UPX0\0\0\0\0");
            break;
        }
    }
    let packed = dir.join("packed_m2a.dll");
    fs::write(&packed, &bytes).unwrap();
    let packed_out = run_cli([
        "dump",
        packed.to_str().unwrap(),
        "entry_alpha",
        "--mode",
        "c",
        "--worker",
        "/nonexistent/callscope-decomp",
    ]);
    assert!(!packed_out.status.success());
    let packed_err = String::from_utf8_lossy(&packed_out.stderr);
    assert!(
        packed_err.contains("UPX0") && !packed_err.contains("not found"),
        "expected packed refusal before worker lookup, got: {packed_err}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn milestone_2b_rosetta_and_seed_map() {
    let dir = temp_dir("milestone_2b");
    let v1 = fixture("fixture_v1.dll");
    let v2 = fixture("fixture_v2.dll");
    let v1_s = v1.to_str().unwrap();
    let v2_s = v2.to_str().unwrap();
    let src_map = dir.join("src.map.sqlite3");
    let tgt_map = dir.join("tgt.map.sqlite3");
    let src_map_s = src_map.to_str().unwrap();
    let tgt_map_s = tgt_map.to_str().unwrap();

    let manifest_str =
        fs::read_to_string(fixture("fixture_manifest.json")).expect("read fixture_manifest.json");
    let manifest: Value = serde_json::from_str(&manifest_str).expect("parse manifest");
    let base_tick_v1 = format!(
        "0x{:x}",
        manifest["v1"]["internal_symbols"]["BaseA::tick"]
            .as_u64()
            .unwrap()
    );
    let derived_tick_v1 = format!(
        "0x{:x}",
        manifest["v1"]["internal_symbols"]["Derived::tick"]
            .as_u64()
            .unwrap()
    );

    // 1. Seed source map with compiler-resilient exact vtable slot anchors on v1.
    assert_json_ok(
        &run_cli([
            "map",
            "set-name",
            v1_s,
            &base_tick_v1,
            "RosettaBaseTick",
            "--map",
            src_map_s,
            "--confidence",
            "confirmed",
            "--agent",
            "tester",
            "--batch",
            "src-seed",
            "--json",
        ]),
        "m2b src set-name BaseA::tick",
    );
    assert_json_ok(
        &run_cli([
            "map",
            "set-name",
            v1_s,
            &derived_tick_v1,
            "RosettaDerivedTick",
            "--map",
            src_map_s,
            "--confidence",
            "confirmed",
            "--agent",
            "tester",
            "--batch",
            "src-seed",
            "--json",
        ]),
        "m2b src set-name Derived::tick",
    );

    // 2. Run rosetta v1 -> v2 seeding high-confidence matches into target map as ai_guess.
    let rosetta_j = assert_json_ok(
        &run_cli([
            "rosetta",
            v1_s,
            v2_s,
            "--source-map",
            src_map_s,
            "--seed-map",
            tgt_map_s,
            "--json",
        ]),
        "rosetta --source-map --seed-map",
    );
    assert!(
        rosetta_j["rosetta"]["summary"]["source_evaluated"]
            .as_u64()
            .unwrap_or(0)
            >= 2
    );
    assert!(
        rosetta_j["seed"]["seeded"].as_u64().unwrap_or(0) >= 1,
        "expected >=1 seeded match, got: {}",
        rosetta_j["seed"]
    );
    assert!(rosetta_j["seed"]["batch_id"]
        .as_str().is_some_and(|id| id.starts_with("rosetta-seed-")));

    // 3. Verify target map contains ai_guess anchors.
    let tgt_list = assert_json_ok(
        &run_cli(["map", "list", "--map", tgt_map_s, "--pe", v2_s, "--json"]),
        "map list seeded target",
    );
    let entries = tgt_list.as_array().expect("map list array");
    assert!(
        entries
            .iter()
            .any(|e| e["effective_confidence"].as_str() == Some("ai_guess")),
        "expected ai_guess entry in target map, got: {tgt_list}"
    );
    let seeded_name = entries[0]["name"].as_str().unwrap().to_string();

    // 4. Clean-room export must pass fail-closed D-PIP-34 leak checker (verifies rosetta-seed batch_id & evidence_ref).
    let clean_jsonl = assert_ok(
        &run_cli(["map", "export-jsonl", "--map", tgt_map_s, "--clean-room"]),
        "map export-jsonl --clean-room on rosetta-seeded map",
    );
    assert!(clean_jsonl.contains(&seeded_name));
    assert!(clean_jsonl.contains("rosetta-seed"));
    assert!(!clean_jsonl.contains("anchors"));

    // 5. If native decompiler worker is built (or required), verify `dump --mode c --map <tgt_map>` resolves the seeded name.
    let required = std::env::var("CALLSCOPE_REQUIRE_NATIVE_DECOMP").as_deref() == Ok("1");
    let worker_exe = if cfg!(windows) {
        "callscope-decomp.exe"
    } else {
        "callscope-decomp"
    };
    let wb_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("target")
        .join("worker-build");
    let worker_candidates = [
        wb_dir.join(worker_exe),
        wb_dir.join("Release").join(worker_exe),
    ];
    if worker_candidates.iter().any(|p| p.is_file()) {
        let dump_j = assert_json_ok(
            &run_cli([
                "dump",
                v2_s,
                &seeded_name,
                "--mode",
                "c",
                "--map",
                tgt_map_s,
                "--json",
            ]),
            "dump --mode c with rosetta-seeded map",
        );
        assert_eq!(dump_j["summary"]["succeeded"].as_u64(), Some(1));
        assert_eq!(
            dump_j["functions"][0]["name"].as_str(),
            Some(seeded_name.as_str())
        );
        assert!(dump_j["functions"][0]["c_code"]
            .as_str()
            .unwrap_or("")
            .contains('{'));
    } else if required {
        panic!(
            "CALLSCOPE_REQUIRE_NATIVE_DECOMP=1 but {} missing under {}",
            worker_exe,
            wb_dir.display()
        );
    } else {
        eprintln!("[cli_e2e] skipping milestone_2b native dump check (worker not built)");
    }

    // 6. Verify `--use-rtti --matched-only --limit 5 --seed-map` works without exports/source map
    // and passes D-PIP-34 clean-room export checks.
    let rtti_map = dir.join("rtti.map.sqlite3");
    let rtti_map_s = rtti_map.to_str().unwrap();
    let rtti_j = assert_json_ok(
        &run_cli([
            "rosetta",
            v1_s,
            v2_s,
            "--use-rtti",
            "--matched-only",
            "--limit",
            "5",
            "--seed-map",
            rtti_map_s,
            "--json",
        ]),
        "rosetta --use-rtti --matched-only --limit 5 --seed-map",
    );
    let rtti_matches = rtti_j["rosetta"]["matches"].as_array().expect("matches array");
    assert!(rtti_matches.len() <= 5);
    assert!(!rtti_matches.is_empty());
    assert!(rtti_matches
        .iter()
        .all(|m| !m["candidates"].as_array().unwrap().is_empty()));
    assert!(
        rtti_j["seed"]["seeded"].as_u64().unwrap_or(0) >= 1,
        "expected >=1 RTTI-seeded match, got: {}",
        rtti_j["seed"]
    );
    let rtti_clean = assert_ok(
        &run_cli(["map", "export-jsonl", "--map", rtti_map_s, "--clean-room"]),
        "map export-jsonl --clean-room on --use-rtti map",
    );
    assert!(rtti_clean.contains("slot_"));
    assert!(!rtti_clean.contains("anchors"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn step1b_db_ingest_40mib_bundle_under_96m_ram_cap() {
    use std::io::{BufWriter, Write};

    let dir = temp_dir("step1b_ingest_96m");
    let bundle_path = dir.join("synthetic_40mb.callmap.json");
    let db_path = dir.join("synthetic_40mb.sqlite3");
    let edge_count: usize = 330_000;

    {
        let file = fs::File::create(&bundle_path).expect("create synthetic bundle");
        let mut w = BufWriter::with_capacity(64 * 1024, file);
        write!(
            w,
            "{{\"schema\":\"callmap.v1\",\"binary_name\":\"synthetic_40mb.dll\",\"image_base\":5368709120,\
             \"pe_summary\":{{\"image_base\":5368709120,\"function_count\":1}},\
             \"graph_summary\":{{\"function_count\":1,\"call_edge_count\":{edge_count},\"indirect_call_count\":0}},\
             \"rtti_summary\":{{\"class_count\":0,\"vtable_count\":0,\"vcall_count\":0}},\
             \"symbols\":{{\"0x1000\":\"main_entry\"}},\
             \"functions\":[{{\"primary_rva\":4096,\"name\":\"main_entry\",\"chunks\":[{{\"start\":4096,\"end\":4224}}],\"size_bytes\":128,\"insn_count\":32,\"is_leaf_inferred\":false,\"is_thunk\":false,\"has_cold_chunks\":false,\"icf_group_id\":null,\"prolog_size\":8,\"stack_alloc_bytes\":32,\"has_ehandler\":false,\"eh_kind\":\"None\",\"callers_count\":0,\"callees_count\":{edge_count},\"strings\":[]}}],\
             \"call_edges\":["
        )
        .expect("write bundle header");

        for i in 0..edge_count {
            if i > 0 {
                w.write_all(b",").expect("write comma");
            }
            let site = 4100u32 + (i as u32 % 120);
            let callee = 8192u32 + (i as u32 % 64) * 16;
            write!(
                w,
                "{{\"caller_rva\":4096,\"site_rva\":{site},\"raw_target_rva\":{callee},\"callee_rva\":{callee},\"kind\":\"DirectCall\",\"via_thunk\":false,\"import\":null}}"
            )
            .expect("write call_edge");
        }

        w.write_all(
            b"],\"indirect_calls\":[],\"classes\":[],\"vtables\":[],\"vcall_resolutions\":[],\"hook_audits\":[]}",
        )
        .expect("write bundle footer");
        w.flush().expect("flush synthetic bundle");
    }

    let size_bytes = fs::metadata(&bundle_path).expect("bundle metadata").len();
    assert!(
        size_bytes >= 38 * 1024 * 1024,
        "expected ~40 MiB synthetic bundle, got {size_bytes} bytes"
    );

    let out = run_cli([
        "--low-ram",
        "--max-ram",
        "96M",
        "db",
        "ingest",
        bundle_path.to_str().unwrap(),
        "--db",
        db_path.to_str().unwrap(),
        "--json",
    ]);
    let ingested = assert_json_ok(&out, "db ingest 40 MiB under --low-ram --max-ram 96M");
    assert_eq!(ingested["schema"].as_str(), Some(CALLMAP_SCHEMA_V1));
    assert_eq!(
        ingested["counts"]["call_edges"].as_u64(),
        Some(edge_count as u64)
    );
    assert_eq!(ingested["counts"]["functions"].as_u64(), Some(1));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn step2_rosetta_combined_and_eval_e2e() {
    let dir = temp_dir("step2_rosetta_eval");
    let v1 = fixture("fixture_v1.dll");
    let v2 = fixture("fixture_v2.dll");
    let v1_s = v1.to_str().unwrap();
    let v2_s = v2.to_str().unwrap();
    let manifest = load_manifest();

    // Verify help advertises new subcommand and flags.
    let h = assert_ok(&run_cli(["--help"]), "--help");
    assert!(h.contains("rosetta-eval"), "global --help missing rosetta-eval");
    let reloc_h = assert_ok(&run_cli(["reloc", "--help"]), "reloc --help");
    assert!(reloc_h.contains("--cross-game"), "reloc --help missing --cross-game");
    let rosetta_h = assert_ok(&run_cli(["rosetta", "--help"]), "rosetta --help");
    assert!(rosetta_h.contains("--rosetta-only"), "rosetta --help missing --rosetta-only");
    let eval_h = assert_ok(&run_cli(["rosetta-eval", "--help"]), "rosetta-eval --help");
    assert!(eval_h.contains("--pairs"), "rosetta-eval --help missing --pairs");

    // 1. reloc --cross-game
    let reloc_j = assert_json_ok(
        &run_cli(["reloc", v1_s, v2_s, "--cross-game", "--json"]),
        "reloc --cross-game --json",
    );
    assert_eq!(reloc_j["reloc"]["use_export_names"].as_bool(), Some(false));
    assert!(
        reloc_j["reloc"]["summary"]["matched_count"].as_u64().unwrap_or(0) >= 1,
        "expected cross-game reloc matches on fixtures"
    );

    // 2. Build ground-truth pairs.csv from common exports plus inlined `mid_beta` as no-match (`-`).
    let v1_exports = manifest["v1"]["exports"].as_object().expect("v1 exports");
    let v2_exports = manifest["v2"]["exports"].as_object().expect("v2 exports");
    let mut csv = String::from("source_rva,target_rva,label\n");
    let mut pair_count = 0u64;
    let mut keys: Vec<&String> = v1_exports.keys().collect();
    keys.sort();
    for name in keys {
        let src_rva = v1_exports[name].as_u64().unwrap();
        if let Some(tgt_val) = v2_exports.get(name) {
            csv.push_str(&format!(
                "0x{src_rva:x},0x{:x},{name}\n",
                tgt_val.as_u64().unwrap()
            ));
        } else {
            csv.push_str(&format!("0x{src_rva:x},-,{name}\n"));
        }
        pair_count += 1;
    }
    assert!(pair_count >= 24);
    let pairs_path = dir.join("pairs.csv");
    fs::write(&pairs_path, &csv).expect("write pairs.csv");
    let pairs_s = pairs_path.to_str().unwrap();

    // 3. Combined rosetta -> report.json (wrapped RosettaCommandOutput) and raw report.
    let report_path = dir.join("report.json");
    let report_s = report_path.to_str().unwrap();
    let stdout = assert_ok(
        &run_cli([
            "rosetta",
            v1_s,
            v2_s,
            "--use-exports",
            "--include-unnamed",
            "--json",
            "--out",
            report_s,
        ]),
        "rosetta --use-exports --include-unnamed --json --out report.json",
    );
    assert!(stdout.trim().is_empty(), "expected empty stdout with --out");
    let report_val: Value =
        serde_json::from_str(&fs::read_to_string(&report_path).unwrap()).expect("parse report.json");
    assert!(
        report_val["rosetta"]["summary"]["matched_high_confidence"]
            .as_u64()
            .unwrap_or(0)
            >= 1,
        "expected >=1 High (both_agree) match in combined mode: {}",
        report_val["rosetta"]["summary"]
    );
    assert_eq!(
        report_val["rosetta"]["summary"]["both_agree"].as_u64().unwrap_or(0),
        report_val["rosetta"]["summary"]["matched_high_confidence"]
            .as_u64()
            .unwrap_or(0)
            + report_val["rosetta"]["summary"]["target_conflicts_demoted"]
                .as_u64()
                .unwrap_or(0)
    );

    let raw_report_path = dir.join("raw_report.json");
    fs::write(
        &raw_report_path,
        serde_json::to_string_pretty(&report_val["rosetta"]).unwrap(),
    )
    .expect("write raw_report.json");

    let rosetta_txt = assert_ok(
        &run_cli(["rosetta", v1_s, v2_s, "--use-exports"]),
        "rosetta human output",
    );
    assert!(rosetta_txt.contains("Matches (High / Med / Low / Unm)"));
    assert!(rosetta_txt.contains("Agreement (Both / Reloc / Dis / Ros)"));

    // 4. rosetta-eval --report (wrapped & raw) must match direct dual-PE mode identically.
    let eval_from_report = assert_json_ok(
        &run_cli([
            "rosetta-eval",
            "--pairs",
            pairs_s,
            "--report",
            report_s,
            "--json",
        ]),
        "rosetta-eval --report wrapped",
    );
    let eval_from_raw = assert_json_ok(
        &run_cli([
            "rosetta-eval",
            "--pairs",
            pairs_s,
            "--report",
            raw_report_path.to_str().unwrap(),
            "--json",
        ]),
        "rosetta-eval --report raw",
    );
    let eval_direct = assert_json_ok(
        &run_cli([
            "rosetta-eval",
            v1_s,
            v2_s,
            "--pairs",
            pairs_s,
            "--use-exports",
            "--json",
        ]),
        "rosetta-eval direct dual-PE",
    );
    assert_eq!(eval_from_report, eval_from_raw);
    assert_eq!(eval_from_report, eval_direct);
    assert_eq!(eval_direct["total_pairs"].as_u64(), Some(pair_count));
    for bucket in ["high", "medium", "low", "low_rosetta_only", "reloc_raw"] {
        let b = &eval_direct[bucket];
        let total = b["right"].as_u64().unwrap()
            + b["wrong"].as_u64().unwrap()
            + b["no_answer"].as_u64().unwrap();
        assert_eq!(total, pair_count, "bucket {bucket} must sum to total_pairs");
    }

    let eval_txt = assert_ok(
        &run_cli(["rosetta-eval", "--pairs", pairs_s, "--report", report_s]),
        "rosetta-eval human output",
    );
    for needle in [
        "High (both agree)",
        "Medium (reloc_only, unreliable cross-game)",
        "Low (rosetta only)",
        "Low (overall)",
        "Low (disagree)",
        "No answer (overall)",
        "reloc raw (reference)",
    ] {
        assert!(eval_txt.contains(needle), "rosetta-eval text missing `{needle}`:\n{eval_txt}");
    }

    // 5. --rosetta-only must seed 0 entries and increment skipped_not_high.
    let empty_map = dir.join("empty.map.sqlite3");
    let empty_map_s = empty_map.to_str().unwrap();
    let ro_j = assert_json_ok(
        &run_cli([
            "rosetta",
            v1_s,
            v2_s,
            "--use-exports",
            "--rosetta-only",
            "--seed-map",
            empty_map_s,
            "--json",
        ]),
        "rosetta --rosetta-only --seed-map",
    );
    assert_eq!(ro_j["rosetta"]["summary"]["matched_high_confidence"].as_u64(), Some(0));
    assert_eq!(ro_j["seed"]["seeded"].as_u64(), Some(0));
    assert!(
        ro_j["seed"]["skipped_not_high"].as_u64().unwrap_or(0) >= 1,
        "expected skipped_not_high >= 1 in --rosetta-only mode, got: {}",
        ro_j["seed"]
    );
    let empty_list = assert_json_ok(
        &run_cli(["map", "list", "--map", empty_map_s, "--pe", v2_s, "--json"]),
        "map list on rosetta-only seed map",
    );
    assert_eq!(empty_list.as_array().unwrap().len(), 0);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn step2b_unrelated_programs_no_false_seed_and_medium_warning() {
    let dir = temp_dir("step2b_unrelated");
    let v1 = fixture("fixture_v1.dll");
    let host = fixture("synthetic_host.dll");
    let v1_s = v1.to_str().unwrap();
    let host_s = host.to_str().unwrap();

    // Verify both unrelated fixtures parse cleanly and plain-text output warns about Medium.
    let txt = assert_ok(
        &run_cli(["rosetta", v1_s, host_s, "--include-unnamed", "--use-exports"]),
        "rosetta unrelated plain text",
    );
    assert!(
        txt.contains(
            "Warning: Medium (reloc_only) matches are unreliable between different games and are never saved automatically."
        ),
        "expected Medium unreliable warning in rosetta plain text:\n{txt}"
    );

    // --rosetta-only does not emit reloc_only Medium matches, so warning is omitted.
    let ro_txt = assert_ok(
        &run_cli([
            "rosetta",
            v1_s,
            host_s,
            "--include-unnamed",
            "--use-exports",
            "--rosetta-only",
        ]),
        "rosetta unrelated --rosetta-only plain text",
    );
    assert!(
        !ro_txt.contains("Warning: Medium (reloc_only)"),
        "did not expect Medium reloc_only warning in --rosetta-only output:\n{ro_txt}"
    );

    // Default --seed-min-score (0.60) must seed zero rows and skip all Medium (reloc_only) hits.
    let map_path = dir.join("unrelated.map.sqlite3");
    let map_s = map_path.to_str().unwrap();
    let res = assert_json_ok(
        &run_cli([
            "rosetta",
            v1_s,
            host_s,
            "--include-unnamed",
            "--use-exports",
            "--seed-map",
            map_s,
            "--json",
        ]),
        "rosetta unrelated --seed-map --json",
    );
    let summary = &res["rosetta"]["summary"];
    let evaluated = summary["source_evaluated"].as_u64().unwrap_or(0);
    let high = summary["matched_high_confidence"].as_u64().unwrap_or(u64::MAX);
    let medium = summary["matched_medium_confidence"].as_u64().unwrap_or(0);
    assert!(evaluated >= 2, "expected multiple evaluated funcs, got {summary}");
    assert_eq!(high, 0, "expected 0 High matches on unrelated DLLs: {summary}");
    assert!(medium >= 1, "expected >=1 Medium (reloc_only) match to exercise skip: {summary}");

    assert_eq!(res["seed"]["seeded"].as_u64(), Some(0), "seed: {}", res["seed"]);
    assert!(
        res["seed"]["skipped_not_high"].as_u64().unwrap_or(0) >= medium,
        "expected skipped_not_high >= {medium}, got: {}",
        res["seed"]
    );

    let list = assert_json_ok(
        &run_cli(["map", "list", "--map", map_s, "--pe", host_s, "--json"]),
        "map list unrelated target map",
    );
    assert_eq!(list.as_array().unwrap().len(), 0, "expected 0 rows in map DB: {list}");

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// Subcommand 24: papyrus (Step 3)
// ============================================================================

#[test]
fn step3_papyrus_fixture_reports_zero_and_unreliable() {
    let v1 = fixture("fixture_v1.dll");
    let v1_s = v1.to_str().unwrap();

    // Verify global and per-subcommand help advertise Tier A / local-only and integrations.
    let h = assert_ok(&run_cli(["--help"]), "--help");
    assert!(h.contains("papyrus"), "global --help missing papyrus");
    let ph = assert_ok(&run_cli(["papyrus", "--help"]), "papyrus --help");
    for needle in [
        "Tier A",
        "local-only",
        "--out-pairs",
        "rosetta-eval --pairs",
        "--out-symbols",
        "--symbols",
    ] {
        assert!(
            ph.contains(needle),
            "papyrus --help missing `{needle}`:\n{ph}"
        );
    }

    let j = assert_json_ok(&run_cli(["papyrus", v1_s, "--json"]), "papyrus fixture json");
    assert_eq!(j["summary"]["extracted_count"].as_u64(), Some(0));
    assert_eq!(j["summary"]["reliable"].as_bool(), Some(false));
    assert_eq!(j["functions"].as_array().unwrap().len(), 0);

    let txt = assert_ok(&run_cli(["papyrus", v1_s]), "papyrus fixture text");
    assert!(
        txt.contains("LOCAL-ONLY"),
        "expected LOCAL-ONLY banner in plain text output:\n{txt}"
    );
    assert!(txt.contains("Extracted"));
    assert!(txt.contains("Reliable"));
}

fn build_synthetic_papyrus_pe_bytes(rva_shift: u32) -> Vec<u8> {
    use pe64::{
        DOS_MAGIC, IMAGE_FILE_MACHINE_AMD64, IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA,
        IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE, PE32PLUS_MAGIC,
        PE_SIGNATURE,
    };

    const IMG_BASE: u64 = 0x1_4000_0000;
    const TEXT_RVA: u32 = 0x1000;
    const TEXT_SIZE: usize = 0x1000;
    const RDATA_RVA: u32 = 0x2000;
    const RDATA_SIZE: usize = 0x1000;
    const PDATA_RVA: u32 = 0x3000;
    const PDATA_SIZE: usize = 0x400;
    const XDATA_RVA: u32 = 0x4000;
    const XDATA_SIZE: usize = 0x200;
    const BCD_HASPCHD: u32 = 0x40;

    const VT_IFUNC: u32 = 0x2008;
    const VT_BASE: u32 = 0x2028;
    const VT_NF0: u32 = 0x2048;

    const STR_ACTOR: u32 = 0x2800;
    const STR_IS_DEAD: u32 = 0x2820;
    const STR_GET_HEALTH: u32 = 0x2840;
    const STR_RESET_AI: u32 = 0x2860;

    let write_rdata_u32 = |rdata: &mut [u8], rva: u32, v: u32| {
        let o = (rva - RDATA_RVA) as usize;
        rdata[o..o + 4].copy_from_slice(&v.to_le_bytes());
    };
    let write_rdata_i32 = |rdata: &mut [u8], rva: u32, v: i32| {
        let o = (rva - RDATA_RVA) as usize;
        rdata[o..o + 4].copy_from_slice(&v.to_le_bytes());
    };
    let write_rdata_u64 = |rdata: &mut [u8], rva: u32, v: u64| {
        let o = (rva - RDATA_RVA) as usize;
        rdata[o..o + 8].copy_from_slice(&v.to_le_bytes());
    };
    let write_rdata_cstr = |rdata: &mut [u8], rva: u32, s: &str| {
        let o = (rva - RDATA_RVA) as usize;
        rdata[o..o + s.len()].copy_from_slice(s.as_bytes());
        rdata[o + s.len()] = 0;
    };

    let write_rtti = |rdata: &mut [u8],
                      mangled: &str,
                      td_rva: u32,
                      chd_rva: u32,
                      bca_rva: u32,
                      bcd_rva: u32,
                      col_rva: u32,
                      vt_rva: u32,
                      slot0_rva: u32,
                      chain_bcd_rvas: &[u32]| {
        write_rdata_u64(rdata, vt_rva - 8, IMG_BASE + u64::from(col_rva));
        write_rdata_u64(rdata, vt_rva, IMG_BASE + u64::from(slot0_rva));
        write_rdata_cstr(rdata, td_rva + 16, mangled);

        write_rdata_u32(rdata, col_rva, 1);
        write_rdata_u32(rdata, col_rva + 4, 0);
        write_rdata_u32(rdata, col_rva + 8, 0);
        write_rdata_u32(rdata, col_rva + 12, td_rva);
        write_rdata_u32(rdata, col_rva + 16, chd_rva);
        write_rdata_u32(rdata, col_rva + 20, col_rva);

        write_rdata_u32(rdata, chd_rva, 0);
        write_rdata_u32(rdata, chd_rva + 4, 0);
        write_rdata_u32(rdata, chd_rva + 8, chain_bcd_rvas.len() as u32);
        write_rdata_u32(rdata, chd_rva + 12, bca_rva);

        for (idx, &b) in chain_bcd_rvas.iter().enumerate() {
            write_rdata_u32(rdata, bca_rva + (idx as u32) * 4, b);
        }

        write_rdata_u32(rdata, bcd_rva, td_rva);
        write_rdata_u32(rdata, bcd_rva + 4, (chain_bcd_rvas.len() - 1) as u32);
        write_rdata_i32(rdata, bcd_rva + 8, 0);
        write_rdata_i32(rdata, bcd_rva + 12, -1);
        write_rdata_i32(rdata, bcd_rva + 16, 0);
        write_rdata_u32(rdata, bcd_rva + 20, BCD_HASPCHD);
        write_rdata_u32(rdata, bcd_rva + 24, chd_rva);
    };

    const FN_BASE_CTOR: u32 = 0x1000;
    const FN_STUB_SLOT0: u32 = 0x1010;
    let fn_real_cb = 0x1020 + rva_shift;
    let fn_real_target = 0x1050 + rva_shift;
    let fn_small_wrapper = 0x1080 + rva_shift;
    let fn_thunk_cb = 0x1090 + rva_shift;
    let fn_reg_actor = 0x1200 + rva_shift;

    let mut rdata = vec![0u8; RDATA_SIZE];
    write_rtti(
        &mut rdata,
        ".?AVIFunction@BSScript@@",
        0x2100,
        0x2300,
        0x2400,
        0x2500,
        0x2600,
        VT_IFUNC,
        FN_STUB_SLOT0,
        &[0x2500],
    );
    write_rtti(
        &mut rdata,
        ".?AVNativeFunctionBase@NF_util@BSScript@@",
        0x2160,
        0x2320,
        0x2420,
        0x2520,
        0x2620,
        VT_BASE,
        FN_STUB_SLOT0,
        &[0x2520, 0x2500],
    );
    write_rtti(
        &mut rdata,
        ".?AVNativeFunction0@BSScript@@",
        0x21C0,
        0x2340,
        0x2440,
        0x2540,
        0x2640,
        VT_NF0,
        FN_STUB_SLOT0,
        &[0x2540, 0x2520, 0x2500],
    );
    write_rdata_cstr(&mut rdata, STR_ACTOR, "Actor");
    write_rdata_cstr(&mut rdata, STR_IS_DEAD, "IsDead");
    write_rdata_cstr(&mut rdata, STR_GET_HEALTH, "GetHealth");
    write_rdata_cstr(&mut rdata, STR_RESET_AI, "ResetAI");

    let mut text = vec![0xCCu8; TEXT_SIZE];
    let mut cur;
    let emit = |buf: &mut [u8], cur: &mut usize, bytes: &[u8]| {
        buf[*cur..*cur + bytes.len()].copy_from_slice(bytes);
        *cur += bytes.len();
    };
    let lea_rip = |buf: &mut [u8], cur: &mut usize, op: [u8; 3], target_rva: u32| {
        let next_rva = TEXT_RVA + *cur as u32 + 7;
        let disp = (i64::from(target_rva) - i64::from(next_rva)) as i32;
        let d = disp.to_le_bytes();
        emit(buf, cur, &[op[0], op[1], op[2], d[0], d[1], d[2], d[3]]);
    };
    let call_rel = |buf: &mut [u8], cur: &mut usize, target_rva: u32| {
        let next_rva = TEXT_RVA + *cur as u32 + 5;
        let disp = (i64::from(target_rva) - i64::from(next_rva)) as i32;
        let d = disp.to_le_bytes();
        emit(buf, cur, &[0xE8, d[0], d[1], d[2], d[3]]);
    };
    let jmp_rel = |buf: &mut [u8], cur: &mut usize, target_rva: u32| {
        let next_rva = TEXT_RVA + *cur as u32 + 5;
        let disp = (i64::from(target_rva) - i64::from(next_rva)) as i32;
        let d = disp.to_le_bytes();
        emit(buf, cur, &[0xE9, d[0], d[1], d[2], d[3]]);
    };

    let mut pdata = Vec::new();

    cur = (FN_BASE_CTOR - TEXT_RVA) as usize;
    lea_rip(&mut text, &mut cur, [0x48, 0x8D, 0x05], VT_BASE);
    emit(&mut text, &mut cur, &[0x48, 0x89, 0x01, 0x48, 0x89, 0xC8, 0xC3]);
    pdata.push((FN_BASE_CTOR, TEXT_RVA + cur as u32, XDATA_RVA));

    cur = (FN_STUB_SLOT0 - TEXT_RVA) as usize;
    emit(&mut text, &mut cur, &[0xC3]);
    pdata.push((FN_STUB_SLOT0, TEXT_RVA + cur as u32, XDATA_RVA));

    cur = (fn_real_cb - TEXT_RVA) as usize;
    for _ in 0..26 {
        emit(&mut text, &mut cur, &[0x90]);
    }
    emit(&mut text, &mut cur, &[0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3]);
    pdata.push((fn_real_cb, TEXT_RVA + cur as u32, XDATA_RVA));

    cur = (fn_real_target - TEXT_RVA) as usize;
    for _ in 0..26 {
        emit(&mut text, &mut cur, &[0x90]);
    }
    emit(&mut text, &mut cur, &[0xB8, 0x02, 0x00, 0x00, 0x00, 0xC3]);
    pdata.push((fn_real_target, TEXT_RVA + cur as u32, XDATA_RVA));

    cur = (fn_small_wrapper - TEXT_RVA) as usize;
    emit(&mut text, &mut cur, &[0x48, 0x83, 0xEC, 0x28]);
    call_rel(&mut text, &mut cur, fn_real_target);
    emit(&mut text, &mut cur, &[0x48, 0x83, 0xC4, 0x28, 0xC3]);
    pdata.push((fn_small_wrapper, TEXT_RVA + cur as u32, XDATA_RVA));

    cur = (fn_thunk_cb - TEXT_RVA) as usize;
    jmp_rel(&mut text, &mut cur, fn_real_target);
    pdata.push((fn_thunk_cb, TEXT_RVA + cur as u32, XDATA_RVA));

    // DirectNativeFunctionCtor registrations: real fn + small wrapper + thunk
    cur = (fn_reg_actor - TEXT_RVA) as usize;
    emit(&mut text, &mut cur, &[0x53, 0x48, 0x83, 0xEC, 0x20, 0x48, 0x89, 0xCB]);

    lea_rip(&mut text, &mut cur, [0x48, 0x8D, 0x15], STR_IS_DEAD);
    lea_rip(&mut text, &mut cur, [0x4C, 0x8D, 0x05], STR_ACTOR);
    emit(&mut text, &mut cur, &[0x48, 0x89, 0xD9]);
    call_rel(&mut text, &mut cur, FN_BASE_CTOR);
    lea_rip(&mut text, &mut cur, [0x48, 0x8D, 0x05], VT_NF0);
    emit(&mut text, &mut cur, &[0x48, 0x89, 0x03]);
    lea_rip(&mut text, &mut cur, [0x48, 0x8D, 0x05], fn_real_cb);
    emit(&mut text, &mut cur, &[0x48, 0x89, 0x43, 0x50]);

    lea_rip(&mut text, &mut cur, [0x48, 0x8D, 0x15], STR_GET_HEALTH);
    lea_rip(&mut text, &mut cur, [0x4C, 0x8D, 0x05], STR_ACTOR);
    emit(&mut text, &mut cur, &[0x48, 0x89, 0xD9]);
    call_rel(&mut text, &mut cur, FN_BASE_CTOR);
    emit(&mut text, &mut cur, &[0x48, 0x89, 0xC6]);
    lea_rip(&mut text, &mut cur, [0x48, 0x8D, 0x05], VT_NF0);
    emit(&mut text, &mut cur, &[0x48, 0x89, 0x06]);
    lea_rip(&mut text, &mut cur, [0x48, 0x8D, 0x05], fn_small_wrapper);
    emit(&mut text, &mut cur, &[0x48, 0x89, 0x46, 0x50]);

    lea_rip(&mut text, &mut cur, [0x4C, 0x8D, 0x35], fn_thunk_cb);
    lea_rip(&mut text, &mut cur, [0x48, 0x8D, 0x15], STR_RESET_AI);
    lea_rip(&mut text, &mut cur, [0x4C, 0x8D, 0x05], STR_ACTOR);
    emit(&mut text, &mut cur, &[0x48, 0x89, 0xD9]);
    call_rel(&mut text, &mut cur, FN_BASE_CTOR);
    lea_rip(&mut text, &mut cur, [0x48, 0x8D, 0x05], VT_NF0);
    emit(&mut text, &mut cur, &[0x48, 0x89, 0x03, 0x4C, 0x89, 0x73, 0x50]);

    emit(&mut text, &mut cur, &[0x48, 0x83, 0xC4, 0x20, 0x5B, 0xC3]);
    pdata.push((fn_reg_actor, TEXT_RVA + cur as u32, XDATA_RVA));

    let xdata = [0x01u8, 0x00, 0x00, 0x00];

    let text_raw = 0x400usize;
    let rdata_raw = text_raw + TEXT_SIZE;
    let pdata_raw = rdata_raw + RDATA_SIZE;
    let xdata_raw = pdata_raw + PDATA_SIZE;
    let total_size = xdata_raw + XDATA_SIZE;

    let mut buf = vec![0u8; total_size];
    buf[0..2].copy_from_slice(&DOS_MAGIC.to_le_bytes());
    buf[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    buf[0x80..0x84].copy_from_slice(&PE_SIGNATURE.to_le_bytes());

    let coff = 0x84;
    buf[coff..coff + 2].copy_from_slice(&IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
    buf[coff + 2..coff + 4].copy_from_slice(&4u16.to_le_bytes());
    buf[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes());

    let opt = coff + 20;
    buf[opt..opt + 2].copy_from_slice(&PE32PLUS_MAGIC.to_le_bytes());
    buf[opt + 16..opt + 20].copy_from_slice(&TEXT_RVA.to_le_bytes());
    buf[opt + 24..opt + 32].copy_from_slice(&IMG_BASE.to_le_bytes());
    buf[opt + 56..opt + 60].copy_from_slice(&0x5000u32.to_le_bytes());
    buf[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes());
    buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());

    let pdata_bytes_len = (pdata.len() * 12) as u32;
    let exc_dir = opt + 112 + 3 * 8;
    buf[exc_dir..exc_dir + 4].copy_from_slice(&PDATA_RVA.to_le_bytes());
    buf[exc_dir + 4..exc_dir + 8].copy_from_slice(&pdata_bytes_len.to_le_bytes());

    let sec_base = opt + 240;
    let write_sec = |b: &mut [u8],
                     idx: usize,
                     name: &[u8],
                     vsize: u32,
                     vaddr: u32,
                     rsize: u32,
                     rptr: u32,
                     chars: u32| {
        let s = sec_base + idx * 40;
        b[s..s + name.len()].copy_from_slice(name);
        b[s + 8..s + 12].copy_from_slice(&vsize.to_le_bytes());
        b[s + 12..s + 16].copy_from_slice(&vaddr.to_le_bytes());
        b[s + 16..s + 20].copy_from_slice(&rsize.to_le_bytes());
        b[s + 20..s + 24].copy_from_slice(&rptr.to_le_bytes());
        b[s + 36..s + 40].copy_from_slice(&chars.to_le_bytes());
    };
    write_sec(
        &mut buf,
        0,
        b".text",
        TEXT_SIZE as u32,
        TEXT_RVA,
        TEXT_SIZE as u32,
        text_raw as u32,
        IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
    );
    write_sec(
        &mut buf,
        1,
        b".rdata",
        RDATA_SIZE as u32,
        RDATA_RVA,
        RDATA_SIZE as u32,
        rdata_raw as u32,
        IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
    );
    write_sec(
        &mut buf,
        2,
        b".pdata",
        PDATA_SIZE as u32,
        PDATA_RVA,
        PDATA_SIZE as u32,
        pdata_raw as u32,
        IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
    );
    write_sec(
        &mut buf,
        3,
        b".xdata",
        XDATA_SIZE as u32,
        XDATA_RVA,
        XDATA_SIZE as u32,
        xdata_raw as u32,
        IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
    );

    buf[text_raw..text_raw + text.len()].copy_from_slice(&text);
    buf[rdata_raw..rdata_raw + rdata.len()].copy_from_slice(&rdata);
    for (i, &(b, e, u)) in pdata.iter().enumerate() {
        let off = pdata_raw + i * 12;
        buf[off..off + 4].copy_from_slice(&b.to_le_bytes());
        buf[off + 4..off + 8].copy_from_slice(&e.to_le_bytes());
        buf[off + 8..off + 12].copy_from_slice(&u.to_le_bytes());
    }
    buf[xdata_raw..xdata_raw + xdata.len()].copy_from_slice(&xdata);
    buf
}

#[test]
fn step3_papyrus_synthetic_pe_extract_join_and_rosetta_eval() {
    let dir = temp_dir("step3_papyrus_synthetic");
    let src_pe = dir.join("src.dll");
    let tgt_pe = dir.join("tgt.dll");
    fs::write(&src_pe, build_synthetic_papyrus_pe_bytes(0x0)).expect("write src.dll");
    fs::write(&tgt_pe, build_synthetic_papyrus_pe_bytes(0x200)).expect("write tgt.dll");
    let src_s = src_pe.to_str().unwrap();
    let tgt_s = tgt_pe.to_str().unwrap();
    let syms_path = dir.join("syms.json");
    let pairs_path = dir.join("pairs.csv");
    let syms_s = syms_path.to_str().unwrap();
    let pairs_s = pairs_path.to_str().unwrap();

    // 1. Single-PE extract + --out-symbols + --json
    let single = assert_json_ok(
        &run_cli(["papyrus", src_s, "--out-symbols", syms_s, "--json"]),
        "papyrus single PE --out-symbols --json",
    );
    assert_eq!(single["summary"]["extracted_count"].as_u64(), Some(3));
    assert_eq!(single["summary"]["real_function_count"].as_u64(), Some(1));
    assert_eq!(single["summary"]["small_wrapper_count"].as_u64(), Some(1));
    assert_eq!(single["summary"]["thunk_count"].as_u64(), Some(1));
    assert_eq!(single["summary"]["reliable"].as_bool(), Some(true));
    assert_eq!(single["functions"].as_array().unwrap().len(), 3);

    let syms: Value =
        serde_json::from_str(&fs::read_to_string(&syms_path).expect("read syms.json"))
            .expect("parse syms.json");
    assert_eq!(syms["0x1020"].as_str(), Some("Papyrus::Actor::IsDead"));
    assert_eq!(syms["0x1080"].as_str(), Some("Papyrus::Actor::GetHealth"));
    assert_eq!(syms["0x1090"].as_str(), Some("Papyrus::Actor::ResetAI"));

    // Verify syms.json feeds cleanly into global --symbols.
    let funcs_j = assert_json_ok(
        &run_cli(["funcs", src_s, "--symbols", syms_s, "--json"]),
        "funcs with papyrus --symbols overlay",
    );
    let func_names: Vec<&str> = funcs_j["functions"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["name"].as_str())
        .collect();
    assert!(func_names.contains(&"Papyrus::Actor::IsDead"));

    // 2. Single-PE --filter and --limit keep summary counts intact.
    let filtered = assert_json_ok(
        &run_cli(["papyrus", src_s, "--filter", "0x1080", "--limit", "1", "--json"]),
        "papyrus --filter --limit",
    );
    assert_eq!(filtered["summary"]["extracted_count"].as_u64(), Some(3));
    assert_eq!(filtered["functions"].as_array().unwrap().len(), 1);
    assert_eq!(
        filtered["functions"][0]["full_name"].as_str(),
        Some("Actor.GetHealth")
    );

    // Plain-text single-PE output includes LOCAL-ONLY banner and table.
    let single_txt = assert_ok(&run_cli(["papyrus", src_s]), "papyrus single PE text");
    assert!(single_txt.contains("LOCAL-ONLY"));
    assert!(single_txt.contains("Actor.IsDead"));
    assert!(single_txt.contains("real_function"));
    assert!(single_txt.contains("small_wrapper"));
    assert!(single_txt.contains("thunk"));

    // 3. Dual-PE --join + --out-pairs + --json
    let joined = assert_json_ok(
        &run_cli([
            "papyrus",
            src_s,
            "--join",
            tgt_s,
            "--out-pairs",
            pairs_s,
            "--json",
        ]),
        "papyrus --join --out-pairs --json",
    );
    assert_eq!(joined["source_summary"]["extracted_count"].as_u64(), Some(3));
    assert_eq!(joined["target_summary"]["extracted_count"].as_u64(), Some(3));
    assert_eq!(joined["join"]["shared_count"].as_u64(), Some(3));
    assert_eq!(joined["join"]["source_only"].as_u64(), Some(0));
    assert_eq!(joined["join"]["target_only"].as_u64(), Some(0));
    assert_eq!(joined["join"]["pairs"].as_array().unwrap().len(), 3);

    let join_txt = assert_ok(
        &run_cli(["papyrus", src_s, "--join", tgt_s]),
        "papyrus --join text",
    );
    assert!(join_txt.contains("LOCAL-ONLY"));
    assert!(join_txt.contains("Actor.GetHealth"));
    assert!(join_txt.contains("0x1220"));

    // 4. Feed pairs.csv directly into `callscope rosetta-eval`.
    let pairs_csv = fs::read_to_string(&pairs_path).expect("read pairs.csv");
    assert_eq!(
        pairs_csv,
        "source_rva,target_rva,name\n0x1080,0x1280,Actor.GetHealth\n0x1020,0x1220,Actor.IsDead\n0x1090,0x1290,Actor.ResetAI\n"
    );
    let eval_j = assert_json_ok(
        &run_cli(["rosetta-eval", src_s, tgt_s, "--pairs", pairs_s, "--json"]),
        "rosetta-eval consuming papyrus pairs.csv",
    );
    assert_eq!(eval_j["total_pairs"].as_u64(), Some(3));

    // 5. Reject --out-pairs without --join.
    let bad = run_cli(["papyrus", src_s, "--out-pairs", pairs_s]);
    assert!(!bad.status.success());

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// Subcommand 25 & 26: progress & view (Live Interactive Progress View)
// ============================================================================

#[test]
fn live_view_progress_dump_and_snapshot_e2e() {
    let dir = temp_dir("live_view_snapshot");
    let v1 = fixture("fixture_v1.dll");
    let v1_s = v1.to_str().unwrap();
    let map_path = dir.join("live.map.sqlite3");
    let map_s = map_path.to_str().unwrap();
    let prog_path = dir.join("progress.jsonl");
    let prog_s = prog_path.to_str().unwrap();
    let snap_path = dir.join("snapshot.html");
    let snap_s = snap_path.to_str().unwrap();

    // Verify help advertises view, progress, and dump --progress-log.
    let gh = assert_ok(&run_cli(["--help"]), "global --help");
    assert!(gh.contains("view"));
    assert!(gh.contains("progress"));
    let dh = assert_ok(&run_cli(["dump", "--help"]), "dump --help");
    assert!(dh.contains("--progress-log"));
    let vh = assert_ok(&run_cli(["view", "--help"]), "view --help");
    assert!(vh.contains("127.0.0.1"));
    assert!(vh.contains("--snapshot-html"));

    // 1. dump --mode asm --progress-log emits callscope.progress.v1 JSONL rows.
    assert_ok(
        &run_cli([
            "dump",
            v1_s,
            "--all",
            "--mode",
            "asm",
            "--limit",
            "3",
            "--progress-log",
            prog_s,
        ]),
        "dump --mode asm --progress-log",
    );
    let dump_log = fs::read_to_string(&prog_path).expect("dump must create progress log");
    let dump_rows: Vec<Value> = dump_log
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<Value>(l).expect("valid progress JSONL row"))
        .collect();
    assert_eq!(
        dump_rows.len(),
        3,
        "expected 3 rows from dump --limit 3 --progress-log, got {}: {dump_log}",
        dump_rows.len()
    );
    assert!(
        dump_rows
            .iter()
            .all(|r| r["status"].as_str() == Some("disassembled")
                && r["asm_output"] == true && r["c_output"] != true
                && r["schema"].as_str() == Some("callscope.progress.v1")),
        "unexpected dump progress rows: {dump_rows:?}"
    );

    // 2. progress log adds explicit byte_exact, near_miss, and build_error events.
    let log_j = assert_json_ok(
        &run_cli([
            "progress",
            "log",
            prog_s,
            "0x1000",
            "byte_exact",
            "--name",
            "Fixture::Alpha",
            "--class",
            "Fixture",
            "--size",
            "64",
            "--diff-insns",
            "0",
            "--agent",
            "test-agent",
            "--json",
        ]),
        "progress log byte_exact",
    );
    assert_eq!(log_j["byte_match"].as_bool(), Some(true));

    // 3. progress import-c2 handles all 3 c2scope JSON shapes.
    let x64_path = dir.join("x64check.json");
    let lb_path = dir.join("lbench64.json");
    let lp_path = dir.join("now.json");
    fs::write(
        &x64_path,
        r#"{"va":"0x140001050","status":"no match","differing_instructions":2,"errors":["8 bytes differ"]}"#,
    )
    .unwrap();
    fs::write(
        &lb_path,
        r#"{"140001060":{"size":48,"status":"match","edits":0},"140001070":{"size":96,"status":"does not build","why":"error C2065: missing"}}"#,
    )
    .unwrap();
    fs::write(
        &lp_path,
        r#"{"rows":[{"va":"0x140001080","size":80,"cpp":"DIFF","verdict":"agrees","why":"scheduling order"}]}"#,
    )
    .unwrap();

    for p in [&x64_path, &lb_path, &lp_path] {
        let imp = assert_json_ok(
            &run_cli([
                "progress",
                "import-c2",
                p.to_str().unwrap(),
                "--out",
                prog_s,
                "--image-base",
                "0x140000000",
                "--compiler",
                "19.29",
                "--json",
            ]),
            "progress import-c2",
        );
        assert!(imp["imported"].as_u64().unwrap_or(0) >= 1);
    }

    // 4. progress summary --json reflects latest status per RVA.
    let sum = assert_json_ok(
        &run_cli(["progress", "summary", prog_s, "--json"]),
        "progress summary --json",
    );
    assert!(sum["byte_exact"].as_u64().unwrap_or(0) >= 2);
    assert!(sum["near_miss"].as_u64().unwrap_or(0) >= 1);
    assert!(sum["equiv_nonmatching"].as_u64().unwrap_or(0) >= 1);
    assert!(sum["build_error"].as_u64().unwrap_or(0) >= 1);

    // 5. Initialize map DB with one confirmed name and emit offline snapshot HTML.
    assert_ok(&run_cli(["map", "init", "--map", map_s]), "map init");
    assert_ok(
        &run_cli([
            "map",
            "set-name",
            v1_s,
            "0x1000",
            "Fixture::Alpha",
            "--map",
            map_s,
            "--confidence",
            "confirmed",
            "--agent",
            "tester",
            "--batch",
            "b1",
            "--evidence",
            "fixture",
        ]),
        "map set-name",
    );
    assert_ok(
        &run_cli([
            "view",
            "--pe",
            v1_s,
            "--map",
            map_s,
            "--progress",
            prog_s,
            "--snapshot-html",
            snap_s,
        ]),
        "view --snapshot-html",
    );
    let html = fs::read_to_string(&snap_path).expect("read snapshot.html");
    assert!(html.contains("OFFLINE SNAPSHOT"));
    assert!(!html.contains("[LOCAL-ONLY"));
    assert!(html.contains("callscope-snapshot"));
    assert!(html.contains("Fixture::Alpha"));
    assert!(!html.contains("https://"));
    assert!(!html.contains("http://"));
    let (_, after_tag) = html
        .split_once("id=\"callscope-snapshot\" type=\"application/json\">")
        .expect("snapshot script tag");
    let snap_json = after_tag.split_once("</script>").expect("closing script").0;
    let snap_val: Value = serde_json::from_str(snap_json).expect("valid snapshot JSON");
    let safe_md = snap_val["safe_summary_md"]
        .as_str()
        .expect("embedded safe_summary_md");
    assert!(!safe_md.is_empty());
    assert_eq!(
        check_clean_room_leaks(safe_md),
        Vec::<String>::new(),
        "snapshot safe_summary_md leaked: {safe_md}"
    );
    assert_eq!(snap_val["overview"]["map_loaded"].as_bool(), Some(true));
    assert_eq!(snap_val["overview"]["map_configured"].as_bool(), Some(true));

    // Missing progress file must fail `progress summary` with non-zero status.
    let missing_prog = dir.join("does_not_exist.jsonl");
    assert!(
        !run_cli(["progress", "summary", missing_prog.to_str().unwrap()])
            .status
            .success(),
        "progress summary on missing file must fail"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn live_view_server_streams_live_updates_e2e() {
    use std::io::{BufRead as _, BufReader, Read as _, Write as _};
    use std::net::TcpStream;
    use std::process::{Child, Command as ProcCommand, Stdio};
    use std::time::Duration;

    struct ChildGuard(Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let dir = temp_dir("live_view_server");
    let v1 = fixture("fixture_v1.dll");
    let v1_s = v1.to_str().unwrap();
    let map_path = dir.join("live.map.sqlite3");
    let map_s = map_path.to_str().unwrap();
    let prog_path = dir.join("progress.jsonl");
    let prog_s = prog_path.to_str().unwrap();

    assert_ok(&run_cli(["map", "init", "--map", map_s]), "map init");
    let funcs_j = assert_json_ok(&run_cli(["funcs", v1_s, "--json"]), "funcs json");
    let first_rva = format!(
        "0x{:x}",
        funcs_j["functions"][0]["primary_rva"]
            .as_u64()
            .expect("first primary_rva")
    );

    let mut child = ProcCommand::new(bin_path())
        .args([
            "view",
            "--pe",
            v1_s,
            "--map",
            map_s,
            "--progress",
            prog_s,
            "--port",
            "0",
            "--poll-ms",
            "40",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn callscope view");
    let stdout = child.stdout.take().expect("stdout pipe");
    let _guard = ChildGuard(child);

    let mut reader = BufReader::new(stdout);
    let mut url_line = String::new();
    reader.read_line(&mut url_line).expect("read bound url line");
    // Keep draining stdout so the child never hits BrokenPipe if it logs more lines.
    std::thread::spawn(move || {
        let mut sink = String::new();
        while matches!(reader.read_line(&mut sink), Ok(n) if n > 0) {
            sink.clear();
        }
    });
    let url = url_line
        .split_whitespace()
        .find(|t| t.starts_with("http://127.0.0.1:"))
        .unwrap_or_else(|| panic!("missing loopback URL in `{url_line}`"))
        .to_string();
    let addr = url.strip_prefix("http://").unwrap().to_string();

    let http_get = |path: &str| -> (String, String) {
        let mut s = TcpStream::connect(&addr).expect("connect to live view");
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        write!(
            s,
            "GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        s.flush().unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        let (h, b) = resp.split_once("\r\n\r\n").expect("http split");
        (h.to_string(), b.to_string())
    };

    let (root_h, root_b) = http_get("/");
    assert!(root_h.starts_with("HTTP/1.1 200 OK"));
    assert!(root_b.contains("LOCAL-ONLY"));

    let (_, ov0_b) = http_get("/api/overview");
    let ov0: Value = serde_json::from_str(&ov0_b).unwrap();
    let rev0 = ov0["revision"].as_u64().unwrap_or(0);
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
            let n = stream.read(&mut buf).expect("read SSE bytes");
            assert!(n > 0, "SSE stream closed before event: update (buffer: {carry:?})");
            carry.push_str(&String::from_utf8_lossy(&buf[..n]));
        }
    };

    // Open SSE stream before triggering updates.
    let mut sse = TcpStream::connect(&addr).expect("connect SSE");
    sse.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    write!(
        sse,
        "GET /api/events HTTP/1.1\r\nHost: {addr}\r\nAccept: text/event-stream\r\n\r\n"
    )
    .unwrap();
    sse.flush().unwrap();
    let (init_frame, sse_carry) = read_sse_event(&mut sse, String::new());
    assert!(init_frame.contains("event: update"));

    // Mutate both progress ledger and WAL map via the CLI while server runs.
    assert_ok(
        &run_cli([
            "progress",
            "log",
            prog_s,
            &first_rva,
            "byte_exact",
            "--name",
            "LiveTest::ExactFn",
            "--diff-insns",
            "0",
        ]),
        "live progress log",
    );
    assert_ok(
        &run_cli([
            "map",
            "set-name",
            v1_s,
            &first_rva,
            "LiveTest::ExactFn",
            "--map",
            map_s,
            "--confidence",
            "confirmed",
            "--agent",
            "e2e",
            "--batch",
            "b1",
            "--evidence",
            "e2e",
        ]),
        "live map set-name",
    );

    let (upd_frame, _sse_carry) = read_sse_event(&mut sse, sse_carry);
    assert!(upd_frame.contains("event: update"));
    drop(sse);

    // Poll until both progress and WAL map changes are reflected.
    let mut matched = false;
    for _ in 0..30 {
        let (_, ov_b) = http_get("/api/overview");
        let ov: Value = serde_json::from_str(&ov_b).unwrap();
        if ov["revision"].as_u64().unwrap_or(0) > rev0
            && ov["status_counts"]["byte_exact"].as_u64() == Some(1)
            && ov["map_counts"]["confirmed"].as_u64() == Some(1)
        {
            matched = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(matched, "expected live view overview to reflect byte_exact + confirmed map");

    let (_, det_b) = http_get(&format!("/api/function/{first_rva}"));
    let det: Value = serde_json::from_str(&det_b).unwrap();
    assert_eq!(det["byte_match"].as_bool(), Some(true));
    assert_eq!(det["timeline"].as_array().unwrap().len(), 1);

    let (ss_h, ss_b) = http_get("/api/safe-summary");
    assert!(ss_h.starts_with("HTTP/1.1 200 OK"));
    let ss: Value = serde_json::from_str(&ss_b).unwrap();
    assert_eq!(ss["byte_exact"].as_u64(), Some(1));
    assert_eq!(ss["mapped_confirmed"].as_u64(), Some(1));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn dump_c_reports_an_unwritable_progress_log() {
    if !native_worker_is_built() {
        return;
    }
    let dir = temp_dir("dump_log_error");
    let v1 = fixture("fixture_v1.dll");
    let v1_s = v1.to_str().unwrap();
    let dump = |log: &str| {
        run_cli(["dump", v1_s, "entry_alpha", "--mode", "c", "--progress-log", log])
    };

    let good = dir.join("log.jsonl");
    assert_ok(&dump(good.to_str().unwrap()), "dump with a good log");
    let row: Value = serde_json::from_str(fs::read_to_string(&good).unwrap().trim()).unwrap();
    assert_eq!(row["status"].as_str(), Some("decompiled"));
    assert_eq!(row["c_output"], true);
    assert_ne!(row["asm_output"], true);

    let both = dir.join("both.jsonl");
    assert_ok(
        &run_cli(["dump", v1_s, "entry_alpha", "--mode", "both", "--progress-log", both.to_str().unwrap()]),
        "combined dump",
    );
    let row: Value = serde_json::from_str(fs::read_to_string(both).unwrap().trim()).unwrap();
    assert_eq!(row["asm_output"], true);
    assert_eq!(row["c_output"], true);
    assert!(row["byte_match"].is_null());

    // A folder cannot be opened as a log: stop before any work.
    let out = dump(dir.to_str().unwrap());
    assert!(!out.status.success(), "an unwritable log must fail the run");
    assert!(out.stdout.is_empty());

    // The disk fills up during the run: keep the output, but fail.
    if cfg!(target_os = "linux") {
        let out = dump("/dev/full");
        assert!(!out.status.success(), "a lost log row must fail the run");
        assert!(String::from_utf8_lossy(&out.stdout).contains("entry_alpha"));
        assert!(String::from_utf8_lossy(&out.stderr).contains("progress log"));
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn view_uses_names_of_the_program_the_database_was_made_from() {
    let dir = temp_dir("view_builds");
    let (v1, v2) = (fixture("fixture_v1.dll"), fixture("fixture_v2.dll"));
    let (v1_s, v2_s) = (v1.to_str().unwrap(), v2.to_str().unwrap());
    let path = |name: &str| dir.join(name).to_str().unwrap().to_string();
    let (db, map, snap) = (path("v1.sqlite3"), path("m.sqlite3"), path("s.html"));

    assert_ok(&run_cli(["export", v1_s, "--sqlite", &db]), "export v1");
    assert_ok(&run_cli(["map", "init", "--map", &map]), "map init");
    for (pe, name) in [(v1_s, "OldBuildName"), (v2_s, "NewBuildName")] {
        let args = [
            "map", "set-name", pe, "0x1000", name, "--map", &map, "--confidence", "confirmed",
            "--agent", "t", "--batch", "b", "--evidence", "t",
        ];
        assert_ok(&run_cli(args), "map set-name");
    }

    // The newest build in the map is v2, but the database was made from v1.
    let view = ["view", "--db", &db, "--map", &map, "--snapshot-html", &snap];
    assert_ok(&run_cli(view), "view --db --map");
    let html = fs::read_to_string(&snap).unwrap();
    assert!(html.contains("OldBuildName") && !html.contains("NewBuildName"));

    // A program that does not belong to the database is refused.
    assert!(!run_cli(view.iter().copied().chain(["--pe", v2_s])).status.success());
    assert_ok(&run_cli(view.iter().copied().chain(["--pe", v1_s])), "view --db --pe");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn map_import_symbols_and_rollback_e2e() {
    let dir = temp_dir("map_import_symbols");
    let v1 = fixture("fixture_v1.dll");
    let v1_s = v1.to_str().unwrap();
    let map_path = dir.join("game.map.sqlite3");
    let map_s = map_path.to_str().unwrap();
    let dry_only_map = dir.join("never_created.map.sqlite3");
    let dry_only_s = dry_only_map.to_str().unwrap();
    let snap_path = dir.join("import_snapshot.html");
    let snap_s = snap_path.to_str().unwrap();

    // Collect distinct valid function RVAs from fixture_v1.dll.
    let funcs_j = assert_json_ok(&run_cli(["funcs", v1_s, "--json"]), "funcs fixture_v1");
    let rvas: Vec<u32> = funcs_j["functions"]
        .as_array()
        .expect("functions array")
        .iter()
        .map(|f| f["primary_rva"].as_u64().expect("primary_rva") as u32)
        .collect();
    assert!(rvas.len() >= 10, "expected >= 10 functions in fixture_v1");

    // 1. Pre-set one `confirmed` entry via `map set-name`.
    assert_json_ok(
        &run_cli([
            "map",
            "set-name",
            v1_s,
            &format!("0x{:x}", rvas[0]),
            "PreConfirmed::Root",
            "--map",
            map_s,
            "--confidence",
            "confirmed",
            "--agent",
            "reviewer",
            "--batch",
            "seed-confirmed",
            "--evidence",
            "verified-export",
            "--json",
        ]),
        "pre-set confirmed name",
    );

    // 2. Write a UTF-8 BOM JSON symbol file containing:
    //    - rvas[0]: attempt to overwrite higher-confidence Confirmed name
    //    - rvas[1..4]: 3 real names (`Player::Tick`, `Actor::Damage`, `sub_menu`)
    //    - rvas[4..7]: 3 placeholders (`FUN_140001000`, `sub_1000`, `nullsub_42`)
    //    - 0x7fff0000: out-of-range RVA
    let bom_json_path = dir.join("bom_symbols.json");
    let bom_json_s = bom_json_path.to_str().unwrap();
    let mut sym_map = serde_json::Map::new();
    for (rva, name) in [
        (rvas[0], "AttemptedLowerOverwrite"),
        (rvas[1], "Player::Tick"),
        (rvas[2], "Actor::Damage"),
        (rvas[3], "sub_menu"),
        (rvas[4], "FUN_140001000"),
        (rvas[5], "sub_1000"),
        (rvas[6], "nullsub_42"),
        (0x7fff_0000, "OutOfRange::Func"),
    ] {
        sym_map.insert(format!("0x{rva:x}"), Value::String(name.to_string()));
    }
    let json_body = serde_json::to_string_pretty(&sym_map).unwrap();
    let mut bom_bytes = vec![0xEF, 0xBB, 0xBF];
    bom_bytes.extend_from_slice(json_body.as_bytes());
    fs::write(&bom_json_path, &bom_bytes).expect("write UTF-8 BOM JSON");

    // Dry-run against a non-existent map must not create the file on disk.
    let dry_new = assert_json_ok(
        &run_cli([
            "map",
            "import-symbols",
            v1_s,
            bom_json_s,
            "--map",
            dry_only_s,
            "--dry-run",
            "--json",
        ]),
        "dry-run on non-existent map",
    );
    assert_eq!(dry_new["dry_run"].as_bool(), Some(true));
    assert_eq!(dry_new["inserted"].as_u64(), Some(4));
    assert_eq!(dry_new["skipped_placeholders"].as_u64(), Some(3));
    assert_eq!(dry_new["skipped_out_of_range"].as_u64(), Some(1));
    assert!(
        !dry_only_map.exists(),
        "--dry-run must not create a new map file on disk"
    );

    // 3. Dry-run against the populated map -> verify counts and zero mutations.
    let dry_j = assert_json_ok(
        &run_cli([
            "map",
            "import-symbols",
            v1_s,
            bom_json_s,
            "--map",
            map_s,
            "--confidence",
            "carried_over",
            "--batch",
            "bulk-1",
            "--dry-run",
            "--json",
        ]),
        "map import-symbols --dry-run",
    );
    assert_eq!(dry_j["dry_run"].as_bool(), Some(true));
    assert_eq!(dry_j["batch_id"].as_str(), Some("bulk-1"));
    assert_eq!(dry_j["total_input"].as_u64(), Some(8));
    assert_eq!(dry_j["inserted"].as_u64(), Some(3));
    assert_eq!(dry_j["updated"].as_u64(), Some(0));
    assert_eq!(dry_j["unchanged"].as_u64(), Some(0));
    assert_eq!(dry_j["skipped_placeholders"].as_u64(), Some(3));
    assert_eq!(dry_j["skipped_higher_confidence"].as_u64(), Some(1));
    assert_eq!(dry_j["skipped_out_of_range"].as_u64(), Some(1));
    assert_eq!(dry_j["skipped_duplicates"].as_u64(), Some(0));

    let list_after_dry = assert_json_ok(
        &run_cli(["map", "list", "--map", map_s, "--pe", v1_s, "--json"]),
        "map list after dry-run",
    );
    assert_eq!(list_after_dry.as_array().map(Vec::len), Some(1));
    assert_eq!(list_after_dry[0]["name"].as_str(), Some("PreConfirmed::Root"));

    // 4. Actual bulk import of UTF-8 BOM JSON.
    let imp_j = assert_json_ok(
        &run_cli([
            "map",
            "import-symbols",
            v1_s,
            bom_json_s,
            "--map",
            map_s,
            "--confidence",
            "carried_over",
            "--batch",
            "bulk-1",
            "--json",
        ]),
        "map import-symbols BOM JSON",
    );
    assert_eq!(imp_j["dry_run"].as_bool(), Some(false));
    assert_eq!(imp_j["batch_id"].as_str(), Some("bulk-1"));
    assert_eq!(imp_j["total_input"].as_u64(), Some(8));
    assert_eq!(imp_j["inserted"].as_u64(), Some(3));
    assert_eq!(imp_j["updated"].as_u64(), Some(0));
    assert_eq!(imp_j["unchanged"].as_u64(), Some(0));
    assert_eq!(imp_j["skipped_placeholders"].as_u64(), Some(3));
    assert_eq!(imp_j["skipped_higher_confidence"].as_u64(), Some(1));
    assert_eq!(imp_j["skipped_out_of_range"].as_u64(), Some(1));
    assert_eq!(imp_j["skipped_duplicates"].as_u64(), Some(0));

    // Verify Tier B clean-room default evidence (`symbol-import`, never local file path).
    let show_tick = assert_json_ok(
        &run_cli([
            "map",
            "show",
            v1_s,
            &format!("0x{:x}", rvas[1]),
            "--map",
            map_s,
            "--json",
        ]),
        "map show Player::Tick",
    );
    assert_eq!(show_tick["name"].as_str(), Some("Player::Tick"));
    assert_eq!(show_tick["evidence_ref"].as_str(), Some("symbol-import"));

    // 5. Also import a CSV symbol file (with UTF-8 BOM) in human-readable mode.
    let csv_path = dir.join("extra_symbols.csv");
    let csv_s = csv_path.to_str().unwrap();
    let csv_body = format!(
        "rva,name\n0x{:x},CsvImported::Widget\n0x{:x},Player::Tick\n0x{:x},nullsub_99\n",
        rvas[7], rvas[1], rvas[8]
    );
    let mut csv_bytes = vec![0xEF, 0xBB, 0xBF];
    csv_bytes.extend_from_slice(csv_body.as_bytes());
    fs::write(&csv_path, &csv_bytes).expect("write CSV symbols");

    let csv_txt = assert_ok(
        &run_cli([
            "map",
            "import-symbols",
            v1_s,
            csv_s,
            "--map",
            map_s,
            "--confidence",
            "carried_over",
            "--batch",
            "bulk-1",
        ]),
        "map import-symbols CSV human output",
    );
    assert!(csv_txt.contains("Symbol Import"), "{csv_txt}");
    assert!(csv_txt.contains("bulk-1"), "{csv_txt}");
    assert!(
        csv_txt.contains("Rollback with: callscope map rollback --map"),
        "expected rollback hint in text output:\n{csv_txt}"
    );

    // 6. Verify `map list` and `view --pe ... --map ... --snapshot-html ...` show imported names.
    let list_j = assert_json_ok(
        &run_cli(["map", "list", "--map", map_s, "--pe", v1_s, "--json"]),
        "map list after imports",
    );
    let names: Vec<&str> = list_j
        .as_array()
        .expect("list array")
        .iter()
        .filter_map(|e| e["name"].as_str())
        .collect();
    assert_eq!(names.len(), 5, "unexpected names: {names:?}");
    for expected in [
        "PreConfirmed::Root",
        "Player::Tick",
        "Actor::Damage",
        "sub_menu",
        "CsvImported::Widget",
    ] {
        assert!(
            names.contains(&expected),
            "missing `{expected}` in map list: {names:?}"
        );
    }
    for forbidden in [
        "AttemptedLowerOverwrite",
        "FUN_140001000",
        "sub_1000",
        "nullsub_42",
        "nullsub_99",
        "OutOfRange::Func",
    ] {
        assert!(
            !names.contains(&forbidden),
            "forbidden `{forbidden}` should not be in map list: {names:?}"
        );
    }

    assert_ok(
        &run_cli([
            "view",
            "--pe",
            v1_s,
            "--map",
            map_s,
            "--snapshot-html",
            snap_s,
        ]),
        "view --pe --map --snapshot-html",
    );
    let html = fs::read_to_string(&snap_path).expect("read snapshot html");
    assert!(html.contains("OFFLINE SNAPSHOT"));
    for expected in [
        "PreConfirmed::Root",
        "Player::Tick",
        "Actor::Damage",
        "sub_menu",
        "CsvImported::Widget",
    ] {
        assert!(
            html.contains(expected),
            "snapshot HTML missing imported symbol `{expected}`"
        );
    }

    // 7. Roll back `bulk-1` -> all bulk-imported names are gone, pre-existing confirmed stays.
    let rb_j = assert_json_ok(
        &run_cli([
            "map",
            "rollback",
            "--map",
            map_s,
            "--batch",
            "bulk-1",
            "--json",
        ]),
        "map rollback bulk-1",
    );
    assert_eq!(rb_j["claims_reverted"].as_u64(), Some(4));
    assert_eq!(rb_j["anchors_reverted"].as_u64(), Some(4));

    let list_after_rb = assert_json_ok(
        &run_cli(["map", "list", "--map", map_s, "--pe", v1_s, "--json"]),
        "map list after rollback",
    );
    let remaining: Vec<&str> = list_after_rb
        .as_array()
        .expect("list array after rollback")
        .iter()
        .filter_map(|e| e["name"].as_str())
        .collect();
    assert_eq!(remaining, vec!["PreConfirmed::Root"]);

    let _ = fs::remove_dir_all(&dir);
}
