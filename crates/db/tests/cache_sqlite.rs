//! Parity, query, atomicity, and read-only SQL authorizer tests for `crates/db`.

use std::fs;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use db::{ingest_bundle_json, write_cache_db_direct, CacheDb, DbError, CALLMAP_SCHEMA_V1};
use export::CallMapBundle;
use graph::CallGraph;
use hookaudit::audit_function;
use pe64::{MemoryGuard, MemoryLimitSpec, Pe64, StorageLimitSpec};
use rtti::RttiIndex;
use rusqlite::Connection;
use serde_json::{json, Value};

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
        "callscope_db_test_{}_{}_{}",
        std::process::id(),
        n,
        label
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn load_fixture_analysis(name: &str) -> (Pe64, CallGraph, RttiIndex, pe64::SymbolTable, CallMapBundle, Vec<hookaudit::HookAuditReport>) {
    let path = fixture(name);
    let pe = Pe64::open(&path).expect("open fixture PE");
    let graph = CallGraph::build(&pe);
    let rtti = RttiIndex::scan(&pe, &graph);
    let symbols = pe.symbol_table();

    let mut audits = Vec::new();
    for exp in pe.exports.iter().filter(|e| e.forwarder.is_none() && e.rva != 0).take(4) {
        audits.push(audit_function(&pe, &graph, &rtti, exp.rva));
    }

    let bundle = CallMapBundle::build(name, &pe, &graph, &rtti, &symbols)
        .with_hook_audits(audits.clone());
    (pe, graph, rtti, symbols, bundle, audits)
}

fn run_python_ingest(bundle_path: &Path, db_path: &Path) {
    let script = workspace_root().join("scripts").join("callmap_sqlite.py");
    let python = std::env::var_os("CALLSCOPE_TEST_PYTHON")
        .unwrap_or_else(|| if cfg!(windows) { "python" } else { "python3" }.into());
    let out = Command::new(python)
        .args(["-I", "-B"])
        .arg(&script)
        .arg("ingest")
        .arg(bundle_path)
        .arg("--db")
        .arg(db_path)
        .arg("--json")
        .output()
        .expect("run callmap_sqlite.py ingest");
    assert!(
        out.status.success(),
        "python ingest failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn list_tables(conn: &Connection) -> Vec<String> {
    let mut stmt = conn
        .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
        .unwrap();
    stmt.query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
}

fn list_indexes(conn: &Connection) -> Vec<String> {
    let mut stmt = conn
        .prepare("SELECT name FROM sqlite_master WHERE type='index' AND name LIKE 'idx_%' ORDER BY name")
        .unwrap();
    stmt.query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
}

fn dump_query(db_path: &Path, sql: &str) -> Vec<serde_json::Map<String, Value>> {
    CacheDb::query_sql(db_path, sql).expect("query_sql").rows
}

#[test]
fn parity_direct_vs_rust_ingest_vs_python_ingest_across_all_fixtures() {
    let dir = temp_dir("parity");
    let table_queries = [
        ("symbols", "SELECT rva, name FROM symbols ORDER BY rva"),
        (
            "functions",
            "SELECT primary_rva, name, display_name, primary_end, chunk_count, chunks_json, \
             size_bytes, insn_count, is_leaf_inferred, is_thunk, has_cold_chunks, icf_group_id, \
             prolog_size, stack_alloc_bytes, has_ehandler, eh_kind, callers_count, callees_count \
             FROM functions ORDER BY primary_rva",
        ),
        (
            "call_edges",
            "SELECT caller_rva, site_rva, raw_target_rva, callee_rva, kind, via_thunk, \
             import_iat_rva, import_dll, import_name, import_ordinal, import_display \
             FROM call_edges ORDER BY caller_rva, site_rva, raw_target_rva, callee_rva, kind",
        ),
        (
            "indirect_calls",
            "SELECT caller_rva, site_rva, kind, base_reg, slot_offset, rip_target, is_tail \
             FROM indirect_calls ORDER BY caller_rva, site_rva, kind",
        ),
        (
            "classes",
            "SELECT demangled_name, mangled_name, type_descriptor_rva, hierarchy_rva, attributes, \
             has_multiple_inheritance, has_virtual_inheritance, direct_bases_json, \
             derived_classes_json, bases_json, ctors_json, dtors_json, vtable_count \
             FROM classes ORDER BY mangled_name",
        ),
        (
            "vtables",
            "SELECT vtable_rva, class_name, mangled_class_name, col_rva, subobject_offset, \
             cd_offset, is_primary, base_subobject, slot_count FROM vtables ORDER BY vtable_rva",
        ),
        (
            "vtable_slots",
            "SELECT vtable_rva, slot_index, byte_offset, func_rva, is_pure_stub, adjustor_delta, \
             resolved_target_rva, class_name, subobject_offset, is_primary, base_subobject \
             FROM vtable_slots ORDER BY vtable_rva, slot_index",
        ),
        (
            "vcall_resolutions",
            "SELECT site_rva, caller_rva, slot_offset, slot_index, base_reg, is_tail, confidence, \
             narrowed_class, narrowed_classes_json, narrowed_roots_json, candidate_count, \
             candidates_truncated, candidates_json FROM vcall_resolutions ORDER BY site_rva",
        ),
        (
            "hook_audits",
            "SELECT target_rva, target_va, func_primary_rva, is_mid_function, overall_verdict, \
             recommended_strategy, export_names_json, signature_pattern, signature_is_unique, \
             signature_match_count, detour_5b_verdict, detour_14b_verdict, reloc_5b_count, \
             reloc_14b_count, branch_hazard_5b_count, branch_hazard_14b_count, splits_prolog, \
             has_non_standard_abi FROM hook_audits ORDER BY target_rva",
        ),
        ("strings", "SELECT func_rva, value, value_lower FROM strings ORDER BY func_rva, value"),
    ];

    for name in ["fixture_v1.dll", "fixture_v2.dll", "synthetic_host.dll"] {
        let (pe, graph, rtti, symbols, bundle, audits) = load_fixture_analysis(name);
        let bundle_path = dir.join(format!("{name}.bundle.json"));
        fs::write(&bundle_path, bundle.to_json().unwrap()).unwrap();

        let direct_db = dir.join(format!("{name}.direct.sqlite3"));
        let rust_db = dir.join(format!("{name}.rust.sqlite3"));
        let py_db = dir.join(format!("{name}.py.sqlite3"));

        let s_direct = write_cache_db_direct(
            &direct_db,
            name,
            &pe,
            &graph,
            &rtti,
            &symbols,
            &audits,
            false,
            None,
        )
        .expect("direct write");
        let s_rust = ingest_bundle_json(&bundle_path, &rust_db, false, None).expect("rust ingest");
        run_python_ingest(&bundle_path, &py_db);

        assert_eq!(s_direct.counts, s_rust.counts, "{name}: direct vs rust counts");
        assert_eq!(s_direct.schema, CALLMAP_SCHEMA_V1);
        // Only a direct export has the program itself, and so its hash.
        let sha_of = |p: &Path| CacheDb::open_readonly(p).unwrap().live_catalog().unwrap().pe_sha256;
        assert_eq!(sha_of(&direct_db), Some(pe.sha256_hex()), "{name}: program hash");
        assert_eq!(sha_of(&rust_db), None, "{name}: a bundle has no program hash");

        let c_direct = Connection::open(&direct_db).unwrap();
        let c_rust = Connection::open(&rust_db).unwrap();
        let c_py = Connection::open(&py_db).unwrap();

        let t_direct = list_tables(&c_direct);
        let t_rust = list_tables(&c_rust);
        let t_py = list_tables(&c_py);
        assert_eq!(t_direct.len(), 11, "{name}: expected 11 tables, got {t_direct:?}");
        assert_eq!(t_direct, t_py, "{name}: direct vs python tables");
        assert_eq!(t_rust, t_py, "{name}: rust vs python tables");

        let i_direct = list_indexes(&c_direct);
        let i_rust = list_indexes(&c_rust);
        let i_py = list_indexes(&c_py);
        assert_eq!(i_direct.len(), 24, "{name}: expected 24 indexes, got {i_direct:?}");
        assert_eq!(i_direct, i_py, "{name}: direct vs python indexes");
        assert_eq!(i_rust, i_py, "{name}: rust vs python indexes");

        // Compare `meta` keys and summary fields.
        let direct_cache = CacheDb::open_readonly(&direct_db).unwrap();
        let rust_cache = CacheDb::open_readonly(&rust_db).unwrap();
        let py_cache = CacheDb::open_readonly(&py_db).unwrap();
        let st_direct = direct_cache.stats().unwrap();
        let st_rust = rust_cache.stats().unwrap();
        let st_py = py_cache.stats().unwrap();
        assert_eq!(st_direct.counts, st_py.counts, "{name}: stats counts direct vs py");
        assert_eq!(st_rust.counts, st_py.counts, "{name}: stats counts rust vs py");
        assert_eq!(st_direct.eh_kinds, st_py.eh_kinds, "{name}: eh_kinds");
        assert_eq!(st_direct.hook_verdicts, st_py.hook_verdicts, "{name}: hook_verdicts");
        assert_eq!(st_direct.pe_summary, st_py.pe_summary, "{name}: pe_summary");
        assert_eq!(st_direct.graph_summary, st_py.graph_summary, "{name}: graph_summary");
        assert_eq!(st_direct.rtti_summary, st_py.rtti_summary, "{name}: rtti_summary");

        // Row-for-row comparison across all 10 data tables (exact 18 shared columns for `functions`).
        // Parse `*_json` text columns as JSON Values so harmless object key order differences
        // between Rust serde_json Value maps and Python json.dumps do not mask semantic equality.
        let normalize_rows = |rows: Vec<serde_json::Map<String, Value>>| -> Vec<serde_json::Map<String, Value>> {
            rows.into_iter()
                .map(|mut row| {
                    for (k, v) in row.iter_mut() {
                        if k.ends_with("_json") {
                            if let Value::String(s) = v {
                                if let Ok(parsed) = serde_json::from_str::<Value>(s) {
                                    *v = parsed;
                                }
                            }
                        }
                    }
                    row
                })
                .collect()
        };
        for (tbl, sql) in table_queries {
            let r_direct = normalize_rows(dump_query(&direct_db, sql));
            let r_rust = normalize_rows(dump_query(&rust_db, sql));
            let r_py = normalize_rows(dump_query(&py_db, sql));
            assert_eq!(r_direct, r_py, "{name}/{tbl}: direct vs python row mismatch");
            assert_eq!(r_rust, r_py, "{name}/{tbl}: rust vs python row mismatch");
        }

        // Verify `provenance` column exists and records real discovery sources on direct write.
        let prov_rows = dump_query(
            &direct_db,
            "SELECT DISTINCT provenance FROM functions ORDER BY provenance",
        );
        assert!(!prov_rows.is_empty(), "{name}: expected provenance rows");
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn query_methods_duplicate_classes_mi_vcalls_and_truncated_pure_stub_exclusion() {
    let dir = temp_dir("queries");
    let (_, _, _, _, mut bundle, _) = load_fixture_analysis("fixture_v1.dll");

    // Add two classes sharing demangled_name = "SharedWidget" with distinct mangled names and vtables.
    bundle.classes.push(serde_json::from_value(json!({
        "mangled_name": ".?AVSharedWidget@Alpha@@",
        "demangled_name": "SharedWidget",
        "type_descriptor_rva": 0x3400,
        "hierarchy_rva": 0x3440,
        "attributes": 0,
        "bases": [],
        "direct_bases": [],
        "derived_classes": [],
        "vtables": [],
        "ctors": [],
        "dtors": []
    })).unwrap());
    bundle.classes.push(serde_json::from_value(json!({
        "mangled_name": ".?AVSharedWidget@Beta@@",
        "demangled_name": "SharedWidget",
        "type_descriptor_rva": 0x3500,
        "hierarchy_rva": 0x3540,
        "attributes": 0,
        "bases": [],
        "direct_bases": [],
        "derived_classes": [],
        "vtables": [],
        "ctors": [],
        "dtors": []
    })).unwrap());
    bundle.vtables.push(serde_json::from_value(json!({
        "class_name": "SharedWidget",
        "mangled_class_name": ".?AVSharedWidget@Alpha@@",
        "vtable_rva": 0x3600,
        "col_rva": 0x3610,
        "subobject_offset": 0,
        "cd_offset": 0,
        "is_primary": true,
        "base_subobject": null,
        "slots": [{
            "index": 0,
            "byte_offset": 0,
            "func_rva": 0x4100,
            "is_pure_stub": false,
            "adjustor_delta": null,
            "resolved_target_rva": 0x4100
        }]
    })).unwrap());
    bundle.vtables.push(serde_json::from_value(json!({
        "class_name": "SharedWidget",
        "mangled_class_name": ".?AVSharedWidget@Beta@@",
        "vtable_rva": 0x3700,
        "col_rva": 0x3710,
        "subobject_offset": 0,
        "cd_offset": 0,
        "is_primary": true,
        "base_subobject": null,
        "slots": [{
            "index": 0,
            "byte_offset": 0,
            "func_rva": 0x4200,
            "is_pure_stub": false,
            "adjustor_delta": null,
            "resolved_target_rva": 0x4200
        }]
    })).unwrap());

    // Multi-root / secondary MI hierarchy + truncated vcall with pure stub on slot 9.
    let base_a_mangled = ".?AVStubBaseA@@";
    let base_b_mangled = ".?AVStubBaseB@@";
    let derived_mangled = ".?AVStubDerived@@";
    bundle.classes.push(serde_json::from_value(json!({
        "mangled_name": base_a_mangled,
        "demangled_name": "StubBaseA",
        "type_descriptor_rva": 0x5000,
        "hierarchy_rva": 0x5040,
        "attributes": 0,
        "bases": [{ "demangled_name": "StubBaseA", "mangled_name": base_a_mangled, "type_descriptor_rva": 0x5000, "num_contained_bases": 0, "pmd": { "mdisp": 0, "pdisp": -1, "vdisp": 0 }, "attributes": 0, "hierarchy_rva": 0x5040 }],
        "direct_bases": [],
        "derived_classes": ["StubDerived"],
        "vtables": [],
        "ctors": [],
        "dtors": []
    })).unwrap());
    bundle.classes.push(serde_json::from_value(json!({
        "mangled_name": base_b_mangled,
        "demangled_name": "StubBaseB",
        "type_descriptor_rva": 0x5100,
        "hierarchy_rva": 0x5140,
        "attributes": 0,
        "bases": [{ "demangled_name": "StubBaseB", "mangled_name": base_b_mangled, "type_descriptor_rva": 0x5100, "num_contained_bases": 0, "pmd": { "mdisp": 0, "pdisp": -1, "vdisp": 0 }, "attributes": 0, "hierarchy_rva": 0x5140 }],
        "direct_bases": [],
        "derived_classes": ["StubDerived"],
        "vtables": [],
        "ctors": [],
        "dtors": []
    })).unwrap());
    bundle.classes.push(serde_json::from_value(json!({
        "mangled_name": derived_mangled,
        "demangled_name": "StubDerived",
        "type_descriptor_rva": 0x5200,
        "hierarchy_rva": 0x5240,
        "attributes": 1,
        "bases": [
            { "demangled_name": "StubDerived", "mangled_name": derived_mangled, "type_descriptor_rva": 0x5200, "num_contained_bases": 2, "pmd": { "mdisp": 0, "pdisp": -1, "vdisp": 0 }, "attributes": 0, "hierarchy_rva": 0x5240 },
            { "demangled_name": "StubBaseA", "mangled_name": base_a_mangled, "type_descriptor_rva": 0x5000, "num_contained_bases": 0, "pmd": { "mdisp": 0, "pdisp": -1, "vdisp": 0 }, "attributes": 0, "hierarchy_rva": 0x5040 },
            { "demangled_name": "StubBaseB", "mangled_name": base_b_mangled, "type_descriptor_rva": 0x5100, "num_contained_bases": 0, "pmd": { "mdisp": 16, "pdisp": -1, "vdisp": 0 }, "attributes": 0, "hierarchy_rva": 0x5140 }
        ],
        "direct_bases": ["StubBaseA", "StubBaseB"],
        "derived_classes": [],
        "vtables": [],
        "ctors": [],
        "dtors": []
    })).unwrap());
    bundle.vtables.push(serde_json::from_value(json!({
        "class_name": "StubBaseA",
        "mangled_class_name": base_a_mangled,
        "vtable_rva": 0x6000,
        "col_rva": 0x6010,
        "subobject_offset": 0,
        "cd_offset": 0,
        "is_primary": true,
        "base_subobject": null,
        "slots": [{
            "index": 9,
            "byte_offset": 72,
            "func_rva": 0x7000,
            "is_pure_stub": true,
            "adjustor_delta": null,
            "resolved_target_rva": 0x7000
        }]
    })).unwrap());
    bundle.vtables.push(serde_json::from_value(json!({
        "class_name": "StubDerived",
        "mangled_class_name": derived_mangled,
        "vtable_rva": 0x6100,
        "col_rva": 0x6110,
        "subobject_offset": 16,
        "cd_offset": 0,
        "is_primary": false,
        "base_subobject": "StubBaseB",
        "slots": [{
            "index": 9,
            "byte_offset": 72,
            "func_rva": 0x7010,
            "is_pure_stub": false,
            "adjustor_delta": -16,
            "resolved_target_rva": 0x7010
        }]
    })).unwrap());
    // Truncated SlotWide vcall at slot 9: must exclude pure stub 0x7000 and match non-pure 0x7010.
    bundle.vcall_resolutions.push(serde_json::from_value(json!({
        "caller_rva": 0x1000,
        "site_rva": 0x1990,
        "base_reg": "rax",
        "slot_offset": 72,
        "slot_index": 9,
        "is_tail": false,
        "confidence": "SlotWide",
        "narrowed_class": null,
        "narrowed_classes": [],
        "narrowed_roots": [],
        "total_candidate_count": 40,
        "candidates_truncated": true,
        "candidates": []
    })).unwrap());
    // Truncated HierarchyNarrowed MI vcall scoped to StubBaseB offset 0 -> matches StubDerived subobject_offset 16.
    bundle.vcall_resolutions.push(serde_json::from_value(json!({
        "caller_rva": 0x1000,
        "site_rva": 0x1998,
        "base_reg": "rax",
        "slot_offset": 72,
        "slot_index": 9,
        "is_tail": false,
        "confidence": "HierarchyNarrowed",
        "narrowed_class": "StubBaseB",
        "narrowed_classes": ["StubBaseB"],
        "narrowed_roots": [{ "class_name": "StubBaseB", "subobject_offset": 0 }],
        "total_candidate_count": 40,
        "candidates_truncated": true,
        "candidates": []
    })).unwrap());

    bundle.rtti_summary.class_count = bundle.classes.len();
    bundle.rtti_summary.vtable_count = bundle.vtables.len();
    bundle.rtti_summary.vcall_count = bundle.vcall_resolutions.len();

    let bundle_path = dir.join("synthetic_queries.json");
    let db_path = dir.join("synthetic_queries.sqlite3");
    fs::write(&bundle_path, bundle.to_json().unwrap()).unwrap();
    ingest_bundle_json(&bundle_path, &db_path, false, None).expect("ingest synthetic");

    let cache = CacheDb::open_readonly(&db_path).unwrap();

    // 1. stats
    let st = cache.stats().unwrap();
    assert_eq!(st.counts.classes, bundle.classes.len());

    // 2. search
    let sr = cache.search("SharedWidget", 10).unwrap();
    assert_eq!(sr.classes.len(), 2);

    // 3. query_class preserves duplicate demangled names and their distinct vtable slots.
    let cr = cache.query_class("SharedWidget").unwrap();
    assert_eq!(cr.match_count, 2);
    let alpha = cr.classes.iter().find(|c| c.mangled_name == ".?AVSharedWidget@Alpha@@").unwrap();
    let beta = cr.classes.iter().find(|c| c.mangled_name == ".?AVSharedWidget@Beta@@").unwrap();
    assert_eq!(alpha.vtables[0].slots[0].resolved_target_rva, 0x4100);
    assert_eq!(beta.vtables[0].slots[0].resolved_target_rva, 0x4200);

    // 4. callers: pure stub 0x7000 excluded from truncated SlotWide vcall; 0x7010 matched on both.
    let pure_callers = cache.callers("0x7000").unwrap();
    assert!(
        pure_callers.vcall_callers.iter().all(|v| v.site_rva != 0x1990),
        "truncated SlotWide vcall must exclude pure stub when non-pure slot exists: {:?}",
        pure_callers.vcall_callers
    );
    let real_callers = cache.callers("0x7010").unwrap();
    assert!(real_callers.vcall_callers.iter().any(|v| v.site_rva == 0x1990));
    assert!(real_callers.vcall_callers.iter().any(|v| v.site_rva == 0x1998 && v.matched_classes == vec!["StubDerived"]));

    // 5. callees
    let cal = cache.callees("dispatch_all", 2).unwrap();
    assert!(!cal.direct_callees.is_empty());

    // 6. hooks
    let all_hooks = cache.hooks(None).unwrap();
    assert_eq!(all_hooks.count, bundle.hook_audits.len());
    assert!(cache.hooks(Some("bogus_verdict")).is_err());

    // 7. sql
    let sql_res = CacheDb::query_sql(&db_path, "PRAGMA table_info(functions)").unwrap();
    assert!(sql_res.rows.iter().any(|r| r.get("name").and_then(Value::as_str) == Some("provenance")));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn failed_ingest_preserves_existing_database_atomically() {
    let dir = temp_dir("atomic");
    let (pe, graph, rtti, symbols, bundle, audits) = load_fixture_analysis("fixture_v1.dll");
    let db_path = dir.join("existing.sqlite3");
    write_cache_db_direct(&db_path, "fixture_v1.dll", &pe, &graph, &rtti, &symbols, &audits, false, None)
        .expect("initial write");
    let original_bytes = fs::read(&db_path).unwrap();

    // Bad schema.
    let bad_schema = dir.join("bad_schema.json");
    let mut v = serde_json::to_value(&bundle).unwrap();
    v["schema"] = json!("wrong.v0");
    fs::write(&bad_schema, v.to_string()).unwrap();
    assert!(ingest_bundle_json(&bad_schema, &db_path, false, None).is_err());
    assert_eq!(fs::read(&db_path).unwrap(), original_bytes);

    // Mismatched summary count.
    let bad_count = dir.join("bad_count.json");
    let mut v2 = serde_json::to_value(&bundle).unwrap();
    v2["graph_summary"]["function_count"] = json!(99999);
    fs::write(&bad_count, v2.to_string()).unwrap();
    assert!(ingest_bundle_json(&bad_count, &db_path, false, None).is_err());
    assert_eq!(fs::read(&db_path).unwrap(), original_bytes);

    // Corrupt JSON.
    let corrupt = dir.join("corrupt.json");
    fs::write(&corrupt, "{not valid json").unwrap();
    assert!(ingest_bundle_json(&corrupt, &db_path, false, None).is_err());
    assert_eq!(fs::read(&db_path).unwrap(), original_bytes);

    // Confirm no stray temp files were left behind.
    let leftover: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains(".tmp."))
        .collect();
    assert!(leftover.is_empty(), "temp files leaked: {leftover:?}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn readonly_sql_authorizer_blocks_all_14_forbidden_statements() {
    let dir = temp_dir("authorizer");
    let (pe, graph, rtti, symbols, _, audits) = load_fixture_analysis("fixture_v1.dll");
    let db_path = dir.join("guarded.sqlite3");
    write_cache_db_direct(&db_path, "fixture_v1.dll", &pe, &graph, &rtti, &symbols, &audits, false, None)
        .expect("write db");
    let original_bytes = fs::read(&db_path).unwrap();

    // Inspection PRAGMAs must work.
    for ok_stmt in [
        "SELECT COUNT(*) AS n FROM functions",
        "PRAGMA table_info(functions)",
        "PRAGMA table_xinfo(functions)",
        "PRAGMA index_list(functions)",
        "PRAGMA index_info(idx_functions_name)",
        "PRAGMA table_list",
        "PRAGMA database_list",
        "PRAGMA query_only",
    ] {
        CacheDb::query_sql(&db_path, ok_stmt)
            .unwrap_or_else(|e| panic!("expected read-only query to succeed: `{ok_stmt}` -> {e}"));
    }

    let forbidden = [
        "DROP TABLE functions",
        "INSERT INTO meta(key, value) VALUES ('pwn', '1')",
        "DELETE FROM functions",
        "UPDATE functions SET name = 'oops'",
        "CREATE TABLE evil(x INT)",
        "CREATE TEMP TABLE temp_evil(x INT)",
        "ATTACH DATABASE ':memory:' AS mem",
        "PRAGMA query_only = OFF",
        "PRAGMA journal_mode = WAL",
        "SELECT load_extension('x')",
        "PRAGMA writable_schema = ON",
        "VACUUM",
        "REINDEX",
        "ANALYZE",
        "SELECT 1; DROP TABLE functions",
    ];
    for stmt in forbidden {
        assert!(
            CacheDb::query_sql(&db_path, stmt).is_err(),
            "read-only SQL authorizer unexpectedly allowed: {stmt}"
        );
    }
    assert_eq!(fs::read(&db_path).unwrap(), original_bytes);

    let _ = fs::remove_dir_all(&dir);
}

fn all_table_queries() -> [(&'static str, &'static str); 11] {
    [
        ("meta", "SELECT key, value FROM meta WHERE key NOT IN ('source_bundle', 'pe_sha256') ORDER BY key"),
        ("symbols", "SELECT rva, name FROM symbols ORDER BY rva"),
        (
            "functions",
            "SELECT primary_rva, name, display_name, primary_end, chunk_count, chunks_json, \
             size_bytes, insn_count, is_leaf_inferred, is_thunk, has_cold_chunks, icf_group_id, \
             prolog_size, stack_alloc_bytes, has_ehandler, eh_kind, callers_count, callees_count, \
             provenance FROM functions ORDER BY primary_rva",
        ),
        (
            "call_edges",
            "SELECT caller_rva, site_rva, raw_target_rva, callee_rva, kind, via_thunk, \
             import_iat_rva, import_dll, import_name, import_ordinal, import_display \
             FROM call_edges ORDER BY caller_rva, site_rva, raw_target_rva, callee_rva, kind",
        ),
        (
            "indirect_calls",
            "SELECT caller_rva, site_rva, kind, base_reg, slot_offset, rip_target, is_tail \
             FROM indirect_calls ORDER BY caller_rva, site_rva, kind",
        ),
        (
            "classes",
            "SELECT demangled_name, mangled_name, type_descriptor_rva, hierarchy_rva, attributes, \
             has_multiple_inheritance, has_virtual_inheritance, direct_bases_json, \
             derived_classes_json, bases_json, ctors_json, dtors_json, vtable_count \
             FROM classes ORDER BY mangled_name",
        ),
        (
            "vtables",
            "SELECT vtable_rva, class_name, mangled_class_name, col_rva, subobject_offset, \
             cd_offset, is_primary, base_subobject, slot_count FROM vtables ORDER BY vtable_rva",
        ),
        (
            "vtable_slots",
            "SELECT vtable_rva, slot_index, byte_offset, func_rva, is_pure_stub, adjustor_delta, \
             resolved_target_rva, class_name, subobject_offset, is_primary, base_subobject \
             FROM vtable_slots ORDER BY vtable_rva, slot_index",
        ),
        (
            "vcall_resolutions",
            "SELECT site_rva, caller_rva, slot_offset, slot_index, base_reg, is_tail, confidence, \
             narrowed_class, narrowed_classes_json, narrowed_roots_json, candidate_count, \
             candidates_truncated, candidates_json FROM vcall_resolutions ORDER BY site_rva",
        ),
        (
            "hook_audits",
            "SELECT target_rva, target_va, func_primary_rva, is_mid_function, overall_verdict, \
             recommended_strategy, export_names_json, signature_pattern, signature_is_unique, \
             signature_match_count, detour_5b_verdict, detour_14b_verdict, reloc_5b_count, \
             reloc_14b_count, branch_hazard_5b_count, branch_hazard_14b_count, splits_prolog, \
             has_non_standard_abi, report_json FROM hook_audits ORDER BY target_rva",
        ),
        ("strings", "SELECT func_rva, value, value_lower FROM strings ORDER BY func_rva, value"),
    ]
}

fn assert_dbs_equal_row_for_row(expected_db: &Path, actual_db: &Path, label: &str) {
    for (tbl, sql) in all_table_queries() {
        let expected = dump_query(expected_db, sql);
        let actual = dump_query(actual_db, sql);
        assert_eq!(actual, expected, "{label}/{tbl}: row mismatch");
    }
}

fn assert_no_temp_files(dir: &Path) {
    let leftover: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains(".tmp."))
        .collect();
    assert!(leftover.is_empty(), "temp files leaked: {leftover:?}");
}

#[test]
fn streaming_reordered_top_level_keys_matches_canonical_row_for_row() {
    let dir = temp_dir("reordered_keys");
    let image_base: u64 = 0x1_4000_0000;

    let pe_summary = r#"{"image_base":5368709120,"z":1,"a":2}"#;
    let graph_summary = r#"{"function_count":3,"call_edge_count":2,"indirect_call_count":1}"#;
    let rtti_summary = r#"{"class_count":1,"vtable_count":1,"vcall_count":1}"#;
    let symbols = r#"{"0x1000":"alpha_fn","4352":"beta_leaf"}"#;
    let functions = r#"[
        {"primary_rva":4096,"name":"alpha_fn","chunks":[{"start":4096,"end":4160}],"size_bytes":64,"insn_count":12,"is_leaf_inferred":false,"is_thunk":false,"has_cold_chunks":false,"icf_group_id":null,"prolog_size":8,"stack_alloc_bytes":32,"has_ehandler":true,"eh_kind":"CxxEh","callers_count":0,"callees_count":2,"strings":["HelloWorld"]},
        {"primary_rva":4352,"name":"","chunks":[],"is_leaf_inferred":true,"strings":[]},
        {"primary_rva":4608,"name":null,"chunks":[{"start":4608,"end":4624}],"is_leaf_inferred":false,"provenance":"custom_src","strings":["Foo","Bar"]}
    ]"#;
    let call_edges = r#"[
        {"caller_rva":4096,"site_rva":4104,"callee_rva":4352,"kind":"DirectCall","via_thunk":false,"import":null},
        {"caller_rva":4096,"site_rva":4112,"raw_target_rva":8192,"callee_rva":8192,"kind":"ImportCall","via_thunk":true,"import":{"iat_rva":8192,"dll":"kernel32.dll","name":"GetTickCount","ordinal":null}}
    ]"#;
    let indirect_calls = r#"[
        {"caller_rva":4096,"site_rva":4120,"kind":"VtableSlot","base_reg":"rax","slot_offset":16,"rip_target":null,"is_tail":true}
    ]"#;
    let classes = r#"[
        {"demangled_name":"Widget","mangled_name":".?AVWidget@@","type_descriptor_rva":12288,"hierarchy_rva":12352,"attributes":3,"direct_bases":["Base"],"derived_classes":[],"bases":[],"ctors":[4096],"dtors":[],"vtables":[{"vtable_rva":16384}]}
    ]"#;
    let vtables = r#"[
        {"vtable_rva":16384,"class_name":"Widget","mangled_class_name":".?AVWidget@@","col_rva":16400,"subobject_offset":0,"cd_offset":0,"base_subobject":null,"slots":[{"index":2,"func_rva":4096,"is_pure_stub":false,"adjustor_delta":-8}]}
    ]"#;
    let vcall_resolutions = r#"[
        {"site_rva":4120,"caller_rva":4096,"slot_offset":16,"slot_index":2,"base_reg":"rax","is_tail":true,"confidence":"HierarchyNarrowed","narrowed_class":"Widget","narrowed_classes":[],"narrowed_roots":[],"total_candidate_count":1,"candidates_truncated":false,"candidates":[{"class_name":"Widget","resolved_target_rva":4096}]}
    ]"#;
    // Covers: omitted target_va, explicit null target_va, and duplicate target_rva override
    // where the earlier row omitted target_va and the later row provides an explicit non-null target_va.
    let hook_audits = r#"[
        {"target_rva":4096,"overall_verdict":"Safe","export_names":["alpha_fn"],"detour_5b":{"verdict":"Safe","reloc_patches":[],"branch_hazards":[],"unwind":{"splits_prolog":true},"liveness":{"has_non_standard_abi":false}},"signature":{"pattern":"48 89 5C","is_unique":true,"match_count":1}},
        {"target_rva":4352,"target_va":null,"overall_verdict":"Caution","detour_14b":{"verdict":"Caution","reloc_patches":[{}],"branch_hazards":[],"liveness":{"has_non_standard_abi":true}}},
        {"target_rva":4608,"overall_verdict":"Unsafe"},
        {"target_rva":4608,"target_va":999999,"overall_verdict":"Safe","recommended_strategy":"VtableSwap"}
    ]"#;

    let canonical_json = format!(
        "{{\"schema\":\"callmap.v1\",\"binary_name\":\"reorder.dll\",\"image_base\":{image_base},\
         \"pe_summary\":{pe_summary},\"graph_summary\":{graph_summary},\"rtti_summary\":{rtti_summary},\
         \"reloc\":{{\"z\":1,\"a\":2}},\"unwind\":null,\"unknown_future_key\":[1,2,3],\
         \"symbols\":{symbols},\"functions\":{functions},\"call_edges\":{call_edges},\
         \"indirect_calls\":{indirect_calls},\"classes\":{classes},\"vtables\":{vtables},\
         \"vcall_resolutions\":{vcall_resolutions},\"hook_audits\":{hook_audits}}}"
    );
    let reordered_json = format!(
        "{{\"hook_audits\":{hook_audits},\"vtables\":{vtables},\"classes\":{classes},\
         \"vcall_resolutions\":{vcall_resolutions},\"unknown_future_key\":{{\"skip\":true}},\
         \"call_edges\":{call_edges},\"functions\":{functions},\"indirect_calls\":{indirect_calls},\
         \"symbols\":{symbols},\"unwind\":null,\"reloc\":{{\"a\":2,\"z\":1}},\
         \"rtti_summary\":{rtti_summary},\"graph_summary\":{graph_summary},\"pe_summary\":{pe_summary},\
         \"image_base\":{image_base},\"binary_name\":\"reorder.dll\",\"schema\":\"callmap.v1\"}}"
    );

    let canon_path = dir.join("canonical.json");
    let reord_path = dir.join("reordered.json");
    let canon_db = dir.join("canonical.sqlite3");
    let reord_db = dir.join("reordered.sqlite3");
    fs::write(&canon_path, &canonical_json).unwrap();
    fs::write(&reord_path, &reordered_json).unwrap();

    let s_canon = ingest_bundle_json(&canon_path, &canon_db, false, None).expect("canonical ingest");
    let s_reord = ingest_bundle_json(&reord_path, &reord_db, false, None).expect("reordered ingest");
    assert_eq!(s_reord.counts, s_canon.counts);
    assert_eq!(s_reord.image_base, image_base);
    assert_dbs_equal_row_for_row(&canon_db, &reord_db, "reordered_vs_canonical");

    // Verify exact hook_audit target_va values for all 3 cases.
    let rows = dump_query(
        &reord_db,
        "SELECT target_rva, target_va, overall_verdict FROM hook_audits ORDER BY target_rva",
    );
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0]["target_va"].as_i64(), Some((image_base + 4096) as i64));
    assert_eq!(rows[1]["target_va"].as_i64(), Some((image_base + 4352) as i64));
    assert_eq!(rows[2]["target_va"].as_i64(), Some(999_999));
    assert_eq!(rows[2]["overall_verdict"].as_str(), Some("Safe"));

    // Verify function provenance and name fallbacks.
    let fn_rows = dump_query(
        &reord_db,
        "SELECT primary_rva, name, display_name, provenance FROM functions ORDER BY primary_rva",
    );
    assert_eq!(fn_rows[0]["provenance"].as_str(), Some("pdata"));
    assert_eq!(fn_rows[1]["name"].as_str(), Some(""));
    assert_eq!(fn_rows[1]["display_name"].as_str(), Some(""));
    assert_eq!(fn_rows[1]["provenance"].as_str(), Some("referenced_leaf"));
    assert_eq!(fn_rows[2]["name"], Value::Null);
    assert_eq!(fn_rows[2]["display_name"].as_str(), Some("sub_1200"));
    assert_eq!(fn_rows[2]["provenance"].as_str(), Some("custom_src"));

    // Verify reloc meta JSON keys are canonically sorted.
    let reloc_meta = dump_query(&reord_db, "SELECT value FROM meta WHERE key = 'reloc_json'");
    assert_eq!(reloc_meta[0]["value"].as_str(), Some(r#"{"a":2,"z":1}"#));

    // Verify vtable slot defaults (byte_offset = index * 8, resolved_target_rva = func_rva)
    // and top-level vtables wins over embedded class stub {"vtable_rva": 16384}.
    let slot_rows = dump_query(
        &reord_db,
        "SELECT slot_index, byte_offset, resolved_target_rva FROM vtable_slots",
    );
    assert_eq!(slot_rows.len(), 1);
    assert_eq!(slot_rows[0]["byte_offset"].as_i64(), Some(16));
    assert_eq!(slot_rows[0]["resolved_target_rva"].as_i64(), Some(4096));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn streaming_classes_vtables_fallback_in_both_key_orders_and_defaults() {
    let dir = temp_dir("vtables_fallback");
    let classes = r#"[
        {"demangled_name":"FallbackCls","mangled_name":".?AVFallbackCls@@","type_descriptor_rva":4096,"hierarchy_rva":4128,"attributes":0,"vtables":[
            {"vtable_rva":20480,"class_name":"FallbackCls","mangled_class_name":".?AVFallbackCls@@","col_rva":20496,"subobject_offset":8,"cd_offset":0,"slots":[
                {"index":1,"func_rva":8192}
            ]}
        ]}
    ]"#;
    let common = r#""schema":"callmap.v1","binary_name":"fb.dll","image_base":5368709120,"pe_summary":{},"graph_summary":{"function_count":0,"call_edge_count":0,"indirect_call_count":0},"rtti_summary":{"class_count":1,"vtable_count":0,"vcall_count":0},"functions":[],"call_edges":[],"indirect_calls":[],"vcall_resolutions":[]"#;

    let classes_first = format!("{{{common},\"classes\":{classes},\"vtables\":[]}}");
    let vtables_first = format!("{{{common},\"vtables\":[],\"classes\":{classes}}}");

    let cf_path = dir.join("classes_first.json");
    let vf_path = dir.join("vtables_first.json");
    let cf_db = dir.join("classes_first.sqlite3");
    let vf_db = dir.join("vtables_first.sqlite3");
    fs::write(&cf_path, classes_first).unwrap();
    fs::write(&vf_path, vtables_first).unwrap();

    let s_cf = ingest_bundle_json(&cf_path, &cf_db, false, None).expect("classes-first fallback");
    let s_vf = ingest_bundle_json(&vf_path, &vf_db, false, None).expect("vtables-first fallback");
    assert_eq!(s_cf.counts.vtables, 1);
    assert_eq!(s_cf.counts.vtable_slots, 1);
    assert_eq!(s_cf.counts, s_vf.counts);
    assert_dbs_equal_row_for_row(&cf_db, &vf_db, "fallback_classes_vs_vtables_first");

    let vt_rows = dump_query(&cf_db, "SELECT vtable_rva, subobject_offset, is_primary, slot_count FROM vtables");
    assert_eq!(vt_rows[0]["vtable_rva"].as_i64(), Some(20480));
    assert_eq!(vt_rows[0]["is_primary"].as_i64(), Some(0)); // subobject_offset == 8 != 0
    assert_eq!(vt_rows[0]["slot_count"].as_i64(), Some(1));

    let sl_rows = dump_query(&cf_db, "SELECT byte_offset, func_rva, resolved_target_rva FROM vtable_slots");
    assert_eq!(sl_rows[0]["byte_offset"].as_i64(), Some(8));
    assert_eq!(sl_rows[0]["resolved_target_rva"].as_i64(), Some(8192));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn streaming_ingest_failures_preserve_existing_db_and_memory_limit_error() {
    let dir = temp_dir("streaming_failures");
    let (pe, graph, rtti, symbols, bundle, audits) = load_fixture_analysis("fixture_v1.dll");
    let db_path = dir.join("existing.sqlite3");
    write_cache_db_direct(&db_path, "fixture_v1.dll", &pe, &graph, &rtti, &symbols, &audits, false, None)
        .expect("initial write");
    let original_bytes = fs::read(&db_path).unwrap();

    let base_val = serde_json::to_value(&bundle).unwrap();
    let assert_fails_atomically = |name: &str, json_text: &str| {
        let p = dir.join(name);
        fs::write(&p, json_text).unwrap();
        let res = ingest_bundle_json(&p, &db_path, false, None);
        assert!(res.is_err(), "expected error for {name}");
        assert_eq!(
            fs::read(&db_path).unwrap(),
            original_bytes,
            "existing db modified on failure for {name}"
        );
        assert_no_temp_files(&dir);
    };

    // 1. Truncated JSON
    let valid_text = serde_json::to_string(&base_val).unwrap();
    assert_fails_atomically("truncated.json", &valid_text[..valid_text.len() / 2]);

    // 2. All 6 summary count mismatches
    for (summary_key, count_key) in [
        ("graph_summary", "function_count"),
        ("graph_summary", "call_edge_count"),
        ("graph_summary", "indirect_call_count"),
        ("rtti_summary", "class_count"),
        ("rtti_summary", "vtable_count"),
        ("rtti_summary", "vcall_count"),
    ] {
        let mut bad = base_val.clone();
        bad[summary_key][count_key] = json!(999_999);
        assert_fails_atomically(&format!("mismatch_{count_key}.json"), &bad.to_string());
    }

    // 3. Duplicate top-level key
    let dup_key = r#"{"schema":"callmap.v1","schema":"callmap.v1","binary_name":"x","image_base":4096,"pe_summary":{},"graph_summary":{"function_count":0,"call_edge_count":0,"indirect_call_count":0},"rtti_summary":{"class_count":0,"vtable_count":0,"vcall_count":0},"functions":[],"call_edges":[],"indirect_calls":[],"classes":[],"vtables":[],"vcall_resolutions":[]}"#;
    assert_fails_atomically("dup_key.json", dup_key);

    // 4. Trailing garbage tokens after root `}`
    assert_fails_atomically("trailing.json", &format!("{valid_text} {{}}"));

    // 5. Invalid field types
    let mut bad_fn_type = base_val.clone();
    bad_fn_type["functions"] = json!({});
    assert_fails_atomically("bad_functions_type.json", &bad_fn_type.to_string());

    let mut bad_base_type = base_val.clone();
    bad_base_type["image_base"] = json!("0x140000000");
    assert_fails_atomically("bad_image_base_type.json", &bad_base_type.to_string());

    let mut bad_edge_type = base_val.clone();
    bad_edge_type["call_edges"] = json!([{"callee_rva": "not_an_int"}]);
    bad_edge_type["graph_summary"]["call_edge_count"] = json!(1);
    assert_fails_atomically("bad_edge_type.json", &bad_edge_type.to_string());

    // 6. MemoryGuard RAM limit returns DbError::MemoryLimit (NOT DbError::Json).
    let valid_path = dir.join("valid_for_guard.json");
    fs::write(&valid_path, &valid_text).unwrap();
    let ram_guard = MemoryGuard::from_options(
        MemoryLimitSpec::Bytes(1),
        StorageLimitSpec::Unlimited,
        None,
        true,
    );
    let ram_err = ingest_bundle_json(&valid_path, &db_path, true, Some(&ram_guard))
        .expect_err("expected MemoryLimit error for 1B RAM cap");
    assert!(
        matches!(ram_err, DbError::MemoryLimit(_)),
        "expected DbError::MemoryLimit, got {ram_err:?}"
    );
    assert_eq!(fs::read(&db_path).unwrap(), original_bytes);
    assert_no_temp_files(&dir);

    // 7. Mid-stream StorageLimit inside the Serde visitor also returns DbError::MemoryLimit (NOT DbError::Json).
    let big_path = dir.join("midstream_storage_guard.json");
    let edge_count = 25_000usize;
    {
        let mut w = BufWriter::new(fs::File::create(&big_path).unwrap());
        write!(
            w,
            "{{\"schema\":\"callmap.v1\",\"binary_name\":\"g.dll\",\"image_base\":5368709120,\
             \"pe_summary\":{{}},\"graph_summary\":{{\"function_count\":0,\"call_edge_count\":{edge_count},\"indirect_call_count\":0}},\
             \"rtti_summary\":{{\"class_count\":0,\"vtable_count\":0,\"vcall_count\":0}},\
             \"functions\":[],\"call_edges\":["
        )
        .unwrap();
        for i in 0..edge_count {
            if i > 0 {
                w.write_all(b",").unwrap();
            }
            write!(
                w,
                "{{\"caller_rva\":4096,\"site_rva\":{i},\"raw_target_rva\":8192,\"callee_rva\":8192,\"kind\":\"DirectCall\",\"via_thunk\":false}}"
            )
            .unwrap();
        }
        w.write_all(b"],\"indirect_calls\":[],\"classes\":[],\"vtables\":[],\"vcall_resolutions\":[]}")
            .unwrap();
        w.flush().unwrap();
    }
    let storage_guard = MemoryGuard::from_options(
        MemoryLimitSpec::Unlimited,
        StorageLimitSpec::Bytes(64 * 1024),
        None,
        true,
    );
    let storage_err = ingest_bundle_json(&big_path, &db_path, true, Some(&storage_guard))
        .expect_err("expected mid-stream MemoryLimit error for 64 KiB storage cap");
    assert!(
        matches!(storage_err, DbError::MemoryLimit(_)),
        "expected DbError::MemoryLimit from mid-stream guard, got {storage_err:?}"
    );
    assert_eq!(fs::read(&db_path).unwrap(), original_bytes);
    assert_no_temp_files(&dir);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cache_live_catalog_and_function_detail_return_metadata_and_edges() {
    let dir = temp_dir("live_catalog");
    let bundle_path = dir.join("bundle.json");
    let db_path = dir.join("cache.sqlite3");

    let bundle_json = serde_json::json!({
        "schema": "callmap.v1",
        "binary_name": "synthetic_live.dll",
        "image_base": 0x1_4000_0000u64,
        "pe_summary": {},
        "graph_summary": { "function_count": 2, "call_edge_count": 1, "indirect_call_count": 0 },
        "rtti_summary": { "class_count": 1, "vtable_count": 1, "vcall_count": 0 },
        "functions": [
            {
                "primary_rva": 0x1000,
                "name": "Actor::Tick",
                "display_name": "Actor::Tick",
                "primary_end": 0x1040,
                "chunk_count": 1,
                "chunks": [[0x1000, 0x1040]],
                "size_bytes": 64,
                "insn_count": 18,
                "is_leaf_inferred": false,
                "is_thunk": false,
                "has_cold_chunks": false,
                "prolog_size": 4,
                "stack_alloc_bytes": 32,
                "has_ehandler": false,
                "eh_kind": "None",
                "callers_count": 0,
                "callees_count": 1,
                "provenance": "pdata"
            },
            {
                "primary_rva": 0x1100,
                "name": "Actor::Update",
                "display_name": "Actor::Update",
                "primary_end": 0x1120,
                "chunk_count": 1,
                "chunks": [[0x1100, 0x1120]],
                "size_bytes": 32,
                "insn_count": 9,
                "is_leaf_inferred": true,
                "is_thunk": false,
                "has_cold_chunks": false,
                "prolog_size": 0,
                "stack_alloc_bytes": 0,
                "has_ehandler": false,
                "eh_kind": "None",
                "callers_count": 1,
                "callees_count": 0,
                "provenance": "pdata"
            }
        ],
        "call_edges": [
            {
                "caller_rva": 0x1000,
                "site_rva": 0x1010,
                "raw_target_rva": 0x1100,
                "callee_rva": 0x1100,
                "kind": "DirectCall",
                "via_thunk": false
            }
        ],
        "indirect_calls": [],
        "classes": [
            {
                "demangled_name": "Actor",
                "mangled_name": ".?AVActor@@",
                "type_descriptor_rva": 0x2000,
                "hierarchy_rva": 0x2100,
                "attributes": 0,
                "has_multiple_inheritance": false,
                "has_virtual_inheritance": false,
                "direct_bases": [],
                "derived_classes": [],
                "bases": [],
                "ctors": [],
                "dtors": [],
                "vtable_count": 1
            }
        ],
        "vtables": [
            {
                "vtable_rva": 0x3000,
                "class_name": "Actor",
                "mangled_class_name": ".?AVActor@@",
                "col_rva": 0x2200,
                "subobject_offset": 0,
                "cd_offset": 0,
                "is_primary": true,
                "slots": [
                    {
                        "slot_index": 0,
                        "byte_offset": 0,
                        "func_rva": 0x1000,
                        "is_pure_stub": false,
                        "resolved_target_rva": 0x1000
                    }
                ]
            }
        ],
        "vcall_resolutions": []
    });
    fs::write(&bundle_path, serde_json::to_string(&bundle_json).unwrap()).unwrap();
    ingest_bundle_json(&bundle_path, &db_path, true, None).expect("ingest cache");

    let db = CacheDb::open_readonly(&db_path).expect("open readonly");
    let cat = db.live_catalog().expect("live_catalog");
    assert_eq!(cat.binary_name, "synthetic_live.dll");
    assert_eq!(cat.image_base, 0x1_4000_0000);
    assert_eq!(cat.total_code_bytes, 96);
    assert_eq!(cat.functions.len(), 2);
    assert_eq!(cat.functions[0].class_name.as_deref(), Some("Actor"));
    assert_eq!(cat.functions[1].class_name, None);

    let detail = db.function_detail(0x1000, 10).expect("detail").expect("exists");
    assert_eq!(detail.row.display_name, "Actor::Tick");
    assert_eq!(detail.callees.len(), 1);
    assert_eq!(detail.callees[0].rva, 0x1100);
    assert_eq!(detail.vtable_slots, vec!["Actor::slot_0".to_string()]);
    assert!(db.function_detail(0x9999, 10).unwrap().is_none());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cache_ingest_pe_sha256_deterministic_vtable_tiebreak_and_error_propagation() {
    let dir = temp_dir("pe_sha_and_vtable_tiebreak");
    let bundle_path = dir.join("bundle.json");
    let db_path = dir.join("cache.sqlite3");
    let expected_sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    let bundle_json = serde_json::json!({
        "schema": "callmap.v1",
        "binary_name": "synthetic_tiebreak.dll",
        "image_base": 0x1_4000_0000u64,
        "pe_sha256": expected_sha.to_ascii_uppercase(),
        "pe_summary": {},
        "graph_summary": { "function_count": 1, "call_edge_count": 0, "indirect_call_count": 0 },
        "rtti_summary": { "class_count": 2, "vtable_count": 2, "vcall_count": 0 },
        "functions": [
            {
                "primary_rva": 0x1000,
                "name": "SharedBase::Tick",
                "display_name": "SharedBase::Tick",
                "primary_end": 0x1020,
                "chunk_count": 1,
                "chunks": [[0x1000, 0x1020]],
                "size_bytes": 32,
                "insn_count": 8,
                "is_leaf_inferred": false,
                "is_thunk": false,
                "has_cold_chunks": false,
                "prolog_size": 4,
                "stack_alloc_bytes": 0,
                "has_ehandler": false,
                "eh_kind": "None",
                "callers_count": 0,
                "callees_count": 0,
                "provenance": "pdata"
            }
        ],
        "call_edges": [],
        "indirect_calls": [],
        "classes": [
            {
                "demangled_name": "ZetaDerived",
                "mangled_name": ".?AVZetaDerived@@",
                "type_descriptor_rva": 0x2000,
                "hierarchy_rva": 0x2100,
                "attributes": 0,
                "has_multiple_inheritance": false,
                "has_virtual_inheritance": false,
                "direct_bases": [],
                "derived_classes": [],
                "bases": [],
                "ctors": [],
                "dtors": [],
                "vtable_count": 1
            },
            {
                "demangled_name": "AlphaBase",
                "mangled_name": ".?AVAlphaBase@@",
                "type_descriptor_rva": 0x2200,
                "hierarchy_rva": 0x2300,
                "attributes": 0,
                "has_multiple_inheritance": false,
                "has_virtual_inheritance": false,
                "direct_bases": [],
                "derived_classes": [],
                "bases": [],
                "ctors": [],
                "dtors": [],
                "vtable_count": 1
            }
        ],
        "vtables": [
            {
                "vtable_rva": 0x3000,
                "class_name": "ZetaDerived",
                "mangled_class_name": ".?AVZetaDerived@@",
                "col_rva": 0x2400,
                "subobject_offset": 0,
                "cd_offset": 0,
                "is_primary": true,
                "slots": [
                    {
                        "slot_index": 0,
                        "byte_offset": 0,
                        "func_rva": 0x1000,
                        "is_pure_stub": false,
                        "resolved_target_rva": 0x1000
                    }
                ]
            },
            {
                "vtable_rva": 0x3100,
                "class_name": "AlphaBase",
                "mangled_class_name": ".?AVAlphaBase@@",
                "col_rva": 0x2500,
                "subobject_offset": 0,
                "cd_offset": 0,
                "is_primary": true,
                "slots": [
                    {
                        "slot_index": 0,
                        "byte_offset": 0,
                        "func_rva": 0x1000,
                        "is_pure_stub": false,
                        "resolved_target_rva": 0x1000
                    }
                ]
            }
        ],
        "vcall_resolutions": []
    });
    fs::write(&bundle_path, serde_json::to_string(&bundle_json).unwrap()).unwrap();
    ingest_bundle_json(&bundle_path, &db_path, true, None).expect("ingest cache");

    let db = CacheDb::open_readonly(&db_path).expect("open readonly");
    let cat = db.live_catalog().expect("live_catalog");
    assert_eq!(cat.pe_sha256.as_deref(), Some(expected_sha));
    assert_eq!(cat.functions[0].class_name.as_deref(), Some("AlphaBase"));

    let detail = db.function_detail(0x1000, 10).expect("detail").expect("exists");
    assert_eq!(detail.row.class_name.as_deref(), Some("AlphaBase"));

    // Verify schema errors propagate instead of being masked as Ok(None).
    let wrong_db = dir.join("empty.sqlite3");
    let conn = Connection::open(&wrong_db).expect("create empty sqlite");
    drop(conn);
    let bad = CacheDb::open_readonly(&wrong_db).expect("open empty sqlite readonly");
    assert!(bad.function_detail(0x1000, 10).is_err());

    let _ = fs::remove_dir_all(&dir);
}


