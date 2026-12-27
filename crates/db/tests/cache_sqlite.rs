//! Parity, query, atomicity, and read-only SQL authorizer tests for `crates/db`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use db::{ingest_bundle_json, write_cache_db_direct, CacheDb, CALLMAP_SCHEMA_V1};
use export::CallMapBundle;
use graph::CallGraph;
use hookaudit::audit_function;
use pe64::Pe64;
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
    let out = Command::new("python3")
        .env("PYTHONDONTWRITEBYTECODE", "1")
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
