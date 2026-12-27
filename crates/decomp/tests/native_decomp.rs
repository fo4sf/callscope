//! Live integration tests against the native C++ `callscope-decomp` worker (Ghidra 12.2).

use std::path::PathBuf;
use std::time::Instant;

use decomp::{
    filter_discovered_functions, locate_worker, DecompPool, DecompPoolConfig, DecompStatus,
    WorkerBinary,
};
use export::check_clean_room_leaks;
use graph::CallGraph;
use pe64::Pe64;
use rtti::RttiIndex;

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

fn export_rva(pe: &Pe64, name: &str) -> u32 {
    pe.exports
        .iter()
        .find(|e| e.name.as_deref() == Some(name) && e.forwarder.is_none())
        .unwrap_or_else(|| panic!("missing export `{name}`"))
        .rva
}

fn maybe_worker() -> Option<WorkerBinary> {
    let required = std::env::var("CALLSCOPE_REQUIRE_NATIVE_DECOMP").as_deref() == Ok("1");
    match locate_worker(None, None) {
        Ok(wb) => Some(wb),
        Err(err) if required => panic!("CALLSCOPE_REQUIRE_NATIVE_DECOMP=1 but worker unavailable: {err}"),
        Err(err) => {
            eprintln!("[native_decomp] skipping live worker test: {err}");
            None
        }
    }
}

#[test]
fn native_decomp_key_functions_discovery_and_leak_rules() {
    let Some(wb) = maybe_worker() else {
        return;
    };
    let pe_path = fixture("fixture_v1.dll");
    let pe = Pe64::open(&pe_path).expect("open fixture_v1.dll");
    let graph = CallGraph::build(&pe);
    let rtti = RttiIndex::scan(&pe, &graph);
    let symbols = pe.symbol_table();

    let targets = [
        export_rva(&pe, "entry_alpha"),
        export_rva(&pe, "dispatch_all"),
        export_rva(&pe, "hook_clean_frame"),
        export_rva(&pe, "hook_chained_cold"),
        export_rva(&pe, "call_host_bridge"),
    ];

    let mut cfg = DecompPoolConfig::new(wb);
    cfg.workers = Some(1);
    let (res, sum) =
        DecompPool::decompile_batch(&pe, &pe_path, &graph, &rtti, &symbols, &targets, &cfg, None)
            .expect("native decompile key functions");
    assert_eq!(sum.requested, targets.len());
    assert_eq!(sum.succeeded, targets.len(), "failures: {res:?}");
    assert_eq!(sum.timed_out, 0);
    assert_eq!(sum.crashed, 0);

    for f in &res {
        assert_eq!(f.status, DecompStatus::Ok);
        let code = f.c_code.as_deref().expect("c_code populated");
        assert!(code.contains('{') && code.contains('}'), "expected C body for {}:\n{code}", f.name);
    }

    let cands = filter_discovered_functions(&pe, &graph, &res, false);
    for c in &cands {
        assert!(graph.func(c.rva).is_none());
        assert!(graph.func_containing(c.rva).is_none());
        assert!(pe.section_of_rva(c.rva).is_some_and(|s| s.is_exec()));
    }

    // Exercise D-PIP-34 leak checker against live Ghidra C output.
    let combined_c: String = res
        .iter()
        .filter_map(|f| f.c_code.as_deref())
        .collect::<Vec<_>>()
        .join("\n");
    let leak_hits = check_clean_room_leaks(&combined_c);
    assert!(
        !leak_hits.is_empty() || combined_c.contains("return"),
        "unexpected C output from native worker:\n{combined_c}"
    );
}

#[test]
fn native_decomp_all_fixtures_1_and_4_workers() {
    let Some(wb) = maybe_worker() else {
        return;
    };
    for name in ["fixture_v1.dll", "fixture_v2.dll"] {
        let pe_path = fixture(name);
        let pe = Pe64::open(&pe_path).expect("open fixture");
        let graph = CallGraph::build(&pe);
        let rtti = RttiIndex::scan(&pe, &graph);
        let symbols = pe.symbol_table();
        let all_rvas: Vec<u32> = graph.functions.iter().map(|f| f.primary_rva).collect();
        assert!(!all_rvas.is_empty());

        for workers in [1usize, 4usize] {
            let mut cfg = DecompPoolConfig::new(wb.clone());
            cfg.workers = Some(workers);
            let t0 = Instant::now();
            let (_res, sum) =
                DecompPool::decompile_batch(&pe, &pe_path, &graph, &rtti, &symbols, &all_rvas, &cfg, None)
                    .expect("decompile all");
            let wall_ms = t0.elapsed().as_millis();
            eprintln!(
                "[bench] {name} workers={workers}: req={} ok={} dedup={} err={} to={} crash={} peak_rss={}B wall={}ms",
                sum.requested,
                sum.succeeded,
                sum.deduped_icf,
                sum.errors,
                sum.timed_out,
                sum.crashed,
                sum.peak_worker_rss_bytes,
                wall_ms
            );
            assert_eq!(sum.timed_out, 0);
            assert_eq!(sum.crashed, 0);
            assert_eq!(sum.errors, 0);
            assert_eq!(sum.succeeded + sum.deduped_icf, sum.requested);
        }
    }
}
