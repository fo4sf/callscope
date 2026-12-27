//! Pure-Rust self-exec mock worker test suite for `DecompPool` (Linux + Windows, zero Python/shell).

use std::collections::HashSet;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use decomp::{
    DecompPool, DecompPoolConfig, DecompStatus, WorkerBinary, PROTOCOL_VERSION,
};
use graph::CallGraph;
use pe64::Pe64;
use rtti::RttiIndex;
use serde_json::{json, Value};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn run_mock_worker() {
    let mode = std::env::var("CALLSCOPE_MOCK_MODE").unwrap_or_else(|_| "normal".to_string());
    let stdin = io::stdin();
    let mut stdout = io::stdout().lock();
    let pid = u64::from(std::process::id());
    let rss_bytes: u64 = 16 * 1024 * 1024;

    for line_res in stdin.lock().lines() {
        let Ok(line) = line_res else {
            break;
        };
        if line.trim().is_empty() {
            continue;
        }
        let req: Value = serde_json::from_str(&line).expect("valid mock JSON");
        let id = req.get("id").and_then(Value::as_u64).unwrap_or(0);
        let cmd = req.get("cmd").and_then(Value::as_str).unwrap_or("");

        let reply = match cmd {
            "ping" => json!({
                "id": id,
                "ok": true,
                "protocol": PROTOCOL_VERSION,
                "pid": pid,
                "rss_bytes": rss_bytes,
            }),
            "init" => json!({
                "id": id,
                "ok": true,
                "protocol": PROTOCOL_VERSION,
                "image_base": 0x1_8000_0000u64,
                "size_of_image": 0x10_000u64,
                "pid": pid,
                "rss_bytes": rss_bytes,
            }),
            "register_symbols" => json!({
                "id": id,
                "ok": true,
                "pid": pid,
                "rss_bytes": rss_bytes,
            }),
            "register_types" => json!({
                "id": id,
                "ok": true,
                "warnings": [],
                "pid": pid,
                "rss_bytes": rss_bytes,
            }),
            "decompile" => {
                let name = req.get("name").and_then(Value::as_str).unwrap_or("fn");
                if mode == "timeout_once" && name == "entry_alpha" {
                    thread::sleep(Duration::from_secs(3));
                }
                if mode == "crash_once" && name == "entry_alpha" {
                    std::process::exit(139);
                }
                json!({
                    "id": id,
                    "ok": true,
                    "elapsed_ms": 1,
                    "pid": pid,
                    "rss_bytes": rss_bytes,
                    "c_code": format!("void {name}(void) {{ /* mock pid={pid} */ }}\n"),
                    "signature": format!("void {name}(void)"),
                    "param_count": 0,
                    "discovered_callees": [],
                    "switch_tables": [],
                    "warnings": [],
                })
            }
            "shutdown" => {
                let s = json!({ "id": id, "ok": true, "pid": pid, "rss_bytes": rss_bytes });
                writeln!(stdout, "{s}").unwrap();
                stdout.flush().unwrap();
                break;
            }
            _ => json!({ "id": id, "ok": false, "error": "unknown", "pid": pid, "rss_bytes": rss_bytes }),
        };
        writeln!(stdout, "{reply}").unwrap();
        stdout.flush().unwrap();
    }
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn export_rva(pe: &Pe64, name: &str) -> u32 {
    pe.exports
        .iter()
        .find(|e| e.name.as_deref() == Some(name) && e.forwarder.is_none())
        .unwrap_or_else(|| panic!("missing export `{name}`"))
        .rva
}

fn make_mock_worker_bin() -> (PathBuf, WorkerBinary) {
    let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "callscope_pool_mock_{}_{}",
        std::process::id(),
        n
    ));
    let sleigh = dir.join("sleigh");
    std::fs::create_dir_all(&sleigh).unwrap();
    std::fs::write(sleigh.join("x86.ldefs"), "<language_definitions/>").unwrap();
    std::fs::write(sleigh.join("x86-64.sla"), b"mock").unwrap();
    let wb = WorkerBinary {
        bin_path: std::env::current_exe().expect("current_exe"),
        sleigh_dir: sleigh,
    };
    (dir, wb)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--sleigh-dir") {
        run_mock_worker();
        return;
    }

    let (tmp, wb) = make_mock_worker_bin();
    let pe_path = workspace_root().join("fixtures").join("build").join("fixture_v1.dll");
    let pe = Pe64::open(&pe_path).expect("open fixture_v1.dll");
    let mut graph = CallGraph::build(&pe);
    let rtti = RttiIndex::scan(&pe, &graph);
    let symbols = pe.symbol_table();

    let alpha = export_rva(&pe, "entry_alpha");
    let dispatch = export_rva(&pe, "dispatch_all");
    let gamma = export_rva(&pe, "leaf_gamma");
    let clean = export_rva(&pe, "hook_clean_frame");
    let cold = export_rva(&pe, "hook_chained_cold");
    let targets = [alpha, dispatch, gamma, clean, cold];

    // 1. Normal protocol roundtrip.
    std::env::set_var("CALLSCOPE_MOCK_MODE", "normal");
    let mut cfg = DecompPoolConfig::new(wb.clone());
    cfg.workers = Some(1);
    let (res, sum) = DecompPool::decompile_batch(&pe, &pe_path, &graph, &rtti, &symbols, &targets, &cfg, None)
        .expect("normal batch");
    assert_eq!(sum.succeeded, 5);
    assert_eq!(sum.errors, 0);
    assert_eq!(res[0].primary_rva, alpha);
    assert!(res[0].c_code.as_deref().unwrap().contains("entry_alpha"));
    println!("test pool_mock::normal_roundtrip ... ok");

    // 2. Recycling changes PID when recycle_after = 2.
    std::env::set_var("CALLSCOPE_MOCK_MODE", "recycle");
    let mut cfg_rec = DecompPoolConfig::new(wb.clone());
    cfg_rec.workers = Some(1);
    cfg_rec.recycle_after = 2;
    let (res_rec, sum_rec) =
        DecompPool::decompile_batch(&pe, &pe_path, &graph, &rtti, &symbols, &targets, &cfg_rec, None)
            .expect("recycle batch");
    let pids: HashSet<u64> = res_rec.iter().filter_map(|r| r.worker_pid).collect();
    assert_eq!(sum_rec.succeeded, 5);
    assert!(sum_rec.worker_recycles >= 2, "expected >=2 recycles, got {}", sum_rec.worker_recycles);
    assert!(pids.len() >= 2, "expected PID rotation across recycles, got {pids:?}");
    println!("test pool_mock::recycle_rotates_pid ... ok");

    // 3. Hard timeout kills hung worker and respawns cleanly for remaining targets.
    std::env::set_var("CALLSCOPE_MOCK_MODE", "timeout_once");
    let mut cfg_to = DecompPoolConfig::new(wb.clone());
    cfg_to.workers = Some(1);
    cfg_to.timeout_ms = 200;
    let (res_to, sum_to) =
        DecompPool::decompile_batch(&pe, &pe_path, &graph, &rtti, &symbols, &[alpha, gamma], &cfg_to, None)
            .expect("timeout batch");
    assert_eq!(sum_to.timed_out, 1);
    assert_eq!(sum_to.succeeded, 1);
    assert!(matches!(res_to[0].status, DecompStatus::TimedOut));
    assert!(matches!(res_to[1].status, DecompStatus::Ok));
    assert_ne!(res_to[0].worker_pid, res_to[1].worker_pid);
    println!("test pool_mock::timeout_kill_and_respawn ... ok");

    // 4. Crash recovery (exit 139) marks target crashed and finishes remaining targets.
    std::env::set_var("CALLSCOPE_MOCK_MODE", "crash_once");
    let mut cfg_cr = DecompPoolConfig::new(wb.clone());
    cfg_cr.workers = Some(1);
    let (res_cr, sum_cr) =
        DecompPool::decompile_batch(&pe, &pe_path, &graph, &rtti, &symbols, &[alpha, gamma], &cfg_cr, None)
            .expect("crash batch");
    assert_eq!(sum_cr.crashed, 1);
    assert_eq!(sum_cr.succeeded, 1);
    assert!(matches!(res_cr[0].status, DecompStatus::Crashed));
    assert!(matches!(res_cr[1].status, DecompStatus::Ok));
    println!("test pool_mock::crash_recovery ... ok");

    // 5. Exact-ICF canonical deduplication dispatches only one representative.
    std::env::set_var("CALLSCOPE_MOCK_MODE", "normal");
    let fake_gid = 99_999usize;
    for gf in &mut graph.functions {
        if gf.primary_rva == alpha || gf.primary_rva == gamma {
            gf.icf_group_id = Some(fake_gid);
        }
    }
    let canon = alpha.min(gamma);
    let twin = alpha.max(gamma);
    let (res_icf, sum_icf) =
        DecompPool::decompile_batch(&pe, &pe_path, &graph, &rtti, &symbols, &[twin, canon], &cfg, None)
            .expect("icf batch");
    assert_eq!(sum_icf.succeeded, 1);
    assert_eq!(sum_icf.deduped_icf, 1);
    assert_eq!(res_icf[0].primary_rva, twin);
    assert_eq!(res_icf[0].status, DecompStatus::DedupedIcf { canonical_rva: canon });
    assert_eq!(res_icf[0].deduped_from_rva, Some(canon));
    assert_eq!(res_icf[1].primary_rva, canon);
    assert_eq!(res_icf[1].status, DecompStatus::Ok);
    println!("test pool_mock::exact_icf_dedup ... ok");

    let _ = std::fs::remove_dir_all(&tmp);
    println!("test result: ok. 5 passed; 0 failed; 0 ignored");
}
