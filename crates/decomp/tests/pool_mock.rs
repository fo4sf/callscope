//! Pure-Rust self-exec mock worker test suite for `DecompPool` (Linux + Windows, zero Python/shell).

use std::collections::HashSet;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use decomp::{
    DecompPool, DecompPoolConfig, DecompStatus, DecompiledFunction, WorkerBinary, PROTOCOL_VERSION,
};
use graph::CallGraph;
use pe64::{
    Pe64, DOS_MAGIC, IMAGE_DIRECTORY_ENTRY_EXCEPTION, IMAGE_FILE_MACHINE_AMD64,
    IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ,
    IMAGE_SCN_MEM_WRITE,
    PE32PLUS_MAGIC, PE_SIGNATURE,
};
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
            "register_symbols" => {
                if mode == "normal" {
                    let funcs = req["funcs"].as_array().unwrap();
                    assert_eq!(funcs.len(), 6);
                    assert!(funcs.iter().any(|f| f["name"] == "extra_code"));
                    assert_eq!(req["data"], json!([
                        {"va": 0x1_8000_2010u64, "name": "Lookup::scale", "size": 8, "readonly": true},
                        {"va": 0x1_8000_4000u64, "name": "g_left", "size": 4, "readonly": false},
                        {"va": 0x1_8000_4004u64, "name": "g_right", "size": 8, "readonly": false},
                        {"va": 0x1_8000_41feu64, "name": "g_end", "size": 2, "readonly": false}
                    ]));
                }
                json!({
                    "id": id,
                    "ok": true,
                    "pid": pid,
                    "rss_bytes": rss_bytes,
                })
            }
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
                if mode == "sleep_400ms" {
                    thread::sleep(Duration::from_millis(400));
                }
                if mode == "crash_once" && name == "entry_alpha" {
                    std::process::exit(139);
                }
                let mut result = json!({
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
                });
                // Simulate disjoint coverage, malformed coverage, and a legacy worker reply.
                if name == "entry_alpha" {
                    result["c_ranges"] = json!([
                        {"start_rva": 0x1000, "end_rva": 0x100e},
                        {"start_rva": 0x1020, "end_rva": 0x102e}
                    ]);
                } else if name == "dispatch_all" {
                    result["c_ranges"] = json!([{"start_rva": 0x1010, "end_rva": 0x1000}]);
                }
                result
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

fn write_u16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn write_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn write_u64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

/// Write a valid minimal Win64 PE32+ DLL with 5 `.pdata`-registered functions so `pool_mock`
/// runs identically on Linux and Windows CI without needing `fixtures/build/`.
fn write_minimal_mock_pe(path: &std::path::Path) -> [u32; 5] {
    const IMAGE_BASE: u64 = 0x0001_8000_0000;
    const TEXT_RVA: u32 = 0x1000;
    const RDATA_RVA: u32 = 0x2000;
    const PDATA_RVA: u32 = 0x3000;
    const TEXT_PTR: usize = 0x400;
    const RDATA_PTR: usize = 0x600;
    const PDATA_PTR: usize = 0x800;

    // Distinct body per slot so CallGraph does not fold them into one ICF cluster:
    // sub rsp, 0x28; mov eax, <i+1>; add rsp, 0x28; ret (14 bytes) spaced at 0x10-byte slots.
    let mut rvas = [0u32; 5];
    let mut img = vec![0u8; 0xC00];

    // Minimal UNWIND_INFO (version=1, flags=0, prolog=0, count=0, frame=0) at RDATA_RVA.
    img[RDATA_PTR..RDATA_PTR + 4].copy_from_slice(&[0x01, 0x00, 0x00, 0x00]);

    for (i, slot) in rvas.iter_mut().enumerate() {
        let fn_stub: [u8; 14] = [
            0x48,
            0x83,
            0xEC,
            0x28,
            0xB8,
            (i + 1) as u8,
            0x00,
            0x00,
            0x00,
            0x48,
            0x83,
            0xC4,
            0x28,
            0xC3,
        ];
        let off = i * 0x10;
        let begin = TEXT_RVA + off as u32;
        let end = begin + fn_stub.len() as u32;
        *slot = begin;
        img[TEXT_PTR + off..TEXT_PTR + off + fn_stub.len()].copy_from_slice(&fn_stub);
        let p = PDATA_PTR + i * 12;
        write_u32(&mut img, p, begin);
        write_u32(&mut img, p + 4, end);
        write_u32(&mut img, p + 8, RDATA_RVA);
    }

    write_u16(&mut img, 0, DOS_MAGIC);
    let pe_off = 0x80usize;
    write_u32(&mut img, 0x3C, pe_off as u32);
    write_u32(&mut img, pe_off, PE_SIGNATURE);

    let coff = pe_off + 4;
    write_u16(&mut img, coff, IMAGE_FILE_MACHINE_AMD64);
    write_u16(&mut img, coff + 2, 4); // .text, .rdata, .pdata, .data
    write_u16(&mut img, coff + 16, 240);
    write_u16(&mut img, coff + 18, 0x2022); // DLL | EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

    let opt = coff + 20;
    write_u16(&mut img, opt, PE32PLUS_MAGIC);
    write_u32(&mut img, opt + 16, TEXT_RVA);
    write_u64(&mut img, opt + 24, IMAGE_BASE);
    write_u32(&mut img, opt + 32, 0x1000);
    write_u32(&mut img, opt + 36, 0x200);
    write_u32(&mut img, opt + 56, 0x5000);
    write_u32(&mut img, opt + 60, 0x400);
    write_u32(&mut img, opt + 108, 16);

    let dd = opt + 112;
    write_u32(&mut img, dd + IMAGE_DIRECTORY_ENTRY_EXCEPTION * 8, PDATA_RVA);
    write_u32(
        &mut img,
        dd + IMAGE_DIRECTORY_ENTRY_EXCEPTION * 8 + 4,
        (rvas.len() * 12) as u32,
    );

    let sec = opt + 240;
    let sections: [(&[u8; 8], u32, u32, u32); 4] = [
        (
            b".text\0\0\0",
            TEXT_RVA,
            TEXT_PTR as u32,
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
        ),
        (
            b".rdata\0\0",
            RDATA_RVA,
            RDATA_PTR as u32,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        ),
        (
            b".pdata\0\0",
            PDATA_RVA,
            PDATA_PTR as u32,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        ),
        (
            b".data\0\0\0",
            0x4000,
            0xA00,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        ),
    ];
    for (i, (name, va, rp, chars)) in sections.iter().enumerate() {
        let s = sec + i * 40;
        img[s..s + 8].copy_from_slice(*name);
        write_u32(&mut img, s + 8, 0x200);
        write_u32(&mut img, s + 12, *va);
        write_u32(&mut img, s + 16, 0x200);
        write_u32(&mut img, s + 20, *rp);
        write_u32(&mut img, s + 36, *chars);
    }

    std::fs::write(path, &img).expect("write synthetic mock PE");
    rvas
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
    let pe_path = tmp.join("mock_target.dll");
    let [alpha, dispatch, gamma, clean, cold] = write_minimal_mock_pe(&pe_path);
    let pe = Pe64::open(&pe_path).expect("open synthetic mock PE");
    let mut graph = CallGraph::build(&pe);
    let rtti = RttiIndex::scan(&pe, &graph);
    let mut symbols = pe.symbol_table();
    symbols.insert(alpha, "entry_alpha");
    symbols.insert(dispatch, "dispatch_all");
    symbols.insert(gamma, "leaf_gamma");
    symbols.insert(clean, "hook_clean_frame");
    symbols.insert(cold, "hook_chained_cold");
    symbols.insert(0x1080, "extra_code");
    symbols.insert(0x2010, "Lookup::scale");
    symbols.insert(0x4000, "g_left");
    symbols.insert(0x4004, "g_right");
    symbols.insert(0x41fe, "g_end");
    symbols.insert(0x7000, "outside_image");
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
    let dump = serde_json::to_value(&res[0]).unwrap();
    assert_eq!(
        dump["c_ranges"],
        json!([
            {"start_rva": alpha, "end_rva": alpha + 14},
            {"start_rva": gamma, "end_rva": gamma + 14}
        ])
    );
    assert!(res[1].c_ranges.is_empty());
    assert!(res[2].c_ranges.is_empty());
    let legacy = serde_json::to_value(&res[2]).unwrap();
    assert!(legacy.get("c_ranges").is_none());
    assert_eq!(
        serde_json::from_value::<DecompiledFunction>(legacy).unwrap(),
        res[2]
    );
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
    assert!(res_icf[0].c_ranges.is_empty());
    assert_eq!(res_icf[1].c_ranges, res[0].c_ranges);
    assert_eq!(res_icf[1].primary_rva, canon);
    assert_eq!(res_icf[1].status, DecompStatus::Ok);
    println!("test pool_mock::exact_icf_dedup ... ok");

    // 6. Adaptive timeout scales with function size; small functions and fixed mode stay at base timeout.
    std::env::set_var("CALLSCOPE_MOCK_MODE", "sleep_400ms");
    for gf in &mut graph.functions {
        if gf.primary_rva == dispatch {
            gf.insn_count = 3_000;
        } else if gf.primary_rva == clean {
            gf.insn_count = 4;
        }
    }
    let mut cfg_scale = DecompPoolConfig::new(wb.clone());
    cfg_scale.workers = Some(1);
    cfg_scale.timeout_ms = 200;
    cfg_scale.max_timeout_ms = 2_000;
    let (res_sc, sum_sc) =
        DecompPool::decompile_batch(&pe, &pe_path, &graph, &rtti, &symbols, &[dispatch, clean], &cfg_scale, None)
            .expect("adaptive timeout batch");
    assert_eq!(sum_sc.succeeded, 1, "expected 3000-insn fn to succeed under adaptive timeout, got {res_sc:?}");
    assert_eq!(sum_sc.timed_out, 1, "expected 4-insn fn to time out at 200 ms, got {res_sc:?}");
    assert!(matches!(res_sc[0].status, DecompStatus::Ok));
    assert!(matches!(res_sc[1].status, DecompStatus::TimedOut));
    assert!(
        res_sc[1]
            .error
            .as_deref()
            .is_some_and(|e| e.contains("200 ms") && e.contains("4 insns")),
        "expected TimedOut error to report effective timeout and insn count, got {:?}",
        res_sc[1].error
    );

    let mut cfg_fixed = cfg_scale.clone();
    cfg_fixed.adaptive_timeout = false;
    let (res_fx, sum_fx) =
        DecompPool::decompile_batch(&pe, &pe_path, &graph, &rtti, &symbols, &[dispatch], &cfg_fixed, None)
            .expect("fixed timeout batch");
    assert_eq!(sum_fx.timed_out, 1, "expected 3000-insn fn to time out when adaptive_timeout=false, got {res_fx:?}");
    assert!(matches!(res_fx[0].status, DecompStatus::TimedOut));
    assert!(
        res_fx[0]
            .error
            .as_deref()
            .is_some_and(|e| e.contains("200 ms") && e.contains("3000 insns")),
        "expected fixed-mode TimedOut error to report 200 ms and 3000 insns, got {:?}",
        res_fx[0].error
    );
    println!("test pool_mock::adaptive_timeout_scales_with_size ... ok");

    // 7. on_function_done callback fires for success, failure/timeout, and ICF twin of a failed
    //    canonical function (which propagates TimedOut rather than DedupedIcf).
    std::env::set_var("CALLSCOPE_MOCK_MODE", "timeout_once");
    for gf in &mut graph.functions {
        if gf.primary_rva == dispatch {
            gf.insn_count = 4;
        }
    }
    let observed = Arc::new(Mutex::new(Vec::new()));
    let observed_cb = Arc::clone(&observed);
    let mut cfg_cb = DecompPoolConfig::new(wb.clone());
    cfg_cb.workers = Some(1);
    cfg_cb.timeout_ms = 200;
    cfg_cb.adaptive_timeout = false;
    cfg_cb.on_function_done = Some(Arc::new(move |df| {
        observed_cb.lock().unwrap().push((
            df.primary_rva,
            df.status.clone(),
            df.deduped_from_rva,
            df.error.clone(),
        ));
    }));
    let (res_cb, sum_cb) = DecompPool::decompile_batch(
        &pe,
        &pe_path,
        &graph,
        &rtti,
        &symbols,
        &[twin, canon, dispatch],
        &cfg_cb,
        None,
    )
    .expect("failed ICF twin callback batch");
    assert_eq!(sum_cb.succeeded, 1, "expected dispatch to succeed: {sum_cb:?}");
    assert_eq!(
        sum_cb.timed_out, 2,
        "expected both canonical and ICF twin to count as timed_out: {sum_cb:?}"
    );
    assert_eq!(
        sum_cb.deduped_icf, 0,
        "failed ICF twin must not increment deduped_icf: {sum_cb:?}"
    );
    assert_eq!(res_cb[0].primary_rva, twin);
    assert_eq!(res_cb[0].status, DecompStatus::TimedOut);
    assert!(res_cb[0].c_code.is_none());
    assert_eq!(res_cb[0].deduped_from_rva, Some(canon));
    assert!(
        res_cb[0]
            .error
            .as_deref()
            .is_some_and(|e| e.contains(&format!("0x{canon:x}")) && e.contains("timed out")),
        "expected failed ICF twin error to include canonical RVA and cause, got {:?}",
        res_cb[0].error
    );
    assert_eq!(res_cb[1].primary_rva, canon);
    assert_eq!(res_cb[1].status, DecompStatus::TimedOut);
    assert_eq!(res_cb[2].primary_rva, dispatch);
    assert_eq!(res_cb[2].status, DecompStatus::Ok);

    let events = observed.lock().unwrap();
    assert_eq!(events.len(), 3, "expected on_function_done for all 3 targets: {events:?}");
    assert!(
        events
            .iter()
            .any(|(rva, st, from, _)| *rva == canon && *st == DecompStatus::TimedOut && from.is_none()),
        "expected canonical TimedOut callback: {events:?}"
    );
    assert!(
        events.iter().any(|(rva, st, from, err)| *rva == twin
            && *st == DecompStatus::TimedOut
            && *from == Some(canon)
            && err.as_deref().is_some_and(|e| e.contains("timed out"))),
        "expected ICF twin TimedOut callback: {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|(rva, st, from, _)| *rva == dispatch && *st == DecompStatus::Ok && from.is_none()),
        "expected dispatch Ok callback: {events:?}"
    );
    println!("test pool_mock::on_function_done_and_failed_icf_twin ... ok");

    // 8. Duplicate RVA in target_rvas does not self-dedup as an ICF twin of itself.
    std::env::set_var("CALLSCOPE_MOCK_MODE", "normal");
    let (res_dup, sum_dup) =
        DecompPool::decompile_batch(&pe, &pe_path, &graph, &rtti, &symbols, &[clean, clean], &cfg, None)
            .expect("duplicate RVA batch");
    assert_eq!(sum_dup.succeeded, 2);
    assert_eq!(sum_dup.deduped_icf, 0);
    assert_eq!(res_dup.len(), 2);
    assert!(res_dup
        .iter()
        .all(|r| r.primary_rva == clean && r.status == DecompStatus::Ok && r.deduped_from_rva.is_none()));
    println!("test pool_mock::duplicate_rva_no_self_dedup ... ok");

    let _ = std::fs::remove_dir_all(&tmp);
    println!("test result: ok. 8 passed; 0 failed; 0 ignored");
}
