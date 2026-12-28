//! Fixture-free subprocess E2E tests for `callscope progress` and `callscope view`.
//!
//! Runs natively on both Windows and Linux without any precompiled PE fixture DLLs.

use std::fs;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use export::check_clean_room_leaks;
use serde_json::Value;

static SEQ: AtomicU64 = AtomicU64::new(0);

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_callscope")
}

fn temp_dir(tag: &str) -> PathBuf {
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "callscope_live_e2e_{}_{}_{}",
        std::process::id(),
        id,
        tag
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn run_cli<I, S>(args: I) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    Command::new(bin())
        .args(args)
        .output()
        .expect("spawn callscope")
}

fn assert_ok(out: &Output, label: &str) -> String {
    assert!(
        out.status.success(),
        "{label} failed (status={:?})\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn assert_json_ok(out: &Output, label: &str) -> Value {
    let text = assert_ok(out, label);
    serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("{label} returned invalid JSON: {e}\n{text}"))
}

// The MSVC linker can discard the static C printer registration even when
// the worker starts and prints a version. Exercise it on the CLI's own PE.
#[cfg(windows)]
#[test]
fn windows_native_worker_emits_c_and_assembly() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/worker-build");
    let Some(worker) = [dir.join("Release/callscope-decomp.exe"), dir.join("callscope-decomp.exe")]
        .into_iter()
        .find(|p| p.is_file())
    else {
        assert_ne!(std::env::var("CALLSCOPE_REQUIRE_NATIVE_DECOMP").as_deref(), Ok("1"));
        eprintln!("native worker not built, skipping Windows worker test");
        return;
    };
    let out = temp_dir("native_output");
    let log = out.join("progress.jsonl");
    let sleigh = dir.join("sleigh");
    let result = assert_json_ok(
        &run_cli([
            "dump", bin(), "--all", "--limit", "3", "--mode", "both", "--workers", "1",
            "--worker", worker.to_str().unwrap(), "--sleigh-dir", sleigh.to_str().unwrap(),
            "--progress-log", log.to_str().unwrap(), "--json",
        ]),
        "Windows native C printer",
    );
    let rows = result["functions"].as_array().unwrap();
    let produced = rows.iter().filter(|r| {
        r["decomp"]["c_code"].as_str().is_some_and(|c| !c.trim().is_empty())
    }).count();
    assert!(produced > 0);
    let counts = assert_json_ok(
        &run_cli(["progress", "summary", log.to_str().unwrap(), "--json"]),
        "combined progress",
    );
    assert_eq!(counts["total_events"], rows.len());
    assert_eq!(counts["with_c_output"], produced);
    assert_eq!(counts["with_disassembly"], rows.len());
    assert_eq!(counts["match_checked"], 0);
    let _ = fs::remove_dir_all(out);
}

fn http_raw(addr: SocketAddr, req: &[u8]) -> String {
    let mut s = TcpStream::connect(addr).expect("connect to live server");
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(req).expect("write request");
    s.flush().unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).expect("read response");
    String::from_utf8_lossy(&buf).into_owned()
}

fn http_get(addr: SocketAddr, path: &str) -> (String, String) {
    let raw = http_raw(
        addr,
        format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").as_bytes(),
    );
    let (hdr, body) = raw
        .split_once("\r\n\r\n")
        .unwrap_or_else(|| panic!("malformed HTTP response for {path}: {raw:?}"));
    (hdr.to_string(), body.to_string())
}

fn read_sse_update(stream: &mut TcpStream, carry: &mut String) -> String {
    let mut buf = [0u8; 1024];
    loop {
        if let Some(pos) = carry.find("event: update") {
            if let Some(end) = carry[pos..].find("\n\n") {
                let frame = carry[pos..pos + end + 2].to_string();
                *carry = carry[pos + end + 2..].to_string();
                return frame;
            }
        }
        let n = stream.read(&mut buf).expect("read SSE stream");
        assert!(n > 0, "SSE closed before event: update ({carry:?})");
        carry.push_str(&String::from_utf8_lossy(&buf[..n]));
    }
}

struct ChildGuard {
    child: Child,
    drain: Option<thread::JoinHandle<()>>,
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(h) = self.drain.take() {
            let _ = h.join();
        }
    }
}

#[test]
fn progress_cli_hex_bom_import_and_summary_e2e() {
    let dir = temp_dir("progress_cli");
    let prog = dir.join("progress.jsonl");
    let prog_s = prog.to_str().unwrap();

    // 1. Missing file must fail `progress summary` with non-zero exit.
    let missing_out = run_cli(["progress", "summary", prog_s]);
    assert!(
        !missing_out.status.success(),
        "progress summary on missing file must fail"
    );

    // 2. `progress log` accepts bare hex (`1180`, `1a`) and `0x`-prefixed hex (`0x1180`).
    let bare = assert_json_ok(
        &run_cli([
            "progress",
            "log",
            prog_s,
            "1180",
            "byte_exact",
            "--size",
            "64",
            "--agent",
            "e2e",
            "--json",
        ]),
        "progress log bare hex",
    );
    assert_eq!(bare["rva"].as_u64(), Some(0x1180));
    assert_eq!(bare["rva_hex"].as_str(), Some("0x1180"));
    assert_eq!(bare["byte_match"].as_bool(), Some(true));

    let prefixed = assert_json_ok(
        &run_cli([
            "progress",
            "log",
            prog_s,
            "0x1180",
            "byte_exact",
            "--size",
            "64",
            "--json",
        ]),
        "progress log 0x hex",
    );
    assert_eq!(prefixed["rva"].as_u64(), Some(0x1180));

    let hex_letters = assert_json_ok(
        &run_cli([
            "progress",
            "log",
            prog_s,
            "1a",
            "near_miss",
            "--size",
            "32",
            "--cause",
            "reg_alloc",
            "--json",
        ]),
        "progress log bare hex letters",
    );
    assert_eq!(hex_letters["rva"].as_u64(), Some(0x1a));
    assert_eq!(hex_letters["byte_match"].as_bool(), Some(false));

    let failed = assert_json_ok(
        &run_cli([
            "progress",
            "log",
            prog_s,
            "0x2000",
            "failed",
            "--size",
            "16",
            "--cause",
            "timeout",
            "--json",
        ]),
        "progress log failed",
    );
    assert!(failed["byte_match"].is_null());

    let build_err = assert_json_ok(
        &run_cli([
            "progress",
            "log",
            prog_s,
            "0x2100",
            "build_error",
            "--size",
            "24",
            "--cause",
            "build_error",
            "--json",
        ]),
        "progress log build_error",
    );
    assert_eq!(build_err["byte_match"].as_bool(), Some(false));

    // 3. `progress import-c2` handles UTF-8 BOM, bare hex `--image-base`, verdict-only `agrees`,
    //    `DIFF` + `agrees` -> `equiv_nonmatching`, and counts skipped unrecognized rows.
    let c2_path = dir.join("c2_bom.json");
    let mut c2_bytes = vec![0xEF, 0xBB, 0xBF];
    c2_bytes.extend_from_slice(
        br#"{"rows":[
            {"va":"0x140003000","size":40,"verdict":"agrees"},
            {"va":"0x140003100","size":80,"cpp":"DIFF","verdict":"agrees","why":"scheduling order"},
            {"va":"0x140003200","size":16,"status":"unrecognized_mystery_status"}
        ]}"#,
    );
    fs::write(&c2_path, &c2_bytes).unwrap();

    let imp = assert_json_ok(
        &run_cli([
            "progress",
            "import-c2",
            c2_path.to_str().unwrap(),
            "--out",
            prog_s,
            "--image-base",
            "140000000",
            "--compiler",
            "19.29",
            "--json",
        ]),
        "progress import-c2 BOM",
    );
    assert_eq!(imp["imported"].as_u64(), Some(2));
    assert_eq!(imp["skipped"].as_u64(), Some(1));

    // 4. Append 1 malformed line and verify `progress summary` reports skipped_lines + 3 separate rates.
    {
        let mut f = fs::OpenOptions::new().append(true).open(&prog).unwrap();
        writeln!(f, "{{not valid json").unwrap();
    }

    let sum = assert_json_ok(
        &run_cli(["progress", "summary", prog_s, "--json"]),
        "progress summary --json",
    );
    assert_eq!(sum["tracked_functions"].as_u64(), Some(6));
    assert_eq!(sum["byte_exact"].as_u64(), Some(1));
    assert_eq!(sum["near_miss"].as_u64(), Some(1));
    assert_eq!(sum["equiv_nonmatching"].as_u64(), Some(1));
    assert_eq!(sum["build_error"].as_u64(), Some(1));
    assert_eq!(sum["decompiled"].as_u64(), Some(1));
    assert_eq!(sum["failed"].as_u64(), Some(1));
    // `failed` is excluded from `match_checked` and `not_byte_exact`; `build_error` is included.
    assert_eq!(sum["with_source"].as_u64(), Some(5));
    assert_eq!(sum["match_checked"].as_u64(), Some(4));
    assert_eq!(sum["not_byte_exact"].as_u64(), Some(3));
    assert_eq!(sum["skipped_lines"].as_u64(), Some(1));

    let drafted_pct = sum["drafted_pct"].as_f64().unwrap();
    let compared_pct = sum["compared_pct"].as_f64().unwrap();
    let exact_pct = sum["byte_exact_rate_pct"].as_f64().unwrap();
    assert!((drafted_pct - 83.33).abs() < 0.01, "drafted_pct={drafted_pct}");
    assert!(
        (compared_pct - 66.67).abs() < 0.01,
        "compared_pct={compared_pct}"
    );
    assert!((exact_pct - 25.0).abs() < 0.01, "exact_pct={exact_pct}");

    let sum_text = assert_ok(&run_cli(["progress", "summary", prog_s]), "progress summary text");
    assert!(sum_text.contains("Skipped Lines"), "{sum_text}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn snapshot_html_offline_badge_clean_room_and_parity_e2e() {
    let dir = temp_dir("snapshot_parity");
    let prog = dir.join("progress.jsonl");
    let c2 = dir.join("c2.json");
    let snap_combined = dir.join("snapshot_combined.html");
    let snap_prog_only = dir.join("snapshot_prog.html");
    let prog_s = prog.to_str().unwrap();
    let c2_s = c2.to_str().unwrap();

    assert_ok(
        &run_cli(["progress", "log", prog_s, "0x1000", "byte_exact", "--size", "64"]),
        "log 0x1000",
    );
    assert_ok(
        &run_cli([
            "progress",
            "log",
            prog_s,
            "0x1100",
            "near_miss",
            "--size",
            "48",
            "--cause",
            "TESObjectREFR",
        ]),
        "log 0x1100",
    );
    assert_ok(
        &run_cli(["progress", "log", prog_s, "0x1200", "decompiled", "--size", "32"]),
        "log 0x1200",
    );
    assert_ok(
        &run_cli([
            "progress",
            "log",
            prog_s,
            "0x1300",
            "failed",
            "--size",
            "16",
            "--cause",
            "timeout",
        ]),
        "log 0x1300",
    );

    fs::write(
        &c2,
        r#"{"1000":{"size":64,"status":"match"},"1400":{"size":80,"status":"does not build","why":"error C2065: missing"}}"#,
    )
    .unwrap();

    // Missing explicit input must fail `--snapshot-html`.
    let missing_snap = run_cli([
        "view",
        "--progress",
        dir.join("absent.jsonl").to_str().unwrap(),
        "--snapshot-html",
        snap_combined.to_str().unwrap(),
    ]);
    assert!(
        !missing_snap.status.success(),
        "--snapshot-html must fail when explicit --progress does not exist"
    );

    // 1. Combined progress + c2-json snapshot.
    assert_ok(
        &run_cli([
            "view",
            "--progress",
            prog_s,
            "--c2-json",
            c2_s,
            "--snapshot-html",
            snap_combined.to_str().unwrap(),
        ]),
        "view --snapshot-html combined",
    );
    let html = fs::read_to_string(&snap_combined).expect("read combined snapshot");
    assert!(html.contains("OFFLINE SNAPSHOT"));
    assert!(!html.contains("[LOCAL-ONLY"));
    assert!(!html.contains("http://"));
    assert!(!html.contains("https://"));

    let (_, after_tag) = html
        .split_once("id=\"callscope-snapshot\" type=\"application/json\">")
        .expect("embedded snapshot JSON");
    let snap_json = after_tag.split_once("</script>").expect("closing tag").0;
    let snap: Value = serde_json::from_str(snap_json).expect("parse snapshot JSON");

    assert_eq!(snap["overview"]["total_functions"].as_u64(), Some(5));
    assert_eq!(snap["overview"]["status_counts"]["byte_exact"].as_u64(), Some(1));
    assert_eq!(snap["overview"]["status_counts"]["near_miss"].as_u64(), Some(1));
    assert_eq!(snap["overview"]["status_counts"]["decompiled"].as_u64(), Some(1));
    assert_eq!(snap["overview"]["status_counts"]["failed"].as_u64(), Some(1));
    assert_eq!(snap["overview"]["status_counts"]["build_error"].as_u64(), Some(1));
    assert_eq!(snap["overview"]["map_configured"].as_bool(), Some(false));
    assert_eq!(snap["overview"]["map_loaded"].as_bool(), Some(false));
    assert_eq!(snap["omitted_unstarted"].as_u64(), Some(0));

    let safe_md = snap["safe_summary_md"]
        .as_str()
        .expect("embedded safe_summary_md");
    assert!(!safe_md.is_empty());
    assert!(safe_md.contains("none (no map loaded)"), "{safe_md}");
    assert_eq!(
        check_clean_room_leaks(safe_md),
        Vec::<String>::new(),
        "snapshot safe_summary_md leaked: {safe_md}"
    );
    assert!(
        !safe_md.contains("TESObjectREFR"),
        "hostile cause must never appear in safe_summary_md: {safe_md}"
    );

    // 2. Progress-only snapshot must match `progress summary --json` counts exactly.
    let summary = assert_json_ok(
        &run_cli(["progress", "summary", prog_s, "--json"]),
        "progress summary for parity",
    );
    assert_ok(
        &run_cli([
            "view",
            "--progress",
            prog_s,
            "--snapshot-html",
            snap_prog_only.to_str().unwrap(),
        ]),
        "view --snapshot-html progress-only",
    );
    let html_p = fs::read_to_string(&snap_prog_only).unwrap();
    let (_, after_p) = html_p
        .split_once("id=\"callscope-snapshot\" type=\"application/json\">")
        .unwrap();
    let snap_p: Value = serde_json::from_str(after_p.split_once("</script>").unwrap().0).unwrap();
    assert_eq!(
        snap_p["overview"]["total_functions"],
        summary["tracked_functions"]
    );
    assert_eq!(snap_p["overview"]["with_source"], summary["with_source"]);
    assert_eq!(
        snap_p["overview"]["status_counts"]["byte_exact"],
        summary["byte_exact"]
    );
    assert_eq!(
        snap_p["overview"]["status_counts"]["near_miss"],
        summary["near_miss"]
    );
    assert_eq!(
        snap_p["overview"]["status_counts"]["decompiled"],
        summary["decompiled"]
    );
    assert_eq!(
        snap_p["overview"]["status_counts"]["failed"],
        summary["failed"]
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn live_server_http_security_sse_and_safe_summary_e2e() {
    let dir = temp_dir("live_server");
    let prog = dir.join("progress.jsonl");
    let c2 = dir.join("c2.json");
    let prog_s = prog.to_str().unwrap();
    let c2_s = c2.to_str().unwrap();

    fs::write(&c2, r#"{"1000":{"size":64,"status":"no match"}}"#).unwrap();
    assert_ok(
        &run_cli(["progress", "log", prog_s, "0x2000", "decompiled", "--size", "48"]),
        "seed progress log",
    );

    // 1. Public bind without `--allow-lan` must be refused.
    let bad_bind = run_cli([
        "view",
        "--progress",
        prog_s,
        "--bind",
        "0.0.0.0",
        "--port",
        "0",
    ]);
    assert!(!bad_bind.status.success());
    let bad_err = String::from_utf8_lossy(&bad_bind.stderr);
    assert!(bad_err.contains("--allow-lan"), "{bad_err}");

    // 2. Start live server on ephemeral port 0.
    let mut child = Command::new(bin())
        .args([
            "view",
            "--progress",
            prog_s,
            "--c2-json",
            c2_s,
            "--port",
            "0",
            "--poll-ms",
            "40",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn callscope view");

    let stdout = child.stdout.take().expect("piped stdout");
    let mut reader = BufReader::new(stdout);
    let mut first_line = String::new();
    reader
        .read_line(&mut first_line)
        .expect("read server listening banner");
    let drain = thread::spawn(move || {
        let mut sink = String::new();
        while matches!(reader.read_line(&mut sink), Ok(n) if n > 0) {
            sink.clear();
        }
    });
    let guard = ChildGuard {
        child,
        drain: Some(drain),
    };

    let addr: SocketAddr = first_line
        .split("http://")
        .nth(1)
        .expect("URL in listening banner")
        .trim()
        .parse()
        .unwrap_or_else(|e| panic!("parse bound address from {first_line:?}: {e}"));

    // 3. Verify GET /, /api/overview, /api/functions, /api/safe-summary, and security headers.
    let (html_hdr, html) = http_get(addr, "/");
    assert!(html_hdr.starts_with("HTTP/1.1 200 OK"), "{html_hdr}");
    assert!(html_hdr.contains("Content-Security-Policy:"), "{html_hdr}");
    assert!(html_hdr.contains("X-Frame-Options: DENY"), "{html_hdr}");
    assert!(html_hdr.contains("Referrer-Policy: no-referrer"), "{html_hdr}");
    assert!(
        html_hdr.contains("X-Content-Type-Options: nosniff"),
        "{html_hdr}"
    );
    assert!(html.contains("LOCAL-ONLY"));

    let (ov_hdr, ov_body) = http_get(addr, "/api/overview");
    assert!(ov_hdr.starts_with("HTTP/1.1 200 OK"));
    let ov: Value = serde_json::from_str(&ov_body).unwrap();
    assert_eq!(ov["total_functions"].as_u64(), Some(2));
    assert_eq!(ov["status_counts"]["near_miss"].as_u64(), Some(1));
    assert_eq!(ov["status_counts"]["decompiled"].as_u64(), Some(1));
    assert_eq!(ov["map_configured"].as_bool(), Some(false));
    assert_eq!(ov["map_loaded"].as_bool(), Some(false));

    let (_, fn_body) = http_get(addr, "/api/functions");
    let fn_j: Value = serde_json::from_str(&fn_body).unwrap();
    assert_eq!(fn_j["total"].as_u64(), Some(2));

    let (ss_hdr, ss_body) = http_get(addr, "/api/safe-summary");
    assert!(ss_hdr.starts_with("HTTP/1.1 200 OK"));
    let ss: Value = serde_json::from_str(&ss_body).unwrap();
    let ss_md = ss["markdown"].as_str().unwrap();
    assert!(ss_md.contains("none (no map loaded)"), "{ss_md}");
    assert_eq!(check_clean_room_leaks(ss_md), Vec::<String>::new());

    // 4. Verify DNS-rebinding (`Host`) and cross-origin (`Origin`) rejections.
    let bad_host = http_raw(
        addr,
        b"GET /api/overview HTTP/1.1\r\nHost: evil.example:7842\r\nConnection: close\r\n\r\n",
    );
    assert!(
        bad_host.starts_with("HTTP/1.1 403"),
        "expected 403 for evil Host, got: {bad_host:?}"
    );
    let bad_origin = http_raw(
        addr,
        b"GET /api/overview HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://evil.example\r\nConnection: close\r\n\r\n",
    );
    assert!(
        bad_origin.starts_with("HTTP/1.1 403"),
        "expected 403 for evil Origin, got: {bad_origin:?}"
    );

    // 5. Verify HEAD returns empty body and HEAD /api/events does not hang.
    let head_ov = http_raw(
        addr,
        b"HEAD /api/overview HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    );
    let (head_hdr, head_body) = head_ov.split_once("\r\n\r\n").unwrap();
    assert!(head_hdr.starts_with("HTTP/1.1 200 OK"), "{head_hdr}");
    assert!(head_body.is_empty(), "HEAD body must be empty");

    let t0 = Instant::now();
    let head_sse = http_raw(
        addr,
        b"HEAD /api/events HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    );
    assert!(t0.elapsed() < Duration::from_secs(2));
    let (head_sse_hdr, head_sse_body) = head_sse.split_once("\r\n\r\n").unwrap();
    assert!(head_sse_hdr.starts_with("HTTP/1.1 200 OK"), "{head_sse_hdr}");
    assert!(head_sse_body.is_empty());

    // 6. Open SSE stream, mutate both progress log and c2 JSON, and verify live delivery.
    let mut sse = TcpStream::connect(addr).expect("connect SSE");
    sse.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    write!(
        sse,
        "GET /api/events HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: text/event-stream\r\n\r\n"
    )
    .unwrap();
    sse.flush().unwrap();
    let mut carry = String::new();
    let init_frame = read_sse_update(&mut sse, &mut carry);
    assert!(init_frame.contains("event: update"));

    assert_ok(
        &run_cli([
            "progress",
            "log",
            prog_s,
            "0x4000",
            "byte_exact",
            "--size",
            "128",
        ]),
        "append live progress log event",
    );
    fs::write(&c2, r#"{"1000":{"size":64,"status":"match"}}"#).unwrap();

    let upd_frame = read_sse_update(&mut sse, &mut carry);
    assert!(upd_frame.contains("event: update"), "{upd_frame}");
    drop(sse);

    let mut converged = false;
    for _ in 0..40 {
        let (_, ov2_body) = http_get(addr, "/api/overview");
        let ov2: Value = serde_json::from_str(&ov2_body).unwrap();
        if ov2["status_counts"]["byte_exact"].as_u64() == Some(2)
            && ov2["total_functions"].as_u64() == Some(3)
        {
            converged = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(converged, "live server did not reflect both updates");

    let (_, exact_body) = http_get(addr, "/api/functions?filter=byte_exact_any");
    let exact_j: Value = serde_json::from_str(&exact_body).unwrap();
    assert_eq!(exact_j["total"].as_u64(), Some(2));

    drop(guard);
    let _ = fs::remove_dir_all(&dir);
}

/// Build a minimal valid Win64 PE32+ image (DOS + NT + PE32+ Optional + 1 `.text` section)
/// with `ImageBase = 0x140000000`, `SizeOfImage = 0x2000`, and `.text` at RVA `0x1000..0x1200`.
fn build_minimal_synthetic_pe64() -> Vec<u8> {
    let e_lfanew = 0x80usize;
    let opt_size = 240usize; // 112 + 16 * 8
    let headers_size = 0x200usize;
    let text_raw_size = 0x200usize;
    let mut buf = vec![0u8; headers_size + text_raw_size];

    // DOS header ("MZ" + e_lfanew)
    buf[0..2].copy_from_slice(&0x5A4Du16.to_le_bytes());
    buf[0x3C..0x40].copy_from_slice(&(e_lfanew as u32).to_le_bytes());

    // PE signature ("PE\0\0")
    buf[e_lfanew..e_lfanew + 4].copy_from_slice(&0x0000_4550u32.to_le_bytes());

    // COFF header (20 bytes)
    let coff = e_lfanew + 4;
    buf[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
    buf[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes()); // NumberOfSections
    buf[coff + 4..coff + 8].copy_from_slice(&0x6500_0001u32.to_le_bytes()); // TimeDateStamp
    buf[coff + 16..coff + 18].copy_from_slice(&(opt_size as u16).to_le_bytes());
    buf[coff + 18..coff + 20].copy_from_slice(&0x2022u16.to_le_bytes()); // Characteristics

    // PE32+ Optional header (240 bytes)
    let opt = e_lfanew + 24;
    buf[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes()); // PE32+ magic
    buf[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // AddressOfEntryPoint
    buf[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes()); // ImageBase
    buf[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
    buf[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes()); // FileAlignment
    buf[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes()); // SizeOfImage
    buf[opt + 60..opt + 64].copy_from_slice(&(headers_size as u32).to_le_bytes()); // SizeOfHeaders
    buf[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes()); // Subsystem: CUI
    buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes

    // Single `.text` section header (40 bytes at opt + 240)
    let sec = opt + opt_size;
    buf[sec..sec + 5].copy_from_slice(b".text");
    buf[sec + 8..sec + 12].copy_from_slice(&(text_raw_size as u32).to_le_bytes()); // VirtualSize
    buf[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // VirtualAddress
    buf[sec + 16..sec + 20].copy_from_slice(&(text_raw_size as u32).to_le_bytes()); // SizeOfRawData
    buf[sec + 20..sec + 24].copy_from_slice(&(headers_size as u32).to_le_bytes()); // PointerToRawData
    // IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ
    buf[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());

    // Fill `.text` with int3 padding and tiny `ret` stubs at 0x20-byte offsets.
    buf[headers_size..].fill(0xCC);
    for off in (0..0x100).step_by(0x20) {
        buf[headers_size + off] = 0xC3;
    }
    buf
}

#[test]
fn map_import_symbols_synthetic_pe_and_rollback_e2e() {
    let dir = temp_dir("map_import_synthetic_pe");
    let pe_path = dir.join("synthetic.dll");
    let pe_s = pe_path.to_str().unwrap();
    fs::write(&pe_path, build_minimal_synthetic_pe64()).expect("write synthetic PE32+");

    let map_path = dir.join("synthetic.map.sqlite3");
    let map_s = map_path.to_str().unwrap();
    let dry_only_map = dir.join("dry_only.map.sqlite3");
    let dry_only_s = dry_only_map.to_str().unwrap();
    let snap_path = dir.join("snapshot.html");
    let snap_s = snap_path.to_str().unwrap();

    // 1. Pre-set a `confirmed` name at 0x1000.
    assert_json_ok(
        &run_cli([
            "map",
            "set-name",
            pe_s,
            "0x1000",
            "PreConfirmed::Init",
            "--map",
            map_s,
            "--confidence",
            "confirmed",
            "--agent",
            "reviewer",
            "--batch",
            "seed-0",
            "--evidence",
            "manual",
            "--json",
        ]),
        "pre-set confirmed entry on synthetic PE",
    );

    // 2. Write a UTF-8 BOM JSON symbol file mixing VAs, RVAs, real names, placeholders, and OOR.
    let sym_json = dir.join("symbols_bom.json");
    let sym_json_s = sym_json.to_str().unwrap();
    let mut bom_json = vec![0xEF, 0xBB, 0xBF];
    bom_json.extend_from_slice(
        br#"{
  "0x140001000": "AttemptedOverwrite",
  "0x1020": "Player::Tick",
  "0x140001040": "Actor::Damage",
  "0x1060": "sub_menu",
  "0x1080": "FUN_140001080",
  "0x10a0": "sub_10a0",
  "0x10c0": "nullsub_42",
  "0x9000": "OutOfRange::Func"
}"#,
    );
    fs::write(&sym_json, &bom_json).expect("write UTF-8 BOM JSON symbols");

    // Dry-run against non-existent map path leaves disk untouched.
    let dry_new = assert_json_ok(
        &run_cli([
            "map",
            "import-symbols",
            pe_s,
            sym_json_s,
            "--map",
            dry_only_s,
            "--dry-run",
            "--json",
        ]),
        "dry-run new map",
    );
    assert_eq!(dry_new["dry_run"].as_bool(), Some(true));
    assert_eq!(dry_new["inserted"].as_u64(), Some(4));
    assert!(!dry_only_map.exists(), "--dry-run must not create map file");

    // An existing placeholder must stay empty, including schema and journal setup.
    fs::write(&dry_only_map, []).unwrap();
    let dry_empty = assert_json_ok(
        &run_cli([
            "map",
            "import-symbols",
            pe_s,
            sym_json_s,
            "--map",
            dry_only_s,
            "--dry-run",
            "--json",
        ]),
        "dry-run empty map",
    );
    assert_eq!(dry_empty["inserted"], dry_new["inserted"]);
    assert_eq!(fs::metadata(&dry_only_map).unwrap().len(), 0);

    // Dry-run against existing map reports exact counts and does not modify the DB.
    let dry_j = assert_json_ok(
        &run_cli([
            "map",
            "import-symbols",
            pe_s,
            sym_json_s,
            "--map",
            map_s,
            "--confidence",
            "carried_over",
            "--batch",
            "bulk-win",
            "--dry-run",
            "--json",
        ]),
        "import-symbols --dry-run",
    );
    assert_eq!(dry_j["dry_run"].as_bool(), Some(true));
    assert_eq!(dry_j["total_input"].as_u64(), Some(8));
    assert_eq!(dry_j["inserted"].as_u64(), Some(3));
    assert_eq!(dry_j["skipped_placeholders"].as_u64(), Some(3));
    assert_eq!(dry_j["skipped_higher_confidence"].as_u64(), Some(1));
    assert_eq!(dry_j["skipped_out_of_range"].as_u64(), Some(1));

    let list_dry = assert_json_ok(
        &run_cli(["map", "list", "--map", map_s, "--pe", pe_s, "--json"]),
        "map list after dry-run",
    );
    assert_eq!(list_dry.as_array().map(Vec::len), Some(1));

    // 3. Execute real import + CSV import.
    let imp_j = assert_json_ok(
        &run_cli([
            "map",
            "import-symbols",
            pe_s,
            sym_json_s,
            "--map",
            map_s,
            "--confidence",
            "carried_over",
            "--batch",
            "bulk-win",
            "--json",
        ]),
        "import-symbols JSON",
    );
    assert_eq!(imp_j["dry_run"].as_bool(), Some(false));
    assert_eq!(imp_j["inserted"].as_u64(), Some(3));
    assert_eq!(imp_j["skipped_placeholders"].as_u64(), Some(3));
    assert_eq!(imp_j["skipped_higher_confidence"].as_u64(), Some(1));
    assert_eq!(imp_j["skipped_out_of_range"].as_u64(), Some(1));

    let csv_path = dir.join("extra.csv");
    let csv_s = csv_path.to_str().unwrap();
    fs::write(
        &csv_path,
        "rva,name\n0x10e0,CsvImported::Hook\n0x1020,Player::Tick\n",
    )
    .expect("write CSV symbols");
    let csv_out = assert_ok(
        &run_cli([
            "map",
            "import-symbols",
            pe_s,
            csv_s,
            "--map",
            map_s,
            "--confidence",
            "carried_over",
            "--batch",
            "bulk-win",
        ]),
        "import-symbols CSV text output",
    );
    assert!(
        csv_out.contains("Rollback with: callscope map rollback --map"),
        "missing rollback hint:\n{csv_out}"
    );

    // 4. Verify `map list` and `view --pe ... --map ... --snapshot-html ...`.
    let list_j = assert_json_ok(
        &run_cli(["map", "list", "--map", map_s, "--pe", pe_s, "--json"]),
        "map list",
    );
    let names: Vec<&str> = list_j
        .as_array()
        .expect("list array")
        .iter()
        .filter_map(|e| e["name"].as_str())
        .collect();
    assert_eq!(names.len(), 5, "names={names:?}");
    for expected in [
        "PreConfirmed::Init",
        "Player::Tick",
        "Actor::Damage",
        "sub_menu",
        "CsvImported::Hook",
    ] {
        assert!(names.contains(&expected), "missing `{expected}` in {names:?}");
    }

    assert_ok(
        &run_cli([
            "view",
            "--pe",
            pe_s,
            "--map",
            map_s,
            "--snapshot-html",
            snap_s,
        ]),
        "view --pe synthetic.dll --map --snapshot-html",
    );
    let html = fs::read_to_string(&snap_path).expect("read snapshot html");
    assert!(html.contains("OFFLINE SNAPSHOT"));
    for expected in [
        "PreConfirmed::Init",
        "Player::Tick",
        "Actor::Damage",
        "sub_menu",
        "CsvImported::Hook",
    ] {
        assert!(html.contains(expected), "snapshot missing `{expected}`");
    }
    for forbidden in ["FUN_140001080", "sub_10a0", "nullsub_42", "OutOfRange::Func"] {
        assert!(!html.contains(forbidden), "snapshot leaked `{forbidden}`");
    }
    let (_, after_tag) = html
        .split_once("id=\"callscope-snapshot\" type=\"application/json\">")
        .expect("snapshot JSON script");
    let snap: Value =
        serde_json::from_str(after_tag.split_once("</script>").unwrap().0).expect("snapshot JSON");
    assert_eq!(snap["overview"]["map_loaded"].as_bool(), Some(true));
    assert_eq!(snap["overview"]["map_counts"]["confirmed"].as_u64(), Some(1));
    assert_eq!(
        snap["overview"]["map_counts"]["carried_over"].as_u64(),
        Some(4)
    );
    let safe_md = snap["safe_summary_md"]
        .as_str()
        .expect("safe_summary_md string");
    assert_eq!(check_clean_room_leaks(safe_md), Vec::<String>::new());

    // Verify Tier B -> Tier C clean-room export carries default evidence (`symbol-import`),
    // never embedding the local symbol file path.
    let clean_jsonl = assert_ok(
        &run_cli(["map", "export-jsonl", "--map", map_s, "--clean-room"]),
        "map export-jsonl --clean-room",
    );
    assert!(clean_jsonl.contains("Player::Tick"), "{clean_jsonl}");
    assert!(clean_jsonl.contains("symbol-import"), "{clean_jsonl}");
    assert!(
        !clean_jsonl.contains("symbols_bom.json"),
        "Tier B/C export must never embed local symbol file path: {clean_jsonl}"
    );
    assert_eq!(check_clean_room_leaks(&clean_jsonl), Vec::<String>::new());

    // 5. Roll back `bulk-win` and verify only `PreConfirmed::Init` remains.
    let rb_j = assert_json_ok(
        &run_cli([
            "map",
            "rollback",
            "--map",
            map_s,
            "--batch",
            "bulk-win",
            "--json",
        ]),
        "map rollback bulk-win",
    );
    assert_eq!(rb_j["claims_reverted"].as_u64(), Some(4));
    assert_eq!(rb_j["anchors_reverted"].as_u64(), Some(4));

    let list_after = assert_json_ok(
        &run_cli(["map", "list", "--map", map_s, "--pe", pe_s, "--json"]),
        "map list after rollback",
    );
    let remaining: Vec<&str> = list_after
        .as_array()
        .expect("list array")
        .iter()
        .filter_map(|e| e["name"].as_str())
        .collect();
    assert_eq!(remaining, vec!["PreConfirmed::Init"]);

    let _ = fs::remove_dir_all(&dir);
}
