//! Test automatic discovery on an inert synthetic PE, without running the input.
use std::{fs, path::Path, process::Command, time::SystemTime};

use serde_json::Value;

const COUNT: u32 = 2_013;

fn image() -> Vec<u8> {
    // One executable section holds tiny functions, a .pdata table and a shared
    // leaf unwind record. All sizes tie, so the deterministic order is by RVA.
    let mut b = vec![0u8; 0x8200];
    b[..2].copy_from_slice(b"MZ");
    b[0x84..0x86].copy_from_slice(&pe64::IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
    b[0x86] = 1;
    b[0x94] = 240;
    b[0x98..0x9a].copy_from_slice(&pe64::PE32PLUS_MAGIC.to_le_bytes());
    b[0x188..0x18d].copy_from_slice(b".text");
    for (pos, value) in [
        (0x3c, 0x80), (0x80, pe64::PE_SIGNATURE), (0xd0, 0x9000), (0xd4, 0x200),
        (0x104, 16), (0x120, 0x2000), (0x124, 12 * COUNT), (0x190, 0x8000),
        (0x194, 0x1000), (0x198, 0x8000), (0x19c, 0x200),
        (0x1ac, pe64::IMAGE_SCN_MEM_EXECUTE | pe64::IMAGE_SCN_MEM_READ),
    ] {
        b[pos..pos + 4].copy_from_slice(&value.to_le_bytes());
    }
    b[0x7200] = 1;
    for i in 0..COUNT {
        let rva = 0x1000 + i * 2;
        b[0x200 + 2 * i as usize] = 0xc3;
        for (j, word) in [rva, rva + 1, 0x8000].into_iter().enumerate() {
            let pos = 0x1200 + 12 * i as usize + 4 * j;
            b[pos..pos + 4].copy_from_slice(&word.to_le_bytes());
        }
    }
    b
}

fn work(dir: &Path, args: &[&str], success: bool) -> Value {
    let out = Command::new(env!("CARGO_BIN_EXE_callscope"))
        .current_dir(dir).arg("work").args(args).args(["--queue", "work.db"])
        .output().unwrap();
    let v: Value = serde_json::from_slice(&out.stdout).expect("JSON work response");
    assert_eq!(out.status.success(), success, "{args:?}: {v}");
    assert_eq!(v["ok"], success);
    v
}

fn fixture(label: &str) -> std::path::PathBuf {
    let nonce = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("callscope_discover_{label}_{}_{nonce}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("sample.dll"), image()).unwrap();
    dir
}

fn cleanup(dir: &Path) {
    fs::remove_file(dir.join("sample.dll")).unwrap();
    fs::remove_file(dir.join("work.db")).unwrap();
    fs::remove_dir(dir).unwrap();
}

#[test]
fn review_note_rejection_identifies_field_without_echo_or_lost_submission() {
    let dir = fixture("note");
    let key = "sample.review";
    work(&dir, &["add", "--task", key, "--agent", "lead", "--note", "Check sample"], true);
    let claim = work(&dir, &["claim", "--task", key, "--agent", "worker"], true);
    let token = claim["task"]["token"].as_i64().unwrap().to_string();
    work(&dir, &["submit", "--task", key, "--agent", "worker", "--token", &token,
        "--evidence", "review.json"], true);
    let accept = |note: &str, ok| work(&dir, &["accept", "--task", key, "--agent", "peer",
        "--token", &token, "--note", note], ok);
    let before = fs::read(dir.join("work.db")).unwrap();
    for (note, hint) in [
        ("Checked disassembly", "neutral description"),
        ("Inspect 0x140002000", "private evidence"),
    ] {
        let result = accept(note, false);
        let error = result["error"].as_str().unwrap();
        assert!(error.contains("--note") && error.contains(hint), "{error}");
        assert!(!error.contains(note.split_whitespace().last().unwrap()));
        assert_eq!(fs::read(dir.join("work.db")).unwrap(), before);
    }
    assert_eq!(accept("Static replay checked", true)["task"]["status"], "accepted");
    cleanup(&dir);
}

#[test]
fn next_uses_discovered_identity_and_stops_only_on_reviewed_progress() {
    let dir = fixture("next");
    let seed = work(&dir, &["discover", "sample.dll", "--agent", "lead", "--limit", "1"], true);
    let next = |agent: &str, goal: &str| {
        work(&dir, &["next", "--agent", agent, "--goal", goal, "--target", "1"], true)
    };
    let first = next("alice", "exact_bytes");
    assert_eq!(first["state"], "claimed");
    assert_eq!(first["function"]["sha256"], seed["sha256"]);
    assert_eq!(first["function"]["origin"], "pdata");
    assert_eq!(first["task"]["task"], seed["preview"][0]["task"]);
    let key = first["task"]["task"].as_str().unwrap();
    let token = first["task"]["token"].to_string();
    let retry = next("ALICE", "exact_bytes");
    assert_eq!(retry["state"], "resume");
    assert_eq!(retry["task"], first["task"]);
    assert_eq!(next("bob", "accepted")["state"], "waiting");
    work(&dir, &["submit", "--task", key, "--agent", "alice", "--token", &token,
                 "--evidence", "reports/review.md"], true);
    assert_eq!(next("alice", "accepted")["state"], "waiting");
    work(&dir, &["accept", "--task", key, "--agent", "bob", "--token", &token], true);
    let reached = next("alice", "accepted");
    assert_eq!(reached["state"], "reached");
    assert_eq!(reached["progress"], 1);
    assert_eq!(reached["remaining"], 0);
    assert!(reached["task"].is_null());
    for kind in ["exact", "exact_bytes"] {
        let exhausted = next("alice", kind);
        assert_eq!(exhausted["progress"], 0);
        assert_eq!(exhausted["state"], "exhausted");
    }
    assert_eq!(work(&dir, &["history"], true)["events"].as_array().unwrap().len(), 4);
    cleanup(&dir);
}

#[test]
fn next_rejects_invalid_options_without_claiming() {
    let dir = fixture("invalid");
    work(&dir, &["add", "--task", "manual", "--agent", "lead", "--note", "read notes"], true);
    let before = fs::read(dir.join("work.db")).unwrap();
    for extra in [
        &["--target", "0"][..],
        &["--target", "-1"],
        &["--target", "9007199254740992"],
        &["--target", "1", "--task", "manual"],
        &["--target", "1", "--agent", "alice"],
        &["--target", "1", "--lease-seconds", "86401"],
        &["--target", "1", "--note", "unexpected"],
        &["--target", "1", "--source", "ignored"],
        &[],
    ] {
        let mut args = vec!["next", "--goal", "accepted", "--agent", "alice"];
        args.extend_from_slice(extra);
        work(&dir, &args, false);
    }
    assert_eq!(before, fs::read(dir.join("work.db")).unwrap());
    cleanup(&dir);
}

#[test]
fn discover_all_is_bounded_repeatable_and_resumable() {
    let dir = fixture("resume");
    let discover = |opts: &[&str]| {
        let mut args = vec!["discover", "sample.dll", "--agent", "lead", "--checkable-only"];
        args.extend_from_slice(opts);
        work(&dir, &args, true)
    };
    let plan = discover(&["--all", "--dry-run"]);
    assert_eq!(plan["selected"], COUNT);
    assert_eq!(plan["selected_bytes"], COUNT);
    assert_eq!(plan["batches"], 3);
    assert_eq!(plan["inserted"], 0);
    assert_eq!(plan["preview"].as_array().unwrap().len(), 10);
    assert_eq!(plan["all"], true);
    assert!(plan["limit"].is_null() && plan["next_offset"].is_null());
    assert_eq!(discover(&["--all", "--min-size", "2"])["batches"], 0);
    assert!(!dir.join("work.db").exists());

    let capped = Command::new(env!("CARGO_BIN_EXE_callscope"))
        .current_dir(&dir)
        .args(["work", "discover", "sample.dll", "--queue", "work.db",
            "--agent", "lead", "--all", "--max-disk", "32B"])
        .output().unwrap();
    assert_eq!(capped.status.code(), Some(3), "{capped:?}");
    let report: Value = serde_json::from_slice(&capped.stdout).unwrap();
    assert!(report["error"].as_str().unwrap().contains("--offset 0"));
    assert!(!dir.join("work.db").exists());

    let first = discover(&["--limit", "1000"]);
    assert_eq!(first["next_offset"], 1000);
    assert_eq!(first["preview"], plan["preview"]);
    let lease = work(&dir, &["claim", "--agent", "worker"], true);
    let rest = discover(&["--all", "--offset", "1000"]);
    assert_eq!(rest["batches"], 2);
    assert_eq!(rest["inserted"], COUNT - 1000);
    assert_eq!(rest["preview"][0]["task"], format!("fn.{}.{:08x}", plan["sha256"].as_str().unwrap(), 0x1000 + 2000));
    let again = discover(&["--all"]);
    assert_eq!(again["inserted"], 0);
    assert_eq!(again["preview"], plan["preview"]);
    assert_eq!(discover(&["--all", "--offset", "3000"])["selected"], 0);
    let state = work(&dir, &["snapshot", "--status", "claimed"], true);
    assert_eq!(state["total"], COUNT);
    assert_eq!(state["filtered"], 1);
    assert_eq!(state["tasks"][0]["token"], lease["task"]["token"]);
    assert_eq!(state["tasks"][0]["owner"], "worker");
    cleanup(&dir);
}

#[test]
fn conflict_rolls_back_current_batch_and_reports_first_uncommitted_offset() {
    let dir = fixture("conflict");
    let guard = pe64::MemoryGuard::from_spec(pe64::MemoryLimitSpec::Auto, Some(1));
    // A conflicting preexisting catalog entry partway through the second batch.
    let collision = db::work::Function {
        sha256: pe64::sha256_hex(&image()), rva: 0x1000 + 2 * 1050,
        size: 2, name: None, origin: "pdata".to_owned(),
    };
    db::work::seed_functions(&dir.join("work.db"), "lead", &[collision], &guard).unwrap();
    let error = work(&dir, &["discover", "sample.dll", "--agent", "lead", "--all", "--offset", "5"], false);
    let message = error["error"].as_str().unwrap();
    assert!(message.contains("--offset 1005") && message.contains("conflicting discovery"), "{message}");
    assert_eq!(work(&dir, &["snapshot"], true)["total"], 1001);
    cleanup(&dir);
}
