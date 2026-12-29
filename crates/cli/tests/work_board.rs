//! Exercise the local work queue through separate CLI processes, without a fixture toolchain.
use std::{fs, process::Command, time::SystemTime};

use serde_json::Value;

// Minimal PE32+ with four runtime functions in one executable section.
fn image(timestamp: u32) -> Vec<u8> {
    let mut bytes = vec![0u8; 0x400];
    bytes[..2].copy_from_slice(b"MZ");
    bytes[0x84..0x86].copy_from_slice(&pe64::IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
    bytes[0x86] = 1;
    bytes[0x94] = 240;
    bytes[0x98..0x9a].copy_from_slice(&pe64::PE32PLUS_MAGIC.to_le_bytes());
    bytes[0x188..0x18d].copy_from_slice(b".text");
    for (pos, value) in [
        (0x3c, 0x80), (0x80, pe64::PE_SIGNATURE), (0x88, timestamp),
        (0xd0, 0x2000), (0xd4, 0x200), (0x104, 16), (0x120, 0x1080), (0x124, 48),
        (0x190, 0x200), (0x194, 0x1000), (0x198, 0x200), (0x19c, 0x200),
        (0x1ac, pe64::IMAGE_SCN_MEM_EXECUTE | pe64::IMAGE_SCN_MEM_READ),
    ] {
        bytes[pos..pos + 4].copy_from_slice(&value.to_le_bytes());
    }
    bytes[0x2c0] = 1;
    for (i, size) in [5, 1, 2, 2].into_iter().enumerate() {
        let rva = 0x1000 + 16 * i as u32;
        let start = 0x200 + 16 * i;
        let end = start + size as usize;
        bytes[start..end].fill(0x90);
        bytes[end - 1] = 0xc3;
        for (j, value) in [rva, rva + size, 0x10c0].into_iter().enumerate() {
            let pos = 0x280 + 12 * i + 4 * j;
            bytes[pos..pos + 4].copy_from_slice(&value.to_le_bytes());
        }
    }
    bytes
}

#[test]
fn discovery_preserves_leases_and_review_alone_earns_no_exact_credit() {
    let nonce = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("callscope_board_{}_{nonce}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let work = |args: &[&str]| -> Value {
        let out = Command::new(env!("CARGO_BIN_EXE_callscope"))
            .current_dir(&dir).arg("work").args(args).args(["--queue", "work.db"])
            .output().unwrap();
        assert!(out.status.success(), "work {args:?}: {out:?}");
        serde_json::from_slice(&out.stdout).expect("JSON work response")
    };
    let first = image(1);
    let sha = pe64::sha256_hex(&first);
    fs::write(dir.join("sample.dll"), first).unwrap();
    let discover = ["discover", "sample.dll", "--agent", "lead", "--limit", "3"];
    let mut dry = discover.to_vec();
    dry.push("--dry-run");
    let plan = work(&dry);
    assert_eq!(plan["selected"], 3);
    assert!(!dir.join("work.db").exists());
    let seeded = work(&discover);
    assert_eq!(seeded["inserted"], 3);
    assert_eq!(seeded["preview"], plan["preview"]);
    let start = work(&["snapshot", "--json"]);
    assert_eq!(start["counts"]["ready"], 3);
    assert_eq!(start["counts"]["bytes"], 5);
    for (i, rva) in [0x1010, 0x1020, 0x1030].into_iter().enumerate() {
        let row = &start["tasks"][i];
        assert_eq!(row["sha256"], sha);
        assert_eq!(row["rva"], rva);
        assert_eq!(row["task"], format!("fn.{sha}.{rva:08x}"));
    }
    let page = work(&["snapshot", "--offset", "1", "--limit", "1"]);
    assert_eq!(page["tasks"].as_array().unwrap(), &start["tasks"].as_array().unwrap()[1..2]);
    let key = start["tasks"][0]["task"].as_str().unwrap();
    let claim = work(&["claim", "--agent", "worker", "--task", key]);
    let token = claim["task"]["token"].as_i64().unwrap().to_string();
    assert_eq!(work(&discover)["inserted"], 0);
    let active = work(&["snapshot", "--search", "WORKER", "--status", "claimed"]);
    assert_eq!(active["total"], 3);
    assert_eq!(active["filtered"], 1);
    assert_eq!(active["tasks"][0]["owner"], "worker");
    assert_eq!(active["tasks"][0]["token"], claim["task"]["token"]);
    let before=fs::read(dir.join("work.db")).unwrap();
    for evidence in [r"D:\secret\x.md",r"\\server\share\e",r"\folder\x","/tmp/x","D:report",
        "../private",r"evidence\..\outside","file:///tmp/private","~/private"," /tmp/x"] {
        let out=Command::new(env!("CARGO_BIN_EXE_callscope")).current_dir(&dir)
            .args(["work","submit","--queue","work.db","--agent","worker","--task",key,
                   "--token",&token,"--evidence",evidence,"--note","ok"]).output().unwrap();
        assert_eq!(out.status.code(),Some(1),"{evidence}");
        assert_eq!(fs::read(dir.join("work.db")).unwrap(),before);
    }
    work(&["submit", "--agent", "worker", "--task", key, "--token", &token, "--evidence", "run-1/summary.md"]);
    assert_eq!(work(&["snapshot", "--task", key])["tasks"][0]["status"], "submitted");
    work(&["accept", "--agent", "reviewer", "--task", key, "--token", &token]);
    let accepted = work(&["snapshot", "--task", key]);
    assert_eq!(accepted["filtered"], 1);
    assert_eq!(accepted["tasks"][0]["reviewer"], "reviewer");
    assert_eq!(accepted["counts"]["accepted"], 1);
    assert_eq!(accepted["counts"]["exact"], 0);
    assert_eq!(accepted["counts"]["exact_bytes"], 0);

    // Identical path and code layout, different file identity.
    let second = image(2);
    let other = pe64::sha256_hex(&second);
    fs::write(dir.join("sample.dll"), second).unwrap();
    assert_eq!(work(&discover)["inserted"], 3);
    let latest = work(&["snapshot", "--search", &other]);
    assert_eq!(latest["total"], 6);
    assert_eq!(latest["filtered"], 3);
    for row in latest["tasks"].as_array().unwrap() {
        assert_eq!(row["sha256"], other);
        assert_eq!(row["status"], "ready");
        assert!(row["token"].is_null());
    }
    assert_eq!(work(&["snapshot", "--task", key])["tasks"], accepted["tasks"]);
    fs::remove_file(dir.join("sample.dll")).unwrap();
    fs::remove_file(dir.join("work.db")).unwrap();
    fs::remove_dir(dir).unwrap();
}
