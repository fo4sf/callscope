//! Independent CLI processes must not silently share a rollback batch.
use serde_json::Value;
use std::{fs, process::Command, time::SystemTime};

// A single executable section, no external fixtures or DLL execution.
fn image() -> Vec<u8> {
    let mut bytes = vec![0u8; 0x400];
    bytes[..2].copy_from_slice(b"MZ");
    bytes[0x84..0x86].copy_from_slice(&pe64::IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
    bytes[0x86] = 1;
    bytes[0x94] = 240;
    bytes[0x98..0x9a].copy_from_slice(&pe64::PE32PLUS_MAGIC.to_le_bytes());
    bytes[0x188..0x18d].copy_from_slice(b".text");
    for (pos, value) in [
        (0x3c, 0x80), (0x80, pe64::PE_SIGNATURE), (0xd0, 0x2000), (0xd4, 0x200),
        (0x104, 16), (0x190, 0x200), (0x194, 0x1000), (0x198, 0x200), (0x19c, 0x200),
        (0x1ac, pe64::IMAGE_SCN_MEM_EXECUTE | pe64::IMAGE_SCN_MEM_READ),
    ] {
        bytes[pos..pos + 4].copy_from_slice(&value.to_le_bytes());
    }
    bytes[0x200] = 0xc3;
    bytes
}

#[test]
fn default_confirmations_have_distinct_printed_undo_ids() {
    let nonce = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_nanos();
    let folder = std::env::temp_dir().join(format!("callscope_batches_{}_{nonce}", std::process::id()));
    fs::create_dir(&folder).unwrap();
    fs::write(folder.join("test.dll"), image()).unwrap();
    fs::write(folder.join("names.json"), br#"{"0x1000":"Beta"}"#).unwrap();
    let run = |args: &[&str], success: bool| -> String {
        let out = Command::new(env!("CARGO_BIN_EXE_callscope"))
            .current_dir(&folder)
            .arg("map")
            .args(args)
            .args(["--map", "test.db"])
            .output().unwrap();
        assert_eq!(out.status.success(), success, "map {args:?}: {out:?}");
        String::from_utf8(out.stdout).unwrap()
    };
    let json = |args: &[&str]| -> Value {
        let mut flags = args.to_vec();
        flags.push("--json");
        serde_json::from_str(&run(&flags, true)).unwrap()
    };
    let start = json(&["set-name", "test.dll", "0x1000", "Alpha", "--confidence", "confirmed"]);
    let first_id = start["batch_id"].as_str().unwrap();
    assert!(first_id.starts_with("manual-"));
    let import = ["import-symbols", "test.dll", "names.json", "--confidence", "confirmed"];
    let rename = json(&import);
    let rename_id = rename["batch_id"].as_str().unwrap();
    assert!(rename_id.starts_with("import-symbols-"));
    let second = json(&import);
    let second_id = second["batch_id"].as_str().unwrap();
    assert_ne!(rename_id, second_id);
    let confirmation = run(&["set-name", "test.dll", "0x1000", "Beta", "--confidence", "confirmed"], true);
    let last_id = confirmation.split_once("batch=").unwrap().1.split(']').next().unwrap();
    assert!(last_id.starts_with("manual-"));
    assert_ne!(first_id, last_id);
    let note = json(&["note", "test.dll", "0x1000", "Independent evidence"]);
    let note_id = note["batch_id"].as_str().unwrap();
    assert!(note_id.starts_with("note-"));
    let undo = |batch: &str, ok: bool| run(&["rollback", "--batch", batch], ok);
    undo(note_id, true);
    undo(rename_id, false);
    undo(last_id, true);
    undo(rename_id, false);
    undo(second_id, true);
    undo(rename_id, true);
    let names = run(&["export-symbols", "test.dll", "--min-confidence", "confirmed"], true);
    assert!(names.contains("Alpha"));
    undo(first_id, true);
    for file in ["test.dll", "test.db", "names.json"] {
        fs::remove_file(folder.join(file)).unwrap();
    }
    fs::remove_dir(folder).unwrap();
}
