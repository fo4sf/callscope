//! Opening the live page by double-clicking `callscope.exe` or dropping files onto it.
//!
//! In a terminal nothing changes: this applies only when Windows made a console window just for us.

use std::fs::File;
use std::io::{self, IsTerminal as _, Read as _};
use std::net::TcpListener;
use std::path::{Path, PathBuf};

const DEFAULT_PORT: u16 = 7842;
/// The log that is shown when no files were dropped; it lies next to the program.
const DEFAULT_LOG: &str = "progress.jsonl";
const DEFAULT_QUEUE: &str = "team.work.sqlite3";

/// Whether this process was started from Explorer and so has a console window of its own.
pub fn started_from_explorer() -> bool {
    own_console() && io::stdout().is_terminal()
}

#[cfg(windows)]
fn own_console() -> bool {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetConsoleProcessList(process_list: *mut u32, process_count: u32) -> u32;
    }
    let mut ids = [0u32; 2];
    // SAFETY: the buffer holds the number of entries that is passed with it.
    let count = unsafe { GetConsoleProcessList(ids.as_mut_ptr(), ids.len() as u32) };
    count == 1
}

#[cfg(not(windows))]
fn own_console() -> bool {
    false
}

/// The viewer or team board for a double-click or for dropped files.
/// `None` means that `args` is a normal command line.
pub fn page_command(args: &[String], exe_dir: &Path) -> Result<Option<Vec<String>>, String> {
    page_command_on_port(args, exe_dir, DEFAULT_PORT)
}

fn page_command_on_port(
    args: &[String],
    exe_dir: &Path,
    preferred_port: u16,
) -> Result<Option<Vec<String>>, String> {
    let mut cmd = vec!["view".to_string(), "--open".to_string()];
    if args.is_empty() {
        let queue = exe_dir.join(DEFAULT_QUEUE);
        if queue.is_file() && is_queue(&queue)? {
            return Ok(Some(board_command(queue.display().to_string())));
        }
        cmd.push("--progress".to_string());
        cmd.push(exe_dir.join(DEFAULT_LOG).display().to_string());
    } else {
        if !args.iter().all(|a| Path::new(a).is_file()) {
            return Ok(None);
        }
        for arg in args {
            if is_queue(Path::new(arg))? {
                if args.len() != 1 {
                    return Err("Drop one work queue by itself to open the team board.".into());
                }
                return Ok(Some(board_command(arg.clone())));
            }
            let flag = view_flag(Path::new(arg))?;
            if cmd.iter().any(|c| c == flag) {
                return Err(format!(
                    "two of the dropped files are for `{flag}`; drop only one of each kind"
                ));
            }
            cmd.push(flag.to_string());
            cmd.push(arg.clone());
        }
    }
    // A second double-click must not fail because the first page is still open.
    let port = match TcpListener::bind(("127.0.0.1", preferred_port)) {
        Ok(_) => preferred_port,
        Err(_) => 0,
    };
    cmd.push("--port".to_string());
    cmd.push(port.to_string());
    Ok(Some(cmd))
}

fn is_queue(path: &Path) -> Result<bool, String> {
    let mut header = [0u8; 72];
    match File::open(path).and_then(|mut f| f.read_exact(&mut header)) {
        Ok(()) => Ok(db::work::queue_header(&header)),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(format!("cannot read `{}`: {e}", path.display())),
    }
}

fn board_command(queue: String) -> Vec<String> {
    // Port zero binds an available loopback port even on a second double-click.
    vec!["work".into(), "board".into(), "--queue".into(), queue,
         "--port".into(), "0".into(), "--open".into()]
}

/// Which `view` option a file belongs to, from its content first and its name second.
fn view_flag(path: &Path) -> Result<&'static str, String> {
    let mut head = Vec::new();
    File::open(path)
        .and_then(|f| f.take(16).read_to_end(&mut head))
        .map_err(|e| format!("cannot read `{}`: {e}", path.display()))?;
    if head.starts_with(b"MZ") {
        return Ok("--pe");
    }
    if head.starts_with(b"SQLite format 3\0") {
        let is_map = db::MapDb::open_readonly(path).is_ok_and(|m| m.meta().is_ok());
        return Ok(if is_map { "--map" } else { "--db" });
    }
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase());
    match ext.as_deref() {
        Some("jsonl") => Ok("--progress"),
        Some("json") => Ok("--c2-json"),
        _ => Err(format!(
            "`{}` cannot be shown. Drop a progress log (.jsonl), a c2scope result (.json), a callscope database or map, or the program (.exe)",
            path.display()
        )),
    }
}

/// The folder of the running program.
pub fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Keep the window open so that an error can be read.
pub fn wait_for_enter() {
    eprintln!("Press Enter to close this window.");
    let _ = io::stdin().read_line(&mut String::new());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("callscope_launch_{}_{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_double_click_opens_the_page_for_the_log_next_to_the_program() {
        let d = dir("click");
        let cmd = page_command(&[], &d).unwrap().unwrap();
        let log = d.join(DEFAULT_LOG).display().to_string();
        assert_eq!(cmd[..4], ["view", "--open", "--progress", log.as_str()]);
        crate::args::parse_args(cmd).expect("the command must be valid");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn explorer_prefers_a_work_queue_and_drop_uses_content() {
        let d = dir("queue");
        let path = d.join(DEFAULT_QUEUE);
        let log = d.join(DEFAULT_LOG);
        fs::write(&log, b"").unwrap();
        fs::write(&path, [0u8; 100]).unwrap();
        assert_eq!(page_command(&[], &d).unwrap().unwrap()[0], "view");
        fs::remove_file(&path).unwrap();
        db::work::execute(&path, Some("demo"), Some("lead"),
            db::work::Action::Add { brief: "Review" }, None).unwrap();
        let before = fs::read(&path).unwrap();
        let cmd = page_command(&[], &d).unwrap().unwrap();
        assert_eq!(cmd, ["work", "board", "--queue", path.to_str().unwrap(), "--port", "0", "--open"]);
        assert!(matches!(crate::args::parse_args(cmd).unwrap(), crate::args::CliAction::Work { .. }));
        assert_eq!(before, fs::read(&path).unwrap());
        let renamed = d.join("my queue.data");
        fs::rename(path, &renamed).unwrap();
        let drop = renamed.display().to_string();
        assert_eq!(page_command(std::slice::from_ref(&drop), &d).unwrap().unwrap(), board_command(drop.clone()));
        assert!(page_command(&[log.display().to_string(), drop], &d).is_err());
        assert_eq!(page_command(&[], &d).unwrap().unwrap()[0], "view");
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn dropped_files_are_recognized_by_content() {
        let d = dir("drop");
        let p = |n: &str| d.join(n).display().to_string();
        fs::write(p("game.exe"), b"MZ....").unwrap();
        fs::write(p("log.jsonl"), b"").unwrap();
        fs::write(p("checker.json"), b"{}").unwrap();
        drop(db::MapDb::open_or_create(Path::new(&p("names.sqlite3"))).unwrap());
        fs::write(p("cache.sqlite3"), b"SQLite format 3\0").unwrap();
        let files = ["game.exe", "log.jsonl", "checker.json", "names.sqlite3", "cache.sqlite3"];
        let args: Vec<String> = files.iter().map(|n| p(n)).collect();
        let cmd = page_command(&args, &d).unwrap().unwrap();
        for (flag, file) in ["--pe", "--progress", "--c2-json", "--map", "--db"].iter().zip(&args) {
            let i = cmd.iter().position(|c| c == flag).expect(flag);
            assert_eq!(&cmd[i + 1], file);
        }
        fs::write(p("second.jsonl"), b"").unwrap();
        assert!(page_command(&[p("log.jsonl"), p("second.jsonl")], &d).is_err());
        fs::write(p("notes.txt"), b"hello").unwrap();
        assert!(page_command(&[p("notes.txt")], &d).is_err());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn normal_commands_are_left_alone() {
        let args = ["progress".to_string(), "summary".to_string()];
        assert_eq!(page_command(&args, Path::new(".")).unwrap(), None);
    }

    #[test]
    fn a_second_double_click_uses_a_free_port() {
        // Other launch tests probe the default port in parallel. Own a distinct
        // listener for the whole check so a failed bind can't fake a busy port.
        let taken = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = taken.local_addr().unwrap().port();
        let cmd = page_command_on_port(&[], Path::new("."), port).unwrap().unwrap();
        assert_eq!(cmd[cmd.len() - 2..], ["--port", "0"]);
        crate::args::parse_args(cmd).expect("the fallback port must be valid");
        drop(taken);
    }
}
