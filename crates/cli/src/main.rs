//! `callscope` CLI binary — Win64 PE32+ call-graph, MSVC RTTI, hook-audit,
//! cross-build relocation, minidump unwind, trace merge, Address Library,
//! and multi-format export tool.

mod args;
mod commands;
mod format;
mod launch;
mod server;
mod work;

use std::env;
use std::io::{self, Write as _};
use std::process::ExitCode;

use args::{format_help, parse_args, CliAction};
use commands::CommandError;
use pe64::{MemoryGuard, MemoryLimitSpec, ResourceWriteError, StorageLimitSpec};

fn resolve_runtime_guard(global: &args::GlobalOpts) -> Result<MemoryGuard, String> {
    let spec = match global.max_ram {
        Some(s) => s,
        None => match env::var("CALLSCOPE_MAX_RAM") {
            Ok(raw) if !raw.trim().is_empty() => MemoryLimitSpec::parse(&raw)
                .map_err(|e| format!("invalid CALLSCOPE_MAX_RAM env var: {e}"))?,
            _ => MemoryLimitSpec::Auto,
        },
    };

    let disk_spec = match global.max_disk {
        Some(s) => s,
        None => {
            let env_disk = env::var("CALLSCOPE_MAX_DISK")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .or_else(|| {
                    env::var("CALLSCOPE_MAX_STORAGE")
                        .ok()
                        .filter(|v| !v.trim().is_empty())
                });
            match env_disk {
                Some(raw) => StorageLimitSpec::parse(&raw).map_err(|e| {
                    format!("invalid CALLSCOPE_MAX_DISK/CALLSCOPE_MAX_STORAGE env var: {e}")
                })?,
                None => StorageLimitSpec::Unlimited,
            }
        }
    };

    let threads = match global.threads {
        Some(n) => Some(n),
        None => match env::var("CALLSCOPE_THREADS") {
            Ok(raw) if !raw.trim().is_empty() => {
                let trimmed = raw.trim();
                if trimmed.eq_ignore_ascii_case("auto") {
                    None
                } else {
                    let n = trimmed.parse::<usize>().map_err(|_| {
                        format!(
                            "invalid CALLSCOPE_THREADS env var `{raw}` (expected >= 1 or `auto`)"
                        )
                    })?;
                    if n == 0 {
                        return Err("CALLSCOPE_THREADS must be >= 1 (or `auto`)".to_string());
                    }
                    Some(n)
                }
            }
            _ => None,
        },
    };

    let low_ram = global.low_ram
        || env::var("CALLSCOPE_LOW_RAM")
            .ok()
            .is_some_and(|v| {
                matches!(
                    v.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                )
            });

    Ok(MemoryGuard::from_options(spec, disk_spec, threads, low_ram))
}

fn run(from_explorer: bool) -> Result<ExitCode, CommandError> {
    let mut args: Vec<String> = env::args().skip(1).collect();
    if from_explorer {
        let page = launch::page_command(&args, &launch::exe_dir()).map_err(CommandError::Message)?;
        if let Some(cmd) = page {
            println!("Opening the live page in your browser. Closing this window stops the page.");
            args = cmd;
        }
    }
    let action = parse_args(args).map_err(CommandError::Message)?;
    match action {
        CliAction::Help(topic) => {
            println!("{}", format_help(topic.as_deref()));
            Ok(ExitCode::SUCCESS)
        }
        CliAction::Version => {
            println!("callscope {}", env!("CARGO_PKG_VERSION"));
            Ok(ExitCode::SUCCESS)
        }
        CliAction::Work { global, args } => {
            let guard = resolve_runtime_guard(&global).map_err(CommandError::Message)?;
            work::run(&args, &guard)
        }
        CliAction::Run { global, command } => {
            let guard = resolve_runtime_guard(&global).map_err(CommandError::Message)?;
            let eff_threads = guard.effective_threads();
            let _ = rayon::ThreadPoolBuilder::new()
                .num_threads(eff_threads)
                .build_global();

            let outcome = commands::execute(*command, &global, &guard)?;
            if !outcome.already_written_to_out {
                if let Some(out_path) = &global.out {
                    guard
                        .write_file_checked(out_path, outcome.output.as_bytes())
                        .map_err(|e| match e {
                            ResourceWriteError::Limit(lim) => CommandError::MemoryLimit(lim),
                            ResourceWriteError::Io { path, source } => CommandError::Message(format!(
                                "failed to write output `{}`: {source}",
                                path.display()
                            )),
                        })?;
                } else {
                    let mut stdout = io::stdout().lock();
                    stdout
                        .write_all(outcome.output.as_bytes())
                        .map_err(|e| CommandError::Message(format!("failed to write to stdout: {e}")))?;
                    if !outcome.output.ends_with('\n') {
                        stdout.write_all(b"\n").map_err(|e| {
                            CommandError::Message(format!("failed to write newline to stdout: {e}"))
                        })?;
                    }
                }
            }
            Ok(ExitCode::from(outcome.exit_code))
        }
    }
}

fn main() -> ExitCode {
    let from_explorer = launch::started_from_explorer();
    let code = report(run(from_explorer));
    if from_explorer {
        launch::wait_for_enter();
    }
    code
}

fn report(result: Result<ExitCode, CommandError>) -> ExitCode {
    match result {
        Ok(code) => code,
        Err(CommandError::Message(msg)) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
        Err(CommandError::MemoryLimit(exc)) => {
            eprintln!("error: {exc}");
            ExitCode::from(3)
        }
    }
}
