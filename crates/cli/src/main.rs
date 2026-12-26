//! `callscope` CLI binary — Win64 PE32+ call-graph, MSVC RTTI, hook-audit,
//! cross-build relocation, minidump unwind, trace merge, Address Library,
//! and multi-format export tool.

mod args;
mod commands;
mod format;

use std::env;
use std::fs;
use std::io::{self, Write as _};
use std::process::ExitCode;

use args::{format_help, parse_args, CliAction};

fn run() -> Result<ExitCode, String> {
    let action = parse_args(env::args().skip(1))?;
    match action {
        CliAction::Help(topic) => {
            println!("{}", format_help(topic.as_deref()));
            Ok(ExitCode::SUCCESS)
        }
        CliAction::Version => {
            println!("callscope {}", env!("CARGO_PKG_VERSION"));
            Ok(ExitCode::SUCCESS)
        }
        CliAction::Run { global, command } => {
            let outcome = commands::execute(*command, &global)?;
            if let Some(out_path) = &global.out {
                if let Some(parent) = out_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent).map_err(|e| {
                            format!("failed to create directory `{}`: {e}", parent.display())
                        })?;
                    }
                }
                fs::write(out_path, &outcome.output).map_err(|e| {
                    format!("failed to write output `{}`: {e}", out_path.display())
                })?;
            } else {
                let mut stdout = io::stdout().lock();
                stdout
                    .write_all(outcome.output.as_bytes())
                    .map_err(|e| format!("failed to write to stdout: {e}"))?;
                if !outcome.output.ends_with('\n') {
                    stdout
                        .write_all(b"\n")
                        .map_err(|e| format!("failed to write newline to stdout: {e}"))?;
                }
            }
            Ok(ExitCode::from(outcome.exit_code))
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}
