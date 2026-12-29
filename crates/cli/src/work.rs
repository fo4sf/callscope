//! Local-only task leases, evidence handoffs and independent review.
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use db::work::{self, Action, Reply};
use db::DbError;
use pe64::MemoryGuard;
use serde_json::json;

use crate::commands::CommandError;

pub const HELP: &str = "\
callscope work <operation> --queue <queue.sqlite3> [--json]

Use a dedicated local SQLite file on one computer. Each write requires
--agent <id>. Agent identities are cooperative and case-insensitive.
Use symbolic task IDs and private evidence references. No files are uploaded
or inspected. Acceptance records another agent's review, never a byte match.

  add     --task K --note BRIEF                      Create or seed a task
  claim   [--task K] [--lease-seconds N]             Claim a key or oldest available
  renew   --task K --token T [--lease-seconds N]     Reset lease from now
  release --task K --token T [--note TEXT]           Relinquish a lease
  submit  --task K --token T --evidence REF [--note TEXT]
  accept  --task K --token T [--note TEXT]           Independent review
  return  --task K --token T --note REASON           Requeue for another pass
  list    [--task K]                                 Inspect current assignments
  history [--task K]                                 Inspect ordered activity

Only add can create a new file. Reusing a task key requires the same brief.
IDs use ASCII letters, digits, dash, dot, colon and underscore (1..128).
Leases default to 3600 seconds (1..86400). Tokens are assignment IDs, not
passwords. Use the current claim token for review, too. Results are JSON on
stdout. A conflict, empty claim or invalid request exits nonzero.";

fn invalid(message: &str) -> DbError {
    DbError::Message(message.to_owned())
}

fn request(args: &[String], guard: &MemoryGuard) -> Result<Reply, DbError> {
    let (op, rest) = args.split_first().ok_or_else(|| invalid("missing work operation"))?;
    let mut flags = BTreeMap::new();
    let mut iter = rest.iter().map(String::as_str);
    while let Some(arg) = iter.next() {
        let (key, value) = match arg.split_once('=') {
            Some(pair) => pair,
            None => (arg, iter.next().filter(|v| !v.starts_with("--"))
                .ok_or_else(|| invalid("missing work option value"))?),
        };
        if value.trim().is_empty() || flags.insert(key, value).is_some() {
            return Err(invalid("blank or repeated work option"));
        }
    }
    let queue = flags.remove("--queue").ok_or_else(|| invalid("--queue is required"))?;
    let task = flags.remove("--task");
    let agent = flags.remove("--agent");
    let note = flags.remove("--note");
    for value in [task, agent, note, flags.get("--evidence").copied()].into_iter().flatten() {
        if value.len() > 1024 || !export::check_clean_room_leaks(value).is_empty() {
            return Err(invalid("use short symbolic IDs, notes and evidence references without raw binary details"));
        }
    }
    let token = |value: Option<&str>| {
        value.and_then(|v| v.parse::<i64>().ok()).filter(|n| *n > 0)
            .ok_or_else(|| invalid("a positive --token is required"))
    };
    let seconds = |value: Option<&str>| {
        value.unwrap_or("3600").parse::<i64>()
            .map_err(|_| invalid("invalid --lease-seconds"))
    };
    if note.is_some() && !matches!(op.as_str(), "add" | "release" | "submit" | "return" | "accept") {
        return Err(invalid("unexpected --note"));
    }
    let action = match op.as_str() {
        "list" => Action::List,
        "history" => Action::History,
        "add" => Action::Add { brief: note.ok_or_else(|| invalid("add requires --note"))? },
        "claim" => Action::Claim { seconds: seconds(flags.remove("--lease-seconds"))? },
        "renew" => Action::Renew {
            token: token(flags.remove("--token"))?,
            seconds: seconds(flags.remove("--lease-seconds"))?,
        },
        "release" => Action::Release { token: token(flags.remove("--token"))?, note },
        "submit" => Action::Submit {
            token: token(flags.remove("--token"))?,
            evidence: flags.remove("--evidence").ok_or_else(|| invalid("submit requires --evidence"))?,
            note,
        },
        "accept" => Action::Accept { token: token(flags.remove("--token"))?, note },
        "return" => Action::Return {
            token: token(flags.remove("--token"))?,
            note: note.ok_or_else(|| invalid("return requires --note"))?,
        },
        _ => return Err(invalid("unknown operation, see 'callscope work --help'")),
    };
    if !flags.is_empty() {
        return Err(invalid("unexpected work option, see 'callscope work --help'"));
    }
    work::execute(Path::new(queue), task, agent, action, Some(guard))
}

pub fn run(args: &[String], guard: &MemoryGuard) -> Result<ExitCode, CommandError> {
    let (body, exit) = match request(args, guard) {
        Ok(reply) => {
            let mut body = json!(reply);
            body["ok"] = json!(true);
            body["schema"] = json!("callscope.work.v1");
            (body, ExitCode::SUCCESS)
        }
        Err(err) => {
            let exit = if matches!(err, DbError::MemoryLimit(_)) { ExitCode::from(3) } else { ExitCode::FAILURE };
            (json!({"ok": false, "schema": "callscope.work.v1", "error": err.to_string()}), exit)
        }
    };
    writeln!(io::stdout().lock(), "{body}")
        .map_err(|err| CommandError::Message(format!("failed to print queue response: {err}")))?;
    Ok(exit)
}
