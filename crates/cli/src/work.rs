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
mod board;
mod discover;
mod keep;
mod search;
mod suggest;
mod verify;

pub const HELP: &str = "\
callscope work <operation> --queue <queue.sqlite3> [--json]

Use a dedicated local SQLite file on one computer. Each write requires
--agent <id>. Agent identities are cooperative and case-insensitive.
Use symbolic task IDs and private evidence references. Keep the queue private.
Only verification of trusted local source compiles code. No fixture is run.

  discover PE --agent ID [--min-size N] [--max-size N] [--named-only]
              [--checkable-only] [--offset N] [--limit N | --all] [--dry-run] [--force-packed]
  upgrade --agent ID                                Upgrade a v1 or v2 backup copy to v3
  next    --agent ID --goal accepted|exact|exact_bytes --target N [--lease-seconds N]
          Resume your existing lease or claim eligible work in one transaction.
          Process claimed or resume. Back off on waiting. Stop on reached or exhausted.
          Only accepted, independently replayed results count toward exact goals.
  board   [--open] [--port N] [--seconds N]         Read-only local web board
  snapshot [--task K] [--offset N] [--limit N] [--status S] [--search Q]
  checks --task K                                   Last 100 verification receipts
  verify  --agent ID --task K --token T --pe FILE --source FILE.cpp
          --checker PATH/x64check.py --python PATH --compiler PATH/cl.exe
          [--flags /O2,/GS-,/MT]                     Check a claimed function
          [--distance] [--suggest-symbols]           Emit DISTANCE and RVA hints
          [--candidate-obj FILE.obj | --candidate-bytes FILE.bin]
          Optional /arch:AVX and /GA are per target. Replay with the identical flags in order.
  replay  Same options as verify, as a reviewer      Read-only unless --record is supplied
          [--record]                                Record a pending review for acceptance
  keep    --queue FILE --task K --agent ID [--source FILE.cpp] [--evidence REF]
          [--order O --size S --slots L --regs-local R --regs-eval E --bytes B | --exact |
           --target-bin FILE.bin (--candidate-obj FILE.obj | --candidate-bytes FILE.bin)]
          [--json]                                  Ratchet-keep only strictly closer drafts
  score   --queue FILE [--limit N] [--json]         List open kept tasks nearest-first
  search  <source.cpp> --list [--shard I/N] [--max N] [--out-dir DIR] [--json]
          Generate deterministic, sharded source rewrites (zero binary execution)
          [--target-bin FILE.bin --cand-bytes-dir DIR]
          Rank precompiled candidate bytes strictly by DISTANCE (never promotes non-exact)

  add     --task K --note BRIEF                      Create or seed a task
  claim   [--task K] [--lease-seconds N]             Claim a key or oldest available
  renew   --task K --token T [--lease-seconds N]     Reset lease from now
  release --task K --token T [--note TEXT]           Relinquish a lease
  submit  --task K --token T --evidence REF [--source FILE.cpp] [--note TEXT]
  accept  --task K --token T [--source FILE.cpp] [--note TEXT]
  return  --task K --token T --note REASON           Requeue for another pass
  list    [--task K]                                 Inspect current assignments
  history [--task K]                                 Inspect ordered activity

Use work board --queue FILE --open to open a browser on this computer.
On Windows, double-click beside team.work.sqlite3 or drop a queue onto the EXE.
Only add and discover can create a new file. Reusing a key requires the same brief.
Exact claims require the matching --source on submit and accept.
The accepting reviewer must record the latest successful replay for exact credit.
IDs use ASCII letters, digits, dash, dot, colon and underscore (1..128).
Leases default to 3600 seconds (1..86400). Tokens are assignment IDs, not
passwords. Use the current claim token for review, too. Results are JSON on
stdout. A conflict, empty claim or invalid request exits nonzero.";

fn invalid(message: &str) -> DbError {
    DbError::Message(message.to_owned())
}

fn flags(rest: &[String]) -> Result<BTreeMap<&str, &str>, DbError> {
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
    Ok(flags)
}

fn request(args: &[String], guard: &MemoryGuard) -> Result<serde_json::Value, DbError> {
    let (op, rest) = args.split_first().ok_or_else(|| invalid("missing work operation"))?;
    match op.as_str() {
        "discover" => return discover::run(rest,guard),
        "board" | "snapshot" => return board::run(rest,guard,op=="board"),
        "verify" | "replay" => return verify::run(rest, guard, op == "replay"),
        "keep" => return keep::run_keep(rest, guard),
        "score" => return keep::run_score(rest, guard),
        "search" => return search::run(rest),
        _ => {}
    }
    let mut flags=flags(rest)?;
    let queue = flags.remove("--queue").ok_or_else(|| invalid("--queue is required"))?;
    let task = flags.remove("--task");
    if op=="upgrade" {
        let agent = flags.remove("--agent").ok_or_else(|| invalid("missing --agent"))?;
        if task.is_some() || !flags.is_empty() || !export::check_clean_room_leaks(agent).is_empty() {
            return Err(invalid("upgrade expects a queue copy and a symbolic agent ID"));
        }
        return work::upgrade_queue(Path::new(queue),agent,guard);
    }
    if op=="checks" {
        if !flags.is_empty() {return Err(invalid("unexpected checks option"));}
        return work::checks(Path::new(queue),task.ok_or_else(||invalid("missing --task"))?,guard);
    }
    let digest = if matches!(op.as_str(),"submit" | "accept") {
        flags.remove("--source").map(|s| {
            std::fs::read(s).map(|b|pe64::sha256_hex(&b)).map_err(|_|invalid("cannot read --source"))
        }).transpose()?
    } else { None };
    let agent = flags.remove("--agent");
    let note = flags.remove("--note");
    for (field, value) in [
        ("--task", task.filter(|s| !work::Function::is_key(s))),
        ("--agent", agent),
        ("--note", note),
        ("--evidence", flags.get("--evidence").copied()),
    ] {
        let Some(value) = value else { continue };
        if value.len() > 1024 {
            return Err(invalid(&format!("{field} exceeds the 1024-byte limit")));
        }
        let hits = export::check_clean_room_leaks(value);
        if !hits.is_empty() {
            // Scanner diagnostics contain excerpts. Never echo them into queue responses.
            let reason = if hits.iter().all(|hit| hit.starts_with("[LEAK_WORD:re_tool]")) {
                "use a neutral description without tool names or reverse-engineering terms"
            } else {
                "keep raw binary details in private evidence and use a symbolic reference"
            };
            return Err(invalid(&format!("clean-room check rejected {field}. {reason}")));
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
    if op == "next" {
        let agent = agent.ok_or_else(|| invalid("next requires --agent"))?;
        let goal = flags.remove("--goal").ok_or_else(|| invalid("next requires --goal"))?;
        let target = flags.remove("--target").and_then(|s| s.parse::<i64>().ok())
            .ok_or_else(|| invalid("next requires an integer --target"))?;
        let lease = seconds(flags.remove("--lease-seconds"))?;
        if task.is_some() || !flags.is_empty() {
            return Err(invalid("next selects the task. Use --agent, --goal, --target and optional --lease-seconds"));
        }
        return work::next_task(Path::new(queue), agent, goal, target, lease, guard);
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
    let reply: Reply = work::execute_with_source(Path::new(queue), task, agent, action, Some(guard), digest.as_deref())?;
    Ok(json!(reply))
}

pub fn run(args: &[String], guard: &MemoryGuard) -> Result<ExitCode, CommandError> {
    let (body, exit) = match request(args, guard) {
        Ok(mut body) => {
            let success = !matches!(body["op"].as_str(), Some("verify" | "replay"))
                || body["status"] == "exact";
            body["ok"] = json!(success);
            if body["schema"].is_null() { body["schema"] = json!("callscope.work.v1"); }
            (body, if success { ExitCode::SUCCESS } else { ExitCode::FAILURE })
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
