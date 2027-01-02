//! `callscope work keep` and `callscope work score` subcommands.
//!
//! Enforces the monotonic `DISTANCE` ratchet backed by `db::work::record_keep_candidate`:
//! never overwrites a task already marked `exact`, and keeps only strictly closer
//! candidates.
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use db::work::{self, KeepOutcome, WorkDistance};
use db::DbError;
use decomp::distance::compute_x64_distance;
use pe64::{sha256_hex, MemoryGuard};
use serde_json::{json, Value};

use super::{invalid, suggest};

fn to_work_distance(d: decomp::distance::DistanceTuple) -> WorkDistance {
    WorkDistance {
        order: d.order,
        size: d.size,
        slots: d.slots,
        regs_local: d.regs_local,
        regs_eval: d.regs_eval,
        bytes: d.bytes,
    }
}

fn check_clean_field(field: &str, value: &str) -> Result<(), DbError> {
    if value.len() > 1024 {
        return Err(invalid(&format!("{field} exceeds the 1024-byte limit")));
    }
    let hits = export::check_clean_room_leaks(value);
    if !hits.is_empty() {
        let reason = if hits.iter().all(|h| h.starts_with("[LEAK_WORD:re_tool]")) {
            "use a neutral description without tool names or reverse-engineering terms"
        } else {
            "keep raw binary details in private evidence and use a symbolic reference"
        };
        return Err(invalid(&format!("clean-room check rejected {field}. {reason}")));
    }
    Ok(())
}

fn parse_opts(args: &[String]) -> Result<(BTreeMap<&str, &str>, bool), DbError> {
    let mut opts = BTreeMap::new();
    let mut exact_flag = false;
    let mut iter = args.iter().map(String::as_str);
    while let Some(arg) = iter.next() {
        if arg == "--exact" {
            if exact_flag {
                return Err(invalid("repeated --exact flag"));
            }
            exact_flag = true;
            continue;
        }
        if arg == "--json" {
            continue;
        }
        let (key, value) = match arg.split_once('=') {
            Some(pair) => pair,
            None => (
                arg,
                iter.next()
                    .filter(|v| !v.starts_with("--"))
                    .ok_or_else(|| invalid("missing work option value"))?,
            ),
        };
        if value.trim().is_empty() || opts.insert(key, value).is_some() {
            return Err(invalid("blank or repeated work option"));
        }
    }
    Ok((opts, exact_flag))
}

fn parse_u32_opt(opts: &mut BTreeMap<&str, &str>, key: &str) -> Result<Option<u32>, DbError> {
    match opts.remove(key) {
        Some(raw) => raw
            .parse::<u32>()
            .map(Some)
            .map_err(|_| DbError::Message(format!("invalid {key} integer"))),
        None => Ok(None),
    }
}

fn outcome_json(outcome: &KeepOutcome, source_sha: Option<&str>) -> Value {
    json!({
        "op": "keep",
        "task": outcome.task,
        "decision": outcome.decision.as_str(),
        "kept": outcome.kept,
        "old_exact": outcome.old_exact,
        "new_exact": outcome.new_exact,
        "old_distance": outcome.old_distance,
        "new_distance": outcome.new_distance,
        "old_distance_line": outcome.old_line,
        "new_distance_line": outcome.new_line,
        "source_sha256": source_sha,
    })
}

/// Entry point for `callscope work keep`.
pub(super) fn run_keep(args: &[String], guard: &MemoryGuard) -> Result<Value, DbError> {
    let (mut opts, exact_flag) = parse_opts(args)?;
    let queue_raw = opts
        .remove("--queue")
        .ok_or_else(|| invalid("keep requires --queue"))?;
    let task = opts
        .remove("--task")
        .ok_or_else(|| invalid("keep requires --task"))?;
    let agent = opts
        .remove("--agent")
        .ok_or_else(|| invalid("keep requires --agent"))?;
    if !work::identifier(task) {
        return Err(invalid("invalid symbolic --task identifier"));
    }
    if !work::Function::is_key(task) {
        check_clean_field("--task", task)?;
    }
    if !work::identifier(agent) {
        return Err(invalid("invalid symbolic --agent identifier"));
    }
    check_clean_field("--agent", agent)?;
    let evidence = opts.remove("--evidence");
    if let Some(ev) = evidence {
        check_clean_field("--evidence", ev)?;
    }

    let source_sha = opts
        .remove("--source")
        .map(|s| {
            fs::read(s)
                .map(|b| sha256_hex(&b))
                .map_err(|_| invalid("cannot read --source"))
        })
        .transpose()?;

    let target_bin = opts.remove("--target-bin");
    let cand_obj = opts.remove("--candidate-obj");
    let cand_bytes_opt = opts.remove("--candidate-bytes");
    let order = parse_u32_opt(&mut opts, "--order")?;
    let size = parse_u32_opt(&mut opts, "--size")?;
    let slots = parse_u32_opt(&mut opts, "--slots")?;
    let regs_local = parse_u32_opt(&mut opts, "--regs-local")?;
    let regs_eval = parse_u32_opt(&mut opts, "--regs-eval")?;
    let bytes = parse_u32_opt(&mut opts, "--bytes")?;

    if !opts.is_empty() {
        return Err(invalid("unexpected keep option, see 'callscope work --help'"));
    }

    let has_bytes_mode = target_bin.is_some() || cand_obj.is_some() || cand_bytes_opt.is_some();
    let any_field = order.is_some()
        || size.is_some()
        || slots.is_some()
        || regs_local.is_some()
        || regs_eval.is_some()
        || bytes.is_some();

    let new_distance = if has_bytes_mode {
        if any_field {
            return Err(invalid(
                "provide either byte inputs (--target-bin + --candidate-obj/--candidate-bytes) or explicit distance fields",
            ));
        }
        let target_path = target_bin.ok_or_else(|| invalid("keep byte mode requires --target-bin"))?;
        if cand_obj.is_some() && cand_bytes_opt.is_some() {
            return Err(invalid("use either --candidate-obj or --candidate-bytes, not both"));
        }
        let target_bytes =
            fs::read(target_path).map_err(|_| invalid("cannot read --target-bin"))?;
        let (cand_code, reloc_mask) = if let Some(obj_path) = cand_obj {
            let raw = fs::read(obj_path).map_err(|_| invalid("cannot read --candidate-obj"))?;
            let slice = suggest::extract_coff_code_and_relocs(&raw)
                .ok_or_else(|| invalid("invalid COFF object for --candidate-obj"))?;
            (slice.code, slice.reloc_mask)
        } else if let Some(bin_path) = cand_bytes_opt {
            let raw = fs::read(bin_path).map_err(|_| invalid("cannot read --candidate-bytes"))?;
            (raw, Vec::new())
        } else {
            return Err(invalid(
                "keep byte mode requires --candidate-obj or --candidate-bytes",
            ));
        };
        let dist = to_work_distance(compute_x64_distance(&target_bytes, &cand_code, &reloc_mask).distance);
        if exact_flag && !dist.is_exact() {
            return Err(invalid("--exact conflicts with nonzero computed DISTANCE"));
        }
        dist
    } else if any_field {
        let dist = WorkDistance {
            order: order.ok_or_else(|| invalid("missing --order"))?,
            size: size.ok_or_else(|| invalid("missing --size"))?,
            slots: slots.ok_or_else(|| invalid("missing --slots"))?,
            regs_local: regs_local.ok_or_else(|| invalid("missing --regs-local"))?,
            regs_eval: regs_eval.ok_or_else(|| invalid("missing --regs-eval"))?,
            bytes: bytes.ok_or_else(|| invalid("missing --bytes"))?,
        };
        if exact_flag && !dist.is_exact() {
            return Err(invalid("--exact conflicts with nonzero DISTANCE fields"));
        }
        dist
    } else if exact_flag {
        WorkDistance::ZERO
    } else {
        return Err(invalid(
            "keep requires explicit distance fields, --exact, or --target-bin with candidate bytes",
        ));
    };

    let outcome = work::record_keep_candidate(
        Path::new(queue_raw),
        task,
        agent,
        new_distance,
        source_sha.as_deref(),
        evidence,
        Some(guard),
    )?;
    Ok(outcome_json(&outcome, source_sha.as_deref()))
}

/// Entry point for `callscope work score`.
pub(super) fn run_score(args: &[String], guard: &MemoryGuard) -> Result<Value, DbError> {
    let (mut opts, exact_flag) = parse_opts(args)?;
    if exact_flag {
        return Err(invalid("unexpected --exact on score"));
    }
    let queue_raw = opts
        .remove("--queue")
        .ok_or_else(|| invalid("score requires --queue"))?;
    let limit = match opts.remove("--limit") {
        Some(raw) => {
            let n = raw
                .parse::<usize>()
                .map_err(|_| invalid("invalid --limit value"))?;
            if n == 0 {
                return Err(invalid("--limit must be >= 1"));
            }
            Some(n)
        }
        None => None,
    };
    if !opts.is_empty() {
        return Err(invalid("unexpected score option, see 'callscope work --help'"));
    }
    let entries = work::score_open_keeps(Path::new(queue_raw), limit, Some(guard))?;
    let items: Vec<Value> = entries
        .into_iter()
        .map(|e| {
            json!({
                "task": e.task,
                "distance": e.distance,
                "distance_line": e.display,
                "source_sha256": e.source_sha256,
                "evidence": e.evidence,
                "agent": e.agent,
                "updated_at": e.updated_at,
            })
        })
        .collect();
    Ok(json!({
        "op": "score",
        "count": items.len(),
        "entries": items,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_queue(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("callscope-keep-test-{label}-{nanos}.sqlite3"))
    }

    #[test]
    fn keep_ratchet_and_score_cli_flow() {
        let q = temp_queue("flow");
        let guard = MemoryGuard::from_spec(pe64::MemoryLimitSpec::Unlimited, None);
        let _ = work::execute_with_source(
            &q,
            Some("fn_alpha"),
            Some("agent1"),
            work::Action::Add {
                brief: "alpha draft",
            },
            Some(&guard),
            None,
        )
        .unwrap();
        let _ = work::execute_with_source(
            &q,
            Some("fn_beta"),
            Some("agent1"),
            work::Action::Add {
                brief: "beta draft",
            },
            Some(&guard),
            None,
        )
        .unwrap();

        let qs = q.to_string_lossy().into_owned();
        let first = run_keep(
            &[
                "--queue".into(),
                qs.clone(),
                "--task".into(),
                "fn_alpha".into(),
                "--agent".into(),
                "agent1".into(),
                "--order".into(),
                "2".into(),
                "--size".into(),
                "4".into(),
                "--slots".into(),
                "0".into(),
                "--regs-local".into(),
                "0".into(),
                "--regs-eval".into(),
                "1".into(),
                "--bytes".into(),
                "5".into(),
            ],
            &guard,
        )
        .unwrap();
        assert_eq!(first["decision"], "kept_first");
        assert_eq!(first["kept"], true);
        assert_eq!(
            first["new_distance_line"],
            "DISTANCE order=2 size=4 slots=0 regs_local=0 regs_eval=1 bytes=5"
        );

        let worse = run_keep(
            &[
                "--queue".into(),
                qs.clone(),
                "--task".into(),
                "fn_alpha".into(),
                "--agent".into(),
                "agent1".into(),
                "--order".into(),
                "3".into(),
                "--size".into(),
                "0".into(),
                "--slots".into(),
                "0".into(),
                "--regs-local".into(),
                "0".into(),
                "--regs-eval".into(),
                "0".into(),
                "--bytes".into(),
                "0".into(),
            ],
            &guard,
        )
        .unwrap();
        assert_eq!(worse["decision"], "refused_not_closer");
        assert_eq!(worse["kept"], false);
        assert_eq!(
            worse["old_distance_line"],
            "DISTANCE order=2 size=4 slots=0 regs_local=0 regs_eval=1 bytes=5"
        );

        let _beta = run_keep(
            &[
                "--queue".into(),
                qs.clone(),
                "--task".into(),
                "fn_beta".into(),
                "--agent".into(),
                "agent1".into(),
                "--order".into(),
                "0".into(),
                "--size".into(),
                "0".into(),
                "--slots".into(),
                "0".into(),
                "--regs-local".into(),
                "0".into(),
                "--regs-eval".into(),
                "1".into(),
                "--bytes".into(),
                "1".into(),
            ],
            &guard,
        )
        .unwrap();

        let scored = run_score(&["--queue".into(), qs.clone()], &guard).unwrap();
        assert_eq!(scored["count"], 2);
        assert_eq!(scored["entries"][0]["task"], "fn_beta");
        assert_eq!(scored["entries"][1]["task"], "fn_alpha");

        // Promote fn_beta to exact; subsequent non-exact must be refused.
        let exact = run_keep(
            &[
                "--queue".into(),
                qs.clone(),
                "--task".into(),
                "fn_beta".into(),
                "--agent".into(),
                "agent1".into(),
                "--exact".into(),
            ],
            &guard,
        )
        .unwrap();
        assert_eq!(exact["decision"], "kept_exact");
        assert_eq!(exact["new_exact"], true);

        let refuse_exact = run_keep(
            &[
                "--queue".into(),
                qs.clone(),
                "--task".into(),
                "fn_beta".into(),
                "--agent".into(),
                "agent1".into(),
                "--order".into(),
                "0".into(),
                "--size".into(),
                "0".into(),
                "--slots".into(),
                "0".into(),
                "--regs-local".into(),
                "0".into(),
                "--regs-eval".into(),
                "0".into(),
                "--bytes".into(),
                "1".into(),
            ],
            &guard,
        )
        .unwrap();
        assert_eq!(refuse_exact["decision"], "refused_already_exact");
        assert_eq!(refuse_exact["kept"], false);

        // Open scores exclude exact task fn_beta.
        let scored_after = run_score(&["--queue".into(), qs], &guard).unwrap();
        assert_eq!(scored_after["count"], 1);
        assert_eq!(scored_after["entries"][0]["task"], "fn_alpha");

        let _ = fs::remove_file(q);
    }

    #[test]
    fn exact_flag_rejects_nonzero_fields() {
        let q = temp_queue("reject-nonzero");
        let guard = MemoryGuard::from_spec(pe64::MemoryLimitSpec::Unlimited, None);
        let err = run_keep(
            &[
                "--queue".into(),
                q.to_string_lossy().into_owned(),
                "--task".into(),
                "fn_x".into(),
                "--agent".into(),
                "agent1".into(),
                "--exact".into(),
                "--order".into(),
                "0".into(),
                "--size".into(),
                "0".into(),
                "--slots".into(),
                "0".into(),
                "--regs-local".into(),
                "0".into(),
                "--regs-eval".into(),
                "0".into(),
                "--bytes".into(),
                "1".into(),
            ],
            &guard,
        );
        assert!(err.is_err());
    }
}
