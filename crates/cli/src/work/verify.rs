//! Explicit local compilation. No program, path or compiler argument comes from a queue row.
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use db::{work, DbError};
use pe64::{sha256_hex, MemoryGuard, Pe64};
use serde_json::{json, Value};
use super::{flags, invalid};

const ADAPTER: &str = include_str!("c2_adapter.py");

fn file(opts: &mut BTreeMap<&str, &str>, key: &str) -> Result<PathBuf, DbError> {
    let raw=opts.remove(key).ok_or_else(||DbError::Message(format!("missing {key}")))?;
    // Avoid a verbatim UNC prefix on paths passed to older MSVC tools.
    let path=std::path::absolute(raw).map_err(|_|invalid("invalid path"))?;
    if !path.is_file() { return Err(DbError::Message(format!("expected a local file for {key}"))); }
    Ok(path)
}

fn digest(file: &Path) -> Result<String, DbError> {
    std::fs::read(file).map(|data|sha256_hex(&data)).map_err(|_|invalid("cannot hash verification input"))
}

fn options(s:&str) -> Result<Vec<&str>,DbError> {
    let args:Vec<_>=s.split(',').collect();
    if args.len()>24 || args.iter().any(|arg|!matches!(*arg,
        "/Od"|"/O1"|"/O2"|"/Ox"|"/Os"|"/Ot"|"/Oi"|"/Oi-"|"/Ob0"|"/Ob1"|"/Ob2"|"/Ob3"|
        "/GS"|"/GS-"|"/GR"|"/GR-"|"/EHsc"|"/EHa"|"/MD"|"/MT"|"/W0"|"/W3"|"/W4"|"/WX"|
        "/arch:AVX"|"/GA"|
        "/fp:fast"|"/fp:precise"|"/fp:strict"|"/Zl"|"/Zc:inline"|"/Zc:inline-"|"/Gw"|"/Gw-"))
    { return Err(invalid("unsupported compiler flags, use comma-separated code generation options")); }
    Ok(args)
}

fn check(python:&Path, req:&Value) -> Result<Value, DbError> {
    let mut child=Command::new(python)
        .args(["-I","-B","-c",ADAPTER])
        .env("C2SCOPE_PY","1").env("C2SCOPE_NO_UPDATE_CHECK","1")
        .env("C2TRACE_REMOTE","0").env("MSVC_REMOTE","0")
        .env_remove("CL").env_remove("_CL_").env_remove("C2_CL64")
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null())
        .spawn().map_err(|_|invalid("cannot start local C2Scope interpreter"))?;
    let sent=child.stdin.take().ok_or_else(||invalid("no checker input"))?.write_all(req.to_string().as_bytes());
    let output=child.wait_with_output().map_err(|_|invalid("checker process failed"))?;
    if !output.status.success() || sent.is_err() {
        return Err(invalid("checker failed, verify Python, C2Scope and compiler paths"));
    }
    serde_json::from_slice(&output.stdout).map_err(|_|invalid("invalid checker response"))
}

// A completed but inconsistent check must supersede an earlier success.
// Object digests can change with timestamps, so compare the relocation count instead.
fn classify(result: Value, prior: Option<&Value>) -> Value {
    match result["status"].as_str() {
        Some("exact") if result["diagnostics"] != 0 || result["checker"] != "x64check.compare"
            || result["object_sha256"].as_str().is_none_or(|s|s.len()!=64
                || !s.bytes().all(|b|b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
            || !result["relocations"].is_u64() =>
            json!({"status":"unverified","reason":"incomplete_match"}),
        Some("exact") if prior.is_some_and(|r| result["relocations"] != r["result"]["relocations"]) =>
            json!({"status":"unverified","reason":"relocation_count_changed","relocations":result["relocations"]}),
        Some("exact" | "mismatch" | "unverified") => result,
        _ => json!({"status":"unverified","reason":"invalid_checker_status"}),
    }
}

pub(super) fn run(args: &[String], guard: &MemoryGuard, replay: bool) -> Result<Value, DbError> {
    let record = args.iter().filter(|arg| *arg == "--record").count();
    if record > 1 || (record == 1 && !replay) {
        return Err(invalid("--record is only valid once on a replay"));
    }
    let fresh_count = args.iter().filter(|arg| *arg == "--fresh").count();
    if fresh_count > 1 || (fresh_count == 1 && replay) {
        return Err(invalid("--fresh is only valid once on verify (replay is always fresh)"));
    }
    let fresh = fresh_count == 1;
    let rest: Vec<_> = args.iter().filter(|arg| *arg != "--record" && *arg != "--fresh").cloned().collect();
    let mut opts=flags(&rest)?;
    let agent=opts.remove("--agent").ok_or_else(||invalid("missing --agent"))?;
    if !work::identifier(agent) || !export::check_clean_room_leaks(agent).is_empty() {
        return Err(invalid("use a symbolic agent identifier"));
    }
    let task=opts.remove("--task").ok_or_else(||invalid("missing --task"))?;
    let token=opts.remove("--token").and_then(|s|s.parse::<i64>().ok()).filter(|n|*n>0)
        .ok_or_else(||invalid("missing or invalid --token"))?;
    let queue=file(&mut opts,"--queue")?;
    let (f, prior) = if replay {
        let (f, receipt) = if record == 1 {
            work::replay_target_for_recording(&queue, task, agent, token, guard)?
        } else {
            work::replay_target(&queue, task, agent, token, guard)?
        };
        (f, Some(receipt))
    } else {
        (work::verification_target(&queue, task, agent, token, guard)?, None)
    };
    if f.origin != "pdata" {
        return Err(invalid("verification needs one contiguous .pdata extent, excluding inferred and split functions"));
    }
    let pe=file(&mut opts,"--pe")?;
    let source=file(&mut opts,"--source")?;
    let compiler=file(&mut opts,"--compiler")?;
    let python=file(&mut opts,"--python")?;
    let checker=file(&mut opts,"--checker")?;
    if checker.file_name().and_then(|s|s.to_str())!=Some("x64check.py") {
        return Err(invalid("use the trusted local C2Scope tools/x64check.py"));
    }
    let flags=options(opts.remove("--flags").unwrap_or("/O2,/GS-,/MT"))?;
    if !opts.is_empty() {return Err(invalid("unexpected verification option"));}
    let image=Pe64::open(&pe).map_err(|_|invalid("invalid PE image"))?;
    guard.check("reading the verification image")?;
    if image.sha256_hex()!=f.sha256 || !image.is_exec_rva(f.rva)
        || !image.functions.iter().any(|r|r.primary_rva==f.rva && r.primary_size()==f.size && !r.has_cold_chunks()) {
        return Err(invalid("target image, address or extent does not match discovery"));
    }
    let bytes=image.slice_rva(f.rva,f.size as usize).ok_or_else(||invalid("missing target bytes"))?;
    let span_sha=sha256_hex(bytes);
    drop(image);
    let source_sha=digest(&source)?;
    let compiler_sha=digest(&compiler)?;
    let checker_sha=digest(&checker)?;
    let c2=compiler.with_file_name("c2.dll");
    let backend_sha=if c2.is_file(){Some(digest(&c2)?)}else{None};
    let adapter_sha = sha256_hex(ADAPTER.as_bytes());
    if let Some(r) = &prior {
        // Never execute a path or flag obtained from a queue.
        if r["source_sha256"] != source_sha || r["span_sha256"] != span_sha
            || r["compiler_sha256"] != compiler_sha || r["backend_sha256"] != json!(backend_sha)
            || r["checker_sha256"] != checker_sha || r["adapter_sha256"] != adapter_sha
            || r["flags"] != json!(flags)
        {
            return Err(invalid("replay inputs differ from the submitted receipt"));
        }
    }
    let compiler_label=format!("{} {}", compiler.file_name().unwrap_or_default().to_string_lossy(),
        &compiler_sha[..12]);
    if !replay && !fresh {
        if let Some((dup_id, dup_status)) = work::find_duplicate_request(
            &queue, task, &source_sha, &compiler_sha, backend_sha.as_deref(),
            &checker_sha, &adapter_sha, &flags, guard,
        )? {
            return Ok(json!({
                "op": "verify",
                "status": dup_status,
                "skipped_compile": true,
                "duplicate_of_check_id": dup_id,
                "duplicate_kind": "identical_source",
                "source_sha256": source_sha,
            }));
        }
    }
    let req=json!({"pe":pe,"source":source,"compiler":compiler,"checker":checker,"flags":flags,
        "source_sha256":source_sha,"checker_sha256":checker_sha,"sha256":f.sha256,
        "rva":f.rva,"size":f.size,"span_sha256":span_sha});
    let mut result=check(&python,&req).unwrap_or_else(|_|json!({"status":"unverified","reason":"checker_failed"}));
    if digest(&source).ok()!=Some(source_sha.clone()) || digest(&checker).ok()!=Some(checker_sha.clone())
        || digest(&compiler).ok()!=Some(compiler_sha.clone())
        || backend_sha.as_ref().is_some_and(|h|digest(&c2).as_ref().ok()!=Some(h))
    { result=json!({"status":"unverified","reason":"inputs_changed"}); }
    let result=classify(result,prior.as_ref());
    let status=result["status"].as_str().unwrap_or("unverified");
    let diffs=result["diagnostics"].as_u64().and_then(|n|u32::try_from(n).ok());
    let receipt=json!({"schema":"callscope.check.v1","task":task,"token":token,"agent":agent,
        "function":f, "span_sha256":span_sha,"source_sha256":source_sha,
        "compiler_sha256":compiler_sha,"backend_sha256":backend_sha,"checker_sha256":checker_sha,
        "adapter_sha256":adapter_sha,"flags":flags,"result":result,
        "scope":"contiguous code and COFF relocations only"});
    if let Some(submitted) = prior {
        let (_, current) = work::replay_target(&queue, task, agent, token, guard)?;
        if current != submitted {
            return Err(invalid("submission changed during replay"));
        }
        let replay_id = if record == 1 {
            Some(work::record_replay(&queue, agent, &submitted, &receipt, guard)?)
        } else { None };
        return Ok(json!({"op":"replay","status":status,"receipt":receipt,
                         "recorded":replay_id.is_some(),"replay_id":replay_id}));
    }
    let check_id = work::record_check_id(&queue,work::Check{function:&f,agent,token,source_sha256:&source_sha,
        compiler:&compiler_label,status,diffs,receipt:&receipt},guard)?;
    let mut out = json!({"op":"verify","status":status,"check_id":check_id,"receipt":receipt});
    if let Some(fp) = result["compiled_sha256"].as_str() {
        if let Some((dup_id, dup_status, _)) = work::find_duplicate_compiled(&queue, task, fp, check_id, guard)? {
            out["duplicate_of_check_id"] = json!(dup_id);
            out["duplicate_of_status"] = json!(dup_status);
            out["duplicate_kind"] = json!("identical_compiled_output");
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #[test]
    fn changed_relocation_count_or_incomplete_result_cannot_reuse_prior_exact() {
        use serde_json::json;
        let prior=json!({"result":{"relocations":1}});
        let mut result=json!({"status":"exact","relocations":2,"diagnostics":0,
            "checker":"x64check.compare","object_sha256":"a".repeat(64)});
        assert_eq!(super::classify(result.clone(), Some(&prior))["reason"], "relocation_count_changed");
        result["relocations"]=json!(1);
        assert_eq!(super::classify(result.clone(), Some(&prior))["status"], "exact");
        result["object_sha256"]=json!("bad");
        assert_eq!(super::classify(result, Some(&prior))["status"], "unverified");
    }
    #[test]
    fn avx_and_executable_tls_are_explicit_replay_inputs() {
        for flags in ["/arch:AVX", "/GA", "/O2,/arch:AVX,/GA", "/GA,/arch:AVX,/MD"] {
            assert_eq!(super::options(flags).unwrap(), flags.split(',').collect::<Vec<_>>());
        }
        for flags in ["/arch:", "/arch:AVX2", "/arch:AVX512", "/arch:AVX /link",
                      "/arch:avx", "/GA-", "/GA@rsp", "/GA,/Fofoo", "/GA ", "/GA,,/O2"] {
            assert!(super::options(flags).is_err(), "accepted {flags}");
        }
        assert!(super::options(&["/GA"; 25].join(",")).is_err());
    }
    #[test]
    fn verification_flags_do_not_accept_commands_or_outputs() {
        assert!(super::options("/O2,/GS-,/MT").is_ok());
        for s in ["/O2,@file","/Fomine.obj","/link","/c","/O2,/DTEST","/O2 & echo"] {
            assert!(super::options(s).is_err());
        }
    }
}
