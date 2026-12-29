mod queue;
use crate::{compare, http, sandbox, operator};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::Duration;

type Result<T> = std::result::Result<T, &'static str>;
const USAGE: &str = "callscope-verifier pin CONFIG | extends OLD NEW | check CONFIG PIN | once CONFIG PIN | run CONFIG PIN | drain CONFIG PIN | release CONFIG PIN TOKEN SHA256
Use CONFIG.settings.json for local screening and pause policy. Keep CALLSCOPE_VERIFIER_KEY private.";
const CONFIG_ERROR: &str = "invalid private verifier configuration";
const PROTOCOL_ERROR: &str = "untrusted verification response rejected";
const TOOL_ERROR: &str = "cannot load the local MSVC compiler bundle";
const PREFLIGHT_ERROR: &str = "isolated compiler self-test failed, no submission requested";
const MAX_CANDIDATE: usize = 262_144;

// An explicit operator-reviewed configuration. HTTP cannot supply paths,
// symbols, compiler switches or target bytes. File offsets are raw byte offsets.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    origin: String,
    project: String,
    compiler_dir: PathBuf,
    reference_file: PathBuf,
    functions: Vec<Function>,
}

#[derive(Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Function {
    id: String,
    symbol: String,
    offset: u64,
    bytes: usize,
    address: u64,
    flags: Vec<String>,
    #[serde(default)]
    bindings: BTreeMap<String, u64>,
}

struct Bundle {
    origin: String,
    project: String,
    tools: sandbox::Tools,
    targets: BTreeMap<String, (Function, Vec<u8>)>,
    pin: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Job {
    project: String,
    id: String,
    token: u64,
    bytes: usize,
    source: String,
    source_sha256: String,
    lease: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Response {
    #[serde(deserialize_with="Option::deserialize")]
    job: Option<Job>,
    #[serde(default)]
    leased: u64,
}

fn slug(s: &str) -> bool {
    (1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn allowed(s: &str) -> bool {
    matches!(s, "/Od"|"/O1"|"/O2"|"/Ox"|"/Os"|"/Ot"|"/Oi"|"/Oi-"|"/Ob0"|"/Ob1"|"/Ob2"|"/Ob3"|
        "/GS"|"/GS-"|"/GR"|"/GR-"|"/EHsc"|"/EHa"|"/MD"|"/MT"|"/W0"|"/W3"|"/W4"|"/WX"|
        "/arch:AVX"|"/GA"|"/fp:fast"|"/fp:precise"|"/fp:strict"|"/Zl"|"/Zc:inline"|
        "/Zc:inline-"|"/Gw"|"/Gw-")
}

// Deliberately support one self-contained translation unit, without includes,
// directives, line splicing, file lookups, assembly, or imported modules. This
// defines a conservative input subset. Isolation is enforced by the OS.
fn self_contained(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= MAX_CANDIDATE
        && s.bytes().all(|b| matches!(b,b'\r'|b'\t'|b'\n'|32..=126))
        && !s.contains(['#','\\'])
        && !["%:", "??", "__pragma", "_Pragma", "__has_include", "__asm", "_asm", "import", "__FILE__",
            "__DATE__", "__TIME__", "__TIMESTAMP__"]
            .iter().any(|x| s.contains(x))
}

fn load(path: &Path) -> Result<Bundle> {
    let base = path.parent().ok_or(CONFIG_ERROR)?;
    let mut input = Vec::new();
    File::open(path).map_err(|_| CONFIG_ERROR)?.take(16*1024*1024+1)
        .read_to_end(&mut input).map_err(|_|CONFIG_ERROR)?;
    if input.len() > 16 * 1024 * 1024 {return Err(CONFIG_ERROR)}
    let c: Config = serde_json::from_slice(&input).map_err(|_| CONFIG_ERROR)?;
    if !slug(&c.project) || !(1..=5000).contains(&c.functions.len()) {return Err(CONFIG_ERROR)}
    let mut hash = Sha256::new();
    hash.update(b"callscope-worker-config-v1");
    hash.update(Sha256::digest(&input));
    let mut targets = BTreeMap::new();
    let mut file = File::open(base.join(c.reference_file)).map_err(|_|CONFIG_ERROR)?;
    if !file.metadata().map_err(|_|CONFIG_ERROR)?.is_file() {return Err(CONFIG_ERROR)}
    let mut total = 0;
    for f in c.functions {
        if !slug(&f.id) || f.symbol.is_empty() || f.symbol.len()>4096 || f.symbol.contains('\0')
            || !(1..=4*1024*1024).contains(&f.bytes) || !(1..=24).contains(&f.flags.len())
            || !f.flags.iter().all(|s|allowed(s)) || f.bindings.contains_key(&f.symbol)
            || f.address.checked_add(f.bytes as u64).is_none() {
            return Err(CONFIG_ERROR);
        }
        total += f.bytes;
        if total > 256*1024*1024 {return Err(CONFIG_ERROR)}
        let mut expected = vec![0u8; f.bytes];
        file.seek(SeekFrom::Start(f.offset)).and_then(|_|file.read_exact(&mut expected)).map_err(|_|CONFIG_ERROR)?;
        hash.update(Sha256::digest(&expected));
        if targets.insert(f.id.clone(), (f, expected)).is_some() {return Err(CONFIG_ERROR)}
    }
    let mut tools = vec![];
    let dir = base.join(c.compiler_dir);
    for name in ["cl.exe","c1xx.dll","c2.dll","1033/clui.dll","mspdb140.dll","msobj140.dll",
        "mspdbcore.dll","msvcp140.dll","msvcp140_atomic_wait.dll","tbbmalloc.dll","vcruntime140.dll",
        "vcruntime140_1.dll","vcruntime140_threads.dll","msvcp140_1.dll","msvcp140_2.dll","concrt140.dll",
        "math.dll","icuuc.dll"] {
        let path=dir.join(name);
        if !path.try_exists().map_err(|_|TOOL_ERROR)? && !matches!(name,"cl.exe"|"c1xx.dll"|"c2.dll"|"1033/clui.dll") {
            continue;
        }
        let data = fs::read(path).map_err(|_|TOOL_ERROR)?;
        hash.update(name.as_bytes());
        hash.update(Sha256::digest(&data));
        tools.push((name,data));
    }
    // Newer back ends import the disassembler at startup. Some older
    // toolchains ship it beside c2 without importing it. Preserve those
    // bundles and their existing pins. Never stage arbitrary import names.
    if tools.iter().any(|(name,bytes)| *name=="c2.dll" &&
        bytes.split(|b|*b==0).any(|field|field.eq_ignore_ascii_case(b"msvcdis140.dll"))) {
        let name="msvcdis140.dll";
        let data=fs::read(dir.join(name)).map_err(|_|"missing compiler backend dependency msvcdis140.dll")?;
        hash.update(name.as_bytes());
        hash.update(Sha256::digest(&data));
        tools.push((name,data));
    }
    Ok(Bundle {origin:c.origin,project:c.project,tools,targets,pin:format!("{:x}",hash.finalize())})
}

/// Every old function must be unchanged, down to its target bytes, and the
/// board, project and compiler must be the same. Returns how many were added.
fn extends(old: &Bundle, new: &Bundle) -> Result<usize> {
    if old.origin != new.origin || old.project != new.project || old.tools != new.tools {
        return Err("the board, project or compiler differs");
    }
    if old.targets.iter().any(|(id, target)| new.targets.get(id) != Some(target)) {
        return Err("a function of the old configuration is missing or changed");
    }
    match new.targets.len() - old.targets.len() {
        0 => Err("the new configuration adds no function"),
        added => Ok(added),
    }
}

fn self_test(tools:&sandbox::Tools, policy:sandbox::Limits) -> Result<()> {
    let limits = sandbox::Limits {
        scratch_volume: policy.scratch_volume,
        scratch_mib: policy.scratch_mib,
        should_stop: policy.should_stop,
        ..sandbox::Limits::default()
    };
    let flags = ["/O2".into(),"/GS-".into(),"/MD".into()];
    let probe = "extern \"C\" int plus_one(int x){return x+1;}";
    let object = match sandbox::probe(tools, &flags, probe, &limits) {
        Ok(sandbox::Compile::Object(bytes)) => bytes,
        Ok(sandbox::Compile::Error(code) | sandbox::Compile::Unexpected(code)) => {
            eprintln!("preflight compiler exit {code:#x}");
            return Err(PREFLIGHT_ERROR)
        }
        Ok(_) => return Err("preflight exceeded a compiler limit"),
        Err(e) => {
            eprintln!("preflight sandbox step failed: {e}");
            return Err(PREFLIGHT_ERROR)
        }
    };
    let status = compare::compare(&object,"plus_one",&[0x8d,0x41,1,0xc3],0,&BTreeMap::new());
    if status != "exact" {
        eprintln!("preflight object comparison: {status}");
        return Err(PREFLIGHT_ERROR);
    }
    Ok(())
}

fn validate(j:&Job,project:&str) -> Result<()> {
    if j.project!=project || !slug(&j.id) || j.token==0 || j.token>9_007_199_254_740_991
        || j.lease.len()!=32 || !j.lease.bytes().all(|b|b.is_ascii_hexdigit())
        || j.source.len()>MAX_CANDIDATE || j.source_sha256!=format!("{:x}",Sha256::digest(j.source.as_bytes())) {
        return Err(PROTOCOL_ERROR);
    }
    Ok(())
}

fn outcome(b:&Bundle,j:&Job,settings:&operator::Settings) -> &'static str {
    let Some((f,expected))=b.targets.get(&j.id) else {return "unsupported"};
    if j.bytes!=f.bytes || !self_contained(&j.source) {return "unsupported"}
    // Rebuild a possible match in a fresh profile. Never run candidate code or
    // accept an object supplied by a contributor.
    for attempt in 0..2 {
        use sandbox::Compile;
        if operator::stop() || settings.busy() {return "paused"}
        let obj = match sandbox::compile(&b.tools,&f.flags,&j.source,&settings.limits()) {
            Ok(Compile::Object(obj)) => obj,
            Ok(Compile::Error(_)) if attempt==0 => return "compile_error",
            Ok(Compile::Error(_) | Compile::Unsupported) => return "unsupported",
            Ok(Compile::Wall) => return "handback",
            Ok(Compile::Cancelled) => return "paused",
            Ok(Compile::Unexpected(code)) => {
                eprintln!("unexpected compiler exit {code:#x}, repeating preflight");
                return if self_test(&b.tools,settings.limits()).is_ok() {"unsupported"} else {"worker_error"};
            }
            Err(_) => return "worker_error",
        };
        let result=compare::compare(&obj,&f.symbol,expected,f.address,&f.bindings);
        if result!="exact" {return if attempt==0 {result} else {"unsupported"}}
    }
    "exact"
}

pub fn run() -> Result<()> {
    let args:Vec<_>=std::env::args().skip(1).collect();
    if matches!(args.as_slice(),[cmd] if cmd=="--help" || cmd=="-h") {
        println!("{USAGE}");return Ok(());
    }
    if let Some([old, new]) = args.strip_prefix(&["extends".to_string()]) {
        let (old, new) = (load(Path::new(old))?, load(Path::new(new))?);
        let added = extends(&old, &new)?;
        println!("{}", json!({"from":old.pin,"pin":new.pin,"added":added,"functions":new.targets.len()}));
        return Ok(());
    }
    let (pin_only,cmd,path,pin)=match args.as_slice() {
        [op,path] if op=="pin" => (true,op,path,""),
        [op,path,pin] if matches!(op.as_str(),"check"|"once"|"run"|"drain") => (false,op,path,pin.as_str()),
        [op,path,pin,_,_] if op=="release" => (false,op,path,pin.as_str()),
        _=>return Err(USAGE),
    };
    let b=load(Path::new(path))?;
    if pin_only {println!("{}",b.pin);return Ok(())}
    if pin!=b.pin {return Err("private target or toolchain pin mismatch")}
    if cmd=="check" {
        let path=Path::new(path);
        let limits=if operator::sidecar(path,".settings.json").try_exists()
            .map_err(|_|"cannot inspect CONFIG.settings.json")? {
            operator::Settings::load(path)?.limits()
        } else {
            sandbox::Limits::default()
        };
        if limits.scratch_volume.is_some() {
            // A previous preflight itself may have died with a full volume.
            operator::reclaim(&limits)?;
        }
        self_test(&b.tools,limits)?;
        println!("isolated compiler and comparator self-test passed");
        return Ok(())
    }
    queue::start(&b,cmd,Path::new(path),&args[3..])
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compiler_inputs_are_bounded() {
        assert!(self_contained("extern \"C\" int f(){return 1;}\r\n"));
        for bad in ["", "#include <x>", "%:include <x>", "__pragma(message(\"x\"))",
                    "\0test", "import x;", "??=include", "a\\\nb", "__TIME__", "__DATE__", "__TIMESTAMP__"] {
            assert!(!self_contained(bad));
        }
        for bad in ["/I.", "/link","@a","/Foalt.obj","/O2 /I.", "/MD\""] {assert!(!allowed(bad))}
    }
    #[test]
    fn an_extension_only_adds_functions() {
        let bundle = |sizes: &[(&str, usize, u8)]| Bundle {
            origin: "https://example.test".into(), project: "demo".into(), tools: vec![("cl.exe", vec![1])],
            targets: sizes.iter().map(|&(id, bytes, fill)| (id.to_string(), (Function {
                id: id.into(), symbol: id.into(), offset: 0, bytes, address: 0, flags: vec!["/O2".into()],
                bindings: BTreeMap::new(),
            }, vec![fill; bytes]))).collect(),
            pin: String::new(),
        };
        let old = bundle(&[("a", 4, 1), ("b", 5, 1)]);
        assert_eq!(extends(&old, &bundle(&[("a", 4, 1), ("b", 5, 1), ("c", 6, 1), ("d", 7, 1)])), Ok(2));
        for wrong in [&[("a", 4, 1), ("b", 5, 1)][..], &[("a", 4, 1), ("c", 5, 1), ("d", 5, 1)],
                      &[("a", 4, 1), ("b", 6, 1), ("c", 5, 1)], &[("a", 4, 1), ("b", 5, 2), ("c", 5, 1)], &[("a", 4, 1)]] {
            assert!(extends(&old, &bundle(wrong)).is_err());
        }
        let mut other = bundle(&[("a", 4, 1), ("b", 5, 1), ("c", 6, 1)]);
        other.targets.get_mut("a").unwrap().0.bindings.insert("x".into(), 1);
        assert!(extends(&old, &other).is_err());
        for change in [|b: &mut Bundle| b.tools[0].1.push(2), |b: &mut Bundle| b.project.push('x'), |b: &mut Bundle| b.origin.push('x')] {
            let mut other = bundle(&[("a", 4, 1), ("b", 5, 1), ("c", 6, 1)]);
            change(&mut other);
            assert!(extends(&old, &other).is_err());
        }
    }
    #[test]
    fn job_cannot_change_identity_or_private_settings() {
        assert!(serde_json::from_str::<Response>("{}").is_err());
        assert!(serde_json::from_str::<Response>(r#"{"job":null}"#).unwrap().job.is_none());
        let mut j=Job{project:"demo".into(),id:"example".into(),token:7,bytes:4,source:"int f();".into(),
            source_sha256:format!("{:x}",Sha256::digest(b"int f();")),lease:"a".repeat(32)};
        assert!(validate(&j,"demo").is_ok());
        assert!(validate(&j,"other").is_err());
        j.source.push(' ');
        assert!(validate(&j,"demo").is_err());
        assert!(serde_json::from_str::<Job>(r#"{"id":"a","flags":["/O2"]}"#).is_err());
    }
}
