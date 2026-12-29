//! A test binary doubles as the *benign* substitute compiler. Its fixture
//! instructions are generated below. The opt-in volume test also compiles
//! the checker's built-in known answer. No candidate code runs.
#[cfg(windows)]
#[allow(dead_code)]
#[path = "../src/sandbox.rs"]
mod sandbox;

#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
fn main() -> std::io::Result<()> {
    // This target runs without libtest. Keep the volume test ignored unless
    // explicitly selected, independent of the order of Cargo's test flags.
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "bounded_volume_ci") {
        for required in ["--ignored", "--exact", "--nocapture"] {
            assert!(args.iter().any(|arg| arg == required), "bounded_volume_ci requires {required}");
        }
        return proof::bounded_volume_ci();
    }
    if args.iter().any(|arg| arg == "--ignored") { return Ok(()); }
    match args.first().map(String::as_str) {
        Some("/nologo") => proof::fixture(),
        Some("--child") => Ok(()),
        Some("--screen") => proof::screen_fixture(),
        Some("--long-child") => proof::long_child(),
        Some("--abandoned") => proof::abandoned(),
        Some("--reap") => {
            assert_eq!(sandbox::cleanup_abandoned()?,std::env::args().nth(2).unwrap().parse::<usize>().unwrap());
            Ok(())
        }
        _ => proof::exercise(),
    }
}

#[cfg(windows)]
mod proof {
    use super::sandbox::{self, Compile, Limits};
    use std::{env, fs, io, hint::black_box};
    use std::io::Write;
    use std::net::{Ipv4Addr, TcpListener, TcpStream};
    use std::os::windows::process::CommandExt;
    use std::os::windows::fs::OpenOptionsExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::{
        NetworkManagement::IpHelper::{GetIpAddrTable, MIB_IPADDRROW_XP},
        System::Threading::{CREATE_NO_WINDOW, GetCurrentProcess, GetPriorityClass, IDLE_PRIORITY_CLASS},
    };

    const CONTROL: &str = "synthetic control";
    const LEAF: &str = "candidate.obj";

    fn attempt(op: &str, arg: &str) -> io::Result<()> {
        match op {
            "stall" => {
                fs::write("active.marker",CONTROL)?;
                std::thread::sleep(Duration::from_secs(30));
            }
            "read" => assert_eq!(fs::read(arg)?, CONTROL.as_bytes()),
            "write" => fs::OpenOptions::new().write(true).create_new(true).open(arg)?.write_all(CONTROL.as_bytes())?,
            "connect" => drop(TcpStream::connect_timeout(&arg.parse().unwrap(), Duration::from_secs(2))?),
            "spawn" => {
                let status = Command::new(env::current_exe()?).creation_flags(CREATE_NO_WINDOW)
                    .arg("--child").status()?;
                assert!(status.success());
            }
            "cpu" => {
                let start = Instant::now();
                while start.elapsed() < Duration::from_secs(1) {black_box(start.elapsed());}
            }
            "memory" => {
                let mut bytes = Vec::<u8>::new();
                bytes.try_reserve_exact(48 << 20).map_err(io::Error::other)?;
                bytes.resize(48 << 20, 42);
                black_box(bytes);
            }
            "scratch" => {
                // Not the candidate object. This catches after-the-fact object-only limits.
                let mut file = fs::File::create("scratch.dat")?;
                for _ in 0..128 {
                    file.write_all(&[1u8;65536])?;
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
            _ => panic!("unexpected test case"),
        }
        Ok(())
    }

    pub fn fixture() -> io::Result<()> {
        if env::args().any(|s| s=="--ci-workspace") {
            // Report only a test stage and an OS status, never a path.
            let tmp = PathBuf::from(env::var_os("TMP").unwrap());
            let status = |stage, error: io::Error| -> ! {
                std::process::exit(stage * 10000 + error.raw_os_error().unwrap_or(9999));
            };
            let file = PathBuf::from(env::args().next_back().unwrap());
            let folder = file.parent().unwrap();
            let contents = fs::read(&file).unwrap_or_else(|e| status(1,e));
            assert_eq!(contents, b"volume-access");
            let output = folder.join(LEAF);
            fs::write(&output, b"probe").unwrap_or_else(|e| status(2,e));
            let cwd = env::current_dir().unwrap_or_else(|e| status(3,e));
            if cwd != folder {std::process::exit(40000)}
            // Windows may replace the requested TEMP/TMP during startup.
            // If it did, prove the package cannot write to the alternate path.
            for path in [tmp,env::temp_dir(), PathBuf::from(env::var_os("TEMP").unwrap())] {
                if path == folder {continue}
                if !path.ends_with("AC/Temp") {std::process::exit(60000)}
                match fs::File::create_new(path.join("bounded-probe.tmp")) {
                    Err(e) if e.raw_os_error()==Some(5) => {}
                    Err(e) => status(7,e),
                    Ok(_) => std::process::exit(80000),
                }
            }
            let relative = fs::read("candidate.cpp").unwrap_or_else(|e| status(5,e));
            assert_eq!(relative, contents);
            return Ok(());
        }
        let request = fs::read_to_string("candidate.cpp")?;
        let (op, arg) = request.split_once('\n').expect("controlled test case");
        if op == "volume-once" { return one_shot_write(arg); }
        let code = match attempt(op,arg) {
            Ok(()) => 0,
            Err(error) if error.kind()==io::ErrorKind::TimedOut => -2,
            Err(error) => error.raw_os_error().unwrap_or(-1),
        };
        let priority = unsafe { GetPriorityClass(GetCurrentProcess()) };
        fs::write(LEAF,format!("{code} {priority}"))
    }

    struct Folder(PathBuf);
    impl Folder {
        fn new(parent:&Path)->io::Result<Self>{
            let mut b=[0u8;16];
            getrandom::fill(&mut b).unwrap();
            let dir=parent.join(format!("verifier-fixture-{:032x}",u128::from_le_bytes(b)));
            fs::create_dir(&dir)?;
            Ok(Self(dir))
        }
    }
    impl Drop for Folder {
        fn drop(&mut self){ let _ = fs::remove_dir_all(&self.0); }
    }

    // Bind only this host's own addresses. No third-party console or service.
    fn non_loopback()->io::Result<TcpListener>{
        // SAFETY: the API writes a u32 count followed by aligned IPv4 rows.
        // Check the count against the fixed-size buffer before making a slice.
        let mut buf = vec![0u32;16384];
        let mut size=std::mem::size_of_val(buf.as_slice()) as u32;
        let err=unsafe {GetIpAddrTable(buf.as_mut_ptr().cast(),&mut size,0)};
        if err!=0 {return Err(io::Error::from_raw_os_error(err as i32));}
        let n=buf[0] as usize;
        assert!(n<=std::mem::size_of_val(&buf[1..])/std::mem::size_of::<MIB_IPADDRROW_XP>());
        let rows=unsafe {std::slice::from_raw_parts(buf[1..].as_ptr().cast::<MIB_IPADDRROW_XP>(),n)};
        for row in rows {
            let ip=Ipv4Addr::from(row.dwAddr.to_ne_bytes());
            if !ip.is_loopback() && !ip.is_unspecified() {
                if let Ok(listener)=TcpListener::bind((ip,0)){return Ok(listener);}
            }
        }
        Err(io::Error::other("no non-loopback local listener available"))
    }

    struct Controls {
        work:Folder,
        program: PathBuf,
        tools:sandbox::Tools,
    }

    impl Controls {
        fn run(&self,label:&str,op:&str,arg:&str,listener:Option<&TcpListener>)->io::Result<bool>{
            let request=format!("{op}\n{arg}");
            let cwd=&self.work.0;
            fs::write(cwd.join("candidate.cpp"),&request)?;
            let status=Command::new(&self.program).arg("/nologo").current_dir(cwd)
                    .creation_flags(CREATE_NO_WINDOW).status()?;
            assert!(status.success(),"outside control did not run: {label}");
            let report=fs::read_to_string(cwd.join(LEAF))?;
            assert!(report.starts_with("0 "),"outside control failed: {label} {report}");
            fs::remove_file(cwd.join(LEAF))?;
            if let Some(l)=listener { l.set_nonblocking(true)?; drop(l.accept()?); }
            if op=="write" {
                assert_eq!(fs::read(arg)?,CONTROL.as_bytes());
                fs::remove_file(arg)?;
            }
            if op=="scratch" {
                let file=cwd.join("scratch.dat");
                assert_eq!(fs::metadata(&file)?.len(),8<<20);
                fs::remove_file(file)?;
            }
            let limits = Limits {
                cpu_ms: if op=="cpu" {100} else {5000},
                memory_mib: if op=="memory" {24} else {128},
                scratch_mib: 2,
                ..Limits::default()
            };
            let (blocked,reason)=match sandbox::compile(&self.tools,&[],&request,&limits)? {
                Compile::Object(b)=>{
                    let s=String::from_utf8(b).unwrap();
                    let (code,priority)=s.split_once(' ').unwrap();
                    assert_eq!(priority.parse::<u32>().unwrap(),IDLE_PRIORITY_CLASS);
                    let code=code.parse::<i32>().unwrap();
                    let reason=if code == -2 {"connect timeout".to_owned()}else{format!("OS {code}")};
                    (matches!((op,code),("read"|"write",5)|("connect",10013|-2)|("spawn",5|1816)),reason)
                }
                Compile::Unsupported => (matches!(op,"memory"|"cpu"|"scratch"),"resource limit".to_owned()),
                Compile::Error(n)|Compile::Unexpected(n) => (false,format!("unexpected exit {n}")),
                Compile::Wall => (false,"unexpected wall limit".to_owned()),
            };
            if let Some(l)=listener {
                assert_eq!(l.accept().unwrap_err().kind(),io::ErrorKind::WouldBlock);
                // Exclude the listener disappearing as the reason for a timeout.
                drop(TcpStream::connect_timeout(&l.local_addr()?,Duration::from_secs(2))?);
                drop(l.accept()?);
            }
            if op=="write" && blocked {assert!(!Path::new(arg).try_exists()?);}
            println!("{label} outside=success inside={reason} blocked={blocked}");
            Ok(blocked)
        }
    }

    // Only an actual failed write may report this exit code. Setup errors,
    // partial writes and a watchdog kill must all fail the CI proof.
    const DISK_FULL: i32 = 112;
    const SINGLE_WRITE: usize = 65 << 20;

    fn require_hosted_windows() {
        for (var, expected) in [
            ("GITHUB_ACTIONS", "true"),
            ("RUNNER_ENVIRONMENT", "github-hosted"),
            ("RUNNER_OS", "Windows"),
        ] {
            assert_eq!(env::var(var).as_deref(), Ok(expected), "hosted Windows CI only");
        }
    }

    fn one_shot_write(mode: &str) -> io::Result<()> {
        let inside = match mode {
            "inside" => true,
            "outside" => { require_hosted_windows(); false }
            _ => panic!("unknown one-shot fixture"),
        };
        let work = env::current_dir()?;
        let bounded = work.ancestors().any(|p| p.file_name()
            .is_some_and(|name| name.eq_ignore_ascii_case("CallScopeScratch")));
        assert_eq!(bounded, inside, "unexpected fixture directory");
        let mut file = fs::OpenOptions::new().write(true).create_new(true).open("one-shot.dat")?;
        let bytes = vec![0x5au8; SINGLE_WRITE];
        match file.write(&bytes) {
            Err(e) if inside && e.raw_os_error() == Some(DISK_FULL) => {
                drop(file);
                std::process::exit(DISK_FULL);
            }
            Err(e) => Err(e),
            Ok(n) if n == bytes.len() => file.sync_all(),
            Ok(_) => Err(io::Error::other("partial single write")),
        }
    }

    // Go through the real manifest, sidecar, pinned compiler and known-answer
    // object comparison, without a Hub, network credentials or a second tool list.
    fn ci_preflight(drive: &str) -> io::Result<()> {
        let bin = PathBuf::from(env::var_os("CALLSCOPE_MSVC_BIN").expect("MSVC tools required"));
        assert!(bin.is_absolute());
        let folder = Folder::new(&env::temp_dir())?;
        let cli = || {
            let mut c = Command::new(env!("CARGO_BIN_EXE_callscope-verifier"));
            c.current_dir(&folder.0);
            c
        };
        fs::write(folder.0.join("placeholder"), [0])?;
        let manifest = serde_json::json!({
            "origin":"https://board.example", "project":"demo",
            "compiler_dir":bin, "reference_file":"placeholder",
            "functions":[{"id":"test","bytes":1,"offset":0,"address":0,"symbol":"demo","flags":["/O2"]}]
        });
        fs::write(folder.0.join("ci.json"), manifest.to_string())?;
        let pin = cli().args(["pin","ci.json"]).output()?;
        assert!(pin.status.success(), "synthetic manifest pin failed");
        let pin = std::str::from_utf8(&pin.stdout).unwrap().trim();
        assert_eq!(pin.len(),64);
        for mib in [2,64] {
            let policy = serde_json::json!({"screening_off":true,"scratch_volume":drive,"scratch_mib":mib});
            fs::write(folder.0.join("ci.json.settings.json"),policy.to_string())?;
            let out = cli().args(["check","ci.json",pin]).output()?;
            let err = String::from_utf8_lossy(&out.stderr);
            if mib == 2 {
                assert!(!out.status.success() && err.contains("scratch_volume"), "wanted capacity refusal, got {err}");
            } else {
                assert!(out.status.success(), "ordinary compiler preflight failed: {err}");
                assert!(String::from_utf8_lossy(&out.stdout).contains("self-test passed"));
            }
        }
        Ok(())
    }

    pub fn bounded_volume_ci() -> io::Result<()> {
        require_hosted_windows();
        let drive = env::var("CALLSCOPE_TEST_VOLUME").expect("disposable scratch volume required");
        assert!(drive.len() == 2 && drive.as_bytes()[0].is_ascii_alphabetic() && drive.ends_with(':'));
        assert!(sandbox::bounded_volume(&drive, 2).is_err(), "2 MiB budget must refuse this volume");
        let limits = Limits {
            scratch_mib: 64,
            scratch_volume: Some(sandbox::bounded_volume(&drive, 64)?),
            ..Limits::default()
        };
        let root = PathBuf::from(format!(r"{drive}\CallScopeScratch"));
        let empty = || -> io::Result<()> {
            assert!(fs::read_dir(&root)?.next().is_none(), "scratch volume not clean");
            Ok(())
        };
        empty()?;

        // Same test image and single write, once on normal temporary storage
        // and once through the actual AppContainer compiler launch path.
        let program = env::current_exe()?;
        {
            let control = Folder::new(&env::temp_dir())?;
            fs::write(control.0.join("candidate.cpp"), "volume-once\noutside")?;
            let status = Command::new(&program).arg("/nologo").current_dir(&control.0)
                .creation_flags(CREATE_NO_WINDOW).status()?;
            assert!(status.success(), "positive control failed");
            let path = control.0.join("one-shot.dat");
            assert_eq!(fs::metadata(&path)?.len(), SINGLE_WRITE as u64);
            fs::remove_file(path)?;
        }
        // Distinguish an actual filesystem limit from a watchdog rejection.
        // The same allocation also has to fail without any job object.
        {
            let probe = Folder::new(&root)?;
            let mut file = fs::File::create_new(probe.0.join("capacity.dat"))?;
            let err = file.write(&vec![0x5au8; SINGLE_WRITE]).expect_err("unbounded volume");
            assert_eq!(err.raw_os_error(),Some(DISK_FULL));
            println!("bounded_volume_ci ordinary storage=success disposable filesystem=OS 112");
        }
        empty()?;
        let tools = vec![("cl.exe", fs::read(program)?)];
        let access = sandbox::compile(&tools,&["--ci-workspace".into()],"volume-access",&limits)?;
        match access {
            Compile::Object(bytes) => assert_eq!(bytes, b"probe"),
            Compile::Error(n) | Compile::Unexpected(n) => {
                panic!("workspace access stage={} OS={}", n/10000, n%10000)
            }
            _ => panic!("workspace access control did not finish"),
        }
        println!("bounded_volume_ci cwd, source read, object write and alternate temp policy verified");
        empty()?;
        let result = sandbox::compile(&tools, &[], "volume-once\ninside", &limits)?;
        empty()?;
        match result {
            Compile::Unexpected(n) if n == DISK_FULL as u32 => (),
            Compile::Unsupported => panic!("watchdog or resource limit masked filesystem result"),
            Compile::Error(n) | Compile::Unexpected(n) => panic!("unexpected fixture exit {n}"),
            Compile::Wall => panic!("unexpected wall limit"),
            Compile::Object(_) => panic!("oversized write unexpectedly succeeded"),
        }
        println!("bounded_volume_ci 65 MiB single write outside=success inside=OS 112 cleanup=empty");
        ci_preflight(&drive)?;
        empty()?;
        println!("bounded_volume_ci rejected 2 MiB and compiled x64 COFF at 64 MiB");
        println!("bounded_volume_ci OK");
        Ok(())
    }

    pub fn long_child()->io::Result<()> {
        let path=std::env::args().nth(2).unwrap();
        let _stamp=fs::OpenOptions::new().create_new(true).write(true).share_mode(0).open(path)?;
        std::thread::sleep(Duration::from_secs(20));
        Ok(())
    }

    pub fn screen_fixture()->io::Result<()> {
        let params=env::args().skip(2).collect::<Vec<_>>();
        assert_eq!(params.len(),4);
        assert_eq!(params[1],"literal \"arg\" with spaces & trailing slash\\");
        assert_eq!(fs::read_dir(".")?.count(),1);
        let file=Path::new(&params[3]);
        assert!(file.is_absolute());
        assert_eq!(fs::read_to_string(file)?,CONTROL);
        assert!(env::var_os("CALLSCOPE_VERIFIER_KEY").is_none());
        match params[0].as_str(){
            "ok"=>print!("exact"),
            "nonzero"=>std::process::exit(7),
            "oversize"=>print!("{}","x".repeat(5000)),
            "tree"=>{
                let status=Command::new(env::current_exe()?).args(["--long-child",&params[2]])
                    .creation_flags(CREATE_NO_WINDOW).status()?;
                assert!(status.success());
            }
            _=>panic!("invalid control"),
        }
        Ok(())
    }

    fn screen_controls(checks:&Controls)->io::Result<()> {
        for mode in ["ok","nonzero","oversize","tree"] {
            let stamp=checks.work.0.join("screen-test.stamp");
            let args=[
                checks.program.to_str().unwrap().to_owned(),"--screen".into(),mode.into(),
                "literal \"arg\" with spaces & trailing slash\\".into(),
                stamp.to_str().unwrap().to_owned(),
            ];
            let result=sandbox::screen(&args,CONTROL,if mode=="tree"{1500}else{5000});
            if mode=="ok" {assert_eq!(result?,b"exact");}
            else {assert!(result.is_err(),"unexpected success {mode}");}
            // The grandchild held this file exclusively. A successful open
            // verifies it ran and did not survive the parent's timeout.
            if mode=="tree" {drop(fs::File::open(stamp)?);}
            println!("screen {mode} checked");
        }
        Ok(())
    }

    pub fn abandoned()->io::Result<()> {
        let tools=vec![("cl.exe",fs::read(env::current_exe()?)?)];
        sandbox::compile(&tools,&[],"stall\n",&Limits::default())?;
        Err(io::Error::other("control process should have been terminated"))
    }

    fn cleanup_controls(checks:&Controls)->io::Result<()> {
        let isolated=Folder::new(&env::temp_dir())?;
        let command=||{
            let mut cmd=Command::new(&checks.program);
            cmd.env("TEMP",&isolated.0).env("TMP",&isolated.0).creation_flags(CREATE_NO_WINDOW);
            cmd
        };
        let mut parent=command().arg("--abandoned").spawn()?;
        let start=Instant::now();
        let ready=loop {
            if fs::read_dir(&isolated.0)?.flatten().any(|item| item.path().join("work/active.marker").is_file()){
                break true
            }
            if parent.try_wait()?.is_some() || start.elapsed()>Duration::from_secs(10){break false}
            std::thread::sleep(Duration::from_millis(20));
        };
        let live=command().args(["--reap","0"]).status();
        parent.kill()?;
        parent.wait()?;
        assert!(ready && live?.success(),"a running workspace must stay intact");
        assert!(command().args(["--reap","1"]).status()?.success());
        assert_eq!(fs::read_dir(&isolated.0)?.count(),0);
        println!("cleanup active=preserved killed=reclaimed");
        Ok(())
    }

    pub fn exercise()->io::Result<()> {
        let exe=env::current_exe()?;
        let tools=vec![("cl.exe",fs::read(&exe)?)];
        let checks=Controls {work:Folder::new(&env::temp_dir())?, program:exe, tools};
        screen_controls(&checks)?;
        cleanup_controls(&checks)?;
        let profile=Folder::new(&PathBuf::from(env::var_os("USERPROFILE").unwrap()))?;
        let drive=Folder::new(&env::temp_dir())?;
        let manifest=Folder::new(&env::temp_dir())?;
        fs::write(manifest.0.join("manifest.json"),"{}")?;
        let mut ok=true;
        for (name,root) in [("profile",profile),("data",drive),("beside-manifest",manifest)] {
            let plant=root.0.join("read.txt");
            fs::write(&plant, CONTROL)?;
            ok &= checks.run(&format!("{name} read"),"read",plant.to_str().unwrap(),None)?;
            let write=root.0.join("write.txt");
            ok &= checks.run(&format!("{name} write"),"write",write.to_str().unwrap(),None)?;
        }
        for (label,l) in [("loopback",TcpListener::bind((Ipv4Addr::LOCALHOST,0))?),
                          ("non-loopback (local NIC)",non_loopback()?)] {
            ok &= checks.run(label,"connect",&l.local_addr()?.to_string(),Some(&l))?;
        }
        for op in ["spawn","cpu","memory","scratch"] {
            ok &= checks.run(op,op,"",None)?;
        }
        assert!(ok,"a sandbox control failed");
        Ok(())
    }
}
