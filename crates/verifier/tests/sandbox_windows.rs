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
        Some("--bounded-stall") => proof::bounded_stall(),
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
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::{
        NetworkManagement::IpHelper::{GetIpAddrTable, MIB_IPADDRROW_XP},
        Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT,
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

    // The runner supplies its own Packages directory in the synthetic request.
    // Check AC/Temp explicitly even on hosts where Windows leaves TMP unchanged.
    fn package_ac(packages: &str) -> io::Result<PathBuf> {
        let compiler = env::current_exe()?;
        let name = compiler.parent().unwrap().file_name().unwrap();
        assert!(name.to_string_lossy().starts_with("CallScope.Verifier."));
        Ok(Path::new(packages).join(name).join("AC"))
    }

    fn denied_elsewhere(dir: &Path, temp: &Path) -> io::Result<()> {
        match fs::File::create_new(dir.join("_CL_unexpected.tmp")) {
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {}
            Err(e) => return Err(e),
            Ok(_) => std::process::exit(80000),
        }
        for child in fs::read_dir(dir)? {
            let path = child?.path();
            if path.as_os_str().eq_ignore_ascii_case(temp.as_os_str()) { continue; }
            let meta = fs::symlink_metadata(&path)?;
            if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(io::Error::other("unexpected profile redirection"));
            }
            if meta.is_dir() { denied_elsewhere(&path, temp)?; }
        }
        Ok(())
    }

    const STAMP: &str = "_CL_active.tmp";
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
            let packages = std::str::from_utf8(&contents).unwrap().strip_prefix("volume-access\n").unwrap();
            let ac = package_ac(packages).unwrap_or_else(|e| status(6,e));
            let temp = ac.join("Temp");
            let output = folder.join(LEAF);
            fs::write(&output, b"probe").unwrap_or_else(|e| status(2,e));
            let cwd = env::current_dir().unwrap_or_else(|e| status(3,e));
            if cwd != folder {std::process::exit(40000)}
            // A C1083-style denial must fail the test. Each intermediate must
            // be readable through the verified working directory as well.
            let routes = [tmp, env::temp_dir(), PathBuf::from(env::var_os("TEMP").unwrap()), temp.clone()];
            for (i, path) in routes.iter().enumerate() {
                let name = format!("_CL_{i}.tmp");
                let mut out = fs::File::create_new(path.join(&name)).unwrap_or_else(|e| status(7,e));
                out.write_all(CONTROL.as_bytes()).unwrap_or_else(|e| status(8,e));
                drop(out);
                let copy = fs::read(folder.join(name)).unwrap_or_else(|e| status(9,e));
                assert_eq!(copy, CONTROL.as_bytes());
            }
            denied_elsewhere(&ac, &temp).unwrap_or_else(|e| status(10,e));
            let relative = fs::read("candidate.cpp").unwrap_or_else(|e| status(5,e));
            assert!(relative == contents);
            return Ok(());
        }
        let request = fs::read_to_string("candidate.cpp")?;
        let (op, arg) = request.split_once('\n').expect("controlled test case");
        if op == "volume-once" { return one_shot_write(arg); }
        if op == "volume-stall" {
            let _live = fs::OpenOptions::new().write(true).create_new(true).share_mode(0).open("held")?;
            fs::write(package_ac(arg)?.join("Temp").join(STAMP), CONTROL)?;
            std::thread::sleep(Duration::from_secs(30));
            return Err(io::Error::other("stalled job survived"));
        }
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
                Compile::Cancelled => (false,"unexpected cancellation".to_owned()),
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
        let work = env::current_dir()?;
        let (inside, dir, name) = match mode {
            "inside" => (true, work.clone(), "one-shot.dat"),
            "outside" => { require_hosted_windows(); (false, work.clone(), "one-shot.dat") }
            _ => {
                let packages = mode.strip_prefix("temp\n").expect("unknown one-shot fixture");
                (true, package_ac(packages)?.join("Temp"), "_CL_full.tmp")
            }
        };
        let bounded = work.ancestors().any(|p| p.file_name()
            .is_some_and(|name| name.eq_ignore_ascii_case("CallScopeScratch")));
        assert_eq!(bounded, inside, "unexpected fixture directory");
        let mut file = fs::File::create_new(dir.join(name))?;
        assert!(work.join(name).is_file(), "write did not reach the bounded directory");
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
    fn ci_preflight(drive: &str, prior_temp: &Path) -> io::Result<()> {
        let bin = PathBuf::from(env::var_os("CALLSCOPE_MSVC_BIN").expect("MSVC tools required"));
        assert!(bin.is_absolute());
        let folder = Folder::new(&env::temp_dir())?;
        let cli = || {
            let mut c = Command::new(env!("CARGO_BIN_EXE_callscope-verifier"));
            c.current_dir(&folder.0).env("TMP", prior_temp).env("TEMP", prior_temp);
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

    fn hosted_volume() -> io::Result<(String, Limits)> {
        require_hosted_windows();
        let drive = env::var("CALLSCOPE_TEST_VOLUME").expect("disposable scratch volume required");
        assert!(drive.len() == 2 && drive.as_bytes()[0].is_ascii_alphabetic() && drive.ends_with(':'));
        assert!(sandbox::bounded_volume(&drive, 2).is_err(), "2 MiB budget must refuse this volume");
        let limits = Limits {
            scratch_mib: 64,
            scratch_volume: Some(sandbox::bounded_volume(&drive, 64)?),
            ..Limits::default()
        };
        Ok((drive, limits))
    }

    fn packages_root() -> PathBuf {
        PathBuf::from(env::var_os("LOCALAPPDATA").unwrap()).join("Packages")
    }

    pub fn bounded_stall() -> io::Result<()> {
        let (_, mut limits) = hosted_volume()?;
        let mode = env::args().nth(2).unwrap();
        match mode.as_str() {
            "timeout" => limits.wall_ms = 4_000,
            "cancel" => limits.should_stop = || env::temp_dir().join("cancel").is_file(),
            "kill" | "restart" => {}
            _ => panic!("unexpected interruption"),
        }
        let tools = vec![("cl.exe", fs::read(env::current_exe()?)?)];
        let input = format!("volume-stall\n{}", packages_root().display());
        let outcome = sandbox::compile(&tools, &[], &input, &limits)?;
        assert!(matches!((mode.as_str(), outcome),
            ("timeout", Compile::Wall) | ("cancel", Compile::Cancelled)),
            "unexpected compiler interruption outcome");
        Ok(())
    }

    fn interrupted(root: &Path, limits: &Limits, mode: &str) -> io::Result<()> {
        // Keep the unbounded workspace and its owner marker isolated too.
        let isolated = Folder::new(&env::temp_dir())?;
        let exe = env::current_exe()?;
        let command = || {
            let mut c = Command::new(&exe);
            c.env("TEMP", &isolated.0).env("TMP", &isolated.0).creation_flags(CREATE_NO_WINDOW);
            c
        };
        // Stop a stalled compiler even on an early error or failed assertion.
        struct Running(std::process::Child);
        impl Drop for Running {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let mut running = Running(command().args(["--bounded-stall", mode]).spawn()?);
        let parent = &mut running.0;
        let start = Instant::now();
        let work = loop {
            if let Some(dir) = fs::read_dir(root)?.flatten().map(|e|e.path())
                .find(|p| p.is_dir() && fs::read(p.join(STAMP)).is_ok_and(|v| v == CONTROL.as_bytes())) {
                break dir;
            }
            assert!(parent.try_wait()?.is_none(), "compiler never signalled startup");
            if start.elapsed() > Duration::from_secs(12) {
                return Err(io::Error::other("timed out waiting for compiler"));
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let job = fs::read_dir(&isolated.0)?.flatten().find(|e| e.path().join("cl.exe").is_file())
            .ok_or_else(|| io::Error::other("missing compiler workspace"))?;
        let temp = packages_root().join(job.file_name()).join("AC/Temp");
        let junction = || fs::symlink_metadata(&temp).is_ok_and(|m|
            m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0);
        assert!(junction(), "compiler temp was not redirected");
        if mode == "cancel" {
            let cancel = isolated.0.join("cancel");
            fs::File::create_new(&cancel)?;
            assert!(parent.wait()?.success(), "cancel did not stop the compiler");
            fs::remove_file(cancel)?;
        } else if mode == "timeout" {
            assert!(parent.wait()?.success(), "timeout did not stop the compiler");
        } else {
            // Neither cleanup path may disturb a running job.
            let live = command().args(["--reap","0"]).status();
            let sweep = limits.cleanup_bounded();
            let preserved = junction() && work.join(STAMP).is_file();
            parent.kill()?;
            parent.wait()?;
            assert!(live?.success() && sweep.is_ok() && preserved);
            // Wait for KILL_ON_JOB_CLOSE to release the compiler's exclusive file.
            let start = Instant::now();
            while let Err(e) = fs::File::open(work.join("held")) {
                if e.raw_os_error() != Some(32) || start.elapsed() > Duration::from_secs(5) {
                    return Err(e);
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(junction(), "expected abandoned compiler temp junction");
            if mode == "restart" {
                // No manual sweep. A fresh CLI check must reclaim both
                // abandoned roots before the known-answer compile.
                ci_preflight(&env::var("CALLSCOPE_TEST_VOLUME").unwrap(), &isolated.0)?;
            } else {
                assert!(command().args(["--reap","1"]).status()?.success());
                // Profile cleanup must leave the still-existing destination
                // untouched. Reclaim bounded storage separately below.
                assert_eq!(fs::read(work.join(STAMP))?, CONTROL.as_bytes());
            }
        }
        assert!(matches!(fs::symlink_metadata(&temp), Err(e) if e.kind() == io::ErrorKind::NotFound));
        if mode == "kill" { limits.cleanup_bounded()?; }
        assert!(fs::read_dir(&isolated.0)?.next().is_none());
        assert!(fs::read_dir(root)?.next().is_none());
        Ok(())
    }

    pub fn bounded_volume_ci() -> io::Result<()> {
        let (drive, limits) = hosted_volume()?;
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
        let source = format!("volume-access\n{}", packages_root().display());
        let access = sandbox::compile(&tools,&["--ci-workspace".into()],&source,&limits)?;
        match access {
            Compile::Object(bytes) => assert_eq!(bytes, b"probe"),
            Compile::Error(n) | Compile::Unexpected(n) => {
                panic!("workspace access stage={} OS={}", n/10000, n%10000)
            }
            _ => panic!("workspace access control did not finish"),
        }
        println!("bounded_volume_ci cwd, source read, object write and alternate temp policy verified");
        println!("bounded_volume_ci TEMP TMP _CL_ writes verified");
        empty()?;
        let result = sandbox::compile(&tools, &[], "volume-once\ninside", &limits)?;
        empty()?;
        match result {
            Compile::Unexpected(n) if n == DISK_FULL as u32 => (),
            Compile::Unsupported => panic!("watchdog or resource limit masked filesystem result"),
            Compile::Error(n) | Compile::Unexpected(n) => panic!("unexpected fixture exit {n}"),
            Compile::Wall => panic!("unexpected wall limit"),
            Compile::Cancelled => panic!("unexpected cancellation"),
            Compile::Object(_) => panic!("oversized write unexpectedly succeeded"),
        }
        println!("bounded_volume_ci 65 MiB single write outside=success inside=OS 112 cleanup=empty");
        let source = format!("volume-once\ntemp\n{}", packages_root().display());
        let result = sandbox::compile(&tools, &[], &source, &limits)?;
        assert!(matches!(result, Compile::Unexpected(n) if n == DISK_FULL as u32),
            "expected OS disk full while writing compiler intermediate");
        empty()?;
        println!("bounded_volume_ci _CL_ single write OS 112");
        interrupted(&root, &limits, "cancel")?;
        println!("bounded_volume_ci explicit cancellation cleanup verified");
        interrupted(&root, &limits, "timeout")?;
        interrupted(&root, &limits, "kill")?;
        println!("bounded_volume_ci timeout and hard kill cleanup verified");
        println!("bounded_volume_ci stale link removed without traversal");
        interrupted(&root, &limits, "restart")?;
        println!("bounded_volume_ci check after kill reclaimed both workspaces");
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
        let cancel = Limits { should_stop: || true, ..Limits::default() };
        assert!(matches!(sandbox::compile(&checks.tools, &[], "stall\n", &cancel)?, Compile::Cancelled));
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
