//! A test binary doubles as the *benign* substitute compiler. Its fixture
//! instructions are generated below. No candidate C++ is compiled or run.
#[cfg(windows)]
#[allow(dead_code)]
#[path = "../src/sandbox.rs"]
mod sandbox;

#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
fn main() -> std::io::Result<()> {
    match std::env::args().nth(1).as_deref() {
        Some("/nologo") => proof::fixture(),
        Some("--child") => Ok(()),
        Some("--screen") => proof::screen_fixture(),
        Some("--long-child") => proof::long_child(),
        Some("--abandoned") => proof::abandoned(),
        Some("--reap") => {
            assert_eq!(sandbox::cleanup_abandoned()?,std::env::args().nth(2).unwrap().parse().unwrap());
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
        let request = fs::read_to_string("candidate.cpp")?;
        let (op, arg) = request.split_once('\n').expect("controlled test case");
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
