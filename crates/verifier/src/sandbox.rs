//! Each compile gets a new capability-free AppContainer, a read-only tool directory,
//! a low-integrity scratch directory, and an atomic single-process Windows job.
//! The host only reads candidate.obj after the compiler has terminated.
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read};
use std::mem::{size_of, size_of_val};
use std::os::windows::io::AsRawHandle;
use std::os::windows::{ffi::OsStrExt,fs::{MetadataExt,OpenOptionsExt}};
use std::path::{Path,PathBuf};
use std::ptr::{null,null_mut};
use windows_sys::Win32::{
    Foundation::*, Security::{Authorization::*, Isolation::*, *},
    Storage::FileSystem::*,
    System::{
        IO::{CreateIoCompletionPort, GetQueuedCompletionStatus},
        JobObjects::*, Threading::*,
        SystemServices::{JOB_OBJECT_MSG_END_OF_JOB_TIME, JOB_OBJECT_MSG_JOB_MEMORY_LIMIT},
    },
};

pub type Tools = Vec<(&'static str,Vec<u8>)>;
type Result<T> = io::Result<T>;

#[derive(Clone, Copy)]
pub struct Limits {
    pub cpu_ms: u64,
    pub wall_ms: u64,
    pub memory_mib: usize,
    pub scratch_mib: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self { cpu_ms: 15_000, wall_ms: 90_000, memory_mib: 512, scratch_mib: 64 }
    }
}

pub enum Compile {
    Object(Vec<u8>),
    Error(u32),
    Unsupported,
    Wall,
    Unexpected(u32),
}

// Include the failed step and OS status only, never file paths or source text.
fn stage<T>(label: &'static str, result: Result<T>) -> Result<T> {
    result.map_err(|error| match error.raw_os_error() {
        Some(n) => io::Error::other(format!("{label} failed (OS {n})")),
        None => io::Error::other(format!("{label} failed ({:?})", error.kind())),
    })
}
fn wide(s:impl AsRef<OsStr>)->Vec<u16> {
    s.as_ref().encode_wide().chain([0]).collect()
}
fn check(ok:i32)->Result<()>{
    if ok==0 {Err(io::Error::last_os_error())}else{Ok(())}
}
struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self){ unsafe {CloseHandle(self.0);} }
}
struct Local(HLOCAL);
impl Drop for Local {fn drop(&mut self){unsafe{LocalFree(self.0);}}}
struct Sid(PSID,Vec<u16>);
impl Drop for Sid {
    fn drop(&mut self) {
        unsafe { FreeSid(self.0); }
        if !self.1.is_empty() {let _=self.cleanup();}
    }
}

impl Sid {
    fn cleanup(&mut self) -> Result<()> {
        // Called once the compiler, process/thread and token handles have closed.
        let hr = unsafe {DeleteAppContainerProfile(self.1.as_ptr())};
        if hr < 0 {
            return Err(io::Error::other(format!("profile cleanup failed ({hr:#x})")));
        }
        self.1.clear();
        Ok(())
    }
    fn new(name:&str)->Result<Self>{
        let mut p=null_mut();
        let label=wide(name);
        let hr=unsafe{CreateAppContainerProfile(label.as_ptr(),label.as_ptr(),label.as_ptr(),null(),0,&mut p)};
        if hr<0 || p.is_null() {return Err(io::Error::other(format!("AppContainer profile creation failed ({hr:#x})")))}
        Ok(Self(p,label))
    }
    fn directory(&self,path:&Path,writable:bool)->Result<()>{
        // The SID is OS-generated. Everything allocated by the conversion APIs
        // remains alive for CreateDirectoryW and is released by Local.
        unsafe {
            let mut p=null_mut();
            check(ConvertSidToStringSidW(self.0,&mut p))?;
            let _p=Local(p.cast());
            let mut len=0;
            while *p.add(len)!=0 {len+=1;}
            let sid=String::from_utf16(std::slice::from_raw_parts(p,len)).map_err(io::Error::other)?;
            let rights=if writable {"0x1301bf"}else{"0x1200a9"};
            let label=if writable {"S:(ML;OICI;NW;;;LW)"}else{""};
            let owner=owner_sid()?;
            let sd=wide(format!("D:P(A;OICI;FA;;;{owner})(A;OICI;FA;;;SY)(A;OICI;{rights};;;{sid}){label}"));
            let mut desc=null_mut();
            check(ConvertStringSecurityDescriptorToSecurityDescriptorW(sd.as_ptr(),1,&mut desc,null_mut()))?;
            let _desc=Local(desc);
            let sa=SECURITY_ATTRIBUTES{nLength:size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor:desc,bInheritHandle:0};
            check(CreateDirectoryW(wide(path).as_ptr(),&sa))
        }
    }
}

fn owner_sid()->Result<String>{
    unsafe {
        let mut raw=null_mut();
        check(OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&mut raw))?;
        let token=Handle(raw);
        let mut b=[0usize;64]; let mut used=0;
        check(GetTokenInformation(token.0,TokenUser,b.as_mut_ptr().cast(),size_of_val(&b) as u32,&mut used))?;
        let mut p=null_mut();
        check(ConvertSidToStringSidW((*(b.as_ptr().cast::<TOKEN_USER>())).User.Sid,&mut p))?;
        let _p=Local(p.cast());
        let mut n=0;
        while *p.add(n)!=0 {n+=1;}
        String::from_utf16(std::slice::from_raw_parts(p,n)).map_err(io::Error::other)
    }
}
struct Scratch(PathBuf);
impl Scratch {
    fn cleanup(&mut self) -> Result<()> {
        fs::remove_dir_all(&self.0)?;
        self.0.clear();
        Ok(())
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        if !self.0.as_os_str().is_empty() {let _=self.cleanup();}
    }
}

// Failures during token inspection or resume must also release the profile.
struct Child(HANDLE,HANDLE);
impl Drop for Child {
    fn drop(&mut self) {
        unsafe {
            if WaitForSingleObject(self.0,0)!=WAIT_OBJECT_0 {
                TerminateJobObject(self.1,1);
                WaitForSingleObject(self.0,2000);
            }
            CloseHandle(self.0);
        }
    }
}

struct Attributes(Vec<usize>);
impl Attributes{
    fn new(count:u32)->Result<Self>{
        let mut n=0;
        unsafe {InitializeProcThreadAttributeList(null_mut(),count,0,&mut n);}
        if n==0 {return Err(io::Error::last_os_error())}
        let mut mem=vec![0usize;n.div_ceil(size_of::<usize>())];
        unsafe {check(InitializeProcThreadAttributeList(mem.as_mut_ptr().cast(),count,0,&mut n))?;}
        Ok(Self(mem))
    }
    // SAFETY: caller retains each value until the attribute list is dropped.
    unsafe fn set<T>(&mut self,k:u32,v:&T)->Result<()>{
        check(UpdateProcThreadAttribute(self.0.as_mut_ptr().cast(),0,k as usize,
            std::ptr::from_ref(v).cast(),size_of_val(v),null_mut(),null()))
    }
}
impl Drop for Attributes {
    fn drop(&mut self){unsafe{DeleteProcThreadAttributeList(self.0.as_mut_ptr().cast())}}
}


// A CPU ceiling belongs to the entire job. The kernel enforces user time.
// Sampling job accounting adds kernel time and also classifies fast exits.
enum Exit {
    Code(u32),
    Resource,
    Wall,
}

fn job_port(job: HANDLE) -> Result<Handle> {
    // SAFETY: port and job remain open throughout the bounded wait.
    unsafe {
        let h = CreateIoCompletionPort(INVALID_HANDLE_VALUE, null_mut(), 0, 1);
        if h.is_null() {
            return Err(io::Error::last_os_error());
        }
        let port = Handle(h);
        let info = JOBOBJECT_ASSOCIATE_COMPLETION_PORT {
            CompletionKey: job,
            CompletionPort: port.0,
        };
        check(SetInformationJobObject(job, JobObjectAssociateCompletionPortInformation,
            std::ptr::from_ref(&info).cast(), size_of_val(&info) as u32))?;
        Ok(port)
    }
}

fn exhausted(job: HANDLE, port: HANDLE, cpu_ticks: i64) -> Result<bool> {
    // SAFETY: fixed-size accounting buffer, dedicated job-only port. The
    // payload is an opaque PID here. It is never dereferenced as OVERLAPPED.
    unsafe {
        let mut info=JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        check(QueryInformationJobObject(job, JobObjectBasicAccountingInformation,
            std::ptr::from_mut(&mut info).cast(), size_of_val(&info) as u32, null_mut()))?;
        if info.TotalUserTime.saturating_add(info.TotalKernelTime) >= cpu_ticks {
            return Ok(true);
        }
        loop {
            let mut key=0;
            let mut message=0;
            let mut payload=null_mut();
            if GetQueuedCompletionStatus(port, &mut message, &mut key, &mut payload, 0) == 0 {
                let err=io::Error::last_os_error();
                if err.raw_os_error()==Some(WAIT_TIMEOUT as i32) {return Ok(false)}
                return Err(err);
            }
            if key == job as usize && matches!(message,
                JOB_OBJECT_MSG_END_OF_JOB_TIME | JOB_OBJECT_MSG_JOB_MEMORY_LIMIT) {
                return Ok(true);
            }
        }
    }
}

fn run_bounded(process:&Child, port:&Handle, cpu_ticks:i64, wall_ms:u64) -> Result<Exit> {
    let start=std::time::Instant::now();
    let budget=std::time::Duration::from_millis(wall_ms);
    loop {
        let delay=budget.saturating_sub(start.elapsed()).as_millis().min(25) as u32;
        let status=unsafe {WaitForSingleObject(process.0, delay)};
        if stage("job accounting",exhausted(process.1,port.0,cpu_ticks))? {
            return Ok(Exit::Resource);
        }
        match status {
            WAIT_TIMEOUT if start.elapsed() >= budget => return Ok(Exit::Wall),
            WAIT_TIMEOUT => continue,
            WAIT_OBJECT_0 => {
                let mut code=0;
                stage("compiler exit status",unsafe{check(GetExitCodeProcess(process.0,&mut code))})?;
                if matches!(code, 0xc0000017 | 0xc000012d) { return Ok(Exit::Resource); }
                return Ok(Exit::Code(code));
            }
            _=>return Err(io::Error::other("compiler wait failed")),
        }
    }
}

struct ProbeLog {
    _input: fs::File,
    _output: fs::File,
    handles: [HANDLE;2],
}

impl ProbeLog {
    fn new(root: &Path) -> Result<Self> {
        let input=fs::File::open("NUL")?;
        let output=fs::File::create(root.join("self-test.txt"))?;
        let handles=[input.as_raw_handle(),output.as_raw_handle()];
        for h in handles {
            unsafe {check(SetHandleInformation(h,HANDLE_FLAG_INHERIT,HANDLE_FLAG_INHERIT))?;}
        }
        Ok(Self { _input:input, _output:output, handles })
    }
}

fn probe_diagnostic(root:&Path) -> Option<String> {
    let mut raw=Vec::new();
    fs::File::open(root.join("self-test.txt")).ok()?.take(8192).read_to_end(&mut raw).ok()?;
    // Only the diagnostic identifier from the built-in self-test. Never print
    // arbitrary text from cl, file paths, app-container identities or flags.
    let token=raw.split(|b| !b.is_ascii_alphanumeric()).find(|word| {
        word.len()==5 && matches!(word[0],b'C'|b'D') && word[1..].iter().all(u8::is_ascii_digit)
    })?;
    let id=String::from_utf8(token.to_vec()).ok()?;
    for component in ["c1xx.dll","c2.dll","clui.dll","cl.exe"] {
        if raw.windows(component.len()).any(|field|field.eq_ignore_ascii_case(component.as_bytes())) {
            return Some(format!("{id} ({component})"))
        }
    }
    Some(id)
}

fn launch(sid:&Sid,root:&Path,tmp:&Path,flags:&[String],budget:&Limits,diagnose:bool)->Result<Exit>{
    let cpu_ticks=i64::try_from(budget.cpu_ms).ok()
        .and_then(|n|n.checked_mul(10_000)).filter(|&n|n>0)
        .ok_or_else(||io::Error::other("invalid CPU budget"))?;
    let job_bytes=budget.memory_mib.checked_mul(1<<20).filter(|&n|n>0)
        .ok_or_else(||io::Error::other("invalid memory budget"))?;
    if budget.wall_ms==0 || budget.scratch_mib==0 {
        return Err(io::Error::other("invalid wall or scratch budget"));
    }
    // Only compile-time allowlisted switches reach this command line. No
    // inherited handles for submissions. No shell, response file or remote path.
    let executable=wide(root.join("cl.exe"));
    let cwd=wide(tmp);
    let mut command=wide(format!("\"{}\" /nologo /c /Gy /X {} /Focandidate.obj candidate.cpp",root.join("cl.exe").display(),flags.join(" ")));
    let win=std::env::var("SystemRoot").map_err(|_|io::Error::other("SystemRoot unavailable"))?;
    let user=std::env::var("USERPROFILE").map_err(|_|io::Error::other("USERPROFILE unavailable"))?;
    let env=wide(format!("APPDATA={user}\\AppData\\Roaming\0LOCALAPPDATA={user}\\AppData\\Local\0PATH={};{}\\System32\0SystemRoot={win}\0TEMP={}\0TMP={}\0USERPROFILE={user}\0VSCMD_SKIP_SENDTELEMETRY=1\0",
        root.display(),win,tmp.display(),tmp.display()));
    // SAFETY: all UTF-16 buffers are terminated, handles are unique RAII
    // owners, attributes point to live stack values until CreateProcessW.
    unsafe {
        let h=CreateJobObjectW(null(),null());
        if h.is_null(){return stage("job creation", Err(io::Error::last_os_error()))}
        let job=Handle(h);
        let port=stage("job completion port",job_port(job.0))?;
        let mut limits=JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE|JOB_OBJECT_LIMIT_ACTIVE_PROCESS|
            JOB_OBJECT_LIMIT_JOB_MEMORY|JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION|JOB_OBJECT_LIMIT_JOB_TIME;
        limits.BasicLimitInformation.ActiveProcessLimit=1;
        limits.BasicLimitInformation.PerJobUserTimeLimit=cpu_ticks;
        limits.JobMemoryLimit=job_bytes;
        stage("job limits",check(SetInformationJobObject(job.0,JobObjectExtendedLimitInformation,
            std::ptr::from_ref(&limits).cast(),size_of_val(&limits) as u32)))?;
        let caps=SECURITY_CAPABILITIES{AppContainerSid:sid.0,..Default::default()};
        let capture=if diagnose {Some(stage("probe log", ProbeLog::new(root))?)}else{None};
        let mut attrs=stage("startup attributes",Attributes::new(if diagnose {3}else{2}))?;
        stage("compiler capabilities",attrs.set(PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,&caps))?;
        stage("compiler job",attrs.set(PROC_THREAD_ATTRIBUTE_JOB_LIST,&job.0))?;
        let mut startup=STARTUPINFOEXW::default();
        startup.StartupInfo.cb=size_of_val(&startup) as u32;
        startup.lpAttributeList=attrs.0.as_mut_ptr().cast();
        if let Some(log) = &capture {
            stage("probe log handles",attrs.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST,&log.handles))?;
            startup.StartupInfo.dwFlags=STARTF_USESTDHANDLES;
            startup.StartupInfo.hStdInput=log.handles[0];
            startup.StartupInfo.hStdOutput=log.handles[1];
            startup.StartupInfo.hStdError=log.handles[1];
        }
        let mut pi=PROCESS_INFORMATION::default();
        stage("compiler creation",check(CreateProcessW(executable.as_ptr(),command.as_mut_ptr(),null(),null(),i32::from(diagnose),
            CREATE_SUSPENDED|CREATE_NO_WINDOW|CREATE_UNICODE_ENVIRONMENT|EXTENDED_STARTUPINFO_PRESENT|BELOW_NORMAL_PRIORITY_CLASS,
            env.as_ptr().cast(),cwd.as_ptr(),&startup.StartupInfo,&mut pi)))?;
        let process=Child(pi.hProcess,job.0);
        let thread=Handle(pi.hThread);
        let mut raw=null_mut();
        stage("compiler token",check(OpenProcessToken(process.0,TOKEN_QUERY,&mut raw)))?;
        let token=Handle(raw);
        {
            let mut value=0u32;
            let mut len=0;
            stage("compiler token inspection",check(GetTokenInformation(token.0,TokenIsAppContainer,std::ptr::from_mut(&mut value).cast(),4,&mut len)))?;
            if value!=1 || len!=4{return Err(io::Error::other("unconfirmed AppContainer token"))}
        }
        if ResumeThread(thread.0)!=1 {return stage("compiler resume",Err(io::Error::last_os_error()))}
        run_bounded(&process,&port,cpu_ticks,budget.wall_ms)
    }
}

pub fn compile(tools:&Tools, flags:&[String], source:&str, limits:&Limits)->Result<Compile> {
    compile_inner(tools,flags,source,limits,false)
}

// This entry point is exclusively for the built-in known-answer preflight.
pub fn probe(tools:&Tools, flags:&[String], source:&str, limits:&Limits)->Result<Compile> {
    compile_inner(tools,flags,source,limits,true)
}

fn read_object(work:&Path)->Result<Compile> {
    const MAX_OBJECT: u64=4*1024*1024;
    let file=fs::OpenOptions::new().read(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(work.join("candidate.obj"))?;
    let meta=file.metadata()?;
    if !meta.is_file() || meta.file_attributes()&FILE_ATTRIBUTE_REPARSE_POINT != 0 || meta.len()>MAX_OBJECT {
        return Ok(Compile::Unsupported);
    }
    let mut bytes=Vec::new();
    file.take(MAX_OBJECT+1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != meta.len() {return Ok(Compile::Unsupported)}
    Ok(Compile::Object(bytes))
}

fn compile_inner(tools:&Tools,flags:&[String],source:&str,limits:&Limits,diagnose:bool)->Result<Compile>{
    let mut random=[0u8;16];
    getrandom::fill(&mut random).map_err(|_|io::Error::other("random unavailable"))?;
    let name=format!("CallScope.Verifier.{:032x}",u128::from_le_bytes(random));
    let mut sid=Sid::new(&name)?;
    let root=std::env::temp_dir().join(name);
    stage("tool directory ACL",sid.directory(&root,false))?;
    let mut guard=Scratch(root.clone());
    let work=root.join("work");
    stage("work directory ACL",sid.directory(&work,true))?;
    stage("resource directory",fs::create_dir(root.join("1033")))?;
    for (name,data) in tools {stage("compiler staging",fs::write(root.join(name),data))?;}
    stage("source staging",fs::write(work.join("candidate.cpp"),source))?;
    let exit=launch(&sid,&root,&work,flags,limits,diagnose)?;
    if diagnose && !matches!(exit,Exit::Code(0)) {
        if let Some(code)=probe_diagnostic(&root) {
            eprintln!("compiler probe diagnostic {code}");
        }
    }
    let result=match exit {
        Exit::Code(0) => stage("read compiler object",read_object(&work))?,
        Exit::Code(code @ (1 | 2)) => Compile::Error(code),
        Exit::Code(code) => Compile::Unexpected(code),
        Exit::Resource => Compile::Unsupported,
        Exit::Wall => Compile::Wall,
    };
    // Surface cleanup failures on the normal path. Drop also covers early exits.
    stage("scratch cleanup",guard.cleanup())?;
    sid.cleanup()?;
    Ok(result)
}
