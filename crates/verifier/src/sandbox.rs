//! Each compile gets a new capability-free AppContainer, a read-only tool directory,
//! a low-integrity scratch directory, and an atomic single-process Windows job.
//! The host only reads candidate.obj after the compiler has terminated.
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read, Write};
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
        JobObjects::*, Threading::*, Pipes::{CreatePipe, PeekNamedPipe},
        SystemServices::{JOB_OBJECT_MSG_END_OF_JOB_TIME, JOB_OBJECT_MSG_JOB_MEMORY_LIMIT, JOB_OBJECT_MSG_NOTIFICATION_LIMIT},
    },
};

#[path = "scratch.rs"]
mod scratch;
pub use scratch::{bounded_volume, Volume};

pub type Tools = Vec<(&'static str,Vec<u8>)>;
type Result<T> = io::Result<T>;

#[derive(Clone, Copy)]
pub struct Limits {
    pub cpu_ms: u64,
    pub wall_ms: u64,
    pub memory_mib: usize,
    pub scratch_mib: usize,
    pub scratch_volume: Option<Volume>,
}

impl Default for Limits {
    fn default() -> Self {
        Self { cpu_ms: 15_000, wall_ms: 90_000, memory_mib: 512, scratch_mib: 64, scratch_volume: None }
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
    fn directory_security(&self,writable:bool)->Result<Local>{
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
            Ok(Local(desc))
        }
    }
    fn directory(&self,path:&Path,writable:bool)->Result<()>{
        let desc=self.directory_security(writable)?;
        unsafe {
            let sa=SECURITY_ATTRIBUTES{nLength:size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor:desc.0,bInheritHandle:0};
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
const COMPILER: &str = "CallScope.Verifier.";
const SCREEN: &str = "CallScope.Screen.";
const BOUNDED: &str = "CallScope.Scratch.";

// Windows replaces the supplied TMP/TEMP with the new package's AC/Temp
// during AppContainer startup. In bounded mode that second directory must
// not be writable by the package. Restrict only the freshly created profile,
// by handle, and keep it open without delete sharing until the child exits.
impl Sid {
    fn restrict_package_temp(&self) -> Result<fs::File> {
        use windows_sys::Win32::System::Com::CoTaskMemFree;
        use std::os::windows::ffi::OsStringExt;
        let invalid = || io::Error::other("unexpected compiler profile directory");
        let name = String::from_utf16(&self.1[..self.1.len()-1]).map_err(|_|invalid())?;
        if !name.starts_with(COMPILER) {return Err(invalid())}
        // SAFETY: the SID belongs to this newly created, unique profile. Copy
        // the returned NUL-terminated directory before releasing the OS buffer.
        let ac = unsafe {
            let mut s = null_mut();
            check(ConvertSidToStringSidW(self.0, &mut s))?;
            let _s = Local(s.cast());
            let mut path = null_mut();
            if GetAppContainerFolderPath(s, &mut path) < 0 || path.is_null() {
                return Err(invalid());
            }
            let mut n=0;
            while *path.add(n)!=0 {n+=1;}
            let dir=std::ffi::OsString::from_wide(std::slice::from_raw_parts(path,n));
            CoTaskMemFree(path.cast());
            PathBuf::from(dir)
        };
        let profile=ac.parent().ok_or_else(invalid)?;
        if !ac.is_absolute() || !ac.ends_with("AC") ||
            !profile.file_name().is_some_and(|p|p.eq_ignore_ascii_case(&name)) {
            return Err(invalid());
        }
        let temp=ac.join("Temp");
        for path in [profile, &ac, &temp] {
            let meta=fs::symlink_metadata(path)?;
            if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(invalid());
            }
        }
        // SetSecurityInfo needs to read the current ACL as well as write
        // the protected DACL. Never change ownership or enable privileges.
        let dir=stage("open package temp", fs::File::options()
            .access_mode(WRITE_DAC | READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE).open(&temp))?;
        if dir.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || fs::read_dir(&temp)?.next().is_some() {
            return Err(invalid());
        }
        let desc=self.directory_security(false)?;
        // SAFETY: the handle and descriptor remain valid until the ACL is set.
        unsafe {
            let (mut present,mut defaulted,mut acl)=(0,0,null_mut());
            check(GetSecurityDescriptorDacl(desc.0,&mut present,&mut acl,&mut defaulted))?;
            if present==0 || acl.is_null() {return Err(invalid())}
            let code=SetSecurityInfo(dir.as_raw_handle(),SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION|PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),null_mut(),acl,null());
            if code!=ERROR_SUCCESS {
                return stage("protect package temp", Err(io::Error::from_raw_os_error(code as i32)));
            }
        }
        Ok(dir)
    }
}

// The marker outlives a hard kill. Its exclusive handle prevents another
// checker starting up at the same time from removing a live job.
struct Owner {
    name: String,
    marker: PathBuf,
    lock: fs::File,
}

impl Owner {
    fn claim(prefix: &str) -> Result<Self> {
        Self::claim_at(prefix, &std::env::temp_dir())
    }
    fn claim_at(prefix: &str, dir: &Path) -> Result<Self> {
        let mut random=[0u8;16];
        getrandom::fill(&mut random).map_err(|_|io::Error::other("random unavailable"))?;
        let name=format!("{prefix}{:032x}",u128::from_le_bytes(random));
        let marker=dir.join(format!("{name}.owner"));
        let mut lock=fs::OpenOptions::new().write(true).create_new(true).share_mode(0).open(&marker)?;
        lock.write_all(format!("v1\n{}\n{name}", owner_sid()?).as_bytes())?;
        lock.sync_data()?;
        Ok(Self {name,marker,lock})
    }
    fn finish(self) -> Result<()> {
        drop(self.lock);
        match fs::remove_file(self.marker) {
            Err(e) if e.kind()==io::ErrorKind::NotFound=>Ok(()),
            result=>result,
        }
    }
}

pub fn cleanup_abandoned()->Result<usize>{
    cleanup_in(&std::env::temp_dir(), false)
}

impl Limits {
    fn scratch_root(&self) -> Result<Option<PathBuf>> {
        self.scratch_volume.map(|v| v.root(self.scratch_mib)).transpose()
    }

    pub fn check_scratch(&self) -> Result<()> {
        self.scratch_root().map(|_| ())
    }

    pub fn cleanup_bounded(&self) -> Result<()> {
        if let Some(root) = self.scratch_root()? {
            cleanup_in(&root, true)?;
        }
        Ok(())
    }
}

fn cleanup_in(temp: &Path, bounded: bool) -> Result<usize> {
    let mut count=0;
    let sid=owner_sid()?;
    for item in fs::read_dir(temp)? {
        let item=item?;
        let file=item.file_name();
        let Some(name)=file.to_str().and_then(|s|s.strip_suffix(".owner")) else {continue};
        let suffix = if bounded {
            name.strip_prefix(BOUNDED)
        } else {
            name.strip_prefix(COMPILER).or_else(||name.strip_prefix(SCREEN))
        };
        let Some(suffix) = suffix else {continue};
        if suffix.len()!=32 || !suffix.bytes().all(|b|b.is_ascii_digit() || matches!(b,b'a'..=b'f')) {continue}
        let marker=item.path();
        let lock=match fs::OpenOptions::new().read(true).share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&marker) {
            Ok(f)=>f,
            Err(e) if matches!(e.raw_os_error(), Some(2|3|32))=>continue,
            Err(e)=>return Err(e),
        };
        let metadata=lock.metadata()?;
        if !metadata.is_file() || metadata.file_attributes()&FILE_ATTRIBUTE_REPARSE_POINT!=0 {continue}
        let mut body=Vec::new();
        (&lock).take(512).read_to_end(&mut body)?;
        if body!=format!("v1\n{sid}\n{name}").as_bytes(){continue}
        let root=temp.join(name);
        match fs::symlink_metadata(&root){
            Ok(m) if m.is_dir() && m.file_attributes()&FILE_ATTRIBUTE_REPARSE_POINT==0 =>fs::remove_dir_all(root)?,
            Ok(_)=>continue,
            Err(e) if e.kind()==io::ErrorKind::NotFound=>{},
            Err(e)=>return Err(e)
        }
        if name.starts_with(COMPILER) {
            // The kill may have occurred before profile creation or just after deletion.
            let hr=unsafe{DeleteAppContainerProfile(wide(name).as_ptr())};
            if hr<0 && !matches!(hr as u32,0x80070002|0x80070003|0x80070490) {
                return Err(io::Error::other(format!("stale profile cleanup failed ({hr:#x})")));
            }
        }
        Owner {name:name.to_owned(),marker,lock}.finish()?;
        count+=1;
    }
    Ok(count)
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

// Job I/O notifications bound cumulative writes even for temporary files
// already deleted. Keep some headroom for in-flight writes. This is an
// active watchdog, not a transactional filesystem quota.
fn write_guard(job: HANDLE, mib: usize) -> Result<u64> {
    let bytes=(mib as u64).checked_mul(1<<20).ok_or_else(||io::Error::other("scratch budget overflow"))?;
    let watermark=bytes-(bytes/4).min(1<<20);
    let info=JOBOBJECT_NOTIFICATION_LIMIT_INFORMATION{
        IoWriteBytesLimit: watermark,
        LimitFlags: JOB_OBJECT_LIMIT_JOB_WRITE_BYTES,
        ..Default::default()
    };
    unsafe {check(SetInformationJobObject(job, JobObjectNotificationLimitInformation,
        std::ptr::from_ref(&info).cast(), size_of_val(&info) as u32))?;}
    Ok(watermark)
}

fn oversized(work:&Path,mut bytes:u64) -> Result<bool> {
    for (idx,item) in fs::read_dir(work)?.enumerate() {
        let entry=item?;
        let meta=entry.metadata()?;
        // Ordinary single-file compiles require a flat scratch directory.
        if idx>=256 || !meta.is_file() || meta.file_attributes()&FILE_ATTRIBUTE_REPARSE_POINT!=0
            || meta.len()>bytes {return Ok(true)}
        bytes-=meta.len();
    }
    Ok(false)
}

fn exhausted(job: HANDLE, port: HANDLE, cpu_ticks: i64, write_limit:u64, delay:u32) -> Result<bool> {
    // SAFETY: fixed-size accounting buffer, dedicated job-only port. The
    // payload is an opaque PID here. It is never dereferenced as OVERLAPPED.
    unsafe {
        let mut delay=delay;
        loop {
            let mut key=0;
            let mut message=0;
            let mut payload=null_mut();
            if GetQueuedCompletionStatus(port, &mut message, &mut key, &mut payload, delay) == 0 {
                let err=io::Error::last_os_error();
                if err.raw_os_error()==Some(WAIT_TIMEOUT as i32) {break}
                return Err(err);
            }
            if key == job as usize && matches!(message,
                JOB_OBJECT_MSG_END_OF_JOB_TIME | JOB_OBJECT_MSG_JOB_MEMORY_LIMIT | JOB_OBJECT_MSG_NOTIFICATION_LIMIT) {
                return Ok(true);
            }
            delay=0;
        }
        let mut info=JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION::default();
        check(QueryInformationJobObject(job, JobObjectBasicAndIoAccountingInformation,
            std::ptr::from_mut(&mut info).cast(), size_of_val(&info) as u32, null_mut()))?;
        Ok(info.BasicInfo.TotalUserTime.saturating_add(info.BasicInfo.TotalKernelTime)>=cpu_ticks
            || info.IoInfo.WriteTransferCount>=write_limit)
    }
}

fn run_bounded(process:&Child, port:&Handle, cpu_ticks:i64, wall_ms:u64, scratch:&Path, write_limit:u64) -> Result<Exit> {
    let start=std::time::Instant::now();
    let budget=std::time::Duration::from_millis(wall_ms);
    loop {
        let delay=budget.saturating_sub(start.elapsed()).as_millis().min(if write_limit < 8<<20 {4} else {25}) as u32;
        if stage("job accounting",exhausted(process.1,port.0,cpu_ticks,write_limit,delay))?
            || stage("scratch accounting",oversized(scratch,write_limit))? {
            return Ok(Exit::Resource);
        }
        let status=unsafe {WaitForSingleObject(process.0, 0)};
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
    for component in ["Permission denied","No such file or directory","Access is denied",
        "c1xx.dll","c2.dll","clui.dll","cl.exe","candidate.cpp","candidate.obj","temporary file"] {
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
    let alias = stage("verified compiler directory", budget.scratch_volume
        .map(|v| v.compiler_path(tmp, budget.scratch_mib)).transpose())?;
    let compiler_dir = alias.as_ref().map_or(tmp, |(path, _guard)| path.as_path());
    let _profile_temp = if alias.is_some() {
        Some(sid.restrict_package_temp()?)
    } else { None };
    let cwd=wide(compiler_dir);
    let files = if alias.is_some() {
        // Resolve both I/O paths explicitly on the verified volume.
        format!(r#"/Fo"{}" "{}""#, compiler_dir.join("candidate.obj").display(),
            compiler_dir.join("candidate.cpp").display())
    } else {
        "/Focandidate.obj candidate.cpp".to_owned()
    };
    let mut command=wide(format!("\"{}\" /nologo /c /Gy /X {} {files}",root.join("cl.exe").display(),flags.join(" ")));
    let win=std::env::var("SystemRoot").map_err(|_|io::Error::other("SystemRoot unavailable"))?;
    let user=std::env::var("USERPROFILE").map_err(|_|io::Error::other("USERPROFILE unavailable"))?;
    let env=wide(format!("APPDATA={user}\\AppData\\Roaming\0LOCALAPPDATA={user}\\AppData\\Local\0PATH={};{}\\System32\0SystemRoot={win}\0TEMP={}\0TMP={}\0USERPROFILE={user}\0VSCMD_SKIP_SENDTELEMETRY=1\0",
        root.display(),win,compiler_dir.display(),compiler_dir.display()));
    // SAFETY: all UTF-16 buffers are terminated, handles are unique RAII
    // owners, attributes point to live stack values until CreateProcessW.
    unsafe {
        let h=CreateJobObjectW(null(),null());
        if h.is_null(){return stage("job creation", Err(io::Error::last_os_error()))}
        let job=Handle(h);
        let port=stage("job completion port",job_port(job.0))?;
        let write_limit=stage("job write budget",write_guard(job.0,budget.scratch_mib))?;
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
            CREATE_SUSPENDED|CREATE_NO_WINDOW|CREATE_UNICODE_ENVIRONMENT|EXTENDED_STARTUPINFO_PRESENT|IDLE_PRIORITY_CLASS,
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
        if let Some(volume) = budget.scratch_volume {
            stage("compiler directory recheck", volume.compiler_path(tmp, budget.scratch_mib))?;
        }
        if ResumeThread(thread.0)!=1 {return stage("compiler resume",Err(io::Error::last_os_error()))}
        run_bounded(&process,&port,cpu_ticks,budget.wall_ms,tmp,write_limit)
    }
}

// Quote for CommandLineToArgvW / MSVCRT. No shell is involved.
fn quote(value:&str)->Result<String>{
    if value.contains('\0') {return Err(io::Error::other("invalid screening argument"))}
    let mut out=String::from("\"");
    let mut slashes=0;
    for ch in value.chars() {
        if ch=='\\' {slashes+=1;continue;}
        let count=if ch=='"' {2*slashes+1} else {slashes};
        out.extend(std::iter::repeat_n('\\',count));
        slashes=0;
        out.push(ch);
    }
    out.extend(std::iter::repeat_n('\\',2*slashes));
    out.push('"');
    Ok(out)
}

fn screen_output(pipe: HANDLE, bytes: &mut Vec<u8>)->Result<()> {
    let mut chunk=[0u8;4096];
    loop {
        let mut available=0;
        // SAFETY: only this thread reads the anonymous pipe. A peek before
        // each read keeps a quiet or partial writer from blocking the timeout.
        unsafe {
            if PeekNamedPipe(pipe,null_mut(),0,null_mut(),&mut available,null_mut())==0 {
                let e=io::Error::last_os_error();
                if e.raw_os_error()==Some(ERROR_BROKEN_PIPE as i32) {return Ok(())}
                return Err(e);
            }
            if available==0 { return Ok(()) }
            if (available as usize)>chunk.len()-bytes.len(){
                return Err(io::Error::other("screen output exceeded limit"));
            }
            let mut n=0;
            check(ReadFile(pipe,chunk.as_mut_ptr(),available,&mut n,null_mut()))?;
            if n==0 {return Ok(())}
            bytes.extend_from_slice(&chunk[..n as usize]);
        }
    }
}

// Keep the owner-selected screener separate from the compiler sandbox.
// No inherited environment, console, secret or shell. Even grandchildren
// join the job at creation. Close/terminate it on every exit.
fn screen_job(command:&[String],source:&Path,timeout_ms:u64)->Result<Vec<u8>>{
    let Some(exe)=command.first() else {return Err(io::Error::other("empty screen command"))};
    let path=Path::new(exe);
    if timeout_ms==0 || !path.is_absolute() || !path.extension().is_some_and(|ext|ext.eq_ignore_ascii_case("exe")) {
        return Err(io::Error::other("screening requires an absolute executable and positive timeout"));
    }
    let dir=source.parent().ok_or_else(||io::Error::other("missing screen directory"))?;
    let mut args=command.iter().map(|arg|quote(arg)).collect::<Result<Vec<_>>>()?;
    args.push(quote(source.to_str().ok_or_else(||io::Error::other("invalid screen directory"))?)?);
    let mut line=wide(args.join(" "));
    let win=std::env::var("SystemRoot").map_err(|_|io::Error::other("missing system directory"))?;
    let env=wide(format!("PATH={win}\\System32\0SystemRoot={win}\0TEMP={0}\0TMP={0}\0WINDIR={win}\0",dir.display()));
    let input=fs::File::open("NUL")?;
    let error=fs::File::create("NUL")?;
    // SAFETY: all startup handles, attribute addresses and UTF-16 buffers
    // live through process creation. Only the three standard handles pass.
    unsafe {
        let raw=CreateJobObjectW(null(),null());
        if raw.is_null(){return Err(io::Error::last_os_error())}
        let job=Handle(raw);
        let mut limits=JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE|JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
        check(SetInformationJobObject(job.0,JobObjectExtendedLimitInformation,
            std::ptr::from_ref(&limits).cast(),size_of_val(&limits) as u32))?;
        let (mut read,mut write)=(null_mut(),null_mut());
        check(CreatePipe(&mut read,&mut write,null(),4096))?;
        let read=Handle(read);
        let write=Handle(write);
        let handles=[input.as_raw_handle(), write.0, error.as_raw_handle()];
        for h in handles {check(SetHandleInformation(h,HANDLE_FLAG_INHERIT,HANDLE_FLAG_INHERIT))?;}
        let mut attrs=Attributes::new(2)?;
        attrs.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST,&handles)?;
        attrs.set(PROC_THREAD_ATTRIBUTE_JOB_LIST,&job.0)?;
        let mut startup=STARTUPINFOEXW::default();
        startup.StartupInfo.cb=size_of_val(&startup) as u32;
        startup.lpAttributeList=attrs.0.as_mut_ptr().cast();
        startup.StartupInfo.dwFlags=STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput=handles[0];
        startup.StartupInfo.hStdOutput=handles[1];
        startup.StartupInfo.hStdError=handles[2];
        let mut pi=PROCESS_INFORMATION::default();
        check(CreateProcessW(wide(exe).as_ptr(),line.as_mut_ptr(),null(),null(),1,
            CREATE_NO_WINDOW|CREATE_UNICODE_ENVIRONMENT|EXTENDED_STARTUPINFO_PRESENT|BELOW_NORMAL_PRIORITY_CLASS,
            env.as_ptr().cast(),wide(dir).as_ptr(),&startup.StartupInfo,&mut pi))?;
        let child=Child(pi.hProcess,job.0);
        let _thread=Handle(pi.hThread);
        drop(write);
        let mut stdout=Vec::new();
        let start=std::time::Instant::now();
        let timeout=std::time::Duration::from_millis(timeout_ms);
        let result=loop{
            let delay=timeout.saturating_sub(start.elapsed()).as_millis().min(20) as u32;
            let status=WaitForSingleObject(child.0,delay);
            if let Err(e)=screen_output(read.0,&mut stdout){break Err(e)}
            match status {
                WAIT_OBJECT_0 => {
                    let mut code=0;
                    check(GetExitCodeProcess(child.0,&mut code))?;
                    if code!=0 {break Err(io::Error::other("screen exited unsuccessfully"))}
                    break Ok(stdout)
                }
                WAIT_TIMEOUT if start.elapsed()>=timeout => break Err(io::Error::new(io::ErrorKind::TimedOut,"screen timed out")),
                WAIT_TIMEOUT=>continue,
                _=>break Err(io::Error::last_os_error()),
            }
        };
        check(TerminateJobObject(job.0,1))?;
        // A signaled parent does not prove its descendants are gone.
        let deadline=std::time::Instant::now()+std::time::Duration::from_secs(2);
        loop {
            let mut info=JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
            check(QueryInformationJobObject(job.0,JobObjectBasicAccountingInformation,
                std::ptr::from_mut(&mut info).cast(),size_of_val(&info) as u32,null_mut()))?;
            if info.ActiveProcesses==0 {break}
            if std::time::Instant::now()>=deadline{return Err(io::Error::other("screen cleanup timed out"))}
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        result
    }
}

pub fn screen(command:&[String], source:&str, timeout_ms:u64)->Result<Vec<u8>>{
    let owner=stage("screen workspace",Owner::claim(SCREEN))?;
    let root=std::env::temp_dir().join(&owner.name);
    stage("screen directory",fs::create_dir(&root))?;
    let mut guard=Scratch(root.clone());
    let path=root.join("candidate.cpp");
    let result=stage("screen input",fs::write(&path,source))
        .and_then(|()|stage("screen process",screen_job(command,&path,timeout_ms)));
    stage("screen cleanup",guard.cleanup())?;
    stage("screen marker cleanup",owner.finish())?;
    result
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
    let bounded = stage("bounded scratch validation", limits.scratch_root())?;
    let owner=stage("compiler workspace", Owner::claim(COMPILER))?;
    let mut sid=Sid::new(&owner.name)?;
    let root=std::env::temp_dir().join(&owner.name);
    stage("tool directory ACL",sid.directory(&root,false))?;
    let mut guard=Scratch(root.clone());
    // Keep the read-only tools outside the compiler's allocation budget.
    // The owned marker and writable directory share the pinned volume.
    let external = stage("bounded scratch claim", bounded.as_deref()
        .map(|dir| Owner::claim_at(BOUNDED, dir)).transpose())?;
    let work = match &external {
        Some(o) => o.marker.with_extension(""),
        None => root.join("work"),
    };
    stage("work directory ACL",sid.directory(&work,true))?;
    let mut work_guard = external.as_ref().map(|_| Scratch(work.clone()));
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
    if let (Some(mut dir), Some(marker)) = (work_guard.take(), external) {
        stage("bounded scratch cleanup", dir.cleanup())?;
        stage("bounded scratch marker cleanup", marker.finish())?;
    }
    stage("scratch cleanup",guard.cleanup())?;
    sid.cleanup()?;
    stage("workspace marker cleanup",owner.finish())?;
    Ok(result)
}
