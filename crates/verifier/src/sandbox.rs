//! Each compile gets a new capability-free AppContainer, a read-only tool directory,
//! a low-integrity scratch directory, and an atomic single-process Windows job.
//! The host only reads candidate.obj after the compiler has terminated.
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read};
use std::mem::{size_of, size_of_val};
use std::os::windows::{ffi::OsStrExt,fs::{MetadataExt,OpenOptionsExt}};
use std::path::{Path,PathBuf};
use std::ptr::{null,null_mut};
use windows_sys::Win32::{
    Foundation::*, Security::{Authorization::*, Isolation::*, *},
    Storage::FileSystem::*,
    System::{JobObjects::*, Threading::*},
};

pub type Tools = Vec<(&'static str,Vec<u8>)>;
type Result<T> = io::Result<T>;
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
        if unsafe {DeleteAppContainerProfile(self.1.as_ptr())} < 0 {
            return Err(io::Error::other("profile cleanup failed"));
        }
        self.1.clear();
        Ok(())
    }
    fn new(name:&str)->Result<Self>{
        let mut p=null_mut();
        let label=wide(name);
        let hr=unsafe{CreateAppContainerProfile(label.as_ptr(),label.as_ptr(),label.as_ptr(),null(),0,&mut p)};
        if hr<0 || p.is_null() {return Err(io::Error::other("AppContainer SID unavailable"))}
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
    fn new()->Result<Self>{
        let mut n=0;
        unsafe {InitializeProcThreadAttributeList(null_mut(),2,0,&mut n);}
        if n==0 {return Err(io::Error::last_os_error())}
        let mut mem=vec![0usize;n.div_ceil(size_of::<usize>())];
        unsafe {check(InitializeProcThreadAttributeList(mem.as_mut_ptr().cast(),2,0,&mut n))?;}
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

fn launch(sid:&Sid,root:&Path,tmp:&Path,flags:&[String])->Result<u32>{
    // Only compile-time allowlisted switches reach this command line. There
    // are no inherited handles, user-supplied file names, shell, or response files.
    let executable=wide(root.join("cl.exe"));
    let cwd=wide(tmp);
    let mut command=wide(format!("\"{}\" /nologo /c /Gy /X {} /Focandidate.obj candidate.cpp",root.join("cl.exe").display(),flags.join(" ")));
    let win=std::env::var("SystemRoot").map_err(io::Error::other)?;
    let user=std::env::var("USERPROFILE").map_err(io::Error::other)?;
    let env=wide(format!("APPDATA={user}\\AppData\\Roaming\0LOCALAPPDATA={user}\\AppData\\Local\0PATH={};{}\\System32\0SystemRoot={win}\0TEMP={}\0TMP={}\0USERPROFILE={user}\0VSCMD_SKIP_SENDTELEMETRY=1\0",
        root.display(),win,tmp.display(),tmp.display()));
    // SAFETY: all UTF-16 buffers are terminated, handles are unique RAII
    // owners, attributes point to live stack values until CreateProcessW.
    unsafe {
        let h=CreateJobObjectW(null(),null());
        if h.is_null(){return Err(io::Error::last_os_error())}
        let job=Handle(h);
        let mut limits=JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE|JOB_OBJECT_LIMIT_ACTIVE_PROCESS|
            JOB_OBJECT_LIMIT_JOB_MEMORY|JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
        limits.BasicLimitInformation.ActiveProcessLimit=1;
        limits.JobMemoryLimit=512*1024*1024;
        check(SetInformationJobObject(job.0,JobObjectExtendedLimitInformation,
            std::ptr::from_ref(&limits).cast(),size_of_val(&limits) as u32))?;
        let caps=SECURITY_CAPABILITIES{AppContainerSid:sid.0,..Default::default()};
        let mut attrs=Attributes::new()?;
        attrs.set(PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,&caps)?;
        attrs.set(PROC_THREAD_ATTRIBUTE_JOB_LIST,&job.0)?;
        let mut startup=STARTUPINFOEXW::default();
        startup.StartupInfo.cb=size_of_val(&startup) as u32;
        startup.lpAttributeList=attrs.0.as_mut_ptr().cast();
        let mut pi=PROCESS_INFORMATION::default();
        check(CreateProcessW(executable.as_ptr(),command.as_mut_ptr(),null(),null(),0,
            CREATE_SUSPENDED|CREATE_NO_WINDOW|CREATE_UNICODE_ENVIRONMENT|EXTENDED_STARTUPINFO_PRESENT,
            env.as_ptr().cast(),cwd.as_ptr(),&startup.StartupInfo,&mut pi))?;
        let process=Child(pi.hProcess,job.0);
        let thread=Handle(pi.hThread);
        let mut raw=null_mut();
        check(OpenProcessToken(process.0,TOKEN_QUERY,&mut raw))?;
        let token=Handle(raw);
        {
            let mut value=0u32;
            let mut len=0;
            check(GetTokenInformation(token.0,TokenIsAppContainer,std::ptr::from_mut(&mut value).cast(),4,&mut len))?;
            if value!=1 || len!=4{return Err(io::Error::other("unconfirmed AppContainer token"))}
        }
        if ResumeThread(thread.0)!=1 {return Err(io::Error::other("could not start compiler"))}
        if WaitForSingleObject(process.0,15_000)!=WAIT_OBJECT_0{
            return Err(io::Error::other("compiler time limit"));
        }
        let mut code=0;
        check(GetExitCodeProcess(process.0,&mut code))?;
        Ok(code)
    }
}

pub fn compile(tools:&Tools,flags:&[String],source:&str)->Result<Option<Vec<u8>>>{
    let mut random=[0u8;16]; getrandom::fill(&mut random).map_err(|_|io::Error::other("random unavailable"))?; let name=format!("CallScope.Verifier.{:032x}",u128::from_le_bytes(random));
    let mut sid=Sid::new(&name)?;
    let root=std::env::temp_dir().join(name);
    sid.directory(&root,false)?;
    let mut guard=Scratch(root.clone());
    let work=root.join("work");
    sid.directory(&work,true)?;
    fs::create_dir(root.join("1033"))?;
    for (name,data) in tools { fs::write(root.join(name),data)?; }
    fs::write(work.join("candidate.cpp"),source)?;
    let rc=launch(&sid,&root,&work,flags)?;
    let result=match rc{
        0=>{
            let file=fs::OpenOptions::new().read(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(work.join("candidate.obj"))?;
            let meta=file.metadata()?;
            if !meta.is_file() || meta.file_attributes()&FILE_ATTRIBUTE_REPARSE_POINT != 0 || meta.len()>4*1024*1024{
                return Err(io::Error::other("invalid output"));
            }
            let mut bytes=Vec::new();
            file.take(4*1024*1024+1).read_to_end(&mut bytes)?;
            if bytes.len() as u64!=meta.len(){return Err(io::Error::other("unstable output"))}
            Some(bytes)
        },
        1|2=>None,
        code=>return Err(io::Error::other(format!("compiler unavailable ({code:#x})"))),
    };
    // Surface cleanup failures on the normal path. Drop also covers early exits.
    guard.cleanup()?;
    sid.cleanup()?;
    Ok(result)
}
