//! Owner-only policy, kept separate from the reference and compiler pin.
use crate::sandbox;
use serde::Deserialize;
use std::fs::{self,File};
use std::io::{Read,Write};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path,PathBuf};
use std::sync::atomic::{AtomicBool,Ordering};
use windows_sys::Win32::{Foundation::*,System::{Console::*,Diagnostics::ToolHelp::*,Threading::*}};

type Result<T> = std::result::Result<T,&'static str>;
const BAD:&str="invalid or missing CONFIG.settings.json (configure screening or explicitly set screening_off)";
const POLICY_ERROR:&str="cannot store local screening approval";
static STOP:AtomicBool=AtomicBool::new(false);

// Omission retains the watchdog-only mode. An explicit null is a bad
// configuration, never permission to fall back to host temporary storage.
fn drive<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields,default)]
pub struct Settings {
    pub screen_command:Vec<String>,
    pub screening_off:bool,
    pub screen_timeout_ms:u64,
    pub pause_programs:Vec<String>,
    cpu_ms:u64,
    wall_ms:u64,
    memory_mib:usize,
    scratch_mib:usize,
    #[serde(deserialize_with="drive")]
    scratch_volume:Option<String>,
    #[serde(skip)]
    pinned_volume:Option<sandbox::Volume>,
}

impl Default for Settings {
    fn default()->Self {
        let l=sandbox::Limits::default();
        Self {screen_command:vec![],screening_off:false,screen_timeout_ms:120000,
            pause_programs:vec![],cpu_ms:l.cpu_ms,wall_ms:l.wall_ms,
            memory_mib:l.memory_mib,scratch_mib:l.scratch_mib,scratch_volume:None,pinned_volume:None}
    }
}
pub fn sidecar(path:&Path,suffix:&str)->PathBuf{
    let mut name=path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}
impl Settings {
    pub fn load(path:&Path)->Result<Self>{
        let mut data=vec![];
        File::open(sidecar(path,".settings.json")).map_err(|_|BAD)?
            .take(65537).read_to_end(&mut data).map_err(|_|BAD)?;
        if data.len()>65536{return Err(BAD)}
        let mut s:Self=serde_json::from_slice(&data).map_err(|_|BAD)?;
        if s.screen_command.is_empty()!=s.screening_off ||
            s.screen_command.first().is_some_and(|p| !Path::new(p).is_absolute() ||
                !p.to_ascii_lowercase().ends_with(".exe") || p.starts_with(r"\\") || !Path::new(p).is_file()) ||
            s.screen_command.iter().any(|v|v.contains('\0')) ||
            !(1..=3_600_000).contains(&s.screen_timeout_ms) ||
            !(1..=600_000).contains(&s.cpu_ms) || s.wall_ms<=s.cpu_ms || s.wall_ms>3_600_000 ||
            !(8..=8192).contains(&s.memory_mib) || !(1..=4096).contains(&s.scratch_mib) ||
            s.pause_programs.iter().any(|p| p.is_empty() || p.trim()!=p || p.contains(['/', '\\','\0',':']) ||
                !p.to_ascii_lowercase().ends_with(".exe")) {return Err(BAD)}
        s.pinned_volume = s.scratch_volume.as_deref()
            .map(|v| sandbox::bounded_volume(v, s.scratch_mib)).transpose()
            .map_err(|_|"invalid or unavailable scratch_volume in CONFIG.settings.json")?;
        Ok(s)
    }
    pub fn limits(&self)->sandbox::Limits {
        sandbox::Limits{cpu_ms:self.cpu_ms,wall_ms:self.wall_ms,memory_mib:self.memory_mib,scratch_mib:self.scratch_mib,scratch_volume:self.pinned_volume,should_stop:stop}
    }

    pub fn busy(&self)->bool {
        if self.pause_programs.is_empty(){return false}
        // SAFETY: a read-only snapshot is valid until CloseHandle. Fail
        // closed if enumeration is incomplete.
        unsafe {
            let h=CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0);
            if h==INVALID_HANDLE_VALUE{return true}
            let mut row=PROCESSENTRY32W{dwSize:std::mem::size_of::<PROCESSENTRY32W>() as u32,..Default::default()};
            let mut more=Process32FirstW(h,&mut row);
            let mut busy=true;
            while more!=0 {
                let n=row.szExeFile.iter().position(|c|*c==0).unwrap_or(row.szExeFile.len());
                let name=String::from_utf16_lossy(&row.szExeFile[..n]).to_lowercase();
                if self.pause_programs.iter().any(|v|v.to_lowercase()==name){break}
                more=Process32NextW(h,&mut row);
                if more==0 && GetLastError()==ERROR_NO_MORE_FILES{busy=false}
            }
            CloseHandle(h);
            busy
        }
    }
}

pub fn stop()->bool { STOP.load(Ordering::Relaxed) }
unsafe extern "system" fn shutdown(code:u32)->i32 {
    if matches!(code, CTRL_C_EVENT | CTRL_BREAK_EVENT) {
        STOP.store(true,Ordering::Relaxed);
        return 1;
    }
    0
}
pub fn start(path:&Path)->Result<File>{
    // The exclusive handle also guards cleanup of an interrupted run. The
    // empty file survives a crash, the lock does not.
    let lock=File::options().create(true).truncate(false).write(true).share_mode(0)
        .open(sidecar(path,".running")).map_err(|_|"cannot lock this checker configuration")?;
    unsafe {
        if SetPriorityClass(GetCurrentProcess(),BELOW_NORMAL_PRIORITY_CLASS)==0 {
            return Err("cannot lower verifier priority")
        }
        if SetConsoleCtrlHandler(Some(shutdown),1)==0 && GetLastError()!=ERROR_INVALID_HANDLE {
            return Err("cannot register verifier stop handler")
        }
    }
    Ok(lock)
}

// Recover profile links before their target directories. The individual
// owner locks protect live jobs, including those on a different config.
pub fn reclaim(limits: &sandbox::Limits) -> Result<()> {
    sandbox::cleanup_abandoned().map_err(|_|"could not reclaim abandoned verifier scratch")?;
    limits.cleanup_bounded().map_err(|_|"could not reclaim abandoned bounded scratch")
}

pub fn approval(path:&Path,pin:&str,token:u64,hash:&str)->PathBuf {
    sidecar(path,".approvals").join(format!("{pin}-{token}-{hash}"))
}
pub fn approve(file:&Path)->Result<()>{
    fs::create_dir_all(file.parent().ok_or(POLICY_ERROR)?).map_err(|_|POLICY_ERROR)?;
    if approved(file){return Ok(())}
    let mut handle=File::create_new(file).map_err(|_|POLICY_ERROR)?;
    handle.write_all(b"approved\n").and_then(|_|handle.sync_all()).map_err(|_|POLICY_ERROR)
}
pub fn approved(file:&Path)->bool{
    fs::read(file).is_ok_and(|v|v==b"approved\n")
}
pub fn verdict(output:&[u8],hash:&str)->Option<&'static str>{
    let line=output.strip_suffix(b"\r\n").or_else(||output.strip_suffix(b"\n")).unwrap_or(output);
    ["pass","hold"].into_iter().find(|word|line==format!("{word} {hash}").as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scratch_policy_rejects_null_and_preserves_omission() {
        assert!(serde_json::from_str::<Settings>(r#"{"scratch_volume":null}"#).is_err());
        assert!(serde_json::from_str::<Settings>("{}").unwrap().scratch_volume.is_none());
        assert_eq!(serde_json::from_str::<Settings>(r#"{"scratch_volume":"X:"}"#)
            .unwrap().scratch_volume.as_deref(),Some("X:"));
    }
    #[test]
    fn screen_result_is_exactly_one_bound_line(){
        assert_eq!(verdict(b"pass abc\r\n","abc"),Some("pass"));
        assert_eq!(verdict(b"hold abc","abc"),Some("hold"));
        for v in ["","pass  abc","PASS abc","pass abc\n\n","pass xyz","\npass abc","hold abc ","hold abc\npass abc"]{
            assert_eq!(verdict(v.as_bytes(),"abc"),None);
        }
    }
}
