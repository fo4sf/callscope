//! Windows can replace both temp variables with AC\Temp at process startup.
//! Give MSVC a writable view of the same bounded job directory through that
//! name. No shell, drive-letter lookup, or other writable fallback.
use super::{check, scratch, stage, wide, Local, Sid, COMPILER};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Result};
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use windows_sys::Win32::{
    Foundation::*,
    Security::{Authorization::*, Isolation::*, *},
    Storage::FileSystem::*,
    System::{
        Com::CoTaskMemFree,
        Ioctl::{FSCTL_DELETE_REPARSE_POINT, FSCTL_SET_REPARSE_POINT},
        SystemServices::IO_REPARSE_TAG_MOUNT_POINT,
        IO::DeviceIoControl,
    },
};

fn invalid() -> io::Error {
    io::Error::other("unexpected compiler profile directory")
}

// Only called for a freshly created profile or a validated, unlocked owner
// marker. Never take a package path or a link destination from marker text.
fn package_dir(sid: PSID, name: &str) -> Result<PathBuf> {
    if !name.starts_with(COMPILER) {
        return Err(invalid());
    }
    // SAFETY: the caller owns the SID. Copy the OS string before releasing it.
    let ac = unsafe {
        let mut s = null_mut();
        check(ConvertSidToStringSidW(sid, &mut s))?;
        let _s = Local(s.cast());
        let mut path = null_mut();
        let hr = GetAppContainerFolderPath(s, &mut path);
        if matches!(hr as u32, 0x80070002 | 0x80070003 | 0x80070490) {
            return Err(io::ErrorKind::NotFound.into());
        }
        if hr < 0 || path.is_null() {
            return Err(io::Error::other(format!("profile path failed ({hr:#x})")));
        }
        let mut n = 0;
        while *path.add(n) != 0 {
            n += 1;
        }
        let dir = OsString::from_wide(std::slice::from_raw_parts(path, n));
        CoTaskMemFree(path.cast());
        PathBuf::from(dir)
    };
    let profile = ac.parent().ok_or_else(invalid)?;
    if !ac.is_absolute()
        || !ac.ends_with("AC")
        || !profile.file_name().is_some_and(|p| p.eq_ignore_ascii_case(name))
    {
        return Err(invalid());
    }
    for path in [profile, &ac] {
        let meta = fs::symlink_metadata(path)?;
        if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(invalid());
        }
    }
    Ok(ac)
}

fn open_entry(path: &Path, access: u32) -> Result<File> {
    File::options()
        .access_mode(access | FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .open(path)
}

// The profile is brand new and the compiler has not been created. Protect
// children as well as AC itself, including children with their own DACLs.
// Do this before installing any junction. Never run it during recovery.
fn protect(path: &Path, acl: *mut ACL) -> Result<()> {
    let dir = open_entry(path, WRITE_DAC | READ_CONTROL)?;
    let meta = dir.metadata()?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(invalid());
    }
    if meta.is_dir() {
        for entry in fs::read_dir(path)? {
            protect(&entry?.path(), acl)?;
        }
    }
    // SAFETY: the open handle and the descriptor owning acl are still live.
    let code = unsafe {
        SetSecurityInfo(
            dir.as_raw_handle(), SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(), null_mut(), acl, null(),
        )
    };
    if code != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    Ok(())
}

// REPARSE_DATA_BUFFER, MountPointReparseBuffer variant. The two name
// lengths are byte counts without their NULs. The offsets start at PathBuffer.
// The substitute name stays on the validated volume even if a letter moves.
fn mount_data(target: &Path) -> Result<Vec<u8>> {
    let path = target.to_str().ok_or_else(invalid)?;
    let suffix = path.strip_prefix(r"\\?\Volume{").ok_or_else(invalid)?;
    let nt = wide(format!(r"\??\Volume{{{suffix}"));
    let print = wide(path);
    let len = 16 + 2 * (nt.len() + print.len());
    if len > MAXIMUM_REPARSE_DATA_BUFFER_SIZE as usize {
        return Err(invalid());
    }
    let mut buf = Vec::with_capacity(len);
    buf.extend(IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes());
    for field in [len - 8, 0, 0, 2 * (nt.len() - 1), 2 * nt.len(), 2 * (print.len() - 1)] {
        buf.extend((field as u16).to_le_bytes());
    }
    for unit in nt.into_iter().chain(print) {
        buf.extend(unit.to_le_bytes());
    }
    Ok(buf)
}

fn reparse(file: &File, code: u32, input: &[u8]) -> Result<()> {
    let mut used = 0;
    // SAFETY: synchronous handle with OPEN_REPARSE_POINT. The byte buffer
    // stays valid throughout the request and neither operation has output.
    unsafe {
        check(DeviceIoControl(
            file.as_raw_handle(), code, input.as_ptr().cast(), input.len() as u32,
            null_mut(), 0, &mut used, null_mut(),
        ))
    }
}

fn unlink(file: &File) -> Result<()> {
    // NTFS verifies the tag. This removes only the mount point metadata,
    // leaving an ordinary empty directory for DeleteAppContainerProfile.
    let mut header = [0; 8];
    header[..4].copy_from_slice(&IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes());
    reparse(file, FSCTL_DELETE_REPARSE_POINT, &header)
}

impl Sid {
    pub(super) fn redirect_temp(&mut self, target: &Path) -> Result<()> {
        let name = String::from_utf16(&self.name[..self.name.len() - 1]).map_err(|_| invalid())?;
        let ac = package_dir(self.raw, &name)?;
        let temp = ac.join("Temp");
        let desc = self.directory_security(false)?;
        let (mut present, mut defaulted, mut acl) = (0, 0, null_mut());
        // SAFETY: desc remains live until protect finishes using the DACL.
        unsafe {
            check(GetSecurityDescriptorDacl(desc.0, &mut present, &mut acl, &mut defaulted))?;
        }
        if present == 0 || acl.is_null() {
            return Err(invalid());
        }
        stage("protect compiler profile", protect(&ac, acl))?;
        let dir = open_entry(&temp, FILE_GENERIC_READ | FILE_GENERIC_WRITE)?;
        let meta = dir.metadata()?;
        if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || fs::read_dir(&temp)?.next().is_some() || self.temp.is_some()
        {
            return Err(invalid());
        }
        reparse(&dir, FSCTL_SET_REPARSE_POINT, &mount_data(target)?)?;
        // Retain the non-delete-shared handle even on validation failure.
        self.temp = Some(dir);
        // Follow only our own just-created junction, before launching cl.
        let via_temp = File::options().read(true).custom_flags(FILE_FLAG_BACKUP_SEMANTICS).open(temp)?;
        let expected = open_entry(target, FILE_GENERIC_READ)?;
        if scratch::directory_id(&via_temp)? != scratch::directory_id(&expected)? {
            return Err(invalid());
        }
        Ok(())
    }

    pub(super) fn detach_temp(&mut self) -> Result<()> {
        if let Some(dir) = &self.temp {
            unlink(dir)?;
            self.temp = None;
        }
        Ok(())
    }
}

// The process may have died at any point between marker creation and
// profile deletion. A missing profile or a plain Temp directory is normal.
pub(super) fn detach_abandoned(name: &str) -> Result<()> {
    let mut sid = null_mut();
    // SAFETY: derive the identity from the checked profile name, not a path.
    let hr = unsafe { DeriveAppContainerSidFromAppContainerName(wide(name).as_ptr(), &mut sid) };
    if hr < 0 || sid.is_null() {
        return Err(invalid());
    }
    let path = package_dir(sid, name);
    unsafe { FreeSid(sid); }
    let opened = path.and_then(|ac| open_entry(&ac.join("Temp"), FILE_GENERIC_READ | FILE_GENERIC_WRITE));
    let file = match opened {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        unlink(&file)?;
    }
    Ok(())
}


#[cfg(test)]
mod tests {
    #[test]
    fn stale_temp_is_detached_even_with_a_missing_destination() -> std::io::Result<()> {
        use super::*;
        use super::super::{Owner, Scratch};

        // Ordinary fresh temporary storage, no volume provisioning or drive
        // enumeration. Exercise both the live and dangling reparse cases.
        for dangling in [false, true] {
            let marker = Owner::claim(COMPILER)?;
            stage("before creation", detach_abandoned(&marker.name))?;
            let mut sid = Sid::new(&marker.name)?;
            let root = std::env::temp_dir().join(&marker.name);
            sid.directory(&root, true)?;
            let mut work = Scratch(root.clone());
            let mut buf = vec![0u16; 1024];
            let f = open_entry(&root, FILE_GENERIC_READ)?;
            // SAFETY: f remains open. The reported length excludes the NUL.
            let n = unsafe {
                GetFinalPathNameByHandleW(
                    f.as_raw_handle(), buf.as_mut_ptr(), buf.len() as u32, VOLUME_NAME_GUID,
                )
            } as usize;
            assert!((1..buf.len()).contains(&n));
            drop(f);
            sid.redirect_temp(Path::new(&OsString::from_wide(&buf[..n])))?;
            let temp = package_dir(sid.raw, &marker.name)?.join("Temp");
            fs::write(temp.join("_CL_fixture"), b"test")?;
            assert_eq!(fs::read(root.join("_CL_fixture"))?, b"test");
            assert!(fs::remove_dir(&temp).is_err(), "live junction was movable");
            // A hard kill closes the non-inheritable handle before reaping.
            drop(sid.temp.take());
            if dangling {
                work.cleanup()?;
            }
            detach_abandoned(&marker.name)?;
            assert_eq!(fs::symlink_metadata(&temp)?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT, 0);
            assert!(fs::read_dir(&temp)?.next().is_none());
            sid.cleanup()?;
            if !dangling {
                assert_eq!(fs::read(root.join("_CL_fixture"))?, b"test");
                work.cleanup()?;
            }
            marker.finish()?;
        }
        Ok(())
    }
}
