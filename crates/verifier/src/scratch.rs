//! Optional compiler workspace on an operator-provisioned, fixed-size NTFS volume.
//! Never create, mount, format, resize or relabel anything in the verifier.
use super::{check, wide};
use std::fs;
use std::io::{self, Result};
use std::os::windows::fs::MetadataExt;
use std::path::PathBuf;
use std::ptr::null_mut;
use windows_sys::Win32::Storage::FileSystem::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Volume {
    letter: u8,
    guid: [u16; 64],
}

fn invalid() -> io::Error {
    io::Error::other("invalid bounded scratch volume")
}

fn within_budget(space: &DISK_SPACE_INFORMATION, mib: usize) -> bool {
    // Caller totals may reflect quotas. Free space can increase during a job.
    let total = space.ActualTotalAllocationUnits
        .checked_mul(u64::from(space.SectorsPerAllocationUnit))
        .and_then(|v| v.checked_mul(u64::from(space.BytesPerSector)));
    (1..=4096).contains(&mib) && total.is_some_and(|n| n > 0 && n <= (mib as u64) << 20)
}

fn inspect(letter: u8, mib: usize) -> Result<(Volume, PathBuf)> {
    let drive = wide(format!("{}:\\", char::from(letter)));
    let mut guid = [0; 64];
    let mut space = DISK_SPACE_INFORMATION::default();
    let mut label = [0; 64];
    let mut fs_name = [0; 32];
    let mut flags = 0;
    // SAFETY: The drive root is NUL terminated. Windows fills the volume
    // GUID buffer on success. All subsequent calls use that same GUID.
    unsafe {
        check(GetVolumeNameForVolumeMountPointW(
            drive.as_ptr(), guid.as_mut_ptr(), guid.len() as u32,
        ))?;
        if GetDriveTypeW(guid.as_ptr()) != 3 // DRIVE_FIXED
            || GetDiskSpaceInformationW(guid.as_ptr(), &mut space) != 0
            || !within_budget(&space, mib)
        {
            return Err(invalid());
        }
        check(GetVolumeInformationW(
            guid.as_ptr(), label.as_mut_ptr(), label.len() as u32,
            null_mut(), null_mut(), &mut flags, fs_name.as_mut_ptr(), fs_name.len() as u32,
        ))?;
    }
    if flags & 8 == 0 // FILE_PERSISTENT_ACLS
        || !label.starts_with(&wide("CS_SCRATCH"))
        || !fs_name.starts_with(&wide("NTFS"))
    {
        return Err(invalid());
    }
    let n = guid.iter().position(|&c| c == 0).ok_or_else(invalid)?;
    let root = PathBuf::from(String::from_utf16(&guid[..n]).map_err(|_| invalid())?)
        .join("CallScopeScratch");
    let meta = fs::symlink_metadata(&root)?;
    if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(invalid());
    }
    Ok((Volume { letter, guid }, root))
}

pub fn bounded_volume(drive: &str, mib: usize) -> Result<Volume> {
    match drive.as_bytes() {
        [letter, b':'] if letter.is_ascii_alphabetic() => {
            inspect(letter.to_ascii_uppercase(), mib).map(|(v, _)| v)
        }
        _ => Err(invalid()),
    }
}

impl Volume {
    pub(super) fn root(self, mib: usize) -> Result<PathBuf> {
        let (current, root) = inspect(self.letter, mib)?;
        if current != self {
            return Err(invalid());
        }
        Ok(root)
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn capacity_uses_the_entire_filesystem_and_checked_arithmetic() {
        use super::{within_budget, DISK_SPACE_INFORMATION};
        let mut space = DISK_SPACE_INFORMATION {
            ActualTotalAllocationUnits: 512,
            CallerTotalAllocationUnits: 1,
            ActualAvailableAllocationUnits: 1,
            SectorsPerAllocationUnit: 8,
            BytesPerSector: 512,
            ..Default::default()
        };
        assert!(within_budget(&space, 2));
        assert!(!within_budget(&space, 1));
        assert!(!within_budget(&space, 0));
        space.ActualTotalAllocationUnits += 1;
        assert!(!within_budget(&space, 2));
        space.ActualTotalAllocationUnits = u64::MAX;
        assert!(!within_budget(&space, 4096));
        space.ActualTotalAllocationUnits = 0;
        assert!(!within_budget(&space, 4096));
    }

    #[test]
    fn only_drive_designators_are_accepted() {
        for s in ["", ":", ".", "1:", "AA:", "Z:/", r"Z:\dir", r"\\host\share", "X:\0"] {
            assert!(super::bounded_volume(s, 64).is_err());
        }
    }
}
