//! What a file system says about one version of a file, so a cache can tell that a file is still
//! the one it read. Permission checks rely on the answer, so whatever is not certain is "cannot
//! be cached": a file system that is not on the list, no change time, no file identity, an error.

use std::io;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// How long a change time without a sub-second part must be past: some file systems store whole
/// seconds, so a later change in the same second would not show.
const WHOLE_SECOND_SETTLE: Duration = Duration::from_secs(3);

/// One version of one file. Two equal stamps are the same content, once the stamp is
/// [`settled`](Self::settled). Limit: a write through a handle or mapping that is still open shows
/// only when the system updates the times of the file, which NTFS may do as late as the close.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileStamp {
    volume: Volume,
    file: u128,
    len: u64,
    /// The last write in the units of the platform; only ever compared.
    modified: (i64, i64),
    /// The last change of content or metadata, which programs do not normally set themselves.
    changed: SystemTime,
}

impl FileStamp {
    /// The stamp of the file `path` as the file system has it now, never from a folder listing,
    /// which NTFS updates late. `None` when the file has no change time or no identity.
    pub fn read(path: &Path) -> io::Result<Option<Self>> {
        platform::stamp(path)
    }

    /// Whether the last change is far enough before `now` that a later one gets another change
    /// time: at least `settle`, or a few seconds where the time may be in whole seconds. A time
    /// after `now` is not settled. A zero `settle` waits for nothing.
    pub fn settled(&self, now: SystemTime, settle: Duration) -> bool {
        let whole_second = self
            .changed
            .duration_since(UNIX_EPOCH)
            .is_ok_and(|since| since.subsec_nanos() == 0);
        let wait = if whole_second && !settle.is_zero() {
            settle.max(WHOLE_SECOND_SETTLE)
        } else {
            settle
        };
        now.duration_since(self.changed)
            .is_ok_and(|age| age >= wait)
    }

    pub fn is_on(&self, volume: Volume) -> bool {
        self.volume == volume
    }
}

/// A mounted file system.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Volume(u64);

impl Volume {
    /// The volume of the folder `dir`, when it is a local file system known to keep exact stamps.
    /// `None` for every other one: a network file system answers with stamps that may be out of
    /// date, FAT has coarse times and no lasting file identity.
    pub fn with_exact_stamps(dir: &Path) -> Option<Self> {
        platform::volume_with_exact_stamps(dir).unwrap_or_else(|err| {
            tracing::debug!(error = %err, "the file system of a folder could not be told");
            None
        })
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod platform {
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use std::ptr;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use windows_sys::Win32::Storage::FileSystem::{
        FILE_BASIC_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_ID_INFO, FILE_INFO_BY_HANDLE_CLASS,
        FILE_READ_ATTRIBUTES, FileBasicInfo, FileIdInfo, GetFileInformationByHandleEx,
        GetFinalPathNameByHandleW, GetVolumeInformationByHandleW, VOLUME_NAME_GUID,
    };

    use super::{FileStamp, Volume};

    /// 100 ns ticks from 1601, where a FILETIME starts, to the Unix epoch.
    const UNIX_EPOCH_TICKS: i64 = 116_444_736_000_000_000;
    const TICKS_PER_SECOND: u64 = 10_000_000;

    pub(super) fn stamp(path: &Path) -> io::Result<Option<FileStamp>> {
        let file = open(path)?;
        let basic = basic_info(&file)?;
        let id = id_info(&file)?;
        let identity = u128::from_le_bytes(id.FileId.Identifier);
        let (Some(changed), false) = (
            system_time(basic.ChangeTime),
            identity == 0 || identity == u128::MAX,
        ) else {
            return Ok(None);
        };
        Ok(Some(FileStamp {
            volume: Volume(id.VolumeSerialNumber),
            file: identity,
            len: file.metadata()?.len(),
            modified: (basic.LastWriteTime, 0),
            changed,
        }))
    }

    /// NTFS and ReFS on a volume of this computer. The name alone is not enough, a share reports
    /// the one of its server; a share has no volume GUID.
    pub(super) fn volume_with_exact_stamps(dir: &Path) -> io::Result<Option<Volume>> {
        let dir = open(dir)?;
        // SAFETY: the handle is open for the call; without a buffer only the length is returned.
        let guid_path = unsafe {
            GetFinalPathNameByHandleW(dir.as_raw_handle(), ptr::null_mut(), 0, VOLUME_NAME_GUID)
        };
        if guid_path == 0 {
            return Ok(None);
        }
        let mut name = [0u16; 32];
        // SAFETY: the handle is open for the call, `name` holds the length passed with it, and
        // every other output may be null.
        let ok = unsafe {
            GetVolumeInformationByHandleW(
                dir.as_raw_handle(),
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                name.as_mut_ptr(),
                name.len() as u32,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let len = name.iter().position(|&unit| unit == 0).unwrap_or(0);
        let known = matches!(
            String::from_utf16_lossy(&name[..len]).as_str(),
            "NTFS" | "ReFS"
        );
        Ok(if known {
            Some(Volume(id_info(&dir)?.VolumeSerialNumber))
        } else {
            None
        })
    }

    /// A handle that reads attributes only, so it neither waits for nor blocks other programs.
    fn open(path: &Path) -> io::Result<File> {
        OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
    }

    fn basic_info(file: &File) -> io::Result<FILE_BASIC_INFO> {
        let mut info = FILE_BASIC_INFO::default();
        // SAFETY: FileBasicInfo fills a FILE_BASIC_INFO.
        unsafe { query(file, FileBasicInfo, &mut info) }?;
        Ok(info)
    }

    fn id_info(file: &File) -> io::Result<FILE_ID_INFO> {
        let mut info = FILE_ID_INFO::default();
        // SAFETY: FileIdInfo fills a FILE_ID_INFO.
        unsafe { query(file, FileIdInfo, &mut info) }?;
        Ok(info)
    }

    /// # Safety
    /// `T` must be the structure `class` fills.
    unsafe fn query<T>(
        file: &File,
        class: FILE_INFO_BY_HANDLE_CLASS,
        info: &mut T,
    ) -> io::Result<()> {
        // SAFETY: the handle is open for the call and `info` is writable for the size passed; the
        // caller guarantees its type.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                class,
                ptr::from_mut(info).cast(),
                size_of::<T>() as u32,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// `None` for the zero a file system without change times reports.
    fn system_time(ticks: i64) -> Option<SystemTime> {
        let ticks = u64::try_from(ticks.checked_sub(UNIX_EPOCH_TICKS)?).ok()?;
        let nanos = (ticks % TICKS_PER_SECOND) as u32 * 100;
        UNIX_EPOCH.checked_add(Duration::new(ticks / TICKS_PER_SECOND, nanos))
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use std::fs::{self, File};
    use std::io;
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;
    use std::time::{Duration, UNIX_EPOCH};

    use super::{FileStamp, Volume};

    /// `f_type` of ext2/3/4, XFS, Btrfs, F2FS, ZFS and tmpfs (statfs(2)).
    const LOCAL: [i64; 6] = [
        0xef53,
        0x5846_5342,
        0x9123_683e,
        0xf2f5_2010,
        0x2fc1_2fc1,
        0x0102_1994,
    ];

    pub(super) fn stamp(path: &Path) -> io::Result<Option<FileStamp>> {
        let meta = fs::metadata(path)?;
        let changed = u64::try_from(meta.ctime())
            .ok()
            .filter(|secs| *secs != 0)
            .zip(u32::try_from(meta.ctime_nsec()).ok())
            .and_then(|(secs, nanos)| UNIX_EPOCH.checked_add(Duration::new(secs, nanos)));
        Ok(changed
            .filter(|_| meta.ino() != 0)
            .map(|changed| FileStamp {
                volume: Volume(meta.dev()),
                file: meta.ino().into(),
                len: meta.size(),
                modified: (meta.mtime(), meta.mtime_nsec()),
                changed,
            }))
    }

    pub(super) fn volume_with_exact_stamps(dir: &Path) -> io::Result<Option<Volume>> {
        let dir = File::open(dir)?;
        if !LOCAL.contains(&rustix::fs::fstatfs(&dir)?.f_type) {
            return Ok(None);
        }
        Ok(Some(Volume(dir.metadata()?.dev())))
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod platform {
    use std::io;
    use std::path::Path;

    use super::{FileStamp, Volume};

    pub(super) fn stamp(_path: &Path) -> io::Result<Option<FileStamp>> {
        Ok(None)
    }

    pub(super) fn volume_with_exact_stamps(_dir: &Path) -> io::Result<Option<Volume>> {
        Ok(None)
    }
}

#[cfg(test)]
impl Volume {
    /// A volume no file is on.
    pub(crate) const NOWHERE: Self = Self(u64::MAX);
}

#[cfg(test)]
mod tests {
    use super::*;

    const SETTLE: Duration = Duration::from_millis(100);

    /// A stamp of a change at `changed` after the epoch.
    fn changed_at(changed: Duration) -> FileStamp {
        FileStamp {
            volume: Volume(1),
            file: 2,
            len: 3,
            modified: (4, 5),
            changed: UNIX_EPOCH + changed,
        }
    }

    #[test]
    fn a_file_stamp_is_settled_once_a_later_change_must_differ() {
        let exact = Duration::new(1_000, 500);
        let whole = Duration::from_secs(1_000);
        let settled = |changed: Duration, age: Duration| {
            changed_at(changed).settled(UNIX_EPOCH + changed + age, SETTLE)
        };

        assert!(!settled(exact, Duration::from_millis(99)));
        assert!(settled(exact, SETTLE));
        assert!(!settled(whole, Duration::from_secs(1)), "whole seconds");
        assert!(settled(whole, Duration::from_secs(4)));
    }

    #[test]
    fn a_file_stamp_from_the_future_is_never_settled() {
        let stamp = changed_at(Duration::new(1_000, 500));
        let now = UNIX_EPOCH + Duration::from_secs(1_000);

        assert!(!stamp.settled(now, SETTLE));
        assert!(!stamp.settled(now, Duration::ZERO));
    }

    #[test]
    fn a_file_stamp_of_a_missing_file_is_an_error() {
        let dir = tempfile::tempdir().expect("tempdir");

        assert!(FileStamp::read(&dir.path().join("missing")).is_err());
        assert_eq!(Volume::with_exact_stamps(&dir.path().join("missing")), None);
    }

    #[cfg(any(windows, target_os = "linux"))]
    #[test]
    fn a_file_stamp_stays_until_the_file_changes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("file");
        let read = || FileStamp::read(&path).expect("read").expect("a stamp");
        std::fs::write(&path, "one").expect("write");
        let first = read();

        assert_eq!(read(), first);
        std::fs::write(&path, "longer").expect("write");
        assert_ne!(read(), first);
    }

    /// `/proc` stands in for every file system that is not on the list.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_file_stamp_volume_is_only_a_known_local_file_system() {
        assert_eq!(Volume::with_exact_stamps(Path::new("/proc")), None);
        assert!(Volume::with_exact_stamps(Path::new("/dev/shm")).is_some());
    }
}
