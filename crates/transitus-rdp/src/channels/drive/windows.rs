//! The NT and Win32 calls behind the shared folder on Windows (`confined`): a name opened
//! relative to an open folder handle, and deleting, renaming and listing through handles.
//! `unsafe`: each call hands the OS a handle owned by a live `File` and buffers that outlive it.
#![allow(unsafe_code)]

use std::fs::File;
use std::io;
use std::mem::{offset_of, size_of, size_of_val};
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
use std::ptr;

use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_DISPOSITION_DELETE, FILE_DISPOSITION_POSIX_SEMANTICS, FILE_INFORMATION_CLASS,
    FILE_OPEN_REPARSE_POINT, FILE_RENAME_INFORMATION, FILE_RENAME_POSIX_SEMANTICS,
    FILE_RENAME_REPLACE_IF_EXISTS, FILE_SYNCHRONOUS_IO_NONALERT, FileDispositionInformation,
    FileDispositionInformationEx, FileFsFullSizeInformation, FileRenameInformation,
    FileRenameInformationEx, NtCreateFile, NtQueryVolumeInformationFile, NtSetInformationFile,
};
use windows_sys::Wdk::System::SystemServices::FILE_FS_FULL_SIZE_INFORMATION;
use windows_sys::Win32::Foundation::{
    ERROR_NO_MORE_FILES, NTSTATUS, OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE, RtlNtStatusToDosError,
    STATUS_DELETE_PENDING, STATUS_INVALID_INFO_CLASS, STATUS_INVALID_PARAMETER,
    STATUS_NOT_SUPPORTED, STATUS_REPARSE_POINT_ENCOUNTERED, UNICODE_STRING,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FULL_DIR_INFO, FILE_ID_INFO, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FileFullDirectoryInfo, FileIdInfo, GetFileInformationByHandleEx,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

/// One listing batch.
const LIST_BUFFER: usize = 64 * 1024;

/// Opens `name` (one plain name, or empty for `dir` itself) relative to `dir`, for synchronous
/// I/O and shared like `std` opens files. `as_itself` opens a reparse point as itself, never
/// followed; otherwise a reparse point that would redirect the name fails
/// (`OBJ_DONT_REPARSE`) while filter-managed data (compressed, cloud) is opened normally. Both
/// fail with `PermissionDenied` where a link stops them.
pub(super) fn open_at(
    dir: &File,
    name: &str,
    access: u32,
    disposition: u32,
    options: u32,
    as_itself: bool,
) -> io::Result<File> {
    let mut wide: Vec<u16> = name.encode_utf16().collect();
    let length = u16::try_from(wide.len() * 2).map_err(|_| io::ErrorKind::InvalidFilename)?;
    let object_name = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: wide.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: u32::try_from(size_of::<OBJECT_ATTRIBUTES>()).unwrap_or(u32::MAX),
        RootDirectory: dir.as_raw_handle(),
        ObjectName: &raw const object_name,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        SecurityDescriptor: ptr::null(),
        SecurityQualityOfService: ptr::null(),
    };
    let mut options = options | FILE_SYNCHRONOUS_IO_NONALERT;
    if as_itself {
        options |= FILE_OPEN_REPARSE_POINT;
    }
    let mut handle = ptr::null_mut();
    let mut io_status = IO_STATUS_BLOCK::default();
    // SAFETY: every pointer is to a local that outlives the call: `attributes` names `dir`'s
    // handle (kept open by the borrow) and `object_name`, whose buffer `wide` holds exactly
    // `length` bytes; no allocation size and no extended attributes are passed.
    let status = unsafe {
        NtCreateFile(
            &raw mut handle,
            access,
            &raw const attributes,
            &raw mut io_status,
            ptr::null(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            disposition,
            options,
            ptr::null(),
            0,
        )
    };
    checked(status)?;
    // SAFETY: NtCreateFile succeeded, so `handle` is a new file handle nothing else owns.
    Ok(File::from(unsafe { OwnedHandle::from_raw_handle(handle) }))
}

/// The volume and the file id of what `file` is open on: the same pair is the same object.
pub(super) fn identity(file: &File) -> io::Result<(u64, [u8; 16])> {
    let mut info = FILE_ID_INFO::default();
    // SAFETY: `info` is the FILE_ID_INFO the FileIdInfo class fills, and the size passed is
    // its own; `file` keeps the handle open for the call.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileIdInfo,
            (&raw mut info).cast(),
            u32::try_from(size_of_val(&info)).unwrap_or(u32::MAX),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((info.VolumeSerialNumber, info.FileId.Identifier))
}

/// The total and caller-available bytes of the volume `file` is open on.
pub(super) fn volume_bytes(file: &File) -> io::Result<(u64, u64)> {
    let mut info = FILE_FS_FULL_SIZE_INFORMATION::default();
    let mut io_status = IO_STATUS_BLOCK::default();
    // SAFETY: `info` is the FILE_FS_FULL_SIZE_INFORMATION the FileFsFullSizeInformation class
    // fills, and the size passed is its own; `io_status` is a local; `file` keeps the handle
    // open for the call.
    let status = unsafe {
        NtQueryVolumeInformationFile(
            file.as_raw_handle(),
            &raw mut io_status,
            (&raw mut info).cast(),
            u32::try_from(size_of_val(&info)).unwrap_or(u32::MAX),
            FileFsFullSizeInformation,
        )
    };
    checked(status)?;
    let unit = u64::from(info.SectorsPerAllocationUnit) * u64::from(info.BytesPerSector);
    let bytes = |units: i64| u64::try_from(units).unwrap_or(0).saturating_mul(unit);
    Ok((
        bytes(info.TotalAllocationUnits),
        bytes(info.CallerAvailableAllocationUnits),
    ))
}

/// Deletes what `file` (opened with `DELETE`) is open on; a folder must be empty.
pub(super) fn delete(file: &File) -> io::Result<()> {
    let posix = FILE_DISPOSITION_DELETE | FILE_DISPOSITION_POSIX_SEMANTICS;
    // The older class (FAT, exFAT) reads the first byte as its `DeleteFile` BOOLEAN.
    with_fallback(
        || set_info(file, FileDispositionInformationEx, &posix),
        || set_info(file, FileDispositionInformation, &FILE_DISPOSITION_DELETE),
    )
}

/// Marks what `file` (opened with `DELETE`) is open on as waiting to be deleted: the name stays,
/// and opening it fails with `STATUS_DELETE_PENDING`, until the last handle is closed.
#[cfg(test)]
pub(super) fn delete_when_closed(file: &File) -> io::Result<()> {
    checked(set_info(
        file,
        FileDispositionInformation,
        &FILE_DISPOSITION_DELETE,
    ))
}

/// Moves what `file` (opened with `DELETE`) is open on to `name` in the folder `dir`,
/// replacing a file there only when `replace`; otherwise the file system refuses an existing
/// `name` in the rename itself (`AlreadyExists`).
pub(super) fn rename(file: &File, dir: &File, name: &str, replace: bool) -> io::Result<()> {
    let info = RenameInfo::new(dir, name, replace)?;
    with_fallback(
        || set_info(file, FileRenameInformationEx, info.ex.as_slice()),
        || set_info(file, FileRenameInformation, info.plain.as_slice()),
    )
}

/// The FILE_RENAME_INFORMATION of a rename, for the class that takes flags (`ex`) and for the
/// older one (`plain`), which reads the first byte as its `ReplaceIfExists` BOOLEAN.
struct RenameInfo {
    ex: Vec<u64>,
    plain: Vec<u64>,
}

impl RenameInfo {
    fn new(dir: &File, name: &str, replace: bool) -> io::Result<Self> {
        let mut flags = FILE_RENAME_POSIX_SEMANTICS;
        if replace {
            flags |= FILE_RENAME_REPLACE_IF_EXISTS;
        }
        Ok(Self {
            ex: Self::buffer(dir, name, flags)?,
            // Not the flags: the POSIX bit alone would read as TRUE there.
            plain: Self::buffer(dir, name, u32::from(replace))?,
        })
    }

    fn buffer(dir: &File, name: &str, flags: u32) -> io::Result<Vec<u64>> {
        let wide: Vec<u16> = name.encode_utf16().collect();
        let name_bytes = wide.len() * 2;
        let name_at = offset_of!(FILE_RENAME_INFORMATION, FileName);
        let mut bytes = vec![0u8; (name_at + name_bytes).max(size_of::<FILE_RENAME_INFORMATION>())];
        bytes[..4].copy_from_slice(&flags.to_ne_bytes());
        let root_at = offset_of!(FILE_RENAME_INFORMATION, RootDirectory);
        let root = (dir.as_raw_handle() as usize).to_ne_bytes();
        bytes[root_at..root_at + root.len()].copy_from_slice(&root);
        let length_at = offset_of!(FILE_RENAME_INFORMATION, FileNameLength);
        let length = u32::try_from(name_bytes).map_err(|_| io::ErrorKind::InvalidFilename)?;
        bytes[length_at..length_at + 4].copy_from_slice(&length.to_ne_bytes());
        for (at, unit) in wide.iter().enumerate() {
            bytes[name_at + at * 2..name_at + at * 2 + 2].copy_from_slice(&unit.to_ne_bytes());
        }
        // The structure holds a handle: the buffer is built in bytes, then aligned.
        Ok(bytes
            .chunks(8)
            .map(|chunk| {
                let mut word = [0u8; 8];
                word[..chunk.len()].copy_from_slice(chunk);
                u64::from_ne_bytes(word)
            })
            .collect())
    }
}

/// The POSIX-semantics call where the file system has it, else the plain one.
fn with_fallback(
    first: impl FnOnce() -> NTSTATUS,
    fallback: impl FnOnce() -> NTSTATUS,
) -> io::Result<()> {
    match first() {
        STATUS_INVALID_INFO_CLASS | STATUS_INVALID_PARAMETER | STATUS_NOT_SUPPORTED => {
            checked(fallback())
        }
        status => checked(status),
    }
}

fn set_info<T: ?Sized>(file: &File, class: FILE_INFORMATION_CLASS, info: &T) -> NTSTATUS {
    let mut io_status = IO_STATUS_BLOCK::default();
    // SAFETY: `info` is readable for its whole size, the length passed, and the OS only reads
    // it; `io_status` is a local; `file` keeps the handle open for the call.
    unsafe {
        NtSetInformationFile(
            file.as_raw_handle(),
            &raw mut io_status,
            ptr::from_ref(info).cast(),
            u32::try_from(size_of_val(info)).unwrap_or(u32::MAX),
            class,
        )
    }
}

/// What a `PermissionDenied` error carries when the name is waiting to be deleted: the
/// conversion to a Win32 code would make it indistinguishable from a real refusal.
#[derive(Debug, thiserror::Error)]
#[error("the file is waiting to be deleted")]
struct DeletePending;

/// Whether `err` is the refusal of a name that is waiting to be deleted.
pub(super) fn is_delete_pending(err: &io::Error) -> bool {
    err.get_ref()
        .is_some_and(|inner| inner.is::<DeletePending>())
}

/// `status` as a result; a reparse point that stopped a lookup, or a name waiting to be deleted,
/// is `PermissionDenied`.
fn checked(status: NTSTATUS) -> io::Result<()> {
    if status == STATUS_REPARSE_POINT_ENCOUNTERED {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    if status == STATUS_DELETE_PENDING {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            DeletePending,
        ));
    }
    if status >= 0 {
        return Ok(());
    }
    // SAFETY: a pure conversion of a status code; it reads and writes no caller memory.
    let code = unsafe { RtlNtStatusToDosError(status) };
    Err(io::Error::from_raw_os_error(
        i32::try_from(code).unwrap_or(i32::MAX),
    ))
}

/// Calls `each` with the names in the folder `dir` (opened for listing, synchronous), skipping
/// `.`, `..` and names that are not valid Unicode, until it returns `false`. `dir` must be a
/// fresh handle: the listing position belongs to it.
pub(super) fn for_each_name(dir: &File, mut each: impl FnMut(String) -> bool) -> io::Result<()> {
    let length_at = offset_of!(FILE_FULL_DIR_INFO, FileNameLength);
    let name_at = offset_of!(FILE_FULL_DIR_INFO, FileName);
    let mut buffer = vec![0u64; LIST_BUFFER / 8];
    loop {
        // SAFETY: `buffer` is writable for its whole size, the length passed, and 8-byte
        // aligned as FILE_FULL_DIR_INFO needs; `dir` keeps the handle open for the call.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                dir.as_raw_handle(),
                FileFullDirectoryInfo,
                buffer.as_mut_ptr().cast(),
                u32::try_from(size_of_val(buffer.as_slice())).unwrap_or(u32::MAX),
            )
        };
        if ok == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == i32::try_from(ERROR_NO_MORE_FILES).ok() {
                return Ok(());
            }
            return Err(err);
        }
        let bytes: Vec<u8> = buffer.iter().flat_map(|word| word.to_ne_bytes()).collect();
        let mut at = 0;
        loop {
            let field = |offset: usize| {
                bytes
                    .get(at + offset..at + offset + 4)
                    .and_then(|field| field.try_into().ok())
                    .map(u32::from_ne_bytes)
                    .ok_or(io::ErrorKind::InvalidData)
            };
            let next = usize::try_from(field(0)?).map_err(|_| io::ErrorKind::InvalidData)?;
            let length =
                usize::try_from(field(length_at)?).map_err(|_| io::ErrorKind::InvalidData)?;
            let raw = bytes
                .get(at + name_at..at + name_at + length)
                .ok_or(io::ErrorKind::InvalidData)?;
            let wide: Vec<u16> = raw
                .as_chunks::<2>()
                .0
                .iter()
                .map(|unit| u16::from_ne_bytes(*unit))
                .collect();
            if let Ok(name) = String::from_utf16(&wide)
                && !matches!(name.as_str(), "." | "..")
                && !each(name)
            {
                return Ok(());
            }
            if next == 0 {
                break;
            }
            at += next;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs::{self, OpenOptions};
    use std::os::windows::fs::OpenOptionsExt as _;

    use windows_sys::Wdk::Storage::FileSystem::FILE_OPEN;
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_FLAG_BACKUP_SEMANTICS, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES,
        FILE_TRAVERSE, SYNCHRONIZE,
    };

    use super::*;

    /// Both rename classes replace an existing name only when asked: the older one, used where
    /// the file system lacks the newer, reads just the first byte, where the newer one's flags
    /// would mean "replace".
    #[test]
    fn both_rename_classes_replace_only_when_asked() {
        for class in [FileRenameInformationEx, FileRenameInformation] {
            let tmp = tempfile::tempdir().expect("tempdir");
            let (from, to) = (tmp.path().join("from.txt"), tmp.path().join("to.txt"));
            fs::write(&from, b"from").expect("from");
            fs::write(&to, b"to").expect("to");
            let dir = OpenOptions::new()
                .access_mode(FILE_LIST_DIRECTORY | FILE_TRAVERSE | SYNCHRONIZE)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(tmp.path())
                .expect("dir");
            let access = DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
            let file = open_at(&dir, "from.txt", access, FILE_OPEN, 0, true).expect("open");
            let rename = |replace| {
                let info = RenameInfo::new(&dir, "to.txt", replace)?;
                let buffer = if class == FileRenameInformationEx {
                    info.ex
                } else {
                    info.plain
                };
                checked(set_info(&file, class, buffer.as_slice()))
            };

            let err = rename(false).expect_err("replaced");
            assert_eq!(err.kind(), io::ErrorKind::AlreadyExists, "class {class}");
            assert_eq!(fs::read(&from).expect("kept"), b"from");
            assert_eq!(fs::read(&to).expect("untouched"), b"to");
            rename(true).expect("replace");
            assert!(!from.exists(), "class {class}");
            assert_eq!(fs::read(&to).expect("replaced"), b"from");
        }
    }
}
