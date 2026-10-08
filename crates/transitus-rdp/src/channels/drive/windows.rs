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
    STATUS_INVALID_INFO_CLASS, STATUS_INVALID_PARAMETER, STATUS_NOT_SUPPORTED,
    STATUS_REPARSE_POINT_ENCOUNTERED, UNICODE_STRING,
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

/// Moves what `file` (opened with `DELETE`) is open on to `name` in the folder `dir`,
/// replacing a file there.
pub(super) fn rename(file: &File, dir: &File, name: &str) -> io::Result<()> {
    let wide: Vec<u16> = name.encode_utf16().collect();
    let name_bytes = wide.len() * 2;
    let name_at = offset_of!(FILE_RENAME_INFORMATION, FileName);
    let mut bytes = vec![0u8; (name_at + name_bytes).max(size_of::<FILE_RENAME_INFORMATION>())];
    // The older class reads the first byte as its `ReplaceIfExists` BOOLEAN, then true.
    let flags = FILE_RENAME_REPLACE_IF_EXISTS | FILE_RENAME_POSIX_SEMANTICS;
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
    let info: Vec<u64> = bytes
        .chunks(8)
        .map(|chunk| {
            let mut word = [0u8; 8];
            word[..chunk.len()].copy_from_slice(chunk);
            u64::from_ne_bytes(word)
        })
        .collect();
    with_fallback(
        || set_info(file, FileRenameInformationEx, info.as_slice()),
        || set_info(file, FileRenameInformation, info.as_slice()),
    )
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

/// `status` as a result; a reparse point that stopped a lookup is `PermissionDenied`.
fn checked(status: NTSTATUS) -> io::Result<()> {
    if status == STATUS_REPARSE_POINT_ENCOUNTERED {
        return Err(io::ErrorKind::PermissionDenied.into());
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
