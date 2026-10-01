//! Drive redirection over RDPDR (MS-RDPEFS): one local folder, chosen by the user, appears on
//! the server as a drive. `ironrdp-rdpdr` decodes the server's I/O requests; this module is
//! the filesystem behind them ([`DriveBackend`]), confined to the folder ([`DriveShare`]).
//!
//! # Security
//!
//! The server is not trusted with anything outside the shared folder:
//!
//! - Every path the server sends is split into components; `.`, `..`, empty names, alternate
//!   data streams and drive letters (`:`), wildcards, control characters and, on Windows,
//!   device names (`CON`, `COM1`, ...) and names ending in a dot or space (which Win32 would
//!   alias to another name) are refused before the filesystem is touched.
//! - A filesystem root (`/`, `C:\`) cannot be shared: only a folder the user picked.
//! - The result is resolved through the filesystem (`canonicalize`) and must still lie inside
//!   the folder, so a symbolic link, junction or mount point inside the share that points
//!   elsewhere is refused (`STATUS_ACCESS_DENIED`); a dangling link is refused too, since
//!   creating through it would write outside. Directory listings report links as themselves,
//!   never their targets' metadata.
//! - The share root cannot be deleted or renamed; reads are capped at [`MAX_READ`] bytes per
//!   request and at most [`MAX_OPEN`] handles are open at once.
//!
//! Hard links that already exist inside the folder cannot be told apart from ordinary files;
//! they are shared like them. Nothing is logged about paths or file contents.
//!
//! `ironrdp-rdpdr-native` (0.7) was not adopted: it is Unix-only, appends the server's path to
//! the root without removing `..` (and does the same for rename targets), follows symbolic
//! links, allocates whatever read length the server asks for and panics on several
//! conversions.

use std::collections::HashMap;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ironrdp_core::impl_as_any;
use ironrdp_pdu::PduResult;
use ironrdp_rdpdr::RdpdrBackend;
use ironrdp_rdpdr::pdu::RdpdrPdu;
use ironrdp_rdpdr::pdu::efs::{
    Boolean, Characteristics, ClientDriveQueryDirectoryResponse,
    ClientDriveQueryInformationResponse, ClientDriveQueryVolumeInformationResponse,
    ClientDriveSetInformationResponse, CreateDisposition, CreateOptions, DesiredAccess,
    DeviceCloseRequest, DeviceCloseResponse, DeviceControlRequest, DeviceControlResponse,
    DeviceCreateRequest, DeviceCreateResponse, DeviceIoRequest, DeviceIoResponse,
    DeviceReadRequest, DeviceReadResponse, DeviceWriteRequest, DeviceWriteResponse,
    FileAttributeTagInformation, FileAttributes, FileBasicInformation,
    FileBothDirectoryInformation, FileDirectoryInformation, FileFsAttributeInformation,
    FileFsDeviceInformation, FileFsFullSizeInformation, FileFsSizeInformation,
    FileFsVolumeInformation, FileFullDirectoryInformation, FileInformationClass,
    FileInformationClassLevel, FileNamesInformation, FileStandardInformation, FileSystemAttributes,
    FileSystemInformationClass, FileSystemInformationClassLevel, Information, NtStatus,
    ServerDeviceAnnounceResponse, ServerDriveIoRequest, ServerDriveQueryDirectoryRequest,
    ServerDriveQueryInformationRequest, ServerDriveQueryVolumeInformationRequest,
    ServerDriveSetInformationRequest,
};
use ironrdp_rdpdr::pdu::esc::{ScardCall, ScardIoCtlCode};
use ironrdp_svc::SvcMessage;

/// The most bytes one read request returns (servers ask for 64 KiB at most in practice).
pub const MAX_READ: u32 = 1024 * 1024;
/// The most files and folders the server may have open at once.
pub const MAX_OPEN: usize = 1024;
/// Longest drive name shown on the server.
const MAX_NAME: usize = 32;

// NTSTATUS values ironrdp-rdpdr has no constant for (MS-ERREF 2.3.1).
const OBJECT_NAME_INVALID: u32 = 0xC000_0033;
const OBJECT_PATH_NOT_FOUND: u32 = 0xC000_003A;
const FILE_IS_A_DIRECTORY: u32 = 0xC000_00BA;
const INSUFFICIENT_RESOURCES: u32 = 0xC000_009A;
const INVALID_HANDLE: u32 = 0xC000_0008;
const INVALID_PARAMETER: u32 = 0xC000_000D;
/// `FILE_CREATED` in a create response (ironrdp-rdpdr names only the other values).
const FILE_CREATED: u8 = 0x02;
/// `FILE_DEVICE_DISK` (MS-FSCC 2.5.10).
const FILE_DEVICE_DISK: u32 = 0x0000_0007;
/// Seconds from 1601-01-01 (FILETIME) to 1970-01-01.
const FILETIME_UNIX_OFFSET: u64 = 11_644_473_600;
/// The volume size reported to the server: the real free space is not probed (no portable
/// API in std), so the share looks like a 1 TiB volume with 512 GiB free.
const VOLUME_UNITS: i64 = 256 * 1024 * 1024;
const VOLUME_FREE_UNITS: i64 = VOLUME_UNITS / 2;
const SECTORS_PER_UNIT: u32 = 8;
const BYTES_PER_SECTOR: u32 = 512;

fn status(code: u32) -> NtStatus {
    NtStatus::from(code)
}

/// Why a folder cannot be shared.
#[derive(Debug, thiserror::Error)]
pub enum DriveShareError {
    #[error("the shared folder cannot be opened: {0}")]
    Unavailable(#[from] io::Error),
    #[error("the shared path is not a folder")]
    NotAFolder,
    #[error("a whole disk cannot be shared, only a folder on it")]
    WholeDisk,
}

/// A local folder shared with the server: the only part of the filesystem the drive exposes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriveShare {
    /// Canonical (links resolved), so containment checks compare like with like.
    root: PathBuf,
    name: String,
}

/// A server path mapped into the share.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Resolved {
    pub(crate) path: PathBuf,
    pub(crate) exists: bool,
}

impl DriveShare {
    /// Shares `folder`, which must exist; the drive is named after it.
    pub fn new(folder: &Path) -> Result<Self, DriveShareError> {
        let root = fs::canonicalize(folder)?;
        if !fs::metadata(&root)?.is_dir() {
            return Err(DriveShareError::NotAFolder);
        }
        if root.parent().is_none() {
            return Err(DriveShareError::WholeDisk);
        }
        let name = drive_name(&root);
        Ok(Self { root, name })
    }

    /// The shared folder, canonical.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The drive name the server shows.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Maps the server's `remote` path (`\dir\file`, relative to the drive) into the share.
    /// Anything that names a place outside it, or could, is an error status.
    pub(crate) fn resolve(&self, remote: &str) -> Result<Resolved, NtStatus> {
        let components = components(remote, cfg!(windows))?;
        let Some((last, parents)) = components.split_last() else {
            return Ok(Resolved {
                path: self.root.clone(),
                exists: true,
            });
        };
        let joined = components
            .iter()
            .fold(self.root.clone(), |path, part| path.join(part));
        match fs::canonicalize(&joined) {
            Ok(real) if self.contains(&real) => Ok(Resolved {
                path: real,
                exists: true,
            }),
            Ok(_) => Err(NtStatus::ACCESS_DENIED),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if fs::symlink_metadata(&joined).is_ok() {
                    // A dangling link: creating through it would write wherever it points.
                    return Err(NtStatus::ACCESS_DENIED);
                }
                let parent = parents
                    .iter()
                    .fold(self.root.clone(), |path, part| path.join(part));
                match fs::canonicalize(&parent) {
                    Ok(real) if self.contains(&real) && real.is_dir() => Ok(Resolved {
                        path: real.join(last),
                        exists: false,
                    }),
                    Ok(real) if self.contains(&real) => Err(status(OBJECT_PATH_NOT_FOUND)),
                    Ok(_) => Err(NtStatus::ACCESS_DENIED),
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        Err(status(OBJECT_PATH_NOT_FOUND))
                    }
                    Err(_) => Err(NtStatus::ACCESS_DENIED),
                }
            }
            Err(_) => Err(NtStatus::ACCESS_DENIED),
        }
    }

    fn contains(&self, real: &Path) -> bool {
        real.starts_with(&self.root)
    }
}

/// Characters no name may contain: controls, separators, stream and drive colons, wildcards
/// and the others MS-RDPEFS 2.2.1.3 refuses in a device name.
fn forbidden(c: char) -> bool {
    c.is_control() || matches!(c, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
}

/// The folder's name as the drive name, without [`forbidden`] characters, at most
/// [`MAX_NAME`] long.
fn drive_name(root: &Path) -> String {
    let name: String = root
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
        .chars()
        .filter(|c| !forbidden(*c))
        .take(MAX_NAME)
        .collect();
    if name.trim().is_empty() {
        "Transitus".to_owned()
    } else {
        name
    }
}

/// The components of a server path, each a plain name; see the module docs for what is
/// refused. `windows` adds the Win32 device names and trailing dots and spaces.
pub(crate) fn components(remote: &str, windows: bool) -> Result<Vec<&str>, NtStatus> {
    let mut parts = Vec::new();
    for part in remote.split(['\\', '/']).filter(|part| !part.is_empty()) {
        let invalid = part == "."
            || part == ".."
            || part.chars().any(forbidden)
            || (windows && (is_device_name(part) || part.ends_with(['.', ' '])));
        if invalid {
            return Err(status(OBJECT_NAME_INVALID));
        }
        parts.push(part);
    }
    Ok(parts)
}

/// Whether Windows maps `name` to a device (`CON`, `NUL.txt`, `com1 ` ...).
fn is_device_name(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches([' ', '.']);
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || ((upper.starts_with("COM") || upper.starts_with("LPT"))
        && upper.len() == 4
        && upper.as_bytes()[3].is_ascii_digit())
}

/// One file or folder the server opened.
#[derive(Debug)]
struct Handle {
    path: PathBuf,
    /// `None` for folders.
    file: Option<File>,
    writable: bool,
    delete_on_close: bool,
    /// The rest of a directory listing, for follow-up queries.
    listing: Option<std::vec::IntoIter<Entry>>,
}

/// What an I/O request gets back.
#[derive(Debug)]
enum Response {
    Pdu(RdpdrPdu),
    /// A PDU ironrdp-rdpdr has no type for, encoded here.
    Raw(Vec<u8>),
    /// Nothing yet (change notifications stay pending).
    Pending,
}

/// One directory listing entry.
#[derive(Debug)]
struct Entry {
    name: String,
    meta: Metadata,
}

/// The filesystem behind the redirected drive. See the module docs.
#[derive(Debug)]
pub(crate) struct DriveBackend {
    share: DriveShare,
    next_id: u32,
    open: HashMap<u32, Handle>,
}

impl_as_any!(DriveBackend);

impl DriveBackend {
    pub(crate) fn new(share: DriveShare) -> Self {
        Self {
            share,
            next_id: 1,
            open: HashMap::new(),
        }
    }

    /// The response to one I/O request.
    fn respond(&mut self, request: ServerDriveIoRequest) -> PduResult<Response> {
        let pdu = match request {
            ServerDriveIoRequest::ServerCreateDriveRequest(req) => self.create(req),
            ServerDriveIoRequest::DeviceCloseRequest(req) => self.close(req),
            ServerDriveIoRequest::DeviceReadRequest(req) => self.read(req),
            ServerDriveIoRequest::DeviceWriteRequest(req) => self.write(req),
            ServerDriveIoRequest::ServerDriveQueryInformationRequest(req) => {
                self.query_information(req)
            }
            ServerDriveIoRequest::ServerDriveSetInformationRequest(req) => {
                self.set_information(&req)?
            }
            ServerDriveIoRequest::ServerDriveQueryVolumeInformationRequest(req) => {
                self.query_volume(req)
            }
            ServerDriveIoRequest::ServerDriveQueryDirectoryRequest(req) => {
                self.query_directory(req)
            }
            ServerDriveIoRequest::DeviceControlRequest(req) => RdpdrPdu::DeviceControlResponse(
                DeviceControlResponse::new(req, NtStatus::SUCCESS, None),
            ),
            // Never completed, as FreeRDP does: the server stops waiting when it closes the
            // folder.
            ServerDriveIoRequest::ServerDriveNotifyChangeDirectoryRequest(_) => {
                return Ok(Response::Pending);
            }
            ServerDriveIoRequest::ServerDriveLockControlRequest(req) => {
                return Ok(Response::Raw(lock_response(&req.device_io_request)));
            }
        };
        Ok(Response::Pdu(pdu))
    }

    fn create(&mut self, req: DeviceCreateRequest) -> RdpdrPdu {
        let result = self.open_handle(&req);
        let (io_status, file_id, information) = match result {
            Ok((file_id, information)) => (NtStatus::SUCCESS, file_id, information),
            Err(status) => (status, 0, Information::empty()),
        };
        RdpdrPdu::DeviceCreateResponse(DeviceCreateResponse {
            device_io_reply: DeviceIoResponse::new(req.device_io_request, io_status),
            file_id,
            information,
        })
    }

    fn open_handle(&mut self, req: &DeviceCreateRequest) -> Result<(u32, Information), NtStatus> {
        if self.open.len() >= MAX_OPEN {
            return Err(status(INSUFFICIENT_RESOURCES));
        }
        let target = self.share.resolve(&req.path)?;
        let want_dir = req
            .create_options
            .contains(CreateOptions::FILE_DIRECTORY_FILE);
        let want_file = req
            .create_options
            .contains(CreateOptions::FILE_NON_DIRECTORY_FILE);
        let writable = req.desired_access.intersects(
            DesiredAccess::GENERIC_WRITE
                | DesiredAccess::GENERIC_ALL
                | DesiredAccess::FILE_WRITE_DATA_OR_FILE_ADD_FILE
                | DesiredAccess::FILE_APPEND_DATA_OR_FILE_ADD_SUBDIRECTORY,
        );
        let disposition = req.create_disposition;
        let is_dir = target.exists && target.path.is_dir();
        let (file, information) = if target.exists {
            if disposition == CreateDisposition::FILE_CREATE {
                return Err(NtStatus::OBJECT_NAME_COLLISION);
            }
            if is_dir {
                if want_file {
                    return Err(status(FILE_IS_A_DIRECTORY));
                }
                if disposition != CreateDisposition::FILE_OPEN
                    && disposition != CreateDisposition::FILE_OPEN_IF
                {
                    return Err(NtStatus::ACCESS_DENIED);
                }
                (None, Information::FILE_OPENED)
            } else {
                if want_dir {
                    return Err(NtStatus::NOT_A_DIRECTORY);
                }
                let (truncate, information) = match disposition {
                    CreateDisposition::FILE_SUPERSEDE => (true, Information::FILE_SUPERSEDED),
                    CreateDisposition::FILE_OVERWRITE | CreateDisposition::FILE_OVERWRITE_IF => {
                        (true, Information::FILE_OVERWRITTEN)
                    }
                    _ => (false, Information::FILE_OPENED),
                };
                let file = OpenOptions::new()
                    .read(true)
                    .write(writable || truncate)
                    .truncate(truncate)
                    .open(&target.path)
                    .map_err(|err| io_status(&err))?;
                (Some(file), information)
            }
        } else {
            if disposition == CreateDisposition::FILE_OPEN
                || disposition == CreateDisposition::FILE_OVERWRITE
            {
                // STATUS_NO_SUCH_FILE for a missing file, as FreeRDP answers: xrdp turns any
                // other status of a lookup into EIO, so nothing could be created.
                return Err(NtStatus::NO_SUCH_FILE);
            }
            let created = Information::from_bits_retain(FILE_CREATED);
            if want_dir {
                fs::create_dir(&target.path).map_err(|err| io_status(&err))?;
                (None, created)
            } else {
                let file = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .open(&target.path)
                    .map_err(|err| io_status(&err))?;
                (Some(file), created)
            }
        };
        let file_id = self.next_id;
        self.next_id = self.next_id.checked_add(1).unwrap_or(1);
        let writable = file.is_some() && (writable || information != Information::FILE_OPENED);
        self.open.insert(
            file_id,
            Handle {
                path: target.path,
                file,
                writable,
                delete_on_close: req
                    .create_options
                    .contains(CreateOptions::FILE_DELETE_ON_CLOSE),
                listing: None,
            },
        );
        Ok((file_id, information))
    }

    fn close(&mut self, req: DeviceCloseRequest) -> RdpdrPdu {
        let io_status = match self.open.remove(&req.device_io_request.file_id) {
            Some(handle) => {
                let is_dir = handle.file.is_none();
                drop(handle.file);
                if handle.delete_on_close && handle.path != self.share.root {
                    let removed = if is_dir {
                        fs::remove_dir(&handle.path)
                    } else {
                        fs::remove_file(&handle.path)
                    };
                    if let Err(err) = removed {
                        tracing::debug!(error = %err, "a redirected-drive delete failed");
                    }
                }
                NtStatus::SUCCESS
            }
            None => status(INVALID_HANDLE),
        };
        RdpdrPdu::DeviceCloseResponse(DeviceCloseResponse {
            device_io_response: DeviceIoResponse::new(req.device_io_request, io_status),
        })
    }

    fn read(&mut self, req: DeviceReadRequest) -> RdpdrPdu {
        let result = match self.open.get_mut(&req.device_io_request.file_id) {
            Some(Handle {
                file: Some(file), ..
            }) => read_at(file, req.offset, req.length.min(MAX_READ)).map_err(|e| io_status(&e)),
            Some(_) => Err(status(FILE_IS_A_DIRECTORY)),
            None => Err(status(INVALID_HANDLE)),
        };
        let (io_status, read_data) = match result {
            Ok(data) => (NtStatus::SUCCESS, data),
            Err(status) => (status, Vec::new()),
        };
        RdpdrPdu::DeviceReadResponse(DeviceReadResponse {
            device_io_reply: DeviceIoResponse::new(req.device_io_request, io_status),
            read_data,
        })
    }

    fn write(&mut self, req: DeviceWriteRequest) -> RdpdrPdu {
        let result = match self.open.get_mut(&req.device_io_request.file_id) {
            Some(Handle {
                file: Some(file),
                writable: true,
                ..
            }) => write_at(file, req.offset, &req.write_data).map_err(|e| io_status(&e)),
            Some(Handle { file: Some(_), .. }) => Err(NtStatus::ACCESS_DENIED),
            Some(_) => Err(status(FILE_IS_A_DIRECTORY)),
            None => Err(status(INVALID_HANDLE)),
        };
        let (io_status, length) = match result {
            Ok(()) => (
                NtStatus::SUCCESS,
                u32::try_from(req.write_data.len()).unwrap_or(u32::MAX),
            ),
            Err(status) => (status, 0),
        };
        RdpdrPdu::DeviceWriteResponse(DeviceWriteResponse {
            device_io_reply: DeviceIoResponse::new(req.device_io_request, io_status),
            length,
        })
    }

    fn query_information(&mut self, req: ServerDriveQueryInformationRequest) -> RdpdrPdu {
        let result = self
            .metadata(req.device_io_request.file_id)
            .and_then(|(meta, name)| {
                let attributes = attributes(&meta, &name);
                let level = req.file_info_class_lvl;
                if level == FileInformationClassLevel::FILE_BASIC_INFORMATION {
                    Ok(FileInformationClass::Basic(FileBasicInformation {
                        creation_time: filetime(meta.created().ok()),
                        last_access_time: filetime(meta.accessed().ok()),
                        last_write_time: filetime(meta.modified().ok()),
                        change_time: filetime(meta.modified().ok()),
                        file_attributes: attributes,
                    }))
                } else if level == FileInformationClassLevel::FILE_STANDARD_INFORMATION {
                    let size = size(&meta);
                    Ok(FileInformationClass::Standard(FileStandardInformation {
                        allocation_size: size,
                        end_of_file: size,
                        number_of_links: 1,
                        delete_pending: Boolean::False,
                        directory: if meta.is_dir() {
                            Boolean::True
                        } else {
                            Boolean::False
                        },
                    }))
                } else if level == FileInformationClassLevel::FILE_ATTRIBUTE_TAG_INFORMATION {
                    Ok(FileInformationClass::AttributeTag(
                        FileAttributeTagInformation {
                            file_attributes: attributes,
                            reparse_tag: 0,
                        },
                    ))
                } else {
                    Err(NtStatus::NOT_SUPPORTED)
                }
            });
        let (io_status, buffer) = split(result);
        RdpdrPdu::ClientDriveQueryInformationResponse(ClientDriveQueryInformationResponse {
            device_io_response: DeviceIoResponse::new(req.device_io_request, io_status),
            buffer,
        })
    }

    fn metadata(&self, file_id: u32) -> Result<(Metadata, String), NtStatus> {
        let handle = self.open.get(&file_id).ok_or(status(INVALID_HANDLE))?;
        let meta = match &handle.file {
            Some(file) => file.metadata(),
            None => fs::metadata(&handle.path),
        }
        .map_err(|err| io_status(&err))?;
        Ok((meta, file_name(&handle.path)))
    }

    fn set_information(&mut self, req: &ServerDriveSetInformationRequest) -> PduResult<RdpdrPdu> {
        let io_status = match self.apply_information(req) {
            Ok(()) => NtStatus::SUCCESS,
            Err(status) => status,
        };
        let response = ClientDriveSetInformationResponse::new(req, io_status)
            .map_err(|err| ironrdp_pdu::encode_err!(err))?;
        Ok(RdpdrPdu::ClientDriveSetInformationResponse(response))
    }

    fn apply_information(
        &mut self,
        req: &ServerDriveSetInformationRequest,
    ) -> Result<(), NtStatus> {
        let root = self.share.root.clone();
        let handle = self
            .open
            .get_mut(&req.device_io_request.file_id)
            .ok_or(status(INVALID_HANDLE))?;
        match &req.set_buffer {
            FileInformationClass::EndOfFile(info) => {
                let length =
                    u64::try_from(info.end_of_file).map_err(|_| status(INVALID_PARAMETER))?;
                match (&handle.file, handle.writable) {
                    (Some(file), true) => file.set_len(length).map_err(|err| io_status(&err)),
                    (Some(_), false) => Err(NtStatus::ACCESS_DENIED),
                    (None, _) => Err(status(FILE_IS_A_DIRECTORY)),
                }
            }
            FileInformationClass::Disposition(info) => {
                if handle.path == root {
                    return Err(NtStatus::ACCESS_DENIED);
                }
                if info.delete_pending != 0
                    && handle.file.is_none()
                    && fs::read_dir(&handle.path)
                        .map_err(|err| io_status(&err))?
                        .next()
                        .is_some()
                {
                    return Err(NtStatus::DIRECTORY_NOT_EMPTY);
                }
                handle.delete_on_close = info.delete_pending != 0;
                Ok(())
            }
            FileInformationClass::Rename(info) => {
                if handle.path == root {
                    return Err(NtStatus::ACCESS_DENIED);
                }
                let target = self.share.resolve(&info.file_name)?;
                if target.path == root {
                    return Err(NtStatus::ACCESS_DENIED);
                }
                if target.exists && info.replace_if_exists == Boolean::False {
                    return Err(NtStatus::OBJECT_NAME_COLLISION);
                }
                fs::rename(&handle.path, &target.path).map_err(|err| io_status(&err))?;
                handle.path = target.path;
                Ok(())
            }
            // Times, attributes and allocation hints are accepted and not applied.
            FileInformationClass::Basic(_) | FileInformationClass::Allocation(_) => Ok(()),
            _ => Err(NtStatus::NOT_SUPPORTED),
        }
    }

    fn query_volume(&self, req: ServerDriveQueryVolumeInformationRequest) -> RdpdrPdu {
        let level = req.fs_info_class_lvl;
        let buffer = if level == FileSystemInformationClassLevel::FILE_FS_VOLUME_INFORMATION {
            Some(FileSystemInformationClass::FileFsVolumeInformation(
                FileFsVolumeInformation {
                    volume_creation_time: 0,
                    volume_serial_number: 0x7452_4450,
                    supports_objects: Boolean::False,
                    volume_label: self.share.name.clone(),
                },
            ))
        } else if level == FileSystemInformationClassLevel::FILE_FS_SIZE_INFORMATION {
            Some(FileSystemInformationClass::FileFsSizeInformation(
                FileFsSizeInformation {
                    total_alloc_units: VOLUME_UNITS,
                    available_alloc_units: VOLUME_FREE_UNITS,
                    sectors_per_alloc_unit: SECTORS_PER_UNIT,
                    bytes_per_sector: BYTES_PER_SECTOR,
                },
            ))
        } else if level == FileSystemInformationClassLevel::FILE_FS_FULL_SIZE_INFORMATION {
            Some(FileSystemInformationClass::FileFsFullSizeInformation(
                FileFsFullSizeInformation {
                    total_alloc_units: VOLUME_UNITS,
                    caller_available_alloc_units: VOLUME_FREE_UNITS,
                    actual_available_alloc_units: VOLUME_FREE_UNITS,
                    sectors_per_alloc_unit: SECTORS_PER_UNIT,
                    bytes_per_sector: BYTES_PER_SECTOR,
                },
            ))
        } else if level == FileSystemInformationClassLevel::FILE_FS_ATTRIBUTE_INFORMATION {
            let mut attributes = FileSystemAttributes::FILE_CASE_PRESERVED_NAMES
                | FileSystemAttributes::FILE_UNICODE_ON_DISK;
            if !cfg!(windows) {
                attributes |= FileSystemAttributes::FILE_CASE_SENSITIVE_SEARCH;
            }
            Some(FileSystemInformationClass::FileFsAttributeInformation(
                FileFsAttributeInformation {
                    file_system_attributes: attributes,
                    max_component_name_len: 255,
                    file_system_name: "NTFS".to_owned(),
                },
            ))
        } else if level == FileSystemInformationClassLevel::FILE_FS_DEVICE_INFORMATION {
            Some(FileSystemInformationClass::FileFsDeviceInformation(
                FileFsDeviceInformation {
                    device_type: FILE_DEVICE_DISK,
                    characteristics: Characteristics::empty(),
                },
            ))
        } else {
            None
        };
        let io_status = if buffer.is_some() {
            NtStatus::SUCCESS
        } else {
            NtStatus::NOT_SUPPORTED
        };
        RdpdrPdu::ClientDriveQueryVolumeInformationResponse(
            ClientDriveQueryVolumeInformationResponse::new(
                req.device_io_request,
                io_status,
                buffer,
            ),
        )
    }

    fn query_directory(&mut self, req: ServerDriveQueryDirectoryRequest) -> RdpdrPdu {
        let result = self.next_entry(&req).and_then(|entry| {
            let name = entry.name;
            let meta = entry.meta;
            let attributes = attributes(&meta, &name);
            let (created, accessed, written) = (
                filetime(meta.created().ok()),
                filetime(meta.accessed().ok()),
                filetime(meta.modified().ok()),
            );
            let size = size(&meta);
            let level = req.file_info_class_lvl;
            if level == FileInformationClassLevel::FILE_BOTH_DIRECTORY_INFORMATION {
                Ok(FileInformationClass::BothDirectory(
                    FileBothDirectoryInformation::new(
                        created, accessed, written, written, size, attributes, name,
                    ),
                ))
            } else if level == FileInformationClassLevel::FILE_FULL_DIRECTORY_INFORMATION {
                Ok(FileInformationClass::FullDirectory(
                    FileFullDirectoryInformation::new(
                        created, accessed, written, written, size, attributes, name,
                    ),
                ))
            } else if level == FileInformationClassLevel::FILE_DIRECTORY_INFORMATION {
                Ok(FileInformationClass::Directory(
                    FileDirectoryInformation::new(
                        created, accessed, written, written, size, attributes, name,
                    ),
                ))
            } else if level == FileInformationClassLevel::FILE_NAMES_INFORMATION {
                Ok(FileInformationClass::Names(FileNamesInformation::new(name)))
            } else {
                Err(NtStatus::NOT_SUPPORTED)
            }
        });
        let (io_status, buffer) = split(result);
        RdpdrPdu::ClientDriveQueryDirectoryResponse(ClientDriveQueryDirectoryResponse {
            device_io_reply: DeviceIoResponse::new(req.device_io_request, io_status),
            buffer,
        })
    }

    /// The next listing entry of the folder handle; the first query (`initial_query`) lists
    /// the entries of `path`'s folder that match its last component.
    fn next_entry(&mut self, req: &ServerDriveQueryDirectoryRequest) -> Result<Entry, NtStatus> {
        let handle = self
            .open
            .get_mut(&req.device_io_request.file_id)
            .ok_or(status(INVALID_HANDLE))?;
        if req.initial_query != 0 {
            let (folder, pattern) = match req.path.rsplit_once('\\') {
                Some((folder, pattern)) => (folder, pattern),
                None => ("", req.path.as_str()),
            };
            let folder = self.share.resolve(folder)?;
            if !folder.exists || !folder.path.is_dir() {
                return Err(NtStatus::NO_SUCH_FILE);
            }
            let entries = list(&folder.path, pattern).map_err(|err| io_status(&err))?;
            let mut entries = entries.into_iter();
            let first = entries.next().ok_or(NtStatus::NO_SUCH_FILE)?;
            handle.listing = Some(entries);
            return Ok(first);
        }
        handle
            .listing
            .as_mut()
            .and_then(Iterator::next)
            .ok_or(NtStatus::NO_MORE_FILES)
    }
}

impl RdpdrBackend for DriveBackend {
    fn handle_server_device_announce_response(
        &mut self,
        _: ServerDeviceAnnounceResponse,
    ) -> PduResult<()> {
        Ok(())
    }

    fn handle_scard_call(
        &mut self,
        _: DeviceControlRequest<ScardIoCtlCode>,
        _: ScardCall,
    ) -> PduResult<()> {
        // Smart card calls go to `super::smartcard` (7-11); `super::Devices` routes them.
        Ok(())
    }

    fn handle_drive_io_request(&mut self, req: ServerDriveIoRequest) -> PduResult<Vec<SvcMessage>> {
        Ok(match self.respond(req)? {
            Response::Pdu(pdu) => vec![SvcMessage::from(pdu)],
            Response::Raw(pdu) => vec![SvcMessage::from(pdu)],
            Response::Pending => Vec::new(),
        })
    }
}

/// DR_DRIVE_LOCK_RSP (MS-RDPEFS 2.2.3.4.12), which ironrdp-rdpdr has no type for: the shared
/// header, the device I/O response and 5 bytes of padding. Locks are granted without being
/// taken, as FreeRDP does.
fn lock_response(req: &DeviceIoRequest) -> Vec<u8> {
    const RDPDR_CTYP_CORE: u16 = 0x4472;
    const PAKID_CORE_DEVICE_IOCOMPLETION: u16 = 0x4943;
    let mut pdu = Vec::with_capacity(21);
    pdu.extend_from_slice(&RDPDR_CTYP_CORE.to_le_bytes());
    pdu.extend_from_slice(&PAKID_CORE_DEVICE_IOCOMPLETION.to_le_bytes());
    pdu.extend_from_slice(&req.device_id.to_le_bytes());
    pdu.extend_from_slice(&req.completion_id.to_le_bytes());
    pdu.extend_from_slice(&u32::from(NtStatus::SUCCESS).to_le_bytes());
    pdu.extend_from_slice(&[0; 5]);
    pdu
}

/// The entries of `folder` whose names match `pattern` (`*`, `?`, case-insensitive), in name
/// order. Names that are not valid Unicode cannot be sent and are skipped. Metadata is the
/// entry's own: a link is reported as a link, not as what it points to.
fn list(folder: &Path, pattern: &str) -> io::Result<Vec<Entry>> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !matches_pattern(pattern, &name) {
            continue;
        }
        entries.push(Entry {
            meta: fs::symlink_metadata(entry.path())?,
            name,
        });
    }
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(entries)
}

/// DOS-style wildcard match: `*` any run, `?` one character, case-insensitive; `*.*` is `*`.
fn matches_pattern(pattern: &str, name: &str) -> bool {
    fn go(pattern: &[char], name: &[char]) -> bool {
        match (pattern.split_first(), name.split_first()) {
            (None, None) => true,
            (Some(('*', rest)), _) => {
                go(rest, name)
                    || name
                        .split_first()
                        .is_some_and(|(_, tail)| go(pattern, tail))
            }
            (Some(('?', rest)), Some((_, tail))) => go(rest, tail),
            (Some((p, rest)), Some((n, tail))) => {
                p.to_lowercase().eq(n.to_lowercase()) && go(rest, tail)
            }
            _ => false,
        }
    }
    let pattern = if pattern == "*.*" || pattern.is_empty() {
        "*"
    } else {
        pattern
    };
    let pattern: Vec<char> = pattern.chars().collect();
    let name: Vec<char> = name.chars().collect();
    go(&pattern, &name)
}

fn read_at(file: &mut File, offset: u64, length: u32) -> io::Result<Vec<u8>> {
    file.seek(SeekFrom::Start(offset))?;
    let mut data = Vec::new();
    file.take(u64::from(length)).read_to_end(&mut data)?;
    Ok(data)
}

fn write_at(file: &mut File, offset: u64, data: &[u8]) -> io::Result<()> {
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(data)
}

fn split<T>(result: Result<T, NtStatus>) -> (NtStatus, Option<T>) {
    match result {
        Ok(value) => (NtStatus::SUCCESS, Some(value)),
        Err(status) => (status, None),
    }
}

/// The NTSTATUS for a failed local file operation.
fn io_status(err: &io::Error) -> NtStatus {
    match err.kind() {
        io::ErrorKind::NotFound => NtStatus::NO_SUCH_FILE,
        io::ErrorKind::AlreadyExists => NtStatus::OBJECT_NAME_COLLISION,
        io::ErrorKind::PermissionDenied => NtStatus::ACCESS_DENIED,
        io::ErrorKind::DirectoryNotEmpty => NtStatus::DIRECTORY_NOT_EMPTY,
        io::ErrorKind::NotADirectory => NtStatus::NOT_A_DIRECTORY,
        io::ErrorKind::IsADirectory => status(FILE_IS_A_DIRECTORY),
        _ => NtStatus::UNSUCCESSFUL,
    }
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn size(meta: &Metadata) -> i64 {
    if meta.is_dir() {
        0
    } else {
        i64::try_from(meta.len()).unwrap_or(i64::MAX)
    }
}

/// A time as a FILETIME (100 ns since 1601); 0 when unknown.
fn filetime(time: Option<SystemTime>) -> i64 {
    time.and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .and_then(|since| {
            let seconds = since.as_secs().checked_add(FILETIME_UNIX_OFFSET)?;
            let ticks = seconds
                .checked_mul(10_000_000)?
                .checked_add(u64::from(since.subsec_nanos() / 100))?;
            i64::try_from(ticks).ok()
        })
        .unwrap_or(0)
}

fn attributes(meta: &Metadata, name: &str) -> FileAttributes {
    let mut attributes = if meta.is_dir() {
        FileAttributes::FILE_ATTRIBUTE_DIRECTORY
    } else {
        FileAttributes::FILE_ATTRIBUTE_ARCHIVE
    };
    if meta.permissions().readonly() {
        attributes |= FileAttributes::FILE_ATTRIBUTE_READONLY;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        let _ = name;
        attributes |= FileAttributes::from_bits_retain(meta.file_attributes())
            & (FileAttributes::FILE_ATTRIBUTE_HIDDEN | FileAttributes::FILE_ATTRIBUTE_SYSTEM);
    }
    #[cfg(not(windows))]
    if name.starts_with('.') {
        attributes |= FileAttributes::FILE_ATTRIBUTE_HIDDEN;
    }
    attributes
}

#[cfg(test)]
mod tests {
    use ironrdp_rdpdr::pdu::efs::{
        FileDispositionInformation, FileEndOfFileInformation, FileRenameInformation, MajorFunction,
        MinorFunction, SharedAccess,
    };

    use super::*;

    /// A shared folder `share` next to a sibling `outside` holding `secret.txt`, which the
    /// server must never reach.
    struct Fixture {
        _dir: tempfile::TempDir,
        share: PathBuf,
        outside: PathBuf,
        backend: DriveBackend,
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().expect("tempdir");
        let share = dir.path().join("share");
        let outside = dir.path().join("outside");
        fs::create_dir_all(share.join("sub")).expect("share");
        fs::create_dir(&outside).expect("outside");
        fs::write(share.join("inside.txt"), b"inside").expect("inside");
        fs::write(outside.join("secret.txt"), b"secret").expect("secret");
        let backend = DriveBackend::new(DriveShare::new(&share).expect("share"));
        Fixture {
            _dir: dir,
            share,
            outside,
            backend,
        }
    }

    /// `link` inside the share pointing at `target` outside it: a symbolic link on Unix, a
    /// junction on Windows (no privilege needed, unlike symbolic links there).
    fn link_dir(target: &Path, link: &Path) {
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, link).expect("symlink");
        #[cfg(windows)]
        {
            let made = std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(link)
                .arg(target)
                .output()
                .expect("mklink");
            assert!(made.status.success(), "mklink /J failed: {made:?}");
        }
    }

    fn io(file_id: u32, major_function: MajorFunction) -> DeviceIoRequest {
        DeviceIoRequest {
            device_id: 1,
            file_id,
            completion_id: 7,
            major_function,
            minor_function: MinorFunction::from(0),
        }
    }

    fn pdu(response: PduResult<Response>) -> RdpdrPdu {
        match response.expect("response") {
            Response::Pdu(pdu) => pdu,
            other => panic!("not a PDU: {other:?}"),
        }
    }

    impl DriveBackend {
        fn create_at(
            &mut self,
            path: &str,
            disposition: CreateDisposition,
            options: CreateOptions,
            access: DesiredAccess,
        ) -> Result<u32, NtStatus> {
            let request = DeviceCreateRequest {
                device_io_request: io(0, MajorFunction::Create),
                desired_access: access,
                allocation_size: 0,
                file_attributes: FileAttributes::empty(),
                shared_access: SharedAccess::empty(),
                create_disposition: disposition,
                create_options: options,
                path: path.to_owned(),
            };
            match pdu(self.respond(ServerDriveIoRequest::ServerCreateDriveRequest(request))) {
                RdpdrPdu::DeviceCreateResponse(r)
                    if r.device_io_reply.io_status == NtStatus::SUCCESS =>
                {
                    Ok(r.file_id)
                }
                RdpdrPdu::DeviceCreateResponse(r) => Err(r.device_io_reply.io_status),
                other => panic!("{other:?}"),
            }
        }

        fn open_at(&mut self, path: &str) -> Result<u32, NtStatus> {
            self.create_at(
                path,
                CreateDisposition::FILE_OPEN,
                CreateOptions::empty(),
                DesiredAccess::GENERIC_READ,
            )
        }

        fn read_all(&mut self, file_id: u32) -> Result<Vec<u8>, NtStatus> {
            let request = DeviceReadRequest {
                device_io_request: io(file_id, MajorFunction::Read),
                length: u32::MAX,
                offset: 0,
            };
            match pdu(self.respond(ServerDriveIoRequest::DeviceReadRequest(request))) {
                RdpdrPdu::DeviceReadResponse(r)
                    if r.device_io_reply.io_status == NtStatus::SUCCESS =>
                {
                    Ok(r.read_data)
                }
                RdpdrPdu::DeviceReadResponse(r) => Err(r.device_io_reply.io_status),
                other => panic!("{other:?}"),
            }
        }

        fn write_all(&mut self, file_id: u32, data: &[u8]) -> NtStatus {
            let request = DeviceWriteRequest {
                device_io_request: io(file_id, MajorFunction::Write),
                offset: 0,
                write_data: data.to_vec(),
            };
            match pdu(self.respond(ServerDriveIoRequest::DeviceWriteRequest(request))) {
                RdpdrPdu::DeviceWriteResponse(r) => r.device_io_reply.io_status,
                other => panic!("{other:?}"),
            }
        }

        fn close_id(&mut self, file_id: u32) -> NtStatus {
            let request = DeviceCloseRequest {
                device_io_request: io(file_id, MajorFunction::Close),
            };
            match pdu(self.respond(ServerDriveIoRequest::DeviceCloseRequest(request))) {
                RdpdrPdu::DeviceCloseResponse(r) => r.device_io_response.io_status,
                other => panic!("{other:?}"),
            }
        }

        fn set(&mut self, file_id: u32, info: FileInformationClass) -> NtStatus {
            let request = ServerDriveSetInformationRequest {
                device_io_request: io(file_id, MajorFunction::SetInformation),
                set_buffer: info,
            };
            let request = ServerDriveIoRequest::ServerDriveSetInformationRequest(request);
            match pdu(self.respond(request)) {
                // The response's fields are private: read IoStatus off the wire (after the
                // shared header, the device id and the completion id).
                pdu @ RdpdrPdu::ClientDriveSetInformationResponse(_) => {
                    let bytes = ironrdp_core::encode_vec(&pdu).expect("encode");
                    let status = bytes[12..16].try_into().expect("status");
                    NtStatus::from(u32::from_le_bytes(status))
                }
                other => panic!("{other:?}"),
            }
        }

        /// Every name a listing of `pattern` (`\dir\*`) returns.
        fn names(&mut self, pattern: &str) -> Result<Vec<String>, NtStatus> {
            let folder = self.open_at("\\")?;
            let mut names = Vec::new();
            let mut initial = 1;
            loop {
                let request = ServerDriveQueryDirectoryRequest {
                    device_io_request: io(folder, MajorFunction::DirectoryControl),
                    file_info_class_lvl: FileInformationClassLevel::FILE_BOTH_DIRECTORY_INFORMATION,
                    initial_query: initial,
                    path: pattern.to_owned(),
                };
                initial = 0;
                let request = ServerDriveIoRequest::ServerDriveQueryDirectoryRequest(request);
                match pdu(self.respond(request)) {
                    RdpdrPdu::ClientDriveQueryDirectoryResponse(
                        ClientDriveQueryDirectoryResponse {
                            buffer: Some(FileInformationClass::BothDirectory(info)),
                            ..
                        },
                    ) => names.push(info.file_name),
                    RdpdrPdu::ClientDriveQueryDirectoryResponse(r)
                        if r.device_io_reply.io_status == NtStatus::NO_MORE_FILES =>
                    {
                        break;
                    }
                    RdpdrPdu::ClientDriveQueryDirectoryResponse(r) => {
                        self.close_id(folder);
                        return Err(r.device_io_reply.io_status);
                    }
                    other => panic!("{other:?}"),
                }
            }
            self.close_id(folder);
            Ok(names)
        }
    }

    fn rename(name: &str) -> FileInformationClass {
        FileInformationClass::Rename(FileRenameInformation {
            replace_if_exists: Boolean::False,
            file_name: name.to_owned(),
        })
    }

    fn delete() -> FileInformationClass {
        FileInformationClass::Disposition(FileDispositionInformation { delete_pending: 1 })
    }

    #[test]
    fn server_paths_that_could_leave_the_folder_are_refused_before_touching_the_disk() {
        for path in [
            "..",
            "\\..\\outside\\secret.txt",
            "\\sub\\..\\..\\outside",
            "sub/../../outside",
            "\\.\\inside.txt",
            "\\C:\\Windows",
            "\\inside.txt:stream",
            "\\*",
            "\\a\u{0}b",
        ] {
            assert_eq!(
                components(path, false),
                Err(status(OBJECT_NAME_INVALID)),
                "{path:?}"
            );
        }
        assert_eq!(
            components("\\sub\\\\file.txt", false),
            Ok(vec!["sub", "file.txt"])
        );
        assert_eq!(components("\\", false), Ok(Vec::new()));
        for device in ["CON", "nul.txt", "com1", "LPT9.log", "conout$", "AUX "] {
            assert_eq!(
                components(device, true),
                Err(status(OBJECT_NAME_INVALID)),
                "{device:?}"
            );
            assert!(components(device, false).is_ok(), "{device:?} off Windows");
        }
        assert!(components("console.log", true).is_ok());
        assert!(components("com10", true).is_ok());
        // Win32 strips these, so `secret.txt.` would alias `secret.txt`.
        for aliased in ["secret.txt.", "folder ", "..."] {
            assert_eq!(
                components(aliased, true),
                Err(status(OBJECT_NAME_INVALID)),
                "{aliased:?}"
            );
        }
        assert!(
            components("folder ", false).is_ok(),
            "a valid name off Windows"
        );
    }

    #[test]
    fn paths_resolve_inside_the_share_only() {
        let f = fixture();
        let share = &f.backend.share;
        let root = share.root().to_owned();
        assert_eq!(share.resolve("\\").expect("root").path, root);
        let inside = share.resolve("\\inside.txt").expect("inside");
        assert!(inside.exists && inside.path.starts_with(&root));
        let new = share.resolve("\\sub\\new.txt").expect("new");
        assert!(!new.exists && new.path.starts_with(&root));
        assert_eq!(
            share.resolve("\\missing\\new.txt"),
            Err(status(OBJECT_PATH_NOT_FOUND))
        );
    }

    #[test]
    fn a_link_inside_the_share_that_points_outside_is_refused() {
        let mut f = fixture();
        link_dir(&f.outside, &f.share.join("escape"));
        let share = &f.backend.share;
        assert_eq!(share.resolve("\\escape"), Err(NtStatus::ACCESS_DENIED));
        assert_eq!(
            share.resolve("\\escape\\secret.txt"),
            Err(NtStatus::ACCESS_DENIED)
        );
        assert_eq!(
            share.resolve("\\escape\\new.txt"),
            Err(NtStatus::ACCESS_DENIED)
        );

        assert_eq!(
            f.backend.open_at("\\escape\\secret.txt"),
            Err(NtStatus::ACCESS_DENIED)
        );
        assert_eq!(
            f.backend.create_at(
                "\\escape\\planted.txt",
                CreateDisposition::FILE_CREATE,
                CreateOptions::FILE_NON_DIRECTORY_FILE,
                DesiredAccess::GENERIC_WRITE,
            ),
            Err(NtStatus::ACCESS_DENIED)
        );
        assert!(!f.outside.join("planted.txt").exists());
        let id = f.backend.open_at("\\inside.txt").expect("open");
        assert_eq!(
            f.backend.set(id, rename("\\escape\\moved.txt")),
            NtStatus::ACCESS_DENIED
        );
        assert!(!f.outside.join("moved.txt").exists());
        // Listed as itself, so the listing leaks nothing about the target.
        assert!(
            f.backend
                .names("\\*")
                .expect("list")
                .contains(&"escape".to_owned())
        );
    }

    #[test]
    fn a_dangling_link_cannot_be_created_through() {
        let f = fixture();
        let target = f.outside.join("not-yet");
        link_dir(&target, &f.share.join("dangling"));
        assert_eq!(
            f.backend.share.resolve("\\dangling"),
            Err(NtStatus::ACCESS_DENIED)
        );
        assert!(!target.exists());
    }

    #[test]
    fn the_server_sees_the_share_and_nothing_beside_it() {
        let mut f = fixture();
        assert_eq!(
            f.backend.names("\\*").expect("listing"),
            ["inside.txt", "sub"]
        );
        assert_eq!(
            f.backend.names("\\*.txt").expect("filtered"),
            ["inside.txt"]
        );
        assert_eq!(f.backend.names("\\sub\\*"), Err(NtStatus::NO_SUCH_FILE));
        assert_eq!(
            f.backend.names("\\..\\*"),
            Err(status(OBJECT_NAME_INVALID)),
            "no listing above the root"
        );

        let id = f.backend.open_at("\\inside.txt").expect("open");
        assert_eq!(f.backend.read_all(id).expect("read"), b"inside");
        assert_eq!(f.backend.close_id(id), NtStatus::SUCCESS);
        assert_eq!(f.backend.read_all(id), Err(status(INVALID_HANDLE)));
    }

    #[test]
    fn files_are_created_written_renamed_and_deleted_inside_the_share() {
        let mut f = fixture();
        let id = f
            .backend
            .create_at(
                "\\sub\\new.txt",
                CreateDisposition::FILE_CREATE,
                CreateOptions::FILE_NON_DIRECTORY_FILE,
                DesiredAccess::GENERIC_WRITE,
            )
            .expect("create");
        assert_eq!(
            f.backend.write_all(id, b"from the server"),
            NtStatus::SUCCESS
        );
        let truncate = FileInformationClass::EndOfFile(FileEndOfFileInformation { end_of_file: 4 });
        assert_eq!(f.backend.set(id, truncate), NtStatus::SUCCESS);
        // A rename target above the root is refused and the file stays where it was.
        assert_eq!(
            f.backend.set(id, rename("\\..\\outside\\stolen.txt")),
            status(OBJECT_NAME_INVALID)
        );
        assert_eq!(
            f.backend.set(id, rename("\\inside.txt")),
            NtStatus::OBJECT_NAME_COLLISION
        );
        assert_eq!(
            f.backend.set(id, rename("\\renamed.txt")),
            NtStatus::SUCCESS
        );
        f.backend.close_id(id);
        assert_eq!(
            fs::read(f.share.join("renamed.txt")).expect("renamed"),
            b"from"
        );
        assert!(!f.outside.join("stolen.txt").exists());

        let id = f.backend.open_at("\\renamed.txt").expect("open");
        assert_eq!(
            f.backend.write_all(id, b"x"),
            NtStatus::ACCESS_DENIED,
            "opened for reading only"
        );
        assert_eq!(f.backend.set(id, delete()), NtStatus::SUCCESS);
        f.backend.close_id(id);
        assert!(!f.share.join("renamed.txt").exists());

        fs::write(f.share.join("sub").join("keep.txt"), b"k").expect("keep");
        let dir = f.backend.open_at("\\sub").expect("folder");
        assert_eq!(f.backend.set(dir, delete()), NtStatus::DIRECTORY_NOT_EMPTY);
        f.backend.close_id(dir);
        let root = f.backend.open_at("\\").expect("root");
        assert_eq!(f.backend.set(root, delete()), NtStatus::ACCESS_DENIED);
        assert_eq!(
            f.backend.set(root, rename("\\moved")),
            NtStatus::ACCESS_DENIED
        );
        f.backend.close_id(root);
        assert!(f.share.join("sub").join("keep.txt").is_file());
    }

    #[test]
    fn dispositions_follow_the_create_semantics() {
        let mut f = fixture();
        let options = || CreateOptions::FILE_NON_DIRECTORY_FILE;
        let write = || DesiredAccess::GENERIC_WRITE;
        assert_eq!(
            f.backend.create_at(
                "\\inside.txt",
                CreateDisposition::FILE_CREATE,
                options(),
                write()
            ),
            Err(NtStatus::OBJECT_NAME_COLLISION)
        );
        assert_eq!(
            f.backend.open_at("\\missing.txt"),
            Err(NtStatus::NO_SUCH_FILE)
        );
        assert_eq!(
            f.backend
                .create_at("\\sub", CreateDisposition::FILE_OPEN, options(), write()),
            Err(status(FILE_IS_A_DIRECTORY))
        );
        assert_eq!(
            f.backend.create_at(
                "\\inside.txt",
                CreateDisposition::FILE_OPEN,
                CreateOptions::FILE_DIRECTORY_FILE,
                write()
            ),
            Err(NtStatus::NOT_A_DIRECTORY)
        );
        let id = f
            .backend
            .create_at(
                "\\inside.txt",
                CreateDisposition::FILE_OVERWRITE_IF,
                options(),
                write(),
            )
            .expect("overwrite");
        f.backend.close_id(id);
        assert_eq!(fs::read(f.share.join("inside.txt")).expect("read"), b"");
        let id = f
            .backend
            .create_at(
                "\\made",
                CreateDisposition::FILE_CREATE,
                CreateOptions::FILE_DIRECTORY_FILE,
                write(),
            )
            .expect("mkdir");
        f.backend.close_id(id);
        assert!(f.share.join("made").is_dir());
    }

    #[test]
    fn open_handles_are_capped() {
        let mut f = fixture();
        for _ in 0..MAX_OPEN {
            f.backend.open_at("\\").expect("open");
        }
        assert_eq!(f.backend.open_at("\\"), Err(status(INSUFFICIENT_RESOURCES)));
    }

    #[test]
    fn wildcards_match_like_dos_and_locks_get_their_own_response() {
        assert!(matches_pattern("*", "anything"));
        assert!(matches_pattern("*.*", "no-dot"));
        assert!(matches_pattern("*.TXT", "notes.txt"));
        assert!(matches_pattern("n?tes.*", "notes.md"));
        assert!(!matches_pattern("*.txt", "notes.md"));
        assert!(matches_pattern("inside.txt", "INSIDE.TXT"));

        let response = lock_response(&io(3, MajorFunction::LockControl));
        assert_eq!(response.len(), 21);
        assert_eq!(&response[..4], &[0x72, 0x44, 0x43, 0x49]);
        assert_eq!(&response[8..12], &7u32.to_le_bytes(), "the completion id");
    }

    #[test]
    fn the_drive_is_named_after_the_folder() {
        let dir = tempfile::tempdir().expect("tempdir");
        let folder = dir.path().join("Projekte Größe");
        fs::create_dir(&folder).expect("folder");
        let share = DriveShare::new(&folder).expect("share");
        assert_eq!(share.name(), "Projekte Größe");
        assert_eq!(drive_name(Path::new("/x/a<b>|c*d?e\"f")), "abcdef");
        assert_eq!(drive_name(Path::new("/x/<>")), "Transitus");
        // Never a whole disk.
        let disk = dir.path().ancestors().last().expect("root");
        assert!(matches!(
            DriveShare::new(disk),
            Err(DriveShareError::WholeDisk)
        ));
        assert!(matches!(
            DriveShare::new(&folder.join("missing")),
            Err(DriveShareError::Unavailable(_))
        ));
        fs::write(dir.path().join("file"), b"").expect("file");
        assert!(matches!(
            DriveShare::new(&dir.path().join("file")),
            Err(DriveShareError::NotAFolder)
        ));
    }
}
