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
//! - On Linux, macOS and Windows the folder is held open and every request resolves its path
//!   again beneath it, one name at a time, without following any link (`confined`): on Linux
//!   and macOS `openat2`/`O_NOFOLLOW` against symbolic links, on Windows `NtCreateFile` relative to the
//!   parent's handle with `FILE_OPEN_REPARSE_POINT` against symbolic links, junctions and mount
//!   points (other reparse points, such as cloud files, are reopened through their filters and
//!   must stay the same file). A link inside the share is refused (`STATUS_ACCESS_DENIED`)
//!   wherever it points, even inside the share, and a local process that swaps a folder for a
//!   link between or during requests cannot redirect one outside. The resolution itself also refuses `..`, separators, streams and,
//!   on Windows, device names and trailing dots or spaces. Elsewhere the path is resolved
//!   through the filesystem (`canonicalize`) and must still lie inside the folder, and a
//!   dangling link is refused. Directory listings report links as themselves, never their
//!   targets' metadata, and on Linux and macOS a FIFO or device is refused without blocking on it.
//! - A read-only share ([`DriveShare::read_only`]) refuses every request that would change the
//!   folder (opens for writing, creates, overwrites, writes, deletes, renames and attribute
//!   changes) with `STATUS_MEDIA_WRITE_PROTECTED` and tells the server the volume is read-only.
//! - The share root cannot be deleted or renamed; reads are capped at [`MAX_READ`] bytes per
//!   request and at most [`MAX_OPEN`] handles are open at once.
//!
//! Hard links that already exist inside the folder cannot be told apart from ordinary files,
//! nor a bind mount from a folder; they are shared like them. A folder that a local process
//! moves out of the share while a request is being served still receives that request. On a
//! network share (SMB) every open is sent as a path that the file server resolves again with
//! its own link rules (a Windows server follows junctions), so the link guarantees above hold
//! for folders on local disks only.
//! Nothing is logged about paths or file contents.
//!
//! `ironrdp-rdpdr-native` (0.7) was not adopted: it is Unix-only, appends the server's path to
//! the root without removing `..` (and does the same for rename targets), follows symbolic
//! links, allocates whatever read length the server asks for and panics on several
//! conversions.

mod confined;
mod volume;
#[cfg(windows)]
mod windows;

use std::collections::HashMap;
use std::fs::{self, File, Metadata};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use ironrdp_core::impl_as_any;
use ironrdp_pdu::PduResult;
use ironrdp_rdpdr::RdpdrBackend;
use ironrdp_rdpdr::pdu::RdpdrPdu;
use ironrdp_rdpdr::pdu::efs::{
    Boolean, Characteristics, ClientDriveLockControlResponse, ClientDriveQueryDirectoryResponse,
    ClientDriveQueryInformationResponse, ClientDriveQuerySecurityResponse,
    ClientDriveQueryVolumeInformationResponse, ClientDriveSetInformationResponse,
    ClientDriveSetSecurityResponse, CreateDisposition, CreateOptions, DesiredAccess,
    DeviceCloseRequest, DeviceCloseResponse, DeviceControlRequest, DeviceControlResponse,
    DeviceCreateRequest, DeviceCreateResponse, DeviceFlushBuffersResponse, DeviceIoRequest,
    DeviceIoResponse, DeviceReadRequest, DeviceReadResponse, DeviceWriteRequest,
    DeviceWriteResponse, FileAttributeTagInformation, FileAttributes, FileBasicInformation,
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

use self::confined::{ConfinedRoot, Entry};
use self::volume::{
    BYTES_PER_SECTOR, SECTORS_PER_UNIT, VolumeProbe, VolumeSpace, VolumeSpaceCache,
};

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
const MEDIA_WRITE_PROTECTED: u32 = 0xC000_00A2;
/// `FILE_CREATED` in a create response (ironrdp-rdpdr names only the other values).
const FILE_CREATED: u8 = 0x02;
/// `FILE_DEVICE_DISK` (MS-FSCC 2.5.10).
const FILE_DEVICE_DISK: u32 = 0x0000_0007;
/// Seconds from 1601-01-01 (FILETIME) to 1970-01-01.
const FILETIME_UNIX_OFFSET: u64 = 11_644_473_600;
fn status(code: u32) -> NtStatus {
    NtStatus::from(code)
}

/// The completion of a request this drive refuses.
fn not_supported(request: DeviceIoRequest) -> DeviceIoResponse {
    DeviceIoResponse::new(request, NtStatus::NOT_SUPPORTED)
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
/// Clones share the open folder.
#[derive(Clone, Debug)]
pub struct DriveShare {
    root: Arc<ConfinedRoot>,
    name: String,
    read_only: bool,
}

impl PartialEq for DriveShare {
    fn eq(&self, other: &Self) -> bool {
        self.root() == other.root() && self.name == other.name && self.read_only == other.read_only
    }
}

impl Eq for DriveShare {}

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
        Ok(Self {
            root: Arc::new(ConfinedRoot::open(root)?),
            name,
            read_only: false,
        })
    }

    /// Whether the server may only read the folder (it is writable by default).
    #[must_use]
    pub fn read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    /// Whether the folder is shared read-only.
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// Refuses a request that changes the folder when the share is read-only.
    fn writable(&self) -> Result<(), NtStatus> {
        if self.read_only {
            Err(status(MEDIA_WRITE_PROTECTED))
        } else {
            Ok(())
        }
    }

    /// The shared folder, canonical (as it was when shared).
    pub fn root(&self) -> &Path {
        self.root.path()
    }

    /// The drive name the server shows.
    pub fn name(&self) -> &str {
        &self.name
    }
}

impl VolumeProbe for DriveShare {
    fn probe(&self) -> Option<VolumeSpace> {
        self.root.volume_space()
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
        if !plain_name(part, windows) {
            return Err(status(OBJECT_NAME_INVALID));
        }
        parts.push(part);
    }
    Ok(parts)
}

/// Whether `part` is one plain name [`components`] accepts.
fn plain_name(part: &str, windows: bool) -> bool {
    !matches!(part, "" | "." | "..")
        && !part.chars().any(forbidden)
        && !(windows && (is_device_name(part) || part.ends_with(['.', ' '])))
}

/// Whether Windows maps `name` to a device (`CON`, `NUL.txt`, `com1 `, `LPT²` ...).
fn is_device_name(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches([' ', '.']);
    let upper = stem.to_ascii_uppercase();
    let port = upper
        .strip_prefix("COM")
        .or_else(|| upper.strip_prefix("LPT"));
    matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || port.is_some_and(|digit| {
        let mut chars = digit.chars();
        // Win32 reads the Latin-1 superscripts as digits here too.
        chars
            .next()
            .is_some_and(|c| c.is_ascii_digit() || matches!(c, '¹' | '²' | '³'))
            && chars.next().is_none()
    })
}

/// One file or folder the server opened.
#[derive(Debug)]
struct Handle {
    /// The names of the server's path; none for the share root. Resolved again on each use.
    parts: Vec<String>,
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
    /// Nothing yet (change notifications stay pending).
    Pending,
}

/// The filesystem behind the redirected drive. See the module docs.
#[derive(Debug)]
pub(crate) struct DriveBackend {
    share: DriveShare,
    next_id: u32,
    open: HashMap<u32, Handle>,
    space: VolumeSpaceCache,
}

impl_as_any!(DriveBackend);

impl DriveBackend {
    pub(crate) fn new(share: DriveShare) -> Self {
        let probe = Box::new(share.clone());
        Self::new_with_probe(share, probe)
    }

    /// A backend whose volume size comes from `probe`.
    fn new_with_probe(share: DriveShare, probe: Box<dyn VolumeProbe>) -> Self {
        Self {
            share,
            next_id: 1,
            open: HashMap::new(),
            space: VolumeSpaceCache::new(probe),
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
            // Granted without being taken, as FreeRDP does.
            ServerDriveIoRequest::ServerDriveLockControlRequest(req) => {
                RdpdrPdu::ClientDriveLockControlResponse(ClientDriveLockControlResponse::new(
                    req.device_io_request,
                    NtStatus::SUCCESS,
                ))
            }
            // Refused, never applied: nothing is cached to flush, and the share keeps the
            // local permissions (security is not announced, so a server should not ask).
            ServerDriveIoRequest::DeviceFlushBuffersRequest(req) => {
                RdpdrPdu::DeviceFlushBuffersResponse(DeviceFlushBuffersResponse {
                    device_io_response: not_supported(req.device_io_request),
                })
            }
            ServerDriveIoRequest::ServerDriveQuerySecurityRequest(req) => {
                RdpdrPdu::ClientDriveQuerySecurityResponse(ClientDriveQuerySecurityResponse {
                    device_io_response: not_supported(req.device_io_request),
                    security_descriptor: None,
                })
            }
            ServerDriveIoRequest::ServerDriveSetSecurityRequest(req) => {
                RdpdrPdu::ClientDriveSetSecurityResponse(
                    ClientDriveSetSecurityResponse::new(&req, NtStatus::NOT_SUPPORTED)
                        .map_err(|err| ironrdp_pdu::encode_err!(err))?,
                )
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
        let parts = components(&req.path, cfg!(windows))?;
        let target = self.share.root.locate(&parts)?;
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
        let changes = writable
            || req
                .create_options
                .contains(CreateOptions::FILE_DELETE_ON_CLOSE);
        let (file, information) = if let Some(meta) = target.metadata()? {
            if disposition == CreateDisposition::FILE_CREATE {
                return Err(NtStatus::OBJECT_NAME_COLLISION);
            }
            if meta.is_dir() {
                if want_file {
                    return Err(status(FILE_IS_A_DIRECTORY));
                }
                if disposition != CreateDisposition::FILE_OPEN
                    && disposition != CreateDisposition::FILE_OPEN_IF
                {
                    return Err(NtStatus::ACCESS_DENIED);
                }
                if changes {
                    self.share.writable()?;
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
                if changes || truncate {
                    self.share.writable()?;
                }
                let file = target
                    .open_file(writable || truncate, truncate)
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
            self.share.writable()?;
            let created = Information::from_bits_retain(FILE_CREATED);
            if want_dir {
                target.create_dir().map_err(|err| io_status(&err))?;
                (None, created)
            } else {
                let file = target.create_file().map_err(|err| io_status(&err))?;
                (Some(file), created)
            }
        };
        let file_id = self.next_id;
        self.next_id = self.next_id.checked_add(1).unwrap_or(1);
        let writable = file.is_some() && (writable || information != Information::FILE_OPENED);
        self.open.insert(
            file_id,
            Handle {
                parts: parts.into_iter().map(str::to_owned).collect(),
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
                if handle.delete_on_close {
                    let removed = match self.share.root.locate(&handle.parts) {
                        Ok(target) => target.remove(is_dir),
                        Err(_) => Err(io::ErrorKind::PermissionDenied.into()),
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
        let result = match (
            self.share.writable(),
            self.open.get_mut(&req.device_io_request.file_id),
        ) {
            (Err(refused), _) => Err(refused),
            (
                Ok(()),
                Some(Handle {
                    file: Some(file),
                    writable: true,
                    ..
                }),
            ) => write_at(file, req.offset, &req.write_data).map_err(|e| io_status(&e)),
            (Ok(()), Some(Handle { file: Some(_), .. })) => Err(NtStatus::ACCESS_DENIED),
            (Ok(()), Some(_)) => Err(status(FILE_IS_A_DIRECTORY)),
            (Ok(()), None) => Err(status(INVALID_HANDLE)),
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
            Some(file) => file.metadata().map_err(|err| io_status(&err))?,
            None => self
                .share
                .root
                .locate(&handle.parts)?
                .metadata()?
                .ok_or(NtStatus::NO_SUCH_FILE)?,
        };
        let name = match handle.parts.last() {
            Some(name) => name.clone(),
            None => file_name(self.share.root()),
        };
        Ok((meta, name))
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
        let root = &self.share.root;
        let handle = self
            .open
            .get_mut(&req.device_io_request.file_id)
            .ok_or(status(INVALID_HANDLE))?;
        self.share.writable()?;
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
                let target = root.locate(&handle.parts)?;
                if target.is_root() {
                    return Err(NtStatus::ACCESS_DENIED);
                }
                if info.delete_pending != 0
                    && handle.file.is_none()
                    && !target.is_empty_dir().map_err(|err| io_status(&err))?
                {
                    return Err(NtStatus::DIRECTORY_NOT_EMPTY);
                }
                handle.delete_on_close = info.delete_pending != 0;
                Ok(())
            }
            FileInformationClass::Rename(info) => {
                let source = root.locate(&handle.parts)?;
                if source.is_root() {
                    return Err(NtStatus::ACCESS_DENIED);
                }
                let parts = components(&info.file_name, cfg!(windows))?;
                let target = root.locate(&parts)?;
                if target.is_root() {
                    return Err(NtStatus::ACCESS_DENIED);
                }
                let replace = info.replace_if_exists != Boolean::False;
                // The quick answer: the rename itself refuses a name that appears after it.
                if target.metadata()?.is_some() && !replace {
                    return Err(NtStatus::OBJECT_NAME_COLLISION);
                }
                source
                    .rename_to(&target, replace)
                    .map_err(|err| io_status(&err))?;
                handle.parts = parts.into_iter().map(str::to_owned).collect();
                Ok(())
            }
            // Times, attributes and allocation hints are accepted and not applied.
            FileInformationClass::Basic(_) | FileInformationClass::Allocation(_) => Ok(()),
            _ => Err(NtStatus::NOT_SUPPORTED),
        }
    }

    fn query_volume(&mut self, req: ServerDriveQueryVolumeInformationRequest) -> RdpdrPdu {
        let level = req.fs_info_class_lvl;
        let units = self.space.current(Instant::now()).units();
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
                    total_alloc_units: units.total,
                    available_alloc_units: units.free,
                    sectors_per_alloc_unit: SECTORS_PER_UNIT,
                    bytes_per_sector: BYTES_PER_SECTOR,
                },
            ))
        } else if level == FileSystemInformationClassLevel::FILE_FS_FULL_SIZE_INFORMATION {
            Some(FileSystemInformationClass::FileFsFullSizeInformation(
                FileFsFullSizeInformation {
                    total_alloc_units: units.total,
                    caller_available_alloc_units: units.free,
                    actual_available_alloc_units: units.free,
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
            if self.share.read_only {
                attributes |= FileSystemAttributes::FILE_READ_ONLY_VOLUME;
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
            let wildcard = Wildcard::new(pattern).ok_or(NtStatus::NO_SUCH_FILE)?;
            let folder = self
                .share
                .root
                .locate(&components(folder, cfg!(windows))?)?;
            if !folder.metadata()?.is_some_and(|meta| meta.is_dir()) {
                return Err(NtStatus::NO_SUCH_FILE);
            }
            let mut entries = folder
                .list(|name| wildcard.matches(name))
                .map_err(|err| io_status(&err))?;
            entries.sort_by(|a, b| a.name.cmp(&b.name));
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
    ) -> PduResult<Vec<SvcMessage>> {
        // Smart card calls go to `super::smartcard`; `super::Devices` routes them.
        Ok(Vec::new())
    }

    fn handle_drive_io_request(&mut self, req: ServerDriveIoRequest) -> PduResult<Vec<SvcMessage>> {
        Ok(match self.respond(req)? {
            Response::Pdu(pdu) => vec![SvcMessage::from(pdu)],
            Response::Pending => Vec::new(),
        })
    }
}

/// A DOS-style wildcard: `*` any run, `?` one character, case-insensitive; `*.*` is `*`.
struct Wildcard(Vec<char>);

impl Wildcard {
    /// The longest pattern accepted, in characters; no file name is longer.
    const MAX_LEN: usize = 255;

    /// `None` when `pattern` is longer than [`Self::MAX_LEN`].
    fn new(pattern: &str) -> Option<Self> {
        let pattern = if pattern == "*.*" || pattern.is_empty() {
            "*"
        } else {
            pattern
        };
        let pattern: Vec<char> = pattern.chars().collect();
        (pattern.len() <= Self::MAX_LEN).then_some(Self(pattern))
    }

    /// Greedy match that backtracks only to the latest `*`, which then takes one more
    /// character: earlier `*`s never need to grow, so the cost stays within pattern length
    /// times name length whatever the server sends.
    fn matches(&self, name: &str) -> bool {
        let pattern = &self.0;
        let name: Vec<char> = name.chars().collect();
        let (mut p, mut n) = (0, 0);
        let mut star = None;
        while let Some(&c) = name.get(n) {
            match pattern.get(p) {
                Some('*') => {
                    star = Some((p, n));
                    p += 1;
                }
                Some(&want) if want == '?' || want.to_lowercase().eq(c.to_lowercase()) => {
                    p += 1;
                    n += 1;
                }
                _ => {
                    let Some((star_p, star_n)) = star else {
                        return false;
                    };
                    star = Some((star_p, star_n + 1));
                    p = star_p + 1;
                    n = star_n + 1;
                }
            }
        }
        pattern[p..].iter().all(|&c| c == '*')
    }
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
    use std::path::PathBuf;

    use ironrdp_rdpdr::pdu::efs::{
        DeviceFlushBuffersRequest, FileAllocationInformation, FileDispositionInformation,
        FileEndOfFileInformation, FileRenameInformation, LockOperation, MajorFunction,
        MinorFunction, RdpLockInfo, SecurityInformation, ServerDriveLockControlRequest,
        ServerDriveQuerySecurityRequest, ServerDriveSetSecurityRequest, SharedAccess,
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
        fixture_with(false)
    }

    fn fixture_with(read_only: bool) -> Fixture {
        let dir = tempfile::tempdir().expect("tempdir");
        let share = dir.path().join("share");
        let outside = dir.path().join("outside");
        fs::create_dir_all(share.join("sub")).expect("share");
        fs::create_dir(&outside).expect("outside");
        fs::write(share.join("inside.txt"), b"inside").expect("inside");
        fs::write(outside.join("secret.txt"), b"secret").expect("secret");
        let shared = DriveShare::new(&share).expect("share").read_only(read_only);
        let backend = DriveBackend::new(shared);
        Fixture {
            _dir: dir,
            share,
            outside,
            backend,
        }
    }

    /// `link` inside the share pointing at `target` outside it: a symbolic link on Unix, a
    /// junction on Windows (no privilege needed, unlike symbolic links there).
    pub(super) fn link_dir(target: &Path, link: &Path) {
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
        for device in [
            "CON",
            "nul.txt",
            "com1",
            "LPT9.log",
            "conout$",
            "AUX ",
            "COM¹",
            "lpt³.txt",
        ] {
            assert_eq!(
                components(device, true),
                Err(status(OBJECT_NAME_INVALID)),
                "{device:?}"
            );
            assert!(components(device, false).is_ok(), "{device:?} off Windows");
        }
        assert!(components("console.log", true).is_ok());
        assert!(components("com10", true).is_ok());
        assert!(components("COM¹0", true).is_ok());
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

    impl DriveBackend {
        /// Creates the file `path`, which must not exist, for writing.
        fn new_file(&mut self, path: &str) -> Result<u32, NtStatus> {
            self.create_at(
                path,
                CreateDisposition::FILE_CREATE,
                CreateOptions::FILE_NON_DIRECTORY_FILE,
                DesiredAccess::GENERIC_WRITE,
            )
        }

        /// The status of a basic-information query on the handle.
        fn query(&mut self, file_id: u32) -> NtStatus {
            let request = ServerDriveQueryInformationRequest {
                device_io_request: io(file_id, MajorFunction::QueryInformation),
                file_info_class_lvl: FileInformationClassLevel::FILE_BASIC_INFORMATION,
            };
            let request = ServerDriveIoRequest::ServerDriveQueryInformationRequest(request);
            match pdu(self.respond(request)) {
                RdpdrPdu::ClientDriveQueryInformationResponse(r) => r.device_io_response.io_status,
                other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    fn paths_resolve_inside_the_share_only() {
        let mut f = fixture();
        let root = f.backend.open_at("\\").expect("root");
        assert_eq!(f.backend.query(root), NtStatus::SUCCESS);
        f.backend.close_id(root);
        let id = f.backend.open_at("\\inside.txt").expect("inside");
        assert_eq!(f.backend.read_all(id).expect("read"), b"inside");
        f.backend.close_id(id);
        let id = f.backend.new_file("\\sub\\new.txt").expect("new");
        f.backend.close_id(id);
        assert!(f.share.join("sub").join("new.txt").is_file());
        assert_eq!(
            f.backend.new_file("\\missing\\new.txt"),
            Err(status(OBJECT_PATH_NOT_FOUND))
        );
    }

    #[test]
    fn a_link_inside_the_share_that_points_outside_is_refused() {
        let mut f = fixture();
        link_dir(&f.outside, &f.share.join("escape"));
        for path in ["\\escape", "\\escape\\secret.txt", "\\escape\\new.txt"] {
            assert_eq!(
                f.backend.open_at(path),
                Err(NtStatus::ACCESS_DENIED),
                "{path}"
            );
        }
        assert_eq!(
            f.backend.new_file("\\escape\\planted.txt"),
            Err(NtStatus::ACCESS_DENIED)
        );
        assert!(!f.outside.join("planted.txt").exists());
        let id = f.backend.open_at("\\inside.txt").expect("open");
        assert_eq!(
            f.backend.set(id, rename("\\escape\\moved.txt")),
            NtStatus::ACCESS_DENIED
        );
        assert!(!f.outside.join("moved.txt").exists());
        assert_eq!(f.backend.names("\\escape\\*"), Err(NtStatus::ACCESS_DENIED));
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
        let mut f = fixture();
        let target = f.outside.join("not-yet");
        link_dir(&target, &f.share.join("dangling"));
        assert_eq!(
            f.backend.new_file("\\dangling"),
            Err(NtStatus::ACCESS_DENIED)
        );
        assert_eq!(
            f.backend.create_at(
                "\\dangling",
                CreateDisposition::FILE_OPEN_IF,
                CreateOptions::FILE_DIRECTORY_FILE,
                DesiredAccess::GENERIC_WRITE,
            ),
            Err(NtStatus::ACCESS_DENIED)
        );
        assert!(!target.exists());
    }

    #[test]
    fn unicode_and_overlong_names_behave_as_before() {
        let mut f = fixture();
        let name = "Größe ünï 文件.txt";
        let id = f
            .backend
            .new_file(&format!("\\sub\\{name}"))
            .expect("unicode");
        assert_eq!(f.backend.write_all(id, b"u"), NtStatus::SUCCESS);
        f.backend.close_id(id);
        assert_eq!(
            fs::read(f.share.join("sub").join(name)).expect("read"),
            b"u"
        );
        assert_eq!(f.backend.names("\\sub\\*").expect("list"), [name]);
        let long = "a".repeat(4096);
        assert_eq!(
            f.backend.new_file(&format!("\\{long}")),
            Err(NtStatus::ACCESS_DENIED)
        );
        assert_eq!(
            f.backend.open_at(&format!("\\{long}\\x")),
            Err(NtStatus::ACCESS_DENIED)
        );
    }

    #[derive(Debug)]
    struct FakeProbe(Option<VolumeSpace>);

    impl VolumeProbe for FakeProbe {
        fn probe(&self) -> Option<VolumeSpace> {
            self.0
        }
    }

    impl DriveBackend {
        /// What a volume query of `level` puts on the wire after the reply header and length.
        fn volume_reply(&mut self, level: FileSystemInformationClassLevel) -> Vec<u8> {
            let request = ServerDriveQueryVolumeInformationRequest {
                device_io_request: io(0, MajorFunction::QueryVolumeInformation),
                fs_info_class_lvl: level,
            };
            let request = ServerDriveIoRequest::ServerDriveQueryVolumeInformationRequest(request);
            let bytes = ironrdp_core::encode_vec(&pdu(self.respond(request))).expect("encode");
            bytes[20..].to_vec()
        }
    }

    /// The reply bytes of a size query: the i64 counts, then the unit geometry.
    fn size_reply(counts: &[i64]) -> Vec<u8> {
        let mut bytes: Vec<u8> = counts
            .iter()
            .flat_map(|count| count.to_le_bytes())
            .collect();
        bytes.extend(SECTORS_PER_UNIT.to_le_bytes());
        bytes.extend(BYTES_PER_SECTOR.to_le_bytes());
        bytes
    }

    fn backend_with(probe: Option<VolumeSpace>) -> (tempfile::TempDir, DriveBackend) {
        let dir = tempfile::tempdir().expect("tempdir");
        let share = DriveShare::new(dir.path()).expect("share");
        (
            dir,
            DriveBackend::new_with_probe(share, Box::new(FakeProbe(probe))),
        )
    }

    #[test]
    fn the_volume_queries_report_the_probed_space() {
        // 100 units of 4096 bytes in all, 30 and a half free.
        let space = VolumeSpace::probed(4096 * 100, 4096 * 30 + 2048);
        let (_dir, mut backend) = backend_with(space);
        assert_eq!(
            backend.volume_reply(FileSystemInformationClassLevel::FILE_FS_SIZE_INFORMATION),
            size_reply(&[100, 30])
        );
        assert_eq!(
            backend.volume_reply(FileSystemInformationClassLevel::FILE_FS_FULL_SIZE_INFORMATION),
            size_reply(&[100, 30, 30])
        );
    }

    #[test]
    fn a_failing_probe_leaves_the_fixed_volume_size() {
        let (_dir, mut backend) = backend_with(None);
        let fixed = [256 * 1024 * 1024, 128 * 1024 * 1024];
        assert_eq!(
            backend.volume_reply(FileSystemInformationClassLevel::FILE_FS_SIZE_INFORMATION),
            size_reply(&fixed)
        );
        assert_eq!(
            backend.volume_reply(FileSystemInformationClassLevel::FILE_FS_FULL_SIZE_INFORMATION),
            size_reply(&[fixed[0], fixed[1], fixed[1]])
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    fn the_share_probe_reads_the_volume_of_the_folder() {
        let dir = tempfile::tempdir().expect("tempdir");
        let share = DriveShare::new(dir.path()).expect("share");
        let units = share.probe().expect("a probe of the temp volume").units();
        assert!(units.total > 0 && units.free > 0 && units.free <= units.total);
        assert_ne!(units, VolumeSpace::FALLBACK.units());
        // The real backend sends what the probe reads, not the fixed size.
        let mut backend = DriveBackend::new(share);
        let reply = backend.volume_reply(FileSystemInformationClassLevel::FILE_FS_SIZE_INFORMATION);
        assert_eq!(reply[..8], units.total.to_le_bytes());
    }

    /// The names in `dir` with the contents of the files among them.
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    fn snapshot(dir: &Path) -> Vec<(String, Option<Vec<u8>>)> {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .expect("read_dir")
            .map(|entry| {
                let entry = entry.expect("entry");
                let name = entry.file_name().to_string_lossy().into_owned();
                (name, fs::read(entry.path()).ok())
            })
            .collect();
        entries.sort();
        entries
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    fn rename_over(name: &str) -> FileInformationClass {
        FileInformationClass::Rename(FileRenameInformation {
            replace_if_exists: Boolean::True,
            file_name: name.to_owned(),
        })
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    mod unix {
        use std::os::unix::fs::symlink;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;

        use super::*;

        /// Moves the folder at `path` aside and puts a link to `target` in its place.
        fn swap_for_link(path: &Path, target: &Path) {
            fs::rename(path, path.with_extension("moved")).expect("move aside");
            symlink(target, path).expect("symlink");
        }

        fn fixture_resolving(walk_only: bool) -> Fixture {
            let f = fixture();
            if walk_only {
                f.backend.share.root.walk_only();
            }
            f
        }

        /// A link at depth 1, at depth 2 and as the last name, to a folder outside, a file
        /// outside or nothing yet, is refused for every operation and nothing outside changes.
        fn every_operation_through_a_link_is_refused(walk_only: bool) {
            let write = || DesiredAccess::GENERIC_WRITE;
            for pointee in ["folder", "file", "dangling"] {
                let mut f = fixture_resolving(walk_only);
                let target = match pointee {
                    "folder" => f.outside.clone(),
                    "file" => f.outside.join("secret.txt"),
                    _ => f.outside.join("not-yet"),
                };
                fs::create_dir_all(f.share.join("a").join("b")).expect("a/b");
                for link in ["l1", "a/l2", "a/b/l3"] {
                    symlink(&target, f.share.join(link)).expect("symlink");
                }
                let before = snapshot(&f.outside);
                let renamed = f.backend.open_at("\\inside.txt").expect("open");
                for link in ["\\l1", "\\a\\l2", "\\a\\b\\l3"] {
                    for path in [
                        link.to_owned(),
                        format!("{link}\\secret.txt"),
                        format!("{link}\\new"),
                        format!("{link}\\new\\deeper"),
                    ] {
                        let denied = Err(NtStatus::ACCESS_DENIED);
                        let b = &mut f.backend;
                        let case = format!("{path} -> {pointee}, walk only: {walk_only}");
                        assert_eq!(b.open_at(&path), denied, "open {case}");
                        let overwrite = b.create_at(
                            &path,
                            CreateDisposition::FILE_OVERWRITE_IF,
                            CreateOptions::FILE_NON_DIRECTORY_FILE,
                            write(),
                        );
                        assert_eq!(overwrite, denied, "overwrite {case}");
                        assert_eq!(b.new_file(&path), denied, "create {case}");
                        let mkdir = b.create_at(
                            &path,
                            CreateDisposition::FILE_CREATE,
                            CreateOptions::FILE_DIRECTORY_FILE,
                            write(),
                        );
                        assert_eq!(mkdir, denied, "mkdir {case}");
                        let delete = b.create_at(
                            &path,
                            CreateDisposition::FILE_OPEN,
                            CreateOptions::FILE_DELETE_ON_CLOSE,
                            write(),
                        );
                        assert_eq!(delete, denied, "delete {case}");
                        assert_eq!(
                            b.set(renamed, rename_over(&path)),
                            NtStatus::ACCESS_DENIED,
                            "rename to {case}"
                        );
                    }
                }
                let listed = f.backend.names("\\a\\b\\*").expect("list");
                assert_eq!(listed, ["l3"], "listed as itself");
                assert_eq!(f.backend.names("\\a\\l2\\*"), Err(NtStatus::ACCESS_DENIED));
                f.backend.close_id(renamed);
                assert_eq!(snapshot(&f.outside), before, "{pointee}");
                assert!(f.share.join("inside.txt").is_file());
            }
        }

        #[test]
        fn every_operation_through_a_link_is_refused_with_openat2() {
            every_operation_through_a_link_is_refused(false);
        }

        #[test]
        fn every_operation_through_a_link_is_refused_walking_folder_by_folder() {
            every_operation_through_a_link_is_refused(true);
        }

        #[test]
        fn links_inside_the_share_are_not_followed_either() {
            let mut f = fixture();
            symlink(f.share.join("sub"), f.share.join("alias")).expect("symlink");
            symlink(f.share.join("inside.txt"), f.share.join("same.txt")).expect("symlink");
            assert_eq!(f.backend.open_at("\\alias"), Err(NtStatus::ACCESS_DENIED));
            assert_eq!(
                f.backend.open_at("\\same.txt"),
                Err(NtStatus::ACCESS_DENIED)
            );
        }

        #[test]
        fn an_absolute_path_is_a_path_inside_the_share() {
            let mut f = fixture();
            let absolute = f.outside.join("secret.txt");
            let absolute = absolute.to_str().expect("unicode temp path");
            assert_eq!(
                f.backend.open_at(absolute),
                Err(status(OBJECT_PATH_NOT_FOUND))
            );
            assert_eq!(
                f.backend.new_file(absolute),
                Err(status(OBJECT_PATH_NOT_FOUND))
            );
        }

        /// Requests on a handle resolve its path again: a folder swapped for a link after the
        /// server opened something in it is not followed by a rename, a delete or a query.
        #[test]
        fn handles_do_not_follow_a_folder_swapped_for_a_link() {
            for walk_only in [false, true] {
                let mut f = fixture_resolving(walk_only);
                fs::write(f.share.join("sub").join("victim.txt"), b"inside").expect("victim");
                fs::create_dir(f.share.join("sub").join("inner")).expect("inner");
                fs::write(f.outside.join("victim.txt"), b"outside").expect("decoy");
                fs::create_dir(f.outside.join("inner")).expect("decoy folder");
                let before = snapshot(&f.outside);
                let moved = f.backend.open_at("\\sub\\victim.txt").expect("open");
                let doomed = f.backend.open_at("\\sub\\victim.txt").expect("open");
                assert_eq!(f.backend.set(doomed, delete()), NtStatus::SUCCESS);
                let folder = f.backend.open_at("\\sub\\inner").expect("folder");

                swap_for_link(&f.share.join("sub"), &f.outside);
                assert_eq!(
                    f.backend.set(moved, rename_over("\\stolen.txt")),
                    NtStatus::ACCESS_DENIED
                );
                assert_eq!(f.backend.query(folder), NtStatus::ACCESS_DENIED);
                assert_eq!(f.backend.close_id(doomed), NtStatus::SUCCESS);

                assert_eq!(snapshot(&f.outside), before, "walk only: {walk_only}");
                assert!(!f.share.join("stolen.txt").exists());
                let kept = f.share.join("sub.moved").join("victim.txt");
                assert_eq!(fs::read(kept).expect("kept"), b"inside");
            }
        }

        /// A local process flips `dir` between a folder and a link to `outside` every 100
        /// microseconds while the server creates, overwrites, reads and deletes in it.
        #[test]
        fn a_folder_flipping_to_a_link_under_load_never_lets_a_request_out() {
            for walk_only in [false, true] {
                let mut f = fixture_resolving(walk_only);
                let dir = f.share.join("dir");
                fs::create_dir(&dir).expect("dir");
                let before = snapshot(&f.outside);
                let stop = Arc::new(AtomicBool::new(false));
                let flipper = {
                    let stop = Arc::clone(&stop);
                    let parked = f.share.join("parked");
                    let outside = f.outside.clone();
                    std::thread::spawn(move || {
                        while !stop.load(Ordering::Relaxed) {
                            fs::rename(&dir, &parked).expect("park");
                            symlink(&outside, &dir).expect("link");
                            std::thread::sleep(Duration::from_micros(100));
                            fs::remove_file(&dir).expect("unlink");
                            fs::rename(&parked, &dir).expect("restore");
                            std::thread::sleep(Duration::from_micros(100));
                        }
                    })
                };
                let overwrite = |b: &mut DriveBackend, path: &str| {
                    b.create_at(
                        path,
                        CreateDisposition::FILE_OVERWRITE_IF,
                        CreateOptions::FILE_NON_DIRECTORY_FILE,
                        DesiredAccess::GENERIC_WRITE,
                    )
                };
                for _ in 0..20_000 {
                    let b = &mut f.backend;
                    for path in ["\\dir\\f", "\\dir\\secret.txt"] {
                        if let Ok(id) = overwrite(b, path) {
                            b.write_all(id, b"planted");
                            b.close_id(id);
                        }
                    }
                    if let Ok(id) = b.open_at("\\dir\\f") {
                        let _ = b.read_all(id);
                        b.set(id, delete());
                        b.close_id(id);
                    }
                }
                stop.store(true, Ordering::Relaxed);
                flipper.join().expect("flipper");
                assert_eq!(snapshot(&f.outside), before, "walk only: {walk_only}");
            }
        }
    }

    #[cfg(windows)]
    pub(super) mod windows {
        use std::os::windows::fs::{MetadataExt as _, symlink_dir, symlink_file};
        use std::sync::OnceLock;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::time::{Duration, Instant};

        use super::*;

        /// A reparse point that redirects a name.
        #[derive(Clone, Copy, Debug)]
        pub(in crate::channels::drive) enum Link {
            Junction,
            DirSymlink,
            FileSymlink,
        }

        impl Link {
            /// The kinds this host can create: junctions need no privilege, symbolic links
            /// need Developer Mode (or the privilege) and are skipped, with a note, without it.
            pub(in crate::channels::drive) fn available() -> Vec<Self> {
                static SYMLINKS: OnceLock<bool> = OnceLock::new();
                let symlinks = *SYMLINKS.get_or_init(|| {
                    let dir = tempfile::tempdir().expect("tempdir");
                    let made = symlink_file(dir.path().join("t"), dir.path().join("l")).is_ok();
                    if !made {
                        eprintln!("symbolic links are not permitted here: junction cases only");
                    }
                    made
                });
                let mut kinds = vec![Self::Junction];
                if symlinks {
                    kinds.extend([Self::DirSymlink, Self::FileSymlink]);
                }
                kinds
            }

            /// Makes `link` point at `target`.
            pub(in crate::channels::drive) fn make(self, target: &Path, link: &Path) {
                match self {
                    Self::Junction => link_dir(target, link),
                    Self::DirSymlink => symlink_dir(target, link).expect("symlink_dir"),
                    Self::FileSymlink => symlink_file(target, link).expect("symlink_file"),
                }
            }
        }

        /// A link at depth 1, at depth 2 and as the last name, to a folder outside, a file
        /// outside or nothing yet, is refused for every operation and nothing outside changes.
        #[test]
        fn every_operation_through_a_link_is_refused() {
            let write = || DesiredAccess::GENERIC_WRITE;
            for kind in Link::available() {
                for pointee in ["folder", "file", "dangling"] {
                    let mut f = fixture();
                    let target = match pointee {
                        "folder" => f.outside.clone(),
                        "file" => f.outside.join("secret.txt"),
                        _ => f.outside.join("not-yet"),
                    };
                    fs::create_dir_all(f.share.join("a").join("b")).expect("a/b");
                    let links = ["l1", "a\\l2", "a\\b\\l3"];
                    for link in links {
                        kind.make(&target, &f.share.join(link));
                    }
                    let before = snapshot(&f.outside);
                    let renamed = f.backend.open_at("\\inside.txt").expect("open");
                    for link in links.map(|link| format!("\\{link}")) {
                        for path in [
                            link.to_owned(),
                            format!("{link}\\secret.txt"),
                            format!("{link}\\new"),
                            format!("{link}\\new\\deeper"),
                        ] {
                            let denied = Err(NtStatus::ACCESS_DENIED);
                            let b = &mut f.backend;
                            let case = format!("{path} -> {pointee} through {kind:?}");
                            assert_eq!(b.open_at(&path), denied, "open {case}");
                            let overwrite = b.create_at(
                                &path,
                                CreateDisposition::FILE_OVERWRITE_IF,
                                CreateOptions::FILE_NON_DIRECTORY_FILE,
                                write(),
                            );
                            assert_eq!(overwrite, denied, "overwrite {case}");
                            assert_eq!(b.new_file(&path), denied, "create {case}");
                            let mkdir = b.create_at(
                                &path,
                                CreateDisposition::FILE_CREATE,
                                CreateOptions::FILE_DIRECTORY_FILE,
                                write(),
                            );
                            assert_eq!(mkdir, denied, "mkdir {case}");
                            let delete = b.create_at(
                                &path,
                                CreateDisposition::FILE_OPEN,
                                CreateOptions::FILE_DELETE_ON_CLOSE,
                                write(),
                            );
                            assert_eq!(delete, denied, "delete {case}");
                            assert_eq!(
                                b.set(renamed, rename_over(&path)),
                                NtStatus::ACCESS_DENIED,
                                "rename to {case}"
                            );
                        }
                    }
                    let listed = f.backend.names("\\a\\b\\*").expect("list");
                    assert_eq!(listed, ["l3"], "listed as itself");
                    assert_eq!(f.backend.names("\\a\\l2\\*"), Err(NtStatus::ACCESS_DENIED));
                    f.backend.close_id(renamed);
                    assert_eq!(snapshot(&f.outside), before, "{pointee} through {kind:?}");
                    assert!(f.share.join("inside.txt").is_file());
                }
            }
        }

        #[test]
        fn links_inside_the_share_are_not_followed_either() {
            for kind in Link::available() {
                let mut f = fixture();
                let target = match kind {
                    Link::FileSymlink => f.share.join("inside.txt"),
                    _ => f.share.join("sub"),
                };
                kind.make(&target, &f.share.join("alias"));
                assert_eq!(f.backend.open_at("\\alias"), Err(NtStatus::ACCESS_DENIED));
                assert_eq!(
                    f.backend.open_at("\\alias\\x"),
                    Err(NtStatus::ACCESS_DENIED),
                    "{kind:?}"
                );
            }
        }

        /// A junction named in another case or by its 8.3 short name is still the junction.
        /// The short-name cases are skipped on volumes that generate no short names.
        #[test]
        fn a_link_named_in_another_case_or_by_its_short_name_is_refused() {
            let mut f = fixture();
            link_dir(&f.outside, &f.share.join("long junction name"));
            let before = snapshot(&f.outside);
            let mut aliases = vec!["LONG JUNCTION NAME"];
            if fs::symlink_metadata(f.share.join("LONGJU~1")).is_ok() {
                aliases.extend(["LONGJU~1", "longju~1"]);
            } else {
                eprintln!("no 8.3 names on this volume: short-name cases skipped");
            }
            for alias in aliases {
                for path in [format!("\\{alias}"), format!("\\{alias}\\secret.txt")] {
                    let denied = Err(NtStatus::ACCESS_DENIED);
                    assert_eq!(f.backend.open_at(&path), denied, "{path}");
                    assert_eq!(f.backend.new_file(&path), denied, "{path}");
                }
                let planted = format!("\\{alias}\\planted.txt");
                assert_eq!(f.backend.new_file(&planted), Err(NtStatus::ACCESS_DENIED));
                let listed = f.backend.names(&format!("\\{alias}\\*"));
                assert_eq!(listed, Err(NtStatus::ACCESS_DENIED), "{alias}");
            }
            assert_eq!(snapshot(&f.outside), before);
        }

        /// Absolute, UNC and device paths, streams, device names and names Win32 would alias
        /// are refused before anything is opened, and nothing is created for them.
        #[test]
        fn absolute_paths_streams_and_device_names_never_reach_the_disk() {
            let mut f = fixture();
            let absolute = f.outside.join("secret.txt");
            let absolute = absolute.to_str().expect("unicode temp path").to_owned();
            for path in [
                absolute.as_str(),
                "\\\\?\\C:\\Windows",
                "\\??\\C:\\Windows",
                "\\inside.txt:secret",
                "\\inside.txt::$DATA",
                "\\sub::$INDEX_ALLOCATION",
                "\\CON",
                "\\sub\\nul.txt",
                "\\COM1",
                "\\sub.",
                "\\sub ",
                "\\inside.txt.",
            ] {
                let invalid = Err(status(OBJECT_NAME_INVALID));
                assert_eq!(f.backend.open_at(path), invalid, "{path}");
                assert_eq!(f.backend.new_file(path), invalid, "{path}");
            }
            assert_eq!(f.backend.names("\\*").expect("list"), ["inside.txt", "sub"]);
            assert_eq!(f.backend.names("\\sub\\*"), Err(NtStatus::NO_SUCH_FILE));
        }

        /// Requests on a handle resolve its path again: a folder swapped for a junction after
        /// the server opened something is not followed by a rename, a delete or a query. (NTFS
        /// refuses to move a folder while a file below it is open, so the swapped folders hold
        /// no open file: a folder handle, and a rename target.)
        #[test]
        fn handles_do_not_follow_a_folder_swapped_for_a_link() {
            let mut f = fixture();
            fs::write(f.share.join("sub").join("victim.txt"), b"inside").expect("victim");
            fs::create_dir(f.share.join("sub").join("inner")).expect("inner");
            fs::create_dir(f.share.join("dest")).expect("dest");
            fs::create_dir(f.outside.join("inner")).expect("decoy folder");
            let before = snapshot(&f.outside);
            let moved = f.backend.open_at("\\inside.txt").expect("open");
            let doomed = f.backend.open_at("\\sub\\inner").expect("folder");
            assert_eq!(f.backend.set(doomed, delete()), NtStatus::SUCCESS);
            let folder = f.backend.open_at("\\sub\\inner").expect("folder");

            for name in ["sub", "dest"] {
                let path = f.share.join(name);
                fs::rename(&path, path.with_extension("moved")).expect("move aside");
                link_dir(&f.outside, &path);
            }
            assert_eq!(
                f.backend.set(moved, rename_over("\\dest\\stolen.txt")),
                NtStatus::ACCESS_DENIED
            );
            assert_eq!(f.backend.query(folder), NtStatus::ACCESS_DENIED);
            assert_eq!(
                f.backend.set(folder, rename_over("\\stolen")),
                NtStatus::ACCESS_DENIED
            );
            assert_eq!(f.backend.close_id(doomed), NtStatus::SUCCESS);

            assert_eq!(snapshot(&f.outside), before);
            assert!(!f.share.join("stolen").exists());
            assert!(f.share.join("inside.txt").is_file());
            assert!(f.share.join("sub.moved").join("inner").is_dir());
        }

        /// A local process flips `dir` between a folder and a junction to `outside` while the
        /// server creates, overwrites, reads and deletes in it.
        #[test]
        fn a_folder_flipping_to_a_link_under_load_never_lets_a_request_out() {
            let mut f = fixture();
            let dir = f.share.join("dir");
            fs::create_dir(&dir).expect("dir");
            let parked_link = f.outside.with_file_name("parked-link");
            link_dir(&f.outside, &parked_link);
            let before = snapshot(&f.outside);
            // Rounds and flips both have a floor so a starved flipper cannot pass the test
            // without the race having been exercised; the deadline only stops a hang.
            const MIN_ROUNDS: usize = 2_000;
            const MIN_FLIPS: usize = 50;
            let deadline = Instant::now() + Duration::from_secs(120);
            let stop = Arc::new(AtomicBool::new(false));
            let flips = Arc::new(AtomicUsize::new(0));
            let flipper = {
                let (stop, flips) = (Arc::clone(&stop), Arc::clone(&flips));
                let parked = f.outside.with_file_name("parked");
                // A rename fails while a handle below it is open: retry until it is closed.
                let moved = move |from: &Path, to: &Path| {
                    while fs::rename(from, to).is_err() {
                        if Instant::now() >= deadline {
                            return false;
                        }
                        std::thread::yield_now();
                    }
                    true
                };
                // Both states last as long: a resolution that checks a name and uses it later
                // only escapes when it sees the folder first and the junction after.
                std::thread::spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        let flipped = moved(&dir, &parked) && moved(&parked_link, &dir) && {
                            std::thread::sleep(Duration::from_micros(100));
                            moved(&dir, &parked_link) && moved(&parked, &dir)
                        };
                        if !flipped {
                            return false;
                        }
                        std::thread::sleep(Duration::from_micros(100));
                        flips.fetch_add(1, Ordering::Relaxed);
                    }
                    true
                })
            };
            let overwrite = |b: &mut DriveBackend, path: &str| {
                b.create_at(
                    path,
                    CreateDisposition::FILE_OVERWRITE_IF,
                    CreateOptions::FILE_NON_DIRECTORY_FILE,
                    DesiredAccess::GENERIC_WRITE,
                )
            };
            // Fewer rounds than on Linux: every round creates files Defender scans. 2,000 rounds
            // let the canonicalize-then-open resolution out in most runs.
            let mut rounds = 0;
            while (rounds < MIN_ROUNDS || flips.load(Ordering::Relaxed) < MIN_FLIPS)
                && Instant::now() < deadline
                && !flipper.is_finished()
            {
                rounds += 1;
                let b = &mut f.backend;
                for path in ["\\dir\\f", "\\dir\\secret.txt"] {
                    if let Ok(id) = overwrite(b, path) {
                        b.write_all(id, b"planted");
                        b.close_id(id);
                    }
                }
                if let Ok(id) = b.open_at("\\dir\\f") {
                    let _ = b.read_all(id);
                    b.set(id, delete());
                    b.close_id(id);
                }
            }
            stop.store(true, Ordering::Relaxed);
            let flipped = flipper.join().expect("flipper");
            assert_eq!(snapshot(&f.outside), before);
            assert!(flipped, "a rename stayed blocked until the deadline");
            let flips = flips.load(Ordering::Relaxed);
            assert!(
                rounds >= MIN_ROUNDS && flips >= MIN_FLIPS,
                "{rounds} rounds and {flips} flips before the deadline"
            );
        }

        /// Paths longer than MAX_PATH and names in another case reach the same files.
        #[test]
        fn long_paths_and_names_in_any_case_behave() {
            let mut f = fixture();
            let segment = "d".repeat(60);
            let mut path = String::new();
            for _ in 0..6 {
                path = format!("{path}\\{segment}");
                let id = f
                    .backend
                    .create_at(
                        &path,
                        CreateDisposition::FILE_CREATE,
                        CreateOptions::FILE_DIRECTORY_FILE,
                        DesiredAccess::GENERIC_WRITE,
                    )
                    .expect("mkdir");
                f.backend.close_id(id);
            }
            let file = format!("{path}\\deep.txt");
            assert!(f.share.as_os_str().len() + file.len() > 300);
            let id = f.backend.new_file(&file).expect("create");
            assert_eq!(f.backend.write_all(id, b"deep"), NtStatus::SUCCESS);
            f.backend.close_id(id);
            let id = f.backend.open_at(&file.to_uppercase()).expect("upper case");
            assert_eq!(f.backend.read_all(id).expect("read"), b"deep");
            f.backend.close_id(id);
            assert_eq!(
                f.backend.names(&format!("{path}\\*")).expect("list"),
                ["deep.txt"]
            );
            let id = f.backend.open_at("\\INSIDE.TXT").expect("upper case");
            assert_eq!(f.backend.read_all(id).expect("read"), b"inside");
            f.backend.close_id(id);
        }

        /// A reparse point that is not a link (here an app execution alias in the user's
        /// WindowsApps folder, which no file system filter serves) is opened again through the
        /// filters, so it fails like any other open of it instead of yielding its raw
        /// placeholder. Read only; skipped where the folder has no alias.
        #[test]
        fn a_reparse_point_that_is_no_link_is_opened_through_the_filters() {
            const REPARSE_POINT: u32 = 0x400;
            let Some(apps) = std::env::var_os("LOCALAPPDATA")
                .map(|dir| Path::new(&dir).join("Microsoft").join("WindowsApps"))
                .filter(|apps| apps.is_dir())
            else {
                eprintln!("no WindowsApps folder: skipped");
                return;
            };
            let alias = fs::read_dir(&apps).expect("list").flatten().find(|entry| {
                entry
                    .metadata()
                    .is_ok_and(|meta| meta.is_file() && meta.file_attributes() & REPARSE_POINT != 0)
            });
            let Some(alias) = alias else {
                eprintln!("no app execution alias in WindowsApps: skipped");
                return;
            };
            let raw = fs::File::open(alias.path());
            let mut backend = DriveBackend::new(DriveShare::new(&apps).expect("share"));
            let name = alias.file_name().into_string().expect("name");
            assert_eq!(
                backend.open_at(&format!("\\{name}")).is_err(),
                raw.is_err(),
                "{name} opened differently than through Win32"
            );
        }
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

    /// A file that appears after the collision check is not replaced either: the rename itself
    /// refuses the name, and both files stay as they were.
    #[test]
    fn a_rename_never_replaces_a_file_that_appears_after_the_check() {
        let mut f = fixture();
        let id = f.backend.open_at("\\inside.txt").expect("open");
        let late = f.share.join("late.txt");
        confined::before_next_rename(move || fs::write(late, b"late").expect("late"));
        assert_eq!(
            f.backend.set(id, rename("\\late.txt")),
            NtStatus::OBJECT_NAME_COLLISION
        );
        f.backend.close_id(id);
        assert_eq!(
            fs::read(f.share.join("inside.txt")).expect("kept"),
            b"inside"
        );
        assert_eq!(fs::read(f.share.join("late.txt")).expect("late"), b"late");
    }

    fn protected() -> NtStatus {
        status(MEDIA_WRITE_PROTECTED)
    }

    fn basic() -> FileInformationClass {
        FileInformationClass::Basic(FileBasicInformation {
            creation_time: 0,
            last_access_time: 0,
            last_write_time: 0,
            change_time: 0,
            file_attributes: FileAttributes::FILE_ATTRIBUTE_READONLY,
        })
    }

    fn truncate_to(end_of_file: i64) -> FileInformationClass {
        FileInformationClass::EndOfFile(FileEndOfFileInformation { end_of_file })
    }

    fn allocation() -> FileInformationClass {
        FileInformationClass::Allocation(FileAllocationInformation { allocation_size: 0 })
    }

    #[test]
    fn a_read_only_share_refuses_every_request_that_changes_the_folder() {
        let mut f = fixture_with(true);
        let write = || DesiredAccess::GENERIC_WRITE;
        let file = || CreateOptions::FILE_NON_DIRECTORY_FILE;
        for disposition in [
            CreateDisposition::FILE_CREATE,
            CreateDisposition::FILE_OPEN_IF,
            CreateDisposition::FILE_OVERWRITE_IF,
            CreateDisposition::FILE_SUPERSEDE,
        ] {
            assert_eq!(
                f.backend
                    .create_at("\\new.txt", disposition, file(), write()),
                Err(protected()),
                "{disposition:?} creates"
            );
        }
        assert_eq!(
            f.backend.create_at(
                "\\made",
                CreateDisposition::FILE_CREATE,
                CreateOptions::FILE_DIRECTORY_FILE,
                DesiredAccess::GENERIC_READ,
            ),
            Err(protected())
        );
        // A write access, an overwrite or a delete-on-close of what exists is refused too, even
        // when only read access is asked.
        assert_eq!(
            f.backend.create_at(
                "\\inside.txt",
                CreateDisposition::FILE_OPEN,
                file(),
                write()
            ),
            Err(protected())
        );
        assert_eq!(
            f.backend.create_at(
                "\\inside.txt",
                CreateDisposition::FILE_OVERWRITE,
                file(),
                DesiredAccess::GENERIC_READ
            ),
            Err(protected())
        );
        assert_eq!(
            f.backend.create_at(
                "\\inside.txt",
                CreateDisposition::FILE_SUPERSEDE,
                file(),
                DesiredAccess::GENERIC_READ
            ),
            Err(protected())
        );
        assert_eq!(
            f.backend.create_at(
                "\\inside.txt",
                CreateDisposition::FILE_OPEN,
                file() | CreateOptions::FILE_DELETE_ON_CLOSE,
                DesiredAccess::GENERIC_READ
            ),
            Err(protected())
        );
        assert_eq!(
            f.backend.create_at(
                "\\sub",
                CreateDisposition::FILE_OPEN,
                CreateOptions::FILE_DIRECTORY_FILE,
                DesiredAccess::FILE_WRITE_DATA_OR_FILE_ADD_FILE
            ),
            Err(protected())
        );
        // A lookup of what is missing still says so.
        assert_eq!(
            f.backend.open_at("\\missing.txt"),
            Err(NtStatus::NO_SUCH_FILE)
        );
        assert_eq!(
            fs::read(f.share.join("inside.txt")).expect("kept"),
            b"inside"
        );
        assert!(!f.share.join("new.txt").exists() && !f.share.join("made").exists());

        // Reads and listings work as before; every change through the handle is refused.
        let id = f.backend.open_at("\\inside.txt").expect("open");
        assert_eq!(f.backend.read_all(id).expect("read"), b"inside");
        assert_eq!(f.backend.write_all(id, b"changed"), protected());
        for change in [
            truncate_to(0),
            delete(),
            rename("\\renamed.txt"),
            basic(),
            allocation(),
        ] {
            assert_eq!(f.backend.set(id, change), protected());
        }
        f.backend.close_id(id);
        let mut listed = f.backend.names("\\*").expect("list");
        listed.sort();
        assert_eq!(listed, ["inside.txt", "sub"]);
        assert_eq!(
            fs::read(f.share.join("inside.txt")).expect("kept"),
            b"inside"
        );
        assert!(!f.share.join("renamed.txt").exists());
    }

    #[test]
    fn a_handle_opened_for_writing_cannot_write_once_the_share_is_read_only() {
        let mut f = fixture();
        let id = f
            .backend
            .create_at(
                "\\inside.txt",
                CreateDisposition::FILE_OPEN,
                CreateOptions::FILE_NON_DIRECTORY_FILE,
                DesiredAccess::GENERIC_WRITE,
            )
            .expect("open for writing");
        f.backend.share.read_only = true;
        assert_eq!(f.backend.write_all(id, b"changed"), protected());
        assert_eq!(f.backend.set(id, truncate_to(0)), protected());
        assert_eq!(f.backend.set(id, delete()), protected());
        assert_eq!(f.backend.close_id(id), NtStatus::SUCCESS);
        assert_eq!(
            fs::read(f.share.join("inside.txt")).expect("kept"),
            b"inside"
        );
    }

    #[test]
    fn a_writable_share_keeps_changing_files() {
        let mut f = fixture_with(false);
        let id = f
            .backend
            .create_at(
                "\\new.txt",
                CreateDisposition::FILE_CREATE,
                CreateOptions::FILE_NON_DIRECTORY_FILE,
                DesiredAccess::GENERIC_WRITE,
            )
            .expect("create");
        assert_eq!(f.backend.write_all(id, b"x"), NtStatus::SUCCESS);
        assert_eq!(f.backend.set(id, basic()), NtStatus::SUCCESS);
        assert_eq!(f.backend.set(id, delete()), NtStatus::SUCCESS);
        f.backend.close_id(id);
        assert!(!f.share.join("new.txt").exists());
    }

    #[test]
    fn the_volume_attributes_say_whether_the_share_is_read_only() {
        for read_only in [false, true] {
            let mut f = fixture_with(read_only);
            let reply = f
                .backend
                .volume_reply(FileSystemInformationClassLevel::FILE_FS_ATTRIBUTE_INFORMATION);
            let attributes = FileSystemAttributes::from_bits_retain(u32::from_le_bytes(
                reply[..4].try_into().expect("attributes"),
            ));
            assert_eq!(
                attributes.contains(FileSystemAttributes::FILE_READ_ONLY_VOLUME),
                read_only
            );
            assert!(attributes.contains(FileSystemAttributes::FILE_CASE_PRESERVED_NAMES));
        }
        let share = fixture().backend.share;
        assert!(!share.is_read_only());
        assert_ne!(share.clone().read_only(true), share);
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

    fn matches_pattern(pattern: &str, name: &str) -> bool {
        Wildcard::new(pattern).expect("pattern").matches(name)
    }

    #[test]
    fn wildcards_match_like_dos() {
        assert!(matches_pattern("*", "anything"));
        assert!(matches_pattern("", "anything"));
        assert!(matches_pattern("*.*", "no-dot"));
        assert!(matches_pattern("*.TXT", "notes.txt"));
        assert!(matches_pattern("n?tes.*", "notes.md"));
        assert!(!matches_pattern("*.txt", "notes.md"));
        assert!(matches_pattern("inside.txt", "INSIDE.TXT"));
        assert!(matches_pattern("*a*b", "xaxbxb"));
        assert!(matches_pattern("a*b*c", "abcbc"));
        assert!(matches_pattern("**?", "x"));
        assert!(!matches_pattern("*?", ""));
        assert!(!matches_pattern("a?", "a"));
        assert!(!matches_pattern("*a*b", "xaxbxa"));
        assert!(!matches_pattern("inside", "inside.txt"));
    }

    /// Many `*`s before a character the name lacks cost a backtracking matcher about
    /// C(name + stars, stars) steps; this one stays linear in each.
    #[test]
    fn wildcard_with_many_stars_fails_fast() {
        let pattern = format!("{}x", "*".repeat(40));
        let name = "a".repeat(30);
        let started = Instant::now();
        assert!(!matches_pattern(&pattern, &name));
        assert!(started.elapsed() < std::time::Duration::from_millis(100));
    }

    #[test]
    fn overlong_patterns_match_nothing() {
        let mut f = fixture();
        let longest = format!("\\{}", "*".repeat(Wildcard::MAX_LEN));
        assert_eq!(
            f.backend.names(&longest).expect("list"),
            ["inside.txt", "sub"]
        );
        let overlong = format!("\\{}", "*".repeat(Wildcard::MAX_LEN + 1));
        assert_eq!(f.backend.names(&overlong), Err(NtStatus::NO_SUCH_FILE));
    }

    #[test]
    fn locks_are_granted_without_being_taken() {
        let mut f = fixture();
        let lock = ServerDriveLockControlRequest {
            device_io_request: io(3, MajorFunction::LockControl),
            operation: LockOperation::Exclusive,
            wait: false,
            locks: vec![RdpLockInfo {
                length: 10,
                offset: 0,
            }],
        };
        let response = pdu(f.backend.respond(lock.into()));
        let bytes = ironrdp_core::encode_vec(&response).expect("encode");
        // DR_DRIVE_LOCK_RSP: the shared header, the completion and 5 bytes of padding.
        assert_eq!(bytes.len(), 21);
        assert_eq!(&bytes[..4], &[0x72, 0x44, 0x43, 0x49]);
        assert_eq!(&bytes[8..12], &7u32.to_le_bytes(), "the completion id");
        assert_eq!(&bytes[12..16], &0u32.to_le_bytes(), "STATUS_SUCCESS");
    }

    #[test]
    fn flush_and_security_requests_are_refused() {
        let mut f = fixture();
        let file = f.backend.open_at("\\inside.txt").expect("open");
        let refused = |response: RdpdrPdu| match response {
            RdpdrPdu::DeviceFlushBuffersResponse(r) => r.device_io_response.io_status,
            RdpdrPdu::ClientDriveQuerySecurityResponse(r) => {
                assert_eq!(r.security_descriptor, None);
                r.device_io_response.io_status
            }
            RdpdrPdu::ClientDriveSetSecurityResponse(r) => r.device_io_response.io_status,
            other => panic!("{other:?}"),
        };
        let requests = [
            ServerDriveIoRequest::from(DeviceFlushBuffersRequest {
                device_io_request: io(file, MajorFunction::FlushBuffers),
            }),
            ServerDriveIoRequest::from(ServerDriveQuerySecurityRequest {
                device_io_request: io(file, MajorFunction::QuerySecurity),
                security_information: SecurityInformation::DACL,
            }),
            ServerDriveIoRequest::from(ServerDriveSetSecurityRequest {
                device_io_request: io(file, MajorFunction::SetSecurity),
                security_information: SecurityInformation::DACL,
                security_descriptor: vec![1, 0, 4, 0x80],
            }),
        ];
        for request in requests {
            assert_eq!(
                refused(pdu(f.backend.respond(request))),
                NtStatus::NOT_SUPPORTED
            );
        }
        assert_eq!(
            fs::read(f.share.join("inside.txt")).expect("read"),
            b"inside"
        );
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
