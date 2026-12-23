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
/// Longest drive name shown on the server, in UTF-16 units.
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
/// [`MAX_NAME`] UTF-16 units long.
fn drive_name(root: &Path) -> String {
    let mut units = 0;
    let name: String = root
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
        .chars()
        .filter(|c| !forbidden(*c))
        .take_while(|c| {
            units += c.len_utf16();
            units <= MAX_NAME
        })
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
                    volume_label: self.share.name.as_str().into(),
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
                    file_system_name: "NTFS".into(),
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
mod tests;
