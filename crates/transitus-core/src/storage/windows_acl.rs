//! Windows access control for Transitus folders: the user SID of a process, protected
//! security descriptors for new folders and files, and the check whether other accounts can
//! change a folder.
//!
//! Unsafe code: Win32 security calls on buffers and handles this module owns.
#![allow(unsafe_code)]

use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::{
    ERROR_SUCCESS, GENERIC_ALL, GENERIC_WRITE, HLOCAL, LocalFree, WIN32_ERROR,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    GetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT, SetNamedSecurityInfoW,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, GetAce,
    GetSecurityDescriptorControl, GetSecurityDescriptorDacl, GetTokenInformation, INHERIT_ONLY_ACE,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SE_DACL_PROTECTED, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, DELETE, FILE_APPEND_DATA, FILE_DELETE_CHILD, FILE_WRITE_DATA, WRITE_DAC,
    WRITE_OWNER,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// `ACCESS_ALLOWED_ACE_TYPE` (winnt.h; not worth the SystemServices feature).
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;

/// The current process's user SID in string form (`S-1-5-21-...`).
pub fn current_user_sid() -> io::Result<String> {
    // SAFETY: the current-process pseudo handle is always valid and needs no closing.
    process_user_sid(unsafe { BorrowedHandle::borrow_raw(GetCurrentProcess()) })
}

/// The user SID of `process` in string form; the handle needs query access.
pub fn process_user_sid(process: BorrowedHandle<'_>) -> io::Result<String> {
    let mut token = ptr::null_mut();
    // SAFETY: `process` is a valid process handle; `token` receives a handle owned below.
    if unsafe { OpenProcessToken(process.as_raw_handle(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `token` is a fresh handle this function owns.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut size = 0u32;
    // SAFETY: a size query with no buffer; failure with the needed size is expected.
    unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            ptr::null_mut(),
            0,
            &mut size,
        )
    };
    // u64 elements keep the buffer aligned for TOKEN_USER.
    let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
    // SAFETY: `buffer` holds at least `size` writable bytes.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            size,
            &mut size,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: on success the buffer starts with a TOKEN_USER whose SID points into the buffer.
    let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
    // SAFETY: the SID is valid while `buffer` lives.
    unsafe { sid_string(user.User.Sid) }
}

/// `sid` in string form.
///
/// # Safety
/// `sid` must point at a valid SID for the duration of the call.
unsafe fn sid_string(sid: PSID) -> io::Result<String> {
    let mut text = ptr::null_mut();
    // SAFETY: the caller guarantees the SID; `text` receives a LocalAlloc'ed string.
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `text` is NUL-terminated and freed once, after it is copied.
    let sid = unsafe {
        let len = (0..).take_while(|&i| *text.add(i) != 0).count();
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
        LocalFree(text as HLOCAL);
        sid
    };
    Ok(sid)
}

fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain(Some(0)).collect()
}

fn win32_result(code: WIN32_ERROR) -> io::Result<()> {
    if code == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

/// A security descriptor whose DACL is protected: a folder or file it is applied to keeps no
/// entries inherited from its parent, whatever the parent's ACL is.
pub struct ProtectedDescriptor {
    descriptor: PSECURITY_DESCRIPTOR,
}

impl ProtectedDescriptor {
    /// Full access for the current user only, inherited by every file and folder below.
    pub fn current_user() -> io::Result<Self> {
        Self::from_sddl(&format!("D:P(A;OICI;FA;;;{})", current_user_sid()?))
    }

    /// Full access for the current user and SYSTEM only, inherited by every file and folder
    /// below. SYSTEM keeps the access services such as backup and search expect in a profile.
    pub fn current_user_and_system() -> io::Result<Self> {
        Self::from_sddl(&format!(
            "D:P(A;OICI;FA;;;{})(A;OICI;FA;;;SY)",
            current_user_sid()?
        ))
    }

    /// A descriptor from SDDL text, which must have a protected DACL (`D:P...`).
    pub fn from_sddl(sddl: &str) -> io::Result<Self> {
        let sddl: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `sddl` is NUL-terminated; on success `descriptor` owns a LocalAlloc'ed block
        // freed in Drop.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { descriptor })
    }

    /// Creates the folder `path` with this descriptor; fails if anything exists there.
    pub fn create_dir(&self, path: &Path) -> io::Result<()> {
        let attributes = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).map_err(io::Error::other)?,
            lpSecurityDescriptor: self.descriptor,
            bInheritHandle: 0,
        };
        let path = wide(path);
        // SAFETY: `path` is NUL-terminated and `attributes` points at a live descriptor.
        if unsafe { CreateDirectoryW(path.as_ptr(), &attributes) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Creates `path` and its missing parents, each with this descriptor. Folders that exist
    /// already keep their ACL.
    pub fn create_dir_all(&self, path: &Path) -> io::Result<()> {
        if path.is_dir() {
            return Ok(());
        }
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            self.create_dir_all(parent)?;
        }
        match self.create_dir(path) {
            // Another process may have created it in the meantime.
            Err(_) if path.is_dir() => Ok(()),
            result => result,
        }
    }

    /// Replaces the DACL of the existing file or folder `path` with this one.
    pub fn apply(&self, path: &Path) -> io::Result<()> {
        let mut present = 0;
        let mut dacl: *mut ACL = ptr::null_mut();
        let mut defaulted = 0;
        // SAFETY: the descriptor is live; `dacl` points into it and is used while it lives.
        let ok = unsafe {
            GetSecurityDescriptorDacl(self.descriptor, &mut present, &mut dacl, &mut defaulted)
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let path = wide(path);
        // SAFETY: `path` is NUL-terminated and `dacl` lives as long as `self`.
        win32_result(unsafe {
            SetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl,
                ptr::null(),
            )
        })
    }
}

impl Drop for ProtectedDescriptor {
    fn drop(&mut self) {
        // SAFETY: the block came from ConvertStringSecurityDescriptorToSecurityDescriptorW and is
        // freed once.
        unsafe { LocalFree(self.descriptor as HLOCAL) };
    }
}

/// One access-allowed entry of a DACL.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Allowed {
    sid: String,
    mask: u32,
    /// The entry only passes to new children; it grants nothing on the object itself.
    inherit_only: bool,
}

/// Who may change a file or folder: its owner and the allow entries of its DACL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectAccess {
    owner: String,
    protected: bool,
    /// `None` for a missing (null) DACL, which grants everyone full access, as on exFAT.
    allowed: Option<Vec<Allowed>>,
}

impl ObjectAccess {
    /// Rights that let an account add, replace, remove or re-permission entries of a folder.
    const WRITE_RIGHTS: u32 = FILE_WRITE_DATA
        | FILE_APPEND_DATA
        | FILE_DELETE_CHILD
        | DELETE
        | WRITE_DAC
        | WRITE_OWNER
        | GENERIC_WRITE
        | GENERIC_ALL;

    /// Accounts besides the current user whose write access is expected: SYSTEM, the
    /// Administrators group and TrustedInstaller.
    const TRUSTED_SIDS: [&str; 3] = [
        "S-1-5-18",
        "S-1-5-32-544",
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
    ];

    /// CREATOR OWNER, CREATOR GROUP and OWNER RIGHTS stand for the owner, which is checked
    /// itself.
    const OWNER_PLACEHOLDER_SIDS: [&str; 3] = ["S-1-3-0", "S-1-3-1", "S-1-3-4"];

    /// Reads the owner and DACL of `path`.
    pub fn read(path: &Path) -> io::Result<Self> {
        let path = wide(path);
        let mut owner: PSID = ptr::null_mut();
        let mut dacl: *mut ACL = ptr::null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `path` is NUL-terminated; on success `owner` and `dacl` point into
        // `descriptor`, a LocalAlloc'ed block freed below.
        win32_result(unsafe {
            GetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                ptr::null_mut(),
                &mut dacl,
                ptr::null_mut(),
                &mut descriptor,
            )
        })?;
        // SAFETY: `owner` and `dacl` point into `descriptor`, which lives until the free below.
        let access = unsafe { Self::parse(descriptor, owner, dacl) };
        // SAFETY: allocated by GetNamedSecurityInfoW and not used after this.
        unsafe { LocalFree(descriptor as HLOCAL) };
        access
    }

    /// # Safety
    /// `descriptor`, `owner` and `dacl` (when not null) must be valid for the call.
    unsafe fn parse(
        descriptor: PSECURITY_DESCRIPTOR,
        owner: PSID,
        dacl: *const ACL,
    ) -> io::Result<Self> {
        let mut control = 0u16;
        let mut revision = 0u32;
        // SAFETY: the caller guarantees the descriptor.
        if unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the caller guarantees the owner SID.
        let owner = unsafe { sid_string(owner) }?;
        let allowed = if dacl.is_null() {
            None
        } else {
            // SAFETY: the caller guarantees the DACL.
            let count = unsafe { (*dacl).AceCount };
            let mut allowed = Vec::new();
            for index in 0..u32::from(count) {
                let mut ace = ptr::null_mut();
                // SAFETY: `index` is below the entry count of a valid DACL.
                if unsafe { GetAce(dacl, index, &mut ace) } == 0 {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: every ACE starts with an ACE_HEADER.
                let header = unsafe { &*ace.cast::<ACE_HEADER>() };
                if header.AceType != ACCESS_ALLOWED_ACE_TYPE {
                    continue;
                }
                // SAFETY: an access-allowed ACE is an ACCESS_ALLOWED_ACE whose SID starts at
                // `SidStart` and lies within the ACE.
                let entry = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
                allowed.push(Allowed {
                    // SAFETY: see above.
                    sid: unsafe { sid_string((&raw const entry.SidStart).cast_mut().cast()) }?,
                    mask: entry.Mask,
                    inherit_only: u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0,
                });
            }
            Some(allowed)
        };
        Ok(Self {
            owner,
            protected: control & SE_DACL_PROTECTED != 0,
            allowed,
        })
    }

    /// The DACL keeps no entries inherited from the parent.
    pub fn is_protected(&self) -> bool {
        self.protected
    }

    /// Whether an account other than `user_sid`, SYSTEM, the administrators or TrustedInstaller
    /// owns the object or may change it: a null DACL, or an allow entry with a write right.
    /// Deny entries are not weighed, so a write granted and denied again still counts.
    pub fn writable_by_others(&self, user_sid: &str) -> bool {
        let trusted = |sid: &str| sid == user_sid || Self::TRUSTED_SIDS.contains(&sid);
        if !trusted(&self.owner) {
            return true;
        }
        let Some(allowed) = &self.allowed else {
            return true;
        };
        allowed.iter().any(|entry| {
            !entry.inherit_only
                && entry.mask & Self::WRITE_RIGHTS != 0
                && !trusted(&entry.sid)
                && !Self::OWNER_PLACEHOLDER_SIDS.contains(&entry.sid.as_str())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: &str = "S-1-5-21-1-2-3-1001";
    const AUTHENTICATED_USERS: &str = "S-1-5-11";
    const USERS: &str = "S-1-5-32-545";
    /// The Modify right as Explorer grants it.
    const MODIFY: u32 = 0x0013_01bf;
    /// Read and execute.
    const READ: u32 = 0x0012_00a9;

    fn allowed(sid: &str, mask: u32, inherit_only: bool) -> Allowed {
        Allowed {
            sid: sid.to_owned(),
            mask,
            inherit_only,
        }
    }

    fn access(owner: &str, allowed: Option<Vec<Allowed>>) -> ObjectAccess {
        ObjectAccess {
            owner: owner.to_owned(),
            protected: false,
            allowed,
        }
    }

    #[test]
    fn only_write_rights_of_untrusted_accounts_on_the_object_itself_count() {
        let profile = access(
            ME,
            Some(vec![
                allowed(ME, MODIFY, false),
                allowed("S-1-5-18", MODIFY, false),
                allowed("S-1-5-32-544", MODIFY, false),
                allowed(USERS, READ, false),
                allowed("S-1-3-0", MODIFY, true),
                allowed(AUTHENTICATED_USERS, MODIFY, true),
            ]),
        );
        assert!(!profile.writable_by_others(ME));

        let shared = access(
            ME,
            Some(vec![
                allowed(ME, MODIFY, false),
                allowed(AUTHENTICATED_USERS, MODIFY, false),
            ]),
        );
        assert!(shared.writable_by_others(ME));
    }

    #[test]
    fn a_foreign_owner_or_a_null_dacl_is_writable_by_others() {
        assert!(access("S-1-5-21-9-9-9-1002", Some(Vec::new())).writable_by_others(ME));
        assert!(access(ME, None).writable_by_others(ME));
        assert!(!access("S-1-5-32-544", Some(Vec::new())).writable_by_others(ME));
    }

    #[test]
    fn a_created_folder_is_protected_and_grants_only_the_user_and_system() {
        let root = tempfile::tempdir().expect("tempdir");
        let target = root.path().join("nested").join("store");
        let me = current_user_sid().expect("sid");
        // A process running as SYSTEM, as CI runners do, gets a single entry.
        let mut expected = vec![me.as_str(), "S-1-5-18"];
        expected.dedup();

        ProtectedDescriptor::current_user_and_system()
            .expect("descriptor")
            .create_dir_all(&target)
            .expect("create");

        for dir in [root.path().join("nested"), target] {
            let access = ObjectAccess::read(&dir).expect("read");
            assert!(access.is_protected(), "{access:?}");
            let sids: Vec<&str> = access
                .allowed
                .as_deref()
                .expect("a DACL")
                .iter()
                .map(|entry| entry.sid.as_str())
                .collect();
            assert_eq!(sids, expected);
            assert!(!access.writable_by_others(&me));
        }
    }

    #[test]
    fn a_folder_granting_users_modify_is_writable_by_others() {
        let dir = tempfile::tempdir().expect("tempdir");
        let me = current_user_sid().expect("sid");
        ProtectedDescriptor::from_sddl(&format!("D:P(A;OICI;FA;;;{me})(A;OICI;0x1301bf;;;BU)"))
            .expect("descriptor")
            .apply(dir.path())
            .expect("apply");

        let access = ObjectAccess::read(dir.path()).expect("read");

        assert!(access.writable_by_others(&me), "{access:?}");
    }

    #[test]
    fn create_dir_refuses_an_existing_folder() {
        let dir = tempfile::tempdir().expect("tempdir");
        let descriptor = ProtectedDescriptor::current_user().expect("descriptor");

        assert!(descriptor.create_dir(dir.path()).is_err());
    }
}
