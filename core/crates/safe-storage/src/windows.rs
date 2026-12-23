use sha2::{Digest, Sha256};
use std::{
    ffi::OsStr,
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
    mem,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle},
    },
    path::{Component, Path, PathBuf, Prefix},
    ptr,
};
use subtle::ConstantTimeEq;
use windows_sys::Win32::{
    Foundation::*, Security::Authorization::*, Security::Cryptography::*, Security::*,
    Storage::FileSystem::*, System::Threading::*,
};
use zeroize::Zeroizing;

mod capacity;
pub use capacity::VolumeCapacity;
mod private_text;
pub use private_text::{PrivateTextSaveError, MAX_PRIVATE_TEXT_BYTES};
mod folder_preferences;
mod recovery;
mod tree;
mod snapshot;
pub use snapshot::{input_fingerprint, input_identity};
pub use tree::{TreeEntry, TreePending, TreeSource, TreeSourceEntry, MAX_TREE_DEPTH, MAX_TREE_ENTRIES};
pub use recovery::{
    recover_directory, RecoveryAction, RecoveryEntry, RecoveryProgress, RecoveryReport, RecoveryStatus,
};
const DRIVE_FIXED: u32 = 3;
use windows_sys::{
    Wdk::{Foundation::OBJECT_ATTRIBUTES, Storage::FileSystem as nt},
    Win32::System::IO::IO_STATUS_BLOCK,
};
fn nt_ok(status: NTSTATUS) -> io::Result<()> {
    if status < 0 {
        Err(io::Error::from_raw_os_error(
            unsafe { RtlNtStatusToDosError(status) } as i32,
        ))
    } else {
        Ok(())
    }
}
fn relative_file(
    parent: &File,
    name: &OsStr,
    access: u32,
    share: u32,
    disposition: u32,
    options: u32,
    sd: *const std::ffi::c_void,
) -> io::Result<File> {
    let mut name = wide(name)?;
    let string = UNICODE_STRING {
        Length: ((name.len() - 1) * 2) as u16,
        MaximumLength: (name.len() * 2) as u16,
        Buffer: name.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: as_handle(parent),
        ObjectName: &string,
        Attributes: 0x40 | 0x1000,
        SecurityDescriptor: sd,
        SecurityQualityOfService: ptr::null(),
    }; // CASE_INSENSITIVE | DONT_REPARSE
    let mut handle = ptr::null_mut();
    let mut status: IO_STATUS_BLOCK = unsafe { mem::zeroed() };
    unsafe {
        nt_ok(nt::NtCreateFile(
            &mut handle,
            access | SYNCHRONIZE,
            &attributes,
            &mut status,
            ptr::null(),
            FILE_ATTRIBUTE_NORMAL,
            share,
            disposition,
            options | nt::FILE_SYNCHRONOUS_IO_NONALERT | nt::FILE_OPEN_REPARSE_POINT,
            ptr::null(),
            0,
        ))?;
    }
    Ok(unsafe { File::from_raw_handle(handle) })
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn ok(value: i32) -> io::Result<()> {
    if value == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
fn wide(text: &OsStr) -> io::Result<Vec<u16>> {
    let mut w: Vec<_> = text.encode_wide().collect();
    if w.contains(&0) || w.len() > 240 {
        return Err(invalid("unsupported path"));
    }
    w.push(0);
    Ok(w)
}
struct Local(*mut std::ffi::c_void);
impl Drop for Local {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}
fn as_handle(file: &File) -> HANDLE {
    file.as_raw_handle() as HANDLE
}
fn open_file(
    path: &Path,
    access: u32,
    share: u32,
    creation: u32,
    flags: u32,
    sa: *const SECURITY_ATTRIBUTES,
) -> io::Result<File> {
    let name = wide(path.as_os_str())?;
    // Win32 owns the returned handle until it is transferred to File, exactly once.
    let h = unsafe {
        CreateFileW(
            name.as_ptr(),
            access,
            share,
            sa,
            creation,
            flags,
            ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_handle(h) })
}
fn current_sid() -> io::Result<String> {
    let mut token = ptr::null_mut();
    unsafe {
        ok(OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_QUERY,
            &mut token,
        ))?;
    }
    let token = unsafe { File::from_raw_handle(token) };
    let mut needed = 0;
    unsafe {
        GetTokenInformation(
            as_handle(&token),
            TokenUser,
            ptr::null_mut(),
            0,
            &mut needed,
        );
    }
    if needed == 0 || needed > 65536 {
        return Err(invalid("token size"));
    }
    // u64 storage supplies the alignment needed by TOKEN_USER on x64.
    let mut data = vec![0u64; (needed as usize + 7) / 8];
    unsafe {
        ok(GetTokenInformation(
            as_handle(&token),
            TokenUser,
            data.as_mut_ptr().cast(),
            needed,
            &mut needed,
        ))?;
    }
    let user = unsafe { &*data.as_ptr().cast::<TOKEN_USER>() };
    let mut text = ptr::null_mut();
    unsafe {
        ok(ConvertSidToStringSidW(user.User.Sid, &mut text))?;
    }
    let _owner = Local(text.cast());
    let mut n = 0;
    unsafe {
        while *text.add(n) != 0 {
            n += 1;
        }
        String::from_utf16(std::slice::from_raw_parts(text, n)).map_err(|_| invalid("SID encoding"))
    }
}
fn dacl_string(file: &File) -> io::Result<String> {
    let mut descriptor = ptr::null_mut();
    let status = unsafe {
        GetSecurityInfo(
            as_handle(file),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let _descriptor = Local(descriptor);
    let mut string = ptr::null_mut();
    unsafe {
        ok(ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor,
            1,
            DACL_SECURITY_INFORMATION,
            &mut string,
            ptr::null_mut(),
        ))?;
    }
    let _string = Local(string.cast());
    let mut n = 0;
    // This Win32 API returns an allocated NUL-terminated UTF-16 string.
    unsafe {
        while *string.add(n) != 0 {
            n += 1;
        }
        String::from_utf16(std::slice::from_raw_parts(string, n))
            .map_err(|_| invalid("DACL encoding"))
    }
}
fn check_dacl(file: &File, expected: &str) -> io::Result<()> {
    if dacl_string(file)? != expected {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "DACL mismatch",
        ));
    }
    Ok(())
}
fn information(file: &File) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
    let mut data = unsafe { mem::zeroed() };
    unsafe {
        ok(GetFileInformationByHandle(as_handle(file), &mut data))?;
    }
    Ok(data)
}
fn identity(info: &BY_HANDLE_FILE_INFORMATION) -> (u32, u32, u32) {
    (
        info.dwVolumeSerialNumber,
        info.nFileIndexHigh,
        info.nFileIndexLow,
    )
}

/// Conservative supported filesystem policy. Never silently weaken key permissions.
pub fn supports_protected_storage(filesystem: &str, flags: u32) -> bool {
    filesystem == "NTFS" && flags & 8 != 0
}
pub fn validate_name(name: &str) -> io::Result<()> {
    if name.is_empty()
        || name.encode_utf16().count() > 128
        || name.ends_with(['.', ' '])
        || name
            .chars()
            .any(|c| c.is_control() || "/\\:\"<>|?*".contains(c))
    {
        return Err(invalid("unsafe name"));
    }
    let stem = name.split('.').next().unwrap_or("").to_uppercase();
    let device = matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || ["COM", "LPT"].iter().any(|p| {
        stem.strip_prefix(p).is_some_and(|s| {
            matches!(
                s,
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        })
    });
    if device || name == "." || name == ".." {
        return Err(invalid("unsafe name"));
    }
    Ok(())
}
/// Uses handle-relative traversal/create/rename and pins ancestor names against DELETE.
/// Rejects reparse points, remote/device paths and untested filesystems.
pub struct SafeDirectory {
    path: PathBuf,
    _ancestors: Vec<File>,
    sddl: String,
}
impl SafeDirectory {
    /// Opens a normal child directory, creating it relative to the pinned parent.
    pub fn ensure_child_directory(&self, name: &str) -> io::Result<Self> {
        validate_name(name)?;
        self.check_anchors()?;
        let path = self.path.join(name);
        wide(path.as_os_str())?;
        let parent = self._ancestors.last().ok_or_else(|| invalid("missing directory"))?;
        let child = relative_file(
            parent,
            OsStr::new(name),
            FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            nt::FILE_OPEN_IF,
            nt::FILE_DIRECTORY_FILE,
            ptr::null(),
        )?;
        let info = information(&child)?;
        if info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)
            != FILE_ATTRIBUTE_DIRECTORY
        {
            return Err(invalid("reparse/non-directory rejected"));
        }
        Self::open(&path)
    }

    /// Checks access to create output without leaving a probe file behind.
    pub fn check_output_access(&self, needs_subdirectories: bool) -> io::Result<()> {
        self.check_anchors()?;
        let mut access = FILE_ADD_FILE | FILE_READ_ATTRIBUTES;
        if needs_subdirectories {
            access |= FILE_ADD_SUBDIRECTORY;
        }
        let directory = open_file(
            &self.path,
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null(),
        )?;
        let current = information(&directory)?;
        let pinned = self._ancestors.last().ok_or_else(|| invalid("missing directory"))?;
        if current.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)
            != FILE_ATTRIBUTE_DIRECTORY || identity(&current) != identity(&information(pinned)?)
        {
            return Err(invalid("output directory identity changed"));
        }
        self.check_anchors()
    }

    /// Read-only handle pinned against writers, replacement and reparse traversal.
    pub fn open_input(&self, name: &str) -> io::Result<File> {
        validate_name(name)?;
        self.check_anchors()?;
        let file = relative_file(
            self._ancestors.last().ok_or_else(|| invalid("directory"))?,
            OsStr::new(name),
            GENERIC_READ,
            FILE_SHARE_READ,
            nt::FILE_OPEN,
            nt::FILE_NON_DIRECTORY_FILE,
            ptr::null(),
        )?;
        if information(&file)?.dwFileAttributes
            & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)
            != 0
        {
            return Err(invalid("input reparse/directory rejected"));
        }
        Ok(file)
    }
    pub fn open_key(&self, name: &str) -> io::Result<File> {
        let file = self.open_input(name)?;
        check_dacl(&file, &self.sddl)?;
        Ok(file)
    }
    pub fn open(path: &Path) -> io::Result<Self> {
        if !path.is_absolute() {
            return Err(invalid("absolute local path required"));
        }
        let mut accumulated = PathBuf::new();
        let mut ancestors = Vec::new();
        for part in path.components() {
            match part {
                Component::Prefix(p) if matches!(p.kind(), Prefix::Disk(_)) => {
                    accumulated.push(p.as_os_str());
                    continue;
                }
                Component::RootDir => accumulated.push(part.as_os_str()),
                Component::Normal(n) => {
                    validate_name(n.to_str().ok_or_else(|| invalid("non-Unicode path"))?)?;
                    accumulated.push(n);
                }
                _ => return Err(invalid("unsupported path component")),
            }
            // Metadata-only access does NOT establish the required sharing restriction.
            // LIST_DIRECTORY participates in sharing; deny DELETE while pinned.
            // WRITE sharing is needed by Windows rename publication into this directory.
            let file = if let Some(parent) = ancestors.last() {
                relative_file(
                    parent,
                    part.as_os_str(),
                    FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | READ_CONTROL,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    nt::FILE_OPEN,
                    nt::FILE_DIRECTORY_FILE,
                    ptr::null(),
                )?
            } else {
                open_file(
                    &accumulated,
                    FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                    ptr::null(),
                )?
            };
            let info = information(&file)?;
            if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
                || info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
            {
                return Err(invalid("reparse/non-directory rejected"));
            }
            ancestors.push(file);
        }
        let leaf = ancestors
            .last()
            .ok_or_else(|| invalid("missing directory"))?;
        let mut fs = [0u16; 32];
        let mut flags = 0;
        unsafe {
            ok(GetVolumeInformationByHandleW(
                as_handle(leaf),
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                &mut flags,
                fs.as_mut_ptr(),
                fs.len() as u32,
            ))?;
        }
        let n = fs.iter().position(|v| *v == 0).unwrap_or(fs.len());
        let filesystem = String::from_utf16_lossy(&fs[..n]);
        if !supports_protected_storage(&filesystem, flags) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "protected local NTFS required",
            ));
        }
        let root = wide(
            accumulated
                .ancestors()
                .last()
                .ok_or_else(|| invalid("root"))?
                .as_os_str(),
        )?;
        if unsafe { GetDriveTypeW(root.as_ptr()) } != DRIVE_FIXED {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "only tested fixed volumes supported",
            ));
        }
        Ok(Self {
            path: accumulated,
            _ancestors: ancestors,
            sddl: format!("D:P(A;;FA;;;SY)(A;;FA;;;{})", current_sid()?),
        })
    }
    pub fn begin(&self, name: &str) -> Result<Pending<'_>, StorageError> {
        self.check_anchors()?;
        validate_name(name)?;
        let final_path = self.path.join(name);
        wide(final_path.as_os_str())?;
        
        let sd_text = wide(OsStr::new(&format!("O:{}{}", current_sid()?, self.sddl)))?;
        let mut sd = ptr::null_mut();
        unsafe {
            ok(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sd_text.as_ptr(),
                1,
                &mut sd,
                ptr::null_mut(),
            ))?;
        }
        let _sd = Local(sd);
        for _ in 0..32 {
            let mut random = [0u8; 16];
            let status = unsafe {
                BCryptGenRandom(
                    ptr::null_mut(),
                    random.as_mut_ptr(),
                    16,
                    BCRYPT_USE_SYSTEM_PREFERRED_RNG,
                )
            };
            if status < 0 {
                return Err(io::Error::other("OS RNG failed").into());
            }
            let token: String = random.iter().map(|b| format!("{b:02x}")).collect();
            let temporary = self.path.join(format!(".jenc-{token}.tmp"));
            match relative_file(
                self._ancestors
                    .last()
                    .ok_or_else(|| invalid("missing pinned directory"))?,
                temporary
                    .file_name()
                    .ok_or_else(|| invalid("temporary name"))?,
                GENERIC_READ | GENERIC_WRITE | READ_CONTROL | DELETE,
                0,
                nt::FILE_CREATE,
                nt::FILE_NON_DIRECTORY_FILE,
                sd,
            ) {
                Ok(file) => {
                    let mut pending = Pending {
                        file,
                        directory: self,
                        final_path,
                        temporary_path: temporary,
                        published: false,
                        deletion_requested: false,
                        failed: false,
                        written: 0,
                        receipt: None,
                    };
                    let initialized = (|| -> io::Result<()> {
                        recovery::check_owned_file(&pending.file, self)?;
                        pending.receipt = Some(recovery::Receipt::create(self, &token, sd)?);
                        pending.receipt.as_mut().unwrap().initialize(self, &pending.file)?;
                        self.check_anchors()?;
                        Ok(())
                    })();
                    if let Err(cause) = initialized {
                        return Err(pending.failure(cause));
                    }
                    return Ok(pending);
                }
                Err(e) if e.raw_os_error() == Some(80) || e.raw_os_error() == Some(183) => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Err(io::Error::new(io::ErrorKind::AlreadyExists, "temporary name collision").into())
    }
    fn check_anchors(&self) -> io::Result<()> {
        for directory in &self._ancestors {
            if information(directory)?.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(invalid("directory became a reparse point"));
            }
        }
        Ok(())
    }
}
pub struct Pending<'a> {
    file: File,
    directory: &'a SafeDirectory,
    final_path: PathBuf,
    temporary_path: PathBuf,
    published: bool,
    deletion_requested: bool,
    failed: bool,
    written: u64,
    receipt: Option<recovery::Receipt>,
}
/// Keeps the original exclusive key file object alive through the separate
/// container publication. This grants no I/O access and does not bind recovery
/// records into an atomic pair; ordinary key access resumes when it is dropped.
pub struct PublishedKeyGuard {
    _file: File,
}


/// Windows readback checkpoints. Errors after publication retain and report the
/// final file; cancellation never removes an already published output.
pub enum VerificationProgress {
    Reading { done: u64, total: u64, published: bool },
    BeforePublish,
}
/// A failed post-publication check is NOT equivalent to "no output was saved".
/// The path is for explicit recovery UI only, excluded from Debug/Display/logging.
pub struct StorageError {
    pub published_path: Option<PathBuf>,
    /// A protected temporary or recovery receipt may remain; explicit UI only.
    pub residual_path: Option<PathBuf>,
    pub cleanup_error: Option<io::Error>,
    pub cause: io::Error,
}
impl std::fmt::Debug for StorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorageError")
            .field("published", &self.published_path.is_some())
            .field("cleanup_incomplete", &self.residual_path.is_some())
            .field("kind", &self.cause.kind())
            .finish()
    }
}
impl std::fmt::Display for StorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.published_path.is_some() {
            "output published; completion or recovery receipt cleanup incomplete"
        } else if self.residual_path.is_some() {
            "output not published; temporary cleanup incomplete"
        } else {
            "output not published"
        })
    }
}
impl std::error::Error for StorageError {}
impl From<io::Error> for StorageError {
    fn from(cause: io::Error) -> Self {
        Self {
            published_path: None,
            residual_path: None,
            cleanup_error: None,
            cause,
        }
    }
}

impl Pending<'_> {
    /// Choose a validated leaf after authenticated metadata has been read. This
    /// changes no filesystem object; publication still atomically refuses replace.
    pub fn set_name(&mut self, name: &str) -> Result<(), StorageError> {
        let result = (|| {
            if self.failed || self.published || self.deletion_requested {
                return Err(invalid("inactive output"));
            }
            validate_name(name)?;
            let path = self.directory.path.join(name);
            wide(path.as_os_str())?;
            self.final_path = path;
            Ok(())
        })();
        result.map_err(|cause| self.failure(cause))
    }
    fn request_delete(&mut self) -> io::Result<()> {
        
        
        if !self.deletion_requested {
            recovery::delete_handle(&self.file)?;
            self.deletion_requested = true;
        }
        if let Some(receipt) = &mut self.receipt {
            receipt.delete()?;
        }
        Ok(())
    }
    fn failure(&mut self, cause: io::Error) -> StorageError {
        // Once an error has reported a residual, keep that outcome stable.
        // A repeated method call or Drop must not silently remove its evidence.
        let already_failed = std::mem::replace(&mut self.failed, true);
        let cleanup_error = if self.published || already_failed {
            None
        } else {
            self.request_delete().err()
        };
        StorageError {
            published_path: self.published.then(|| self.final_path.clone()),
            residual_path: if self.published || self.deletion_requested {
                self.receipt.as_ref().filter(|r| !r.deleted).map(|r| r.path.clone())
            } else {
                (cleanup_error.is_some() || already_failed).then(|| self.temporary_path.clone())
            },
            cleanup_error,
            cause,
        }
    }
    /// Normal cancellation checks the deletion request; Drop is only a last-resort fallback.
    pub fn abort(mut self) -> Result<(), StorageError> {
        // The first error already attempted cleanup and owns any exact residual
        // paths. Keep them for explicit recovery, as TreePending does.
        if self.failed { return Ok(()); }
        self.request_delete().map_err(|cause| self.failure(cause))
    }
    pub fn append(&mut self, bytes: &[u8]) -> Result<(), StorageError> {
        let result = (|| -> io::Result<()> {
            if self.failed || self.deletion_requested {
                return Err(invalid("operation already failed"));
            }
            let n = self
                .written
                .checked_add(bytes.len() as u64)
                .ok_or_else(|| invalid("size overflow"))?;
            
            self.file.write_all(bytes)?;
            self.written = n;
            Ok(())
        })();
        result.map_err(|cause| self.failure(cause))
    }
    fn verify_key(&mut self, key: &[u8; 48]) -> io::Result<()> {
        
        self.file.seek(SeekFrom::Start(0))?;
        let mut actual = Zeroizing::new([0u8; 48]);
        self.file.read_exact(&mut actual[..])?;
        let mut tail = Zeroizing::new([0u8; 1]);
        let end = self.file.read(&mut tail[..])?;
        if end != 0 || !bool::from(actual[..].ct_eq(key)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "key readback mismatch",
            ));
        }
        Ok(())
    }
    fn verify_bytes(
        &mut self,
        length: u64,
        expected: &[u8; 32],
        progress: &mut impl FnMut(VerificationProgress) -> io::Result<()>,
    ) -> io::Result<()> {
        
        self.file.seek(SeekFrom::Start(0))?;
        let mut buf = Zeroizing::new(vec![0u8; 131072]);
        let mut hash = Sha256::new();
        let mut count = 0u64;
        loop {
            progress(VerificationProgress::Reading {
                done: count,
                total: length,
                published: self.published,
            })?;
            let n = self.file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            count = count
                .checked_add(n as u64)
                .ok_or_else(|| invalid("read size"))?;
            hash.update(&buf[..n]);
        }
        let actual = Zeroizing::new(<[u8; 32]>::from(hash.finalize()));
        if count != length || !bool::from(actual[..].ct_eq(expected)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "output readback mismatch",
            ));
        }
        Ok(())
    }
    fn publish(&mut self) -> io::Result<()> {
        self.directory.check_anchors()?;
        let before = information(&self.file)?;
        recovery::rename_no_replace(&self.file, self.directory, self.final_path.file_name().ok_or_else(|| invalid("final name"))?)?;
        // After rename, an error must not make Drop delete an already published output.
        self.published = true;
        recovery::preserve_creation(&self.file, &before)?;
        
        if identity(&information(&self.file)?) != identity(&before) {
            return Err(io::Error::other("identity changed"));
        }
        check_dacl(&self.file, &self.directory.sddl)?;
        
        self.file.sync_all()?;
        self.directory.check_anchors()?;
        Ok(())
    }
    pub fn finish_key(self, key: &[u8; 48]) -> Result<PathBuf, StorageError> {
        self.finish_key_when(key, || Ok(()))
    }
    /// Clone the original handle before consuming Pending, so there is no
    /// reopen-by-name interval after key publication. No secret bytes are kept
    /// in the guard. The same share restrictions also defer reads/backups.
    pub fn finish_key_held_when(
        mut self,
        key: &[u8; 48],
        before_publish: impl FnOnce() -> io::Result<()>,
    ) -> Result<(PathBuf, PublishedKeyGuard), StorageError> {
        let file = self.file.try_clone().map_err(|cause| self.failure(cause))?;
        let path = self.finish_key_when(key, before_publish)?;
        Ok((path, PublishedKeyGuard { _file: file }))
    }
    pub fn finish_key_when(
        mut self,
        key: &[u8; 48],
        before_publish: impl FnOnce() -> io::Result<()>,
    ) -> Result<PathBuf, StorageError> {
        let result = (|| -> io::Result<PathBuf> {
            if self.failed || self.deletion_requested {
                return Err(invalid("operation already failed"));
            }
            if self.written != 48 {
                return Err(invalid("key must contain exactly 48 bytes"));
            }
            
            self.file.sync_all()?;
            self.verify_key(key)?;
            let hash: [u8; 32] = Sha256::digest(key).into();
            self.mark_ready(48, &hash)?;
            before_publish()?;
            self.publish()?;
            self.verify_key(key)?;
            self.finish_receipt()?;
            Ok(self.final_path.clone())
        })();
        result.map_err(|cause| self.failure(cause))
    }
    pub fn finish_verified(self, length: u64, sha256: &[u8; 32]) -> Result<PathBuf, StorageError> {
        self.finish_verified_when(length, sha256, || Ok(()))
    }
    pub fn finish_verified_when(
        self,
        length: u64,
        sha256: &[u8; 32],
        before_publish: impl FnOnce() -> io::Result<()>,
    ) -> Result<PathBuf, StorageError> {
        let mut before_publish = Some(before_publish);
        self.finish_verified_with_progress(length, sha256, |step| match step {
            VerificationProgress::BeforePublish => before_publish
                .take()
                .ok_or_else(|| invalid("duplicate publication checkpoint"))?(),
            VerificationProgress::Reading { .. } => Ok(()),
        })
    }
    /// Check cancellation between 128 KiB readback blocks, before and after
    /// rename. Blocking OS reads/flushes themselves cannot be interrupted here.
    pub fn finish_verified_with_progress(
        mut self,
        length: u64,
        sha256: &[u8; 32],
        mut progress: impl FnMut(VerificationProgress) -> io::Result<()>,
    ) -> Result<PathBuf, StorageError> {
        let result = (|| -> io::Result<PathBuf> {
            if self.failed || self.deletion_requested {
                return Err(invalid("operation already failed"));
            }
            if self.written != length {
                return Err(invalid("length mismatch"));
            }
            
            self.file.sync_all()?;
            self.verify_bytes(length, sha256, &mut progress)?;
            self.mark_ready(length, sha256)?;
            progress(VerificationProgress::BeforePublish)?;
            self.publish()?;
            self.verify_bytes(length, sha256, &mut progress)?;
            self.finish_receipt()?;
            Ok(self.final_path.clone())
        })();
        result.map_err(|cause| self.failure(cause))
    }
    fn mark_ready(&mut self, length: u64, hash: &[u8; 32]) -> io::Result<()> {
        self.directory.check_anchors()?;
        recovery::check_owned_file(&self.file, self.directory)?;
        let name = self.final_path.file_name().and_then(OsStr::to_str).ok_or_else(|| invalid("final name"))?;
        self.receipt.as_mut().ok_or_else(|| invalid("missing recovery receipt"))?.ready(name, length, hash)
    }
    fn finish_receipt(&mut self) -> io::Result<()> {
        self.directory.check_anchors()?;
        recovery::check_owned_file(&self.file, self.directory)?;
        self.receipt.as_mut().ok_or_else(|| invalid("missing recovery receipt"))?.delete()
    }
}
impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if !self.published && !self.failed {
            let _ = self.request_delete();
        }
    }
}

/// Caller retains ownership of the key and must zeroize its own source buffer.
pub fn save_key(directory: &Path, name: &str, key: &[u8; 48]) -> Result<PathBuf, StorageError> {
    let dir = SafeDirectory::open(directory)?;
    let mut pending = dir.begin(name)?;
    pending.append(key)?;
    pending.finish_key(key)
}



/// Diagnostic DACL read, with the same conservative directory validation.
pub fn protected_key_matches(directory: &Path, name: &str, key: &[u8; 48]) -> io::Result<bool> {
    validate_name(name)?;
    let dir = SafeDirectory::open(directory)?;
    let mut file = relative_file(
        dir._ancestors
            .last()
            .ok_or_else(|| invalid("missing pinned directory"))?,
        OsStr::new(name),
        GENERIC_READ | READ_CONTROL,
        FILE_SHARE_READ,
        nt::FILE_OPEN,
        nt::FILE_NON_DIRECTORY_FILE,
        ptr::null(),
    )?;
    let info = information(&file)?;
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(invalid("reparse key rejected"));
    }
    check_dacl(&file, &dir.sddl)?;
    let mut actual = Zeroizing::new([0u8; 49]);
    let mut n = 0;
    while n < 49 {
        let read = file.read(&mut actual[n..])?;
        if read == 0 {
            break;
        }
        n += read;
    }
    Ok(n == 48 && bool::from(actual[..48].ct_eq(key)))
}


