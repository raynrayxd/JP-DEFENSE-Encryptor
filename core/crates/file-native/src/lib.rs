//! Streaming file jobs. Only authenticated, fully read-back outputs are published.
#[cfg(windows)]
mod capacity;
#[cfg(windows)]
pub mod verify;
#[cfg(windows)]
pub use verify::{verify_container, Verification, VerificationMode};
#[cfg(windows)]
mod automatic;
#[cfg(windows)]
pub use automatic::{decrypt_auto_checked, decrypt_with_choice_checked, RestorationChoice};
#[cfg(windows)]
pub mod folder;
#[cfg(windows)]
pub use folder::{decrypt_folder, decrypt_folder_checked, encrypt_folder, encrypt_folder_checked};
#[cfg(windows)]
mod inspection;
#[cfg(windows)]
pub use inspection::{inspect_source, SourceInspection};
pub mod batch;
pub use batch::{
    process_batch, BatchEvent, BatchItemResult, BatchJob, BatchMode, BatchOutcome, BatchOutput,
    BatchReport, MAX_BATCH_FILES,
};
#[cfg(windows)]
pub use batch::{process_tasks, process_auto_tasks, process_v2_tasks, BatchTask};
use jenc_core::{Crypto, KeyFile, Password, Progress};
use jenc_crypto_native::NativeCrypto;
use jenc_safe_storage::{Pending, SafeDirectory, StorageError};
use std::{
    io::{self, Read, Write},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;
#[cfg(windows)]
pub use jenc_safe_storage::{
    recover_directory, RecoveryAction, RecoveryEntry, RecoveryProgress, RecoveryReport, RecoveryStatus,
};
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum JobErrorContext {
    #[default]
    Unknown,
    Source,
    Collision,
    Cleanup,
    /// Authenticated legacy bytes do not identify the original object type.
    Ambiguous,
    /// The source header identifies a container from an earlier product format.
    LegacyContainer,
}
pub struct JobError {
    pub crypto: Option<jenc_core::Error>,
    pub storage: Option<StorageError>,
    pub published_key: Option<PathBuf>,
    pub cleanup: Option<StorageError>,
    pub context: JobErrorContext,
}
impl JobError {
    /// Required and available bytes measured by the rejecting capacity check.
    pub fn capacity_shortfall(&self) -> Option<(u64, u64)> {
        #[cfg(windows)]
        {
            let value = self.storage.as_ref()?.cause.get_ref()?
                .downcast_ref::<capacity::CapacityShortfall>()?;
            Some((value.required_bytes, value.available_bytes))
        }
        #[cfg(not(windows))]
        None
    }

    /// Only input/key boundaries may label a filesystem failure as local.
    pub fn source(cause: io::Error) -> Self {
        Self { context: JobErrorContext::Source, ..cause.into() }
    }
    /// A failed final no-replace rename affects this item when no output remains.
    pub fn output(cause: StorageError) -> Self {
        let collision = cause.cause.kind() == io::ErrorKind::AlreadyExists;
        Self { context: if collision { JobErrorContext::Collision } else { JobErrorContext::Unknown }, ..cause.into() }
    }
    pub fn needs_review(&self) -> bool {
        self.context == JobErrorContext::Cleanup || self.published_key.is_some() || self.cleanup.is_some()
            || [&self.storage, &self.cleanup].into_iter().flatten().any(|error| {
                error.published_path.is_some() || error.residual_path.is_some() || error.cleanup_error.is_some()
            })
    }
    pub fn is_cancelled(&self) -> bool {
        self.crypto == Some(jenc_core::Error::Cancelled)
            || [&self.storage, &self.cleanup].into_iter().flatten()
                .any(|error| error.cause.kind() == io::ErrorKind::Interrupted)
    }
    pub fn retry_safe(&self) -> bool {
        !self.needs_review()
            && !matches!(self.context, JobErrorContext::Ambiguous | JobErrorContext::LegacyContainer)
    }
    pub fn stops_batch(&self) -> bool {
        if self.needs_review() || self.is_cancelled()
            || [&self.storage, &self.cleanup].into_iter().flatten()
                .any(|error| error.cause.kind() == io::ErrorKind::StorageFull) { return true; }
        if matches!(self.context, JobErrorContext::Ambiguous | JobErrorContext::LegacyContainer) { return false; }
        if let Some(storage) = &self.storage {
            let local = match self.context {
                JobErrorContext::Source => matches!(storage.cause.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
                    | io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData
                    | io::ErrorKind::UnexpectedEof)
                    // Rust may classify Windows sharing/lock violations as
                    // Uncategorized. Their exact OS codes still identify a local input lock.
                    || (cfg!(windows) && matches!(storage.cause.raw_os_error(), Some(32 | 33))),
                JobErrorContext::Collision => storage.cause.kind() == io::ErrorKind::AlreadyExists,
                JobErrorContext::Unknown | JobErrorContext::Cleanup | JobErrorContext::Ambiguous
                | JobErrorContext::LegacyContainer => false,
            };
            if !local { return true; }
        }
        match self.crypto {
            Some(jenc_core::Error::Authentication | jenc_core::Error::Format
                | jenc_core::Error::Structure | jenc_core::Error::Name
                | jenc_core::Error::SourceChanged) => false,
            // Core Io alone has discarded the OS cause, including allocation or
            // device failures. Only a retained known-local cause permits continuation.
            Some(jenc_core::Error::Io) => self.storage.is_none(),
            Some(_) => true,
            None => self.storage.is_none(),
        }
    }
}
impl std::fmt::Debug for JobError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobError")
            .field("crypto", &self.crypto)
            .field("storage", &self.storage)
            .field("cleanup", &self.cleanup)
            .field("context", &self.context)
            .field("key_published", &self.published_key.is_some())
            .finish()
    }
}
impl From<StorageError> for JobError {
    fn from(e: StorageError) -> Self {
        Self {
            crypto: None,
            storage: Some(e),
            published_key: None,
            cleanup: None,
            context: JobErrorContext::Unknown,
        }
    }
}
impl From<io::Error> for JobError {
    fn from(e: io::Error) -> Self {
        StorageError::from(e).into()
    }
}
impl From<jenc_core::Error> for JobError {
    fn from(e: jenc_core::Error) -> Self {
        Self {
            crypto: Some(e),
            storage: None,
            published_key: None,
            cleanup: None,
            context: JobErrorContext::Unknown,
        }
    }
}
pub struct Pair {
    pub key: PathBuf,
    pub container: PathBuf,
}

/// Holds the same source and ancestor names against replacement until the
/// caller's authenticated read completes.
#[cfg(windows)]
pub struct V2ContainerPin {
    _source: std::fs::File,
    _directory: SafeDirectory,
}

#[cfg(windows)]
pub fn pin_v2_container(source: &Path, expected: Option<[u8; 32]>) -> Result<V2ContainerPin, JobError> {
    let directory = parent(source).map_err(JobError::source)?;
    let mut input = directory
        .open_input(leaf(source).map_err(JobError::source)?)
        .map_err(JobError::source)?;
    check_input_fingerprint(&input, expected)?;
    let mut bytes = [0; 128];
    input.read_exact(&mut bytes).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            jenc_core::Error::Format.into()
        } else {
            JobError::source(error)
        }
    })?;
    let header = jenc_core::parse_header(&bytes)?;
    if header.version() != 2 {
        return Err(JobError {
            context: JobErrorContext::LegacyContainer,
            ..jenc_core::Error::Format.into()
        });
    }
    Ok(V2ContainerPin { _source: input, _directory: directory })
}
// Unix flock is advisory, and the adapters have not been qualified on real OSes.
// Do not expose a success guarantee that is unavailable on those platforms.
fn qualified_storage() -> io::Result<()> {
    if cfg!(windows) { Ok(()) } else {
        Err(io::Error::new(io::ErrorKind::Unsupported,
            "Linux/macOS file jobs are disabled pending source snapshot and real filesystem qualification"))
    }
}
/// Explicit migration from a browser download: preserve the imported file and
/// create a new protected copy. Never claim to repair its existing copies/ACL.
pub fn import_key(
    crypto: &mut NativeCrypto,
    source: &Path,
    destination: &Path,
) -> Result<PathBuf, JobError> {
    import_key_with_progress(crypto, source, destination, &mut |_, _, _| true)
}
/// Cancellation checkpoint before publication; an already committed key is
/// never reported as cancelled or removed retroactively.
pub fn import_key_with_progress(
    crypto: &mut NativeCrypto,
    source: &Path,
    destination: &Path,
    progress: &mut Progress<'_>,
) -> Result<PathBuf, JobError> {
    qualified_storage()?;
    let source_dir = parent(source)?;
    let mut input = source_dir.open_input(leaf(source)?)?;
    if input.metadata()?.len() != 48 {
        return Err(jenc_core::Error::Format.into());
    }
    let mut bytes = Zeroizing::new(vec![0; 48]);
    input.read_exact(&mut bytes)?;
    let mut tail = Zeroizing::new([0; 1]);
    if input.read(&mut tail[..])? != 0 {
        return Err(jenc_core::Error::Format.into());
    }
    let key = KeyFile::from_bytes(std::mem::take(&mut *bytes))?;
    let directory = SafeDirectory::open(destination)?;
    #[cfg(windows)]
    capacity::single(&directory, 48)?;
    let mut id = [0; 16];
    crypto.random(&mut id)?;
    let id: String = id.iter().map(|b| format!("{b:02x}")).collect();
    let mut pending = directory.begin(&format!("imported-{id}.jkey"))?;
    if let Err(e) = pending.append(key.as_bytes()) {
        return Err(aborted(pending, e.into()));
    }
    Ok(pending.finish_key_when(key.as_bytes(), || checkpoint(progress))?)
}
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "absolute supported Unicode file path required",
    )
}
fn parent(path: &Path) -> io::Result<SafeDirectory> {
    if !path.is_absolute() {
        return Err(invalid());
    }
    SafeDirectory::open(path.parent().ok_or_else(invalid)?)
}
fn leaf(path: &Path) -> io::Result<&str> {
    path.file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(invalid)
}
struct Sink<'p, 'd> {
    pending: &'p mut Pending<'d>,
    error: Option<StorageError>,
}
impl Write for Sink<'_, '_> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        match self.pending.append(b) {
            Ok(()) => Ok(b.len()),
            Err(e) => {
                self.error = Some(e);
                Err(io::Error::other("storage write failed"))
            }
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
fn aborted(pending: Pending<'_>, mut error: JobError) -> JobError {
    if let Err(e) = pending.abort() {
        add_cleanup(&mut error, e);
    }
    error
}
fn add_cleanup(error: &mut JobError, cleanup: StorageError) {
    if error.storage.is_none() {
        error.storage = Some(cleanup);
        error.context = JobErrorContext::Cleanup;
    } else {
        error.cleanup = Some(cleanup);
    }
}

fn checkpoint(p: &mut Progress<'_>) -> io::Result<()> {
    if p(4, 0, 0) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "cancelled before publication",
        ))
    }
}
/// Stage 5: readback before publication. Stage 6: readback after publication.
/// A late cancellation returns StorageError::published_path; never hide it.
fn finish_output(
    pending: Pending<'_>,
    size: u64,
    sha256: &[u8; 32],
    progress: &mut Progress<'_>,
) -> Result<PathBuf, StorageError> {
    #[cfg(windows)]
    {
        use jenc_safe_storage::VerificationProgress;
        pending.finish_verified_with_progress(size, sha256, |step| match step {
            VerificationProgress::BeforePublish => checkpoint(progress),
            VerificationProgress::Reading { done, total, published } => {
                if progress(if published { 6 } else { 5 }, done, total) {
                    Ok(())
                } else {
                    Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled during readback"))
                }
            }
        })
    }
    #[cfg(not(windows))]
    pending.finish_verified_when(size, sha256, || checkpoint(progress))
}
#[allow(clippy::too_many_arguments)]
#[cfg(windows)]
pub fn encrypt_file_checked(
    crypto: &mut NativeCrypto, source: &Path, output: &Path, keys: &Path,
    password: Password, memory: u32, expected: Option<[u8; 32]>, progress: &mut Progress<'_>,
) -> Result<Pair, JobError> {
    encrypt_file_inner(crypto, source, output, keys, password, memory, expected, progress)
}
#[allow(clippy::too_many_arguments)]
pub fn encrypt_file(
    crypto: &mut NativeCrypto,
    source: &Path,
    output: &Path,
    keys: &Path,
    password: Password,
    memory: u32,
    progress: &mut Progress<'_>,
) -> Result<Pair, JobError> {
    encrypt_file_inner(crypto, source, output, keys, password, memory, None, progress)
}
#[allow(clippy::too_many_arguments)]
fn encrypt_file_inner(
    crypto: &mut NativeCrypto, source: &Path, output: &Path, keys: &Path,
    password: Password, memory: u32, expected: Option<[u8; 32]>, progress: &mut Progress<'_>,
) -> Result<Pair, JobError> {
    qualified_storage()?;
    let input_dir = parent(source).map_err(JobError::source)?;
    let mut input = input_dir.open_input(leaf(source).map_err(JobError::source)?)
        .map_err(JobError::source)?;
    let size = input.metadata().map_err(JobError::source)?.len();
    check_input_fingerprint(&input, expected)?;
    let out_dir = SafeDirectory::open(output)?;
    let key_dir = SafeDirectory::open(keys)?;
    #[cfg(windows)]
    capacity::encrypt(&out_dir, &key_dir, size)?;
    let mut id = [0; 16];
    crypto.random(&mut id)?;
    let name: String = id.iter().map(|n| format!("{n:02x}")).collect();
    let mut pending = out_dir.begin(&format!("jenc-{name}.jenc"))?;
    let mut sink = Sink {
        pending: &mut pending,
        error: None,
    };
    let result = jenc_core::encrypt(
        crypto,
        &mut input,
        &mut sink,
        leaf(source)?,
        size,
        password,
        memory,
        progress,
    );
    let write_error = sink.error.take();
    drop(sink);
    let encrypted = match result {
        Ok(v) => v,
        Err(e) => {
            return Err(aborted(
                pending,
                write_error.map(JobError::from).unwrap_or_else(|| {
                    let mut error: JobError = e.into();
                    if e == jenc_core::Error::Io { error.context = JobErrorContext::Source; }
                    error
                }),
            ))
        }
    };
    #[cfg(windows)]
    let mut key_guard = None;
    let key_result = (|| -> Result<PathBuf, JobError> {
        #[cfg(windows)]
        capacity::single(&key_dir, 48)?;
        let mut key = key_dir.begin(&format!("jenc-{name}.jkey"))?;
        if let Err(e) = key.append(encrypted.key().as_bytes()) {
            return Err(aborted(key, e.into()));
        }
        #[cfg(windows)]
        {
            let (path, guard) = key.finish_key_held_when(encrypted.key().as_bytes(), || checkpoint(progress))?;
            key_guard = Some(guard);
            Ok(path)
        }
        #[cfg(not(windows))]
        Ok(key.finish_key_when(encrypted.key().as_bytes(), || checkpoint(progress))?)
    })();
    let size = encrypted.size();
    let hash = *encrypted.sha256();
    // Key publication/readback has returned, including on failure. Container
    // cleanup or readback must not retain its now-unneeded secret key.
    drop(encrypted);
    let key = match key_result {
        Ok(p) => p,
        Err(e) => return Err(aborted(pending, e)),
    };
    let result = finish_output(pending, size, &hash, progress);
    #[cfg(windows)]
    drop(key_guard);
    match result {
        Ok(container) => Ok(Pair { key, container }),
        Err(e) => {
            let mut error = JobError::output(e);
            error.published_key = Some(key);
            Err(error)
        }
    }
}
#[allow(clippy::too_many_arguments)]
#[cfg(windows)]
pub fn decrypt_file_checked(
    crypto: &mut NativeCrypto, source: &Path, key_path: &Path, output: &Path,
    name_override: Option<&str>, password: Password, expected: Option<[u8; 32]>, progress: &mut Progress<'_>,
) -> Result<PathBuf, JobError> {
    decrypt_file_inner(crypto, source, key_path, output, name_override, password, expected, progress)
}
#[allow(clippy::too_many_arguments)]
pub fn decrypt_file(
    crypto: &mut NativeCrypto,
    source: &Path,
    key_path: &Path,
    output: &Path,
    name_override: Option<&str>,
    password: Password,
    progress: &mut Progress<'_>,
) -> Result<PathBuf, JobError> {
    decrypt_file_inner(crypto, source, key_path, output, name_override, password, None, progress)
}
#[allow(clippy::too_many_arguments)]
fn decrypt_file_inner(
    crypto: &mut NativeCrypto, source: &Path, key_path: &Path, output: &Path,
    name_override: Option<&str>, password: Password, expected: Option<[u8; 32]>, progress: &mut Progress<'_>,
) -> Result<PathBuf, JobError> {
    qualified_storage()?;
    let input_dir = parent(source).map_err(JobError::source)?;
    let mut input = input_dir.open_input(leaf(source).map_err(JobError::source)?)
        .map_err(JobError::source)?;
    check_input_fingerprint(&input, expected)?;
    let key_dir = parent(key_path).map_err(JobError::source)?;
    let mut key_input = key_dir.open_key(leaf(key_path).map_err(JobError::source)?)
        .map_err(JobError::source)?;
    if key_input.metadata().map_err(JobError::source)?.len() != 48 {
        return Err(jenc_core::Error::Format.into());
    }
    let mut bytes = Zeroizing::new(vec![0; 48]);
    key_input.read_exact(&mut bytes).map_err(JobError::source)?;
    let mut end = Zeroizing::new([0; 1]);
    if key_input.read(&mut end[..]).map_err(JobError::source)? != 0 {
        return Err(jenc_core::Error::Format.into());
    }
    let key = KeyFile::from_bytes(std::mem::take(&mut *bytes))?;
    let out_dir = SafeDirectory::open(output)?;
    // Locked actual container length bounds valid v1 plaintext; claimed metadata does not.
    #[cfg(windows)]
    capacity::single(&out_dir, input.metadata().map_err(JobError::source)?.len())?;
    let mut pending = out_dir.begin("jenc-unverified-output.bin")?;
    let mut sink = Sink {
        pending: &mut pending,
        error: None,
    };
    let result = jenc_core::decrypt_for_kind(
        crypto,
        &mut input,
        &mut sink,
        &key,
        password,
        jenc_core::MAX_SIZE,
        jenc_core::ObjectKind::File,
        progress,
    );
    let write_error = sink.error.take();
    drop(sink);
    drop(key);
    let verified = match result {
        Ok(v) => v,
        Err(e) => {
            return Err(aborted(
                pending,
                write_error.map(JobError::from).unwrap_or_else(|| {
                    let mut error: JobError = e.into();
                    if e == jenc_core::Error::Io { error.context = JobErrorContext::Source; }
                    error
                }),
            ))
        }
    };
    if let Err(e) = pending.set_name(name_override.unwrap_or(verified.name())) {
        return Err(aborted(pending, e.into()));
    }
    finish_output(pending, verified.size(), verified.sha256(), progress).map_err(JobError::output)
}
fn check_input_fingerprint(input: &std::fs::File, expected: Option<[u8; 32]>) -> Result<(), JobError> {
    #[cfg(windows)]
    if let Some(expected) = expected {
        if jenc_safe_storage::input_fingerprint(input).map_err(JobError::source)? != expected {
            return Err(jenc_core::Error::SourceChanged.into());
        }
    }
    #[cfg(not(windows))]
    let _ = (input, expected);
    Ok(())
}
