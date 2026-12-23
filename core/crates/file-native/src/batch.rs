//! A bounded sequential queue over the existing authenticated file jobs.

use crate::{JobError, Pair};
#[cfg(not(windows))]
use crate::{decrypt_file, encrypt_file};
#[cfg(windows)]
use crate::{decrypt_file_checked, decrypt_folder_checked, encrypt_file_checked, encrypt_folder_checked};
use jenc_core::Password;
use jenc_crypto_native::NativeCrypto;
use std::{
    io,
    path::{Path, PathBuf},
};

pub const MAX_BATCH_FILES: usize = 1000;

pub struct BatchJob {
    pub source: PathBuf,
    pub key: Option<PathBuf>,
}

#[cfg(windows)]
pub struct BatchTask {
    pub job: BatchJob,
    pub folder: bool,
    pub name: Option<String>,
    pub expected: Option<[u8; 32]>,
    pub restoration: crate::RestorationChoice,
}
#[cfg(windows)]
type QueueTask = BatchTask;
#[cfg(not(windows))]
struct QueueTask { job: BatchJob }

#[derive(Clone, Copy)]
enum Routing {
    Explicit,
    #[cfg(windows)]
    Automatic,
    #[cfg(windows)]
    Current,
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
pub fn process_tasks(
    crypto: &mut NativeCrypto, tasks: Vec<BatchTask>, destination: &Path,
    key_directory: Option<&Path>, password: Password, mode: BatchMode,
    progress: &mut dyn FnMut(BatchEvent<'_>) -> bool,
) -> Result<BatchReport, JobError> {
    process_queue(crypto, tasks, destination, key_directory, password, mode, Routing::Explicit, progress)
}

/// As process_tasks, but authenticate each decrypt item before selecting file or tree.
#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
pub fn process_auto_tasks(
    crypto: &mut NativeCrypto, tasks: Vec<BatchTask>, destination: &Path,
    key_directory: Option<&Path>, password: Password, mode: BatchMode,
    progress: &mut dyn FnMut(BatchEvent<'_>) -> bool,
) -> Result<BatchReport, JobError> {
    process_queue(crypto, tasks, destination, key_directory, password, mode, Routing::Automatic, progress)
}

/// Active desktop queue. A legacy source is rejected for that item before its
/// key or output is opened. Typed data still uses the authenticated extractor.
#[cfg(windows)]
pub fn process_v2_tasks(
    crypto: &mut NativeCrypto, tasks: Vec<BatchTask>, destination: &Path,
    key_directory: Option<&Path>, password: Password, mode: BatchMode,
    progress: &mut dyn FnMut(BatchEvent<'_>) -> bool,
) -> Result<BatchReport, JobError> {
    process_queue(crypto, tasks, destination, key_directory, password, mode, Routing::Current, progress)
}

#[derive(Clone, Copy)]
pub enum BatchMode {
    Encrypt { memory: u32 },
    Decrypt,
}

pub enum BatchOutput {
    Encrypted(Pair),
    Decrypted(PathBuf),
}

pub enum BatchOutcome {
    Success(BatchOutput),
    Failed(JobError),
    NotStarted,
}

pub struct BatchItemResult {
    pub source: PathBuf,
    pub outcome: BatchOutcome,
}

pub struct BatchReport {
    pub items: Vec<BatchItemResult>,
    pub interrupted: bool,
}

/// Indices are zero-based; progress bytes belong only to the current file stage.
pub enum BatchEvent<'a> {
    Started {
        index: usize,
        count: usize,
        source: &'a Path,
    },
    Progress {
        index: usize,
        count: usize,
        stage: u8,
        done: u64,
        total: u64,
    },
    Finished {
        index: usize,
        count: usize,
        item: &'a BatchItemResult,
    },
}

/// Process every item in order, continuing only after local file errors.
/// Cancellation, shared storage failures and partial publication stop the queue.
/// The report retains all file-job errors and their partial paths.
///
/// Returning false from Started leaves that item unstarted. Returning false from
/// Progress cancels the file job at its existing checkpoint. Finished always
/// describes the real result; returning false there only stops remaining jobs.
#[allow(clippy::too_many_arguments)]
pub fn process_batch(
    crypto: &mut NativeCrypto,
    jobs: Vec<BatchJob>,
    destination: &Path,
    key_directory: Option<&Path>,
    password: Password,
    mode: BatchMode,
    progress: &mut dyn FnMut(BatchEvent<'_>) -> bool,
) -> Result<BatchReport, JobError> {
    let tasks = jobs.into_iter().map(|job| QueueTask {
        job,
        #[cfg(windows)]
        folder: false,
        #[cfg(windows)]
        name: None,
        #[cfg(windows)]
        expected: None,
        #[cfg(windows)]
        restoration: crate::RestorationChoice::Automatic,
    }).collect();
    process_queue(crypto, tasks, destination, key_directory, password, mode, Routing::Explicit, progress)
}

#[allow(clippy::too_many_arguments)]
fn process_queue(
    crypto: &mut NativeCrypto, tasks: Vec<QueueTask>, destination: &Path,
    key_directory: Option<&Path>, password: Password, mode: BatchMode, routing: Routing,
    progress: &mut dyn FnMut(BatchEvent<'_>) -> bool,
) -> Result<BatchReport, JobError> {
    let count = tasks.len();
    if count == 0 || count > MAX_BATCH_FILES {
        return Err(invalid("batch must contain between 1 and 1000 files"));
    }
    if matches!(mode, BatchMode::Encrypt { .. }) && key_directory.is_none() {
        return Err(invalid("encryption requires a key output directory"));
    }

    let mut password = Some(password);
    let mut report = BatchReport {
        items: Vec::with_capacity(count),
        interrupted: false,
    };
    for (index, task) in tasks.into_iter().enumerate() {
        let job = &task.job;
        if report.interrupted
            || !progress(BatchEvent::Started {
                index,
                count,
                source: &job.source,
            })
        {
            report.interrupted = true;
            report.items.push(BatchItemResult {
                source: task.job.source,
                outcome: BatchOutcome::NotStarted,
            });
            continue;
        }

        let mut cancelled = false;
        let result = if matches!(mode, BatchMode::Decrypt) && job.key.is_none() {
            Err(invalid("decryption requires a key file for this item"))
        } else {
            // Only the active file receives a copy. The last file consumes the
            // original, and early-return/cancellation drops any remaining owner.
            let operation_password = if index + 1 == count {
                Ok(password.take().expect("last job owns the queue password"))
            } else {
                password
                    .as_ref()
                    .expect("queue password remains until the last job")
                    .duplicate_for_operation()
            };
            let mut item_progress = |stage, done, total| {
                if !cancelled {
                    cancelled = !progress(BatchEvent::Progress {
                        index,
                        count,
                        stage,
                        done,
                        total,
                    });
                }
                !cancelled
            };
            // A resource failure belongs to this item. Returning from the queue
            // here would discard earlier successes and their published paths.
            operation_password.map_err(JobError::from).and_then(|password| {
                execute_task(crypto, &task, destination, key_directory, password,
                    mode, routing, &mut item_progress)
            })
        };
        report.items.push(BatchItemResult {
            source: task.job.source,
            outcome: match result {
                Ok(output) => BatchOutcome::Success(output),
                Err(error) => BatchOutcome::Failed(error),
            },
        });
        let stop_for_error = matches!(&report.items.last().expect("current result exists").outcome,
            BatchOutcome::Failed(error) if error.stops_batch());
        let continue_queue = progress(BatchEvent::Finished {
            index,
            count,
            item: report.items.last().expect("current result was just appended"),
        });
        // A late Finished cancellation cannot undo the last completed file.
        report.interrupted = cancelled || ((stop_for_error || !continue_queue) && index + 1 < count);
    }
    Ok(report)
}

#[allow(clippy::too_many_arguments)]
fn execute_task(
    crypto: &mut NativeCrypto, task: &QueueTask, destination: &Path,
    key_directory: Option<&Path>, password: Password, mode: BatchMode, routing: Routing,
    progress: &mut jenc_core::Progress<'_>,
) -> Result<BatchOutput, JobError> {
    let job = &task.job;
    #[cfg(windows)]
    if !matches!(routing, Routing::Explicit) && matches!(mode, BatchMode::Decrypt) {
        let key = job.key.as_deref().expect("key file was checked for this item");
        if matches!(routing, Routing::Current) {
            let _pin = crate::pin_v2_container(&job.source, task.expected)?;
            return crate::decrypt_auto_checked(crypto, &job.source, key,
                destination, password, task.expected, progress).map(BatchOutput::Decrypted);
        }
        return crate::decrypt_with_choice_checked(crypto, &job.source, key,
            destination, password, task.expected, task.restoration, progress).map(BatchOutput::Decrypted);
    }
    #[cfg(not(windows))]
    let _ = routing;
    #[cfg(windows)]
    match (mode, task.folder) {
        (BatchMode::Encrypt { memory }, false) => encrypt_file_checked(crypto, &job.source,
            destination, key_directory.expect("key directory was checked before file access"),
            password, memory, task.expected, progress).map(BatchOutput::Encrypted),
        (BatchMode::Encrypt { memory }, true) => encrypt_folder_checked(crypto, &job.source,
            destination, key_directory.expect("key directory was checked before file access"),
            password, memory, task.expected, progress).map(BatchOutput::Encrypted),
        (BatchMode::Decrypt, false) => decrypt_file_checked(crypto, &job.source,
            job.key.as_deref().expect("key file was checked for this item"), destination,
            task.name.as_deref(), password, task.expected, progress).map(BatchOutput::Decrypted),
        (BatchMode::Decrypt, true) => decrypt_folder_checked(crypto, &job.source,
            job.key.as_deref().expect("key file was checked for this item"), destination,
            task.name.as_deref(), password, task.expected, progress).map(BatchOutput::Decrypted),
    }
    #[cfg(not(windows))]
    match mode {
        BatchMode::Encrypt { memory } => encrypt_file(crypto, &job.source, destination,
            key_directory.expect("key directory was checked before file access"), password,
            memory, progress).map(BatchOutput::Encrypted),
        BatchMode::Decrypt => decrypt_file(crypto, &job.source,
            job.key.as_deref().expect("key file was checked for this item"), destination,
            None, password, progress).map(BatchOutput::Decrypted),
    }
}

fn invalid(message: &'static str) -> JobError {
    JobError::source(io::Error::new(io::ErrorKind::InvalidInput, message))
}
