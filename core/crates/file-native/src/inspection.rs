//! Read-only source inspection. Returned metadata never retains source handles.
use crate::{folder, leaf, parent, JobError};
use jenc_safe_storage::{input_fingerprint, input_identity, TreeSource};
use std::{io, path::Path};

#[derive(Clone)]
pub struct SourceInspection {
    pub fingerprint: [u8; 32],
    pub identities: Vec<[u8; 32]>,
    pub bytes: u64,
    pub files: usize,
    /// Subdirectories only; the selected root is excluded.
    pub directories: usize,
}

fn checkpoint(progress: &mut dyn FnMut() -> bool) -> io::Result<()> {
    if progress() { Ok(()) } else { Err(io::ErrorKind::Interrupted.into()) }
}

/// Uses the same bounded, pinned Windows source access as the actual file jobs.
/// Fingerprints describe metadata, not a content hash or a persistent file lock.
pub fn inspect_source(
    path: &Path, folder: bool, progress: &mut dyn FnMut() -> bool,
) -> Result<SourceInspection, JobError> {
    checkpoint(progress).map_err(JobError::source)?;
    if folder {
        let mut tree = TreeSource::open(path, progress).map_err(JobError::source)?;
        folder::validate_source_payload(&mut tree).map_err(JobError::source)?;
        let mut files = 0; let mut directories = 0; let mut bytes = 0u64;
        for entry in &tree.entries {
            checkpoint(progress).map_err(JobError::source)?;
            if entry.directory { directories += 1; } else {
                files += 1;
                bytes = bytes.checked_add(entry.size).ok_or_else(|| JobError::source(
                    io::Error::new(io::ErrorKind::InvalidData, "source size overflow")))?;
            }
        }
        let fingerprint = tree.fingerprint().map_err(JobError::source)?;
        let identities = tree.identities().map_err(JobError::source)?;
        tree.verify_unchanged(progress).map_err(JobError::source)?;
        Ok(SourceInspection { fingerprint, identities, bytes, files, directories })
    } else {
        let directory = parent(path).map_err(JobError::source)?;
        let input = directory.open_input(leaf(path).map_err(JobError::source)?)
            .map_err(JobError::source)?;
        let fingerprint = input_fingerprint(&input).map_err(JobError::source)?;
        let identities = vec![input_identity(&input).map_err(JobError::source)?];
        let bytes = input.metadata().map_err(JobError::source)?.len();
        checkpoint(progress).map_err(JobError::source)?;
        Ok(SourceInspection { fingerprint, identities, bytes, files: 1, directories: 0 })
    }
}
