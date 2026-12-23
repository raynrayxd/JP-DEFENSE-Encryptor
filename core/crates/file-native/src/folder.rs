//! Explicit folder payload inside authenticated legacy/v2 containers.
mod payload;
mod source;
mod automatic;
pub(crate) use automatic::verify_automatic_payload;
use super::*;
use jenc_safe_storage::{TreeEntry, TreePending, TreeSource, VerificationProgress};
use payload::{Parser, OUTER_NAME};
use source::SourceReader;
use std::io::{Seek, SeekFrom};
use zeroize::Zeroize;

pub(crate) fn validate_source_payload(source: &mut TreeSource) -> io::Result<()> {
    SourceReader::new(source).map(|_| ())
}

/// Validates the existing bounded folder parser without any output callback.
/// The caller retains the same read-only locked container handle throughout.
pub(crate) fn verify_payload(
    crypto: &mut NativeCrypto, input: &mut impl Read, key: &KeyFile,
    password: Password, progress: &mut Progress<'_>,
) -> Result<super::Verification, JobError> {
    let mut parser = Parser::new();
    let verified = match jenc_core::decrypt_for_kind(
        crypto, input, &mut parser, key, password, jenc_core::MAX_SIZE, jenc_core::ObjectKind::Folder, progress,
    ) {
        Ok(verified) => verified,
        Err(error) => return Err(parser.error.take().map(JobError::source)
            .unwrap_or_else(|| error.into())),
    };
    if verified.name() != OUTER_NAME {
        return Err(jenc_core::Error::Format.into());
    }
    let mut manifest = parser.finish().map_err(JobError::source)?;
    Ok(super::Verification {
        name: std::mem::take(&mut manifest.root_name),
        plaintext_size: verified.size(),
        folder_entries: Some(manifest.entries.len()),
        ambiguous: false,
        kind: verified.kind(),
    })
}

/// Streams a pinned tree into a typed Folder container without a plaintext archive.
#[allow(clippy::too_many_arguments)]
pub fn encrypt_folder(
    crypto: &mut NativeCrypto, source: &Path, output: &Path, keys: &Path,
    password: Password, memory: u32, progress: &mut Progress<'_>,
) -> Result<Pair, JobError> {
    encrypt_folder_checked(crypto, source, output, keys, password, memory, None, progress)
}

/// Checks the queued metadata snapshot on the same tree that will be encrypted.
#[allow(clippy::too_many_arguments)]
pub fn encrypt_folder_checked(
    crypto: &mut NativeCrypto, source: &Path, output: &Path, keys: &Path,
    password: Password, memory: u32, expected: Option<[u8; 32]>, progress: &mut Progress<'_>,
) -> Result<Pair, JobError> {
    qualified_storage()?;
    let mut tree = TreeSource::open(source, &mut || progress(9, 0, 0)).map_err(JobError::source)?;
    if let Some(expected) = expected {
        if tree.fingerprint().map_err(JobError::source)? != expected {
            return Err(jenc_core::Error::SourceChanged.into());
        }
    }
    tree.ensure_output_outside(output)?;
    tree.ensure_output_outside(keys)?;
    let out_dir = SafeDirectory::open(output)?;
    let key_dir = SafeDirectory::open(keys)?;
    let mut reader = SourceReader::new(&mut tree).map_err(JobError::source)?;
    capacity::encrypt(&out_dir, &key_dir, reader.size())?;
    let mut id = [0; 16];
    crypto.random(&mut id)?;
    let name: String = id.iter().map(|byte| format!("{byte:02x}")).collect();
    let mut pending = out_dir.begin(&format!("jenc-{name}.jenc"))?;
    let mut sink = Sink { pending: &mut pending, error: None };
    let size = reader.size();
    let result = jenc_core::encrypt_with_kind(
        crypto, &mut reader, &mut sink, OUTER_NAME, size, password, memory, jenc_core::ObjectKind::Folder, progress,
    );
    let write_error = sink.error.take();
    drop(sink);
    let read_error = reader.error.take();
    drop(reader);
    let encrypted = match result {
        Ok(receipt) => receipt,
        Err(error) => return Err(aborted(pending,
            write_error.map(JobError::from).or_else(|| read_error.map(JobError::source))
                .unwrap_or_else(|| error.into()))),
    };
    // This must precede BOTH publications: a changed inventory must not leave a
    // key for an intentionally rejected snapshot.
    if let Err(error) = tree.verify_unchanged(&mut || progress(9, 0, 0)) {
        drop(encrypted);
        return Err(aborted(pending, JobError::source(error)));
    }
    let key_result = (|| -> Result<(PathBuf, jenc_safe_storage::PublishedKeyGuard), JobError> {
        capacity::single(&key_dir, 48)?;
        let mut key = key_dir.begin(&format!("jenc-{name}.jkey"))?;
        if let Err(error) = key.append(encrypted.key().as_bytes()) {
            return Err(aborted(key, error.into()));
        }
        Ok(key.finish_key_held_when(encrypted.key().as_bytes(), || checkpoint(progress))?)
    })();
    let size = encrypted.size();
    let hash = *encrypted.sha256();
    // No secret key is needed during container cleanup or readback.
    drop(encrypted);
    let (key, key_guard) = match key_result {
        Ok(value) => value,
        Err(error) => return Err(aborted(pending, error)),
    };
    let result = finish_output(pending, size, &hash, progress);
    drop(key_guard);
    match result {
        Ok(container) => Ok(Pair { key, container }),
        Err(error) => {
            let mut error: JobError = error.into();
            error.published_key = Some(key);
            Err(error)
        }
    }
}

fn abort_tree(pending: TreePending<'_>, mut error: JobError) -> JobError {
    if let Err(cleanup) = pending.abort() { add_cleanup(&mut error, cleanup); }
    error
}

/// Fully authenticates and validates the folder before creating any output,
/// then streams a second pass from the SAME write/delete-denying input handle.
#[allow(clippy::too_many_arguments)]
pub fn decrypt_folder(
    crypto: &mut NativeCrypto, source: &Path, key_path: &Path, output: &Path,
    name_override: Option<&str>, password: Password, progress: &mut Progress<'_>,
) -> Result<PathBuf, JobError> {
    decrypt_folder_checked(crypto, source, key_path, output, name_override, password, None, progress)
}

/// Checks the queued metadata snapshot before accessing keys or creating output.
#[allow(clippy::too_many_arguments)]
pub fn decrypt_folder_checked(
    crypto: &mut NativeCrypto, source: &Path, key_path: &Path, output: &Path,
    name_override: Option<&str>, password: Password, expected: Option<[u8; 32]>,
    progress: &mut Progress<'_>,
) -> Result<PathBuf, JobError> {
    qualified_storage()?;
    if let Some(name) = name_override { jenc_safe_storage::validate_name(name)?; }
    let input_dir = parent(source).map_err(JobError::source)?;
    let mut input = input_dir.open_input(leaf(source).map_err(JobError::source)?).map_err(JobError::source)?;
    if let Some(expected) = expected {
        if jenc_safe_storage::input_fingerprint(&input).map_err(JobError::source)? != expected {
            return Err(jenc_core::Error::SourceChanged.into());
        }
    }
    let key_dir = parent(key_path).map_err(JobError::source)?;
    let mut key_input = key_dir.open_key(leaf(key_path).map_err(JobError::source)?).map_err(JobError::source)?;
    if key_input.metadata().map_err(JobError::source)?.len() != 48 { return Err(jenc_core::Error::Format.into()); }
    let mut bytes = Zeroizing::new(vec![0; 48]);
    key_input.read_exact(&mut bytes).map_err(JobError::source)?;
    let mut end = Zeroizing::new([0; 1]);
    if key_input.read(&mut end[..]).map_err(JobError::source)? != 0 { return Err(jenc_core::Error::Format.into()); }
    let key = KeyFile::from_bytes(std::mem::take(&mut *bytes))?;
    let out_dir = SafeDirectory::open(output)?;
    let mut parser = Parser::new();
    let result = jenc_core::decrypt_for_kind(
        crypto, &mut input, &mut parser, &key, password.duplicate_for_operation()?,
        jenc_core::MAX_SIZE, jenc_core::ObjectKind::Folder, &mut |_, done, total| progress(8, done, total),
    );
    let first = match result {
        Ok(verified) => verified,
        Err(error) => return Err(parser.error.take().map(JobError::source)
            .unwrap_or_else(|| error.into())),
    };
    let manifest = parser.finish().map_err(JobError::source)?;
    if first.name() != OUTER_NAME { return Err(jenc_core::Error::Format.into()); }
    out_dir.check_output_access(true)?;
    // Only authenticated bounded manifest sizes enter the tree allocation estimate.
    capacity::tree(&out_dir, manifest.entries.iter().map(|e| (e.directory, e.size)))?;
    input.seek(SeekFrom::Start(0)).map_err(JobError::source)?;
    let mut entries: Vec<_> = manifest.entries.iter().map(|entry| TreeEntry {
        path: entry.path.clone(), directory: entry.directory,
        size: entry.size, sha256: entry.sha256,
    }).collect();
    let pending = out_dir.begin_tree_with_progress(
        name_override.unwrap_or(&manifest.root_name), &entries,
        &mut || progress(9, 0, 0),
    );
    // TreePending owns its copy; don't retain another metadata copy during KDF.
    for entry in &mut entries { entry.path.zeroize(); entry.sha256.zeroize(); }
    drop(entries);
    let mut pending = pending?;
    let mut write_error = None;
    let mut append = |index, bytes: &[u8]| {
        pending.append(index, bytes).map_err(|error| {
            write_error = Some(error);
            io::Error::other("tree append failed")
        })
    };
    let mut parser = Parser::with_output(&manifest, &mut append);
    let result = jenc_core::decrypt_for_kind(
        crypto, &mut input, &mut parser, &key, password,
        jenc_core::MAX_SIZE, jenc_core::ObjectKind::Folder, progress,
    );
    let parse_error = parser.error.take();
    let complete = if result.is_ok() {
        parser.finish().map(|_| ())
    } else { drop(parser); Ok(()) };
    drop(append);
    drop(key);
    if let Some(error) = write_error { return Err(abort_tree(pending, error.into())); }
    if let Some(error) = parse_error { return Err(abort_tree(pending, error.into())); }
    let second = match result {
        Ok(verified) => verified,
        Err(error) => return Err(abort_tree(pending, error.into())),
    };
    if let Err(error) = complete { return Err(abort_tree(pending, error.into())); }
    if second.name() != first.name() || second.size() != first.size()
        || second.sha256() != first.sha256() || second.kind() != first.kind()
        || second.format_version() != first.format_version() {
        return Err(abort_tree(pending, jenc_core::Error::SourceChanged.into()));
    }
    Ok(pending.finish_with_progress(|step| match step {
        VerificationProgress::BeforePublish => checkpoint(progress),
        VerificationProgress::Reading { done, total, published } => {
            if progress(if published { 6 } else { 5 }, done, total) {
                Ok(())
            } else { Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled during tree readback")) }
        }
    }).map_err(JobError::output)?)
}
