//! Automatic interpretation is a read-only authenticated pass over pinned inputs.
//! Explicit interpretations remain available for legacy inputs; typed inputs
//! always enforce their authenticated original kind.
use super::*;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RestorationChoice {
    #[default]
    Automatic,
    File,
    Folder,
}

/// A caller's explicit interpretation is not inferred from plaintext shape.
/// Both existing extractors still authenticate, enforce the source snapshot,
/// retain their input locks and publish only through their original safe paths.
#[allow(clippy::too_many_arguments)]
pub fn decrypt_with_choice_checked(
    crypto: &mut NativeCrypto, source: &Path, key_path: &Path, output: &Path,
    password: Password, expected: Option<[u8; 32]>, choice: RestorationChoice,
    progress: &mut Progress<'_>,
) -> Result<PathBuf, JobError> {
    match choice {
        RestorationChoice::Automatic => decrypt_auto_checked(crypto,source,key_path,output,password,expected,progress),
        RestorationChoice::File => decrypt_file_checked(crypto,source,key_path,output,None,password,expected,progress),
        RestorationChoice::Folder => decrypt_folder_checked(crypto,source,key_path,output,None,password,expected,progress),
    }
}

pub fn decrypt_auto_checked(
    crypto: &mut NativeCrypto, source: &Path, key_path: &Path, output: &Path,
    password: Password, expected: Option<[u8; 32]>, progress: &mut Progress<'_>,
) -> Result<PathBuf, JobError> {
    qualified_storage()?;
    if !progress(10, 0, 0) { return Err(jenc_core::Error::Cancelled.into()); }
    // Retain both directory and read handles until the existing extractor has
    // finished. Their Windows sharing policy denies write/delete/replacement;
    // subsequent checked opens refer to the same pinned objects, not a new path.
    let input_dir = parent(source).map_err(JobError::source)?;
    let input = input_dir.open_input(leaf(source).map_err(JobError::source)?)
        .map_err(JobError::source)?;
    check_input_fingerprint(&input, expected)?;
    let fingerprint = jenc_safe_storage::input_fingerprint(&input).map_err(JobError::source)?;
    let key_dir = parent(key_path).map_err(JobError::source)?;
    let key_input = key_dir.open_key(leaf(key_path).map_err(JobError::source)?)
        .map_err(JobError::source)?;
    let verified = verify_container(crypto, source, key_path,
        password.duplicate_for_operation()?, VerificationMode::Automatic, progress)?;
    let ambiguous = verified.ambiguous;
    let kind = verified.kind;
    drop(verified);
    if !progress(10, 0, 0) { return Err(jenc_core::Error::Cancelled.into()); }
    if ambiguous {
        return Err(JobError { context: JobErrorContext::Ambiguous,
            ..jenc_core::Error::Structure.into() });
    }
    let result = match kind {
        jenc_core::ObjectKind::Folder => decrypt_folder_checked(crypto, source, key_path, output,
            None, password, Some(fingerprint), progress),
        jenc_core::ObjectKind::File | jenc_core::ObjectKind::LegacyUntyped =>
            decrypt_file_checked(crypto, source, key_path, output, None, password,
                Some(fingerprint), progress),
    };
    drop(key_input); drop(key_dir); drop(input); drop(input_dir);
    result
}
