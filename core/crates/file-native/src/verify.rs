//! Read-only verification of existing Windows containers.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerificationMode {
    File,
    Folder,
    Automatic,
}
/// Metadata returned only after complete authentication and structural checks.
pub struct Verification {
    pub name: String,
    pub plaintext_size: u64,
    pub folder_entries: Option<usize>,
    /// A valid legacy folder representation can also be an ordinary file.
    /// Authentication and structural validity do not prove its original type.
    pub ambiguous: bool,
    /// Authenticated original type; an explicit legacy choice does not change it.
    pub kind: jenc_core::ObjectKind,
}
/// Verifies an existing pair without creating files, journals, or output trees.
/// Stage 10 reports read-only progress; only the returned receipt means success.
pub fn verify_container(
    crypto: &mut NativeCrypto, source: &Path, key_path: &Path,
    password: Password, mode: VerificationMode, progress: &mut Progress<'_>,
) -> Result<Verification, JobError> {
    if !progress(10, 0, 0) {
        return Err(jenc_core::Error::Cancelled.into());
    }
    let input_dir = parent(source)?;
    let mut input = input_dir.open_input(leaf(source)?)?;
    let key_dir = parent(key_path)?;
    let mut key_input = key_dir.open_key(leaf(key_path)?)?;
    if key_input.metadata()?.len() != 48 {
        return Err(jenc_core::Error::Format.into());
    }
    let mut bytes = Zeroizing::new(vec![0; 48]);
    key_input.read_exact(&mut bytes)?;
    let mut tail = Zeroizing::new([0; 1]);
    if key_input.read(&mut tail[..])? != 0 {
        return Err(jenc_core::Error::Format.into());
    }
    let key = KeyFile::from_bytes(std::mem::take(&mut *bytes))?;
    // Core has checkpoints before/after Argon2id, each body chunk and EOF.
    // Preserve byte counters; the UI caps its indicator until Finished.
    let mut reading = |_, done, total| progress(10, done, total);
    match mode {
        VerificationMode::File => {
            let verified = jenc_core::decrypt_for_kind(
                crypto, &mut input, &mut io::sink(), &key, password,
                jenc_core::MAX_SIZE, jenc_core::ObjectKind::File, &mut reading,
            )?;
            Ok(Verification {
                name: verified.name().to_owned(),
                plaintext_size: verified.size(),
                folder_entries: None,
                ambiguous: false,
                kind: verified.kind(),
            })
        }
        VerificationMode::Folder => super::folder::verify_payload(
            crypto, &mut input, &key, password, &mut reading,
        ),
        VerificationMode::Automatic => super::folder::verify_automatic_payload(
            crypto, &mut input, &key, password, &mut reading,
        ),
    }
}
