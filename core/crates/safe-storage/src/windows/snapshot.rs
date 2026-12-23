//! In-memory source metadata stamps; these are not container format fields.
use super::*;

fn identity_fields(hash: &mut Sha256, info: &BY_HANDLE_FILE_INFORMATION) {
    for value in [info.dwVolumeSerialNumber, info.nFileIndexHigh, info.nFileIndexLow,
        info.ftCreationTime.dwHighDateTime, info.ftCreationTime.dwLowDateTime] {
        hash.update(value.to_le_bytes());
    }
}

/// Stable object identity for detecting duplicate and overlapping selections.
/// The caller supplies the already opened source handle, never a second path open.
pub fn input_identity(file: &File) -> io::Result<[u8; 32]> {
    let info = information(file)?;
    let mut hash = Sha256::new();
    hash.update(b"JENC source identity\0v1");
    identity_fields(&mut hash, &info);
    Ok(hash.finalize().into())
}

/// Metadata fingerprint for ordinary source-change detection between attempts.
/// This does not assert that files with deliberately restored metadata have equal bytes.
pub fn input_fingerprint(file: &File) -> io::Result<[u8; 32]> {
    let info = information(file)?;
    let mut hash = Sha256::new();
    hash.update(b"JENC source metadata\0v1");
    identity_fields(&mut hash, &info);
    for value in [info.nFileSizeHigh, info.nFileSizeLow,
        info.ftLastWriteTime.dwHighDateTime, info.ftLastWriteTime.dwLowDateTime,
        info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY] {
        hash.update(value.to_le_bytes());
    }
    Ok(hash.finalize().into())
}
