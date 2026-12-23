//! Experimental shared protocol. Format is not frozen or independently audited.
mod format;
mod kdf;
mod stream;
pub use format::*;
pub use stream::{decrypt, decrypt_for_kind, encrypt, encrypt_with_kind, Encrypted, Verified};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Format,
    Structure,
    Resources,
    Authentication,
    Io,
    Cancelled,
    Password,
    Name,
    SourceChanged,
    Crypto,
}
pub type Result<T> = std::result::Result<T, Error>;
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}
impl std::error::Error for Error {}

/// Only primitive operations live in platform adapters. The shared Rust layer
/// owns the wire format, all lengths/tags, KDF composition and verification.
pub trait Crypto {
    type State: Stream;
    fn random(&mut self, output: &mut [u8]) -> Result<()>;
    fn argon2id(
        &mut self,
        password: &[u8],
        salt: &[u8; 16],
        memory_kib: u32,
        output: &mut [u8; 32],
    ) -> Result<()>;
    /// Standard HKDF-SHA256 extract then expand to a 32-byte key.
    /// The caller owns the v1 salt/IKM/context composition.
    fn hkdf_sha256(
        &mut self,
        salt: &[u8],
        ikm: &[u8],
        info: &[u8],
        output: &mut [u8; 32],
    ) -> Result<()>;
    fn init_push(&mut self, key: &[u8; 32], header: &mut [u8; 24]) -> Result<Self::State>;
    fn init_pull(&mut self, key: &[u8; 32], header: &[u8; 24]) -> Result<Self::State>;
}
pub trait Stream {
    fn push(&mut self, message: &[u8], ad: &[u8], tag: u8, output: &mut [u8]) -> Result<()>;
    fn pull(&mut self, cipher: &[u8], ad: &[u8], output: &mut [u8]) -> Result<u8>;
}
pub type Progress<'a> = dyn FnMut(u8, u64, u64) -> bool + 'a;
pub(crate) fn checkpoint(
    progress: &mut Progress<'_>,
    stage: u8,
    done: u64,
    total: u64,
) -> Result<()> {
    if progress(stage, done, total) {
        Ok(())
    } else {
        Err(Error::Cancelled)
    }
}
