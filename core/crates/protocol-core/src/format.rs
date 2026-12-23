use crate::{Error, Result};
use zeroize::Zeroizing;


pub const CHUNK: usize = 1_048_576;
pub const MAX_SIZE: u64 = (1u64 << 53) - 1;
pub const KEY_PREFIX: [u8; 16] = *b"JKEY\r\n\x1a\n\x01\0\0\0\0\0\0\0";
pub const CONTAINER_PREFIX: [u8; 32] = [
    0x4a, 0x45, 0x4e, 0x43, 13, 10, 26, 10, 1, 0, 128, 0, 1, 0, 0, 0, 0, 0, 16, 0, 3, 0, 0, 0, 0,
    0, 1, 0, 1, 0, 1, 0,
];
/// Authenticated object type. Version 1 did not record an authoritative type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectKind {
    LegacyUntyped,
    File,
    Folder,
}
pub struct Header {
    pub memory_kib: u32,
    pub(crate) version: u16,
    pub(crate) bytes: [u8; 128],
}
impl Header {
    pub fn version(&self) -> u16 {
        self.version
    }
}
pub fn parse_header(raw: &[u8]) -> Result<Header> {
    if raw.len() != 128
        || raw[..8] != CONTAINER_PREFIX[..8]
        || !matches!(&raw[8..10], [1, 0] | [2, 0])
        || raw[10..24] != CONTAINER_PREFIX[10..24]
        || raw[28..32] != CONTAINER_PREFIX[28..]
        || raw[104..].iter().any(|b| *b != 0)
    {
        return Err(Error::Format);
    }
    let memory_kib = u32::from_le_bytes(raw[24..28].try_into().map_err(|_| Error::Format)?);
    if ![65536, 262144].contains(&memory_kib) {
        return Err(Error::Resources);
    }
    Ok(Header {
        memory_kib,
        version: u16::from_le_bytes([raw[8], raw[9]]),
        bytes: raw.try_into().map_err(|_| Error::Format)?,
    })
}
pub fn container_size(size: u64) -> Result<u64> {
    if size > MAX_SIZE {
        return Err(Error::Resources);
    }
    size.checked_add(4315)
        .and_then(|v| v.checked_add(22 * size.div_ceil(CHUNK as u64)))
        .ok_or(Error::Resources)
}
/// Secret types intentionally have no Debug/Clone/Serialize implementation.
pub struct Password(pub(crate) Zeroizing<Vec<u8>>);
impl Password {
    pub fn new(bytes: Vec<u8>, creating: bool) -> Result<Self> {
        let value = Zeroizing::new(bytes);
        let text = std::str::from_utf8(&value).map_err(|_| Error::Password)?;
        if value.is_empty()
            || value.len() > 1024
            || text.chars().any(|c| matches!(c, '\0' | '\r' | '\n'))
            || (creating && text.chars().count() < 12)
        {
            return Err(Error::Password);
        }
        Ok(Self(value))
    }

    /// Make one short-lived copy for the current operation in a sequential batch.
    /// The caller keeps ownership of the original until the queue is finished.
    pub fn duplicate_for_operation(&self) -> Result<Self> {
        let mut copy = bytes(self.0.len())?;
        copy.copy_from_slice(&self.0);
        Ok(Self(copy))
    }
}
pub struct KeyFile(pub(crate) Zeroizing<[u8; 48]>);
impl KeyFile {
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self> {
        let bytes = Zeroizing::new(bytes);
        if bytes.len() != 48 || bytes[..16] != KEY_PREFIX {
            return Err(Error::Format);
        }
        let mut result = Zeroizing::new([0; 48]);
        result.copy_from_slice(&bytes);
        Ok(Self(result))
    }
    pub fn as_bytes(&self) -> &[u8; 48] {
        &self.0
    }
}
pub(crate) fn validate_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 1024
        || name == "."
        || name == ".."
        || name
            .chars()
            .any(|c| c == '/' || c == '\\' || c.is_control())
    {
        return Err(Error::Name);
    }
    Ok(())
}
pub(crate) fn ad(header: &[u8; 128], index: u64, length: u32) -> [u8; 154] {
    let mut out = [0; 154];
    out[..14].copy_from_slice(b"JENC/v1/frame\0");
    out[14..142].copy_from_slice(header);
    out[142..150].copy_from_slice(&index.to_le_bytes());
    out[150..].copy_from_slice(&length.to_le_bytes());
    out
}
pub(crate) fn bytes(n: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::new());
    out.try_reserve_exact(n).map_err(|_| Error::Resources)?;
    out.resize(n, 0);
    Ok(out)
}
