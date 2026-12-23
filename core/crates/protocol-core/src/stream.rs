use crate::{
    format::{ad, bytes, validate_name},
    kdf::derive,
    *,
};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

/// Receipt can only be created by completing this module's state machine.
pub struct Verified {
    name: Zeroizing<String>,
    size: u64,
    sha256: [u8; 32],
    kind: ObjectKind,
    format_version: u16,
}
impl Verified {
    pub fn kind(&self) -> ObjectKind {
        self.kind
    }
    pub fn format_version(&self) -> u16 {
        self.format_version
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn size(&self) -> u64 {
        self.size
    }
    pub fn sha256(&self) -> &[u8; 32] {
        &self.sha256
    }
}
pub struct Encrypted {
    key: KeyFile,
    size: u64,
    sha256: [u8; 32],
}
impl Encrypted {
    pub fn key(&self) -> &KeyFile {
        &self.key
    }
    pub fn size(&self) -> u64 {
        self.size
    }
    pub fn sha256(&self) -> &[u8; 32] {
        &self.sha256
    }
}
struct Output<'a, W: Write> {
    writer: &'a mut W,
    hash: Sha256,
    size: u64,
}
impl<W: Write> Output<'_, W> {
    fn put(&mut self, bytes: &[u8]) -> Result<()> {
        self.writer.write_all(bytes).map_err(|_| Error::Io)?;
        self.hash.update(bytes);
        self.size = self
            .size
            .checked_add(bytes.len() as u64)
            .ok_or(Error::Resources)?;
        Ok(())
    }
}
fn exact(reader: &mut impl Read, output: &mut [u8], source: bool) -> Result<()> {
    reader.read_exact(output).map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            if source {
                Error::SourceChanged
            } else {
                Error::Structure
            }
        } else {
            Error::Io
        }
    })
}
fn eof(reader: &mut impl Read, source: bool) -> Result<()> {
    let mut byte = Zeroizing::new([0; 1]);
    loop {
        match reader.read(&mut byte[..]) {
            Ok(0) => return Ok(()),
            Ok(_) => {
                return Err(if source {
                    Error::SourceChanged
                } else {
                    Error::Structure
                })
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(Error::Io),
        }
    }
}
fn frame_out(
    state: &mut impl Stream,
    out: &mut Output<'_, impl Write>,
    header: &[u8; 128],
    index: u64,
    message: &[u8],
    tag: u8,
) -> Result<()> {
    let size = message.len().checked_add(17).ok_or(Error::Resources)?;
    let mut cipher = bytes(size)?;
    state.push(message, &ad(header, index, size as u32), tag, &mut cipher)?;
    out.put(&(size as u32).to_le_bytes())?;
    out.put(&cipher)
}
fn frame_in(
    state: &mut impl Stream,
    reader: &mut impl Read,
    header: &[u8; 128],
    index: u64,
    length: usize,
    tag: u8,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut size = [0; 4];
    exact(reader, &mut size, false)?;
    if u32::from_le_bytes(size) as usize != length + 17 {
        return Err(Error::Structure);
    }
    let mut cipher = bytes(length + 17)?;
    exact(reader, &mut cipher, false)?;
    let mut message = bytes(length)?;
    if state.pull(
        &cipher,
        &ad(header, index, (length + 17) as u32),
        &mut message,
    )? != tag
    {
        return Err(Error::Structure);
    }
    Ok(message)
}

/// Writes uncommitted ciphertext only. Caller must publish key first and may only
/// publish ciphertext after this receipt plus filesystem flush/readback succeeds.
#[allow(clippy::too_many_arguments)]
pub fn encrypt<C: Crypto>(
    crypto: &mut C,
    reader: &mut impl Read,
    writer: &mut impl Write,
    name: &str,
    size: u64,
    password: Password,
    memory_kib: u32,
    progress: &mut Progress<'_>,
) -> Result<Encrypted> {
    encrypt_with_kind(crypto, reader, writer, name, size, password, memory_kib,
        ObjectKind::File, progress)
}

/// Creates a typed v2 object. LegacyUntyped is read-only compatibility state.
#[allow(clippy::too_many_arguments)]
pub fn encrypt_with_kind<C: Crypto>(
    crypto: &mut C,
    reader: &mut impl Read,
    writer: &mut impl Write,
    name: &str,
    size: u64,
    password: Password,
    memory_kib: u32,
    kind: ObjectKind,
    progress: &mut Progress<'_>,
) -> Result<Encrypted> {
    validate_name(name)?;
    let kind_byte = match kind {
        ObjectKind::File => 1,
        ObjectKind::Folder if name == "folder.jpf" => 2,
        _ => return Err(Error::Structure),
    };
    let expected = container_size(size)?;
    if ![65536, 262144].contains(&memory_kib) {
        return Err(Error::Resources);
    }
    // Enforce creation rules even when a caller constructed a read-mode Password.
    if std::str::from_utf8(&password.0)
        .map_err(|_| Error::Password)?
        .chars()
        .count()
        < 12
    {
        return Err(Error::Password);
    }
    checkpoint(progress, 1, 0, size)?;
    let mut keyfile = KeyFile(Zeroizing::new([0; 48]));
    keyfile.0[..16].copy_from_slice(&KEY_PREFIX);
    crypto.random(&mut keyfile.0[16..])?;
    let mut raw = [0; 128];
    raw[..32].copy_from_slice(&CONTAINER_PREFIX);
    raw[8..10].copy_from_slice(&2u16.to_le_bytes());
    raw[24..28].copy_from_slice(&memory_kib.to_le_bytes());
    crypto.random(&mut raw[32..80])?;
    let header = parse_header(&raw)?;
    let key = derive(crypto, password, &keyfile, &header)?;
    checkpoint(progress, 1, 0, size)?;
    let mut stream_header = [0; 24];
    let mut state = crypto.init_push(&key, &mut stream_header)?;
    drop(key);
    raw[80..104].copy_from_slice(&stream_header);
    let mut out = Output {
        writer,
        hash: Sha256::new(),
        size: 0,
    };
    out.put(&raw)?;
    let mut meta = bytes(4096)?;
    meta[0] = 1;
    meta[1] = kind_byte;
    meta[2..4].copy_from_slice(&(name.len() as u16).to_le_bytes());
    meta[4..12].copy_from_slice(&size.to_le_bytes());
    meta[12..12 + name.len()].copy_from_slice(name.as_bytes());
    frame_out(&mut state, &mut out, &raw, 0, &meta, 0)?;
    drop(meta);
    let mut read = 0;
    let mut count = 0;
    let mut hash = Sha256::new();
    let mut message = bytes(CHUNK + 1)?;
    while read < size {
        checkpoint(progress, 2, read, size)?;
        let n = (size - read).min(CHUNK as u64) as usize;
        message[0] = 2;
        exact(reader, &mut message[1..n + 1], true)?;
        hash.update(&message[1..n + 1]);
        frame_out(&mut state, &mut out, &raw, count + 1, &message[..n + 1], 0)?;
        message[..n + 1].zeroize();
        read += n as u64;
        count += 1;
    }
    eof(reader, true)?;
    checkpoint(progress, 3, read, size)?;
    let mut final_msg = Zeroizing::new([0; 49]);
    final_msg[0] = 3;
    final_msg[1..9].copy_from_slice(&read.to_le_bytes());
    final_msg[9..17].copy_from_slice(&count.to_le_bytes());
    let mut digest = hash.finalize();
    final_msg[17..].copy_from_slice(&digest);
    digest.as_mut_slice().zeroize();
    frame_out(&mut state, &mut out, &raw, count + 1, &final_msg[..], 3)?;
    drop(state);
    checkpoint(progress, 3, read, size)?;
    if out.size != expected {
        return Err(Error::Structure);
    }
    Ok(Encrypted {
        key: keyfile,
        size: out.size,
        sha256: out.hash.finalize().into(),
    })
}

/// The sink is UNVERIFIED until this function returns Verified. It must be a
/// protected unpublished temporary or owned zeroizing memory, never a final file.
#[allow(clippy::too_many_arguments)]
pub fn decrypt<C: Crypto>(
    crypto: &mut C,
    reader: &mut impl Read,
    writer: &mut impl Write,
    keyfile: &KeyFile,
    password: Password,
    max_size: u64,
    progress: &mut Progress<'_>,
) -> Result<Verified> {
    decrypt_inner(crypto, reader, writer, keyfile, password, max_size, None, progress)
}

/// Enforces an explicit destination type before any DATA reaches its sink.
/// Legacy v1 remains untyped; a File/Folder expectation is an interpretation,
/// never an upgrade of the returned authenticated receipt.
#[allow(clippy::too_many_arguments)]
pub fn decrypt_for_kind<C: Crypto>(
    crypto: &mut C,
    reader: &mut impl Read,
    writer: &mut impl Write,
    keyfile: &KeyFile,
    password: Password,
    max_size: u64,
    expected_kind: ObjectKind,
    progress: &mut Progress<'_>,
) -> Result<Verified> {
    decrypt_inner(crypto, reader, writer, keyfile, password, max_size, Some(expected_kind), progress)
}

#[allow(clippy::too_many_arguments)]
fn decrypt_inner<C: Crypto>(
    crypto: &mut C,
    reader: &mut impl Read,
    writer: &mut impl Write,
    keyfile: &KeyFile,
    password: Password,
    max_size: u64,
    expected_kind: Option<ObjectKind>,
    progress: &mut Progress<'_>,
) -> Result<Verified> {
    let mut raw = [0; 128];
    exact(reader, &mut raw, false)?;
    let header = parse_header(&raw)?;
    checkpoint(progress, 1, 0, 0)?;
    let key = derive(crypto, password, keyfile, &header)?;
    checkpoint(progress, 1, 0, 0)?;
    let mut state = crypto.init_pull(&key, raw[80..104].try_into().map_err(|_| Error::Format)?)?;
    drop(key);
    let meta = frame_in(&mut state, reader, &raw, 0, 4096, 0)?;
    let kind = match (header.version, meta[1]) {
        (1, 0) => ObjectKind::LegacyUntyped,
        (2, 1) => ObjectKind::File,
        (2, 2) => ObjectKind::Folder,
        _ => return Err(Error::Structure),
    };
    let nl = u16::from_le_bytes(meta[2..4].try_into().map_err(|_| Error::Structure)?) as usize;
    let size = u64::from_le_bytes(meta[4..12].try_into().map_err(|_| Error::Structure)?);
    if meta[0] != 1
        || nl == 0
        || nl > 1024
        || meta[12 + nl..].iter().any(|b| *b != 0)
    {
        return Err(Error::Structure);
    }
    if size > MAX_SIZE || size > max_size {
        return Err(Error::Resources);
    }
    let text = std::str::from_utf8(&meta[12..12 + nl]).map_err(|_| Error::Name)?;
    validate_name(text)?;
    if kind == ObjectKind::Folder && text != "folder.jpf" {
        return Err(Error::Structure);
    }
    if kind != ObjectKind::LegacyUntyped && expected_kind.is_some_and(|expected| expected != kind) {
        return Err(Error::Structure);
    }
    let name = Zeroizing::new(text.to_owned());
    drop(meta);
    let mut done = 0;
    let mut count = 0;
    let mut hash = Sha256::new();
    while done < size {
        checkpoint(progress, 2, done, size)?;
        let n = (size - done).min(CHUNK as u64) as usize;
        let message = frame_in(&mut state, reader, &raw, count + 1, n + 1, 0)?;
        if message[0] != 2 {
            return Err(Error::Structure);
        }
        hash.update(&message[1..]);
        writer.write_all(&message[1..]).map_err(|_| Error::Io)?;
        done += n as u64;
        count += 1;
    }
    let final_msg = frame_in(&mut state, reader, &raw, count + 1, 49, 3)?;
    drop(state);
    let digest: Zeroizing<[u8; 32]> = Zeroizing::new(hash.finalize().into());
    if final_msg[0] != 3
        || final_msg[1..9] != done.to_le_bytes()
        || final_msg[9..17] != count.to_le_bytes()
        || !bool::from(digest[..].ct_eq(&final_msg[17..]))
    {
        return Err(Error::Structure);
    }
    eof(reader, false)?;
    checkpoint(progress, 3, done, size)?;
    Ok(Verified {
        name,
        size,
        sha256: *digest,
        kind,
        format_version: header.version,
    })
}
