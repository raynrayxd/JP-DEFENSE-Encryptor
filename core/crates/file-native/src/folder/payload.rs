use sha2::{Digest, Sha256};
use std::io::{self, Write};
use zeroize::{Zeroize, Zeroizing};

pub(super) const MAX_ENTRIES: usize = 1000;
pub(super) const MAX_DEPTH: usize = 16;
pub(super) const MAX_PATH: usize = 1024;
const MAX_METADATA: u64 = 1024 * 1024;
pub(super) const MAGIC: &[u8; 8] = b"JPFOLDER";
pub(super) const OUTER_NAME: &str = "folder.jpf";

pub(super) struct Manifest {
    pub root_name: String,
    pub entries: Vec<Entry>,
}
impl Drop for Manifest {
    fn drop(&mut self) { self.root_name.zeroize(); }
}
pub(super) struct Entry {
    pub path: String,
    pub directory: bool,
    pub size: u64,
    pub sha256: [u8; 32],
}
impl Drop for Entry {
    fn drop(&mut self) { self.path.zeroize(); self.sha256.zeroize(); }
}
#[derive(Clone, Copy)]
enum Phase { Header, Root(usize), Entry, Path(usize), Size, Body(u64), Done }
type Output<'a> = dyn FnMut(usize, &[u8]) -> io::Result<()> + 'a;
pub(super) struct Parser<'a> {
    manifest: Manifest,
    expected: Option<&'a Manifest>,
    output: Option<&'a mut Output<'a>>,
    phase: Phase,
    buffer: Zeroizing<Vec<u8>>,
    path: Zeroizing<String>,
    directory: bool,
    count: usize,
    declared: u64,
    metadata: u64,
    hash: Sha256,
    names: Vec<Zeroizing<Vec<u16>>>,
    pub error: Option<io::Error>,
}
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid or unsupported folder payload")
}
#[link(name = "kernel32")]
extern "system" {
    fn CompareStringOrdinal(a: *const u16, al: i32, b: *const u16, bl: i32, ignore_case: i32) -> i32;
}
fn same_windows_name(a: &[u16], b: &[u16]) -> io::Result<bool> {
    // Both inputs come from <=1024-byte validated UTF-8 names; lengths fit i32.
    let result = unsafe { CompareStringOrdinal(a.as_ptr(), a.len() as i32, b.as_ptr(), b.len() as i32, 1) };
    match result {
        0 => Err(io::Error::last_os_error()),
        2 => Ok(true),
        1 | 3 => Ok(false),
        _ => Err(invalid()),
    }
}
pub(super) fn validate_path(path: &str) -> io::Result<()> {
    if path.is_empty() || path.len() > MAX_PATH || path.split('/').count() > MAX_DEPTH {
        return Err(invalid());
    }
    for component in path.split('/') { jenc_safe_storage::validate_name(component)?; }
    Ok(())
}
impl<'a> Parser<'a> {
    pub fn new() -> Self {
        Self {
            manifest: Manifest { root_name: String::new(), entries: Vec::new() },
            expected: None, output: None, phase: Phase::Header,
            buffer: Zeroizing::new(Vec::new()), path: Zeroizing::new(String::new()),
            directory: false, count: 0, declared: 0, metadata: 0,
            hash: Sha256::new(), names: Vec::new(), error: None,
        }
    }
    pub fn with_output(expected: &'a Manifest, output: &'a mut Output<'a>) -> Self {
        let mut parser = Self::new(); parser.expected = Some(expected); parser.output = Some(output); parser
    }
    pub fn finish(self) -> io::Result<Manifest> {
        if self.error.is_some() || !matches!(self.phase, Phase::Done) { return Err(invalid()); }
        Ok(self.manifest)
    }
    fn account(&mut self, amount: u64, metadata: bool) -> io::Result<()> {
        self.declared = self.declared.checked_add(amount).ok_or_else(invalid)?;
        if self.declared > jenc_core::MAX_SIZE { return Err(invalid()); }
        if metadata {
            self.metadata = self.metadata.checked_add(amount).ok_or_else(invalid)?;
            if self.metadata > MAX_METADATA { return Err(invalid()); }
        }
        Ok(())
    }
    fn complete_entry(&mut self) -> io::Result<()> {
        let index = self.manifest.entries.len() - 1;
        let entry = &mut self.manifest.entries[index];
        if !entry.directory {
            entry.sha256 = std::mem::replace(&mut self.hash, Sha256::new()).finalize().into();
        }
        if let Some(expected) = self.expected {
            if entry.sha256 != expected.entries[index].sha256 { return Err(invalid()); }
        }
        self.phase = if self.manifest.entries.len() == self.count { Phase::Done } else { Phase::Entry };
        Ok(())
    }
    fn consume_metadata(&mut self) -> io::Result<()> {
        match self.phase {
            Phase::Header => {
                if &self.buffer[..8] != MAGIC || self.buffer[8..12] != 1u32.to_le_bytes() { return Err(invalid()); }
                self.count = u32::from_le_bytes(self.buffer[12..16].try_into().unwrap()) as usize;
                let len = u16::from_le_bytes(self.buffer[16..18].try_into().unwrap()) as usize;
                if self.count > MAX_ENTRIES || len == 0 || len > MAX_PATH { return Err(invalid()); }
                if self.expected.is_some_and(|expected| expected.entries.len() != self.count) { return Err(invalid()); }
                self.account(18 + len as u64, true)?;
                self.phase = Phase::Root(len);
            }
            Phase::Root(_) => {
                let name = std::str::from_utf8(&self.buffer).map_err(|_| invalid())?;
                jenc_safe_storage::validate_name(name)?;
                if self.expected.is_some_and(|expected| expected.root_name != name) { return Err(invalid()); }
                self.manifest.root_name = name.to_owned();
                self.phase = if self.count == 0 { Phase::Done } else { Phase::Entry };
            }
            Phase::Entry => {
                self.directory = match self.buffer[0] { 0 => true, 1 => false, _ => return Err(invalid()) };
                let len = u16::from_le_bytes(self.buffer[1..3].try_into().unwrap()) as usize;
                if len == 0 || len > MAX_PATH { return Err(invalid()); }
                self.account(11 + len as u64, true)?;
                self.phase = Phase::Path(len);
            }
            Phase::Path(_) => {
                let path = std::str::from_utf8(&self.buffer).map_err(|_| invalid())?;
                validate_path(path)?;
                if let Some((parent, _)) = path.rsplit_once('/') {
                    if !self.manifest.entries.iter().any(|entry| entry.directory && entry.path == parent) { return Err(invalid()); }
                }
                let wide = Zeroizing::new(path.encode_utf16().collect::<Vec<_>>());
                for previous in &self.names { if same_windows_name(previous, &wide)? { return Err(invalid()); } }
                self.names.push(wide);
                *self.path = path.to_owned();
                self.phase = Phase::Size;
            }
            Phase::Size => {
                let size = u64::from_le_bytes(self.buffer[..].try_into().unwrap());
                if self.directory && size != 0 { return Err(invalid()); }
                self.account(size, false)?;
                if let Some(expected) = self.expected {
                    let entry = &expected.entries[self.manifest.entries.len()];
                    if entry.path != *self.path || entry.directory != self.directory || entry.size != size { return Err(invalid()); }
                }
                self.manifest.entries.push(Entry { path: std::mem::take(&mut *self.path), directory: self.directory, size, sha256: [0; 32] });
                self.phase = Phase::Body(size);
                if size == 0 { self.complete_entry()?; }
            }
            _ => return Err(invalid()),
        }
        self.buffer.zeroize(); self.buffer.clear();
        Ok(())
    }
    fn feed(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            if let Phase::Body(remaining) = self.phase {
                let length = remaining.min(bytes.len() as u64) as usize;
                self.hash.update(&bytes[..length]);
                if let Some(output) = self.output.as_mut() { output(self.manifest.entries.len()-1, &bytes[..length])?; }
                bytes = &bytes[length..];
                self.phase = Phase::Body(remaining - length as u64);
                if remaining == length as u64 { self.complete_entry()?; }
                continue;
            }
            let target = match self.phase {
                Phase::Header => 18, Phase::Root(len) | Phase::Path(len) => len,
                Phase::Entry => 3, Phase::Size => 8, _ => return Err(invalid()),
            };
            let length = (target - self.buffer.len()).min(bytes.len());
            self.buffer.extend_from_slice(&bytes[..length]); bytes = &bytes[length..];
            if self.buffer.len() == target { self.consume_metadata()?; }
        }
        Ok(())
    }
}
impl Write for Parser<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.error.is_some() { return Err(invalid()); }
        match self.feed(bytes) {
            Ok(()) => Ok(bytes.len()),
            Err(error) => { let kind = error.kind(); self.error = Some(error); Err(io::Error::new(kind, "folder payload rejected")) }
        }
    }
    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}




