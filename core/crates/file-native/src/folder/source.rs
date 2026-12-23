use super::payload::{validate_path, MAGIC, MAX_ENTRIES};
use jenc_safe_storage::TreeSource;
use std::io::{self, Read};
use zeroize::{Zeroize, Zeroizing};

/// Only one bounded metadata record is buffered. File contents flow directly
/// from pinned handles into the core's zeroizing encryption chunk.
pub(super) struct SourceReader<'a> {
    source: &'a mut TreeSource,
    buffer: Zeroizing<Vec<u8>>,
    position: usize,
    index: usize,
    remaining: u64,
    body: bool,
    size: u64,
    pub error: Option<io::Error>,
}
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "unsupported folder source metadata")
}
impl<'a> SourceReader<'a> {
    pub fn new(source: &'a mut TreeSource) -> io::Result<Self> {
        jenc_safe_storage::validate_name(&source.root_name)?;
        if source.entries.len() > MAX_ENTRIES { return Err(invalid()); }
        let mut size = 18 + source.root_name.len() as u64;
        for entry in &source.entries {
            validate_path(&entry.path)?;
            if entry.directory && (entry.size != 0 || entry.file.is_some())
                || !entry.directory && entry.file.is_none() { return Err(invalid()); }
            size = size.checked_add(11 + entry.path.len() as u64)
                .and_then(|size| size.checked_add(entry.size)).ok_or_else(invalid)?;
        }
        if size > jenc_core::MAX_SIZE { return Err(invalid()); }
        let mut buffer = Zeroizing::new(Vec::new());
        buffer.extend_from_slice(MAGIC);
        buffer.extend_from_slice(&1u32.to_le_bytes());
        buffer.extend_from_slice(&(source.entries.len() as u32).to_le_bytes());
        buffer.extend_from_slice(&(source.root_name.len() as u16).to_le_bytes());
        buffer.extend_from_slice(source.root_name.as_bytes());
        Ok(Self {
            source, buffer, position: 0, index: 0, remaining: 0,
            body: false, size, error: None,
        })
    }
    pub fn size(&self) -> u64 { self.size }
    fn read_next(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() { return Ok(0); }
        loop {
            if self.position < self.buffer.len() {
                let length = output.len().min(self.buffer.len() - self.position);
                output[..length].copy_from_slice(&self.buffer[self.position..self.position+length]);
                self.position += length;
                return Ok(length);
            }
            if self.body {
                let entry = &mut self.source.entries[self.index];
                if self.remaining != 0 {
                    let length = self.remaining.min(output.len() as u64) as usize;
                    let count = entry.file.as_mut().ok_or_else(invalid)?.read(&mut output[..length])?;
                    if count == 0 {
                        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "source file shortened"));
                    }
                    self.remaining -= count as u64;
                    return Ok(count);
                }
                if let Some(file) = entry.file.as_mut() {
                    let mut tail = Zeroizing::new([0; 1]);
                    if file.read(&mut tail[..])? != 0 { return Err(invalid()); }
                }
                self.index += 1;
                self.body = false;
            }
            if self.index == self.source.entries.len() { return Ok(0); }
            let entry = &self.source.entries[self.index];
            self.buffer.zeroize();
            self.buffer.clear();
            self.buffer.push(u8::from(!entry.directory));
            self.buffer.extend_from_slice(&(entry.path.len() as u16).to_le_bytes());
            self.buffer.extend_from_slice(entry.path.as_bytes());
            self.buffer.extend_from_slice(&entry.size.to_le_bytes());
            self.position = 0;
            self.remaining = entry.size;
            self.body = true;
        }
    }
}
impl Read for SourceReader<'_> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if self.error.is_some() { return Err(invalid()); }
        match self.read_next(output) {
            Ok(count) => Ok(count),
            Err(error) => {
                let kind = error.kind();
                self.error = Some(error);
                Err(io::Error::new(kind, "folder source read failed"))
            }
        }
    }
}
