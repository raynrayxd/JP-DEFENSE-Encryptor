use super::*;


// The parser has no output callback and is bounded by existing entry/path limits.
// A non-folder payload must still finish authentication: parser rejection alone
// cannot short-circuit FINAL/SHA checks or become a fallback after bad crypto.
struct Probe {
    parser: Option<Parser<'static>>,
    error: Option<io::Error>,
    prefix: Zeroizing<[u8; 8]>,
    prefix_len: usize,
}
impl Write for Probe {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let take = bytes.len().min(8 - self.prefix_len);
        self.prefix[self.prefix_len..self.prefix_len + take].copy_from_slice(&bytes[..take]);
        self.prefix_len += take;
        if let Some(parser) = self.parser.as_mut() {
            if let Err(error) = parser.write_all(bytes) {
                self.error = Some(parser.error.take().unwrap_or(error));
                self.parser = None;
            }
        }
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}

fn structure_error(error: io::Error) -> JobError {
    // Only known parser/validated-name failures belong to this source. Resource
    // and unknown OS errors must retain their conservative queue-stop policy.
    if matches!(error.kind(), io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput) {
        JobError::source(error)
    } else { error.into() }
}

fn ambiguous_structure(error: io::Error) -> JobError {
    let known = matches!(error.kind(), io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput);
    let mut error = structure_error(error);
    // The caller has already authenticated the entire stream. An invalid tree
    // may still be the exact contents of an ordinary folder.jpf file. Unknown
    // resource/OS failures must not be recast as a choice or retried around.
    if known { error.context = JobErrorContext::Ambiguous; }
    error
}

pub(crate) fn verify_automatic_payload(
    crypto: &mut NativeCrypto, input: &mut (impl Read + Seek), key: &KeyFile,
    password: Password, progress: &mut Progress<'_>,
) -> Result<super::super::Verification, JobError> {
    // Learn the authenticated kind only after FINAL/SHA/EOF. Typed File bytes
    // never enter a folder parser, including a file named folder.jpf. Retaining
    // the pinned handle permits a separate bounded parser pass for Folder and
    // legacy inputs, at the cost of one extra read/KDF operation for those kinds.
    let authenticated = jenc_core::decrypt(crypto, input, &mut io::sink(), key,
        password.duplicate_for_operation()?, jenc_core::MAX_SIZE, progress)?;
    if authenticated.kind() == jenc_core::ObjectKind::File {
        return Ok(super::super::Verification { name: authenticated.name().to_owned(),
            plaintext_size: authenticated.size(), folder_entries: None, ambiguous: false,
            kind: authenticated.kind() });
    }
    input.seek(SeekFrom::Start(0)).map_err(JobError::source)?;
    if authenticated.kind() == jenc_core::ObjectKind::Folder {
        return super::verify_payload(crypto, input, key, password, progress);
    }
    let mut probe = Probe { parser: Some(Parser::new()), error: None,
        prefix: Zeroizing::new([0; 8]), prefix_len: 0 };
    let verified = jenc_core::decrypt(crypto, input, &mut probe, key, password,
        jenc_core::MAX_SIZE, progress)?;
    if verified.name() == OUTER_NAME && probe.prefix_len == 8
        && &*probe.prefix == payload::MAGIC {
        let parser = probe.parser.take().ok_or_else(|| ambiguous_structure(
            probe.error.take().unwrap_or_else(|| io::Error::new(
                io::ErrorKind::InvalidData, "invalid folder structure"))))?;
        let mut manifest = parser.finish().map_err(ambiguous_structure)?;
        return Ok(super::super::Verification {
            name: std::mem::take(&mut manifest.root_name), plaintext_size: verified.size(),
            folder_entries: Some(manifest.entries.len()),
            ambiguous: true,
            kind: verified.kind(),
        });
    }
    Ok(super::super::Verification { name: verified.name().to_owned(),
        plaintext_size: verified.size(), folder_entries: None, ambiguous: false,
        kind: verified.kind() })
}
