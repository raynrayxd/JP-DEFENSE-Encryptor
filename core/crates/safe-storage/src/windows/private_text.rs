//! Create-only local reports. A post-create error deliberately leaves the file
//! in place; only a successful return promises the exact complete UTF-8 bytes.
use super::*;

pub const MAX_PRIVATE_TEXT_BYTES: usize = 65536;

/// The path is for explicit local UI only. After an anchor failure it is merely
/// diagnostic and is not a promise that the name still identifies this object.
pub struct PrivateTextSaveError {
    pub cause: io::Error,
    pub created_path: Option<PathBuf>,
}
impl std::fmt::Debug for PrivateTextSaveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrivateTextSaveError").field("kind", &self.cause.kind())
            .field("created", &self.created_path.is_some()).finish()
    }
}
impl std::fmt::Display for PrivateTextSaveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.created_path.is_some() {
            "private text save incomplete; created file retained"
        } else { "private text file not created" })
    }
}
impl std::error::Error for PrivateTextSaveError {}
impl From<io::Error> for PrivateTextSaveError {
    fn from(cause: io::Error) -> Self { Self { cause, created_path: None } }
}
impl SafeDirectory {
    /// Saves exact bytes through one exclusive handle, without crypto journals,
    /// replacement, rollback or retry after a file has been created.
    pub fn save_private_text_new(&self, text: &str) -> Result<PathBuf, PrivateTextSaveError> {
        if text.len() > MAX_PRIVATE_TEXT_BYTES {
            return Err(invalid("private text exceeds byte limit").into());
        }
        self.check_anchors()?;
        let parent = self._ancestors.last().ok_or_else(|| invalid("missing pinned directory"))?;
        let descriptor_text = format!("O:{}{}", current_sid()?, self.sddl);
        
        let sd_text = wide(OsStr::new(&descriptor_text))?;
        let mut sd = ptr::null_mut();
        unsafe {
            ok(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sd_text.as_ptr(), 1, &mut sd, ptr::null_mut(),
            ))?;
        }
        let _sd = Local(sd);
        for _ in 0..32 {
            let mut random = [0u8; 16];
            let status = unsafe {
                BCryptGenRandom(ptr::null_mut(), random.as_mut_ptr(), 16,
                    BCRYPT_USE_SYSTEM_PREFERRED_RNG)
            };
            if status < 0 { return Err(io::Error::other("OS RNG failed").into()); }
            
            let token: String = random.iter().map(|b| format!("{b:02x}")).collect();
            let name = format!("JP-DEFENSE-report-{token}.txt");
            validate_name(&name)?;
            let path = self.path.join(&name);
            wide(path.as_os_str())?;
            self.check_anchors()?;
            let file = relative_file(parent, OsStr::new(&name),
                GENERIC_READ | GENERIC_WRITE | READ_CONTROL, 0,
                nt::FILE_CREATE, nt::FILE_NON_DIRECTORY_FILE, sd);
            match file {
                Ok(mut file) => {
                    // No fallible work occurs between creation and entering the
                    // retained-path result context. File::drop only closes.
                    return match complete(self, &mut file, text.as_bytes()) {
                        Ok(()) => Ok(path),
                        Err(cause) => Err(PrivateTextSaveError { cause, created_path: Some(path) }),
                    };
                }
                Err(error) if matches!(error.raw_os_error(), Some(80 | 183)) => continue,
                Err(error) => return Err(error.into()),
            }
        }
        Err(io::Error::new(io::ErrorKind::AlreadyExists, "private text name collision").into())
    }
}

fn complete(directory: &SafeDirectory, file: &mut File, expected: &[u8]) -> io::Result<()> {
    
    directory.check_anchors()?;
    // This existing helper only checks metadata/owner/DACL on our handle. It
    // neither opens nor changes a recovery receipt and starts no recovery work.
    recovery::check_owned_file(file, directory)?;
    let initial = information(file)?;
    if initial.nFileSizeHigh != 0 || initial.nFileSizeLow != 0 {
        return Err(invalid("new private text file not empty"));
    }
    
    file.write_all(expected)?;
    
    file.sync_all()?;
    
    file.seek(SeekFrom::Start(0))?;
    let mut buffer = Zeroizing::new([0u8; 4096]);
    let mut offset = 0;
    while offset < expected.len() {
        let size = (expected.len() - offset).min(buffer.len());
        file.read_exact(&mut buffer[..size])?;
        if buffer[..size] != expected[offset..offset + size] {
            return Err(invalid("private text readback mismatch"));
        }
        offset += size;
    }
    // At most expected.len() + 1 bytes are read. No unbounded read-to-end.
    if file.read(&mut buffer[..1])? != 0 {
        return Err(invalid("private text trailing bytes"));
    }
    
    directory.check_anchors()?;
    recovery::check_owned_file(file, directory)?;
    let after = information(file)?;
    let length = ((after.nFileSizeHigh as u64) << 32) | after.nFileSizeLow as u64;
    if identity(&initial) != identity(&after) || length != expected.len() as u64 {
        return Err(invalid("private text identity or length mismatch"));
    }
    Ok(())
}







