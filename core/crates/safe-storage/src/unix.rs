//! Unix descriptor-relative staging. Linux/macOS runtime qualification is required.
use std::{ffi::{CString, CStr}, fs::File, io::{self, Read, Write, Seek, SeekFrom},
    os::{fd::{AsRawFd, FromRawFd}, unix::fs::MetadataExt}, path::{Path, PathBuf, Component}};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;
#[cfg(target_os = "linux")]
#[path = "unix_linux.rs"]
mod platform;
#[cfg(target_os = "macos")]
#[path = "unix_macos.rs"]
mod platform;

fn invalid(message: &'static str) -> io::Error { io::Error::new(io::ErrorKind::InvalidInput, message) }
fn denied(message: &'static str) -> io::Error { io::Error::new(io::ErrorKind::PermissionDenied, message) }
fn ok(result: libc::c_int) -> io::Result<()> { if result < 0 { Err(io::Error::last_os_error()) } else { Ok(()) } }
fn cstring(text: &str) -> io::Result<CString> { CString::new(text).map_err(|_| invalid("NUL in path")) }
pub fn validate_name(name: &str) -> io::Result<()> {
    if name.is_empty() || name.encode_utf16().count() > 128 || name.len() > 255
        || name.ends_with(['.', ' ']) || name.chars().any(|c| c.is_control() || "/\\:\"<>|?*".contains(c)) {
        return Err(invalid("unsafe portable name"));
    }
    let stem = name.split('.').next().unwrap_or("").to_uppercase();
    if matches!(stem.as_str(), "CON"|"PRN"|"AUX"|"NUL"|"CONIN$"|"CONOUT$")
        || ["COM", "LPT"].iter().any(|p| stem.strip_prefix(p).is_some_and(|s|
            matches!(s, "1"|"2"|"3"|"4"|"5"|"6"|"7"|"8"|"9"|"¹"|"²"|"³"))) {
        return Err(invalid("unsafe portable name"));
    }
    Ok(())
}
fn open_at(parent: &File, name: &CStr, flags: libc::c_int, mode: libc::mode_t) -> io::Result<File> {
    let fd = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags | libc::O_NOFOLLOW | libc::O_CLOEXEC, mode as libc::c_uint) };
    if fd < 0 { Err(io::Error::last_os_error()) } else { Ok(unsafe { File::from_raw_fd(fd) }) }
}
fn identity(file: &File) -> io::Result<(u64, u64)> { let m=file.metadata()?; Ok((m.dev(), m.ino())) }
fn private(file: &File, directory: bool) -> io::Result<()> {
    let m=file.metadata()?;
    let wanted = if directory { 0o700 } else { 0o600 };
    if m.uid() != unsafe { libc::geteuid() } || (m.mode() & 0o7777) != wanted
        || (directory && !m.is_dir()) || (!directory && (!m.is_file() || m.nlink() != 1)) {
        return Err(denied("private owner/mode/link count required"));
    }
    platform::check_acl(file, directory)
}
pub struct SafeDirectory { path: PathBuf, ancestors: Vec<File> }
impl SafeDirectory {
    pub fn open(path: &Path) -> io::Result<Self> {
        if !path.is_absolute() { return Err(invalid("absolute path required")); }
        let mut ancestors=vec![File::open("/")?];
        for part in path.components() {
            match part {
                Component::RootDir => (),
                Component::Normal(n) => {
                    let text=n.to_str().ok_or_else(||invalid("Unicode path required"))?;
                    validate_name(text)?;
                    let file=open_at(ancestors.last().unwrap(), &cstring(text)?, libc::O_RDONLY|libc::O_DIRECTORY, 0)?;
                    ancestors.push(file);
                },
                _ => return Err(invalid("path traversal rejected")),
            }
        }
        let uid=unsafe { libc::geteuid() };
        for file in &ancestors {
            let m=file.metadata()?;
            // A root-owned sticky /tmp may be traversed; the selected directory
            // itself below must be owned and not writable by another principal.
            if !m.is_dir() || (m.uid()!=0 && m.uid()!=uid)
                || ((m.mode()&0o022)!=0 && !(m.uid()==0 && m.mode()&0o1000!=0)) {
                return Err(denied("unsafe writable ancestor"));
            }
            platform::check_acl(file, true)?;
        }
        let leaf=ancestors.last().unwrap(); let m=leaf.metadata()?;
        if m.uid()!=uid || m.mode()&0o022!=0 { return Err(denied("owned non-shared directory required")); }
        platform::check_filesystem(leaf)?;
        leaf.sync_all()?; // Fail before creating a secret on unsupported directories.
        Ok(Self {path:path.to_path_buf(), ancestors})
    }
    fn handle(&self) -> &File { self.ancestors.last().unwrap() }
    fn check_anchors(&self) -> io::Result<()> {
        let current=Self::open(&self.path)?;
        if current.ancestors.len()!=self.ancestors.len() { return Err(invalid("directory changed")); }
        for (a,b) in current.ancestors.iter().zip(&self.ancestors) {
            if identity(a)?!=identity(b)? { return Err(invalid("directory changed")); }
        }
        Ok(())
    }
    pub fn open_input(&self, name: &str) -> io::Result<File> {
        validate_name(name)?; self.check_anchors()?;
        let f=open_at(self.handle(), &cstring(name)?, libc::O_RDONLY|libc::O_NONBLOCK, 0)?;
        if !f.metadata()?.is_file() { return Err(invalid("regular input file required")); }
        // Advisory only: this cannot supply the Windows writer-exclusion guarantee.
        ok(unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_SH|libc::LOCK_NB) })?;
        Ok(f)
    }
    pub fn open_key(&self, name: &str) -> io::Result<File> { let f=self.open_input(name)?; private(&f,false)?; Ok(f) }
    pub fn begin(&self, name: &str) -> Result<Pending<'_>, StorageError> {
        validate_name(name)?; self.check_anchors()?;
        for _ in 0..32 {
            let mut random=[0u8;16]; getrandom::fill(&mut random).map_err(|_| io::Error::other("OS RNG failed"))?;
            let token:String=random.iter().map(|b|format!("{b:02x}")).collect();
            let stage_name=cstring(&format!(".jenc-{token}.stage"))?;
            if let Err(e)=ok(unsafe { libc::mkdirat(self.handle().as_raw_fd(),stage_name.as_ptr(),0o700) }) {
                if e.kind()==io::ErrorKind::AlreadyExists { continue; } return Err(e.into());
            }
            let staging_path=self.path.join(stage_name.to_str().unwrap());
            let result=(|| -> io::Result<(File,File)> {
                let stage=open_at(self.handle(), &stage_name, libc::O_RDONLY|libc::O_DIRECTORY,0)?;
                private(&stage,true)?;
                let file=open_at(&stage, c"payload",libc::O_RDWR|libc::O_CREAT|libc::O_EXCL,0o600)?;
                Ok((stage,file))
            })();
            match result {
                Ok((stage,file)) => {
                    let mut p=Pending{directory:self,stage_name,stage,file,final_name:cstring(name)?,
                        final_path:self.path.join(name),staging_path,published:false,payload_removed:false,cleaned:false,failed:false,written:0};
                    if let Err(e)=private(&p.file,false) { return Err(p.failure(e)); }
                    return Ok(p);
                },
                Err(cause) => {
                    let cleanup=ok(unsafe {libc::unlinkat(self.handle().as_raw_fd(),stage_name.as_ptr(),libc::AT_REMOVEDIR)}).err();
                    return Err(StorageError{cause,published_path:None,residual_path:cleanup.as_ref().map(|_|staging_path),cleanup_error:cleanup});
                }
            }
        }
        Err(io::Error::new(io::ErrorKind::AlreadyExists,"staging name collisions").into())
    }
}
pub struct StorageError { pub published_path:Option<PathBuf>, pub residual_path:Option<PathBuf>,
    pub cleanup_error:Option<io::Error>, pub cause:io::Error }
impl std::fmt::Debug for StorageError { fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result {
    f.debug_struct("StorageError").field("published",&self.published_path.is_some())
        .field("cleanup_incomplete",&self.residual_path.is_some()).field("kind",&self.cause.kind()).finish() } }
impl std::fmt::Display for StorageError { fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result {
    f.write_str(if self.published_path.is_some(){"output published but operation incomplete"}else{"output not published"}) } }
impl std::error::Error for StorageError {}
impl From<io::Error> for StorageError { fn from(cause:io::Error)->Self { Self{cause,published_path:None,residual_path:None,cleanup_error:None} } }
pub struct Pending<'a> { directory:&'a SafeDirectory, stage_name:CString, stage:File, file:File,
    final_name:CString, final_path:PathBuf, staging_path:PathBuf, published:bool,payload_removed:bool,cleaned:bool,failed:bool,written:u64 }
impl Pending<'_> {
    fn cleanup(&mut self)->io::Result<()> {
        if self.cleaned {return Ok(());}
        if !self.published && !self.payload_removed {
            // Do not unlink a substituted object, even inside our owned staging directory.
            let named=open_at(&self.stage,c"payload",libc::O_RDONLY|libc::O_NONBLOCK,0)?;
            if identity(&named)?!=identity(&self.file)? {return Err(invalid("staging identity changed"));}
            ok(unsafe{libc::unlinkat(self.stage.as_raw_fd(),c"payload".as_ptr(),0)})?;
            self.payload_removed=true;
        }
        let named=open_at(self.directory.handle(),&self.stage_name,libc::O_RDONLY|libc::O_DIRECTORY,0)?;
        if identity(&named)?!=identity(&self.stage)? {return Err(invalid("staging directory changed"));}
        ok(unsafe{libc::unlinkat(self.directory.handle().as_raw_fd(),self.stage_name.as_ptr(),libc::AT_REMOVEDIR)})?;
        self.cleaned=true;
        self.directory.handle().sync_all()
    }
    fn failure(&mut self,cause:io::Error)->StorageError {
        self.failed=true; let cleanup_error=self.cleanup().err();
        StorageError{cause,published_path:self.published.then(||self.final_path.clone()),
            residual_path:(!self.cleaned).then(||self.staging_path.clone()),cleanup_error}
    }
    pub fn abort(mut self)->Result<(),StorageError> { self.cleanup().map_err(|e|self.failure(e)) }
    pub fn set_name(&mut self,name:&str)->Result<(),StorageError> {
        validate_name(name)?; if self.failed || self.published {return Err(invalid("operation already finished").into());}
        self.final_name=cstring(name)?; self.final_path=self.directory.path.join(name); Ok(())
    }
    pub fn append(&mut self,bytes:&[u8])->Result<(),StorageError> {
        let r=(||->io::Result<()>{
            if self.failed || self.cleaned {return Err(invalid("operation already failed"));}
            let n=self.written.checked_add(bytes.len() as u64).ok_or_else(||invalid("size overflow"))?;
            self.file.write_all(bytes)?; self.written=n; Ok(())
        })(); r.map_err(|e|self.failure(e))
    }
    fn verify_key(&mut self,key:&[u8;48])->io::Result<()> {
        self.file.seek(SeekFrom::Start(0))?; let mut bytes=Zeroizing::new([0u8;48]);
        self.file.read_exact(&mut bytes[..])?; let mut tail=Zeroizing::new([0u8;1]);
        if self.file.read(&mut tail[..])?!=0 || !bool::from(bytes[..].ct_eq(key)) {
            return Err(io::Error::new(io::ErrorKind::InvalidData,"key readback mismatch"));
        } Ok(())
    }
    fn verify_bytes(&mut self,length:u64,sha:&[u8;32])->io::Result<()> {
        self.file.seek(SeekFrom::Start(0))?; let mut buffer=Zeroizing::new(vec![0u8;131072]);
        let mut hash=Sha256::new(); let mut count=0u64;
        loop {let n=self.file.read(&mut buffer)?; if n==0 {break;} count=count.checked_add(n as u64).ok_or_else(||invalid("size overflow"))?; hash.update(&buffer[..n]);}
        let actual=Zeroizing::new(<[u8;32]>::from(hash.finalize()));
        if count!=length || !bool::from(actual[..].ct_eq(sha)) {return Err(io::Error::new(io::ErrorKind::InvalidData,"output readback mismatch"));} Ok(())
    }
    fn prepare(&self,length:u64)->io::Result<()> {
        if self.failed || self.cleaned || self.written!=length {return Err(invalid("failed operation or wrong length"));}
        private(&self.stage,true)?; private(&self.file,false)?;
        platform::sync_file(&self.file)?; self.stage.sync_all()?; self.directory.check_anchors()
    }
    fn publish(&mut self)->io::Result<()> {
        self.directory.check_anchors()?; private(&self.file,false)?;
        let named=open_at(&self.stage,c"payload",libc::O_RDONLY|libc::O_NONBLOCK,0)?;
        if identity(&named)?!=identity(&self.file)? {return Err(invalid("staging identity changed"));}
        platform::publish(&self.stage,c"payload",self.directory.handle(),&self.final_name)?;
        self.published=true; // Every later error must retain/report the published file.
        self.directory.handle().sync_all()?; self.stage.sync_all()?;
        let named=open_at(self.directory.handle(),&self.final_name,libc::O_RDONLY,0)?;
        if identity(&named)?!=identity(&self.file)? {return Err(invalid("publication identity changed"));}
        private(&named,false)?; self.directory.check_anchors()?; Ok(())
    }
    pub fn finish_key(self,key:&[u8;48])->Result<PathBuf,StorageError>{self.finish_key_when(key,||Ok(()))}
    pub fn finish_key_when(mut self,key:&[u8;48],before:impl FnOnce()->io::Result<()>)->Result<PathBuf,StorageError>{
        let r=(||{self.prepare(48)?;self.verify_key(key)?;before()?;self.publish()?;self.verify_key(key)?;self.cleanup()?;Ok(self.final_path.clone())})();
        r.map_err(|e|self.failure(e))
    }
    pub fn finish_verified(self,length:u64,sha:&[u8;32])->Result<PathBuf,StorageError>{self.finish_verified_when(length,sha,||Ok(()))}
    pub fn finish_verified_when(mut self,length:u64,sha:&[u8;32],before:impl FnOnce()->io::Result<()>)->Result<PathBuf,StorageError>{
        let r=(||{self.prepare(length)?;self.verify_bytes(length,sha)?;before()?;self.publish()?;self.verify_bytes(length,sha)?;self.cleanup()?;Ok(self.final_path.clone())})();
        r.map_err(|e|self.failure(e))
    }
}
impl Drop for Pending<'_>{fn drop(&mut self){let _=self.cleanup();}}
pub fn save_key(directory:&Path,name:&str,key:&[u8;48])->Result<PathBuf,StorageError>{
    let dir=SafeDirectory::open(directory)?;let mut p=dir.begin(name)?;p.append(key)?;p.finish_key(key)
}


