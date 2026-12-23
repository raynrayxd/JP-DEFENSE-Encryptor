//! Internal, current-user DPAPI journal. This does not change .jenc/.jkey.
//!
//! The initial record is durable before append is available. The only transition
//! is an authenticated appended ready record, bound to that exact initial record.
//! An invalid/torn journal fails closed; it never authorizes deletion or rename.
//! Same-user malware/admin compromise and physical power-loss are outside this
//! process-crash protocol. DPAPI authenticates a Windows account, not an app.
use super::*;
use zeroize::Zeroize;
use std::os::windows::fs::MetadataExt;

const MAGIC: &[u8; 8] = b"JENCRCV1";
const ENTROPY: &[u8] = b"JP-DEFENSE/windows/recovery/v1";
const MAX_RECORD: usize = 8192;
const MAX_JOURNAL: usize = 2 * (4 + MAX_RECORD) + 8;
const MAX_ENTRIES: usize = 10000;
const MAX_SAVED_CANDIDATES: usize = 1000;


#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryAction {
    Inspect,
    FinishVerified,
    DiscardIncomplete,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryStatus {
    Incomplete,
    Verified,
    Published,
    Recovered,
    Discarded,
    Busy,
    Rejected,
    Failed,
}
/// Paths are intended for the explicit recovery UI, never automatic logging.
pub struct RecoveryEntry {
    pub receipt_path: PathBuf,
    pub temporary_path: Option<PathBuf>,
    pub final_path: Option<PathBuf>,
    pub status: RecoveryStatus,
    pub message: String,
}
#[derive(Default)]
pub struct RecoveryReport {
    pub entries: Vec<RecoveryEntry>,
    /// True only when an Interrupted checkpoint actually stopped the operation.
    pub interrupted: bool,
    /// Per-entry failure, including a late failure on an already Published file.
    pub has_errors: bool,
    /// Inspect-only metadata observations, not ownership or integrity claims.
    /// Never used as inputs to recovery mutations or ordinary retry.
    pub saved_candidates: Vec<PathBuf>,
    pub candidates_truncated: bool,
}
#[derive(Clone, Copy, Debug)]
pub struct RecoveryProgress {
    pub done: u64,
    pub total: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Identity {
    volume: u32,
    high: u32,
    low: u32,
    created_high: u32,
    created_low: u32,
}
impl Identity {
    fn of(file: &File) -> io::Result<Self> {
        let i = information(file)?;
        Ok(Self {
            volume: i.dwVolumeSerialNumber,
            high: i.nFileIndexHigh,
            low: i.nFileIndexLow,
            created_high: i.ftCreationTime.dwHighDateTime,
            created_low: i.ftCreationTime.dwLowDateTime,
        })
    }
    fn encode(self, out: &mut Vec<u8>) {
        for n in [self.volume, self.high, self.low, self.created_high, self.created_low] {
            out.extend(n.to_le_bytes());
        }
    }
    fn decode(input: &mut Cursor<'_>) -> io::Result<Self> {
        Ok(Self {
            volume: input.u32()?, high: input.u32()?, low: input.u32()?,
            created_high: input.u32()?, created_low: input.u32()?,
        })
    }
}
fn parent(directory: &SafeDirectory) -> io::Result<&File> {
    directory._ancestors.last().ok_or_else(|| invalid("missing pinned directory"))
}
pub(super) fn owner_sid(file: &File) -> io::Result<String> {
    let mut descriptor = ptr::null_mut();
    let mut sid = ptr::null_mut();
    let status = unsafe {
        GetSecurityInfo(as_handle(file), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
            &mut sid, ptr::null_mut(), ptr::null_mut(), ptr::null_mut(), &mut descriptor)
    };
    if status != 0 { return Err(io::Error::from_raw_os_error(status as i32)); }
    let _descriptor = Local(descriptor);
    let mut text = ptr::null_mut();
    unsafe { ok(ConvertSidToStringSidW(sid, &mut text))?; }
    let _text = Local(text.cast());
    let mut len = 0;
    unsafe {
        while *text.add(len) != 0 { len += 1; }
        String::from_utf16(std::slice::from_raw_parts(text, len)).map_err(|_| invalid("owner encoding"))
    }
}
pub(super) fn check_owned_file(file: &File, dir: &SafeDirectory) -> io::Result<()> {
    let info = information(file)?;
    if info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0
        || info.nNumberOfLinks != 1
    {
        return Err(invalid("recovery requires an ordinary single-link file"));
    }
    check_dacl(file, &dir.sddl)?;
    if owner_sid(file)? != current_sid()? {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "recovery owner mismatch"));
    }
    Ok(())
}
pub(super) fn delete_handle(file: &File) -> io::Result<()> {
    let disposition = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    unsafe {
        ok(SetFileInformationByHandle(as_handle(file), FileDispositionInfo,
            (&disposition as *const FILE_DISPOSITION_INFO).cast(), mem::size_of_val(&disposition) as u32))
    }
}
pub(super) fn rename_no_replace(file: &File, dir: &SafeDirectory, name: &OsStr) -> io::Result<()> {
    
    rename_relative(file, dir, name, false)
}
pub(super) fn rename_relative(file: &File, dir: &SafeDirectory, name: &OsStr, replace: bool) -> io::Result<()> {
    let name = wide(name)?;
    let name = &name[..name.len() - 1];
    let offset = mem::offset_of!(nt::FILE_RENAME_INFORMATION, FileName);
    let size = offset + name.len() * 2;
    let mut backing = vec![0usize; size.div_ceil(mem::size_of::<usize>())];
    let record = backing.as_mut_ptr().cast::<nt::FILE_RENAME_INFORMATION>();
    unsafe {
        (*record).Anonymous.ReplaceIfExists = u8::from(replace);
        (*record).RootDirectory = as_handle(parent(dir)?);
        (*record).FileNameLength = (name.len() * 2) as u32;
        ptr::copy_nonoverlapping(name.as_ptr(), backing.as_mut_ptr().cast::<u8>().add(offset).cast::<u16>(), name.len());
        let mut status: IO_STATUS_BLOCK = mem::zeroed();
        nt_ok(nt::NtSetInformationFile(as_handle(file), &mut status, record.cast(), size as u32, nt::FileRenameInformation))
    }
}
/// NTFS may tunnel a recently deleted destination's creation timestamp into a
/// renamed file. Keep our recorded creation time on the same exclusive handle.
/// Caller must mark publication BEFORE this fallible post-rename operation.
pub(super) fn preserve_creation(file: &File, before: &BY_HANDLE_FILE_INFORMATION) -> io::Result<()> {
    let after = information(file)?;
    if identity(&after) != identity(before) { return Err(invalid("rename identity mismatch")); }
    if after.ftCreationTime.dwHighDateTime != before.ftCreationTime.dwHighDateTime
        || after.ftCreationTime.dwLowDateTime != before.ftCreationTime.dwLowDateTime {
        unsafe { ok(SetFileTime(as_handle(file), &before.ftCreationTime, ptr::null(), ptr::null()))?; }
    }
    Ok(())
}
fn dpapi(data: &[u8], protect: bool) -> io::Result<Zeroizing<Vec<u8>>> {
    if data.is_empty() || data.len() > MAX_RECORD { return Err(invalid("recovery record size")); }
    let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr().cast_mut() };
    let entropy = CRYPT_INTEGER_BLOB { cbData: ENTROPY.len() as u32, pbData: ENTROPY.as_ptr().cast_mut() };
    let mut output: CRYPT_INTEGER_BLOB = unsafe { mem::zeroed() };
    unsafe {
        let result = if protect {
            CryptProtectData(&input, ptr::null(), &entropy, ptr::null(), ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut output)
        } else {
            CryptUnprotectData(&input, ptr::null_mut(), &entropy, ptr::null(), ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut output)
        };
        ok(result)?;
    }
    let _allocation = Local(output.pbData.cast());
    if output.pbData.is_null() || output.cbData == 0 || output.cbData as usize > MAX_RECORD {
        return Err(invalid("DPAPI record size"));
    }
    let bytes = unsafe { std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize) };
    let result = Zeroizing::new(bytes.to_vec());
    bytes.zeroize();
    Ok(result)
}
fn frame(file: &mut File, plaintext: &[u8]) -> io::Result<()> {
    let encrypted = dpapi(plaintext, true)?;
    file.write_all(&(encrypted.len() as u32).to_le_bytes())?;
    file.write_all(&encrypted)?;
    
    file.sync_all()
}
struct Cursor<'a>(&'a [u8]);
impl<'a> Cursor<'a> {
    fn take(&mut self, size: usize) -> io::Result<&'a [u8]> {
        if size > self.0.len() { return Err(invalid("truncated recovery record")); }
        let (head, tail) = self.0.split_at(size);
        self.0 = tail;
        Ok(head)
    }
    fn u32(&mut self) -> io::Result<u32> { Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap())) }
    fn u64(&mut self) -> io::Result<u64> { Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap())) }
    fn end(&self) -> io::Result<()> {
        if self.0.is_empty() { Ok(()) } else { Err(invalid("extra recovery bytes")) }
    }
    fn record(&mut self) -> io::Result<Zeroizing<Vec<u8>>> {
        let size = self.u32()? as usize;
        if size == 0 || size > MAX_RECORD { return Err(invalid("recovery frame size")); }
        dpapi(self.take(size)?, false)
    }
}
fn token(name: &str, suffix: &str) -> Option<String> {
    let value = name.strip_prefix(".jenc-")?.strip_suffix(suffix)?;
    (value.len() == 32 && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
        .then(|| value.to_owned())
}
struct Initial {
    directory: Identity,
    receipt: Identity,
    temporary: Identity,
    token: String,
}
impl Initial {
    fn encode(&self) -> Vec<u8> {
        let mut out = b"JENC-INITIAL-1".to_vec();
        self.directory.encode(&mut out);
        self.receipt.encode(&mut out);
        self.temporary.encode(&mut out);
        out.extend(self.token.as_bytes());
        out
    }
    fn decode(bytes: &[u8]) -> io::Result<Self> {
        let mut input = Cursor(bytes);
        if input.take(14)? != b"JENC-INITIAL-1" { return Err(invalid("initial record type")); }
        let directory = Identity::decode(&mut input)?;
        let receipt = Identity::decode(&mut input)?;
        let temporary = Identity::decode(&mut input)?;
        let token = std::str::from_utf8(input.take(32)?).map_err(|_| invalid("token encoding"))?.to_owned();
        input.end()?;
        Ok(Self { directory, receipt, temporary, token })
    }
}
struct Ready { name: String, length: u64, hash: [u8; 32] }
impl Ready {
    fn decode(bytes: &[u8], initial_hash: &[u8; 32], token: &str) -> io::Result<Self> {
        let mut input = Cursor(bytes);
        if input.take(12)? != b"JENC-READY-1" || input.take(32)? != initial_hash {
            return Err(invalid("ready record binding"));
        }
        let length = input.u64()?;
        let hash = input.take(32)?.try_into().unwrap();
        let size = input.u32()? as usize;
        if size > 512 { return Err(invalid("final name size")); }
        let name = std::str::from_utf8(input.take(size)?).map_err(|_| invalid("final name encoding"))?.to_owned();
        input.end()?;
        validate_name(&name)?;
        if name.eq_ignore_ascii_case(&format!(".jenc-{token}.tmp"))
            || name.eq_ignore_ascii_case(&format!(".jenc-{token}.recovery")) {
            return Err(invalid("final name aliases recovery metadata"));
        }
        Ok(Self { name, length, hash })
    }
}
pub(super) struct Receipt {
    file: File,
    pub(super) path: PathBuf,
    pub(super) deleted: bool,
    token: String,
    initial_hash: Option<[u8; 32]>,
    ready: bool,
}
impl Receipt {
    pub(super) fn create(dir: &SafeDirectory, token: &str, sd: *const std::ffi::c_void) -> io::Result<Self> {
        let path = dir.path.join(format!(".jenc-{token}.recovery"));
        wide(path.as_os_str())?;
        let file = relative_file(parent(dir)?, path.file_name().unwrap(), GENERIC_READ | GENERIC_WRITE | READ_CONTROL | DELETE,
            0, nt::FILE_CREATE, nt::FILE_NON_DIRECTORY_FILE, sd)?;
        Ok(Self { file, path, deleted: false, token: token.to_owned(), initial_hash: None, ready: false })
    }
    pub(super) fn initialize(&mut self, dir: &SafeDirectory, temporary: &File) -> io::Result<()> {
        check_owned_file(&self.file, dir)?;
        
        let initial = Initial {
            directory: Identity::of(parent(dir)?)?,
            receipt: Identity::of(&self.file)?,
            temporary: Identity::of(temporary)?,
            token: self.token.clone(),
        }.encode();
        self.file.write_all(MAGIC)?;
        frame(&mut self.file, &initial)?;
        self.initial_hash = Some(Sha256::digest(&initial).into());
        Ok(())
    }
    pub(super) fn ready(&mut self, name: &str, length: u64, hash: &[u8; 32]) -> io::Result<()> {
        if self.ready { return Err(invalid("duplicate ready record")); }
        let initial_hash = self.initial_hash.ok_or_else(|| invalid("missing initial receipt"))?;
        let mut out = b"JENC-READY-1".to_vec();
        out.extend(initial_hash);
        out.extend(length.to_le_bytes());
        out.extend(hash);
        out.extend((name.len() as u32).to_le_bytes());
        out.extend(name.as_bytes());
        Ready::decode(&out, &initial_hash, &self.token)?;
        frame(&mut self.file, &out)?;
        self.ready = true;
        Ok(())
    }
    pub(super) fn delete(&mut self) -> io::Result<()> {
        if !self.deleted {
            
            
            delete_handle(&self.file)?;
            self.deleted = true;
        }
        Ok(())
    }
}
fn open_owned(dir: &SafeDirectory, name: &str, modify: bool) -> io::Result<File> {
    let file = relative_file(parent(dir)?, OsStr::new(name),
        GENERIC_READ | READ_CONTROL | if modify { DELETE | GENERIC_WRITE } else { 0 },
        0, nt::FILE_OPEN, nt::FILE_NON_DIRECTORY_FILE, ptr::null())?;
    check_owned_file(&file, dir)?;
    Ok(file)
}
fn validate_binding(dir: &SafeDirectory, journal: &File, initial: &Initial, file: &File, published: bool) -> io::Result<()> {
    dir.check_anchors()?;
    check_owned_file(journal, dir)?;
    check_owned_file(file, dir)?;
    let current = Identity::of(file)?;
    // NTFS may tunnel the destination's creation time during rename, including
    // a process crash before preserve_creation can run. Only the already-final
    // read-only path permits this drift, and still requires full ready hash
    // verification before any action on the receipt. Even theoretical file-ID
    // reuse with identical verified bytes never authorizes changing that final.
    let matches = if published {
        (current.volume, current.high, current.low)
            == (initial.temporary.volume, initial.temporary.high, initial.temporary.low)
    } else { current == initial.temporary };
    if Identity::of(parent(dir)?)? != initial.directory || Identity::of(journal)? != initial.receipt
        || !matches {
        return Err(invalid("recovery identity or creation-time mismatch"));
    }
    Ok(())
}
fn verify(file: &mut File, ready: &Ready, progress: &mut impl FnMut(RecoveryProgress) -> io::Result<()>) -> io::Result<()> {
    if file.metadata()?.len() != ready.length { return Err(invalid("recovery length mismatch")); }
    file.seek(SeekFrom::Start(0))?;
    let mut hash = Sha256::new();
    let mut buffer = Zeroizing::new(vec![0u8; 131072]);
    let mut done = 0u64;
    loop {
        progress(RecoveryProgress { done, total: ready.length })?;
        let count = file.read(&mut buffer)?;
        if count == 0 { break; }
        done = done.checked_add(count as u64).ok_or_else(|| invalid("recovery length overflow"))?;
        if done > ready.length { return Err(invalid("recovery length mismatch")); }
        hash.update(&buffer[..count]);
    }
    let actual: [u8; 32] = hash.finalize().into();
    if done != ready.length || !bool::from(actual.ct_eq(&ready.hash)) {
        return Err(invalid("recovery SHA-256 mismatch"));
    }
    Ok(())
}
fn process(dir: &SafeDirectory, name: &str, action: RecoveryAction,
    progress: &mut impl FnMut(RecoveryProgress) -> io::Result<()>, entry: &mut RecoveryEntry) -> io::Result<()> {
    let token = token(name, ".recovery").ok_or_else(|| invalid("receipt name"))?;
    let mut journal = open_owned(dir, name, action != RecoveryAction::Inspect)?;
    if journal.metadata()?.len() > MAX_JOURNAL as u64 { return Err(invalid("oversized recovery journal")); }
    let mut bytes = Zeroizing::new(Vec::new());
    (&mut journal).take(MAX_JOURNAL as u64 + 1).read_to_end(&mut bytes)?;
    let mut input = Cursor(&bytes);
    if input.take(8)? != MAGIC { return Err(invalid("recovery journal header")); }
    let initial_bytes = input.record()?;
    let initial = Initial::decode(&initial_bytes)?;
    if initial.token != token || initial.directory != Identity::of(parent(dir)?)? || initial.receipt != Identity::of(&journal)? {
        return Err(invalid("foreign recovery journal"));
    }
    let initial_hash = Sha256::digest(&initial_bytes).into();
    let ready = if input.0.is_empty() { None } else {
        Some(Ready::decode(&input.record()?, &initial_hash, &token)?)
    };
    input.end()?;
    let temporary = format!(".jenc-{token}.tmp");
    entry.temporary_path = Some(dir.path.join(&temporary));
    if let Some(ready) = &ready {
        entry.final_path = Some(dir.path.join(&ready.name));
    }
    let mut published = false;
    let mut file = match open_owned(dir, &temporary, action != RecoveryAction::Inspect) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound && ready.is_some() => {
            published = true;
            open_owned(dir, &ready.as_ref().unwrap().name, false)?
        }
        Err(e) => return Err(e),
    };
    validate_binding(dir, &journal, &initial, &file, published)?;
    // The identity-bound final file already exists, even if readback below is
    // interrupted or fails. Published does not imply that readback succeeded.
    if published {
        entry.status = RecoveryStatus::Published;
        entry.temporary_path = None;
    }
    if let Some(ready) = &ready {
        verify(&mut file, ready, progress)?;
        validate_binding(dir, &journal, &initial, &file, published)?;
        if published {
            entry.status = RecoveryStatus::Published;
            entry.temporary_path = None;
            entry.message = "Уже сохранённый файл проверен; файл оставлен на месте.".into();
            if action == RecoveryAction::FinishVerified {
                delete_handle(&journal)?;
            }
        } else if action == RecoveryAction::FinishVerified {
            validate_binding(dir, &journal, &initial, &file, false)?;
            let before = information(&file)?;
            rename_no_replace(&file, dir, OsStr::new(&ready.name))?;
            // From this point no error path deletes or rolls back the final file.
            entry.status = RecoveryStatus::Published;
            entry.temporary_path = None;
            entry.message = "Файл сохранён; завершается повторная проверка.".into();
            preserve_creation(&file, &before)?;
            file.sync_all()?;
            verify(&mut file, ready, progress)?;
            validate_binding(dir, &journal, &initial, &file, true)?;
            delete_handle(&journal)?;
            entry.status = RecoveryStatus::Recovered;
            entry.message = "Проверенный файл досохранён без перезаписи; запись восстановления удалена.".into();
        } else {
            entry.status = RecoveryStatus::Verified;
            entry.message = "Полностью проверенный временный файл готов к досохранению; изменений нет.".into();
        }
    } else if action == RecoveryAction::DiscardIncomplete {
        progress(RecoveryProgress { done: 0, total: 0 })?;
        validate_binding(dir, &journal, &initial, &file, false)?;
        delete_handle(&file)?;
        // Remove data first. A crash here may leave only a receipt, never an
        // untracked secret temporary caused by removing its receipt first.
        drop(file);
        entry.status = RecoveryStatus::Discarded;
        entry.temporary_path = None;
        delete_handle(&journal)?;
        entry.message = "Собственный незавершённый временный файл и запись восстановления удалены.".into();
    } else {
        entry.status = RecoveryStatus::Incomplete;
        entry.message = "Незавершённый собственный временный файл; подтверждения полного readback нет.".into();
    }
    Ok(())
}
/// Scan only the selected local NTFS directory. Inspect performs no writes.
/// Invalid, foreign, active, legacy and ready-to-publish files are never deleted
/// by DiscardIncomplete. FinishVerified never overwrites a destination.
/// Cancellation during an entry is reported as Failed (or Published for a bound final file)
/// and stops this scan, preserving the outcomes of earlier entries.
pub fn recover_directory(directory: &Path, action: RecoveryAction,
    progress: &mut impl FnMut(RecoveryProgress) -> io::Result<()>) -> io::Result<RecoveryReport> {
    let dir = SafeDirectory::open(directory)?;
    let mut report = RecoveryReport::default();
    let mut receipts = Vec::new();
    let mut temporaries = Vec::new();
    for item in std::fs::read_dir(directory)? {
        if let Err(error) = progress(RecoveryProgress { done: 0, total: 0 }) {
            if error.kind() == io::ErrorKind::Interrupted {
                report.interrupted = true;
                return Ok(report);
            }
            return Err(error);
        }
        let item = item?;
        let name = item.file_name();
        let Some(name) = name.to_str() else { continue };
        if token(name, ".recovery").is_some() || token(name, ".tree-recovery").is_some() { receipts.push(name.to_owned()); }
        else if token(name, ".tmp").is_some() || token(name, ".tree-tmp").is_some() { temporaries.push(name.to_owned()); }
        else if action == RecoveryAction::Inspect
            && Path::new(name).extension().and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("jenc") || e.eq_ignore_ascii_case("jkey")) {
            // Metadata only: never read a key or trust these names as owned or
            // complete. Reparse objects/directories are not file candidates.
            let metadata = item.metadata()?;
            if metadata.is_file() && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
                if report.saved_candidates.len() < MAX_SAVED_CANDIDATES {
                    report.saved_candidates.push(dir.path.join(name));
                } else { report.candidates_truncated = true; }
            }
        }
        if receipts.len() + temporaries.len() > MAX_ENTRIES { return Err(invalid("too many recovery candidates")); }
    }
    dir.check_anchors()?;
    report.saved_candidates.sort();
    receipts.sort();
    for name in &receipts {
        let mut entry = RecoveryEntry {
            receipt_path: dir.path.join(name), temporary_path: None, final_path: None,
            status: RecoveryStatus::Rejected, message: String::new(),
        };
        let error = progress(RecoveryProgress { done: 0, total: 0 })
            .and_then(|()| dir.check_anchors())
            .and_then(|()| if name.ends_with(".tree-recovery") {
                super::tree::recover_tree(&dir, name, action, progress, &mut entry)
            } else { process(&dir, name, action, progress, &mut entry) }).err();
        let interrupted = error.as_ref().is_some_and(|e| e.kind() == io::ErrorKind::Interrupted);
        if let Some(error) = error {
            report.has_errors = true;
            let published = entry.status == RecoveryStatus::Published;
            let discarded = entry.status == RecoveryStatus::Discarded;
            entry.status = if published { RecoveryStatus::Published }
                else if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32)
                    || error.raw_os_error() == Some(ERROR_LOCK_VIOLATION as i32) { RecoveryStatus::Busy }
                else if interrupted || entry.status == RecoveryStatus::Discarded { RecoveryStatus::Failed }
                else { RecoveryStatus::Rejected };
            entry.message = if published {
                format!("Файл уже сохранён и оставлен на месте; запись восстановления сохранена. Проверка/очистка не завершена: {error}")
            } else if discarded {
                format!("Незавершённый временный файл удалён; запись восстановления осталась: {error}")
            } else {
                format!("Действие не завершено; неподтверждённые файлы оставлены на месте: {error}")
            };
        }
        report.entries.push(entry);
        if interrupted {
            report.interrupted = true;
            return Ok(report);
        }
    }
    for name in temporaries {
        let tree = name.ends_with(".tree-tmp");
        let value = token(&name, if tree { ".tree-tmp" } else { ".tmp" }).unwrap();
        let receipt = format!(".jenc-{value}.{}", if tree { "tree-recovery" } else { "recovery" });
        if receipts.binary_search(&receipt).is_err() {
            if let Err(error) = progress(RecoveryProgress { done: 0, total: 0 }) {
                report.has_errors = true;
                report.entries.push(RecoveryEntry {
                    receipt_path: dir.path.join(&receipt),
                    temporary_path: Some(dir.path.join(name)), final_path: None,
                    status: RecoveryStatus::Failed, message: format!("Проверка остановлена: {error}"),
                });
                report.interrupted = error.kind() == io::ErrorKind::Interrupted;
                return Ok(report);
            }
            report.entries.push(RecoveryEntry {
                receipt_path: dir.path.join(receipt), temporary_path: Some(dir.path.join(name)), final_path: None,
                status: RecoveryStatus::Rejected,
                message: "Временный файл без подтверждённой записи операции; оставлен без изменений.".into(),
            });
            report.has_errors = true;
        }
    }
    Ok(report)
}


