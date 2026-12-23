//! Handle-relative Windows folder transactions; no recursive path deletion.
use super::*;
use std::collections::{BTreeMap, BTreeSet};
mod journal;
pub(super) use journal::recover_tree;
pub const MAX_TREE_ENTRIES: usize = 1000;
pub const MAX_TREE_DEPTH: usize = 16;
const MAX_METADATA: usize = 1024 * 1024;

#[derive(Clone)]
pub struct TreeEntry {
    pub path: String,
    pub directory: bool,
    pub size: u64,
    pub sha256: [u8; 32],
}
pub struct TreeSourceEntry {
    pub path: String,
    pub directory: bool,
    pub size: u64,
    pub file: Option<File>,
}
pub struct TreeSource {
    pub root_name: String,
    pub entries: Vec<TreeSourceEntry>,
    root: SafeDirectory,
    nodes: Vec<SourceNode>,
}
struct SourceNode {
    path: String,
    directory: bool,
    size: u64,
    file: File,
    id: Id,
}
#[derive(Clone, Copy, Eq, PartialEq)]
struct Id([u32; 5]);
impl Id {
    fn of(file: &File) -> io::Result<Self> {
        let i=information(file)?;
        Ok(Self([i.dwVolumeSerialNumber,i.nFileIndexHigh,i.nFileIndexLow,
            i.ftCreationTime.dwHighDateTime,i.ftCreationTime.dwLowDateTime]))
    }
    fn same_object(self, other:Self) -> bool { self.0[..3]==other.0[..3] }
}
fn parent(dir:&SafeDirectory)->io::Result<&File> {
    dir._ancestors.last().ok_or_else(||invalid("missing directory"))
}
fn cancelled()->io::Error { io::ErrorKind::Interrupted.into() }
fn poll(progress:&mut dyn FnMut()->bool)->io::Result<()> {
    if progress(){Ok(())}else{Err(cancelled())}
}
fn leaf(path:&str)->&str { path.rsplit('/').next().unwrap_or(path) }
fn parent_name(path:&str)->&str { path.rsplit_once('/').map_or("",|(p,_)|p) }
#[link(name="kernel32")]
unsafe extern "system" {
    fn CompareStringOrdinal(left:*const u16,left_count:i32,right:*const u16,right_count:i32,ignore_case:i32)->i32;
}
fn reject_aliases(names:&[String])->io::Result<()> {
    let wide:Vec<Vec<u16>>=names.iter().map(|name|name.encode_utf16().collect()).collect();
    for (index,name) in wide.iter().enumerate() {
        for previous in &wide[..index] {
            // The bounded paths fit i32. Use the actual Windows ordinal table,
            // which matches the restore parser even on case-sensitive NTFS.
            let result=unsafe{CompareStringOrdinal(name.as_ptr(),name.len() as i32,
                previous.as_ptr(),previous.len() as i32,1)};
            if result==0 {return Err(io::Error::last_os_error())}
            if result==2 {return Err(invalid("case-insensitive tree name collision"))}
        }
    }
    Ok(())
}
fn check_kind(file:&File,directory:bool)->io::Result<()> {
    let info=information(file)?;
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) != directory
        || (!directory && info.nNumberOfLinks != 1) {
        return Err(invalid("tree requires ordinary non-reparse single-link objects"));
    }
    no_streams(file)
}
fn owned(file:&File,directory:bool,dir:&SafeDirectory)->io::Result<()> {
    check_kind(file,directory)?;
    check_dacl(file,&dir.sddl)?;
    if recovery::owner_sid(file)? != current_sid()? {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied,"tree owner mismatch"));
    }
    Ok(())
}
/// One bounded native query; an excessive or malformed list is rejected.
fn no_streams(file:&File)->io::Result<()> {
    let mut backing=vec![0u64;8192];
    let mut ios:IO_STATUS_BLOCK=unsafe{mem::zeroed()};
    unsafe { nt_ok(nt::NtQueryInformationFile(as_handle(file),&mut ios,backing.as_mut_ptr().cast(),
        (backing.len()*8) as u32,nt::FileStreamInformation))?; }
    let length=ios.Information;
    if length>backing.len()*8 {return Err(invalid("stream list size"))}
    let bytes=unsafe{std::slice::from_raw_parts(backing.as_ptr().cast::<u8>(),length)};
    let mut at=0usize;
    while at<length {
        if length-at<24 {return Err(invalid("stream information"))}
        let next=u32::from_le_bytes(bytes[at..at+4].try_into().unwrap()) as usize;
        let n=u32::from_le_bytes(bytes[at+4..at+8].try_into().unwrap()) as usize;
        if n%2!=0 || n>length-at-24 {return Err(invalid("stream name size"))}
        let name:Vec<u16>=bytes[at+24..at+24+n].chunks_exact(2).map(|b|u16::from_le_bytes([b[0],b[1]])).collect();
        if name != "::$DATA".encode_utf16().collect::<Vec<_>>() {return Err(invalid("named NTFS streams are not supported"))}
        if next==0 {break}
        if next<24+n || next%8!=0 || next>length-at {return Err(invalid("stream information offset"))}
        at+=next;
    }
    Ok(())
}
fn names(file:&File)->io::Result<Vec<String>> {
    check_kind(file,true)?;
    let mut result=Vec::new();
    let mut backing=vec![0u64;8192];
    let mut first=true;
    loop {
        let mut ios:IO_STATUS_BLOCK=unsafe{mem::zeroed()};
        let status=unsafe{nt::NtQueryDirectoryFile(as_handle(file),ptr::null_mut(),None,ptr::null(),
            &mut ios,backing.as_mut_ptr().cast(),(backing.len()*8) as u32,
            nt::FileNamesInformation,0,ptr::null(),u8::from(first))};
        first=false;
        if status as u32==0x80000006 {break} // STATUS_NO_MORE_FILES
        nt_ok(status)?;
        let length=ios.Information;
        if length==0 || length>backing.len()*8 {return Err(invalid("directory information size"))}
        let bytes=unsafe{std::slice::from_raw_parts(backing.as_ptr().cast::<u8>(),length)};
        let mut at=0usize;
        loop {
            if length-at<12 {return Err(invalid("directory information"))}
            let next=u32::from_le_bytes(bytes[at..at+4].try_into().unwrap()) as usize;
            let n=u32::from_le_bytes(bytes[at+8..at+12].try_into().unwrap()) as usize;
            if n%2!=0 || n>length-at-12 {return Err(invalid("directory name size"))}
            let w:Vec<u16>=bytes[at+12..at+12+n].chunks_exact(2).map(|b|u16::from_le_bytes([b[0],b[1]])).collect();
            let name=String::from_utf16(&w).map_err(|_|invalid("non-Unicode tree name"))?;
            if name!="." && name!=".." {
                validate_name(&name)?;
                result.push(name);
                if result.len()>MAX_TREE_ENTRIES {return Err(invalid("too many directory entries"))}
            }
            if next==0 {break}
            if next<12+n || next%4!=0 || next>length-at {return Err(invalid("directory information offset"))}
            at+=next;
        }
    }
    result.sort();
    if result.windows(2).any(|w|w[0]==w[1]) {return Err(invalid("duplicate directory entry"))}
    reject_aliases(&result)?;
    Ok(result)
}
fn validate_entries(entries:&[TreeEntry])->io::Result<()> {
    if entries.len()>MAX_TREE_ENTRIES {return Err(invalid("too many tree entries"))}
    let mut seen=BTreeMap::new();
    let mut total=0usize;
    for e in entries {
        if e.path.is_empty() || e.path.len()>1024 || e.path.split('/').count()>MAX_TREE_DEPTH {return Err(invalid("tree path limit"))}
        for component in e.path.split('/') {validate_name(component)?}
        total=total.checked_add(e.path.len()+43).ok_or_else(||invalid("tree metadata overflow"))?;
        if total>MAX_METADATA {return Err(invalid("tree metadata limit"))}
        if e.directory && (e.size!=0 || e.sha256!=[0;32]) {return Err(invalid("directory metadata"))}
        let p=parent_name(&e.path);
        if !p.is_empty() && seen.get(p)!=Some(&true) {return Err(invalid("tree parent missing"))}
        if seen.insert(e.path.as_str(),e.directory).is_some() {return Err(invalid("duplicate tree entry"))}
    }
    reject_aliases(&entries.iter().map(|e|e.path.clone()).collect::<Vec<_>>())?;
    Ok(())
}
impl TreeSource {
    /// Metadata only; no file contents or open handles are retained by the stamp.
    pub fn fingerprint(&self)->io::Result<[u8;32]> {
        self.verify_unchanged(&mut ||true)?;
        let mut hash=Sha256::new();
        hash.update(b"JENC tree metadata\0v1");
        hash.update((self.root_name.len() as u64).to_le_bytes());
        hash.update(self.root_name.as_bytes());
        hash.update(input_fingerprint(parent(&self.root)?)?);
        hash.update((self.nodes.len() as u64).to_le_bytes());
        for node in &self.nodes {
            hash.update((node.path.len() as u64).to_le_bytes());
            hash.update(node.path.as_bytes());
            hash.update([u8::from(node.directory)]);
            hash.update(node.size.to_le_bytes());
            hash.update(input_fingerprint(&node.file)?);
        }
        self.verify_unchanged(&mut ||true)?;
        Ok(hash.finalize().into())
    }
    /// Root first, followed by the same deterministic entries used by the source reader.
    pub fn identities(&self)->io::Result<Vec<[u8;32]>> {
        self.verify_unchanged(&mut ||true)?;
        let mut identities=Vec::with_capacity(self.nodes.len()+1);
        identities.push(input_identity(parent(&self.root)?)?);
        for node in &self.nodes {identities.push(input_identity(&node.file)?)}
        self.verify_unchanged(&mut ||true)?;
        Ok(identities)
    }
    pub fn open(path:&Path,progress:&mut dyn FnMut()->bool)->io::Result<Self> {
        let root=SafeDirectory::open(path)?;
        let root_name=path.file_name().and_then(OsStr::to_str).ok_or_else(||invalid("tree root name"))?.to_owned();
        validate_name(&root_name)?;
        let mut source=Self {root_name,entries:Vec::new(),root,nodes:Vec::new()};
        let root_handle=parent(&source.root)?.try_clone()?;
        source.walk(&root_handle,"",progress)?;
        source.verify_unchanged(progress)?;
        Ok(source)
    }
    fn walk(&mut self,dir:&File,prefix:&str,progress:&mut dyn FnMut()->bool)->io::Result<()> {
        poll(progress)?;
        for name in names(dir)? {
            poll(progress)?;
            if self.nodes.len()>=MAX_TREE_ENTRIES {return Err(invalid("too many tree entries"))}
            let path=if prefix.is_empty(){name.clone()}else{format!("{prefix}/{name}")};
            if path.len()>1024 || path.split('/').count()>MAX_TREE_DEPTH {return Err(invalid("tree path limit"))}
            wide(self.root.path.join(path.replace('/',"\\")).as_os_str())?;
            let file=relative_file(dir,OsStr::new(&name),GENERIC_READ|READ_CONTROL,FILE_SHARE_READ,
                nt::FILE_OPEN,0,ptr::null())?;
            let directory=information(&file)?.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY!=0;
            check_kind(&file,directory)?;
            let size=if directory{0}else{file.metadata()?.len()};
            self.entries.push(TreeSourceEntry {path:path.clone(),directory,size,file:if directory{None}else{Some(file.try_clone()?)}});
            let id=Id::of(&file)?;
            let next=directory.then(||file.try_clone()).transpose()?;
            self.nodes.push(SourceNode {path:path.clone(),directory,size,file,id});
            if let Some(child)=next {self.walk(&child,&path,progress)?}
        }
        Ok(())
    }
    pub fn ensure_output_outside(&self,path:&Path)->io::Result<()> {
        let output=SafeDirectory::open(path)?;
        let root=Id::of(parent(&self.root)?)?;
        for handle in &output._ancestors {
            if Id::of(handle)?.same_object(root) {return Err(invalid("output must be outside source tree"))}
        }
        Ok(())
    }
    pub fn verify_unchanged(&self,progress:&mut dyn FnMut()->bool)->io::Result<()> {
        poll(progress)?;
        self.root.check_anchors()?;
        self.check_inventory(parent(&self.root)?,"")?;
        for node in &self.nodes {
            poll(progress)?;
            check_kind(&node.file,node.directory)?;
            if Id::of(&node.file)? != node.id || (!node.directory && node.file.metadata()?.len()!=node.size) {
                return Err(invalid("source changed"));
            }
            if node.directory {self.check_inventory(&node.file,&node.path)?}
        }
        Ok(())
    }
    fn check_inventory(&self,dir:&File,path:&str)->io::Result<()> {
        let actual=names(dir)?;
        let mut expected:Vec<_>=self.nodes.iter().filter(|n|parent_name(&n.path)==path).map(|n|leaf(&n.path).to_owned()).collect();
        expected.sort();
        if expected!=actual {return Err(invalid("source inventory changed"))}
        Ok(())
    }
}

pub struct TreePending<'a> {
    directory:&'a SafeDirectory,
    root:Option<File>,
    nodes:Vec<Option<File>>,
    ids:Vec<Id>,
    root_id:Option<Id>,
    entries:Vec<TreeEntry>,
    written:Vec<u64>,
    temporary_path:PathBuf,
    final_path:PathBuf,
    journal:Option<journal::Journal>,
    published:bool,
    inactive:bool,
}
impl SafeDirectory {
    pub fn begin_tree(&self,root_name:&str,entries:&[TreeEntry])->Result<TreePending<'_>,StorageError> {
        self.begin_tree_with_progress(root_name,entries,&mut ||true)
    }
    pub fn begin_tree_with_progress(&self,root_name:&str,entries:&[TreeEntry],progress:&mut dyn FnMut()->bool)->Result<TreePending<'_>,StorageError> {
        self.check_anchors()?;
        poll(progress)?;
        validate_name(root_name)?;
        validate_entries(entries)?;
        let final_path=self.path.join(root_name);
        wide(final_path.as_os_str())?;
        let sd_text=wide(OsStr::new(&format!("O:{}{}",current_sid()?,self.sddl)))?;
        let mut sd=ptr::null_mut();
        unsafe{ok(ConvertStringSecurityDescriptorToSecurityDescriptorW(sd_text.as_ptr(),1,&mut sd,ptr::null_mut()))?}
        let _sd=Local(sd);
        let mut random=[0u8;16];
        unsafe{nt_ok(BCryptGenRandom(ptr::null_mut(),random.as_mut_ptr(),16,BCRYPT_USE_SYSTEM_PREFERRED_RNG))?}
        let token:String=random.iter().map(|b|format!("{b:02x}")).collect();
        let temporary_path=self.path.join(format!(".jenc-{token}.tree-tmp"));
        wide(temporary_path.as_os_str())?;
        for e in entries {
            wide(temporary_path.join(e.path.replace('/',"\\")).as_os_str())?;
            wide(final_path.join(e.path.replace('/',"\\")).as_os_str())?;
        }
        let root=relative_file(parent(self)?,temporary_path.file_name().unwrap(),
            GENERIC_READ|GENERIC_WRITE|READ_CONTROL|DELETE,0,nt::FILE_CREATE,nt::FILE_DIRECTORY_FILE,sd)?;
        let mut pending=TreePending {directory:self,root:Some(root),nodes:Vec::new(),ids:Vec::new(),
            root_id:None,entries:entries.to_vec(),written:vec![0;entries.len()],temporary_path,final_path,
            journal:None,published:false,inactive:false};
        let initialized=(||->io::Result<()> {
            owned(pending.root.as_ref().unwrap(),true,self)?;
            pending.root_id=Some(Id::of(pending.root.as_ref().unwrap())?);
            for e in entries {
                poll(progress)?;
                let p=parent_name(&e.path);
                let parent_handle=if p.is_empty(){pending.root.as_ref().unwrap()}else{
                    let index=entries.iter().position(|n|n.path==p).ok_or_else(||invalid("tree parent"))?;
                    pending.nodes.get(index).and_then(Option::as_ref).ok_or_else(||invalid("tree parent handle"))?
                };
                let file=relative_file(parent_handle,OsStr::new(leaf(&e.path)),
                    GENERIC_READ|GENERIC_WRITE|READ_CONTROL|DELETE,0,nt::FILE_CREATE,
                    if e.directory{nt::FILE_DIRECTORY_FILE}else{nt::FILE_NON_DIRECTORY_FILE},sd)?;
                pending.nodes.push(Some(file));
                let node=pending.nodes.last().unwrap().as_ref().unwrap();
                owned(node,e.directory,self)?;
                pending.ids.push(Id::of(node)?);
            }
            poll(progress)?;
            pending.journal=Some(journal::Journal::create(self,&token,sd)?);
            pending.journal.as_mut().unwrap().initialize(self,pending.root.as_ref().unwrap(),
                &token,root_name,entries,&pending.ids)?;
            poll(progress)?;
            self.check_anchors()?;
            Ok(())
        })();
        if let Err(cause)=initialized {return Err(pending.failure(cause))}
        Ok(pending)
    }
}
impl TreePending<'_> {
    pub fn append(&mut self,index:usize,bytes:&[u8])->Result<(),StorageError> {
        let result=(||->io::Result<()> {
            if self.inactive || self.published || self.journal.is_none() {return Err(invalid("inactive tree"))}
            let e=self.entries.get(index).ok_or_else(||invalid("tree entry index"))?;
            if e.directory {return Err(invalid("cannot append to directory"))}
            let n=self.written[index].checked_add(bytes.len() as u64).ok_or_else(||invalid("tree file size"))?;
            if n>e.size {return Err(invalid("tree file exceeds manifest"))}
            self.nodes[index].as_mut().ok_or_else(||invalid("missing tree handle"))?.write_all(bytes)?;
            self.written[index]=n;
            Ok(())
        })();
        result.map_err(|cause|self.failure(cause))
    }
    pub fn abort(mut self)->Result<(),StorageError> {
        self.cleanup().map_err(|cause|self.failure(cause))
    }
    fn verify(&mut self,hashes:bool,progress:&mut impl FnMut(VerificationProgress)->io::Result<()>)->io::Result<()> {
        self.directory.check_anchors()?;
        owned(self.root.as_ref().ok_or_else(||invalid("tree root"))?,true,self.directory)?;
        if Id::of(self.root.as_ref().unwrap())? != self.root_id.ok_or_else(||invalid("root identity"))? {return Err(invalid("root changed"))}
        verify_nodes(self.directory,self.root.as_ref().unwrap(),&self.entries,&self.ids,&mut self.nodes,
            hashes,self.published,progress)
    }
    fn cleanup(&mut self)->io::Result<()> {
        if self.published || self.inactive {return Ok(())}
        self.directory.check_anchors()?;
        if let (Some(root),Some(expected))=(&self.root,self.root_id) {
            // Child verification alone cannot authorize deleting a root whose
            // protection or captured identity changed. Check before any delete,
            // including cleanup of a partially initialized empty prefix.
            owned(root,true,self.directory)?;
            if Id::of(root)?!=expected {return Err(invalid("root changed before cleanup"))}
        }
        if self.nodes.len()==self.entries.len() && self.nodes.iter().all(Option::is_none) {
            self.nodes=open_nodes(self.directory,self.root.as_ref().ok_or_else(||invalid("tree root"))?,&self.entries,true,&mut ||Ok(()))?;
        }
        // A failed initialization can only have created an empty prefix.
        if self.root_id.is_some() && self.ids.len()==self.nodes.len() {
            let count=self.nodes.len();
            verify_nodes(self.directory,self.root.as_ref().ok_or_else(||invalid("tree root"))?,
                &self.entries[..count],&self.ids,&mut self.nodes,false,false,&mut |_|Ok(()))?;
        }
        for node in self.nodes.iter_mut().rev() {
            if let Some(file)=node.as_ref() {recovery::delete_handle(file)?}
            *node=None;
        }
        if let Some(root)=&self.root {recovery::delete_handle(root)?}
        self.root=None;
        if let Some(journal)=&mut self.journal {journal.delete()?}
        self.inactive=true;
        Ok(())
    }
    fn failure(&mut self,cause:io::Error)->StorageError {
        let cleanup_error=if self.published{None}else{self.cleanup().err()};
        self.inactive=true; // A failed cleanup must not be silently retried by Drop.
        StorageError {
            published_path:self.published.then(||self.final_path.clone()),
            residual_path:if self.published {
                self.journal.as_ref().filter(|j|!j.deleted).map(|j|j.path.clone())
            }else if cleanup_error.is_some() {
                Some(if self.root.is_some(){self.temporary_path.clone()}else{
                    self.journal.as_ref().map_or_else(||self.temporary_path.clone(),|j|j.path.clone())
                })
            }else{None},cleanup_error,cause
        }
    }
    pub fn finish_with_progress(mut self,mut progress:impl FnMut(VerificationProgress)->io::Result<()>)->Result<PathBuf,StorageError> {
        let result=(||->io::Result<PathBuf> {
            if self.inactive {return Err(invalid("inactive tree"))}
            for (e,written) in self.entries.iter().zip(&self.written) {
                if !e.directory && e.size!=*written {return Err(invalid("tree file incomplete"))}
            }
            let total=self.entries.iter().try_fold(0u64,|sum,e|sum.checked_add(e.size).ok_or_else(||invalid("tree size overflow")))?;
            for node in &self.nodes {
                progress(VerificationProgress::Reading {done:0,total,published:false})?;
                node.as_ref().unwrap().sync_all()?;
            }
            self.verify(true,&mut progress)?;
            self.journal.as_mut().ok_or_else(||invalid("tree journal"))?.ready()?;
            progress(VerificationProgress::BeforePublish)?;
            self.verify(false,&mut |_|Ok(()))?;
            self.nodes.iter_mut().for_each(|n|*n=None);
            let root=self.root.as_ref().unwrap();
            let before=information(root)?;
            recovery::rename_no_replace(root,self.directory,self.final_path.file_name().unwrap())?;
            self.published=true;
            recovery::preserve_creation(root,&before)?;
            root.sync_all()?;
            self.nodes=open_nodes(self.directory,root,&self.entries,false,&mut ||
                progress(VerificationProgress::Reading {done:0,total,published:true}))?;
            self.verify(true,&mut progress)?;
            self.journal.as_mut().unwrap().delete()?;
            self.inactive=true;
            Ok(self.final_path.clone())
        })();
        result.map_err(|cause|self.failure(cause))
    }
}
impl Drop for TreePending<'_> {
    fn drop(&mut self) {if !self.inactive && !self.published {let _=self.cleanup();}}
}
fn open_nodes(dir:&SafeDirectory,root:&File,entries:&[TreeEntry],modify:bool,
    progress:&mut impl FnMut()->io::Result<()>)->io::Result<Vec<Option<File>>> {
    let mut result:Vec<Option<File>>=Vec::new();
    for e in entries {
        progress()?;
        let p=parent_name(&e.path);
        let parent=if p.is_empty(){root}else {
            let index=entries.iter().position(|x|x.path==p).ok_or_else(||invalid("node parent"))?;
            result.get(index).and_then(Option::as_ref).ok_or_else(||invalid("node parent handle"))?
        };
        let file=relative_file(parent,OsStr::new(leaf(&e.path)),GENERIC_READ|READ_CONTROL|if modify{DELETE|GENERIC_WRITE}else{0},
            0,nt::FILE_OPEN,if e.directory{nt::FILE_DIRECTORY_FILE}else{nt::FILE_NON_DIRECTORY_FILE},ptr::null())?;
        owned(&file,e.directory,dir)?;
        result.push(Some(file));
    }
    Ok(result)
}
fn verify_nodes(dir:&SafeDirectory,root:&File,entries:&[TreeEntry],ids:&[Id],nodes:&mut[Option<File>],
    hashes:bool,published:bool,progress:&mut impl FnMut(VerificationProgress)->io::Result<()>)->io::Result<()> {
    if entries.len()!=ids.len() || entries.len()!=nodes.len() {return Err(invalid("tree node count"))}
    let inventory=|file:&File,path:&str|->io::Result<()> {
        let expected:BTreeSet<_>=entries.iter().filter(|e|parent_name(&e.path)==path).map(|e|leaf(&e.path).to_owned()).collect();
        let actual:BTreeSet<_>=names(file)?.into_iter().collect();
        if actual!=expected {return Err(invalid("tree contains missing or unknown objects"))}
        Ok(())
    };
    inventory(root,"")?;
    let total=entries.iter().try_fold(0u64,|sum,e|sum.checked_add(e.size).ok_or_else(||invalid("tree size overflow")))?;
    let mut done=0u64;
    progress(VerificationProgress::Reading {done,total,published})?;
    let mut buffer=Zeroizing::new(vec![0u8;131072]);
    for ((e,id),node) in entries.iter().zip(ids).zip(nodes.iter_mut()) {
        progress(VerificationProgress::Reading {done,total,published})?;
        let file=node.as_mut().ok_or_else(||invalid("missing tree node"))?;
        owned(file,e.directory,dir)?;
        if Id::of(file)?!=*id {return Err(invalid("tree object identity changed"))}
        if e.directory {inventory(file,&e.path)?;continue}
        if !hashes {continue}
        if file.metadata()?.len()!=e.size {return Err(invalid("tree size mismatch"))}
        file.seek(SeekFrom::Start(0))?;
        let mut hash=Sha256::new();
        let mut count=0u64;
        loop {
            progress(VerificationProgress::Reading {done,total,published})?;
            let n=file.read(&mut buffer)?;
            if n==0 {break}
            count=count.checked_add(n as u64).ok_or_else(||invalid("tree length overflow"))?;
            if count>e.size {return Err(invalid("tree size mismatch"))}
            done+=n as u64;
            hash.update(&buffer[..n]);
        }
        let actual:[u8;32]=hash.finalize().into();
        if count!=e.size || !bool::from(actual.ct_eq(&e.sha256)) {return Err(invalid("tree readback mismatch"))}
    }
    Ok(())
}


