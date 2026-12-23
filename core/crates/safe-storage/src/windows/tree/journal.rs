use super::*;
use zeroize::Zeroize;
const MAGIC:&[u8;8]=b"JPTRECV1";
const ENTROPY:&[u8]=b"JP-DEFENSE/windows/tree-recovery/v1";
const MAX_RECORD:usize=2*1024*1024;
const MAX_JOURNAL:usize=2*(MAX_RECORD+4)+8;
pub(super) struct Journal {
    file:File,
    pub(super) path:PathBuf,
    pub(super) deleted:bool,
    initial_hash:Option<[u8;32]>,
}
struct Initial {
    parent:Id,
    receipt:Id,
    root:Id,
    token:String,
    name:String,
    parent_owner:String,
    parent_dacl:String,
    entries:Vec<TreeEntry>,
    ids:Vec<Id>,
}
fn dpapi(data:&[u8],protect:bool)->io::Result<Zeroizing<Vec<u8>>> {
    if data.is_empty() || data.len()>MAX_RECORD {return Err(invalid("tree recovery record size"))}
    let input=CRYPT_INTEGER_BLOB {cbData:data.len() as u32,pbData:data.as_ptr().cast_mut()};
    let entropy=CRYPT_INTEGER_BLOB {cbData:ENTROPY.len() as u32,pbData:ENTROPY.as_ptr().cast_mut()};
    let mut output:CRYPT_INTEGER_BLOB=unsafe{mem::zeroed()};
    unsafe {
        ok(if protect {
            CryptProtectData(&input,ptr::null(),&entropy,ptr::null(),ptr::null(),CRYPTPROTECT_UI_FORBIDDEN,&mut output)
        } else {
            CryptUnprotectData(&input,ptr::null_mut(),&entropy,ptr::null(),ptr::null(),CRYPTPROTECT_UI_FORBIDDEN,&mut output)
        })?;
    }
    let _allocation=Local(output.pbData.cast());
    if output.pbData.is_null() || output.cbData==0 || output.cbData as usize>MAX_RECORD {return Err(invalid("tree DPAPI output size"))}
    let bytes=unsafe{std::slice::from_raw_parts_mut(output.pbData,output.cbData as usize)};
    let result=Zeroizing::new(bytes.to_vec()); bytes.zeroize(); Ok(result)
}
fn frame(file:&mut File,data:&[u8])->io::Result<()> {
    let encrypted=dpapi(data,true)?;
    file.write_all(&(encrypted.len() as u32).to_le_bytes())?;
    file.write_all(&encrypted)?;
    file.sync_all()
}
fn string(out:&mut Vec<u8>,value:&str) {
    out.extend((value.len() as u32).to_le_bytes()); out.extend(value.as_bytes());
}
fn id(out:&mut Vec<u8>,value:Id) {for v in value.0 {out.extend(v.to_le_bytes())}}
struct Cursor<'a>(&'a[u8]);
impl<'a> Cursor<'a> {
    fn take(&mut self,n:usize)->io::Result<&'a[u8]> {
        if n>self.0.len(){return Err(invalid("truncated tree journal"))}
        let (head,tail)=self.0.split_at(n);self.0=tail;Ok(head)
    }
    fn u32(&mut self)->io::Result<u32>{Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))}
    fn u64(&mut self)->io::Result<u64>{Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))}
    fn id(&mut self)->io::Result<Id>{Ok(Id([self.u32()?,self.u32()?,self.u32()?,self.u32()?,self.u32()?]))}
    fn string(&mut self,limit:usize)->io::Result<String>{
        let n=self.u32()? as usize;if n>limit{return Err(invalid("tree journal string size"))}
        Ok(std::str::from_utf8(self.take(n)?).map_err(|_|invalid("tree journal encoding"))?.to_owned())
    }
    fn record(&mut self)->io::Result<Zeroizing<Vec<u8>>>{
        let n=self.u32()? as usize;if n==0 || n>MAX_RECORD{return Err(invalid("tree frame size"))}
        dpapi(self.take(n)?,false)
    }
    fn end(&self)->io::Result<()>{if self.0.is_empty(){Ok(())}else{Err(invalid("tree journal trailing data"))}}
}
impl Initial {
    fn encode(&self)->Zeroizing<Vec<u8>> {
        let mut out=Zeroizing::new(b"JPTINIT1".to_vec());
        for value in [self.parent,self.receipt,self.root] {id(&mut out,value)}
        for value in [&self.token,&self.name,&self.parent_owner,&self.parent_dacl] {string(&mut out,value)}
        out.extend((self.entries.len() as u32).to_le_bytes());
        for (entry,value) in self.entries.iter().zip(&self.ids) {
            string(&mut out,&entry.path);out.push(u8::from(entry.directory));
            out.extend(entry.size.to_le_bytes());out.extend(entry.sha256);id(&mut out,*value);
        }
        out
    }
    fn decode(data:&[u8])->io::Result<Self> {
        let mut input=Cursor(data);
        if input.take(8)?!=b"JPTINIT1" {return Err(invalid("tree initial record"))}
        let parent=input.id()?;let receipt=input.id()?;let root=input.id()?;
        let token=input.string(32)?;let name=input.string(512)?;
        validate_name(&name)?;
        if !valid_token(&token) {return Err(invalid("tree token"))}
        if name.eq_ignore_ascii_case(&format!(".jenc-{token}.tree-tmp"))
            || name.eq_ignore_ascii_case(&format!(".jenc-{token}.tree-recovery")) {
            return Err(invalid("tree final name aliases internal object"));
        }
        let parent_owner=input.string(4096)?;let parent_dacl=input.string(65536)?;
        let count=input.u32()? as usize;
        if count>MAX_TREE_ENTRIES {return Err(invalid("tree count limit"))}
        let mut entries=Vec::new();let mut ids=Vec::new();
        for _ in 0..count {
            let path=input.string(1024)?;
            let directory=match input.take(1)?[0] {0=>false,1=>true,_=>return Err(invalid("tree kind"))};
            let size=input.u64()?;let sha256=input.take(32)?.try_into().unwrap();
            entries.push(TreeEntry {path,directory,size,sha256});ids.push(input.id()?);
        }
        input.end()?;validate_entries(&entries)?;
        Ok(Self {parent,receipt,root,token,name,parent_owner,parent_dacl,entries,ids})
    }
}
fn valid_token(token:&str)->bool {
    token.len()==32 && token.bytes().all(|b|b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
impl Journal {
    pub(super) fn create(dir:&SafeDirectory,token:&str,sd:*const std::ffi::c_void)->io::Result<Self> {
        let path=dir.path.join(format!(".jenc-{token}.tree-recovery"));
        wide(path.as_os_str())?;
        let file=relative_file(parent(dir)?,path.file_name().unwrap(),GENERIC_READ|GENERIC_WRITE|READ_CONTROL|DELETE,
            0,nt::FILE_CREATE,nt::FILE_NON_DIRECTORY_FILE,sd)?;
        Ok(Self {file,path,deleted:false,initial_hash:None})
    }
    pub(super) fn initialize(&mut self,dir:&SafeDirectory,root:&File,token:&str,name:&str,entries:&[TreeEntry],ids:&[Id])->io::Result<()> {
        owned(&self.file,false,dir)?;
        let initial=Initial {parent:Id::of(parent(dir)?)?,receipt:Id::of(&self.file)?,root:Id::of(root)?,
            token:token.into(),name:name.into(),parent_owner:recovery::owner_sid(parent(dir)?)?,
            parent_dacl:dacl_string(parent(dir)?)?,entries:entries.to_vec(),ids:ids.to_vec()}.encode();
        Initial::decode(&initial)?;
        self.file.write_all(MAGIC)?;frame(&mut self.file,&initial)?;
        self.initial_hash=Some(Sha256::digest(&initial).into());
        Ok(())
    }
    pub(super) fn ready(&mut self)->io::Result<()> {
        let mut bytes=Zeroizing::new(b"JPTREDY1".to_vec());
        bytes.extend(self.initial_hash.ok_or_else(||invalid("uninitialized tree journal"))?);
        frame(&mut self.file,&bytes)
    }
    pub(super) fn delete(&mut self)->io::Result<()> {
        if !self.deleted {recovery::delete_handle(&self.file)?;self.deleted=true}
        Ok(())
    }
}
fn binding(dir:&SafeDirectory,journal:&File,root:&File,initial:&Initial,published:bool)->io::Result<()> {
    dir.check_anchors()?;
    owned(journal,false,dir)?;owned(root,true,dir)?;
    let root_id=Id::of(root)?;
    if Id::of(parent(dir)?)? != initial.parent || Id::of(journal)? != initial.receipt
        || if published {!root_id.same_object(initial.root)}else{root_id!=initial.root}
        || recovery::owner_sid(parent(dir)?)? != initial.parent_owner
        || dacl_string(parent(dir)?)? != initial.parent_dacl {
        return Err(invalid("tree recovery binding mismatch"));
    }
    Ok(())
}
pub(in super::super) fn recover_tree(dir:&SafeDirectory,name:&str,action:RecoveryAction,
    progress:&mut impl FnMut(RecoveryProgress)->io::Result<()>,entry:&mut RecoveryEntry)->io::Result<()> {
    let token=name.strip_prefix(".jenc-").and_then(|s|s.strip_suffix(".tree-recovery")).ok_or_else(||invalid("tree receipt name"))?;
    if !valid_token(token){return Err(invalid("tree token"))}
    let mut journal=relative_file(parent(dir)?,OsStr::new(name),GENERIC_READ|READ_CONTROL|
        if action!=RecoveryAction::Inspect {DELETE|GENERIC_WRITE}else{0},
        0,nt::FILE_OPEN,nt::FILE_NON_DIRECTORY_FILE,ptr::null())?;
    owned(&journal,false,dir)?;
    if journal.metadata()?.len()>MAX_JOURNAL as u64 {return Err(invalid("tree journal size"))}
    let mut bytes=Zeroizing::new(Vec::new());
    (&mut journal).take(MAX_JOURNAL as u64+1).read_to_end(&mut bytes)?;
    let mut input=Cursor(&bytes);
    if input.take(8)?!=MAGIC {return Err(invalid("tree journal header"))}
    let initial_bytes=input.record()?;
    let initial=Initial::decode(&initial_bytes)?;
    if initial.token!=token || initial.parent!=Id::of(parent(dir)?)? || initial.receipt!=Id::of(&journal)? {
        return Err(invalid("foreign tree journal"));
    }
    let ready=if input.0.is_empty(){false}else{
        let record=input.record()?;
        let expected: [u8;32]=Sha256::digest(&initial_bytes).into();
        if record.len()!=40 || &record[..8]!=b"JPTREDY1" || !bool::from(record[8..].ct_eq(&expected)) {return Err(invalid("tree ready binding"))}
        true
    };
    input.end()?;
    let temporary=format!(".jenc-{token}.tree-tmp");
    entry.temporary_path=Some(dir.path.join(&temporary));
    entry.final_path=Some(dir.path.join(&initial.name));
    let access=GENERIC_READ|READ_CONTROL|if action!=RecoveryAction::Inspect {DELETE|GENERIC_WRITE}else{0};
    let mut published=false;
    let root=match relative_file(parent(dir)?,OsStr::new(&temporary),access,0,nt::FILE_OPEN,nt::FILE_DIRECTORY_FILE,ptr::null()) {
        Ok(root)=>root,
        Err(e) if e.kind()==io::ErrorKind::NotFound && ready=>{
            published=true;
            relative_file(parent(dir)?,OsStr::new(&initial.name),GENERIC_READ|READ_CONTROL,
                0,nt::FILE_OPEN,nt::FILE_DIRECTORY_FILE,ptr::null())?
        },
        Err(e)=>return Err(e)
    };
    binding(dir,&journal,&root,&initial,published)?;
    if published {
        // An identity-bound final root already exists. Even an interrupted
        // subsequent readback must report that it is preserved.
        entry.status=RecoveryStatus::Published;
        entry.temporary_path=None;
    }
    let total=initial.entries.iter().try_fold(0u64,|sum,e|sum.checked_add(e.size).ok_or_else(||invalid("tree size overflow")))?;
    let mut nodes=open_nodes(dir,&root,&initial.entries,action!=RecoveryAction::Inspect && !published,
        &mut ||progress(RecoveryProgress {done:0,total}))?;
    let mut verify=|nodes:&mut[Option<File>],published:bool|verify_nodes(dir,&root,&initial.entries,&initial.ids,nodes,
        ready,published,&mut |step|match step {
            VerificationProgress::Reading {done,total,..}=>progress(RecoveryProgress {done,total}),
            VerificationProgress::BeforePublish=>Ok(())
        });
    verify(&mut nodes,published)?;
    binding(dir,&journal,&root,&initial,published)?;
    if published {
        entry.status=RecoveryStatus::Published;
        entry.temporary_path=None;
        entry.message="Уже сохранённая папка проверена и оставлена на месте.".into();
        if action==RecoveryAction::FinishVerified {recovery::delete_handle(&journal)?}
    } else if ready && action==RecoveryAction::FinishVerified {
        nodes.iter_mut().for_each(|node|*node=None);
        let before=information(&root)?;
        recovery::rename_no_replace(&root,dir,OsStr::new(&initial.name))?;
        entry.status=RecoveryStatus::Published;
        entry.temporary_path=None;
        entry.message="Папка сохранена; завершается повторная проверка.".into();
        recovery::preserve_creation(&root,&before)?;root.sync_all()?;
        drop(verify);
        nodes=open_nodes(dir,&root,&initial.entries,false,&mut ||progress(RecoveryProgress {done:0,total}))?;
        let mut verify=|nodes:&mut[Option<File>],published:bool|verify_nodes(dir,&root,&initial.entries,&initial.ids,nodes,
            true,published,&mut |step|match step {
                VerificationProgress::Reading {done,total,..}=>progress(RecoveryProgress {done,total}),
                VerificationProgress::BeforePublish=>Ok(())
            });
        verify(&mut nodes,true)?;
        binding(dir,&journal,&root,&initial,true)?;
        recovery::delete_handle(&journal)?;
        entry.status=RecoveryStatus::Recovered;
        entry.message="Проверенная папка досохранена без перезаписи.".into();
    } else if ready {
        entry.status=RecoveryStatus::Verified;
        entry.message="Проверенная временная папка готова к досохранению; изменений нет.".into();
    } else if action==RecoveryAction::DiscardIncomplete {
        progress(RecoveryProgress {done:0,total:0})?;
        binding(dir,&journal,&root,&initial,false)?;
        for file in nodes.iter_mut().rev() {
            progress(RecoveryProgress {done:0,total:0})?;
            recovery::delete_handle(file.as_ref().ok_or_else(||invalid("missing tree node"))?)?;
            *file=None;
        }
        progress(RecoveryProgress {done:0,total:0})?;
        recovery::delete_handle(&root)?;drop(root);
        entry.status=RecoveryStatus::Discarded;
        entry.temporary_path=None;
        recovery::delete_handle(&journal)?;
        entry.message="Собственная незавершённая папка и запись восстановления удалены.".into();
    } else {
        entry.status=RecoveryStatus::Incomplete;
        entry.message="Незавершённая собственная папка; полного подтверждения readback нет.".into();
    }
    Ok(())
}
