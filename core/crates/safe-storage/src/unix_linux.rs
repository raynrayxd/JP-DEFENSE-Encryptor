use super::*;
pub fn check_filesystem(file:&File)->io::Result<()> {
    let mut fs:libc::statfs=unsafe{std::mem::zeroed()}; ok(unsafe{libc::fstatfs(file.as_raw_fd(),&mut fs)})?;
    if ![0xef53,0x58465342,0x9123683e].contains(&(fs.f_type as u64)) {
        return Err(io::Error::new(io::ErrorKind::Unsupported,"local ext4/XFS/Btrfs required"));
    } Ok(())
}
pub fn check_acl(file:&File,directory:bool)->io::Result<()> {
    let attrs=if directory {vec![c"system.posix_acl_access",c"system.posix_acl_default"]}else{vec![c"system.posix_acl_access"]};
    for attr in attrs {
        let n=unsafe{libc::fgetxattr(file.as_raw_fd(),attr.as_ptr(),std::ptr::null_mut(),0)};
        if n>=0 {return Err(denied("extended/default ACL unsupported"));}
        let e=io::Error::last_os_error(); if e.raw_os_error()!=Some(libc::ENODATA){return Err(e);}
    } Ok(())
}
pub fn sync_file(file:&File)->io::Result<()> {file.sync_all()}
pub fn publish(from:&File,name:&CStr,to:&File,target:&CStr)->io::Result<()> {
    ok(unsafe{libc::renameat2(from.as_raw_fd(),name.as_ptr(),to.as_raw_fd(),target.as_ptr(),libc::RENAME_NOREPLACE)})
}
