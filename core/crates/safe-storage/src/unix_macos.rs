use super::*;
use std::ffi::c_void;
// Apple Libc include/sys/acl.h: ACL_TYPE_EXTENDED=0x100, FIRST=0, NEXT=-1.
unsafe extern "C" {
    fn acl_get_fd_np(fd:libc::c_int,kind:libc::c_int)->*mut c_void;
    fn acl_valid(acl:*mut c_void)->libc::c_int;
    fn acl_get_entry(acl:*mut c_void,index:libc::c_int,entry:*mut *mut c_void)->libc::c_int;
    fn acl_get_tag_type(entry:*mut c_void,tag:*mut libc::c_int)->libc::c_int;
    fn acl_free(acl:*mut c_void)->libc::c_int;
}
struct Acl(*mut c_void);
impl Drop for Acl{fn drop(&mut self){unsafe{acl_free(self.0);}}}
pub fn check_acl(file:&File,_directory:bool)->io::Result<()> {
    let acl=Acl(unsafe{acl_get_fd_np(file.as_raw_fd(),0x100)});
    if acl.0.is_null(){return Err(io::Error::last_os_error());}
    ok(unsafe{acl_valid(acl.0)})?;
    let mut index=0;
    loop {
        let mut entry=std::ptr::null_mut();
        if unsafe{acl_get_entry(acl.0,index,&mut entry)}<0 {
            let e=io::Error::last_os_error();
            if e.raw_os_error()==Some(libc::EINVAL){break;} return Err(e);
        }
        let mut tag=0; ok(unsafe{acl_get_tag_type(entry,&mut tag)})?;
        // Deny-only entries cannot grant access; all allow/unknown entries fail closed.
        if tag!=2 {return Err(denied("ACL allow entries unsupported"));} index=-1;
    } Ok(())
}
pub fn check_filesystem(file:&File)->io::Result<()> {
    let mut fs:libc::statfs=unsafe{std::mem::zeroed()};ok(unsafe{libc::fstatfs(file.as_raw_fd(),&mut fs)})?;
    if unsafe{CStr::from_ptr(fs.f_fstypename.as_ptr())}.to_bytes()!=b"apfs" || fs.f_flags&(libc::MNT_LOCAL as u32)==0 {
        return Err(io::Error::new(io::ErrorKind::Unsupported,"local APFS required"));
    } Ok(())
}
pub fn sync_file(file:&File)->io::Result<()> {
    file.sync_all()?; ok(unsafe{libc::fcntl(file.as_raw_fd(),libc::F_FULLFSYNC)})
}
pub fn publish(from:&File,name:&CStr,to:&File,target:&CStr)->io::Result<()> {
    ok(unsafe{libc::renameatx_np(from.as_raw_fd(),name.as_ptr(),to.as_raw_fd(),target.as_ptr(),libc::RENAME_EXCL)})
}
