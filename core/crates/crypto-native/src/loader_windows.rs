use jenc_core::{Error, Result};
use std::{os::windows::ffi::OsStrExt, path::Path, ptr};
use windows_sys::Win32::{Foundation::*, System::LibraryLoader::*};

pub struct Library(HMODULE);
impl Library {
    pub fn load(path: &Path) -> Result<Self> {
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        if !path.is_absolute() || wide[..wide.len() - 1].contains(&0) {
            return Err(Error::Crypto);
        }
        let handle = unsafe { LoadLibraryExW(wide.as_ptr(), ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if handle.is_null() { Err(Error::Crypto) } else { Ok(Self(handle)) }
    }
    /// Caller supplies the precise C ABI signature of a verified libsodium export.
    pub unsafe fn get<T: Copy>(&self, name: &[u8]) -> Result<T> {
        let f = GetProcAddress(self.0, name.as_ptr()).ok_or(Error::Crypto)?;
        if std::mem::size_of::<T>() != std::mem::size_of_val(&f) { return Err(Error::Crypto); }
        Ok(std::mem::transmute_copy(&f))
    }
}
impl Drop for Library {
    fn drop(&mut self) { unsafe { FreeLibrary(self.0); } }
}
