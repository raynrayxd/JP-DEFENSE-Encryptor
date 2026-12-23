use jenc_core::{Error, Result};
use std::path::Path;

pub struct Library(libloading::os::unix::Library);
impl Library {
    pub fn load(path: &Path) -> Result<Self> {
        if !path.is_absolute() { return Err(Error::Crypto); }
        // Absolute bundled path, eager resolution, local symbols. Library stays
        // alive through every stream via Api's Arc. Never search the cwd.
        unsafe { libloading::os::unix::Library::open(Some(path),
            libloading::os::unix::RTLD_NOW | libloading::os::unix::RTLD_LOCAL) }
            .map(Self).map_err(|_| Error::Crypto)
    }
    pub unsafe fn get<T: Copy>(&self, name: &[u8]) -> Result<T> {
        self.0.get::<T>(name).map(|s| *s).map_err(|_| Error::Crypto)
    }
}
