//! Version-checked libsodium primitives. Wire format and KDF composition stay in jenc-core.
mod guarded_buffer;
mod wiping_allocator;
pub use wiping_allocator::WipingAllocator;
use jenc_core::{Crypto, Error, Result, Stream};
use std::{
    ffi::{c_char, CStr},
    path::Path,
    sync::Arc,
};
use zeroize::Zeroize;
#[cfg(windows)]
#[path = "loader_windows.rs"]
mod loader;
#[cfg(unix)]
#[path = "loader_unix.rs"]
mod loader;
use guarded_buffer::{Free, GuardedBuffer, Malloc, MemoryApi, Memzero, Mlock};
use loader::Library;
type Init = unsafe extern "C" fn() -> i32;
type Size = unsafe extern "C" fn() -> usize;
type Version = unsafe extern "C" fn() -> *const c_char;
type Random = unsafe extern "C" fn(*mut u8, usize);
type Argon = unsafe extern "C" fn(*mut u8, u64, *const u8, u64, *const u8, u64, usize, i32) -> i32;
type HkdfExtract = unsafe extern "C" fn(*mut u8, *const u8, usize, *const u8, usize) -> i32;
type HkdfExpand = unsafe extern "C" fn(*mut u8, usize, *const c_char, usize, *const u8) -> i32;
type InitPush = unsafe extern "C" fn(*mut u8, *mut u8, *const u8) -> i32;
type InitPull = unsafe extern "C" fn(*mut u8, *const u8, *const u8) -> i32;
type Push =
    unsafe extern "C" fn(*mut u8, *mut u8, *mut u64, *const u8, u64, *const u8, u64, u8) -> i32;
type Pull = unsafe extern "C" fn(
    *mut u8,
    *mut u8,
    *mut u64,
    *mut u8,
    *const u8,
    u64,
    *const u8,
    u64,
) -> i32;
struct Api {
    _library: Library,
    random: Random,
    argon: Argon,
    hkdf_extract: HkdfExtract,
    hkdf_expand: HkdfExpand,
    memory: MemoryApi,
    init_push: InitPush,
    init_pull: InitPull,
    push: Push,
    pull: Pull,
}
pub struct NativeCrypto(Arc<Api>);
macro_rules! symbol {
    ($h:expr,$name:literal,$ty:ty) => {{
        unsafe { $h.get::<$ty>(concat!($name, "\0").as_bytes()) }?
    }};
}
impl NativeCrypto {
    pub fn load(path: &Path) -> Result<Self> {
        if !path.is_absolute() {
            return Err(Error::Crypto);
        }
        let library = Library::load(path)?;
        let handle = &library;
        let init = symbol!(handle, "sodium_init", Init);
        let version = symbol!(handle, "sodium_version_string", Version);
        if unsafe { init() } < 0 || unsafe { CStr::from_ptr(version()) }.to_bytes() != b"1.0.22" {
            return Err(Error::Crypto);
        }
        for (actual, want) in [
            (
                {
                    let f = symbol!(handle, "crypto_kdf_hkdf_sha256_keybytes", Size);
                    unsafe { f() }
                },
                32,
            ),
            (
                {
                    let f = symbol!(
                        handle,
                        "crypto_secretstream_xchacha20poly1305_statebytes",
                        Size
                    );
                    unsafe { f() }
                },
                52,
            ),
            (
                {
                    let f = symbol!(
                        handle,
                        "crypto_secretstream_xchacha20poly1305_keybytes",
                        Size
                    );
                    unsafe { f() }
                },
                32,
            ),
            (
                {
                    let f = symbol!(
                        handle,
                        "crypto_secretstream_xchacha20poly1305_headerbytes",
                        Size
                    );
                    unsafe { f() }
                },
                24,
            ),
            (
                {
                    let f = symbol!(handle, "crypto_secretstream_xchacha20poly1305_abytes", Size);
                    unsafe { f() }
                },
                17,
            ),
        ] {
            if actual != want {
                return Err(Error::Crypto);
            }
        }
        Ok(Self(Arc::new(Api {
            random: symbol!(handle, "randombytes_buf", Random),
            argon: symbol!(handle, "crypto_pwhash", Argon),
            hkdf_extract: symbol!(handle, "crypto_kdf_hkdf_sha256_extract", HkdfExtract),
            hkdf_expand: symbol!(handle, "crypto_kdf_hkdf_sha256_expand", HkdfExpand),
            memory: MemoryApi {
                malloc: symbol!(handle, "sodium_malloc", Malloc),
                mlock: symbol!(handle, "sodium_mlock", Mlock),
                memzero: symbol!(handle, "sodium_memzero", Memzero),
                free: symbol!(handle, "sodium_free", Free),
            },
            init_push: symbol!(
                handle,
                "crypto_secretstream_xchacha20poly1305_init_push",
                InitPush
            ),
            init_pull: symbol!(
                handle,
                "crypto_secretstream_xchacha20poly1305_init_pull",
                InitPull
            ),
            push: symbol!(handle, "crypto_secretstream_xchacha20poly1305_push", Push),
            pull: symbol!(handle, "crypto_secretstream_xchacha20poly1305_pull", Pull),
            _library: library,
        })))
    }
}
// libsodium returns allocations at a page end: round its 52-byte state up to 64
// to preserve alignment. GuardedBuffer checks locking, wipes the entire block
// and retains the DLL through cleanup, including all initialization failures.
pub struct NativeStream {
    state: GuardedBuffer<Arc<Api>, 64>,
    api: Arc<Api>,
}
impl NativeStream {
    fn pointer(&mut self) -> *mut u8 {
        self.state.as_mut_ptr()
    }
}
impl Crypto for NativeCrypto {
    type State = NativeStream;
    fn random(&mut self, out: &mut [u8]) -> Result<()> {
        unsafe { (self.0.random)(out.as_mut_ptr(), out.len()) };
        Ok(())
    }
    fn hkdf_sha256(
        &mut self,
        salt: &[u8],
        ikm: &[u8],
        info: &[u8],
        out: &mut [u8; 32],
    ) -> Result<()> {
        out.zeroize();
        let mut prk = GuardedBuffer::<_, 32>::new(self.0.memory, self.0.clone())?;
        // libsodium 1.0.22's HKDF/HMAC primitives explicitly wipe their internal
        // states. Our PRK never returns by value through a Rust stack buffer.
        if unsafe {
            (self.0.hkdf_extract)(
                prk.as_mut_ptr(),
                salt.as_ptr(),
                salt.len(),
                ikm.as_ptr(),
                ikm.len(),
            )
        } != 0
        {
            return Err(Error::Crypto);
        }
        if unsafe {
            (self.0.hkdf_expand)(
                out.as_mut_ptr(),
                out.len(),
                info.as_ptr().cast(),
                info.len(),
                prk.as_mut_ptr(),
            )
        } != 0
        {
            out.zeroize();
            return Err(Error::Crypto);
        }
        Ok(())
    }
    fn argon2id(
        &mut self,
        password: &[u8],
        salt: &[u8; 16],
        memory: u32,
        out: &mut [u8; 32],
    ) -> Result<()> {
        // The caller may reuse this buffer. Never return an old or partial key
        // on validation/resource/FFI failure, even outside the Zeroizing core.
        out.zeroize();
        if ![65536, 262144].contains(&memory) || password.len() > 1024 {
            return Err(Error::Resources);
        }
        let bytes = (memory as usize)
            .checked_mul(1024)
            .ok_or(Error::Resources)?;
        if unsafe {
            (self.0.argon)(
                out.as_mut_ptr(),
                32,
                password.as_ptr(),
                password.len() as u64,
                salt.as_ptr(),
                3,
                bytes,
                2,
            )
        } != 0
        {
            out.zeroize();
            return Err(Error::Resources);
        }
        Ok(())
    }
    fn init_push(&mut self, key: &[u8; 32], header: &mut [u8; 24]) -> Result<NativeStream> {
        let mut s = NativeStream {
            state: GuardedBuffer::new(self.0.memory, self.0.clone())?,
            api: self.0.clone(),
        };
        if unsafe { (self.0.init_push)(s.pointer(), header.as_mut_ptr(), key.as_ptr()) } != 0 {
            return Err(Error::Crypto);
        }
        Ok(s)
    }
    fn init_pull(&mut self, key: &[u8; 32], header: &[u8; 24]) -> Result<NativeStream> {
        let mut s = NativeStream {
            state: GuardedBuffer::new(self.0.memory, self.0.clone())?,
            api: self.0.clone(),
        };
        if unsafe { (self.0.init_pull)(s.pointer(), header.as_ptr(), key.as_ptr()) } != 0 {
            return Err(Error::Authentication);
        }
        Ok(s)
    }
}
impl Stream for NativeStream {
    fn push(&mut self, msg: &[u8], ad: &[u8], tag: u8, out: &mut [u8]) -> Result<()> {
        if out.len() != msg.len() + 17 {
            return Err(Error::Resources);
        }
        let mut size = 0;
        if unsafe {
            (self.api.push)(
                self.pointer(),
                out.as_mut_ptr(),
                &mut size,
                msg.as_ptr(),
                msg.len() as u64,
                ad.as_ptr(),
                ad.len() as u64,
                tag,
            )
        } != 0
            || size != out.len() as u64
        {
            return Err(Error::Crypto);
        }
        Ok(())
    }
    fn pull(&mut self, cipher: &[u8], ad: &[u8], out: &mut [u8]) -> Result<u8> {
        if cipher.len() < 17 || out.len() != cipher.len() - 17 {
            out.zeroize();
            return Err(Error::Resources);
        }
        let mut size = 0;
        let mut tag = 0;
        if unsafe {
            (self.api.pull)(
                self.pointer(),
                out.as_mut_ptr(),
                &mut size,
                &mut tag,
                cipher.as_ptr(),
                cipher.len() as u64,
                ad.as_ptr(),
                ad.len() as u64,
            )
        } != 0
        {
            out.zeroize();
            return Err(Error::Authentication);
        }
        if size != out.len() as u64 {
            out.zeroize();
            return Err(Error::Crypto);
        }
        Ok(tag)
    }
}


