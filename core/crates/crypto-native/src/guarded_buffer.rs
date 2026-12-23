use jenc_core::{Error, Result};
use std::ptr::NonNull;

pub(super) type Malloc = unsafe extern "C" fn(usize) -> *mut u8;
pub(super) type Mlock = unsafe extern "C" fn(*mut u8, usize) -> i32;
pub(super) type Memzero = unsafe extern "C" fn(*mut u8, usize);
pub(super) type Free = unsafe extern "C" fn(*mut u8);

#[derive(Clone, Copy)]
pub(super) struct MemoryApi {
    pub malloc: Malloc,
    pub mlock: Mlock,
    pub memzero: Memzero,
    pub free: Free,
}

/// `owner` retains the dynamic library that provides these function pointers.
/// Only used internally with 32- or 64-byte buffers, rounded for alignment.
pub(super) struct GuardedBuffer<O, const N: usize> {
    pointer: NonNull<u8>,
    memory: MemoryApi,
    _owner: O,
}

impl<O, const N: usize> GuardedBuffer<O, N> {
    pub fn new(memory: MemoryApi, owner: O) -> Result<Self> {
        if N == 0 || N % 8 != 0 {
            return Err(Error::Crypto);
        }
        let pointer = NonNull::new(unsafe { (memory.malloc)(N) }).ok_or(Error::Resources)?;
        let buffer = Self {
            pointer,
            memory,
            _owner: owner,
        };
        // sodium_malloc's locking is best effort. Check an explicit lock before
        // placing any secret in this allocation; failure runs the same cleanup.
        if pointer.as_ptr() as usize % 8 != 0
            || unsafe { (memory.mlock)(pointer.as_ptr(), N) } != 0
        {
            return Err(Error::Resources);
        }
        unsafe { (memory.memzero)(pointer.as_ptr(), N) };
        Ok(buffer)
    }

    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        self.pointer.as_ptr()
    }
}

impl<O, const N: usize> Drop for GuardedBuffer<O, N> {
    fn drop(&mut self) {
        unsafe {
            (self.memory.memzero)(self.pointer.as_ptr(), N);
            // sodium_free also wipes and unlocks, including a partially locked
            // allocation, while _owner still keeps its DLL loaded.
            (self.memory.free)(self.pointer.as_ptr());
        }
    }
}


