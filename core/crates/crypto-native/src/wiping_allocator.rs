use std::{
    alloc::{GlobalAlloc, Layout},
    mem::MaybeUninit,
    ptr,
};
use zeroize::Zeroize;

/// Wipes the full requested Rust allocation before returning it to `inner`.
///
/// Install as a binary's `#[global_allocator]` to cover released Rust heap
/// copies, including reallocations. This does not lock memory or cover foreign
/// heaps, live/reused allocations, stack/register copies, OS buffers or crashes.
/// Reallocation temporarily needs both blocks; allocation failure preserves the
/// original block exactly as required by `GlobalAlloc`.
pub struct WipingAllocator<A: GlobalAlloc> {
    inner: A,
}

impl<A: GlobalAlloc> WipingAllocator<A> {
    pub const fn new(inner: A) -> Self {
        Self { inner }
    }
}

// SAFETY: allocation is delegated with the caller's layout. Deallocation
// modifies only the live block the caller relinquished. No allocator method
// logs, allocates through Rust's global allocator, or intentionally unwinds.
unsafe impl<A: GlobalAlloc> GlobalAlloc for WipingAllocator<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { self.inner.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        unsafe { self.inner.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // Capacity and padding may be uninitialized. MaybeUninit avoids forming
        // a byte slice that assumes their initialization. zeroize uses volatile
        // stores plus a compiler fence and never allocates for this slice.
        unsafe {
            std::slice::from_raw_parts_mut(ptr.cast::<MaybeUninit<u8>>(), layout.size()).zeroize();
            self.inner.dealloc(ptr, layout);
        }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let Ok(new_layout) = Layout::from_size_align(new_size, layout.align()) else {
            return ptr::null_mut();
        };
        let replacement = unsafe { self.inner.alloc(new_layout) };
        if !replacement.is_null() {
            // Raw copying also preserves uninitialized padding/capacity without
            // reading it as a Rust value. The blocks cannot overlap.
            unsafe {
                ptr::copy_nonoverlapping(ptr, replacement, layout.size().min(new_size));
                self.dealloc(ptr, layout);
            }
        }
        replacement
    }
}


