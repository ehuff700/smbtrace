use core::alloc::{GlobalAlloc, Layout};

unsafe extern "C" {
    pub fn mi_malloc_aligned(size: usize, alignment: usize) -> *mut core::ffi::c_void;
    pub fn mi_free(ptr: *mut core::ffi::c_void);
    pub fn mi_realloc_aligned(
        ptr: *mut core::ffi::c_void,
        new_size: usize,
        alignment: usize,
    ) -> *mut core::ffi::c_void;
    pub fn mi_zalloc_aligned(size: usize, alignment: usize) -> *mut core::ffi::c_void;
}

#[derive(Default)]
pub struct Allocator;

unsafe impl GlobalAlloc for Allocator {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { mi_malloc_aligned(layout.size(), layout.align()) as *mut u8 }
    }

    #[inline]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        unsafe { mi_zalloc_aligned(layout.size(), layout.align()) as *mut u8 }
    }

    #[inline]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        unsafe { mi_realloc_aligned(ptr as *mut _, new_size, layout.align()) as *mut u8 }
    }

    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
        unsafe { mi_free(ptr as *mut _) }
    }
}

#[global_allocator]
static GLOBAL_ALLOCATOR: Allocator = Allocator;
