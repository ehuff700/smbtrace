use core::ffi::{c_int, c_uchar, c_void};

#[allow(non_camel_case_types)]
type size_t = usize;

#[unsafe(no_mangle)]
pub extern "C" fn memcpy(dest: *mut c_void, src: *const c_void, count: size_t) -> *mut c_void {
    let ptr1 = dest as *mut c_uchar;
    let ptr2 = src as *const c_uchar;
    for i in 0..count {
        unsafe {
            *ptr1.add(i) = *ptr2.add(i);
        }
    }
    dest
}

#[unsafe(no_mangle)]
pub extern "C" fn memmove(dest: *mut u8, src: *const u8, count: size_t) -> *mut u8 {
    if src < dest as *const u8 {
        let mut i = count;
        while i != 0 {
            i -= 1;
            unsafe {
                *dest.add(i) = *src.add(i);
            }
        }
    } else {
        let mut i = 0;
        while i < count {
            unsafe {
                *dest.add(i) = *src.add(i);
            }
            i += 1;
        }
    }
    dest
}

#[unsafe(no_mangle)]
pub extern "C" fn memset(dest: *mut c_void, val: c_int, len: size_t) {
    let mut ptr: *mut c_uchar = dest as *mut c_uchar;
    for _ in 0..len {
        unsafe {
            *ptr = val as u8;
            ptr = ptr.add(1);
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn memcmp(s1: *const u8, s2: *const u8, n: size_t) -> i32 {
    let mut i = 0;
    while i < n {
        unsafe {
            let a = *s1.add(i);
            let b = *s2.add(i);
            if a != b {
                return a as i32 - b as i32;
            }
        }
        i += 1;
    }
    0
}
#[unsafe(no_mangle)]
pub extern "C" fn strlen(s: *const u8) -> usize {
    unsafe {
        let mut i: usize = 0;
        if !s.is_null() {
            while *s.add(i) != 0 {
                i += 1;
            }
        }
        i
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn strstr(haystack: *const u8, needle: *const u8) -> *const u8 {
    let mut i = 0;
    let mut j = 0;
    let mut found = false;
    unsafe {
        while *haystack.add(i) != 0 {
            if *haystack.add(i) == *needle.add(j) {
                j += 1;
                if *needle.add(j) == 0 {
                    found = true;
                    break;
                }
            } else {
                j = 0;
            }
            i += 1;
        }
        if found {
            haystack.add(i - j)
        } else {
            core::ptr::null()
        }
    }
}

#[link(name = "ucrt", kind = "static")]
unsafe extern "C" {}

#[link(name = "msvcrt", kind = "static")]
unsafe extern "C" {}
