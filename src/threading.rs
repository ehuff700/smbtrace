use core::ffi::c_void;
use core::ptr;

use alloc::boxed::Box;
use windows_sys::Win32::{
    Foundation::CloseHandle,
    System::Threading::{CreateThread, INFINITE, WaitForSingleObject},
};

#[repr(C)]
pub struct JoinHandle<T> {
    handle: *mut c_void,
    result: *mut Option<T>,
}

// Thread data passed to the Windows thread
struct ThreadData<F, T>
where
    F: FnOnce() -> T,
{
    func: Option<F>,
    result: *mut Option<T>,
}

// Windows thread entry point
unsafe extern "system" fn thread_entry<F, T>(param: *mut c_void) -> u32
where
    F: FnOnce() -> T,
{
    let data = param as *mut ThreadData<F, T>;
    let data = unsafe { Box::from_raw(data) };

    // Execute the closure
    if let Some(func) = data.func {
        let result = func();
        // Store the result
        unsafe { ptr::write(data.result, Some(result)) };
    }

    // data is dropped here, cleaning up the function
    0
}

pub fn spawn<F, T>(f: F) -> JoinHandle<T>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    // Allocate space for the result
    let result = Box::into_raw(Box::new(None));

    // Package the function and result pointer
    let data = Box::new(ThreadData {
        func: Some(f),
        result,
    });

    let data_ptr = Box::into_raw(data) as *mut c_void;

    let handle = unsafe {
        CreateThread(
            ptr::null_mut(),
            0, // default stack size
            Some(thread_entry::<F, T>),
            data_ptr,
            0, // run immediately
            ptr::null_mut(),
        )
    };

    if handle.is_null() {
        // Clean up on failure
        unsafe {
            let _ = Box::from_raw(data_ptr as *mut ThreadData<F, T>);
            let _ = Box::from_raw(result);
        }
        panic!("Failed to create thread");
    }

    JoinHandle { handle, result }
}

impl<T> JoinHandle<T> {
    pub fn join(mut self) -> T {
        unsafe {
            // Wait for the thread to complete
            WaitForSingleObject(self.handle, INFINITE);

            // Close the thread handle
            CloseHandle(self.handle);
            self.handle = core::ptr::null_mut();

            // Retrieve the result
            let result = Box::from_raw(self.result);
            self.result = core::ptr::null_mut();

            result.expect("Thread function did not produce a result")
        }
    }
}

impl<T> Drop for JoinHandle<T> {
    fn drop(&mut self) {
        // If the handle is still valid and wasn't joined, close it
        if !self.handle.is_null() {
            unsafe {
                CloseHandle(self.handle);
                if !self.result.is_null() {
                    let _ = Box::from_raw(self.result);
                }
            }
        }
    }
}
