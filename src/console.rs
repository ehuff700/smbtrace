use windows_sys::Win32::System::Console::{GetStdHandle, STD_OUTPUT_HANDLE, WriteConsoleA};

#[macro_export]
macro_rules! println {
    () => {
        $crate::console::print("\n")
    };
    ($str:literal) => {
        $crate::console::print(concat!($str, "\n"))
    };
    ($fmt:expr, $($arg:tt)*) => {
        $crate::console::print_fmt(format_args!(concat!($fmt, "\n"), $($arg)*))
    };
}

#[macro_export]
macro_rules! print {
    ($str:literal) => {
        $crate::console::print($str)
    };
    ($fmt:expr, $($arg:tt)*) => {
        $crate::console::print_fmt(format_args!($fmt, $($arg)*))
    };
}

pub fn print(text: &str) {
    let handle = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
    unsafe {
        WriteConsoleA(
            handle,
            text.as_ptr() as *const _,
            text.len() as _,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
    };
}

pub fn print_fmt(args: core::fmt::Arguments) {
    use core::fmt::Write;

    struct ConsoleWriter;

    impl core::fmt::Write for ConsoleWriter {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            print(s);
            Ok(())
        }
    }

    let mut writer = ConsoleWriter;
    // Ignore the result - we can't panic in no_std without a panic handler
    let _ = writer.write_fmt(args);
}

#[allow(dead_code)]
pub fn exit(code: i32) -> ! {
    unsafe extern "system" {
        fn ExitProcess(code: i32) -> !;
    }

    unsafe { ExitProcess(code) }
}
