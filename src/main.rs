#![no_std]
#![no_main]

// Complete ETW File System Monitor
// Monitors IRP_MJ_CREATE operations via ETW
// Modified to send MupEvent from ETW callback to a listener thread via an unbounded channel.

use alloc::{
    collections::{VecDeque, btree_map::BTreeMap},
    string::{String, ToString},
    sync::Arc,
};
use spin::{Mutex, RwLock};
use windows_sys::Win32::{
    Foundation::{ERROR_SUCCESS, ERROR_WMI_INSTANCE_NOT_FOUND, HLOCAL, LocalFree},
    System::Diagnostics::{
        Debug::{FORMAT_MESSAGE_ALLOCATE_BUFFER, FORMAT_MESSAGE_FROM_SYSTEM, FormatMessageA},
        Etw::{
            CONTROLTRACE_HANDLE, CloseTrace, ControlTraceW, EVENT_RECORD, EVENT_TRACE_CONTROL_STOP,
            EVENT_TRACE_FLAG_FILE_IO_INIT, EVENT_TRACE_LOGFILEW, EVENT_TRACE_LOGFILEW_0,
            EVENT_TRACE_LOGFILEW_1, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE,
            EVENT_TRACE_SYSTEM_LOGGER_MODE, FileIoGuid, KERNEL_LOGGER_NAMEW, OpenTraceW,
            PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_RAW_TIMESTAMP,
            PROCESS_TRACE_MODE_REAL_TIME, PROCESSTRACE_HANDLE, ProcessTrace, StartTraceW,
            SystemTraceControlGuid, WNODE_FLAG_TRACED_GUID,
        },
    },
};

extern crate alloc;
mod allocator;
mod console;
mod symbols;
mod threading;

type PidMap = Arc<RwLock<BTreeMap<u32, String>>>;

#[repr(C)]
/// Represents a MupEvent containing the process ID which opened the share and the path to the file.
struct MupEvent {
    pid: u32,
    path: String,
}

// Event callback for processing trace events
unsafe extern "system" fn event_record_callback(event_record: *mut EVENT_RECORD) {
    if event_record.is_null() {
        return;
    }
    let record = unsafe { event_record.read() };

    // FileIO Provider GUID: {90CBDC39-4A3E-11D1-84F4-0000F80464E3}
    // Event opcodes:
    // 32 (0x20) = Name (shows filename for operations)
    // 64 (0x40) = Create
    // 65 (0x41) = Cleanup
    // 66 (0x42) = Close
    // 67 (0x43) = Read
    // 68 (0x44) = Write
    let opcode = record.EventHeader.EventDescriptor.Opcode;
    if GuidWrapper::from(record.EventHeader.ProviderId) == GuidWrapper(FileIoGuid) && opcode == 0x40
    {
        let pid = record.EventHeader.ProcessId;

        // Check if we have enough data for the struct
        if record.UserDataLength < core::mem::size_of::<FileIoCreate>() as u16 {
            return;
        }

        let struct_size = core::mem::size_of::<FileIoCreate>();

        // Make sure we have string data
        if record.UserDataLength as usize > struct_size {
            // Calculate pointer to string (immediately after the struct)
            let str_ptr = unsafe { (record.UserData as *const u8).add(struct_size) } as *const u16;

            // Calculate max possible string length
            let remaining_bytes = record.UserDataLength as usize - struct_size;
            let max_chars = remaining_bytes / 2;

            // Bounded length check
            let mut len = 0;
            let mut current = str_ptr;
            while len < max_chars && (unsafe { *current }) != 0 {
                len += 1;
                current = unsafe { current.offset(1) };
            }

            if len > 0 {
                let wide_slice = unsafe { core::slice::from_raw_parts(str_ptr, len) };
                let path = String::from_utf16_lossy(wide_slice);
                if path.contains(r"localhost") {
                    // The callback must be small and fast. Push a compact event into the shared queue.
                    // record.UserContext holds a raw pointer to an Arc<Mutex<VecDeque<MupEvent>>> (created in start_file_monitoring).
                    if record.UserContext.is_null() {
                        return;
                    }

                    // SAFETY: We are reconstructing a raw pointer to the Mutex; we must NOT drop or clone here.
                    // Use a reference to the mutex to perform a short push operation.
                    let queue =
                        unsafe { &*(record.UserContext as *const Mutex<VecDeque<MupEvent>>) };

                    // Build event and push it under lock; keep the lock hold-time minimal.
                    let ev = MupEvent { pid, path };
                    {
                        let mut q = queue.lock();
                        q.push_back(ev);
                    }
                }
            }
        }
    }
}

fn start_file_monitoring(pid_map: PidMap) -> Result<(), WinErrorCode> {
    println!("Starting ETW-based SMB Monitor");

    // Step 1: Stop existing trace, in case it is running
    let mut gtrace = unsafe { core::mem::zeroed::<gTrace>() };

    // If ControlCode specifies EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_CONTROL_QUERY or EVENT_TRACE_CONTROL_FLUSH,
    // you only need to set the Wnode.BufferSize, Wnode.Guid, LoggerNameOffset, and LogFileNameOffset members of the EVENT_TRACE_PROPERTIES structure.
    {
        let p = &mut gtrace.Properties;
        p.Wnode.BufferSize = core::mem::size_of::<gTrace>() as u32;
        p.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        p.LoggerNameOffset = core::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;
    }

    unsafe {
        match ControlTraceW(
            CONTROLTRACE_HANDLE { Value: 0 },
            KERNEL_LOGGER_NAMEW,
            &mut gtrace as *mut _ as *mut _,
            EVENT_TRACE_CONTROL_STOP,
        ) {
            ERROR_WMI_INSTANCE_NOT_FOUND => {
                println!("[!] trace session not found");
            }
            _ => {
                println!("[+] trace session stopped");
            }
        }
    };
    println!("[+] starting trace session");

    // Step 2: Setup trace properties
    let mut gtrace = unsafe { core::mem::zeroed::<gTrace>() };

    {
        let p = &mut gtrace.Properties;
        p.Wnode.BufferSize = core::mem::size_of::<gTrace>() as u32;
        p.Wnode.Guid = SystemTraceControlGuid;
        p.Wnode.ClientContext = 1;
        p.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        p.BufferSize = 1024;
        p.MinimumBuffers = 20;
        p.MaximumBuffers = 40;
        p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_SYSTEM_LOGGER_MODE;
        p.LoggerNameOffset = core::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;
        p.FlushTimer = 1;
        p.EnableFlags = EVENT_TRACE_FLAG_FILE_IO_INIT;
    }

    // Step 3: Start trace session
    let mut session: CONTROLTRACE_HANDLE = unsafe { core::mem::zeroed() };
    unsafe {
        let win_error: WinErrorCode = StartTraceW(
            &mut session,
            KERNEL_LOGGER_NAMEW,
            &mut gtrace as *mut _ as *mut _,
        )
        .into();
        if win_error != ERROR_SUCCESS {
            println!("[x] failed to start trace session");
            return Err(win_error);
        }
    }
    println!("[+] started trace session");

    // Step 4: Prepare the unbounded queue (Arc<Mutex<VecDeque<MupEvent>>>), start the listener, and pass a raw ptr to the ETW callback.
    let queue = Arc::new(Mutex::new(VecDeque::new()));
    let listener_queue = queue.clone();

    // Start the listener thread which will perform PID->name lookups and printing.
    start_mup_listener(listener_queue, pid_map.clone());

    // Create a clone to put into the ETW context; convert to raw pointer for the callback to access.
    let queue_for_callback = queue.clone();
    let context_raw = Arc::into_raw(queue_for_callback);

    let mut logfile = EVENT_TRACE_LOGFILEW {
        LoggerName: KERNEL_LOGGER_NAMEW as *mut u16,
        Anonymous1: EVENT_TRACE_LOGFILEW_0 {
            ProcessTraceMode: PROCESS_TRACE_MODE_EVENT_RECORD
                | PROCESS_TRACE_MODE_RAW_TIMESTAMP
                | PROCESS_TRACE_MODE_REAL_TIME,
        },
        Anonymous2: EVENT_TRACE_LOGFILEW_1 {
            EventRecordCallback: Some(event_record_callback),
        },
        Context: context_raw as *mut _,
        ..Default::default()
    };

    let gtracehandle = TraceHandle(
        unsafe { OpenTraceW(&mut logfile) },
        &mut gtrace as *mut _ as *mut _,
    );

    // return early - let drop code handle closing the trace session
    if gtracehandle.0.Value == PROCESSTRACE_HANDLE::default().Value {
        println!("[x] failed to open trace session");
        return Ok(());
    };

    println!("[+] opened trace session");
    let process_trace_handle = [gtracehandle.0];

    // Step 5: Start processing in background thread. Keep a clone of the pid_map in the thread if needed.
    let win_error: threading::JoinHandle<WinErrorCode> = crate::threading::spawn(move || unsafe {
        let _context = pid_map.clone();
        ProcessTrace(
            process_trace_handle.as_ptr(),
            1,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
        .into()
    });
    win_error.join();

    // Balance the Arc::into_raw above to avoid leaking that transient clone (listener has its own Arc clone).
    unsafe {
        let _ = Arc::from_raw(context_raw);
    }

    Ok(())
}

fn start_mup_listener(queue: Arc<Mutex<VecDeque<MupEvent>>>, pid_map: PidMap) {
    // Spawn a background thread that processes events from the queue and prints them.
    let _ = crate::threading::spawn(move || {
        use windows_sys::Win32::System::Threading::Sleep;
        loop {
            // Pop one event (if any) under lock, do the heavy work outside the lock.
            let maybe_ev = {
                let mut guard = queue.lock();
                guard.pop_front()
            };

            if let Some(ev) = maybe_ev {
                // Do the PID -> name lookup here (listener can take the read lock freely)
                let process_name = {
                    let guard = pid_map.read();
                    guard.get(&ev.pid).map(|s| s.clone())
                };

                println!("Path: {}", ev.path);
                println!("ProcessID: {}", ev.pid);
                println!(
                    "ProcessName: {}\n",
                    process_name.as_ref().unwrap_or(&"unknown".to_string())
                );
            } else {
                // no event: back off briefly (low-latency polling). Use a small Sleep to avoid busy spin.
                unsafe { Sleep(10) };
            }
        }
    });
}

fn monitor_processes(pid_map: PidMap) {
    // Spawn a background thread that periodically enumerates all processes
    // and maintains a pid -> process name mapping in the provided pid_map.
    let _ = crate::threading::spawn(move || {
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
            TH32CS_SNAPPROCESS,
        };
        use windows_sys::Win32::System::Threading::Sleep;

        unsafe {
            loop {
                // Create a snapshot of all processes
                let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
                if snapshot == INVALID_HANDLE_VALUE {
                    // If snapshot failed, back off briefly and retry
                    Sleep(500);
                    continue;
                }

                // Prepare PROCESSENTRY32W
                let mut entry: PROCESSENTRY32W = core::mem::zeroed();
                entry.dwSize = core::mem::size_of::<PROCESSENTRY32W>() as u32;

                // Temporary map to populate
                let mut new_map: BTreeMap<u32, String> = BTreeMap::new();

                if Process32FirstW(snapshot, &mut entry) != 0 {
                    loop {
                        // Extract process name from wide buffer (szExeFile)
                        let name_slice = &entry.szExeFile;
                        let len = name_slice
                            .iter()
                            .position(|&c| c == 0)
                            .unwrap_or(name_slice.len());
                        let name = String::from_utf16_lossy(&name_slice[..len]);

                        new_map.insert(entry.th32ProcessID, name);

                        if Process32NextW(snapshot, &mut entry) == 0 {
                            break;
                        }
                    }
                }

                // Close snapshot handle
                CloseHandle(snapshot);

                // Swap the new_map into the shared pid_map
                {
                    let mut guard = pid_map.write();
                    guard.clear();
                    for (pid, name) in new_map {
                        guard.insert(pid, name);
                    }
                }

                // Sleep before next refresh
                Sleep(1000);
            }
        }
    });
}

#[unsafe(no_mangle)]
fn main() -> i32 {
    println!("\n-----------------------------------------------------------------");
    println!("|     Windows IRP_MJ_CREATE Monitor via ETW                     |");
    println!("|     Monitors all file create/open operations                  |");
    println!("-----------------------------------------------------------------\n");
    println!("IMPORTANT: Must run as Administrator!\n");
    let pid_map = PidMap::default();
    monitor_processes(pid_map.clone());

    match start_file_monitoring(pid_map) {
        Ok(_) => {
            println!("\nMonitoring stopped");
            0
        }
        Err(e) => {
            println!("\nError: {:#010X}\n|-----------> {}", e.code(), e.message());
            -1
        }
    }
}

// Struct declarations
#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
/// Represents the global trace properties structure.
struct gTrace {
    Properties: EVENT_TRACE_PROPERTIES,
    LoggerName: [u16; 1024],
}

#[repr(C)]
/// Represents the FileIoCreate event data structure.
struct FileIoCreate {
    irp_ptr: u64,
    file_object: u64,
    ttid: u32,
    create_options: u32,
    file_attributes: u32,
    share_access: u32,
}

/// Represents a handle to an ETW trace.
///
/// This struct is used to manage the lifecycle of an ETW trace.
/// When dropped, it automatically stops the trace and closes the handle.
struct TraceHandle(PROCESSTRACE_HANDLE, *mut EVENT_TRACE_PROPERTIES);
impl Drop for TraceHandle {
    fn drop(&mut self) {
        #[allow(unused)]
        unsafe {
            ControlTraceW(
                CONTROLTRACE_HANDLE::default(),
                KERNEL_LOGGER_NAMEW,
                self.1,
                EVENT_TRACE_CONTROL_STOP,
            );
            CloseTrace(self.0);
        }
    }
}

struct GuidWrapper(windows_sys::core::GUID);
impl PartialEq for GuidWrapper {
    fn eq(&self, other: &Self) -> bool {
        (self.0.data1, self.0.data2, self.0.data3, self.0.data4)
            == (other.0.data1, other.0.data2, other.0.data3, other.0.data4)
    }
}
impl From<windows_sys::core::GUID> for GuidWrapper {
    fn from(guid: windows_sys::core::GUID) -> Self {
        GuidWrapper(guid)
    }
}

struct WinErrorCode(u32, (*mut u8, usize));
unsafe impl Send for WinErrorCode {}
unsafe impl Sync for WinErrorCode {}

impl PartialEq<u32> for WinErrorCode {
    fn eq(&self, other: &u32) -> bool {
        self.0 == (*other)
    }
}

impl From<u32> for WinErrorCode {
    fn from(value: u32) -> Self {
        WinErrorCode::new(value)
    }
}

impl WinErrorCode {
    fn new(code: u32) -> Self {
        let mut mptr = core::ptr::null_mut();
        let msize = unsafe {
            FormatMessageA(
                FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM,
                core::ptr::null(),
                code,
                0,
                &mut mptr as *mut *mut u8 as *mut u8,
                0,
                core::ptr::null(),
            )
        };
        assert_ne!(mptr, core::ptr::null_mut());
        Self(code, (mptr, msize as usize))
    }

    fn code(&self) -> u32 {
        self.0
    }

    fn message(&self) -> &str {
        unsafe { core::mem::transmute(core::slice::from_raw_parts(self.1.0, self.1.1)) }
    }
}

impl Drop for WinErrorCode {
    fn drop(&mut self) {
        unsafe { LocalFree(self.1.0 as HLOCAL) };
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    use crate::console::exit;

    println!("Panic occurred: {:?}", info);
    exit(-1);
}
