use serde::Serialize;
use std::ffi::c_void;
use std::mem::size_of;

use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Memory::{MEMORY_BASIC_INFORMATION, VirtualQueryEx};
use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ};

const MEM_COMMIT_VALUE: u32 = 0x1000;
const MEM_RESERVE_VALUE: u32 = 0x2000;
const MEM_FREE_VALUE: u32 = 0x10000;

const MEM_PRIVATE_VALUE: u32 = 0x20000;
const MEM_MAPPED_VALUE: u32 = 0x40000;
const MEM_IMAGE_VALUE: u32 = 0x1000000;

struct ProcessHandle(HANDLE);

impl Drop for ProcessHandle {
    fn drop(&mut self) {
        let _ = unsafe { CloseHandle(self.0) };
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[repr(C)]
struct ClientId {
    unique_process: *mut c_void,
    unique_thread: *mut c_void,
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[repr(C)]
struct ThreadBasicInformation {
    exit_status: i32,
    teb_base_address: *mut c_void,
    client_id: ClientId,
    affinity_mask: usize,
    priority: i32,
    base_priority: i32,
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[repr(C)]
#[derive(Default)]
struct NtTib64 {
    exception_list: u64,
    stack_base: u64,
    stack_limit: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProcessMemoryRegion {
    pub base_address: u64,
    pub allocation_base: u64,
    pub region_size: u64,
    pub state: String,
    pub memory_type: String,
    pub protection: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ThreadStackInformation {
    pub thread_id: u32,
    pub stack_base: u64,
    pub stack_limit: u64,
    pub stack_pointer: u64,
    pub stack_size: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ThreadStackMemory {
    pub thread_id: u32,
    pub start_address: u64,
    pub bytes_read: usize,
    pub bytes: Vec<u8>,
}

pub fn query_process_memory(pid: u32) -> Result<Vec<ProcessMemoryRegion>, String> {
    if pid == 0 {
        return Err("Process ID must be greater than zero".to_string());
    }

    let raw_handle =
        unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid) }
            .map_err(|error| format!("Could not open process {pid}: {error}"))?;

    let process = ProcessHandle(raw_handle);

    let mut regions = Vec::new();
    let mut address = 0usize;

    loop {
        let mut information = MEMORY_BASIC_INFORMATION::default();

        let bytes_returned = unsafe {
            VirtualQueryEx(
                process.0,
                Some(address as *const c_void),
                &mut information,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };

        if bytes_returned == 0 {
            break;
        }

        let base_address = information.BaseAddress as usize;
        let allocation_base = information.AllocationBase as usize;
        let region_size = information.RegionSize;

        if region_size == 0 {
            return Err(format!(
                "Windows returned a zero-sized memory region at 0x{base_address:X}"
            ));
        }

        let next_address = base_address
            .checked_add(region_size)
            .ok_or_else(|| format!("Memory region address overflow at 0x{base_address:X}"))?;

        if next_address <= address {
            return Err(format!(
                "Memory enumeration failed to advance at 0x{address:X}"
            ));
        }

        regions.push(ProcessMemoryRegion {
            base_address: base_address as u64,
            allocation_base: allocation_base as u64,
            region_size: region_size as u64,
            state: memory_state(information.State.0),
            memory_type: memory_type(information.Type.0),
            protection: memory_protection(information.Protect.0),
        });

        address = next_address;
    }

    Ok(regions)
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub fn query_thread_stack(
    pid: u32,
    thread_id: u32,
    stack_pointer: u64,
) -> Result<ThreadStackInformation, String> {
    use windows::Win32::System::Threading::{IsWow64Process, OpenThread, THREAD_QUERY_INFORMATION};
    use windows::core::BOOL;

    use std::mem::size_of;

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtQueryInformationThread(
            thread_handle: HANDLE,
            thread_information_class: u32,
            thread_information: *mut c_void,
            thread_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }

    if pid == 0 || thread_id == 0 {
        return Err("Process ID and thread ID must be greater than zero".to_string());
    }

    let process_handle =
        unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid) }
            .map_err(|error| format!("Could not open process {pid}: {error}"))?;

    let process = ProcessHandle(process_handle);

    // The initial implementation supports native 64-bit processes.
    let mut is_wow64 = BOOL(0);

    unsafe { IsWow64Process(process.0, &mut is_wow64) }
        .map_err(|error| format!("Could not determine process architecture: {error}"))?;

    if is_wow64.as_bool() {
        return Err("Stack inspection currently supports native 64-bit processes only".to_string());
    }

    let thread_handle = unsafe { OpenThread(THREAD_QUERY_INFORMATION, false, thread_id) }
        .map_err(|error| format!("Could not open thread {thread_id}: {error}"))?;

    let thread = ProcessHandle(thread_handle);

    let mut information = std::mem::MaybeUninit::<ThreadBasicInformation>::uninit();

    let status = unsafe {
        NtQueryInformationThread(
            thread.0,
            0,
            information.as_mut_ptr() as *mut c_void,
            size_of::<ThreadBasicInformation>() as u32,
            std::ptr::null_mut(),
        )
    };

    if status < 0 {
        return Err(format!(
            "Could not retrieve thread information: NTSTATUS 0x{:08X}",
            status as u32
        ));
    }

    let information = unsafe { information.assume_init() };

    if information.client_id.unique_process as usize != pid as usize
        || information.client_id.unique_thread as usize != thread_id as usize
    {
        return Err("Thread does not belong to the specified process".to_string());
    }

    if information.teb_base_address.is_null() {
        return Err("Windows returned an invalid TEB address".to_string());
    }

    let mut tib = NtTib64::default();
    let mut bytes_read = 0usize;

    unsafe {
        windows::Win32::System::Diagnostics::Debug::ReadProcessMemory(
            process.0,
            information.teb_base_address,
            &mut tib as *mut NtTib64 as *mut c_void,
            size_of::<NtTib64>(),
            Some(&mut bytes_read),
        )
    }
    .map_err(|error| format!("Could not read thread TEB: {error}"))?;

    if bytes_read != size_of::<NtTib64>() {
        return Err("Incomplete read of thread TEB".to_string());
    }

    if tib.stack_limit == 0 || tib.stack_base <= tib.stack_limit {
        return Err("Windows returned invalid stack boundaries".to_string());
    }

    if stack_pointer < tib.stack_limit || stack_pointer >= tib.stack_base {
        return Err("Thread stack pointer is outside its reported stack boundaries".to_string());
    }

    Ok(ThreadStackInformation {
        thread_id,
        stack_base: tib.stack_base,
        stack_limit: tib.stack_limit,
        stack_pointer,
        stack_size: tib.stack_base - tib.stack_limit,
    })
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub fn read_thread_stack(
    pid: u32,
    stack: &ThreadStackInformation,
    max_bytes: usize,
) -> Result<ThreadStackMemory, String> {
    use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;

    const MAX_STACK_READ_SIZE: usize = 4096;

    if pid == 0 || stack.thread_id == 0 {
        return Err("Process ID and thread ID must be greater than zero".to_string());
    }

    if max_bytes == 0 || max_bytes > MAX_STACK_READ_SIZE {
        return Err(format!(
            "Stack read size must be between 1 and {MAX_STACK_READ_SIZE} bytes"
        ));
    }

    if stack.stack_pointer < stack.stack_limit || stack.stack_pointer >= stack.stack_base {
        return Err("Invalid stack pointer or stack boundaries".to_string());
    }

    let available_bytes = usize::try_from(stack.stack_base - stack.stack_pointer)
        .map_err(|_| "Stack size exceeds supported address range".to_string())?;

    let read_size = max_bytes.min(available_bytes);

    let raw_handle =
        unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid) }
            .map_err(|error| format!("Could not open process {pid}: {error}"))?;

    let process = ProcessHandle(raw_handle);

    let mut bytes = vec![0u8; read_size];
    let mut bytes_read = 0usize;

    unsafe {
        ReadProcessMemory(
            process.0,
            stack.stack_pointer as usize as *const c_void,
            bytes.as_mut_ptr() as *mut c_void,
            read_size,
            Some(&mut bytes_read),
        )
    }
    .map_err(|error| format!("Could not read thread stack memory: {error}"))?;

    if bytes_read == 0 {
        return Err("No stack memory bytes were retrieved".to_string());
    }

    bytes.truncate(bytes_read);

    Ok(ThreadStackMemory {
        thread_id: stack.thread_id,
        start_address: stack.stack_pointer,
        bytes_read,
        bytes,
    })
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
pub fn query_thread_stack(
    _pid: u32,
    _thread_id: u32,
    _stack_pointer: u64,
) -> Result<ThreadStackInformation, String> {
    Err("Stack inspection currently requires 64-bit Windows".to_string())
}

fn memory_state(value: u32) -> String {
    match value {
        MEM_COMMIT_VALUE => "committed",
        MEM_RESERVE_VALUE => "reserved",
        MEM_FREE_VALUE => "free",
        _ => "unknown",
    }
    .to_string()
}

fn memory_type(value: u32) -> String {
    match value {
        MEM_PRIVATE_VALUE => "private",
        MEM_MAPPED_VALUE => "mapped",
        MEM_IMAGE_VALUE => "image",
        _ => "unknown",
    }
    .to_string()
}

fn memory_protection(value: u32) -> String {
    if value == 0 {
        return "none".to_string();
    }

    let base_protection = value & 0xFF;

    let mut permissions = match base_protection {
        0x01 => "NOACCESS",
        0x02 => "READONLY",
        0x04 => "READWRITE",
        0x08 => "WRITECOPY",
        0x10 => "EXECUTE",
        0x20 => "EXECUTE_READ",
        0x40 => "EXECUTE_READWRITE",
        0x80 => "EXECUTE_WRITECOPY",
        _ => "UNKNOWN",
    }
    .to_string();

    if value & 0x100 != 0 {
        permissions.push_str(" | GUARD");
    }

    if value & 0x200 != 0 {
        permissions.push_str(" | NOCACHE");
    }

    if value & 0x400 != 0 {
        permissions.push_str(" | WRITECOMBINE");
    }

    permissions
}
