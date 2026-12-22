use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct ProcessThread {
    pub thread_id: u32,
    pub owner_process_id: u32,
    pub base_priority: i32,
    pub priority_delta: i32,
}

#[derive(Debug, Clone, Serialize)]
pub struct ThreadRegisterContext {
    pub thread_id: u32,
    pub architecture: String,

    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,

    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub rsp: u64,

    pub rip: u64,
    pub rflags: u32,

    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
}

#[cfg(windows)]
pub fn enumerate_threads(pid: u32) -> Result<Vec<ProcessThread>, String> {
    use std::mem::size_of;

    use windows::Win32::Foundation::{CloseHandle, ERROR_NO_MORE_FILES, GetLastError};
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
    };

    if pid == 0 {
        return Err("Process ID must be greater than zero".to_string());
    }

    // Confirm that the target process exists and can be accessed.
    super::information::get_process_information(pid)?;

    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) }
        .map_err(|error| format!("Could not create thread snapshot: {error}"))?;

    let result = (|| {
        let mut entry = THREADENTRY32::default();
        entry.dwSize = size_of::<THREADENTRY32>() as u32;

        unsafe { Thread32First(snapshot, &mut entry) }
            .map_err(|error| format!("Could not begin thread enumeration: {error}"))?;

        let mut threads = Vec::new();

        loop {
            if entry.th32OwnerProcessID == pid {
                threads.push(ProcessThread {
                    thread_id: entry.th32ThreadID,
                    owner_process_id: entry.th32OwnerProcessID,
                    base_priority: entry.tpBasePri,
                    priority_delta: entry.tpDeltaPri,
                });
            }

            let next_result = unsafe { Thread32Next(snapshot, &mut entry) };

            if next_result.is_err() {
                if unsafe { GetLastError() } == ERROR_NO_MORE_FILES {
                    break;
                }

                return Err(format!(
                    "Thread enumeration failed: {}",
                    next_result.unwrap_err()
                ));
            }
        }

        Ok(threads)
    })();

    unsafe {
        let _ = CloseHandle(snapshot);
    }

    result
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub fn get_thread_context(thread_id: u32) -> Result<ThreadRegisterContext, String> {
    use windows::Win32::Foundation::{CloseHandle, GetLastError};
    use windows::Win32::System::Diagnostics::Debug::{
        CONTEXT, CONTEXT_CONTROL_AMD64, CONTEXT_INTEGER_AMD64, GetThreadContext,
    };
    use windows::Win32::System::Threading::{
        OpenThread, ResumeThread, SuspendThread, THREAD_GET_CONTEXT, THREAD_SUSPEND_RESUME,
    };

    if thread_id == 0 {
        return Err("Thread ID must be greater than zero".to_string());
    }

    let handle =
        unsafe { OpenThread(THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME, false, thread_id) }
            .map_err(|error| format!("Could not open thread {thread_id}: {error}"))?;

    // Suspend the thread before retrieving its CPU context.
    let suspend_result = unsafe { SuspendThread(handle) };

    if suspend_result == u32::MAX {
        let error = unsafe { GetLastError() };

        unsafe {
            let _ = CloseHandle(handle);
        }

        return Err(format!("Could not suspend thread: {error:?}"));
    }

    let mut context = CONTEXT::default();

    context.ContextFlags = CONTEXT_CONTROL_AMD64 | CONTEXT_INTEGER_AMD64;

    let context_result = unsafe { GetThreadContext(handle, &mut context) };

    // Resume exactly once, preserving any previous suspension count.
    let resume_result = unsafe { ResumeThread(handle) };

    let resume_error = if resume_result == u32::MAX {
        Some(unsafe { GetLastError() })
    } else {
        None
    };

    unsafe {
        let _ = CloseHandle(handle);
    }

    if let Some(error) = resume_error {
        return Err(match context_result {
            Ok(()) => {
                format!("Registers were retrieved, but the thread could not be resumed: {error:?}")
            }
            Err(context_error) => format!(
                "Could not retrieve thread context: {context_error}. \
                 Additionally, could not resume thread: {error:?}"
            ),
        });
    }

    context_result.map_err(|error| format!("Could not retrieve thread context: {error}"))?;

    Ok(ThreadRegisterContext {
        thread_id,
        architecture: "x86_64".to_string(),

        rax: context.Rax,
        rbx: context.Rbx,
        rcx: context.Rcx,
        rdx: context.Rdx,

        rsi: context.Rsi,
        rdi: context.Rdi,
        rbp: context.Rbp,
        rsp: context.Rsp,

        rip: context.Rip,
        rflags: context.EFlags,

        r8: context.R8,
        r9: context.R9,
        r10: context.R10,
        r11: context.R11,
        r12: context.R12,
        r13: context.R13,
        r14: context.R14,
        r15: context.R15,
    })
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
pub fn get_thread_context(_thread_id: u32) -> Result<ThreadRegisterContext, String> {
    Err("Thread register inspection currently requires 64-bit Windows".to_string())
}

#[cfg(windows)]
pub fn suspend_thread(thread_id: u32) -> Result<(), String> {
    use windows::Win32::Foundation::{CloseHandle, GetLastError};
    use windows::Win32::System::Threading::{OpenThread, SuspendThread, THREAD_SUSPEND_RESUME};

    if thread_id == 0 {
        return Err("Thread ID must be greater than zero".to_string());
    }

    let handle = unsafe { OpenThread(THREAD_SUSPEND_RESUME, false, thread_id) }
        .map_err(|error| format!("Could not open thread: {error}"))?;

    let result = unsafe { SuspendThread(handle) };

    let error = if result == u32::MAX {
        Some(unsafe { GetLastError() })
    } else {
        None
    };

    unsafe {
        let _ = CloseHandle(handle);
    }

    if let Some(error) = error {
        return Err(format!("Could not suspend thread: {error:?}"));
    }

    Ok(())
}

#[cfg(windows)]
pub fn resume_thread(thread_id: u32) -> Result<(), String> {
    use windows::Win32::Foundation::{CloseHandle, GetLastError};
    use windows::Win32::System::Threading::{OpenThread, ResumeThread, THREAD_SUSPEND_RESUME};

    if thread_id == 0 {
        return Err("Thread ID must be greater than zero".to_string());
    }

    let handle = unsafe { OpenThread(THREAD_SUSPEND_RESUME, false, thread_id) }
        .map_err(|error| format!("Could not open thread: {error}"))?;

    let result = unsafe { ResumeThread(handle) };

    let error = if result == u32::MAX {
        Some(unsafe { GetLastError() })
    } else {
        None
    };

    unsafe {
        let _ = CloseHandle(handle);
    }

    if let Some(error) = error {
        return Err(format!("Could not resume thread: {error:?}"));
    }

    Ok(())
}

#[cfg(not(windows))]
pub fn suspend_thread(_thread_id: u32) -> Result<(), String> {
    Err("Thread suspension is currently supported only on Windows".to_string())
}

#[cfg(not(windows))]
pub fn resume_thread(_thread_id: u32) -> Result<(), String> {
    Err("Thread resumption is currently supported only on Windows".to_string())
}

#[cfg(not(windows))]
pub fn enumerate_threads(_pid: u32) -> Result<Vec<ProcessThread>, String> {
    Err("Thread enumeration is currently supported only on Windows".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_zero_process_id() {
        let result = enumerate_threads(0);

        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), "Process ID must be greater than zero");
    }

    #[cfg(windows)]
    #[test]
    fn enumerates_current_process_threads() {
        let pid = std::process::id();

        let threads = enumerate_threads(pid).expect("Should enumerate current process threads");

        assert!(!threads.is_empty());

        for thread in threads {
            assert!(thread.thread_id > 0);
            assert_eq!(thread.owner_process_id, pid);
        }
    }

    #[cfg(windows)]
    #[test]
    fn rejects_nonexistent_process() {
        let result = enumerate_threads(u32::MAX);

        assert!(result.is_err());
    }

    #[cfg(windows)]
    #[test]
    fn rejects_zero_thread_id_for_suspend_and_resume() {
        assert!(suspend_thread(0).is_err());
        assert!(resume_thread(0).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn rejects_nonexistent_thread_for_suspend_and_resume() {
        assert!(suspend_thread(u32::MAX).is_err());
        assert!(resume_thread(u32::MAX).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn suspends_and_resumes_worker_thread() {
        use std::sync::mpsc;
        use std::time::Duration;

        use windows::Win32::System::Threading::GetCurrentThreadId;

        let (ready_tx, ready_rx) = mpsc::channel();
        let (stop_tx, stop_rx) = mpsc::channel();

        let worker = std::thread::spawn(move || {
            let thread_id = unsafe { GetCurrentThreadId() };

            ready_tx
                .send(thread_id)
                .expect("Should publish worker thread ID");

            stop_rx.recv().expect("Worker should receive stop signal");
        });

        let thread_id = ready_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("Should receive worker thread ID");

        suspend_thread(thread_id).expect("Should suspend worker thread");

        resume_thread(thread_id).expect("Should resume worker thread");

        stop_tx.send(()).expect("Should signal worker to stop");

        worker.join().expect("Worker should exit successfully");
    }
}
