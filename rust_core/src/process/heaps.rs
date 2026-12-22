use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct ProcessHeap {
    pub process_id: u32,
    pub heap_id: u64,
    pub flags: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProcessHeapEntry {
    pub process_id: u32,
    pub heap_id: u64,
    pub address: u64,
    pub size: u64,
    pub flags: u32,
    pub entry_type: String,
    pub lock_count: u32,
}

fn classify_heap_entry_flags(flags: u32) -> &'static str {
    match flags {
        0x01 => "Fixed (unmovable)",
        0x02 => "Free (unused)",
        0x04 => "Movable",
        _ => "Unknown",
    }
}

#[cfg(windows)]
pub fn enumerate_heaps(pid: u32) -> Result<Vec<ProcessHeap>, String> {
    use std::mem::size_of;

    use windows::Win32::Foundation::{CloseHandle, ERROR_NO_MORE_FILES, GetLastError};
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, HEAPLIST32, Heap32ListFirst, Heap32ListNext, TH32CS_SNAPHEAPLIST,
    };

    if pid == 0 {
        return Err("Process ID must be greater than zero".to_string());
    }

    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPHEAPLIST, pid) }
        .map_err(|error| format!("Could not create heap snapshot for process {pid}: {error}"))?;

    let result = (|| {
        let mut entry = HEAPLIST32::default();
        entry.dwSize = size_of::<HEAPLIST32>();

        if let Err(error) = unsafe { Heap32ListFirst(snapshot, &mut entry) } {
            if unsafe { GetLastError() } == ERROR_NO_MORE_FILES {
                return Ok(Vec::new());
            }

            return Err(format!(
                "Could not enumerate heaps for process {pid}: {error}"
            ));
        }

        let mut heaps = Vec::new();

        loop {
            heaps.push(ProcessHeap {
                process_id: entry.th32ProcessID,
                heap_id: entry.th32HeapID as u64,
                flags: entry.dwFlags,
            });

            entry.dwSize = size_of::<HEAPLIST32>();

            if let Err(error) = unsafe { Heap32ListNext(snapshot, &mut entry) } {
                if unsafe { GetLastError() } == ERROR_NO_MORE_FILES {
                    break;
                }

                return Err(format!(
                    "Heap enumeration failed for process {pid}: {error}"
                ));
            }
        }

        Ok(heaps)
    })();

    unsafe {
        let _ = CloseHandle(snapshot);
    }

    result
}

#[cfg(windows)]
pub fn enumerate_heap_entries(pid: u32, heap_id: u64) -> Result<Vec<ProcessHeapEntry>, String> {
    use std::mem::size_of;

    use windows::Win32::Foundation::{ERROR_NO_MORE_FILES, GetLastError};
    use windows::Win32::System::Diagnostics::ToolHelp::{HEAPENTRY32, Heap32First, Heap32Next};

    if pid == 0 {
        return Err("Process ID must be greater than zero".to_string());
    }

    if heap_id == 0 {
        return Err("Heap ID must be greater than zero".to_string());
    }

    let heap_id = usize::try_from(heap_id)
        .map_err(|_| "Heap ID exceeds the supported address size".to_string())?;

    let result = (|| {
        let mut entry = HEAPENTRY32::default();
        entry.dwSize = size_of::<HEAPENTRY32>();

        if let Err(error) = unsafe { Heap32First(&mut entry, pid, heap_id) } {
            if unsafe { GetLastError() } == ERROR_NO_MORE_FILES {
                return Ok(Vec::new());
            }

            return Err(format!(
                "Could not enumerate heap {heap_id} for process {pid}: {error}"
            ));
        }

        let mut entries = Vec::new();

        loop {
            entries.push(ProcessHeapEntry {
                process_id: entry.th32ProcessID,
                heap_id: entry.th32HeapID as u64,
                address: entry.dwAddress as u64,
                size: entry.dwBlockSize as u64,
                flags: entry.dwFlags.0,
                entry_type: classify_heap_entry_flags(entry.dwFlags.0).to_string(),
                lock_count: entry.dwLockCount,
            });

            if let Err(error) = unsafe { Heap32Next(&mut entry) } {
                if unsafe { GetLastError() } == ERROR_NO_MORE_FILES {
                    break;
                }

                return Err(format!(
                    "Heap block enumeration failed for process {pid}: {error}"
                ));
            }
        }

        Ok(entries)
    })();

    result
}

#[cfg(not(windows))]
pub fn enumerate_heap_entries(_pid: u32, _heap_id: u64) -> Result<Vec<ProcessHeapEntry>, String> {
    Err("Heap enumeration is currently supported only on Windows".to_string())
}

#[cfg(not(windows))]
pub fn enumerate_heaps(_pid: u32) -> Result<Vec<ProcessHeap>, String> {
    Err("Heap enumeration is currently supported only on Windows".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_zero_process_id() {
        let result = enumerate_heaps(0);

        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), "Process ID must be greater than zero");
    }

    #[cfg(windows)]
    #[test]
    fn enumerates_current_process_heaps() {
        let pid = std::process::id();

        let heaps = enumerate_heaps(pid).expect("Should enumerate current process heaps");

        assert!(!heaps.is_empty());

        for heap in heaps {
            assert_eq!(heap.process_id, pid);
            assert_ne!(heap.heap_id, 0);
        }
    }

    #[cfg(windows)]
    #[test]
    fn rejects_nonexistent_process() {
        let result = enumerate_heaps(u32::MAX);

        assert!(result.is_err());
    }

    #[test]
    fn rejects_zero_process_id_for_heap_entries() {
        let result = enumerate_heap_entries(0, 1);

        assert_eq!(result.unwrap_err(), "Process ID must be greater than zero");
    }

    #[test]
    fn rejects_zero_heap_id() {
        let result = enumerate_heap_entries(std::process::id(), 0);

        assert_eq!(result.unwrap_err(), "Heap ID must be greater than zero");
    }

    #[test]
    fn classifies_fixed_heap_entry() {
        assert_eq!(classify_heap_entry_flags(0x01), "Fixed (unmovable)");
    }

    #[test]
    fn classifies_free_heap_entry() {
        assert_eq!(classify_heap_entry_flags(0x02), "Free (unused)");
    }

    #[test]
    fn classifies_movable_heap_entry() {
        assert_eq!(classify_heap_entry_flags(0x04), "Movable");
    }

    #[test]
    fn identifies_unknown_heap_entry_flags() {
        assert_eq!(classify_heap_entry_flags(0), "Unknown");
        assert_eq!(classify_heap_entry_flags(0x08), "Unknown");
        assert_eq!(classify_heap_entry_flags(0x03), "Unknown");
    }
}
