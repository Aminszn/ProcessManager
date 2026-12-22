use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct ProcessModule {
    pub name: String,
    pub path: String,
    pub base_address: u64,
    pub size: u64,
}

#[cfg(windows)]
pub fn enumerate_modules(pid: u32) -> Result<Vec<ProcessModule>, String> {
    use std::mem::size_of;

    use windows::Win32::Foundation::{CloseHandle, ERROR_NO_MORE_FILES, GetLastError};
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, Module32NextW, TH32CS_SNAPMODULE,
        TH32CS_SNAPMODULE32,
    };

    if pid == 0 {
        return Err("Process ID must be greater than zero".to_string());
    }

    let snapshot =
        unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) }.map_err(
            |error| format!("Could not create module snapshot for process {pid}: {error}"),
        )?;

    let result = (|| {
        let mut entry = MODULEENTRY32W::default();
        entry.dwSize = size_of::<MODULEENTRY32W>() as u32;

        unsafe { Module32FirstW(snapshot, &mut entry) }
            .map_err(|error| format!("Could not enumerate modules for process {pid}: {error}"))?;

        let mut modules = Vec::new();

        loop {
            let name_length = entry
                .szModule
                .iter()
                .position(|&character| character == 0)
                .unwrap_or(entry.szModule.len());

            let path_length = entry
                .szExePath
                .iter()
                .position(|&character| character == 0)
                .unwrap_or(entry.szExePath.len());

            modules.push(ProcessModule {
                name: String::from_utf16_lossy(&entry.szModule[..name_length]),
                path: String::from_utf16_lossy(&entry.szExePath[..path_length]),
                base_address: entry.modBaseAddr as usize as u64,
                size: entry.modBaseSize as u64,
            });

            let next_result = unsafe { Module32NextW(snapshot, &mut entry) };

            if next_result.is_err() {
                if unsafe { GetLastError() } == ERROR_NO_MORE_FILES {
                    break;
                }

                return Err(format!(
                    "Module enumeration failed for process {pid}: {}",
                    next_result.unwrap_err()
                ));
            }
        }

        Ok(modules)
    })();

    unsafe {
        let _ = CloseHandle(snapshot);
    }

    result
}

#[cfg(not(windows))]
pub fn enumerate_modules(_pid: u32) -> Result<Vec<ProcessModule>, String> {
    Err("Module enumeration is currently supported only on Windows".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_zero_process_id() {
        let result = enumerate_modules(0);

        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), "Process ID must be greater than zero");
    }

    #[cfg(windows)]
    #[test]
    fn enumerates_current_process_modules() {
        let pid = std::process::id();

        let modules = enumerate_modules(pid).expect("Should enumerate current process modules");

        assert!(!modules.is_empty());

        for module in modules {
            assert!(!module.name.is_empty());
            assert!(!module.path.is_empty());
            assert!(module.size > 0);
        }
    }

    #[cfg(windows)]
    #[test]
    fn rejects_nonexistent_process() {
        let result = enumerate_modules(u32::MAX);

        assert!(result.is_err());
    }
}
