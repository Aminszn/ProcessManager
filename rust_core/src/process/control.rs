use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Threading::{
    ABOVE_NORMAL_PRIORITY_CLASS, BELOW_NORMAL_PRIORITY_CLASS, GetProcessAffinityMask,
    HIGH_PRIORITY_CLASS, IDLE_PRIORITY_CLASS, NORMAL_PRIORITY_CLASS, OpenProcess,
    PROCESS_QUERY_INFORMATION, PROCESS_SET_INFORMATION, PROCESS_SUSPEND_RESUME, PROCESS_TERMINATE,
    REALTIME_PRIORITY_CLASS, SetPriorityClass, SetProcessAffinityMask, TerminateProcess,
};

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtSuspendProcess(process_handle: HANDLE) -> i32;
    fn NtResumeProcess(process_handle: HANDLE) -> i32;
}

pub fn suspend_process(pid: u32) -> Result<(), String> {
    change_process_state(pid, true)
}

pub fn resume_process(pid: u32) -> Result<(), String> {
    change_process_state(pid, false)
}

pub fn terminate_process(pid: u32) -> Result<(), String> {
    if pid == 0 {
        return Err("Process ID must be greater than zero".to_string());
    }

    let process_handle = unsafe { OpenProcess(PROCESS_TERMINATE, false, pid) }
        .map_err(|error| format!("Could not open process {pid} for termination: {error}"))?;

    let termination_result = unsafe { TerminateProcess(process_handle, 1) };

    let close_result = unsafe { CloseHandle(process_handle) };

    termination_result.map_err(|error| format!("Could not terminate process {pid}: {error}"))?;

    close_result
        .map_err(|error| format!("Could not close process handle for PID {pid}: {error}"))?;

    Ok(())
}

pub fn set_process_priority(pid: u32, priority: &str) -> Result<(), String> {
    if pid == 0 {
        return Err("Process ID must be greater than zero".to_string());
    }

    let priority_class = match priority {
        "idle" => IDLE_PRIORITY_CLASS,
        "below_normal" => BELOW_NORMAL_PRIORITY_CLASS,
        "normal" => NORMAL_PRIORITY_CLASS,
        "above_normal" => ABOVE_NORMAL_PRIORITY_CLASS,
        "high" => HIGH_PRIORITY_CLASS,
        "realtime" => REALTIME_PRIORITY_CLASS,
        _ => return Err(format!("Unsupported process priority: {priority}")),
    };

    let process_handle = unsafe { OpenProcess(PROCESS_SET_INFORMATION, false, pid) }
        .map_err(|error| format!("Could not open process {pid} to change priority: {error}"))?;

    let priority_result = unsafe { SetPriorityClass(process_handle, priority_class) };

    let close_result = unsafe { CloseHandle(process_handle) };

    priority_result
        .map_err(|error| format!("Could not set priority for process {pid}: {error}"))?;

    close_result
        .map_err(|error| format!("Could not close process handle for PID {pid}: {error}"))?;

    Ok(())
}

pub fn get_process_affinity(pid: u32) -> Result<(usize, usize), String> {
    if pid == 0 {
        return Err("Process ID must be greater than zero".to_string());
    }

    let process_handle = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION, false, pid) }
        .map_err(|error| format!("Could not open process {pid} to retrieve affinity: {error}"))?;

    let mut process_affinity_mask = 0usize;
    let mut system_affinity_mask = 0usize;

    let affinity_result = unsafe {
        GetProcessAffinityMask(
            process_handle,
            &mut process_affinity_mask,
            &mut system_affinity_mask,
        )
    };

    let close_result = unsafe { CloseHandle(process_handle) };

    affinity_result
        .map_err(|error| format!("Could not retrieve affinity for process {pid}: {error}"))?;

    close_result
        .map_err(|error| format!("Could not close process handle for PID {pid}: {error}"))?;

    Ok((process_affinity_mask, system_affinity_mask))
}

pub fn set_process_affinity(pid: u32, affinity_mask: usize) -> Result<(), String> {
    if pid == 0 {
        return Err("Process ID must be greater than zero".to_string());
    }

    if affinity_mask == 0 {
        return Err("Process affinity mask must not be zero".to_string());
    }

    let process_handle = unsafe { OpenProcess(PROCESS_SET_INFORMATION, false, pid) }
        .map_err(|error| format!("Could not open process {pid} to set affinity: {error}"))?;

    let affinity_result = unsafe { SetProcessAffinityMask(process_handle, affinity_mask) };

    let close_result = unsafe { CloseHandle(process_handle) };

    affinity_result
        .map_err(|error| format!("Could not set affinity for process {pid}: {error}"))?;

    close_result
        .map_err(|error| format!("Could not close process handle for PID {pid}: {error}"))?;

    Ok(())
}

fn change_process_state(pid: u32, suspend: bool) -> Result<(), String> {
    if pid == 0 {
        return Err("Process ID must be greater than zero".to_string());
    }

    let process_handle = unsafe { OpenProcess(PROCESS_SUSPEND_RESUME, false, pid) }
        .map_err(|error| format!("Could not open process {pid}: {error}"))?;

    let status = unsafe {
        if suspend {
            NtSuspendProcess(process_handle)
        } else {
            NtResumeProcess(process_handle)
        }
    };

    let close_result = unsafe { CloseHandle(process_handle) };

    if status < 0 {
        return Err(format!(
            "Could not {} process {pid}: NTSTATUS 0x{:08X}",
            if suspend { "suspend" } else { "resume" },
            status as u32
        ));
    }

    close_result
        .map_err(|error| format!("Could not close process handle for PID {pid}: {error}"))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_zero_process_id_when_suspending() {
        let result = suspend_process(0);

        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), "Process ID must be greater than zero");
    }

    #[test]
    fn rejects_zero_process_id_when_resuming() {
        let result = resume_process(0);

        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), "Process ID must be greater than zero");
    }

    #[test]
    fn rejects_nonexistent_process_when_suspending() {
        let result = suspend_process(u32::MAX);

        assert!(result.is_err());
    }

    #[test]
    fn rejects_nonexistent_process_when_resuming() {
        let result = resume_process(u32::MAX);

        assert!(result.is_err());
    }
    #[test]
    fn rejects_zero_process_id_when_terminating() {
        let result = terminate_process(0);

        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), "Process ID must be greater than zero");
    }

    #[test]
    fn rejects_nonexistent_process_when_terminating() {
        let result = terminate_process(u32::MAX);

        assert!(result.is_err());
    }

    #[test]
    fn rejects_zero_process_id_when_setting_priority() {
        let result = set_process_priority(0, "normal");

        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), "Process ID must be greater than zero");
    }

    #[test]
    fn rejects_unsupported_priority() {
        let result = set_process_priority(1234, "invalid");

        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), "Unsupported process priority: invalid");
    }

    #[test]
    fn rejects_nonexistent_process_when_setting_priority() {
        let result = set_process_priority(u32::MAX, "normal");

        assert!(result.is_err());
    }

    #[test]
    fn rejects_zero_process_id_when_getting_affinity() {
        let result = get_process_affinity(0);

        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), "Process ID must be greater than zero");
    }

    #[test]
    fn rejects_zero_process_id_when_setting_affinity() {
        let result = set_process_affinity(0, 1);

        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), "Process ID must be greater than zero");
    }

    #[test]
    fn rejects_zero_affinity_mask() {
        let result = set_process_affinity(1234, 0);

        assert!(result.is_err());
        assert_eq!(
            result.unwrap_err(),
            "Process affinity mask must not be zero"
        );
    }

    #[test]
    fn rejects_nonexistent_process_when_getting_affinity() {
        let result = get_process_affinity(u32::MAX);

        assert!(result.is_err());
    }

    #[test]
    fn rejects_nonexistent_process_when_setting_affinity() {
        let result = set_process_affinity(u32::MAX, 1);

        assert!(result.is_err());
    }
}
