use serde::Serialize;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};

use super::network::{ProcessNetworkConnection, collect_network_connections};

#[derive(Debug, Clone, Serialize)]
pub struct ProcessInformation {
    pub pid: u32,
    pub name: String,
    pub parent_pid: Option<u32>,
    pub status: String,
    pub executable_path: Option<String>,
    pub command_line: Option<Vec<String>>,
    pub working_directory: Option<String>,
    pub creation_time: Option<u64>,
    pub owner_id: Option<String>,
    pub memory_rss_bytes: Option<u64>,
    pub memory_vms_bytes: Option<u64>,
    pub network_connections: Vec<ProcessNetworkConnection>,
}

pub fn get_process_information(pid: u32) -> Result<ProcessInformation, String> {
    if pid == 0 {
        return Err("Process ID must be greater than zero".to_string());
    }

    let mut system = System::new()
        .map_err(|error| format!("Could not initialize system information: {error}"))?;

    let process_pid = Pid::from_u32(pid);

    system.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[process_pid]),
        true,
        ProcessRefreshKind::everything().without_tasks(),
    );

    let process = system
        .process(process_pid)
        .ok_or_else(|| format!("Process {pid} was not found or could not be accessed"))?;

    let command_line: Vec<String> = process
        .cmd()
        .iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect();

    let mut all_network_connections = collect_network_connections()?;
    let network_connections = all_network_connections.remove(&pid).unwrap_or_default();

    Ok(ProcessInformation {
        pid: process.pid().as_u32(),
        name: process.name().to_string_lossy().into_owned(),
        parent_pid: process.parent().map(|parent| parent.as_u32()),
        status: format!("{:?}", process.status()),
        executable_path: process
            .exe()
            .map(|path| path.to_string_lossy().into_owned()),
        command_line: if command_line.is_empty() {
            None
        } else {
            Some(command_line)
        },
        working_directory: process
            .cwd()
            .map(|path| path.to_string_lossy().into_owned()),
        creation_time: match process.start_time() {
            0 => None,
            timestamp => Some(timestamp),
        },
        owner_id: process.user_id().map(|owner| format!("{owner:?}")),
        memory_rss_bytes: match process.memory() {
            0 => None,
            value => Some(value),
        },
        memory_vms_bytes: match process.virtual_memory() {
            0 => None,
            value => Some(value),
        },
        network_connections,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_zero_process_id() {
        let result = get_process_information(0);

        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), "Process ID must be greater than zero");
    }

    #[test]
    fn retrieves_current_process_information() {
        let pid = std::process::id();

        let information =
            get_process_information(pid).expect("Should retrieve the current process");

        assert_eq!(information.pid, pid);
        assert!(!information.name.is_empty());
        assert!(!information.status.is_empty());
    }

    #[test]
    fn rejects_nonexistent_process() {
        let result = get_process_information(u32::MAX);

        assert!(result.is_err());
    }

    #[test]
    fn process_information_serializes_to_json() {
        let information = get_process_information(std::process::id())
            .expect("Should retrieve the current process");

        let json = serde_json::to_value(information).expect("Should serialize process information");

        assert!(json["pid"].is_number());
        assert!(json["name"].is_string());
        assert!(json["status"].is_string());
        assert!(json["network_connections"].is_array());
    }
}
