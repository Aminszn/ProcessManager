use sysinfo::{ProcessRefreshKind, System};

use super::information::ProcessInformation;
use super::network::collect_network_connections;

pub fn enumerate_processes() -> Result<Vec<ProcessInformation>, String> {
    let mut system = System::new_all()
        .map_err(|error| format!("Could not initialize system information: {error}"))?;

    system.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::everything().without_tasks(),
    );

    // Collect all network connections once, indexed by owning PID.
    let mut network_connections = collect_network_connections()?;

    let mut processes: Vec<ProcessInformation> = system
        .processes()
        .values()
        .map(|process| {
            let pid = process.pid().as_u32();

            let command_line: Vec<String> = process
                .cmd()
                .iter()
                .map(|argument| argument.to_string_lossy().into_owned())
                .collect();

            ProcessInformation {
                pid,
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
                network_connections: network_connections.remove(&pid).unwrap_or_default(),
            }
        })
        .collect();

    processes.sort_by_key(|process| process.pid);

    Ok(processes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enumerates_running_processes() {
        let processes = enumerate_processes().expect("Should enumerate running processes");

        assert!(!processes.is_empty());
    }

    #[test]
    fn includes_current_process() {
        let current_pid = std::process::id();

        let processes = enumerate_processes().expect("Should enumerate running processes");

        assert!(processes.iter().any(|process| process.pid == current_pid));
    }

    #[test]
    fn returns_processes_sorted_by_pid() {
        let processes = enumerate_processes().expect("Should enumerate running processes");

        let mut pids: Vec<u32> = processes.iter().map(|process| process.pid).collect();

        let original_pids = pids.clone();
        pids.sort_unstable();

        assert_eq!(original_pids, pids);
    }

    #[test]
    fn process_entries_have_required_fields() {
        let processes = enumerate_processes().expect("Should enumerate running processes");

        for process in processes {
            assert!(!process.name.is_empty());
            assert!(!process.status.is_empty());
        }
    }
}
