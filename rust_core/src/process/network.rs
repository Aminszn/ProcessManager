use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct ProcessNetworkConnection {
    pub protocol: String,
    pub local_address: String,
    pub local_port: u16,
    pub remote_address: Option<String>,
    pub remote_port: Option<u16>,
    pub state: Option<String>,
}

#[cfg(windows)]
mod windows_network {
    use super::ProcessNetworkConnection;
    use std::collections::HashMap;
    use std::mem::size_of;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::ptr;

    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    };

    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Tcp4Row {
        state: u32,
        local_address: u32,
        local_port: u32,
        remote_address: u32,
        remote_port: u32,
        owning_pid: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Tcp6Row {
        local_address: [u8; 16],
        local_scope_id: u32,
        local_port: u32,
        remote_address: [u8; 16],
        remote_scope_id: u32,
        remote_port: u32,
        state: u32,
        owning_pid: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Udp4Row {
        local_address: u32,
        local_port: u32,
        owning_pid: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Udp6Row {
        local_address: [u8; 16],
        local_scope_id: u32,
        local_port: u32,
        owning_pid: u32,
    }

    fn read_table(
        mut query: impl FnMut(Option<*mut std::ffi::c_void>, *mut u32) -> u32,
    ) -> Result<Vec<u8>, String> {
        let mut size = 0u32;

        let status = query(None, &mut size);

        if status != ERROR_INSUFFICIENT_BUFFER && status != 0 {
            return Err(format!("Network table size query failed: {status}"));
        }

        if size == 0 {
            return Ok(Vec::new());
        }

        for _ in 0..3 {
            let mut buffer = vec![0u64; (size as usize).div_ceil(8)];

            let status = query(Some(buffer.as_mut_ptr().cast()), &mut size);

            if status == 0 {
                let bytes = unsafe {
                    std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), size as usize)
                };

                return Ok(bytes.to_vec());
            }

            if status != ERROR_INSUFFICIENT_BUFFER {
                return Err(format!("Network table query failed: {status}"));
            }

            if size == 0 {
                return Ok(Vec::new());
            }
        }

        Err("Network table changed repeatedly during collection".to_string())
    }

    fn read_rows<T: Copy>(bytes: &[u8]) -> Result<Vec<T>, String> {
        if bytes.len() < size_of::<u32>() {
            return Err("Network table header is incomplete".to_string());
        }

        let count =
            u32::from_ne_bytes(bytes[0..4].try_into().expect("Four-byte table header")) as usize;

        let rows_size = count
            .checked_mul(size_of::<T>())
            .ok_or_else(|| "Network table size overflow".to_string())?;

        let required_size = size_of::<u32>()
            .checked_add(rows_size)
            .ok_or_else(|| "Network table size overflow".to_string())?;

        if required_size > bytes.len() {
            return Err("Network table contains incomplete records".to_string());
        }

        let mut rows = Vec::with_capacity(count);

        for index in 0..count {
            let offset = size_of::<u32>() + index * size_of::<T>();

            let row = unsafe { ptr::read_unaligned(bytes.as_ptr().add(offset).cast::<T>()) };

            rows.push(row);
        }

        Ok(rows)
    }

    fn decode_port(port: u32) -> u16 {
        u16::from_be(port as u16)
    }

    fn tcp_state(state: u32) -> Option<String> {
        let value = match state {
            1 => "CLOSED",
            2 => "LISTEN",
            3 => "SYN_SENT",
            4 => "SYN_RECEIVED",
            5 => "ESTABLISHED",
            6 => "FIN_WAIT_1",
            7 => "FIN_WAIT_2",
            8 => "CLOSE_WAIT",
            9 => "CLOSING",
            10 => "LAST_ACK",
            11 => "TIME_WAIT",
            12 => "DELETE_TCB",
            _ => return None,
        };

        Some(value.to_string())
    }

    fn collect_tcp4(
        connections: &mut HashMap<u32, Vec<ProcessNetworkConnection>>,
    ) -> Result<(), String> {
        let bytes = read_table(|table, size| unsafe {
            GetExtendedTcpTable(table, size, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)
        })?;

        for row in read_rows::<Tcp4Row>(&bytes)? {
            connections
                .entry(row.owning_pid)
                .or_default()
                .push(ProcessNetworkConnection {
                    protocol: "TCP".to_string(),
                    local_address: Ipv4Addr::from(row.local_address.to_ne_bytes()).to_string(),
                    local_port: decode_port(row.local_port),
                    remote_address: Some(
                        Ipv4Addr::from(row.remote_address.to_ne_bytes()).to_string(),
                    ),
                    remote_port: Some(decode_port(row.remote_port)),
                    state: tcp_state(row.state),
                });
        }

        Ok(())
    }

    fn collect_tcp6(
        connections: &mut HashMap<u32, Vec<ProcessNetworkConnection>>,
    ) -> Result<(), String> {
        let bytes = read_table(|table, size| unsafe {
            GetExtendedTcpTable(table, size, false, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0)
        })?;

        for row in read_rows::<Tcp6Row>(&bytes)? {
            connections
                .entry(row.owning_pid)
                .or_default()
                .push(ProcessNetworkConnection {
                    protocol: "TCP".to_string(),
                    local_address: Ipv6Addr::from(row.local_address).to_string(),
                    local_port: decode_port(row.local_port),
                    remote_address: Some(Ipv6Addr::from(row.remote_address).to_string()),
                    remote_port: Some(decode_port(row.remote_port)),
                    state: tcp_state(row.state),
                });
        }

        Ok(())
    }

    fn collect_udp4(
        connections: &mut HashMap<u32, Vec<ProcessNetworkConnection>>,
    ) -> Result<(), String> {
        let bytes = read_table(|table, size| unsafe {
            GetExtendedUdpTable(table, size, false, AF_INET, UDP_TABLE_OWNER_PID, 0)
        })?;

        for row in read_rows::<Udp4Row>(&bytes)? {
            connections
                .entry(row.owning_pid)
                .or_default()
                .push(ProcessNetworkConnection {
                    protocol: "UDP".to_string(),
                    local_address: Ipv4Addr::from(row.local_address.to_ne_bytes()).to_string(),
                    local_port: decode_port(row.local_port),
                    remote_address: None,
                    remote_port: None,
                    state: None,
                });
        }

        Ok(())
    }

    fn collect_udp6(
        connections: &mut HashMap<u32, Vec<ProcessNetworkConnection>>,
    ) -> Result<(), String> {
        let bytes = read_table(|table, size| unsafe {
            GetExtendedUdpTable(table, size, false, AF_INET6, UDP_TABLE_OWNER_PID, 0)
        })?;

        for row in read_rows::<Udp6Row>(&bytes)? {
            connections
                .entry(row.owning_pid)
                .or_default()
                .push(ProcessNetworkConnection {
                    protocol: "UDP".to_string(),
                    local_address: Ipv6Addr::from(row.local_address).to_string(),
                    local_port: decode_port(row.local_port),
                    remote_address: None,
                    remote_port: None,
                    state: None,
                });
        }

        Ok(())
    }

    pub fn collect_network_connections()
    -> Result<HashMap<u32, Vec<ProcessNetworkConnection>>, String> {
        let mut connections = HashMap::new();

        collect_tcp4(&mut connections)?;
        collect_tcp6(&mut connections)?;
        collect_udp4(&mut connections)?;
        collect_udp6(&mut connections)?;

        Ok(connections)
    }
}

#[cfg(windows)]
pub use windows_network::collect_network_connections;

#[cfg(not(windows))]
pub fn collect_network_connections() -> Result<HashMap<u32, Vec<ProcessNetworkConnection>>, String>
{
    Err("Process network collection is currently supported only on Windows".to_string())
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::net::{TcpListener, UdpSocket};

    #[test]
    fn collects_current_process_tcp_and_udp_endpoints() {
        let tcp_listener = TcpListener::bind("127.0.0.1:0").expect("Should create TCP listener");

        let udp_socket = UdpSocket::bind("127.0.0.1:0").expect("Should create UDP socket");

        let tcp_port = tcp_listener.local_addr().unwrap().port();
        let udp_port = udp_socket.local_addr().unwrap().port();

        let pid = std::process::id();

        let connections =
            collect_network_connections().expect("Should collect network connections");

        let process_connections = connections
            .get(&pid)
            .expect("Current process should have network endpoints");

        assert!(
            process_connections.iter().any(|connection| {
                connection.protocol == "TCP"
                    && connection.local_port == tcp_port
                    && connection.state.as_deref() == Some("LISTEN")
            }),
            "TCP listener should appear in the process connection table"
        );

        assert!(
            process_connections.iter().any(|connection| {
                connection.protocol == "UDP"
                    && connection.local_port == udp_port
                    && connection.state.is_none()
            }),
            "UDP socket should appear in the process connection table"
        );
    }
}
