//! Strictly read-only Windows IP Helper API (`iphlpapi.dll`) connection collector.
//!
//! Uses `GetExtendedTcpTable` with `TCP_TABLE_OWNER_PID_ALL` for IPv4 (`AF_INET`)
//! and IPv6 (`AF_INET6`). Never calls any mutating networking API (such as `SetTcpEntry`)
//! and requires neither a packet driver nor elevated administrator privileges.

use crate::config::Config;
use crate::model::{ConnectionState, Protocol, RawConnection};
use crate::platform::{
    filter_outbound_connections, parse_windows_ipv4, parse_windows_port, ConnectionCollector,
    PlatformError, PlatformResult,
};
use std::ffi::c_void;
use std::mem::size_of;
use std::net::{IpAddr, Ipv6Addr};
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6TABLE_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
    TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

const MAX_BUFFER_RETRIES: usize = 6;

/// Read-only Windows IP Helper API collector for outbound TCPv4/TCPv6 connections.
#[derive(Debug, Default)]
pub struct WindowsIpHelperCollector;

impl WindowsIpHelperCollector {
    pub const fn new() -> Self {
        Self
    }

    /// Reads the complete IPv4 TCP table (`GetExtendedTcpTable` + `AF_INET`).
    pub fn read_tcp4_table() -> PlatformResult<Vec<RawConnection>> {
        let buf = fetch_extended_tcp_table(u32::from(AF_INET))?;
        if buf.is_empty() {
            return Ok(Vec::new());
        }
        let byte_len = buf.len() * size_of::<u32>();
        if byte_len < size_of::<u32>() {
            return Ok(Vec::new());
        }

        // SAFETY: `buf` is 4-byte aligned (`Vec<u32>`) and has length >= `size_of::<u32>()`.
        // We validate `num_entries` against `byte_len` before reading `MIB_TCPROW_OWNER_PID` rows.
        let rows = unsafe {
            let table_ptr = buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>();
            let count = (*table_ptr).dwNumEntries as usize;
            let header_bytes = size_of::<u32>();
            let max_entries = (byte_len - header_bytes) / size_of::<MIB_TCPROW_OWNER_PID>();
            let safe_count = count.min(max_entries);
            let first_row = std::ptr::addr_of!((*table_ptr).table).cast::<MIB_TCPROW_OWNER_PID>();
            std::slice::from_raw_parts(first_row, safe_count)
        };

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(RawConnection {
                pid: row.dwOwningPid,
                protocol: Protocol::Tcp4,
                local_ip: IpAddr::V4(parse_windows_ipv4(row.dwLocalAddr)),
                local_port: parse_windows_port(row.dwLocalPort),
                remote_ip: IpAddr::V4(parse_windows_ipv4(row.dwRemoteAddr)),
                remote_port: parse_windows_port(row.dwRemotePort),
                state: ConnectionState::from_windows_tcp_state(row.dwState),
            });
        }
        Ok(out)
    }

    /// Reads the complete IPv6 TCP table (`GetExtendedTcpTable` + `AF_INET6`).
    pub fn read_tcp6_table() -> PlatformResult<Vec<RawConnection>> {
        let buf = fetch_extended_tcp_table(u32::from(AF_INET6))?;
        if buf.is_empty() {
            return Ok(Vec::new());
        }
        let byte_len = buf.len() * size_of::<u32>();
        if byte_len < size_of::<u32>() {
            return Ok(Vec::new());
        }

        // SAFETY: `buf` is 4-byte aligned (`Vec<u32>`) and validated against `byte_len`
        // before slicing `MIB_TCP6ROW_OWNER_PID`.
        let rows = unsafe {
            let table_ptr = buf.as_ptr().cast::<MIB_TCP6TABLE_OWNER_PID>();
            let count = (*table_ptr).dwNumEntries as usize;
            let header_bytes = size_of::<u32>();
            let max_entries = (byte_len - header_bytes) / size_of::<MIB_TCP6ROW_OWNER_PID>();
            let safe_count = count.min(max_entries);
            let first_row = std::ptr::addr_of!((*table_ptr).table).cast::<MIB_TCP6ROW_OWNER_PID>();
            std::slice::from_raw_parts(first_row, safe_count)
        };

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(RawConnection {
                pid: row.dwOwningPid,
                protocol: Protocol::Tcp6,
                local_ip: IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)),
                local_port: parse_windows_port(row.dwLocalPort),
                remote_ip: IpAddr::V6(Ipv6Addr::from(row.ucRemoteAddr)),
                remote_port: parse_windows_port(row.dwRemotePort),
                state: ConnectionState::from_windows_tcp_state(row.dwState),
            });
        }
        Ok(out)
    }

    /// Reads the count of locally bound UDPv4 + UDPv6 endpoints (`GetExtendedUdpTable`).
    ///
    /// Note: Windows IP Helper UDP tables expose local bound endpoints and owning PIDs,
    /// not remote peer addresses (which require ETW or a WFP driver).
    pub fn count_bound_udp_sockets() -> PlatformResult<usize> {
        let mut total = 0usize;
        for (af, is_v6) in [(u32::from(AF_INET), false), (u32::from(AF_INET6), true)] {
            let buf = fetch_extended_udp_table(af)?;
            if buf.is_empty() {
                continue;
            }
            let byte_len = buf.len() * size_of::<u32>();
            if byte_len < size_of::<u32>() {
                continue;
            }
            // SAFETY: `buf` is 4-byte aligned and holds at least the leading `dwNumEntries` u32.
            let count = unsafe {
                if is_v6 {
                    (*buf.as_ptr().cast::<MIB_UDP6TABLE_OWNER_PID>()).dwNumEntries as usize
                } else {
                    (*buf.as_ptr().cast::<MIB_UDPTABLE_OWNER_PID>()).dwNumEntries as usize
                }
            };
            total += count;
        }
        Ok(total)
    }
}

impl ConnectionCollector for WindowsIpHelperCollector {
    fn collect_outbound(&mut self, config: &Config) -> PlatformResult<Vec<RawConnection>> {
        let mut all = Self::read_tcp4_table()?;
        // IPv6 may be disabled on some Windows configurations; treat absence gracefully.
        if let Ok(mut v6) = Self::read_tcp6_table() {
            all.append(&mut v6);
        }
        Ok(filter_outbound_connections(all, config))
    }

    fn backend_name(&self) -> &'static str {
        "Windows IP Helper API (GetExtendedTcpTable, read-only)"
    }
}

fn fetch_extended_tcp_table(address_family: u32) -> PlatformResult<Vec<u32>> {
    let mut needed_bytes: u32 = 0;

    // Initial size probe.
    // SAFETY: Passing null buffer with size 0 queries the required buffer size.
    let probe_rc = unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &raw mut needed_bytes,
            0,
            address_family,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };

    if probe_rc == NO_ERROR || needed_bytes == 0 {
        return Ok(Vec::new());
    }
    if probe_rc != ERROR_INSUFFICIENT_BUFFER {
        return Err(PlatformError::OsApi {
            api: "GetExtendedTcpTable",
            code: probe_rc,
        });
    }

    for _ in 0..MAX_BUFFER_RETRIES {
        // Allocate aligned u32 buffer with modest headroom to absorb concurrent socket churn.
        let alloc_bytes = (needed_bytes as usize).saturating_add(4096);
        let words = alloc_bytes.div_ceil(size_of::<u32>());
        let mut buf = vec![0u32; words];
        let mut buf_size = (buf.len() * size_of::<u32>()) as u32;

        // SAFETY: `buf` is valid writable memory of `buf_size` bytes.
        let rc = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr().cast::<c_void>(),
                &raw mut buf_size,
                0,
                address_family,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };

        if rc == NO_ERROR {
            let used_words = (buf_size as usize).div_ceil(size_of::<u32>());
            buf.truncate(used_words.min(buf.len()));
            return Ok(buf);
        }
        if rc == ERROR_INSUFFICIENT_BUFFER {
            needed_bytes = buf_size.max(needed_bytes.saturating_mul(2));
            continue;
        }
        return Err(PlatformError::OsApi {
            api: "GetExtendedTcpTable",
            code: rc,
        });
    }

    Err(PlatformError::Other(
        "GetExtendedTcpTable exceeded retry limit due to rapid socket table growth".to_string(),
    ))
}

fn fetch_extended_udp_table(address_family: u32) -> PlatformResult<Vec<u32>> {
    let mut needed_bytes: u32 = 0;

    // SAFETY: Null buffer probe returns required byte size.
    let probe_rc = unsafe {
        GetExtendedUdpTable(
            std::ptr::null_mut(),
            &raw mut needed_bytes,
            0,
            address_family,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };

    if probe_rc == NO_ERROR || needed_bytes == 0 {
        return Ok(Vec::new());
    }
    if probe_rc != ERROR_INSUFFICIENT_BUFFER {
        return Err(PlatformError::OsApi {
            api: "GetExtendedUdpTable",
            code: probe_rc,
        });
    }

    for _ in 0..MAX_BUFFER_RETRIES {
        let alloc_bytes = (needed_bytes as usize).saturating_add(2048);
        let words = alloc_bytes.div_ceil(size_of::<u32>());
        let mut buf = vec![0u32; words];
        let mut buf_size = (buf.len() * size_of::<u32>()) as u32;

        // SAFETY: `buf` is valid writable memory of `buf_size` bytes.
        let rc = unsafe {
            GetExtendedUdpTable(
                buf.as_mut_ptr().cast::<c_void>(),
                &raw mut buf_size,
                0,
                address_family,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };

        if rc == NO_ERROR {
            let used_words = (buf_size as usize).div_ceil(size_of::<u32>());
            buf.truncate(used_words.min(buf.len()));
            return Ok(buf);
        }
        if rc == ERROR_INSUFFICIENT_BUFFER {
            needed_bytes = buf_size.max(needed_bytes.saturating_mul(2));
            continue;
        }
        return Err(PlatformError::OsApi {
            api: "GetExtendedUdpTable",
            code: rc,
        });
    }

    Err(PlatformError::Other(
        "GetExtendedUdpTable exceeded retry limit".to_string(),
    ))
}
