#![cfg(windows)]

use crate::model::{AdapterKind, NetworkInfo};
use anyhow::{anyhow, Result};
use std::collections::{HashMap, VecDeque};
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::net::Ipv4Addr;
use std::sync::Once;
use std::time::Instant;

#[cfg(windows)]
use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, INVALID_HANDLE_VALUE, NO_ERROR};
#[cfg(windows)]
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GetIfEntry2, GetIpNetTable, IcmpCloseHandle, IcmpCreateFile,
    IcmpSendEcho, SendARP, GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_INCLUDE_PREFIX, ICMP_ECHO_REPLY,
    IF_TYPE_ETHERNET_CSMACD, IF_TYPE_IEEE80211, IF_TYPE_PPP, IF_TYPE_SOFTWARE_LOOPBACK,
    IF_TYPE_TUNNEL, IP_ADAPTER_ADDRESSES_LH, MIB_IF_ROW2, MIB_IPNETROW_LH, MIB_IPNETTABLE,
};
#[cfg(windows)]
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
#[cfg(windows)]
use windows_sys::Win32::Networking::WinSock::{
    getnameinfo, WSAStartup, AF_INET, IN_ADDR, IN_ADDR_0, NI_NAMEREQD, SOCKADDR, SOCKADDR_IN,
    WSADATA,
};

#[cfg(windows)]
fn ensure_wsa_init() {
    static INIT: Once = Once::new();
    INIT.call_once(|| unsafe {
        let mut data: WSADATA = zeroed();
        let _ = WSAStartup(0x0202, &mut data);
    });
}

#[cfg(windows)]
unsafe fn pwstr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *ptr.add(len) != 0 {
        len += 1;
    }
    let slice = std::slice::from_raw_parts(ptr, len);
    String::from_utf16_lossy(slice)
}

#[cfg(windows)]
unsafe fn pstr_to_string(ptr: *const u8) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *ptr.add(len) != 0 {
        len += 1;
    }
    let slice = std::slice::from_raw_parts(ptr, len);
    String::from_utf8_lossy(slice).into_owned()
}

#[cfg(windows)]
unsafe fn sockaddr_to_ipv4(sa: *const SOCKADDR) -> Option<Ipv4Addr> {
    if sa.is_null() {
        return None;
    }
    if (*sa).sa_family != AF_INET {
        return None;
    }
    let sin = sa as *const SOCKADDR_IN;
    let addr = (*sin).sin_addr.S_un.S_addr;
    // S_addr is stored in network byte order (big endian bytes in memory)
    let bytes = addr.to_ne_bytes();
    Some(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]))
}

fn format_mac(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 6 || bytes.iter().take(6).all(|&b| b == 0) {
        return None;
    }
    Some(format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    ))
}

fn classify_adapter(if_type: u32, name: &str, desc: &str) -> AdapterKind {
    let combined = format!("{} {}", name, desc).to_ascii_lowercase();
    if combined.contains("vpn")
        || combined.contains("wireguard")
        || combined.contains("tailscale")
        || combined.contains("zerotier")
        || combined.contains("openvpn")
        || combined.contains("nordlynx")
        || combined.contains("cisco anyconnect")
        || combined.contains("wintun")
        || combined.contains("tap-windows")
        || if_type == IF_TYPE_PPP
        || if_type == IF_TYPE_TUNNEL
    {
        return AdapterKind::Vpn;
    }
    if combined.contains("wsl")
        || combined.contains("hyper-v")
        || combined.contains("vethernet")
        || combined.contains("virtualbox")
        || combined.contains("vmware")
        || combined.contains("docker")
        || combined.contains("virtual")
    {
        return AdapterKind::Virtual;
    }
    if if_type == IF_TYPE_IEEE80211
        || combined.contains("wi-fi")
        || combined.contains("wifi")
        || combined.contains("wireless")
        || combined.contains("wlan")
    {
        return AdapterKind::WiFi;
    }
    if if_type == IF_TYPE_ETHERNET_CSMACD || combined.contains("ethernet") {
        return AdapterKind::Ethernet;
    }
    AdapterKind::Other
}

/// Enumerate active IPv4 network adapters on Windows via `GetAdaptersAddresses`.
#[cfg(windows)]
pub fn enumerate_networks() -> Result<Vec<NetworkInfo>> {
    let flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_INCLUDE_PREFIX;
    let mut buf_len: u32 = 32 * 1024;
    let mut buffer = vec![0u8; buf_len as usize];

    let mut ret = unsafe {
        GetAdaptersAddresses(
            AF_INET as u32,
            flags,
            std::ptr::null(),
            buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
            &mut buf_len,
        )
    };

    if ret == ERROR_BUFFER_OVERFLOW {
        buffer.resize(buf_len as usize, 0);
        ret = unsafe {
            GetAdaptersAddresses(
                AF_INET as u32,
                flags,
                std::ptr::null(),
                buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut buf_len,
            )
        };
    }

    if ret != NO_ERROR {
        return Err(anyhow!("GetAdaptersAddresses failed with error {}", ret));
    }

    let mut networks = Vec::new();
    let mut ptr = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;

    while !ptr.is_null() {
        unsafe {
            let adapter = &*ptr;
            ptr = adapter.Next;

            if adapter.IfType == IF_TYPE_SOFTWARE_LOOPBACK {
                continue;
            }
            let is_up = adapter.OperStatus == IfOperStatusUp;
            if !is_up {
                continue;
            }

            let id = pstr_to_string(adapter.AdapterName);
            let name = pwstr_to_string(adapter.FriendlyName);
            let description = pwstr_to_string(adapter.Description);
            let kind = classify_adapter(adapter.IfType, &name, &description);
            let luid = adapter.Luid.Value;

            let mac_len = (adapter.PhysicalAddressLength as usize).min(adapter.PhysicalAddress.len());
            let mac = format_mac(&adapter.PhysicalAddress[..mac_len]);

            let speed_bps = adapter.TransmitLinkSpeed.max(adapter.ReceiveLinkSpeed);
            let link_speed_mbps = if speed_bps > 0 && speed_bps < u64::MAX / 2 {
                Some(speed_bps / 1_000_000)
            } else {
                None
            };

            // First IPv4 gateway
            let mut gateway = None;
            let mut gw_ptr = adapter.FirstGatewayAddress;
            while !gw_ptr.is_null() {
                if let Some(ip) = sockaddr_to_ipv4((*gw_ptr).Address.lpSockaddr) {
                    if !ip.is_unspecified() {
                        gateway = Some(ip);
                        break;
                    }
                }
                gw_ptr = (*gw_ptr).Next;
            }

            // IPv4 DNS servers
            let mut dns_servers = Vec::new();
            let mut dns_ptr = adapter.FirstDnsServerAddress;
            while !dns_ptr.is_null() {
                if let Some(ip) = sockaddr_to_ipv4((*dns_ptr).Address.lpSockaddr) {
                    if !ip.is_unspecified() && !dns_servers.contains(&ip) {
                        dns_servers.push(ip);
                    }
                }
                dns_ptr = (*dns_ptr).Next;
            }

            // Unicast IPv4 addresses
            let mut uni_ptr = adapter.FirstUnicastAddress;
            while !uni_ptr.is_null() {
                if let Some(ipv4) = sockaddr_to_ipv4((*uni_ptr).Address.lpSockaddr) {
                    if !ipv4.is_loopback() && !ipv4.is_link_local() && !ipv4.is_unspecified() {
                        let prefix_len = (*uni_ptr).OnLinkPrefixLength.clamp(1, 32);
                        let (rx_bytes, tx_bytes) = get_interface_octets(&name, luid).unwrap_or((0, 0));
                        networks.push(NetworkInfo {
                            id: format!("{}:{}", id, ipv4),
                            name: name.clone(),
                            description: description.clone(),
                            kind,
                            ipv4,
                            prefix_len,
                            gateway,
                            dns_servers: dns_servers.clone(),
                            mac: mac.clone(),
                            link_speed_mbps,
                            is_up,
                            luid,
                            last_rx_bytes: rx_bytes,
                            last_tx_bytes: tx_bytes,
                            rx_bps: 0,
                            tx_bps: 0,
                            peak_rx_bps: 0,
                            peak_tx_bps: 0,
                            rx_history: VecDeque::new(),
                            tx_history: VecDeque::new(),
                        });
                    }
                }
                uni_ptr = (*uni_ptr).Next;
            }
        }
    }

    // Sort primary networks first (those with a gateway, then Wi-Fi/Ethernet before VPN/Virtual)
    networks.sort_by_key(|n| {
        let gw_rank = if n.gateway.is_some() { 0 } else { 1 };
        let kind_rank = match n.kind {
            AdapterKind::Ethernet => 0,
            AdapterKind::WiFi => 1,
            AdapterKind::Vpn => 2,
            AdapterKind::Other => 3,
            AdapterKind::Virtual => 4,
        };
        (gw_rank, kind_rank, n.name.clone())
    });

    Ok(networks)
}

/// Read exact 64-bit RX/TX byte counters (`InOctets`, `OutOctets`) for an adapter LUID.
#[cfg(windows)]
pub fn get_interface_octets(_iface_name: &str, luid: u64) -> Option<(u64, u64)> {
    unsafe {
        let mut row: MIB_IF_ROW2 = zeroed();
        row.InterfaceLuid.Value = luid;
        if GetIfEntry2(&mut row) == NO_ERROR {
            Some((row.InOctets, row.OutOctets))
        } else {
            None
        }
    }
}

/// Read the Windows OS IPv4 ARP cache via `GetIpNetTable`.
#[cfg(windows)]
pub fn read_arp_table() -> HashMap<Ipv4Addr, String> {
    let mut map = HashMap::new();
    let mut size: u32 = 0;

    unsafe {
        let _ = GetIpNetTable(std::ptr::null_mut(), &mut size, 0);
        if size == 0 {
            return map;
        }
        let mut buf = vec![0u8; size as usize + 1024];
        size = buf.len() as u32;
        if GetIpNetTable(buf.as_mut_ptr() as *mut MIB_IPNETTABLE, &mut size, 0) != NO_ERROR {
            return map;
        }
        let table = &*(buf.as_ptr() as *const MIB_IPNETTABLE);
        let count = table.dwNumEntries as usize;
        let first_row = table.table.as_ptr();
        for i in 0..count {
            let row: &MIB_IPNETROW_LH = &*first_row.add(i);
            // Type 3 = dynamic, 4 = static; ignore invalid (2) / broadcast
            let row_type = row.Anonymous.dwType;
            if row_type != 3 && row_type != 4 {
                continue;
            }
            let bytes = row.dwAddr.to_ne_bytes();
            let ip = Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
            if ip.is_multicast() || ip.is_broadcast() || ip.octets()[3] == 255 {
                continue;
            }
            let len = (row.dwPhysAddrLen as usize).min(row.bPhysAddr.len());
            if let Some(mac) = format_mac(&row.bPhysAddr[..len]) {
                if mac != "FF:FF:FF:FF:FF:FF" {
                    map.insert(ip, mac);
                }
            }
        }
    }
    map
}

/// Active L2 ARP probe via Windows `SendARP` — works WITHOUT admin privileges or Npcap!
/// Returns the resolved MAC address if the target responds on the local link.
#[cfg(windows)]
pub fn send_arp_probe(target: Ipv4Addr, src_ip: Ipv4Addr) -> Option<String> {
    let dest = u32::from_ne_bytes(target.octets());
    let src = u32::from_ne_bytes(src_ip.octets());
    let mut mac_buf = [0u8; 8];
    let mut mac_len: u32 = 6;

    let ret = unsafe {
        SendARP(
            dest,
            src,
            mac_buf.as_mut_ptr() as *mut c_void,
            &mut mac_len,
        )
    };
    if ret == NO_ERROR && mac_len >= 6 {
        format_mac(&mac_buf[..mac_len as usize])
    } else {
        None
    }
}

/// Native Windows ICMP Echo via `IcmpSendEcho` — works WITHOUT admin privileges!
/// Measures accurate RTT in milliseconds (using high-res monotonic timer for sub-ms precision).
#[cfg(windows)]
pub fn icmp_ping(target: Ipv4Addr, timeout_ms: u32) -> Option<f64> {
    unsafe {
        let handle = IcmpCreateFile();
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return None;
        }

        let dest = u32::from_ne_bytes(target.octets());
        let payload = b"ip-finder-probe-01234567";
        let reply_size = size_of::<ICMP_ECHO_REPLY>() + payload.len() + 32;
        let mut reply_buf = vec![0u8; reply_size];

        let started = Instant::now();
        let count = IcmpSendEcho(
            handle,
            dest,
            payload.as_ptr() as *const c_void,
            payload.len() as u16,
            std::ptr::null(),
            reply_buf.as_mut_ptr() as *mut c_void,
            reply_size as u32,
            timeout_ms,
        );
        let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
        let _ = IcmpCloseHandle(handle);

        if count > 0 {
            let reply = &*(reply_buf.as_ptr() as *const ICMP_ECHO_REPLY);
            if reply.Status == 0 {
                // Windows RoundTripTime is integer ms; use elapsed_ms for sub-ms accuracy when < 2ms
                let rtt = if reply.RoundTripTime == 0 {
                    elapsed_ms.max(0.1)
                } else {
                    reply.RoundTripTime as f64
                };
                return Some(rtt);
            }
        }
        None
    }
}

/// Reverse DNS lookup using Windows Winsock `getnameinfo`.
#[cfg(windows)]
pub fn reverse_dns_lookup(ip: Ipv4Addr) -> Option<String> {
    ensure_wsa_init();
    unsafe {
        let sin = SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: 0,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(ip.octets()),
                },
            },
            sin_zero: [0; 8],
        };
        let mut host_buf = [0u8; 256];
        let ret = getnameinfo(
            &sin as *const SOCKADDR_IN as *const SOCKADDR,
            size_of::<SOCKADDR_IN>() as i32,
            host_buf.as_mut_ptr(),
            host_buf.len() as u32,
            std::ptr::null_mut(),
            0,
            NI_NAMEREQD as i32,
        );
        if ret == 0 {
            let nul = host_buf
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(host_buf.len());
            let name = String::from_utf8_lossy(&host_buf[..nul]).trim().to_string();
            if !name.is_empty() && name != ip.to_string() {
                return Some(name);
            }
        }
        None
    }
}

/// Returns the local Windows machine's computer name.
#[cfg(windows)]
pub fn local_hostname() -> Option<String> {
    std::env::var("COMPUTERNAME")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}
