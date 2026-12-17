#![cfg(target_os = "linux")]

use crate::model::{AdapterKind, NetworkInfo};
use anyhow::{anyhow, Result};
use std::collections::{HashMap, VecDeque};
use std::ffi::{CStr, c_char};
use std::fs;
use std::mem::{size_of, zeroed};
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::path::Path;
use std::process::Command;
use std::time::Instant;

/// Enumerate active IPv4 network interfaces on Linux using `getifaddrs`,
/// `/sys/class/net`, `/proc/net/route`, and `/etc/resolv.conf` (no root required).
pub fn enumerate_networks() -> Result<Vec<NetworkInfo>> {
    let gateways = parse_proc_routes();
    let dns_servers = parse_resolv_conf();
    let mut networks = Vec::new();

    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 {
            return Err(anyhow!("getifaddrs failed"));
        }

        let mut cur = ifap;
        while !cur.is_null() {
            let ifa = &*cur;
            cur = ifa.ifa_next;

            if ifa.ifa_name.is_null() || ifa.ifa_addr.is_null() {
                continue;
            }
            let flags = ifa.ifa_flags as i32;
            let is_up = (flags & libc::IFF_UP) != 0;
            let is_loopback = (flags & libc::IFF_LOOPBACK) != 0;
            if !is_up || is_loopback {
                continue;
            }

            if (*ifa.ifa_addr).sa_family as i32 != libc::AF_INET {
                continue;
            }

            let name = CStr::from_ptr(ifa.ifa_name)
                .to_string_lossy()
                .into_owned();

            let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
            let ipv4 = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            if ipv4.is_loopback() || ipv4.is_link_local() || ipv4.is_unspecified() {
                continue;
            }

            let prefix_len = if !ifa.ifa_netmask.is_null() {
                let mask_sin = &*(ifa.ifa_netmask as *const libc::sockaddr_in);
                let mask_u32 = u32::from_be(mask_sin.sin_addr.s_addr);
                (mask_u32.count_ones() as u8).clamp(1, 32)
            } else {
                24
            };

            let kind = classify_linux_interface(&name);
            let description = read_interface_description(&name, kind);
            let mac = read_sys_mac(&name);
            let link_speed_mbps = read_sys_speed(&name);
            let gateway = gateways.get(&name).copied();
            let (rx_bytes, tx_bytes) = get_interface_octets(&name, 0).unwrap_or((0, 0));

            networks.push(NetworkInfo {
                id: format!("{}:{}", name, ipv4),
                name: name.clone(),
                description,
                kind,
                ipv4,
                prefix_len,
                gateway,
                dns_servers: dns_servers.clone(),
                mac,
                link_speed_mbps,
                is_up,
                luid: 0,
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

        libc::freeifaddrs(ifap);
    }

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

/// Read exact 64-bit RX/TX byte counters from `/sys/class/net/<iface>/statistics/`.
pub fn get_interface_octets(iface_name: &str, _luid: u64) -> Option<(u64, u64)> {
    let base = format!("/sys/class/net/{}/statistics", iface_name);
    let rx = fs::read_to_string(format!("{}/rx_bytes", base))
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()?;
    let tx = fs::read_to_string(format!("{}/tx_bytes", base))
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()?;
    Some((rx, tx))
}

/// Read the Linux kernel ARP cache from `/proc/net/arp`.
pub fn read_arp_table() -> HashMap<Ipv4Addr, String> {
    let Ok(content) = fs::read_to_string("/proc/net/arp") else {
        return HashMap::new();
    };
    parse_proc_arp(&content)
}

pub(crate) fn parse_proc_arp(content: &str) -> HashMap<Ipv4Addr, String> {
    let mut map = HashMap::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        // Flags: 0x0 = incomplete, 0x2 = complete, 0x6 = complete+perm
        if cols[2] == "0x0" {
            continue;
        }
        let Ok(ip) = cols[0].parse::<Ipv4Addr>() else {
            continue;
        };
        if ip.is_multicast() || ip.is_broadcast() || ip.octets()[3] == 255 {
            continue;
        }
        let mac = cols[3].to_ascii_uppercase();
        if mac.len() == 17 && mac != "00:00:00:00:00:00" && mac != "FF:FF:FF:FF:FF:FF" {
            map.insert(ip, mac);
        }
    }
    map
}

/// Triggers the Linux kernel to issue an L2 ARP resolution without requiring root
/// by sending a 1-byte UDP datagram to the target IP. Resolved MACs are then harvested
/// from `/proc/net/arp` after the sweep completes.
pub fn send_arp_probe(target: Ipv4Addr, _src_ip: Ipv4Addr) -> Option<String> {
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        let _ = sock.set_nonblocking(true);
        let _ = sock.send_to(&[0u8], SocketAddrV4::new(target, 9));
    }
    None
}

/// Non-root ICMP ping on Linux:
/// 1. Attempts Linux unprivileged ICMP DGRAM socket (`SOCK_DGRAM`, `IPPROTO_ICMP`)
///    for fast, sub-ms native RTT without spawning subprocesses.
/// 2. Falls back automatically to system `ping -n -c 1 -W 1` if `ping_group_range`
///    restricts unprivileged ICMP sockets.
pub fn icmp_ping(target: Ipv4Addr, timeout_ms: u32) -> Option<f64> {
    match icmp_dgram_ping(target, timeout_ms) {
        Ok(res) => res,
        Err(()) => icmp_ping_cli_fallback(target, timeout_ms),
    }
}

/// Returns `Ok(Some(rtt_ms))` on reply, `Ok(None)` on timeout, or `Err(())` if
/// unprivileged ICMP DGRAM sockets are disallowed by kernel sysctl.
fn icmp_dgram_ping(target: Ipv4Addr, timeout_ms: u32) -> std::result::Result<Option<f64>, ()> {
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_ICMP);
        if fd < 0 {
            return Err(());
        }

        let tv = libc::timeval {
            tv_sec: (timeout_ms / 1000) as libc::time_t,
            tv_usec: ((timeout_ms % 1000) * 1000) as libc::suseconds_t,
        };
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const libc::timeval as *const libc::c_void,
            size_of::<libc::timeval>() as libc::socklen_t,
        );
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_SNDTIMEO,
            &tv as *const libc::timeval as *const libc::c_void,
            size_of::<libc::timeval>() as libc::socklen_t,
        );

        let dest = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 0,
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes(target.octets()),
            },
            sin_zero: [0; 8],
        };

        // Build 16-byte ICMP Echo Request (type=8, code=0)
        let mut pkt = [0u8; 16];
        pkt[0] = 8; // ICMP_ECHO
        pkt[1] = 0; // code
        pkt[6] = 0;
        pkt[7] = 1; // seq = 1
        pkt[8..16].copy_from_slice(b"ipfinder");
        let csum = internet_checksum(&pkt);
        pkt[2] = (csum >> 8) as u8;
        pkt[3] = (csum & 0xFF) as u8;

        let started = Instant::now();
        let sent = libc::sendto(
            fd,
            pkt.as_ptr() as *const libc::c_void,
            pkt.len(),
            0,
            &dest as *const libc::sockaddr_in as *const libc::sockaddr,
            size_of::<libc::sockaddr_in>() as libc::socklen_t,
        );
        if sent < 0 {
            libc::close(fd);
            return Ok(None);
        }

        let mut buf = [0u8; 128];
        let mut from: libc::sockaddr_in = zeroed();
        let mut from_len = size_of::<libc::sockaddr_in>() as libc::socklen_t;
        let recvd = libc::recvfrom(
            fd,
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
            0,
            &mut from as *mut libc::sockaddr_in as *mut libc::sockaddr,
            &mut from_len,
        );
        let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
        libc::close(fd);

        if recvd >= 8 && buf[0] == 0 {
            // ICMP Echo Reply (type=0)
            Ok(Some(elapsed_ms.max(0.1)))
        } else {
            Ok(None)
        }
    }
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += (rem as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn icmp_ping_cli_fallback(target: Ipv4Addr, timeout_ms: u32) -> Option<f64> {
    let wait_sec = ((timeout_ms + 999) / 1000).max(1).to_string();
    let output = Command::new("ping")
        .args(["-n", "-c", "1", "-W", &wait_sec, &target.to_string()])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_linux_ping_rtt(&stdout)
}

pub(crate) fn parse_linux_ping_rtt(stdout: &str) -> Option<f64> {
    let idx = stdout.find("time=")?;
    let rest = &stdout[idx + 5..];
    let num_str: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    num_str.parse::<f64>().ok()
}

/// Reverse DNS lookup via POSIX `getnameinfo`.
pub fn reverse_dns_lookup(ip: Ipv4Addr) -> Option<String> {
    unsafe {
        let sin = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 0,
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes(ip.octets()),
            },
            sin_zero: [0; 8],
        };
        let mut host_buf = [0 as c_char; 256];
        let ret = libc::getnameinfo(
            &sin as *const libc::sockaddr_in as *const libc::sockaddr,
            size_of::<libc::sockaddr_in>() as libc::socklen_t,
            host_buf.as_mut_ptr(),
            host_buf.len() as libc::socklen_t,
            std::ptr::null_mut(),
            0,
            libc::NI_NAMEREQD,
        );
        if ret == 0 {
            let name = CStr::from_ptr(host_buf.as_ptr())
                .to_string_lossy()
                .trim()
                .to_string();
            if !name.is_empty() && name != ip.to_string() {
                return Some(name);
            }
        }
        None
    }
}

/// Returns the local machine's hostname via `gethostname` (fallback `/etc/hostname`).
pub fn local_hostname() -> Option<String> {
    unsafe {
        let mut buf = [0 as c_char; 256];
        if libc::gethostname(buf.as_mut_ptr(), buf.len()) == 0 {
            buf[buf.len() - 1] = 0;
            let name = CStr::from_ptr(buf.as_ptr())
                .to_string_lossy()
                .trim()
                .to_string();
            if !name.is_empty() {
                return Some(name);
            }
        }
    }
    fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn parse_proc_routes() -> HashMap<String, Ipv4Addr> {
    let Ok(content) = fs::read_to_string("/proc/net/route") else {
        return HashMap::new();
    };
    parse_proc_routes_str(&content)
}

pub(crate) fn parse_proc_routes_str(content: &str) -> HashMap<String, Ipv4Addr> {
    let mut gateways = HashMap::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let iface = cols[0];
        let dest = cols[1];
        let gw_hex = cols[2];
        let flags = u32::from_str_radix(cols[3], 16).unwrap_or(0);
        // Default route (dest == 00000000) with RTF_GATEWAY (0x2)
        if dest == "00000000" && (flags & 0x02) != 0 {
            if let Ok(raw) = u32::from_str_radix(gw_hex, 16) {
                let ip = Ipv4Addr::from(raw.to_ne_bytes());
                if !ip.is_unspecified() {
                    gateways.entry(iface.to_string()).or_insert(ip);
                }
            }
        }
    }
    gateways
}

fn parse_resolv_conf() -> Vec<Ipv4Addr> {
    let mut servers = read_nameservers("/etc/resolv.conf");
    // If systemd-resolved stub (127.0.0.53) is the only entry, also inspect upstream resolv.conf
    if servers.len() == 1 && servers[0] == Ipv4Addr::new(127, 0, 0, 53) {
        let upstream = read_nameservers("/run/systemd/resolve/resolv.conf");
        if !upstream.is_empty() {
            servers = upstream;
        }
    }
    servers
}

fn read_nameservers(path: &str) -> Vec<Ipv4Addr> {
    let Ok(content) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut list = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("nameserver") {
            if let Some(token) = rest.split_whitespace().next() {
                if let Ok(ip) = token.parse::<Ipv4Addr>() {
                    if !list.contains(&ip) {
                        list.push(ip);
                    }
                }
            }
        }
    }
    list
}

fn read_sys_mac(iface: &str) -> Option<String> {
    let raw = fs::read_to_string(format!("/sys/class/net/{}/address", iface)).ok()?;
    let mac = raw.trim().to_ascii_uppercase();
    if mac.len() == 17 && mac != "00:00:00:00:00:00" {
        Some(mac)
    } else {
        None
    }
}

fn read_sys_speed(iface: &str) -> Option<u64> {
    let raw = fs::read_to_string(format!("/sys/class/net/{}/speed", iface)).ok()?;
    let val = raw.trim().parse::<i64>().ok()?;
    if val > 0 {
        Some(val as u64)
    } else {
        None
    }
}

fn classify_linux_interface(name: &str) -> AdapterKind {
    let lower = name.to_ascii_lowercase();
    let sys_path = format!("/sys/class/net/{}", name);

    if Path::new(&format!("{}/wireless", sys_path)).exists()
        || fs::read_to_string(format!("{}/uevent", sys_path))
            .map(|u| u.contains("DEVTYPE=wlan"))
            .unwrap_or(false)
        || lower.starts_with("wl")
    {
        return AdapterKind::WiFi;
    }

    if Path::new(&format!("{}/tun_flags", sys_path)).exists()
        || lower.starts_with("wg")
        || lower.starts_with("tun")
        || lower.starts_with("tap")
        || lower.starts_with("ppp")
        || lower.starts_with("tailscale")
        || lower.starts_with("nordlynx")
        || lower.starts_with("zt")
    {
        return AdapterKind::Vpn;
    }

    if lower.starts_with("docker")
        || lower.starts_with("br-")
        || lower.starts_with("veth")
        || lower.starts_with("virbr")
        || lower.starts_with("vboxnet")
        || lower.starts_with("vmnet")
        || lower.starts_with("podman")
        || lower.starts_with("cni")
        || lower.starts_with("flannel")
        || lower.starts_with("lxc")
    {
        return AdapterKind::Virtual;
    }

    if let Ok(t) = fs::read_to_string(format!("{}/type", sys_path)) {
        if t.trim() == "1" {
            return AdapterKind::Ethernet;
        }
    }

    if lower.starts_with("en") || lower.starts_with("eth") {
        return AdapterKind::Ethernet;
    }

    AdapterKind::Other
}

fn read_interface_description(name: &str, kind: AdapterKind) -> String {
    let driver_link = format!("/sys/class/net/{}/device/driver", name);
    if let Ok(target) = fs::read_link(driver_link) {
        if let Some(driver) = target.file_name().and_then(|s| s.to_str()) {
            return format!("Linux {} ({})", kind.label(), driver);
        }
    }
    format!("Linux {} Interface", kind.label())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_arp_table() {
        let sample = "\
IP address       HW type     Flags       HW address            Mask     Device
192.168.50.1     0x1         0x2         fc:34:97:da:ba:50     *        wlan0
192.168.50.15    0x1         0x0         00:00:00:00:00:00     *        wlan0
192.168.50.41    0x1         0x2         78:28:ca:ad:9d:e2     *        wlan0
";
        let map = parse_proc_arp(sample);
        assert_eq!(map.len(), 2);
        assert_eq!(
            map.get(&Ipv4Addr::new(192, 168, 50, 1)).map(String::as_str),
            Some("FC:34:97:DA:BA:50")
        );
    }

    #[test]
    fn parses_linux_ping_output() {
        let out = "64 bytes from 192.168.50.1: icmp_seq=1 ttl=64 time=1.42 ms";
        assert_eq!(parse_linux_ping_rtt(out), Some(1.42));
    }

    #[test]
    fn parses_proc_routes() {
        let sample = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
wlan0\t00000000\t0132A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0
wlan0\t0032A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0
";
        let gws = parse_proc_routes_str(sample);
        assert_eq!(gws.get("wlan0"), Some(&Ipv4Addr::new(192, 168, 50, 1)));
    }
}
