use crate::network::platform;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::timeout;

/// Multi-protocol hostname resolution:
/// 1. Reverse DNS (PTR via OS resolver)
/// 2. NetBIOS Name Service (UDP 137 Node Status query — Windows PCs, NAS, Samba, Printers)
/// 3. Unicast mDNS PTR query (UDP 5353 — Apple, Linux Avahi, IoT)
pub async fn resolve_hostname(ip: Ipv4Addr) -> Option<String> {
    // Launch NetBIOS + mDNS concurrently with OS reverse DNS for speed
    let nb_fut = nbns_lookup(ip);
    let mdns_fut = mdns_reverse_lookup(ip);
    let rdns_fut = tokio::task::spawn_blocking(move || platform::reverse_dns_lookup(ip));

    // Check fast LAN protocols first (NBNS / mDNS) and OS reverse DNS
    let (nb, mdns, rdns_res) = tokio::join!(
        timeout(Duration::from_millis(450), nb_fut),
        timeout(Duration::from_millis(450), mdns_fut),
        timeout(Duration::from_millis(900), rdns_fut),
    );

    if let Ok(Ok(Some(name))) = rdns_res {
        return Some(clean_hostname(&name));
    }
    if let Ok(Some(name)) = mdns {
        return Some(clean_hostname(&name));
    }
    if let Ok(Some(name)) = nb {
        return Some(clean_hostname(&name));
    }
    None
}

fn clean_hostname(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_string()
}

/// Sends a standard RFC 1002 NetBIOS Node Status Request (NBSTAT) to UDP port 137.
async fn nbns_lookup(ip: Ipv4Addr) -> Option<String> {
    let socket = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    let target = SocketAddrV4::new(ip, 137);

    // 50-byte NBSTAT wildcard '*' query packet
    let packet: [u8; 50] = [
        0xAB, 0xCD, // Transaction ID
        0x00, 0x00, // Flags: standard query
        0x00, 0x01, // Questions: 1
        0x00, 0x00, // Answer RRs: 0
        0x00, 0x00, // Authority RRs: 0
        0x00, 0x00, // Additional RRs: 0
        0x20, // Name length: 32
        // Encoded '*' (0x2A -> 'C','K') followed by 15 NUL bytes ('A','A')
        b'C', b'K', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A',
        b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A',
        b'A', b'A', 0x00, // End of name
        0x00, 0x21, // Type: NBSTAT
        0x00, 0x01, // Class: IN
    ];

    socket.send_to(&packet, target).await.ok()?;
    let mut buf = [0u8; 512];
    let (len, _) = socket.recv_from(&mut buf).await.ok()?;
    if len < 57 {
        return None;
    }

    // Response header (12) + question/name (34) + type/class/ttl/rdlen (10) = offset 56 -> num_names
    let num_names = buf[56] as usize;
    let mut offset = 57;
    for _ in 0..num_names {
        if offset + 18 > len {
            break;
        }
        let name_bytes = &buf[offset..offset + 15];
        let suffix = buf[offset + 15];
        let flags = u16::from_be_bytes([buf[offset + 16], buf[offset + 17]]);
        let is_group = (flags & 0x8000) != 0;
        offset += 18;

        // Unique Workstation (0x00) or File Server (0x20) name
        if !is_group && (suffix == 0x00 || suffix == 0x20) {
            let name = String::from_utf8_lossy(name_bytes).trim().to_string();
            if !name.is_empty() && !name.starts_with("__") {
                return Some(name);
            }
        }
    }
    None
}

/// Sends a unicast mDNS reverse PTR query (`d.c.b.a.in-addr.arpa`) to UDP 5353.
async fn mdns_reverse_lookup(ip: Ipv4Addr) -> Option<String> {
    let socket = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    let target = SocketAddrV4::new(ip, 5353);

    let octets = ip.octets();
    let labels = [
        octets[3].to_string(),
        octets[2].to_string(),
        octets[1].to_string(),
        octets[0].to_string(),
        "in-addr".to_string(),
        "arpa".to_string(),
    ];

    let mut packet = vec![
        0x00, 0x00, // Transaction ID
        0x00, 0x00, // Flags
        0x00, 0x01, // Questions: 1
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    for label in &labels {
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0x00); // Root label
    packet.extend_from_slice(&[0x00, 0x0C]); // Type: PTR
    packet.extend_from_slice(&[0x80, 0x01]); // Class: IN with unicast-response bit set

    socket.send_to(&packet, target).await.ok()?;
    let mut buf = [0u8; 512];
    let (len, _) = socket.recv_from(&mut buf).await.ok()?;
    parse_dns_ptr_response(&buf[..len])
}

fn parse_dns_ptr_response(data: &[u8]) -> Option<String> {
    if data.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([data[4], data[5]]) as usize;
    let ancount = u16::from_be_bytes([data[6], data[7]]) as usize;
    if ancount == 0 {
        return None;
    }

    let mut pos = 12;
    for _ in 0..qdcount {
        pos = skip_dns_name(data, pos)?;
        pos = pos.checked_add(4)?;
    }

    for _ in 0..ancount {
        pos = skip_dns_name(data, pos)?;
        if pos + 10 > data.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let rdlen = u16::from_be_bytes([data[pos + 8], data[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > data.len() {
            return None;
        }
        if rtype == 12 {
            // PTR record
            return decode_dns_name(data, pos, 0);
        }
        pos += rdlen;
    }
    None
}

fn skip_dns_name(data: &[u8], mut pos: usize) -> Option<usize> {
    let mut hops = 0;
    while pos < data.len() && hops < 64 {
        let len = data[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            return Some(pos + 2);
        }
        pos = pos.checked_add(1 + len as usize)?;
        hops += 1;
    }
    None
}

fn decode_dns_name(data: &[u8], mut pos: usize, depth: u8) -> Option<String> {
    if depth > 5 {
        return None;
    }
    let mut parts = Vec::new();
    while pos < data.len() {
        let len = data[pos];
        if len == 0 {
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= data.len() {
                return None;
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (data[pos + 1] as usize);
            if let Some(rest) = decode_dns_name(data, ptr, depth + 1) {
                parts.push(rest);
            }
            break;
        }
        let start = pos + 1;
        let end = start + len as usize;
        if end > data.len() {
            return None;
        }
        parts.push(String::from_utf8_lossy(&data[start..end]).into_owned());
        pos = end;
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("."))
    }
}
