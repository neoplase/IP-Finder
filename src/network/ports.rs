use crate::model::{Device, DeviceRole, PortInfo};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::timeout;

pub const COMMON_PORTS: &[(u16, &str)] = &[
    (21, "FTP"),
    (22, "SSH"),
    (23, "Telnet"),
    (53, "DNS"),
    (80, "HTTP"),
    (135, "RPC"),
    (139, "NetBIOS"),
    (443, "HTTPS"),
    (445, "SMB"),
    (548, "AFP"),
    (554, "RTSP"),
    (631, "IPP"),
    (1883, "MQTT"),
    (3306, "MySQL"),
    (3389, "RDP"),
    (5000, "UPnP/Web"),
    (5432, "Postgres"),
    (8000, "HTTP-Alt"),
    (8080, "HTTP-Alt"),
    (8443, "HTTPS-Alt"),
    (9100, "JetDirect"),
];

/// Fast concurrent TCP connect probe for common LAN service ports.
pub async fn scan_common_ports(ip: Ipv4Addr) -> Vec<PortInfo> {
    let mut handles = Vec::with_capacity(COMMON_PORTS.len());
    for &(port, service) in COMMON_PORTS {
        handles.push(tokio::spawn(async move {
            let addr = SocketAddrV4::new(ip, port);
            let open = matches!(
                timeout(Duration::from_millis(240), TcpStream::connect(addr)).await,
                Ok(Ok(_))
            );
            if open {
                Some(PortInfo {
                    port,
                    service: service.to_string(),
                })
            } else {
                None
            }
        }));
    }

    let mut found = Vec::new();
    for h in handles {
        if let Ok(Some(info)) = h.await {
            found.push(info);
        }
    }
    found.sort_by_key(|p| p.port);
    found
}

/// Quick TCP liveness check for hosts that block ICMP & ARP (e.g. across routed VPNs).
pub async fn tcp_liveness_probe(ip: Ipv4Addr) -> Option<f64> {
    let probe_ports = [80u16, 443, 22, 445, 3389];
    let started = std::time::Instant::now();
    for port in probe_ports {
        let addr = SocketAddrV4::new(ip, port);
        if let Ok(Ok(_)) = timeout(Duration::from_millis(180), TcpStream::connect(addr)).await {
            return Some(started.elapsed().as_secs_f64() * 1000.0);
        }
    }
    None
}

/// Infers a clean device role badge from gateway/local flags, MAC vendor, hostname, and open ports.
pub fn infer_device_role(device: &Device) -> DeviceRole {
    if device.is_gateway {
        return DeviceRole::Gateway;
    }
    if device.is_local {
        return DeviceRole::LocalHost;
    }

    let vendor = device.vendor.to_ascii_lowercase();
    let host = device
        .hostname
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    let has_port = |p: u16| device.open_ports.iter().any(|pi| pi.port == p);

    if vendor.contains("vmware")
        || vendor.contains("virtualbox")
        || vendor.contains("hyper-v")
        || vendor.contains("qemu")
        || vendor.contains("xen")
        || vendor.contains("docker")
    {
        return DeviceRole::VirtualMachine;
    }

    if has_port(9100)
        || has_port(631)
        || vendor.contains("brother")
        || vendor.contains("canon")
        || vendor.contains("epson")
        || host.contains("printer")
        || host.contains("laserjet")
    {
        return DeviceRole::Printer;
    }

    if vendor.contains("synology")
        || vendor.contains("qnap")
        || vendor.contains("raspberry")
        || host.contains("nas")
        || host.contains("srv")
        || host.contains("server")
        || host.contains("proxmox")
        || host.contains("truenas")
        || (has_port(22) && (has_port(80) || has_port(443) || has_port(3306) || has_port(5432)))
    {
        return DeviceRole::Server;
    }

    if vendor.contains("ubiquiti")
        || vendor.contains("mikrotik")
        || vendor.contains("cisco")
        || vendor.contains("netgear")
        || vendor.contains("tp-link")
        || vendor.contains("freebox")
        || vendor.contains("sagemcom")
        || vendor.contains("fritz")
        || vendor.contains("arris")
        || vendor.contains("technicolor")
        || vendor.contains("starlink")
        || (has_port(53) && (has_port(80) || has_port(443)))
    {
        return DeviceRole::NetworkGear;
    }

    if vendor.contains("espressif")
        || vendor.contains("hue")
        || vendor.contains("sonos")
        || vendor.contains("roku")
        || vendor.contains("amazon")
        || vendor.contains("nest")
        || vendor.contains("nintendo")
        || vendor.contains("sony")
        || has_port(1883)
        || has_port(554)
        || host.contains("esp")
        || host.contains("shelly")
        || host.contains("tasmota")
        || host.contains("chromecast")
        || host.contains("tv")
    {
        return DeviceRole::IoT;
    }

    if host.contains("iphone")
        || host.contains("ipad")
        || host.contains("android")
        || host.contains("pixel")
        || host.contains("galaxy")
        || vendor.contains("xiaomi")
        || vendor.contains("samsung")
    {
        return DeviceRole::Mobile;
    }

    if has_port(3389)
        || has_port(445)
        || has_port(135)
        || vendor.contains("intel")
        || vendor.contains("dell")
        || vendor.contains("lenovo")
        || vendor.contains("hp")
        || vendor.contains("asus")
        || vendor.contains("apple")
        || vendor.contains("microsoft")
        || vendor.contains("realtek")
        || host.contains("desktop")
        || host.contains("laptop")
        || host.contains("macbook")
        || host.contains("pc")
    {
        return DeviceRole::Workstation;
    }

    DeviceRole::Unknown
}
