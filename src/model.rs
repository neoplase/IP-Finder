use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::net::Ipv4Addr;

pub const MAX_RTT_HISTORY: usize = 60;
pub const MAX_BW_HISTORY: usize = 60;
pub const MAX_ALERTS: usize = 50;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdapterKind {
    WiFi,
    Ethernet,
    Vpn,
    Virtual,
    Other,
}

impl AdapterKind {
    pub fn label(self) -> &'static str {
        match self {
            AdapterKind::WiFi => "Wi-Fi",
            AdapterKind::Ethernet => "Ethernet",
            AdapterKind::Vpn => "VPN",
            AdapterKind::Virtual => "Virtual",
            AdapterKind::Other => "Network",
        }
    }

    pub fn simple_icon(self) -> &'static str {
        match self {
            AdapterKind::WiFi => "((•))",
            AdapterKind::Ethernet => "[ETH]",
            AdapterKind::Vpn => "[VPN]",
            AdapterKind::Virtual => "[VIRT]",
            AdapterKind::Other => "[NET]",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkInfo {
    pub id: String,
    pub name: String,
    pub description: String,
    pub kind: AdapterKind,
    pub ipv4: Ipv4Addr,
    pub prefix_len: u8,
    pub gateway: Option<Ipv4Addr>,
    pub dns_servers: Vec<Ipv4Addr>,
    pub mac: Option<String>,
    pub link_speed_mbps: Option<u64>,
    pub is_up: bool,
    pub luid: u64,
    #[serde(skip)]
    pub last_rx_bytes: u64,
    #[serde(skip)]
    pub last_tx_bytes: u64,
    #[serde(skip)]
    pub rx_bps: u64,
    #[serde(skip)]
    pub tx_bps: u64,
    #[serde(skip)]
    pub peak_rx_bps: u64,
    #[serde(skip)]
    pub peak_tx_bps: u64,
    #[serde(skip)]
    pub rx_history: VecDeque<u64>,
    #[serde(skip)]
    pub tx_history: VecDeque<u64>,
}

impl NetworkInfo {
    pub fn cidr_string(&self) -> String {
        format!("{}/{}", self.network_address(), self.prefix_len)
    }

    pub fn ip_cidr_string(&self) -> String {
        format!("{}/{}", self.ipv4, self.prefix_len)
    }

    pub fn subnet_mask(&self) -> u32 {
        if self.prefix_len == 0 {
            0
        } else if self.prefix_len >= 32 {
            u32::MAX
        } else {
            !0u32 << (32 - self.prefix_len)
        }
    }

    pub fn network_address(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.ipv4) & self.subnet_mask())
    }

    /// Number of usable host addresses in the subnet (capped at 65534 for display).
    pub fn usable_hosts(&self) -> u32 {
        if self.prefix_len >= 31 {
            return 1;
        }
        let host_bits = 32 - self.prefix_len;
        if host_bits >= 31 {
            return 65534;
        }
        ((1u32 << host_bits) - 2).max(1)
    }

    /// Returns the list of IPv4 addresses to actively scan.
    /// For subnets larger than /22 (e.g. /16 or /20), scopes active sweep to the local /24
    /// block containing our IP (plus the gateway) so scans stay fast (<2s).
    pub fn scan_targets(&self) -> Vec<Ipv4Addr> {
        let mask = self.subnet_mask();
        let net = u32::from(self.ipv4) & mask;
        let bcast = net | !mask;

        let (start, end) = if self.prefix_len >= 22 && self.prefix_len <= 30 {
            (net.saturating_add(1), bcast.saturating_sub(1))
        } else if self.prefix_len >= 31 {
            (u32::from(self.ipv4), u32::from(self.ipv4))
        } else {
            // Scope active sweep to our local /24 block for very wide subnets (/16, /8, etc.)
            let slash24_net = u32::from(self.ipv4) & 0xFFFF_FF00;
            (slash24_net + 1, slash24_net + 254)
        };

        let mut targets: Vec<Ipv4Addr> = (start..=end).map(Ipv4Addr::from).collect();
        if let Some(gw) = self.gateway {
            if !targets.contains(&gw) {
                targets.push(gw);
            }
        }
        targets
    }

    /// Base /24 network address used by the visual 256-slot Subnet Occupancy Map.
    pub fn map_base_u32(&self) -> u32 {
        u32::from(self.ipv4) & 0xFFFF_FF00
    }

    pub fn push_bandwidth(&mut self, rx_bytes: u64, tx_bytes: u64, elapsed_secs: f64) {
        if self.last_rx_bytes > 0 || self.last_tx_bytes > 0 {
            let drx = rx_bytes.saturating_sub(self.last_rx_bytes);
            let dtx = tx_bytes.saturating_sub(self.last_tx_bytes);
            let secs = elapsed_secs.max(0.1);
            self.rx_bps = (drx as f64 / secs) as u64;
            self.tx_bps = (dtx as f64 / secs) as u64;
            self.peak_rx_bps = self.peak_rx_bps.max(self.rx_bps);
            self.peak_tx_bps = self.peak_tx_bps.max(self.tx_bps);

            // Store KB/s (minimum 1 when non-zero so sparklines show subtle traffic)
            let rx_val = if self.rx_bps == 0 {
                0
            } else {
                (self.rx_bps / 1024).max(1)
            };
            let tx_val = if self.tx_bps == 0 {
                0
            } else {
                (self.tx_bps / 1024).max(1)
            };

            if self.rx_history.len() >= MAX_BW_HISTORY {
                self.rx_history.pop_front();
            }
            if self.tx_history.len() >= MAX_BW_HISTORY {
                self.tx_history.pop_front();
            }
            self.rx_history.push_back(rx_val);
            self.tx_history.push_back(tx_val);
        }
        self.last_rx_bytes = rx_bytes;
        self.last_tx_bytes = tx_bytes;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceStatus {
    Online,
    HighLatency,
    Offline,
}

impl DeviceStatus {
    pub fn symbol(self) -> &'static str {
        match self {
            DeviceStatus::Online => "●",
            DeviceStatus::HighLatency => "▲",
            DeviceStatus::Offline => "○",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            DeviceStatus::Online => "Online",
            DeviceStatus::HighLatency => "High RTT",
            DeviceStatus::Offline => "Offline",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceRole {
    Gateway,
    LocalHost,
    Server,
    Workstation,
    Mobile,
    IoT,
    Printer,
    NetworkGear,
    VirtualMachine,
    Unknown,
}

impl DeviceRole {
    pub fn tag(self) -> &'static str {
        match self {
            DeviceRole::Gateway => "GW",
            DeviceRole::LocalHost => "THIS",
            DeviceRole::Server => "SRV",
            DeviceRole::Workstation => "PC",
            DeviceRole::Mobile => "MOB",
            DeviceRole::IoT => "IoT",
            DeviceRole::Printer => "PRT",
            DeviceRole::NetworkGear => "NET",
            DeviceRole::VirtualMachine => "VM",
            DeviceRole::Unknown => "DEV",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            DeviceRole::Gateway => "Gateway / Router",
            DeviceRole::LocalHost => "Local Machine",
            DeviceRole::Server => "Server / NAS",
            DeviceRole::Workstation => "Workstation",
            DeviceRole::Mobile => "Mobile / Tablet",
            DeviceRole::IoT => "IoT / Smart Device",
            DeviceRole::Printer => "Printer",
            DeviceRole::NetworkGear => "Network Appliance",
            DeviceRole::VirtualMachine => "Virtual Machine",
            DeviceRole::Unknown => "Host",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortInfo {
    pub port: u16,
    pub service: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Device {
    pub ip: Ipv4Addr,
    pub hostname: Option<String>,
    pub mac: Option<String>,
    pub vendor: String,
    pub role: DeviceRole,
    pub status: DeviceStatus,
    pub rtt_ms: Option<f64>,
    #[serde(skip)]
    pub rtt_history: VecDeque<u64>,
    #[serde(skip)]
    pub raw_rtt_samples: VecDeque<f64>,
    pub ping_sent: u32,
    pub ping_received: u32,
    pub min_rtt_ms: Option<f64>,
    pub avg_rtt_ms: Option<f64>,
    pub max_rtt_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub open_ports: Vec<PortInfo>,
    pub discovery_sources: Vec<String>,
    pub first_seen: DateTime<Local>,
    pub last_seen: DateTime<Local>,
    pub is_new: bool,
    pub is_gateway: bool,
    pub is_local: bool,
    pub ports_scanned: bool,
}

impl Device {
    pub fn new(ip: Ipv4Addr) -> Self {
        let now = Local::now();
        Self {
            ip,
            hostname: None,
            mac: None,
            vendor: "Unknown".to_string(),
            role: DeviceRole::Unknown,
            status: DeviceStatus::Online,
            rtt_ms: None,
            rtt_history: VecDeque::with_capacity(MAX_RTT_HISTORY),
            raw_rtt_samples: VecDeque::with_capacity(MAX_RTT_HISTORY),
            ping_sent: 0,
            ping_received: 0,
            min_rtt_ms: None,
            avg_rtt_ms: None,
            max_rtt_ms: None,
            jitter_ms: None,
            open_ports: Vec::new(),
            discovery_sources: Vec::new(),
            first_seen: now,
            last_seen: now,
            is_new: false,
            is_gateway: false,
            is_local: false,
            ports_scanned: false,
        }
    }

    pub fn add_source(&mut self, src: &str) {
        if !self.discovery_sources.iter().any(|s| s == src) {
            self.discovery_sources.push(src.to_string());
        }
    }

    pub fn record_ping(&mut self, rtt: Option<f64>) {
        self.ping_sent = self.ping_sent.saturating_add(1);
        match rtt {
            Some(ms) => {
                self.ping_received = self.ping_received.saturating_add(1);
                self.rtt_ms = Some(ms);
                self.last_seen = Local::now();
                self.status = if ms >= 50.0 {
                    DeviceStatus::HighLatency
                } else {
                    DeviceStatus::Online
                };

                if self.raw_rtt_samples.len() >= MAX_RTT_HISTORY {
                    self.raw_rtt_samples.pop_front();
                }
                self.raw_rtt_samples.push_back(ms);

                // Store in 0.1ms units (min 1) so sub-ms LAN pings still draw crisp sparklines
                let scaled = (ms * 10.0).round().max(1.0) as u64;
                if self.rtt_history.len() >= MAX_RTT_HISTORY {
                    self.rtt_history.pop_front();
                }
                self.rtt_history.push_back(scaled);

                self.recompute_stats();
            }
            None => {
                if self.rtt_history.len() >= MAX_RTT_HISTORY {
                    self.rtt_history.pop_front();
                }
                self.rtt_history.push_back(0);
            }
        }
    }

    fn recompute_stats(&mut self) {
        if self.raw_rtt_samples.is_empty() {
            return;
        }
        let mut min = f64::MAX;
        let mut max = 0.0f64;
        let mut sum = 0.0f64;
        let mut jitter_sum = 0.0f64;
        let mut prev: Option<f64> = None;

        for &val in &self.raw_rtt_samples {
            if val < min {
                min = val;
            }
            if val > max {
                max = val;
            }
            sum += val;
            if let Some(p) = prev {
                jitter_sum += (val - p).abs();
            }
            prev = Some(val);
        }

        let count = self.raw_rtt_samples.len() as f64;
        self.min_rtt_ms = Some(min);
        self.max_rtt_ms = Some(max);
        self.avg_rtt_ms = Some(sum / count);
        if self.raw_rtt_samples.len() > 1 {
            self.jitter_ms = Some(jitter_sum / (self.raw_rtt_samples.len() - 1) as f64);
        } else {
            self.jitter_ms = Some(0.0);
        }
    }

    pub fn packet_loss_pct(&self) -> f64 {
        if self.ping_sent == 0 {
            0.0
        } else {
            let lost = self.ping_sent.saturating_sub(self.ping_received);
            (lost as f64 / self.ping_sent as f64) * 100.0
        }
    }

    pub fn display_hostname(&self) -> &str {
        self.hostname.as_deref().unwrap_or("—")
    }

    pub fn display_mac(&self) -> &str {
        self.mac.as_deref().unwrap_or("—")
    }

    pub fn ports_summary(&self) -> String {
        if self.open_ports.is_empty() {
            if self.ports_scanned {
                "—".to_string()
            } else {
                "…".to_string()
            }
        } else {
            self.open_ports
                .iter()
                .take(4)
                .map(|p| p.port.to_string())
                .collect::<Vec<_>>()
                .join(",")
                + if self.open_ports.len() > 4 { "+" } else { "" }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertKind {
    NewDevice,
    DeviceOffline,
    DeviceBackOnline,
    HighLatency,
}

#[derive(Debug, Clone)]
pub struct NetworkAlert {
    pub timestamp: DateTime<Local>,
    pub network_name: String,
    pub kind: AlertKind,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct ScanProgress {
    pub scanning: bool,
    pub scanned: usize,
    pub total: usize,
    pub phase: String,
    pub last_completed: Option<DateTime<Local>>,
    pub last_duration_ms: Option<u128>,
}

impl Default for ScanProgress {
    fn default() -> Self {
        Self {
            scanning: false,
            scanned: 0,
            total: 0,
            phase: "Idle".to_string(),
            last_completed: None,
            last_duration_ms: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct NetworkState {
    pub info: NetworkInfo,
    pub devices: BTreeMap<Ipv4Addr, Device>,
    pub scan: ScanProgress,
}

impl NetworkState {
    pub fn new(info: NetworkInfo) -> Self {
        Self {
            info,
            devices: BTreeMap::new(),
            scan: ScanProgress::default(),
        }
    }

    pub fn online_count(&self) -> usize {
        self.devices
            .values()
            .filter(|d| d.status != DeviceStatus::Offline)
            .count()
    }

    pub fn new_device_count(&self) -> usize {
        self.devices.values().filter(|d| d.is_new).count()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewMode {
    Devices,
    Analytics,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortBy {
    Ip,
    Latency,
    Hostname,
    Vendor,
    Ports,
    Status,
}

impl SortBy {
    pub fn next(self) -> Self {
        match self {
            SortBy::Ip => SortBy::Latency,
            SortBy::Latency => SortBy::Hostname,
            SortBy::Hostname => SortBy::Vendor,
            SortBy::Vendor => SortBy::Ports,
            SortBy::Ports => SortBy::Status,
            SortBy::Status => SortBy::Ip,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            SortBy::Ip => "IP",
            SortBy::Latency => "RTT",
            SortBy::Hostname => "Host",
            SortBy::Vendor => "Vendor",
            SortBy::Ports => "Ports",
            SortBy::Status => "Status",
        }
    }
}

pub fn format_bytes_rate(bps: u64) -> String {
    if bps >= 1_000_000_000 {
        format!("{:.1} GB/s", bps as f64 / 1_000_000_000.0)
    } else if bps >= 1_000_000 {
        format!("{:.1} MB/s", bps as f64 / 1_000_000.0)
    } else if bps >= 1_000 {
        format!("{:.1} KB/s", bps as f64 / 1_000.0)
    } else {
        format!("{} B/s", bps)
    }
}

pub fn format_duration_ago(dt: DateTime<Local>) -> String {
    let secs = (Local::now() - dt).num_seconds().max(0);
    if secs < 5 {
        "just now".to_string()
    } else if secs < 60 {
        format!("{}s ago", secs)
    } else if secs < 3600 {
        format!("{}m {}s ago", secs / 60, secs % 60)
    } else {
        format!("{}h {}m ago", secs / 3600, (secs % 3600) / 60)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_rtt_stats_and_packet_loss() {
        let mut dev = Device::new(Ipv4Addr::new(192, 168, 1, 10));
        dev.record_ping(Some(2.0));
        dev.record_ping(Some(6.0));
        dev.record_ping(None);
        dev.record_ping(Some(4.0));

        assert_eq!(dev.ping_sent, 4);
        assert_eq!(dev.ping_received, 3);
        assert!((dev.packet_loss_pct() - 25.0).abs() < 0.01);
        assert_eq!(dev.min_rtt_ms, Some(2.0));
        assert_eq!(dev.max_rtt_ms, Some(6.0));
        assert!((dev.avg_rtt_ms.unwrap() - 4.0).abs() < 0.01);
        // Jitter: |6-2| = 4, |4-6| = 2 -> avg 3.0
        assert!((dev.jitter_ms.unwrap() - 3.0).abs() < 0.01);
    }

    #[test]
    fn computes_subnet_targets() {
        let net = NetworkInfo {
            id: "test".into(),
            name: "Wi-Fi".into(),
            description: "Test".into(),
            kind: AdapterKind::WiFi,
            ipv4: Ipv4Addr::new(192, 168, 1, 42),
            prefix_len: 24,
            gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
            dns_servers: vec![],
            mac: None,
            link_speed_mbps: Some(866),
            is_up: true,
            luid: 0,
            last_rx_bytes: 0,
            last_tx_bytes: 0,
            rx_bps: 0,
            tx_bps: 0,
            peak_rx_bps: 0,
            peak_tx_bps: 0,
            rx_history: VecDeque::new(),
            tx_history: VecDeque::new(),
        };
        assert_eq!(net.cidr_string(), "192.168.1.0/24");
        assert_eq!(net.usable_hosts(), 254);
        assert_eq!(net.scan_targets().len(), 254);
    }
}
