use crate::model::{
    AlertKind, Device, DeviceStatus, NetworkAlert, NetworkInfo, NetworkState, SortBy, ViewMode,
    MAX_ALERTS,
};
use crate::network::{ports::infer_device_role, NetworkEvent};
use crate::persistence::{export_network_snapshot, KnownDevicesStore};
use chrono::Local;
use ratatui::widgets::TableState;
use std::collections::{HashSet, VecDeque};
use std::net::Ipv4Addr;
use std::time::Instant;

pub struct App {
    pub networks: Vec<NetworkState>,
    pub active_network_idx: usize,
    pub table_state: TableState,
    pub selected_ip: Option<Ipv4Addr>,
    pub view_mode: ViewMode,
    pub sort_by: SortBy,
    pub sort_desc: bool,
    pub filter_text: String,
    pub filter_active: bool,
    pub show_help: bool,
    pub live_ping_enabled: bool,
    pub alerts: VecDeque<NetworkAlert>,
    pub known_store: KnownDevicesStore,
    pub initialized_networks: HashSet<String>,
    pub toast: Option<(String, Instant)>,
    pub tick: u64,
    pub should_quit: bool,
}

impl App {
    pub fn new(initial_networks: Vec<NetworkInfo>) -> Self {
        let networks: Vec<NetworkState> = initial_networks
            .into_iter()
            .map(NetworkState::new)
            .collect();
        let mut table_state = TableState::default();
        if !networks.is_empty() {
            table_state.select(Some(0));
        }

        Self {
            networks,
            active_network_idx: 0,
            table_state,
            selected_ip: None,
            view_mode: ViewMode::Devices,
            sort_by: SortBy::Ip,
            sort_desc: false,
            filter_text: String::new(),
            filter_active: false,
            show_help: false,
            live_ping_enabled: true,
            alerts: VecDeque::with_capacity(MAX_ALERTS),
            known_store: KnownDevicesStore::load(),
            initialized_networks: HashSet::new(),
            toast: None,
            tick: 0,
            should_quit: false,
        }
    }

    pub fn on_tick(&mut self) {
        self.tick = self.tick.wrapping_add(1);
        if let Some((_, at)) = self.toast {
            if at.elapsed().as_secs() >= 5 {
                self.toast = None;
            }
        }
    }

    pub fn set_toast(&mut self, msg: impl Into<String>) {
        self.toast = Some((msg.into(), Instant::now()));
    }

    pub fn active_network(&self) -> Option<&NetworkState> {
        self.networks.get(self.active_network_idx)
    }

    pub fn active_network_mut(&mut self) -> Option<&mut NetworkState> {
        self.networks.get_mut(self.active_network_idx)
    }

    pub fn next_network(&mut self) {
        if !self.networks.is_empty() {
            self.active_network_idx = (self.active_network_idx + 1) % self.networks.len();
            self.selected_ip = None;
            self.sync_selection();
        }
    }

    pub fn prev_network(&mut self) {
        if !self.networks.is_empty() {
            self.active_network_idx = if self.active_network_idx == 0 {
                self.networks.len() - 1
            } else {
                self.active_network_idx - 1
            };
            self.selected_ip = None;
            self.sync_selection();
        }
    }

    pub fn filtered_devices(&self) -> Vec<&Device> {
        let Some(net) = self.active_network() else {
            return Vec::new();
        };

        let query = self.filter_text.trim().to_ascii_lowercase();
        let mut list: Vec<&Device> = net
            .devices
            .values()
            .filter(|d| {
                if query.is_empty() {
                    return true;
                }
                let ip_s = d.ip.to_string();
                let host_s = d.hostname.as_deref().unwrap_or("").to_ascii_lowercase();
                let mac_s = d.mac.as_deref().unwrap_or("").to_ascii_lowercase();
                let vendor_s = d.vendor.to_ascii_lowercase();
                let role_s = d.role.label().to_ascii_lowercase();
                let tag_s = d.role.tag().to_ascii_lowercase();
                let ports_s = d
                    .open_ports
                    .iter()
                    .map(|p| format!("{} {}", p.port, p.service.to_ascii_lowercase()))
                    .collect::<Vec<_>>()
                    .join(" ");
                ip_s.contains(&query)
                    || host_s.contains(&query)
                    || mac_s.contains(&query)
                    || vendor_s.contains(&query)
                    || role_s.contains(&query)
                    || tag_s.contains(&query)
                    || ports_s.contains(&query)
            })
            .collect();

        list.sort_by(|a, b| {
            let ord = match self.sort_by {
                SortBy::Ip => u32::from(a.ip).cmp(&u32::from(b.ip)),
                SortBy::Latency => {
                    let av = a.rtt_ms.unwrap_or(f64::MAX);
                    let bv = b.rtt_ms.unwrap_or(f64::MAX);
                    av.partial_cmp(&bv).unwrap_or(std::cmp::Ordering::Equal)
                }
                SortBy::Hostname => a
                    .hostname
                    .as_deref()
                    .unwrap_or("~")
                    .to_ascii_lowercase()
                    .cmp(&b.hostname.as_deref().unwrap_or("~").to_ascii_lowercase()),
                SortBy::Vendor => a
                    .vendor
                    .to_ascii_lowercase()
                    .cmp(&b.vendor.to_ascii_lowercase()),
                SortBy::Ports => b
                    .open_ports
                    .len()
                    .cmp(&a.open_ports.len())
                    .then_with(|| u32::from(a.ip).cmp(&u32::from(b.ip))),
                SortBy::Status => {
                    let rank = |s: DeviceStatus| match s {
                        DeviceStatus::Online => 0,
                        DeviceStatus::HighLatency => 1,
                        DeviceStatus::Offline => 2,
                    };
                    rank(a.status)
                        .cmp(&rank(b.status))
                        .then_with(|| u32::from(a.ip).cmp(&u32::from(b.ip)))
                }
            };
            if self.sort_desc {
                ord.reverse()
            } else {
                ord
            }
        });

        list
    }

    pub fn selected_device(&self) -> Option<&Device> {
        let devices = self.filtered_devices();
        if devices.is_empty() {
            return None;
        }
        if let Some(ip) = self.selected_ip {
            if let Some(d) = devices.iter().find(|d| d.ip == ip) {
                return Some(d);
            }
        }
        let idx = self.table_state.selected().unwrap_or(0).min(devices.len() - 1);
        devices.get(idx).copied()
    }

    pub fn sync_selection(&mut self) {
        let ips: Vec<Ipv4Addr> = self.filtered_devices().iter().map(|d| d.ip).collect();
        if ips.is_empty() {
            self.table_state.select(None);
            self.selected_ip = None;
            return;
        }

        if let Some(target_ip) = self.selected_ip {
            if let Some(pos) = ips.iter().position(|&ip| ip == target_ip) {
                self.table_state.select(Some(pos));
                return;
            }
        }

        let idx = self
            .table_state
            .selected()
            .unwrap_or(0)
            .min(ips.len() - 1);
        self.table_state.select(Some(idx));
        self.selected_ip = Some(ips[idx]);
    }

    pub fn select_next_device(&mut self) {
        let ips: Vec<Ipv4Addr> = self.filtered_devices().iter().map(|d| d.ip).collect();
        if ips.is_empty() {
            return;
        }
        let next = match self.table_state.selected() {
            Some(i) if i + 1 < ips.len() => i + 1,
            _ => 0,
        };
        self.table_state.select(Some(next));
        self.selected_ip = Some(ips[next]);
    }

    pub fn select_prev_device(&mut self) {
        let ips: Vec<Ipv4Addr> = self.filtered_devices().iter().map(|d| d.ip).collect();
        if ips.is_empty() {
            return;
        }
        let prev = match self.table_state.selected() {
            Some(0) | None => ips.len() - 1,
            Some(i) => i - 1,
        };
        self.table_state.select(Some(prev));
        self.selected_ip = Some(ips[prev]);
    }

    pub fn clear_new_badges(&mut self) {
        if let Some(net) = self.active_network_mut() {
            for d in net.devices.values_mut() {
                d.is_new = false;
            }
        }
        self.set_toast("Acknowledged NEW device badges");
    }

    pub fn export_active_network(&mut self) {
        let Some(net) = self.active_network() else {
            self.set_toast("No active network to export");
            return;
        };
        let devices = self.filtered_devices();
        match export_network_snapshot(&net.info, &devices) {
            Ok((json_path, csv_path)) => {
                self.set_toast(format!(
                    "Exported {} & {}",
                    json_path.display(),
                    csv_path.display()
                ));
            }
            Err(e) => {
                self.set_toast(format!("Export failed: {}", e));
            }
        }
    }

    fn push_alert(&mut self, network_name: String, kind: AlertKind, message: String) {
        if self.alerts.len() >= MAX_ALERTS {
            self.alerts.pop_back();
        }
        self.alerts.push_front(NetworkAlert {
            timestamp: Local::now(),
            network_name,
            kind,
            message,
        });
    }

    pub fn handle_network_event(&mut self, event: NetworkEvent) {
        match event {
            NetworkEvent::NetworksRefreshed(fresh) => {
                for f in fresh {
                    if let Some(existing) = self.networks.iter_mut().find(|n| n.info.id == f.id) {
                        existing.info.gateway = f.gateway;
                        existing.info.dns_servers = f.dns_servers;
                        existing.info.link_speed_mbps = f.link_speed_mbps;
                        existing.info.is_up = f.is_up;
                    } else {
                        self.networks.push(NetworkState::new(f));
                    }
                }
                if self.active_network_idx >= self.networks.len() && !self.networks.is_empty() {
                    self.active_network_idx = 0;
                }
            }
            NetworkEvent::BandwidthSample {
                network_id,
                rx_bytes,
                tx_bytes,
                elapsed_secs,
            } => {
                if let Some(net) = self.networks.iter_mut().find(|n| n.info.id == network_id) {
                    net.info.push_bandwidth(rx_bytes, tx_bytes, elapsed_secs);
                }
            }
            NetworkEvent::ScanStarted {
                network_id,
                total,
                phase,
            } => {
                if let Some(net) = self.networks.iter_mut().find(|n| n.info.id == network_id) {
                    net.scan.scanning = true;
                    net.scan.scanned = 0;
                    net.scan.total = total;
                    net.scan.phase = phase;
                }
            }
            NetworkEvent::ScanProgress {
                network_id,
                scanned,
                total,
                phase,
            } => {
                if let Some(net) = self.networks.iter_mut().find(|n| n.info.id == network_id) {
                    net.scan.scanned = scanned;
                    net.scan.total = total;
                    net.scan.phase = phase;
                }
            }
            NetworkEvent::DeviceDiscovered {
                network_id,
                ip,
                mac,
                vendor,
                rtt_ms,
                source,
                is_gateway,
                is_local,
            } => {
                let mark_new = self.known_store.had_existing_file
                    || self.initialized_networks.contains(&network_id);

                let mut alert_to_push: Option<(String, AlertKind, String)> = None;
                let mut should_save = false;

                if let Some(net) = self.networks.iter_mut().find(|n| n.info.id == network_id) {
                    let net_name = net.info.name.clone();
                    let was_offline = net
                        .devices
                        .get(&ip)
                        .map(|d| d.status == DeviceStatus::Offline)
                        .unwrap_or(false);

                    let dev = net.devices.entry(ip).or_insert_with(|| Device::new(ip));
                    dev.is_gateway = dev.is_gateway || is_gateway;
                    dev.is_local = dev.is_local || is_local;
                    dev.last_seen = Local::now();
                    dev.add_source(&source);

                    if let Some(m) = mac {
                        dev.mac = Some(m);
                    }
                    if let Some(v) = vendor {
                        if v != "Unknown" || dev.vendor == "Unknown" {
                            dev.vendor = v;
                        }
                    }

                    if let Some(ms) = rtt_ms {
                        dev.record_ping(Some(ms));
                    } else if dev.status == DeviceStatus::Offline {
                        dev.status = DeviceStatus::Online;
                    }

                    dev.role = infer_device_role(dev);

                    let newly_seen = self.known_store.record_device(dev, mark_new);
                    if newly_seen && !dev.is_local {
                        dev.is_new = true;
                        should_save = true;
                        alert_to_push = Some((
                            net_name.clone(),
                            AlertKind::NewDevice,
                            format!(
                                "New device {} ({}) [{}]",
                                ip,
                                dev.vendor,
                                dev.display_mac()
                            ),
                        ));
                    } else if was_offline {
                        alert_to_push = Some((
                            net_name,
                            AlertKind::DeviceBackOnline,
                            format!("{} came back online", ip),
                        ));
                    }
                }

                if should_save {
                    let _ = self.known_store.save();
                }
                if let Some((net_name, kind, msg)) = alert_to_push {
                    self.push_alert(net_name, kind, msg);
                }
                self.sync_selection();
            }
            NetworkEvent::HostnameResolved {
                network_id,
                ip,
                hostname,
            } => {
                if let Some(net) = self.networks.iter_mut().find(|n| n.info.id == network_id) {
                    if let Some(dev) = net.devices.get_mut(&ip) {
                        dev.hostname = Some(hostname);
                        dev.role = infer_device_role(dev);
                        let _ = self.known_store.record_device(dev, false);
                    }
                }
            }
            NetworkEvent::PortsScanned {
                network_id,
                ip,
                ports,
            } => {
                if let Some(net) = self.networks.iter_mut().find(|n| n.info.id == network_id) {
                    if let Some(dev) = net.devices.get_mut(&ip) {
                        dev.open_ports = ports;
                        dev.ports_scanned = true;
                        dev.role = infer_device_role(dev);
                    }
                }
            }
            NetworkEvent::ScanCompleted {
                network_id,
                alive_ips,
                duration_ms,
            } => {
                let alive_set: HashSet<Ipv4Addr> = alive_ips.into_iter().collect();
                let mut offline_alerts = Vec::new();

                if let Some(net) = self.networks.iter_mut().find(|n| n.info.id == network_id) {
                    net.scan.scanning = false;
                    net.scan.phase = "Ready".to_string();
                    net.scan.last_completed = Some(Local::now());
                    net.scan.last_duration_ms = Some(duration_ms);

                    let net_name = net.info.name.clone();
                    for (ip, dev) in net.devices.iter_mut() {
                        if !alive_set.contains(ip) && dev.status != DeviceStatus::Offline {
                            dev.status = DeviceStatus::Offline;
                            offline_alerts.push((
                                net_name.clone(),
                                format!("{} ({}) went offline", ip, dev.display_hostname()),
                            ));
                        }
                    }
                }

                for (net_name, msg) in offline_alerts {
                    self.push_alert(net_name, AlertKind::DeviceOffline, msg);
                }

                self.initialized_networks.insert(network_id);
                let _ = self.known_store.save();
                self.sync_selection();
            }
            NetworkEvent::LivePingSample {
                network_id,
                ip,
                rtt_ms,
            } => {
                let mut high_rtt_alert = None;
                if let Some(net) = self.networks.iter_mut().find(|n| n.info.id == network_id) {
                    let net_name = net.info.name.clone();
                    if let Some(dev) = net.devices.get_mut(&ip) {
                        let prev_high = dev.status == DeviceStatus::HighLatency;
                        dev.record_ping(rtt_ms);
                        if let Some(ms) = rtt_ms {
                            if ms >= 100.0 && !prev_high {
                                high_rtt_alert = Some((
                                    net_name,
                                    format!("High latency on {} ({:.1} ms)", ip, ms),
                                ));
                            }
                        }
                    }
                }
                if let Some((net_name, msg)) = high_rtt_alert {
                    self.push_alert(net_name, AlertKind::HighLatency, msg);
                }
            }
        }
    }
}
