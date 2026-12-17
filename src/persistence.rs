use crate::model::{Device, NetworkInfo};
use anyhow::Result;
use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnownDeviceRecord {
    pub mac: String,
    pub last_ip: String,
    pub last_hostname: Option<String>,
    pub vendor: String,
    pub first_seen: DateTime<Local>,
    pub last_seen: DateTime<Local>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct KnownDevicesStore {
    /// Keyed by uppercase MAC address (e.g. "AA:BB:CC:DD:EE:FF")
    pub devices: HashMap<String, KnownDeviceRecord>,
    #[serde(skip)]
    pub had_existing_file: bool,
}

impl KnownDevicesStore {
    pub fn store_path() -> PathBuf {
        #[cfg(windows)]
        {
            if let Ok(appdata) = std::env::var("LOCALAPPDATA") {
                let dir = PathBuf::from(appdata).join("ip-finder");
                let _ = fs::create_dir_all(&dir);
                return dir.join("known_devices.json");
            }
        }
        #[cfg(not(windows))]
        {
            if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
                if !xdg.trim().is_empty() {
                    let dir = PathBuf::from(xdg).join("ip-finder");
                    let _ = fs::create_dir_all(&dir);
                    return dir.join("known_devices.json");
                }
            }
            if let Ok(home) = std::env::var("HOME") {
                if !home.trim().is_empty() {
                    let dir = PathBuf::from(home).join(".local/share/ip-finder");
                    let _ = fs::create_dir_all(&dir);
                    return dir.join("known_devices.json");
                }
            }
        }
        PathBuf::from("known_devices.json")
    }

    pub fn load() -> Self {
        let path = Self::store_path();
        if let Ok(data) = fs::read_to_string(&path) {
            if let Ok(mut store) = serde_json::from_str::<KnownDevicesStore>(&data) {
                store.had_existing_file = !store.devices.is_empty();
                return store;
            }
        }
        Self::default()
    }

    pub fn save(&self) -> Result<()> {
        let path = Self::store_path();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self)?;
        fs::write(path, json)?;
        Ok(())
    }

    /// Registers a device and returns `true` if this MAC was never seen before
    /// (when baseline already exists or after initial scan completes).
    pub fn record_device(&mut self, device: &Device, mark_new_if_unseen: bool) -> bool {
        let Some(mac) = device.mac.as_deref() else {
            return false;
        };
        let key = mac.to_ascii_uppercase();
        if let Some(rec) = self.devices.get_mut(&key) {
            rec.last_ip = device.ip.to_string();
            if device.hostname.is_some() {
                rec.last_hostname = device.hostname.clone();
            }
            if device.vendor != "Unknown" {
                rec.vendor = device.vendor.clone();
            }
            rec.last_seen = device.last_seen;
            false
        } else {
            self.devices.insert(
                key.clone(),
                KnownDeviceRecord {
                    mac: key,
                    last_ip: device.ip.to_string(),
                    last_hostname: device.hostname.clone(),
                    vendor: device.vendor.clone(),
                    first_seen: device.first_seen,
                    last_seen: device.last_seen,
                },
            );
            mark_new_if_unseen
        }
    }
}

#[derive(Serialize)]
struct ExportPayload<'a> {
    exported_at: DateTime<Local>,
    network: &'a NetworkInfo,
    devices: Vec<&'a Device>,
}

pub fn export_network_snapshot(network: &NetworkInfo, devices: &[&Device]) -> Result<(PathBuf, PathBuf)> {
    let dir = Path::new("exports");
    fs::create_dir_all(dir)?;

    let safe_name: String = network
        .name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    let ts = Local::now().format("%Y%m%d_%H%M%S");
    let json_path = dir.join(format!("network_{}_{}.json", safe_name, ts));
    let csv_path = dir.join(format!("network_{}_{}.csv", safe_name, ts));

    let payload = ExportPayload {
        exported_at: Local::now(),
        network,
        devices: devices.to_vec(),
    };
    fs::write(&json_path, serde_json::to_string_pretty(&payload)?)?;

    let mut csv = String::from(
        "IP,Hostname,MAC,Vendor,Role,Status,RTT_ms,PacketLoss_pct,OpenPorts,Sources,IsNew,FirstSeen,LastSeen\n",
    );
    for d in devices {
        let ports = d
            .open_ports
            .iter()
            .map(|p| format!("{}/{}", p.port, p.service))
            .collect::<Vec<_>>()
            .join(";");
        let sources = d.discovery_sources.join(";");
        let rtt = d.rtt_ms.map(|v| format!("{:.2}", v)).unwrap_or_default();
        csv.push_str(&format!(
            "{},\"{}\",{},\"{}\",{},{},{},{:.1},\"{}\",\"{}\",{},{},{}\n",
            d.ip,
            d.hostname.as_deref().unwrap_or("").replace('"', "'"),
            d.mac.as_deref().unwrap_or(""),
            d.vendor.replace('"', "'"),
            d.role.label(),
            d.status.label(),
            rtt,
            d.packet_loss_pct(),
            ports,
            sources,
            d.is_new,
            d.first_seen.to_rfc3339(),
            d.last_seen.to_rfc3339(),
        ));
    }
    fs::write(&csv_path, csv)?;

    Ok((json_path, csv_path))
}
