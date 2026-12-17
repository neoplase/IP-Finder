pub mod hostnames;
#[cfg(target_os = "linux")]
pub mod linux_api;
pub mod platform;
pub mod ports;
#[cfg(windows)]
pub mod win_api;

use crate::model::{NetworkInfo, PortInfo};
use crate::oui;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::{mpsc, Semaphore};

/// Incremental updates streamed from background network scanners to the TUI.
#[derive(Debug)]
pub enum NetworkEvent {
    NetworksRefreshed(Vec<NetworkInfo>),
    BandwidthSample {
        network_id: String,
        rx_bytes: u64,
        tx_bytes: u64,
        elapsed_secs: f64,
    },
    ScanStarted {
        network_id: String,
        total: usize,
        phase: String,
    },
    ScanProgress {
        network_id: String,
        scanned: usize,
        total: usize,
        phase: String,
    },
    DeviceDiscovered {
        network_id: String,
        ip: Ipv4Addr,
        mac: Option<String>,
        vendor: Option<String>,
        rtt_ms: Option<f64>,
        source: String,
        is_gateway: bool,
        is_local: bool,
    },
    HostnameResolved {
        network_id: String,
        ip: Ipv4Addr,
        hostname: String,
    },
    PortsScanned {
        network_id: String,
        ip: Ipv4Addr,
        ports: Vec<PortInfo>,
    },
    ScanCompleted {
        network_id: String,
        alive_ips: Vec<Ipv4Addr>,
        duration_ms: u128,
    },
    LivePingSample {
        network_id: String,
        ip: Ipv4Addr,
        rtt_ms: Option<f64>,
    },
}

/// Runs a complete, non-admin discovery pass for a single network interface:
/// 1. Seed local host + OS ARP cache entries on that subnet immediately
/// 2. Concurrent active SendARP + IcmpSendEcho sweep across subnet targets
/// 3. Concurrent multi-protocol hostname resolution (rDNS + NBNS + mDNS) & common TCP port scan
pub async fn scan_network(net: NetworkInfo, tx: mpsc::UnboundedSender<NetworkEvent>) {
    let started = Instant::now();
    let targets = net.scan_targets();
    let total = targets.len();
    let net_id = net.id.clone();

    let _ = tx.send(NetworkEvent::ScanStarted {
        network_id: net_id.clone(),
        total,
        phase: "ARP cache & local host".to_string(),
    });

    // 1. Always emit the local machine on this interface
    let local_vendor = net
        .mac
        .as_deref()
        .map(oui::lookup_vendor)
        .unwrap_or_else(|| "Local Adapter".to_string());
    let _ = tx.send(NetworkEvent::DeviceDiscovered {
        network_id: net_id.clone(),
        ip: net.ipv4,
        mac: net.mac.clone(),
        vendor: Some(local_vendor),
        rtt_ms: Some(0.1),
        source: "Local".to_string(),
        is_gateway: net.gateway == Some(net.ipv4),
        is_local: true,
    });
    if let Some(local_name) = platform::local_hostname() {
        let _ = tx.send(NetworkEvent::HostnameResolved {
            network_id: net_id.clone(),
            ip: net.ipv4,
            hostname: local_name,
        });
    }

    // Seed from OS ARP cache immediately for instant visual feedback
    let arp_cache = tokio::task::spawn_blocking(platform::read_arp_table)
        .await
        .unwrap_or_default();
    let mask = net.subnet_mask();
    let net_addr = u32::from(net.ipv4) & mask;

    let mut discovered_ips: Vec<Ipv4Addr> = vec![net.ipv4];
    for (ip, mac) in &arp_cache {
        if (u32::from(*ip) & mask) == net_addr {
            let vendor = oui::lookup_vendor(mac);
            let _ = tx.send(NetworkEvent::DeviceDiscovered {
                network_id: net_id.clone(),
                ip: *ip,
                mac: Some(mac.clone()),
                vendor: Some(vendor),
                rtt_ms: None,
                source: "ARP Cache".to_string(),
                is_gateway: net.gateway == Some(*ip),
                is_local: *ip == net.ipv4,
            });
            if !discovered_ips.contains(ip) {
                discovered_ips.push(*ip);
            }
        }
    }

    // 2. Active concurrent ARP + ICMP sweep across subnet
    let sem = Arc::new(Semaphore::new(96));
    let mut handles = Vec::with_capacity(targets.len());
    let local_ip = net.ipv4;
    let gateway_ip = net.gateway;

    for target in targets {
        if target == local_ip {
            continue;
        }
        let permit = sem.clone().acquire_owned().await;
        let arp_known = arp_cache.get(&target).cloned();
        let handle = tokio::spawn(async move {
            let _permit = permit;
            // Blocking OS probes (ARP + ICMP) run on blocking thread pool
            let probe = tokio::task::spawn_blocking(move || {
                let arp_mac = platform::send_arp_probe(target, local_ip);
                let icmp_rtt = platform::icmp_ping(target, 220);
                (arp_mac, icmp_rtt)
            })
            .await
            .ok();

            let (mut mac, mut rtt, mut src) = match probe {
                Some((Some(m), Some(r))) => (Some(m), Some(r), "ARP+ICMP"),
                Some((Some(m), None)) => (Some(m), None, "ARP"),
                Some((None, Some(r))) => (arp_known, Some(r), "ICMP"),
                _ => (None, None, ""),
            };

            // For routed VPNs or ICMP-blocking hosts already in ARP cache, try quick TCP probe
            if mac.is_none() && rtt.is_none() {
                if gateway_ip == Some(target) {
                    if let Some(tcp_rtt) = ports::tcp_liveness_probe(target).await {
                        rtt = Some(tcp_rtt);
                        src = "TCP";
                    }
                }
            } else if rtt.is_none() {
                // Host answered ARP but blocked ICMP -> measure TCP RTT if a common port responds
                if let Some(tcp_rtt) = ports::tcp_liveness_probe(target).await {
                    rtt = Some(tcp_rtt);
                    src = "ARP+TCP";
                }
            }

            if mac.is_some() || rtt.is_some() {
                Some((target, mac.take(), rtt, src.to_string()))
            } else {
                None
            }
        });
        handles.push(handle);
    }

    let mut scanned = 0usize;
    let mut alive_ips = vec![net.ipv4];

    for h in handles {
        scanned += 1;
        if let Ok(Some((ip, mac, rtt, source))) = h.await {
            let vendor = mac.as_deref().map(oui::lookup_vendor);
            let _ = tx.send(NetworkEvent::DeviceDiscovered {
                network_id: net_id.clone(),
                ip,
                mac,
                vendor,
                rtt_ms: rtt,
                source,
                is_gateway: gateway_ip == Some(ip),
                is_local: ip == local_ip,
            });
            if !alive_ips.contains(&ip) {
                alive_ips.push(ip);
            }
        }
        if scanned % 16 == 0 || scanned == total {
            let _ = tx.send(NetworkEvent::ScanProgress {
                network_id: net_id.clone(),
                scanned,
                total,
                phase: format!("Sweeping subnet ({}/{})", scanned, total),
            });
        }
    }

    // Re-read OS ARP cache after the active sweep (especially valuable on Linux,
    // where kernel ARP resolution populates /proc/net/arp even for ICMP-blocking hosts).
    let post_arp = tokio::task::spawn_blocking(platform::read_arp_table)
        .await
        .unwrap_or_default();
    for (ip, mac) in post_arp {
        if (u32::from(ip) & mask) == net_addr && ip != local_ip {
            let vendor = oui::lookup_vendor(&mac);
            let _ = tx.send(NetworkEvent::DeviceDiscovered {
                network_id: net_id.clone(),
                ip,
                mac: Some(mac),
                vendor: Some(vendor),
                rtt_ms: None,
                source: "ARP".to_string(),
                is_gateway: gateway_ip == Some(ip),
                is_local: false,
            });
            if !alive_ips.contains(&ip) {
                alive_ips.push(ip);
            }
        }
    }

    // 3. Enrich all alive hosts with Hostnames (rDNS + NBNS + mDNS) and Common Ports
    let enrich_total = alive_ips.len();
    let _ = tx.send(NetworkEvent::ScanProgress {
        network_id: net_id.clone(),
        scanned: 0,
        total: enrich_total.max(1),
        phase: format!("Resolving {} hosts & ports", enrich_total),
    });

    let enrich_sem = Arc::new(Semaphore::new(16));
    let mut enrich_handles = Vec::with_capacity(alive_ips.len());
    for &ip in &alive_ips {
        let permit = enrich_sem.clone().acquire_owned().await;
        let tx_clone = tx.clone();
        let net_id_clone = net_id.clone();
        enrich_handles.push(tokio::spawn(async move {
            let _permit = permit;
            let (host_res, port_res) = tokio::join!(
                hostnames::resolve_hostname(ip),
                ports::scan_common_ports(ip)
            );
            if let Some(hostname) = host_res {
                let _ = tx_clone.send(NetworkEvent::HostnameResolved {
                    network_id: net_id_clone.clone(),
                    ip,
                    hostname,
                });
            }
            let _ = tx_clone.send(NetworkEvent::PortsScanned {
                network_id: net_id_clone,
                ip,
                ports: port_res,
            });
        }));
    }

    let mut done_enrich = 0usize;
    for h in enrich_handles {
        let _ = h.await;
        done_enrich += 1;
        let _ = tx.send(NetworkEvent::ScanProgress {
            network_id: net_id.clone(),
            scanned: done_enrich,
            total: enrich_total.max(1),
            phase: format!("Hostnames & ports ({}/{})", done_enrich, enrich_total),
        });
    }

    let _ = tx.send(NetworkEvent::ScanCompleted {
        network_id: net_id,
        alive_ips,
        duration_ms: started.elapsed().as_millis(),
    });
}

/// Performs a single live ping sample (ICMP first, TCP fallback) for the continuous inspector sparkline.
pub async fn probe_single_rtt(ip: Ipv4Addr) -> Option<f64> {
    let icmp = tokio::task::spawn_blocking(move || platform::icmp_ping(ip, 650))
        .await
        .ok()
        .flatten();
    if icmp.is_some() {
        return icmp;
    }
    ports::tcp_liveness_probe(ip).await
}
