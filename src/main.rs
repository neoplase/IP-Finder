mod app;
mod model;
mod network;
mod oui;
mod persistence;
mod ui;

use anyhow::Result;
use app::App;
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use model::ViewMode;
use network::{platform, NetworkEvent};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use std::io;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, RwLock};

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--scan" || a == "--json") {
        let as_json = args.iter().any(|a| a == "--json");
        return run_headless_scan(as_json).await;
    }

    run_tui().await
}

async fn run_headless_scan(as_json: bool) -> Result<()> {
    let networks = tokio::task::spawn_blocking(platform::enumerate_networks).await??;
    let mut app = App::new(networks.clone());
    let (tx, mut rx) = mpsc::unbounded_channel();

    let mut handles = Vec::new();
    for net in networks {
        let tx_clone = tx.clone();
        handles.push(tokio::spawn(async move {
            network::scan_network(net, tx_clone).await;
        }));
    }
    drop(tx);

    while let Some(ev) = rx.recv().await {
        app.handle_network_event(ev);
    }
    for h in handles {
        let _ = h.await;
    }

    if as_json {
        #[derive(serde::Serialize)]
        struct NetOut<'a> {
            network: &'a model::NetworkInfo,
            devices: Vec<&'a model::Device>,
        }
        let out: Vec<NetOut> = app
            .networks
            .iter()
            .map(|n| NetOut {
                network: &n.info,
                devices: n.devices.values().collect(),
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        for net in &app.networks {
            println!(
                "\n=== {} [{}] · {} (GW: {}) ===",
                net.info.name,
                net.info.kind.label(),
                net.info.ip_cidr_string(),
                net.info
                    .gateway
                    .map(|g| g.to_string())
                    .unwrap_or_else(|| "None".to_string())
            );
            println!(
                "{:<16} {:<24} {:<6} {:<18} {:<18} {:<8} {}",
                "IP", "HOSTNAME", "ROLE", "MAC", "VENDOR", "RTT", "PORTS"
            );
            println!("{}", "-".repeat(102));
            for d in net.devices.values() {
                let rtt = d
                    .rtt_ms
                    .map(|v| format!("{:.1}ms", v))
                    .unwrap_or_else(|| "—".to_string());
                println!(
                    "{:<16} {:<24} {:<6} {:<18} {:<18} {:<8} {}",
                    d.ip,
                    d.display_hostname(),
                    d.role.tag(),
                    d.display_mac(),
                    d.vendor,
                    rtt,
                    d.ports_summary()
                );
            }
        }
    }
    Ok(())
}

async fn run_tui() -> Result<()> {
    // Install panic hook so terminal is always restored cleanly
    let orig_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic_info| {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
        orig_hook(panic_info);
    }));

    let initial_networks = tokio::task::spawn_blocking(platform::enumerate_networks)
        .await?
        .unwrap_or_default();

    let mut app = App::new(initial_networks.clone());
    let (tx, mut rx) = mpsc::unbounded_channel::<NetworkEvent>();

    // Shared live-ping target updated whenever selection changes
    let ping_target: Arc<RwLock<Option<(String, Ipv4Addr, bool)>>> = Arc::new(RwLock::new(None));

    // Launch initial scan across all detected networks
    for net in initial_networks.clone() {
        let tx_scan = tx.clone();
        tokio::spawn(async move {
            network::scan_network(net, tx_scan).await;
        });
    }

    // Background Task 1: Live 1-second RX/TX bandwidth sampler for all adapters
    {
        let tx_bw = tx.clone();
        let tracked: Vec<(String, String, u64)> = initial_networks
            .iter()
            .map(|n| (n.id.clone(), n.name.clone(), n.luid))
            .collect();
        tokio::spawn(async move {
            let mut tracked = tracked;
            let mut last_tick = Instant::now();
            let mut refresh_counter = 0u32;
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let elapsed = last_tick.elapsed().as_secs_f64();
                last_tick = Instant::now();
                refresh_counter += 1;

                // Refresh interface list every 15s to detect newly connected Wi-Fi/VPN/Ethernet
                if refresh_counter % 15 == 0 {
                    if let Ok(Ok(fresh)) =
                        tokio::task::spawn_blocking(platform::enumerate_networks).await
                    {
                        tracked = fresh
                            .iter()
                            .map(|n| (n.id.clone(), n.name.clone(), n.luid))
                            .collect();
                        let _ = tx_bw.send(NetworkEvent::NetworksRefreshed(fresh));
                    }
                }

                let snapshot = tracked.clone();
                if let Ok(samples) = tokio::task::spawn_blocking(move || {
                    snapshot
                        .into_iter()
                        .filter_map(|(id, name, luid)| {
                            platform::get_interface_octets(&name, luid).map(|(r, t)| (id, r, t))
                        })
                        .collect::<Vec<_>>()
                })
                .await
                {
                    for (network_id, rx_bytes, tx_bytes) in samples {
                        let _ = tx_bw.send(NetworkEvent::BandwidthSample {
                            network_id,
                            rx_bytes,
                            tx_bytes,
                            elapsed_secs: elapsed,
                        });
                    }
                }
            }
        });
    }

    // Background Task 2: Continuous live RTT pinger for the currently selected device
    {
        let tx_ping = tx.clone();
        let target_ref = ping_target.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(1400)).await;
                let maybe = target_ref.read().await.clone();
                if let Some((net_id, ip, enabled)) = maybe {
                    if enabled {
                        let rtt = network::probe_single_rtt(ip).await;
                        let _ = tx_ping.send(NetworkEvent::LivePingSample {
                            network_id: net_id,
                            ip,
                            rtt_ms: rtt,
                        });
                    }
                }
            }
        });
    }

    // Enter TUI
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    terminal.clear()?;

    let tick_rate = Duration::from_millis(100);
    let mut last_tick = Instant::now();

    loop {
        // Drain all queued network events before drawing
        while let Ok(ev) = rx.try_recv() {
            app.handle_network_event(ev);
        }

        // Sync live ping target with currently selected device
        {
            let desired = app.active_network().and_then(|n| {
                app.selected_device()
                    .map(|d| (n.info.id.clone(), d.ip, app.live_ping_enabled))
            });
            let mut lock = ping_target.write().await;
            *lock = desired;
        }

        terminal.draw(|f| ui::draw(f, &mut app))?;

        let timeout = tick_rate
            .checked_sub(last_tick.elapsed())
            .unwrap_or_else(|| Duration::from_secs(0));

        if event::poll(timeout)? {
            if let Event::Key(key) = event::read()? {
                if key.kind == KeyEventKind::Press {
                    handle_key_event(&mut app, key.code, key.modifiers, &tx);
                }
            }
        }

        if last_tick.elapsed() >= tick_rate {
            app.on_tick();
            last_tick = Instant::now();
        }

        if app.should_quit {
            break;
        }
    }

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    Ok(())
}

fn handle_key_event(
    app: &mut App,
    code: KeyCode,
    modifiers: KeyModifiers,
    tx: &mpsc::UnboundedSender<NetworkEvent>,
) {
    if modifiers.contains(KeyModifiers::CONTROL) && code == KeyCode::Char('c') {
        app.should_quit = true;
        return;
    }

    // Filter input mode
    if app.filter_active {
        match code {
            KeyCode::Esc => {
                app.filter_text.clear();
                app.filter_active = false;
                app.sync_selection();
            }
            KeyCode::Enter => {
                app.filter_active = false;
                app.sync_selection();
            }
            KeyCode::Backspace => {
                app.filter_text.pop();
                app.sync_selection();
            }
            KeyCode::Char(c) => {
                app.filter_text.push(c);
                app.sync_selection();
            }
            _ => {}
        }
        return;
    }

    // Help modal open
    if app.show_help {
        match code {
            KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q') => {
                app.show_help = false;
            }
            _ => {}
        }
        return;
    }

    match code {
        KeyCode::Char('q') => app.should_quit = true,
        KeyCode::Char('?') => app.show_help = true,
        KeyCode::Tab | KeyCode::Right | KeyCode::Char('l') => app.next_network(),
        KeyCode::BackTab | KeyCode::Left | KeyCode::Char('h') => app.prev_network(),
        KeyCode::Down | KeyCode::Char('j') => app.select_next_device(),
        KeyCode::Up | KeyCode::Char('k') => app.select_prev_device(),
        KeyCode::Char('1') => app.view_mode = ViewMode::Devices,
        KeyCode::Char('2') => app.view_mode = ViewMode::Analytics,
        KeyCode::Char('v') => {
            app.view_mode = match app.view_mode {
                ViewMode::Devices => ViewMode::Analytics,
                ViewMode::Analytics => ViewMode::Devices,
            };
        }
        KeyCode::Char('/') => {
            app.filter_active = true;
            app.view_mode = ViewMode::Devices;
        }
        KeyCode::Esc => {
            if !app.filter_text.is_empty() {
                app.filter_text.clear();
                app.sync_selection();
            }
        }
        KeyCode::Char('s') => {
            app.sort_by = app.sort_by.next();
            app.sync_selection();
            app.set_toast(format!("Sorted by {}", app.sort_by.label()));
        }
        KeyCode::Char('S') => {
            app.sort_desc = !app.sort_desc;
            app.sync_selection();
        }
        KeyCode::Char('p') => {
            app.live_ping_enabled = !app.live_ping_enabled;
            app.set_toast(if app.live_ping_enabled {
                "Live ping inspector resumed"
            } else {
                "Live ping inspector paused"
            });
        }
        KeyCode::Char('c') => app.clear_new_badges(),
        KeyCode::Char('e') => app.export_active_network(),
        KeyCode::Char('r') => {
            if let Some(net) = app.active_network() {
                if !net.scan.scanning {
                    let info = net.info.clone();
                    let name = info.name.clone();
                    let tx_clone = tx.clone();
                    tokio::spawn(async move {
                        network::scan_network(info, tx_clone).await;
                    });
                    app.set_toast(format!("Rescanning {}…", name));
                }
            }
        }
        KeyCode::Char('R') => {
            let mut count = 0;
            for net in &app.networks {
                if !net.scan.scanning {
                    let info = net.info.clone();
                    let tx_clone = tx.clone();
                    tokio::spawn(async move {
                        network::scan_network(info, tx_clone).await;
                    });
                    count += 1;
                }
            }
            if count > 0 {
                app.set_toast(format!("Rescanning {} network(s)…", count));
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod screenshot_gen {
    use super::*;
    use crate::model::{
        AdapterKind, AlertKind, Device, DeviceRole, DeviceStatus, NetworkAlert, NetworkInfo,
        PortInfo,
    };
    use chrono::{Duration as ChronoDuration, Local};
    use ratatui::backend::TestBackend;
    use ratatui::buffer::Buffer;
    use ratatui::style::{Color, Modifier};
    use std::collections::VecDeque;

    fn color_to_css(c: Color, default_hex: &str) -> String {
        match c {
            Color::Rgb(r, g, b) => format!("#{:02x}{:02x}{:02x}", r, g, b),
            Color::Reset => default_hex.to_string(),
            _ => default_hex.to_string(),
        }
    }

    fn buffer_to_html(buf: &Buffer, title: &str) -> String {
        let w = buf.area.width;
        let h = buf.area.height;
        let mut rows_html = String::new();

        for y in 0..h {
            rows_html.push_str("<div class=\"row\">");
            let mut x = 0u16;
            while x < w {
                let cell = &buf[(x, y)];
                let fg = color_to_css(cell.fg, "#e0e6f8");
                let bg = color_to_css(cell.bg, "#161822");
                let bold = cell.modifier.contains(Modifier::BOLD);
                let mut text = String::new();
                let mut run_x = x;
                while run_x < w {
                    let c = &buf[(run_x, y)];
                    if color_to_css(c.fg, "#e0e6f8") != fg
                        || color_to_css(c.bg, "#161822") != bg
                        || c.modifier.contains(Modifier::BOLD) != bold
                    {
                        break;
                    }
                    let sym = c.symbol();
                    for ch in sym.chars() {
                        match ch {
                            '&' => text.push_str("&amp;"),
                            '<' => text.push_str("&lt;"),
                            '>' => text.push_str("&gt;"),
                            _ => text.push(ch),
                        }
                    }
                    run_x += 1;
                }
                let weight = if bold { "font-weight:700;" } else { "" };
                rows_html.push_str(&format!(
                    "<span style=\"color:{};background:{};{}\">{}</span>",
                    fg, bg, weight, text
                ));
                x = run_x;
            }
            rows_html.push_str("</div>");
        }

        format!(
            r#"<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  html, body {{
    background: #0d0f17;
    width: 100%;
    height: 100%;
    display: flex;
    align-items: center;
    justify-content: center;
    overflow: hidden;
  }}
  .window {{
    background: #161822;
    border-radius: 12px;
    border: 1px solid #2e344e;
    box-shadow: 0 22px 60px rgba(0, 0, 0, 0.7);
    overflow: hidden;
    display: inline-block;
  }}
  .titlebar {{
    background: #1b1e2b;
    height: 34px;
    padding: 0 14px;
    display: flex;
    align-items: center;
    border-bottom: 1px solid #272c42;
    font-family: "Segoe UI", system-ui, sans-serif;
    font-size: 12px;
    color: #808aae;
  }}
  .dots {{
    display: flex;
    gap: 8px;
    margin-right: 14px;
  }}
  .dot {{ width: 12px; height: 12px; border-radius: 50%; }}
  .dot.r {{ background: #f7768e; }}
  .dot.y {{ background: #e0af68; }}
  .dot.g {{ background: #9ece6a; }}
  .title {{ flex: 1; text-align: center; padding-right: 52px; font-weight: 600; color: #a9b1d6; }}
  .term {{
    padding: 10px 12px 12px 12px;
    font-family: "Consolas", "Cascadia Mono", "DejaVu Sans Mono", "Segoe UI Symbol", monospace;
    font-size: 13px;
    line-height: 15px;
    background: #161822;
  }}
  .row {{
    height: 15px;
    line-height: 15px;
    white-space: pre;
    display: block;
  }}
</style>
</head>
<body>
  <div class="window">
    <div class="titlebar">
      <div class="dots"><div class="dot r"></div><div class="dot y"></div><div class="dot g"></div></div>
      <div class="title">{}</div>
    </div>
    <div class="term">{}</div>
  </div>
</body>
</html>"#,
            title, rows_html
        )
    }

    fn build_demo_app() -> App {
        let now = Local::now();
        let wifi = NetworkInfo {
            id: "wifi:192.168.1.42".into(),
            name: "Wi-Fi".into(),
            description: "Intel Wi-Fi 6E AX211 160MHz".into(),
            kind: AdapterKind::WiFi,
            ipv4: Ipv4Addr::new(192, 168, 1, 42),
            prefix_len: 24,
            gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
            dns_servers: vec![Ipv4Addr::new(192, 168, 1, 10), Ipv4Addr::new(1, 1, 1, 1)],
            mac: Some("64:BC:58:A1:22:09".into()),
            link_speed_mbps: Some(1200),
            is_up: true,
            luid: 0,
            last_rx_bytes: 0,
            last_tx_bytes: 0,
            rx_bps: 1_840_000,
            tx_bps: 264_000,
            peak_rx_bps: 6_420_000,
            peak_tx_bps: 1_120_000,
            rx_history: VecDeque::from(vec![
                420, 510, 680, 920, 1450, 1890, 2340, 1720, 1210, 980, 1150, 1640, 2980, 4120,
                3650, 2410, 1880, 1520, 1340, 1690, 2120, 2680, 3190, 2850, 2140, 1790, 1420,
                1610, 1980, 2240, 2050, 1840, 1720, 1950, 2410, 2180, 1840,
            ]),
            tx_history: VecDeque::from(vec![
                85, 110, 140, 95, 180, 260, 410, 320, 190, 150, 220, 310, 540, 620, 480, 290, 210,
                175, 160, 240, 350, 420, 380, 295, 230, 185, 165, 210, 275, 310, 290, 250, 220,
                245, 310, 280, 264,
            ]),
        };

        let eth = NetworkInfo {
            id: "eth:10.0.20.15".into(),
            name: "Ethernet".into(),
            description: "Realtek PCIe 2.5GbE Family".into(),
            kind: AdapterKind::Ethernet,
            ipv4: Ipv4Addr::new(10, 0, 20, 15),
            prefix_len: 24,
            gateway: Some(Ipv4Addr::new(10, 0, 20, 1)),
            dns_servers: vec![Ipv4Addr::new(10, 0, 20, 1)],
            mac: Some("00:E0:4C:68:11:3A".into()),
            link_speed_mbps: Some(2500),
            is_up: true,
            luid: 0,
            last_rx_bytes: 0,
            last_tx_bytes: 0,
            rx_bps: 420_000,
            tx_bps: 95_000,
            peak_rx_bps: 2_100_000,
            peak_tx_bps: 450_000,
            rx_history: VecDeque::from(vec![200, 320, 410, 380, 420]),
            tx_history: VecDeque::from(vec![50, 80, 95, 70, 95]),
        };

        let vpn = NetworkInfo {
            id: "wg0:100.64.0.4".into(),
            name: "WireGuard".into(),
            description: "WireGuard Tunnel".into(),
            kind: AdapterKind::Vpn,
            ipv4: Ipv4Addr::new(100, 64, 0, 4),
            prefix_len: 24,
            gateway: Some(Ipv4Addr::new(100, 64, 0, 1)),
            dns_servers: vec![Ipv4Addr::new(100, 64, 0, 1)],
            mac: None,
            link_speed_mbps: None,
            is_up: true,
            luid: 0,
            last_rx_bytes: 0,
            last_tx_bytes: 0,
            rx_bps: 18_000,
            tx_bps: 6_400,
            peak_rx_bps: 90_000,
            peak_tx_bps: 30_000,
            rx_history: VecDeque::from(vec![10, 20, 15, 18]),
            tx_history: VecDeque::from(vec![4, 8, 5, 6]),
        };

        let mut app = App::new(vec![wifi, eth, vpn]);

        let entries: Vec<(
            Ipv4Addr,
            Option<&str>,
            &str,
            &str,
            DeviceRole,
            Vec<f64>,
            Vec<(u16, &str)>,
            &str,
            bool,
            bool,
            bool,
        )> = vec![
            (
                Ipv4Addr::new(192, 168, 1, 1),
                Some("asus-rt-ax86u.lan"),
                "FC:34:97:8A:12:40",
                "ASUS",
                DeviceRole::Gateway,
                vec![
                    0.9, 1.1, 1.0, 0.8, 1.2, 1.4, 1.1, 0.9, 1.0, 1.3, 1.8, 1.2, 1.0, 0.9, 1.1,
                    1.5, 1.2, 1.0, 0.9, 1.1, 1.0, 1.4, 1.2, 1.1, 0.9, 1.0, 1.2, 1.1,
                ],
                vec![(53, "DNS"), (80, "HTTP"), (443, "HTTPS"), (8443, "HTTPS-Alt")],
                "ARP+ICMP",
                false,
                true,
                false,
            ),
            (
                Ipv4Addr::new(192, 168, 1, 10),
                Some("pihole.lan"),
                "DC:A6:32:44:91:0B",
                "Raspberry Pi",
                DeviceRole::Server,
                vec![1.4, 1.6, 1.5, 1.8, 1.5],
                vec![(22, "SSH"), (53, "DNS"), (80, "HTTP")],
                "ARP+ICMP",
                false,
                false,
                false,
            ),
            (
                Ipv4Addr::new(192, 168, 1, 20),
                Some("synology-nas.local"),
                "00:11:32:9C:71:E4",
                "Synology",
                DeviceRole::Server,
                vec![1.1, 1.3, 1.2, 1.0, 1.2],
                vec![(22, "SSH"), (80, "HTTP"), (443, "HTTPS"), (445, "SMB"), (5000, "UPnP/Web")],
                "ARP+ICMP",
                false,
                false,
                false,
            ),
            (
                Ipv4Addr::new(192, 168, 1, 42),
                Some("dev-workstation"),
                "64:BC:58:A1:22:09",
                "Intel",
                DeviceRole::LocalHost,
                vec![0.1, 0.1, 0.1],
                vec![(22, "SSH"), (135, "RPC"), (445, "SMB")],
                "Local",
                false,
                false,
                true,
            ),
            (
                Ipv4Addr::new(192, 168, 1, 55),
                Some("macbook-pro.local"),
                "A4:83:E7:2F:11:88",
                "Apple",
                DeviceRole::Workstation,
                vec![3.2, 4.1, 3.8, 3.5],
                vec![(22, "SSH"), (548, "AFP")],
                "ARP+ICMP",
                false,
                false,
                false,
            ),
            (
                Ipv4Addr::new(192, 168, 1, 64),
                Some("unifi-ap-office"),
                "74:83:C2:55:B0:12",
                "Ubiquiti",
                DeviceRole::NetworkGear,
                vec![1.8, 2.1, 1.9],
                vec![(22, "SSH"), (443, "HTTPS")],
                "ARP+ICMP",
                false,
                false,
                false,
            ),
            (
                Ipv4Addr::new(192, 168, 1, 88),
                Some("sonos-livingroom.local"),
                "78:28:CA:AD:9D:E2",
                "Sonos",
                DeviceRole::IoT,
                vec![2.4, 2.7, 2.5],
                vec![(80, "HTTP")],
                "ARP+ICMP",
                false,
                false,
                false,
            ),
            (
                Ipv4Addr::new(192, 168, 1, 102),
                Some("pixel-8-pro"),
                "0E:1E:9E:11:C1:02",
                "Private / Randomized",
                DeviceRole::Mobile,
                vec![12.4, 15.1, 11.8],
                vec![],
                "ARP+ICMP",
                false,
                false,
                false,
            ),
            (
                Ipv4Addr::new(192, 168, 1, 115),
                Some("office-laserjet"),
                "3C:2A:F4:19:80:AA",
                "Brother",
                DeviceRole::Printer,
                vec![4.5, 4.9, 4.2],
                vec![(80, "HTTP"), (631, "IPP"), (9100, "JetDirect")],
                "ARP+ICMP",
                false,
                false,
                false,
            ),
            (
                Ipv4Addr::new(192, 168, 1, 141),
                Some("nest-hub-kitchen"),
                "64:16:66:02:6F:91",
                "Google / Nest",
                DeviceRole::IoT,
                vec![18.2, 22.0, 19.5],
                vec![(8000, "HTTP-Alt")],
                "ARP+ICMP",
                false,
                false,
                false,
            ),
            (
                Ipv4Addr::new(192, 168, 1, 178),
                Some("esp32-weather.local"),
                "24:6F:28:B1:44:7C",
                "Espressif IoT",
                DeviceRole::IoT,
                vec![34.0, 41.2, 38.6],
                vec![(80, "HTTP"), (1883, "MQTT")],
                "ARP+ICMP",
                true,
                false,
                false,
            ),
            (
                Ipv4Addr::new(192, 168, 1, 200),
                Some("nvidia-shield.local"),
                "48:B0:2D:40:34:D0",
                "NVIDIA",
                DeviceRole::Mobile,
                vec![4.1, 3.8, 4.3],
                vec![(8443, "HTTPS-Alt")],
                "ARP+ICMP",
                false,
                false,
                false,
            ),
            (
                Ipv4Addr::new(192, 168, 1, 220),
                Some("proxmox-vm01.lan"),
                "52:54:00:AB:CD:12",
                "QEMU / KVM",
                DeviceRole::VirtualMachine,
                vec![0.8, 0.9, 0.7],
                vec![(22, "SSH"), (443, "HTTPS"), (5432, "Postgres")],
                "ARP+ICMP",
                false,
                false,
                false,
            ),
            (
                Ipv4Addr::new(192, 168, 1, 240),
                Some("guest-tablet"),
                "D0:25:98:41:CC:02",
                "Apple",
                DeviceRole::Mobile,
                vec![68.0],
                vec![],
                "ARP+ICMP",
                false,
                false,
                false,
            ),
        ];

        for (ip, host, mac, vendor, role, rtts, ports, src, is_new, is_gw, is_local) in entries {
            let mut d = Device::new(ip);
            d.hostname = host.map(String::from);
            d.mac = Some(mac.into());
            d.vendor = vendor.into();
            d.role = role;
            d.is_new = is_new;
            d.is_gateway = is_gw;
            d.is_local = is_local;
            d.ports_scanned = true;
            d.first_seen = now - ChronoDuration::minutes(42);
            d.add_source(src);
            for ms in rtts {
                d.record_ping(Some(ms));
            }
            if is_gw {
                // Add one missed ping for realistic gauge visual? Keep 0% for gateway, looks super clean
            }
            d.open_ports = ports
                .into_iter()
                .map(|(port, service)| PortInfo {
                    port,
                    service: service.into(),
                })
                .collect();
            if ip == Ipv4Addr::new(192, 168, 1, 240) {
                d.status = DeviceStatus::HighLatency;
            }
            app.networks[0].devices.insert(ip, d);
        }

        // Seed 3 devices on Ethernet tab so tab count looks realistic
        for last in [1u8, 15, 30] {
            let ip = Ipv4Addr::new(10, 0, 20, last);
            app.networks[1].devices.insert(ip, Device::new(ip));
        }
        app.networks[2]
            .devices
            .insert(Ipv4Addr::new(100, 64, 0, 1), Device::new(Ipv4Addr::new(100, 64, 0, 1)));
        app.networks[2]
            .devices
            .insert(Ipv4Addr::new(100, 64, 0, 4), Device::new(Ipv4Addr::new(100, 64, 0, 4)));

        app.networks[0].scan.last_duration_ms = Some(1840);
        app.networks[0].scan.last_completed = Some(now);
        app.table_state.select(Some(0));
        app.selected_ip = Some(Ipv4Addr::new(192, 168, 1, 1));

        app.alerts.push_back(NetworkAlert {
            timestamp: now - ChronoDuration::seconds(18),
            network_name: "Wi-Fi".into(),
            kind: AlertKind::NewDevice,
            message: "New device 192.168.1.178 (Espressif IoT)".into(),
        });
        app.alerts.push_back(NetworkAlert {
            timestamp: now - ChronoDuration::minutes(3),
            network_name: "Wi-Fi".into(),
            kind: AlertKind::HighLatency,
            message: "High latency on 192.168.1.240 (68.0 ms)".into(),
        });
        app.alerts.push_back(NetworkAlert {
            timestamp: now - ChronoDuration::minutes(9),
            network_name: "Wi-Fi".into(),
            kind: AlertKind::DeviceBackOnline,
            message: "192.168.1.55 came back online".into(),
        });

        app
    }

    #[test]
    #[ignore]
    fn render_readme_screenshots() {
        let out_dir = r"C:\Users\adrie\.gemini\antigravity\brain\b31fab82-705c-4e65-b453-8ca92fde3eed\scratch";
        let _ = std::fs::create_dir_all(out_dir);

        let mut app = build_demo_app();

        // 1. Devices + Live Inspector view
        app.view_mode = ViewMode::Devices;
        let backend = TestBackend::new(150, 38);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| ui::draw(f, &mut app)).unwrap();
        let html_devices = buffer_to_html(
            terminal.backend().buffer(),
            "ip-finder — Devices & Live Inspector",
        );
        std::fs::write(format!("{}\\devices.html", out_dir), html_devices).unwrap();

        // 2. Network Analytics Dashboard view
        app.view_mode = ViewMode::Analytics;
        let backend2 = TestBackend::new(150, 38);
        let mut terminal2 = Terminal::new(backend2).unwrap();
        terminal2.draw(|f| ui::draw(f, &mut app)).unwrap();
        let html_analytics = buffer_to_html(
            terminal2.backend().buffer(),
            "ip-finder — Network Analytics Dashboard",
        );
        std::fs::write(format!("{}\\analytics.html", out_dir), html_analytics).unwrap();
    }
}
