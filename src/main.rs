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
                "\n=== {} [{}] Â· {} (GW: {}) ===",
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
                    .unwrap_or_else(|| "â€”".to_string());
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
                    app.set_toast(format!("Rescanning {}â€¦", name));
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
                app.set_toast(format!("Rescanning {} network(s)â€¦", count));
            }
        }
        _ => {}
    }
}
