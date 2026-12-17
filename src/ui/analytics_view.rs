use crate::app::App;
use crate::model::{format_bytes_rate, AlertKind, DeviceStatus, NetworkState};
use crate::ui::theme;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Bar, BarChart, BarGroup, Paragraph, Sparkline, Wrap};
use ratatui::Frame;
use std::collections::HashMap;
use std::net::Ipv4Addr;

pub fn render_analytics_view(f: &mut Frame, area: Rect, app: &App) {
    let Some(net) = app.active_network() else {
        let empty = Paragraph::new("No active network selected.")
            .style(Style::default().fg(theme::TEXT_MUTED))
            .block(theme::card_block("Network Analytics", false));
        f.render_widget(empty, area);
        return;
    };

    let top_constraint = if area.height >= 31 {
        Constraint::Length(20)
    } else {
        Constraint::Percentage(58)
    };
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([top_constraint, Constraint::Min(10)])
        .split(area);

    let top = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(56), Constraint::Percentage(44)])
        .split(rows[0]);

    let bottom = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(42),
            Constraint::Percentage(30),
            Constraint::Percentage(28),
        ])
        .split(rows[1]);

    render_subnet_map(f, top[0], net);
    render_bandwidth_panel(f, top[1], net);
    render_vendor_chart(f, bottom[0], net);
    render_latency_chart(f, bottom[1], net);
    render_alerts_panel(f, bottom[2], app);
}

/// Visual 16x16 /24 Subnet Occupancy Map (.0 .. .255)
fn render_subnet_map(f: &mut Frame, area: Rect, net: &NetworkState) {
    let base = net.info.map_base_u32();
    let base_ip = Ipv4Addr::from(base);
    let oct = base_ip.octets();
    let title = format!(
        "Subnet Occupancy Map · {}.{}.{}.0/24 ({} active)",
        oct[0],
        oct[1],
        oct[2],
        net.online_count()
    );

    let mut lines: Vec<Line> = Vec::with_capacity(18);
    // Column header
    let mut header = vec![Span::styled("     ", Style::default().fg(theme::TEXT_DIM))];
    for col in 0..16u8 {
        header.push(Span::styled(
            format!("{:02X} ", col),
            Style::default().fg(theme::TEXT_DIM),
        ));
    }
    lines.push(Line::from(header));

    for row in 0..16u32 {
        let row_start = row * 16;
        let mut spans = vec![Span::styled(
            format!(".{:03} ", row_start),
            Style::default().fg(theme::TEXT_MUTED),
        )];
        for col in 0..16u32 {
            let host_idx = row_start + col;
            let ip = Ipv4Addr::from(base + host_idx);
            let (sym, color) = if host_idx == 0 || host_idx == 255 {
                ("×  ", theme::BORDER_DIM)
            } else if let Some(dev) = net.devices.get(&ip) {
                if dev.is_gateway {
                    ("◆  ", theme::ACCENT_YELLOW)
                } else if dev.is_local {
                    ("★  ", theme::ACCENT_CYAN)
                } else if dev.is_new {
                    ("✦  ", theme::ACCENT_MAGENTA)
                } else if dev.status == DeviceStatus::Offline {
                    ("□  ", theme::ACCENT_RED)
                } else {
                    ("■  ", theme::rtt_color(dev.rtt_ms))
                }
            } else {
                ("·  ", theme::TEXT_DIM)
            };
            spans.push(Span::styled(
                sym,
                Style::default().fg(color).add_modifier(Modifier::BOLD),
            ));
        }
        lines.push(Line::from(spans));
    }

    // Legend
    lines.push(Line::from(vec![
        Span::styled("◆", Style::default().fg(theme::ACCENT_YELLOW)),
        Span::styled(" GW  ", Style::default().fg(theme::TEXT_MUTED)),
        Span::styled("★", Style::default().fg(theme::ACCENT_CYAN)),
        Span::styled(" Local  ", Style::default().fg(theme::TEXT_MUTED)),
        Span::styled("■", Style::default().fg(theme::ACCENT_GREEN)),
        Span::styled(" <5ms  ", Style::default().fg(theme::TEXT_MUTED)),
        Span::styled("■", Style::default().fg(theme::ACCENT_YELLOW)),
        Span::styled(" 25-60ms  ", Style::default().fg(theme::TEXT_MUTED)),
        Span::styled("✦", Style::default().fg(theme::ACCENT_MAGENTA)),
        Span::styled(" New  ", Style::default().fg(theme::TEXT_MUTED)),
        Span::styled("·", Style::default().fg(theme::TEXT_DIM)),
        Span::styled(" Free", Style::default().fg(theme::TEXT_MUTED)),
    ]));

    let map_widget = Paragraph::new(lines).block(theme::card_block(title, true));
    f.render_widget(map_widget, area);
}

fn render_bandwidth_panel(f: &mut Frame, area: Rect, net: &NetworkState) {
    let split = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(area);

    let rx_data: Vec<u64> = if net.info.rx_history.is_empty() {
        vec![0]
    } else {
        net.info.rx_history.iter().copied().collect()
    };
    let tx_data: Vec<u64> = if net.info.tx_history.is_empty() {
        vec![0]
    } else {
        net.info.tx_history.iter().copied().collect()
    };

    let rx_spark = Sparkline::default()
        .block(theme::card_block(
            format!(
                "↓ Download (RX) · {}  (Peak {})",
                format_bytes_rate(net.info.rx_bps),
                format_bytes_rate(net.info.peak_rx_bps)
            ),
            false,
        ))
        .data(&rx_data)
        .style(Style::default().fg(theme::ACCENT_CYAN).bg(theme::BG_CARD));
    f.render_widget(rx_spark, split[0]);

    let tx_spark = Sparkline::default()
        .block(theme::card_block(
            format!(
                "↑ Upload (TX) · {}  (Peak {})",
                format_bytes_rate(net.info.tx_bps),
                format_bytes_rate(net.info.peak_tx_bps)
            ),
            false,
        ))
        .data(&tx_data)
        .style(
            Style::default()
                .fg(theme::ACCENT_PURPLE)
                .bg(theme::BG_CARD),
        );
    f.render_widget(tx_spark, split[1]);
}

fn render_vendor_chart(f: &mut Frame, area: Rect, net: &NetworkState) {
    let mut counts: HashMap<String, u64> = HashMap::new();
    for d in net.devices.values() {
        let label = short_vendor(&d.vendor);
        *counts.entry(label).or_insert(0) += 1;
    }

    let mut pairs: Vec<(String, u64)> = counts.into_iter().collect();
    pairs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    pairs.truncate(7);

    let palette = [
        theme::ACCENT_CYAN,
        theme::ACCENT_BLUE,
        theme::ACCENT_PURPLE,
        theme::ACCENT_GREEN,
        theme::ACCENT_TEAL,
        theme::ACCENT_YELLOW,
        theme::ACCENT_ORANGE,
    ];

    let bars: Vec<Bar> = pairs
        .iter()
        .enumerate()
        .map(|(i, (name, val))| {
            Bar::default()
                .value(*val)
                .label(Line::from(name.clone()))
                .style(Style::default().fg(palette[i % palette.len()]))
                .value_style(
                    Style::default()
                        .fg(theme::BG_SURFACE)
                        .bg(palette[i % palette.len()])
                        .add_modifier(Modifier::BOLD),
                )
        })
        .collect();

    let chart = BarChart::default()
        .block(theme::card_block("Vendor Distribution", false))
        .data(BarGroup::default().bars(&bars))
        .direction(Direction::Horizontal)
        .bar_width(1)
        .bar_gap(1);
    f.render_widget(chart, area);
}

fn render_latency_chart(f: &mut Frame, area: Rect, net: &NetworkState) {
    let mut b_fast = 0u64;
    let mut b_med = 0u64;
    let mut b_slow = 0u64;
    let mut b_high = 0u64;
    let mut b_none = 0u64;

    for d in net.devices.values() {
        match d.rtt_ms {
            Some(ms) if ms < 5.0 => b_fast += 1,
            Some(ms) if ms < 25.0 => b_med += 1,
            Some(ms) if ms < 60.0 => b_slow += 1,
            Some(_) => b_high += 1,
            None => b_none += 1,
        }
    }

    let bars = vec![
        Bar::default()
            .value(b_fast)
            .label(Line::from("<5ms"))
            .style(Style::default().fg(theme::ACCENT_GREEN)),
        Bar::default()
            .value(b_med)
            .label(Line::from("5-25"))
            .style(Style::default().fg(theme::ACCENT_TEAL)),
        Bar::default()
            .value(b_slow)
            .label(Line::from("25-60"))
            .style(Style::default().fg(theme::ACCENT_YELLOW)),
        Bar::default()
            .value(b_high)
            .label(Line::from("60ms+"))
            .style(Style::default().fg(theme::ACCENT_RED)),
        Bar::default()
            .value(b_none)
            .label(Line::from("N/A"))
            .style(Style::default().fg(theme::TEXT_DIM)),
    ];

    let chart = BarChart::default()
        .block(theme::card_block("Latency Buckets", false))
        .data(BarGroup::default().bars(&bars))
        .bar_width(5)
        .bar_gap(2);
    f.render_widget(chart, area);
}

fn render_alerts_panel(f: &mut Frame, area: Rect, app: &App) {
    let lines: Vec<Line> = if app.alerts.is_empty() {
        vec![Line::from(Span::styled(
            "All quiet on the network.\nNew devices, offline hosts, and latency spikes will appear here.",
            Style::default().fg(theme::TEXT_DIM),
        ))]
    } else {
        app.alerts
            .iter()
            .take(12)
            .map(|a| {
                let (tag, col) = match a.kind {
                    AlertKind::NewDevice => ("NEW", theme::ACCENT_MAGENTA),
                    AlertKind::DeviceOffline => ("OFF", theme::ACCENT_RED),
                    AlertKind::DeviceBackOnline => ("ON ", theme::ACCENT_GREEN),
                    AlertKind::HighLatency => ("RTT", theme::ACCENT_YELLOW),
                };
                Line::from(vec![
                    Span::styled(
                        format!("{} ", a.timestamp.format("%H:%M")),
                        Style::default().fg(theme::TEXT_DIM),
                    ),
                    Span::styled(
                        format!("[{}] ", tag),
                        Style::default().fg(col).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!("{}: ", a.network_name),
                        Style::default().fg(theme::ACCENT_BLUE),
                    ),
                    Span::styled(a.message.clone(), Style::default().fg(theme::TEXT_PRIMARY)),
                ])
            })
            .collect()
    };

    let feed = Paragraph::new(lines)
        .wrap(Wrap { trim: true })
        .block(theme::card_block("Network Alerts Feed", false));
    f.render_widget(feed, area);
}

fn short_vendor(v: &str) -> String {
    if v.starts_with("Private") {
        "Private MAC".to_string()
    } else if v.chars().count() > 12 {
        format!("{}…", v.chars().take(11).collect::<String>())
    } else {
        v.to_string()
    }
}
