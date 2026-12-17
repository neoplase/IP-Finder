use crate::app::App;
use crate::model::{format_duration_ago, AlertKind, Device};
use crate::ui::theme;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Cell, Gauge, Paragraph, Row, Scrollbar, ScrollbarOrientation, ScrollbarState, Sparkline, Table,
    Wrap,
};
use ratatui::Frame;

pub fn render_devices_view(f: &mut Frame, area: Rect, app: &mut App) {
    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(63), Constraint::Percentage(37)])
        .split(area);

    render_device_table(f, panes[0], app);
    render_inspector_pane(f, panes[1], app);
}

fn render_device_table(f: &mut Frame, area: Rect, app: &mut App) {
    let devices = app.filtered_devices();
    let total_count = app
        .active_network()
        .map(|n| n.devices.len())
        .unwrap_or(0);
    let shown_count = devices.len();

    let dir_arrow = if app.sort_desc { "▼" } else { "▲" };
    let filter_badge = if app.filter_text.is_empty() {
        String::new()
    } else {
        format!(" · Filter: \"{}\"", app.filter_text)
    };
    let title = format!(
        "Connected Devices ({}/{}) · Sort: {} {}{}",
        shown_count,
        total_count,
        app.sort_by.label(),
        dir_arrow,
        filter_badge
    );

    let header_cells = [
        "St",
        "IP Address",
        "Hostname",
        "Tag",
        "MAC Address",
        "Vendor",
        "RTT",
        "Ports",
    ]
    .into_iter()
    .map(|h| {
        Cell::from(h).style(
            Style::default()
                .fg(theme::ACCENT_BLUE)
                .add_modifier(Modifier::BOLD),
        )
    });
    let header = Row::new(header_cells)
        .style(Style::default().bg(theme::BG_SURFACE))
        .height(1)
        .bottom_margin(0);

    let rows: Vec<Row> = devices
        .iter()
        .map(|d| {
            let st_span = Span::styled(
                d.status.symbol(),
                Style::default()
                    .fg(theme::status_color(d.status))
                    .add_modifier(Modifier::BOLD),
            );

            let ip_text = if d.is_new {
                Line::from(vec![
                    Span::styled(d.ip.to_string(), Style::default().fg(theme::TEXT_PRIMARY)),
                    Span::styled(
                        " NEW",
                        Style::default()
                            .fg(theme::ACCENT_MAGENTA)
                            .add_modifier(Modifier::BOLD),
                    ),
                ])
            } else {
                Line::from(Span::styled(
                    d.ip.to_string(),
                    Style::default().fg(theme::TEXT_PRIMARY),
                ))
            };

            let host_style = if d.hostname.is_some() {
                Style::default().fg(theme::TEXT_PRIMARY)
            } else {
                Style::default().fg(theme::TEXT_DIM)
            };

            let role_span = Span::styled(
                format!("[{}]", d.role.tag()),
                Style::default()
                    .fg(theme::role_color(d.role))
                    .add_modifier(Modifier::BOLD),
            );

            let rtt_str = d
                .rtt_ms
                .map(|ms| {
                    if ms < 1.0 {
                        format!("{:.1}ms", ms)
                    } else {
                        format!("{:.0}ms", ms)
                    }
                })
                .unwrap_or_else(|| "—".to_string());

            let vendor_style = if d.vendor == "Unknown" {
                Style::default().fg(theme::TEXT_DIM)
            } else if d.vendor.contains("Private") {
                Style::default().fg(theme::ACCENT_ORANGE)
            } else {
                Style::default().fg(theme::TEXT_MUTED)
            };

            Row::new(vec![
                Cell::from(Line::from(st_span)),
                Cell::from(ip_text),
                Cell::from(truncate(d.display_hostname(), 20)).style(host_style),
                Cell::from(Line::from(role_span)),
                Cell::from(d.display_mac().to_string())
                    .style(Style::default().fg(theme::TEXT_MUTED)),
                Cell::from(truncate(&d.vendor, 16)).style(vendor_style),
                Cell::from(rtt_str).style(Style::default().fg(theme::rtt_color(d.rtt_ms))),
                Cell::from(d.ports_summary()).style(Style::default().fg(theme::ACCENT_PURPLE)),
            ])
        })
        .collect();

    let widths = [
        Constraint::Length(2),
        Constraint::Length(19),
        Constraint::Percentage(22),
        Constraint::Length(6),
        Constraint::Length(17),
        Constraint::Percentage(18),
        Constraint::Length(7),
        Constraint::Min(10),
    ];

    let table = Table::new(rows, widths)
        .header(header)
        .block(theme::card_block(title, !app.filter_active))
        .row_highlight_style(
            Style::default()
                .bg(theme::BG_SELECTED)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▸ ");

    f.render_stateful_widget(table, area, &mut app.table_state);

    if shown_count > 0 {
        let selected = app.table_state.selected().unwrap_or(0);
        let mut sb_state = ScrollbarState::new(shown_count).position(selected);
        let scrollbar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
            .begin_symbol(Some("▲"))
            .end_symbol(Some("▼"))
            .thumb_style(Style::default().fg(theme::ACCENT_BLUE))
            .track_style(Style::default().fg(theme::BORDER_DIM));
        let sb_area = Rect {
            x: area.x + area.width.saturating_sub(1),
            y: area.y + 2,
            width: 1,
            height: area.height.saturating_sub(3),
        };
        f.render_stateful_widget(scrollbar, sb_area, &mut sb_state);
    }
}

fn render_inspector_pane(f: &mut Frame, area: Rect, app: &App) {
    let Some(device) = app.selected_device() else {
        let placeholder = Paragraph::new(
            "\n  No device selected.\n\n  Press [r] to rescan the active network\n  or switch networks with [Tab].",
        )
        .style(Style::default().fg(theme::TEXT_MUTED))
        .block(theme::card_block("Device Inspector", false));
        f.render_widget(placeholder, area);
        return;
    };

    let sections = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(9),  // Identity & presence
            Constraint::Length(7),  // RTT Sparkline + Min/Avg/Max/Jitter
            Constraint::Length(3),  // Packet Loss Gauge
            Constraint::Length(5),  // Open Ports & Services
            Constraint::Min(5),     // Alerts feed
        ])
        .split(area);

    render_identity_card(f, sections[0], device);
    render_rtt_sparkline(f, sections[1], device, app.live_ping_enabled);
    render_packet_loss_gauge(f, sections[2], device);
    render_ports_card(f, sections[3], device);
    render_alerts_card(f, sections[4], app);
}

fn render_identity_card(f: &mut Frame, area: Rect, d: &Device) {
    let mut header_spans = vec![
        Span::styled(
            format!("{} ", d.status.symbol()),
            Style::default()
                .fg(theme::status_color(d.status))
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            d.ip.to_string(),
            Style::default()
                .fg(theme::ACCENT_CYAN)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("  "),
        Span::styled(
            format!(" {} ", d.role.label()),
            Style::default()
                .bg(theme::role_color(d.role))
                .fg(theme::BG_SURFACE)
                .add_modifier(Modifier::BOLD),
        ),
    ];
    if d.is_new {
        header_spans.push(Span::raw(" "));
        header_spans.push(Span::styled(
            " NEW ",
            Style::default()
                .bg(theme::ACCENT_MAGENTA)
                .fg(theme::BG_SURFACE)
                .add_modifier(Modifier::BOLD),
        ));
    }

    let sources = if d.discovery_sources.is_empty() {
        "—".to_string()
    } else {
        d.discovery_sources.join(", ")
    };

    let lines = vec![
        Line::from(header_spans),
        Line::from(vec![
            Span::styled("Host     ", Style::default().fg(theme::TEXT_MUTED)),
            Span::styled(
                d.display_hostname(),
                Style::default()
                    .fg(theme::TEXT_PRIMARY)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("MAC      ", Style::default().fg(theme::TEXT_MUTED)),
            Span::styled(d.display_mac(), Style::default().fg(theme::TEXT_PRIMARY)),
        ]),
        Line::from(vec![
            Span::styled("Vendor   ", Style::default().fg(theme::TEXT_MUTED)),
            Span::styled(&d.vendor, Style::default().fg(theme::ACCENT_TEAL)),
        ]),
        Line::from(vec![
            Span::styled("Sources  ", Style::default().fg(theme::TEXT_MUTED)),
            Span::styled(sources, Style::default().fg(theme::ACCENT_BLUE)),
        ]),
        Line::from(vec![
            Span::styled("First    ", Style::default().fg(theme::TEXT_MUTED)),
            Span::styled(
                d.first_seen.format("%H:%M:%S").to_string(),
                Style::default().fg(theme::TEXT_PRIMARY),
            ),
            Span::styled("   Seen ", Style::default().fg(theme::TEXT_MUTED)),
            Span::styled(
                format_duration_ago(d.last_seen),
                Style::default().fg(theme::ACCENT_GREEN),
            ),
        ]),
    ];

    let card = Paragraph::new(lines)
        .wrap(Wrap { trim: true })
        .block(theme::card_block("Device Inspector", true));
    f.render_widget(card, area);
}

fn render_rtt_sparkline(f: &mut Frame, area: Rect, d: &Device, live_ping: bool) {
    let badge = if live_ping { "LIVE [p]" } else { "PAUSED [p]" };
    let block = theme::card_block(format!("RTT Latency · {}", badge), false);
    let inner = block.inner(area);
    f.render_widget(block, area);

    let split = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(2), Constraint::Length(1)])
        .split(inner);

    let data: Vec<u64> = if d.rtt_history.is_empty() {
        vec![0]
    } else {
        d.rtt_history.iter().copied().collect()
    };

    let spark = Sparkline::default()
        .data(&data)
        .style(
            Style::default()
                .fg(theme::rtt_color(d.rtt_ms))
                .bg(theme::BG_CARD),
        );
    f.render_widget(spark, split[0]);

    let fmt = |v: Option<f64>| {
        v.map(|x| format!("{:.1}ms", x))
            .unwrap_or_else(|| "—".to_string())
    };
    let stats = Paragraph::new(Line::from(vec![
        Span::styled("Min ", Style::default().fg(theme::TEXT_MUTED)),
        Span::styled(fmt(d.min_rtt_ms), Style::default().fg(theme::ACCENT_GREEN)),
        Span::styled("  Avg ", Style::default().fg(theme::TEXT_MUTED)),
        Span::styled(fmt(d.avg_rtt_ms), Style::default().fg(theme::ACCENT_CYAN)),
        Span::styled("  Max ", Style::default().fg(theme::TEXT_MUTED)),
        Span::styled(fmt(d.max_rtt_ms), Style::default().fg(theme::ACCENT_YELLOW)),
        Span::styled("  Jit ", Style::default().fg(theme::TEXT_MUTED)),
        Span::styled(fmt(d.jitter_ms), Style::default().fg(theme::ACCENT_PURPLE)),
    ]));
    f.render_widget(stats, split[1]);
}

fn render_packet_loss_gauge(f: &mut Frame, area: Rect, d: &Device) {
    let loss = d.packet_loss_pct();
    let ratio = (loss / 100.0).clamp(0.0, 1.0);
    let color = if loss == 0.0 {
        theme::ACCENT_GREEN
    } else if loss < 10.0 {
        theme::ACCENT_YELLOW
    } else {
        theme::ACCENT_RED
    };
    let label = format!(
        "Loss {:.1}%  ({}/{} replies)",
        loss, d.ping_received, d.ping_sent
    );
    let gauge = Gauge::default()
        .block(theme::card_block("Packet Loss", false))
        .gauge_style(Style::default().fg(color).bg(theme::BG_SURFACE))
        .ratio(ratio)
        .label(Span::styled(
            label,
            Style::default()
                .fg(theme::TEXT_PRIMARY)
                .add_modifier(Modifier::BOLD),
        ));
    f.render_widget(gauge, area);
}

fn render_ports_card(f: &mut Frame, area: Rect, d: &Device) {
    let content = if d.open_ports.is_empty() {
        let msg = if d.ports_scanned {
            "No common TCP ports open"
        } else {
            "Scanning common TCP ports…"
        };
        Line::from(Span::styled(msg, Style::default().fg(theme::TEXT_DIM)))
    } else {
        let mut spans = Vec::new();
        for p in &d.open_ports {
            spans.push(Span::styled(
                format!(" {}:{} ", p.port, p.service),
                Style::default()
                    .bg(theme::BG_SELECTED)
                    .fg(theme::ACCENT_PURPLE)
                    .add_modifier(Modifier::BOLD),
            ));
            spans.push(Span::raw(" "));
        }
        Line::from(spans)
    };

    let card = Paragraph::new(content)
        .wrap(Wrap { trim: true })
        .block(theme::card_block(
            format!("Open Ports ({})", d.open_ports.len()),
            false,
        ));
    f.render_widget(card, area);
}

fn render_alerts_card(f: &mut Frame, area: Rect, app: &App) {
    let lines: Vec<Line> = if app.alerts.is_empty() {
        vec![Line::from(Span::styled(
            "No alerts yet. Monitoring for new/offline devices…",
            Style::default().fg(theme::TEXT_DIM),
        ))]
    } else {
        app.alerts
            .iter()
            .take(6)
            .map(|a| {
                let (tag, col) = match a.kind {
                    AlertKind::NewDevice => ("NEW", theme::ACCENT_MAGENTA),
                    AlertKind::DeviceOffline => ("OFF", theme::ACCENT_RED),
                    AlertKind::DeviceBackOnline => ("ON ", theme::ACCENT_GREEN),
                    AlertKind::HighLatency => ("RTT", theme::ACCENT_YELLOW),
                };
                Line::from(vec![
                    Span::styled(
                        format!("{} ", a.timestamp.format("%H:%M:%S")),
                        Style::default().fg(theme::TEXT_DIM),
                    ),
                    Span::styled(
                        format!("[{}] ", tag),
                        Style::default().fg(col).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        truncate(&a.message, 36),
                        Style::default().fg(theme::TEXT_PRIMARY),
                    ),
                ])
            })
            .collect()
    };

    let card = Paragraph::new(lines)
        .wrap(Wrap { trim: true })
        .block(theme::card_block(
            format!("Alerts ({})  [c] ack", app.alerts.len()),
            false,
        ));
    f.render_widget(card, area);
}

fn truncate(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let truncated: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        format!("{}…", truncated)
    }
}
