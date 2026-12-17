use crate::app::App;
use crate::model::{format_bytes_rate, ViewMode};
use crate::ui::theme;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Gauge, Paragraph, Sparkline, Tabs};
use ratatui::Frame;

pub fn render_header(f: &mut Frame, area: Rect, app: &App) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Length(4)])
        .split(area);

    render_top_nav(f, rows[0], app);
    render_network_summary(f, rows[1], app);
}

fn render_top_nav(f: &mut Frame, area: Rect, app: &App) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Length(20),
            Constraint::Min(30),
            Constraint::Length(27),
        ])
        .split(area);

    // Brand block
    let brand = Paragraph::new(Line::from(vec![
        Span::styled(
            " ◈ ",
            Style::default()
                .fg(theme::ACCENT_CYAN)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            "IP FINDER",
            Style::default()
                .fg(theme::TEXT_PRIMARY)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(" v0.1", Style::default().fg(theme::TEXT_DIM)),
    ]))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(theme::BORDER_ACCENT))
            .style(Style::default().bg(theme::BG_CARD)),
    );
    f.render_widget(brand, cols[0]);

    // Per-network tabs
    let tab_titles: Vec<Line> = if app.networks.is_empty() {
        vec![Line::from(Span::styled(
            "No active IPv4 networks detected",
            Style::default().fg(theme::ACCENT_RED),
        ))]
    } else {
        app.networks
            .iter()
            .map(|n| {
                let online = n.online_count();
                let new_cnt = n.new_device_count();
                let mut spans = vec![
                    Span::styled(
                        format!("{} ", n.info.kind.simple_icon()),
                        Style::default().fg(theme::ACCENT_BLUE),
                    ),
                    Span::styled(
                        truncate(&n.info.name, 16),
                        Style::default()
                            .fg(theme::TEXT_PRIMARY)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!(" ({})", online),
                        Style::default().fg(theme::ACCENT_GREEN),
                    ),
                ];
                if new_cnt > 0 {
                    spans.push(Span::styled(
                        format!(" +{}", new_cnt),
                        Style::default()
                            .fg(theme::ACCENT_MAGENTA)
                            .add_modifier(Modifier::BOLD),
                    ));
                }
                Line::from(spans)
            })
            .collect()
    };

    let tabs = Tabs::new(tab_titles)
        .select(app.active_network_idx)
        .block(theme::card_block("Networks  [Tab / ←→]", true))
        .highlight_style(
            Style::default()
                .bg(theme::BG_SELECTED)
                .fg(theme::ACCENT_CYAN)
                .add_modifier(Modifier::BOLD),
        )
        .divider(Span::styled(" │ ", Style::default().fg(theme::BORDER_DIM)));
    f.render_widget(tabs, cols[1]);

    // View mode switcher pill
    let dev_style = if app.view_mode == ViewMode::Devices {
        Style::default()
            .bg(theme::ACCENT_BLUE)
            .fg(theme::BG_SURFACE)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(theme::TEXT_MUTED)
    };
    let ana_style = if app.view_mode == ViewMode::Analytics {
        Style::default()
            .bg(theme::ACCENT_PURPLE)
            .fg(theme::BG_SURFACE)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(theme::TEXT_MUTED)
    };

    let view_pill = Paragraph::new(Line::from(vec![
        Span::styled(" 1 Devices ", dev_style),
        Span::raw(" "),
        Span::styled(" 2 Analytics ", ana_style),
    ]))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(theme::BORDER_DIM))
            .style(Style::default().bg(theme::BG_CARD)),
    );
    f.render_widget(view_pill, cols[2]);
}

fn render_network_summary(f: &mut Frame, area: Rect, app: &App) {
    let Some(net) = app.active_network() else {
        let empty = Paragraph::new(" Waiting for active IPv4 network adapters...")
            .style(Style::default().fg(theme::TEXT_MUTED))
            .block(theme::card_block("Network Overview", false));
        f.render_widget(empty, area);
        return;
    };

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(46),
            Constraint::Percentage(27),
            Constraint::Percentage(27),
        ])
        .split(area);

    // 1. Interface Metadata Card
    let gw_str = net
        .info
        .gateway
        .map(|g| g.to_string())
        .unwrap_or_else(|| "None".to_string());
    let dns_str = if net.info.dns_servers.is_empty() {
        "Auto".to_string()
    } else {
        net.info
            .dns_servers
            .iter()
            .take(2)
            .map(|d| d.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let speed_str = net
        .info
        .link_speed_mbps
        .map(|s| {
            if s >= 1000 {
                format!("{:.1} Gbps", s as f64 / 1000.0)
            } else {
                format!("{} Mbps", s)
            }
        })
        .unwrap_or_else(|| "—".to_string());

    let meta_lines = vec![
        Line::from(vec![
            Span::styled("IP ", Style::default().fg(theme::TEXT_MUTED)),
            Span::styled(
                net.info.ip_cidr_string(),
                Style::default()
                    .fg(theme::ACCENT_CYAN)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("  GW ", Style::default().fg(theme::TEXT_MUTED)),
            Span::styled(gw_str, Style::default().fg(theme::ACCENT_YELLOW)),
            Span::styled("  Link ", Style::default().fg(theme::TEXT_MUTED)),
            Span::styled(speed_str, Style::default().fg(theme::ACCENT_GREEN)),
        ]),
        Line::from(vec![
            Span::styled("DNS ", Style::default().fg(theme::TEXT_MUTED)),
            Span::styled(dns_str, Style::default().fg(theme::TEXT_PRIMARY)),
            Span::styled("  Adapter ", Style::default().fg(theme::TEXT_MUTED)),
            Span::styled(
                truncate(&net.info.description, 26),
                Style::default().fg(theme::TEXT_MUTED),
            ),
        ]),
    ];

    let meta_card = Paragraph::new(meta_lines)
        .block(theme::card_block(
            format!("{} · {}", net.info.name, net.info.cidr_string()),
            false,
        ));
    f.render_widget(meta_card, cols[0]);

    // 2. Subnet Utilization OR Active Scan Progress Gauge
    let online = net.online_count();
    let usable = net.info.usable_hosts() as usize;
    let util_ratio = (online as f64 / usable.max(1) as f64).clamp(0.0, 1.0);

    let gauge_block = theme::card_block(
        if net.scan.scanning {
            format!("{} Scanning", theme::spinner_char(app.tick))
        } else {
            "Subnet Utilization".to_string()
        },
        net.scan.scanning,
    );

    if net.scan.scanning {
        let scan_ratio = if net.scan.total > 0 {
            (net.scan.scanned as f64 / net.scan.total as f64).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let label = format!("{} ({:.0}%)", net.scan.phase, scan_ratio * 100.0);
        let gauge = Gauge::default()
            .block(gauge_block)
            .gauge_style(
                Style::default()
                    .fg(theme::ACCENT_BLUE)
                    .bg(theme::BG_SURFACE),
            )
            .ratio(scan_ratio)
            .label(Span::styled(
                label,
                Style::default()
                    .fg(theme::TEXT_PRIMARY)
                    .add_modifier(Modifier::BOLD),
            ));
        f.render_widget(gauge, cols[1]);
    } else {
        let scan_ms = net
            .scan
            .last_duration_ms
            .map(|ms| format!(" · {:.1}s", ms as f64 / 1000.0))
            .unwrap_or_default();
        let label = format!(
            "{} / {} hosts ({:.1}%){}",
            online,
            usable,
            util_ratio * 100.0,
            scan_ms
        );
        let bar_color = if util_ratio > 0.8 {
            theme::ACCENT_RED
        } else if util_ratio > 0.5 {
            theme::ACCENT_YELLOW
        } else {
            theme::ACCENT_TEAL
        };
        let gauge = Gauge::default()
            .block(gauge_block)
            .gauge_style(Style::default().fg(bar_color).bg(theme::BG_SURFACE))
            .ratio(util_ratio.max(if online > 0 { 0.02 } else { 0.0 }))
            .label(Span::styled(
                label,
                Style::default()
                    .fg(theme::TEXT_PRIMARY)
                    .add_modifier(Modifier::BOLD),
            ));
        f.render_widget(gauge, cols[1]);
    }

    // 3. Live Interface Bandwidth Sparkline
    let bw_block = theme::card_block(
        format!(
            "Traffic  ↓{}  ↑{}",
            format_bytes_rate(net.info.rx_bps),
            format_bytes_rate(net.info.tx_bps)
        ),
        false,
    );
    let inner = bw_block.inner(cols[2]);
    f.render_widget(bw_block, cols[2]);

    let combined: Vec<u64> = net
        .info
        .rx_history
        .iter()
        .zip(net.info.tx_history.iter())
        .map(|(&r, &t)| r.saturating_add(t))
        .collect();
    let spark_data = if combined.is_empty() {
        vec![0u64; 1]
    } else {
        combined
    };

    let sparkline = Sparkline::default()
        .data(&spark_data)
        .style(Style::default().fg(theme::ACCENT_CYAN).bg(theme::BG_CARD));
    f.render_widget(sparkline, inner);
}

fn truncate(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let truncated: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        format!("{}…", truncated)
    }
}
