use crate::app::App;
use crate::ui::theme;
use ratatui::layout::{Alignment, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Clear, Paragraph, Wrap};
use ratatui::Frame;

pub fn render_footer(f: &mut Frame, area: Rect, app: &App) {
    if app.filter_active {
        let bar = Paragraph::new(Line::from(vec![
            Span::styled(
                " / Filter: ",
                Style::default()
                    .fg(theme::ACCENT_CYAN)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(&app.filter_text, Style::default().fg(theme::TEXT_PRIMARY)),
            Span::styled("▌", Style::default().fg(theme::ACCENT_CYAN)),
            Span::styled(
                "   [Enter] apply · [Esc] clear",
                Style::default().fg(theme::TEXT_DIM),
            ),
        ]))
        .style(Style::default().bg(theme::BG_CARD));
        f.render_widget(bar, area);
        return;
    }

    if let Some((msg, _)) = &app.toast {
        let bar = Paragraph::new(Line::from(vec![
            Span::styled(
                " ✓ ",
                Style::default()
                    .fg(theme::ACCENT_GREEN)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(msg.as_str(), Style::default().fg(theme::TEXT_PRIMARY)),
        ]))
        .style(Style::default().bg(theme::BG_CARD));
        f.render_widget(bar, area);
        return;
    }

    let keys = [
        ("Tab", "Network"),
        ("↑↓", "Device"),
        ("1/2", "View"),
        ("/", "Filter"),
        ("s/S", "Sort"),
        ("r/R", "Rescan"),
        ("p", "Live Ping"),
        ("e", "Export"),
        ("c", "Ack New"),
        ("?", "Help"),
        ("q", "Quit"),
    ];

    let mut spans = vec![Span::raw(" ")];
    for (k, label) in keys {
        spans.push(Span::styled(
            format!(" {} ", k),
            Style::default()
                .bg(theme::BG_SELECTED)
                .fg(theme::ACCENT_CYAN)
                .add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::styled(
            format!(" {}  ", label),
            Style::default().fg(theme::TEXT_MUTED),
        ));
    }

    let footer = Paragraph::new(Line::from(spans)).style(Style::default().bg(theme::BG_SURFACE));
    f.render_widget(footer, area);
}

pub fn render_help_modal(f: &mut Frame, area: Rect) {
    let popup = centered_rect(64, 72, area);
    f.render_widget(Clear, popup);

    let lines = vec![
        Line::from(Span::styled(
            "Navigation & Views",
            Style::default()
                .fg(theme::ACCENT_CYAN)
                .add_modifier(Modifier::BOLD),
        )),
        help_row("Tab / Shift+Tab / ← →", "Switch between detected networks"),
        help_row("↑ / ↓  or  j / k", "Select device & focus live Inspector"),
        help_row("1 / 2  or  v", "Switch Devices Table ↔ Analytics Dashboard"),
        Line::from(""),
        Line::from(Span::styled(
            "Discovery, Filtering & Actions",
            Style::default()
                .fg(theme::ACCENT_PURPLE)
                .add_modifier(Modifier::BOLD),
        )),
        help_row("/", "Live filter by IP, Hostname, MAC, Vendor, Role, or Port"),
        help_row("s / S", "Cycle sort column / toggle ascending-descending"),
        help_row("r / R", "Rescan active network / rescan ALL networks"),
        help_row("p", "Toggle continuous live ping sparkline for selected device"),
        help_row("e", "Export active network devices to JSON & CSV (./exports)"),
        help_row("c", "Acknowledge & clear NEW device badges on active network"),
        help_row("? / Esc", "Toggle / close this help overlay"),
        help_row("q / Ctrl+C", "Exit IP Finder"),
        Line::from(""),
        Line::from(Span::styled(
            "Discovery uses native OS ARP + ICMP + rDNS/NBNS/mDNS + TCP port scan (Windows & Linux — no root/Admin required).",
            Style::default().fg(theme::TEXT_MUTED),
        )),
    ];

    let modal = Paragraph::new(lines)
        .wrap(Wrap { trim: true })
        .alignment(Alignment::Left)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(theme::ACCENT_CYAN))
                .style(Style::default().bg(theme::BG_CARD))
                .title(" ◈ IP Finder — Keyboard Shortcuts ")
                .title_style(
                    Style::default()
                        .fg(theme::ACCENT_CYAN)
                        .add_modifier(Modifier::BOLD),
                ),
        );
    f.render_widget(modal, popup);
}

fn help_row<'a>(key: &'a str, desc: &'a str) -> Line<'a> {
    Line::from(vec![
        Span::styled(
            format!("  {:<22}", key),
            Style::default()
                .fg(theme::ACCENT_YELLOW)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(desc, Style::default().fg(theme::TEXT_PRIMARY)),
    ])
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let w = (r.width * percent_x / 100).max(40).min(r.width);
    let h = (r.height * percent_y / 100).max(16).min(r.height);
    Rect {
        x: r.x + r.width.saturating_sub(w) / 2,
        y: r.y + r.height.saturating_sub(h) / 2,
        width: w,
        height: h,
    }
}
