use crate::model::{DeviceRole, DeviceStatus};
use ratatui::style::{Color, Modifier, Style};
use ratatui::widgets::{Block, BorderType, Borders};

/// Modern Tokyo Night inspired palette
pub const BG_SURFACE: Color = Color::Rgb(22, 24, 34);
pub const BG_CARD: Color = Color::Rgb(28, 31, 45);
pub const BG_SELECTED: Color = Color::Rgb(42, 50, 75);
pub const BORDER_DIM: Color = Color::Rgb(62, 70, 102);
pub const BORDER_ACCENT: Color = Color::Rgb(122, 162, 247);

pub const TEXT_PRIMARY: Color = Color::Rgb(224, 230, 248);
pub const TEXT_MUTED: Color = Color::Rgb(128, 138, 174);
pub const TEXT_DIM: Color = Color::Rgb(86, 95, 137);

pub const ACCENT_CYAN: Color = Color::Rgb(125, 207, 255);
pub const ACCENT_BLUE: Color = Color::Rgb(122, 162, 247);
pub const ACCENT_PURPLE: Color = Color::Rgb(187, 154, 247);
pub const ACCENT_GREEN: Color = Color::Rgb(158, 206, 106);
pub const ACCENT_TEAL: Color = Color::Rgb(115, 218, 202);
pub const ACCENT_YELLOW: Color = Color::Rgb(224, 175, 104);
pub const ACCENT_ORANGE: Color = Color::Rgb(255, 158, 100);
pub const ACCENT_RED: Color = Color::Rgb(247, 118, 142);
pub const ACCENT_MAGENTA: Color = Color::Rgb(255, 117, 181);

pub fn card_block(title: impl Into<String>, focused: bool) -> Block<'static> {
    let border_color = if focused { BORDER_ACCENT } else { BORDER_DIM };
    let title_color = if focused { ACCENT_CYAN } else { TEXT_PRIMARY };
    Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(border_color))
        .style(Style::default().bg(BG_CARD))
        .title(format!(" {} ", title.into()))
        .title_style(
            Style::default()
                .fg(title_color)
                .add_modifier(Modifier::BOLD),
        )
}

pub fn status_color(status: DeviceStatus) -> Color {
    match status {
        DeviceStatus::Online => ACCENT_GREEN,
        DeviceStatus::HighLatency => ACCENT_YELLOW,
        DeviceStatus::Offline => ACCENT_RED,
    }
}

pub fn rtt_color(rtt_ms: Option<f64>) -> Color {
    match rtt_ms {
        None => TEXT_DIM,
        Some(ms) if ms < 5.0 => ACCENT_GREEN,
        Some(ms) if ms < 25.0 => ACCENT_TEAL,
        Some(ms) if ms < 60.0 => ACCENT_YELLOW,
        Some(_) => ACCENT_RED,
    }
}

pub fn role_color(role: DeviceRole) -> Color {
    match role {
        DeviceRole::Gateway => ACCENT_YELLOW,
        DeviceRole::LocalHost => ACCENT_CYAN,
        DeviceRole::Server => ACCENT_PURPLE,
        DeviceRole::NetworkGear => ACCENT_BLUE,
        DeviceRole::IoT => ACCENT_ORANGE,
        DeviceRole::Printer => ACCENT_MAGENTA,
        DeviceRole::Mobile => ACCENT_TEAL,
        DeviceRole::VirtualMachine => Color::Rgb(169, 177, 214),
        DeviceRole::Workstation => ACCENT_GREEN,
        DeviceRole::Unknown => TEXT_MUTED,
    }
}

pub fn spinner_char(tick: u64) -> &'static str {
    const FRAMES: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
    FRAMES[(tick as usize) % FRAMES.len()]
}
