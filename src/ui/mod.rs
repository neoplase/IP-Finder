pub mod analytics_view;
pub mod devices_view;
pub mod header;
pub mod modals;
pub mod theme;

use crate::app::App;
use crate::model::ViewMode;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::Style;
use ratatui::widgets::Block;
use ratatui::Frame;

pub fn draw(f: &mut Frame, app: &mut App) {
    let size = f.area();
    // Base surface background
    f.render_widget(
        Block::default().style(Style::default().bg(theme::BG_SURFACE)),
        size,
    );

    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(7), // Header (Top Nav + Network Summary Strip)
            Constraint::Min(12),   // Active View
            Constraint::Length(1), // Footer / Filter / Toast
        ])
        .split(size);

    header::render_header(f, root[0], app);

    match app.view_mode {
        ViewMode::Devices => devices_view::render_devices_view(f, root[1], app),
        ViewMode::Analytics => analytics_view::render_analytics_view(f, root[1], app),
    }

    modals::render_footer(f, root[2], app);

    if app.show_help {
        modals::render_help_modal(f, size);
    }
}
