fn main() {
    let mut terminal = ratatui::init();
    terminal
        .draw(|frame| {
            let area = frame.area();
            let text = ratatui::widgets::Paragraph::new("PAMP TUI - not yet implemented");
            frame.render_widget(text, area);
        })
        .unwrap();
    ratatui::restore();
}
