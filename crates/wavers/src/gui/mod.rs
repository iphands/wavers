//! egui front end.

mod app;
mod dialogs;
mod graph;
mod history;
mod planner;
mod sidebar;
mod table;
mod tabs;
mod theme;

pub use app::Source;

pub fn run(source: Source) -> anyhow::Result<()> {
    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(format!("wavers v{}", env!("CARGO_PKG_VERSION")))
            .with_app_id("wavers")
            .with_inner_size([1400.0, 850.0])
            .with_min_inner_size([900.0, 560.0]),
        ..Default::default()
    };
    eframe::run_native("wavers", opts, Box::new(|cc| Ok(Box::new(app::App::new(cc, source))))).map_err(|e| anyhow::anyhow!("{e}"))
}
