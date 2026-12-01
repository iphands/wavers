//! Signal history: last 120 s of RSSI per BSSID (egui_plot).

use egui::{RichText, Ui};
use egui_plot::{Line, Plot, PlotPoints};

use super::app::{App, HISTORY_SECS};

pub fn show(app: &mut App, ui: &mut Ui) {
    let now = app.history.values().filter_map(|q| q.back().map(|x| x.0)).fold(0.0f64, f64::max);
    // Selected rows if any, otherwise every visible row.
    let shown: Vec<_> = app
        .rows
        .iter()
        .map(|&i| app.aps[i].clone())
        .filter(|b| app.selection.is_empty() || app.selection.contains(&b.bssid))
        .filter(|b| app.history.contains_key(&b.bssid))
        .collect();
    egui::Panel::left("hist_legend").resizable(true).default_size(260.0).show(ui, |ui| {
        egui::ScrollArea::vertical().auto_shrink([false; 2]).show(ui, |ui| {
            for b in &shown {
                let tail: String = b.bssid.to_string().chars().rev().take(5).collect::<Vec<_>>().into_iter().rev().collect();
                ui.label(RichText::new(format!("\u{25a0} {} ({tail})", b.display_ssid())).color(app.ssid_color(b)))
                    .on_hover_text(b.bssid.to_string());
            }
        });
    });
    Plot::new("history")
        .include_x(-HISTORY_SECS)
        .include_x(0.0)
        .include_y(-100.0)
        .include_y(-20.0)
        .x_axis_label("Time (s ago)")
        .y_axis_label("Signal (dBm)")
        .allow_scroll(false)
        .show(ui, |pu| {
            for b in &shown {
                let Some(q) = app.history.get(&b.bssid) else { continue };
                let pts: PlotPoints = q.iter().map(|(t, d)| [t - now, *d as f64]).collect();
                pu.line(Line::new(b.display_ssid(), pts).color(app.ssid_color(b)).width(2.0));
            }
        });
}
