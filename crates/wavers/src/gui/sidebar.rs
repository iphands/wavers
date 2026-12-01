//! AP-group sidebar (port of ap_sidebar.py).

use std::collections::BTreeMap;

use egui::{RichText, Ui};
use wavers_core::model::MacAddr;

use super::app::App;

pub fn show(app: &mut App, ui: &mut Ui) {
    let mut groups: BTreeMap<MacAddr, (usize, String)> = BTreeMap::new();
    for b in &app.aps {
        let e = groups.entry(b.group_key()).or_insert((0, b.manufacturer.clone()));
        e.0 += 1;
        if e.1.is_empty() {
            e.1 = b.manufacturer.clone();
        }
    }
    let mut list: Vec<(MacAddr, usize, String)> =
        groups.into_iter().map(|(k, (n, m))| (k, n, wavers_core::vendor::group_display_label(k, &m))).collect();
    list.sort_by(|a, b| app.group_exclude.contains(&a.0).cmp(&app.group_exclude.contains(&b.0)).then(b.1.cmp(&a.1)).then(a.2.cmp(&b.2)));

    ui.add_space(4.0);
    ui.label(RichText::new(format!("Access Points ({} groups)", list.len())).strong());
    ui.separator();
    egui::ScrollArea::vertical().auto_shrink([false; 2]).show(ui, |ui| {
        ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
        let all = app.group_include.is_none();
        if ui.selectable_label(all, RichText::new(format!("All APs ({})", app.aps.len())).strong()).clicked() {
            app.group_include = None;
            app.mark_dirty();
        }
        for (k, n, label) in list {
            let hidden = app.group_exclude.contains(&k);
            let mut t = RichText::new(format!("{label}  ({n})"));
            if hidden {
                t = t.weak().strikethrough();
            }
            let r = ui.selectable_label(app.group_include == Some(k), t);
            if r.clicked() {
                app.group_include = if app.group_include == Some(k) { None } else { Some(k) };
                app.mark_dirty();
            }
            r.context_menu(|ui| {
                if ui.button("\u{1f441} Show only this AP").clicked() {
                    app.group_include = Some(k);
                    app.mark_dirty();
                    ui.close();
                }
                if hidden {
                    if ui.button("\u{2713} Unhide this AP").clicked() {
                        app.group_exclude.remove(&k);
                        app.mark_dirty();
                        ui.close();
                    }
                } else if ui.button("\u{1f6ab} Hide this AP").clicked() {
                    app.group_exclude.insert(k);
                    if app.group_include == Some(k) {
                        app.group_include = None;
                    }
                    app.mark_dirty();
                    ui.close();
                }
            });
        }
    });
}
