//! The AP table (egui_table delegate).

use std::sync::Arc;

use egui::{Align2, Color32, FontId, RichText, Sense, Ui, vec2};
use egui_table::{CellInfo, Column as TCol, HeaderCellInfo, HeaderRow, Table, TableDelegate};
use wavers_core::fields::Column;
use wavers_core::model::{Bss, MacAddr};

use super::app::{App, Tab};
use super::theme::{self, LINGER_DIM};

const ROW_H: f32 = 24.0;

fn default_width(key: &str) -> f32 {
    match key {
        "inuse" => 26.0,
        "ssid" => 170.0,
        "bssid" => 140.0,
        "manufacturer" => 150.0,
        "security" => 160.0,
        "label" | "apname" | "phy_caps" | "akm" | "rsnx" => 150.0,
        "power" | "ap_power_6g" => 110.0,
        "gen" => 80.0,
        _ => 70.0,
    }
}

enum RowAction {
    Click(MacAddr, egui::Modifiers),
    Double(MacAddr),
}

struct Delegate<'a> {
    app: &'a App,
    cols: &'a [&'static Column],
    rows: Vec<Arc<Bss>>,
    action: Option<RowAction>,
    sort_click: Option<&'static str>,
    menu: Option<MenuAction>,
    dark: bool,
}

pub enum MenuAction {
    Include(&'static str, String),
    Exclude(&'static str, String),
    IncludeGroup(MacAddr),
    ExcludeGroup(MacAddr),
    ClearFilters,
    ToggleKnown(String),
    Label(String, String),
    Compare,
    Find(MacAddr),
    Details(MacAddr),
    Plan(MacAddr),
}

impl Delegate<'_> {
    fn cell_color(&self, c: &Column, b: &Bss) -> Option<Color32> {
        if b.lingering {
            return Some(LINGER_DIM);
        }
        let dbm = b.dbm_exact.unwrap_or(b.dbm() as f32);
        match c.key {
            "inuse" => Some(theme::OK_GREEN),
            "ssid" => Some(theme::with_alpha(self.app.ssid_color(b), 230)),
            "signal" | "dbm" => Some(theme::signal_color(dbm)),
            "security" => theme::security_color(&b.security.label),
            "gen" => b.wifi_gen.map(|g| theme::gen_color(g, self.dark)),
            "util" => b.chan_util_pct().map(theme::util_color),
            _ => None,
        }
    }

    fn tooltip(&self, c: &Column, b: &Bss) -> Option<String> {
        match c.key {
            "dbm" => Some(if b.dbm_exact.is_some() {
                "Exact RSSI from nl80211".into()
            } else {
                "Estimated from the driver's signal level".into()
            }),
            "security" => Some(format!(
                "Security: {}\nAKM: {}\nPMF: {}{}{}",
                b.security.label,
                if b.security.akms.is_empty() { "\u{2014}".into() } else { b.security.akms.join(" ") },
                b.security.pmf.map_or("\u{2014}", |p| p.label()),
                if b.security.override_akms.is_empty() {
                    String::new()
                } else {
                    format!("\nRSN override AKM: {}", b.security.override_akms.join(" "))
                },
                if b.security.rsnx.is_empty() { String::new() } else { format!("\nRSNX: {}", b.security.rsnx.join(", ")) },
            )),
            "channel" => {
                let mut t = Vec::new();
                if b.is_psc() {
                    t.push("6 GHz Preferred Scanning Channel");
                }
                if b.is_dfs() {
                    t.push("DFS channel (radar detection)");
                }
                (!t.is_empty()).then(|| t.join("\n"))
            }
            "power" => b.power_level().map(|(p, s)| format!("{p} dBm from {s}")),
            "manufacturer" => Some(format!("{}\nSource: {}", b.manufacturer, b.manufacturer_source.label())),
            "gen" if b.gen_inferred => Some("Inferred from the 6 GHz band (at least Wi-Fi 6E)".into()),
            _ => None,
        }
    }
}

fn vendor_chip(ui: &Ui, rect: egui::Rect, name: &str) {
    let letters: String = name.chars().filter(|c| c.is_alphanumeric()).take(2).collect::<String>().to_uppercase();
    if letters.is_empty() {
        return;
    }
    let c = theme::vendor_chip_color(name);
    let r = egui::Rect::from_center_size(rect.center(), vec2(22.0, 15.0));
    ui.painter().rect_filled(r, 3.0, theme::with_alpha(c, 60));
    ui.painter().text(r.center(), Align2::CENTER_CENTER, letters, FontId::proportional(9.5), c);
}

impl TableDelegate for Delegate<'_> {
    fn header_cell_ui(&mut self, ui: &mut Ui, cell: &HeaderCellInfo) {
        let Some(c) = self.cols.get(cell.col_range.start) else { return };
        let (sk, asc) = self.app.sort;
        let arrow = if sk == c.key { if asc { " \u{25b4}" } else { " \u{25be}" } } else { "" };
        egui::Frame::new().inner_margin(egui::Margin::symmetric(4, 0)).show(ui, |ui| {
            if ui.is_sizing_pass() {
                ui.add(egui::Label::new(RichText::new(format!("{}{arrow}", c.header)).strong()).extend());
                return;
            }
            let r = ui.add(egui::Label::new(RichText::new(format!("{}{arrow}", c.header)).strong()).sense(Sense::click()).truncate());
            if r.clicked() {
                self.sort_click = Some(c.key);
            }
        });
    }

    fn row_ui(&mut self, ui: &mut Ui, row_nr: u64) {
        let Some(b) = self.rows.get(row_nr as usize) else { return };
        let r = ui.max_rect();
        if self.app.selection.contains(&b.bssid) {
            ui.painter().rect_filled(r, 0.0, ui.visuals().selection.bg_fill.gamma_multiply(0.55));
        } else if row_nr % 2 == 1 {
            ui.painter().rect_filled(r, 0.0, ui.visuals().faint_bg_color);
        }
        if ui.rect_contains_pointer(r) {
            ui.painter().rect_filled(r, 0.0, ui.visuals().widgets.hovered.weak_bg_fill.gamma_multiply(0.25));
        }
    }

    fn cell_ui(&mut self, ui: &mut Ui, cell: &CellInfo) {
        let Some(b) = self.rows.get(cell.row_nr as usize).cloned() else { return };
        let Some(c) = self.cols.get(cell.col_nr) else { return };
        let text = (c.get)(&b);
        if ui.is_sizing_pass() {
            ui.horizontal(|ui| {
                ui.add_space(4.0);
                if c.key == "manufacturer" {
                    ui.add_space(28.0);
                }
                ui.add(egui::Label::new(RichText::new(&text).strong()).extend());
                ui.add_space(6.0);
            });
            return;
        }
        let rect = ui.max_rect();
        let resp = ui.interact(rect, ui.scope_id().with(("cell", cell.row_nr, cell.col_nr)), Sense::click());
        let mut rt = RichText::new(&text);
        if let Some(col) = self.cell_color(c, &b) {
            rt = rt.color(col);
        }
        if b.associated && !b.lingering {
            rt = rt.strong();
        }
        let mut inner = rect.shrink2(vec2(4.0, 0.0));
        if c.key == "manufacturer" {
            vendor_chip(ui, egui::Rect::from_min_size(inner.min, vec2(24.0, inner.height())), &b.manufacturer);
            inner.min.x += 28.0;
        }
        let layout = if c.centered {
            egui::Layout::centered_and_justified(egui::Direction::LeftToRight)
        } else {
            egui::Layout::left_to_right(egui::Align::Center)
        };
        ui.scope_builder(egui::UiBuilder::new().max_rect(inner).layout(layout), |ui| {
            ui.add(egui::Label::new(rt).truncate().selectable(false));
        });
        let resp = if let Some(t) = self.tooltip(c, &b) { resp.on_hover_text(t) } else { resp };
        if resp.double_clicked() {
            self.action = Some(RowAction::Double(b.bssid));
        } else if resp.clicked() {
            self.action = Some(RowAction::Click(b.bssid, ui.input(|i| i.modifiers)));
        }
        if resp.secondary_clicked() && !self.app.selection.contains(&b.bssid) {
            self.action = Some(RowAction::Click(b.bssid, egui::Modifiers::NONE));
        }
        resp.context_menu(|ui| {
            if let Some(a) = context_menu(self.app, ui, &b, c) {
                self.menu = Some(a);
                ui.close();
            }
        });
    }

    fn default_row_height(&self) -> f32 {
        ROW_H
    }
}

const MENU_FIELDS: [(&str, &str); 8] = [
    ("ssid", "SSID"),
    ("manufacturer", "Manufacturer"),
    ("bssid", "MAC"),
    ("country", "Country"),
    ("channel", "Channel"),
    ("width", "Channel Width"),
    ("band", "Band"),
    ("security", "Security"),
];

fn context_menu(app: &App, ui: &mut Ui, b: &Bss, _clicked: &Column) -> Option<MenuAction> {
    let mut out = None;
    ui.menu_button("\u{1f441} Show only", |ui| {
        for (k, label) in MENU_FIELDS {
            let Some(c) = wavers_core::fields::column(k) else { continue };
            let v = (c.get)(b);
            if !v.is_empty() && ui.button(format!("{label}: {v}")).clicked() {
                out = Some(MenuAction::Include(c.key, v));
            }
        }
        ui.separator();
        if ui.button(format!("This AP ({})", app.group_label(b.group_key()))).clicked() {
            out = Some(MenuAction::IncludeGroup(b.group_key()));
        }
    });
    ui.menu_button("\u{1f6ab} Hide", |ui| {
        for (k, label) in MENU_FIELDS {
            let Some(c) = wavers_core::fields::column(k) else { continue };
            let v = (c.get)(b);
            if !v.is_empty() && ui.button(format!("{label}: {v}")).clicked() {
                out = Some(MenuAction::Exclude(c.key, v));
            }
        }
        ui.separator();
        if ui.button(format!("This AP ({})", app.group_label(b.group_key()))).clicked() {
            out = Some(MenuAction::ExcludeGroup(b.group_key()));
        }
    });
    if app.filters_active() && ui.button("\u{2715} Clear all filters").clicked() {
        out = Some(MenuAction::ClearFilters);
    }
    ui.separator();
    if !b.ssid.is_hidden() {
        let s = b.ssid.text();
        let t = if app.known.contains(&s) {
            format!("\u{2606} Remove '{s}' from Known SSIDs")
        } else {
            format!("\u{2605} Add '{s}' to Known SSIDs")
        };
        if ui.button(t).clicked() {
            out = Some(MenuAction::ToggleKnown(s));
        }
    }
    let mac = b.bssid.to_string();
    let t = match &b.label {
        Some(l) => format!("\u{1f3f7} Edit label '{l}'\u{2026}"),
        None => "\u{1f3f7} Set label\u{2026}".into(),
    };
    if ui.button(t).clicked() {
        out = Some(MenuAction::Label(mac.clone(), b.label.clone().unwrap_or_default()));
    }
    if ui.button("\u{1f3f7} Label all BSSIDs of this AP\u{2026}").clicked() {
        out = Some(MenuAction::Label(format!("{}*", &mac[..mac.len() - 1]), b.label.clone().unwrap_or_default()));
    }
    ui.separator();
    let n = app.selection.len();
    if n >= 2 && ui.button(format!("\u{21c4} Compare selected ({})", n.min(4))).clicked() {
        out = Some(MenuAction::Compare);
    }
    if ui.button("\u{1f50a} Find this AP\u{2026}").clicked() {
        out = Some(MenuAction::Find(b.bssid));
    }
    if ui.button("\u{1f3af} Plan channel for this AP\u{2026}").clicked() {
        out = Some(MenuAction::Plan(b.bssid));
    }
    if ui.button("\u{2139} View details").clicked() {
        out = Some(MenuAction::Details(b.bssid));
    }
    out
}

pub fn apply_menu(app: &mut App, a: MenuAction) {
    match a {
        MenuAction::Include(k, v) => {
            app.col_include.retain(|(x, _)| *x != k);
            app.col_include.push((k, v));
        }
        MenuAction::Exclude(k, v) => app.col_exclude.push((k, v)),
        MenuAction::IncludeGroup(g) => app.group_include = Some(g),
        MenuAction::ExcludeGroup(g) => {
            app.group_exclude.insert(g);
        }
        MenuAction::ClearFilters => app.clear_filters(),
        MenuAction::ToggleKnown(s) => {
            if !app.known.remove(&s) {
                app.known.insert(s);
            }
            let _ = wavers_core::persist::known_ssids::save(&app.paths.known_ssids(), &app.known);
        }
        MenuAction::Label(p, l) => app.dialogs.label_edit = Some((p, l)),
        MenuAction::Compare => {
            let mut sel: Vec<MacAddr> = app.rows.iter().map(|&i| app.aps[i].bssid).filter(|m| app.selection.contains(m)).collect();
            sel.truncate(4);
            app.dialogs.compare = Some(sel);
        }
        MenuAction::Find(m) => super::dialogs::open_find(app, m),
        MenuAction::Plan(m) => {
            super::planner::set_target(app, m);
            app.tab = Tab::Planner;
        }
        MenuAction::Details(m) => {
            app.select_only(&[m]);
            app.tab = Tab::Details;
        }
    }
    app.mark_dirty();
}

pub fn show(app: &mut App, ui: &mut Ui) {
    // egui_table sizes columns from content on its first frame: wait for data.
    if app.aps.is_empty() {
        super::graph::empty_hint(ui, "\u{1f4e1} Scanning for networks\u{2026}");
        return;
    }
    let (cols, pinned) = app.visible_columns();
    let rows: Vec<Arc<Bss>> = app.rows.iter().map(|&i| app.aps[i].clone()).collect();
    let scroll_row = app.scroll_to.take().and_then(|m| rows.iter().position(|b| b.bssid == m));
    let tcols: Vec<TCol> = cols
        .iter()
        .map(|c| {
            let w = default_width(c.key);
            TCol::new(w).range(24.0..=600.0).resizable(true).id(egui::Id::NULL.with(("col", c.key)))
        })
        .collect();
    let mut table =
        Table::new().id_salt("ap_table").num_rows(rows.len() as u64).columns(tcols).num_sticky_cols(pinned).headers([HeaderRow::new(26.0)]);
    if let Some(r) = scroll_row {
        table = table.scroll_to_row(r as u64, None);
    }
    let mut d = Delegate { app, cols: &cols, rows, action: None, sort_click: None, menu: None, dark: ui.visuals().dark_mode };
    table.show(ui, &mut d);
    let (action, sort_click, menu, rows) = (d.action, d.sort_click, d.menu, d.rows);

    if let Some(k) = sort_click {
        app.sort = if app.sort.0 == k {
            (k, !app.sort.1)
        } else {
            (k, matches!(k, "ssid" | "bssid" | "manufacturer" | "security" | "label" | "apname"))
        };
        app.mark_dirty();
    }
    match action {
        Some(RowAction::Click(m, mods)) => {
            if mods.command {
                if !app.selection.remove(&m) {
                    app.selection.insert(m);
                }
                app.anchor = Some(m);
            } else if mods.shift && app.anchor.is_some() {
                let a = rows.iter().position(|b| Some(b.bssid) == app.anchor).unwrap_or(0);
                let z = rows.iter().position(|b| b.bssid == m).unwrap_or(0);
                let (lo, hi) = (a.min(z), a.max(z));
                app.selection = rows[lo..=hi].iter().map(|b| b.bssid).collect();
            } else {
                app.select_only(&[m]);
            }
            sync_highlight(app);
        }
        Some(RowAction::Double(m)) => {
            app.select_only(&[m]);
            app.tab = Tab::Details;
            sync_highlight(app);
        }
        None => {}
    }
    if let Some(m) = menu {
        apply_menu(app, m);
    }
}

/// Highlight the graph shape only if the selection is one shape.
pub fn sync_highlight(app: &mut App) {
    app.highlight.clear();
    if app.selection.is_empty() {
        return;
    }
    if let Some(s) = app.shapes.iter().find(|s| s.members.iter().any(|m| app.selection.contains(&m.bssid))) {
        let ids = s.bssids();
        if app.selection.iter().all(|m| ids.contains(m)) {
            app.highlight = app.selection.clone();
        }
    }
}
