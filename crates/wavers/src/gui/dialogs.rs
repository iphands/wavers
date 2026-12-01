//! Secondary windows: settings, known SSIDs, labels, compare, find AP,
//! channel allocations, sessions / CSV, OUI download.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crossbeam_channel::Receiver;
use egui::{Align2, Color32, Context, FontId, RichText, Sense, Stroke, Ui, pos2, vec2};
use wavers_core::beeper::{DBM_MAX, DBM_MIN, beep_interval_ms};
use wavers_core::chan::Band;
use wavers_core::engine::{Command, REFRESH_INTERVALS};
use wavers_core::fields::{FIELDS, columns};
use wavers_core::issues::CHECKS;
use wavers_core::model::MacAddr;
use wavers_core::persist::annotations::is_valid_pattern;
use wavers_core::persist::profiles::{ColumnProfile, all_profiles};
use wavers_core::persist::settings::{MultiSsidLabel, Theme};
use wavers_core::persist::{csv, session};
use wavers_core::vendor::OuiDb;

use super::app::{App, Review};
use super::theme;

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub enum Page {
    #[default]
    General,
    Graph,
    Columns,
    Labels,
    Issues,
    FindAp,
}

pub struct FindState {
    pub bssid: MacAddr,
    pub samples: VecDeque<f32>,
    pub last_gen: u64,
    pub next_beep: Instant,
    pub sound: bool,
    pub prev_interval: usize,
}

#[derive(Default)]
pub struct Dialogs {
    pub settings_open: bool,
    pub page: Page,
    pub known_open: bool,
    pub known_new: String,
    pub known_search: String,
    pub label_edit: Option<(String, String)>,
    pub new_label: (String, String),
    pub compare: Option<Vec<MacAddr>>,
    pub compare_diff_only: bool,
    pub find: Option<FindState>,
    pub alloc_open: bool,
    pub alloc_zoom: f32,
    pub oui_rx: Option<Receiver<Result<usize, String>>>,
    pub profile_name: String,
}

impl Dialogs {
    pub fn any_open(&self) -> bool {
        self.settings_open
            || self.known_open
            || self.label_edit.is_some()
            || self.compare.is_some()
            || self.find.is_some()
            || self.alloc_open
    }
}

pub fn tools_menu(app: &mut App, ui: &mut Ui) {
    if ui.button("Settings\u{2026}").clicked() {
        app.dialogs.settings_open = true;
        ui.close();
    }
    ui.separator();
    if ui.button("Open Session\u{2026}").clicked() {
        ui.close();
        open_session(app);
    }
    if ui.button("Save Session\u{2026}").clicked() {
        ui.close();
        save_session(app);
    }
    if ui.button("Export CSV\u{2026}").clicked() {
        ui.close();
        export_csv(app);
    }
    ui.separator();
    let busy = app.dialogs.oui_rx.is_some();
    if ui.add_enabled(!busy, egui::Button::new(if busy { "Downloading OUI database\u{2026}" } else { "Update OUI Database" })).clicked() {
        ui.close();
        start_oui_download(app);
    }
}

fn open_session(app: &mut App) {
    let Some(p) = rfd::FileDialog::new().add_filter("Session", &["json"]).set_title("Open session").pick_file() else { return };
    match session::load(&p, &app.oui) {
        Ok(l) => {
            let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let when = if l.saved_at > 0 { format!(" saved {}", super::app::local_datetime(l.saved_at)) } else { String::new() };
            app.review = Some(Review { aps: l.aps.into_iter().map(Arc::new).collect(), title: format!("{name}{when} ({})", l.source) });
            app.set_paused(true);
            app.on_new_data(false);
            app.flash(format!("Opened {}", p.display()));
        }
        Err(e) => app.flash(format!("Could not open session: {e}")),
    }
}

fn save_session(app: &mut App) {
    let Some(p) =
        rfd::FileDialog::new().add_filter("Session", &["json"]).set_file_name("wavers-session.json").set_title("Save session").save_file()
    else {
        return;
    };
    match session::save(&p, &app.aps, &app.source_name, "") {
        Ok(()) => app.flash(format!("Saved {}", p.display())),
        Err(e) => app.flash(format!("Could not save session: {e}")),
    }
}

fn export_csv(app: &mut App) {
    let Some(p) =
        rfd::FileDialog::new().add_filter("CSV", &["csv"]).set_file_name("wavers.csv").set_title("Export visible rows as CSV").save_file()
    else {
        return;
    };
    let rows: Vec<_> = app.rows.iter().map(|&i| app.aps[i].as_ref()).collect();
    match csv::export(&p, rows.iter().copied()) {
        Ok(()) => app.flash(format!("Exported {} rows to {}", rows.len(), p.display())),
        Err(e) => app.flash(format!("Could not export CSV: {e}")),
    }
}

fn start_oui_download(app: &mut App) {
    let (tx, rx) = crossbeam_channel::bounded(1);
    let dest = app.paths.oui();
    std::thread::spawn(move || {
        let r = (|| -> Result<usize, String> {
            let body = ureq::get("https://standards-oui.ieee.org/oui/oui.txt")
                .header("User-Agent", "wavers-wifi-analyzer")
                .call()
                .map_err(|e| e.to_string())?
                .body_mut()
                .with_config()
                .limit(64 << 20)
                .read_to_string()
                .map_err(|e| e.to_string())?;
            let n = body.lines().filter(|l| l.contains("(hex)")).count();
            if n < 10_000 {
                return Err(format!("unexpected registry content ({n} entries)"));
            }
            wavers_core::persist::atomic_write(&dest, body.as_bytes()).map_err(|e| e.to_string())?;
            Ok(n)
        })();
        let _ = tx.send(r);
    });
    app.dialogs.oui_rx = Some(rx);
    app.flash("Downloading the IEEE OUI registry\u{2026}".into());
}

pub fn open_find(app: &mut App, m: MacAddr) {
    let prev = app.settings.interval_index;
    app.send(Command::SetInterval(Duration::from_secs(1)));
    app.dialogs.find = Some(FindState {
        bssid: m,
        samples: VecDeque::new(),
        last_gen: 0,
        next_beep: Instant::now(),
        sound: app.settings.find_sound,
        prev_interval: prev,
    });
}

pub fn show_all(app: &mut App, ctx: &Context) {
    if let Some(rx) = &app.dialogs.oui_rx
        && let Ok(r) = rx.try_recv()
    {
        app.dialogs.oui_rx = None;
        match r {
            Ok(n) => {
                app.oui = Arc::new(OuiDb::load(Some(&app.paths.oui())));
                app.send(Command::SetOui(app.oui.clone()));
                app.flash(format!("OUI database updated ({n} entries); applies from the next scan."));
            }
            Err(e) => app.flash(format!("OUI download failed: {e}")),
        }
    }
    if app.dialogs.oui_rx.is_some() {
        ctx.request_repaint_after(Duration::from_millis(250));
    }
    settings_window(app, ctx);
    known_window(app, ctx);
    label_window(app, ctx);
    compare_window(app, ctx);
    find_window(app, ctx);
    alloc_window(app, ctx);
}

// ---------------------------------------------------------------- settings

fn settings_window(app: &mut App, ctx: &Context) {
    let mut open = app.dialogs.settings_open;
    if !open {
        return;
    }
    egui::Window::new("Settings").open(&mut open).default_size([760.0, 520.0]).show(ctx, |ui| {
        ui.horizontal_top(|ui| {
            ui.vertical(|ui| {
                ui.set_width(130.0);
                for (p, n) in [
                    (Page::General, "General"),
                    (Page::Graph, "Graph"),
                    (Page::Columns, "Columns"),
                    (Page::Labels, "Labels"),
                    (Page::Issues, "Issues"),
                    (Page::FindAp, "Find AP"),
                ] {
                    ui.selectable_value(&mut app.dialogs.page, p, n);
                }
            });
            ui.separator();
            ui.vertical(|ui| {
                egui::ScrollArea::vertical().show(ui, |ui| match app.dialogs.page {
                    Page::General => general_page(app, ui),
                    Page::Graph => {
                        ui.heading("Channel graph");
                        ui.label("Label for radios that carry several SSIDs:");
                        for m in MultiSsidLabel::ALL {
                            if ui.radio_value(&mut app.settings.multi_ssid_label, m, m.label()).changed() {
                                app.save_settings();
                            }
                        }
                    }
                    Page::Columns => columns_page(app, ui),
                    Page::Labels => labels_page(app, ui),
                    Page::Issues => issues_page(app, ui),
                    Page::FindAp => {
                        ui.heading("Find AP");
                        if ui.checkbox(&mut app.settings.find_sound, "Beep by default").changed() {
                            app.save_settings();
                        }
                        match app.beeper.player() {
                            Some(p) => ui.label(format!("Audio player: {}", p.display())),
                            None => ui.label(
                                RichText::new("No audio player found (pw-play, paplay or aplay); Find AP stays silent.")
                                    .color(theme::AMBER),
                            ),
                        };
                        if ui.button("\u{1f50a} Test tone").clicked() {
                            app.beeper.beep(-55.0);
                        }
                    }
                });
            });
        });
    });
    app.dialogs.settings_open = open;
}

fn general_page(app: &mut App, ui: &mut Ui) {
    ui.heading("General");
    let mut changed = false;
    egui::Grid::new("gen").num_columns(2).spacing([16.0, 8.0]).show(ui, |ui| {
        ui.label("Theme");
        ui.horizontal(|ui| {
            for (t, n) in [(Theme::Dark, "Dark"), (Theme::Light, "Light"), (Theme::Auto, "Auto")] {
                if ui.radio_value(&mut app.settings.theme, t, n).changed() {
                    changed = true;
                    ui.ctx().set_theme(match t {
                        Theme::Dark => egui::ThemePreference::Dark,
                        Theme::Light => egui::ThemePreference::Light,
                        Theme::Auto => egui::ThemePreference::System,
                    });
                }
            }
        });
        ui.end_row();
        ui.label("Refresh interval");
        ui.horizontal(|ui| {
            for (i, s) in REFRESH_INTERVALS.iter().enumerate() {
                if ui.radio_value(&mut app.settings.interval_index, i, format!("{s} s")).changed() {
                    changed = true;
                    app.send(Command::SetInterval(Duration::from_secs(*s)));
                }
            }
        });
        ui.end_row();
        ui.label("Linger");
        if ui.add(egui::Slider::new(&mut app.settings.linger_s, 0..=600).suffix(" s")).changed() {
            changed = true;
            app.send(Command::SetLinger(Duration::from_secs(app.settings.linger_s)));
        }
        ui.end_row();
        ui.label("Data source");
        ui.label(if app.source_name == "demo" {
            "built-in demo scene (recorded frames)".to_string()
        } else {
            format!("{} (kernel scan cache via netlink)", app.source_name)
        });
        ui.end_row();
        ui.label("Settings file");
        ui.add(egui::Label::new(RichText::new(app.paths.settings().display().to_string()).monospace().weak()).truncate());
        ui.end_row();
    });
    if changed {
        app.save_settings();
    }
}

fn columns_page(app: &mut App, ui: &mut Ui) {
    ui.heading("Column profiles");
    let profiles = all_profiles(&app.settings.custom_profiles);
    let mut cur = app.profile();
    ui.horizontal(|ui| {
        ui.label("Profile:");
        let mut name = app.settings.profile.clone();
        egui::ComboBox::from_id_salt("prof_edit").selected_text(&name).show_ui(ui, |ui| {
            for p in &profiles {
                ui.selectable_value(&mut name, p.name.clone(), &p.name);
            }
        });
        if name != app.settings.profile {
            app.settings.profile = name;
            app.save_settings();
        }
        if !cur.builtin && ui.button("Delete").clicked() {
            app.settings.custom_profiles.retain(|p| p.name != cur.name);
            app.settings.profile = "Default".into();
            app.save_settings();
        }
    });
    ui.horizontal(|ui| {
        ui.add(egui::TextEdit::singleline(&mut app.dialogs.profile_name).hint_text("new profile name").desired_width(160.0));
        let n = app.dialogs.profile_name.trim().to_string();
        let taken = profiles.iter().any(|p| p.builtin && p.name == n);
        if ui.add_enabled(!n.is_empty() && !taken, egui::Button::new("Save as")).clicked() {
            let mut p = cur.clone();
            p.name = n.clone();
            p.builtin = false;
            app.settings.custom_profiles.retain(|x| x.name != n);
            app.settings.custom_profiles.push(p);
            app.settings.profile = n;
            app.dialogs.profile_name.clear();
            app.save_settings();
        }
    });
    if cur.builtin {
        ui.label(RichText::new("Built-in profiles are read-only; \"Save as\" to customise.").weak());
    }
    ui.separator();
    let mut changed = false;
    ui.add_enabled_ui(!cur.builtin, |ui| {
        ui.horizontal(|ui| {
            ui.label("Pinned (frozen) columns:");
            changed |= ui.add(egui::DragValue::new(&mut cur.pinned).range(0..=8)).changed();
        });
        let mut i = 0;
        while i < cur.columns.len() {
            let key = cur.columns[i].clone();
            let header = wavers_core::fields::column(&key).map_or(key.as_str(), |c| c.header).to_string();
            ui.horizontal(|ui| {
                if ui.small_button("\u{2191}").clicked() && i > 0 {
                    cur.columns.swap(i, i - 1);
                    changed = true;
                }
                if ui.small_button("\u{2193}").clicked() && i + 1 < cur.columns.len() {
                    cur.columns.swap(i, i + 1);
                    changed = true;
                }
                if ui.small_button("\u{2715}").clicked() {
                    cur.columns.remove(i);
                    changed = true;
                }
                ui.label(header);
            });
            i += 1;
        }
        ui.menu_button("\u{ff0b} Add column", |ui| {
            egui::ScrollArea::vertical().max_height(300.0).show(ui, |ui| {
                for c in columns() {
                    if !cur.columns.iter().any(|k| k == c.key) && ui.button(c.header).clicked() {
                        cur.columns.push(c.key.to_string());
                        changed = true;
                        ui.close();
                    }
                }
            });
        });
    });
    if changed && !cur.builtin {
        let cur = ColumnProfile { builtin: false, ..cur }.sanitized();
        if let Some(p) = app.settings.custom_profiles.iter_mut().find(|p| p.name == cur.name) {
            *p = cur;
        }
        app.save_settings();
    }
}

fn labels_page(app: &mut App, ui: &mut Ui) {
    ui.heading("Labels");
    ui.label("Exact MAC or wildcard pattern (* ? [..]); the exact match wins, otherwise the longest pattern.");
    let mut remove = None;
    egui::Grid::new("labels").striped(true).num_columns(3).show(ui, |ui| {
        ui.strong("Pattern");
        ui.strong("Label");
        ui.end_row();
        for (p, l) in &app.annotations.map {
            ui.monospace(p);
            ui.label(l);
            if ui.small_button("\u{2715}").clicked() {
                remove = Some(p.clone());
            }
            ui.end_row();
        }
    });
    if let Some(p) = remove {
        app.annotations.map.remove(&p);
        save_labels(app);
    }
    ui.separator();
    ui.horizontal(|ui| {
        let (p, l) = &mut app.dialogs.new_label;
        ui.add(egui::TextEdit::singleline(p).hint_text("aa:bb:cc:*").desired_width(170.0));
        ui.add(egui::TextEdit::singleline(l).hint_text("label").desired_width(170.0));
        let ok = is_valid_pattern(p) && !l.trim().is_empty();
        if ui.add_enabled(ok, egui::Button::new("\u{ff0b} Add")).clicked() {
            let (p, l) = std::mem::take(&mut app.dialogs.new_label);
            app.annotations.set(&p, &l);
            save_labels(app);
        }
    });
}

fn save_labels(app: &mut App) {
    if let Err(e) = app.annotations.save(&app.paths.annotations()) {
        app.flash(format!("Could not save labels: {e}"));
    }
    app.on_new_data(false);
}

fn issues_page(app: &mut App, ui: &mut Ui) {
    ui.heading("Issue checks");
    let mut changed = false;
    for (k, sev, desc) in CHECKS {
        let mut on = app.settings.issues.on(k);
        if ui.checkbox(&mut on, format!("{desc}  ({})", sev.label())).changed() {
            app.settings.issues.enabled.insert(k.to_string(), on);
            changed = true;
        }
    }
    ui.separator();
    egui::Grid::new("thr").num_columns(2).show(ui, |ui| {
        let s = &mut app.settings.issues;
        ui.label("2.4 GHz overlap: ignore neighbours weaker than");
        changed |= ui.add(egui::DragValue::new(&mut s.overlap_dbm).range(-100..=-40).suffix(" dBm")).changed();
        ui.end_row();
        ui.label("High utilization threshold");
        changed |= ui.add(egui::DragValue::new(&mut s.util_pct).range(10..=100).suffix(" %")).changed();
        ui.end_row();
        ui.label("Max SSIDs per radio");
        changed |= ui.add(egui::DragValue::new(&mut s.max_ssids).range(1..=16)).changed();
        ui.end_row();
        ui.label("Congestion score threshold");
        changed |= ui.add(egui::DragValue::new(&mut s.congestion_score).range(10..=100)).changed();
        ui.end_row();
    });
    if changed {
        app.send(Command::SetIssueSettings(app.settings.issues.clone()));
        app.save_settings();
    }
}

// ---------------------------------------------------------------- known SSIDs

fn known_window(app: &mut App, ctx: &Context) {
    let mut open = app.dialogs.known_open;
    if !open {
        return;
    }
    let mut changed = false;
    egui::Window::new("Known SSIDs").open(&mut open).default_size([360.0, 420.0]).show(ctx, |ui| {
        ui.add(egui::TextEdit::singleline(&mut app.dialogs.known_search).hint_text("\u{1f50d} filter"));
        let q = app.dialogs.known_search.to_lowercase();
        let mut remove = None;
        egui::ScrollArea::vertical().max_height(300.0).show(ui, |ui| {
            for s in app.known.iter().filter(|s| s.to_lowercase().contains(&q)) {
                ui.horizontal(|ui| {
                    if ui.small_button("\u{2715}").clicked() {
                        remove = Some(s.clone());
                    }
                    ui.label(s);
                });
            }
        });
        if let Some(s) = remove {
            app.known.remove(&s);
            changed = true;
        }
        ui.separator();
        ui.horizontal(|ui| {
            let r = ui.add(egui::TextEdit::singleline(&mut app.dialogs.known_new).hint_text("SSID"));
            let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if (ui.button("\u{ff0b} Add").clicked() || enter) && !app.dialogs.known_new.trim().is_empty() {
                app.known.insert(app.dialogs.known_new.trim().to_string());
                app.dialogs.known_new.clear();
                changed = true;
            }
        });
    });
    if changed {
        let _ = wavers_core::persist::known_ssids::save(&app.paths.known_ssids(), &app.known);
        app.mark_dirty();
    }
    app.dialogs.known_open = open;
}

fn label_window(app: &mut App, ctx: &Context) {
    let Some((pat, text)) = app.dialogs.label_edit.as_mut() else { return };
    let mut open = true;
    let mut done = None;
    egui::Window::new("Set label").open(&mut open).collapsible(false).resizable(false).anchor(Align2::CENTER_CENTER, [0.0, 0.0]).show(
        ctx,
        |ui| {
            ui.label(RichText::new(pat.as_str()).monospace());
            let r = ui.add(egui::TextEdit::singleline(text).hint_text("label (empty removes it)"));
            r.request_focus();
            ui.horizontal(|ui| {
                if ui.button("OK").clicked() || (r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))) {
                    done = Some((pat.clone(), text.clone()));
                }
                if ui.button("Cancel").clicked() {
                    done = Some((String::new(), String::new()));
                }
            });
        },
    );
    if let Some((p, l)) = done {
        if !p.is_empty() {
            app.annotations.set(&p, &l);
            save_labels(app);
        }
        app.dialogs.label_edit = None;
    } else if !open {
        app.dialogs.label_edit = None;
    }
}

// ---------------------------------------------------------------- compare

fn compare_window(app: &mut App, ctx: &Context) {
    let Some(ids) = app.dialogs.compare.clone() else { return };
    let aps: Vec<_> = ids.iter().filter_map(|m| app.find_ap(*m).cloned()).collect();
    let mut open = true;
    egui::Window::new("Compare").open(&mut open).default_size([900.0, 560.0]).show(ctx, |ui| {
        ui.checkbox(&mut app.dialogs.compare_diff_only, "Only differences");
        egui::ScrollArea::both().show(ui, |ui| {
            egui::Grid::new("cmp").striped(true).num_columns(aps.len() + 1).show(ui, |ui| {
                ui.strong("Field");
                for a in &aps {
                    ui.label(RichText::new(a.display_ssid()).strong().color(app.ssid_color(a)));
                }
                ui.end_row();
                let mut ndiff = 0;
                for f in FIELDS {
                    let vals: Vec<String> = aps.iter().map(|a| (f.get)(a)).collect();
                    if vals.iter().all(|v| v.is_empty()) {
                        continue;
                    }
                    let differs = vals.iter().collect::<std::collections::HashSet<_>>().len() > 1;
                    ndiff += differs as usize;
                    if app.dialogs.compare_diff_only && !differs {
                        continue;
                    }
                    let c = if differs { theme::AMBER } else { ui.visuals().text_color() };
                    ui.label(RichText::new(f.label).color(c));
                    for v in vals {
                        ui.label(RichText::new(v).color(c));
                    }
                    ui.end_row();
                }
                ui.label(RichText::new(format!("{ndiff} fields differ")).weak());
                ui.end_row();
            });
        });
    });
    if !open {
        app.dialogs.compare = None;
    }
}

// ---------------------------------------------------------------- find AP

fn find_window(app: &mut App, ctx: &Context) {
    let Some(f) = &mut app.dialogs.find else { return };
    let b = app.aps.iter().find(|b| b.bssid == f.bssid).cloned();
    let dbm = b.as_ref().map(|b| b.link.as_ref().and_then(|l| l.signal_dbm).map(f32::from).or(b.dbm_exact).unwrap_or(b.dbm() as f32));
    if app.snap.generation != f.last_gen {
        f.last_gen = app.snap.generation;
        if let Some(d) = dbm.filter(|_| !b.as_ref().is_some_and(|b| b.lingering)) {
            f.samples.push_back(d);
            if f.samples.len() > 30 {
                f.samples.pop_front();
            }
        }
    }
    let mut open = true;
    egui::Window::new("Find AP").open(&mut open).default_size([380.0, 260.0]).show(ctx, |ui| {
        match &b {
            Some(b) => {
                ui.label(RichText::new(b.display_ssid()).size(16.0).strong());
                ui.monospace(b.bssid.to_string());
                ui.label(format!("{} \u{b7} ch {}", b.band.map_or("?", |x| x.label()), b.channel));
            }
            None => {
                ui.label("This AP is no longer visible.");
            }
        }
        if let Some(d) = dbm {
            ui.label(RichText::new(format!("{d:.0} dBm")).size(30.0).color(theme::signal_color(d)));
            ui.add(egui::ProgressBar::new(((d - DBM_MIN) / (DBM_MAX - DBM_MIN)).clamp(0.0, 1.0)).fill(theme::signal_color(d)));
            let n = f.samples.len();
            if n >= 2 {
                let (mn, mx) = f.samples.iter().fold((f32::MAX, f32::MIN), |(a, b), &x| (a.min(x), b.max(x)));
                let recent: f32 = f.samples.iter().rev().take(3).sum::<f32>() / n.min(3) as f32;
                let older: f32 = f.samples.iter().take(n.saturating_sub(3).max(1)).sum::<f32>() / n.saturating_sub(3).max(1) as f32;
                let trend = if recent - older > 1.5 {
                    RichText::new("\u{25b2} stronger").color(theme::OK_GREEN)
                } else if older - recent > 1.5 {
                    RichText::new("\u{25bc} weaker").color(theme::BAD_RED)
                } else {
                    RichText::new("\u{25cf} steady").weak()
                };
                ui.horizontal(|ui| {
                    ui.label(format!("min {mn:.0} / max {mx:.0} dBm over {n} samples"));
                    ui.label(trend);
                });
            }
        }
        ui.checkbox(&mut f.sound, "Sound");
    });
    if let (true, Some(d)) = (f.sound, dbm) {
        let now = Instant::now();
        if now >= f.next_beep {
            app.beeper.beep(d);
            f.next_beep = now + Duration::from_millis(beep_interval_ms(d));
        }
        ctx.request_repaint_after(f.next_beep.saturating_duration_since(now));
    }
    if !open {
        let prev = f.prev_interval;
        app.dialogs.find = None;
        app.send(Command::SetInterval(Duration::from_secs(REFRESH_INTERVALS[prev.min(3)])));
    }
}

// ---------------------------------------------------------------- allocations

fn alloc_window(app: &mut App, ctx: &Context) {
    if !app.dialogs.alloc_open {
        return;
    }
    if app.dialogs.alloc_zoom == 0.0 {
        app.dialogs.alloc_zoom = 1.0;
    }
    let mut open = true;
    egui::Window::new("Channel Allocations").open(&mut open).default_size([1100.0, 640.0]).show(ctx, |ui| {
        ui.label(RichText::new("Ctrl + mouse wheel to zoom").weak());
        let z = ui.input(|i| if i.modifiers.command { i.zoom_delta() * (1.0 + i.smooth_scroll_delta.y / 400.0) } else { 1.0 });
        app.dialogs.alloc_zoom = (app.dialogs.alloc_zoom * z).clamp(0.25, 4.0);
        let zoom = app.dialogs.alloc_zoom;
        egui::ScrollArea::both().show(ui, |ui| {
            for band in Band::ALL {
                alloc_chart(ui, band, zoom);
                ui.add_space(12.0);
            }
        });
    });
    app.dialogs.alloc_open = open;
}

/// Bonded-channel plan for one band: rows of 20/40/80/160(/320) MHz blocks.
fn alloc_chart(ui: &mut Ui, band: Band, zoom: f32) {
    let chans: Vec<u16> = band.channels().into_iter().filter(|&c| !(band == Band::G6 && c == 2)).collect();
    let cell = 26.0 * zoom;
    let rows: Vec<u16> = match band {
        Band::G2_4 => vec![20, 40],
        Band::G5 => vec![20, 40, 80, 160],
        Band::G6 => vec![20, 40, 80, 160, 320],
    };
    let label_w = 70.0;
    let row_h = 22.0 * zoom.max(0.6);
    let width = label_w + cell * chans.len() as f32 + 10.0;
    let height = 30.0 + row_h * (rows.len() as f32 + 1.0) + 24.0;
    let (resp, p) = ui.allocate_painter(vec2(width.max(ui.available_width()), height), Sense::hover());
    let r = resp.rect;
    let x0 = r.left() + label_w;
    let top = r.top();
    let txt = ui.visuals().text_color();
    p.text(pos2(r.left(), top + 2.0), Align2::LEFT_TOP, format!("{} channel plan", band.label()), FontId::proportional(14.0), txt);
    let cx = |i: usize| x0 + cell * i as f32 + cell / 2.0;
    // channel numbers row
    let y_ch = top + 26.0;
    for (i, &c) in chans.iter().enumerate() {
        let mut col = theme::unii_chan_color(band, c);
        if band == Band::G2_4 {
            col = txt;
        }
        p.text(pos2(cx(i), y_ch), Align2::CENTER_TOP, c.to_string(), FontId::proportional(10.0 * zoom.clamp(0.7, 1.4)), col);
        if wavers_core::chan::is_dfs(band, c) {
            p.line_segment(
                [pos2(cx(i) - cell / 2.0 + 1.0, y_ch + 14.0), pos2(cx(i) + cell / 2.0 - 1.0, y_ch + 14.0)],
                Stroke::new(2.0, theme::DFS_FILL),
            );
        }
        if wavers_core::chan::is_psc(band, c) {
            p.circle_filled(pos2(cx(i), y_ch + 16.0), 2.0, theme::lighten(col, 0.2));
        }
    }
    for (ri, &bw) in rows.iter().enumerate() {
        let y = y_ch + 20.0 + row_h * ri as f32;
        p.text(pos2(r.left(), y + row_h / 2.0), Align2::LEFT_CENTER, format!("{bw} MHz"), FontId::proportional(11.0), txt);
        let mut i = 0;
        let mut seen: Vec<(usize, usize)> = Vec::new();
        while i < chans.len() {
            let c = chans[i];
            let span = if band == Band::G2_4 {
                if bw == 40 && matches!(c, 1 | 6) {
                    (i, i + 4)
                } else if bw == 20 {
                    (i, i)
                } else {
                    (usize::MAX, 0)
                }
            } else {
                let (_, bl) = wavers_core::chan::bonded_block(band, c, bw, None);
                if bl.len() as u16 == bw / 20 {
                    let a = chans.iter().position(|x| *x == bl[0]).unwrap_or(i);
                    let z = chans.iter().position(|x| x == bl.last().unwrap()).unwrap_or(i);
                    (a, z)
                } else {
                    (usize::MAX, 0)
                }
            };
            if span.0 != usize::MAX && span.1 < chans.len() && !seen.contains(&span) {
                seen.push(span);
                let rr = egui::Rect::from_min_max(
                    pos2(x0 + cell * span.0 as f32 + 1.0, y + 1.0),
                    pos2(x0 + cell * (span.1 + 1) as f32 - 1.0, y + row_h - 2.0),
                );
                let col = theme::unii_chan_color(band, chans[span.0]);
                p.rect_filled(rr, 4.0, theme::with_alpha(col, 70));
                p.rect_stroke(rr, 4.0, Stroke::new(1.0, col), egui::StrokeKind::Inside);
                if span.1 > span.0 {
                    let (cf, _) = wavers_core::chan::bonded_block(band, chans[span.0], bw, None);
                    let idx = if band == Band::G2_4 {
                        chans[span.0] + 2
                    } else {
                        (cf as u16).saturating_sub(if band == Band::G5 { 5000 } else { 5950 }) / 5
                    };
                    p.text(rr.center(), Align2::CENTER_CENTER, idx.to_string(), FontId::proportional(10.0), txt);
                }
            }
            i += 1;
        }
    }
    let y = y_ch + 20.0 + row_h * rows.len() as f32 + 4.0;
    for &(lo, hi, col, name) in theme::subbands(band) {
        let a = chans.iter().position(|c| band.chan_freq(*c).is_some_and(|f| f as f64 >= lo));
        let z = chans.iter().rposition(|c| band.chan_freq(*c).is_some_and(|f| (f as f64) < hi));
        if let (Some(a), Some(z)) = (a, z) {
            p.text(pos2((cx(a) + cx(z)) / 2.0, y), Align2::CENTER_TOP, name, FontId::proportional(11.0), col);
        }
    }
    let _ = Color32::WHITE;
}
