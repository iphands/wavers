//! Channel Planner tab: pick an AP, record a walk, get a channel.

use std::sync::Arc;

use egui::{Align2, Color32, FontId, RichText, Sense, Stroke, Ui, pos2, vec2};
use wavers_core::model::{Bss, MacAddr};
use wavers_core::planner::{Plan, PlanOptions, Recommendation, Survey, plan, plan_live};

use super::app::App;
use super::theme;

#[derive(Default)]
pub struct PlannerState {
    pub target: Option<MacAddr>,
    pub survey: Option<Survey>,
    pub recording: bool,
    pub selected: Option<Vec<u16>>,
    pub spot_name: String,
    pub loaded_from: Option<String>,
    /// Target change waiting for "discard recording?" confirmation.
    pub pending_target: Option<MacAddr>,
}

/// Called for every new snapshot while recording.
pub fn ingest(st: &mut PlannerState, aps: &[Arc<Bss>], now_s: f64) {
    let Some(t) = st.target else { return };
    if st.survey.is_none() {
        let Some(b) = aps.iter().find(|b| b.bssid == t) else { return };
        st.survey = Survey::new(b);
    }
    if let Some(s) = &mut st.survey {
        s.ingest(aps, now_s);
    }
}

fn has_data(st: &PlannerState) -> bool {
    st.survey.as_ref().is_some_and(|s| s.scan_count() > 0)
}

pub fn set_target(app: &mut App, m: MacAddr) {
    let st = &mut app.planner;
    if st.target == Some(m) {
        return;
    }
    if has_data(st) {
        st.pending_target = Some(m);
    } else {
        st.target = Some(m);
        st.survey = None;
        st.selected = None;
        st.loaded_from = None;
    }
}

fn reset(st: &mut PlannerState) {
    st.survey = None;
    st.recording = false;
    st.selected = None;
    st.loaded_from = None;
}

fn ap_line(b: &Bss) -> String {
    format!(
        "{} \u{b7} {} ch {} \u{b7} {} MHz \u{b7} {}",
        b.display_ssid(),
        b.band.map_or("?", |x| x.label()),
        b.channel_span(),
        b.width_mhz,
        b.bssid
    )
}

pub fn show(app: &mut App, ui: &mut Ui) {
    // Default target: selected row, else our association.
    if app.planner.target.is_none() {
        app.planner.target = app.selected_ap().map(|b| b.bssid).or_else(|| app.aps.iter().find(|b| b.associated).map(|b| b.bssid));
    }
    let now = app.t0.elapsed().as_secs_f64();
    egui::ScrollArea::vertical().auto_shrink([false; 2]).show(ui, |ui| {
        step_target(app, ui);
        ui.add_space(4.0);
        step_record(app, ui, now);
        ui.add_space(4.0);
        options(app, ui);
        ui.separator();
        results(app, ui);
    });
}

fn step_label(ui: &mut Ui, n: u8, text: &str) {
    ui.label(RichText::new(format!("{n}")).strong().color(theme::WPA2_BLUE));
    ui.label(RichText::new(text).strong());
}

fn step_target(app: &mut App, ui: &mut Ui) {
    let mut choose: Option<MacAddr> = None;
    ui.horizontal(|ui| {
        step_label(ui, 1, "Access point to optimise:");
        let mut list: Vec<Arc<Bss>> = app.aps.iter().filter(|b| !b.lingering && b.band.is_some()).cloned().collect();
        list.sort_by_key(|b| (!b.associated, -b.dbm()));
        let cur = app.planner.target;
        let text = match cur {
            Some(t) => match app.find_ap(t) {
                Some(b) => ap_line(b),
                None => app
                    .planner
                    .survey
                    .as_ref()
                    .filter(|s| s.target == t)
                    .map_or(t.to_string(), |s| format!("{} \u{b7} {} \u{b7} not visible now", s.target_ssid, t)),
            },
            None => "choose an AP\u{2026}".into(),
        };
        egui::ComboBox::from_id_salt("planner_target").width(460.0).selected_text(text).show_ui(ui, |ui| {
            for b in &list {
                let mut t = RichText::new(format!("{}{}  ({} dBm)", if b.associated { "\u{25b2} " } else { "" }, ap_line(b), b.dbm()));
                if !b.ssid.is_hidden() {
                    t = t.color(app.ssid_color(b));
                }
                if ui.selectable_label(cur == Some(b.bssid), t).clicked() {
                    choose = Some(b.bssid);
                }
            }
        });
        if let Some(t) = cur.and_then(|t| app.find_ap(t))
            && let Some(sel) = app.selected_ap().filter(|s| s.bssid != t.bssid)
            && ui.small_button("Use selected row").on_hover_text(ap_line(&sel)).clicked()
        {
            choose = Some(sel.bssid);
        }
    });
    if let Some(m) = choose {
        set_target(app, m);
    }
    if let Some(p) = app.planner.pending_target {
        ui.horizontal(|ui| {
            let n = app.planner.survey.as_ref().map_or(0, |s| s.scan_count());
            ui.label(RichText::new(format!("Switching target discards the current recording ({n} scans).")).color(theme::AMBER));
            if ui.button("Discard and switch").clicked() {
                reset(&mut app.planner);
                app.planner.target = Some(p);
                app.planner.pending_target = None;
            }
            if ui.button("Keep recording").clicked() {
                app.planner.pending_target = None;
            }
        });
    }
}

fn step_record(app: &mut App, ui: &mut Ui, now: f64) {
    let live = app.engine.is_some() && app.review.is_none();
    ui.horizontal_wrapped(|ui| {
        step_label(ui, 2, "Walk around and record:");
        let st = &mut app.planner;
        if st.recording {
            if ui.button(RichText::new("\u{23f9} Stop").color(theme::BAD_RED)).clicked() {
                st.recording = false;
            }
        } else {
            let label = if has_data(st) { "\u{23fa} Resume recording" } else { "\u{23fa} Start recording" };
            if ui
                .add_enabled(live && st.target.is_some(), egui::Button::new(label))
                .on_disabled_hover_text("Needs a target AP and live scanning")
                .clicked()
            {
                if let Some(s) = &mut st.survey {
                    s.resume();
                }
                st.recording = true;
            }
        }
        if ui.add_enabled(st.survey.is_some(), egui::Button::new("Reset")).clicked() {
            reset(st);
        }
        ui.separator();
        ui.label("Location:");
        let r = ui.add(egui::TextEdit::singleline(&mut st.spot_name).hint_text("e.g. Kitchen").desired_width(130.0));
        let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        if ui
            .add_enabled(st.recording, egui::Button::new("\u{1f4cd} Mark location"))
            .on_hover_text("Start a new spot; everything heard from now on belongs to it")
            .clicked()
            || (enter && st.recording)
        {
            let name = std::mem::take(&mut st.spot_name);
            if let Some(s) = &mut st.survey {
                s.mark_spot(&name, now);
            } else if let Some(t) = st.target.and_then(|t| app.aps.iter().find(|b| b.bssid == t)) {
                st.survey = Survey::new(t);
                if let Some(s) = &mut st.survey {
                    s.mark_spot(&name, now);
                }
            }
        }
        ui.separator();
        if ui.add_enabled(has_data(&app.planner), egui::Button::new("Save\u{2026}")).clicked() {
            save(app);
        }
        if ui.button("Open\u{2026}").clicked() {
            open(app);
        }
    });
    let st = &app.planner;
    match &st.survey {
        Some(s) => {
            let spots: Vec<_> = s.counted_spots().collect();
            let cur = s.spots.last();
            let mut parts =
                vec![format!("{} spot{}", spots.len(), if spots.len() == 1 { "" } else { "s" }), format!("{} scans", s.scan_count())];
            if let Some(t) = s.last_scan_s() {
                parts.push(format!("last scan {:.0} s ago", (now - t).max(0.0)));
            }
            if let Some(c) = cur {
                parts.push(format!("current spot: {}", c.name));
                if let Some(d) = c.target_avg() {
                    parts.push(format!("target {d:.0} dBm here"));
                }
            }
            if let Some(f) = &st.loaded_from {
                parts.push(format!("opened from {f}"));
            }
            let col = if st.recording { theme::BAD_RED } else { ui.visuals().weak_text_color() };
            ui.label(
                RichText::new(format!("{}{}", if st.recording { "\u{23fa} recording \u{b7} " } else { "" }, parts.join(" \u{b7} ")))
                    .color(col),
            );
        }
        None => {
            ui.label(RichText::new("Not recording. The ranking below is a single snapshot from where you are now.").weak());
        }
    }
    ui.label(
        RichText::new(
            "Tip: stand in each room you use for 20\u{2013}30 s (scans arrive about every 10 s) and mark it. Without marks the walk is split into 30 s segments. Every spot counts equally.",
        )
        .small()
        .weak(),
    );
}

fn options(app: &mut App, ui: &mut Ui) {
    let mut o: PlanOptions = app.settings.planner;
    ui.horizontal(|ui| {
        step_label(ui, 3, "Pick a channel");
        ui.add_space(12.0);
        ui.checkbox(&mut o.allow_dfs, "Include DFS channels");
        ui.checkbox(&mut o.nonstandard_24, "2.4 GHz: allow channels other than 1/6/11");
        ui.checkbox(&mut o.ignore_own_ssid, "Ignore my other APs (same SSID)")
            .on_hover_text("For mesh / multi-AP homes: other nodes broadcasting the target's SSID are not counted as interference");
    });
    if o != app.settings.planner {
        app.settings.planner = o;
        app.save_settings();
    }
}

fn current_plan(app: &App) -> Option<(Plan, u16, bool)> {
    let o = app.settings.planner;
    match &app.planner.survey {
        Some(s) if s.scan_count() > 0 => Some((plan(s, &o), s.width_mhz, false)),
        _ => {
            let t = app.planner.target?;
            let w = app.find_ap(t)?.width_mhz.max(20);
            plan_live(&app.aps, t, &o).map(|p| (p, w, true))
        }
    }
}

fn results(app: &mut App, ui: &mut Ui) {
    let Some((plan, width, live)) = current_plan(app) else {
        super::graph::empty_hint(ui, "Choose the access point you want to optimise");
        return;
    };
    let (bg, fg) = match plan.recommendation {
        Recommendation::Move { .. } => (theme::with_alpha(theme::OK_GREEN, 40), theme::OK_GREEN),
        Recommendation::Stay { .. } => (theme::with_alpha(theme::WPA2_BLUE, 40), theme::WPA2_BLUE),
        Recommendation::NoData => (ui.visuals().faint_bg_color, ui.visuals().text_color()),
    };
    egui::Frame::new().fill(bg).corner_radius(6.0).inner_margin(8.0).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        if live {
            ui.label(RichText::new("Live snapshot \u{2014} record a walk for a real answer").small().weak());
        }
        ui.label(RichText::new(plan.summary(width)).color(fg).strong());
    });
    ui.add_space(6.0);
    if app.planner.selected.as_ref().is_none_or(|s| !plan.candidates.iter().any(|c| &c.channels == s)) {
        app.planner.selected = plan.candidates.first().map(|c| c.channels.clone());
    }
    let mut clicked: Option<Vec<u16>> = None;
    ui.columns(2, |cols| {
        candidate_table(&mut cols[0], &plan, &app.planner.selected, &mut clicked);
        chart(&mut cols[1], app, &plan, &mut clicked);
        if let Some(c) = plan.candidates.iter().find(|c| Some(&c.channels) == app.planner.selected.as_ref()) {
            details(&mut cols[1], app, &plan, c);
        }
    });
    if let Some(c) = clicked {
        app.planner.selected = Some(c);
    }
}

fn score_color(score: f32) -> Color32 {
    theme::util_color((100.0 - score).clamp(0.0, 100.0) as u8)
}

fn candidate_table(ui: &mut Ui, plan: &Plan, selected: &Option<Vec<u16>>, clicked: &mut Option<Vec<u16>>) {
    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
    egui_extras::TableBuilder::new(ui)
        .id_salt("planner_table")
        .striped(true)
        .vscroll(false)
        .sense(Sense::click())
        .column(egui_extras::Column::exact(28.0))
        .column(egui_extras::Column::initial(90.0))
        .column(egui_extras::Column::initial(130.0))
        .column(egui_extras::Column::initial(70.0))
        .column(egui_extras::Column::initial(110.0))
        .column(egui_extras::Column::remainder())
        .header(22.0, |mut h| {
            for t in ["#", "Channel", "Score", "Avg", "Worst spot", "Interferers"] {
                h.col(|ui| {
                    ui.strong(t);
                });
            }
        })
        .body(|body| {
            body.rows(24.0, plan.candidates.len(), |mut row| {
                let i = row.index();
                let c = &plan.candidates[i];
                row.set_selected(selected.as_ref() == Some(&c.channels));
                row.col(|ui| {
                    ui.label(format!("{}", i + 1));
                });
                row.col(|ui| {
                    let mut t = c.label();
                    if c.current {
                        t.push_str(" \u{25c9}");
                    }
                    ui.label(RichText::new(t).strong()).on_hover_text(if c.current { "Current channel" } else { "" });
                });
                row.col(|ui| {
                    ui.horizontal(|ui| {
                        let (r, _) = ui.allocate_exact_size(vec2(70.0, 12.0), Sense::hover());
                        ui.painter().rect_filled(r, 3.0, ui.visuals().faint_bg_color);
                        let mut f = r;
                        f.set_width(r.width() * c.score / 100.0);
                        ui.painter().rect_filled(f, 3.0, score_color(c.score));
                        ui.label(format!("{:.0}", c.score));
                    });
                });
                row.col(|ui| {
                    let t = if c.avg_dbm <= -99.5 { "\u{2014}".to_string() } else { format!("{:.0} dBm", c.avg_dbm) };
                    ui.label(t);
                });
                row.col(|ui| {
                    let t = match (&c.worst_spot, c.worst_dbm > -99.5) {
                        (Some(s), true) => format!("{s} ({:.0})", c.worst_dbm),
                        _ => "\u{2014}".into(),
                    };
                    ui.label(t);
                });
                row.col(|ui| {
                    ui.horizontal(|ui| {
                        let mut badges = Vec::new();
                        if c.dfs {
                            badges.push(RichText::new("DFS").small().color(theme::DFS_FILL));
                        }
                        if c.psc {
                            badges.push(RichText::new("PSC").small().color(theme::OK_GREEN));
                        }
                        for b in badges {
                            ui.label(b);
                        }
                        let n = c.contributors.len();
                        let names: Vec<String> = c
                            .contributors
                            .iter()
                            .take(3)
                            .map(|x| if x.ssid.is_empty() { "<hidden>".into() } else { x.ssid.clone() })
                            .collect();
                        ui.label(if n == 0 {
                            "none".to_string()
                        } else {
                            format!("{n}: {}{}", names.join(", "), if n > 3 { ", \u{2026}" } else { "" })
                        });
                    });
                });
                if row.response().clicked() {
                    *clicked = Some(c.channels.clone());
                }
            });
        });
}

/// Bars across the band: height = interference, colour = score.
fn chart(ui: &mut Ui, app: &App, plan: &Plan, clicked: &mut Option<Vec<u16>>) {
    let Some(band) =
        app.planner.survey.as_ref().map(|s| s.band).or_else(|| app.planner.target.and_then(|t| app.find_ap(t)).and_then(|b| b.band))
    else {
        return;
    };
    let lo = plan.candidates.iter().map(|c| c.lo_mhz).fold(f32::MAX, f32::min) - 10.0;
    let hi = plan.candidates.iter().map(|c| c.hi_mhz).fold(f32::MIN, f32::max) + 10.0;
    let (resp, p) = ui.allocate_painter(vec2(ui.available_width(), 190.0), Sense::click());
    let r = resp.rect;
    let gc = theme::graph_colors(ui.visuals().dark_mode);
    p.rect_filled(r, 4.0, gc.bg);
    let plot = egui::Rect::from_min_max(r.min + vec2(40.0, 18.0), r.max - vec2(8.0, 24.0));
    let x = |mhz: f32| plot.left() + (mhz - lo) / (hi - lo) * plot.width();
    let y = |d: f32| plot.bottom() - ((d + 100.0) / 60.0).clamp(0.0, 1.0) * plot.height();
    for d in [-90.0f32, -70.0, -50.0] {
        p.hline(plot.x_range(), y(d), Stroke::new(1.0, gc.grid));
        p.text(pos2(plot.left() - 4.0, y(d)), Align2::RIGHT_CENTER, format!("{d:.0}"), FontId::proportional(10.0), gc.axis);
    }
    p.text(
        r.left_top() + vec2(6.0, 3.0),
        Align2::LEFT_TOP,
        format!("{} \u{b7} average interference per candidate (dBm)", band.label()),
        FontId::proportional(11.0),
        gc.axis,
    );
    let best = plan.candidates.first().map(|c| c.channels.clone());
    let pointer = resp.hover_pos();
    let mut hover: Option<String> = None;
    for c in &plan.candidates {
        let (a, b) = (x(c.lo_mhz) + 1.0, x(c.hi_mhz) - 1.0);
        let top = y(c.avg_dbm.max(-99.0)).min(plot.bottom() - 3.0);
        let bar = egui::Rect::from_min_max(pos2(a, top), pos2(b, plot.bottom()));
        p.rect_filled(bar, 2.0, theme::with_alpha(score_color(c.score), 170));
        if Some(&c.channels) == best.as_ref() {
            p.rect_stroke(bar.expand(1.5), 2.0, Stroke::new(2.0, theme::OK_GREEN), egui::StrokeKind::Outside);
        }
        if c.current {
            p.rect_stroke(bar.expand(1.5), 2.0, Stroke::new(2.0, ui.visuals().strong_text_color()), egui::StrokeKind::Outside);
        }
        if app.planner.selected.as_ref() == Some(&c.channels) {
            p.rect_filled(
                egui::Rect::from_min_max(pos2(a, plot.top()), pos2(b, plot.bottom())),
                0.0,
                theme::with_alpha(theme::WPA2_BLUE, 25),
            );
        }
        if b - a > 18.0 {
            let lbl = if c.channels.len() > 1 { c.primary_hint.to_string() } else { c.channels[0].to_string() };
            p.text(
                pos2((a + b) / 2.0, plot.bottom() + 3.0),
                Align2::CENTER_TOP,
                lbl,
                FontId::proportional(10.0),
                theme::unii_chan_color(band, c.channels[0]),
            );
        }
        if let Some(pt) = pointer
            && pt.x >= a
            && pt.x <= b
            && plot.y_range().contains(pt.y)
        {
            hover = Some(format!(
                "ch {} \u{b7} score {:.0} \u{b7} avg {:.0} dBm{}",
                c.label(),
                c.score,
                c.avg_dbm,
                if c.current { " \u{b7} current" } else { "" }
            ));
            if resp.clicked() {
                *clicked = Some(c.channels.clone());
            }
        }
    }
    if let Some(h) = hover {
        resp.on_hover_text_at_pointer(h);
    }
    ui.horizontal(|ui| {
        ui.label(RichText::new("\u{25a0} best").color(theme::OK_GREEN).small());
        ui.label(RichText::new("\u{25a1} current").small());
        ui.label(RichText::new("lower bar = quieter; wide blocks are labelled with the suggested primary").small().weak());
    });
}

fn details(ui: &mut Ui, app: &App, plan: &Plan, c: &wavers_core::planner::Candidate) {
    ui.add_space(6.0);
    ui.label(
        RichText::new(format!(
            "Channel {}{}",
            c.label(),
            if c.channels.len() > 1 { format!(" (suggested primary {})", c.primary_hint) } else { String::new() }
        ))
        .strong(),
    );
    if c.contributors.is_empty() {
        ui.label(RichText::new("No neighbour heard on this channel.").color(theme::OK_GREEN));
    } else {
        egui::Grid::new("contrib").striped(true).num_columns(4).spacing([12.0, 2.0]).show(ui, |ui| {
            for h in ["Neighbour", "On", "Level", "Heard in"] {
                ui.label(RichText::new(h).weak());
            }
            ui.end_row();
            for x in c.contributors.iter().take(8) {
                let name = if x.ssid.is_empty() { "<hidden>".to_string() } else { x.ssid.clone() };
                let extra = if x.ssid_count > 1 { format!(" (+{} SSIDs)", x.ssid_count - 1) } else { String::new() };
                let col = app.aps.iter().find(|b| b.bssid == x.bssid).map_or(ui.visuals().text_color(), |b| app.ssid_color(b));
                ui.label(RichText::new(format!("{name}{extra}")).color(col)).on_hover_text(x.bssid.to_string());
                ui.label(format!("ch {} / {} MHz", x.channel, x.width_mhz));
                ui.label(RichText::new(format!("{:.0} dBm", x.avg_dbm)).color(theme::signal_color(x.avg_dbm)));
                ui.label(format!("{}/{} spots", x.spots_heard, plan.spot_names.len().max(1)));
                ui.end_row();
            }
        });
    }
    if plan.spot_names.len() > 1 {
        ui.add_space(4.0);
        ui.label(RichText::new("Interference by spot").weak());
        ui.horizontal_wrapped(|ui| {
            for (n, d) in plan.spot_names.iter().zip(&c.per_spot_dbm) {
                let t = if *d <= -99.5 { format!("{n}: clean") } else { format!("{n}: {d:.0} dBm") };
                ui.label(RichText::new(t).color(if *d <= -99.5 {
                    theme::OK_GREEN
                } else {
                    score_color(100.0 - ((*d + 95.0) / 50.0 * 100.0).clamp(0.0, 100.0))
                }));
            }
        });
    }
}

fn save(app: &mut App) {
    let Some(s) = &app.planner.survey else { return };
    let name = format!("survey-{}.json", s.target_ssid.replace(['/', ' '], "_"));
    let Some(p) = rfd::FileDialog::new().add_filter("Survey", &["json"]).set_file_name(name).set_title("Save channel survey").save_file()
    else {
        return;
    };
    match s.save(&p) {
        Ok(()) => app.flash(format!("Saved {}", p.display())),
        Err(e) => app.flash(format!("Could not save survey: {e}")),
    }
}

fn open(app: &mut App) {
    let Some(p) = rfd::FileDialog::new().add_filter("Survey", &["json"]).set_title("Open channel survey").pick_file() else { return };
    match Survey::load(&p) {
        Ok(s) => {
            let st = &mut app.planner;
            st.recording = false;
            st.target = Some(s.target);
            st.selected = None;
            st.pending_target = None;
            st.loaded_from = p.file_name().map(|n| n.to_string_lossy().into_owned());
            st.survey = Some(s);
            app.flash(format!("Opened {}", p.display()));
        }
        Err(e) => app.flash(format!("Could not open survey: {e}")),
    }
}
