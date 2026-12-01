//! Main window state, refresh pipeline and layout.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use egui::{Color32, RichText, Ui};
use wavers_core::backend::ScanBackend;
use wavers_core::backend::nl80211::{Nl80211Backend, find_binary};
use wavers_core::backend::replay::{Fixture, ReplayBackend};
use wavers_core::beeper::ToneBeeper;
use wavers_core::chan::Band;
use wavers_core::engine::{Command, Engine, EngineConfig, EngineHandle, REFRESH_INTERVALS, Snapshot};
use wavers_core::fields::{Column, column};
use wavers_core::model::{Bss, MacAddr};
use wavers_core::persist::annotations::AnnotationStore;
use wavers_core::persist::profiles::{ColumnProfile, all_profiles};
use wavers_core::persist::settings::{KnownFilter, Settings, Theme};
use wavers_core::persist::{Paths, known_ssids};
use wavers_core::vendor::{OuiDb, format_display};

use super::dialogs::Dialogs;
use super::graph::{GraphShape, GraphState, build_shapes};
use super::theme::{self, HIDDEN_GREY, SSID_COLORS};

pub const HISTORY_SECS: f64 = 120.0;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Graph,
    History,
    Issues,
    Details,
    Connection,
    Planner,
}

impl Tab {
    pub const ALL: [Tab; 6] = [Tab::Graph, Tab::History, Tab::Planner, Tab::Issues, Tab::Details, Tab::Connection];
    fn index(self) -> usize {
        Tab::ALL.iter().position(|t| *t == self).unwrap()
    }
}

pub enum Source {
    Live,
    Demo(PathBuf),
}

/// A session opened for review (scanning paused).
pub struct Review {
    pub aps: Vec<Arc<Bss>>,
    pub title: String,
}

pub struct App {
    pub paths: Paths,
    pub settings: Settings,
    pub annotations: AnnotationStore,
    pub known: BTreeSet<String>,
    pub oui: Arc<OuiDb>,

    pub engine: Option<EngineHandle>,
    pub engine_error: Option<String>,
    pub source_name: String,
    pub snap: Arc<Snapshot>,
    seen_gen: u64,
    pub paused: bool,
    pub review: Option<Review>,
    pub notices: Vec<String>,
    pub status: Option<(String, Instant)>,

    // derived each generation / filter change
    pub aps: Vec<Arc<Bss>>,
    pub rows: Vec<usize>,
    pub shapes: Vec<GraphShape>,
    pub ssid_colors: HashMap<Vec<u8>, Color32>,
    pub history: HashMap<MacAddr, VecDeque<(f64, f32)>>,
    pub hidden_cols: HashSet<&'static str>,
    pub t0: Instant,
    dirty: bool,

    // filters
    pub search: String,
    pub col_include: Vec<(&'static str, String)>,
    pub col_exclude: Vec<(&'static str, String)>,
    pub group_include: Option<MacAddr>,
    pub group_exclude: HashSet<MacAddr>,

    // view state
    pub sort: (&'static str, bool),
    pub selection: HashSet<MacAddr>,
    pub anchor: Option<MacAddr>,
    pub highlight: HashSet<MacAddr>,
    pub scroll_to: Option<MacAddr>,
    pub tab: Tab,
    pub graph: GraphState,
    pub dialogs: Dialogs,
    pub planner: super::planner::PlannerState,
    pub beeper: ToneBeeper,
    pub last_dark: bool,
    /// Dev/README hook: WAVERS_SCREENSHOT=<png> saves the window after a few scans and exits.
    screenshot: Option<(PathBuf, bool)>,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, source: Source) -> Self {
        let paths = Paths::new();
        OuiDb::set_download_path(Some(paths.oui()));
        let mut settings = Settings::load(&paths.settings());
        let mut annotations = AnnotationStore::load(&paths.annotations());
        let mut known = known_ssids::load(&paths.known_ssids());
        let mut notices = Vec::new();

        // One-time import of WaveScope labels / known SSIDs.
        if !settings.imported_wavescope
            && let Some(ws) = Paths::wavescope_data()
        {
            let wa = AnnotationStore::load(&ws.join("annotations.json"));
            let wk = known_ssids::load(&ws.join("known_ssids.json"));
            if !wa.map.is_empty() || !wk.is_empty() {
                for (k, v) in wa.map {
                    annotations.map.entry(k).or_insert(v);
                }
                known.extend(wk);
                let _ = annotations.save(&paths.annotations());
                let _ = known_ssids::save(&paths.known_ssids(), &known);
                notices.push("Imported labels and known SSIDs from WaveScope.".into());
            }
            settings.imported_wavescope = true;
        }

        let oui = Arc::new(OuiDb::load(Some(&paths.oui())));
        let ctx = cc.egui_ctx.clone();
        let (backend, source_name): (Result<Box<dyn ScanBackend>, String>, String) = match source {
            Source::Live => {
                (Nl80211Backend::new().map(|b| Box::new(b) as Box<dyn ScanBackend>).map_err(|e| e.to_string()), "nl80211".into())
            }
            Source::Demo(p) => {
                let fx = if p.as_os_str() == "builtin" {
                    Fixture::from_json(include_str!("../../../../fixtures/demo/scan.json"))
                } else {
                    Fixture::load(&p)
                };
                (fx.map(|f| Box::new(ReplayBackend::new(f)) as Box<dyn ScanBackend>).map_err(|e| e.to_string()), "demo".into())
            }
        };
        if source_name == "nl80211" && find_binary("nmcli").is_none() && unsafe { libc::geteuid() } != 0 {
            notices.push(
                "NetworkManager (nmcli) is not available, so wavers cannot request fresh scans; it shows the kernel's scan cache as other software refreshes it."
                    .into(),
            );
        }
        let mut engine_error = None;
        let engine = match backend {
            Ok(b) => {
                let cfg = EngineConfig {
                    interval: Duration::from_secs(settings.interval_secs()),
                    linger: Duration::from_secs(settings.linger_s),
                    issues: settings.issues.clone(),
                    ..Default::default()
                };
                let eng = Engine::new(b, cfg, oui.clone());
                Some(EngineHandle::spawn(eng, Box::new(move || ctx.request_repaint())))
            }
            Err(e) => {
                engine_error = Some(e);
                None
            }
        };
        let tab = Tab::ALL[settings.tab.min(Tab::ALL.len() - 1)];
        Self {
            paths,
            settings,
            annotations,
            known,
            oui,
            engine,
            engine_error,
            source_name,
            snap: Arc::new(Snapshot::default()),
            seen_gen: 0,
            paused: false,
            review: None,
            notices,
            status: None,
            aps: Vec::new(),
            rows: Vec::new(),
            shapes: Vec::new(),
            ssid_colors: HashMap::new(),
            history: HashMap::new(),
            hidden_cols: HashSet::new(),
            t0: Instant::now(),
            dirty: true,
            search: String::new(),
            col_include: Vec::new(),
            col_exclude: Vec::new(),
            group_include: None,
            group_exclude: HashSet::new(),
            sort: ("dbm", false),
            selection: HashSet::new(),
            anchor: None,
            highlight: HashSet::new(),
            scroll_to: None,
            tab,
            graph: GraphState::default(),
            dialogs: Dialogs::default(),
            planner: Default::default(),
            beeper: ToneBeeper::new(),
            last_dark: true,
            screenshot: std::env::var_os("WAVERS_SCREENSHOT").map(|p| (PathBuf::from(p), false)),
        }
        .with_screenshot_env()
    }

    fn with_screenshot_env(mut self) -> Self {
        if self.screenshot.is_none() {
            return self;
        }
        if let Ok(t) = std::env::var("WAVERS_SCREENSHOT_TAB") {
            self.tab = match t.as_str() {
                "history" => Tab::History,
                "issues" => Tab::Issues,
                "details" => Tab::Details,
                "connection" => Tab::Connection,
                "planner" => Tab::Planner,
                _ => Tab::Graph,
            };
        }
        if let Ok(m) = std::env::var("WAVERS_SCREENSHOT_SELECT")
            && let Ok(m) = m.parse::<MacAddr>()
        {
            self.select_only(&[m]);
            if self.tab == Tab::Planner {
                self.planner.target = Some(m);
                self.planner.recording = true;
            }
        }
        if let Ok(d) = std::env::var("WAVERS_SCREENSHOT_DIALOG") {
            match d.as_str() {
                "alloc" => self.dialogs.alloc_open = true,
                "settings" => self.dialogs.settings_open = true,
                _ => {}
            }
        }
        self
    }

    fn screenshot_tick(&mut self, ctx: &egui::Context) {
        let Some((path, requested)) = &mut self.screenshot else { return };
        let after: u64 = std::env::var("WAVERS_SCREENSHOT_AFTER").ok().and_then(|v| v.parse().ok()).unwrap_or(3);
        if *requested || self.snap.generation < after {
            ctx.request_repaint_after(Duration::from_millis(200));
            return;
        }
        *requested = true;
        let path = path.clone();
        ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(egui::ScreenshotCallback::new(move |img| {
            let [w, h] = img.size;
            let buf: Vec<u8> = img.pixels.iter().flat_map(|c| c.to_array()).collect();
            let r = image::RgbaImage::from_raw(w as u32, h as u32, buf).map(|i| i.save(&path));
            eprintln!("screenshot {}: {:?}", path.display(), r.map(|x| x.is_ok()));
            std::process::exit(0);
        })));
    }

    pub fn send(&self, c: Command) {
        if let Some(e) = &self.engine {
            e.send(c);
        }
    }

    pub fn save_settings(&mut self) {
        self.settings.tab = self.tab.index();
        if let Err(e) = self.settings.save(&self.paths.settings()) {
            self.flash(format!("Could not save settings: {e}"));
        }
    }

    pub fn flash(&mut self, s: String) {
        self.status = Some((s, Instant::now()));
    }

    pub fn mark_dirty(&mut self) {
        self.dirty = true;
    }

    pub fn profile(&self) -> ColumnProfile {
        all_profiles(&self.settings.custom_profiles)
            .into_iter()
            .find(|p| p.name == self.settings.profile)
            .unwrap_or_else(|| all_profiles(&[]).remove(0))
    }

    /// Visible columns of the active profile (auto-hidden empties removed) + pinned count.
    pub fn visible_columns(&self) -> (Vec<&'static Column>, usize) {
        let p = self.profile();
        let mut pinned = p.pinned;
        let mut v = Vec::new();
        for (i, k) in p.columns.iter().enumerate() {
            let Some(c) = column(k) else { continue };
            if self.hidden_cols.contains(c.key) {
                if i < p.pinned {
                    pinned -= 1;
                }
                continue;
            }
            v.push(c);
        }
        let n = v.len();
        (v, pinned.min(n))
    }

    pub fn ssid_color(&self, b: &Bss) -> Color32 {
        if b.ssid.is_hidden() {
            return HIDDEN_GREY;
        }
        let c = self.ssid_colors.get(&b.ssid.0).copied().unwrap_or(HIDDEN_GREY);
        if self.last_dark { c } else { theme::darken(c, 0.35) }
    }

    pub fn current_aps(&self) -> &[Arc<Bss>] {
        match &self.review {
            Some(r) => &r.aps,
            None => &self.snap.aps,
        }
    }

    fn pull_snapshot(&mut self) {
        let Some(e) = &self.engine else { return };
        if self.review.is_some() {
            return;
        }
        let s = e.snapshot();
        if s.generation != self.seen_gen {
            self.seen_gen = s.generation;
            self.snap = s;
            self.on_new_data(true);
        }
    }

    /// Rebuild derived data after a new snapshot (or session load).
    pub fn on_new_data(&mut self, record_history: bool) {
        let src: Vec<Arc<Bss>> = self.current_aps().to_vec();
        self.aps = src
            .into_iter()
            .map(|b| {
                let label = self.annotations.label_for(b.bssid).map(String::from);
                if label != b.label {
                    let mut c = (*b).clone();
                    c.label = label;
                    Arc::new(c)
                } else {
                    b
                }
            })
            .collect();
        for b in &self.aps {
            if !b.ssid.is_hidden() && !self.ssid_colors.contains_key(&b.ssid.0) {
                let n = self.ssid_colors.len();
                self.ssid_colors.insert(b.ssid.0.clone(), SSID_COLORS[n % SSID_COLORS.len()]);
            }
        }
        if record_history {
            let t = self.t0.elapsed().as_secs_f64();
            for b in self.aps.iter().filter(|b| !b.lingering) {
                let q = self.history.entry(b.bssid).or_default();
                q.push_back((t, b.dbm_exact.unwrap_or(b.dbm() as f32)));
            }
            if self.planner.recording {
                super::planner::ingest(&mut self.planner, &self.aps, t);
            }
            self.history.retain(|_, q| {
                while q.front().is_some_and(|(x, _)| t - x > HISTORY_SECS) {
                    q.pop_front();
                }
                !q.is_empty()
            });
        }
        // Auto-hide columns nobody has data for.
        self.hidden_cols.clear();
        for c in wavers_core::fields::columns().iter().filter(|c| c.auto_hide) {
            if self.aps.iter().all(|b| (c.get)(b).is_empty()) {
                self.hidden_cols.insert(c.key);
            }
        }
        self.dirty = true;
    }

    fn passes(&self, b: &Bss) -> bool {
        if let Some(band) = self.settings.band_filter
            && b.band != Some(band)
        {
            return false;
        }
        if !self.search.trim().is_empty() {
            let hay = format!(
                "{} {} {} {} {} {}",
                b.display_ssid(),
                b.bssid,
                b.manufacturer,
                b.band.map(|x| x.label()).unwrap_or(""),
                b.label.as_deref().unwrap_or(""),
                b.ap_name.as_deref().unwrap_or("")
            )
            .to_lowercase();
            if !hay.contains(&self.search.trim().to_lowercase()) {
                return false;
            }
        }
        let g = b.group_key();
        if self.group_include.is_some_and(|k| k != g) || self.group_exclude.contains(&g) {
            return false;
        }
        let known = !b.ssid.is_hidden() && self.known.contains(&b.ssid.text());
        match self.settings.known_filter {
            KnownFilter::OnlyKnown if !known => return false,
            KnownFilter::HideKnown if known => return false,
            _ => {}
        }
        for (k, v) in &self.col_include {
            if column(k).is_some_and(|c| (c.get)(b) != *v) {
                return false;
            }
        }
        for (k, v) in &self.col_exclude {
            if column(k).is_some_and(|c| (c.get)(b) == *v) {
                return false;
            }
        }
        true
    }

    fn rebuild_rows(&mut self) {
        let col = column(self.sort.0).or_else(|| column("dbm")).unwrap();
        let mut rows: Vec<usize> = (0..self.aps.len()).filter(|&i| self.passes(&self.aps[i])).collect();
        let asc = self.sort.1;
        rows.sort_by(|&a, &b| {
            let (x, y) = (&self.aps[a], &self.aps[b]);
            let o = match col.num {
                Some(n) => {
                    n(x).unwrap_or(f64::NEG_INFINITY).partial_cmp(&n(y).unwrap_or(f64::NEG_INFINITY)).unwrap_or(std::cmp::Ordering::Equal)
                }
                None => (col.get)(x).to_lowercase().cmp(&(col.get)(y).to_lowercase()),
            };
            let o = if asc { o } else { o.reverse() };
            o.then(x.bssid.cmp(&y.bssid))
        });
        let visible: Vec<Arc<Bss>> = rows.iter().map(|&i| self.aps[i].clone()).collect();
        self.shapes = build_shapes(&visible, &self.snap.color_collisions);
        self.rows = rows;
        self.dirty = false;
    }

    pub fn filters_active(&self) -> bool {
        !self.search.trim().is_empty()
            || !self.col_include.is_empty()
            || !self.col_exclude.is_empty()
            || self.group_include.is_some()
            || !self.group_exclude.is_empty()
            || self.settings.band_filter.is_some()
            || self.settings.known_filter != KnownFilter::All
    }

    pub fn clear_filters(&mut self) {
        self.search.clear();
        self.col_include.clear();
        self.col_exclude.clear();
        self.group_include = None;
        self.group_exclude.clear();
        self.settings.band_filter = None;
        self.settings.known_filter = KnownFilter::All;
        self.dirty = true;
    }

    pub fn filter_summary(&self) -> String {
        let mut p: Vec<String> = Vec::new();
        for (k, v) in &self.col_include {
            p.push(format!("+ {}: {v}", column(k).map_or(*k, |c| c.header)));
        }
        for (k, v) in &self.col_exclude {
            p.push(format!("\u{2212} {}: {v}", column(k).map_or(*k, |c| c.header)));
        }
        if let Some(g) = self.group_include {
            p.push(format!("AP: {}", self.group_label(g)));
        }
        if !self.group_exclude.is_empty() {
            p.push(format!("{} AP(s) hidden", self.group_exclude.len()));
        }
        match self.settings.known_filter {
            KnownFilter::OnlyKnown => p.push("\u{2605} Known only".into()),
            KnownFilter::HideKnown => p.push("\u{2606} Known hidden".into()),
            KnownFilter::All => {}
        }
        p.join(" \u{b7} ")
    }

    pub fn group_label(&self, key: MacAddr) -> String {
        let m = self.aps.iter().find(|b| b.group_key() == key).map(|b| b.manufacturer.clone()).unwrap_or_default();
        wavers_core::vendor::group_display_label(key, &m)
    }

    pub fn find_ap(&self, mac: MacAddr) -> Option<&Arc<Bss>> {
        self.aps.iter().find(|b| b.bssid == mac)
    }

    /// First selected AP (for Details).
    pub fn selected_ap(&self) -> Option<Arc<Bss>> {
        self.rows.iter().map(|&i| &self.aps[i]).find(|b| self.selection.contains(&b.bssid)).cloned()
    }

    pub fn select_only(&mut self, macs: &[MacAddr]) {
        self.selection = macs.iter().copied().collect();
        self.anchor = macs.first().copied();
    }

    pub fn set_paused(&mut self, p: bool) {
        self.paused = p;
        self.send(Command::Pause(p));
    }

    pub fn leave_review(&mut self) {
        self.review = None;
        self.set_paused(false);
        self.seen_gen = 0;
        self.pull_snapshot();
        self.on_new_data(false);
    }

    fn apply_theme(&mut self, ctx: &egui::Context) {
        let pref = match self.settings.theme {
            Theme::Dark => egui::ThemePreference::Dark,
            Theme::Light => egui::ThemePreference::Light,
            Theme::Auto => egui::ThemePreference::System,
        };
        ctx.set_theme(pref);
        self.last_dark = ctx.global_style().visuals.dark_mode;
    }

    fn toolbar(&mut self, ui: &mut Ui) {
        ui.horizontal_wrapped(|ui| {
            group(ui, "SCAN", |ui| {
                let live = self.engine.is_some();
                let txt = if self.paused { "\u{25b6} Resume" } else { "\u{23f8} Pause" };
                if ui.add_enabled(live, egui::Button::new(txt)).on_hover_text("Stop / resume polling the scan cache").clicked() {
                    if self.review.is_some() {
                        self.leave_review();
                    } else {
                        let p = !self.paused;
                        self.set_paused(p);
                    }
                }
                ui.label("Refresh:");
                let mut idx = self.settings.interval_index;
                egui::ComboBox::from_id_salt("refresh").width(52.0).selected_text(format!("{}s", REFRESH_INTERVALS[idx.min(3)])).show_ui(
                    ui,
                    |ui| {
                        for (i, s) in REFRESH_INTERVALS.iter().enumerate() {
                            ui.selectable_value(&mut idx, i, format!("{s}s"));
                        }
                    },
                );
                if idx != self.settings.interval_index {
                    self.settings.interval_index = idx;
                    self.send(Command::SetInterval(Duration::from_secs(self.settings.interval_secs())));
                    self.save_settings();
                }
                ui.label("Linger:");
                let mut l = self.settings.linger_s;
                if ui
                    .add(egui::DragValue::new(&mut l).range(0..=600).suffix(" s"))
                    .on_hover_text("Keep APs that left the scan cache visible (dimmed) this long")
                    .changed()
                {
                    self.settings.linger_s = l;
                    self.send(Command::SetLinger(Duration::from_secs(l)));
                    self.save_settings();
                }
                if ui.add_enabled(live && !self.paused, egui::Button::new("\u{27f3}")).on_hover_text("Rescan now").clicked() {
                    self.send(Command::RescanNow);
                }
                ui.menu_button("\u{2699} Tools", |ui| super::dialogs::tools_menu(self, ui));
            });
            group(ui, "VIEW", |ui| {
                ui.toggle_value(&mut self.settings.sidebar_visible, "\u{229e} APs");
                ui.label("Columns:");
                let mut prof = self.settings.profile.clone();
                egui::ComboBox::from_id_salt("profile").selected_text(&prof).show_ui(ui, |ui| {
                    for p in all_profiles(&self.settings.custom_profiles) {
                        ui.selectable_value(&mut prof, p.name.clone(), &p.name);
                    }
                });
                if prof != self.settings.profile {
                    self.settings.profile = prof;
                    self.save_settings();
                }
            });
            group(ui, "FILTERS", |ui| {
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut self.search)
                            .hint_text("\u{1f50d} SSID / MAC / vendor / label")
                            .desired_width(170.0),
                    )
                    .changed()
                {
                    self.dirty = true;
                }
                ui.label("Band:");
                let mut band = self.settings.band_filter;
                egui::ComboBox::from_id_salt("band").width(70.0).selected_text(band.map_or("All", |b| b.label())).show_ui(ui, |ui| {
                    ui.selectable_value(&mut band, None, "All");
                    for b in Band::ALL {
                        ui.selectable_value(&mut band, Some(b), b.label());
                    }
                });
                if band != self.settings.band_filter {
                    self.settings.band_filter = band;
                    self.dirty = true;
                }
                ui.label("SSIDs:");
                let mut kf = self.settings.known_filter;
                let kl = |k: KnownFilter| match k {
                    KnownFilter::All => "All",
                    KnownFilter::OnlyKnown => "Only known",
                    KnownFilter::HideKnown => "Hide known",
                };
                egui::ComboBox::from_id_salt("known").width(90.0).selected_text(kl(kf)).show_ui(ui, |ui| {
                    for k in [KnownFilter::All, KnownFilter::OnlyKnown, KnownFilter::HideKnown] {
                        ui.selectable_value(&mut kf, k, kl(k));
                    }
                });
                if kf != self.settings.known_filter {
                    self.settings.known_filter = kf;
                    self.dirty = true;
                }
                if ui.button("Edit\u{2026}").on_hover_text("Edit known SSIDs").clicked() {
                    self.dialogs.known_open = true;
                }
            });
        });
    }

    fn status_bar(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            let msg = match &self.status {
                Some((m, t)) if t.elapsed() < Duration::from_secs(6) => m.clone(),
                _ => {
                    let mut s = format!("Found {} access points  |  Showing {}", self.aps.len(), self.rows.len());
                    if let Some(n) = &self.snap.note {
                        s.push_str(&format!("  |  {n}"));
                    }
                    if let Some(e) = &self.snap.error {
                        s.push_str(&format!("  |  \u{26a0} {e}"));
                    }
                    s
                }
            };
            ui.label(msg);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let mut th = self.settings.theme;
                egui::ComboBox::from_id_salt("theme")
                    .width(80.0)
                    .selected_text(match th {
                        Theme::Dark => "\u{1f319} Dark",
                        Theme::Light => "\u{2600} Light",
                        Theme::Auto => "\u{1f5a5} Auto",
                    })
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut th, Theme::Dark, "\u{1f319} Dark");
                        ui.selectable_value(&mut th, Theme::Light, "\u{2600} Light");
                        ui.selectable_value(&mut th, Theme::Auto, "\u{1f5a5} Auto");
                    });
                if th != self.settings.theme {
                    self.settings.theme = th;
                    self.apply_theme(ui.ctx());
                    self.save_settings();
                }
                ui.label("Theme:");
                ui.separator();
                let src = if self.review.is_some() { "session".to_string() } else { self.source_name.clone() };
                ui.label(format!("Source: {src}"));
                if let Some(t) = &self.snap.trigger {
                    ui.label(RichText::new(format!("rescan: {t}")).weak());
                }
                ui.separator();
                ui.label(format!("Last scan: {}", self.snap.taken_at.map(local_hms).unwrap_or_else(|| "\u{2014}".into())));
                ui.separator();
                if ui.button("\u{1f5fa} Channel Allocations").clicked() {
                    self.dialogs.alloc_open = true;
                }
            });
        });
    }

    fn filter_bar(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            ui.label(RichText::new(format!("{} / {} APs", self.rows.len(), self.aps.len())).strong());
            if self.filters_active() {
                if ui.small_button("\u{2715} Clear filters").clicked() {
                    self.clear_filters();
                }
                let s = self.filter_summary();
                if !s.is_empty() {
                    ui.label(RichText::new(s).color(theme::AMBER));
                }
            }
            if !self.selection.is_empty() {
                ui.label(RichText::new(format!("\u{b7} {} selected (Esc clears)", self.selection.len())).weak());
            }
        });
    }

    fn banners(&mut self, ui: &mut Ui) {
        if let Some(r) = &self.review {
            let title = r.title.clone();
            egui::Frame::new().fill(theme::with_alpha(theme::AMBER, 40)).inner_margin(6.0).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("Reviewing {title} \u{2014} live scanning is paused.")).strong());
                    if self.engine.is_some() && ui.button("\u{25b6} Resume live scanning").clicked() {
                        self.leave_review();
                    }
                });
            });
        }
        if let Some(e) = self.engine_error.clone() {
            egui::Frame::new().fill(theme::with_alpha(theme::BAD_RED, 40)).inner_margin(6.0).show(ui, |ui| {
                ui.label(format!("No data source: {e}. Open a session (Tools \u{2192} Open Session\u{2026}) or run `wavers --demo`."));
            });
        }
        let mut dismiss = None;
        for (i, n) in self.notices.iter().enumerate() {
            egui::Frame::new().fill(ui.visuals().faint_bg_color).inner_margin(6.0).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(n);
                    if ui.small_button("Dismiss").clicked() {
                        dismiss = Some(i);
                    }
                });
            });
        }
        if let Some(i) = dismiss {
            self.notices.remove(i);
        }
    }

    fn tabs(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            for t in Tab::ALL {
                let name = match t {
                    Tab::Graph => "\u{1f4e1} Channel Graph".to_string(),
                    Tab::History => "\u{1f4c8} Signal History".to_string(),
                    Tab::Issues => {
                        let n = self.snap.issues.len();
                        let e = self.snap.issues.iter().filter(|i| i.severity == wavers_core::issues::Severity::Error).count();
                        if n == 0 {
                            "\u{26a0} Issues".into()
                        } else if e > 0 {
                            format!("\u{26a0} Issues ({n}, {e} errors)")
                        } else {
                            format!("\u{26a0} Issues ({n})")
                        }
                    }
                    Tab::Details => "\u{2139} Details".into(),
                    Tab::Connection => "\u{1f517} Connection".into(),
                    Tab::Planner => {
                        if self.planner.recording {
                            "\u{23fa} Channel Planner".into()
                        } else {
                            "\u{1f3af} Channel Planner".into()
                        }
                    }
                };
                if ui.selectable_label(self.tab == t, name).clicked() && self.tab != t {
                    self.tab = t;
                    self.save_settings();
                }
            }
            if self.tab == Tab::Graph {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let mut m = self.settings.multi_ssid_label;
                    egui::ComboBox::from_id_salt("mssid").selected_text(m.label()).show_ui(ui, |ui| {
                        for x in wavers_core::persist::settings::MultiSsidLabel::ALL {
                            ui.selectable_value(&mut m, x, x.label());
                        }
                    });
                    if m != self.settings.multi_ssid_label {
                        self.settings.multi_ssid_label = m;
                        self.save_settings();
                    }
                    ui.label("Radios with several SSIDs:");
                });
            }
        });
        ui.separator();
        match self.tab {
            Tab::Graph => {
                if self.shapes.is_empty() {
                    super::graph::empty_hint(ui, "\u{1f4e1} Scanning for networks\u{2026}");
                } else {
                    let colors: HashMap<Vec<u8>, Color32> = self.ssid_colors.clone();
                    let dark = self.last_dark;
                    let color_of = move |b: &Bss| {
                        let c = if b.ssid.is_hidden() { HIDDEN_GREY } else { colors.get(&b.ssid.0).copied().unwrap_or(HIDDEN_GREY) };
                        if dark { c } else { theme::darken(c, 0.25) }
                    };
                    let inp = super::graph::GraphInput {
                        shapes: &self.shapes,
                        color_of: &color_of,
                        highlight: &self.highlight,
                        label_mode: self.settings.multi_ssid_label,
                        stats: &self.snap.channel_stats,
                        dark: ui.visuals().dark_mode,
                    };
                    match super::graph::show(ui, &mut self.graph, &inp) {
                        Some(super::graph::GraphEvent::Highlight(ids)) => {
                            self.highlight = ids.iter().copied().collect();
                            self.select_only(&ids);
                            self.scroll_to = ids.first().copied();
                        }
                        Some(super::graph::GraphEvent::Clear) => {
                            self.highlight.clear();
                        }
                        None => {}
                    }
                }
            }
            Tab::History => super::history::show(self, ui),
            Tab::Issues => super::tabs::issues(self, ui),
            Tab::Details => super::tabs::details(self, ui),
            Tab::Connection => super::tabs::connection(self, ui),
            Tab::Planner => super::planner::show(self, ui),
        }
    }
}

fn group(ui: &mut Ui, title: &str, add: impl FnOnce(&mut Ui)) {
    egui::Frame::new()
        .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
        .corner_radius(6.0)
        .inner_margin(egui::Margin::symmetric(6, 3))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(title).small().weak());
                add(ui);
            });
        });
}

/// Local wall-clock "HH:MM:SS".
pub fn local_hms(t: SystemTime) -> String {
    let secs = t.duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_secs() as libc::time_t).unwrap_or(0);
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    unsafe { libc::localtime_r(&secs, &mut tm) };
    format!("{:02}:{:02}:{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec)
}

pub fn local_datetime(secs: u64) -> String {
    let s = secs as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    unsafe { libc::localtime_r(&s, &mut tm) };
    format!("{:04}-{:02}-{:02} {:02}:{:02}", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min)
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        if self.seen_gen == 0 && self.snap.generation == 0 {
            self.apply_theme(&ctx);
        }
        self.last_dark = ui.visuals().dark_mode;
        self.pull_snapshot();
        if self.dirty {
            self.rebuild_rows();
        }
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) && !self.dialogs.any_open() {
            self.selection.clear();
            self.highlight.clear();
        }

        egui::Panel::top("toolbar").show(ui, |ui| {
            ui.add_space(3.0);
            self.toolbar(ui);
            ui.add_space(3.0);
        });
        egui::Panel::bottom("status").show(ui, |ui| self.status_bar(ui));
        if self.settings.sidebar_visible {
            egui::Panel::left("sidebar").resizable(true).default_size(190.0).min_size(130.0).show(ui, |ui| super::sidebar::show(self, ui));
        }
        // Default: about two thirds of the space below the toolbar (a dragged size is remembered).
        let tabs_h = (ui.available_height() * 0.65).max(460.0);
        egui::Panel::bottom("tabs").resizable(true).default_size(tabs_h).min_size(200.0).show(ui, |ui| self.tabs(ui));
        egui::CentralPanel::default().show(ui, |ui| {
            self.banners(ui);
            self.filter_bar(ui);
            super::table::show(self, ui);
        });

        super::dialogs::show_all(self, &ctx);
        self.screenshot_tick(&ctx);
        if self.dirty {
            ctx.request_repaint();
        }
        // flash messages time out on their own
        if self.status.as_ref().is_some_and(|(_, t)| t.elapsed() < Duration::from_secs(7)) {
            ctx.request_repaint_after(Duration::from_secs(1));
        }
    }

    fn on_exit(&mut self) {
        self.save_settings();
    }
}

pub fn display_vendor(b: &Bss) -> String {
    format_display(&b.manufacturer)
}
