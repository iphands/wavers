//! Channel graph: one painter-drawn panel per band (port of graphs.py
//! ChannelGraphWidget).

use std::collections::{HashMap, HashSet};
use std::f64::consts::PI;
use std::sync::Arc;

use egui::epaint::{Mesh, TextShape};
use egui::{Align2, Color32, FontId, Rect, Sense, Shape, Stroke, Ui, pos2, vec2};
use wavers_core::analysis::ChannelStatsMap;
use wavers_core::chan::{Band, is_dfs, is_psc, punctured_subchannels};
use wavers_core::model::{Bss, MacAddr};
use wavers_core::persist::settings::MultiSsidLabel;

use super::theme::{self, DFS_AXIS, DFS_FILL, graph_colors, signal_color, with_alpha};

pub const Y_MIN: f64 = -100.0;
pub const Y_MAX: f64 = -20.0;
const LEFT_AXIS: f32 = 46.0;
const BOTTOM_AXIS: f32 = 40.0;

pub fn default_range(b: Band) -> (f64, f64) {
    match b {
        Band::G2_4 => (2385.0, 2500.0),
        Band::G5 => (5080.0, 5920.0),
        Band::G6 => (5930.0, 7130.0),
    }
}

fn weight(b: Band) -> f32 {
    match b {
        Band::G2_4 => 2.0,
        Band::G5 => 5.0,
        Band::G6 => 8.0,
    }
}

/// One drawn shape: a single BSS or a group of SSIDs on one radio.
pub struct GraphShape {
    pub members: Vec<Arc<Bss>>,
    pub band: Band,
    pub center: f64,
    pub width: f64,
    pub dbm: f64,
    pub lingering: bool,
    pub punct: Vec<(f64, f64)>,
    pub collision: bool,
}

impl GraphShape {
    pub fn bssids(&self) -> Vec<MacAddr> {
        self.members.iter().map(|b| b.bssid).collect()
    }
}

/// Group BSSs that are one radio: same band/channel/width/centre, within 3 dB
/// of the cluster's strongest member, with a related BSSID.
pub fn build_shapes(aps: &[Arc<Bss>], collisions: &HashMap<MacAddr, Vec<MacAddr>>) -> Vec<GraphShape> {
    type Key = (Band, u16, u16, i64, bool);
    let mut buckets: HashMap<Key, Vec<Arc<Bss>>> = HashMap::new();
    for a in aps {
        let Some(band) = a.band else { continue };
        buckets.entry((band, a.channel, a.width_mhz, a.draw_center().round() as i64, a.lingering)).or_default().push(a.clone());
    }
    let mut out = Vec::new();
    for ((band, _, w, _, lingering), mut list) in buckets {
        list.sort_by(|a, b| b.dbm().cmp(&a.dbm()).then(a.bssid.cmp(&b.bssid)));
        let mut clusters: Vec<Vec<Arc<Bss>>> = Vec::new();
        for b in list {
            match clusters.iter_mut().find(|c| b.similar_signal(&c[0], 3.0) && c.iter().any(|m| m.related(&b))) {
                Some(c) => c.push(b),
                None => clusters.push(vec![b]),
            }
        }
        for c in clusters {
            let lead = &c[0];
            let center = lead.draw_center();
            let width = (w.max(20)) as f64;
            out.push(GraphShape {
                band,
                center,
                width,
                dbm: lead.dbm_exact.map_or(lead.dbm() as f64, f64::from),
                lingering,
                punct: punctured_subchannels(center, w, lead.punct_bitmap),
                collision: c.iter().any(|m| collisions.contains_key(&m.bssid)),
                members: c,
            });
        }
    }
    // Weakest first so strong shapes paint on top.
    out.sort_by(|a, b| a.dbm.partial_cmp(&b.dbm).unwrap_or(std::cmp::Ordering::Equal));
    out
}

#[derive(Default)]
pub struct GraphState {
    pub view: HashMap<Band, (f64, f64)>,
}

pub enum GraphEvent {
    Highlight(Vec<MacAddr>),
    Clear,
}

pub struct GraphInput<'a> {
    pub shapes: &'a [GraphShape],
    pub color_of: &'a dyn Fn(&Bss) -> Color32,
    pub highlight: &'a HashSet<MacAddr>,
    pub label_mode: MultiSsidLabel,
    pub stats: &'a ChannelStatsMap,
    pub dark: bool,
}

fn unit(x: f64, c: f64, w: f64) -> f64 {
    let half = w / 2.0;
    let shoulder = (half * 0.12).max(5.0);
    let d = (x - c).abs();
    if d <= half - shoulder {
        1.0
    } else if d < half {
        0.5 * (1.0 + (PI * (d - (half - shoulder)) / shoulder).cos())
    } else {
        0.0
    }
}

struct Xf {
    rect: Rect,
    x0: f64,
    x1: f64,
}

impl Xf {
    fn x(&self, mhz: f64) -> f32 {
        self.rect.left() + ((mhz - self.x0) / (self.x1 - self.x0)) as f32 * self.rect.width()
    }
    fn y(&self, dbm: f64) -> f32 {
        self.rect.bottom() - ((dbm - Y_MIN) / (Y_MAX - Y_MIN)) as f32 * self.rect.height()
    }
    fn mhz(&self, px: f32) -> f64 {
        self.x0 + ((px - self.rect.left()) / self.rect.width()) as f64 * (self.x1 - self.x0)
    }
}

fn label_lines(s: &GraphShape, mode: MultiSsidLabel, selected: bool, sel: &HashSet<MacAddr>) -> Vec<(String, MacAddr)> {
    let ssids: Vec<(String, MacAddr)> = {
        let mut v: Vec<(String, MacAddr)> = Vec::new();
        for m in &s.members {
            let t = if m.ssid.is_hidden() { "<hidden>".to_string() } else { m.ssid.text() };
            if !v.iter().any(|(x, _)| *x == t) {
                v.push((t, m.bssid));
            }
        }
        v
    };
    if ssids.len() <= 1 {
        return ssids;
    }
    if selected || mode == MultiSsidLabel::Stack {
        return ssids
            .into_iter()
            .map(|(t, b)| (if selected && sel.contains(&b) && sel.len() == 1 { format!("\u{25b8} {t}") } else { t }, b))
            .collect();
    }
    let lead = &s.members[0];
    let n = ssids.len();
    let t = match mode {
        MultiSsidLabel::ApName => match &lead.ap_name {
            Some(a) => format!("{a} [{n} SSIDs]"),
            None => format!("{} [{n} SSIDs]", lead.bssid),
        },
        MultiSsidLabel::Bssid => format!("{} [{n} SSIDs]", lead.bssid),
        _ => {
            let shortest = ssids.iter().map(|x| &x.0).min_by_key(|x| x.chars().count()).cloned().unwrap_or_default();
            format!("{shortest} [+{}]", n - 1)
        }
    };
    vec![(t, lead.bssid)]
}

/// Draw all band panels. Returns a highlight event on label / background clicks.
pub fn show(ui: &mut Ui, st: &mut GraphState, inp: &GraphInput<'_>) -> Option<GraphEvent> {
    let mut bands: Vec<Band> = Band::ALL.into_iter().filter(|b| inp.shapes.iter().any(|s| s.band == *b)).collect();
    if bands.is_empty() {
        bands = vec![Band::G2_4, Band::G5];
    }
    let avail = ui.available_rect_before_wrap();
    let (resp, painter) = ui.allocate_painter(avail.size(), Sense::click_and_drag());
    let full = resp.rect;
    let gc = graph_colors(inp.dark);
    painter.rect_filled(full, 2.0, gc.bg);

    let total: f32 = bands.iter().map(|b| weight(*b)).sum();
    let plot_w = full.width() - LEFT_AXIS - 6.0 * (bands.len() as f32 - 1.0);
    let mut x = full.left() + LEFT_AXIS;
    let mut event = None;
    let any_hl = !inp.highlight.is_empty();
    let pointer = resp.hover_pos();
    let mut hover_text: Option<String> = None;
    let mut clicked_label = false;

    // Y axis (left of the first panel)
    let plot_top = full.top() + 8.0;
    let plot_bottom = full.bottom() - BOTTOM_AXIS;
    {
        let yx = Xf { rect: Rect::from_min_max(pos2(x, plot_top), pos2(x + 1.0, plot_bottom)), x0: 0.0, x1: 1.0 };
        let mut d = -90.0;
        while d <= -30.0 {
            let y = yx.y(d);
            painter.text(pos2(x - 6.0, y), Align2::RIGHT_CENTER, format!("{d:.0}"), FontId::proportional(11.0), signal_color(d as f32));
            d += 10.0;
        }
        let g = painter.layout_no_wrap("Signal (dBm)".into(), FontId::proportional(11.0), gc.axis);
        let pos = pos2(full.left() + 2.0, (plot_top + plot_bottom) / 2.0 + g.size().x / 2.0);
        painter.add(TextShape::new(pos, g, gc.axis).with_angle(-std::f32::consts::FRAC_PI_2));
    }

    for band in bands {
        let w = plot_w * weight(band) / total;
        let rect = Rect::from_min_max(pos2(x, plot_top), pos2(x + w, plot_bottom));
        x += w + 6.0;
        let def = default_range(band);
        let (x0, x1) = *st.view.entry(band).or_insert(def);
        let xf = Xf { rect, x0, x1 };
        let clip = painter.with_clip_rect(rect);

        // grid + frame
        let mut d = -90.0;
        while d <= -30.0 {
            clip.hline(rect.x_range(), xf.y(d), Stroke::new(1.0, gc.grid));
            d += 10.0;
        }
        painter.rect_stroke(rect, 0.0, Stroke::new(1.0, gc.grid), egui::StrokeKind::Inside);
        painter.text(rect.right_top() + vec2(-6.0, 4.0), Align2::RIGHT_TOP, band.label(), FontId::proportional(11.0), gc.axis);

        // DFS overlay
        if band == Band::G5 {
            let (a, b) = (xf.x(5250.0), xf.x(5730.0));
            let y = xf.y(Y_MIN + 0.6);
            clip.line_segment([pos2(a, y), pos2(b, y)], Stroke::new(2.0, DFS_FILL));
            clip.text(pos2((a + b) / 2.0, y - 2.0), Align2::CENTER_BOTTOM, "DFS (52\u{2013}144)", FontId::proportional(9.0), DFS_FILL);
        }

        // shapes
        let mut labels: Vec<(Rect, usize)> = Vec::new();
        let shapes: Vec<(usize, &GraphShape)> = inp.shapes.iter().enumerate().filter(|(_, s)| s.band == band).collect();
        for &(i, s) in &shapes {
            if s.center + s.width / 2.0 < x0 || s.center - s.width / 2.0 > x1 {
                continue;
            }
            let lead = &s.members[0];
            let base = if s.lingering { theme::LINGER_DIM } else { (inp.color_of)(lead) };
            let is_hl = s.members.iter().any(|m| inp.highlight.contains(&m.bssid));
            let (la, fa) = if any_hl && !is_hl { (28, 12) } else { (255, 55) };
            let lo = s.center - s.width / 2.0;
            let n = ((s.width * 2.0) as usize).max(8);
            let mut pts = Vec::with_capacity(n + 1);
            let floor_y = xf.y(Y_MIN);
            let mut mesh = Mesh::default();
            let fill = with_alpha(base, fa);
            for k in 0..=n {
                let mhz = lo + s.width * k as f64 / n as f64;
                let mut u = unit(mhz, s.center, s.width);
                if s.punct.iter().any(|(a, b)| mhz > *a + 0.01 && mhz < *b - 0.01) {
                    u = 0.0;
                }
                let p = pos2(xf.x(mhz), xf.y(Y_MIN + (s.dbm - Y_MIN) * u));
                pts.push(p);
                let idx = mesh.vertices.len() as u32;
                mesh.colored_vertex(p, fill);
                mesh.colored_vertex(pos2(p.x, floor_y), fill);
                if k > 0 {
                    mesh.add_triangle(idx - 2, idx - 1, idx);
                    mesh.add_triangle(idx - 1, idx + 1, idx);
                }
            }
            clip.add(Shape::mesh(mesh));
            clip.add(Shape::line(pts, Stroke::new(if is_hl { 2.5 } else { 2.0 }, with_alpha(base, la))));

            // label
            let lines = label_lines(s, inp.label_mode, is_hl && any_hl, inp.highlight);
            let mut job = egui::text::LayoutJob::default();
            for (li, (t, b)) in lines.iter().enumerate() {
                let m = s.members.iter().find(|m| m.bssid == *b).unwrap_or(lead);
                let c = if s.lingering { theme::LINGER_DIM } else { (inp.color_of)(m) };
                let c = if any_hl && !is_hl { with_alpha(c, 40) } else { c };
                let prefix = if li == 0 && s.collision { "\u{26a0} " } else { "" };
                job.append(
                    &format!("{prefix}{t}{}", if li + 1 < lines.len() { "\n" } else { "" }),
                    0.0,
                    egui::TextFormat { font_id: FontId::proportional(11.0), color: c, ..Default::default() },
                );
            }
            job.halign = egui::Align::Center;
            let g = painter.layout_job(job);
            let half_w = g.size().x / 2.0;
            let ax = xf.x(s.center).clamp(rect.left() + half_w + 2.0, (rect.right() - half_w - 2.0).max(rect.left() + half_w + 2.0));
            let ay = (xf.y(s.dbm) - 3.0).max(rect.top() + g.size().y + 2.0);
            let anchor = pos2(ax, ay);
            let r = Rect::from_min_size(pos2(anchor.x - half_w, anchor.y - g.size().y), g.size());
            clip.galley(pos2(anchor.x, r.top()), g, Color32::WHITE);
            labels.push((r, i));
        }

        // axis: channel ticks
        draw_channel_axis(&painter, &xf, band, plot_bottom, inp.dark);

        // interaction inside this panel
        if let Some(p) = pointer
            && rect.contains(p)
        {
            if let Some(&(_, i)) = labels.iter().rev().find(|(r, _)| r.expand(2.0).contains(p)) {
                let s = &inp.shapes[i];
                hover_text = Some(
                    s.members
                        .iter()
                        .map(|m| format!("{} \u{b7} {} \u{b7} {} dBm \u{b7} {}", m.display_ssid(), m.bssid, m.dbm(), m.security.label))
                        .collect::<Vec<_>>()
                        .join("\n"),
                );
                if resp.clicked() {
                    clicked_label = true;
                    let ids = s.bssids();
                    let already = ids.iter().all(|b| inp.highlight.contains(b)) && inp.highlight.len() == ids.len();
                    event = Some(if already { GraphEvent::Clear } else { GraphEvent::Highlight(ids) });
                }
            } else {
                let mhz = xf.mhz(p.x);
                if let Some((ch, f)) = band
                    .channels()
                    .into_iter()
                    .filter_map(|c| band.chan_freq(c).map(|f| (c, f as f64)))
                    .min_by(|a, b| (a.1 - mhz).abs().partial_cmp(&(b.1 - mhz).abs()).unwrap())
                    .filter(|(_, f)| (f - mhz).abs() <= 25.0)
                {
                    let mut t = format!("Channel {ch} \u{b7} {f:.0} MHz");
                    if is_psc(band, ch) {
                        t.push_str(" \u{b7} PSC");
                    }
                    if is_dfs(band, ch) {
                        t.push_str(" \u{b7} DFS");
                    }
                    if let Some(cs) = inp.stats.get(&(band, ch)) {
                        t.push('\n');
                        t.push_str(&cs.summary());
                    }
                    hover_text = Some(t);
                }
            }
            // pan / zoom (x only)
            if resp.dragged() {
                let dx = resp.drag_delta().x as f64 / rect.width() as f64 * (x1 - x0);
                set_view(st, band, x0 - dx, x1 - dx);
            }
            let scroll = ui.input(|i| i.smooth_scroll_delta.y + i.smooth_scroll_delta.x);
            let zoom = ui.input(|i| i.zoom_delta()) as f64;
            let factor = if (zoom - 1.0).abs() > 1e-3 {
                1.0 / zoom
            } else if scroll.abs() > 0.1 {
                (-scroll as f64 / 300.0).exp()
            } else {
                1.0
            };
            if (factor - 1.0).abs() > 1e-4 {
                let c = xf.mhz(p.x);
                set_view(st, band, c - (c - x0) * factor, c + (x1 - c) * factor);
            }
            if resp.double_clicked() {
                st.view.insert(band, def);
            }
        }
    }

    if let Some(t) = hover_text
        && !resp.dragged()
    {
        resp.clone().on_hover_text_at_pointer(t);
    }
    if resp.clicked() && !clicked_label && any_hl {
        event = Some(GraphEvent::Clear);
    }
    event
}

fn set_view(st: &mut GraphState, band: Band, a: f64, b: f64) {
    let (d0, d1) = default_range(band);
    let span = (b - a).clamp(20.0, d1 - d0);
    let mut a = a.max(d0 - 40.0);
    if a + span > d1 + 40.0 {
        a = d1 + 40.0 - span;
    }
    st.view.insert(band, (a, a + span));
}

fn draw_channel_axis(p: &egui::Painter, xf: &Xf, band: Band, y0: f32, dark: bool) {
    let gc = graph_colors(dark);
    let chans: Vec<(u16, f64)> = band
        .channels()
        .into_iter()
        .filter(|&c| !(band == Band::G6 && c == 2))
        .filter_map(|c| band.chan_freq(c).map(|f| (c, f as f64)))
        .filter(|(_, f)| *f >= xf.x0 - 5.0 && *f <= xf.x1 + 5.0)
        .collect();
    // densest gap in px → stride (power of two ≤ 16) so labels are ≥ 30 px apart
    let min_gap = chans.windows(2).map(|w| xf.x(w[1].1) - xf.x(w[0].1)).fold(f32::INFINITY, f32::min);
    let mut stride = 1usize;
    while stride < 16 && min_gap * (stride as f32) < 30.0 {
        stride *= 2;
    }
    let font = FontId::proportional(10.5);
    for (i, &(ch, f)) in chans.iter().enumerate() {
        let show = match band {
            Band::G2_4 if stride >= 4 => matches!(ch, 1 | 6 | 11),
            Band::G6 => {
                let k = (ch as usize).saturating_sub(1) / 4; // index in the 20 MHz raster
                let psc_k = 1; // ch 5
                (k + stride - (psc_k % stride)).is_multiple_of(stride)
            }
            _ => i % stride == 0,
        };
        let x = xf.x(f);
        p.line_segment([pos2(x, y0), pos2(x, y0 + 3.0)], Stroke::new(1.0, gc.axis));
        if !show {
            continue;
        }
        let mut c = theme::unii_chan_color(band, ch);
        if band == Band::G2_4 {
            c = gc.axis;
        }
        if is_psc(band, ch) {
            c = if dark { theme::lighten(c, 0.15) } else { theme::darken(c, 0.35) };
            // faux-bold PSC labels
            p.text(pos2(x + 0.6, y0 + 4.0), Align2::CENTER_TOP, ch.to_string(), font.clone(), c);
        }
        p.text(pos2(x, y0 + 4.0), Align2::CENTER_TOP, ch.to_string(), font.clone(), c);
    }
    // DFS segment on the axis line
    if band == Band::G5 {
        p.line_segment(
            [pos2(xf.x(5250.0).max(xf.rect.left()), y0), pos2(xf.x(5730.0).min(xf.rect.right()), y0)],
            Stroke::new(2.0, DFS_AXIS),
        );
    }
    // sub-band names
    for &(lo, hi, col, name) in theme::subbands(band) {
        let a = xf.x(lo).max(xf.rect.left());
        let b = xf.x(hi).min(xf.rect.right());
        if b - a < 30.0 {
            continue;
        }
        p.text(pos2((a + b) / 2.0, y0 + 20.0), Align2::CENTER_TOP, name, FontId::proportional(10.0), col);
    }
}

pub fn empty_hint(ui: &mut Ui, text: &str) {
    let r = ui.available_rect_before_wrap();
    ui.painter().text(r.center(), Align2::CENTER_CENTER, text, FontId::proportional(14.0), ui.visuals().weak_text_color());
    ui.allocate_rect(r, Sense::hover());
}
