//! Channel planner: record what is heard while walking around, then rank
//! the channels of the target AP's band (at its current width) by how much
//! neighbour interference each would see.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::chan::{Band, band_blocks, group_key, is_dfs, is_psc, laa_derived_pair, load_twins};
use crate::model::{Bss, MacAddr};

pub const FORMAT: &str = "wavers-survey";
pub const VERSION: u32 = 1;
/// Length of an automatic segment when the user marks no locations.
pub const AUTO_SEGMENT_S: f64 = 30.0;
/// The best candidate must beat the current channel by this many points.
pub const STAY_MARGIN: f32 = 5.0;
const FLOOR_DBM: f32 = -100.0;
/// Share of a wide neighbour's airtime that also occupies its secondary
/// channels (it sends wide PPDUs only when they are idle; everything else,
/// including beacons and control frames, stays on its primary 20 MHz).
pub const SECONDARY_WEIGHT: f64 = 0.5;

fn mw(dbm: f32) -> f64 {
    10f64.powf(dbm as f64 / 10.0)
}
fn dbm(mw: f64) -> f32 {
    if mw <= 0.0 { FLOOR_DBM } else { ((10.0 * mw.log10()) as f32).max(FLOOR_DBM) }
}

/// What we keep about each BSS heard in the target's band.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Neighbor {
    pub ssid: String,
    pub channel: u16,
    pub width_mhz: u16,
    pub center_mhz: f32,
    pub util_pct: Option<u8>,
    pub group_key: MacAddr,
    pub mld_mac: Option<MacAddr>,
    pub manufacturer: String,
}

impl Neighbor {
    fn of(b: &Bss) -> Self {
        Neighbor {
            ssid: b.ssid.text(),
            channel: b.channel,
            width_mhz: b.width_mhz.max(20),
            center_mhz: b.draw_center() as f32,
            util_pct: b.chan_util_pct(),
            group_key: b.group_key(),
            mld_mac: b.mld_mac,
            manufacturer: b.manufacturer.clone(),
        }
    }
    fn block(&self) -> (f32, f32) {
        let h = self.width_mhz as f32 / 2.0;
        (self.center_mhz - h, self.center_mhz + h)
    }
    /// Its primary 20 MHz channel.
    fn primary(&self, band: Band) -> (f32, f32) {
        match band.chan_freq(self.channel) {
            Some(f) => (f as f32 - 10.0, f as f32 + 10.0),
            None => self.block(),
        }
    }
}

/// Same rule as `analysis::same_radio`, on the stored neighbour data and the
/// levels heard in one spot.
fn same_radio(am: MacAddr, a: &Neighbor, a_dbm: Option<f32>, bm: MacAddr, b: &Neighbor, b_dbm: Option<f32>) -> bool {
    a.channel == b.channel
        && a.width_mhz == b.width_mhz
        && ((a.mld_mac.is_some() && a.mld_mac == b.mld_mac)
            || a.group_key == b.group_key
            || laa_derived_pair(am, bm)
            || group_key(am) == group_key(bm)
            || matches!((a_dbm, b_dbm), (Some(x), Some(y)) if load_twins(am, bm, a.util_pct, b.util_pct, x, y)))
}

/// One place in the house (named by the user, or an automatic time segment).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Spot {
    pub name: String,
    pub auto: bool,
    pub started_s: f64,
    /// Ingests in this spot that brought fresh neighbour data.
    pub scans: u32,
    pub target_dbm: Vec<f32>,
    pub obs: BTreeMap<MacAddr, Vec<f32>>,
}

impl Spot {
    pub fn target_avg(&self) -> Option<f32> {
        (!self.target_dbm.is_empty()).then(|| self.target_dbm.iter().sum::<f32>() / self.target_dbm.len() as f32)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Survey {
    pub format: String,
    pub version: u32,
    pub target: MacAddr,
    pub target_ssid: String,
    pub band: Band,
    pub width_mhz: u16,
    pub current_channel: u16,
    pub current_center_mhz: f32,
    pub country: Option<String>,
    pub spots: Vec<Spot>,
    pub neighbors: BTreeMap<MacAddr, Neighbor>,
    #[serde(skip)]
    last_rx: HashMap<MacAddr, f64>,
    #[serde(skip)]
    last_scan_s: Option<f64>,
    #[serde(skip)]
    new_spot_pending: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum SurveyError {
    #[error("{0}")]
    Io(#[from] std::io::Error),
    #[error("not a survey file: {0}")]
    Format(String),
}

impl Survey {
    /// Start a survey for `target`. Returns `None` if its band is unknown.
    pub fn new(target: &Bss) -> Option<Self> {
        Some(Survey {
            format: FORMAT.into(),
            version: VERSION,
            target: target.bssid,
            target_ssid: target.ssid.text(),
            band: target.band?,
            width_mhz: target.width_mhz.max(20),
            current_channel: target.channel,
            current_center_mhz: target.draw_center() as f32,
            country: target.country.clone(),
            spots: Vec::new(),
            neighbors: BTreeMap::new(),
            last_rx: HashMap::new(),
            last_scan_s: None,
            new_spot_pending: false,
        })
    }

    /// Start a new named location; later observations belong to it.
    pub fn mark_spot(&mut self, name: &str, now_s: f64) {
        if self.spots.last().is_some_and(|s| s.auto && s.scans == 0) {
            self.spots.pop();
        }
        let name = if name.trim().is_empty() {
            format!("Spot {}", self.spots.iter().filter(|s| !s.auto).count() + 1)
        } else {
            name.trim().to_string()
        };
        self.spots.push(Spot { name, auto: false, started_s: now_s, ..Default::default() });
        self.new_spot_pending = false;
    }

    /// Feed one scan snapshot. Only receptions newer than the last ingest are
    /// recorded, so stale scan-cache entries are not attributed to this spot.
    pub fn ingest(&mut self, aps: &[Arc<Bss>], now_s: f64) {
        let need_new = match self.spots.last() {
            None => true,
            Some(s) => self.new_spot_pending || (s.auto && now_s - s.started_s >= AUTO_SEGMENT_S),
        };
        if need_new {
            if self.spots.last().is_some_and(|s| s.auto && s.scans == 0) {
                self.spots.pop();
            }
            let n = self.spots.iter().filter(|s| s.auto).count() + 1;
            self.spots.push(Spot { name: format!("Segment {n}"), auto: true, started_s: now_s, ..Default::default() });
            self.new_spot_pending = false;
        }
        let mut fresh = false;
        let spot = self.spots.last_mut().expect("spot exists");
        for b in aps.iter().filter(|b| !b.lingering && b.band == Some(self.band)) {
            let is_target = b.bssid == self.target;
            if is_target {
                self.current_channel = b.channel;
                self.current_center_mhz = b.draw_center() as f32;
                self.width_mhz = b.width_mhz.max(20);
                // Our own association is measured continuously by the link.
                if let Some(sig) = b.link.as_ref().and_then(|l| l.signal_dbm) {
                    spot.target_dbm.push(sig as f32);
                    self.neighbors.insert(b.bssid, Neighbor::of(b));
                    continue;
                }
            }
            let level = b.dbm_exact.unwrap_or(b.dbm() as f32);
            let is_new = match b.seen_ms_ago {
                Some(ms) => {
                    let rx = now_s - ms as f64 / 1000.0;
                    let newer = self.last_rx.get(&b.bssid).is_none_or(|p| rx > p + 0.5);
                    if newer {
                        self.last_rx.insert(b.bssid, rx);
                    }
                    newer
                }
                None => true,
            };
            if !is_new {
                continue;
            }
            self.neighbors.insert(b.bssid, Neighbor::of(b));
            if is_target {
                spot.target_dbm.push(level);
            } else {
                spot.obs.entry(b.bssid).or_default().push(level);
                fresh = true;
            }
        }
        if fresh {
            spot.scans += 1;
            self.last_scan_s = Some(now_s);
        }
    }

    /// Spots that contain scan data.
    pub fn counted_spots(&self) -> impl Iterator<Item = &Spot> {
        self.spots.iter().filter(|s| s.scans > 0)
    }

    pub fn scan_count(&self) -> u32 {
        self.spots.iter().map(|s| s.scans).sum()
    }

    pub fn last_scan_s(&self) -> Option<f64> {
        self.last_scan_s
    }

    /// After loading (or pausing): the next ingest starts a fresh spot and
    /// forgets reception times from the old clock.
    pub fn resume(&mut self) {
        self.last_rx.clear();
        self.last_scan_s = None;
        self.new_spot_pending = true;
    }

    pub fn save(&self, path: &Path) -> Result<(), SurveyError> {
        crate::persist::atomic_write(path, serde_json::to_string_pretty(self).unwrap().as_bytes())?;
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Self, SurveyError> {
        let text = std::fs::read_to_string(path)?;
        let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| SurveyError::Format(e.to_string()))?;
        if v.get("format").and_then(|f| f.as_str()) != Some(FORMAT) {
            return Err(SurveyError::Format("missing or unknown \"format\"".into()));
        }
        let mut s: Survey = serde_json::from_value(v).map_err(|e| SurveyError::Format(e.to_string()))?;
        if s.version > VERSION {
            return Err(SurveyError::Format(format!("survey version {} is newer than supported", s.version)));
        }
        s.resume();
        Ok(s)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PlanOptions {
    pub allow_dfs: bool,
    /// Also consider 2.4 GHz channels other than 1 / 6 / 11.
    pub nonstandard_24: bool,
    /// Do not count other APs with the target's SSID (mesh nodes).
    pub ignore_own_ssid: bool,
}

impl Default for PlanOptions {
    fn default() -> Self {
        Self { allow_dfs: true, nonstandard_24: false, ignore_own_ssid: false }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Contributor {
    pub bssid: MacAddr,
    pub ssid: String,
    pub channel: u16,
    pub width_mhz: u16,
    /// Average weighted level over the spots where it was heard.
    pub avg_dbm: f32,
    pub spots_heard: usize,
    /// SSIDs on the same radio (including this one).
    pub ssid_count: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Candidate {
    /// Primary channels of the block.
    pub channels: Vec<u16>,
    pub lo_mhz: f32,
    pub hi_mhz: f32,
    /// Quietest 20 MHz primary inside a wide block.
    pub primary_hint: u16,
    /// 0 (unusable) … 100 (clean).
    pub score: f32,
    pub avg_dbm: f32,
    pub worst_dbm: f32,
    pub worst_spot: Option<String>,
    pub per_spot_dbm: Vec<f32>,
    pub contributors: Vec<Contributor>,
    pub dfs: bool,
    pub psc: bool,
    pub current: bool,
}

impl Candidate {
    pub fn label(&self) -> String {
        match (self.channels.first(), self.channels.last()) {
            (Some(a), Some(b)) if a != b => format!("{a}\u{2013}{b}"),
            (Some(a), _) => a.to_string(),
            _ => "?".into(),
        }
    }
    pub fn center_mhz(&self) -> f32 {
        (self.lo_mhz + self.hi_mhz) / 2.0
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Recommendation {
    NoData,
    /// Index of the current channel's candidate.
    Stay {
        current: usize,
    },
    Move {
        to: usize,
        from: Option<usize>,
        gain_db: Option<f32>,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub struct Plan {
    /// Best first.
    pub candidates: Vec<Candidate>,
    pub spot_names: Vec<String>,
    pub recommendation: Recommendation,
}

impl Plan {
    pub fn current(&self) -> Option<&Candidate> {
        self.candidates.iter().find(|c| c.current)
    }

    /// One-paragraph recommendation.
    pub fn summary(&self, width_mhz: u16) -> String {
        let top = |c: &Candidate| {
            let v: Vec<String> = c
                .contributors
                .iter()
                .take(2)
                .map(|x| format!("{} ({:.0} dBm)", if x.ssid.is_empty() { "<hidden>" } else { &x.ssid }, x.avg_dbm))
                .collect();
            if v.is_empty() { "no neighbours heard on it".to_string() } else { format!("mainly {}", v.join(", ")) }
        };
        let primary = |c: &Candidate| if c.channels.len() > 1 { format!(", primary ch {}", c.primary_hint) } else { String::new() };
        match &self.recommendation {
            Recommendation::NoData => "No scan data yet. Start recording and walk through the places where you use Wi-Fi.".into(),
            Recommendation::Stay { current } => {
                let c = &self.candidates[*current];
                let best = &self.candidates[0];
                if best.current {
                    format!(
                        "Stay on channel {} ({width_mhz} MHz): it is the quietest option (score {:.0}; {}).",
                        c.label(),
                        c.score,
                        top(c)
                    )
                } else {
                    format!(
                        "Stay on channel {} ({width_mhz} MHz, score {:.0}). Channel {} scores {:.0}, which is not enough of a gain to be worth a change.",
                        c.label(),
                        c.score,
                        best.label(),
                        best.score
                    )
                }
            }
            Recommendation::Move { to, from, gain_db } => {
                let b = &self.candidates[*to];
                let dfs = if b.dfs { " Note: this is a DFS channel (radar detection may delay or interrupt it)." } else { "" };
                match from.map(|i| &self.candidates[i]) {
                    Some(cur) => format!(
                        "Move to channel {} ({width_mhz} MHz{}): score {:.0} vs {:.0} on the current channel {}, about {:.0} dB less interference. Current channel: {}. New channel: {}.{dfs}",
                        b.label(),
                        primary(b),
                        b.score,
                        cur.score,
                        cur.label(),
                        gain_db.unwrap_or(0.0),
                        top(cur),
                        top(b)
                    ),
                    None => format!("Best channel: {} ({width_mhz} MHz{}), score {:.0}; {}.{dfs}", b.label(), primary(b), b.score, top(b)),
                }
            }
        }
    }
}

/// Candidate blocks `(primary channels, lo MHz, hi MHz)` for a band and width.
pub fn candidate_blocks(band: Band, width: u16, opts: &PlanOptions, country: Option<&str>) -> Vec<(Vec<u16>, f32, f32)> {
    let f = |c: u16| band.chan_freq(c).unwrap_or(0) as f32;
    let mut out: Vec<(Vec<u16>, f32, f32)> = Vec::new();
    match (band, width) {
        (Band::G2_4, 0..=20) => {
            let max = if opts.nonstandard_24 && country.is_some_and(|c| !matches!(c, "US" | "CA")) { 13 } else { 11 };
            let list: Vec<u16> = if opts.nonstandard_24 { (1..=max).collect() } else { vec![1, 6, 11] };
            out.extend(list.into_iter().map(|c| (vec![c], f(c) - 10.0, f(c) + 10.0)));
        }
        (Band::G2_4, _) => {
            // The practical 40 MHz pairs: 1+5, 6+10, 7+11.
            for (a, b) in [(1u16, 5u16), (6, 10), (7, 11)] {
                out.push(((a..=b).collect(), f(a) - 10.0, f(b) + 10.0));
            }
        }
        (_, 0..=20) => {
            for c in band.channels() {
                if (band == Band::G5 && c > 165) || (band == Band::G6 && c == 2) {
                    continue;
                }
                out.push((vec![c], f(c) - 10.0, f(c) + 10.0));
            }
        }
        _ => {
            for (_, chans) in band_blocks(band, width) {
                if band == Band::G5 && chans.iter().any(|&c| c > 165) {
                    continue;
                }
                let (a, b) = (chans[0], chans[chans.len() - 1]);
                out.push((chans, f(a) - 10.0, f(b) + 10.0));
            }
        }
    }
    if !opts.allow_dfs {
        out.retain(|(ch, _, _)| !ch.iter().any(|&c| is_dfs(band, c)));
    }
    out
}

struct Radio {
    lead: MacAddr,
    level_dbm: f32,
    weight: f64,
    block: (f32, f32),
    primary: (f32, f32),
    ssids: usize,
}

/// How much of a radio's airtime lands in `[lo, hi]`.
///
/// Beacon RSSI is measured on the neighbour's 20 MHz primary, which is also
/// the per-20 MHz level of its wide transmissions, so no width scaling.
/// - Overlapping its primary (fully or partly) counts in full: all of its
///   traffic is there, and a partly overlapping neighbour cannot even share
///   airtime politely because its frames cannot be decoded.
/// - Overlapping only its secondary channels counts `SECONDARY_WEIGHT`.
fn overlap_factor(r: &Radio, lo: f32, hi: f32) -> f64 {
    let ov = |b: (f32, f32)| b.1.min(hi) - b.0.max(lo) > 0.0;
    if ov(r.primary) {
        1.0
    } else if ov(r.block) {
        SECONDARY_WEIGHT
    } else {
        0.0
    }
}

fn spot_radios(s: &Survey, spot: &Spot, opts: &PlanOptions) -> Vec<Radio> {
    let target_info = s.neighbors.get(&s.target);
    let mut heard: Vec<(MacAddr, &Neighbor, f32)> = spot
        .obs
        .iter()
        .filter_map(|(m, v)| {
            let n = s.neighbors.get(m)?;
            let level = v.iter().sum::<f32>() / v.len() as f32;
            if *m == s.target || target_info.is_some_and(|t| same_radio(s.target, t, spot.target_avg(), *m, n, Some(level))) {
                return None;
            }
            if opts.ignore_own_ssid && !s.target_ssid.is_empty() && n.ssid == s.target_ssid {
                return None;
            }
            Some((*m, n, level))
        })
        .collect();
    heard.sort_by(|a, b| b.2.partial_cmp(&a.2).unwrap_or(std::cmp::Ordering::Equal).then(a.0.cmp(&b.0)));
    let mut radios: Vec<(Radio, &Neighbor)> = Vec::new();
    for (m, n, level) in heard {
        if let Some((r, _)) = radios.iter_mut().find(|(r, rn)| same_radio(r.lead, rn, Some(r.level_dbm), m, n, Some(level))) {
            r.ssids += 1;
            if let Some(u) = n.util_pct {
                r.weight = r.weight.max((u as f64 / 100.0).clamp(0.1, 1.0));
            }
            continue;
        }
        let weight = n.util_pct.map_or(0.5, |u| (u as f64 / 100.0).clamp(0.1, 1.0));
        radios.push((Radio { lead: m, level_dbm: level, weight, block: n.block(), primary: n.primary(s.band), ssids: 1 }, n));
    }
    radios.into_iter().map(|(r, _)| r).collect()
}

fn score_of(d: f32) -> f32 {
    ((-45.0 - d) / 50.0).clamp(0.0, 1.0) * 100.0
}

pub fn plan(s: &Survey, opts: &PlanOptions) -> Plan {
    let spots: Vec<&Spot> = s.counted_spots().collect();
    let per_spot: Vec<Vec<Radio>> = spots.iter().map(|sp| spot_radios(s, sp, opts)).collect();
    let mut blocks = candidate_blocks(s.band, s.width_mhz, opts, s.country.as_deref());
    // Always rank the channel the AP is on now, even if it is non-standard.
    let is_current = |ch: &[u16], lo: f32, hi: f32| {
        if ch.len() == 1 {
            ch[0] == s.current_channel
        } else {
            ch.contains(&s.current_channel) && ((lo + hi) / 2.0 - s.current_center_mhz).abs() < 6.0
        }
    };
    if !blocks.iter().any(|(c, lo, hi)| is_current(c, *lo, *hi)) && s.current_channel > 0 {
        let h = s.width_mhz as f32 / 2.0;
        let (lo, hi) = (s.current_center_mhz - h, s.current_center_mhz + h);
        let chans: Vec<u16> = s
            .band
            .channels()
            .into_iter()
            .filter(|&c| s.band.chan_freq(c).is_some_and(|f| f as f32 >= lo + 9.0 && f as f32 <= hi - 9.0))
            .collect();
        blocks.push((if chans.is_empty() { vec![s.current_channel] } else { chans }, lo, hi));
    }
    let level =
        |radios: &[Radio], lo: f32, hi: f32| -> f64 { radios.iter().map(|r| mw(r.level_dbm) * r.weight * overlap_factor(r, lo, hi)).sum() };
    let n = spots.len().max(1) as f64;

    let mut candidates: Vec<Candidate> = blocks
        .into_iter()
        .map(|(channels, lo, hi)| {
            let per_mw: Vec<f64> = per_spot.iter().map(|r| level(r, lo, hi)).collect();
            let per_spot_dbm: Vec<f32> = per_mw.iter().map(|&m| dbm(m)).collect();
            let avg_dbm = dbm(per_mw.iter().sum::<f64>() / n);
            let (worst_i, worst_dbm) = per_spot_dbm
                .iter()
                .copied()
                .enumerate()
                .fold((None, FLOOR_DBM), |(wi, wd), (i, d)| if d > wd { (Some(i), d) } else { (wi, wd) });
            // contributors
            let mut acc: BTreeMap<MacAddr, (f64, usize, usize)> = BTreeMap::new();
            for radios in &per_spot {
                for r in radios {
                    let m = mw(r.level_dbm) * r.weight * overlap_factor(r, lo, hi);
                    if m > 0.0 {
                        let e = acc.entry(r.lead).or_insert((0.0, 0, 0));
                        e.0 += m;
                        e.1 += 1;
                        e.2 = e.2.max(r.ssids);
                    }
                }
            }
            let mut contributors: Vec<Contributor> = acc
                .into_iter()
                .filter_map(|(m, (sum, heard, ssids))| {
                    // Below the floor once averaged over all spots: not worth naming.
                    if dbm(sum / n) <= FLOOR_DBM + 0.5 {
                        return None;
                    }
                    let nb = s.neighbors.get(&m)?;
                    Some(Contributor {
                        bssid: m,
                        ssid: nb.ssid.clone(),
                        channel: nb.channel,
                        width_mhz: nb.width_mhz,
                        avg_dbm: dbm(sum / n),
                        spots_heard: heard,
                        ssid_count: ssids,
                    })
                })
                .collect();
            contributors.sort_by(|a, b| b.avg_dbm.partial_cmp(&a.avg_dbm).unwrap_or(std::cmp::Ordering::Equal).then(a.bssid.cmp(&b.bssid)));
            // quietest 20 MHz primary
            let primary_hint = channels
                .iter()
                .copied()
                .map(|c| {
                    let f = s.band.chan_freq(c).unwrap_or(0) as f32;
                    let m: f64 = per_spot.iter().map(|r| level(r, f - 10.0, f + 10.0)).sum();
                    (c, m)
                })
                .min_by(|a, b| {
                    a.1.partial_cmp(&b.1)
                        .unwrap_or(std::cmp::Ordering::Equal)
                        .then(is_psc(s.band, b.0).cmp(&is_psc(s.band, a.0)))
                        .then(a.0.cmp(&b.0))
                })
                .map_or(channels[0], |x| x.0);
            Candidate {
                dfs: channels.iter().any(|&c| is_dfs(s.band, c)),
                psc: channels.iter().any(|&c| is_psc(s.band, c)),
                current: is_current(&channels, lo, hi),
                score: 0.7 * score_of(avg_dbm) + 0.3 * score_of(worst_dbm),
                channels,
                lo_mhz: lo,
                hi_mhz: hi,
                primary_hint,
                avg_dbm,
                worst_dbm,
                worst_spot: worst_i.map(|i| spots[i].name.clone()),
                per_spot_dbm,
                contributors,
            }
        })
        .collect();
    candidates.sort_by(|a, b| {
        ((b.score * 10.0).round() as i32)
            .cmp(&((a.score * 10.0).round() as i32))
            .then(a.dfs.cmp(&b.dfs))
            .then(b.psc.cmp(&a.psc))
            .then(b.current.cmp(&a.current))
            .then(a.channels[0].cmp(&b.channels[0]))
    });
    let cur = candidates.iter().position(|c| c.current);
    let recommendation = if spots.is_empty() || candidates.is_empty() {
        Recommendation::NoData
    } else {
        match cur {
            Some(i) if candidates[0].score - candidates[i].score < STAY_MARGIN => Recommendation::Stay { current: i },
            Some(i) => Recommendation::Move { to: 0, from: Some(i), gain_db: Some(candidates[i].avg_dbm - candidates[0].avg_dbm) },
            None => Recommendation::Move { to: 0, from: None, gain_db: None },
        }
    };
    Plan { candidates, spot_names: spots.iter().map(|s| s.name.clone()).collect(), recommendation }
}

/// Ranking from a single snapshot (shown before a walk is recorded).
pub fn plan_live(aps: &[Arc<Bss>], target: MacAddr, opts: &PlanOptions) -> Option<Plan> {
    let t = aps.iter().find(|b| b.bssid == target)?;
    let mut s = Survey::new(t)?;
    s.mark_spot("Here, now", 0.0);
    s.ingest(aps, 0.0);
    // A lone snapshot still counts even when nothing else was heard.
    if let Some(sp) = s.spots.last_mut() {
        sp.scans = sp.scans.max(1);
    }
    Some(plan(&s, opts))
}
