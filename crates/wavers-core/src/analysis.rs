//! Cross-BSS RF analysis: channel congestion, BSS colour collisions, radios,
//! roaming candidates (port of analysis.py).

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};

use crate::chan::Band;
use crate::model::{Bss, MacAddr};

pub const CCA_PD_THRESHOLD_DBM: i32 = -82;

/// (lo, hi) MHz of spectrum a BSS occupies.
pub fn ap_block(b: &Bss) -> (f64, f64) {
    let c = b.draw_center();
    let half = b.width_mhz.max(20) as f64 / 2.0;
    (c - half, c + half)
}

fn overlaps(a: (f64, f64), b: (f64, f64)) -> bool {
    a.0 < b.1 && b.0 < a.1
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelStats {
    pub bss_count: u32,
    pub strong_count: u32,
    pub primary_count: u32,
    pub max_util_pct: Option<u8>,
    /// 0-100 congestion heuristic.
    pub score: u8,
    pub channel: u16,
}

impl ChannelStats {
    pub fn summary(&self) -> String {
        let util = self.max_util_pct.map(|u| format!(", max reported utilization {u}%")).unwrap_or_default();
        format!(
            "Congestion {}/100 \u{2014} {} BSS overlap ({} above {CCA_PD_THRESHOLD_DBM} dBm, {} primary here){util}",
            self.score, self.bss_count, self.strong_count, self.primary_count
        )
    }
}

pub type ChannelStatsMap = BTreeMap<(Band, u16), ChannelStats>;

/// Per-20 MHz-channel congestion for every band present.
pub fn compute_channel_stats(aps: &[impl AsRef<Bss>]) -> ChannelStatsMap {
    let live: Vec<&Bss> = aps.iter().map(AsRef::as_ref).filter(|a| !a.lingering && a.band.is_some()).collect();
    let mut out = ChannelStatsMap::new();
    for band in Band::ALL {
        let band_aps: Vec<(&Bss, (f64, f64))> = live.iter().filter(|a| a.band == Some(band)).map(|a| (*a, ap_block(a))).collect();
        if band_aps.is_empty() {
            continue;
        }
        let channels: Vec<u16> = band.channels().into_iter().filter(|&c| !(band == Band::G6 && c == 2)).collect();
        for ch in channels {
            let Some(f) = band.chan_freq(ch) else { continue };
            let cb = (f as f64 - 10.0, f as f64 + 10.0);
            let mut st = ChannelStats { channel: ch, ..Default::default() };
            for (ap, blk) in &band_aps {
                if !overlaps(cb, *blk) {
                    continue;
                }
                st.bss_count += 1;
                if ap.dbm() >= CCA_PD_THRESHOLD_DBM {
                    st.strong_count += 1;
                }
                if ap.channel == ch {
                    st.primary_count += 1;
                }
                if let Some(u) = ap.chan_util_pct() {
                    st.max_util_pct = Some(st.max_util_pct.map_or(u, |m| m.max(u)));
                }
            }
            if st.bss_count == 0 {
                continue;
            }
            let occ = (20 * st.strong_count + 5 * (st.bss_count - st.strong_count)).min(100);
            st.score = match st.max_util_pct {
                Some(u) => ((occ as f64 + u as f64) / 2.0).round() as u8,
                None => occ as u8,
            };
            out.insert((band, ch), st);
        }
    }
    out
}

/// Worst channel across the 20 MHz channels an AP occupies.
pub fn ap_congestion<'a>(b: &Bss, stats: &'a ChannelStatsMap) -> Option<&'a ChannelStats> {
    let band = b.band?;
    let (_, chans) = b.block();
    let chans = if chans.is_empty() { vec![b.channel] } else { chans };
    chans.iter().filter_map(|c| stats.get(&(band, *c))).fold(None, |w: Option<&ChannelStats>, s| match w {
        Some(x) if x.score >= s.score => Some(x),
        _ => Some(s),
    })
}

/// Two BSSs are virtual APs of one physical radio.
pub fn same_radio(a: &Bss, b: &Bss) -> bool {
    a.band == b.band && a.channel == b.channel && a.width_mhz == b.width_mhz && a.related(b)
}

/// bssid → other BSSs using the same colour on overlapping spectrum.
pub fn find_bss_color_collisions(aps: &[impl AsRef<Bss>]) -> HashMap<MacAddr, Vec<MacAddr>> {
    let colored: Vec<(&Bss, (f64, f64))> = aps
        .iter()
        .map(AsRef::as_ref)
        .filter(|a| a.bss_color.is_some() && !a.bss_color_disabled && !a.lingering)
        .map(|a| (a, ap_block(a)))
        .collect();
    let mut out: HashMap<MacAddr, Vec<MacAddr>> = HashMap::new();
    for (i, (a, ba)) in colored.iter().enumerate() {
        for (b, bb) in &colored[i + 1..] {
            if a.bss_color != b.bss_color || a.band != b.band || !overlaps(*ba, *bb) || same_radio(a, b) {
                continue;
            }
            out.entry(a.bssid).or_default().push(b.bssid);
            out.entry(b.bssid).or_default().push(a.bssid);
        }
    }
    out
}

/// Group BSSs into physical radios, strongest first.
pub fn radios<'a>(aps: &[&'a Bss]) -> Vec<Vec<&'a Bss>> {
    let mut sorted: Vec<&Bss> = aps.to_vec();
    sorted.sort_by_key(|a| -a.dbm());
    let mut out: Vec<Vec<&Bss>> = Vec::new();
    for ap in sorted {
        match out.iter_mut().find(|r| same_radio(r[0], ap)) {
            Some(r) => r.push(ap),
            None => out.push(vec![ap]),
        }
    }
    out
}

/// Other BSSIDs of the connected SSID with the same security, strongest first.
pub fn roam_candidates<'a>(connected: &Bss, aps: &'a [impl AsRef<Bss>]) -> Vec<&'a Bss> {
    if connected.ssid.is_hidden() {
        return vec![];
    }
    let mut v: Vec<&Bss> = aps
        .iter()
        .map(AsRef::as_ref)
        .filter(|a| a.ssid == connected.ssid && a.bssid != connected.bssid && a.security.label == connected.security.label && !a.lingering)
        .collect();
    v.sort_by_key(|a| -a.dbm());
    v
}

pub fn mobility_domain_members(b: &Bss, aps: &[impl AsRef<Bss>]) -> usize {
    let Some(md) = &b.mobility_domain else { return 0 };
    aps.iter().map(AsRef::as_ref).filter(|a| a.mobility_domain.as_ref() == Some(md) && a.ssid == b.ssid).count()
}

impl AsRef<Bss> for Bss {
    fn as_ref(&self) -> &Bss {
        self
    }
}
