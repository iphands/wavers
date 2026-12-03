//! Cross-BSS post-processing, sticky fields and linger (port of
//! `_post_process`, `_inherit_radio_params`, `_merge_linger` and the GUI's
//! sticky-field cache).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::model::{Bss, MacAddr, VendorSource, WifiGen};
use crate::vendor::OuiDb;

/// Vendor lookup, WPS override, generation inference, radio-parameter
/// inheritance, OWE twin links, LAA sibling vendor.
pub fn post_process(aps: &mut [Bss], oui: &OuiDb) {
    for b in aps.iter_mut() {
        let (m, src) = oui.lookup(b.bssid);
        b.manufacturer = m;
        b.manufacturer_source = src;
        if let Some(w) = b.wps_manufacturer.clone() {
            let use_wps = b.manufacturer.is_empty() || b.manufacturer_source == VendorSource::LaaSuffixGuess || b.bssid.is_local();
            if use_wps {
                b.manufacturer = w;
                b.manufacturer_source = VendorSource::Wps;
            }
        }
    }

    inherit_radio_params(aps);

    for b in aps.iter_mut() {
        if b.wifi_gen.is_none() && b.freq_mhz >= 5925 {
            b.wifi_gen = Some(WifiGen::Wifi6E);
            b.gen_inferred = true;
        }
    }

    // OWE transition: the open BSS names its twin; mirror the link.
    let idx: HashMap<MacAddr, usize> = aps.iter().enumerate().map(|(i, b)| (b.bssid, i)).collect();
    let links: Vec<(usize, MacAddr, String)> =
        aps.iter().filter_map(|b| b.owe_transition_bssid.and_then(|t| idx.get(&t).map(|&i| (i, b.bssid, b.ssid.text())))).collect();
    for (i, from, ssid) in links {
        if aps[i].owe_transition_bssid.is_none() {
            aps[i].owe_transition_bssid = Some(from);
            aps[i].owe_transition_ssid = Some(ssid);
        }
    }

    // LAA BSSIDs take the vendor of a UAA sibling with the same last 5 octets.
    let tails: HashMap<[u8; 5], String> = aps
        .iter()
        .filter(|b| !b.manufacturer.is_empty() && !b.bssid.is_local())
        .map(|b| (b.bssid.0[1..].try_into().unwrap(), b.manufacturer.clone()))
        .collect();
    for b in aps.iter_mut() {
        if b.bssid.is_local() && (b.manufacturer.is_empty() || b.manufacturer_source == VendorSource::LaaSuffixGuess) {
            let tail: [u8; 5] = b.bssid.0[1..].try_into().unwrap();
            if let Some(v) = tails.get(&tail) {
                b.manufacturer = v.clone();
                b.manufacturer_source = VendorSource::LaaSibling;
            }
        }
    }
}

/// A BSS the kernel returned without IEs borrows radio-level fields from a
/// decoded sibling on the same frequency, within 3 dB, with a related BSSID.
fn inherit_radio_params(aps: &mut [Bss]) {
    let donors: Vec<Bss> = aps.iter().filter(|a| a.decoded && a.radio_params_from.is_none()).cloned().collect();
    for ap in aps.iter_mut().filter(|a| !a.decoded && a.freq_mhz > 0) {
        let Some(s) = donors.iter().find(|d| d.freq_mhz == ap.freq_mhz && ap.similar_signal(d, 3.0) && ap.related(d)) else {
            continue;
        };
        macro_rules! fill {
            ($($f:ident),*) => { $( if ap.$f.is_none() { ap.$f = s.$f.clone(); } )* };
        }
        fill!(
            center_mhz,
            bss_color,
            he_6ghz_ap_type,
            country,
            country_env,
            country_power,
            tpe_summary,
            power_constraint_db,
            tpc_tx_power_dbm,
            chan_util,
            ap_name
        );
        if s.wifi_gen.is_some() && (ap.wifi_gen.is_none() || ap.gen_inferred) {
            ap.wifi_gen = s.wifi_gen;
            ap.gen_inferred = s.gen_inferred;
        }
        if ap.punct_bitmap == 0 {
            ap.punct_bitmap = s.punct_bitmap;
        }
        ap.is_80p80 |= s.is_80p80;
        ap.bss_color_disabled |= s.bss_color_disabled;
        if ap.phy_cap_summary.is_empty() {
            ap.phy_cap_summary = s.phy_cap_summary.clone();
        }
        if ap.he_eht_features.is_empty() {
            ap.he_eht_features = s.he_eht_features.clone();
        }
        if ap.width_mhz < s.width_mhz {
            ap.width_mhz = s.width_mhz;
        }
        if ap.max_rate_mbps == 0.0 {
            ap.max_rate_mbps = s.max_rate_mbps;
        }
        ap.radio_params_from = Some(s.bssid);
    }
}

/// Once seen, these never drop back to zero/empty for a BSSID (a probe
/// response with fewer IEs must not erase what a beacon told us).
#[derive(Default)]
pub struct StickyCache {
    m: HashMap<MacAddr, Sticky>,
}

#[derive(Clone, Default)]
struct Sticky {
    width: u16,
    rate: f32,
    wgen: Option<WifiGen>,
    wgen_inferred: bool,
    country: Option<String>,
    center: Option<u32>,
    /// Frequency the fields were learned on; a channel switch resets them.
    freq: u32,
}

impl StickyCache {
    pub fn apply(&mut self, b: &mut Bss) {
        let e = self.m.entry(b.bssid).or_default();
        if e.freq != b.freq_mhz {
            *e = Sticky { freq: b.freq_mhz, ..Default::default() };
        }
        if b.width_mhz > 20 || e.width == 0 {
            e.width = b.width_mhz;
        } else if b.width_mhz <= 20 && e.width > b.width_mhz && !b.decoded {
            b.width_mhz = e.width;
        }
        if b.max_rate_mbps > 0.0 {
            e.rate = b.max_rate_mbps;
        } else {
            b.max_rate_mbps = e.rate;
        }
        if b.wifi_gen.is_some() && !(b.gen_inferred && e.wgen.is_some() && !e.wgen_inferred) {
            e.wgen = b.wifi_gen;
            e.wgen_inferred = b.gen_inferred;
        } else if e.wgen.is_some() {
            b.wifi_gen = e.wgen;
            b.gen_inferred = e.wgen_inferred;
        }
        if b.country.is_some() {
            e.country = b.country.clone();
        } else {
            b.country = e.country.clone();
        }
        if b.center_mhz.is_some() {
            e.center = b.center_mhz;
        } else if b.width_mhz > 20 {
            b.center_mhz = e.center;
        }
    }

    pub fn retain(&mut self, keep: impl Fn(&MacAddr) -> bool) {
        self.m.retain(|k, _| keep(k));
    }
}

/// Keeps BSSs that dropped out of the scan for `linger` as ghost copies.
#[derive(Default)]
pub struct Linger {
    last: HashMap<MacAddr, (Bss, Instant)>,
}

impl Linger {
    pub fn merge(&mut self, current: &mut Vec<Bss>, now: Instant, linger: Duration) {
        for b in current.iter() {
            self.last.insert(b.bssid, (b.clone(), now));
        }
        self.last.retain(|_, (_, t)| now.duration_since(*t) <= linger);
        let present: std::collections::HashSet<MacAddr> = current.iter().map(|b| b.bssid).collect();
        for (k, (b, _)) in &self.last {
            if !present.contains(k) {
                let mut g = b.clone();
                g.lingering = true;
                g.associated = false;
                g.link = None;
                current.push(g);
            }
        }
    }

    pub fn clear(&mut self) {
        self.last.clear();
    }
}
