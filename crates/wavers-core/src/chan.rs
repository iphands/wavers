//! Channel / frequency maths, bonded-block tables, signal mapping and
//! BSSID grouping rules (port of WaveScope core_base.py).

use serde::{Deserialize, Serialize};

use crate::model::MacAddr;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Band {
    #[serde(rename = "2.4 GHz")]
    G2_4,
    #[serde(rename = "5 GHz")]
    G5,
    #[serde(rename = "6 GHz")]
    G6,
}

impl Band {
    pub const ALL: [Band; 3] = [Band::G2_4, Band::G5, Band::G6];

    pub fn from_freq(f: u32) -> Option<Band> {
        match f {
            2400..=2499 => Some(Band::G2_4),
            5000..=5899 => Some(Band::G5),
            5925..=7125 => Some(Band::G6),
            _ => None,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Band::G2_4 => "2.4 GHz",
            Band::G5 => "5 GHz",
            Band::G6 => "6 GHz",
        }
    }

    /// Centre frequency of primary 20 MHz channel `ch` in this band.
    pub fn chan_freq(&self, ch: u16) -> Option<u32> {
        let ch = ch as u32;
        match self {
            Band::G2_4 => match ch {
                1..=13 => Some(2407 + 5 * ch),
                14 => Some(2484),
                _ => None,
            },
            Band::G5 => CH5.contains(&(ch as u16)).then_some(5000 + 5 * ch),
            Band::G6 => match ch {
                2 => Some(5935),
                1..=233 if ch % 4 == 1 => Some(5950 + 5 * ch),
                _ => None,
            },
        }
    }

    /// All primary 20 MHz channels of the band, ascending.
    pub fn channels(&self) -> Vec<u16> {
        match self {
            Band::G2_4 => (1..=14).collect(),
            Band::G5 => CH5.to_vec(),
            Band::G6 => std::iter::once(2).chain((1..=233).step_by(4)).collect::<Vec<_>>().tap_sort(),
        }
    }

    /// Any channel *index* (primary or bonded-block centre) to MHz
    /// (IEEE 802.11-2020 §E.1).
    pub fn index_freq(&self, idx: u16) -> Option<u32> {
        let i = idx as u32;
        match self {
            Band::G2_4 => match i {
                1..=13 => Some(2407 + 5 * i),
                14 => Some(2484),
                _ => None,
            },
            Band::G5 => (32..=181).contains(&i).then_some(5000 + 5 * i),
            Band::G6 => match i {
                2 => Some(5935),
                1..=233 => Some(5950 + 5 * i),
                _ => None,
            },
        }
    }
}

trait TapSort {
    fn tap_sort(self) -> Self;
}
impl TapSort for Vec<u16> {
    fn tap_sort(mut self) -> Self {
        self.sort_unstable();
        self
    }
}

pub const CH5: [u16; 28] =
    [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165, 169, 173, 177];

/// Primary channel from a centre frequency (0 if unrecognised).
pub fn freq_to_chan(f: u32) -> u16 {
    (match f {
        2412..=2472 => (f - 2407) / 5,
        2484 => 14,
        5160..=5885 => (f - 5000) / 5,
        5935 => 2,
        5955..=7115 => (f - 5950) / 5,
        _ => 0,
    }) as u16
}

pub fn is_psc(band: Band, ch: u16) -> bool {
    band == Band::G6 && (5..=229).contains(&ch) && (ch - 5).is_multiple_of(16)
}

pub fn is_dfs(band: Band, ch: u16) -> bool {
    band == Band::G5 && ((52..=64).contains(&ch) || (100..=144).contains(&ch)) && ch.is_multiple_of(4)
}

fn block(center: u16, bw: u16) -> (u16, Vec<u16>) {
    let n = bw / 20;
    let first = center - 2 * (n - 1);
    (center, (0..n).map(|i| first + 4 * i).collect())
}

/// Standard bonded blocks `(centre channel index, primary channels)` for a width.
pub fn band_blocks(band: Band, bw: u16) -> Vec<(u16, Vec<u16>)> {
    let centres: Vec<u16> = match (band, bw) {
        (Band::G5, 40) => vec![38, 46, 54, 62, 102, 110, 118, 126, 134, 142, 151, 159, 167, 175],
        (Band::G5, 80) => vec![42, 58, 106, 122, 138, 155, 171],
        (Band::G5, 160) => vec![50, 114, 163],
        (Band::G6, 40) => (3..=227).step_by(8).collect(),
        (Band::G6, 80) => (7..=215).step_by(16).collect(),
        (Band::G6, 160) => (15..=207).step_by(32).collect(),
        // 320-1 first so it wins when CCFS is unknown; 320-2 covers 193-221.
        (Band::G6, 320) => vec![31, 95, 159, 63, 127, 191],
        _ => vec![],
    };
    centres.into_iter().map(|c| block(c, bw)).collect()
}

/// `(centre MHz, primary channels)` of the block an AP occupies.
///
/// 1. `center_mhz` decoded from the Operation elements, if the primary lies
///    inside that block; 2. the standard 5/6 GHz block table; 3. the primary alone.
pub fn bonded_block(band: Band, primary: u16, bw_mhz: u16, center_mhz: Option<u32>) -> (u32, Vec<u16>) {
    let Some(pf) = band.chan_freq(primary) else {
        return (0, if primary > 0 { vec![primary] } else { vec![] });
    };
    if bw_mhz <= 20 {
        return (pf, vec![primary]);
    }
    let half = bw_mhz as f64 / 2.0;
    if let Some(cf) = center_mhz.filter(|&c| c > 0)
        && ((pf as f64) - cf as f64).abs() < half
    {
        let chans: Vec<u16> = band
            .channels()
            .into_iter()
            .filter(|&c| band.chan_freq(c).is_some_and(|f| (f as f64 - cf as f64).abs() <= half - 10.0))
            .collect();
        if chans.contains(&primary) {
            return (cf, chans);
        }
    }
    for (c, chans) in band_blocks(band, bw_mhz) {
        if chans.contains(&primary) {
            return (band.index_freq(c).unwrap_or(pf), chans);
        }
    }
    (pf, vec![primary])
}

/// `(lo, hi)` MHz ranges of EHT-punctured 20 MHz subchannels.
pub fn punctured_subchannels(center_mhz: f64, bw_mhz: u16, bitmap: u16) -> Vec<(f64, f64)> {
    if bitmap == 0 || bw_mhz < 80 {
        return vec![];
    }
    let lo = center_mhz - bw_mhz as f64 / 2.0;
    (0..(bw_mhz / 20).min(16)).filter(|i| bitmap & (1 << i) != 0).map(|i| (lo + 20.0 * i as f64, lo + 20.0 * (i + 1) as f64)).collect()
}

// ------------------------------------------------------------------ signal

pub const DBM_EXCELLENT: f32 = -50.0;
pub const DBM_GOOD: f32 = -60.0;
pub const DBM_FAIR: f32 = -70.0;
pub const DBM_WEAK: f32 = -80.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignalZone {
    Excellent,
    Good,
    Fair,
    Weak,
    Poor,
}

pub fn signal_zone(dbm: f32) -> SignalZone {
    if dbm >= DBM_EXCELLENT {
        SignalZone::Excellent
    } else if dbm >= DBM_GOOD {
        SignalZone::Good
    } else if dbm >= DBM_FAIR {
        SignalZone::Fair
    } else if dbm >= DBM_WEAK {
        SignalZone::Weak
    } else {
        SignalZone::Poor
    }
}

/// NetworkManager's 0-100 quality for an RSSI (nm_wifi_utils_level_to_quality).
pub fn dbm_to_quality(dbm: f32) -> u8 {
    let c = dbm.clamp(-100.0, -40.0);
    (100 - ((c + 40.0).abs() * 100.0 / 60.0) as i32).clamp(0, 100) as u8
}

/// Inverse of [`dbm_to_quality`].
pub fn quality_to_dbm(q: u8) -> i32 {
    let q = q.min(100) as f64;
    (-40.0 - (100.0 - q) * 0.6).round() as i32
}

// ------------------------------------------------------------------ grouping

/// AP-group key: U/L bit cleared in the first octet, low nibble of the last
/// octet masked (vendors allocate 16-address BSSID blocks per radio).
pub fn group_key(mac: MacAddr) -> MacAddr {
    let mut o = mac.0;
    o[0] &= 0xfd;
    o[5] &= 0xf0;
    MacAddr(o)
}

/// One BSSID derived from the other by the "locally administered first
/// octet" scheme: ≥1 LAA, octets 2-5 equal, high nibble of octet 6 equal.
pub fn laa_derived_pair(a: MacAddr, b: MacAddr) -> bool {
    let (x, y) = (a.0, b.0);
    if x == y || (x[0] | y[0]) & 0x02 == 0 {
        return false;
    }
    x[1..5] == y[1..5] && (x[5] & 0xf0) == (y[5] & 0xf0)
}

/// Virtual BSSs of one radio report identical BSS Load and are received at
/// the same level, even when the vendor's BSSID scheme defeats the address
/// rules above (e.g. d0:21:f9:58:bc:6c / d2:21:f9:28:bc:6c / d2:21:f9:18:bc:6c).
/// Requires the same OUI (ignoring the U/L bit), an advertised and equal
/// channel utilisation, and RSSI within 2 dB.
pub fn load_twins(a: MacAddr, b: MacAddr, a_util: Option<u8>, b_util: Option<u8>, a_dbm: f32, b_dbm: f32) -> bool {
    let oui = |m: MacAddr| [m.0[0] & 0xfd, m.0[1], m.0[2]];
    a != b && oui(a) == oui(b) && a_util.is_some() && a_util == b_util && (a_dbm - b_dbm).abs() <= 2.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn band_aware_channels() {
        assert_eq!(Band::G2_4.chan_freq(1), Some(2412));
        assert_eq!(Band::G6.chan_freq(1), Some(5955));
        assert_eq!(Band::G5.chan_freq(149), Some(5745));
        assert_eq!(Band::G6.chan_freq(149), Some(6695));
        assert_eq!(freq_to_chan(5935), 2);
        assert_eq!(freq_to_chan(6135), 37);
        assert!(is_psc(Band::G6, 37) && !is_psc(Band::G6, 33));
        assert!(is_dfs(Band::G5, 100) && !is_dfs(Band::G5, 149));
    }

    #[test]
    #[allow(clippy::type_complexity)]
    fn bonded_blocks() {
        let cases: &[(Band, u16, u16, Option<u32>, u32, u16, u16)] = &[
            (Band::G5, 149, 80, None, 5775, 149, 161),
            (Band::G5, 36, 160, None, 5250, 36, 64),
            (Band::G6, 37, 80, None, 6145, 33, 45),
            (Band::G6, 37, 320, None, 6105, 1, 61),
            (Band::G6, 37, 320, Some(6265), 6265, 33, 93),
            (Band::G6, 197, 320, None, 6905, 161, 221),
            (Band::G2_4, 6, 40, Some(2447), 2447, 6, 10),
        ];
        for &(band, ch, bw, cf, centre, first, last) in cases {
            let (c, chans) = bonded_block(band, ch, bw, cf);
            assert_eq!((c, chans[0], *chans.last().unwrap()), (centre, first, last), "{band:?} {ch} {bw}");
        }
    }

    #[test]
    fn quality_roundtrip() {
        assert_eq!(quality_to_dbm(100), -40);
        assert_eq!(quality_to_dbm(0), -100);
        assert_eq!(dbm_to_quality(-40.0), 100);
        assert_eq!(dbm_to_quality(-100.0), 0);
        for q in 0..=100u8 {
            assert!((dbm_to_quality(quality_to_dbm(q) as f32) as i32 - q as i32).abs() <= 1);
        }
    }

    #[test]
    fn laa_rule() {
        let m = |s: &str| s.parse::<MacAddr>().unwrap();
        assert!(laa_derived_pair(m("84:78:48:EA:44:D7"), m("8A:78:48:EA:44:D7")));
        assert!(laa_derived_pair(m("54:B7:BD:F9:AB:9D"), m("6A:B7:BD:F9:AB:99")));
        assert!(!laa_derived_pair(m("74:11:B2:C7:22:40"), m("74:11:B2:C7:22:50")));
        assert_eq!(group_key(m("5E:22:8B:01:02:37")), m("5C:22:8B:01:02:30"));
        assert!(load_twins(m("d0:21:f9:58:bc:6c"), m("d2:21:f9:18:bc:6c"), Some(48), Some(48), -74.0, -75.0));
        assert!(!load_twins(m("d0:21:f9:58:bc:6c"), m("d2:21:f9:18:bc:6c"), None, None, -74.0, -74.0));
        assert!(!load_twins(m("d0:21:f9:58:bc:6c"), m("d2:21:f9:18:bc:6c"), Some(48), Some(49), -74.0, -74.0));
        assert!(!load_twins(m("d0:21:f9:58:bc:6c"), m("00:11:22:18:bc:6c"), Some(48), Some(48), -74.0, -74.0));
    }

    #[test]
    fn puncturing() {
        assert_eq!(punctured_subchannels(6105.0, 320, 0x0004), vec![(5985.0, 6005.0)]);
    }
}
