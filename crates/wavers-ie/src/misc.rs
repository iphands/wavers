//! Small fixed-layout elements and the Reduced Neighbor Report.

use serde::{Deserialize, Serialize};

use crate::reader::{Reader, bit};

/// Supported (1) / Extended Supported (50) rates, in 500 kbit/s units.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rates {
    pub rates: Vec<u8>,
    pub basic: Vec<u8>,
    /// BSS membership selectors (127 HT, 126 VHT, 123 SAE-H2E, 122 HE, 121 EHT …).
    pub selectors: Vec<u8>,
}

impl Rates {
    pub fn extend(&mut self, body: &[u8]) {
        for &b in body {
            let v = b & 0x7f;
            if v >= 120 {
                // Real rates never exceed 54 Mbps (108); 120+ are selectors.
                if b & 0x80 != 0 {
                    self.selectors.push(v);
                }
                continue;
            }
            if v == 0 {
                continue;
            }
            self.rates.push(v);
            if b & 0x80 != 0 {
                self.basic.push(v);
            }
        }
    }
    pub fn max_mbps(&self) -> Option<f32> {
        self.rates.iter().max().map(|&r| r as f32 / 2.0)
    }
    /// Any DSSS/CCK (802.11b) rate: 1, 2, 5.5, 11 Mbps.
    pub fn has_11b(&self) -> bool {
        self.rates.iter().any(|r| matches!(r, 2 | 4 | 11 | 22))
    }
    pub fn has_ofdm(&self) -> bool {
        self.rates.iter().any(|r| matches!(r, 12 | 18 | 24 | 36 | 48 | 72 | 96 | 108))
    }
    /// Basic rates as "6 12 24" (sorted, deduplicated, `{:g}`-style).
    pub fn basic_label(&self) -> String {
        let mut b = self.basic.clone();
        b.sort_unstable();
        b.dedup();
        b.iter().map(|&r| if r % 2 == 0 { format!("{}", r / 2) } else { format!("{}.5", r / 2) }).collect::<Vec<_>>().join(" ")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tim {
    pub dtim_count: u8,
    pub dtim_period: u8,
}

impl Tim {
    pub fn parse(body: &[u8]) -> Option<Self> {
        let mut r = Reader::new(body);
        Some(Tim { dtim_count: r.u8()?, dtim_period: r.u8()? })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BssLoad {
    pub station_count: u16,
    /// Channel utilisation, 0-255.
    pub chan_util: u8,
    pub admission_capacity: Option<u16>,
}

impl BssLoad {
    pub fn parse(body: &[u8]) -> Option<Self> {
        let mut r = Reader::new(body);
        Some(BssLoad { station_count: r.u16()?, chan_util: r.u8()?, admission_capacity: r.u16() })
    }
}

/// Mobility Domain element (54).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobilityDomain {
    pub mdid: [u8; 2],
    pub ft_over_ds: bool,
    pub resource_request: bool,
}

impl MobilityDomain {
    pub fn parse(body: &[u8]) -> Option<Self> {
        let mut r = Reader::new(body);
        let mdid = r.array::<2>()?;
        let pol = r.u8()?;
        Some(MobilityDomain { mdid, ft_over_ds: pol & 1 != 0, resource_request: pol & 2 != 0 })
    }
    /// MDID as an octet string, e.g. "a1b2".
    pub fn mdid_hex(&self) -> String {
        format!("{:02x}{:02x}", self.mdid[0], self.mdid[1])
    }
}

/// Extended Capabilities (127): raw bit string.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtCaps(pub Vec<u8>);

impl ExtCaps {
    pub fn bit(&self, n: usize) -> bool {
        bit(&self.0, n)
    }
    pub fn bss_transition(&self) -> bool {
        self.bit(19)
    }
    pub fn twt_responder(&self) -> bool {
        self.bit(77)
    }
}

/// RM Enabled Capabilities (70): raw bit string.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RmCaps(pub Vec<u8>);

impl RmCaps {
    pub fn neighbor_report(&self) -> bool {
        bit(&self.0, 1)
    }
}

/// Transmit Power Envelope (195).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tpe {
    /// 0 local EIRP, 1 local EIRP PSD, 2 regulatory client EIRP, 3 regulatory client EIRP PSD.
    pub interpretation: u8,
    pub category: u8,
    /// Values in 0.5 dB units (EIRP: dBm per 20/40/80/160 MHz; PSD: dBm/MHz).
    pub values: Vec<i8>,
}

impl Tpe {
    pub fn parse(body: &[u8]) -> Option<Self> {
        let mut r = Reader::new(body);
        let info = r.u8()?;
        let count = (info & 0x07) as usize;
        let interpretation = (info >> 3) & 0x07;
        let category = (info >> 6) & 0x03;
        let n = match interpretation {
            0 | 2 => count + 1,
            // PSD: count 0 = one value for all, else 2^(count-1) values
            _ => {
                if count == 0 {
                    1
                } else {
                    1usize << (count - 1).min(4)
                }
            }
        };
        let values = r.rest().iter().take(n).map(|&b| b as i8).collect();
        Some(Tpe { interpretation, category, values })
    }

    pub fn summary_parts(&self) -> Vec<String> {
        let reg = matches!(self.interpretation, 2 | 3);
        let prefix = if reg { "Reg. client " } else { "" };
        let fmt = |v: i8| {
            let x = v as f32 / 2.0;
            if x.fract() == 0.0 { format!("{x:.0}") } else { format!("{x:.1}") }
        };
        match self.interpretation {
            0 | 2 => self.values.iter().zip([20, 40, 80, 160]).map(|(&v, bw)| format!("{prefix}{bw} MHz: {} dBm", fmt(v))).collect(),
            _ => self.values.first().map(|&v| vec![format!("{prefix}PSD: {} dBm/MHz", fmt(v))]).unwrap_or_default(),
        }
    }
}

/// One neighbour from a Reduced Neighbor Report (201).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RnrNeighbor {
    pub op_class: u8,
    pub channel: u8,
    pub bssid: Option<[u8; 6]>,
    pub short_ssid: Option<u32>,
    pub same_ssid: Option<bool>,
    pub colocated: Option<bool>,
}

/// TBTT Information length → offset of the BSS Parameters octet.
fn rnr_params_offset(len: u8) -> Option<usize> {
    match len {
        2 => Some(1),
        6 => Some(5),
        8 | 9 => Some(7),
        12 | 13 => Some(11),
        16.. => Some(11),
        _ => None,
    }
}

fn rnr_has_bssid(len: u8) -> bool {
    matches!(len, 7 | 8 | 9 | 11 | 12 | 13) || len >= 16
}

fn rnr_short_ssid_offset(len: u8) -> Option<usize> {
    match len {
        5 | 6 => Some(1),
        11..=13 | 16.. => Some(7),
        _ => None,
    }
}

/// Parse an RNR body (IEEE 802.11-2020 9.4.2.170). Entries with no field we
/// use are skipped; truncation ends parsing quietly.
pub fn parse_rnr(body: &[u8]) -> Vec<RnrNeighbor> {
    let mut out = Vec::new();
    let mut r = Reader::new(body);
    while r.remaining() >= 4 {
        let (Some(hdr0), Some(info_len), Some(op_class), Some(channel)) = (r.u8(), r.u8(), r.u8(), r.u8()) else {
            break;
        };
        let count = ((hdr0 >> 4) & 0x0f) as usize + 1;
        if info_len == 0 {
            break;
        }
        let params_off = rnr_params_offset(info_len);
        let has_bssid = rnr_has_bssid(info_len);
        let ssid_off = rnr_short_ssid_offset(info_len);
        for _ in 0..count {
            let Some(info) = r.bytes(info_len as usize) else { return out };
            if !has_bssid && params_off.is_none() {
                continue;
            }
            let mut e = RnrNeighbor { op_class, channel, bssid: None, short_ssid: None, same_ssid: None, colocated: None };
            if has_bssid {
                e.bssid = info.get(1..7).map(|b| b.try_into().unwrap());
            }
            if let Some(o) = ssid_off {
                e.short_ssid = info.get(o..o + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()));
            }
            if let Some(p) = params_off.and_then(|o| info.get(o)) {
                e.same_ssid = Some(p & 0x02 != 0);
                e.colocated = Some(p & 0x40 != 0);
            }
            out.push(e);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rates_skip_selectors_and_mark_basic() {
        let mut r = Rates::default();
        r.extend(&[0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c, 0xff]);
        assert_eq!(r.basic_label(), "6 12 24");
        assert_eq!(r.max_mbps(), Some(54.0));
        assert!(!r.has_11b());
        assert_eq!(r.selectors, vec![127]);
    }

    #[test]
    fn rnr_tbtt_lengths_5_8_12() {
        // len 13 header-equivalent: count 1 (hdr0 0x00), len 12, op class 131, ch 37
        let mut b = vec![0x00, 12, 131, 37, 0];
        b.extend([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
        b.extend([1, 2, 3, 4]);
        b.push(0x42);
        // len 8: bssid + params
        b.extend([0x00, 8, 133, 39, 0, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00]);
        // len 5: short ssid only -> skipped (no bssid, no params)
        b.extend([0x00, 5, 131, 5, 0, 9, 9, 9, 9]);
        let v = parse_rnr(&b);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].bssid, Some([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]));
        assert_eq!(v[0].short_ssid, Some(0x04030201));
        assert_eq!((v[0].same_ssid, v[0].colocated), (Some(true), Some(true)));
        assert_eq!(v[1].channel, 39);
        assert_eq!((v[1].same_ssid, v[1].colocated), (Some(false), Some(false)));
    }

    #[test]
    fn tpe_eirp() {
        let t = Tpe::parse(&[0x01, 46, 40]).unwrap();
        assert_eq!(t.summary_parts(), vec!["20 MHz: 23 dBm", "40 MHz: 20 dBm"]);
    }
}
