//! HT (45/61), VHT (191/192), HE (ext 35/36/39) and EHT (ext 106/108),
//! Multi-Link (ext 107).

use serde::{Deserialize, Serialize};

use crate::reader::{Reader, bit};

/// `(max_mcs, nss)` pairs, one per supported spatial-stream count.
pub type McsNss = Vec<(u8, u8)>;

// ---------------------------------------------------------------- HT

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HtCap {
    pub cap_info: u16,
    /// RX MCS bitmask (77 bits, first 10 octets of the Supported MCS Set).
    pub rx_mcs: [u8; 10],
}

impl HtCap {
    pub fn parse(body: &[u8]) -> Option<Self> {
        let mut r = Reader::new(body);
        let cap_info = r.u16()?;
        r.skip(1)?; // A-MPDU parameters
        let rx_mcs = r.array::<10>()?;
        Some(HtCap { cap_info, rx_mcs })
    }
    /// Supported Channel Width Set: 20/40 MHz.
    pub fn ht40(&self) -> bool {
        self.cap_info & (1 << 1) != 0
    }
    pub fn sgi20(&self) -> bool {
        self.cap_info & (1 << 5) != 0
    }
    pub fn sgi40(&self) -> bool {
        self.cap_info & (1 << 6) != 0
    }
    /// Highest supported MCS index ≤ 31 (MCS 32 is the 6 Mbps duplicate mode).
    pub fn max_mcs_index(&self) -> Option<u8> {
        (0..32u8).rev().find(|&i| bit(&self.rx_mcs, i as usize))
    }
    pub fn mcs32(&self) -> bool {
        bit(&self.rx_mcs, 32)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HtOp {
    pub primary_channel: u8,
    /// 0 none, 1 above, 3 below.
    pub secondary_offset: u8,
    /// STA Channel Width: true = any (40 MHz allowed).
    pub sta_width_any: bool,
}

impl HtOp {
    pub fn parse(body: &[u8]) -> Option<Self> {
        let mut r = Reader::new(body);
        let primary_channel = r.u8()?;
        let info = r.u8()?;
        Some(HtOp { primary_channel, secondary_offset: info & 0x03, sta_width_any: info & 0x04 != 0 })
    }
}

// ---------------------------------------------------------------- VHT

fn vht_map_pairs(map: u16) -> McsNss {
    (0..8u8)
        .filter_map(|ss| match (map >> (2 * ss)) & 3 {
            0 => Some((7, ss + 1)),
            1 => Some((8, ss + 1)),
            2 => Some((9, ss + 1)),
            _ => None,
        })
        .collect()
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VhtCap {
    pub cap_info: u32,
    pub rx_mcs_map: u16,
    pub tx_mcs_map: u16,
}

impl VhtCap {
    pub fn parse(body: &[u8]) -> Option<Self> {
        let mut r = Reader::new(body);
        let cap_info = r.u32()?;
        let rx_mcs_map = r.u16()?;
        r.skip(2)?;
        let tx_mcs_map = r.u16()?;
        Some(VhtCap { cap_info, rx_mcs_map, tx_mcs_map })
    }
    /// Supported Channel Width Set: 1 = 160, 2 = 160 and 80+80.
    pub fn supports_160(&self) -> bool {
        (self.cap_info >> 2) & 3 != 0
    }
    pub fn rx_pairs(&self) -> McsNss {
        vht_map_pairs(self.rx_mcs_map)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VhtOp {
    /// 0 = 20/40, 1 = 80/160/80+80, 2 = 160 (deprecated), 3 = 80+80 (deprecated).
    pub width: u8,
    pub ccfs0: u8,
    pub ccfs1: u8,
}

impl VhtOp {
    pub fn parse(body: &[u8]) -> Option<Self> {
        let mut r = Reader::new(body);
        Some(VhtOp { width: r.u8()?, ccfs0: r.u8()?, ccfs1: r.u8()? })
    }
}

// ---------------------------------------------------------------- HE

fn he_map_pairs(map: u16) -> McsNss {
    (0..8u8)
        .filter_map(|ss| match (map >> (2 * ss)) & 3 {
            0 => Some((7, ss + 1)),
            1 => Some((9, ss + 1)),
            2 => Some((11, ss + 1)),
            _ => None,
        })
        .collect()
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeCap {
    pub mac: [u8; 6],
    pub phy: [u8; 11],
    pub rx_le80: u16,
    pub rx_160: Option<u16>,
    pub rx_80p80: Option<u16>,
}

impl HeCap {
    pub fn parse(body: &[u8]) -> Option<Self> {
        let mut r = Reader::new(body);
        let mac = r.array::<6>()?;
        let phy = r.array::<11>()?;
        let rx_le80 = r.u16()?;
        r.skip(2)?;
        let mut c = HeCap { mac, phy, rx_le80, rx_160: None, rx_80p80: None };
        if c.width_160() {
            c.rx_160 = r.u16();
            r.skip(2);
        }
        if c.width_80p80() {
            c.rx_80p80 = r.u16();
        }
        Some(c)
    }
    /// Channel Width Set B0: 40 MHz in 2.4 GHz.
    pub fn width_40_24(&self) -> bool {
        self.phy[0] & (1 << 1) != 0
    }
    /// B1: 40 and 80 MHz in 5/6 GHz.
    pub fn width_80(&self) -> bool {
        self.phy[0] & (1 << 2) != 0
    }
    /// B2: 160 MHz in 5/6 GHz.
    pub fn width_160(&self) -> bool {
        self.phy[0] & (1 << 3) != 0
    }
    /// B3: 160/80+80 MHz in 5/6 GHz.
    pub fn width_80p80(&self) -> bool {
        self.phy[0] & (1 << 4) != 0
    }
    /// No channel-width bits at all: a 20 MHz-only device.
    pub fn twenty_only(&self) -> bool {
        self.phy[0] & 0x1e == 0
    }
    pub fn twt_requester(&self) -> bool {
        self.mac[0] & (1 << 1) != 0
    }
    pub fn twt_responder(&self) -> bool {
        self.mac[0] & (1 << 2) != 0
    }
    /// HE MAC capability B20: Broadcast TWT support.
    pub fn broadcast_twt(&self) -> bool {
        bit(&self.mac, 20)
    }
    pub fn rx_pairs_le80(&self) -> McsNss {
        he_map_pairs(self.rx_le80)
    }
    pub fn rx_pairs_160(&self) -> Option<McsNss> {
        self.rx_160.map(he_map_pairs).filter(|p| !p.is_empty())
    }
}

/// HE Operation 6 GHz Operation Information.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct He6GhzOp {
    pub primary_channel: u8,
    /// 0 = 20, 1 = 40, 2 = 80, 3 = 80+80 or 160.
    pub width: u8,
    pub duplicate_beacon: bool,
    /// Regulatory Info (4 bits, IEEE 802.11-2024 Figure 9-908).
    pub regulatory_info: u8,
    pub ccfs0: u8,
    pub ccfs1: u8,
    pub min_rate: u8,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeOp {
    pub params: u32,
    pub bss_color: u8,
    pub partial_bss_color: bool,
    pub bss_color_disabled: bool,
    pub vht_op: Option<VhtOp>,
    pub six_ghz: Option<He6GhzOp>,
}

impl HeOp {
    pub fn parse(body: &[u8]) -> Option<Self> {
        let mut r = Reader::new(body);
        let params = r.u24()?;
        let color = r.u8()?;
        r.skip(2)?; // Basic HE-MCS and NSS Set
        let mut op = HeOp {
            params,
            bss_color: color & 0x3f,
            partial_bss_color: color & 0x40 != 0,
            bss_color_disabled: color & 0x80 != 0,
            vht_op: None,
            six_ghz: None,
        };
        if params & (1 << 14) != 0 {
            op.vht_op = Some(VhtOp { width: r.u8()?, ccfs0: r.u8()?, ccfs1: r.u8()? });
        }
        if params & (1 << 15) != 0 {
            r.skip(1)?; // Max Co-Hosted BSSID Indicator
        }
        if params & (1 << 17) != 0 {
            let primary_channel = r.u8()?;
            let ctl = r.u8()?;
            op.six_ghz = Some(He6GhzOp {
                primary_channel,
                width: ctl & 0x03,
                duplicate_beacon: ctl & 0x04 != 0,
                regulatory_info: (ctl >> 3) & 0x0f,
                ccfs0: r.u8()?,
                ccfs1: r.u8()?,
                min_rate: r.u8()?,
            });
        }
        Some(op)
    }
    pub fn twt_required(&self) -> bool {
        self.params & (1 << 3) != 0
    }
}

/// 6 GHz AP power type from the 4-bit Regulatory Info (Table E-13).
pub fn six_ghz_ap_type(reg_info: u8) -> String {
    match reg_info {
        0 => "Indoor (LPI)".into(),
        1 => "Standard Power (SP)".into(),
        2 => "Very Low Power (VLP)".into(),
        3 => "Indoor Enabled".into(),
        4 => "Indoor Standard Power (deprecated encoding)".into(),
        7 => "AP role not relevant".into(),
        8 => "Indoor Standard Power".into(),
        n => format!("Reserved ({n})"),
    }
}

/// Spatial Reuse Parameter Set (ext 39).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpatialReuse {
    pub sr_control: u8,
}

impl SpatialReuse {
    pub fn parse(body: &[u8]) -> Option<Self> {
        body.first().map(|&c| SpatialReuse { sr_control: c })
    }
    /// Non-SRG OBSS-PD spatial reuse allowed (SR Control B1 clear).
    pub fn obss_pd_allowed(&self) -> bool {
        self.sr_control & 0x02 == 0
    }
}

// ---------------------------------------------------------------- EHT

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EhtCap {
    pub mac: [u8; 2],
    pub phy: [u8; 9],
    /// `(max_mcs, nss)` per bandwidth class: ≤80 (or 20-only), 160, 320.
    pub rx_le80: McsNss,
    pub rx_160: McsNss,
    pub rx_320: McsNss,
}

fn eht_triplet(b: [u8; 3]) -> McsNss {
    let mut v = Vec::new();
    for (i, mcs) in [9u8, 11, 13].iter().enumerate() {
        let nss = b[i] & 0x0f;
        if nss > 0 {
            v.push((*mcs, nss));
        }
    }
    v
}

impl EhtCap {
    /// `he` is needed to know which MCS/NSS sets are present.
    pub fn parse(body: &[u8], he: Option<&HeCap>) -> Option<Self> {
        let mut r = Reader::new(body);
        let mac = r.array::<2>()?;
        let phy = r.array::<9>()?;
        let mut c = EhtCap { mac, phy, ..Default::default() };
        let twenty_only = he.is_some_and(|h| h.twenty_only());
        if twenty_only {
            if let Some(b) = r.array::<4>() {
                for (i, mcs) in [7u8, 9, 11, 13].iter().enumerate() {
                    let nss = b[i] & 0x0f;
                    if nss > 0 {
                        c.rx_le80.push((*mcs, nss));
                    }
                }
            }
            return Some(c);
        }
        if let Some(b) = r.array::<3>() {
            c.rx_le80 = eht_triplet(b);
        }
        if he.is_some_and(|h| h.width_160())
            && let Some(b) = r.array::<3>()
        {
            c.rx_160 = eht_triplet(b);
        }
        if c.supports_320()
            && let Some(b) = r.array::<3>()
        {
            c.rx_320 = eht_triplet(b);
        }
        Some(c)
    }
    /// EHT PHY B1: 320 MHz in 6 GHz.
    pub fn supports_320(&self) -> bool {
        self.phy[0] & (1 << 1) != 0
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EhtOp {
    pub params: u8,
    /// Operating width in MHz when the EHT Operation Information is present.
    pub width_mhz: Option<u16>,
    pub ccfs0: u8,
    pub ccfs1: u8,
    /// Disabled Subchannel Bitmap (bit i = i-th 20 MHz subchannel from the bottom).
    pub punct_bitmap: Option<u16>,
}

impl EhtOp {
    pub fn parse(body: &[u8]) -> Option<Self> {
        let mut r = Reader::new(body);
        let params = r.u8()?;
        r.skip(4)?; // Basic EHT-MCS and NSS Set
        let mut op = EhtOp { params, ..Default::default() };
        if params & 0x01 != 0 {
            let ctl = r.u8()?;
            op.width_mhz = match ctl & 0x07 {
                0 => Some(20),
                1 => Some(40),
                2 => Some(80),
                3 => Some(160),
                4 => Some(320),
                _ => None,
            };
            op.ccfs0 = r.u8()?;
            op.ccfs1 = r.u8()?;
            if params & 0x02 != 0 {
                op.punct_bitmap = r.u16();
            }
        }
        Some(op)
    }
}

/// Basic Multi-Link element: we only need the MLD MAC address.
pub fn multi_link_mld_addr(body: &[u8]) -> Option<[u8; 6]> {
    let mut r = Reader::new(body);
    let ctl = r.u16()?;
    if ctl & 0x07 != 0 {
        return None; // not a Basic Multi-Link element
    }
    let common_len = r.u8()?;
    if common_len < 7 {
        return None;
    }
    r.array::<6>()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ht_mcs_index_ignores_mcs32() {
        let mut b = vec![0x62, 0x00, 0x17];
        let mut mcs = [0u8; 16];
        mcs[0] = 0xff;
        mcs[1] = 0xff;
        mcs[4] = 0x01; // MCS 32
        b.extend(mcs);
        let h = HtCap::parse(&b).unwrap();
        assert!(h.ht40() && h.sgi20() && h.sgi40());
        assert_eq!(h.max_mcs_index(), Some(15));
        assert!(h.mcs32());
    }

    #[test]
    fn vht_pairs() {
        let v = VhtCap::parse(&[0, 0, 0, 0, 0xfa, 0xff, 0, 0, 0xfa, 0xff, 0, 0]).unwrap();
        assert_eq!(v.rx_pairs(), vec![(9, 1), (9, 2)]);
    }

    #[test]
    fn he_op_6ghz_info() {
        // params: 6 GHz op info present (bit 17); color 13; 6 GHz: primary 37, ctl width 3 + reg 1, ccfs0 39, ccfs1 47
        let b = [0x00, 0x00, 0x02, 13, 0xfc, 0xff, 37, 0x03 | (1 << 3), 39, 47, 6];
        let op = HeOp::parse(&b).unwrap();
        assert_eq!(op.bss_color, 13);
        let s = op.six_ghz.unwrap();
        assert_eq!((s.primary_channel, s.width, s.regulatory_info, s.ccfs0, s.ccfs1), (37, 3, 1, 39, 47));
        assert_eq!(six_ghz_ap_type(8), "Indoor Standard Power");
    }

    #[test]
    fn eht_op_320_with_puncturing() {
        let b = [0x03, 0, 0, 0, 0, 0x04, 31, 31, 0x04, 0x00];
        let op = EhtOp::parse(&b).unwrap();
        assert_eq!(op.width_mhz, Some(320));
        assert_eq!(op.punct_bitmap, Some(0x0004));
    }

    #[test]
    fn mld_addr() {
        let b = [0xb0, 0x01, 0x0d, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0, 0, 0, 0, 0, 0];
        assert_eq!(multi_link_mld_addr(&b), Some([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]));
    }
}
