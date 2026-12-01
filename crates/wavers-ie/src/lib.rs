//! Panic-free IEEE 802.11 Information Element decoder.
//!
//! [`Elements::parse`] turns a raw IE blob (as found in beacons, probe
//! responses or the kernel's scan cache) into typed structs. Nothing here does
//! I/O or allocation-heavy work, and every read is bounds-checked: IEs are
//! untrusted radio input.

pub mod country;
pub mod element;
pub mod misc;
pub mod phy;
pub mod phy_rate;
pub mod reader;
pub mod rsn;
pub mod vendor;

use serde::{Deserialize, Serialize};

pub use country::Country;
pub use element::{Element, elements};
pub use misc::{BssLoad, ExtCaps, MobilityDomain, Rates, RmCaps, RnrNeighbor, Tim, Tpe};
pub use phy::{EhtCap, EhtOp, HeCap, HeOp, HtCap, HtOp, SpatialReuse, VhtCap, VhtOp};
pub use rsn::{Rsn, Rsnx};
pub use vendor::{OweTransition, Wps};

pub mod id {
    pub const SSID: u8 = 0;
    pub const SUPP_RATES: u8 = 1;
    pub const DS_PARAMS: u8 = 3;
    pub const TIM: u8 = 5;
    pub const COUNTRY: u8 = 7;
    pub const BSS_LOAD: u8 = 11;
    pub const POWER_CONSTRAINT: u8 = 32;
    pub const TPC_REPORT: u8 = 35;
    pub const HT_CAP: u8 = 45;
    pub const RSN: u8 = 48;
    pub const EXT_SUPP_RATES: u8 = 50;
    pub const MOBILITY_DOMAIN: u8 = 54;
    pub const HT_OP: u8 = 61;
    pub const RM_CAPS: u8 = 70;
    pub const EXT_CAPS: u8 = 127;
    pub const CISCO_133: u8 = 133;
    pub const CISCO_150: u8 = 150;
    pub const VHT_CAP: u8 = 191;
    pub const VHT_OP: u8 = 192;
    pub const TPE: u8 = 195;
    pub const RNR: u8 = 201;
    pub const VENDOR: u8 = 221;
    pub const RSNX: u8 = 244;
    // Extension IDs
    pub const EXT_HE_CAP: u8 = 35;
    pub const EXT_HE_OP: u8 = 36;
    pub const EXT_SPATIAL_REUSE: u8 = 39;
    pub const EXT_EHT_OP: u8 = 106;
    pub const EXT_MULTI_LINK: u8 = 107;
    pub const EXT_EHT_CAP: u8 = 108;
}

/// Proprietary data recovered from vendor elements.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct VendorExtras {
    pub ap_name: Option<String>,
    pub cisco_client_count: Option<u8>,
    pub cisco_tx_power_dbm: Option<i8>,
    pub ruckus_tx_power_dbm: Option<f32>,
    pub meraki: bool,
}

/// Every element we decode from one IE blob. Singleton elements keep the
/// first occurrence.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Elements {
    /// SSID element bytes (`Some(empty)` = hidden SSID element present).
    pub ssid: Option<Vec<u8>>,
    pub rates: Option<Rates>,
    pub ds_channel: Option<u8>,
    pub tim: Option<Tim>,
    pub country: Option<Country>,
    pub bss_load: Option<BssLoad>,
    pub power_constraint_db: Option<u8>,
    pub tpc_tx_power_dbm: Option<i8>,
    pub ht_cap: Option<HtCap>,
    pub ht_op: Option<HtOp>,
    pub rsn: Option<Rsn>,
    pub wpa: Option<Rsn>,
    pub rsn_overrides: Vec<Rsn>,
    pub rsnx: Option<Rsnx>,
    pub mobility_domain: Option<MobilityDomain>,
    pub ext_caps: Option<ExtCaps>,
    pub rm_caps: Option<RmCaps>,
    pub vht_cap: Option<VhtCap>,
    pub vht_op: Option<VhtOp>,
    pub he_cap: Option<HeCap>,
    pub he_op: Option<HeOp>,
    pub spatial_reuse: Option<SpatialReuse>,
    pub eht_cap: Option<EhtCap>,
    pub eht_op: Option<EhtOp>,
    pub mld_addr: Option<[u8; 6]>,
    pub rnr: Vec<RnrNeighbor>,
    pub tpe: Vec<Tpe>,
    pub wps: Option<Wps>,
    pub wmm: bool,
    pub owe_transition: Option<OweTransition>,
    pub vendor: VendorExtras,
    /// Distinct OUIs of all vendor-specific elements, in first-seen order.
    pub vendor_ouis: Vec<[u8; 3]>,
}

fn set_once<T>(slot: &mut Option<T>, v: Option<T>) {
    if slot.is_none() {
        *slot = v;
    }
}

impl Elements {
    pub fn parse(ies: &[u8]) -> Self {
        let mut e = Elements::default();
        let els = elements(ies);
        let mut rates: Option<Rates> = None;
        // HE caps first: EHT caps parsing depends on HE channel-width bits.
        for el in &els {
            if el.id == element::ID_EXTENSION && el.ext == Some(id::EXT_HE_CAP) {
                set_once(&mut e.he_cap, HeCap::parse(&el.body));
            }
        }
        for el in &els {
            let b: &[u8] = &el.body;
            match (el.id, el.ext) {
                (id::SSID, _) => set_once(&mut e.ssid, Some(b.to_vec())),
                (id::SUPP_RATES | id::EXT_SUPP_RATES, _) => rates.get_or_insert_with(Rates::default).extend(b),
                (id::DS_PARAMS, _) => set_once(&mut e.ds_channel, b.first().copied()),
                (id::TIM, _) => set_once(&mut e.tim, Tim::parse(b)),
                (id::COUNTRY, _) => set_once(&mut e.country, Country::parse(b)),
                (id::BSS_LOAD, _) => set_once(&mut e.bss_load, BssLoad::parse(b)),
                (id::POWER_CONSTRAINT, _) => set_once(&mut e.power_constraint_db, b.first().copied()),
                (id::TPC_REPORT, _) => {
                    let p = b.first().map(|&v| v as i8).filter(|p| (-20..=40).contains(p));
                    set_once(&mut e.tpc_tx_power_dbm, p)
                }
                (id::HT_CAP, _) => set_once(&mut e.ht_cap, HtCap::parse(b)),
                (id::HT_OP, _) => set_once(&mut e.ht_op, HtOp::parse(b)),
                (id::RSN, _) => set_once(&mut e.rsn, Rsn::parse(b)),
                (id::RSNX, _) => set_once(&mut e.rsnx, Rsnx::parse(b)),
                (id::MOBILITY_DOMAIN, _) => set_once(&mut e.mobility_domain, MobilityDomain::parse(b)),
                (id::EXT_CAPS, _) => set_once(&mut e.ext_caps, Some(ExtCaps(b.to_vec()))),
                (id::RM_CAPS, _) => set_once(&mut e.rm_caps, Some(RmCaps(b.to_vec()))),
                (id::VHT_CAP, _) => set_once(&mut e.vht_cap, VhtCap::parse(b)),
                (id::VHT_OP, _) => set_once(&mut e.vht_op, VhtOp::parse(b)),
                (id::TPE, _) => e.tpe.extend(Tpe::parse(b)),
                (id::RNR, _) => e.rnr.extend(misc::parse_rnr(b)),
                (id::CISCO_133, _) => {
                    let (name, clients) = vendor::cisco_133(b);
                    set_once(&mut e.vendor.ap_name, name);
                    set_once(&mut e.vendor.cisco_client_count, clients);
                }
                (id::CISCO_150, _) => set_once(&mut e.vendor.cisco_tx_power_dbm, vendor::cisco_150_power(b)),
                (id::VENDOR, _) => e.vendor_element(b),
                (element::ID_EXTENSION, Some(x)) => match x {
                    id::EXT_HE_OP => set_once(&mut e.he_op, HeOp::parse(b)),
                    id::EXT_SPATIAL_REUSE => set_once(&mut e.spatial_reuse, SpatialReuse::parse(b)),
                    id::EXT_EHT_CAP => set_once(&mut e.eht_cap, EhtCap::parse(b, e.he_cap.as_ref())),
                    id::EXT_EHT_OP => set_once(&mut e.eht_op, EhtOp::parse(b)),
                    id::EXT_MULTI_LINK => set_once(&mut e.mld_addr, phy::multi_link_mld_addr(b)),
                    _ => {}
                },
                _ => {}
            }
        }
        e.rates = rates;
        e
    }

    fn vendor_element(&mut self, b: &[u8]) {
        let Some(oui) = b.get(..3).map(|o| [o[0], o[1], o[2]]) else { return };
        if !self.vendor_ouis.contains(&oui) {
            self.vendor_ouis.push(oui);
        }
        let data = &b[3..];
        let kind = data.first().copied();
        let after_type = data.get(1..).unwrap_or(&[]);
        match (oui, kind) {
            (vendor::OUI_MS, Some(1)) => set_once(&mut self.wpa, Rsn::parse_wpa(after_type)),
            (vendor::OUI_MS, Some(2)) => self.wmm = true,
            (vendor::OUI_MS, Some(4)) => set_once(&mut self.wps, Some(Wps::parse(after_type))),
            (vendor::OUI_WFA, Some(0x1c)) => set_once(&mut self.owe_transition, OweTransition::parse(after_type)),
            (vendor::OUI_WFA, Some(0x29 | 0x2a)) => self.rsn_overrides.extend(Rsn::parse_override(after_type)),
            (vendor::OUI_UBIQUITI, _) => set_once(&mut self.vendor.ap_name, vendor::ubiquiti_name(data)),
            (vendor::OUI_ARUBA, _) => set_once(&mut self.vendor.ap_name, vendor::aruba_name(data)),
            (vendor::OUI_RUCKUS, _) => set_once(&mut self.vendor.ruckus_tx_power_dbm, vendor::ruckus_power(data)),
            (vendor::OUI_MERAKI, _) => self.vendor.meraki = true,
            _ => {}
        }
    }

    /// Fill every field `self` lacks from `other` (used to merge the beacon IE
    /// set into the probe-response set: TIM/DTIM only exist in beacons).
    pub fn fill_from(&mut self, other: Elements) {
        macro_rules! fill {
            ($($f:ident),*) => { $( if self.$f.is_none() { self.$f = other.$f; } )* };
        }
        fill!(
            ssid,
            rates,
            ds_channel,
            tim,
            country,
            bss_load,
            power_constraint_db,
            tpc_tx_power_dbm,
            ht_cap,
            ht_op,
            rsn,
            wpa,
            rsnx,
            mobility_domain,
            ext_caps,
            rm_caps,
            vht_cap,
            vht_op,
            he_cap,
            he_op,
            spatial_reuse,
            eht_cap,
            eht_op,
            mld_addr,
            wps,
            owe_transition
        );
        if self.rsn_overrides.is_empty() {
            self.rsn_overrides = other.rsn_overrides;
        }
        if self.rnr.is_empty() {
            self.rnr = other.rnr;
        }
        if self.tpe.is_empty() {
            self.tpe = other.tpe;
        }
        self.wmm |= other.wmm;
        let v = &mut self.vendor;
        if v.ap_name.is_none() {
            v.ap_name = other.vendor.ap_name;
        }
        v.cisco_client_count = v.cisco_client_count.or(other.vendor.cisco_client_count);
        v.cisco_tx_power_dbm = v.cisco_tx_power_dbm.or(other.vendor.cisco_tx_power_dbm);
        v.ruckus_tx_power_dbm = v.ruckus_tx_power_dbm.or(other.vendor.ruckus_tx_power_dbm);
        v.meraki |= other.vendor.meraki;
        for o in other.vendor_ouis {
            if !self.vendor_ouis.contains(&o) {
                self.vendor_ouis.push(o);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_basic_set() {
        let ies = [
            0, 4, b'h', b'o', b'm', b'e', // SSID
            1, 2, 0x8c, 0x12, // rates
            5, 4, 0, 3, 0, 0, // TIM, DTIM period 3
            221, 7, 0x00, 0x50, 0xf2, 2, 0, 1, 0, // WMM
            221, 5, 0x00, 0x18, 0x6e, 1, 2, // Meraki
        ];
        let e = Elements::parse(&ies);
        assert_eq!(e.ssid.as_deref(), Some(&b"home"[..]));
        assert_eq!(e.tim.unwrap().dtim_period, 3);
        assert!(e.wmm && e.vendor.meraki);
        assert_eq!(e.vendor_ouis.len(), 2);
    }

    #[test]
    fn fill_from_takes_beacon_only_fields() {
        let mut a = Elements::parse(&[0, 1, b'x']);
        a.fill_from(Elements::parse(&[0, 1, b'y', 5, 4, 0, 2, 0, 0]));
        assert_eq!(a.ssid.as_deref(), Some(&b"x"[..]));
        assert_eq!(a.tim.unwrap().dtim_period, 2);
    }
}
