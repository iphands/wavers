//! The decoded view of one BSS, built by [`crate::derive`].

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use wavers_ie::RnrNeighbor;

use super::MacAddr;
use crate::backend::RawBss;
use crate::chan::Band;

/// SSID octets. Hidden = empty or all NUL.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Ssid(pub Vec<u8>);

impl Ssid {
    pub fn is_hidden(&self) -> bool {
        self.0.iter().all(|&b| b == 0)
    }
    /// Lossy UTF-8; empty string for hidden.
    pub fn text(&self) -> String {
        if self.is_hidden() { String::new() } else { String::from_utf8_lossy(&self.0).into_owned() }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum WifiGen {
    Wifi4,
    Wifi5,
    Wifi6,
    Wifi6E,
    Wifi7,
}

impl WifiGen {
    pub fn label(&self) -> &'static str {
        match self {
            WifiGen::Wifi4 => "WiFi 4",
            WifiGen::Wifi5 => "WiFi 5",
            WifiGen::Wifi6 => "WiFi 6",
            WifiGen::Wifi6E => "WiFi 6E",
            WifiGen::Wifi7 => "WiFi 7",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Pmf {
    Required,
    Optional,
    No,
    /// No RSN element: PMF does not apply (Open / WEP / WPA1-only).
    NotApplicable,
}

impl Pmf {
    pub fn label(&self) -> &'static str {
        match self {
            Pmf::Required => "Required",
            Pmf::Optional => "Optional",
            Pmf::No => "No",
            Pmf::NotApplicable => "N/A",
        }
    }
}

/// Decoded security configuration.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Security {
    /// iw-style AKM names from the RSNE, or the WPA1 IE when there is no RSNE.
    pub akms: Vec<String>,
    pub has_rsn: bool,
    pub has_wpa1: bool,
    /// Capability Privacy bit.
    pub privacy: bool,
    pub group_cipher: Option<String>,
    pub pairwise: Vec<String>,
    pub wpa_pairwise: Vec<String>,
    pub group_mgmt_cipher: Option<String>,
    pub rsn_capabilities: Option<u16>,
    pub override_akms: Vec<String>,
    pub rsnx: Vec<String>,
    pub pmf: Option<Pmf>,
    /// Short canonical label, e.g. "WPA2/WPA3 (PSK/SAE)".
    pub label: String,
}

/// Link statistics for our own association.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct LinkTelemetry {
    pub signal_dbm: Option<i8>,
    pub signal_avg_dbm: Option<i8>,
    pub chain_signal: Vec<i8>,
    pub chain_signal_avg: Vec<i8>,
    pub tx_bitrate_mbps: Option<f32>,
    pub rx_bitrate_mbps: Option<f32>,
    /// e.g. "HE · MCS 11 · NSS 2 · GI 0.8 µs · 80 MHz".
    pub tx_phy: String,
    pub rx_phy: String,
    pub tx_packets: Option<u32>,
    pub rx_packets: Option<u32>,
    pub tx_bytes: Option<u64>,
    pub rx_bytes: Option<u64>,
    pub tx_retries: Option<u32>,
    pub tx_failed: Option<u32>,
    pub rx_drop_misc: Option<u64>,
    pub tx_retry_rate_pct: Option<f32>,
    pub tx_fail_rate_pct: Option<f32>,
    pub inactive_ms: Option<u32>,
    pub connected_s: Option<u32>,
    pub expected_throughput_mbps: Option<f32>,
    pub beacon_loss: Option<u32>,
    pub dtim_period: Option<u8>,
    pub beacon_interval: Option<u16>,
    pub noise_dbm: Option<i8>,
    pub snr_db: Option<f32>,
    pub channel_busy_pct: Option<f32>,
    pub iface: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum VendorSource {
    #[default]
    Unknown,
    Oui,
    OuiUlCleared,
    LaaSuffixGuess,
    LaaSibling,
    Wps,
}

impl VendorSource {
    pub fn label(&self) -> &'static str {
        match self {
            VendorSource::Unknown => "Unknown",
            VendorSource::Oui => "OUI database",
            VendorSource::OuiUlCleared => "OUI database (U/L bit cleared)",
            VendorSource::LaaSuffixGuess => "OUI suffix guess (LAA)",
            VendorSource::LaaSibling => "LAA sibling OUI",
            VendorSource::Wps => "WPS / vendor IE",
        }
    }
}

/// One BSS as shown everywhere in the UI.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Bss {
    pub bssid: MacAddr,
    pub ssid: Ssid,
    pub freq_mhz: u32,
    pub band: Option<Band>,
    /// Primary 20 MHz channel.
    pub channel: u16,
    /// Operating width (MHz).
    pub width_mhz: u16,
    /// Bonded-block centre decoded from the Operation elements.
    pub center_mhz: Option<u32>,
    /// Second 80 MHz segment centre for 80+80.
    pub center2_mhz: Option<u32>,
    pub is_80p80: bool,
    pub punct_bitmap: u16,
    pub cap_max_width_mhz: Option<u16>,

    /// Calibrated RSSI in dBm (None when the driver only gives a 0-100 level).
    pub dbm_exact: Option<f32>,
    /// 0-100 NetworkManager-scale quality.
    pub quality: u8,
    pub seen_ms_ago: Option<u32>,
    pub beacon_interval_tu: Option<u16>,
    pub capability: u16,
    pub associated: bool,
    pub ibss: bool,

    pub wifi_gen: Option<WifiGen>,
    /// Generation is a band-based minimum, not decoded.
    pub gen_inferred: bool,
    pub vht_24_proprietary: bool,
    pub phy_cap_summary: String,
    pub he_eht_features: String,
    /// Theoretical max PHY rate (Mbit/s).
    pub max_rate_mbps: f32,
    /// Legacy OFDM/DSSS present only (for phy-mode display).
    pub has_ofdm_rates: bool,

    pub security: Security,
    pub owe_transition_bssid: Option<MacAddr>,
    pub owe_transition_ssid: Option<String>,

    pub ft: bool,
    pub mobility_domain: Option<String>,
    pub ft_over_ds: Option<bool>,
    pub rrm: bool,
    pub btm: bool,

    pub station_count: Option<u16>,
    pub chan_util: Option<u8>,
    pub bss_color: Option<u8>,
    pub bss_color_disabled: bool,
    pub he_6ghz_ap_type: Option<String>,

    pub country: Option<String>,
    pub country_env: Option<String>,
    pub country_power: Option<String>,
    pub tpe_summary: Option<String>,
    pub power_constraint_db: Option<u8>,
    pub tpc_tx_power_dbm: Option<i8>,
    pub cisco_tx_power_dbm: Option<i8>,
    pub ruckus_tx_power_dbm: Option<f32>,

    pub basic_rates: Option<String>,
    pub has_11b_rates: Option<bool>,
    pub dtim_period: Option<u8>,

    pub wps_manufacturer: Option<String>,
    pub ap_name: Option<String>,
    pub mld_mac: Option<MacAddr>,
    pub rnr: Vec<RnrNeighbor>,
    pub vendor_ouis: Vec<[u8; 3]>,

    pub manufacturer: String,
    pub manufacturer_source: VendorSource,

    pub iface: String,
    /// Fields come from decoded IEs (false for an IE-less kernel entry).
    pub decoded: bool,
    /// Kept for a grace period after disappearing from the scan cache.
    pub lingering: bool,
    /// BSSID of the sibling radio-level fields were borrowed from.
    pub radio_params_from: Option<MacAddr>,
    /// User label from annotations.
    pub label: Option<String>,
    /// Link telemetry if this is our association.
    pub link: Option<LinkTelemetry>,

    /// The raw kernel entry this was decoded from (sessions store it).
    #[serde(skip)]
    pub raw: Option<Arc<RawBss>>,
}

impl Bss {
    /// Rounded dBm: exact when available, otherwise from quality.
    pub fn dbm(&self) -> i32 {
        match self.dbm_exact {
            Some(d) => d.round() as i32,
            None => crate::chan::quality_to_dbm(self.quality),
        }
    }

    pub fn display_ssid(&self) -> String {
        if self.ssid.is_hidden() { format!("<hidden> ({})", self.bssid) } else { self.ssid.text() }
    }

    pub fn is_psc(&self) -> bool {
        self.band.is_some_and(|b| crate::chan::is_psc(b, self.channel))
    }

    pub fn is_dfs(&self) -> bool {
        self.band.is_some_and(|b| crate::chan::is_dfs(b, self.channel))
    }

    pub fn chan_util_pct(&self) -> Option<u8> {
        self.chan_util.map(|u| ((u as f32) / 255.0 * 100.0).round() as u8)
    }

    /// "k v r" roaming badge.
    pub fn kvr_flags(&self) -> String {
        let mut f = Vec::new();
        if self.rrm {
            f.push("k");
        }
        if self.btm {
            f.push("v");
        }
        if self.ft {
            f.push("r");
        }
        f.join(" ")
    }

    /// Compact PHY mode, e.g. "AX", "A/N", "B/G".
    pub fn phy_mode(&self) -> &'static str {
        let five = self.freq_mhz >= 5000;
        match self.wifi_gen {
            Some(WifiGen::Wifi7) => "BE",
            Some(WifiGen::Wifi6 | WifiGen::Wifi6E) => "AX",
            Some(WifiGen::Wifi5) => "AC",
            Some(WifiGen::Wifi4) => {
                if five {
                    "A/N"
                } else {
                    "B/G/N"
                }
            }
            None if self.width_mhz >= 80 => "\u{2265}AC",
            None if self.width_mhz == 40 => "\u{2265}N",
            None if five => "A",
            None if !self.has_ofdm_rates && self.has_11b_rates == Some(true) => "B",
            None => "B/G",
        }
    }

    /// (TX power dBm, source) from the most specific element available.
    pub fn power_level(&self) -> Option<(f32, &'static str)> {
        if let Some(p) = self.cisco_tx_power_dbm {
            return Some((p as f32, "Cisco IE 150"));
        }
        if let Some(p) = self.ruckus_tx_power_dbm {
            return Some((p, "Ruckus vendor IE"));
        }
        self.tpc_tx_power_dbm.map(|p| (p as f32, "802.11h TPC Report"))
    }

    /// Bonded block `(centre MHz, primary channels)`.
    pub fn block(&self) -> (u32, Vec<u16>) {
        match self.band {
            Some(b) => crate::chan::bonded_block(b, self.channel, self.width_mhz, self.center_mhz),
            None => (self.freq_mhz, vec![self.channel]),
        }
    }

    /// Centre to draw the spectrum shape at.
    pub fn draw_center(&self) -> f64 {
        let (c, _) = self.block();
        if c > 0 { c as f64 } else { self.freq_mhz as f64 }
    }

    /// e.g. "116–128" or "36".
    pub fn channel_span(&self) -> String {
        if self.channel == 0 {
            return "?".into();
        }
        let (_, chans) = self.block();
        match (chans.first(), chans.last()) {
            (Some(a), Some(b)) if chans.len() > 1 => format!("{a}\u{2013}{b}"),
            _ => self.channel.to_string(),
        }
    }

    /// AP-group key (MLD MAC if present, else the BSSID) with grouping masks.
    pub fn group_key(&self) -> MacAddr {
        crate::chan::group_key(self.mld_mac.unwrap_or(self.bssid))
    }

    /// BSSID-level evidence two BSSs belong to one physical AP.
    pub fn related(&self, o: &Bss) -> bool {
        if self.mld_mac.is_some() && self.mld_mac == o.mld_mac {
            return true;
        }
        self.group_key() == o.group_key()
            || crate::chan::laa_derived_pair(self.bssid, o.bssid)
            || (self.channel == o.channel
                && self.width_mhz == o.width_mhz
                && crate::chan::load_twins(
                    self.bssid,
                    o.bssid,
                    self.chan_util,
                    o.chan_util,
                    self.dbm_exact.unwrap_or(self.dbm() as f32),
                    o.dbm_exact.unwrap_or(o.dbm() as f32),
                ))
    }

    /// Received at about the same level (never mixes exact and estimated).
    pub fn similar_signal(&self, o: &Bss, max_db: f32) -> bool {
        match (self.dbm_exact, o.dbm_exact) {
            (Some(a), Some(b)) => (a - b).abs() <= max_db,
            _ => (self.quality as f32 - o.quality as f32).abs() <= max_db * 100.0 / 60.0,
        }
    }
}
