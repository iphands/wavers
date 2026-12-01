//! Raw kernel BSS entry + decoded elements → [`Bss`].
//!
//! Port of WaveScope's `parse_iw_scan` / `_ap_from_iw` / `_apply_iw_fields`,
//! working on typed elements instead of iw text.

use std::sync::Arc;

use wavers_ie::phy::six_ghz_ap_type;
use wavers_ie::phy_rate::{PhyFamily, best_rate, ht_rate_mbps};
use wavers_ie::{Elements, Rsn};

use crate::backend::RawBss;
use crate::chan::{Band, dbm_to_quality, freq_to_chan, quality_to_dbm};
use crate::model::{Bss, MacAddr, Pmf, Security, Ssid, VendorSource, WifiGen};

const CAP_IBSS: u16 = 1 << 1;
const CAP_PRIVACY: u16 = 1 << 4;

/// Decode the IE sets of `raw`: probe-response/latest set first, gaps filled
/// from the beacon set (which alone carries TIM/DTIM).
pub fn elements_of(raw: &RawBss) -> Elements {
    let mut e = Elements::parse(&raw.ies);
    if !raw.beacon_ies.is_empty() && raw.beacon_ies != raw.ies {
        e.fill_from(Elements::parse(&raw.beacon_ies));
    }
    e
}

pub fn derive(raw: &RawBss, iface: &str) -> Bss {
    let e = elements_of(raw);
    derive_with(raw, &e, iface)
}

const SAE: &[&str] = &["SAE", "FT/SAE", "SAE-EXT-KEY", "FT/SAE-EXT-KEY"];
const PSK: &[&str] = &["PSK", "FT/PSK", "PSK/SHA-256", "PSK/SHA-384", "FT/PSK/SHA-384"];

fn any(akms: &[String], names: &[&str]) -> bool {
    akms.iter().any(|a| names.contains(&a.as_str()))
}

/// Inputs to the security label decision tree.
pub struct SecurityInputs<'a> {
    pub akms: &'a [String],
    pub has_rsn: bool,
    pub has_wpa1: bool,
    pub privacy: bool,
    pub pmf: Option<Pmf>,
    pub owe_transition: bool,
    pub override_akms: &'a [String],
}

/// Canonical security label (Wi-Fi Alliance WPA3 naming), as WaveScope's
/// `AccessPoint.security_short`.
pub fn security_label(s: &SecurityInputs<'_>) -> String {
    let mut label = base_security_label(s);
    if any(s.override_akms, SAE) && !label.contains("WPA3") {
        label.push_str(" (+WPA3 override)");
    }
    label
}

fn base_security_label(s: &SecurityInputs<'_>) -> String {
    let akms = s.akms;
    if !s.has_rsn && !s.has_wpa1 {
        if s.privacy {
            return "WEP".into();
        }
        return if s.owe_transition { "Open (OWE transition)".into() } else { "Open".into() };
    }
    if any(akms, &["OWE"]) {
        return "OWE".into();
    }
    let psk = any(akms, PSK);
    let sae = any(akms, SAE);
    let ent_192 = any(akms, &["802.1X/SUITE-B-192", "FT/802.1X/SHA-384"]);
    let ent_sha256 = any(akms, &["802.1X/SHA-256"]);
    let ent_plain = any(akms, &["802.1X/SUITE-B", "802.1X", "FT/802.1X", "FILS/SHA-256", "FILS/SHA-384"]);
    if ent_192 {
        return "WPA3 (802.1X-192)".into();
    }
    if ent_sha256 || ent_plain {
        if ent_sha256 && s.pmf == Some(Pmf::Required) {
            return "WPA3 (802.1X)".into();
        }
        if ent_sha256 {
            return "WPA2/WPA3 (802.1X)".into();
        }
        return if s.has_wpa1 { "WPA/WPA2 (802.1X)".into() } else { "WPA2 (802.1X)".into() };
    }
    if sae && psk {
        return "WPA2/WPA3 (PSK/SAE)".into();
    }
    if sae {
        return "WPA3 (SAE)".into();
    }
    if psk {
        return match (s.has_wpa1, s.has_rsn) {
            (true, true) => "WPA/WPA2 (PSK)".into(),
            (_, true) => "WPA2 (PSK)".into(),
            _ => "WPA (PSK)".into(),
        };
    }
    if s.has_wpa1 && !s.has_rsn { "WPA".into() } else { "Unknown".into() }
}

fn pmf_of(rsn: Option<&Rsn>) -> Pmf {
    match rsn {
        None => Pmf::NotApplicable,
        Some(r) if r.mfp_required() => Pmf::Required,
        Some(r) if r.mfp_capable() => Pmf::Optional,
        Some(_) => Pmf::No,
    }
}

struct Width {
    oper: u16,
    center_idx: Option<u16>,
    center_mhz: Option<u32>,
    center2_mhz: Option<u32>,
    p80p80: bool,
}

fn operating_width(e: &Elements, band: Option<Band>, freq: u32, vht_valid: bool) -> Width {
    let mut w = Width { oper: 0, center_idx: None, center_mhz: None, center2_mhz: None, p80p80: false };
    let idx_freq = |i: u16| band.and_then(|b| b.index_freq(i));
    let nz = |v: u8| (v != 0).then_some(v as u16);

    if let Some(op) = &e.eht_op
        && let Some(bw) = op.width_mhz
    {
        w.oper = bw;
        w.center_idx = if bw >= 160 && op.ccfs1 != 0 { nz(op.ccfs1) } else { nz(op.ccfs0) };
    } else if let (Some(s), Some(Band::G6)) = (e.he_op.as_ref().and_then(|h| h.six_ghz), band) {
        match s.width {
            0 => (w.oper, w.center_idx) = (20, nz(s.primary_channel)),
            1 => (w.oper, w.center_idx) = (40, nz(s.ccfs0)),
            2 => (w.oper, w.center_idx) = (80, nz(s.ccfs0)),
            _ => {
                w.oper = 160;
                if s.ccfs1 != 0 && s.ccfs0 != 0 && s.ccfs1.abs_diff(s.ccfs0) == 8 {
                    w.center_idx = nz(s.ccfs1);
                } else if s.ccfs1 != 0 {
                    (w.oper, w.center_idx, w.p80p80) = (80, nz(s.ccfs0), true);
                    w.center2_mhz = idx_freq(s.ccfs1 as u16);
                } else {
                    w.center_idx = nz(s.ccfs0);
                }
            }
        }
    } else if let (true, Some(v)) = (vht_valid, &e.vht_op) {
        let (s0, s1) = (v.ccfs0, v.ccfs1);
        match v.width {
            1 if s1 != 0 && s0 != 0 && s1.abs_diff(s0) == 8 => (w.oper, w.center_idx) = (160, nz(s1)),
            1 if s1 != 0 => {
                (w.oper, w.center_idx, w.p80p80) = (80, nz(s0), true);
                w.center2_mhz = idx_freq(s1 as u16);
            }
            1 => (w.oper, w.center_idx) = (80, nz(s0)),
            2 => (w.oper, w.center_idx) = (160, nz(s0)),
            3 => {
                (w.oper, w.center_idx, w.p80p80) = (80, nz(s0), true);
                if s1 != 0 {
                    w.center2_mhz = idx_freq(s1 as u16);
                }
            }
            _ => {}
        }
    }
    if w.oper == 0
        && let Some(ht) = &e.ht_op
    {
        if matches!(ht.secondary_offset, 1 | 3) && ht.sta_width_any {
            w.oper = 40;
            w.center_mhz = Some(if ht.secondary_offset == 1 { freq + 10 } else { freq - 10 });
        } else {
            w.oper = 20;
        }
    }
    if w.center_mhz.is_none() {
        w.center_mhz = w.center_idx.and_then(idx_freq);
    }
    if w.oper == 0 {
        w.oper = 20;
    }
    w
}

pub fn derive_with(raw: &RawBss, e: &Elements, iface: &str) -> Bss {
    let freq = raw.freq_mhz;
    let band = Band::from_freq(freq);
    let channel = freq_to_chan(freq);

    // ---- signal
    let dbm_exact = raw.signal_mbm.map(|m| m as f32 / 100.0);
    let quality = match (dbm_exact, raw.signal_unspec) {
        (Some(d), _) => dbm_to_quality(d),
        (None, Some(u)) => u.min(100),
        _ => 0,
    };

    // ---- PHY families
    let has_ht = e.ht_cap.is_some();
    let has_vht = e.vht_cap.is_some();
    let has_he = e.he_cap.is_some();
    let has_eht = e.eht_cap.is_some();
    let vht_valid = has_vht && band == Some(Band::G5);
    let vht_24_proprietary = has_vht && band == Some(Band::G2_4);
    let wifi_gen = if has_eht {
        Some(WifiGen::Wifi7)
    } else if has_he {
        Some(if band == Some(Band::G6) { WifiGen::Wifi6E } else { WifiGen::Wifi6 })
    } else if vht_valid {
        Some(WifiGen::Wifi5)
    } else if has_ht {
        Some(WifiGen::Wifi4)
    } else {
        None
    };

    // ---- capability max width + summary
    let mut cap_bw: u16 = 20;
    if e.ht_cap.as_ref().is_some_and(|h| h.ht40()) {
        cap_bw = 40;
    }
    if vht_valid {
        cap_bw = cap_bw.max(80);
        if e.vht_cap.as_ref().is_some_and(|v| v.supports_160()) {
            cap_bw = cap_bw.max(160);
        }
    }
    if let Some(h) = &e.he_cap {
        if h.width_80() {
            cap_bw = cap_bw.max(80);
        }
        if h.width_160() || h.width_80p80() {
            cap_bw = cap_bw.max(160);
        }
        if h.width_40_24() {
            cap_bw = cap_bw.max(40);
        }
    }
    if e.eht_cap.as_ref().is_some_and(|c| c.supports_320()) {
        cap_bw = cap_bw.max(320);
    }
    let mut fam: Vec<&str> =
        [("HT", has_ht), ("VHT", vht_valid), ("HE", has_he), ("EHT", has_eht)].iter().filter(|(_, ok)| *ok).map(|(n, _)| *n).collect();
    if vht_24_proprietary {
        fam.push("VHT-256QAM (proprietary)");
    }
    let (phy_cap_summary, cap_max_width_mhz) =
        if fam.is_empty() { (String::new(), None) } else { (format!("{} · max width {cap_bw} MHz", fam.join("/")), Some(cap_bw)) };

    // ---- operating width / centre
    let w = operating_width(e, band, freq, vht_valid);

    // ---- HE/EHT features
    let mut feats: Vec<String> = Vec::new();
    let (mut bss_color, mut bss_color_disabled) = (None, false);
    if let Some(op) = &e.he_op {
        bss_color = Some(op.bss_color);
        bss_color_disabled = op.bss_color_disabled;
        feats.push(format!("BSS color {}{}", op.bss_color, if op.bss_color_disabled { " (disabled)" } else { "" }));
    }
    if e.he_cap.as_ref().is_some_and(|h| h.twt_responder())
        || e.ext_caps.as_ref().is_some_and(|x| x.twt_responder())
        || e.he_op.as_ref().is_some_and(|h| h.twt_required())
    {
        feats.push("TWT responder".into());
    }
    if e.he_cap.as_ref().is_some_and(|h| h.broadcast_twt()) {
        feats.push("Broadcast TWT".into());
    }
    if let Some(sr) = &e.spatial_reuse {
        feats.push(format!("Spatial reuse{}", if sr.obss_pd_allowed() { " (OBSS-PD allowed)" } else { " (OBSS-PD disallowed)" }));
    }
    let he_6ghz_ap_type = match (band, e.he_op.as_ref().and_then(|h| h.six_ghz)) {
        (Some(Band::G6), Some(s)) => Some(six_ghz_ap_type(s.regulatory_info)),
        _ => None,
    };

    // ---- max PHY rate
    let bw = w.oper;
    let eht_pairs: Vec<(u8, u8)> =
        e.eht_cap.as_ref().map(|c| c.rx_le80.iter().chain(&c.rx_160).chain(&c.rx_320).copied().collect()).unwrap_or_default();
    let he_pairs: Vec<(u8, u8)> = e
        .he_cap
        .as_ref()
        .map(|h| if bw == 160 { h.rx_pairs_160().unwrap_or_else(|| h.rx_pairs_le80()) } else { h.rx_pairs_le80() })
        .unwrap_or_default();
    let max_legacy = e.rates.as_ref().and_then(|r| r.max_mbps()).unwrap_or(0.0);
    let max_rate_mbps = if !eht_pairs.is_empty() {
        best_rate(PhyFamily::Eht, bw, &eht_pairs).round() as f32
    } else if !he_pairs.is_empty() {
        best_rate(PhyFamily::He, bw, &he_pairs).round() as f32
    } else if let Some(v) = e.vht_cap.as_ref().filter(|_| vht_valid).map(|v| v.rx_pairs()).filter(|p| !p.is_empty()) {
        best_rate(PhyFamily::Vht, bw.min(160), &v).round() as f32
    } else if let Some((idx, sgi)) = e.ht_cap.as_ref().and_then(|h| h.max_mcs_index().map(|i| (i, h.sgi20() || h.sgi40()))) {
        ht_rate_mbps(bw.min(40), idx, sgi).round() as f32
    } else {
        max_legacy
    };

    // ---- security
    let rsn = e.rsn.as_ref();
    let wpa = e.wpa.as_ref();
    let akms: Vec<String> = rsn.or(wpa).map(|r| r.akm_names()).unwrap_or_default();
    let override_akms: Vec<String> = {
        let mut v: Vec<String> = Vec::new();
        for o in &e.rsn_overrides {
            for a in o.akm_names() {
                if !v.contains(&a) {
                    v.push(a);
                }
            }
        }
        v
    };
    let pmf = pmf_of(rsn);
    let privacy = raw.capability.unwrap_or(0) & CAP_PRIVACY != 0;
    let label = security_label(&SecurityInputs {
        akms: &akms,
        has_rsn: rsn.is_some(),
        has_wpa1: wpa.is_some(),
        privacy,
        pmf: Some(pmf),
        owe_transition: e.owe_transition.is_some(),
        override_akms: &override_akms,
    });
    let security = Security {
        akms: akms.clone(),
        has_rsn: rsn.is_some(),
        has_wpa1: wpa.is_some(),
        privacy,
        group_cipher: rsn.or(wpa).and_then(|r| r.group_cipher).map(|s| s.cipher_name()),
        pairwise: rsn.map(|r| r.pairwise.iter().map(|s| s.cipher_name()).collect()).unwrap_or_default(),
        wpa_pairwise: wpa.map(|r| r.pairwise.iter().map(|s| s.cipher_name()).collect()).unwrap_or_default(),
        group_mgmt_cipher: rsn.and_then(|r| r.group_mgmt_cipher).map(|s| s.cipher_name()),
        rsn_capabilities: rsn.and_then(|r| r.capabilities),
        override_akms,
        rsnx: e.rsnx.as_ref().map(|x| x.labels().into_iter().map(String::from).collect()).unwrap_or_default(),
        pmf: Some(pmf),
        label,
    };

    // ---- roaming
    let ft = akms.iter().any(|a| a.starts_with("FT/")) || e.mobility_domain.is_some();

    // ---- country
    let (country, country_env, country_power) = match &e.country {
        Some(c) => {
            let code = (c.code.len() == 2 && c.code.chars().all(|ch| ch.is_ascii_uppercase())).then(|| c.code.clone());
            let env = match c.env {
                wavers_ie::country::CountryEnv::Any => "Indoor/Outdoor".to_string(),
                wavers_ie::country::CountryEnv::Indoor => "Indoor only".to_string(),
                wavers_ie::country::CountryEnv::Outdoor => "Outdoor only".to_string(),
                _ if c.has_op_class() => "Global (Table E-4 operating classes)".to_string(),
                _ => "Unknown".to_string(),
            };
            let pwr = c.power_summary(band == Some(Band::G2_4), band == Some(Band::G6));
            (code, Some(env), (!pwr.is_empty()).then_some(pwr))
        }
        None => (None, None, None),
    };

    let tpe_summary = {
        let mut parts: Vec<String> = Vec::new();
        for t in &e.tpe {
            for p in t.summary_parts() {
                if !parts.contains(&p) {
                    parts.push(p);
                }
            }
        }
        (!parts.is_empty()).then(|| parts.join("; "))
    };

    let wps_manufacturer = e
        .wps
        .as_ref()
        .and_then(|w| w.manufacturer.clone())
        .map(|m| m.trim_matches('"').to_string())
        .filter(|m| !m.is_empty() && !matches!(m.to_lowercase().as_str(), "unknown" | "private" | "n/a"))
        .or_else(|| e.vendor.meraki.then(|| "Cisco Meraki".to_string()));

    Bss {
        bssid: raw.bssid,
        ssid: Ssid(e.ssid.clone().unwrap_or_default()),
        freq_mhz: freq,
        band,
        channel,
        width_mhz: w.oper,
        center_mhz: w.center_mhz,
        center2_mhz: w.center2_mhz,
        is_80p80: w.p80p80,
        punct_bitmap: e.eht_op.and_then(|o| o.punct_bitmap).unwrap_or(0),
        cap_max_width_mhz,
        dbm_exact,
        quality,
        seen_ms_ago: raw.seen_ms_ago,
        beacon_interval_tu: raw.beacon_interval,
        capability: raw.capability.unwrap_or(0),
        associated: raw.associated(),
        ibss: raw.capability.unwrap_or(0) & CAP_IBSS != 0,
        wifi_gen,
        gen_inferred: false,
        vht_24_proprietary,
        phy_cap_summary,
        he_eht_features: feats.join(", "),
        max_rate_mbps,
        has_ofdm_rates: e.rates.as_ref().is_some_and(|r| r.has_ofdm()),
        security,
        owe_transition_bssid: e.owe_transition.as_ref().map(|o| MacAddr(o.bssid)),
        owe_transition_ssid: e.owe_transition.as_ref().map(|o| String::from_utf8_lossy(&o.ssid).into_owned()),
        ft,
        mobility_domain: e.mobility_domain.map(|m| m.mdid_hex()),
        ft_over_ds: e.mobility_domain.map(|m| m.ft_over_ds),
        rrm: e.rm_caps.as_ref().is_some_and(|r| r.neighbor_report()),
        btm: e.ext_caps.as_ref().is_some_and(|x| x.bss_transition()),
        station_count: e.bss_load.map(|l| l.station_count),
        chan_util: e.bss_load.map(|l| l.chan_util),
        bss_color,
        bss_color_disabled,
        he_6ghz_ap_type,
        country,
        country_env,
        country_power,
        tpe_summary,
        power_constraint_db: e.power_constraint_db,
        tpc_tx_power_dbm: e.tpc_tx_power_dbm,
        cisco_tx_power_dbm: e.vendor.cisco_tx_power_dbm,
        ruckus_tx_power_dbm: e.vendor.ruckus_tx_power_dbm,
        basic_rates: e.rates.as_ref().map(|r| r.basic_label()),
        has_11b_rates: e.rates.as_ref().map(|r| r.has_11b()),
        dtim_period: e.tim.map(|t| t.dtim_period),
        wps_manufacturer,
        ap_name: e.vendor.ap_name.clone(),
        mld_mac: e.mld_addr.map(MacAddr).or(raw.mld_addr),
        rnr: e.rnr.clone(),
        vendor_ouis: e.vendor_ouis.clone(),
        manufacturer: String::new(),
        manufacturer_source: VendorSource::Unknown,
        iface: iface.to_string(),
        decoded: !raw.ies.is_empty() || !raw.beacon_ies.is_empty(),
        lingering: false,
        radio_params_from: None,
        label: None,
        link: None,
        raw: Some(Arc::new(raw.clone())),
    }
}

/// Fallback dBm for a BSS without calibrated signal.
pub fn estimated_dbm(quality: u8) -> i32 {
    quality_to_dbm(quality)
}
