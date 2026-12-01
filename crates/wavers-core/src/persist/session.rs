//! Session files: save/open a scan for later review.
//!
//! Native format `wavers-session` v1 stores the raw kernel entries (IE hex),
//! so a session re-decodes with whatever decoder the app has. WaveScope's
//! `wavescope-session` v1 files are imported (lossy, display-only).

use std::path::Path;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::backend::RawBss;
use crate::chan::{Band, dbm_to_quality, freq_to_chan};
use crate::derive::{SecurityInputs, derive, security_label};
use crate::engine::post::post_process;
use crate::model::{Bss, LinkTelemetry, MacAddr, Pmf, Ssid, VendorSource, WifiGen};
use crate::vendor::OuiDb;

pub const FORMAT: &str = "wavers-session";
pub const VERSION: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SessionAp {
    pub iface: String,
    #[serde(default)]
    pub lingering: bool,
    #[serde(default)]
    pub label: Option<String>,
    pub raw: RawBss,
    #[serde(default)]
    pub link: Option<LinkTelemetry>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Session {
    pub format: String,
    pub version: u32,
    pub app: String,
    /// Seconds since the Unix epoch.
    pub saved_at: u64,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub source: String,
    pub access_points: Vec<SessionAp>,
}

#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error("{0}")]
    Io(#[from] std::io::Error),
    #[error("not a session file: {0}")]
    Format(String),
}

pub fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn save(path: &Path, aps: &[Arc<Bss>], source: &str, note: &str) -> Result<(), SessionError> {
    let s = Session {
        format: FORMAT.into(),
        version: VERSION,
        app: format!("wavers {}", env!("CARGO_PKG_VERSION")),
        saved_at: now_secs(),
        note: note.into(),
        source: source.into(),
        access_points: aps
            .iter()
            .filter_map(|b| {
                Some(SessionAp {
                    iface: b.iface.clone(),
                    lingering: b.lingering,
                    label: b.label.clone(),
                    raw: (**b.raw.as_ref()?).clone(),
                    link: b.link.clone(),
                })
            })
            .collect(),
    };
    super::atomic_write(path, serde_json::to_string_pretty(&s).unwrap().as_bytes())?;
    Ok(())
}

/// Loaded session: decoded BSS list plus metadata.
pub struct Loaded {
    pub aps: Vec<Bss>,
    pub saved_at: u64,
    pub source: String,
    pub note: String,
    pub foreign: bool,
}

pub fn load(path: &Path, oui: &OuiDb) -> Result<Loaded, SessionError> {
    let text = std::fs::read_to_string(path)?;
    let v: Value = serde_json::from_str(&text).map_err(|e| SessionError::Format(e.to_string()))?;
    match v.get("format").and_then(Value::as_str) {
        Some(FORMAT) => {
            let s: Session = serde_json::from_value(v).map_err(|e| SessionError::Format(e.to_string()))?;
            if s.version > VERSION {
                return Err(SessionError::Format(format!("session version {} is newer than supported", s.version)));
            }
            let mut aps: Vec<Bss> = s
                .access_points
                .iter()
                .map(|a| {
                    let mut b = derive(&a.raw, &a.iface);
                    b.lingering = a.lingering;
                    b.label = a.label.clone();
                    b.link = a.link.clone();
                    b
                })
                .collect();
            post_process(&mut aps, oui);
            Ok(Loaded { aps, saved_at: s.saved_at, source: s.source, note: s.note, foreign: false })
        }
        Some("wavescope-session") => import_wavescope(&v),
        _ => Err(SessionError::Format("missing or unknown \"format\"".into())),
    }
}

fn import_wavescope(v: &Value) -> Result<Loaded, SessionError> {
    if v.get("version").and_then(Value::as_u64).unwrap_or(0) > 1 {
        return Err(SessionError::Format("WaveScope session version is newer than supported".into()));
    }
    let list = v.get("access_points").and_then(Value::as_array).ok_or_else(|| SessionError::Format("no access_points".into()))?;
    let aps = list.iter().filter_map(wavescope_ap).collect();
    Ok(Loaded {
        aps,
        saved_at: 0,
        source: format!("WaveScope ({})", v.get("source").and_then(Value::as_str).unwrap_or("?")),
        note: v.get("note").and_then(Value::as_str).unwrap_or("").into(),
        foreign: true,
    })
}

fn wavescope_ap(a: &Value) -> Option<Bss> {
    let s = |k: &str| a.get(k).and_then(Value::as_str).filter(|x| !x.is_empty()).map(String::from);
    let n = |k: &str| a.get(k).and_then(Value::as_f64);
    let bo = |k: &str| a.get(k).and_then(Value::as_bool);
    let bssid: MacAddr = s("bssid")?.parse().ok()?;
    let freq = n("freq_mhz")? as u32;
    let raw = RawBss {
        bssid,
        freq_mhz: freq,
        freq_offset_khz: None,
        signal_mbm: n("dbm_exact").map(|d| (d * 100.0) as i32),
        signal_unspec: None,
        seen_ms_ago: n("last_seen_ms").map(|x| x as u32),
        last_seen_boottime_ns: None,
        tsf: None,
        beacon_tsf: None,
        beacon_interval: n("beacon_interval_tu").map(|x| x as u16),
        capability: None,
        status: None,
        presp_data: false,
        chain_signal: vec![],
        mld_addr: None,
        mlo_link_id: None,
        ies: vec![],
        beacon_ies: vec![],
    };
    let mut b = derive(&raw, &s("iw_iface").or(s("nm_device")).unwrap_or_default());
    b.raw = None;
    b.decoded = bo("iw_seen").unwrap_or(false) || bo("iw_restored").unwrap_or(false);
    b.ssid = Ssid(s("ssid").unwrap_or_default().into_bytes());
    b.channel = n("channel").map(|c| c as u16).filter(|&c| c > 0).unwrap_or_else(|| freq_to_chan(freq));
    b.band = Band::from_freq(freq);
    b.width_mhz = n("bandwidth_mhz").map(|w| w as u16).filter(|&w| w > 0).unwrap_or(20);
    b.center_mhz = n("iw_center_freq").map(|c| c as u32).filter(|&c| c > 0);
    b.center2_mhz = n("iw_center_freq2").map(|c| c as u32).filter(|&c| c > 0);
    b.is_80p80 = bo("iw_80p80").unwrap_or(false);
    b.punct_bitmap = n("punct_bitmap").unwrap_or(0.0) as u16;
    b.quality = n("signal").map(|q| q as u8).unwrap_or_else(|| b.dbm_exact.map_or(0, dbm_to_quality));
    b.associated = bo("in_use").unwrap_or(false);
    b.lingering = bo("is_lingering").unwrap_or(false);
    b.wifi_gen = match s("wifi_gen").as_deref() {
        Some("WiFi 7") => Some(WifiGen::Wifi7),
        Some("WiFi 6E") => Some(WifiGen::Wifi6E),
        Some("WiFi 6") => Some(WifiGen::Wifi6),
        Some("WiFi 5") => Some(WifiGen::Wifi5),
        Some("WiFi 4") => Some(WifiGen::Wifi4),
        _ => None,
    };
    b.gen_inferred = bo("gen_inferred").unwrap_or(false);
    b.max_rate_mbps = n("rate_mbps").unwrap_or(0.0) as f32;
    b.phy_cap_summary = s("phy_cap_summary").unwrap_or_default();
    b.he_eht_features = s("he_eht_features").unwrap_or_default();
    b.bss_color = n("bss_color").map(|c| c as u8);
    b.bss_color_disabled = bo("bss_color_disabled").unwrap_or(false);
    b.he_6ghz_ap_type = s("he_6ghz_ap_type");
    b.chan_util = n("chan_util").map(|c| c as u8);
    b.station_count = n("station_count").map(|c| c as u16);
    b.dtim_period = n("dtim_period").map(|c| c as u8);
    b.country = s("country");
    b.country_env = s("country_env");
    b.country_power = s("country_power");
    b.tpe_summary = s("tpe_summary");
    b.power_constraint_db = n("power_constraint_db").map(|c| c as u8);
    b.tpc_tx_power_dbm = n("tpc_tx_power_dbm").map(|c| c as i8);
    b.cisco_tx_power_dbm = n("cisco_tx_power_dbm").map(|c| c as i8);
    b.ruckus_tx_power_dbm = n("ruckus_tx_power_dbm").map(|c| c as f32);
    b.basic_rates = s("basic_rates");
    b.has_11b_rates = bo("has_11b_rates");
    b.rrm = bo("rrm").unwrap_or(false);
    b.btm = bo("btm").unwrap_or(false);
    b.ft = bo("ft").unwrap_or(false);
    b.mobility_domain = s("mobility_domain");
    b.ft_over_ds = bo("ft_over_ds");
    b.ap_name = s("ap_name");
    b.wps_manufacturer = s("wps_manufacturer");
    b.mld_mac = s("mld_mac").and_then(|m| m.parse().ok());
    b.owe_transition_bssid = s("owe_transition_bssid").and_then(|m| m.parse().ok());
    b.owe_transition_ssid = s("owe_transition_ssid");
    b.label = s("label");
    b.manufacturer = s("manufacturer").unwrap_or_default();
    b.manufacturer_source = if b.manufacturer.is_empty() { VendorSource::Unknown } else { VendorSource::Oui };
    if let Some(r) = a.get("rnr_neighbors").and_then(Value::as_array) {
        b.rnr = r
            .iter()
            .map(|e| wavers_ie::RnrNeighbor {
                op_class: e.get("op_class").and_then(Value::as_u64).unwrap_or(0) as u8,
                channel: e.get("channel").and_then(Value::as_u64).unwrap_or(0) as u8,
                bssid: e.get("bssid").and_then(Value::as_str).and_then(|m| m.parse::<MacAddr>().ok()).map(|m| m.0),
                short_ssid: None,
                same_ssid: e.get("same_ssid").and_then(Value::as_bool),
                colocated: e.get("colocated").and_then(Value::as_bool),
            })
            .collect();
    }
    // Security: recompute the label from the stored AKMs/flags.
    let sec_tokens = s("security").unwrap_or_default();
    let akms: Vec<String> = a
        .get("akm_suites")
        .and_then(Value::as_array)
        .map(|v| v.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    let has_rsn = bo("has_rsn_ie").unwrap_or(false) || sec_tokens.contains("WPA2") || sec_tokens.contains("WPA3");
    let has_wpa1 = bo("has_wpa1_ie").unwrap_or(false) || sec_tokens.contains("WPA1");
    let pmf = match s("pmf").as_deref() {
        Some("Required") => Pmf::Required,
        Some("Optional") => Pmf::Optional,
        Some("No") => Pmf::No,
        _ => Pmf::NotApplicable,
    };
    let override_akms: Vec<String> = s("rsn_override_akm").map(|x| x.split_whitespace().map(String::from).collect()).unwrap_or_default();
    b.security.label = security_label(&SecurityInputs {
        akms: &akms,
        has_rsn,
        has_wpa1,
        privacy: sec_tokens.contains("WEP"),
        pmf: Some(pmf),
        owe_transition: b.owe_transition_bssid.is_some() || sec_tokens.contains("OWE-TM"),
        override_akms: &override_akms,
    });
    b.security.akms = akms;
    b.security.has_rsn = has_rsn;
    b.security.has_wpa1 = has_wpa1;
    b.security.pmf = Some(pmf);
    b.security.privacy = has_rsn || has_wpa1 || sec_tokens.contains("WEP");
    b.security.group_mgmt_cipher = s("group_mgmt_cipher");
    b.security.override_akms = override_akms;
    b.security.rsnx = s("rsnx_caps").map(|x| x.split(", ").map(String::from).collect()).unwrap_or_default();
    Some(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_other_json() {
        let d = std::env::temp_dir().join(format!("wavers-sess-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("x.json");
        std::fs::write(&p, r#"{"hello": 1}"#).unwrap();
        assert!(load(&p, &OuiDb::default()).is_err());
        std::fs::write(&p, r#"{"format":"wavers-session","version":99,"app":"","saved_at":0,"access_points":[]}"#).unwrap();
        assert!(load(&p, &OuiDb::default()).is_err());
    }

    #[test]
    fn wavescope_import() {
        let v: Value = serde_json::from_str(
            r#"{"format":"wavescope-session","version":1,"source":"iw","access_points":[
            {"ssid":"Corp","bssid":"74:11:B2:C7:22:40","freq_mhz":5180,"channel":36,"bandwidth_mhz":80,
             "signal":60,"dbm_exact":-64.0,"security":"WPA2 WPA3","akm_suites":["PSK","SAE"],"has_rsn_ie":true,
             "pmf":"Optional","wifi_gen":"WiFi 6","in_use":true,"iw_seen":true,"rnr_neighbors":[{"op_class":131,"channel":37,"bssid":"aa:bb:cc:dd:ee:ff"}]}]}"#,
        )
        .unwrap();
        let l = import_wavescope(&v).unwrap();
        let b = &l.aps[0];
        assert_eq!(b.security.label, "WPA2/WPA3 (PSK/SAE)");
        assert_eq!((b.width_mhz, b.channel, b.dbm()), (80, 36, -64));
        assert_eq!(b.wifi_gen, Some(WifiGen::Wifi6));
        assert!(b.associated && b.decoded);
        assert_eq!(b.rnr[0].channel, 37);
    }
}
