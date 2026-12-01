//! Field registry: one formatter per BSS attribute, shared by the table,
//! CSV export and Compare (port of fields.py + the base table columns).

use crate::chan::punctured_subchannels;
use crate::model::{Bss, MacAddr};
use crate::vendor::format_display;

pub type Getter = fn(&Bss) -> String;
pub type NumGetter = fn(&Bss) -> Option<f64>;

pub struct Field {
    pub key: &'static str,
    pub label: &'static str,
    pub group: &'static str,
    pub get: Getter,
    /// Numeric sort key; text sort when `None`.
    pub num: Option<NumGetter>,
}

fn yn(b: bool) -> String {
    if b { "yes".into() } else { "no".into() }
}
fn opt<T: ToString>(v: Option<T>) -> String {
    v.map(|x| x.to_string()).unwrap_or_default()
}
fn optb(v: Option<bool>) -> String {
    v.map(yn).unwrap_or_default()
}
fn g(v: f32) -> String {
    if v.fract() == 0.0 { format!("{v:.0}") } else { format!("{v}") }
}
fn mac(v: Option<MacAddr>) -> String {
    opt(v)
}

pub fn gen_label(b: &Bss) -> String {
    match b.wifi_gen {
        Some(w) => format!("{}{}", if b.gen_inferred { "\u{2265}" } else { "" }, w.label()),
        None => String::new(),
    }
}

pub fn power_label(b: &Bss) -> String {
    b.power_level().map(|(p, s)| format!("{} dBm ({s})", g(p))).unwrap_or_default()
}

pub fn punct_label(b: &Bss) -> String {
    punctured_subchannels(b.draw_center(), b.width_mhz, b.punct_bitmap)
        .iter()
        .map(|(lo, hi)| format!("{}\u{2013}{}", *lo as i64, *hi as i64))
        .collect::<Vec<_>>()
        .join(", ")
}

pub fn rnr_label(b: &Bss) -> String {
    b.rnr
        .iter()
        .map(|n| format!("op{} ch{} {}", n.op_class, n.channel, n.bssid.map(|m| MacAddr(m).to_string()).unwrap_or("?".into())))
        .collect::<Vec<_>>()
        .join("; ")
}

pub fn vendor_ouis_label(b: &Bss) -> String {
    let mut v: Vec<String> = b.vendor_ouis.iter().map(|o| format!("{:02X}:{:02X}:{:02X}", o[0], o[1], o[2])).collect();
    v.sort();
    v.join(", ")
}

pub const FIELDS: &[Field] = &[
    Field { key: "ssid", label: "SSID", group: "Identity", get: |a| a.display_ssid(), num: None },
    Field { key: "bssid", label: "BSSID", group: "Identity", get: |a| a.bssid.to_string(), num: None },
    Field { key: "label", label: "Label", group: "Identity", get: |a| opt(a.label.clone()), num: None },
    Field { key: "manufacturer", label: "Manufacturer", group: "Identity", get: |a| a.manufacturer.clone(), num: None },
    Field {
        key: "manufacturer_source",
        label: "Manufacturer source",
        group: "Identity",
        get: |a| a.manufacturer_source.label().into(),
        num: None,
    },
    Field { key: "ap_name", label: "AP name", group: "Identity", get: |a| opt(a.ap_name.clone()), num: None },
    Field { key: "wps_manufacturer", label: "WPS manufacturer", group: "Identity", get: |a| opt(a.wps_manufacturer.clone()), num: None },
    Field { key: "mld_mac", label: "MLD MAC", group: "Identity", get: |a| mac(a.mld_mac), num: None },
    Field { key: "iface", label: "Interface", group: "Identity", get: |a| a.iface.clone(), num: None },
    Field { key: "in_use", label: "Connected", group: "Identity", get: |a| yn(a.associated), num: None },
    Field { key: "band", label: "Band", group: "RF", get: |a| a.band.map(|b| b.label().to_string()).unwrap_or_default(), num: None },
    Field { key: "channel", label: "Channel", group: "RF", get: |a| a.channel.to_string(), num: Some(|a| Some(a.channel as f64)) },
    Field {
        key: "freq",
        label: "Primary frequency (MHz)",
        group: "RF",
        get: |a| a.freq_mhz.to_string(),
        num: Some(|a| Some(a.freq_mhz as f64)),
    },
    Field { key: "width", label: "Width (MHz)", group: "RF", get: |a| a.width_mhz.to_string(), num: Some(|a| Some(a.width_mhz as f64)) },
    Field { key: "span", label: "Channel span", group: "RF", get: |a| a.channel_span(), num: None },
    Field {
        key: "center",
        label: "Block center (MHz)",
        group: "RF",
        get: |a| format!("{:.0}", a.draw_center()),
        num: Some(|a| Some(a.draw_center())),
    },
    Field {
        key: "psc",
        label: "6 GHz PSC",
        group: "RF",
        get: |a| if a.band == Some(crate::chan::Band::G6) { yn(a.is_psc()) } else { String::new() },
        num: None,
    },
    Field {
        key: "dfs",
        label: "DFS channel",
        group: "RF",
        get: |a| if a.band == Some(crate::chan::Band::G5) { yn(a.is_dfs()) } else { String::new() },
        num: None,
    },
    Field { key: "signal", label: "Signal (%)", group: "RF", get: |a| a.quality.to_string(), num: Some(|a| Some(a.quality as f64)) },
    Field {
        key: "dbm",
        label: "RSSI (dBm)",
        group: "RF",
        get: |a| a.dbm().to_string(),
        num: Some(|a| Some(a.dbm_exact.map_or(a.dbm() as f64, f64::from))),
    },
    Field {
        key: "dbm_source",
        label: "RSSI source",
        group: "RF",
        get: |a| if a.dbm_exact.is_some() { "nl80211 (exact)".into() } else { "driver level (estimate)".into() },
        num: None,
    },
    Field { key: "country", label: "Country", group: "RF", get: |a| opt(a.country.clone()), num: None },
    Field { key: "country_env", label: "Country environment", group: "RF", get: |a| opt(a.country_env.clone()), num: None },
    Field { key: "country_power", label: "Country power limits", group: "RF", get: |a| opt(a.country_power.clone()), num: None },
    Field { key: "power", label: "TX power (source)", group: "RF", get: power_label, num: Some(|a| a.power_level().map(|p| p.0 as f64)) },
    Field { key: "power_constraint", label: "Power constraint (dB)", group: "RF", get: |a| opt(a.power_constraint_db), num: None },
    Field { key: "tpe", label: "Transmit power envelope", group: "RF", get: |a| opt(a.tpe_summary.clone()), num: None },
    Field { key: "ap_power_6g", label: "6 GHz AP power type", group: "RF", get: |a| opt(a.he_6ghz_ap_type.clone()), num: None },
    Field {
        key: "chan_util",
        label: "Channel utilization (%)",
        group: "RF",
        get: |a| opt(a.chan_util_pct()),
        num: Some(|a| a.chan_util_pct().map(f64::from)),
    },
    Field {
        key: "clients",
        label: "Station count",
        group: "RF",
        get: |a| opt(a.station_count),
        num: Some(|a| a.station_count.map(f64::from)),
    },
    Field { key: "wifi_gen", label: "Wi-Fi generation", group: "PHY", get: gen_label, num: None },
    Field { key: "phy_mode", label: "802.11 PHY", group: "PHY", get: |a| a.phy_mode().into(), num: None },
    Field {
        key: "max_rate",
        label: "Max PHY rate (Mbps)",
        group: "PHY",
        get: |a| format!("{}", a.max_rate_mbps as i64),
        num: Some(|a| Some(a.max_rate_mbps as f64)),
    },
    Field { key: "phy_caps", label: "PHY capabilities", group: "PHY", get: |a| a.phy_cap_summary.clone(), num: None },
    Field { key: "he_features", label: "HE/EHT features", group: "PHY", get: |a| a.he_eht_features.clone(), num: None },
    Field {
        key: "bss_color",
        label: "BSS color",
        group: "PHY",
        get: |a| a.bss_color.map(|c| format!("{c}{}", if a.bss_color_disabled { " (disabled)" } else { "" })).unwrap_or_default(),
        num: Some(|a| a.bss_color.map(f64::from)),
    },
    Field { key: "punct", label: "Punctured subchannels (MHz)", group: "PHY", get: punct_label, num: None },
    Field { key: "basic_rates", label: "Basic rates (Mbps)", group: "PHY", get: |a| opt(a.basic_rates.clone()), num: None },
    Field { key: "b_rates", label: "802.11b rates enabled", group: "PHY", get: |a| optb(a.has_11b_rates), num: None },
    Field { key: "security", label: "Security", group: "Security", get: |a| a.security.label.clone(), num: None },
    Field { key: "akm", label: "AKM suites", group: "Security", get: |a| a.security.akms.join(" "), num: None },
    Field {
        key: "pmf",
        label: "PMF (802.11w)",
        group: "Security",
        get: |a| a.security.pmf.map(|p| p.label().to_string()).unwrap_or_default(),
        num: None,
    },
    Field { key: "group_cipher", label: "Group cipher", group: "Security", get: |a| opt(a.security.group_cipher.clone()), num: None },
    Field { key: "pairwise", label: "Pairwise ciphers", group: "Security", get: |a| a.security.pairwise.join(" "), num: None },
    Field {
        key: "group_mgmt",
        label: "Group mgmt cipher",
        group: "Security",
        get: |a| opt(a.security.group_mgmt_cipher.clone()),
        num: None,
    },
    Field {
        key: "rsn_caps",
        label: "RSN capabilities",
        group: "Security",
        get: |a| {
            a.security
                .rsn_capabilities
                .map(|c| wavers_ie::rsn::rsn_capability_labels(c).join(", ") + &format!(", RSN caps 0x{c:04X}"))
                .unwrap_or_default()
        },
        num: None,
    },
    Field { key: "rsnx", label: "RSNX capabilities", group: "Security", get: |a| a.security.rsnx.join(", "), num: None },
    Field { key: "rsn_override", label: "RSN override AKMs", group: "Security", get: |a| a.security.override_akms.join(" "), num: None },
    Field { key: "owe_pair", label: "OWE transition pair", group: "Security", get: |a| mac(a.owe_transition_bssid), num: None },
    Field { key: "kvr", label: "802.11k/v/r", group: "Roaming", get: |a| a.kvr_flags(), num: None },
    Field { key: "mobility_domain", label: "Mobility domain (MDID)", group: "Roaming", get: |a| opt(a.mobility_domain.clone()), num: None },
    Field { key: "ft_over_ds", label: "FT over DS", group: "Roaming", get: |a| optb(a.ft_over_ds), num: None },
    Field {
        key: "beacon_interval",
        label: "Beacon interval (TU)",
        group: "Roaming",
        get: |a| opt(a.beacon_interval_tu),
        num: Some(|a| a.beacon_interval_tu.map(f64::from)),
    },
    Field { key: "dtim", label: "DTIM period", group: "Roaming", get: |a| opt(a.dtim_period), num: Some(|a| a.dtim_period.map(f64::from)) },
    Field { key: "rnr", label: "Reduced neighbor report", group: "Roaming", get: rnr_label, num: None },
    Field { key: "vendor_ies", label: "Vendor IE OUIs", group: "Roaming", get: vendor_ouis_label, num: None },
    Field {
        key: "last_seen",
        label: "Last seen (s)",
        group: "Roaming",
        get: |a| a.seen_ms_ago.map(|m| format!("{:.1}", m as f64 / 1000.0)).unwrap_or_default(),
        num: Some(|a| a.seen_ms_ago.map(f64::from)),
    },
];

pub fn field(key: &str) -> Option<&'static Field> {
    FIELDS.iter().find(|f| f.key == key)
}

/// A table column. `field` columns reuse a registry entry.
pub struct Column {
    pub key: &'static str,
    pub header: &'static str,
    pub get: Getter,
    pub num: Option<NumGetter>,
    pub centered: bool,
    /// Hide automatically when no AP has a value.
    pub auto_hide: bool,
}

macro_rules! from_field {
    ($key:literal, $hdr:literal, $f:literal) => {
        Column { key: $key, header: $hdr, get: |a| (field($f).unwrap().get)(a), num: None, centered: false, auto_hide: false }
    };
}

/// All table columns: WaveScope's 21 base columns, then the extra fields.
pub fn columns() -> &'static [Column] {
    use std::sync::OnceLock;
    static COLS: OnceLock<Vec<Column>> = OnceLock::new();
    COLS.get_or_init(|| {
        let mut v = vec![
            Column {
                key: "inuse",
                header: "\u{25b2}",
                get: |a| if a.associated { "\u{25b2}".into() } else { String::new() },
                num: None,
                centered: true,
                auto_hide: false,
            },
            Column { key: "ssid", header: "SSID", get: |a| a.display_ssid(), num: None, centered: false, auto_hide: false },
            Column {
                key: "bssid",
                header: "BSSID (MAC)",
                get: |a| a.bssid.to_string().to_uppercase(),
                num: None,
                centered: false,
                auto_hide: false,
            },
            Column {
                key: "manufacturer",
                header: "Manufacturer",
                get: |a| format_display(&a.manufacturer),
                num: None,
                centered: false,
                auto_hide: false,
            },
            from_field!("band", "Band", "band"),
            Column { key: "country", header: "Country", get: |a| opt(a.country.clone()), num: None, centered: true, auto_hide: false },
            Column {
                key: "channel",
                header: "Ch",
                get: |a| if a.channel == 0 { "?".into() } else { a.channel.to_string() },
                num: Some(|a| Some(a.channel as f64)),
                centered: true,
                auto_hide: false,
            },
            Column {
                key: "freq",
                header: "Freq (MHz)",
                get: |a| a.freq_mhz.to_string(),
                num: Some(|a| Some(a.freq_mhz as f64)),
                centered: true,
                auto_hide: false,
            },
            Column {
                key: "width",
                header: "Width (MHz)",
                get: |a| a.width_mhz.to_string(),
                num: Some(|a| Some(a.width_mhz as f64)),
                centered: true,
                auto_hide: false,
            },
            Column {
                key: "span",
                header: "Ch. Span",
                get: |a| a.channel_span(),
                num: Some(|a| Some(a.draw_center())),
                centered: true,
                auto_hide: false,
            },
            Column {
                key: "signal",
                header: "Signal",
                get: |a| format!("{}%", a.quality),
                num: Some(|a| Some(a.quality as f64)),
                centered: true,
                auto_hide: false,
            },
            Column {
                key: "dbm",
                header: "dBm",
                get: |a| format!("{} dBm", a.dbm()),
                num: Some(|a| Some(a.dbm_exact.map_or(a.dbm() as f64, f64::from))),
                centered: true,
                auto_hide: false,
            },
            Column {
                key: "rate",
                header: "Rate (Mbps)",
                get: |a| format!("{}", a.max_rate_mbps as i64),
                num: Some(|a| Some(a.max_rate_mbps as f64)),
                centered: true,
                auto_hide: false,
            },
            from_field!("security", "Security", "security"),
            Column { key: "phy", header: "802.11", get: |a| a.phy_mode().into(), num: None, centered: true, auto_hide: false },
            Column {
                key: "gen",
                header: "Gen",
                get: |a| if a.wifi_gen.is_some() { gen_label(a) } else { "Legacy".into() },
                num: None,
                centered: false,
                auto_hide: false,
            },
            Column {
                key: "util",
                header: "Ch.Util%",
                get: |a| a.chan_util_pct().map(|u| format!("{u}%")).unwrap_or_default(),
                num: Some(|a| a.chan_util_pct().map(f64::from)),
                centered: true,
                auto_hide: false,
            },
            Column {
                key: "clients",
                header: "Clients",
                get: |a| opt(a.station_count),
                num: Some(|a| a.station_count.map(f64::from)),
                centered: true,
                auto_hide: false,
            },
            Column { key: "roaming", header: "Roaming", get: |a| a.kvr_flags(), num: None, centered: true, auto_hide: false },
            Column { key: "apname", header: "AP Name", get: |a| opt(a.ap_name.clone()), num: None, centered: false, auto_hide: true },
            Column {
                key: "power",
                header: "Power Level",
                get: |a| a.power_level().map(|(p, _)| format!("{} dBm", g(p))).unwrap_or_default(),
                num: Some(|a| a.power_level().map(|p| p.0 as f64)),
                centered: true,
                auto_hide: true,
            },
        ];
        for k in [
            "label",
            "mld_mac",
            "iface",
            "center",
            "ap_power_6g",
            "phy_caps",
            "bss_color",
            "basic_rates",
            "b_rates",
            "akm",
            "pmf",
            "group_mgmt",
            "rsnx",
            "mobility_domain",
            "beacon_interval",
            "dtim",
            "last_seen",
        ] {
            let f = field(k).unwrap();
            v.push(Column { key: f.key, header: f.label, get: f.get, num: f.num, centered: f.num.is_some(), auto_hide: k == "label" });
        }
        v
    })
}

pub fn column(key: &str) -> Option<&'static Column> {
    columns().iter().find(|c| c.key == key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_unique() {
        let mut k: Vec<_> = FIELDS.iter().map(|f| f.key).collect();
        k.sort();
        let n = k.len();
        k.dedup();
        assert_eq!(n, k.len());
        assert_eq!(columns().len(), 38);
    }
}
