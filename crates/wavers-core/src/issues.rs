//! Configuration-issue detection (port of issues.py).

use std::collections::{BTreeMap, BTreeSet, HashSet};

use serde::{Deserialize, Serialize};

use crate::analysis::{ap_congestion, compute_channel_stats, find_bss_color_collisions, radios};
use crate::chan::{Band, is_psc};
use crate::model::{Bss, MacAddr, Pmf};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
    Info,
}

impl Severity {
    pub fn label(&self) -> &'static str {
        match self {
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Info => "info",
        }
    }
}

/// key → (default severity, description shown in Settings).
pub const CHECKS: &[(&str, Severity, &str)] = &[
    ("wep", Severity::Error, "WEP encryption"),
    ("open", Severity::Warning, "Open network (no encryption)"),
    ("tkip", Severity::Warning, "WPA1 / TKIP still enabled"),
    ("six_ghz_security", Severity::Error, "6 GHz security not compliant (PSK / PMF / transition)"),
    ("sae_without_pmf", Severity::Error, "WPA3 / OWE without the required PMF"),
    ("pmf_off", Severity::Info, "PMF disabled on WPA2"),
    ("b_rates", Severity::Warning, "802.11b rates enabled (2.4 GHz)"),
    ("wide_24", Severity::Warning, "40 MHz channel on 2.4 GHz"),
    ("overlap_24", Severity::Warning, "Overlapping 2.4 GHz channels"),
    ("high_util", Severity::Warning, "High channel utilization (BSS Load)"),
    ("congestion", Severity::Info, "Congested channel"),
    ("many_ssids", Severity::Warning, "Many SSIDs on one radio"),
    ("color_collision", Severity::Warning, "BSS color collision"),
    ("ssid_mismatch", Severity::Warning, "Inconsistent settings across one SSID"),
    ("six_ghz_discovery", Severity::Warning, "6 GHz BSS hard to discover"),
    ("dtim", Severity::Info, "Unusual DTIM / beacon interval"),
    ("hidden", Severity::Info, "Hidden SSID"),
];

fn severity_of(check: &str) -> Severity {
    CHECKS.iter().find(|c| c.0 == check).map_or(Severity::Info, |c| c.1)
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Issue {
    pub severity: Severity,
    pub check: String,
    pub title: String,
    pub detail: String,
    pub bssids: Vec<MacAddr>,
    pub ssid: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct IssueSettings {
    pub enabled: BTreeMap<String, bool>,
    pub overlap_dbm: i32,
    pub util_pct: u8,
    pub max_ssids: usize,
    pub congestion_score: u8,
}

impl Default for IssueSettings {
    fn default() -> Self {
        Self {
            enabled: CHECKS.iter().map(|c| (c.0.to_string(), true)).collect(),
            overlap_dbm: -80,
            util_pct: 60,
            max_ssids: 4,
            congestion_score: 70,
        }
    }
}

impl IssueSettings {
    pub fn on(&self, k: &str) -> bool {
        self.enabled.get(k).copied().unwrap_or(true)
    }
}

const SAE: &[&str] = &["SAE", "FT/SAE", "SAE-EXT-KEY", "FT/SAE-EXT-KEY"];
const PSK: &[&str] = &["PSK", "FT/PSK", "PSK/SHA-256", "PSK/SHA-384", "FT/PSK/SHA-384"];
const WPA3_ENT: &[&str] = &["802.1X/SHA-256", "802.1X/SUITE-B-192", "FT/802.1X/SHA-384"];

fn has(b: &Bss, set: &[&str]) -> bool {
    b.security.akms.iter().any(|a| set.contains(&a.as_str()))
}

fn pmf_lower(b: &Bss) -> String {
    b.security.pmf.map(|p| p.label().to_lowercase()).unwrap_or_else(|| "unknown".into())
}

fn ssids(r: &[&Bss]) -> String {
    let mut seen: Vec<String> = Vec::new();
    for a in r {
        let s = a.display_ssid();
        if !seen.contains(&s) {
            seen.push(s);
        }
    }
    seen.join(", ")
}

pub fn detect_issues(aps: &[impl AsRef<Bss>], cfg: &IssueSettings) -> Vec<Issue> {
    let live: Vec<&Bss> = aps.iter().map(AsRef::as_ref).filter(|a| !a.lingering).collect();
    let mut out: Vec<Issue> = Vec::new();
    let mut add = |check: &str, title: String, detail: String, bss: &[&Bss]| {
        if cfg.on(check) {
            out.push(Issue {
                severity: severity_of(check),
                check: check.into(),
                title,
                detail,
                bssids: bss.iter().map(|a| a.bssid).collect(),
                ssid: bss.first().map(|a| a.display_ssid()).unwrap_or_default(),
            });
        }
    };

    for &ap in &live {
        let sec = ap.security.label.as_str();
        if sec == "WEP" {
            add("wep", "WEP encryption".into(), "WEP is broken and limits clients to legacy rates; use WPA2/WPA3.".into(), &[ap]);
        } else if sec == "Open" {
            add("open", "Open network".into(), "No encryption. Consider OWE (Enhanced Open) or WPA2/WPA3.".into(), &[ap]);
        }
        let tkip = |v: &[String]| v.iter().any(|c| c == "TKIP");
        if ap.security.has_wpa1 || tkip(&ap.security.pairwise) || tkip(&ap.security.wpa_pairwise) {
            add(
                "tkip",
                "WPA1 / TKIP enabled".into(),
                "TKIP is deprecated and HT/VHT/HE rates are not allowed with it; clients on TKIP fall back to 54 Mbps.".into(),
                &[ap],
            );
        }
        let (sae, psk, owe, ent3) = (has(ap, SAE), has(ap, PSK), has(ap, &["OWE"]), has(ap, WPA3_ENT));
        let pmf = ap.security.pmf;
        if ap.band == Some(Band::G6) && ap.decoded {
            let mut p: Vec<String> = Vec::new();
            if psk {
                p.push("PSK AKM (WPA2 or WPA2/WPA3 transition)".into());
            }
            if !(sae || owe || ent3) {
                p.push(format!("no WPA3/OWE AKM ({sec})"));
            }
            if pmf != Some(Pmf::Required) {
                p.push(format!("PMF {} (must be required)", pmf_lower(ap)));
            }
            if !p.is_empty() {
                add(
                    "six_ghz_security",
                    "6 GHz security not compliant".into(),
                    format!(
                        "6 GHz requires WPA3-Personal (SAE), WPA3-Enterprise or OWE with PMF required, and no transition mode: {}.",
                        p.join("; ")
                    ),
                    &[ap],
                );
            }
        }
        if sae && !psk && pmf != Some(Pmf::Required) {
            add(
                "sae_without_pmf",
                "WPA3-Personal without PMF required".into(),
                format!("A WPA3-Personal (SAE-only) BSS must set PMF to required; this BSS has PMF {}.", pmf_lower(ap)),
                &[ap],
            );
        } else if sae && psk && pmf == Some(Pmf::No) {
            add(
                "sae_without_pmf",
                "WPA2/WPA3 transition without PMF".into(),
                "WPA3 transition mode requires PMF capable (optional); PMF is disabled here.".into(),
                &[ap],
            );
        }
        if owe && pmf != Some(Pmf::Required) {
            add("sae_without_pmf", "OWE without PMF required".into(), "Enhanced Open (OWE) requires PMF.".into(), &[ap]);
        }
        if sec.starts_with("WPA2 (") && pmf == Some(Pmf::No) {
            add(
                "pmf_off",
                "PMF disabled".into(),
                "WPA2 with PMF capable (optional) is recommended; it protects deauth/disassoc frames.".into(),
                &[ap],
            );
        }
        if ap.band == Some(Band::G2_4) && ap.has_11b_rates == Some(true) {
            add(
                "b_rates",
                "802.11b rates enabled".into(),
                format!(
                    "Basic/supported rates include 1-11 Mbps (basic: {}); beacons and legacy clients then use slow DSSS/CCK airtime.",
                    ap.basic_rates.as_deref().filter(|s| !s.is_empty()).unwrap_or("?")
                ),
                &[ap],
            );
        }
        if ap.band == Some(Band::G2_4) && ap.width_mhz >= 40 {
            add(
                "wide_24",
                "40 MHz on 2.4 GHz".into(),
                "A 40 MHz channel covers most of the 2.4 GHz band and overlaps every neighbour.".into(),
                &[ap],
            );
        }
        if let Some(u) = ap.chan_util_pct()
            && u >= cfg.util_pct
        {
            add(
                "high_util",
                format!("Channel utilization {u}%"),
                format!("BSS Load reports {u}% airtime in use (threshold {}%).", cfg.util_pct),
                &[ap],
            );
        }
        if let Some(d) = ap.dtim_period
            && d > 3
        {
            add("dtim", format!("DTIM {d}"), "A DTIM above 3 delays broadcast/multicast for power-saving clients.".into(), &[ap]);
        }
        if let Some(bi) = ap.beacon_interval_tu
            && bi != 100
        {
            add("dtim", format!("Beacon interval {bi} TU"), "Non-default beacon interval (100 TU is the norm).".into(), &[ap]);
        }
        if ap.ssid.is_hidden() {
            add("hidden", "Hidden SSID".into(), "Hiding the SSID adds no security and makes clients probe for it.".into(), &[ap]);
        }
    }

    let rads = radios(&live);
    if cfg.on("overlap_24") {
        let strong: Vec<&Vec<&Bss>> =
            rads.iter().filter(|r| r[0].band == Some(Band::G2_4) && r[0].dbm() >= cfg.overlap_dbm && r[0].channel > 0).collect();
        for (i, ra) in strong.iter().enumerate() {
            for rb in &strong[i + 1..] {
                let (a, b) = (ra[0], rb[0]);
                let d = a.channel.abs_diff(b.channel);
                if (1..=4).contains(&d) {
                    let both: Vec<&Bss> = ra.iter().chain(rb.iter()).copied().collect();
                    add(
                        "overlap_24",
                        format!("Overlap: ch {} / ch {}", a.channel, b.channel),
                        format!(
                            "{} (ch {}) and {} (ch {}): 20 MHz channels {} MHz apart overlap partially and interfere without being able to share airtime (use 1/6/11, or 1/5/9/13 where allowed).",
                            ssids(ra),
                            a.channel,
                            ssids(rb),
                            b.channel,
                            d * 5
                        ),
                        &both,
                    );
                }
            }
        }
    }

    if cfg.on("congestion") {
        let stats = compute_channel_stats(&live);
        let mut flagged: HashSet<(Band, u16)> = HashSet::new();
        for &ap in &live {
            if let (Some(band), Some(st)) = (ap.band, ap_congestion(ap, &stats))
                && st.score >= cfg.congestion_score
                && flagged.insert((band, st.channel))
            {
                add("congestion", format!("Congested {} ch {}", band.label(), st.channel), format!("{} (heuristic).", st.summary()), &[ap]);
            }
        }
    }

    if cfg.on("color_collision") {
        let radio_of: BTreeMap<MacAddr, usize> = rads.iter().enumerate().flat_map(|(i, r)| r.iter().map(move |a| (a.bssid, i))).collect();
        let mut seen: BTreeSet<(usize, usize)> = BTreeSet::new();
        let coll = find_bss_color_collisions(&live);
        let mut keys: Vec<&MacAddr> = coll.keys().collect();
        keys.sort();
        for b in keys {
            for o in &coll[b] {
                let (Some(&ia), Some(&ib)) = (radio_of.get(b), radio_of.get(o)) else { continue };
                if ia == ib || !seen.insert((ia.min(ib), ia.max(ib))) {
                    continue;
                }
                let (ra, rb) = (&rads[ia.min(ib)], &rads[ia.max(ib)]);
                let both: Vec<&Bss> = ra.iter().chain(rb.iter()).copied().collect();
                add(
                    "color_collision",
                    format!("BSS color {} collision", ra[0].bss_color.unwrap_or(0)),
                    format!(
                        "{} ({} ch {}) and {} (ch {}) use the same BSS color on overlapping channels.",
                        ssids(ra),
                        ra[0].band.map_or("?", |b| b.label()),
                        ra[0].channel,
                        ssids(rb),
                        rb[0].channel
                    ),
                    &both,
                );
            }
        }
    }

    if cfg.on("many_ssids") {
        for r in &rads {
            if r.len() > cfg.max_ssids {
                add(
                    "many_ssids",
                    format!("{} SSIDs on one radio", r.len()),
                    format!("Each SSID sends its own beacons; more than {} per radio costs noticeable airtime.", cfg.max_ssids),
                    r,
                );
            }
        }
    }

    if cfg.on("ssid_mismatch") {
        let mut by_ssid: BTreeMap<String, Vec<&Bss>> = BTreeMap::new();
        for &ap in &live {
            if !ap.ssid.is_hidden() {
                by_ssid.entry(ap.ssid.text()).or_default().push(ap);
            }
        }
        type Getter = fn(&Bss) -> String;
        let attrs: [(&str, &str, Getter); 5] = [
            ("security", "security", |a| a.security.label.clone()),
            ("pmf", "PMF", |a| a.security.pmf.map(|p| p.label().to_string()).unwrap_or_default()),
            ("kvr", "802.11k/v/r", |a| a.kvr_flags()),
            ("md", "mobility domain (802.11r)", |a| a.mobility_domain.clone().unwrap_or_default()),
            ("country", "country code", |a| a.country.clone().unwrap_or_default()),
        ];
        for (ssid, group) in &by_ssid {
            if group.len() < 2 {
                continue;
            }
            for (key, what, get) in attrs {
                let mut members: Vec<&Bss> = group.clone();
                if key == "security" || key == "pmf" {
                    members.retain(|a| a.band != Some(Band::G6));
                }
                if key != "security" {
                    members.retain(|a| a.decoded);
                }
                if key == "md" && !members.iter().any(|a| a.ft) {
                    continue;
                }
                let values: BTreeSet<String> =
                    members.iter().map(|a| get(a)).map(|v| if v.is_empty() { "\u{2014}".into() } else { v }).collect();
                if values.len() > 1 {
                    add(
                        "ssid_mismatch",
                        format!("'{ssid}': {what} differs"),
                        format!(
                            "BSSIDs of one SSID advertise different {what}: {}. Clients roaming between them may fail or behave inconsistently.",
                            values.into_iter().collect::<Vec<_>>().join(", ")
                        ),
                        group,
                    );
                }
            }
        }
    }

    if cfg.on("six_ghz_discovery") {
        let advertised: HashSet<MacAddr> =
            live.iter().filter(|a| a.band != Some(Band::G6)).flat_map(|a| a.rnr.iter().filter_map(|n| n.bssid.map(MacAddr))).collect();
        for &ap in &live {
            if ap.band == Some(Band::G6) && !is_psc(Band::G6, ap.channel) && !advertised.contains(&ap.bssid) {
                add(
                    "six_ghz_discovery",
                    "6 GHz off-PSC, not advertised".into(),
                    format!(
                        "Primary ch {} is not a Preferred Scanning Channel and no visible 2.4/5 GHz BSS advertises it in a Reduced Neighbor Report, so many clients will not find it.",
                        ap.channel
                    ),
                    &[ap],
                );
            }
        }
    }

    out.sort_by(|a, b| (a.severity, &a.check, &a.ssid).cmp(&(b.severity, &b.check, &b.ssid)));
    out
}
