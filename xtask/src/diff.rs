//! Differential check of our decoder against WaveScope's parser.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use wavers_core::backend::replay::Fixture;
use wavers_core::derive::derive;
use wavers_core::model::Bss;

/// Same field set the oracle script prints.
pub fn comparable(b: &Bss) -> Value {
    let opt_s = |v: &Option<String>| v.clone().map(Value::from).unwrap_or(Value::Null);
    json!({
        "ssid": b.ssid.text(),
        "freq_mhz": b.freq_mhz,
        "dbm": b.dbm_exact.map(|d| d.round() as i64),
        "wifi_gen": b.wifi_gen.map(|g| g.label()),
        "width_mhz": b.width_mhz,
        "center_mhz": b.center_mhz,
        "channel_span": b.channel_span(),
        "akms": b.security.akms,
        "pmf": b.security.pmf.map(|p| p.label()),
        "security": b.security.label,
        "max_rate_mbps": b.max_rate_mbps as f64,
        "station_count": b.station_count,
        "chan_util": b.chan_util,
        "dtim_period": b.dtim_period,
        "country": opt_s(&b.country),
        "country_power": opt_s(&b.country_power),
        "bss_color": b.bss_color,
        "basic_rates": opt_s(&b.basic_rates),
        "has_11b_rates": b.has_11b_rates,
        "rrm": b.rrm,
        "btm": b.btm,
        "ft": b.ft,
        "mobility_domain": opt_s(&b.mobility_domain),
        "phy_cap_summary": b.phy_cap_summary,
        "he_eht_features": b.he_eht_features,
        "tpc_tx_power_dbm": b.tpc_tx_power_dbm,
        "power_constraint_db": b.power_constraint_db,
        "wps_manufacturer": opt_s(&b.wps_manufacturer),
        "ap_name": opt_s(&b.ap_name),
        "group_mgmt_cipher": opt_s(&b.security.group_mgmt_cipher),
        "mld_mac": b.mld_mac.map(|m| m.to_string()),
        "beacon_interval_tu": b.beacon_interval_tu,
        "rsnx": b.security.rsnx.join(", "),
        "phy_mode": b.phy_mode(),
        "kvr": b.kvr_flags(),
    })
}

fn num_eq(a: &Value, b: &Value) -> bool {
    match (a.as_f64(), b.as_f64()) {
        (Some(x), Some(y)) => (x - y).abs() < 1e-6,
        _ => a == b,
    }
}

pub fn diff_wavescope(fixture: &Path, wavescope: &Path, verbose: bool) -> Result<()> {
    let iw_text = fixture.with_extension("iw.txt");
    if !iw_text.exists() {
        bail!("{} missing; capture with --with-iw", iw_text.display());
    }
    let py = wavescope.join(".venv/bin/python");
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("oracle/wavescope_oracle.py");
    let out = Command::new(&py).arg(&script).arg(wavescope).arg(&iw_text).output().with_context(|| format!("running {}", py.display()))?;
    if !out.status.success() {
        bail!("oracle failed: {}", String::from_utf8_lossy(&out.stderr));
    }
    let oracle: BTreeMap<String, Value> = serde_json::from_slice(&out.stdout)?;

    let fx = Fixture::load(fixture)?;
    let frame = fx.frames.last().context("no frames")?;
    let ours: BTreeMap<String, Value> =
        frame.bss.iter().map(|r| (r.bssid.to_string(), comparable(&derive(r, &frame.iface.name)))).collect();

    let mut compared: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let mut only_ours = 0;
    let mut known: BTreeMap<&str, usize> = BTreeMap::new();
    for (bssid, o) in &ours {
        let Some(w) = oracle.get(bssid) else {
            only_ours += 1;
            continue;
        };
        let he_known = w.get("_he_rx_sets_seen").and_then(Value::as_bool).unwrap_or(true);
        let is_he = matches!(o["wifi_gen"].as_str(), Some("WiFi 6" | "WiFi 6E"));
        for (k, ov) in o.as_object().unwrap() {
            if k == "max_rate_mbps" && is_he && !he_known {
                *known.entry("max_rate_mbps (iw omitted HE MCS map)").or_default() += 1;
                continue;
            }
            let wv = w.get(k).unwrap_or(&Value::Null);
            let e = compared.entry(k.clone()).or_default();
            e.0 += 1;
            // signal is sampled at a different moment: allow drift
            let same = if k == "dbm" {
                match (ov.as_i64(), wv.as_i64()) {
                    (Some(a), Some(b)) => (a - b).abs() <= 6,
                    _ => ov == wv,
                }
            } else {
                num_eq(ov, wv)
            };
            if !same {
                e.1 += 1;
                if verbose {
                    println!("{bssid} {k}: ours={ov} wavescope={wv}");
                }
            }
        }
    }
    let only_ws = oracle.keys().filter(|k| !ours.contains_key(*k)).count();
    println!("BSS: {} common, {only_ours} only in fixture, {only_ws} only in iw text", ours.len() - only_ours);
    let mut fails = 0;
    for (k, (n, bad)) in &compared {
        let mark = if *bad == 0 { "ok  " } else { "DIFF" };
        if *bad > 0 {
            fails += 1;
        }
        println!("{mark} {k:<22} {n:>3} compared {bad:>3} mismatched");
    }
    for (k, n) in &known {
        println!("skip {k}: {n} BSS (known iw-text limitation)");
    }
    println!("{}", if fails == 0 { "PASS" } else { "FAIL" });
    Ok(())
}
