//! WaveScope's issue/collision tests (test_features.py, test_core.py).

use wavers_core::analysis::find_bss_color_collisions;
use wavers_core::backend::RawBss;
use wavers_core::derive::{SecurityInputs, derive, security_label};
use wavers_core::issues::{IssueSettings, detect_issues};
use wavers_core::model::{Bss, Pmf, Ssid};

fn ap(bssid: &str, freq: u32) -> Bss {
    let raw = RawBss {
        bssid: bssid.parse().unwrap(),
        freq_mhz: freq,
        freq_offset_khz: None,
        signal_mbm: Some(-6000),
        signal_unspec: None,
        seen_ms_ago: None,
        last_seen_boottime_ns: None,
        tsf: None,
        beacon_tsf: None,
        beacon_interval: Some(100),
        capability: Some(0x0011),
        status: None,
        presp_data: false,
        chain_signal: vec![],
        mld_addr: None,
        mlo_link_id: None,
        ies: vec![],
        beacon_ies: vec![],
    };
    let mut b = derive(&raw, "wlan0");
    b.decoded = true;
    b.ssid = Ssid(b"Corp".to_vec());
    sec(&mut b, &["PSK"], true, false, Pmf::No);
    b
}

fn sec(b: &mut Bss, akms: &[&str], rsn: bool, wpa1: bool, pmf: Pmf) {
    b.security.akms = akms.iter().map(|s| s.to_string()).collect();
    b.security.has_rsn = rsn;
    b.security.has_wpa1 = wpa1;
    b.security.pmf = Some(pmf);
    b.security.label = security_label(&SecurityInputs {
        akms: &b.security.akms,
        has_rsn: rsn,
        has_wpa1: wpa1,
        privacy: b.security.privacy,
        pmf: Some(pmf),
        owe_transition: false,
        override_akms: &[],
    });
}

fn checks(v: &[Bss]) -> Vec<String> {
    checks_cfg(v, &IssueSettings::default())
}

fn checks_cfg(v: &[Bss], cfg: &IssueSettings) -> Vec<String> {
    detect_issues(v, cfg).into_iter().map(|i| i.check).collect()
}

#[test]
fn security_checks() {
    let mut wep = ap("74:11:b2:c7:22:40", 5180);
    sec(&mut wep, &[], false, false, Pmf::NotApplicable);
    assert_eq!(wep.security.label, "WEP");
    assert!(checks(&[wep.clone()]).contains(&"wep".into()));
    let mut open = wep.clone();
    open.security.privacy = false;
    sec(&mut open, &[], false, false, Pmf::NotApplicable);
    assert!(checks(&[open]).contains(&"open".into()));
    let mut tkip = ap("74:11:b2:c7:22:40", 5180);
    sec(&mut tkip, &["PSK"], true, true, Pmf::No);
    assert!(checks(&[tkip]).contains(&"tkip".into()));
    assert!(checks(&[ap("74:11:b2:c7:22:40", 6135)]).contains(&"six_ghz_security".into()));
    let mut sae = ap("74:11:b2:c7:22:40", 5180);
    sec(&mut sae, &["SAE"], true, false, Pmf::No);
    assert!(checks(&[sae]).contains(&"sae_without_pmf".into()));
    let mut ok6 = ap("84:78:48:ea:44:d7", 6135);
    sec(&mut ok6, &["SAE"], true, false, Pmf::Required);
    assert!(!checks(&[ok6]).contains(&"six_ghz_security".into()));
    let mut trans6 = ap("84:78:48:ea:44:d7", 6135);
    sec(&mut trans6, &["PSK", "SAE"], true, false, Pmf::Optional);
    assert!(checks(&[trans6]).contains(&"six_ghz_security".into()));
}

#[test]
fn rf_checks() {
    let mut b = ap("74:11:b2:c7:22:40", 2412);
    b.has_11b_rates = Some(true);
    b.basic_rates = Some("1 2 5.5 11".into());
    assert!(checks(&[b]).contains(&"b_rates".into()));
    let mut w = ap("74:11:b2:c7:22:40", 2437);
    w.width_mhz = 40;
    assert!(checks(&[w]).contains(&"wide_24".into()));
    let mut o1 = ap("00:11:22:33:44:50", 2412);
    o1.dbm_exact = Some(-60.0);
    let mut o2 = ap("00:aa:bb:cc:dd:e0", 2422);
    o2.dbm_exact = Some(-65.0);
    assert!(checks(&[o1.clone(), o2.clone()]).contains(&"overlap_24".into()));
    o2.dbm_exact = Some(-90.0);
    assert!(!checks(&[o1, o2]).contains(&"overlap_24".into()));
}

#[test]
fn ssid_consistency_ignores_6ghz_transition_design() {
    let mut a5 = ap("84:78:48:ea:44:d6", 5745);
    sec(&mut a5, &["PSK", "SAE"], true, false, Pmf::Optional);
    let mut a6 = ap("84:78:48:ea:44:d7", 6135);
    sec(&mut a6, &["SAE"], true, false, Pmf::Required);
    assert!(!checks(&[a5.clone(), a6.clone()]).contains(&"ssid_mismatch".into()));
    let mut a5b = ap("84:78:48:ea:44:e6", 5180);
    sec(&mut a5b, &["PSK", "SAE"], true, false, Pmf::No);
    assert!(checks(&[a5, a6, a5b]).contains(&"ssid_mismatch".into()));
}

#[test]
fn disabled_check_and_thresholds() {
    let mut wep = ap("74:11:b2:c7:22:40", 5180);
    sec(&mut wep, &[], false, false, Pmf::NotApplicable);
    let mut cfg = IssueSettings::default();
    cfg.enabled.insert("wep".into(), false);
    assert!(!checks_cfg(&[wep], &cfg).contains(&"wep".into()));
    let radio: Vec<Bss> = (0..5)
        .map(|i| {
            let mut b = ap(&format!("74:11:b2:c7:22:4{i}"), 5180);
            b.ssid = Ssid(format!("S{i}").into_bytes());
            b
        })
        .collect();
    assert!(checks(&radio).contains(&"many_ssids".into()));
    cfg.max_ssids = 5;
    assert!(!checks_cfg(&radio, &cfg).contains(&"many_ssids".into()));
}

#[test]
fn six_ghz_discovery() {
    let mut off = ap("84:78:48:ea:44:d7", 6155);
    sec(&mut off, &["SAE"], true, false, Pmf::Required);
    assert!(checks(&[off.clone()]).contains(&"six_ghz_discovery".into()));
    let mut adv = ap("84:78:48:ea:44:d6", 5180);
    adv.rnr.push(wavers_ie::RnrNeighbor {
        op_class: 131,
        channel: 41,
        bssid: Some([0x84, 0x78, 0x48, 0xea, 0x44, 0xd7]),
        short_ssid: None,
        same_ssid: None,
        colocated: None,
    });
    assert!(!checks(&[off, adv]).contains(&"six_ghz_discovery".into()));
}

#[test]
fn bss_color_collisions_skip_same_radio() {
    let mk = |b: &str, ch: u32, col: u8| {
        let mut a = ap(b, 5000 + 5 * ch);
        a.width_mhz = 80;
        a.bss_color = Some(col);
        a
    };
    let v = vec![
        mk("74:11:B2:C7:22:40", 36, 12),
        mk("74:11:B2:C7:22:50", 36, 12),
        mk("74:11:B2:C7:22:41", 36, 12),
        mk("84:78:48:EA:44:D7", 149, 7),
        mk("8A:78:48:EA:44:D7", 149, 7),
    ];
    let mut keys: Vec<String> = find_bss_color_collisions(&v).keys().map(|m| m.to_string()).collect();
    keys.sort();
    assert_eq!(keys, vec!["74:11:b2:c7:22:40", "74:11:b2:c7:22:41", "74:11:b2:c7:22:50"]);
}
