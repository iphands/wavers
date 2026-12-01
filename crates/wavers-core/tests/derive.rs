//! WaveScope's iw-text parser tests (tests/test_core.py), re-expressed as
//! hand-assembled IE byte vectors through the full derive path.

use wavers_core::backend::RawBss;
use wavers_core::derive::{SecurityInputs, derive, security_label};
use wavers_core::model::{MacAddr, Pmf};

fn ie(id: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![id, body.len() as u8];
    v.extend_from_slice(body);
    v
}

fn ext(x: u8, body: &[u8]) -> Vec<u8> {
    let mut b = vec![x];
    b.extend_from_slice(body);
    ie(255, &b)
}

fn raw(freq: u32, ies: Vec<u8>) -> RawBss {
    RawBss {
        bssid: "00:11:22:33:44:55".parse().unwrap(),
        freq_mhz: freq,
        freq_offset_khz: None,
        signal_mbm: Some(-5700),
        signal_unspec: None,
        seen_ms_ago: Some(100),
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
        ies,
        beacon_ies: vec![],
    }
}

fn ht_cap() -> Vec<u8> {
    let mut b = vec![0x6e, 0x01, 0x17];
    let mut mcs = [0u8; 16];
    mcs[0] = 0xff;
    mcs[1] = 0xff;
    b.extend(mcs);
    b.extend([0u8; 7]);
    ie(45, &b)
}

fn vht_cap() -> Vec<u8> {
    ie(191, &[0, 0, 0, 0, 0xfa, 0xff, 0, 0, 0xfa, 0xff, 0, 0])
}

fn vht_op(w: u8, s0: u8, s1: u8) -> Vec<u8> {
    ie(192, &[w, s0, s1, 0, 0])
}

/// HE capabilities: PHY byte 0 width bits, ≤80 RX map and optional 160 map.
fn he_cap(phy0: u8, le80: u16, m160: Option<u16>) -> Vec<u8> {
    let mut b = vec![0u8; 6];
    let mut phy = [0u8; 11];
    phy[0] = phy0;
    b.extend(phy);
    b.extend(le80.to_le_bytes());
    b.extend(le80.to_le_bytes());
    if let Some(m) = m160 {
        b.extend(m.to_le_bytes());
        b.extend(m.to_le_bytes());
    }
    ext(35, &b)
}

/// HE operation with 6 GHz Operation Information.
fn he_op_6g(primary: u8, width: u8, reg: u8, ccfs0: u8, ccfs1: u8) -> Vec<u8> {
    ext(36, &[0x00, 0x00, 0x02, 5, 0xfc, 0xff, primary, width | (reg << 3), ccfs0, ccfs1, 6])
}

fn rsne(akms: &[u8], caps: Option<u16>) -> Vec<u8> {
    let mut b = vec![1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4];
    b.extend((akms.len() as u16).to_le_bytes());
    for a in akms {
        b.extend([0x00, 0x0f, 0xac, *a]);
    }
    if let Some(c) = caps {
        b.extend(c.to_le_bytes());
    }
    ie(48, &b)
}

#[test]
fn vht_160_via_ccfs1() {
    let b = derive(&raw(5180, [vht_cap(), vht_op(1, 42, 50)].concat()), "wlan0");
    assert_eq!((b.width_mhz, b.center_mhz), (160, Some(5250)));
}

#[test]
fn vht_80p80_places_primary_segment() {
    let b = derive(&raw(5180, [vht_cap(), vht_op(1, 42, 155)].concat()), "wlan0");
    assert_eq!((b.width_mhz, b.center_mhz, b.is_80p80, b.center2_mhz), (80, Some(5210), true, Some(5775)));
    let b = derive(&raw(5180, [vht_cap(), vht_op(1, 42, 58)].concat()), "wlan0");
    assert!(b.is_80p80 && b.width_mhz == 80);
}

#[test]
fn he_160_rate_uses_160_mcs_set() {
    // ≤80: 4 SS MCS 0-11 (0xffaa); 160: 2 SS MCS 0-11 (0xfffa)
    let ies = [ht_cap(), vht_cap(), vht_op(1, 106, 114), he_cap(1 << 3, 0xffaa, Some(0xfffa))].concat();
    let b = derive(&raw(5500, ies), "wlan0");
    assert_eq!(b.width_mhz, 160);
    assert_eq!(b.max_rate_mbps, 2402.0);
}

#[test]
fn pmf_na_without_rsn_and_rrm_needs_bit_1() {
    let b = derive(&raw(2437, ie(70, &[0x00, 0x00, 0x00, 0x10, 0x00])), "wlan0");
    assert_eq!(b.security.pmf, Some(Pmf::NotApplicable));
    assert!(!b.rrm);
    let b = derive(&raw(2437, ie(70, &[0x02, 0, 0, 0, 0])), "wlan0");
    assert!(b.rrm);
}

#[test]
fn six_ghz_ap_power_type_table_e13() {
    for (reg, want) in [(8, "Indoor Standard Power"), (7, "AP role not relevant"), (5, "Reserved (5)"), (1, "Standard Power (SP)")] {
        let ies = [he_cap(1 << 2, 0xfffa, None), he_op_6g(37, 2, reg, 39, 0)].concat();
        let b = derive(&raw(6135, ies), "wlan0");
        assert_eq!(b.he_6ghz_ap_type.as_deref(), Some(want));
        assert_eq!((b.width_mhz, b.center_mhz), (80, Some(6145)));
        assert_eq!(b.wifi_gen.unwrap().label(), "WiFi 6E");
        assert!(b.is_psc());
    }
}

#[test]
fn six_ghz_he_160_vs_80p80() {
    let ies = [he_cap(0x0c, 0xfffa, Some(0xfffa)), he_op_6g(37, 3, 0, 39, 47)].concat();
    let b = derive(&raw(6135, ies), "wlan0");
    assert_eq!((b.width_mhz, b.center_mhz, b.is_80p80), (160, Some(6185), false));
}

#[test]
fn eht_320_with_puncturing_and_mld() {
    let mut eht_cap = vec![0u8, 0];
    let mut phy = [0u8; 9];
    phy[0] = 1 << 1; // 320 MHz in 6 GHz
    eht_cap.extend(phy);
    eht_cap.extend([0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22]); // 2 SS up to MCS 13 for ≤80/160/320
    let eht_op = [0x03, 0, 0, 0, 0, 0x04, 31, 31, 0x04, 0x00];
    let ml = [0xb0, 0x01, 0x0d, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0, 0, 0, 0, 0, 0];
    let ies =
        [he_cap(0x0c, 0xfffa, Some(0xfffa)), he_op_6g(37, 3, 1, 39, 47), ext(108, &eht_cap), ext(106, &eht_op), ext(107, &ml)].concat();
    let b = derive(&raw(6135, ies), "wlan0");
    assert_eq!(b.wifi_gen.unwrap().label(), "WiFi 7");
    assert_eq!((b.width_mhz, b.center_mhz), (320, Some(6105)));
    assert_eq!(b.punct_bitmap, 0x0004);
    assert_eq!(b.mld_mac, Some("02:11:22:33:44:55".parse::<MacAddr>().unwrap()));
    assert_eq!(b.channel_span(), "1\u{2013}61");
    assert_eq!(b.max_rate_mbps, 5765.0);
}

#[test]
fn ht40_above_from_ht_operation() {
    let b = derive(&raw(2437, [ht_cap(), ie(61, &[6, 0x05, 0, 0, 0, 0])].concat()), "wlan0");
    assert_eq!((b.width_mhz, b.center_mhz), (40, Some(2447)));
    assert_eq!(b.channel_span(), "6\u{2013}10");
    assert_eq!(b.wifi_gen.unwrap().label(), "WiFi 4");
    assert_eq!(b.phy_mode(), "B/G/N");
}

#[test]
fn proprietary_24ghz_vht_is_not_wifi5() {
    let b = derive(&raw(2412, [ht_cap(), vht_cap()].concat()), "wlan0");
    assert!(b.vht_24_proprietary);
    assert_eq!(b.wifi_gen.unwrap().label(), "WiFi 4");
}

#[test]
fn tpc_sign_and_range_and_group_mgmt_cipher() {
    let mut rsn = rsne(&[12], Some(0x00c0));
    // pmkid count 0 + BIP-GMAC-256
    rsn[1] += 6;
    rsn.extend([0, 0, 0x00, 0x0f, 0xac, 12]);
    let b = derive(&raw(5180, [ie(35, &[250, 0]), rsn].concat()), "wlan0");
    assert_eq!(b.tpc_tx_power_dbm, Some(-6));
    assert_eq!(b.security.group_mgmt_cipher.as_deref(), Some("BIP-GMAC-256"));
    assert_eq!(b.security.label, "WPA3 (802.1X-192)");
    let b = derive(&raw(5180, ie(35, &[63, 0])), "wlan0");
    assert_eq!(b.tpc_tx_power_dbm, None);
}

#[test]
fn hidden_ssid_and_wep() {
    let mut r = raw(2412, ie(0, &[0, 0, 0]));
    r.capability = Some(0x0011);
    let b = derive(&r, "wlan0");
    assert!(b.ssid.is_hidden());
    assert_eq!(b.security.label, "WEP");
    assert!(b.display_ssid().starts_with("<hidden>"));
}

#[test]
fn dtim_comes_from_beacon_set() {
    let mut r = raw(5180, ie(0, b"x"));
    r.beacon_ies = [ie(0, b"x"), ie(5, &[0, 3, 0, 0])].concat();
    assert_eq!(derive(&r, "w").dtim_period, Some(3));
}

fn label(akms: &[&str], rsn: bool, wpa1: bool, pmf: Pmf, owe_tm: bool, ovr: &[&str]) -> String {
    let akms: Vec<String> = akms.iter().map(|s| s.to_string()).collect();
    let ovr: Vec<String> = ovr.iter().map(|s| s.to_string()).collect();
    security_label(&SecurityInputs {
        akms: &akms,
        has_rsn: rsn,
        has_wpa1: wpa1,
        privacy: rsn || wpa1,
        pmf: Some(pmf),
        owe_transition: owe_tm,
        override_akms: &ovr,
    })
}

#[test]
fn security_labels() {
    assert_eq!(label(&["PSK"], true, false, Pmf::No, false, &[]), "WPA2 (PSK)");
    assert_eq!(label(&["PSK", "SAE"], true, false, Pmf::Optional, false, &[]), "WPA2/WPA3 (PSK/SAE)");
    assert_eq!(label(&["PSK"], true, true, Pmf::No, false, &[]), "WPA/WPA2 (PSK)");
    assert_eq!(label(&[], false, false, Pmf::NotApplicable, true, &[]), "Open (OWE transition)");
    assert_eq!(label(&["802.1X/SHA-256"], true, false, Pmf::Required, false, &[]), "WPA3 (802.1X)");
    assert_eq!(label(&["802.1X/SUITE-B"], true, false, Pmf::Required, false, &[]), "WPA2 (802.1X)");
    assert_eq!(label(&["802.1X/SUITE-B-192"], true, false, Pmf::Required, false, &[]), "WPA3 (802.1X-192)");
    assert_eq!(label(&["OWE"], true, false, Pmf::Required, false, &[]), "OWE");
    assert_eq!(label(&["PSK"], true, false, Pmf::Optional, false, &["SAE-EXT-KEY"]), "WPA2 (PSK) (+WPA3 override)");
    assert_eq!(label(&["PSK"], false, true, Pmf::NotApplicable, false, &[]), "WPA (PSK)");
}
