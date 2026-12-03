//! Engine scan-cycle behaviour: an associated AP that switches channel leaves
//! two cfg80211 entries for its BSSID (the stale one still "associated").

use std::sync::Arc;

use wavers_core::backend::replay::{Fixture, Frame, ReplayBackend};
use wavers_core::backend::{BssStatus, IfaceInfo, IfaceType, RawBss, RawStation, RawSurvey};
use wavers_core::engine::{Engine, EngineConfig, Snapshot, collapse_by_bssid};
use wavers_core::model::MacAddr;
use wavers_core::vendor::OuiDb;

const AP: &str = "02:11:22:33:44:55";

fn ap() -> MacAddr {
    AP.parse().unwrap()
}

fn ssid_ie() -> Vec<u8> {
    let mut v = vec![0, 9];
    v.extend_from_slice(b"HandsNet5");
    v
}

fn raw(freq: u32, seen_ms_ago: u32, boot_ns: Option<u64>, status: Option<BssStatus>) -> RawBss {
    RawBss {
        bssid: ap(),
        freq_mhz: freq,
        freq_offset_khz: None,
        signal_mbm: Some(-5500),
        signal_unspec: None,
        seen_ms_ago: Some(seen_ms_ago),
        last_seen_boottime_ns: boot_ns,
        tsf: None,
        beacon_tsf: None,
        beacon_interval: Some(100),
        capability: Some(0x0011),
        status,
        presp_data: false,
        chain_signal: vec![],
        mld_addr: None,
        mlo_link_id: None,
        ies: ssid_ie(),
        beacon_ies: vec![],
    }
}

fn stale() -> RawBss {
    raw(5260, 175_558, Some(1_000_000_000), Some(BssStatus::Associated))
}

fn current() -> RawBss {
    raw(5200, 4_861, Some(171_697_000_000), None)
}

fn iface(freq: Option<u32>) -> IfaceInfo {
    IfaceInfo {
        ifindex: 3,
        name: "wld0".into(),
        mac: None,
        wiphy: Some(0),
        iftype: IfaceType::Station,
        freq_mhz: freq,
        width_mhz: None,
        center1_mhz: None,
        center2_mhz: None,
        ssid: Some(b"HandsNet5".to_vec()),
        tx_power_mbm: None,
    }
}

fn frame(freq: Option<u32>, bss: Vec<RawBss>, survey: Vec<RawSurvey>) -> Frame {
    Frame {
        t_ms: 0,
        iface: iface(freq),
        bss,
        station: Some(RawStation { mac: ap(), signal_dbm: Some(-55), ..Default::default() }),
        survey,
    }
}

fn run(frames: Vec<Frame>) -> Vec<Snapshot> {
    let n = frames.len();
    let mut be = ReplayBackend::new(Fixture::new(frames));
    be.looping = false;
    let mut eng = Engine::new(Box::new(be), EngineConfig::default(), Arc::new(OuiDb::default()));
    (0..n).map(|_| eng.cycle()).collect()
}

fn only_ap(s: &Snapshot) -> &wavers_core::model::Bss {
    let v: Vec<_> = s.aps.iter().filter(|b| b.bssid == ap()).collect();
    assert_eq!(v.len(), 1, "expected one entry for {AP}, got {v:#?}");
    v[0]
}

#[test]
fn switched_ap_shows_on_new_channel_and_stays_associated() {
    for bss in [vec![stale(), current()], vec![current(), stale()]] {
        let snaps = run(vec![frame(Some(5200), bss, vec![])]);
        let b = only_ap(&snaps[0]);
        assert_eq!((b.freq_mhz, b.channel), (5200, 40));
        assert!(b.associated);
        assert!(b.link.is_some());
        assert!(!b.lingering);
    }
}

#[test]
fn recency_falls_back_to_seen_ms_ago() {
    let (mut s, mut c) = (stale(), current());
    s.last_seen_boottime_ns = None;
    c.last_seen_boottime_ns = None;
    let out = collapse_by_bssid(vec![s.clone(), c.clone()]);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].freq_mhz, 5200);
    assert!(out[0].associated());

    // A missing age counts as oldest.
    c.seen_ms_ago = None;
    let out = collapse_by_bssid(vec![c, s]);
    assert_eq!(out[0].freq_mhz, 5260);
}

#[test]
fn distinct_bssids_are_not_merged() {
    let mut other = current();
    other.bssid = "02:11:22:33:44:56".parse().unwrap();
    other.mld_addr = Some("02:aa:bb:cc:dd:ee".parse().unwrap());
    other.mlo_link_id = Some(1);
    let mut a = stale();
    a.mld_addr = other.mld_addr;
    a.mlo_link_id = Some(0);
    assert_eq!(collapse_by_bssid(vec![a, other]).len(), 2);
}

#[test]
fn survey_uses_interface_frequency() {
    let srv = |f, noise| RawSurvey { freq_mhz: f, noise_dbm: Some(noise), active_ms: Some(1000), busy_ms: Some(if f == 5200 { 250 } else { 900 }), ..Default::default() };
    let snaps = run(vec![frame(Some(5200), vec![stale(), current()], vec![srv(5260, -80), srv(5200, -95)])]);
    let link = only_ap(&snaps[0]).link.clone().unwrap();
    assert_eq!(link.noise_dbm, Some(-95));
    assert_eq!(link.channel_busy_pct, Some(25.0));
}

#[test]
fn ap_moves_on_next_cycle_without_a_ghost() {
    let snaps = run(vec![frame(Some(5260), vec![stale()], vec![]), frame(Some(5200), vec![stale(), current()], vec![])]);
    assert_eq!(only_ap(&snaps[0]).channel, 52);
    let b = only_ap(&snaps[1]);
    assert_eq!(b.channel, 40);
    assert!(b.associated && b.link.is_some());
    assert!(snaps[1].aps.iter().all(|b| !b.lingering));
}
