//! Channel planner scoring and recording rules.

use std::sync::Arc;

use wavers_core::backend::RawBss;
use wavers_core::chan::{Band, band_blocks};
use wavers_core::derive::derive;
use wavers_core::model::{Bss, Ssid};
use wavers_core::planner::{PlanOptions, Recommendation, Survey, candidate_blocks, plan};

fn ap(bssid: &str, freq: u32, dbm: f32, ssid: &str) -> Bss {
    let raw = RawBss {
        bssid: bssid.parse().unwrap(),
        freq_mhz: freq,
        freq_offset_khz: None,
        signal_mbm: Some((dbm * 100.0) as i32),
        signal_unspec: None,
        seen_ms_ago: Some(0),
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
    b.ssid = Ssid(ssid.as_bytes().to_vec());
    b
}

fn arcs(v: &[Bss]) -> Vec<Arc<Bss>> {
    v.iter().cloned().map(Arc::new).collect()
}

/// Record `n` fresh scans of `aps` in a named spot.
fn record(s: &mut Survey, spot: &str, aps: &[Bss], t0: f64, n: usize) {
    s.mark_spot(spot, t0);
    for i in 0..n {
        s.ingest(&arcs(aps), t0 + i as f64 * 10.0);
    }
}

fn target24() -> Bss {
    ap("02:00:00:00:00:10", 2437, -45.0, "Home")
}

#[test]
fn avoids_busy_channels_and_recommends_quiet_one() {
    let t = target24();
    let mut s = Survey::new(&t).unwrap();
    let air = [t.clone(), ap("10:00:00:00:01:00", 2412, -50.0, "A"), ap("10:00:00:00:02:00", 2437, -55.0, "B")];
    record(&mut s, "Kitchen", &air, 0.0, 3);
    let p = plan(&s, &PlanOptions::default());
    assert_eq!(p.candidates[0].channels, vec![11]);
    assert!(matches!(p.recommendation, Recommendation::Move { to: 0, from: Some(_), .. }));
    assert!(p.summary(20).contains("Move to channel 11"));
    let cur = p.current().unwrap();
    assert_eq!(cur.channels, vec![6]);
    assert_eq!(cur.contributors[0].ssid, "B");
}

#[test]
fn stays_when_gain_is_small() {
    let t = target24();
    let mut s = Survey::new(&t).unwrap();
    let air = [t.clone(), ap("10:00:00:00:01:00", 2412, -88.0, "A"), ap("10:00:00:00:02:00", 2437, -90.0, "B")];
    record(&mut s, "Office", &air, 0.0, 2);
    let p = plan(&s, &PlanOptions::default());
    assert!(matches!(p.recommendation, Recommendation::Stay { .. }), "{:?}", p.recommendation);
    assert!(p.summary(20).starts_with("Stay on channel 6"));
}

#[test]
fn own_radio_ignored_and_mesh_only_with_option() {
    let t = target24();
    let sibling = ap("02:00:00:00:00:11", 2437, -45.0, "Home-Guest"); // same radio
    let mesh = ap("20:00:00:00:05:00", 2437, -50.0, "Home"); // other node, same SSID
    let mut s = Survey::new(&t).unwrap();
    record(&mut s, "Hall", &[t.clone(), sibling, mesh], 0.0, 2);
    let p = plan(&s, &PlanOptions::default());
    let six = p.candidates.iter().find(|c| c.channels == vec![6]).unwrap();
    assert_eq!(six.contributors.len(), 1);
    assert_eq!(six.contributors[0].ssid, "Home");
    let p = plan(&s, &PlanOptions { ignore_own_ssid: true, ..Default::default() });
    let six = p.candidates.iter().find(|c| c.channels == vec![6]).unwrap();
    assert!(six.contributors.is_empty());
}

#[test]
fn ssids_of_one_neighbour_radio_count_once() {
    let t = target24();
    let one = [ap("30:00:00:00:07:00", 2462, -60.0, "X")];
    let three =
        [ap("30:00:00:00:07:00", 2462, -60.0, "X"), ap("30:00:00:00:07:01", 2462, -60.0, "Y"), ap("30:00:00:00:07:02", 2462, -60.0, "Z")];
    let lvl = |air: &[Bss]| {
        let mut s = Survey::new(&t).unwrap();
        let mut v = vec![t.clone()];
        v.extend_from_slice(air);
        record(&mut s, "Den", &v, 0.0, 1);
        let p = plan(&s, &PlanOptions::default());
        let c = p.candidates.iter().find(|c| c.channels == vec![11]).unwrap().clone();
        (c.avg_dbm, c.contributors[0].ssid_count)
    };
    let (a, _) = lvl(&one);
    let (b, n) = lvl(&three);
    assert!((a - b).abs() < 0.01);
    assert_eq!(n, 3);
}

#[test]
fn stale_cache_entries_are_not_recorded_again() {
    let t = target24();
    let mut s = Survey::new(&t).unwrap();
    s.mark_spot("A", 0.0);
    let mut n = ap("10:00:00:00:01:00", 2412, -50.0, "N");
    n.seen_ms_ago = Some(1000);
    s.ingest(&arcs(&[t.clone(), n.clone()]), 10.0);
    // Two seconds later the same reception is 3 s old: nothing new.
    n.seen_ms_ago = Some(3000);
    s.ingest(&arcs(&[t.clone(), n.clone()]), 12.0);
    assert_eq!(s.scan_count(), 1);
    assert_eq!(s.spots[0].obs.values().next().unwrap().len(), 1);
    n.seen_ms_ago = Some(200);
    s.ingest(&arcs(&[t.clone(), n]), 14.0);
    assert_eq!(s.scan_count(), 2);
}

#[test]
fn spots_weigh_equally_and_auto_segments() {
    let t = target24();
    let loud = [t.clone(), ap("10:00:00:00:01:00", 2412, -40.0, "Loud")];
    let quiet = [t.clone(), ap("10:00:00:00:01:00", 2412, -90.0, "Loud")];
    let mut a = Survey::new(&t).unwrap();
    record(&mut a, "Bedroom", &loud, 0.0, 1);
    record(&mut a, "Garage", &quiet, 100.0, 20);
    let mut b = Survey::new(&t).unwrap();
    record(&mut b, "Bedroom", &loud, 0.0, 20);
    record(&mut b, "Garage", &quiet, 300.0, 1);
    let ch1 = |s: &Survey| plan(s, &PlanOptions::default()).candidates.into_iter().find(|c| c.channels == vec![1]).unwrap();
    assert!((ch1(&a).avg_dbm - ch1(&b).avg_dbm).abs() < 0.5);
    assert_eq!(ch1(&a).worst_spot.as_deref(), Some("Bedroom"));

    let mut c = Survey::new(&t).unwrap();
    for i in 0..10 {
        c.ingest(&arcs(&loud), i as f64 * 10.0);
    }
    let names: Vec<_> = c.spots.iter().map(|s| (s.name.clone(), s.auto)).collect();
    assert_eq!(names.len(), 4); // 0-29, 30-59, 60-89, 90
    assert!(names.iter().all(|(n, auto)| *auto && n.starts_with("Segment")));
}

#[test]
fn candidate_sets() {
    let o = PlanOptions::default();
    let c = candidate_blocks(Band::G2_4, 20, &o, Some("US"));
    assert_eq!(c.iter().map(|x| x.0[0]).collect::<Vec<_>>(), vec![1, 6, 11]);
    let c = candidate_blocks(Band::G2_4, 20, &PlanOptions { nonstandard_24: true, ..o }, Some("DE"));
    assert_eq!(c.len(), 13);
    let c80 = candidate_blocks(Band::G5, 80, &o, None);
    let expect: Vec<Vec<u16>> = band_blocks(Band::G5, 80).into_iter().map(|b| b.1).filter(|b| b.iter().all(|&c| c <= 165)).collect();
    assert_eq!(c80.iter().map(|x| x.0.clone()).collect::<Vec<_>>(), expect);
    let no_dfs = candidate_blocks(Band::G5, 80, &PlanOptions { allow_dfs: false, ..o }, None);
    assert_eq!(no_dfs.iter().map(|x| x.0[0]).collect::<Vec<_>>(), vec![36, 149]);
}

#[test]
fn primary_hint_is_quietest_subchannel() {
    let mut t = ap("02:00:00:00:00:10", 5180, -45.0, "Home");
    t.width_mhz = 80;
    t.center_mhz = Some(5210);
    let mut s = Survey::new(&t).unwrap();
    // Neighbours on 36, 40 and 48 inside the 36-48 block; 44 is free.
    let air = [
        t.clone(),
        ap("10:00:00:00:01:00", 5180, -60.0, "a"),
        ap("10:00:00:00:02:00", 5200, -60.0, "b"),
        ap("10:00:00:00:03:00", 5240, -60.0, "c"),
    ];
    record(&mut s, "x", &air, 0.0, 1);
    let p = plan(&s, &PlanOptions::default());
    let blk = p.candidates.iter().find(|c| c.channels[0] == 36).unwrap();
    assert!(blk.current);
    assert_eq!(blk.primary_hint, 44);
}

#[test]
fn save_load_roundtrip_and_reject_foreign() {
    let t = target24();
    let mut s = Survey::new(&t).unwrap();
    record(&mut s, "Kitchen", &[t.clone(), ap("10:00:00:00:01:00", 2412, -50.0, "A")], 0.0, 2);
    let d = std::env::temp_dir().join(format!("wavers-survey-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let p = d.join("s.json");
    s.save(&p).unwrap();
    let l = Survey::load(&p).unwrap();
    assert_eq!(l.spots, s.spots);
    assert_eq!(plan(&l, &PlanOptions::default()), plan(&s, &PlanOptions::default()));
    std::fs::write(&p, r#"{"format":"wavers-session"}"#).unwrap();
    assert!(Survey::load(&p).is_err());
    std::fs::remove_dir_all(&d).ok();
}

#[test]
fn demo_replay_plan_snapshot() {
    use wavers_core::backend::replay::{Fixture, ReplayBackend};
    use wavers_core::engine::{Engine, EngineConfig};
    use wavers_core::vendor::OuiDb;

    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/demo/scan.json");
    let fx = Fixture::load(&p).unwrap();
    let frames = fx.frames.len();
    let mut be = ReplayBackend::new(fx);
    be.looping = false;
    let mut eng = Engine::new(Box::new(be), EngineConfig::default(), Arc::new(OuiDb::default()));
    let target = "e8:0a:b9:c7:22:4e".parse().unwrap();
    let mut survey: Option<Survey> = None;
    for i in 0..frames {
        let snap = eng.cycle();
        let s = survey.get_or_insert_with(|| Survey::new(snap.aps.iter().find(|b| b.bssid == target).unwrap()).unwrap());
        if i == 10 {
            s.mark_spot("Upstairs", i as f64 * 2.0);
        }
        s.ingest(&snap.aps, i as f64 * 2.0);
    }
    let s = survey.unwrap();
    let plan = plan(&s, &PlanOptions::default());
    let rows: Vec<String> = plan
        .candidates
        .iter()
        .map(|c| {
            format!(
                "{:<8} score {:>5.1} avg {:>6.1} worst {:>6.1}{}{} top {}",
                c.label(),
                c.score,
                c.avg_dbm,
                c.worst_dbm,
                if c.current { " current" } else { "" },
                if c.dfs { " dfs" } else { "" },
                c.contributors.first().map(|x| x.ssid.as_str()).unwrap_or("-")
            )
        })
        .collect();
    insta::assert_json_snapshot!((plan.spot_names.clone(), rows, plan.summary(s.width_mhz)));
}

#[test]
fn negligible_neighbours_are_not_named() {
    let t = target24();
    let mut s = Survey::new(&t).unwrap();
    record(&mut s, "Attic", &[t.clone(), ap("10:00:00:00:01:00", 2462, -99.0, "Faint")], 0.0, 1);
    let p = plan(&s, &PlanOptions::default());
    let c = p.candidates.iter().find(|c| c.channels == vec![11]).unwrap();
    assert!(c.contributors.is_empty());
    assert!(!p.summary(20).contains("Faint"));
}

#[test]
fn wide_neighbour_covering_the_channel_counts_in_full() {
    let t = target24();
    let mut wide = ap("ea:cd:15:42:fc:92", 2437, -66.0, "");
    wide.width_mhz = 40;
    wide.center_mhz = Some(2447); // ch 6 primary, secondary above: occupies 6-10
    let narrow = ap("ea:cd:15:42:fc:92", 2437, -66.0, "");
    let lvl = |n: &Bss| {
        let mut s = Survey::new(&t).unwrap();
        record(&mut s, "x", &[t.clone(), n.clone()], 0.0, 1);
        plan(&s, &PlanOptions::default()).candidates.into_iter().find(|c| c.channels == vec![6]).unwrap().avg_dbm
    };
    assert!((lvl(&wide) - lvl(&narrow)).abs() < 0.01);
    // It also reaches ch 11 (2452-2472) through its secondary, at half weight,
    // so ch 11 beats ch 6 where it sits on our primary.
    let mut s = Survey::new(&t).unwrap();
    record(&mut s, "x", &[t.clone(), wide], 0.0, 1);
    let p = plan(&s, &PlanOptions::default());
    let get = |ch: u16| p.candidates.iter().find(|c| c.channels == vec![ch]).unwrap();
    assert_eq!(get(11).contributors.len(), 1);
    assert!((get(6).avg_dbm - get(11).avg_dbm - 10.0 * 2f32.log10()).abs() < 0.05);
    assert!(get(11).score > get(6).score);
}

#[test]
fn load_twins_are_one_radio() {
    // Ubiquiti-style virtual BSSIDs that differ in octet 4
    let t = target24();
    let mut v = vec![t.clone()];
    for (m, ss) in [("d0:21:f9:58:bc:6c", "IOT"), ("d2:21:f9:28:bc:6c", "WiFi"), ("d2:21:f9:18:bc:6c", "Kids")] {
        let mut b = ap(m, 2412, -74.0, ss);
        b.chan_util = Some(48);
        v.push(b);
    }
    let mut s = Survey::new(&t).unwrap();
    record(&mut s, "x", &v, 0.0, 1);
    let p = plan(&s, &PlanOptions::default());
    let c = p.candidates.iter().find(|c| c.channels == vec![1]).unwrap();
    assert_eq!(c.contributors.len(), 1);
    assert_eq!(c.contributors[0].ssid_count, 3);
}
