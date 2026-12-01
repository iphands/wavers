//! Session round trip and CSV export on the committed fixture.

use std::path::Path;
use std::sync::Arc;

use wavers_core::backend::replay::Fixture;
use wavers_core::derive::derive;
use wavers_core::engine::post::post_process;
use wavers_core::persist::{csv, session};
use wavers_core::vendor::OuiDb;

#[test]
fn session_roundtrip_and_csv() {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/home-2026-12-01/scan.json");
    let fx = Fixture::load(&p).unwrap();
    let f = &fx.frames[0];
    let oui = OuiDb::load(None);
    let mut aps: Vec<_> = f.bss.iter().map(|r| derive(r, &f.iface.name)).collect();
    post_process(&mut aps, &oui);
    aps[0].label = Some("lab \"quoted\", comma".into());
    let arcs: Vec<_> = aps.iter().cloned().map(Arc::new).collect();

    let dir = std::env::temp_dir().join(format!("wavers-persist-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sp = dir.join("s.json");
    session::save(&sp, &arcs, "nl80211", "note").unwrap();
    let l = session::load(&sp, &oui).unwrap();
    assert!(!l.foreign);
    assert_eq!(l.aps.len(), aps.len());
    for (a, b) in aps.iter().zip(&l.aps) {
        assert_eq!(a.bssid, b.bssid);
        assert_eq!(a.security.label, b.security.label);
        assert_eq!((a.width_mhz, a.center_mhz, a.max_rate_mbps), (b.width_mhz, b.center_mhz, b.max_rate_mbps));
        assert_eq!(a.manufacturer, b.manufacturer);
        assert_eq!(a.label, b.label);
    }

    let text = csv::to_csv(aps.iter());
    let mut lines = text.split("\r\n");
    let header = lines.next().unwrap();
    assert!(header.starts_with("SSID,BSSID,Label,"));
    assert!(text.contains("\"lab \"\"quoted\"\", comma\""));
    assert_eq!(text.split("\r\n").filter(|l| !l.is_empty()).count(), aps.len() + 1);
    std::fs::remove_dir_all(&dir).ok();
}
