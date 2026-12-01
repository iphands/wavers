//! Golden snapshots: decoded BSS lists for every committed fixture.

use std::path::Path;

use wavers_core::backend::replay::Fixture;
use wavers_core::derive::derive;

fn fixture(name: &str) -> Fixture {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures").join(name).join("scan.json");
    Fixture::load(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

#[test]
fn home_2026_12_01() {
    let fx = fixture("home-2026-12-01");
    let f = &fx.frames[0];
    let mut v: Vec<_> = f.bss.iter().map(|r| derive(r, &f.iface.name)).collect();
    v.sort_by_key(|b| b.bssid);
    insta::assert_json_snapshot!(v);
}
