//! IEs are attacker-controlled radio input: decoding must never panic.

use proptest::prelude::*;
use wavers_ie::Elements;

/// Bias generation towards well-formed headers with interesting IDs so the
/// inner decoders, not just the splitter, get exercised.
fn element() -> impl Strategy<Value = Vec<u8>> {
    let ids = prop::sample::select(vec![
        0u8, 1, 3, 5, 7, 11, 32, 35, 45, 48, 50, 54, 61, 70, 127, 133, 150, 191, 192, 195, 201, 221, 242, 244, 255,
    ]);
    (ids, prop::collection::vec(any::<u8>(), 0..64)).prop_map(|(id, mut body)| {
        if id == 255 && !body.is_empty() {
            body[0] = [35u8, 36, 39, 106, 107, 108][body[0] as usize % 6];
        }
        if id == 221 && body.len() >= 4 {
            let ouis = [[0x00, 0x50, 0xf2], [0x50, 0x6f, 0x9a], [0x00, 0x15, 0x6d], [0x00, 0x0b, 0x86], [0x00, 0x13, 0x92]];
            let o = ouis[body[3] as usize % 5];
            body[..3].copy_from_slice(&o);
        }
        let mut v = vec![id, body.len() as u8];
        v.extend(body);
        v
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4000))]

    #[test]
    fn arbitrary_bytes(b in prop::collection::vec(any::<u8>(), 0..600)) {
        let _ = Elements::parse(&b);
    }

    #[test]
    fn structured_elements(els in prop::collection::vec(element(), 0..24), tail in prop::collection::vec(any::<u8>(), 0..3)) {
        let mut b: Vec<u8> = els.concat();
        b.extend(tail);
        let e = Elements::parse(&b);
        if let Some(c) = &e.country {
            let _ = c.power_summary(false, true);
        }
        for t in &e.tpe { let _ = t.summary_parts(); }
    }
}
