//! CSV export of the visible rows with every registry field.

use std::path::Path;

use crate::fields::FIELDS;
use crate::model::Bss;

fn quote(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) { format!("\"{}\"", s.replace('"', "\"\"")) } else { s.to_string() }
}

pub fn to_csv<'a>(aps: impl IntoIterator<Item = &'a Bss>) -> String {
    let mut out = FIELDS.iter().map(|f| quote(f.label)).collect::<Vec<_>>().join(",");
    out.push_str("\r\n");
    for a in aps {
        out.push_str(&FIELDS.iter().map(|f| quote(&(f.get)(a))).collect::<Vec<_>>().join(","));
        out.push_str("\r\n");
    }
    out
}

pub fn export<'a>(path: &Path, aps: impl IntoIterator<Item = &'a Bss>) -> std::io::Result<()> {
    super::atomic_write(path, to_csv(aps).as_bytes())
}
