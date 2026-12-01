//! User labels for BSSIDs: exact MAC or wildcard patterns (`*`, `?`, `[..]`).
//! Exact match wins, otherwise the longest matching pattern
//! (WaveScope annotations.json-compatible).

use std::collections::BTreeMap;
use std::path::Path;

use crate::model::MacAddr;

pub fn normalise(p: &str) -> String {
    p.trim().to_lowercase().replace('-', ":")
}

pub fn is_valid_pattern(p: &str) -> bool {
    let p = normalise(p);
    !p.is_empty() && p.chars().all(|c| c.is_ascii_hexdigit() || ":*?[]!".contains(c))
}

/// fnmatch-style match (case-sensitive; inputs are lower-cased).
pub fn glob(pat: &str, s: &str) -> bool {
    fn m(p: &[u8], s: &[u8]) -> bool {
        match p.first() {
            None => s.is_empty(),
            Some(b'*') => (0..=s.len()).any(|i| m(&p[1..], &s[i..])),
            Some(b'?') => !s.is_empty() && m(&p[1..], &s[1..]),
            Some(b'[') => {
                let Some(end) = p.iter().skip(2).position(|&c| c == b']').map(|i| i + 2) else {
                    return s.first() == Some(&b'[') && m(&p[1..], &s[1..]);
                };
                let Some(&c) = s.first() else { return false };
                let (neg, set) = if p[1] == b'!' { (true, &p[2..end]) } else { (false, &p[1..end]) };
                let mut hit = false;
                let mut i = 0;
                while i < set.len() {
                    if i + 2 < set.len() && set[i + 1] == b'-' {
                        hit |= set[i] <= c && c <= set[i + 2];
                        i += 3;
                    } else {
                        hit |= set[i] == c;
                        i += 1;
                    }
                }
                hit != neg && m(&p[end + 1..], &s[1..])
            }
            Some(&c) => s.first() == Some(&c) && m(&p[1..], &s[1..]),
        }
    }
    m(pat.as_bytes(), s.as_bytes())
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct AnnotationStore {
    pub map: BTreeMap<String, String>,
}

impl AnnotationStore {
    pub fn load(path: &Path) -> Self {
        let map: BTreeMap<String, String> =
            std::fs::read_to_string(path).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
        Self { map: map.into_iter().map(|(k, v)| (normalise(&k), v)).collect() }
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        super::atomic_write(path, serde_json::to_string_pretty(&self.map).unwrap().as_bytes())
    }

    pub fn set(&mut self, pattern: &str, label: &str) {
        let k = normalise(pattern);
        if label.trim().is_empty() {
            self.map.remove(&k);
        } else {
            self.map.insert(k, label.trim().to_string());
        }
    }

    pub fn label_for(&self, mac: MacAddr) -> Option<&str> {
        let s = mac.to_string();
        if let Some(l) = self.map.get(&s) {
            return Some(l);
        }
        self.map.iter().filter(|(p, _)| p.contains(['*', '?', '[']) && glob(p, &s)).max_by_key(|(p, _)| p.len()).map(|(_, l)| l.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_beats_wildcard_and_longest_wins() {
        let mut a = AnnotationStore::default();
        a.set("AA:BB:CC:*", "vendor");
        a.set("aa:bb:cc:dd:ee:*", "ap");
        a.set("aa:bb:cc:dd:ee:01", "exact");
        let m = |s: &str| s.parse::<MacAddr>().unwrap();
        assert_eq!(a.label_for(m("aa:bb:cc:dd:ee:01")), Some("exact"));
        assert_eq!(a.label_for(m("aa:bb:cc:dd:ee:02")), Some("ap"));
        assert_eq!(a.label_for(m("aa:bb:cc:00:00:00")), Some("vendor"));
        assert_eq!(a.label_for(m("00:bb:cc:00:00:00")), None);
        assert!(glob("aa:bb:c[0-9a]:*", "aa:bb:ca:11"));
        assert!(!glob("aa:bb:c[!a]:*", "aa:bb:ca:11"));
    }

    #[test]
    fn pattern_validation() {
        assert!(is_valid_pattern("AA:BB:*"));
        assert!(is_valid_pattern("aa:bb:c?:[0-3]*"));
        assert!(!is_valid_pattern("hello"));
        assert!(!is_valid_pattern(""));
    }
}
