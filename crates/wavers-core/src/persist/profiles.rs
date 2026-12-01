//! Column profiles: ordered visible columns + number of pinned columns.

use serde::{Deserialize, Serialize};

use crate::fields::column;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColumnProfile {
    pub name: String,
    pub columns: Vec<String>,
    pub pinned: usize,
    #[serde(skip)]
    pub builtin: bool,
}

impl ColumnProfile {
    fn b(name: &str, cols: &[&str], pinned: usize) -> Self {
        Self { name: name.into(), columns: cols.iter().map(|s| s.to_string()).collect(), pinned, builtin: true }
    }

    /// Drop unknown/duplicate keys, clamp `pinned`.
    pub fn sanitized(&self) -> Self {
        let mut cols: Vec<String> = Vec::new();
        for c in &self.columns {
            if column(c).is_some() && !cols.contains(c) {
                cols.push(c.clone());
            }
        }
        if cols.is_empty() {
            cols = vec!["ssid".into(), "bssid".into()];
        }
        let pinned = self.pinned.min(cols.len());
        Self { name: self.name.clone(), columns: cols, pinned, builtin: self.builtin }
    }
}

pub fn builtin_profiles() -> Vec<ColumnProfile> {
    vec![
        ColumnProfile::b(
            "Default",
            &[
                "inuse",
                "ssid",
                "bssid",
                "manufacturer",
                "band",
                "country",
                "channel",
                "freq",
                "width",
                "span",
                "signal",
                "dbm",
                "rate",
                "security",
                "phy",
                "gen",
                "util",
                "clients",
                "roaming",
                "apname",
                "power",
                "label",
            ],
            2,
        ),
        ColumnProfile::b(
            "RF / Channel",
            &[
                "inuse",
                "ssid",
                "bssid",
                "label",
                "band",
                "channel",
                "width",
                "span",
                "center",
                "dbm",
                "util",
                "clients",
                "bss_color",
                "ap_power_6g",
                "power",
                "country",
            ],
            3,
        ),
        ColumnProfile::b(
            "Security",
            &["inuse", "ssid", "bssid", "label", "band", "security", "akm", "pmf", "group_mgmt", "rsnx", "dbm"],
            3,
        ),
        ColumnProfile::b(
            "Roaming",
            &[
                "inuse",
                "ssid",
                "bssid",
                "label",
                "apname",
                "band",
                "channel",
                "dbm",
                "roaming",
                "mobility_domain",
                "beacon_interval",
                "dtim",
                "mld_mac",
            ],
            3,
        ),
        ColumnProfile::b(
            "Survey",
            &[
                "inuse",
                "ssid",
                "bssid",
                "label",
                "apname",
                "manufacturer",
                "band",
                "channel",
                "width",
                "dbm",
                "gen",
                "security",
                "util",
                "clients",
                "last_seen",
            ],
            3,
        ),
    ]
}

/// Built-in profiles followed by the user's (a user profile may not shadow a built-in name).
pub fn all_profiles(custom: &[ColumnProfile]) -> Vec<ColumnProfile> {
    let mut v = builtin_profiles();
    for c in custom {
        if !v.iter().any(|b| b.name == c.name) {
            v.push(c.sanitized());
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtins_reference_real_columns() {
        for p in builtin_profiles() {
            assert_eq!(p.sanitized().columns, p.columns, "{}", p.name);
        }
        let p = ColumnProfile { name: "x".into(), columns: vec!["nope".into(), "ssid".into(), "ssid".into()], pinned: 9, builtin: false };
        let s = p.sanitized();
        assert_eq!((s.columns.len(), s.pinned), (1, 1));
    }
}
