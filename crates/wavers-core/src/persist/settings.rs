//! Application settings (`~/.config/wavers/settings.json`).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::profiles::ColumnProfile;
use crate::issues::IssueSettings;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum Theme {
    #[default]
    Dark,
    Light,
    Auto,
}

/// Label for radios carrying several SSIDs on the channel graph.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum MultiSsidLabel {
    Stack,
    #[default]
    ApName,
    Bssid,
    Shortest,
}

impl MultiSsidLabel {
    pub const ALL: [MultiSsidLabel; 4] = [Self::Stack, Self::ApName, Self::Bssid, Self::Shortest];
    pub fn label(&self) -> &'static str {
        match self {
            Self::Stack => "All SSIDs (stacked)",
            Self::ApName => "AP name (fallback: BSSID)",
            Self::Bssid => "BSSID",
            Self::Shortest => "Shortest SSID [+N]",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum KnownFilter {
    #[default]
    All,
    OnlyKnown,
    HideKnown,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub theme: Theme,
    /// Index into REFRESH_INTERVALS.
    pub interval_index: usize,
    pub linger_s: u64,
    pub multi_ssid_label: MultiSsidLabel,
    pub find_sound: bool,
    pub profile: String,
    pub custom_profiles: Vec<ColumnProfile>,
    pub issues: IssueSettings,
    pub sidebar_visible: bool,
    pub band_filter: Option<crate::chan::Band>,
    pub known_filter: KnownFilter,
    pub tab: usize,
    /// Directory with `<domain>.png` vendor logos + `vendor_urls.json`.
    pub vendor_icon_dir: Option<PathBuf>,
    pub imported_wavescope: bool,
    pub planner: crate::planner::PlanOptions,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            theme: Theme::Dark,
            interval_index: 1,
            linger_s: 60,
            multi_ssid_label: MultiSsidLabel::ApName,
            find_sound: true,
            profile: "Default".into(),
            custom_profiles: Vec::new(),
            issues: IssueSettings::default(),
            sidebar_visible: true,
            band_filter: None,
            known_filter: KnownFilter::All,
            tab: 0,
            vendor_icon_dir: None,
            imported_wavescope: false,
            planner: crate::planner::PlanOptions::default(),
        }
    }
}

impl Settings {
    pub fn load(path: &Path) -> Self {
        std::fs::read_to_string(path).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        super::atomic_write(path, serde_json::to_string_pretty(self).unwrap().as_bytes())
    }

    pub fn interval_secs(&self) -> u64 {
        crate::engine::REFRESH_INTERVALS[self.interval_index.min(3)]
    }
}
