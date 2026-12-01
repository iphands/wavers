//! Persistence: settings, labels, known SSIDs, column profiles, sessions, CSV.

pub mod annotations;
pub mod csv;
pub mod profiles;
pub mod session;
pub mod settings;

use std::io::Write;
use std::path::{Path, PathBuf};

/// `~/.config/wavers` and `~/.local/share/wavers` (XDG aware).
pub struct Paths {
    pub config: PathBuf,
    pub data: PathBuf,
}

impl Paths {
    pub fn new() -> Self {
        match directories::ProjectDirs::from("", "", "wavers") {
            Some(d) => Paths { config: d.config_dir().to_path_buf(), data: d.data_dir().to_path_buf() },
            None => Paths { config: PathBuf::from(".wavers"), data: PathBuf::from(".wavers") },
        }
    }
    pub fn settings(&self) -> PathBuf {
        self.config.join("settings.json")
    }
    pub fn annotations(&self) -> PathBuf {
        self.data.join("annotations.json")
    }
    pub fn known_ssids(&self) -> PathBuf {
        self.data.join("known_ssids.json")
    }
    pub fn oui(&self) -> PathBuf {
        self.data.join("oui.txt")
    }
    /// WaveScope's data directory, for one-time imports.
    pub fn wavescope_data() -> Option<PathBuf> {
        directories::BaseDirs::new().map(|b| b.home_dir().join(".local/share/wavescope"))
    }
}

impl Default for Paths {
    fn default() -> Self {
        Self::new()
    }
}

/// Write via a temp file in the same directory, fsync, rename.
pub fn atomic_write(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(".{}.tmp{}", path.file_name().and_then(|n| n.to_str()).unwrap_or("wavers"), std::process::id()));
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)
}

/// Known SSIDs: a sorted JSON array of strings (WaveScope-compatible).
pub mod known_ssids {
    use std::collections::BTreeSet;
    use std::path::Path;

    pub fn load(path: &Path) -> BTreeSet<String> {
        std::fs::read_to_string(path).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
    }

    pub fn save(path: &Path, set: &BTreeSet<String>) -> std::io::Result<()> {
        super::atomic_write(path, serde_json::to_string_pretty(set).unwrap().as_bytes())
    }
}
