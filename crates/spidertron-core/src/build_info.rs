use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const REVISION: &str = env!("SPIDERTRON_REVISION");
pub const COMPILED_UTC: &str = env!("SPIDERTRON_COMPILED");

/// Resolve the user's home directory portably across Linux, macOS, and Windows.
pub fn default_home_dir() -> PathBuf {
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home);
        }
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        if !profile.trim().is_empty() {
            return PathBuf::from(profile);
        }
    }
    if let (Ok(drive), Ok(path)) = (std::env::var("HOMEDRIVE"), std::env::var("HOMEPATH")) {
        let combined = format!("{drive}{path}");
        if !combined.trim().is_empty() {
            return PathBuf::from(combined);
        }
    }
    PathBuf::from(".")
}

/// Default local SQLite database path (`~/.spidertron/spidertron.db` on Unix, `%USERPROFILE%\.spidertron\spidertron.db` on Windows).
pub fn default_db_path() -> PathBuf {
    default_home_dir().join(".spidertron").join("spidertron.db")
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BuildInfo {
    pub version: String,
    pub revision: String,
    pub compiled_utc: String,
}

pub fn build_info() -> BuildInfo {
    BuildInfo {
        version: VERSION.to_string(),
        revision: REVISION.to_string(),
        compiled_utc: COMPILED_UTC.to_string(),
    }
}

pub fn format_version_line(bin_name: &str) -> String {
    format!("{bin_name} {VERSION}")
}

pub fn format_about_block(bin_name: &str) -> String {
    format!(
        "{bin_name} {VERSION}\ncommit:   {REVISION}\ncompiled: {COMPILED_UTC}\nlicense:  Apache-2.0\nhomepage: https://spidertron.org"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_identity_is_populated() {
        let info = build_info();
        assert!(!info.version.is_empty());
        assert!(!info.revision.is_empty());
        assert!(info.compiled_utc.ends_with('Z'));
        assert!(format_version_line("spidertron").starts_with("spidertron "));
    }
}
