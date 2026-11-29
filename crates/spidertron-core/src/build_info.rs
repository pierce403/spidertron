use serde::{Deserialize, Serialize};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const REVISION: &str = env!("SPIDERTRON_REVISION");
pub const COMPILED_UTC: &str = env!("SPIDERTRON_COMPILED");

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
