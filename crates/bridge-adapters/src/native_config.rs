//! Shared native daemon configuration for standalone and system workers.

use std::path::PathBuf;

use bridge_core::service::Config;
use serde::Deserialize;

use crate::RegistryConfig;

/// The daemon's native adapter configuration.
#[derive(Deserialize)]
pub struct AdapterConfig {
    /// Private native channel socket.
    pub channel: PathBuf,
    /// Confinement launcher for the legacy Codex helper.
    #[serde(default = "default_sandbox")]
    pub sandbox: PathBuf,
    /// Native registry and harness policies.
    #[serde(flatten)]
    pub registry: RegistryConfig,
}

/// Returns the historical macOS confinement launcher path.
fn default_sandbox() -> PathBuf {
    PathBuf::from("/usr/bin/sandbox-exec")
}

/// Core and native adapter settings read by either daemon mode.
#[derive(Deserialize)]
pub struct NativeConfig {
    /// Core storage, socket and grant settings.
    #[serde(flatten)]
    pub core: Config,
    /// Native adapter settings.
    pub adapters: AdapterConfig,
}

impl NativeConfig {
    /// Reads daemon settings and reports only value-free configuration errors.
    pub fn parse(text: &str) -> Result<Self, &'static str> {
        toml::from_str(text).map_err(|error| Config::parse_error_detail(&error))
    }
}

#[cfg(test)]
mod tests {
    //! Tests the same flattened configuration parser used by both native daemon modes.

    use super::*;

    /// Reads valid notes and diagnoses invalid values without exposing their contents.
    #[test]
    fn recipient_note_configuration_is_validated_and_redacted() {
        let config = r#"
database = "bridge.db"
socket = "core.sock"
[limits]
max_admitted_events = 100
[adapters]
channel = "channel.sock"
host_id = "test"
"#;
        assert!(
            NativeConfig::parse(config)
                .unwrap()
                .core
                .recipient_note
                .is_none()
        );
        let valid =
            format!("recipient_note = \"Ответ пользователю формируй на русском языке.\"\n{config}");
        assert!(
            NativeConfig::parse(&valid)
                .unwrap()
                .core
                .recipient_note
                .is_some()
        );
        for value in [
            r#""""#.to_owned(),
            r#""    ""#.to_owned(),
            format!("\"{}\"", "é".repeat(257)),
            r#""private\ntext""#.to_owned(),
            r#""private\rtext""#.to_owned(),
            r#""private\ttext""#.to_owned(),
            r#""private\u0085text""#.to_owned(),
            r#""private\u2028text""#.to_owned(),
            r#"["private"]"#.to_owned(),
        ] {
            let invalid = format!("recipient_note = {value}\n{config}");
            let error = NativeConfig::parse(&invalid)
                .err()
                .expect("invalid recipient note");
            assert!(error.starts_with("recipient_note "));
            assert!(!error.contains("private") && !error.contains('é'));
        }
    }
}
