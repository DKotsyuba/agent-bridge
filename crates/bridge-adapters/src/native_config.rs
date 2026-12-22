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
    /// Opt-in producer ingress endpoints (`[[producer_ingress]]`); empty, and
    /// so off, by default. Only the standalone daemon serves them; the Linux
    /// system service refuses a non-empty table.
    #[serde(default)]
    pub producer_ingress: Vec<crate::ingress::IngressConfig>,
    /// Opt-in Pull (`[pull]`); absent, and so off, by default. Only the
    /// standalone daemon serves it; the Linux system service refuses the table.
    #[serde(default)]
    pub pull: Option<PullSettings>,
}

/// The `[pull]` table: where the trusted pull configuration lives.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PullSettings {
    /// Absolute canonical path of the pull configuration file, owned by the
    /// daemon user or root and writable by no one else (see
    /// [`crate::server::pull::PullConfig::load`]).
    pub config: PathBuf,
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

    /// The producer ingress table is optional and off when absent; entries are
    /// strict and must be an array of tables.
    #[test]
    fn producer_ingress_is_opt_in_and_strict() {
        let base = r#"
database = "bridge.db"
socket = "core.sock"
[limits]
max_admitted_events = 100
[adapters]
channel = "channel.sock"
host_id = "test"
"#;
        assert!(
            NativeConfig::parse(base)
                .unwrap()
                .producer_ingress
                .is_empty()
        );
        let entry = r#"
[[producer_ingress]]
socket = "/run/space-bridge/ingress.sock"
peer_uid = 2001
socket_gid = 2001
publisher = "agent-space"
"#;
        let parsed = NativeConfig::parse(&format!("{base}{entry}")).unwrap();
        assert_eq!(
            parsed.producer_ingress,
            vec![crate::ingress::IngressConfig {
                socket: "/run/space-bridge/ingress.sock".into(),
                peer_uid: 2001,
                socket_gid: 2001,
                publisher: "agent-space".into(),
            }]
        );
        for invalid in [
            format!("{base}{entry}kinds = [\"*\"]\n"),
            format!("{base}[[producer_ingress]]\nsocket = \"/run/x.sock\"\npeer_uid = 2001\n"),
            format!(
                "{base}{}",
                entry.replace("2001\nsocket_gid", "-1\nsocket_gid")
            ),
            format!(
                "{base}[producer_ingress]\nsocket = \"/run/x.sock\"\npeer_uid = 2001\nsocket_gid = 2001\npublisher = \"p\"\n"
            ),
        ] {
            assert!(NativeConfig::parse(&invalid).is_err(), "{invalid}");
        }
    }

    /// The `[pull]` table is optional and off when absent; it names only the
    /// pull configuration file and refuses anything else.
    #[test]
    fn pull_is_opt_in_and_strict() {
        let base = r#"
database = "bridge.db"
socket = "core.sock"
[limits]
max_admitted_events = 100
[adapters]
channel = "channel.sock"
host_id = "test"
"#;
        assert!(NativeConfig::parse(base).unwrap().pull.is_none());
        let parsed = NativeConfig::parse(&format!("{base}[pull]\nconfig = \"/etc/pull.toml\"\n"));
        assert_eq!(
            parsed.unwrap().pull,
            Some(PullSettings {
                config: "/etc/pull.toml".into()
            })
        );
        for invalid in [
            format!("{base}[pull]\n"),
            format!("{base}[pull]\nconfig = \"/etc/pull.toml\"\nenabled = true\n"),
            format!("{base}[pull]\nconfig = 7\n"),
        ] {
            assert!(NativeConfig::parse(&invalid).is_err(), "{invalid}");
        }
    }
}
