//! Harness hook command: forwards one native hook event to the Bridge
//! adapter channel and prints Bridge context only when handed one.
//!
//! Usage (as the hook command of every relevant event):
//! `bridge-hook <channel-socket> <harness>` (`claude-code`, `codex`, `opencode` or
//! a profile-only harness identifier) with the native hook JSON on stdin. Hook mode
//! always exits 0. Before any reply is written, Claude Code and Codex failures
//! can surface a warning through the host’s JSON output contract. All failures
//! also report to stderr.
//! OpenCode events come from Bridge's own plugin: the JSON is one line, and a
//! printed context reply is confirmed only by a second line `applied`.
//! `bridge-hook <channel-socket> <harness> --pull-gen <G>` additionally offers
//! opt-in Pull with the decimal hook-set generation `G` (built-in harnesses
//! only); a missing or malformed value runs the plain hook with a notice.
//! `bridge-hook mcp-proxy <private-directory> <server> <absolute-backend> [args]`
//! instead runs the protected persistent MCP transport and exits nonzero on failure.

use std::io::{BufRead, Read, Write};
use std::process::ExitCode;
use std::time::Duration;

use bridge_adapters::client::{ChannelClient, HookRun, hook_input_read_limit};
use bridge_core::Harness;

/// Dispatches the protected MCP transport or the bounded fail-open lifecycle hook.
fn main() -> ExitCode {
    let mut args = std::env::args().skip(1).peekable();
    if matches!(
        args.peek().map(String::as_str),
        Some("mcp-proxy" | "mcp-proxy-sidecar")
    ) {
        let sidecar = args.next().as_deref() == Some("mcp-proxy-sidecar");
        let arguments: Vec<_> = args.collect();
        let result = if sidecar {
            bridge_adapters::native_mcp::run_sidecar(&arguments)
        } else {
            bridge_adapters::native_mcp::run(&arguments)
        };
        return if result.is_ok() {
            ExitCode::SUCCESS
        } else {
            if !sidecar {
                eprintln!("bridge-hook: native MCP transport refused");
            }
            ExitCode::FAILURE
        };
    }
    let (Some(socket), Some(harness)) = (args.next(), args.next()) else {
        hook_notice("expected a channel socket and harness argument");
        return ExitCode::SUCCESS;
    };
    let Ok(harness) = Harness::parse(&harness) else {
        hook_notice("unknown harness");
        return ExitCode::SUCCESS;
    };
    let pull = pull_generation(args);
    let mut stdout = HookOutput {
        writer: std::io::stdout().lock(),
        attempted: false,
    };
    let mut stdin = std::io::stdin().lock();
    let mut input = Vec::new();
    let mut limited = (&mut stdin).take(hook_input_read_limit(harness, pull) as u64 + 1);
    let read = match harness {
        Harness::OPENCODE => limited.read_until(b'\n', &mut input),
        _ => limited.read_to_end(&mut input),
    };
    if read.is_err() {
        hook_notice("could not read the hook input");
        stdout.warning(harness, "could not read the hook input");
        return ExitCode::SUCCESS;
    }
    let client = ChannelClient::new(socket, Duration::from_secs(5));
    let run = match pull {
        _ if harness == Harness::OPENCODE => {
            client.run_opencode_hook(&input, &mut stdout, &mut stdin, pull)
        }
        Some(generation) => client.run_hook_with_pull(harness, &input, &mut stdout, generation),
        None => client.run_hook(harness, &input, &mut stdout),
    };
    match run {
        HookRun::Admitted | HookRun::Injected | HookRun::Tokened => {}
        HookRun::Refused(class, _) => {
            let class = match class.as_str() {
                class @ ("caller_unattested" | "missing" | "duplicate" | "stale"
                | "conflicting" | "not_evidence" | "unavailable") => class,
                _ => "unknown",
            };
            let _ = writeln!(std::io::stderr().lock(), "bridge-hook: refused ({class})");
            stdout.warning(harness, "Bridge refused the hook event");
        }
        HookRun::Failed(reason) => {
            // Never print arbitrary parser, channel or OS error strings.
            let message = match reason.as_str() {
                "hook payload too large" => "hook payload exceeds the input limit for this event",
                "hook admission frame too large" => "hook metadata exceeds the channel limit",
                "invalid expanded hook JSON" => "invalid or duplicate fields in large hook JSON",
                "hook payload is not a JSON object" => "hook input is not a JSON object",
                "reply digest mismatch; nothing printed" => "Bridge reply digest mismatch",
                "tool_input is not an object" => "tool input is not an object",
                "unexpected channel response" => "unexpected Bridge channel response",
                _ => "Bridge channel exchange failed",
            };
            hook_notice(message);
            stdout.warning(harness, message);
        }
    }
    ExitCode::SUCCESS
}

/// The pull generation offered by `--pull-gen <G>` among the arguments after
/// the harness. Other arguments stay ignored as before; a flag without a
/// decimal `u64` value offers nothing and leaves a notice.
fn pull_generation(mut args: impl Iterator<Item = String>) -> Option<u64> {
    args.find(|arg| arg == "--pull-gen")?;
    let generation = args
        .next()
        .filter(|value| !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|value| value.parse::<u64>().ok());
    if generation.is_none() {
        hook_notice("ignored a malformed --pull-gen value");
    }
    generation
}

/// Writes a best-effort diagnostic from static text without changing the exit status.
fn hook_notice(message: &'static str) {
    let _ = writeln!(
        std::io::stderr().lock(),
        "bridge-hook: {message} — the host can continue."
    );
}

/// Tracks attempted stdout writes so a failed or uncertain reply never gets a second frame.
struct HookOutput<W> {
    /// Native hook stdout.
    writer: W,
    /// Set before attempting to write any reply bytes.
    attempted: bool,
}

impl<W: Write> HookOutput<W> {
    /// Emits a host warning if stdout is still unused.
    fn warning(&mut self, harness: Harness, message: &'static str) {
        if !self.attempted && matches!(harness, Harness::CLAUDE_CODE | Harness::CODEX) {
            let output = serde_json::json!({
                "systemMessage": format!("bridge-hook: {message} — the host can continue.")
            });
            let _ = writeln!(self, "{output}").and_then(|()| self.flush());
        }
    }
}

impl<W: Write> Write for HookOutput<W> {
    /// Marks stdout as potentially written even when the underlying write fails.
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.attempted = true;
        self.writer.write(bytes)
    }

    /// Flushes the native hook output before the client acknowledges it.
    fn flush(&mut self) -> std::io::Result<()> {
        self.writer.flush()
    }
}

#[cfg(test)]
mod tests {
    //! Command-line parsing of the opt-in pull offer.
    use super::pull_generation;

    /// Parses the arguments after the harness from words.
    fn parse(words: &[&str]) -> Option<u64> {
        pull_generation(words.iter().map(|word| (*word).to_owned()))
    }

    /// Only an explicit decimal generation offers pull; everything else keeps
    /// the plain hook.
    #[test]
    fn only_an_explicit_decimal_generation_offers_pull() {
        assert_eq!(parse(&[]), None);
        assert_eq!(parse(&["--other", "1"]), None);
        assert_eq!(parse(&["--pull-gen", "12"]), Some(12));
        assert_eq!(parse(&["--other", "--pull-gen", "0"]), Some(0));
        for bad in [
            &["--pull-gen"][..],
            &["--pull-gen", "+1"],
            &["--pull-gen", "x"],
            &["--pull-gen", ""],
            &["--pull-gen", "18446744073709551616"],
        ] {
            assert_eq!(parse(bad), None);
        }
    }
}
