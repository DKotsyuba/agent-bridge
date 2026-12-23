//! The session registration connection: offer, registration and turn reports.
//!
//! The wire contract is in `docs/linux-native-owner.md`, "Supervised sessions".

use bridge_core::NativeAddress;

use super::*;
use crate::os::PeerIdentity;
use crate::registry::supervised::{Registration, Turn, accepted_producers, prove};

/// Registrations held at once, apart from the serving slots.
const MAX_SESSIONS: usize = 256;

/// Longest line accepted after the registration, in bytes.
const MAX_REPORT_BYTES: usize = 1_024;

/// How often a silent connection checks whether the server still runs.
const POLL: Duration = Duration::from_millis(500);

/// One later line of a registered connection.
#[derive(Deserialize)]
#[serde(tag = "op", deny_unknown_fields)]
enum Report {
    /// The turn state changed.
    #[serde(rename = "session_turn")]
    Turn {
        /// The new state.
        turn: Turn,
    },
}

/// One held registration place; dropping it frees the place.
struct Place<'a>(&'a AtomicUsize);

impl<'a> Place<'a> {
    /// Takes a place, or `None` when all are held.
    fn take(held: &'a AtomicUsize) -> Option<Self> {
        held.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |count| {
            (count < MAX_SESSIONS).then_some(count + 1)
        })
        .ok()
        .map(|_| Self(held))
    }
}

impl Drop for Place<'_> {
    /// Frees the place.
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Whether this store or, in the system service, another account's store may hold
/// publishers of `account`.
fn serves(state: &ChannelState, own: u32, account: u32) -> Result<(), CorrelationError> {
    if account == own || state.delivery.other_accounts() {
        Ok(())
    } else {
        Err(CorrelationError::NotEvidence(
            "this daemon serves only its own account's producers".into(),
        ))
    }
}

/// Answers whether a registration for `harness` with these producers could be
/// admitted, apart from the process checks. Reads no process and grants nothing.
pub(super) fn offer(
    peer: PeerIdentity,
    state: &ChannelState,
    version: u32,
    harness: Harness,
    producer_uid: u32,
    producers: &[bridge_core::PublisherId],
) -> ChannelResponse {
    let registry = lock_registry(&state.registry);
    let known = version == 1
        && peer.uid == registry.owner_uid()
        && !registry.message_is_disabled(harness)
        && registry
            .policy(harness)
            .is_some_and(|policy| policy.message);
    let result = if known {
        serves(state, registry.owner_uid(), producer_uid)
            .and_then(|()| accepted_producers(producer_uid, producers).map(|_| ()))
    } else {
        Err(CorrelationError::NotEvidence(
            "no session registration for this harness".into(),
        ))
    };
    match result {
        Ok(()) => ChannelResponse::Ok,
        Err(error) => error.into(),
    }
}

/// Serves one registration until its connection or the server ends.
///
/// The serving slot is given back once the session is registered, so held
/// connections never keep hooks out.
pub(super) fn serve(
    request: &Registration,
    state: &ChannelState,
    slot: Slot,
    reader: &mut BufReader<UnixStream>,
    writer: &mut UnixStream,
) {
    let Some(_place) = Place::take(&state.sessions) else {
        let _ = write_response(
            writer,
            &ChannelResponse::Refused {
                class: BUSY_CLASS.into(),
                detail: BUSY_CODE.into(),
            },
        );
        return;
    };
    let (address, id) = match register(request, state, writer) {
        Ok(registered) => registered,
        Err(error) => {
            log_event("warn", "session_refused", &[("class", error.class())]);
            let _ = write_response(writer, &error.into());
            return;
        }
    };
    if write_response(writer, &ChannelResponse::Ok).is_ok() {
        drop(slot);
        while let Some(turn) = next_turn(reader, state) {
            lock_registry(&state.registry).report_turn(&address, id, turn);
        }
    }
    lock_registry(&state.registry).end_session(&address, id);
}

/// Proves and admits the registration and records its binding in custody.
fn register(
    request: &Registration,
    state: &ChannelState,
    stream: &UnixStream,
) -> Result<(NativeAddress, u64), CorrelationError> {
    let (probe, host, own) = {
        let registry = lock_registry(&state.registry);
        (
            registry.harness_probe(request.harness),
            registry.host_id().to_owned(),
            registry.owner_uid(),
        )
    };
    serves(state, own, request.producer_uid)?;
    let proven = prove(&probe, &host, stream, request)?;
    let now = current_unix_millis();
    let (attestation, id) = lock_registry(&state.registry).register_session(proven, now)?;
    let address = attestation.address().clone();
    if state.delivery.observe_binding(&attestation, now).is_err() {
        lock_registry(&state.registry).end_session(&address, id);
        return Err(CorrelationError::Unavailable(
            "the session could not be recorded in custody".into(),
        ));
    }
    Ok((address, id))
}

/// The next turn report, or `None` when the connection ended, sent anything else,
/// or the server stops. A line may arrive in parts over any time.
fn next_turn(reader: &mut BufReader<UnixStream>, state: &ChannelState) -> Option<Turn> {
    let mut line = Vec::new();
    while state.running.load(Ordering::SeqCst) {
        os::bound_read(reader.get_ref(), POLL).ok()?;
        let chunk = match reader.fill_buf() {
            Ok(chunk) => chunk,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(_) => return None,
        };
        let end = chunk.iter().position(|byte| *byte == b'\n');
        let take = end.map_or(chunk.len(), |index| index + 1);
        if take == 0 || line.len() + take > MAX_REPORT_BYTES {
            return None;
        }
        line.extend_from_slice(&chunk[..take]);
        reader.consume(take);
        if end.is_some() {
            let Report::Turn { turn } = serde_json::from_slice(&line).ok()?;
            return Some(turn);
        }
    }
    None
}
