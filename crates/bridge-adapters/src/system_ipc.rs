//! Private coordinator/worker protocol over an already connected Unix socket.
//!
//! UID, scope, binding facts and generation are correlation data, not authority.
//! The coordinator must derive authority from its fixed child handle and validate
//! the peer and scope before constructing any verified attestation. A framing or
//! parsing failure requires closing the connection; a partial write is ambiguous.

use std::io::{self, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use bridge_core::dispatch::{AttemptFence, AttemptRecord, Capabilities, Lifecycle, Outcome};
use bridge_core::recovery::EvidenceTier;
use bridge_core::types::NativeAddress;
use serde::{Deserialize, Serialize};

/// Maximum JSON bytes in one frame, excluding its newline.
pub(crate) const MAX_FRAME_BYTES: usize = 1024 * 1024;

/// A request, its response, or an unsolicited worker event, fenced by generation.
#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Frame {
    /// One request; IDs are unique per connection.
    Request {
        generation: u64,
        request_id: u64,
        request: Request,
    },
    /// One response to the same connection's request ID.
    Response {
        generation: u64,
        request_id: u64,
        response: Response,
    },
    /// An unsolicited observation from this generation.
    Event { generation: u64, event: Event },
}

/// Unverified binding data; it cannot itself grant an attestation.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BindingFacts {
    /// Logical target address.
    pub address: NativeAddress,
    /// Observed acting native identifier.
    pub actor: String,
    /// Observed endpoint fence.
    pub endpoint_epoch: u64,
    /// Observed lifecycle, not an authorization decision.
    pub lifecycle: Lifecycle,
    /// Observed native capabilities.
    pub capabilities: Capabilities,
    /// Reference to the binding record, not proof by itself.
    pub proof_ref: String,
    /// Whether this specific native output supports multiple keep-all members.
    #[serde(default)]
    pub multi_event_frames: bool,
    /// UTF-8 bytes reserved for the destination's configured note, including its newline.
    #[serde(default)]
    pub recipient_note_bytes: usize,
}

/// An explicitly scoped coordinator operation, never an arbitrary command.
#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Request {
    /// Prepare the worker for the supplied epoch.
    Prepare { epoch: u64 },
    /// Fence future endpoint epochs below this floor.
    SetEpochFloor { epoch: u64 },
    /// Activate a prepared worker.
    Activate {},
    /// Stop admitting new work while existing work settles.
    Quiesce {},
    /// Stop this worker.
    Stop {},
    /// Run the worker's predefined maintenance operation.
    Maintenance { now_ms: u64 },
    /// Record a bounded hold when no recipient carrier currently attests.
    RecordHold {
        target: NativeAddress,
        reason: String,
        now_ms: u64,
    },
    /// Freeze dispatch for a target before changing its binding.
    Freeze { target: NativeAddress },
    /// Apply a coordinator-validated binding observation.
    ApplyBinding { binding: BindingFacts, now_ms: u64 },
    /// Resume dispatch for a target after its binding change.
    Unfreeze { target: NativeAddress },
    /// List one bounded, rotating work window.
    ListWork {
        now_ms: u64,
        limit: u32,
        after: Option<NativeAddress>,
    },
    /// Reserve the message path against validated binding facts.
    ReserveMessage {
        binding: BindingFacts,
        now_ms: u64,
        lease_ms: u64,
        handoff_ms: u64,
    },
    /// Commit invocation before a possible native hand-off.
    MarkInvoking {
        fence: AttemptFence,
        binding: BindingFacts,
        now_ms: u64,
    },
    /// Atomically reserve and mark the inject path invoking.
    DrainInject {
        binding: BindingFacts,
        tool_boundary: bool,
        now_ms: u64,
        lease_ms: u64,
        handoff_ms: u64,
    },
    /// Ask the coordinator to select a source for a hook drain.
    HookDrain {
        binding: BindingFacts,
        tool_boundary: bool,
    },
    /// Read an attempt by its source-store sequence.
    ReadAttempt { attempt_seq: u64 },
    /// Release a reservation that is proven not to have been invoked.
    ReleaseAttempt { fence: AttemptFence },
    /// Record one carrier outcome against its complete fence.
    RecordOutcome {
        fence: AttemptFence,
        outcome: Outcome,
        now_ms: u64,
    },
    /// Record late evidence for an identified attempt member.
    RecordEvidence {
        publisher: String,
        event_id: String,
        fence: AttemptFence,
        tier: EvidenceTier,
        detail: String,
        now_ms: u64,
    },
    /// Observe the target for the message path.
    AttestMessage { target: NativeAddress },
    /// Send only the already frozen attempt to its attested target.
    SendMessage {
        source_uid: u32,
        ticket: u64,
        binding: BindingFacts,
        attempt: Box<AttemptRecord>,
    },
}

/// One invoking hook frame and the coordinator ticket owning its confirmation.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HookFrame {
    /// Original correlation ticket.
    pub ticket: u64,
    /// Exact frozen source attempt.
    pub record: AttemptRecord,
}

/// Closed reply forms; callers must match the response to the request.
#[derive(Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Response {
    /// The operation completed without a returned value.
    Ok {},
    /// The operation was refused or failed; details remain local.
    Failed {},
    /// Source state and configured scopes, before native ingress is opened.
    Prepared {
        uid: u32,
        max_epoch: u64,
        scopes: Vec<(String, String, String)>,
    },
    /// The native channel and unchanged same-user relay are running.
    Ready { relay_pid: u32 },
    /// Bounded work window.
    Work { recipients: Vec<NativeAddress> },
    /// A binding observation, still requiring coordinator validation.
    Binding { binding: BindingFacts },
    /// A selected or read attempt, absent if no work or no such attempt.
    Attempt { attempt: Option<Box<AttemptRecord>> },
    /// Source froze these attempts together without handing them off.
    InjectFrames { records: Vec<AttemptRecord> },
    /// Coordinator-selected source and tickets for one native hook flush.
    HookFrames {
        source_uid: u32,
        frames: Vec<HookFrame>,
    },
    /// Dispatch was held without a hand-off.
    Held { reason: String },
    /// A reserved attempt was released without hand-off.
    Released { reason: String },
    /// Native carrier's evidence tier.
    Outcome { outcome: Outcome },
}

/// Unsolicited observations; source UID is correlation data only.
#[derive(Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Event {
    /// Worker identifies its protocol generation on connection.
    Hello {},
    /// Worker has completed preparation and can accept requests.
    Ready {},
    /// A source durably accepted new custody; poll its normal work window.
    WorkAccepted {},
    /// Worker observed a target binding.
    BindingObserved { binding: BindingFacts },
    /// A source hook is ready to drain for the target.
    HookReady {
        source_uid: u32,
        target: NativeAddress,
    },
    /// A source hook completed a fenced hand-off.
    HookFinished {
        source_uid: u32,
        ticket: u64,
        fence: AttemptFence,
        outcome: Outcome,
    },
    /// A delayed carrier outcome for the original fence.
    LateOutcome {
        source_uid: u32,
        ticket: u64,
        fence: AttemptFence,
        outcome: Outcome,
    },
    /// Delayed evidence for an original attempt member.
    LateEvidence {
        source_uid: u32,
        ticket: u64,
        publisher: String,
        event_id: String,
        fence: AttemptFence,
        tier: EvidenceTier,
        detail: String,
    },
    /// An expired native callback can no longer produce further evidence.
    CallbackClosed {
        source_uid: u32,
        ticket: u64,
        fence: AttemptFence,
    },
}

/// Reads one bounded complete JSON frame; EOF before a frame returns `None`.
/// Any invalid, oversized, incomplete, or timed-out frame must close the socket.
pub(crate) fn read_frame(
    reader: &mut BufReader<UnixStream>,
    idle: Duration,
    deadline: Duration,
) -> io::Result<Option<Frame>> {
    let Some(line) = bridge_core::wire::read_bounded_line(reader, MAX_FRAME_BYTES, idle, deadline)?
    else {
        return Ok(None);
    };
    serde_json::from_str(&line)
        .map(Some)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid IPC frame"))
}

/// Incremental serialization sink that refuses to grow beyond the frame bound.
struct BoundedBuffer(Vec<u8>);

impl Write for BoundedBuffer {
    /// Appends only when the entire chunk fits, before allocating its bytes.
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_FRAME_BYTES - self.0.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "IPC frame too large",
            ));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    /// No buffered I/O remains to flush.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Serializes under the bound, then writes a frame within one absolute timeout.
/// An error after any bytes were written requires closing the socket.
pub(crate) fn write_frame(
    stream: &mut UnixStream,
    frame: &Frame,
    timeout: Duration,
) -> io::Result<()> {
    write_frame_progress(stream, frame, timeout, &mut false)
}

/// Writes one bounded frame and reports whether any prefix reached the socket.
pub(crate) fn write_frame_progress(
    stream: &mut UnixStream,
    frame: &Frame,
    timeout: Duration,
    progressed: &mut bool,
) -> io::Result<()> {
    let started = Instant::now();
    let mut buffer = BoundedBuffer(Vec::new());
    serde_json::to_writer(&mut buffer, frame)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "cannot encode IPC frame"))?;
    buffer.0.push(b'\n');
    let mut remaining = buffer.0.as_slice();
    while !remaining.is_empty() {
        let budget = timeout
            .checked_sub(started.elapsed())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::TimedOut, "IPC write deadline exceeded")
            })?;
        stream.set_write_timeout(Some(budget))?;
        match stream.write(remaining) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "IPC socket closed",
                ));
            }
            Ok(n) => {
                *progressed = true;
                remaining = &remaining[n..];
            }

            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "IPC write deadline exceeded",
                ));
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    //! Synthetic socketpair framing tests; no native session is contacted.

    /// Core outcomes retain all previous private IPC tags and field names.
    #[test]
    fn outcomes_preserve_the_private_wire() {
        use serde_json::json;

        let cases = [
            (
                Outcome::NativeAccepted {
                    evidence: "receipt".into(),
                },
                json!({"kind":"native_accepted","evidence":"receipt"}),
            ),
            (
                Outcome::ContextObserved {
                    evidence: "receipt".into(),
                },
                json!({"kind":"context_observed","evidence":"receipt"}),
            ),
            (
                Outcome::NativeHeld { recheck_ms: 10 },
                json!({"kind":"native_held","recheck_ms":10}),
            ),
            (
                Outcome::WrittenNoReceipt {
                    evidence: "flushed".into(),
                    receipt_deadline_ms: 11,
                },
                json!({"kind":"written_no_receipt","evidence":"flushed","receipt_deadline_ms":11}),
            ),
            (
                Outcome::HookSubmitted {
                    evidence: "flushed".into(),
                },
                json!({"kind":"hook_submitted","evidence":"flushed"}),
            ),
            (
                Outcome::KnownUnsent {
                    evidence: "closed".into(),
                },
                json!({"kind":"known_unsent","evidence":"closed"}),
            ),
            (
                Outcome::DeferredKnownUnsent {
                    evidence: "busy".into(),
                },
                json!({"kind":"deferred_known_unsent","evidence":"busy"}),
            ),
            (
                Outcome::ResumeAcceptedNoMessage {
                    evidence: "receipt".into(),
                },
                json!({"kind":"resume_accepted_no_message","evidence":"receipt"}),
            ),
            (
                Outcome::OutcomeUnknown {
                    reason: "lost reply".into(),
                },
                json!({"kind":"outcome_unknown","reason":"lost reply"}),
            ),
            (
                Outcome::PermanentRefusal {
                    reason: "finished".into(),
                },
                json!({"kind":"permanent_refusal","reason":"finished"}),
            ),
        ];
        for (outcome, fixture) in cases {
            assert_eq!(serde_json::to_value(&outcome).unwrap(), fixture);
            assert_eq!(serde_json::from_value::<Outcome>(fixture).unwrap(), outcome);
        }
        for invalid in [
            json!({"kind":"known_unsent","evidence":"closed","extra":true}),
            json!({"kind":"known_unsent"}),
            json!({"kind":"new_outcome","evidence":"closed"}),
        ] {
            assert!(serde_json::from_value::<Outcome>(invalid).is_err());
        }
    }

    use super::*;
    use std::net::Shutdown;
    use std::thread;

    /// Complete frames round-trip and unknown or incomplete frames fail closed.
    #[test]
    fn ipc_roundtrip_and_rejections() {
        let (mut writer, reader) = UnixStream::pair().unwrap();
        let mut reader = BufReader::new(reader);
        let timeout = Duration::from_secs(2);
        write_frame(
            &mut writer,
            &Frame::Request {
                generation: 7,
                request_id: 3,
                request: Request::Activate {},
            },
            timeout,
        )
        .unwrap();
        assert!(matches!(
            read_frame(&mut reader, timeout, timeout).unwrap(),
            Some(Frame::Request {
                generation: 7,
                request_id: 3,
                request: Request::Activate {}
            })
        ));
        writer.write_all(b"{\"kind\":\"event\",\"generation\":7,\"event\":{\"event\":\"hello\",\"extra\":1}}\n").unwrap();
        assert_eq!(
            read_frame(&mut reader, timeout, timeout)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::InvalidData
        );
        writer.write_all(b"{\"kind\":\"event\"").unwrap();
        writer.shutdown(Shutdown::Write).unwrap();
        assert_eq!(
            read_frame(&mut reader, timeout, timeout)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    /// An oversized frame is refused and a non-reading peer cannot extend the deadline.
    #[test]
    fn ipc_size_and_write_deadline() {
        let (mut writer, reader) = UnixStream::pair().unwrap();
        let mut reader = BufReader::new(reader);
        let producer = thread::spawn(move || {
            let _ = writer.write_all(&vec![b'x'; MAX_FRAME_BYTES + 1]);
        });
        let timeout = Duration::from_secs(3);
        assert_eq!(
            read_frame(&mut reader, timeout, timeout)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::InvalidData
        );
        drop(reader);
        producer.join().unwrap();

        let (mut writer, _reader) = UnixStream::pair().unwrap();
        let frame = Frame::Response {
            generation: 1,
            request_id: 1,
            response: Response::Held {
                reason: "x".repeat(MAX_FRAME_BYTES),
            },
        };
        assert_eq!(
            write_frame(&mut writer, &frame, timeout)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        let frame = Frame::Response {
            generation: 1,
            request_id: 1,
            response: Response::Held {
                reason: "x".repeat(MAX_FRAME_BYTES / 2),
            },
        };
        let start = Instant::now();
        assert_eq!(
            write_frame(&mut writer, &frame, Duration::from_millis(100))
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        assert!(start.elapsed() < Duration::from_secs(3));
    }
}
