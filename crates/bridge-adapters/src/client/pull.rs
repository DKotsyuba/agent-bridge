//! Hook-side Pull v1 runner: starts a small group of trusted producer
//! executables in parallel, hands each its one request line, closes its stdin,
//! and collects one bounded, validated reply per producer before a wall
//! deadline.
//!
//! The runner only runs and collects. It decides nothing about delivery: the
//! caller (the hook) reports every outcome to the daemon, which alone validates
//! again, assembles and delivers context. `plan_jobs` turns a daemon plan
//! into jobs only after the hook's own checks, and `plan_results` turns the
//! outcomes into the `pull_complete` results; see
//! [`super::ChannelClient::run_hook_with_pull`].
//!
//! Every producer runs without a shell, as this process's user, with the
//! hook's own environment and working directory, in its own process group.
//! Its stdin and stdout are Unix socket pairs, so each write and read honours
//! the deadline even when a grandchild keeps the descriptor open. Stderr is
//! discarded, never captured. A producer that is still running, still holds
//! stdout, overruns a bound or fails before its reply is complete has its
//! whole process group killed and the producer itself reaped; nothing is
//! retried.

use std::ffi::OsString;
use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use bridge_core::Harness;
use bridge_protocol::pull::{
    MAX_PULL_DEADLINE_MS, MAX_PULL_REPLY_BYTES, PullReplyV1, PullRequestV1, decode_pull_reply,
    encode_pull_request,
};

use crate::os;
use crate::server::pull::{self as wire, PullPlan, PullResult, project_native, trusted_executable};

/// The only native events the hook ever runs producers for.
const PULL_EVENTS: [&str; 4] = [
    "SessionStart",
    "UserPromptSubmit",
    "PreToolUse",
    "PostToolUse",
];

/// Most argv entries of one planned producer command.
const MAX_PLAN_ARGS: usize = 32;

/// Largest argv entry of a planned producer command, in bytes.
const MAX_PLAN_ARG_BYTES: usize = 1024;

/// Most projected field names of one planned producer.
const MAX_PLAN_FIELDS: usize = 32;

/// Largest plan `event_key`, in bytes.
const MAX_EVENT_KEY_BYTES: usize = 64;

/// Most producers one group may run; they all run at once.
pub const MAX_PULL_CHILDREN: usize = 5;

/// Fixed system tool that signals a producer's whole process group; it is
/// never looked up on `PATH`.
const KILL_TOOL: &str = "/bin/kill";

/// One producer to run: a trusted executable, its arguments and the request
/// written to its stdin.
#[derive(Clone)]
pub struct PullJob {
    /// Absolute canonical path of the producer executable, also its `argv[0]`;
    /// verified (see [`run_pulls`]) immediately before the start.
    pub program: PathBuf,
    /// Arguments after `argv[0]`, passed verbatim; no shell interprets them.
    pub args: Vec<OsString>,
    /// The request; its `deadline_ms` is this producer's wall budget.
    pub request: PullRequestV1,
}

impl fmt::Debug for PullJob {
    /// Shows the program, the argument count and the redacted request; the
    /// arguments themselves stay private.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PullJob")
            .field("program", &self.program)
            .field("args", &self.args.len())
            .field("request", &self.request)
            .finish()
    }
}

/// What one producer produced. `Debug` shows no item text or cookie.
#[derive(Debug)]
pub struct PullOutcome {
    /// Time from the start of this producer's run to its outcome.
    pub elapsed: Duration,
    /// The reply validated against its request, or why there is none.
    pub result: Result<PullReplyV1, PullFailure>,
}

/// Why a producer yielded no reply. Payload-free: no path, argument, request
/// or output text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PullFailure {
    /// The executable is not a trusted file this user may run, or this
    /// process's user is unreadable; nothing was started.
    Untrusted,
    /// The request failed validation or encoding; nothing was started.
    InvalidRequest,
    /// The producer or its runner thread could not be started.
    Spawn,
    /// Writing the request or reading the reply failed, or the runner thread
    /// failed.
    Io,
    /// The producer's or the group's deadline passed before the reply was
    /// complete and the producer had exited.
    Timeout,
    /// The producer wrote more than one reply line may hold.
    Oversized,
    /// The producer exited unsuccessfully or by a signal.
    Exit,
    /// The output was not exactly one valid reply line for the request.
    InvalidReply,
}

impl fmt::Display for PullFailure {
    /// A fixed description of the failure class.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Untrusted => "producer executable is not trusted",
            Self::InvalidRequest => "pull request is invalid",
            Self::Spawn => "producer could not start",
            Self::Io => "producer exchange failed",
            Self::Timeout => "producer deadline passed",
            Self::Oversized => "producer reply is too large",
            Self::Exit => "producer exited unsuccessfully",
            Self::InvalidReply => "producer reply is invalid",
        })
    }
}

impl std::error::Error for PullFailure {}

/// A group refused as a whole; no producer was started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PullGroupError {
    /// More than [`MAX_PULL_CHILDREN`] producers.
    TooManyJobs,
    /// A zero group deadline, or one beyond [`MAX_PULL_DEADLINE_MS`].
    InvalidDeadline,
}

impl fmt::Display for PullGroupError {
    /// A fixed description of the refusal.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooManyJobs => "too many pull producers",
            Self::InvalidDeadline => "pull group deadline is out of range",
        })
    }
}

impl std::error::Error for PullGroupError {}

impl PullFailure {
    /// The closed `pull_complete` failure the daemon understands: a run that
    /// never started is untrusted or failed to spawn, and every unusable
    /// output is an invalid or oversized reply.
    pub(crate) fn wire(self) -> wire::PullFailure {
        match self {
            Self::Untrusted => wire::PullFailure::Untrusted,
            Self::InvalidRequest | Self::Spawn => wire::PullFailure::SpawnFailed,
            Self::Timeout => wire::PullFailure::Timeout,
            Self::Exit => wire::PullFailure::ExitNonzero,
            Self::Io | Self::InvalidReply => wire::PullFailure::ReplyInvalid,
            Self::Oversized => wire::PullFailure::ReplyOversize,
        }
    }
}

/// Checks a daemon plan against what this hook itself knows and asked for, and
/// returns one job per planned producer with `request.native` projected from
/// the hook's own `payload` ([`project_native`]: string selectors only, never
/// `prompt`, `tool_input` or `tool_response`).
///
/// The plan is refused whole, so nothing runs, unless: the harness is Claude
/// Code or Codex; the plan deadline is 1..=[`MAX_PULL_DEADLINE_MS`]; it names
/// 1..=[`MAX_PULL_CHILDREN`] distinct producers with bounded argv (1–32
/// entries of 1–1024 bytes, absolute `argv[0]`) and field lists; the payload's
/// `hook_event_name` is a pull event (a tool event also needs its string
/// `tool_use_id`); and every request is valid with an empty `native`, its
/// `request_id` exactly `<event_key>:<producer>`, the payload's event name and
/// (when present) source, this harness, a deadline within the plan's, and the
/// same mode and actor as every other request. A payload that marks a child
/// context (non-null `agent_id` or `agent_transcript_path`) accepts only the
/// `child` role; any other role than `root` or `child` is refused.
///
/// # Errors
///
/// A static, value-free reason the plan is refused.
pub(crate) fn plan_jobs(
    plan: &PullPlan,
    harness: Harness,
    payload: &serde_json::Value,
) -> Result<Vec<PullJob>, &'static str> {
    if !matches!(harness, Harness::CLAUDE_CODE | Harness::CODEX) {
        return Err("harness has no pull");
    }
    if plan.deadline_ms == 0 || plan.deadline_ms > MAX_PULL_DEADLINE_MS {
        return Err("plan deadline out of range");
    }
    if plan.pulls.is_empty() || plan.pulls.len() > MAX_PULL_CHILDREN {
        return Err("plan producer count out of range");
    }
    let key = plan.event_key.as_bytes();
    if key.is_empty()
        || key.len() > MAX_EVENT_KEY_BYTES
        || !key.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
    {
        return Err("plan event key is invalid");
    }
    let text = |field: &str| payload.get(field).and_then(serde_json::Value::as_str);
    let event = text("hook_event_name")
        .filter(|event| PULL_EVENTS.contains(event))
        .ok_or("hook event has no pull")?;
    if matches!(event, "PreToolUse" | "PostToolUse") && text("tool_use_id").is_none() {
        return Err("tool event without its call id");
    }
    let child_marked = ["agent_id", "agent_transcript_path"]
        .iter()
        .any(|key| payload.get(key).is_some_and(|value| !value.is_null()));
    let first = &plan.pulls[0].request;
    let mut jobs: Vec<PullJob> = Vec::with_capacity(plan.pulls.len());
    for pull in &plan.pulls {
        let request = &pull.request;
        if plan.pulls[..jobs.len()]
            .iter()
            .any(|earlier| earlier.producer == pull.producer)
        {
            return Err("plan repeats a producer");
        }
        if request.validate().is_err()
            || !request.native.is_empty()
            || request.request_id != format!("{}:{}", plan.event_key, pull.producer)
            || request.deadline_ms > plan.deadline_ms
            || request.mode != first.mode
            || request.actor != first.actor
        {
            return Err("plan request does not match the plan");
        }
        if request.event.name != event
            || request
                .event
                .source
                .as_deref()
                .is_some_and(|source| text("source") != Some(source))
        {
            return Err("plan event does not match the hook event");
        }
        let role = request.actor.role.as_str();
        if request.actor.harness != harness.as_str()
            || !matches!(role, "root" | "child")
            || (child_marked && role != "child")
        {
            return Err("plan actor does not match the hook");
        }
        let program = pull.argv.first().map(Path::new);
        if pull.argv.len() > MAX_PLAN_ARGS
            || pull
                .argv
                .iter()
                .any(|arg| arg.is_empty() || arg.len() > MAX_PLAN_ARG_BYTES)
            || !program.is_some_and(Path::is_absolute)
            || pull.fields.len() > MAX_PLAN_FIELDS
        {
            return Err("plan command or fields out of bounds");
        }
        let mut request = request.clone();
        request.native = project_native(payload, &pull.fields);
        if request.validate().is_err() {
            return Err("projected request is invalid");
        }
        jobs.push(PullJob {
            program: program.map(Path::to_path_buf).unwrap_or_default(),
            args: pull.argv[1..].iter().map(OsString::from).collect(),
            request,
        });
    }
    Ok(jobs)
}

/// The `pull_complete` results of `plan`: one per planned producer, in plan
/// order, with the hook-measured time and either the validated reply or the
/// wire failure. `outcomes` must be the [`run_pulls`] result of
/// [`plan_jobs`] for the same plan; a missing outcome is a reply-invalid run.
pub(crate) fn plan_results(plan: &PullPlan, outcomes: Vec<PullOutcome>) -> Vec<PullResult> {
    let mut outcomes = outcomes.into_iter();
    plan.pulls
        .iter()
        .map(|pull| {
            let (ms, result) =
                outcomes
                    .next()
                    .map_or((0, Err(PullFailure::InvalidReply)), |outcome| {
                        let ms = u64::try_from(outcome.elapsed.as_millis()).unwrap_or(u64::MAX);
                        (ms, outcome.result)
                    });
            let (reply, failure) = match result {
                Ok(reply) => (Some(reply), None),
                Err(failure) => (None, Some(failure.wire())),
            };
            PullResult {
                producer: pull.producer.clone(),
                ms,
                reply,
                failure,
            }
        })
        .collect()
}

/// Runs every job at once and returns one outcome per job, in job order, no
/// later than `group_deadline` after the call plus the time to kill and reap
/// late producers.
///
/// Each job's deadline is its request's `deadline_ms` from its own start,
/// capped by the group deadline. Before a producer starts, its program must be
/// an absolute canonical path (no symbolic link) of a regular executable file,
/// neither setuid nor setgid, owned by this user or root and not writable by
/// group or other, inside directories with the same ownership and write
/// protection — the daemon's own load-time check. The producer receives exactly one request
/// line, then end of input, and must write exactly one reply line and exit
/// successfully before its deadline. The caller's process must ignore
/// `SIGPIPE` (the Rust runtime default for binaries), so a producer that exits
/// without reading its request is an I/O failure, not a fatal signal.
///
/// # Errors
///
/// [`PullGroupError`] when the group itself is refused; then nothing runs.
pub fn run_pulls(
    jobs: &[PullJob],
    group_deadline: Duration,
) -> Result<Vec<PullOutcome>, PullGroupError> {
    if jobs.len() > MAX_PULL_CHILDREN {
        return Err(PullGroupError::TooManyJobs);
    }
    if group_deadline.is_zero()
        || group_deadline > Duration::from_millis(MAX_PULL_DEADLINE_MS.into())
    {
        return Err(PullGroupError::InvalidDeadline);
    }
    let group_end = Instant::now() + group_deadline;
    let uid = os::process_facts(std::process::id()).and_then(|facts| facts.uid);
    Ok(std::thread::scope(|scope| {
        let started: Vec<_> = jobs
            .iter()
            .map(|job| {
                std::thread::Builder::new()
                    .name("bridge-pull".into())
                    .spawn_scoped(scope, move || run_one(job, uid, group_end))
            })
            .collect();
        started
            .into_iter()
            .map(|thread| {
                let failure = match &thread {
                    Ok(_) => PullFailure::Io,
                    Err(_) => PullFailure::Spawn,
                };
                thread
                    .ok()
                    .and_then(|handle| handle.join().ok())
                    .unwrap_or(PullOutcome {
                        elapsed: Duration::ZERO,
                        result: Err(failure),
                    })
            })
            .collect()
    }))
}

/// Runs one job and times it.
fn run_one(job: &PullJob, uid: Option<u32>, group_end: Instant) -> PullOutcome {
    let started = Instant::now();
    let result = exchange(job, uid, started, group_end);
    PullOutcome {
        elapsed: started.elapsed(),
        result,
    }
}

/// Verifies, starts and drives one producer to its validated reply. Any early
/// return drops the [`Producer`] guard, which kills the group and reaps.
fn exchange(
    job: &PullJob,
    uid: Option<u32>,
    started: Instant,
    group_end: Instant,
) -> Result<PullReplyV1, PullFailure> {
    let mut request = encode_pull_request(&job.request).map_err(|_| PullFailure::InvalidRequest)?;
    request.push(b'\n');
    let deadline = (started + Duration::from_millis(job.request.deadline_ms.into())).min(group_end);
    trusted_program(&job.program, uid.ok_or(PullFailure::Untrusted)?)?;
    let (mut input, child_input) = UnixStream::pair().map_err(|_| PullFailure::Spawn)?;
    let (mut output, child_output) = UnixStream::pair().map_err(|_| PullFailure::Spawn)?;
    // The command, and with it this process's copies of the child ends, is
    // dropped at the end of this statement, so end of output means every
    // holder of the producer's stdout has closed it.
    let child = Command::new(&job.program)
        .args(&job.args)
        .stdin(Stdio::from(OwnedFd::from(child_input)))
        .stdout(Stdio::from(OwnedFd::from(child_output)))
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .map_err(|_| PullFailure::Spawn)?;
    let mut producer = Producer {
        child,
        reaped: false,
    };
    write_within(&mut input, &request, deadline)?;
    // Closing the only parent end of stdin is the producer's end of input.
    drop(input);
    let reply = read_within(&mut output, deadline)?;
    let status = producer.wait_within(deadline)?;
    if !status.success() {
        return Err(PullFailure::Exit);
    }
    let frame = reply.strip_suffix(b"\n").ok_or(PullFailure::InvalidReply)?;
    decode_pull_reply(frame, &job.request).map_err(|_| PullFailure::InvalidReply)
}

/// Proves `program` trusted for `uid` with the daemon's own load-time check
/// ([`trusted_executable`]: absolute, canonical, an executable regular file
/// that only `uid` or root can replace) and refuses setuid and setgid files, so
/// the producer always runs as this user.
fn trusted_program(program: &Path, uid: u32) -> Result<(), PullFailure> {
    trusted_executable(program, uid).map_err(|_| PullFailure::Untrusted)?;
    match std::fs::metadata(program) {
        Ok(metadata) if metadata.mode() & 0o6000 == 0 => Ok(()),
        _ => Err(PullFailure::Untrusted),
    }
}

/// Time left before `deadline`, or [`PullFailure::Timeout`] when none is.
fn remaining(deadline: Instant) -> Result<Duration, PullFailure> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or(PullFailure::Timeout)
}

/// Maps a socket error: a timeout is the deadline, anything else is I/O.
fn io_failure(error: &std::io::Error) -> PullFailure {
    match error.kind() {
        ErrorKind::WouldBlock | ErrorKind::TimedOut => PullFailure::Timeout,
        _ => PullFailure::Io,
    }
}

/// Writes all of `bytes` before `deadline`.
fn write_within(
    stream: &mut UnixStream,
    mut bytes: &[u8],
    deadline: Instant,
) -> Result<(), PullFailure> {
    while !bytes.is_empty() {
        stream
            .set_write_timeout(Some(remaining(deadline)?))
            .map_err(|_| PullFailure::Io)?;
        match stream.write(bytes) {
            Ok(0) => return Err(PullFailure::Io),
            Ok(written) => bytes = &bytes[written..],
            Err(error) if error.kind() == ErrorKind::Interrupted => (),
            Err(error) => return Err(io_failure(&error)),
        }
    }
    Ok(())
}

/// Reads to end of output before `deadline`, refusing more than one reply
/// frame and its final newline as soon as that bound is passed.
fn read_within(stream: &mut UnixStream, deadline: Instant) -> Result<Vec<u8>, PullFailure> {
    let limit = MAX_PULL_REPLY_BYTES + 1;
    let mut reply = Vec::new();
    let mut chunk = [0_u8; 8192];
    loop {
        stream
            .set_read_timeout(Some(remaining(deadline)?))
            .map_err(|_| PullFailure::Io)?;
        match stream.read(&mut chunk) {
            Ok(0) => return Ok(reply),
            Ok(read) => {
                if reply.len() + read > limit {
                    return Err(PullFailure::Oversized);
                }
                reply.extend_from_slice(&chunk[..read]);
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => (),
            Err(error) => return Err(io_failure(&error)),
        }
    }
}

/// A started producer. Dropping it before it was reaped kills its whole
/// process group and then reaps it, so no exit path leaves it running or a
/// zombie.
struct Producer {
    /// The producer process; its pid is also its process group id.
    child: Child,
    /// Set once the exit status was collected; the group id may then be
    /// reused and is never signalled again.
    reaped: bool,
}

impl Producer {
    /// Polls for the producer's exit until `deadline`; collecting the status
    /// reaps it.
    fn wait_within(&mut self, deadline: Instant) -> Result<ExitStatus, PullFailure> {
        let mut pause = Duration::from_millis(1);
        loop {
            if let Some(status) = self.child.try_wait().map_err(|_| PullFailure::Io)? {
                self.reaped = true;
                return Ok(status);
            }
            std::thread::sleep(pause.min(remaining(deadline)?));
            pause = (pause * 2).min(Duration::from_millis(20));
        }
    }
}

impl Drop for Producer {
    /// Kills the process group while the unreaped producer still pins its id,
    /// then kills and reaps the producer itself.
    fn drop(&mut self) {
        if self.reaped {
            return;
        }
        let group = self.child.id();
        if group > 1 {
            // Best effort: the direct kill below still ends the producer.
            let _ = Command::new(KILL_TOOL)
                .args(["-s", "KILL", "--"])
                .arg(format!("-{group}"))
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bridge_protocol::pull::{PullActor, PullEvent, PullMode, PullProtocol};

    /// A valid shadow request with `id` and the given producer budget.
    fn request(id: &str, deadline_ms: u32) -> PullRequestV1 {
        PullRequestV1 {
            protocol: PullProtocol::V1,
            request_id: id.into(),
            mode: PullMode::Shadow,
            deadline_ms,
            max_bytes: 1024,
            event: PullEvent {
                name: "SessionStart".into(),
                source: None,
            },
            actor: PullActor {
                address: "local/codex/store-a/session-1".into(),
                harness: "codex".into(),
                role: "root".into(),
                context_gen: 1,
            },
            last_delivered: None,
            native: serde_json::Map::new(),
        }
    }

    /// The canonical path of the system shell, a trusted root-owned
    /// executable on every supported host.
    fn sh() -> PathBuf {
        std::fs::canonicalize("/bin/sh").unwrap()
    }

    /// A synthetic producer: the system shell running `script` with `extra`
    /// positional arguments.
    fn shell(script: &str, extra: &[&str], request: PullRequestV1) -> PullJob {
        let mut args: Vec<OsString> = vec!["-c".into(), script.into(), "producer".into()];
        args.extend(extra.iter().map(OsString::from));
        PullJob {
            program: sh(),
            args,
            request,
        }
    }

    /// One `empty` reply line body for `id`, safe inside single quotes.
    fn empty_reply(id: &str) -> String {
        format!(
            r#"{{"protocol":"bridge.pull.v1","request_id":"{id}","status":"empty","diag":{{"code":"ok","ms":1}}}}"#
        )
    }

    /// Runs one job with a generous group deadline and returns its outcome.
    fn run_single(job: PullJob) -> PullOutcome {
        let mut outcomes = run_pulls(&[job], Duration::from_secs(10)).unwrap();
        assert_eq!(outcomes.len(), 1);
        outcomes.pop().unwrap()
    }

    /// The producer receives the full request line and then end of input
    /// (`$(cat)` returns only at EOF); its valid reply is returned.
    #[test]
    fn reply_follows_the_request_and_closed_stdin() {
        let script = format!(
            r#"input=$(cat); case "$input" in *'"request_id":"r1"'*) printf '%s\n' '{}';; esac"#,
            empty_reply("r1")
        );
        let outcome = run_single(shell(&script, &[], request("r1", 3000)));
        let reply = outcome.result.unwrap();
        assert_eq!(reply.request_id, "r1");
        assert_eq!(reply.status, bridge_protocol::pull::PullStatus::Empty);
    }

    /// All producers of a group run at once: five that each take 400 ms
    /// finish well before the 2 s a serial run would need.
    #[test]
    fn producers_run_in_parallel() {
        let jobs: Vec<_> = (0..MAX_PULL_CHILDREN)
            .map(|index| {
                let id = format!("p{index}");
                let script = format!(
                    "cat >/dev/null; sleep 0.4; printf '%s\\n' '{}'",
                    empty_reply(&id)
                );
                shell(&script, &[], request(&id, 5000))
            })
            .collect();
        let started = Instant::now();
        let outcomes = run_pulls(&jobs, Duration::from_secs(5)).unwrap();
        assert!(started.elapsed() < Duration::from_millis(1500));
        for (index, outcome) in outcomes.into_iter().enumerate() {
            assert_eq!(outcome.result.unwrap().request_id, format!("p{index}"));
        }
    }

    /// A group above the concurrency bound or with an out-of-range deadline is
    /// refused whole.
    #[test]
    fn group_bounds_are_refused_before_any_start() {
        let jobs = vec![shell("exit 0", &[], request("x", 1000)); MAX_PULL_CHILDREN + 1];
        assert_eq!(
            run_pulls(&jobs, Duration::from_secs(1)).unwrap_err(),
            PullGroupError::TooManyJobs
        );
        assert_eq!(
            run_pulls(&jobs[..1], Duration::ZERO).unwrap_err(),
            PullGroupError::InvalidDeadline
        );
        assert_eq!(
            run_pulls(&jobs[..1], Duration::from_millis(60_001)).unwrap_err(),
            PullGroupError::InvalidDeadline
        );
        assert!(run_pulls(&[], Duration::from_secs(1)).unwrap().is_empty());
    }

    /// A producer still running at its own deadline is killed and reported as
    /// a timeout promptly.
    #[test]
    fn producer_deadline_is_enforced() {
        let outcome = run_single(shell("cat >/dev/null; sleep 30", &[], request("t", 300)));
        assert_eq!(outcome.result.unwrap_err(), PullFailure::Timeout);
        assert!(outcome.elapsed < Duration::from_secs(3));
    }

    /// The group deadline caps a longer producer budget.
    #[test]
    fn group_deadline_caps_the_producer_budget() {
        let started = Instant::now();
        let outcomes = run_pulls(
            &[shell("cat >/dev/null; sleep 30", &[], request("g", 30_000))],
            Duration::from_millis(300),
        )
        .unwrap();
        assert_eq!(
            outcomes[0].result.as_ref().unwrap_err(),
            &PullFailure::Timeout
        );
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    /// Whether `pid` is gone or only a zombie, per `/proc/<pid>/stat`.
    #[cfg(target_os = "linux")]
    fn ended(pid: &str) -> bool {
        match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Err(_) => true,
            Ok(stat) => stat
                .rsplit_once(')')
                .is_some_and(|(_, rest)| rest.trim_start().starts_with('Z')),
        }
    }

    /// A grandchild that keeps stdout open past the producer's exit cannot
    /// block the runner: the deadline holds, and the grandchild, which is in
    /// the producer's process group, is killed.
    #[cfg(target_os = "linux")]
    #[test]
    fn grandchild_holding_stdout_is_timed_out_and_killed() {
        let directory = std::env::temp_dir().join(format!("bridge-pull-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let pid_file = directory.join("grandchild.pid");
        let outcome = run_single(shell(
            r#"sleep 30 & echo $! > "$1"; cat >/dev/null; exit 0"#,
            &[pid_file.to_str().unwrap()],
            request("h", 400),
        ));
        assert_eq!(outcome.result.unwrap_err(), PullFailure::Timeout);
        assert!(outcome.elapsed < Duration::from_secs(3));
        let pid = std::fs::read_to_string(&pid_file).unwrap();
        let pid = pid.trim();
        let until = Instant::now() + Duration::from_secs(3);
        while !ended(pid) && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(20));
        }
        let gone = ended(pid);
        std::fs::remove_dir_all(&directory).unwrap();
        assert!(gone, "grandchild survived the group kill");
    }

    /// Output beyond one reply line is refused as soon as the bound is passed,
    /// long before the deadline.
    #[test]
    fn oversized_output_is_refused() {
        let outcome = run_single(shell(
            r"cat >/dev/null; head -c 300000 /dev/zero | tr '\000' a",
            &[],
            request("o", 10_000),
        ));
        assert_eq!(outcome.result.unwrap_err(), PullFailure::Oversized);
        assert!(outcome.elapsed < Duration::from_secs(5));
    }

    /// A valid reply from a producer that then fails is not used, and a reply
    /// that is mismatched or lacks its final newline is invalid.
    #[test]
    fn exit_status_and_reply_framing_are_checked() {
        let failing = format!(
            "cat >/dev/null; printf '%s\\n' '{}'; exit 3",
            empty_reply("e")
        );
        let outcome = run_single(shell(&failing, &[], request("e", 3000)));
        assert_eq!(outcome.result.unwrap_err(), PullFailure::Exit);
        let mismatched = format!("cat >/dev/null; printf '%s\\n' '{}'", empty_reply("other"));
        let outcome = run_single(shell(&mismatched, &[], request("m", 3000)));
        assert_eq!(outcome.result.unwrap_err(), PullFailure::InvalidReply);
        let unterminated = format!("cat >/dev/null; printf '%s' '{}'", empty_reply("n"));
        let outcome = run_single(shell(&unterminated, &[], request("n", 3000)));
        assert_eq!(outcome.result.unwrap_err(), PullFailure::InvalidReply);
    }

    /// Relative, missing, non-file and group-writable programs and invalid
    /// requests are refused before anything starts.
    #[test]
    fn untrusted_programs_and_invalid_requests_never_start() {
        let mut job = shell("exit 0", &[], request("u", 1000));
        for program in ["sh", "/nonexistent/bridge-pull-producer", "/"] {
            job.program = program.into();
            assert_eq!(
                run_single(job.clone()).result.unwrap_err(),
                PullFailure::Untrusted
            );
        }
        // A path through a symbolic link is refused like the daemon refuses it.
        if sh() != Path::new("/bin/sh") {
            job.program = "/bin/sh".into();
            assert_eq!(
                run_single(job.clone()).result.unwrap_err(),
                PullFailure::Untrusted
            );
        }
        let directory = std::env::temp_dir().join(format!("bridge-pull-w{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let writable = directory.join("producer");
        std::fs::write(&writable, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(
            &writable,
            std::os::unix::fs::PermissionsExt::from_mode(0o775),
        )
        .unwrap();
        job.program = writable;
        let refused = run_single(job.clone()).result.unwrap_err();
        std::fs::remove_dir_all(&directory).unwrap();
        assert_eq!(refused, PullFailure::Untrusted);
        let mut invalid = shell("exit 0", &[], request("i", 1000));
        invalid.request.deadline_ms = 0;
        assert_eq!(
            run_single(invalid).result.unwrap_err(),
            PullFailure::InvalidRequest
        );
    }

    /// Debug output shows neither producer arguments nor reply item text.
    #[test]
    fn debug_output_is_redacted() {
        let job = shell("printf secret-argument", &[], request("d", 3000));
        assert!(!format!("{job:?}").contains("secret-argument"));
        let script = r#"cat >/dev/null; printf '%s\n' '{"protocol":"bridge.pull.v1","request_id":"d","status":"ok","items":[{"kind":"note","text":"secret-text"}],"diag":{"code":"ok","ms":1}}'"#;
        let outcome = run_single(shell(script, &[], request("d", 3000)));
        assert!(outcome.result.is_ok());
        assert!(!format!("{outcome:?}").contains("secret-text"));
    }

    /// A native Codex `SessionStart` payload with a prompt and tool input that
    /// must never be projected.
    fn payload() -> serde_json::Value {
        serde_json::json!({
            "hook_event_name": "SessionStart",
            "session_id": "session-1",
            "source": "startup",
            "cwd": "/work",
            "turn_id": 7,
            "prompt": "private prompt",
            "tool_input": {"command": "private"},
        })
    }

    /// A plan of one producer per name, each with an empty `native`, built
    /// for [`payload`].
    fn plan(producers: &[&str]) -> PullPlan {
        PullPlan {
            event_key: "ev-1".into(),
            deadline_ms: 2000,
            pulls: producers
                .iter()
                .map(|name| {
                    let mut request = request(&format!("ev-1:{name}"), 1500);
                    request.event.source = Some("startup".into());
                    wire::PlannedPull {
                        producer: (*name).into(),
                        argv: vec![sh().to_str().unwrap().into(), "-c".into(), "exit 0".into()],
                        fields: ["session_id", "cwd", "turn_id", "prompt", "tool_input"]
                            .map(String::from)
                            .to_vec(),
                        request,
                    }
                })
                .collect(),
        }
    }

    /// A matching plan becomes one job per producer whose `native` holds only
    /// the listed string selectors of the hook's own payload.
    #[test]
    fn a_matching_plan_projects_only_string_selectors() {
        let jobs = plan_jobs(&plan(&["alpha", "beta"]), Harness::CODEX, &payload()).unwrap();
        assert_eq!(jobs.len(), 2);
        assert_eq!(jobs[0].program, sh());
        assert_eq!(jobs[0].args, ["-c", "exit 0"].map(OsString::from));
        let native = &jobs[1].request.native;
        assert_eq!(native.len(), 2);
        assert_eq!(native["session_id"], "session-1");
        assert_eq!(native["cwd"], "/work");
        assert_eq!(jobs[1].request.request_id, "ev-1:beta");
    }

    /// Every mismatch with the hook's own event, harness, actor or the plan's
    /// own bounds refuses the whole plan.
    #[test]
    fn mismatched_plans_are_refused_whole() {
        type Mutation = fn(&mut PullPlan, &mut serde_json::Value);
        let cases: [(&str, Mutation); 15] = [
            ("event", |_, payload| {
                payload["hook_event_name"] = "Stop".into()
            }),
            ("source", |_, payload| payload["source"] = "resume".into()),
            ("tool call", |plan, payload| {
                payload["hook_event_name"] = "PreToolUse".into();
                for pull in &mut plan.pulls {
                    pull.request.event = PullEvent {
                        name: "PreToolUse".into(),
                        source: None,
                    };
                }
            }),
            ("request id", |plan, _| {
                plan.pulls[0].request.request_id = "ev-2:alpha".into();
            }),
            ("native", |plan, _| {
                plan.pulls[0]
                    .request
                    .native
                    .insert("cwd".into(), "/elsewhere".into());
            }),
            ("deadline", |plan, _| {
                plan.pulls[0].request.deadline_ms = 2001
            }),
            ("plan deadline", |plan, _| plan.deadline_ms = 0),
            ("repeat", |plan, _| plan.pulls[1] = plan.pulls[0].clone()),
            ("actor", |plan, _| {
                plan.pulls[1].request.actor.context_gen = 2
            }),
            ("mode", |plan, _| {
                plan.pulls[1].request.mode = PullMode::Deliver
            }),
            ("child", |_, payload| payload["agent_id"] = "child-1".into()),
            ("role", |plan, _| {
                for pull in &mut plan.pulls {
                    pull.request.actor.role = "operator".into();
                }
            }),
            ("relative", |plan, _| plan.pulls[0].argv[0] = "sh".into()),
            ("argv", |plan, _| plan.pulls[0].argv = vec!["/x".into(); 33]),
            ("key", |plan, _| plan.event_key = "ev 1".into()),
        ];
        for (name, mutate) in cases {
            let (mut plan, mut payload) = (plan(&["alpha", "beta"]), payload());
            mutate(&mut plan, &mut payload);
            assert!(
                plan_jobs(&plan, Harness::CODEX, &payload).is_err(),
                "{name} was accepted"
            );
        }
        let six: Vec<_> = (0..6).map(|index| format!("p{index}")).collect();
        let six: Vec<_> = six.iter().map(String::as_str).collect();
        assert!(plan_jobs(&plan(&six), Harness::CODEX, &payload()).is_err());
        assert!(plan_jobs(&plan(&[]), Harness::CODEX, &payload()).is_err());
        assert!(plan_jobs(&plan(&["alpha"]), Harness::CLAUDE_CODE, &payload()).is_err());
        assert!(plan_jobs(&plan(&["alpha"]), Harness::OPENCODE, &payload()).is_err());
        // A child-marked payload with a child actor is accepted.
        let (mut child, mut marked) = (plan(&["alpha"]), payload());
        child.pulls[0].request.actor.role = "child".into();
        marked["agent_transcript_path"] = "/work/child.jsonl".into();
        assert!(plan_jobs(&child, Harness::CODEX, &marked).is_ok());
    }

    /// Results follow plan order with each run's wire failure; a missing
    /// outcome is an invalid reply.
    #[test]
    fn results_follow_the_plan_with_wire_failures() {
        let plan = plan(&["alpha", "beta", "gamma"]);
        let reply = PullReplyV1::for_request(
            &plan.pulls[0].request,
            bridge_protocol::pull::PullStatus::Empty,
            Vec::new(),
            bridge_protocol::pull::PullCookieUpdate::Keep,
            bridge_protocol::pull::PullDiag::new("ok", 1),
        );
        let outcomes = vec![
            PullOutcome {
                elapsed: Duration::from_millis(12),
                result: Ok(reply),
            },
            PullOutcome {
                elapsed: Duration::from_millis(30),
                result: Err(PullFailure::Oversized),
            },
        ];
        let results = plan_results(&plan, outcomes);
        assert_eq!(results.len(), 3);
        assert_eq!((results[0].producer.as_str(), results[0].ms), ("alpha", 12));
        assert!(results[0].reply.is_some() && results[0].failure.is_none());
        assert_eq!(results[1].failure, Some(wire::PullFailure::ReplyOversize));
        assert_eq!(results[2].failure, Some(wire::PullFailure::ReplyInvalid));
    }
}
