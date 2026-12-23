//! Sessions registered by the direct parent of their harness on the native channel.
//!
//! A registration is an ordinary [`Binding`] that also names its owner socket and
//! the only producers it accepts. It lives in memory, beside the hook bindings and
//! outside the route journal: a restored row would lose the connection that keeps
//! it alive. While it exists it decides message delivery for its address; caller
//! evidence and hook context still need the harness's own hooks.

use std::os::unix::net::UnixStream;

use bridge_core::dispatch::{AcceptedProducers, MAX_ACCEPTED_PRODUCERS};

use super::*;

/// What one session registration names; claims until [`prove`] checked them.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Registration {
    /// Contract version, currently 1.
    pub v: u32,
    /// Harness of the session.
    pub harness: Harness,
    /// Native session or thread id.
    pub session_id: String,
    /// The harness process's own store.
    pub store: PathBuf,
    /// Harness process id.
    pub native_pid: u32,
    /// Harness start time in Unix seconds.
    pub native_start_time: u64,
    /// Private socket of the native owner.
    pub owner_socket: PathBuf,
    /// Owner features, as in `BRIDGE_NATIVE_OWNER_FEATURES`.
    pub features: Vec<String>,
    /// Account whose publishers `producers` names.
    pub producer_uid: u32,
    /// The only publishers the session accepts.
    pub producers: Vec<bridge_core::PublisherId>,
    /// Whether a turn runs now.
    pub turn: Turn,
}

/// The turn state an owner reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Turn {
    /// The session works on a turn.
    Running,
    /// The session waits for input.
    Idle,
}

impl From<Turn> for Lifecycle {
    /// The recipient lifecycle of a turn state.
    fn from(turn: Turn) -> Self {
        match turn {
            Turn::Running => Lifecycle::Active,
            Turn::Idle => Lifecycle::Inactive,
        }
    }
}

/// The part of a registered binding that a hook binding does not have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Supervision {
    /// Identity of the registration, so an old connection ends only its own.
    id: u64,
    /// Owner socket, checked again at every use.
    pub(crate) socket: PathBuf,
    /// Whether the owner takes input during a turn.
    pub(crate) active_input: bool,
    /// The only producers this session accepts.
    pub(crate) producers: AcceptedProducers,
}

/// Validates a producer list: 1 to [`MAX_ACCEPTED_PRODUCERS`] names.
pub(crate) fn accepted_producers(
    account: u32,
    names: &[bridge_core::PublisherId],
) -> Result<AcceptedProducers, CorrelationError> {
    if names.is_empty() || names.len() > MAX_ACCEPTED_PRODUCERS {
        return Err(CorrelationError::NotEvidence(
            "a session names 1 to 8 producers".into(),
        ));
    }
    Ok(AcceptedProducers {
        account,
        names: names.to_vec(),
    })
}

/// A registration whose process facts [`prove`] checked.
pub(crate) struct Proven(Binding);

/// Proves one registration against the connected peer and the live harness.
///
/// The peer must pass the native owner check: same user, exact direct parent of
/// the harness, trusted loaded executable. The harness must be a marked process
/// of an enabled message profile that runs its current executable in the named
/// private store. Reads process and file state, so call it without the registry
/// lock. The result has no epoch yet and grants nothing until
/// [`Registry::register_session`] admits it.
pub(crate) fn prove(
    probe: &HarnessProbe,
    host_id: &str,
    stream: &UnixStream,
    request: &Registration,
) -> Result<Proven, CorrelationError> {
    let refuse = |detail: &str| CorrelationError::NotEvidence(detail.into());
    if request.v != 1 {
        return Err(refuse("unknown session registration version"));
    }
    let policy = probe
        .policy
        .as_ref()
        .filter(|policy| policy.message)
        .ok_or_else(|| refuse("this harness has no message profile"))?;
    let producers = accepted_producers(request.producer_uid, &request.producers)?;
    let session =
        checked_id(&request.session_id, "session_id").map_err(CorrelationError::NotEvidence)?;
    let address = NativeAddress::new(host_id, request.harness, &policy.namespace, session)
        .map_err(|error| CorrelationError::NotEvidence(error.to_string()))?;
    let harness = (request.native_pid, request.native_start_time);
    let facts = os::process_facts(request.native_pid)
        .filter(|facts| facts.start_time == request.native_start_time)
        .ok_or_else(|| refuse("the named harness process is gone"))?;
    if !product_marked(&facts, policy) {
        return Err(refuse("the named process is not a marked harness"));
    }
    let identity = (probe.managed
        && (request.harness == Harness::CODEX || request.harness == Harness::CLAUDE_CODE))
        .then(|| os::attempt::kernel_incarnation(facts.pid, probe.owner_uid))
        .transpose()
        .map_err(|_| refuse("native harness identity unavailable"))?;
    #[cfg(target_os = "linux")]
    let birth = facts
        .start_ticks
        .and_then(|ticks| Some((os::boot_id()?.to_owned(), ticks)));
    #[cfg(not(target_os = "linux"))]
    let birth = None;
    let capabilities = Capabilities {
        inject: false,
        message: true,
    };
    let binding = Binding {
        address,
        harness,
        managed_incarnation: identity,
        birth,
        epoch: 0,
        capabilities,
        qualified: capabilities,
        version: POLICY_LABEL.into(),
        lifecycle: request.turn.into(),
        transcript: None,
        store: request.store.clone(),
        executable: facts
            .exe
            .clone()
            .ok_or_else(|| refuse("harness executable unreadable"))?,
        discovered: None,
        retired: false,
        desktop_idle_message: false,
        desktop_idle_transcript: None,
        wake: None,
        pending: false,
        role: None,
        supervised: Some(Supervision {
            id: 0,
            socket: request.owner_socket.clone(),
            active_input: crate::owner::lists_active_input(&request.features),
            producers,
        }),
    };
    let identity = binding.managed_incarnation.as_ref();
    crate::owner::verify_peer(stream, harness, identity, probe.owner_uid)
        .and_then(|()| {
            let socket = &request.owner_socket;
            crate::owner::prove_socket(socket, harness, identity, probe.owner_uid)
        })
        .map_err(CorrelationError::NotEvidence)?;
    // Last, so that it also covers a process replaced during the checks above.
    live_binding(&binding, policy, probe.owner_uid).map_err(CorrelationError::NotEvidence)?;
    Ok(Proven(binding))
}

impl Binding {
    /// Whether both bindings name the same harness incarnation.
    fn same_harness(&self, other: &Binding) -> bool {
        fn agree<T: PartialEq>(one: Option<&T>, two: Option<&T>) -> bool {
            one.zip(two).is_none_or(|(one, two)| one == two)
        }
        self.harness == other.harness
            && agree(self.birth.as_ref(), other.birth.as_ref())
            && agree(self.physical_peer(), other.physical_peer())
    }
}

impl Registry {
    /// The binding that decides message delivery for `key`: a registration before
    /// a hook binding.
    pub(super) fn message_binding(&self, key: &str) -> Option<&Binding> {
        self.supervised.get(key).or_else(|| self.bindings.get(key))
    }

    /// Whether the direct parent of its harness registered this session.
    #[cfg(target_os = "linux")]
    pub(crate) fn is_supervised(&self, address: &NativeAddress) -> bool {
        self.supervised.contains_key(&address.to_canonical_string())
    }

    /// Admits one proven registration, replacing an older one of the same harness.
    ///
    /// The epoch of a live binding of the same harness is taken over, because both
    /// name one endpoint and core fences the lower of two epochs. The inject
    /// capability comes with it: every attestation of an endpoint replaces its
    /// capabilities in custody, and the harness's hooks still drain. Returns the
    /// attestation to record in custody and the id for the connection's later
    /// calls.
    ///
    /// # Errors
    ///
    /// The address belongs to another live harness or another store, or its
    /// harness lost message delivery meanwhile.
    pub(crate) fn register_session(
        &mut self,
        Proven(mut binding): Proven,
        now_ms: u64,
    ) -> Result<(Attestation, u64), CorrelationError> {
        let harness = binding.address.harness;
        if self.message_is_disabled(harness) || !self.policy(harness).is_some_and(|p| p.message) {
            return Err(CorrelationError::NotEvidence(
                "this harness has no message profile".into(),
            ));
        }
        let key = binding.address.to_canonical_string();
        let (mut newest, mut own) = (None, None);
        for known in [self.supervised.get(&key), self.bindings.get(&key)]
            .into_iter()
            .flatten()
        {
            if known.store != binding.store {
                return Err(CorrelationError::Conflicting(
                    "address belongs to a different native store".into(),
                ));
            }
            newest = newest.max(Some(known.epoch));
            if known.same_harness(&binding) {
                own = own.max(Some(known.epoch));
            } else {
                known.require_ended()?;
            }
        }
        binding.epoch = match own {
            Some(epoch) if own == newest => epoch,
            _ => next_epoch(self.epoch_floor, newest, now_ms)
                .map_err(CorrelationError::Unavailable)?,
        };
        binding.capabilities.inject = self.bindings.get(&key).is_some_and(|hook| {
            !hook.retired && hook.epoch == binding.epoch && hook.capabilities.inject
        });
        self.registrations += 1;
        let id = self.registrations;
        if let Some(supervision) = &mut binding.supervised {
            supervision.id = id;
        }
        let attestation = Attestation::verified(
            binding.address.clone(),
            binding.address.native_session_id.clone(),
            binding.epoch,
            binding.lifecycle,
            binding.capabilities,
            proof(format!(
                "session:{}@{}:epoch{}",
                binding.harness.0, binding.harness.1, binding.epoch
            )),
        )
        .map_err(|error| CorrelationError::NotEvidence(error.to_string()))?
        .with_producers(binding.accepted_producers());
        self.supervised.insert(key, binding);
        Ok((attestation, id))
    }

    /// Stores a reported turn state; a replaced registration changes nothing.
    pub(crate) fn report_turn(&mut self, address: &NativeAddress, id: u64, turn: Turn) {
        if let Some(binding) = self
            .supervised
            .get_mut(&address.to_canonical_string())
            .filter(|binding| binding.supervised.as_ref().is_some_and(|own| own.id == id))
        {
            binding.lifecycle = turn.into();
        }
    }

    /// Removes the registration `id`; a newer one of the address stays.
    pub(crate) fn end_session(&mut self, address: &NativeAddress, id: u64) {
        let key = address.to_canonical_string();
        if self
            .supervised
            .get(&key)
            .is_some_and(|binding| binding.supervised.as_ref().is_some_and(|own| own.id == id))
        {
            self.supervised.remove(&key);
        }
    }

    /// Requires a hook of `binding`'s address to come from the registered harness,
    /// or the registered one to have ended, which removes its registration.
    pub(super) fn admit_beside_session(
        &mut self,
        key: &str,
        store: &Path,
        incarnation: (u32, u64),
    ) -> Result<(), CorrelationError> {
        let Some(session) = self.supervised.get(key) else {
            return Ok(());
        };
        if session.harness == incarnation {
            return if session.store == store {
                Ok(())
            } else {
                Err(CorrelationError::Conflicting(
                    "address belongs to a different native store".into(),
                ))
            };
        }
        session.require_ended()?;
        self.supervised.remove(key);
        Ok(())
    }
}
