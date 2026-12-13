use crate::{Present, Scope, TxtRecord, binding::valid_id};
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidScope,
    InvalidRequest,
    UnknownChallenge,
    Conflict,
    Busy,
    NotActive,
    InconsistentState,
    StorageUnavailable,
    ProviderUnavailable,
}

impl fmt::Display for Error {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::InvalidScope => "invalid DNS challenge scope",
            Self::InvalidRequest => "invalid DNS challenge request",
            Self::UnknownChallenge => "unknown DNS challenge",
            Self::Conflict => "DNS challenge binding conflicts with the journal",
            Self::Busy => "DNS record cleanup is pending",
            Self::NotActive => "DNS challenge is not active",
            Self::InconsistentState => "inconsistent DNS challenge journal",
            Self::StorageUnavailable => "DNS challenge journal is unavailable",
            Self::ProviderUnavailable => "DNS provider is unavailable",
        })
    }
}

impl std::error::Error for Error {}

/// Backend failures carry no credentials, TXT values or provider responses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackendUnavailable;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MutationOutcome {
    Applied,
    Unchanged,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckOutcome {
    Verified,
    Missing,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Presence {
    /// The stable operation owns the exact TXT value.
    Owned,
    /// The exact value already belongs to someone else.
    Existing,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChallengeState {
    Attached,
    Cleaning,
    Cleaned,
}

#[derive(Clone)]
pub struct Challenge {
    pub id: String,
    pub record: TxtRecord,
    pub state: ChallengeState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordState {
    Pending,
    Owned,
    Existing,
}

#[derive(Clone)]
pub struct SharedRecord {
    /// The first challenge's stable provider operation ID, retained across additional references.
    pub operation_id: String,
    /// Zero reserves the exact TXT value until the last cleanup is settled.
    pub references: usize,
    pub state: RecordState,
}

/// Persistent storage for one installation's challenge ledger.
/// The trusted broker must assign each managed zone to one ledger. Within that ledger, aliases
/// for the same provider zone must resolve to one canonical zone ID.
///
/// Reads must return current durable decisions, including after an uncertain commit. The caller
/// must exclusively admit lifecycle calls touching this ledger and its provider operations
/// across workers and restarts. For overlapping workers, the adapter must enforce
/// fencing so a stale writer cannot resume after another worker takes over. Selected zones must
/// use stable identities. Keep cleaned challenges as tombstones while their IDs can be replayed.
pub trait Journal {
    fn challenge(&mut self, challenge_id: &str) -> Result<Option<Challenge>, BackendUnavailable>;
    fn record(&mut self, record: &TxtRecord) -> Result<Option<SharedRecord>, BackendUnavailable>;

    /// Atomically persist the challenge and the exact shared record before returning.
    /// A missing record removes only the challenge's exact record key.
    /// If the durable outcome is uncertain, return an error and re-read on the next call.
    fn commit(
        &mut self,
        challenge: &Challenge,
        record: Option<&SharedRecord>,
    ) -> Result<(), BackendUnavailable>;
}

/// A narrow adapter for authoritative observations and exact, attributable TXT changes.
///
/// A DNS adapter must safely preserve foreign RDATA and unrelated RRset properties.
/// If it cannot prove an operation's ownership or settle an uncertain outcome, it must return
/// unavailable. The operation ID is scoped to the installation and record and must never be
/// shared with an unrelated mutation.
pub trait Provider {
    /// Ensure the exact TXT value is available for this operation. Repeating an operation
    /// after a lost response must recover its ownership rather than claim a foreign value.
    fn ensure(
        &mut self,
        record: &TxtRecord,
        operation_id: &str,
    ) -> Result<Presence, BackendUnavailable>;

    /// Inspect live TXT evidence for this exact owner and value. Errors and stale evidence
    /// return unavailable; a successful false answer means an observed absence.
    fn observes(&mut self, record: &TxtRecord) -> Result<bool, BackendUnavailable>;

    /// Settle the operation without issuing a new create. Remove only the exact value this
    /// operation can prove it owns. Preserve even identical foreign values if its ownership
    /// was replaced. Success is idempotent and guarantees a delayed create cannot arrive later.
    fn remove_owned(
        &mut self,
        record: &TxtRecord,
        operation_id: &str,
    ) -> Result<(), BackendUnavailable>;
}

pub struct Challenges<'a, S, P> {
    journal: &'a mut S,
    provider: &'a mut P,
}

impl<'a, S: Journal, P: Provider> Challenges<'a, S, P> {
    pub fn new(journal: &'a mut S, provider: &'a mut P) -> Self {
        Self { journal, provider }
    }

    /// Bind an ID and acquire one shared TXT reference before asking the provider.
    ///
    /// # Errors
    /// A different or cleaned binding conflicts. A pending cleanup must finish before reusing
    /// its shared record. Failed persistence or proof returns an unavailable result.
    pub fn present(&mut self, scope: &Scope, input: Present<'_>) -> Result<MutationOutcome, Error> {
        if !valid_id(input.challenge_id)
            || input.zone_id != scope.zone_id()
            || input.name != scope.owner()
        {
            return Err(Error::InvalidRequest);
        }
        let record = TxtRecord::new(scope.clone(), input.value)?;
        let current = self.load_challenge(input.challenge_id)?;
        let (challenge, mut shared, attached) = if let Some(challenge) = current {
            if challenge.record != record || challenge.state != ChallengeState::Attached {
                return Err(Error::Conflict);
            }
            let shared = self.load_record(&record)?.ok_or(Error::InconsistentState)?;
            if shared.references == 0 {
                return Err(Error::InconsistentState);
            }
            (challenge, shared, false)
        } else {
            let mut shared = match self.load_record(&record)? {
                Some(shared) if shared.references == 0 => return Err(Error::Busy),
                Some(shared) => shared,
                None => SharedRecord {
                    operation_id: input.challenge_id.into(),
                    references: 0,
                    state: RecordState::Pending,
                },
            };
            shared.references = shared
                .references
                .checked_add(1)
                .ok_or(Error::InconsistentState)?;
            let challenge = Challenge {
                id: input.challenge_id.into(),
                record,
                state: ChallengeState::Attached,
            };
            self.commit(&challenge, Some(&shared))?;
            (challenge, shared, true)
        };
        if shared.state == RecordState::Pending {
            shared.state = match self
                .provider
                .ensure(&challenge.record, &shared.operation_id)
                .map_err(|_| Error::ProviderUnavailable)?
            {
                Presence::Owned => RecordState::Owned,
                Presence::Existing => RecordState::Existing,
            };
            self.commit(&challenge, Some(&shared))?;
            return Ok(MutationOutcome::Applied);
        }
        // A durable decision only records ownership. The value could have been
        // removed since the original call. Never recreate it on a replay.
        if self.check(scope, input.challenge_id)? != CheckOutcome::Verified {
            return Err(Error::ProviderUnavailable);
        }
        Ok(if attached {
            MutationOutcome::Applied
        } else {
            MutationOutcome::Unchanged
        })
    }

    /// Check real TXT evidence against the persisted binding.
    ///
    /// # Errors
    /// Rejects unbound or inactive challenges and reports unavailable provider evidence.
    pub fn check(&mut self, scope: &Scope, id: &str) -> Result<CheckOutcome, Error> {
        let challenge = self.bound(scope, id)?;
        if challenge.state != ChallengeState::Attached {
            return Err(Error::NotActive);
        }
        let shared = self
            .load_record(&challenge.record)?
            .ok_or(Error::InconsistentState)?;
        if shared.references == 0 {
            return Err(Error::InconsistentState);
        }
        let observed = self
            .provider
            .observes(&challenge.record)
            .map_err(|_| Error::ProviderUnavailable)?;
        // A SQL-backed lease can disconnect while a provider call is in flight.
        // Confirm this worker still sees an active binding before releasing evidence.
        if self.bound(scope, id)?.state != ChallengeState::Attached {
            return Err(Error::NotActive);
        }
        Ok(if observed {
            CheckOutcome::Verified
        } else {
            CheckOutcome::Missing
        })
    }

    /// Release a reference. Only the last one may clean a provider-owned TXT value.
    ///
    /// # Errors
    /// Refuses unbound or mismatched challenges. Storage or provider uncertainty leaves
    /// a retryable operation in the journal and never permits a new create.
    pub fn cleanup(&mut self, scope: &Scope, id: &str) -> Result<MutationOutcome, Error> {
        let mut challenge = self.bound(scope, id)?;
        if challenge.state == ChallengeState::Cleaned {
            return Ok(MutationOutcome::Unchanged);
        }
        let mut shared = self
            .load_record(&challenge.record)?
            .ok_or(Error::InconsistentState)?;
        if challenge.state == ChallengeState::Attached {
            shared.references = shared
                .references
                .checked_sub(1)
                .ok_or(Error::InconsistentState)?;
            if shared.references > 0 {
                challenge.state = ChallengeState::Cleaned;
                self.commit(&challenge, Some(&shared))?;
                return Ok(MutationOutcome::Applied);
            }
            if shared.state == RecordState::Existing {
                challenge.state = ChallengeState::Cleaned;
                self.commit(&challenge, None)?;
                return Ok(MutationOutcome::Applied);
            }
            challenge.state = ChallengeState::Cleaning;
            self.commit(&challenge, Some(&shared))?;
        } else if shared.references != 0 || shared.state == RecordState::Existing {
            return Err(Error::InconsistentState);
        }
        self.provider
            .remove_owned(&challenge.record, &shared.operation_id)
            .map_err(|_| Error::ProviderUnavailable)?;
        challenge.state = ChallengeState::Cleaned;
        self.commit(&challenge, None)?;
        Ok(MutationOutcome::Applied)
    }

    fn bound(&mut self, scope: &Scope, id: &str) -> Result<Challenge, Error> {
        if !valid_id(id) {
            return Err(Error::InvalidRequest);
        }
        let challenge = self.load_challenge(id)?.ok_or(Error::UnknownChallenge)?;
        if challenge.record.scope() != scope {
            return Err(Error::Conflict);
        }
        Ok(challenge)
    }

    fn load_challenge(&mut self, id: &str) -> Result<Option<Challenge>, Error> {
        let challenge = self
            .journal
            .challenge(id)
            .map_err(|_| Error::StorageUnavailable)?;
        if challenge.as_ref().is_some_and(|entry| entry.id != id) {
            return Err(Error::InconsistentState);
        }
        Ok(challenge)
    }

    fn load_record(&mut self, key: &TxtRecord) -> Result<Option<SharedRecord>, Error> {
        let shared = self
            .journal
            .record(key)
            .map_err(|_| Error::StorageUnavailable)?;
        if shared
            .as_ref()
            .is_some_and(|entry| !valid_id(&entry.operation_id))
        {
            return Err(Error::InconsistentState);
        }
        Ok(shared)
    }

    fn commit(
        &mut self,
        challenge: &Challenge,
        record: Option<&SharedRecord>,
    ) -> Result<(), Error> {
        self.journal
            .commit(challenge, record)
            .map_err(|_| Error::StorageUnavailable)
    }
}
