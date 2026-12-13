use std::collections::{HashMap, HashSet};

use rentnerproxy_app_dns::{
    BackendUnavailable, Challenge, ChallengeState, Challenges, CheckOutcome, Error, Journal,
    MutationOutcome, Presence, Present, Provider, RecordState, Scope, SharedRecord, TxtRecord,
};

const ZONE: &str = "zone-a";
const NAME: &str = "_acme-challenge.example.test";
const VALUE: &str = "fixture-authority-value";

#[derive(Default)]
struct TestJournal {
    challenges: HashMap<String, Challenge>,
    records: HashMap<TxtRecord, SharedRecord>,
    fail_commit_at: Option<usize>,
    lose_commit_reply_at: Option<usize>,
    commits: usize,
}

impl Journal for TestJournal {
    fn challenge(&mut self, challenge_id: &str) -> Result<Option<Challenge>, BackendUnavailable> {
        Ok(self.challenges.get(challenge_id).cloned())
    }

    fn record(&mut self, record: &TxtRecord) -> Result<Option<SharedRecord>, BackendUnavailable> {
        Ok(self.records.get(record).cloned())
    }

    fn commit(
        &mut self,
        challenge: &Challenge,
        record: Option<&SharedRecord>,
    ) -> Result<(), BackendUnavailable> {
        self.commits += 1;
        if Some(self.commits) == self.fail_commit_at {
            return Err(BackendUnavailable);
        }
        self.challenges
            .insert(challenge.id.clone(), challenge.clone());
        if let Some(record) = record {
            self.records
                .insert(challenge.record.clone(), record.clone());
        } else {
            self.records.remove(&challenge.record);
        }
        if Some(self.commits) == self.lose_commit_reply_at {
            return Err(BackendUnavailable);
        }
        Ok(())
    }
}

#[derive(Default)]
struct TestProvider {
    own_txt: HashMap<TxtRecord, String>,
    foreign_txt: HashSet<TxtRecord>,
    cancelled: HashSet<String>,
    create_attempts: usize,
    remove_attempts: usize,
    writes: usize,
    loses_create_reply: bool,
    loses_remove_reply: bool,
    observation_offline: bool,
}

impl Provider for TestProvider {
    fn ensure(
        &mut self,
        record: &TxtRecord,
        operation: &str,
    ) -> Result<Presence, BackendUnavailable> {
        self.create_attempts += 1;
        if self.cancelled.contains(operation) {
            return Err(BackendUnavailable);
        }
        if let Some(owner) = self.own_txt.get(record) {
            return Ok(if owner == operation {
                Presence::Owned
            } else {
                Presence::Existing
            });
        }
        if self.foreign_txt.contains(record) {
            return Ok(Presence::Existing);
        }
        self.own_txt.insert(record.clone(), operation.into());
        self.writes += 1;
        if std::mem::take(&mut self.loses_create_reply) {
            Err(BackendUnavailable)
        } else {
            Ok(Presence::Owned)
        }
    }

    fn observes(&mut self, record: &TxtRecord) -> Result<bool, BackendUnavailable> {
        if self.observation_offline {
            return Err(BackendUnavailable);
        }
        Ok(self.own_txt.contains_key(record) || self.foreign_txt.contains(record))
    }

    fn remove_owned(
        &mut self,
        record: &TxtRecord,
        operation: &str,
    ) -> Result<(), BackendUnavailable> {
        self.remove_attempts += 1;
        self.cancelled.insert(operation.into());
        if self.own_txt.get(record).is_some_and(|id| id == operation) {
            self.own_txt.remove(record);
            self.writes += 1;
        }
        if std::mem::take(&mut self.loses_remove_reply) {
            Err(BackendUnavailable)
        } else {
            Ok(())
        }
    }
}

fn scope() -> Scope {
    Scope::new(ZONE, "example.test", NAME).unwrap()
}

fn present(challenge_id: &str) -> Present<'_> {
    Present {
        challenge_id,
        zone_id: ZONE,
        name: NAME,
        value: VALUE,
    }
}

fn fixture_record() -> TxtRecord {
    TxtRecord::new(scope(), VALUE).unwrap()
}

#[test]
fn admits_canonical_zone_names_and_binds_requests_to_the_exact_approved_owner() {
    for name in [
        "_acme-challenge.notexample.test",
        "_acme-challenge.example.test.evil.test",
        "_acme-challenge..example.test",
        "_acme-challenge.example.test.",
        "_ACME-challenge.example.test",
        "*.example.test",
    ] {
        assert!(matches!(
            Scope::new(ZONE, "example.test", name),
            Err(Error::InvalidScope)
        ));
    }
    let delegated = Scope::new("other", "delegated.test", "unique-owner.delegated.test").unwrap();
    let mut journal = TestJournal::default();
    let mut provider = TestProvider::default();
    let mut api = Challenges::new(&mut journal, &mut provider);
    for input in [
        Present {
            zone_id: "other",
            ..present("ticket")
        },
        Present {
            name: "_acme-challenge.another.example.test",
            ..present("ticket")
        },
        present("bad/id"),
        Present {
            value: "invalid\nvalue",
            ..present("ticket")
        },
    ] {
        assert_eq!(api.present(&scope(), input), Err(Error::InvalidRequest));
    }
    assert_eq!(
        api.present(&scope(), present("ticket")),
        Ok(MutationOutcome::Applied)
    );
    assert_eq!(
        api.present(
            &scope(),
            Present {
                value: "different",
                ..present("ticket")
            }
        ),
        Err(Error::Conflict)
    );
    assert_eq!(
        api.present(
            &delegated,
            Present {
                zone_id: "other",
                name: "unique-owner.delegated.test",
                ..present("ticket")
            }
        ),
        Err(Error::Conflict)
    );
    assert_eq!(api.check(&delegated, "ticket"), Err(Error::Conflict));
    assert_eq!(api.cleanup(&delegated, "ticket"), Err(Error::Conflict));
    assert_eq!(
        api.cleanup(&scope(), "unknown-ticket"),
        Err(Error::UnknownChallenge)
    );
    assert_eq!(provider.create_attempts, 1);
    assert_eq!(provider.remove_attempts, 0);
}

#[test]
fn no_provider_operation_precedes_a_committed_intent_and_retries_recover_ownership() {
    let scope = scope();
    let mut journal = TestJournal {
        fail_commit_at: Some(1),
        ..TestJournal::default()
    };
    let mut provider = TestProvider::default();
    assert_eq!(
        Challenges::new(&mut journal, &mut provider).present(&scope, present("ticket")),
        Err(Error::StorageUnavailable),
    );
    assert_eq!(provider.create_attempts, 0);

    // The TXT mutation happened, but its result was not durably recorded.
    journal.fail_commit_at = Some(3);
    assert_eq!(
        Challenges::new(&mut journal, &mut provider).present(&scope, present("ticket")),
        Err(Error::StorageUnavailable),
    );
    assert_eq!(
        journal.records[&fixture_record()].state,
        RecordState::Pending
    );
    assert_eq!(provider.writes, 1);

    // A restarted caller recovers the first operation, then an exact replay needs no new request.
    let mut api = Challenges::new(&mut journal, &mut provider);
    assert_eq!(
        api.present(&scope, present("ticket")),
        Ok(MutationOutcome::Applied)
    );
    assert_eq!(
        api.present(&scope, present("ticket")),
        Ok(MutationOutcome::Unchanged)
    );
    assert_eq!(provider.create_attempts, 2);
    assert_eq!(provider.writes, 1);
}

#[test]
fn abort_settles_an_uncertain_create_without_recreating_it_or_releasing_the_key_early() {
    let scope = scope();
    let mut journal = TestJournal::default();
    let mut provider = TestProvider {
        loses_create_reply: true,
        ..TestProvider::default()
    };
    assert_eq!(
        Challenges::new(&mut journal, &mut provider).present(&scope, present("ticket")),
        Err(Error::ProviderUnavailable)
    );

    journal.fail_commit_at = Some(2);
    assert_eq!(
        Challenges::new(&mut journal, &mut provider).cleanup(&scope, "ticket"),
        Err(Error::StorageUnavailable)
    );
    assert_eq!(provider.remove_attempts, 0);
    provider.loses_remove_reply = true;
    assert_eq!(
        Challenges::new(&mut journal, &mut provider).cleanup(&scope, "ticket"),
        Err(Error::ProviderUnavailable)
    );
    assert_eq!(journal.challenges["ticket"].state, ChallengeState::Cleaning);
    let mut api = Challenges::new(&mut journal, &mut provider);
    assert_eq!(
        api.present(&scope, present("replacement")),
        Err(Error::Busy)
    );
    assert_eq!(api.check(&scope, "ticket"), Err(Error::NotActive));
    assert_eq!(api.cleanup(&scope, "ticket"), Ok(MutationOutcome::Applied));
    assert_eq!(
        api.cleanup(&scope, "ticket"),
        Ok(MutationOutcome::Unchanged)
    );
    assert_eq!(api.present(&scope, present("ticket")), Err(Error::Conflict));
    assert_eq!(provider.create_attempts, 1);
    assert_eq!(provider.writes, 2);
    assert!(!provider.own_txt.contains_key(&fixture_record()));
}

#[test]
fn shared_values_remain_until_the_last_reference_and_foreign_values_survive() {
    let scope = scope();
    let foreign = TxtRecord::new(scope.clone(), "foreign-token").unwrap();
    let mut journal = TestJournal::default();
    let mut provider = TestProvider::default();
    provider.foreign_txt.insert(foreign.clone());
    let mut api = Challenges::new(&mut journal, &mut provider);
    assert_eq!(
        api.present(&scope, present("first")),
        Ok(MutationOutcome::Applied)
    );
    assert_eq!(
        api.present(&scope, present("second")),
        Ok(MutationOutcome::Applied)
    );
    assert_eq!(
        api.present(
            &scope,
            Present {
                value: "foreign-token",
                ..present("third")
            }
        ),
        Ok(MutationOutcome::Applied)
    );
    assert_eq!(api.cleanup(&scope, "first"), Ok(MutationOutcome::Applied));
    assert_eq!(api.check(&scope, "second"), Ok(CheckOutcome::Verified));

    let mut api = Challenges::new(&mut journal, &mut provider);
    assert_eq!(api.cleanup(&scope, "second"), Ok(MutationOutcome::Applied));
    assert_eq!(api.cleanup(&scope, "third"), Ok(MutationOutcome::Applied));
    assert!(provider.foreign_txt.contains(&foreign));
    assert!(!provider.own_txt.contains_key(&fixture_record()));
    assert_eq!(provider.remove_attempts, 1);
    assert!(provider.cancelled.contains("first"));
}

#[test]
fn checks_require_fresh_matching_evidence_and_cleanup_preserves_a_replaced_value() {
    let scope = scope();
    let mut journal = TestJournal::default();
    let mut provider = TestProvider::default();
    assert_eq!(
        Challenges::new(&mut journal, &mut provider).present(&scope, present("ticket")),
        Ok(MutationOutcome::Applied)
    );

    provider.own_txt.remove(&fixture_record());
    provider
        .foreign_txt
        .insert(TxtRecord::new(scope.clone(), "unrelated-txt").unwrap());
    assert_eq!(
        Challenges::new(&mut journal, &mut provider).check(&scope, "ticket"),
        Ok(CheckOutcome::Missing)
    );
    provider.observation_offline = true;
    assert_eq!(
        Challenges::new(&mut journal, &mut provider).check(&scope, "ticket"),
        Err(Error::ProviderUnavailable)
    );
    provider.observation_offline = false;
    provider.foreign_txt.insert(fixture_record());
    let mut api = Challenges::new(&mut journal, &mut provider);
    assert_eq!(api.check(&scope, "ticket"), Ok(CheckOutcome::Verified));
    assert_eq!(api.cleanup(&scope, "ticket"), Ok(MutationOutcome::Applied));
    assert!(provider.foreign_txt.contains(&fixture_record()));
}

#[test]
fn last_reference_cleanup_can_recover_when_the_final_storage_commit_fails() {
    let scope = scope();
    let mut journal = TestJournal::default();
    let mut provider = TestProvider::default();
    assert_eq!(
        Challenges::new(&mut journal, &mut provider).present(&scope, present("ticket")),
        Ok(MutationOutcome::Applied)
    );
    journal.fail_commit_at = Some(4);
    assert_eq!(
        Challenges::new(&mut journal, &mut provider).cleanup(&scope, "ticket"),
        Err(Error::StorageUnavailable)
    );
    assert_eq!(journal.challenges["ticket"].state, ChallengeState::Cleaning);
    assert!(!provider.own_txt.contains_key(&fixture_record()));
    assert_eq!(
        Challenges::new(&mut journal, &mut provider).cleanup(&scope, "ticket"),
        Ok(MutationOutcome::Applied)
    );
    assert_eq!(provider.remove_attempts, 2);
    assert_eq!(provider.writes, 2);
}

#[test]
fn an_uncertain_journal_commit_is_reloaded_and_keeps_each_owned_value_independent() {
    let scope = scope();
    let mut journal = TestJournal {
        lose_commit_reply_at: Some(1),
        ..TestJournal::default()
    };
    let mut provider = TestProvider::default();
    assert_eq!(
        Challenges::new(&mut journal, &mut provider).present(&scope, present("first")),
        Err(Error::StorageUnavailable),
    );
    assert_eq!(provider.create_attempts, 0);
    assert_eq!(journal.records[&fixture_record()].references, 1);

    let mut api = Challenges::new(&mut journal, &mut provider);
    assert_eq!(
        api.present(&scope, present("first")),
        Ok(MutationOutcome::Applied)
    );
    assert_eq!(
        api.present(
            &scope,
            Present {
                value: "distinct-txt",
                ..present("second")
            }
        ),
        Ok(MutationOutcome::Applied),
    );
    assert_eq!(api.cleanup(&scope, "first"), Ok(MutationOutcome::Applied));
    assert_eq!(api.check(&scope, "second"), Ok(CheckOutcome::Verified));
    assert_eq!(provider.writes, 3);

    let mut api = Challenges::new(&mut journal, &mut provider);
    assert_eq!(api.cleanup(&scope, "second"), Ok(MutationOutcome::Applied));
    assert_eq!(provider.writes, 4);
}

#[test]
fn presentation_never_acknowledges_a_missing_value_from_an_earlier_decision() {
    for owned in [false, true] {
        let scope = scope();
        let mut journal = TestJournal::default();
        let mut provider = TestProvider::default();
        if !owned {
            provider.foreign_txt.insert(fixture_record());
        }
        let mut api = Challenges::new(&mut journal, &mut provider);
        assert_eq!(
            api.present(&scope, present("first")),
            Ok(MutationOutcome::Applied)
        );
        provider.foreign_txt.clear();
        provider.own_txt.clear();
        for id in ["first", "second", "second"] {
            let mut api = Challenges::new(&mut journal, &mut provider);
            assert_eq!(
                api.present(&scope, present(id)),
                Err(Error::ProviderUnavailable)
            );
        }
        assert_eq!(provider.create_attempts, 1);
        assert_eq!(journal.records[&fixture_record()].references, 2);
        provider.foreign_txt.insert(fixture_record());
        let mut api = Challenges::new(&mut journal, &mut provider);
        assert_eq!(
            api.present(&scope, present("second")),
            Ok(MutationOutcome::Unchanged)
        );
        assert_eq!(api.cleanup(&scope, "first"), Ok(MutationOutcome::Applied));
        assert_eq!(api.cleanup(&scope, "second"), Ok(MutationOutcome::Applied));
        assert!(provider.foreign_txt.contains(&fixture_record()));
        assert_eq!(provider.remove_attempts, usize::from(owned));
    }
}
