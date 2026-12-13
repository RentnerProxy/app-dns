use rentnerproxy_app_dns::{
    BackendUnavailable, Challenge, Challenges, Error, Journal, Presence, Provider, Scope,
    SharedRecord, TxtRecord,
    wire::{Action, Authorization, invoke},
};
use serde_json::{Value, json};

#[derive(Default)]
struct SingleRow {
    challenge: Option<Challenge>,
    record: Option<SharedRecord>,
}

impl Journal for SingleRow {
    fn challenge(&mut self, id: &str) -> Result<Option<Challenge>, BackendUnavailable> {
        Ok(self.challenge.clone().filter(|row| row.id == id))
    }
    fn record(&mut self, key: &TxtRecord) -> Result<Option<SharedRecord>, BackendUnavailable> {
        Ok(self.record.clone().filter(|_| {
            self.challenge
                .as_ref()
                .is_some_and(|row| row.record == *key)
        }))
    }
    fn commit(
        &mut self,
        challenge: &Challenge,
        record: Option<&SharedRecord>,
    ) -> Result<(), BackendUnavailable> {
        self.challenge = Some(challenge.clone());
        self.record = record.cloned();
        Ok(())
    }
}

#[derive(Default)]
struct Zone {
    live: Option<TxtRecord>,
    unavailable: bool,
}
impl Provider for Zone {
    fn ensure(&mut self, record: &TxtRecord, _: &str) -> Result<Presence, BackendUnavailable> {
        if self.unavailable {
            return Err(BackendUnavailable);
        }
        self.live = Some(record.clone());
        Ok(Presence::Owned)
    }
    fn observes(&mut self, record: &TxtRecord) -> Result<bool, BackendUnavailable> {
        if self.unavailable {
            return Err(BackendUnavailable);
        }
        Ok(self.live.as_ref() == Some(record))
    }
    fn remove_owned(&mut self, record: &TxtRecord, _: &str) -> Result<(), BackendUnavailable> {
        if self.unavailable {
            return Err(BackendUnavailable);
        }
        if self.live.as_ref() == Some(record) {
            self.live = None
        }
        Ok(())
    }
}
fn request() -> Value {
    json!({"action":"present","challengeId":"proof","zoneId":"zone","name":"_acme-challenge.example.test","value":"synthetic-txt"})
}
fn send(
    store: &mut SingleRow,
    zone: &mut Zone,
    action: Action,
    data: Value,
) -> Result<Value, Error> {
    let scope = Scope::new("zone", "example.test", "_acme-challenge.example.test").unwrap();
    invoke(
        &mut Challenges::new(store, zone),
        Authorization {
            action,
            scope: &scope,
            challenge_id: "proof",
            operation_id: match action {
                Action::Present => "insert-1",
                Action::Check => "check-1",
                Action::Cleanup => "remove-1",
            },
        },
        data,
    )
}

#[test]
fn rejects_action_substitution_and_mismatched_zone_name_or_challenge_before_storage() {
    let (mut store, mut zone) = (SingleRow::default(), Zone::default());
    for (key, value) in [
        ("name", "_acme-challenge.other.test"),
        ("zoneId", "another"),
        ("challengeId", "other"),
        ("extra", "private"),
    ] {
        let mut data = request();
        data[key] = json!(value);
        assert_eq!(
            send(&mut store, &mut zone, Action::Present, data),
            Err(Error::InvalidRequest)
        );
    }
    assert_eq!(
        send(&mut store, &mut zone, Action::Check, request()),
        Err(Error::InvalidRequest)
    );
    assert!(store.challenge.is_none() && zone.live.is_none());
}

#[test]
fn sdk_receipts_do_not_leak_txt_data_or_report_success_before_settlement() {
    let (mut store, mut zone) = (SingleRow::default(), Zone::default());
    let check = json!({"action":"check","challengeId":"proof"});
    let cleanup = json!({"action":"cleanup","challengeId":"proof"});
    zone.unavailable = true;
    assert_eq!(
        send(&mut store, &mut zone, Action::Present, request()),
        Err(Error::ProviderUnavailable)
    );
    assert_eq!(
        send(&mut store, &mut zone, Action::Check, check.clone()).unwrap()["outcome"],
        "unavailable"
    );
    zone.unavailable = false;
    assert_eq!(
        send(&mut store, &mut zone, Action::Check, check.clone()).unwrap()["outcome"],
        "missing"
    );
    assert_eq!(
        send(&mut store, &mut zone, Action::Present, request()).unwrap(),
        json!({"action":"present","challengeId":"proof","operation":{"id":"insert-1","status":"succeeded"}})
    );
    assert_eq!(
        send(&mut store, &mut zone, Action::Check, check.clone()).unwrap(),
        json!({"action":"check","challengeId":"proof","outcome":"verified"})
    );
    assert_eq!(
        send(&mut store, &mut zone, Action::Check, cleanup.clone()),
        Err(Error::InvalidRequest)
    );
    zone.unavailable = true;
    assert_eq!(
        send(&mut store, &mut zone, Action::Cleanup, cleanup.clone()),
        Err(Error::ProviderUnavailable)
    );
    zone.unavailable = false;
    for _ in 0..2 {
        assert_eq!(
            send(&mut store, &mut zone, Action::Cleanup, cleanup.clone()).unwrap(),
            json!({"action":"cleanup","challengeId":"proof","operation":{"id":"remove-1","status":"succeeded"}})
        );
    }
    assert!(zone.live.is_none());
    assert_eq!(
        send(&mut store, &mut zone, Action::Check, check),
        Err(Error::NotActive)
    );
    assert_eq!(
        send(&mut store, &mut zone, Action::Present, request()),
        Err(Error::Conflict)
    );
}
