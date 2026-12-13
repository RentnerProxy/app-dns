#[path = "fixtures/ddns.rs"]
mod ddns_fixture;

use std::{env, net::IpAddr, thread, time::Duration};

use rentnerproxy_app_dns::{
    BackendUnavailable, Challenge, ChallengeState, Challenges, CheckOutcome, Error, Journal,
    JournalOpenError, MutationOutcome, PostgresJournal, Presence, Present, Provider, RecordState,
    Scope, TxtRecord,
};
use tokio::runtime::{Builder, Runtime};
use tokio_postgres::{Client, Config, NoTls, config::Host};

const DATABASE: &str = "rentnerproxy_dns_test";
const ZONE: &str = "dns-fixture";
const APEX: &str = "example.test";
const OWNER: &str = "_acme-challenge.example.test";

fn disposable_database() -> Config {
    let url = env::var("DNS_TEST_DATABASE_URL").unwrap_or_else(|_| {
        panic!("DNS_TEST_DATABASE_URL must name the dedicated disposable PostgreSQL database")
    });
    let config = url
        .parse::<Config>()
        .unwrap_or_else(|_| panic!("Invalid test database configuration"));
    let [Host::Tcp(host)] = config.get_hosts() else {
        panic!("The disposable test database must use a numeric loopback address");
    };
    assert!(
        config.get_dbname() == Some(DATABASE)
            && host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
            && config.get_hostaddrs().iter().all(IpAddr::is_loopback),
        "Refusing to provision anything other than the dedicated loopback test database",
    );
    config
}

fn fixture_client(config: &Config) -> (Runtime, Client) {
    let runtime = Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("Test runtime");
    let client = runtime.block_on(async {
        let (client, connection) =
            tokio::time::timeout(Duration::from_secs(3), config.connect(NoTls))
                .await
                .unwrap_or_else(|_| panic!("Timed out connecting to test database"))
                .unwrap_or_else(|_| panic!("Cannot open the disposable test database"));
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let name = client
            .query_one("SELECT current_database()", &[])
            .await
            .and_then(|row| row.try_get::<_, String>(0))
            .unwrap_or_else(|_| panic!("Cannot verify test database identity"));
        assert!(name == DATABASE, "Test database identity changed");
        // Refuse to touch a pre-existing schema. CI provides a fresh database for this test.
        client
            .batch_execute(concat!(
                "CREATE SCHEMA app;",
                include_str!("../../migrations/0001-dns-challenges.sql"),
                include_str!("../../migrations/0002-ddns-import.sql"),
            ))
            .await
            .unwrap_or_else(|_| panic!("Cannot provision the fresh test schema"));
        client
    });
    (runtime, client)
}

fn reopen(config: &Config) -> PostgresJournal {
    // When the previous socket just closed, PostgreSQL may still be releasing the lock.
    for _ in 0..30 {
        match PostgresJournal::connect_locked(config) {
            Ok(journal) => return journal,
            Err(JournalOpenError::Busy) => thread::sleep(Duration::from_millis(10)),
            Err(JournalOpenError::Unavailable) => panic!("Cannot acquire the test journal"),
        }
    }
    panic!("Test journal lock did not clear");
}

#[derive(Default)]
struct FixtureProvider {
    operation: Option<String>,
    lose_reply: bool,
    ensures: usize,
    deletes: usize,
}

impl Provider for FixtureProvider {
    fn ensure(&mut self, _: &TxtRecord, operation: &str) -> Result<Presence, BackendUnavailable> {
        self.ensures += 1;
        if let Some(id) = &self.operation {
            assert_eq!(id, operation);
        } else {
            self.operation = Some(operation.into());
        }
        if std::mem::take(&mut self.lose_reply) {
            return Err(BackendUnavailable);
        }
        Ok(Presence::Owned)
    }

    fn observes(&mut self, _: &TxtRecord) -> Result<bool, BackendUnavailable> {
        Ok(self.operation.is_some())
    }

    fn remove_owned(&mut self, _: &TxtRecord, operation: &str) -> Result<(), BackendUnavailable> {
        if let Some(id) = self.operation.take() {
            assert_eq!(id, operation);
            self.deletes += 1;
        }
        Ok(())
    }
}

fn check_ddns_receipt(config: &Config, runtime: &Runtime, admin: &Client) {
    use ddns_fixture::{ZONE, approval, document};
    use rentnerproxy_app_dns::ddns::{ImportError, Staging};

    let mut source = document();
    let bytes = serde_json::to_vec(&source).unwrap();
    let approved = approval(&bytes, &[ZONE]);
    let mut journal = reopen(config);
    assert_eq!(journal.stage_ddns(&bytes, approved), Ok(Staging::Stored));
    drop(journal);

    let mut journal = reopen(config);
    assert_eq!(
        journal.stage_ddns(&bytes, approval(&bytes, &[])),
        Err(ImportError::ScopeMismatch)
    );
    assert_eq!(
        journal.stage_ddns(&bytes, approved),
        Ok(Staging::AlreadyStored)
    );
    let rotated = rentnerproxy_app_dns::ddns::Zone {
        connection_revision: 4,
        ..ZONE
    };
    assert_eq!(
        journal.stage_ddns(&bytes, approval(&bytes, &[rotated])),
        Err(ImportError::Conflict)
    );
    source["targets"][0]["nextAttemptAt"] = serde_json::json!(2000);
    let later = serde_json::to_vec(&source).unwrap();
    assert_eq!(
        journal.stage_ddns(&later, approval(&later, &[ZONE])),
        Err(ImportError::Conflict)
    );
    let row = runtime
        .block_on(admin.query_one("SELECT document, zone_bindings FROM app.ddns_import", &[]))
        .unwrap();
    assert_eq!(row.get::<_, Vec<u8>>(0), bytes);
    assert_eq!(
        row.get::<_, Vec<u8>>(1),
        serde_json::to_vec(&[ZONE]).unwrap()
    );
}

fn present(challenge_id: &str) -> Present<'_> {
    Present {
        challenge_id,
        zone_id: ZONE,
        name: OWNER,
        value: "fixture-value",
    }
}

#[test]
#[ignore = "requires a new disposable PostgreSQL 18 instance via DNS_TEST_DATABASE_URL"]
fn postgres_journal_serializes_workers_and_recovers_durable_transitions() {
    let config = disposable_database();
    let (admin_runtime, admin) = fixture_client(&config);
    check_ddns_receipt(&config, &admin_runtime, &admin);
    let scope = Scope::new(ZONE, APEX, OWNER).unwrap();
    let record = TxtRecord::new(scope.clone(), "fixture-value").unwrap();
    let mut provider = FixtureProvider {
        lose_reply: true,
        ..FixtureProvider::default()
    };

    let mut journal = reopen(&config);
    thread::scope(|scope| {
        let result = scope
            .spawn(|| {
                matches!(
                    PostgresJournal::connect_locked(&config),
                    Err(JournalOpenError::Busy)
                )
            })
            .join();
        assert!(
            matches!(result, Ok(true)),
            "a competing worker must not reach the journal"
        );
    });
    assert_eq!(
        Challenges::new(&mut journal, &mut provider).present(&scope, present("first")),
        Err(Error::ProviderUnavailable),
    );
    assert_eq!(
        journal.record(&record).unwrap().unwrap().state,
        RecordState::Pending
    );
    drop(journal);

    let mut journal = reopen(&config);
    let mut api = Challenges::new(&mut journal, &mut provider);
    assert_eq!(
        api.present(&scope, present("first")),
        Ok(MutationOutcome::Applied)
    );
    assert_eq!(
        api.present(&scope, present("second")),
        Ok(MutationOutcome::Applied)
    );
    assert_eq!(api.check(&scope, "second"), Ok(CheckOutcome::Verified));
    let shared = journal.record(&record).unwrap().unwrap();
    assert_eq!(shared.references, 2);
    assert_eq!(shared.operation_id, "first");
    assert_eq!(provider.ensures, 2);

    // Updating the challenge with a contradictory refcount rolls back both rows.
    let bad_update = Challenge {
        id: "first".into(),
        record: record.clone(),
        state: ChallengeState::Cleaned,
    };
    assert_eq!(
        journal.commit(&bad_update, Some(&shared)),
        Err(BackendUnavailable)
    );
    drop(journal);

    let mut journal = reopen(&config);
    assert_eq!(
        journal.challenge("first").unwrap().unwrap().state,
        ChallengeState::Attached
    );
    assert_eq!(journal.record(&record).unwrap().unwrap().references, 2);
    assert_eq!(
        Challenges::new(&mut journal, &mut provider).cleanup(&scope, "first"),
        Ok(MutationOutcome::Applied),
    );
    assert_eq!(provider.deletes, 0);
    drop(journal);

    let mut journal = reopen(&config);
    assert_eq!(
        Challenges::new(&mut journal, &mut provider).cleanup(&scope, "second"),
        Ok(MutationOutcome::Applied),
    );
    assert!(journal.record(&record).unwrap().is_none());
    assert_eq!(
        journal.challenge("first").unwrap().unwrap().state,
        ChallengeState::Cleaned
    );
    assert_eq!(
        Challenges::new(&mut journal, &mut provider).present(&scope, present("first")),
        Err(Error::Conflict),
    );
    assert_eq!(provider.deletes, 1);
    drop(journal);

    // Even SQL values that fit the column bounds cannot be rehydrated outside the stored zone.
    admin_runtime.block_on(async {
        admin
            .execute(
                "UPDATE app.dns_challenges SET owner_name = $1 WHERE id = 'first'",
                &[&"_acme-challenge.foreign.test"],
            )
            .await
            .unwrap_or_else(|_| panic!("Cannot corrupt the disposable fixture"));
    });
    let mut journal = reopen(&config);
    assert!(matches!(
        journal.challenge("first"),
        Err(BackendUnavailable)
    ));
}
