use std::{fmt, marker::PhantomData, rc::Rc, time::Duration};

use tokio::{
    runtime::{Builder, Handle, Runtime},
    task::JoinHandle,
    time::timeout,
};
use tokio_postgres::{Client, Config, GenericClient, NoTls, Row, types::ToSql};

use crate::{
    BackendUnavailable, Challenge, ChallengeState, Journal, RecordState, Scope, SharedRecord,
    TxtRecord, binding::valid_id,
};

// Database-local session lock for one app installation's DNS ledger.
const JOURNAL_LOCK: i64 = 0x5250_444E_534A_3031;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const SQL_DEADLINE: Duration = Duration::from_secs(5);

const GET_CHALLENGE: &str = "
    SELECT zone_id, zone_name, owner_name, txt_value, state
    FROM app.dns_challenges WHERE id = $1";
const GET_RECORD: &str = "
    SELECT operation_id, ref_count, state FROM app.dns_challenge_records
    WHERE zone_id = $1 AND zone_name = $2 AND owner_name = $3 AND txt_value = $4";
const GET_COUNTS: &str = "
    SELECT count(*) FILTER (WHERE state = 'attached'),
           count(*) FILTER (WHERE state = 'cleaning')
    FROM app.dns_challenges
    WHERE zone_id = $1 AND zone_name = $2 AND owner_name = $3 AND txt_value = $4
      AND state IN ('attached', 'cleaning')";
const PUT_CHALLENGE: &str = "
    INSERT INTO app.dns_challenges (zone_id, zone_name, owner_name, txt_value, id, state)
    VALUES ($1, $2, $3, $4, $5, $6)
    ON CONFLICT (id) DO UPDATE SET state = EXCLUDED.state";
const PUT_RECORD: &str = "
    INSERT INTO app.dns_challenge_records
        (zone_id, zone_name, owner_name, txt_value, operation_id, ref_count, state)
    VALUES ($1, $2, $3, $4, $5, $6, $7)
    ON CONFLICT (zone_id, zone_name, owner_name, txt_value) DO UPDATE
    SET ref_count = EXCLUDED.ref_count, state = EXCLUDED.state
    WHERE dns_challenge_records.operation_id = EXCLUDED.operation_id
      AND (dns_challenge_records.state = 'pending'
           OR dns_challenge_records.state = EXCLUDED.state)";
const REMOVE_RECORD: &str = "
    DELETE FROM app.dns_challenge_records
    WHERE zone_id = $1 AND zone_name = $2 AND owner_name = $3 AND txt_value = $4";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalOpenError {
    Busy,
    Unavailable,
}

impl fmt::Display for JournalOpenError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::Busy => "DNS challenge journal is already in use",
            Self::Unavailable => "DNS challenge journal is unavailable",
        })
    }
}

impl std::error::Error for JournalOpenError {}

/// The locked PostgreSQL journal for a dedicated blocking OS worker.
///
/// Create, use and drop this value on the worker, outside an asynchronous runtime. This owns a
/// dedicated connection with a session advisory lock. Never put it behind a transaction-pooling
/// proxy. Dropping it closes the connection and releases the lock. A SQL failure invalidates this
/// instance. Reopen to reload current durable state before retrying lifecycle work.
///
/// If the session is lost while provider work is in flight, the provider must still honor the
/// stable operation ID and the late-create fencing requirements of `Provider::remove_owned`.
pub struct PostgresJournal {
    client: Option<Client>,
    connection: JoinHandle<()>,
    runtime: Runtime,
    _worker_local: PhantomData<Rc<()>>,
}

impl PostgresJournal {
    /// Acquire the journal lock using caller-supplied PostgreSQL connection parameters.
    /// Use the app's local Unix socket in production. This adapter does not provide TLS
    /// or look up environment variables. Database/schema provisioning is separate.
    ///
    /// # Errors
    /// Returns busy for an occupied journal, or unavailable for connection and SQL failures.
    pub fn connect_locked(config: &Config) -> Result<Self, JournalOpenError> {
        if Handle::try_current().is_ok() {
            return Err(JournalOpenError::Unavailable);
        }
        let runtime = Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| JournalOpenError::Unavailable)?;
        let (client, connection) = runtime.block_on(async {
            let (client, connection) = timeout(CONNECT_TIMEOUT, config.connect(NoTls))
                .await
                .map_err(|_| JournalOpenError::Unavailable)?
                .map_err(|_| JournalOpenError::Unavailable)?;
            let connection = tokio::spawn(async move {
                let _ = connection.await;
            });
            let locked = timeout(SQL_DEADLINE, async {
                client
                    .batch_execute(
                        "SET statement_timeout = '2s';
                     SET lock_timeout = '1s';
                     SET transaction_timeout = '3s';
                     SET synchronous_commit = on;",
                    )
                    .await?;
                client
                    .query_one(
                        "SELECT pg_catalog.pg_try_advisory_lock($1)",
                        &[&JOURNAL_LOCK],
                    )
                    .await?
                    .try_get::<_, bool>(0)
            })
            .await
            .map_err(|_| JournalOpenError::Unavailable)?
            .map_err(|_| JournalOpenError::Unavailable)?;
            if !locked {
                return Err(JournalOpenError::Busy);
            }
            Ok((client, connection))
        })?;
        Ok(Self {
            client: Some(client),
            connection,
            runtime,
            _worker_local: PhantomData,
        })
    }

    fn finish<T>(
        &mut self,
        result: Result<Result<T, BackendUnavailable>, tokio::time::error::Elapsed>,
    ) -> Result<T, BackendUnavailable> {
        if let Ok(Ok(value)) = result {
            return Ok(value);
        }
        // Timeout or failed SQL must not allow later operations on this worker's old session.
        self.client.take();
        self.connection.abort();
        let _ = self.runtime.block_on(&mut self.connection);
        Err(BackendUnavailable)
    }
}

impl PostgresJournal {
    /// Stage an approved snapshot in this installation's private app database.
    /// No DDNS job is created. Revalidate the complete source and scope on each retry.
    ///
    /// # Errors
    /// Different source bytes or changed connection bindings cannot replace an existing
    /// receipt. After a storage error reopen the journal and retry with fresh authority.
    pub fn stage_ddns(
        &mut self,
        bytes: &[u8],
        approval: crate::ddns::Approval<'_>,
    ) -> Result<crate::ddns::Staging, crate::ddns::ImportError> {
        use crate::ddns::{ImportError, Staging, inspect};

        let snapshot = inspect(bytes, approval)?;
        let client = self
            .client
            .as_ref()
            .ok_or(ImportError::StorageUnavailable)?;
        let digest = approval.source_sha256.as_slice();
        let revision = i64::from(approval.revision);
        let bindings = snapshot.bindings.as_slice();
        let result = self.runtime.block_on(async {
            timeout(SQL_DEADLINE, async {
                let values: &[&(dyn ToSql + Sync)] = &[&digest, &revision, &bytes, &bindings];
                let inserted = client.execute(
                    "INSERT INTO app.ddns_import (source_sha256, revision, document, zone_bindings)
                     VALUES ($1, $2, $3, $4) ON CONFLICT (singleton) DO NOTHING",
                    values,
                ).await.map_err(|_| BackendUnavailable)?;
                if inserted == 1 {
                    return Ok(Some(Staging::Stored));
                }
                let same = client.query_opt(
                    "SELECT 1 FROM app.ddns_import WHERE singleton
                     AND source_sha256 = $1 AND revision = $2 AND document = $3 AND zone_bindings = $4",
                    values,
                ).await.map_err(|_| BackendUnavailable)?;
                Ok(same.map(|_| Staging::AlreadyStored))
            }).await
        });
        self.finish(result)
            .map_err(|_| ImportError::StorageUnavailable)?
            .ok_or(ImportError::Conflict)
    }
}

impl Journal for PostgresJournal {
    fn challenge(&mut self, challenge_id: &str) -> Result<Option<Challenge>, BackendUnavailable> {
        let client = self.client.as_ref().ok_or(BackendUnavailable)?;
        let result = self
            .runtime
            .block_on(async { timeout(SQL_DEADLINE, load_challenge(client, challenge_id)).await });
        self.finish(result)
    }

    fn record(&mut self, record: &TxtRecord) -> Result<Option<SharedRecord>, BackendUnavailable> {
        let client = self.client.as_ref().ok_or(BackendUnavailable)?;
        let result = self
            .runtime
            .block_on(async { timeout(SQL_DEADLINE, load_record(client, record)).await });
        self.finish(result)
    }

    fn commit(
        &mut self,
        challenge: &Challenge,
        record: Option<&SharedRecord>,
    ) -> Result<(), BackendUnavailable> {
        let client = self.client.as_mut().ok_or(BackendUnavailable)?;
        let result = self
            .runtime
            .block_on(async { timeout(SQL_DEADLINE, save(client, challenge, record)).await });
        self.finish(result)
    }
}

fn db<T>(result: Result<T, tokio_postgres::Error>) -> Result<T, BackendUnavailable> {
    result.map_err(|_| BackendUnavailable)
}

fn key(record: &TxtRecord) -> [&str; 4] {
    [
        record.scope().zone_id(),
        record.scope().zone_name(),
        record.scope().owner(),
        record.value(),
    ]
}

fn parameters<'a>(values: &'a [&str; 4]) -> [&'a (dyn ToSql + Sync); 4] {
    [&values[0], &values[1], &values[2], &values[3]]
}

fn string(row: &Row, column: usize) -> Result<&str, BackendUnavailable> {
    db(row.try_get(column))
}

async fn load_challenge(
    client: &impl GenericClient,
    id: &str,
) -> Result<Option<Challenge>, BackendUnavailable> {
    if !valid_id(id) {
        return Err(BackendUnavailable);
    }
    let Some(row) = db(client.query_opt(GET_CHALLENGE, &[&id]).await)? else {
        return Ok(None);
    };
    let scope = Scope::new(string(&row, 0)?, string(&row, 1)?, string(&row, 2)?)
        .map_err(|_| BackendUnavailable)?;
    let record = TxtRecord::new(scope, string(&row, 3)?).map_err(|_| BackendUnavailable)?;
    let state = match string(&row, 4)? {
        "attached" => ChallengeState::Attached,
        "cleaning" => ChallengeState::Cleaning,
        "cleaned" => ChallengeState::Cleaned,
        _ => return Err(BackendUnavailable),
    };
    Ok(Some(Challenge {
        id: id.into(),
        record,
        state,
    }))
}

async fn counts(
    client: &impl GenericClient,
    params: &[&(dyn ToSql + Sync)],
) -> Result<(usize, usize), BackendUnavailable> {
    let row = db(client.query_one(GET_COUNTS, params).await)?;
    Ok((unsigned(&row, 0)?, unsigned(&row, 1)?))
}

fn unsigned(row: &Row, column: usize) -> Result<usize, BackendUnavailable> {
    usize::try_from(db(row.try_get::<_, i64>(column))?).map_err(|_| BackendUnavailable)
}

fn valid_counts(shared: Option<&SharedRecord>, (attached, cleaning): (usize, usize)) -> bool {
    match shared {
        None => attached == 0 && cleaning == 0,
        Some(shared) if shared.references == 0 => {
            attached == 0 && cleaning == 1 && shared.state != RecordState::Existing
        }
        Some(shared) => attached == shared.references && cleaning == 0,
    }
}

async fn load_record(
    client: &impl GenericClient,
    record: &TxtRecord,
) -> Result<Option<SharedRecord>, BackendUnavailable> {
    let values = key(record);
    let params = parameters(&values);
    let row = db(client.query_opt(GET_RECORD, &params).await)?;
    let shared = row
        .map(|row| {
            let operation_id = string(&row, 0)?;
            if !valid_id(operation_id) {
                return Err(BackendUnavailable);
            }
            let state = match string(&row, 2)? {
                "pending" => RecordState::Pending,
                "owned" => RecordState::Owned,
                "existing" => RecordState::Existing,
                _ => return Err(BackendUnavailable),
            };
            Ok(SharedRecord {
                operation_id: operation_id.into(),
                references: unsigned(&row, 1)?,
                state,
            })
        })
        .transpose()?;
    if !valid_counts(shared.as_ref(), counts(client, &params).await?) {
        return Err(BackendUnavailable);
    }
    Ok(shared)
}

async fn save(
    client: &mut Client,
    challenge: &Challenge,
    shared: Option<&SharedRecord>,
) -> Result<(), BackendUnavailable> {
    let transaction = db(client.transaction().await)?;
    let previous = load_challenge(&transaction, &challenge.id).await?;
    if previous
        .as_ref()
        .is_some_and(|previous| previous.record != challenge.record)
    {
        return Err(BackendUnavailable);
    }
    let state = match (previous.map(|item| item.state), challenge.state) {
        (None | Some(ChallengeState::Attached), ChallengeState::Attached) => "attached",
        (Some(ChallengeState::Attached), ChallengeState::Cleaning) => "cleaning",
        (Some(ChallengeState::Attached | ChallengeState::Cleaning), ChallengeState::Cleaned) => {
            "cleaned"
        }
        _ => return Err(BackendUnavailable),
    };
    let values = key(&challenge.record);
    let [zone, apex, owner, txt] = parameters(&values);
    db(transaction
        .execute(
            PUT_CHALLENGE,
            &[zone, apex, owner, txt, &challenge.id, &state],
        )
        .await)?;
    let key = [zone, apex, owner, txt];
    if !valid_counts(shared, counts(&transaction, &key).await?) {
        return Err(BackendUnavailable);
    }
    if let Some(record) = shared {
        let refs = i64::try_from(record.references).map_err(|_| BackendUnavailable)?;
        let state = match record.state {
            RecordState::Pending => "pending",
            RecordState::Owned => "owned",
            RecordState::Existing => "existing",
        };
        let updated = db(transaction
            .execute(
                PUT_RECORD,
                &[zone, apex, owner, txt, &record.operation_id, &refs, &state],
            )
            .await)?;
        if updated != 1 {
            return Err(BackendUnavailable);
        }
    } else {
        db(transaction.execute(REMOVE_RECORD, &key).await)?;
    }
    db(transaction.commit().await)
}
