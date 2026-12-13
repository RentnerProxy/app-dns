//! Staging a validated Platform DDNS snapshot never schedules updates. The trusted
//! handoff must independently freeze the old writer and authorize any future resume.

mod legacy;
mod validate;

use std::collections::{BTreeMap, BTreeSet};

use legacy::{Document, RecordType, Selection, Target};
use serde::Serialize;
use sha2::{Digest, Sha256};
use validate::{domain, provider_id, uuid_v7, valid_history};

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Provider {
    Cloudflare,
    Desec,
    Hetzner,
}

/// Effective current scope from the broker, never supplied by the imported document.
/// A revision identifies the connection's current configuration, including zone access.
#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Zone<'a> {
    pub connection_id: &'a str,
    pub connection_revision: u32,
    pub provider: Provider,
    pub zone_id: &'a str,
    pub zone_name: &'a str,
}

/// The broker checks the installation and active generation before every call.
/// Hash the original file bytes, including history, backoff and operator intent.
#[derive(Clone, Copy)]
pub struct Approval<'a> {
    pub source_sha256: [u8; 32],
    pub revision: u32,
    pub zones: &'a [Zone<'a>],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportError {
    InvalidDocument,
    StaleApproval,
    RunningUpdate,
    ScopeMismatch,
    Conflict,
    StorageUnavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Staging {
    Stored,
    AlreadyStored,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Preview {
    pub targets: usize,
    /// Historical record IDs to reconfirm before any future writer can reuse them.
    pub records_to_reconfirm: usize,
    pub interval_seconds: u32,
    pub previously_enabled: bool,
    pub restore_paused: bool,
    pub provider_not_before: Option<i64>,
}

pub(crate) struct Snapshot {
    pub preview: Preview,
    pub bindings: Vec<u8>,
}

impl Zone<'_> {
    fn permits(self, target: &Target) -> bool {
        let name = target.name.strip_prefix("*.").unwrap_or(&target.name);
        let zone = self.zone_name;
        if self.connection_revision == 0
            || !domain(zone)
            || !zone.contains('.')
            || !(name == zone || name.strip_suffix(zone).is_some_and(|s| s.ends_with('.')))
        {
            return false;
        }
        match self.provider {
            Provider::Cloudflare => provider_id(self.zone_id),
            Provider::Desec => self.zone_id == zone && zone.len() <= 191,
            // Also handle the numeric IDs accepted by the DNS connection and web
            // contracts. Earlier DDNS controllers could not save this target type.
            Provider::Hetzner => {
                !self.zone_id.starts_with('0')
                    && self.zone_id.bytes().all(|c| c.is_ascii_digit())
                    && self.zone_id.parse::<i64>().is_ok_and(|id| id > 0)
            }
        }
    }
}

/// Check the exact source and current zone grants before displaying import counts.
///
/// # Errors
/// Invalid or out-of-scope targets, a pending run or stale approval reject the whole snapshot.
pub fn preview(bytes: &[u8], approval: Approval<'_>) -> Result<Preview, ImportError> {
    inspect(bytes, approval).map(|s| s.preview)
}

pub(crate) fn inspect(bytes: &[u8], approval: Approval<'_>) -> Result<Snapshot, ImportError> {
    use ImportError::{InvalidDocument, RunningUpdate, ScopeMismatch, StaleApproval};
    if bytes.len() > 1024 * 1024 {
        return Err(InvalidDocument);
    }
    if <[u8; 32]>::from(Sha256::digest(bytes)) != approval.source_sha256 {
        return Err(StaleApproval);
    }
    let source: Document = serde_json::from_slice(bytes).map_err(|_| InvalidDocument)?;
    if source.in_flight.is_some() {
        return Err(RunningUpdate);
    }
    let saved = source.configuration.as_ref().ok_or(InvalidDocument)?;
    if saved.revision == 0 || saved.revision != approval.revision {
        return Err(StaleApproval);
    }
    let config = &saved.settings;
    if !uuid_v7(&saved.updated_by_user_id)
        || !(60..=86_400).contains(&config.interval_seconds)
        || config.targets.len() > 100
        || (config.enabled && config.targets.is_empty())
    {
        return Err(InvalidDocument);
    }
    valid_history(&source, &config.targets).ok_or(InvalidDocument)?;
    let mut ids = BTreeSet::new();
    let mut records = BTreeSet::new();
    let mut bindings = BTreeMap::new();
    let mut connections = BTreeMap::new();
    let mut records_to_reconfirm = 0;
    for target in &config.targets {
        let enabled = config.enabled
            && target.enabled
            && match target.record_type {
                RecordType::A => config.ipv4,
                RecordType::Aaaa => config.ipv6,
            };
        let name = target.name.strip_prefix("*.").unwrap_or(&target.name);
        if !uuid_v7(&target.id)
            || !uuid_v7(&target.connection_id)
            || !ids.insert(&target.id)
            || target.name.len() > 253
            || !domain(name)
            || !records.insert((&target.zone_id, &target.name, target.record_type))
            || (enabled && matches!(target.selection, Selection::Inspect {}))
            || matches!(&target.selection, Selection::Adopt { record_id } if !provider_id(record_id))
        {
            return Err(InvalidDocument);
        }
        let mut matches = approval
            .zones
            .iter()
            .filter(|z| z.connection_id == target.connection_id && z.zone_id == target.zone_id);
        let zone = matches.next().ok_or(ScopeMismatch)?;
        if matches.next().is_some() || !zone.permits(target) {
            return Err(ScopeMismatch);
        }
        let connection = (zone.provider, zone.connection_revision);
        if connections
            .insert(zone.connection_id, connection)
            .is_some_and(|v| v != connection)
        {
            return Err(ScopeMismatch);
        }
        let state = source
            .targets
            .iter()
            .find(|t| t.target_id == target.id)
            .ok_or(InvalidDocument)?;
        if state.created_record_id.is_some() && zone.provider != Provider::Desec {
            return Err(ScopeMismatch);
        }
        // The last attempt's connection revision can change even after a failed
        // run. Keep the receipt on rotation, but never treat it as write authority.
        if state.created_record_id.is_some() || matches!(target.selection, Selection::Adopt { .. })
        {
            records_to_reconfirm += 1;
        }
        bindings.insert((zone.connection_id, zone.zone_id), zone);
    }
    let bindings = serde_json::to_vec(&bindings.into_values().collect::<Vec<_>>())
        .map_err(|_| InvalidDocument)?;
    Ok(Snapshot {
        bindings,
        preview: Preview {
            targets: config.targets.len(),
            records_to_reconfirm,
            interval_seconds: config.interval_seconds,
            previously_enabled: config.enabled,
            restore_paused: source.restore_paused,
            provider_not_before: source.provider_not_before,
        },
    })
}
