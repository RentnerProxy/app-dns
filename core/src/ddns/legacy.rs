//! Wire types of the Platform v1 ddns-automation.json file, including its
//! optional fields from earlier builds. Keep this boundary private to the importer.
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum RecordType {
    A,
    #[serde(rename = "AAAA")]
    Aaaa,
}
impl RecordType {
    pub(super) fn matches(self, address: IpAddr) -> bool {
        matches!(
            (self, address),
            (Self::A, IpAddr::V4(_)) | (Self::Aaaa, IpAddr::V6(_))
        )
    }
}

#[derive(Deserialize, Serialize)]
#[serde(
    tag = "mode",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(super) enum Selection {
    Inspect {},
    Create {},
    Adopt { record_id: String },
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Target {
    pub(super) id: String,
    pub(super) connection_id: String,
    pub(super) zone_id: String,
    pub(super) name: String,
    pub(super) record_type: RecordType,
    pub(super) proxied: bool,
    #[serde(default = "target_enabled")]
    pub(super) enabled: bool,
    pub(super) selection: Selection,
}

const fn target_enabled() -> bool {
    true
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Failure {
    InvalidInput,
    Busy,
    ConnectionUnavailable,
    ZoneNotPermitted,
    NameOutsideZone,
    IpDiscoveryFailed,
    FamilyDisabled,
    TargetDisabled,
    AdoptionRequired,
    CreationRequired,
    RecordConflict,
    RecordChanged,
    UpdatePreconditionUnsupported,
    ProviderUnauthorized,
    ProviderRateLimited,
    ProviderUnavailable,
    InvalidProviderResponse,
    WriteUnconfirmed,
    TimeBudgetExceeded,
    RunInterrupted,
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Status {
    Unchanged,
    Updated,
    WouldCreate,
    WouldUpdate,
    AdoptionRequired,
    CreationRequired,
    Skipped,
    Failed,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct CurrentRecord {
    pub(super) id: String,
    pub(super) address: IpAddr,
    pub(super) proxied: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct TargetResult {
    pub(super) target_id: String,
    pub(super) status: Status,
    pub(super) current: Option<CurrentRecord>,
    pub(super) desired_address: Option<IpAddr>,
    pub(super) error: Option<Failure>,
    pub(super) retry_after_seconds: Option<u32>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Configuration {
    #[serde(default)]
    pub(super) enabled: bool,
    pub(super) interval_seconds: u32,
    #[serde(default)]
    pub(super) update_on_start: bool,
    pub(super) ipv4: bool,
    pub(super) ipv6: bool,
    pub(super) targets: Vec<Target>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct SavedConfiguration {
    pub(super) revision: u32,
    pub(super) updated_by_user_id: String,
    pub(super) settings: Configuration,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct TargetState {
    pub(super) target_id: String,
    pub(super) last_attempt_at: Option<i64>,
    pub(super) last_success_at: Option<i64>,
    pub(super) last_successful_address: Option<IpAddr>,
    pub(super) last_successful_proxied: Option<bool>,
    pub(super) last_result: Option<TargetResult>,
    // Authority established only by a confirmed deSEC Create. Keep it separate
    // from the latest attempt, which can fail without revoking ownership.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) created_record_id: Option<String>,
    pub(super) consecutive_failures: u32,
    pub(super) permanent_failure: bool,
    pub(super) connection_revision: Option<u32>,
    pub(super) next_attempt_at: Option<i64>,
    pub(super) retry_not_before: Option<i64>,
}
#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Trigger {
    Scheduled,
    Manual,
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Outcome {
    Completed,
    PartialFailure,
    Interrupted,
    Enabled,
    Disabled,
    Configured,
    RestorePaused,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Event {
    pub(super) sequence: u32,
    pub(super) at: i64,
    pub(super) actor_user_id: Option<String>,
    pub(super) trigger: Option<Trigger>,
    pub(super) outcome: Outcome,
    pub(super) updated: u32,
    pub(super) failed: u32,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct RunSummary {
    pub(super) started_at: i64,
    pub(super) finished_at: i64,
    pub(super) actor_user_id: String,
    pub(super) trigger: Trigger,
    pub(super) outcome: Outcome,
    pub(super) updated: u32,
    pub(super) failed: u32,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Document {
    pub(super) version: u8,
    pub(super) configuration: Option<SavedConfiguration>,
    pub(super) targets: Vec<TargetState>,
    pub(super) in_flight: Option<serde_json::Value>,
    pub(super) last_run: Option<RunSummary>,
    pub(super) provider_not_before: Option<i64>,
    #[serde(default)]
    pub(super) provider_pause_reason: Option<Failure>,
    pub(super) manual_not_before: Option<i64>,
    pub(super) restore_paused: bool,
    pub(super) events: Vec<Event>,
    pub(super) event_sequence: u32,
}
