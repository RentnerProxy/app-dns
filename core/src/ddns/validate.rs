//! Keep the controller's v1 persistence bounds, record identity and address-family rules.
use super::legacy::{Document, Failure, Outcome, Selection, Target};
use std::net::IpAddr;

pub(super) fn uuid_v7(id: &str) -> bool {
    id.len() == 36
        && id.as_bytes()[14] == b'7'
        && matches!(id.as_bytes()[19], b'8' | b'9' | b'a' | b'b')
        && id.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_digit() || matches!(b, b'a'..=b'f'),
        })
}

pub(super) fn provider_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

pub(super) fn domain(value: &str) -> bool {
    value.parse::<IpAddr>().is_err() && crate::binding::valid_name(value, false)
}

fn timestamp(value: Option<i64>) -> bool {
    value.is_none_or(|value| (0..=253_402_300_799).contains(&value))
}
pub(super) fn valid_history(value: &Document, targets: &[Target]) -> Option<()> {
    if value.version != 1
        || value.events.len() > 64
        || !timestamp(value.provider_not_before)
        || !timestamp(value.manual_not_before)
        || value.provider_pause_reason.is_some_and(|reason| {
            !matches!(
                reason,
                Failure::ProviderRateLimited | Failure::ProviderUnavailable
            )
        })
    {
        return None;
    }
    if targets.len() != value.targets.len() {
        return None;
    }
    let mut seen = std::collections::BTreeSet::new();
    for state in &value.targets {
        let target = targets.iter().find(|target| target.id == state.target_id)?;
        if !seen.insert(&state.target_id)
            || state.consecutive_failures > 32
            || !timestamp(state.last_attempt_at)
            || !timestamp(state.last_success_at)
            || !timestamp(state.next_attempt_at)
            || !timestamp(state.retry_not_before)
            || state.connection_revision == Some(0)
            || state.created_record_id.as_ref().is_some_and(|id| {
                !provider_id(id)
                    || !matches!(target.selection, Selection::Create {})
                    || state.last_success_at.is_none()
            })
            || state
                .last_successful_address
                .is_some_and(|address| !target.record_type.matches(address) || !public(address))
            || state.last_success_at.is_some() != state.last_successful_address.is_some()
            || state.last_success_at.is_some() != state.last_successful_proxied.is_some()
        {
            return None;
        }
        if let Some(result) = &state.last_result
            && (result.target_id != target.id
                || result
                    .retry_after_seconds
                    .is_some_and(|seconds| !(1..=86_400).contains(&seconds))
                || result.desired_address.is_some_and(|address| {
                    !target.record_type.matches(address) || !public(address)
                })
                || result.current.as_ref().is_some_and(|record| {
                    !provider_id(&record.id) || !target.record_type.matches(record.address)
                }))
        {
            return None;
        }
    }
    let mut previous = 0;
    if let Some(run) = &value.last_run
        && (!timestamp(Some(run.started_at))
            || !timestamp(Some(run.finished_at))
            || !uuid_v7(&run.actor_user_id)
            || run.updated > 100
            || run.failed > 100
            || !matches!(
                run.outcome,
                Outcome::Completed | Outcome::PartialFailure | Outcome::Interrupted
            ))
    {
        return None;
    }
    for event in &value.events {
        if event.sequence <= previous
            || event.sequence > value.event_sequence
            || !timestamp(Some(event.at))
            || event.updated > 100
            || event.failed > 100
            || event
                .actor_user_id
                .as_ref()
                .is_some_and(|actor| !uuid_v7(actor))
        {
            return None;
        }
        previous = event.sequence;
    }
    Some(())
}

// Deliberately conservative public-unicast policy; reserved/documentation/transition
// ranges cannot become DNS targets after a bad discovery response.
fn public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_broadcast()
                && !ip.is_documentation()
                && a != 0
                && a < 224
                && !(a == 100 && (64..=127).contains(&b))
                && !(a == 192 && b == 0 && c == 0)
                && !(a == 192 && b == 88 && c == 99)
                && !(a == 198 && matches!(b, 18 | 19))
        }
        IpAddr::V6(ip) => {
            let s = ip.segments();
            // Native global unicast only; exclude IETF protocol assignments,
            // documentation, 6to4, and the former 6bone allocation.
            s[0] & 0xe000 == 0x2000
                && !(s[0] == 0x2001 && s[1] < 0x200)
                && !(s[0] == 0x2001 && s[1] == 0xdb8)
                && s[0] != 0x2002
                && s[0] != 0x3ffe
                && !(s[0] == 0x3fff && s[1] < 0x1000)
        }
    }
}
