use rentnerproxy_app_dns::ddns::{Approval, Provider, Zone};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub const ZONE: Zone<'static> = Zone {
    connection_id: "01933220-5f48-735e-b176-e67ff708a111",
    connection_revision: 3,
    provider: Provider::Desec,
    zone_id: "example.test",
    zone_name: "example.test",
};

pub fn approval<'a>(bytes: &[u8], zones: &'a [Zone<'a>]) -> Approval<'a> {
    Approval {
        source_sha256: Sha256::digest(bytes).into(),
        revision: 6,
        zones,
    }
}

pub fn document() -> Value {
    let actor = "01933220-5f48-735e-b176-e67ff708a112";
    let target = "01933220-5f48-735e-b176-e67ff708a113";
    json!({
        "version":1, "configuration":{
            "revision":6, "updatedByUserId":actor,
            "settings":{"enabled":true, "intervalSeconds":300, "updateOnStart":true,
                "ipv4":true, "ipv6":false, "targets":[{
                    "id":target, "connectionId":ZONE.connection_id, "zoneId":ZONE.zone_id,
                    "name":"*.home.example.test", "recordType":"A", "selection":{"mode":"create"},
                    "proxied":false
                }]}
        },
        "targets":[{"targetId":target,"lastAttemptAt":921,"lastSuccessAt":617,
            "lastSuccessfulAddress":"1.1.1.1","lastSuccessfulProxied":false,
            "createdRecordId":"abcd0123456789efabcd0123456789ef",
            "lastResult":{"targetId":target,"status":"failed","error":"provider_rate_limited",
                "retryAfterSeconds":600},
            "consecutiveFailures":1,"permanentFailure":false,"connectionRevision":3,
            "nextAttemptAt":1521,"retryNotBefore":1521}],
        "inFlight":null, "providerNotBefore":1521, "providerPauseReason":"provider_rate_limited",
        "manualNotBefore":926, "restorePaused":true,
        "lastRun":{"startedAt":921,"finishedAt":922,"trigger":"manual","actorUserId":actor,
            "outcome":"partial_failure","updated":0,"failed":1},
        "events":[{"sequence":4,"at":923,"outcome":"restore_paused","updated":0,"failed":0}],
        "eventSequence":4
    })
}
