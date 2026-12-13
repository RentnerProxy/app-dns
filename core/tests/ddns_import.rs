#[path = "fixtures/ddns.rs"]
mod fixture;

use fixture::{ZONE, approval, document};
use rentnerproxy_app_dns::ddns::{ImportError, Preview, Provider, Zone, preview};
use serde_json::{Value, json, to_vec};

fn check(doc: &Value, zones: &[Zone<'_>]) -> Result<Preview, ImportError> {
    let bytes = to_vec(doc).unwrap();
    preview(&bytes, approval(&bytes, zones))
}

#[test]
fn existing_desec_ownership_and_backoff_are_compatible_with_a_paused_import() {
    assert_eq!(
        check(&document(), &[ZONE]),
        Ok(Preview {
            targets: 1,
            records_to_reconfirm: 1,
            interval_seconds: 300,
            previously_enabled: true,
            restore_paused: true,
            provider_not_before: Some(1521)
        })
    );
}

#[test]
fn changes_to_the_job_or_runtime_state_invalidate_the_approval() {
    let bytes = to_vec(&document()).unwrap();
    let mut stale = approval(&bytes, &[ZONE]);
    stale.revision -= 1;
    assert_eq!(preview(&bytes, stale), Err(ImportError::StaleApproval));
    let mut different = document();
    different["providerNotBefore"] = json!(1522);
    assert_eq!(
        preview(&to_vec(&different).unwrap(), approval(&bytes, &[ZONE])),
        Err(ImportError::StaleApproval)
    );
    different["inFlight"] = json!({"startedAt":902});
    assert_eq!(check(&different, &[ZONE]), Err(ImportError::RunningUpdate));
}

#[test]
fn rotating_a_connection_while_disabled_preserves_history_without_granting_record_ownership() {
    let mut doc = document();
    doc["configuration"]["settings"]["enabled"] = json!(false);
    let rotated = Zone {
        connection_revision: 4,
        ..ZONE
    };
    let paused = check(&doc, &[rotated]).unwrap();
    assert_eq!(paused.records_to_reconfirm, 1);
    assert!(!paused.previously_enabled);
}

#[test]
fn reject_missing_ambiguous_invalid_or_out_of_zone_authority_even_if_disabled() {
    let mut doc = document();
    doc["configuration"]["settings"]["enabled"] = json!(false);
    for zones in [
        vec![],
        vec![ZONE, ZONE],
        vec![Zone {
            connection_revision: 0,
            ..ZONE
        }],
        vec![Zone {
            connection_id: "01933220-5f48-735e-b176-e67ff708a555",
            ..ZONE
        }],
        vec![Zone {
            zone_name: "other.test",
            ..ZONE
        }],
    ] {
        assert_eq!(check(&doc, &zones), Err(ImportError::ScopeMismatch));
    }
    doc["configuration"]["settings"]["targets"][0]["name"] = json!("*.badexample.test");
    assert_eq!(check(&doc, &[ZONE]), Err(ImportError::ScopeMismatch));
}

#[test]
fn require_confirmation_for_adoption_ids_including_numeric_hetzner_zones() {
    for (provider, id) in [
        (Provider::Desec, "example.test"),
        (Provider::Cloudflare, "aaaabbbbccccddddeeeeffff00001111"),
        (Provider::Hetzner, "7212191"),
    ] {
        let zone = Zone {
            provider,
            zone_id: id,
            ..ZONE
        };
        let mut doc = document();
        let settings = &mut doc["configuration"]["settings"];
        settings["ipv6"] = json!(true);
        let target = &mut settings["targets"][0];
        target["zoneId"] = json!(id);
        target["selection"] = json!({"mode":"adopt","recordId":"aaaabbbbccccddddeeeeffff00001111"});
        target["recordType"] = json!("AAAA");
        let state = &mut doc["targets"][0];
        state.as_object_mut().unwrap().remove("createdRecordId");
        state["lastSuccessfulAddress"] = json!("2606:4700:4700::1111");
        assert_eq!(check(&doc, &[zone]).unwrap().records_to_reconfirm, 1);
        doc["targets"][0]["createdRecordId"] = json!("aaaabbbbccccddddeeeeffff00001111");
        assert_eq!(check(&doc, &[zone]), Err(ImportError::InvalidDocument));
    }
}

#[test]
fn reject_malformed_history_and_unknown_fields_without_storing_arbitrary_payloads() {
    for (path, value) in [
        ("/version", json!(2)),
        ("/configuration/settings/intervalSeconds", json!(59)),
        (
            "/configuration/settings/targets/0/selection",
            json!({"mode":"create","extra":"unrecognized"}),
        ),
        ("/configuration/settings/targets/0/id", json!("invalid")),
        ("/targets/0/lastSuccessfulAddress", json!("127.0.0.1")),
        (
            "/targets/0/lastSuccessfulAddress",
            json!("2606:4700:4700::1111"),
        ),
        ("/targets/0/lastResult/targetId", json!("another-target")),
        ("/targets/0/lastResult/retryAfterSeconds", json!(0)),
        ("/targets/0/retryNotBefore", json!(-1)),
        ("/events/0/sequence", json!(5)),
        ("/targets", json!([])),
        ("/providerPauseReason", json!("invalid_input")),
    ] {
        let mut doc = document();
        *doc.pointer_mut(path).unwrap() = value;
        assert_eq!(
            check(&doc, &[ZONE]),
            Err(ImportError::InvalidDocument),
            "{path}"
        );
    }
    let bytes = vec![b' '; 1024 * 1024 + 1];
    assert_eq!(
        preview(&bytes, approval(&bytes, &[ZONE])),
        Err(ImportError::InvalidDocument)
    );
}

#[test]
fn reject_duplicate_records_despite_distinct_target_ids() {
    let mut doc = document();
    let second = "01933220-5f48-735e-b176-e67ff708a444";
    let targets = doc["configuration"]["settings"]["targets"]
        .as_array_mut()
        .unwrap();
    targets.push(targets[0].clone());
    targets[1]["id"] = json!(second);
    let states = doc["targets"].as_array_mut().unwrap();
    states.push(states[0].clone());
    states[1]["targetId"] = json!(second);
    states[1]["lastResult"]["targetId"] = json!(second);
    assert_eq!(check(&doc, &[ZONE]), Err(ImportError::InvalidDocument));
    doc["configuration"]["settings"]["targets"][1]["name"] = json!("home.example.test");
    assert_eq!(check(&doc, &[ZONE]).unwrap().targets, 2);
}
