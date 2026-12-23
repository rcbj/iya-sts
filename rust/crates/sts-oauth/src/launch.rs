// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE LAUNCH RECORD, OpenID Connect's half (`common/launch_links.ts`,
//! #426, #713): a client whose own start is turned off
//! (`oauth2.spInitiatedSso`) is answered at the authorization endpoint only
//! within `oauth2.launchWindowS` of a launch of it on this session. Seconds
//! since the epoch, per client, in the session's `launches`; a launch spent
//! is written in `launchesTaken`, so that the merge of two nodes' copies of
//! a session does not bring it back.

use serde_json::{json, Map, Value as Json};

fn at(session: &Map<String, Json>, member: &str, client: &str) -> f64 {
    session
        .get(member)
        .and_then(|held| held.get(client))
        .map(crate::js::to_number)
        .filter(|n| n.is_finite())
        .unwrap_or(0.0)
}

fn put(session: &mut Map<String, Json>, member: &str, client: &str, at: f64) {
    let held = session
        .entry(member.to_string())
        .or_insert_with(|| json!({}));
    if !held.is_object() {
        *held = json!({});
    }
    held[client] = json!(at as i64);
}

/// `noteLaunch(session, clientId, nowS)`: the client was launched now. A
/// launch in the second of the last take, or up to two before it on a node
/// whose clock is behind, is placed one second past it: the merge reads one
/// no later than its take as spent.
#[tracing::instrument(level = "debug", skip(session))]
pub fn note(session: &mut Map<String, Json>, client: &str, now_s: i64) {
    if client.is_empty() {
        return;
    }
    let now = now_s as f64;
    let taken = at(session, "launchesTaken", client);
    let placed = taken > 0.0 && now <= taken && now >= taken - 2.0;
    let when = if placed { taken + 1.0 } else { now };
    put(session, "launches", client, when);
}

/// `launchIsFresh(session, clientId, nowS, windowS)`.
#[tracing::instrument(level = "debug", skip(session))]
pub fn is_fresh(
    session: Option<&Json>,
    client: &str,
    now_s: i64,
    window_s: f64,
) -> bool {
    let launched = session
        .and_then(Json::as_object)
        .map_or(0.0, |held| at(held, "launches", client));
    let age = now_s as f64 - launched;
    // Up to three seconds ahead: `note()` places one past a take.
    launched > 0.0 && age >= -3.0 && age <= window_s
}

/// `takeLaunch(session, clientId)`: the launch is spent.
#[tracing::instrument(level = "debug", skip(session))]
pub fn take(session: &mut Map<String, Json>, client: &str) {
    let launched = at(session, "launches", client);
    let held = session.get_mut("launches").and_then(Json::as_object_mut);
    if held.and_then(|l| l.shift_remove(client)).is_none() {
        return;
    }
    let spent = at(session, "launchesTaken", client).max(launched);
    put(session, "launchesTaken", client, spent);
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use super::*;

    #[test]
    fn a_launch_is_good_for_the_window_and_once() {
        let mut session = Map::new();
        let fresh = |session: &Map<String, Json>, client: &str, now: i64| {
            is_fresh(Some(&Json::Object(session.clone())), client, now, 60.0)
        };
        assert!(!is_fresh(None, "rp", 100, 60.0));
        note(&mut session, "rp", 100);
        assert!(fresh(&session, "rp", 100) && fresh(&session, "rp", 160));
        assert!(!fresh(&session, "rp", 161) && !fresh(&session, "other", 100));
        take(&mut session, "rp");
        assert!(!fresh(&session, "rp", 100));
        assert_eq!(session["launchesTaken"]["rp"], json!(100));
        // Launched again in the second of the take.
        note(&mut session, "rp", 99);
        assert_eq!(session["launches"]["rp"], json!(101));
        assert!(fresh(&session, "rp", 99));
        // Taking what is not there writes nothing.
        take(&mut session, "other");
        assert!(session["launchesTaken"].get("other").is_none());
    }
}
