// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `applications.seen()` where the authorization server calls it: a client
//! an authorization response, a consent screen, a pushed request or a token
//! request was answered for is written on its entry, and in development an
//! identifier seen for the first time is given one.
//!
//! What a sighting ADDS (an entry, an address, a scope, a grant type) is
//! the request's own write. What it only counts is not (#878): it is
//! written after the answer, on its own, and one lost to a crash is a count
//! one short. So the clients of a busy realm do not wait for each other
//! over a counter.

use std::sync::Arc;

use serde_json::Value as Json;
use sts_core::{realm, unit};
use sts_oauth::sightings::Sightings;
use sts_oauth::token_endpoint::Awaited;
use sts_registers::applications::Sighting;

use crate::family::Shared;

pub(crate) struct ApplicationSightings(pub Arc<Shared>);

async fn write(shared: Arc<Shared>, detail: Json) {
    let one = shared.clone();
    let kept = shared.waiting(String::new(), move || {
        one.door.act(
            |_| Ok(one.registers.apps.seen(&detail).is_some()),
            || "the directory never held still",
        )
    });
    match kept.await {
        Ok(Ok(kept)) => tracing::debug!(kept, "oauth2: a client seen"),
        Ok(Err(why)) => tracing::warn!("oauth2: a client was not seen: {why}"),
        Err(why) => tracing::warn!("oauth2: a client was not seen: {why}"),
    }
}

impl Sightings for ApplicationSightings {
    fn seen(&self, detail: Json, what: Sighting) -> Awaited<'_, ()> {
        let shared = self.0.clone();
        Box::pin(async move {
            match what {
                Sighting::Nothing => {}
                Sighting::New => write(shared, detail).await,
                Sighting::Counted => {
                    let within = realm::current();
                    let counting = realm::run(within, write(shared, detail));
                    // Nobody waits for it: a count one short is the cost.
                    drop(unit::background("a count of requests", counting));
                }
            }
        })
    }
}
