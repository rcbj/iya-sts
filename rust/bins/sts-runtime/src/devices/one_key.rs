// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A KEY IS ONE DEVICE'S, WHICHEVER NODES ARE ASKED. A key is on its
//! device's entry, so two nodes that give one key to two devices write two
//! entries, and the directory sees nothing to choose between.
//!
//! So a key is claimed by its thumbprint before the register is looked at,
//! and the claim is kept until what was written can be read at every node.
//! Which keys an act takes is known only as it runs: it stops at the first
//! it has not claimed ([`Keys::hold`]), and runs again once it has.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde_json::Value as Json;
use sts_cluster::scheduler::ClaimRefused;
use sts_core::errors::codes;
use sts_core::{realm, unit};
use sts_devices::register::{Refused, World};
use tokio::runtime::Handle;

use super::Register;
use crate::admin_families::finish;
use crate::family::Shared;

const SCOPE: &str = "devices.key";
/// Past any act; a node that dies holding one lets go of it by then.
const CLAIM_MS: f64 = 120_000.0;
/// How long an act waits for another of this process with the same key.
const PATIENCE: Duration = Duration::from_secs(5);

/// The keys of one act: those claimed for it, and the one it stopped at.
pub(super) struct Keys {
    shared: Arc<Shared>,
    held: Vec<Held>,
    wanted: Mutex<Option<String>>,
}

struct Held {
    thumbprint: String,
    name: String,
    handle: Json,
}

fn at_this_moment() -> Refused {
    Refused {
        code: codes::STS_DEVICE_0005,
        why: "That key is being registered by another request at this \
              moment: a key identifies ONE device."
            .into(),
    }
}

impl Keys {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn of(shared: &Arc<Shared>) -> Keys {
        Keys {
            shared: shared.clone(),
            held: Vec::new(),
            wanted: Mutex::default(),
        }
    }

    /// Whether the act may take a key; where it may not yet, the act stops.
    // A hot path, a look in a short list: no span.
    fn hold(&self, thumbprint: &str) -> Result<(), Refused> {
        // One process has one act at a time.
        if !self.shared.deps.persistence.coordinates()
            || self.held.iter().any(|one| one.thumbprint == thumbprint)
        {
            return Ok(());
        }
        let mut wanted =
            self.wanted.lock().unwrap_or_else(PoisonError::into_inner);
        *wanted = Some(thumbprint.to_string());
        Err(at_this_moment())
    }

    /// Claims the key the act stopped at, and reads what other nodes wrote
    /// until then. False where it stopped at none, and has its answer.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn claim(&mut self) -> Result<bool, Refused> {
        let wanted = self
            .wanted
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let Some(thumbprint) = wanted else {
            return Ok(false);
        };
        let deps = &self.shared.deps;
        let id = realm::current_id();
        let name = format!("{id}\n{SCOPE}\n{thumbprint}");
        if !self.shared.names.take(&name, PATIENCE) {
            return Err(at_this_moment());
        }
        let asked = deps.claims.claim(SCOPE, &thumbprint, &id, CLAIM_MS);
        let handle = match finish(asked) {
            Ok(claim) => claim.handle,
            Err(why) => {
                self.shared.names.give_back(&name);
                let ClaimRefused::Store(e) = why else {
                    return Err(at_this_moment());
                };
                tracing::warn!("devices: a key was not claimed: {e}");
                return Err(Refused {
                    code: codes::STS_DEVICE_0028,
                    why: "This service could not confirm just now that the \
                          key is no other device's. Try again."
                        .into(),
                });
            }
        };
        self.held.push(Held {
            thumbprint,
            name,
            handle,
        });
        finish(deps.persistence.sync_now());
        Ok(true)
    }
}

/// Lets go of them once what the act wrote can be read elsewhere: at the end
/// of the operation, or once it is stored where there is no operation. Where
/// the store refused it, a claim runs out by itself.
struct LetGo {
    shared: Arc<Shared>,
    held: Vec<Held>,
    runtime: Handle,
    settles: bool,
}

impl Drop for LetGo {
    fn drop(&mut self) {
        let (shared, held) =
            (self.shared.clone(), std::mem::take(&mut self.held));
        let settles = self.settles;
        let _in = self.runtime.enter();
        unit::background("the keys an act has claimed", async move {
            let deps = &shared.deps;
            let written = match settles {
                true => deps.persistence.settle_writes().await,
                false => Ok(()),
            };
            if let Err(e) = &written {
                tracing::debug!("devices: a key's claim runs out: {e}");
            }
            for one in held {
                if written.is_ok() {
                    deps.claims.release(&one.handle).await;
                }
                shared.names.give_back(&one.name);
            }
        });
    }
}

impl Drop for Keys {
    fn drop(&mut self) {
        if self.held.is_empty() {
            return;
        }
        // Outside an operation it goes at once.
        unit::hold(LetGo {
            shared: self.shared.clone(),
            held: std::mem::take(&mut self.held),
            runtime: Handle::current(),
            settles: !unit::inside(),
        });
    }
}

/// The register as one act sees it, which may take the keys it has claimed.
pub(super) struct InAct<'a> {
    pub of: &'a Register,
    pub keys: &'a Keys,
}

impl World for InAct<'_> {
    fn setting(&self, key: &str) -> Json {
        self.of.setting(key)
    }
    fn now_ms(&self) -> i64 {
        self.of.now_ms()
    }
    fn security_keys(&self, username: &str) -> Vec<Json> {
        self.of.security_keys(username)
    }
    fn hold_key(&self, thumbprint: &str) -> Result<(), Refused> {
        self.keys.hold(thumbprint)
    }
}
