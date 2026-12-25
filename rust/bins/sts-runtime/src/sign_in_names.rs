// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A PERSON'S SIGN-IN NAMES, CLAIMED (`writePseudonyms()`'s
//! `createClaims.claim()`): a name is one person's at a time, and two nodes
//! that give it to two people would each find it free. Whoever makes one
//! live has the claim whoever creates a person of that name takes, before it
//! is looked whether the name is somebody's.
//!
//! The turn at writing the directory is taken first and the claim after it,
//! at every door ([`people::alone`]).

use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value as Json};
use sts_cluster::scheduler::Claims;
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::unit::{Ended, Units};
use sts_registers::port as rp;
use sts_store::persistence::Persistence;
use tokio::runtime::Handle;

use crate::admin_api::{PersonWriter, LONGEST_NAME};
use crate::family_federation::people::{self, Claiming, NotAlone};

/// What the claim on a person's name is filed under, whoever creates one.
const USERNAME: &str = "directory.username";

/// How long somebody else may still be making the name. Whoever waits has
/// the turn, so it is short.
const PATIENCE: Duration = Duration::from_secs(5);

/// A change that was not made, as [`PersonWriter::change_pseudonyms`] says
/// so.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn refused(code: ErrorCode, why: &str) -> Json {
    json!({ "ok": false, "code": code.as_str(), "sentence": why })
}

/// Whether the name is somebody's could not be found out.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn undecided() -> Json {
    let why = "Whether that name is already taken could not be decided.";
    refused(codes::STS_LDAP_0093, why)
}

/// The claim on a name, or the change's refusal. `None` for what is no name,
/// which the rules refuse. For a thread that may wait, inside [`stored`].
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn claimed(
    claims: &Arc<dyn Claims>,
    persistence: &Arc<Persistence>,
    refresh: &dyn Fn(),
    name: &str,
) -> Result<(), Json> {
    let fold = name.trim().to_lowercase();
    if fold.is_empty() || fold.encode_utf16().count() > LONGEST_NAME {
        return Ok(());
    }
    let with = Claiming {
        claims,
        persistence,
        refresh,
        patience: PATIENCE,
    };
    match people::alone(&with, &Handle::current(), USERNAME, &fold) {
        Ok(()) => Ok(()),
        Err(NotAlone::Held) => {
            let email = sts_mail::transports::address_problem(&fold).is_empty();
            Err(taken(email))
        }
        Err(NotAlone::Unknown(why)) => {
            tracing::warn!(
                "{}ldap: a sign-in name was not decided: {why}",
                tag(codes::STS_LDAP_0093)
            );
            Err(undecided())
        }
    }
}

/// A name claimed and written by `work`, stored before anybody is answered
/// or not written at all. For a thread that may wait.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn stored(
    units: &Arc<Units>,
    work: impl FnOnce() -> Result<Json, Json>,
) -> Json {
    let rt = Handle::current();
    let work = || work().unwrap_or_else(|no| no);
    let kept = |said: &Json| said["ok"] == json!(true);
    match units.run_stored_blocking(&rt, "a sign-in name", work, kept) {
        Ended::Committed(said) | Ended::RolledBack(said) => said,
        Ended::Refused(_, refusal) => {
            tracing::warn!(
                "{}ldap: a sign-in name was not stored: {refusal}",
                tag(codes::STS_LDAP_0093)
            );
            undecided()
        }
    }
}

/// The name is somebody else's.
#[tracing::instrument(level = "debug")]
pub(crate) fn taken(email: bool) -> Json {
    if email {
        let why = "That address is already somebody else's.";
        refused(codes::STS_LDAP_0202, why)
    } else {
        let why = "Somebody else in this realm already answers to that name.";
        refused(codes::STS_LDAP_0200, why)
    }
}

/// The administrator's door: [`PersonWriter`], with a name that is added
/// claimed first. The request has the turn.
pub(crate) struct ClaimingWriter {
    pub writer: Arc<PersonWriter>,
    pub claims: Arc<dyn Claims>,
    pub persistence: Arc<Persistence>,
    pub units: Arc<Units>,
}

impl rp::PersonWriter for ClaimingWriter {
    fn create_user(&self, name: &str, options: &Json) -> rp::Marked {
        self.writer.create_user(name, options)
    }

    fn write_pseudonyms(
        &self,
        who: &str,
        op: &str,
        value: &str,
        source: &str,
    ) -> Json {
        if op != "add" {
            return self.writer.write_pseudonyms(who, op, value, source);
        }
        // The router's handler is synchronous, on a thread of the runtime.
        tokio::task::block_in_place(|| {
            let refresh = || self.writer.dir.reload();
            stored(&self.units, || {
                claimed(&self.claims, &self.persistence, &refresh, value)?;
                Ok(self.writer.write_pseudonyms(who, op, value, source))
            })
        })
    }

    fn is_email(&self, text: &str) -> bool {
        self.writer.is_email(text)
    }
}
