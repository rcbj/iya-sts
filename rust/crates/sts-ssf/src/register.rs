// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What the CAEP and RISC registers share: the rows, how they are changed,
//! and an event's payload with what its receivers may need to have written
//! another way.

use indexmap::IndexMap;
use serde_json::{json, Value as Json};
use sts_credentials::js::{self, Object};

use crate::ports::World;

/// One realm's register, a row to an id, OLDEST FIRST: a row given again
/// keeps its place.
///
/// The rows are the ones Node stored, member for member, so either service
/// reads the other's.
pub type Rows = IndexMap<String, Object>;

/// A store that could not be read or written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreError(pub String);

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A register of the ambient realm (`caep.register`, `risc.register`).
///
/// **One change is one atomic operation**: `work` is given the rows, and
/// everything it did is stored together or not at all. Two changes at once
/// come out as one after the other: an implementation that finds the rows
/// moved runs `work` again on the new ones, so `work` decides from the rows
/// it is given and keeps nothing outside them. Under a unit of work (D17)
/// the rows are the operation's own view of them.
pub trait Register: Send + Sync {
    fn change(&self, work: &mut dyn FnMut(&mut Rows))
        -> Result<(), StoreError>;
}

/// [`Register::change`] with an answer.
#[tracing::instrument(level = "debug", skip_all)]
pub fn change<T>(
    register: &dyn Register,
    mut work: impl FnMut(&mut Rows) -> T,
) -> Result<T, StoreError> {
    let mut answer = None;
    register.change(&mut |rows| answer = Some(work(rows)))?;
    answer.ok_or_else(|| StoreError("the register ran no change".into()))
}

/// What an event's common members were written from: a receiver whose
/// application sets its own `omitEventTimestamp`, `includeReasons` or
/// `reasonLanguage` has them written again ([`Common::write`]).
#[derive(Clone, Debug, PartialEq)]
pub struct Common {
    /// `caep` or `risc`.
    pub family: &'static str,
    pub event_timestamp: f64,
    pub reason_admin: String,
    pub reason_user: String,
}

/// The three settings a receiver may have of its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommonStyle {
    pub omit_timestamp: bool,
    pub include_reasons: bool,
    pub language: String,
}

impl CommonStyle {
    /// The realm's, for one family.
    #[tracing::instrument(level = "debug", skip(world))]
    pub fn of_realm(world: World<'_>, family: &str) -> CommonStyle {
        CommonStyle {
            omit_timestamp: world.on(&format!("{family}.omitEventTimestamp")),
            include_reasons: world.on(&format!("{family}.includeReasons")),
            language: world.text(&format!("{family}.reasonLanguage"), "en"),
        }
    }
}

impl Common {
    /// The members, in the order this service writes them, with the
    /// initiating entity in its place where there is one.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn write(&self, style: &CommonStyle, entity: Option<&str>) -> Object {
        let mut out = Object::new();
        if !style.omit_timestamp {
            out.insert("event_timestamp".into(), js::num(self.event_timestamp));
        }
        if let Some(entity) = entity {
            out.insert("initiating_entity".into(), entity.into());
        }
        if style.include_reasons {
            for (name, text) in [
                ("reason_admin", &self.reason_admin),
                ("reason_user", &self.reason_user),
            ] {
                if !text.is_empty() {
                    let tag = style.language.as_str();
                    out.insert(name.into(), json!({ tag: text }));
                }
            }
        }
        out
    }
}

/// An event's payload, and what is known about it that is not in it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Payload {
    pub body: Object,
    pub common: Option<Common>,
    /// The holder's opt-out move this reports was counted when it was made
    /// ([`crate::risc::Risc::count_opt_move`]), so sending it moves nothing.
    pub opt_move_counted: bool,
}

/// What the caller says about why an event happened.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Reasons {
    pub event_timestamp: Option<f64>,
    /// `admin`, `user`, `policy` or `system`; anything else is left out.
    pub initiating_entity: String,
    pub admin: String,
    pub user: String,
}

/// `['admin', 'user', 'policy', 'system'].indexOf(entity) >= 0`.
// A hot path of every event sent: no span.
pub(crate) fn known_entity(entity: &str) -> Option<&str> {
    ["admin", "user", "policy", "system"]
        .contains(&entity)
        .then_some(entity)
}

/// The rows' one-line history of what was sent (`events`, `counts`,
/// `total`, `streams`).
// A hot path of every event sent: no span.
pub(crate) fn note_sent(
    world: World<'_>,
    row: &mut Object,
    uri: &str,
    jti: &str,
    stream_id: &str,
    warnings: &[String],
    keep: usize,
) {
    use crate::text::{add_one, bump, items, push, unshift};
    bump(row, "counts", uri);
    add_one(row, "total");
    let name = crate::events::by_uri(uri).map_or(uri, |row| row.name);
    unshift(
        row,
        "events",
        json!({ "jti": jti, "uri": uri, "name": name, "at": world.iso(),
                "streamId": stream_id, "warnings": warnings }),
        keep,
    );
    let known = items(row, "streams")
        .iter()
        .any(|one| one.as_str() == Some(stream_id));
    if !stream_id.is_empty() && !known {
        push(row, "streams", Json::from(stream_id), usize::MAX);
    }
}
