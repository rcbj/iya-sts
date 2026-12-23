// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT AN ADMINISTRATOR DOES TO A NAMED AUTHORIZATION SERVER
//! (`authorization_servers.ts`'s write operations, `view()`, `list()` and
//! `driftOf()`).
//!
//! SEVERAL NODES CHANGE ONE PROFILE (#1590). Each change writes the whole
//! row, so of two made at once the second would drop the first, and one
//! made behind a deletion would bring the profile back. Three parts, each
//! of which needs the others: `rev` counts an administrator's changes, and
//! the step from one count to the next is CLAIMED
//! ([`AuthorizationServers::change`]), so who comes second makes their
//! change on top of the first; [`merge`] lets the copy with more changes
//! stand; and a deleted profile leaves a MARKER, which only a creation ends.

use std::cmp::Ordering;
use std::sync::{Arc, LazyLock};

use serde_json::{json, Map, Value as Json};
use sts_cluster::scheduler::{ClaimRefused, Claims};
use sts_core::errors::{codes, ErrorCode};
use sts_core::mode::Mode;

use super::{document_of, id_shape, AuthorizationServers, FAPI_NONE};
use crate::js::string_of;
use crate::token_endpoint::Awaited;

const SCOPE: &str = "oauth2.authorization-server-change";
/// `PROFILE_CHANGE_CLAIM_MS`.
const CLAIM_MS: f64 = 5.0 * 60.0 * 1000.0;
/// How long a change waits for another node's, which holds its claim for one
/// operation. Node reads twenty times in two seconds; here a change waits
/// once and is then refused. This process's own changes come one at a time.
const WAIT_MS: u64 = 1000;
/// `PROFILE_MARKER_KEPT_MS` and `PROFILE_MARKER_ASKED_MS`.
const MARKER_KEPT_MS: i64 = 24 * 60 * 60 * 1000;
const MARKER_ASKED_MS: i64 = 60 * 60 * 1000;

/// `MEMBERS`: help, not a schema. A member that is not here is still
/// settable. Exported from Node by
/// `tests/tools/export-authorization-server-members.js`.
static MEMBERS: LazyLock<Vec<Json>> = LazyLock::new(|| {
    serde_json::from_str(include_str!(
        "../generated/authorization_server_members.json"
    ))
    .unwrap_or_default()
});

/// The catalogue, as the console and the API answer it.
#[tracing::instrument(level = "trace")]
pub fn members() -> &'static [Json] {
    &MEMBERS
}

/// `GROUPS`: each group once, in the catalogue's order.
#[tracing::instrument(level = "trace")]
pub fn groups() -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for row in MEMBERS.iter() {
        let group = string_of(row.get("group"));
        if !out.contains(&group) {
            out.push(group);
        }
    }
    out
}

fn enforces(member: &str) -> Option<String> {
    MEMBERS
        .iter()
        .find(|row| row["name"] == member)
        .and_then(|row| row.get("enforces"))
        .map(|said| string_of(Some(said)))
}

fn number(row: &Json, key: &str) -> i64 {
    row.get(key)
        .and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|n| n as i64)))
        .unwrap_or(0)
}

/// Whether the row is what a deletion left.
#[tracing::instrument(level = "trace", skip_all)]
pub fn is_marker(row: &Json) -> bool {
    row["deleted"] == true
}

/// `mergeProfiles()`: the copy with more changes stands, whichever side it
/// is on. A row a caller's URL made counts none, so it never replaces one
/// an administrator configured.
// Hot path: asked of every conflicting row, and pure.
pub fn merge(mine: &Json, theirs: &Json) -> Json {
    let order = |a: &Json, b: &Json| -> Ordering {
        let of = |key: &str| number(a, key).cmp(&number(b, key));
        of("rev")
            .then(is_marker(a).cmp(&is_marker(b)))
            .then(of("at"))
            .then(of("askedAt"))
            .then((a["autoCreated"] != true).cmp(&(b["autoCreated"] != true)))
            // `serde_json` keeps the members in the order they were
            // written, so they are sorted to compare two copies.
            .then_with(|| sorted(a).cmp(&sorted(b)))
    };
    if order(mine, theirs) == Ordering::Less {
        theirs.clone()
    } else {
        mine.clone()
    }
}

fn sorted(value: &Json) -> String {
    match value {
        Json::Object(members) => {
            let mut all: Vec<(&String, &Json)> = members.iter().collect();
            all.sort_by_key(|(name, _)| *name);
            let inner: Vec<String> = all
                .iter()
                .map(|(name, v)| format!("{name:?}:{}", sorted(v)))
                .collect();
            format!("{{{}}}", inner.join(","))
        }
        Json::Array(all) => {
            let inner: Vec<String> = all.iter().map(sorted).collect();
            format!("[{}]", inner.join(","))
        }
        other => other.to_string(),
    }
}

/// Why nothing was changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub code: ErrorCode,
    pub status: u16,
    pub why: String,
}

fn refused(code: ErrorCode, why: impl Into<String>) -> Refused {
    Refused {
        code,
        status: 400,
        why: why.into(),
    }
}

/// What a change came to.
pub type Changed = Result<Json, Refused>;

/// What a change waits on.
#[derive(Clone)]
pub struct Together {
    pub claims: Arc<dyn Claims>,
    /// `persistence.syncNow()`: another node's change read.
    pub catch_up: Arc<dyn Fn() -> Awaited<'static, ()> + Send + Sync>,
}

/// `new Date(ms).toISOString()`, or `''` for none.
fn iso(ms: i64) -> String {
    if ms == 0 {
        return String::new();
    }
    chrono::DateTime::from_timestamp_millis(ms)
        .map(|at| at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
        .unwrap_or_default()
}

fn names(row: &Json, key: &str) -> Vec<String> {
    row[key]
        .as_array()
        .map(|all| all.iter().map(|one| string_of(Some(one))).collect())
        .unwrap_or_default()
}

fn no_profile(id: &str) -> Refused {
    refused(
        codes::STS_ADMIN_0536,
        format!("There is no authorization server profile called \"{id}\"."),
    )
}

fn id_problem(id: &str) -> Option<Refused> {
    let why = if id.is_empty() {
        "An id is required: it is the path component that selects this \
         profile — /.well-known/oauth-authorization-server/<id>."
            .to_string()
    } else if id_shape(id) {
        return None;
    } else {
        format!(
            "\"{id}\" cannot be a profile id. It has to be a single URL path \
             segment: 1 to 64 characters of letters, digits, dot, dash, \
             underscore or tilde, starting with a letter or a digit. A \
             profile whose id had to be escaped to appear in a URL would be \
             one nobody could find again."
        )
    };
    Some(refused(codes::STS_ADMIN_0536, why))
}

impl AuthorizationServers {
    fn now(&self) -> i64 {
        (self.now_ms)() as i64
    }

    /// The profile under an id, a deletion's marker left out.
    // Hot path: asked by every endpoint of a named server.
    pub fn profile(&self, id: &str) -> Option<Json> {
        self.profiles.get(id).filter(|row| !is_marker(row))
    }

    /// `count()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn count(&self) -> usize {
        self.rows().len()
    }

    fn rows(&self) -> Vec<Json> {
        self.profiles
            .entries()
            .into_iter()
            .map(|(_, row)| row)
            .filter(|row| !is_marker(row))
            .collect()
    }

    /// A name whose profile was deleted: served with the defaults and not
    /// made again. That it is still asked for keeps its marker, written at
    /// most once an hour. Answers whether there is a marker.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn asked_after_its_end(&self, id: &str) -> bool {
        let Some(mut marker) =
            self.profiles.get(id).filter(|row| is_marker(row))
        else {
            return false;
        };
        let now = self.now();
        if now - number(&marker, "askedAt") >= MARKER_ASKED_MS {
            marker["askedAt"] = json!(now);
            self.profiles.set(id, marker);
        }
        true
    }

    fn rev(&self, id: &str) -> i64 {
        self.profiles.get(id).map_or(0, |row| number(&row, "rev"))
    }

    fn save(&self, id: &str, mut row: Json) {
        row["at"] = json!(self.now());
        row["rev"] = json!(number(&row, "rev") + 1);
        self.profiles.set(id, row);
    }

    /// ONE ADMINISTRATOR'S CHANGE, MADE ONCE ACROSS EVERY NODE. `act` runs
    /// holding the claim on the step it makes, and reads the profile again
    /// when it runs.
    #[tracing::instrument(level = "debug", skip(self, together, act))]
    pub async fn change(
        &self,
        id: &str,
        together: &Together,
        act: impl Fn() -> Changed,
    ) -> Changed {
        if let Some(done) = self.change_once(id, together, &act).await {
            return done;
        }
        let wait = std::time::Duration::from_millis(WAIT_MS);
        tokio::time::sleep(wait).await;
        (together.catch_up)().await;
        if let Some(done) = self.change_once(id, together, &act).await {
            return done;
        }
        Err(Refused {
            code: codes::STS_ADMIN_0989,
            status: 409,
            why: format!(
                "Somebody else is changing \"{id}\" at this moment, so your \
                 change was not made. Read it again and repeat the change if \
                 you still want it."
            ),
        })
    }

    /// `None` where another node is making a change, or has just made one.
    async fn change_once(
        &self,
        id: &str,
        together: &Together,
        act: &impl Fn() -> Changed,
    ) -> Option<Changed> {
        let realm = sts_core::realm::current_id();
        let rev = self.rev(id);
        let step = format!("{id}|{rev}");
        let claims = &together.claims;
        let claim = match claims.claim(SCOPE, &step, &realm, CLAIM_MS).await {
            Ok(claim) => claim,
            Err(ClaimRefused::Held) => return None,
            Err(ClaimRefused::Store(why)) => {
                tracing::error!(
                    "{}authorization_servers: a change of \"{id}\" could not \
                     be claimed: {why}",
                    sts_core::log::tag(codes::STS_ADMIN_0990)
                );
                return Some(Err(Refused {
                    code: codes::STS_ADMIN_0990,
                    status: 503,
                    why: format!(
                        "The change could not be recorded, so \"{id}\" is as \
                         it was. Try again."
                    ),
                }));
            }
        };
        if self.rev(id) != rev {
            // Another node's change arrived while this one was claiming.
            claims.release(&claim.handle).await;
            return None;
        }
        let result = act();
        if self.rev(id) == rev {
            // Refused, or there was nothing to change.
            claims.release(&claim.handle).await;
        } else {
            // Undone with the operation, the step can be made again.
            sts_cluster::scheduler::release_unless_committed(claims, &claim);
        }
        Some(result)
    }

    /// `create()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn create(&self, id: &str, label: &str, description: &str) -> Changed {
        if let Some(problem) = id_problem(id) {
            return Err(problem);
        }
        if self.profile(id).is_some() {
            return Err(refused(
                codes::STS_ADMIN_0536,
                format!(
                    "There is already an authorization server profile called \
                     \"{id}\". Change it rather than creating it again."
                ),
            ));
        }
        if self.count() >= self.max_profiles() {
            return Err(refused(
                codes::STS_ADMIN_0536,
                format!(
                    "This service is holding its maximum of {} authorization \
                     servers (oauth2.maxAuthorizationServerProfiles). Delete \
                     one first, or raise the setting.",
                    self.max_profiles()
                ),
            ));
        }
        let mut row = self.blank(id, false);
        row["label"] = json!(label);
        row["description"] = json!(description);
        // Past a deletion's marker, so no older copy stands over this one.
        row["rev"] = json!(self.rev(id));
        self.save(id, row);
        tracing::info!(
            "authorization_servers: profile \"{id}\" created. {} profile(s). \
             It is served at /.well-known/oauth-authorization-server/{id} and \
             /{id}/.well-known/openid-configuration.",
            self.count()
        );
        let profile = self.view(id).unwrap_or_default();
        let message = format!(
            "The \"{id}\" authorization server is published at {} and {}. It \
             has no overrides yet, so both documents say exactly what this \
             service says about itself — which is the right place to start \
             from.",
            string_of(profile.pointer("/urls/oauth")),
            string_of(profile.pointer("/urls/oidc"))
        );
        Ok(json!({ "ok": true, "profile": profile, "message": message }))
    }

    /// Why a switch of this service's may not hold a value. The other
    /// members are documents, and any value is published.
    fn switch_problem(
        &self,
        mode: &Mode,
        name: &str,
        value: &Json,
    ) -> Option<Refused> {
        let given = string_of(Some(value));
        let algorithms =
            || sts_crypto::algorithms::Registry::get().asymmetric_jose_names();
        let choices = |key: &str| -> Vec<String> {
            sts_core::settings::row(key)
                .map(|row| row.enum_values)
                .unwrap_or_default()
                .iter()
                .map(|one| one.to_string())
                .collect()
        };
        let (code, offered, sentence, note) = match name {
            "fapi" => {
                let known: Vec<String> =
                    super::FAPI_PROFILES.map(str::to_string).to_vec();
                let held = value.as_str().is_some_and(|one| {
                    one == FAPI_NONE || known.iter().any(|p| p == one)
                });
                return (!held).then(|| {
                    refused(
                        codes::STS_ADMIN_0795,
                        format!(
                            "{value} is not a FAPI profile this service \
                             enforces: it is one of {}, or {FAPI_NONE} to opt \
                             this server out of its realm's oauth2.fapi.",
                            known.join(", ")
                        ),
                    )
                });
            }
            "refresh_token_signing_alg" => (
                codes::STS_ADMIN_1120,
                algorithms(),
                "an algorithm this service signs refresh tokens with",
                "",
            ),
            "access_token_signing_alg" => (
                codes::STS_ADMIN_0799,
                algorithms(),
                "an algorithm this service signs access tokens with",
                "",
            ),
            "refresh_token_encryption_alg" => (
                codes::STS_ADMIN_1130,
                choices("oauth2.refreshTokenEncryptionAlg"),
                "a key management algorithm this service encrypts refresh \
                 tokens under",
                "",
            ),
            "refresh_token_encryption_enc" => {
                let cbc = mode.allows_cbc_jwe();
                let mut all = choices("oauth2.refreshTokenEncryptionEnc");
                // Stored, it would fail every refresh token this server
                // sealed (#1486).
                all.retain(|enc| cbc || !enc.contains("CBC"));
                (
                    codes::STS_ADMIN_1131,
                    all,
                    "a content encryption this service encrypts refresh \
                     tokens with",
                    if cbc {
                        ""
                    } else {
                        " (the CBC-HMAC ones need crypto.allowCbcJwe on)"
                    },
                )
            }
            _ => return None,
        };
        if offered.contains(&given) {
            return None;
        }
        Some(refused(
            code,
            format!(
                "{value} is not {sentence}: it is one of {}{note}.",
                offered.join(", ")
            ),
        ))
    }

    /// `setMember()`. JSON first and then the text itself: a field carrying
    /// `["S256"]` means a list, and one carrying `S256` a string.
    #[tracing::instrument(level = "debug", skip(self, mode, raw))]
    pub fn set_member(
        &self,
        mode: &Mode,
        id: &str,
        member: &str,
        raw: &Json,
    ) -> Changed {
        let mut row = self.profile(id).ok_or_else(|| no_profile(id))?;
        let name = member.trim();
        if name.is_empty() {
            return Err(refused(
                codes::STS_ADMIN_0536,
                "Which member? Any RFC 8414 member name is accepted, and so \
                 is one this service has never heard of — publishing \
                 something a client did not expect is half the point.",
            ));
        }
        let value = match raw {
            Json::String(text) => serde_json::from_str(text.trim())
                .unwrap_or_else(|_| raw.clone()),
            other => other.clone(),
        };
        if let Some(problem) = self.switch_problem(mode, name, &value) {
            return Err(problem);
        }
        if !row["overrides"].is_object() {
            row["overrides"] = Json::Object(Map::new());
        }
        row["overrides"][name] = value.clone();
        // A member being set is a member not being removed.
        let mut removed = names(&row, "removed");
        removed.retain(|one| one != name);
        row["removed"] = json!(removed);
        self.save(id, row);
        tracing::info!(
            "authorization_servers: profile \"{id}\" now publishes \
             {name}={value}."
        );
        let unknown = if MEMBERS.iter().any(|row| row["name"] == name) {
            ""
        } else {
            " That is not a member this service recognises, which is allowed: \
             any configuration is valid here."
        };
        Ok(json!({
            "ok": true, "profile": self.view(id),
            "message": format!(
                "{name} is now {value} in the \"{id}\" document.{unknown}"
            ),
        }))
    }

    /// `removeMember()`: publishes an absence.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn remove_member(&self, id: &str, member: &str) -> Changed {
        let mut row = self.profile(id).ok_or_else(|| no_profile(id))?;
        let name = member.trim();
        if name.is_empty() {
            return Err(refused(codes::STS_ADMIN_0536, "Which member?"));
        }
        if let Some(all) = row["overrides"].as_object_mut() {
            all.shift_remove(name);
        }
        let mut removed = names(&row, "removed");
        if !removed.iter().any(|one| one == name) {
            removed.push(name.to_string());
        }
        row["removed"] = json!(removed);
        self.save(id, row);
        tracing::info!(
            "authorization_servers: profile \"{id}\" no longer publishes \
             {name}."
        );
        Ok(json!({
            "ok": true, "profile": self.view(id),
            "message": format!(
                "{name} is gone from the \"{id}\" document. A client reading \
                 it cannot tell that this server supports it — which is not \
                 the same as learning that it does not."
            ),
        }))
    }

    /// `resetMember()`: undoes an override or a removal.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn reset_member(&self, id: &str, member: &str) -> Changed {
        let mut row = self.profile(id).ok_or_else(|| no_profile(id))?;
        let name = member.trim();
        let mut had = false;
        if let Some(all) = row["overrides"].as_object_mut() {
            had = all.shift_remove(name).is_some();
        }
        let mut removed = names(&row, "removed");
        let before = removed.len();
        removed.retain(|one| one != name);
        had = had || removed.len() < before;
        row["removed"] = json!(removed);
        self.save(id, row);
        let message = if had {
            format!("{name} is back to what this service publishes for it.")
        } else {
            format!(
                "{name} was not overridden in \"{id}\", so nothing changed."
            )
        };
        Ok(json!({ "ok": true, "profile": self.view(id),
                   "message": message }))
    }

    /// `remove()`: a marker in its place.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn delete(&self, id: &str) -> Changed {
        if self.profile(id).is_none() {
            return Err(no_profile(id));
        }
        let mut marker = self.blank(id, false);
        marker["deleted"] = json!(true);
        marker["rev"] = json!(self.rev(id));
        self.save(id, marker);
        self.drop_old_markers();
        tracing::info!(
            "authorization_servers: profile \"{id}\" deleted. {} left.",
            self.count()
        );
        Ok(json!({
            "ok": true,
            "message": format!(
                "\"{id}\" is gone. The two discovery URLs that carried it \
                 still answer — with the document this service builds, and \
                 the issuer taken from the path — because an unconfigured \
                 path component has always been served that way rather than \
                 404'd."
            ),
        }))
    }

    /// The markers no node can still hold an older copy of the profile for,
    /// and nobody has asked for in as long.
    fn drop_old_markers(&self) {
        let before = self.now() - MARKER_KEPT_MS;
        for (id, row) in self.profiles.entries() {
            if is_marker(&row)
                && number(&row, "at") < before
                && number(&row, "askedAt") < before
            {
                self.profiles.delete(&id);
            }
        }
    }

    /// `view()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn view(&self, id: &str) -> Option<Json> {
        self.profile(id).map(|row| self.drawn(&row))
    }

    fn drawn(&self, row: &Json) -> Json {
        let id = string_of(row.get("id"));
        let (seen, seen_at) = self.asked_for(&id);
        let removed = names(row, "removed");
        let overrides = row["overrides"].as_object().cloned();
        let overrides = overrides.unwrap_or_default();
        json!({
            "id": id,
            "label": string_of(row.get("label")),
            "description": string_of(row.get("description")),
            "memberCount": overrides.len() + removed.len(),
            "overrides": overrides, "removed": removed,
            "changedAt": iso(number(row, "at")),
            "autoCreated": row["autoCreated"] == true,
            "seen": number(row, "seen") + seen,
            "seenAt": iso(number(row, "seenAt").max(seen_at)),
            "createdAt": iso(number(row, "createdAt")),
            "urls": {
                "oauth": format!(
                    "/.well-known/oauth-authorization-server/{id}"
                ),
                "oidc": format!("/{id}/.well-known/openid-configuration"),
                "authorize": format!("/{id}/oauth2/authorize"),
                "token": format!("/{id}/oauth2/token"),
            },
        })
    }

    /// `list()`: every profile, by id.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn list(&self) -> Vec<Json> {
        let mut rows: Vec<Json> =
            self.rows().iter().map(|row| self.drawn(row)).collect();
        rows.sort_by(|a, b| {
            let id = |row: &Json| string_of(row.get("id"));
            sts_registers::js::locale_compare(&id(a), &id(b))
        });
        rows
    }

    /// `driftOf()`: what the profile publishes and this service cannot
    /// make true. A member an endpoint reads is configuration, not drift.
    #[tracing::instrument(level = "debug", skip(self, truth))]
    pub fn drift_of(&self, id: &str, truth: &Json) -> Vec<Json> {
        let Some(row) = self.profile(id) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let none = Map::new();
        let overrides = row["overrides"].as_object().unwrap_or(&none);
        for (member, published) in overrides {
            let actual = truth.get(member);
            if document_of(member) != "oauth"
                || actual == Some(published)
                || enforces(member).is_some()
            {
                continue;
            }
            let mut one = json!({ "member": member, "published": published });
            match actual {
                None => {
                    one["kind"] = json!("invented");
                    one["what"] = json!(
                        "Not a member this service builds, so nothing here \
                         backs it — which is allowed, and is how a document \
                         a client did not expect gets published."
                    );
                }
                Some(actual) => {
                    one["actual"] = actual.clone();
                    one["kind"] = json!("not-enforceable");
                    one["what"] = json!(format!(
                        "This service cannot make this true: it does not \
                         read this member, and would otherwise publish \
                         {actual}. A client configured from it will behave as \
                         though it were."
                    ));
                }
            }
            out.push(one);
        }
        for member in names(&row, "removed") {
            let Some(actual) = truth.get(&member) else {
                continue;
            };
            if document_of(&member) != "oauth" {
                continue;
            }
            let what = match enforces(&member) {
                Some(check) => format!(
                    "Removed, so this server says nothing about it — and the \
                     check it drives ({check}) does not run. A client cannot \
                     learn from an absent member that a capability is \
                     unavailable; it learns nothing, which is what section \
                     2.6 is about."
                ),
                None => "Removed from the document. A client cannot then \
                         tell that this server supports it — which is not \
                         the same as learning that it does not."
                    .to_string(),
            };
            out.push(json!({ "member": member, "actual": actual,
                             "kind": "removed", "what": what }));
        }
        out
    }
}
