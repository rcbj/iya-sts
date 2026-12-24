// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `/admin-api/tokens`: what a realm issued, in the sets one response
//! issued together, and revoking it (`tokensView()` and `tokenSetView()` of
//! `admin_views.ts`, `tokenAction()` of `admin_actions.ts`, over
//! `issuedList()` and `groupIssued()` of `common/admin_stats.js`).
//!
//! A JWT that is revoked is refused by this service's own endpoints
//! (`revocationReach: protocol`). An assertion, a ticket or an SVID is only
//! marked (`record-only`): nothing asks this service when one is presented.
//! Every answer that marks one says so.

use std::sync::Arc;
use sts_oauth::grant_signals::Act;

use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::realm;
use sts_core::settings::Settings;
use sts_mgmt_api::paging::{Options, Paging};
use sts_mgmt_api::request::Query;
use sts_mgmt_api::setup::{Answered, Setup, TOKEN_LIFETIMES};
use sts_oauth::minted::TokenRegister;
use sts_oauth::token_endpoint::TokenEndpoint;
use sts_registers::applications::ApplicationRegistry;
use sts_registers::issued_artifacts::IssuedArtifacts;
use sts_registers::js;

use super::views::{text_of, IdentityRegister};

const BY: &str = "the admin console";
/// `MAX_TOKENS`, as Node states the register's cap.
const MAX_TOKENS: usize = 5000;
const RECORD_ONLY: &str = "record-only";

/// The page.
pub struct ConsoleTokens {
    pub register: Arc<TokenRegister>,
    pub artifacts: Arc<IssuedArtifacts>,
    /// Opens a refresh token this realm encrypted.
    pub endpoint: Arc<TokenEndpoint>,
    pub identities: Arc<IdentityRegister>,
    pub settings: Arc<Settings>,
}

fn now() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn text(row: &Json, member: &str) -> String {
    row[member].as_str().unwrap_or_default().to_string()
}

fn no(code: ErrorCode, why: impl Into<String>) -> Answered {
    Answered::refused(code, vec![why.into()])
}

fn yes(mut body: Json) -> Answered {
    body["ok"] = json!(true);
    Answered {
        status: 200,
        body,
        code: None,
    }
}

/// `grantRevokedSentence()`.
fn grant_revoked(jti: &str) -> String {
    format!(
        "The token with jti {jti} was issued under an OAuth grant that was \
         revoked, and every token of a revoked grant stays refused, so it \
         cannot be restored. Nothing was changed."
    )
}

/// A credential's own identifier, as a sentence names it.
fn named(row: &Json) -> String {
    match text(row, "id") {
        none if none.is_empty() => "(no identifier)".to_string(),
        id => id,
    }
}

/// `FAMILY_BY_ARTIFACT_KIND`: a kind it does not hold is in no family, and
/// not listed.
fn family_of(kind: &Json) -> Option<Json> {
    let tables = &sts_mgmt_api::tables::tables().issued;
    let family = tables["families"].as_array()?.iter().find(|one| {
        let kinds = one["kinds"].as_array();
        one["family"] != "token" && kinds.is_some_and(|all| all.contains(kind))
    })?;
    Some(family["family"].clone())
}

fn group(rows: Vec<Json>) -> Vec<Json> {
    let mut sets: indexmap::IndexMap<String, (String, Vec<Json>)> =
        indexmap::IndexMap::new();
    for row in rows {
        let set_id = row["setId"].as_str().unwrap_or("").to_string();
        let key = if set_id.is_empty() {
            let k = row["key"].as_str().filter(|k| !k.is_empty());
            format!(
                "one:{}",
                k.unwrap_or(row["identifier"].as_str().unwrap_or(""))
            )
        } else {
            format!("set:{set_id}")
        };
        sets.entry(key)
            .or_insert_with(|| (set_id, Vec::new()))
            .1
            .push(row);
    }
    let text = |v: &Json| v.as_str().unwrap_or("").to_string();
    sets.into_iter()
        .map(|(key, (set_id, mut members))| {
            members.sort_by_key(|m| m["order"].as_i64().unwrap_or(0));
            let first = members[0].clone();
            let mut states = Map::new();
            let mut shared = String::new();
            let mut mixed = false;
            let (mut issued, mut early, mut late) = (0.0f64, 0.0f64, 0.0f64);
            let (mut revocable, mut revoked) = (0, 0);
            let mut kinds: Vec<Json> = Vec::new();
            let mut families: Vec<Json> = Vec::new();
            for m in &members {
                let st = text(&m["state"]);
                let n = states.get(&st).and_then(Json::as_i64).unwrap_or(0);
                states.insert(st.clone(), json!(n + 1));
                if shared.is_empty() {
                    shared = st.clone();
                } else if shared != st {
                    mixed = true;
                }
                let at = m["issuedAt"].as_f64().unwrap_or(0.0);
                if issued == 0.0 || at < issued {
                    issued = at;
                }
                let exp = m["expiresAtMs"].as_f64().unwrap_or(0.0);
                if exp != 0.0 {
                    if early == 0.0 || exp < early {
                        early = exp;
                    }
                    if exp > late {
                        late = exp;
                    }
                }
                if m["revocable"] == json!(true) {
                    revocable += 1;
                }
                if st == "revoked" {
                    revoked += 1;
                }
                if !kinds.contains(&m["kind"]) {
                    kinds.push(m["kind"].clone());
                }
                if !families.contains(&m["family"]) {
                    families.push(m["family"].clone());
                }
            }
            json!({
                "setKey": key, "setId": set_id,
                "grouped": members.len() > 1, "size": members.len(),
                "kinds": kinds, "families": families,
                "family": first["family"],
                "state": if mixed { "mixed".to_string() } else { shared },
                "states": states, "issuedAt": issued,
                "expiresAtMs": early, "lastExpiresAtMs": late,
                "username": text(&first["username"]),
                "sub": text(&first["sub"]),
                "client_id": text(&first["client_id"]),
                "audience": text(&first["audience"]),
                "scope": text(&first["scope"]),
                "sessionId": text(&first["sessionId"]),
                "sessionAuthenticated":
                    first["sessionAuthenticated"] != json!(false),
                "grant": text(&first["grant"]),
                "revocableCount": revocable, "revokedCount": revoked,
                "members": members,
            })
        })
        .collect()
}

/// A token's record with the members its model has: the register keeps more
/// than an answer may carry.
#[tracing::instrument(level = "debug", skip_all)]
pub fn as_answered(row: &mut Json) {
    if let Some(members) = row.as_object_mut() {
        let named = sts_mgmt_api::document::issued_members();
        members.retain(|name, _| named.contains(name));
    }
}

/// `issuedList()`'s rows of what is no token, in the order recorded. A kind
/// no family names is left out: nothing could filter by it.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn artifact_rows(artifacts: &IssuedArtifacts) -> Vec<Json> {
    // `list()` answers the newest first; the order recorded is asked.
    let recorded = artifacts.list().into_iter().rev();
    recorded
        .filter_map(|mut row| {
            row["family"] = family_of(&row["kind"])?;
            row["expiresAtMs"] = row["expiresAt"].clone();
            row["identifier"] = json!(text(&row, "id"));
            row["setId"] = json!("");
            row["revocable"] = json!(true);
            row["revocationReach"] = json!(RECORD_ONLY);
            Some(row)
        })
        .collect()
}

/// What a receiver is told of a revocation made here (`ADMIN_ACT`).
const ADMIN_ACT: Act<'static> = Act::by("admin");

impl ConsoleTokens {
    /// `issuedList()`: every token and artifact, the newest first; among
    /// equal instants the one recorded later.
    fn rows(&self) -> Vec<Json> {
        let now_ms = now() as f64;
        let mut rows = self.register.records_in(&realm::current_id());
        for row in &mut rows {
            let state = self.token_state(row, now_ms);
            let exp = row["exp"].as_f64().unwrap_or(0.0);
            row["family"] = json!("token");
            row["state"] = json!(state);
            row["expiresAtMs"] = json!(exp * 1000.0);
            row["identifier"] = json!(text(row, "jti"));
            row["revocationReach"] = json!("protocol");
            as_answered(row);
        }
        rows.extend(artifact_rows(&self.artifacts));
        for (order, row) in rows.iter_mut().enumerate() {
            row["order"] = json!(order);
        }
        let at = |row: &Json| {
            let issued = row["issuedAt"].as_f64().unwrap_or(0.0) as i64;
            (issued, row["order"].as_i64().unwrap_or(0))
        };
        rows.sort_by_key(|row| std::cmp::Reverse(at(row)));
        rows
    }

    fn set_of(&self, key: &str) -> Option<Json> {
        let sets = group(self.rows());
        sets.into_iter().find(|set| set["setKey"] == key)
    }

    /// `GET /admin-api/tokens/set` (`tokenSetView()`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn set(&self, query: &Query) -> Json {
        let asked = text_of(query, "id");
        let asked = asked.trim();
        let set = match asked {
            "" => None,
            key => self.set_of(key),
        };
        let why = match (&set, asked) {
            (Some(_), _) => Json::Null,
            (None, "") => json!(
                "Name a set. Every grouped row of GET /admin-api/tokens \
                 carries its `setKey`, and so does every row of `sets`."
            ),
            (None, _) => json!(format!(
                "Nothing here is called \"{asked}\". Either it was never a \
                 set, or it has been forgotten to the cap since the list \
                 naming it was drawn."
            )),
        };
        let key = match asked {
            "" => Json::Null,
            key => json!(key),
        };
        json!({ "setKey": key, "found": set.is_some(), "set": set,
                "why": why })
    }

    /// `GET /admin-api/tokens` (`tokensView(query)`): the sets, filtered by
    /// `family`, `kind`, `state` and `session` and paged. The registers are
    /// held whole here, so the coverage is `held` and complete.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn list(&self, query: &Query) -> Json {
        let tables = &sts_mgmt_api::tables::tables().issued;
        let text = |v: &Json| v.as_str().unwrap_or("").to_string();
        let all = group(self.rows());
        let wanted = |k: &str| text_of(query, k);
        let (family, kind, state, session) = (
            wanted("family"),
            wanted("kind"),
            wanted("state"),
            wanted("session"),
        );
        let has = |set: &Json, k: &str, v: &str| {
            set["members"].as_array().is_some_and(|l| {
                l.iter().any(|m| m[k].as_str().unwrap_or("") == v)
            })
        };
        let filtered: Vec<Json> = all
            .iter()
            .filter(|s| family.is_empty() || has(s, "family", &family))
            .filter(|s| kind.is_empty() || has(s, "kind", &kind))
            .filter(|s| state.is_empty() || has(s, "state", &state))
            .filter(|s| session.is_empty() || has(s, "sessionId", &session))
            .cloned()
            .collect();
        let paging = Paging::of(query, filtered.len(), Options::default());
        let shown = paging.slice(&filtered);
        let count = |sets: &[Json]| -> i64 {
            sets.iter().map(|s| s["size"].as_i64().unwrap_or(0)).sum()
        };
        let mut by_family = Map::new();
        for f in tables["families"].as_array().cloned().unwrap_or_default() {
            let name = text(&f["family"]);
            let of = |set: &Json| -> i64 {
                let members = set["members"].as_array();
                members.map_or(0, |all| {
                    all.iter().filter(|m| m["family"] == name).count() as i64
                })
            };
            let n: i64 = all.iter().map(of).sum();
            by_family.insert(name, json!(n));
        }
        let records: Vec<Json> = shown
            .iter()
            .flat_map(|s| s["members"].as_array().cloned().unwrap_or_default())
            .collect();
        let or_null =
            |s: &str| if s.is_empty() { Json::Null } else { json!(s) };
        let (_, revoked_count) = self.register.held_in(&realm::current_id());
        json!({
            "held": count(&all), "heldSets": all.len(),
            "coverage": { "source": "held", "complete": true,
                          "newest": Json::Null,
                          "session": or_null(&session),
                          "unread": false, "countEstimated": false },
            "matched": filtered.len(), "matchedCredentials": count(&filtered),
            "shown": shown.len(), "shownCredentials": count(&shown),
            "heldByFamily": by_family,
            "filter": { "family": or_null(&family), "kind": or_null(&kind),
                        "state": or_null(&state),
                        "session": or_null(&session) },
            "page": paging.page, "pages": paging.pages,
            "perPage": paging.per_page, "firstRow": paging.first_row,
            "lastRow": paging.last_row,
            "families": tables["families"],
            "revocableKinds": tables["revocableKinds"],
            "revokedCount": revoked_count,
            "sets": shown,
            "issued": records,
            "paging": paging.to_json(),
        })
    }

    /// `tokenStateOf(record, now)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn token_state(
        &self,
        record: &Json,
        now_ms: f64,
    ) -> &'static str {
        let skew = self.settings.value_of("oauth2.clockSkewS").as_int() as f64
            * 1000.0;
        let num = |k: &str| record.get(k).and_then(Json::as_f64).unwrap_or(0.0);
        if record
            .get("revoked")
            .is_some_and(|v| !matches!(v, Json::Null | Json::Bool(false)))
            || record
                .get("jti")
                .and_then(Json::as_str)
                .is_some_and(|j| self.register.is_revoked(j))
        {
            return "revoked";
        }
        let (exp, nbf) = (num("exp"), num("nbf"));
        if exp != 0.0 && exp * 1000.0 + skew <= now_ms {
            return "expired";
        }
        if nbf != 0.0 && nbf * 1000.0 - skew > now_ms {
            return "not yet valid";
        }
        if exp == 0.0 {
            return "no expiry stated";
        }
        "valid"
    }

    /// `GET /admin-api/token-lifetimes` (`tokenLifetimesJson()`), with what
    /// is already issued: a changed lifetime reaches none of it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn lifetimes(&self, setup: &Setup<'_>) -> Json {
        let now_ms = now();
        let records = self.register.records_in(&realm::current_id());
        let mut kinds: indexmap::IndexMap<String, Json> =
            indexmap::IndexMap::new();
        for record in &records {
            let kind = text(record, "kind");
            let row = kinds.entry(kind.clone()).or_insert_with(|| {
                json!({ "kind": kind, "issued": 0, "valid": 0, "expired": 0,
                        "revoked": 0, "notYetValid": 0, "noExpiry": 0,
                        "bound": 0 })
            });
            let state = match self.token_state(record, now_ms as f64) {
                known @ ("valid" | "expired" | "revoked") => known,
                "not yet valid" => "notYetValid",
                _ => "noExpiry",
            };
            let mut counted = vec!["issued", state];
            if !text(record, "jkt").is_empty() {
                counted.push("bound");
            }
            for member in counted {
                row[member] = json!(row[member].as_u64().unwrap_or(0) + 1);
            }
        }
        let settings: Vec<Json> =
            TOKEN_LIFETIMES.iter().map(|k| setup.described(k)).collect();
        let seconds = |key: &str| self.settings.value_of(key).as_int();
        let revoked = self.register.held_in(&realm::current_id()).1;
        let others = setup.beside_lifetimes();
        json!({
            "lifetimes": {
                "accessTokenTtlS": seconds("oauth2.accessTokenTtlS"),
                "idTokenTtlS": seconds("oauth2.idTokenTtlS"),
                "refreshTokenTtlS": seconds("oauth2.refreshTokenTtlS"),
                "clockSkewS": seconds("oauth2.clockSkewS"),
            },
            "settings": settings,
            "tokens": { "held": records.len(), "forgotten": 0,
                        "cap": MAX_TOKENS, "revoked": revoked,
                        "byKind": kinds.into_values().collect::<Vec<_>>() },
            "now": now_ms,
            "context": others["context"],
            "overridable": ApplicationRegistry::overridable_settings(),
            "otherSettings": others,
        })
    }

    /// `jtiFrom()`: the jti an administrator named, and how it was read. A
    /// value nothing here can read is never repeated, kept or logged: it may
    /// be somebody's token.
    fn jti_from(&self, value: &str) -> Option<(String, &'static str)> {
        let parts = value.split('.').count();
        let claims = match parts {
            5 => self.endpoint.refresh_claims_of(value),
            3 => sts_oauth::js::segment_json(value, 1).ok(),
            _ => None,
        };
        let jti = js::or_empty(claims.as_ref().and_then(|c| c.get("jti")));
        if !jti.is_empty() {
            let how = if parts == 5 {
                "read out of an encrypted refresh token after decrypting it"
            } else {
                "read out of the JWT payload without verifying it"
            };
            return Some((jti, how));
        }
        let held = self.register.get(&realm::current_id(), value).is_some();
        (parts != 5 && (held || self.register.is_revoked(value)))
            .then(|| (value.to_string(), "read as a jti"))
    }

    fn revoke(&self, jti: &str, via: &str) -> bool {
        let realm = realm::current_id();
        self.register.revoke(&realm, jti, via, ADMIN_ACT, now())
    }

    fn revoke_all(&self, via: &str, pick: &dyn Fn(&Json) -> bool) -> usize {
        let realm = realm::current_id();
        self.register
            .revoke_where(&realm, pick, via, ADMIN_ACT, now())
    }

    /// `tokenAction()`.
    #[tracing::instrument(level = "debug", skip(self, body))]
    pub(super) fn act(&self, action: &str, body: &Json) -> Answered {
        let first = |members: &[&str]| -> String {
            let texts = members.iter().map(|m| js::or_empty(body.get(*m)));
            texts
                .map(|text| text.trim().to_string())
                .find(|text| !text.is_empty())
                .unwrap_or_default()
        };
        match action {
            "revoke" | "restore" => {
                self.one_token(action, &first(&["target", "jti", "token"]))
            }
            "revoke-artifact" | "restore-artifact" => {
                self.one_artifact(action, &first(&["artifact", "key"]))
            }
            "revoke-set" | "restore-set" => {
                self.whole_set(action, &first(&["set", "setKey"]))
            }
            "revoke-kind" => self.every_kind(&js::or_empty(body.get("kind"))),
            "revoke-subject" => self.subject(&first(&["subject"])),
            "revoke-user" => self.user(&first(&["user"])),
            "revoke-all" => {
                let via = format!("{BY} (everything)");
                let count = self.revoke_all(&via, &|_| true);
                yes(json!({ "revoked": count, "message": format!(
                    "Revoked {count} token(s) — every access token, ID Token \
                     and refresh token this service has issued and still \
                     remembers."
                ) }))
            }
            other => no(
                codes::STS_ADMIN_0500,
                format!(
                    "Unknown action \"{other}\". The ten are: revoke, \
                     restore, revoke-artifact, restore-artifact, revoke-set, \
                     restore-set, revoke-kind, revoke-subject, revoke-user, \
                     revoke-all."
                ),
            ),
        }
    }

    fn one_token(&self, action: &str, target: &str) -> Answered {
        if target.is_empty() {
            return no(
                codes::STS_ADMIN_0502,
                "Give a jti, or paste the whole token and the jti will be \
                 read out of it.",
            );
        }
        let Some((jti, how)) = self.jti_from(target) else {
            return no(
                codes::STS_ADMIN_1133,
                "That is not a jti this realm knows, nor a token it can read \
                 a jti out of, so nothing was changed. Paste the whole token \
                 as it was issued, or its jti as /admin/tokens lists it.",
            );
        };
        if action == "revoke" {
            let done = match self.revoke(&jti, BY) {
                true => "Revoked ",
                false => "Already revoked: ",
            };
            return yes(json!({ "jti": jti, "message": format!(
                "{done}{jti} ({how}). Introspection now reports it inactive, \
                 UserInfo refuses it, and it will not refresh."
            ) }));
        }
        if self.register.revoked_by_grant(&jti) {
            return no(codes::STS_ADMIN_1132, grant_revoked(&jti));
        }
        let message = if self.register.restore(&realm::current_id(), &jti) {
            format!(
                "The token with jti {jti} is no longer revoked (NON-SPEC — a \
                 real authorization server cannot undo a revocation)."
            )
        } else {
            format!(
                "The token with jti {jti} was not revoked, so nothing \
                 changed."
            )
        };
        yes(json!({ "jti": jti, "message": message }))
    }

    /// The logout page's `restore-token`: the Tokens page's restore, in that
    /// page's words.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn restore_from_logout(&self, body: &Json) -> Answered {
        let target = js::or_empty(body.get("jti"));
        let target = target.trim();
        if target.is_empty() {
            return no(
                codes::STS_ADMIN_0502,
                "Name the token to restore in `jti`.",
            );
        }
        let Some((jti, _)) = self.jti_from(target) else {
            return no(
                codes::STS_ADMIN_1133,
                "That is not a jti this realm knows, nor a token it can read \
                 a jti out of, so nothing was changed. Paste the whole token \
                 as it was issued, or its jti as /admin/tokens lists it.",
            );
        };
        if self.register.revoked_by_grant(&jti) {
            return no(codes::STS_ADMIN_1132, grant_revoked(&jti));
        }
        let done = match self.register.restore(&realm::current_id(), &jti) {
            true => " is no longer revoked.",
            false => " was not revoked, so nothing changed.",
        };
        yes(json!({ "jti": jti, "message": format!(
            "NON-SPEC: the token with jti {jti}{done} No authorization \
             server could offer this — RFC 7009 has no such operation and a \
             resource server may already have cached the refusal."
        ) }))
    }

    /// One assertion, ticket or SVID, by this service's own handle: a
    /// Kerberos ticket has no identifier anybody can quote.
    fn one_artifact(&self, action: &str, handle: &str) -> Answered {
        if handle.is_empty() {
            return no(
                codes::STS_ADMIN_0503,
                "Name the credential in `artifact`, as the `key` on every \
                 row of GET /admin-api/tokens gives it. It is this service's \
                 own handle rather than the protocol's, because a Kerberos \
                 ticket carries no identifier anybody can quote.",
            );
        }
        let Some(row) = self.artifacts.by_key(handle) else {
            return no(
                codes::STS_ADMIN_0504,
                format!(
                    "Nothing here is called \"{handle}\" any more. Either it \
                     was never a credential in this register, or it has been \
                     forgotten to the cap since the page naming it was drawn \
                     — at which point this service has no position on it \
                     left to state."
                ),
            );
        };
        let (kind, id) = (text(&row, "kind"), named(&row));
        if action == "restore-artifact" {
            let message = if self.artifacts.restore(handle) {
                format!(
                    "This service no longer disowns the {kind} {id}. \
                     NON-SPEC, like every restore here."
                )
            } else {
                format!("The {kind} was not revoked, so nothing changed.")
            };
            return yes(json!({ "artifact": handle, "kind": kind,
                               "message": message }));
        }
        let done = match self.artifacts.revoke(handle, BY) {
            true => "Marked revoked: ",
            false => "Already revoked: ",
        };
        let message = format!(
            "{done}{kind} {id}. THE HOLDER HAS NOT BEEN TOLD and cannot be \
             by this action: nothing consults this service when a {kind} is \
             presented, so it goes on working until it expires. What this \
             buys is that a global logout can report it, that CAEP can \
             transmit it to a receiver that subscribed, and that SAML Single \
             Logout can carry it for an assertion issued through a browser \
             profile."
        );
        yes(json!({ "artifact": handle, "kind": kind,
                    "revocationReach": RECORD_ONLY, "message": message }))
    }

    /// One set, its members read again and never taken from the form.
    fn whole_set(&self, action: &str, key: &str) -> Answered {
        if key.is_empty() {
            return no(
                codes::STS_ADMIN_0505,
                "Give a set, as the `setKey` on every row of GET \
                 /admin-api/tokens names it.",
            );
        }
        let Some(set) = self.set_of(key) else {
            return no(
                codes::STS_ADMIN_0506,
                format!(
                    "Nothing here is called \"{key}\" any more. Either it \
                     was never a set, or it has been forgotten to the cap \
                     since the page this button is on was drawn — the \
                     registry holds at most 5000 tokens."
                ),
            );
        };
        let members = set["members"].as_array().cloned().unwrap_or_default();
        let named: Vec<&Json> =
            members.iter().filter(|m| m["revocable"] == true).collect();
        let joined = |rows: &[&Json]| {
            let kinds: Vec<String> =
                rows.iter().map(|m| text(m, "kind")).collect();
            kinds.join(", ")
        };
        let refused = |code, errors: Vec<String>| {
            let mut answer = Answered::refused(code, errors);
            answer.body["setKey"] = json!(key);
            answer
        };
        if named.is_empty() {
            let kinds: Vec<&str> = set["kinds"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Json::as_str)
                .collect();
            return refused(
                codes::STS_ADMIN_0507,
                vec![format!(
                    "Nothing in this set can be revoked. It holds {}, and \
                     none of those carries an identifier to act on — a \
                     signed UserInfo response has no jti, and the WS-Trust \
                     JWT is signed directly rather than through signJwt(). \
                     There is nothing to name in a revocation.",
                    kinds.join(", ")
                )],
            );
        }
        let restores = action == "restore-set";
        let marked = |m: &Json| m["revocationReach"] == RECORD_ONLY;
        // Half an act is not answered: nothing of such a set is restored.
        let kept: Vec<String> = named
            .iter()
            .filter(|m| restores && !marked(m))
            .map(|m| text(m, "jti"))
            .filter(|jti| self.register.revoked_by_grant(jti))
            .collect();
        if !kept.is_empty() {
            let mut errors = vec![format!(
                "Nothing in this set was restored: it holds {} token(s) of a \
                 revoked OAuth grant, which stay revoked.",
                kept.len()
            )];
            errors.extend(kept.iter().map(|jti| grant_revoked(jti)));
            return refused(codes::STS_ADMIN_1132, errors);
        }
        let via = format!("{BY} (the whole set {key})");
        let realm = realm::current_id();
        let (mut changed, mut only) = (0, 0);
        for member in &named {
            let (jti, row) = (text(member, "jti"), text(member, "key"));
            only += usize::from(marked(member));
            let moved = match (marked(member), restores) {
                (true, true) => self.artifacts.restore(&row),
                (true, false) => self.artifacts.revoke(&row, &via),
                (false, true) => self.register.restore(&realm, &jti),
                (false, false) => self.revoke(&jti, &via),
            };
            changed += usize::from(moved);
        }
        let (of, others) = (named.len(), members.len() - named.len());
        let (did, done) = match restores {
            true => ("Restored", "restored"),
            false => ("Revoked", "revoked"),
        };
        let start = if changed > 0 {
            format!("{did} {changed}")
        } else {
            format!("Nothing changed: all {of} were already {done}")
        };
        let mut message = format!(
            "{start} of the {of} revocable credential(s) in this set ({})",
            joined(&named)
        );
        message.push_str(&if others > 0 {
            format!(
                ". The other {others} carry no identifier to act on and were \
                 left alone."
            )
        } else {
            ".".to_string()
        });
        if only > 0 {
            message.push_str(&format!(
                " {only} of them was marked IN THIS SERVICE'S RECORD ONLY — \
                 nothing consults this service when an assertion, a ticket \
                 or an SVID is presented, so those go on working out there \
                 until they expire."
            ));
        }
        let kinds: Vec<&Json> = named.iter().map(|m| &m["kind"]).collect();
        yes(json!({
            "setKey": key, "set": key, "revocable": of,
            "revoked": if restores { 0 } else { changed },
            "restored": if restores { changed } else { 0 },
            "reachedProtocol": of - only, "recordOnly": only,
            "kinds": kinds, "message": message,
        }))
    }

    fn every_kind(&self, kind: &str) -> Answered {
        let tables = &sts_mgmt_api::tables::tables().issued;
        let kinds: Vec<&str> = tables["revocableKinds"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Json::as_str)
            .collect();
        if !kinds.contains(&kind) {
            return no(
                codes::STS_ADMIN_0508,
                format!(
                    "\"{kind}\" is not a kind that can be revoked. The three \
                     are: {}.",
                    kinds.join(", ")
                ),
            );
        }
        let via = format!("{BY} (every {kind})");
        let count = self.revoke_all(&via, &|row| row["kind"] == kind);
        yes(json!({ "revoked": count,
                    "message": format!("Revoked {count} {kind}(s).") }))
    }

    /// Exactly this `sub` or this `username`.
    fn subject(&self, subject: &str) -> Answered {
        if subject.is_empty() {
            return no(codes::STS_ADMIN_0509, "Give a subject or a username.");
        }
        let via = format!("{BY} (everything for {subject})");
        let count = self.revoke_all(&via, &|row| {
            row["sub"] == subject || row["username"] == subject
        });
        yes(json!({ "revoked": count, "message": format!(
            "Revoked {count} token(s) for {subject}."
        ) }))
    }

    /// Every spelling of one identity, as the users page names it.
    fn user(&self, key: &str) -> Answered {
        if key.is_empty() {
            return no(
                codes::STS_ADMIN_0509,
                "Give a user, as the users page names them.",
            );
        }
        let via = format!("{BY} (everything for the user {key})");
        let count = self.revoke_all(&via, &|row| {
            let (name, sub) = (text(row, "username"), text(row, "sub"));
            self.identities.holder_key_of(&name, &sub) == key
        });
        yes(json!({ "revoked": count, "user": key, "message": format!(
            "Revoked {count} token(s) for {key} — every spelling of that \
             identity, not just the one the row showed."
        ) }))
    }
}
