// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A REMOTE PEP'S OWN AUTHZEN DOOR ANSWERS WITH
//! (`xacml.ts`'s `authzenCatalogue()` and `authzenCallers()`,
//! `authzen_caller.ts`'s `edgeCallers()`): the attribute catalogue, and the
//! callers this realm admits, each by the certificates it holds. A PEP maps
//! and admits with exactly these or not at all.

use std::collections::BTreeMap;

use serde_json::{json, Value as Json};
use sts_authzen::caller::{Caller, Door, Who, API_OBJECT, AUTHZEN_ROLE};
use sts_authzen::catalogue;
use sts_authzen::exchange::TOKEN_TYPES;
use sts_authzen::service::{World, EVALUATIONS_PATH, EVALUATION_PATH};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm;
use sts_crypto::content_hash::sha256_hex;
use sts_crypto::jws_alg::Hash;
use sts_enroll::holder_certificates::Kind;
use sts_store::codec::certificate_der_of;

use super::Authzen;
use crate::admin_api::authzen::{by_dn, Located, Members};
use crate::family_xacml::caller::Caller as Certified;

/// How many members of the callers' group are read, and how many
/// certificates of each.
const MAX_MEMBERS: usize = 500;
const MAX_CERTIFICATES: usize = 64;

/// A document, and the token it is known by.
pub(crate) struct Edge {
    pub token: String,
    pub body: Json,
}

/// The certificates one member holds.
#[derive(Default)]
struct Held {
    /// The DER, its fingerprint, and whether the entry stores it or this
    /// realm issued it.
    certificates: Vec<(Vec<u8>, String, &'static str)>,
    unreadable: usize,
    is_cut: bool,
}

impl Held {
    fn add(&mut self, text: &str, source: &'static str) {
        let Some(der) = certificate_der_of(text) else {
            self.unreadable += 1;
            return;
        };
        let sha256 = sha256_hex(&der);
        if self.certificates.iter().any(|(_, held, _)| *held == sha256) {
            return;
        }
        if self.certificates.len() >= MAX_CERTIFICATES {
            self.is_cut = true;
            return;
        }
        self.certificates.push((der, sha256, source));
    }
}

fn token_of(sent: &Json) -> String {
    sts_crypto::b64::encode(&Hash::Sha256.digest(sent.to_string().as_bytes()))
}

// `{syncToken, ...sent, note}`, in that order.
fn document(sent: Json, note: &str) -> Edge {
    let token = token_of(&sent);
    let mut body = json!({ "syncToken": token });
    if let (Some(body), Json::Object(sent)) = (body.as_object_mut(), sent) {
        body.extend(sent);
        body.insert("note".into(), json!(note));
    }
    Edge { token, body }
}

impl Authzen {
    /// `authzenCatalogue()`; `None` where which applications decide by a
    /// policy of their own cannot be read. The edge would decide those from
    /// the root.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn edge_catalogue(&self) -> Option<Edge> {
        self.shared.door.read(|_, _| ()).or_else(|| {
            tracing::error!(
                "{}authzen: this realm has no directory, so the catalogue is \
                 not sent.",
                tag(codes::STS_FGA_0108)
            );
            None
        })?;
        let apps = &self.shared.registers.apps;
        let is_there = apps.get(API_OBJECT).is_some();
        let (rows, problems) = catalogue::rows_of(&World::catalogue(self));
        if !problems.is_empty() {
            tracing::warn!(
                "{}authzen: the catalogue a remote PEP pulled left out {} \
                 value(s) of authzenAttribute that are not rows; the edge \
                 maps those properties as undeclared, as this service does.",
                tag(codes::STS_AUTHZEN_0060),
                problems.len()
            );
        }
        let rows: Vec<Json> = rows
            .iter()
            .filter_map(|row| serde_json::from_str(&row.stored()).ok())
            .collect();
        let held = World::settings(self);
        let types = apps.access_types();
        let mut detail_types: Vec<&String> = types.keys().collect();
        detail_types.sort();
        let mut token_types = TOKEN_TYPES;
        token_types.sort_unstable();
        let is_enabled = is_there
            && self.is_on("authzen.enabled")
            && self.is_on("xacml.enabled");
        Some(document(
            json!({
                "realm": realm::current_id(),
                "apiObject": is_there.then_some(API_OBJECT),
                "rows": rows,
                "leftOut": problems.len(),
                "settings": {
                    "enabled": is_enabled,
                    "resolveSubjectTypes": held.resolve_subject_types,
                    "batchEnabled": self.is_on("authzen.batchEnabled"),
                    "maxEvaluations": held.max_evaluations,
                    "maxBodyBytes": held.max_body_bytes,
                    "returnReasons": held.return_reasons,
                    "obligationsProfile": held.obligations_profile,
                    "tokenExchange": held.token_exchange,
                    "tokenExchangeDetailTypes": detail_types,
                    "tokenExchangeTokenTypes": token_types,
                },
                "fgaApplications": apps.applications_enforcing_fga(),
            }),
            "The AuthZEN attribute catalogue of this realm: the rows of \
             authzenAttribute on sts-authzen-api, read as this service reads \
             them for POST /access/v1/evaluation, and the settings that \
             change the mapping or the answer, including which tuples the \
             token-exchange binding answers. An edge PDP maps a request with \
             exactly these, or not at all. fgaApplications names the \
             applications that enforce fine-grained authorization: an \
             evaluation about one of them is decided by this service alone, \
             so an edge PDP forwards it here.",
        ))
    }

    // `edgeCertificatesOf()`: what the entry stores, and what this realm
    // issued to it and has not revoked.
    fn certificates_of(&self, one: &Located) -> Held {
        let mut out = Held::default();
        for name in ["usercertificate;binary", "usercertificate"] {
            for value in one.attributes.get(name).into_iter().flatten() {
                out.add(value, "stored");
            }
        }
        let kind = match one.kind {
            "application" => Kind::Application,
            _ => Kind::Person,
        };
        for pem in self.shared.deps.trust.active_for(kind, &one.name) {
            out.add(&pem, "issued");
        }
        out
    }

    /// `authzenCallers()` over `edgeCallers()`: each caller by the name a
    /// policy sees, with the fingerprints of the certificates that would be
    /// taken for it here.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn edge_callers(&self) -> Edge {
        let door = Door::of(&self.text("authzen.callerAuthentication"));
        let group = self.text("roles.authzenPepGroup");
        let apps = by_dn(&self.shared.registers.apps);
        let read = self
            .shared
            .door
            .read(|tree, r| Members::of(tree, r, &group, &apps, MAX_MEMBERS));
        let read = read.unwrap_or_default();
        let mut is_truncated = read.total > MAX_MEMBERS;
        let (mut unreadable, mut unnamed, mut not_admitted) = (0, 0, 0);
        // By the name's lower case, which is the order they are sent in.
        type Named = (String, BTreeMap<String, &'static str>);
        let mut named: BTreeMap<String, Named> = BTreeMap::new();
        let mine: &[Located] = match door {
            Door::Mtls => &read.candidates,
            _ => &[],
        };
        for one in mine {
            let held = self.certificates_of(one);
            is_truncated |= held.is_cut;
            unreadable += held.unreadable;
            for (der, sha256, source) in held.certificates {
                let trust = &self.shared.deps.trust;
                let Some(peer) = trust.held_by_an_entry(&der) else {
                    unreadable += 1;
                    continue;
                };
                let who = Certified::holding(&self.shared, &peer);
                if !who.is_verified() || who.dn.is_empty() {
                    unnamed += 1;
                    continue;
                }
                let (_, all) = named
                    .entry(who.dn.to_lowercase())
                    .or_insert_with(|| (who.dn.clone(), BTreeMap::new()));
                all.entry(sha256).or_insert(source);
            }
        }
        let prefix = self.shared.deps.registry.current_prefix();
        let mut callers = Vec::new();
        for (dn, certificates) in named.into_values() {
            let caller = Caller {
                who: Who::Entry { dn: dn.clone() },
                door: "mtls",
                iss: String::new(),
                act: None,
                embedded_in: None,
            };
            let roles = self.roles_of(&caller);
            let endpoints: Vec<&str> = [EVALUATION_PATH, EVALUATIONS_PATH]
                .into_iter()
                .filter(|path| {
                    let path = format!("{prefix}{path}");
                    self.admission(&caller, &roles, "POST", &path).is_ok()
                })
                .filter_map(|path| path.rsplit('/').next())
                .collect();
            if endpoints.is_empty() {
                not_admitted += 1;
                continue;
            }
            let certificates: Vec<Json> = certificates
                .iter()
                .map(|(sha256, source)| {
                    json!({ "sha256": sha256, "source": source })
                })
                .collect();
            callers.push(json!({
                "name": dn, "certificates": certificates,
                "applications": Authzen::scope_of(self, &caller),
                "endpoints": endpoints,
            }));
        }
        if is_truncated {
            tracing::warn!(
                "{}authzen: the caller list a remote PEP pulled was cut: the \
                 group \"{group}\" has {} member(s) and at most {MAX_MEMBERS} \
                 are read, each with at most {MAX_CERTIFICATES} \
                 certificates. A caller past the cut is refused at the edge \
                 and still answered here.",
                tag(codes::STS_AUTHZEN_0061),
                read.total
            );
        }
        if unreadable > 0 {
            tracing::warn!(
                "{}authzen: {unreadable} certificate(s) held by members of \
                 \"{group}\" could not be read for the caller list a remote \
                 PEP pulled, and were left out.",
                tag(codes::STS_AUTHZEN_0062)
            );
        }
        let sent = json!({
            "realm": realm::current_id(),
            "door": door.name(),
            "role": AUTHZEN_ROLE,
            "group": group,
            "callers": callers,
            "truncated": is_truncated,
            "counts": {
                "members": read.total, "read": read.candidates.len(),
                "unlocated": read.unlocated.len(), "unnamed": unnamed,
                "notAdmitted": not_admitted, "unreadable": unreadable,
            },
        });
        let note = match door {
            Door::Mtls => {
                "The callers this realm admits to its AuthZEN API now: each \
                 the name a policy sees as urn:sts:xacml:authzen:caller, the \
                 SHA-256 of the DER of every certificate this service would \
                 resolve to it, its application scope, and the endpoints the \
                 access-control policy admits it to. An edge PDP admits by \
                 exactly these."
                    .to_string()
            }
            _ => format!(
                "This realm's callers authenticate by {} \
                 (authzen.callerAuthentication), which a certificate alone \
                 does not meet, so no caller is listed and an edge PDP admits \
                 nobody.",
                door.name()
            ),
        };
        document(sent, &note)
    }
}
