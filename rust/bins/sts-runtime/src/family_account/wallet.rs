// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! ADD TO YOUR WALLET (`portal/portal_wallet.ts`, #589): a pre-authorized
//! Credential Offer the signed-in person makes for their own wallet, the
//! credentials this realm issued them, and taking one back.
//!
//! **THE PERSON IS THE TOKEN'S**, and so is the subject the credentials are
//! filed by: a token whose person and subject do not name each other is
//! refused, since what it would show is somebody else's.
//!
//! The Transaction Code is in the answer of the request that made it, and
//! nowhere else: what is stored is its digest.

use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_mgmt_api::account::{refuse, Asked, Out};
use sts_oid4vc::history::{Copy, Issuance};
use sts_oid4vc::offers::{Grant, Link, Mode};

use super::Account;
use crate::family_oid4vc::wallet::Wallet;

const MODES: [&str; 2] = ["cross-device", "deferred"];
/// `PortalProperties.PER_PAGE`.
const PER_PAGE: usize = 20;

/// `ALG_NOTES`: what an algorithm is, and the document that defines it.
const ALG_NOTES: &[(&str, &str, &str)] = &[
    ("RS256", "RSA PKCS#1 v1.5", "RFC 7518"),
    ("RS384", "RSA PKCS#1 v1.5", "RFC 7518"),
    ("RS512", "RSA PKCS#1 v1.5", "RFC 7518"),
    ("PS256", "RSA-PSS", "RFC 7518"),
    ("PS384", "RSA-PSS", "RFC 7518"),
    ("PS512", "RSA-PSS", "RFC 7518"),
    ("ES256", "ECDSA P-256", "RFC 7518"),
    ("ES384", "ECDSA P-384", "RFC 7518"),
    ("ES512", "ECDSA P-521", "RFC 7518"),
    ("ES256K", "ECDSA secp256k1", "RFC 8812"),
    ("EdDSA", "EdDSA", "RFC 8037"),
    ("ML-DSA-44", "post-quantum", "RFC 9964"),
    ("ML-DSA-65", "post-quantum", "RFC 9964"),
    ("ML-DSA-87", "post-quantum", "RFC 9964"),
    ("SLH-DSA-SHA2-128s", "post-quantum", SPHINCS),
    ("SLH-DSA-SHAKE-128s", "post-quantum", SPHINCS),
    ("ML-DSA-44-ES256", COMPOSITE, COMPOSITE_DRAFT),
    ("ML-DSA-65-ES256", COMPOSITE, COMPOSITE_DRAFT),
    ("ML-DSA-65-ES384", COMPOSITE, COMPOSITE_DRAFT),
    ("ML-DSA-87-ES384", COMPOSITE, COMPOSITE_DRAFT),
    ("ML-DSA-44-Ed25519", COMPOSITE, COMPOSITE_DRAFT),
    ("ML-DSA-65-Ed25519", COMPOSITE, COMPOSITE_DRAFT),
    ("ML-DSA-87-Ed448", COMPOSITE, COMPOSITE_DRAFT),
    (
        "bbs-2023",
        "BBS, selective disclosure",
        "W3C Data Integrity BBS Cryptosuites v1.0",
    ),
    ("-7", "COSE ES256", "RFC 9053"),
    ("-9", "COSE ESP256", "RFC 9864"),
];
const SPHINCS: &str = "draft-ietf-cose-sphincs-plus";
const COMPOSITE: &str = "composite post-quantum";
const COMPOSITE_DRAFT: &str = "draft-ietf-jose-pq-composite-sigs";

fn at(ms: i64) -> String {
    if ms > 0 {
        sts_oid4vc::js::iso(ms)
    } else {
        String::new()
    }
}

fn algorithm(alg: &str) -> Json {
    let note = ALG_NOTES.iter().find(|(name, _, _)| *name == alg);
    let (what, spec) = note.map_or(("", ""), |(_, what, spec)| (*what, *spec));
    json!({ "alg": alg, "what": what, "spec": spec })
}

fn copy(one: &Copy, i: usize, of: usize) -> Json {
    let held = &one.held;
    json!({ "id": one.id, "position": i + 1, "of": of,
            "issuedAt": at(held.issued_at),
            "expiresAt": at(held.expires_at), "status": one.status,
            "removable": one.removable(), "removedAt": at(held.removed_at),
            "walletEvent": held.wallet_event,
            "walletEventAt": at(held.wallet_event_at),
            "keyThumbprint": one.key_thumbprint,
            "holderDid": held.holder_did, "statusIndex": held.status_key })
}

fn issuance(one: &Issuance, names: &Map<String, Json>) -> Json {
    let of = one.copies.len();
    let name = names.get(&one.config_id).and_then(Json::as_str).unwrap_or(
        match one.config_id.as_str() {
            "" => &one.format,
            id => id,
        },
    );
    json!({ "id": one.id, "configurationId": one.config_id, "name": name,
            "format": one.format, "issuedAt": at(one.issued_at),
            "expiresAt": at(one.expires_at), "status": one.status,
            "counts": one.counts,
            "removable": one.copies.iter().any(Copy::removable),
            "removedAt": at(one.removed_at),
            "walletEvent": one.wallet_event,
            "walletEventAt": at(one.wallet_event_at),
            "copies": one.copies.iter().enumerate()
                .map(|(i, c)| copy(c, i, of)).collect::<Vec<_>>() })
}

fn link(one: &Link) -> Json {
    json!({ "offerUri": one.offer_uri, "walletUrl": one.wallet_url })
}

impl Account {
    fn wallet(&self) -> Option<&Wallet> {
        self.shared.wallet.get().map(|held| held.as_ref())
    }

    /// `subjectDisagreement()`: why the token's subject and person do not
    /// name each other, or ''.
    fn disagreement(&self, asked: &Asked<'_>) -> String {
        let people = &self.shared.deps.oauth.tokens.people;
        if !people.has_subject_resolver() {
            return String::new();
        }
        let sub = asked.caller.map_or("", |c| c.sub.as_str());
        let who = asked.who();
        if sub.is_empty() {
            return "Your sign-in names no subject, and the credentials this \
                    realm issued are filed by subject. Sign out and sign in \
                    again."
                .into();
        }
        let named = people.name_for_subject(sub).unwrap_or_default();
        let own = people.user_for(who)["sub"]
            .as_str()
            .unwrap_or("")
            .to_lowercase();
        if (!named.is_empty() && named == who)
            || (!own.is_empty() && own == sub.to_lowercase())
        {
            return String::new();
        }
        let whose = if named.is_empty() {
            "is no entry's in this realm's directory".to_string()
        } else {
            format!("is {}'s", json!(named))
        };
        format!(
            "Your sign-in names {} and the subject {}, which {whose}, so the \
             credentials it would show are not yours. Sign out and sign in \
             again.",
            json!(who),
            json!(sub)
        )
    }

    fn refuse_disagreement(
        &self,
        asked: &Asked<'_>,
        action: &str,
    ) -> Option<Out> {
        let why = self.disagreement(asked);
        if why.is_empty() {
            return None;
        }
        self.record(
            asked,
            json!({
                "category": "protocol", "action": action,
                "errorCode": codes::STS_PORTAL_0617.as_str(),
                "target": asked.who(), "outcome": "failure",
                "summary": "was refused on /portal/wallet: the token's \
                            subject and person do not name each other",
                "detail": { "sub": asked.caller.map(|c| &c.sub),
                            "errors": [why] },
            }),
        );
        Some(refuse(403, codes::STS_PORTAL_0617, why, json!({})))
    }

    fn wallet_off(&self) -> Option<Out> {
        self.off("oid4vci.enabled").then(|| {
            let why = "Add to your wallet is turned off (oid4vci.enabled).";
            refuse(403, codes::STS_PORTAL_0639, why.into(), json!({}))
        })
    }

    /// `PortalWallet.view()`.
    fn wallet_view(&self, wallet: &Wallet, asked: &Asked<'_>) -> Json {
        let settings = &self.shared.deps.settings;
        let mut names = Map::new();
        let mut rows = Vec::new();
        for one in &sts_oid4vc::configs::CONFIGS {
            let name = sts_oid4vc::issuer_metadata::title_of(one);
            names.insert(one.id.to_string(), json!(name));
            let algs = wallet.signing_algs(one.id);
            rows.push(json!({
                "id": one.id, "format": one.format.as_str(), "name": name,
                "issuerDid": one.issuer_did,
                "signingAlgs":
                    algs.iter().map(|a| algorithm(a)).collect::<Vec<_>>(),
                "defaultSigningAlg": algs.first().map_or("", String::as_str),
            }));
        }
        let sub = asked.caller.map_or("", |c| c.sub.as_str());
        let all = wallet.issued(|register| register.issuances_of(sub));
        let pages = all.len().div_ceil(PER_PAGE).max(1);
        // In the query of the view, and in the body of an act.
        let wanted = [asked.query.get("page"), asked.body.get("page")];
        let wanted = wanted.into_iter().flatten().find_map(|page| {
            page.as_u64()
                .or_else(|| page.as_str().and_then(|p| p.parse().ok()))
        });
        let page = (wanted.unwrap_or(1).max(1) as usize).min(pages);
        let issued: Vec<Json> = all
            .iter()
            .skip((page - 1) * PER_PAGE)
            .take(PER_PAGE)
            .map(|one| issuance(one, &names))
            .collect();
        json!({ "configurations": rows, "modes": MODES,
                "lifetimeSeconds": (wallet.ttl_ms() + 500) / 1000,
                "wallet": wallet.url(),
                "batchSize":
                    settings.value_of("oid4vci.batchSize").as_int().max(1),
                "issued": issued,
                "paging": { "page": page, "pages": pages, "per": PER_PAGE,
                            "total": all.len() },
                "enabled": !self.off("oid4vci.enabled") })
    }

    /// `GET /account-api/credentials/offerable`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn offerable(&self, asked: &Asked<'_>) -> Option<Out> {
        let wallet = self.wallet()?;
        if let Some(no) = self.refuse_disagreement(asked, "portal.vc.view") {
            return Some(no);
        }
        Some(Out::ok(self.wallet_view(wallet, asked)))
    }

    /// `POST /account-api/credentials/remove`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn remove_credential(&self, asked: &Asked<'_>) -> Option<Out> {
        let wallet = self.wallet()?;
        let no = self
            .wallet_off()
            .or_else(|| self.refuse_disagreement(asked, "portal.vc.remove"));
        if no.is_some() {
            return no;
        }
        let who = asked.who();
        let id = asked.said("id");
        let via = format!("{who} on /portal/wallet");
        let sub = asked.caller.map_or("", |c| c.sub.as_str());
        let done = wallet.issued(|register| register.remove_of(sub, &id, &via));
        let Some(done) = done else {
            let why = if sub.is_empty() {
                "Your sign-in names no subject this service issues \
                 credentials to."
            } else {
                "You have no credential with that id. The list on \
                 /portal/wallet shows the ones this service still records \
                 for you."
            };
            self.record(
                asked,
                json!({
                    "category": "protocol", "action": "portal.vc.remove",
                    "errorCode": codes::STS_PORTAL_0591.as_str(),
                    "target": who, "outcome": "failure",
                    "summary": "could not remove a credential this realm \
                                issued them, on /portal/wallet",
                    "detail": { "id": id, "errors": [why] },
                }),
            );
            let view = json!({ "view": self.wallet_view(wallet, asked) });
            let code = codes::STS_PORTAL_0591;
            return Some(refuse(400, code, why.into(), view));
        };
        let every = done.scope == "issuance" && done.copies > 1;
        self.record(
            asked,
            json!({
                "category": "protocol", "action": "portal.vc.remove",
                "target": who,
                "summary": format!(
                    "{}{} a credential this realm issued them, on \
                     /portal/wallet",
                    if done.already { "asked again to remove" }
                    else { "removed" },
                    if every { " every copy of" } else { "" }
                ),
                "detail": { "id": id, "scope": done.scope,
                            "removed": done.removed, "copies": done.copies },
            }),
        );
        if !done.already {
            let copies = match done.removed {
                1 => "a ".to_string(),
                n => format!("{n} copies of a "),
            };
            let what = &done.what;
            self.changed(
                who,
                json!({
                    "credentialType": "verifiable-credential",
                    "changeType": "revoke", "friendlyName": what, "via": via,
                    "reasonAdmin": format!(
                        "{who} removed {copies}{what} credential this realm \
                         issued them ({via})."
                    ),
                    "reasonUser": "You removed a credential this service \
                                   issued to your wallet.",
                }),
            );
        }
        let said = match (done.scope, every) {
            ("copy", _) => "portalWallet.doneRemovedCopy",
            (_, true) => "portalWallet.doneRemovedAll",
            _ => "portalWallet.doneRemoved",
        };
        Some(Out::ok(json!({
            "ok": true, "message": self.said(who, said),
            "scope": done.scope, "removed": done.removed,
            "view": self.wallet_view(wallet, asked),
        })))
    }

    /// `POST /account-api/credentials/offers`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn offer_credential(&self, asked: &Asked<'_>) -> Option<Out> {
        let wallet = self.wallet()?;
        let no = self
            .wallet_off()
            .or_else(|| self.refuse_disagreement(asked, "portal.vc.offer"));
        if no.is_some() {
            return no;
        }
        let who = asked.who();
        let id = asked.said("configuration");
        let named = asked.said("mode");
        let alg = asked.said("signingAlg");
        let some = |text: &str| (!text.is_empty()).then(|| text.to_string());
        let session = asked.caller.map_or("", |c| c.session_id.as_str());
        let note = |no: Option<(ErrorCode, &str)>| {
            let did = if no.is_none() { "made" } else { "was refused" };
            let mut row = json!({
                "category": "protocol", "action": "portal.vc.offer",
                "target": who,
                "summary": format!(
                    "{did} a {named} Credential Offer of {id} for their own \
                     wallet on /portal/wallet"
                ),
                "detail": { "configuration": id, "mode": named,
                            "signingAlg": some(&alg),
                            "sessionId": some(session) },
            });
            if let Some((code, why)) = no {
                row["errorCode"] = json!(code.as_str());
                row["outcome"] = json!("failure");
                row["detail"]["errors"] = json!([why]);
            }
            self.record(asked, row);
        };
        let refused = |status: u16, code: ErrorCode, why: String| {
            note(Some((code, &why)));
            let view = json!({ "view": self.wallet_view(wallet, asked) });
            Some(refuse(status, code, why, view))
        };
        let allowed = wallet.signing_algs(&id);
        if !alg.is_empty() && !allowed.is_empty() && !allowed.contains(&alg) {
            let why = format!(
                "{id} credentials are not signed with \"{alg}\". Choose one \
                 of: {}.",
                allowed.join(", ")
            );
            return refused(400, codes::STS_PORTAL_0592, why);
        }
        if sts_oid4vc::configs::config(&id).is_none() {
            let why = format!(
                "This issuer offers no credential configuration \"{id}\". \
                 GET /account-api/credentials/offerable lists the ones it \
                 does."
            );
            return refused(400, codes::STS_PORTAL_0589, why);
        }
        // The sign-on session the token was issued on: the offer is made on
        // its strength, and is discarded with it.
        let sign_on = asked.caller.and_then(|c| c.sign_on.as_ref());
        let signed_in = sign_on.filter(|s| {
            !s["user"].is_null() && s["authenticated"] != json!(false)
        });
        let Some(sign_on) = signed_in else {
            let why = format!(
                "A pre-authorized Credential Offer is made on the strength \
                 of the sign-in you are using, and this service no longer \
                 knows which sign-in that is{}. Sign in again and ask once \
                 more.",
                if sign_on.is_some() {
                    " — it continued without signing in"
                } else {
                    ""
                }
            );
            return refused(403, codes::STS_PORTAL_0590, why);
        };
        let mode = if named == "deferred" {
            Mode::Deferred
        } else {
            Mode::CrossDevice
        };
        let sid = sign_on["id"].as_str().unwrap_or("");
        let deps = &self.shared.deps;
        if !sid.is_empty() {
            deps.sessions.note_presented(sid, "OpenID4VCI", None, "");
        }
        let mut user = deps.oauth.tokens.people.user_for(who);
        if let Some(sub) = asked.caller.map(|c| &c.sub) {
            if !sub.is_empty() {
                user["sub"] = json!(sub);
            }
        }
        // The configured algorithm is not recorded as a choice, so that a
        // change of it before the offer is redeemed applies.
        let default = allowed.first().cloned().unwrap_or_default();
        let chosen = if alg == default { "" } else { &alg };
        let made = match wallet.make(asked.base, &id, mode, user, chosen, sid) {
            Ok(made) => made,
            Err(e) => {
                tracing::error!(
                    "{}portal: a Credential Offer could not be made for \
                     {who}: {e}",
                    sts_core::log::tag(codes::STS_ACCOUNT_0019)
                );
                let why = "That could not be done: the service failed.";
                return refused(500, codes::STS_ACCOUNT_0019, why.into());
            }
        };
        let tx_code = match &made.built.grant {
            Grant::PreAuthorized { tx_code, .. } => tx_code.as_str(),
            Grant::AuthorizationCode { .. } => "",
        };
        let by_reference = made.by_reference.as_ref().map(|(one, uri)| {
            let mut out = link(one);
            out["credentialOfferUri"] = json!(uri);
            out
        });
        let offer = json!({
            "configurationId": id,
            "signingAlg": if alg.is_empty() { &default } else { &alg },
            "mode": named, "credentialOffer": made.built.offer,
            "txCode": tx_code, "expiresAt": at(made.built.expires_ms),
            "byValue": link(&made.by_value), "byReference": by_reference,
        });
        note(None);
        let mut view = self.wallet_view(wallet, asked);
        view["offer"] = offer.clone();
        Some(Out::ok(json!({
            "ok": true, "message": self.said(who, "portalWallet.doneOffered"),
            "offer": offer, "view": view,
        })))
    }
}
