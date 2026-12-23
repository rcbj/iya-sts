// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A PERSON'S OWN KEYS (`portal/account_signing_key.ts`, #568): the key
//! pairs that sign assertions about them for the two assertion grants, and
//! the TLS client certificates they are somebody with at a handshake.
//!
//! **THE PRIVATE KEY IS IN THE ANSWER OF THE REQUEST THAT MADE IT**, as a
//! file, and nowhere else: neither the entry, the register, the audit row
//! nor a log line has it.
//!
//! What a certificate is refused for is asked by `sts-enroll`, the same
//! rules the console's acts meet; here is whose it is (the token's person),
//! the limit on how often, and what the page is told.
//!
//! NOT PORTED: the custom listeners (#1210), so the sign-in address is this
//! request's own.

use base64::Engine as _;
use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_credentials::limits::Limit;
use sts_enroll::assertion_keys::{
    label_problem, Asked as KeyAsked, By, KeysRefused, Profile,
    REVOCATION_REASONS,
};
use sts_enroll::holder_certificates::{
    Asked as CertificateAsked, HolderCertificates, Kind, Refused,
};
use sts_enroll::wiring::Families;
use sts_mgmt_api::account::{refuse, AccountPorts as _, Asked, Out};
use tokio::runtime::Handle;

use super::secrets::detail;
use super::Account;

/// By the person's own hand.
const BY: By<'static> = By {
    initiating: "user",
    via: "portal",
};

/// `SIGNING_KEY_PROFILES`.
const PROFILES: [(&str, &str); 2] = [
    ("jwt", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
    ("saml", "urn:ietf:params:oauth:grant-type:saml2-bearer"),
];

type Refusing<'a> = &'a dyn Fn(u16, ErrorCode, String) -> Out;

fn text(one: &Json, name: &str) -> String {
    one[name].as_str().unwrap_or_default().to_string()
}

/// The members of a record the page draws, as text.
fn drawn(one: &Json, names: &[&str]) -> Json {
    let member = |name: &&str| (name.to_string(), json!(text(one, name)));
    Json::Object(names.iter().map(member).collect())
}

/// `pemFile()`.
fn pem_file(name: &str, pem: &str) -> Json {
    let base64 = base64::engine::general_purpose::STANDARD.encode(pem);
    json!({ "name": name, "mime": "application/x-pem-file",
            "base64": base64 })
}

/// `<person>[-label]-<profile>-signing`, in characters a file name takes.
fn file_stem(username: &str, label: &str, profile: &str) -> String {
    let whole = match label {
        "" => username.to_string(),
        label => format!("{username}-{label}"),
    };
    let mut out = String::new();
    for c in whole.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
            out.push(c);
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let stem = match out.trim_matches('-') {
        "" => "person",
        stem => stem,
    };
    format!("{stem}-{profile}-signing")
}

fn first(errors: Vec<String>, otherwise: &str) -> String {
    let said = errors.into_iter().next();
    said.unwrap_or_else(|| otherwise.to_string())
}

impl Account {
    /// The keys and the certificates, once the authority's servers are made.
    fn holders(&self) -> Option<&Families> {
        self.shared.deps.trust.families().map(|all| &**all)
    }

    /// `pki.personSelfService`: whether people issue their own.
    fn issue_their_own(&self) -> bool {
        !self.off("pki.personSelfService")
    }

    /// `keyAlgChoicesFor()`: a JWT assertion signed with a post-quantum key
    /// is refused where the realm signs nothing with one.
    fn key_choices(&self, all: &Families, purpose: &str) -> Vec<Json> {
        let post_quantum = !self.off("keys.postQuantumSigning");
        all.core
            .authority()
            .signing_key_choices(purpose)
            .into_iter()
            .filter(|one| {
                purpose != "jwt" || one.family == "classical" || post_quantum
            })
            .map(|one| {
                let name = one.label.strip_suffix(" (composite)");
                json!({ "id": one.id, "name": name.unwrap_or(&one.label),
                        "family": one.family })
            })
            .collect()
    }

    /// One profile's key pairs, and what another may be made with.
    fn profile_view(
        &self,
        all: &Families,
        who: &str,
        (id, grant): (&str, &str),
    ) -> Json {
        let keys = &all.assertion_keys;
        let held = Profile::named(id).and_then(|p| keys.held_by(who, p));
        let mut rows = Vec::new();
        for one in held.iter().flat_map(|h| &h.keys) {
            let mut row = drawn(
                one,
                &[
                    "label",
                    "source",
                    "serialHex",
                    "keyAlg",
                    "notAfter",
                    "expiresAt",
                    "state",
                    "reason",
                    "revokedAt",
                ],
            );
            row["handle"] = json!(text(one, "id"));
            row["certificate"] = json!(text(one, "certificatePem"));
            rows.push(row);
        }
        let valid = rows.iter().filter(|r| r["state"] == "valid").count();
        let choices = self.key_choices(all, id);
        let ids: Vec<&Json> = choices.iter().map(|one| &one["id"]).collect();
        json!({
            "id": id, "rfc": Profile::named(id).map(|p| p.rfc),
            "grantType": grant,
            "held": { "keys": rows, "valid": valid,
                      "issuers": held.as_ref().map(|h| &h.issuers[..])
                          .unwrap_or_default() },
            "keyAlgs": ids, "keyAlgChoices": choices,
            "defaultKeyAlg":
                all.core.authority().default_signing_key(id),
            "atCap": keys.max_per_person() > 0
                && held.is_some_and(|h| h.at_cap),
        })
    }

    /// `tlsClient.report()` and the certificates of this person.
    fn tls_view(&self, all: &Families, asked: &Asked<'_>) -> Json {
        let on = !self.off("tls.trustIssuedClientCertificates");
        let root = all.core.authority().has_root();
        let note = if !on {
            "tls.trustIssuedClientCertificates is off, so the TLS listeners \
             do not trust this service's Root and a certificate issued on \
             the user portal verifies only where somebody added that Root \
             at /admin/tls/trust."
        } else if root {
            "The TLS listeners trust this service's Root for client \
             certificates, and a chain through it is an identity only when \
             the leaf came from a realm's TLS client Issuing CA with \
             clientAuth; every other key pair this service issued is \
             refused as one."
        } else {
            "This process has no Root CA yet, so there is nothing to trust."
        };
        let tls = &all.tls_client;
        let held = tls.list(Kind::Person, asked.who());
        let rows = held.iter().map(|one| {
            drawn(
                one,
                &[
                    "label",
                    "serialHex",
                    "keyAlg",
                    "notAfter",
                    "state",
                    "reason",
                    "revokedAt",
                ],
            )
        });
        json!({
            "signIn": format!(
                "{}/tls/sign-in",
                asked.base.trim_end_matches('/')
            ),
            "trusted": on && root, "note": note,
            "maxPerPerson": tls.max(Kind::Person),
            "keyAlgs": tls.key_algorithms(),
            "defaultKeyAlg": tls.default_key_alg(),
            "held": rows.collect::<Vec<_>>(),
        })
    }

    fn signing_keys_view(
        &self,
        all: &Families,
        asked: &Asked<'_>,
        fresh: Json,
    ) -> Json {
        let who = asked.who();
        let profiles = PROFILES.map(|one| self.profile_view(all, who, one));
        let holds = |one: &Json| one["held"]["valid"] != json!(0);
        let scope = sts_core::realm::current_id();
        json!({
            "username": who,
            "entry": all.assertion_keys.entry_exists(who),
            "holdsAny": profiles.iter().any(holds),
            "offered": self.issue_their_own(),
            "issuable": all.core.authority().has_chain(&scope),
            "tokenEndpoint": format!("{}/oauth2/token", asked.base),
            "maxPerPerson": all.assertion_keys.max_per_person(),
            "reasons": REVOCATION_REASONS,
            "profiles": profiles,
            "tls": self.tls_view(all, asked),
            "fresh": fresh,
        })
    }

    /// `GET /account-api/signing-key`. `None` before the authority is built.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn signing_keys(&self, asked: &Asked<'_>) -> Option<Out> {
        let all = self.holders()?;
        Some(Out::ok(self.signing_keys_view(all, asked, Json::Null)))
    }

    /// `POST /account-api/signing-key`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn change_signing_keys(&self, asked: &Asked<'_>) -> Option<Out> {
        let all = self.holders()?;
        let refused = |status: u16, code: ErrorCode, why: String| {
            let view = self.signing_keys_view(all, asked, Json::Null);
            refuse(status, code, why, json!({ "view": view }))
        };
        Some(match asked.said("action").as_str() {
            "generate" => self.make_key_pair(all, asked, &refused),
            "revoke" => self.revoke_key_pair(all, asked, &refused),
            "generate-tls-client" => {
                self.make_certificate(all, asked, &refused)
            }
            "revoke-tls-client" => {
                self.revoke_certificate(all, asked, &refused)
            }
            _ => refused(
                400,
                codes::STS_PORTAL_0026,
                "Nothing was asked for.".into(),
            ),
        })
    }

    /// Whether this person and this address may make another yet.
    fn may_make(
        &self,
        asked: &Asked<'_>,
        refused: Refusing<'_>,
    ) -> Result<(), Out> {
        let deps = &self.shared.deps;
        let most =
            |key: &str| Some(deps.settings.value_of(key).as_int() as f64);
        let limit = Limit {
            identity: most("pki.personSelfServicePerIdentity"),
            address: most("pki.personSelfServicePerAddress"),
        };
        let realm = asked.caller.map_or("", |caller| caller.realm.as_str());
        let door = format!("portal-signing-key@{realm}");
        let allowed = Handle::current().block_on(deps.limits.attempt_shared(
            &door,
            asked.address,
            asked.who(),
            &limit,
        ));
        if allowed.ok() {
            return Ok(());
        }
        let code = allowed.code.unwrap_or(codes::STS_PORTAL_0020);
        Err(refused(429, code, detail(&allowed)))
    }

    /// A key pair for one of the two assertion grants.
    fn make_key_pair(
        &self,
        all: &Families,
        asked: &Asked<'_>,
        refused: Refusing<'_>,
    ) -> Out {
        let who = asked.who();
        let keys = &all.assertion_keys;
        if !self.issue_their_own() {
            let why = "This service does not let people issue their own \
                       signing keys. An administrator can issue one to you.";
            return refused(403, codes::STS_PORTAL_0028, why.into());
        }
        let Some(profile) = Profile::named(&asked.said("purpose")) else {
            let why = "Nothing was asked for.";
            return refused(400, codes::STS_PORTAL_0026, why.into());
        };
        let label = asked.said("label").trim().to_string();
        if let Some(why) = label_problem(&label) {
            return refused(400, codes::STS_PKI_0225, why.into());
        }
        let alg = asked.said("key_alg").trim().to_string();
        let choices = self.key_choices(all, profile.id);
        if !alg.is_empty() && choices.iter().all(|one| one["id"] != alg) {
            let why = format!(
                "\"{alg}\" is not a key algorithm this {} signing key may be \
                 issued with here. Choose one the form offers, or leave it \
                 empty for the certificate authority's.",
                profile.rfc
            );
            return refused(400, codes::STS_PORTAL_0643, why);
        }
        let full = || {
            let why = format!(
                "You already hold {} {} signing key pairs that have not \
                 expired, revoked ones included, which is the most this \
                 service issues to one person. A revoked key pair stops \
                 counting when it expires.",
                keys.max_per_person(),
                profile.rfc
            );
            refused(400, codes::STS_PKI_0223, why)
        };
        // Before the attempt is counted. It is asked again under the lock,
        // where it decides.
        if keys.held_by(who, profile).is_some_and(|held| held.at_cap) {
            return full();
        }
        if let Err(no) = self.may_make(asked, refused) {
            return no;
        }
        let asking = KeyAsked {
            label: label.clone(),
            common_name: who.to_string(),
            key_alg: (!alg.is_empty()).then_some(alg),
            ..KeyAsked::default()
        };
        let made = keys.issue(who, profile.id, &asking, BY);
        let key = match Handle::current().block_on(made) {
            Ok(made) => made.key,
            Err(no) if no.code == codes::STS_PKI_0223 => return full(),
            Err(no) => return not_made(no, refused),
        };
        let handle = match profile.id {
            "saml" => &key.certificate_thumbprint,
            _ => &key.kid,
        };
        self.record(
            asked,
            json!({
                "action": "portal.signing-key.issued",
                "summary": format!(
                    "{who} issued themselves an {} signing key pair",
                    profile.rfc
                ),
                "detail": { "purpose": profile.id, "kid": key.kid,
                            "label": label,
                            "thumbprint": key.certificate_thumbprint,
                            "notAfter": key.not_after,
                            "keyAlg": key.key_alg },
            }),
        );
        tracing::info!(
            "portal: {who} issued themselves an {} signing key pair, \
             {handle}, valid until {}. The private half was offered to them \
             once and is not readable again.",
            profile.rfc,
            key.not_after
        );
        let stem = file_stem(who, &label, profile.id);
        let chain: String = std::iter::once(&key.certificate_pem)
            .chain(&key.chain_pem)
            .map(|one| format!("{}\n", one.trim()))
            .collect();
        let fresh = json!({
            "purpose": profile.id, "handle": handle, "label": label,
            "files": {
                "key": pem_file(
                    &format!("{stem}-key.pem"),
                    &key.private_key_pem
                ),
                "chain": pem_file(&format!("{stem}-chain.pem"), &chain),
            },
            "kid": key.kid, "thumbprint": key.certificate_thumbprint,
            "jwsAlg": key.jws_alg, "issuer": who,
        });
        let view = self.signing_keys_view(all, asked, fresh);
        Out::ok(json!({ "ok": true, "view": view }))
    }

    fn revoke_key_pair(
        &self,
        all: &Families,
        asked: &Asked<'_>,
        refused: Refusing<'_>,
    ) -> Out {
        let who = asked.who();
        let (purpose, handle) = (asked.said("purpose"), asked.said("handle"));
        let reason = asked.said("reason");
        let keys = &all.assertion_keys;
        let revoked = keys.revoke(who, &purpose, &handle, &reason, BY);
        let done = match Handle::current().block_on(revoked) {
            Ok(done) => done,
            Err(no) => {
                let status = status_of(no.code);
                let why = "That key pair could not be revoked.";
                return refused(status, no.code, first(no.errors, why));
            }
        };
        let profile = Profile::named(&purpose);
        let (id, rfc) = profile.map_or(("", ""), |p| (p.id, p.rfc));
        let handle = text(&done.key, "id");
        self.record(
            asked,
            json!({
                "action": "portal.signing-key.revoked",
                "summary": format!(
                    "{who} revoked their own {rfc} signing key pair \
                     {handle} ({})",
                    done.reason
                ),
                "detail": { "purpose": id, "handle": handle,
                            "serialHex": done.key["serialHex"],
                            "label": done.key["label"],
                            "reason": done.reason, "already": done.already,
                            "onList": done.on_list },
            }),
        );
        tracing::info!(
            "portal: {who} revoked their {rfc} signing key pair {handle} \
             ({}). Assertions signed with it are refused from now on.",
            done.reason
        );
        let said = [("rfc", rfc)];
        let message = self.text(who, "portal.done.keyRevoked", &said);
        Out::ok(json!({ "ok": true, "message": message }))
    }

    fn make_certificate(
        &self,
        all: &Families,
        asked: &Asked<'_>,
        refused: Refusing<'_>,
    ) -> Out {
        let who = asked.who();
        if !self.issue_their_own() {
            let why = "This service does not let people issue their own \
                       certificates. An administrator can issue one to you.";
            return refused(403, codes::STS_PORTAL_0028, why.into());
        }
        if let Err(no) = self.may_make(asked, refused) {
            return no;
        }
        let alg = asked.said("key_alg");
        let replaces = asked.body.get("replaces").and_then(Json::as_array);
        let asking = CertificateAsked {
            label: asked.said("label").trim().to_string(),
            key_alg: (!alg.is_empty()).then_some(alg),
            replaces: replaces
                .into_iter()
                .flatten()
                .filter_map(|one| one.as_str().map(str::to_string))
                .collect(),
            email: self.first(who, "mail"),
            ..CertificateAsked::default()
        };
        let made = all.tls_client.issue(Kind::Person, who, &asking, BY);
        let issued = match Handle::current().block_on(made) {
            Ok(issued) => issued,
            Err(no) => {
                let why = "A TLS client certificate could not be issued.";
                return certificate_refused(no, why, refused);
            }
        };
        let record = &issued.record;
        let facts =
            drawn(record, &["subject", "serialHex", "keyAlg", "notAfter"]);
        let serial = text(record, "serialHex");
        self.record(
            asked,
            json!({
                "action": "portal.tls-client.issued",
                "summary": format!(
                    "{who} issued themselves a TLS client certificate, \
                     serial {serial}"
                ),
                "detail": { "serialHex": serial, "label": record["label"],
                            "keyAlg": record["keyAlg"],
                            "notAfter": record["notAfter"],
                            "realm": sts_core::realm::current_id() },
            }),
        );
        tracing::info!(
            "portal: {who} issued themselves a TLS client certificate, \
             serial {serial}. The private key went out once in the answer \
             and is not readable again."
        );
        let files = HolderCertificates::pem_files(&issued);
        let fresh = json!({
            "kind": "tls-client", "issued": facts,
            "files": {
                "key": pem_file(&files.key_name, &files.key),
                "chain": pem_file(&files.chain_name, &files.chain),
            },
        });
        let view = self.signing_keys_view(all, asked, fresh);
        Out::ok(json!({ "ok": true, "view": view }))
    }

    fn revoke_certificate(
        &self,
        all: &Families,
        asked: &Asked<'_>,
        refused: Refusing<'_>,
    ) -> Out {
        let who = asked.who();
        let (serial, reason) = (asked.said("serial"), asked.said("reason"));
        let tls = &all.tls_client;
        let done = match tls.revoke(Kind::Person, who, &serial, &reason, BY) {
            Ok(done) => done,
            Err(no) => {
                let why = "That certificate could not be revoked.";
                return certificate_refused(no, why, refused);
            }
        };
        let serial = text(&done.certificate, "serialHex");
        self.record(
            asked,
            json!({
                "action": "portal.tls-client.revoked",
                "summary": format!(
                    "{who} revoked their own TLS client certificate \
                     {serial} ({})",
                    done.reason
                ),
                "detail": { "serialHex": serial,
                            "label": done.certificate["label"],
                            "reason": done.reason, "already": done.already },
            }),
        );
        tracing::info!(
            "portal: {who} revoked their TLS client certificate {serial} \
             ({}). The main port refuses it from now on.",
            done.reason
        );
        let message = self.said(who, "portal.done.tlsRevoked");
        Out::ok(json!({ "ok": true, "message": message }))
    }
}

/// Another act of this holder's in progress is the one to ask again after.
fn status_of(code: ErrorCode) -> u16 {
    if code == codes::STS_PKI_0317 {
        429
    } else {
        400
    }
}

fn not_made(no: KeysRefused, refused: Refusing<'_>) -> Out {
    let why = "A key pair could not be issued.";
    refused(status_of(no.code), no.code, first(no.errors, why))
}

fn certificate_refused(no: Refused, why: &str, refused: Refusing<'_>) -> Out {
    refused(status_of(no.code), no.code, first(no.errors, why))
}
