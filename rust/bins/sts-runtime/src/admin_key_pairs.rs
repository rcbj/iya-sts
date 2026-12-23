// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `POST /admin-api/pki/issue` AND `/pki/revoke`: `admin-ui/pki_admin.ts`'s
//! `issue` and `revoke` arms, a signing key pair for an application's or a
//! person's assertions.
//!
//! An application holds ONE key pair of each profile, on its entry, its
//! private half beside it; `revoke` takes that off and puts nothing on a
//! revocation list. A person holds several, whose private half is in the
//! answer that made it and nowhere else, and `revoke` revokes one
//! ([`sts_enroll::assertion_keys`]).
//!
//! `upload-certificate` puts a certificate over a key its holder keeps in
//! the place of either ([`sts_trust::realm_chain::uploads`]).

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm;
use sts_enroll::assertion_keys::{
    generalized, label_problem, Asked, AssertionKeys, By, KeysRefused, Profile,
};
use sts_mgmt_api::setup::Answered;
use sts_pki::authority::signing_key::{SigningKey, SigningKeySpec};
use sts_pki::authority::Authority;
use sts_registers::applications::ApplicationRegistry;
use sts_trust::realm_chain::uploads::{Upload, Uploaded};

use super::{finish, ok, refused, text};

/// `PURPOSE_WRITES[purpose].attributes`.
fn attributes_of(purpose: &str) -> &'static [&'static str] {
    if purpose == "saml" {
        &[
            "oauthSamlAssertionCertificate",
            "oauthSamlAssertionCertificateChain",
            "oauthSamlAssertionPrivateKey",
            "oauthSamlAssertionThumbprint",
            "oauthSamlAssertionExpiresAt",
            "oauthSamlAssertionKeySource",
        ]
    } else {
        &[
            "oauthAssertionJwks",
            "oauthAssertionCertificate",
            "oauthAssertionCertificateChain",
            "oauthAssertionPrivateKey",
            "oauthAssertionKid",
            "oauthAssertionExpiresAt",
            "oauthAssertionKeySource",
        ]
    }
}

/// `PURPOSE_WRITES[purpose].valuesOf()`, in the order of its attributes.
fn values_of(purpose: &str, key: &SigningKey, source: &str) -> Vec<String> {
    let mut out = vec![
        key.certificate_pem.clone(),
        key.chain_pem.concat(),
        key.private_key_pem.clone(),
    ];
    if purpose == "saml" {
        out.push(key.certificate_thumbprint.clone());
    } else {
        out.insert(0, key.jwks.to_string());
        out.push(key.kid.clone());
    }
    out.push(generalized(&key.not_after));
    out.push(source.into());
    out
}

/// `Number(body.days)`, where it is above zero.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn days_of(body: &Json) -> i64 {
    let days: f64 = text(body, "days").parse().unwrap_or(0.0);
    // Bounded, so that no number of days is one a date cannot hold.
    if days.is_finite() && days > 0.0 {
        days.floor().min(3_650_000.0) as i64
    } else {
        0
    }
}

/// `leafKeyAlgOf()`: the console's name for it, or the API's.
fn key_alg_of(body: &Json) -> Option<String> {
    [text(body, "leafKeyAlg"), text(body, "keyAlg")]
        .into_iter()
        .find(|asked| !asked.is_empty())
}

fn or(asked: String, fallback: &str) -> String {
    if asked.is_empty() {
        fallback.to_string()
    } else {
        asked
    }
}

/// What verified an uploaded certificate, for the sentence.
fn vouched_by(found: &Uploaded, to_them: &str) -> String {
    if found.source == "uploaded-realm-ca" {
        return format!(
            "this realm's own certificate authority issued it{to_them}"
        );
    }
    format!(
        "an external certificate authority issued it, and its chain of {} \
         certificate(s) up to a self-signed root verified",
        found.chain_subjects.len()
    )
}

/// The members both answers to an upload have.
fn upload_answer(
    profile: Profile,
    key: &SigningKey,
    found: &Uploaded,
    attributes: &[&str],
    why: String,
) -> Json {
    json!({
        "ok": true,
        "purpose": profile.id,
        "source": found.source,
        "attributes": attributes,
        "kid": key.kid,
        "thumbprint": key.certificate_thumbprint,
        "subject": key.subject,
        "issuer": found.issuer,
        "chain": found.chain_subjects,
        "notAfter": key.not_after,
        "revocation": found.revocation,
        "why": why,
    })
}

/// `PURPOSE_WRITES[purpose].handleLabel` and the key pair's own.
fn handle_of(profile: Profile, key: &SigningKey) -> &str {
    if profile.id == "saml" {
        &key.certificate_thumbprint
    } else {
        &key.kid
    }
}

fn handed_on(refusal: KeysRefused) -> Answered {
    refused(refusal.code, refusal.errors)
}

/// The registers the two acts write to.
pub(super) struct KeyPairs<'a> {
    pub authority: &'a Authority,
    pub apps: &'a ApplicationRegistry,
    pub people: &'a AssertionKeys,
    pub door: Option<&'a sts_trust::door::Door>,
}

impl KeyPairs<'_> {
    /// `issue`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn issue(&self, body: &Json) -> Answered {
        let identifier = text(body, "identifier");
        match or(text(body, "target"), "application").as_str() {
            "person" => self.issue_to_person(&identifier, body),
            "application" => self.issue_to_application(&identifier, body),
            other => refused(
                codes::STS_PKI_0012,
                vec![format!(
                    "\"{other}\" is not a kind of subject this service \
                     issues a signing key pair to. It issues to application \
                     and person — an application, which may then assert \
                     about anybody it is trusted to assert about, and a \
                     person, whose key may only assert about themselves."
                )],
            ),
        }
    }

    /// `revoke`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn revoke(&self, body: &Json) -> Answered {
        let identifier = text(body, "identifier");
        match or(text(body, "target"), "application").as_str() {
            "person" => self.revoke_person(&identifier, body),
            "application" => self.take_off(&identifier, body),
            other => refused(
                codes::STS_PKI_0012,
                vec![format!(
                    "\"{other}\" is not a kind of subject this service \
                     issues a signing key pair to, so there is none of that \
                     kind to take off. It issues to application and person."
                )],
            ),
        }
    }

    /// `upload-certificate`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn upload(&self, body: &Json) -> Answered {
        let identifier = text(body, "identifier");
        match or(text(body, "target"), "application").as_str() {
            "person" => self.upload_for_person(&identifier, body),
            "application" => self.upload_for_application(&identifier, body),
            other => refused(
                codes::STS_PKI_0012,
                vec![format!(
                    "\"{other}\" is not a kind of subject a certificate is \
                     registered for. There are application and person."
                )],
            ),
        }
    }

    /// The certificate verified, and the record of it.
    fn verified(
        &self,
        upload: Upload,
    ) -> Result<(SigningKey, Uploaded), Answered> {
        let Some(door) = self.door else {
            return Err(refused(
                codes::STS_PKI_0149,
                vec!["This service has no trust door to verify a certificate \
                      at."
                .into()],
            ));
        };
        let found = finish(door.register_upload(&upload))
            .map_err(|(code, why)| refused(code, vec![why]))?;
        let key = self
            .authority
            .uploaded_key(
                upload.purpose,
                upload.holder,
                &found.certificate_pem,
                found.chain_pem.clone(),
            )
            .map_err(|e| refused(e.code, e.errors))?;
        Ok((key, found))
    }

    fn upload_for_application(
        &self,
        identifier: &str,
        body: &Json,
    ) -> Answered {
        if identifier.is_empty() {
            return refused(
                codes::STS_PKI_0113,
                vec!["Name the application the certificate is for.".into()],
            );
        }
        if self.apps.get(identifier).is_none() {
            return refused(
                codes::STS_PKI_0114,
                vec![format!(
                    "There is no application \"{identifier}\" in this realm. \
                     Create it on /admin/applications first."
                )],
            );
        }
        let purpose = text(body, "purpose");
        let Some(profile) = Profile::named(&purpose) else {
            return refused(
                codes::STS_PKI_0011,
                vec![format!(
                    "\"{purpose}\" is not a profile this service registers a \
                     signing certificate for. It registers jwt and saml."
                )],
            );
        };
        let verified = self.verified(Upload {
            certificate: text(body, "certificate"),
            chain: text(body, "chain"),
            identifier: identifier.to_string(),
            holder: "application",
            purpose: profile.id,
            service_account: false,
        });
        let (key, found) = match verified {
            Ok(verified) => verified,
            Err(refusal) => return refusal,
        };
        let attributes = attributes_of(profile.id);
        let values = values_of(profile.id, &key, found.source);
        let mut writes: Vec<(&&str, &String)> =
            attributes.iter().zip(&values).collect();
        // The private key goes FIRST: a write that failed after it leaves
        // the old certificate with no key, which refuses, where the other
        // order could leave a new certificate beside an old key.
        writes.sort_by_key(|(name, _)| !name.ends_with("PrivateKey"));
        for (name, value) in writes {
            let done = self.apps.update_application(
                identifier,
                &json!({ "attribute": name, "mode": "set", "value": value }),
            );
            if !done.refused() {
                continue;
            }
            let errors: Vec<&str> = done.answer["errors"]
                .as_array()
                .map(|all| all.iter().filter_map(Json::as_str).collect())
                .unwrap_or_default();
            let errors = errors.join(" ");
            tracing::error!(
                "{}pki_admin: a certificate uploaded for \"{identifier}\" \
                 could not be written: {name}: {errors}",
                tag(codes::STS_PKI_0154)
            );
            return refused(
                codes::STS_PKI_0154,
                vec![format!(
                    "The certificate verified and `{name}` could not be \
                     written to the application entry: {errors} The entry may \
                     hold part of the upload; upload again."
                )],
            );
        }
        let declared_on = if profile.id == "saml" {
            "oauthSamlAssertionIssuer"
        } else {
            "oauthAssertionIssuer"
        };
        let why = format!(
            "The certificate \"{}\", issued by \"{}\", replaced the {} key \
             pair on \"{identifier}\" ({}). {}={}, valid until {}. The \
             application holds the private key; this service holds none, and \
             any key pair issued here before is gone from the entry. For it \
             to be accepted as an AUTHORIZATION grant the issuer it will use \
             must be declared on {declared_on}.",
            key.subject,
            found.issuer,
            key.purpose_label,
            vouched_by(&found, ""),
            profile.handle_label,
            handle_of(profile, &key),
            key.not_after
        );
        ok(upload_answer(profile, &key, &found, attributes, why))
    }

    /// `uploadForPerson()`.
    fn upload_for_person(&self, identifier: &str, body: &Json) -> Answered {
        if identifier.is_empty() {
            return refused(
                codes::STS_PKI_0106,
                vec!["Name the person the certificate is for.".into()],
            );
        }
        let purpose = text(body, "purpose");
        let Some(profile) = Profile::named(&purpose) else {
            return refused(
                codes::STS_PKI_0011,
                vec![format!(
                    "\"{purpose}\" is not a profile a person may hold a key \
                     pair for. There are jwt and saml."
                )],
            );
        };
        if !self.people.entry_exists(identifier) {
            return refused(
                codes::STS_PKI_0109,
                vec![format!(
                    "There is nobody called \"{identifier}\" in the \"{}\" \
                     realm. Create them on /admin/users first.",
                    realm::current_id()
                )],
            );
        }
        let label = text(body, "label");
        if let Some(why) = label_problem(&label) {
            return refused(codes::STS_PKI_0225, vec![why.into()]);
        }
        let entry = match self.people.capped(identifier, profile) {
            Ok(entry) => entry,
            Err(e) => return handed_on(e),
        };
        let verified = self.verified(Upload {
            certificate: text(body, "certificate"),
            chain: text(body, "chain"),
            identifier: identifier.to_string(),
            holder: "person",
            purpose: profile.id,
            service_account: entry
                .first("stsServiceAccount")
                .eq_ignore_ascii_case("TRUE"),
        });
        let (key, found) = match verified {
            Ok(verified) => verified,
            Err(refusal) => return refusal,
        };
        let written = finish(self.people.upload(
            identifier,
            profile.id,
            &label,
            &key,
            found.source,
        ));
        let written = match written {
            Ok(written) => written,
            Err(e) => return handed_on(e),
        };
        let handle = handle_of(profile, &key);
        let why = format!(
            "The certificate \"{}\", issued by \"{}\", was ADDED to the {} \
             key pairs of \"{identifier}\" — a PERSON — ({}). {}={handle}, \
             valid until {}. The person holds the private key and this \
             service holds none; any key pair they already held still works. \
             An assertion signed with it may name ONLY them.",
            key.subject,
            found.issuer,
            key.purpose_label,
            vouched_by(&found, " to them"),
            profile.handle_label,
            key.not_after
        );
        let mut answer = upload_answer(profile, &key, &found, &written, why);
        answer["target"] = json!("person");
        answer["person"] = json!(identifier);
        answer["label"] = json!(label);
        answer["handle"] = json!(handle);
        ok(answer)
    }

    fn issue_to_application(&self, identifier: &str, body: &Json) -> Answered {
        if identifier.is_empty() {
            return refused(
                codes::STS_PKI_0113,
                vec!["Name the application the key pair is for.".into()],
            );
        }
        // Refused rather than made: this would be inventing an application
        // in order to give it a credential.
        if self.apps.get(identifier).is_none() {
            return refused(
                codes::STS_PKI_0114,
                vec![format!(
                    "There is no application \"{identifier}\" in this realm. \
                     Create it on /admin/applications first — issuing a \
                     signing key to an application nobody has registered \
                     would be this page inventing one in order to give it a \
                     credential."
                )],
            );
        }
        let Some(profile) = Profile::named(&text(body, "purpose")) else {
            return refused(
                codes::STS_PKI_0011,
                vec![format!(
                    "\"{}\" is not a profile this service issues a signing \
                     key pair for. It issues jwt and saml — RFC 7523's JWT \
                     assertion and RFC 7522's SAML 2.0 assertion, which are \
                     separate key pairs on purpose.",
                    text(body, "purpose")
                )],
            );
        };
        let issued = self.authority.issue_signing_key(
            &realm::current_id(),
            &SigningKeySpec {
                identifier: identifier.to_string(),
                purpose: profile.id.to_string(),
                common_name: or(text(body, "commonName"), identifier),
                key_alg: key_alg_of(body),
                days: days_of(body),
                ..SigningKeySpec::default()
            },
        );
        let key = match issued {
            Ok(key) => key,
            Err(e) => return refused(e.code, e.errors),
        };
        let attributes = attributes_of(profile.id);
        let values = values_of(profile.id, &key, "issued");
        for (name, value) in attributes.iter().zip(&values) {
            let done = self.apps.update_application(
                identifier,
                &json!({ "attribute": name, "mode": "set", "value": value }),
            );
            if !done.refused() {
                continue;
            }
            let errors: Vec<&str> = done.answer["errors"]
                .as_array()
                .map(|all| all.iter().filter_map(Json::as_str).collect())
                .unwrap_or_default();
            let errors = errors.join(" ");
            tracing::error!(
                "{}pki_admin: a signing key pair was issued for \
                 \"{identifier}\" and {name} could not be written: {errors}. \
                 The private key is not stored anywhere else and is now \
                 lost; issue again.",
                tag(codes::STS_PKI_0115)
            );
            return refused(
                codes::STS_PKI_0115,
                vec![format!(
                    "The key pair was issued and `{name}` could not be \
                     written to the application entry: {errors} This service \
                     keeps no second copy of a private key, so that key pair \
                     is gone. Issue again."
                )],
            );
        }
        let handle = if profile.id == "saml" {
            &key.certificate_thumbprint
        } else {
            &key.kid
        };
        let declared_on = if profile.id == "saml" {
            "oauthSamlAssertionIssuer"
        } else {
            "oauthAssertionIssuer"
        };
        ok(json!({
            "ok": true,
            "why": format!(
                "A {} signing key pair was issued to \"{identifier}\" for \
                 {}, signed by this realm's Issuing CA, and written onto its \
                 entry. {}={handle}, valid until {}. It can sign a client \
                 assertion now; for it to be accepted as an AUTHORIZATION \
                 grant, declare the issuer it will use on {declared_on}. \
                 This is a SEPARATE key pair from the other profile's — an \
                 application may hold both, and neither can sign for the \
                 other.",
                key.key_alg,
                key.purpose_label,
                profile.handle_label,
                key.not_after
            ),
            "purpose": profile.id,
            "attributes": attributes,
            "kid": key.kid,
            "thumbprint": key.certificate_thumbprint,
            "notAfter": key.not_after,
            "jwsAlg": key.jws_alg,
        }))
    }

    /// `issueToPerson()`: the one answer their private key is ever in.
    fn issue_to_person(&self, identifier: &str, body: &Json) -> Answered {
        if identifier.is_empty() {
            return refused(
                codes::STS_PKI_0106,
                vec!["Name the person the key pair is for.".into()],
            );
        }
        let purpose = text(body, "purpose");
        let Some(profile) = Profile::named(&purpose) else {
            return refused(
                codes::STS_PKI_0011,
                vec![format!(
                    "\"{purpose}\" is not a profile this service issues a \
                     signing key pair for. It issues jwt and saml."
                )],
            );
        };
        if !self.people.entry_exists(identifier) {
            return refused(
                codes::STS_PKI_0109,
                vec![format!(
                    "There is nobody called \"{identifier}\" in the \"{}\" \
                     realm. Create them on /admin/users first — issuing a \
                     signing key to somebody who does not exist would be \
                     this page inventing a person in order to give them a \
                     credential, which is the one thing product mode refuses \
                     outright.",
                    realm::current_id()
                )],
            );
        }
        let asked = Asked {
            label: text(body, "label"),
            issuer: text(body, "issuer"),
            common_name: or(text(body, "commonName"), identifier),
            key_alg: key_alg_of(body),
            days: days_of(body),
        };
        let by = By {
            initiating: "admin",
            via: "/admin/pki",
        };
        let issued =
            finish(self.people.issue(identifier, profile.id, &asked, by));
        let issued = match issued {
            Ok(issued) => issued,
            Err(e) => return handed_on(e),
        };
        let (key, written) = (issued.key, issued.written);
        let declared = !asked.issuer.is_empty();
        let issuer = or(asked.issuer.clone(), identifier);
        let saml = profile.id == "saml";
        let handle = if saml {
            &key.certificate_thumbprint
        } else {
            &key.kid
        };
        let may = if saml {
            format!(
                "present an RFC 7522 section 2.1 SAML 2.0 assertion with \
                 <Issuer> \"{issuer}\" now, and its <Subject> may name ONLY \
                 themselves"
            )
        } else {
            format!(
                "present an RFC 7523 section 2.1 assertion as `iss` \
                 \"{issuer}\" now, and it may name ONLY themselves as `sub`"
            )
        };
        ok(json!({
            "ok": true,
            "target": "person",
            "purpose": profile.id,
            "person": identifier,
            "attributes": written,
            "label": asked.label,
            "handle": handle,
            "kid": key.kid,
            "thumbprint": key.certificate_thumbprint,
            "serialHex": key.serial_hex,
            "notAfter": key.not_after,
            "jwsAlg": key.jws_alg,
            "issuer": issuer,
            "declared": declared,
            "certificatePem": key.certificate_pem,
            "chainPem": key.chain_pem.concat(),
            "jwks": if saml { Json::Null } else { key.jwks.clone() },
            "privateKeyPem": key.private_key_pem,
            "why": format!(
                "A {} signing key pair was issued to \"{identifier}\" — a \
                 PERSON — for {}, signed by this realm's Issuing CA, and \
                 ADDED to the key pairs on their directory entry ({}); any \
                 they already held still work. {}={handle}, valid until {}. \
                 They can {may}: a person's key is their own credential \
                 rather than permission to speak for anybody else, and an \
                 assertion from them about a third party is refused. **The \
                 private key is in this reply and this service will not hand \
                 it over again**: it keeps no copy.",
                key.key_alg,
                key.purpose_label,
                written.join(", "),
                profile.handle_label,
                key.not_after
            ),
        }))
    }

    /// `revokePerson()`.
    fn revoke_person(&self, identifier: &str, body: &Json) -> Answered {
        let purpose = text(body, "purpose");
        let Some(profile) = Profile::named(&purpose) else {
            return refused(
                codes::STS_PKI_0011,
                vec![format!(
                    "\"{purpose}\" is not a profile a person may hold a key \
                     pair for. There are jwt and saml."
                )],
            );
        };
        if identifier.is_empty() {
            return refused(
                codes::STS_PKI_0106,
                vec!["Name the person whose key pair to revoke.".into()],
            );
        }
        if !self.people.entry_exists(identifier) {
            return refused(
                codes::STS_PKI_0109,
                vec![format!(
                    "There is nobody called \"{identifier}\" in the \"{}\" \
                     realm.",
                    realm::current_id()
                )],
            );
        }
        let handle = ["handle", "kid", "thumbprint", "serial"]
            .into_iter()
            .map(|name| text(body, name))
            .find(|named| !named.is_empty())
            .unwrap_or_default();
        let by = By {
            initiating: "admin",
            via: if text(body, "from") == "/admin/users" {
                "/admin/users"
            } else {
                "/admin/pki"
            },
        };
        let done = finish(self.people.revoke(
            identifier,
            profile.id,
            &handle,
            &text(body, "reason"),
            by,
        ));
        let done = match done {
            Ok(done) => done,
            Err(e) => return handed_on(e),
        };
        let id = done.key["id"].as_str().unwrap_or_default();
        ok(json!({
            "ok": true,
            "target": "person",
            "person": identifier,
            "purpose": profile.id,
            "handle": id,
            "serialHex": done.key["serialHex"],
            "reason": done.reason,
            "already": done.already,
            "onList": done.on_list,
            "remaining": done.remaining,
            "undeclared": done.undeclared,
            "why": format!(
                "The {} key pair {id} of \"{identifier}\" was revoked ({}). \
                 {} {} valid {} key pair(s) of theirs remain{}.",
                profile.rfc,
                done.reason,
                done.why,
                done.remaining,
                profile.rfc,
                if done.undeclared {
                    ", and with the last one gone their issuer declaration \
                     for the profile was cleared"
                } else {
                    ""
                }
            ),
        }))
    }

    /// The application arm of `revoke`: one profile's key pair taken off.
    fn take_off(&self, identifier: &str, body: &Json) -> Answered {
        if identifier.is_empty() {
            return refused(
                codes::STS_PKI_0113,
                vec!["Name the application to take the key pair off.".into()],
            );
        }
        let purpose = text(body, "purpose");
        let Some(profile) = Profile::named(&purpose) else {
            return refused(
                codes::STS_PKI_0011,
                vec![format!(
                    "\"{purpose}\" is not a profile this service issues a \
                     signing key pair for. It issues jwt and saml."
                )],
            );
        };
        let mut removed = 0;
        for name in attributes_of(profile.id) {
            let done = self.apps.update_application(
                identifier,
                &json!({ "attribute": name, "mode": "set", "value": "" }),
            );
            if !done.refused() {
                removed += 1;
            }
        }
        if removed == 0 {
            return refused(
                codes::STS_PKI_0116,
                vec![format!(
                    "Nothing was taken off \"{identifier}\" — it has no key \
                     pair issued for that profile, or there is no such \
                     application. The other profile's key pair, if it holds \
                     one, is untouched either way."
                )],
            );
        }
        let label = if profile.id == "saml" {
            "RFC 7522 — a SAML 2.0 assertion"
        } else {
            "RFC 7523 — a JWT assertion"
        };
        ok(json!({
            "ok": true,
            "purpose": profile.id,
            "why": format!(
                "The {label} key pair was taken off \"{identifier}\". The \
                 other profile's key pair, if it holds one, is untouched. \
                 **THIS IS NOT REVOCATION.** The certificate is still valid, \
                 still chains to this realm's Root, and is NOT on any \
                 revocation list — what changed is that this service will no \
                 longer accept an assertion signed with that key, because \
                 the key is no longer registered against this application. \
                 To make this service's CRL and OCSP responder say the \
                 certificate is revoked as well, use the Revoke control in \
                 the revocation pane, against the authority that issued it. \
                 Somebody dealing with a compromised key pair wants both."
            ),
        }))
    }
}
