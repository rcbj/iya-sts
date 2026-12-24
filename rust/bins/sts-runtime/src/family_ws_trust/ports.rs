// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What `sts-ws-trust` asks of the rest of the service, answered for one
//! request in the ambient realm: the people and the applications, the
//! passwords, the realm's own keys, whose certificate signed, the values
//! used once, the policies, and what a token is to claim.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::{DateTime, Utc};
use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_credentials::credentials::VerifyOptions;
use sts_credentials::js;
use sts_credentials::limits::Limit;
use sts_crypto::jws_alg::Hash;
use sts_crypto::xmldsig::{self, KeyReference, XmlPolicy};
use sts_crypto::xmlenc::DecryptionKey;
use sts_directory::entries::Field;
use sts_directory::{Entry, EntryExt};
use sts_ldap::service_dn::is_under;
use sts_oauth::delegation_policy;
use sts_oauth::presented::AccessToken;
use sts_oauth::used_assertions::{ClaimAsk, Handle, NotClaimed};
use sts_oid4vc::credential_request::People as _;
use sts_pdp::issuance::Kind;
use sts_registers::applications::record::values_of;
use sts_saml::assertion::{AttributeRow, Instants};
use sts_saml::saml11::Attribute11;
use sts_trust::checks::Ask;
use sts_trust::material::Cert;
use sts_trust::revocation::registered::Material;
use sts_ws_trust::credential::DelegationElement;
use sts_ws_trust::decryption_key::DecryptionKeys;
use sts_ws_trust::delegation::{
    ActorNames, DelegationDecision, DelegationPolicy, DelegationQuestion,
    FailedRule,
};
use sts_ws_trust::encryption::RecipientTrust;
use sts_ws_trust::operation::{
    IssuancePolicy, IssueQuestion, NotAllowed, Record, SignIn,
};
use sts_ws_trust::protection::{signature_required, Applications, Protection};
use sts_ws_trust::token::{ClaimQuestion, Claims};
use sts_ws_trust::verification::{
    Application, ConnectionCertificate, Directory, GateAnswer, Holder,
    NoHolder, NotOurs, NotSpent, OneTimeValue, OneTimeValues, OwnKeys,
    PasswordVerdict, Passwords, Pending, RegisteredFor, Signers,
};

use super::{WsTrust, PROTOCOL};
use crate::browser_sso::Visit;
use crate::family_oid4vc::now_ms;
use crate::saml::note_assertion;
use crate::saml_claims::{About, SamlClaims};
use crate::trust::{
    alone, hex_of, Identity, NamedBy, SignedBy, StoredOn, Trust, Unknown,
};

/// The door guesses at a password are counted at, and an app password is
/// scoped to.
const DOOR: &str = "wstrust";

fn text(value: &Json) -> String {
    if js::truthy(value) {
        js::string(value)
    } else {
        String::new()
    }
}

fn first(row: &Json, name: &str) -> String {
    values_of(row["fields"].get(name))
        .into_iter()
        .next()
        .unwrap_or_default()
}

fn some(value: String) -> Option<String> {
    Some(value).filter(|v| !v.is_empty())
}

/// What a request's sign-in was assessed at, and what was decided on it.
pub(super) struct AssessedHere {
    pub username: String,
    pub assessment: Json,
    pub decision: String,
}

/// One request's world.
pub(super) struct Asking<'a> {
    pub ws: &'a WsTrust,
    pub visit: &'a Visit,
    /// `mode.verifiesCredentials()`.
    pub verifies: bool,
    /// `oauth2.clockSkewS`.
    pub skew_s: i64,
    pub xml: XmlPolicy,
    /// The certificates this realm's XML signatures are read with.
    pub own_certificates: Vec<String>,
    pub realm_keys: Vec<Arc<DecryptionKey>>,
    /// The claims made for this request, by the value.
    // realm: only while one request runs.
    pub claimed: Mutex<HashMap<String, Handle>>,
    /// The applications' decryption keys that were found for it.
    // realm: only while one request runs.
    pub opened: Mutex<HashMap<String, Option<Arc<DecryptionKey>>>>,
    pub assessed: Mutex<Option<AssessedHere>>,
}

impl Asking<'_> {
    /// `doorAssessment()`: the risk of the sign-in this request is, and what
    /// the policy is told of it, so the exchange is decided on this one and
    /// not on the person's standing from an earlier one. `None` where it
    /// could not be assessed: the standing decides.
    #[tracing::instrument(level = "debug", skip_all)]
    fn assess(&self, who: &SignIn) -> Option<(Json, Json)> {
        let sessions = &self.ws.deps().sessions;
        let assessment = sessions.assess_sign_in(
            &self.visit.request,
            &who.username,
            &who.via,
            &serde_json::Map::new(),
        )?;
        let risk = sessions.risk_of(&assessment);
        let facts = sessions.risk_facts(&risk, &who.amr, "1");
        Some((assessment, facts))
    }

    /// `settleDoorRisk()`: what the policy decided, written on the
    /// assessment and kept for the session this may start.
    fn settled(
        &self,
        username: &str,
        assessment: Json,
        answer: &sts_pdp::answer::Answer,
    ) {
        let risk = answer.detail.get("risk").filter(|r| js::truthy(r));
        let observed = risk.is_some_and(|r| js::truthy(&r["observed"]));
        let action = risk.map(|r| text(&r["action"]));
        let decision = match &action {
            Some(action) if observed => format!("observe:{action}"),
            Some(action) => action.clone(),
            None if answer.allowed => "permit".to_string(),
            None => "refuse".to_string(),
        };
        let mut outcome =
            json!({ "decision": decision, "policy": answer.policy });
        if let (false, false, Some(action)) =
            (answer.allowed, observed, &action)
        {
            let code = match action.as_str() {
                "step-up" => codes::STS_RISK_0017,
                _ => codes::STS_RISK_0016,
            };
            outcome["errorCode"] = json!(code.as_str());
        }
        self.ws.deps().sessions.settle_risk(&assessment, &outcome);
        *self.assessed.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(AssessedHere {
                username: username.to_string(),
                assessment,
                decision,
            });
    }

    fn app(&self, name: &str) -> Option<Json> {
        let apps = self.ws.apps();
        apps.get(name).or_else(|| apps.for_client_id(name))
    }

    fn application_of(&self, row: &Json) -> Application {
        let identifier = text(&row["identifier"]);
        let client_id = some(first(row, "oauthClientId"));
        Application {
            client_id: client_id.unwrap_or_else(|| identifier.clone()),
            service_principal: service_principal(&identifier, row),
            trusted_for_delegation: first(row, "krb5TrustedForDelegation")
                .eq_ignore_ascii_case("TRUE"),
            identifier,
        }
    }

    fn setting(&self, app: &str, key: &str) -> Json {
        self.ws.apps().setting_for(app, key)
    }

    /// `effectiveCipher()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn cipher(&self, app: &str) -> String {
        some(text(&self.setting(app, "wstrust.encryptionAlgorithm")))
            .unwrap_or_else(|| "aes256-gcm".to_string())
    }

    /// `effectiveTransport()`: SHA-1 gives way where it is not allowed.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn transport(&self, app: &str) -> String {
        let held = text(&self.setting(app, "wstrust.keyTransportAlgorithm"));
        let named = some(held).unwrap_or_else(|| "rsa-oaep-mgf1p".to_string());
        let legacy = self.ws.deps().mode.allows_legacy_hashes();
        if named == "rsa-oaep-mgf1p" && !legacy {
            return "rsa-oaep".to_string();
        }
        named
    }

    fn name(&self, subject: &str) -> Option<String> {
        some(self.ws.people.name_for_subject(subject))
    }

    // A person of this realm's certificate, by the name they go by now.
    fn holder_of_issued(&self, who: &Identity) -> Result<Holder, String> {
        let trust = &self.ws.deps().trust;
        let name = trust.current_holder(who, |sub| self.name(sub))?;
        Ok(Holder {
            name,
            is_application: who.kind == "application",
            stored: false,
            dn: String::new(),
            authority: who.authority.clone(),
            serial_hex: who.serial.clone(),
        })
    }
}

/// `servicePrincipalOf()`: the Kerberos service an application is, by its
/// identifier or its `krb5ServicePrincipalName`, `<service>/<host>@<REALM>`.
fn service_principal(identifier: &str, row: &Json) -> Option<(String, String)> {
    let mut named = vec![identifier.to_string()];
    named.extend(values_of(row["fields"].get("krb5ServicePrincipalName")));
    named.iter().find_map(|one| {
        let (spn, realm) = one.split_once('@')?;
        let (service, host) = spn.split_once('/')?;
        let whole = [service, host, realm].iter().all(|part| {
            !part.is_empty()
                && !part.contains('@')
                && !part.contains(char::is_whitespace)
        });
        whole.then(|| (spn.to_string(), realm.to_string()))
    })
}

/// The holder an outside certificate is stored on.
fn stored(on: StoredOn) -> Holder {
    Holder {
        name: on.name,
        is_application: on.kind == "application",
        stored: true,
        dn: on.dn,
        authority: String::new(),
        serial_hex: on.serial,
    }
}

impl Directory for Asking<'_> {
    fn answers(&self) -> bool {
        true
    }

    fn subject_of(&self, name: &str) -> Option<String> {
        some(self.ws.people.subject_for_name(name))
    }

    fn name_of(&self, subject: &str) -> Option<String> {
        self.name(subject)
    }

    fn application(&self, name: &str) -> Option<Application> {
        self.app(name).map(|row| self.application_of(&row))
    }

    fn application_at(&self, address: &str) -> Option<String> {
        let apps = self.ws.apps();
        apps.for_applies_to(address)
            .or_else(|| apps.get(address))
            .and_then(|row| some(text(&row["identifier"])))
    }

    fn registered_for(&self, address: &str) -> Option<RegisteredFor> {
        let row = self.ws.apps().for_applies_to(address)?;
        Some(RegisteredFor {
            identifier: text(&row["identifier"]),
            attribute: text(&row["matchedAttribute"]),
        })
    }

    fn application_of_transited(&self, service: &str) -> Option<String> {
        let apps = self.ws.apps();
        apps.get(service)
            .or_else(|| apps.for_service_principal(service))
            .and_then(|row| some(text(&row["identifier"])))
    }

    fn account_disabled(&self, name: &str) -> bool {
        self.ws.people.account_disabled(name)
    }

    /// `stats.recordAuthentication()`, which makes a person's entry where
    /// this realm makes them as they arrive: a JWT needs their subject.
    fn met(&self, record: &Record) {
        let Record::Authenticated {
            name,
            is_client,
            method,
            note,
            application,
        } = record
        else {
            return;
        };
        let mut row = json!({
            "presented": name,
            "protocol": PROTOCOL,
            "method": method,
            "note": note,
            "application": application,
        });
        if *is_client {
            row["isClient"] = json!(true);
        }
        let deps = self.ws.deps();
        deps.records
            .record_authentication(&row, Some(&self.visit.request));
        // Somebody met for the first time has an entry now.
        self.ws.shared.door.refresh();
    }
}

impl Passwords for Asking<'_> {
    /// The door's failures are counted for the name and for the address. A
    /// right password is asked about the limit AGAIN once it was checked: of
    /// any number of guesses made at once, the one that is right is let in
    /// only while those that failed before it are within the limit.
    fn person<'a>(
        &'a self,
        name: &'a str,
        password: &'a str,
    ) -> Pending<'a, PasswordVerdict> {
        Box::pin(async move {
            let deps = self.ws.deps();
            let from = &self.visit.request.address;
            let limit = match from.is_empty() {
                true => Limit::IDENTITY_ONLY,
                false => Limit::default(),
            };
            let blocked = || {
                self.verifies
                    && deps.limits.blocked(DOOR, from, name, &limit).is_some()
            };
            if blocked() {
                return PasswordVerdict::Blocked;
            }
            let (who, secret) = (name.to_string(), password.to_string());
            let credentials = deps.credentials.clone();
            let options = VerifyOptions {
                via: Some("a WS-Security UsernameToken".to_string()),
                door: Some(DOOR.to_string()),
                ..Default::default()
            };
            let work = deps
                .threads
                .crypto
                .run(move || credentials.verify(&who, &secret, &options));
            let verdict = match work.await {
                Ok(verdict) => verdict.value,
                Err(e) => {
                    tracing::error!("wstrust: a password was not checked: {e}");
                    return PasswordVerdict::Refused;
                }
            };
            let reason = text(&verdict["reason"]);
            if verdict["ok"] != json!(true) {
                if self.verifies {
                    let counted = deps.limits.attempt(DOOR, from, name, &limit);
                    tracing::debug!(ok = %counted.value["ok"], "wstrust: a guess");
                }
                tracing::info!(
                    "wstrust: the UsernameToken for \"{name}\" was refused \
                     ({reason}): {}",
                    text(&verdict["detail"])
                );
                return match reason.as_str() {
                    "second-factor-required" => {
                        PasswordVerdict::SecondFactorRequired
                    }
                    _ => PasswordVerdict::Refused,
                };
            }
            if blocked() {
                return PasswordVerdict::Blocked;
            }
            if self.verifies {
                deps.limits.succeeded(DOOR, from, name, true);
            }
            match reason == "app-password" {
                true => PasswordVerdict::AppPassword(text(
                    &verdict["appPassword"]["name"],
                )),
                false => PasswordVerdict::Accepted,
            }
        })
    }

    fn client_secret<'a>(
        &'a self,
        application: &'a Application,
        secret: &'a str,
    ) -> Pending<'a, bool> {
        Box::pin(async move {
            let clients = &self.ws.deps().oauth.tokens.clients;
            let held = clients.client_config_of(&application.client_id);
            let now_s = now_ms().div_euclid(1000);
            let mut right = false;
            // Every one is compared, so how long it takes says nothing of
            // which it was.
            for one in held["client_secrets"].as_array().into_iter().flatten() {
                let value = text(&one["secret"]);
                let ends = one["expiresAt"].as_i64().unwrap_or(0);
                let same = !value.is_empty()
                    && sts_crypto::secrets::constant_time_equals(
                        value.as_bytes(),
                        secret.as_bytes(),
                    );
                right |= same && (ends == 0 || ends > now_s);
            }
            right
        })
    }
}

impl OwnKeys for Asking<'_> {
    /// `helpers.verifyOwnXml()`: any generation of this realm's XML key.
    fn vouch_for_assertion(&self, xml: &str) -> Result<(), String> {
        let mut why = "this realm has no XML signing key".to_string();
        for pem in &self.own_certificates {
            let verdict = xmldsig::verify_xml_signature(
                xml,
                &xmldsig::VerifyOptions {
                    cert_pem: Some(pem),
                    element: "Assertion",
                    rfc_rsa_floor: true,
                    policy: self.xml.clone(),
                    ..xmldsig::VerifyOptions::default()
                },
            );
            if verdict.ok {
                return Ok(());
            }
            why = verdict.why;
        }
        Err(why)
    }

    fn claims_of(
        &self,
        jwt: &str,
        now: DateTime<Utc>,
    ) -> Result<Json, NotOurs> {
        let deps = self.ws.deps();
        let set = deps
            .persistence
            .key_sets()
            .and_then(|sets| sets.open(&sts_core::realm::current_id()));
        let Some(set) = set else {
            return Err(NotOurs {
                expired: false,
                why: "no key set is held for this realm".to_string(),
            });
        };
        let checks = sts_crypto::jws::ClaimChecks {
            clock_tolerance: self.skew_s,
            now: Some(now.timestamp()),
            ..Default::default()
        };
        set.verify_own_jws(
            jwt,
            None,
            &checks,
            sts_crypto::keys::KeyPolicy::STRICT,
            deps.settings.value_of("keys.eddsaCurve").as_str(),
            now.timestamp_millis() as f64,
        )
        .map_err(|e| NotOurs {
            expired: matches!(
                &e,
                sts_crypto::jws::JwtError::Claims(
                    sts_crypto::jws::ClaimError::Expired { .. }
                )
            ),
            why: e.to_string(),
        })
    }

    fn unshown_binding(&self, jwt: &str, claims: &Json) -> Option<String> {
        let shown = self.visit.client.as_ref().map(|peer| &peer.der[..]);
        unshown(jwt, claims, shown)
    }
}

/// Why a token that verified is not its presenter's to use: `shown` is the
/// certificate of the connection. A SOAP message carries no DPoP proof, so a
/// token bound to a key is nobody's credential here.
fn unshown(jwt: &str, claims: &Json, shown: Option<&[u8]>) -> Option<String> {
    let read = AccessToken::verified(jwt, |_| Some(claims.clone()));
    let Some(token) = read else {
        return Some("what it is bound to could not be read".to_string());
    };
    match token.certificate(shown) {
        Err(_) => Some(
            "it is bound to a client certificate this connection was not \
             made with"
                .to_string(),
        ),
        Ok(on) => on.wants_dpop("").then(|| {
            "it is bound to a key, and a SOAP message carries no proof of one"
                .to_string()
        }),
    }
}

impl Signers for Asking<'_> {
    fn issued(&self, reference: &KeyReference) -> Option<String> {
        let named = match reference {
            KeyReference::Thumbprint { sha1 } => NamedBy::Sha1(sha1),
            KeyReference::Ski { ski } => NamedBy::KeyIdentifier(ski),
            KeyReference::IssuerSerial { issuer, serial_hex } => {
                NamedBy::IssuerSerial(issuer, serial_hex)
            }
            _ => return None,
        };
        self.ws.deps().trust.signing_certificate(&named)
    }

    fn holder(&self, certificate: &str) -> Result<Holder, (NoHolder, String)> {
        let trust = &self.ws.deps().trust;
        match trust.signed_by(certificate, now_ms(), self.skew_s * 1000) {
            SignedBy::Issued(who) => self
                .holder_of_issued(&who)
                .map_err(|why| (NoHolder::Other, why)),
            SignedBy::Stored(on) => Ok(stored(on)),
            SignedBy::Unknown(Unknown::Nowhere(why)) => {
                Err((NoHolder::NotStored, why))
            }
            SignedBy::Unknown(Unknown::Twice(why)) => {
                Err((NoHolder::StoredTwice, why))
            }
            SignedBy::Nobody(why) => Err((NoHolder::Other, why)),
        }
    }

    fn ticket_identifier(&self, token: &[u8]) -> String {
        STANDARD.encode(sts_crypto::content_hash::sha1(token))
    }

    fn thumbprint(&self, certificate: &str) -> String {
        Cert::from(certificate)
            .der()
            .map(|der| hex_of(Hash::Sha256, &der))
            .unwrap_or_default()
    }

    fn stated_name(&self, certificate: &str) -> Option<(String, bool)> {
        Trust::stated_name(certificate)
    }

    /// One stored on an entry was named by whoever provisioned it, so it
    /// needs no path. In product one stored on nobody is left to the
    /// refusal for that.
    fn untrusted(
        &self,
        certificate: &str,
        named: bool,
    ) -> Option<(ErrorCode, String)> {
        const PURPOSE: &str = "wss-x509-token";
        let trust = &self.ws.deps().trust;
        if !trust.rules.applies(PURPOSE, None) || (self.verifies && !named) {
            return None;
        }
        let ask = Ask {
            named,
            ..Ask::default()
        };
        match trust.door.pinned(PURPOSE, &certificate.into(), &ask) {
            Ok(held) if held.ok => None,
            Ok(held) => {
                Some((held.code.unwrap_or(codes::STS_PKI_0238), held.why))
            }
            Err(fault) => Some((codes::STS_PKI_0238, fault.why)),
        }
    }

    fn revoked<'a>(
        &'a self,
        certificate: &'a str,
        holder: &'a Holder,
    ) -> Pending<'a, Option<String>> {
        Box::pin(async move {
            let trust = &self.ws.deps().trust;
            let revocation = trust.door.revocation();
            let cert = Cert::from(certificate);
            if !holder.stored {
                let Some(der) = cert.der() else {
                    return Some("it could not be read".to_string());
                };
                let verdict = revocation.local_verdict_for(&alone(der));
                return verdict.refused.then_some(verdict.why);
            }
            let material = Material {
                certificate: Some(cert),
                chain: Vec::new(),
                source: format!("\"{}\"'s message-signing key", holder.name),
            };
            match revocation.registered_verdict_for(&material).await {
                Ok(verdict) => verdict.refused.then_some(verdict.why),
                Err(fault) => {
                    let deps = self.ws.deps();
                    tracing::error!(
                        "{}wstrust: a signer's revocation status could not \
                         be asked for: {fault}",
                        sts_core::log::tag(codes::STS_PKI_0121)
                    );
                    deps.mode
                        .refuses_unknown_revocation_status()
                        .then(|| "its status could not be asked for".into())
                }
            }
        })
    }
}

impl OneTimeValues for Asking<'_> {
    /// Reserved, which already refuses it to everybody else; [`Asking::spent`]
    /// says it is spent once the request has its answer.
    fn spend<'a>(
        &'a self,
        value: &'a OneTimeValue,
    ) -> Pending<'a, Result<(), NotSpent>> {
        Box::pin(async move {
            let ask = ClaimAsk {
                format: value.format.to_string(),
                use_: value.used_for.to_string(),
                issuer: value.issuer.clone(),
                identifier: value.identifier.clone(),
                expires_at: value.expires_at_ms,
                client_id: String::new(),
                subject: value.subject.clone(),
                reserve: true,
            };
            match self.ws.deps().oauth.used.claim(&ask).await {
                Ok(handle) => {
                    self.claimed
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .insert(value.identifier.clone(), handle);
                    Ok(())
                }
                Err(NotClaimed::Replay(_)) => Err(NotSpent::Replay),
                Err(NotClaimed::Full { live, cap }) => Err(NotSpent::Store(
                    format!("it holds {live} of the {cap} it may"),
                )),
                Err(NotClaimed::Store(why)) => Err(NotSpent::Store(why)),
            }
        })
    }

    fn release<'a>(&'a self, value: &'a OneTimeValue) -> Pending<'a, ()> {
        Box::pin(async move {
            let held = self
                .claimed
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&value.identifier);
            if let Some(handle) = held {
                self.ws.deps().oauth.used.settle(&handle, false).await;
            }
        })
    }
}

impl Asking<'_> {
    /// What this request claimed and did not give back, spent.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn spent(&self) {
        let held: Vec<Handle> = self
            .claimed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain()
            .map(|(_, handle)| handle)
            .collect();
        for handle in held {
            self.ws.deps().oauth.used.settle(&handle, true).await;
        }
    }
}

impl Applications for Asking<'_> {
    fn protection_of(&self, applies_to: &str) -> Protection {
        let apps = self.ws.apps();
        let address = applies_to.trim();
        let row = some(address.to_string())
            .and_then(|at| apps.for_applies_to(&at).or_else(|| apps.get(&at)))
            .unwrap_or_default();
        let id = text(&row["identifier"]);
        let on = |key: &str| js::truthy(&self.setting(&id, key));
        let listed = |name: &str| -> Vec<String> {
            values_of(row["fields"].get(name))
                .into_iter()
                .filter(|one| !one.trim().is_empty())
                .collect()
        };
        // FAILS CLOSED: a requirement that does not parse is one.
        let asked = first(&row, "wstrustSignRequest");
        let parsed = match asked.trim().to_ascii_lowercase().as_str() {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        };
        let service = js::truthy(&self.setting("", "wstrust.signRequest"));
        Protection {
            accept_encrypted_elements: on("wstrust.acceptEncryptedElements"),
            encrypt_request: on("wstrust.encryptRequest"),
            request_elements: listed("wstrustEncryptRequestElements"),
            encrypt_response: on("wstrust.encryptResponse"),
            response_elements: listed("wstrustEncryptResponseElements"),
            recipient_ignores_key_usage: on("wstrust.recipientIgnoresKeyUsage"),
            encryption_certificate: first(&row, "wstrustEncryptionCertificate"),
            response_recipient_xpath: first(
                &row,
                "wstrustResponseRecipientXPath",
            ),
            encryption_algorithm: self.cipher(&id),
            key_transport_algorithm: self.transport(&id),
            sign_request: signature_required(
                some(asked).as_deref(),
                parsed,
                service,
            ),
            sign_request_elements: listed("wstrustSignRequestElements"),
            sign_response: on("wstrust.signResponse"),
            sign_response_elements: listed("wstrustSignResponseElements"),
            encrypt_before_signing: text(
                &self.setting(&id, "wstrust.responseProtectionOrder"),
            ) == "encrypt-then-sign",
            encrypt_signature: on("wstrust.encryptSignature"),
            holds_decryption_key: !first(&row, "wstrustDecryptionCertificate")
                .is_empty(),
            application: id,
        }
    }
}

impl Asking<'_> {
    // The one application whose decryption certificate a handle names. Held
    // by two it is neither's: the key would decide whose request it was.
    fn decryption_entry(&self, handle: &str) -> Option<Entry> {
        let realm = sts_core::realm::current();
        let base = self.ws.deps().registry.base_dn_of(&realm);
        let under = format!("ou=applications,{base}");
        let index = &self.ws.index;
        let mut held = index
            .holding(&realm.id, Field::DecryptionKey, handle)
            .into_iter()
            .map(|(_, entry)| entry)
            .filter(|entry| is_under(Some(&entry.dn), Some(&under)));
        let entry = held.next()?;
        let others = held.count();
        if others > 0 {
            tracing::warn!(
                "{}applications: {} applications hold one WS-Trust decryption \
                 certificate ({} is one); a request encrypted to it is opened \
                 by none of them.",
                tag(codes::STS_REG_0373),
                others + 1,
                entry.dn
            );
            return None;
        }
        Some(entry)
    }

    // `wstrustDecryptionKeyOf()`: the private key, opened for this request.
    fn decryption_key(&self, entry: &Entry) -> Option<DecryptionKey> {
        let held = entry
            .first("wstrustdecryptionprivatekey")
            .filter(|one| !one.is_empty())?;
        if !sts_crypto::secrets::is_encrypted_with_kek(held) {
            return Some(DecryptionKey::from_pem(held));
        }
        let keys = self.ws.deps().persistence.data_keys();
        let opened = keys.open(held, "wstrust-decryption-key");
        if opened.is_none() {
            tracing::warn!(
                "{}applications: the WS-Trust decryption key on {} is sealed \
                 and will not open under this process's key-encryption key. \
                 Issue or upload it again on the application's page.",
                tag(codes::STS_REG_0023),
                entry.dn
            );
        }
        opened.as_deref().map(DecryptionKey::from_pem)
    }
}

impl DecryptionKeys for Asking<'_> {
    fn holder_of(&self, handle: &str) -> Option<String> {
        let entry = self.decryption_entry(handle)?;
        let id = entry.first("appidentifier")?.to_string();
        let key = self.decryption_key(&entry).map(Arc::new);
        self.opened
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id.clone(), key);
        Some(id)
    }

    /// Of a holder that was just found by its certificate's handle.
    fn key_of(&self, application: &str) -> Option<Arc<DecryptionKey>> {
        self.opened
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(application)
            .cloned()
            .flatten()
    }

    fn realm_keys(&self) -> Vec<Arc<DecryptionKey>> {
        self.realm_keys.clone()
    }
}

impl RecipientTrust for Asking<'_> {
    fn encryption_recipient(
        &self,
        pem: &str,
        ignore_key_usage: bool,
        named: bool,
    ) -> Result<(), String> {
        let ask = Ask {
            named,
            ignore_key_usage,
            ..Ask::default()
        };
        let door = &self.ws.deps().trust.door;
        match door.pinned("encryption-recipient", &pem.into(), &ask) {
            Ok(held) if held.ok => Ok(()),
            Ok(held) => Err(held.why),
            Err(fault) => Err(fault.why),
        }
    }
}

impl IssuancePolicy for Asking<'_> {
    fn registered(&self, identifier: &str) -> bool {
        let row = self.ws.apps().get(identifier);
        row.is_some_and(|row| js::truthy(&row["registeredBy"]))
    }

    /// Asked of an application's own token as of a person's, as in Node: the
    /// gate knows an application by its name.
    fn may_issue(&self, asked: &IssueQuestion<'_>) -> Result<(), NotAllowed> {
        let mut question = json!({
            "application": asked.application,
            "subject": {
                "kind": "user", "name": asked.subject,
                "authenticated": asked.authenticated,
            },
            "claims": Json::Null,
        });
        if let Some(actor) = asked.actor.filter(|a| !a.is_empty()) {
            question["actor"] = json!(actor);
        }
        let made = asked.signs_in.and_then(|who| self.assess(who));
        if let Some((_, facts)) = &made {
            question["risk"] = facts.clone();
        }
        let answer =
            self.ws.shared.issuance.check(Kind::WsTrustToken, &question);
        if let Some((assessment, _)) = made {
            self.settled(asked.subject, assessment, &answer);
        }
        if answer.allowed {
            return Ok(());
        }
        Err(NotAllowed {
            why: answer.why.to_string(),
            retiring: answer.code == Some(codes::STS_CORE_0121),
        })
    }

    fn needs_a_role(&self, subject: &str, application: &str) -> Option<String> {
        let session = json!({ "user": { "username": subject } });
        let issuance = &self.ws.shared.issuance;
        issuance.role_choice_owed(&session, application).then(|| {
            format!(
                "\"{application}\" needs a dynamic role that \"{subject}\" \
                 chooses at the sign-in screen, which WS-Trust has not got. \
                 Sign in to the application in a browser."
            )
        })
    }
}

impl DelegationPolicy for Asking<'_> {
    fn may_act_names(&self, may_act: &Json, actor: &ActorNames) -> bool {
        delegation_policy::may_act_names(
            may_act,
            &actor.sub,
            &actor.iss,
            &actor.aliases,
        )
    }

    fn decide(&self, asked: &DelegationQuestion<'_>) -> DelegationDecision {
        let question = delegation_policy::Question {
            protocol: PROTOCOL.to_string(),
            requested: match asked.requested {
                DelegationElement::ActAs => "delegation",
                DelegationElement::OnBehalfOf => "impersonation",
            }
            .to_string(),
            actor: asked.actor.to_string(),
            subject: asked.subject.to_string(),
            source: asked.source.to_vec(),
            targets: some(asked.target.to_string()).into_iter().collect(),
            target_kind: "appliesTo".to_string(),
            may_act_present: asked.may_act_present,
            may_act_names_actor: asked.may_act_names_actor,
        };
        let Some(policy) = &self.ws.deps().oauth.tokens.delegation else {
            // Nobody to ask is a refusal in every mode.
            return DelegationDecision {
                refused: Some((
                    FailedRule::Policy,
                    "the delegation policy is not available".to_string(),
                )),
                enforced: true,
                names_the_actor: true,
                intermediary: String::new(),
                target: asked.target.to_string(),
                authorized_by: String::new(),
            };
        };
        let decided = policy.decide(&question);
        let rule = match decided.refusal.as_str() {
            "may-act" => FailedRule::MayAct,
            "intermediary" => FailedRule::Intermediary,
            "policy" => FailedRule::Policy,
            "semantics" => FailedRule::Semantics,
            "authority" => FailedRule::Authority,
            "no-target" | "unregistered-target" | "targets" => {
                FailedRule::Target
            }
            _ => FailedRule::Other,
        };
        let target = decided.targets.first().map(|t| t.application.clone());
        DelegationDecision {
            refused: (!decided.allowed).then(|| (rule, decided.why.clone())),
            enforced: decided.enforced,
            names_the_actor: decided.semantics == "delegation",
            intermediary: decided.intermediary.clone(),
            target: target
                .and_then(some)
                .unwrap_or_else(|| asked.target.to_string()),
            authorized_by: delegation_policy::row_text(&decided),
        }
    }
}

impl Asking<'_> {
    // What a SAML token of the Issue is about: it has no session.
    fn configured(&self) -> SamlClaims<'_> {
        SamlClaims(&self.ws.deps().oauth.tokens.custom)
    }
}

/// THE CLAIMS AN APPLICATION'S SETTINGS ADD, from the one port every token of
/// this service asks (`stats.jwtClaims()`, `stats.samlAttributes()`).
impl Claims for Asking<'_> {
    // `applicationClaims()`.
    fn access_token(&self, about: &ClaimQuestion<'_>) -> Map<String, Json> {
        let deps = self.ws.deps();
        let Some(sets) = &deps.oauth.tokens.custom else {
            return Map::new();
        };
        let somebody = !matches!(about.username, "" | "anonymous");
        let (name, user) = if somebody {
            (
                about.username,
                deps.oauth.tokens.people.user_for(about.username),
            )
        } else {
            ("", Json::Null)
        };
        let of = |key: &str| sts_registers::js::or_empty(user.get(key));
        sets.jwt_claims(
            "access_token",
            &json!({ "username": name, "sub": about.sub,
                "email": of("email"), "name": of("name"),
                "given_name": of("given_name"),
                "family_name": of("family_name"),
                "client_id": about.client_id, "audience": about.audience,
                "application": about.application }),
        )
    }

    fn scope(&self, application: &str) -> String {
        let Some(row) = self.ws.apps().get(application) else {
            return String::new();
        };
        let held: Vec<String> = values_of(row["fields"].get("wstrustJwtScope"))
            .iter()
            .map(|one| one.trim().to_string())
            .filter(|one| !one.is_empty())
            .collect();
        if held.is_empty() {
            return String::new();
        }
        let client = self.application_of(&row).client_id;
        let scopes = &self.ws.deps().oauth.tokens.scopes;
        scopes
            .narrow(&held.join(" "), &client, DOOR)
            .trim()
            .to_string()
    }

    fn may_act(&self, sub: &str) -> Option<Json> {
        let policy = self.ws.deps().oauth.tokens.delegation.as_ref()?;
        let name = self.name(sub).unwrap_or_else(|| sub.to_string());
        policy.may_act_claim_for(&name)
    }

    fn issued(
        &self,
        version: &str,
        at: &Instants,
        subject: &str,
        audience: &str,
    ) {
        let register = &self.ws.deps().artifacts;
        note_assertion(register, version, at, subject, audience);
    }

    fn saml2(
        &self,
        subject: &str,
        audience: &str,
        application: &str,
    ) -> Vec<AttributeRow> {
        self.configured().saml2(About {
            subject,
            audience,
            application,
            session_id: "",
        })
    }

    fn saml11(
        &self,
        subject: &str,
        audience: &str,
        application: &str,
    ) -> Vec<Attribute11> {
        self.configured().saml11(About {
            subject,
            audience,
            application,
            session_id: "",
        })
    }
}

/// The client certificate the handshake verified.
pub(super) struct Connection<'a> {
    asking: &'a Asking<'a>,
    revoked: Option<String>,
    der: Vec<u8>,
    /// Whose it is, where this service issued it.
    identity: Option<Identity>,
}

impl<'a> Connection<'a> {
    /// `None` for no certificate, or one that did not verify: neither is a
    /// credential.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn of(asking: &'a Asking<'a>) -> Option<Connection<'a>> {
        let peer = asking.visit.client.as_ref()?;
        let revoked = peer.revocation_refused.as_ref().map(|r| r.2.clone());
        // It verified and was then refused, or it did not verify at all.
        let refused = revoked.is_some()
            || peer.issued.as_ref().is_some_and(|i| i.issued_here);
        if !peer.verified && !refused {
            return None;
        }
        let trust = &asking.ws.deps().trust;
        Some(Connection {
            identity: trust.identity_of(&alone(peer.der.clone())),
            der: peer.der.clone(),
            asking,
            revoked,
        })
    }
}

impl ConnectionCertificate for Connection<'_> {
    fn revoked(&self) -> Option<String> {
        self.revoked.clone()
    }

    fn gate(&self) -> GateAnswer {
        let Some(who) = &self.identity else {
            let trust = &self.asking.ws.deps().trust;
            return match trust.stored_on(&self.der) {
                Ok(on) => GateAnswer::Holder(stored(on)),
                Err(Unknown::Nowhere(why)) => GateAnswer::NotStored(why),
                Err(Unknown::Twice(why)) => GateAnswer::StoredTwice(why),
            };
        };
        if !who.why.is_empty() {
            return GateAnswer::NotAnIdentity(who.why.clone());
        }
        let here = sts_core::realm::current_id();
        if who.scope != here {
            return GateAnswer::NotAnIdentity(format!(
                "the certificate is a TLS client certificate issued in the \
                 \"{}\" realm and this request is in \"{here}\"; a realm's \
                 authority vouches for that realm's people and nobody else's",
                who.scope
            ));
        }
        match self.asking.holder_of_issued(who) {
            Ok(holder) => GateAnswer::Holder(holder),
            Err(why) => GateAnswer::NotAnIdentity(why),
        }
    }

    /// One stored on an entry was found there a moment ago.
    fn still_held(&self, holder: &Holder) -> bool {
        if holder.stored {
            return true;
        }
        let trust = &self.asking.ws.deps().trust;
        self.identity.as_ref().is_some_and(|w| trust.still_held(w))
    }
}

#[cfg(test)]
mod tests {
    use super::{service_principal, unshown};
    use serde_json::json;
    use sts_oauth::mtls::certificate_thumbprint;

    #[test]
    fn a_bound_token_is_its_holders_alone() {
        let mine = b"mine".as_slice();
        let thumbprint = certificate_thumbprint(mine);
        let asked = |cnf: serde_json::Value, shown: Option<&[u8]>| {
            unshown("a.b.c", &json!({ "sub": "ann", "cnf": cnf }), shown)
        };
        let certificate = json!({ "x5t#S256": thumbprint });
        for shown in [None, Some(b"".as_slice()), Some(b"another".as_slice())] {
            let why = asked(certificate.clone(), shown).unwrap();
            assert!(why.contains("client certificate"), "{why}");
        }
        assert_eq!(asked(certificate, Some(mine)), None);
        // The certificate does not answer for the key.
        let both = json!({ "x5t#S256": thumbprint, "jkt": "k" });
        for (cnf, shown) in [
            (json!({ "jkt": "k" }), None),
            (json!({ "jkt": "k" }), Some(mine)),
            (both, Some(mine)),
        ] {
            let why = asked(cnf, shown).unwrap();
            assert!(why.contains("bound to a key"), "{why}");
        }
        assert_eq!(unshown("a.b.c", &json!({ "sub": "ann" }), None), None);
    }

    #[test]
    fn a_service_principal_is_named_by_either() {
        let row = json!({ "fields": {
            "krb5ServicePrincipalName": ["host@R", "HTTP/a.example@R.EXAMPLE"],
        } });
        let named = Some(("HTTP/a.example".into(), "R.EXAMPLE".into()));
        assert_eq!(service_principal("urn:app", &row), named);
        assert_eq!(service_principal("HTTP/a.example@R.EXAMPLE", &row), named);
        assert_eq!(service_principal("urn:app", &json!({})), None);
        let odd = json!({ "fields": {
            "krb5ServicePrincipalName": ["/a@R", "HTTP/a b@R", "HTTP/a@R@S"],
        } });
        assert_eq!(service_principal("x", &odd), None);
    }
}
