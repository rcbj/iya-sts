// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `/admin-api/certificates` (`admin-core/certificate_views.ts`): every
//! certificate this service holds, where each appears, one of them whole
//! with the path it builds, and a pasted bundle read for the console.
//!
//! The catalogue is built for each question and keyed by the certificate's
//! SHA-256: a copy kept between two would answer for a hierarchy that was
//! replaced. A source that fails costs its own rows and no others.

use std::collections::HashMap;

use chrono::Utc;
use indexmap::IndexMap;
use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::realm;
use sts_enroll::wiring::Families;
use sts_mgmt_api::paging::{Options, Paging};
use sts_mgmt_api::request::Query;
use sts_mgmt_api::setup::Answered;
use sts_pki::authority::Authority;
use sts_pki::fields::{certificate_facts, CertificateFacts};
use sts_pki::listener::{split_pem_certificates, ListenerCertificate};
use sts_pki::x509::{details, keys, read, time, Certificate};
use sts_registers::js;

use super::{ok, pki_tree};
use crate::family::HeldCertificate;
use crate::listeners::Listeners;

/// `INSPECT_MAX_CHARS` and `INSPECT_MAX_CERTIFICATES`.
const MAX_CHARS: usize = 262_144;
const MAX_CERTIFICATES: usize = 64;

/// One certificate, everywhere it appears, and what its holder keeps as
/// its chain.
struct Held {
    pem: String,
    appearances: Vec<(String, &'static str)>,
    chain_hint: Vec<String>,
}

impl Held {
    fn drawn(&self) -> Json {
        let rows = self.appearances.iter();
        rows.map(|(label, at)| json!({ "label": label, "where": at }))
            .collect()
    }

    /// An authority's, or this service's own: what a path may be built
    /// from. A holder's certificate signs nothing.
    fn may_be_above(&self) -> bool {
        let holders = ["applications", "persons"];
        self.appearances.iter().any(|(_, at)| !holders.contains(at))
    }

    fn is_spiffe_anchor(&self) -> bool {
        self.appearances.iter().any(|(label, at)| {
            let label = label.to_lowercase();
            *at == "spiffe"
                && (label.contains("anchor") || label.contains("root"))
        })
    }
}

#[derive(Default)]
struct Catalogue(IndexMap<String, Held>);

impl Catalogue {
    fn add(
        &mut self,
        pem: &str,
        label: String,
        at: &'static str,
        chain: Vec<String>,
    ) {
        if !pem.contains("BEGIN CERTIFICATE") {
            return;
        }
        let Ok(der) = keys::pem_to_der(pem) else {
            return;
        };
        let held = self.0.entry(details::fingerprint_of(&der));
        let held = held.or_insert_with(|| Held {
            pem: pem.to_string(),
            appearances: Vec::new(),
            chain_hint: Vec::new(),
        });
        let seen = (label, at);
        if !held.appearances.contains(&seen) {
            held.appearances.push(seen);
        }
        for one in chain {
            if !one.is_empty() && !held.chain_hint.contains(&one) {
                held.chain_hint.push(one);
            }
        }
    }

    /// A tier of the hierarchy, where it was built.
    fn tier(&mut self, tier: &Json, label: String) {
        self.add(
            &js::or_empty(tier.get("certificatePem")),
            label,
            "pki",
            vec![],
        );
    }

    fn candidates(&self) -> Vec<String> {
        let above = self.0.values().filter(|one| one.may_be_above());
        above.map(|one| one.pem.clone()).collect()
    }
}

/// What a row of the list says, and what it is searched by.
struct Facts {
    subject: String,
    issuer: String,
    not_after: String,
}

fn facts_of(pem: &str) -> Facts {
    match Certificate::from_pem(pem) {
        Ok(cert) => Facts {
            subject: cert.subject(),
            issuer: cert.issuer(),
            not_after: time::iso(&cert.not_after),
        },
        Err(e) => {
            tracing::debug!("a held certificate does not parse: {e}");
            Facts {
                subject: String::new(),
                issuer: String::new(),
                not_after: String::new(),
            }
        }
    }
}

/// `normalFingerprint()`: 64 hexadecimal digits, colons and spaces aside.
fn normal_fingerprint(text: &str) -> Option<String> {
    let hex: String = text
        .chars()
        .filter(|c| *c != ':' && !c.is_whitespace())
        .collect::<String>()
        .to_lowercase();
    let digits = hex.bytes().all(|b| b.is_ascii_hexdigit());
    (hex.len() == 64 && digits).then_some(hex)
}

fn answered(status: u16, code: ErrorCode, sentence: String) -> Answered {
    Answered {
        status,
        body: json!({ "ok": false, "errors": [sentence] }),
        code: Some(code),
    }
}

/// `publishedCertificateFor('jose', 'RS256', …)`'s, as PEM again: the
/// hierarchy files a certificate as its base64.
fn wrapped(base64: &str) -> String {
    let armoured = format!(
        "-----BEGIN CERTIFICATE-----\n{base64}\n-----END CERTIFICATE-----"
    );
    keys::pem_to_der(&armoured)
        .map(|der| keys::der_to_pem(&der, "CERTIFICATE"))
        .unwrap_or_default()
}

/// What the catalogue is read from.
pub(crate) struct CertificateViews<'a> {
    pub authority: &'a Authority,
    pub families: &'a Families,
    pub applications: Vec<Json>,
    pub signing_keys: Option<sts_store::key_sets::KeySet>,
    pub listeners: Option<&'a Listeners>,
    /// What the protocol families hold (SPIFFE's authorities).
    pub others: Vec<HeldCertificate>,
}

impl CertificateViews<'_> {
    fn hierarchy(&self, into: &mut Catalogue) {
        let here = realm::current_id();
        let tree = pki_tree::tree(self.authority, self.families, &here);
        into.tier(&tree["root"], "Service Root CA".into());
        for scope in tree["scopes"].as_array().into_iter().flatten() {
            let branch = if scope["kind"] == "process" {
                "process".to_string()
            } else {
                format!("realm {here}")
            };
            into.tier(
                &scope["intermediate"],
                format!("Intermediate CA ({branch})"),
            );
            for one in scope["issuing"].as_array().into_iter().flatten() {
                let label = js::or_empty(one.get("label"));
                into.tier(&one["ca"], format!("{label} Issuing CA ({branch})"));
                for cert in one["certified"].as_array().into_iter().flatten() {
                    into.add(
                        &js::or_empty(cert.get("certificatePem")),
                        format!(
                            "{} (certified by the {label} Issuing CA)",
                            js::or_empty(cert.get("label"))
                        ),
                        "pki",
                        js::strings(cert.get("chainPem")),
                    );
                }
            }
        }
        for one in self.authority.objects(&here) {
            let subject = js::or_empty(one.get("subject"));
            let kind = if one["ca"] == true {
                "CA"
            } else {
                "certificate"
            };
            let name = if subject.is_empty() {
                js::or_empty(one.get("id"))
            } else {
                subject
            };
            into.tier(&one, format!("Workbench {kind} — {name}"));
        }
    }

    fn signing_key(&self, into: &mut Catalogue) {
        let Some(set) = &self.signing_keys else {
            return;
        };
        let own = js::or_empty(set.blob.get("certPem"));
        let row = self.authority.raw_row_for(&realm::current_id());
        let published = row.zip(set.kid()).and_then(|(row, kid)| {
            sts_store::key_sets::published_in(&row, "jose", "RS256", &kid)
        });
        let label = "Signing key (RS256), published certificate".to_string();
        let Some((cert, chain)) = published else {
            into.add(&own, label, "keys", vec![]);
            return;
        };
        let chain = chain.iter().map(|one| wrapped(one)).collect();
        into.add(&wrapped(&cert), label, "keys", chain);
        into.add(
            &own,
            "Signing key (RS256), the self-signed certificate it was \
             generated with"
                .into(),
            "keys",
            vec![],
        );
    }

    fn listeners(&self, into: &mut Catalogue) {
        let Some(listeners) = self.listeners else {
            return;
        };
        let material = listeners
            .material
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for one in &material.certificates {
            let ListenerCertificate {
                cert_pem,
                chain_pem,
                algorithm,
                ..
            } = one;
            into.add(
                cert_pem,
                format!("TLS listener certificate ({algorithm})"),
                "tls",
                chain_pem.clone(),
            );
            for pem in chain_pem {
                into.add(
                    pem,
                    "TLS listener certificate chain".into(),
                    "tls",
                    vec![],
                );
            }
        }
    }

    /// `addAuthorities()`: what this service signs and presents with.
    fn authorities(&self) -> Catalogue {
        let mut out = Catalogue::default();
        self.hierarchy(&mut out);
        self.signing_key(&mut out);
        self.listeners(&mut out);
        for one in &self.others {
            out.add(&one.pem, one.label.clone(), one.at, vec![]);
        }
        out
    }

    /// `addHolders()`: the key pairs issued to applications and people.
    fn holders(&self, into: &mut Catalogue) {
        const KINDS: [(&str, &str, &str, &str); 2] = [
            (
                "jwt",
                "RFC 7523",
                "oauthAssertionCertificate",
                "oauthAssertionCertificateChain",
            ),
            (
                "saml",
                "RFC 7522",
                "oauthSamlAssertionCertificate",
                "oauthSamlAssertionCertificateChain",
            ),
        ];
        for one in &self.applications {
            let id = js::or_empty(one.get("identifier"));
            for (_, profile, certificate, chain) in KINDS {
                let field = |name| js::or_empty(one["fields"].get(name));
                into.add(
                    &field(certificate),
                    format!("Application \"{id}\", {profile} key pair"),
                    "applications",
                    split_pem_certificates(&field(chain)),
                );
            }
        }
        for one in self.families.assertion_keys.holders() {
            let name = js::or_empty(one.get("username"));
            for (kind, profile, _, _) in KINDS {
                for key in one[kind]["keys"].as_array().into_iter().flatten() {
                    let label = match js::or_empty(key.get("label")) {
                        none if none.is_empty() => none,
                        own => format!(" \"{own}\""),
                    };
                    into.add(
                        &js::or_empty(key.get("certificatePem")),
                        format!("Person \"{name}\", {profile} key pair{label}"),
                        "persons",
                        split_pem_certificates(&js::or_empty(
                            key.get("chainPem"),
                        )),
                    );
                }
            }
        }
    }

    /// `anchorsOf()`: the self-signed certificates a path may end at and
    /// be trusted.
    fn anchors(&self, catalogue: &Catalogue) -> HashMap<String, String> {
        let spiffe =
            catalogue.0.iter().filter(|(_, one)| one.is_spiffe_anchor());
        let said = "a SPIFFE trust anchor this service publishes";
        let mut out: HashMap<String, String> = spiffe
            .map(|(id, _)| (id.clone(), said.to_string()))
            .collect();
        let root = self.authority.service_root();
        let root = root.map(|r| js::or_empty(r.get("certificatePem")));
        if let Some(Ok(der)) = root.map(|pem| keys::pem_to_der(&pem)) {
            out.insert(
                details::fingerprint_of(&der),
                "this service's Root CA".into(),
            );
        }
        out
    }

    /// `GET /admin-api/certificates`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn view(&self, query: &Query) -> Answered {
        let wanted = js::or_empty(query.get("certificate"));
        if wanted.trim().is_empty() {
            ok(self.list(query))
        } else {
            self.one(&wanted)
        }
    }

    /// `ownDetailsView()` (#2302): one certificate a person holds, which the
    /// caller found on their own entry. Nothing is looked up across the
    /// realm; its path is built over this realm's authorities alone.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn own_view(&self, pem: &str) -> Result<Json, String> {
        let catalogue = self.authorities();
        let all: Vec<String> =
            catalogue.0.values().map(|one| one.pem.clone()).collect();
        let anchors = self.anchors(&catalogue);
        let model = details::details_for(pem, &all, &anchors, Utc::now())
            .map_err(|e| e.to_string())?;
        let own = json!([{ "label": "Your entry", "where": "persons" }]);
        Ok(shown(model, own))
    }

    fn list(&self, query: &Query) -> Json {
        let mut catalogue = self.authorities();
        self.holders(&mut catalogue);
        let needle = js::or_empty(query.get("q")).to_lowercase();
        let rows: Vec<Json> = catalogue
            .0
            .iter()
            .filter_map(|(fingerprint, held)| {
                let known = facts_of(&held.pem);
                let labels = held.appearances.iter().map(|(l, _)| l.as_str());
                let text = [known.subject.as_str(), known.issuer.as_str()]
                    .into_iter()
                    .chain(labels)
                    .collect::<Vec<_>>()
                    .join(" ");
                text.to_lowercase().contains(&needle).then(|| {
                    json!({
                        "fingerprint": fingerprint,
                        "subject": known.subject,
                        "issuer": known.issuer,
                        "notAfter": known.not_after,
                        "selfIssued": !known.subject.is_empty()
                            && known.subject == known.issuer,
                        "appearances": held.drawn(),
                    })
                })
            })
            .collect();
        let page = Paging::of(query, rows.len(), Options::default());
        let paging = page.to_json();
        json!({
            "realm": realm::current_id(),
            "total": catalogue.0.len(),
            "matched": rows.len(),
            "page": page.page,
            "pages": page.pages,
            "perPage": page.per_page,
            "firstRow": paging["firstRow"],
            "lastRow": paging["lastRow"],
            "certificates": page.slice(&rows),
        })
    }

    fn one(&self, asked: &str) -> Answered {
        let Some(fingerprint) = normal_fingerprint(asked) else {
            let shown: String = asked.chars().take(80).collect();
            return answered(
                400,
                codes::STS_ADMIN_0640,
                format!(
                    "\"{shown}\" is not a SHA-256 certificate fingerprint. It \
                     is 64 hexadecimal digits, with or without colons — the \
                     value /admin/pki prints in its SHA-256 column."
                ),
            );
        };
        let mut catalogue = self.authorities();
        if !catalogue.0.contains_key(&fingerprint) {
            self.holders(&mut catalogue);
        }
        let Some(held) = catalogue.0.get(&fingerprint) else {
            return answered(
                404,
                codes::STS_ADMIN_0641,
                format!(
                    "No certificate with the SHA-256 fingerprint {fingerprint} \
                     is held in the \"{}\" realm. A details view shows only \
                     what this service holds — the certificate authority tree, \
                     the signing keys, the TLS listeners, the SPIFFE \
                     authorities and the key pairs issued to applications and \
                     people in this realm — and a certificate from another \
                     realm is opened under that realm's prefix. A certificate \
                     that was reissued has a new fingerprint.",
                    realm::current_id()
                ),
            );
        };
        let mut candidates = catalogue.candidates();
        candidates.extend(held.chain_hint.iter().cloned());
        let anchors = self.anchors(&catalogue);
        let found =
            details::details_for(&held.pem, &candidates, &anchors, Utc::now());
        match found {
            Ok(model) => ok(shown(model, held.drawn())),
            Err(e) => {
                tracing::error!(
                    "{}certificate_views: the certificate {} could not be \
                     described: {}",
                    sts_core::log::tag(codes::STS_ADMIN_0642),
                    fingerprint,
                    e
                );
                answered(
                    500,
                    codes::STS_ADMIN_0642,
                    format!(
                        "The certificate {fingerprint} is held here and could \
                         not be described: {e}"
                    ),
                )
            }
        }
    }

    /// `POST /admin-api/console/certificates/{action}`. It writes nothing.
    #[tracing::instrument(level = "debug", skip(self, body))]
    pub(crate) fn act(&self, action: &str, body: &Json) -> Answered {
        if action != "inspect" {
            return answered(
                400,
                codes::STS_ADMIN_0955,
                format!("Unknown action \"{action}\". The one is: inspect."),
            );
        }
        match self.inspect(body) {
            Ok(view) => ok(view),
            Err((code, why)) => Answered {
                status: 400,
                body: json!({ "ok": false, "errors": [why],
                              "certificates": [], "issuer": null,
                              "bindings": [] }),
                code: Some(code),
            },
        }
    }

    /// `inspectView()`: a pasted bundle, and the values the first
    /// certificate of it could be bound to a person by.
    fn inspect(&self, body: &Json) -> Result<Json, (ErrorCode, String)> {
        let text = js::or_empty(body.get("pem"));
        let refused = |why: String| Err((codes::STS_ADMIN_0953, why));
        // JavaScript's length: UTF-16 units.
        if text.encode_utf16().count() > MAX_CHARS {
            return refused(format!(
                "The text is longer than {MAX_CHARS} characters."
            ));
        }
        let blocks = split_pem_certificates(&text);
        if blocks.is_empty() {
            return refused(
                "The text holds no PEM certificate (-----BEGIN \
                 CERTIFICATE-----)."
                    .into(),
            );
        }
        if blocks.len() > MAX_CERTIFICATES {
            return refused(format!(
                "The text holds {} certificates, more than \
                 {MAX_CERTIFICATES}.",
                blocks.len()
            ));
        }
        let mut read = Vec::new();
        for (i, block) in blocks.iter().enumerate() {
            let one = Pasted::read(block).map_err(|why| {
                let n = i + 1;
                (
                    codes::STS_ADMIN_0954,
                    format!("Certificate {n} could not be read: {why}."),
                )
            })?;
            read.push(one);
        }
        let shown: Vec<Json> = read.iter().map(Pasted::drawn).collect();
        let (mut issuer, mut bindings) = (Json::Null, Vec::new());
        if body["bindings"] == true {
            let above = self.issuer_of(&read);
            if let Some((one, from)) = &above {
                issuer = json!({ "subject": one.facts.subject,
                                 "spkiSha256": one.facts.spki_sha256,
                                 "from": from });
            }
            bindings = read[0].bindings(above.as_ref().map(|(one, _)| one));
        }
        Ok(json!({ "ok": true, "errors": [], "certificates": shown,
                   "issuer": issuer, "bindings": bindings }))
    }

    /// Who signed the first certificate: one of the bundle's others, or an
    /// anchor of the client truststore.
    fn issuer_of(&self, read: &[Pasted]) -> Option<(Pasted, &'static str)> {
        let anchors = self.listeners.map(|l| l.truststore.list());
        let anchors = anchors.iter().flatten().map(|a| (&a.pem, "truststore"));
        let bundle = read.iter().skip(1).map(|one| (&one.pem, "bundle"));
        bundle.chain(anchors).find_map(|(pem, from)| {
            let above = Pasted::read(pem).ok()?;
            let signed = read::verify_signature(&read[0].cert, &above.cert);
            matches!(signed, Ok(true)).then_some((above, from))
        })
    }
}

fn shown(model: Json, appearances: Json) -> Json {
    let pem = js::or_empty(model["certificate"].get("pem"));
    let mut out = json!({
        "ok": true, "realm": realm::current_id(),
        "appearances": appearances, "pqc": details::pqc_of(&pem),
    });
    if let (Some(out), Json::Object(model)) = (out.as_object_mut(), model) {
        out.extend(model);
    }
    out
}

/// One certificate of a pasted bundle.
struct Pasted {
    pem: String,
    cert: Certificate,
    facts: CertificateFacts,
}

impl Pasted {
    fn read(pem: &str) -> Result<Pasted, String> {
        let cert = Certificate::from_pem(pem).map_err(|e| e.to_string())?;
        let facts = certificate_facts(&cert.der)?;
        Ok(Pasted {
            pem: pem.trim_end().to_string(),
            cert,
            facts,
        })
    }

    fn drawn(&self) -> Json {
        let f = &self.facts;
        let uuids: Vec<&String> = f
            .san
            .uri
            .iter()
            .filter(|uri| uri.to_lowercase().starts_with("urn:uuid:"))
            .collect();
        json!({
            "pem": self.pem,
            "subject": f.subject,
            "issuer": f.issuer,
            "serialHex": f.serial_hex,
            "notBefore": time::iso(&self.cert.not_before),
            "notAfter": time::iso(&self.cert.not_after),
            "ca": f.ca,
            "selfIssued": f.self_issued,
            "fingerprint256": f.fingerprint256,
            "sha256": details::fingerprint_of(&self.cert.der),
            "spkiSha256": f.spki_sha256,
            "ski": f.ski,
            "keyUsage": f.key_usage.clone().unwrap_or_default(),
            "extendedKeyUsage": f.eku.clone().unwrap_or_default(),
            "cardUuids": uuids,
        })
    }

    /// The canonical values (`CertificateBinding.bindingValueOf()`) this
    /// certificate is bound by: its key, and with its issuer known the
    /// serial number or the key identifier under it.
    fn bindings(&self, issuer: Option<&Pasted>) -> Vec<Json> {
        let f = &self.facts;
        let row = |method: &str, rest: String| json!({ "method": method, "value": format!("{method}:{rest}") });
        let mut out = vec![row("spki-sha256", f.spki_sha256.to_lowercase())];
        let Some(above) = issuer else {
            return out;
        };
        let above = above.facts.spki_sha256.to_lowercase();
        let hex = |text: &str| -> String {
            text.to_lowercase().chars().filter(|c| *c != ':').collect()
        };
        let serial = hex(&f.serial_hex);
        let serial = match serial.trim_start_matches('0') {
            "" if !serial.is_empty() => "0",
            digits => digits,
        };
        if !serial.is_empty() && serial.len() <= 40 {
            out.push(row("issuer-serial", format!("{above}:{serial}")));
        }
        let ski = hex(&f.ski);
        if !ski.is_empty() && ski.len() <= 128 && ski.len() % 2 == 0 {
            out.push(row("issuer-ski", format!("{above}:{ski}")));
        }
        out
    }
}
