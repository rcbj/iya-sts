// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHOSE DATA IT IS, AND WHO ACCEPTED ITS TERMS (`risk/risk_terms.ts`).
//!
//! An administrator accepts a provider's terms once, before the first of
//! its files is kept. The acceptance names the exact text by its digest, so
//! a change of the text here asks again. The texts are Node's to the
//! letter: both services read one register of acceptances.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_crypto::content_hash::sha256_hex;
use sts_store::risk::Acceptance;

use crate::ports::DatasetPorts;
use crate::refusal::Refusal;
use crate::store::RiskStore;

/// Who publishes a dataset, and under what terms.
#[derive(Debug)]
pub struct Provider {
    pub id: &'static str,
    pub title: &'static str,
    pub licence: &'static str,
    pub licence_name: &'static str,
    pub licence_url: &'static str,
    pub attribution: &'static str,
    pub url: &'static str,
    pub terms_url: &'static str,
    pub supported: bool,
    /// Published for everybody to consult: nothing to accept.
    pub no_acceptance: bool,
    pub terms: &'static str,
}

pub static PROVIDERS: [Provider; 9] = [
    Provider {
        id: "dbip-lite",
        title: "DB-IP Lite",
        licence: "CC-BY-4.0",
        licence_name: "CC BY 4.0",
        licence_url: "https://creativecommons.org/licenses/by/4.0/",
        attribution: "IP Geolocation by DB-IP",
        url: "https://db-ip.com",
        terms_url: "https://db-ip.com/db/lite.php",
        supported: true,
        no_acceptance: false,
        terms: "CC BY 4.0. A web application must link back to DB-IP on the \
                pages that display or use its results; this service draws that \
                link, with the licence, wherever a result is shown. The \
                recommended default for geolocation and ASN: attribution and \
                no ShareAlike.",
    },
    Provider {
        id: "ipinfo-lite",
        title: "IPinfo Lite",
        licence: "CC-BY-SA-4.0",
        licence_name: "CC BY-SA 4.0",
        licence_url: "https://creativecommons.org/licenses/by-sa/4.0/",
        attribution: "IP address data powered by IPinfo",
        url: "https://ipinfo.io",
        terms_url: "https://ipinfo.io/lite",
        supported: true,
        no_acceptance: false,
        terms: "CC BY-SA 4.0 — ShareAlike. IPinfo data must remain isolated in \
                this deployment's database; do not bundle it with a software \
                distribution. Nothing IPinfo-derived is distributed with \
                iya-sts, and a deployment that distributes its own populated \
                database has ShareAlike to resolve first. DB-IP Lite covers \
                the same country and ASN data without ShareAlike.",
    },
    Provider {
        id: "tor-project",
        title: "Tor Project exit list",
        licence: "as published by the Tor Project",
        licence_name: "",
        licence_url: "",
        attribution: "Tor exit list from the Tor Project",
        url: "https://check.torproject.org/torbulkexitlist",
        terms_url: "",
        supported: true,
        no_acceptance: false,
        terms: "Published by the Tor Project; check the terms of the exact \
                list you download. Administrator-supplied, never shipped.",
    },
    Provider {
        id: "firehol",
        title: "FireHOL blocklist-ipsets",
        licence: "per constituent list",
        licence_name: "",
        licence_url: "",
        attribution: "FireHOL blocklist-ipsets",
        url: "https://github.com/firehol/blocklist-ipsets",
        terms_url: "https://github.com/firehol/blocklist-ipsets",
        supported: true,
        no_acceptance: false,
        terms: "An AGGREGATE: each constituent list (level 1 carries DShield, \
                Feodo, Fullbogons and Spamhaus DROP, among others) has terms \
                of its own, which the aggregate does not replace. \
                Administrator-supplied and used internally; iya-sts neither \
                ships nor redistributes it.",
    },
    Provider {
        id: "operator",
        title: "The operator",
        licence: "as supplied by the operator",
        licence_name: "",
        licence_url: "",
        attribution: "",
        url: "",
        terms_url: "",
        supported: true,
        no_acceptance: false,
        terms: "The operator's own list, under whatever terms the operator \
                holds it. Nothing to accept.",
    },
    Provider {
        id: "maxmind-geolite2",
        title: "MaxMind GeoLite2",
        licence: "GeoLite EULA",
        licence_name: "GeoLite EULA",
        licence_url: "https://www.maxmind.com/en/geolite2/eula",
        attribution: "GeoLite2 data created by MaxMind",
        url: "https://www.maxmind.com",
        terms_url: "https://www.maxmind.com/en/geolite2/eula",
        supported: false,
        no_acceptance: false,
        terms: "Not supported (decided 2026-09-23): it requires deletion \
                within 30 days of a newer release and forbids redistribution, \
                and DB-IP Lite and IPinfo Lite cover what it would add. Never \
                shipped.",
    },
    Provider {
        id: "fido-mds3",
        title: "FIDO Metadata Service (MDS3)",
        licence: "FIDO Alliance metadata terms",
        licence_name: "",
        licence_url: "",
        attribution: "",
        url: "https://fidoalliance.org/metadata/",
        terms_url: "https://fidoalliance.org/metadata/",
        supported: true,
        no_acceptance: false,
        terms: "Contractual terms, not open data: use is for enabling FIDO \
                authentication, the latest valid BLOB must be used and a \
                statement no longer in it deleted, and copying or \
                redistributing the metadata is restricted. Fetched by the \
                deployment (the install-time loader, or an upload), verified \
                against the FIDO root before anything is kept, and only the \
                latest BLOB kept; never shipped, and tested with a synthetic \
                BLOB.",
    },
    Provider {
        id: "google-android-attestation",
        title: "Google Android key attestation status",
        licence: "published by Google for attestation verifiers",
        licence_name: "",
        licence_url: "",
        attribution: "",
        url: "https://developer.android.com/privacy-and-security/security-key-attestation",
        terms_url: "",
        supported: true,
        no_acceptance: true,
        terms: "The revocation status of Android key attestation certificates, \
                which Google publishes for every verifier to consult. Fetched \
                by the deployment, never shipped, and tested with a synthetic \
                list.",
    },
    Provider {
        id: "hibp-pwned-passwords",
        title: "Pwned Passwords (Have I Been Pwned)",
        licence: "HIBP Pwned Passwords terms",
        licence_name: "",
        licence_url: "",
        attribution: "",
        url: "https://haveibeenpwned.com/Passwords",
        terms_url: "https://haveibeenpwned.com/Passwords",
        supported: false,
        no_acceptance: false,
        terms: "Not CC BY 4.0 (that is HIBP's breach and paste data): the \
                Pwned Passwords API carries no licensing or attribution \
                requirement. The downloadable corpus's terms are checked — by \
                the install-time loader's --check-terms, and by the deployment \
                — before the filter is built from its own download (P6); the \
                filter is never shipped.",
    },
];

impl Provider {
    /// The text accepted (`termsOf()`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn terms_text(&self) -> String {
        let mut out = format!("{}\nLicence: {}", self.title, self.licence);
        if !self.licence_url.is_empty() {
            out.push_str(&format!(" ({})", self.licence_url));
        }
        out.push('\n');
        if !self.url.is_empty() {
            out.push_str(&format!("Source: {}\n", self.url));
        }
        out.push_str(self.terms);
        out
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn terms_digest(&self) -> String {
        sha256_hex(self.terms_text().as_bytes())
    }

    // A decision over constants: no span.
    // A hot path (every lookup): no span.
    pub fn needs_acceptance(&self) -> bool {
        self.supported && self.id != "operator" && !self.no_acceptance
    }

    /// What a page that shows its data must say (`attributionOf()`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn credit(&self) -> Option<Json> {
        if self.attribution.is_empty() {
            return None;
        }
        let licence = if self.licence_name.is_empty() {
            self.licence
        } else {
            self.licence_name
        };
        Some(json!({
            "provider": self.id, "text": self.attribution, "url": self.url,
            "licence": licence, "licenceUrl": self.licence_url,
            "modified": "imported into this service's database and \
                reformatted; provided as is, without warranties"
        }))
    }
}

// A table lookup: no span.
// A hot path (every lookup): no span.
pub fn provider(id: &str) -> Option<&'static Provider> {
    PROVIDERS.iter().find(|p| p.id == id)
}

/// An acceptance asked for.
#[derive(Clone, Debug, Default)]
pub struct Accepting {
    pub provider: String,
    pub by: String,
    pub via: String,
    /// Of the provider's own page, where the loader read it.
    pub page_digest: String,
}

/// The register of acceptances.
pub struct Terms {
    store: Arc<RiskStore>,
    ports: Arc<dyn DatasetPorts>,
}

impl Terms {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(store: Arc<RiskStore>, ports: Arc<dyn DatasetPorts>) -> Terms {
        Terms { store, ports }
    }

    async fn all(&self) -> Result<Vec<Acceptance>, Refusal> {
        let read = self.store.datasets().list_acceptances().await;
        read.map_err(Refusal::store)
    }

    /// The acceptance of the terms as they read now (`currentFor()`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn current(
        &self,
        provider: &Provider,
    ) -> Result<Option<Acceptance>, Refusal> {
        let digest = provider.terms_digest();
        let mut all = self.all().await?.into_iter();
        Ok(all.find(|a| a.provider == provider.id && a.terms_digest == digest))
    }

    /// Whether somebody accepted an earlier text of them.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn accepted_once(
        &self,
        provider: &Provider,
    ) -> Result<bool, Refusal> {
        Ok(self.all().await?.iter().any(|a| a.provider == provider.id))
    }

    /// Records one (`accept()`). An acceptance is kept for ever, and one
    /// made twice is two rows: who and when is what it is for.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn accept(
        &self,
        ask: &Accepting,
    ) -> Result<(Acceptance, String), Refusal> {
        let known = provider(&ask.provider);
        let Some(of) = known.filter(|p| p.needs_acceptance()) else {
            let why = known.map_or_else(
                || format!("There is no provider \"{}\".", ask.provider),
                |p| {
                    let rest = if p.supported {
                        "."
                    } else {
                        ": it is not supported."
                    };
                    format!("{} has no terms to accept here{rest}", p.title)
                },
            );
            return Err(Refusal::new(codes::STS_RISK_0014, why));
        };
        let or = |text: &str, other: &str| {
            if text.is_empty() {
                other.to_string()
            } else {
                text.to_string()
            }
        };
        let mut row = Acceptance {
            id: String::new(),
            provider: of.id.to_string(),
            terms_digest: of.terms_digest(),
            terms_text: of.terms_text(),
            accepted_by: or(&ask.by, "unnamed"),
            accepted_via: or(&ask.via, "unstated"),
            deployment: self.ports.host(),
            page_digest: ask.page_digest.clone(),
            accepted_at: self.ports.now_ms(),
        };
        let kept = self.store.datasets().record_acceptance(&row).await;
        row.id = kept.map_err(Refusal::store)?;
        self.ports.audit(json!({
            "action": "risk.terms.accept", "outcome": "success",
            "actor": row.accepted_by, "protocol": "Risk scoring",
            "channel": row.accepted_via, "target": of.id,
            "summary": format!(
                "{} accepted the terms of {} (digest {}) through {}",
                row.accepted_by,
                of.title,
                &row.terms_digest[..12],
                row.accepted_via
            ),
            "detail": { "deployment": row.deployment,
                "digest": row.terms_digest, "pageDigest": row.page_digest }
        }));
        tracing::info!(
            "risk: {} accepted the terms of {} through {} on {}.",
            row.accepted_by,
            of.title,
            row.accepted_via,
            row.deployment
        );
        let said = format!(
            "The terms of {} are accepted by {}.",
            of.title, row.accepted_by
        );
        Ok((row, said))
    }

    /// Each provider with its terms and who accepted them (`status()`), and
    /// every acceptance.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn status(&self) -> Result<(Json, Json), Refusal> {
        let all = self.all().await?;
        let providers: Vec<Json> = PROVIDERS
            .iter()
            .map(|p| {
                let digest = p.terms_digest();
                let mut mine =
                    all.iter().filter(|a| a.provider == p.id).peekable();
                let once = mine.peek().is_some();
                let current = mine.find(|a| a.terms_digest == digest);
                let mut out = json!({
                    "provider": p.id, "title": p.title,
                    "licence": p.licence, "licenceName": p.licence_name,
                    "licenceUrl": p.licence_url,
                    "attribution": p.attribution, "url": p.url,
                    "termsUrl": p.terms_url, "supported": p.supported,
                    "terms": p.terms, "termsDigest": digest,
                    "needsAcceptance": p.needs_acceptance(),
                    "accepted": current,
                    "changed": once && current.is_none()
                });
                if p.no_acceptance {
                    out["noAcceptance"] = json!(true);
                }
                out
            })
            .collect();
        Ok((Json::Array(providers), json!(all)))
    }
}
