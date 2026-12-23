// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What other parties publish and this family reads: the status lists of
//! the issuers it trusts and the DID documents of the people who present
//! (`vc_status.ts`'s foreign half, `fedHttp.fetchPublished()`).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use hyper::Method;
use serde_json::Value as Json;
use sts_cache::{clip_key, Counter, Descriptor, Row, Scope};
use sts_core::errors::codes;
use sts_core::realm;
use sts_core::settings::Settings;
use sts_crypto::jws::{verify_compact_under, VerifyOptions};
use sts_crypto::keys::{JwsKey, KeyPolicy};
use sts_crypto::webauthn::{CoseKey, CoseOptions};
use sts_oid4vc::algorithms::{alg_of, Algorithms};
use sts_oid4vc::configs::Format;
use sts_oid4vc::cose_sign1::Check;
use sts_oid4vc::mdoc::MdocVerifier;
use sts_oid4vc::status::{self, name_of, Statuses};
use sts_oid4vc::status_codec::{
    self as codec, bitstring_value, decode_encoded_list, read_bitstring_entry,
    read_status_list_cwt, read_status_list_jwt_payload, unpack_tsl_value,
    Reference, TokenClaims, CWT_TYPE,
};
use sts_oid4vc::vp_answer::{Facts, Later};
use sts_oid4vc::{VcError, VcResult};
use sts_pki::authority::hierarchy::ms_of;
use sts_trust::outbound::hosts::Exemption;
use sts_trust::outbound::policy::FEDERATION;

use super::now_ms;
use super::ports::algorithms_of;
use crate::outbound::{Ask, Effect, How, OutboundDoor};

const LIST_JWT: &str = "application/statuslist+jwt";
const VC_JWT: &str = "application/vc+jwt";
/// `NEGATIVE_CACHE_MS`: how long a list that could not be used is not asked
/// for again.
const FAILED_FOR_MS: i64 = 30_000;
/// `MAX_FETCHED`.
const MOST: usize = 256;

/// `fedHttp.fetchPublished()`: a document at a URL somebody else chose. The
/// answer is its body, or why there is none.
#[tracing::instrument(level = "debug", skip_all)]
pub async fn fetch_published(
    door: &OutboundDoor,
    settings: &Settings,
    url: &str,
    accept: &str,
) -> Result<Vec<u8>, String> {
    let whole =
        |key: &str| settings.value_of(key).as_int().max(1).unsigned_abs();
    let asked = Ask {
        family: &FEDERATION,
        effect: Effect::Asks,
        url,
        method: Method::GET,
        headers: vec![("accept", accept.to_string())],
        body: Vec::new(),
        agent: "federation",
        timeout: Duration::from_millis(whole("federation.outboundTimeoutMs")),
        cap: usize::try_from(whole("federation.maxResponseBytes"))
            .unwrap_or(usize::MAX),
        ca: Vec::new(),
        identity: None,
        exemption: Exemption::default(),
        signed_artifact: false,
    };
    // Boxed: what a dial awaits is too large to be part of every future
    // that may come to one.
    match Box::pin(door.send(asked)).await {
        Ok(got) if (200..300).contains(&got.status) => Ok(got.body),
        Ok(got) if (300..400).contains(&got.status) => Err(format!(
            "it answered {} redirecting to \"{}\", and a redirect is not \
             followed",
            got.status,
            match got.header("location") {
                "" => "(no Location)",
                to => to,
            }
        )),
        Ok(got) => Err(format!("it answered {}", got.status)),
        Err(e) if e.how == How::Off => Err("federation.outbound is off, so \
             this service makes no outbound request at all"
            .to_string()),
        Err(e) if e.how == How::Url => {
            Err(format!("the URL cannot be dialled: {}", e.why))
        }
        Err(e) => Err(e.why),
    }
}

/// A list that was fetched and read, its signature checked.
struct List {
    /// The width of an entry; 1 for a Bitstring.
    bits: u8,
    bytes: Vec<u8>,
    ttl_ms: i64,
    expires_ms: i64,
}

#[derive(Clone)]
struct Kept {
    list: Result<Arc<List>, String>,
    until_ms: i64,
    /// The order it was written in.
    at: u64,
}

#[derive(Default)]
struct Lists {
    held: HashMap<String, Kept>,
    written: u64,
}

/// The lists this process has fetched, by what was asked for, the realm and
/// the issuer.
#[derive(Clone, Default)]
pub struct Fetched {
    lists: Arc<Mutex<Lists>>,
    counter: Arc<OnceLock<Counter>>,
}

impl Fetched {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn register(&self, caches: &sts_cache::CacheRegistry) {
        let counter = caches.register(Arc::new(self.clone()));
        if self.counter.set(counter).is_err() {
            tracing::error!("the fetched status lists were registered twice.");
        }
    }

    fn all(&self) -> MutexGuard<'_, Lists> {
        self.lists.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn held(&self, key: &str) -> Option<Result<Arc<List>, String>> {
        let now = now_ms();
        let all = self.all();
        let found = all.held.get(key).filter(|one| one.until_ms > now);
        if let Some(counter) = self.counter.get() {
            if found.is_some() {
                counter.hit();
            } else {
                counter.miss();
            }
        }
        found.map(|one| one.list.clone())
    }

    fn keep(
        &self,
        key: String,
        list: Result<Arc<List>, String>,
        until_ms: i64,
    ) {
        let mut all = self.all();
        if all.held.len() >= MOST && !all.held.contains_key(&key) {
            let oldest = all.held.iter().min_by_key(|(_, one)| one.at);
            if let Some(oldest) = oldest.map(|(key, _)| key.clone()) {
                all.held.remove(&oldest);
            }
        }
        all.written += 1;
        let at = all.written;
        all.held.insert(key, Kept { list, until_ms, at });
    }
}

impl Descriptor for Fetched {
    fn name(&self) -> &str {
        "oid4vp.status-lists-fetched"
    }
    fn title(&self) -> &str {
        "Fetched status lists"
    }
    fn description(&self) -> &str {
        "Status List Tokens and Bitstring Status List credentials a trusted \
         foreign issuer published, fetched when one of its credentials was \
         presented to the Verifier."
    }
    fn owner(&self) -> &str {
        "oid4vc/vc_status.ts"
    }
    fn scope(&self) -> Scope {
        Scope::Process
    }
    fn max_entries(&self) -> usize {
        MOST
    }
    fn bound(&self) -> String {
        format!(
            "Enforced: {MOST} fetched lists for the process, the oldest \
             dropped and fetched again when next needed."
        )
    }
    fn lifetime(&self) -> String {
        "the list's own ttl (and never past its exp), at most \
         oid4vp.statusListMaxCacheS; a failed fetch 30 seconds."
            .to_string()
    }
    fn entries(&self, now: i64) -> Result<Vec<Row>, String> {
        let all = self.all();
        Ok(all
            .held
            .iter()
            .map(|(key, one)| Row {
                basis: match one.list {
                    Ok(_) => "ttl",
                    Err(_) => "failure",
                }
                .to_string(),
                ..Row::timed(None, clip_key(key, 0), Some(one.until_ms), now)
            })
            .collect())
    }
    fn ejects(&self) -> bool {
        true
    }
    fn eject(&self, now: i64) -> Result<usize, String> {
        let mut all = self.all();
        let before = all.held.len();
        all.held.retain(|_, one| one.until_ms > now);
        Ok(before - all.held.len())
    }
    fn settings(&self) -> Vec<String> {
        ["oid4vp.statusListMaxCacheS", "federation.outbound"]
            .map(str::to_string)
            .to_vec()
    }
    fn hit_meaning(&self) -> String {
        "a presented credential's status was answered without a fetch"
            .to_string()
    }
}

/// `vcStatus.checkPresented()`: what is known of a presented credential's
/// status, where this realm publishes it and where another issuer does.
pub struct Standings<'a> {
    pub statuses: Statuses<'a>,
    pub fetched: &'a Fetched,
    pub door: &'a OutboundDoor,
    pub settings: &'a Settings,
    pub algorithms: &'a Algorithms,
    pub key_policy: KeyPolicy,
    pub mdoc: &'a MdocVerifier,
    /// Every anchor an mdoc is trusted by, and those that are this realm's.
    pub mdoc_anchors_pem: &'a str,
    pub own_mdoc_anchors: &'a [String],
    pub prefix: &'a str,
    /// `mode.valueInForce('oid4vp.requireStatusReference')`.
    pub required: String,
}

fn passed(detail: impl Into<String>) -> Later {
    Later {
        ok: true,
        detail: detail.into(),
        code: None,
    }
}

fn failed(detail: impl Into<String>) -> Later {
    Later {
        ok: false,
        ..passed(detail)
    }
}

fn der_of(pem: &str) -> Option<Vec<u8>> {
    sts_pki::x509::keys::pem_to_der(pem).ok()
}

/// A thumbprint as `oid4vp.statusOptionalIssuers` may spell one.
fn thumbprint(written: &str) -> Option<Vec<u8>> {
    let written = written.trim();
    let hex: String = written.chars().filter(|c| *c != ':').collect();
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return (0..64)
            .step_by(2)
            .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).ok())
            .collect();
    }
    (written.len() == 43)
        .then(|| sts_crypto::b64::decode_strict(written, "thumbprint").ok())
        .flatten()
}

impl Standings<'_> {
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn status(&self, facts: &Facts) -> Later {
        let own = facts.issuer_certificate_pem.is_none();
        let mdoc = facts.format == Format::MsoMdoc;
        let ldp = facts.format == Format::LdpVc;
        let reference = if mdoc || ldp {
            Ok(None)
        } else {
            codec::reference_of(&facts.credential_claims)
        };
        let reference = match reference {
            Ok(read) => read,
            Err(e) => {
                return failed(format!("its status claim is malformed: {e}"));
            }
        };
        let listed: Vec<Json> = if ldp {
            facts.credential_status.clone()
        } else if mdoc {
            Vec::new()
        } else {
            match &facts.credential_claims["vc"]["credentialStatus"] {
                Json::Array(all) => all.clone(),
                Json::Null => Vec::new(),
                one => vec![one.clone()],
            }
        };
        let entries: Vec<&Json> = listed
            .iter()
            .filter(|one| one["type"] == "BitstringStatusListEntry")
            .collect();
        let cose = facts.status_reference.as_ref().filter(|_| mdoc);
        if reference.is_none() && entries.is_empty() && cose.is_none() {
            return self.no_reference(own, facts);
        }
        let mut answers = Vec::new();
        if let Some(reference) = &reference {
            answers.push(if own {
                self.own(reference, status::TSL_PATH)
            } else {
                self.foreign_token(reference, facts).await
            });
        }
        if let Some(reference) = cose {
            let anchor = der_of(&facts.anchor_certificate_pem);
            let ours = anchor.is_some()
                && self.own_mdoc_anchors.iter().any(|p| der_of(p) == anchor);
            answers.push(if ours {
                self.own(reference, status::MDOC_TSL_PATH)
            } else {
                self.foreign_cwt(reference, facts).await
            });
        }
        for entry in entries {
            answers.push(if own {
                let read = read_bitstring_entry(entry);
                let (ok, detail) =
                    self.statuses.own_bitstring_status(&read, self.prefix);
                Later {
                    ok,
                    ..passed(detail)
                }
            } else {
                self.foreign_bitstring(entry, facts).await
            });
        }
        let details: Vec<&str> =
            answers.iter().map(|one| one.detail.as_str()).collect();
        Later {
            ok: answers.iter().all(|one| one.ok),
            ..passed(details.join("; "))
        }
    }

    fn own(&self, reference: &Reference, path: &str) -> Later {
        let (ok, detail) =
            self.statuses.own_token_status(reference, self.prefix, path);
        Later {
            ok,
            ..passed(detail)
        }
    }

    /// `statusOptional()`.
    fn optional(&self, pem: Option<&str>) -> bool {
        let Some(der) = pem.and_then(der_of) else {
            return false;
        };
        let mine = sts_crypto::jws_alg::Hash::Sha256.digest(&der);
        self.settings
            .value_of("oid4vp.statusOptionalIssuers")
            .as_list()
            .iter()
            .filter_map(|one| thumbprint(one))
            .any(|one| one == mine)
    }

    fn no_reference(&self, own: bool, facts: &Facts) -> Later {
        let policy = match self.required.as_str() {
            "" => "all",
            policy => policy,
        };
        let refused = |detail: &str| Later {
            code: Some(codes::STS_VC_0088),
            ..failed(detail)
        };
        if own {
            return if policy == "off" {
                passed(
                    "it carries no status reference, and \
                     oid4vp.requireStatusReference is off (development \
                     only), so none is required",
                )
            } else {
                refused(
                    "it carries no status reference, and every credential \
                     this realm issues carries one",
                )
            };
        }
        if self.optional(facts.issuer_certificate_pem.as_deref())
            || self.optional(Some(&facts.anchor_certificate_pem))
        {
            return passed(
                "it carries no status reference, and its issuer certificate \
                 is in oid4vp.statusOptionalIssuers",
            );
        }
        if policy != "all" {
            return passed(format!(
                "the issuer publishes no status for it, and \
                 oid4vp.requireStatusReference is {policy}, so none is \
                 required of a foreign credential"
            ));
        }
        refused(
            "it carries no status reference, and \
             oid4vp.requireStatusReference is all: a credential that names \
             no status can never be shown to have been revoked. Exempt its \
             issuer by certificate thumbprint in \
             oid4vp.statusOptionalIssuers if it publishes none",
        )
    }

    /// The issuer a list is read for, in a key of the cache.
    fn cache_key(accept: &str, uri: &str, facts: &Facts) -> String {
        let anchor = Some(facts.anchor_certificate_pem.as_str());
        let issuer = facts
            .issuer_certificate_pem
            .as_deref()
            .filter(|_| facts.format != Format::MsoMdoc)
            .or(anchor)
            .and_then(der_of)
            .unwrap_or_default();
        let issuer = sts_crypto::jws_alg::Hash::Sha256.digest(&issuer);
        format!(
            "{accept} {uri} {} {}",
            realm::current_id(),
            sts_crypto::b64::encode(&issuer)
        )
    }

    fn until(&self, list: &List) -> i64 {
        let most = self
            .settings
            .value_of("oid4vp.statusListMaxCacheS")
            .as_int()
            .max(0)
            .saturating_mul(1000);
        let kept = match list.ttl_ms {
            ttl if ttl > 0 => ttl.min(most),
            _ => most,
        };
        let until = now_ms().saturating_add(kept);
        match list.expires_ms {
            0 => until,
            expires => until.min(expires),
        }
    }

    fn remember(
        &self,
        key: String,
        read: Result<List, String>,
    ) -> Result<Arc<List>, String> {
        let until = match &read {
            Ok(list) => self.until(list),
            Err(_) => now_ms() + FAILED_FOR_MS,
        };
        let read = read.map(Arc::new);
        self.fetched.keep(key, read.clone(), until);
        read
    }

    /// The claims of a list signed by the issuer of the credential.
    fn issuers_jws(
        &self,
        token: &str,
        facts: &Facts,
        what: &str,
    ) -> VcResult<(Json, Json)> {
        let alg = alg_of(token);
        if let Some(e) = self.algorithms.acceptance_refusal(&alg, what) {
            return Err(e);
        }
        let pem = facts.issuer_certificate_pem.as_deref().unwrap_or("");
        let key = JwsKey::from_pem(pem)?;
        let accepted = algorithms_of(&key);
        let accepted: Vec<&str> = accepted.iter().map(String::as_str).collect();
        let read = verify_compact_under(
            token,
            &key,
            &VerifyOptions {
                algorithms: &accepted,
                empty_payload: false,
                policy: self.key_policy,
            },
            &*sts_crypto::signature_policy::installed(),
        )?;
        let claims = read.claims.unwrap_or_default();
        Ok((Json::Object(read.header), claims))
    }

    fn token_list(uri: &str, read: TokenClaims) -> VcResult<List> {
        if read.sub != uri {
            return Err(VcError::new(format!(
                "the list's sub is \"{}\", not \"{uri}\"",
                read.sub
            )));
        }
        let ms = |s: Option<f64>| s.map_or(0, |s| (s * 1000.0) as i64);
        Ok(List {
            bits: read.list.bits,
            bytes: read.list.bytes,
            ttl_ms: ms(read.ttl),
            expires_ms: ms(read.exp),
        })
    }

    fn token_says(
        reference: &Reference,
        list: Result<Arc<List>, String>,
    ) -> Later {
        let list = match list {
            Ok(list) => list,
            Err(why) => {
                return failed(format!(
                    "no statement about its status can be made: the Token \
                     Status List \"{}\" could not be used ({why})",
                    reference.uri()
                ));
            }
        };
        let value = unpack_tsl_value(&list.bytes, list.bits, reference.idx());
        let name = value.as_ref().map_or_else(
            |_| "out of bounds".to_string(),
            |value| match name_of(*value) {
                name if name.parse::<u64>().is_ok() => format!("status {name}"),
                name => name,
            },
        );
        Later {
            ok: value.is_ok_and(|value| value == codec::status::VALID),
            ..passed(format!(
                "the issuer's Token Status List says index {} is {name}",
                reference.idx()
            ))
        }
    }

    async fn foreign_token(
        &self,
        reference: &Reference,
        facts: &Facts,
    ) -> Later {
        let uri = reference.uri();
        let key = Self::cache_key(LIST_JWT, uri, facts);
        let list = match self.fetched.held(&key) {
            Some(held) => held,
            None => {
                let got =
                    fetch_published(self.door, self.settings, uri, LIST_JWT);
                let read = got.await.and_then(|body| {
                    let token = String::from_utf8_lossy(&body);
                    self.issuers_jws(&token, facts, "the Token Status List")
                        .and_then(|(header, claims)| {
                            let now = now_ms().div_euclid(1000);
                            read_status_list_jwt_payload(
                                &header, &claims, now, None,
                            )
                        })
                        .and_then(|read| Self::token_list(uri, read))
                        .map_err(|e| e.message)
                });
                self.remember(key, read)
            }
        };
        Self::token_says(reference, list)
    }

    async fn cwt(&self, uri: &str, body: &[u8]) -> VcResult<List> {
        let now = now_ms();
        let anchors = self.mdoc_anchors_pem;
        let key = self.mdoc.status_list_key(body, anchors, now).await?;
        let quantum_on = self.algorithms.policy().post_quantum_on();
        let registry = sts_crypto::algorithms::Registry::get();
        let accepted: Vec<&str> = sts_oid4vc::cose_sign1::algorithm_names()
            .into_iter()
            .filter(|name| {
                let row = registry.by_id(name);
                quantum_on || !row.is_some_and(|r| r.is_post_quantum())
            })
            .collect();
        let check = Check {
            key: CoseKey::Spki(&key),
            algorithms: &accepted,
            options: &CoseOptions {
                allow_insecure: false,
                policy: self.key_policy,
                ecdsa_p1363: true,
            },
            policy: &*sts_crypto::signature_policy::installed(),
        };
        let now_s = now.div_euclid(1000);
        let (read, _) = read_status_list_cwt(body, check, now_s, None)?;
        Self::token_list(uri, read)
    }

    async fn foreign_cwt(&self, reference: &Reference, facts: &Facts) -> Later {
        let uri = reference.uri();
        let key = Self::cache_key(CWT_TYPE, uri, facts);
        let list = match self.fetched.held(&key) {
            Some(held) => held,
            None => {
                let got =
                    fetch_published(self.door, self.settings, uri, CWT_TYPE);
                let read = match got.await {
                    Ok(body) => {
                        self.cwt(uri, &body).await.map_err(|e| e.message)
                    }
                    Err(why) => Err(why),
                };
                self.remember(key, read)
            }
        };
        Self::token_says(reference, list)
    }

    /// A Bitstring Status List credential for one purpose.
    fn bitstring(
        &self,
        token: &str,
        facts: &Facts,
        purpose: &str,
    ) -> VcResult<List> {
        let what = "the status list credential";
        let (_, claims) = self.issuers_jws(token, facts, what)?;
        let vc = match claims.get("vc") {
            Some(vc) if !vc.is_null() => vc,
            _ => &claims,
        };
        let subject = &vc["credentialSubject"];
        if subject["type"] != "BitstringStatusList"
            || subject["statusPurpose"] != purpose
        {
            return Err(VcError::new(format!(
                "the list is not a BitstringStatusList for {purpose}"
            )));
        }
        let until = ms_of(vc["validUntil"].as_str().unwrap_or(""));
        let until = until.unwrap_or(0);
        if until != 0 && until <= now_ms() {
            return Err(VcError::new("the status list credential has expired"));
        }
        let encoded = subject["encodedList"].as_str().unwrap_or("");
        Ok(List {
            bits: 1,
            bytes: decode_encoded_list(encoded, None)?,
            ttl_ms: subject["ttl"].as_f64().unwrap_or(0.0) as i64,
            expires_ms: until,
        })
    }

    async fn foreign_bitstring(&self, entry: &Json, facts: &Facts) -> Later {
        let entry = match read_bitstring_entry(entry) {
            Ok(entry) => entry,
            Err(e) => {
                return failed(format!(
                    "a credentialStatus entry is malformed: {e}"
                ));
            }
        };
        let (uri, purpose) = (&entry.credential, &entry.purpose);
        // One document may be asked for as a list of either purpose.
        let accept = format!("{VC_JWT} {purpose}");
        let key = Self::cache_key(&accept, uri, facts);
        let list = match self.fetched.held(&key) {
            Some(held) => held,
            None => {
                let got =
                    fetch_published(self.door, self.settings, uri, VC_JWT);
                let read = got.await.and_then(|body| {
                    let token = String::from_utf8_lossy(&body);
                    self.bitstring(&token, facts, purpose)
                        .map_err(|e| e.message)
                });
                self.remember(key, read)
            }
        };
        let list = match list {
            Ok(list) => list,
            Err(why) => {
                return failed(format!(
                    "no statement about its status can be made: the \
                     {purpose} list \"{uri}\" could not be used ({why})"
                ));
            }
        };
        let bit = bitstring_value(&list.bytes, entry.index, 1).ok();
        let said = match bit {
            Some(0) => "clear",
            Some(_) => "set",
            None => "out of bounds",
        };
        Later {
            ok: bit == Some(0),
            ..passed(format!(
                "the issuer's {purpose} list has index {} {said}",
                entry.index
            ))
        }
    }
}
