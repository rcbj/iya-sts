// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What the realm publishes: its DID documents (`oid4vc/vc_did.ts`) and
//! its credentials' status lists (`oid4vc/vc_status.ts`).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use axum::body::Bytes;
use axum::response::Response;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm;
use sts_crypto::algorithms::Surface;
use sts_crypto::data_integrity::bbs2023;
use sts_crypto::jws_alg::Hash;
use sts_oid4vc::data_integrity::{sign_document, NewProof};
use sts_oid4vc::did::{self, RealmDid};
use sts_oid4vc::js;
use sts_oid4vc::ldp_vc::BbsKeys as _;
use sts_oid4vc::mdoc_issue::{post_quantum_algs, MdocIssuer};
use sts_oid4vc::multikey::{bbs_multikey_of, multikey_of, public_jwk_of};
use sts_oid4vc::ports::{HeldKey, VersionAsked};
use sts_oid4vc::status::{self, Statuses};
use sts_oid4vc::status_codec::{
    bitstring_subject, encoded_list, StatusList, StatusListToken, CWT_TYPE,
    JWT_TYPE,
};
use sts_oid4vc::{VcError, VcResult};

use super::keys::CREDENTIAL;
use super::ports::{OneApplication, OwnDids, RealmKeys};
use super::{
    answer, compact, last_segment, now_ms, plain, pretty, Arrived, Vc, JSON,
    NO_STORE,
};

/// The setting the credentials' algorithm is chosen in.
const CREDENTIAL_ALG: &str = "oid4vci.credentialSigningAlgorithm";
const DID_JSON: &str = "application/did+json";
const VC_JWT_TYPE: &str = "application/vc+jwt";
const LINKAGE_CONTEXT: &str =
    "https://identity.foundation/.well-known/did-configuration/v1";
/// `REUSE_MAX`.
const MOST_LISTS: usize = 1024;

/// A signed list is served again while it is young and nothing changed.
struct Served {
    digest: Vec<u8>,
    at_ms: i64,
    token: Bytes,
}

#[derive(Default)]
pub struct ServedLists(Mutex<HashMap<String, Served>>);

impl ServedLists {
    fn held(&self, key: &str, digest: &[u8], young_ms: i64) -> Option<Bytes> {
        let all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        all.get(key)
            .filter(|one| one.digest == digest)
            .filter(|one| now_ms() - one.at_ms < young_ms)
            .map(|one| one.token.clone())
    }

    fn keep(&self, key: String, digest: Vec<u8>, token: &Bytes) {
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if all.len() >= MOST_LISTS && !all.contains_key(&key) {
            let oldest = all
                .iter()
                .min_by_key(|(_, one)| one.at_ms)
                .map(|(key, _)| key.clone());
            if let Some(oldest) = oldest {
                all.remove(&oldest);
            }
        }
        all.insert(
            key,
            Served {
                digest,
                at_ms: now_ms(),
                token: token.clone(),
            },
        );
    }
}

/// Why a list is not served: not in that form (406), not here (404), or it
/// could not be built.
enum NoList {
    NotAcceptable(VcError),
    NotServed(VcError),
    Failed(VcError),
}

impl From<VcError> for NoList {
    fn from(e: VcError) -> NoList {
        NoList::Failed(e)
    }
}

fn no_list(why: NoList) -> Response {
    match why {
        NoList::NotAcceptable(e) => {
            let code = e.code.unwrap_or(codes::STS_VC_0189);
            tracing::warn!(
                "{}vc_status: the Token Status List was asked for as a CWT \
                 and is not published as one here: {e}",
                tag(code)
            );
            let said = format!(
                "This issuer publishes its Token Status List as {JWT_TYPE} \
                 only: the algorithm its credentials are signed with is not \
                 signed as a CWT here.\n"
            );
            plain(406, Some(code), &[("vary", "Accept")], &said)
        }
        NoList::NotServed(e) => {
            let code = e.code.unwrap_or(codes::STS_VC_0196);
            tracing::warn!("{}vc_status: {e}", tag(code));
            let said = "This issuer publishes no mdoc status list signed in \
                        that algorithm.\n";
            plain(404, Some(code), &[], said)
        }
        NoList::Failed(e) => {
            let code = match e.code {
                Some(code) if code == codes::STS_KEYS_0166 => code,
                _ => codes::STS_VC_0076,
            };
            tracing::error!(
                "{}vc_status: a status list could not be served: {e}",
                tag(code)
            );
            let said = "The status list could not be built.\n";
            plain(500, Some(code), &[], said)
        }
    }
}

/// `bitstringFormFor()`: what the list is asked for as.
fn bitstring_form(accept: &str) -> &'static str {
    let accept = accept.to_lowercase();
    let types: Vec<&str> = accept
        .split(',')
        .map(|one| one.split(';').next().unwrap_or("").trim())
        .collect();
    let at = |name: &str| {
        let found = types.iter().position(|one| *one == name);
        found.unwrap_or(usize::MAX)
    };
    let vc = at("application/vc");
    let ld = at("application/vc+ld+json")
        .min(at("application/ld+json"))
        .min(at(JSON));
    if vc.min(ld) >= at(VC_JWT_TYPE) {
        "jwt"
    } else if vc <= ld {
        "application/vc"
    } else {
        "application/ld+json"
    }
}

impl Vc {
    /// The realm's DID, over the keys it holds now.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn realm_did(&self) -> VcResult<RealmDid> {
        let held = RealmKeys::read(&self.keys).await?;
        Ok(RealmDid::new(self.algorithms.clone(), Arc::new(held)))
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn own_dids(&self, base: &str) -> VcResult<OwnDids> {
        Ok(OwnDids {
            people: self.shared.dids.clone(),
            base: base.to_string(),
            did: self.realm_did().await?,
        })
    }

    async fn send_did(&self, base: &str) -> Response {
        let made = async {
            // A verifier needs the key credentials are signed with, which
            // is made here if no credential has been.
            let alg = self.algorithms.credential_alg();
            if let Err(e) = self.keys.credential_key(&alg, base).await {
                tracing::error!(
                    "{}the key credentials are signed with could not be \
                     published in the DID document: {e}",
                    tag(codes::STS_VC_0043)
                );
            }
            self.realm_did().await?.document(base, now_ms()).await
        };
        match made.await {
            Ok(document) => pretty(200, DID_JSON, &document),
            Err(e) => {
                tracing::error!("the DID document was not built: {e}");
                sts_http::express::error_page(500)
            }
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn did_document(&self, asked: &Arrived) -> Response {
        if asked.path != "/did.json" || did::has_path(&asked.base) {
            return self.send_did(&asked.base).await;
        }
        let said = format!(
            "This DID ({}) has no path, so did:web resolves it at \
             {}/.well-known/did.json.",
            did::realm_did(&asked.base),
            asked.base
        );
        let body = json!({ "error": "not_found",
                           "error_description": said });
        let out = pretty(404, JSON, &body);
        sts_http::mark(out, codes::STS_VC_0045)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn did_configuration(&self, asked: &Arrived) -> Response {
        let made = async {
            let alg = self.algorithms.credential_alg();
            let key = self.keys.realm_key(&alg).await?;
            self.realm_did()
                .await?
                .domain_linkage(&asked.base, &key, now_ms() / 1000)
                .await
        };
        match made.await {
            Ok(linkage) => {
                let document = json!({ "@context": LINKAGE_CONTEXT,
                                       "linked_dids": [linkage] });
                pretty(200, JSON, &document)
            }
            Err(e) if e.code == Some(codes::STS_KEYS_0166) => {
                let body = json!({ "error": "not_found",
                    "error_description":
                        "This issuer publishes no DID Configuration." });
                let out = pretty(404, JSON, &body);
                sts_http::mark(out, codes::STS_KEYS_0166)
            }
            Err(e) => {
                tracing::error!("the DID Configuration was not built: {e}");
                sts_http::express::error_page(500)
            }
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn application_did(&self, asked: &Arrived) -> Response {
        let inside = asked.path.trim_end_matches("/did.json");
        let id = last_segment(inside);
        let row = self.application(&id).await;
        let one = OneApplication {
            fields: row.as_ref(),
            registry: &self.shared.registers.apps,
        };
        match did::application_document(&one, &asked.base, &id) {
            Ok(made) => pretty(200, DID_JSON, &made.document),
            Err(e) => {
                let body = json!({ "error": "not_found",
                                   "error_description": e.message });
                let out = pretty(404, JSON, &body);
                sts_http::mark(out, e.code.unwrap_or(codes::STS_VC_0114))
            }
        }
    }

    /// `GET /users/{rid}/did.json`: the document of a DID this realm
    /// published for a person, at the version asked for. No answer is kept:
    /// it names keys.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn person_did(&self, asked: &Arrived) -> Response {
        let inside = asked.path.trim_end_matches("/did.json");
        let rid = last_segment(inside);
        let query = sts_oauth::authorize::query_of(&asked.query);
        // One given twice is not a text, and is not read.
        let given = |name: &str| {
            let one = query.get(name).and_then(Json::as_str);
            one.map(str::to_string)
        };
        let version = VersionAsked {
            version_id: given("versionId"),
            version_time: given("versionTime"),
        };
        let dids = self.shared.dids.clone();
        let read = move || dids.served(&rid, &version);
        match self.blocking(&asked.address, read).await {
            Ok(served) => {
                let out =
                    pretty(served.status, served.content_type, &served.body);
                match served.code {
                    Some(code) => sts_http::mark(out, code),
                    None => out,
                }
            }
            Err(e) => {
                tracing::error!("person-did: a document was not read: {e}");
                let body = json!({ "error": "server_error" });
                pretty(500, JSON, &body)
            }
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn statuses(&self) -> Statuses<'_> {
        Statuses {
            settings: &*self.shared.deps.settings,
            entries: &*self.stores,
            artifacts: &self.issues,
            now_ms: now_ms(),
        }
    }

    fn list_answer(
        &self,
        content_type: &str,
        made: Result<Bytes, NoList>,
        text: bool,
    ) -> Response {
        let ttl = status::ttl_s(&*self.shared.deps.settings);
        let kept = format!("max-age={ttl}");
        let headers = [("cache-control", kept.as_str()), ("vary", "Accept")];
        match made {
            Ok(token) => answer(200, content_type, &headers, token, text),
            Err(why) => no_list(why),
        }
    }

    /// `reuse()` and `remember()` around a signature.
    async fn served(
        &self,
        kind: &str,
        bytes: &[u8],
        make: impl std::future::Future<Output = Result<Bytes, NoList>>,
    ) -> Result<Bytes, NoList> {
        let key = format!("{}|{kind}", realm::current_id());
        let digest = Hash::Sha256.digest(bytes);
        let young = status::ttl_s(&*self.shared.deps.settings) * 1000 / 2;
        if let Some(token) = self.lists.held(&key, &digest, young) {
            return Ok(token);
        }
        let token = make.await?;
        self.lists.keep(key, digest, &token);
        Ok(token)
    }

    fn historical(asked: &Arrived) -> Option<Response> {
        asked.param("time").map(|_| {
            let said = "This issuer keeps no historical status lists \
                        (draft-ietf-oauth-status-list section 8.4).\n";
            plain(501, Some(codes::STS_VC_0077), &[], said)
        })
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn status_aggregation(&self, asked: &Arrived) -> Response {
        let ttl = status::ttl_s(&*self.shared.deps.settings);
        let body = json!({ "status_lists": [status::tsl_uri(&asked.base)] });
        let kept = format!("max-age={ttl}");
        let headers = [("cache-control", kept.as_str())];
        answer(200, JSON, &headers, body.to_string(), true)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn token_status_list(&self, asked: &Arrived) -> Response {
        if let Some(refused) = Vc::historical(asked) {
            return refused;
        }
        const JWT: &str = "application/statuslist+jwt";
        let accept = asked.header("accept");
        let cwt = match (accept.find(CWT_TYPE), accept.find(JWT)) {
            (Some(cwt), Some(jwt)) => cwt < jwt,
            (cwt, _) => cwt.is_some(),
        };
        let made = self.token_list(&asked.base, &asked.origin(), cwt).await;
        let as_type = if cwt { CWT_TYPE } else { JWT };
        self.list_answer(as_type, made, !cwt)
    }

    async fn token_list(
        &self,
        base: &str,
        origin: &str,
        cwt: bool,
    ) -> Result<Bytes, NoList> {
        let settings = &*self.shared.deps.settings;
        let bytes = self.statuses().token_list()?;
        let kind = if cwt { "tsl-cwt" } else { "tsl-jwt" };
        let make = async {
            let alg = self.algorithms.credential_alg();
            let key = self.keys.credential_key(&alg, base).await?;
            let iat = now_ms() / 1000;
            let more = format!("{base}{}", status::AGGREGATION_PATH);
            let uri = status::tsl_uri(base);
            let token = StatusListToken {
                sub: &uri,
                iat,
                exp: Some(iat + status::lifetime_s(settings)),
                ttl: Some(status::ttl_s(settings)),
                list: StatusList {
                    bits: status::TSL_BITS,
                    bytes: &bytes,
                    compressed: None,
                    aggregation_uri: Some(&more),
                },
            };
            if cwt {
                self.cwt_refusal(&alg).map_err(NoList::NotAcceptable)?;
                let kid = key.kid().to_string();
                let signer = key.chosen_in(CREDENTIAL_ALG);
                let made = token.sign_cwt(&alg, None, &kid, &signer).await?;
                return Ok(Bytes::from(made));
            }
            let mut header =
                self.keys.certificate_header(CREDENTIAL, &key, origin);
            header.insert("typ".to_string(), json!(JWT_TYPE));
            Ok(Bytes::from(key.jws(header, &token.jwt_payload()?).await?))
        };
        self.served(kind, &bytes, make).await
    }

    /// `cwtRefusal()`.
    fn cwt_refusal(&self, alg: &str) -> VcResult<()> {
        if sts_oid4vc::cose_sign1::algorithm(alg).is_err() {
            return Err(VcError::coded(
                format!(
                    "this realm signs its credentials with {alg}, which has \
                     no COSE identifier, so its Token Status List is \
                     published as application/{JWT_TYPE} only."
                ),
                codes::STS_VC_0189,
            ));
        }
        let policy = sts_crypto::signature_policy::installed();
        match policy.sign_cause_chosen(Surface::Cose, alg, Some(CREDENTIAL_ALG))
        {
            Some(cause) => Err(VcError::coded(cause.message, cause.code)),
            None => Ok(()),
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn mdoc_status_list(&self, asked: &Arrived) -> Response {
        if let Some(refused) = Vc::historical(asked) {
            return refused;
        }
        let made = self.mdoc_list(asked).await;
        self.list_answer(CWT_TYPE, made, false)
    }

    /// `mdocListAlg()`.
    fn mdoc_list_alg(&self, asked: &str) -> Result<String, NoList> {
        if ["", "ES256", "ESP256"].contains(&asked) {
            return Ok(String::new());
        }
        let known = post_quantum_algs();
        let row = known.iter().find(|(name, _)| *name == asked);
        let configured = self.text("oid4vci.mdocSigningAlgorithm");
        let Some((_, cose)) = row.filter(|_| asked == configured) else {
            let named: String = asked.chars().take(40).collect();
            return Err(NoList::NotServed(VcError::coded(
                format!(
                    "no mdoc of this realm is signed with {named}, so it \
                     publishes no status list signed in it."
                ),
                codes::STS_VC_0196,
            )));
        };
        let policy = sts_crypto::signature_policy::installed();
        let issuer = MdocIssuer {
            algorithms: &self.algorithms,
            policy: &*policy,
            random: &self.random(),
        };
        match issuer.signing_refusal(*cose) {
            Some(refused) => Err(NoList::NotServed(refused)),
            None => Ok(asked.to_string()),
        }
    }

    async fn mdoc_list(&self, asked: &Arrived) -> Result<Bytes, NoList> {
        let settings = &*self.shared.deps.settings;
        let named = asked.param("alg").unwrap_or_default();
        let alg = self.mdoc_list_alg(&named)?;
        let bytes = self.statuses().token_list()?;
        let base = asked.base.trim_end_matches('/');
        let make = async {
            let pair = self.keys.mdoc(base, &alg).await?;
            let iat = now_ms() / 1000;
            let more = format!("{base}{}", status::AGGREGATION_PATH);
            let uri = status::tsl_mdoc_uri(base, &alg);
            let token = StatusListToken {
                sub: &uri,
                iat,
                exp: Some(iat + status::lifetime_s(settings)),
                ttl: Some(status::ttl_s(settings)),
                list: StatusList {
                    bits: status::TSL_BITS,
                    bytes: &bytes,
                    compressed: None,
                    aggregation_uri: Some(&more),
                },
            };
            let chain = Some(&pair.signer_der[..]);
            let signer =
                pair.signer.chosen_in(sts_oid4vc::mdoc_issue::CHOSEN_BY);
            let signed = token.sign_cwt(&pair.alg, chain, "", &signer);
            Ok(Bytes::from(signed.await?))
        };
        let kind = format!("tsl-mdoc-cwt|{alg}");
        self.served(&kind, &bytes, make).await
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn bitstring_status_list(
        &self,
        asked: &Arrived,
    ) -> Response {
        let purpose = last_segment(&asked.path);
        if !status::PURPOSES.contains(&purpose.as_str()) {
            let said = format!(
                "This issuer publishes Bitstring Status Lists for {}.\n",
                status::PURPOSES.join(" and ")
            );
            return plain(404, Some(codes::STS_VC_0078), &[], &said);
        }
        let form = bitstring_form(asked.header("accept"));
        let made = if form == "jwt" {
            self.bitstring_jwt(&asked.base, &asked.origin(), &purpose)
                .await
        } else {
            self.bitstring_ldp(&asked.base, &purpose).await
        };
        let as_type = if form == "jwt" { VC_JWT_TYPE } else { form };
        self.list_answer(as_type, made, true)
    }

    async fn bitstring_jwt(
        &self,
        base: &str,
        origin: &str,
        purpose: &str,
    ) -> Result<Bytes, NoList> {
        let settings = &*self.shared.deps.settings;
        let bytes = self.statuses().bitstring(purpose)?;
        let make = async {
            let alg = self.algorithms.credential_alg();
            let key = self.keys.credential_key(&alg, base).await?;
            let uri = status::bitstring_uri(base, purpose);
            let now = now_ms();
            let until = now + status::lifetime_s(settings) * 1000;
            let subject = bitstring_subject(
                &format!("{uri}#list"),
                purpose,
                &encoded_list(&bytes)?,
                Some(status::ttl_s(settings) * 1000),
            );
            let payload = json!({
                "iat": now / 1000,
                "@context": ["https://www.w3.org/ns/credentials/v2"],
                "id": uri,
                "type": ["VerifiableCredential",
                         "BitstringStatusListCredential"],
                "issuer": base,
                "validFrom": js::iso(now),
                "validUntil": js::iso(until),
                "credentialSubject": subject,
            });
            let mut header: Map<String, Json> =
                self.keys.certificate_header(CREDENTIAL, &key, origin);
            header.insert("typ".to_string(), json!("vc+jwt"));
            header.insert("cty".to_string(), json!("vc"));
            Ok(Bytes::from(key.jws(header, &payload).await?))
        };
        let kind = format!("bsl-{purpose}");
        self.served(&kind, &bytes, make).await
    }

    /// `bitstringLdp()`: the same list as JSON-LD, with an embedded proof by
    /// the realm's Ed25519 key, whose did:key is its issuer.
    async fn bitstring_ldp(
        &self,
        base: &str,
        purpose: &str,
    ) -> Result<Bytes, NoList> {
        let settings = &*self.shared.deps.settings;
        let bytes = self.statuses().bitstring(purpose)?;
        let make = async {
            let key = self.keys.ed25519().await?;
            let jwk = key.public_jwk()?;
            let multikey = multikey_of(&public_jwk_of(&jwk)?)?;
            let did = format!("did:key:{multikey}");
            let uri = status::bitstring_uri(base, purpose);
            let now = now_ms();
            let until = now + status::lifetime_s(settings) * 1000;
            // To the second.
            let at = |ms: i64| js::iso(ms - ms.rem_euclid(1000));
            let at = |ms| at(ms).replace(".000Z", "Z");
            let subject = bitstring_subject(
                &format!("{uri}#list"),
                purpose,
                &encoded_list(&bytes)?,
                Some(status::ttl_s(settings) * 1000),
            );
            let credential = json!({
                "@context": ["https://www.w3.org/ns/credentials/v2"],
                "id": uri,
                "type": ["VerifiableCredential",
                         "BitstringStatusListCredential"],
                "issuer": did,
                "validFrom": at(now),
                "validUntil": at(until),
                "credentialSubject": subject,
            });
            let work = async move {
                let policy = sts_crypto::signature_policy::installed();
                let new = NewProof {
                    cryptosuite: Some("eddsa-rdfc-2022"),
                    verification_method: Some(&format!("{did}#{multikey}")),
                    purpose: Some("assertionMethod"),
                    ..NewProof::default()
                };
                sign_document(&credential, &jwk, &key, &new, &*policy, now)
                    .await
            };
            let pool = &self.shared.deps.threads.crypto;
            let signed = crate::family_kerberos::on_pool(pool, work)
                .await
                .map_err(VcError::new)??;
            let text = serde_json::to_string_pretty(&signed);
            let text = text.map_err(|e| VcError::new(e.to_string()))?;
            Ok(Bytes::from(text))
        };
        let kind = format!("bsl-ldp-{purpose}");
        self.served(&kind, &bytes, make).await
    }

    /// `GET /bbs/keys/:id`: a generation of the realm's BBS key as a
    /// Multikey, by its kid; `1` is the current one.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn bbs_key(&self, asked: &Arrived) -> Response {
        let id = last_segment(&asked.path);
        let made = self.keys.generations().await.and_then(|all| {
            let one = all
                .into_iter()
                .enumerate()
                .find(|(at, one)| one.kid == id || (id == "1" && *at == 0));
            let Some((_, one)) = one else {
                return Ok(None);
            };
            Ok(Some(json!({
                "@context": "https://w3id.org/security/multikey/v1",
                "id": format!("{}/bbs/keys/{id}", asked.base),
                "type": "Multikey",
                "controller": asked.base,
                "cryptosuite": bbs2023::CRYPTOSUITE,
                "publicKeyMultibase": bbs_multikey_of(&one.public)?,
                "state": one.role,
            })))
        });
        match made {
            Ok(Some(body)) => return compact(200, &body),
            Ok(None) => {}
            Err(e) => {
                tracing::error!(
                    "{}the BBS key could not be read: {e}",
                    tag(codes::STS_VC_0044)
                );
                let (error, said) = ("server_error", e.to_string());
                let no = codes::STS_VC_0044;
                return super::refused(500, no, error, &said, &[NO_STORE]);
            }
        }
        let said = format!("this realm holds no BBS key \"{id}\"");
        let no = codes::STS_VC_0087;
        super::refused(404, no, "not_found", &said, &[NO_STORE])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_is_a_jwt_unless_another_form_is_asked_for_first() {
        for (accept, form) in [
            ("", "jwt"),
            ("*/*", "jwt"),
            ("application/json", "application/ld+json"),
            ("application/vc+jwt, application/json", "jwt"),
            ("application/vc;q=1, application/json", "application/vc"),
        ] {
            assert_eq!(bitstring_form(accept), form, "{accept}");
        }
    }
}
