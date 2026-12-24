// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! OpenID4VCI 1.0's endpoints (`oid4vc/vc_issuer.ts`).

use std::sync::Arc;

use axum::response::Response;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm;
use sts_crypto::jwe::{
    decrypt_compact, encrypt_compact, DecryptOptions, EncryptOptions, JwePolicy,
};
use sts_crypto::keys::{JwsKey, KeyPolicy, Material};
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::setup::Answered;
use sts_oid4vc::claims::{self, Row};
use sts_oid4vc::configs::{
    holder_binding, signing_algs, CredentialConfig, Format, HolderBinding,
    CONFIGS, VCT,
};
use sts_oid4vc::credential_request::{
    self as request, authorize, did_binding, fit_for, response_encryption,
    sign_in_subject, Collected, Deferred, PresentedToken, ResponseEncryption,
};
use sts_oid4vc::did_resolver::Resolver;
use sts_oid4vc::issued::{Issued, IssuedCredential, NewIssued};
use sts_oid4vc::issuer_metadata::{metadata, IssuerFacts, IssuerRules};
use sts_oid4vc::jwt_vc::{self, NewJwtVc};
use sts_oid4vc::ldp_vc::{self, NewLdpVc};
use sts_oid4vc::mdoc_issue::{
    element_for_oidc, name_of, post_quantum_algs, MdocIssuer, NewMdoc,
    CHOSEN_BY,
};
use sts_oid4vc::offers::{key_of, random_id, Offers};
use sts_oid4vc::ports::{JosePolicy as _, Settings as _};
use sts_oid4vc::proofs::{
    HolderKey, HolderKeys, Nonces, ProofVerifier, Proofs, VciRefusal,
};
use sts_oid4vc::sd_jwt::{self, Holder, NewSdJwtVc};
use sts_oid4vc::status::tsl_mdoc_uri;
use sts_oid4vc::{js, VcError, VcResult};
use sts_pki::x509::read::Certificate;

use super::keys::{RealmJose, CREDENTIAL, SIGNED_METADATA};
use super::ports::{ByStatus, NoKem, Trusted};
use super::stores::Stores;
use super::{
    answer, compact, last_segment, now_ms, plain, pretty, refused, Arrived, Vc,
    JSON, NO_STORE,
};

const LAST: &str = "last";

/// The access token a request presented, and whom it is about.
struct Token {
    access_token: String,
    verified: bool,
    /// Its claims, read as Node reads them: out of a JWS, checked or not.
    said: Json,
    /// Those of a token this realm issued and verified.
    token: PresentedToken,
    /// The person its credential may sign in, or empty.
    person: String,
}

impl Token {
    fn holder_name(&self) -> String {
        ["preferred_username", "sub"]
            .iter()
            .map(|name| js::or_empty(self.said.get(*name)))
            .find(|one| !one.is_empty())
            .unwrap_or_else(|| "mock-holder".to_string())
    }

    fn client(&self) -> String {
        let id = js::or_empty(self.said.get("client_id"));
        if id.is_empty() {
            js::or_empty(self.said.get("azp"))
        } else {
            id
        }
    }
}

/// A credential that was built.
struct Built {
    /// As it is sent: text, or a JSON document.
    credential: Json,
    /// What the register knows it by.
    recorded: String,
    subject: String,
    status_key: String,
    /// Its key in the register of what this realm issued.
    artifact_key: String,
    expires_at: i64,
    valid_from: String,
    valid_until: String,
}

/// What every credential of one answer shares.
struct Order<'a> {
    config: &'static CredentialConfig,
    claims: &'a Json,
    person: &'a str,
    signing_alg: &'a str,
}

/// One holder of a credential, and what its proof was attested with.
#[derive(Default)]
struct Bound {
    jwk: Json,
    kid: String,
    storage: Vec<String>,
    authentication: Vec<String>,
}

fn sent(refusal: &VciRefusal) -> Response {
    let (code, said) = (refusal.code, &refusal.description);
    refused(400, code, refusal.error, said, &[])
}

/// The answer when a credential was not built.
fn not_built(e: &VcError) -> Response {
    if e.credential_request_denied || e.code == Some(codes::STS_VC_0152) {
        let code = e.code.unwrap_or(codes::STS_VC_0152);
        let denied = "credential_request_denied";
        return refused(400, code, denied, &e.message, &[]);
    }
    let code = match e.code {
        Some(code)
            if code == codes::STS_VC_0187 || code == codes::STS_PKI_0288 =>
        {
            code
        }
        _ => codes::STS_VC_0079,
    };
    tracing::error!("{}the credential could not be built: {e}", tag(code));
    let said = format!("The credential could not be built: {e}");
    refused(500, code, "server_error", &said, &[])
}

/// `encryptToJwe()`.
fn encrypted(payload: &Json, to: &ResponseEncryption) -> VcResult<String> {
    Ok(encrypt_compact(
        payload.to_string().as_bytes(),
        &EncryptOptions {
            alg: Some(&to.alg),
            enc: &to.enc,
            typ: None,
            cty: None,
            zip: to.deflate.then_some("DEF"),
            jwk: Some(&to.jwk),
            secret: None,
            psk: None,
            psk_id: &[],
            recipient_extra_info: &[],
            hpke_info: &[],
            pbes2: None,
            policy: JwePolicy::PRODUCT,
        },
    )?)
}

/// The realm's request-decryption key, out of its key set.
struct RequestKey {
    key: JwsKey,
    public_jwk: Json,
}

/// `decryptJweRequest()`. CPU work.
fn opened(
    compact: &str,
    held: &RequestKey,
    allowed_enc: &[&str],
) -> VcResult<Json> {
    let Material::Private(key) = &held.key.material else {
        return Err(VcError::new("the realm holds no request key."));
    };
    let read = decrypt_compact(
        compact,
        &DecryptOptions {
            private_key: Some(key),
            private_jwk: None,
            secret: None,
            allowed_alg: None,
            allowed_enc: Some(allowed_enc),
            expected_kid: held.public_jwk["kid"].as_str(),
            psk: None,
            recipient_extra_info: &[],
            hpke_info: &[],
            pbes2: None,
            pbes2_min_iterations: 0,
            policy: JwePolicy::PRODUCT,
        },
    )?;
    serde_json::from_slice(&read.plaintext).map_err(|e| {
        VcError::new(format!("the decrypted request is not JSON: {e}"))
    })
}

impl Vc {
    /// `selectedRows()`.
    fn selected(&self) -> Vec<&'static Row> {
        claims::selected(&self.stores.selected())
    }

    async fn request_key(&self) -> VcResult<RequestKey> {
        let set = self.keys.key_set().await?;
        let held = &set.blob["vciRequestEncKey"];
        let pem = held["privateKeyPem"].as_str().unwrap_or("");
        Ok(RequestKey {
            key: JwsKey::from_pem(pem)?,
            public_jwk: held["publicJwk"].clone(),
        })
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn trusted(&self) -> Trusted {
        Trusted {
            trust: self.shared.deps.trust.clone(),
            rules: self.rules.clone(),
        }
    }

    async fn metadata(&self, base: &str) -> VcResult<Json> {
        let request_keys = vec![self.request_key().await?.public_jwk];
        let did = self.realm_did().await?;
        let policy = sts_crypto::signature_policy::installed();
        let random = self.random();
        let mdoc = MdocIssuer {
            algorithms: &self.algorithms,
            policy: &*policy,
            random: &random,
        };
        let rows = self.selected();
        let claims = |format: Format| match format {
            Format::MsoMdoc => mdoc.claim_paths(),
            _ => claims::advertised(&rows, format),
        };
        Ok(metadata(
            &IssuerRules {
                algorithms: &self.algorithms,
                policy: &*policy,
                kem: &NoKem,
                attesters: &self.trusted(),
                mdoc: &mdoc,
            },
            &IssuerFacts {
                base,
                did: &sts_oid4vc::did::realm_did(base),
                issuer_did: &|id| did.issuer_did(id, base),
                claims: &claims,
                request_keys,
                publishes_people: self
                    .shared
                    .deps
                    .settings
                    .flag("did.personPublishing"),
            },
        ))
    }

    /// `sendVciMetadata()`.
    async fn send_metadata(&self, base: &str, origin: &str) -> Response {
        let mut meta = match self.metadata(base).await {
            Ok(meta) => meta,
            Err(e) => {
                tracing::error!("the issuer metadata was not built: {e}");
                return sts_http::express::error_page(500);
            }
        };
        match self.signed(&meta, base, origin).await {
            Ok(signed) => meta["signed_metadata"] = json!(signed),
            Err(e) => tracing::error!(
                "{}OID4VCI signed_metadata: {e}",
                tag(codes::STS_VC_0003)
            ),
        }
        pretty(200, JSON, &meta)
    }

    /// `signPublishedDocumentAsync()`.
    async fn signed(
        &self,
        meta: &Json,
        base: &str,
        origin: &str,
    ) -> VcResult<String> {
        let policy = RealmJose(self.shared.deps.settings.clone());
        let mut alg = self.text("oauth2.signedMetadataAlgorithm");
        if alg.is_empty() {
            alg = "RS256".to_string();
        }
        if policy.sign_cause(&alg).is_some() {
            alg = policy.default_alg();
        }
        let key = self.keys.realm_key(&alg).await?;
        let mut payload = meta.clone();
        let iat = now_ms() / 1000;
        payload["sub"] = json!(base);
        payload["iss"] = json!(base);
        payload["iat"] = json!(iat);
        payload["exp"] = json!(iat + 3600);
        let mut header =
            self.keys.certificate_header(SIGNED_METADATA, &key, origin);
        header.insert("typ".to_string(), json!("JWT"));
        key.jws(header, &payload).await
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn issuer_metadata(&self, asked: &Arrived) -> Response {
        self.send_metadata(&asked.base, &asked.origin()).await
    }

    /// `inInsertedPathRealm()`: the realm whose issuer has this path.
    async fn inserted(
        &self,
        asked: &Arrived,
        well_known: &str,
    ) -> Result<(Arc<realm::Realm>, String), Response> {
        let inside = asked.path.strip_prefix(well_known).unwrap_or("");
        let wanted = format!("/{}", inside.trim_matches('/'));
        let origin = asked.origin();
        let registry = &self.shared.deps.registry;
        for one in registry.list() {
            let base = format!("{origin}{}", registry.prefix_of(&one));
            let path = url::Url::parse(&base)
                .map(|url| url.path().trim_end_matches('/').to_string())
                .unwrap_or_default();
            if path == wanted {
                return Ok((one, base));
            }
        }
        let said = format!(
            "No credential issuer here has an identifier whose path is {}. \
             Its document is at {well_known} followed by that path \
             (OpenID4VCI 1.0 section 12.2.2); a realm's is \
             {well_known}/realm/<id>.",
            sts_mgmt_api::request::said_name(&wanted)
        );
        let no = codes::STS_VC_0095;
        Err(refused(404, no, "not_found", &said, &[NO_STORE]))
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn issuer_metadata_at(&self, asked: &Arrived) -> Response {
        const AT: &str = "/.well-known/openid-credential-issuer";
        match self.inserted(asked, AT).await {
            Err(refused) => refused,
            Ok((one, base)) => {
                let origin = asked.origin();
                realm::run(one, self.send_metadata(&base, &origin)).await
            }
        }
    }

    fn jwt_issuer_document(base: &str) -> Response {
        let body = json!({
            "issuer": base,
            "jwks_uri": format!("{base}/oauth2/jwks"),
            "issuer_did": sts_oid4vc::did::realm_did(base),
        });
        pretty(200, JSON, &body)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn jwt_issuer(&self, asked: &Arrived) -> Response {
        Vc::jwt_issuer_document(&asked.base)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn jwt_issuer_at(&self, asked: &Arrived) -> Response {
        match self.inserted(asked, "/.well-known/jwt-vc-issuer").await {
            Err(refused) => refused,
            Ok((_, base)) => Vc::jwt_issuer_document(&base),
        }
    }

    /// `GET /admin-api/mdoc-iaca`: the P-256 Issuing Authority CA's
    /// certificate, made on the first call.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn console_iaca(&self, base: &str) -> Answered {
        let made = async {
            self.keys.mdoc(base.trim_end_matches('/'), "").await?;
            let anchors = self.keys.mdoc_anchors().await?;
            let pem = anchors.into_iter().next().unwrap_or_default();
            let read = Certificate::from_pem(&pem).map_err(|e| {
                VcError::coded(e.to_string(), codes::STS_PKI_0288)
            })?;
            Ok::<_, VcError>((pem, read))
        };
        match made.await {
            Ok((pem, read)) => Answered::ok(json!({
                "certificatePem": format!("{}\n", pem.trim_end()),
                "subject": read.subject(),
                "notBefore": sts_core::time::iso(read.not_before),
                "notAfter": sts_core::time::iso(read.not_after),
            })),
            Err(why) => {
                tracing::error!(
                    "{}the mdoc authority could not be minted: {}",
                    sts_core::log::tag(codes::STS_PKI_0288),
                    why.message
                );
                Answered {
                    status: 500,
                    body: json!({ "ok": false, "errors": [
                        "The mdoc authority could not be minted."] }),
                    code: Some(codes::STS_PKI_0288),
                }
            }
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn mdoc_iaca(&self, asked: &Arrived) -> Response {
        let base = asked.base.trim_end_matches('/');
        let made = async {
            self.keys.mdoc(base, "").await?;
            let configured = self.text("oid4vci.mdocSigningAlgorithm");
            let quantum = post_quantum_algs();
            if let Some((name, cose)) =
                quantum.iter().find(|(name, _)| *name == configured)
            {
                if self.mdoc_refusal(*cose).is_none() {
                    self.keys.mdoc(base, name).await?;
                }
            }
            self.keys.mdoc_anchors().await
        };
        match made.await {
            Ok(anchors) => {
                let pem: String = anchors
                    .iter()
                    .map(|pem| format!("{}\n", pem.trim_end()))
                    .collect();
                let chain = "application/pem-certificate-chain";
                answer(200, chain, &[NO_STORE], pem, true)
            }
            Err(e) => {
                let code = e.code.unwrap_or(codes::STS_PKI_0288);
                tracing::error!(
                    "{}the mdoc authority could not be minted: {e}",
                    tag(code)
                );
                let said = "The mdoc authority could not be minted.\n";
                plain(500, Some(code), &[NO_STORE], said)
            }
        }
    }

    fn mdoc_refusal(&self, cose_alg: i64) -> Option<VcError> {
        let policy = sts_crypto::signature_policy::installed();
        MdocIssuer {
            algorithms: &self.algorithms,
            policy: &*policy,
            random: &self.random(),
        }
        .signing_refusal(cose_alg)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn offer(&self, asked: &Arrived) -> Response {
        let offers = Offers {
            settings: &*self.shared.deps.settings,
            store: &*self.stores,
            once: &self.once,
            random: &self.random(),
            // Nothing is made here, so nothing is stamped.
            stamp: &|value| value,
            verifies_credentials: self.shared.deps.mode.verifies_credentials(),
            now_ms: now_ms(),
        };
        match offers.by_id(&last_segment(&asked.path)) {
            Ok(Some(offer)) => pretty(200, JSON, &offer),
            Ok(None) => refused(
                404,
                codes::STS_VC_0029,
                "invalid_request",
                "No such Credential Offer, or it has expired.",
                &[],
            ),
            Err(e) => {
                tracing::error!("a credential offer was not read: {e}");
                sts_http::express::error_page(500)
            }
        }
    }

    fn nonces(&self) -> Nonces<'_> {
        Nonces {
            settings: &*self.shared.deps.settings,
            store: &*self.stores,
            once: &self.once,
            now_ms: now_ms(),
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn nonce(&self, _: &Arrived) -> Response {
        let made = match self.nonces().issue(&self.random()) {
            Ok(made) => made,
            Err(e) => {
                tracing::error!("a c_nonce was not made: {e}");
                return sts_http::express::error_page(500);
            }
        };
        let body = json!({ "c_nonce": made.c_nonce,
                           "c_nonce_expires_in": made.expires_in_s });
        let dpop = &self.shared.deps.oauth.tokens.dpop;
        let fresh = dpop.nonce_mode_on().then(|| dpop.issue_nonce());
        let mut headers = vec![NO_STORE];
        if let Some(Ok(nonce)) = &fresh {
            headers.push(("dpop-nonce", nonce));
        }
        answer(200, JSON, &headers, body.to_string(), true)
    }

    /// `presentedIssuerToken()`.
    async fn token(
        &self,
        asked: &Arrived,
        place: &str,
    ) -> Result<Token, Response> {
        let d = &self.shared.deps;
        let has = |name: &str| asked.param(name).is_some();
        let dpop = asked.header("dpop");
        let ask = sts_oauth::userinfo::UserinfoAsk {
            any_audience: false,
            query: String::new(),
            htu: format!("{}{}", asked.base, asked.path),
            base: asked.base.clone(),
            method: asked.method.clone(),
            authorization: asked.header("authorization").to_string(),
            dpop: (!dpop.is_empty()).then(|| dpop.to_string()),
            // A token in a form body is UserInfo's alone.
            content_type: String::new(),
            body: String::new(),
            token_in_query: has("access_token") || has("token"),
            peer_der: asked.certificate.clone(),
        };
        let presented = d.oauth.userinfo.presented(&ask, place).await;
        let presented = presented.map_err(|answer| answer.into_response())?;
        let strict = !d.mode.accepts_unverified_issuer_tokens();
        let invalid = |code, said: &str| {
            let how = "Bearer error=\"invalid_token\"";
            let headers = [("www-authenticate", how)];
            refused(401, code, "invalid_token", said, &headers)
        };
        if strict && !presented.verified {
            return Err(invalid(
                codes::STS_OAUTH_0507,
                "This resource accepts only access tokens issued by this \
                 service's authorization servers, and this one did not \
                 verify against the realm's signing key.",
            ));
        }
        let jti = js::or_empty(presented.claims.get("jti"));
        let disowned =
            !jti.is_empty() && d.oauth.tokens.register.is_revoked(&jti);
        if strict && disowned {
            let said = format!(
                "This access token was revoked by this service, and {place} \
                 issues nothing on a revoked token."
            );
            return Err(invalid(codes::STS_VC_0086, &said));
        }
        let said = sts_crypto::jws::decode_jws(&presented.access_token)
            .map(|read| read.payload)
            .unwrap_or_default();
        let token = PresentedToken {
            claims: presented.claims.clone(),
            own: presented.verified,
        };
        let person =
            sign_in_subject(&token, presented.verified, disowned, &self.people);
        Ok(Token {
            access_token: presented.access_token,
            verified: presented.verified,
            said,
            token,
            person,
        })
    }

    fn retiring(&self) -> Option<Response> {
        let lifecycle = &self.shared.deps.lifecycle;
        let (code, why) = lifecycle.retiring_refusal(&realm::current_id())?;
        tracing::info!(
            "{}oid4vci: a credential request was refused. {why}",
            tag(code)
        );
        let denied = "credential_request_denied";
        Some(refused(400, code, denied, &why, &[]))
    }

    /// `readPossiblyEncryptedRequest()`.
    async fn body(&self, asked: &Arrived) -> Result<Json, Response> {
        let settings = &self.shared.deps.settings;
        let sent_as = asked.header("content-type");
        let path = asked.path.as_str();
        let at = js::iso(now_ms());
        if sent_as.to_lowercase().starts_with("application/jwt") {
            let enc = request::enc_values(
                &**settings,
                "oid4vci.requestEncryptionEncValues",
            );
            let read = async {
                let key = self.request_key().await?;
                let compact = asked.body.trim().to_string();
                let pool = &self.shared.deps.threads.crypto;
                let done = pool.run(move || {
                    let kid = key.public_jwk["kid"].clone();
                    opened(&compact, &key, &enc).map(|body| (body, kid))
                });
                done.await.map_err(sts_crypto::CryptoError::from)?
            };
            let (body, kid) = read.await.map_err(|e| {
                tracing::error!(
                    "{}the encrypted request was refused: {e}",
                    tag(codes::STS_VC_0008)
                );
                let error = "invalid_encryption_parameters";
                refused(400, codes::STS_VC_0008, error, &e.message, &[])
            })?;
            let head = sts_oid4vc::js::text(None);
            let first = asked.body.split('.').next().unwrap_or(&head);
            let header: Json = sts_crypto::b64::decode_loose(first)
                .ok()
                .and_then(|raw| serde_json::from_slice(&raw).ok())
                .unwrap_or_default();
            let row = json!({ "seen": true, "encrypted": true, "path": path,
                "kid": kid, "alg": header["alg"], "enc": header["enc"],
                "at": at });
            self.stores.last_request.set(LAST, row);
            return Ok(body);
        }
        if settings.flag("oid4vci.requestEncryptionRequired") {
            return Err(refused(
                400,
                codes::STS_VC_0006,
                "invalid_encryption_parameters",
                "This issuer advertises \
                 credential_request_encryption.encryption_required = true, \
                 so the Credential Request must be a JWE sent as \
                 application/jwt.",
                &[],
            ));
        }
        let body = parsed(&asked.body).map_err(|e| {
            let said = format!("The request body is not JSON: {e}");
            let code = codes::STS_VC_0007;
            refused(400, code, "invalid_request", &said, &[])
        })?;
        let named = (!sent_as.is_empty()).then_some(sent_as);
        let row = json!({ "seen": true, "encrypted": false, "path": path,
                          "contentType": named, "at": at });
        self.stores.last_request.set(LAST, row);
        Ok(body)
    }

    /// The keys the proofs prove, each of whose nonces this request alone
    /// has spent.
    async fn proven(
        self: &Arc<Self>,
        base: &str,
        config: &'static CredentialConfig,
        proofs: Proofs,
        person: &str,
    ) -> Result<HolderKeys, VciRefusal> {
        let me = self.clone();
        let issuer = base.to_string();
        let checked = async move {
            let settings = me.shared.deps.settings.clone();
            let batch = settings.number("oid4vci.batchSize");
            let batch = usize::try_from(batch).unwrap_or(1);
            let policy = sts_crypto::signature_policy::installed();
            let dids = me.own_dids(&issuer).await?;
            let nonces = me.nonces();
            ProofVerifier {
                algorithms: &me.algorithms,
                policy: &*policy,
                key_policy: me.key_policy(),
                issuer: &issuer,
                nonces: &nonces,
                attesters: &me.trusted(),
                hosted: &*me.shared.dids,
                resolver: &Resolver::new(&dids),
            }
            .verify(&proofs, batch)
            .await
        };
        let pool = &self.shared.deps.threads.crypto;
        let proven = crate::family_kerberos::on_pool(pool, checked)
            .await
            .map_err(VcError::new)?
            .inspect_err(|e| {
                tracing::error!(
                    "{}the proof of possession was refused: {}",
                    tag(e.code),
                    e.description
                );
            })?;
        if holder_binding(&self.algorithms, config.id) == HolderBinding::Did {
            let kids: Vec<&str> =
                proven.keys().iter().map(HolderKey::kid).collect();
            did_binding(person, &kids, config.format, &self.people)?;
        }
        let keys = self.nonces().spend(proven).await?;
        fit_for(config, &keys)?;
        Ok(keys)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn key_policy(&self) -> KeyPolicy {
        use sts_oauth::dpop::ProofContext as _;
        self.shared.deps.oauth.tokens.dpop.key_policy()
    }

    /// `subjectClaimsFrom()`.
    async fn subject_claims(
        &self,
        asked: &Arrived,
        token: &Token,
        config: &'static CredentialConfig,
    ) -> VcResult<Json> {
        let user = token.holder_name();
        let sub = js::or_empty(token.said.get("sub"));
        let client = token.client();
        self.record(
            &asked.address,
            json!({
                "presented": user,
                "protocol": "OpenID4VCI",
                "method": "credential request (the subject named by the \
                           presented access token)",
                "sub": sub,
                "client_id": client,
                "note": "An access token was presented at the Credential \
                         Endpoint and the credential describes this subject. \
                         Nobody authenticated here, and this issuer does not \
                         verify access tokens it did not issue.",
            }),
        )
        .await;
        let own = match self.application(&client).await {
            None => None,
            Some(row) => {
                let held = &row["fields"]["vcCredentialClaimAttributes"];
                let raw = js::or_empty(Some(held));
                claims::application_rows(&raw).unwrap_or_else(|_| {
                    tracing::warn!(
                        "{}the application {client} names credential claims \
                         that are not in the catalogue; the realm's are \
                         used.",
                        tag(codes::STS_REG_0214)
                    );
                    None
                })
            }
        };
        let mut rows = own.unwrap_or_else(|| self.selected());
        if let Some(paths) = token.token.requested_claims(config.id) {
            let policy = sts_crypto::signature_policy::installed();
            let random = self.random();
            let mdoc = MdocIssuer {
                algorithms: &self.algorithms,
                policy: &*policy,
                random: &random,
            };
            let space = mdoc.namespace();
            let element = |claim: &str| {
                element_for_oidc(claim).map(|name| json!([space, name]))
            };
            rows =
                claims::rows_for_paths(&rows, &paths, config.format, &element);
        }
        let mut out = Map::new();
        let named = if sub.is_empty() {
            format!("urn:uuid:{}", sts_crypto::random::random_uuid()?)
        } else {
            sub
        };
        out.insert("sub".to_string(), json!(named));
        out.extend(self.people.claims(&user, &token.said, &rows));
        Ok(Json::Object(out))
    }

    /// Why this order cannot be signed, before an index is given to it.
    fn order_refusal(&self, order: &Order<'_>) -> VcResult<i64> {
        let chosen = order.signing_alg;
        let format = order.config.format;
        let offered = signing_algs(&self.algorithms, order.config.id);
        let listed = |chosen: &str| {
            if chosen.is_empty() || offered.iter().any(|one| one == chosen) {
                return Ok(());
            }
            Err(VcError::new(format!(
                "the offer chose {chosen}, which {} credentials are not \
                 signed with: {}",
                order.config.id,
                offered.join(", ")
            )))
        };
        if format == Format::MsoMdoc {
            let configured = self.text("oid4vci.mdocSigningAlgorithm");
            let quantum = post_quantum_algs();
            let named = quantum.iter().find(|(name, _)| *name == configured);
            let cose = match chosen.parse::<i64>() {
                Ok(cose) if name_of(cose).is_some() => cose,
                _ => named.map_or(-7, |(_, cose)| *cose),
            };
            if let Some(refused) = self.mdoc_refusal(cose) {
                return Err(refused);
            }
            listed(chosen)?;
            return Ok(cose);
        }
        if format == Format::LdpVc {
            listed(chosen)?;
            return Ok(0);
        }
        const SETTING: &str = "oid4vci.credentialSigningAlgorithm";
        let configured = self.text(SETTING);
        let configured = match configured.as_str() {
            "" => "RS256",
            one => one,
        };
        let (alg, from) = if chosen.is_empty() {
            (configured, SETTING)
        } else {
            (chosen, "the offer's signingAlg")
        };
        let refusal =
            self.algorithms.signing_refusal(alg, from).or_else(|| {
                let own = self.algorithms.credential_alg();
                (!chosen.is_empty())
                    .then(|| self.algorithms.credential_refusal(alg, from))
                    .flatten()
                    .or_else(|| {
                        self.algorithms.credential_refusal(&own, SETTING)
                    })
            });
        match refusal {
            Some(refused) => Err(refused),
            None => listed(chosen).map(|()| 0),
        }
    }

    /// `buildCredentialFor()`.
    async fn build(
        &self,
        asked: &Arrived,
        order: &Order<'_>,
        holder: &Bound,
    ) -> VcResult<Built> {
        let settings = &*self.shared.deps.settings;
        let base = asked.base.as_str();
        let cose = self.order_refusal(order)?;
        let format = order.config.format;
        let now = now_ms();
        let expiry = request::status_expiry_ms(settings, format, now);
        let statuses = self.statuses();
        let random = self.random();
        let status = statuses
            .allocate(
                base,
                format,
                order.config.id,
                expiry,
                &random,
                &self.once,
            )
            .await?;
        let empty = Map::new();
        let claims = order.claims.as_object().unwrap_or(&empty);
        let sub = js::or_empty(order.claims.get("sub"));
        let mut built = if format == Format::MsoMdoc {
            self.mdoc(base, order, holder, cose, status.idx).await?
        } else if format == Format::LdpVc {
            let listed = status.credential_status.clone();
            self.ldp(base, order, holder, listed, now).await?
        } else {
            let did = self.realm_did().await?;
            let issuer = did
                .issuer_did(order.config.id, base)
                .unwrap_or_else(|| base.to_string());
            let alg = match order.signing_alg {
                "" => self.algorithms.credential_alg(),
                chosen => chosen.to_string(),
            };
            let key = self.keys.credential_key(&alg, &issuer).await?;
            let certificate_header =
                self.keys
                    .certificate_header(CREDENTIAL, &key, &asked.origin());
            let (nbf, exp) = request::unlinkable_times(settings, now / 1000);
            let bound = if holder.kid.is_empty() {
                Holder::Jwk(&holder.jwk)
            } else {
                Holder::Kid(&holder.kid)
            };
            let (credential, recorded, payload) = if format == Format::SdJwtVc {
                let new = NewSdJwtVc {
                    issuer: &issuer,
                    vct: VCT,
                    sub: &sub,
                    claims,
                    holder: bound,
                    nbf,
                    exp,
                    status: status.reference.as_ref(),
                    certificate_header,
                };
                let made = sd_jwt::issue(new, &key, &random).await?;
                (made.credential, made.issuer_jwt, made.payload)
            } else {
                let new = NewJwtVc {
                    issuer: &issuer,
                    sub: &sub,
                    claims,
                    holder: bound,
                    nbf,
                    exp,
                    status: status.reference.as_ref(),
                    credential_status: status.credential_status.as_ref(),
                    certificate_header,
                };
                let made = jwt_vc::issue(new, &key, &random).await?;
                (made.credential.clone(), made.credential, made.payload)
            };
            Built {
                credential: Json::String(credential),
                recorded,
                subject: js::or_empty(payload.get("sub")),
                status_key: String::new(),
                artifact_key: String::new(),
                expires_at: exp * 1000,
                valid_from: String::new(),
                valid_until: String::new(),
            }
        };
        if built.subject.is_empty() {
            built.subject = sub;
        }
        built.status_key = status.idx.to_string();
        // `recordCredential()`. An `ldp_vc` names its holder's key and nobody,
        // so the person it was issued for is said beside its subject.
        built.artifact_key = self.issues.0.record(
            &format!("Credential ({})", format.as_str()),
            json!({ "subject": built.subject, "person": order.person,
                    "configId": order.config.id,
                    "expiresAt": built.expires_at }),
        );
        statuses.attach(status.idx, &built.artifact_key, built.expires_at);
        Ok(built)
    }

    /// `buildLdpVc()`, on a crypto thread.
    async fn ldp(
        &self,
        base: &str,
        order: &Order<'_>,
        holder: &Bound,
        credential_status: Option<Json>,
        now_ms: i64,
    ) -> VcResult<Built> {
        let did = self.realm_did().await?;
        let config_id = order.config.id;
        let issuer_did = did.issuer_did(config_id, base);
        let pair = self.keys.bbs_pair().await?;
        let members = ldp_vc::subject_members(&self.selected(), order.claims);
        let settings = self.shared.deps.settings.clone();
        let base = base.to_string();
        let (jwk, kid) = (holder.jwk.clone(), holder.kid.clone());
        let work = move || {
            let new = NewLdpVc {
                config_id,
                base: &base,
                issuer_did: issuer_did.as_deref(),
                holder: if kid.is_empty() {
                    Holder::Jwk(&jwk)
                } else {
                    Holder::Kid(&kid)
                },
                members,
                credential_status: credential_status.as_ref(),
                now_ms,
            };
            let signer = ldp_vc::Signer {
                secret: &pair.secret,
                public: &pair.public,
                kid: &sts_crypto::bbs::kid_of(&pair.public),
            };
            let policy = sts_crypto::signature_policy::installed();
            ldp_vc::issue(new, signer, &*settings, &*policy)
        };
        let made = self.shared.deps.threads.crypto.run(work).await;
        let made = made.map_err(sts_crypto::CryptoError::from)??;
        Ok(Built {
            recorded: made.credential.to_string(),
            credential: made.credential,
            subject: made.subject,
            status_key: String::new(),
            artifact_key: String::new(),
            expires_at: made.expires_at_ms,
            valid_from: made.valid_from,
            valid_until: made.valid_until,
        })
    }

    async fn mdoc(
        &self,
        base: &str,
        order: &Order<'_>,
        holder: &Bound,
        cose_alg: i64,
        idx: u64,
    ) -> VcResult<Built> {
        let settings = &*self.shared.deps.settings;
        let base = base.trim_end_matches('/');
        let named = name_of(cose_alg).unwrap_or("ES256");
        let pair = self.keys.mdoc(base, named).await?;
        let policy = sts_crypto::signature_policy::installed();
        let random = self.random();
        let issuer = MdocIssuer {
            algorithms: &self.algorithms,
            policy: &*policy,
            random: &random,
        };
        let from = now_ms();
        let until = from + request::mdoc_validity_ms(settings);
        let uri = tsl_mdoc_uri(base, &pair.alg);
        let new = NewMdoc {
            holder_jwk: &holder.jwk,
            elements: issuer.elements_of(order.claims, from, until, from),
            doctype: &self.text("oid4vci.mdocDoctype"),
            namespace: &self.text("oid4vci.mdocNamespace"),
            signed_ms: from,
            valid_from_ms: from,
            valid_until_ms: until,
            cose_alg,
            signer_der: pair.signer_der.clone(),
            signer_alg: &pair.alg,
            status: Some((idx, &uri)),
        };
        let made = issuer.issue(new, &pair.signer.chosen_in(CHOSEN_BY)).await?;
        Ok(Built {
            credential: Json::String(made.credential),
            recorded: made.signed_object,
            subject: String::new(),
            status_key: String::new(),
            artifact_key: String::new(),
            expires_at: made.expires_at_ms,
            valid_from: made.valid_from,
            valid_until: made.valid_until,
        })
    }

    /// The credentials of an answer, and the answer.
    async fn issue(
        &self,
        asked: &Arrived,
        order: Order<'_>,
        holders: &[Bound],
        encryption: Option<&ResponseEncryption>,
        holder_name: &str,
    ) -> Response {
        let mut built = Vec::with_capacity(holders.len());
        for holder in holders {
            match self.build(asked, &order, holder).await {
                Ok(one) => built.push(one),
                Err(e) => return not_built(&e),
            }
        }
        for one in built.iter().filter(|one| one.subject.starts_with("did:")) {
            let method = format!(
                "credential subject ({}, bound to the holder key the wallet \
                 proved possession of)",
                order.config.format.as_str()
            );
            let note = "The subject identifier of an issued credential. It \
                        is a DID rather than a name, and nobody \
                        authenticated as it — the wallet proved possession \
                        of the key it is derived from.";
            self.record(
                &asked.address,
                json!({ "presented": one.subject, "linkedTo": holder_name,
                        "protocol": "OpenID4VCI", "method": method,
                        "note": note }),
            )
            .await;
        }
        let id = match self.notification_id() {
            Ok(id) => id,
            Err(e) => return not_built(&e),
        };
        self.remember(asked, &order, &built, holders, &id);
        let credentials: Vec<Json> = built
            .iter()
            .map(|one| json!({ "credential": one.credential }))
            .collect();
        let body = json!({ "credentials": credentials,
                           "notification_id": id });
        let Some(encryption) = encryption.cloned() else {
            return compact(200, &body);
        };
        let pool = &self.shared.deps.threads.crypto;
        let done = pool.run(move || encrypted(&body, &encryption)).await;
        let done = done.map_err(sts_crypto::CryptoError::from);
        match done.map_err(VcError::from).and_then(|made| made) {
            Ok(jwe) => answer(200, "application/jwt", &[NO_STORE], jwe, true),
            Err(e) => not_built(&e),
        }
    }

    /// `newNotificationId()`.
    fn notification_id(&self) -> VcResult<String> {
        let id = random_id(&self.random(), 12)?;
        let now = now_ms();
        let row = json!({ "expires": now + self.offer_ttl_ms(),
                          "event": null });
        let all = self.stores.notifications.in_realm(&realm::current_id());
        all.retain(|_, row| row["expires"].as_i64().unwrap_or(0) >= now);
        self.stores.notifications.set(&id, row);
        Ok(id)
    }

    fn offer_ttl_ms(&self) -> i64 {
        match self.shared.deps.settings.number("oid4vci.offerTtlS") {
            seconds if seconds > 0 => seconds * 1000,
            _ => 600_000,
        }
    }

    /// `rememberIssued()`.
    fn remember(
        &self,
        asked: &Arrived,
        order: &Order<'_>,
        built: &[Built],
        holders: &[Bound],
        notification_id: &str,
    ) {
        if order.person.is_empty() {
            return;
        }
        let origin = asked.header("origin");
        let channel = if origin.is_empty() || origin == "null" {
            "app"
        } else {
            "web"
        };
        let withdrawn = ByStatus(self.statuses(), &self.issues.0);
        let register = Issued {
            store: &*self.stores,
            withdrawn: &withdrawn,
            now_ms: now_ms(),
        };
        for (one, holder) in built.iter().zip(holders) {
            let jkt = sts_oauth::dpop::thumbprint(&holder.jwk);
            let named =
                sts_credentials::credentials::Credentials::key_algorithm(
                    &json!({ "publicKeyJwk": holder.jwk }),
                );
            // An `ldp_vc`'s subject is its holder's DID either way.
            let holder_did = if order.config.format == Format::LdpVc {
                one.subject.clone()
            } else {
                let did = holder.kid.split(['?', '#']).next();
                did.unwrap_or("").to_string()
            };
            let kept = register.record(NewIssued {
                credential: &one.recorded,
                format: order.config.format,
                config_id: order.config.id,
                subject: order.person,
                jkt: jkt.as_deref().unwrap_or(""),
                about: IssuedCredential {
                    artifact_key: one.artifact_key.clone(),
                    status_key: one.status_key.clone(),
                    valid_from: one.valid_from.clone(),
                    valid_until: one.valid_until.clone(),
                    expires_at: one.expires_at,
                    key_storage: holder.storage.clone(),
                    user_authentication: holder.authentication.clone(),
                    notification_id: notification_id.to_string(),
                    holder_did,
                    holder_alg: js::or_empty(named.get("name")),
                    channel: channel.to_string(),
                    ..IssuedCredential::default()
                },
            });
            if let Err(e) = kept {
                tracing::error!(
                    "{}vc_issuer: an issued credential could not be recorded \
                     as one that may sign its subject in: {e}",
                    tag(codes::STS_VC_0068)
                );
            }
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn credential(
        self: &Arc<Self>,
        asked: &Arrived,
    ) -> Response {
        self.requested(asked)
            .await
            .unwrap_or_else(|refused| refused)
    }

    async fn requested(
        self: &Arc<Self>,
        asked: &Arrived,
    ) -> Result<Response, Response> {
        if let Some(refused) = self.retiring() {
            return Err(refused);
        }
        let token = self.token(asked, "the credential endpoint").await?;
        let body = self.body(asked).await?;
        let d = &self.shared.deps;
        let lenient = d.mode.issues_unauthorized_credential_configurations();
        let read = || {
            let config = authorize(&body, &token.token, lenient)?.config();
            let to = response_encryption(&body, &*d.settings, &NoKem)?;
            let batch = d.settings.number("oid4vci.batchSize");
            let batch = usize::try_from(batch).unwrap_or(1);
            let proofs = request::proofs(&body, batch)?;
            Ok::<_, VciRefusal>((config, to, proofs))
        };
        let (config, encryption, proofs) = read().map_err(|e| sent(&e))?;
        let keys = self
            .proven(&asked.base, config, proofs, &token.person)
            .await
            .map_err(|e| sent(&e))?;
        let by_did =
            holder_binding(&self.algorithms, config.id) == HolderBinding::Did;
        let holders: Vec<Bound> = keys
            .keys()
            .iter()
            .map(|key| {
                let said = key.attestation();
                Bound {
                    jwk: key.jwk().clone(),
                    kid: if by_did { key.kid() } else { "" }.to_string(),
                    storage: said
                        .map(|one| one.key_storage.clone())
                        .unwrap_or_default(),
                    authentication: said
                        .map(|one| one.user_authentication.clone())
                        .unwrap_or_default(),
                }
            })
            .collect();
        let claims = self.subject_claims(asked, &token, config).await;
        let claims = claims.map_err(|e| not_built(&e))?;
        let digest = key_of(&token.access_token).map_err(|e| not_built(&e))?;
        let signing_alg = self
            .stores
            .token_algs
            .get(&digest)
            .map(|row| js::or_empty(row.get("alg")))
            .unwrap_or_default();
        if self.stores.deferred_tokens.delete(&digest) {
            let settings = &d.settings;
            let ready = settings.number("oid4vci.deferredReadyMs");
            let record = Deferred {
                config_id: config.id.to_string(),
                claims,
                holder_name: token.holder_name(),
                holder_jwks: holders.iter().map(|h| h.jwk.clone()).collect(),
                holder_kids: if by_did {
                    holders.iter().map(|h| h.kid.clone()).collect()
                } else {
                    Vec::new()
                },
                sign_in_subject: token.person.clone(),
                signing_alg,
                encryption,
                ready_at_ms: now_ms() + ready,
                expires_ms: now_ms() + self.offer_ttl_ms(),
            };
            let id = request::defer(&*self.stores, &self.random(), record)
                .map_err(|e| not_built(&e))?;
            return Ok(self.pending(&id));
        }
        tracing::debug!(verified = token.verified, "a credential is issued");
        let order = Order {
            config,
            claims: &claims,
            person: &token.person,
            signing_alg: &signing_alg,
        };
        let name = token.holder_name();
        Ok(self
            .issue(asked, order, &holders, encryption.as_ref(), &name)
            .await)
    }

    fn pending(&self, id: &str) -> Response {
        let every = "oid4vci.deferredIntervalS";
        let interval = self.shared.deps.settings.number(every);
        let body = json!({ "transaction_id": id, "interval": interval });
        compact(202, &body)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn deferred(
        self: &Arc<Self>,
        asked: &Arrived,
    ) -> Response {
        self.collected(asked)
            .await
            .unwrap_or_else(|refused| refused)
    }

    async fn collected(
        self: &Arc<Self>,
        asked: &Arrived,
    ) -> Result<Response, Response> {
        if let Some(refused) = self.retiring() {
            return Err(refused);
        }
        let place = "the deferred credential endpoint";
        self.token(asked, place).await?;
        let body = self.body(asked).await?;
        let id = js::or_empty(body.get("transaction_id"));
        let stores: &Stores = &self.stores;
        let once = &self.once;
        let found = request::collect(stores, once, &id, now_ms()).await;
        let ready = match found {
            Err(e) => return Err(sent(&e)),
            Ok(Collected::Pending) => return Ok(self.pending(&id)),
            Ok(Collected::Ready(ready)) => *ready,
        };
        let config = sts_oid4vc::configs::config(&ready.config_id)
            .unwrap_or(&CONFIGS[0]);
        if !ready.holder_kids.is_empty() {
            let kids: Vec<&str> =
                ready.holder_kids.iter().map(String::as_str).collect();
            let person = &ready.sign_in_subject;
            did_binding(person, &kids, config.format, &self.people).map_err(
                |e| {
                    let (code, said) = (e.code, &e.description);
                    let denied = "credential_request_denied";
                    refused(400, code, denied, said, &[])
                },
            )?;
        }
        let holders: Vec<Bound> = ready
            .holder_jwks
            .iter()
            .enumerate()
            .map(|(i, jwk)| Bound {
                jwk: jwk.clone(),
                kid: ready.holder_kids.get(i).cloned().unwrap_or_default(),
                ..Bound::default()
            })
            .collect();
        let order = Order {
            config,
            claims: &ready.claims,
            person: &ready.sign_in_subject,
            signing_alg: &ready.signing_alg,
        };
        let to = ready.encryption.as_ref();
        Ok(self
            .issue(asked, order, &holders, to, &ready.holder_name)
            .await)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn notification(&self, asked: &Arrived) -> Response {
        let place = "the notification endpoint";
        if let Err(refused) = self.token(asked, place).await {
            return refused;
        }
        let body = match parsed(&asked.body) {
            Ok(body) => body,
            Err(e) => {
                let said = format!("The request body is not JSON: {e}");
                let error = "invalid_notification_request";
                return refused(400, codes::STS_VC_0021, error, &said, &[]);
            }
        };
        let all = &self.stores.notifications;
        let expires = |id: &str| all.get(id)?["expires"].as_i64();
        let now = now_ms();
        let (id, event, description) =
            match request::notification(&body, &expires, now) {
                Ok(read) => read,
                Err(e) => return sent(&e),
            };
        if let Some(mut row) = all.get(&id) {
            row["event"] = json!(event);
            row["description"] = json!(description);
            row["notifiedAt"] = json!(js::iso(now));
            all.set(&id, row);
        }
        let withdrawn = ByStatus(self.statuses(), &self.issues.0);
        Issued {
            store: &*self.stores,
            withdrawn: &withdrawn,
            now_ms: now,
        }
        .note_wallet_event(&id, event);
        let mut out = Response::default();
        *out.status_mut() = axum::http::StatusCode::NO_CONTENT;
        out
    }

    /// `lastCredentialRequest()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn last_request(&self) -> Json {
        let held = self.stores.last_request.get(LAST);
        held.unwrap_or_else(|| json!({ "seen": false }))
    }

    /// `notificationRecord()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn notification_view(&self, asked: &Asked<'_>) -> Answered {
        let id = js::or_empty(asked.query.get("id"));
        let Some(row) = self.stores.notifications.get(&id) else {
            return Answered {
                status: 404,
                body: json!({ "ok": false, "errors": [
                    "No such notification_id: this issuer did not issue it, \
                     or it has expired."] }),
                code: Some(codes::STS_VC_0024),
            };
        };
        let said = |name: &str| row.get(name).cloned().unwrap_or_default();
        Answered {
            status: 200,
            body: json!({ "notification_id": id, "event": said("event"),
                "event_description": js::or_empty(row.get("description")),
                "notified_at": said("notifiedAt") }),
            code: None,
        }
    }
}

/// `JSON.parse(body || '{}')`.
fn parsed(body: &str) -> Result<Json, serde_json::Error> {
    if body.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_str(body)
}
