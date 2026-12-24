// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THIS ISSUER'S TRUST ANCHOR, AS A LIST OF TRUSTED ENTITIES (ETSI TS 119
//! 602 V1.1.1, `oid4vc/vc_trusted_list.ts`), at `GET /oid4vci/trusted-list`.
//!
//! One trusted entity, this credential issuer, whose issuance and revocation
//! services each name the service Root: the certificate that a credential's
//! chain and a status list's both end under. It is a compact JWS whose `x5c`
//! carries the signer's chain, and a wallet accepts it only where that chain
//! ends under an operator's CA it was given; so with no chain to name there
//! is no list (503).
//!
//! **IT IS KEPT, NOT MADE FOR EACH REQUEST.** One row a realm holds the
//! signed list, the digest of what it says and its sequence number. It is
//! signed again when what it says changes or its `NextUpdate` draws near,
//! with the next number (section 6.3.2). Two requests that find it stale
//! are one signature: one waits for the other here, and between nodes the
//! row is one unit's ([`unit::item`]), the second reading what the first
//! wrote.

use axum::response::Response;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::DateTime;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::unit;
use sts_crypto::jws_alg::Hash;
use sts_oid4vc::ports::JosePolicy as _;
use sts_oid4vc::{VcError, VcResult};

use super::keys::{HeaderUse, RealmJose, Signing};
use super::{answer, now_ms, plain, Arrived, Vc};

const PATH: &str = "/oid4vci/trusted-list";
/// Which certificate members the list's own signature carries.
const HEADER: HeaderUse =
    HeaderUse::new("oid4vci.trustedListCertificateHeader", "x5c", true);
/// The algorithms it is signed with, the preferred one first: the first
/// whose key names a chain.
const ALGS: [&str; 2] = ["ES256", "RS256"];
const HOUR_MS: i64 = 3_600_000;
/// How near `NextUpdate` it is signed again; a tenth of its life where that
/// is less.
const MARGIN_MS: i64 = HOUR_MS;
/// The realm's one row.
const ROW: &str = "list";
const TRIES: usize = 4;

/// The key the list is signed with, and what its header carries.
struct Signer {
    alg: &'static str,
    key: Signing,
    header: Map<String, Json>,
    chain: Vec<String>,
}

fn sha256(bytes: &[u8]) -> String {
    sts_crypto::b64::encode(&Hash::Sha256.digest(bytes))
}

/// A PEM's base64, on one line.
fn body_of(pem: &str) -> String {
    pem.lines()
        .filter(|line| !line.starts_with("-----"))
        .flat_map(|line| line.split_whitespace())
        .collect()
}

fn en(value: &str) -> Json {
    json!([{ "lang": "en", "value": value }])
}

fn uri(value: &str) -> Json {
    json!([{ "lang": "en", "uriValue": value }])
}

fn when(ms: i64) -> Json {
    DateTime::from_timestamp_millis(ms)
        .map_or(Json::Null, |at| json!(sts_core::time::iso(at)))
}

/// What the list says, without its times and its number: what its digest is
/// of. `operator` is who runs the issuer at `base`.
fn content(
    base: &str,
    operator: &str,
    territory: &str,
    root: &str,
    signer: &str,
) -> Json {
    let url = format!("{base}{PATH}");
    let list_type = format!("{url}/LoTEType/CredentialIssuersList");
    let metadata = format!("{base}/.well-known/openid-credential-issuer");
    let service = |kind: &str, name: &str| {
        json!({ "ServiceInformation": {
            "ServiceTypeIdentifier":
                format!("{url}/SvcType/CredentialIssuer/{kind}"),
            "ServiceName": en(&format!("{operator} {name}")),
            "ServiceDigitalIdentity":
                { "X509Certificates": [{ "val": root }] } } })
    };
    let mut qualifier = json!({ "LoTEType": list_type,
        "SchemeOperatorName": en(operator), "MimeType": "application/jwt" });
    if !territory.is_empty() {
        qualifier["SchemeTerritory"] = json!(territory);
    }
    let mut scheme = json!({
        "LoTEVersionIdentifier": 1,
        "LoTEType": list_type,
        "SchemeOperatorName": en(operator),
        "SchemeOperatorAddress":
            { "SchemeOperatorElectronicAddress": uri(base) },
        "SchemeName": en(&format!("{operator}: OpenID4VCI credential issuer")),
        "SchemeInformationURI": uri(&metadata),
        "StatusDeterminationApproach": format!("{url}/StatusDetn"),
        "SchemeTypeCommunityRules": uri(&format!("{url}/schemerules")),
        "PolicyOrLegalNotice": [{ "LoTELegalNotice": format!(
            "The credential issuer {operator} runs, and the certificate \
             authority its credentials and their Token Status List Tokens \
             chain to.") }],
        "DistributionPoints": [url],
        "PointersToOtherLoTE": [{
            "LoTELocation": url,
            "ServiceDigitalIdentities":
                [{ "X509Certificates": [{ "val": signer }] }],
            "LoTEQualifiers": [qualifier] }],
    });
    if !territory.is_empty() {
        scheme["SchemeTerritory"] = json!(territory);
    }
    json!({
        "ListAndSchemeInformation": scheme,
        "TrustedEntitiesList": [{
            "TrustedEntityInformation": {
                "TEName": en(operator),
                "TEAddress": { "TEElectronicAddress": uri(base) },
                "TEInformationURI": uri(&metadata) },
            "TrustedEntityServices": [
                service("Issuance", "credential issuance"),
                service("Revocation", "credential status lists")] }],
    })
}

/// Whether a kept list still says `digest`, and is not near its end.
fn is_fresh(kept: &Json, digest: &str, life_ms: i64, now: i64) -> bool {
    let margin = MARGIN_MS.min(life_ms / 10);
    kept["digest"] == json!(digest)
        && kept["token"].is_string()
        && kept["nextUpdate"].as_i64().unwrap_or(0) - margin > now
}

impl Vc {
    async fn list_signer(&self, origin: &str) -> Option<Signer> {
        let policy = RealmJose(self.shared.deps.settings.clone());
        for alg in ALGS {
            if policy.sign_cause(alg).is_some() {
                continue;
            }
            let key = match self.keys.realm_key(alg).await {
                Ok(key) => key,
                Err(e) => {
                    tracing::debug!("the trusted list has no {alg} key: {e}");
                    continue;
                }
            };
            let named = self.keys.certificate_header(HEADER, &key, origin);
            let chain: Vec<String> = named
                .get("x5c")
                .and_then(Json::as_array)
                .into_iter()
                .flatten()
                .filter_map(|one| one.as_str().map(str::to_string))
                .collect();
            if !chain.is_empty() {
                let mut header = Map::new();
                header.insert("x5c".to_string(), json!(chain));
                return Some(Signer {
                    alg,
                    key,
                    header,
                    chain,
                });
            }
        }
        None
    }

    /// `listFor()`: the kept list while it says what this realm would say,
    /// or one signed now. `None` where there is no Root or no chain.
    async fn trusted_list_of(&self, asked: &Arrived) -> VcResult<Option<Json>> {
        let root = self.keys.authority.get().and_then(|a| a.service_root());
        let root = root
            .and_then(|r| r["certificatePem"].as_str().map(body_of))
            .filter(|root| !root.is_empty());
        let Some(root) = root else {
            return Ok(None);
        };
        let Some(signer) = self.list_signer(&asked.origin()).await else {
            return Ok(None);
        };
        let mut operator = self.text("oid4vci.issuerDisplayName");
        if operator.is_empty() {
            operator = asked.base.clone();
        }
        let territory = self.text("oid4vci.trustedListTerritory");
        let says = content(
            &asked.base,
            &operator,
            &territory,
            &root,
            &signer.chain[0],
        );
        let digest = sha256(
            format!("{says}|{}|{}", signer.alg, signer.chain.join(","))
                .as_bytes(),
        );
        let settings = &self.shared.deps.settings;
        let hours = settings.value_of("oid4vci.trustedListLifetimeH").as_int();
        let life_ms = hours.max(1) * HOUR_MS;
        let kept = || {
            let held = self.stores.trusted_list.get(ROW);
            held.filter(|row| is_fresh(row, &digest, life_ms, now_ms()))
        };
        if let Some(row) = kept() {
            return Ok(Some(row));
        }
        let _one = self.listing.lock().await;
        let made = unit::item(TRIES, || async {
            // Another request, or another node, may have signed it.
            if let Some(row) = kept() {
                return Ok(row);
            }
            let row = self.sign_list(&says, &signer, &digest, life_ms).await?;
            self.stores.trusted_list.set(ROW, row.clone());
            Ok::<Json, VcError>(row)
        });
        match made.await {
            Ok(row) => row.map(Some),
            Err(refused) => Err(VcError::new(format!("{refused:?}"))),
        }
    }

    async fn sign_list(
        &self,
        says: &Json,
        signer: &Signer,
        digest: &str,
        life_ms: i64,
    ) -> VcResult<Json> {
        let last = self.stores.trusted_list.get(ROW).unwrap_or(Json::Null);
        let number = last["sequence"].as_i64().unwrap_or(0) + 1;
        let issued = now_ms() / 1000 * 1000;
        let next = issued + life_ms;
        let mut list = says.clone();
        let scheme = &mut list["ListAndSchemeInformation"];
        scheme["LoTESequenceNumber"] = json!(number);
        scheme["ListIssueDateTime"] = when(issued);
        scheme["NextUpdate"] = when(next);
        let leaf = STANDARD
            .decode(&signer.chain[0])
            .map_err(|e| VcError::new(e.to_string()))?;
        let mut header = signer.header.clone();
        header.insert("typ".to_string(), json!("JWT"));
        header.insert("x5t#S256".to_string(), json!(sha256(&leaf)));
        header.insert("iat".to_string(), json!(issued / 1000));
        let token = signer.key.jws(header, &json!({ "LoTE": list })).await?;
        Ok(
            json!({ "token": token, "digest": digest, "sequence": number,
                   "issuedAt": issued, "nextUpdate": next }),
        )
    }

    /// `GET /oid4vci/trusted-list`. It is revalidated, as the certificates
    /// at `/pki/ca/` are: it changes when the Root or the chain does.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn trusted_list(&self, asked: &Arrived) -> Response {
        let row = match self.trusted_list_of(asked).await {
            Ok(Some(row)) => row,
            Ok(None) => {
                let said = "This service has no Root certificate authority, \
                            or no key certified under it, to sign its \
                            trusted list with.";
                return plain(503, Some(codes::STS_VC_0124), &[], said);
            }
            Err(e) => {
                tracing::error!(
                    "{}vc_trusted_list: the trusted list could not be \
                     signed: {e}",
                    tag(codes::STS_VC_0125)
                );
                let said = "The trusted list could not be signed.";
                return plain(500, Some(codes::STS_VC_0125), &[], said);
            }
        };
        let token = row["token"].as_str().unwrap_or("").to_string();
        let etag = format!("\"{}\"", sha256(token.as_bytes()));
        let headers = [("cache-control", "no-cache"), ("etag", etag.as_str())];
        let is_theirs = asked.header("if-none-match") == etag;
        let status = if is_theirs { 304 } else { 200 };
        let body = if is_theirs { String::new() } else { token };
        answer(status, "application/jwt", &headers, body, true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_is_signed_again_before_it_ends_and_when_it_says_more() {
        let row = json!({ "digest": "d", "token": "t",
                          "nextUpdate": 24 * HOUR_MS });
        let life = 24 * HOUR_MS;
        assert!(is_fresh(&row, "d", life, 22 * HOUR_MS));
        assert!(!is_fresh(&row, "d", life, 23 * HOUR_MS));
        assert!(!is_fresh(&row, "e", life, 0));
        // A list of one hour: a tenth of it, not an hour, is too near.
        let short = json!({ "digest": "d", "token": "t",
                            "nextUpdate": HOUR_MS });
        assert!(is_fresh(&short, "d", HOUR_MS, HOUR_MS / 2));
        assert!(!is_fresh(&Json::Null, "d", life, 0));
    }

    #[test]
    fn the_territory_is_said_only_where_there_is_one() {
        let without = content("https://a.example", "A", "", "R", "S");
        assert!(!without.to_string().contains("SchemeTerritory"));
        let with = content("https://a.example", "A", "EU", "R", "S");
        let scheme = &with["ListAndSchemeInformation"];
        assert_eq!(scheme["SchemeTerritory"], "EU");
        let other = &scheme["PointersToOtherLoTE"][0]["LoTEQualifiers"][0];
        assert_eq!(other["SchemeTerritory"], "EU");
    }
}
