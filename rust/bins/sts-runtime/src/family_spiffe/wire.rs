// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! SPIRE'S MESSAGES AND THIS SERVICE'S RECORDS (`spiffe/spiffe_api.ts`'s
//! conversions): entries, agents and bundles each way, output masks, pages
//! and the four ways a list of selectors can match another.

use std::collections::BTreeSet;

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_spiffe::authority::bundle::Federated;
use sts_spiffe::id::{ProtoId, SpiffeId};
use sts_spiffe::proto::spire::api::types;
use sts_spiffe::registry::{Agent, Registration, Selector};
use tonic::Code;

use super::Spiffe;

/// Leaves out what an output mask does not name. A mask that names nothing
/// asks for everything.
macro_rules! masked {
    ($full:ident, $mask:expr, $($field:ident),+ $(,)?) => {
        if let Some(mask) = $mask {
            if $(mask.$field)||+ {
                $(if !mask.$field {
                    $full.$field = Default::default();
                })+
            }
        }
    };
}
pub(super) use masked;

/// `spiffeId.toProto()`: nothing for an id that does not read.
#[tracing::instrument(level = "debug")]
pub fn id_to_proto(id: &str) -> Option<types::Spiffeid> {
    let id = SpiffeId::parse(id).ok()?.to_proto();
    Some(types::Spiffeid {
        trust_domain: id.trust_domain,
        path: id.path,
    })
}

/// `spiffeId.fromProto()`: '' for one that names nobody.
#[tracing::instrument(level = "debug")]
pub fn id_from_proto(message: Option<&types::Spiffeid>) -> String {
    let read = message.and_then(|m| {
        SpiffeId::from_proto(&ProtoId {
            trust_domain: m.trust_domain.clone(),
            path: m.path.clone(),
        })
    });
    read.map(|id| id.id).unwrap_or_default()
}

fn selectors_to_proto(selectors: &[Selector]) -> Vec<types::Selector> {
    let one = |s: &Selector| types::Selector {
        r#type: s.kind.clone(),
        value: s.value.clone(),
    };
    selectors.iter().map(one).collect()
}

fn selectors_from_proto(selectors: &[types::Selector]) -> Vec<Selector> {
    let one = |s: &types::Selector| Selector {
        kind: s.r#type.clone(),
        value: s.value.clone(),
    };
    selectors.iter().map(one).collect()
}

/// A message's 32-bit number.
// A hot path, a conversion: no span.
pub fn small(n: i64) -> i32 {
    i32::try_from(n).unwrap_or(if n < 0 { i32::MIN } else { i32::MAX })
}

/// A list's length as a message counts it.
// A hot path, a conversion: no span.
pub fn count(n: usize) -> i32 {
    i32::try_from(n).unwrap_or(i32::MAX)
}

/// `secondsFromGeneralizedTime()`: 0 for a time that does not read.
#[tracing::instrument(level = "debug")]
pub fn seconds_of(text: &str) -> i64 {
    chrono::NaiveDateTime::parse_from_str(text, "%Y%m%d%H%M%SZ").map_or_else(
        |_| {
            sts_pki::authority::hierarchy::ms_of(text)
                .map_or(0, |ms| ms.div_euclid(1000))
        },
        |at| at.and_utc().timestamp(),
    )
}

/// `entryToProto()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn entry_to_proto(
    entry: &Registration,
    mask: Option<&types::EntryMask>,
) -> types::Entry {
    let mut full = types::Entry {
        id: entry.id.clone(),
        spiffe_id: id_to_proto(&entry.spiffe_id),
        parent_id: id_to_proto(&entry.parent_id),
        selectors: selectors_to_proto(&entry.selectors),
        x509_svid_ttl: small(entry.x509_svid_ttl),
        jwt_svid_ttl: small(entry.jwt_svid_ttl),
        federates_with: entry.federates_with.clone(),
        admin: entry.admin,
        downstream: entry.downstream,
        expires_at: entry.expires_at,
        dns_names: entry.dns_names.clone(),
        revision_number: entry.revision_number,
        store_svid: entry.store_svid,
        hint: entry.hint.clone(),
        created_at: seconds_of(&entry.created_at),
        additional_attributes: None,
    };
    masked!(
        full,
        mask,
        spiffe_id,
        parent_id,
        selectors,
        x509_svid_ttl,
        federates_with,
        admin,
        downstream,
        expires_at,
        dns_names,
        revision_number,
        store_svid,
        jwt_svid_ttl,
        hint,
        created_at,
        additional_attributes,
    );
    full
}

/// `entryFromProto()`: an entry with no parent is under this server.
#[tracing::instrument(level = "debug", skip_all)]
pub fn entry_from_proto(
    message: &types::Entry,
    trust_domain: &str,
) -> Registration {
    let mut parent_id = id_from_proto(message.parent_id.as_ref());
    if parent_id.is_empty() {
        parent_id = SpiffeId::server(trust_domain)
            .map(|id| id.id)
            .unwrap_or_default();
    }
    Registration {
        id: message.id.trim().to_string(),
        spiffe_id: id_from_proto(message.spiffe_id.as_ref()),
        parent_id,
        selectors: selectors_from_proto(&message.selectors),
        x509_svid_ttl: message.x509_svid_ttl.into(),
        jwt_svid_ttl: message.jwt_svid_ttl.into(),
        federates_with: message.federates_with.clone(),
        admin: message.admin,
        downstream: message.downstream,
        expires_at: message.expires_at,
        dns_names: message.dns_names.clone(),
        store_svid: message.store_svid,
        hint: message.hint.clone(),
        ..Registration::default()
    }
}

/// `maskedChanges()`: what an update changes of an entry.
#[tracing::instrument(level = "debug", skip_all)]
pub fn change_entry(
    held: &mut Registration,
    submitted: &Registration,
    mask: Option<&types::EntryMask>,
) {
    let named = mask.filter(|m| **m != types::EntryMask::default());
    macro_rules! copy {
        ($($field:ident),+) => {
            $(if named.is_none_or(|m| m.$field) {
                held.$field.clone_from(&submitted.$field);
            })+
        };
    }
    copy!(
        spiffe_id,
        parent_id,
        selectors,
        x509_svid_ttl,
        jwt_svid_ttl,
        federates_with,
        admin,
        downstream,
        expires_at,
        dns_names,
        store_svid,
        hint
    );
}

/// `agentToProto()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn agent_to_proto(
    agent: &Agent,
    mask: Option<&types::AgentMask>,
) -> types::Agent {
    let mut full = types::Agent {
        id: id_to_proto(&agent.id),
        attestation_type: agent.attestation_type.clone(),
        x509svid_serial_number: agent.svid_hash.clone(),
        x509svid_expires_at: agent.expires_at,
        selectors: selectors_to_proto(&agent.selectors),
        banned: agent.banned,
        can_reattest: agent.can_reattest,
        agent_version: String::new(),
    };
    masked!(
        full,
        mask,
        attestation_type,
        x509svid_serial_number,
        x509svid_expires_at,
        selectors,
        banned,
        can_reattest,
        agent_version,
    );
    full
}

/// `page()`: the rows asked for and the token of the next ones. A token is
/// the offset it starts at, and one that is no number starts at 0.
#[tracing::instrument(level = "debug", skip_all)]
pub fn page<T>(
    rows: Vec<T>,
    size: i32,
    token: &str,
    cap: i64,
) -> (Vec<T>, String) {
    let all = rows.len();
    let size = match usize::try_from(size) {
        Ok(size) if size > 0 => size.min(usize::try_from(cap).unwrap_or(0)),
        _ => all,
    };
    let start = sts_pki::x509::js::parse_int(token, 10).unwrap_or(0);
    let start = usize::try_from(start).unwrap_or(0);
    let end = start.saturating_add(size);
    let next = if end < all {
        end.to_string()
    } else {
        String::new()
    };
    (rows.into_iter().skip(start).take(size).collect(), next)
}

/// The four behaviours, on sets; a number that is none of them matches.
fn matches(
    behaviour: i32,
    wanted: &BTreeSet<String>,
    have: &BTreeSet<String>,
) -> bool {
    match behaviour {
        _ if wanted.is_empty() => true,
        0 => wanted == have,
        1 => have.is_subset(wanted),
        2 => wanted.is_subset(have),
        3 => !wanted.is_disjoint(have),
        _ => true,
    }
}

fn texts(selectors: &[Selector]) -> BTreeSet<String> {
    let all = selectors.iter().map(Selector::text);
    all.filter(|text| !text.is_empty()).collect()
}

fn selector_matches(
    have: &[Selector],
    asked: Option<&types::SelectorMatch>,
) -> bool {
    asked.is_none_or(|asked| {
        let wanted = selectors_from_proto(&asked.selectors);
        matches(asked.r#match, &texts(&wanted), &texts(have))
    })
}

fn federates_with_matches(
    have: &[String],
    asked: Option<&types::FederatesWithMatch>,
) -> bool {
    asked.is_none_or(|asked| {
        let wanted = asked.trust_domains.iter();
        let wanted = wanted.map(|t| t.trim().to_lowercase());
        let wanted = wanted.filter(|t| !t.is_empty()).collect();
        let have = have.iter().map(|t| t.to_lowercase()).collect();
        matches(asked.r#match, &wanted, &have)
    })
}

/// The filter of `CountEntries` and of `ListEntries`, two messages with the
/// same fields.
#[derive(Default)]
pub struct EntryFilter {
    pub by_spiffe_id: Option<types::Spiffeid>,
    pub by_parent_id: Option<types::Spiffeid>,
    pub by_selectors: Option<types::SelectorMatch>,
    pub by_federates_with: Option<types::FederatesWithMatch>,
    pub by_hint: Option<String>,
    pub by_downstream: Option<bool>,
}

impl EntryFilter {
    /// `filterEntries()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn keep(&self, rows: &mut Vec<Registration>) {
        let id = id_from_proto(self.by_spiffe_id.as_ref());
        let parent = id_from_proto(self.by_parent_id.as_ref());
        rows.retain(|entry| {
            (id.is_empty() || entry.spiffe_id == id)
                && (parent.is_empty() || entry.parent_id == parent)
                && self.by_hint.as_ref().is_none_or(|h| *h == entry.hint)
                && self.by_downstream.is_none_or(|d| d == entry.downstream)
                && selector_matches(
                    &entry.selectors,
                    self.by_selectors.as_ref(),
                )
                && federates_with_matches(
                    &entry.federates_with,
                    self.by_federates_with.as_ref(),
                )
        });
    }
}

/// The filter of `CountAgents` and of `ListAgents`.
#[derive(Default)]
pub struct AgentFilter {
    pub by_attestation_type: String,
    pub by_selector_match: Option<types::SelectorMatch>,
    pub by_banned: Option<bool>,
    pub by_can_reattest: Option<bool>,
    pub by_expires_before: String,
}

impl AgentFilter {
    /// `filterAgents()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn keep(&self, rows: &mut Vec<Agent>) {
        let kind = &self.by_attestation_type;
        // A date that does not read filters nothing.
        let before =
            sts_pki::authority::hierarchy::ms_of(&self.by_expires_before)
                .map_or(0, |ms| ms.div_euclid(1000));
        rows.retain(|agent| {
            (kind.is_empty() || agent.attestation_type == *kind)
                && self.by_banned.is_none_or(|b| b == agent.banned)
                && self.by_can_reattest.is_none_or(|r| r == agent.can_reattest)
                && (before == 0
                    || (agent.expires_at != 0 && agent.expires_at < before))
                && selector_matches(
                    &agent.selectors,
                    self.by_selector_match.as_ref(),
                )
        });
    }
}

/// `okStatus()`.
// A hot path, a constant: no span.
pub fn ok_status() -> Option<types::Status> {
    Some(types::Status {
        code: Code::Ok as i32,
        message: "OK".into(),
    })
}

/// `derFromJwk()`: a key that cannot be exported is sent empty.
fn der_from_jwk(jwk: &Json) -> Vec<u8> {
    sts_crypto::keys::spki_of_jwk(jwk).unwrap_or_else(|e| {
        tracing::error!(
            "{}spiffe: a JWT authority could not be exported as DER and is \
             being sent empty: {e}",
            tag(codes::STS_SPIFFE_0068)
        );
        Vec::new()
    })
}

fn jwt_key(jwk: &Json, key_id: &Json) -> types::JwtKey {
    types::JwtKey {
        public_key: der_from_jwk(jwk),
        key_id: key_id.as_str().unwrap_or_default().to_string(),
        expires_at: 0,
        tainted: false,
    }
}

fn x509_authority(der: Vec<u8>) -> types::X509Certificate {
    types::X509Certificate {
        asn1: der,
        tainted: false,
    }
}

fn bundle_of(
    trust_domain: String,
    x509_authorities: Vec<types::X509Certificate>,
    jwt_authorities: Vec<types::JwtKey>,
    document: &Json,
    mask: Option<&types::BundleMask>,
) -> types::Bundle {
    let mut full = types::Bundle {
        trust_domain,
        x509_authorities,
        jwt_authorities,
        refresh_hint: document["spiffe_refresh_hint"].as_i64().unwrap_or(0),
        sequence_number: document["spiffe_sequence"].as_u64().unwrap_or(0),
        wit_authorities: Vec::new(),
    };
    masked!(
        full,
        mask,
        x509_authorities,
        jwt_authorities,
        refresh_hint,
        sequence_number,
        wit_authorities,
    );
    full
}

/// `federatedBundleProto()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn federated_to_proto(
    held: &Federated,
    mask: Option<&types::BundleMask>,
) -> types::Bundle {
    let keys = held.document["keys"].as_array().cloned();
    let (mut x509, mut jwt) = (Vec::new(), Vec::new());
    for key in keys.unwrap_or_default() {
        match key["use"].as_str() {
            Some("x509-svid") => {
                let chain = key["x5c"].as_array().cloned();
                x509.extend(chain.unwrap_or_default().iter().map(|text| {
                    x509_authority(sts_pki::foreign::node_base64(
                        text.as_str().unwrap_or_default(),
                    ))
                }));
            }
            Some("jwt-svid") => jwt.push(jwt_key(&key, &key["kid"])),
            _ => {}
        }
    }
    let name = held.trust_domain.clone();
    bundle_of(name, x509, jwt, &held.document, mask)
}

/// `bundleDocumentFromProto()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn document_from_proto(message: &types::Bundle) -> Json {
    use base64::Engine;
    let base64 = &base64::engine::general_purpose::STANDARD;
    let mut keys = Vec::new();
    for authority in &message.x509_authorities {
        let der = &authority.asn1;
        if der.is_empty() {
            continue;
        }
        let read = sts_pki::x509::read::Certificate::from_der(der)
            .map_err(|e| e.to_string())
            .and_then(|c| {
                sts_crypto::keys::jwk_of_spki(&c.spki)
                    .map_err(|e| e.to_string())
            });
        let mut jwk = read.unwrap_or_else(|why| {
            tracing::warn!(
                "spiffe: an x509 authority in a submitted bundle could not \
                 be parsed, and is being carried as x5c alone: {why}"
            );
            json!({ "kty": "RSA" })
        });
        jwk["use"] = json!("x509-svid");
        jwk["x5c"] = json!([base64.encode(der)]);
        keys.push(jwk);
    }
    for authority in &message.jwt_authorities {
        if authority.public_key.is_empty() {
            continue;
        }
        match sts_crypto::keys::jwk_of_spki(&authority.public_key) {
            Ok(mut jwk) => {
                jwk["use"] = json!("jwt-svid");
                jwk["kid"] = json!(authority.key_id);
                keys.push(jwk);
            }
            Err(e) => tracing::warn!(
                "spiffe: a JWT authority in a submitted bundle could not be \
                 read and was dropped: {e}"
            ),
        }
    }
    json!({
        "keys": keys,
        "spiffe_sequence": message.sequence_number,
        "spiffe_refresh_hint": message.refresh_hint,
    })
}

/// An X509-SVID as SPIRE's API answers one.
#[tracing::instrument(level = "debug", skip_all)]
pub fn svid_to_proto(
    svid: sts_spiffe::authority::svid::X509Svid,
    hint: String,
) -> types::X509svid {
    types::X509svid {
        cert_chain: svid.chain_der,
        id: id_to_proto(&svid.spiffe_id),
        expires_at: svid.expires_at,
        hint,
    }
}

impl Spiffe {
    /// `refusedItem()`: one item of a batch, refused and recorded.
    #[tracing::instrument(level = "debug", skip(self, message))]
    pub(super) fn refused_item(
        &self,
        code: ErrorCode,
        status: Code,
        message: String,
        target: &str,
    ) -> Option<types::Status> {
        self.audit.failure(
            code.as_str(),
            &json!({
                "protocol": "SPIRE Server API", "channel": "grpc",
                "target": target,
                "summary": format!(
                    "One item of a SPIRE Server API batch call was refused: \
                     {message}"
                ),
            }),
        );
        Some(types::Status {
            code: status as i32,
            message,
        })
    }

    /// `trustAnchors` as DER.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn anchors_der(&self) -> Result<Vec<Vec<u8>>, String> {
        let realm = super::ports::ambient();
        let anchors = self.authority()?.trust_anchors(&realm)?;
        let der = |a: &sts_spiffe::authority::TrustAnchor| {
            sts_pki::x509::read::Certificate::from_pem(&a.certificate_pem)
                .map(|c| c.der)
                .map_err(|e| e.to_string())
        };
        anchors.iter().map(der).collect()
    }

    /// `ownBundleProto()`, over the bundle document.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn own_bundle(
        &self,
        document: &Json,
        mask: Option<&types::BundleMask>,
    ) -> Result<types::Bundle, String> {
        let realm = super::ports::ambient();
        let authority = self.authority()?;
        let x509 = self.anchors_der()?.into_iter().map(x509_authority);
        let state = authority.state(&realm)?;
        let jwt = state["jwtAuthorities"].as_array().cloned();
        let jwt = jwt.unwrap_or_default();
        let jwt = jwt.iter().map(|a| jwt_key(&a["jwk"], &a["id"]));
        let name = authority.trust_domain(&realm)?;
        Ok(bundle_of(
            name,
            x509.collect(),
            jwt.collect(),
            document,
            mask,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_page_is_an_offset_and_the_cap_holds() {
        let rows = || (0..10).collect::<Vec<_>>();
        assert_eq!(page(rows(), 3, "", 100), (vec![0, 1, 2], "3".into()));
        assert_eq!(page(rows(), 3, "9", 100), (vec![9], String::new()));
        assert_eq!(page(rows(), 50, "", 4), (vec![0, 1, 2, 3], "4".into()));
        assert_eq!(page(rows(), 0, "nothing", 4).0.len(), 10);
        assert_eq!(page(rows(), 3, "-4", 100).0, [0, 1, 2]);
        assert!(page(rows(), 3, "99999999999999999999", 100).0.len() <= 3);
    }

    #[test]
    fn a_mask_leaves_out_what_it_does_not_name() {
        let entry = Registration {
            id: "one".into(),
            hint: "here".into(),
            admin: true,
            ..Registration::default()
        };
        let mut mask = types::EntryMask::default();
        assert!(entry_to_proto(&entry, Some(&mask)).admin);
        mask.hint = true;
        let out = entry_to_proto(&entry, Some(&mask));
        assert_eq!((out.id.as_str(), out.hint.as_str()), ("one", "here"));
        assert!(!out.admin);
    }

    #[test]
    fn the_four_ways_selectors_match() {
        let have = [Selector::new("unix", "uid:1"), Selector::new("a", "b")];
        let ask = |behaviour, of: &[&str]| {
            let selectors = of
                .iter()
                .filter_map(|t| Selector::parse(t))
                .collect::<Vec<_>>();
            selector_matches(
                &have,
                Some(&types::SelectorMatch {
                    selectors: selectors_to_proto(&selectors),
                    r#match: behaviour,
                }),
            )
        };
        assert!(ask(0, &["a:b", "unix:uid:1"]) && !ask(0, &["a:b"]));
        assert!(ask(1, &["a:b", "unix:uid:1", "c:d"]) && !ask(1, &["a:b"]));
        assert!(ask(2, &["a:b"]) && !ask(2, &["a:b", "c:d"]));
        assert!(ask(3, &["a:b", "c:d"]) && !ask(3, &["c:d"]));
        assert!(ask(0, &[]) && ask(9, &["c:d"]));
    }

    #[test]
    fn a_directory_time_and_a_date_are_seconds() {
        assert_eq!(seconds_of("20260101000000Z"), 1_767_225_600);
        assert_eq!(seconds_of("2026-01-01T00:00:00.000Z"), 1_767_225_600);
        assert_eq!(seconds_of("never"), 0);
    }
}
