// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The trusts of one realm, and what a ticket may do across one: which
//! trust is used, where a name is routed, what path is accepted, and the
//! inter-realm keys. The rules of `kerberos/krb5_trusts.ts`; writing,
//! pairing and rotating a record are the management surfaces', and are not
//! here.
//!
//! [`Trusts`] is read ONCE for a request, so that one request sees one set
//! of trusts, where Node reads the directory again at every question.

use std::collections::BTreeMap;

use base64::engine::general_purpose::STANDARD;
use base64::engine::{DecodePaddingMode, GeneralPurpose};
use base64::{alphabet, Engine};
use serde_json::Value as Json;
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_kerberos::crypto::Enctype;
use sts_kerberos::messages::name_type;
use sts_kerberos::Krb5Result;

use crate::ports::{KdcMode, KdcSettings, Secret};
use crate::principals::{
    uac, within_domain, Direction, PacIdentity, Principal, TrustKey,
};
use crate::transited::Path;

/// A trust record as the directory holds it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StoredTrust {
    pub dn: String,
    /// `stsKrb5TrustData`, JSON.
    pub data: String,
    /// `stsKrb5TrustKeys`, sealed where the service persists.
    pub keys: String,
}

/// The realm's trust records, and what opens their keys.
pub trait TrustRecords: Send + Sync {
    fn stored(&self) -> Vec<StoredTrust>;
    /// The keys opened, or as they are when they were never sealed. `None`
    /// is a key-encryption key this process does not hold.
    fn open(&self, sealed: &str) -> Option<String>;
}

/// One end's key, without the key: `{ kvno, source, … }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeySide {
    pub kvno: i64,
    /// Set on a key that was rotated away.
    pub retired_at_ms: Option<i64>,
}

/// The secret of one end: a shared password, or a key for each enctype.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KeySecret {
    pub password: Option<Secret<String>>,
    pub keys: BTreeMap<i64, Secret<Vec<u8>>>,
}

/// A domain of a trusted forest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForestDomain {
    pub sid: String,
    pub sid_enabled: bool,
}

/// One trust, read.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Trust {
    pub partner_realm: String,
    pub partner_sid: String,
    /// `external` or `trust-realm`.
    pub r#type: String,
    pub attributes: Vec<String>,
    pub suffixes: Vec<String>,
    pub enctypes: Vec<i64>,
    pub enabled: bool,
    pub incoming: Option<KeySide>,
    pub outgoing: Option<KeySide>,
    pub previous_incoming: Option<KeySide>,
    pub forest_domains: Vec<ForestDomain>,
    /// `drop-all` or `allow-all`.
    pub claims_transformation: String,
    pub incoming_secret: Option<KeySecret>,
    pub outgoing_secret: Option<KeySecret>,
    pub previous_incoming_secret: Option<KeySecret>,
}

/// Why SIDs are filtered as they are, [MS-PAC] 4.1.2.2's trust boundaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Boundary {
    WithinForest,
    QuarantinedWithinForest,
    CrossForest,
    External,
    QuarantinedExternal,
    PrivilegedIdentityManagement,
}

impl Boundary {
    /// The name [MS-PAC] gives it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn as_str(self) -> &'static str {
        match self {
            Boundary::WithinForest => "WithinForest",
            Boundary::QuarantinedWithinForest => "QuarantinedWithinForest",
            Boundary::CrossForest => "CrossForest",
            Boundary::External => "External",
            Boundary::QuarantinedExternal => "QuarantinedExternal",
            Boundary::PrivilegedIdentityManagement => {
                "PrivilegedIdentityManagement"
            }
        }
    }

    /// `boundaryOf()`: the boundary a trust's attributes make.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn of(attributes: &[String]) -> Boundary {
        let has = |name: &str| attributes.iter().any(|a| a == name);
        let quarantined = has("quarantined");
        if has("within-forest") {
            return if quarantined {
                Boundary::QuarantinedWithinForest
            } else {
                Boundary::WithinForest
            };
        }
        if has("forest-transitive") {
            return match (has("treat-as-external"), has("pim-trust")) {
                (false, _) => Boundary::CrossForest,
                (true, true) => Boundary::PrivilegedIdentityManagement,
                (true, false) => Boundary::External,
            };
        }
        if quarantined {
            Boundary::QuarantinedExternal
        } else {
            Boundary::External
        }
    }
}

// JavaScript's `String()` of a member, and its `|| ''`.
fn text(v: &Json) -> String {
    match v {
        Json::String(s) => s.clone(),
        Json::Number(n) => n.to_string(),
        Json::Bool(true) => "true".to_string(),
        _ => String::new(),
    }
}

fn texts(v: &Json) -> Vec<String> {
    v.as_array()
        .map(|list| list.iter().map(text).collect())
        .unwrap_or_default()
}

fn number(v: &Json) -> i64 {
    match v {
        Json::String(s) => s.trim().parse().unwrap_or(0),
        v => v.as_f64().unwrap_or(0.0) as i64,
    }
}

/// An ISO 8601 instant in milliseconds, or `None`. Every instant read this
/// way was written by this service, so nothing else is accepted, where
/// Node's `Date.parse()` takes many forms.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn iso_to_ms(at: &str) -> Option<i64> {
    match chrono::DateTime::parse_from_rfc3339(at) {
        Ok(at) => Some(at.timestamp_millis()),
        Err(e) => {
            tracing::debug!("Caught in iso_to_ms(): {e}");
            None
        }
    }
}

fn side(v: &Json) -> Option<KeySide> {
    v.as_object().map(|_| KeySide {
        kvno: number(&v["kvno"]),
        retired_at_ms: v["retiredAt"].as_str().and_then(iso_to_ms),
    })
}

fn secret(v: &Json) -> Option<KeySecret> {
    v.as_object()?;
    // `Buffer.from(…, 'base64')` does not ask for the padding.
    let lenient = GeneralPurpose::new(
        &alphabet::STANDARD,
        STANDARD
            .config()
            .with_decode_padding_mode(DecodePaddingMode::Indifferent),
    );
    let mut keys = BTreeMap::new();
    for (etype, key) in v["keys"].as_object().into_iter().flatten() {
        match (etype.parse::<i64>(), lenient.decode(text(key))) {
            (Ok(etype), Ok(key)) => {
                keys.insert(etype, Secret(key));
            }
            _ => tracing::debug!(
                "Caught in secret(): a trust key under \"{etype}\" is not \
                 one"
            ),
        }
    }
    Some(KeySecret {
        password: v["password"].as_str().map(|p| Secret(p.to_string())),
        keys,
    })
}

impl Trust {
    /// `readEntry()`: a stored record, or why it is not used.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn read(
        stored: &StoredTrust,
        records: &dyn TrustRecords,
    ) -> Result<Trust, &'static str> {
        let r: Json = serde_json::from_str(&stored.data).map_err(|e| {
            tracing::debug!("Caught in Trust::read(): {e}");
            "its stsKrb5TrustData is not JSON"
        })?;
        let partner_realm = text(&r["partnerRealm"]);
        if partner_realm.is_empty() {
            return Err("its stsKrb5TrustData names no partner realm");
        }
        let opened = records.open(&stored.keys).ok_or(
            "its keys are sealed under a key-encryption key this process \
             does not hold",
        )?;
        let opened = if opened.is_empty() { "{}" } else { &opened };
        let s: Json = serde_json::from_str(opened).map_err(|e| {
            // The error of a JSON reader names a place, never the text.
            tracing::debug!("Caught in Trust::read(): {e}");
            "its stsKrb5TrustKeys do not open to JSON"
        })?;
        let claims = text(&r["claimsTransformation"]);
        Ok(Trust {
            partner_realm,
            partner_sid: text(&r["partnerSid"]),
            r#type: text(&r["type"]),
            attributes: texts(&r["attributes"]),
            suffixes: texts(&r["suffixes"]),
            enctypes: r["enctypes"]
                .as_array()
                .map(|list| list.iter().map(number).collect())
                .unwrap_or_default(),
            enabled: r["enabled"] != Json::Bool(false),
            incoming: side(&r["incoming"]),
            outgoing: side(&r["outgoing"]),
            previous_incoming: side(&r["previousIncoming"]),
            forest_domains: r["forestTrustInfo"]["domains"]
                .as_array()
                .map(|list| {
                    list.iter()
                        .map(|d| ForestDomain {
                            sid: text(&d["sid"]),
                            sid_enabled: d["sidEnabled"] != Json::Bool(false),
                        })
                        .collect()
                })
                .unwrap_or_default(),
            claims_transformation: if claims.is_empty() {
                "drop-all".to_string()
            } else {
                claims
            },
            incoming_secret: secret(&s["incoming"]),
            outgoing_secret: secret(&s["outgoing"]),
            previous_incoming_secret: secret(&s["previousIncoming"]),
        })
    }

    /// Does the record carry this attribute?
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn has(&self, attribute: &str) -> bool {
        self.attributes.iter().any(|a| a == attribute)
    }

    /// `boundaryOf()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn boundary(&self) -> Boundary {
        Boundary::of(&self.attributes)
    }

    fn side(&self, direction: Direction) -> Option<&KeySide> {
        match direction {
            Direction::Incoming => self.incoming.as_ref(),
            Direction::Outgoing => self.outgoing.as_ref(),
        }
    }

    fn secret(&self, direction: Direction) -> Option<&KeySecret> {
        match direction {
            Direction::Incoming => self.incoming_secret.as_ref(),
            Direction::Outgoing => self.outgoing_secret.as_ref(),
        }
    }

    /// The longest suffix of the record a DNS name is within.
    fn suffix_of(&self, name: &str) -> Option<&str> {
        let mut best: Option<&str> = None;
        for suffix in &self.suffixes {
            if !suffix.is_empty()
                && within_domain(name, suffix)
                && best.is_none_or(|b| suffix.len() > b.len())
            {
                best = Some(suffix);
            }
        }
        best
    }

    /// `inNamespace()`: is this realm the partner, or below what the trust
    /// routes?
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn in_namespace(&self, realm: &str) -> bool {
        realm == self.partner_realm
            || self
                .suffixes
                .iter()
                .any(|s| within_domain(&realm.to_lowercase(), s))
    }

    fn direction_name(&self) -> &'static str {
        match (self.incoming.is_some(), self.outgoing.is_some()) {
            (false, false) => "none",
            (true, false) => "inbound",
            (false, true) => "outbound",
            (true, true) => "bidirectional",
        }
    }
}

/// Where a name is routed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub partner: String,
    pub suffix: String,
}

/// A trust as the issuance policy is told of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyFacts {
    pub partner: String,
    pub r#type: String,
    pub direction: &'static str,
    pub attributes: Vec<String>,
    pub enabled: bool,
}

/// The path of a ticket, for [`Trusts::path_problem`].
#[derive(Debug, Clone, Copy)]
pub struct PathCheck<'a> {
    pub crealm: &'a str,
    /// The realm whose key sealed the ticket.
    pub issuer: &'a str,
    pub our_realm: &'a str,
    pub transited: &'a Path,
    /// The answer would refer the client on to another realm.
    pub onward: bool,
}

/// A refusal: its code and its sentence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    pub code: ErrorCode,
    pub message: String,
}

fn problem<T>(code: ErrorCode, message: String) -> Result<T, Problem> {
    Err(Problem { code, message })
}

/// The trusts of one realm, for one request.
pub struct Trusts<'a> {
    list: Vec<Trust>,
    settings: &'a dyn KdcSettings,
    mode: &'a dyn KdcMode,
}

impl<'a> Trusts<'a> {
    /// Reads every record. One that cannot be read is left out and logged:
    /// no referral is made through it and no ticket accepted from it. Node
    /// says so once per record and process; this says so at every read.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn read(
        realm_id: &str,
        records: &dyn TrustRecords,
        settings: &'a dyn KdcSettings,
        mode: &'a dyn KdcMode,
    ) -> Trusts<'a> {
        let mut list = Vec::new();
        for stored in records.stored() {
            match Trust::read(&stored, records) {
                Ok(trust) => list.push(trust),
                Err(why) => tracing::warn!(
                    "{}krb5: the trust record {} in realm \"{realm_id}\" was \
                     not used: {why}. No referral is made through it and no \
                     ticket is accepted from it until it is written again.",
                    tag(codes::STS_KRB_0224),
                    stored.dn
                ),
            }
        }
        Trusts {
            list,
            settings,
            mode,
        }
    }

    /// The record of a partner realm, named exactly.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn of(&self, partner: &str) -> Option<&Trust> {
        self.list.iter().find(|t| t.partner_realm == partner)
    }

    /// Every record that was read.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn all(&self) -> &[Trust] {
        &self.list
    }

    /// `honoured()`: product does not use a trust that filters no SIDs.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn honoured(&self, trust: &Trust) -> bool {
        trust.has("quarantined")
            || !self.mode.requires_sid_filtering_on_trusts()
            || !self.settings.flag("krb5.requireSidFilteringInProduct")
    }

    fn usable(&self, trust: &Trust) -> bool {
        trust.enabled && self.honoured(trust)
    }

    /// `acceptsRealm()`: is there a trust a ticket of this realm's people
    /// may arrive over?
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn accepts_realm(&self, realm: &str) -> bool {
        !realm.is_empty()
            && self.list.iter().any(|t| {
                self.usable(t)
                    && t.incoming.is_some()
                    && (t.partner_realm == realm
                        || (!t.has("non-transitive") && t.in_namespace(realm)))
            })
    }

    /// `nextHopForRealm()`: the partner a realm is reached through: itself
    /// when it is one, else the transitive trust routing the longest suffix
    /// of its name.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn next_hop(&self, realm: &str) -> Option<String> {
        let domain = realm.to_lowercase();
        let mut best: Option<(usize, &Trust)> = None;
        for t in &self.list {
            if !self.usable(t) || t.outgoing.is_none() {
                continue;
            }
            let length = if t.partner_realm == realm {
                usize::MAX
            } else if t.has("non-transitive") {
                continue;
            } else if let Some(suffix) = t.suffix_of(&domain) {
                suffix.len()
            } else {
                continue;
            };
            if length == usize::MAX || best.is_none_or(|(b, _)| length > b) {
                best = Some((length, t));
            }
        }
        best.map(|(_, t)| t.partner_realm.clone())
    }

    /// `policyFacts()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn policy_facts(&self, partner: &str) -> Option<PolicyFacts> {
        let t = self.of(partner)?;
        Some(PolicyFacts {
            partner: t.partner_realm.clone(),
            r#type: t.r#type.clone(),
            direction: t.direction_name(),
            attributes: t.attributes.clone(),
            enabled: self.usable(t),
        })
    }

    /// `tgtDelegationAllowed()`: may a TGT be forwarded across? Off unless
    /// the trust says so, since CVE-2019-0683.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn tgt_delegation_allowed(&self, partner: &str) -> bool {
        self.of(partner).is_some_and(|t| {
            (t.has("within-forest") || t.has("enable-tgt-delegation"))
                && !t.has("no-tgt-delegation")
                && !t.has("quarantined")
        })
    }

    /// `routeHost()`: the partner a host belongs to, by the longest suffix.
    /// This realm's own domain wins when it is at least as long.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn route_host(&self, host: &str, own_domain: &str) -> Option<Route> {
        let name = host.to_lowercase();
        let mut best: Option<Route> = None;
        for t in &self.list {
            if !self.usable(t) || t.outgoing.is_none() {
                continue;
            }
            if let Some(suffix) = t.suffix_of(&name) {
                if best.as_ref().is_none_or(|b| suffix.len() > b.suffix.len()) {
                    best = Some(Route {
                        partner: t.partner_realm.clone(),
                        suffix: suffix.to_string(),
                    });
                }
            }
        }
        let own = own_domain.to_lowercase();
        best.filter(|b| {
            own.is_empty()
                || !within_domain(&name, &own)
                || own.len() < b.suffix.len()
        })
    }

    /// `unavailableReason()`: why an inter-realm krbtgt has no key here, or
    /// an empty string when it is no such name.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn unavailable_reason(
        &self,
        name: &[String],
        realm: &str,
        our_realm: &str,
    ) -> String {
        let Some((partner, direction)) = side_of(name, realm, our_realm) else {
            return String::new();
        };
        let Some(t) = self.of(partner) else {
            return String::new();
        };
        if !t.enabled {
            return format!("the trust with {partner} is disabled");
        }
        if !self.honoured(t) {
            return format!(
                "the trust with {partner} has SID filtering off \
                 (quarantined is not set), which product mode does not \
                 honour while krb5.requireSidFilteringInProduct is on"
            );
        }
        if t.side(direction).is_some() {
            return String::new();
        }
        format!(
            "the trust with {partner} holds no {} key ({})",
            direction.as_str(),
            match direction {
                Direction::Incoming => {
                    "this realm does not accept that realm's tickets"
                }
                Direction::Outgoing => {
                    "this realm does not refer to that realm"
                }
            }
        )
    }

    /// `trustPrincipal()`: the inter-realm krbtgt `krbtgt/X@R`, when a
    /// usable trust holds its key.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn principal(
        &self,
        name: &[String],
        realm: &str,
        our_realm: &str,
    ) -> Option<Principal> {
        let (partner, direction) = side_of(name, realm, our_realm)?;
        let t = self.of(partner).filter(|t| self.usable(t))?;
        let side = t.side(direction)?;
        let secret = t.secret(direction)?;
        Some(Principal {
            name: vec!["krbtgt".to_string(), name[1].clone()],
            r#type: name_type::SRV_INST,
            realm: realm.to_string(),
            password: secret.password.clone(),
            salt: format!("{realm}krbtgt{}", name[1]),
            etypes: t.enctypes.clone(),
            kvno: side.kvno,
            requires_pre_auth: true,
            description: format!(
                "the inter-realm trust key with {partner} ({}), from this \
                 realm's trust record",
                direction.as_str()
            ),
            pac: PacIdentity {
                rid: 0,
                groups: Vec::new(),
                user_account_control: uac::INTERDOMAIN_TRUST_ACCOUNT,
                ..PacIdentity::default()
            },
            keys: secret.keys.clone(),
            trust: Some(TrustKey {
                partner: partner.to_string(),
                direction,
                attributes: t.attributes.clone(),
                r#type: t.r#type.clone(),
            }),
            ..Principal::default()
        })
    }

    /// `graceSeconds()`: how long a rotated trust key is still accepted, by
    /// default for as long as a ticket sealed with it can live.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn grace_seconds(&self) -> f64 {
        let set = self.settings.number("krb5.trustKeyGraceSeconds");
        if set > 0.0 {
            return set;
        }
        self.settings.number("krb5.ticketLifetimeSeconds")
            + self.settings.number("krb5.clockSkew")
    }

    /// `previousKey()`: the incoming key a rotation replaced, while tickets
    /// sealed with it are accepted. `now_ms` is this process's own clock.
    ///
    /// **CPU WORK (D22) for a trust with a shared password**: string-to-key.
    #[tracing::instrument(level = "debug", skip_all, fields(etype = etype))]
    pub fn previous_key(
        &self,
        principal: &Principal,
        etype: i64,
        kvno: i64,
        now_ms: i64,
    ) -> Krb5Result<Option<Vec<u8>>> {
        let trust = principal
            .trust
            .as_ref()
            .filter(|k| k.direction == Direction::Incoming)
            .and_then(|k| self.of(&k.partner));
        let Some(trust) = trust else {
            return Ok(None);
        };
        let (Some(side), Some(secret)) =
            (&trust.previous_incoming, &trust.previous_incoming_secret)
        else {
            return Ok(None);
        };
        let until = side
            .retired_at_ms
            .map_or(0, |at| at + (self.grace_seconds() * 1000.0) as i64);
        if side.kvno != kvno || until <= now_ms {
            return Ok(None);
        }
        if let Some(password) = &secret.password {
            return Enctype::by_id(etype)?
                .string_to_key(&password.0, principal.salt.as_bytes(), None)
                .map(Some);
        }
        Ok(secret.keys.get(&etype).map(|key| key.0.clone()))
    }

    /// `pathProblem()`: may a ticket that came this way be used here, and
    /// may its client be referred on? RFC 4120 section 2.7's transited
    /// policy, checked realm by realm.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn path_problem(&self, path: &PathCheck<'_>) -> Result<(), Problem> {
        let PathCheck {
            crealm,
            issuer,
            our_realm,
            onward,
            ..
        } = *path;
        let listed = &path.transited.realms;
        let crossings = if !issuer.is_empty() && issuer != our_realm {
            listed.len() + 1
        } else {
            0
        };
        let max = self.settings.number("krb5.maxReferralHops");
        if onward && (crossings + 1) as f64 > max {
            return problem(
                codes::STS_KRB_0226,
                format!(
                    "a referral from here would be crossing {} of a path \
                     whose limit is {max} (krb5.maxReferralHops)",
                    crossings + 1
                ),
            );
        }
        if crossings == 0 {
            return Ok(());
        }
        if path.transited.elided {
            return problem(
                codes::STS_KRB_0228,
                "the ticket's transited path elides realms between two \
                 (\",,\"), and this KDC accepts only a path it can check \
                 realm by realm"
                    .to_string(),
            );
        }
        let trust = self
            .of(issuer)
            .filter(|t| self.usable(t) && t.incoming.is_some());
        let Some(trust) = trust else {
            return problem(
                codes::STS_KRB_0228,
                format!(
                    "this realm holds no enabled trust accepting tickets \
                     from {issuer}"
                ),
            );
        };
        if trust.has("non-transitive") {
            if crealm != issuer || !listed.is_empty() {
                let through = if listed.is_empty() {
                    String::new()
                } else {
                    format!(" through {}", listed.join(", "))
                };
                return problem(
                    codes::STS_KRB_0227,
                    format!(
                        "the trust with {issuer} is non-transitive, so it \
                         accepts {issuer}'s own people only, and this \
                         ticket is for {crealm}{through}"
                    ),
                );
            }
            if onward {
                return problem(
                    codes::STS_KRB_0227,
                    format!(
                        "the trust with {issuer} is non-transitive, so its \
                         people are not referred onward from here"
                    ),
                );
            }
        }
        let outside: Vec<&str> = std::iter::once(crealm)
            .chain(listed.iter().map(String::as_str))
            .filter(|name| *name == our_realm || !trust.in_namespace(name))
            .collect();
        if outside.is_empty() {
            return Ok(());
        }
        let routed: Vec<&str> = std::iter::once(issuer)
            .chain(trust.suffixes.iter().map(String::as_str))
            .collect();
        problem(
            codes::STS_KRB_0228,
            format!(
                "the path names {}, outside what the trust with {issuer} \
                 routes ({}){}",
                outside.join(", "),
                routed.join(", "),
                if outside.contains(&our_realm) {
                    ", and a path back through this realm is a loop"
                } else {
                    ""
                }
            ),
        )
    }
}

/// `sideOf()`: the partner and the direction of `krbtgt/X@R`.
fn side_of<'n>(
    name: &'n [String],
    realm: &'n str,
    our_realm: &str,
) -> Option<(&'n str, Direction)> {
    let [service, x] = name else {
        return None;
    };
    if service != "krbtgt" || x.is_empty() || realm.is_empty() || x == realm {
        return None;
    }
    if realm == our_realm {
        Some((x, Direction::Outgoing))
    } else if x == our_realm {
        Some((realm, Direction::Incoming))
    } else {
        None
    }
}
