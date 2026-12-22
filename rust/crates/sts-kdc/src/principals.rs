// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A principal, and the rules about one: names and salts, the realm a name
//! belongs to, RIDs, the sign-out instant, which key is used, and what a
//! person without keys is told. The pure half of
//! `kerberos/krb5_principals.js`; the database itself (the fixtures, the
//! stored rows, the directory's keys) stays behind the KDC's ports.

use std::collections::{BTreeMap, HashMap};

use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_crypto::jws_alg::Hash;
use sts_kerberos::crypto::{etype_name, Enctype};
use sts_kerberos::messages::{name_type, PrincipalName};
use sts_kerberos::{Krb5Error, Krb5Result};

use crate::ports::{KdcMode, KdcSettings, Secret};
use crate::trusts::Trusts;

/// userAccountControl, [MS-SAMR] 2.2.1.12.
pub mod uac {
    pub const ACCOUNT_DISABLED: u32 = 0x0000_0001;
    pub const NORMAL_ACCOUNT: u32 = 0x0000_0010;
    pub const INTERDOMAIN_TRUST_ACCOUNT: u32 = 0x0000_0040;
    pub const WORKSTATION_TRUST_ACCOUNT: u32 = 0x0000_0080;
    pub const SERVER_TRUST_ACCOUNT: u32 = 0x0000_0100;
    pub const DONT_EXPIRE_PASSWORD: u32 = 0x0000_0200;
    pub const ACCOUNT_AUTO_LOCKED: u32 = 0x0000_0400;
    pub const TRUSTED_FOR_DELEGATION: u32 = 0x0000_2000;
    pub const NOT_DELEGATED: u32 = 0x0000_4000;
    pub const USE_DES_KEY_ONLY: u32 = 0x0000_8000;
    pub const DONT_REQUIRE_PREAUTH: u32 = 0x0001_0000;
    pub const PASSWORD_EXPIRED: u32 = 0x0002_0000;
    pub const TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION: u32 = 0x0004_0000;
}

/// The well-known RIDs a PAC here names.
pub mod rid {
    pub const DOMAIN_ADMINS: u32 = 512;
    pub const DOMAIN_USERS: u32 = 513;
    pub const DOMAIN_COMPUTERS: u32 = 515;
    pub const DOMAIN_CONTROLLERS: u32 = 516;
    pub const PROTECTED_USERS: u32 = 525;
}

/// The RIDs made for a principal nobody numbered: `[BASE, LIMIT)`.
pub const AUTO_RID_BASE: i64 = 5000;
pub const AUTO_RID_LIMIT: i64 = 0x4000_0000;

/// The partner realm development mode answers beside its own.
pub const DEV_PARTNER_REALM: &str = "PARTNER.COM";
pub const DEV_PARTNER_DOMAIN: &str = "partner.com";
pub const DEV_PARTNER_DOMAIN_SID: &str =
    "S-1-5-21-2035427030-2118130302-1178042555";

/// What the PAC says of a principal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacIdentity {
    pub rid: u32,
    pub primary_group_rid: u32,
    pub groups: Vec<u32>,
    pub user_account_control: u32,
    pub extra_sids: Vec<String>,
    pub full_name: Option<String>,
    /// Milliseconds since the Unix epoch.
    pub password_must_change: Option<i64>,
}

impl Default for PacIdentity {
    /// `register()`'s own defaults.
    fn default() -> Self {
        PacIdentity {
            rid: 1100,
            primary_group_rid: rid::DOMAIN_USERS,
            groups: vec![rid::DOMAIN_USERS],
            user_account_control: uac::NORMAL_ACCOUNT,
            extra_sids: Vec::new(),
            full_name: None,
            password_must_change: None,
        }
    }
}

/// Which end of a trust an inter-realm key is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// `krbtgt/US@PARTNER`: accepting the partner's tickets.
    Incoming,
    /// `krbtgt/PARTNER@US`: referring to the partner.
    Outgoing,
}

impl Direction {
    /// `incoming` or `outgoing`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn as_str(self) -> &'static str {
        match self {
            Direction::Incoming => "incoming",
            Direction::Outgoing => "outgoing",
        }
    }
}

/// The trust an inter-realm krbtgt principal was built from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustKey {
    pub partner: String,
    pub direction: Direction,
    pub attributes: Vec<String>,
    pub r#type: String,
}

/// Keys a rotation replaced, accepted until they expire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetainedKeys {
    pub kvno: i64,
    /// Milliseconds since the Unix epoch.
    pub expires_at: i64,
    pub keys: BTreeMap<i64, Secret<Vec<u8>>>,
}

/// One principal as the KDC uses it: a snapshot, taken for one request.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Principal {
    pub name: Vec<String>,
    pub r#type: i64,
    pub realm: String,
    /// The password its keys are derived from; `None` for one whose keys
    /// are stored.
    pub password: Option<Secret<String>>,
    pub salt: String,
    pub etypes: Vec<i64>,
    pub kvno: i64,
    pub requires_pre_auth: bool,
    pub revoked: bool,
    pub password_expired: bool,
    /// Its keys come from the directory and are never derived here.
    pub directory_keys: bool,
    /// A service, or this realm's krbtgt, with a stored random key.
    pub stored_service_key: bool,
    pub auto_created: bool,
    /// A person with no usable key, who may use a certificate only.
    pub keyless: bool,
    pub description: String,
    pub pac: PacIdentity,
    /// The iteration count each stored key was derived with, by enctype.
    pub iterations: BTreeMap<i64, i64>,
    /// The long-term keys in hand, by enctype.
    pub keys: BTreeMap<i64, Secret<Vec<u8>>>,
    pub retained: Vec<RetainedKeys>,
    pub trust: Option<TrustKey>,
    pub sign_out: SignOut,
    /// The directory entry this record is bound to, lower case, or empty.
    pub entry_uuid: String,
    /// Its directory entry was deleted.
    pub retired: bool,
    /// The RIDs its earlier holders had, never given out again.
    pub retired_rids: Vec<i64>,
}

impl Principal {
    /// `name@REALM`, the key a principal is held under.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn key(&self) -> String {
        format!("{}@{}", self.name.join("/"), self.realm)
    }

    /// The name as a message carries it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn principal_name(&self) -> PrincipalName {
        PrincipalName {
            r#type: self.r#type,
            name: self.name.clone(),
        }
    }

    /// `boundElsewhere()`: bound to an entry that is none of these, which is
    /// what a person deleted and made again looks like.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn bound_elsewhere(&self, entry_uuids: &[String]) -> bool {
        !self.entry_uuid.is_empty()
            && !entry_uuids.is_empty()
            && !entry_uuids
                .iter()
                .any(|id| id.to_lowercase() == self.entry_uuid.to_lowercase())
    }

    /// `unbound()`: not bound yet, where an entry is known.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn unbound(&self, entry_uuids: &[String]) -> bool {
        self.entry_uuid.is_empty()
            && entry_uuids.first().is_some_and(|id| !id.is_empty())
    }

    /// `retireRecord()`: its RID joins those never given out again.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn retire(&mut self) {
        if !self.retired {
            let own = i64::from(self.pac.rid);
            if !self.retired_rids.contains(&own) {
                self.retired_rids.push(own);
            }
            self.retired = true;
        }
    }

    /// `inheritFrom()`: a record made in place of `kept` keeps its sign-out
    /// instants and the RIDs it may not reuse, and is bound to the entry.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn inherit_from(
        &mut self,
        kept: Option<&Principal>,
        entry_uuids: &[String],
    ) {
        if let Some(kept) = kept {
            self.sign_out.merge(&kept.sign_out);
            if !kept.retired_rids.is_empty() {
                self.retired_rids = kept.retired_rids.clone();
            }
        }
        if let Some(id) = entry_uuids.first().filter(|id| !id.is_empty()) {
            self.entry_uuid = id.to_lowercase();
        }
    }
}

// ---- Names and salts -----------------------------------------------------

/// The salt of a person's key, and of a service named without its domain.
#[tracing::instrument(level = "debug", skip_all)]
pub fn user_salt(realm: &str, name: &str) -> String {
    format!("{realm}{name}")
}

/// The salt of a computer account, [MS-KILE] 3.1.1.2.
#[tracing::instrument(level = "debug", skip_all)]
pub fn host_salt(realm: &str, short_name: &str, dns_domain: &str) -> String {
    format!(
        "{realm}host{}.{}",
        short_name.to_lowercase(),
        dns_domain.to_lowercase()
    )
}

/// The salt of a service account made here: the service class and the
/// host's first label.
#[tracing::instrument(level = "debug", skip_all)]
pub fn service_salt(realm: &str, name: &[String]) -> String {
    let (host, class) = match name.split_last() {
        Some((host, class)) => (host.as_str(), class.concat()),
        None => ("", String::new()),
    };
    let short = host.split('.').next().unwrap_or("");
    user_salt(realm, &(class + short))
}

/// Is `host` this DNS name or below it?
#[tracing::instrument(level = "debug", skip_all)]
pub fn within_domain(host: &str, domain: &str) -> bool {
    host == domain
        || host
            .strip_suffix(domain)
            .is_some_and(|rest| rest.ends_with('.'))
}

/// The entry of `krb5.serviceDomains` a host is within: development makes a
/// service principal on sight only for such a host.
#[tracing::instrument(level = "debug", skip_all)]
pub fn service_domain_of(host: &str, domains: &[String]) -> Option<String> {
    let host = host.to_lowercase();
    domains
        .iter()
        .map(|d| d.to_lowercase())
        .find(|d| within_domain(&host, d))
}

/// `krb5.unknownUsers`: names that stay unknown, so that
/// KDC_ERR_C_PRINCIPAL_UNKNOWN can be produced on purpose.
#[tracing::instrument(level = "debug", skip_all)]
pub fn reserved_unknown(name: &str, settings: &dyn KdcSettings) -> bool {
    let name = name.to_lowercase();
    settings
        .list("krb5.unknownUsers")
        .iter()
        .any(|one| one.to_lowercase() == name)
}

/// One trust realm's Kerberos realm, as its settings build it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KerberosRealm {
    /// The trust realm's id.
    pub id: String,
    pub is_default: bool,
    /// It has a KDC: Kerberos is on, with a realm name and enctypes.
    pub active: bool,
    pub realm: String,
    /// The realm name in lower case, its DNS domain.
    pub domain: String,
    pub seeds_demo: bool,
    /// `krb5.enctypes` as configured; [`crate::enctypes`] filters them.
    pub etypes: Vec<i64>,
    pub kvno: i64,
    pub domain_sid: String,
    pub service_domains: Vec<String>,
}

impl KerberosRealm {
    /// `servedBy()`: the Kerberos realms this one answers as.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn served(&self) -> Vec<String> {
        if !self.active {
            return Vec::new();
        }
        let mut out = vec![self.realm.clone()];
        if self.is_default && self.seeds_demo {
            out.push(DEV_PARTNER_REALM.to_string());
        }
        out
    }

    /// `domainSidFor()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn domain_sid_for(&self, realm: &str) -> String {
        if self.is_default && self.seeds_demo && realm == DEV_PARTNER_REALM {
            DEV_PARTNER_DOMAIN_SID.to_string()
        } else {
            self.domain_sid.clone()
        }
    }

    /// `realmForService()`: the realm a host-based service belongs to, by a
    /// trust's suffixes first and this realm's own domain after.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn realm_for_service(
        &self,
        name: &[String],
        trusts: &Trusts<'_>,
    ) -> Option<String> {
        if name.len() < 2 || !self.active {
            return None;
        }
        let host = name.last()?.to_lowercase();
        if let Some(route) = trusts.route_host(&host, &self.domain) {
            return Some(route.partner);
        }
        within_domain(&host, &self.domain).then(|| self.realm.clone())
    }

    /// `personShaped()`: a one-component name of this realm, in product,
    /// which is a person in the directory and nothing else.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn person_shaped(&self, name: &[String], realm: &str) -> bool {
        !self.seeds_demo && self.own_person(name, realm)
    }

    /// A one-component name of this realm: whom the directory is asked of.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn own_person(&self, name: &[String], realm: &str) -> bool {
        self.active
            && name.len() == 1
            && !name[0].is_empty()
            && (realm.is_empty() || realm == self.realm)
    }
}

// ---- RIDs ----------------------------------------------------------------

/// Another principal's claim on RIDs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RidHolder {
    /// `name@REALM`.
    pub key: String,
    pub rid: Option<i64>,
    pub retired: Vec<i64>,
}

/// `autoRidFor()`: the RID of a principal nobody numbered. It is the
/// principal's own hash, so every node arrives at the same one, moved on
/// past any that is held or ever was; `retired` are the RIDs earlier
/// holders of this very name had.
#[tracing::instrument(level = "debug", skip_all)]
pub fn auto_rid(
    name: &[String],
    realm: &str,
    retired: &[i64],
    holders: &[RidHolder],
) -> Krb5Result<i64> {
    let key = format!("{}@{}", name.join("/"), realm);
    let span = AUTO_RID_LIMIT - AUTO_RID_BASE;
    let mut before: Vec<i64> = Vec::new();
    for old in retired {
        if !before.contains(old) {
            before.push(*old);
        }
    }
    let mut label = format!("sts-krb5-auto-rid:{key}");
    if !before.is_empty() {
        label.push_str(&format!("#{}", before.len()));
    }
    // The digest's first six bytes, big-endian.
    let head = Hash::Sha256
        .digest(label.as_bytes())
        .iter()
        .take(6)
        .fold(0, |n: i64, b| n << 8 | i64::from(*b));
    let start = head % span;
    let mut taken: HashMap<i64, String> = HashMap::new();
    let gone = |key: &str| format!("{key} (a deleted holder)");
    for one in holders {
        if let Some(rid) = one.rid.filter(|_| one.key != key) {
            taken.entry(rid).or_insert_with(|| one.key.clone());
        }
        for old in &one.retired {
            taken.entry(*old).or_insert_with(|| gone(&one.key));
        }
    }
    for old in &before {
        taken.entry(*old).or_insert_with(|| gone(&key));
    }
    for step in 0..=taken.len() as i64 {
        let rid = AUTO_RID_BASE + (start + step) % span;
        if taken.contains_key(&rid) {
            continue;
        }
        if step > 0 {
            let first = AUTO_RID_BASE + start;
            tracing::info!(
                "krb5: {key} hashes to RID {first}, which {} holds; it was \
                 given {rid}, {step} slot(s) on.",
                taken.get(&first).map_or("", String::as_str)
            );
        }
        return Ok(rid);
    }
    Err(Krb5Error::new(format!(
        "krb5: no free RID for {key} after {} slots, which cannot happen",
        taken.len() + 1
    )))
}

/// `successorRid()`: a record made again in place of a live one keeps its
/// RID; one made after a deletion gets a new one.
#[tracing::instrument(level = "debug", skip_all)]
pub fn successor_rid(
    name: &str,
    realm: &str,
    kept: Option<&Principal>,
    holders: &[RidHolder],
) -> Krb5Result<i64> {
    if let Some(live) = kept.filter(|k| !k.retired && k.pac.rid != 0) {
        return Ok(i64::from(live.pac.rid));
    }
    let retired = kept.map_or(&[][..], |k| &k.retired_rids);
    auto_rid(&[name.to_string()], realm, retired, holders)
}

// ---- Sign-out ------------------------------------------------------------

/// The instants a sign-out leaves on a principal, in milliseconds. Three
/// that only ever move FORWARD, so that two nodes' copies merge to the same
/// answer in either order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SignOut {
    pub signed_out_at: Option<i64>,
    /// When no ticket from before the sign-out can still be valid.
    pub horizon: Option<i64>,
    pub cleared_at: Option<i64>,
}

impl SignOut {
    /// `mergeSignOut()`: each instant as the later of the two.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn merge(&mut self, other: &SignOut) {
        self.signed_out_at = self.signed_out_at.max(other.signed_out_at);
        self.horizon = self.horizon.max(other.horizon);
        self.cleared_at = self.cleared_at.max(other.cleared_at);
    }

    /// `effectiveSignOut()`: the sign-out in force at `now_ms`, or `None`
    /// when there was none, it was cleared, or it can matter no longer.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn effective(&self, now_ms: i64) -> Option<i64> {
        let at = self.signed_out_at?;
        if self.cleared_at.is_some_and(|cleared| cleared >= at) {
            return None;
        }
        if self.horizon.is_some_and(|horizon| now_ms >= horizon) {
            return None;
        }
        Some(at)
    }
}

/// `signOutBoundary()`: the sign-out rounded UP to a whole second, because
/// a ticket's authtime has no fraction: one authenticated in the second of
/// the sign-out is from before it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn sign_out_boundary(at_ms: i64) -> i64 {
    at_ms.div_euclid(1000) * 1000
        + if at_ms.rem_euclid(1000) > 0 { 1000 } else { 0 }
}

/// `horizonAfter()`: the longest a ticket from before `at_ms` can live.
#[tracing::instrument(level = "debug", skip_all)]
pub fn sign_out_horizon(at_ms: i64, settings: &dyn KdcSettings) -> i64 {
    let longest = settings
        .number("krb5.ticketLifetimeSeconds")
        .max(settings.number("krb5.renewLifetimeSeconds"));
    let skew = settings.number("krb5.clockSkew");
    at_ms + ((longest + skew) * 1000.0) as i64
}

// ---- A person the directory answers for ----------------------------------

/// Why a person in the directory cannot authenticate: `PERSON_REFUSALS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersonKeysState {
    NoSource,
    Off,
    Unknown,
    None,
    Stale,
    Unreadable,
}

impl PersonKeysState {
    /// The state a key source names, anything unexpected as `unreadable`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn parse(state: &str) -> PersonKeysState {
        match state {
            "no-source" => PersonKeysState::NoSource,
            "off" => PersonKeysState::Off,
            "unknown" => PersonKeysState::Unknown,
            "none" => PersonKeysState::None,
            "stale" => PersonKeysState::Stale,
            _ => PersonKeysState::Unreadable,
        }
    }

    /// The error code it is recorded under.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn code(self) -> ErrorCode {
        match self {
            PersonKeysState::NoSource => codes::STS_KRB_0101,
            PersonKeysState::Off => codes::STS_KRB_0102,
            PersonKeysState::Unknown => codes::STS_KRB_0103,
            PersonKeysState::None | PersonKeysState::Stale => {
                codes::STS_KRB_0104
            }
            PersonKeysState::Unreadable => codes::STS_KRB_0105,
        }
    }

    /// What the KRB-ERROR's e-text says.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn e_text(self) -> &'static str {
        match self {
            PersonKeysState::NoSource => {
                "this KDC has no directory to read Kerberos keys from, so \
                 no user principal can authenticate in product mode"
            }
            PersonKeysState::Off => {
                "krb5.personKeys is off, so no directory person has \
                 Kerberos keys on this KDC"
            }
            PersonKeysState::Unknown => {
                "no such principal: there is nobody by that name in the \
                 directory"
            }
            PersonKeysState::None => {
                "this principal has no Kerberos keys yet - sign in once \
                 with the password, or reset it"
            }
            PersonKeysState::Stale => {
                "this principal's Kerberos keys were derived from a \
                 password it no longer has - sign in once with the current \
                 password, or reset it"
            }
            PersonKeysState::Unreadable => {
                "this principal's stored Kerberos keys cannot be opened on \
                 this KDC - reset the password to derive new ones"
            }
        }
    }
}

/// What a person's name is looked up by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameKind {
    Upn,
    Username,
    Mail,
}

/// The directory's answer to "who is this?".
pub trait People: Send + Sync {
    /// The usernames held under a name; `None` where there is no directory
    /// to ask. An `Err` is one that could not be asked.
    fn named(
        &self,
        kind: NameKind,
        value: &str,
    ) -> Result<Option<Vec<String>>, String>;
}

/// What an NT-ENTERPRISE name turned out to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnterpriseName {
    Person {
        username: String,
        how: &'static str,
    },
    /// Another realm's person: a trust routes the suffix there.
    Referral {
        realm: String,
        suffix: String,
    },
    Refused {
        /// The KRB-ERROR: 6 unknown, 8 not unique.
        code: i64,
        error_code: ErrorCode,
        e_text: String,
    },
}

fn unknown_name(e_text: String) -> EnterpriseName {
    EnterpriseName::Refused {
        code: 6,
        error_code: codes::STS_KRB_0273,
        e_text,
    }
}

/// `resolveEnterpriseName()`, RFC 6806 section 5: `None` when the name is
/// not an enterprise name of this realm. `own_domain` is the trust realm's
/// DNS domain, which its people's implicit UPNs end in beside the Kerberos
/// realm's.
///
/// The order is the rule: a userPrincipalName somebody holds, then this
/// realm's implicit UPN, then a mail address, and only then a trust. A name
/// two people hold names nobody.
#[tracing::instrument(level = "debug", skip_all)]
pub fn resolve_enterprise(
    ctx: &KerberosRealm,
    principal: &PrincipalName,
    realm: &str,
    own_domain: &str,
    people: &dyn People,
    trusts: &Trusts<'_>,
) -> Option<EnterpriseName> {
    if principal.r#type != name_type::ENTERPRISE
        || !ctx.active
        || !(realm.is_empty() || realm == ctx.realm)
    {
        return None;
    }
    let text = match principal.name.as_slice() {
        [one] if !one.is_empty() => one.as_str(),
        other => {
            return Some(unknown_name(format!(
                "an NT-ENTERPRISE name is one component, user@suffix (RFC \
                 6806 section 5); this one has {}",
                other.len()
            )))
        }
    };
    let person = |username: &str, how: &'static str| {
        tracing::info!(
            "krb5: the enterprise name {text} is {username}@{} ({how}).",
            ctx.realm
        );
        EnterpriseName::Person {
            username: username.to_string(),
            how,
        }
    };
    let Some((user, suffix)) = text.rsplit_once('@') else {
        return Some(person(text, "a bare name"));
    };
    let suffix = suffix.to_lowercase();
    if user.is_empty() || suffix.is_empty() {
        return Some(unknown_name(format!(
            "the NT-ENTERPRISE name {text} has an empty user or suffix"
        )));
    }
    let own = suffix == ctx.domain.to_lowercase()
        || suffix == own_domain.to_lowercase();
    let asked = || -> Result<Option<EnterpriseName>, String> {
        let twice = |e_text: String| EnterpriseName::Refused {
            code: 8,
            error_code: codes::STS_KRB_0274,
            e_text,
        };
        match people.named(NameKind::Upn, text)?.as_deref() {
            Some([one]) => return Ok(Some(person(one, "userPrincipalName"))),
            Some([_, _, ..]) => {
                return Ok(Some(twice(format!(
                    "the userPrincipalName {text} is held by more than one \
                     person"
                ))))
            }
            _ => {}
        }
        if own {
            if let Some([one]) =
                people.named(NameKind::Username, user)?.as_deref()
            {
                return Ok(Some(person(one, "the implicit UPN")));
            }
        }
        match people.named(NameKind::Mail, text)?.as_deref() {
            Some([one]) => Ok(Some(person(one, "mail"))),
            Some([_, _, ..]) => Ok(Some(twice(format!(
                "the address {text} is the mail of more than one person, so \
                 it names nobody"
            )))),
            _ => Ok(None),
        }
    };
    match asked() {
        Ok(Some(found)) => return Some(found),
        Ok(None) => {}
        Err(why) => {
            tracing::error!(
                "{}krb5: the directory could not be asked who {text} is \
                 ({why}).",
                tag(codes::STS_KRB_0275)
            );
            return Some(EnterpriseName::Refused {
                code: 6,
                error_code: codes::STS_KRB_0275,
                e_text: format!(
                    "the directory could not be asked who {text} is"
                ),
            });
        }
    }
    if own {
        return Some(person(user, "the implicit UPN"));
    }
    if let Some(route) = trusts.route_host(&suffix, &ctx.domain) {
        tracing::info!(
            "krb5: the enterprise name {text} is routed to {} by the trust \
             record's suffix {}.",
            route.partner,
            route.suffix
        );
        return Some(EnterpriseName::Referral {
            realm: route.partner,
            suffix: route.suffix,
        });
    }
    Some(unknown_name(format!(
        "no person here has the userPrincipalName or mail {text}, {suffix} \
         is not this realm's, and no trust routes it"
    )))
}

// ---- Keys ----------------------------------------------------------------

/// `longTermKey()`: the key of one enctype, from what the principal holds
/// or, for one with a password, by string-to-key.
///
/// **CPU WORK (D22) where it derives**: PBKDF2, thousands of rounds. Nothing
/// is cached here; the caller that serves requests keeps what it is given
/// beside the principal, as Node keeps its bounded map.
#[tracing::instrument(level = "debug", skip_all, fields(etype = etype))]
pub fn long_term_key(
    principal: &Principal,
    etype: i64,
    mode: &dyn KdcMode,
) -> Krb5Result<Vec<u8>> {
    if !mode.permits_etype(etype) {
        return Err(Krb5Error::new(format!(
            "krb5: {} is not used in product mode (RFC 8429 deprecates it), \
             so no key of that type is derived or used for {}",
            etype_name(etype),
            principal.key()
        )));
    }
    if let Some(key) = principal.keys.get(&etype) {
        return Ok(key.0.clone());
    }
    let password = match &principal.password {
        Some(password) if !principal.directory_keys => &password.0,
        _ if principal.trust.is_some() => {
            return Err(Krb5Error::new(format!(
                "krb5: the trust key {} was generated without a {} key",
                principal.key(),
                etype_name(etype)
            )))
        }
        _ => {
            return Err(Krb5Error::new(format!(
                "krb5: {} holds no stored key for {}, and a directory-keyed \
                 principal is never derived from a password here",
                principal.key(),
                etype_name(etype)
            )))
        }
    };
    Enctype::by_id(etype)?.string_to_key(
        password,
        principal.salt.as_bytes(),
        None,
    )
}

/// `retainedKeyFor()`: the replaced key a ticket's kvno names, while it is
/// still accepted. `now_ms` is this process's own clock, not the KDC's
/// moved one: the expiry was written by the former.
#[tracing::instrument(level = "debug", skip_all, fields(etype = etype))]
pub fn retained_key<'a>(
    principal: &'a Principal,
    etype: i64,
    kvno: Option<i64>,
    now_ms: i64,
    mode: &dyn KdcMode,
) -> Option<(&'a [u8], i64)> {
    if !principal.directory_keys || !mode.permits_etype(etype) {
        return None;
    }
    let kvno = kvno?;
    principal
        .retained
        .iter()
        .filter(|one| one.kvno == kvno && one.expires_at > now_ms)
        .find_map(|one| Some((one.keys.get(&etype)?.0.as_slice(), one.kvno)))
}
