// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT AN ACT OF THE SERVICE'S OWN TELLS PEOPLE AND RECEIVERS
//! (`service_signals.ts`): a signing key rotated, and a certificate
//! authority replaced or revoked, which reaches every certificate under it.
//!
//! An authority's change is in two halves around the act: [`snapshot`]
//! before it, and [`hierarchy_changed`] after. Each answers with whom to
//! tell what; the caller raises the events in the same operation, or hands
//! them to a job in batches of [`BATCH`].

use serde_json::{json, Value as Json};
use sts_credentials::js::{self, Object};

use crate::account_signals::{self, credential_type, CertificateNames, Raised};
use crate::register::StoreError;
use crate::text::{as_object, date_ms, field, items};

/// How many notices are raised before others are let work.
pub const BATCH: usize = 50;

/// The revocation reasons that mean the key was in other hands.
pub const COMPROMISE_REASONS: [&str; 2] = ["keyCompromise", "cACompromise"];

/// Who holds a certificate slot (`slotHolder(slot)`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Holder {
    Person(String),
    Application(String),
}

/// The certificate hierarchy, as this reads it.
pub trait Hierarchy: Send + Sync {
    /// The service's Root's serial number, '' for none.
    fn root_serial(&self) -> Result<String, StoreError>;
    /// A scope's stored row (`pki.rawRowFor(scope)`), empty for none. An
    /// implementation leaves the private keys out: nothing here reads one.
    fn row(&self, scope: &str) -> Result<Object, StoreError>;
    /// `pki.knownScopes()`.
    fn scopes(&self) -> Result<Vec<String>, StoreError>;
    /// Whether this serial number is on that authority's list.
    fn is_revoked(
        &self,
        scope: &str,
        use_case: &str,
        serial: &str,
    ) -> Result<bool, StoreError>;
    /// `certificateIdentifiers(pem)`; all '' for no certificate.
    fn names_in(&self, pem: &str) -> CertificateNames;
    fn slot_holder(&self, slot: &Json) -> Option<Holder>;
    /// The realm a scope is of: the default one for '', and none for the
    /// process's own (`*`) or one that is not defined.
    fn realm_of(&self, scope: &str) -> Option<String>;
    /// `nameForSubject(sub)` in that realm, or ''.
    fn name_in(&self, realm: &str, subject: &str)
        -> Result<String, StoreError>;
}

/// `normalSerial(text)`.
// A hot path of every certificate read: no span.
pub fn normal_serial(text: &str) -> String {
    sts_pki::authority::merge::normal_serial(text)
}

// ---- a signing key ---------------------------------------------------------

/// A key event of one realm, for `ssf.serviceKeyChanged(kind, notice)`.
#[derive(Clone, Debug, PartialEq)]
pub struct KeyEvent {
    pub realm: String,
    pub kind: String,
    pub notice: Object,
}

/// `keyChanged(kind, realmId, notice)`: one event to a realm, `*` for every
/// one of `realms`; none where nothing was rotated. A realm that is not
/// defined is the default one.
#[tracing::instrument(level = "debug", skip(realms, notice))]
pub fn key_changed(
    realms: &[String],
    default_realm: &str,
    kind: &str,
    realm: &str,
    notice: &Object,
) -> Vec<KeyEvent> {
    if items(notice, "rotated").is_empty() {
        return Vec::new();
    }
    let targets: Vec<&str> = if realm == "*" {
        realms.iter().map(String::as_str).collect()
    } else if realms.iter().any(|one| one == realm) {
        vec![realm]
    } else {
        vec![default_realm]
    };
    let event = |realm: &str| {
        let mut notice = notice.clone();
        notice.insert("realm".into(), realm.into());
        KeyEvent {
            realm: realm.into(),
            kind: kind.into(),
            notice,
        }
    };
    targets.into_iter().map(event).collect()
}

// ---- the certificate authorities -------------------------------------------

#[derive(Clone, Debug, Default, PartialEq)]
struct Issuing {
    use_case: String,
    serial: String,
    pem: String,
    subject: String,
    created_at: f64,
}

/// `tiersOf(scopeId)`.
#[derive(Clone, Debug, Default, PartialEq)]
struct Tiers {
    root: String,
    intermediate: String,
    issuing: Vec<Issuing>,
}

impl Tiers {
    fn of(pki: &dyn Hierarchy, row: &Object) -> Result<Tiers, StoreError> {
        let text = |tier: &Json, name| js::string_or(tier.get(name), "");
        let issuing = match row.get("issuing") {
            Some(Json::Object(all)) => all
                .iter()
                .map(|(use_case, tier)| Issuing {
                    use_case: use_case.clone(),
                    serial: text(tier, "serialHex"),
                    pem: text(tier, "certificatePem"),
                    subject: text(tier, "subject"),
                    created_at: tier.get("createdAt").map_or(0.0, |at| {
                        Some(js::number(at))
                            .filter(|at| at.is_finite())
                            .unwrap_or(0.0)
                    }),
                })
                .collect(),
            _ => Vec::new(),
        };
        let intermediate = row.get("intermediate").unwrap_or(&Json::Null);
        Ok(Tiers {
            root: pki.root_serial()?,
            intermediate: text(intermediate, "serialHex"),
            issuing,
        })
    }

    fn issuer(&self, use_case: &str) -> Option<&Issuing> {
        self.issuing.iter().find(|one| one.use_case == use_case)
    }

    fn chain(&self, use_case: &str) -> String {
        let serial = self.issuer(use_case).map_or("", |one| &one.serial);
        format!("{serial}/{}/{}", self.intermediate, self.root)
    }

    /// `spiffeChainOf(scopeId)`: '' where it has no such authority.
    fn spiffe(&self) -> String {
        match self.issuer("spiffe") {
            Some(_) => self.chain("spiffe"),
            None => String::new(),
        }
    }
}

fn issuer_name(pki: &dyn Hierarchy, tier: &Issuing) -> String {
    match pki.names_in(&tier.pem).subject {
        none if none.is_empty() => tier.subject.clone(),
        name => name,
    }
}

/// A certificate somebody holds, live and chaining to an authority of now.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Holding {
    pub scope: String,
    pub use_case: String,
    pub username: String,
    /// The application it is of; `None` for a person's.
    pub application: Option<String>,
    /// The slot it is in; `None` for a pair that was handed over.
    pub slot: Option<String>,
    pub serial: String,
    pub issuer: String,
    pub chain: String,
}

/// `holdingsOf(scopeId, useCaseId)`: every one of a realm's, or those of
/// one use case. `now_ms` is what they must not have expired at.
#[tracing::instrument(level = "debug", skip(pki))]
pub fn holdings_of(
    pki: &dyn Hierarchy,
    scope: &str,
    use_case: Option<&str>,
    now_ms: i64,
) -> Result<Vec<Holding>, StoreError> {
    let Some(realm) = pki.realm_of(scope) else {
        return Ok(Vec::new());
    };
    let row = pki.row(scope)?;
    let tiers = Tiers::of(pki, &row)?;
    let mut out = Vec::new();
    let mut take = |one: &Object,
                    holder: Holder,
                    slot: Option<&String>|
     -> Result<(), StoreError> {
        let of = field(one, "useCase");
        let (Holder::Person(id) | Holder::Application(id)) = &holder;
        if id.is_empty() || use_case.is_some_and(|wanted| wanted != of) {
            return Ok(());
        }
        let Some(tier) = tiers.issuer(&of) else {
            return Ok(());
        };
        let of_this_tier = match slot {
            Some(_) => {
                items(one, "chainPem").first().and_then(Json::as_str)
                    == Some(tier.pem.as_str())
            }
            None => {
                let issued = date_ms(&field(one, "issuedAt"));
                issued.is_none_or(|at| at as f64 >= tier.created_at)
            }
        };
        let serial = field(one, "serialHex");
        let expired =
            date_ms(&field(one, "notAfter")).is_some_and(|at| at <= now_ms);
        if !of_this_tier
            || serial.is_empty()
            || expired
            || pki.is_revoked(scope, &of, &serial)?
        {
            return Ok(());
        }
        let (username, application) = match holder {
            Holder::Application(id) => (id.clone(), Some(id)),
            Holder::Person(id) => {
                let subject = field(one, "holderSubject");
                let name = match subject.as_str() {
                    "" => String::new(),
                    subject => pki.name_in(&realm, subject)?,
                };
                (if name.is_empty() { id } else { name }, None)
            }
        };
        out.push(Holding {
            scope: scope.to_string(),
            username,
            application,
            slot: slot.cloned(),
            serial: normal_serial(&serial),
            issuer: issuer_name(pki, tier),
            chain: tiers.chain(&of),
            use_case: of,
        });
        Ok(())
    };
    if let Some(Json::Object(certs)) = row.get("certs") {
        for (key, one) in certs {
            let Some(one) = one.as_object() else { continue };
            let slot = one.get("slot").unwrap_or(&Json::Null);
            if let Some(holder) = pki.slot_holder(slot) {
                take(one, holder, Some(key))?;
            }
        }
    }
    for one in items(&row, "issuedKeyPairs") {
        let Some(one) = one.as_object() else { continue };
        let id = field(one, "identifier");
        let holder = match field(one, "subjectKind").as_str() {
            "person" => Holder::Person(id),
            "application" => Holder::Application(id),
            _ => continue,
        };
        take(one, holder, None)?;
    }
    Ok(out)
}

/// What there was before an authority changed.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Snapshot {
    pub holdings: Vec<Holding>,
    /// Each scope and its SPIFFE authority's chain.
    pub spiffe: Vec<(String, String)>,
}

/// `snapshot(scopeIds, useCaseId)`. A hierarchy that cannot be read is an
/// error, and the change it was to be taken for is not made.
#[tracing::instrument(level = "debug", skip(pki))]
pub fn snapshot(
    pki: &dyn Hierarchy,
    scopes: &[String],
    use_case: Option<&str>,
    now_ms: i64,
) -> Result<Snapshot, StoreError> {
    let mut out = Snapshot::default();
    for scope in scopes {
        out.holdings
            .extend(holdings_of(pki, scope, use_case, now_ms)?);
        let chain = Tiers::of(pki, &pki.row(scope)?)?.spiffe();
        out.spiffe.push((scope.clone(), chain));
    }
    Ok(out)
}

/// What became of a certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Became {
    /// It was issued again by the new authority.
    Updated,
    /// It chains to nothing this service vouches for.
    Revoked { compromised: bool },
}

/// One holder to be told of one certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificateNotice {
    pub scope: String,
    pub username: String,
    pub application: Option<String>,
    pub became: Became,
    pub issuer: String,
    pub serial: String,
}

fn lost(held: &Holding, compromised: bool) -> CertificateNotice {
    CertificateNotice {
        scope: held.scope.clone(),
        username: held.username.clone(),
        application: held.application.clone(),
        became: Became::Revoked { compromised },
        issuer: held.issuer.clone(),
        serial: held.serial.clone(),
    }
}

/// What a changed hierarchy tells.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Changed {
    pub notices: Vec<CertificateNotice>,
    /// The realms whose SPIFFE authority moved.
    pub spiffe: Vec<KeyEvent>,
    pub updated: usize,
    pub revoked: usize,
}

/// `hierarchyChanged(before, ctx)`: the certificates of `before` that were
/// issued again or left behind.
#[tracing::instrument(level = "debug", skip_all)]
pub fn hierarchy_changed(
    pki: &dyn Hierarchy,
    before: &Snapshot,
) -> Result<Changed, StoreError> {
    let mut out = Changed::default();
    let mut read: Vec<(String, Object, Tiers)> = Vec::new();
    for held in &before.holdings {
        if !read.iter().any(|(scope, ..)| *scope == held.scope) {
            let row = pki.row(&held.scope)?;
            let tiers = Tiers::of(pki, &row)?;
            read.push((held.scope.clone(), row, tiers));
        }
        let now = read.iter().find(|(scope, ..)| *scope == held.scope);
        let Some((_, row, tiers)) = now else { continue };
        let same_chain = tiers.chain(&held.use_case) == held.chain;
        let certificate = held
            .slot
            .as_ref()
            .and_then(|slot| row.get("certs")?.get(slot.as_str())?.as_object());
        let serial = certificate.map(|c| normal_serial(&field(c, "serialHex")));
        let same = match held.slot {
            Some(_) => serial.as_ref() == Some(&held.serial),
            None => true,
        };
        if same && same_chain {
            continue;
        }
        let again = certificate.zip(serial).zip(tiers.issuer(&held.use_case));
        let again = again.filter(|((certificate, _), tier)| {
            !same
                && items(certificate, "chainPem")
                    .first()
                    .and_then(Json::as_str)
                    == Some(tier.pem.as_str())
        });
        if let Some(((_, serial), tier)) = again {
            out.updated += 1;
            out.notices.push(CertificateNotice {
                became: Became::Updated,
                issuer: issuer_name(pki, tier),
                serial,
                ..lost(held, false)
            });
        } else {
            out.revoked += 1;
            out.notices.push(lost(held, false));
        }
    }
    for (scope, was) in before.spiffe.iter().filter(|(_, was)| !was.is_empty())
    {
        let now = Tiers::of(pki, &pki.row(scope)?)?.spiffe();
        let Some(realm) = pki.realm_of(scope).filter(|_| now != *was) else {
            continue;
        };
        let part = |chain: &str, at: usize| {
            chain.split('/').nth(at).unwrap_or("").to_string()
        };
        let or_none = |serial: String| match serial.is_empty() {
            true => "none".to_string(),
            false => serial,
        };
        out.spiffe.push(KeyEvent {
            kind: "spiffe".into(),
            notice: as_object(json!({
                "rotated": [{
                    "unit": "x509-authority",
                    "from": or_none(part(was, 0)),
                    "to": or_none(part(&now, 0)),
                }],
                "reason": "requested",
                "bundleChanged": part(was, 2) != part(&now, 2),
                "realm": realm,
            })),
            realm,
        });
    }
    tracing::info!(
        updated = out.updated,
        revoked = out.revoked,
        realms = out.spiffe.len(),
        "service signals: the certificate hierarchy changed"
    );
    Ok(out)
}

/// `caRevoked(scopeId, caId, serialHex, reason)`: the certificates under an
/// authority that was revoked. `ca` is the list the revocation is on:
/// `intermediate` for an issuing authority, `root` for an intermediate.
/// The tier is '' where no authority of now has that serial number.
#[tracing::instrument(level = "debug", skip(pki))]
pub fn ca_revoked(
    pki: &dyn Hierarchy,
    scope: &str,
    ca: &str,
    serial: &str,
    reason: &str,
    now_ms: i64,
) -> Result<(&'static str, Vec<CertificateNotice>), StoreError> {
    let wanted = normal_serial(serial);
    let mut reaches: Vec<(String, Option<String>)> = Vec::new();
    match ca {
        "intermediate" => {
            for tier in Tiers::of(pki, &pki.row(scope)?)?.issuing {
                if normal_serial(&tier.serial) == wanted {
                    reaches.push((scope.into(), Some(tier.use_case)));
                }
            }
        }
        "root" => {
            for one in pki.scopes()? {
                if pki.realm_of(&one).is_none() {
                    continue;
                }
                let row = pki.row(&one)?;
                let Some(Json::Object(tier)) = row.get("intermediate") else {
                    continue;
                };
                if normal_serial(&field(tier, "serialHex")) == wanted {
                    reaches.push((one, None));
                }
            }
        }
        _ => {}
    }
    if reaches.is_empty() {
        return Ok(("", Vec::new()));
    }
    let compromised = COMPROMISE_REASONS.contains(&reason);
    let mut notices = Vec::new();
    for (scope, use_case) in &reaches {
        let held = holdings_of(pki, scope, use_case.as_deref(), now_ms)?;
        notices.extend(held.iter().map(|one| lost(one, compromised)));
    }
    let tier = match ca {
        "intermediate" => "issuing-ca",
        _ => "intermediate-ca",
    };
    Ok((tier, notices))
}

/// Why the authority changed, for the events about it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Because {
    /// The door the act came through; '' for the console's PKI page.
    pub via: String,
    /// The revocation reason, '' where it was replaced.
    pub reason: String,
    /// What an administrator is told instead of the usual sentence.
    pub reason_admin: String,
}

/// `tellOne(n, c)`: what is raised about one certificate, and in which
/// realm. Nothing about a holder with no name or in no realm.
#[tracing::instrument(level = "debug", skip_all)]
pub fn told_of(
    pki: &dyn Hierarchy,
    notice: &CertificateNotice,
    because: &Because,
) -> Option<(String, Vec<Raised>)> {
    let realm = pki.realm_of(&notice.scope)?;
    let name = notice.username.as_str();
    if name.is_empty() {
        return None;
    }
    let updated = notice.became == Became::Updated;
    let admin = if !because.reason_admin.is_empty() {
        because.reason_admin.clone()
    } else if updated {
        format!(
            "The certificate authority that issued a certificate of {name} \
             was replaced, and the certificate was re-issued from the new \
             one."
        )
    } else {
        let became = match because.reason.as_str() {
            "" => "replaced".to_string(),
            reason => format!("revoked ({reason})"),
        };
        format!(
            "A certificate authority above a certificate of {name} was \
             {became}, so the certificate no longer chains to anything this \
             service vouches for."
        )
    };
    let user = if updated {
        "A certificate of yours was re-issued by a new certificate authority."
    } else {
        "A certificate of yours no longer chains to a certificate authority \
         this service vouches for."
    };
    let whose = match &notice.application {
        Some(id) => json!({ "application": id, "username": "" }),
        None => json!({ "username": name }),
    };
    let via = match because.via.as_str() {
        "" => "/admin/pki",
        via => via,
    };
    let said = |rest: Json| {
        let mut out = as_object(whose.clone());
        out.extend(as_object(rest));
        out.extend(as_object(json!({
            "credentialType": credential_type::X509,
            "initiatingEntity": "admin", "via": via, "reasonAdmin": admin,
        })));
        out
    };
    let mut out = vec![account_signals::credential_changed(&said(json!({
        "changeType": if updated { "update" } else { "revoke" },
        "x509Issuer": notice.issuer, "x509Serial": notice.serial,
        "reasonUser": user,
    })))];
    if notice.became == (Became::Revoked { compromised: true }) {
        let text = "A certificate authority that vouched for a certificate \
                    of yours was compromised.";
        let about = said(json!({ "reasonUser": text }));
        out.push(account_signals::credential_compromised(&about));
    }
    Some((realm, out))
}
