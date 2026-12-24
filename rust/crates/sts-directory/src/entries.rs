// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A realm's entries, and the index of what they are looked up by (#444,
//! phase 2b; Node's `usernameIndexes()`, `uuidIndexes()`,
//! `groupIndexNow()`, `mailIndexes()` and `userHandleIndexes()`).
//!
//! **WHY ONE.** A name nobody holds — every create's clash check — a
//! subject, and "which groups list this person" were each a walk over every
//! entry of the realm, so a bulk load's creates slowed down as the
//! directory grew. Each is now a map from the value to the keys of the
//! entries holding it.
//!
//! **THE INDEX PROPOSES AND THE ENTRY DECIDES.** A lookup takes the keys
//! filed under a value and asks each entry the question the walk asked, so
//! the index may file more than the rule means (an RDN value outside
//! `ou=users`, a `member` of an entry that is no group) and can never make
//! an answer wrong. What it may not do is file LESS, so every write of an
//! entry goes through here: [`Entries`] derefs to its map for reads and has
//! no `DerefMut`.
//!
//! **THE ORDER IS THE STORE'S.** Where two entries answer, Node's walk
//! answered the first in insertion order; [`Entries::holding`] sorts by it.

use std::collections::{BTreeSet, HashMap};
use std::ops::{Bound, Deref};
use std::sync::Arc;

use sts_core::ordered::Ordered;
use sts_crypto::wss_keys::wss_certificate_handles;
use sts_ldap::service_dn::normalize_dn;
use sts_store::codec::{
    certificate_digests_of, granting_group_keys_of, CERTIFICATE_ATTRIBUTES,
    GRANTING_ATTRIBUTES,
};

use crate::directory::Directory;
use crate::entry::{Entry, EntryExt};
use crate::identity_values::{binding_value_of, card_uuid_of};

/// What a value is looked up as.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Field {
    /// A name a person answers to: a `uid` value, a live `stsPseudonym`,
    /// the RDN's value. Trimmed and lower-cased.
    Name,
    /// The `entryUUID`, lower-cased.
    Uuid,
    /// An alias an earlier `entryUUID` left (`stsEntryUuidAlias`).
    UuidAlias,
    /// A `mail` value, trimmed and lower-cased.
    Mail,
    /// A `member` or `uniqueMember` value, its DN normalised.
    Member,
    /// A `memberUid` value, as the normalised RDN `uid=<value>`: the users
    /// container is the lookup's to add, so a realm rebased needs no
    /// rebuild.
    MemberUid,
    /// `x509Subject`, `didSubject`, `spiffeSubject`: the value as written.
    Recorded,
    /// Either WebAuthn user handle, as written.
    UserHandle,
    /// A name a role lists, trimmed and lower-cased behind the prefix of
    /// its kind ([`ROLE_MEMBERS`]).
    RoleMember,
    /// A `federationLink` value as written (#444: the clash check of every
    /// person's write, and who a partner's subject is linked to).
    FederationLink,
    /// The DN of an owner (`owner`, `stsServiceAccountOwner`, `appOwner`),
    /// normalised.
    Owner,
    /// An application's `appIdentifier`, as written.
    Application,
    /// An application's `oauthClientId`, as written.
    ClientId,
    /// A `cn`, trimmed and lower-cased; where the entry has none, its DN's.
    CommonName,
    /// The named policy a group or a person names, by the attribute it names
    /// it in ([`POLICY_REFERENCES`], `Directory::policy_reference_key()`).
    PolicyReference,
    /// The normalised DN of a container above the entry, for the
    /// containers a register lists. Not `ou=users` or `ou=groups`: a list
    /// of every person is as long as the directory, and each delete would
    /// walk it.
    Container,
    /// The SHA-256, lower-case hex, of each certificate the entry stores in
    /// `userCertificate` or `userCertificate;binary` (Node's
    /// `usercertificatesha256`).
    CertificateDigest,
    /// A handle a WS-Security message names an application's decryption
    /// certificate by (`wssCertificateHandles()`, Node's
    /// `byDecryptionKey`).
    DecryptionKey,
    /// A name a person signs assertions under (`stsAssertionIssuer`,
    /// `stsSamlAssertionIssuer`), as written, behind the prefix of its
    /// profile ([`ASSERTION_ISSUERS`]).
    AssertionIssuer,
    /// `true` for an entry whose `stsServiceAccount` is TRUE.
    ServiceAccount,
    /// A card's UUID (`stsPivCardUuid`), in its canonical form.
    CardUuid,
    /// A certificate sign-in binding (`stsCertificateBinding`), in its
    /// canonical form.
    CertificateBinding,
    /// A self-issued subject a person has (`stsSelfIssuedSubject`), as
    /// written: a DID or a key's thumbprint. The value is JSON.
    SelfIssued,
    /// A value an application is found by, as written, behind the lower-case
    /// name of its attribute and a colon ([`APPLICATION_VALUES`]); a
    /// permission base in its canonical form ([`permission_base_key`]).
    ApplicationValue,
    /// The lower-case name of an attribute an application has a value of,
    /// for the few that are asked for so ([`APPLICATION_HAS`]).
    ApplicationHas,
    /// What an entry names a group by that is given something for being it
    /// (`grantingGroupKeysOf()`, Node's `grantinggroup`): a name trimmed and
    /// lower-cased, a DN also normalised.
    GrantingGroup,
    /// Each `cn` after the one [`Field::CommonName`] files, trimmed and
    /// lower-cased.
    OtherCommonName,
    /// A language some claim of a person is stored in
    /// (`stsLocalizedClaims`), as the document names it.
    ClaimLanguage,
    /// The web origin of a redirect URI ([`web_origin_of`]). Asked for as a
    /// whole ([`Index::values`]) by the one page a client may frame, at
    /// every load of it.
    RedirectOrigin,
}

// Counted from the last, so that two merged lists cannot leave it short.
const FIELDS: usize = Field::RedirectOrigin as usize + 1;

/// The attributes [`Field::ApplicationValue`] files. An application is
/// looked for by each at a request, so none may cost the number of them.
pub const APPLICATION_VALUES: [&str; 7] = [
    "oauthclientid",
    "oauthaudience",
    "wstrustappliesto",
    "samlentityid",
    "krb5serviceprincipalname",
    "oauthassertionissuer",
    "oauthsamlassertionissuer",
];

/// The attribute a permission's identifier begins with.
pub const PERMISSION_BASE: &str = "oauthpermissionbaseuri";

/// The attributes [`Field::ApplicationHas`] files.
pub const APPLICATION_HAS: [&str; 2] = [
    "oauthauthorizationdetailstype",
    "appregistrationaccesstoken",
];

/// A permission base as it is filed: the trimmed value, ending in `/`, `#`
/// or `:`. Empty for one with nothing in it.
// A HOT PATH: once per entry of a restore, so no span.
pub fn permission_base_key(value: &str) -> String {
    let text =
        value.trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
    if text.is_empty() || text.ends_with(['/', '#', ':']) {
        text.to_string()
    } else {
        format!("{text}/")
    }
}

/// The attribute [`Field::RedirectOrigin`] files.
const REDIRECT_URI: &str = "oauthredirecturi";

/// `new URL(uri).origin` of an http(s) address; `''` for a private-use
/// scheme and for what is no URL, neither of which has a web origin.
// A HOT PATH: once per redirect URI of a restore, so no span.
pub fn web_origin_of(uri: &str) -> String {
    url::Url::parse(uri)
        .ok()
        .filter(|u| matches!(u.scheme(), "http" | "https"))
        .map(|u| u.origin().ascii_serialization())
        .unwrap_or_default()
}

/// The attribute [`Field::DecryptionKey`] files.
const DECRYPTION_CERTIFICATE: &str = "wstrustdecryptioncertificate";

/// The attributes [`Field::PolicyReference`] files (#1235).
const POLICY_REFERENCES: [&str; 7] = [
    "stspasswordpolicy",
    "stsauthnpolicy",
    "stspasskeypolicy",
    "stslocalepolicy",
    "stsattributepolicy",
    "stspostloginpolicy",
    "stsserviceaccountpolicy",
];

/// The attributes [`Field::AssertionIssuer`] files.
const ASSERTION_ISSUERS: [(&str, &str); 2] = [
    ("stsassertionissuer", "jwt:"),
    ("stssamlassertionissuer", "saml:"),
];

/// The attributes [`Field::Owner`] files.
const OWNERS: [&str; 3] = ["owner", "stsserviceaccountowner", "appowner"];

/// The attributes [`Field::RoleMember`] files, and the prefix that keeps a
/// person, an application and a group of one name apart.
pub(crate) const ROLE_MEMBERS: [(&str, &str); 3] = [
    ("rolememberuser", "u:"),
    ("rolememberapplication", "a:"),
    ("rolemembergroup", "g:"),
];

/// The attributes [`Field::Recorded`] files, one space for the three: a
/// certificate subject, a DID and a SPIFFE ID are never one string.
const RECORDED: [&str; 3] = ["x509subject", "didsubject", "spiffesubject"];
const HANDLES: [&str; 2] =
    ["stswebauthnuserhandle", "stswebauthnpqcuserhandle"];

type Posting = (Field, Arc<str>);

/// Values to entry keys. Of an [`Entries`], and — kept by a reader that
/// follows a change log — of a live directory it does not own.
#[derive(Debug, Clone, Default)]
pub struct Index {
    by: [HashMap<Arc<str>, Vec<Arc<str>>>; FIELDS],
    /// What each entry is filed under, so a write takes its old values off
    /// without the old entry.
    held: HashMap<Arc<str>, Vec<Posting>>,
    /// How many entries are filed beneath each DN, whoever is directly
    /// above them, so whether an entry is a leaf is one question.
    beneath: HashMap<Box<str>, usize>,
    /// The entries holding a passkey, by their DN's order: what a list of
    /// them is paged through (Node's `rowsAfterAsync()` over the store's
    /// own index), alike on every node.
    passkeys: BTreeSet<Arc<str>>,
    /// The entries beneath a container `ou=users`, in the same order: the
    /// first people of a realm are asked for while a request waits, and are
    /// the same ones on every node.
    people: BTreeSet<Arc<str>>,
}

/// The attribute of [`Index::passkeys`].
const PASSKEYS: &str = "stswebauthncredential";

/// Whether an entry is beneath a container `ou=users`, of whichever realm.
// A HOT PATH: once per entry of a restore, so no span.
fn is_beneath_users(key: &str) -> bool {
    above(key).any(|dn| dn.starts_with("ou=users,"))
}

/// Every normalised DN above `key`, the nearest first: what follows each
/// comma, as `normalize_dn()` and `isUnder()` read a DN.
// A HOT PATH: once per entry of a restore, so no span.
fn above(key: &str) -> impl Iterator<Item = &str> {
    key.match_indices(',').map(|(at, _)| &key[at + 1..])
}

impl Index {
    /// The entry at `key` as it is now; `None` where it is gone.
    // A HOT PATH: once per entry of a restore, so no span.
    pub fn set(&mut self, key: &str, entry: Option<&Entry>) {
        let new = entry.map(postings).unwrap_or_default();
        let was_here = self.held.remove_entry(key);
        let here = (was_here.is_some(), entry.is_some());
        let (key, old) =
            was_here.unwrap_or_else(|| (Arc::from(key), Vec::new()));
        match here {
            (false, true) => {
                if is_beneath_users(&key) {
                    self.people.insert(key.clone());
                }
                for dn in above(&key) {
                    match self.beneath.get_mut(dn) {
                        Some(count) => *count += 1,
                        None => {
                            self.beneath.insert(dn.into(), 1);
                        }
                    }
                }
            }
            (true, false) => {
                self.people.remove(&key);
                for dn in above(&key) {
                    if let Some(count) = self.beneath.get_mut(dn) {
                        *count -= 1;
                        if *count == 0 {
                            self.beneath.remove(dn);
                        }
                    }
                }
            }
            _ => {}
        }
        // A value kept is left where it is, so a write does not reorder the
        // entries under it; a group of ten thousand is compared by a set.
        let was: std::collections::HashSet<&Posting> = old.iter().collect();
        let stays: std::collections::HashSet<&Posting> = new.iter().collect();
        for (field, value) in &old {
            if stays.contains(&(*field, value.clone())) {
                continue;
            }
            let map = &mut self.by[*field as usize];
            if let Some(keys) = map.get_mut(value) {
                keys.retain(|k| *k != key);
                if keys.is_empty() {
                    map.remove(value);
                }
            }
        }
        for posting in &new {
            if !was.contains(posting) {
                self.by[posting.0 as usize]
                    .entry(posting.1.clone())
                    .or_default()
                    .push(key.clone());
            }
        }
        if entry.is_some_and(|entry| !entry.values(PASSKEYS).is_empty()) {
            self.passkeys.insert(key.clone());
        } else {
            self.passkeys.remove(&key);
        }
        if entry.is_some() {
            self.held.insert(key, new);
        }
    }

    /// How many entries are filed.
    // A HOT PATH: a sign-in's bound on the directory, so no span.
    pub fn len(&self) -> usize {
        self.held.len()
    }

    /// Whether nothing is filed.
    // A HOT PATH, as `len()`.
    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }

    /// How many entries are beneath a normalised DN, at any depth.
    // A HOT PATH: asked by every delete of a batch, so no span.
    pub fn beneath(&self, key: &str) -> usize {
        self.beneath.get(key).copied().unwrap_or(0)
    }

    /// Every value anything is filed under for a field, in no order, and the
    /// keys of the entries under it.
    // A HOT PATH, as `len()`.
    pub fn values(
        &self,
        field: Field,
    ) -> impl Iterator<Item = (&str, &[Arc<str>])> {
        self.by[field as usize]
            .iter()
            .map(|(value, keys)| (&**value, keys.as_slice()))
    }

    /// The keys of the entries filed under a value, already in the form its
    /// [`Field`] names.
    // A HOT PATH: every lookup of a person, so no span.
    pub fn keys(&self, field: Field, value: &str) -> &[Arc<str>] {
        self.by[field as usize]
            .get(value)
            .map_or(&[], Vec::as_slice)
    }
}

// The languages of `{ claim: { tag: value } }`. One that cannot be read is
// said where the claims are.
fn languages_in(document: &str) -> Vec<String> {
    let read = serde_json::from_str::<serde_json::Value>(document)
        .inspect_err(|e| tracing::debug!("localized claims: {e}"));
    let read = read.ok();
    let claims = read.iter().filter_map(|all| all.as_object()).flatten();
    claims
        .filter_map(|(_, one)| one.as_object())
        .flat_map(|one| one.keys().cloned())
        .collect()
}

// What an entry is filed under, each value once.
// A HOT PATH: once per entry of a restore, so no span.
fn postings(entry: &Entry) -> Vec<Posting> {
    let mut out: Vec<Posting> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut put = |field: Field, value: String| {
        if !value.is_empty() {
            let posting = (field, Arc::<str>::from(value));
            if seen.insert(posting.clone()) {
                out.push(posting);
            }
        }
    };
    let folded = |v: &str| v.trim().to_lowercase();
    for a in ["uid", "stspseudonym"] {
        for v in entry.values(a) {
            put(Field::Name, folded(v));
        }
    }
    put(Field::Name, folded(&Directory::username_of_dn(&entry.dn)));
    put(Field::Uuid, entry.entry_uuid().to_lowercase());
    for v in entry.values(crate::directory::ENTRY_UUID_ALIAS) {
        put(Field::UuidAlias, v.to_lowercase());
    }
    for v in entry.values("mail") {
        put(Field::Mail, folded(v));
    }
    for a in ["member", "uniquemember"] {
        for v in entry.values(a) {
            put(Field::Member, normalize_dn(Some(v)));
        }
    }
    for v in entry.values("memberuid") {
        put(Field::MemberUid, normalize_dn(Some(&format!("uid={v}"))));
    }
    for a in RECORDED {
        for v in entry.values(a) {
            put(Field::Recorded, v.clone());
        }
    }
    for a in HANDLES {
        for v in entry.values(a) {
            put(Field::UserHandle, v.clone());
        }
    }
    for v in entry.values("federationlink") {
        put(Field::FederationLink, v.clone());
    }
    for a in OWNERS {
        for v in entry.values(a) {
            put(Field::Owner, normalize_dn(Some(v)));
        }
    }
    for v in entry.values("appidentifier") {
        put(Field::Application, v.clone());
    }
    for v in entry.values("oauthclientid") {
        put(Field::ClientId, v.clone());
    }
    for a in APPLICATION_VALUES {
        for v in entry.values(a) {
            put(Field::ApplicationValue, format!("{a}:{v}"));
        }
    }
    for v in entry.values(PERMISSION_BASE) {
        let base = permission_base_key(v);
        put(Field::ApplicationValue, format!("{PERMISSION_BASE}:{base}"));
    }
    for a in APPLICATION_HAS {
        if !entry.values(a).is_empty() {
            put(Field::ApplicationHas, a.to_string());
        }
    }
    for a in POLICY_REFERENCES {
        if let Some(v) = entry.first(a).filter(|v| !v.trim().is_empty()) {
            put(
                Field::PolicyReference,
                Directory::policy_reference_key(a, v),
            );
        }
    }
    // Read only where one is held: nearly every entry holds none.
    if CERTIFICATE_ATTRIBUTES
        .iter()
        .any(|a| !entry.values(a).is_empty())
    {
        for digest in certificate_digests_of(&entry.attributes) {
            put(Field::CertificateDigest, digest);
        }
    }
    if let Some(one) = entry.first(DECRYPTION_CERTIFICATE) {
        for handle in wss_certificate_handles(one) {
            put(Field::DecryptionKey, handle);
        }
    }
    for uri in entry.values(REDIRECT_URI) {
        put(Field::RedirectOrigin, web_origin_of(uri));
    }
    if Directory::is_service_account(&entry.attributes) {
        put(Field::ServiceAccount, "true".to_string());
    }
    let cards = entry.values("stspivcarduuid").iter();
    for one in cards.filter_map(|v| card_uuid_of(v)) {
        put(Field::CardUuid, one);
    }
    let bindings = entry.values("stscertificatebinding").iter();
    for one in bindings.filter_map(|v| binding_value_of(v)) {
        put(Field::CertificateBinding, one);
    }
    for held in entry.values("stslocalizedclaims") {
        for tag in languages_in(held) {
            put(Field::ClaimLanguage, tag);
        }
    }
    for v in entry.values("stsselfissuedsubject") {
        let held: Option<serde_json::Value> = serde_json::from_str(v).ok();
        if let Some(one) = held.as_ref().and_then(|v| v["subject"].as_str()) {
            put(Field::SelfIssued, one.to_string());
        }
    }
    put(Field::CommonName, Directory::group_name(entry));
    for v in entry.values("cn").iter().skip(1) {
        put(Field::OtherCommonName, folded(v));
    }
    // Read only where one is held: nearly every entry holds none.
    if GRANTING_ATTRIBUTES
        .iter()
        .any(|a| !entry.values(a).is_empty())
    {
        for key in granting_group_keys_of(&entry.attributes) {
            put(Field::GrantingGroup, normalize_dn(Some(&key)));
            put(Field::GrantingGroup, key);
        }
    }
    let key = normalize_dn(Some(&entry.dn));
    for dn in above(&key).filter(|dn| dn.starts_with("ou=")) {
        if !dn.starts_with("ou=users,") && !dn.starts_with("ou=groups,") {
            put(Field::Container, dn.to_string());
        }
    }
    for (a, prefix) in ASSERTION_ISSUERS {
        for v in entry.values(a) {
            put(Field::AssertionIssuer, format!("{prefix}{v}"));
        }
    }
    for (a, prefix) in ROLE_MEMBERS {
        for name in entry.values(a).iter().map(|v| folded(v)) {
            if !name.is_empty() {
                put(Field::RoleMember, format!("{prefix}{name}"));
            }
        }
    }
    out
}

/// The entries of a realm by normalised DN, in insertion order.
#[derive(Debug, Clone, Default)]
pub struct Entries {
    map: Ordered<Entry>,
    index: Index,
}

impl Deref for Entries {
    type Target = Ordered<Entry>;
    fn deref(&self) -> &Ordered<Entry> {
        &self.map
    }
}

impl<'a> IntoIterator for &'a Entries {
    type Item = (&'a str, &'a Entry);
    type IntoIter = sts_core::ordered::Iter<'a, Entry>;
    fn into_iter(self) -> Self::IntoIter {
        self.map.iter()
    }
}

impl Entries {
    // HOT PATHS, every one: a restore writes each entry of a realm and
    // every lookup reads here, so none carries a span.

    /// Files an entry under its key, in the place of the one there. A
    /// hot path: no span.
    pub fn insert(&mut self, key: String, entry: Entry) -> Option<Entry> {
        self.index.set(&key, Some(&entry));
        self.map.insert(&key, entry)
    }

    /// Takes an entry out, the others' order kept. A hot path: no span.
    pub fn remove(&mut self, key: &str) -> Option<Entry> {
        let gone = self.map.remove(key)?;
        self.index.set(key, None);
        Some(gone)
    }

    /// Changes an entry in place; `None` where nothing is there. A
    /// hot path: no span.
    pub fn edit<R>(
        &mut self,
        key: &str,
        change: impl FnOnce(&mut Entry) -> R,
    ) -> Option<R> {
        let entry = self.map.get_mut(key)?;
        let out = change(entry);
        self.index.set(key, Some(entry));
        Some(out)
    }

    /// Up to `count` keys of the entries holding a passkey, in order, after
    /// one that need not be there any more. A hot path: no span.
    pub fn passkey_holders(&self, after: &str, count: usize) -> Vec<String> {
        let from = (Bound::Excluded(after), Bound::Unbounded);
        let keys = self.index.passkeys.range::<str, _>(from).take(count);
        keys.map(|key| key.to_string()).collect()
    }

    /// Up to `count` keys of the entries beneath `ou=users`, in order, after
    /// one that need not be there any more. Which of them is a person is the
    /// directory's to say. A hot path: no span.
    pub fn people(&self, after: &str, count: usize) -> Vec<String> {
        let from = (Bound::Excluded(after), Bound::Unbounded);
        let keys = self.index.people.range::<str, _>(from).take(count);
        keys.map(|key| key.to_string()).collect()
    }

    /// How many entries are beneath a normalised DN. A hot path: no span.
    pub fn beneath(&self, key: &str) -> usize {
        self.index.beneath(key)
    }

    /// Whether anything is beneath a normalised DN. A hot path: no span.
    pub fn has_beneath(&self, key: &str) -> bool {
        self.index.beneath(key) > 0
    }

    /// [`Index::values`]. A hot path: no span.
    pub(crate) fn filed(
        &self,
        field: Field,
    ) -> impl Iterator<Item = (&str, &[Arc<str>])> {
        self.index.values(field)
    }

    /// The entries filed under a value, in the store's order. A hot path:
    /// no span.
    pub fn holding(&self, field: Field, value: &str) -> Vec<(&str, &Entry)> {
        let mut found: Vec<(u64, &str, &Entry)> = self
            .index
            .keys(field, value)
            .iter()
            .filter_map(|k| self.map.get_full(k))
            .collect();
        found.sort_unstable_by_key(|f| f.0);
        found.into_iter().map(|(_, k, e)| (k, e)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn held(uid: &str, passkeys: usize) -> (String, Entry) {
        let mut entry = Entry {
            dn: format!("uid={uid},ou=users,dc=x"),
            ..Entry::default()
        };
        let keys = vec!["{}".to_string(); passkeys];
        entry.attributes.insert(PASSKEYS.to_string(), keys);
        (entry.dn.clone(), entry)
    }

    #[test]
    fn who_holds_a_passkey_is_paged_by_their_name() {
        let mut all = Entries::default();
        for (uid, passkeys) in [("c", 1), ("a", 2), ("d", 0), ("b", 1)] {
            let (key, entry) = held(uid, passkeys);
            all.insert(key, entry);
        }
        let page = |all: &Entries, after: &str, count| {
            let keys = all.passkey_holders(after, count);
            keys.iter().map(|key| key[4..5].to_string()).collect()
        };
        let whole: Vec<String> = page(&all, "", 9);
        assert_eq!(whole, ["a", "b", "c"]);
        let first: Vec<String> = page(&all, "", 1);
        assert_eq!(first, ["a"]);
        // The place is a name, and holds when the entry is gone.
        all.remove("uid=a,ou=users,dc=x");
        all.edit("uid=b,ou=users,dc=x", |b| b.attributes.clear());
        let (key, entry) = held("d", 1);
        all.insert(key, entry);
        let rest: Vec<String> = page(&all, "uid=a,ou=users,dc=x", 9);
        assert_eq!(rest, ["c", "d"]);
        assert_eq!(all.beneath("ou=users,dc=x"), 3);
    }

    #[test]
    fn people_are_paged_in_the_order_of_their_names() {
        let mut all = Entries::default();
        let mut put = |dn: &str| {
            let entry = Entry {
                dn: dn.to_string(),
                ..Entry::default()
            };
            all.insert(dn.to_string(), entry);
        };
        for dn in [
            "uid=c,ou=users,dc=x",
            "ou=users,dc=x",
            "cn=g,ou=groups,dc=x",
            "uid=a,ou=users,dc=x",
            "uid=b,ou=staff,ou=users,dc=x",
        ] {
            put(dn);
            put(dn);
        }
        let every = [
            "uid=a,ou=users,dc=x",
            "uid=b,ou=staff,ou=users,dc=x",
            "uid=c,ou=users,dc=x",
        ];
        assert_eq!(all.people("", 9), every);
        assert_eq!(all.people("", 2), every[..2]);
        all.remove(every[0]);
        assert_eq!(all.people(every[0], 9), every[1..]);
        assert_eq!(all.people("", 9), every[1..]);
    }
}
