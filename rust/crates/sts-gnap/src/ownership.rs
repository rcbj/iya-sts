// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Who owns what a right names (`gnap/gnap_ownership.ts`): the owner a
//! resource server registered with its resource set, or the one its
//! `gnapOwnerLookupUri` names.

use std::collections::BTreeMap;
use std::future::Future;

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use url::Url;

use crate::js;
use crate::store::list;

const MAX_LOOKUPS: usize = 16;
/// The most of a lookup's answer that is read.
pub const MAX_ANSWER_BYTES: usize = 16_384;
/// The most owners held at once.
pub const MAX_CACHED_OWNERS: usize = 1_024;
const MAX_OWNER_LENGTH: usize = 1_024;

/// The directory's facts about a person or a DN.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirectoryFacts {
    pub dn: String,
    pub person: bool,
    /// The DNs of the groups it is in.
    pub groups: Vec<String>,
}

/// What an owner lookup was answered with.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Fetched {
    pub status: u16,
    pub body: Vec<u8>,
    /// Why there is no answer, when there is none.
    pub why: Option<String>,
}

/// What the rules here need of the service.
pub trait OwnershipPorts: Send + Sync {
    /// The registered resource sets.
    fn resources(&self) -> Vec<Json>;
    /// An application's `gnapOwnerLookupUri`.
    fn lookup_uri(&self, resource_server: &str) -> Option<String>;
    /// `directoryFacts()`: `None` when the directory holds no such entry.
    fn directory_facts(&self, name: &str) -> Option<DirectoryFacts>;
    /// An owner looked up less than `gnap.ownerLookupCacheS` ago.
    fn held_owner(&self, resource_server: &str, id: &str) -> Option<String>;
    /// Hold an owner for that long; at most [`MAX_CACHED_OWNERS`] of them.
    fn hold_owner(&self, resource_server: &str, id: &str, owner: &str);
    /// The one outbound door: GET a JSON document of at most `max_bytes`.
    fn fetch(
        &self,
        url: &str,
        max_bytes: usize,
    ) -> impl Future<Output = Fetched> + Send;
}

/// The owners looked up for a request, by resource server and identifier:
/// the owner's DN, empty for nobody, or why the lookup failed.
pub type Owners = BTreeMap<(String, String), Result<String, String>>;

/// The lookups as a judgement's context carries them.
#[tracing::instrument(level = "trace", skip_all)]
pub fn owners_json(owners: &Owners) -> Json {
    owners
        .iter()
        .map(|((server, id), answer)| match answer {
            Ok(owner) => json!([server, id, { "owner": owner }]),
            Err(why) => json!([server, id, { "failed": why }]),
        })
        .collect()
}

/// [`owners_json`], read back.
#[tracing::instrument(level = "trace", skip_all)]
pub fn owners_from(value: &Json) -> Owners {
    list(value)
        .iter()
        .filter_map(|row| {
            let key = (row[0].as_str()?.into(), row[1].as_str()?.into());
            let answer = match row[2]["owner"].as_str() {
                Some(owner) => Ok(owner.to_string()),
                None => Err(js::or_empty(row[2].get("failed"))),
            };
            Some((key, answer))
        })
        .collect()
}

fn normal(dn: &str) -> String {
    let trim = |t: &str| t.trim().to_lowercase();
    dn.trim().split(',').map(trim).collect::<Vec<_>>().join(",")
}

fn identifier_of(right: &Json) -> &str {
    right["identifier"].as_str().unwrap_or("")
}

/// `ownerLookupUriProblem()`: whether a template may be used.
fn template_is_sound(text: &str) -> bool {
    const HOLE: &str = "{identifier}";
    let Some((before, after)) = text.split_once(HOLE) else {
        return false;
    };
    if before.contains(['{', '}', '?', '#'])
        || after.contains(['{', '}', '?', '#'])
        || !before.ends_with('/')
        || !(after.is_empty() || after.starts_with('/'))
    {
        return false;
    }
    Url::parse(&format!("{before}x{after}")).is_ok_and(|url| {
        url.scheme() == "https"
            && url.host_str().is_some_and(|h| !h.is_empty())
            && url.username().is_empty()
            && url.password().is_none()
            && url.path().contains("/x")
    })
}

/// `encodeURIComponent()`, with the full stop too, so that no identifier is
/// a path segment that climbs.
fn segment(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-_!~*'()".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `lookupUrl(template, identifier)`: where an owner is asked for.
#[tracing::instrument(level = "debug", skip_all)]
pub fn lookup_url(template: &str, identifier: &str) -> Option<String> {
    (!identifier.is_empty() && template_is_sound(template.trim()))
        .then(|| template.replacen("{identifier}", &segment(identifier), 1))
}

/// What is known of who owns what a right names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OwnerFacts {
    pub known: bool,
    pub owner: String,
    /// `resource-set` or `lookup`.
    pub source: &'static str,
    /// Somebody ought to know the owner and could not be asked.
    pub unresolved: bool,
    /// Whether the approver is the owner, when both are known.
    pub matches: Option<bool>,
}

impl OwnerFacts {
    /// The facts as the policy is given them.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn to_json(&self) -> Json {
        let mut out = json!({
            "known": self.known, "owner": self.owner,
            "source": self.source, "unresolved": self.unresolved,
        });
        if let Some(matches) = self.matches {
            out["matches"] = json!(matches);
        }
        out
    }
}

/// The rules over the service's ports.
pub struct Ownership<'a, P> {
    ports: &'a P,
}

impl<'a, P: OwnershipPorts> Ownership<'a, P> {
    /// The rules over these ports.
    // A hot path that only borrows its argument: no span.
    pub fn new(ports: &'a P) -> Self {
        Ownership { ports }
    }

    /// `fromResourceSets()`: the owner the newest resource set carrying the
    /// right names, among those of the servers the right is for.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn from_resource_sets(
        &self,
        right: &Json,
        servers: &[String],
    ) -> Option<String> {
        let identifier = identifier_of(right);
        if identifier.is_empty() {
            return None;
        }
        let mut found: Option<(f64, String)> = None;
        for row in self.ports.resources() {
            let named = row["resourceOwners"]
                .get(identifier)
                .and_then(Json::as_str)
                .unwrap_or("");
            let server = row["rsIdentifier"].as_str().unwrap_or("");
            let carries = list(&row["access"]).iter().any(|one| {
                one.is_object()
                    && one.get("type") == right.get("type")
                    && one["identifier"] == identifier
            });
            let at = js::number_or_zero(row.get("createdAt"));
            if !named.is_empty()
                && servers.iter().any(|s| s == server)
                && carries
                && found.as_ref().is_none_or(|(best, _)| at > *best)
            {
                found = Some((at, named.to_string()));
            }
        }
        found.map(|(_, owner)| owner)
    }

    fn template_of(&self, server: &str) -> Option<String> {
        self.ports.lookup_uri(server).filter(|t| !t.is_empty())
    }

    async fn lookup(&self, server: &str, id: &str) -> Result<String, String> {
        if let Some(owner) = self.ports.held_owner(server, id) {
            return Ok(owner);
        }
        let template = self.template_of(server).unwrap_or_default();
        let Some(url) = lookup_url(&template, id) else {
            return Err("the resource server's gnapOwnerLookupUri is not a \
                        usable template"
                .to_string());
        };
        let answer = self.ports.fetch(&url, MAX_ANSWER_BYTES).await;
        let owner = match (&answer.why, answer.status) {
            (Some(_), _) => None,
            (None, 404) => Some(String::new()),
            (None, 200) if answer.body.len() <= MAX_ANSWER_BYTES => {
                serde_json::from_slice::<Json>(&answer.body)
                    .ok()
                    .and_then(|doc| doc.get("owner")?.as_str().map(Into::into))
                    .filter(|o: &String| js::len(o) <= MAX_OWNER_LENGTH)
            }
            _ => None,
        };
        let Some(owner) = owner else {
            let why = answer.why.unwrap_or_else(|| {
                format!(
                    "the answer was HTTP {}, or not {{\"owner\": \"<DN>\"}}",
                    answer.status
                )
            });
            tracing::warn!(
                code = %codes::STS_GNAP_0869,
                server,
                why,
                "gnap: an owner lookup could not be answered"
            );
            return Err(why);
        };
        self.ports.hold_owner(server, id, &owner);
        Ok(owner)
    }

    /// `prefetch()`: look up the owner of every right that needs it, a
    /// bounded number of them.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn prefetch(
        &self,
        tokens: &[Json],
        targets_of: &(dyn Fn(&[Json]) -> Vec<String> + Sync),
    ) -> Owners {
        let mut wanted: Vec<(String, String)> = Vec::new();
        for right in tokens.iter().flat_map(|t| list(&t["access"])) {
            let identifier = identifier_of(right);
            if identifier.is_empty() {
                continue;
            }
            let servers = targets_of(std::slice::from_ref(right));
            if self.from_resource_sets(right, &servers).is_some() {
                continue;
            }
            for server in servers {
                let one = (server, identifier.to_string());
                if !wanted.contains(&one) && self.template_of(&one.0).is_some()
                {
                    wanted.push(one);
                }
            }
        }
        let mut out = Owners::new();
        for (at, (server, id)) in wanted.into_iter().enumerate() {
            let answer = if at < MAX_LOOKUPS {
                self.lookup(&server, &id).await
            } else {
                Err(format!(
                    "more than {MAX_LOOKUPS} owner lookups in one request"
                ))
            };
            out.insert((server, id), answer);
        }
        out
    }

    /// `matches()`: whether a person is the owner, or in the group that is.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn matches(&self, owner: &str, username: &str) -> bool {
        if owner.is_empty() || username.is_empty() {
            return false;
        }
        let Some(facts) =
            self.ports.directory_facts(username).filter(|f| f.person)
        else {
            return false;
        };
        let wanted = normal(owner);
        normal(&facts.dn) == wanted
            || facts.groups.iter().any(|group| normal(group) == wanted)
    }

    /// `ownerKind()`: whether a DN is a person's or a group's of this
    /// realm's directory.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn owner_kind(&self, dn: &str) -> Option<&'static str> {
        let (attribute, _) = dn.split_once('=')?;
        if !attribute.starts_with(|c: char| c.is_ascii_alphabetic())
            || !attribute
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
        let facts = self.ports.directory_facts(dn)?;
        if facts.person {
            return Some("person");
        }
        let at = normal(&facts.dn);
        let elsewhere = [
            "applications",
            "devices",
            "spiffe",
            "policies",
            "claimproviders",
        ]
        .iter()
        .any(|unit| at.contains(&format!(",ou={unit},")));
        (at.starts_with("cn=") && !elsewhere).then_some("group")
    }

    /// `facts()`: who owns what a right names, and whether it is the
    /// approver.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn facts(
        &self,
        right: &Json,
        servers: &[String],
        approver: &str,
        fetched: &Owners,
    ) -> OwnerFacts {
        let identifier = identifier_of(right);
        if identifier.is_empty() {
            return OwnerFacts::default();
        }
        let mut out = OwnerFacts::default();
        if let Some(owner) = self.from_resource_sets(right, servers) {
            out.owner = owner;
            out.source = "resource-set";
        } else {
            for server in servers {
                if self.template_of(server).is_none() {
                    continue;
                }
                let key = (server.clone(), identifier.to_string());
                match fetched.get(&key) {
                    Some(Ok(owner)) if !owner.is_empty() => {
                        out.owner = owner.clone();
                        out.source = "lookup";
                        break;
                    }
                    Some(Ok(_)) => {}
                    Some(Err(_)) | None => out.unresolved = true,
                }
            }
        }
        out.known = !out.owner.is_empty();
        out.unresolved &= !out.known;
        if out.known && !approver.is_empty() {
            out.matches = Some(self.matches(&out.owner, approver));
        }
        out
    }
}
