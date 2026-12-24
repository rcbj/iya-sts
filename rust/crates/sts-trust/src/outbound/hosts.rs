// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHICH HOSTS THIS SERVICE MAY DIAL (`federation/federation_http.ts`'s
//! `outboundListPermits()`, `vetHost()` and `vetExemptHost()`), and the
//! setting that says so, `security.outboundAllowedHosts`.
//!
//! In product a private, loopback, link-local or reserved address is
//! dialled only where the list admits it, whoever named it; a public address
//! or a domain name only where the list names it, in either mode; a cloud
//! metadata address never. A name is resolved ONCE, every address it has is
//! judged, and the connection is made to the first of them: an answer the
//! resolver changes afterwards reaches nobody. Development pins nothing.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use sts_cluster::schedule::BoxFuture;
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::mode::Mode;
use sts_core::realm;
use sts_core::settings::{SettingValue, Settings, WriteRule};

use super::metadata::{self, ipv4_inside, is_metadata};
use crate::locked;

const LIST: &str = "security.outboundAllowedHosts";

/// The words the list takes for internal addresses, in the order a sentence
/// has them.
const GROUPS: [&str; 4] = ["private", "loopback", "link-local", "reserved"];

/// The ranges each word is. RFC 6598's shared space is `private`, which is
/// how it is used.
const RANGES: [(&str, &[&str]); 4] = [
    (
        "private",
        &[
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "100.64.0.0/10",
            "fc00::/7",
        ],
    ),
    ("loopback", &["127.0.0.0/8", "::1/128"]),
    ("link-local", &["169.254.0.0/16", "fe80::/10"]),
    (
        "reserved",
        &[
            "0.0.0.0/8",
            "192.0.0.0/24",
            "192.0.2.0/24",
            "198.18.0.0/15",
            "198.51.100.0/24",
            "203.0.113.0/24",
            "224.0.0.0/4",
            "240.0.0.0/4",
            "::/128",
            "64:ff9b::/96",
            "100::/64",
            "2001:db8::/32",
            "ff00::/8",
        ],
    ),
];

/// A CIDR, its host bits ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Network {
    address: IpAddr,
    length: u32,
}

impl Network {
    fn parse(text: &str) -> Option<Network> {
        let (address, bits) = text.split_once('/')?;
        if bits.is_empty()
            || bits.len() > 3
            || !bits.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let address: IpAddr = canonical_host(address).parse().ok()?;
        let length: u32 = bits.parse().ok()?;
        let width = if address.is_ipv4() { 32 } else { 128 };
        (length <= width).then_some(Network { address, length })
    }

    fn holds(&self, address: IpAddr) -> bool {
        match (self.address, address) {
            (IpAddr::V4(own), IpAddr::V4(other)) => {
                let shift = 32 - self.length;
                u32::from(own).checked_shr(shift).unwrap_or(0)
                    == u32::from(other).checked_shr(shift).unwrap_or(0)
            }
            (IpAddr::V6(own), IpAddr::V6(other)) => {
                let shift = 128 - self.length;
                u128::from(own).checked_shr(shift).unwrap_or(0)
                    == u128::from(other).checked_shr(shift).unwrap_or(0)
            }
            _ => false,
        }
    }
}

fn in_group(group: &str, address: IpAddr) -> bool {
    RANGES
        .iter()
        .filter(|(name, _)| *name == group)
        .flat_map(|(_, ranges)| ranges.iter())
        .filter_map(|range| Network::parse(range))
        .any(|range| range.holds(address))
}

/// An address an IPv6 one only carries is judged as the one it carries.
fn judged(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(six) => ipv4_inside(six, false).map_or(address, IpAddr::V4),
        four => four,
    }
}

/// `internalAddressProblem()`: whether an address is in any of the groups.
// Hot path: asked of every address dialled.
pub fn is_internal(address: IpAddr) -> bool {
    let address = judged(address);
    GROUPS.iter().any(|group| in_group(group, address))
}

/// `canonicalHost()`: the one spelling a host and an entry are compared in.
/// An IPv4-mapped address is its IPv4 one; what does not parse is left as
/// written, so it matches only itself.
// Hot path: asked of every host dialled.
pub fn canonical_host(raw: &str) -> String {
    let lower = raw.trim().to_lowercase();
    let text = lower
        .strip_prefix('[')
        .and_then(|t| t.strip_suffix(']'))
        .unwrap_or(&lower);
    if !text.contains(':') || text.starts_with('.') {
        return text.strip_suffix('.').unwrap_or(text).to_string();
    }
    match text.parse::<std::net::Ipv6Addr>() {
        Ok(six) => match six.to_ipv4_mapped() {
            Some(four) => four.to_string(),
            None => url::Host::<String>::Ipv6(six)
                .to_string()
                .trim_matches(['[', ']'])
                .to_string(),
        },
        Err(_) => text.to_string(),
    }
}

/// `parseEntry()`: what one entry of the list names.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Entry {
    Any,
    Group(String),
    Cidr(Network),
    Ip(IpAddr),
    Suffix(String),
    Name(String),
    Problem(String),
}

impl Entry {
    fn parse(raw: &str) -> Entry {
        let text = raw.trim().to_lowercase();
        let problem = |why: &str| Entry::Problem(why.to_string());
        if text == "*" {
            return Entry::Any;
        }
        if GROUPS.contains(&text.as_str()) {
            return Entry::Group(text);
        }
        if text.contains(char::is_whitespace) {
            return problem("holds a space; entries are separated by commas");
        }
        if text.contains("://") {
            return problem("is a URL; write its host");
        }
        if text.contains('/') {
            return Network::parse(&text).map_or_else(
                || {
                    problem(
                        "is not a CIDR: an IPv4 or IPv6 address, a slash \
                         and a prefix length (10.0.0.0/8, fd00::/8)",
                    )
                },
                Entry::Cidr,
            );
        }
        let host = canonical_host(&text);
        if let Ok(address) = host.parse::<IpAddr>() {
            return Entry::Ip(address);
        }
        if text.starts_with('*') {
            return problem(
                "is a wildcard; * alone is every host name, and a domain is \
                 written with a leading dot, .example.com",
            );
        }
        if host.contains([':', '@', '?', '#', '[', ']']) {
            return Entry::Problem(format!(
                "is not a host name, a domain, an IP address, a CIDR or a \
                 group ({}); a port is not part of an entry",
                GROUPS.join(", ")
            ));
        }
        if host.starts_with('.') || (!text.is_empty() && host.is_empty()) {
            if host.len() < 2 || host.starts_with("..") {
                return problem(
                    "is not a domain: a leading dot and a DNS name",
                );
            }
            return Entry::Suffix(host);
        }
        Entry::Name(host)
    }

    fn is_internal(&self) -> bool {
        match self {
            Entry::Any | Entry::Group(_) => true,
            Entry::Cidr(network) => is_internal(network.address),
            Entry::Ip(address) => is_internal(*address),
            _ => false,
        }
    }

    fn is_problem(&self) -> bool {
        matches!(self, Entry::Problem(_))
    }
}

/// The entries written, an empty one dropped.
fn written(value: &SettingValue) -> Vec<(String, Entry)> {
    let joined = match value {
        SettingValue::List(list) => list.join(","),
        other => other.as_str().to_string(),
    };
    joined
        .split(',')
        .map(str::trim)
        .filter(|one| !one.is_empty())
        .map(|one| (one.to_lowercase(), Entry::parse(one)))
        .collect()
}

/// Why a host may not be dialled, and which rule says so: a caller names the
/// refusal under a code of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Internal,
    PublicIp,
    Metadata,
    Unresolved,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotDialled {
    pub kind: Kind,
    pub why: String,
}

/// A host that may be dialled, and the address to dial: `None` where the
/// mode pins none.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Vetted {
    pub address: Option<IpAddr>,
}

/// What a caller may dial that the list does not name. Each is a host NAME,
/// never an address, and everything else still applies to it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Exemption {
    /// A cloud provider's own service domains, for that provider's client.
    pub implicit_suffixes: Vec<String>,
    /// The URL setting of the risk download being made, one of
    /// [`OWN_DOWNLOADS`]: its own host, for itself.
    pub own_download: String,
    /// The host is one a chain that already verified names for its own
    /// revocation.
    pub chain_named: bool,
}

/// The downloads whose URL setting is their own entry in the list.
pub const OWN_DOWNLOADS: [&str; 3] = [
    "devices.androidStatusUrl",
    "risk.mdsUrl",
    "risk.breachApiUrl",
];

/// Every address of a name: the system's resolver, or a test's.
pub trait Resolver: Send + Sync {
    fn lookup<'a>(
        &'a self,
        host: &'a str,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>, String>>;
}

/// The policy, as the ambient realm has it.
pub struct Hosts {
    settings: Arc<Settings>,
    mode: Arc<Mode>,
    resolver: Arc<dyn Resolver>,
    /// The realms told that the 1.1.x reading changed their list.
    // realm: only which log lines were said.
    said: Mutex<BTreeSet<String>>,
}

/// So many realms are remembered as told; past it one may be told twice.
const SAID_HELD: usize = 256;

fn unadmitted(addresses: &str, host: Option<&str>) -> NotDialled {
    let what = match host {
        Some(host) => format!("\"{host}\" resolves to {addresses}, "),
        None => format!("\"{addresses}\" is "),
    };
    NotDialled {
        kind: Kind::Internal,
        why: format!(
            "{what}a loopback, private, link-local or reserved address that \
             security.outboundAllowedHosts does not admit. Add its group \
             ({}), a CIDR holding it or the address itself to dial it.",
            GROUPS.join(", ")
        ),
    }
}

fn metadata_refusal(host: &str, resolved: bool, whatever: &str) -> NotDialled {
    NotDialled {
        kind: Kind::Metadata,
        why: format!(
            "\"{host}\" {} a cloud metadata address. This service is \
             running as a product (global.mode=product), so an outbound \
             request may not reach it{whatever}.",
            if resolved { "resolves to" } else { "is" }
        ),
    }
}

/// What [`Hosts::entries`] read, as the questions are asked of it.
struct List(Vec<Entry>);

impl List {
    fn any(&self) -> bool {
        self.0.contains(&Entry::Any)
    }

    /// `admitsAddress()`.
    fn admits(&self, address: IpAddr) -> bool {
        let address = judged(address);
        let internal = is_internal(address);
        self.0.iter().any(|entry| match entry {
            Entry::Ip(own) => *own == address,
            Entry::Cidr(network) => network.holds(address),
            Entry::Any => internal,
            Entry::Group(group) => internal && in_group(group, address),
            _ => false,
        })
    }

    fn names(&self, host: &str) -> bool {
        self.any()
            || self.0.iter().any(|entry| match entry {
                Entry::Name(name) => name == host,
                Entry::Suffix(suffix) => host.ends_with(suffix.as_str()),
                _ => false,
            })
    }
}

enum Permit {
    Yes,
    /// A name the list does not have, which an [`Exemption`] may.
    Unlisted(String),
    No(NotDialled),
}

impl Hosts {
    // Hot path: a constructor.
    pub fn new(
        settings: Arc<Settings>,
        mode: Arc<Mode>,
        resolver: Arc<dyn Resolver>,
    ) -> Hosts {
        Hosts {
            settings,
            mode,
            resolver,
            said: Mutex::new(BTreeSet::new()),
        }
    }

    /// `allowedHostEntries()`. A 1.1.x install read a list naming no host as
    /// any host, and dialled an internal address without asking it; its
    /// upgrade stores `security.outboundEmptyMeansAny`, which keeps both
    /// readings until an administrator writes a list that says otherwise.
    fn entries(&self) -> List {
        let mut out: Vec<Entry> = written(&self.settings.value_of(LIST))
            .into_iter()
            .map(|(_, entry)| entry)
            .collect();
        if !self
            .settings
            .value_of("security.outboundEmptyMeansAny")
            .as_bool()
        {
            return List(out);
        }
        let names_host = out.iter().any(|entry| {
            *entry == Entry::Any
                || (!entry.is_problem() && !entry.is_internal())
        });
        if !names_host {
            self.say(
                "names no host, so it is read as *, any host name and every \
                 internal address",
            );
            out.push(Entry::Any);
        } else if !out.iter().any(Entry::is_internal) {
            self.say(&format!(
                "names no internal destination, so it admits every one ({})",
                GROUPS.join(", ")
            ));
            out.extend(GROUPS.map(|group| Entry::Group(group.to_string())));
        }
        List(out)
    }

    fn say(&self, what: &str) {
        let realm = realm::current_id();
        {
            let mut said = locked(&self.said);
            if said.contains(&realm) {
                return;
            }
            if said.len() >= SAID_HELD {
                said.pop_first();
            }
            said.insert(realm.clone());
        }
        tracing::warn!(
            "{}outbound: realm \"{realm}\": security.outboundEmptyMeansAny \
             is on (this install was upgraded from 1.1.x) and \
             security.outboundAllowedHosts {what}, as release 1.1.x read it. \
             To tighten it, set security.outboundAllowedHosts to the hosts \
             and internal destinations this service dials, or turn \
             security.outboundEmptyMeansAny off so that the list is read as \
             written. Said once.",
            tag(codes::STS_FED_0254)
        );
    }

    fn permit(&self, host: &str) -> Permit {
        let host = canonical_host(host);
        let list = self.entries();
        if let Ok(address) = host.parse::<IpAddr>() {
            let internal = is_internal(address);
            if (internal && !self.mode.lists_internal_addresses())
                || list.admits(address)
            {
                return Permit::Yes;
            }
            return Permit::No(if internal {
                unadmitted(&host, None)
            } else {
                NotDialled {
                    kind: Kind::PublicIp,
                    why: format!(
                        "\"{host}\" is a public IP address and is not in \
                         security.outboundAllowedHosts. A * entry does not \
                         name a public IP address; write the address \
                         itself, or a CIDR holding it."
                    ),
                }
            });
        }
        if list.names(&host) {
            return Permit::Yes;
        }
        Permit::Unlisted(format!(
            "\"{host}\" is not in security.outboundAllowedHosts."
        ))
    }

    /// `outboundListPermits()`: what the list alone says of a host. A name's
    /// addresses are [`Hosts::vet`]'s question.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn list_permits(&self, host: &str) -> Result<(), NotDialled> {
        match self.permit(host) {
            Permit::Yes => Ok(()),
            Permit::No(refusal) => Err(refusal),
            Permit::Unlisted(why) => Err(NotDialled {
                kind: Kind::Internal,
                why,
            }),
        }
    }

    /// `ownDownloadHost()`: the host a risk download's own setting names.
    fn own_download_host(&self, setting: &str) -> Option<String> {
        if !OWN_DOWNLOADS.contains(&setting) {
            return None;
        }
        let raw = self.settings.value_of(setting);
        // A value that is no URL admits nothing.
        let url = url::Url::parse(raw.as_str().trim()).ok()?;
        url.host_str().map(canonical_host)
    }

    fn exempted(&self, host: &str, exemption: &Exemption) -> bool {
        let name = canonical_host(host);
        exemption.chain_named
            || exemption.implicit_suffixes.iter().any(|one| {
                let one = one.to_lowercase();
                if one.starts_with('.') {
                    name.ends_with(&one)
                } else {
                    name == one
                }
            })
            || self
                .own_download_host(&exemption.own_download)
                .is_some_and(|own| own == name)
    }

    async fn addresses(&self, host: &str) -> Result<Vec<IpAddr>, NotDialled> {
        if let Some(address) = metadata::address_of(host) {
            return Ok(vec![address]);
        }
        self.resolver.lookup(host).await.map_err(|why| NotDialled {
            kind: Kind::Unresolved,
            why: format!("\"{host}\" could not be resolved: {why}"),
        })
    }

    /// `vetHost()`: resolves a host once, and says which address to dial.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn vet(
        &self,
        host: &str,
        exemption: &Exemption,
    ) -> Result<Vetted, NotDialled> {
        let host = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        let blocks = self.mode.blocks_public_ip_endpoints();
        // Before the list, so an empty one does not turn this refusal into
        // a host that is merely not on it.
        if blocks && is_metadata(host) {
            return Err(metadata_refusal(host, false, ""));
        }
        match self.permit(host) {
            Permit::Yes => {}
            Permit::Unlisted(_) if self.exempted(host, exemption) => {}
            Permit::Unlisted(why) => {
                return Err(NotDialled {
                    kind: Kind::Internal,
                    why,
                })
            }
            Permit::No(refusal) => return Err(refusal),
        }
        if self.mode.dials_internal_addresses() && !blocks {
            return Ok(Vetted::default());
        }
        let addresses = self.addresses(host).await?;
        let Some(first) = addresses.first() else {
            return Err(NotDialled {
                kind: Kind::Unresolved,
                why: format!(
                    "\"{host}\" resolves to no address. This service is \
                     running as a product (global.mode=product), so an \
                     outbound request may not reach an address inside this \
                     service's own network."
                ),
            });
        };
        if addresses.iter().any(|one| is_metadata(&one.to_string())) {
            return Err(metadata_refusal(host, true, ""));
        }
        if self.mode.lists_internal_addresses() {
            let list = self.entries();
            // EVERY address, not the first: a later lookup must not be able
            // to answer one that nobody judged.
            let refused: Vec<String> = addresses
                .iter()
                .filter(|one| is_internal(**one) && !list.admits(**one))
                .map(ToString::to_string)
                .collect();
            if let Some(one) = refused.first() {
                return Err(unadmitted(
                    &refused.join(", "),
                    (one != host).then_some(host),
                ));
            }
        }
        Ok(Vetted {
            address: Some(*first),
        })
    }

    /// `vetExemptHost()`: a host `pki.revocationInternalHosts` lists is free
    /// of the list and of the rule about private addresses, and of nothing
    /// else.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn vet_exempt(&self, host: &str) -> Result<Vetted, NotDialled> {
        let host = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        if self.mode.dials_internal_addresses()
            && !self.mode.blocks_public_ip_endpoints()
        {
            return Ok(Vetted::default());
        }
        let whatever = ", whatever list names the host";
        if is_metadata(host) {
            return Err(metadata_refusal(host, false, whatever));
        }
        let addresses = self.addresses(host).await?;
        if addresses.iter().any(|one| is_metadata(&one.to_string())) {
            return Err(metadata_refusal(host, true, whatever));
        }
        addresses
            .first()
            .map(|first| Vetted {
                address: Some(*first),
            })
            .ok_or_else(|| NotDialled {
                kind: Kind::Unresolved,
                why: format!("\"{host}\" resolves to no address."),
            })
    }
}

/// `FederationHttp.writeRule()`: an entry that names nothing is refused when
/// it is written.
pub struct HostListRule;

impl WriteRule for HostListRule {
    #[tracing::instrument(level = "debug", skip(self, parsed))]
    fn problem(
        &self,
        key: &str,
        parsed: &SettingValue,
        _in_realm: bool,
    ) -> Option<(String, ErrorCode)> {
        if key != LIST {
            return None;
        }
        written(parsed).into_iter().find_map(|(text, entry)| {
            let Entry::Problem(why) = entry else {
                return None;
            };
            let shown: String = text.chars().take(80).collect();
            Some((
                format!("{LIST} is refused: \"{shown}\" {why}."),
                codes::STS_FED_0257,
            ))
        })
    }
}
