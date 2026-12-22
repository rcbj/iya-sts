// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! NAMED OUTBOUND TLS PROFILES, AND WHICH TARGET USES WHICH
//! (`common/outbound_tls_profiles.ts`): `outboundTls.profiles`,
//! `outboundTls.rules` and `outboundTls.defaultProfile`, read, refused and
//! compiled. A URL prefix (the longest) decides before an exact host, that
//! before a domain (the longest), that before a CIDR (the longest), and what
//! no rule names has the default: `auto`, which is `forward-secret` in
//! product and `node-default` in development.
//!
//! Whether a suite, a group or an algorithm is one this OpenSSL has is a
//! question for the crate that may open a TLS context, so it is a port
//! ([`Builds`]). The certificates and keys a profile names are read by the
//! dialler, at the dial.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use serde_json::{Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::mode::Mode;
use sts_core::settings::{
    self, keys, DefaultValue, SettingValue, Settings, WriteRule,
};
use url::Url;

use crate::locked;

const PROFILES: &str = "outboundTls.profiles";
const RULES: &str = "outboundTls.rules";
const DEFAULT: &str = "outboundTls.defaultProfile";

const FORWARD_SECRET: &str = "forward-secret";
const NODE_DEFAULT: &str = "node-default";
const AUTO: &str = "auto";

const MAX_PROFILES: usize = 64;
const MAX_RULES: usize = 1024;
const MAX_ALPN: usize = 8;

const TLS13_DEFAULT: [&str; 3] = [
    "TLS_AES_256_GCM_SHA384",
    "TLS_AES_128_GCM_SHA256",
    "TLS_CHACHA20_POLY1305_SHA256",
];
const TLS13_PQ_SAFE: [&str; 2] =
    ["TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"];
const PQ_GROUPS: [&str; 6] = [
    "x25519mlkem768",
    "secp256r1mlkem768",
    "secp384r1mlkem1024",
    "mlkem512",
    "mlkem768",
    "mlkem1024",
];
/// A key share for the hybrid group and for X25519, so neither a server that
/// has the first nor one that has only the second costs a second round trip.
const GROUPS: &str = "*X25519MLKEM768:*X25519:SecP256r1MLKEM768:\
                      SecP384r1MLKEM1024:P-256:X448:P-384:P-521";

const FIELDS: [&str; 18] = [
    "id",
    "label",
    "base",
    "minVersion",
    "maxVersion",
    "disableTls12",
    "ciphers",
    "tls13CipherSuites",
    "pqcOnly",
    "groups",
    "signatureAlgorithms",
    "sessionResumption",
    "renegotiation",
    "servername",
    "alpn",
    "truststore",
    "certificateFile",
    "privateKeyFile",
];

/// What only a server has, and why a client's profile does not take it.
const SERVER_ONLY: [(&str, &str); 15] = [
    (
        "honorCipherOrder",
        "the server chooses the suite; a client offers its list in its own \
         order",
    ),
    (
        "clientAuth",
        "a client does not ask its peer for a certificate",
    ),
    (
        "requestCert",
        "a client does not ask its peer for a certificate",
    ),
    ("sessionTimeoutS", "a server's session cache lifetime"),
    ("sessionCacheSize", "a server's session cache"),
    (
        "trustAnchorsFile",
        "the client truststore of a listener; a profile names a truststore \
         for the server it reaches",
    ),
    (
        "trustIssuedClientCertificates",
        "the client truststore of a listener",
    ),
    (
        "ocspStapling",
        "a server staples; a client asks for a staple only under paranoid \
         PKI mode",
    ),
    ("sessionTicketRotationS", "a listener's ticket key"),
    ("keepAliveTimeoutS", "an HTTP listener's pooling"),
    ("headersTimeoutS", "an HTTP listener's pooling"),
    ("maxRequestsPerSocket", "an HTTP listener's pooling"),
    ("maxConnections", "an HTTP listener's pooling"),
    ("http2", "an HTTP listener's pooling"),
    ("http2MaxConcurrentStreams", "an HTTP listener's pooling"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Version {
    Tls10,
    Tls11,
    Tls12,
    Tls13,
}

const VERSIONS: [(&str, Version); 4] = [
    ("TLSv1", Version::Tls10),
    ("TLSv1.1", Version::Tls11),
    ("TLSv1.2", Version::Tls12),
    ("TLSv1.3", Version::Tls13),
];

impl Version {
    fn named(text: &str) -> Option<Version> {
        VERSIONS
            .iter()
            .find(|(name, _)| *name == text)
            .map(|(_, version)| *version)
    }
}

/// A profile. An empty list or text leaves the library's own default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub id: String,
    pub min_version: Option<Version>,
    pub max_version: Option<Version>,
    pub tls13_suites: Vec<String>,
    pub tls12_ciphers: Vec<String>,
    pub groups: String,
    pub signature_algorithms: String,
    pub renegotiation: bool,
    /// Sent where the target is an address, which names no server.
    pub servername: String,
    pub alpn: Vec<String>,
    /// A truststore of the default realm, ADDED to what the use case trusts.
    pub truststore: String,
    pub certificate_file: String,
    pub private_key_file: String,
    /// `node-default`, or a profile made over it.
    pub node_default: bool,
}

impl Profile {
    fn node_default() -> Profile {
        Profile {
            id: NODE_DEFAULT.to_string(),
            min_version: None,
            max_version: None,
            tls13_suites: Vec::new(),
            tls12_ciphers: Vec::new(),
            groups: String::new(),
            signature_algorithms: String::new(),
            renegotiation: true,
            servername: String::new(),
            alpn: Vec::new(),
            truststore: String::new(),
            certificate_file: String::new(),
            private_key_file: String::new(),
            node_default: true,
        }
    }

    /// BCP 195 for a client: what this service's own listeners offer.
    fn forward_secret() -> Profile {
        let listeners =
            |key: &str| match settings::row(key).map(|row| row.default) {
                Some(DefaultValue::Text(text)) => text.to_string(),
                _ => String::new(),
            };
        Profile {
            id: FORWARD_SECRET.to_string(),
            min_version: Some(Version::Tls12),
            tls13_suites: TLS13_DEFAULT.map(str::to_string).to_vec(),
            tls12_ciphers: split(&listeners("tls.ciphers"), ':'),
            groups: GROUPS.to_string(),
            signature_algorithms: listeners("tls.signatureAlgorithms"),
            renegotiation: false,
            node_default: false,
            ..Profile::node_default()
        }
    }
}

fn split(text: &str, at: char) -> Vec<String> {
    text.split(at)
        .map(str::trim)
        .filter(|one| !one.is_empty())
        .map(str::to_string)
        .collect()
}

/// Whether this process's TLS library can build a client from a profile.
pub trait Builds: Send + Sync {
    /// `Err` is the library's own words.
    fn builds(&self, profile: &Profile) -> Result<(), String>;
}

/// Why the settings do not compile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub code: ErrorCode,
    pub why: String,
}

fn refuse<T>(code: ErrorCode, why: impl Into<String>) -> Result<T, Refusal> {
    Err(Refusal {
        code,
        why: why.into(),
    })
}

fn array_of(
    raw: &str,
    setting: &str,
    code: ErrorCode,
) -> Result<Vec<Json>, Refusal> {
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    match serde_json::from_str(raw) {
        Ok(Json::Array(list)) => Ok(list),
        Ok(_) => refuse(code, format!("{setting} must be a JSON array.")),
        Err(e) => refuse(code, format!("{setting} is not JSON: {e}")),
    }
}

/// `addressBits()`: an address, an IPv4-mapped one as the IPv4 it maps.
fn address_of(text: &str) -> Option<IpAddr> {
    let bare = text.trim().trim_matches(['[', ']']);
    let address: IpAddr = bare.split('%').next()?.parse().ok()?;
    Some(mapped(address))
}

fn mapped(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(six) => six.to_ipv4_mapped().map_or(address, IpAddr::V4),
        four => four,
    }
}

/// `asciiName()`: a DNS name as its A-labels, or nothing.
fn ascii_name(text: &str) -> Option<String> {
    let text = text.trim();
    let text = text.strip_suffix('.').unwrap_or(text);
    let ascii = idna_ascii(text)?;
    let labels: Vec<&str> = ascii.split('.').collect();
    let well_formed = ascii.len() <= 253
        && labels.iter().all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && !labels
            .last()
            .is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()));
    well_formed.then_some(ascii)
}

fn idna_ascii(text: &str) -> Option<String> {
    // The URL parser's own UTS #46, which is what Node asks.
    match url::Host::parse(&text.to_lowercase()).ok()? {
        url::Host::Domain(name) => Some(name),
        _ => None,
    }
}

/// `normalPath()`: dot segments resolved, escapes in upper case, no query.
fn normal_path(path: &str) -> String {
    let bare = path.split(['?', '#']).next().unwrap_or("/");
    let resolved = Url::parse("https://x.invalid")
        .and_then(|base| base.join(bare))
        .map_or_else(|_| "/".to_string(), |url| url.path().to_string());
    let bytes: Vec<char> = resolved.chars().collect();
    let mut out = String::with_capacity(resolved.len());
    let mut upper = 0;
    for (i, c) in bytes.iter().enumerate() {
        if *c == '%'
            && bytes.get(i + 1).is_some_and(char::is_ascii_hexdigit)
            && bytes.get(i + 2).is_some_and(char::is_ascii_hexdigit)
        {
            upper = 3;
        }
        out.push(if upper > 0 {
            c.to_ascii_uppercase()
        } else {
            *c
        });
        upper = i32::max(upper - 1, 0);
    }
    out
}

/// `underPath()`: whether a request's path is at or below a rule's.
fn under_path(rule: &str, path: &str) -> bool {
    rule == "/"
        || path == rule
        || path
            .strip_prefix(rule)
            .is_some_and(|rest| rule.ends_with('/') || rest.starts_with('/'))
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Target {
    Url {
        origin: String,
        path: String,
    },
    Address(IpAddr),
    Name(String),
    /// With its leading dot.
    Domain(String),
    Cidr {
        network: IpAddr,
        length: u32,
    },
}

/// An address with the bits past `length` cleared.
fn network_of(address: IpAddr, length: u32) -> IpAddr {
    match address {
        IpAddr::V4(four) => {
            let mask = u32::MAX.checked_shl(32 - length).unwrap_or(0);
            IpAddr::V4((u32::from(four) & mask).into())
        }
        IpAddr::V6(six) => {
            let mask = u128::MAX.checked_shl(128 - length).unwrap_or(0);
            IpAddr::V6((u128::from(six) & mask).into())
        }
    }
}

impl Target {
    /// `parseTarget()`.
    fn parse(raw: &str) -> Result<Target, String> {
        let text = raw.trim();
        let no = |why: &str| Err(format!("the target \"{text}\" {why}"));
        if text.is_empty() {
            return no("is empty.");
        }
        if text.contains("://") {
            let Some(url) =
                Url::parse(text).ok().filter(|url| url.scheme() == "https")
            else {
                return no("is not an https URL; a URL prefix names an \
                           https origin and a path.");
            };
            if !url.username().is_empty()
                || url.password().is_some()
                || url.query().is_some_and(|q| !q.is_empty())
                || url.fragment().is_some_and(|f| !f.is_empty())
            {
                return no("carries a user, a query or a fragment; a URL \
                           prefix is an origin and a path.");
            }
            return Ok(Target::Url {
                origin: url.origin().ascii_serialization(),
                path: normal_path(url.path()),
            });
        }
        if let Some((address, bits)) = text.split_once('/') {
            let spelled = (1..=3).contains(&bits.len())
                && bits.bytes().all(|b| b.is_ascii_digit());
            let length = bits.parse::<u32>().ok().filter(|_| spelled);
            return match (address_of(address), length) {
                (Some(address), Some(length))
                    if length <= if address.is_ipv4() { 32 } else { 128 } =>
                {
                    Ok(Target::Cidr {
                        network: network_of(address, length),
                        length,
                    })
                }
                _ => no("is not a CIDR: an IPv4 or IPv6 address, a slash \
                         and a prefix length."),
            };
        }
        if let Some(address) = address_of(text) {
            return Ok(Target::Address(address));
        }
        if text.starts_with('*') {
            return no("is a wildcard; a domain suffix is written with a \
                       leading dot, .example.com.");
        }
        if let Some(domain) = text.strip_prefix('.') {
            return ascii_name(domain).map_or_else(
                || {
                    no("is not a domain suffix: a leading dot and a DNS \
                        name.")
                },
                |name| Ok(Target::Domain(format!(".{name}"))),
            );
        }
        ascii_name(text).map_or_else(
            || {
                no("is neither an https URL prefix, a host name, a domain \
                    suffix (.example.com), an IP address nor a CIDR.")
            },
            |name| Ok(Target::Name(name)),
        )
    }
}

/// `readProfile()`, member by member.
struct Reader<'a> {
    members: &'a Map<String, Json>,
    place: String,
}

impl Reader<'_> {
    fn no<T>(&self, code: ErrorCode, why: &str) -> Result<T, Refusal> {
        refuse(code, format!("{}{why}", self.place))
    }

    fn set(&self, name: &str) -> Option<&Json> {
        self.members.get(name).filter(|value| {
            !value.is_null()
                && value.as_str() != Some("")
                && value.as_str() != Some("inherit")
        })
    }

    fn text(&self, name: &str) -> Option<String> {
        self.set(name).map(|value| match value {
            Json::String(text) => text.clone(),
            other => other.to_string(),
        })
    }

    /// A member held to the listener row it mirrors.
    fn row(&self, name: &str) -> Result<Option<SettingValue>, Refusal> {
        let Some(value) = self.set(name) else {
            return Ok(None);
        };
        let raw = match value {
            Json::Array(list) => Json::String(
                list.iter()
                    .map(|one| {
                        one.as_str()
                            .map_or_else(|| one.to_string(), str::to_string)
                    })
                    .collect::<Vec<_>>()
                    .join(","),
            ),
            Json::String(text) if text == "on" => "true".into(),
            Json::String(text) if text == "off" => "false".into(),
            Json::String(text) => text.as_str().into(),
            other => other.to_string().into(),
        };
        let base = format!("tls.{name}");
        let Some(row) = settings::row(&base) else {
            return self.no(
                codes::STS_TLS_0081,
                &format!(" has a member no profile takes: {name}."),
            );
        };
        match row.check(&raw) {
            Some(why) => self.no(
                codes::STS_TLS_0082,
                &format!("'s {name} is not a value {base} takes: {why}."),
            ),
            None => Ok(Some(row.parse(Some(&raw)))),
        }
    }

    fn flag(&self, name: &str) -> Result<Option<bool>, Refusal> {
        match self.set(name) {
            None => Ok(None),
            Some(Json::Bool(on)) => Ok(Some(*on)),
            Some(value) => match value.as_str() {
                Some("on" | "true") => Ok(Some(true)),
                Some("off" | "false") => Ok(Some(false)),
                _ => self.no(
                    codes::STS_TLS_0082,
                    "'s sessionResumption and renegotiation are true or \
                     false.",
                ),
            },
        }
    }

    fn known_members(&self) -> Result<(), Refusal> {
        for name in self.members.keys() {
            if let Some((_, why)) =
                SERVER_ONLY.iter().find(|(only, _)| only == name)
            {
                return self.no(
                    codes::STS_TLS_0083,
                    &format!(" sets {name}, which only a server has ({why})."),
                );
            }
        }
        let strange: Vec<&str> = self
            .members
            .keys()
            .map(String::as_str)
            .filter(|name| !FIELDS.contains(name))
            .collect();
        if strange.is_empty() {
            return Ok(());
        }
        self.no(
            codes::STS_TLS_0081,
            &format!(" has a member no profile takes: {}.", strange.join(", ")),
        )
    }

    fn id(&self) -> Result<String, Refusal> {
        let id = self.members.get("id").and_then(Json::as_str).unwrap_or("");
        let spelled = (1..=32).contains(&id.len())
            && id.starts_with(|c: char| c.is_ascii_lowercase())
            && id.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'
            });
        if !spelled || [AUTO, FORWARD_SECRET, NODE_DEFAULT].contains(&id) {
            return self.no(
                codes::STS_TLS_0081,
                " needs an id of a lower-case letter then up to 31 \
                 lower-case letters, digits or hyphens, and not auto, \
                 forward-secret or node-default, which are built in.",
            );
        }
        Ok(id.to_string())
    }

    fn versions(&self, out: &mut Profile) -> Result<(), Refusal> {
        if let Some(value) = self.row("minVersion")? {
            out.min_version = Version::named(value.as_str());
        }
        if let Some(named) = self.text("maxVersion") {
            out.max_version = Version::named(&named);
            if out.max_version.is_none() {
                return self.no(
                    codes::STS_TLS_0082,
                    "'s maxVersion is one of TLSv1, TLSv1.1, TLSv1.2, \
                     TLSv1.3.",
                );
            }
        }
        Ok(())
    }

    fn suites(&self, out: &mut Profile) -> Result<(), Refusal> {
        if let Some(value) = self.row("ciphers")? {
            out.tls12_ciphers = split(value.as_str(), ':');
            if out.tls12_ciphers.iter().any(|s| s.starts_with("TLS_")) {
                return self.no(
                    codes::STS_TLS_0082,
                    "'s ciphers names a TLS 1.3 suite; those are \
                     tls13CipherSuites, as on a listener.",
                );
            }
        }
        if let Some(value) = self.row("tls13CipherSuites")? {
            out.tls13_suites = value.as_list().to_vec();
        }
        if let Some(value) = self.row("groups")? {
            out.groups = value.as_str().to_string();
        }
        if let Some(value) = self.row("signatureAlgorithms")? {
            out.signature_algorithms = value.as_str().to_string();
        }
        if self
            .row("disableTls12")?
            .is_some_and(|value| value.as_bool())
        {
            out.min_version = Some(Version::Tls13);
        }
        if self.row("pqcOnly")?.is_some_and(|value| value.as_bool()) {
            self.post_quantum_only(out)?;
        }
        Ok(())
    }

    fn post_quantum_only(&self, out: &mut Profile) -> Result<(), Refusal> {
        out.min_version = Some(Version::Tls13);
        if out.tls13_suites.is_empty() {
            out.tls13_suites = TLS13_DEFAULT.map(str::to_string).to_vec();
        }
        out.tls13_suites
            .retain(|suite| TLS13_PQ_SAFE.contains(&suite.as_str()));
        out.groups = out
            .groups
            .split([':', '/'])
            .map(str::trim)
            .filter(|group| {
                let bare = group.strip_prefix(['*', '?']).unwrap_or(group);
                PQ_GROUPS.contains(&bare.to_lowercase().as_str())
            })
            .collect::<Vec<_>>()
            .join(":");
        if out.tls13_suites.is_empty() || out.groups.is_empty() {
            return self.no(
                codes::STS_TLS_0082,
                " is post-quantum only (pqcOnly) and leaves no 256-bit TLS \
                 1.3 suite or no ML-KEM group to offer.",
            );
        }
        Ok(())
    }

    fn names(&self, out: &mut Profile) -> Result<(), Refusal> {
        if let Some(name) = self.text("servername") {
            out.servername =
                match ascii_name(&name) {
                    Some(ascii) if address_of(&name).is_none() => ascii,
                    _ => return self.no(
                        codes::STS_TLS_0082,
                        "'s servername must be a DNS name (TLS server name \
                         indication carries no address).",
                    ),
                };
        }
        if let Some(value) = self.set("alpn") {
            out.alpn = match value {
                Json::Array(list) => list
                    .iter()
                    .filter_map(Json::as_str)
                    .map(|one| one.trim().to_string())
                    .filter(|one| !one.is_empty())
                    .collect(),
                other => split(other.as_str().unwrap_or(""), ','),
            };
            let sound = (1..=MAX_ALPN).contains(&out.alpn.len())
                && out.alpn.iter().all(|one| {
                    one.len() <= 255
                        && one.bytes().all(|b| b.is_ascii_graphic())
                });
            if !sound {
                return self.no(
                    codes::STS_TLS_0082,
                    "'s alpn is a list of up to 8 protocol ids (h2, \
                     http/1.1), each printable and at most 255 bytes.",
                );
            }
        }
        out.truststore = self
            .text("truststore")
            .map(|name| name.trim().to_string())
            .unwrap_or_default();
        let files = (self.text("certificateFile"), self.text("privateKeyFile"));
        match files {
            (None, None) => Ok(()),
            (Some(certificate), Some(key)) => {
                out.certificate_file = certificate;
                out.private_key_file = key;
                Ok(())
            }
            _ => self.no(
                codes::STS_TLS_0082,
                " names half of a client certificate: certificateFile and \
                 privateKeyFile go together.",
            ),
        }
    }

    fn profile(&self, builds: &dyn Builds) -> Result<Profile, Refusal> {
        self.known_members()?;
        let id = self.id()?;
        let base = match self.members.get("base").and_then(Json::as_str) {
            None | Some("" | FORWARD_SECRET) => Profile::forward_secret(),
            Some(NODE_DEFAULT) => Profile::node_default(),
            Some(_) => {
                return self.no(
                    codes::STS_TLS_0081,
                    "'s base must be forward-secret or node-default.",
                )
            }
        };
        let mut out = Profile { id, ..base };
        self.versions(&mut out)?;
        self.suites(&mut out)?;
        if let (Some(min), Some(max)) = (out.min_version, out.max_version) {
            if min > max {
                return self.no(
                    codes::STS_TLS_0082,
                    "'s maxVersion is below its minVersion.",
                );
            }
        }
        if !out.node_default
            && out.tls13_suites.is_empty()
            && out.max_version.is_none_or(|max| max == Version::Tls13)
        {
            return self.no(
                codes::STS_TLS_0082,
                " has no TLS 1.3 suite and does not stop at TLS 1.2 \
                 (maxVersion), so it could complete no TLS 1.3 handshake.",
            );
        }
        // Read for its type: no connection of the door's is resumed.
        self.flag("sessionResumption")?;
        if let Some(on) = self.flag("renegotiation")? {
            out.renegotiation = on;
        }
        self.names(&mut out)?;
        if let Err(why) = builds.builds(&out) {
            return self.no(
                codes::STS_TLS_0082,
                &format!(
                    " builds no TLS client context on this runtime ({why}): \
                     a suite, group or signature algorithm it names is not \
                     supported."
                ),
            );
        }
        Ok(out)
    }
}

type Profiles = BTreeMap<String, Arc<Profile>>;

/// `parseProfiles()`: the built-in ones and those the setting holds.
fn profiles_of(raw: &str, builds: &dyn Builds) -> Result<Profiles, Refusal> {
    let mut out: Profiles =
        [Profile::forward_secret(), Profile::node_default()]
            .into_iter()
            .map(|profile| (profile.id.clone(), Arc::new(profile)))
            .collect();
    let list = array_of(raw, PROFILES, codes::STS_TLS_0081)?;
    if list.len() > MAX_PROFILES {
        return refuse(
            codes::STS_TLS_0081,
            format!(
                "{PROFILES} holds {} profiles; at most {MAX_PROFILES}.",
                list.len()
            ),
        );
    }
    for (i, one) in list.iter().enumerate() {
        let place = match one.get("id").and_then(Json::as_str) {
            Some(id) => format!("profile \"{id}\" in {PROFILES}"),
            None => format!("profile #{} in {PROFILES}", i + 1),
        };
        let Some(members) = one.as_object() else {
            return refuse(
                codes::STS_TLS_0081,
                format!("{place} is not an object."),
            );
        };
        let profile = Reader { members, place }.profile(builds)?;
        if out.contains_key(&profile.id) {
            return refuse(
                codes::STS_TLS_0081,
                format!(
                    "the profile id \"{}\" is used twice in {PROFILES}.",
                    profile.id
                ),
            );
        }
        out.insert(profile.id.clone(), Arc::new(profile));
    }
    Ok(out)
}

/// `parseRules()`.
fn rules_of(
    raw: &str,
    profiles: &Profiles,
) -> Result<HashMap<Target, String>, Refusal> {
    let list = array_of(raw, RULES, codes::STS_TLS_0084)?;
    if list.len() > MAX_RULES {
        return refuse(
            codes::STS_TLS_0084,
            format!("{RULES} holds {} rules; at most {MAX_RULES}.", list.len()),
        );
    }
    let mut out = HashMap::new();
    for (i, one) in list.iter().enumerate() {
        let no = |why: String| {
            refuse(
                codes::STS_TLS_0084,
                format!("rule #{} in {RULES}{why}", i + 1),
            )
        };
        let Some(members) = one.as_object() else {
            return no(" is not an object of target and profile.".into());
        };
        let strange: Vec<&str> = members
            .keys()
            .map(String::as_str)
            .filter(|name| !["target", "profile"].contains(name))
            .collect();
        if !strange.is_empty() {
            return no(format!(
                " has a member a rule does not take: {}.",
                strange.join(", ")
            ));
        }
        let text =
            |name: &str| members.get(name).and_then(Json::as_str).unwrap_or("");
        let target = match Target::parse(text("target")) {
            Ok(target) => target,
            Err(why) => return no(format!(": {why}")),
        };
        let profile = text("profile");
        if !profiles.contains_key(profile) {
            return no(format!(
                " names the profile \"{profile}\", which is neither built in \
                 nor in {PROFILES}."
            ));
        }
        if out.insert(target, profile.to_string()).is_some() {
            return no(format!(
                " names a target an earlier rule names: \"{}\".",
                text("target")
            ));
        }
    }
    Ok(out)
}

/// The three settings, compiled: replaced whole, never changed.
#[derive(Debug)]
struct Table {
    profiles: Profiles,
    rules: HashMap<Target, String>,
    /// The prefix lengths the CIDR rules use, the longest first.
    lengths: Vec<u32>,
    default: String,
}

/// Where a connection is going.
#[derive(Debug, Clone, Default)]
pub struct Going<'a> {
    /// The name or address in the URL.
    pub host: &'a str,
    /// The address it is pinned to.
    pub address: Option<IpAddr>,
    pub port: u16,
    /// `None` for a protocol whose requests have no path.
    pub path: Option<&'a str>,
}

impl Table {
    fn compile(
        profiles: &str,
        rules: &str,
        default: &str,
        builds: &dyn Builds,
    ) -> Result<Table, Refusal> {
        let profiles = profiles_of(profiles, builds)?;
        let rules = rules_of(rules, &profiles)?;
        let default = match default.trim() {
            "" => AUTO,
            named => named,
        };
        if default != AUTO && !profiles.contains_key(default) {
            return refuse(
                codes::STS_TLS_0085,
                format!(
                    "{DEFAULT} names \"{default}\", which is neither auto, \
                     built in nor in {PROFILES}."
                ),
            );
        }
        // A CLIENT CERTIFICATE GOES WHERE A RULE NAMES THE SERVER: under a
        // domain, a CIDR or the default it would be shown to strangers.
        let broad = profiles.values().find(|profile| {
            !profile.certificate_file.is_empty()
                && (default == profile.id
                    || rules.iter().any(|(target, id)| {
                        *id == profile.id
                            && matches!(
                                target,
                                Target::Domain(_) | Target::Cidr { .. }
                            )
                    }))
        });
        if let Some(profile) = broad {
            return refuse(
                codes::STS_TLS_0088,
                format!(
                    "profile \"{}\" carries a client certificate and is the \
                     default or named by a domain suffix or a CIDR, so it \
                     would be sent to servers no rule names one by one. Name \
                     it only by exact hosts, addresses or URL prefixes.",
                    profile.id
                ),
            );
        }
        let mut lengths: Vec<u32> = rules
            .keys()
            .filter_map(|target| match target {
                Target::Cidr { length, .. } => Some(*length),
                _ => None,
            })
            .collect();
        lengths.sort_unstable_by(|a, b| b.cmp(a));
        lengths.dedup();
        Ok(Table {
            profiles,
            rules,
            lengths,
            default: default.to_string(),
        })
    }

    /// `resolve()`, for a target a rule names.
    fn rule_for(&self, going: &Going<'_>) -> Option<&String> {
        if self.rules.is_empty() {
            return None;
        }
        let literal = address_of(going.host);
        let name = match literal {
            Some(_) => None,
            None => ascii_name(going.host),
        };
        let origin = Url::parse(&match literal {
            Some(IpAddr::V6(six)) => format!("https://[{six}]:{}", going.port),
            Some(four) => format!("https://{four}:{}", going.port),
            None => {
                let host = name.as_deref().unwrap_or(going.host);
                format!("https://{host}:{}", going.port)
            }
        })
        .map(|url| url.origin().ascii_serialization())
        .unwrap_or_default();
        let path = going.path.map(normal_path);
        let by_url = self
            .rules
            .iter()
            .filter_map(|(target, id)| match target {
                Target::Url {
                    origin: own,
                    path: rule,
                } if *own == origin
                    && path
                        .as_deref()
                        .map_or(rule == "/", |path| under_path(rule, path)) =>
                {
                    Some((rule.len(), id))
                }
                _ => None,
            })
            .max_by_key(|(length, _)| *length)
            .map(|(_, id)| id);
        if by_url.is_some() {
            return by_url;
        }
        if let Some(id) = name
            .as_ref()
            .and_then(|name| self.rules.get(&Target::Name(name.clone())))
        {
            return Some(id);
        }
        let address = literal.or(going.address.map(mapped));
        if let Some(id) = address
            .and_then(|address| self.rules.get(&Target::Address(address)))
        {
            return Some(id);
        }
        if let Some(name) = &name {
            // Every suffix of the name, the longest first.
            for (at, _) in name.match_indices('.') {
                let suffix = Target::Domain(name[at..].to_string());
                if let Some(id) = self.rules.get(&suffix) {
                    return Some(id);
                }
            }
        }
        let address = address?;
        let width = if address.is_ipv4() { 32 } else { 128 };
        self.lengths
            .iter()
            .filter(|length| **length <= width)
            .find_map(|length| {
                self.rules.get(&Target::Cidr {
                    network: network_of(address, *length),
                    length: *length,
                })
            })
    }
}

/// A compiled table and the settings' text it is of.
#[derive(Default)]
struct Held {
    good: Option<(String, Arc<Table>)>,
    /// The text that did not compile, said once.
    failed: String,
}

/// The profiles in force.
pub struct TlsProfiles {
    settings: Arc<Settings>,
    mode: Arc<Mode>,
    builds: Arc<dyn Builds>,
    held: Mutex<Held>,
}

impl TlsProfiles {
    // Hot path: a constructor.
    pub fn new(
        settings: Arc<Settings>,
        mode: Arc<Mode>,
        builds: Arc<dyn Builds>,
    ) -> TlsProfiles {
        TlsProfiles {
            settings,
            mode,
            builds,
            held: Mutex::new(Held::default()),
        }
    }

    /// `table()`: compiled once for each text of the settings. A stored text
    /// that does not compile leaves the last that did in force, and is said.
    fn table(&self) -> Result<Arc<Table>, String> {
        let read = |key| self.settings.process_value(key);
        let profiles = read(keys::OUTBOUND_TLS_PROFILES);
        let rules = read(keys::OUTBOUND_TLS_RULES);
        let default = read(keys::OUTBOUND_TLS_DEFAULT_PROFILE);
        let texts = [profiles.as_str(), rules.as_str(), default.as_str()];
        let signature = texts.join("\0");
        let mut held = locked(&self.held);
        if let Some((own, table)) = &held.good {
            if *own == signature || held.failed == signature {
                return Ok(table.clone());
            }
        }
        let builds = self.builds.as_ref();
        match Table::compile(texts[0], texts[1], texts[2], builds) {
            Ok(table) => {
                let table = Arc::new(table);
                held.good = Some((signature, table.clone()));
                held.failed.clear();
                Ok(table)
            }
            Err(refusal) => {
                tracing::error!(
                    "{}outbound TLS: the stored profiles, rules or default \
                     do not compile, so {}: {}",
                    tag(codes::STS_TLS_0087),
                    if held.good.is_some() {
                        "the table compiled before them stays in force"
                    } else {
                        "only the built-in profiles and auto are in force"
                    },
                    refusal.why
                );
                held.failed = signature;
                if let Some((_, table)) = &held.good {
                    return Ok(table.clone());
                }
                let table = Table::compile("", "", AUTO, builds)
                    .map(Arc::new)
                    .map_err(|refusal| refusal.why)?;
                held.good = Some((String::new(), table.clone()));
                Ok(table)
            }
        }
    }

    /// The profile a connection is made under, `auto` asked in the ambient
    /// realm.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn profile_for(
        &self,
        going: &Going<'_>,
    ) -> Result<Arc<Profile>, String> {
        let table = self.table()?;
        let id = match table.rule_for(going) {
            Some(id) => id.as_str(),
            None if table.default != AUTO => table.default.as_str(),
            None if self.mode.restricts_outbound_tls_suites() => FORWARD_SECRET,
            None => NODE_DEFAULT,
        };
        table
            .profiles
            .get(id)
            .cloned()
            .ok_or_else(|| format!("there is no outbound TLS profile {id}"))
    }
}

/// `writeRule()`: the three settings are judged together, whichever is
/// written, so no order of writes leaves them saying what does not compile.
pub struct ProfilesRule {
    pub settings: Arc<Settings>,
    pub builds: Arc<dyn Builds>,
}

impl WriteRule for ProfilesRule {
    #[tracing::instrument(level = "debug", skip(self, parsed))]
    fn problem(
        &self,
        key: &str,
        parsed: &SettingValue,
        in_realm: bool,
    ) -> Option<(String, ErrorCode)> {
        if in_realm || ![PROFILES, RULES, DEFAULT].contains(&key) {
            return None;
        }
        let read = |name: &str| {
            if name == key {
                parsed.as_str().to_string()
            } else {
                self.settings.beside(name).as_str().to_string()
            }
        };
        Table::compile(
            &read(PROFILES),
            &read(RULES),
            &read(DEFAULT),
            self.builds.as_ref(),
        )
        .err()
        .map(|refusal| (refusal.why, refusal.code))
    }
}
