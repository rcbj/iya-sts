// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE SPIFFE ID (`spiffe/spiffe_id.ts`): read by the specification's
//! grammar, which the model carries, and refused in a sentence naming what
//! is wrong. A trust domain is lower-case and is never folded to it: two
//! spellings are two identifiers.

use std::sync::LazyLock;

use regex::Regex;

use crate::js;
use crate::model;

/// `PREFIX`: the scheme and its separator.
pub const PREFIX: &str = "spiffe://";
/// The first path segment SPIRE keeps for itself.
pub const RESERVED_SEGMENT: &str = "spire";

struct Grammar {
    max_bytes: usize,
    max_trust_domain_bytes: usize,
    trust_domain: Option<Regex>,
    segment: Option<Regex>,
}

static GRAMMAR: LazyLock<Grammar> = LazyLock::new(|| {
    let g = model::grammar();
    let number = |name: &str| g[name].as_u64().unwrap_or(0) as usize;
    // `$` without `m` is the end of the text in both languages.
    let pattern = |name: &str| Regex::new(g[name].as_str()?).ok();
    Grammar {
        max_bytes: number("maxBytes"),
        max_trust_domain_bytes: number("maxTrustDomainBytes"),
        trust_domain: pattern("trustDomainPattern"),
        segment: pattern("pathSegmentPattern"),
    }
});

fn matches(pattern: &Option<Regex>, text: &str) -> bool {
    // A grammar that did not compile admits nothing.
    pattern.as_ref().is_some_and(|p| p.is_match(text))
}

/// A SPIFFE ID that read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpiffeId {
    /// The whole id, its scheme in lower case.
    pub id: String,
    pub trust_domain: String,
    /// '' or a path beginning with `/`.
    pub path: String,
    pub segments: Vec<String>,
}

/// `spire.api.types.SPIFFEID`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProtoId {
    pub trust_domain: String,
    pub path: String,
}

impl SpiffeId {
    /// `spiffeId.parse(value)`: the id, or why it is not one.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn parse(text: &str) -> Result<SpiffeId, String> {
        if text.is_empty() {
            return Err("A SPIFFE ID is required and none was given.".into());
        }
        if text.len() > GRAMMAR.max_bytes {
            return Err(format!(
                "A SPIFFE ID may be at most {} bytes; this one is {}.",
                GRAMMAR.max_bytes,
                text.len()
            ));
        }
        let rest = match text.get(..PREFIX.len()) {
            Some(head) if head.eq_ignore_ascii_case(PREFIX) => {
                &text[PREFIX.len()..]
            }
            _ => {
                return Err(format!(
                    "A SPIFFE ID begins with {PREFIX}; this one begins with \
                     {}.",
                    js::slice(text, 0, 16)
                ))
            }
        };
        let (authority, path) =
            rest.split_at(rest.find('/').unwrap_or(rest.len()));
        Self::check_authority(authority)?;
        Ok(SpiffeId {
            id: format!("{PREFIX}{authority}{path}"),
            trust_domain: authority.to_string(),
            path: path.to_string(),
            segments: Self::segments(path)?,
        })
    }

    fn check_authority(authority: &str) -> Result<(), String> {
        if authority.is_empty() {
            return Err(format!(
                "A SPIFFE ID names a trust domain between {PREFIX} and the \
                 first /; this one names none."
            ));
        }
        if authority.contains('@') {
            return Err(
                "A SPIFFE ID carries no userinfo; the trust domain is \
                        the whole authority."
                    .into(),
            );
        }
        if authority.contains(':') {
            return Err("A SPIFFE ID carries no port; the trust domain is \
                        the whole authority."
                .into());
        }
        if authority.len() > GRAMMAR.max_trust_domain_bytes {
            return Err(format!(
                "A trust domain name may be at most {} bytes; this one is \
                 {}.",
                GRAMMAR.max_trust_domain_bytes,
                authority.len()
            ));
        }
        if matches(&GRAMMAR.trust_domain, authority) {
            return Ok(());
        }
        Err(if authority.contains(|c: char| c.is_ascii_uppercase()) {
            format!(
                "A trust domain name is lower-case: {authority} is not a \
                 valid trust domain, and it is not another spelling of {} \
                 either — they are different identifiers.",
                authority.to_lowercase()
            )
        } else {
            format!(
                "A trust domain name holds only lower-case letters, digits, \
                 dots, dashes and underscores; this one is {authority}."
            )
        })
    }

    fn segments(path: &str) -> Result<Vec<String>, String> {
        if path.contains(['?', '#']) {
            return Err("A SPIFFE ID carries no query and no fragment.".into());
        }
        if path.contains('%') {
            return Err("A SPIFFE ID path is not percent-encoded; % is not a \
                        permitted character."
                .into());
        }
        let mut out = Vec::new();
        for segment in path.split('/').skip(1) {
            if segment.is_empty() {
                return Err("A SPIFFE ID path has no empty segment, so no \
                            trailing slash and no //."
                    .into());
            }
            if segment == "." || segment == ".." {
                return Err("A SPIFFE ID path has no relative segment: . and \
                            .. are not permitted."
                    .into());
            }
            if !matches(&GRAMMAR.segment, segment) {
                return Err(format!(
                    "A SPIFFE ID path segment holds only letters, digits, \
                     dots, dashes and underscores; this one is {segment}."
                ));
            }
            out.push(segment.to_string());
        }
        Ok(out)
    }

    /// `spiffeId.make(trustDomain, path)`: an id from its two halves.
    #[tracing::instrument(level = "debug")]
    pub fn make(trust_domain: &str, path: &str) -> Result<SpiffeId, String> {
        let domain = js::trim(trust_domain);
        let tail = js::trim(path);
        let slash = if tail.is_empty() || tail.starts_with('/') {
            ""
        } else {
            "/"
        };
        Self::parse(&format!("{PREFIX}{domain}{slash}{tail}")).map_err(|why| {
            format!(
                "Cannot build a SPIFFE ID from trust domain \"{domain}\" and \
                 path \"{path}\": {why}"
            )
        })
    }

    /// `spiffeId.serverId(trustDomain)`.
    #[tracing::instrument(level = "debug")]
    pub fn server(trust_domain: &str) -> Result<SpiffeId, String> {
        Self::make(trust_domain, "/spire/server")
    }

    /// `spiffeId.agentId(trustDomain, attestor, suffix)`.
    #[tracing::instrument(level = "debug")]
    pub fn agent(
        trust_domain: &str,
        attestor: &str,
        suffix: &str,
    ) -> Result<SpiffeId, String> {
        let or = |text: &str, other: &str| match js::trim(text) {
            "" => other.to_string(),
            some => some.to_string(),
        };
        Self::make(
            trust_domain,
            &format!(
                "/spire/agent/{}/{}",
                or(attestor, "unknown"),
                or(suffix, "unnamed")
            ),
        )
    }

    /// `spiffeId.isReservedPath()`: under `/spire`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn is_reserved(&self) -> bool {
        self.segments.first().is_some_and(|s| s == RESERVED_SEGMENT)
    }

    /// `spiffeId.isAgentId()`: `/spire/agent/` and at least one segment.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn is_agent(&self) -> bool {
        self.is_reserved()
            && self.segments.len() >= 3
            && self.segments[1] == "agent"
    }

    /// `spiffeId.isServerId()`: `/spire/server` exactly.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn is_server(&self) -> bool {
        self.is_reserved()
            && self.segments.len() == 2
            && self.segments[1] == "server"
    }

    /// `spiffeId.isMemberOf()`: in this trust domain.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn is_member_of(&self, trust_domain: &str) -> bool {
        self.trust_domain == js::trim(trust_domain).to_lowercase()
    }

    /// `spiffeId.toProto()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn to_proto(&self) -> ProtoId {
        ProtoId {
            trust_domain: self.trust_domain.clone(),
            path: self.path.clone(),
        }
    }

    /// `spiffeId.fromProto()`: the id a message names, `None` when it names
    /// none or none that reads. A client that wrote the whole id in
    /// `trust_domain` is read by its trust domain.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn from_proto(message: &ProtoId) -> Option<SpiffeId> {
        let domain = js::trim(&message.trust_domain);
        let bare = match domain.get(..PREFIX.len()) {
            Some(head) if head.eq_ignore_ascii_case(PREFIX) => {
                domain[PREFIX.len()..].split('/').next().unwrap_or("")
            }
            _ => domain,
        };
        if domain.is_empty() {
            return None;
        }
        let path = &message.path;
        let slash = if path.is_empty() || path.starts_with('/') {
            ""
        } else {
            "/"
        };
        Self::parse(&format!("{PREFIX}{bare}{slash}{path}")).ok()
    }
}

/// `spiffeId.trustDomainId(trustDomain)`: the id of a trust domain itself,
/// written and not checked, as Node writes it.
#[tracing::instrument(level = "debug")]
pub fn trust_domain_id(trust_domain: &str) -> String {
    format!("{PREFIX}{}", js::trim(trust_domain).to_lowercase())
}
