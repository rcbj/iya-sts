// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE TRANSPORT POLICY OF AN OUTBOUND REQUEST (`common/outbound_tls.ts`):
//! whether it may be plain http, whether whoever answers is verified, and
//! against which anchors.
//!
//! Each family has a switch and three settings. The switch is the family's
//! own: `federation.outbound` stops what goes to a partner and no event
//! pushed to a receiver, as in Node, where each requester asks for itself.
//! Plain http is development's, except to a
//! loopback address where the family's own specification names one.
//! Verification is skipped in development only; product ignores the switch
//! and says so once. A truststore or CA file that cannot be read refuses the
//! request: it is never read as "no file named".

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::mode::Mode;
use sts_core::settings::Settings;

use crate::locked;
use crate::rules::Rules;
use crate::truststores::Truststores;
use crate::{Fault, Refused};

const OUTBOUND: &str = "tls-server-outbound";

/// The requests that share a switch, three settings and a use case.
#[derive(Debug)]
pub struct Family {
    /// What is sent, as a sentence says it.
    pub what: &'static str,
    /// The setting that, off, stops every one of them.
    pub sends: &'static str,
    /// Empty where plain http is never dialled.
    pub allow_http: &'static str,
    /// Empty where the certificate is verified in every mode.
    pub skip_verification: &'static str,
    /// The truststore use case, whose unassigned default is the runtime's
    /// store and the family's CA file.
    pub use_case: &'static str,
    /// RFC 9635 section 2.5.2.1 alone names loopback.
    pub loopback_http: bool,
    pub http_refused: ErrorCode,
    pub skip_ignored: ErrorCode,
}

pub static FEDERATION: Family = Family {
    what: "a federation back-channel request",
    sends: "federation.outbound",
    allow_http: "federation.outboundAllowHttp",
    skip_verification: "federation.outboundSkipTlsVerification",
    use_case: "outbound-federation",
    loopback_http: false,
    http_refused: codes::STS_FED_0112,
    skip_ignored: codes::STS_FED_0113,
};

pub static SSF: Family = Family {
    what: "an SSF push delivery",
    sends: "ssf.pushDelivery",
    allow_http: "ssf.pushAllowHttp",
    skip_verification: "ssf.pushSkipTlsVerification",
    use_case: "outbound-ssf",
    loopback_http: false,
    http_refused: codes::STS_SSF_0108,
    skip_ignored: codes::STS_SSF_0109,
};

// `gnap_http.ts` asks `gnap.pushFinish` itself, and `outboundAllowed()` of
// the federation module after it.
pub static GNAP: Family = Family {
    what: "a GNAP push interaction finish",
    sends: "federation.outbound",
    allow_http: "gnap.pushAllowHttp",
    skip_verification: "gnap.pushSkipTlsVerification",
    use_case: "outbound-gnap",
    loopback_http: true,
    http_refused: codes::STS_GNAP_0103,
    skip_ignored: codes::STS_GNAP_0720,
};

pub static AUDIT: Family = Family {
    what: "an audit export",
    sends: "auditExport.enabled",
    allow_http: "auditExport.allowHttp",
    skip_verification: "auditExport.skipTlsVerification",
    use_case: "outbound-audit",
    loopback_http: false,
    http_refused: codes::STS_AUDIT_0005,
    skip_ignored: codes::STS_AUDIT_0012,
};

/// The external AuthZEN PDP: the federation family's switches, and a use
/// case of its own.
pub static AUTHZEN_PDP: Family = Family {
    what: "a question to the external AuthZEN PDP",
    sends: "federation.outbound",
    allow_http: "",
    skip_verification: "federation.outboundSkipTlsVerification",
    use_case: "outbound-authzen-pdp",
    loopback_http: false,
    http_refused: codes::STS_FED_0112,
    skip_ignored: codes::STS_FED_0113,
};

// `xacml/xacml_pep_http.ts`, whose two switches were retired.
pub static PEP_NUDGE: Family = Family {
    what: "an XACML PEP nudge",
    sends: "xacml.pepNotify",
    allow_http: "",
    skip_verification: "",
    use_case: "outbound-xacml-pep",
    loopback_http: false,
    http_refused: codes::STS_XACML_0259,
    skip_ignored: codes::STS_XACML_0258,
};

/// What a server's certificate is verified against.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Anchors {
    /// The root store the runtime ships, beside `pems`.
    pub system: bool,
    pub pems: Vec<String>,
}

/// Why plain http is not dialled: a code where the MODE refused it, none
/// where the setting is off and the refusal is the caller's own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRefused {
    pub code: Option<ErrorCode>,
    pub why: String,
}

/// `isLoopbackHost()`.
// Hot path: asked of a host about to be dialled.
pub fn is_loopback_host(host: &str) -> bool {
    let host = host.trim_matches(['[', ']']).to_lowercase();
    host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

/// `httpVerdict()`, of a realm's settings and mode.
#[tracing::instrument(level = "debug", skip_all, fields(host))]
pub fn plain_http(
    settings: &Settings,
    mode: &Mode,
    family: &Family,
    host: &str,
) -> Result<(), HttpRefused> {
    if family.allow_http.is_empty() {
        return Err(HttpRefused {
            code: Some(family.http_refused),
            why: format!(
                "it is an http:// URL, and {} goes over https only",
                family.what
            ),
        });
    }
    if !settings.value_of(family.allow_http).as_bool() {
        return Err(HttpRefused {
            code: None,
            why: format!(
                "it is an http:// URL and {} is off",
                family.allow_http
            ),
        });
    }
    if mode.dials_plain_http_outbound()
        || (family.loopback_http && is_loopback_host(host))
    {
        return Ok(());
    }
    Err(HttpRefused {
        code: Some(family.http_refused),
        why: format!(
            "it is an http:// URL, and this realm is in product mode \
             (global.mode=product), where {} goes over https{} whatever \
             {} says",
            family.what,
            if family.loopback_http {
                " unless it is to a loopback address"
            } else {
                " only"
            },
            family.allow_http
        ),
    })
}

/// `federation_http.urlProblem()`: why the federation door would not dial
/// an address, '' where it would. Asked when the address is registered, so
/// that whoever registers it is told and not the dead-letter queue.
#[tracing::instrument(level = "debug", skip(settings, mode))]
pub fn federation_url_problem(
    settings: &Settings,
    mode: &Mode,
    url: &str,
) -> String {
    let text = url.trim();
    if text.is_empty() {
        return "there is no URL configured for it".into();
    }
    let parsed = match url::Url::parse(text) {
        Ok(parsed) => parsed,
        Err(e) => {
            tracing::debug!("Caught in federation_url_problem(): {e}");
            return format!("\"{text}\" is not a URL (Invalid URL)");
        }
    };
    match parsed.scheme() {
        "https" => String::new(),
        "http" => {
            let host = parsed.host_str().unwrap_or_default();
            match plain_http(settings, mode, &FEDERATION, host) {
                Ok(()) => String::new(),
                Err(refused) => format!(
                    "{}. A client secret and an authorization code travel on \
                     this kind of request",
                    refused.why
                ),
            }
        }
        other => format!(
            "its scheme is \"{other}\", and only https (or http, with \
             federation.outboundAllowHttp on, in development mode) is dialled"
        ),
    }
}

/// The policy, as the ambient realm has it.
pub struct Policy {
    settings: Arc<Settings>,
    mode: Arc<Mode>,
    rules: Arc<Rules>,
    truststores: Arc<Truststores>,
    /// The switches product ignores, each said once.
    announced: Mutex<BTreeSet<&'static str>>,
}

impl Policy {
    // Hot path: a constructor.
    pub fn new(rules: Arc<Rules>, truststores: Arc<Truststores>) -> Policy {
        Policy {
            settings: rules.settings.clone(),
            mode: rules.mode.clone(),
            rules,
            truststores,
            announced: Mutex::new(BTreeSet::new()),
        }
    }

    /// Whether the family sends anything at all.
    #[tracing::instrument(level = "debug", skip_all, fields(what = family.what))]
    pub fn sends(&self, family: &Family) -> Result<(), String> {
        if self.settings.value_of(family.sends).as_bool() {
            return Ok(());
        }
        Err(format!(
            "outbound requests are turned off ({})",
            family.sends
        ))
    }

    /// `httpVerdict()`: whether an `http://` address may be dialled.
    #[tracing::instrument(level = "debug", skip_all, fields(host))]
    pub fn plain_http(
        &self,
        family: &Family,
        host: &str,
    ) -> Result<(), HttpRefused> {
        plain_http(&self.settings, &self.mode, family, host)
    }

    /// `skipsVerification()`: the setting on, and the mode allowing it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn skips_verification(&self, family: &Family) -> bool {
        let key = family.skip_verification;
        if key.is_empty() || !self.settings.value_of(key).as_bool() {
            return false;
        }
        if self.mode.skips_outbound_tls_verification() {
            return true;
        }
        if locked(&self.announced).insert(key) {
            tracing::warn!(
                "{}outbound: {key} is on and is IGNORED, because this realm \
                 is in product mode (global.mode=product): {} verifies the \
                 certificate of whoever answers. Name a private CA in the \
                 family's CA file setting instead. Said once per process.",
                tag(family.skip_ignored),
                family.what
            );
        }
        false
    }

    /// `optionsFor()`: what a use case verifies a server with, an entry's
    /// own CA certificates among them.
    #[tracing::instrument(level = "debug", skip(self, extra))]
    pub fn anchors(
        &self,
        use_case: &str,
        extra: &[String],
    ) -> Result<Anchors, Refused> {
        let unreadable =
            |fault: Fault| Refused::new(codes::STS_CORE_0104, fault.why);
        let got = self
            .truststores
            .ca_for(use_case, None, extra)
            .map_err(unreadable)?;
        if let Some(problem) = got.problems.first() {
            return Err(Refused::new(
                codes::STS_CORE_0104,
                problem.why.clone(),
            ));
        }
        let system =
            got.default_only || got.names.iter().any(|name| name == "system");
        let mut pems = got.pems;
        // An operator names a private authority once (#1360): the realm's
        // signer truststore is beside the runtime's own store wherever that
        // store is what the use case trusts.
        if system && self.rules.applies(OUTBOUND, None) {
            pems.extend(
                self.truststores
                    .signers()
                    .pems_for(None, OUTBOUND)
                    .map_err(unreadable)?,
            );
        }
        Ok(Anchors { system, pems })
    }

    /// The certificates of a truststore an outbound TLS profile names, which
    /// is the default realm's: a profile is the process's.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn named_anchors(&self, name: &str) -> Result<Vec<String>, String> {
        let default = sts_core::realm::DEFAULT_ID;
        let pems = self
            .truststores
            .pems_of(Some(default), name)
            .map_err(|fault| fault.why)??;
        if pems.is_empty() {
            return Err(format!(
                "the truststore \"{name}\" holds no certificate"
            ));
        }
        Ok(pems)
    }

    /// `pki.acceptedSignatureAlgorithms`, as the path rules take it.
    // Hot path: asked of every TLS connection dialled.
    pub fn accepted_algorithms(&self) -> Vec<String> {
        self.rules.accepted_algorithms()
    }
}
