// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `GET /admin-api/tls-connection`: what this service saw of the request
//! that asked (`tls_server.js`'s `connectionView()`, #597): its TLS
//! connection, its client certificate, and its forwarding headers with
//! what was believed of them. It changes nothing.
//!
//! What the runtime's certificate trust says of the certificate comes
//! through [`ConnectionReads`]; the rest is the request's own.

use std::future::Future;
use std::pin::Pin;

use axum::http::{Extensions, HeaderMap};
use serde_json::{json, Value as Json};
use sts_core::mode::Mode;
use sts_core::settings::Settings;
use sts_http::client_address::{AddressRules, Peer, Unbelieved};
use sts_tls::ConnectionFacts;

/// What a connection's client certificate came to.
#[derive(Debug, Clone, Default)]
pub struct Presented {
    /// `describeCertificate()`.
    pub certificate: Json,
    /// RFC 8705's `x5t#S256`.
    pub thumbprint: String,
    /// What the identity gate made of it, or null.
    pub identity: Json,
    /// The revocation verdict and its three words, or null.
    pub revocation: Json,
    pub revocation_status: Json,
    pub refused_on_revocation: bool,
}

/// The runtime's certificate trust, asked about a connection.
pub trait ConnectionReads: Send + Sync {
    /// `None` where the connection presented no certificate.
    fn presented(
        &self,
        connection: ConnectionFacts,
    ) -> Pin<Box<dyn Future<Output = Option<Presented>> + Send + '_>>;
}

/// A runtime with no certificate trust: nothing is said of a certificate.
pub struct NoConnections;

impl ConnectionReads for NoConnections {
    fn presented(
        &self,
        _connection: ConnectionFacts,
    ) -> Pin<Box<dyn Future<Output = Option<Presented>> + Send + '_>> {
        Box::pin(async { None })
    }
}

const FORWARDING: [(&str, &str); 5] = [
    (
        "x-forwarded-proto",
        "The scheme the CLIENT used. Believed when global.trustProxy is on, \
         and then it decides whether every URL this service publishes says \
         http or https.",
    ),
    (
        "x-forwarded-host",
        "The host the CLIENT used. Believed when global.trustProxy is on, \
         and then it is the authority in every published URL and in the \
         issuer of every token.",
    ),
    (
        "x-forwarded-port",
        "READ BY NOTHING HERE. The port is taken from x-forwarded-host, \
         which carries one where it matters — two sources for one value is \
         two values that will eventually disagree.",
    ),
    (
        "x-forwarded-for",
        "The client's address. Read by the rate limiter's address bucket and \
         nothing else, and only with global.trustProxy on — from any peer \
         while global.trustedProxies is empty, and otherwise only from a \
         peer in those ranges, taking the right-most hop that is not one of \
         them (common/client_address.js). The audit log deliberately records \
         the CHANNEL rather than an address: on a service reached over a \
         compose bridge an address is a fact about docker.",
    ),
    (
        "forwarded",
        "RFC 7239's single-header form. NOT PARSED — this service reads the \
         X- forms only, which is what every proxy in front of it emits as \
         well.",
    ),
];

const SENSITIVE: [(&str, &str); 6] = [
    (
        "x-client-cert",
        "A client certificate forwarded by a proxy that terminated mTLS.",
    ),
    (
        "x-forwarded-client-cert",
        "The same thing, as Envoy and Istio spell it.",
    ),
    ("x-ssl-client-cert", "The same thing, as nginx spells it."),
    (
        "x-ssl-client-verify",
        "A proxy's verdict on the certificate it verified.",
    ),
    (
        "x-ssl-client-s-dn",
        "The subject DN of a certificate a proxy verified.",
    ),
    (
        "x-amzn-mtls-clientcert",
        "The same thing, as an AWS load balancer spells it.",
    ),
];

const PRESENTED: &str = "What this connection carried. Verified means a \
    chain to an anchor in the client truststore (/admin/tls/trust); what a \
    verified certificate is worth is decided where it is used — a sign-on \
    session at GET /tls/sign-in, RFC 8705 at the token endpoint, /xacml, \
    /scim/v2. Nothing here started a session.";
const NOT_PRESENTED: &str = "No client certificate arrived on this \
    connection. The main port asks every connection for one and requires \
    none, so presenting one is the client's own doing.";
const PROXY_OFF: &str = "global.trustProxy is OFF, so the forwarding headers \
    below are IGNORED and this service describes the connection it can see. \
    If a proxy is terminating TLS in front of it, the metadata is publishing \
    the wrong URLs and every DPoP proof is being refused for naming the real \
    endpoint — turn the setting on.";
const PEER_UNKNOWN: &str = "global.trustProxy is ON, but this request's peer \
    is not in global.trustedProxies, so its forwarding headers were IGNORED: \
    a caller that reached the node directly cannot choose this service's URL \
    or its own address.";
const HEADERS_NOTE: &str = "THIS SERVICE READS NONE OF THESE, in either \
    mode. A certificate in a header is a certificate anybody can write, so \
    believing one would let any client claim any identity — and RFC 8705 \
    binding here reads the certificate off the TLS handshake itself. A proxy \
    that terminates mTLS in front of this service therefore cannot pass the \
    certificate through, which is a real limitation rather than an \
    oversight: the alternative is trusting a header.";
const SANITIZE: &str = "RFC 9700 section 2.6: a reverse proxy MUST strip \
    these headers from what a CLIENT sent before setting its own, or a \
    client can reach past it by setting them itself. That is the proxy's job \
    and this service cannot do it — what it can do is not believe them \
    unless told to, which is what the settings above are.";

fn seen(
    headers: &HeaderMap,
    taken: Option<&Unbelieved>,
    rows: &[(&str, &str)],
) -> Vec<Json> {
    rows.iter()
        .map(|(name, what)| {
            let value = headers
                .get(*name)
                .or_else(|| taken.and_then(|t| t.0.get(*name)))
                .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned());
            json!({ "header": name, "present": value.is_some(),
                    "value": value, "what": what })
        })
        .collect()
}

/// The request, as the view reads it.
pub struct Seen<'a> {
    pub headers: &'a HeaderMap,
    pub extensions: &'a Extensions,
    pub over_tls: bool,
    /// The base every issuer and endpoint is built from.
    pub base: &'a str,
}

/// `connectionView(req)`.
#[tracing::instrument(level = "debug", skip_all)]
pub async fn view(
    settings: &Settings,
    mode: &Mode,
    reads: &dyn ConnectionReads,
    request: Seen<'_>,
) -> Json {
    let Seen {
        headers,
        extensions,
        over_tls,
        base,
    } = request;
    let rules = AddressRules::of(settings, mode);
    let peer = extensions.get::<Peer>();
    let facts = extensions.get::<ConnectionFacts>().cloned();
    let tls = facts.as_ref().and_then(|f| f.tls.clone());
    let presented = match facts {
        Some(f) => reads.presented(f).await,
        None => None,
    };
    let said = |v: &str| (!v.is_empty()).then(|| v.to_string());
    let handshake =
        presented.is_some() && tls.as_ref().is_some_and(|t| t.authorized);
    let refused = presented.as_ref().is_some_and(|p| p.refused_on_revocation);
    let there = presented.is_some();
    let error = tls.as_ref().and_then(|t| t.authorization_error.clone());
    let cert = presented.unwrap_or_default();
    let taken = extensions.get::<Unbelieved>();
    let believed = rules.forwarded_believed(peer);
    let sensitive = seen(headers, taken, &SENSITIVE);
    let arrived: Vec<Json> = sensitive
        .iter()
        .filter(|row| row["present"] == json!(true))
        .map(|row| row["header"].clone())
        .collect();
    let means = if !rules.trust_proxy {
        PROXY_OFF.to_string()
    } else if believed {
        format!(
            "global.trustProxy is ON and this request came from a peer it \
             believes ({}), so X-Forwarded-Proto and X-Forwarded-Host decide \
             what this service thinks its own URLs are, and X-Forwarded-For \
             its idea of the client's address. That is correct behind a \
             reverse proxy and unsafe without one.",
            if rules.trusted_proxies.is_empty() {
                "global.trustedProxies is empty, so ANY peer"
            } else {
                "one of global.trustedProxies"
            }
        )
    } else {
        PEER_UNKNOWN.to_string()
    };
    let note = if arrived.is_empty() {
        HEADERS_NOTE.to_string()
    } else {
        format!(
            "{HEADERS_NOTE} This request carried {} of them and they were \
             ignored.",
            arrived.len()
        )
    };
    let host = headers.get("host").and_then(|h| h.to_str().ok());
    json!({
        "generatedAt":
            sts_core::time::iso_now(),
        "connection": {
            "https": over_tls,
            "encrypted": tls.is_some(),
            "protocol": tls.as_ref().and_then(|t| said(&t.version)),
            "cipher": tls.as_ref().and_then(|t| said(&t.cipher)),
            "keyExchange": tls.as_ref().map(|t| {
                let mut out = sts_tls::key_exchange::negotiated(t.group);
                out["protocol"] = json!(said(&t.version));
                out
            }),
            "peerAddress": rules.peer_address(peer),
            "clientAddress": rules.client_address(peer, headers),
        },
        "clientCertificate": {
            "presented": there,
            "verified": handshake && !refused,
            "handshakeVerified": handshake,
            "authorizationError": error.filter(|_| there),
            "certificate": cert.certificate,
            "thumbprint": said(&cert.thumbprint),
            "identity": cert.identity,
            "revocation": cert.revocation,
            "revocationStatus": cert.revocation_status,
            "signIn": "/tls/sign-in",
            "note": if there { PRESENTED } else { NOT_PRESENTED },
        },
        "forwarded": {
            "trustProxy": rules.trust_proxy,
            "trustedProxies": rules.trusted_proxies,
            "rangesConfigured": rules.trusted_proxies.len(),
            "rangesUsable": rules.usable_ranges(),
            "peerIsTrustedProxy": rules.peer_is_trusted_proxy(peer),
            "believed": believed,
            "socket": {
                "scheme": if over_tls { "https" } else { "http" },
                "host": host.unwrap_or(""),
                "encrypted": over_tls,
            },
            "effectiveBaseUrl": base,
            "whatItMeans": means,
            "forwarding": seen(headers, taken, &FORWARDING),
            "clientCertificateHeaders": {
                "readByThisService": false,
                "seen": arrived,
                "note": note,
                "headers": sensitive,
            },
            "proxyMustSanitize": SANITIZE,
        },
    })
}
