// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE FAMILIES' OWN OPERATIONS (rule 7): the certificate authority's and
//! the three enrollment protocols' acts on `/admin-api` —
//! `admin-ui/pki_admin.ts`'s `pkiAction()`, and `acme_console.ts`,
//! `est_console.ts` and `scep_console.ts`'s `*Action()` — answered by the
//! families' own crates (`sts-pki`, `sts-enroll`), which the composition
//! root holds once the store is open. This crate routes them
//! ([`crate::routing`]) and holds the answers to the model; the port
//! answers them, `None` before the families exist.

use serde_json::Value as Json;

use std::future::Future;
use std::pin::Pin;

use crate::gate::Caller;
use crate::request::Query;
use crate::setup::Answered;

/// One family operation, as the router hands it on.
pub struct Asked<'a> {
    /// The operationId (`createAcmeEab`), or '' for an action nobody
    /// defined on the family's `:action` route.
    pub operation_id: &'a str,
    /// The `:action` route's family: `pki`, `acme`, `est`, `scep`, `scim`,
    /// `spiffe`, or `oid4vc` with the resource it has more than one of.
    pub family: &'a str,
    /// The path, its realm's segment off: what tells a family's several
    /// `:action` routes apart where `operation_id` is ''.
    pub path: &'a str,
    /// The action the path names (`create-eab`), or '' for a read.
    pub action: &'a str,
    pub query: &'a Query,
    pub body: &'a Json,
    pub caller: Option<&'a Caller>,
    /// The request's base URL, the ambient realm's prefix included.
    pub base: &'a str,
    /// The setup operations, for a view's settings block
    /// (`adminViews.settingsBlockOf()`); `None` where a caller has none.
    pub setup: Option<&'a crate::setup::Setup<'a>>,
}

/// A file sent as a request's body, which no parser has read
/// (`risk/upload`). The request was admitted; the fields are its query.
pub struct Upload {
    pub content_type: String,
    /// What the request declares; `None` for nothing.
    pub length: Option<u64>,
    pub query: Query,
    pub caller: Option<Box<Caller>>,
    pub file: axum::body::Body,
}

/// The answer to a file, and whether the connection ends with it: the file
/// may still be arriving, and nobody reads it any more.
pub struct Received {
    pub answered: Answered,
    pub close: bool,
}

pub type Receiving = Pin<Box<dyn Future<Output = Received> + Send>>;

/// What answers them.
pub trait FamilyPorts: Send + Sync {
    /// The answer, or `None` while the families do not exist.
    fn answer(&self, asked: &Asked<'_>) -> Option<Answered> {
        let _ = asked;
        None
    }

    /// Takes a file in, or `None` where nobody does.
    fn receive(&self, upload: Upload) -> Option<Receiving> {
        drop(upload);
        None
    }
}

/// A process with no family.
pub struct NoFamilies;

impl FamilyPorts for NoFamilies {}

/// Whether an act of the family runs whole on a crypto thread. Shared
/// Signals' do not: an act there signs on the crypto pool itself and waits
/// for a push, and would hold the thread its own signature needs. Nor do
/// SAML's, which wait for a service provider's metadata, and what writes as
/// they do, or federation's or the attribute sources', which dial a partner
/// or a database; or those on a person's DIDs, which fetch the document of
/// one; or a decision of an access request, which signs the approval on that
/// pool.
#[tracing::instrument(level = "debug")]
pub fn acts_on_crypto(family: &str) -> bool {
    !matches!(
        family,
        "ssf"
            | "caep"
            | "risc"
            | "signals"
            | "oidfed"
            | "saml2"
            | "saml11"
            | "wsfed"
            | "wstrust-decryption-key"
            | "devices"
            | "device-compliance"
            | "federation"
            | "oid4vc/person-dids"
            | "risk"
            | "authzen-requests"
            | "uma"
            | "attribute-sources"
    )
}

/// The family an operation's path names.
#[tracing::instrument(level = "debug")]
pub fn family_of(path: &str) -> &'static str {
    let under = path.strip_prefix("/admin-api/").unwrap_or("");
    // Three acts on an application that are the security token service's.
    if matches!(
        under,
        "applications/issue-wstrust-decryption-key"
            | "applications/upload-wstrust-decryption-key"
            | "applications/remove-wstrust-decryption-key"
    ) {
        return "wstrust-decryption-key";
    }
    // Two acts of the users' and the applications' routes that are the
    // certificate authority's work.
    match under {
        "users/answer-ciba-request"
        | "users/begin-passkey-enrolment"
        | "users/finish-passkey-enrolment"
        | "users/import-u2f-key" => return "person-doors",
        "applications/issue-software-statement"
        | "applications/revoke-registration" => return "registrations",
        "users/issue-signing-certificate"
        | "users/revoke-signing-certificate"
        | "applications/issue-signing-certificate"
        | "applications/revoke-signing-certificate"
        | "users/issue-tls-client-certificate"
        | "users/revoke-tls-client-certificate"
        | "applications/issue-tls-client-certificate"
        | "applications/revoke-tls-client-certificate" => {
            return "signing-certificates";
        }
        // Two acts on a person that are federation's, and its picture, which
        // is an operation of the console's own.
        "users/federation-link"
        | "users/federation-unlink"
        | "console/federation/map" => {
            return "federation";
        }
        // A person's devices, on the users' routes.
        "users/devices" | "users/remove-device" => return "devices",
        "users/verifications"
        | "users/record-verification"
        | "users/remove-verification" => return "identity-verifications",
        "users/certificates"
        | "users/add-certificate"
        | "users/remove-certificate"
        | "applications/add-certificate"
        | "applications/remove-certificate" => {
            return "stored-certificates";
        }
        // A person's own DIDs and the subjects their wallets proved.
        "users/self-issued-subjects"
        | "users/published-dids"
        | "users/enrol-self-issued-subject"
        | "users/remove-self-issued-subject"
        | "users/set-preferred-self-issued-subject"
        | "users/deactivate-published-did" => return "oid4vc/person-dids",
        "ldap/peps" => return "xacml",
        // Where people signed in from is counted by risk scoring.
        "geolocation" => return "risk",
        // The AuthZEN API's own tab, under the policies' path.
        "xacml/authzen" => return "authzen",
        "xacml/authzen/approve-access-request"
        | "xacml/authzen/deny-access-request"
        | "xacml/authzen/revoke-access-request"
        | "xacml/authzen/cancel-access-request" => {
            return "authzen-requests";
        }
        "applications/fga-enable"
        | "applications/fga-disable"
        | "applications/fga-create-policy"
        | "applications/fga-reset-policy" => return "application-fga",
        _ if under.starts_with("xacml/authzen/") => return "authzen",
        "users/set-not-delegated"
        | "users/set-may-act"
        | "users/set-delegation-semantics" => return "delegation",
        "certificates" | "console/certificates/inspect" => {
            return "certificates";
        }
        "pki/trust" => return "signer-truststore",
        one if one.starts_with("pki/trust/") => {
            return "signer-truststore";
        }
        // What the console's pane posts, the form's helpers among them.
        one if one.starts_with("console/pki/") => return "pki",
        "tls/trust" => return "client-truststore",
        one if one.starts_with("tls/trust/") => {
            return "client-truststore";
        }
        "hardware-tokens/enrol-piv"
        | "hardware-tokens/recover-key"
        | "hardware-tokens/escrowed" => return "piv-escrow",
        // `common/credential_graph.ts`, over the same register's acts.
        "tokens/credential" => return "delegation",
        // A claim set, beside the tokens' and the assertions'.
        "kerberos/claims" => return "kerberos-claims",
        _ if under.starts_with("kerberos/claims/") => {
            return "kerberos-claims";
        }
        _ => {}
    }
    let page = under.strip_prefix("console/").unwrap_or("");
    if page == "delegation-settings" || page.starts_with("delegation/") {
        return "delegation";
    }
    match under.split('/').next().unwrap_or("") {
        "pki" => "pki",
        "deliveries" => "deliveries",
        "truststores" => "truststores",
        "authorization-servers" => "authorization-servers",
        "acme" => "acme",
        "est" => "est",
        "scep" => "scep",
        "scim" => "scim",
        "gnap" => "gnap",
        "attribute-sources" => "attribute-sources",
        "hardware-tokens" => "hardware-tokens",
        "conditional-access" => "conditional-access",
        "uma" => "uma",
        "xacml" | "pep-audit" => "xacml",
        // One family with four `:action` routes, told apart after the slash.
        "verifier-request" => "oid4vc/verifier-request",
        "verifications" => "oid4vc/verifications",
        "vc-status" => "oid4vc/vc-status",
        "credential-claims" => "oid4vc/credential-claims",
        "oid4vci" => "oid4vc",
        "ssf" => "ssf",
        "caep" => "caep",
        "risc" => "risc",
        "signals" => "signals",
        "spiffe" => "spiffe",
        "oidfed" => "oidfed",
        "federation" => "federation",
        "saml2" | "saml-idp-initiated" => "saml2",
        "saml11" => "saml11",
        "wsfed" => "wsfed",
        "kerberos" => "kerberos",
        "delegation" => "delegation",
        "roles" => "roles",
        "permissions" => "permissions",
        "ownership" => "ownership",
        "claims" => "claims",
        "userinfo-claims" => "userinfo-claims",
        "saml-attributes" => "saml-attributes",
        "saml-assertions" => "saml-assertions",
        "policies" => "policies",
        "sessions" => "sessions",
        "tokens" => "tokens",
        "token-lifetimes" => "token-lifetimes",
        "logout" => "logout",
        "consent" => "consent",
        "risk" => "risk",
        "devices" => "devices",
        "device-registration" => "device-registration",
        "device-compliance" => "device-compliance",
        "scheduler" => "scheduler",
        "passkey-report" => "passkey-report",
        _ => "",
    }
}
