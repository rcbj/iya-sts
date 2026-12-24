// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What may be issued, by the names `common/issuance_gate.js` gives it. The
//! gate decides on these and every issuer asks by them, so there is one list
//! of them, under all of those crates.

/// `ISSUANCE`: what may be issued.
pub mod kind {
    pub const SESSION: &str = "start-session";
    pub const ACCESS_TOKEN: &str = "issue-access-token";
    pub const ID_TOKEN: &str = "issue-id-token";
    pub const REFRESH_TOKEN: &str = "issue-refresh-token";
    pub const AUTHORIZATION_CODE: &str = "issue-authorization-code";
    pub const SAML_ASSERTION: &str = "issue-saml-assertion";
    pub const WSFED_TOKEN: &str = "issue-wsfed-token";
    pub const WSTRUST_TOKEN: &str = "issue-wstrust-token";
    pub const KERBEROS_TICKET: &str = "issue-kerberos-ticket";
    pub const CERTIFICATE: &str = "issue-certificate";
    pub const ACCOUNT: &str = "create-account";
}

/// One of [`kind`]'s names. The gate takes this and not a text: how a
/// person signed in is asked only for the kinds a browser is given, so a
/// question under a name the gate does not know would pass all of those
/// rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Session,
    AccessToken,
    IdToken,
    RefreshToken,
    AuthorizationCode,
    SamlAssertion,
    WsFedToken,
    WsTrustToken,
    KerberosTicket,
    Certificate,
    Account,
}

impl Kind {
    /// `KINDS`.
    pub const ALL: [Kind; 11] = [
        Kind::Session,
        Kind::AccessToken,
        Kind::IdToken,
        Kind::RefreshToken,
        Kind::AuthorizationCode,
        Kind::SamlAssertion,
        Kind::WsFedToken,
        Kind::WsTrustToken,
        Kind::KerberosTicket,
        Kind::Certificate,
        Kind::Account,
    ];

    /// Its name in a question and in a policy.
    // A hot path, one match: no span.
    pub const fn name(self) -> &'static str {
        match self {
            Kind::Session => kind::SESSION,
            Kind::AccessToken => kind::ACCESS_TOKEN,
            Kind::IdToken => kind::ID_TOKEN,
            Kind::RefreshToken => kind::REFRESH_TOKEN,
            Kind::AuthorizationCode => kind::AUTHORIZATION_CODE,
            Kind::SamlAssertion => kind::SAML_ASSERTION,
            Kind::WsFedToken => kind::WSFED_TOKEN,
            Kind::WsTrustToken => kind::WSTRUST_TOKEN,
            Kind::KerberosTicket => kind::KERBEROS_TICKET,
            Kind::Certificate => kind::CERTIFICATE,
            Kind::Account => kind::ACCOUNT,
        }
    }

    /// The kind a text names, for a question that crossed a crate as JSON.
    // A hot path, one search: no span.
    pub fn named(name: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|one| one.name() == name)
    }
}
