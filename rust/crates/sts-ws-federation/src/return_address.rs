// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHERE A SIGNED ASSERTION IS DELIVERED, AND WHO GETS TO SAY
//! (`saml/return_address.ts`): the one rule the SAML 2.0, SAML 1.1 and
//! WS-Federation browser profiles resolve an address by.
//!
//! In development the request's address is taken as it is. In product it
//! must be one registered on the application's own entry, compared EXACTLY:
//! anything looser is a prefix-matching hole, and an unregistered address
//! would hand a signed-in person's assertion to whoever wrote the link. An
//! address a request taught the entry in development is `unconfirmed` and is
//! refused as an unregistered one is, with a sentence that says how to
//! confirm it.

use sts_core::errors::{codes, ErrorCode};
use sts_credentials::js;

/// An entry's addresses for one attribute (`returnAddressesOf()` and
/// `observedReturnAddresses()`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReplyAddresses {
    pub registered: Vec<String>,
    /// Observed, and in product not counted as registered.
    pub unconfirmed: Vec<String>,
    /// Observed, in every mode.
    pub observed: Vec<String>,
}

/// What to resolve.
#[derive(Clone, Copy, Debug)]
pub struct Asked<'a> {
    pub requested: &'a str,
    pub addresses: &'a ReplyAddresses,
    /// The entry's attribute, `wsfedReplyUrl` here.
    pub attribute: &'a str,
    /// The request's parameter, `wreply` here.
    pub parameter: &'a str,
    pub application: &'a str,
    /// `mode.acceptsUnregisteredAddresses()`.
    pub accepts_unregistered: bool,
}

/// An address, and where it came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    pub url: String,
    pub from: String,
}

/// Why there is none. The code is set for an unconfirmed address only; the
/// caller has its own for the rest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotResolved {
    pub code: Option<ErrorCode>,
    pub why: String,
}

fn values_of(list: &[String]) -> Vec<&str> {
    list.iter()
        .map(|v| js::trim(v))
        .filter(|v| !v.is_empty())
        .collect()
}

fn confirm_how(a: &Asked<'_>, application: &str) -> String {
    format!(
        "Confirm it on the application's page under /admin/applications, or \
         with POST /admin-api/applications/confirm-address (application \
         \"{}\", attribute {}), if it genuinely is that application's — or \
         discard it.",
        application, a.attribute
    )
}

/// `returnAddress.resolve(spec)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn resolve(a: &Asked<'_>) -> Result<Resolved, NotResolved> {
    let requested = js::trim(a.requested);
    let registered = values_of(&a.addresses.registered);
    let application = if a.application.is_empty() {
        "(unnamed)"
    } else {
        a.application
    };
    let (attribute, parameter) = (a.attribute, a.parameter);
    let ok = |url: &str, from: String| {
        Ok(Resolved {
            url: url.to_string(),
            from,
        })
    };
    let no =
        |code: Option<ErrorCode>, why: String| Err(NotResolved { code, why });
    let on_the_entry = format!("the {attribute} on the application entry");
    if a.accepts_unregistered {
        if !requested.is_empty() {
            return ok(requested, "the request".to_string());
        }
        if let Some(last) = registered.last() {
            return ok(last, on_the_entry);
        }
        return no(
            None,
            format!(
                "The request named no {parameter}, and \"{application}\" has \
                 no {attribute} registered, so there is nowhere to deliver \
                 the response. Name the address in the request, or register \
                 it on the application (the console's application page, POST \
                 /admin-api/applications/add with attribute {attribute}, or \
                 an ldapmodify)."
            ),
        );
    }
    let unconfirmed = values_of(&a.addresses.unconfirmed);
    if !requested.is_empty() && unconfirmed.contains(&requested) {
        return no(
            Some(codes::STS_REG_0049),
            format!(
                "This realm is in PRODUCT mode, and the {parameter} \
                 \"{requested}\" is on the {attribute} of \"{application}\" \
                 but was put there by a request while the realm was in \
                 DEVELOPMENT mode, and nobody has confirmed it. An address a \
                 request taught this service is not a registered one, so it \
                 is refused as though it were not on the entry. {}",
                confirm_how(a, application)
            ),
        );
    }
    if registered.is_empty() && requested.is_empty() && !unconfirmed.is_empty()
    {
        return no(
            Some(codes::STS_REG_0049),
            format!(
                "This realm is in PRODUCT mode, so a response is delivered \
                 only to a registered address, and every {attribute} on \
                 \"{application}\" was put there by a request in DEVELOPMENT \
                 mode and is still unconfirmed. The request named no \
                 {parameter}. {}",
                confirm_how(a, application)
            ),
        );
    }
    let Some(last) = registered.last() else {
        let named = if requested.is_empty() {
            format!("The request named no {parameter} either. ")
        } else {
            format!(
                "The request named {requested}, which is not registered \
                 anywhere. "
            )
        };
        return no(
            None,
            format!(
                "This realm is in PRODUCT mode, so a response is delivered \
                 only to an address registered on the application's own \
                 entry, and \"{application}\" has no {attribute}. \
                 {named}Register the address on the application (the \
                 console's application page, POST /admin-api/applications/add \
                 with attribute {attribute}, or an ldapmodify) and send the \
                 request again."
            ),
        );
    };
    if requested.is_empty() {
        return ok(last, on_the_entry);
    }
    if !registered.contains(&requested) {
        return no(
            None,
            format!(
                "This realm is in PRODUCT mode, and the {parameter} \
                 \"{requested}\" is not an address registered as {attribute} \
                 on \"{application}\". The comparison is exact. Register it \
                 on the application entry if it is genuinely that \
                 application's, or send the request with a registered one."
            ),
        );
    }
    ok(requested, "the request, and it is registered".to_string())
}

/// `registeredReplyOf(realm)`: the first registered address nobody merely
/// observed, in every mode, or ''. An identity-provider-initiated response
/// goes nowhere else.
#[tracing::instrument(level = "debug", skip_all)]
pub fn registered_reply_of(addresses: &ReplyAddresses) -> String {
    addresses
        .registered
        .iter()
        .find(|one| !addresses.observed.contains(one))
        .cloned()
        .unwrap_or_default()
}

/// `/^https?:\/\//i`: an address a form can be posted to.
#[tracing::instrument(level = "debug")]
pub fn is_http_url(address: &str) -> bool {
    let has = |scheme: &str| {
        address
            .get(..scheme.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(scheme))
    };
    has("http://") || has("https://")
}
