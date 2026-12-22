// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! SIGN-OUT AND SIGN-OUT CLEAN-UP (sections 13.2.4): which account is
//! meant, what each relying party the session reached is sent, and the
//! pages that say so.
//!
//! Ending the session is the caller's (`authn.endSession()`), and so is the
//! `Content-Security-Policy`: the page needs `img-src *`, because the
//! clean-up requests are images at addresses this service does not own.

use sts_saml::binding::encode_uri_component;
use sts_ws_trust::model::{self, escape};

use crate::page::{page, Words, PASSIVE_PATH};
use crate::request::Params;

/// The parameter that names the account to sign out, set by this service's
/// own page.
pub const ACCOUNT_PARAMETER: &str = "sts_signout_account";

/// One clean-up request a session is owed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cleanup {
    pub realm: String,
    /// The declared `wsfedSignOutUri`, else the address the sign-in
    /// response went to; may be ''.
    pub address: String,
    /// The request itself, '' where there is no address.
    pub url: String,
}

/// An address with `wa=wsignoutcleanup1.0` added to its query.
fn cleanup_url(address: &str) -> String {
    format!(
        "{address}{}wa={}",
        if address.contains('?') { '&' } else { '?' },
        model::term("wsfed.request", "signOutCleanup")
    )
}

/// `cleanupTargetsFor(session)`: `reached` is `session.wsfedRealms` in its
/// order, `declared` an entry's `wsfedSignOutUri` values.
#[tracing::instrument(level = "debug", skip_all)]
pub fn cleanup_targets(
    reached: &[(String, String)],
    declared: &dyn Fn(&str) -> Vec<String>,
) -> Vec<Cleanup> {
    let mut out = Vec::new();
    for (realm, wreply) in reached {
        let mut addresses: Vec<String> = declared(realm)
            .into_iter()
            .filter(|a| !a.is_empty())
            .collect();
        if addresses.is_empty() {
            addresses.push(wreply.clone());
        }
        for address in addresses {
            out.push(Cleanup {
                realm: realm.clone(),
                url: if address.is_empty() {
                    String::new()
                } else {
                    cleanup_url(&address)
                },
                address,
            });
        }
    }
    out
}

/// A signed-in account of this browser (`authn.signedInAccounts()`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Account {
    /// Its key, which is what the page's link carries.
    pub key: String,
    pub session_id: String,
}

/// A session that reached the relying party.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reached {
    pub session_id: String,
    pub username: String,
}

/// Whose session a sign-out ends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Whose {
    /// These sessions; none is the browser's current one.
    Sessions(Vec<String>),
    /// Several accounts reached the relying party, and the person is asked.
    Ask,
}

/// `signOutAccounts()`: `reached` are the browser's sessions that signed in
/// to `wtrealm` (none where it is not named). A clean-up ends them all; a
/// sign-out ends the one chosen, and asks where there are several.
#[tracing::instrument(level = "debug", skip_all)]
pub fn whose(
    params: &Params,
    cleanup_only: bool,
    multiple_accounts: bool,
    reached: &[Reached],
    accounts: &[Account],
) -> Whose {
    if !multiple_accounts {
        return Whose::Sessions(Vec::new());
    }
    let all = || reached.iter().map(|r| r.session_id.clone()).collect();
    if cleanup_only {
        return Whose::Sessions(all());
    }
    let picked = params.get(ACCOUNT_PARAMETER);
    let chosen = accounts
        .iter()
        .find(|a| !picked.is_empty() && a.key == picked);
    if let Some(one) = chosen {
        return Whose::Sessions(vec![one.session_id.clone()]);
    }
    if reached.len() > 1 {
        return Whose::Ask;
    }
    Whose::Sessions(all())
}

/// `askWhichAccount()`'s page.
#[tracing::instrument(level = "debug", skip_all)]
pub fn choose_account_document(
    params: &Params,
    reached: &[Reached],
    accounts: &[Account],
    t: &dyn Words,
) -> String {
    let back = params.requery(&[ACCOUNT_PARAMETER]);
    let and = if back.is_empty() { "" } else { "&" };
    let links: String = reached
        .iter()
        .map(|one| {
            let key = accounts
                .iter()
                .find(|a| a.session_id == one.session_id)
                .map_or("", |a| a.key.as_str());
            let href = format!(
                "{PASSIVE_PATH}?{back}{and}{ACCOUNT_PARAMETER}={}",
                encode_uri_component(key)
            );
            format!(
                "<li><a href=\"{}\">{}</a></li>",
                escape(&href),
                t.html(
                    "handoff.wsfed.chooseAccount.signOut",
                    &[("who", &one.username)]
                )
            )
        })
        .collect();
    let inner = format!(
        "<h1>{}</h1><p class=\"sub\">{}</p><p>{}</p><ul>{links}</ul>",
        t.html("handoff.wsfed.chooseAccount.heading", &[]),
        t.html("handoff.wsfed.signOut.sub", &[]),
        t.html(
            "handoff.wsfed.chooseAccount.intro",
            &[
                ("realm", params.get("wtrealm")),
                ("count", &reached.len().to_string()),
            ]
        )
    );
    page(
        &t.text("handoff.wsfed.chooseAccount.title", &[]),
        &inner,
        Some(t),
    )
}

/// `signOut()`'s page. `ended` are the people whose sessions ended, and
/// `targets` the first one's clean-ups, which a clean-up request itself is
/// never answered with: relying parties would go on asking each other.
#[tracing::instrument(level = "debug", skip_all)]
pub fn signed_out_document(
    cleanup_only: bool,
    ended: &[String],
    targets: &[Cleanup],
    wreply: &str,
    t: &dyn Words,
) -> String {
    let session_ended =
        |who: &str| t.html("handoff.wsfed.sessionEnded", &[("username", who)]);
    let mut inner = format!(
        "<h1>{}</h1><p class=\"sub\">{}</p><div class=\"ok\">{}</div>",
        t.html(
            if cleanup_only {
                "handoff.wsfed.signedOutCleanup"
            } else {
                "handoff.common.signedOut"
            },
            &[]
        ),
        t.html("handoff.wsfed.signOut.sub", &[]),
        match ended.first() {
            Some(who) => session_ended(who),
            None => t.html("handoff.common.noSession", &[]),
        }
    );
    for who in ended.iter().skip(1) {
        inner.push_str(&format!(
            "<div class=\"ok\">{}</div>",
            session_ended(who)
        ));
    }
    if cleanup_only {
        inner.push_str(&format!(
            "<p>{}</p>",
            t.html("handoff.wsfed.cleanupOnly", &[])
        ));
    } else if targets.is_empty() {
        inner.push_str(&format!(
            "<p>{}</p>",
            t.html("handoff.wsfed.nothingToClean", &[])
        ));
    } else {
        // A relying party with no address is listed and sent `?wa=…`, which
        // is this endpoint itself: Node's page, kept.
        let urls: Vec<(String, String)> = targets
            .iter()
            .map(|one| (escape(&one.realm), escape(&cleanup_url(&one.address))))
            .collect();
        let count = targets.len().to_string();
        inner.push_str(&format!(
            "<h2>{}</h2><ul>",
            t.html("handoff.wsfed.cleanupSent", &[("n", &count)])
        ));
        for (realm, url) in &urls {
            inner.push_str(&format!(
                "<li><code>{realm}</code><br><a href=\"{url}\" \
                 target=\"_blank\" rel=\"noopener noreferrer\">{url}</a></li>"
            ));
        }
        inner.push_str("</ul>");
        for (_, url) in &urls {
            inner.push_str(&format!(
                "<img src=\"{url}\" alt=\"\" width=\"1\" height=\"1\">"
            ));
        }
        inner.push_str(&format!(
            "<p class=\"sub\">{}</p>",
            t.html("handoff.wsfed.pingNote", &[])
        ));
    }
    if !wreply.is_empty() {
        inner.push_str(&format!(
            "<h2>{}</h2><p><a href=\"{}\">{}</a></p><p class=\"sub\">{}</p>",
            t.html("handoff.wsfed.returnHeading", &[]),
            escape(wreply),
            escape(wreply),
            t.html("handoff.wsfed.returnNote", &[])
        ));
    }
    page(
        &t.text("handoff.wsfed.signedOut.title", &[]),
        &inner,
        Some(t),
    )
}
