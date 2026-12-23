// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! OpenID Connect Front-Channel Logout 1.0
//! (`oauth-oidc/frontchannel_logout.ts`): the relying parties a session
//! signed into, and the hidden iframes in which a sign-out page tells each.
//!
//! A relying party that cannot be told is listed with the reason. What is
//! stored is judged again when it is read, since an LDAP write passes none
//! of the doors that check it, and it is framed here with the session's
//! `sid` on it.

use std::sync::Arc;

use serde_json::{json, Value};
use sts_core::errors::codes;
use sts_core::settings::Settings;
use sts_registers::applications::checks::uris::frontchannel_origin_problem;
use sts_registers::applications::checks::validation::frontchannel_uri_problem;

use crate::document::note;
use crate::js::{encode_uri_component, number_or_zero, or_empty};
use crate::ports::FrontChannelPort;

/// The front channel.
pub struct FrontChannel {
    pub settings: Arc<Settings>,
    pub clients: Arc<dyn Registered>,
}

/// `xmlEscape()`.
// Hot path: every value of every row drawn.
pub(crate) fn esc(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// The clients on a session, each with what was noted of it, in the order
/// they were first seen.
// Hot path: once a session in every list of them.
pub(crate) fn noted(session: &Value) -> Vec<(String, Value)> {
    let mut held: Vec<(String, Value)> = session["oidcClients"]
        .as_object()
        .map(|all| all.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
        .unwrap_or_default();
    held.sort_by(|(_, a), (_, b)| {
        number_or_zero(a.get("first"))
            .total_cmp(&number_or_zero(b.get("first")))
    });
    held
}

/// `new URL(url).origin`; `None` for what is not http or https with a host.
fn origin_of(url: &str) -> Option<String> {
    let read = url::Url::parse(url).ok()?;
    matches!(read.scheme(), "http" | "https")
        .then(|| read.origin().ascii_serialization())
}

/// What a channel asks of the client register, at the moment it asks: an
/// address or a `redirect_uri` changed since the sign-in decides whether,
/// and where, a relying party is told.
pub trait Registered: Send + Sync {
    /// `clientConfigOf(clientId)`.
    fn client_config_of(&self, client_id: &str) -> Value;
}

impl FrontChannel {
    /// `enabled()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn enabled(&self) -> bool {
        self.settings
            .value_of("oauth2.frontchannelLogout")
            .as_bool()
    }

    /// `contentSecurityPolicyFor()`: a page that frames these, and no other
    /// address.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn content_security_policy_for(&self, rows: &[Value]) -> String {
        let origins = self.frame_origins_of(rows).join(" ");
        let framed = [("frame-src", Some(origins.as_str()))];
        let relaxed = if origins.is_empty() { &[][..] } else { &framed };
        sts_http::csp::content_security_policy(relaxed)
    }

    fn row(&self, client_id: &str, was: &Value, sid: &str, at: &str) -> Value {
        let client = self.clients.client_config_of(client_id);
        let stored = or_empty(client.get("frontchannel_logout_uri"));
        let told = |code, problem: &str| {
            tracing::warn!(
                "{}front-channel logout: {client_id}'s stored \
                 frontchannel_logout_uri is not notified: {problem}",
                sts_core::log::tag(code)
            );
        };
        let why = if stored.is_empty() {
            if client["known"] == true {
                "this client has registered no frontchannel_logout_uri, so \
                 there is nowhere to tell it. Register one, or set \
                 oauthFrontchannelLogoutUri on its entry under \
                 ou=applications."
                    .to_string()
            } else {
                "this service has never been told anything about this client \
                 beyond its identifier, so it has no logout URI to be \
                 notified at."
                    .to_string()
            }
        } else if let Some(problem) = frontchannel_uri_problem(&stored) {
            told(codes::STS_OAUTH_0288, &problem);
            format!(
                "the frontchannel_logout_uri stored for this client cannot \
                 be framed — it {problem} — so it is not notified. Correct \
                 oauthFrontchannelLogoutUri on its entry."
            )
        } else if let Some(problem) =
            frontchannel_origin_problem(&stored, client.get("redirect_uris"))
        {
            told(codes::STS_OAUTH_0572, &problem);
            format!(
                "the frontchannel_logout_uri stored for this client is not \
                 notified: {problem} Correct oauthFrontchannelLogoutUri or \
                 oauthRedirectUri on its entry."
            )
        } else {
            String::new()
        };
        let uri = if why.is_empty() {
            stored
        } else {
            String::new()
        };
        let wants = client["frontchannel_logout_session_required"] == true;
        let mut url = uri.clone();
        if wants && !url.is_empty() {
            // The issuer the client's own ID Token named (#122); the
            // sign-out's only for a client noted before it was recorded.
            let iss = match or_empty(was.get("iss")) {
                iss if !iss.is_empty() => iss,
                _ => at.to_string(),
            };
            url.push(if url.contains('?') { '&' } else { '?' });
            url.push_str(&format!(
                "iss={}&sid={}",
                encode_uri_component(&iss),
                encode_uri_component(sid)
            ));
        }
        json!({ "clientId": client_id, "uri": uri, "url": url,
                "sessionRequired": wants, "why": why })
    }
}

impl FrontChannelPort for FrontChannel {
    fn clients_of(&self, session: &Value) -> Vec<Value> {
        noted(session)
            .into_iter()
            .map(|(id, _)| json!(id))
            .collect()
    }

    /// One row for each client the session signed into.
    fn notifications_for(&self, session: &Value, issuer: &str) -> Vec<Value> {
        let sid = or_empty(session.get("id"));
        noted(session)
            .iter()
            .map(|(id, was)| self.row(id, was, &sid, issuer))
            .collect()
    }

    fn render(&self, notifications: &[Value]) -> String {
        if notifications.is_empty() {
            return "<p>No OpenID Connect relying party was signed into on \
                    this session, so there is nothing to notify.</p>"
                .to_string();
        }
        let (mut rows, mut frames) = (String::new(), String::new());
        let mut told = 0;
        for one in notifications {
            let url = esc(&or_empty(one.get("url")));
            let said = if url.is_empty() {
                format!(
                    "<span class=\"sub\">{}</span>",
                    esc(&or_empty(one.get("why")))
                )
            } else {
                told += 1;
                frames.push_str(&format!(
                    "<iframe src=\"{url}\" width=\"0\" height=\"0\" \
                     style=\"display:none\" aria-hidden=\"true\" \
                     title=\"\"></iframe>"
                ));
                let sent = if one["sessionRequired"] == true {
                    "iss and sid are on it: this client registered \
                     frontchannel_logout_session_required."
                } else {
                    "No iss or sid: this client did not register \
                     frontchannel_logout_session_required, and section 2 \
                     says they are then omitted."
                };
                format!(
                    "<a href=\"{url}\" target=\"_blank\" rel=\"noopener \
                     noreferrer\">{url}</a><br><span \
                     class=\"sub\">{sent}</span>"
                )
            };
            rows.push_str(&format!(
                "<tr><td><code>{}</code></td><td>{said}</td></tr>",
                esc(&or_empty(one.get("clientId")))
            ));
        }
        format!(
            "<h2>{told} of {} relying part{} notified</h2>{}<table><thead>\
             <tr><th>Client</th><th>frontchannel_logout_uri</th></tr>\
             </thead><tbody>{rows}</tbody></table>{}{frames}",
            notifications.len(),
            if notifications.len() == 1 { "y" } else { "ies" },
            note(
                "OpenID Connect Front-Channel Logout 1.0. Each URL below was \
                 loaded in a hidden iframe as this page rendered, so each \
                 relying party's own logout ran in this browser."
            ),
            note(
                "The URLs are shown as links deliberately. A front-channel \
                 notification has no answer this service can read — section \
                 5 says the provider cannot know whether the logout \
                 succeeded — so a dead relying party, a certificate this \
                 browser will not accept and a URI somebody mistyped all \
                 look exactly like success. Clicking one is the only way to \
                 see which happened."
            )
        )
    }

    /// The origins `frame-src` has to allow. A URL that cannot be read is
    /// left out, so that its frame does not load.
    fn frame_origins_of(&self, notifications: &[Value]) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for one in notifications {
            let url = or_empty(one.get("url"));
            if url.is_empty() {
                continue;
            }
            match origin_of(&url) {
                Some(origin) if !out.contains(&origin) => out.push(origin),
                Some(_) => {}
                None => tracing::warn!(
                    "front-channel logout: {url} is no URL this service can \
                     read, so its frame will not load."
                ),
            }
        }
        out
    }
}
