// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! OPENID CONNECT FRONT-CHANNEL LOGOUT 1.0
//! (`oauth-oidc/frontchannel_logout.ts`): the relying parties a session
//! signed into, and the hidden iframes a sign-out page loads to tell each.
//!
//! ONE FAN-OUT, TWO DOORS: `/logout` and the console ask it as
//! [`FrontChannelPort`], `/oauth2/logout` as [`LogoutChannels`].
//!
//! * One row per client the session answered, whether or not it can be
//!   notified: one with nowhere to be told is reported and says why.
//! * `iss` is the issuer the client's own ID Token named, recorded on the
//!   session; `iss` and `sid` are sent only where the client registered
//!   `frontchannel_logout_session_required` (section 2).
//! * A stored URI is held to registration's rules again when it is read,
//!   since an LDAP write reaches the attribute without passing them.
//! * The URLs are drawn as links beside the iframes: a front-channel
//!   notice has no answer this service can read (section 5).

use std::sync::Arc;

use serde_json::{json, Value};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::settings::Settings;
use sts_oauth::clients::Clients;
use sts_oauth::logout_endpoint::LogoutChannels;
use sts_registers::applications::checks::uris::frontchannel_origin_problem;
use sts_registers::applications::checks::validation::{
    frontchannel_uri_problem, js_url,
};

use crate::document::note;
use crate::js::{number_or_zero, object_of, or_empty, truthy};
use crate::ports::FrontChannelPort;
use crate::signout::esc;

/// `FrontchannelLogout`.
pub struct FrontchannelLogout {
    pub settings: Arc<Settings>,
    pub clients: Arc<dyn Clients>,
}

/// Why nobody is told at a stored URI, in the page's words.
enum Withheld {
    Uri(String),
    Origin(String),
}

impl FrontchannelLogout {
    fn withheld(&self, id: &str, stored: &str, of: &Value) -> Option<Withheld> {
        if stored.is_empty() {
            return None;
        }
        if let Some(why) = frontchannel_uri_problem(stored) {
            tracing::warn!(
                "{}front-channel logout: {id}'s stored \
                 frontchannel_logout_uri is not notified, because it {why}.",
                tag(codes::STS_OAUTH_0288)
            );
            return Some(Withheld::Uri(why));
        }
        let why = frontchannel_origin_problem(stored, of.get("redirect_uris"))?;
        tracing::warn!(
            "{}front-channel logout: {id}'s stored frontchannel_logout_uri \
             is not notified: {why}",
            tag(codes::STS_OAUTH_0572)
        );
        Some(Withheld::Origin(why))
    }

    fn row(&self, id: &str, held: &Value, sid: &str, issuer: &str) -> Value {
        let client = self.clients.client_config_of(id);
        let stored = or_empty(client.get("frontchannel_logout_uri"));
        let withheld = self.withheld(id, &stored, &client);
        let uri = if withheld.is_some() { "" } else { &stored };
        let wants_session =
            truthy(client.get("frontchannel_logout_session_required"));
        // Appended rather than rebuilt: a registered URI may carry a query
        // of its own, and is handed back as it was registered.
        let mut url = uri.to_string();
        if !uri.is_empty() && wants_session {
            let own = or_empty(held.get("iss"));
            let iss = if own.is_empty() { issuer } else { &own };
            url.push_str(&format!(
                "{}iss={}&sid={}",
                if url.contains('?') { "&" } else { "?" },
                crate::js::encode_uri_component(iss),
                crate::js::encode_uri_component(sid)
            ));
        }
        let why = match withheld {
            _ if !uri.is_empty() => String::new(),
            Some(Withheld::Origin(why)) => format!(
                "the frontchannel_logout_uri stored for this client is not \
                 notified: {why} Correct oauthFrontchannelLogoutUri or \
                 oauthRedirectUri on its entry."
            ),
            Some(Withheld::Uri(why)) => format!(
                "the frontchannel_logout_uri stored for this client cannot \
                 be framed — it {why} — so it is not notified. Correct \
                 oauthFrontchannelLogoutUri on its entry."
            ),
            None if truthy(client.get("known")) => {
                "this client has registered no frontchannel_logout_uri, so \
                 there is nowhere to tell it. Register one, or set \
                 oauthFrontchannelLogoutUri on its entry under \
                 ou=applications."
                    .into()
            }
            None => "this service has never been told anything about this \
                     client beyond its identifier, so it has no logout URI \
                     to be notified at."
                .into(),
        };
        json!({ "clientId": id, "uri": uri, "url": url,
                "sessionRequired": wants_session, "why": why })
    }
}

/// `clientsOf(session)`, in the order they were first seen.
fn clients_on(session: &Value) -> Vec<(String, Value)> {
    let mut held: Vec<(String, Value)> =
        object_of(session.get("oidcClients")).into_iter().collect();
    held.sort_by(|a, b| {
        let first = |v: &Value| number_or_zero(v.get("first"));
        first(&a.1).total_cmp(&first(&b.1))
    });
    held
}

fn drawn_row(row: &Value) -> String {
    let of = |k: &str| esc(&or_empty(row.get(k)));
    let url = of("url");
    let said = if url.is_empty() {
        format!("<span class=\"sub\">{}</span>", of("why"))
    } else {
        let sent = if truthy(row.get("sessionRequired")) {
            "iss and sid are on it: this client registered \
             frontchannel_logout_session_required."
        } else {
            "No iss or sid: this client did not register \
             frontchannel_logout_session_required, and section 2 says they \
             are then omitted."
        };
        format!(
            "<a href=\"{url}\" target=\"_blank\" rel=\"noopener \
             noreferrer\">{url}</a><br><span class=\"sub\">{sent}</span>"
        )
    };
    format!(
        "<tr><td><code>{}</code></td><td>{said}</td></tr>",
        of("clientId")
    )
}

impl FrontChannelPort for FrontchannelLogout {
    fn clients_of(&self, session: &Value) -> Vec<Value> {
        clients_on(session)
            .into_iter()
            .map(|(id, _)| json!(id))
            .collect()
    }

    fn notifications_for(&self, session: &Value, issuer: &str) -> Vec<Value> {
        let sid = or_empty(session.get("id"));
        clients_on(session)
            .iter()
            .map(|(id, held)| self.row(id, held, &sid, issuer))
            .collect()
    }

    fn render(&self, notifications: &[Value]) -> String {
        if notifications.is_empty() {
            return "<p>No OpenID Connect relying party was signed into on \
                    this session, so there is nothing to notify.</p>"
                .into();
        }
        let frames: Vec<String> = notifications
            .iter()
            .filter(|row| truthy(row.get("url")))
            .map(|row| {
                format!(
                    "<iframe src=\"{}\" width=\"0\" height=\"0\" \
                     style=\"display:none\" aria-hidden=\"true\" \
                     title=\"\"></iframe>",
                    esc(&or_empty(row.get("url")))
                )
            })
            .collect();
        let rows: String = notifications.iter().map(drawn_row).collect();
        format!(
            "<h2>{} of {} relying part{} notified</h2>{}<table><thead><tr>\
             <th>Client</th><th>frontchannel_logout_uri</th></tr></thead>\
             <tbody>{rows}</tbody></table>{}{}",
            frames.len(),
            notifications.len(),
            if notifications.len() == 1 { "y" } else { "ies" },
            note(
                "OpenID Connect Front-Channel Logout 1.0. Each URL below \
                 was loaded in a hidden iframe as this page rendered, so \
                 each relying party's own logout ran in this browser."
            ),
            note(
                "The URLs are shown as links deliberately. A front-channel \
                 notification has no answer this service can read — section \
                 5 says the provider cannot know whether the logout \
                 succeeded — so a dead relying party, a certificate this \
                 browser will not accept and a URI somebody mistyped all \
                 look exactly like success. Clicking one is the only way to \
                 see which happened."
            ),
            frames.concat()
        )
    }

    fn frame_origins_of(&self, notifications: &[Value]) -> Vec<String> {
        let mut origins: Vec<String> = Vec::new();
        for row in notifications.iter().filter(|r| truthy(r.get("url"))) {
            // Left out rather than widening the policy: the iframe does
            // not load, and the link beside it shows which.
            let Some(url) = js_url(&or_empty(row.get("url"))) else {
                tracing::warn!(
                    "front-channel logout: {}'s frontchannel_logout_uri \
                     ({}) is not a URL, so its iframe will not load.",
                    or_empty(row.get("clientId")),
                    or_empty(row.get("uri"))
                );
                continue;
            };
            if !origins.contains(&url.origin) {
                origins.push(url.origin);
            }
        }
        origins
    }
}

impl LogoutChannels for FrontchannelLogout {
    fn front_enabled(&self) -> bool {
        self.settings
            .value_of("oauth2.frontchannelLogout")
            .as_bool()
    }

    fn notifications_for(&self, session: &Value, issuer: &str) -> Vec<Value> {
        FrontChannelPort::notifications_for(self, session, issuer)
    }

    fn render_notifications(&self, rows: &[Value]) -> String {
        FrontChannelPort::render(self, rows)
    }

    fn content_security_policy_for(&self, rows: &[Value]) -> String {
        let origins = FrontChannelPort::frame_origins_of(self, rows).join(" ");
        let framed = (!origins.is_empty()).then_some(origins.as_str());
        match framed {
            None => sts_http::csp::content_security_policy(&[]),
            some => {
                sts_http::csp::content_security_policy(&[("frame-src", some)])
            }
        }
    }
}
