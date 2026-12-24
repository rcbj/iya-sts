// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHO ASKS (`uma/uma_claims.ts`): the requesting party a client pushes an
//! ID Token about, the one a browser was signed in as at `/uma/claims`, and
//! the one a persisted claims token stands for.
//!
//! **A PUSHED TOKEN THAT CANNOT BE BELIEVED NAMES NOBODY.** It is no error:
//! the policies decide about an unknown party, and ask for the claims again.

use axum::extract::Request as HttpRequest;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{json, Value as Json};
use sts_authn::ports::People as _;
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_oauth::assertion_grant::GrantAsk;
use sts_oauth::jwt_access_token::JwtAccessTokens;
use sts_oauth::signin::Begin;
use sts_uma::claims::{claims_from, Claims};
use sts_uma::js;
use sts_uma::properties::{ID_TOKEN_FORMAT, PROTOCOL};

use super::pep::Party;
use super::stores::State;
use super::{query_of, Spent, Uma};
use crate::family_page::{put, Arrived as Page};

const NOT_COMPLETED: &str = "This request cannot be completed: the \
    application is unknown here, or the address it asked to return you to is \
    not one it registered. You have not been sent anywhere.";

/// A token a client pushed, as far as it was believed.
pub struct Pushed {
    pub party: Party,
    pub claims: Claims,
}

struct Named {
    subject: String,
    claims: Json,
    issuer: String,
    acr: String,
}

fn audiences(claims: &Json) -> Vec<String> {
    js::list(claims.get("aud"))
}

// An ID Token and none of this realm's other JWTs, which its keys sign too.
fn is_id_token(token: &str, claims: &Json) -> bool {
    let kind = JwtAccessTokens::typ_of(token).to_ascii_lowercase();
    ["", "jwt"].contains(&kind.as_str())
        && claims.get("typ").is_none()
        && claims.get("events").is_none()
        && !js::member(claims, "sub").is_empty()
}

impl Uma {
    /// `partyOf()`: the person of a subject, or nobody.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn party_of(
        &self,
        subject: &str,
        source: &'static str,
        issuer: &str,
        acr: &str,
    ) -> Option<Party> {
        let username = self.name_of(subject);
        if subject.is_empty() || username.is_empty() {
            return None;
        }
        let held = self.shared.door.read(|tree, r| {
            let held = tree.groups_of_person(r, &username).groups;
            held.into_iter().map(|one| one.key).collect()
        });
        Some(Party {
            id: subject.to_string(),
            groups: held.unwrap_or_default(),
            username,
            source,
            issuer: issuer.to_string(),
            acr: acr.to_string(),
        })
    }

    /// `verifyClaimToken()`. A declared issuer's keys may have to be
    /// fetched, so it is asked before anything is claimed.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn pushed(
        &self,
        base: &str,
        client: &str,
        token: &str,
        format: &str,
    ) -> Option<Pushed> {
        let named = if format == ID_TOKEN_FORMAT {
            self.named_by(base, client, token).await
        } else {
            Err("its claim_token_format is not the ID Token format")
        };
        self.shared.door.refresh();
        let found = named.and_then(|named| {
            let subject = match named.subject.get(..9) {
                Some(p) if p.eq_ignore_ascii_case("urn:uuid:") => named.subject,
                _ => self.shared.deps.people.subject_for_name(&named.subject),
            };
            let (issuer, acr) = (&named.issuer, &named.acr);
            let party = self.party_of(&subject, "claim_token", issuer, acr);
            party
                .map(|party| Pushed {
                    party,
                    claims: claims_from(&named.claims),
                })
                .ok_or("its subject is not a person of this realm")
        });
        found
            .inspect_err(|why| {
                tracing::info!(
                    "{}uma: a pushed claim_token from \"{client}\" names \
                     nobody: {why}",
                    tag(codes::STS_UMA_0406)
                );
            })
            .ok()
    }

    async fn named_by(
        &self,
        base: &str,
        client: &str,
        token: &str,
    ) -> Result<Named, &'static str> {
        let oauth = &self.shared.deps.oauth.tokens;
        let now = oauth.clock.now_s();
        if let Ok(claims) = oauth.signer.verify_own_signature(token, now) {
            let issuer = js::member(&claims, "iss");
            let tokens = JwtAccessTokens::new(oauth.settings.clone());
            let is_live = js::number(claims.get("exp")) > now;
            if !tokens.is_hosted_issuer(&issuer, base)
                || !is_id_token(token, &claims)
                || !audiences(&claims).iter().any(|one| one == client)
                || !is_live
            {
                return Err("it is not a live ID Token of this realm \
                            audienced to the client");
            }
            return Ok(Named {
                subject: js::member(&claims, "sub"),
                acr: js::member(&claims, "acr"),
                claims,
                issuer,
            });
        }
        let ask = GrantAsk {
            assertion: token.to_string(),
            audiences: vec![client.to_string()],
            client_id: client.to_string(),
            registered: oauth.clients.client_config_of(client),
            ..GrantAsk::default()
        };
        let held = oauth.auth.verify_jwt_grant(&ask).await.map_err(|no| {
            tracing::debug!("uma: a pushed claim_token: {}", no.description);
            "it was not issued by this realm or a declared assertion issuer, \
             or it does not verify"
        })?;
        let claims = Json::Object(held.claims);
        Ok(Named {
            subject: held.subject,
            acr: js::member(&claims, "acr"),
            claims,
            issuer: held.issuer,
        })
    }

    // ----- the browser's visit --------------------------------------------

    /// `GET /uma/claims` (the Grant, section 3.3.2).
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn interaction(
        self: std::sync::Arc<Self>,
        request: HttpRequest,
    ) -> Response {
        let deps = &self.shared.deps;
        deps.oauth.reload_directory();
        let page = Page::of(deps, &request);
        drop(request);
        let one = |name: &str| query_of(&page.query, name);
        if !self.enabled() {
            return told(
                StatusCode::NOT_IMPLEMENTED,
                codes::STS_UMA_0401,
                "User-Managed Access is turned off in this realm.",
            );
        }
        let (client, target) = (one("client_id"), one("claims_redirect_uri"));
        let apps = &self.shared.registers.apps;
        let entry = match client.as_str() {
            "" => None,
            client => apps.for_client_id(client),
        };
        let registered = entry.as_ref().map(|entry| {
            js::list(entry["fields"].get("oauthClaimsRedirectUri"))
        });
        let is_registered = registered.is_some_and(|all| all.contains(&target));
        let back_to = url::Url::parse(&target).ok();
        let (Some(entry), Some(back_to), true) =
            (entry, back_to, is_registered)
        else {
            let code = codes::STS_UMA_0400;
            return told(StatusCode::BAD_REQUEST, code, NOT_COMPLETED);
        };
        let state = one("state");
        let refuse = |code: ErrorCode| {
            let said = [
                ("authorization_state", "not_authorized"),
                ("state", state.as_str()),
            ];
            sts_http::mark(self.leave(&page, &back_to, &said), code)
        };
        let held = self.stores.ticket(&one("ticket"));
        let Some(ticket) = held.filter(is_open_to_a_visit) else {
            return refuse(codes::STS_UMA_0407);
        };
        let of = js::member(&ticket, "client");
        if !of.is_empty() && of != client {
            return refuse(codes::STS_UMA_0409);
        }
        let request = page.session_request();
        let session = deps.sessions.session_of(&request, false);
        let username = session
            .as_ref()
            .map(|s| js::member(&s["user"], "username"))
            .unwrap_or_default();
        let subject = match username.as_str() {
            "" => String::new(),
            name => deps.people.subject_for_name(name),
        };
        let Some(session) = session.filter(|_| !subject.is_empty()) else {
            return self.sign_in(&page, &request, &client, &entry);
        };
        // The visit ends this ticket, so one visit does.
        match self.spend(&ticket).await {
            Spent::Won => {}
            Spent::Already => return refuse(codes::STS_UMA_0407),
            Spent::Unsaid => return refuse(codes::STS_UMA_0001),
        }
        let acr = js::member(&session, "acr");
        let mut carried = ticket;
        carried["requestingParty"] = json!(subject);
        carried["acr"] = json!(acr);
        carried["client"] = json!(client);
        let life = self.stores.number("uma.ticketLifetimeS");
        let next = self.stores.rotate_ticket(&carried, State::NeedsInfo, life);
        self.audit(json!({
            "action": "uma.claims.gathered", "protocol": PROTOCOL,
            "actor": username, "target": client,
            "summary": format!(
                "{username} was signed in at the UMA claims interaction \
                 endpoint for \"{client}\"."
            ),
            "detail": { "client": client, "requestingParty": subject,
                        "acr": acr },
        }));
        self.leave(
            &page,
            &back_to,
            &[
                ("authorization_state", "claims_submitted"),
                ("ticket", &next),
                ("state", &state),
            ],
        )
    }

    fn sign_in(
        &self,
        page: &Page,
        request: &sts_authn::ports::Request,
        client: &str,
        entry: &Json,
    ) -> Response {
        let named = js::member(entry, "name");
        let shown = if named.is_empty() { client } else { &named };
        let return_to = match page.query.as_str() {
            "" => page.path.clone(),
            query => format!("{}?{query}", page.path),
        };
        let begin = Begin {
            return_to,
            application: client.to_string(),
            protocol: PROTOCOL.to_string(),
            details: json!([{
                "label": "Application", "value": shown,
                "note": "asks to reach a resource somebody shares, on your \
                         behalf (UMA 2.0)",
            }]),
            ..Begin::default()
        };
        let door = &self.shared.deps.oauth.authorize.hand_off;
        match door.begin_authentication(&begin, request) {
            Ok(to) => sent_to(StatusCode::SEE_OTHER, &to),
            Err(why) => super::surface::broken(codes::STS_UMA_0500, &why),
        }
    }

    // Back to the client, by way of the notice where one is asked for.
    fn leave(
        &self,
        page: &Page,
        target: &url::Url,
        said: &[(&str, &str)],
    ) -> Response {
        let to = back(target, said);
        page.leaving(&self.shared.deps, &to)
            .unwrap_or_else(|| sent_to(StatusCode::FOUND, &to))
    }
}

// Whether a ticket may still be taken to the claims page: one that needs
// information is what the page is for.
fn is_open_to_a_visit(ticket: &Json) -> bool {
    let over = [State::Granted, State::Denied, State::Submitted];
    ticket["rotated"] != true
        && !over.iter().any(|one| ticket["state"] == one.name())
}

// `url.searchParams.set()` of each that says something.
fn back(target: &url::Url, said: &[(&str, &str)]) -> String {
    let said: Vec<_> = said.iter().filter(|(_, v)| !v.is_empty()).collect();
    let kept: Vec<(String, String)> = target
        .query_pairs()
        .filter(|(name, _)| !said.iter().any(|(set, _)| set == name))
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect();
    let mut out = target.clone();
    out.query_pairs_mut()
        .clear()
        .extend_pairs(kept)
        .extend_pairs(said);
    out.to_string()
}

fn sent_to(status: StatusCode, to: &str) -> Response {
    let mut out = status.into_response();
    put(out.headers_mut(), "Location", to, true);
    put(out.headers_mut(), "Cache-Control", "no-store", true);
    out
}

fn told(status: StatusCode, code: ErrorCode, text: &str) -> Response {
    let mut out = (status, format!("{text}\n")).into_response();
    let headers = out.headers_mut();
    put(headers, "Content-Type", "text/plain; charset=utf-8", true);
    put(headers, "Cache-Control", "no-store", true);
    sts_http::mark(out, code)
}
