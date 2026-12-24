// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE TICKET GRANT (`uma/uma_grant.ts`; the Grant for UMA 2.0, section
//! 3.3), and what this authorization server's other endpoints ask of the
//! family.
//!
//! **A TICKET IS SPENT BEFORE ANYTHING IS DECIDED ABOUT IT**, by a claim
//! every node sees, so of two requests with one ticket one is answered. What
//! has to be fetched from somebody else is fetched before that.
//!
//! **ONLY A KNOWN PARTY IS ISSUED A TOKEN**, whatever a policy says of an
//! unknown one: there is nobody a token would be about.

use std::sync::Arc;

use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm;
use sts_mail::uses::{Made, MailUses};
use sts_oauth::answer::Answer;
use sts_oauth::introspection::EndpointAsk;
use sts_oauth::token_endpoint::uma::{
    Introspected, Issuer, NotIssued, RevokedPct, TicketAsk, ToIssue,
    UserManagedAccess,
};
use sts_oauth::token_endpoint::Awaited;
use sts_uma::claims::{of_row, Claims};
use sts_uma::js;
use sts_uma::permissions::{grouped, with_client_scopes, Permission};
use sts_uma::properties::{
    CLAIM_SKEW_S, GRANT_TYPE, ID_TOKEN_FORMAT, POLL_INTERVAL_S, PROTOCOL,
};
use sts_uma::refusal::Refusal;
use sts_uma::verdict::{Layer, Outcome, Verdict};

use super::claims::Pushed;
use super::pat::{self, Asking, Unadmitted};
use super::pep::{Party, Pep, Question};
use super::stores::State;
use super::{turn, Seam, Uma};

/// Whether a ticket was this request's to spend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Spent {
    Won,
    Already,
    /// The store could not say, so nothing was spent.
    Unsaid,
}

/// The request, as the work done on other threads takes it along.
struct Sent {
    base: String,
    client: String,
    address: String,
    scope: String,
    pct: String,
    rpt: String,
    pushed: Option<Pushed>,
}

/// One permission asked for, and what was decided.
struct Decision {
    resource: String,
    scope: String,
    verdict: Verdict,
}

/// A request that comes to a token.
struct Granted {
    ticket: Json,
    party: Party,
    claims: Claims,
    /// The persisted claims token's row it came with.
    pct: Option<Json>,
    /// The token it upgrades.
    old: Option<Json>,
    permissions: Vec<Permission>,
    is_whole: bool,
}

// What a client is told of one it may not have.
fn answered(refusal: Refusal) -> Answer {
    let mut out = Answer::refusal(
        refusal.code,
        refusal.status,
        refusal.error,
        &refusal.why,
    );
    if let sts_oauth::answer::Body::Json(Json::Object(body)) = &mut out.body {
        body.extend(refusal.extra);
    }
    // The request now waits for its owner, in the name of whoever asked.
    match refusal.error {
        SUBMITTED => out.acted(),
        _ => out,
    }
}

fn bad(code: ErrorCode, error: &'static str, why: &str) -> Refusal {
    Refusal::new(400, code, error, why)
}

fn denied(code: ErrorCode, why: &str) -> Refusal {
    Refusal::new(403, code, "request_denied", why)
}

fn unknown_ticket() -> Refusal {
    bad(
        codes::STS_UMA_0201,
        "invalid_grant",
        "That permission ticket is unknown, expired or already used.",
    )
}

fn permissions_json(all: &[Permission]) -> Json {
    all.iter().map(Permission::to_json).collect()
}

// A token's permissions, each with the token's own end.
fn with_expiry(row: &Json) -> Json {
    let exp = js::number(row.get("exp"));
    let all = Permission::of(row.get("permissions"));
    all.iter()
        .map(|one| {
            let mut one = one.to_json();
            if exp > 0 {
                one["exp"] = json!(exp);
            }
            one
        })
        .collect()
}

impl Uma {
    /// `store.spend()`: a ticket, once among every node's requests. It is
    /// given back where the operation that spent it is not kept.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn spend(&self, ticket: &Json) -> Spent {
        use sts_cluster::scheduler::{release_unless_committed, ClaimRefused};
        let deps = &self.shared.deps;
        let left = js::number(ticket.get("expiresAt")) - self.stores.now();
        let ttl_ms = ((left.max(1) + CLAIM_SKEW_S) * 1000) as f64;
        let key = js::member(ticket, "key");
        let here = realm::current_id();
        let asked = deps.claims.claim("uma.ticket", &key, &here, ttl_ms);
        match asked.await {
            Ok(claim) => {
                release_unless_committed(&deps.claims, &claim);
                Spent::Won
            }
            Err(ClaimRefused::Held) => Spent::Already,
            Err(ClaimRefused::Store(why)) => {
                tracing::error!(
                    "{}uma: a ticket could not be claimed: {why}",
                    tag(codes::STS_UMA_0001)
                );
                Spent::Unsaid
            }
        }
    }

    // `recordGrant()`.
    fn record_grant(
        &self,
        kind: &str,
        client: &str,
        ticket: Option<&Json>,
        code: Option<ErrorCode>,
        summary: String,
    ) {
        let of =
            |name| ticket.map_or_else(String::new, |t| js::member(t, name));
        let mut row = json!({
            "action": "uma.grant", "protocol": PROTOCOL, "actor": client,
            "target": of("resourceServer"),
            "outcome": if kind == "issued" { "success" } else { "refused" },
            "summary": summary,
            "detail": { "outcome": kind, "owner": of("owner"),
                        "resourceServer": of("resourceServer") },
        });
        if let Some(code) = code {
            row["errorCode"] = json!(code.to_string());
        }
        self.audit(row);
    }

    // The ticket a request presents, before it is spent.
    fn presented(&self, ask: &TicketAsk<'_>) -> Result<Json, Refusal> {
        let value = js::member_of(ask.body, "ticket");
        if value.is_empty() {
            return Err(bad(
                codes::STS_UMA_0201,
                "invalid_request",
                "The UMA grant takes the permission ticket the resource \
                 server handed the client, as ticket.",
            ));
        }
        let held = self.stores.ticket(&value);
        let record = |ticket: Option<&Json>, code, summary: &str| {
            let summary = summary.to_string();
            let client = ask.client_id;
            self.record_grant("refused", client, ticket, Some(code), summary);
        };
        let ends = [
            State::Granted,
            State::Denied,
            State::NeedsInfo,
            State::Submitted,
        ];
        let is_open = |row: &&Json| {
            row["rotated"] != true
                && !ends.iter().any(|end| row["state"] == end.name())
        };
        let Some(ticket) = held.as_ref().filter(is_open) else {
            record(
                held.as_ref(),
                codes::STS_UMA_0201,
                "A UMA ticket that is unknown, expired or ended was \
                 presented.",
            );
            return Err(unknown_ticket());
        };
        let of = js::member(ticket, "client");
        if !of.is_empty() && of != ask.client_id {
            record(
                Some(ticket),
                codes::STS_UMA_0203,
                "A UMA ticket was presented by a client other than the one \
                 that presented it first.",
            );
            return Err(bad(
                codes::STS_UMA_0203,
                "invalid_grant",
                "That permission ticket was presented by another client.",
            ));
        }
        Ok(ticket.clone())
    }

    // Whether what this ticket waits for leaves anything to decide.
    fn is_to_be_decided(&self, ticket: &Json) -> bool {
        let waits = js::member(ticket, "pendingId");
        waits.is_empty()
            || self
                .stores
                .pending_one(&waits)
                .is_some_and(|row| row["state"] == "approved")
    }

    async fn ticket_grant(
        self: Arc<Self>,
        ask: &TicketAsk<'_>,
        issuer: &dyn Issuer,
    ) -> Result<Json, Answer> {
        let ticket = self.presented(ask).map_err(answered)?;
        let said = |name| js::member_of(ask.body, name);
        let token = said("claim_token");
        let pushed = if token.is_empty() || !self.is_to_be_decided(&ticket) {
            None
        } else {
            let format = said("claim_token_format");
            self.pushed(ask.base, ask.client_id, &token, &format).await
        };
        let spent = match self.spend(&ticket).await {
            Spent::Won => None,
            Spent::Already => Some(codes::STS_UMA_0202),
            Spent::Unsaid => Some(codes::STS_UMA_0001),
        };
        if let Some(code) = spent {
            self.record_grant(
                "refused",
                ask.client_id,
                Some(&ticket),
                Some(code),
                "A UMA ticket already spent was presented again.".to_string(),
            );
            let why = "That permission ticket has already been used.";
            return Err(answered(bad(code, "invalid_grant", why)));
        }
        let sent = Arc::new(Sent {
            base: ask.base.to_string(),
            client: ask.client_id.to_string(),
            address: ask.address.to_string(),
            scope: said("scope"),
            pct: said("pct"),
            rpt: said("rpt"),
            pushed,
        });
        let (me, asked) = (self.clone(), sent.clone());
        let rt = tokio::runtime::Handle::current();
        let decided = self.shared.waiting(sent.address.clone(), move || {
            me.assess(&asked, ticket, &rt)
        });
        let granted = decided
            .await
            .map_err(|why| {
                tracing::error!(
                    "{}uma: a grant was not worked on: {why}",
                    tag(codes::STS_UMA_0208)
                );
                answered(undecided(codes::STS_UMA_0208))
            })?
            .map_err(answered)?;
        self.issue(&sent, granted, issuer).await
    }

    // Everything between the ticket and the token.
    fn assess(
        self: &Arc<Self>,
        sent: &Sent,
        mut ticket: Json,
        rt: &tokio::runtime::Handle,
    ) -> Result<Granted, Refusal> {
        let stores = &self.stores;
        let age_s = (stores.now() - js::number(ticket.get("issuedAt"))).max(0);
        ticket["client"] = json!(sent.client);
        stores.mark_ticket(&mut ticket, State::Presented);
        let end = |ticket: &mut Json, refusal: Refusal| {
            stores.mark_ticket(ticket, State::Denied);
            refusal
        };
        let held = Permission::of(ticket.get("permissions"));
        let registered = |id: &str| {
            let row = stores.resource(id);
            row.map_or_else(Vec::new, |row| {
                js::list(row.get("resource_scopes"))
            })
        };
        let asked = with_client_scopes(&held, &sent.scope, registered)
            .map_err(|no| end(&mut ticket, no))?;

        let pct = match sent.pct.as_str() {
            "" => None,
            value => {
                let row = stores.pct(value);
                let row = row.filter(|row| row["client"] == sent.client);
                Some(row.ok_or_else(|| {
                    end(
                        &mut ticket,
                        bad(
                            codes::STS_UMA_0206,
                            "invalid_grant",
                            "That persisted claims token is unknown, expired \
                             or another client's.",
                        ),
                    )
                })?)
            }
        };
        self.waited_for(&mut ticket)?;
        let (party, claims) = self.gathered(sent, &ticket, pct.as_ref());

        let old = match sent.rpt.as_str() {
            "" => None,
            token => {
                let old = self.upgradable(sent, &ticket, party.as_ref(), token);
                Some(old.ok_or_else(|| {
                    self.record_grant(
                        "refused",
                        &sent.client,
                        Some(&ticket),
                        Some(codes::STS_UMA_0204),
                        "An RPT presented for upgrade is not this client's, \
                         this requesting party's, or this resource server's."
                            .to_string(),
                    );
                    end(
                        &mut ticket,
                        bad(
                            codes::STS_UMA_0204,
                            "invalid_grant",
                            "That RPT cannot be upgraded with this ticket.",
                        ),
                    )
                })?)
            }
        };

        let all = self.decided(
            sent,
            &ticket,
            &asked,
            old.as_ref(),
            party.as_ref(),
            &claims,
            age_s,
        );
        let (permissions, is_whole) =
            self.outcome(sent, &mut ticket, party.as_ref(), &all, rt)?;
        // A policy that lets anybody in still names nobody.
        let Some(party) = party else {
            return Err(self.refuse_all(sent, &mut ticket, all.len(), 0));
        };
        Ok(Granted {
            ticket,
            party,
            claims,
            pct,
            old,
            permissions,
            is_whole,
        })
    }

    // The owner's answer, where the ticket waits for one (`gather()`).
    fn waited_for(&self, ticket: &mut Json) -> Result<(), Refusal> {
        let stores = &self.stores;
        let waits = js::member(ticket, "pendingId");
        if waits.is_empty() {
            return Ok(());
        }
        let row = stores.pending_one(&waits);
        let state = row.as_ref().map(|row| js::member(row, "state"));
        match state.as_deref() {
            Some("approved") => {
                stores.delete_pending(&waits);
                Ok(())
            }
            None | Some("refused") => {
                let code = match state {
                    Some(_) => codes::STS_UMA_0403,
                    None => codes::STS_UMA_0404,
                };
                stores.delete_pending(&waits);
                stores.mark_ticket(ticket, State::Denied);
                Err(denied(
                    code,
                    "The resource owner did not approve the request.",
                ))
            }
            Some(_) => {
                let life = stores.number("uma.ticketLifetimeS");
                let next = stores.rotate_ticket(ticket, State::Submitted, life);
                Err(submitted(
                    "The resource owner has not answered yet.",
                    &next,
                ))
            }
        }
    }

    // `gather()`: who asks, and what is known of them.
    fn gathered(
        &self,
        sent: &Sent,
        ticket: &Json,
        pct: Option<&Json>,
    ) -> (Option<Party>, Claims) {
        let mut claims = of_row(pct.and_then(|row| row.get("claims")));
        if let Some(pushed) = &sent.pushed {
            claims.extend(pushed.claims.clone());
            return (Some(pushed.party.clone()), claims);
        }
        let of = |row: &Json, source| {
            let subject = js::member(row, "requestingParty");
            self.party_of(&subject, source, "", &js::member(row, "acr"))
        };
        let party = pct
            .and_then(|row| of(row, "pct"))
            .or_else(|| of(ticket, "session"));
        (party, claims)
    }

    // The token a client asks to have more on.
    fn upgradable(
        &self,
        sent: &Sent,
        ticket: &Json,
        party: Option<&Party>,
        token: &str,
    ) -> Option<Json> {
        let oauth = &self.shared.deps.oauth.tokens;
        let now = self.stores.now();
        let claims = oauth
            .signer
            .verify_own(token, now)
            .inspect_err(|why| {
                tracing::debug!("uma: an RPT to upgrade: {why}");
            })
            .ok()?;
        let jti = js::member(&claims, "jti");
        let row = self.stores.rpt(&jti).filter(|_| !jti.is_empty())?;
        let exp = js::number(row.get("exp"));
        let is_its_own = row["client"] == sent.client
            && row["resourceServer"] == ticket["resourceServer"]
            && party.is_none_or(|one| row["requestingParty"] == one.id)
            && (exp <= 0 || exp > now)
            && !oauth.register.is_revoked(&jti);
        is_its_own.then_some(row)
    }

    #[allow(clippy::too_many_arguments)] // what one decision is made of
    fn decided(
        &self,
        sent: &Sent,
        ticket: &Json,
        asked: &[Permission],
        old: Option<&Json>,
        party: Option<&Party>,
        claims: &Claims,
        ticket_age_s: i64,
    ) -> Vec<Decision> {
        let held = Permission::of(old.and_then(|row| row.get("permissions")));
        let pairs = |all: &[Permission], stage: &'static str| {
            let mut out = Vec::new();
            for one in all {
                for scope in &one.scopes {
                    out.push((one.resource.clone(), scope.clone(), stage));
                }
            }
            out
        };
        let mut questions = pairs(asked, "assess");
        for more in pairs(&held, "upgrade") {
            let is_asked = |(id, scope, _): &(String, String, &str)| -> bool {
                *id == more.0 && *scope == more.1
            };
            if !questions.iter().any(is_asked) {
                questions.push(more);
            }
        }
        let owner = js::member(ticket, "owner");
        let pep = Pep::of(self, &owner);
        let flows = self
            .shared
            .registers
            .clients
            .declared_flows_of(&sent.client);
        let is_client_declared = flows.is_some_and(|flows| {
            let all = js::list(flows.get("grant_types"));
            all.iter().any(|one| one == GRANT_TYPE)
        });
        let decide = |(id, scope, stage): (String, String, &'static str)| {
            let row = self.stores.resource(&id);
            let verdict = match row.filter(|row| row["owner"] == owner) {
                None => Verdict::new(
                    Outcome::Refuse,
                    Layer::Protocol,
                    Some(codes::STS_UMA_0215),
                    "the resource is gone".to_string(),
                ),
                Some(resource) => {
                    let question = Question {
                        resource: &resource,
                        scope: &scope,
                        party,
                        client: &sent.client,
                        is_client_declared,
                        claims,
                        ticket_age_s,
                        has_rpt: old.is_some(),
                        stage,
                        is_dry: false,
                    };
                    pep.decide(&question).verdict
                }
            };
            Decision {
                resource: id,
                scope,
                verdict,
            }
        };
        questions.into_iter().map(decide).collect()
    }

    // What all of them come to: the permissions to issue, and whether they
    // are all that was asked for.
    fn outcome(
        self: &Arc<Self>,
        sent: &Sent,
        ticket: &mut Json,
        party: Option<&Party>,
        all: &[Decision],
        rt: &tokio::runtime::Handle,
    ) -> Result<(Vec<Permission>, bool), Refusal> {
        let of = |outcome| {
            all.iter().filter(move |one| one.verdict.outcome == outcome)
        };
        if let Some(fault) = of(Outcome::Fault).next() {
            let code = fault.verdict.code.unwrap_or(codes::STS_UMA_0208);
            self.stores.mark_ticket(ticket, State::Denied);
            self.record_grant(
                "fault",
                &sent.client,
                Some(ticket),
                Some(code),
                format!(
                    "A UMA permission could not be decided: {}.",
                    fault.verdict.why
                ),
            );
            return Err(undecided(code));
        }
        let mut missing: Vec<&str> = Vec::new();
        for name in of(Outcome::Need).flat_map(|one| &one.verdict.missing) {
            if !missing.contains(&name.as_str()) {
                missing.push(name);
            }
        }
        if of(Outcome::Need).next().is_some() {
            return Err(self.need_info(sent, ticket, &missing));
        }
        let permits = |asks: bool| {
            of(Outcome::Permit)
                .filter(move |one| one.verdict.approval == asks)
                .map(|one| (one.resource.as_str(), one.scope.as_str()))
        };
        let waiting = grouped(permits(true));
        if let (false, Some(party)) = (waiting.is_empty(), party) {
            return Err(self.submit(sent, ticket, party, &waiting, rt));
        }
        let granted = permits(false).count();
        let is_whole = granted == all.len();
        if granted == 0 || !(is_whole || self.is_on("uma.partialRpt")) {
            return Err(self.refuse_all(sent, ticket, all.len(), granted));
        }
        Ok((grouped(permits(false)), is_whole))
    }

    fn refuse_all(
        &self,
        sent: &Sent,
        ticket: &mut Json,
        asked: usize,
        granted: usize,
    ) -> Refusal {
        let code = codes::STS_UMA_0210;
        self.stores.mark_ticket(ticket, State::Denied);
        self.record_grant(
            "denied",
            &sent.client,
            Some(ticket),
            Some(code),
            format!(
                "A UMA request was denied: {asked} permission(s) asked, \
                 {granted} granted."
            ),
        );
        denied(code, "The request is denied.")
    }

    fn need_info(
        &self,
        sent: &Sent,
        ticket: &Json,
        missing: &[&str],
    ) -> Refusal {
        let code = codes::STS_UMA_0209;
        let life = self.stores.number("uma.ticketLifetimeS");
        let next = self.stores.rotate_ticket(ticket, State::NeedsInfo, life);
        self.record_grant(
            "need_info",
            &sent.client,
            Some(ticket),
            Some(code),
            format!(
                "A UMA request needs claims about the requesting party ({}).",
                missing.join(", ")
            ),
        );
        let claims: Json = missing
            .iter()
            .map(|name| {
                json!({ "name": name, "friendly_name": name,
                        "claim_token_format": [ID_TOKEN_FORMAT],
                        "issuer": [sent.base] })
            })
            .collect();
        Refusal::new(
            403,
            code,
            "need_info",
            "The authorization server needs claims about the requesting \
             party.",
        )
        .with("ticket", json!(next))
        .with("required_claims", claims)
        .with("redirect_user", json!(true))
    }

    // The owner is told that a request waits for them. The mail leaves once
    // the request is stored, and the portal lists it whether it does or not.
    fn tell_the_owner(
        &self,
        sent: &Sent,
        owner: &str,
        party: &Party,
        asked: &[Permission],
        pending: &str,
    ) {
        let username = self.name_of(owner);
        let Some(first) = asked.first().filter(|_| !username.is_empty()) else {
            return;
        };
        let deps = &self.shared.deps;
        let resource = self.stores.resource(&first.resource);
        let named = |name: &str| {
            let said = resource.as_ref().map(|row| js::member(row, name));
            said.filter(|said| !said.is_empty())
        };
        let resource = named("name").or_else(|| named("_id"));
        let life = self.stores.number("uma.pendingLifetimeS");
        let uses = MailUses::new(
            deps.mail.mail.clone(),
            deps.settings.clone(),
            Arc::new(|| chrono::Utc::now().timestamp_millis()),
        );
        let mut made = Made::default();
        let facts = json!({
            "requester": party.username, "client": sent.client,
            "resource": resource.unwrap_or_default(),
            "scopes": first.scopes.join(", "),
            // `Math.round()` of a number that is not negative.
            "expiresMinutes": ((life + 30) / 60).to_string(),
            "dedupKey": format!("uma-approval:{pending}"),
        });
        uses.uma_approval_requested(&username, &facts, &mut made);
        deps.mail.mail.send_after_commit(made.queued);
    }

    // `submit()`: the owner is asked, and the client told to come back.
    fn submit(
        self: &Arc<Self>,
        sent: &Sent,
        ticket: &mut Json,
        party: &Party,
        asked: &[Permission],
        rt: &tokio::runtime::Handle,
    ) -> Refusal {
        let stores = &self.stores;
        let owner = js::member(ticket, "owner");
        // How many wait is counted, so one request adds to it at a time.
        let _mine = match turn::of(&self.shared, rt, &owner) {
            Ok(mine) => mine,
            Err(no) => {
                let said = "temporarily_unavailable";
                return Refusal::new(503, no.code, said, no.why);
            }
        };
        let most = stores.number("uma.maxPendingPerOwner");
        let held = i64::try_from(stores.pending_of(&owner).len());
        if held.map_or(true, |held| held >= most) {
            stores.mark_ticket(ticket, State::Denied);
            return denied(
                codes::STS_UMA_0402,
                "The resource owner has too many requests waiting.",
            );
        }
        let life = stores.number("uma.pendingLifetimeS");
        let row = stores.save_pending(json!({
            "owner": owner, "ownerKind": ticket["ownerKind"],
            "requestingParty": party.id, "requester": party.username,
            "client": sent.client,
            "resourceServer": ticket["resourceServer"],
            "permissions": permissions_json(asked), "state": "pending",
            "expiresAt": stores.now() + life,
        }));
        let id = js::member(&row, "id");
        let mut carried = ticket.clone();
        carried["pendingId"] = json!(id);
        let life = stores.number("uma.ticketLifetimeS");
        let next = stores.rotate_ticket(&carried, State::Submitted, life);
        if ticket["ownerKind"] != "application" {
            self.tell_the_owner(sent, &owner, party, asked, &id);
        }
        self.audit(json!({
            "action": "uma.approval.request", "protocol": PROTOCOL,
            "actor": sent.client, "target": owner,
            "errorCode": codes::STS_UMA_0405.to_string(),
            "summary": format!(
                "A UMA request waits for its resource owner's approval ({} \
                 resource(s)).",
                asked.len()
            ),
            "detail": { "pending": id, "owner": owner,
                        "requestingParty": party.id },
        }));
        submitted(
            "The request waits for the resource owner's approval.",
            &next,
        )
    }

    // The token, and what is kept of it.
    async fn issue(
        &self,
        sent: &Sent,
        mut granted: Granted,
        issuer: &dyn Issuer,
    ) -> Result<Json, Answer> {
        let stores = &self.stores;
        let server = js::member(&granted.ticket, "resourceServer");
        let mut claims = Map::new();
        let held = permissions_json(&granted.permissions);
        claims.insert("permissions".into(), held.clone());
        let details = self.details_of(&server, &granted.permissions);
        if !details.is_empty() {
            claims.insert("authorization_details".into(), json!(details));
        }
        let asked = ToIssue {
            username: granted.party.username.clone(),
            audience: self.audience_of(&server),
            claims,
            most_s: stores.number("uma.rptLifetimeS"),
            with_refresh: self.is_on("uma.rptRefreshToken"),
            acr: granted.party.acr.clone(),
        };
        let ticket = &mut granted.ticket;
        let mut tokens = match issuer.issue(asked).await {
            Ok(tokens) => tokens,
            Err(NotIssued::Answered(answer)) => return Err(answer),
            Err(NotIssued::Policy(why)) => {
                let code = codes::STS_UMA_0217;
                stores.mark_ticket(ticket, State::Denied);
                self.record_grant(
                    "denied",
                    &sent.client,
                    Some(ticket),
                    Some(code),
                    format!("The issuance policy refused the RPT: {why}."),
                );
                return Err(answered(denied(code, "The request is denied.")));
            }
        };
        let token = js::member(&tokens, "access_token");
        let minted = sts_oauth::js::segment_json(&token, 1).map_err(|why| {
            tracing::error!(
                "{}uma: the token just issued is not read: {why}",
                tag(codes::STS_UMA_0208)
            );
            answered(undecided(codes::STS_UMA_0208))
        })?;
        let old = granted.old.as_ref();
        let upgraded = old.map(|row| js::member(row, "jti"));
        stores.save_rpt(json!({
            "jti": js::member(&minted, "jti"), "permissions": held,
            "resourceServer": server, "owners": [ticket["owner"]],
            "requestingParty": granted.party.id, "client": sent.client,
            "exp": js::number(minted.get("exp")),
            "upgradedFrom": upgraded.clone().unwrap_or_default(),
        }));
        if let Some(old) = old {
            let one = std::slice::from_ref(old);
            stores.revoke_rpts(one, "a UMA RPT upgraded");
            tokens["upgraded"] = json!(true);
        }
        let ticket = granted.ticket.clone();
        if let Some(pct) = self.pct_for(sent, &granted) {
            tokens["pct"] = json!(pct);
        }
        stores.mark_ticket(&mut granted.ticket, State::Granted);
        self.record_grant(
            "issued",
            &sent.client,
            Some(&ticket),
            None,
            format!(
                "An RPT was issued with {} permission(s){}{}.",
                granted.permissions.len(),
                if granted.is_whole {
                    ""
                } else {
                    " (a partial RPT)"
                },
                upgraded
                    .map(|jti| format!(", upgrading {jti}"))
                    .unwrap_or_default()
            ),
        );
        Ok(tokens)
    }

    // `pctFor()`: where this request taught something the last one had not.
    fn pct_for(&self, sent: &Sent, granted: &Granted) -> Option<String> {
        let party = &granted.party;
        if !["session", "claim_token"].contains(&party.source) {
            return None;
        }
        if let Some(row) = &granted.pct {
            let had = of_row(row.get("claims")).len();
            let is_same = row["requestingParty"] == party.id;
            if is_same && granted.claims.len() <= had {
                return None;
            }
        }
        let row = json!({
            "requestingParty": party.id, "client": sent.client,
            "claims": granted.claims, "acr": party.acr,
        });
        let life = self.stores.number("uma.pctLifetimeS");
        Some(self.stores.issue_pct(row, life))
    }

    fn field(&self, application: &str, name: &str) -> Json {
        let held = self.shared.registers.apps.get(application);
        held.map_or(Json::Null, |entry| entry["fields"][name].clone())
    }

    // `audienceOf()`.
    fn audience_of(&self, server: &str) -> Vec<String> {
        let declared = js::list(Some(&self.field(server, "oauthAudience")));
        if !declared.is_empty() {
            return declared;
        }
        let client = js::list(Some(&self.field(server, "oauthClientId")));
        let first = client.into_iter().next();
        vec![first.unwrap_or_else(|| server.to_string())]
    }

    // The permissions again as RFC 9396 details, for a resource of a type
    // its server declares.
    fn details_of(&self, server: &str, all: &[Permission]) -> Vec<Json> {
        let field = self.field(server, "oauthAuthorizationDetailsType");
        let rows = match field {
            Json::Array(rows) => rows,
            Json::Null => Vec::new(),
            one => vec![one],
        };
        let declared: Vec<String> = rows
            .iter()
            .filter_map(|one| match one {
                Json::String(text) => serde_json::from_str::<Json>(text)
                    .inspect_err(|e| {
                        tracing::debug!("uma: a declared type: {e}");
                    })
                    .ok(),
                one => Some(one.clone()),
            })
            .map(|one| js::member(&one, "type"))
            .filter(|name| !name.is_empty())
            .collect();
        let detail = |one: &Permission| {
            let row = self.stores.resource(&one.resource)?;
            let name = js::member(&row, "type");
            declared.contains(&name).then(|| {
                json!({ "type": name, "identifier": one.resource,
                        "actions": one.scopes })
            })
        };
        all.iter().filter_map(detail).collect()
    }

    // A live requesting party token of a resource server's.
    fn rpt_of(&self, answer: &Json, server: &str) -> Option<Json> {
        if answer["active"] != true {
            return None;
        }
        let jti = js::member(answer, "jti");
        let row = self.stores.rpt(&jti).filter(|_| !jti.is_empty())?;
        let exp = js::number(row.get("exp"));
        let is_live = exp <= 0 || exp > self.stores.now();
        (is_live && row["resourceServer"] == server).then_some(row)
    }
}

fn undecided(code: ErrorCode) -> Refusal {
    let why = "A permission could not be decided.";
    Refusal::new(500, code, "server_error", why)
}

const SUBMITTED: &str = "request_submitted";

fn submitted(why: &str, ticket: &str) -> Refusal {
    Refusal::new(403, codes::STS_UMA_0405, SUBMITTED, why)
        .with("ticket", json!(ticket))
        .with("interval", json!(POLL_INTERVAL_S))
}

fn not_admitted(no: Unadmitted) -> Answer {
    let mut out = Answer::refusal(no.code, no.status, no.error, &no.why);
    if let Some(challenge) = &no.challenge {
        out.set("WWW-Authenticate", challenge);
    }
    if let Some(nonce) = &no.nonce {
        out.set("DPoP-Nonce", nonce);
    }
    out
}

impl UserManagedAccess for Seam {
    // A hot path (every discovery and token request): no span.
    fn offered(&self) -> bool {
        self.family().is_some_and(|uma| uma.enabled())
    }

    #[tracing::instrument(level = "debug", skip_all)]
    fn grant<'a>(
        &'a self,
        ask: &'a TicketAsk<'a>,
        issuer: &'a dyn Issuer,
    ) -> Awaited<'a, Answer> {
        Box::pin(async move {
            let Some(uma) = self.family() else {
                return answered(undecided(codes::STS_UMA_0208));
            };
            match uma.ticket_grant(ask, issuer).await {
                Err(answer) => answer,
                Ok(tokens) => {
                    let mut out = Answer::json(tokens);
                    out.set("Cache-Control", "no-store");
                    out
                }
            }
        })
    }

    #[tracing::instrument(level = "debug", skip_all)]
    fn introspect<'a>(
        &'a self,
        ask: &'a EndpointAsk,
        introspection_of: &'a (dyn Fn() -> Json + Send + Sync),
    ) -> Awaited<'a, Introspected> {
        Box::pin(async move {
            let uma = self
                .family()
                .filter(|_| pat::is_presented(&ask.authorization));
            let Some(uma) = uma else {
                return Introspected::NotOurs;
            };
            let asking = Asking {
                base: &ask.base,
                method: "POST",
                htu: &format!("{}/oauth2/introspect", ask.base),
                authorization: &ask.authorization,
                dpop: ask.dpop.as_deref(),
                certificate: ask.peer.as_ref().map(|p| p.der.as_slice()),
            };
            let caller = match uma.authenticate(&asking).await {
                Ok(caller) => caller,
                Err(no) => return Introspected::Refused(not_admitted(no)),
            };
            let mut answer = introspection_of();
            let row = uma.rpt_of(&answer, &caller.resource_server);
            let (Some(row), Json::Object(all)) = (row, &mut answer) else {
                return Introspected::Said(json!({ "active": false }));
            };
            all.shift_remove("scope");
            all.insert("permissions".into(), with_expiry(&row));
            Introspected::Said(answer)
        })
    }

    #[tracing::instrument(level = "debug", skip_all)]
    fn permissions_for(&self, answer: &Json, client_id: &str) -> Option<Json> {
        let uma = self.family()?;
        let apps = &uma.shared.registers.apps;
        let server = js::member(&apps.for_client_id(client_id)?, "identifier");
        if server.is_empty() {
            return None;
        }
        let row = uma.rpt_of(answer, &server)?;
        Some(with_expiry(&row))
    }

    #[tracing::instrument(level = "debug", skip_all)]
    fn revoke_pct(&self, token: &str, client_id: Option<&str>) -> RevokedPct {
        let Some(uma) = self.family() else {
            return RevokedPct::NotFound;
        };
        let Some(row) = uma.stores.pct(token) else {
            return RevokedPct::NotFound;
        };
        if client_id.is_some_and(|client| row["client"] != client) {
            return RevokedPct::Anothers;
        }
        uma.stores.delete_pct(&js::member(&row, "key"));
        uma.audit(json!({
            "action": "uma.pct.revoke", "protocol": PROTOCOL,
            "actor": client_id.unwrap_or(""),
            "summary": "A UMA persisted claims token was revoked.",
        }));
        RevokedPct::Gone
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_submitted_request_is_an_act() {
        let is_an_act = |refusal: Refusal| {
            let response = answered(refusal).into_response();
            !sts_http::let_nobody_act(&response)
        };
        assert!(is_an_act(submitted("It waits.", "t1")));
        let code = codes::STS_UMA_0405;
        assert!(!is_an_act(Refusal::new(403, code, "request_denied", "No.")));
    }
}
