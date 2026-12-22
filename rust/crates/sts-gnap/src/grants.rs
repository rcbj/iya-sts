// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A grant from its request to its end (`gnap/gnap_grants.ts`; RFC 9635
//! sections 2 to 5, RFC 9767 section 4): asked for, approved without anybody
//! or by somebody, continued, modified, released and revoked.
//!
//! Every method here is one operation. An answer whose status is 500 is one
//! whose writes must not be kept.

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_crypto::jws_alg::Hash;

use crate::access;
use crate::application::{Application, KIND_CLIENT};
use crate::approval::Approval;
use crate::callers::{Caller, Kind};
use crate::delegation::{self, Act, ActQuestion};
use crate::issuing::{remembered_as, rights_in, within, Judging};
use crate::push::url_verdict;
use crate::refusal::Refusal;
use crate::request::{self, interact_acr_demand};
use crate::rights::{limits_raised, Rights, Stage};
use crate::service::{
    AuditRow, Event, Finish, Incoming, Outcome, Seen, Service, Signal,
    TokenMint,
};
use crate::store::{
    list, Claim, Grant, Once, Spent, Store, APPROVED, FINALIZED, PENDING,
    PROCESSING,
};
use crate::subject::{normal_name, Presenter, Subjects};
use crate::{js, merge, proof};

const USER_CODE_ALPHABET: &str = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
/// The realm's own authorization server, which has no path of its own.
const DEFAULT_SERVER: &str = "default";
const USER_CODE_ATTEMPTS: usize = 20;
const NOTE_LENGTH: usize = 200;
const REFERER_LENGTH: usize = 512;

/// The rules of GNAP's grants over one service.
pub struct Grants<'a, S, M> {
    pub(crate) service: &'a S,
    pub(crate) tokens: &'a M,
    pub(crate) store: Store<'a, S>,
}

/// What an endpoint answers.
#[derive(Clone, PartialEq)]
pub struct Answer {
    pub status: u16,
    /// The document, none for a 204.
    pub body: Option<Json>,
}

/// Never the document: it may carry a token.
impl std::fmt::Debug for Answer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Answer")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

impl Answer {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn ok(body: Json) -> Answer {
        Answer {
            status: 200,
            body: Some(body),
        }
    }

    pub(crate) const fn empty() -> Answer {
        Answer {
            status: 204,
            body: None,
        }
    }
}

/// Why a grant is over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    Issued,
    Revoked,
    Rejected,
    Expired,
}

impl Reason {
    /// The word its row keeps.
    pub const fn name(self) -> &'static str {
        match self {
            Reason::Issued => "issued",
            Reason::Revoked => "revoked",
            Reason::Rejected => "rejected",
            Reason::Expired => "expired",
        }
    }
}

/// Who ends a grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum By {
    Client,
    Administrator,
    Person,
    System,
}

/// How a grant is ended (`revokeGrantBy()`).
#[derive(Debug, Clone)]
pub struct Ending {
    pub by: By,
    pub actor: Option<String>,
    /// Where it was asked: `continuation`, `portal`…
    pub via: String,
    /// Why, when it is the service that ends it.
    pub why: Option<String>,
    /// The CAEP initiating entity, when it is not `by`'s own.
    pub entity: Option<String>,
    /// The audit row's action, when it is not `gnap.grant.revoke`.
    pub action: Option<&'static str>,
}

/// What a person at the approval page chose.
#[derive(Debug, Clone, Default)]
pub struct Selection {
    pub approve: bool,
    /// The tokens with the rights left ticked and their limits as lowered.
    pub tokens: Vec<Json>,
    pub subject: bool,
    /// Nobody was asked: they had approved the same before.
    pub remembered: bool,
}

/// Where the browser goes once an interaction is over.
#[derive(Clone, PartialEq, Eq)]
pub enum Finished {
    /// The client asked for no finish, or its finish is pushed.
    Here,
    /// To the client, with the hash and the interaction reference.
    Redirect(String),
}

/// Never the address: it carries the interaction reference.
impl std::fmt::Debug for Finished {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Finished::Here => "Here",
            Finished::Redirect(_) => "Redirect",
        })
    }
}

/// Whether anybody has to be asked.
struct Skip {
    skip: bool,
    for_person: bool,
    /// Why somebody has to be, where the client is trusted.
    needs: Option<(ErrorCode, String)>,
}

/// A continuation whose token is live and whose key is proved.
struct Continuing {
    grant: Grant,
    body: proof::Body,
    token: String,
    _key: proof::VerifiedKey,
}

/// `normaliseUserCode()`.
// A hot path, one string: no span.
pub fn normal_code(typed: &str) -> String {
    typed
        .to_uppercase()
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect()
}

fn no(
    code: ErrorCode,
    why: impl Into<String>,
    error: &'static str,
    status: u16,
) -> Refusal {
    Refusal::new(code, why).answered(error).status(status)
}

fn over() -> Refusal {
    no(
        codes::STS_GNAP_0131,
        "this grant request is finalized and cannot be continued.",
        "invalid_continuation",
        400,
    )
}

fn is_loopback_http(uri: &str) -> bool {
    let lower = uri.to_lowercase();
    ["localhost", "127.0.0.1", "[::1]"].iter().any(|host| {
        lower
            .strip_prefix("http://")
            .and_then(|rest| rest.strip_prefix(host))
            .is_some_and(|rest| rest.starts_with([':', '/']))
    })
}

fn component(text: &str) -> String {
    crate::token_zcap::encode_component(text)
}

/// The resource owner a session is of, as a grant keeps them.
fn owner_of(session: &Json, username: &str) -> Json {
    json!({
        "username": username,
        "sessionId": session["id"],
        "authTime": session["authTime"],
        "amr": session["amr"],
        "acr": session["acr"],
    })
}

/// The name of a session's person.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn person_at(session: &Json) -> String {
    normal_name(&js::or_empty(session["user"].get("username")))
}

impl<'a, S: Service, M: TokenMint> Grants<'a, S, M> {
    /// The rules over a service and its token formats.
    // A hot path that only borrows its arguments: no span.
    pub fn new(service: &'a S, tokens: &'a M) -> Self {
        Grants {
            service,
            tokens,
            store: Store::new(service),
        }
    }

    /// The rules of approval over the same service.
    // A hot path, one borrow: no span.
    pub fn approval_rules(&self) -> Approval<'a, S> {
        self.approval()
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn approval(&self) -> Approval<'a, S> {
        Approval::new(self.service)
    }

    /// `interactionHash()` (RFC 9635 section 4.2.3).
    #[tracing::instrument(level = "debug", skip_all, fields(method))]
    pub fn interaction_hash(
        &self,
        client_nonce: &str,
        server_nonce: &str,
        interact_ref: &str,
        endpoint: &str,
        method: &str,
    ) -> Result<String, Refusal> {
        let text =
            [client_nonce, server_nonce, interact_ref, endpoint].join("\n");
        let digest =
            interaction_digest(method, text.as_bytes(), |name, data| {
                self.service.digest(name, data)
            });
        digest.ok_or_else(|| {
            Refusal::failed(format!(
                "the interaction hash method \"{method}\" cannot be computed."
            ))
        })
    }

    // -- section 2: the request ---------------------------------------------

    /// `createGrant()`: a grant request (RFC 9635 section 2), or a token
    /// derived from another (RFC 9767 section 4). An empty `server` is the
    /// realm's own.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn create(
        &self,
        incoming: &Incoming<'_>,
        server: &str,
    ) -> Result<Answer, Refusal> {
        let server = if server.is_empty() {
            DEFAULT_SERVER
        } else {
            server
        };
        let body = proof::read_body(&incoming.request, incoming.raw.to_vec())?;
        let asked =
            request::grant_request(body.json.as_ref().unwrap_or(&Json::Null))?;
        let existing = asked["existingAccessToken"].as_str();
        let kind = if existing.is_some() {
            Kind::ResourceServer
        } else {
            Kind::Client
        };
        let caller = self
            .identify(incoming, &body, &asked["client"], kind)
            .await?;
        let method = caller.key.key().proof.method.name();
        if !self.offers(server, "key_proofs_supported", method) {
            return Err(no(
                codes::STS_GNAP_0110,
                format!(
                    "this authorization server does not accept the \
                     \"{method}\" proofing method (see key_proofs_supported)."
                ),
                "invalid_client",
                401,
            ));
        }
        let name = caller.app.identifier.clone();
        self.count(&name, "grant.requested", json!({}));
        let mut tokens = list(&asked["tokens"]).to_vec();
        let mut narrowed = Vec::new();
        let mut requirement = json!({
            "interaction": "skippable", "acr": [], "always": [],
            "byRight": {},
        });
        if existing.is_none() {
            let judging = Judging {
                server: server.to_string(),
                approval: "pending",
                ..Judging::default()
            };
            let judged = self
                .judge_requested(&judging, &caller.app, &tokens)
                .await
                .inspect_err(|e| self.count_refused(&name, e))?;
            tokens = judged.tokens;
            narrowed = judged.narrowed;
            requirement = judged.requirement;
        }
        let mut names = vec![name.clone()];
        names.extend(caller.app.values("oauthClientId"));
        let presenter = Presenter {
            client: name.clone(),
            names,
            issuer: incoming.issuer.to_string(),
        };
        let named =
            Subjects::new(self.service).resolve(&asked["user"], &presenter)?;
        let mut grant =
            self.record_request(incoming, server, &caller, &asked, |row| {
                row["request"]["tokens"] = Json::Array(tokens.clone());
                row["userHint"] = json!(named.username);
                row["userVerified"] = json!(named.verified);
                row["narrowed"] = Json::Array(narrowed);
                row["requirement"] = requirement.clone();
            });
        if let Some(existing) = existing {
            return self
                .derive(incoming, &mut grant, &caller.app, &tokens, existing)
                .await;
        }
        let mut response = json!({});
        if self.service.settings().instance_ids
            && caller.instance.is_none()
            && !Self::is_reference(caller.key.key())
        {
            let key = caller.key.key();
            let id = self.store.instance_id_for(&name, &key.identity);
            self.store.put_instance(
                &id,
                json!({
                    "identifier": name,
                    "key": key.value,
                    "classInstance": caller.class_instance,
                }),
            );
            response["instance_id"] = json!(id);
        }
        // Only what its entry says, and never of an entry or a key nobody
        // registered.
        let trusted = caller.app.value("gnapSkipInteraction").as_deref()
            == Some("TRUE")
            && !caller.created
            && !caller.class_instance;
        let skip = skip_verdict(trusted, &asked, &named, &requirement);
        if skip.skip {
            let person = named.username.filter(|_| skip.for_person);
            return self
                .without_anybody(
                    incoming,
                    &mut grant,
                    &caller.app,
                    &asked,
                    &tokens,
                    person.map(|name| (name, named.may_act)),
                    response,
                )
                .await;
        }
        if !js::truthy(&asked["interact"]) {
            return self
                .without_interaction(
                    incoming,
                    &mut grant,
                    named.username.as_deref(),
                    skip.needs.filter(|_| trusted),
                    response,
                )
                .await;
        }
        let started = match self.push_address(&asked["interact"]).await {
            Ok(()) => self.start(
                incoming,
                &mut grant,
                &caller.app,
                &asked["interact"],
            ),
            Err(e) => Err(e),
        };
        match started {
            Ok(interact) => {
                response["interact"] = interact;
                response["continue"] =
                    self.continue_member(incoming, &mut grant);
                self.store.save(&mut grant, "pending interaction");
                Ok(Answer::ok(response))
            }
            Err(e) => {
                self.reject(&mut grant, &format!("refused: {}", e.why));
                self.count_refused(&name, &e);
                Err(e)
            }
        }
    }

    fn count_refused(&self, client: &str, refusal: &Refusal) {
        let detail = json!({ "gnapError": refusal.gnap_error });
        self.count(client, "grant.refused", detail);
    }

    fn reject(&self, grant: &mut Grant, note: &str) {
        self.finalize(grant, note, Reason::Rejected, None);
    }

    fn record_request(
        &self,
        incoming: &Incoming,
        server: &str,
        caller: &Caller,
        asked: &Json,
        judged: impl FnOnce(&mut Json),
    ) -> Grant {
        let name = &caller.app.identifier;
        let key = caller.key.key();
        let method = key.proof.method;
        let referer = incoming
            .request
            .lines("referer")
            .first()
            .map(|r| js::slice(r, REFERER_LENGTH).to_string())
            .filter(|r| !r.is_empty());
        let lifetime = match self.service.settings().grant_lifetime_s {
            n if n > 0 => n,
            _ => 86_400,
        };
        let path = if server == DEFAULT_SERVER {
            String::new()
        } else {
            format!("/{server}")
        };
        let spki = if method == crate::keys::Method::Mtls {
            self.presented_spki(incoming)
        } else {
            String::new()
        };
        let mut row = json!({
            "as": server,
            "grantEndpoint": format!("{}{path}/gnap", incoming.base),
            "referer": referer,
            "client": {
                "identifier": name,
                "instanceId": caller.instance,
                "key": key.value,
                "keyIdentity": key.identity,
                "proof": method.name(),
                "certSpki": spki,
                "display": caller.display,
                "classId": caller.class_id,
                "classIdDeclared": caller.class_id_declared,
                "classInstance": caller.class_instance,
            },
            "request": {
                "tokens": asked["tokens"],
                "multiple": asked["multiple"],
                "subject": asked["subject"],
                "interact": asked["interact"],
            },
            "userHint": null,
            "userVerified": false,
            "ro": null,
            "decision": null,
            "delivered": false,
            "polls": 0,
            "grantExpiresAt": self.service.now() + lifetime,
            "subjectAuthorizedBy": null,
            "finalization": null,
            "approval": "pending",
            "narrowed": [],
            "requirement": null,
            "ownerApproval": null,
        });
        judged(&mut row);
        let count = list(&row["request"]["tokens"]).len();
        let mut grant = self.store.new_grant(row);
        self.store.save(
            &mut grant,
            &format!("requested by {name} ({})", method.name()),
        );
        self.audit(AuditRow {
            action: "gnap.grant.request",
            outcome: Outcome::Success,
            channel: "http",
            actor: name.clone(),
            target: name.clone(),
            summary: "A GNAP grant was requested".to_string(),
            detail: json!({
                "grant": grant.id(),
                "as": server,
                "tokens": count,
                "subject": js::truthy(&asked["subject"]),
                "created": caller.created,
            }),
        });
        grant
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn presented_spki(&self, incoming: &Incoming) -> String {
        incoming
            .peer
            .and_then(|p| self.service.spki_thumbprint(&p.certificate))
            .unwrap_or_default()
    }

    /// A grant nobody has to be asked about.
    #[allow(clippy::too_many_arguments)]
    async fn without_anybody(
        &self,
        incoming: &Incoming<'_>,
        grant: &mut Grant,
        app: &Application,
        asked: &Json,
        tokens: &[Json],
        person: Option<(String, Option<Json>)>,
        mut response: Json,
    ) -> Result<Answer, Refusal> {
        let subject = person.is_some() && js::truthy(&asked["subject"]);
        let question = person.as_ref().map(|(name, may_act)| {
            let mut formats: Vec<String> = Vec::new();
            for one in list(&asked["user"]["assertions"]) {
                let format = js::or_empty(one.get("format"));
                if !format.is_empty() && !formats.contains(&format) {
                    formats.push(format);
                }
            }
            let formats = formats.join(", ");
            ActQuestion {
                act: Act::Impersonation,
                actor: app.clone(),
                subject: name.clone(),
                targets: self.resource_servers_for(&rights_in(tokens)),
                may_act: may_act.clone(),
                consumed: (
                    "user assertion".to_string(),
                    formats.clone(),
                    "signed by this realm and verified (RFC 9635 section 2.4)"
                        .to_string(),
                ),
                format: formats,
                grant: grant.id().to_string(),
            }
        });
        let decided = question
            .as_ref()
            .map(|q| self.delegated(grant, q))
            .transpose()
            .inspect_err(|e| self.count_refused(&app.identifier, e))?;
        grant["ro"] = person.map_or(Json::Null, |(name, _)| {
            json!({
                "username": name, "sessionId": null,
                "authTime": self.service.now(), "amr": ["assertion"],
                "acr": null,
            })
        });
        grant["approval"] = json!("skipped");
        self.store.decide(
            grant,
            json!({ "approved": true, "tokens": tokens, "subject": subject }),
        );
        grant["subjectAuthorizedBy"] = if subject {
            json!("delegation")
        } else {
            Json::Null
        };
        let before = list(&grant["tokens"]).len();
        let released = self.release(incoming, grant).await;
        if let (Some(q), Some(decided)) = (&question, &decided) {
            let made = tokens_since(grant, before);
            delegation::record(self.service, q, decided, Some(&made));
        }
        if let (Json::Object(more), Some(map)) =
            (released?, response.as_object_mut())
        {
            map.extend(more);
        }
        self.count(&app.identifier, "grant.immediate", json!({}));
        Ok(Answer::ok(response))
    }

    /// Ask the delegation policy, recording and ending the grant when it
    /// refuses.
    fn delegated(
        &self,
        grant: &mut Grant,
        question: &ActQuestion,
    ) -> Result<Vec<delegation::Decided>, Refusal> {
        let outcome = delegation::decide(self.service, question);
        let Some(refused) = outcome.refused else {
            return Ok(outcome.decided);
        };
        delegation::record(self.service, question, &outcome.decided, None);
        self.close(grant, &format!("refused: {}", refused.why));
        Err(refused)
    }

    fn close(&self, grant: &mut Grant, note: &str) {
        grant["state"] = json!(FINALIZED);
        self.store.save(grant, note);
    }

    /// A request that needs somebody and offers no way to ask them.
    async fn without_interaction(
        &self,
        incoming: &Incoming<'_>,
        grant: &mut Grant,
        named: Option<&str>,
        needs: Option<(ErrorCode, String)>,
        mut response: Json,
    ) -> Result<Answer, Refusal> {
        let client = grant.client().to_string();
        let approval = self.approval();
        if let Some(owner) = named.filter(|_| approval.available()) {
            if let Err(e) = approval
                .queue(grant, owner, "", "no interaction offered")
                .await
            {
                self.reject(grant, &format!("refused: {}", e.why));
                self.count_refused(&client, &e);
                return Err(e);
            }
            self.note_queued(grant, owner, "", "no interaction offered");
            response["continue"] = self.continue_member(incoming, grant);
            self.store.save(grant, "waiting for its resource owner");
            return Ok(Answer::ok(response));
        }
        self.reject(
            grant,
            "refused: interaction required and the client offers none",
        );
        let because = needs
            .as_ref()
            .map(|(_, why)| format!(" ({why})"))
            .unwrap_or_default();
        let refusal = Refusal::new(
            needs.map_or(codes::STS_GNAP_0113, |(code, _)| code),
            format!(
                "this request needs the resource owner's approval{because} \
                 and the client offered no way to interact (RFC 9635 section \
                 2.5)."
            ),
        )
        .answered("invalid_interaction");
        self.count_refused(&client, &refusal);
        Err(refusal)
    }

    fn note_queued(&self, grant: &Grant, owner: &str, by: &str, via: &str) {
        self.count(grant.client(), "grant.owner_queued", json!({}));
        self.audit(AuditRow {
            action: "gnap.grant.owner-queued",
            outcome: Outcome::Success,
            channel: "http",
            actor: grant.client().to_string(),
            target: owner.to_string(),
            summary: "A GNAP grant waits for its resource owner's approval \
                      on the portal"
                .to_string(),
            detail: json!({
                "grant": grant.id(), "via": via, "requestedBy": by,
                "expiresAt": grant["ownerApproval"]["expiresAt"],
            }),
        });
    }

    // -- section 2.5: interaction --------------------------------------------

    async fn push_address(&self, interact: &Json) -> Result<(), Refusal> {
        let finish = &interact["finish"];
        let uri = match finish["uri"].as_str() {
            Some(uri) if finish["method"] == "push" && !uri.is_empty() => uri,
            _ => return Ok(()),
        };
        self.service.push_address(uri).await.map_err(|e| {
            Refusal::new(e.code, format!("{} (RFC 9635 section 11.34).", e.why))
                .answered("invalid_interaction")
        })
    }

    fn new_user_code(&self) -> Option<String> {
        let length = match self.service.settings().user_code_length {
            0 => 8,
            n => n.clamp(6, 8),
        };
        (0..USER_CODE_ATTEMPTS)
            .map(|_| {
                self.service
                    .random_code(USER_CODE_ALPHABET, length as usize)
            })
            .find(|code| {
                code.len() == length as usize
                    && !self.store.user_code_taken(code)
            })
    }

    /// The finish a client asked for, when it may be used.
    fn finish_for(
        &self,
        server: &str,
        app: &Application,
        finish: &Json,
    ) -> Result<Json, Refusal> {
        let method = finish["method"].as_str().unwrap_or("");
        let settings = self.service.settings();
        if !["redirect", "push"].contains(&method)
            || !self.offers(
                server,
                "interaction_finish_methods_supported",
                method,
            )
        {
            return Ok(Json::Null);
        }
        let bad = |code, why: &str| {
            Err(Refusal::new(code, why).answered("invalid_interaction"))
        };
        let uri = js::or_empty(finish.get("uri"));
        let registered = app.finish_uris.contains(&uri);
        if !settings.accepts_unregistered_addresses && !registered {
            return bad(
                codes::STS_GNAP_0101,
                "the interaction finish URI is not registered for this \
                 client instance, and in product mode only a registered one \
                 is used (RFC 9635 sections 2.5.2 and 11.18).",
            );
        }
        if method == "push" {
            url_verdict(&uri, &settings.push).map_err(|e| {
                Refusal::new(
                    e.code,
                    format!("{} (RFC 9635 section 11.34).", e.why),
                )
                .answered("invalid_interaction")
            })?;
        }
        if !settings.accepts_unregistered_addresses
            && uri.to_lowercase().starts_with("http:")
            && !is_loopback_http(&uri)
        {
            return bad(
                codes::STS_GNAP_0103,
                "the finish URI must be https, localhost, or an application \
                 scheme (RFC 9635 section 2.5.2.1).",
            );
        }
        if !registered {
            self.service.seen(&Seen {
                identifier: &app.identifier,
                kind: Some(KIND_CLIENT),
                fields: vec![("gnapFinishUri", uri)],
                ..Seen::default()
            });
        }
        Ok(finish.clone())
    }

    /// `startInteraction()`: the ways this server can reach the resource
    /// owner that the client can use (sections 2.5 and 3.3).
    fn start(
        &self,
        incoming: &Incoming,
        grant: &mut Grant,
        app: &Application,
        interact: &Json,
    ) -> Result<Json, Refusal> {
        let server = js::or_empty(grant.get("as"));
        let modes = app.values("gnapInteractionStartModes");
        let asked: Vec<String> =
            list(&interact["start"]).iter().map(js::string).collect();
        let known = crate::model::registry_values("start-modes");
        let usable: Vec<&String> = asked
            .iter()
            .filter(|mode| {
                known.contains(&mode.as_str())
                    && self.offers(
                        &server,
                        "interaction_start_modes_supported",
                        mode,
                    )
                    && (modes.is_empty() || modes.contains(mode))
            })
            .collect();
        let finish = &interact["finish"];
        let will_push = finish["method"] == "push"
            && self.offers(
                &server,
                "interaction_finish_methods_supported",
                "push",
            );
        if usable.is_empty() && !will_push {
            let offered = if asked.is_empty() {
                "none".to_string()
            } else {
                asked.join(", ")
            };
            return Err(Refusal::new(
                codes::STS_GNAP_0100,
                format!(
                    "none of the interaction start modes offered ({offered}) \
                     is supported for this client, and this authorization \
                     server cannot reach the resource owner another way (RFC \
                     9635 section 2.5)."
                ),
            )
            .answered("invalid_interaction"));
        }
        let finish = self.finish_for(&server, app, finish)?;
        let code = usable
            .iter()
            .any(|m| m.starts_with("user_code"))
            .then(|| {
                self.new_user_code().ok_or_else(|| {
                    Refusal::failed("no unused user code could be made.")
                })
            })
            .transpose()?;
        let lifetime = match self.service.settings().interaction_lifetime_s {
            0 => 600,
            n => n,
        };
        let mut out = json!({});
        let mut started = json!({});
        let approve = self.store.handle(18);
        self.store
            .put_interaction(&format!("approve:{approve}"), grant.id());
        for mode in &usable {
            let name = mode.as_str();
            match (name, &code) {
                ("redirect" | "app", _) => {
                    let id = self.store.handle(18);
                    self.store
                        .put_interaction(&format!("{name}:{id}"), grant.id());
                    let path = if name == "app" { "app" } else { "interact" };
                    out[name] = json!(format!(
                        "{}/gnap/{path}/{id}",
                        incoming.gnap_base
                    ));
                    started[name] = json!({ "id": id, "used": false });
                }
                (_, Some(code)) => {
                    self.store.put_user_code(code, grant.id());
                    out[name] = if name == "user_code" {
                        json!(code)
                    } else {
                        json!({
                            "code": code,
                            "uri": format!("{}/gnap/code", incoming.gnap_base),
                        })
                    };
                    started[name] = json!({ "code": code, "used": false });
                }
                _ => {}
            }
        }
        let mut nonce = Json::Null;
        if js::truthy(&finish) {
            nonce = json!(self.service.random_id(15));
            out["finish"] = nonce.clone();
        }
        out["expires_in"] = json!(lifetime);
        let until = self.service.now() + lifetime;
        grant["interaction"] = json!({
            "modes": started, "finish": finish, "serverNonce": nonce,
            "expiresAt": until, "started": null, "decided": false,
            "decision": null, "interactRef": null, "approvalId": approve,
            "hints": interact["hints"],
        });
        grant["state"] = json!(PENDING);
        grant["expiresAt"] = json!(until);
        for mode in usable {
            let what = format!("interaction.{mode}");
            self.count(&app.identifier, &what, json!({}));
        }
        Ok(out)
    }

    /// `continueMember()`: the `continue` member of an answer (section 3.1).
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn continue_member(
        &self,
        incoming: &Incoming,
        grant: &mut Grant,
    ) -> Json {
        let value = self.store.issue_continuation(grant);
        let wait = self
            .approval()
            .wait_for(grant)
            .unwrap_or_else(|| self.service.settings().continue_wait_s.max(0));
        grant["continueNotBefore"] = json!(self.service.now() + wait);
        json!({
            "access_token": { "value": value },
            "uri": format!("{}/gnap/continue/{}", incoming.base, grant.id()),
            "wait": wait,
        })
    }

    // -- what an approved grant releases -------------------------------------

    /// `release()`: the tokens and subject information of a decision, once.
    async fn release(
        &self,
        incoming: &Incoming<'_>,
        grant: &mut Grant,
    ) -> Result<Json, Refusal> {
        let decision = grant["decision"].clone();
        let decided = list(&decision["tokens"]);
        let app = self.client_of(grant);
        let judging = Judging {
            server: js::or_empty(grant.get("as")),
            owner: grant["ro"].clone(),
            approval: approval_word(&grant["approval"]),
        };
        let ctx = self.context(&judging, &app, decided).await;
        let judged = self.judge_with(&judging, &ctx, decided, Stage::Issue)?;
        if !judged.narrowed.is_empty() {
            let mut all = list(&grant["narrowed"]).to_vec();
            all.extend(judged.narrowed);
            grant["narrowed"] = Json::Array(all);
        }
        let mut out = json!({});
        if !judged.tokens.is_empty() {
            if let Some(issued) =
                self.issue_tokens(incoming, grant, &judged.tokens).await?
            {
                out["access_token"] = issued;
            }
        }
        if js::truthy(&decision["subject"]) {
            self.release_owner(incoming, grant, &mut out).await?;
        }
        if let Some(over) = self.ended_meanwhile(grant) {
            return Err(over);
        }
        let access = rights_in(&judged.tokens);
        let bearer: Vec<Json> = judged
            .tokens
            .iter()
            .filter(|token| js::truthy(&token["bearer"]))
            .flat_map(|token| list(&token["access"]))
            .cloned()
            .collect();
        grant["state"] = json!(APPROVED);
        grant["delivered"] = json!(true);
        for (name, more) in
            [("approvedAccess", access), ("approvedBearerAccess", bearer)]
        {
            let all = access::union(list(&grant[name]), &more);
            grant[name] = Json::Array(all);
        }
        let continues = self.service.settings().continue_after_approval;
        if continues {
            out["continue"] = self.continue_member(incoming, grant);
        }
        self.store.decide(grant, decision);
        self.store.save(grant, "approved and released");
        if !continues {
            self.finalize(
                grant,
                "released with no continuation offered",
                Reason::Issued,
                None,
            );
        }
        self.count(grant.client(), "grant.approved", json!({}));
        let count = match out.get("access_token") {
            None => 0,
            Some(Json::Array(all)) => all.len(),
            Some(_) => 1,
        };
        self.audit(AuditRow {
            action: "gnap.grant.approve",
            outcome: Outcome::Success,
            channel: "http",
            actor: actor_of(grant),
            target: grant.client().to_string(),
            summary: "A GNAP grant was approved and released".to_string(),
            detail: json!({
                "grant": grant.id(),
                "tokens": count,
                "subject": out.get("subject").is_some(),
            }),
        });
        Ok(out)
    }

    /// The subject information, when an interaction or a delegation
    /// decision authorized it, and once for each.
    async fn release_owner(
        &self,
        incoming: &Incoming<'_>,
        grant: &mut Grant,
        out: &mut Json,
    ) -> Result<(), Refusal> {
        let authorized = grant["subjectAuthorizedBy"].clone();
        if authorized == "interaction" || authorized == "delegation" {
            let released = self.release_subject(incoming, grant).await?;
            if released.get("sub_ids").is_some()
                || released.get("assertions").is_some()
            {
                out["subject"] = released;
                grant["subjectReleasedAt"] = json!(self.service.now());
                grant["subjectReleasedBy"] = authorized;
            }
        } else if !js::truthy(&grant["subjectReleasedAt"]) {
            tracing::warn!(
                code = %codes::STS_GNAP_0793,
                grant = grant.id(),
                "gnap: a grant was to release subject information that \
                 neither an interaction nor a delegation decision \
                 authorized; none was released"
            );
        }
        grant["subjectAuthorizedBy"] = Json::Null;
        Ok(())
    }

    // -- RFC 9767 section 4: derivation --------------------------------------

    async fn derive(
        &self,
        incoming: &Incoming<'_>,
        grant: &mut Grant,
        app: &Application,
        requested: &[Json],
        existing: &str,
    ) -> Result<Answer, Refusal> {
        let denied = |code, why: String| no(code, why, "request_denied", 403);
        if !self.service.settings().token_derivation {
            return Err(denied(
                codes::STS_GNAP_0510,
                "token derivation is not offered by this authorization \
                 server (RFC 9767 section 4)."
                    .to_string(),
            ));
        }
        let held = self
            .store
            .token_by_value(existing)
            .filter(|record| self.is_active(record))
            .ok_or_else(|| {
                Refusal::new(
                    codes::STS_GNAP_0511,
                    "the existing access token is not active at this \
                     authorization server (RFC 9767 section 4).",
                )
            })?;
        if let Some(ended) = self.token_problem(&held) {
            return Err(Refusal::new(
                codes::STS_GNAP_0733,
                format!(
                    "the existing access token is not active at this \
                     authorization server: {} (RFC 9767 section 4).",
                    ended.why
                ),
            ));
        }
        let mut names = vec![app.identifier.clone()];
        names.extend(app.values("gnapResourceServerUri"));
        let audience = list(&held["aud"]);
        if !audience.is_empty()
            && !audience.iter().any(|a| names.iter().any(|n| a == n))
        {
            return Err(denied(
                codes::STS_GNAP_0512,
                "the existing access token was not issued for use at this \
                 resource server, so it cannot derive a token (RFC 9767 \
                 section 4)."
                    .to_string(),
            ));
        }
        let original = list(&held["access"]);
        let asked = rights_in(requested);
        let downstream = self.resource_servers_for(&asked);
        {
            let server = js::or_empty(grant.get("as"));
            let ports = self.policies(&server, &app.identifier);
            let rights = Rights::new(&ports);
            if delegation::derivation_widens(&rights, original, &asked)
                .is_some()
            {
                return Err(denied(
                    codes::STS_GNAP_0513,
                    "a derived token must not carry more access than the \
                     token it is derived from (RFC 9767 section 4)."
                        .to_string(),
                ));
            }
        }
        let any_bearer = requested.iter().any(|t| js::truthy(&t["bearer"]));
        if js::truthy(&held["key"]) && any_bearer {
            return Err(denied(
                codes::STS_GNAP_0513,
                "a bearer token must not be derived from a key-bound one \
                 (RFC 9767 section 4)."
                    .to_string(),
            ));
        }
        if let Some(raised) = limits_raised(original, &asked) {
            return Err(denied(
                codes::STS_GNAP_0868,
                format!(
                    "a derived token must not carry more than the token it \
                     is derived from: {raised} (RFC 9767 section 4)."
                ),
            ));
        }
        let chain = delegation::actor_chain_for(
            self.service.max_depth(),
            &app.identifier,
            Some(&held["act"]),
            &js::or_empty(held.get("instanceId")),
            &js::or_empty(grant.get("grantEndpoint")),
        )?;
        let person = held["username"].as_str().filter(|n| !n.is_empty());
        let judging = Judging {
            server: js::or_empty(grant.get("as")),
            owner: person.map_or(
                Json::Null,
                |name| json!({ "username": name, "amr": ["derived"] }),
            ),
            approval: "derived",
        };
        let judged = match self.judge_requested(&judging, app, requested).await
        {
            Ok(judged) => judged,
            Err(e) => {
                self.close(grant, &format!("refused: {}", e.why));
                return Err(e);
            }
        };
        let first = self
            .store
            .grant(held["grantId"].as_str().unwrap_or(""))
            .map(|g| g["ro"].clone())
            .unwrap_or(Json::Null);
        self.unseen(
            grant,
            original,
            &judged.tokens,
            &judged.requirement,
            &first,
        )?;
        let question = ActQuestion {
            act: Act::Derivation,
            actor: app.clone(),
            subject: person.map_or_else(
                || js::or_empty(held.get("instanceId")),
                str::to_string,
            ),
            targets: downstream,
            may_act: None,
            format: String::new(),
            consumed: (
                "access_token".to_string(),
                js::or_empty(held.get("jti")),
                "the existing_access_token, issued by this realm and active"
                    .to_string(),
            ),
            grant: grant.id().to_string(),
        };
        let decided = self.delegated(grant, &question)?;
        let or_null = |value: &Json| {
            Some(value.clone()).filter(js::truthy).unwrap_or(Json::Null)
        };
        grant["ro"] = person.map_or(Json::Null, |name| {
            json!({
                "username": name, "sessionId": null, "authTime": held["iat"],
                "amr": ["derived"], "acr": or_null(&first["acr"]),
            })
        });
        grant["derivedFrom"] = held["jti"].clone();
        grant["limitsGrant"] = match or_null(&held["grant"]) {
            Json::Null => or_null(&held["grantId"]),
            grant => grant,
        };
        grant["actorChain"] = chain;
        grant["approval"] = json!("derived");
        grant["narrowed"] = Json::Array(judged.narrowed);
        self.store.decide(
            grant,
            json!({
                "approved": true, "tokens": judged.tokens, "subject": false,
            }),
        );
        let before = list(&grant["tokens"]).len();
        let released = self.release(incoming, grant).await;
        let made = tokens_since(grant, before);
        delegation::record(self.service, &question, &decided, Some(&made));
        let body = released?;
        self.count(&app.identifier, "rs.derivation", json!({}));
        Ok(Answer::ok(body))
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn is_active(&self, record: &Json) -> bool {
        let exp = js::number_or_zero(record.get("exp"));
        !js::truthy(&record["revoked"])
            && (exp == 0.0 || exp >= self.service.now() as f64)
            && !self.service.is_revoked(&js::or_empty(record.get("jti")))
    }

    /// Whether a derived right goes beyond what its owner saw or how they
    /// had signed in.
    fn unseen(
        &self,
        grant: &mut Grant,
        original: &[Json],
        tokens: &[Json],
        needs: &Json,
        owner: &Json,
    ) -> Result<(), Refusal> {
        let always = list(&needs["always"]);
        let rights = rights_in(tokens);
        let unseen = rights.iter().find(|right| {
            right.is_object()
                && always.contains(&right["type"])
                && !access::covers(original, std::slice::from_ref(*right))
        });
        if let Some(right) = unseen {
            self.close(grant, "refused: a derived right needs its owner");
            return Err(no(
                codes::STS_GNAP_0895,
                format!(
                    "a right of type \"{}\" needs its resource owner on the \
                     approval page, and a derived token adds it without \
                     anybody having seen it (RFC 9767 section 4).",
                    js::string(&right["type"])
                ),
                "request_denied",
                403,
            ));
        }
        let session = json!({ "acr": owner["acr"], "amr": owner["amr"] });
        let unmet: Vec<String> = list(&needs["acr"])
            .iter()
            .map(js::string)
            .filter(|a| !a.is_empty() && !self.service.level_met(a, &session))
            .collect();
        if unmet.is_empty() {
            return Ok(());
        }
        self.close(grant, "refused: an acr the original did not meet");
        Err(no(
            codes::STS_GNAP_0896,
            format!(
                "a derived right needs authentication level {}, which the \
                 session the original token was approved on did not meet \
                 (RFC 9767 section 4, RFC 9470).",
                unmet.join(" ")
            ),
            "request_denied",
            403,
        ))
    }

    // -- the resource owner's answer -----------------------------------------

    fn audit_answer(&self, grant: &Grant, actor: &str, channel: &'static str) {
        let decision = &grant["decision"];
        let approved = js::truthy(&decision["approved"]);
        let on = if channel == "portal" {
            " on the portal"
        } else {
            ""
        };
        let error = decision.get("error").filter(|e| js::truthy(e));
        self.count(
            grant.client(),
            if approved {
                "grant.approved"
            } else {
                "grant.denied"
            },
            json!({ "gnapError": error }),
        );
        self.audit(AuditRow {
            action: if approved {
                "gnap.grant.consent"
            } else {
                "gnap.grant.deny"
            },
            outcome: if approved {
                Outcome::Success
            } else {
                Outcome::Refused(codes::STS_GNAP_0120)
            },
            channel,
            actor: actor.to_string(),
            target: grant.client().to_string(),
            summary: if approved {
                format!("A resource owner approved a GNAP grant{on}")
            } else {
                format!("A resource owner did not approve a GNAP grant{on}")
            },
            detail: if channel == "portal" {
                json!({ "grant": grant.id(), "via": "portal" })
            } else {
                json!({ "grant": grant.id(),
                        "why": js::or_empty(decision.get("error")) })
            },
        });
    }

    /// `decide()`: record what the person at the approval page answered. The
    /// caller has won [`Once::Decision`].
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn decide(
        &self,
        grant: &mut Grant,
        session: &Json,
        selection: &Selection,
        _won: &Claim,
    ) -> Result<Finished, Refusal> {
        grant["interaction"]["decided"] = json!(true);
        let username = person_at(session);
        grant["subjectAuthorizedBy"] = Json::Null;
        let hint = js::or_empty(grant.get("userHint"));
        if selection.approve && !hint.is_empty() && hint != username {
            self.store.decide(
                grant,
                json!({ "approved": false, "error": "unknown_user" }),
            );
        } else if selection.approve {
            self.approve(
                grant,
                session,
                &username,
                selection,
                if selection.remembered {
                    "remembered"
                } else {
                    "interaction"
                },
            );
            self.remember(grant.client(), &username, &selection.tokens);
        } else {
            self.store.decide(
                grant,
                json!({ "approved": false, "error": "user_denied" }),
            );
            grant["ro"] = owner_of(session, &username);
        }
        self.audit_answer(grant, &username, "http");
        let finished = self.finish(grant)?;
        let error = js::or_empty(grant["decision"].get("error"));
        let note = if error.is_empty() {
            "resource owner approved".to_string()
        } else {
            format!("resource owner did not approve ({error})")
        };
        self.store.save(grant, &note);
        Ok(finished)
    }

    fn approve(
        &self,
        grant: &mut Grant,
        session: &Json,
        username: &str,
        selection: &Selection,
        how: &str,
    ) {
        self.store.decide(
            grant,
            json!({
                "approved": true, "tokens": selection.tokens,
                "subject": selection.subject,
            }),
        );
        grant["approval"] = json!(how);
        grant["subjectAuthorizedBy"] = if selection.subject {
            json!("interaction")
        } else {
            Json::Null
        };
        grant["ro"] = owner_of(session, username);
        self.service.tell(Event::Signal(Signal::Approver {
            client: grant.client(),
            username,
        }));
    }

    fn remember(&self, client: &str, username: &str, tokens: &[Json]) {
        if !self.service.settings().remember_approvals {
            return;
        }
        let digests = remembered_rights(tokens);
        if !digests.is_empty() {
            self.service.consent(username, client, &digests);
        }
    }

    /// `rememberedFor()`: whether a person has approved all of this before,
    /// and need not be asked.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn remembered_for(&self, grant: &Grant, username: &str) -> bool {
        let settings = self.service.settings();
        if grant["requirement"]["interaction"] == "always" {
            return false;
        }
        if !settings.consent_required {
            return true;
        }
        if !settings.remember_approvals
            || js::truthy(&grant["client"]["classInstance"])
            || js::truthy(&grant["request"]["subject"])
        {
            return false;
        }
        let all = remembered_rights(grant.asked());
        let held = self.service.consents(username, grant.client());
        !all.is_empty() && all.iter().all(|one| held.contains(one))
    }

    /// `forwardToOwner()`: the person at the page is not the one the request
    /// names, who is asked on their portal instead. `None` where they are,
    /// or cannot be. The answer says whether the request was sent.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn forward(
        &self,
        grant: &mut Grant,
        session: &Json,
        _won: &Claim,
    ) -> Result<Option<(bool, Finished)>, Refusal> {
        let present = person_at(session);
        let owner = js::or_empty(grant.get("userHint"));
        let approval = self.approval();
        if owner.is_empty() || owner == present || !approval.available() {
            return Ok(None);
        }
        grant["interaction"]["decided"] = json!(true);
        const VIA: &str = "another person at the approval page";
        let queued = approval.queue(grant, &owner, &present, VIA).await;
        match &queued {
            Ok(()) => self.note_queued(grant, &owner, &present, VIA),
            Err(e) => self.store.decide(
                grant,
                json!({
                    "approved": false, "error": e.gnap_error,
                    "code": e.code.as_str(), "why": e.why,
                }),
            ),
        }
        self.audit(AuditRow {
            action: "gnap.grant.forward",
            outcome: match &queued {
                Ok(()) => Outcome::Success,
                Err(e) => Outcome::Refused(e.code),
            },
            channel: "http",
            actor: present,
            target: grant.client().to_string(),
            summary: "The person at a GNAP approval page was not the user \
                      the request named; the grant was sent to that user's \
                      portal"
                .to_string(),
            detail: json!({ "grant": grant.id(), "queued": queued.is_ok() }),
        });
        let finished = self.finish(grant)?;
        self.store.save(
            grant,
            if queued.is_ok() {
                "sent to its resource owner"
            } else {
                "not sent to its resource owner"
            },
        );
        Ok(Some((queued.is_ok(), finished)))
    }

    /// `refuseUnmetStepUp()`: the one sign-in did not meet what the approval
    /// needs. `for_interact_acr` when it is `interact.acr` that was not met.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn refuse_step_up(
        &self,
        grant: &mut Grant,
        session: &Json,
        missing: &[String],
        for_interact_acr: bool,
        _won: &Claim,
    ) -> Result<Finished, Refusal> {
        let levels = missing.join(" ");
        let (code, why, summary) = if for_interact_acr {
            (
                codes::STS_GNAP_0905,
                format!(
                    "interact.acr asked for {levels}, which the resource \
                     owner's one sign-in did not meet."
                ),
                "A GNAP approval needed the phishing resistance interact.acr \
                 asked for, and the one sign-in did not meet it",
            )
        } else {
            (
                codes::STS_GNAP_0899,
                format!(
                    "the approval needed authentication level {levels}, \
                     which the resource owner's sign-in did not meet (RFC \
                     9470)."
                ),
                "A GNAP approval needed a stronger sign-in than the resource \
                 owner completed",
            )
        };
        grant["interaction"]["decided"] = json!(true);
        self.store.decide(
            grant,
            json!({
                "approved": false, "error": "request_denied",
                "code": code.as_str(), "why": why,
            }),
        );
        let username = person_at(session);
        grant["ro"] = owner_of(session, &username);
        self.count(
            grant.client(),
            "grant.denied",
            json!({ "gnapError": "request_denied" }),
        );
        self.audit(AuditRow {
            action: "",
            outcome: Outcome::Failed(code),
            channel: "http",
            actor: username,
            target: grant.client().to_string(),
            summary: summary.to_string(),
            detail: json!({
                "grant": grant.id(), "missing": levels,
                "acr": js::or_empty(session.get("acr")),
            }),
        });
        let finished = self.finish(grant)?;
        self.store.save(grant, "refused: the step-up was not met");
        Ok(finished)
    }

    /// The person gave up at the sign-in screen.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn cancelled(
        &self,
        grant: &mut Grant,
        _won: &Claim,
    ) -> Result<Finished, Refusal> {
        grant["interaction"]["decided"] = json!(true);
        self.store.decide(
            grant,
            json!({ "approved": false, "error": "user_denied" }),
        );
        self.count(
            grant.client(),
            "grant.denied",
            json!({ "gnapError": "user_denied" }),
        );
        let finished = self.finish(grant)?;
        self.store.save(grant, "sign-in cancelled");
        Ok(finished)
    }

    /// `decideAsOwner()`: the answer of a resource owner on their portal.
    /// The caller has won [`Once::OwnerDecision`].
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn decide_as_owner(
        &self,
        grant: &mut Grant,
        session: &Json,
        selection: &Selection,
        _won: &Claim,
    ) {
        let username = person_at(session);
        grant["ownerApproval"]["answered"] = json!(true);
        grant["ownerApproval"]["answeredAt"] = json!(self.service.now());
        grant["subjectAuthorizedBy"] = Json::Null;
        if selection.approve {
            self.approve(grant, session, &username, selection, "owner");
        } else {
            grant["ro"] = owner_of(session, &username);
            self.store.decide(
                grant,
                json!({ "approved": false, "error": "user_denied" }),
            );
        }
        grant["continueNotBefore"] = json!(0);
        self.audit_answer(grant, &username, "portal");
        self.store.save(
            grant,
            if selection.approve {
                "resource owner approved on the portal"
            } else {
                "resource owner did not approve on the portal"
            },
        );
    }

    /// `finishInteraction()` (section 4.2).
    fn finish(&self, grant: &mut Grant) -> Result<Finished, Refusal> {
        let reference = self.service.random_id(15);
        grant["interaction"]["interactRef"] = json!(reference);
        let finish = grant["interaction"]["finish"].clone();
        if !js::truthy(&finish) {
            return Ok(Finished::Here);
        }
        let method = js::or_empty(finish.get("hashMethod"));
        let hash = self.interaction_hash(
            &js::string(&finish["nonce"]),
            &js::string(&grant["interaction"]["serverNonce"]),
            &reference,
            &js::string(&grant["grantEndpoint"]),
            if method.is_empty() {
                "sha-256"
            } else {
                &method
            },
        )?;
        let uri = js::or_empty(finish.get("uri"));
        if finish["method"] == "redirect" {
            self.count(grant.client(), "finish.redirect", json!({}));
            let joint = if uri.contains('?') { '&' } else { '?' };
            return Ok(Finished::Redirect(format!(
                "{uri}{joint}hash={}&interact_ref={}",
                component(&hash),
                component(&reference)
            )));
        }
        self.service.push_after_commit(Finish {
            grant: grant.id().to_string(),
            client: grant.client().to_string(),
            uri,
            hash,
            interact_ref: reference,
        });
        Ok(Finished::Here)
    }

    /// `sendFinish()`'s end: what became of a push.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn pushed(
        &self,
        finish: &Finish,
        outcome: Result<u16, (ErrorCode, String)>,
    ) {
        let Err((code, why)) = outcome else {
            self.count(&finish.client, "finish.push", json!({}));
            return;
        };
        self.count(&finish.client, "finish.push_failed", json!({}));
        self.audit(AuditRow {
            action: "",
            outcome: Outcome::Failed(code),
            channel: "http",
            actor: String::new(),
            target: finish.client.clone(),
            summary: "A GNAP push interaction finish was not delivered"
                .to_string(),
            detail: json!({ "grant": finish.grant, "why": why }),
        });
    }

    // -- section 5: continuation ---------------------------------------------

    async fn continuing(
        &self,
        incoming: &Incoming<'_>,
        id: &str,
    ) -> Result<Continuing, Refusal> {
        let unknown = || {
            no(
                codes::STS_GNAP_0130,
                "the continuation URI and access token do not identify an \
                 active grant request (RFC 9635 section 5).",
                "invalid_continuation",
                401,
            )
        };
        let token =
            proof::presented_token(&incoming.request).ok_or_else(unknown)?;
        let grant = self
            .store
            .grant(id)
            .filter(|grant| {
                self.store
                    .by_continuation(&token)
                    .is_some_and(|held| held.id() == grant.id())
            })
            .ok_or_else(unknown)?;
        if grant.state() == FINALIZED {
            return Err(over());
        }
        // One that has ended may still be told so by its client.
        if incoming.request.method != "DELETE" {
            if let Some(ended) = self.grant_problem(&grant) {
                return Err(no(
                    ended.code,
                    format!(
                        "this grant can no longer be continued: {}.",
                        ended.why
                    ),
                    "invalid_continuation",
                    400,
                ));
            }
        }
        let body = proof::read_body(&incoming.request, incoming.raw.to_vec())?;
        let invalid = |e: Refusal| e.answered("invalid_client").status(401);
        let key = self.describe(&grant["client"]["key"]).map_err(invalid)?;
        let trust = self.mtls_trust_of(grant.client());
        let proved = match self.prove(incoming, &body, key, Some(&token), trust)
        {
            Ok(unspent) => unspent.spend(self.service).await,
            Err(e) => Err(e),
        };
        let key = proved.map_err(|e| {
            self.count(
                grant.client(),
                "proof.failed",
                json!({ "gnapError": "invalid_client" }),
            );
            invalid(e)
        })?;
        Ok(Continuing {
            grant,
            body,
            token,
            _key: key,
        })
    }

    /// `continueGrant()`: a request to a continuation URI. Its token is
    /// spent before anything is done, and handed back when the answer
    /// leaves it the grant's live one.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn continue_grant(
        &self,
        incoming: &Incoming<'_>,
        id: &str,
    ) -> Result<Answer, Refusal> {
        let caller = self.continuing(incoming, id).await?;
        let token = caller.token.clone();
        let claim = self
            .store
            .spend(Once::Continuation, &token, 0)
            .await
            .map_err(|spent| {
                let why = if spent.used {
                    "the continuation URI and access token do not identify \
                     an active grant request (RFC 9635 section 5)."
                } else {
                    "this authorization server could not confirm the \
                     continuation access token is unused; retry shortly."
                };
                no(spent.code, why, "invalid_continuation", 401)
            })?;
        self.service.release_on_rollback(&claim);
        let id = caller.grant.id().to_string();
        let result = self.accepted(incoming, caller).await;
        if self.store.by_continuation(&token).is_some() {
            self.service.release(&claim).await;
        }
        // The owner as the request left them: a modification may have
        // nobody yet.
        let owner = self.store.grant(&id).map(|g| g.owner().to_string());
        if let (Ok(_), Some(owner)) = (&result, owner.filter(|o| !o.is_empty()))
        {
            self.service.note_activity(&owner);
        }
        result
    }

    /// `endedMeanwhile()`: whether the grant ended while a request about it
    /// was answered. What was issued since is revoked.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn ended_meanwhile(&self, grant: &mut Grant) -> Option<Refusal> {
        if !self.store.ended_since(grant) {
            return None;
        }
        self.revoke_tokens(grant, "the grant had ended");
        self.store.save_continued(
            grant,
            "ended while a request about it was answered",
        );
        Some(over())
    }

    fn expired(&self, grant: &Grant) -> bool {
        let until = js::number_or_zero(grant.get("expiresAt"));
        grant.state() == PENDING
            && until != 0.0
            && until < self.service.now() as f64
    }

    fn expiry_reason(grant: &Grant) -> Reason {
        if js::truthy(&grant["lastDenial"])
            || js::truthy(&grant["ownerApproval"])
        {
            Reason::Rejected
        } else {
            Reason::Expired
        }
    }

    /// A refusal that leaves the grant where it was, with a new
    /// continuation token.
    fn go_on(
        &self,
        incoming: &Incoming,
        grant: &mut Grant,
        note: &str,
        refusal: Refusal,
    ) -> Refusal {
        let member = self.continue_member(incoming, grant);
        self.store.save_continued(grant, note);
        refusal.keep_going(member)
    }

    async fn accepted(
        &self,
        incoming: &Incoming<'_>,
        caller: Continuing,
    ) -> Result<Answer, Refusal> {
        let mut grant =
            self.store.grant(caller.grant.id()).unwrap_or(caller.grant);
        let client = grant.client().to_string();
        let now = self.service.now();
        if let Some(over) = self.ended_meanwhile(&mut grant) {
            return Err(over);
        }
        let ended = |code, why: &str| {
            Refusal::new(code, why).answered("invalid_continuation")
        };
        if self.expired(&grant) {
            let reason = Self::expiry_reason(&grant);
            self.finalize(&mut grant, "expired", reason, None);
            let owner = &grant["ownerApproval"];
            if js::truthy(owner) && !js::truthy(&owner["answered"]) {
                return Err(ended(
                    codes::STS_GNAP_0894,
                    "the resource owner did not answer this request on their \
                     portal in time (gnap.ownerApprovalLifetimeS); it is \
                     finalized as rejected (RFC 9635 section 1.4).",
                ));
            }
            return Err(ended(
                codes::STS_GNAP_0132,
                "this grant request expired before it was approved.",
            ));
        }
        if incoming.request.method == "DELETE" {
            self.end(
                &mut grant,
                &Ending {
                    by: By::Client,
                    actor: Some(client),
                    via: "continuation".to_string(),
                    why: None,
                    entity: None,
                    action: None,
                },
            );
            return Ok(Answer::empty());
        }
        if grant.lifetime_ended(now) {
            self.finalize(
                &mut grant,
                "the grant lifetime ended",
                Reason::Expired,
                None,
            );
            let refusal = ended(
                codes::STS_GNAP_0790,
                "this grant's lifetime (gnap.grantLifetimeS) has ended, so \
                 it can no longer be continued or modified; make a new grant \
                 request (RFC 9635 section 5).",
            );
            self.count_refused(&client, &refusal);
            return Err(refusal);
        }
        let not_before = js::number_or_zero(grant.get("continueNotBefore"));
        if (now as f64) < not_before {
            self.count(
                &client,
                "continue.too_fast",
                json!({ "gnapError": "too_fast" }),
            );
            let refusal = Refusal::new(
                codes::STS_GNAP_0133,
                "the client continued before the wait period ended (RFC 9635 \
                 section 5).",
            )
            .answered("too_fast");
            return Err(self.go_on(
                incoming,
                &mut grant,
                "continued too fast",
                refusal,
            ));
        }
        if incoming.request.method == "PATCH" {
            let body = caller.body.json.unwrap_or_else(|| json!({}));
            return self.modify(incoming, &mut grant, &body).await;
        }
        match request::continuation(caller.body.json.as_ref())? {
            Some(reference) => {
                self.by_reference(incoming, &mut grant, &reference).await
            }
            None => self.poll(incoming, &mut grant).await,
        }
    }

    /// Section 5.1: a continuation that carries the interaction reference.
    async fn by_reference(
        &self,
        incoming: &Incoming<'_>,
        grant: &mut Grant,
        reference: &str,
    ) -> Result<Answer, Refusal> {
        let client = grant.client().to_string();
        if grant.state() != PENDING || !js::truthy(&grant["interaction"]) {
            self.reject(
                grant,
                "interaction reference presented outside the pending state",
            );
            let refusal = Refusal::new(
                codes::STS_GNAP_0134,
                "an interaction reference was presented for a grant request \
                 that is not pending (RFC 9635 section 5.1).",
            )
            .answered("too_many_attempts");
            self.count_refused(&client, &refusal);
            return Err(refusal);
        }
        let interaction = &grant["interaction"];
        let held = js::or_empty(interaction.get("interactRef"));
        if held.is_empty() || held != reference {
            let refusal = Refusal::new(
                codes::STS_GNAP_0135,
                "the interaction reference is not the one issued for this \
                 grant request.",
            )
            .answered("invalid_interaction");
            return Err(self.go_on(
                incoming,
                grant,
                "wrong interaction reference presented",
                refusal,
            ));
        }
        let until = js::number_or_zero(interaction.get("expiresAt")) as i64;
        let value = format!("{}|{reference}", grant.id());
        let claim = self
            .store
            .spend(Once::InteractRef, &value, until - self.service.now())
            .await
            .map_err(|spent| {
                let why = if spent.used {
                    "the interaction reference has already been used (RFC \
                     9635 section 5.1)."
                } else {
                    "this authorization server could not confirm the \
                     interaction reference is unused; retry shortly."
                };
                Refusal::new(spent.code, why).answered("invalid_interaction")
            })?;
        self.service.release_on_rollback(&claim);
        grant["interaction"]["interactRef"] = Json::Null;
        grant["interaction"]["refUsed"] = json!(true);
        self.count(&client, "continue.interact_ref", json!({}));
        self.settle(incoming, grant).await
    }

    /// Section 5.2: a poll.
    async fn poll(
        &self,
        incoming: &Incoming<'_>,
        grant: &mut Grant,
    ) -> Result<Answer, Refusal> {
        self.count(grant.client(), "continue.poll", json!({}));
        let polls = js::number_or_zero(grant.get("polls")) + 1.0;
        grant["polls"] = js::num(polls);
        let most = match self.service.settings().max_polls {
            0 => 60,
            n => n,
        };
        if grant.state() == PENDING && polls > most as f64 {
            self.reject(grant, "too many polls");
            return Err(Refusal::new(
                codes::STS_GNAP_0136,
                format!(
                    "the client polled more than {most} times before the \
                     resource owner decided (RFC 9635 section 5.2)."
                ),
            )
            .answered("too_many_attempts"));
        }
        let finish = &grant["interaction"]["finish"];
        if grant.state() == PENDING
            && js::truthy(finish)
            && !js::truthy(&grant["interaction"]["refUsed"])
        {
            let refusal = Refusal::new(
                codes::STS_GNAP_0137,
                format!(
                    "this grant request finishes with a {} carrying an \
                     interaction reference; the client must present it \
                     rather than poll (RFC 9635 section 3.3.5).",
                    js::string(&finish["method"])
                ),
            )
            .answered("invalid_continuation");
            return Err(self.go_on(
                incoming,
                grant,
                "polled before presenting the interaction reference",
                refusal,
            ));
        }
        self.settle(incoming, grant).await
    }

    async fn settle(
        &self,
        incoming: &Incoming<'_>,
        grant: &mut Grant,
    ) -> Result<Answer, Refusal> {
        let approved = grant.state() == APPROVED;
        if approved || !js::truthy(&grant["decision"]) {
            let member = self.continue_member(incoming, grant);
            self.store.save_continued(
                grant,
                if approved {
                    "continued after approval"
                } else {
                    "polled while pending"
                },
            );
            return Ok(Answer::ok(json!({ "continue": member })));
        }
        if !js::truthy(&grant["decision"]["approved"]) {
            return Err(self.told(incoming, grant));
        }
        self.release(incoming, grant).await.map(Answer::ok)
    }

    /// Tell the client nobody approved. The grant may still be modified.
    fn told(&self, incoming: &Incoming, grant: &mut Grant) -> Refusal {
        let last = grant["decision"].clone();
        let error = denial(&js::or_empty(last.get("error")));
        grant["lastDenial"] = json!(error);
        self.store.decide(grant, Json::Null);
        grant["interaction"] = Json::Null;
        let member = self.continue_member(incoming, grant);
        self.store.save(grant, &format!("told the client: {error}"));
        let unknown = error == "unknown_user";
        let code = decided_code(&js::or_empty(last.get("code")));
        let why = js::or_empty(last.get("why"));
        no(
            code.unwrap_or(if unknown {
                codes::STS_GNAP_0121
            } else {
                codes::STS_GNAP_0120
            }),
            if unknown {
                "the person who signed in is not the user the request named \
                 (RFC 9635 section 2.4)."
                    .to_string()
            } else if why.is_empty() {
                "the resource owner did not approve the request.".to_string()
            } else {
                why
            },
            error,
            403,
        )
        .keep_going(member)
    }

    // -- section 5.3: modification -------------------------------------------

    /// `endOpenQuestion()`: take the answer of every question still open, so
    /// that nobody answers one the client has changed.
    async fn close_questions(
        &self,
        grant: &Grant,
    ) -> Result<Vec<Claim>, Spent> {
        let now = self.service.now();
        let open = [
            (Once::Decision, "interaction", "decided", "approvalId"),
            (Once::OwnerDecision, "ownerApproval", "answered", "id"),
        ];
        let mut won: Vec<Claim> = Vec::new();
        for (once, member, done, id) in open {
            let asked = &grant[member];
            let until = js::number_or_zero(asked.get("expiresAt")) as i64;
            if !js::truthy(asked) || js::truthy(&asked[done]) || until < now {
                continue;
            }
            let value = format!("{}:{}", grant.id(), js::string(&asked[id]));
            match self.store.spend(once, &value, until - now).await {
                Ok(claim) => won.push(claim),
                Err(spent) => {
                    self.reopen(&won).await;
                    return Err(spent);
                }
            }
        }
        Ok(won)
    }

    async fn reopen(&self, claims: &[Claim]) {
        for claim in claims {
            self.service.release(claim).await;
        }
    }

    async fn modify(
        &self,
        incoming: &Incoming<'_>,
        grant: &mut Grant,
        body: &Json,
    ) -> Result<Answer, Refusal> {
        if ![APPROVED, PENDING].contains(&grant.state()) {
            return Err(Refusal::new(
                codes::STS_GNAP_0140,
                "only a pending or approved grant request can be modified \
                 (RFC 9635 section 5.3).",
            )
            .answered("invalid_continuation"));
        }
        let asked = request::modification(body)?;
        let app = self.client_of(grant);
        let mut request = grant["request"].clone();
        let mut judgement = None;
        if !asked["tokens"].is_null() {
            let judging = Judging {
                server: js::or_empty(grant.get("as")),
                owner: grant["ro"].clone(),
                approval: "pending",
            };
            let judged = self
                .judge_requested(&judging, &app, list(&asked["tokens"]))
                .await?;
            if let Some(over) = self.ended_meanwhile(grant) {
                return Err(over);
            }
            request["tokens"] = Json::Array(judged.tokens);
            request["multiple"] = asked["multiple"].clone();
            judgement = Some((judged.narrowed, judged.requirement));
        }
        if js::truthy(&asked["subject"]) {
            request["subject"] = asked["subject"].clone();
        }
        let requested = rights_in(list(&request["tokens"]));
        let allowed = grant.state() == APPROVED
            && within(list(&grant["approvedAccess"]), &requested)
            && !js::truthy(&asked["subject"])
            && list(&request["tokens"])
                .iter()
                .filter(|token| js::truthy(&token["bearer"]))
                .all(|token| {
                    within(
                        list(&grant["approvedBearerAccess"]),
                        list(&token["access"]),
                    )
                });
        let denied = |code, why: &str| no(code, why, "request_denied", 403);
        if allowed {
            grant["state"] = json!(PROCESSING);
            let tokens = request["tokens"].clone();
            self.apply(grant, request, judgement);
            let settings = self.service.settings();
            if settings.revoke_on_modify && !settings.durable_tokens {
                self.revoke_tokens(grant, "grant modified");
            }
            self.store.decide(
                grant,
                json!({
                    "approved": true, "tokens": tokens, "subject": false,
                }),
            );
            let body = self.release(incoming, grant).await?;
            self.service.tell(Event::Signal(Signal::Modified {
                grant,
                rights: &requested,
            }));
            return Ok(Answer::ok(body));
        }
        if !js::truthy(&asked["interact"]) {
            let refusal = denied(
                codes::STS_GNAP_0141,
                "the modified request asks for more than was approved and \
                 offers no way to interact with the resource owner (RFC 9635 \
                 section 5.3).",
            );
            return Err(self.go_on(
                incoming,
                grant,
                "modification needs approval and no interaction was offered",
                refusal,
            ));
        }
        self.push_address(&asked["interact"]).await?;
        let closed = match self.close_questions(grant).await {
            Ok(closed) => closed,
            Err(spent) => {
                let refusal = denied(
                    spent.code,
                    "the resource owner is answering this grant request; \
                     continue it for the answer before modifying it (RFC \
                     9635 section 5.3).",
                );
                return Err(self.go_on(
                    incoming,
                    grant,
                    "modified while being answered",
                    refusal,
                ));
            }
        };
        if let Some(over) = self.ended_meanwhile(grant) {
            return Err(over);
        }
        let interact =
            match self.start(incoming, grant, &app, &asked["interact"]) {
                Ok(interact) => interact,
                Err(e) => {
                    self.reopen(&closed).await;
                    return Err(e);
                }
            };
        for claim in &closed {
            self.service.release_on_rollback(claim);
        }
        request["interact"] = asked["interact"].clone();
        self.apply(grant, request, judgement);
        self.store.decide(grant, Json::Null);
        grant["ownerApproval"] = Json::Null;
        let member = self.continue_member(incoming, grant);
        self.store.save(grant, "modified; pending interaction");
        Ok(Answer::ok(
            json!({ "interact": interact, "continue": member }),
        ))
    }

    fn apply(
        &self,
        grant: &mut Grant,
        request: Json,
        judgement: Option<(Vec<Json>, Json)>,
    ) {
        grant["request"] = request;
        if let Some((narrowed, requirement)) = judgement {
            grant["narrowed"] = Json::Array(narrowed);
            grant["requirement"] = requirement;
        }
        self.count(grant.client(), "grant.modified", json!({}));
    }

    // -- the end -------------------------------------------------------------

    /// `finalize()`.
    #[tracing::instrument(level = "debug", skip(self, grant))]
    pub fn finalize(
        &self,
        grant: &mut Grant,
        note: &str,
        reason: Reason,
        actor: Option<&str>,
    ) {
        grant["state"] = json!(FINALIZED);
        // One that ended keeps how it did; one issued may still be revoked.
        let held = &grant["finalization"];
        if js::truthy(held) && held["reason"] != Reason::Issued.name() {
            self.store.save_continued(grant, note);
            return;
        }
        let why = reason.name();
        let short = js::slice(note, NOTE_LENGTH).to_string();
        grant["finalization"] = json!({
            "reason": why, "at": self.service.now(), "note": short,
        });
        self.store
            .save(grant, &format!("{note} (finalized: {why})"));
        self.audit(AuditRow {
            action: "gnap.grant.finalize",
            outcome: Outcome::Success,
            channel: "http",
            actor: actor.unwrap_or(grant.client()).to_string(),
            target: grant.client().to_string(),
            summary: format!("A GNAP grant was finalized: {why}"),
            detail: json!({
                "grant": grant.id(), "reason": why, "note": short,
                "resourceOwner": grant.owner(),
            }),
        });
    }

    /// `revokeGrantBy()`: end a grant and every token of it. Whether there
    /// was anything to end.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn end(&self, grant: &mut Grant, how: &Ending) -> bool {
        if !crate::revocation::is_live(grant) {
            return false;
        }
        let why = match how.by {
            By::Administrator => "revoked by an administrator".to_string(),
            By::Person => "revoked by its resource owner".to_string(),
            By::Client => "revoked by the client instance".to_string(),
            By::System => {
                how.why.clone().unwrap_or_else(|| "revoked".to_string())
            }
        };
        let own = match how.by {
            By::Administrator => Some("admin"),
            By::Person => Some("user"),
            By::System => Some("system"),
            By::Client => None,
        };
        let entity = how.entity.as_deref().or(own);
        let client = grant.client().to_string();
        let actor = how.actor.clone().unwrap_or_else(|| client.clone());
        let note = match (&how.actor, how.by) {
            (Some(who), by) if by != By::Client => format!("{why} ({who})"),
            _ => why.clone(),
        };
        let word = if how.by == By::System {
            why.clone()
        } else {
            format!("grant {why}")
        };
        self.revoke_tokens(grant, &word);
        self.finalize(grant, &note, Reason::Revoked, Some(&actor));
        self.count(&client, "grant.revoked", json!({}));
        self.audit(AuditRow {
            action: how.action.unwrap_or("gnap.grant.revoke"),
            outcome: Outcome::Success,
            channel: match how.by {
                _ if how.via == "portal" => "portal",
                By::System => "internal",
                _ => "http",
            },
            actor,
            target: client,
            summary: format!("A GNAP grant was {why}"),
            detail: json!({
                "grant": grant.id(),
                "by": match how.by {
                    By::Client => "client",
                    By::Administrator => "administrator",
                    By::Person => "person",
                    By::System => "system",
                },
                "via": how.via,
                "tokens": list(&grant["tokens"]).len(),
                "initiatingEntity": entity.unwrap_or(""),
            }),
        });
        self.service.tell(Event::Signal(Signal::Revoked {
            grant,
            why: format!("The grant was {why}."),
            by: entity,
        }));
        true
    }

    /// `expireGrants()`: end every grant whose time is up. How many ended,
    /// how many unused instances went, and how many tokens of grants that
    /// had ended already were revoked.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn expire(&self) -> (usize, usize, usize) {
        let (mut ended, mut late) = (0, 0);
        for mut grant in self.store.grants() {
            if grant.state() == FINALIZED {
                if merge::ended(&grant) && self.store.ended_since(&grant) {
                    late += self.revoke_tokens(&grant, "the grant had ended");
                }
                continue;
            }
            let (note, reason) = if self.expired(&grant) {
                ("the interaction expired", Self::expiry_reason(&grant))
            } else if grant.lifetime_ended(self.service.now()) {
                ("the grant lifetime ended", Reason::Expired)
            } else {
                continue;
            };
            self.finalize(&mut grant, note, reason, Some("scheduler"));
            ended += 1;
        }
        (ended, self.store.purge_instances(), late)
    }
}

/// The digest an interaction hash is made with (section 4.2.3).
fn interaction_digest(
    method: &str,
    data: &[u8],
    other: impl Fn(&str, &[u8]) -> Option<Vec<u8>>,
) -> Option<String> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    let bits = match method {
        "sha-256-128" => 128,
        "sha-256-120" => 120,
        "sha-256-96" => 96,
        "sha-256-64" => 64,
        "sha-256-32" => 32,
        "sha3-224" => 224,
        "sha-256" | "sha3-256" | "blake2s-256" => 256,
        "sha-384" | "sha3-384" => 384,
        "sha-512" | "sha3-512" | "blake2b-512" => 512,
        _ => return None,
    };
    let digest = if method.starts_with("sha-256") {
        Hash::Sha256.digest(data)
    } else {
        match method {
            "sha-384" => Hash::Sha384.digest(data),
            "sha-512" => Hash::Sha512.digest(data),
            name => other(name, data)?,
        }
    };
    Some(URL_SAFE_NO_PAD.encode(digest.get(..bits / 8)?))
}

/// `skipVerdict()`: whether anybody has to be asked, and why.
fn skip_verdict(
    trusted: bool,
    asked: &Json,
    named: &crate::subject::Named,
    requirement: &Json,
) -> Skip {
    let needs = |code, why| Skip {
        skip: false,
        for_person: false,
        needs: Some((code, why)),
    };
    if requirement["interaction"] == "always" {
        let types: Vec<String> = list(&requirement["always"])
            .iter()
            .map(|one| format!("\"{}\"", js::string(one)))
            .collect();
        return needs(
            codes::STS_GNAP_0892,
            format!(
                "a right of type {} needs its resource owner on the approval \
                 page, by its access type or a consent action",
                types.join(", ")
            ),
        );
    }
    let subject = js::truthy(&asked["subject"]);
    let by_trust = trusted && (!subject || named.verified);
    let skip = by_trust
        || (requirement["interaction"] == "none"
            && !js::truthy(&asked["user"])
            && !subject);
    let levels: Vec<String> =
        list(&requirement["acr"]).iter().map(js::string).collect();
    if skip && !levels.is_empty() {
        return needs(
            codes::STS_GNAP_0893,
            format!(
                "a right needs authentication level {}, which only a session \
                 the resource owner signs in with can meet",
                levels.join(" ")
            ),
        );
    }
    let demand = interact_acr_demand(asked["interact"].get("acr"));
    if skip && demand.eap {
        return needs(
            codes::STS_GNAP_0893,
            format!(
                "interact.acr asks for {}, which only a session the resource \
                 owner signs in with can meet",
                demand.tokens.join(" ")
            ),
        );
    }
    Skip {
        skip,
        for_person: by_trust && named.verified && named.username.is_some(),
        needs: None,
    }
}

fn remembered_rights(tokens: &[Json]) -> Vec<String> {
    tokens
        .iter()
        .flat_map(|token| {
            let bearer = js::truthy(&token["bearer"]);
            list(&token["access"])
                .iter()
                .map(move |right| remembered_as(right, bearer))
        })
        .collect()
}

fn tokens_since(grant: &Grant, before: usize) -> Vec<String> {
    list(&grant["tokens"])
        .iter()
        .skip(before)
        .map(js::string)
        .collect()
}

#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn actor_of(grant: &Grant) -> String {
    let name = if js::truthy(&grant["ro"]) {
        grant.owner()
    } else {
        grant.client()
    };
    name.to_string()
}

fn approval_word(value: &Json) -> &'static str {
    ["skipped", "derived", "remembered", "interaction", "owner"]
        .into_iter()
        .find(|word| value == word)
        .unwrap_or("pending")
}

/// The GNAP error of a recorded denial.
fn denial(error: &str) -> &'static str {
    ["unknown_user", "request_denied", "invalid_request"]
        .into_iter()
        .find(|one| *one == error)
        .unwrap_or("user_denied")
}

/// The code a decision recorded, among those one may.
fn decided_code(code: &str) -> Option<ErrorCode> {
    [
        codes::STS_GNAP_0897,
        codes::STS_GNAP_0898,
        codes::STS_GNAP_0899,
        codes::STS_GNAP_0901,
        codes::STS_GNAP_0905,
    ]
    .into_iter()
    .find(|one| one.as_str() == code)
}
