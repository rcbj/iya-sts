// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A FEDERATION PARTNER'S SHARED SIGNALS, RECEIVED HERE
//! (`ssf_transmitters.ts`): its configuration read, what it pushes or is
//! polled for checked, and what an event of its does to a person here.
//!
//! Three steps, and the types keep their order. A token is read
//! ([`crate::received::ReceivedSet`]); it is checked against the stream the
//! partner agreed and verified with the partner's keys ([`check`]); and
//! only then, in ONE operation, is its `jti` claimed and are its events
//! acted on ([`take`]). A SET delivered twice, at once or later, acts once:
//! the claim and the acts are stored together or not at all.
//!
//! A SET that was refused claims nothing. Its `jti` is a name somebody
//! unknown chose, and the partner's own SET of that name is still taken.

use std::future::Future;

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_credentials::js::{self, Object};
use url::Url;

use crate::model::{self, Holding};
use crate::ports::{AuditRow, World};
use crate::received::{
    family_of, Expected, Mismatch, ReceivedSet, VerifiedSet,
};
use crate::register::StoreError;
use crate::text::{as_object, count, field, set, str_of};

/// Where a partner pushes: this and the relationship's id.
pub const PUSH_PATH: &str = "/federation/signals";

/// The reactions the signal-response policy is asked about
/// (`xacml_templates.ts`'s `SIGNAL_RESPONSE`).
pub mod reaction {
    pub const END_SESSIONS: &str = "signal-end-sessions";
    pub const END_PARTNER_SESSIONS: &str = "signal-end-partner-sessions";
    pub const BLOCK_RELATIONSHIP: &str = "signal-block-relationship";
    pub const UNBLOCK_RELATIONSHIP: &str = "signal-unblock-relationship";
    pub const END_PERSON_SESSIONS: &str = "signal-end-person-sessions";
    pub const DISABLE_ACCOUNT: &str = "signal-disable-account";
    pub const ENABLE_ACCOUNT: &str = "signal-enable-account";
    pub const SET_DEVICE_COMPLIANCE: &str = "signal-set-device-compliance";
    pub const REVOKE_GRANTS: &str = "signal-revoke-grants";
}

/// Why a partner's document or SET was not taken.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartnerRefusal {
    pub code: ErrorCode,
    /// The answer's status, over HTTP.
    pub status: u16,
    /// RFC 8935 section 2.4's code.
    pub err: &'static str,
    pub description: String,
}

fn refuse(
    code: ErrorCode,
    status: u16,
    err: &'static str,
    description: impl Into<String>,
) -> PartnerRefusal {
    PartnerRefusal {
        code,
        status,
        err,
        description: description.into(),
    }
}

// ---- the configuration ----------------------------------------------------

/// `discoveryUrlFor(issuer)`: the well-known path goes between the origin
/// and the issuer's own path (SSF 1.0 section 7.2).
#[tracing::instrument(level = "debug")]
pub fn discovery_url(issuer: &str) -> Result<String, PartnerRefusal> {
    let read = Url::parse(issuer).ok().filter(|url| url.has_host());
    let Some(url) = read else {
        return Err(refuse(
            codes::STS_SSF_0114,
            400,
            "invalid_request",
            format!(
                "The SSF issuer \"{issuer}\" (fedSignalsIssuer, else \
                 fedPeer) is not a URL."
            ),
        ));
    };
    Ok(format!(
        "{}/.well-known/ssf-configuration{}",
        url.origin().ascii_serialization(),
        url.path().trim_end_matches('/')
    ))
}

/// What is kept of a partner's configuration.
#[derive(Clone, Debug, PartialEq)]
pub struct Configuration {
    row: Object,
}

impl Configuration {
    /// `state.config`, as it is stored.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn to_row(&self) -> &Object {
        &self.row
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn jwks_uri(&self) -> &str {
        str_of(&self.row, "jwks_uri")
    }
}

/// The document at [`discovery_url`]: it must name this very issuer, and
/// where its keys and its streams are (section 7.1).
#[tracing::instrument(level = "debug", skip(document))]
pub fn read_configuration(
    issuer: &str,
    document: &Json,
) -> Result<Configuration, PartnerRefusal> {
    held_to("transmitter-metadata", document, "received");
    let text = |name: &str| document[name].as_str().unwrap_or("");
    if issuer.is_empty()
        || text("issuer") != issuer
        || text("jwks_uri").is_empty()
        || text("configuration_endpoint").is_empty()
    {
        let named = document.get("issuer");
        return Err(refuse(
            codes::STS_SSF_0114,
            400,
            "invalid_request",
            format!(
                "The configuration document must name the issuer {issuer} \
                 (it names {}) and a jwks_uri and configuration_endpoint \
                 (SSF 1.0 section 7.1).",
                named.map_or("undefined".into(), js::string)
            ),
        ));
    }
    let methods = &document["delivery_methods_supported"];
    let methods = methods.as_array().cloned().unwrap_or_default();
    Ok(Configuration {
        row: as_object(json!({
            "issuer": issuer,
            "jwks_uri": text("jwks_uri"),
            "configuration_endpoint": text("configuration_endpoint"),
            "status_endpoint": text("status_endpoint"),
            "add_subject_endpoint": text("add_subject_endpoint"),
            "remove_subject_endpoint": text("remove_subject_endpoint"),
            "verification_endpoint": text("verification_endpoint"),
            "delivery_methods_supported": methods,
        })),
    })
}

/// `heldTo()`: a partner's document that is not the model's is recorded,
/// and read as far as it can be.
fn held_to(id: &str, value: &Json, direction: &str) {
    let how = Holding {
        open: true,
        ..Holding::default()
    };
    let problems = model::undeclared(id, value, how);
    if !problems.is_empty() {
        tracing::warn!(
            "{}the {id} {direction} is not the shape models/ssf/ssf.tsp \
             gives it: {}.",
            tag(codes::STS_SSF_0162),
            problems.join("; ")
        );
    }
}

/// `adoptStream(state, stream)`: what the partner says of the stream it
/// made for this realm, kept on the relationship's row. The credential in
/// the answer, if there is one, is not kept.
#[tracing::instrument(level = "debug", skip_all)]
pub fn adopt_stream(row: &mut Object, stream: &Json) {
    held_to("stream-configuration", stream, "received");
    let id = js::string_or(stream.get("stream_id"), "");
    if !id.is_empty() {
        set(row, "streamId", id);
    }
    let mut kept = Object::new();
    for name in [
        "stream_id",
        "aud",
        "events_supported",
        "events_requested",
        "events_delivered",
    ] {
        if let Some(value) = stream.get(name) {
            kept.insert(name.into(), value.clone());
        }
    }
    let mut delivery = Object::new();
    for name in ["method", "endpoint_url"] {
        if let Some(value) = stream["delivery"].get(name) {
            delivery.insert(name.into(), value.clone());
        }
    }
    kept.insert("delivery".into(), delivery.into());
    set(row, "stream", kept);
    let audiences: Vec<String> = match &stream["aud"] {
        Json::Array(all) => all.iter().map(js::string).collect(),
        one if js::truthy(one) => vec![js::string(one)],
        _ => Vec::new(),
    };
    set(row, "streamAud", audiences);
    let endpoint = js::string_or(stream["delivery"].get("endpoint_url"), "");
    if str_of(row, "delivery") == "poll" && !endpoint.is_empty() {
        set(row, "pollEndpoint", endpoint);
    }
}

/// What a SET on this relationship's stream must carry.
#[tracing::instrument(level = "debug", skip_all)]
pub fn expected_of(row: &Object) -> Expected {
    let config = row.get("config").and_then(Json::as_object);
    let audiences = row.get("streamAud").and_then(Json::as_array);
    Expected {
        issuer: config.map(|c| field(c, "issuer")).unwrap_or_default(),
        audiences: audiences.into_iter().flatten().map(js::string).collect(),
    }
}

// ---- the two ways a SET comes ---------------------------------------------

/// Whether a push may be read at all: the relationship receives by push,
/// and the caller presents the secret this realm gave the partner, which is
/// kept as a digest only.
#[tracing::instrument(level = "debug", skip_all)]
pub fn admit_push(
    row: Option<&Object>,
    receives: bool,
    authorization: &str,
) -> Result<(), PartnerRefusal> {
    let digest = row
        .filter(|row| receives && str_of(row, "delivery") == "push")
        .map(|row| str_of(row, "pushSecretDigest"))
        .filter(|digest| !digest.is_empty());
    let Some(digest) = digest else {
        return Err(refuse(
            codes::STS_SSF_0117,
            404,
            "invalid_request",
            "No push stream is registered here.",
        ));
    };
    let given = sts_crypto::secrets::credential_digest(authorization)
        .unwrap_or_default();
    let same = sts_crypto::secrets::constant_time_equals(
        given.as_bytes(),
        digest.as_bytes(),
    );
    if same {
        return Ok(());
    }
    Err(refuse(
        codes::STS_SSF_0117,
        401,
        "authentication_failed",
        "The Authorization header is not this stream's.",
    ))
}

/// One poll of a partner's stream (RFC 8936): what to send, and what came.
/// Each answer's SETs are settled before the next request, which
/// acknowledges the taken and reports the refused; the last request asks
/// for nothing, so that nothing taken is left unacknowledged.
#[derive(Clone, Debug)]
pub struct PollRun {
    stream_id: String,
    max_events: f64,
    rounds: usize,
    sent: usize,
    over: bool,
    ack: Vec<String>,
    set_errs: Object,
}

impl PollRun {
    /// `None` where the relationship has no poll stream.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn of(world: World<'_>, row: &Object) -> Option<PollRun> {
        let polls = str_of(row, "delivery") == "poll"
            && !field(row, "pollEndpoint").is_empty();
        polls.then(|| PollRun {
            stream_id: field(row, "streamId"),
            max_events: world.number("ssf.foreignPollMaxEvents"),
            rounds: world.keep("ssf.foreignPollMaxRounds").max(1),
            sent: 0,
            over: false,
            ack: Vec::new(),
            set_errs: Object::new(),
        })
    }

    /// The next request's body; `None` when the run is over.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn next_request(&mut self) -> Option<Json> {
        if self.over || self.sent > self.rounds {
            return None;
        }
        let last = self.sent == self.rounds;
        self.sent += 1;
        self.over = last;
        let max = if last { 0.0 } else { self.max_events };
        let mut body = as_object(json!({
            "returnImmediately": true,
            "stream_id": self.stream_id,
            "maxEvents": js::num(max),
        }));
        if !self.ack.is_empty() {
            set(&mut body, "ack", std::mem::take(&mut self.ack));
        }
        if !self.set_errs.is_empty() {
            set(&mut body, "setErrs", std::mem::take(&mut self.set_errs));
        }
        Some(body.into())
    }

    /// The SETs of an answer, by the `jti` the partner files each under.
    /// Each is given back to [`PollRun::settled`].
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn answered(&mut self, answer: &Json) -> Vec<(String, String)> {
        held_to("poll-response", answer, "received");
        let sets: Vec<(String, String)> = answer["sets"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(jti, token)| (jti.clone(), js::string(token)))
            .collect();
        let more = js::truthy(&answer["moreAvailable"]);
        self.over = self.over || (!more && sets.is_empty());
        sets
    }

    /// The request failed: the run is over, and what it would have
    /// acknowledged is delivered again.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn failed(&mut self) {
        self.over = true;
    }

    /// What one SET came to.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn settled(&mut self, jti: &str, refused: Option<&PartnerRefusal>) {
        match refused {
            None => self.ack.push(jti.to_string()),
            Some(no) => set(
                &mut self.set_errs,
                jti,
                json!({ "err": no.err, "description": no.description }),
            ),
        }
    }
}

// ---- checking -------------------------------------------------------------

/// The keys a partner may sign with: the ones at its `jwks_uri` and any an
/// operator bound to it, none that the realm's certificate rules refuse.
pub trait PartnerKeys: Send + Sync {
    /// The keys, looked for again where `kid` is not among those held;
    /// `Err` where none could be had, and why.
    fn keys(
        &self,
        fed_id: &str,
        jwks_uri: &str,
        kid: &str,
    ) -> impl Future<Output = Result<Vec<Json>, String>> + Send;
}

/// A SET that was checked.
#[derive(Clone, Debug, PartialEq)]
pub enum Checked {
    Verified(VerifiedSet),
    /// As agreed, and its signature did not verify. Only a realm that takes
    /// one (`mode.refusesUnverifiedSignals()`) gets this answer, and it is
    /// recorded and never acted on.
    Unverified {
        received: ReceivedSet,
        why: String,
    },
}

/// Whether a SET is the partner's, on the stream it agreed. CPU work, and a
/// key may be fetched.
#[tracing::instrument(level = "debug", skip_all)]
pub async fn check<K: PartnerKeys>(
    row: &Object,
    received: &ReceivedSet,
    keys: &K,
    refuses_unverified: bool,
) -> Result<Checked, PartnerRefusal> {
    if let Some(claims) = received.claims().filter(|c| c.is_object()) {
        held_to("set-claims", claims, "received");
    }
    let expected = expected_of(row);
    if let Some(what) = received.mismatch(&expected) {
        return Err(mismatched(received, &expected, what));
    }
    let config = row.get("config").and_then(Json::as_object);
    let uri = config.map(|c| field(c, "jwks_uri")).unwrap_or_default();
    let held = keys
        .keys(str_of(row, "fedId"), &uri, &received.kid())
        .await
        .and_then(|keys| received.verified_by(&expected, &keys));
    match held {
        Ok(verified) => Ok(Checked::Verified(verified)),
        Err(why) if refuses_unverified => Err(refuse(
            codes::STS_SSF_0121,
            400,
            "invalid_key",
            format!(
                "The signature does not verify against the partner's keys: \
                 {why}"
            ),
        )),
        Err(why) => Ok(Checked::Unverified {
            received: received.clone(),
            why,
        }),
    }
}

fn mismatched(
    received: &ReceivedSet,
    expected: &Expected,
    what: Mismatch,
) -> PartnerRefusal {
    let bad =
        |text: &str| refuse(codes::STS_SSF_0118, 400, "invalid_request", text);
    match what {
        Mismatch::Unreadable => bad("This is not a Security Event Token."),
        Mismatch::Type => bad("typ is not secevent+jwt"),
        Mismatch::Incomplete => bad("a SET needs a jti and events"),
        Mismatch::Issuer => {
            let named = received.claims().and_then(|c| c.get("iss"));
            let agreed = if expected.issuer.is_empty() {
                "(not discovered)"
            } else {
                &expected.issuer
            };
            refuse(
                codes::STS_SSF_0119,
                400,
                "invalid_issuer",
                format!(
                    "iss is {}, not the partner's SSF issuer {agreed}",
                    named.map_or("undefined".into(), js::string)
                ),
            )
        }
        Mismatch::Audience => refuse(
            codes::STS_SSF_0120,
            400,
            "invalid_audience",
            "aud does not name this stream's audience",
        ),
    }
}

// ---- acting ---------------------------------------------------------------

/// The relationship, as an administrator wrote it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Relationship {
    pub fed_id: String,
    /// `fedPeer`.
    pub peer: String,
    /// `signalsIssuerOf(record)`.
    pub signals_issuer: String,
    /// People sign in through it; else it carries signals only.
    pub signs_in: bool,
    /// `fedSignalEmailMatch`.
    pub email_match: bool,
    /// It is enabled, and its signals are.
    pub receives: bool,
}

/// Who asked for an act, for the act's own record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cause {
    /// `a session-revoked Security Event Token from the partner of …`.
    pub by: String,
    /// `federation:<id>`.
    pub actor: String,
    pub event: String,
    pub jti: String,
}

/// A session a relationship started here.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PartnerSession {
    pub id: String,
    pub username: String,
    /// The session's name at the partner: its `sid` or `SessionIndex`.
    pub partner_sid: String,
    pub ended: bool,
}

/// What revoking somebody's grants ended.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RevokedGrants {
    pub all: usize,
    pub gnap_grants: usize,
    pub oauth_grants: usize,
    pub tokens: usize,
    pub codes: usize,
}

/// One question of the signal-response policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Question {
    pub event: String,
    pub family: &'static str,
    /// `federation:<id>`, or one of this service's own receivers.
    pub surface: String,
    pub level: String,
    /// `sign-in` or `signals-only`; '' for this service's own receivers.
    pub kind: &'static str,
}

/// The realm an event acts in, every method inside the ONE operation that
/// claimed the SET. An error ends the operation: nothing is stored, the SET
/// is not acknowledged, and it is delivered again.
pub trait PartnerRealm: Send + Sync {
    /// The relationship's row (`ssf.relationshipStreams`), changed.
    fn stream(
        &self,
        fed_id: &str,
        work: &mut dyn FnMut(&mut Object),
    ) -> Result<(), StoreError>;
    /// One arrival (`ssf.relationshipInbox`), read and written as one
    /// atomic operation. Two at once come out one after the other.
    fn arrival(
        &self,
        key: &str,
        work: &mut dyn FnMut(&mut Option<Object>),
    ) -> Result<(), StoreError>;
    /// The oldest arrivals beyond this many go.
    fn keep_arrivals(&self, keep: usize) -> Result<(), StoreError>;

    /// `signalPep.decide(question)`: the reactions the policy permits, in
    /// its order.
    fn permitted(&self, asked: &Question) -> Result<Vec<String>, StoreError>;
    /// The usernames linked to the partner's subject: by its issuer, or
    /// with none by an opaque identifier.
    fn linked(
        &self,
        fed_id: &str,
        issuer: Option<&str>,
        subject: &str,
    ) -> Result<Vec<String>, StoreError>;
    fn people_by_mail(&self, mail: &str) -> Result<Vec<String>, StoreError>;

    fn partner_sessions(
        &self,
        fed_id: &str,
    ) -> Result<Vec<PartnerSession>, StoreError>;
    /// Whether anything was ended.
    fn end_partner_session(
        &self,
        id: &str,
        cause: &Cause,
    ) -> Result<bool, StoreError>;
    /// Every session of a person; how many were ended.
    fn end_person_sessions(
        &self,
        username: &str,
        cause: &Cause,
    ) -> Result<usize, StoreError>;
    /// Their grants, or those of these sessions alone.
    fn revoke_grants(
        &self,
        username: &str,
        sessions: Option<&[String]>,
        cause: &Cause,
    ) -> Result<RevokedGrants, StoreError>;

    /// Refuses the person's sign-ins through the relationship; whether they
    /// were not refused already.
    fn block(
        &self,
        fed_id: &str,
        username: &str,
        cause: &Cause,
    ) -> Result<bool, StoreError>;
    /// Whether there was a block to lift.
    fn unblock(&self, fed_id: &str, username: &str)
        -> Result<bool, StoreError>;
    fn is_disabled(&self, username: &str) -> Result<bool, StoreError>;
    /// Why the account may not be, where it may not.
    fn set_disabled(
        &self,
        username: &str,
        disabled: bool,
        cause: &Cause,
    ) -> Result<Result<(), String>, StoreError>;
    /// The relationship whose event disabled the account
    /// (`ssf.relationshipLocks`).
    fn lock_of(&self, username: &str) -> Result<Option<String>, StoreError>;
    fn set_lock(
        &self,
        username: &str,
        fed_id: Option<&str>,
    ) -> Result<(), StoreError>;

    /// The device an identifier or a key thumbprint names.
    fn device(
        &self,
        id: &str,
        thumbprint: &str,
    ) -> Result<Option<String>, StoreError>;
    fn set_compliance(
        &self,
        device: &str,
        status: &str,
        reason: &str,
        cause: &Cause,
    ) -> Result<(), StoreError>;
    /// `caService.noteSignal()`: conditional access hears of the event.
    fn note_signal(
        &self,
        username: &str,
        event: &str,
    ) -> Result<(), StoreError>;
}

/// What came of a SET.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Taken {
    /// Recorded, and this many reactions were carried out.
    Acted(usize),
    /// Taken before. It is acknowledged and nothing happens again.
    Duplicate,
    Refused(PartnerRefusal),
}

/// Which SETs a mode acts on, and how.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignalMode {
    /// `mode.refusesUnverifiedSignals()`.
    pub refuses_unverified: bool,
    /// `mode.observesSignalsOnly()`: what would be done is recorded, and
    /// nothing is.
    pub observes_only: bool,
}

/// One relationship's receiver.
#[derive(Clone, Copy)]
pub struct PartnerDesk<'a> {
    pub world: World<'a>,
    pub realm: &'a dyn PartnerRealm,
    pub relationship: &'a Relationship,
    pub mode: SignalMode,
}

/// `receive()`: one SET, from the token to what it did.
#[tracing::instrument(level = "debug", skip_all, fields(via = %via))]
pub async fn receive<K: PartnerKeys>(
    desk: &PartnerDesk<'_>,
    keys: &K,
    token: &str,
    via: &'static str,
) -> Result<Taken, StoreError> {
    let received = ReceivedSet::read(token);
    let mut row = Object::new();
    let fed_id = desk.relationship.fed_id.as_str();
    desk.realm.stream(fed_id, &mut |held| row = held.clone())?;
    let checked =
        check(&row, &received, keys, desk.mode.refuses_unverified).await;
    match checked {
        Ok(checked) => take(desk, &checked, via),
        Err(no) => refused(desk, &received, no, via),
    }
}

fn arrival_key(fed_id: &str, jti: &str) -> String {
    format!("{fed_id}|{jti}")
}

/// Whether a row is a SET that was taken: one that was refused, or not
/// verified, may be followed by the partner's own of the same name.
fn was_taken(row: &Option<Object>) -> bool {
    row.as_ref()
        .is_some_and(|row| row.get("verified") == Some(&Json::Bool(true)))
}

/// `refused()`: the refusal kept for the console and counted.
#[tracing::instrument(level = "debug", skip_all)]
pub fn refused(
    desk: &PartnerDesk<'_>,
    received: &ReceivedSet,
    why: PartnerRefusal,
    via: &'static str,
) -> Result<Taken, StoreError> {
    let jti = received.jti();
    let claims = received.claims().filter(|_| !jti.is_empty());
    if let Some(claims) = claims.and_then(Json::as_object) {
        let mut row = arrival_of(desk, claims, via);
        set(&mut row, "refusal", why.err);
        set(&mut row, "why", why.description.as_str());
        write_arrival(desk, &jti, &row)?;
    }
    desk.realm.stream(&desk.relationship.fed_id, &mut |held| {
        add_counts(held, &[("refused", 1)]);
    })?;
    Ok(Taken::Refused(why))
}

/// Puts a row where no SET taken is, and says whether it did.
fn write_arrival(
    desk: &PartnerDesk<'_>,
    jti: &str,
    row: &Object,
) -> Result<bool, StoreError> {
    let key = arrival_key(&desk.relationship.fed_id, jti);
    let mut wrote = false;
    desk.realm.arrival(&key, &mut |held| {
        wrote = !was_taken(held);
        if wrote {
            *held = Some(row.clone());
        }
    })?;
    if wrote {
        let keep = desk.world.keep("ssf.foreignInboxMax").max(10);
        desk.realm.keep_arrivals(keep)?;
    }
    Ok(wrote)
}

fn arrival_of(
    desk: &PartnerDesk<'_>,
    claims: &Object,
    via: &'static str,
) -> Object {
    let events: Vec<&String> = claims
        .get("events")
        .and_then(Json::as_object)
        .into_iter()
        .flat_map(Object::keys)
        .collect();
    let subject = claims.get("sub_id").filter(|one| js::truthy(one));
    as_object(json!({
        "relationship": desk.relationship.fed_id,
        "jti": field(claims, "jti"),
        "via": via,
        "receivedAt": desk.world.clock.now_ms(),
        "verified": false,
        "refusal": "",
        "why": "",
        "events": events,
        "subject": subject,
        "person": "",
        "mapping": "",
        "reactions": [],
        "iat": js::num(js::number_or_fallback(claims.get("iat"), 0.0)),
    }))
}

fn add_counts(row: &mut Object, by: &[(&str, usize)]) {
    let mut counts = match row.get("counts") {
        Some(Json::Object(map)) => map.clone(),
        _ => Object::new(),
    };
    for (name, n) in by {
        let next = count(&counts, name) + *n as f64;
        set(&mut counts, name, js::num(next));
    }
    set(row, "counts", counts);
}

/// A checked SET, taken: its `jti` claimed, its events acted on, and what
/// they did recorded, in the operation this is called in.
#[tracing::instrument(level = "debug", skip_all, fields(via = %via))]
pub fn take(
    desk: &PartnerDesk<'_>,
    checked: &Checked,
    via: &'static str,
) -> Result<Taken, StoreError> {
    let fed_id = desk.relationship.fed_id.as_str();
    let (claims, verified) = match checked {
        Checked::Verified(held) => (held.claims().clone(), Some(held)),
        Checked::Unverified { received, .. } => {
            let claims = received.claims().and_then(Json::as_object);
            (claims.cloned().unwrap_or_default(), None)
        }
    };
    // Checking took a while: the stream may be another one now.
    let mut still = false;
    desk.realm.stream(fed_id, &mut |row| {
        let expected = expected_of(row);
        let audiences = match claims.get("aud") {
            Some(Json::Array(all)) => all.iter().map(js::string).collect(),
            Some(one) => vec![js::string(one)],
            None => Vec::new(),
        };
        still = expected.issuer == field(&claims, "iss")
            && audiences.iter().any(|a| expected.audiences.contains(a));
    })?;
    if !still || !desk.relationship.receives {
        return Ok(Taken::Refused(refuse(
            codes::STS_SSF_0117,
            404,
            "invalid_request",
            "The stream this Security Event Token was sent on is no longer \
             registered here.",
        )));
    }
    let jti = field(&claims, "jti");
    let mut row = arrival_of(desk, &claims, via);
    let person = match checked {
        Checked::Verified(held) => {
            set(&mut row, "verified", true);
            person_for(desk, held.subject())?
        }
        Checked::Unverified { why, .. } => {
            set(&mut row, "why", format!("unverified: {why}"));
            Mapped::nobody("unverified")
        }
    };
    set(&mut row, "person", person.username.as_str());
    set(&mut row, "mapping", person.why.as_str());
    if !write_arrival(desk, &jti, &row)? {
        return Ok(Taken::Duplicate);
    }
    let mut reactions = Vec::new();
    for (uri, body) in verified.map(VerifiedSet::events).unwrap_or_default() {
        if let Some(held) = verified {
            reactions.extend(act_on(desk, held, &uri, &body, &person)?);
        }
    }
    let acted = reactions
        .iter()
        .filter(|one| one["done"] == Json::Bool(true))
        .count();
    if !reactions.is_empty() {
        let key = arrival_key(fed_id, &jti);
        desk.realm.arrival(&key, &mut |held| {
            if let Some(held) = held {
                set(held, "reactions", reactions.clone());
            }
        })?;
    }
    desk.realm.stream(fed_id, &mut |held| {
        let verified = usize::from(verified.is_some());
        add_counts(
            held,
            &[("received", 1), ("verified", verified), ("acted", acted)],
        );
    })?;
    Ok(Taken::Acted(acted))
}

/// The person here a subject names, or why it names nobody.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Mapped {
    pub username: String,
    pub why: String,
}

impl Mapped {
    fn nobody(why: impl Into<String>) -> Mapped {
        Mapped {
            username: String::new(),
            why: why.into(),
        }
    }
}

/// `personFor(record, subject)`: by the link a sign-in or an administrator
/// made, and by mail only where the relationship allows it. A subject that
/// names two people names neither.
#[tracing::instrument(level = "debug", skip_all)]
pub fn person_for(
    desk: &PartnerDesk<'_>,
    subject: &Json,
) -> Result<Mapped, StoreError> {
    let PartnerDesk {
        realm,
        relationship: rel,
        ..
    } = *desk;
    let subject = if subject["format"].as_str() == Some("complex") {
        &subject["user"]
    } else {
        subject
    };
    let text = |name: &str| js::string_or(subject.get(name), "");
    let format = text("format");
    if format.is_empty() {
        return Ok(Mapped::nobody("the SET names no user subject"));
    }
    let found = match format.as_str() {
        "iss_sub" => {
            let iss = text("iss");
            if rel.signs_in && iss != rel.peer && iss != rel.signals_issuer {
                return Ok(Mapped::nobody(format!(
                    "the subject's iss {iss} is neither the partner ({}) \
                     nor its SSF issuer",
                    rel.peer
                )));
            }
            let issuer = if rel.signs_in { &rel.peer } else { &iss };
            realm.linked(&rel.fed_id, Some(issuer), &text("sub"))?
        }
        "opaque" if !rel.signs_in => {
            realm.linked(&rel.fed_id, None, &text("id"))?
        }
        "email" if !rel.email_match => {
            return Ok(Mapped::nobody(
                "the relationship does not allow a match by mail \
                 (fedSignalEmailMatch)",
            ));
        }
        "email" => realm.people_by_mail(&text("email"))?,
        other => {
            return Ok(Mapped::nobody(format!(
                "a {other} subject names nobody here"
            )));
        }
    };
    Ok(match found.as_slice() {
        [one] => Mapped {
            username: one.clone(),
            why: String::new(),
        },
        [] => Mapped::nobody("nobody here is linked to the subject"),
        many => Mapped::nobody(format!(
            "the subject names {} people, which is none of them",
            many.len()
        )),
    })
}

/// The partner's name of the session a complex subject names.
fn session_of(subject: &Json) -> String {
    if subject["format"].as_str() != Some("complex") {
        return String::new();
    }
    let session = &subject["session"];
    match js::string_or(session.get("id"), "") {
        id if id.is_empty() => js::string_or(session.get("sub"), ""),
        id => id,
    }
}

const PERSON_REACTIONS: [&str; 7] = [
    reaction::REVOKE_GRANTS,
    reaction::END_PARTNER_SESSIONS,
    reaction::BLOCK_RELATIONSHIP,
    reaction::UNBLOCK_RELATIONSHIP,
    reaction::END_PERSON_SESSIONS,
    reaction::DISABLE_ACCOUNT,
    reaction::ENABLE_ACCOUNT,
];

const NOT_PERMITTED: &str = "the signal-response policy permits no reaction";

fn idle(event: &str, why: &str) -> Json {
    json!({ "event": event, "reaction": "", "done": false, "why": why })
}

/// `actOn()`: one event of a verified SET.
fn act_on(
    desk: &PartnerDesk<'_>,
    held: &VerifiedSet,
    uri: &str,
    body: &Object,
    person: &Mapped,
) -> Result<Vec<Json>, StoreError> {
    let (family, _) = family_of(uri);
    let short = uri.rsplit('/').next().unwrap_or(uri);
    if family == "ssf" {
        return about_the_stream(desk, short, body);
    }
    if family.is_empty() {
        return Ok(vec![idle(short, "not a CAEP or RISC event")]);
    }
    let rel = desk.relationship;
    let actor = format!("federation:{}", rel.fed_id);
    let permitted = desk.realm.permitted(&Question {
        event: short.to_string(),
        family,
        surface: actor.clone(),
        level: field(body, "current_level"),
        kind: if rel.signs_in {
            "sign-in"
        } else {
            "signals-only"
        },
    })?;
    let observe = desk.mode.observes_only;
    let observed = |one: &str| {
        json!({ "event": short, "reaction": one, "observed": true,
                "done": false })
    };
    let cause = Cause {
        by: format!(
            "a {short} Security Event Token from the partner of the \
             federation relationship {}",
            rel.fed_id
        ),
        actor,
        event: short.to_string(),
        jti: held.jti(),
    };
    if family == "caep" && short == "device-compliance-change" {
        let wanted = reaction::SET_DEVICE_COMPLIANCE;
        return Ok(vec![if !permitted.iter().any(|one| one == wanted) {
            idle(short, NOT_PERMITTED)
        } else if observe {
            observed(wanted)
        } else {
            device_compliance(desk, held.subject(), body, &cause)?
        }]);
    }
    if person.username.is_empty() {
        let why = if person.why.is_empty() {
            "the subject names nobody here"
        } else {
            &person.why
        };
        return Ok(vec![idle(short, why)]);
    }
    let act = Act {
        desk,
        cause: &cause,
        username: &person.username,
        sid: session_of(held.subject()),
        session_revoked: family == "caep" && short == "session-revoked",
    };
    let off = desk.world.settings.value("ssf.signalsRevokeGrants")
        == Json::Bool(false);
    let mut out = Vec::new();
    for one in &permitted {
        let one = one.as_str();
        if !PERSON_REACTIONS.contains(&one) {
            continue;
        }
        out.push(if one == reaction::REVOKE_GRANTS && off {
            json!({ "event": short, "reaction": one, "done": false,
                    "skipped": "ssf.signalsRevokeGrants is off" })
        } else if observe {
            observed(one)
        } else {
            act.react(one)?
        });
    }
    if out.is_empty() {
        out.push(idle(short, NOT_PERMITTED));
    }
    desk.realm.note_signal(&person.username, short)?;
    Ok(out)
}

/// A verification or a stream-updated event, on the relationship's row. The
/// `state` asked with is compared and spent in one change.
fn about_the_stream(
    desk: &PartnerDesk<'_>,
    short: &str,
    body: &Object,
) -> Result<Vec<Json>, StoreError> {
    let now = desk.world.clock.now_ms();
    let state = body.get("state").filter(|one| js::truthy(one));
    let status = field(body, "status");
    let mut out = Vec::new();
    desk.realm.stream(&desk.relationship.fed_id, &mut |row| {
        out.clear();
        match (short, state) {
            ("verification", Some(state)) => {
                if row.get("verifyState") == Some(state) {
                    set(row, "verifiedAt", now);
                    set(row, "verifyState", "");
                    out.push(json!({ "event": short, "reaction": "verified",
                                     "done": false }));
                }
            }
            ("verification", None) => out
                .push(idle(short, "transmitter-initiated: no state to match")),
            ("stream-updated", _) => {
                if !status.is_empty() {
                    set(row, "streamStatus", status.as_str());
                }
                out.push(json!({ "event": short,
                    "reaction": "status-recorded", "done": false,
                    "status": status }));
            }
            _ => {}
        }
    })?;
    Ok(out)
}

fn device_compliance(
    desk: &PartnerDesk<'_>,
    subject: &Json,
    body: &Object,
    cause: &Cause,
) -> Result<Json, StoreError> {
    let device = if subject["format"].as_str() == Some("complex") {
        &subject["device"]
    } else {
        subject
    };
    let id = if device["format"].as_str() == Some("iss_sub") {
        js::string_or(device.get("sub"), "")
    } else {
        String::new()
    };
    let thumbprint = js::string_or(device.get("jkt"), "");
    let found = if id.is_empty() && thumbprint.is_empty() {
        None
    } else {
        desk.realm.device(&id, &thumbprint)?
    };
    let Some(found) = found else {
        return Ok(idle(&cause.event, "no device here is the subject"));
    };
    let reason = match field(body, "reason_admin") {
        one if one.is_empty() => field(body, "reason"),
        one => one,
    };
    let status = field(body, "current_status");
    desk.realm.set_compliance(&found, &status, &reason, cause)?;
    Ok(json!({ "event": cause.event,
               "reaction": reaction::SET_DEVICE_COMPLIANCE, "done": true }))
}

/// One event's acts on one person.
struct Act<'a> {
    desk: &'a PartnerDesk<'a>,
    cause: &'a Cause,
    username: &'a str,
    /// The partner's session the event names; '' for every one.
    sid: String,
    session_revoked: bool,
}

impl Act<'_> {
    /// The person's sessions this relationship started: the one named, or
    /// every one.
    fn sessions(&self, sid: &str) -> Result<Vec<PartnerSession>, StoreError> {
        let fed_id = &self.desk.relationship.fed_id;
        let mut held = self.desk.realm.partner_sessions(fed_id)?;
        let wanted = self.username.to_lowercase();
        held.retain(|one| {
            one.username.to_lowercase() == wanted
                && (sid.is_empty() || one.partner_sid == sid)
        });
        Ok(held)
    }

    fn end_sessions(&self, sid: &str) -> Result<usize, StoreError> {
        let mut ended = 0;
        for one in self.sessions(sid)? {
            if !one.ended
                && self.desk.realm.end_partner_session(&one.id, self.cause)?
            {
                ended += 1;
            }
        }
        Ok(ended)
    }

    fn done(&self, reaction: &str, done: bool, more: Json) -> Json {
        let mut out = as_object(json!({
            "event": self.cause.event, "reaction": reaction, "done": done,
        }));
        out.extend(as_object(more));
        out.into()
    }

    fn react(&self, one: &str) -> Result<Json, StoreError> {
        let realm = self.desk.realm;
        let fed_id = self.desk.relationship.fed_id.as_str();
        let (name, cause) = (self.username, self.cause);
        Ok(match one {
            reaction::REVOKE_GRANTS => self.revoke_grants()?,
            reaction::END_PARTNER_SESSIONS => {
                let ended = self.end_sessions(&self.sid)?;
                self.done(one, true, json!({ "ended": ended }))
            }
            reaction::BLOCK_RELATIONSHIP => {
                let fresh = realm.block(fed_id, name, cause)?;
                let ended = self.end_sessions("")?;
                self.audit(
                    "federation.signal-block",
                    format!(
                        "{name}'s sign-ins through {fed_id} are blocked by \
                         {}; {ended} session(s) it started were ended",
                        cause.by
                    ),
                    json!({ "ended": ended.to_string() }),
                );
                let why = if fresh { "" } else { "already blocked" };
                self.done(one, true, json!({ "ended": ended, "why": why }))
            }
            reaction::UNBLOCK_RELATIONSHIP => {
                let lifted = realm.unblock(fed_id, name)?;
                if lifted {
                    self.audit(
                        "federation.signal-unblock",
                        format!(
                            "{name}'s sign-ins through {fed_id} are no \
                             longer blocked ({})",
                            cause.by
                        ),
                        json!({}),
                    );
                }
                let why = if lifted {
                    ""
                } else {
                    "this relationship had not blocked them"
                };
                self.done(one, lifted, json!({ "why": why }))
            }
            reaction::END_PERSON_SESSIONS => {
                let ended = realm.end_person_sessions(name, cause)?;
                self.done(one, true, json!({ "ended": ended }))
            }
            reaction::DISABLE_ACCOUNT => {
                if realm.is_disabled(name)? {
                    let why = json!({ "why": "already disabled" });
                    return Ok(self.done(one, false, why));
                }
                match realm.set_disabled(name, true, cause)? {
                    Ok(()) => {
                        realm.set_lock(name, Some(fed_id))?;
                        self.done(one, true, json!({ "why": "" }))
                    }
                    Err(why) => self.done(one, false, json!({ "why": why })),
                }
            }
            // Only the relationship that disabled an account enables it.
            reaction::ENABLE_ACCOUNT => {
                if realm.lock_of(name)?.as_deref() != Some(fed_id) {
                    let why = "the account was not disabled by this \
                               relationship";
                    return Ok(self.done(one, false, json!({ "why": why })));
                }
                let enabled = realm.set_disabled(name, false, cause)?.is_ok();
                if enabled {
                    realm.set_lock(name, None)?;
                }
                self.done(one, enabled, json!({}))
            }
            _ => idle(&cause.event, NOT_PERMITTED),
        })
    }

    /// A session-revoked takes the grants of the sessions it names and no
    /// others; the account events take every one.
    fn revoke_grants(&self) -> Result<Json, StoreError> {
        let one = reaction::REVOKE_GRANTS;
        let ids: Option<Vec<String>> = if self.session_revoked {
            let held = self.sessions(&self.sid)?;
            Some(held.into_iter().map(|session| session.id).collect())
        } else {
            None
        };
        if ids.as_ref().is_some_and(Vec::is_empty) {
            let why = "the event names no session this relationship started";
            return Ok(self.done(one, false, json!({ "why": why })));
        }
        let gone = self.desk.realm.revoke_grants(
            self.username,
            ids.as_deref(),
            self.cause,
        )?;
        Ok(self.done(
            one,
            true,
            json!({ "revoked": gone.all, "gnapGrants": gone.gnap_grants,
                    "oauthGrants": gone.oauth_grants, "tokens": gone.tokens,
                    "codes": gone.codes }),
        ))
    }

    fn audit(&self, action: &'static str, summary: String, more: Json) {
        let mut detail = as_object(json!({
            "relationship": self.desk.relationship.fed_id,
            "username": self.username,
            "event": self.cause.event,
        }));
        detail.extend(as_object(more));
        self.desk.world.audit.record(AuditRow {
            action,
            protocol: "Shared Signals",
            target: self.username.to_string(),
            summary,
            detail,
            code: None,
        });
    }
}
