// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THIS SERVICE'S OWN RECEIVERS (`ssf_receivers.ts`): the admin console,
//! the user portal and the reports application, each a receiver of an
//! ordinary stream of its realm. What each collects is checked as any
//! receiver would check it, kept in an inbox, and acted on: a surface ends
//! ITS OWN sessions for the person named and revokes ITS OWN client's
//! tokens, and never the provider's.
//!
//! Every arrival is recorded, a refused one too, because what arrived is
//! what a person looking at the inbox asks. **Only a verified SET acts, and
//! it acts once**: its `jti` is claimed in the operation that carries its
//! acts out. A refused arrival never takes the place of a taken one.

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_credentials::js::{self, Object};

use crate::events;
use crate::ports::{AuditRow, World};
use crate::queue;
use crate::received::{
    self, family_of, is_about, About, Expected, ReceivedSet, VerifiedSet,
};
use crate::register::StoreError;
use crate::set::{describe_set, OwnKeys};
use crate::stream_rows::mark;
use crate::streams::DELIVERY_PUSH;
use crate::streams::{self, Asker, InternalStream, DELIVERY_POLL};
use crate::text::{
    as_object, count, date_ms, field, iso, items, set, stringify,
};
use crate::transmitters::Question;

/// This service's own announcement event.
pub const ANNOUNCEMENT: &str = "urn:iya:sts:secevent:event-type:announcement";

/// How long an arrival is kept.
pub const INBOX_KEEP_MS: i64 = 30 * 24 * 3600 * 1000;

/// One of this service's own receivers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Surface {
    pub id: &'static str,
    pub label: &'static str,
    /// The client it is, and the audience of its stream.
    pub audience: &'static str,
    /// Its name among the hosted relying parties.
    pub rp_surface: &'static str,
    pub receive_path: &'static str,
    pub inbox_path: &'static str,
    /// It shows every event; else a person is shown the ones about them.
    pub sees_all: bool,
}

/// `SURFACES`.
pub const SURFACES: [Surface; 3] = [
    Surface {
        id: "admin-console",
        label: "Admin console",
        audience: "sts-admin-console",
        rp_surface: "admin",
        receive_path: "/admin/signals/receive",
        inbox_path: "/admin/signals",
        sees_all: true,
    },
    Surface {
        id: "user-portal",
        label: "User portal",
        audience: "sts-user-portal",
        rp_surface: "portal",
        receive_path: "/portal/signals/receive",
        inbox_path: "/portal/signals",
        sees_all: false,
    },
    Surface {
        id: "report",
        label: "Reports",
        audience: "sts-report",
        rp_surface: "report",
        receive_path: "/report/signals/receive",
        inbox_path: "/report-api/signals",
        sees_all: false,
    },
];

/// `surfaceOf(id)`.
#[tracing::instrument(level = "debug")]
pub fn surface_of(id: &str) -> Option<&'static Surface> {
    SURFACES.iter().find(|one| one.id == id)
}

/// Whether this realm runs its own receivers.
#[tracing::instrument(level = "debug", skip_all)]
pub fn enabled(world: World<'_>) -> bool {
    world.on("ssf.enabled") && world.on("ssf.internalReceivers")
}

// ---- the streams ----------------------------------------------------------

/// `internalStreamId(surface)`: fixed, so that no node seeds a second one.
#[tracing::instrument(level = "debug")]
pub fn internal_stream_id(realm: &str, surface: &Surface) -> String {
    format!("ssf-internal-{realm}-{}", surface.id)
}

/// Whether a stream is a copy of this surface's that does not belong in
/// this realm: another that is pushed to its endpoint, or another realm's.
#[tracing::instrument(level = "debug", skip(record))]
pub fn is_stray(
    realm: &str,
    surface: &Surface,
    endpoint: &str,
    record: &Object,
) -> bool {
    let id = field(record, "stream_id");
    if id == internal_stream_id(realm, surface) {
        return false;
    }
    let delivery = record.get("delivery").unwrap_or(&Json::Null);
    let pushed_here = delivery["method"].as_str() == Some(DELIVERY_PUSH)
        && delivery["endpoint_url"].as_str() == Some(endpoint);
    let another_realms = id
        .strip_prefix("ssf-internal-")
        .and_then(|rest| rest.strip_suffix(surface.id))
        .and_then(|rest| rest.strip_suffix('-'))
        .is_some_and(|realm| !realm.is_empty());
    pushed_here || another_realms
}

/// What a surface asks for, for [`streams::create_stream`]: every event
/// type of the three families and the announcement, by poll.
#[tracing::instrument(level = "debug")]
pub fn seed(realm: &str, surface: &Surface) -> (Asker, Json) {
    let mut wanted: Vec<&str> = ["ssf", "caep", "risc"]
        .into_iter()
        .flat_map(|name| events::family(name).map(|row| row.uri))
        .collect();
    wanted.push(ANNOUNCEMENT);
    let asker = Asker {
        internal: Some(InternalStream {
            surface: surface.id.into(),
            stream_id: internal_stream_id(realm, surface),
            audience: surface.audience.into(),
        }),
        ..Asker::default()
    };
    let asked = json!({
        "events_requested": wanted,
        "description": format!(
            "{} (this service's own {})", surface.label, surface.inbox_path
        ),
        "delivery": { "method": DELIVERY_POLL },
    });
    (asker, asked)
}

/// `moveToPoll(surface, record)`: a stream seeded for push to this process
/// is collected by poll from now on. `false` where it is not such a stream.
#[tracing::instrument(level = "debug", skip(world, record))]
pub fn move_to_poll(
    world: World<'_>,
    surface: &Surface,
    endpoint: &str,
    record: &mut Object,
) -> bool {
    let delivery = record.get("delivery").unwrap_or(&Json::Null);
    if delivery["method"].as_str() != Some(DELIVERY_PUSH)
        || delivery["endpoint_url"].as_str() != Some(endpoint)
    {
        return false;
    }
    let now = world.clock.now_ms();
    set(record, "delivery", json!({ "method": DELIVERY_POLL }));
    mark(record, &["delivery"], now);
    let for_health = record.get("pausedForHealth").is_some_and(js::truthy);
    if for_health || queue::is_dead(record) {
        set(record, "deadSinceMs", 0);
        set(record, "nextProbeAtMs", 0);
        set(record, "deadReason", "");
        set(record, "failingSinceMs", 0);
        set(record, "healthAtMs", now);
        set(record, "pausedForHealth", false);
        if for_health && field(record, "status") == "paused" {
            set(record, "status", "enabled");
            set(
                record,
                "statusReason",
                "enabled when it moved to poll delivery: its pause was for \
                 pushes that were failing",
            );
            mark(record, &["status"], now);
        }
    }
    let text = format!(
        "Moved from RFC 8935 push to RFC 8936 poll (#771): this service's \
         own {} now collects its events from /ssf/poll, many to a request, \
         rather than being POSTed each one.",
        surface.label
    );
    streams::note(world, record, "delivery", &text);
    true
}

/// `askForAnnouncements(surface, record)`: a stream seeded before the
/// announcement event asks for it. `false` where nothing changed.
#[tracing::instrument(level = "debug", skip(world, record))]
pub fn ask_for_announcements(
    world: World<'_>,
    surface: &Surface,
    record: &mut Object,
) -> bool {
    let lacks = |record: &Object, name: &str| {
        !items(record, name)
            .iter()
            .any(|one| one.as_str() == Some(ANNOUNCEMENT))
    };
    let missing: Vec<&str> = ["events_requested", "events_delivered"]
        .into_iter()
        .filter(|name| lacks(record, name))
        .collect();
    if field(record, "status") == "disabled" || missing.is_empty() {
        return false;
    }
    for name in missing {
        let mut list = items(record, name).to_vec();
        list.push(ANNOUNCEMENT.into());
        set(record, name, list);
    }
    mark(record, &["events"], world.clock.now_ms());
    let text = format!(
        "Now asks for this service's own announcement event (#1086), so \
         that an administrator's broadcast reaches the {}.",
        surface.label
    );
    streams::note(world, record, "events", &text);
    true
}

/// `receiverToken(surface, secret)`: what a surface presents to poll its
/// stream, derived from the cluster's `ssf-receiver` secret.
#[tracing::instrument(level = "debug", skip(secret))]
pub fn receiver_token(
    secret: &str,
    realm: &str,
    surface: &Surface,
) -> Option<String> {
    if secret.is_empty() {
        return None;
    }
    let derived = sts_crypto::secrets::derive_shared_credential(
        secret,
        "ssf-internal-receiver",
        &[realm, surface.id],
    );
    match derived {
        Ok(text) => Some(format!("Bearer {text}")),
        Err(why) => {
            tracing::error!("ssf: no receiver credential: {why}");
            None
        }
    }
}

/// `authorizesPoll(record, presented)`: whether a poll of one of these
/// streams is that surface's own. `secrets` is the cluster's secret and,
/// while it is being changed, the one before.
#[tracing::instrument(level = "debug", skip_all)]
pub fn authorizes_poll(
    world: World<'_>,
    realm: &str,
    record: &Object,
    secrets: &[String],
    presented: &str,
) -> bool {
    let surface = surface_of(&field(record, "internalSurface"));
    let Some(surface) = surface.filter(|_| enabled(world)) else {
        return false;
    };
    secrets
        .iter()
        .filter_map(|secret| receiver_token(secret, realm, surface))
        .any(|token| same_secret(presented, &token))
}

fn same_secret(presented: &str, expected: &str) -> bool {
    sts_crypto::secrets::constant_time_equals(
        presented.as_bytes(),
        expected.as_bytes(),
    )
}

// ---- an arrival -----------------------------------------------------------

/// Why an arrival is not taken: RFC 8935 section 2.4's answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArrivalRefusal {
    pub code: ErrorCode,
    pub status: u16,
    pub err: &'static str,
    pub description: String,
}

fn refuse(
    code: ErrorCode,
    status: u16,
    err: &'static str,
    description: impl Into<String>,
) -> ArrivalRefusal {
    ArrivalRefusal {
        code,
        status,
        err,
        description: description.into(),
    }
}

/// How a SET came.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delivery {
    /// `push` or `poll`.
    pub via: &'static str,
    /// The media type it came as, with no parameter.
    pub content_type: String,
}

/// A push at a surface's receive endpoint, as far as its token
/// (`accept(surfaceId, req)`): the surface must have a push stream here and
/// the caller must present the credential on it.
#[tracing::instrument(level = "debug", skip_all, fields(id = %id))]
pub fn admit_push(
    world: World<'_>,
    realm: &str,
    id: &str,
    record: Option<&Object>,
    authorization: &str,
    body: &str,
) -> Result<(&'static Surface, String), ArrivalRefusal> {
    const BAD: &str = "invalid_request";
    let Some(surface) = surface_of(id) else {
        return Err(refuse(
            codes::STS_SSF_0064,
            500,
            BAD,
            format!("There is no internal receiver called \"{id}\"."),
        ));
    };
    let label = surface.label;
    if !enabled(world) {
        let off = if world.on("ssf.enabled") {
            "ssf.internalReceivers"
        } else {
            "ssf.enabled"
        };
        return Err(refuse(
            codes::STS_SSF_0065,
            501,
            BAD,
            format!(
                "This service is not running its own receivers ({off}). The \
                 {label} has no stream and this endpoint accepts nothing."
            ),
        ));
    }
    let Some(record) = record else {
        return Err(refuse(
            codes::STS_SSF_0066,
            404,
            BAD,
            format!(
                "The {label} has no stream in the \"{realm}\" realm, so \
                 nothing is agreed to be delivered here. It is seeded at \
                 startup and is an ordinary stream \u{2014} if it was \
                 deleted, it stays deleted until a restart."
            ),
        ));
    };
    let delivery = record.get("delivery").unwrap_or(&Json::Null);
    if delivery["method"].as_str() != Some(DELIVERY_PUSH) {
        return Err(refuse(
            codes::STS_SSF_0146,
            400,
            BAD,
            format!(
                "The {label}'s stream in the \"{realm}\" realm is delivered \
                 by RFC 8936 poll: this receiver collects its events from \
                 /ssf/poll, and nothing is agreed to be pushed here."
            ),
        ));
    }
    let expected = js::string_or(delivery.get("authorization_header"), "");
    if expected.is_empty() || !same_secret(authorization, &expected) {
        let presented = !authorization.is_empty();
        world.audit.record(AuditRow {
            action: "ssf.event.receive",
            protocol: "SSF",
            target: field(record, "stream_id"),
            summary: format!(
                "A push at the {label}'s receive endpoint was refused: the \
                 authorization header did not match the stream"
            ),
            detail: as_object(json!({
                "surface": surface.id,
                "presented": if presented { "yes" } else { "no" },
            })),
            code: Some(codes::STS_SSF_0067),
        });
        let why = if presented {
            "This receiver checks the authorization_header on its own \
             stream, and the one this request carried is not it. That value \
             is minted per stream and per start, so a transmitter holding \
             one from before a restart \u{2014} or from a stream that has \
             since been recreated \u{2014} presents exactly this."
        } else {
            "This receiver checks the authorization_header on its own \
             stream and this request carried none. It is minted per stream \
             and per start, and only this service's own transmitter is ever \
             given it."
        };
        return Err(refuse(codes::STS_SSF_0067, 401, "access_denied", why));
    }
    let token = js::trim(body);
    if token.is_empty() {
        return Err(refuse(
            codes::STS_SSF_0068,
            400,
            BAD,
            "The body is empty. RFC 8935 section 2.1 puts the Security \
             Event Token in the body as application/secevent+jwt, with no \
             form encoding and no JSON wrapper around it.",
        ));
    }
    Ok((surface, token.to_string()))
}

/// One of the surface's own sessions.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SurfaceSession {
    pub who: About,
    /// The sign-on session it came from.
    pub derived_from: String,
    /// When the person authenticated, in seconds; 0 for not known.
    pub auth_time: f64,
}

/// One token of the surface's own client.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SurfaceToken {
    pub username: String,
    pub sub: String,
    /// The sign-on session it was issued in.
    pub session_id: String,
    /// In milliseconds; 0 for not known.
    pub issued_at_ms: f64,
}

/// Which of a surface's rows are to go; an error ends the operation.
pub type Which<'a, T> = &'a mut dyn FnMut(&T) -> Result<bool, StoreError>;

/// The realm a surface acts in, every method inside the ONE operation that
/// claimed the SET ([`crate::transmitters::PartnerRealm`] says the same).
pub trait SurfaceRealm: Send + Sync {
    /// One arrival (`ssf_receivers.inbox`, `<surface>|<jti>`), read and
    /// written as one atomic operation.
    fn arrival(
        &self,
        key: &str,
        work: &mut dyn FnMut(&mut Option<Object>),
    ) -> Result<(), StoreError>;
    /// The surface's oldest arrivals beyond this many go.
    fn keep_arrivals(
        &self,
        surface: &str,
        keep: usize,
    ) -> Result<(), StoreError>;
    /// `ssf_receivers.announcements`, by `<surface>|<jti>`.
    fn put_announcement(
        &self,
        key: &str,
        row: Object,
    ) -> Result<(), StoreError>;

    /// The reactions the signal-response policy permits.
    fn permitted(&self, asked: &Question) -> Result<Vec<String>, StoreError>;
    /// `risc.ownAct(subject, txn)`: the person's own report.
    fn own_act(&self, subject: &Json, txn: &str) -> Result<bool, StoreError>;
    fn is_disabled(&self, username: &str) -> Result<bool, StoreError>;
    fn people_by_mail(&self, mail: &str) -> Result<Vec<String>, StoreError>;

    /// `endRelyingPartySessions()`: ends the surface's own sessions that
    /// `which` names; how many.
    fn end_sessions(
        &self,
        surface: &Surface,
        why: &str,
        which: Which<'_, SurfaceSession>,
    ) -> Result<usize, StoreError>;
    /// `revokeWhere()`: revokes the tokens of the surface's own client,
    /// found under these keys, that `which` names; how many.
    fn revoke_tokens(
        &self,
        surface: &Surface,
        keys: &[String],
        why: &str,
        which: Which<'_, SurfaceToken>,
    ) -> Result<usize, StoreError>;
}

/// One surface's receiver.
#[derive(Clone, Copy)]
pub struct SurfaceDesk<'a> {
    pub world: World<'a>,
    pub realm: &'a dyn SurfaceRealm,
    pub keys: &'a dyn OwnKeys,
    /// The realm's id.
    pub realm_id: &'a str,
    pub surface: &'a Surface,
    pub mode: crate::transmitters::SignalMode,
}

/// What came of an arrival.
#[derive(Clone, Debug, PartialEq)]
pub struct Arrived {
    /// The row as it was recorded, for the answer and the log.
    pub entry: Object,
    /// Taken before: acknowledged, and nothing happened again.
    pub duplicate: bool,
    pub refusal: Option<ArrivalRefusal>,
}

/// `take()`: one SET, recorded and, where everything about it held, acted
/// on, in the operation this is called in. CPU work (D22): it checks a
/// signature.
#[tracing::instrument(level = "debug", skip_all)]
pub fn take(
    desk: &SurfaceDesk<'_>,
    record: &Object,
    token: &str,
    how: &Delivery,
) -> Result<Arrived, StoreError> {
    let SurfaceDesk { world, surface, .. } = *desk;
    let set_ = ReceivedSet::read(token);
    let expected = Expected {
        issuer: field(record, "iss"),
        audiences: vec![surface.audience.into()],
    };
    let (signed, note, verified) = set_.verified_here(&expected, desk.keys);
    let mut entry = entry_of(desk, record, &set_, how);
    set(&mut entry, "verified", signed);
    set(&mut entry, "verificationNote", note.as_str());
    let refusal = judge(desk, record, &set_, signed, &note);
    let taken = refusal.is_none() && verified.is_some();
    let jti = field(&entry, "jti");
    let key = format!("{}|{jti}", surface.id);
    let (mut wrote, mut duplicate) = (false, false);
    desk.realm.arrival(&key, &mut |held| {
        let before = held.as_ref().is_some_and(was_taken);
        duplicate = before && taken;
        wrote = !before;
        if wrote {
            *held = Some(entry.clone());
        }
    })?;
    if wrote {
        let keep = match world.number("ssf.maxReceivedEvents") {
            n if n.is_finite() && n > 0.0 => n as usize,
            _ => 200,
        };
        desk.realm.keep_arrivals(surface.id, keep)?;
    }
    if let Some(held) = verified.filter(|_| taken && !duplicate) {
        let reactions = act_on(desk, &held)?;
        if !reactions.is_empty() {
            set(&mut entry, "reactions", reactions);
            desk.realm
                .arrival(&key, &mut |held| *held = Some(entry.clone()))?;
        }
        keep_announcement(desk, &entry, &held)?;
    }
    record_arrival(desk, record, &set_, &entry, how, refusal.as_ref());
    Ok(Arrived {
        entry,
        duplicate,
        refusal,
    })
}

fn was_taken(row: &Object) -> bool {
    let on = |name: &str| row.get(name) == Some(&Json::Bool(true));
    on("verified") && on("typOk") && on("issuerOk") && on("audienceOk")
}

fn entry_of(
    desk: &SurfaceDesk<'_>,
    record: &Object,
    held: &ReceivedSet,
    how: &Delivery,
) -> Object {
    let jti = match held.jti() {
        none if none.is_empty() => {
            format!("no-jti-{}", desk.world.random.id(8))
        }
        one => one,
    };
    let digest = sts_crypto::secrets::credential_digest(held.token())
        .unwrap_or_default();
    let readable = held.problem().is_empty();
    let audiences = [desk.surface.audience.to_string()];
    as_object(json!({
        "surface": desk.surface.id,
        "jti": jti,
        "at": desk.world.iso(),
        "tokenDigest": digest,
        "contentType": how.content_type,
        "correctMediaType": how.via == "poll"
            || how.content_type == crate::push::SET_MEDIA_TYPE,
        "via": how.via,
        "header": held.header(),
        "claims": held.claims(),
        "problem": held.problem(),
        "verified": false,
        "verificationNote": "",
        "summary": held.claims().filter(|c| js::truthy(c)).map(describe_set),
        "stream": record.get("stream_id"),
        "audienceOk": held.is_for(&audiences),
        "issuerOk": readable && held.is_from(&field(record, "iss")),
        "typOk": readable && held.is_typed(),
        "reactions": [],
    }))
}

fn judge(
    desk: &SurfaceDesk<'_>,
    record: &Object,
    held: &ReceivedSet,
    signed: bool,
    note: &str,
) -> Option<ArrivalRefusal> {
    let inbox = desk.surface.inbox_path;
    let said = |of: Option<&Json>, name: &str| {
        let value = of.and_then(|one| one.get(name));
        stringify(value.filter(|v| js::truthy(v)).unwrap_or(&Json::Null))
    };
    if !held.problem().is_empty() {
        return Some(refuse(
            codes::STS_SSF_0069,
            400,
            "invalid_request",
            format!(
                "{} It has been recorded anyway and is on {inbox}, because \
                 what arrived is the question being asked.",
                held.problem()
            ),
        ));
    }
    if !held.is_typed() {
        return Some(refuse(
            codes::STS_SSF_0104,
            400,
            "invalid_request",
            format!(
                "This Security Event Token's header has typ {}. SSF 1.0 \
                 section 4.1.1 requires \"secevent+jwt\". It has been \
                 recorded and is on {inbox}.",
                said(held.header(), "typ")
            ),
        ));
    }
    if !held.is_from(&field(record, "iss")) {
        return Some(refuse(
            codes::STS_SSF_0105,
            400,
            "invalid_issuer",
            format!(
                "This Security Event Token's iss is {} and the stream it \
                 arrived on is {}. SSF 1.0 section 4.1.6 requires them to be \
                 the same. It has been recorded and is on {inbox}.",
                said(held.claims(), "iss"),
                stringify(record.get("iss").unwrap_or(&Json::Null))
            ),
        ));
    }
    if !held.is_for(&[desk.surface.audience.to_string()]) {
        return Some(refuse(
            codes::STS_SSF_0070,
            400,
            "invalid_audience",
            format!(
                "This receiver is \"{}\" and that name is not in the `aud` \
                 of this Security Event Token. It has been recorded and is \
                 on {inbox}.",
                desk.surface.audience
            ),
        ));
    }
    if !signed && desk.mode.refuses_unverified {
        return Some(refuse(codes::STS_SSF_0071, 400, "invalid_key", note));
    }
    // With no jti it cannot be told from the next one (RFC 8417 section
    // 2.2), and with no events it says nothing.
    held.lacks_a_member().then(|| {
        refuse(
            codes::STS_SSF_0069,
            400,
            "invalid_request",
            format!(
                "A Security Event Token needs a jti and events. It has been \
                 recorded and is on {inbox}."
            ),
        )
    })
}

fn record_arrival(
    desk: &SurfaceDesk<'_>,
    record: &Object,
    held: &ReceivedSet,
    entry: &Object,
    how: &Delivery,
    refusal: Option<&ArrivalRefusal>,
) {
    let types: Vec<&String> = held
        .claims()
        .and_then(|claims| claims["events"].as_object())
        .into_iter()
        .flat_map(Object::keys)
        .collect();
    let verified = if entry["verified"] == Json::Bool(true) {
        " and verified"
    } else {
        ""
    };
    desk.world.audit.record(AuditRow {
        action: "ssf.event.receive",
        protocol: "SSF",
        target: field(entry, "jti"),
        summary: format!(
            "A Security Event Token was delivered to the {}{verified}",
            desk.surface.label
        ),
        detail: as_object(json!({
            "surface": desk.surface.id,
            "stream": record.get("stream_id"),
            "types": types,
            "audienceOk": entry["audienceOk"],
            "contentType": how.content_type,
            "via": how.via,
        })),
        code: refusal.map(|no| no.code),
    });
}

// ---- acting ---------------------------------------------------------------

/// `actOn(surface, entry)`.
fn act_on(
    desk: &SurfaceDesk<'_>,
    held: &VerifiedSet,
) -> Result<Vec<Json>, StoreError> {
    let mut out = Vec::new();
    for (uri, body) in held.events() {
        let (family, short) = family_of(&uri);
        let permitted = desk.realm.permitted(&Question {
            event: short.to_string(),
            family,
            surface: desk.surface.id.to_string(),
            level: field(&body, "current_level"),
            kind: "",
        })?;
        if permitted.is_empty() {
            continue;
        }
        let skip = skipped(desk, held, family, short, &body)?;
        for reaction in permitted {
            let row = json!({ "event": short, "reaction": reaction });
            let mut row = as_object(row);
            if let Some(why) = skip {
                set(&mut row, "skipped", why);
            } else if desk.mode.observes_only {
                set(&mut row, "observed", true);
            } else {
                let act = SurfaceAct {
                    desk,
                    held,
                    account_disabled: family == "risc"
                        && short == "account-disabled",
                    session: revoked_session(family, short, held.subject()),
                    at: held.happened_at(&body),
                    why: format!(
                        "the {} receiving {short} ({})",
                        desk.surface.label,
                        held.jti()
                    ),
                };
                set(&mut row, "ended", act.end_sessions()?);
                set(&mut row, "revoked", act.revoke_tokens()?);
            }
            out.push(row.into());
        }
    }
    if out.is_empty() {
        return Ok(out);
    }
    let total = |name: &str| {
        out.iter()
            .filter_map(Json::as_object)
            .map(|row| count(row, name))
            .sum::<f64>()
    };
    let did = if desk.mode.observes_only {
        "would have ended its own sessions and revoked its own tokens for \
         the person named (development observes)"
            .to_string()
    } else {
        format!(
            "ended {} of its own session(s) and revoked {} of its own \
             token(s) for the person named",
            total("ended"),
            total("revoked")
        )
    };
    desk.world.audit.record(AuditRow {
        action: "ssf.event.act",
        protocol: "SSF",
        target: held.jti(),
        summary: format!("The {} {did}", desk.surface.label),
        detail: as_object(json!({
            "surface": desk.surface.id, "reactions": out,
        })),
        code: None,
    });
    Ok(out)
}

/// The events that take nothing away from the person they name.
fn skipped(
    desk: &SurfaceDesk<'_>,
    held: &VerifiedSet,
    family: &str,
    short: &str,
    body: &Object,
) -> Result<Option<&'static str>, StoreError> {
    let initiator = field(body, "initiating_entity");
    if family == "caep" && short == "session-revoked" && initiator == "policy" {
        return Ok(Some("an expiry, which a renewable session outlives"));
    }
    if family == "caep" && short == "credential-change" {
        if initiator == "user" {
            return Ok(Some("the person's own change"));
        }
        if field(body, "change_type") == "create" {
            return Ok(Some("a credential added, which takes nothing away"));
        }
    }
    let own =
        family == "risc" && desk.realm.own_act(held.subject(), &held.txn())?;
    Ok(own.then_some("the person's own report"))
}

/// The session a session-revoked names; '' for every one.
fn revoked_session(family: &str, short: &str, subject: &Json) -> String {
    if family != "caep" || short != "session-revoked" {
        return String::new();
    }
    subject["session"]["id"].as_str().unwrap_or("").to_string()
}

struct SurfaceAct<'a> {
    desk: &'a SurfaceDesk<'a>,
    held: &'a VerifiedSet,
    account_disabled: bool,
    session: String,
    /// When the event happened, in seconds; 0 for not known.
    at: f64,
    why: String,
}

impl SurfaceAct<'_> {
    /// Something that began after the event is not what it was about.
    fn began_after(&self, seconds: f64) -> bool {
        self.at > 0.0 && seconds > 0.0 && seconds.floor() > self.at.floor()
    }

    /// The account was disabled and has been enabled since.
    fn enabled_again(&self, username: &str) -> Result<bool, StoreError> {
        Ok(self.account_disabled
            && !username.is_empty()
            && !self.desk.realm.is_disabled(username)?)
    }

    fn names(&self, who: &About) -> bool {
        let claims = Json::Object(self.held.claims().clone());
        is_about(self.desk.world, &claims, who)
    }

    fn end_sessions(&self) -> Result<usize, StoreError> {
        let surface = self.desk.surface;
        self.desk
            .realm
            .end_sessions(surface, &self.why, &mut |session| {
                if !self.session.is_empty() {
                    return Ok(session.derived_from == self.session);
                }
                Ok(!self.began_after(session.auth_time)
                    && self.names(&session.who)
                    && !self.enabled_again(&session.who.username)?)
            })
    }

    fn revoke_tokens(&self) -> Result<usize, StoreError> {
        let (keys, mails) = self.token_keys()?;
        if keys.is_empty() {
            return Ok(0);
        }
        let realm = self.desk.realm;
        let surface = self.desk.surface;
        realm.revoke_tokens(surface, &keys, &self.why, &mut |token| {
            if !self.session.is_empty() && token.session_id != self.session {
                return Ok(false);
            }
            if self.began_after((token.issued_at_ms / 1000.0).floor()) {
                return Ok(false);
            }
            let name = token.username.to_lowercase();
            let mail = mails.iter().find(|(one, _)| *one == name);
            let who = About {
                username: token.username.clone(),
                sub: token.sub.clone(),
                mail: mail.map(|(_, mail)| mail.clone()).unwrap_or_default(),
            };
            Ok(self.names(&who) && !self.enabled_again(&token.username)?)
        })
    }

    /// `tokenKeysNamed(entry)`: the keys the register of issued tokens
    /// files the people named under, and the mail each was found by.
    #[allow(clippy::type_complexity)] // two lists, used once
    fn token_keys(
        &self,
    ) -> Result<(Vec<String>, Vec<(String, String)>), StoreError> {
        let claims = Json::Object(self.held.claims().clone());
        let mut keys: Vec<String> = Vec::new();
        let mut mails = Vec::new();
        let mut add = |key: String| {
            if !keys.contains(&key) {
                keys.push(key);
            }
        };
        for value in received::names_in(&claims) {
            add(format!("s:{value}"));
            add(format!("u:{value}"));
            add(format!("u:{}", value.to_lowercase()));
            let Some((local, _)) = value.split_once('@') else {
                continue;
            };
            for name in self.desk.realm.people_by_mail(&value)? {
                add(format!("u:{name}"));
                mails.push((name.to_lowercase(), value.clone()));
            }
            if self.desk.world.settings.invents_claim_values() {
                add(format!("u:{local}"));
            }
        }
        // As Node, the last mail a name was found by.
        mails.reverse();
        Ok((keys, mails))
    }
}

// ---- announcements --------------------------------------------------------

fn keep_announcement(
    desk: &SurfaceDesk<'_>,
    entry: &Object,
    held: &VerifiedSet,
) -> Result<(), StoreError> {
    let all = held.events();
    let body = all.iter().find(|(uri, _)| uri == ANNOUNCEMENT);
    let Some((_, body)) = body else {
        return Ok(());
    };
    let for_this = items(body, "surfaces")
        .iter()
        .any(|one| one.as_str() == Some(desk.surface.id));
    if !for_this {
        return Ok(());
    }
    let at = date_ms(&field(entry, "at"))
        .unwrap_or_else(|| desk.world.clock.now_ms());
    let key = format!("{}|{}", desk.surface.id, held.jti());
    let row = as_object(json!({
        "surface": desk.surface.id,
        "jti": held.jti(),
        "atMs": at,
        "realm": desk.realm_id,
        "message": field(body, "message"),
    }));
    desk.realm.put_announcement(&key, row)
}

/// `announcementsFor(surfaceId, sinceMs)`: what a surface shows of the ones
/// after an instant, and the keys of those kept too long, which the caller
/// deletes. An expired one is never shown.
#[tracing::instrument(level = "debug", skip(world, rows))]
pub fn announcements_for(
    world: World<'_>,
    rows: &[(String, Object)],
    surface: &str,
    since_ms: f64,
) -> (Json, Vec<String>) {
    let now = world.clock.now_ms();
    let keep = world.number("ssf.announcementKeepS") * 1000.0;
    let mut stale = Vec::new();
    let mut found: Vec<(f64, &Object)> = Vec::new();
    for (key, row) in rows {
        let at = count(row, "atMs");
        if now as f64 - at > keep {
            stale.push(key.clone());
        } else if since_ms > 0.0
            && field(row, "surface") == surface
            && at > since_ms
        {
            found.push((at, row));
        }
    }
    found.sort_by(|a, b| a.0.total_cmp(&b.0));
    let shown: Vec<Json> = found
        .into_iter()
        .map(|(at, row)| {
            json!({ "id": row.get("jti"), "at": iso(at as i64),
                    "message": row.get("message") })
        })
        .collect();
    let answer = json!({
        "now": now,
        "everyMs": js::num(world.number("ssf.announcementPollMs")),
        "announcements": shown,
    });
    (answer, stale)
}
