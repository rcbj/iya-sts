// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! ACCESS RIGHTS AS A TOKEN READS THEM, AND THE FOUR CHECKS EVERY
//! STRUCTURED TOKEN FORMAT SHARES (`gnap/gnap_access.ts`; RFC 9635 section
//! 8, RFC 9767 section 2.1).
//!
//! One matcher for three token formats. A reference string is covered by
//! the identical string and nothing else; an object is the cross-product of
//! its fields, and every point of it must be covered by some granted
//! object. A field the GRANTED right does not carry is not restricted; one
//! it carries and the request does not is not asked about here.

use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;

use crate::js;
use crate::refusal::Refusal;

/// The four list-valued fields of an access right.
pub const ARRAY_DIMENSIONS: [&str; 4] =
    ["actions", "locations", "datatypes", "privileges"];
/// The flags a token may carry.
pub const TOKEN_FLAGS: [&str; 2] = ["bearer", "durable"];
/// The most points one required right is expanded to.
pub const MAX_POINTS: usize = 1024;
/// The longest actor chain a token carries.
pub const MAX_ACTOR_CHAIN: usize = 16;
/// The year 9999's last second.
const LAST_SECOND: f64 = 253_402_300_799.0;
const MAX_SAFE: f64 = 9_007_199_254_740_991.0;

type Object = Map<String, Json>;

fn filled(value: Option<&Json>) -> Option<&str> {
    value.and_then(Json::as_str).filter(|s| !s.is_empty())
}

/// `normalise(access)`: well-formed rights, each once.
#[tracing::instrument(level = "debug", skip_all)]
pub fn normalise(access: Option<&Json>) -> Result<Vec<Json>, Refusal> {
    let Some(rights) = access
        .and_then(Json::as_array)
        .filter(|list| !list.is_empty())
    else {
        return Err(Refusal::new(
            codes::STS_GNAP_0300,
            "access must be a non-empty array of access rights (RFC 9635 \
             section 8).",
        ));
    };
    for (i, right) in rights.iter().enumerate() {
        if let Some(reference) = right.as_str() {
            if reference.is_empty() {
                return Err(Refusal::new(
                    codes::STS_GNAP_0301,
                    format!(
                        "access element {i} is an empty reference string \
                         (RFC 9635 section 8.1)."
                    ),
                ));
            }
            continue;
        }
        if filled(right.get("type")).is_none() {
            return Err(Refusal::new(
                codes::STS_GNAP_0301,
                format!(
                    "access element {i} must be a reference string or an \
                     object with a non-empty string \"type\" (RFC 9635 \
                     section 8)."
                ),
            ));
        }
        for dim in ARRAY_DIMENSIONS {
            if right.get(dim).is_some_and(|v| js::string_list(v).is_none()) {
                return Err(Refusal::new(
                    codes::STS_GNAP_0302,
                    format!(
                        "\"{dim}\" in access element {i} must be an array \
                         of strings (RFC 9635 section 8)."
                    ),
                ));
            }
        }
        if right.get("identifier").is_some_and(|v| !v.is_string()) {
            return Err(Refusal::new(
                codes::STS_GNAP_0302,
                format!(
                    "\"identifier\" in access element {i} must be a string \
                     (RFC 9635 section 8)."
                ),
            ));
        }
    }
    Ok(dedupe(rights))
}

/// `dedupe(access)`: each right once, by its canonical form.
#[tracing::instrument(level = "debug", skip_all)]
pub fn dedupe(access: &[Json]) -> Vec<Json> {
    let mut seen = std::collections::HashSet::new();
    access
        .iter()
        .filter(|right| seen.insert(js::canonical(right)))
        .cloned()
        .collect()
}

/// `union(a, b)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn union(a: &[Json], b: &[Json]) -> Vec<Json> {
    dedupe(&[a, b].concat())
}

/// `intersect(granted, requested)`: the requested rights that are covered.
#[tracing::instrument(level = "debug", skip_all)]
pub fn intersect(granted: &[Json], requested: &[Json]) -> Vec<Json> {
    let kept: Vec<Json> = requested
        .iter()
        .filter(|one| covers(granted, std::slice::from_ref(one)))
        .cloned()
        .collect();
    dedupe(&kept)
}

// Asked once per point and granted right: no span.
fn object_covers(granted: &Object, point: &Object) -> bool {
    if granted.get("type") != point.get("type") {
        return false;
    }
    point.iter().all(|(key, wanted)| {
        let Some(allowed) = granted.get(key).filter(|_| key != "type") else {
            return true;
        };
        if ARRAY_DIMENSIONS.contains(&key.as_str()) {
            return match (allowed.as_array(), wanted.as_array()) {
                (Some(allowed), Some(wanted)) => {
                    wanted.iter().all(|v| allowed.contains(v))
                }
                _ => false,
            };
        }
        js::same(allowed, wanted)
    })
}

/// The points of a required right's cross-product, or `None` past
/// [`MAX_POINTS`].
fn points_of(required: &Object) -> Option<Vec<Object>> {
    let fixed: Object = required
        .iter()
        .filter(|(key, _)| !ARRAY_DIMENSIONS.contains(&key.as_str()))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    let mut points = vec![fixed];
    for dim in ARRAY_DIMENSIONS {
        let Some(values) = required
            .get(dim)
            .and_then(Json::as_array)
            .filter(|list| !list.is_empty())
        else {
            continue;
        };
        if points.len() * values.len() > MAX_POINTS {
            return None;
        }
        points = points
            .iter()
            .flat_map(|p| {
                values.iter().map(|v| {
                    let mut q = p.clone();
                    q.insert(dim.to_string(), json!([v]));
                    q
                })
            })
            .collect();
    }
    Some(points)
}

/// `accessCovers(granted, required)`: whether every point the request needs
/// is granted. Nothing required is covered.
#[tracing::instrument(level = "debug", skip_all)]
pub fn covers(granted: &[Json], required: &[Json]) -> bool {
    let objects: Vec<&Object> =
        granted.iter().filter_map(Json::as_object).collect();
    let some = |point: &Object| objects.iter().any(|g| object_covers(g, point));
    required.iter().all(|need| {
        if need.is_string() {
            return granted.contains(need);
        }
        let Some(need) =
            need.as_object().filter(|n| filled(n.get("type")).is_some())
        else {
            return false;
        };
        match points_of(need) {
            Some(points) => points.iter().all(some),
            // Too many points: one granted right has to cover it whole.
            None => {
                let mut whole = need.clone();
                whole.retain(|key, value| {
                    !(ARRAY_DIMENSIONS.contains(&key.as_str())
                        && value.as_array().is_some_and(Vec::is_empty))
                });
                some(&whole)
            }
        }
    })
}

/// `accessCovers()` of values that may not be lists.
#[tracing::instrument(level = "debug", skip_all)]
pub fn covers_value(granted: &Json, required: Option<&Json>) -> bool {
    match required {
        None | Some(Json::Null) => true,
        Some(Json::Array(needed)) if needed.is_empty() => true,
        Some(Json::Array(needed)) => {
            granted.as_array().is_some_and(|g| covers(g, needed))
        }
        Some(_) => false,
    }
}

/// The key a token is bound to (RFC 9767 section 2.1.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Confirmation {
    /// `jkt`: a JWK's RFC 7638 thumbprint.
    Jkt(String),
    /// `x5t#S256`: a certificate's SHA-256 thumbprint.
    X5t(String),
    /// `kid`: a key held by reference.
    Kid(String),
}

fn is_thumbprint(text: &str) -> bool {
    text.len() == 43
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl Confirmation {
    /// The member it is written as.
    // A hot path, read for every comparison: no span.
    pub fn member(&self) -> &'static str {
        match self {
            Confirmation::Jkt(_) => "jkt",
            Confirmation::X5t(_) => "x5t#S256",
            Confirmation::Kid(_) => "kid",
        }
    }

    /// Its value.
    // A hot path, as above: no span.
    pub fn value(&self) -> &str {
        match self {
            Confirmation::Jkt(v)
            | Confirmation::X5t(v)
            | Confirmation::Kid(v) => v,
        }
    }

    /// The `cnf` object.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn to_json(&self) -> Json {
        json!({ self.member(): self.value() })
    }

    /// `cnfToString(cnf)`.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn to_text(&self) -> String {
        let prefix = match self {
            Confirmation::X5t(_) => "x5t",
            other => other.member(),
        };
        format!("{prefix}:{}", self.value())
    }

    /// `cnfFromString(text)`.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn from_text(text: &str) -> Option<Confirmation> {
        let (kind, value) = text.split_once(':')?;
        // JavaScript's `.` stops at a line terminator.
        if value.is_empty() || value.contains(['\u{2028}', '\u{2029}']) {
            return None;
        }
        match kind {
            "kid" if !js::has_control(value) => {
                Some(Confirmation::Kid(value.to_string()))
            }
            "jkt" if is_thumbprint(value) => {
                Some(Confirmation::Jkt(value.to_string()))
            }
            "x5t" if is_thumbprint(value) => {
                Some(Confirmation::X5t(value.to_string()))
            }
            _ => None,
        }
    }

    /// The confirmation a stored or received `cnf` object names.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn from_json(cnf: &Json) -> Result<Confirmation, String> {
        let one = cnf.as_object().filter(|m| m.len() == 1).and_then(|m| {
            let (member, value) = m.iter().next()?;
            ["jkt", "x5t#S256", "kid"]
                .contains(&member.as_str())
                .then_some((member.as_str(), value.as_str().unwrap_or("")))
        });
        let Some((member, value)) = one else {
            return Err("\"cnf\" must be null or an object with exactly one \
                        of jkt, x5t#S256, kid"
                .to_string());
        };
        if member == "kid" {
            if value.is_empty() || js::has_control(value) {
                return Err(
                    "\"cnf.kid\" is not a valid key reference".to_string()
                );
            }
            return Ok(Confirmation::Kid(value.to_string()));
        }
        if !is_thumbprint(value) {
            return Err(format!(
                "\"cnf.{member}\" is not a valid SHA-256 thumbprint"
            ));
        }
        Ok(if member == "jkt" {
            Confirmation::Jkt(value.to_string())
        } else {
            Confirmation::X5t(value.to_string())
        })
    }
}

/// One link of an `act` chain (RFC 8693 section 4.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Actor {
    pub sub: String,
    pub iss: Option<String>,
}

fn plain(value: Option<&Json>) -> Option<&str> {
    filled(value).filter(|text| !js::has_control(text))
}

/// `actorChain(act)`: the chain, outermost first, or `None` when it is not
/// one.
#[tracing::instrument(level = "debug", skip_all)]
pub fn actor_chain(act: Option<&Json>) -> Option<Vec<Actor>> {
    let mut out = Vec::new();
    let mut level = act.filter(|v| !v.is_null());
    while let Some(one) = level {
        let map = one.as_object()?;
        if out.len() >= MAX_ACTOR_CHAIN
            || map
                .keys()
                .any(|k| !["sub", "iss", "act"].contains(&k.as_str()))
        {
            return None;
        }
        let iss = match map.get("iss") {
            None => None,
            iss => Some(plain(iss)?.to_string()),
        };
        out.push(Actor {
            sub: plain(map.get("sub"))?.to_string(),
            iss,
        });
        level = map.get("act").filter(|v| !v.is_null());
    }
    Some(out)
}

/// `nestActors(actors)`: the `act` claim of a chain, or `null`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn nest_actors(actors: &[Actor]) -> Json {
    actors.iter().rev().fold(Json::Null, |inner, actor| {
        let mut one = json!({ "sub": actor.sub });
        if let Some(iss) = &actor.iss {
            one["iss"] = json!(iss);
        }
        if !inner.is_null() {
            one["act"] = inner;
        }
        one
    })
}

fn seconds(value: Option<&Json>) -> Option<f64> {
    value
        .and_then(Json::as_f64)
        .filter(|n| n.fract() == 0.0 && (0.0..=MAX_SAFE).contains(n))
}

/// `validateModel(model)`: the token model every format mints from and
/// reads back to (RFC 9767 section 2.1), normalised.
#[tracing::instrument(level = "debug", skip_all)]
pub fn validate_model(model: &Json) -> Result<Json, Refusal> {
    let bad = |why: String| {
        Refusal::new(
            codes::STS_GNAP_0303,
            format!(
                "the token model is not valid: {why} (RFC 9767 section 2.1)."
            ),
        )
    };
    let no = |why: &str| Err(bad(why.to_string()));
    let Some(m) = model.as_object() else {
        return no("it is not an object");
    };
    // An absent member and a null one are the same in a token model.
    let given = |name: &str| m.get(name).filter(|v| !v.is_null());
    let Some(jti) = plain(m.get("jti")) else {
        return no("\"jti\" must be a non-empty string");
    };
    let Some(iss) =
        plain(m.get("iss")).filter(|iss| url::Url::parse(iss).is_ok())
    else {
        return no("\"iss\" must be an absolute URI");
    };
    let sub = given("sub");
    if sub.is_some() && plain(sub).is_none() {
        return no("\"sub\" must be a non-empty string or null");
    }
    let aud = match given("aud") {
        None => Vec::new(),
        Some(list) => match list
            .as_array()
            .and_then(|l| l.iter().map(|one| plain(Some(one))).collect())
        {
            Some(aud) => aud,
            None => return no("\"aud\" must be an array of non-empty strings"),
        },
    };
    let distinct = |list: &[&str]| {
        list.iter().enumerate().all(|(i, a)| !list[..i].contains(a))
    };
    if !distinct(&aud) {
        return no("\"aud\" must not repeat an entry");
    }
    let Some(instance) = plain(m.get("instanceId")) else {
        return no("\"instanceId\" must be a non-empty string");
    };
    let access = normalise(m.get("access"))?;
    let flags = match given("flags") {
        None => Some(Vec::new()),
        Some(list) => js::string_list(list),
    };
    let Some(flags) = flags.filter(|flags| {
        flags.iter().all(|f| TOKEN_FLAGS.contains(f)) && distinct(flags)
    }) else {
        return no(&format!(
            "\"flags\" must be an array of distinct known flags ({})",
            TOKEN_FLAGS.join(", ")
        ));
    };
    let cnf = given("cnf")
        .map(Confirmation::from_json)
        .transpose()
        .map_err(bad)?;
    if cnf.is_none() != flags.contains(&"bearer") {
        return no("the \"bearer\" flag and \"cnf\" disagree — a bearer \
                   token has no cnf and a bound token has no bearer flag");
    }
    let (Some(iat), Some(exp)) = (seconds(m.get("iat")), seconds(m.get("exp")))
    else {
        return no("\"iat\" and \"exp\" must be non-negative integer seconds");
    };
    let nbf = given("nbf");
    if nbf.is_some() && seconds(nbf).is_none() {
        return no("\"nbf\" must be integer seconds or null");
    }
    let nbf = seconds(nbf);
    if exp <= iat {
        return no("\"exp\" must be later than \"iat\"");
    }
    if nbf.is_some_and(|nbf| nbf >= exp) {
        return no("\"nbf\" must be earlier than \"exp\"");
    }
    if exp > LAST_SECOND {
        return no("\"exp\" is past the year 9999");
    }
    let label = given("label");
    if label.is_some() && plain(label).is_none() {
        return no("\"label\" must be a non-empty string or null");
    }
    let Some(actors) = actor_chain(m.get("act")) else {
        return no(&format!(
            "\"act\" must be null or a chain of {{ sub, iss?, act? }} at \
             most {MAX_ACTOR_CHAIN} deep, each sub (and iss) a non-empty \
             string"
        ));
    };
    let grant = given("grant");
    if grant.is_some() && plain(grant).is_none_or(|g| js::len(g) > 256) {
        return no("\"grant\" must be a non-empty string of at most 256 \
                   characters, or null");
    }
    Ok(json!({
        "jti": jti,
        "iss": iss,
        "sub": sub,
        "aud": aud,
        "instanceId": instance,
        "access": access,
        "flags": flags,
        "cnf": cnf.map(|c| c.to_json()),
        "iat": js::num(iat),
        "nbf": nbf.map(js::num),
        "exp": js::num(exp),
        "label": label,
        "act": nest_actors(&actors),
        "grant": grant,
    }))
}

/// `checkTime(exp, nbf, now)`.
#[tracing::instrument(level = "debug")]
pub fn check_time(exp: i64, nbf: Option<i64>, now: i64) -> Result<(), Refusal> {
    if now >= exp {
        return Err(Refusal::new(
            codes::STS_GNAP_0304,
            format!(
                "the access token expired at {exp} and it is now {now} (RFC \
                 9767 section 2.1.7)."
            ),
        ));
    }
    match nbf.filter(|nbf| now < *nbf) {
        Some(nbf) => Err(Refusal::new(
            codes::STS_GNAP_0305,
            format!(
                "the access token is not valid before {nbf} and it is now \
                 {now} (RFC 9767 section 2.1.7)."
            ),
        )),
        None => Ok(()),
    }
}

/// `checkAudience(audienceLists, audience)`: every list that names anybody
/// has to name this resource server. `None` does not ask.
#[tracing::instrument(level = "debug", skip(lists))]
pub fn check_audience(
    lists: &[Vec<String>],
    audience: Option<&str>,
) -> Result<(), Refusal> {
    let Some(audience) = audience else {
        return Ok(());
    };
    let holds = |list: &Vec<String>| {
        list.is_empty() || list.iter().any(|one| one == audience)
    };
    if lists.iter().all(holds) {
        return Ok(());
    }
    Err(elsewhere(audience))
}

fn elsewhere(audience: &str) -> Refusal {
    Refusal::new(
        codes::STS_GNAP_0306,
        format!(
            "the access token is not intended for \"{audience}\" (RFC 9767 \
             section 2.1.3)."
        ),
    )
}

/// A model's own audience. One that is there and cannot be read names
/// nobody, which is not the same as naming anybody.
fn check_own_audience(
    aud: &Json,
    audience: Option<&str>,
) -> Result<(), Refusal> {
    let named: Vec<String> = aud
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Json::as_str)
        .map(str::to_string)
        .collect();
    let anybody = aud.is_null() || aud.as_array().is_some_and(Vec::is_empty);
    match audience {
        Some(asked) if named.is_empty() && !anybody => Err(elsewhere(asked)),
        _ => check_audience(&[named], audience),
    }
}

/// `checkBinding(cnf, presentedKey)`: a bound token is presented with its
/// key.
#[tracing::instrument(level = "debug", skip_all)]
pub fn check_binding(
    cnf: Option<&Confirmation>,
    presented: Option<&Confirmation>,
) -> Result<(), Refusal> {
    match cnf {
        None => Ok(()),
        Some(bound) if presented == Some(bound) => Ok(()),
        Some(bound) => Err(Refusal::new(
            codes::STS_GNAP_0307,
            format!(
                "the access token is bound to a key ({}) and was not \
                 presented with that key (RFC 9767 section 2.1.4, RFC 9635 \
                 section 7.2).",
                bound.member()
            ),
        )),
    }
}

/// `checkAccess(accessLists, requiredAccess)`: every list, the token's own
/// and each attenuation's, covers what the request needs.
#[tracing::instrument(level = "debug", skip_all)]
pub fn check_access(
    lists: &[Json],
    required: Option<&Json>,
) -> Result<(), Refusal> {
    if required.is_none_or(Json::is_null) {
        return Ok(());
    }
    match lists.iter().position(|list| !covers_value(list, required)) {
        None => Ok(()),
        Some(i) => Err(Refusal::new(
            codes::STS_GNAP_0308,
            format!(
                "the access token does not grant the access this request \
                 needs{} (RFC 9635 section 8).",
                if i > 0 {
                    " (an attenuation narrowed it)"
                } else {
                    ""
                }
            ),
        )),
    }
}

/// What a token is presented with, for [`check_presentation`].
#[derive(Debug, Clone, Default)]
pub struct Presentation {
    /// Now, in seconds.
    pub now: i64,
    /// The resource server it is presented to, when that is asked.
    pub audience: Option<String>,
    /// The key the request PROVED.
    pub key: Option<Confirmation>,
    pub required_access: Option<Json>,
}

/// What a token's attenuations left of it; `None` is the token's own.
#[derive(Debug, Clone, Default)]
pub struct Narrowed {
    pub exp: Option<i64>,
    pub nbf: Option<i64>,
    pub audience: Option<Vec<Vec<String>>>,
    pub access: Option<Vec<Json>>,
}

/// `checkPresentation(model, context, lists)`: time, audience, binding and
/// access, in that order. A binding this module cannot read is refused.
#[tracing::instrument(level = "debug", skip_all)]
pub fn check_presentation(
    model: &Json,
    with: &Presentation,
    narrowed: &Narrowed,
) -> Result<(), Refusal> {
    let own = |name: &str| model[name].as_f64().map(|n| n as i64);
    // A model with no readable expiry has expired.
    let exp = narrowed.exp.or_else(|| own("exp")).unwrap_or(0);
    check_time(exp, narrowed.nbf.or_else(|| own("nbf")), with.now)?;
    match &narrowed.audience {
        Some(lists) => check_audience(lists, with.audience.as_deref())?,
        None => check_own_audience(&model["aud"], with.audience.as_deref())?,
    }
    let cnf = match &model["cnf"] {
        Json::Null => None,
        cnf => Some(
            Confirmation::from_json(cnf)
                .map_err(|why| Refusal::new(codes::STS_GNAP_0303, why))?,
        ),
    };
    check_binding(cnf.as_ref(), with.key.as_ref())?;
    match &narrowed.access {
        Some(lists) => check_access(lists, with.required_access.as_ref()),
        None => check_access(
            std::slice::from_ref(&model["access"]),
            with.required_access.as_ref(),
        ),
    }
}
