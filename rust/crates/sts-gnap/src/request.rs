// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A GNAP DOCUMENT ASKS (`gnap/gnap_request.ts`): the envelope, then
//! the walk that refuses each member with the GNAP error the specification
//! names and answers one normalised object.
//!
//! Five documents arrive — a grant request (RFC 9635 section 2), a
//! continuation (5.1), a modification (5.3), a rotation (6.1.1) and the
//! resource server's two (RFC 9767 sections 3.3 and 3.4) — and each passes
//! three checks: the bound on depth and members, its JSON Schema
//! ([`crate::schemas`]), and the walk here. Policy is elsewhere.
//!
//! The answers are the JSON the grant record keeps, member for member.

use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};

use crate::refusal::Refusal;
use crate::{js, model, schemas};

/// What a document asks, or why it is refused.
pub type Parsed = Result<Json, Refusal>;

/// `HASH_METHODS`: the RFC 6920 names an interaction finish may ask for,
/// the digest's own name and how many bits of it are kept.
pub const HASH_METHODS: [(&str, &str, usize); 14] = [
    ("sha-256", "sha256", 256),
    ("sha-256-128", "sha256", 128),
    ("sha-256-120", "sha256", 120),
    ("sha-256-96", "sha256", 96),
    ("sha-256-64", "sha256", 64),
    ("sha-256-32", "sha256", 32),
    ("sha-384", "sha384", 384),
    ("sha-512", "sha512", 512),
    ("sha3-224", "sha3-224", 224),
    ("sha3-256", "sha3-256", 256),
    ("sha3-384", "sha3-384", 384),
    ("sha3-512", "sha3-512", 512),
    ("blake2s-256", "blake2s256", 256),
    ("blake2b-512", "blake2b512", 512),
];

/// The names JavaScript finds on every object, which a document may not
/// set.
const POLLUTING: [&str; 3] = ["__proto__", "constructor", "prototype"];
const MAX_DEPTH: usize = 12;
const MAX_KEYS: usize = 2000;

type Object = Map<String, Json>;

fn refuse<T>(code: ErrorCode, why: impl Into<String>) -> Result<T, Refusal> {
    Err(Refusal::new(code, why))
}

/// `typeof value === 'string' && value`.
fn filled(value: Option<&Json>) -> Option<&str> {
    value.and_then(Json::as_str).filter(|s| !s.is_empty())
}

/// `value || null`.
fn or_null(value: Option<&Json>) -> Json {
    value
        .filter(|v| js::truthy(v))
        .cloned()
        .unwrap_or(Json::Null)
}

fn is_data_image(value: &str) -> bool {
    // /^data:image\/[a-z0-9.+-]+;base64,/i
    let lower = value.to_ascii_lowercase();
    lower
        .strip_prefix("data:image/")
        .and_then(|rest| rest.split_once(";base64,"))
        .is_some_and(|(kind, _)| {
            !kind.is_empty()
                && kind
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".+-".contains(&b))
        })
}

fn absolute_uri_problem(
    value: Option<&Json>,
    name: &str,
    allow_data: bool,
) -> Option<String> {
    let Some(text) = filled(value) else {
        return Some(format!("\"{name}\" must be a non-empty string"));
    };
    if allow_data && is_data_image(text) {
        return None;
    }
    if url::Url::parse(text).is_err() {
        return Some(format!("\"{name}\" must be an absolute URI"));
    }
    if text.contains('#') {
        return Some(format!("\"{name}\" must not carry a fragment"));
    }
    None
}

/// `checkAccess(access, where)`: the rights a request names, well formed
/// (RFC 9635 section 8).
#[tracing::instrument(level = "debug", skip(access))]
pub fn check_access(access: Option<&Json>, at: &str) -> Result<(), Refusal> {
    let Some(rights) = access.and_then(Json::as_array) else {
        return refuse(
            codes::STS_GNAP_0020,
            format!(
                "\"{at}\" must be an array of access rights (RFC 9635 \
                 section 8)."
            ),
        );
    };
    for (i, right) in rights.iter().enumerate() {
        if let Some(reference) = right.as_str() {
            if reference.is_empty() {
                return refuse(
                    codes::STS_GNAP_0021,
                    format!("an access reference in \"{at}\" is empty."),
                );
            }
            continue;
        }
        if !right.is_object() || filled(right.get("type")).is_none() {
            return refuse(
                codes::STS_GNAP_0022,
                format!(
                    "element {i} of \"{at}\" must be a reference string or \
                     an object with a string \"type\" (RFC 9635 section 8)."
                ),
            );
        }
        for name in crate::access::ARRAY_DIMENSIONS {
            if right
                .get(name)
                .is_some_and(|v| js::string_list(v).is_none())
            {
                return refuse(
                    codes::STS_GNAP_0023,
                    format!(
                        "\"{name}\" in element {i} of \"{at}\" must be an \
                         array of strings."
                    ),
                );
            }
        }
        if right.get("identifier").is_some_and(|v| !v.is_string()) {
            return refuse(
                codes::STS_GNAP_0023,
                format!(
                    "\"identifier\" in element {i} of \"{at}\" must be a \
                     string."
                ),
            );
        }
    }
    Ok(())
}

fn check_token_request(one: &Json, index: usize, multiple: bool) -> Parsed {
    let at = if multiple {
        format!("access_token[{index}]")
    } else {
        "access_token".to_string()
    };
    if !one.is_object() {
        return refuse(
            codes::STS_GNAP_0024,
            format!("\"{at}\" must be an object (RFC 9635 section 2.1.1)."),
        );
    }
    check_access(one.get("access"), &format!("{at}.access"))?;
    let label = one.get("label");
    if label.is_some() && filled(label).is_none() {
        return refuse(
            codes::STS_GNAP_0025,
            format!("\"{at}.label\" must be a non-empty string."),
        );
    }
    if multiple && label.is_none() {
        return refuse(
            codes::STS_GNAP_0026,
            "every access token in a request for multiple tokens must carry \
             a label (RFC 9635 section 2.1.2).",
        );
    }
    let flag = |code, why: String| {
        Err(Refusal::new(code, why).answered("invalid_flag"))
    };
    let flags = match one.get("flags") {
        None => Vec::new(),
        Some(list) => match js::string_list(list) {
            Some(flags) => flags,
            None => {
                return flag(
                    codes::STS_GNAP_0027,
                    format!("\"{at}.flags\" must be an array of strings."),
                )
            }
        },
    };
    for (i, name) in flags.iter().enumerate() {
        if flags[..i].contains(name) {
            return flag(
                codes::STS_GNAP_0028,
                format!(
                    "the flag \"{name}\" appears more than once (RFC 9635 \
                     section 2.1.1 requires invalid_flag)."
                ),
            );
        }
        if model::registry_values("response-only-flags").contains(name) {
            return flag(
                codes::STS_GNAP_0029,
                format!(
                    "the flag \"{name}\" is a response flag and cannot be \
                     requested (RFC 9635 section 10.4)."
                ),
            );
        }
        if !model::registry_values("request-flags").contains(name) {
            return flag(
                codes::STS_GNAP_0030,
                format!(
                    "the flag \"{name}\" is not one this authorization \
                     server understands."
                ),
            );
        }
    }
    Ok(json!({
        "label": label,
        "access": one["access"],
        "bearer": flags.contains(&"bearer"),
    }))
}

/// The `access_token` member: `(tokens, multiple)`.
fn check_access_token(value: &Json) -> Result<(Json, bool), Refusal> {
    let Some(all) = value.as_array() else {
        let one = check_token_request(value, 0, false)?;
        return Ok((json!([one]), false));
    };
    if all.is_empty() {
        return refuse(
            codes::STS_GNAP_0031,
            "\"access_token\" must not be an empty array.",
        );
    }
    let mut tokens: Vec<Json> = Vec::new();
    for (i, asked) in all.iter().enumerate() {
        let one = check_token_request(asked, i, true)?;
        if tokens.iter().any(|t| t["label"] == one["label"]) {
            return refuse(
                codes::STS_GNAP_0032,
                format!(
                    "the label \"{}\" is used by more than one requested \
                     access token (RFC 9635 section 2.1.2).",
                    js::string(&one["label"])
                ),
            );
        }
        tokens.push(one);
    }
    Ok((Json::Array(tokens), true))
}

fn is_e164(text: &str) -> bool {
    // /^\+[1-9][0-9]{1,14}$/
    text.strip_prefix('+').is_some_and(|digits| {
        (2..=15).contains(&digits.len())
            && !digits.starts_with('0')
            && digits.bytes().all(|b| b.is_ascii_digit())
    })
}

/// `checkSubId(subject, where, nested)`: one Subject Identifier (RFC 9493).
#[tracing::instrument(level = "debug", skip(subject))]
pub fn check_sub_id(
    subject: &Json,
    at: &str,
    nested: bool,
) -> Result<(), Refusal> {
    let code = codes::STS_GNAP_0036;
    let (Some(map), Some(format)) =
        (subject.as_object(), subject["format"].as_str())
    else {
        return refuse(
            codes::STS_GNAP_0033,
            format!(
                "\"{at}\" must be a Subject Identifier object with a \
                 \"format\" (RFC 9493)."
            ),
        );
    };
    let Some(members) = model::registry("sub-id-formats")
        .get(format)
        .and_then(js::string_list)
    else {
        return refuse(
            codes::STS_GNAP_0034,
            format!(
                "\"{at}\" uses the Subject Identifier format \"{format}\", \
                 which is not in RFC 9493 ({}).",
                model::registry_values("sub-id-formats").join(", ")
            ),
        );
    };
    if let Some(extra) = js::keys(map)
        .into_iter()
        .find(|name| *name != "format" && !members.contains(name))
    {
        return refuse(
            code,
            format!(
                "a \"{format}\" Subject Identifier carries \"{extra}\", \
                 which its format does not describe (RFC 9493 section 3)."
            ),
        );
    }
    if format == "aliases" {
        if nested {
            return refuse(
                codes::STS_GNAP_0035,
                "an \"aliases\" identifier must not contain another \
                 \"aliases\" identifier (RFC 9493 section 3.2.8).",
            );
        }
        let Some(inner) = subject["identifiers"]
            .as_array()
            .filter(|list| !list.is_empty())
        else {
            return refuse(
                code,
                format!("\"{at}.identifiers\" must be a non-empty array."),
            );
        };
        for (i, one) in inner.iter().enumerate() {
            check_sub_id(one, &format!("{at}.identifiers[{i}]"), true)?;
        }
        return Ok(());
    }
    for name in members {
        if filled(map.get(name)).is_none() {
            return refuse(
                code,
                format!(
                    "a \"{format}\" Subject Identifier must carry a string \
                     \"{name}\" (RFC 9493)."
                ),
            );
        }
    }
    let text = |name: &str| subject[name].as_str().unwrap_or("");
    if format == "account" && !text("uri").starts_with("acct:") {
        return refuse(
            code,
            "an \"account\" Subject Identifier's uri must use the acct \
             scheme (RFC 9493 section 3.2.1).",
        );
    }
    if format == "phone_number" && !is_e164(text("phone_number")) {
        return refuse(
            code,
            "a \"phone_number\" Subject Identifier must be E.164 (RFC 9493 \
             section 3.2.5).",
        );
    }
    Ok(())
}

fn check_sub_ids(value: &Json, at: &str) -> Parsed {
    let Some(all) = value.as_array() else {
        return refuse(
            codes::STS_GNAP_0037,
            format!("\"{at}\" must be an array of Subject Identifiers."),
        );
    };
    for (i, one) in all.iter().enumerate() {
        check_sub_id(one, &format!("{at}[{i}]"), false)?;
    }
    Ok(value.clone())
}

fn check_subject(value: &Json) -> Parsed {
    let code = codes::STS_GNAP_0038;
    if !value.is_object() {
        return refuse(
            code,
            "\"subject\" must be an object (RFC 9635 section 2.2).",
        );
    }
    let formats = |name: &str| match value.get(name) {
        None => Ok(json!([])),
        Some(list) if js::string_list(list).is_some() => Ok(list.clone()),
        Some(_) => refuse(
            code,
            format!("\"subject.{name}\" must be an array of strings."),
        ),
    };
    let sub_id_formats = formats("sub_id_formats")?;
    let assertion_formats = formats("assertion_formats")?;
    let sub_ids = match value.get("sub_ids") {
        None => Json::Null,
        Some(ids) => check_sub_ids(ids, "subject.sub_ids")?,
    };
    Ok(json!({
        "subIdFormats": sub_id_formats,
        "assertionFormats": assertion_formats,
        "subIds": sub_ids,
    }))
}

fn check_client(value: Option<&Json>) -> Parsed {
    let client = |code, why: &str| {
        Err(Refusal::new(code, why).answered("invalid_client"))
    };
    if let Some(reference) = value.and_then(Json::as_str) {
        if reference.is_empty() {
            return client(
                codes::STS_GNAP_0039,
                "\"client\" must not be an empty string.",
            );
        }
        return Ok(json!({
            "reference": reference,
            "key": null,
            "classId": null,
            "display": null,
        }));
    }
    let Some(value) = value.filter(|v| v.is_object()) else {
        return client(
            codes::STS_GNAP_0039,
            "\"client\" is REQUIRED: an object or an instance identifier \
             (RFC 9635 section 2.3).",
        );
    };
    if value["key"].is_null() {
        return client(
            codes::STS_GNAP_0040,
            "\"client.key\" is REQUIRED (RFC 9635 section 2.3).",
        );
    }
    let class_id = value.get("class_id");
    if class_id.is_some_and(|v| !v.is_string()) {
        return refuse(
            codes::STS_GNAP_0041,
            "\"client.class_id\" must be a string.",
        );
    }
    let display = match value.get("display") {
        None => Json::Null,
        Some(display) => {
            if !display.is_object() {
                return refuse(
                    codes::STS_GNAP_0041,
                    "\"client.display\" must be an object.",
                );
            }
            if display.get("name").is_some_and(|v| !v.is_string()) {
                return refuse(
                    codes::STS_GNAP_0041,
                    "\"client.display.name\" must be a string.",
                );
            }
            let problem = |name: &str, data: bool| {
                display.get(name).and_then(|uri| {
                    absolute_uri_problem(
                        Some(uri),
                        &format!("client.display.{name}"),
                        data,
                    )
                })
            };
            if let Some(why) =
                problem("uri", false).or_else(|| problem("logo_uri", true))
            {
                return refuse(
                    codes::STS_GNAP_0041,
                    format!("{why} (RFC 9635 section 2.3.2)."),
                );
            }
            json!({
                "name": or_null(display.get("name")),
                "uri": or_null(display.get("uri")),
                "logoUri": or_null(display.get("logo_uri")),
            })
        }
    };
    Ok(json!({
        "reference": null,
        "key": value["key"],
        "classId": class_id,
        "display": display,
    }))
}

fn check_user(value: &Json) -> Parsed {
    if let Some(reference) = value.as_str() {
        if reference.is_empty() {
            return Err(Refusal::new(
                codes::STS_GNAP_0042,
                "\"user\" must not be an empty string.",
            )
            .answered("unknown_user"));
        }
        return Ok(json!({
            "reference": reference, "subIds": null, "assertions": null,
        }));
    }
    if !value.is_object() {
        return refuse(
            codes::STS_GNAP_0042,
            "\"user\" must be an object or a reference string (RFC 9635 \
             section 2.4).",
        );
    }
    let sub_ids = match value.get("sub_ids") {
        None => Json::Null,
        Some(ids) => check_sub_ids(ids, "user.sub_ids")?,
    };
    let assertions = value.get("assertions");
    let formed = |list: &Json| {
        list.as_array().is_some_and(|all| {
            all.iter().all(|one| {
                one["format"].is_string() && one["value"].is_string()
            })
        })
    };
    if assertions.is_some_and(|list| !formed(list)) {
        return refuse(
            codes::STS_GNAP_0043,
            "\"user.assertions\" must be an array of objects with string \
             \"format\" and \"value\" (RFC 9635 sections 2.4 and 3.4).",
        );
    }
    Ok(json!({
        "reference": null, "subIds": sub_ids, "assertions": assertions,
    }))
}

/// `interactAcrDemand(value)` (#738): the levels a request asks for, and
/// what `phr` and `phrh` alone among them mean.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcrDemand {
    pub tokens: Vec<String>,
    /// Every level is `phr` or `phrh`: a phishing-resistant key.
    pub eap: bool,
    /// The sign-in has to be with a key.
    pub force_key: bool,
    /// `phrh` when nothing but a hardware-protected key will do.
    pub phishing_class: &'static str,
}

/// See [`AcrDemand`].
#[tracing::instrument(level = "debug", skip(value))]
pub fn interact_acr_demand(value: Option<&Json>) -> AcrDemand {
    let raw: Vec<String> = match value {
        None | Some(Json::Null) => Vec::new(),
        Some(Json::Array(list)) => list
            .iter()
            .map(|one| match one {
                Json::Null => String::new(),
                other => js::string(other),
            })
            .collect(),
        Some(other) => vec![js::string(other)],
    };
    // JavaScript's white space, and a comma.
    let apart = |c: char| {
        c == ',' || c == '\u{feff}' || (c.is_whitespace() && c != '\u{85}')
    };
    let tokens: Vec<String> = raw
        .iter()
        .flat_map(|text| text.split(apart))
        .filter(|part| !part.is_empty())
        .map(str::to_string)
        .collect();
    let all = |names: &[&str]| {
        !tokens.is_empty() && tokens.iter().all(|t| names.contains(&t.as_str()))
    };
    let eap = all(&["phr", "phrh"]);
    AcrDemand {
        eap,
        force_key: eap,
        phishing_class: if all(&["phrh"]) { "phrh" } else { "" },
        tokens,
    }
}

fn check_finish(value: Option<&Json>) -> Parsed {
    let Some(f) = value else {
        return Ok(Json::Null);
    };
    let Some(method) = filled(f.get("method")).filter(|_| f.is_object()) else {
        return refuse(
            codes::STS_GNAP_0047,
            "\"interact.finish.method\" is REQUIRED (RFC 9635 section \
             2.5.2).",
        );
    };
    let Some(nonce) = filled(f.get("nonce"))
        .filter(|n| n.bytes().all(|b| (0x21..=0x7e).contains(&b)))
    else {
        return refuse(
            codes::STS_GNAP_0048,
            "\"interact.finish.nonce\" is REQUIRED and must be an ASCII \
             string (RFC 9635 section 2.5.2).",
        );
    };
    if method == "redirect" || method == "push" {
        if let Some(problem) =
            absolute_uri_problem(f.get("uri"), "interact.finish.uri", false)
        {
            return refuse(
                codes::STS_GNAP_0049,
                format!("{problem} (RFC 9635 section 2.5.2)."),
            );
        }
    }
    let asked = f.get("hash_method");
    let hash_method = match asked {
        None => Some("sha-256"),
        Some(name) => name
            .as_str()
            .filter(|name| HASH_METHODS.iter().any(|m| m.0 == *name)),
    };
    let Some(hash_method) = hash_method else {
        return refuse(
            codes::STS_GNAP_0050,
            format!(
                "the hash_method \"{}\" is not one this authorization \
                 server computes ({}).",
                js::string_of(asked),
                HASH_METHODS.map(|m| m.0).join(", ")
            ),
        );
    };
    Ok(json!({
        "method": method,
        "uri": f.get("uri").filter(|u| u.is_string()),
        "nonce": nonce,
        "hashMethod": hash_method,
    }))
}

fn check_interact(value: &Json) -> Parsed {
    if !value.is_object() {
        return refuse(
            codes::STS_GNAP_0044,
            "\"interact\" must be an object (RFC 9635 section 2.5).",
        );
    }
    let Some(modes) = value["start"].as_array() else {
        return refuse(
            codes::STS_GNAP_0045,
            "\"interact.start\" is REQUIRED and must be an array (RFC 9635 \
             section 2.5).",
        );
    };
    let mut start: Vec<&str> = Vec::new();
    for (i, one) in modes.iter().enumerate() {
        let mode = one.as_str().or_else(|| one["mode"].as_str());
        let Some(mode) = mode.filter(|m| !m.is_empty()) else {
            return refuse(
                codes::STS_GNAP_0046,
                format!(
                    "element {i} of \"interact.start\" must be a mode name \
                     or an object with a \"mode\" (RFC 9635 section 2.5.1)."
                ),
            );
        };
        if !start.contains(&mode) {
            start.push(mode);
        }
    }
    let finish = check_finish(value.get("finish"))?;
    let locales = match value.get("hints") {
        None => json!([]),
        Some(hints) => {
            let locales = hints.get("ui_locales");
            if !hints.is_object()
                || locales.is_some_and(|l| js::string_list(l).is_none())
            {
                return refuse(
                    codes::STS_GNAP_0051,
                    "\"interact.hints\" must be an object whose \
                     \"ui_locales\" is an array of strings (RFC 9635 \
                     section 2.5.3).",
                );
            }
            locales.cloned().unwrap_or_else(|| json!([]))
        }
    };
    let mut out = json!({
        "start": start,
        "finish": finish,
        "hints": { "uiLocales": locales },
    });
    if let Some(acr) = value.get("acr") {
        out["acr"] = json!(interact_acr_demand(Some(acr)).tokens);
    }
    Ok(out)
}

/// `validation.checkDocument()`: how deep and how large a document may be,
/// and the names it may not use.
fn check_document(body: &Json, at: &str) -> Result<(), String> {
    fn walk(
        node: &Json,
        depth: usize,
        path: &str,
        keys: &mut usize,
        at: &str,
    ) -> Result<(), String> {
        if depth > MAX_DEPTH {
            return Err(format!(
                "the {at} is nested more than {MAX_DEPTH} levels deep. \
                 Nothing this service accepts is, and what reads it next \
                 would recurse as far as the document says."
            ));
        }
        if let Some(items) = node.as_array() {
            for one in items {
                walk(one, depth + 1, path, keys, at)?;
            }
        }
        let Some(map) = node.as_object() else {
            return Ok(());
        };
        for name in js::keys(map) {
            *keys += 1;
            if *keys > MAX_KEYS {
                return Err(format!(
                    "the {at} carries more than {MAX_KEYS} members."
                ));
            }
            if POLLUTING.contains(&name) {
                let under = if path.is_empty() {
                    String::new()
                } else {
                    format!(" under \"{path}\"")
                };
                return Err(format!(
                    "the {at} carries a member named \"{name}\"{under}. It \
                     is a property of every object in javascript, and a \
                     document that sets it is not describing anything this \
                     service offers."
                ));
            }
            let deeper = if path.is_empty() {
                name.to_string()
            } else {
                format!("{path}.{name}")
            };
            walk(&map[name], depth + 1, &deeper, keys, at)?;
        }
        Ok(())
    }
    walk(body, 0, "", &mut 0, at)
}

fn envelope<'a>(
    body: &'a Json,
    at: &str,
    schema: &str,
) -> Result<&'a Object, Refusal> {
    let Some(map) = body.as_object() else {
        return refuse(
            codes::STS_GNAP_0052,
            format!("the {at} must be a JSON object."),
        );
    };
    check_document(body, at)
        .map_err(|why| Refusal::new(codes::STS_GNAP_0053, why))?;
    schemas::validate(schema, body).map_err(|detail| {
        Refusal::new(
            codes::STS_GNAP_0061,
            format!("the {at} does not match its schema: {detail}."),
        )
    })?;
    Ok(map)
}

/// `parseGrantRequest(body)` (RFC 9635 section 2).
#[tracing::instrument(level = "debug", skip_all)]
pub fn grant_request(body: &Json) -> Parsed {
    let map = envelope(body, "grant request", "grantRequest")?;
    if map.contains_key("interact_ref") {
        return refuse(
            codes::STS_GNAP_0054,
            "\"interact_ref\" is only sent to a continuation URI (RFC 9635 \
             section 5.1).",
        );
    }
    if !map.contains_key("access_token") && !map.contains_key("subject") {
        return refuse(
            codes::STS_GNAP_0055,
            "a grant request must ask for something: \"access_token\" \
             (section 2.1), \"subject\" (section 2.2), or both.",
        );
    }
    let (tokens, multiple) = match map.get("access_token") {
        None => (json!([]), false),
        Some(asked) => check_access_token(asked)?,
    };
    let subject = map.get("subject").map(check_subject).transpose()?;
    let client = check_client(map.get("client"))?;
    let user = map.get("user").map(check_user).transpose()?;
    let interact = map.get("interact").map(check_interact).transpose()?;
    let existing = map.get("existing_access_token");
    if existing.is_some() && filled(existing).is_none() {
        return refuse(
            codes::STS_GNAP_0056,
            "\"existing_access_token\" must be a non-empty string (RFC 9767 \
             section 4).",
        );
    }
    Ok(json!({
        "tokens": tokens,
        "multiple": multiple,
        "subject": subject,
        "client": client,
        "user": user,
        "interact": interact,
        "existingAccessToken": existing,
    }))
}

/// `parseContinuation(body, hadContent)` (section 5.1): the interaction
/// reference it carries, if any. `None` is a request with no content.
#[tracing::instrument(level = "debug", skip_all)]
pub fn continuation(body: Option<&Json>) -> Result<Option<String>, Refusal> {
    let Some(body) = body else {
        return Ok(None);
    };
    let map = envelope(body, "continuation request", "continuation")?;
    let unexpected: Vec<&str> = js::keys(map)
        .into_iter()
        .filter(|name| *name != "interact_ref")
        .collect();
    if !unexpected.is_empty() {
        return refuse(
            codes::STS_GNAP_0057,
            format!(
                "a continuation POST carries only \"interact_ref\"; \"{}\" \
                 belong to a PATCH (RFC 9635 section 5.3).",
                unexpected.join("\", \"")
            ),
        );
    }
    let Some(reference) = map.get("interact_ref") else {
        return Ok(None);
    };
    match filled(Some(reference)).filter(|text| {
        text.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._~-".contains(&b))
    }) {
        Some(text) => Ok(Some(text.to_string())),
        None => Err(Refusal::new(
            codes::STS_GNAP_0058,
            "\"interact_ref\" must be a string of unreserved characters \
             (RFC 9635 section 4.2).",
        )
        .answered("invalid_interaction")),
    }
}

/// `parseModification(body)` (section 5.3).
#[tracing::instrument(level = "debug", skip_all)]
pub fn modification(body: &Json) -> Parsed {
    let map = envelope(body, "modification request", "modification")?;
    for name in ["client", "interact_ref"] {
        if map.contains_key(name) {
            return refuse(
                codes::STS_GNAP_0059,
                format!(
                    "a modification MUST NOT include \"{name}\" (RFC 9635 \
                     section 5.3)."
                ),
            );
        }
    }
    let (tokens, multiple) = match map.get("access_token") {
        None => (Json::Null, false),
        Some(asked) => check_access_token(asked)?,
    };
    let subject = map.get("subject").map(check_subject).transpose()?;
    let user = map.get("user").map(check_user).transpose()?;
    let interact = map.get("interact").map(check_interact).transpose()?;
    Ok(json!({
        "tokens": tokens,
        "multiple": multiple,
        "subject": subject,
        "user": user,
        "interact": interact,
    }))
}

/// `parseRotation(body, hadContent)` (sections 6.1 and 6.1.1): the new key,
/// where one is sent.
#[tracing::instrument(level = "debug", skip_all)]
pub fn rotation(body: Option<&Json>) -> Result<Option<Json>, Refusal> {
    let Some(body) = body else {
        return Ok(None);
    };
    let map = envelope(body, "rotation request", "rotation")
        .map_err(|r| r.answered("invalid_rotation"))?;
    match map.get("key").filter(|_| map.len() == 1) {
        Some(key) => Ok(Some(key.clone())),
        None => Err(Refusal::new(
            codes::STS_GNAP_0060,
            "a rotation request carries no content, or only \"key\" (RFC \
             9635 sections 6.1 and 6.1.1).",
        )
        .answered("invalid_rotation")),
    }
}

fn check_resource_server(value: Option<&Json>) -> Parsed {
    if let Some(reference) = filled(value) {
        return Ok(json!({ "reference": reference, "key": null }));
    }
    if let Some(key) = value.and_then(|v| v.get("key")) {
        return Ok(json!({ "reference": null, "key": key }));
    }
    Err(Refusal::new(
        codes::STS_GNAP_0500,
        "\"resource_server\" is REQUIRED: an object with a \"key\" or an \
         instance identifier (RFC 9767 section 3.2).",
    )
    .answered("invalid_resource_server"))
}

/// `parseIntrospection(body)` (RFC 9767 section 3.3).
#[tracing::instrument(level = "debug", skip_all)]
pub fn introspection(body: &Json) -> Parsed {
    let map = envelope(body, "introspection request", "introspection")?;
    let Some(token) = filled(map.get("access_token")) else {
        return refuse(
            codes::STS_GNAP_0501,
            "\"access_token\" is REQUIRED (RFC 9767 section 3.3).",
        );
    };
    let proof = map.get("proof");
    if proof.is_some() && filled(proof).is_none() {
        return refuse(
            codes::STS_GNAP_0501,
            "\"proof\" must be a key proofing method name (RFC 9767 section \
             3.3).",
        );
    }
    let server = check_resource_server(map.get("resource_server"))?;
    let access = map.get("access");
    if access.is_some() {
        check_access(access, "access")?;
    }
    Ok(json!({
        "accessToken": token,
        "proof": proof,
        "resourceServer": server,
        "access": access,
    }))
}

/// `parseRegistration(body)` (RFC 9767 section 3.4).
#[tracing::instrument(level = "debug", skip_all)]
pub fn registration(body: &Json) -> Parsed {
    let map = envelope(body, "resource registration request", "registration")?;
    let access = map.get("access");
    check_access(access, "access")?;
    let rights = access.and_then(Json::as_array).map_or(&[][..], |a| a);
    if rights.is_empty() {
        return refuse(
            codes::STS_GNAP_0502,
            "\"access\" must name at least one right to register (RFC 9767 \
             section 3.4).",
        );
    }
    let server = check_resource_server(map.get("resource_server"))?;
    let formats = map.get("token_formats_supported");
    if formats.is_some_and(|f| js::string_list(f).is_none()) {
        return refuse(
            codes::STS_GNAP_0502,
            "\"token_formats_supported\" must be an array of strings.",
        );
    }
    let required = map.get("token_introspection_required");
    if required.is_some_and(|r| !r.is_boolean()) {
        return refuse(
            codes::STS_GNAP_0502,
            "\"token_introspection_required\" must be a boolean.",
        );
    }
    let owners = map.get("resource_owners");
    if let Some(named) = owners.and_then(Json::as_object) {
        let carried = |id: &str| rights.iter().any(|r| r["identifier"] == *id);
        if let Some(stray) = js::keys(named).into_iter().find(|id| !carried(id))
        {
            return refuse(
                codes::STS_GNAP_0864,
                format!(
                    "\"resource_owners\" names \"{}\", which no right in \
                     \"access\" carries as its identifier.",
                    js::slice(stray, 80)
                ),
            );
        }
    }
    Ok(json!({
        "access": access,
        "resourceServer": server,
        "tokenFormats": formats,
        "introspectionRequired": required == Some(&Json::Bool(true)),
        "resourceOwners": owners,
    }))
}
