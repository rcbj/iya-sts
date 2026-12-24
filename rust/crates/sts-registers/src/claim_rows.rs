// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE CLAIM SETS' ROWS AND RULES (`common/admin_stats.js`'s
//! `checkClaimEntries()`, `expandValue()`, `typedValue()` and
//! `jwtAttributeClaimValue()`; `common/sourced_attributes.ts`'s
//! `releaseRefusal()`; `common/scope_claims.ts`): what a configured claim may
//! be, what it becomes in a JWT, and how two sets are combined. Nothing here
//! holds a set or reads a directory.
//!
//! **A row adds and never replaces**: a name this service sets itself is
//! refused in a JWT, UserInfo or GNAP set, because every reserved name is
//! load-bearing somewhere. A SAML attribute collides with none of them.
//!
//! **Only what a claim may carry leaves the entry**: a secret, a binary
//! value and what this service keeps about an account are refused where a
//! row names an attribute.

use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::{json, Map, Value};
use sts_core::errors::{codes, ErrorCode};

use crate::applications::record::iso_string;
use crate::js;

/// A claim set: its id, its label and its kind, which says which page and
/// which operations carry it.
#[derive(Debug, PartialEq, Eq)]
pub struct Set {
    pub id: &'static str,
    pub label: &'static str,
    pub kind: &'static str,
}

/// `CLAIM_SETS`, in Node's order.
pub static SETS: [Set; 7] = [
    set("access_token", "OAuth 2.0 access token", "jwt"),
    set("id_token", "OIDC ID Token", "jwt"),
    set("userinfo", "OIDC UserInfo response", "userinfo"),
    set("saml2", "SAML 2.0 Attribute", "saml2"),
    set("saml11", "SAML 1.1 Attribute (WS-Federation)", "saml11"),
    set("kerberos-pac", "Kerberos PAC claims", "kerberos"),
    set("gnap_access_token", "GNAP access token", "gnap"),
];

const fn set(id: &'static str, label: &'static str, kind: &'static str) -> Set {
    Set { id, label, kind }
}

/// `RESERVED_JWT_CLAIMS`.
pub const RESERVED_JWT_CLAIMS: [&str; 24] = [
    "iss",
    "sub",
    "aud",
    "exp",
    "nbf",
    "iat",
    "jti",
    "typ",
    "cnf",
    "scope",
    "client_id",
    "azp",
    "nonce",
    "at_hash",
    "c_hash",
    "s_hash",
    "auth_time",
    "amr",
    "acr",
    "username",
    "authorization_details",
    "act",
    "claims",
    "status",
];

/// `GNAP_RESERVED_CLAIMS`: a GNAP token's own, beside the JWT list.
const GNAP_RESERVED_CLAIMS: [&str; 4] =
    ["access", "flags", "label", "grant_id"];

/// `PLACEHOLDERS`.
pub const PLACEHOLDERS: [&str; 10] = [
    "username",
    "sub",
    "email",
    "name",
    "given_name",
    "family_name",
    "client_id",
    "audience",
    "now",
    "iso",
];

/// `DEFAULT_SAML11_NAMESPACE`.
pub const DEFAULT_SAML11_NAMESPACE: &str =
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims";

const ATTRIBUTE_CLAIM_TYPES: [&str; 4] =
    ["string", "number", "boolean", "json"];
/// `PAC_CLAIM_TYPES`.
pub const PAC_CLAIM_TYPES: [&str; 4] = ["string", "int64", "uint64", "boolean"];

fn pattern(text: &str) -> Option<Regex> {
    match Regex::new(text) {
        Ok(found) => Some(found),
        Err(e) => {
            tracing::error!("a claim pattern does not compile: {e}");
            None
        }
    }
}

static PAC_CLAIM_NAME: LazyLock<Option<Regex>> =
    LazyLock::new(|| pattern(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$"));
static PAC_CLAIM_ID: LazyLock<Option<Regex>> = LazyLock::new(|| {
    pattern(r"^ad://ext/[A-Za-z0-9._-]{1,128}:[0-9a-fA-F]{1,32}$")
});
static ATTRIBUTE_NAME: LazyLock<Option<Regex>> =
    LazyLock::new(|| pattern(r"^[A-Za-z][A-Za-z0-9-]*$"));
static LOOKS_LIKE_JSON: LazyLock<Option<Regex>> = LazyLock::new(|| {
    pattern(
        r"^[{\[]|^(true|false|null)$|^-?[0-9]+(\.[0-9]+)?([eE][-+]?[0-9]+)?$",
    )
});
static PLACEHOLDER: LazyLock<Option<Regex>> =
    LazyLock::new(|| pattern(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}"));

fn is(found: &LazyLock<Option<Regex>>, text: &str) -> bool {
    found.as_ref().is_some_and(|p| p.is_match(text))
}

/// `APP_CLAIM_ATTRIBUTES`: where an application holds typed claims of its
/// own for a set.
#[tracing::instrument(level = "debug")]
pub fn own_attribute_of(set: &str) -> Option<&'static str> {
    Some(match set {
        "access_token" => "oauthClaimsAccessToken",
        "id_token" => "oauthClaimsIdToken",
        "userinfo" => "oauthClaimsUserinfo",
        "saml2" => "saml2CustomAttributes",
        "saml11" => "saml11CustomAttributes",
        "kerberos-pac" => "krb5ClaimsPac",
        "gnap_access_token" => "gnapClaimsAccessToken",
        _ => return None,
    })
}

/// The sets an application may select directory attributes of its own for.
pub const SELECTIONS: [&str; 6] = [
    "access_token",
    "id_token",
    "userinfo",
    "saml2",
    "saml11",
    "credential",
];

/// `APP_SELECTION_ATTRIBUTES`, and the credentials' own.
#[tracing::instrument(level = "debug")]
pub fn selection_attribute_of(set: &str) -> Option<&'static str> {
    Some(match set {
        "access_token" => "oauthClaimAttributesAccessToken",
        "id_token" => "oauthClaimAttributesIdToken",
        "userinfo" => "oauthClaimAttributesUserinfo",
        "saml2" => "saml2ClaimAttributes",
        "saml11" => "saml11ClaimAttributes",
        "credential" => "vcCredentialClaimAttributes",
        _ => return None,
    })
}

/// `applicationClaimSet(id, application)`: an application's own typed claims
/// for a set, or why what it holds is not usable.
#[tracing::instrument(level = "debug", skip(view))]
pub fn own_claims_of(id: &str, view: &Value) -> Result<Vec<Value>, String> {
    let held = own_attribute_of(id).and_then(|name| view["fields"].get(name));
    let raw = js::strings(held).into_iter().next().unwrap_or_default();
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let Ok(Value::Array(list)) = serde_json::from_str(&raw) else {
        return Err("not a JSON array of claim rows".to_string());
    };
    let checked = check_entries(id, &list);
    if checked.errors.is_empty() {
        return Ok(checked.claims);
    }
    Err(format!(
        "rows that are refused ({})",
        checked.errors.join(" ")
    ))
}

/// The set an id names.
#[tracing::instrument(level = "debug")]
pub fn set_of(id: &str) -> Option<&'static Set> {
    SETS.iter().find(|one| one.id == id)
}

/// `CLAIM_SET_IDS`, or those of one of the kinds.
#[tracing::instrument(level = "debug")]
pub fn ids_of(kinds: &[&str]) -> Vec<&'static str> {
    SETS.iter()
        .filter(|one| kinds.is_empty() || kinds.contains(&one.kind))
        .map(|one| one.id)
        .collect()
}

fn is_reserved(kind: &str, name: &str) -> bool {
    match kind {
        "jwt" | "userinfo" => RESERVED_JWT_CLAIMS.contains(&name),
        "gnap" => {
            RESERVED_JWT_CLAIMS.contains(&name)
                || GNAP_RESERVED_CLAIMS.contains(&name)
        }
        _ => false,
    }
}

/// `SourcedAttributes.releaseRefusal()`: why no claim carries an attribute,
/// or ''.
#[tracing::instrument(level = "debug")]
pub fn release_refusal(name: &str) -> String {
    let key = js::lower(js::trim(name));
    if key.is_empty() {
        return "no attribute is named".to_string();
    }
    let named = [
        "userpassword",
        "audio",
        "jpegphoto",
        "photo",
        "usercertificate",
        "userpkcs12",
        "usersmimecertificate",
    ];
    if named.contains(&key.as_str()) {
        return format!(
            "\"{name}\" is a secret or a binary value, which no claim carries"
        );
    }
    let kept = ["sts", "hoba", "app", "pwd"];
    match kept.iter().find(|one| key.starts_with(**one)) {
        Some(prefix) => format!(
            "\"{name}\" is one of the attributes this service keeps \
             ({prefix}*) — credentials and account state — which no claim \
             carries"
        ),
        None => String::new(),
    }
}

/// Whether a name can be a PAC claim's.
/// Asked once per claim of a ticket, a hot path, so it carries no span.
pub fn is_pac_claim_name(name: &str) -> bool {
    is(&PAC_CLAIM_NAME, name)
}

/// Whether a name is a whole claim id already.
/// Asked once per claim of a ticket, a hot path, so it carries no span.
pub fn is_pac_claim_id(name: &str) -> bool {
    is(&PAC_CLAIM_ID, name)
}

/// `pacClaimId()`: `ad://ext/<name>:<hex>`, the hex the first 64 bits of the
/// name's SHA-256; a name that is an id already is itself.
/// Asked once per claim of a ticket, a hot path, so it carries no span.
pub fn pac_claim_id(name: &str) -> String {
    if is_pac_claim_id(name) {
        return name.to_string();
    }
    let digest = sts_crypto::content_hash::sha256_hex(name.as_bytes());
    let short: String = digest.chars().take(16).collect();
    format!("ad://ext/{name}:{short}")
}

/// `pacClaimValue()`: a value as a PAC claim of a type, or `None` when it is
/// not one.
#[tracing::instrument(level = "debug", skip(value))]
pub fn pac_claim_value(value: &str, kind: &str) -> Option<Value> {
    let text = js::trim(value);
    match kind {
        "boolean" => match js::lower(text).as_str() {
            "true" => Some(json!(true)),
            "false" => Some(json!(false)),
            _ => None,
        },
        "int64" | "uint64" => {
            let digits = text.strip_prefix('-').unwrap_or(text);
            if digits.is_empty()
                || digits.len() > 20
                || !digits.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            let n: i128 = text.parse().ok()?;
            let fits = if kind == "int64" {
                i64::try_from(n).is_ok()
            } else {
                u64::try_from(n).is_ok()
            };
            fits.then(|| json!(n.to_string()))
        }
        _ if value.is_empty() || value.contains('\0') => None,
        _ => Some(json!(value)),
    }
}

/// What [`check_entries`] found.
#[derive(Debug, Default)]
pub struct Checked {
    pub claims: Vec<Value>,
    pub errors: Vec<String>,
    /// The first refusal's.
    pub code: Option<ErrorCode>,
}

impl Checked {
    fn refuse(&mut self, code: ErrorCode, why: String) {
        self.errors.push(why);
        self.code.get_or_insert(code);
    }
}

/// `checkClaimEntries()`: the rows held to a set's rules, cleaned. The same
/// for a realm's sets and an application's own.
#[tracing::instrument(level = "debug", skip(entries))]
pub fn check_entries(id: &str, entries: &[Value]) -> Checked {
    let mut out = Checked::default();
    let kind = set_of(id).map(|one| one.kind).unwrap_or("");
    let mut seen: HashSet<String> = HashSet::new();
    for (index, entry) in entries.iter().enumerate() {
        let name = js::or_empty(entry.get("name"));
        let name = js::trim(&name).to_string();
        if name.is_empty() {
            out.refuse(
                codes::STS_REG_0036,
                format!("Entry {} has no name.", index + 1),
            );
            continue;
        }
        if is_reserved(kind, &name) {
            let what = if kind == "userinfo" {
                "UserInfo response"
            } else {
                "token"
            };
            out.refuse(
                codes::STS_REG_0037,
                format!(
                    "\"{name}\" is a claim this service sets itself and \
                     cannot be overridden. Custom claims are added to a \
                     {what}, never substituted into it."
                ),
            );
            continue;
        }
        if !seen.insert(name.clone()) {
            out.refuse(
                codes::STS_REG_0038,
                format!(
                    "\"{name}\" is configured twice; the later one would win \
                     silently, so both are refused."
                ),
            );
            continue;
        }
        match check_entry(kind, &name, entry) {
            Ok(claim) => out.claims.push(claim),
            Err((code, why)) => out.refuse(code, why),
        }
    }
    out
}

/// One row, whose name is this set's to take.
fn check_entry(
    kind: &str,
    name: &str,
    entry: &Value,
) -> Result<Value, (ErrorCode, String)> {
    let is_pac = kind == "kerberos";
    let is_saml = kind == "saml2" || kind == "saml11";
    let typed = match js::or_empty(entry.get("type")) {
        none if none.is_empty() => "string".to_string(),
        some => some,
    };
    if is_pac && !is(&PAC_CLAIM_NAME, name) && !is(&PAC_CLAIM_ID, name) {
        return Err((
            codes::STS_REG_0336,
            format!(
                "\"{}\" is not a PAC claim name: letters, digits, \".\", \
                 \"_\" and \"-\" (it becomes ad://ext/<name>:<hex>), or a \
                 whole ad://ext/<name>:<hex> claim id.",
                js::slice_utf16(name, 140)
            ),
        ));
    }
    if is_pac && !PAC_CLAIM_TYPES.contains(&typed.as_str()) {
        return Err((
            codes::STS_REG_0337,
            format!(
                "\"{name}\" has type \"{}\", which is not one of {} — the \
                 four types a PAC claim can have.",
                js::slice_utf16(&typed, 40),
                PAC_CLAIM_TYPES.join(", ")
            ),
        ));
    }
    let attribute = js::or_empty(entry.get("attribute"));
    let attribute = js::trim(&attribute);
    let mut claim = Map::new();
    claim.insert("name".into(), json!(name));
    if attribute.is_empty() {
        let value = js::unless_null(entry.get("value"));
        claim.insert("value".into(), json!(value));
        if is_pac {
            claim.insert("type".into(), json!(typed));
            if !value.contains("${")
                && pac_claim_value(&value, &typed).is_none()
            {
                let wanted = if typed == "boolean" {
                    "true or false".to_string()
                } else {
                    format!("a {typed}")
                };
                return Err((
                    codes::STS_REG_0338,
                    format!(
                        "\"{name}\" has the value \"{}\", which is not \
                         {wanted}.",
                        js::slice_utf16(&value, 60)
                    ),
                ));
            }
        }
    } else {
        let problem = if is(&ATTRIBUTE_NAME, attribute) {
            release_refusal(attribute)
        } else {
            format!("\"{attribute}\" is not an attribute name")
        };
        if !problem.is_empty() {
            return Err((
                codes::STS_REG_0200,
                format!("\"{name}\" cannot carry an attribute: {problem}."),
            ));
        }
        if !is_pac
            && !is_saml
            && !ATTRIBUTE_CLAIM_TYPES.contains(&typed.as_str())
        {
            return Err((
                codes::STS_REG_0201,
                format!(
                    "\"{name}\" has type \"{typed}\", which is not one of {}.",
                    ATTRIBUTE_CLAIM_TYPES.join(", ")
                ),
            ));
        }
        let multi = matches!(entry.get("multi"),
            Some(m) if *m == json!(true) || *m == json!("true"));
        claim.insert("attribute".into(), json!(attribute));
        claim.insert("multi".into(), json!(multi));
        if !is_saml {
            claim.insert("type".into(), json!(typed));
        }
    }
    let format = js::or_empty(entry.get("nameFormat"));
    if kind == "saml2" && !format.is_empty() {
        claim.insert("nameFormat".into(), json!(format));
    }
    if kind == "saml11" {
        let namespace = match js::or_empty(entry.get("namespace")) {
            none if none.is_empty() => DEFAULT_SAML11_NAMESPACE.to_string(),
            some => some,
        };
        claim.insert("namespace".into(), json!(namespace));
    }
    Ok(Value::Object(claim))
}

/// `expandValue()`: `${name}` out of the issuance's context; an unknown one
/// is left as it was written, so a mistake names itself.
///
/// Once per claim per token, so no span: the hot path.
pub fn expand_value(value: &str, context: &Value, now_ms: i64) -> String {
    let Some(pattern) = PLACEHOLDER.as_ref() else {
        return value.to_string();
    };
    pattern
        .replace_all(value, |found: &regex::Captures<'_>| {
            match context.get(&found[1]) {
                Some(held) if !held.is_null() => js::string(held),
                _ => match &found[1] {
                    "now" => now_ms.div_euclid(1000).to_string(),
                    "iso" => iso_string(now_ms),
                    _ => found[0].to_string(),
                },
            }
        })
        .into_owned()
}

/// `typedValue()`: a value that is unambiguously JSON, read as it; any other
/// as the text it is.
///
/// Once per claim per token, so no span: the hot path.
pub fn typed_value(text: &str) -> Value {
    let trimmed = js::trim(text);
    if !is(&LOOKS_LIKE_JSON, trimmed) {
        return json!(text);
    }
    serde_json::from_str(trimmed).unwrap_or_else(|e| {
        tracing::debug!(
            "a claim value looked like JSON and did not parse; it is used as \
             text: {e}"
        );
        json!(text)
    })
}

fn typed_attribute_value(value: &str, kind: &str) -> Option<Value> {
    match kind {
        "number" => {
            let text = js::trim(value);
            let n: f64 = text.parse().ok().filter(|n: &f64| n.is_finite())?;
            if n.fract() == 0.0 && n.abs() < 9_007_199_254_740_992.0 {
                return Some(json!(n as i64));
            }
            Some(json!(n))
        }
        "boolean" => match js::lower(js::trim(value)).as_str() {
            "true" => Some(json!(true)),
            "false" => Some(json!(false)),
            _ => None,
        },
        "json" => serde_json::from_str(value).ok(),
        _ => Some(json!(value)),
    }
}

/// `jwtAttributeClaimValue()`: every value of the attribute typed, or the
/// first; `None` when the entry holds none that is of the type.
///
/// Once per claim per token, so no span: the hot path.
pub fn attribute_claim_value(
    values: &[String],
    claim: &Value,
) -> Option<Value> {
    let kind = claim["type"].as_str().unwrap_or("string");
    let mut typed = values
        .iter()
        .filter(|one| !one.is_empty())
        .filter_map(|one| typed_attribute_value(one, kind))
        .filter(|one| !one.is_null())
        .peekable();
    typed.peek()?;
    if claim["multi"] == json!(true) {
        return Some(Value::Array(typed.collect()));
    }
    typed.next()
}

/// `SCOPE_CLAIMS`: OIDC Core section 5.4's claims, by the scope that covers
/// them.
const SCOPE_CLAIMS: [(&str, &[&str]); 4] = [
    (
        "profile",
        &[
            "name",
            "family_name",
            "given_name",
            "middle_name",
            "nickname",
            "preferred_username",
            "profile",
            "picture",
            "website",
            "gender",
            "birthdate",
            "zoneinfo",
            "locale",
            "updated_at",
        ],
    ),
    ("email", &["email", "email_verified"]),
    ("address", &["address"]),
    ("phone", &["phone_number", "phone_number_verified"]),
];

/// `scopeOf()`: the scope that covers a claim, or ''. What a resource server
/// may declare is a claim that has one (`DECLARABLE_CLAIMS`).
///
/// Once per claim per token, so no span: the hot path.
pub fn scope_of(claim: &str) -> &'static str {
    SCOPE_CLAIMS
        .iter()
        .find(|(_, claims)| claims.contains(&claim))
        .map(|(scope, _)| *scope)
        .unwrap_or("")
}

/// `ScopeClaims.gate()`: a section 5.4 claim whose scope was not granted is
/// taken out, unless a granted permission maps it.
#[tracing::instrument(level = "debug", skip(claims, also_granted))]
pub fn gate(
    claims: &mut Map<String, Value>,
    granted: &str,
    place: &str,
    also_granted: &[String],
) {
    let granted: HashSet<&str> = granted.split_whitespace().collect();
    claims.retain(|name, _| {
        let scope = scope_of(name);
        let kept = scope.is_empty()
            || granted.contains(scope)
            || also_granted.contains(name);
        if !kept {
            tracing::debug!("{place}: {name} left out, its scope not granted");
        }
        kept
    });
}

/// `ScopeClaims.realmModeOf()`: how an application combines its own set with
/// the realm's, or '' where it does not say.
#[tracing::instrument(level = "debug", skip(fields))]
pub fn realm_mode_of(set_id: &str, fields: &Value) -> String {
    let attribute = match set_id {
        "access_token" => "oauthClaimsCombineAccessToken",
        "id_token" => "oauthClaimsCombineIdToken",
        "userinfo" => "oauthClaimsCombineUserinfo",
        "saml2" => "saml2ClaimsCombine",
        "saml11" => "saml11ClaimsCombine",
        _ => return String::new(),
    };
    mode_of(
        &fields[attribute],
        &["application", "union", "intersection", "realm"],
        "",
    )
}

/// `ScopeClaims.modeOf()`: the first value where it is one of the modes.
#[tracing::instrument(level = "debug", skip(value))]
pub fn mode_of(value: &Value, modes: &[&str], fallback: &str) -> String {
    let first = value.as_array().map_or(Some(value), |list| list.first());
    let text = js::unless_null(first);
    let text = js::trim(&text);
    if modes.contains(&text) {
        text.to_string()
    } else {
        fallback.to_string()
    }
}

/// `ScopeClaims.combineNames()`: the realm's names and an application's own.
#[tracing::instrument(level = "debug", skip(realm, own))]
pub fn combine_names(
    realm: &[String],
    own: &[String],
    mode: &str,
) -> Vec<String> {
    match mode {
        "realm" => realm.to_vec(),
        "union" => {
            let mut out = realm.to_vec();
            for name in own {
                if !out.contains(name) {
                    out.push(name.clone());
                }
            }
            out
        }
        "intersection" => {
            realm.iter().filter(|n| own.contains(n)).cloned().collect()
        }
        _ => own.to_vec(),
    }
}

/// `ScopeClaims.combineResource()`: a client's access-token claims and what
/// the resource server declares.
#[tracing::instrument(level = "debug", skip(client, resource))]
pub fn combine_resource(
    client: Map<String, Value>,
    resource: Map<String, Value>,
    mode: &str,
) -> Map<String, Value> {
    match mode {
        "resource" => resource,
        "client" => client,
        "intersection" => client
            .into_iter()
            .filter(|(name, _)| resource.contains_key(name))
            .collect(),
        _ => {
            let mut out = resource;
            out.extend(client);
            out
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // tests
mod tests {
    use super::*;

    fn claims(pairs: Value) -> Map<String, Value> {
        pairs.as_object().unwrap().clone()
    }

    #[test]
    fn a_claim_whose_scope_was_not_granted_is_left_out() {
        let mut held = claims(json!({ "email": "a@b.example", "dept": "x",
                                      "name": "A", "address": {} }));
        gate(&mut held, "openid profile", "a test", &["address".into()]);
        assert_eq!(
            Value::Object(held),
            json!({ "dept": "x", "name": "A", "address": {} })
        );
    }

    #[test]
    fn two_sets_are_combined_as_the_application_says() {
        let names = |list: &[&str]| -> Vec<String> {
            list.iter().map(|n| n.to_string()).collect()
        };
        let (realm, own) = (names(&["a", "b"]), names(&["b", "c"]));
        for (mode, wanted) in [
            ("realm", vec!["a", "b"]),
            ("union", vec!["a", "b", "c"]),
            ("intersection", vec!["b"]),
            ("application", vec!["b", "c"]),
        ] {
            assert_eq!(combine_names(&realm, &own, mode), wanted, "{mode}");
        }
        let client = || claims(json!({ "a": 1, "b": 1 }));
        let resource = || claims(json!({ "b": 2, "c": 2 }));
        for (mode, wanted) in [
            ("resource", json!({ "b": 2, "c": 2 })),
            ("client", json!({ "a": 1, "b": 1 })),
            ("intersection", json!({ "b": 1 })),
            ("union", json!({ "a": 1, "b": 1, "c": 2 })),
        ] {
            let got = combine_resource(client(), resource(), mode);
            assert_eq!(Value::Object(got), wanted, "{mode}");
        }
    }
}
