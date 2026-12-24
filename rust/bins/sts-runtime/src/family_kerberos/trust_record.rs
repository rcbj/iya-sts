// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A TRUST RECORD AS AN ADMINISTRATOR WRITES IT (`krb5_trusts.ts`'s
//! `validate()` and `keySide()`): the fields checked against each other and
//! against the realm that holds the record. Nothing is written here, and
//! every refusal carries its own code.

use base64::Engine as _;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_kerberos::crypto::{etype_name, is_supported_etype, Enctype};

/// A refusal: the code it is recorded under, and the caller's sentence.
pub(super) type Problem = (ErrorCode, String);

/// The attributes as [MS-ADTS] 6.1.6.7.9's bits: a closed set.
pub(super) const ATTRIBUTE_BITS: [(&str, u32); 9] = [
    ("non-transitive", 0x0000_0001),
    ("quarantined", 0x0000_0004),
    ("forest-transitive", 0x0000_0008),
    ("cross-organization", 0x0000_0010),
    ("within-forest", 0x0000_0020),
    ("treat-as-external", 0x0000_0040),
    ("no-tgt-delegation", 0x0000_0200),
    ("pim-trust", 0x0000_0400),
    ("enable-tgt-delegation", 0x0000_0800),
];

/// Pairs that cannot both be set, and why.
pub(super) const CONTRADICTIONS: [[&str; 3]; 4] = [
    [
        "no-tgt-delegation",
        "enable-tgt-delegation",
        "a trust cannot both forbid and enable TGT delegation",
    ],
    [
        "non-transitive",
        "forest-transitive",
        "a forest trust is transitive by definition",
    ],
    [
        "within-forest",
        "forest-transitive",
        "a trust within the forest is not a cross-forest trust",
    ],
    [
        "within-forest",
        "cross-organization",
        "a trust within the forest is to the same organization",
    ],
];

/// Attributes that mean something only beside another.
pub(super) const REQUIRES: [[&str; 3]; 3] = [
    [
        "treat-as-external",
        "forest-transitive",
        "TREAT_AS_EXTERNAL is evaluated only on a cross-forest trust",
    ],
    [
        "pim-trust",
        "forest-transitive",
        "PIM_TRUST is evaluated only on a cross-forest trust",
    ],
    [
        "pim-trust",
        "treat-as-external",
        "PIM_TRUST takes effect only with TREAT_AS_EXTERNAL",
    ],
];

pub(super) const CLAIMS_TRANSFORMATIONS: [&str; 2] = ["drop-all", "allow-all"];
/// SID filtering is on for a record that names no attributes.
pub(super) const DEFAULT_ATTRIBUTES: [&str; 1] = ["quarantined"];
pub(super) const TYPES: [&str; 2] = ["external", "trust-realm"];
/// AES only.
pub(super) const DEFAULT_ENCTYPES: [i64; 2] = [18, 17];
pub(super) const MIN_PASSWORD_LENGTH: usize = 16;

/// The two ends of a trust.
pub(super) const SIDES: [&str; 2] = ["incoming", "outgoing"];

/// What the realm that holds the record says of itself and of the others.
pub(super) trait Realms {
    /// The realm's own Kerberos realm, or ''.
    fn ours(&self) -> String;
    /// Its trust realm's id.
    fn id(&self) -> String;
    fn exists(&self, id: &str) -> bool;
    /// The Kerberos realm another trust realm answers as, or ''.
    fn answers(&self, id: &str) -> String;
    /// `krb5.domainSid` of another trust realm.
    fn domain_sid(&self, id: &str) -> String;
    /// Whether this mode uses the enctype.
    fn permits(&self, etype: i64) -> bool;
}

/// A record and its secrets, as they are stored.
#[derive(Clone, Debug, Default)]
pub(super) struct Kept {
    pub record: Json,
    pub secrets: Json,
}

/// What a check came to: the record to write, and the generated keys an
/// answer shows once.
pub(super) struct Checked {
    pub kept: Kept,
    pub shown: Json,
}

/// JavaScript's `String(value || '')`. A hot path, a member's reading, so
/// it carries no span.
pub(super) fn text(value: Option<&Json>) -> String {
    match value {
        None | Some(Json::Null | Json::Bool(false)) => String::new(),
        Some(Json::String(s)) => s.clone(),
        Some(Json::Number(n)) if n.as_f64() == Some(0.0) => String::new(),
        Some(Json::Array(all)) => {
            let all: Vec<String> = all.iter().map(|v| text(Some(v))).collect();
            all.join(",")
        }
        Some(Json::Object(_)) => "[object Object]".to_string(),
        Some(other) => other.to_string(),
    }
}

/// `normaliseList()`: an array, or text with commas.
fn listed(value: Option<&Json>) -> Vec<String> {
    let all: Vec<String> = match value {
        Some(Json::Array(all)) => all.iter().map(|v| text(Some(v))).collect(),
        other => text(other).split(',').map(str::to_string).collect(),
    };
    all.iter()
        .map(|one| one.trim().to_string())
        .filter(|one| !one.is_empty())
        .collect()
}

/// Node's `list.filter((one, i, all) => all.indexOf(one) === i)`.
fn once<T: PartialEq + Clone>(all: &[T]) -> Vec<T> {
    let mut out: Vec<T> = Vec::new();
    for one in all {
        if !out.contains(one) {
            out.push(one.clone());
        }
    }
    out
}

fn labels(text: &str, most: usize) -> bool {
    text.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= most
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

fn is_realm(name: &str) -> bool {
    name.len() <= 255 && labels(name, 255)
}

fn is_suffix(name: &str) -> bool {
    labels(name, 255) && !name.contains(|c: char| c.is_ascii_uppercase())
}

fn is_netbios(name: &str) -> bool {
    name.len() <= 15
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

fn is_domain_sid(sid: &str) -> bool {
    let Some(rest) = sid.strip_prefix("S-1-5-21-") else {
        return false;
    };
    let parts: Vec<&str> = rest.split('-').collect();
    parts.len() == 3
        && parts.iter().all(|p| {
            (1..=10).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit())
        })
}

fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

/// JavaScript's `Number(value)` where it is a whole one.
fn whole(value: &Json) -> Option<i64> {
    match value {
        Json::Number(n) => n.as_i64().or_else(|| {
            n.as_f64().filter(|f| f.fract() == 0.0).map(|f| f as i64)
        }),
        Json::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

/// One end of the trust, checked.
#[derive(Clone, Default)]
struct Side {
    side: Json,
    secret: Json,
    shown: Option<Json>,
}

/// New random keys for each enctype, base64.
#[tracing::instrument(level = "debug")]
pub(super) fn random_keys(etypes: &[i64]) -> Result<Json, String> {
    let mut keys = Map::new();
    for etype in etypes.iter().filter(|e| is_supported_etype(**e)) {
        let bytes = Enctype::by_id(*etype)
            .and_then(|e| sts_kerberos::crypto::random_bytes(e.key_bytes))
            .map_err(|e| e.to_string())?;
        let engine = base64::engine::general_purpose::STANDARD;
        keys.insert(etype.to_string(), json!(engine.encode(bytes)));
    }
    Ok(Json::Object(keys))
}

// `keySide()`: absent keeps what is held, null is not held, and anything
// else is a source.
fn key_side(
    given: Option<&Json>,
    label: &str,
    etypes: &[i64],
    before: &Kept,
) -> Result<Side, Problem> {
    let Some(given) = given else {
        return Ok(Side {
            side: before.record[label].clone(),
            secret: before.secrets[label].clone(),
            shown: None,
        });
    };
    if matches!(given, Json::Null | Json::Bool(false)) {
        return Ok(Side::default());
    }
    let wrong = |what: String| (codes::STS_KRB_0222, what);
    let kvno = match given.get("kvno") {
        None => 1,
        Some(kvno) => whole(kvno)
            .filter(|n| (0..=0x7fff_ffff).contains(n))
            .ok_or_else(|| {
                wrong(format!(
                    "the {label} key's kvno must be a whole number from 0 to \
                     2147483647"
                ))
            })?,
    };
    let side = |source: &str| json!({ "kvno": kvno, "source": source, "setAt": now() });
    if let Some(password) = given["password"].as_str() {
        if password.encode_utf16().count() < MIN_PASSWORD_LENGTH {
            return Err(wrong(format!(
                "the {label} trust password must be at least \
                 {MIN_PASSWORD_LENGTH} characters: it is the only secret \
                 between the two KDCs"
            )));
        }
        return Ok(Side {
            side: side("password"),
            secret: json!({ "password": password }),
            shown: None,
        });
    }
    // A SIDE GIVEN WITH NO SOURCE IS GENERATED (#2618).
    let unsaid = match given {
        Json::Bool(true) => true,
        Json::Object(all) => all.keys().all(|name| name == "kvno"),
        _ => false,
    };
    if unsaid || given["generate"] == json!(true) {
        let keys = random_keys(etypes)
            .map_err(|why| wrong(format!("the {label} key: {why}")))?;
        return Ok(Side {
            side: side("generated"),
            secret: json!({ "keys": keys }),
            shown: Some(keys),
        });
    }
    if let Some(offered) = given["keys"].as_object() {
        let mut keys = Map::new();
        for etype in etypes.iter().filter(|e| is_supported_etype(**e)) {
            let long = Enctype::by_id(*etype).map_or(0, |e| e.key_bytes);
            let held = offered
                .get(&etype.to_string())
                .and_then(Json::as_str)
                .and_then(|v| {
                    base64::engine::general_purpose::STANDARD.decode(v).ok()
                })
                .filter(|bytes| bytes.len() == long);
            let Some(bytes) = held else {
                return Err(wrong(format!(
                    "the {label} keys hold no key of the right length for {}",
                    etype_name(*etype)
                )));
            };
            let engine = base64::engine::general_purpose::STANDARD;
            keys.insert(etype.to_string(), json!(engine.encode(bytes)));
        }
        return Ok(Side {
            side: side("generated"),
            secret: json!({ "keys": keys }),
            shown: None,
        });
    }
    Err(wrong(format!(
        "the {label} key needs a source: {{ password }}, {{ generate: true }}, \
         or null for a key this realm does not hold"
    )))
}

// THE FOREST TRUST INFORMATION ([MS-ADTS] 6.1.6.9.3): only a cross-forest
// trust has one.
fn forest(given: Option<&Json>, attributes: &[String]) -> Result<Json, String> {
    let given = match given {
        None | Some(Json::Null) => return Ok(Json::Null),
        Some(Json::String(s)) if s.is_empty() => return Ok(Json::Null),
        Some(Json::String(s)) => serde_json::from_str(s).unwrap_or(Json::Null),
        Some(other) => other.clone(),
    };
    let none = Vec::new();
    let Some(domains) = given["domains"].as_array() else {
        return Err("forestTrustInfo is { domains: [{ sid, dnsName, \
                    netbiosName, sidEnabled }], topLevelNames: [{ name, \
                    enabled }] }"
            .into());
    };
    let names = given["topLevelNames"].as_array().unwrap_or(&none);
    if !attributes.iter().any(|a| a == "forest-transitive") {
        return Err("forestTrustInfo belongs to a cross-forest trust \
                    (forest-transitive)"
            .into());
    }
    let bad_domains = domains
        .iter()
        .filter(|d| {
            let dns = text(d.get("dnsName")).to_lowercase();
            let netbios = text(d.get("netbiosName"));
            !is_domain_sid(&text(d.get("sid")))
                || (!dns.is_empty() && !is_suffix(&dns))
                || (!netbios.is_empty() && !is_netbios(&netbios))
        })
        .count();
    let bad_names = names
        .iter()
        .filter(|n| !is_suffix(&text(n.get("name")).to_lowercase()))
        .count();
    if bad_domains + bad_names > 0 {
        let mut said = Vec::new();
        if bad_domains > 0 {
            said.push(format!(
                "{bad_domains} domain(s) without a domain SID, a DNS name or \
                 a NetBIOS name"
            ));
        }
        if bad_names > 0 {
            said.push(format!(
                "{bad_names} top-level name(s) that are not DNS names"
            ));
        }
        return Err(format!("forestTrustInfo holds {}", said.join(" and ")));
    }
    let domains: Vec<Json> = domains
        .iter()
        .map(|d| {
            json!({ "sid": text(d.get("sid")),
                    "dnsName": text(d.get("dnsName")).to_lowercase(),
                    "netbiosName": text(d.get("netbiosName")),
                    "sidEnabled": d["sidEnabled"] != json!(false) })
        })
        .collect();
    let names: Vec<Json> = names
        .iter()
        .map(|n| {
            json!({ "name": text(n.get("name")).to_lowercase(),
                    "enabled": n["enabled"] != json!(false) })
        })
        .collect();
    Ok(json!({ "domains": domains, "topLevelNames": names }))
}

/// The attributes named, or why they cannot stand together.
fn attributes_of(
    given: Option<&Json>,
    errors: &mut Vec<Problem>,
) -> Vec<String> {
    let names = match given {
        None => DEFAULT_ATTRIBUTES.map(String::from).to_vec(),
        given => listed(given).iter().map(|a| a.to_lowercase()).collect(),
    };
    let has = |name: &str| names.iter().any(|one| one == name);
    let mut no = |why: String| errors.push((codes::STS_KRB_0217, why));
    for name in &names {
        if !ATTRIBUTE_BITS.iter().any(|(known, _)| known == name) {
            let known: Vec<&str> =
                ATTRIBUTE_BITS.iter().map(|(name, _)| *name).collect();
            no(format!(
                "attribute \"{name}\" is not one of {}",
                known.join(", ")
            ));
        }
    }
    for [a, b, why] in CONTRADICTIONS {
        if has(a) && has(b) {
            no(format!("{a} and {b} cannot both be set: {why}"));
        }
    }
    for [a, needs, why] in REQUIRES {
        if has(a) && !has(needs) {
            no(format!("{a} needs {needs}: {why}"));
        }
    }
    names
}

fn enctypes_of(
    given: Option<&Json>,
    realms: &dyn Realms,
    errors: &mut Vec<Problem>,
) -> Vec<i64> {
    let named: Vec<Json> = match given {
        None => DEFAULT_ENCTYPES.map(Json::from).to_vec(),
        Some(Json::Array(all)) => all.clone(),
        given => listed(given).into_iter().map(Json::from).collect(),
    };
    let mut no = |why: String| errors.push((codes::STS_KRB_0220, why));
    if named.is_empty() {
        no("enctypes names none; a trust key is made for at least one".into());
    }
    let mut out = Vec::new();
    for one in &named {
        match whole(one).filter(|etype| is_supported_etype(*etype)) {
            None => no(format!(
                "enctype {} is not one this KDC implements",
                whole(one).map_or("NaN".to_string(), |n| n.to_string())
            )),
            Some(etype) if !realms.permits(etype) => no(format!(
                "{} is not used in product mode (RFC 8429 deprecates it)",
                etype_name(etype)
            )),
            Some(etype) => out.push(etype),
        }
    }
    out
}

/// The partner as the record names it.
struct Partner {
    realm: String,
    r#type: String,
    trust_realm: String,
    netbios: String,
    sid: String,
}

fn partner_of<'j>(
    pick: &dyn Fn(&str) -> Option<&'j Json>,
    realms: &dyn Realms,
    errors: &mut Vec<Problem>,
) -> Partner {
    let ours = realms.ours();
    let realm = text(pick("partnerRealm")).trim().to_string();
    if !is_realm(&realm) {
        errors.push((
            codes::STS_KRB_0213,
            "partnerRealm must be a Kerberos realm name in the domain style \
             (letters, digits, hyphens and dots), such as PARTNER.EXAMPLE"
                .into(),
        ));
    } else if !ours.is_empty() && realm.eq_ignore_ascii_case(&ours) {
        errors.push((
            codes::STS_KRB_0214,
            format!(
                "partnerRealm {realm} is this realm's own Kerberos realm; a \
                 realm needs no trust with itself"
            ),
        ));
    }
    if ours.is_empty() {
        errors.push((
            codes::STS_KRB_0214,
            format!(
                "realm \"{}\" has no Kerberos realm of its own (krb5.realm and \
                 krb5.enabled), so it can hold no trust",
                realms.id()
            ),
        ));
    }
    let kind = match text(pick("type")) {
        none if none.is_empty() => "external".to_string(),
        kind => kind,
    };
    if !TYPES.contains(&kind.as_str()) {
        errors.push((
            codes::STS_KRB_0216,
            format!("type must be one of {}", TYPES.join(", ")),
        ));
    }
    let mut trust_realm = String::new();
    if kind == "trust-realm" {
        trust_realm = text(pick("partnerTrustRealm")).trim().to_string();
        let mut no = |why: String| errors.push((codes::STS_KRB_0216, why));
        if trust_realm.is_empty() || !realms.exists(&trust_realm) {
            no(format!(
                "a trust-realm partner names the trust realm in this process \
                 it is (partnerTrustRealm), and \"{trust_realm}\" is none"
            ));
        } else if trust_realm == realms.id() {
            no("partnerTrustRealm is this realm itself".into());
        } else {
            let answers = realms.answers(&trust_realm);
            if answers != realm {
                let what = if answers.is_empty() {
                    "as no Kerberos realm (its Kerberos is off)".to_string()
                } else {
                    format!("as Kerberos realm {answers}")
                };
                no(format!(
                    "trust realm \"{trust_realm}\" answers {what}, not {realm}"
                ));
            }
        }
    }
    let netbios = match text(pick("netbiosName")).trim() {
        "" => {
            let first = realm.split('.').next().unwrap_or("").to_uppercase();
            first.chars().take(15).collect()
        }
        said => said.to_string(),
    };
    let mut badly = |why: &str| errors.push((codes::STS_KRB_0218, why.into()));
    if !netbios.is_empty() && !is_netbios(&netbios) {
        badly("netbiosName must be one to fifteen letters, digits and hyphens");
    }
    let mut sid = text(pick("partnerSid")).trim().to_string();
    if sid.is_empty() && !trust_realm.is_empty() && realms.exists(&trust_realm)
    {
        sid = realms.domain_sid(&trust_realm);
    }
    if !sid.is_empty() && !is_domain_sid(&sid) {
        badly("partnerSid must be a domain SID, S-1-5-21- and three numbers");
    }
    Partner {
        realm,
        r#type: kind,
        trust_realm,
        netbios,
        sid,
    }
}

fn suffixes_of(
    given: Option<&Json>,
    partner: &str,
    ours: &str,
    errors: &mut Vec<Problem>,
) -> Vec<String> {
    let named = match given {
        None => vec![partner.to_lowercase()],
        given => listed(given),
    };
    let named: Vec<String> = named
        .iter()
        .filter(|one| !one.is_empty())
        .map(|one| one.to_lowercase().trim_start_matches('.').to_string())
        .collect();
    for suffix in &named {
        let why = if !is_suffix(suffix) || suffix.len() > 253 {
            format!("suffix \"{suffix}\" is not a DNS name")
        } else if *suffix == ours.to_lowercase() {
            format!(
                "suffix \"{suffix}\" is this realm's own domain: routing it \
                 to a partner would refer every service of this realm away"
            )
        } else {
            continue;
        };
        errors.push((codes::STS_KRB_0219, why));
    }
    named
}

/// `validate(input, existing)`: the record as it would be written, a field
/// not given keeping its value, or everything that is wrong with it.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn validate(
    given: &Json,
    existing: Option<&Kept>,
    realms: &dyn Realms,
) -> Result<Checked, Vec<Problem>> {
    let mut errors: Vec<Problem> = Vec::new();
    let nothing = Kept::default();
    let before = existing.unwrap_or(&nothing);
    let pick = |name: &str| given.get(name).or_else(|| before.record.get(name));
    let ours = realms.ours();
    let partner = partner_of(&pick, realms, &mut errors);
    let attributes = attributes_of(pick("attributes"), &mut errors);
    let forest =
        forest(pick("forestTrustInfo"), &attributes).unwrap_or_else(|why| {
            errors.push((codes::STS_KRB_0237, why));
            Json::Null
        });
    let claims = match text(pick("claimsTransformation")) {
        none if none.is_empty() => "drop-all".to_string(),
        said => said,
    };
    if !CLAIMS_TRANSFORMATIONS.contains(&claims.as_str()) {
        errors.push((
            codes::STS_KRB_0238,
            format!(
                "claimsTransformation is one of {}; the rest of [MS-CTA]'s \
                 rule language is not implemented here",
                CLAIMS_TRANSFORMATIONS.join(", ")
            ),
        ));
    }
    let suffixes =
        suffixes_of(pick("suffixes"), &partner.realm, &ours, &mut errors);
    let etypes = enctypes_of(pick("enctypes"), realms, &mut errors);
    let mut sides = Vec::new();
    for label in SIDES {
        match key_side(given.get(label), label, &etypes, before) {
            Ok(side) => sides.push(side),
            Err(problem) => errors.push(problem),
        }
    }
    let or = |name: &str, other: &str| {
        if name.is_empty() {
            other.to_string()
        } else {
            name.to_string()
        }
    };
    if sides.len() == 2 && sides.iter().all(|one| one.side.is_null()) {
        let (us, them) = (or(&ours, "<us>"), or(&partner.realm, "<partner>"));
        errors.push((
            codes::STS_KRB_0221,
            format!(
                "a trust holds at least one key: incoming (krbtgt/{us}@{them}, \
                 accepting the partner's tickets) or outgoing \
                 (krbtgt/{them}@{us}, referring to the partner)"
            ),
        ));
    }
    // A changed enctype list cannot keep GENERATED keys made for the old one.
    if sides.len() == 2 {
        for (label, side) in SIDES.iter().zip(&sides) {
            let Some(keys) = side.secret["keys"].as_object() else {
                continue;
            };
            let missing: Vec<String> = etypes
                .iter()
                .filter(|e| !keys.contains_key(&e.to_string()))
                .map(|e| etype_name(*e))
                .collect();
            if given.get(*label).is_none() && !missing.is_empty() {
                errors.push((
                    codes::STS_KRB_0220,
                    format!(
                        "the {label} key was generated without {}; give it a \
                         new key with the new enctypes",
                        missing.join(", ")
                    ),
                ));
            }
        }
    }
    let [incoming, outgoing] = match <[Side; 2]>::try_from(sides) {
        Ok(both) if errors.is_empty() => both,
        _ => return Err(errors),
    };
    let enabled = pick("enabled")
        .is_none_or(|v| !matches!(text(Some(v)).as_str(), "" | "false"));
    // THE PREVIOUS INCOMING KEY a rotation keeps for its grace is carried
    // through any other write, and dropped with the incoming key.
    let keep = !incoming.side.is_null()
        && !before.record["previousIncoming"].is_null()
        && !before.secrets["previousIncoming"].is_null();
    let previous = |of: &Json| {
        if keep {
            of["previousIncoming"].clone()
        } else {
            Json::Null
        }
    };
    let at = now();
    let created = match text(before.record.get("createdAt")) {
        none if none.is_empty() => at.clone(),
        created => created,
    };
    let record = json!({
        "v": 1, "partnerRealm": partner.realm, "netbiosName": partner.netbios,
        "partnerSid": partner.sid, "type": partner.r#type,
        "partnerTrustRealm": partner.trust_realm,
        "attributes": once(&attributes), "suffixes": once(&suffixes),
        "enctypes": once(&etypes), "incoming": incoming.side,
        "outgoing": outgoing.side, "forestTrustInfo": forest,
        "claimsTransformation": claims,
        "previousIncoming": previous(&before.record), "enabled": enabled,
        "createdAt": created, "updatedAt": at,
    });
    let mut shown = Map::new();
    for (label, side) in SIDES.iter().zip([&incoming, &outgoing]) {
        if let Some(keys) = &side.shown {
            shown.insert(label.to_string(), keys.clone());
        }
    }
    let secrets = json!({
        "incoming": incoming.secret, "outgoing": outgoing.secret,
        "previousIncoming": previous(&before.secrets),
    });
    Ok(Checked {
        kept: Kept { record, secrets },
        shown: if shown.is_empty() {
            Json::Null
        } else {
            Json::Object(shown)
        },
    })
}

/// `retire()`: the incoming key a rotation replaces goes into the previous
/// slot, retired now.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn retire(checked: &mut Checked, was: &Kept) {
    let (side, secret) = (&was.record["incoming"], &was.secrets["incoming"]);
    if side.is_null() || secret.is_null() {
        return;
    }
    checked.kept.record["previousIncoming"] = json!({
        "kvno": side["kvno"], "source": side["source"],
        "setAt": side["setAt"], "retiredAt": now(),
    });
    checked.kept.secrets["previousIncoming"] = secret.clone();
}

/// `attributeMask()`.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn mask(record: &Json) -> u32 {
    let names = record["attributes"].as_array().into_iter().flatten();
    names.fold(0, |mask, name| {
        let bit = ATTRIBUTE_BITS.iter().find(|(known, _)| *name == **known);
        mask | bit.map_or(0, |(_, bit)| *bit)
    })
}

/// `directionOf()`: 1 is inbound, 2 outbound.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn direction(record: &Json) -> usize {
    usize::from(!record["incoming"].is_null())
        | (usize::from(!record["outgoing"].is_null()) << 1)
}
