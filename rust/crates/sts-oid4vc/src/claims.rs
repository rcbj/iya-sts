// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `vc_claims.ts` and `country_codes.js`: which attributes of a person an
//! issued credential asserts, as which claims, and where each value comes
//! from. The person's invented values (`personaFor()`) and the reading of
//! the directory are the caller's.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use serde_json::{json, Map, Value as Json};

use crate::configs::Format;
use crate::js;

/// How a directory value is written in a claim (`toClaim`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum As {
    Text,
    /// `YYYYMMDD` as `YYYY-MM-DD`.
    Date,
    /// ICAO Doc 9303's nationality.
    Icao,
    /// ISO 3166-1 alpha-3.
    Alpha3,
    /// RFC 4517 section 3.3.28's `$` as a new line.
    Lines,
    /// An E.164 number with no `+`.
    Digits,
    /// ISO/IEC 5218 as OpenID Connect Core 5.1 words it.
    Gender,
}

/// A row of the catalogue (`CatalogueRow`).
#[derive(Debug, PartialEq, Eq)]
pub struct Row {
    pub ldap: &'static str,
    /// Where the attribute is defined.
    pub schema: &'static str,
    pub claim: &'static [&'static str],
    pub label: &'static str,
    /// The member of the persona that stands in for it, or empty.
    pub from: &'static str,
    /// Its term in the ldp_vc context, or empty.
    pub ldp_term: &'static str,
    pub reads: As,
    pub by_default: bool,
}

#[allow(clippy::too_many_arguments)]
const fn row(
    ldap: &'static str,
    schema: &'static str,
    claim: &'static [&'static str],
    label: &'static str,
    from: &'static str,
    ldp_term: &'static str,
    reads: As,
    by_default: bool,
) -> Row {
    Row {
        ldap,
        schema,
        claim,
        label,
        from,
        ldp_term,
        reads,
        by_default,
    }
}

/// `VC_ATTRIBUTES`, in Node's order.
#[rustfmt::skip]
pub static CATALOGUE: [Row; 40] = [
    row("givenName", "RFC 4519 2.12", &["given_name"], "Given name", "given", "given_name", As::Text, true),
    row("sn", "RFC 4519 2.32", &["family_name"], "Family name", "family", "family_name", As::Text, true),
    row("mail", "RFC 4524 2.16", &["email"], "Email address", "email", "email", As::Text, true),
    row("schacDateOfBirth", "SCHAC 1.5.0 (not RFC 4519)", &["birthdate"], "Date of birth", "birth", "birthDate", As::Date, true),
    row("schacCountryOfCitizenship", "SCHAC 1.5.0 (not RFC 4519)", &["nationalities"], "Nationalities", "country", "nationality", As::Icao, true),
    row("street", "RFC 4519 2.34", &["address", "street_address"], "Street address", "street", "streetAddress", As::Text, true),
    row("l", "RFC 4519 2.16", &["address", "locality"], "Locality", "locality", "locality", As::Text, true),
    row("st", "RFC 4519 2.33", &["address", "region"], "Region", "region", "region", As::Text, true),
    row("postalCode", "RFC 4519 2.24", &["address", "postal_code"], "Postal code", "postalCode", "", As::Text, true),
    row("c", "RFC 4519 2.2", &["address", "country"], "Country", "country", "country", As::Text, true),
    row("postalAddress", "RFC 4519 2.23", &["address", "formatted"], "Formatted address", "formatted", "", As::Lines, false),
    row("cn", "RFC 4519 2.3", &["name"], "Full name", "display", "", As::Text, false),
    row("displayName", "RFC 2798 2.3", &["nickname"], "Display name", "given", "", As::Text, false),
    row("uid", "RFC 4519 2.39", &["preferred_username"], "User id", "username", "", As::Text, false),
    row("telephoneNumber", "RFC 4519 2.35", &["phone_number"], "Telephone number", "phone", "", As::Text, false),
    row("mobile", "RFC 4524 2.18", &["msisdn"], "Mobile number (MSISDN)", "mobile", "", As::Digits, false),
    row("title", "RFC 4519 2.38", &["job_title"], "Job title", "title", "", As::Text, false),
    row("schacPersonalTitle", "SCHAC 1.5.0 (not RFC 4519)", &["title"], "Title (honorific)", "honorific", "", As::Text, false),
    row("salutation", "this service's own (no standard type)", &["salutation"], "Salutation", "salutation", "", As::Text, false),
    row("birthFamilyName", "this service's own (no standard type)", &["birth_family_name"], "Family name at birth", "family", "", As::Text, false),
    row("birthGivenName", "this service's own (no standard type)", &["birth_given_name"], "Given name at birth", "given", "", As::Text, false),
    row("birthMiddleName", "this service's own (no standard type)", &["birth_middle_name"], "Middle name at birth", "", "", As::Text, false),
    row("alsoKnownAs", "this service's own (no standard type)", &["also_known_as"], "Also known as", "", "", As::Text, false),
    row("placeOfBirthCountry", "this service's own (no standard type)", &["place_of_birth", "country"], "Country of birth", "country", "", As::Alpha3, false),
    row("placeOfBirthRegion", "this service's own (no standard type)", &["place_of_birth", "region"], "Region of birth", "region", "", As::Text, false),
    row("placeOfBirthLocality", "this service's own (no standard type)", &["place_of_birth", "locality"], "Locality of birth", "locality", "", As::Text, false),
    row("o", "RFC 4519 2.19", &["organization"], "Organization", "organization", "", As::Text, false),
    row("ou", "RFC 4519 2.20", &["organizational_unit"], "Organizational unit", "unit", "", As::Text, false),
    row("departmentNumber", "RFC 2798 2.2", &["department"], "Department", "department", "", As::Text, false),
    row("employeeNumber", "RFC 2798 2.4", &["employee_number"], "Employee number", "employeeNumber", "", As::Text, false),
    row("employeeType", "RFC 2798 2.5", &["employee_type"], "Employee type", "employeeType", "", As::Text, false),
    row("preferredLanguage", "RFC 2798 2.7", &["locale"], "Locale", "locale", "", As::Text, false),
    row("labeledURI", "RFC 2079", &["website"], "Web page", "website", "", As::Text, false),
    row("middleName", "this service's own (no standard type)", &["middle_name"], "Middle name", "middle", "", As::Text, false),
    row("schacGender", "SCHAC 1.5.0 (not RFC 4519)", &["gender"], "Gender", "gender", "", As::Gender, false),
    row("timeZone", "this service's own (no standard type)", &["zoneinfo"], "Time zone", "zoneinfo", "", As::Text, false),
    row("pictureUrl", "this service's own (no standard type)", &["picture"], "Picture URL", "picture", "", As::Text, false),
    row("profileUrl", "this service's own (no standard type)", &["profile"], "Profile page URL", "profile", "", As::Text, false),
    row("description", "RFC 4519 2.5", &["description"], "Description", "", "", As::Text, false),
    row("employeeStatus", "this service's own (no standard type)", &["employee_status"], "Employee status", "employeeStatus", "", As::Text, false),
];

const COUNTRIES: &str = "\
    AD:AND AE:ARE AF:AFG AG:ATG AI:AIA AL:ALB AM:ARM AO:AGO AQ:ATA AR:ARG \
    AS:ASM AT:AUT AU:AUS AW:ABW AX:ALA AZ:AZE BA:BIH BB:BRB BD:BGD BE:BEL \
    BF:BFA BG:BGR BH:BHR BI:BDI BJ:BEN BL:BLM BM:BMU BN:BRN BO:BOL BQ:BES \
    BR:BRA BS:BHS BT:BTN BV:BVT BW:BWA BY:BLR BZ:BLZ CA:CAN CC:CCK CD:COD \
    CF:CAF CG:COG CH:CHE CI:CIV CK:COK CL:CHL CM:CMR CN:CHN CO:COL CR:CRI \
    CU:CUB CV:CPV CW:CUW CX:CXR CY:CYP CZ:CZE DE:DEU DJ:DJI DK:DNK DM:DMA \
    DO:DOM DZ:DZA EC:ECU EE:EST EG:EGY EH:ESH ER:ERI ES:ESP ET:ETH FI:FIN \
    FJ:FJI FK:FLK FM:FSM FO:FRO FR:FRA GA:GAB GB:GBR GD:GRD GE:GEO GF:GUF \
    GG:GGY GH:GHA GI:GIB GL:GRL GM:GMB GN:GIN GP:GLP GQ:GNQ GR:GRC GS:SGS \
    GT:GTM GU:GUM GW:GNB GY:GUY HK:HKG HM:HMD HN:HND HR:HRV HT:HTI HU:HUN \
    ID:IDN IE:IRL IL:ISR IM:IMN IN:IND IO:IOT IQ:IRQ IR:IRN IS:ISL IT:ITA \
    JE:JEY JM:JAM JO:JOR JP:JPN KE:KEN KG:KGZ KH:KHM KI:KIR KM:COM KN:KNA \
    KP:PRK KR:KOR KW:KWT KY:CYM KZ:KAZ LA:LAO LB:LBN LC:LCA LI:LIE LK:LKA \
    LR:LBR LS:LSO LT:LTU LU:LUX LV:LVA LY:LBY MA:MAR MC:MCO MD:MDA ME:MNE \
    MF:MAF MG:MDG MH:MHL MK:MKD ML:MLI MM:MMR MN:MNG MO:MAC MP:MNP MQ:MTQ \
    MR:MRT MS:MSR MT:MLT MU:MUS MV:MDV MW:MWI MX:MEX MY:MYS MZ:MOZ NA:NAM \
    NC:NCL NE:NER NF:NFK NG:NGA NI:NIC NL:NLD NO:NOR NP:NPL NR:NRU NU:NIU \
    NZ:NZL OM:OMN PA:PAN PE:PER PF:PYF PG:PNG PH:PHL PK:PAK PL:POL PM:SPM \
    PN:PCN PR:PRI PS:PSE PT:PRT PW:PLW PY:PRY QA:QAT RE:REU RO:ROU RS:SRB \
    RU:RUS RW:RWA SA:SAU SB:SLB SC:SYC SD:SDN SE:SWE SG:SGP SH:SHN SI:SVN \
    SJ:SJM SK:SVK SL:SLE SM:SMR SN:SEN SO:SOM SR:SUR SS:SSD ST:STP SV:SLV \
    SX:SXM SY:SYR SZ:SWZ TC:TCA TD:TCD TF:ATF TG:TGO TH:THA TJ:TJK TK:TKL \
    TL:TLS TM:TKM TN:TUN TO:TON TR:TUR TT:TTO TV:TUV TW:TWN TZ:TZA UA:UKR \
    UG:UGA UM:UMI US:USA UY:URY UZ:UZB VA:VAT VC:VCT VE:VEN VG:VGB VI:VIR \
    VN:VNM VU:VUT WF:WLF WS:WSM YE:YEM YT:MYT ZA:ZAF ZM:ZMB ZW:ZWE";

static ALPHA3: LazyLock<HashMap<&'static str, &'static str>> =
    LazyLock::new(|| {
        COUNTRIES
            .split_whitespace()
            .filter_map(|pair| pair.split_once(':'))
            .collect()
    });

/// `alpha3()`: an unknown country is answered as it is held.
#[tracing::instrument(level = "trace")]
pub fn alpha3(value: &str) -> String {
    let text = value.trim_matches(js::is_space);
    let found = ALPHA3.get(text.to_uppercase().as_str());
    found.map_or(text, |code| *code).to_string()
}

/// `icaoNationality()`: alpha-3, but for Germany.
#[tracing::instrument(level = "trace")]
pub fn icao_nationality(value: &str) -> String {
    if value.trim_matches(js::is_space).eq_ignore_ascii_case("DE") {
        return "D".to_string();
    }
    alpha3(value)
}

fn digits(value: &str) -> String {
    value.chars().filter(char::is_ascii_digit).collect()
}

impl As {
    /// `toClaim()`.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn write(self, value: &str) -> String {
        match self {
            As::Text => value.to_string(),
            As::Icao => icao_nationality(value),
            As::Alpha3 => alpha3(value),
            As::Lines => value.replace('$', "\n"),
            As::Digits => digits(value),
            As::Date => match digits(value) {
                all if all.len() >= 8 => {
                    format!("{}-{}-{}", &all[..4], &all[4..6], &all[6..8])
                }
                _ => value.to_string(),
            },
            As::Gender => match value.trim_matches(js::is_space) {
                "0" => "not known",
                "1" => "male",
                "2" => "female",
                "9" => "not applicable",
                _ => value,
            }
            .to_string(),
        }
    }
}

/// `DEFAULT_SELECTION`, as the realm's selection holds it: lower case.
#[tracing::instrument(level = "debug")]
pub fn default_selection() -> Vec<String> {
    CATALOGUE
        .iter()
        .filter(|row| row.by_default)
        .map(|row| row.ldap.to_lowercase())
        .collect()
}

/// `selectedRows()`: the rows a selection names, in the catalogue's order.
#[tracing::instrument(level = "debug", skip_all)]
pub fn selected(names: &[String]) -> Vec<&'static Row> {
    let held: HashSet<String> =
        names.iter().map(|name| name.to_lowercase()).collect();
    CATALOGUE
        .iter()
        .filter(|row| held.contains(&row.ldap.to_lowercase()))
        .collect()
}

/// An application's selection that is not names of the catalogue.
#[derive(Debug, PartialEq)]
pub struct NotListed;

/// `applicationRows()`: an application's own selection, out of its
/// `vcCredentialClaimAttributes`. `Err` is a value that is not a JSON array
/// of names in the catalogue, which the caller says and ignores.
#[tracing::instrument(level = "debug", skip_all)]
pub fn application_rows(
    raw: &str,
) -> Result<Option<Vec<&'static Row>>, NotListed> {
    if raw.trim_matches(js::is_space).is_empty() {
        return Ok(None);
    }
    let Ok(Json::Array(named)) = serde_json::from_str(raw) else {
        return Err(NotListed);
    };
    let mut wanted = Vec::new();
    for one in &named {
        let name = match one {
            Json::Null => continue,
            other => js::text(Some(other)),
        };
        let name = name.trim_matches(js::is_space).to_lowercase();
        if name.is_empty() {
            continue;
        }
        if !CATALOGUE.iter().any(|row| row.ldap.to_lowercase() == name) {
            return Err(NotListed);
        }
        wanted.push(name);
    }
    Ok(Some(selected(&wanted)))
}

fn shown(path: Vec<&str>, row: &Row) -> Json {
    json!({
        "path": path,
        "display": [{ "locale": "en-US", "name": row.label }],
    })
}

/// `pathOfRow()` for a format whose claims are this catalogue's: an mdoc's
/// are its elements (`mdoc_issue.rs`).
fn path_of(row: &Row, format: Format) -> Option<Vec<&'static str>> {
    match format {
        Format::LdpVc if row.ldp_term.is_empty() => None,
        Format::LdpVc => Some(vec!["credentialSubject", row.ldp_term]),
        Format::JwtVcJson => {
            let mut path = vec!["credentialSubject"];
            path.extend(row.claim);
            Some(path)
        }
        Format::SdJwtVc | Format::MsoMdoc => Some(row.claim.to_vec()),
    }
}

/// `advertisedClaims()`: the `claims` of the Credential Issuer Metadata.
#[tracing::instrument(level = "debug", skip(rows))]
pub fn advertised(rows: &[&'static Row], format: Format) -> Json {
    rows.iter()
        .filter_map(|row| Some(shown(path_of(row, format)?, row)))
        .collect()
}

/// `parseClaimsDescriptions()`: the claims an authorization detail asks for
/// (Appendix A.1), or why it cannot be granted; `Null` where it names none.
/// Each path is one this issuer's metadata advertises for the format.
#[tracing::instrument(level = "debug", skip_all)]
pub fn asked_for(
    raw: &Json,
    advertised: &Json,
    config_id: &str,
) -> Result<Json, String> {
    if raw.is_null() {
        return Ok(Json::Null);
    }
    let Some(asked) = raw.as_array().filter(|all| !all.is_empty()) else {
        return Err("the claims member of an authorization detail must be a \
                    non-empty array of claims description objects (OID4VCI \
                    Appendix A.1)."
            .into());
    };
    let known: Vec<&Json> = advertised
        .as_array()
        .into_iter()
        .flatten()
        .map(|one| &one["path"])
        .collect();
    let mut out: Vec<Json> = Vec::new();
    let mut unknown: Vec<String> = Vec::new();
    for (i, one) in asked.iter().enumerate() {
        if !one.is_object() {
            return Err(format!(
                "claims[{i}] is not a claims description object."
            ));
        }
        let path = &one["path"];
        let Some(parts) = path.as_array().filter(|all| !all.is_empty()) else {
            return Err(format!(
                "claims[{i}].path must be a non-empty claims path pointer \
                 array (OID4VCI Appendix B)."
            ));
        };
        let bad = parts.iter().position(|part| {
            !(part.is_string()
                || part.is_null()
                || part.as_f64().is_some_and(|n| n.fract() == 0.0))
        });
        if let Some(j) = bad {
            return Err(format!(
                "claims[{i}].path[{j}] must be a string, null or an integer \
                 (OID4VCI Appendix B)."
            ));
        }
        if out.iter().any(|seen| &seen["path"] == path) {
            return Err(format!(
                "the claim {path} is described twice; OID4VCI Appendix A.3 \
                 says a repeated claims description MUST abort the \
                 processing."
            ));
        }
        let mut entry = json!({ "path": path });
        match one.get("mandatory") {
            None => {}
            Some(Json::Bool(must)) => entry["mandatory"] = json!(must),
            Some(_) => {
                return Err(format!("claims[{i}].mandatory must be a boolean."))
            }
        }
        if !known.contains(&path) {
            unknown.push(path.to_string());
        }
        out.push(entry);
    }
    if unknown.is_empty() {
        return Ok(Json::Array(out));
    }
    Err(format!(
        "this issuer does not advertise {} for credential_configuration_id \
         \"{config_id}\". Its metadata lists the claims it can carry in \
         credential_configurations_supported.",
        unknown.join(", ")
    ))
}

/// `rowsForPaths()`: the rows an authorization's `claims` paths name.
/// `element` is the path an mdoc carries a claim at, if it does.
#[tracing::instrument(level = "debug", skip_all)]
pub fn rows_for_paths(
    rows: &[&'static Row],
    paths: &[Json],
    format: Format,
    element: &dyn Fn(&str) -> Option<Json>,
) -> Vec<&'static Row> {
    let named = |row: &Row| {
        let path = match format {
            Format::MsoMdoc => match row.claim {
                [claim] => element(claim),
                _ => None,
            },
            _ => path_of(row, format).map(|path| json!(path)),
        };
        path.is_some_and(|path| paths.contains(&path))
    };
    rows.iter().copied().filter(|row| named(row)).collect()
}

/// What is known of the person a credential is about.
pub struct Known<'a> {
    /// The claims of the access token.
    pub token: &'a Json,
    /// Their directory entry, by attribute name in lower case.
    pub entry: Option<&'a HashMap<String, Vec<String>>>,
    /// `personaFor()`, in a realm that invents values.
    pub persona: Option<&'a Json>,
}

/// `setPath()`: a value under the path a claim is carried at.
// A hot path: once a claim; no span.
pub fn put(target: &mut Map<String, Json>, path: &[&str], value: Json) {
    match path {
        [] => {}
        [name] => {
            target.insert((*name).to_string(), value);
        }
        [name, rest @ ..] => {
            let node = target
                .entry(*name)
                .or_insert_with(|| Json::Object(Map::new()));
            if !node.is_object() {
                *node = Json::Object(Map::new());
            }
            if let Json::Object(node) = node {
                put(node, rest, value);
            }
        }
    }
}

/// What is said of a person under one row.
#[derive(Clone, Debug, PartialEq)]
pub struct Said {
    pub value: Json,
    /// The value it was made from.
    pub raw: String,
    /// `access token`, `directory` or `generated`.
    pub source: &'static str,
}

/// `valueFor()`: the access token first, then the directory, then the
/// persona.
// A hot path: once a row of every token; no span.
pub fn value_for(row: &Row, known: &Known) -> Option<Said> {
    let said = |value, raw, source| Said { value, raw, source };
    if let [claim] = row.claim {
        let said = known.token.get(*claim).and_then(Json::as_str);
        if let Some(said) = said.filter(|said| !said.is_empty()) {
            return Some(Said {
                value: json!(said),
                raw: said.to_string(),
                source: "access token",
            });
        }
    }
    let multi = row.ldap == "schacCountryOfCitizenship";
    let stored = known
        .entry
        .and_then(|entry| entry.get(&row.ldap.to_lowercase()));
    if let Some(stored) = stored {
        if multi {
            let values: Vec<&String> =
                stored.iter().filter(|one| !one.is_empty()).collect();
            if let Some(first) = values.first() {
                let all: Vec<String> =
                    values.iter().map(|one| row.reads.write(one)).collect();
                return Some(said(json!(all), (*first).clone(), "directory"));
            }
        }
        if let Some(raw) = stored.first().filter(|raw| !raw.is_empty()) {
            let value = json!(row.reads.write(raw));
            return Some(said(value, raw.clone(), "directory"));
        }
    }
    if row.from.is_empty() {
        return None;
    }
    let raw = js::or_empty(known.persona?.get(row.from));
    if raw.is_empty() {
        return None;
    }
    let value = row.reads.write(&raw);
    let value = if multi { json!([value]) } else { json!(value) };
    Some(said(value, raw, "generated"))
}

/// `subjectClaimsFor()`: the claims about a person, without `sub`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn subject_claims(
    rows: &[&'static Row],
    known: &Known,
) -> Map<String, Json> {
    subject_report(rows, known).0
}

/// The same, with what an administrator is shown of each: its attribute,
/// its claim and value, and where that came from.
#[tracing::instrument(level = "debug", skip_all)]
pub fn subject_report(
    rows: &[&'static Row],
    known: &Known,
) -> (Map<String, Json>, Vec<Json>) {
    let (mut out, mut report) = (Map::new(), Vec::new());
    for row in rows {
        let Some(Said { value, raw, source }) = value_for(row, known) else {
            continue;
        };
        report.push(json!({
            "ldap": row.ldap, "claim": row.claim.join("."), "value": value,
            "source": source, "ldpTerm": row.ldp_term,
        }));
        put(&mut out, row.claim, value);
        // The Claims Registration's `address.country_code`: the country
        // once more, as alpha-3.
        if row.ldap == "c" {
            let code = json!(alpha3(&raw));
            report.push(json!({
                "ldap": row.ldap, "claim": "address.country_code",
                "value": code, "source": source, "ldpTerm": null,
            }));
            put(&mut out, &["address", "country_code"], code);
        }
    }
    (out, report)
}

/// The catalogue's row of an attribute, however its name is cased.
#[tracing::instrument(level = "debug")]
pub fn listed(name: &str) -> Option<&'static Row> {
    let wanted = name.trim_matches(js::is_space).to_lowercase();
    CATALOGUE
        .iter()
        .find(|row| row.ldap.to_lowercase() == wanted)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // tests
mod tests {
    use super::*;

    fn entry(pairs: &[(&str, &[&str])]) -> HashMap<String, Vec<String>> {
        pairs
            .iter()
            .map(|(name, values)| {
                let values = values.iter().map(|v| v.to_string()).collect();
                (name.to_string(), values)
            })
            .collect()
    }

    #[test]
    fn the_token_is_believed_before_the_directory_and_it_before_the_persona() {
        let held = entry(&[
            ("sn", &["Osei"]),
            ("givenname", &["Kwame"]),
            ("c", &["GH"]),
            ("schaccountryofcitizenship", &["GH", "", "de"]),
            ("schacdateofbirth", &["19700102"]),
        ]);
        let persona = json!({ "street": "1 High St", "family": "No" });
        let token = json!({ "given_name": "K.", "address": "elsewhere" });
        let known = |persona| Known {
            token: &token,
            entry: Some(&held),
            persona,
        };
        let rows = selected(&default_selection());
        let claims = subject_claims(&rows, &known(Some(&persona)));
        assert_eq!(
            Json::Object(claims),
            json!({
                "given_name": "K.", "family_name": "Osei",
                "birthdate": "1970-01-02", "nationalities": ["GHA", "D"],
                "address": { "street_address": "1 High St",
                             "country": "GH", "country_code": "GHA" },
            })
        );
        let bare = subject_claims(&rows, &known(None));
        assert!(bare["address"].get("street_address").is_none());
    }

    #[test]
    fn an_applications_selection_is_names_of_the_catalogue_or_nothing() {
        assert_eq!(application_rows("  "), Ok(None));
        let rows = application_rows(r#"["MAIL", null, "sn"]"#).unwrap();
        let names: Vec<_> = rows.unwrap().iter().map(|r| r.ldap).collect();
        assert_eq!(names, ["sn", "mail"]);
        for bad in ["mail", "{}", r#"["shoeSize"]"#] {
            assert_eq!(application_rows(bad), Err(NotListed), "{bad}");
        }
    }

    #[test]
    fn a_path_is_matched_in_the_shape_its_format_advertises() {
        let rows = selected(&default_selection());
        let asked = [json!(["credentialSubject", "address", "locality"])];
        let none = |_: &str| None;
        let of = |format| rows_for_paths(&rows, &asked, format, &none);
        assert_eq!(of(Format::JwtVcJson)[0].ldap, "l");
        assert!(of(Format::SdJwtVc).is_empty());
        let ldp = advertised(&rows, Format::LdpVc);
        assert_eq!(ldp.as_array().unwrap().len(), 9);
    }

    #[test]
    fn every_country_is_read_once() {
        assert_eq!(ALPHA3.len(), 249);
        assert_eq!(alpha3(" gb "), "GBR");
        assert_eq!(alpha3("Wales"), "Wales");
    }
}
