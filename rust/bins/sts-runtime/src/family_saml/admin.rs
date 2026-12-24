// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! SAML ON `/admin-api`: `GET /admin-api/saml2` (`admin_views.ts`'
//! `saml2Json()`), `POST /admin-api/saml2/{action}` (`admin_actions.ts`'
//! `saml2Action()`) and `GET /admin-api/saml-idp-initiated`.
//!
//! An act here writes under the turn its request holds already
//! ([`crate::family::Door::act_in_turn`]), and one that signs or dials waits
//! for it, so none of this runs on a crypto thread.

use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::paging::{Options, Paging};
use sts_mgmt_api::setup::Answered;
use sts_registers::applications::checks::values::{
    saml_certificate_base64, saml_certificate_problem,
};
use sts_registers::applications::write::{How, OBSERVED_CERTIFICATE_ATTRIBUTE};
use sts_registers::applications::Marked;
use sts_saml::sp_metadata::{values_of, Family as Profile, Origin, Refused};

use super::refresh::Asker;
use super::{first, parties, text, Fields, Saml};
use crate::launch_links;

/// The kind of application the profile keeps.
const SP_KIND: &str = "saml2-service-provider";
const SIGNING: &str = "samlSigningCertificate";

/// `{ ok: false, errors }` and its code.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn no(code: ErrorCode, why: impl Into<String>) -> Marked {
    Marked {
        answer: json!({ "ok": false, "errors": [why.into()] }),
        code: Some(code),
    }
}

/// `refusedBy(code, result)`: a refusal keeps its own code.
fn refused_by(code: ErrorCode, mut made: Marked) -> Marked {
    if made.answer["ok"] != json!(true) && made.code.is_none() {
        made.code = Some(code);
    }
    made
}

fn consumed(done: Result<Map<String, Json>, Refused>) -> Marked {
    match done {
        Ok(done) => Marked {
            answer: done.into(),
            code: None,
        },
        Err(why) => no(why.code, why.sentence),
    }
}

/// What a request's body says by a name, or ''.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn said(body: &Json, name: &str) -> String {
    text(&body[name])
}

#[tracing::instrument(level = "debug", skip(asked))]
pub(super) fn query(asked: &Asked<'_>, name: &str) -> String {
    let value = match asked.query.get(name) {
        Some(Json::Array(all)) => all.first(),
        other => other,
    };
    value.map(text).unwrap_or_default().trim().to_string()
}

/// The endpoints of the console's SAML page (`protocol_endpoints.ts`'
/// `/admin/saml2`): what each is called, its route and its methods.
const ENDPOINTS: [(&str, &str, &[&str]); 18] = [
    ("What the profile is", "/saml2", GET),
    ("Identity provider metadata", "/saml2/metadata", GET),
    (
        "Identity provider metadata for ONE service provider",
        "/saml2/metadata/:sp",
        GET,
    ),
    ("Single Sign-On service", "/saml2/sso", BOTH),
    (
        "Single Sign-On service for ONE service provider",
        "/saml2/sso/:sp",
        BOTH,
    ),
    ("Artifact Resolution Service", "/saml2/ars", BOTH),
    (
        "Artifact Resolution Service for ONE service provider",
        "/saml2/ars/:sp",
        POST,
    ),
    ("Single Logout service", "/saml2/slo", BOTH),
    (
        "Single Logout service for ONE service provider",
        "/saml2/slo/:sp",
        BOTH,
    ),
    ("What the profile is", "/saml11", GET),
    ("Identity provider metadata", "/saml11/metadata", GET),
    (
        "Identity provider metadata for ONE relying party",
        "/saml11/metadata/:rp",
        GET,
    ),
    ("Inter-site transfer service", "/saml11/sso", BOTH),
    (
        "Inter-site transfer service for ONE relying party",
        "/saml11/sso/:rp",
        BOTH,
    ),
    ("SAML responder (SOAP)", "/saml11/responder", BOTH),
    (
        "SAML responder for ONE relying party",
        "/saml11/responder/:rp",
        POST,
    ),
    ("Security Token Service", "/sts", BOTH),
    ("Passive requestor endpoint", "/wsfed", BOTH),
];
const GET: &[&str] = &["GET"];
const POST: &[&str] = &["POST"];
const BOTH: &[&str] = &["GET", "POST"];

/// `protocolEndpoints`, added to an answer that mirrors the SAML page as
/// `sendJson()` adds it.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn with_endpoints(mut body: Json, asked: &Asked<'_>) -> Json {
    let rows: Vec<Json> = ENDPOINTS
        .iter()
        .map(|(name, route, methods)| {
            // `urlOf()`: a parameter is `{sp}` in an address.
            let address = match route.split_once(':') {
                Some((path, name)) => format!("{path}{{{name}}}"),
                None => route.to_string(),
            };
            json!({
                "name": name, "methods": methods, "route": route,
                "url": format!("{}{address}", asked.base),
            })
        })
        .collect();
    if body.is_object() {
        body["protocolEndpoints"] = Json::Array(rows);
    }
    body
}

/// One page of `rows`, and its paging.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn paged(
    asked: &Asked<'_>,
    name: &str,
    noun: &str,
    rows: &[Json],
) -> (Vec<Json>, Json) {
    let (rows, mut said, offset) = page_of(asked, name, noun, rows);
    // The register's own pages say where the page starts; the page of
    // sign-in links does not.
    if !name.starts_with("idpInitiated") {
        said["offset"] = json!(offset);
    }
    (rows, said)
}

/// One page of `rows` and its paging, as `pagingJson()` writes it, with
/// where the page starts.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn page_of(
    asked: &Asked<'_>,
    name: &str,
    noun: &str,
    rows: &[Json],
) -> (Vec<Json>, Json, i64) {
    let options = Options {
        name,
        noun,
        ..Options::default()
    };
    let paging = Paging::of(asked.query, rows.len(), options);
    (paging.slice(rows).to_vec(), paging.to_json(), paging.offset)
}

/// The act's answer as `/admin-api` gives it.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn acted(made: Marked, otherwise: ErrorCode) -> Answered {
    let ok = made.answer["ok"] == json!(true);
    Answered {
        status: if ok { 200 } else { 400 },
        body: made.answer,
        code: (!ok).then(|| made.code.unwrap_or(otherwise)),
    }
}

#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn shown(body: Json) -> Answered {
    Answered {
        status: 200,
        body,
        code: None,
    }
}

/// `verificationOf()`.
fn verification(value: &str) -> Json {
    let parts: Vec<&str> = value.split(' ').collect();
    let at = |i: usize| match parts.get(i) {
        Some(&"-") | None => "",
        Some(one) => one,
    };
    json!({
        "outcome": parts.first().copied().unwrap_or(""),
        "binding": at(1),
        "signatureMethod": at(2),
        "weak": parts.get(3) == Some(&"weak"),
    })
}

impl Saml {
    /// The realm's applications of one kind, narrowed by `q`.
    #[tracing::instrument(level = "debug", skip(self, asked))]
    pub(crate) fn parties_of(
        &self,
        asked: &Asked<'_>,
        kind: &str,
    ) -> Vec<Json> {
        let needle = query(asked, "q").to_lowercase();
        let has = |row: &Json, name: &str| {
            text(&row[name]).to_lowercase().contains(&needle)
        };
        self.apps()
            .list()
            .into_iter()
            .filter(|row| values_of(row.get("kinds")).iter().any(|k| k == kind))
            .filter(|row| {
                needle.is_empty() || has(row, "identifier") || has(row, "name")
            })
            .collect()
    }

    /// The rows of the registry's own record a list shows as they are.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn counted(facts: &mut Json, row: &Json) {
        for name in [
            "name",
            "authentications",
            "sessions",
            "users",
            "firstSeen",
            "lastSeen",
        ] {
            facts[name] = row[name].clone();
        }
    }

    // `saml2Facts(base, identifier)`.
    fn facts(&self, base: &str, sp: &str) -> Json {
        let at = self.endpoints(base, sp);
        json!({
            "identifier": sp,
            "slug": if sp.is_empty() {
                String::new()
            } else {
                parties::slug_of(sp)
            },
            "idpEntityId":
                crate::saml::issuer_of(&self.deps().settings, base),
            "metadataUrl": at.metadata,
            "ssoUrl": at.sso,
            "sloUrl": at.slo,
            "arsUrl": at.ars,
        })
    }

    /// `xmlRsaGrandfathered.view()`: the record of the keys registered
    /// before the floor has no reader here, so it is shown as not made.
    fn grandfathered(&self) -> Json {
        let honoured = self
            .deps()
            .settings
            .value_of("saml.xmlSignatureRsaHonourGrandfathered")
            .as_bool();
        json!({
            "recordedAt": "", "honoured": honoured, "keys": [], "people": 0,
        })
    }

    // `saml2ListJson()`.
    fn list(&self, asked: &Asked<'_>) -> Json {
        let rows = self.parties_of(asked, SP_KIND);
        let (rows, paging) = paged(asked, "", "service providers", &rows);
        let rows: Vec<Json> = rows
            .iter()
            .map(|row| {
                let fields = &row["fields"];
                let list = |name: &str| json!(values_of(fields.get(name)));
                let mut out = self.facts(asked.base, &text(&row["identifier"]));
                Self::counted(&mut out, row);
                out["assertionConsumerServices"] =
                    list("samlAssertionConsumerService");
                out["singleLogoutServices"] = list("samlSingleLogoutService");
                out["nameIdFormats"] = list("samlNameIdFormat");
                out["responseBindings"] = list("samlResponseBinding");
                out["lastRequestSigned"] =
                    json!(fields["samlAuthnRequestSigned"] == "TRUE");
                out["lastRequestVerification"] =
                    text(&fields["samlAuthnRequestVerification"])
                        .split(' ')
                        .next()
                        .unwrap_or("")
                        .into();
                out
            })
            .collect();
        let refused = self.metadata.refusal_list();
        let (refused, refused_paging) =
            paged(asked, "mdqRefused", "refused entityIDs", &refused);
        let (artifacts, pending) = self.stack.counts();
        json!({
            "serviceProviders": rows,
            "paging": paging,
            "unscopedMetadata": self.endpoints(asked.base, "").metadata,
            "settings": asked
                .setup
                .map(|setup| setup.page_settings("/admin/saml2")),
            "artifactsAwaitingResolution": artifacts,
            "requestsHeldForSignIn": pending,
            "mdqRefused": refused,
            "mdqRefusedPaging": refused_paging,
            "xmlRsaGrandfathered": self.grandfathered(),
            "kind": SP_KIND,
        })
    }

    // `saml2DetailJson()`.
    fn drawn(&self, asked: &Asked<'_>, sp: &str) -> Json {
        let row = self.apps().get(sp);
        let fields = self.fields_of(sp);
        let list = |name: &str| values_of(fields.get(name));
        let one = |name: &str| first(&fields, name);
        let mut out = self.facts(asked.base, sp);
        let certificates = list(SIGNING);
        let (required, why) = self.requirement(&fields).required();
        for (name, value) in [
            ("found", json!(row.is_some())),
            (
                "name",
                json!(row
                    .as_ref()
                    .map(|r| text(&r["name"]))
                    .unwrap_or_default()),
            ),
            (
                "authentications",
                row.as_ref()
                    .map(|r| r["authentications"].clone())
                    .filter(|n| !n.is_null())
                    .unwrap_or_else(|| json!(0)),
            ),
            (
                "assertionConsumerServices",
                json!(list("samlAssertionConsumerService")),
            ),
            (
                "singleLogoutServices",
                json!(list("samlSingleLogoutService")),
            ),
            ("nameIdFormats", json!(list("samlNameIdFormat"))),
            ("responseBindings", json!(list("samlResponseBinding"))),
            (
                "lastRequestSigned",
                json!(one("samlAuthnRequestSigned") == "TRUE"),
            ),
            (
                "lastRequestVerification",
                verification(&one("samlAuthnRequestVerification")),
            ),
            (
                "signingCertificate",
                json!(certificates.first().cloned().unwrap_or_default()),
            ),
            ("signingCertificates", json!(certificates)),
            (
                "observedSigningCertificate",
                json!(one(OBSERVED_CERTIFICATE_ATTRIBUTE)),
            ),
            (
                "signedRequestsRequired",
                json!({ "required": required, "why": why }),
            ),
            ("metadata", self.consumed_metadata(&fields, sp)),
        ] {
            out[name] = value;
        }
        out
    }

    // `consumedMetadataOf(fields, entityId)`.
    fn consumed_metadata(&self, fields: &Fields, sp: &str) -> Json {
        let one = |name: &str| first(fields, name);
        let list = |name: &str| values_of(fields.get(name));
        let on = |name: &str| one(name) == "TRUE";
        let fresh = self.metadata.freshness(fields).to_json();
        let consumed = one("samlSpMetadataConsumedAt");
        let (at, how) = consumed.split_once(' ').unwrap_or((&consumed, ""));
        let acs: Vec<Json> = list("samlAcsEndpoint")
            .iter()
            .map(|value| {
                let parts: Vec<&str> = value.split(' ').collect();
                let at = |i: usize| parts.get(i).copied().unwrap_or("");
                json!({
                    "index": if at(0) == "-" { "" } else { at(0) },
                    "isDefault": match at(1) {
                        "true" => json!(true),
                        "false" => json!(false),
                        _ => Json::Null,
                    },
                    "binding": at(2),
                    "location": parts.get(3..).unwrap_or_default().join(" "),
                })
            })
            .collect();
        let slo: Vec<Json> = list("samlSloEndpoint")
            .iter()
            .map(|value| {
                let mut parts = value.split(' ');
                let mut next = || parts.next().unwrap_or("");
                json!({
                    "binding": next(),
                    "location": next(),
                    "responseLocation": next(),
                })
            })
            .collect();
        let anchors = self.metadata.anchors(fields);
        json!({
            "state": fresh["state"],
            "stateWhy": fresh["why"],
            "expiresAt": fresh["expiresAt"],
            "staleAt": fresh["staleAt"],
            "refreshable": fresh["refreshable"],
            "refresh": self.metadata.status(sp),
            "refresherEnabled": self
                .deps()
                .settings
                .value_of("saml2.spMetadataRefresh")
                .as_bool(),
            "refresherRunning": self.metadata.running(),
            "trustAnchors": anchors.0,
            "trustAnchorProblems": anchors.1,
            "mdqUrl": self.metadata.mdq_url(sp),
            "consumed": !consumed.is_empty(),
            "consumedAt": at,
            "how": how.split(' ').next().unwrap_or(""),
            "url": one("samlSpMetadataUrl"),
            "signature": one("samlSpMetadataSignature"),
            "signingCertificateConfigured":
                !one("samlSpMetadataSigningCertificate").is_empty(),
            "validUntil": one("samlSpMetadataValidUntil"),
            "expired": fresh["state"] == "expired",
            "cacheDuration": one("samlSpMetadataCacheDuration"),
            "authnRequestsSigned": on("samlSpAuthnRequestsSigned"),
            "wantAssertionsSigned": on("samlSpWantAssertionsSigned"),
            "wantAssertionsEncrypted": on("samlSpWantAssertionsEncrypted"),
            "nameIdFormats": list("samlSpNameIdFormat"),
            "assertionConsumerServices": acs,
            "singleLogoutServices": slo,
            "encryptionCertificate":
                !list("samlEncryptionCertificate").is_empty(),
        })
    }

    // `samlIdpInitiatedJson()`.
    fn started_here(&self, asked: &Asked<'_>) -> Json {
        let apps = self.apps();
        let mut rows = Vec::new();
        for view in apps.list() {
            for row in launch_links::protocols_of(&view) {
                let id = text(&view["identifier"]);
                if row.id.starts_with("saml")
                    && launch_links::enabled(apps, &id, row)
                {
                    rows.push((id, row, view.clone()));
                }
            }
        }
        // `localeCompare()`, and SAML 2.0 before SAML 1.1.
        rows.sort_by(|a, b| {
            sts_registers::js::locale_compare(&a.0, &b.0)
                .then_with(|| b.1.id.cmp(a.1.id))
        });
        let rows: Vec<Json> = rows
            .iter()
            .map(|(id, row, view)| {
                let entity = values_of(view["fields"].get("samlEntityId"));
                let entity = entity.into_iter().next().unwrap_or_default();
                json!({
                    "identifier": id,
                    "name": text(&view["name"]),
                    "entityId":
                        if entity.is_empty() { id.clone() } else { entity },
                    "protocol": row.id,
                    "label": row.label,
                    "attribute": row.attribute,
                    "launchUrl":
                        launch_links::launch_url(asked.base, id, row.id),
                    "endpoint": launch_links::endpoint_url(
                        asked.base, view, row.id, "", false,
                    ),
                    "missing": launch_links::missing_of(apps, view, row),
                })
            })
            .collect();
        let (rows, paging) =
            paged(asked, "idpInitiated", "sign-in links", &rows);
        let switches: Vec<Json> = launch_links::PROTOCOLS
            .iter()
            .filter(|row| row.id.starts_with("saml"))
            .map(|row| {
                json!({
                    "protocol": row.id,
                    "label": row.label,
                    "setting": row.setting,
                    "attribute": row.attribute,
                    "enabled": launch_links::enabled(apps, "", row),
                })
            })
            .collect();
        json!({
            "idpInitiated": rows,
            "idpInitiatedPaging": paging,
            "realmSwitches": switches,
        })
    }

    /// One act on the register, under the turn the request holds. A refusal
    /// writes nothing.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn change(&self, mut work: impl FnMut() -> Marked) -> Marked {
        let done = self.shared.door.act_in_turn(
            |_| {
                let made = work();
                match made.answer["ok"] == json!(true) {
                    true => Ok(made),
                    false => Err(made),
                }
            },
            || {
                no(
                    codes::STS_REG_0005,
                    "The directory was being changed by somebody else. Try \
                     again.",
                )
            },
        );
        done.unwrap_or_else(|refused| refused)
    }

    fn update(&self, sp: &str, attribute: &str, mode: &str, v: &str) -> Marked {
        let change =
            json!({ "attribute": attribute, "mode": mode, "value": v });
        self.change(|| self.apps().update_application(sp, &change))
    }

    // `replaceSigningCertificates()`, as one act.
    fn replace_certificates(&self, sp: &str, value: &str) -> Marked {
        let wanted = saml_certificate_base64(value);
        self.change(|| {
            let apps = self.apps();
            let Some(row) = apps.get(sp) else {
                return no(
                    codes::STS_REG_0021,
                    format!(
                        "There is no application called \"{sp}\" in this \
                         registry. Register the service provider first."
                    ),
                );
            };
            let set = |mode: &str, value: &str| {
                let change = json!({
                    "attribute": SIGNING, "mode": mode, "value": value,
                });
                apps.update_application(sp, &change)
            };
            let (mut last, mut changed) = (None, false);
            if !wanted.is_empty() {
                let made = set("add", &wanted);
                if made.answer["ok"] != json!(true) {
                    return made;
                }
                changed = made.answer["changed"] == json!(true);
                last = Some(made);
            }
            let mut removed = 0;
            for one in values_of(row["fields"].get(SIGNING)) {
                if one != wanted {
                    last = Some(set("remove", &one));
                    removed += 1;
                    changed = true;
                }
            }
            let Some(mut last) = last else {
                return Marked {
                    answer: json!({
                        "ok": true, "changed": false, "application": row,
                        "message": "Nothing changed: samlSigningCertificate \
                                    was already empty.",
                    }),
                    code: None,
                };
            };
            last.answer["changed"] = json!(changed);
            last.answer["message"] = if !changed {
                "Nothing changed: samlSigningCertificate already held \
                 exactly this certificate."
                    .into()
            } else if !wanted.is_empty() {
                let others = match removed {
                    0 => String::new(),
                    n => format!(" ({n} other(s) removed)"),
                };
                format!(
                    "samlSigningCertificate now holds exactly this \
                     certificate{others}. This service provider's signatures \
                     are verified against it."
                )
                .into()
            } else {
                format!(
                    "samlSigningCertificate was cleared ({removed} removed). \
                     This service provider's signatures are now recorded and \
                     not verified."
                )
                .into()
            };
            last
        })
    }

    // `confirmSigningCertificate()` and `discardSigningCertificate()`.
    fn observed_certificate(&self, sp: &str, confirm: bool) -> Marked {
        let verb = if confirm { "confirm" } else { "discard" };
        let what = if confirm {
            "confirmed the observed signing certificate: it is on \
             samlSigningCertificate now, and this service provider's \
             signatures are verified against it from the next request"
        } else {
            "discarded the observed signing certificate. It was never \
             trusted; a signed request carrying it again records it again"
        };
        let made = self.change(|| {
            let apps = self.apps();
            let mut loaded = apps.load(sp);
            if !loaded.known {
                return no(
                    codes::STS_REG_0021,
                    format!(
                        "There is no application called \"{sp}\" in this \
                         registry."
                    ),
                );
            }
            let fields = &mut loaded.record.fields;
            let observed = first(fields, OBSERVED_CERTIFICATE_ATTRIBUTE);
            if observed.is_empty() {
                return no(
                    codes::STS_REG_0163,
                    format!(
                        "\"{sp}\" has no observed signing certificate, so \
                         there is nothing to {verb}. One is recorded when a \
                         signed request carries a certificate in its \
                         ds:KeyInfo that is not already registered."
                    ),
                );
            }
            if confirm {
                if let Some(weak) = apps.under_the_xml_rsa_floor(&observed) {
                    return no(
                        codes::STS_KEYS_0256,
                        format!(
                            "The observed certificate cannot be registered: \
                             {weak}. Discard it instead."
                        ),
                    );
                }
                let problem = saml_certificate_problem(apps, &observed);
                if !problem.is_empty() {
                    return no(
                        codes::STS_REG_0160,
                        format!(
                            "The observed certificate cannot be registered: \
                             {problem}. Discard it instead."
                        ),
                    );
                }
                let mut held = values_of(fields.get(SIGNING));
                if !held.contains(&observed) {
                    held.push(observed);
                }
                fields.insert(SIGNING.to_string(), json!(held));
            }
            fields.remove(OBSERVED_CERTIFICATE_ATTRIBUTE);
            if loaded.record.last_at == 0 {
                loaded.record.last_at = crate::family_oid4vc::now_ms();
            }
            if !apps.save(&mut loaded.record, &How::actor("")) {
                return no(
                    codes::STS_REG_0005,
                    "The application entry would not take the change.",
                );
            }
            Marked {
                answer: json!({
                    "ok": true, "changed": true,
                    "application": apps.view_after_write(sp, &loaded.record),
                    "message": format!("{what}."),
                }),
                code: None,
            }
        });
        if made.code.is_none() {
            self.audit(json!({
                "action": "application.update", "actor": "",
                "protocol": "console", "channel": "internal", "target": sp,
                "summary": format!("Application \"{sp}\": {what}"),
                "detail": {
                    "identifier": sp,
                    "attribute": OBSERVED_CERTIFICATE_ATTRIBUTE,
                    "mode": format!("{verb}-certificate"),
                    "editedByHand": true,
                },
            }));
            tracing::info!("applications: \"{sp}\" — {what}.");
        }
        made
    }

    /// `applications.createApplication()` from a profile's own page.
    #[tracing::instrument(level = "debug", skip(self, detail))]
    pub(crate) fn register(&self, detail: &Json, message: String) -> Marked {
        let made = self.change(|| self.apps().create_application(detail));
        if made.answer["ok"] != json!(true) {
            return refused_by(codes::STS_ADMIN_0530, made);
        }
        Marked {
            answer: json!({
                "ok": true,
                "application": made.answer["application"],
                "message": message,
            }),
            code: None,
        }
    }

    // `saml2Action()`.
    fn action(&self, asked: &Asked<'_>) -> Marked {
        let body = asked.body;
        let sp = said(body, "sp").trim().to_string();
        let value = said(body, "value");
        let actor = asked.caller.map(|c| c.name.clone()).unwrap_or_default();
        if sp.is_empty() {
            return no(
                codes::STS_ADMIN_0537,
                "Name the service provider by its entityID, in `sp`.",
            );
        }
        match asked.action {
            "register" => self.register(
                &json!({
                    "identifier": sp, "kind": SP_KIND, "protocol": "SAML 2.0",
                    "note": "registered as a SAML 2.0 service provider from \
                             the admin console",
                    "fields": { "samlEntityId": sp },
                }),
                format!(
                    "Registered. Its identity provider metadata is at \
                     /saml2/metadata/{}, and it would have been created by \
                     the first AuthnRequest or metadata fetch anyway — \
                     registering it early is what gives you a document to \
                     hand somebody now.",
                    sts_saml::binding::encode_uri_component(&parties::slug_of(
                        &sp
                    ))
                ),
            ),
            "set-logout-service" | "remove-logout-service" => {
                let mode = match asked.action {
                    "set-logout-service" => "add",
                    _ => "remove",
                };
                let name = "samlSingleLogoutService";
                refused_by(
                    codes::STS_ADMIN_0531,
                    self.update(&sp, name, mode, &value),
                )
            }
            "set-signing-certificate" => refused_by(
                codes::STS_ADMIN_0531,
                self.replace_certificates(&sp, &value),
            ),
            "remove-signing-certificate" => refused_by(
                codes::STS_ADMIN_0531,
                self.update(&sp, SIGNING, "remove", &value),
            ),
            "confirm-signing-certificate" | "discard-signing-certificate" => {
                refused_by(
                    codes::STS_ADMIN_0531,
                    self.observed_certificate(
                        &sp,
                        asked.action == "confirm-signing-certificate",
                    ),
                )
            }
            "set-metadata-signing-certificate" => refused_by(
                codes::STS_ADMIN_0531,
                self.update(
                    &sp,
                    "samlSpMetadataSigningCertificate",
                    "set",
                    &value,
                ),
            ),
            "upload-metadata" => {
                let given = match body["document"].as_str().unwrap_or("") {
                    "" => body["file"]["text"].as_str().unwrap_or(""),
                    given => given,
                };
                if given.trim().is_empty() {
                    return no(
                        codes::STS_ADMIN_0791,
                        "Send the metadata document in `document`.",
                    );
                }
                let family = match said(body, "family").as_str() {
                    "saml11" => Some(Profile::Saml11),
                    "saml2" => Some(Profile::Saml2),
                    _ => None,
                };
                consumed(self.metadata.upload(&sp, given, &actor, family))
            }
            "refresh-metadata" => consumed(self.metadata.refresh(
                &sp,
                &actor,
                Origin::Administrator,
            )),
            "mdq-import" => {
                consumed(self.metadata.import(&sp, &actor, Asker::Operator))
            }
            other => no(
                codes::STS_ADMIN_0500,
                format!(
                    "Unknown action \"{other}\". The eleven are: register, \
                     set-logout-service, remove-logout-service, \
                     set-signing-certificate, remove-signing-certificate, \
                     confirm-signing-certificate, \
                     discard-signing-certificate, \
                     set-metadata-signing-certificate, upload-metadata, \
                     refresh-metadata, mdq-import."
                ),
            ),
        }
    }

    /// What `/admin-api/saml2` and `/admin-api/saml-idp-initiated` answer.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn administer(&self, asked: &Asked<'_>) -> Option<Answered> {
        tokio::task::block_in_place(|| {
            self.shared.door.refresh();
            if !asked.action.is_empty() {
                let made = self.action(asked);
                return Some(acted(made, codes::STS_API_0047));
            }
            let body = match asked.operation_id {
                "getSaml2ServiceProviders" => {
                    match query(asked, "sp").as_str() {
                        "" => self.list(asked),
                        sp => self.drawn(asked, sp),
                    }
                }
                "getSamlIdpInitiatedApplications" => self.started_here(asked),
                _ => return None,
            };
            Some(shown(with_endpoints(body, asked)))
        })
    }
}
