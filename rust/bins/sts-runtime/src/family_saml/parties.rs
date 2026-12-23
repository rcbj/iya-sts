// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE SERVICE PROVIDERS: which one a request is from, what its entry in the
//! application register says, and whether what it sent is signed by it.

use axum::response::Response;
use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_crypto::jws_alg::Hash;
use sts_registers::applications::write::declared_families_of;
use sts_saml::sp_metadata::{first_of, values_of, Freshness};
use sts_saml::sp_signature::{self, AssessSpec, Assessment, Requirement};
use sts_ws_federation::return_address::{
    self, Asked, NotResolved, ReplyAddresses, Resolved,
};

use super::{
    binding, first, name_id_format, text, Fields, Saml, Scoped, ACS, PROTOCOL,
};
use crate::browser_sso::Visit;
use crate::family_oid4vc::plain;

/// `slugOf()`: an identifier as one path segment.
#[tracing::instrument(level = "debug")]
pub(crate) fn slug_of(identifier: &str) -> String {
    let safe = (1..=64).contains(&identifier.len())
        && identifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._~-".contains(&b));
    if safe {
        return identifier.to_string();
    }
    let digest = Hash::Sha256.digest(identifier.as_bytes());
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    format!("app-{}", &hex[..12])
}

/// An assertion consumer service of a consumed document.
struct Acs {
    index: String,
    is_default: String,
    binding: String,
    location: String,
}

/// Where a Response goes, by consumed metadata.
pub(crate) struct Chosen {
    pub url: String,
    pub binding: String,
    pub from: String,
}

/// A refusal of the address asked for.
pub(crate) struct NoAcs {
    pub code: ErrorCode,
    pub why: String,
}

/// What an AuthnRequest says about where its answer goes.
#[derive(Default)]
pub(crate) struct AcsAsked<'a> {
    pub index: &'a str,
    pub url: &'a str,
    pub binding: &'a str,
}

/// Where a logout message goes, and which consumed binding says so.
pub(crate) struct LogoutAddress {
    pub url: String,
    pub binding: String,
    pub from: String,
}

/// A message's signature, looked at.
pub(crate) struct Checked {
    pub assessment: Assessment,
    /// The refusal: its code, the page's title ('' for the ordinary one),
    /// and why.
    pub refusal: Option<(ErrorCode, &'static str, String)>,
    /// The certificate it carried that nobody registered.
    pub observed: String,
    pub summary: String,
}

/// The message [`Saml::check_signature`] is asked about.
pub(crate) struct Signed<'a> {
    pub what: &'a str,
    pub field: &'a str,
    pub xml: &'a str,
    pub sp: &'a str,
}

fn words(value: &str) -> Vec<String> {
    value.split_whitespace().map(str::to_string).collect()
}

fn acs_endpoints_of(fields: &Fields) -> Vec<Acs> {
    values_of(fields.get("samlAcsEndpoint"))
        .iter()
        .map(|one| words(one))
        .filter(|parts| parts.len() >= 4)
        .map(|parts| Acs {
            index: if parts[0] == "-" {
                String::new()
            } else {
                parts[0].clone()
            },
            is_default: parts[1].clone(),
            binding: parts[2].clone(),
            location: parts[3..].join(" "),
        })
        .collect()
}

/// `deliverable()`: the bindings this identity provider sends on.
#[tracing::instrument(level = "debug")]
pub(crate) fn deliverable(on: &str) -> bool {
    ["post", "redirect", "artifact", "simpleSign"]
        .iter()
        .any(|name| binding(name) == on)
}

/// `registeredAcsFor()`: `None` where no metadata was consumed, and the
/// address book decides.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn registered_acs_for(
    asked: &AcsAsked<'_>,
    fields: &Fields,
) -> Option<Result<Chosen, NoAcs>> {
    let endpoints = acs_endpoints_of(fields);
    if endpoints.is_empty() {
        return None;
    }
    let no = |code, why| Some(Err(NoAcs { code, why }));
    let chosen = |url: &str, binding: &str, from: String| {
        Some(Ok(Chosen {
            url: url.to_string(),
            binding: binding.to_string(),
            from,
        }))
    };
    if !asked.index.is_empty() {
        let found = endpoints.iter().find(|one| one.index == asked.index);
        return match found {
            Some(one) if deliverable(&one.binding) => chosen(
                &one.location,
                &one.binding,
                format!(
                    "AssertionConsumerServiceIndex {} in the consumed metadata",
                    asked.index
                ),
            ),
            found => {
                let why = match found {
                    Some(one) => format!(
                        "that endpoint's binding ({}) is not one this \
                         identity provider delivers on.",
                        one.binding
                    ),
                    None => format!(
                        "no AssertionConsumerService in this service \
                         provider's consumed metadata has that index. The \
                         registered indexes are: {}.",
                        endpoints
                            .iter()
                            .map(|one| match one.index.as_str() {
                                "" => "(none)",
                                index => index,
                            })
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                };
                no(
                    codes::STS_SAML_0069,
                    format!(
                        "The AuthnRequest names AssertionConsumerServiceIndex \
                         \"{}\", and {why}",
                        asked.index
                    ),
                )
            }
        };
    }
    let wanted =
        |one: &&Acs| asked.binding.is_empty() || one.binding == asked.binding;
    if !asked.url.is_empty() {
        let same: Vec<&Acs> = endpoints
            .iter()
            .filter(|one| one.location == asked.url)
            .collect();
        let Some(any) = same.first() else {
            return no(
                codes::STS_SAML_0070,
                format!(
                    "The AssertionConsumerServiceURL \"{}\" is not one of the \
                     {} assertion consumer service(s) in this service \
                     provider's consumed metadata, and a response goes only \
                     where that registration says (compared exactly, in every \
                     mode). Refresh or re-upload the metadata if the service \
                     provider has a new endpoint.",
                    asked.url,
                    endpoints.len()
                ),
            );
        };
        let on = match same.iter().copied().find(|one| wanted(one)) {
            Some(exact) => exact.binding.as_str(),
            None if asked.binding.is_empty() => any.binding.as_str(),
            None => asked.binding,
        };
        return chosen(
            asked.url,
            on,
            "the request, and it is registered in the consumed metadata"
                .to_string(),
        );
    }
    let able: Vec<&Acs> = endpoints
        .iter()
        .filter(|one| deliverable(&one.binding) && wanted(one))
        .collect();
    let found = able
        .iter()
        .find(|one| one.is_default == "true")
        .or_else(|| able.iter().find(|one| one.is_default != "false"))
        .or_else(|| able.first());
    match found {
        Some(one) => chosen(
            &one.location,
            &one.binding,
            "the default assertion consumer service in the consumed metadata"
                .to_string(),
        ),
        None => no(
            codes::STS_SAML_0072,
            format!(
                "The AuthnRequest names no assertion consumer service, and \
                 none of the {} in this service provider's consumed metadata \
                 is on a binding this identity provider delivers on{}.",
                endpoints.len(),
                match asked.binding {
                    "" => String::new(),
                    asked => format!(
                        " that is also the ProtocolBinding asked for ({asked})"
                    ),
                }
            ),
        ),
    }
}

/// `declaredNameIdFormats()`.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn declared_name_id_formats(fields: &Fields) -> Vec<String> {
    values_of(fields.get("samlSpNameIdFormat"))
        .iter()
        .map(|one| one.trim().to_string())
        .filter(|one| !one.is_empty())
        .collect()
}

/// `nameIdPolicyProblem()`: '' where the format asked for may be answered.
#[tracing::instrument(level = "debug", skip(fields))]
pub(crate) fn name_id_policy_problem(asked: &str, fields: &Fields) -> String {
    let declared = declared_name_id_formats(fields);
    if asked.is_empty()
        || declared.is_empty()
        || declared.iter().any(|one| one == asked)
        || asked == name_id_format("unspecified")
    {
        return String::new();
    }
    format!(
        "The NameIDPolicy asks for Format \"{asked}\", and this service \
         provider's consumed metadata declares only {}.",
        declared.join(", ")
    )
}

impl Saml {
    /// `fieldsOf()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn fields_of(&self, sp: &str) -> Fields {
        if sp.is_empty() {
            return Fields::new();
        }
        self.apps()
            .get(sp)
            .and_then(|row| row["fields"].as_object().cloned())
            .unwrap_or_default()
    }

    /// `applications.get(sp)` holding a `registeredBy`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn registered_ahead(&self, sp: &str) -> bool {
        !sp.is_empty()
            && self
                .apps()
                .get(sp)
                .is_some_and(|row| !text(&row["registeredBy"]).is_empty())
    }

    /// `entityIdFromSegment()`: an identifier, its slug, or one nobody
    /// registered, which IS the entityID.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn scoped(&self, segment: &str) -> Scoped {
        let segment = segment.trim();
        let known = |id: &str| Scoped {
            entity_id: id.to_string(),
            known: true,
        };
        if segment.is_empty() || self.apps().get(segment).is_some() {
            return Scoped {
                known: !segment.is_empty(),
                entity_id: segment.to_string(),
            };
        }
        let listed = self.apps().list();
        let found = listed
            .iter()
            .filter_map(|row| row["identifier"].as_str())
            .find(|id| slug_of(id) == segment);
        match found {
            Some(id) => known(id),
            None => Scoped {
                entity_id: segment.to_string(),
                known: false,
            },
        }
    }

    /// `isRegisteredServiceProvider()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn is_registered(&self, sp: &str) -> bool {
        self.is_registered_as(sp, "saml2-service-provider", "saml2")
    }

    /// The same, for a version's own kind and family.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn is_registered_as(
        &self,
        sp: &str,
        kind: &str,
        family: &str,
    ) -> bool {
        if sp.is_empty() {
            return false;
        }
        let Some(row) = self.apps().get(sp) else {
            return false;
        };
        let open = self.deps().mode.issues_to_unregistered_applications();
        let kind = row["kinds"]
            .as_array()
            .is_some_and(|kinds| kinds.iter().any(|k| k == kind));
        (open || !text(&row["registeredBy"]).is_empty())
            && (kind
                || row["fields"].as_object().is_some_and(|fields| {
                    declared_families_of(fields).iter().any(|f| f == family)
                }))
    }

    /// `refusedUnregistered()`: product publishes itself only to a service
    /// provider an operator registered.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn refused_unregistered(
        &self,
        scoped: &Scoped,
        path: &str,
    ) -> Option<Response> {
        let open = self
            .deps()
            .mode
            .publishes_metadata_for_unregistered_providers();
        if scoped.entity_id.is_empty()
            || open
            || self.is_registered(&scoped.entity_id)
        {
            return None;
        }
        Some(plain(
            404,
            Some(codes::STS_SAML_0082),
            &[("cache-control", "no-store")],
            &format!(
                "There is no SAML 2.0 service provider registered here as {}, \
                 so {path} has nothing to answer for it. This identity \
                 provider publishes itself only to a service provider an \
                 operator registered (product mode).\n",
                sts_mgmt_api::request::said_name(&scoped.entity_id)
            ),
        ))
    }

    /// `recordServiceProvider()`: what a request showed of a service
    /// provider, on its entry.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn record(&self, detail: Json) {
        if !self.on("", "saml2.autocreateApplications") {
            return;
        }
        self.seen(&detail);
    }

    /// `applications.seen()`, as an act of its own.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn seen(&self, detail: &Json) {
        let apps = self.apps();
        let done = self.shared.door.act(
            |_| Ok::<_, String>(apps.seen(detail).is_some()),
            || "the directory never held still".to_string(),
        );
        match done {
            Ok(seen) => tracing::debug!("saml2: recorded: {seen}"),
            Err(why) => tracing::warn!(
                "saml2: \"{}\" was not recorded: {why}",
                text(&detail["identifier"])
            ),
        }
    }

    /// `returnAddress.resolve()` over the entry's addresses.
    #[tracing::instrument(level = "debug", skip(self, fields))]
    pub(crate) fn return_address(
        &self,
        sp: &str,
        fields: &Fields,
        requested: &str,
        parameter: &str,
    ) -> Result<Resolved, NotResolved> {
        let known = self.apps().return_addresses_of(fields, ACS);
        let list = |name: &str| values_of(known.get(name));
        return_address::resolve(&Asked {
            requested,
            addresses: &ReplyAddresses {
                registered: list("registered"),
                unconfirmed: list("unconfirmed"),
                observed: Vec::new(),
            },
            attribute: ACS,
            parameter,
            application: sp,
            accepts_unregistered: self
                .deps()
                .mode
                .accepts_unregistered_addresses(),
        })
    }

    /// `requiresSignedRequests()`'s facts.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn requirement(&self, fields: &Fields) -> Requirement {
        Requirement {
            declared: first(fields, "samlSpAuthnRequestsSigned"),
            setting: self
                .deps()
                .settings
                .value_of("saml2.requireSignedAuthnRequests")
                .as_str()
                .to_string(),
            accepts_unsigned: self.deps().mode.accepts_unsigned_saml_requests(),
        }
    }

    /// `spMetadata.freshness()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn freshness(&self, fields: &Fields) -> Freshness {
        self.metadata.freshness(fields)
    }

    /// `checkSignature()`: a message on the Redirect or a POST binding,
    /// against the certificates the service provider REGISTERED.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn check_signature(
        &self,
        visit: &Visit,
        m: &Signed<'_>,
    ) -> Checked {
        let fields = self.fields_of(m.sp);
        let named = if m.sp.is_empty() { "(unnamed)" } else { m.sp };
        let fresh = self.freshness(&fields);
        if fresh.state == "none"
            && !m.sp.is_empty()
            && first(&fields, "samlSpMetadataUrl").is_empty()
        {
            self.metadata.queue_lookup(m.sp);
        }
        if fresh.state == "expired" {
            return self.expired(m, fresh);
        }
        let params: Vec<(String, Vec<String>)> = visit
            .params()
            .into_iter()
            .map(|(name, value)| (name, vec![value]))
            .collect();
        let registered = values_of(fields.get("samlSigningCertificate"));
        let assessment = sp_signature::assess(
            &AssessSpec {
                binding: if visit.method == "POST" {
                    "post"
                } else {
                    "redirect"
                },
                raw_query: &visit.raw_query,
                params: &params,
                xml: m.xml,
                root_local_name: m.what,
                message_field: m.field,
                registered: &registered,
                ..AssessSpec::default()
            },
            &self.xml_policy(),
            self.deps().trust.as_ref(),
        );
        let (refuse, code, why) =
            sp_signature::refusal(&assessment, &self.requirement(&fields));
        let held = sp_signature::registered_certificates(&registered);
        let carried = assessment.key_info_certificate.clone();
        let observed = if held.contains(&carried) {
            String::new()
        } else {
            carried
        };
        let code = refuse.then(|| code.unwrap_or(codes::STS_SAML_0061));
        let mut summary = format!(
            "The {} from \"{named}\": signature {}",
            m.what, assessment.outcome
        );
        if !assessment.binding.is_empty() {
            summary.push_str(&format!(
                " ({} binding, {})",
                assessment.binding,
                if assessment.sig_alg.is_empty() {
                    "no SigAlg"
                } else {
                    &assessment.sig_alg
                }
            ));
        }
        if refuse {
            summary.push_str(" — refused");
        }
        self.audit(json!({
            "action": "saml2.request.signature",
            "outcome": if refuse { "refused" } else { "success" },
            "errorCode": code.map_or("", |c| c.as_str()),
            "protocol": PROTOCOL,
            "channel": "http",
            "target": m.sp,
            "summary": summary,
            "detail": {
                "message": m.what,
                "outcome": assessment.outcome,
                "binding": assessment.binding,
                "sigAlg": assessment.sig_alg,
                "weak": assessment.weak,
                "registered": held.len(),
                "observedCertificate": !observed.is_empty(),
                "why": assessment.why,
            },
        }));
        if refuse {
            tracing::warn!(
                "saml2: refused the {} from \"{named}\": {why}",
                m.what
            );
        } else if assessment.outcome != "unsigned" {
            tracing::info!(
                "saml2: the {} from \"{named}\" is signed — {}.",
                m.what,
                assessment.why
            );
        }
        Checked {
            refusal: code.map(|code| (code, "", why)),
            summary: sp_signature::summary(&assessment),
            observed,
            assessment,
        }
    }

    // A service provider whose document ran out: nothing it sends is
    // accepted until it is consumed again.
    fn expired(&self, m: &Signed<'_>, fresh: Freshness) -> Checked {
        let code = codes::STS_SAML_0074;
        self.audit(json!({
            "action": "saml2.request.signature",
            "outcome": "refused",
            "errorCode": code.as_str(),
            "protocol": PROTOCOL,
            "channel": "http",
            "target": m.sp,
            "summary": format!("The {} from \"{}\" was refused: {}",
                               m.what, m.sp, fresh.why),
            "detail": { "message": m.what, "outcome": "metadata-expired",
                        "expiresAt": fresh.expires_at },
        }));
        tracing::warn!(
            "saml2: refused the {} from \"{}\": {}.",
            m.what,
            m.sp,
            fresh.why
        );
        Checked {
            refusal: Some((
                code,
                "This service provider's metadata has expired",
                format!(
                    "The metadata registered for \"{}\" expired at {} (its \
                     validUntil), so nothing it sends is accepted until it is \
                     refreshed — press Refresh or upload a newer document on \
                     the SAML 2.0 page.",
                    m.sp, fresh.expires_at
                ),
            )),
            observed: String::new(),
            summary: "metadata-expired - -".to_string(),
            assessment: Assessment {
                signed: false,
                outcome: "metadata-expired",
                binding: "",
                sig_alg: String::new(),
                weak: false,
                why: fresh.why,
                error_code: Some(code),
                key_info_certificate: String::new(),
                registered: 0,
            },
        }
    }

    /// `logoutReturnAddressFor()`: `response` is the binding the request a
    /// LogoutResponse answers arrived on.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn logout_address(
        &self,
        sp: &str,
        response: Option<&str>,
    ) -> LogoutAddress {
        let known = self.fields_of(sp);
        let endpoints: Vec<Vec<String>> =
            values_of(known.get("samlSloEndpoint"))
                .iter()
                .map(|one| words(one))
                .filter(|parts| {
                    parts.len() >= 2
                        && deliverable(&parts[0])
                        && parts[0] != binding("artifact")
                })
                .collect();
        let preferred = response.unwrap_or(binding("redirect"));
        let chosen = endpoints
            .iter()
            .find(|parts| parts[0] == preferred)
            .or_else(|| endpoints.first());
        if let Some(parts) = chosen {
            let elsewhere = parts.get(2).filter(|_| response.is_some());
            return LogoutAddress {
                url: elsewhere.unwrap_or(&parts[1]).clone(),
                binding: parts[0].clone(),
                from: format!(
                    "the SingleLogoutService {}in its consumed metadata",
                    if elsewhere.is_some() {
                        "ResponseLocation "
                    } else {
                        ""
                    }
                ),
            };
        }
        let on = |url: String, from: &str| LogoutAddress {
            url,
            binding: String::new(),
            from: from.to_string(),
        };
        let declared = first_of(known.get("samlSingleLogoutService"));
        if !declared.is_empty() {
            return on(
                declared,
                "the samlSingleLogoutService on its application entry",
            );
        }
        let configured = self
            .deps()
            .settings
            .value_of("saml2.defaultSingleLogoutService");
        if !configured.as_str().is_empty() {
            return on(
                configured.as_str().to_string(),
                "saml2.defaultSingleLogoutService",
            );
        }
        let believed = self.apps().return_addresses_of(&known, ACS);
        if let Some(acs) = values_of(believed.get("registered")).pop() {
            tracing::warn!(
                "saml2: \"{sp}\" has no SingleLogoutService recorded, so its \
                 LogoutResponse is going to the assertion consumer service \
                 URL it last used ({acs}). That is a GUESS — a LogoutRequest \
                 carries no return address, and this service provider has no \
                 consumed metadata saying where one goes. Consume its \
                 metadata, set samlSingleLogoutService on its application \
                 entry, or set saml2.defaultSingleLogoutService, to remove it."
            );
            return on(
                acs,
                "the assertion consumer service URL it last used — A GUESS",
            );
        }
        on(String::new(), "")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SP: &str = "https://sp.example.com/";

    fn fields(rows: &[&str]) -> Fields {
        let mut out = Fields::new();
        out.insert("samlAcsEndpoint".to_string(), json!(rows));
        out
    }

    fn at(index: &str, default: &str, on: &str, path: &str) -> String {
        format!("{index} {default} {} {SP}{path}", binding(on))
    }

    #[test]
    fn a_long_or_unsafe_identifier_is_a_digest() {
        assert_eq!(slug_of("sp-1"), "sp-1");
        assert_eq!(slug_of(SP).len(), 16);
        assert!(slug_of(&"a".repeat(65)).starts_with("app-"));
    }

    #[test]
    fn a_response_goes_only_where_the_metadata_says() {
        let post = at("1", "-", "post", "post");
        let artifact = at("2", "true", "artifact", "art");
        let held = fields(&[&post, &artifact]);
        let find = |asked: AcsAsked<'_>| {
            registered_acs_for(&asked, &held)
                .unwrap()
                .map(|one| one.url)
                .map_err(|no| no.code)
        };
        let default = find(AcsAsked::default());
        assert_eq!(default.unwrap(), format!("{SP}art"));
        let index = |index| AcsAsked {
            index,
            ..AcsAsked::default()
        };
        assert_eq!(find(index("1")).unwrap(), format!("{SP}post"));
        assert_eq!(find(index("9")).unwrap_err(), codes::STS_SAML_0069);
        let other = AcsAsked {
            url: "https://elsewhere.example.com/",
            ..AcsAsked::default()
        };
        assert_eq!(find(other).unwrap_err(), codes::STS_SAML_0070);
        let paos = AcsAsked {
            binding: binding("redirect"),
            ..AcsAsked::default()
        };
        assert_eq!(find(paos).unwrap_err(), codes::STS_SAML_0072);
        assert!(registered_acs_for(&index("1"), &Fields::new()).is_none());
    }

    #[test]
    fn a_format_the_metadata_does_not_declare_is_refused() {
        let mut held = Fields::new();
        let email = name_id_format("emailAddress");
        held.insert("samlSpNameIdFormat".to_string(), json!([email]));
        let problem = |asked: &str| name_id_policy_problem(asked, &held);
        assert!(problem(email).is_empty());
        assert!(problem("").is_empty());
        assert!(problem(name_id_format("unspecified")).is_empty());
        assert!(!problem(name_id_format("transient")).is_empty());
    }
}
