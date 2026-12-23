// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What this realm's Verifier asks a wallet for, as an administrator reads
//! and changes it (`oid4vc/vc_verifier_config.ts`, and
//! `admin_actions.ts`'s `vpConfigAction()`).

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::settings::Settings;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::setup::Answered;
use sts_oid4vc::claims::CATALOGUE;
use sts_oid4vc::configs::{Format, JWT_TYPES};
use sts_oid4vc::dcql::{
    format_by_id, parse_names, Chosen, Requestable, VerifierConfig,
    SIGN_IN_QUERIES,
};
use sts_oid4vc::js;

use super::stores::Asking;
use super::verifier::start_vocabulary;
use super::Vc;

/// `REQUESTABLE`: the catalogue by claim, in its order.
fn requestable() -> Vec<Requestable> {
    let mut out: Vec<Requestable> = Vec::new();
    for row in &CATALOGUE {
        let claim = row.claim[0];
        let at = match out.iter().position(|one| one.claim == claim) {
            Some(at) => at,
            None => {
                out.push(Requestable {
                    claim: claim.to_string(),
                    ldp_terms: Vec::new(),
                });
                out.len() - 1
            }
        };
        if !row.ldp_term.is_empty() {
            out[at].ldp_terms.push(row.ldp_term.to_string());
        }
    }
    out
}

/// `titleFor()`.
fn title_for(claim: &str) -> String {
    let said = claim.replace('_', " ");
    let mut letters = said.chars();
    match letters.next() {
        Some(first) => first.to_uppercase().chain(letters).collect(),
        None => said,
    }
}

/// What a realm asks for, and what it may be asked to.
pub struct Wanted {
    chosen: Chosen,
    catalogue: Vec<Requestable>,
}

impl Wanted {
    /// What an administrator chose, or what the realm starts with.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn of(me: &Vc) -> Wanted {
        let held = me.stores.asking.get("");
        let format = held.as_ref().and_then(|one| format_by_id(&one.format));
        Wanted {
            chosen: Chosen {
                format: format.unwrap_or(Format::SdJwtVc),
                requested: held
                    .map_or_else(|| me.asked_at_first(), |one| one.requested),
            },
            catalogue: requestable(),
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn config<'a>(&'a self, settings: &'a Settings) -> VerifierConfig<'a> {
        VerifierConfig {
            settings,
            catalogue: &self.catalogue,
            chosen: &self.chosen,
        }
    }

    fn lists(&self, claim: &str) -> bool {
        self.catalogue.iter().any(|row| row.claim == claim)
    }
}

/// A row of `FORMATS`: its words.
struct Words {
    label: &'static str,
    identified_by: &'static str,
    disclosure: &'static str,
    binding: &'static str,
    configurations: &'static [&'static str],
    what: &'static str,
}

fn words(format: Format) -> Words {
    match format {
        Format::SdJwtVc => Words {
            label: "SD-JWT VC",
            identified_by: "meta.vct_values",
            disclosure: "per claim, by withholding Disclosures",
            binding: "Key Binding JWT signed by the credential's cnf key",
            configurations: &["IdentityCredential", "IdentityCredentialDid"],
            what: "The default, and one of the two whose selective \
                disclosure is per claim (an mdoc's is per element): the \
                holder sends the issuer-signed JWT plus one Disclosure per \
                claim it chooses to reveal, and a Key Binding JWT over \
                exactly those bytes.",
        },
        Format::JwtVcJson => Words {
            label: "JWT VC (W3C, JOSE-secured)",
            identified_by: "meta.type_values",
            disclosure: "none — the whole credentialSubject is presented",
            binding: "a Verifiable Presentation JWT signed by the \
                credential's cnf key",
            configurations: &["IdentityCredentialJwtVcJson"],
            what: "The same facts with NO selective disclosure. Asking for \
                two claims still gets every claim the credential carries, \
                and this Verifier says so on the result rather than counting \
                the extras as a failure — the holder had no way to send \
                less.",
        },
        Format::LdpVc => Words {
            label: "LDP VC (W3C, Data Integrity, bbs-2023)",
            identified_by: "meta.type_values",
            disclosure: "per canonical statement, and unlinkable between \
                presentations",
            binding: "none from the derived proof, which binds this \
                request's nonce only; a VerifiablePresentation with a Data \
                Integrity proof (challenge and domain) by the did:jwk the \
                credential names, which a sign-in requires",
            configurations: &[
                "IdentityCredentialLdpVc",
                "IdentityCredentialLdpVcDid",
            ],
            what: "Signed over canonicalized JSON-LD, so a claim can only be \
                asked for by a term the vendored context defines — several \
                claims below have none and are dropped from an ldp_vc query \
                rather than asked for under a name that would fail \
                canonicalization.",
        },
        Format::MsoMdoc => Words {
            label: "ISO mdoc (ISO/IEC 18013-5)",
            identified_by: "meta.doctype_value",
            disclosure: "per data element, each salted and digested in the \
                issuer-signed Mobile Security Object",
            binding: "a device signature by the MSO's device key over the \
                session transcript, which binds this request's client_id, \
                nonce, response URI and encryption key",
            configurations: &["IdentityCredentialMdoc"],
            what: "A document this realm issues (IdentityCredentialMdoc), or \
                another issuer's whose document signer chains to \
                oid4vp.mdocTrustAnchors. Each requested claim is a data \
                element of oid4vp.mdocNamespace, and the wallet discloses \
                only those.",
        },
    }
}

/// `admin.listField()` of a body that was read already.
#[tracing::instrument(level = "trace", skip_all)]
pub(super) fn list_field(body: &Json, name: &str) -> Vec<String> {
    match body.get(name) {
        Some(Json::Array(all)) => {
            all.iter().map(|one| js::or_empty(Some(one))).collect()
        }
        one => Some(js::or_empty(one))
            .filter(|one| !one.is_empty())
            .into_iter()
            .collect(),
    }
}

#[tracing::instrument(level = "trace", skip_all)]
pub(super) fn joined(names: &[String], none: &str) -> String {
    if names.is_empty() {
        none.to_string()
    } else {
        names.join(", ")
    }
}

/// What a change came to.
struct Changed {
    requested: Vec<String>,
    added: Vec<String>,
    removed: Vec<String>,
}

type Refusals = Vec<String>;

impl Vc {
    /// `defaultRequested()`.
    fn asked_at_first(&self) -> Vec<String> {
        let settings = &self.shared.deps.settings;
        parse_names(&settings.value_of("oid4vp.claims").as_list().join(","))
    }

    fn set_requested(&self, names: &[String]) -> Result<Changed, Refusals> {
        let was = Wanted::of(self);
        let settings = &self.shared.deps.settings;
        let requested = was.config(settings).requested(names)?;
        let before = was.chosen.requested;
        let not_in = |these: &[String], those: &[String]| -> Vec<String> {
            let these = these.iter().filter(|one| !those.contains(one));
            these.cloned().collect()
        };
        let changed = Changed {
            added: not_in(&requested, &before),
            removed: not_in(&before, &requested),
            requested,
        };
        tracing::info!(
            "oid4vp: the Verifier now asks for {}. Added: {}. Removed: {}.",
            joined(&changed.requested, "(no claims at all)"),
            joined(&changed.added, "nothing"),
            joined(&changed.removed, "nothing")
        );
        self.stores.asking.set(
            "",
            Asking {
                requested: changed.requested.clone(),
                format: was.chosen.format.as_str().to_string(),
            },
        );
        Ok(changed)
    }

    fn select(&self, names: &[String]) -> Result<Json, Refusals> {
        let done = self.set_requested(names)?;
        let removed = joined(&done.removed, "nothing");
        let message = if done.requested.is_empty() {
            format!(
                "The next Authorization Request names no claims at all, \
                 which in DCQL asks for the WHOLE credential — the query \
                 carries no claims member. Removed: {removed}."
            )
        } else {
            format!(
                "The next Authorization Request asks for {} claim(s): {}. \
                 Added: {}. Removed: {removed}.",
                done.requested.len(),
                done.requested.join(", "),
                joined(&done.added, "nothing")
            )
        };
        Ok(json!({ "ok": true, "requested": done.requested,
            "added": done.added, "removed": done.removed,
            "message": message }))
    }

    fn add_requested(&self, name: &str) -> Result<Json, Refusals> {
        if name.is_empty() {
            return Err(vec!["Type the name of a claim to ask for.".into()]);
        }
        let wanted = Wanted::of(self);
        let mut names = wanted.chosen.requested.clone();
        if names.iter().any(|one| one == name) {
            return Err(vec![format!(
                "This Verifier already asks for \"{name}\"."
            )]);
        }
        names.push(name.to_string());
        let done = self.set_requested(&names)?;
        let unknown = if wanted.lists(name) {
            ""
        } else {
            " It is not in the catalogue, so no credential this service \
             issues carries it — which is what makes it a test of what your \
             wallet does with a request it cannot satisfy. This Verifier \
             will refuse the presentation on the \"Requested claims\" check \
             and name it."
        };
        Ok(json!({ "ok": true, "requested": done.requested,
                   "message": format!("Now asking for {name}.{unknown}") }))
    }

    fn remove_requested(&self, name: &str) -> Result<Json, Refusals> {
        let mut names = Wanted::of(self).chosen.requested;
        if !names.iter().any(|one| one == name) {
            return Err(vec![format!(
                "This Verifier does not ask for \"{name}\"."
            )]);
        }
        names.retain(|one| one != name);
        let done = self.set_requested(&names)?;
        Ok(json!({ "ok": true, "requested": done.requested,
                   "message": format!("No longer asking for {name}.") }))
    }

    fn reset_requested(&self) -> Result<Json, Refusals> {
        let done = self.set_requested(&self.asked_at_first())?;
        let message = format!(
            "Back to what this process started with: {}. That is \
             OID4VP_CLAIMS where it was set and given_name, family_name \
             where it was not.",
            joined(&done.requested, "(no claims)")
        );
        Ok(json!({ "ok": true, "requested": done.requested,
                   "message": message }))
    }

    fn set_format(&self, id: &str) -> Result<Json, Refusals> {
        let Some(format) = format_by_id(id) else {
            let all = SIGN_IN_QUERIES.map(|(format, _)| format.as_str());
            return Err(vec![format!(
                "There is no credential format called \"{id}\". The four \
                 are: {}.",
                all.join(", ")
            )]);
        };
        let format = format.as_str();
        self.stores.asking.set(
            "",
            Asking {
                requested: Wanted::of(self).chosen.requested,
                format: format.to_string(),
            },
        );
        tracing::info!(
            "oid4vp: a request that does not name a format now asks for \
             {format}."
        );
        let message = format!(
            "A request that does not name a format now asks for a {format} \
             credential. The three format links on the bar door name one \
             explicitly and are unaffected."
        );
        Ok(json!({ "ok": true, "format": format, "message": message }))
    }

    /// `POST /admin-api/verifier-request/{action}`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn verifier_request_action(
        &self,
        asked: &Asked<'_>,
    ) -> Answered {
        let body = asked.body;
        let named = || {
            let name = js::or_empty(body.get("claim"));
            let name = if name.is_empty() {
                js::or_empty(body.get("name"))
            } else {
                name
            };
            name.trim_matches(js::is_space).to_string()
        };
        let (code, done) = match asked.action {
            "select" | "replace" => {
                let mut names = list_field(body, "claim");
                names.extend(list_field(body, "claims"));
                (codes::STS_ADMIN_0561, self.select(&names))
            }
            "add" => (codes::STS_ADMIN_0561, self.add_requested(&named())),
            "remove" => {
                (codes::STS_ADMIN_0561, self.remove_requested(&named()))
            }
            "defaults" => (codes::STS_ADMIN_0561, self.reset_requested()),
            "format" => {
                let id = js::or_empty(body.get("format"));
                (codes::STS_ADMIN_0561, self.set_format(&id))
            }
            other => (
                codes::STS_ADMIN_0500,
                Err(vec![format!(
                    "Unknown action \"{other}\". The five are: select, add, \
                     remove, defaults, format."
                )]),
            ),
        };
        match done {
            Ok(body) => Answered {
                status: 200,
                body,
                code: None,
            },
            Err(errors) => Answered {
                status: 400,
                body: json!({ "ok": false, "errors": errors }),
                code: Some(code),
            },
        }
    }

    /// `carriedNow()`.
    fn carried(&self, claim: &str, selected: &[String]) -> Json {
        let (mut carried, mut missing) = (Vec::new(), Vec::new());
        for row in CATALOGUE.iter().filter(|row| row.claim[0] == claim) {
            let name = row.ldap.to_lowercase();
            if selected.iter().any(|one| one.to_lowercase() == name) {
                carried.push(row.ldap);
            } else {
                missing.push(row.ldap);
            }
        }
        json!({ "known": true, "carried": carried, "missing": missing })
    }

    /// `vpConfigJson()`: `GET /admin-api/verifier-request`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn verifier_request(&self) -> Json {
        let wanted = Wanted::of(self);
        let config = wanted.config(&self.shared.deps.settings);
        let format = wanted.chosen.format;
        let requested = &wanted.chosen.requested;
        let formats: Vec<Json> = SIGN_IN_QUERIES
            .into_iter()
            .map(|(format, _)| {
                let said = words(format);
                let (identifier, text) = match format {
                    Format::SdJwtVc => {
                        let vct = config.expected_vct();
                        (json!(vct), vct)
                    }
                    Format::MsoMdoc => {
                        let doctype = config.expected_doctype();
                        (json!(doctype), doctype)
                    }
                    _ => (json!(JWT_TYPES), JWT_TYPES.join(", ")),
                };
                json!({
                    "id": format.as_str(),
                    "label": said.label,
                    "identifiedBy": said.identified_by,
                    "identifier": identifier,
                    "selectiveDisclosure": said.disclosure,
                    "holderBinding": said.binding,
                    "configurations": said.configurations,
                    "identifierText": text,
                    "what": said.what,
                })
            })
            .collect();
        let selected = self.stores.selected();
        let catalogue: Vec<Json> = wanted
            .catalogue
            .iter()
            .map(|row| {
                let claim = row.claim.as_str();
                let members: Vec<_> = CATALOGUE
                    .iter()
                    .filter(|one| one.claim[0] == claim)
                    .collect();
                let attributes: Vec<Json> = members
                    .iter()
                    .map(|one| {
                        json!({ "ldap": one.ldap,
                                       "schema": one.schema })
                    })
                    .collect();
                json!({
                    "claim": claim,
                    "label": match members.as_slice() {
                        [one] => one.label.to_string(),
                        _ => title_for(claim),
                    },
                    "nested": members.len() > 1,
                    "attributes": attributes,
                    "ldpTerms": row.ldp_terms,
                    "paths": config.paths(format, claim),
                    "requested": requested.contains(&row.claim),
                    "issued": self.carried(claim, &selected),
                })
            })
            .collect();
        let omitted: Vec<&String> = requested
            .iter()
            .filter(|claim| {
                let row = wanted.catalogue.iter().find(|r| r.claim == **claim);
                row.is_some_and(|row| row.ldp_terms.is_empty())
            })
            .collect();
        let extras: Vec<Json> = requested
            .iter()
            .filter(|claim| !wanted.lists(claim))
            .map(|claim| {
                json!({ "claim": claim,
                        "paths": config.paths(format, claim) })
            })
            .collect();
        json!({
            "requested": requested,
            "defaults": self.asked_at_first(),
            "format": format.as_str(),
            "formats": formats,
            "ldpOmitted": omitted,
            "catalogue": catalogue,
            "dcqlQuery": config.query(format),
            "extras": extras,
            "recentVerifications": self.recent_verifications(),
            "startChoices": start_vocabulary(),
        })
    }
}
