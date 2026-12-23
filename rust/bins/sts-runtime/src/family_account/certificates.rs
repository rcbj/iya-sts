// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE PERSON'S OWN CERTIFICATE ENROLLMENT
//! (`portal/portal_certificates.ts`): the ACME account binding keys and SCEP
//! challenge passwords they make themselves, and the certificates issued to
//! them. The entry is always the caller's own.

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_credentials::limits::Limit;
use sts_enroll::core::{family_label, Core, Entry};
use sts_mgmt_api::account::{refuse, Asked, Out};
use tokio::runtime::Handle;

use super::secrets::detail;
use super::Account;

/// The reasons a person may give, as the body's schema lists them.
const REASONS: [&str; 5] = [
    "unspecified",
    "keyCompromise",
    "affiliationChanged",
    "superseded",
    "cessationOfOperation",
];

fn text<'a>(row: &'a Json, key: &str) -> &'a str {
    row[key].as_str().unwrap_or("")
}

impl Account {
    fn enrolls(&self, family: &str) -> bool {
        let mode = &self.shared.deps.mode;
        !self.off(&format!("{family}.enabled"))
            && (family != "scep" || mode.predicate("answersScep") == Some(true))
    }

    /// `PortalCertificates.view()`; `fresh` is what was just made, shown
    /// this once.
    fn certificates_view(
        &self,
        core: &Core,
        asked: &Asked<'_>,
        fresh: Option<Json>,
    ) -> Json {
        let me = Entry::new("person", asked.who());
        let base = asked.base;
        let resolved = core.resolve_entry(&me.kind, &me.id);
        let labels: serde_json::Map<String, Json> = ["acme", "est", "scep"]
            .iter()
            .map(|one| (one.to_string(), json!(family_label(one))))
            .collect();
        let mut out = json!({
            "name": me.id, "resolved": resolved.is_ok(), "reasons": REASONS,
            "familyLabels": labels,
            "urls": {
                "acmeDirectory": format!("{base}/enroll/acme/directory"),
                "scep": format!("{base}/enroll/scep"),
                "est": format!("{base}/.well-known/est"),
            },
        });
        if let Some(mut fresh) = fresh {
            if fresh["kind"] != json!("eab") {
                let end = format!("/enroll/scep/{}", text(&fresh, "profile"));
                let prefix = self.shared.deps.registry.current_prefix();
                let plain = core.authority().config().distribution.http_base();
                fresh["scepUrl"] = json!(format!("{base}{end}"));
                fresh["plainScepUrl"] = json!(format!("{plain}{prefix}{end}"));
            }
            out["fresh"] = fresh;
        }
        let Ok(resolved) = resolved else {
            return out;
        };
        out["enrolled"] = json!(core.enrolled_of(&me));
        out["hostNames"] = json!(resolved.host_names);
        // A family that is turned off is `null`.
        for family in ["acme", "est", "scep"] {
            if !self.enrolls(family) {
                out[family] = Json::Null;
                continue;
            }
            out[family] = match family {
                "acme" => {
                    json!({ "keys": Core::eabs_from(&resolved.held("eab")) })
                }
                "est" => {
                    json!({ "profiles": core.allowed_profiles("est", None) })
                }
                _ => {
                    let held = resolved.held("challenge");
                    json!({
                        "challenges": Core::challenges_from(&held),
                        "profiles": core.allowed_profiles("scep", None),
                        "defaultProfile": core.default_profile("scep", None),
                    })
                }
            };
        }
        out
    }

    /// `GET /account-api/certificates`. `None` before the authority is
    /// built.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn certificates(&self, asked: &Asked<'_>) -> Option<Out> {
        let core = self.shared.deps.trust.enrollment()?;
        Some(Out::ok(self.certificates_view(core, asked, None)))
    }

    /// `POST /account-api/certificates`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn change_certificates(&self, asked: &Asked<'_>) -> Option<Out> {
        let core = self.shared.deps.trust.enrollment()?;
        let refused = |status: u16, code: ErrorCode, why: String| {
            let view = self.certificates_view(core, asked, None);
            refuse(status, code, why, json!({ "view": view }))
        };
        Some(match asked.said("action").as_str() {
            "create-eab" => self.make_enrolling(core, asked, "acme", &refused),
            "create-challenge" => {
                self.make_enrolling(core, asked, "scep", &refused)
            }
            "delete-eab" => self.drop_enrolling(core, asked, true, &refused),
            "delete-challenge" => {
                self.drop_enrolling(core, asked, false, &refused)
            }
            "revoke" => self.revoke_own(core, asked, &refused),
            _ => refused(
                400,
                codes::STS_PORTAL_0051,
                "That is not something this page does.".into(),
            ),
        })
    }

    // An account binding key or a challenge password for the caller.
    fn make_enrolling(
        &self,
        core: &Core,
        asked: &Asked<'_>,
        family: &str,
        refused: &dyn Fn(u16, ErrorCode, String) -> Out,
    ) -> Out {
        let who = asked.who();
        let me = Entry::new("person", who);
        let operation = format!("portal.{}", asked.said("action"));
        if !self.enrolls(family) {
            let why = format!(
                "{} is turned off in this realm.",
                family_label(family)
            );
            return refused(403, codes::STS_PORTAL_0050, why);
        }
        let deps = &self.shared.deps;
        let most =
            |key: &str| Some(deps.settings.value_of(key).as_int() as f64);
        let limit = Limit {
            identity: most("pki.personSelfServicePerIdentity"),
            address: most("pki.personSelfServicePerAddress"),
        };
        let realm = asked.caller.map_or("", |caller| caller.realm.as_str());
        let door = format!("portal-enrollment@{realm}");
        let allowed = Handle::current().block_on(deps.limits.attempt_shared(
            &door,
            asked.address,
            who,
            &limit,
        ));
        if !allowed.ok() {
            let code = allowed.code.unwrap_or(codes::STS_PORTAL_0020);
            return refused(429, code, detail(&allowed));
        }
        let made = if family == "acme" {
            core.create_eab(&me, None, who).map(|made| {
                json!({ "kind": "eab", "kid": made.kid,
                        "hmacKey": made.hmac_key,
                        "expiresAt": made.expires_at })
            })
        } else {
            let profile = asked.said("profile");
            core.create_scep_challenge(&me, Some(&profile), None, who)
                .map(|made| {
                    json!({ "kind": "challenge", "challenge": made.challenge,
                            "profile": made.profile,
                            "expiresAt": made.expires_at })
                })
        };
        let made = match made {
            Ok(made) => made,
            Err(no) => {
                core.monitor().record(
                    family,
                    &json!({ "operation": operation, "outcome": "refused",
                             "status": no.status, "principal": who,
                             "errorCode": no.code.as_str() }),
                );
                return refused(no.status, codes::STS_PORTAL_0047, no.sentence);
            }
        };
        core.monitor().record(
            family,
            &json!({ "operation": operation, "outcome": "credential",
                     "status": 200, "principal": who,
                     "profile": made["profile"] }),
        );
        let what = if family == "acme" {
            "ACME account binding key"
        } else {
            "SCEP challenge password"
        };
        tracing::info!(
            "portal: {who} made themselves a {what}. It was shown once."
        );
        let view = self.certificates_view(core, asked, Some(made));
        Out::ok(json!({ "ok": true, "view": view }))
    }

    // One of the caller's own keys or challenges, deleted.
    fn drop_enrolling(
        &self,
        core: &Core,
        asked: &Asked<'_>,
        key: bool,
        refused: &dyn Fn(u16, ErrorCode, String) -> Out,
    ) -> Out {
        let who = asked.who();
        let resolved = core.resolve_entry("person", who).ok();
        let values = |name: &str| {
            resolved.as_ref().map(|r| r.held(name)).unwrap_or_default()
        };
        let (held, name) = if key {
            (Core::eabs_from(&values("eab")), "kid")
        } else {
            (Core::challenges_from(&values("challenge")), "id")
        };
        let id = asked.said(name);
        let mine = !id.is_empty()
            && held.iter().any(|one| {
                let its = text(one, name).as_bytes();
                sts_crypto::secrets::constant_time_equals(its, id.as_bytes())
            });
        if !mine {
            let what = if key {
                "account binding key"
            } else {
                "challenge password"
            };
            let why = format!("You hold no such {what}.");
            return refused(404, codes::STS_PORTAL_0048, why);
        }
        let gone = if key {
            core.delete_eab(&id, who)
        } else {
            core.delete_scep_challenge(&id, who)
        };
        match gone {
            Err(no) => refused(400, codes::STS_PORTAL_0048, no.sentence),
            Ok(_) => self.certificates_done(who, "deleted"),
        }
    }

    // A certificate of the caller's own, revoked.
    fn revoke_own(
        &self,
        core: &Core,
        asked: &Asked<'_>,
        refused: &dyn Fn(u16, ErrorCode, String) -> Out,
    ) -> Out {
        let who = asked.who();
        let me = Entry::new("person", who);
        let reason = match asked.said("reason") {
            none if none.is_empty() => "unspecified".to_string(),
            some => some,
        };
        let serial = asked.said("serial");
        let done =
            core.revoke_enrolled(&serial, &reason, who, Some(&me), None, false);
        let found = match done {
            Ok(found) => found,
            // Somebody else's is not told apart from none.
            Err(no)
                if no.code == codes::STS_ENROLL_0070
                    || no.code == codes::STS_ENROLL_0071 =>
            {
                let why = "You hold no certificate with that serial.";
                return refused(404, codes::STS_PORTAL_0049, why.into());
            }
            Err(no) => {
                return refused(400, codes::STS_PORTAL_0049, no.sentence)
            }
        };
        core.monitor().record(
            &found.family,
            &json!({ "operation": "portal.revoke", "outcome": "revoked",
                     "status": 200, "principal": who,
                     "serialHex": found.record["serialHex"] }),
        );
        self.certificates_done(who, "revoked")
    }

    fn certificates_done(&self, who: &str, what: &str) -> Out {
        let key = format!("portalCertificates.done.{what}");
        Out::ok(json!({ "ok": true, "message": self.said(who, &key) }))
    }
}
