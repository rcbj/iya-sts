// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `/account-api/devices` (`portal/portal_devices.ts`): a person's own
//! registered devices, and registering one by proving a key of it, from the
//! page or from an app on the device.

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_credentials::credentials::Credentials;
use sts_credentials::js::{string_or, truthy};
use sts_credentials::webauthn::enrolment::key_name;
use sts_devices::attestation::PROOF_TYP;
use sts_devices::model::PLATFORMS;
use sts_devices::register::By;
use sts_mgmt_api::account::{refuse, Asked, Out, BASE};

use super::Account;
use crate::devices::enrolment::{key_kind, Described, Holder, No, Proof};

fn holder<'a>(asked: &'a Asked<'_>) -> Holder<'a> {
    Holder {
        session: asked.caller.map_or("", |c| c.session_id.as_str()),
        username: asked.who(),
    }
}

fn audience(asked: &Asked<'_>) -> String {
    format!("{}/portal/devices", asked.base)
}

fn described(asked: &Asked<'_>, device: &str) -> Described {
    Described {
        fields: Json::Object(asked.body.clone()),
        device: asked.said(device),
        key_label: asked.said("key_label"),
    }
}

// `cn=` of an application's DN.
fn common_name(dn: &str) -> String {
    let first = dn.split(',').next().unwrap_or("");
    match first.get(..3) {
        Some(cn) if cn.eq_ignore_ascii_case("cn=") => first[3..].to_string(),
        _ => first.to_string(),
    }
}

// A JSON door's refusal: OAuth's members beside the API's own.
fn door_refusal(status: u16, code: ErrorCode, why: String) -> Out {
    let extra = json!({ "error": "invalid_request",
                        "error_description": why });
    refuse(status, code, why, extra)
}

fn no_session(doing: &str) -> Out {
    door_refusal(
        400,
        codes::STS_PORTAL_0310,
        format!(
            "This token's sign-on session is not known here, so no \
             challenge can be {doing} it. Sign in again."
        ),
    )
}

impl Account {
    fn devices_of(&self, who: &str) -> Vec<Json> {
        let register = &self.shared.deps.devices;
        let held = register.read(|reader| reader.list_for(who));
        held.iter()
            .map(|one| {
                let view = one.view(|session| register.is_live(session, who));
                let keys = view["keys"].as_array().into_iter().flatten();
                let keys: Vec<Json> = keys
                    .map(|key| {
                        let level = key["attestation"].get("level");
                        json!({ "kind": string_or(key.get("kind"), ""),
                                "level": string_or(level, "self-asserted") })
                    })
                    .collect();
                let apps: Vec<String> =
                    one.applications.iter().map(|dn| common_name(dn)).collect();
                let used = Some(&view["lastUsed"]).filter(|at| truthy(at));
                json!({
                    "id": view["id"], "label": view["label"],
                    "applications": apps, "nativeSso": view["nativeSso"],
                    "sessionLive": view["sessionLive"], "keys": keys,
                    "attestation": view["attestation"]["level"],
                    "enrolment": view["enrolment"]["method"],
                    "lastUsed": used,
                })
            })
            .collect()
    }

    // `view()`.
    fn devices_view(&self, asked: &Asked<'_>) -> Json {
        let deps = &self.shared.deps;
        let of = holder(asked);
        let pending = |purpose| deps.devices.pending_for(of.session, purpose);
        let proof = pending("key").map(|one| {
            json!({ "challenge": one.challenge, "expiresAt": one.expires_at })
        });
        let linking = pending("webauthn").map(|one| {
            let rp_id = deps.signin.rp_id_of(asked.base);
            json!({
                "challenge": one.challenge, "rpId": rp_id,
                "user": of.username,
                "allow": string_or(one.detail.get("credentialId"), ""),
                "options": deps.signin.webauthn.request_options(&rp_id),
            })
        });
        let enrolled = deps.credentials.keys_of(of.username);
        let (mut keys, mut roaming) = (Vec::new(), Vec::new());
        for key in &enrolled {
            let (linkable, name) = key_kind(key);
            if !linkable {
                roaming.push(name);
                continue;
            }
            let att = &key["attestation"];
            keys.push(json!({
                "credentialId": string_or(key.get("credentialId"), ""),
                "name": key_name(key),
                "trusted": truthy(&att["verified"])
                    && truthy(&att["trusted"]),
            }));
        }
        json!({
            "devices": self.devices_of(of.username),
            "platforms": PLATFORMS,
            "proof": proof,
            "audience": audience(asked),
            "proofTyp": PROOF_TYP,
            "linking": linking,
            "link": { "enrolled": enrolled.len(), "keys": keys,
                      "roaming": roaming },
            // Remembered browsers are not in this runtime.
            "remember": false,
        })
    }

    /// `GET /account-api/devices`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn devices(&self, asked: &Asked<'_>) -> Out {
        Out::ok(self.devices_view(asked))
    }

    fn enrolment_audited(
        &self,
        asked: &Asked<'_>,
        action: &str,
        no: Option<&No>,
        mut detail: Json,
    ) {
        let who = asked.who();
        let could = if no.is_some() { "could not " } else { "" };
        let mut row = json!({
            "action": format!("portal.device.{action}"), "target": who,
            "summary": format!("{could}{action} a device on /portal/devices"),
        });
        if let Some(no) = no {
            row["outcome"] = json!("failure");
            row["errorCode"] = json!(no.code.as_str());
            detail["errors"] = json!([no.why]);
        }
        row["detail"] = detail;
        self.record(asked, row);
    }

    fn device_refused(&self, asked: &Asked<'_>, no: No) -> Out {
        let view = json!({ "view": self.devices_view(asked) });
        refuse(no.status, no.code, no.why, view)
    }

    fn device_done(&self, asked: &Asked<'_>, key: &str) -> Out {
        let message = if key.is_empty() {
            String::new()
        } else {
            let key = format!("portalDevices.done.{key}");
            self.said(asked.who(), &key)
        };
        Out::ok(json!({ "ok": true, "message": message }))
    }

    /// `POST /account-api/devices`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn act_on_devices(&self, asked: &Asked<'_>) -> Out {
        let register = &self.shared.deps.devices;
        let of = holder(asked);
        let action = match asked.said("action") {
            none if none.is_empty() => "remove".to_string(),
            some => some,
        };
        if action == "remember-browser" {
            // A port with nothing behind it.
            let no = No {
                code: codes::STS_DEVICE_0044,
                why: "This realm does not remember browsers.".into(),
                status: 400,
            };
            let via = json!({ "via": "portal" });
            self.enrolment_audited(asked, &action, Some(&no), via);
            return self.device_refused(asked, no);
        }
        if action == "remove" {
            return self.remove_own_device(asked);
        }
        if of.session.is_empty() {
            let no = No {
                code: codes::STS_PORTAL_0310,
                why: "This sign-in cannot register a device: sign in \
                      again, then try once more."
                    .into(),
                status: 400,
            };
            return self.device_refused(asked, no);
        }
        let (done, said) = match action.as_str() {
            "challenge" => (
                register.issue_challenge(of, "key", Json::Null).map(|_| ()),
                "",
            ),
            "cancel-proof" => {
                register.abandon(of.session, "key");
                (Ok(()), "")
            }
            "link-cancel" => {
                register.abandon(of.session, "webauthn");
                (Ok(()), "")
            }
            "prove" => (self.prove_from_page(asked), "registered"),
            "link-begin" => {
                let credential = asked.said("credential_id");
                let described = described(asked, "device");
                let begun = register.begin_link(of, &credential, &described);
                (begun.map(|_| ()), "")
            }
            "link-finish" => (self.finish_device_link(asked), "linked"),
            _ => return self.remove_own_device(asked),
        };
        match done {
            Ok(()) => self.device_done(asked, said),
            Err(no) => self.device_refused(asked, no),
        }
    }

    fn prove_from_page(&self, asked: &Asked<'_>) -> Result<(), No> {
        let object = asked.said("app_attest_object");
        let (proof, via) = if object.is_empty() {
            let token = asked.said("proof");
            let proof = (!token.is_empty()).then_some(Proof::Jws(token));
            (proof, "jwk-proof")
        } else {
            let proof = Proof::AppAttest {
                key_id: asked.said("app_attest_key_id"),
                attestation: object,
            };
            (Some(proof), "app-attest")
        };
        let done = self.shared.deps.devices.prove_key(
            holder(asked),
            &asked.said("challenge"),
            &audience(asked),
            proof.as_ref(),
            &described(asked, "device"),
        );
        let via = json!({ "via": via });
        self.enrolment_audited(asked, "prove", done.as_ref().err(), via);
        done.map(|_| ())
    }

    fn finish_device_link(&self, asked: &Asked<'_>) -> Result<(), No> {
        let deps = &self.shared.deps;
        let of = holder(asked);
        let posted = asked.said("credential");
        let credential: Json = serde_json::from_str(&posted)
            .inspect_err(|e| tracing::debug!("devices: a credential: {e}"))
            .unwrap_or_default();
        let ran = truthy(&credential["response"]);
        let refused = |why: String| {
            Err(No {
                code: codes::STS_DEVICE_0022,
                why,
                status: 400,
            })
        };
        let problem = if ran {
            deps.signin.rp_id_problem(asked.base).text().to_string()
        } else {
            String::new()
        };
        let linked = if !ran {
            if !truthy(&credential["error"]) {
                deps.devices.abandon(of.session, "webauthn");
            }
            refused(
                "Your browser did not run the ceremony, so nothing was \
                 linked. This one step needs a passkey prompt \u{2014} a \
                 passkey signs inside the authenticator, and no form can \
                 do it."
                    .into(),
            )
        } else if !problem.is_empty() {
            refused(problem)
        } else {
            let challenge = asked.said("challenge");
            let register = &deps.devices;
            register
                .finish_link(of, &challenge, &credential, asked.base)
                .map(|_| ())
        };
        self.link_ceremony(asked, &credential, linked.is_ok());
        let via = json!({ "via": "webauthn" });
        self.enrolment_audited(asked, "link", linked.as_ref().err(), via);
        linked
    }

    // The page's own row of the ceremony, beside the enrolment's.
    fn link_ceremony(&self, asked: &Asked<'_>, posted: &Json, ok: bool) {
        let deps = &self.shared.deps;
        let id = string_or(
            posted.get("rawId").filter(|one| truthy(one)),
            &string_or(posted.get("id"), ""),
        );
        let keys = deps.credentials.keys_of(asked.who());
        let mut held = keys
            .iter()
            .filter(|key| string_or(key.get("credentialId"), "") == id);
        let algorithm =
            held.next().map_or(Json::Null, Credentials::key_algorithm);
        let name = string_or(algorithm.get("name"), "");
        let offered = if algorithm.is_null() {
            json!([])
        } else {
            json!([name])
        };
        let code = if ok {
            ""
        } else {
            codes::STS_DEVICE_0022.as_str()
        };
        deps.signin.ceremonies.record(
            &json!({
                "ceremony": "assertion", "door": "portal",
                "username": asked.who(), "role": "",
                "lane": string_or(algorithm.get("lane"), ""),
                "outcome": if ok { "success" } else { "refused" },
                "errorCode": code, "offered": offered, "algorithm": name,
                "posted": if posted.is_null() { json!({}) }
                          else { posted.clone() },
                "userAgent": asked.headers.get("user-agent")
                    .map(|v| String::from_utf8_lossy(v.as_bytes())),
            }),
            chrono::Utc::now().timestamp_millis() as f64,
        );
    }

    fn remove_own_device(&self, asked: &Asked<'_>) -> Out {
        let register = &self.shared.deps.devices;
        let (id, who) = (asked.said("id"), asked.who());
        let done = register.act(false, |register| {
            register.remove(&id, Some(who), who, &By::default())
        });
        let why = done.as_ref().err().map(|no| no.why.clone());
        let could = if why.is_some() { "could not " } else { "" };
        let mut row = json!({
            "action": "portal.device.remove", "target": who,
            "summary": format!(
                "{could}removed device {id} on /portal/devices"),
            "detail": { "id": id },
        });
        if let Some(why) = &why {
            row["outcome"] = json!("failure");
            row["errorCode"] = json!(codes::STS_PORTAL_0088.as_str());
            row["detail"]["errors"] = json!([why]);
        }
        match done {
            Ok(done) => {
                register.follow(&done.steps);
                self.record(asked, row);
                self.device_done(asked, "removed")
            }
            Err(no) => {
                self.record(asked, row);
                let no = No {
                    code: codes::STS_PORTAL_0088,
                    why: no.why,
                    status: 400,
                };
                self.device_refused(asked, no)
            }
        }
    }

    /// `POST /account-api/devices/challenge`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn device_challenge(&self, asked: &Asked<'_>) -> Out {
        let of = holder(asked);
        if of.session.is_empty() {
            return no_session("bound to");
        }
        let register = &self.shared.deps.devices;
        match register.issue_challenge(of, "key", Json::Null) {
            Ok(one) => Out::ok(json!({
                "ok": true, "challenge": one.challenge,
                "audience": audience(asked), "typ": PROOF_TYP,
                "expires_at": one.expires_at,
                "proof_endpoint":
                    format!("{}{BASE}/devices/proof", asked.base),
            })),
            Err(no) => door_refusal(400, no.code, no.why),
        }
    }

    /// `POST /account-api/devices/proof`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn device_proof(&self, asked: &Asked<'_>) -> Out {
        let of = holder(asked);
        if of.session.is_empty() {
            return no_session("answered on");
        }
        let token = asked.said("proof");
        let (proof, via) = match asked.body.get("app_attest") {
            Some(app) if truthy(app) => (
                Some(Proof::AppAttest {
                    key_id: string_or(app.get("key_id"), ""),
                    attestation: string_or(app.get("attestation"), ""),
                }),
                "app-attest",
            ),
            _ => (
                (!token.is_empty()).then_some(Proof::Jws(token)),
                "jwk-proof",
            ),
        };
        let register = &self.shared.deps.devices;
        let done = register.prove_key(
            of,
            &asked.said("challenge"),
            &audience(asked),
            proof.as_ref(),
            &described(asked, "device_id"),
        );
        let via = json!({ "via": via, "door": "json" });
        self.enrolment_audited(asked, "prove", done.as_ref().err(), via);
        match done {
            Ok(done) => {
                let mut out = Out::ok(json!({
                    "ok": true, "device": done.device.view(|_| false),
                    "key": done.key,
                }));
                out.status = 201;
                out
            }
            Err(no) => door_refusal(no.status, no.code, no.why),
        }
    }
}
