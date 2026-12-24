// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Directory → Hardware tokens (`mgmt-api/hardware_tokens_api.ts`): the
//! register of physical tokens over the runtime's own people, credentials
//! and sessions, its page, the lost-key act, and the job that writes a
//! holder's entry again.
//!
//! What a loss retires is here: a passkey leaves its holder's entry, and a
//! certificate is revoked for key compromise. The sessions either signed in
//! end with it.

use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

use axum::extract::Request as HttpRequest;
use axum::routing::get;
use serde_json::{json, Value as Json};
use sts_authn::ports::People;
use sts_cluster::schedule::{JobSpec, RunContext, Schedule, Scope};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm;
use sts_core::realm_store::{RealmMap, StoreSpec};
use sts_core::unit::Ended;
use sts_credentials::hardware_tokens::{
    Attested, Evidence, HardwareTokens, Holders, Loss, LossRecovery, OnToken,
    Page, Parts, Recorder, Retire, StillLive, ATTRIBUTE, HANDLE,
};
use sts_credentials::oath_tokens::{OathTokens, Retirer};
use sts_credentials::ports::Hook;
use sts_credentials::session_checks::key_credential_type;
use sts_credentials::yubiotp_store::{self, YubiKeys};
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::paging::{Options, Paging};
use sts_mgmt_api::setup::Answered;

use crate::family::{Family, FamilyDeps, Shared};
use crate::oauth::unrouted;

#[cfg(test)]
#[path = "family_hardware_tokens/card_tests.rs"]
mod card_tests;
mod oath_admin;
mod ykval;
mod yubi_admin;

const NAME: &str = "hardware-tokens";
/// The reason a recovery is pending after a loss (`credentials.ts`).
const LOST_KEY: &str = "lost-key";
const JOB: &str = "hardware-tokens.entries";
const JOB_EVERY_MS: f64 = 600_000.0;
pub(crate) const PIV_PROFILES: [&str; 4] = [
    "piv-auth",
    "piv-sign",
    "piv-key-management",
    "piv-card-auth",
];

fn text(body: &Json, name: &str) -> String {
    body[name].as_str().unwrap_or_default().trim().to_string()
}

/// A page of an inventory. Every row is held, so none is cut short.
fn paged(
    asked: &Asked<'_>,
    list: impl Fn(&str, &str, usize, usize) -> Page,
) -> Json {
    let said = |name: &str| {
        let given = asked.query.get(name).and_then(Json::as_str);
        given.unwrap_or_default().to_string()
    };
    let q: String = said("q").chars().take(256).collect();
    let status = said("status");
    let noun = Options {
        noun: "tokens",
        ..Options::default()
    };
    let total = list(&q, &status, 0, 1).total;
    let paging = Paging::of(asked.query, total, noun);
    let page = list(
        &q,
        &status,
        usize::try_from(paging.offset).unwrap_or(0),
        usize::try_from(paging.per_page).unwrap_or(1),
    );
    json!({ "tokens": page.tokens, "paging": paging.to_json(),
            "capped": false, "q": q, "status": status })
}

/// The entries, as the credential attributes are read and written.
struct Entries(Arc<Shared>, &'static str);

impl Entries {
    fn people(&self) -> &sts_authn_api::wiring::DirectoryPorts {
        &self.0.deps.people
    }
}

impl Holders for Entries {
    fn id_of(&self, username: &str) -> Hook<Option<String>> {
        let subject = self.people().subject_for_name(username);
        Ok(subject.strip_prefix("urn:uuid:").map(String::from))
    }

    fn name_of(&self, id: &str) -> Hook<Option<String>> {
        let name = self.people().name_for_subject(&format!("urn:uuid:{id}"));
        Ok(Some(name).filter(|name| !name.is_empty()))
    }

    fn read(&self, id: &str) -> Hook<Option<Vec<String>>> {
        let Some(name) = self.name_of(id)? else {
            return Ok(None);
        };
        let held = self.people().person_attribute(&name, self.1);
        Ok(Some(held.unwrap_or_default()))
    }

    fn write(&self, id: &str, values: &[String]) -> Hook<()> {
        let Some(name) = self.name_of(id)? else {
            return Ok(());
        };
        let written = self.people().write_attribute(
            &name,
            self.1,
            Some(values.to_vec()),
        )?;
        if written {
            Ok(())
        } else {
            Err("the entry was not written".into())
        }
    }
}

struct Audited(Arc<Shared>);

impl Recorder for Audited {
    fn record(&self, row: &Json) {
        self.0.deps.audit.audit(row);
    }
}

/// `noteLossRecoveries()` for one person: where every passkey they have is
/// on the lost token, and while they still have them.
struct Recovery(Arc<Shared>);

impl LossRecovery for Recovery {
    fn note(&self, username: &str, lost: &[String]) -> bool {
        let deps = &self.0.deps;
        let others = deps.credentials.keys_of(username).iter().any(|key| {
            let id = key["credentialId"].as_str().unwrap_or_default();
            !lost.iter().any(|one| one == id)
        });
        !others
            && deps.credentials.note_recovery(
                &deps.signin.webauthn,
                username,
                LOST_KEY,
            )
    }
}

fn reported(token: &Json, by: &str) -> String {
    let said = |name: &str| token[name].as_str().unwrap_or_default();
    format!(
        "{by} reporting hardware token {} {} lost",
        said("vendor"),
        said("serial")
    )
}

/// The sessions a retired credential signed in.
fn end_sessions(
    deps: &FamilyDeps,
    factor: &Json,
    token: &Json,
    loss: &Loss,
) -> u64 {
    let options = sts_logout::TerminateOptions {
        actor: loss.actor.clone(),
        by: reported(token, &loss.actor),
        channel: "http".into(),
        initiating_entity: party(loss).into(),
        ..Default::default()
    };
    let done =
        deps.logout
            .end_factor_sessions(&loss.username, factor, &options);
    done["sessionsEnded"].as_u64().unwrap_or(0)
}

fn party(loss: &Loss) -> &'static str {
    if loss.by_admin {
        "admin"
    } else {
        "user"
    }
}

struct Passkey(Arc<Shared>);

impl Retire for Passkey {
    fn label(&self) -> &'static str {
        "FIDO credential"
    }

    fn retire(
        &self,
        token: &Json,
        credential: &Json,
        loss: &Loss,
    ) -> Result<u64, StillLive> {
        use sts_credentials::ports::AccountSignals;
        let deps = &self.0.deps;
        let id = credential["ref"].as_str().unwrap_or_default();
        let keys = deps.credentials.keys_of(&loss.username);
        let Some(going) = keys.iter().find(|key| key["credentialId"] == id)
        else {
            // Removed by another door: nothing is live.
            return Ok(0);
        };
        let gone = deps.credentials.remove_key(&loss.username, id, true);
        if !gone.ok() {
            let why = gone.value["errors"][0].as_str();
            return Err(StillLive {
                code: gone.code.unwrap_or(codes::STS_HWTOKEN_0007),
                why: why.unwrap_or("not removed").to_string(),
            });
        }
        deps.signals.credential_changed(&json!({
            "username": loss.username,
            "credentialType": key_credential_type(going),
            "fido2Aaguid": going["aaguid"].as_str().unwrap_or_default(),
            "friendlyName": going["label"].as_str().unwrap_or_default(),
            "changeType": "delete", "initiatingEntity": party(loss),
            "via": loss.via,
            "reasonAdmin": format!(
                "Hardware token {} {} was reported lost by {}.",
                text(token, "vendor"), text(token, "serial"), loss.actor),
            "reasonUser": "A security key of yours was reported lost, and \
                           its passkey was removed.",
        }));
        let factor = json!({ "kind": "webauthn", "credentialId": id });
        Ok(end_sessions(deps, &factor, token, loss))
    }
}

struct Certificate(Arc<Shared>);

impl Retire for Certificate {
    fn label(&self) -> &'static str {
        "X.509 certificate"
    }

    fn retire(
        &self,
        token: &Json,
        credential: &Json,
        loss: &Loss,
    ) -> Result<u64, StillLive> {
        let live = |code, why: &str| StillLive {
            code,
            why: why.to_string(),
        };
        let reference = text(credential, "ref");
        let print = reference.strip_prefix("sha256:");
        // A row from before the #1955 review is filed by the serial itself.
        let serial = match text(credential, "serial") {
            none if none.is_empty() && print.is_none() => reference.clone(),
            serial => serial,
        };
        if serial.is_empty() {
            return Err(live(
                codes::STS_HWTOKEN_0007,
                "the certificate's serial is not on the token record",
            ));
        }
        let Some(core) = self.0.deps.trust.enrollment() else {
            return Err(live(
                codes::STS_HWTOKEN_0007,
                "the certificate authority has not started",
            ));
        };
        let family = text(credential, "family");
        let family = Some(family.as_str()).filter(|one| !one.is_empty());
        let done = core
            .revoke_enrolled(
                &serial,
                "keyCompromise",
                &loss.actor,
                None,
                family,
                false,
            )
            .map_err(|r| live(r.code, &r.sentence))?;
        let known = text(credential, "thumbprint");
        let print = match (known.as_str(), print) {
            ("", Some(print)) => print.to_string(),
            ("", None) => text(&done.record, "thumbprint"),
            (known, _) => known.to_string(),
        };
        if print.is_empty() {
            return Ok(0);
        }
        // As the sign-in door names a certificate.
        let pairs: Vec<String> = print
            .to_uppercase()
            .as_bytes()
            .chunks(2)
            .map(|two| String::from_utf8_lossy(two).into_owned())
            .collect();
        let factor = json!({ "kind": "certificate",
                             "certificateId": pairs.join(":") });
        Ok(end_sessions(&self.0.deps, &factor, token, loss))
    }
}

/// `pivRules()`: the PIV profiles this realm's EST issues, and the two
/// switches.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn piv_rules(settings: &sts_core::settings::Settings) -> Json {
    let allowed = settings.value_of("est.allowedProfiles");
    let allowed: Vec<&str> =
        allowed.as_str().split(',').map(str::trim).collect();
    let mut profiles = PIV_PROFILES.to_vec();
    profiles.retain(|one| allowed.contains(one));
    json!({
        "profiles": profiles,
        "requireAttestation":
            settings.value_of("piv.requireAttestation").as_bool(),
        "keyEscrow": settings.value_of("piv.keyEscrow").as_bool(),
    })
}

/// Which of the three registers a row is of.
#[derive(Clone, Copy)]
enum Kept {
    Token,
    Oath,
    Yubi,
}

/// The card a certificate was issued to on its attestation, as the register
/// takes one (`recordToken()`).
fn on_card(token: &Json) -> Attested {
    let (on, said) = (&token["credential"], &token["evidence"]);
    Attested {
        username: text(token, "username"),
        vendor: text(token, "vendor"),
        serial: text(token, "serial"),
        model: text(token, "model"),
        firmware: text(token, "firmware"),
        form_factor: text(token, "formFactor"),
        fips: token["fips"] == true,
        credential: OnToken {
            kind: "x509",
            reference: text(on, "ref"),
            family: text(on, "family"),
            label: text(on, "label"),
            serial: text(on, "serial"),
            thumbprint: text(on, "thumbprint"),
            ..OnToken::default()
        },
        evidence: Evidence {
            source: "piv-attestation",
            format: text(said, "format"),
            detail: text(said, "detail"),
            smart_card: said["smartCard"] == true,
            pin_policy: text(said, "pinPolicy"),
            touch_policy: text(said, "touchPolicy"),
            slot: text(said, "slot"),
            ..Evidence::default()
        },
        actor: text(token, "actor"),
        via: text(token, "via"),
    }
}

pub struct HardwareTokenFamily {
    shared: Arc<Shared>,
    pub(crate) tokens: Arc<HardwareTokens>,
    pub(crate) oath: Arc<OathTokens>,
    pub(crate) yubi: Arc<YubiKeys>,
    /// The realms whose every row this process has put on its holder's
    /// entry: what an upgrade owes the entries once.
    // realm: a word, not data; a realm of the same id has no row that waits.
    whole: Mutex<HashSet<String>>,
}

impl HardwareTokenFamily {
    /// Declares the register.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn family(shared: Arc<Shared>) -> Arc<HardwareTokenFamily> {
        let deps = &shared.deps;
        let mut retirers: BTreeMap<&'static str, Arc<dyn Retire>> =
            BTreeMap::new();
        retirers.insert("fido", Arc::new(Passkey(shared.clone())));
        retirers.insert("x509", Arc::new(Certificate(shared.clone())));
        let oath = oath_admin::inventory(&shared);
        for (kind, totp) in [("hotp", false), ("totp", true)] {
            let tokens = oath.clone();
            retirers.insert(kind, Arc::new(Retirer { tokens, totp }));
        }
        let yubi = yubi_admin::inventory(&shared);
        let retirer = yubiotp_store::Retirer(yubi.clone());
        retirers.insert("yubico-otp", Arc::new(retirer));
        let tokens = Arc::new(HardwareTokens::new(Parts {
            env: Arc::new(sts_authn_api::wiring::Environment {
                settings: deps.settings.clone(),
                mode: deps.mode.clone(),
                registry: deps.registry.clone(),
            }),
            holders: Arc::new(Entries(shared.clone(), ATTRIBUTE)),
            recorder: Arc::new(Audited(shared.clone())),
            recovery: Arc::new(Recovery(shared.clone())),
            retirers,
            register: RealmMap::new(
                &deps.lifecycle,
                &deps.handles,
                StoreSpec::persisted(HANDLE),
            ),
        }));
        shared.deps.credentials.set_register(&tokens);
        let register = tokens.clone();
        shared.deps.attested.fill(Arc::new(move |token: &Json| {
            let kept = register.record_attested(&on_card(token));
            kept.map(drop).map_err(|refused| refused.why)
        }));
        let me = Arc::new(HardwareTokenFamily {
            shared: shared.clone(),
            tokens,
            oath,
            yubi,
            whole: Mutex::default(),
        });
        if shared.hardware_tokens.set(Arc::downgrade(&me)).is_err() {
            tracing::warn!("the hardware tokens were declared twice");
        }
        me
    }

    /// `view()`: the realm's tokens, a page of them.
    fn view(&self, asked: &Asked<'_>) -> Json {
        let mut page = paged(asked, |q, status, offset, limit| {
            self.tokens.list(q, status, offset, limit)
        });
        page["piv"] = piv_rules(&self.shared.deps.settings);
        // Neither register is this service's yet: nothing it runs can have
        // made a row of either.
        page["escrowed"] = json!([]);
        page["sshCertificates"] = json!([]);
        page
    }

    fn lost(&self, asked: &Asked<'_>) -> Answered {
        let actor = asked.caller.map(|one| one.name.clone());
        let loss = Loss {
            actor: actor.unwrap_or_default(),
            via: "api".into(),
            by_admin: true,
            username: String::new(),
        };
        let key = text(asked.body, "key");
        let mut done = match self.tokens.mark_lost(&key, &loss, None) {
            Ok(done) => done,
            Err(refused) => {
                let already = refused.code == codes::STS_HWTOKEN_0006;
                return Answered {
                    status: if already { 409 } else { 404 },
                    body: json!({ "ok": false, "errors": [refused.why] }),
                    code: Some(refused.code),
                };
            }
        };
        // No error code in the answer: the audit row has it.
        for name in ["retired", "notRetired"] {
            for row in done[name].as_array_mut().into_iter().flatten() {
                if let Some(row) = row.as_object_mut() {
                    row.remove("errorCode");
                }
            }
        }
        let count = |name: &str| done[name].as_array().map_or(0, Vec::len);
        let noted: Vec<&str> = done["recoveryNoted"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Json::as_str)
            .collect();
        let pending = if noted.is_empty() {
            String::new()
        } else {
            format!(
                " A recovery is now pending for {}: their next sign-in a \
                 passkey does not answer is held to the passkey policy's \
                 recoveryAssurance.",
                noted.join(", ")
            )
        };
        let message = format!(
            "Hardware token {} is reported lost: {} credential(s) retired, \
             {} not.{pending}",
            text(&done["token"], "key"),
            count("retired"),
            count("notRetired")
        );
        Answered::ok(json!({ "ok": true, "message": message,
                             "token": done["token"],
                             "retired": done["retired"],
                             "notRetired": done["notRetired"] }))
    }

    /// `syncEntries()` of one realm. Each token is a unit of its own, over
    /// its row as it is then: one reported lost meanwhile is not put back.
    /// A run that is no longer this node's stops, with the rest still owed.
    async fn sync(self: Arc<Self>, run: RunContext) -> Json {
        let here = realm::current_id();
        let first = {
            let whole = self.whole.lock();
            !whole
                .unwrap_or_else(PoisonError::into_inner)
                .contains(&here)
        };
        // The scheduler may have had its first run before a test has any
        // token: a run that a test starts is a new process's first.
        #[cfg(test)]
        let first = first || run.trigger == "test";
        let owing = [
            (Kept::Token, self.tokens.owing(first)),
            (Kept::Oath, self.oath.owing(first)),
            (Kept::Yubi, self.yubi.owing(first)),
        ];
        let (mut written, mut pending) = (0, 0);
        for (kind, keys) in owing {
            for key in keys {
                if !(run.still_owner)() {
                    pending += 1;
                    continue;
                }
                match self.clone().synced(kind, key).await {
                    true => written += 1,
                    false => pending += 1,
                }
            }
        }
        if pending == 0 {
            let mut whole =
                self.whole.lock().unwrap_or_else(PoisonError::into_inner);
            whole.insert(here);
        }
        json!({ "written": written, "pending": pending })
    }

    async fn synced(self: Arc<Self>, kind: Kept, key: String) -> bool {
        let (shared, name) = (self.shared.clone(), key.clone());
        let units = shared.deps.units.clone();
        let work = move || match kind {
            Kept::Token => self.tokens.sync_one(&key),
            Kept::Oath => self.oath.sync_one(&key),
            Kept::Yubi => self.yubi.sync_one(&key),
        };
        let work = async move { shared.waiting(String::new(), work).await };
        let done = units.run("a hardware token on its entry", work, |_| true);
        let why = match done.await {
            Ended::Committed(Ok(is_whole)) => return is_whole,
            Ended::Committed(Err(why)) => why,
            Ended::Refused(_, why) => why.why,
            Ended::RolledBack(_) => "it was undone".to_string(),
        };
        tracing::warn!(
            "{}hardware tokens: {name} could not be put on its holder's \
             entry ({why}); the entries job writes it again.",
            tag(codes::STS_HWTOKEN_0015)
        );
        false
    }
}

/// What `/admin-api/hardware-tokens/:action` answers an act it has not, with
/// the acts it has in Node's order.
#[tracing::instrument(level = "debug")]
fn unknown_action(action: &str) -> Answered {
    let known = [
        "lost",
        "enrol-piv",
        "recover-key",
        "revoke-ssh",
        "issue-ssh",
        "import-pskc",
        "assign-oath",
        "remove-oath",
        "import-yubiotp",
        "assign-yubiotp",
        "remove-yubiotp",
        "ykval-client-add",
        "ykval-client-remove",
    ];
    let action: String = action.chars().take(64).collect();
    let known = known.join(", ");
    let why = format!("Unknown action \"{action}\". The actions are: {known}.");
    Answered::refused(codes::STS_HWTOKEN_0012, vec![why])
}

impl Family for HardwareTokenFamily {
    fn name(&self) -> &'static str {
        NAME
    }

    fn routes(self: Arc<Self>) -> axum::Router {
        let door = |me: &Arc<Self>| {
            let me = me.clone();
            move |request: HttpRequest| me.clone().verify(request)
        };
        let verify = get(door(&self)).post(door(&self)).fallback(unrouted);
        axum::Router::new().route(ykval::PATH, verify)
    }

    fn jobs(self: Arc<Self>) -> Vec<JobSpec> {
        let mut job = JobSpec::new(
            JOB,
            "Hardware tokens on entries",
            "Writes onto their holders' entries the hardware tokens whose \
             entry write did not happen, and on its first run in a process \
             copies every token recorded before they were kept on entries \
             onto its holder.",
            "common/token_entries.ts",
            Schedule::Every(Arc::new(|| JOB_EVERY_MS)),
        );
        job.scope = Scope::Realm;
        job.run = Some(Arc::new(move |run| {
            let me = self.clone();
            Box::pin(async move { Ok(me.sync(run).await) })
        }));
        vec![job]
    }

    fn admin(&self, asked: &Asked<'_>) -> Option<Answered> {
        match (asked.operation_id, asked.action) {
            ("getHardwareTokens", _) => Some(Answered::ok(self.view(asked))),
            ("reportHardwareTokenLost", _) | (_, "lost") => {
                Some(self.lost(asked))
            }
            ("getOathTokens", _) => Some(Answered::ok(self.oath_view(asked))),
            ("importPskcSeedFile", _) | (_, "import-pskc") => {
                Some(self.import_pskc(asked))
            }
            ("assignOathToken", _) | (_, "assign-oath") => {
                Some(self.assign_oath(asked))
            }
            ("removeOathToken", _) | (_, "remove-oath") => {
                Some(self.remove_oath(asked))
            }
            ("getYubiOtpTokens", _) => {
                Some(Answered::ok(self.yubi_view(asked)))
            }
            ("importYubiOtpCsv", _) | (_, "import-yubiotp") => {
                Some(self.import_yubi(asked))
            }
            ("assignYubiOtp", _) | (_, "assign-yubiotp") => {
                Some(self.assign_yubi(asked))
            }
            ("removeYubiOtp", _) | (_, "remove-yubiotp") => {
                Some(self.remove_yubi(asked))
            }
            ("addYkvalClient", _) | (_, "ykval-client-add") => {
                Some(self.add_client(asked))
            }
            ("removeYkvalClient", _) | (_, "ykval-client-remove") => {
                Some(self.remove_client(asked))
            }
            ("", action) => Some(unknown_action(action)),
            _ => None,
        }
    }
}
