// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE ACCESS REQUESTS IN THE RUNTIME (`authzen/authzen_access_request.ts`):
//! what a denial says of how it may be requested, the tasks that come of it,
//! who decides one, and who is told. The rules are
//! `sts_authzen::access_request`'s; here is what they stand on.
//!
//! * [`stores`], what is kept;
//! * [`denials`], a denial that may be requested and an approval presented;
//! * [`submit`], a submission, of one or of several;
//! * [`assertion`], the word of another issuer about who acts;
//! * [`approvers`], who may decide;
//! * [`decide`], how a task ends;
//! * [`catalogs`], what may be asked for under a denial;
//! * [`deliver`], who is told that one ended;
//! * [`sweep`], the job;
//! * [`doors`], the profile's endpoints;
//! * [`form`], the two pages of the portal;
//! * [`admin`], the same to an administrator.
//!
//! WHAT HAPPENS ONCE IS SETTLED BY A CLAIM: that a denial is requested, that
//! a task is decided, that an assertion is presented. A claim is one atomic
//! operation of the store, so of any number of requests at any number of
//! nodes one is told it won, and it is given back where the operation is not
//! kept. A claim that cannot be asked for refuses.
//!
//! NOT HERE: an approver and a requester are not mailed, since this runtime
//! sends no mail.

pub(crate) mod admin;
mod approvers;
mod assertion;
mod catalogs;
mod decide;
mod deliver;
mod denials;
mod doors;
mod form;
#[cfg(test)]
mod node_tests;
mod stores;
mod submit;
mod sweep;

pub(crate) use decide::Act;
pub(crate) use deliver::Finished;
pub(crate) use form::{FormRefused, FormSent};
pub(crate) use stores::Stores;
pub(crate) use sweep::job;

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_authzen::access_request::asked::{Registered, Tries};
use sts_authzen::access_request::shown::{self, Dress};
use sts_authzen::access_request::{states, text, Switches, FORM_PATH};
use sts_authzen::model;
use sts_core::errors::ErrorCode;
use sts_core::log::tag;
use sts_http::i18n::accept_language;
use sts_oid4vc::ports::JosePolicy as _;
use tokio::runtime::Handle;

use crate::admin_api::authzen::Callers;
use crate::family::Shared;
use crate::family_oid4vc::keys::{HeaderUse, RealmJose};

/// Who acts when nobody does.
const SERVICE: &str = "the access request service";

/// The certificate of a published document's signature: `x5c`, `x5u`, both
/// or none.
const DOCUMENT: HeaderUse =
    HeaderUse::new("oauth2.signedMetadataCertificateHeader", "none", false);

/// The access requests of the ambient realm.
#[derive(Clone)]
pub(crate) struct Requests {
    shared: Arc<Shared>,
}

impl Requests {
    // Hot path: no span.
    pub(crate) fn over(shared: &Arc<Shared>) -> Requests {
        Requests {
            shared: shared.clone(),
        }
    }

    fn stores(&self) -> &Arc<Stores> {
        &self.shared.access_requests
    }

    /// What the realm turned on.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn on(&self) -> Switches {
        let settings = &self.shared.deps.settings;
        Switches::of(|key| settings.value_of(key).as_bool())
    }

    fn number(&self, name: &str) -> i64 {
        let settings = &self.shared.deps.settings;
        settings.value_of(&format!("authzen.{name}")).as_int()
    }

    fn now(&self) -> i64 {
        self.shared.deps.oauth.tokens.clock.now_s()
    }

    /// How often a callback is tried where its endpoint says nothing.
    fn tries(&self) -> Tries {
        Tries::of(
            self.number("callbackAttempts"),
            self.number("callbackBackoffS"),
        )
    }

    fn audit(&self, act: &str, actor: &str, detail: String, code: Code) {
        let mut row = json!({
            "action": format!("authzen.access-request.{act}"),
            "actor": actor, "protocol": "AuthZEN", "detail": detail,
        });
        if let Some(code) = code {
            row["errorCode"] = json!(code.as_str());
        }
        self.shared.deps.audit.audit(&row);
    }

    // ---- what is signed ---------------------------------------------------

    /// `signPublishedDocument()`: the claims, this realm's name and how long
    /// they are good for, under its own key, whose certificate is named as
    /// the realm says for every document it publishes.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn sign(
        &self,
        claims: Json,
        iss: &str,
        lifetime_s: i64,
    ) -> Result<String, String> {
        let Json::Object(mut claims) = claims else {
            return Err("what was to be signed is no object".to_string());
        };
        let now = self.now();
        claims.insert("iss".into(), json!(iss));
        claims.insert("iat".into(), json!(now));
        claims.insert("exp".into(), json!(now + lifetime_s.max(1)));
        let deps = &self.shared.deps;
        let keys = &self.shared.authzen_keys;
        let alg = self.published_document_alg();
        let key = keys.realm_key(&alg).await.map_err(|e| e.to_string())?;
        let prefix = deps.registry.current_prefix();
        let origin = iss.strip_suffix(prefix.as_str()).unwrap_or(iss);
        let mut head = keys.certificate_header(DOCUMENT, &key, origin);
        head.insert("typ".into(), json!("JWT"));
        let signed = key.jws(head, &Json::Object(claims)).await;
        signed.map_err(|e| e.to_string())
    }

    // `signedMetadataAlg()`: the setting, unless the realm may not sign with
    // it, which is then the realm's own.
    fn published_document_alg(&self) -> String {
        let policy = RealmJose(self.shared.deps.settings.clone());
        let set = policy.0.value_of("oauth2.signedMetadataAlgorithm");
        let alg = match set.as_str() {
            "" => "RS256",
            alg => alg,
        };
        if policy.sign_cause(alg).is_some() {
            return policy.default_alg();
        }
        alg.to_string()
    }

    /// The claims of a document of that kind this realm signed. Whether it
    /// is past its time is for who asks.
    fn signed_here(&self, token: &str, kind: &str) -> Option<Json> {
        let signer = &self.shared.deps.oauth.tokens.signer;
        signer
            .verify_own_signature(token, self.now())
            .inspect_err(|why| {
                tracing::debug!("authzen: no document of this realm: {why}");
            })
            .ok()
            .filter(|claims| {
                let typ = sts_oauth::js::header_member(token, "typ");
                shown::is_document(&typ, claims, kind)
            })
    }

    // ---- how it is shown --------------------------------------------------

    fn display_of(&self, status: &str, languages: &str) -> Option<Json> {
        if !self.on().display || !states().contains(&status) {
            return None;
        }
        let words = &self.shared.deps.oauth.catalogs;
        let words = words.translator(&accept_language(languages), "");
        let said = [("status", status)];
        Some(json!({
            "title": words.text("authzenDisplay.taskTitle", &said),
            "description": words.text("authzenDisplay.taskDescription", &said)
        }))
    }

    /// How a task is dressed for a reader of these languages; a machine that
    /// is told of it is sent no words for a person.
    fn dress(&self, task: &Json, languages: Option<&str>) -> Dress {
        let status = text(&task["status"]);
        // A task's id is base64url behind `arq_`.
        let ticket = self.on().form.then(|| {
            let (base, id) = (text(&task["base"]), text(&task["id"]));
            format!("{base}{FORM_PATH}?request={id}")
        });
        Dress {
            display: languages.and_then(|one| self.display_of(&status, one)),
            ticket,
        }
    }

    /// `bodyOf()`.
    fn body_of(&self, task: &Json, languages: &str) -> Json {
        let body = shown::body_of(task, self.dress(task, Some(languages)));
        model::held("task-response", body, "an access request endpoint")
    }

    // ---- who asks ---------------------------------------------------------

    /// `callbackCaller()`: what an administrator registered for a caller,
    /// by any name it goes by.
    #[tracing::instrument(level = "debug", skip(self))]
    fn registered(&self, name: &str) -> Option<Registered> {
        let registers = &self.shared.registers;
        let one = Callers::registered(&registers.dir, &registers.apps, name)?;
        Some(Registered {
            is_application: one.kind == "application",
            name: one.name,
            callbacks: one.callbacks,
            configs: one.callback_configs,
        })
    }
}

type Code = Option<ErrorCode>;

/// Runs what is asynchronous from a thread that may wait: one of the blocking
/// pool, where this family's requests are, or a worker's that the management
/// API's and the account API's acts are on.
fn wait<T>(work: impl std::future::Future<Output = T>) -> T {
    tokio::task::block_in_place(|| Handle::current().block_on(work))
}

fn warn(code: ErrorCode, what: std::fmt::Arguments<'_>) {
    tracing::warn!("{}authzen: {what}", tag(code));
}
