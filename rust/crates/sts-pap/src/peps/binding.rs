// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHICH APPLICATION AN EMBEDDED POINT IS IN (`xacml/xacml_pep_binding.ts`):
//! kept on the account the point signs in as, set by an administrator, and
//! what its registration is checked against.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_pdp::js;
use sts_pdp::ports::{Asked, Journal};
use sts_pdp::store::Refused;

use super::ports::{Account, PepAccounts};
use super::registry::Registry;

/// `REMOTE_PEP_ROLE`.
pub const REMOTE_PEP_ROLE: &str = "REMOTE_PEPS";

/// The bindings.
pub struct Binding {
    pub(crate) accounts: Arc<dyn PepAccounts>,
    pub(crate) registry: Arc<Registry>,
    pub(crate) journal: Arc<dyn Journal>,
}

type Answer = Asked<Result<Json, Refused>>;

fn unwritten(what: String) -> Refused {
    Refused::new(codes::STS_XACML_0337, what)
}

impl Binding {
    /// `rolesOf()` has the points' role in it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn holds_role(&self, realm: &str, account: &Account) -> Asked<bool> {
        let held = self.accounts.roles_of(realm, &account.dn)?;
        Ok(held.iter().any(|role| role == REMOTE_PEP_ROLE))
    }

    /// `roles.remotePepGroup`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn group(&self, realm: &str) -> String {
        js::text(Some(&self.registry.value(realm, "roles.remotePepGroup")))
    }

    /// `eligible()`: whether a point may sign in as the account at all.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn eligible(
        &self,
        realm: &str,
        name: &str,
    ) -> Asked<Result<Account, Refused>> {
        if name.is_empty() {
            return Ok(Err(Refused::new(
                codes::STS_XACML_0334,
                "Which remote PEP? Send `name` (or `pep`): the username of \
                 its entry under this realm's ou=users.",
            )));
        }
        let entry = self.accounts.locate(realm, name)?.filter(|e| e.person);
        let Some(entry) = entry else {
            return Ok(Err(Refused::new(
                codes::STS_XACML_0334,
                format!(
                    "There is nobody called \"{name}\" in this realm's \
                     ou=users. An embedded PEP is bound on the entry it \
                     signs in as: create it (a service account in the \
                     remote PEPs group) first."
                ),
            )));
        };
        if !entry.service_account {
            return Ok(Err(Refused::new(
                codes::STS_XACML_0335,
                format!(
                    "\"{name}\" is not a service account. Only a remote \
                     PEP's identity is bound to an application, and a \
                     remote PEP's identity is a service account: putting \
                     the entry in the remote PEPs group makes it one."
                ),
            )));
        }
        if !self.holds_role(realm, &entry)? {
            return Ok(Err(Refused::new(
                codes::STS_XACML_0335,
                format!(
                    "\"{name}\" does not hold {REMOTE_PEP_ROLE}: it is not \
                     a member of the group roles.remotePepGroup names \
                     (\"{}\"). Add it to the group first.",
                    self.group(realm)
                ),
            )));
        }
        Ok(Ok(entry))
    }

    /// `applicationProblem()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn application_problem(
        &self,
        realm: &str,
        application: &str,
    ) -> Asked<Option<Refused>> {
        let why = if application.is_empty() {
            "Which application is the PEP embedded in? Send `application`: \
             its identifier in this realm's registry. To remove a binding, \
             use clear-pep-application."
                .to_string()
        } else if self
            .registry
            .registers
            .fields(realm, application)?
            .is_none()
        {
            format!(
                "This realm's registry holds no application \
                 \"{application}\". An embedded PEP is bound to an \
                 application that exists: register it first."
            )
        } else {
            return Ok(None);
        };
        Ok(Some(Refused::new(codes::STS_XACML_0336, why)))
    }

    fn audit(&self, realm: &str, name: &str, detail: String) {
        let row = json!({ "action": "xacml.pep.binding", "actor": "",
                          "target": name, "protocol": "XACML",
                          "detail": detail });
        self.journal
            .audit(realm, row.as_object().cloned().unwrap_or_default());
    }

    /// `set()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn set(&self, realm: &str, name: &str, application: &str) -> Answer {
        let entry = match self.eligible(realm, name)? {
            Ok(entry) => entry,
            Err(refused) => return Ok(Err(refused)),
        };
        if let Some(refused) = self.application_problem(realm, application)? {
            return Ok(Err(refused));
        }
        let previous = entry.application;
        let answer = |what: String| {
            json!({ "ok": true, "pep": name, "application": application,
                    "previous": previous, "what": what })
        };
        if previous == application {
            return Ok(Ok(answer(format!(
                "\"{name}\" was already bound to \"{application}\". Nothing \
                 changed."
            ))));
        }
        if !self.accounts.bind(realm, &entry.dn, application)? {
            return Ok(Err(unwritten(format!(
                "The directory refused to write \"{name}\"'s binding. \
                 Nothing changed."
            ))));
        }
        let (was, instead) = if previous.is_empty() {
            (String::new(), String::new())
        } else {
            (
                format!(" (it was bound to \"{previous}\")"),
                format!(", replacing \"{previous}\""),
            )
        };
        self.audit(
            realm,
            name,
            format!(
                "Bound the embedded remote PEP \"{name}\" to the \
                 application \"{application}\"{was}."
            ),
        );
        Ok(Ok(answer(format!(
            "Bound the embedded remote PEP \"{name}\" to \
             \"{application}\"{instead}. A registration as an embedded PEP \
             is checked against it."
        ))))
    }

    /// `clear()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn clear(&self, realm: &str, name: &str) -> Answer {
        let entry = if name.is_empty() {
            None
        } else {
            self.accounts.locate(realm, name)?.filter(|e| e.person)
        };
        let Some(entry) = entry else {
            let why = if name.is_empty() {
                "Which remote PEP? Send `name` (or `pep`).".to_string()
            } else {
                format!(
                    "There is nobody called \"{name}\" in this realm's \
                     ou=users."
                )
            };
            return Ok(Err(Refused::new(codes::STS_XACML_0334, why)));
        };
        let previous = entry.application;
        let answer = |what: String| {
            json!({ "ok": true, "pep": name, "application": "",
                    "previous": previous, "what": what })
        };
        if previous.is_empty() {
            return Ok(Ok(answer(format!(
                "\"{name}\" was bound to no application. Nothing changed."
            ))));
        }
        if !self.accounts.bind(realm, &entry.dn, "")? {
            return Ok(Err(unwritten(format!(
                "The directory refused to remove \"{name}\"'s binding. \
                 Nothing changed."
            ))));
        }
        self.audit(
            realm,
            name,
            format!(
                "Removed the embedded remote PEP \"{name}\"'s binding to \
                 the application \"{previous}\"."
            ),
        );
        Ok(Ok(answer(format!(
            "Removed \"{name}\"'s binding to \"{previous}\". A registration \
             as an embedded PEP is refused until it is bound again."
        ))))
    }

    /// `of()`: the application an account is bound to, or empty.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn of(&self, realm: &str, name: &str) -> Asked<String> {
        let entry = self.accounts.locate(realm, name)?;
        Ok(entry
            .filter(|entry| entry.person)
            .map(|entry| entry.application)
            .unwrap_or_default())
    }
}
