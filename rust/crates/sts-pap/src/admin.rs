// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE ACTS ON A POLICY (`policyAction()` and `editorAction()` of
//! `xacml/xacml_admin.ts`): made from a template or from ALFA, enabled,
//! disabled, made the root, deleted, and edited one node at a time.
//!
//! **AN ACT IS ONE CHANGE** ([`PolicyStore::change`]): what it reads is what
//! it writes over, a second administrator's edit waits for it, and an act
//! that is refused has changed nothing.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_pdp::js;
use sts_pdp::ports::{Asked, Journal};
use sts_pdp::store::{Changing, PolicyRow, PolicyStore, Refused, WriteOptions};
use sts_xacml::policy::PolicyNode;
use sts_xacml::xml::write_policy;

use crate::{alfa, editor, templates, tree};

/// `POLICY_ACTIONS`.
pub const POLICY_ACTIONS: [&str; 6] = [
    "enable",
    "disable",
    "set-root",
    "delete",
    "create-from-template",
    "import-alfa",
];

/// `EDITOR_ACTIONS`.
pub const EDITOR_ACTIONS: [&str; 35] = [
    "remove",
    "add-rule",
    "add-target-anyof",
    "add-allof",
    "add-match",
    "edit-match",
    "edit-rule",
    "edit-policy",
    "add-condition",
    "set-expression-apply",
    "set-expression-value",
    "set-expression-designator",
    "set-expression-selector",
    "set-expression-function",
    "set-expression-variable",
    "add-argument",
    "edit-apply",
    "edit-value",
    "edit-designator",
    "edit-selector",
    "edit-function",
    "add-rule-obligation",
    "add-policy-obligation",
    "add-rule-advice",
    "add-policy-advice",
    "edit-obligation",
    "add-assignment",
    "edit-assignment",
    "add-variable",
    "edit-variable",
    "add-policy",
    "add-policyset",
    "add-policy-reference",
    "add-policyset-reference",
    "edit-reference",
];

/// `PEP_ACTIONS`: the remote enforcement points' acts, which are not here.
pub const PEP_ACTIONS: [&str; 22] = [
    "enable-pep",
    "disable-pep",
    "forget-pep",
    "sync-pep",
    "issue-pep-certificate",
    "issue-pep-credential",
    "set-pep-application",
    "clear-pep-application",
    "set-pep-proxy",
    "clear-pep-proxy",
    "set-pep-route-identity",
    "set-pep-settings",
    "clear-pep-settings",
    "set-pep-listener",
    "remove-pep-listener",
    "renew-pep-listener-certificate",
    "set-pep-environment-tuning",
    "set-pep-route",
    "remove-pep-route",
    "set-pep-route-application",
    "set-pep-route-authorization",
    "generate-pep-route-policy",
];

/// `CLUSTER_ACTIONS`: their clusters' acts, which are not here either.
pub const CLUSTER_ACTIONS: [&str; 12] = [
    "create-pep-cluster",
    "delete-pep-cluster",
    "add-pep-cluster-member",
    "remove-pep-cluster-member",
    "set-pep-cluster-member",
    "set-pep-cluster-proxy",
    "set-pep-cluster-settings",
    "set-pep-cluster-route",
    "remove-pep-cluster-route",
    "generate-pep-cluster-route-policy",
    "set-pep-cluster-listener",
    "remove-pep-cluster-listener",
];

/// The applications' fine-grained authorization, as the policy pages ask it.
pub trait Applications: Send + Sync {
    /// `applications.fgaStateOf()`: `{ known, policy, enforced }`.
    fn fga_state_of(&self, realm: &str, application: &str) -> Asked<Json>;
}

/// What an act did, in Node's sentence, or why it did nothing.
pub type Done = Result<String, Refused>;

/// The acts.
pub struct PolicyAdmin {
    pub(crate) store: Arc<PolicyStore>,
    pub(crate) journal: Arc<dyn Journal>,
    pub(crate) applications: Arc<dyn Applications>,
}

fn no_such_policy(name: &str) -> Refused {
    Refused::new(
        codes::STS_XACML_0033,
        format!("There is no policy called \"{name}\"."),
    )
}

/// `holderOf()`: the application that names this policy as its own, or none.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn holder_of(
    applications: &dyn Applications,
    realm: &str,
    row: &PolicyRow,
) -> Asked<Option<String>> {
    let Some(application) = &row.application else {
        return Ok(None);
    };
    let state = applications.fga_state_of(realm, application)?;
    let holds = js::truthy(state.get("known"))
        && state.get("policy") == Some(&json!(row.name));
    Ok(holds.then(|| application.clone()))
}

/// A policy's own description; empty for none.
/// A hot path, so it carries no span (the logging rule's exemption).
pub fn description_of(policy: &PolicyNode) -> &str {
    match policy {
        PolicyNode::Policy(p) => &p.description,
        PolicyNode::PolicySet(s) => &s.description,
        _ => "",
    }
}

impl PolicyAdmin {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        store: Arc<PolicyStore>,
        journal: Arc<dyn Journal>,
        applications: Arc<dyn Applications>,
    ) -> PolicyAdmin {
        PolicyAdmin {
            store,
            journal,
            applications,
        }
    }

    fn audit(&self, realm: &str, action: &str, detail: String) {
        let row = json!({ "action": action, "actor": "",
                          "protocol": "XACML", "detail": detail });
        self.journal
            .audit(realm, row.as_object().cloned().unwrap_or_default());
    }

    fn wrote(&self, realm: &str, detail: String) {
        self.audit(realm, "xacml.policy.write", detail);
    }

    /// `policyAction()`: `body` as the console and `/admin-api` send it. The
    /// outer error is the directory or a register failing.
    #[tracing::instrument(level = "debug", skip(self, body))]
    pub fn policy_action(&self, realm: &str, body: &Json) -> Asked<Done> {
        let action = js::text(body.get("action"));
        let name = js::text(body.get("name"));
        match action.as_str() {
            "import-alfa" => self.import_alfa(realm, &name, body),
            "create-from-template" => self.create(realm, &name, body),
            "delete" => self.delete(realm, &name),
            "set-root" => self.set_root(realm, &name),
            "enable" => self.switch(realm, &name, true),
            "disable" => self.switch(realm, &name, false),
            _ => Ok(Err(Refused::new(
                codes::STS_XACML_0032,
                format!(
                    "Unknown action \"{action}\". The six are: {}.",
                    POLICY_ACTIONS.join(", ")
                ),
            ))),
        }
    }

    /// `combinedAction()`: the act the body names, whichever tab it is on.
    /// `None` for one of the remote enforcement points'.
    #[tracing::instrument(level = "debug", skip(self, body))]
    pub fn act(&self, realm: &str, body: &Json) -> Asked<Option<Done>> {
        let action = js::text(body.get("action"));
        let is_in = |list: &[&str]| list.contains(&action.as_str());
        if is_in(&POLICY_ACTIONS) {
            return self.policy_action(realm, body).map(Some);
        }
        if is_in(&EDITOR_ACTIONS) {
            return self.editor_action(realm, body).map(Some);
        }
        if is_in(&PEP_ACTIONS) || is_in(&CLUSTER_ACTIONS) {
            return Ok(None);
        }
        let all = [
            &POLICY_ACTIONS[..],
            &EDITOR_ACTIONS,
            &PEP_ACTIONS,
            &CLUSTER_ACTIONS,
        ]
        .concat();
        Ok(Some(Err(Refused::new(
            codes::STS_XACML_0032,
            format!(
                "Unknown action \"{action}\". There are {}: {}.",
                all.len(),
                all.join(", ")
            ),
        ))))
    }

    // A new policy, the root where the repository has none. `Ok(true)` when
    // it was made the root.
    fn add(
        &self,
        realm: &str,
        name: &str,
        policy: &PolicyNode,
    ) -> Asked<Result<bool, Refused>> {
        let document = write_policy(policy);
        let description = description_of(policy).to_string();
        self.store.change(realm, |now| {
            let is_root = now.rows()?.root().is_none();
            let options = WriteOptions {
                is_root,
                enabled: Some(true),
                description,
                ..WriteOptions::default()
            };
            let written = now.write(name, &document, &options)?;
            Ok(written.map(|_| is_root))
        })
    }

    fn import_alfa(&self, realm: &str, name: &str, body: &Json) -> Asked<Done> {
        let policy = match alfa::parse(&js::text(body.get("alfa"))) {
            Ok(policy) => policy,
            Err(why) => {
                return Ok(Err(Refused::new(codes::STS_XACML_0037, why)))
            }
        };
        let name = if name.is_empty() { "imported" } else { name };
        Ok(self.add(realm, name, &policy)?.map(|is_root| {
            self.wrote(realm, format!("Imported \"{name}\" from ALFA."));
            let root = if is_root {
                " It is the root, because the repository had none."
            } else {
                ""
            };
            format!("Imported \"{name}\" as {}.{root}", policy.id())
        }))
    }

    fn create(&self, realm: &str, name: &str, body: &Json) -> Asked<Done> {
        let answers: Json = Json::Object(
            body.as_object()
                .into_iter()
                .flatten()
                .filter_map(|(key, value)| {
                    let key = key.strip_prefix("p_")?;
                    Some((key.to_string(), value.clone()))
                })
                .collect(),
        );
        let template = js::text(body.get("template"));
        let policy = match templates::build(&template, &answers, name) {
            Ok(policy) => policy,
            Err(why) => {
                return Ok(Err(Refused::new(codes::STS_XACML_0036, why)))
            }
        };
        let name = if name.is_empty() { &template } else { name };
        Ok(self.add(realm, name, &policy)?.map(|is_root| {
            self.wrote(
                realm,
                format!("Created \"{name}\" from the {template} template."),
            );
            let root = if is_root {
                " and made it the root, because the repository had none."
            } else {
                "."
            };
            format!("Created \"{name}\"{root}")
        }))
    }

    fn delete(&self, realm: &str, name: &str) -> Asked<Done> {
        let gone = self.store.change(realm, |now| {
            let rows = now.rows()?;
            let Some(row) = rows.read(name) else {
                return Ok(Err(no_such_policy(name)));
            };
            let holder = holder_of(self.applications.as_ref(), realm, row)?;
            if let Some(holder) = holder {
                return Ok(Err(Refused::new(
                    codes::STS_FGA_0022,
                    format!(
                        "\"{name}\" is the fine-grained authorization policy \
                         the application \"{holder}\" names (appFgaPolicy), \
                         so it is not deleted. Reset it from that \
                         application's Fine-grained authorization tab, or \
                         delete the application, which keeps it as an orphan \
                         this page can remove."
                    ),
                )));
            }
            now.remove(name)?;
            Ok(Ok(row.clone()))
        })?;
        Ok(gone.map(|row| {
            let owner = row.application.as_ref().map(|application| {
                let since = row
                    .orphaned_at
                    .as_ref()
                    .map(|at| format!(" (orphaned since {at})"))
                    .unwrap_or_default();
                format!(
                    " It was the fine-grained authorization policy of the \
                     application \"{application}\", which no longer names \
                     it{since}."
                )
            });
            self.audit(
                realm,
                "xacml.policy.delete",
                format!("Deleted \"{name}\".{}", owner.unwrap_or_default()),
            );
            let root = if row.is_root {
                " It was the ROOT, so this repository now decides nothing \
                 until another policy is made the root."
            } else {
                ""
            };
            format!("Deleted \"{name}\".{root}")
        }))
    }

    // The row written again as it is, but for its two switches.
    fn rewrite(
        now: &mut Changing<'_>,
        row: &PolicyRow,
        is_root: bool,
        enabled: bool,
    ) -> Asked<Result<(), Refused>> {
        let options = WriteOptions {
            is_root,
            enabled: Some(enabled),
            description: row.description.clone(),
            ..WriteOptions::default()
        };
        let written = now.write(&row.name, &row.document, &options)?;
        Ok(written.map(|_| ()))
    }

    fn set_root(&self, realm: &str, name: &str) -> Asked<Done> {
        let done = self.store.change(realm, |now| {
            let rows = now.rows()?;
            let Some(row) = rows.read(name) else {
                return Ok(Err(no_such_policy(name)));
            };
            if let Some(application) = &row.application {
                return Ok(Err(Refused::new(
                    codes::STS_FGA_0002,
                    format!(
                        "\"{name}\" is the fine-grained authorization policy \
                         of the application \"{application}\" and cannot be \
                         the root of this repository. The root is unchanged."
                    ),
                )));
            }
            // Everything the write below could refuse, before the root that
            // is there is touched.
            let root = rows.root().filter(|root| root.name != name);
            let others: Vec<PolicyRow> = rows
                .rows
                .iter()
                .filter(|one| root.is_none_or(|root| root.name != one.name))
                .cloned()
                .collect();
            if let Some(refused) = Changing::refuse_as_root(row, &others) {
                return Ok(Err(refused));
            }
            if let Err(why) = self.store.parsed(&row.document) {
                return Ok(Err(Refused::new(codes::STS_XACML_0028, why)));
            }
            if let Some(root) = root {
                if let Err(refused) =
                    Self::rewrite(now, root, false, root.enabled)?
                {
                    // It is the root still, which is what the next write
                    // says.
                    tracing::debug!("set_root(): {}", refused.why);
                }
            }
            Self::rewrite(now, row, true, row.enabled)
        })?;
        Ok(done.map(|()| {
            self.wrote(realm, format!("set-root on \"{name}\"."));
            format!("\"{name}\" is now the root policy.")
        }))
    }

    fn switch(&self, realm: &str, name: &str, on: bool) -> Asked<Done> {
        let done = self.store.change(realm, |now| {
            let rows = now.rows()?;
            match rows.read(name) {
                Some(row) => Self::rewrite(now, row, row.is_root, on),
                None => Ok(Err(no_such_policy(name))),
            }
        })?;
        let (act, now) = if on {
            ("enable", "enabled")
        } else {
            ("disable", "disabled")
        };
        Ok(done.map(|()| {
            self.wrote(realm, format!("{act} on \"{name}\"."));
            format!("\"{name}\" is now {now}.")
        }))
    }

    /// `editorAction()`: one edit of one node.
    #[tracing::instrument(level = "debug", skip(self, body))]
    pub fn editor_action(&self, realm: &str, body: &Json) -> Asked<Done> {
        let name = js::text(body.get("policy"));
        let path = js::text(body.get("path"));
        let action = js::text(body.get("action"));
        let done = self.store.change(realm, |now| {
            let rows = now.rows()?;
            let Some(row) = rows.read(&name) else {
                return Ok(Err(no_such_policy(&name)));
            };
            let policy = match self.store.parsed(&row.document) {
                Ok(policy) => policy,
                Err(why) => {
                    return Ok(Err(Refused::new(
                        codes::STS_XACML_0034,
                        format!(
                            "That policy does not load, so it cannot be \
                             edited here: {why}"
                        ),
                    )))
                }
            };
            let mut policy = tree::to_json(&policy);
            let what =
                match editor::apply_edit(&mut policy, &path, &action, body) {
                    Ok(what) => what,
                    Err(why) => {
                        return Ok(Err(Refused::new(
                            codes::STS_XACML_0035,
                            why,
                        )))
                    }
                };
            let invalid = |code, why: String, problems| {
                let mut refused = Refused::new(
                    code,
                    format!(
                        "That edit would leave the policy invalid, so it was \
                         not saved and the stored document is unchanged. \
                         {why}"
                    ),
                );
                refused.problems = problems;
                refused
            };
            let policy = match tree::from_json(&policy) {
                Ok(policy) => policy,
                Err(why) => {
                    return Ok(Err(invalid(codes::STS_XACML_0028, why, None)))
                }
            };
            let options = WriteOptions {
                is_root: row.is_root,
                enabled: Some(row.enabled),
                description: row.description.clone(),
                ..WriteOptions::default()
            };
            let written = now.write(&name, &write_policy(&policy), &options)?;
            Ok(match written {
                Ok(_) => Ok(what),
                Err(r) => Err(invalid(r.code, r.why, r.problems)),
            })
        })?;
        Ok(done.inspect(|_| {
            let at = if path.is_empty() { "(root)" } else { &path };
            self.wrote(realm, format!("{action} at \"{at}\" in \"{name}\"."));
        }))
    }
}
