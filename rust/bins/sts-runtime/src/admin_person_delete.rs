// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A PERSON DELETED BY AN ADMINISTRATOR (`POST /admin-api/users/delete`,
//! `AdminActions.deletePersonAction()`), and who forgets what they held.
//!
//! **ONE DELETE.** The entry goes as SCIM's and LDAP's deletes take it:
//! every refusal of the directory's own (the bootstrap administrator, an
//! entry with children, the last Security Administrator), then its
//! memberships, its roles and its ownerships, all written in one act. Two
//! refusals are this door's own, because they are about the administrator:
//! nobody deletes their own entry, or the last person a console role lists.
//!
//! **SOMEBODY MADE AGAIN UNDER THE NAME INHERITS NOTHING**
//! (`forgetPersonHoldings()`): each store that is keyed by a name forgets
//! it, in the act itself ([`forget_holdings`]).

use std::sync::{Arc, PoisonError};

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::realm;
use sts_directory::protected::ProtectedFields;
use sts_directory::{EntryExt, Operation, Request};
use sts_ldap::service_dn::normalize_dn;
use sts_mgmt_api::gate::Caller;
use sts_mgmt_api::setup::Answered;
use sts_registers::cascade::{Forgetters, DETAILS, IDENTITY, PENDING};
use sts_registers::port::Logout;

use super::identity::IdentityRecords;
use super::{LiveDir, Registers, RosterRoles};

/// The door, as the rows and the sign-out name it.
const DOOR: &str = "POST /admin-api/users/delete";

/// Fills the slots of what is held under a person's name.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn forget_holdings(
    forgetters: &Forgetters,
    stack: &sts_authn_api::wiring::SignInStack,
    details: &Arc<sts_oauth::consent::ConsentRegister>,
    identities: &Arc<IdentityRecords>,
) {
    let begun = stack.signin.clone();
    let asked = stack.post_login.clone();
    let mut mine = forgetters.holding(
        PENDING,
        Arc::new(move |name| {
            begun.credentials.forget_pending(name);
            begun.keys.abandon_key_enrolment(name);
            asked.forget_person(name);
        }),
    );
    let allowed = details.clone();
    mine &= forgetters
        .holding(DETAILS, Arc::new(move |name| allowed.forget_person(name)));
    let seen = identities.clone();
    mine &=
        forgetters.holding(IDENTITY, Arc::new(move |name| seen.forget(name)));
    if !mine {
        tracing::warn!("ldap: who forgets a deleted person was said twice.");
    }
}

/// The acts on a person that have their caller, over the runtime's
/// registers.
pub(super) struct PersonActs {
    pub registers: Registers,
    pub roster: Arc<RosterRoles>,
    pub audit: Arc<sts_audit::AuditLog>,
    pub logout: Arc<dyn Logout>,
    pub settings: Arc<sts_core::settings::Settings>,
    pub mode: Arc<sts_core::mode::Mode>,
    pub people: Arc<super::PersonWriter>,
    pub credentials: Arc<sts_credentials::credentials::Credentials>,
    pub signals: crate::account_events::Signals,
    pub register: Arc<sts_registers::people::People>,
    pub mail_factor: sts_credentials::mail_factor::MailFactor,
    pub mail: Arc<sts_mail::channel::Mail>,
}

/// Who is to go, read under the directory's lock.
struct Found {
    dn: String,
    username: String,
    subject: String,
    seeded: bool,
}

// One member of a body, read on the hot path of every act.
pub(super) fn text(body: &Json, key: &str) -> String {
    sts_registers::js::trim(&sts_registers::js::or_empty(body.get(key)))
        .to_string()
}

impl PersonActs {
    /// The act `/admin-api/users/` names, where it is one of these.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn run(
        &self,
        action: &str,
        body: &Json,
        caller: Option<&Caller>,
    ) -> Option<Answered> {
        Some(match action {
            "delete" => {
                let who = match text(body, "user") {
                    none if none.is_empty() => text(body, "username"),
                    named => named,
                };
                let actor = caller.map_or("", |c| c.name.as_str());
                self.delete(&who, actor, caller)
            }
            "clear-email-factor" => self.clear_email_factor(body, caller),
            "set-mail" => self.set_mail(body, caller),
            "set-aud-sub" => self.set_aud_sub(body, caller),
            "set-localized-claims" => self.set_localized_claims(body, caller),
            "export-ldif" => self.export_ldif(body, caller),
            "import-ldif" => self.import_ldif(body, caller),
            _ => return None,
        })
    }

    /// One attribute of a person's entry read, worked out again and written
    /// in one turn; none where nobody has the name.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn change<E>(
        &self,
        who: &str,
        attribute: &str,
        work: impl FnOnce(&[String]) -> Result<Vec<String>, E>,
    ) -> Option<Result<(), E>> {
        let mut tree = self.registers.dir.tree();
        let r = LiveDir::realm_index(&tree, &realm::current_id())?;
        let held = tree.locate(r, who)?;
        if !tree.is_person_dn(r, &held.dn) {
            return None;
        }
        let dn = held.dn.clone();
        let before = held.values(&attribute.to_lowercase()).to_vec();
        let after = match work(&before) {
            Ok(after) => after,
            Err(why) => return Some(Err(why)),
        };
        if after == before {
            return Some(Ok(()));
        }
        let change = [(attribute.to_string(), after)];
        match tree.write_person_attributes(r, &dn, &change) {
            Ok(true) => Some(Ok(())),
            Ok(false) => None,
            Err(why) => {
                tracing::warn!(
                    "ldap: {attribute} of {dn} was not written: {}",
                    why.message
                );
                None
            }
        }
    }

    /// Deletes a person.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn delete(
        &self,
        who: &str,
        actor: &str,
        caller: Option<&Caller>,
    ) -> Answered {
        if who.is_empty() {
            return Answered::refused(
                codes::STS_ADMIN_0518,
                vec!["Name the person in `user`.".to_string()],
            );
        }
        let row = |target: &str, code: Option<ErrorCode>, summary: String| {
            let mut row = json!({
                "category": "directory", "action": "user.delete",
                "actor": actor, "target": target,
                "outcome": if code.is_some() { "refused" } else { "success" },
                "protocol": "Management API", "channel": "http",
                "summary": summary,
                "detail": { "username": who, "via": "api" },
            });
            if let Some(code) = code {
                row["errorCode"] = json!(code.as_str());
            }
            self.audit.audit(&row);
        };
        let nobody = || {
            format!(
                "Nobody called \"{who}\" is in this realm's directory, so \
                 nothing was deleted."
            )
        };
        let Some(found) = self.find(who) else {
            let code = codes::STS_LDAP_0013;
            row(
                who,
                Some(code),
                format!("nobody called {who} was here to delete"),
            );
            return Answered::refused(code, vec![nobody()]);
        };
        let Found {
            dn,
            username,
            subject,
            seeded,
        } = &found;
        if !seeded && caller.is_some_and(|c| is_caller(c, username, subject)) {
            let code = codes::STS_ADMIN_0943;
            row(
                dn,
                Some(code),
                format!("{actor} tried to delete their own entry"),
            );
            return Answered::refused(
                code,
                vec!["You cannot delete your own entry: ask another \
                      administrator."
                    .to_string()],
            );
        }
        let last = (!seeded).then(|| self.last_role(username, dn)).flatten();
        if let Some(role) = last {
            let code = codes::STS_ADMIN_0944;
            row(
                dn,
                Some(code),
                format!("{username} is the last person holding {role}"),
            );
            return Answered::refused(
                code,
                vec![format!(
                    "\"{username}\" is the last person holding {role} in \
                     this realm, and nobody would be left to grant it. \
                     Grant it to somebody else first."
                )],
            );
        }
        let (gone, rows) = self.registers.act(DOOR, |tree| {
            let _own = ProtectedFields::enter_directory();
            tree.perform(&Request {
                dn: dn.clone(),
                bound_dn: String::new(),
                encrypted: true,
                operation: Operation::Delete,
            })
            .error
        });
        if let Some(why) = gone {
            let code = why.code.unwrap_or(codes::STS_LDAP_0013);
            let (reason, said) = if code == codes::STS_LDAP_0077 {
                (
                    "protected",
                    format!(
                        "\"{username}\" is this realm's bootstrap \
                         administrator, which no door may delete."
                    ),
                )
            } else if code == codes::STS_LDAP_0014 {
                (
                    "notLeaf",
                    format!(
                        "The entry {dn} has entries beneath it, and this \
                         directory deletes only a leaf (RFC 4511 section \
                         4.8). Delete what is under it first."
                    ),
                )
            } else if code == codes::STS_LDAP_0013 {
                ("notFound", nobody())
            } else {
                // Refused for a reason of its own, which it says: Node
                // answers that nobody was found, of somebody who is there.
                ("refused", why.message.clone())
            };
            row(
                dn,
                Some(code),
                format!("{username} was not deleted ({reason})"),
            );
            return Answered::refused(code, vec![said]);
        }
        for one in rows {
            self.audit.audit(&one);
        }
        // What they held ends before anybody hears that they are gone, so
        // nothing made under the name afterwards is taken for theirs.
        self.logout.terminate(
            username,
            &json!([]),
            &json!({ "actor": actor, "by": DOOR, "channel": "http",
                     "initiatingEntity": "admin", "providerCommand": false }),
        );
        let by = if actor.is_empty() {
            "an unnamed caller"
        } else {
            actor
        };
        row(dn, None, format!("{by} deleted {dn}"));
        tracing::info!("admin: {by} (api) deleted {dn}.");
        Answered::ok(json!({
            "ok": true, "changed": true, "username": username, "dn": dn,
            "message": format!(
                "\"{username}\" was deleted. Every group and role that named \
                 them has let them go, and everything they held — sessions, \
                 tokens, codes, connections — is being ended. Somebody made \
                 again under the name starts with nothing."
            ),
        }))
    }

    fn find(&self, who: &str) -> Option<Found> {
        let tree = &self.registers.dir.tree;
        let tree = tree.lock().unwrap_or_else(PoisonError::into_inner);
        let r = LiveDir::realm_index(&tree, &realm::current_id())?;
        let held = tree.locate(r, who)?;
        if !tree.is_person_dn(r, &held.dn) {
            return None;
        }
        let uuid = held.entry_uuid();
        let uid = held.first("uid").unwrap_or("");
        Some(Found {
            dn: held.dn.clone(),
            username: if uid.is_empty() { who } else { uid }.to_string(),
            subject: if uuid.is_empty() {
                String::new()
            } else {
                format!("urn:uuid:{}", uuid.to_lowercase())
            },
            seeded: tree.is_bootstrap_administrator(r, held),
        })
    }

    // `lastRoleHolder()`: the label of the console role nobody else present
    // is listed for.
    fn last_role(&self, username: &str, dn: &str) -> Option<String> {
        let rbac = self.roster.rbac(&realm::current_id());
        let held = rbac.roles_of(username);
        let held = held["groups"].as_array()?;
        let mine = normalize_dn(Some(dn));
        ["write", "security"].into_iter().find_map(|id| {
            if !held.iter().any(|one| one["role"] == id) {
                return None;
            }
            let roster = rbac.roster_for(id);
            let others = roster["members"].as_array().is_some_and(|all| {
                all.iter().any(|one| {
                    let dn = one["dn"].as_str().unwrap_or("");
                    one["present"] == true
                        && !dn.is_empty()
                        && normalize_dn(Some(dn)) != mine
                })
            });
            (!others)
                .then(|| roster["label"].as_str().unwrap_or(id).to_string())
        })
    }
}

/// Whether the caller is the person, in the realm the token is of: an
/// administrator of the default realm at work in another is not its
/// namesake there.
fn is_caller(caller: &Caller, username: &str, subject: &str) -> bool {
    if caller.kind != "person"
        || (!caller.realm.is_empty() && caller.realm != realm::current_id())
    {
        return false;
    }
    (!subject.is_empty() && caller.sub.to_lowercase() == subject)
        || caller.name.to_lowercase() == username.to_lowercase()
}
