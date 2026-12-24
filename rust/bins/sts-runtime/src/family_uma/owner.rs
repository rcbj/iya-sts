// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT AN OWNER SEES AND DECIDES OF THEIR SHARING
//! (`uma/uma_owner_policy.ts`, and `answer()` of `uma/uma_claims.ts`), for
//! the person's own page and for an application's at the console.
//!
//! **AN EDIT HAS THE OWNER'S TURN** ([`turn::of`]) from the document's read
//! to its operation's end, so of two edits at once neither undoes the other,
//! and a waiting request is answered once.

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_ldap::service_dn::normalize_dn;
use sts_uma::js;
use sts_uma::owner_policy::{
    self as document, Names, Recipient, Refused, Share,
};
use sts_uma::permissions::Permission;
use sts_uma::properties::APPROVAL_S;
use sts_xacml::policy::{Policy, PolicyNode};
use tokio::runtime::Handle;

use super::stores::By;
use super::turn::{self, Mine};
use super::Uma;
use crate::oauth::random_id;

const UNREADABLE: &str = "Your sharing policy could not be read.";

/// An edit's answer: what the page says of it, or why nothing changed.
pub type Edited = Result<Json, Refused>;

fn refused(code: ErrorCode, why: impl Into<String>) -> Refused {
    let why = why.into();
    Refused { code, why }
}

fn first(text: &str, most: usize) -> String {
    text.chars().take(most).collect()
}

/// An owner's document, stored or the one everybody starts with.
struct Document {
    policy: PolicyNode,
    is_stored: bool,
    version: String,
}

impl Document {
    // The document as a list of rules, which is what a share is added to.
    fn rules(self, otherwise: &str) -> Result<(Policy, String), Refused> {
        match self.policy {
            PolicyNode::Policy(policy) => Ok((policy, self.version)),
            _ => Err(refused(codes::STS_UMA_0307, otherwise)),
        }
    }
}

struct Resolved<'a>(&'a Uma);

impl Names for Resolved<'_> {
    #[tracing::instrument(level = "debug", skip_all)]
    fn person(&self, name: &str) -> String {
        use sts_authn::ports::People as _;
        self.0.shared.deps.people.subject_for_name(name)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    fn group(&self, name: &str) -> String {
        let found = self.0.shared.door.read(|tree, r| {
            let dn =
                crate::admin_api::groups::Groups { tree, r }.group_dn_for(name);
            tree.get(r, &dn).map(|entry| normalize_dn(Some(&entry.dn)))
        });
        found.flatten().unwrap_or_default()
    }
}

impl Uma {
    // `documentOf()`.
    fn document_of(&self, owner: &str) -> Result<Document, Refused> {
        let unreadable = |why: &str| {
            tracing::error!(
                "{}uma: the document of the owner \"{owner}\" does not \
                 parse: {why}",
                tag(codes::STS_UMA_0309)
            );
            refused(codes::STS_UMA_0309, UNREADABLE)
        };
        match self.stores.policy(owner) {
            Some(row) => {
                let text = js::member(&row, "document");
                Ok(Document {
                    policy: sts_xacml::xml::parse_policy(&text)
                        .map_err(|e| unreadable(&e.message))?,
                    is_stored: true,
                    version: js::member(&row, "version"),
                })
            }
            None => Ok(Document {
                policy: document::starting(owner)
                    .map_err(|why| unreadable(&why))?,
                is_stored: false,
                version: "1.0".to_string(),
            }),
        }
    }

    /// `documentXml()`: what is stored, or `""`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn document_xml(&self, owner: &str) -> String {
        let row = self.stores.policy(owner);
        row.map(|row| js::member(&row, "document"))
            .unwrap_or_default()
    }

    // A share as a page draws it, once for each: a hot path, no span.
    pub(super) fn drawn(&self, share: &Share) -> Json {
        share.to_json(|subject| self.name_of(subject))
    }

    /// `UmaOwnerPolicy.view()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn owner_document(&self, owner: &str) -> Edited {
        let held = self.document_of(owner)?;
        let is_editing = self.is_on("uma.ownerAlfaEditing");
        let whole = match is_editing {
            true => sts_pap::alfa::write(&held.policy),
            false => String::new(),
        };
        let count = document::count_rules(&held.policy);
        let (shares, custom) = match &held.policy {
            PolicyNode::Policy(policy) => {
                let (shares, custom) = document::sorted(policy);
                let custom = custom.into_iter().map(|rule| {
                    json!({ "id": rule.id, "description": rule.description,
                            "alfa": document::rule_alfa(rule) })
                });
                (shares, custom.collect())
            }
            _ => (
                Vec::new(),
                vec![json!({
                    "id": document::policy_id(owner), "alfa": "",
                    "description": "A policy set, written as ALFA.",
                })],
            ),
        };
        let shares: Vec<Json> =
            shares.iter().map(|share| self.drawn(share)).collect();
        Ok(json!({
            "ok": true, "stored": held.is_stored, "version": held.version,
            "rules": count, "shares": shares, "custom": custom,
            "alfaEditing": is_editing, "alfa": whole,
        }))
    }

    // The owner to this act alone, until its operation has ended.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn mine(&self, owner: &str) -> Result<Mine, Refused> {
        let rt = Handle::current();
        turn::of(&self.shared, &rt, owner)
            .map_err(|no| refused(no.code, no.why))
    }

    // `write()`.
    fn write_document(
        &self,
        owner: &str,
        policy: PolicyNode,
        version: &str,
    ) -> Result<(), Refused> {
        let written =
            document::written(owner, policy, version).map_err(|why| {
                refused(
                    codes::STS_UMA_0307,
                    format!(
                        "That policy does not validate: {}",
                        first(&why, 300)
                    ),
                )
            })?;
        self.stores
            .save_policy(owner, &written)
            .map_err(|(code, why)| refused(code, why))
    }

    /// `share()`.
    #[tracing::instrument(level = "debug", skip(self, given))]
    pub(super) fn share(&self, owner: &str, given: &Json) -> Edited {
        let _mine = self.mine(owner)?;
        let resource = self.stores.resource(&js::member(given, "resource"));
        let theirs = resource.filter(|row| js::member(row, "owner") == owner);
        let share = Share::read(
            given,
            owner,
            theirs.map(|row| js::list(row.get("resource_scopes"))),
            &Resolved(self),
            (random_id(9), self.stores.now() * 1000),
        )?;
        let (mut policy, version) = self.document_of(owner)?.rules(
            "Your sharing policy is a policy set written as ALFA; add \
             shares to it there.",
        )?;
        let rule = share.rule().map_err(|why| {
            tracing::error!(
                "{}uma: a share was not written as a rule: {why}",
                tag(codes::STS_UMA_0309)
            );
            refused(codes::STS_UMA_0309, UNREADABLE)
        })?;
        policy.rules.push(rule);
        self.write_document(owner, PolicyNode::Policy(policy), &version)?;
        Ok(json!({ "ok": true, "share": self.drawn(&share) }))
    }

    /// `unshare()`: the share withdrawn, and with it the tokens that hold a
    /// scope of it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn unshare(&self, owner: &str, id: &str) -> Edited {
        let gone = || {
            refused(
                codes::STS_UMA_0308,
                "There is no such share of yours. It may already be gone.",
            )
        };
        let _mine = self.mine(owner)?;
        let held = self.document_of(owner)?;
        if !held.is_stored {
            return Err(gone());
        }
        let PolicyNode::Policy(mut policy) = held.policy else {
            return Err(gone());
        };
        let share = document::withdrawn(&mut policy, id).ok_or_else(gone)?;
        let policy = PolicyNode::Policy(policy);
        self.write_document(owner, policy, &held.version)?;
        let mut rpts = self.stores.rpts_by(By::Resource(&share.resource));
        rpts.retain(|row| {
            let all = Permission::of(row.get("permissions"));
            all.iter().any(|one| {
                one.resource == share.resource
                    && one.scopes.iter().any(|s| share.scopes.contains(s))
            })
        });
        let via = "a UMA share withdrawn";
        let revoked = self.stores.revoke_rpts(&rpts, via);
        Ok(json!({ "ok": true, "share": self.drawn(&share),
                   "revoked": revoked }))
    }

    /// `answer()`: what the owner says to a request that waits for them. An
    /// approval is a share with whoever asked, for a day.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn answer_pending(
        &self,
        owner: &str,
        id: &str,
        is_approved: bool,
    ) -> Edited {
        let _mine = self.mine(owner)?;
        let waiting = self.stores.pending_one(id).filter(|row| {
            js::member(row, "owner") == owner && row["state"] == "pending"
        });
        let Some(mut row) = waiting else {
            return Err(refused(
                codes::STS_UMA_0408,
                "There is no such request waiting for you.",
            ));
        };
        if is_approved {
            self.approve(owner, &row)?;
        }
        let state = if is_approved { "approved" } else { "refused" };
        row["state"] = json!(state);
        let row = self.stores.save_pending(row);
        Ok(json!({ "ok": true, "pending": row }))
    }

    // `UmaOwnerPolicy.approve()`.
    fn approve(&self, owner: &str, waiting: &Json) -> Result<(), Refused> {
        let (mut policy, version) = self.document_of(owner)?.rules(
            "Your sharing policy is a policy set written as ALFA; an \
             approval cannot be added to it.",
        )?;
        let party = js::member(waiting, "requestingParty");
        let expires = document::date_time(self.stores.now() + APPROVAL_S);
        let first = document::approval_place(&policy);
        let asked = Permission::of(waiting.get("permissions"));
        for (at, one) in (first..).zip(asked) {
            let share = Share {
                id: random_id(9),
                resource: one.resource,
                scopes: one.scopes,
                recipient: Recipient::Person(party.clone()),
                expires: expires.clone(),
                acr: String::new(),
                ask_me: false,
            };
            let rule = share
                .rule()
                .map_err(|why| refused(codes::STS_UMA_0309, why))?;
            policy.rules.insert(at, rule);
        }
        self.write_document(owner, PolicyNode::Policy(policy), &version)
    }

    /// `setAlfa()`: the whole document, rewritten by its owner. Everything
    /// the old one let in is let go of.
    #[tracing::instrument(level = "debug", skip(self, text))]
    pub(super) fn set_alfa(&self, owner: &str, text: &str) -> Edited {
        if !self.is_on("uma.ownerAlfaEditing") {
            return Err(refused(
                codes::STS_UMA_0306,
                "Editing your sharing policy as ALFA is not allowed in this \
                 realm (uma.ownerAlfaEditing).",
            ));
        }
        let policy = sts_pap::alfa::parse(text).map_err(|why| {
            refused(
                codes::STS_UMA_0307,
                format!("That ALFA does not parse: {}", first(&why, 300)),
            )
        })?;
        let _mine = self.mine(owner)?;
        let was = self.stores.policy(owner);
        let version = was.map_or_else(
            || "1.0".to_string(),
            |row| js::member(&row, "version"),
        );
        self.write_document(owner, policy, &version)?;
        let rpts = self.stores.rpts_by(By::Owner(owner));
        let via = "a UMA owner's policy rewritten";
        let revoked = self.stores.revoke_rpts(&rpts, via);
        Ok(json!({ "ok": true, "revoked": revoked }))
    }
}
