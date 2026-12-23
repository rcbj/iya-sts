// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHO MAY ACT FOR A PERSON, written onto their entry
//! (`credentials.setNotDelegated()`, `setMayAct()` and
//! `setDelegationSemantics()`): the person's own page and the console's
//! acts write through the one copy here, because a delegate checked by one
//! door and not by the other is a delegate not checked.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_authn_api::wiring::DirectoryPorts;
use sts_core::errors::{codes, ErrorCode};
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::setup::Answered;
use sts_registers::ownership::dn_key;

use crate::family::Shared;

/// The longest reason an administrator's act keeps, `evidenceOf()`.
const MOST_EVIDENCE: usize = 500;

type Written<T> = Result<T, (ErrorCode, String)>;

/// The writer, over the runtime's one directory.
pub(crate) struct Delegates<'a> {
    shared: &'a Arc<Shared>,
}

/// A form's word for yes, as this act of Node's reads it; absent is yes.
fn flag(value: Option<&Json>) -> bool {
    match value {
        None => true,
        Some(value) => matches!(
            said(Some(value)).trim().to_lowercase().as_str(),
            "true" | "on" | "1" | "yes"
        ),
    }
}

fn said(value: Option<&Json>) -> String {
    match value {
        None | Some(Json::Null) => String::new(),
        Some(Json::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

/// The semantics a request names, each once.
fn semantics_of(value: Option<&Json>) -> Vec<String> {
    let words: Vec<String> = match value {
        Some(Json::Array(list)) => {
            list.iter().map(|one| said(Some(one))).collect()
        }
        other => said(other)
            .split(|c: char| c.is_whitespace() || c == ',')
            .map(str::to_string)
            .collect(),
    };
    let mut out: Vec<String> = Vec::new();
    for word in words {
        let word = word.trim().to_lowercase();
        if !word.is_empty() && !out.contains(&word) {
            out.push(word);
        }
    }
    out
}

fn shaped_as_a_dn(dn: &str) -> bool {
    dn.split_once('=').is_some_and(|(name, _)| {
        name.starts_with(|c: char| c.is_ascii_alphabetic())
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

impl<'a> Delegates<'a> {
    /// Over the runtime's one directory.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn of(shared: &'a Arc<Shared>) -> Self {
        Delegates { shared }
    }

    fn people(&self) -> &DirectoryPorts {
        &self.shared.deps.people
    }

    /// `credentials.delegationFactsFor(name)`: a person's by their name, or
    /// any entry's by its DN.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn facts(&self, name: &str) -> Json {
        let oauth = &self.shared.deps.oauth;
        // The policy reads a copy of its own.
        oauth.reload_directory();
        let policy = oauth.tokens.delegation.as_ref();
        policy.map_or(Json::Null, |held| held.directory.delegation_facts(name))
    }

    fn known(&self, who: &str) -> Written<()> {
        let facts = self.facts(who);
        if facts["found"] == json!(true) && facts["person"] == json!(true) {
            return Ok(());
        }
        Err((
            codes::STS_AUTHN_0061,
            format!(
                "There is nobody called \"{who}\" in this realm's directory."
            ),
        ))
    }

    fn write(
        &self,
        who: &str,
        what: &str,
        values: &[(&str, Option<Vec<String>>)],
    ) -> Written<()> {
        let done = self.people().write_attributes(who, values);
        if let Ok(true) = done {
            return Ok(());
        }
        let code = codes::STS_AUTHN_0226;
        tracing::error!(
            code = code.as_str(),
            "credentials: {what} of {who} was not written: {done:?}"
        );
        Err((
            code,
            format!("{what} could not be written onto {who}'s entry."),
        ))
    }

    /// `setNotDelegated(username, value)`.
    fn set_not_delegated(&self, who: &str, on: bool) -> Written<()> {
        self.known(who)?;
        let value = on.then(|| vec!["TRUE".to_string()]);
        self.write(who, "stsNotDelegated", &[("stsNotDelegated", value)])
    }

    /// `setMayAct(username, dn)`; '' clears it. The DN is resolved before it
    /// is written, so one that names nobody is refused here and not found
    /// out at the token that would have carried it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn set_may_act(&self, who: &str, dn: &str) -> Written<()> {
        self.known(who)?;
        if !dn.is_empty() {
            let named = self.facts(dn);
            let its_dn = named["dn"].as_str().unwrap_or("");
            let application = dn_key(its_dn).contains(",ou=applications,");
            let party = named["person"] == json!(true) || application;
            if !shaped_as_a_dn(dn) || named["found"] != json!(true) || !party {
                return Err((
                    codes::STS_AUTHN_0227,
                    format!(
                        "\"{dn}\" is not the DN of a person or an \
                         application entry in this realm's directory. A \
                         delegate is named by the DN its entry has."
                    ),
                ));
            }
            let own = self.facts(who);
            let own = own["dn"].as_str().unwrap_or("").to_lowercase();
            if !own.is_empty() && own == its_dn.to_lowercase() {
                return Err((
                    codes::STS_AUTHN_0227,
                    "A person cannot name themselves as the party who may \
                     act for them."
                        .into(),
                ));
            }
        }
        let value = (!dn.is_empty()).then(|| vec![dn.to_string()]);
        self.write(who, "stsMayAct", &[("stsMayAct", value)])
    }

    /// `setDelegationSemantics(username, allowed, dflt)`: the set and its
    /// default in one write, so no exchange is decided by half of them.
    fn set_semantics(
        &self,
        who: &str,
        allowed: &[String],
        chosen: &str,
    ) -> Written<()> {
        let mut words = allowed.iter().map(String::as_str).chain([chosen]);
        let unknown =
            words.find(|w| !matches!(*w, "" | "delegation" | "impersonation"));
        if let Some(word) = unknown {
            return Err((
                codes::STS_AUTHN_0295,
                format!("\"{word}\" is not delegation or impersonation."),
            ));
        }
        self.known(who)?;
        let dflt = (!chosen.is_empty()).then(|| vec![chosen.to_string()]);
        let list = (!allowed.is_empty()).then(|| allowed.to_vec());
        self.write(
            who,
            "The delegation semantics",
            &[
                ("stsDelegationSemantics", list),
                ("stsDefaultDelegationSemantics", dflt),
            ],
        )
    }

    /// The three acts of `credentialAdminAction()` that are about
    /// delegation; `None` for another.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn administer(&self, asked: &Asked<'_>) -> Option<Answered> {
        let act = asked.action;
        if !matches!(
            act,
            "set-not-delegated" | "set-may-act" | "set-delegation-semantics"
        ) {
            return None;
        }
        let of = |key: &str| said(asked.body.get(key)).trim().to_string();
        let user = of("user");
        let who = if user.is_empty() {
            of("username")
        } else {
            user
        };
        if who.is_empty() {
            return Some(refused(
                codes::STS_ADMIN_0518,
                "Name the person in `user`.",
            ));
        }
        let who = who.as_str();
        Some(match act {
            "set-not-delegated" => self.not_delegated(asked, who),
            "set-may-act" => self.may_act(asked, who, &of("delegate")),
            _ => self.semantics(asked, who),
        })
    }

    fn not_delegated(&self, asked: &Asked<'_>, who: &str) -> Answered {
        let on = flag(asked.body.get("value"));
        let done = self.set_not_delegated(who, on);
        let act = match on {
            true => format!("mark {who} as one who cannot be delegated"),
            false => format!("clear {who}'s stsNotDelegated"),
        };
        let row = json!({ "notDelegated": on });
        self.record(asked, who, "not-delegated", ("", &act), row, &done);
        if let Err((code, why)) = done {
            return refused(code, &why);
        }
        let message = match on {
            true => format!(
                "{who} now carries stsNotDelegated: nobody may act for them \
                 at WS-Trust or the token exchange, whatever any application \
                 says (enforced in product mode)."
            ),
            false => format!("{who} no longer carries stsNotDelegated."),
        };
        Answered::ok(json!({ "ok": true, "username": who,
                             "notDelegated": on, "message": message }))
    }

    fn may_act(&self, asked: &Asked<'_>, who: &str, dn: &str) -> Answered {
        let done = self.set_may_act(who, dn);
        let act = match dn {
            "" => format!("clear the party who may act for {who}"),
            dn => format!("name {dn} as the party who may act for {who}"),
        };
        let row = json!({ "delegate": dn });
        self.record(asked, who, "may-act", ("", &act), row, &done);
        if let Err((code, why)) = done {
            return refused(code, &why);
        }
        let message = match dn {
            "" => format!("Nobody is named as acting for {who} now."),
            dn => format!(
                "{dn} may now act for {who}: access tokens about {who} carry \
                 may_act naming them (RFC 8693 section 4.4), and an exchange \
                 of one by anybody else is refused."
            ),
        };
        Answered::ok(json!({ "ok": true, "username": who, "mayAct": dn,
                             "message": message }))
    }

    fn semantics(&self, asked: &Asked<'_>, who: &str) -> Answered {
        let (semantics, default) =
            (asked.body.get("semantics"), asked.body.get("default"));
        let allowed = semantics_of(semantics);
        let chosen = said(default).trim().to_lowercase();
        let done = self.set_semantics(who, &allowed, &chosen);
        let row = match done.is_ok() {
            true => json!({ "semantics": allowed,
                            "defaultSemantics": chosen }),
            false => json!({ "semantics": semantics,
                             "defaultSemantics": default }),
        };
        let act = format!("the delegation semantics {who} allows");
        self.record(asked, who, "semantics", ("set ", &act), row, &done);
        if let Err((code, why)) = done {
            return refused(code, &why);
        }
        let list = match allowed.is_empty() {
            true => "what the issuance policy allows by default".to_string(),
            false => allowed.join(" and "),
        };
        let and = match chosen.is_empty() {
            true => String::new(),
            false => format!(", and defaults to {chosen}"),
        };
        Answered::ok(json!({ "ok": true, "username": who,
            "semantics": allowed, "defaultSemantics": chosen,
            "message": format!("{who} allows {list}{and}.") }))
    }

    /// `audited()`. `act` is the verb and what it is done to.
    fn record(
        &self,
        asked: &Asked<'_>,
        who: &str,
        name: &str,
        (verb, act): (&str, &str),
        mut detail: Json,
        done: &Written<()>,
    ) {
        detail["username"] = json!(who);
        detail["via"] = json!("api");
        let evidence = said(asked.body.get("evidence"));
        let evidence: String =
            evidence.trim().chars().take(MOST_EVIDENCE).collect();
        if !evidence.is_empty() {
            detail["evidence"] = json!(evidence);
        }
        let mut row = json!({
            "category": "admin",
            "action": format!("admin.delegation.{name}"),
            "actor": asked.caller.map_or("admin-api", |c| c.name.as_str()),
            "target": who,
            "outcome": "success",
        });
        let could = match done {
            Ok(()) => verb.to_string(),
            Err((code, why)) => {
                row["outcome"] = json!("failure");
                row["errorCode"] = json!(code.as_str());
                detail["errors"] = json!([why]);
                format!("could not {verb}")
            }
        };
        row["summary"] = json!(format!("{could}{act}"));
        row["detail"] = detail;
        self.shared.deps.audit.audit(&row);
    }
}

fn refused(code: ErrorCode, why: &str) -> Answered {
    Answered {
        status: 400,
        body: json!({ "ok": false, "errors": [why] }),
        code: Some(code),
    }
}
