// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A PERSON SAYS OF THEMSELVES: their language
//! (`portal/account_overview.ts`), the names they also sign in with
//! (`portal/portal_pseudonyms.ts`) and the party who may act for them
//! (`portal/portal_delegate.ts`).

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, known, ErrorCode};
use sts_core::time::now_ms_f64;
use sts_credentials::limits::Limit;
use sts_crypto::random::{or_stop, random_token};
use sts_crypto::secrets::{hash_secret, verify_secret, ScryptCost};
use sts_directory::Directory;
use sts_http::i18n;
use sts_mail::channel::SendRequest;
use sts_mgmt_api::account::{refuse, AccountPorts as _, Asked, Out};
use sts_registers::ownership::dn_key;
use tokio::runtime::Handle;

use super::secrets::detail;
use super::Account;
use crate::admin_api::{Naming, PendingName, PersonWriter, NOT_A_LINK};
use crate::family_delegation::delegates::Delegates;
use crate::sign_in_names;

/// `pseudonym_rules`' `CAP`.
const PSEUDONYMS: usize = 8;

/// The page a sign-in name's link opens.
const VERIFY_NAME: &str = "/portal/verify-pseudonym";

/// `PortalProperties.SEARCH_MIN`, and `LdapProperties`' most answered.
const SEARCH_MIN: usize = 3;
const CANDIDATES: usize = 10;

/// `SEARCH_LIMIT`: searches of one person, and from one address.
const SEARCH_LIMIT: Limit = Limit {
    identity: Some(30.0),
    address: Some(120.0),
};

const NO_MAIL: &str =
    "This service has no way to send mail here at the moment.";
const NO_PERSON: &str = "There is no such person in this realm.";
const NO_DELEGATION: &str =
    "Who may act for you is turned off (delegation.enabled).";

// How a change that was not made is answered. Of somebody who is gone there
// is no code.
fn refusal(no: &Json) -> (u16, ErrorCode, String) {
    let code = known(no["code"].as_str().unwrap_or(""));
    let code = code.unwrap_or(codes::STS_LDAP_0093);
    let status = if code == codes::STS_LDAP_0093 {
        503
    } else {
        400
    };
    let why = no["sentence"].as_str().unwrap_or(NO_PERSON);
    (status, code, why.to_string())
}

impl Account {
    // ---- their language ---------------------------------------------------

    /// `POST /account-api/language`: the entry's `preferredLanguage`, and
    /// this browser's cookie. An empty one takes the choice back.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn set_language(&self, asked: &Asked<'_>) -> Out {
        let who = asked.who();
        let wanted = asked.said("lang").trim().to_string();
        let tag = i18n::canonical(&wanted);
        let deps = &self.shared.deps;
        // `i18n.answers(tag)`: whether a catalog of its chain is here.
        let answers = !tag.is_empty() && deps.oauth.catalogs.chain_for(&tag).1;
        if !wanted.is_empty() && !answers {
            let shown: String = wanted.chars().take(64).collect();
            return refuse(
                400,
                codes::STS_I18N_0008,
                format!(
                    "\"{shown}\" is not a language this service has a \
                     catalog for, so your language was not changed."
                ),
                json!({}),
            );
        }
        let held = self.first(who, "preferredlanguage");
        if tag.is_empty() && held.is_empty() {
            return self.language_set(who, "");
        }
        let values = (!tag.is_empty()).then(|| vec![tag.clone()]);
        let left = usize::from(values.is_some());
        let mode = if values.is_some() { "set" } else { "remove" };
        let dn = self
            .shared
            .door
            .read(|tree, r| {
                tree.existing_user_entry(r, who).map(|e| e.dn.clone())
            })
            .flatten()
            .unwrap_or_default();
        let written =
            deps.people
                .write_attribute(who, "preferredLanguage", values);
        let failed = match written {
            Ok(true) => None,
            Ok(false) => Some("The directory did not store it.".to_string()),
            Err(e) => Some(e),
        };
        let mut row = json!({
            "category": "admin", "action": "admin.user.attribute",
            "actor": who, "target": dn, "outcome": "success",
            "summary": format!("{mode} preferredLanguage on {dn}"),
            "detail": { "attribute": "preferredLanguage", "mode": mode,
                        "values": left, "via": "the user portal" },
        });
        let Some(why) = failed else {
            deps.audit.audit(&row);
            self.shared.door.refresh();
            return self.language_set(who, &tag);
        };
        row["outcome"] = json!("failure");
        row["errorCode"] = json!(codes::STS_LDAP_0110.as_str());
        row["summary"] =
            json!(format!("could not {mode} preferredLanguage on {dn}"));
        deps.audit.audit(&row);
        refuse(
            400,
            codes::STS_I18N_0009,
            format!("Your language was not changed: {why}"),
            json!({}),
        )
    }

    fn language_set(&self, who: &str, tag: &str) -> Out {
        let message = self.said(who, "portal.done.language");
        let mut out = Out::ok(json!({ "ok": true, "go": "/portal",
                                      "message": message }));
        if !tag.is_empty() {
            let settings = &self.shared.deps.settings;
            let secure = settings.value_of("global.https").as_bool();
            let end = if secure { "; Secure" } else { "" };
            // `PageLocale.cookieLine()`.
            let line = format!(
                "sts_lang={tag}; Path=/; Max-Age=31536000; HttpOnly; \
                 SameSite=Lax{end}"
            );
            out.headers.push(("set-cookie", line));
        }
        out
    }

    // ---- the names they also sign in with ---------------------------------

    /// `PortalPseudonyms.listView()`.
    fn pseudonyms_view(&self, who: &str) -> Json {
        let entry = self.person_attributes(who);
        let pending = entry["stspseudonymverifyaddress"][0]
            .as_str()
            .filter(|address| !address.is_empty());
        let held = match &entry["stspseudonym"] {
            Json::Array(held) => json!(held),
            _ => json!([]),
        };
        json!({ "pseudonyms": held, "pending": pending, "cap": PSEUDONYMS,
                "available": self.mails() })
    }

    fn person_attributes(&self, who: &str) -> Json {
        self.person_entry(who)
            .map(|entry| entry["attributes"].clone())
            .unwrap_or_default()
    }

    /// `GET /account-api/pseudonyms`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn pseudonyms(&self, asked: &Asked<'_>) -> Out {
        Out::ok(self.pseudonyms_view(asked.who()))
    }

    /// `POST /account-api/pseudonyms`. An address that is not verified as
    /// theirs is a name only once the link sent to it was followed.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn change_pseudonyms(&self, asked: &Asked<'_>) -> Out {
        let who = asked.who();
        let refused = |status, code, why: &str| {
            let view = self.pseudonyms_view(who);
            refuse(status, code, why.into(), json!({ "view": view }))
        };
        let value = asked.said("value").trim().to_string();
        let action = asked.said("action");
        let (op, key) = match action.as_str() {
            "add" => ("add", "portalPseudonyms.done.added"),
            "remove" => ("remove", "portalPseudonyms.done.removed"),
            "cancel-pending" => ("cancel", "portalPseudonyms.done.cancelled"),
            _ => {
                let why = "That is not something this page does.";
                return refused(400, codes::STS_LDAP_0199, why);
            }
        };
        if op == "add" {
            let allowed = self.attempt("mail-verify", asked);
            if !allowed.ok() {
                let code = allowed.code.unwrap_or(codes::STS_HTTP_0017);
                return refused(429, code, &detail(&allowed));
            }
            // Before a link is made that nothing can deliver.
            let mailed = sts_mail::transports::address_problem(&value);
            if mailed.is_empty() && !self.mails() {
                return refused(400, codes::STS_MAIL_0032, NO_MAIL);
            }
        }
        let written = if op == "add" {
            self.name_themselves(who, &value, Naming::Own)
        } else {
            let _turn = self.shared.door.turn();
            self.write_name(who, op, &value, Naming::Own)
        };
        if written["unconfirmed"] == json!(true) {
            return match self.mail_a_link(who, &value) {
                Ok(message) => {
                    Out::ok(json!({ "ok": true, "message": message }))
                }
                Err((status, code, why)) => refused(status, code, &why),
            };
        }
        if written["ok"] != json!(true) {
            let (status, code, why) = refusal(&written);
            return refused(status, code, &why);
        }
        Out::ok(json!({ "ok": true, "message": self.said(who, key) }))
    }

    // A new link for an address, which is what the person's entry waits for
    // from now on, and the mail that has it, or why there is none. The entry
    // keeps the link's hash; the mail leaves once both are stored.
    fn mail_a_link(
        &self,
        who: &str,
        address: &str,
    ) -> Result<String, (u16, ErrorCode, String)> {
        let deps = &self.shared.deps;
        let token = or_stop(random_token(Some(256)));
        let bound = format!("{token}\n{}", address.to_lowercase());
        // It takes its time, so nobody waits for this one's turn meanwhile.
        let hash = hash_secret(&bound, ScryptCost::of(&deps.settings));
        let minutes = deps
            .settings
            .value_of("mail.verificationTtlMinutes")
            .as_int();
        let minutes = u32::try_from(minutes.max(0)).unwrap_or(u32::MAX);
        let link = PendingName {
            hash: or_stop(hash),
            expires: format!(
                "{:.0}",
                now_ms_f64() + f64::from(minutes) * 60_000.0
            ),
            address: address.to_string(),
        };
        // One turn for both: the mail goes to the address that waits, which
        // another of their requests could change in between.
        let _turn = self.shared.door.turn();
        let written =
            self.write_name(who, "add", address, Naming::Waits(&link));
        if written["ok"] != json!(true) {
            return Err(refusal(&written));
        }
        let name = written["username"].as_str().unwrap_or(who);
        let encoded = sts_mail::uses::encode_component;
        let at = format!(
            "{VERIFY_NAME}?user={}#token={}",
            encoded(name),
            encoded(&token)
        );
        let minutes = minutes.to_string();
        let sent =
            deps.mail
                .mail
                .send_to_pseudonym_address(&SendRequest::from_json(&json!({
                    "username": name, "template": "pseudonym-verification",
                    "values": { "username": name, "address": address,
                                "expiresMinutes": minutes },
                    "links": { "link": at },
                    "via": "the portal", "actor": who,
                })));
        if !sent.ok {
            // The address waits all the same, and another link can be asked
            // for.
            let code = sent.refused.first().map(|one| one.code);
            let why = sent.error.unwrap_or("it was refused".to_string());
            return Err((
                400,
                code.unwrap_or(codes::STS_MAIL_0001),
                format!("No verification link was sent: {why}."),
            ));
        }
        deps.mail.mail.send_after_commit(sent.queued);
        Ok(self.text(
            who,
            "portalPseudonyms.done.pending",
            &[("address", address), ("minutes", &minutes)],
        ))
    }

    // A name made theirs, claimed from every node first.
    fn name_themselves(
        &self,
        who: &str,
        name: &str,
        naming: Naming<'_>,
    ) -> Json {
        let door = &self.shared.door;
        let deps = &self.shared.deps;
        // Before the claim, at every door: whoever has the claim may be
        // waiting for the turn.
        let _turn = door.turn();
        let claimed = sign_in_names::claimed(
            &deps.claims,
            &deps.persistence,
            &|| door.refresh(),
            name,
        );
        // Given back once the name is stored, or the operation has ended.
        let _alone = match claimed {
            Ok(alone) => alone,
            Err(no) => return no,
        };
        self.write_name(who, "add", name, naming)
    }

    // One change of somebody's names, in the caller's turn, so that a name
    // given to somebody else meanwhile is seen.
    fn write_name(
        &self,
        who: &str,
        op: &str,
        name: &str,
        naming: Naming<'_>,
    ) -> Json {
        let door = &self.shared.door;
        let done = door.act_in_turn(
            |dir| {
                let writer = PersonWriter {
                    dir: dir.clone(),
                    mode: self.shared.deps.mode.clone(),
                    selected: self.shared.deps.selected.clone(),
                };
                let done = writer.change_pseudonyms(who, op, name, naming);
                if done["ok"] == json!(true) {
                    Ok(done)
                } else {
                    Err(done)
                }
            },
            sign_in_names::undecided,
        );
        done.unwrap_or_else(|why| why)
    }

    /// `GET /account-api/verify-pseudonym` and its `POST`
    /// (`PortalPseudonyms.verify()`): the link checked, and with `spend` the
    /// name it is for made one the person signs in with. The link is the
    /// credential, so every way it fails is told the same sentence.
    ///
    /// The name is claimed from every node, as whoever creates a person of
    /// that name claims it, and the link is spent in the act that adds it:
    /// of two requests that carry it, one does.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn verify_pseudonym(
        &self,
        asked: &Asked<'_>,
        spend: bool,
    ) -> Out {
        let (who, token) = if spend {
            (asked.said("user"), asked.said("token"))
        } else {
            let sent = asked.headers.get("x-link-token");
            let sent = sent.and_then(|v| v.to_str().ok()).unwrap_or("");
            (asked.asked("user").to_string(), sent.to_string())
        };
        let who = who.trim();
        let refused = |status, code, why: &str| {
            let view = json!({ "view": { "refused": why } });
            refuse(status, code, why.into(), view)
        };
        let limits = &self.shared.deps.limits;
        let allowed = Handle::current().block_on(limits.attempt_shared(
            "mail-verify",
            asked.address,
            who,
            &Limit::default(),
        ));
        if !allowed.ok() {
            let code = allowed.code.unwrap_or(codes::STS_HTTP_0017);
            return refused(429, code, &detail(&allowed));
        }
        let Some(link) = self.pending_name(who, &token) else {
            return refused(400, codes::STS_PORTAL_0624, NOT_A_LINK);
        };
        if !spend {
            return Out::ok(json!({ "address": link.address,
                                   "username": who, "token": token }));
        }
        let naming = Naming::Followed(&link);
        let added = self.name_themselves(who, &link.address, naming);
        if added["ok"] != json!(true) {
            // Somebody who is gone has no link either.
            let code = known(added["code"].as_str().unwrap_or(""))
                .unwrap_or(codes::STS_PORTAL_0624);
            let why = added["sentence"].as_str().unwrap_or(NOT_A_LINK);
            let status = if code == codes::STS_LDAP_0093 {
                503
            } else {
                400
            };
            return refused(status, code, why);
        }
        let view = json!({ "verified": true, "address": link.address,
                           "username": who });
        Out::ok(json!({ "ok": true, "view": view }))
    }

    /// `pseudonymTokenMatches()`: the link this person's entry waits for,
    /// where it is this one and has not ended.
    fn pending_name(&self, who: &str, token: &str) -> Option<PendingName> {
        if who.is_empty() || token.is_empty() {
            return None;
        }
        let held = self.shared.door.read(|tree, r| {
            let one = tree.locate(r, who)?;
            tree.is_person_dn(r, &one.dn)
                .then(|| PendingName::of(one))?
        })??;
        let ends = held.expires.trim().parse::<f64>().unwrap_or(0.0);
        // What is no number has ended.
        if ends.is_nan() || ends < now_ms_f64() {
            return None;
        }
        let fold = held.address.trim().to_lowercase();
        let said = format!("{token}\n{fold}");
        verify_secret(&said, &held.hash).then_some(held)
    }

    // ---- who may act for them ---------------------------------------------

    fn delegation_on(&self) -> bool {
        !self.off("delegation.enabled")
    }

    /// `credentials.delegationFactsFor(name)`.
    fn delegation_facts(&self, name: &str) -> Json {
        Delegates::of(&self.shared).facts(name)
    }

    fn delegate_view(&self, who: &str) -> Json {
        let facts = self.delegation_facts(who);
        let delegate = facts["delegate"]
            .is_object()
            .then(|| json!({ "kind": facts["delegate"]["kind"] }));
        json!({ "mayAct": facts["mayAct"].as_str().unwrap_or(""),
                "delegate": delegate,
                "notDelegated": facts["notDelegated"] == json!(true),
                "enabled": self.delegation_on() })
    }

    /// `GET /account-api/delegate`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn delegate(&self, asked: &Asked<'_>) -> Out {
        Out::ok(self.delegate_view(asked.who()))
    }

    /// `POST /account-api/delegate`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn change_delegate(&self, asked: &Asked<'_>) -> Out {
        if !self.delegation_on() {
            let why = NO_DELEGATION.into();
            return refuse(403, codes::STS_PORTAL_0639, why, json!({}));
        }
        let who = asked.who();
        let named = if asked.said("action") == "clear" {
            String::new()
        } else {
            asked.said("delegate").trim().to_string()
        };
        let set = Delegates::of(&self.shared).set_may_act(who, &named);
        let act = if named.is_empty() {
            "cleared the party who may act for them".to_string()
        } else {
            format!("named {named} as the party who may act for them")
        };
        let mut row = json!({
            "action": "portal.delegation.may-act", "target": who,
            "summary": format!("{act} on /portal/delegate"),
            "detail": { "delegate": named },
        });
        if let Err((code, why)) = &set {
            row["outcome"] = json!("failure");
            row["errorCode"] = json!(code.as_str());
            row["summary"] =
                json!(format!("could not {act} on /portal/delegate"));
            row["detail"]["errors"] = json!([why]);
        }
        self.record(asked, row);
        match set {
            Err((_, why)) => {
                let view = json!({ "view": self.delegate_view(who) });
                refuse(400, codes::STS_PORTAL_0086, why, view)
            }
            Ok(()) => {
                let key = if named.is_empty() {
                    "portalDelegate.doneCleared"
                } else {
                    "portalDelegate.doneSet"
                };
                let message = self.said(who, key);
                Out::ok(json!({ "ok": true, "message": message }))
            }
        }
    }

    /// `GET /account-api/delegate/candidates`: the people whose sign-in
    /// name holds what was typed, and the first few of them only, because
    /// anybody signed in may ask.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn delegate_candidates(&self, asked: &Asked<'_>) -> Out {
        if !self.delegation_on() {
            let why = NO_DELEGATION.into();
            return refuse(403, codes::STS_PORTAL_0639, why, json!({}));
        }
        let who = asked.who();
        let typed = asked.asked("q").trim().to_string();
        let record = |code: Option<ErrorCode>, said: String, more: Json| {
            let mut row = json!({
                "action": "portal.delegation.search", "target": who,
                "summary": format!("{said} on /portal/delegate"),
                "detail": more,
            });
            row["detail"]["query"] = json!(typed);
            if let Some(code) = code {
                row["outcome"] = json!("failure");
                row["errorCode"] = json!(code.as_str());
            }
            self.record(asked, row);
        };
        if typed.encode_utf16().count() < SEARCH_MIN {
            let said = format!(
                "could not search for a delegate with fewer than \
                 {SEARCH_MIN} characters"
            );
            record(Some(codes::STS_PORTAL_0620), said, json!({}));
            let least = SEARCH_MIN.to_string();
            let why = {
                let key = "portalDelegate.searchTooShort";
                self.text(who, key, &[("min", &least)])
            };
            return refuse(400, codes::STS_PORTAL_0620, why, json!({}));
        }
        let limits = &self.shared.deps.limits;
        let allowed = Handle::current().block_on(limits.attempt_shared(
            "portal-delegate-search",
            asked.address,
            who,
            &SEARCH_LIMIT,
        ));
        if !allowed.ok() {
            let code = allowed.code.unwrap_or(codes::STS_PORTAL_0621);
            let said = "was refused a delegate search: too many".into();
            record(Some(code), said, json!({}));
            return refuse(429, code, detail(&allowed), json!({}));
        }
        let own = self.delegation_facts(who);
        let own = dn_key(own["dn"].as_str().unwrap_or(""));
        let wanted = typed.to_lowercase();
        let found = self
            .shared
            .door
            .read(|tree, r| candidates(tree, r, &wanted, &own))
            .unwrap_or_default();
        let more = found.len() > CANDIDATES;
        let people: Vec<Json> = found.into_iter().take(CANDIDATES).collect();
        let shown = people.len();
        let end = if more { ", more matched" } else { "" };
        record(
            None,
            format!("searched for a delegate ({shown} shown{end})"),
            json!({ "shown": shown, "more": more }),
        );
        Out::ok(json!({ "query": typed, "people": people, "more": more }))
    }
}

/// `delegateCandidates()`: who may be named, by name: a person of this
/// directory's own who is not disabled, a service account, or `own`.
fn candidates(
    tree: &Directory,
    r: usize,
    wanted: &str,
    own: &str,
) -> Vec<Json> {
    let mut found: Vec<(String, Json)> = tree.realms()[r]
        .entries
        .values()
        .filter(|entry| tree.is_person_dn(r, &entry.dn))
        .filter_map(|entry| {
            let first = |name: &str| {
                let values = entry.attributes.get(name)?;
                values.first().cloned()
            };
            let uid = first("uid")
                .unwrap_or_else(|| Directory::person_name_of(entry));
            let service = first("stsserviceaccount")
                .is_some_and(|flag| flag.eq_ignore_ascii_case("true"));
            let named = uid.to_lowercase().contains(wanted);
            (named
                && dn_key(&entry.dn) != own
                && first("stsprovisionedby").is_none()
                && first("pwdaccountlockedtime").is_none()
                && !service
                && tree.group_rule(r, &entry.dn, &entry.attributes).is_empty())
            .then(|| {
                let cn = first("cn").unwrap_or_default();
                let row = json!({ "uid": uid, "cn": cn, "dn": entry.dn });
                (uid, row)
            })
        })
        .collect();
    found.sort_by(|a, b| a.0.cmp(&b.0));
    found.into_iter().map(|(_, row)| row).collect()
}
