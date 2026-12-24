// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT THE PERSON REACHES, AGREED TO AND OWNS: the applications they may
//! sign in to (`portal/account_overview.ts`), their consents
//! (`portal/portal_consents.ts`) and what names them an owner
//! (`portal/portal_owned.ts`). Reads, but for a consent withdrawn.

use std::collections::BTreeSet;

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_mgmt_api::account::{refuse, AccountPorts, Asked, Out};
use sts_oauth::consent::{Agreed, ConsentRegister, APPLIED_ATTRIBUTE};
use sts_oauth::consent_withdrawal::Withdrawing;
use sts_pdp::issuance::Kind;
use sts_registers::applications::checks::uris::permission_operator_code_problem;
use sts_registers::applications::tables::Tables;
use sts_registers::js::locale_compare;
use sts_registers::ownership::dn_key;

use super::Account;
use crate::family_launch;

/// `PortalProperties.PER_PAGE` and `SCAN_LIMIT`.
const PER_PAGE: usize = 20;
const SCAN_LIMIT: usize = 1000;

/// The scopes the consent catalog describes (`LocalizedText.OIDC_SCOPES`).
const OIDC_SCOPES: [&str; 6] = [
    "openid",
    "profile",
    "email",
    "address",
    "phone",
    "offline_access",
];

/// `SIGN_IN_FAMILIES`: the family, what the gate is asked about, and how
/// the page says it.
const SIGN_IN_FAMILIES: [(&str, Kind, &str); 5] = [
    ("oidc", Kind::IdToken, "an ID Token"),
    ("oauth2", Kind::AccessToken, "an access token"),
    ("saml2", Kind::SamlAssertion, "a SAML 2.0 assertion"),
    ("saml11", Kind::SamlAssertion, "a SAML 1.1 assertion"),
    ("wsfed", Kind::WsFedToken, "a WS-Federation token"),
];

fn text(value: &Json) -> String {
    value.as_str().unwrap_or("").to_string()
}

fn texts(value: &Json) -> Vec<String> {
    match value {
        Json::Array(all) => all.iter().map(text).collect(),
        Json::String(one) => vec![one.clone()],
        _ => Vec::new(),
    }
}

/// One page of the rows, its number and how many there are.
struct Page<T> {
    rows: Vec<T>,
    at: usize,
    pages: usize,
    total: usize,
}

impl<T> Page<T> {
    fn of(asked: &Asked<'_>, all: Vec<T>) -> Page<T> {
        let total = all.len();
        let pages = total.div_ceil(PER_PAGE).max(1);
        // On an act's form, the page of the list it was on.
        let named = asked.query.get("page").or(asked.body.get("page"));
        let wanted = named
            .and_then(Json::as_u64)
            .and_then(|page| usize::try_from(page).ok());
        let at = wanted.unwrap_or(1).clamp(1, pages);
        let rows = all.into_iter().skip((at - 1) * PER_PAGE).take(PER_PAGE);
        Page {
            rows: rows.collect(),
            at,
            pages,
            total,
        }
    }

    fn paging(&self) -> Json {
        json!({ "page": self.at, "pages": self.pages, "per": PER_PAGE,
                "total": self.total })
    }
}

/// How an object is the person's: by their own entry, or their groups'.
struct Owner {
    dn: String,
    /// Each group's DN, folded, and its name.
    groups: Vec<(String, String)>,
}

impl Owner {
    // `viaOf(owners)`, `None` where no value names them.
    fn via(&self, owners: &[String]) -> Option<Json> {
        let mut you = false;
        let mut groups: Vec<&str> = Vec::new();
        for key in owners.iter().map(|dn| dn_key(dn)) {
            let named = self.groups.iter().find(|(dn, _)| *dn == key);
            if let Some((_, cn)) = named {
                if !groups.contains(&cn.as_str()) {
                    groups.push(cn);
                }
            } else if !self.dn.is_empty() && key == dn_key(&self.dn) {
                you = true;
            }
        }
        (you || !groups.is_empty())
            .then(|| json!({ "you": you, "groups": groups }))
    }
}

impl Account {
    /// `GET /account-api/applications`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn applications(&self, asked: &Asked<'_>) -> Out {
        let settings = &self.shared.deps.settings;
        let limit = settings.value_of("portal.applicationScanLimit").as_int();
        let limit = match usize::try_from(limit) {
            Ok(some) if some > 0 => some,
            _ => SCAN_LIMIT,
        };
        let all = self.shared.registers.apps.list();
        let total = all.len();
        let (mut rows, mut refused, mut other) = (Vec::new(), 0, 0);
        for one in all.iter().take(limit) {
            match self.reach(asked, one) {
                Reach::NoSignIn => other += 1,
                Reach::Refused => refused += 1,
                Reach::Row(row) => rows.push(row),
            }
        }
        rows.sort_by(|a, b| {
            let name = |row: &Json| text(&row["name"]).to_lowercase();
            let id = |row: &Json| text(&row["identifier"]);
            locale_compare(&name(a), &name(b))
                .then_with(|| locale_compare(&id(a), &id(b)))
        });
        let page = Page::of(asked, rows);
        let dynamic = settings.value_of("roles.dynamicSelection").as_bool()
            && !self.shared.registers.roles.dynamic_roles().is_empty();
        Out::ok(json!({
            "rows": page.rows, "page": page.at, "pages": page.pages,
            "refused": refused, "notSignIn": other,
            "scanned": total.min(limit), "total": total,
            "truncated": total > limit, "limit": limit,
            "reauthenticate": self.fresh(asked), "rolesOffered": dynamic,
        }))
    }

    fn fresh(&self, asked: &Asked<'_>) -> bool {
        match asked.query.get("reauthenticate") {
            Some(Json::Bool(fresh)) => *fresh,
            Some(Json::String(fresh)) => fresh == "1" || fresh == "true",
            Some(Json::Number(fresh)) => fresh.as_i64() == Some(1),
            _ => false,
        }
    }

    // One application, asked of the issuance policy for each family it is
    // registered or seen to use. A preview: nothing is issued or audited.
    fn reach(&self, asked: &Asked<'_>, app: &Json) -> Reach {
        let known: BTreeSet<String> = ["allowedProtocols", "recordedProtocols"]
            .iter()
            .flat_map(|set| texts(&app[*set]))
            .collect();
        let families: Vec<_> = SIGN_IN_FAMILIES
            .iter()
            .filter(|(family, _, _)| known.contains(*family))
            .collect();
        if families.is_empty() {
            return Reach::NoSignIn;
        }
        let identifier = text(&app["identifier"]);
        let mut answered: Vec<(Kind, bool)> = Vec::new();
        for &&(_, kind, _) in &families {
            if answered.iter().any(|(k, _)| *k == kind) {
                continue;
            }
            let answer = self.shared.issuance.check(
                kind,
                &json!({
                    "application": identifier, "preview": true,
                    "subject": { "kind": "user", "name": asked.who(),
                                 "authenticated": true },
                }),
            );
            answered.push((kind, answer.allowed));
        }
        let (permitted, withheld): (Vec<_>, Vec<_>) = families
            .into_iter()
            .partition(|(_, kind, _)| answered.contains(&(*kind, true)));
        if permitted.is_empty() {
            return Reach::Refused;
        }
        let label = |row: &(&'static str, Kind, &str)| {
            Tables::get().protocol(row.0).map_or(row.0, |p| p.label)
        };
        let mut ways: Vec<&str> = Vec::new();
        for (_, _, how) in &permitted {
            if !ways.contains(how) {
                ways.push(how);
            }
        }
        let allowed: Vec<&str> =
            permitted.iter().map(|(family, _, _)| *family).collect();
        let offered = family_launch::offered(&self.shared, app, &allowed);
        let again = self.fresh(asked);
        let launches: Vec<Json> = offered
            .iter()
            .map(|(id, label)| {
                let url = family_launch::link(asked.base, &identifier, id);
                let end = if again { "&reauthenticate=1" } else { "" };
                json!({ "protocol": id, "label": label,
                        "url": format!("{url}{end}") })
            })
            .collect();
        let ids: Vec<&str> = offered.iter().map(|(id, _)| *id).collect();
        let name = match text(&app["name"]) {
            none if none.is_empty() => identifier.clone(),
            some => some,
        };
        Reach::Row(json!({
            "identifier": identifier, "name": name,
            "homePage": family_launch::home_page(app), "launchable": ids,
            "description": text(&app["description"]),
            "families": permitted.iter().map(&label).collect::<Vec<_>>(),
            "ways": ways,
            "withheld": withheld.iter().map(label).collect::<Vec<_>>(),
            "launches": launches,
        }))
    }

    /// `GET /account-api/consents`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn consents(&self, asked: &Asked<'_>) -> Out {
        Out::ok(self.consents_view(asked))
    }

    /// `POST /account-api/consents`: one of the person's own consents
    /// withdrawn, or everything one application holds of theirs, with the
    /// tokens issued under it. Whose is the token's subject; the register
    /// refuses a consent that is not on their own entry.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn withdraw_consent(&self, asked: &Asked<'_>) -> Out {
        let refused = |why: &str| {
            let view = json!({ "view": self.consents_view(asked) });
            refuse(400, codes::STS_PORTAL_0085, why.into(), view)
        };
        let who = asked.who();
        let client = asked.said("client");
        let scope = asked.said("scope").trim().to_string();
        let one = asked.said("action") == "scope";
        if one && scope.is_empty() {
            return refused("Say which of your answers to withdraw.");
        }
        let what = if one {
            Withdrawing::Scope {
                client: &client,
                scope: &scope,
            }
        } else {
            Withdrawing::Application(&client)
        };
        let tokens = &self.shared.deps.oauth.tokens;
        let done = crate::admin_families::finish(
            tokens.withdraw_consent(who, what, who),
        );
        let done = match done {
            Ok(done) => done,
            // The tokens are gone and the consent is not: it may be tried
            // again, and is no "nothing of yours".
            Err(no) if no.code == codes::STS_REG_0192 => {
                let view = json!({ "view": self.consents_view(asked) });
                return refuse(500, no.code, no.why, view);
            }
            Err(no) => {
                tracing::debug!("consents: {}", no.why);
                return refused(
                    "There is no such agreement of yours to withdraw. It \
                     may already have been withdrawn.",
                );
            }
        };
        let what = if one {
            format!("withdrew \"{scope}\"")
        } else {
            format!("withdrew every consent ({})", done.removed)
        };
        self.audit(&json!({
            "action": "consent.revoke", "actor": who, "target": client,
            "protocol": "OAuth 2.0 / OIDC", "channel": "portal",
            "detail": format!(
                "{what} for themselves at /portal/consents; {} token(s) \
                 issued under it revoked",
                done.revoked
            ),
        }));
        let entry = self.shared.registers.apps.get(&client);
        let name = entry
            .map(|entry| text(&entry["name"]))
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| client.clone());
        let message = if one {
            let with = [("name", name.as_str()), ("scope", scope.as_str())];
            self.text(who, "portalConsents.doneScope", &with)
        } else {
            let with = [("name", name.as_str())];
            self.text(who, "portalConsents.doneApplication", &with)
        };
        let page = asked.body.get("page").and_then(Json::as_u64);
        Out::ok(json!({
            "ok": true, "message": message,
            "go": format!("/portal/consents?page={}", page.unwrap_or(1)),
        }))
    }

    /// `PortalConsents.view()`.
    fn consents_view(&self, asked: &Asked<'_>) -> Json {
        let who = asked.who();
        let register = &self.shared.deps.oauth.consent.register;
        let own = register.consents_of(who);
        let standing = self.applied_consents(register, who, &own);
        let page = Page::of(asked, self.by_application(own));
        json!({ "paging": page.paging(), "groups": page.rows,
                "administrative": self.by_application(standing) })
    }

    // `consent.appliedConsentsOf()`: what an administrator agreed to for
    // everybody and this person met, while it still stands.
    fn applied_consents(
        &self,
        register: &ConsentRegister,
        who: &str,
        own: &[Agreed],
    ) -> Vec<Agreed> {
        let key = register.identity_key_of(who);
        let values = register.directory.values_of(&key, APPLIED_ATTRIBUTE);
        let same =
            |a: &Agreed, b: &Agreed| a.client == b.client && a.scope == b.scope;
        values
            .unwrap_or_default()
            .iter()
            .filter_map(|value| ConsentRegister::parse_consent_value(value))
            .filter(|one| !one.scope.is_empty() && !one.client.is_empty())
            .filter(|one| !own.iter().any(|held| same(held, one)))
            .filter(|one| {
                register
                    .global_consents_of(&one.client)
                    .contains(&one.scope)
            })
            .collect()
    }

    /// `PortalConsents.groupsOf()`: by application, the newest first.
    fn by_application(&self, rows: Vec<Agreed>) -> Vec<Json> {
        let mut groups: Vec<(String, Vec<Agreed>)> = Vec::new();
        for one in rows {
            match groups.iter_mut().find(|(client, _)| *client == one.client) {
                Some((_, held)) => held.push(one),
                None => groups.push((one.client.clone(), vec![one])),
            }
        }
        let newest = |rows: &[Agreed]| rows.iter().map(|r| r.at.clone()).max();
        groups.sort_by_key(|(_, rows)| std::cmp::Reverse(newest(rows)));
        let apps = &self.shared.registers.apps;
        groups
            .into_iter()
            .map(|(client, rows)| {
                let named = apps
                    .get(&client)
                    .map(|entry| text(&entry["name"]))
                    .filter(|name| !name.is_empty())
                    .unwrap_or_else(|| client.clone());
                let rows: Vec<Json> = rows
                    .iter()
                    .map(|one| {
                        let words = self.scope_words(&client, &one.scope);
                        let mut row =
                            json!({ "scope": one.scope, "at": one.at });
                        if !words.is_empty() {
                            row["descriptions"] = json!(words);
                        }
                        row
                    })
                    .collect();
                json!({ "client": client, "name": named, "rows": rows })
            })
            .collect()
    }

    /// `applications.scopeDescriptions()`: a permission's own words, or an
    /// administrator's for the scope with the catalog's after them, each
    /// with its language.
    fn scope_words(&self, client: &str, scope: &str) -> Vec<Json> {
        let apps = &self.shared.registers.apps;
        let described = |fields: &Json, kind: &str, key: &str| -> Vec<Json> {
            texts(&fields["oauthLocalizedDescription"])
                .iter()
                .filter(|value| {
                    permission_operator_code_problem("", value).is_none()
                })
                .filter_map(|value| described_as(value, kind, key))
                .collect()
        };
        if let Some(held) = apps.for_permission(scope) {
            let fields = &held["application"]["fields"];
            return described(fields, "permission", &text(&held["name"]));
        }
        let mut words = apps
            .for_client_id(client)
            .map(|app| described(&app["fields"], "scope", scope))
            .unwrap_or_default();
        if OIDC_SCOPES.contains(&scope) {
            let catalogs = &self.shared.deps.oauth.catalogs;
            for info in catalogs.catalogs() {
                let tag = text(&info["tag"]);
                let held = catalogs.messages_of("consent", &tag);
                let said = held
                    .get(&format!("scope.oidc.{scope}"))
                    .map(text)
                    .unwrap_or_default();
                let told = words.iter().any(|row| row["tag"] == json!(tag));
                if !said.is_empty() && !told {
                    words.push(json!({ "tag": tag, "text": said }));
                }
            }
        }
        words
    }

    /// `GET /account-api/owned/{kind}`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn owned(&self, asked: &Asked<'_>, kind: &str) -> Out {
        let registers = &self.shared.registers;
        let who = registers.ownership.identity_of(asked.who());
        let owner = Owner {
            dn: text(&who["dn"]),
            groups: who["groups"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|g| (dn_key(&text(&g["dn"])), text(&g["cn"])))
                .collect(),
        };
        let mut rows: Vec<Json> = match kind {
            "roles" => registers
                .roles
                .all()
                .into_iter()
                .filter_map(|role| {
                    let via = owner.via(&role.owners)?;
                    let detail = if role.display_name.is_empty() {
                        role.description
                    } else {
                        role.display_name
                    };
                    Some(json!({ "name": role.name, "id": role.name,
                                 "dn": role.dn, "detail": detail,
                                 "via": via }))
                })
                .collect(),
            "groups" => self.owned_groups(&who, &owner),
            "service-accounts" => self.owned_accounts(&who, &owner),
            _ => registers
                .apps
                .list()
                .iter()
                .filter_map(|app| {
                    let via = owner.via(&texts(&app["fields"]["appOwner"]))?;
                    let id = text(&app["identifier"]);
                    let name = match text(&app["name"]) {
                        none if none.is_empty() => id.clone(),
                        some => some,
                    };
                    Some(json!({ "name": name, "id": id,
                                 "dn": text(&app["dn"]), "detail": id,
                                 "via": via }))
                })
                .collect(),
        };
        rows.sort_by(|a, b| {
            locale_compare(&text(&a["name"]), &text(&b["name"]))
        });
        let mut page = Page::of(asked, rows);
        let object = match kind {
            "roles" => "role",
            "groups" => "group",
            "service-accounts" => "service-account",
            _ => "application",
        };
        for row in &mut page.rows {
            let id = text(&row["id"]);
            let why = registers.ownership.protection_of(object, &id);
            row["closed"] = json!(!why.is_empty());
        }
        Out::ok(json!({ "kind": kind, "paging": page.paging(),
                        "rows": page.rows }))
    }

    fn owned_accounts(&self, who: &Json, owner: &Owner) -> Vec<Json> {
        use sts_registers::port::ServiceAccounts;
        let register = &self.shared.registers.service_accounts;
        register
            .owned_by(&own_dns(who))
            .iter()
            .filter_map(|one| {
                let owners = one["owners"].as_array()?.iter();
                let owners: Vec<String> =
                    owners.map(|o| text(&o["dn"])).collect();
                let pushed = !text(&one["destination"]).is_empty();
                let detail = pushed.then(|| text(&one["secretName"]));
                Some(json!({ "name": one["username"],
                             "id": one["username"], "dn": one["dn"],
                             "detail": detail.unwrap_or_default(),
                             "via": owner.via(&owners)? }))
            })
            .collect()
    }

    fn owned_groups(&self, who: &Json, owner: &Owner) -> Vec<Json> {
        use sts_registers::port::GroupDirectory;
        let dns = own_dns(who);
        let dir = self.shared.registers.dir.clone();
        crate::admin_api::owners::OwnerDir(dir)
            .groups_owned_by(&dns)
            .iter()
            .map(|group| {
                let dn = text(&group["dn"]);
                let name = match text(&group["cn"]) {
                    none if none.is_empty() => dn.clone(),
                    some => some,
                };
                json!({ "name": name, "id": dn, "dn": dn,
                        "detail": group["description"],
                        "via": owner.via(&texts(&group["ownedAs"])) })
            })
            .collect()
    }
}

/// The DNs that own something for a person: theirs, and their groups'.
fn own_dns(who: &Json) -> Vec<String> {
    let groups = who["groups"].as_array().into_iter().flatten();
    std::iter::once(text(&who["dn"]))
        .chain(groups.map(|g| text(&g["dn"])))
        .filter(|dn| !dn.is_empty())
        .collect()
}

/// What the person may do at one application.
enum Reach {
    NoSignIn,
    Refused,
    Row(Json),
}

/// `parseDescription()`: "kind key tag text", where it is this one's.
fn described_as(value: &str, kind: &str, key: &str) -> Option<Json> {
    let mut rest = value;
    let mut word = || {
        let (one, after) = rest.split_once(char::is_whitespace)?;
        rest = after.trim_start();
        Some(one)
    };
    let (its_kind, its_key, tag) = (word()?, word()?, word()?);
    let tag = sts_http::i18n::canonical(tag);
    let said = rest.trim();
    let mine = its_kind == kind && its_key == key;
    (mine && !tag.is_empty() && !said.is_empty())
        .then(|| json!({ "tag": tag, "text": said }))
}
