// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! KERBEROS ON `/admin-api` (`admin_views.ts`' `kerberosPrincipalsJson()`,
//! `admin_actions.ts`' `kerberosPrincipalsAction()`): the principals and
//! their keys; the trusts are `trusts_admin.rs`.
//!
//! **NO KEY IS IN A VIEW**, and an answer carries one only as the keytab the
//! act itself made.

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::realm as ambient;
use sts_core::settings::Settings;
use sts_kdc::preauth::otp::OTP_INDICATOR;
use sts_kerberos::crypto::etype_name;
use sts_kerberos::fast::pa;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::setup::Answered;
use sts_registers::js::number_word;

use super::basics::KdcRules;
use super::person_keys::Actor;
use super::realm::Context;
use super::service_keys::Done;
use super::trusts_admin::TrustDesk;
use super::KerberosFamily;
use crate::family_saml::admin::{acted, no, page_of, said, shown};

/// The acts, in the order Node says them.
const ACTIONS: [&str; 9] = [
    "create-service",
    "rotate-service",
    "delete-service",
    "clear-person-keys",
    "drop-previous-service-keys",
    "drop-previous-person-keys",
    "reset-person-keytab",
    "rotate-krbtgt",
    "rotate-krbtgt-invalidate",
];

/// `KERBEROS_NOTES`.
const KEYS: &str = "No key material is in this answer or on the page. A \
    person's keys are derived from their password when it is set or verified \
    and are never shown; a service principal's keytab is handed over ONCE, by \
    the create or rotate that made it, and a person's keytab ONCE, derived \
    from a password in hand — the one an administrator sets on the person's \
    page, or their own on /portal/kerberos.";
const MODE_PRODUCT: &str = "This KDC is a PRODUCT one: a person \
    authenticates with their own password through the keys stored on their \
    directory entry, and a person with none is refused with \"sign in \
    once\".";
const MODE_DEVELOPMENT: &str = "This KDC is a DEVELOPMENT one: every user is \
    keyed from krb5.userPassword and people are never given stored keys. \
    Service principals created here are used in both modes.";
const WINDOW: &str = "Keys are derived AFTER a password is set or verified \
    and take a few tens of milliseconds to land; until they do, the KDC \
    refuses the person rather than accepting an older key.";
const PREVIOUS: &str = "A password change or a rotation keeps the version it \
    replaced — at most krb5.retainedKeyVersions of them, each for \
    krb5.retainedKeyTtlS — so a ticket issued under it is still accepted \
    until it could have expired. A previous version only ever OPENS such a \
    ticket: nothing is issued under it and an old password never signs in. \
    \"Drop previous versions\" ends the window at once, after a compromise.";

/// `kerberosRealmOf()`: what a page says of the realm it is read in.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn realm_state(family: &KerberosFamily, ctx: &Context) -> Json {
    let realm = &ctx.kerberos;
    json!({
        "trustRealm": realm.id,
        "kerberosRealm": match realm.realm.as_str() {
            "" => Json::Null,
            name => json!(name),
        },
        "enabled": family.principals.contexts.enabled_in(&realm.id),
        "active": realm.active,
        "reason": if realm.active { "" } else { &ctx.inactive_reason },
        "served": realm.served(),
    })
}

/// Who asked, and through which door.
fn actor_of(asked: &Asked<'_>) -> Actor {
    let caller = asked.caller.map(|c| c.name.clone()).unwrap_or_default();
    Actor {
        name: match caller.is_empty() {
            true => "admin-api".to_string(),
            false => caller,
        },
        via: "api".to_string(),
    }
}

/// `protocolEndpoints`, added to an answer that mirrors a Kerberos page as
/// `sendJson()` adds it: the realm's KDC on the port every realm shares,
/// and the two routes of the family.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn with_endpoints(
    mut body: Json,
    asked: &Asked<'_>,
    settings: &Settings,
) -> Json {
    let host = url::Url::parse(asked.base)
        .ok()
        .and_then(|at| at.host_str().map(str::to_string))
        .unwrap_or_else(|| "localhost".into());
    let port = settings.value_of("krb5.kdcPort").as_int();
    let realm = settings.value_of("krb5.realm");
    let name = format!("Key Distribution Center (realm {})", realm.as_str());
    let socket = |transport: &str| {
        json!({ "name": name, "methods": [], "transport": transport,
                "url": format!("{}://{host}:{port}",
                               transport.to_lowercase()) })
    };
    let route = |name: &str, method: &str, route: &str| {
        json!({ "name": name, "methods": [method], "route": route,
                "url": format!("{}{route}", asked.base) })
    };
    if body.is_object() {
        body["protocolEndpoints"] = json!([
            socket("TCP"),
            socket("UDP"),
            route("KDC Proxy (MS-KKDCP)", "POST", "/KdcProxy"),
            route("Sign in with a Kerberos ticket", "GET", "/authn/spnego"),
        ]);
    }
    body
}

impl KerberosFamily {
    // The settings of the family, and `kerberosPreauthStatusBlock()`: what
    // the KDC does about pre-authentication, `krb5_fast.ts`'s `policy()`.
    fn settings_page(&self, asked: &Asked<'_>) -> Option<Json> {
        let mut page = crate::admin_api::views::settings_page_json(
            asked.operation_id,
            asked.setup?,
        );
        let ctx = self.principals.contexts.of(&ambient::current_id());
        let refused = !self.shared.deps.mode.issues_tickets_on_password_alone();
        page["status"] = json!({
            "passwordAloneRefused": refused,
            "fast": true,
            "armorTypes": ["FX_FAST_ARMOR_AP_REQUEST (1): a TGT for this \
                realm's ticket-granting service with a subkey (RFC 6113 \
                section 5.4.1.1)"],
            "fastFactors": [
                format!(
                    "PA-ENCRYPTED-CHALLENGE ({})",
                    pa::ENCRYPTED_CHALLENGE
                ),
                format!(
                    "PA-OTP-REQUEST ({}), the password as otp-pin \
                     and an authenticator app code",
                    pa::OTP_REQUEST
                ),
            ],
            "passwordAloneForSecondFactorAccounts":
                if refused { "refused" } else { "accepted" },
            "refusal": refused
                .then_some("KDC_ERR_POLICY (12), after the password verified"),
            "otpIndicator": OTP_INDICATOR,
            "notImplemented": [
                "RFC 6113 authentication sets",
                "hashed OTP values (must-encrypt-nonce)",
            ],
            "krbtgt": match self.principals.contexts.enabled_in(&ctx.kerberos.id)
            {
                true => self.rotation_view(&ctx),
                false => Json::Null,
            },
            // No certificate is judged by this runtime's KDC yet.
            "pkinit": null,
        });
        Some(page)
    }

    /// Answers `/kerberos/principals` and `/kerberos/trusts`; `None` for
    /// what is not here.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn administer(&self, asked: &Asked<'_>) -> Option<Answered> {
        if asked.operation_id == "getKerberosSettings" {
            let page = self.settings_page(asked)?;
            let settings = &self.shared.deps.settings;
            return Some(shown(with_endpoints(page, asked, settings)));
        }
        let trusts = asked.path.contains("/kerberos/trusts");
        if !trusts && !asked.path.contains("/kerberos/principals") {
            return None;
        }
        let read = asked.action.is_empty();
        Some(match (trusts, read) {
            (true, true) => shown(with_endpoints(
                TrustDesk::new(self, asked).page(),
                asked,
                &self.shared.deps.settings,
            )),
            (true, false) => TrustDesk::new(self, asked).act(),
            (false, true) => shown(with_endpoints(
                self.principals_page(asked),
                asked,
                &self.shared.deps.settings,
            )),
            (false, false) => self.principals_act(asked),
        })
    }

    fn principals_act(&self, asked: &Asked<'_>) -> Answered {
        let (by, body) = (actor_of(asked), asked.body);
        let spn = || said(body, "spn");
        let who = || said(body, "username");
        let turn = |invalidate| {
            let confirm = said(body, "confirm");
            self.request_rotation(invalidate, &confirm, &by)
        };
        let done: Done = match asked.action {
            "create-service" => self.create_service(&spn(), &by),
            "rotate-service" => self.rotate_service(&spn(), &by),
            "delete-service" => self.delete_service(&spn(), &by),
            "clear-person-keys" => self.clear_person(&who(), &by),
            "drop-previous-service-keys" => self.drop_service(&spn(), &by),
            "drop-previous-person-keys" => self.drop_person(&who(), &by),
            "reset-person-keytab" => self.reset_keytab(body, &by),
            "rotate-krbtgt" => turn(false),
            "rotate-krbtgt-invalidate" => turn(true),
            other => Err(no(
                codes::STS_ADMIN_0602,
                format!(
                    "Unknown action \"{other}\". There are {}: {}.",
                    number_word(ACTIONS.len()),
                    ACTIONS.join(", ")
                ),
            )),
        };
        let otherwise = codes::STS_ADMIN_0602;
        match done {
            Ok(mut answer) => {
                answer["trustRealm"] = json!(sts_core::realm::current_id());
                Answered::ok(answer)
            }
            Err(refused) => acted(refused, otherwise),
        }
    }

    // `describeAll()`: every principal by its public fields.
    fn database_rows(&self, ctx: &std::sync::Arc<Context>) -> Vec<Json> {
        let mode = KdcRules(self.shared.deps.mode.clone());
        let mut rows: Vec<Json> = self
            .accounts(ctx, &mode)
            .every()
            .iter()
            .map(|p| {
                let etypes: Vec<Json> = sts_kdc::enctypes::supported(
                    p,
                    &ctx.kerberos.etypes,
                    &mode,
                )
                .into_iter()
                .map(|id| json!({ "etype": id, "name": etype_name(id) }))
                .collect();
                json!({
                    "principal": p.key(), "nameType": p.r#type,
                    "salt": p.salt, "etypes": etypes,
                    "requiresPreAuth": p.requires_pre_auth,
                    "revoked": p.revoked,
                    "passwordExpired": p.password_expired,
                    // Said of an account by the delegation register, not
                    // by its principal.
                    "okAsDelegate": false, "kvno": p.kvno,
                    "autoCreated": p.auto_created,
                    "directoryKeys": p.directory_keys,
                    "description": p.description,
                })
            })
            .collect();
        rows.sort_by(|a, b| {
            a["principal"].as_str().cmp(&b["principal"].as_str())
        });
        rows
    }

    // `krbtgtUnavailableReason()`: why a KDC that is on issues nothing.
    fn krbtgt_missing(&self, ctx: &Context) -> String {
        if ctx.krbtgt_from_password || self.keys.krbtgt_keys(ctx).is_some() {
            return String::new();
        }
        let realm = &ctx.kerberos.realm;
        format!(
            "no usable random krbtgt key is stored for {realm} yet (product \
             mode keys krbtgt at random, on the directory entry \
             krbtgt/{realm}@{realm}; it is made at the first start, and a \
             record this service cannot open is replaced only by \"rotate \
             and invalidate\" at /admin/kerberos/principals), so this KDC \
             issues no ticket"
        )
    }

    fn principals_page(&self, asked: &Asked<'_>) -> Json {
        let deps = &self.shared.deps;
        let id = sts_core::realm::current_id();
        let ctx = self.principals.realm(&id);
        let kerberos = &ctx.kerberos;
        let state = realm_state(self, &ctx);
        let enabled = state["enabled"] == json!(true);
        let int = |key: &str| deps.settings.value_of(key).as_int();
        // Only the page shown is parsed and described.
        let people = self.people_keyed();
        let at: Vec<Json> = (0..people.len()).map(|i| json!(i)).collect();
        let (at, people_paging, _) = page_of(asked, "people", "people", &at);
        let people_shown: Vec<Json> = at
            .iter()
            .filter_map(|i| people.get(i.as_u64()? as usize))
            .map(|one| self.person_row(&ctx, one))
            .collect();
        let services: Vec<Json> = self
            .services_keyed(&ctx)
            .into_iter()
            .map(|(row, _)| row)
            .collect();
        let (services_shown, services_paging, _) =
            page_of(asked, "services", "service principals", &services);
        let database = match enabled {
            true => self.database_rows(&ctx),
            false => Vec::new(),
        };
        let (database_shown, database_paging, _) =
            page_of(asked, "database", "principals", &database);
        let name = &kerberos.realm;
        let realm_note = if !enabled {
            let why = match ctx.inactive_reason.as_str() {
                "" => "krb5.enabled is off for it",
                why => why,
            };
            format!(
                "THIS TRUST REALM HAS NO KDC: {why}. Set krb5.realm on the \
                 realm and turn krb5.enabled on to give it one; port 88 \
                 routes a request by the Kerberos realm name inside it."
            )
        } else {
            let unusable = match kerberos.active {
                false => ctx.inactive_reason.clone(),
                true => self.krbtgt_missing(&ctx),
            };
            match unusable.is_empty() {
                true => format!(
                    "A KDC PER TRUST REALM: these are the people and \
                     applications of the trust realm this page is read in, \
                     as principals of its own Kerberos realm {name}."
                ),
                false => format!(
                    "THIS TRUST REALM'S KDC IS ON BUT CANNOT BE USED: \
                     {unusable}. Its Kerberos realm is {name}."
                ),
            }
        };
        let creates = deps.mode.auto_creates();
        let unknown: Vec<String> = deps
            .settings
            .value_of("krb5.unknownUsers")
            .as_list()
            .iter()
            .map(|one| one.trim().to_lowercase())
            .filter(|one| !one.is_empty())
            .collect();
        let stored = self.keys.service_keys(&ctx.service.spn, &ctx);
        json!({
            "installed": true, "realm": name, "trustRealm": id,
            "kerberos": state, "productKdc": self.product_kdc(),
            "personKeys":
                deps.settings.value_of("krb5.personKeys").as_bool(),
            "enctypes": self.keys.offered(&ctx),
            "startingKvno": int("krb5.kvno"),
            "retention": {
                "versions": int("krb5.retainedKeyVersions").max(0),
                "ttlSeconds": self.keys.ttl_seconds(false),
                "ttlSetting": int("krb5.retainedKeyTtlS"),
            },
            "acceptor": {
                "spn": ctx.service.spn,
                "available": ctx.service.available || stored.is_some(),
                "storedKey": stored.is_some(),
            },
            "accountPolicy": {
                "anyUsernameAuthenticates": creates,
                "neverCreated": unknown,
                "serviceHosts": match creates {
                    true => json!(kerberos.service_domains),
                    false => json!([]),
                },
            },
            "krbtgt": match enabled {
                true => self.rotation_view(&ctx),
                false => Json::Null,
            },
            "actions": ACTIONS,
            "people": people_shown, "peopleTotal": people.len(),
            "peoplePaging": people_paging,
            "services": services_shown, "servicesTotal": services.len(),
            "servicesPaging": services_paging,
            "fixtureAccounts": kerberos.seeds_demo,
            "realmsServed": match enabled {
                true => json!(kerberos.served()),
                false => json!([]),
            },
            "database": database_shown, "databaseTotal": database.len(),
            "databasePaging": database_paging,
            "notes": {
                "keys": KEYS,
                "mode": match self.product_kdc() {
                    true => MODE_PRODUCT,
                    false => MODE_DEVELOPMENT,
                },
                "realm": realm_note, "window": WINDOW, "previous": PREVIOUS,
            },
        })
    }
}
