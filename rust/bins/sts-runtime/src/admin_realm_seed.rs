// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A REALM IS BUILT WHEN IT IS CREATED (`ldap_server.js`'s
//! `realms.onCreate()` builder; #444, phase 5, the `apis4` slice).
//!
//! Node's builder runs four steps inside the new realm, and they are run
//! here in the same order, from `/admin-api/realms/create`, before the
//! realm's administrator is seeded:
//!
//! 1. `seed()`: the realm's root entry and every container, and in a
//!    development realm (`mode.seedsDemoData()`) the demonstration people
//!    and groups, the remote PEP's and the XACML caller's identities, and
//!    the three groups the `roles.*` settings name;
//! 2. `populateVcAttributes()`: the seeded people's invented claim values,
//!    in development (`mode.inventsClaimValues()`);
//! 3. `applications.seedInternalApplications({ scope: 'every' })`: the
//!    applications that are this service (the console, the portal, the
//!    reports client, the API resources and the API client), then what an
//!    entry an earlier release seeded lacks (`admin_seed_fills.rs`);
//! 4. `roles.seedNativeRoles()`: the native roles and their groups.
//!
//! STEPS 1 AND 2 ARE DATA — prose and fixed values, one shape per mode —
//! read off Node's own builder by `tests/tools/export-realm-seed.js` into
//! `tables/realm_seed.json`, with the realm's base DN and domain as
//! markers; `putEntry()`'s own operational attributes (the timestamps,
//! the `entryUUID` derived from the realm and the DN, the population
//! language) are added by `put_entry()` exactly as Node adds them. The
//! claim values the sweep adds are written with the entry rather than
//! after it, so they sit before the timestamps in the entry's attribute
//! order where Node's sit after; nothing reads that order (an LDAP entry's
//! attributes are a set, RFC 4512 section 2.5). A group named by a
//! `roles.*` setting takes the realm's name for it, and is not made where
//! the setting is empty or carries DN syntax (`STS-LDAP-0041`), as Node
//! does. What the default realm alone is given is in the table's `default`:
//! the trust-anchor container, the protocol debugger's application and, in
//! development, the Kerberos trust with PARTNER.COM. The trust's keys are in
//! the table as Node's constant and are sealed HERE, as `Krb5Trusts.seal()`
//! does: under this service's own key, where it has one that outlives it.
//!
//! STEP 3'S SPECS ARE NODE'S `internalApplications()`, exported the same
//! way, their URLs written against `@@BASE@@`: the base is
//! `internalBaseUrl()`'s — `global.publicBaseUrl` with the realm's prefix,
//! else this service's own `scheme://localhost:port` (the API resources
//! adding the prefix to that), and `@@DEBUGGER@@` the debugger's own
//! listener's. `@@ISSUED@@` is the instant in seconds, `@@EXPIRES@@` when a
//! client secret made then expires, and every `@@RANDOM@@` is
//! `randomId(24)`. NO RANDOM VALUE, NO REALM: where the source of them fails
//! nothing is built, since a secret with nothing in it is everybody's. A
//! hosted application's own listener (`helpers.rebaseTo()`,
//! `listeners.applications`) is not ported in this runtime, so every address
//! is on the base.
//!
//! What a realm's creation also sets off in Node and this runtime does not
//! yet: the realm's certificate-authority branch (`pki.js`'s
//! `ensureScope()`, made on first use instead), its Shared Signals
//! receivers (`ssf_receivers.seedStreams()`) and the listener reconcile.

use std::sync::{Arc, LazyLock, PoisonError};

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::mode::Mode;
use sts_core::realm::{self, RealmRegistry};
use sts_core::settings::Settings;
use sts_registers::applications::ApplicationRegistry;
use sts_store::keystore::DataKeys;
use sts_store::persistence::Persistence;

use super::LiveDir;

#[path = "admin_seed_fills.rs"]
mod fills;

/// The table `tests/tools/export-realm-seed.js` writes.
static TABLE: LazyLock<Json> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../tables/realm_seed.json"))
        .unwrap_or_else(|e| {
            tracing::error!(
                "{}admin: tables/realm_seed.json could not be read ({e}); a \
                 realm created here is built without its containers.",
                sts_core::log::tag(codes::STS_CORE_0019)
            );
            Json::Null
        })
});

/// What a realm is built with, and over.
pub struct RealmBuilder {
    pub dir: Arc<LiveDir>,
    pub apps: Arc<ApplicationRegistry>,
    pub roles: Arc<sts_registers::roles::Roles>,
    pub settings: Arc<Settings>,
    pub mode: Arc<Mode>,
    pub registry: Arc<RealmRegistry>,
    pub audit: Arc<sts_audit::AuditLog>,
    pub persistence: Arc<Persistence>,
}

fn values_of(v: &Json) -> Vec<String> {
    match v {
        Json::Array(a) => a
            .iter()
            .map(|x| match x {
                Json::String(s) => s.clone(),
                other => other.to_string(),
            })
            .collect(),
        Json::Null => Vec::new(),
        Json::String(s) => vec![s.clone()],
        other => vec![other.to_string()],
    }
}

// The markers of a seed row's text, replaced.
fn unmarked(text: &str, base: &str, domain: &str) -> String {
    // `dcValue`: the base DN's first value, `example` where it has none.
    let dc = base
        .split(',')
        .next()
        .and_then(|rdn| rdn.split('=').nth(1))
        .filter(|v| !v.is_empty())
        .unwrap_or("example");
    text.replace("@@BASE@@", base)
        .replace("@@DOMAIN@@", domain)
        .replace("@@DC@@", dc)
        .replace("@@NOW@@", &sts_core::time::iso(chrono::Utc::now()))
}

/// What a spec's markers stand for.
struct Filled<'a> {
    base: &'a str,
    debugger: &'a str,
    issued: i64,
    expires: i64,
}

// A row's sealed attributes (`Krb5Trusts.seal()`): as they stand where this
// service has no key that outlives it, and sealed where it has one. False
// where it has one that would not seal.
fn seal(
    row: &Json,
    attributes: &mut [(String, Vec<String>)],
    keys: &DataKeys,
) -> bool {
    let Some(labels) = row["sealed"].as_object() else {
        return true;
    };
    if !keys.sealed() {
        return true;
    }
    for (name, values) in attributes {
        let Some(label) = labels.get(name).and_then(Json::as_str) else {
            continue;
        };
        for value in values {
            // The default realm's alone, and so under its data key.
            let Some(sealed) = keys.seal(value, label, "") else {
                return false;
            };
            *value = sealed;
        }
    }
    true
}

// A spec's markers replaced: the base URLs, the instants, the random ids.
fn spec_of(value: &Json, with: &Filled) -> Result<Json, String> {
    Ok(match value {
        Json::Array(a) => Json::Array(
            a.iter()
                .map(|v| spec_of(v, with))
                .collect::<Result<_, _>>()?,
        ),
        Json::Object(o) => {
            let mut out = serde_json::Map::new();
            for (k, v) in o {
                out.insert(k.clone(), spec_of(v, with)?);
            }
            Json::Object(out)
        }
        Json::String(s) if s == "@@ISSUED@@" => json!(with.issued),
        Json::String(s) if s == "@@EXPIRES@@" => json!(with.expires),
        // `randomId(24)`: 24 random bytes, base64url.
        Json::String(s) if s == "@@RANDOM@@" => {
            json!(sts_crypto::random::random_token(Some(192))
                .map_err(|e| format!("no random value could be made: {e}"))?)
        }
        Json::String(s) => Json::String(
            s.replace("@@BASE@@", with.base)
                .replace("@@DEBUGGER@@", with.debugger),
        ),
        other => other.clone(),
    })
}

/// What one start did in a realm, for its line in the log.
#[derive(Debug, Default)]
struct Applied {
    specs: usize,
    made: usize,
    bounds: usize,
}

impl RealmBuilder {
    /// The realm builder's four steps, in the realm; `Err`, with nothing
    /// built, where no random value could be made.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn build(&self, realm_id: &str) -> Result<(), String> {
        let Some(one) = self.registry.get(realm_id) else {
            return Ok(());
        };
        realm::run_sync(one.clone(), || {
            let specs = self.specs(realm_id, &one)?;
            {
                let mut tree = self
                    .dir
                    .tree
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if LiveDir::realm_index(&tree, realm_id).is_none() {
                    tree.add_realm(realm_id, &self.registry.base_dn_of(&one));
                }
            }
            let seeded = self.seed_directory(realm_id, &one);
            let done = self.seed_applications(realm_id, &specs);
            let roles = self.roles.seed_native_roles();
            tracing::info!(
                "ldap: built the \"{}\" realm's subtree at {}: {} seeded \
                 entries, {} of this service's own application(s), {} \
                 hosted session bound(s), {} native role(s).",
                realm_id,
                self.registry.base_dn_of(&one),
                seeded,
                done.made,
                done.bounds,
                roles
            );
            Ok(())
        })
    }

    /// `reseedAfterRestore()`: what a start puts back into a realm the store
    /// already held — this service's own applications and the native roles,
    /// each where it is missing, and what this release added to them. The
    /// people, the groups and the containers are as the store has them, so
    /// what somebody deleted stays deleted.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn reseed(&self, realm_id: &str) -> Result<(), String> {
        let Some(one) = self.registry.get(realm_id) else {
            return Ok(());
        };
        realm::run_sync(one.clone(), || {
            let specs = self.specs(realm_id, &one)?;
            let done = self.seed_applications(realm_id, &specs);
            let roles = self.roles.seed_native_roles();
            tracing::info!(
                "applications: {} of this service's own {} application(s) \
                 and {} native role(s) were put back into the \"{}\" realm. \
                 An existing entry is left as it is, so an edit survives a \
                 restart, and none of these can be deleted. {} hosted session \
                 bound(s) were filled where absent.",
                done.made,
                done.specs,
                roles,
                realm_id,
                done.bounds
            );
            Ok(())
        })
    }

    // What only the default realm is given.
    fn own(realm_id: &str, what: &str) -> Vec<Json> {
        if realm_id != realm::DEFAULT_ID {
            return Vec::new();
        }
        let rows = TABLE["default"][what].as_array();
        rows.cloned().unwrap_or_default()
    }

    // `seed()` and `populateVcAttributes()` (see the module comment).
    fn seed_directory(&self, realm_id: &str, one: &realm::Realm) -> usize {
        let product = self.mode.current() == "product";
        let rows = TABLE["seed"]
            [if product { "product" } else { "development" }]
        .as_array()
        .cloned()
        .unwrap_or_default();
        let mut own = Self::own(realm_id, "seed");
        if !product {
            own.extend(Self::own(realm_id, "development"));
        }
        let keys = self.persistence.data_keys();
        let base = self.registry.base_dn_of(one);
        let domain = self.registry.domain_of(one);
        let mut tree =
            self.dir.tree.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(r) = LiveDir::realm_index(&tree, realm_id) else {
            return 0;
        };
        let mut seeded = 0;
        for row in rows.into_iter().chain(own) {
            let mut dn =
                unmarked(row["dn"].as_str().unwrap_or(""), &base, &domain);
            let mut attributes: Vec<(String, Vec<String>)> = Vec::new();
            for part in ["attributes", "after"] {
                if let Some(o) = row[part].as_object() {
                    for (k, v) in o {
                        attributes.push((
                            k.clone(),
                            values_of(v)
                                .iter()
                                .map(|x| unmarked(x, &base, &domain))
                                .collect(),
                        ));
                    }
                }
            }
            if !seal(&row, &mut attributes, &keys) {
                tracing::warn!(
                    "ldap: {} was not seeded in \"{}\": its keys could not \
                     be sealed.",
                    dn,
                    realm_id
                );
                continue;
            }
            // A group a `roles.*` setting names, under the realm's name.
            if let Some(key) = row["setting"].as_str() {
                let name =
                    self.settings.value_of(key).as_str().trim().to_string();
                if name.is_empty() {
                    continue;
                }
                if !sts_ldap::service_dn::name_usable_in_dn(Some(&name)) {
                    tracing::warn!(
                        "{}ldap: {} is \"{}\", which carries DN syntax, so \
                         no group was seeded for it.",
                        sts_core::log::tag(codes::STS_LDAP_0041),
                        key,
                        name
                    );
                    continue;
                }
                dn = format!("cn={name},ou=groups,{base}");
                for (k, v) in attributes.iter_mut() {
                    if k == "cn" {
                        *v = vec![name.clone()];
                    }
                }
            }
            match tree.put_entry(r, &dn, &attributes, Some("seed"), None) {
                Ok(_) => seeded += 1,
                Err(e) => tracing::warn!(
                    "ldap: {} was not seeded in \"{}\": {}",
                    dn,
                    realm_id,
                    e.message
                ),
            }
        }
        seeded
    }

    // `debuggerBaseUrl()`.
    fn debugger_base(&self) -> String {
        let text = |key: &str| {
            let v = self.settings.value_of(key);
            v.as_str().trim().trim_end_matches('/').to_string()
        };
        let pinned = text("debugger.publicBaseUrl");
        if !pinned.is_empty() {
            return pinned;
        }
        format!(
            "{}://localhost:{}",
            if self.settings.value_of("global.https").as_bool() {
                "https"
            } else {
                "http"
            },
            self.settings.value_of("debugger.port").as_int()
        )
    }

    // `internalApplications()` in the ambient realm: every realm's rows, and
    // in the default one its own. None where `applications.seedInternal` is
    // off.
    fn specs(
        &self,
        realm_id: &str,
        one: &realm::Realm,
    ) -> Result<Vec<Json>, String> {
        let seeds = self.settings.value_of("applications.seedInternal");
        if !seeds.as_bool() {
            return Ok(Vec::new());
        }
        let prefix = self.registry.prefix_of(one);
        let pinned = self
            .settings
            .value_of("global.publicBaseUrl")
            .as_str()
            .trim()
            .trim_end_matches('/')
            .to_string();
        // `internalBaseUrl()` and `apiResourceApplications()`'s
        // `realmBase`.
        let (base, api_base) = if pinned.is_empty() {
            let own = format!(
                "{}://localhost:{}",
                if self.settings.value_of("global.https").as_bool() {
                    "https"
                } else {
                    "http"
                },
                self.settings.value_of("global.port").as_int()
            );
            (own.clone(), format!("{own}{prefix}"))
        } else {
            let b = format!("{pinned}{prefix}");
            (b.clone(), b)
        };
        let issued = chrono::Utc::now().timestamp();
        let debugger = self.debugger_base();
        let mut with = Filled {
            base: "",
            debugger: &debugger,
            issued,
            expires: self.apps.default_client_secret_expiry(issued),
        };
        let rows = TABLE["applications"].as_array().into_iter().flatten();
        let own = Self::own(realm_id, "applications");
        let mut out = Vec::new();
        for spec in rows.chain(own.iter()) {
            let resource = spec["kinds"].as_array().is_some_and(|k| {
                k.iter().any(|x| x == "oauth2-resource-server")
            });
            with.base = if resource { &api_base } else { &base };
            let mut filled = spec_of(spec, &with)?;
            if realm_id == realm::DEFAULT_ID {
                self.fill_from_settings(&mut filled);
            }
            out.push(filled);
        }
        Ok(out)
    }

    // What the default realm's rows say from a setting: the audience
    // `/admin-api` is pinned to, beside its address, and the PINNED secret,
    // which is the default realm's alone (2026-09-14, #32): one secret
    // opening every realm's management API would be one credential for every
    // realm.
    fn fill_from_settings(&self, spec: &mut Json) {
        if spec["identifier"] == "sts-management-api" {
            let set = self.settings.value_of("adminApi.audience");
            let pinned = json!(set.as_str().trim());
            let held = spec["attributes"]["oauthAudience"].as_array_mut();
            if let Some(held) = held {
                if pinned != "" && !held.contains(&pinned) {
                    held.push(pinned);
                }
            }
        }
        if spec["identifier"] == fills::API_CLIENT {
            let secret = self.pinned_secret();
            if !secret.is_empty() {
                spec["registration"]["client_secret"] = json!(secret);
            }
        }
    }

    // `seedInternalApplications()` over the rows `specs()` made, `{ scope:
    // 'every' }` in any realm but the default one.
    fn seed_applications(&self, realm_id: &str, specs: &[Json]) -> Applied {
        let seeds = self.settings.value_of("applications.seedInternal");
        if !seeds.as_bool() {
            // An entry an older seed wrote is still here, and in product an
            // empty list would refuse its sign-in (#2374).
            self.fill_static_surface_response_modes();
            tracing::info!(
                "applications: the console and the management API were not \
                 seeded as applications; applications.seedInternal is off."
            );
            return Applied::default();
        }
        let made = specs
            .iter()
            .filter(|spec| self.apps.seed_internal_application(spec))
            .count();
        if realm_id == realm::DEFAULT_ID {
            self.retire_debugger_api_application();
            self.adopt_pinned_secret();
        }
        let bounds = self.apps.fill_hosted_session_bounds();
        self.fill_api_permissions();
        self.fill_client_grants();
        self.fill_retired_client_flags();
        self.fill_static_surface_response_modes();
        Applied {
            specs: specs.len(),
            made,
            bounds,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_holds_both_modes_and_the_specs() {
        let dev = TABLE["seed"]["development"].as_array().unwrap();
        let prod = TABLE["seed"]["product"].as_array().unwrap();
        assert!(dev.len() > prod.len());
        assert!(prod.iter().any(|r| r["dn"] == json!("ou=users,@@BASE@@")));
        assert!(!prod
            .iter()
            .any(|r| r["dn"] == json!("uid=alice,ou=users,@@BASE@@")));
        let specs = TABLE["applications"].as_array().unwrap();
        assert!(specs.iter().any(|s| s["identifier"] == "sts-admin-console"));
        // Nothing of the process it was exported from: an address of its
        // own was once every client's redirect URI, and the instant its
        // secret expired everybody's.
        let own = TABLE["default"]["applications"].as_array().unwrap();
        for spec in specs.iter().chain(own) {
            let text = spec.to_string();
            assert!(!text.contains("localhost"), "{text}");
            let expires = &spec["registration"]["client_secret_expires_at"];
            assert!(expires.is_null() || expires == "@@EXPIRES@@");
        }
    }

    #[test]
    fn a_spec_is_filled_with_the_realms_values() {
        let spec = json!({ "registration": {
            "client_uri": "@@BASE@@/admin", "client_id_issued_at": "@@ISSUED@@",
            "client_secret_expires_at": "@@EXPIRES@@",
            "redirect_uris": ["@@DEBUGGER@@/_sts/callback"],
            "registration_access_token": "@@RANDOM@@" } });
        let filled = spec_of(
            &spec,
            &Filled {
                base: "https://x/realm/r",
                debugger: "https://d",
                issued: 7,
                expires: 9,
            },
        )
        .unwrap();
        let of = &filled["registration"];
        assert_eq!(of["client_secret_expires_at"], 9);
        assert_eq!(of["redirect_uris"], json!(["https://d/_sts/callback"]));
        assert_eq!(
            filled["registration"]["client_uri"],
            "https://x/realm/r/admin"
        );
        assert_eq!(filled["registration"]["client_id_issued_at"], 7);
        assert_eq!(
            filled["registration"]["registration_access_token"]
                .as_str()
                .unwrap()
                .len(),
            32
        );
    }

    const CHILD: &str = "STS_SEED_TEST_NO_RANDOMNESS";

    /// A PROCESS WITH NO RANDOM VALUES TO BE HAD, OpenSSL being told of a
    /// generator it does not have: nothing empty stands for one, and the
    /// service does not start.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn nothing_is_made_where_there_is_no_randomness() {
        use sts_store::cluster_secrets::ClusterSecrets;
        let started = |mode: &str| {
            let is = json!({ "mode": mode, "persistence": {
                             "mode": "memory" } });
            let settings = Arc::new(Settings::new(
                is,
                crate::test_environment::dials_nobody(),
            ));
            (Mode::new(settings.clone()), settings)
        };
        if std::env::var(CHILD).is_ok() {
            let spec = json!({ "client_secret": "@@RANDOM@@" });
            let with = Filled {
                base: "",
                debugger: "",
                issued: 0,
                expires: 0,
            };
            assert!(spec_of(&spec, &with).is_err());
            let secrets = ClusterSecrets::default();
            let (mode, settings) = started("product");
            let named = std::panic::AssertUnwindSafe(|| {
                super::super::bootstrap::bootstrap_name(
                    &settings, &mode, &secrets,
                )
            });
            // It is refused, or the start it is part of stops.
            let named = std::panic::catch_unwind(named);
            assert!(!matches!(named, Ok(Ok(_))));
            for one in ["development", "product"] {
                let (_, settings) = started(one);
                assert!(crate::stack::Stack::build(settings).is_err());
            }
            return;
        }
        let run = sts_crypto::random::random_uuid().unwrap();
        let conf = std::env::temp_dir().join(format!("sts-seed-{run}.cnf"));
        std::fs::write(
            &conf,
            "openssl_conf = init\n[init]\nrandom = none\n[none]\n\
             random = NO-SUCH-GENERATOR\n",
        )
        .unwrap();
        let (_, path) = module_path!().split_once("::").unwrap();
        let test = "nothing_is_made_where_there_is_no_randomness";
        let done = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "--nocapture"])
            .arg(format!("{path}::{test}"))
            .env(CHILD, "1")
            .env("OPENSSL_CONF", &conf)
            .status();
        std::fs::remove_file(&conf).unwrap();
        assert!(done.unwrap().success());
    }
}
