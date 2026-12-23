// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a token is issued with follows the roles as they are at that moment,
//! whoever changed them and wherever: with no request of the management API
//! in between.

use std::time::Duration;

use sts_guards::databases::Database;
use sts_oauth::authorize::{GatedScopes, IssuanceSubject};

use super::*;

const PATCH: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
pub(super) const PATIENCE: Duration = Duration::from_secs(20);

/// The names one test uses, its own in a store several runs share.
struct Names {
    app: String,
    group: String,
    person: String,
    admin: String,
}

impl Names {
    fn of(run: &str) -> Names {
        Names {
            app: format!("reader{run}"),
            group: format!("readers{run}"),
            person: format!("ann{run}"),
            admin: format!("ida{run}"),
        }
    }
}

type Pairs<'a> = &'a [(&'a str, Vec<String>)];

fn one(value: &str) -> Vec<String> {
    vec![value.to_string()]
}

impl Service {
    fn dn(&self, ou: &str, name: &str) -> String {
        let base = self.stack.registry.default_realm();
        let base = self.stack.registry.base_dn_of(&base);
        format!("{name},ou={ou},{base}")
    }

    /// Changes an entry in the live directory and has it stored: `Some`
    /// values are what an attribute holds from now on, over what the entry
    /// has already.
    fn write(&self, ou: &str, name: &str, attributes: Pairs<'_>) {
        self.write_at(&self.dn(ou, name), attributes);
    }

    fn write_at(&self, dn: &str, attributes: Pairs<'_>) {
        let key = dn.to_lowercase();
        self.stack
            .directory
            .update_entry("default", &key, &mut |held| {
                let mut entry = held.cloned().unwrap_or_else(|| StoredEntry {
                    dn: dn.to_string(),
                    ..Default::default()
                });
                for (name, values) in attributes {
                    entry.attributes.insert((*name).into(), values.clone());
                }
                Some(Some(entry))
            });
        self.stack.persistence.directory_changed(Some(&key));
    }

    /// An application that may ask for a scope with either grant.
    fn application(&self, id: &str, scopes: &[&str]) {
        let scopes = scopes.iter().map(|s| (*s).to_string()).collect();
        self.write(
            "applications",
            &format!("cn={id}"),
            &[
                ("cn", one(id)),
                ("appidentifier", one(id)),
                ("oauthclientid", one(id)),
                ("oauthallowedscope", scopes),
                (
                    "oauthgranttype",
                    vec!["client_credentials".into(), "password".into()],
                ),
                ("stsapplicationkind", one("oauth2-client")),
            ],
        );
    }

    fn person_entry(&self, name: &str) {
        self.write(
            "users",
            &format!("uid={name}"),
            &[
                ("objectclass", one("inetOrgPerson")),
                ("uid", one(name)),
                ("cn", one(name)),
                ("sn", one(name)),
                (
                    "entryuuid",
                    one(&sts_crypto::random::random_uuid().unwrap()),
                ),
            ],
        );
    }

    /// A group of these people, or of nobody.
    fn group(&self, name: &str, people: &[&str]) {
        // The one it has, where it is there already.
        let key = self.dn("groups", &format!("cn={name}")).to_lowercase();
        let uuid = self
            .stack
            .directory
            .row("default", &key)
            .and_then(|e| e.attributes.get("entryuuid")?.first().cloned())
            .unwrap_or_else(|| sts_crypto::random::random_uuid().unwrap());
        let of = |who: &&str| self.dn("users", &format!("uid={who}"));
        self.write(
            "groups",
            &format!("cn={name}"),
            &[
                ("objectclass", one("groupOfNames")),
                ("cn", one(name)),
                ("entryuuid", one(&uuid)),
                ("member", people.iter().map(of).collect()),
            ],
        );
    }

    /// The whole of it: the application and the group in SSF_READ, the
    /// person in the group, and an administrator.
    fn furnished(&self, names: &Names) {
        let users = self.dn("users", "");
        let base = users.split_once("ou=users,").unwrap().1;
        self.write_at(base, &[("objectclass", one("domain"))]);
        for ou in ["users", "groups", "roles", "applications"] {
            let is =
                [("objectclass", one("organizationalUnit")), ("ou", one(ou))];
            self.write_at(&format!("ou={ou},{base}"), &is);
        }
        self.write(
            "applications",
            "cn=sts-resource",
            &[
                ("cn", one("sts-resource")),
                ("appidentifier", one("sts-resource")),
            ],
        );
        self.application(&names.app, &["ssf.read", "openid"]);
        self.person_entry(&names.person);
        self.person_entry(&names.admin);
        self.group("admin-write", &[&names.admin]);
        // The console is claimed, so the roster is what decides.
        self.write(
            "users",
            "uid=admin",
            &[
                ("uid", one("admin")),
                ("stsbootstrapadministrator", one("TRUE")),
                ("stsconsoleclaimedat", one("20260101000000Z")),
            ],
        );
        self.group(&names.group, &[&names.person]);
        self.role(&names.app, Some(&names.group));
    }

    /// What SSF_READ lists from now on.
    fn role(&self, application: &str, group: Option<&str>) {
        self.write(
            "roles",
            "cn=SSF_READ",
            &[
                ("cn", one("SSF_READ")),
                ("rolememberapplication", one(application)),
                ("rolemembergroup", group.map(one).unwrap_or_default()),
            ],
        );
    }

    /// Asks for a token: the application's own, or a person's.
    async fn token(&self, app: &str, person: Option<&str>) -> Answer {
        let form = match person {
            None => "grant_type=client_credentials".to_string(),
            Some(who) => {
                format!("grant_type=password&username={who}&password=any")
            }
        };
        let form =
            format!("{form}&client_id={app}&client_secret=any&scope=ssf.read");
        let kind = "application/x-www-form-urlencoded";
        let headers = [("Content-Type", kind)];
        self.send("POST", "/oauth2/token", &headers, &form).await
    }

    async fn issues(&self, app: &str, person: Option<&str>) {
        let done = self.token(app, person).await;
        assert_eq!(done.status, 200, "{}", done.text);
        assert_eq!(done.json()["scope"], "ssf.read", "{}", done.text);
    }

    async fn refuses(&self, app: &str, person: Option<&str>) {
        let no = self.token(app, person).await;
        assert_eq!(no.status, 400, "{}", no.text);
        assert_eq!(no.json()["error"], "invalid_scope", "{}", no.text);
    }

    /// Has the person in the group or out of it, by SCIM.
    async fn scim_member(&self, names: &Names, inside: bool) {
        let admin = basic(&names.admin);
        let nothing = json!({});
        let path = format!(
            "/scim/v2/Users?filter=userName%20eq%20%22{}%22",
            names.person
        );
        let found = self.ask("GET", &path, &admin, &nothing).await.json();
        let person = found["Resources"][0]["id"].as_str().unwrap().to_string();
        let path = format!(
            "/scim/v2/Groups?filter=displayName%20eq%20%22{}%22",
            names.group
        );
        let found = self.ask("GET", &path, &admin, &nothing).await.json();
        let group = found["Resources"][0]["id"].as_str().unwrap().to_string();
        let act = if inside {
            json!({ "op": "add", "path": "members",
                    "value": [{ "value": person }] })
        } else {
            json!({ "op": "remove",
                    "path": format!("members[value eq \"{person}\"]") })
        };
        let body = json!({ "schemas": [PATCH], "Operations": [act] });
        let path = format!("/scim/v2/Groups/{group}");
        let done = self.ask("PATCH", &path, &admin, &body).await;
        assert!(done.status < 300, "{}", done.text.replace('\n', " "));
    }

    fn holds(
        &self,
        ou: &str,
        name: &str,
        attribute: &str,
        value: &str,
    ) -> bool {
        let key = self.dn(ou, name).to_lowercase();
        let entry = self.stack.directory.row("default", &key);
        entry.is_some_and(|e| {
            e.attributes
                .get(attribute)
                .is_some_and(|all| all.iter().any(|one| one == value))
        })
    }
}

/// SCIM may change a group a role lists, which it may not by default.
fn scim_gives_roles() -> Json {
    json!({ "scim": { "protectAdministrators": false } })
}

async fn follows_the_live_directory(units: bool) {
    let on = Service::start(in_units(units, scim_gives_roles())).await;
    let names = Names::of("");
    on.furnished(&names);
    let (app, ann) = (names.app.as_str(), Some(names.person.as_str()));
    on.issues(app, None).await;
    on.issues(app, ann).await;
    // By SCIM, the person out of the role's group and in again.
    on.scim_member(&names, false).await;
    on.refuses(app, ann).await;
    on.scim_member(&names, true).await;
    on.issues(app, ann).await;
    // The application itself, written to the live directory.
    on.role("somebody-else", Some(&names.group));
    on.refuses(app, None).await;
    on.refuses(app, ann).await;
    on.role(app, Some(&names.group));
    on.issues(app, None).await;
    on.issues(app, ann).await;
    // The scope the application declares.
    on.application(app, &["openid"]);
    on.refuses(app, None).await;
    on.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_role_taken_away_decides_the_next_token() {
    follows_the_live_directory(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_role_taken_away_decides_the_next_token_in_units() {
    follows_the_live_directory(true).await;
}

fn whom(application: bool, name: &str) -> IssuanceSubject {
    IssuanceSubject {
        application,
        name: name.into(),
        authenticated: true,
    }
}

/// A console role goes with its group, and a permission an application
/// defines with the role that lists it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_role_a_scope_needs_is_read_as_it_is() {
    let on = Service::start(json!({})).await;
    let names = Names::of("");
    on.furnished(&names);
    let gate = on.stack.oauth.console_claim.clone();
    let granted = |who: &IssuanceSubject, scope: &str| {
        !gate.asks_for(scope, who)
            || gate.narrow(scope, who, "reader", "g", "")["scope"] == scope
    };
    let ida = whom(false, &names.admin);
    assert!(granted(&ida, "admin:write"));
    on.group("admin-write", &[&names.person]);
    assert!(!granted(&ida, "admin:write"));
    on.group("admin-write", &[&names.admin]);
    assert!(granted(&ida, "admin:write"));

    // A permission of an application that nobody asked about before.
    let own = whom(true, &names.app);
    let named = "https://things.example/read";
    assert!(granted(&own, named), "nobody's permission");
    on.write(
        "applications",
        "cn=things",
        &[
            ("cn", one("things")),
            ("appidentifier", one("things")),
            ("oauthpermissionbaseuri", one("https://things.example/")),
            ("oauthpermission", one("read")),
            ("stsapplicationkind", one("oauth2-api")),
        ],
    );
    assert!(!granted(&own, named), "defined now, and held by no role");
    let role = |applications: Vec<String>| {
        on.write(
            "roles",
            "cn=things-readers",
            &[
                ("cn", one("things-readers")),
                ("rolememberapplication", applications),
                ("rolepermission", one(named)),
            ],
        );
    };
    role(one(&names.app));
    assert!(granted(&own, named));
    role(Vec::new());
    assert!(!granted(&own, named));
    on.stop().await;
}

/// Applications given the role and losing it, all at once: each one's next
/// token is what its own last change says.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tokens_at_once_each_follow_the_last_change() {
    for units in [false, true] {
        let on = Service::start(in_units(units, json!({}))).await;
        on.furnished(&Names::of(""));
        let on = Arc::new(on);
        let all = (0..8).map(|n| {
            let on = on.clone();
            tokio::spawn(async move {
                let app = format!("app-{n}");
                on.application(&app, &["ssf.read"]);
                let key = on.dn("roles", "cn=SSF_READ").to_lowercase();
                for turn in 0..10 {
                    let inside = turn % 2 == 0;
                    let live = &on.stack.directory;
                    live.update_entry("default", &key, &mut |held| {
                        let mut entry = held.unwrap().clone();
                        let listed = entry
                            .attributes
                            .get_mut("rolememberapplication")
                            .unwrap();
                        listed.retain(|one| *one != app);
                        if inside {
                            listed.push(app.clone());
                        }
                        Some(Some(entry))
                    });
                    if inside {
                        on.issues(&app, None).await;
                    } else {
                        on.refuses(&app, None).await;
                    }
                }
            })
        });
        for one in all.collect::<Vec<_>>() {
            one.await.unwrap();
        }
        Arc::into_inner(on).unwrap().stop().await;
    }
}

/// What an operation wrote decides its own token and nobody else's until it
/// is committed, and nobody's where it is rolled back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_operation_that_has_not_ended_grants_nobody_else_a_role() {
    let on = Service::start(in_units(true, json!({}))).await;
    let names = Names::of("");
    on.furnished(&names);
    on.role("somebody-else", None);
    let gate = on.stack.oauth.console_claim.clone();
    let own = whom(true, &names.app);
    let granted = || {
        gate.narrow("ssf.read", &own, &names.app, "g", "")["emptied"] == false
    };
    assert!(!granted());
    for kept in [false, true] {
        let act = async {
            on.role(&names.app, None);
            assert!(granted(), "the operation's own");
            let other =
                || std::thread::scope(|s| s.spawn(granted).join().unwrap());
            assert!(!other(), "another's, meanwhile");
            assert!(granted(), "its own, after another looked");
            assert!(!other(), "another's, after that");
        };
        on.stack.units.run("act", act, |_| kept).await;
        assert_eq!(granted(), kept);
    }
    on.stop().await;
}

/// The bootstrap administrator's first sign-in to the console is kept with
/// the operation it came in, and once: a claim made elsewhere stands.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_console_is_claimed_once_and_with_its_operation() {
    let on = Service::start(in_units(true, json!({}))).await;
    on.furnished(&Names::of(""));
    let gate = on.stack.oauth.console_claim.clone();
    let claim = || {
        let how = ["pwd".to_string()];
        gate.note_console_sign_in(
            "admin",
            true,
            "sts-admin-console",
            &how,
            "local",
        );
    };
    let when = || {
        let key = on.dn("users", "uid=admin").to_lowercase();
        let entry = on.stack.directory.row("default", &key).unwrap();
        entry.attributes.get("stsconsoleclaimedat").cloned()
    };
    let earlier = one("20260101000000Z");
    claim();
    assert_eq!(when(), Some(earlier.clone()), "claimed already");
    let open = [("stsconsoleclaimedat", Vec::new())];
    on.write("users", "uid=admin", &open);
    for kept in [false, true] {
        let act = async {
            claim();
            assert!(when().is_some_and(|at| at.len() == 1), "in the act");
        };
        on.stack.units.run("act", act, |_| kept).await;
        assert_eq!(when().is_some_and(|at| at.len() == 1), kept);
    }
    on.stop().await;
}

/// A realm whose directory is not there grants no scope at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_directory_grants_nothing() {
    let on = Service::start(json!({})).await;
    let names = Names::of("");
    on.furnished(&names);
    on.issues(&names.app, None).await;
    on.stack
        .directory
        .replace_realm("default", Vec::<StoredEntry>::new());
    let gate = on.stack.oauth.console_claim.clone();
    let own = whom(true, &names.app);
    for scope in ["ssf.read", "openid", "a:permission"] {
        assert!(gate.asks_for(scope, &own) && gate.asks_for_gated(scope));
        let none = gate.narrow(scope, &own, &names.app, "g", "");
        assert_eq!(none["emptied"], true, "{none}");
        assert_eq!(none["scope"], "", "{none}");
    }
    on.stop().await;
}

/// Two nodes of one cluster, on the store `STS_TEST_SSF_DATABASE_URL` names
/// (unset: this says so and passes): what one takes away, the other's next
/// token is without, once the store has brought it there.
async fn at_two_nodes(units: bool) {
    let Some(url) = Database::Services.address() else {
        return;
    };
    let _alone = crate::standing_tests::ADMINISTRATORS.lock().await;
    let run = sts_crypto::random::random_uuid().unwrap();
    let kek = std::env::temp_dir().join(format!("sts-role-kek-{run}"));
    std::fs::write(&kek, "00".repeat(32)).unwrap();
    let more = |name: &str| {
        // Another test's node of the same name would hold its place.
        let node = format!("{name}-{run}");
        json!({
            "persistence": {
                "mode": "postgres", "atomicUnits": units, "databaseUrl": url,
                "databaseTlsRejectUnauthorized": false,
            },
            "cluster": { "mode": "active-active", "nodeName": node },
            "keys": { "source": "persisted", "kekProvider": "file",
                      "kekFile": kek.to_str().unwrap() },
            "global": { "publicBaseUrl": "http://sts.example" },
            "scim": scim_gives_roles()["scim"],
        })
    };
    let here = Service::start(more("one")).await;
    let there = Service::start(more("two")).await;
    let names = Names::of(&format!("-{run}"));
    here.furnished(&names);
    let app = names.app.as_str();
    let ann = Some(names.person.as_str());
    let member = here.dn("users", &format!("uid={}", names.person));
    let group = format!("cn={}", names.group);
    let told = async |on: &Service, inside: bool, listed: bool| {
        let so = || {
            on.holds("groups", "cn=admin-write", "member", {
                &on.dn("users", &format!("uid={}", names.admin))
            }) && on.holds("groups", &group, "member", &member) == inside
                && on.holds(
                    "roles",
                    "cn=SSF_READ",
                    "rolememberapplication",
                    app,
                ) == listed
        };
        let wait = async {
            while !so() {
                tokio::task::yield_now().await;
            }
        };
        let came = tokio::time::timeout(PATIENCE, wait).await;
        assert!(came.is_ok(), "the store did not bring it");
    };
    told(&there, true, true).await;
    for on in [&here, &there] {
        on.issues(app, None).await;
        on.issues(app, ann).await;
    }
    // By SCIM at the other node.
    there.scim_member(&names, false).await;
    told(&here, false, true).await;
    here.refuses(app, ann).await;
    there.refuses(app, ann).await;
    there.scim_member(&names, true).await;
    told(&here, true, true).await;
    here.issues(app, ann).await;
    // And the application, written there.
    there.role("somebody-else", Some(&names.group));
    told(&here, true, false).await;
    here.refuses(app, None).await;
    here.refuses(app, ann).await;
    there.refuses(app, None).await;
    here.stop().await;
    there.stop().await;
    std::fs::remove_file(kek).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_role_taken_away_at_one_node_decides_at_the_other() {
    for units in [false, true] {
        at_two_nodes(units).await;
    }
}
