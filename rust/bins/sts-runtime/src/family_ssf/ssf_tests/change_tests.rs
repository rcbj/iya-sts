// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What an act on an account, a credential or an application tells a
//! receiver, over HTTP with the units of work off and on: the act is a
//! request of the management API or of SCIM, and the event is read at the
//! receiver's poll. The events are Node's for the same acts.

use std::time::Duration;

use sts_guards::databases::Database;
use sts_store::live_directory::WriteOver;

use super::claim_tests::Browser;
use super::door_tests::Gone;
use super::*;

const RISC: &str = "https://schemas.openid.net/secevent/risc/event-type/";
const CAEP: &str = "https://schemas.openid.net/secevent/caep/event-type/";
const PEOPLE: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const PATCH: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

/// How long anything here is waited for.
const PATIENCE: Duration = Duration::from_secs(20);

/// Once it is so.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) async fn until(what: &str, so: impl Fn() -> bool) {
    let wait = async {
        while !so() {
            tokio::task::yield_now().await;
        }
    };
    assert!(tokio::time::timeout(PATIENCE, wait).await.is_ok(), "{what}");
}

#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn hears_all(units: bool) -> Json {
    in_units(
        units,
        json!({
            "adminApi": { "authRequired": false },
            "ssf": { "applicationStreamScope": "all" },
            "oauth2": { "delegatedPermissionsEnforced": true },
        }),
    )
}

/// One event a receiver took.
#[derive(Clone, Debug)]
pub(super) struct Heard {
    pub(super) kind: String,
    pub(super) body: Json,
    pub(super) subject: Json,
}

impl Heard {
    fn of(set: &str) -> Heard {
        let part = set.split('.').nth(1).unwrap();
        let bytes = sts_crypto::b64::decode_loose(part).unwrap();
        let claims: Json = serde_json::from_slice(&bytes).unwrap();
        let (uri, body) =
            claims["events"].as_object().unwrap().iter().next().unwrap();
        Heard {
            kind: uri.rsplit('/').next().unwrap().to_string(),
            body: body.clone(),
            subject: claims["sub_id"].clone(),
        }
    }
}

/// A receiver of its own at a service.
pub(super) struct Ear<'a> {
    on: &'a Service,
    path: String,
    who: String,
}

impl Ear<'_> {
    /// What came since the last time, each acknowledged.
    async fn now(&self) -> Vec<Heard> {
        let ask = |body: Json| async move {
            let who = &self.who;
            self.on.ask("POST", &self.path, who, &body).await.sets()
        };
        let sets = ask(json!({ "returnImmediately": true })).await;
        let mut out = Vec::new();
        for set in sets.values() {
            out.push(Heard::of(set.as_str().unwrap()));
        }
        if !sets.is_empty() {
            let ack: Vec<&String> = sets.keys().collect();
            let done = json!({ "ack": ack, "maxEvents": 0,
                               "returnImmediately": true });
            assert!(ask(done).await.is_empty());
        }
        out
    }

    /// The next `many`, and that no more came with them.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn next(&self, many: usize) -> Vec<Heard> {
        let mut out = Vec::new();
        let come = async {
            while out.len() < many {
                out.extend(self.now().await);
            }
        };
        let late = tokio::time::timeout(PATIENCE, come).await.is_err();
        assert!(!late, "{many} were due: {out:?}");
        out.extend(self.quiet().await);
        assert_eq!(out.len(), many, "{out:?}");
        out
    }

    /// What came although nothing should have.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn quiet(&self) -> Vec<Heard> {
        self.after(Duration::from_millis(250)).await
    }

    /// What has come after a time in which one too many would have too.
    async fn after(&self, time: Duration) -> Vec<Heard> {
        tokio::time::sleep(time).await;
        self.now().await
    }

    async fn one(&self) -> Heard {
        self.next(1).await.remove(0)
    }
}

impl Service {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn ear(&self, who: &str) -> Ear<'_> {
        let mut types = Vec::new();
        for name in [
            "credential-change",
            "token-claims-change",
            "device-compliance-change",
            "risk-level-change",
        ] {
            types.push(format!("{CAEP}{name}"));
        }
        for name in [
            "account-disabled",
            "account-enabled",
            "account-purged",
            "identifier-changed",
            "credential-compromise",
        ] {
            types.push(format!("{RISC}{name}"));
        }
        let who = basic(who);
        let asked = json!({ "delivery": { "method": POLL },
                            "events_requested": types });
        let made = self.ask("POST", "/ssf/stream", &who, &asked).await;
        assert_eq!(made.status, 201, "{}", made.text);
        let id = made.json()["stream_id"].as_str().unwrap().to_string();
        let path = format!("/ssf/poll?stream_id={id}");
        Ear {
            on: self,
            path,
            who,
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn does(&self, act: &str, body: Json) {
        let (code, said) =
            self.admin_act(format!("/admin-api/{act}"), body).await;
        assert_eq!(code, 200, "{act}: {said}");
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn person(&self, name: &str) {
        self.does("users/create", json!({ "username": name })).await;
    }

    async fn risc_row(&self, name: &str) -> Json {
        let path = format!("/admin-api/risc/accounts?account={name}");
        self.admin(&path, None).await.1["account"].clone()
    }

    /// The record of a token that was issued.
    fn issued(&self, jti: &str, more: Json) {
        let mut row = json!({
            "key": jti, "jti": jti, "kind": "access_token",
            "iat": 1000, "nbf": 0, "exp": 4_000_000_000_u64,
            "revoked": false, "grant": "authorization_code",
        });
        for (name, value) in more.as_object().unwrap() {
            row[name] = value.clone();
        }
        let tokens = self.stack.handles.handle_for("admin_stats.tokens");
        tokens.unwrap().access.restore("default", jti, row);
    }
}

fn application(id: &str) -> Json {
    json!({ "identifier": id, "kind": "oauth2-client", "name": id,
            "protocols": ["oauth2"],
            "fields": {
                "oauthClientId": [id],
                "oauthClientSecret": "a secret of this test's",
                "oauthGrantType": ["client_credentials"],
                "oauthAllowedScope": ["openid", "ssf.read"],
            } })
}

fn of_application(id: &str) -> Json {
    json!({ "format": "complex",
            "application": { "format": "opaque", "id": id } })
}

// ---- a credential, at a sign-in ---------------------------------------------

/// What the sign-in and the credential module say, through their own port.
async fn a_credential_at_a_sign_in(units: bool) {
    use sts_credentials::ports::AccountSignals as _;
    let mut more = hears_all(units);
    more["global"] = json!({ "publicBaseUrl": "http://sts.example" });
    let on = Service::start(more).await;
    on.person("pat").await;
    let base = on
        .stack
        .registry
        .base_dn_of(&on.stack.registry.default_realm());
    let key = format!("uid=pat,ou=users,{base}").to_lowercase();
    on.stack
        .directory
        .update_entry("default", &key, &mut |held| {
            let mut entry = held.unwrap().clone();
            let owed = vec!["TRUE".to_string()];
            entry.attributes.insert("pwdreset".into(), owed);
            Some(Some(entry))
        });
    let ear = on.ear("ann").await;
    let mut pat = Browser::new(&on, "default");
    let next = pat.password("pat").await;
    assert_eq!(next["step"], "password-change", "{next}");
    let change = next["id"].as_str().unwrap();
    assert!(ear.quiet().await.is_empty());
    let page = format!("/authn-api/password-change/{change}");
    let new = "A-new-Password-of-pats-1";
    let body = json!({ "new_password": new, "confirm_password": new });
    pat.act(&page, "", body).await;
    // Told once, though the entry was written too.
    let told = ear.one().await;
    assert_eq!(told.kind, "credential-change", "{told:?}");
    assert_eq!(told.body["credential_type"], "password");
    assert_eq!(told.body["change_type"], "update");
    assert_eq!(told.body["initiating_entity"], "user");

    // An operation that is put back says nothing of a compromise.
    let facts = json!({ "username": "pat", "credentialType": "fido2-roaming",
                        "initiatingEntity": "system", "via": "sign-in",
                        "reasonAdmin": "a counter that did not go up" });
    for kept in [false, true] {
        let act = async { on.stack.signals.credential_compromised(&facts) };
        let done = on.stack.units.run("a sign-in", act, |_| kept).await;
        drop(done);
        if units && !kept {
            assert!(ear.quiet().await.is_empty());
        }
    }
    let told = ear.next(if units { 1 } else { 2 }).await;
    for one in told {
        assert_eq!(one.kind, "credential-compromise");
        assert_eq!(one.body["credential_type"], "fido2-roaming");
        assert_eq!(one.subject["format"], "iss_sub");
    }
    on.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_sign_in_changes_of_a_credential_is_told_once() {
    for units in [false, true] {
        a_credential_at_a_sign_in(units).await;
    }
}

// ---- an application ---------------------------------------------------------

async fn an_applications_life(units: bool) {
    let on = Service::start(hears_all(units)).await;
    let ear = on.ear("ann").await;
    on.does("applications/create", application("shop")).await;
    let made = ear.one().await;
    assert_eq!(made.kind, "credential-change");
    assert_eq!(made.body["change_type"], "create");
    assert_eq!(
        made.body["credential_type"],
        "urn:iya:sts:credential-type:client-secret"
    );
    assert_eq!(made.subject, of_application("shop"));
    on.does(
        "applications/regenerate-secret",
        json!({ "application": "shop" }),
    )
    .await;
    assert_eq!(ear.one().await.body["change_type"], "update");

    let certificate = |value: &str| {
        json!({ "application": "shop", "value": value,
                "attribute": "samlEncryptionCertificate" })
    };
    on.does("applications/set", certificate(&a_certificate()))
        .await;
    let set = ear.one().await;
    assert_eq!(set.body["credential_type"], "x509", "{set:?}");
    assert_eq!(set.body["change_type"], "create");
    assert_eq!(set.body["x509_issuer"], "CN=shop,O=Example");
    assert_eq!(set.body["x509_serial"], "0a12ff");
    on.does("applications/set", certificate("")).await;
    assert_eq!(ear.one().await.body["change_type"], "revoke");

    on.does("applications/forget", json!({ "application": "shop" }))
        .await;
    let gone = ear.one().await;
    assert_eq!(gone.kind, "account-purged");
    assert_eq!(gone.subject, of_application("shop"));
    let row = on.risc_row("application:shop").await;
    assert_eq!(row["lifecycle"], "purged", "{row}");
    on.stop().await;
}

/// A key pair of a person's, issued and revoked: `certificateChanged()`, a
/// credential-change of type x509 that names the certificate and holds none.
async fn a_persons_certificate(units: bool) {
    let on = Service::start(hears_all(units)).await;
    on.person("kay").await;
    let ear = on.ear("ann").await;
    let mut body = json!({ "target": "person", "identifier": "kay",
                           "purpose": "jwt" });
    let path = |act: &str| format!("/admin-api/pki/{act}");
    let (status, made) = on.admin_act(path("issue"), body.clone()).await;
    assert_eq!(status, 200, "{made}");
    let pem = made["certificatePem"].as_str().unwrap();
    let der = sts_pki::x509::keys::pem_to_der(pem).unwrap();
    let (issuer, serial, _) =
        sts_pki::fields::certificate_identifiers(&der).unwrap();
    let told = ear.one().await;
    body["handle"] = made["kid"].clone();
    on.does("pki/revoke", body).await;
    for (told, kind) in [(told, "create"), (ear.one().await, "revoke")] {
        assert_eq!(told.kind, "credential-change");
        assert_eq!(told.body["change_type"], kind);
        assert_eq!(told.body["credential_type"], "x509");
        assert_eq!(told.body["x509_issuer"], issuer.as_str());
        assert_eq!(told.body["x509_serial"], serial.as_str());
        assert_eq!(told.body["initiating_entity"], "admin");
        assert!(!told.body.to_string().contains("BEGIN"), "{told:?}");
    }
    on.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_persons_certificate_is_told_by_its_issuer_and_serial() {
    for units in [false, true] {
        a_persons_certificate(units).await;
    }
}

fn a_certificate() -> String {
    let (private, public) = sts_crypto::pkcs7::generate_rsa(2048).unwrap();
    sts_pki::x509::issue::self_signed_cert_pem(&json!({
        "publicPem": public, "privatePem": private,
        "subject": "O=Example, CN=shop", "serial": "0a12ff",
    }))
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_applications_credentials_and_end_are_told() {
    an_applications_life(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_applications_credentials_and_end_are_told_in_units() {
    an_applications_life(true).await;
}

// ---- the scope of tokens already issued -------------------------------------

async fn a_scope_withdrawn(units: bool) {
    let on = Service::start(hears_all(units)).await;
    on.person("pat").await;
    on.person("quin").await;
    on.does("applications/create", application("shop")).await;
    let api = json!({ "identifier": "api", "kind": "oauth2-resource-server",
        "name": "api", "protocols": ["oauth2"],
        "fields": { "oauthPermissionBaseUri": "https://api.example",
                    "oauthPermission": ["go|Go"] } });
    on.does("applications/create", api).await;
    let grant = json!({ "application": "shop",
        "attribute": "oauthDelegatedPermission",
        "value": "https://api.example/go" });
    on.does("applications/add", grant.clone()).await;
    let ear = on.ear("ann").await;
    // What the entry says of the base, a token's audience says.
    let token = |jti: &str, more: Json| {
        let mut row = json!({ "client_id": "shop", "scope": "openid go",
            "audience": "https://api.example/" });
        for (name, value) in more.as_object().unwrap() {
            row[name] = value.clone();
        }
        on.issued(jti, row);
    };
    token("of-pat", json!({ "username": "pat" }));
    // The newest of a person's is the one that is told.
    token(
        "later",
        json!({ "username": "pat", "iat": 2000,
                           "scope": "openid go more" }),
    );
    token("ended", json!({ "username": "quin", "exp": 2000 }));
    token("revoked", json!({ "username": "quin", "revoked": true }));
    token("narrow", json!({ "username": "quin", "scope": "openid" }));
    token(
        "elsewhere",
        json!({ "username": "quin",
                               "audience": "https://b.example/" }),
    );
    token(
        "another",
        json!({ "username": "quin", "client_id": "other" }),
    );
    token(
        "of-shop",
        json!({ "username": "shop", "grant": "client_credentials",
                "scope": "ssf.read go" }),
    );
    on.does("applications/remove", grant).await;
    let mut told = ear.next(2).await;
    told.sort_by_key(|one| one.subject["user"].is_null());
    let scope = |one: &Heard| one.body["claims"]["scope"].clone();
    assert_eq!(told[0].kind, "token-claims-change");
    assert_eq!(scope(&told[0]), "openid more");
    assert_eq!(told[0].subject["user"]["format"], "iss_sub");
    assert_eq!(scope(&told[1]), "ssf.read");
    assert_eq!(told[1].subject, of_application("shop"));

    // A permission that is no more is every client's.
    let gone = json!({ "application": "api", "attribute": "oauthPermission",
                       "value": "go|Go" });
    on.does("applications/remove", gone).await;
    assert_eq!(ear.next(3).await.len(), 3);

    // A scope the policy would refuse now, and one it still would not.
    let scope = |value: &str| {
        json!({ "application": "shop", "value": value,
                "attribute": "oauthAllowedScope" })
    };
    on.does("applications/remove", scope("openid")).await;
    assert!(ear.quiet().await.is_empty());
    on.does("applications/remove", scope("ssf.read")).await;
    let one = ear.one().await;
    assert_eq!(one.body["claims"]["scope"], "go");
    assert_eq!(one.subject, of_application("shop"));
    on.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whoever_holds_a_token_hears_that_its_scope_was_withdrawn() {
    for units in [false, true] {
        a_scope_withdrawn(units).await;
    }
}

// ---- a person ---------------------------------------------------------------

async fn a_persons_life(units: bool) {
    let on = Service::start(hears_all(units)).await;
    let ear = on.ear("ann").await;
    let who = |name: &str| json!({ "user": name });
    let zoe = json!({ "username": "zoe", "credential": "password",
        "password": "Correct-horse-77-battery",
        "passwordConfirm": "Correct-horse-77-battery" });
    on.does("users/create", zoe).await;
    let set = ear.one().await;
    assert_eq!(set.body["credential_type"], "password", "{set:?}");
    assert_eq!(set.body["initiating_entity"], "admin");
    let zoe = set.subject["user"].clone();
    on.does(
        "users/disable",
        json!({ "user": "zoe", "riscReason": "hijacking" }),
    )
    .await;
    let shut = ear.one().await;
    assert_eq!(shut.kind, "account-disabled");
    assert_eq!(shut.body["reason"], "hijacking");
    assert_eq!(shut.subject, zoe);
    on.does("users/enable", who("zoe")).await;
    assert_eq!(ear.one().await.kind, "account-enabled");
    // The reason was of that one act.
    on.does("users/disable", who("zoe")).await;
    let shut = ear.one().await;
    assert_eq!(shut.kind, "account-disabled");
    assert_eq!(shut.body["reason"], Json::Null);
    // What changes nothing is no event.
    on.does("users/disable", who("zoe")).await;
    assert!(ear.quiet().await.is_empty());

    on.renamed("zoe", "zora");
    assert!(ear.quiet().await.is_empty());
    let row = on.risc_row("zora").await;
    assert_eq!(row["formerIdentifiers"], json!(["zoe"]), "{row}");
    assert_eq!(row["lifecycle"], "disabled", "{row}");
    on.stop().await;
}

impl Service {
    /// The entry under another name, as a door that renames one writes it.
    fn renamed(&self, from: &str, to: &str) {
        let live = &self.stack.directory;
        let base = &self.stack.registry;
        let base = base.base_dn_of(&base.default_realm());
        let dn = |name: &str| format!("uid={name},ou=users,{base}");
        let key = dn(from).to_lowercase();
        let was = live.row("default", &key).unwrap();
        let mut now = StoredEntry::clone(&was);
        now.dn = dn(to);
        now.attributes.insert("uid".into(), vec![to.into()]);
        let writes = vec![
            WriteOver {
                key,
                was: Some(was),
                mine: None,
            },
            WriteOver {
                key: now.dn.to_lowercase(),
                was: None,
                mine: Some(now),
            },
        ];
        live.write_all_over("default", None, writes).unwrap();
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn scim(
        &self,
        method: &str,
        id: &str,
        body: &Json,
    ) -> Answer {
        let path = format!("/scim/v2/Users{id}");
        self.ask(method, &path, &basic("ann"), body).await
    }

    /// `/<id>` of somebody, as SCIM finds them.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn scim_id(&self, name: &str) -> String {
        let by = format!("?filter=userName%20eq%20%22{name}%22");
        let found = self.scim("GET", &by, &json!({})).await;
        let found = found.json()["Resources"][0]["id"].clone();
        format!("/{}", found.as_str().unwrap())
    }
}

async fn a_provisioned_persons_life(units: bool) {
    let on = Service::start(hears_all(units)).await;
    let ear = on.ear("ann").await;
    let sam = json!({ "schemas": [PEOPLE], "userName": "sam",
        "name": { "givenName": "Sam", "familyName": "S" },
        "emails": [{ "value": "sam@example.com", "primary": true }] });
    let made = on.scim("POST", "", &sam).await;
    assert_eq!(made.status, 201, "{}", made.text);
    let id = format!("/{}", made.json()["id"].as_str().unwrap());
    // The address the entry was made with, and the one that was asked for.
    ear.next(1).await;
    let set = async |path: &str, value: Json| {
        let body = json!({ "schemas": [PATCH], "Operations": [
            { "op": "replace", "path": path, "value": value }] });
        let done = on.scim("PATCH", &id, &body).await;
        assert_eq!(done.status, 200, "{}", done.text);
    };
    set("active", json!(false)).await;
    assert_eq!(ear.one().await.kind, "account-disabled");
    set("active", json!(true)).await;
    assert_eq!(ear.one().await.kind, "account-enabled");
    let mail = json!([{ "value": "new@example.com", "primary": true }]);
    set("emails", mail).await;
    let moved = ear.one().await;
    assert_eq!(moved.kind, "identifier-changed");
    assert_eq!(moved.body["new-value"], "new@example.com");
    assert_eq!(moved.subject["email"], "sam@example.com");
    let gone = on.scim("DELETE", &id, &json!({})).await;
    assert_eq!(gone.status, 204, "{}", gone.text);
    assert_eq!(ear.one().await.kind, "account-purged");
    on.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_an_administrator_does_to_an_account_is_told() {
    for units in [false, true] {
        a_persons_life(units).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_provisioning_does_to_an_account_is_told() {
    for units in [false, true] {
        a_provisioned_persons_life(units).await;
    }
}

// ---- undone, and at once ----------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_act_that_was_undone_is_told_to_nobody() {
    let on = Service::start(hears_all(true)).await;
    on.person("zoe").await;
    on.does("applications/create", application("shop")).await;
    on.issued(
        "of-shop",
        json!({ "client_id": "shop", "username": "shop",
                "grant": "client_credentials", "scope": "ssf.read" }),
    );
    let ear = on.ear("ann").await;
    // What was said before, to this service's own receivers among others.
    assert!(ear.quiet().await.is_empty());
    let rows = |handle: &str| {
        let handle = on.stack.handles.handle_for(handle).unwrap();
        let rows = handle.access.dump("default").into_iter();
        rows.collect::<std::collections::HashMap<String, Json>>()
    };
    let before = (rows("ssf_streams.queued"), rows("risc.register"));
    on.stack.units.commit_through(Arc::new(Gone));
    let acts = [
        ("users/disable", json!({ "user": "zoe" })),
        ("applications/create", application("other")),
        (
            "applications/set",
            json!({ "application": "shop", "value": a_certificate(),
                    "attribute": "samlEncryptionCertificate" }),
        ),
        (
            "applications/remove",
            json!({ "application": "shop", "value": "ssf.read",
                    "attribute": "oauthAllowedScope" }),
        ),
        ("applications/forget", json!({ "application": "shop" })),
    ];
    for (act, body) in acts {
        let path = format!("/admin-api/{act}");
        let headers = [("Content-Type", "application/json")];
        let said = body.to_string();
        let done = on.send("POST", &path, &headers, &said).await;
        assert_eq!(done.status, 503, "{act}: {}", done.text);
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(rows("risc.register"), before.1);
    // One of those may have left its queue meanwhile; none joined it.
    let mut joined = rows("ssf_streams.queued");
    joined.retain(|key, _| !before.0.contains_key(key));
    assert!(joined.is_empty(), "{joined:?}");
    drop(ear);
    on.stop().await;
}

async fn acts_at_once(units: bool) {
    const PEOPLE: usize = 8;
    let on = Arc::new(Service::start(hears_all(units)).await);
    for n in 0..PEOPLE {
        on.person(&format!("person-{n}")).await;
    }
    let ear = on.ear("ann").await;
    // Each person's acts are one after another, everybody's at once.
    let acts = (0..PEOPLE).map(|n| {
        let on = on.clone();
        tokio::spawn(async move {
            for act in ["disable", "enable", "disable"] {
                let who = json!({ "user": format!("person-{n}") });
                on.does(&format!("users/{act}"), who).await;
            }
        })
    });
    for one in acts.collect::<Vec<_>>() {
        one.await.unwrap();
    }
    let told = ear.next(3 * PEOPLE).await;
    for n in 0..PEOPLE {
        let row = on.risc_row(&format!("person-{n}")).await;
        assert_eq!(row["lifecycle"], "disabled", "{row}");
        let mine: Vec<&str> = told
            .iter()
            .filter(|one| {
                let sub = one.subject["sub"].as_str().unwrap();
                row["subject"].as_str().unwrap().ends_with(sub)
            })
            .map(|one| one.kind.as_str())
            .collect();
        let shut = "account-disabled";
        assert_eq!(mine, [shut, "account-enabled", shut], "{row}");
    }
    drop(ear);
    Arc::into_inner(on).unwrap().stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn acts_at_once_are_each_told_once_and_in_their_order() {
    for units in [false, true] {
        acts_at_once(units).await;
    }
}

/// Two nodes of one cluster, on the store `STS_TEST_SSF_DATABASE_URL` names
/// (unset: this says so and passes): the node an act came to tells of it,
/// and the other, which hears of the write from the store, does not.
async fn told_by_one_node(units: bool) {
    let Some(url) = Database::Services.address() else {
        return;
    };
    let run = sts_crypto::random::random_uuid().unwrap();
    let kek = std::env::temp_dir().join(format!("sts-ssf-kek-{run}"));
    std::fs::write(&kek, "00".repeat(32)).unwrap();
    let more = |name: &str| {
        // Another test's node of the same name would hold its place.
        let node = format!("{name}-{run}");
        let mut out = hears_all(units);
        out["persistence"]["mode"] = json!("postgres");
        out["persistence"]["atomicUnits"] = json!(units);
        out["persistence"]["databaseUrl"] = json!(url);
        out["persistence"]["databaseTlsRejectUnauthorized"] = json!(false);
        out["cluster"] = json!({ "mode": "active-active", "nodeName": node });
        out["keys"] = json!({ "source": "persisted", "kekProvider": "file",
                              "kekFile": kek.to_str().unwrap() });
        out["global"] = json!({ "publicBaseUrl": "http://sts.example" });
        out
    };
    let one = Service::start(more("one")).await;
    let two = Service::start(more("two")).await;
    let ear = one.ear(&format!("ear-{run}")).await;
    let who = format!("zoe-{run}");
    one.person(&who).await;
    let there = |on: &Service| {
        let found = on.stack.directory.find_in("default", &|key, _| {
            key.starts_with(&format!("uid={who},"))
        });
        found.map(|(_, entry)| entry)
    };
    until("the other node has the entry", || there(&two).is_some()).await;
    let uuid = there(&one).unwrap().attributes["entryuuid"][0].clone();
    for (on, act) in [(&one, "disable"), (&two, "enable"), (&one, "disable")] {
        on.does(&format!("users/{act}"), json!({ "user": who }))
            .await;
        for other in [&one, &two] {
            until("both nodes have the write", || {
                let lock = there(other).unwrap();
                let lock = lock.attributes.get("pwdaccountlockedtime");
                let locked = lock.is_some_and(|v| !v.is_empty());
                locked == (act == "disable")
            })
            .await;
        }
        // Another test's people may be in the same store.
        let mut mine = ear.after(Duration::from_secs(2)).await;
        mine.retain(|one| {
            one.subject["sub"] == format!("urn:uuid:{uuid}").as_str()
        });
        assert_eq!(mine.len(), 1, "{act}: {mine:?}");
        assert_eq!(mine[0].kind, format!("account-{act}d"));
    }
    one.stop().await;
    two.stop().await;
    std::fs::remove_file(kek).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_act_at_one_of_two_nodes_is_told_once() {
    for units in [false, true] {
        told_by_one_node(units).await;
    }
}
