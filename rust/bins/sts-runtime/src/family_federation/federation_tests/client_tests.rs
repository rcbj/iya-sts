// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! This service found, registered, begun with and refreshed at a provider.

use axum::response::IntoResponse;
use sts_mgmt_api::setup::Answered;
use tokio::sync::Semaphore;

use super::*;

/// A provider that registers clients and renews its tokens.
#[derive(Default)]
pub(super) struct Provider {
    issuer: Mutex<String>,
    keys: Mutex<Json>,
    registered: Mutex<Vec<Json>>,
    /// What an address answers instead.
    broken: Mutex<HashMap<&'static str, u16>>,
    /// By the code or the refresh token it is for.
    tokens: Mutex<HashMap<String, Json>>,
    asked: Mutex<Vec<String>>,
    /// The clients deleted, and with what.
    deleted: Mutex<Vec<String>>,
    /// Told when a registration arrives, and what it then waits for.
    holds: Mutex<Option<Arc<(Semaphore, Semaphore)>>>,
    who: Mutex<Json>,
}

type At = State<Arc<Provider>>;

impl Provider {
    /// How many clients it has.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn registered(&self) -> usize {
        self.registered.lock().unwrap().len()
    }

    /// The clients deleted there, each with its token.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn deleted(&self) -> Vec<String> {
        self.deleted.lock().unwrap().clone()
    }

    /// What a code or a refresh token stands for.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn answers(&self, name: &str, tokens: Json) {
        self.tokens.lock().unwrap().insert(name.into(), tokens);
    }

    fn broken(&self, at: &str) -> Option<axum::http::StatusCode> {
        let all = self.broken.lock().unwrap();
        let status = *all.get(at)?;
        Some(axum::http::StatusCode::from_u16(status).unwrap())
    }
}

async fn configuration(State(op): At) -> Body<Json> {
    let issuer = op.issuer.lock().unwrap().clone();
    let at = |path: &str| format!("{issuer}{path}");
    Body(json!({
        "issuer": issuer,
        "authorization_endpoint": at("/authorize"),
        "jwks_uri": at("/jwks"),
        "token_endpoint": at("/token"),
        "userinfo_endpoint": at("/userinfo"),
        "registration_endpoint": at("/register"),
    }))
}

async fn register(
    State(op): At,
    Body(asked): Body<Json>,
) -> axum::response::Response {
    if let Some(status) = op.broken("/register") {
        return status.into_response();
    }
    let holds = op.holds.lock().unwrap().clone();
    if let Some(gate) = holds {
        gate.0.add_permits(1);
        gate.1.acquire().await.unwrap().forget();
    }
    // Long enough that another request for the same client comes meanwhile.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let mut all = op.registered.lock().unwrap();
    all.push(asked);
    let n = all.len();
    let issuer = op.issuer.lock().unwrap().clone();
    let said = json!({
        "client_id": format!("c-{n}"),
        "client_secret": format!("secret-{n}"),
        "registration_client_uri": format!("{issuer}/register/c-{n}"),
        "registration_access_token": format!("manage-{n}") });
    (axum::http::StatusCode::CREATED, Body(said)).into_response()
}

async fn unregister(
    State(op): At,
    axum::extract::Path(id): axum::extract::Path<String>,
    headers: HeaderMap,
) -> axum::http::StatusCode {
    let by = headers.get("authorization").map(|v| v.to_str().unwrap());
    let said = format!("{id} {}", by.unwrap_or(""));
    op.deleted.lock().unwrap().push(said);
    axum::http::StatusCode::NO_CONTENT
}

async fn renewed(
    State(op): At,
    headers: HeaderMap,
    form: String,
) -> axum::response::Response {
    let by = headers.get("authorization").map(|v| v.to_str().unwrap());
    op.asked
        .lock()
        .unwrap()
        .push(format!("{} {form}", by.unwrap_or("")));
    if let Some(status) = op.broken("/token") {
        return status.into_response();
    }
    let sent: HashMap<String, String> =
        url::form_urlencoded::parse(form.as_bytes())
            .into_owned()
            .collect();
    let named = sent.get("code").or(sent.get("refresh_token")).unwrap();
    let all = op.tokens.lock().unwrap();
    all.get(named).map_or_else(
        || axum::http::StatusCode::BAD_REQUEST.into_response(),
        |tokens| Body(tokens.clone()).into_response(),
    )
}

impl Run {
    /// A stack whose partner is a provider of this kind.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn beside(
        units: bool,
        more: Json,
    ) -> (Run, Arc<Provider>) {
        let mut run = Run::start(units, more).await;
        let op = Arc::new(Provider::default());
        *op.keys.lock().unwrap() = run.partner.keys.lock().unwrap().clone();
        let keys = |State(op): At| async move {
            Body(op.keys.lock().unwrap().clone())
        };
        let who =
            |State(op): At| async move { Body(op.who.lock().unwrap().clone()) };
        let theirs = axum::Router::new()
            .route("/.well-known/openid-configuration", get(configuration))
            .route("/register", post(register))
            .route("/register/{id}", axum::routing::delete(unregister))
            .route("/token", post(renewed))
            .route("/jwks", get(keys))
            .route("/userinfo", get(who))
            .with_state(op.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        run.peer = format!("http://{}", listener.local_addr().unwrap());
        op.issuer.lock().unwrap().clone_from(&run.peer);
        run.serving.push(tokio::spawn(async move {
            axum::serve(listener, theirs).await.unwrap();
        }));
        (run, op)
    }

    fn sets(&self, field: &str, value: &str) -> Answered {
        let body = json!({ "id": FED, "field": field, "value": value });
        self.acts("default", "set", body)
    }
}

async fn registers_once(units: bool) {
    let (run, op) = Run::beside(units, json!({})).await;
    run.relationship(
        "default",
        json!({ "fedDiscovery": "TRUE", "fedRegister": "TRUE",
                "fedClientId": "", "fedClientSecret": "" }),
    );
    // One that fails is no reason not to try again.
    op.broken.lock().unwrap().insert("/register", 500);
    let to = format!("/federation/login/{FED}");
    let no = Browser::default().ask(&run, "GET", &to).await;
    assert_eq!(no.status, 502, "{}", no.text);
    assert_eq!(no.location(), "");
    assert_eq!(run.noted("fedClientId"), "");
    op.broken.lock().unwrap().clear();

    let (mut a, mut b) = (Browser::default(), Browser::default());
    let (one, two) = tokio::join!(run.begun(&mut a, ""), run.begun(&mut b, ""));
    assert_eq!(
        (&one["client_id"], &two["client_id"]),
        (&"c-1".into(), &"c-1".into())
    );
    let said = op.registered.lock().unwrap().clone();
    assert_eq!(said.len(), 1);
    assert_eq!(
        said[0]["redirect_uris"],
        json!([format!("http://sts.example/federation/acs/{FED}")])
    );
    assert_eq!(run.noted("fedRegisteredIssuer"), run.peer);

    // The client is the one the code is redeemed as.
    let token = run.id_token(&one, &json!({ "aud": "c-1" })).await;
    op.tokens
        .lock()
        .unwrap()
        .insert("c".into(), json!({ "id_token": token }));
    let done = a.ask(&run, "GET", &run.back("", &one, "c")).await;
    assert_eq!(done.status, 303, "{}", done.text);
    use base64::Engine as _;
    let basic =
        base64::engine::general_purpose::STANDARD.encode("c-1:secret-1");
    let asked = op.asked.lock().unwrap().last().unwrap().clone();
    assert!(asked.starts_with(&format!("Basic {basic} ")), "{asked}");

    // Another way to authenticate is another registration, and an
    // administrator's is one whatever is held.
    let set = run.sets("fedTokenAuth", "client_secret_post");
    assert_eq!(set.status, 200, "{}", set.body);
    let sent = run.begun(&mut Browser::default(), "").await;
    assert_eq!(sent["client_id"], "c-2");
    let sent = run.begun(&mut Browser::default(), "").await;
    assert_eq!(sent["client_id"], "c-2");
    let made = run.acts("default", "register-partner", json!({ "id": FED }));
    assert_eq!(made.status, 200, "{}", made.body);
    assert_eq!(made.body["clientId"], "c-3");
    let said = run.acts("default", "check-partner", json!({ "id": FED }));
    assert_eq!(said.status, 200, "{}", said.body);
    assert_eq!(said.body["issuer"], run.peer.as_str());
    assert!(said.body["readable"].as_i64().unwrap() > 0);
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_is_registered_once_however_many_ask() {
    registers_once(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_is_registered_once_however_many_ask_in_units() {
    registers_once(true).await;
}

/// The relationship says something else by the time the partner answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_nobody_wants_any_more_is_deleted_at_the_partner() {
    for units in [false, true] {
        let (run, op) = Run::beside(units, json!({})).await;
        run.relationship(
            "default",
            json!({ "fedDiscovery": "TRUE", "fedRegister": "TRUE",
                    "fedClientId": "", "fedClientSecret": "" }),
        );
        let gate = Arc::new((Semaphore::new(0), Semaphore::new(0)));
        *op.holds.lock().unwrap() = Some(gate.clone());
        let (mut one, to) =
            (Browser::default(), format!("/federation/login/{FED}"));
        let changes = async {
            gate.0.acquire().await.unwrap().forget();
            let set = run.sets("fedClientId", "by-hand");
            assert_eq!(set.status, 200, "{}", set.body);
            gate.1.add_permits(1);
        };
        let (no, ()) = tokio::join!(one.ask(&run, "GET", &to), changes);
        assert_eq!(no.status, 502, "{}", no.text);
        assert_eq!(op.registered(), 1);
        assert_eq!(run.noted("fedClientId"), "by-hand");
        assert_eq!(run.noted("fedRegisteredIssuer"), "");
        assert_eq!(op.deleted(), ["c-1 Bearer manage-1"]);
        run.stop().await;
    }
}

static DUE: AtomicUsize = AtomicUsize::new(1);

impl Run {
    /// The partners' refresh tokens that are held, made due where asked.
    fn held(&self, due: bool) -> Vec<Json> {
        let rows = self
            .stack
            .handles
            .handle_for("federation_sp.partnerRefresh");
        let rows = &rows.unwrap().access;
        let mut out = Vec::new();
        for (key, mut row) in rows.dump("default") {
            if due {
                // A refresh is claimed as of when it was due.
                row["due"] = json!(DUE.fetch_add(1, Ordering::SeqCst));
                rows.restore("default", &key, row.clone());
            }
            out.push(row);
        }
        out
    }
}

async fn refreshes(units: bool) {
    let (run, op) = Run::beside(units, json!({})).await;
    run.relationship(
        "default",
        json!({ "fedRefreshTokens": "TRUE",
                "fedUserinfoUrl": format!("{}/userinfo", run.peer) }),
    );
    *op.who.lock().unwrap() = json!({ "sub": "s-1" });
    let answers = |name: &str, all: Json| {
        op.tokens.lock().unwrap().insert(name.into(), all);
    };
    let job = "federation.partner-refresh";
    let signs_in = async || {
        let mut browser = Browser::default();
        let sent = run.begun(&mut browser, "").await;
        let token = run.id_token(&sent, &json!({})).await;
        answers(
            "c",
            json!({ "id_token": token, "access_token": "a",
                    "refresh_token": "r-1", "expires_in": 600 }),
        );
        let done = browser.ask(&run, "GET", &run.back("", &sent, "c")).await;
        assert_eq!(done.status, 303, "{}", done.text);
        (
            sent,
            run.held(false)[0]["sessionId"]
                .as_str()
                .unwrap()
                .to_string(),
        )
    };
    let sessions = run.stack.signin.sessions.clone();
    let lives = |id: &str| {
        let one = run.stack.registry.get("default").unwrap();
        sts_core::realm::run_sync(one, || sessions.session_by_id(id)).is_some()
    };

    let (sent, id) = signs_in().await;
    // It is not due.
    assert_eq!(run.works(job).await["refreshed"], 0);
    let named = async |more: Json| {
        let token = run.id_token(&sent, &more).await;
        json!({ "id_token": token, "access_token": "a",
                "refresh_token": "r-2", "expires_in": 600 })
    };
    answers("r-1", named(json!({})).await);
    let asked = op.asked.lock().unwrap().len();
    run.held(true);
    let (one, two) = tokio::join!(run.works(job), run.works(job));
    let both =
        one["refreshed"].as_i64().unwrap() + two["refreshed"].as_i64().unwrap();
    assert_eq!(both, 1, "{one} {two}");
    assert_eq!(op.asked.lock().unwrap().len(), asked + 1);
    let row = &run.held(false)[0];
    assert_eq!(
        (&row["token"], &row["refreshes"]),
        (&json!("r-2"), &json!(1))
    );
    assert!(lives(&id));

    // A partner that is not there now is asked again; one that says no, or
    // names somebody else, ends the session.
    op.broken.lock().unwrap().insert("/token", 503);
    run.held(true);
    assert_eq!(run.works(job).await["retried"], 1);
    assert!(lives(&id));
    op.broken.lock().unwrap().clear();
    run.held(true);
    assert_eq!(run.works(job).await["ended"], 1);
    assert!(!lives(&id));
    assert!(run.held(false).is_empty());

    for (more, who) in [
        (json!({ "sub": "s-2" }), "s-1"),
        (json!({ "aud": "another" }), "s-1"),
        (json!({ "exp": 1000 }), "s-1"),
        (json!({}), "s-2"),
    ] {
        *op.who.lock().unwrap() = json!({ "sub": "s-1" });
        let (_, id) = signs_in().await;
        *op.who.lock().unwrap() = json!({ "sub": who });
        answers("r-1", named(more.clone()).await);
        run.held(true);
        assert_eq!(run.works(job).await["ended"], 1, "{more} {who}");
        assert!(!lives(&id), "{more} {who}");
    }

    // Nothing is asked for a session that has ended, or a relationship that
    // no longer does this.
    *op.who.lock().unwrap() = json!({ "sub": "s-1" });
    let (_, id) = signs_in().await;
    run.relationship("default", json!({}));
    let asked = op.asked.lock().unwrap().len();
    run.held(true);
    assert_eq!(run.works(job).await["dropped"], 1);
    assert_eq!(op.asked.lock().unwrap().len(), asked);
    assert!(lives(&id));
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_lasts_while_the_partner_vouches_for_it() {
    refreshes(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_lasts_while_the_partner_vouches_for_it_in_units() {
    refreshes(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_identifier_leads_to_a_provider_within_the_partner() {
    let skip = json!({ "federation": { "outboundSkipTlsVerification": true } });
    let (run, _op) = Run::beside(false, skip).await;
    let named = Arc::new(Mutex::new(run.peer.clone()));
    let said = named.clone();
    let finger = move |axum::extract::Query(asked): axum::extract::Query<
        HashMap<String, String>,
    >| async move {
        assert!(asked["resource"].starts_with("acct:ann@"));
        let rel = "http://openid.net/specs/connect/1.0/issuer";
        assert_eq!(asked["rel"], rel);
        Body(json!({ "links": [
            { "rel": "other", "href": "https://no.example" },
            { "rel": rel, "href": *said.lock().unwrap() },
        ] }))
    };
    let hosts =
        axum::Router::new().route("/.well-known/webfinger", get(finger));
    let (port, serving) = key_tests::over_tls(hosts).await;
    let page = format!("/federation/webfinger/{FED}");
    let mut browser = Browser::default();
    let no = browser.ask(&run, "GET", &page).await;
    assert_eq!(no.status, 403, "{}", no.text);
    run.relationship(
        "default",
        json!({ "fedDiscovery": "TRUE", "fedWebFinger": "TRUE" }),
    );
    let ask = browser.ask(&run, "GET", &page).await;
    assert_eq!(ask.status, 200);
    assert!(ask.text.contains("step&quot;:&quot;ask"), "{}", ask.text);
    let bad = browser.send(&run, "POST", &page, "resource=a%20b").await;
    assert_eq!(bad.status, 400);
    let who = format!("resource=ann%40127.0.0.1%3A{port}");
    let found = browser.send(&run, "POST", &page, &who).await;
    assert_eq!(found.status, 200, "{}", found.text);
    let handle = found.text.split("?found=").nth(1).unwrap();
    let handle: String = handle
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || "-_".contains(*c))
        .collect();
    let to = format!("/federation/login/{FED}?found={handle}");
    let went = browser.ask(&run, "GET", &to).await;
    assert_eq!(went.status, 302, "{}", went.text);
    assert!(went.location().starts_with(&run.peer));

    let evil = format!("{}.evil.example", run.peer);
    named.lock().unwrap().clone_from(&evil);
    let no = browser.send(&run, "POST", &page, &who).await;
    assert_eq!(no.status, 403, "{}", no.text);
    assert!(!no.text.contains("?found="));
    serving.abort();
    run.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partner_starts_a_sign_in_here_where_it_may() {
    let run = Run::start(false, json!({})).await;
    let at = format!("/federation/initiate-login/{FED}?login_hint=ann");
    let from = |iss: &str, more: &str| format!("{at}&iss={iss}{more}");
    let mut browser = Browser::default();
    let no = browser.ask(&run, "GET", &from(&run.peer, "")).await;
    assert_eq!(no.status, 403, "{}", no.text);
    run.relationship("default", json!({ "fedInitiateLogin": "TRUE" }));
    for iss in ["", "https://evil.example"] {
        let no = browser.ask(&run, "GET", &from(iss, "")).await;
        assert_eq!(no.status, 400, "{}", no.text);
        assert_eq!(no.location(), "");
    }
    for (target, ends) in [
        ("http%3A%2F%2Fsts.example%2Fportal%3Fa", "/portal?a"),
        ("https%3A%2F%2Fevil.example%2Fportal%3Fa", ""),
    ] {
        let more = format!("&target_link_uri={target}");
        let mut browser = Browser::default();
        let went = browser.ask(&run, "GET", &from(&run.peer, &more)).await;
        assert_eq!(went.status, 302, "{}", went.text);
        let to = url::Url::parse(went.location()).unwrap();
        let sent = Sent(to.query_pairs().into_owned().collect());
        assert_eq!(sent["login_hint"], "ann");
        let token = run.id_token(&sent, &json!({})).await;
        run.code("c", json!({ "id_token": token }));
        let done = browser.ask(&run, "GET", &run.back("", &sent, "c")).await;
        assert!(done.session().is_some(), "{} {}", done.status, done.text);
        assert!(done.location().contains(ends), "{}", done.location());
        assert!(!done.location().contains("evil"), "{}", done.location());
    }
    run.stop().await;
}
