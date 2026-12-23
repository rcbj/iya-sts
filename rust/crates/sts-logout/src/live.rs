// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHO IS SIGNED IN (`logout.ts`'s `liveSessions()`): one row per live
//! sign-on session, Kerberos ticket-granting ticket, GNAP grant and bound
//! directory connection, newest first, and the rule by which each kind
//! ends (`SESSION_EXPIRY_RULES`). `/admin/sessions` and `GET
//! /admin-api/sessions` are drawn from it, and a row's `key` and `id` are
//! what `terminate()` takes.

use serde_json::{json, Map, Value};

use crate::js::{
    self, concat, num, number_or_zero, object_of, or_empty, text, truthy,
    Object,
};
use crate::logout::Logout;

/// `durationWords(ms)`.
fn duration_words(ms: f64) -> String {
    // `Math.round()`: halves go up.
    let seconds = (ms / 1000.0 + 0.5).floor();
    let spelt = |n: f64, one: &str, many: &str| {
        if n == 1.0 {
            one.to_string()
        } else {
            format!("{} {many}", text(&num(n)))
        }
    };
    if seconds % 3600.0 == 0.0 {
        return spelt(seconds / 3600.0, "an hour", "hours");
    }
    if seconds % 60.0 == 0.0 {
        return spelt(seconds / 60.0, "a minute", "minutes");
    }
    format!("{} seconds", text(&num(seconds)))
}

const KRB5_RULE: &str = "The endtime the KDC sealed into the ticket. Nothing \
    here can move it or take it back — a TGT is valid because it decrypts and \
    its endtime has not passed, and short lifetimes ARE Kerberos's revocation \
    model.";
const LDAP_RULE: &str = "None. A Bind sets the authorization state of a \
    CONNECTION (RFC 4511 section 4.2), so it lasts until the next Bind, an \
    Unbind, or the socket closing. There is no expiry to count down to.";
const GNAP_RULE: &str = "None of its own. An approved grant lasts until its \
    client instance revokes it (RFC 9635 section 5.4), an administrator does, \
    or a sign-out of everything — or of the session it was approved on — ends \
    it; its access tokens expire on their own and are renewed through it. \
    Ending it revokes every token it issued.";

/// What one of a session's own maps of relying parties adds to `carries`.
fn riding(session: &Object, member: &str, one: &str, many: &str) -> String {
    match object_of(session.get(member)).len() {
        0 => String::new(),
        1 => format!("1 {one}"),
        n => format!("{n} {many}"),
    }
}

fn listed(value: Option<&Value>) -> Value {
    match value {
        Some(Value::Array(list)) => json!(list),
        _ => json!([]),
    }
}

impl Logout {
    fn idle_clause(&self) -> String {
        let idle = self.deps.authn.session_idle_timeout_ms();
        if idle == 0.0 {
            return String::new();
        }
        format!(
            " It also ends after {} unused (authn.sessionIdleTimeoutS), \
             whichever comes first.",
            duration_words(idle)
        )
    }

    fn session_rule(&self) -> String {
        let authn = &self.deps.authn;
        let idles = authn.session_idle_timeout_ms() != 0.0;
        let life = duration_words(authn.session_lifetime_ms());
        let start = format!(
            "Absolute, fixed when the session was created — {life} after the \
             sign-in (authn.sessionLifetimeS) — and NOT extended by use"
        );
        if idles {
            return format!("{start}.{}", self.idle_clause());
        }
        format!(
            "{start}: this service has no idle timeout configured, so a \
             session somebody is using ends at the same instant as one \
             nobody has touched."
        )
    }

    fn relying_party_rule(&self) -> String {
        format!(
            "Renewed, not extended. When its ID Token and access token run \
             out the console or portal renews them with the refresh token \
             grant on the next request, inside this same session, for at \
             most the refresh token's lifetime from the sign-in \
             (oauth2.refreshTokenTtlS). Ending the sign-on session it was \
             derived from ends it; that session merely running out does \
             not.{}",
            self.idle_clause()
        )
    }

    fn api_rule(&self) -> String {
        let life = duration_words(self.deps.authn.session_lifetime_ms());
        format!(
            "Extended by use. These surfaces authenticate on every request, \
             so the session is touched each time and expires {life} after \
             the last call rather than {life} after the first \
             (authn.sessionLifetimeS).{} Ending it revokes NOTHING: the \
             token, password or certificate behind it is accepted without \
             consulting any register, so the next call authenticates again \
             and the row comes back.",
            self.idle_clause()
        )
    }

    /// `SESSION_EXPIRY_RULES`, as the settings have them now.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn session_expiry_rules(&self) -> Value {
        json!({ "session": self.session_rule(),
                "relyingParty": self.relying_party_rule(),
                "krb5": KRB5_RULE, "ldap": LDAP_RULE, "gnap": GNAP_RULE,
                "api": self.api_rule() })
    }

    /// `liveSessions()`: `Err` where the sessions could not be read, which
    /// is never answered as nobody being signed in.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn live_sessions(&self) -> Result<Vec<Value>, String> {
        let now = self.deps.host.now_ms();
        let Some(matched) = self.deps.authn.sessions_matching() else {
            return Err("the sessions could not be read".into());
        };
        let mut out = Vec::new();
        for session in &matched {
            // An arrival is nobody being signed in.
            if session.get("chosen") == Some(&Value::Bool(false)) {
                continue;
            }
            let expires = session.get("expires");
            if (truthy(expires) && js::number(expires) <= now)
                || self.deps.authn.session_ended(session, now)
            {
                continue;
            }
            out.push(self.session_live_row(session)?);
        }
        self.tickets(&mut out)?;
        self.held_grants(&mut out);
        self.connections(&mut out);
        let started = |row: &Value| js::number_or_zero(row.get("startedAt"));
        out.sort_by(|a, b| {
            started(b)
                .partial_cmp(&started(a))
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        Ok(out)
    }

    fn session_live_row(&self, session: &Value) -> Result<Value, String> {
        let authn = &self.deps.authn;
        let view = authn.session_view(session);
        let of = |key: &str| or_empty(view.get(key));
        let held = object_of(Some(session));
        let rides: Vec<String> = [
            ("oidcClients", "OIDC relying party", "OIDC relying parties"),
            ("wsfedRealms", "WS-Federation realm", "WS-Federation realms"),
            (
                "saml2ServiceProviders",
                "SAML 2.0 service provider",
                "SAML 2.0 service providers",
            ),
        ]
        .iter()
        .map(|(member, one, many)| riding(&held, member, one, many))
        .filter(|one| !one.is_empty())
        .collect();
        let surface = of("relyingPartySurface");
        let through = of("startedThrough");
        let calls_api = truthy(session.get("credentialKey"));
        let kind = if !surface.is_empty() {
            let label = of("relyingPartyLabel");
            let label = if label.is_empty() { &surface } else { &label };
            format!("{label} session")
        } else if calls_api {
            let label = if through.is_empty() { "API" } else { &through };
            format!("{label} session")
        } else {
            "Browser sign-on session".to_string()
        };
        let empty = Value::Null;
        let key = self.deps.stats.holder_key_of(
            &json!(of("username")),
            view.get("sub").unwrap_or(&empty),
        );
        let started_at = authn.session_started_at(session);
        let renews = !surface.is_empty()
            && truthy(session.pointer("/rpTokens/refreshToken"));
        let rule = if calls_api {
            self.api_rule()
        } else if renews {
            self.relying_party_rule()
        } else {
            self.session_rule()
        };
        let bound = authn.device_binding_of(session);
        let id = concat(view.get("id"));
        let protocol = if through.is_empty() {
            "OAuth 2.0 / OIDC".to_string()
        } else {
            through
        };
        let expires = number_or_zero(view.get("expires"));
        Ok(json!({
            "id": format!("session:{id}"), "family": "session", "kind": kind,
            "derivedFrom": of("derivedFrom"),
            "rpClientId": of("relyingPartyClientId"), "key": key,
            "username": of("username"), "sub": of("sub"),
            "protocol": protocol, "handle": id, "sessionId": id,
            "startedAt": num(started_at), "expiresAt": num(expires),
            "expiryRule": rule, "amr": listed(view.get("methods")),
            "acr": of("assuranceLevel"), "deviceBound": bound,
            "carries": rides,
            "detail": Logout::session_detail(&view, calls_api, &rides)?,
            "authenticated":
                view.get("authenticated") != Some(&Value::Bool(false)),
            "accountSet": of("accountSetId"), "terminable": true, "why": ""
        }))
    }

    fn session_detail(
        view: &Value,
        calls_api: bool,
        rides: &[String],
    ) -> Result<String, String> {
        let of = |key: &str| or_empty(view.get(key));
        let surface = of("relyingPartySurface");
        if !surface.is_empty() {
            let client = of("relyingPartyClientId");
            let client = if client.is_empty() { surface } else { client };
            let from = of("derivedFrom");
            let from = if from.is_empty() {
                ", with no sign-on session behind it".to_string()
            } else {
                format!(", derived from sign-on session {from}")
            };
            let renewals = view.get("relyingPartyRenewals");
            let renewed = if truthy(renewals) {
                let at = number_or_zero(view.get("relyingPartyRenewedAt"));
                format!(
                    "; tokens renewed {} time(s), last at {}",
                    concat(renewals),
                    js::iso(at)?
                )
            } else {
                String::new()
            };
            return Ok(format!("held by {client}{from}{renewed}"));
        }
        if calls_api {
            let calls = Some(view.get("apiCalls"))
                .filter(|v| truthy(*v))
                .map_or_else(|| "1".to_string(), concat);
            let seen = number_or_zero(view.get("lastSeenAt"));
            let at = if seen == 0.0 {
                number_or_zero(view.get("expires"))
            } else {
                seen
            };
            return Ok(format!("{calls} call(s), last at {}", js::iso(at)?));
        }
        Ok(if rides.is_empty() {
            "nothing is signed into on it yet".to_string()
        } else {
            format!("carries {}", rides.join(", "))
        })
    }

    fn tickets(&self, out: &mut Vec<Value>) -> Result<(), String> {
        let (krb5, stats) = (&self.deps.krb5, &self.deps.stats);
        let realm = krb5.realm();
        let on =
            truthy(Some(&self.deps.host.setting("logout.kerberosSignOut")));
        for record in stats.issued_artifacts_of_kind("Kerberos TGT") {
            if record["kind"] != json!("Kerberos TGT")
                || record["state"] != json!("valid")
            {
                continue;
            }
            let client = or_empty(record.get("subject"));
            let key = stats.identity_key_of(&client);
            let already =
                krb5.signed_out_at(std::slice::from_ref(&key), &realm);
            let issued = number_or_zero(record.get("issuedAt"));
            let instant = js::parse_iso(&already);
            let refused = if truthy(Some(&already))
                && issued != 0.0
                && issued < instant
            {
                format!(
                    "; the principal was signed out at {}, so this ticket is \
                     already refused at the KDC",
                    js::iso(instant)?
                )
            } else {
                String::new()
            };
            let of = or_empty(record.get("realm"));
            let of = if of.is_empty() { &realm } else { &of };
            let etype = or_empty(record.get("etype"));
            let etype = if etype.is_empty() {
                etype
            } else {
                format!(", {etype}")
            };
            let handle = format!("{key}@{realm}");
            let why = if on {
                format!(
                    "Ending this stamps a sign-out instant on {handle} — \
                     every ticket-granting ticket authenticated before now \
                     is then refused KDC_ERR_TGT_REVOKED, not just this one, \
                     because Kerberos has no per-ticket revocation. A \
                     service ticket already in a cache goes on working: \
                     accepting one never contacts this KDC."
                )
            } else {
                "logout.kerberosSignOut is off, so this service leaves the \
                 KDC alone and a ticket already issued goes on working. Turn \
                 it on to have older tickets refused."
                    .to_string()
            };
            out.push(json!({
                "id": format!("krb5:{handle}"), "family": "krb5",
                "kind": "Kerberos ticket-granting ticket", "key": key,
                "username": client, "sub": "", "protocol": "Kerberos v5",
                "handle": handle, "sessionId": "", "startedAt": num(issued),
                "expiresAt": num(number_or_zero(record.get("expiresAtMs"))),
                "expiryRule": KRB5_RULE, "amr": [], "acr": "", "carries": [],
                "detail": format!("issued by this KDC for {of}{etype}{refused}"),
                "authenticated": true, "accountSet": "", "terminable": on,
                "why": why }));
        }
        Ok(())
    }

    fn held_grants(&self, out: &mut Vec<Value>) {
        let gnap = &self.deps.gnap;
        for grant in gnap.live_held_grants() {
            let owner = |key: &str| or_empty(grant["ro"].get(key));
            let username = owner("username");
            let live = gnap.live_tokens_of(&grant).len();
            let id = concat(grant.get("id"));
            let client = or_empty(grant["client"].get("identifier"));
            let client = if client.is_empty() { "?" } else { &client };
            let derived = if truthy(grant.get("derivedFrom")) {
                ", derived by a resource server"
            } else {
                ""
            };
            let made = number_or_zero(grant.get("createdAt")) * 1000.0;
            out.push(json!({
                "id": format!("gnap:{id}"), "family": "gnap",
                "kind": "GNAP grant", "key": gnap.holder_key_of(&grant),
                "username": username, "sub": "", "protocol": "GNAP",
                "handle": id, "sessionId": owner("sessionId"),
                "startedAt": num(made), "expiresAt": 0,
                "expiryRule": GNAP_RULE, "amr": listed(grant["ro"].get("amr")),
                "acr": owner("acr"),
                "carries": [format!("{live} live access token(s)")],
                "detail": format!("approved to {client} ({}){derived}",
                                  concat(grant.get("state"))),
                "authenticated": true, "accountSet": "", "terminable": true,
                "why": "Ending this revokes every access token the grant \
                        issued and finalizes it, as the client's own \
                        revocation does (RFC 9635 section 5.4); CAEP \
                        session-revoked names the grant." }));
        }
    }

    fn connections(&self, out: &mut Vec<Value>) {
        let on = truthy(Some(&self.deps.host.setting("logout.ldapDisconnect")));
        for c in self.deps.ldap.bound_connections() {
            let key = or_empty(c.get("key"));
            // An anonymous bind is not somebody's session.
            if key.is_empty() {
                continue;
            }
            let dn = or_empty(c.get("dn"));
            let secure = truthy(c.get("secure"));
            let remote = if truthy(c.get("remote")) {
                let named = or_empty(c.get("nodeName"));
                let node = match named.is_empty() {
                    true => concat(c.get("node")),
                    false => named,
                };
                format!(
                    " on node {node} (as it last published; ending it \
                     instructs that node)"
                )
            } else {
                String::new()
            };
            let why = if on {
                "Ending this closes the socket, which is the only sign-out \
                 LDAP has. What the client sees is its connection dropping \
                 mid-conversation: an unsolicited notice of disconnection \
                 (RFC 4511 section 4.4.1) would be the polite form and \
                 node-ldapjs has no way to send one."
            } else {
                "logout.ldapDisconnect is off, so this service leaves \
                 directory connections alone. Turn it on to have them closed."
            };
            let id = concat(c.get("id"));
            let bound = if dn.is_empty() { "(no DN)" } else { &dn };
            let port = concat(c.get("port"));
            let socket = if secure { "LDAPS" } else { "plain" };
            out.push(json!({
                "id": format!("ldap:{id}"), "family": "ldap",
                "kind": "Directory connection", "key": key,
                "username": if dn.is_empty() { &key } else { &dn },
                "sub": "",
                "protocol": if secure { "LDAPS" } else { "LDAP" },
                "handle": id, "sessionId": "",
                "startedAt": num(number_or_zero(c.get("boundAt"))),
                "expiresAt": 0, "expiryRule": LDAP_RULE, "amr": [],
                "acr": "", "carries": [],
                "detail": format!("bound as {bound} on {socket} {port}{remote}"),
                "authenticated": true, "accountSet": "", "terminable": on,
                "why": why }));
        }
    }
}

/// Every protocol the rows came through, once each, sorted: what the
/// protocol filter offers (`sessionProtocolsIn()`).
// A hot path (once per answer over every row), so it carries no span.
pub fn protocols_in(rows: &[Value]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for row in rows {
        let one = or_empty(row.get("protocol"));
        if !one.is_empty() && !out.contains(&one) {
            out.push(one);
        }
    }
    out.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
    out
}

/// How many rows of each family.
// A hot path (once per answer over every row), so it carries no span.
pub fn by_kind(rows: &[Value]) -> Map<String, Value> {
    let mut out = Map::new();
    for row in rows {
        let family = or_empty(row.get("family"));
        let n = out.get(&family).and_then(Value::as_u64).unwrap_or(0);
        out.insert(family, json!(n + 1));
    }
    out
}
