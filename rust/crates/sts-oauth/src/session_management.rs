// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! OpenID Connect Session Management 1.0 (`oauth-oidc/session_management.js`,
//! #121), off unless a realm turns `oauth2.sessionManagement` on: the OP
//! browser state and the cookie that carries it, `session_state` on every
//! OpenID Connect authentication response, and the OP iframe's page.
//!
//! * **The OP browser state** is the session row's `browserState`, minted
//!   with its handle (`sts_authn::cookie::mint_handle()`), so it is new at
//!   every sign-in. Nobody signed in is the EMPTY state.
//! * **The cookie is written in one place**, [`SessionStates::respond`],
//!   beside the `session_state` it was hashed into, so the two cannot drift;
//!   it is cleared, and written again for the accounts that stay, by the
//!   session core's sign-out doors through [`BrowserStateCookie`].
//! * **The iframe's page carries its script INLINE**, admitted by the
//!   SHA-256 of its exact text (#1297): one request, because a relying party
//!   may ask before a second one is answered. Both pages and both hashes are
//!   made once, from the same text, and nothing writes into them afterwards:
//!   a byte changed after hashing is a script the browser refuses.
//! * **Several accounts in one browser** (`authn.multipleAccounts`, #561):
//!   the cookie lists the state of every live session of the browser's
//!   account set, and the script served answers `unchanged` when any
//!   matches.
//!
//! What it cannot see: a session that expires, or that an administrator
//! ends, leaves the cookie, so the iframe says `unchanged` until the relying
//! party next asks; Back-Channel Logout tells it sooner.

use std::sync::{Arc, LazyLock};

use serde_json::Value as Json;
use sts_authn::ports::{Request, Response};
use sts_core::settings::Settings;

/// `COOKIE`: carries the OP browser state, readable by the page's script.
pub const COOKIE: &str = "sts_op_browser_state";

/// `IFRAME_PATH`.
pub const IFRAME_PATH: &str = "/oauth2/check_session";

/// What the path answers while the setting is off.
pub const OFF: &str = "OpenID Connect Session Management is off in this \
     realm (oauth2.sessionManagement), so there is no OP iframe.";

/// `enabled()`: whether it is on in the ambient realm.
// A hot path: every authorization response; no span.
pub fn enabled(settings: &Settings) -> bool {
    settings.value_of("oauth2.sessionManagement").as_bool()
}

/// `browserStateOf(session)`: `''` for no session, an arrival session and
/// one minted without a state.
#[tracing::instrument(level = "debug", skip_all)]
pub fn browser_state_of(session: Option<&Json>) -> String {
    session
        .filter(|s| s.get("authenticated") != Some(&Json::Bool(false)))
        .and_then(|s| s.get("browserState").and_then(Json::as_str))
        .unwrap_or_default()
        .to_string()
}

/// `browserStatesValue(states)`: each state that is not empty once, in
/// order, joined by `.`, which no base64url value holds.
#[tracing::instrument(level = "debug", skip_all)]
pub fn browser_states_value(states: &[String]) -> String {
    let mut out: Vec<&str> = Vec::new();
    for one in states {
        if !one.is_empty() && !out.contains(&one.as_str()) {
            out.push(one);
        }
    }
    out.join(".")
}

/// `cookieLine(state, secure)`: not `HttpOnly`, because the page's script
/// reads it; `SameSite=None; Secure` over TLS, since the iframe is on another
/// site's page, and `Lax` on a plain port, which cannot set `Secure`.
/// `domain` is the sign-on cookie's own attribute (#472).
#[tracing::instrument(level = "debug", skip_all)]
pub fn cookie_line(state: &str, domain: &str, https: bool) -> String {
    let site = if https {
        "; SameSite=None; Secure"
    } else {
        "; SameSite=Lax"
    };
    if state.is_empty() {
        format!("{}=; Path=/; Max-Age=0{}{}", COOKIE, domain, site)
    } else {
        format!("{}={}; Path=/{}{}", COOKIE, state, domain, site)
    }
}

/// The cookie line with this service's settings.
fn line_for(settings: &Settings, state: &str) -> String {
    let domain = settings.value_of("authn.cookieDomain");
    let domain = domain.as_str().trim();
    let attribute = if domain.is_empty() {
        String::new()
    } else {
        format!("; Domain={}", domain)
    };
    cookie_line(
        state,
        &attribute,
        settings.value_of("global.https").as_bool(),
    )
}

/// The cookie as the session core's sign-out doors write it.
pub struct BrowserStateCookie(pub Arc<Settings>);

impl sts_authn::ports::SessionManagement for BrowserStateCookie {
    fn enabled(&self) -> bool {
        enabled(&self.0)
    }

    fn write_cookie(&self, response: &mut Response, value: &str) {
        response.append_cookie(line_for(&self.0, value));
    }

    fn browser_states_value(&self, sessions: &[Json]) -> String {
        let states: Vec<String> =
            sessions.iter().map(|s| browser_state_of(Some(s))).collect();
        browser_states_value(&states)
    }
}

/// The accounts signed in on a browser, as the session core knows them.
pub trait BrowserAccounts: Send + Sync {
    /// `authn.multipleAccounts()`.
    fn multiple_accounts(&self) -> bool;
    /// `authn.accountSessionsOf(req)`.
    fn account_sessions_of(&self, request: &Request) -> Vec<Json>;
}

impl BrowserAccounts for sts_authn::Sessions {
    fn multiple_accounts(&self) -> bool {
        sts_authn::Sessions::multiple_accounts(self)
    }

    fn account_sessions_of(&self, request: &Request) -> Vec<Json> {
        sts_authn::Sessions::account_sessions_of(self, request)
    }
}

/// `session_state` for the authorization endpoint's answers.
pub struct SessionStates {
    pub settings: Arc<Settings>,
    pub accounts: Arc<dyn BrowserAccounts>,
}

impl SessionStates {
    /// `sessionStateOf(res, redirectUri)`: the value, with the browser state
    /// it was made of queued on the request for the answer to carry; `None`
    /// where none is owed — the setting off, no client, a request that is
    /// not OpenID Connect's, or a redirect URI with no web origin (a native
    /// application has no iframe to ask).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn respond(
        &self,
        request: &Request,
        session: impl FnOnce() -> Option<Json>,
        client_id: &str,
        redirect_uri: &str,
        scope: &str,
    ) -> Option<String> {
        if !enabled(&self.settings) {
            return None;
        }
        let origin = sts_registers::applications::web_origin_of(redirect_uri);
        let openid = scope.split_whitespace().any(|w| w == "openid");
        if client_id.is_empty() || origin.is_empty() || !openid {
            return None;
        }
        let session = session();
        let own = browser_state_of(session.as_ref());
        let value = match sts_crypto::krb5_prf::session_state_hash(
            client_id, &origin, &own, None,
        ) {
            Ok(v) => v,
            // No random salt: the response goes without the member rather
            // than with one a salt does not protect.
            Err(e) => {
                tracing::warn!("oauth2: no session_state was made: {e}");
                return None;
            }
        };
        // Every account signed in here, this answer's first, so that making
        // another one the browser's default changes nothing for a relying
        // party (#561).
        let cookie = if self.accounts.multiple_accounts() {
            let mut states = vec![own];
            states.extend(
                self.accounts
                    .account_sessions_of(request)
                    .iter()
                    .map(|s| browser_state_of(Some(s))),
            );
            browser_states_value(&states)
        } else {
            own
        };
        request
            .accounts
            .lock()
            .appended
            .push(line_for(&self.settings, &cookie));
        Some(value)
    }
}

/// The OP iframe as it is served: the page, and the `script-src` source
/// that admits its one script.
pub struct Iframe {
    pub page: String,
    pub script_source: String,
}

impl Iframe {
    /// `pageAround(script)` and `hashSourceOf(script)`, of one text.
    fn around(tail: &str) -> Iframe {
        let script = format!("{}\n{}", SCRIPT_HEAD, tail);
        let digest =
            sts_crypto::jws_alg::Hash::Sha256.digest(script.as_bytes());
        Iframe {
            script_source: format!(
                "'sha256-{}'",
                base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    digest
                )
            ),
            page: format!(
                "<!doctype html><html lang=\"en\"><head>\
                 <meta charset=\"utf-8\"><title>OP iframe</title></head>\
                 <body><script>{}</script></body></html>",
                script
            ),
        }
    }

    /// `iframePage(accounts)` and `scriptHashFor(accounts)`.
    // A hot path: a borrow; no span.
    pub fn of(accounts: bool) -> &'static Iframe {
        static ONE: LazyLock<Iframe> =
            LazyLock::new(|| Iframe::around(SCRIPT_TAIL));
        static LISTED: LazyLock<Iframe> =
            LazyLock::new(|| Iframe::around(ACCOUNTS_TAIL));
        if accounts {
            &LISTED
        } else {
            &ONE
        }
    }
}

// THE SCRIPT, section 3.2: Node's text byte for byte, as the browser runs
// it. A message is `client_id session_state`, cut at the LAST space; the
// origin hashed is the MESSAGE's, which binds the answer to the relying party
// that asked. The digest is Web Crypto's where it works and the script's own
// SHA-256 where it does not (#187). It holds no `</script`.

/// The script's head, shared by both scripts, up to the salt.
const SCRIPT_HEAD: &str = r#"(function () {
  "use strict";
  var NAME = "sts_op_browser_state";
  function browserState() {
    var all = String(document.cookie || "").split(";");
    for (var i = 0; i < all.length; i++) {
      var pair = all[i].replace(/^\s+/, "")
        .replace(/^__(?:Host|Secure)-/, "");
      if (pair.indexOf(NAME + "=") === 0) {
        return pair.slice(NAME.length + 1);
      }
    }
    return "";
  }
  function b64url(buffer) {
    var bytes = new Uint8Array(buffer), text = "";
    for (var i = 0; i < bytes.length; i++) {
      text += String.fromCharCode(bytes[i]);
    }
    return btoa(text).replace(/\+/g, "-").replace(/\//g, "_")
      .replace(/=+$/, "");
  }
  function utf8(text) {
    var s = unescape(encodeURIComponent(text)), out = [];
    for (var i = 0; i < s.length; i++) { out.push(s.charCodeAt(i)); }
    return out;
  }
  var K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b,
    0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01,
    0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7,
    0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152,
    0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
    0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819,
    0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08,
    0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f,
    0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2];
  function sha256(bytes) {
    var h = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
             0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    var m = bytes.slice(), bits = bytes.length * 8, w = [], i, j;
    m.push(0x80);
    while (m.length % 64 !== 56) { m.push(0); }
    for (i = 7; i >= 0; i--) {
      m.push(i > 3 ? 0 : (bits >>> (i * 8)) & 0xff);
    }
    function rotr(x, n) { return (x >>> n) | (x << (32 - n)); }
    for (j = 0; j < m.length; j += 64) {
      for (i = 0; i < 64; i++) {
        if (i < 16) {
          w[i] = (m[j + i * 4] << 24) | (m[j + i * 4 + 1] << 16) |
                 (m[j + i * 4 + 2] << 8) | m[j + i * 4 + 3];
        } else {
          var s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^
                   (w[i - 15] >>> 3);
          var s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^
                   (w[i - 2] >>> 10);
          w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
        }
      }
      var a = h[0], b = h[1], c = h[2], d = h[3],
          f = h[4], g = h[5], k = h[6], l = h[7];
      for (i = 0; i < 64; i++) {
        var t1 = (l + (rotr(f, 6) ^ rotr(f, 11) ^ rotr(f, 25)) +
                  ((f & g) ^ (~f & k)) + K[i] + w[i]) | 0;
        var t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) +
                  ((a & b) ^ (a & c) ^ (b & c))) | 0;
        l = k; k = g; g = f; f = (d + t1) | 0;
        d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      h[0] = (h[0] + a) | 0; h[1] = (h[1] + b) | 0;
      h[2] = (h[2] + c) | 0; h[3] = (h[3] + d) | 0;
      h[4] = (h[4] + f) | 0; h[5] = (h[5] + g) | 0;
      h[6] = (h[6] + k) | 0; h[7] = (h[7] + l) | 0;
    }
    var out = [];
    for (i = 0; i < 8; i++) {
      out.push((h[i] >>> 24) & 0xff, (h[i] >>> 16) & 0xff,
               (h[i] >>> 8) & 0xff, h[i] & 0xff);
    }
    return out;
  }
  window.addEventListener("message", function (e) {
    var answer = function (text) {
      if (e.source && typeof e.source.postMessage === "function") {
        e.source.postMessage(text, e.origin);
      }
    };
    if (typeof e.data !== "string") { answer("error"); return; }
    var at = e.data.lastIndexOf(" ");
    var clientId = at > 0 ? e.data.slice(0, at) : "";
    var sessionState = at > 0 ? e.data.slice(at + 1) : "";
    var dot = sessionState.lastIndexOf(".");
    if (!clientId || dot <= 0 || dot === sessionState.length - 1) {
      answer("error");
      return;
    }
    var salt = sessionState.slice(dot + 1);"#;

/// The one-state tail: `authn.multipleAccounts` off.
const SCRIPT_TAIL: &str = r#"    var input = clientId + " " + e.origin + " " + browserState() + " " +
                salt;
    var decide = function (digest) {
      answer(b64url(digest) + "." + salt === sessionState ?
             "unchanged" : "changed");
    };
    var byHand = function () { decide(sha256(utf8(input))); };
    var subtle = window.crypto && window.crypto.subtle;
    var pending = null;
    try {
      pending = subtle && typeof TextEncoder === "function" ?
        subtle.digest("SHA-256", new TextEncoder().encode(input)) : null;
    } catch (err) {
      pending = null;
    }
    if (pending && typeof pending.then === "function") {
      pending.then(decide, byHand);
    } else {
      byHand();
    }
  });
})();
"#;

/// The tail that tries each state the cookie lists (#561).
const ACCOUNTS_TAIL: &str = r#"    var states = browserState().split(".");
    var at2 = 0;
    var next = function () {
      if (at2 >= states.length) { answer("changed"); return; }
      var input = clientId + " " + e.origin + " " + states[at2++] + " " +
                  salt;
      var decide = function (digest) {
        if (b64url(digest) + "." + salt === sessionState) {
          answer("unchanged");
          return;
        }
        next();
      };
      var byHand = function () { decide(sha256(utf8(input))); };
      var subtle = window.crypto && window.crypto.subtle;
      var pending = null;
      try {
        pending = subtle && typeof TextEncoder === "function" ?
          subtle.digest("SHA-256", new TextEncoder().encode(input)) :
          null;
      } catch (err) {
        pending = null;
      }
      if (pending && typeof pending.then === "function") {
        pending.then(decide, byHand);
      } else {
        byHand();
      }
    };
    next();
  });
})();
"#;
