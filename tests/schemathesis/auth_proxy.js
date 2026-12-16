// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
// File: auth_proxy.js
// ===========================================================================
// THE SCHEMATHESIS AUTH ADAPTER (#1299): a forward proxy that attaches this
// service's product-mode authentication to every request Schemathesis makes.
//
// Schemathesis points at this proxy (`--url http://127.0.0.1:<port>`); the
// proxy forwards each request to the real service at STS_SCHEMA_SERVICE_BASE,
// under the realm prefix STS_SCHEMA_REALM_PREFIX, and, for a gated surface,
// adds a DPoP-bound access token and a freshly signed DPoP proof whose htu is
// the real forwarded URL — then retries once on a use_dpop_nonce challenge and
// once on an expired token. It reuses this repository's own sign-in helpers
// (portal_signin, console_signin, report_signin), so there is no second DPoP
// implementation and PAR/JARM/consent are handled where they already are. The
// tlsfuzzer-adapter analogue: the unmodified fuzzer, a thing it cannot be told
// answered beside it.
//
// It does NOT forward a fuzzed Authorization or DPoP header — the proxy owns
// those — but it passes every other header, the method, the path, the query
// and the body through unchanged, which is what keeps the fuzzing faithful.
//
// Configuration is entirely by environment, set by schemathesis_kit.js:
//   STS_SCHEMA_PROXY_PORT    the port to listen on (127.0.0.1 only)
//   STS_SCHEMA_SERVICE_BASE  e.g. https://sts:8081
//   STS_SCHEMA_REALM_PREFIX  e.g. /realm/fuzz-9700  ("" for the default realm)
//   STS_SCHEMA_SURFACE       account-api|authn-api|admin-api|report-api|
//                            protocol
//   STS_SCHEMA_AUTH          none|authn|dpop-portal|dpop-console|dpop-report|
//                            per-op
//   STS_SCHEMA_USER          the fuzz person (or admin) to sign in as
//   STS_SCHEMA_PASSWORD      that person's password
//
// and, for the remote PEP's surfaces (tests/protocol/schemathesis_pep.js),
// where STS_SCHEMA_SERVICE_BASE is the PEP container's listener (or the
// service, for the control plane):
//   STS_SCHEMA_AUTH          dpop-pep|mtls as well
//   STS_SCHEMA_PEP_NAME      dpop-pep: the PEP's name, its assertion's iss/sub
//   STS_SCHEMA_PEP_KEY_FILE  dpop-pep: the PEM key that signs the assertion
//                            and every proof
//   STS_SCHEMA_CLIENT_CERT   mtls: the client certificate (leaf + issuer)
//   STS_SCHEMA_CLIENT_KEY    mtls: its key
//
// The proxy listens on loopback and the stack has no egress (the `internal`
// network), so nothing it forwards can leave the device.
// ===========================================================================

const http = require("http");
const https = require("https");
const { URL } = require("url");
const serviceTrust = require("../tools/service_trust.js");

const log = require("bunyan").createLogger({ name: "schemathesis_auth_proxy",
  level: process.env.STS_LOG_LEVEL || process.env.LOG_LEVEL || "info" });
// Not common/http_status: this file also runs where only that module's
// .ts exists (a checkout on the host or a CI runner, /repo inside a
// container, or an image built from its own directory alone), and node
// cannot load it there. The values are that class's.
const HttpStatus = { UNAUTHORIZED: 401, UNPROCESSABLE_CONTENT: 422,
  BAD_GATEWAY: 502 };

const PORT = parseInt(process.env.STS_SCHEMA_PROXY_PORT || "0", 10);
const SERVICE_BASE = String(process.env.STS_SCHEMA_SERVICE_BASE || "")
  .replace(/\/$/, "");
const REALM_PREFIX = String(process.env.STS_SCHEMA_REALM_PREFIX || "")
  .replace(/\/$/, "");
const SURFACE = String(process.env.STS_SCHEMA_SURFACE || "");
const AUTH = String(process.env.STS_SCHEMA_AUTH || "none");
const USER = String(process.env.STS_SCHEMA_USER || "");
const PASSWORD = String(process.env.STS_SCHEMA_PASSWORD || "");
const PEP_NAME = String(process.env.STS_SCHEMA_PEP_NAME || "");
const PEP_KEY_FILE = String(process.env.STS_SCHEMA_PEP_KEY_FILE || "");
const CLIENT_CERT = String(process.env.STS_SCHEMA_CLIENT_CERT || "");
const CLIENT_KEY = String(process.env.STS_SCHEMA_CLIENT_KEY || "");

// ===========================================================================
// THE INFRASTRUCTURE-NAME GUARD (#1299, iya-sts-60, 2026-11-06). An admin-api
// cell holds admin:write and (with SECURITY_ADMIN) admin:security, so a fuzzed
// body can name — and so delete, forget or disable — the very applications the
// run stands on. On the 2026-11-06 run the admin-api cell posted
// applications/forget naming sts-admin-console (a name the admin-api document
// surfaces), the console client this proxy signs in as; the sign-in client
// gone, every later token failed to verify (STS-API-0123 -> 0003 ->
// STS-API-0002, 29,079 times) and the proxy re-signed 402 times, 370 failing.
// The service was RIGHT to let an administrator delete a client; the RUN cannot
// survive deleting its own feet. So the proxy refuses to FORWARD (a synthetic
// 4xx, counted and logged, never a finding — a 4xx trips none of the invariant
// checks, and an application identity is not an STS error code) any admin-api
// request whose JSON body or query names, as an exact value, one of the
// STS_SCHEMA_PROTECTED identities (the kit's PROTECTED_CLIENTS) or the fuzz
// person (USER, random per run). Scoped to the admin-api surface — the
// per-realm cells (SURFACE "admin-api") and the service cell
// ("admin-api-service") — where the destructive doors live.
// ===========================================================================
const PROTECTED = new Set(String(process.env.STS_SCHEMA_PROTECTED || "")
  .split(",")
  .map(function (one) {
    return one.trim();
  })
  .filter(function (one) {
    return one.length > 0;
  }));
if (USER) {
  PROTECTED.add(USER);
}
const GUARDS_INFRA = SURFACE === "admin-api" || SURFACE === "admin-api-service";
let protectedRefused = 0;

// ===========================================================================
// THE POLICIES THE RUN SIGNS IN THROUGH (rcbj, 2026-11-10). The name guard
// above keeps the fuzz person and the run's clients out of a request. It does
// not cover a change that names NOBODY and still reaches the run's own
// sign-in. Fuzz7 rewrote the realm's issuance policy through the XACML
// editor (STS-AUTHN-0009). In fuzz8, from 15:11:59, every console session
// for the fuzz person was refused at start-session (STS-XACML-0039), 130 of
// 164 re-sign-ins, though the person held every role. A realm-wide policy
// had been changed under it.
//
// So, on the admin-api surface only, the proxy also refuses to forward:
//
//   * a write to a policy kind's realm DEFAULT profile through
//     /admin-api/policies/* (no profile, or "default", and no other name).
//     A named profile is still fuzzed, and so is every act on one;
//   * any /admin-api/xacml/* request naming role-issuance or access-control,
//     the two built-in documents this service decides its own sign-in and
//     access with. An override created under either name replaces the
//     built-in, so creating one is refused too;
//   * a /admin-api/config/* request naming a setting that repoints or
//     switches those two (xacml.issuancePolicy, xacml.accessPolicy,
//     xacml.enabled, xacml.enforceAccess, roles.enforceIssuance), as a key
//     or as a value.
//
// Refused the same way as a protected name: a synthetic 422, counted and
// logged, never forwarded and never a finding.
// ===========================================================================
const BUILT_IN_POLICIES = new Set(["role-issuance", "access-control"]);
const POLICY_SETTINGS = ["xacml.issuancePolicy", "xacml.accessPolicy",
  "xacml.enabled", "xacml.enforceAccess", "roles.enforceIssuance"];

// ===========================================================================
// THE HEAVY GATE (2026-11-18). The kit runs several cells at once, and a CA
// rebuild in one beside a rebuild in another starved a 4-vCPU runner until
// one passed the client's 300 s (schemathesis_kit.js, THE RUNNER'S CORES).
// So an operation the kit names in STS_SCHEMA_HEAVY ("METHOD /path", comma
// separated, the path as Schemathesis asks this proxy for it) is forwarded
// only once the kit has granted this proxy the run's one heavy ticket, asked
// for over the IPC channel the kit opens; every other request is forwarded
// at once, as before. After STS_SCHEMA_HEAVY_WAIT_S seconds without a grant
// the request is forwarded anyway and the kit told (`cancel`), so the gate
// is never what times a request out. Without the channel (a proxy started
// by hand) nothing is held.
// ===========================================================================
const HEAVY = new Set(String(process.env.STS_SCHEMA_HEAVY || "")
  .split(",")
  .map(function (one) {
    return one.trim();
  })
  .filter(function (one) {
    return one.length > 0;
  }));
const HEAVY_WAIT_MS = 1000 *
  (parseInt(process.env.STS_SCHEMA_HEAVY_WAIT_S || "150", 10) || 150);
let heavySerial = 0;
const heavyWaiting = new Map();

// Whether `method` and the proxy-relative `reqUrl` name a heavy operation
// in `heavy` (a Set of "METHOD /path"). The query and a trailing slash do
// not count.
function isHeavy(method, reqUrl, heavy) {
  log.debug("Entering isHeavy().");
  const pathname = String(reqUrl || "").split("?")[0].replace(/\/+$/, "");
  const answer = heavy.has(String(method || "").toUpperCase() + " " +
    pathname);
  log.debug("Leaving isHeavy(). " + answer);
  return answer;
}

// Hears the kit's grants. Called from main() only, so that requiring this
// file (tests/schemathesis_plan.js) listens to nothing.
function listenForGrants() {
  log.debug("Entering listenForGrants().");
  if (typeof process.send === "function") {
    process.on("message", function (message) {
      if (message && message.heavy === "granted") {
        const waiting = heavyWaiting.get(message.id);
        if (waiting) {
          heavyWaiting.delete(message.id);
          waiting();
        }
      }
    });
  }
  log.debug("Leaving listenForGrants().");
}

// Waits for the heavy ticket. Resolves a function that gives it back: a
// no-op when nothing was held, or when the wait ran past the cap and the
// kit was told so.
function heavyGate(label) {
  log.debug("Entering heavyGate(). " + label);
  if (typeof process.send !== "function") {
    log.debug("Leaving heavyGate(). No channel.");
    return Promise.resolve(function () {});
  }
  heavySerial += 1;
  const id = heavySerial;
  return new Promise(function (resolve) {
    const timer = setTimeout(function () {
      heavyWaiting.delete(id);
      log.info("[schemathesis] heavy gate: forwarding " + label +
        " past the " + (HEAVY_WAIT_MS / 1000) + " s cap");
      process.send({ heavy: "cancel", id: id }, function (err) {
        if (err) {
          log.debug("Caught cancelling the heavy gate: " +
                    ((err && err.message) || err));
        }
      });
      resolve(function () {});
    }, HEAVY_WAIT_MS);
    heavyWaiting.set(id, function () {
      clearTimeout(timer);
      resolve(function giveBack() {
        log.debug("Entering giveBack(). " + id);
        process.send({ heavy: "release", id: id }, function (err) {
          if (err) {
            log.debug("Caught giving the heavy gate back: " +
                      ((err && err.message) || err));
          }
        });
        log.debug("Leaving giveBack().");
      });
    });
    process.send({ heavy: "acquire", id: id }, function (err) {
      if (err) {
        log.debug("Caught asking for the heavy gate: " +
                  ((err && err.message) || err));
        clearTimeout(timer);
        heavyWaiting.delete(id);
        resolve(function () {});
      }
    });
    log.debug("Leaving heavyGate(). Asked.");
  });
}

// The door a request reaches under /admin-api, as [family, action], or null.
function adminDoorOf(url) {
  log.debug("Entering adminDoorOf().");
  let pathname = "";
  try {
    pathname = new URL(url).pathname;
  } catch (e) {
    log.debug("Caught in adminDoorOf(): " + ((e && e.message) || e));
    log.debug("Leaving adminDoorOf(). unparsed");
    return null;
  }
  const m = /\/admin-api\/(policies|xacml|config)(?:\/([^/]*))?\/?$/
    .exec(pathname);
  log.debug("Leaving adminDoorOf(). " + (m ? m[1] : "none"));
  return m ? [m[1], m[2] || ""] : null;
}

// What a request would change of the policies the run signs in through, as
// a short label, or null. A GET or HEAD changes nothing, and the harness's
// own strict probes are reads that must reach the service's own refusal
// (fuzz run 13: a probe of GET /admin-api/policies answered by this guard's
// 422 failed every admin-api cell as a strict_request_miss).
function touchesSignInPolicy(url, bodyBuf, method) {
  log.debug("Entering touchesSignInPolicy().");
  const verb = String(method || "POST").toUpperCase();
  if (verb === "GET" || verb === "HEAD") {
    log.debug("Leaving touchesSignInPolicy(). a read");
    return null;
  }
  const door = adminDoorOf(url);
  if (!door) {
    log.debug("Leaving touchesSignInPolicy(). not a policy door");
    return null;
  }
  const text = bodyBuf && bodyBuf.length > 0 ? bodyBuf.toString("utf8") : "";
  let body = null;
  try {
    body = text ? JSON.parse(text) : {};
  } catch (e) {
    log.debug("Caught parsing body in touchesSignInPolicy(): " +
      ((e && e.message) || e));
    body = null;
  }
  let query = null;
  try {
    query = new URL(url).searchParams;
  } catch (e) {
    log.debug("Caught parsing url in touchesSignInPolicy(): " +
      ((e && e.message) || e));
    query = null;
  }
  if (door[0] === "policies") {
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      log.debug("Leaving touchesSignInPolicy(). policies, no object");
      return null;
    }
    const isDefault = function (value) {
      log.debug("Entering isDefault().");
      const s = typeof value === "string" ? value.trim().toLowerCase() : "";
      log.debug("Leaving isDefault().");
      return value === undefined || value === null || s === "" ||
        s === "default";
    };
    // Only a save or a reset writes a profile (admin-core/policy_kinds.ts
    // names them save-<kind>-policy and reset-<kind>-policy), and it writes
    // the profile it is given whatever `name` holds. Every other action
    // (clear-passkey-client and the rest) is fuzzed: in fuzz run 13 the
    // first version of this guard also refused those, thousands a cell.
    const savesProfile = /^(save|reset)-.+-policy$/.test(door[1]);
    if (savesProfile && isDefault(body.profile)) {
      log.debug("Leaving touchesSignInPolicy(). default profile");
      return "the realm-default " + door[1] + " profile";
    }
    log.debug("Leaving touchesSignInPolicy(). named profile");
    return null;
  }
  if (door[0] === "xacml") {
    let hit = null;
    if (query) {
      Array.from(query.values()).forEach(function (v) {
        if (!hit && BUILT_IN_POLICIES.has(v)) {
          hit = v;
        }
      });
    }
    if (!hit && body !== null) {
      hit = protectedInJson(body, 20000, BUILT_IN_POLICIES);
    }
    log.debug("Leaving touchesSignInPolicy(). xacml " + (hit || "none"));
    return hit ? "the built-in policy " + hit : null;
  }
  const haystack = text + " " + (query ? query.toString() : "");
  for (let i = 0; i < POLICY_SETTINGS.length; i++) {
    if (haystack.indexOf(POLICY_SETTINGS[i]) >= 0) {
      log.debug("Leaving touchesSignInPolicy(). setting");
      return "the setting " + POLICY_SETTINGS[i];
    }
  }
  log.debug("Leaving touchesSignInPolicy(). config, none");
  return null;
}

// The realm base the sign-in helpers drive, and the forwarding target.
const REALM_BASE = SERVICE_BASE + REALM_PREFIX;
const SERVICE = new URL(SERVICE_BASE + "/");
const UPSTREAM = SERVICE.protocol === "http:" ? http : https;

// THE PROXY->SERVICE HOP IS VERIFIED (2026-11-20), against the chain the
// runner fetched from the running service (tools/service_trust.js; the kit
// hands this process its NODE_EXTRA_CA_CERTS, which the sign-in helpers'
// fetch() already verified against). A PEP surface's listener presents the
// certificate its realm issued it, under the same service Root. It was
// unverified until then, on the argument that this hop's
// certificate is not what the run tests (tlsfuzzer exercises the
// listener's TLS) — true, and no reason for a proxy carrying an access
// token to trust whoever answers.
// THE AUTHZEN CALLER'S CERTIFICATE (`mtls`, the remote PEP's edge PDP): the
// agent presents it on every connection, which is the whole of that door.
// Made at the first forward, not at load: the in-process tests require this
// file for its gate and its guard, with no service and no truststore.
let agent = null;

function upstreamAgent() {
  log.debug("Entering upstreamAgent().");
  if (SERVICE.protocol !== "http:" && !agent) {
    agent = new https.Agent(serviceTrust.tlsOptions(AUTH === "mtls" ? {
      cert: require("fs").readFileSync(CLIENT_CERT),
      key: require("fs").readFileSync(CLIENT_KEY) } : {}));
  }
  log.debug("Leaving upstreamAgent().");
  return agent || undefined;
}

// The session established for a gated surface: a DPoP key, the current token,
// a refresh(), the sign-in wrapper (its `token` getter is live, so a refresh
// is read from there rather than from refresh()'s own return — which is the
// token RESPONSE object its internal retry consumes, not the access-token
// string), and (for authn) the sign-on cookie. Filled by signIn().
const session = { key: null, token: "", refresh: null, wrapper: null,
  cookie: "", csrf: "", origin: SERVICE.origin, pepKey: "", nonce: "" };

// The surfaces whose token is DPoP-bound and whose 401s the proxy corrects.
// Hot path (every forwarded request): no Entering/Leaving pair, which would
// drown the log, as currentToken() above.
function dpopBound() {
  return AUTH === "dpop-portal" || AUTH === "dpop-console" ||
    AUTH === "dpop-report" || AUTH === "dpop-pep";
}

// The access token in force right now: the wrapper's live getter once a
// gated surface has signed in, so a value replaced by a refresh is picked up
// without the proxy ever holding a stale or non-string token.
function currentToken() {
  return session.wrapper ? session.wrapper.token : session.token;
}

// Signs the surface's credential in, reusing the matching helper. The authn
// surface takes no token but its POSTs are bound, so a portal sign-in's
// sign-on cookie is borrowed for them.
async function signIn() {
  log.debug("Entering signIn().");
  const say = function (message) {
    log.info(message);
  };
  switch (AUTH) {
    case "dpop-portal": {
      const portal = require("../protocol/portal_signin")
        .signInToThePortal(REALM_BASE, USER, say, { password: PASSWORD });
      const wrapper = await portal;
      session.key = wrapper.key;
      session.token = wrapper.token;
      session.refresh = wrapper.refresh;
      session.wrapper = wrapper;
      break;
    }
    case "dpop-console": {
      const wrapper = await require("../protocol/console_signin")
        .signInToTheConsole(REALM_BASE, USER, say, { password: PASSWORD });
      session.key = wrapper.key;
      session.token = wrapper.token;
      session.refresh = wrapper.refresh;
      session.wrapper = wrapper;
      break;
    }
    case "dpop-report": {
      const wrapper = await require("../protocol/report_signin")
        .signInToReport(REALM_BASE, USER, say, { password: PASSWORD });
      session.key = wrapper.key;
      session.token = wrapper.token;
      session.refresh = wrapper.refresh;
      session.wrapper = wrapper;
      break;
    }
    case "dpop-pep": {
      // THE CONTROL PLANE AS A PEP (rust/bins/xacml-pep/src/credential.rs, in
      // node through pep-credential.js): an RFC 7523 self-assertion signed with
      // the PEP's key, for a DPoP-bound `xacml:pep` token audienced to the
      // realm's /xacml/pep. The proofs are signed per request by the same key.
      const credentials = require("../tools/pep-credential.js");
      session.pepKey = session.pepKey ||
        require("fs").readFileSync(PEP_KEY_FILE, "utf8");
      const got = await credentials.pepAccessToken(REALM_BASE, PEP_NAME,
        session.pepKey, "xacml:pep", "/xacml/pep");
      if (!got.token) {
        throw new Error("the PEP's token request answered " + got.status +
          " " + String(got.text || "").slice(0, 300));
      }
      session.token = got.token;
      session.nonce = "";
      break;
    }
    case "authn": {
      // The authn-api operations take no token; its POSTs are bound (an Origin,
      // and X-CSRF-Token matching the sts_session cookie). A portal sign-in
      // yields that cookie; the CSRF value a bogus pending id cannot satisfy
      // anyway, so this is best-effort and most authn POSTs exercise a refusal.
      const wrapper = await require("../protocol/portal_signin")
        .signInToThePortal(REALM_BASE, USER, say, { password: PASSWORD });
      session.cookie = wrapper.cookie || "";
      const match = /(?:^|;\s*)sts_session=([^;]+)/.exec(session.cookie);
      session.csrf = match ? match[1] : "";
      break;
    }
  }
  log.debug("Leaving signIn().");
}

// The headers to forward: the client's, minus the ones the proxy or the hop
// owns, plus the authentication this surface needs for this method and URL.
function outboundHeaders(req, url) {
  log.debug("Entering outboundHeaders().");
  const headers = {};
  Object.keys(req.headers).forEach(function (name) {
    const low = name.toLowerCase();
    if (low === "host" || low === "authorization" || low === "dpop" ||
        low === "content-length" || low === "connection" ||
        low === "transfer-encoding") {
      return;
    }
    // SCHEMATHESIS STAMPS EVERY REQUEST WITH `X-Schemathesis-TestCaseId`
    // (`transport/prepare.py`), and the published APIs refuse a custom header
    // nobody defined (#1476, #1483): forwarded, every generated request would
    // be refused for the harness's own header and the cell would fuzz nothing.
    if (low.indexOf("x-schemathesis-") === 0) {
      return;
    }
    headers[name] = req.headers[name];
  });
  headers.host = SERVICE.host;
  switch (AUTH) {
    case "dpop-portal":
    case "dpop-console":
    case "dpop-report": {
      const token = currentToken();
      headers.authorization = "DPoP " + token;
      headers.dpop = session.key.proof(req.method, url, token);
      break;
    }
    case "dpop-pep":
      headers.authorization = "DPoP " + session.token;
      headers.dpop = require("../tools/pep-credential.js").dpopProof(
        session.pepKey, req.method, url, session.token, session.nonce);
      break;
    case "authn":
      if (session.cookie) {
        headers.cookie = session.cookie +
          (req.headers.cookie ? "; " + req.headers.cookie : "");
      }
      headers.origin = session.origin;
      // A POST's binding (#571). Added to a GET it is a header that operation
      // does not declare, which `/authn-api` refuses (#1483).
      if (session.csrf && req.method !== "GET" && req.method !== "HEAD") {
        headers["x-csrf-token"] = session.csrf;
      }
      break;
  }
  log.debug("Leaving outboundHeaders().");
  return headers;
}

// One forward to the service; resolves { status, headers, body, challenge }.
function forwardOnce(method, url, headers, body) {
  log.debug("Entering forwardOnce().");
  return new Promise(function (resolve, reject) {
    const target = new URL(url);
    const options = { method: method, hostname: target.hostname,
      port: target.port, path: target.pathname + target.search,
      headers: headers, agent: upstreamAgent() };
    const upstream = UPSTREAM.request(options, function (res) {
      const chunks = [];
      res.on("data", function (chunk) {
        chunks.push(chunk);
      });
      res.on("end", function () {
        const buffer = Buffer.concat(chunks);
        const challenge = String(res.headers["www-authenticate"] || "");
        log.debug("Leaving forwardOnce(). " + res.statusCode);
        resolve({ status: res.statusCode || HttpStatus.BAD_GATEWAY, headers: res
          .headers,
          body: buffer, challenge: challenge,
          nonce: String(res.headers["dpop-nonce"] || "") });
      });
    });
    upstream.on("error", function (e) {
      log.debug("Caught in forwardOnce(): " + ((e && e.message) || e));
      reject(e);
    });
    if (body && body.length) {
      upstream.write(body);
    }
    upstream.end();
  });
}

// WHAT KILLED THE TOKEN (#1299, iya-sts-60's diagnostic). On the FIRST
// invalid_token of this cell, read the truth with the run's SERVICE token
// (STS_ADMIN_API_TOKEN, in the proxy's env) and log it at ERROR with a
// distinctive phrase — no behaviour change, it just reports. The admin-api gate
// (mgmt-api/admin_api.ts) answers STS-API-0122 for isRevoked(jti) OR
// isDisabled(person), and the earlier exp check rules out expiry — so
// pwdAccountLockedTime present means the account was DISABLED, absent means the
// jti was REVOKED (cross-reference the service log for a revoke naming it).
let diagnosed = false;

function decodeJwtPayload(token) {
  log.debug("Entering decodeJwtPayload().");
  try {
    const part = String(token).split(".")[1] || "";
    const out = JSON.parse(Buffer.from(part, "base64url").toString("utf8"));
    log.debug("Leaving decodeJwtPayload().");
    return out;
  } catch (e) {
    log.debug("Leaving decodeJwtPayload(). " + ((e && e.message) || e));
    return {};
  }
}

async function diagnoseFirstInvalid() {
  log.debug("Entering diagnoseFirstInvalid().");
  if (diagnosed) {
    log.debug("Leaving diagnoseFirstInvalid(). already done");
    return;
  }
  diagnosed = true;
  const admin = process.env.STS_ADMIN_API_TOKEN || "";
  const claims = decodeJwtPayload(currentToken());
  const sub = String(claims.sub || "");
  const subUuid = (/urn:uuid:([0-9a-fA-F-]{8,})/.exec(sub) || [])[1] || "";
  let usersStatus = 0;
  let locked = "absent";
  let subNamesEntry = false;
  try {
    const r = await fetch(REALM_BASE + "/admin-api/users?user=" +
      encodeURIComponent(USER), { headers: {
        authorization: "Bearer " + admin, accept: "application/json" } });
    usersStatus = r.status;
    const flat = await r.text();
    // The account-disabled mark is pwdAccountLockedTime on the entry, which the
    // directory holds as an array; PRESENT with a value means disabled.
    const lock = /"pwdAccountLockedTime"\s*:\s*(\[[^\]]*\]|"[^"]*"|[^,}\s]+)/i
      .exec(flat);
    if (lock && !/^(\[\]|""|null)$/.test(lock[1].replace(/\s/g, ""))) {
      locked = "present " + lock[1].slice(0, 40);
    }
    // The subject is urn:uuid:<entryUUID>; the entry names it if its uuid is in
    // the entry this read returned.
    subNamesEntry = subUuid !== "" && flat.indexOf(subUuid) >= 0;
  } catch (e) {
    log.debug("Caught reading users in diagnoseFirstInvalid(): " +
      ((e && e.message) || e));
  }
  log.error("[schemathesis] FIRST-INVALID-TOKEN DIAGNOSTIC (" + SURFACE +
    " @ " + (REALM_PREFIX || "(default)") + "): users read " + usersStatus +
    "; pwdAccountLockedTime=" + locked + "; token.sub=" + sub +
    "; the entry names that sub=" + subNamesEntry +
    "; jti=" + (claims.jti || "?") + "; exp=" + (claims.exp || "?") +
    " -- a 0122 with pwdAccountLockedTime ABSENT is isRevoked(jti) (grep the " +
    "service log for a revoke naming that jti); PRESENT is isDisabled(person).");
  log.debug("Leaving diagnoseFirstInvalid().");
}

// A fetch-shaped Response wrapper so session.key.keepNonce() can read the
// DPoP-Nonce from a forwardOnce() answer.
function nonceCarrier(answer) {
  log.debug("Entering nonceCarrier().");
  log.debug("Leaving nonceCarrier().");
  return { headers: { get: function (name) {
    return String(name).toLowerCase() === "dpop-nonce"
      ? (answer.nonce || null) : null;
  } } };
}

// A gated surface's token can genuinely expire or be disowned over a long
// run. When that happens the proxy RE-SIGNS IN (a fresh token family) rather
// than refreshing: replaying a one-time refresh token trips the server's
// refresh-token reuse-revocation and spins -- on 2026-11-05 that turned every
// fuzz-induced 401 into a refresh, 56,750 oauth2/token calls, and a run that
// timed out before it left the first realm. A re-sign-in is bounded by a
// cooldown so a token that cannot be recovered cannot storm either.
// 2s (#1299): low enough that a fuzz-induced token revocation/disown
// (STS-API-0122, "token revoked or disowned") costs at most ~2s of the cell
// rather than 20s — on the 2026-11-06 run that refusal held for whole cooldown
// windows across 295 routes — and high enough that a fresh PKCE sign-in cannot
// storm (a re-sign-in is NOT a refresh, so it does not trip the reuse-revocation
// the 2026-11-05 spin did; the bound is only on sign-in VOLUME, ~30/min here).
const RESIGN_COOLDOWN_MS = parseInt(
  process.env.STS_SCHEMA_RESIGN_COOLDOWN_MS || "2000", 10);
let lastResignAt = 0;

// Re-signs the surface's credential in, at most once per cooldown. Returns
// whether it did AND recovered, so the caller retries only after a fresh
// sign-in. A sign-in that THROWS — the account disabled is the case
// (STS-API-0122's third cause), which no fresh token recovers and the per-cell
// re-assert re-enables — is caught, logged, and reported as not recovered, so
// the original 401 is returned rather than becoming a 502 the no-5xx check
// would flag. lastResignAt is set either way, so a persistently failing
// sign-in backs off on the cooldown instead of storming.
async function resignInIfDue(reason) {
  log.debug("Entering resignInIfDue().");
  const now = Date.now();
  if (now - lastResignAt < RESIGN_COOLDOWN_MS) {
    log.debug("Leaving resignInIfDue(). within cooldown");
    return false;
  }
  lastResignAt = now;
  log.info("[schemathesis] re-signing in: " + reason);
  try {
    await signIn();
  } catch (e) {
    // FAIL LOUDLY (#1299, iya-sts-60): a re-sign that cannot finish — the
    // commonest cause is the admin-api cell having rewritten a policy so
    // sign-in now demands MFA or a held post-login step the proxy cannot
    // complete — must be visible, not a silent 401 flood. Logged at ERROR with
    // a distinctive phrase; schemathesis_kit.js surfaces the count into the run
    // log. The refusal is returned unchanged (the proxy cannot recover).
    log.error("[schemathesis] re-sign-in failed (" + reason + "): " +
      ((e && e.message) || e) + " -- the cell's sign-in is broken (a policy " +
      "change demanding MFA / a held post-login step?); returning the refusal");
    log.debug("Leaving resignInIfDue(). sign-in threw");
    return false;
  }
  log.debug("Leaving resignInIfDue(). re-signed in");
  return true;
}

// Forwards a request, correcting at most a few times for a DPoP nonce
// challenge (apply the nonce and retry) or the proxy's own token having
// expired or been disowned (re-sign-in, bounded, and retry). Any other 401 --
// insufficient_scope, or a fuzz case the turnstile correctly refuses -- is
// returned unchanged. The proxy signs a fresh proof on every try.
async function forward(req, url, body) {
  log.debug("Entering forward().");
  let answer = await forwardOnce(req.method, url,
    outboundHeaders(req, url), body);
  if (AUTH === "dpop-pep" && answer.nonce) {
    // A nonce on ANY answer is the next proof's, as the PEP keeps them.
    session.nonce = answer.nonce;
  }
  const dpop = dpopBound();
  if (!dpop) {
    log.debug("Leaving forward(). " + answer.status);
    return answer;
  }
  for (let attempt = 0; attempt < 3 && answer
    .status === HttpStatus.UNAUTHORIZED; attempt++) {
    if (/use_dpop_nonce/.test(answer.challenge)) {
      if (AUTH === "dpop-pep") {
        // The latest DPoP-Nonce the resource handed, kept for the next proof
        // as the PEP keeps one per origin and role.
        session.nonce = answer.nonce || session.nonce;
      } else {
        session.key.keepNonce(nonceCarrier(answer));
      }
    } else if (/invalid_token/.test(answer.challenge)) {
      if (AUTH !== "dpop-pep") {
        // The diagnostic reads a PERSON's entry; a PEP has no fuzz person.
        await diagnoseFirstInvalid();
      }
      const resigned = await resignInIfDue("invalid_token on " + SURFACE);
      if (!resigned) {
        break;
      }
    } else {
      break;
    }
    answer = await forwardOnce(req.method, url,
      outboundHeaders(req, url), body);
  }
  log.debug("Leaving forward(). " + answer.status);
  return answer;
}

// Reads a request body whole; fuzz bodies are small and a retry needs them
// again.
function readBody(req) {
  log.debug("Entering readBody().");
  return new Promise(function (resolve) {
    const chunks = [];
    req.on("data", function (chunk) {
      chunks.push(chunk);
    });
    req.on("end", function () {
      log.debug("Leaving readBody().");
      resolve(Buffer.concat(chunks));
    });
  });
}

// The first protected name that appears as an exact string VALUE anywhere in a
// parsed JSON body, or null. Bounded by a node budget, since it runs on fuzzer
// input that may be a deeply nested bomb; a value only (a client id is never a
// JSON key here), the whole tree walked iteratively so no input can overflow
// the stack.
function protectedInJson(value, budget, names) {
  log.debug("Entering protectedInJson().");
  const wanted = names || PROTECTED;
  const stack = [value];
  let seen = 0;
  while (stack.length > 0) {
    seen = seen + 1;
    if (seen > budget) {
      log.debug("Leaving protectedInJson(). budget");
      return null;
    }
    const node = stack.pop();
    if (typeof node === "string") {
      if (wanted.has(node)) {
        log.debug("Leaving protectedInJson(). hit");
        return node;
      }
    } else if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i++) {
        stack.push(node[i]);
      }
    } else if (node && typeof node === "object") {
      const keys = Object.keys(node);
      for (let i = 0; i < keys.length; i++) {
        stack.push(node[keys[i]]);
      }
    }
  }
  log.debug("Leaving protectedInJson(). none");
  return null;
}

// The protected identity a request names in its query or JSON body, or null:
// an exact-value match of a query parameter, or of a string value anywhere in
// the JSON body. A body that is not JSON, or a URL that will not parse, names
// nothing through this door (the admin-api surface's bodies are JSON).
function namesProtected(url, bodyBuf) {
  log.debug("Entering namesProtected().");
  let parsed = null;
  try {
    parsed = new URL(url);
  } catch (e) {
    log.debug("Caught parsing url in namesProtected(): " +
      ((e && e.message) || e));
    parsed = null;
  }
  if (parsed) {
    const values = Array.from(parsed.searchParams.values());
    for (let i = 0; i < values.length; i++) {
      if (PROTECTED.has(values[i])) {
        log.debug("Leaving namesProtected(). query");
        return values[i];
      }
    }
  }
  if (bodyBuf && bodyBuf.length > 0) {
    try {
      const hit = protectedInJson(JSON.parse(bodyBuf.toString("utf8")), 20000);
      if (hit) {
        log.debug("Leaving namesProtected(). body");
        return hit;
      }
    } catch (e) {
      log.debug("Caught parsing body in namesProtected(): " +
        ((e && e.message) || e));
    }
  }
  log.debug("Leaving namesProtected(). none");
  return null;
}

// The proxy's request handler.
async function handle(req, res) {
  log.debug("Entering handle(). " + req.method + " " + req.url);
  const body = await readBody(req);
  const url = SERVICE_BASE + REALM_PREFIX + req.url;
  if (GUARDS_INFRA) {
    const named = namesProtected(url, body) ||
      touchesSignInPolicy(url, body, req.method);
    if (named) {
      protectedRefused = protectedRefused + 1;
      // Counted and logged, NOT forwarded and NOT a finding: a 4xx trips no
      // invariant check, and the name is an application identity, not an STS
      // error code, so no_error_code_leak is unaffected. The kit surfaces the
      // count from this phrase (schemathesis_kit.js runSurface finally block).
      log.info("[schemathesis] guard: not forwarding (names " + named + ") " +
        req.method + " " + req.url + " [" + protectedRefused + "]");
      res.writeHead(HttpStatus.UNPROCESSABLE_CONTENT, { "content-type":
                    "application/json",
        "x-sts-schemathesis-proxy": "protected-name" });
      res.end(JSON.stringify({ refused: "protected-infrastructure-name",
        name: named, note: "the fuzz harness does not forward a request that " +
          "names an infrastructure identity the run stands on" }));
      log.debug("Leaving handle(). guarded " + named);
      return;
    }
  }
  const giveBack = isHeavy(req.method, req.url, HEAVY)
    ? await heavyGate(req.method + " " + req.url) : null;
  try {
    const answer = await forward(req, url, body);
    const headers = Object.assign({}, answer.headers);
    delete headers["transfer-encoding"];
    delete headers["connection"];
    res.writeHead(answer.status, headers);
    res.end(answer.body);
  } catch (e) {
    // A transport failure forwarding to the service is the proxy's problem,
    // not a service finding; 502 with a marker the kit can tell apart from a
    // genuine server error.
    log.debug("Caught in handle(): " + ((e && e.message) || e));
    res.writeHead(HttpStatus.BAD_GATEWAY, { "content-type": "text/plain",
      "x-sts-schemathesis-proxy": "forward-failed" });
    res.end("proxy could not forward: " + ((e && e.message) || e));
  } finally {
    if (giveBack) {
      giveBack();
    }
  }
  log.debug("Leaving handle().");
}

async function main() {
  log.debug("Entering main().");
  if (!PORT || !SERVICE_BASE || !SURFACE) {
    throw new Error("auth_proxy needs STS_SCHEMA_PROXY_PORT, " +
      "STS_SCHEMA_SERVICE_BASE and STS_SCHEMA_SURFACE");
  }
  listenForGrants();
  await signIn();
  // Well past node's default, so that an oversized request reaches the
  // service and it is the service's answer the run judges (#1500).
  const server = http.createServer({ maxHeaderSize: 1048576 },
    function (req, res) {
    handle(req, res).catch(function (e) {
      log.error("Unhandled in handle(): " + ((e && e.message) || e));
      try {
        res.writeHead(HttpStatus.BAD_GATEWAY, { "x-sts-schemathesis-proxy":
                      "handler-failed" });
        res.end("");
      } catch (inner) {
        log.debug("Caught writing 502 in main(): " +
                  ((inner && inner.message) || inner));
      }
    });
  });
  await new Promise(function (resolve) {
    server.listen(PORT, "127.0.0.1", resolve);
  });
  log.info("[schemathesis] auth proxy for " + SURFACE + " (" + AUTH +
    ") on 127.0.0.1:" + PORT + " -> " + REALM_BASE);
  log.debug("Leaving main().");
}

// Run as a script it serves; required (by tests/schemathesis_plan.js) it
// answers the guard's two predicates and starts nothing.
if (require.main === module) {
  main().catch(function (e) {
    log.error("auth_proxy failed to start: " + ((e && e.message) || e));
    process.exit(1);
  });
} else {
  module.exports = {
    namesProtected: namesProtected,
    touchesSignInPolicy: touchesSignInPolicy,
    isHeavy: isHeavy,
    // For tests/schemathesis_realm_lanes.js, which forks children that hold
    // the gate the way a cell's proxy does.
    heavyGate: heavyGate,
    listenForGrants: listenForGrants
  };
}
