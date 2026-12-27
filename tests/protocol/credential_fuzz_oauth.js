// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: credential_fuzz_oauth.js
//
// ---------------------------------------------------------------------------
// THE OAUTH / OIDC ADAPTER FOR #2248'S CREDENTIAL MUTATION RUNNER.
//
// It issues real product-mode credentials in throwaway realms and sends each
// mutation to the door that consumes it. An access token is the one that
// door was issued: the portal's for /account-api, the console's for
// /admin-api, and the report client's for /report-api. A portal token at
// the console is refused before the mutation is read, so that pairing does
// not test the mutation.
//
// foreign-realm, wrong-scope and replayed-jti are issued credentials, not
// edited bytes. The other JWT claim edits are not re-signed: the product
// stack does not hand out the realm signing key, so a changed claim fails
// closed on its signature, which is still a refusal. The plan test covers
// the resign callback with a key this process holds.
//
// Audit reads use the realm's console session. The credential under test
// is copied into the request, so a mutated console token is not the token
// the audit read presents.
// ---------------------------------------------------------------------------

const crypto = require("crypto");
const bunyan = require("bunyan");
const kit = require("./schemathesis_kit.js");
const mutations = require("./credential_fuzz_kit.js");
const portal = require("./portal_signin.js");
const consoleSignin = require("./console_signin.js");
const reportSignin = require("./report_signin.js");
const HttpStatus = require("../../common/http_status");

const log = bunyan.createLogger({ name: "credential_fuzz_oauth",
  level: process.env.LOG_LEVEL || "info" });

// The sign-in helpers use a browser User-Agent because product risk scoring
// refuses a first sign-in that reads as a bot. The same agent is sent on
// the mutated requests so a door that looks at it sees one client.
const AGENT = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 " +
  "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36";

function profile(base, realm, format) {
  log.debug("Entering profile().");
  log.debug("Leaving profile().");
  return { key: "credential-" + format, realm: realm,
    label: "credential fuzz " + format,
    settings: Object.assign({}, base.settings,
      { "oauth2.accessTokenFormat": format }) };
}

function textOf(value) {
  log.debug("Entering textOf().");
  log.debug("Leaving textOf().");
  return Buffer.isBuffer(value) ? value.toString("utf8") : String(value);
}

// Which sign-in holds the credential this door actually validates.
function bearer(session, target, name) {
  log.debug("Entering bearer().");
  let chosen = session.portal;
  if (target.path === "/admin-api/mode") {
    chosen = session.console;
  } else if (target.path === "/report-api/me") {
    chosen = session.report;
  }
  if (name === "wrong-scope" && session.weakScope) {
    chosen = session.weakScope;
  }
  log.debug("Leaving bearer().");
  return chosen;
}

function credentialText(holder, kind) {
  log.debug("Entering credentialText().");
  if (!holder) {
    log.debug("Leaving credentialText(). No sign-in.");
    throw new Error("no sign-in holds a " + kind + " credential");
  }
  let value = holder.token;
  if (kind === "oidc-id-token") {
    value = holder.idToken;
  } else if (kind === "oauth-refresh-token") {
    value = holder.refreshToken;
  }
  if (!value) {
    log.debug("Leaving credentialText(). Empty.");
    throw new Error("the sign-in issued no " + kind + " credential");
  }
  log.debug("Leaving credentialText().");
  return value;
}

async function makeRealm(baseUrl, profileValue, say, which) {
  log.debug("Entering makeRealm().");
  const provisioned = await kit.provision(baseUrl, profileValue, say);
  const realmBase = baseUrl + provisioned.realmPrefix;
  const password = provisioned.password;
  const user = provisioned.user;
  const want = which || { portal: true, weak: true, console: true,
    report: true };
  const portalSession = want.portal
    ? await portal.signInToThePortal(realmBase, user, log,
      { password: password })
    : null;
  const weakScope = want.weak
    ? await portal.signInToThePortal(realmBase, user, log,
      { password: password, scope: "openid" })
    : null;
  const consoleSession = want.console
    ? await consoleSignin.signInToTheConsole(realmBase, user, log,
      { password: password })
    : null;
  const reportSession = want.report
    ? await reportSignin.signInToReport(realmBase, user, say,
      { password: password })
    : null;
  log.debug("Leaving makeRealm().");
  return { profile: profileValue, provisioned: provisioned, base: realmBase,
    portal: portalSession, weakScope: weakScope, console: consoleSession,
    report: reportSession, admin: consoleSession };
}

function rowsOf(answer) {
  log.debug("Entering rowsOf().");
  const json = answer && answer.json || {};
  log.debug("Leaving rowsOf().");
  return json.events || json.rows || [];
}

async function auditSnapshot(session) {
  log.debug("Entering auditSnapshot().");
  const answer = await session.admin.api("GET", "/admin-api/audit?per=1");
  if (!answer || answer.status !== HttpStatus.OK || !answer.json) {
    log.debug("Leaving auditSnapshot(). Unreadable.");
    throw new Error("could not read the credential fuzz audit cursor: " +
      (answer && answer.status));
  }
  log.debug("Leaving auditSnapshot().");
  return Number(answer.json.newestSeq || 0);
}

async function auditAfter(session, cursor, path) {
  log.debug("Entering auditAfter().");
  let found = null;
  for (let attempt = 0; attempt < 10 && !found; attempt += 1) {
    const answer = await session.admin.api("GET", "/admin-api/audit?per=50");
    if (!answer || answer.status !== HttpStatus.OK) {
      log.debug("Leaving auditAfter(). Audit read failed.");
      throw new Error("the audit read answered " + (answer && answer.status));
    }
    const rows = rowsOf(answer).filter(function (row) {
      return Number(row.seq || 0) > cursor &&
        mutations.CODE.test(String(row.errorCode || row.code || ""));
    });
    const onPath = rows.filter(function (row) {
      const where = String(row.target || row.summary || "");
      return where.indexOf(path) >= 0;
    });
    found = (onPath.length ? onPath : rows)[0] || null;
    if (!found) {
      await new Promise(function (resolve) {
        setTimeout(resolve, 100);
      });
    }
  }
  const code = found ? String(found.errorCode || found.code || "") : "";
  log.debug("Leaving auditAfter(). " + code);
  return { recorded: !!found, code: code };
}

function kidOf(token) {
  log.debug("Entering kidOf().");
  try {
    const header = JSON.parse(Buffer.from(String(token).split(".")[0],
      "base64url").toString("utf8"));
    log.debug("Leaving kidOf().");
    return String(header.kid || "");
  } catch (e) {
    log.debug("Caught in kidOf(): " + ((e && e.message) || e));
    // A token that is not a JWT has nothing to swap. The mutation then
    // names the stand-in kid and fails closed when the door looks it up.
    log.debug("Leaving kidOf(). Not a JWT.");
    return "credential-fuzz-swapped-key";
  }
}

function mutatedFixture(session, otherRealm, credential, target, name) {
  log.debug("Entering mutatedFixture().");
  const home = name === "foreign-realm" ? otherRealm : session;
  const holder = bearer(home, target, name);
  const value = credentialText(holder, credential.kind);
  const fixture = { value: value, cursor: null, session: session,
    tokenKey: holder.key, mutationName: name, proof: null };
  if (name === "replayed-jti" || name === "wrong-scope" ||
      name === "foreign-realm") {
    // Already a credential the realm issued. Editing it would turn a
    // scope, realm or replay case into a signature failure.
    fixture.mutate = function () {
      return value;
    };
  } else if (credential.kind === "oauth-access-jwt" ||
             credential.kind === "oidc-id-token") {
    const foreignHolder = bearer(otherRealm, target, name);
    const foreignToken = credentialText(foreignHolder, credential.kind);
    fixture.mutate = function (mutation) {
      return mutations.mutateJwt(value, mutation, undefined,
        { swappedKid: kidOf(foreignToken) });
    };
  } else if (credential.kind === "oauth-access-opaque" ||
             credential.kind === "oauth-refresh-token") {
    fixture.mutate = function (mutation) {
      return mutations.mutateBytes(value, mutation);
    };
  }
  log.debug("Leaving mutatedFixture().");
  return fixture;
}

function finish(response) {
  log.debug("Entering finish().");
  const seen = mutations.classifyPresentation(response);
  log.debug("Leaving finish().");
  return seen;
}

async function readBody(response) {
  log.debug("Entering readBody().");
  const body = await response.text();
  log.debug("Leaving readBody().");
  return { status: response.status, body: body,
    location: response.headers.get("location") || "" };
}

async function sendAccess(session, target, value, fixture, attempt) {
  log.debug("Entering sendAccess().");
  const url = session.base + target.path;
  const proofKey = fixture.tokenKey;
  let response = null;
  for (let challenge = 0; challenge < 2; challenge += 1) {
    const proof = attempt && attempt.replay ? fixture.proof :
      proofKey.proof(target.method, url, textOf(value));
    response = await fetch(url, { method: target.method, redirect: "manual",
      headers: { "User-Agent": AGENT,
        authorization: (target.auth || "DPoP") + " " + textOf(value),
        dpop: proof } });
    if (attempt && attempt.prime) {
      fixture.proof = proof;
    }
    const challengeHeader = String(response.headers.get("www-authenticate") ||
      "");
    if (!(response.status === HttpStatus.UNAUTHORIZED &&
        /use_dpop_nonce/.test(challengeHeader))) {
      const seen = await readBody(response);
      log.debug("Leaving sendAccess().");
      return finish(seen);
    }
    proofKey.keepNonce(response);
  }
  const seen = await readBody(response);
  log.debug("Leaving sendAccess(). Nonce challenge repeated.");
  return finish(seen);
}

function authorizeQuery(base, value) {
  log.debug("Entering authorizeQuery().");
  const verifier = crypto.randomBytes(32).toString("base64url");
  const challenge = crypto.createHash("sha256").update(verifier)
    .digest("base64url");
  log.debug("Leaving authorizeQuery().");
  return new URLSearchParams({
    response_type: "code", client_id: "sts-user-portal",
    redirect_uri: base + "/portal/callback",
    scope: "openid account:manage",
    state: crypto.randomBytes(8).toString("base64url"),
    nonce: crypto.randomBytes(8).toString("base64url"),
    code_challenge: challenge, code_challenge_method: "S256",
    id_token_hint: textOf(value) }).toString();
}

async function sendIdToken(session, target, value) {
  log.debug("Entering sendIdToken().");
  const headers = { "User-Agent": AGENT };
  let url = session.base + target.path;
  if (target.path === "/oauth2/authorize") {
    url += "?" + authorizeQuery(session.base, value);
  } else {
    url += "?" + new URLSearchParams({
      client_id: "sts-user-portal",
      id_token_hint: textOf(value) }).toString();
  }
  const response = await fetch(url, { method: "GET", redirect: "manual",
    headers: headers });
  const seen = await readBody(response);
  log.debug("Leaving sendIdToken().");
  return finish(seen);
}

async function sendRefresh(session, value, fixture, attempt) {
  log.debug("Entering sendRefresh().");
  const tokenUrl = session.base + "/oauth2/token";
  const body = new URLSearchParams({ grant_type: "refresh_token",
    refresh_token: textOf(value), client_id: "sts-user-portal",
    resource: session.base + "/account-api" }).toString();
  let response = null;
  for (let challenge = 0; challenge < 2; challenge += 1) {
    const proof = attempt && attempt.replay ? fixture.proof :
      fixture.tokenKey.proof("POST", tokenUrl, "");
    response = await fetch(tokenUrl, { method: "POST", redirect: "manual",
      headers: { "User-Agent": AGENT,
        "content-type": "application/x-www-form-urlencoded",
        dpop: proof },
      body: body });
    if (attempt && attempt.prime) {
      fixture.proof = proof;
    }
    const raw = await response.text();
    let parsed = {};
    try {
      parsed = JSON.parse(raw);
    } catch (e) {
      log.debug("Caught in sendRefresh(): " + ((e && e.message) || e));
      // Not JSON: the status and the text are the refusal.
      parsed = {};
    }
    if (!(response.status === HttpStatus.BAD_REQUEST &&
        parsed.error === "use_dpop_nonce")) {
      log.debug("Leaving sendRefresh().");
      return finish({ status: response.status, body: raw,
        location: response.headers.get("location") || "" });
    }
    fixture.tokenKey.keepNonce(response);
  }
  log.debug("Leaving sendRefresh(). Nonce challenge repeated.");
  return finish({ status: response.status,
    body: "use_dpop_nonce challenge repeated", location: "" });
}

async function send(session, credential, target, value, fixture, attempt) {
  log.debug("Entering send().");
  let seen;
  if (credential.kind === "oauth-access-jwt" ||
      credential.kind === "oauth-access-opaque") {
    seen = await sendAccess(session, target, value, fixture, attempt);
  } else if (credential.kind === "oidc-id-token") {
    seen = await sendIdToken(session, target, value);
  } else if (credential.kind === "oauth-refresh-token") {
    seen = await sendRefresh(session, value, fixture, attempt);
  } else {
    log.debug("Leaving send(). Unsupported kind.");
    throw new Error("OAuth adapter cannot send " + credential.kind);
  }
  log.debug("Leaving send().");
  return seen;
}

// A valid hint must be accepted before any mutated hint is scored.
// Otherwise an incomplete authorize or logout request refuses every hint,
// and the matrix reports refusals that are not about the credential.
async function requireAcceptedHint(session) {
  log.debug("Entering requireAcceptedHint().");
  const credential = { kind: "oidc-id-token" };
  const value = credentialText(session.portal, credential.kind);
  const fixture = { tokenKey: session.portal.key, proof: null };
  const paths = ["/oauth2/logout", "/oauth2/authorize"];
  for (let i = 0; i < paths.length; i += 1) {
    const target = { method: "GET", path: paths[i], field: "id_token_hint" };
    const seen = await send(session, credential, target, value, fixture, {});
    if (seen.status >= HttpStatus.BAD_REQUEST) {
      log.debug("Leaving requireAcceptedHint(). Refused.");
      throw new Error("a valid id_token_hint was refused at " + paths[i] +
        " (HTTP " + seen.status + "): " + String(seen.body).slice(0, 240));
    }
  }
  log.debug("Leaving requireAcceptedHint().");
}

async function run(baseUrl, say) {
  log.debug("Entering run().");
  const baseProfile = kit.PROFILES[0];
  const jwt = await makeRealm(baseUrl,
    profile(baseProfile, "fuzz-credential-jwt", "jwt"), say);
  const jwtForeign = await makeRealm(baseUrl,
    profile(baseProfile, "fuzz-credential-jwt-foreign", "jwt"), say,
    { portal: true, weak: false, console: true, report: true });
  const opaque = await makeRealm(baseUrl,
    profile(baseProfile, "fuzz-credential-opaque", "opaque"), say,
    { portal: true, weak: true, console: true, report: false });
  const opaqueForeign = await makeRealm(baseUrl,
    profile(baseProfile, "fuzz-credential-opaque-foreign", "opaque"), say,
    { portal: true, weak: false, console: false, report: false });
  await requireAcceptedHint(jwt);
  const kinds = ["oauth-access-jwt", "oauth-access-opaque",
    "oidc-id-token", "oauth-refresh-token"];
  const sessions = { "oauth-access-jwt": jwt,
    "oauth-access-opaque": opaque, "oidc-id-token": jwt,
    "oauth-refresh-token": jwt };
  const foreign = { "oauth-access-jwt": jwtForeign,
    "oauth-access-opaque": opaqueForeign, "oidc-id-token": jwtForeign,
    "oauth-refresh-token": jwtForeign };
  const cache = new Map();
  const results = await mutations.run({ kinds: kinds,
    source: async function (credential, target, name) {
      const session = sessions[credential.kind];
      const otherRealm = foreign[credential.kind];
      const source = mutatedFixture(session, otherRealm, credential, target,
        name);
      source.cursor = await auditSnapshot(session);
      cache.set(credential.kind + "|" + target.path + "|" + name, source);
      return source;
    },
    send: async function (credential, target, name, value, fixture, attempt) {
      return send(sessions[credential.kind], credential, target, value,
        fixture, attempt);
    },
    audit: async function (credential, target, name) {
      const fixture = cache.get(credential.kind + "|" + target.path + "|" +
        name);
      return auditAfter(sessions[credential.kind], fixture.cursor,
        target.path);
    }
  });
  (say || function () {})("[credential-fuzz] " + results.length +
    " OAuth/OIDC credential mutations refused and audited.");
  log.debug("Leaving run().");
  return results;
}

module.exports = { run: run };
