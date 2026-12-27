// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: credential_fuzz_gnap.js
//
// ---------------------------------------------------------------------------
// THE GNAP ADAPTER FOR #2248'S CREDENTIAL MUTATION RUNNER.
//
// It issues a jwt-signed access token in each of two throwaway product
// realms (a client trusted to skip the resource-owner page, and a resource
// server that declares the one access type the grant asks for) and presents
// each mutation at POST /gnap/introspect, proved with the resource server's
// key. A bad resource-server proof would refuse the caller before the token
// is read, so the control below requires a real token to come back active.
//
// Introspection identifies a token by the stored value, and the realm
// signing key is not exported. A claim edit is therefore refused as an
// unknown token, not as a verified expiry, issuer, audience or subject
// failure. That is still a refusal of a bad credential. wrong-scope is the
// issued value plus an access the token does not cover. foreign-realm is
// the other realm's issued token. Replay is not a GNAP mutation.
//
// RFC 9767 section 3.3 answers an inactive token with HTTP 200 and
// { active: false }. The kit treats every 2xx as acceptance, so this
// adapter maps that answer to status 401 and keeps the original body for
// the leak check. The operator code (STS-GNAP-0547 for these mutations) is
// on the audit row and is not in the body.
//
// It is a LOCAL HELPER. sts_credential_fuzz.js calls run() after the SAML
// adapter.
// ---------------------------------------------------------------------------

const bunyan = require("bunyan");
const kit = require("./schemathesis_kit.js");
const mutations = require("./credential_fuzz_kit.js");
const consoleSignin = require("./console_signin.js");
const gnap = require("./gnap_client.js");
const HttpStatus = require("../../common/http_status");

const log = bunyan.createLogger({ name: "credential_fuzz_gnap",
  level: process.env.LOG_LEVEL || "info" });

const ACCESS_TYPE = "credential-fuzz-read";
const CLIENT_ID = "cf-gnap-client";
const RS_ID = "cf-gnap-rs";
const RS_URI = "https://credential-fuzz.invalid/api";
const FINISH = "https://client.gnap.test/callback";

async function adminOk(session, path, body, what) {
  log.debug("Entering adminOk(). " + what);
  const answer = await session.admin.api("POST", path, body);
  const status = answer && answer.status;
  if (status !== HttpStatus.OK && status !== HttpStatus.CREATED ||
      (answer.json && answer.json.ok === false)) {
    log.debug("Leaving adminOk(). Refused.");
    throw new Error(what + ": " + status + " " +
      String(answer && answer.text || "").slice(0, 400));
  }
  log.debug("Leaving adminOk().");
  return answer.json || {};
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
    // A token that is not a JWT has no kid to copy. The stand-in still
    // makes the header bytes differ from the value the realm stored.
    log.debug("Leaving kidOf(). Not a JWT.");
    return "credential-fuzz-swapped-key";
  }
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

async function auditAfter(session, cursor) {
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
        row.action === "gnap.rs.introspect" &&
        mutations.CODE.test(String(row.errorCode || row.code || ""));
    });
    found = rows[0] || null;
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

async function issuedToken(session, realmName) {
  log.debug("Entering issuedToken().");
  const answer = await session.client.send("POST", session.base + "/gnap", {
    json: {
      access_token: { access: [{ type: ACCESS_TYPE, actions: ["read"] }] },
      client: { key: session.client.keyObject() }
    }
  });
  const token = answer && answer.json && answer.json.access_token;
  const value = token && token.value;
  if (!answer || answer.status !== HttpStatus.OK || !value) {
    log.debug("Leaving issuedToken(). Not issued.");
    throw new Error("GNAP did not issue a token in " + realmName + ": " +
      (answer && answer.status) + " " +
      String(answer && answer.text || "").slice(0, 400));
  }
  if (String(value).split(".").length !== 3) {
    log.debug("Leaving issuedToken(). Not a JWT.");
    throw new Error("GNAP issued a token that is not jwt-signed in " +
      realmName);
  }
  log.debug("Leaving issuedToken().");
  return String(value);
}

async function makeRealm(baseUrl, realmName, say) {
  log.debug("Entering makeRealm(). " + realmName);
  const profile = { key: "credential-gnap", realm: realmName,
    label: "credential fuzz gnap " + realmName,
    settings: Object.assign({}, kit.PROFILES[0].settings, {
      "gnap.accessTokenFormat": "jwt-signed"
    }) };
  const provisioned = await kit.provision(baseUrl, profile, say);
  const base = baseUrl + provisioned.realmPrefix;
  const admin = await consoleSignin.signInToTheConsole(base,
    provisioned.user, log, { password: provisioned.password });
  const client = new gnap.Client({ key: gnap.newKey("ES256") });
  const rs = new gnap.Client({ key: gnap.newKey("ES256") });
  const session = { base: base, admin: admin, client: client, rs: rs,
    token: "" };
  await adminOk(session, "/admin-api/applications/create", {
    identifier: CLIENT_ID, name: CLIENT_ID, kind: "gnap-client",
    protocols: ["gnap"],
    fields: {
      gnapKey: JSON.stringify(client.keyObject()),
      gnapSkipInteraction: "TRUE",
      gnapFinishUri: [FINISH]
    }
  }, "created the GNAP client in " + realmName);
  await adminOk(session, "/admin-api/applications/create", {
    identifier: RS_ID, name: RS_ID, kind: "gnap-resource-server",
    protocols: ["gnap"],
    fields: {
      gnapKey: JSON.stringify(rs.keyObject()),
      gnapResourceServerUri: RS_URI
    }
  }, "created the GNAP resource server in " + realmName);
  await adminOk(session, "/admin-api/applications/set-access-type", {
    application: RS_ID, type: ACCESS_TYPE, actions: ["read"]
  }, "declared " + ACCESS_TYPE + " in " + realmName);
  session.token = await issuedToken(session, realmName);
  log.debug("Leaving makeRealm().");
  return session;
}

// Claim edits are not re-signed. wrong-scope and foreign-realm are issued
// values; send() adds the uncovered access for wrong-scope.
function mutatedToken(value, foreignToken, name) {
  log.debug("Entering mutatedToken().");
  if (name === "wrong-scope" || name === "foreign-realm") {
    log.debug("Leaving mutatedToken(). Issued value.");
    return value;
  }
  const out = mutations.mutateJwt(value, name, undefined,
    { swappedKid: kidOf(foreignToken) });
  log.debug("Leaving mutatedToken().");
  return out;
}

function fixtureFor(home, foreign, name) {
  log.debug("Entering fixtureFor().");
  const source = name === "foreign-realm" ? foreign : home;
  const value = source.token;
  const fixture = { value: value, cursor: 0 };
  fixture.mutate = function (mutation) {
    return mutatedToken(value, foreign.token, mutation);
  };
  log.debug("Leaving fixtureFor().");
  return fixture;
}

async function introspect(session, value, name) {
  log.debug("Entering introspect().");
  const body = {
    access_token: String(value),
    resource_server: { key: session.rs.keyObject() }
  };
  if (name === "wrong-scope") {
    body.access = [{ type: ACCESS_TYPE, actions: ["write"] }];
  }
  const answer = await session.rs.send("POST",
    session.base + "/gnap/introspect", { json: body });
  log.debug("Leaving introspect().");
  return answer;
}

// { active: false } at HTTP 200 is the specification's refusal. The kit
// scores 2xx as acceptance, so the status the kit sees is 401. The body
// stays the bytes the service sent.
function mapInactive(answer) {
  log.debug("Entering mapInactive().");
  const text = String(answer && answer.text || "");
  const status = answer && answer.status;
  const active = answer && answer.json && answer.json.active;
  if (status === HttpStatus.OK && active === false) {
    log.debug("Leaving mapInactive(). Inactive.");
    return { status: HttpStatus.UNAUTHORIZED, body: text };
  }
  log.debug("Leaving mapInactive().");
  return { status: status, body: text };
}

async function requireAccepted(session) {
  log.debug("Entering requireAccepted().");
  const answer = await introspect(session, session.token, "control");
  const active = !!(answer && answer.json && answer.json.active === true);
  if (!answer || answer.status !== HttpStatus.OK || !active) {
    log.debug("Leaving requireAccepted(). Refused.");
    throw new Error("a valid GNAP access token was not introspected " +
      "active (HTTP " + (answer && answer.status) + "): " +
      String(answer && answer.text || "").slice(0, 240));
  }
  log.debug("Leaving requireAccepted().");
}

async function run(baseUrl, say) {
  log.debug("Entering run().");
  // A registrar left on the shared client would file the key again before
  // the grant. These entries are written here.
  gnap.setRegistrar(null);
  const home = await makeRealm(baseUrl, "fuzz-credential-gnap", say);
  const foreign = await makeRealm(baseUrl,
    "fuzz-credential-gnap-foreign", say);
  await requireAccepted(home);
  const results = await mutations.run({
    kinds: ["gnap-access-token"],
    source: async function (_credential, _target, name) {
      const fixture = fixtureFor(home, foreign, name);
      fixture.cursor = await auditSnapshot(home);
      return fixture;
    },
    send: async function (_credential, _target, name, value, _fixture,
        _attempt) {
      const answer = await introspect(home, value, name);
      return mapInactive(answer);
    },
    audit: async function (_credential, _target, _name, fixture) {
      return auditAfter(home, fixture.cursor);
    }
  });
  (say || function () {})("[credential-fuzz] " + results.length +
    " GNAP credential mutations refused and audited.");
  log.debug("Leaving run().");
  return results;
}

module.exports = { run: run };
