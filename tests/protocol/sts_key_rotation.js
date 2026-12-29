// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_key_rotation.js
//
// ===========================================================================
// SIGNING KEY ROTATION OVER HTTP, IN EVERY MODE (#42/#48, 2026-09-22).
//
// `tests/key_generations.js` and `tests/signing_rotation.js` hold the
// generations and the rotation module to their promises in process. This job
// holds the RUNNING service to them through the two surfaces an operator uses
// — `/admin/keys`' Rotation forms and `POST /admin-api/keys/:action` — and the
// documents a relying party reads, in a THROWAWAY REALM so that its emergency
// signs nobody else out:
//
//   1. THE REFUSALS: an unknown action names the three, an unknown unit is
//      400, and an emergency without `confirm: "compromised"` is 400;
//   2. A ROTATION: 202 with a run id, the run succeeds on the scheduler, the
//      JWKS and `/crypto/metadata` carry the new current key AND the retired
//      one — and an access token signed before it is still accepted;
//   3. THE CONSOLE: the Rotate form queues the same run and lands on the
//      run's page;
//   4. A REVOKED LIVE CERTIFICATE (#1392): the published next key becomes
//      the signer, the revoked key stays in the JWKS, a new next key is
//      published, the CRL carries the serial, a token the revoked key signed
//      is still accepted, and the next token is signed by the promoted key;
//   5. AN EMERGENCY: the old keys leave the JWKS and the document, and the
//      token signed before it is refused.
// ===========================================================================

const assert = require("assert");
const HttpStatus = require('../../common/http_status');

var appconfig;
let appconfigProblem = null;
try {
  appconfig = require(process.env.CONFIG_FILE);
} catch (e) {
  // The launchers always set CONFIG_FILE; a hand-run without one must still
  // load, for the reason wait_for.js (beside this file) gives.
  appconfigProblem = e;
  appconfig = {};
}

const bunyan = require("bunyan");
const log = bunyan.createLogger({ name: "sts_key_rotation",
                                  level: appconfig.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug("CONFIG_FILE could not be read, so the configuration is empty: " +
            appconfigProblem.message);
}
const signin = require("./console_signin");

const stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
const base = String(process.env.OID4VCI_ISSUER_URL ||
                    stsUrl.replace(/\/sts\/?$/, "")).replace(/\/+$/, "");
const STAMP = Date.now().toString(36);
const REALM = "keys-" + STAMP;
const R = "/realm/" + REALM;

let checks = 0;
function check(what, fn) {
  log.debug("Entering check().");
  fn();
  checks += 1;
  log.info("  ✓ " + what);
  log.debug("Leaving check().");
}

async function call(method, url, options) {
  log.debug("Entering call(). " + method + " " + url);
  const opts = Object.assign({ method: method, redirect: "manual" },
                             options || {});
  const r = await fetch(url, opts);
  const text = await r.text();
  let body = null;
  try {
    body = JSON.parse(text);
  } catch (e) {
    log.debug("Caught in call(): " + ((e && e.message) || e));
    // Not JSON — a page or an empty body. The text is kept.
    body = null;
  }
  log.debug("Leaving call(). status=" + r.status);
  return { status: r.status, body: body, text: text,
           location: r.headers.get("location") || "" };
}

async function api(method, path, payload) {
  log.debug("Entering api(). " + method + " " + path);
  const options = payload === undefined ? {}
    : { headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload) };
  const reply = await call(method, base + path, options);
  log.debug("Leaving api().");
  return reply;
}

async function apiAs(token, method, path) {
  log.debug("Entering apiAs(). " + method + " " + path);
  const reply = await call(method, base + path,
                           { headers: { Authorization: "Bearer " + token } });
  log.debug("Leaving apiAs().");
  return reply;
}

async function until(what, fn, limitMs) {
  log.debug("Entering until(). " + what);
  const deadline = Date.now() + (limitMs || 120000);
  for (;;) {
    const got = await fn();
    if (got) {
      log.debug("Leaving until(). Met.");
      return got;
    }
    if (Date.now() > deadline) {
      log.debug("Leaving until(). Timed out.");
      assert.fail("timed out waiting for " + what);
    }
    await new Promise(function (resolve) { setTimeout(resolve, 500); });
  }
}

// The run a rotation queued, once it has finished.
async function finished(prefix, runId) {
  log.debug("Entering finished(). " + runId);
  const detail = await until("run " + runId + " to finish", async function () {
    const r = await api("GET", prefix + "/admin-api/scheduler?run=" +
                               encodeURIComponent(runId));
    const d = r.body && r.body.detail;
    return d && (d.state === "succeeded" || d.state === "failed") ? d : null;
  });
  log.debug("Leaving finished(). " + detail.state);
  return detail;
}

async function jwksKids(prefix) {
  log.debug("Entering jwksKids().");
  const r = await api("GET", prefix + "/oauth2/jwks");
  assert.strictEqual(r.status, HttpStatus.OK, "GET " + prefix +
                     "/oauth2/jwks answered " +
                     r.status);
  log.debug("Leaving jwksKids().");
  return (r.body.keys || []).map(function (k) { return k.kid; });
}

// One JOSE unit of the realm's crypto metadata: `jose:RS256` unless named.
async function joseUnit(prefix, name) {
  log.debug("Entering joseUnit(). " + (name || "jose:RS256"));
  const wanted = name || "jose:RS256";
  const r = await api("GET", prefix + "/crypto/metadata.json");
  assert.strictEqual(r.status, HttpStatus.OK, "GET " + prefix +
                     "/crypto/metadata.json " +
                     "answered " + r.status);
  const unit = (r.body.units || []).filter(function (u) {
    return u.unit === wanted;
  })[0];
  assert.ok(unit, "the crypto metadata lists " + wanted);
  log.debug("Leaving joseUnit().");
  return unit;
}

// THE UNIT THAT SIGNS THIS REALM'S ACCESS TOKENS (#3025), asked of the
// service rather than assumed. Access tokens are ES384 by default since
// #2529 (ID Tokens too since #3598), so section 4 — which revokes the
// certificate of the key a realm token is signed with — must revoke THAT
// unit's, and
// `jose:RS256` was the wrong one. The algorithm is the crypto report's
// `accessTokens` row, which is `oauth2.accessTokenAlg()` itself (the
// setting, a named authorization server, FAPI, `keys.postQuantumSigning`);
// the unit is the one the metadata says holds that algorithm, and every
// RSA-family algorithm (RS*, PS*) signs with `jose:RS256`'s key.
async function accessTokenUnitName(prefix) {
  log.debug("Entering accessTokenUnitName().");
  const report = await api("GET", prefix + "/admin-api/crypto");
  assert.strictEqual(report.status, HttpStatus.OK, "GET " + prefix +
                     "/admin-api/crypto answered " + report.status + " " +
                     report.text.slice(0, 200));
  const row = (((report.body || {}).postQuantum || {}).signatures || [])
    .filter(function (one) {
      return one.key === "accessTokens";
    })[0];
  const alg = String(((row && row.inForce) || [])[0] || "");
  assert.ok(alg, "the crypto report names the access token's algorithm: " +
            JSON.stringify(row));
  const meta = await api("GET", prefix + "/crypto/metadata.json");
  assert.strictEqual(meta.status, HttpStatus.OK, "GET " + prefix +
                     "/crypto/metadata.json answered " + meta.status);
  const unit = (meta.body.units || []).filter(function (u) {
    return u.useCase === "jose" &&
           (u.alg === alg || (/^(RS|PS)\d+$/.test(alg) &&
                              u.unit === "jose:RS256"));
  })[0];
  assert.ok(unit, "the crypto metadata lists a JOSE unit for " + alg);
  log.debug("Leaving accessTokenUnitName(). " + alg + " is " + unit.unit);
  return unit.unit;
}

function stateOf(unit, kid) {
  log.debug("Entering stateOf().");
  const k = unit.keys.filter(function (one) { return one.kid === kid; })[0];
  log.debug("Leaving stateOf().");
  return k ? k.state : "";
}

// A console form post: since the static console (#446) the page is drawn
// from its operation's answer and the form is sent to the operation it
// mirrors (`console_signin.js`), as the console sends it — a checkbox
// column as the list it is. Answers the drawn page and the reply.
async function consolePost(consoleClient, page, path, form) {
  log.debug("Entering consolePost(). " + path);
  const drawn = await consoleClient.get(page);
  const reply = await consoleClient.act(path, form);
  log.debug("Leaving consolePost().");
  return { reply: reply, page: drawn };
}

async function crlBytes(path) {
  log.debug("Entering crlBytes(). " + path);
  const r = await fetch(base + path, { method: "GET", redirect: "manual" });
  const bytes = Buffer.from(await r.arrayBuffer());
  log.debug("Leaving crlBytes(). " + r.status + " " + bytes.length);
  return { status: r.status, bytes: bytes };
}

// A CRL's revokedCertificates entry is an ASN.1 INTEGER. Node's
// serialNumber is hex; a high bit is padded so the INTEGER stays positive.
function crlHoldsSerial(bytes, serialHex) {
  log.debug("Entering crlHoldsSerial().");
  let hex = String(serialHex || "").replace(/[^0-9a-fA-F]/g, "");
  if (hex.length % 2) {
    hex = "0" + hex;
  }
  let raw = Buffer.from(hex, "hex");
  while (raw.length > 1 && raw[0] === 0) {
    raw = raw.subarray(1);
  }
  if (raw.length && (raw[0] & 0x80)) {
    raw = Buffer.concat([Buffer.from([0x00]), raw]);
  }
  const der = Buffer.alloc(2 + raw.length);
  der[0] = 0x02;
  der[1] = raw.length;
  raw.copy(der, 2);
  const found = raw.length > 0 && bytes.indexOf(der) >= 0;
  log.debug("Leaving crlHoldsSerial(). " + found);
  return found;
}

function tokenKid(token) {
  log.debug("Entering tokenKid().");
  const header = JSON.parse(Buffer.from(String(token).split(".")[0],
    "base64url").toString("utf8"));
  log.debug("Leaving tokenKid().");
  return header.kid || "";
}

async function realmToken() {
  log.debug("Entering realmToken().");
  const regenerated = await api("POST", R +
    "/admin-api/applications/regenerate-secret",
    { application: "sts-api-client" });
  const secret = regenerated.body && regenerated.body.clientSecret;
  assert.ok(secret, "precondition: regenerating the realm's " +
    "sts-api-client secret answered " + regenerated.status);
  const minted = await call("POST", base + R + "/oauth2/token", {
    headers: { "Content-Type": "application/x-www-form-urlencoded",
               Authorization: "Basic " +
                 Buffer.from("sts-api-client:" + secret)
                   .toString("base64") },
    body: new URLSearchParams({ grant_type: "client_credentials",
                                scope: "admin:read",
                                resource: base + R + "/admin-api" })
      .toString()
  });
  const token = minted.body && minted.body.access_token;
  assert.ok(token, "precondition: the realm's token endpoint answered " +
            minted.status + " " + minted.text.slice(0, 200));
  log.debug("Leaving realmToken().");
  return token;
}

async function main() {
  log.debug("Entering main().");
  const made = await api("POST", "/admin-api/realms/create",
                         { id: REALM, domain: REALM + ".example.net",
                           name: "Key rotation test " + STAMP });
  assert.ok(made.status === HttpStatus.OK, "precondition: creating " + REALM +
            " answered " + made.status + " " + made.text.slice(0, 300));

  // --- 1. the refusals -------------------------------------------------------
  log.info("=== 1. the refusals ===");
  const unknownAction = await api("POST", R + "/admin-api/keys/twirl", {});
  check("an unknown action is 400 and names export, rotate and emergency",
        function () {
          assert.strictEqual(unknownAction.status, HttpStatus.BAD_REQUEST);
          assert.ok(/export, rotate, emergency/.test(unknownAction.text),
                    unknownAction.text.slice(0, 300));
        });
  const unknownUnit = await api("POST", R + "/admin-api/keys/rotate",
                                { units: ["jose:nope"] });
  check("an unknown unit is 400", function () {
    assert.strictEqual(unknownUnit.status, HttpStatus.BAD_REQUEST, unknownUnit
      .text);
    assert.ok(/jose:nope/.test(unknownUnit.text), unknownUnit.text);
  });
  const unconfirmed = await api("POST", R + "/admin-api/keys/emergency", {});
  check("an emergency without confirm: \"compromised\" is 400", function () {
    assert.strictEqual(unconfirmed.status, HttpStatus.BAD_REQUEST, unconfirmed
      .text);
    assert.ok(/compromised/.test(unconfirmed.text), unconfirmed.text);
  });

  // --- 2. a rotation -----------------------------------------------------------
  log.info("=== 2. a rotation ===");
  const token = await realmToken();
  await until("jose:RS256 to be made with a next key", async function () {
    const unit = await joseUnit(R);
    const hasCurrent = (unit.keys || []).some(function (k) {
      return k.state === "current";
    });
    const hasNext = (unit.keys || []).some(function (k) {
      return k.state === "next";
    });
    return hasCurrent && hasNext ? true : null;
  });
  const before = await joseUnit(R);
  const k0 = before.keys.filter(function (k) {
    return k.state === "current";
  })[0].kid;
  const accepted = await apiAs(token, "GET", R + "/admin-api/keys");
  assert.strictEqual(accepted.status, HttpStatus.OK,
                     "precondition: the realm token " +
                     "reads /admin-api/keys: " + accepted.text.slice(0, 200));
  const rotated = await api("POST", R + "/admin-api/keys/rotate",
                            { units: ["jose:RS256"] });
  check("a rotation answers 202 with the run it queued", function () {
    assert.strictEqual(rotated.status, HttpStatus.ACCEPTED, rotated.text
      .slice(0, 300));
    assert.ok(/^m-/.test(rotated.body.runId || ""), rotated.text);
  });
  const run = await finished(R, rotated.body.runId);
  check("and the run succeeds on the scheduler", function () {
    assert.strictEqual(run.state, "succeeded", JSON.stringify(run));
  });
  const after = await joseUnit(R);
  const k1 = after.keys.filter(function (k) {
    return k.state === "current";
  })[0].kid;
  const kids1 = await jwksKids(R);
  check("the JWKS carries the new current key and the retired one",
        function () {
          assert.notStrictEqual(k1, k0);
          assert.ok(kids1.indexOf(k1) >= 0 && kids1.indexOf(k0) >= 0,
                    JSON.stringify(kids1));
        });
  check("and /crypto/metadata says which is which", function () {
    assert.strictEqual(stateOf(after, k0), "retired");
    assert.strictEqual(stateOf(after, k1), "current");
  });
  const stillAccepted = await apiAs(token, "GET", R + "/admin-api/keys");
  check("an access token signed BEFORE the rotation is still accepted",
        function () {
          assert.strictEqual(stillAccepted.status, HttpStatus.OK,
                             stillAccepted.text.slice(0, 300));
        });
  check("GET /admin-api/keys reports the rotation state", function () {
    const rot = stillAccepted.body && stillAccepted.body.rotation;
    assert.ok(rot && rot.units.some(function (u) {
      return u.unit === "jose:RS256" && u.current === k1;
    }), JSON.stringify(rot && rot.units && rot.units[0]));
  });

  // --- 3. the console ------------------------------------------------------------
  log.info("=== 3. the console ===");
  const admin = "keys-admin-" + STAMP;
  const consoleClient = await signin.signInToTheConsole(base, admin, log,
                                                        { grant: "write" });
  const posted = await consolePost(consoleClient, "/admin/keys",
    "/admin/keys/rotate", { action: "rotate", units: ["xml:RS256"] });
  check("/admin/keys draws the Rotation section and its two forms",
        function () {
          assert.ok(/id="keys-rotate-selected"/.test(posted.page.text) &&
                    /id="keys-emergency"/.test(posted.page.text),
                    posted.page.text.slice(0, 200));
        });
  // The form is the operation since #446: 202 and the run it queued, where
  // the server-rendered console answered a 303 to the run's page.
  const consoleRun = String((posted.reply.json || {}).runId || "");
  check("and its Rotate form queues a run and answers it",
        function () {
          assert.strictEqual(posted.reply.status, HttpStatus.ACCEPTED,
                             posted.reply.text.slice(0, 300));
          assert.ok(/^m-/.test(consoleRun), posted.reply.text.slice(0, 300));
        });
  const consoleDone = await finished("", consoleRun);
  check("and that run succeeds", function () {
    assert.strictEqual(consoleDone.state, "succeeded",
                       JSON.stringify(consoleDone));
  });

  // --- 4. a revoked live signing certificate (#1392) -----------------------
  log.info("=== 4. a revoked live signing certificate ===");
  // The unit whose key signs the realm's access tokens (#3025): the token
  // below is one, so it is that key's certificate this section revokes.
  const tokenUnit = await accessTokenUnitName(R);
  log.info("  the realm's access tokens are signed by " + tokenUnit);
  const live = await until("the live " + tokenUnit +
                           " certificate and its next key",
    async function () {
      const unit = await joseUnit(R, tokenUnit);
      const current = (unit.keys || []).filter(function (k) {
        return k.state === "current" && k.certificate;
      })[0];
      const next = (unit.keys || []).filter(function (k) {
        return k.state === "next" && k.certificate;
      })[0];
      return current && next ? unit : null;
    });
  const liveCurrent = live.keys.filter(function (k) {
    return k.state === "current";
  })[0];
  const liveNext = live.keys.filter(function (k) {
    return k.state === "next";
  })[0];
  const liveSerial = liveCurrent && liveCurrent.certificate &&
    liveCurrent.certificate.serialNumber;
  const signedByLive = await realmToken();
  check("the token minted while the live " + tokenUnit + " certificate " +
        "was current names it", function () {
          assert.strictEqual(tokenKid(signedByLive), liveCurrent.kid);
        });
  // Revoked for a reason that is not keyCompromise (#1392, rcbj's D4): the
  // key stops signing and stays published, up to
  // signing.revokedKeyGraceLimitHours. A keyCompromise would withdraw it at
  // once and revoke the tokens it signed, which tests/signing_rotation.js
  // K13 holds in process.
  const revoke = await api("POST", R + "/admin-api/pki/revoke-certificate", {
    ca: "jose", serialHex: liveSerial, reason: "superseded"
  });
  let revokeRun = "";
  check("revoking the live " + tokenUnit + " certificate queues a rotation",
        function () {
          assert.strictEqual(revoke.status, HttpStatus.OK,
                             revoke.text.slice(0, 400));
          assert.strictEqual(revoke.body && revoke.body.ok, true);
          const why = String(revoke.body && revoke.body.why);
          assert.ok(/rotation was queued/.test(why), why.slice(0, 400));
          const found = why.match(/\(m-[^)]+\)/);
          assert.ok(found, why.slice(0, 400));
          revokeRun = found[0].slice(1, -1);
        });
  const revokeDone = await finished(R, revokeRun);
  check("and that rotation succeeds", function () {
    assert.strictEqual(revokeDone.state, "succeeded",
                       JSON.stringify(revokeDone));
  });
  const promoted = await joseUnit(R, tokenUnit);
  const promotedCurrent = promoted.keys.filter(function (k) {
    return k.state === "current";
  })[0];
  const promotedNext = promoted.keys.filter(function (k) {
    return k.state === "next";
  })[0];
  const kidsRevoked = await jwksKids(R);
  check("the published next key signs, the revoked key stays published, " +
        "and a new next key is minted", function () {
          assert.strictEqual(promotedCurrent.kid, liveNext.kid);
          assert.strictEqual(stateOf(promoted, liveCurrent.kid), "retired");
          assert.ok(kidsRevoked.indexOf(liveCurrent.kid) >= 0, JSON
            .stringify(kidsRevoked));
          assert.ok(kidsRevoked.indexOf(promotedCurrent.kid) >= 0);
          assert.ok(promotedNext && promotedNext.kid !== liveNext.kid &&
                    promotedNext.kid !== liveCurrent.kid);
          assert.ok(kidsRevoked.indexOf(promotedNext.kid) >= 0);
        });
  const crl = await crlBytes(R + "/pki/crl/" + REALM + "/jose");
  check("the JOSE CRL carries the revoked serial", function () {
    assert.strictEqual(crl.status, HttpStatus.OK, crl.bytes.length +
                       " bytes");
    assert.ok(crlHoldsSerial(crl.bytes, liveSerial),
              "serial " + liveSerial);
  });
  const stillLive = await apiAs(signedByLive, "GET", R + "/admin-api/keys");
  check("a token the revoked key signed is still accepted", function () {
    assert.strictEqual(stillLive.status, HttpStatus.OK,
                       stillLive.text.slice(0, 300));
  });
  // Polled, with a bound (#1392's review): in cluster mode the run has
  // finished on the leader, and the node this token request reaches may
  // adopt the promoted set a moment later.
  let signedAfter = null;
  try {
    signedAfter = await until("a token signed by the promoted key",
      async function () {
        const one = await realmToken();
        return tokenKid(one) === promotedCurrent.kid ? one : null;
      }, 30000);
  } catch (e) {
    // The check below fails with the kid the last token carried.
    log.debug("Caught in main(): " + ((e && e.message) || e));
    signedAfter = await realmToken();
  }
  check("the next token is signed by the promoted key", function () {
    assert.strictEqual(tokenKid(signedAfter), promotedCurrent.kid);
  });

  // --- 5. an emergency -----------------------------------------------------
  log.info("=== 5. an emergency ===");
  const em = await api("POST", R + "/admin-api/keys/emergency",
                       { confirm: "compromised" });
  check("an emergency answers 202", function () {
    assert.strictEqual(em.status, HttpStatus.ACCEPTED, em.text.slice(0, 300));
    assert.strictEqual(em.body.emergency, true);
  });
  const emRun = await finished(R, em.body.runId);
  check("and its run succeeds", function () {
    assert.strictEqual(emRun.state, "succeeded", JSON.stringify(emRun));
  });
  const kids2 = await jwksKids(R);
  const afterEm = await joseUnit(R);
  check("neither old key is in the JWKS or the document any more",
        function () {
          assert.ok(kids2.indexOf(k0) < 0 && kids2.indexOf(k1) < 0,
                    JSON.stringify(kids2));
          assert.strictEqual(stateOf(afterEm, k0), "");
          assert.strictEqual(stateOf(afterEm, k1), "");
        });
  const refused = await apiAs(token, "GET", R + "/admin-api/keys");
  check("and the token signed before is refused", function () {
    assert.strictEqual(refused.status, HttpStatus.UNAUTHORIZED, refused.text
      .slice(0, 300));
  });

  log.info("sts_key_rotation: " + checks + " check(s) passed.");
  log.debug("Leaving main().");
}

main().catch(function (e) {
  log.error("sts_key_rotation FAILED: " + ((e && e.stack) || e));
  process.exit(1);
});
