// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
// ---------------------------------------------------------------------------
// File: sts_large_request_headers.js
//
// A REQUEST WHOSE HEADERS HOLD POST-QUANTUM TOKENS IS ANSWERED (#3235). An
// access token and a DPoP proof both signed with ML-DSA-87 are about 18,000
// characters, past the 16 KiB node's HTTP/1.1 parser stops at by default, and
// this service answered 431 to a request made with algorithms it offers.
//
//   1. for ES256, ML-DSA-65, ML-DSA-87 and SLH-DSA-SHA2-128s (the largest
//      signature this service makes): a DPoP-bound access token signed with
//      it, and a proof signed with it, are answered 200 at UserInfo over
//      HTTP/1.1 and over HTTP/2; the last two pairs are over 16 KiB, or the
//      job would be proving nothing
//   2. with 60 KB of headers a request reaches the handler, which refuses
//      the token (401) — through a request worker where the service has them
//   3. past 64 KiB the answer over HTTP/1.1 is 431, and over HTTP/2 the
//      stream is refused and the same connection answers the next request
//
// It runs in a throwaway realm in development mode, for the password grant,
// and changes no process-wide setting.
//
// OWNED HERE (local: true): this repository's own main port.
// ---------------------------------------------------------------------------

const assert = require("assert");
const crypto = require("crypto");
const http2 = require("http2");
const https = require("https");
const names = require("./random_username.js");
const serviceTrust = require("../tools/service_trust.js");
const HttpStatus = require('../../common/http_status');

var appconfig;
let appconfigProblem = null;
try {
  appconfig = require(process.env.CONFIG_FILE);
} catch (e) {
  // The launchers always set CONFIG_FILE; a hand run without one still loads.
  appconfigProblem = e;
  appconfig = {};
}
var bunyan = require("bunyan");
var log = bunyan.createLogger({ name: "sts_large_request_headers",
                                level: appconfig.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug("CONFIG_FILE could not be read, so the configuration is empty: " +
            appconfigProblem.message);
}

var stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
var base = String(process.env.OID4VCI_ISSUER_URL ||
                  stsUrl.replace(/\/sts\/?$/, "")).replace(/\/+$/, "");
const TARGET = new URL(base);
const REALM = ("hdr-" + names.runStamp()).toLowerCase()
  .replace(/[^a-z0-9-]/g, "").slice(0, 31);
const WHERE = base + "/realm/" + REALM;
const ALGS = [["ES256", "ec"], ["ML-DSA-65", "ml-dsa-65"],
              ["ML-DSA-87", "ml-dsa-87"],
              ["SLH-DSA-SHA2-128s", "slh-dsa-sha2-128s"]];
const PAST_DEFAULT = ["ML-DSA-87", "SLH-DSA-SHA2-128s"];
const NODE_DEFAULT = 16384;

let checks = 0;
function check(what, fn) {
  log.debug("Entering check().");
  fn();
  checks += 1;
  log.info("  [ok] " + what);
  log.debug("Leaving check().");
}

// One HTTP/1.1 request on a connection of its own.
function h1(method, url, headers, body) {
  log.debug("Entering h1(). " + method);
  const at = new URL(url);
  log.debug("Leaving h1().");
  return new Promise(function (resolve, reject) {
    const req = https.request({ method: method, hostname: at.hostname,
      port: at.port, path: at.pathname, headers: headers, agent: false,
      ca: serviceTrust.trustedCa(), ALPNProtocols: ["http/1.1"] },
    function (res) {
      let raw = "";
      res.on("data", function (c) {
        raw += c;
      });
      res.on("end", function () {
        resolve({ status: res.statusCode, headers: res.headers, raw: raw });
      });
    });
    req.on("error", reject);
    req.end(body);
  });
}

// One GET over HTTP/2 on a session of its own.
function h2(url, headers) {
  log.debug("Entering h2().");
  log.debug("Leaving h2().");
  return new Promise(function (resolve, reject) {
    const session = http2.connect(base, { ca: serviceTrust.trustedCa() });
    session.on("error", reject);
    const stream = session.request(Object.assign(
      { ":path": new URL(url).pathname }, headers));
    let raw = "";
    let answered = {};
    stream.on("response", function (h) {
      answered = h;
    });
    stream.on("data", function (c) {
      raw += c;
    });
    stream.on("end", function () {
      session.close();
      resolve({ status: answered[":status"], headers: answered, raw: raw });
    });
    stream.on("error", reject);
    stream.end();
  });
}

// 70 KB of headers and then a small request, on ONE HTTP/2 session: what
// became of each, a status or an error's code.
async function refusedThenServed() {
  log.debug("Entering refusedThenServed().");
  // Node's own CLIENT stops at 64 KiB unless told otherwise, and reports it
  // as a refused stream: without this the request would never be sent.
  const session = http2.connect(base, { ca: serviceTrust.trustedCa(),
                                        maxSendHeaderBlockLength: 1048576 });
  let failed = "";
  session.on("error", function (e) {
    failed = String(e.code || e.message);
  });
  const ask = function (bytes) {
    log.debug("Entering ask(). " + bytes);
    log.debug("Leaving ask().");
    return new Promise(function (resolve) {
      const stream = session.request({
        ":path": new URL(WHERE + "/oauth2/userinfo").pathname,
        authorization: "Bearer " + "x".repeat(bytes) });
      stream.on("response", function (h) {
        resolve(h[":status"]);
      });
      stream.on("error", function (e) {
        resolve(String(e.code));
      });
      stream.resume();
      stream.end();
    });
  };
  // The bound holds a client that has been told of it, so one request goes
  // first: what a client sends before that is not held to it.
  await ask(100);
  const first = await ask(70000);
  const second = failed ? failed : await ask(100);
  session.close();
  log.debug("Leaving refusedThenServed().");
  return { first: first, second: second };
}

async function api(path, payload) {
  log.debug("Entering api(). " + path);
  const r = await fetch(base + path, { method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload) });
  const raw = await r.text();
  assert.strictEqual(r.status, HttpStatus.OK, path + ": " +
                     raw.slice(0, 300));
  log.debug("Leaving api().");
}

// A DPoP client: one key, and the nonce the service last handed it.
function dpopClient(alg, kind) {
  log.debug("Entering dpopClient(). " + alg);
  const pair = kind === "ec"
    ? crypto.generateKeyPairSync("ec", { namedCurve: "P-256" })
    : crypto.generateKeyPairSync(/** @type {any} */ (kind));
  const exported = pair.publicKey.export({ format: "jwk" });
  const jwk = kind === "ec" ? exported
    : { kty: "AKP", alg: alg, pub: exported.pub };
  let nonce = "";
  const b64 = function (value) {
    log.debug("Entering b64().");
    log.debug("Leaving b64().");
    return Buffer.from(JSON.stringify(value)).toString("base64url");
  };
  const proof = function (method, url, extra) {
    log.debug("Entering proof(). " + method);
    const input = b64({ typ: "dpop+jwt", alg: alg, jwk: jwk }) + "." +
      b64(Object.assign({ jti: crypto.randomUUID(), htu: url, htm: method,
        iat: Math.floor(Date.now() / 1000) }, nonce ? { nonce: nonce } : {},
      extra));
    const signature = kind === "ec"
      ? crypto.sign("sha256", Buffer.from(input),
                    { key: pair.privateKey, dsaEncoding: "ieee-p1363" })
      : crypto.sign(null, Buffer.from(input), pair.privateKey);
    log.debug("Leaving proof().");
    return input + "." + signature.toString("base64url");
  };
  log.debug("Leaving dpopClient().");
  return {
    // Sent again once when the answer hands out a nonce to use.
    send: async function (method, url, extra, act) {
      log.debug("Entering send(). " + method);
      let r = null;
      for (let i = 0; i < 2; i += 1) {
        const one = proof(method, url, extra);
        r = Object.assign(await act(one), { proof: one });
        const given = r.headers["dpop-nonce"];
        if (r.status === HttpStatus.OK || !given || given === nonce) {
          break;
        }
        nonce = given;
      }
      log.debug("Leaving send().");
      return r;
    }
  };
}

async function test() {
  log.debug("Entering test().");
  assert.strictEqual(TARGET.protocol, "https:", base + " is not HTTPS");
  await api("/admin-api/realms/create", { id: REALM,
    domain: REALM + ".example.net", name: "Large headers" });
  const realmApi = "/realm/" + REALM + "/admin-api/config/set";
  await api(realmApi, { key: "global.mode", value: "development" });

  log.info("=== 1. a DPoP-bound token and its proof, in each algorithm ===");
  for (const [alg, kind] of ALGS) {
    await api(realmApi, { key: "oauth2.accessTokenSigningAlg", value: alg });
    const client = dpopClient(alg, kind);
    const issued = await client.send("POST", WHERE + "/oauth2/token", {},
      function (proof) {
        return h1("POST", WHERE + "/oauth2/token",
          { "content-type": "application/x-www-form-urlencoded",
            dpop: proof }, new URLSearchParams({ grant_type: "password",
            client_id: "hdr-client", username: "alice", password: "x",
            scope: "openid" }).toString());
      });
    assert.strictEqual(issued.status, HttpStatus.OK, alg + " token: " +
                       issued.raw.slice(0, 300));
    const token = JSON.parse(issued.raw).access_token;
    check(alg + ": the access token is signed with it", function () {
      assert.strictEqual(JSON.parse(Buffer.from(token.split(".")[0],
        "base64url").toString("utf8")).alg, alg);
    });
    const url = WHERE + "/oauth2/userinfo";
    const ath = crypto.createHash("sha256").update(token)
      .digest("base64url");
    for (const [name, get] of [["HTTP/1.1", function (headers) {
      return h1("GET", url, headers);
    }], ["HTTP/2", function (headers) {
      return h2(url, headers);
    }]]) {
      const r = await client.send("GET", url, { ath: ath },
        function (proof) {
          return get({ authorization: "DPoP " + token, dpop: proof });
        });
      const size = token.length + r.proof.length;
      check(alg + " over " + name + ": " + size + " characters of token " +
            "and proof are answered 200", function () {
        assert.strictEqual(r.status, HttpStatus.OK, r.status + " " +
                           r.raw.slice(0, 300));
        assert.ok(PAST_DEFAULT.indexOf(alg) < 0 || size > NODE_DEFAULT,
                  "the pair is not past 16 KiB: " + size);
      });
    }
  }

  log.info("=== 2. how far it goes ===");
  for (const [name, get] of [["HTTP/1.1", h1.bind(null, "GET")],
                             ["HTTP/2", h2]]) {
    const r = await get(WHERE + "/oauth2/userinfo",
                        { authorization: "Bearer " + "x".repeat(60000) });
    check("60 KB of headers over " + name + " reach the handler, which " +
          "refuses the token", function () {
      assert.strictEqual(r.status, HttpStatus.UNAUTHORIZED, r.status + " " +
                         r.raw.slice(0, 300));
    });
  }
  const over = await h1("GET", WHERE + "/oauth2/userinfo",
                        { authorization: "Bearer " + "x".repeat(70000) });
  check("past 64 KiB the answer over HTTP/1.1 is 431", function () {
    assert.strictEqual(over.status, 431, String(over.status));
  });
  const both = await refusedThenServed();
  check("and over HTTP/2 the stream is refused, and the same connection " +
        "answers the next request", function () {
    assert.strictEqual(both.first, "ERR_HTTP2_STREAM_ERROR", both.first);
    assert.strictEqual(both.second, HttpStatus.UNAUTHORIZED,
                       String(both.second));
  });
  log.info("sts_large_request_headers: " + checks + " checks passed.");
  log.debug("Leaving test().");
}

// THE REALMS THIS JOB MADE, REMOVED AT ITS END ONLY WHEN ASKED
// (STS_TEST_REMOVE_REALMS=1, a hand run against a probe that many jobs
// share and whose directory would otherwise fill). The suite does not ask:
// no job removes a realm on a shared run (tests/CLAUDE.md).
async function removeRealms() {
  log.debug("Entering removeRealms().");
  if (process.env.STS_TEST_REMOVE_REALMS !== "1") {
    log.debug("Leaving removeRealms(). Not asked.");
    return;
  }
  for (const id of [REALM]) {
    try {
      const r = await fetch(base + "/admin-api/realms/remove", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ id: id }) });
      log.info("removed the realm " + id + ": " + r.status);
    } catch (e) {
      log.debug("Caught in removeRealms(): " + ((e && e.message) || e));
      // A realm left behind is litter, not a failure of what was tested.
      log.warn("could not remove the realm " + id);
    }
  }
  log.debug("Leaving removeRealms().");
}

test().finally(removeRealms).then(function () {
  log.info("Test completed successfully.");
}).catch(function (e) {
  log.error("sts_large_request_headers FAILED: " + ((e && e.stack) || e));
  process.exit(1);
});
