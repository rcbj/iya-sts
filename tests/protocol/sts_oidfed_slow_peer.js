// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_oidfed_slow_peer.js
//
// ===========================================================================
// AN OPENID FEDERATION PEER THAT IS SLOW HOLDS UP NOBODY ELSE.
//
// An administrator's `resolve` fetches from other entities. In a throwaway
// development realm whose Trust Anchor is this job's own https listener,
// which takes its time:
//
//   1. a resolution of an entity there goes on while the realm's register
//      is written (a subordinate added), which is answered at once;
//   2. a peer that never answers in time makes the resolution a refusal, and
//      the register was written meanwhile;
//   3. what is resolved afresh is what the resolve endpoint answers after.
//
// The listener is on `OUTBOUND_TEST_HOST` (or `GNAP_PUSH_HOST`), with a
// self-signed certificate: the realm has
// `federation.outboundSkipTlsVerification` on, which only a development
// realm may.
//
// OWNED HERE (local: true).
// ===========================================================================

const assert = require("assert");
const https = require("https");
const K = require("./oauth_wire_kit.js").kit("sts_oidfed_slow_peer");
const testCa = require("./outbound_test_ca.js");
const HttpStatus = require('../../common/http_status');

const log = K.log;
const SLOW_MS = 4000;

// The anchor `/ta` and the leaf `/leaf` beneath it, each answer after
// `delayMs`.
async function peers() {
  log.debug("Entering peers().");
  const own = await testCa.selfSignedCertificate(K.HOST);
  const made = { delayMs: 0, asked: 0 };
  const keys = { ta: K.keyPair("ES256", "ta-" + K.STAMP),
                 leaf: K.keyPair("ES256", "leaf-" + K.STAMP) };
  const id = function (name) {
    log.debug("Entering id().");
    log.debug("Leaving id().");
    return made.origin + "/" + name;
  };
  const signed = function (by, claims) {
    log.debug("Entering signed(). " + by);
    const now = Math.floor(Date.now() / 1000);
    log.debug("Leaving signed().");
    return K.jws("ES256", { typ: "entity-statement+jwt", kid: keys[by].kid },
                 Object.assign({ iss: id(by), iat: now - 5, exp: now + 3600 },
                               claims), keys[by]);
  };
  const body = function (path, sub) {
    log.debug("Entering body(). " + path);
    const jwks = function (name) {
      return { keys: [keys[name].jwk] };
    };
    let out = "";
    if (path === "/ta/.well-known/openid-federation") {
      out = signed("ta", { sub: id("ta"), jwks: jwks("ta"),
        metadata: { federation_entity: {
          federation_fetch_endpoint: id("ta") + "/fetch" } } });
    } else if (path === "/leaf/.well-known/openid-federation") {
      out = signed("leaf", { sub: id("leaf"), jwks: jwks("leaf"),
        authority_hints: [id("ta")],
        metadata: { federation_entity: { organization_name: "Leaf" } } });
    } else if (path === "/ta/fetch" && sub === id("leaf")) {
      out = signed("ta", { sub: sub, jwks: jwks("leaf") });
    }
    log.debug("Leaving body().");
    return out;
  };
  const server = https.createServer({ key: own.key, cert: own.cert },
                                    function (req, res) {
    const url = new URL(req.url, "https://peer.invalid");
    made.asked += 1;
    setTimeout(function () {
      const text = body(url.pathname, url.searchParams.get("sub"));
      res.writeHead(text ? HttpStatus.OK : HttpStatus.NOT_FOUND,
                    { "Content-Type": "application/entity-statement+jwt" });
      res.end(text);
    }, made.delayMs);
  });
  await new Promise(function (resolve) {
    server.listen(0, "0.0.0.0", resolve);
  });
  made.origin = "https://" + K.HOST + ":" + server.address().port;
  made.ta = { id: id("ta"), jwks: { keys: [keys.ta.jwk] } };
  made.leaf = id("leaf");
  made.close = function () {
    log.debug("Entering close().");
    server.close();
    log.debug("Leaving close().");
  };
  log.debug("Leaving peers(). " + made.origin);
  return made;
}

async function test() {
  log.debug("Entering test().");
  const realm = await K.realm("ofw", "development");
  const at = K.rb(realm) + "/admin-api/oidfed/";
  await K.set(realm, "federation.outboundSkipTlsVerification", "true");
  const fed = await peers();
  const subordinate = async function (name) {
    log.debug("Entering subordinate(). " + name);
    const began = Date.now();
    const r = await K.send(at + "add-subordinate", { json: {
      entityId: "https://" + name + ".example.test",
      jwks: { keys: [K.keyPair("ES256", name).jwk] } } });
    log.debug("Leaving subordinate(). " + r.status);
    return { r: r, ms: Date.now() - began };
  };
  // A resolution begun, and a subordinate added once a peer is asked.
  const during = async function (name) {
    log.debug("Entering during(). " + name);
    fed.asked = 0;
    let ended = false;
    const resolving = K.send(at + "resolve", { json: { sub: fed.leaf } })
      .then(function (r) {
        ended = true;
        return r;
      });
    for (let i = 0; i < 200 && !fed.asked; i += 1) {
      await new Promise(function (resolve) {
        setTimeout(resolve, 25);
      });
    }
    assert.ok(fed.asked, "the peer was asked");
    const added = await subordinate(name);
    const waiting = !ended;
    log.debug("Leaving during().");
    return { added: added, waiting: waiting, resolved: await resolving };
  };
  try {
    await K.ok(at + "add-trust-anchor", { entityId: fed.ta.id,
      jwks: fed.ta.jwks }, "named the peer's Trust Anchor");
    fed.delayMs = SLOW_MS;
    const slow = await during("one");
    K.check("1. the register is written while a slow peer is waited for",
            function () {
      assert.strictEqual(slow.added.r.status, HttpStatus.OK,
                         K.shown(slow.added.r));
      assert.ok(slow.waiting, "the resolution had ended after " +
                slow.added.ms + " ms");
      assert.ok(slow.added.ms < SLOW_MS, slow.added.ms + " ms");
    });
    K.check("1. and the resolution is made", function () {
      assert.strictEqual(slow.resolved.status, HttpStatus.OK,
                         K.shown(slow.resolved));
    });

    await K.set(realm, "oidfed.fetchTimeoutMs", "3000");
    const silent = await during("two");
    K.check("2. a peer that does not answer in time refuses the resolution, " +
            "and not the write made meanwhile", function () {
      assert.strictEqual(silent.resolved.status, HttpStatus.BAD_REQUEST,
                         K.shown(silent.resolved));
      assert.strictEqual(silent.added.r.status, HttpStatus.OK,
                         K.shown(silent.added.r));
      assert.ok(silent.waiting, silent.added.ms + " ms");
    });

    fed.delayMs = 0;
    const again = await K.send(at + "resolve", { json: { sub: fed.leaf } });
    assert.strictEqual(again.status, HttpStatus.OK, K.shown(again));
    const own = K.decode((await K.send(K.rb(realm) +
      "/.well-known/openid-federation")).text).payload;
    const endpoint = own.metadata.federation_entity
      .federation_resolve_endpoint;
    const asked = await K.send(endpoint + "?sub=" +
      encodeURIComponent(fed.leaf) + "&trust_anchor=" +
      encodeURIComponent(fed.ta.id));
    K.check("3. what was resolved afresh is what the resolve endpoint " +
            "answers", function () {
      assert.strictEqual(asked.status, HttpStatus.OK, K.shown(asked));
      assert.strictEqual(K.decode(asked.text).payload.sub, fed.leaf);
    });
  } finally {
    fed.close();
  }
  log.debug("Leaving test().");
}

K.main(test, 4);
