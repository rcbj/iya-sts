// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_oidfed_peers.js
//
// ===========================================================================
// OPENID FEDERATION WITH ENTITIES THAT ARE SOMEBODY ELSE'S, OVER THE WIRE
// (#132, #136; #444 D12, phase 7).
//
// Every other OpenID Federation job uses realms of the service under test,
// which it resolves without a request. The entities here are this job's own,
// each at a path of one https listener it runs, so every statement about
// them is one the service has to FETCH, and the listener counts what it was
// asked for. In a throwaway development realm that names the listener's
// Trust Anchor:
//
//   F. a leaf resolved through an Intermediate to the anchor, the anchor's
//      metadata policy applied (oidfed_trust_chain 1a, 3b), and the same
//      by an anchor from a key-set truststore, whose keys decide it;
//   B. what bounds a resolution (18.1): a configuration of the wrong media
//      type (3c), a loop of hints (4a), `oidfed.maxAuthorityHints` (4b),
//      `oidfed.maxFetchesPerResolution` (4c), a max_path_length (5a),
//      `oidfed.fetchMaxBytes`, `oidfed.fetchTimeoutMs`; and the
//      realm's settings written while a peer is waited for;
//   C. THE ENTITY COLLECTION over a foreign Intermediate beneath the realm:
//      with `oidfed.collectionMaxFetches` 0 its list is not asked for and
//      its leaf not collected (oidfed_extensions 5e); with a budget it is;
//   O. THIS SERVICE AS THE RELYING PARTY OF A FOREIGN OPENID PROVIDER
//      (oidfed_rp 1-4): one whose metadata names no issuer is its Entity
//      Identifier, the request object addressed to that and the client
//      assertion to the token endpoint; an issuer naming somebody else is
//      refused (STS-FED-0149); the realm's metadata declares each scope its
//      enabled relationships ask for, once.
//
// The listener is on `OUTBOUND_TEST_HOST` (or `GNAP_PUSH_HOST`), the name
// the service reaches this job by, with a self-signed certificate: the realm
// has `federation.outboundSkipTlsVerification` on, which only a development
// realm may.
//
// OWNED HERE (local: true).
// ===========================================================================

const assert = require("assert");
const https = require("https");
const K = require("./oauth_wire_kit.js").kit("sts_oidfed_peers");
const testCa = require("./outbound_test_ca.js");
const HttpStatus = require('../../common/http_status');

const log = K.log;
const STATEMENT = "application/entity-statement+jwt";

// ----------------------------------------------------------- THE ENTITIES
// `entity(name, o)` puts one entity at `<origin>/<name>`; `o` names its
// superiors (`under`, or `hints` as they stand), its metadata, what its
// superior says about it (`about`), and how its configuration is served
// (`type`, `delayMs`).
async function federation() {
  log.debug("Entering federation().");
  const own = await testCa.selfSignedCertificate(K.HOST);
  const entities = {};
  const hits = [];
  const answer = function (req, res) {
    log.debug("Entering answer(). " + req.url);
    const url = new URL(req.url, "https://peer.invalid");
    const parts = url.pathname.split("/");
    const name = parts[1];
    const rest = "/" + parts.slice(2).join("/");
    const e = Object.prototype.hasOwnProperty.call(entities, name)
      ? entities[name] : null;
    hits.push(name + rest);
    if (e && rest === "/token") {
      let text = "";
      req.on("data", function (chunk) {
        text += chunk;
      });
      req.on("end", function () {
        e.asked = new URLSearchParams(text);
        res.writeHead(HttpStatus.BAD_REQUEST,
                      { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "invalid_grant" }));
      });
      log.debug("Leaving answer(). A token request.");
      return;
    }
    let body = "";
    let type = STATEMENT;
    if (e && rest === "/.well-known/openid-federation") {
      body = e.configuration();
      type = e.type || STATEMENT;
    } else if (e && rest === "/fetch") {
      body = e.statement(url.searchParams.get("sub"));
    } else if (e && rest === "/list") {
      body = JSON.stringify(e.children().map(function (one) {
        return one.id;
      }));
      type = "application/json";
    }
    setTimeout(function () {
      res.writeHead(body ? HttpStatus.OK : HttpStatus.NOT_FOUND,
                    { "Content-Type": type });
      res.end(body);
    }, (e && e.delayMs) || 0);
    log.debug("Leaving answer().");
  };
  const server = https.createServer({ key: own.key, cert: own.cert }, answer);
  await new Promise(function (resolve) {
    server.listen(0, "0.0.0.0", resolve);
  });
  const origin = "https://" + K.HOST + ":" + server.address().port;
  const signed = function (key, claims) {
    log.debug("Entering signed().");
    const now = Math.floor(Date.now() / 1000);
    log.debug("Leaving signed().");
    return K.jws("ES256", { typ: "entity-statement+jwt", kid: key.kid },
                 Object.assign({ iat: now - 5, exp: now + 3600 }, claims),
                 key);
  };
  const entity = function (name, o) {
    log.debug("Entering entity(). " + name);
    const key = K.keyPair("ES256", name + "-" + K.STAMP);
    const id = origin + "/" + name;
    const e = Object.assign({ id: id, key: key,
                              jwks: { keys: [key.jwk] } }, o);
    e.children = function () {
      log.debug("Entering children().");
      log.debug("Leaving children().");
      return Object.keys(entities).map(function (n) {
        return entities[n];
      }).filter(function (one) {
        return (one.under || []).indexOf(name) >= 0;
      });
    };
    e.configuration = function () {
      log.debug("Entering configuration().");
      const hints = o.hints || (o.under || []).map(function (n) {
        return origin + "/" + n;
      });
      log.debug("Leaving configuration().");
      return signed(key, Object.assign({ iss: id, sub: id, jwks: e.jwks,
        metadata: o.metadata || { federation_entity: {
          federation_fetch_endpoint: id + "/fetch",
          federation_list_endpoint: id + "/list",
          organization_name: name } } },
        hints.length ? { authority_hints: hints } : {}));
    };
    e.statement = function (sub) {
      log.debug("Entering statement().");
      const child = e.children().filter(function (one) {
        return one.id === sub;
      })[0];
      log.debug("Leaving statement().");
      return child ? signed(key, Object.assign({ iss: id, sub: sub,
        jwks: child.jwks }, child.about || {})) : "";
    };
    entities[name] = e;
    log.debug("Leaving entity().");
    return e;
  };
  log.debug("Leaving federation(). " + origin);
  return { origin: origin, entity: entity, hits: hits,
           close: function () {
             server.close();
           } };
}

function rp(id, extra) {
  log.debug("Entering rp().");
  log.debug("Leaving rp().");
  return { openid_relying_party: Object.assign({
    client_name: "Leaf " + K.STAMP, redirect_uris: [id + "/cb"],
    token_endpoint_auth_method: "private_key_jwt",
    logo_uri: id + "/logo.png" }, extra || {}) };
}

// ------------------------------------------------------------------- O
async function partner(realm, fed) {
  log.debug("Entering partner().");
  log.info("=== O. this service as a foreign OP's relying party ===");
  const provider = function (name, extra) {
    log.debug("Entering provider(). " + name);
    const id = fed.origin + "/" + name;
    log.debug("Leaving provider().");
    return fed.entity(name, { under: ["int"], metadata: {
      openid_provider: Object.assign({
        authorization_endpoint: id + "/authorize",
        token_endpoint: id + "/token",
        jwks: { keys: [K.keyPair("ES256", name + "-op").jwk] },
        response_types_supported: ["code"],
        subject_types_supported: ["public"],
        id_token_signing_alg_values_supported: ["ES256"],
        client_registration_types_supported: ["automatic"],
        request_object_signing_alg_values_supported: ["RS256", "PS256",
                                                      "ES256"]
      }, extra || {}) } });
  };
  const op = provider("op");
  const other = provider("other",
                         { issuer: "https://elsewhere.example.test" });
  const at = K.rb(realm) + "/admin-api/federation/";
  const relate = async function (id, peer, scope, enabled) {
    log.debug("Entering relate(). " + id);
    await K.ok(at + "create", { id: id, role: "service-provider",
      protocol: "oidc", peer: peer.id }, "created " + id);
    await K.ok(at + "set", { id: id, field: "fedTrustAnchor",
                             value: fed.origin + "/ta" }, "anchored " + id);
    await K.ok(at + "set", { id: id, field: "fedScope", value: scope },
               "scoped " + id);
    if (enabled) {
      await K.ok(at + "enable", { id: id }, "enabled " + id);
    }
    log.debug("Leaving relate().");
  };
  await relate("op-a", op, "openid profile email", true);
  await relate("op-b", other, "openid email phone", true);
  await relate("op-off", op, "openid address", false);
  const own = K.decode((await K.send(K.rb(realm) +
    "/.well-known/openid-federation")).text).payload;
  const md = own.metadata.openid_relying_party;
  K.check("O1. the realm's metadata declares every scope its enabled " +
          "relationships ask for, once, and none of a disabled one's",
          function () {
    assert.ok(md, JSON.stringify(Object.keys(own.metadata)));
    assert.deepStrictEqual(md.scope.split(" ").sort(),
                           ["email", "openid", "phone", "profile"]);
    assert.strictEqual(md.redirect_uris.length, 2,
                       JSON.stringify(md.redirect_uris));
  });
  const browser = K.browser();
  const first = await browser.go(K.rb(realm) + "/federation/login/op-a");
  assert.strictEqual(first.status, HttpStatus.FOUND, K.shown(first));
  const asked = new URL(first.location);
  const request = K.decode(asked.searchParams.get("request"));
  K.check("O2. an OP that names no issuer is its Entity Identifier: the " +
          "request object is addressed to that alone", function () {
    assert.strictEqual(asked.origin + asked.pathname, op.id + "/authorize");
    assert.strictEqual(request.payload.aud, op.id);
    assert.strictEqual(request.payload.iss, own.iss);
  });
  const state = request.payload.state || asked.searchParams.get("state");
  const back = await browser.go(request.payload.redirect_uri + "?code=c-" +
    K.rand() + "&state=" + encodeURIComponent(state) + "&iss=" +
    encodeURIComponent(op.id));
  K.check("O3. its client assertion is addressed to the token endpoint, as " +
          "one string (Connect Core 9), and the refusal there signs nobody " +
          "in", function () {
    assert.ok(op.asked, K.shown(back));
    const claims = K.decode(op.asked.get("client_assertion")).payload;
    assert.strictEqual(claims.aud, op.id + "/token");
    assert.strictEqual(claims.iss, own.iss);
    assert.strictEqual(claims.sub, own.iss);
    assert.ok(back.status >= HttpStatus.BAD_REQUEST, K.shown(back));
  });
  const wrong = await K.coded(realm, "STS-FED-0149", function () {
    return K.send(K.rb(realm) + "/federation/login/op-b");
  });
  K.check("O4. an issuer naming somebody else is refused (STS-FED-0149)",
          function () {
    assert.ok(wrong.answer.status >= HttpStatus.BAD_REQUEST,
              K.shown(wrong.answer));
    assert.ok(wrong.rose >= 1);
  });
  log.debug("Leaving partner().");
}

async function test() {
  log.debug("Entering test().");
  const realm = await K.realm("ofh", "development");
  const at = K.rb(realm) + "/admin-api/oidfed/";
  await K.set(realm, "federation.outboundSkipTlsVerification", "true");
  const fed = await federation();
  const resolve = async function (one) {
    log.debug("Entering resolve(). " + one.id);
    fed.hits.length = 0;
    const r = await K.send(at + "resolve", { json: { sub: one.id } });
    log.debug("Leaving resolve(). " + r.status);
    return { r: r, hits: fed.hits.slice() };
  };
  const refused = function (got, pattern) {
    log.debug("Entering refused().");
    assert.strictEqual(got.r.status, HttpStatus.BAD_REQUEST, K.shown(got.r));
    assert.ok(pattern.test(got.r.text), K.shown(got.r));
    log.debug("Leaving refused().");
  };
  try {
    const ta = fed.entity("ta", {});
    fed.entity("int", { under: ["ta"], about: { metadata_policy: {
      openid_relying_party: { contacts: { add: ["ops@ta.example.test"] },
        token_endpoint_auth_method: { one_of: ["private_key_jwt"] } } } } });
    const leaf = fed.entity("leaf", { under: ["int"],
                                      metadata: rp(fed.origin + "/leaf") });
    await K.ok(at + "add-trust-anchor", { entityId: ta.id, jwks: ta.jwks },
               "named the peer's Trust Anchor");

    log.info("=== F. a chain that is fetched ===");
    let got = await resolve(leaf);
    K.check("F1. a leaf resolves through its Intermediate to the anchor, " +
            "each statement fetched where its issuer serves it", function () {
      assert.strictEqual(got.r.status, HttpStatus.OK, K.shown(got.r));
      ["leaf/.well-known/openid-federation",
       "int/.well-known/openid-federation", "int/fetch",
       "ta/fetch"].forEach(function (path) {
        assert.ok(got.hits.indexOf(path) >= 0, path + " of " + got.hits);
      });
      assert.ok(got.r.text.indexOf(ta.id) >= 0);
    });
    K.check("F2. its metadata is read through the anchor's policy",
            function () {
      assert.ok(got.r.text.indexOf("ops@ta.example.test") >= 0,
                K.shown(got.r));
    });

    const second = await K.realm("ofk", "development");
    await K.set(second, "federation.outboundSkipTlsVerification", "true");
    const stores = function (action, body) {
      log.debug("Entering stores(). " + action);
      log.debug("Leaving stores().");
      return K.ok(K.rb(second) + "/admin-api/truststores/" + action, body,
                  action);
    };
    const there = function () {
      log.debug("Entering there().");
      log.debug("Leaving there().");
      return K.send(K.rb(second) + "/admin-api/oidfed/resolve",
                    { json: { sub: leaf.id } });
    };
    await stores("create", { name: "peer-anchor", kind: "jwks",
      party: "oidfed-anchor:" + ta.id,
      jwks: { keys: [K.keyPair("ES256", ta.key.kid).jwk] } });
    const before = await there();
    await stores("assign", { useCase: "oidfed-anchor",
      truststores: ["registered-keys", "peer-anchor"] });
    const mistaken = await there();
    await stores("set-keys", { name: "peer-anchor", jwks: ta.jwks });
    const held = await there();
    K.check("F3. an anchor from a key-set truststore decides the same " +
            "chain: not before the use case names it, not with a key that " +
            "is not the anchor's, and with the anchor's own", function () {
      assert.strictEqual(before.status, HttpStatus.BAD_REQUEST,
                         K.shown(before));
      assert.strictEqual(mistaken.status, HttpStatus.BAD_REQUEST,
                         K.shown(mistaken));
      assert.strictEqual(held.status, HttpStatus.OK, K.shown(held));
    });

    log.info("=== B. what bounds a resolution ===");
    const typed = fed.entity("typed", { under: ["int"],
      type: "application/jwt", metadata: rp(fed.origin + "/typed") });
    got = await resolve(typed);
    K.check("B1. a configuration served as another media type is not used",
            function () {
      refused(got, /entity-statement\+jwt/);
    });
    const loop = fed.entity("loopa", { under: ["loopb"] });
    fed.entity("loopb", { under: ["loopa"] });
    got = await resolve(loop);
    K.check("B2. a loop of authority hints ends, unresolved", function () {
      refused(got, /loop/);
      assert.ok(got.hits.length <= 10, String(got.hits));
    });
    const hints = [1, 2, 3, 4, 5, 6, 7].map(function (n) {
      return fed.origin + "/nobody" + n;
    });
    const many = fed.entity("many", { under: ["int"],
      hints: hints.concat([fed.origin + "/int"]),
      metadata: rp(fed.origin + "/many") });
    await K.set(realm, "oidfed.maxAuthorityHints", "3");
    got = await resolve(many);
    const few = got;
    await K.set(realm, "oidfed.maxAuthorityHints", "10");
    got = await resolve(many);
    await K.unset(realm, "oidfed.maxAuthorityHints");
    K.check("B3. oidfed.maxAuthorityHints hints are followed and no more: " +
            "the one that leads anywhere is the eighth", function () {
      refused(few, /only the first 3/);
      assert.ok(few.hits.length <= 4, String(few.hits));
      assert.ok(few.hits.indexOf("int/fetch") < 0, String(few.hits));
      assert.strictEqual(got.r.status, HttpStatus.OK, K.shown(got.r));
    });
    await K.set(realm, "oidfed.maxFetchesPerResolution", "2");
    const budget = await K.coded(realm, "STS-OIDFED-0028", async function () {
      got = await resolve(leaf);
      return got.r;
    });
    await K.unset(realm, "oidfed.maxFetchesPerResolution");
    K.check("B4. oidfed.maxFetchesPerResolution stops one outright " +
            "(STS-OIDFED-0028)", function () {
      refused(got, /./);
      assert.ok(budget.rose >= 1);
      assert.ok(got.hits.length <= 2, String(got.hits));
    });
    fed.entity("short", { under: ["ta"],
                          about: { constraints: { max_path_length: 1 } } });
    fed.entity("mid", { under: ["short"] });
    const deep = fed.entity("deep", { under: ["mid"],
                                      metadata: rp(fed.origin + "/deep") });
    const near = fed.entity("near", { under: ["short"],
                                      metadata: rp(fed.origin + "/near") });
    const far = await resolve(deep);
    got = await resolve(near);
    K.check("B5. an anchor's max_path_length of 1 holds: one Intermediate " +
            "below it and not two (6.2.1)", function () {
      refused(far, /max_path_length|Intermediate/);
      assert.strictEqual(got.r.status, HttpStatus.OK, K.shown(got.r));
    });
    const big = fed.entity("big", { under: ["int"],
      metadata: rp(fed.origin + "/big", { client_name: "x".repeat(20000) }) });
    await K.set(realm, "oidfed.fetchMaxBytes", "8192");
    got = await resolve(big);
    await K.unset(realm, "oidfed.fetchMaxBytes");
    K.check("B6. a statement longer than oidfed.fetchMaxBytes is not read",
            function () {
      refused(got, /./);
      assert.strictEqual(got.hits.length, 1, String(got.hits));
    });
    const slow = fed.entity("slow", { under: ["int"], delayMs: 4000,
      metadata: rp(fed.origin + "/slow") });
    await K.set(realm, "oidfed.fetchTimeoutMs", "500");
    const began = Date.now();
    got = await resolve(slow);
    const took = Date.now() - began;
    await K.unset(realm, "oidfed.fetchTimeoutMs");
    K.check("B7. one that does not answer within oidfed.fetchTimeoutMs is " +
            "given up", function () {
      refused(got, /./);
      assert.ok(took < 3500, took + " ms");
    });

    let waited = true;
    const pending = resolve(slow).then(function (r) {
      waited = false;
      return r;
    });
    for (let i = 0; i < 100 && !fed.hits.length; i += 1) {
      await K.sleep(20);
    }
    await K.set(realm, "oidfed.organizationName", "While it waits");
    const still = waited;
    got = await pending;
    K.check("B8. the realm's settings are written while a peer is " +
            "waited for", function () {
      assert.strictEqual(still, true);
      assert.strictEqual(got.r.status, HttpStatus.OK, K.shown(got.r));
    });

    log.info("=== C. the collection of somebody else's entities ===");
    const issuer = K.decode((await K.send(K.rb(realm) +
      "/.well-known/openid-federation")).text).payload.iss;
    const under = fed.entity("under", { hints: [issuer] });
    const below = fed.entity("below", { under: ["under"],
                                        metadata: rp(fed.origin + "/below") });
    await K.ok(at + "add-subordinate", { entityId: under.id,
      jwks: under.jwks, entityTypes: "federation_entity" },
      "registered the foreign Intermediate");
    const collected = async function () {
      log.debug("Entering collected().");
      fed.hits.length = 0;
      const crawl = await K.ok(at + "crawl-collection", {}, "crawled");
      const r = await K.send(K.rb(realm) + "/oidfed/collection");
      assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
      log.debug("Leaving collected().");
      return { crawl: crawl, hits: fed.hits.slice(),
               entities: r.json.entities };
    };
    const find = function (list, one) {
      log.debug("Entering find().");
      log.debug("Leaving find().");
      return list.filter(function (e) {
        return e.entity_id === one.id;
      })[0];
    };
    await K.set(realm, "oidfed.collectionMaxFetches", "0");
    const none = await collected();
    await K.unset(realm, "oidfed.collectionMaxFetches");
    const all = await collected();
    K.check("C1. with oidfed.collectionMaxFetches 0 the Intermediate is " +
            "collected, its list not asked for and its leaf not known",
            function () {
      assert.ok(find(none.entities, under), JSON.stringify(none));
      assert.ok(!find(none.entities, below), JSON.stringify(none));
      assert.ok(none.hits.indexOf("under/list") < 0, String(none.hits));
    });
    K.check("C2. with a budget the leaf is collected from that list, with " +
            "its type and what it shows of itself", function () {
      const one = find(all.entities, below);
      assert.ok(one, JSON.stringify(all));
      assert.ok(all.hits.indexOf("under/list") >= 0, String(all.hits));
      assert.deepStrictEqual(one.entity_types, ["openid_relying_party"]);
      assert.strictEqual(one.ui_infos.openid_relying_party.display_name,
                         "Leaf " + K.STAMP);
    });
    const walked = [];
    let next = "";
    for (let page = 0; page < 10 && (page === 0 || next); page += 1) {
      const r = await K.send(K.rb(realm) + "/oidfed/collection?limit=1" +
        (next ? "&from=" + encodeURIComponent(next) : ""));
      assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
      assert.strictEqual(r.json.entities.length, 1, K.shown(r));
      walked.push(r.json.entities[0].entity_id);
      next = r.json.next;
    }
    K.check("C4. paged one at a time, in identifier order, the pages are " +
            "the whole", function () {
      assert.ok(walked.length >= 2, String(walked));
      assert.deepStrictEqual(walked, all.entities.map(function (e) {
        return e.entity_id;
      }));
      assert.deepStrictEqual(walked, walked.slice().sort());
    });
    await K.ok(at + "suspend-subordinate", { entityId: under.id,
                                             reason: "under review" },
               "suspended the Intermediate");
    const after = await K.send(K.rb(realm) + "/oidfed/collection");
    K.check("C3. suspended, it and everything beneath it leave the " +
            "collection at once, with no crawl", function () {
      assert.strictEqual(after.status, HttpStatus.OK, K.shown(after));
      assert.ok(!find(after.json.entities, under) &&
                !find(after.json.entities, below), K.shown(after));
    });
    await partner(realm, fed);
  } finally {
    fed.close();
  }
  log.debug("Leaving test().");
}

K.main(test, 19);
