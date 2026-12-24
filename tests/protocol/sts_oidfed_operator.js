// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_oidfed_operator.js
//
// ===========================================================================
// OPENID FEDERATION AS ITS OPERATOR HAS IT, OVER THE WIRE (#132-#137, #2150;
// #444 D12, phase 7).
//
// `sts_oidfed.js` and `sts_oidfed_extensions.js` ask the federation's
// endpoints; this job reads and changes what stands behind them through
// `/admin-api`, in throwaway realms of its own:
//
//   P. THE SEVEN LISTS OF `GET /admin-api/oidfed`, each paged by a parameter
//      of its own (`keysPage`, `subordinatesPage`, `formerPage`,
//      `anchorsPage`, `issuedPage`, `heldPage`, `policiesPage`) with `per`
//      shared: a parameter moves its list and no other, a page past the end
//      is the last one, one that is no number is refused, `counts` keeps
//      each whole length, and the pages together are the list;
//   K. the Federation Entity Keys are none of the realm's protocol keys, and
//      each is named by its RFC 7638 thumbprint (oidfed_entity 1b; section
//      3.1.1);
//   T. A TRUST ANCHOR FROM A KEY-SET TRUSTSTORE (oidfed_entity 8a-8g): never
//      a jwks_uri, at the creation or by a change; no anchor until the
//      `oidfed-anchor` use case names it; then beside the realm's own, or
//      alone, and gone when it is taken away;
//   G. a realm that was REMOVED is still answered for under the identifier
//      it had: registered, revoked, and among the former subordinates
//      (oidfed_extensions 3c);
//   R. a realm that offers only explicit registration registers nobody by
//      an authorization request (oidfed_registration 2j), and a client_id
//      that is no Entity Identifier is no federation's (1b).
//
// OWNED HERE (local: true). It removes one realm, which it made for that.
// ===========================================================================

const assert = require("assert");
const K = require("./oauth_wire_kit.js").kit("sts_oidfed_operator");
const HttpStatus = require('../../common/http_status');

const log = K.log;
// The member of the view, the parameter that pages it and how many rows the
// job sees to it that there are.
const LISTS = [["keys", "keysPage", 2],
               ["subordinates", "subordinatesPage", 3],
               ["formerSubordinates", "formerPage", 2],
               ["trustAnchors", "anchorsPage", 3],
               ["issuedMarks", "issuedPage", 3],
               ["heldMarks", "heldPage", 2],
               ["markPolicies", "policiesPage", 2]];

function claimsOf(jwt) {
  log.debug("Entering claimsOf().");
  const read = K.decode(jwt);
  assert.ok(read, "not a JWS: " + String(jwt).slice(0, 200));
  log.debug("Leaving claimsOf().");
  return read.payload;
}

function id(tag) {
  log.debug("Entering id().");
  log.debug("Leaving id().");
  return "https://" + tag + "-" + K.STAMP + ".example.test";
}

function act(realm, action, body, what) {
  log.debug("Entering act(). " + action);
  log.debug("Leaving act().");
  return K.ok(K.rb(realm) + "/admin-api/oidfed/" + action, body,
              what || action);
}

async function view(realm, query) {
  log.debug("Entering view(). " + (query || ""));
  const r = await K.send(K.rb(realm) + "/admin-api/oidfed" +
                         (query ? "?" + query : ""));
  assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
  log.debug("Leaving view().");
  return r.json;
}

async function configurationOf(at) {
  log.debug("Entering configurationOf(). " + at);
  const r = await K.send(at + "/.well-known/openid-federation");
  assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
  log.debug("Leaving configurationOf().");
  return claimsOf(r.text);
}

function keySet(tag) {
  log.debug("Entering keySet().");
  log.debug("Leaving keySet().");
  return { keys: [K.keyPair("ES256", tag + "-" + K.STAMP).jwk] };
}

// ------------------------------------------------------------------- P
async function paging(realm) {
  log.debug("Entering paging().");
  log.info("=== P. the seven lists of the view, each paged by its own ===");
  for (const tag of ["s1", "s2", "s3", "f1", "f2"]) {
    await act(realm, "add-subordinate", { entityId: id(tag),
      jwks: keySet(tag), entityTypes: "openid_relying_party" });
  }
  for (const tag of ["f1", "f2"]) {
    await act(realm, "remove-subordinate", { entityId: id(tag),
                                             reason: "done" });
  }
  for (const tag of ["a1", "a2", "a3"]) {
    await act(realm, "add-trust-anchor", { entityId: id(tag),
                                           jwks: keySet(tag) });
  }
  const own = (await configurationOf(K.rb(realm))).iss;
  const type = id("marks") + "/audited";
  await act(realm, "add-mark-type", { type: type, lifetimeS: 3600 });
  for (const tag of ["s1", "s2", "s3"]) {
    await act(realm, "issue-trust-mark", { type: type, sub: id(tag) });
  }
  // A mark of the realm's own type issued to the realm itself is not handed
  // to it by the act, so two are, and it carries them.
  for (const n of [1, 2]) {
    const kind = type + "/" + n;
    await act(realm, "add-mark-type", { type: kind, lifetimeS: 3600 });
    const issued = await act(realm, "issue-trust-mark",
                             { type: kind, sub: own });
    const held = (await view(realm, "per=300")).heldMarks;
    if (!held.some(function (one) {
      return one.type === kind;
    })) {
      await act(realm, "add-held-mark", { trustMark: issued.trustMark });
    }
    await act(realm, "set-mark-policy", { type: id("policy") + "/" + n,
                                          issuers: id("s1") });
  }
  // One key until the first rotation, which a scheduler job makes.
  await act(realm, "rotate-key", {});
  let whole = await view(realm, "per=300");
  for (let i = 0; i < 120 && whole.keys.length < 2; i += 1) {
    await K.sleep(500);
    whole = await view(realm, "per=300");
  }
  K.check("P0. each list holds what the job made, and `counts` says so",
          function () {
    LISTS.forEach(function (list) {
      const rows = whole[list[0]];
      assert.ok(rows.length >= list[2], list[0] + " " + rows.length);
      assert.strictEqual(whole.counts[list[0]], rows.length);
      assert.strictEqual(whole.paging[list[0]].param, list[1]);
      assert.strictEqual(whole.paging[list[0]].total, rows.length);
    });
  });
  const firsts = await view(realm, "per=1");
  for (const list of LISTS) {
    const member = list[0];
    const total = whole.counts[member];
    const shown = [];
    let stray = "";
    for (let page = 1; page <= total; page += 1) {
      const got = await view(realm, "per=1&" + list[1] + "=" + page);
      shown.push(got[member]);
      const at = got.paging[member];
      assert.deepStrictEqual([at.page, at.pages, at.perPage, at.firstRow,
                              at.lastRow], [page, total, 1, page, page]);
      LISTS.forEach(function (other) {
        if (other !== list &&
            JSON.stringify(got[other[0]]) !==
              JSON.stringify(firsts[other[0]])) {
          stray = list[1] + " moved " + other[0];
        }
      });
    }
    const past = await view(realm, "per=1&" + list[1] + "=99999");
    const odd = await K.send(K.rb(realm) + "/admin-api/oidfed?" + list[1] +
                             "=nonsense");
    K.check("P. " + list[1] + " moves " + member + " alone, a row at a " +
            "time; past the end is the last page, and no number is refused",
            function () {
      assert.deepStrictEqual([].concat.apply([], shown), whole[member]);
      assert.strictEqual(stray, "");
      assert.strictEqual(past.paging[member].page, total);
      assert.deepStrictEqual(past[member], whole[member].slice(-1));
      assert.strictEqual(odd.status, HttpStatus.BAD_REQUEST, K.shown(odd));
      assert.strictEqual(past.counts[member], total);
    });
  }
  log.debug("Leaving paging().");
}

// ------------------------------------------------------------------- K
async function keys(realm) {
  log.debug("Entering keys().");
  log.info("=== K. the Federation Entity Keys ===");
  const own = await configurationOf(K.rb(realm));
  const jwks = await K.send(K.rb(realm) + "/oauth2/jwks");
  K.check("K1. none of them is a protocol key, by name or by value, and " +
          "each is named by its thumbprint (3.1.1)", function () {
    assert.strictEqual(jwks.status, HttpStatus.OK, K.shown(jwks));
    const protocol = jwks.json.keys;
    assert.ok(protocol.length > 0 && own.jwks.keys.length > 0);
    own.jwks.keys.forEach(function (key) {
      assert.ok(!("d" in key), "a private member");
      assert.strictEqual(key.kid, K.thumbprint(key));
      protocol.forEach(function (one) {
        assert.notStrictEqual(one.kid, key.kid);
        assert.ok(!key.x || one.x !== key.x, "the same key under two names");
      });
    });
  });
  log.debug("Leaving keys().");
}

// ------------------------------------------------------------------- T
async function truststore(realm) {
  log.debug("Entering truststore().");
  log.info("=== T. a Trust Anchor from a key-set truststore ===");
  const outside = id("outside");
  const name = "ta-" + K.STAMP;
  const jwks = keySet("pinned");
  const stores = function (action, body) {
    log.debug("Entering stores(). " + action);
    log.debug("Leaving stores().");
    return K.send(K.rb(realm) + "/admin-api/truststores/" + action,
                  { json: body });
  };
  const anchors = async function () {
    log.debug("Entering anchors().");
    const rows = (await view(realm, "per=300")).trustAnchors;
    log.debug("Leaving anchors().");
    return rows;
  };
  const ids = function (rows) {
    log.debug("Entering ids().");
    log.debug("Leaving ids().");
    return rows.map(function (row) {
      return row.entityId;
    });
  };
  const before = await anchors();
  let got = await K.coded(realm, "STS-PKI-0308", function () {
    return stores("create", { name: name + "-uri", kind: "jwks",
      party: "oidfed-anchor:" + outside, jwksUri: outside + "/jwks" });
  });
  K.check("T1. a Trust Anchor's key set is never a jwks_uri (400, " +
          "STS-PKI-0308)", function () {
    assert.strictEqual(got.answer.status, HttpStatus.BAD_REQUEST,
                       K.shown(got.answer));
    assert.ok(got.rose >= 1);
  });
  const made = await stores("create", { name: name, kind: "jwks",
    party: "oidfed-anchor:" + outside, jwks: jwks });
  got = await K.coded(realm, "STS-PKI-0308", function () {
    return stores("set-keys", { name: name, jwksUri: outside + "/jwks" });
  });
  K.check("T2. it is made with pasted keys, and cannot be changed to a " +
          "jwks_uri", function () {
    assert.strictEqual(made.status, HttpStatus.OK, K.shown(made));
    assert.strictEqual(got.answer.status, HttpStatus.BAD_REQUEST,
                       K.shown(got.answer));
    assert.ok(got.rose >= 1);
  });
  const unassigned = await anchors();
  K.check("T3. unassigned, it is no anchor", function () {
    assert.deepStrictEqual(unassigned, before);
  });
  let assigned = await stores("assign", { useCase: "oidfed-anchor",
    truststores: ["registered-keys", name] });
  const beside = await anchors();
  K.check("T4. named beside registered-keys, the realm trusts it with its " +
          "pasted key and keeps the anchors it had", function () {
    assert.strictEqual(assigned.status, HttpStatus.OK, K.shown(assigned));
    const added = beside.filter(function (row) {
      return row.entityId === outside;
    });
    assert.strictEqual(added.length, 1, JSON.stringify(ids(beside)));
    assert.deepStrictEqual(added[0].kids, [jwks.keys[0].kid]);
    assert.deepStrictEqual(ids(beside).filter(function (one) {
      return one !== outside;
    }).sort(), ids(before).sort());
  });
  assigned = await stores("assign", { useCase: "oidfed-anchor",
                                      truststores: [name] });
  const alone = await anchors();
  K.check("T5. named without registered-keys, it is the only anchor",
          function () {
    assert.strictEqual(assigned.status, HttpStatus.OK, K.shown(assigned));
    assert.deepStrictEqual(ids(alone), [outside]);
  });
  const cleared = await stores("unassign", { useCase: "oidfed-anchor" });
  const deleted = await stores("delete", { name: name });
  const after = await anchors();
  K.check("T6. unassigned and deleted, the anchors are the ones before",
          function () {
    assert.strictEqual(cleared.status, HttpStatus.OK, K.shown(cleared));
    assert.strictEqual(deleted.status, HttpStatus.OK, K.shown(deleted));
    assert.deepStrictEqual(after, before);
  });
  log.debug("Leaving truststore().");
}

// ------------------------------------------------------------------- G
async function removed() {
  log.debug("Entering removed().");
  log.info("=== G. a realm that is gone ===");
  const gone = await K.realm("ofg", "development");
  const goneId = (await configurationOf(K.rb(gone))).iss;
  await K.ok(K.base + "/admin-api/realms/remove", { id: gone },
             "removed the realm " + gone);
  const told = await K.send(K.base + "/oidfed/subordinate-events?sub=" +
                            encodeURIComponent(goneId));
  const statement = await K.send(K.base + "/oidfed/fetch?sub=" +
                                 encodeURIComponent(goneId));
  let former = null;
  for (let page = 1, pages = 1; page <= pages && !former; page += 1) {
    const got = await view(null, "per=300&formerPage=" + page);
    pages = got.paging.formerSubordinates.pages;
    former = got.formerSubordinates.filter(function (row) {
      return row.entityId === goneId;
    })[0] || null;
  }
  K.check("G1. it is answered for under the identifier it had: registered, " +
          "then revoked, and no statement about it is made any more",
          function () {
    assert.strictEqual(told.status, HttpStatus.OK, K.shown(told));
    const events = claimsOf(told.text).federation_registration_events
      .map(function (event) {
        return event.event;
      });
    assert.strictEqual(events[0], "registration");
    assert.strictEqual(events[events.length - 1], "revocation");
    assert.strictEqual(statement.status, HttpStatus.NOT_FOUND,
                       K.shown(statement));
  });
  K.check("G2. and is among the former subordinates, by its realm",
          function () {
    assert.ok(former, goneId + " is not listed");
    assert.strictEqual(former.localRealm, gone);
    assert.strictEqual(former.eventsTotal, former.events.length);
  });
  log.debug("Leaving removed().");
}

// ------------------------------------------------------------------- R
async function registration(realm) {
  log.debug("Entering registration().");
  log.info("=== R. who may register by asking ===");
  const anchor = await K.send(K.base + "/.well-known/openid-federation");
  const op = await configurationOf(K.rb(realm));
  const rp = id("rp");
  const fed = K.keyPair("ES256", "fed-" + K.STAMP);
  const proto = K.keyPair("ES256", "rp-" + K.STAMP);
  await act(null, "add-subordinate", { entityId: rp,
    jwks: { keys: [fed.jwk] }, entityTypes: "openid_relying_party" });
  const about = await K.send(K.base + "/oidfed/fetch?sub=" +
                             encodeURIComponent(rp));
  assert.strictEqual(about.status, HttpStatus.OK, K.shown(about));
  const now = Math.floor(Date.now() / 1000);
  const own = K.jws("ES256", { typ: "entity-statement+jwt", kid: fed.kid },
    { iss: rp, sub: rp, iat: now, exp: now + 3600,
      jwks: { keys: [fed.jwk] }, authority_hints: [claimsOf(anchor.text).iss],
      metadata: { openid_relying_party: { redirect_uris: [rp + "/cb"],
        response_types: ["code"], grant_types: ["authorization_code"],
        client_name: "An RP", jwks: { keys: [proto.jwk] } } } }, fed);
  const ask = function (client) {
    log.debug("Entering ask().");
    const pkce = K.pkce();
    const request = K.jws("ES256", { typ: "oauth-authz-req+jwt",
      kid: proto.kid, trust_chain: [own, about.text, anchor.text] },
      { iss: client, client_id: client, aud: op.iss, jti: K.rand(12),
        iat: now, exp: now + 300, response_type: "code", scope: "openid",
        redirect_uri: rp + "/cb", state: "s", nonce: "n",
        code_challenge: pkce.challenge, code_challenge_method: "S256" },
      proto);
    log.debug("Leaving ask().");
    return K.send(K.rb(realm) + "/oauth2/authorize", { form: {
      client_id: client, response_type: "code", scope: "openid",
      request: request } });
  };
  const known = async function () {
    log.debug("Entering known().");
    const r = await K.send(K.rb(realm) + "/admin-api/applications?q=" +
                           encodeURIComponent(rp));
    assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
    log.debug("Leaving known().");
    return r.json.applications.some(function (row) {
      return JSON.stringify(row).indexOf('"' + rp + '"') >= 0;
    });
  };
  await K.set(realm, "oidfed.clientRegistrationTypes", "explicit");
  const closed = await ask(rp);
  const whileClosed = await known();
  await K.unset(realm, "oidfed.clientRegistrationTypes");
  const plain = await ask("no-entity-" + K.STAMP);
  const open = await ask(rp);
  const whenOpen = await known();
  K.check("R1. a realm that offers only explicit registration registers " +
          "nobody by an authorization request, and the same request " +
          "registers once it does", function () {
    assert.ok(!K.toSignIn(closed), K.shown(closed));
    assert.strictEqual(whileClosed, false);
    assert.ok(K.toSignIn(open), K.shown(open));
    assert.strictEqual(whenOpen, true);
  });
  K.check("R2. a client_id that is no Entity Identifier is not taken for a " +
          "federation's", function () {
    assert.ok(!K.toSignIn(plain), K.shown(plain));
    assert.ok(!/federation/i.test(plain.text), K.shown(plain));
  });
  log.debug("Leaving registration().");
}

async function test() {
  log.debug("Entering test().");
  const realm = await K.realm("ofp", "development");
  await paging(realm);
  await keys(realm);
  await truststore(realm);
  await removed();
  await registration(realm);
  log.debug("Leaving test().");
}

K.main(test, 19);
