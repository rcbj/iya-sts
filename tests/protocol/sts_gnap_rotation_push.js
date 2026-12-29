// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_gnap_rotation_push.js
//
// ===========================================================================
// GNAP'S REALM-DERIVED KEYS ACROSS A SIGNING ROTATION, AND WHERE A PUSH
// FINISH MAY GO, OVER THE WIRE (#2212, #1614; #444 D12, phase 8).
//
// `tests/gnap_key_rotation.js` and `tests/gnap_push_address.js` call the
// modules in process. In a development realm of the job's own:
//
//   A. a macaroon and a jwt-encrypted token for a resource server that
//      registered no encryption key, introspected as active;
//   B. the realm's refresh secret, which both are derived from, rotated
//      twice (`/admin-api/keys/rotate`, unit `refresh:enc`): every token of
//      the earlier generations is still active;
//   C. a macaroon issued after a rotation is minted under the NEW root key,
//      which the resource server's entry then carries — recomputed here —
//      and not under the old one;
//   D. a push finish URI refused at the grant request (STS-GNAP-0606): on
//      loopback with `security.outboundAllowedHosts` at `private`, a host the
//      list leaves out, any at all with `federation.outbound` off, and a
//      literal public IP address in product; nothing reaches the listener.
//      Taken again under the default list.
//
// NOT HERE, with the reason: the retired secret's grace and its dropping
// (a clock moved by months), and that a push is pinned to the address the
// policy checked (a resolver replaced in process). A delivered push is
// `sts_gnap_core.js`'s section 6.
//
// OWNED HERE (local: true): GNAP exists in this repository and nowhere else.
// ===========================================================================

const assert = require("assert");
const nodeCrypto = require("crypto");
const http = require("http");
const HttpStatus = require("../../common/http_status");
const K = require("./oauth_wire_kit.js").kit("sts_gnap_rotation_push");
const G = require("./gnap_wire_kit.js").gnapKit(K);

const log = K.log;
const RS = "grp-rs-" + K.STAMP;
const RS_URI = "https://grp-rs.gnap.test/api";
const TYPE = "grp-photos";
const OWNER = "grp-owner";
const PASSWORD = "Grp-" + nodeCrypto.randomBytes(9).toString("hex") + "!Aa1";
const FORMATS = ["macaroon", "jwt-encrypted"];

let realm = null;
let h = null;
let rs = null;

// The fields of a libmacaroons V2 macaroon a chain is computed over.
function macaroonParts(value) {
  log.debug("Entering macaroonParts().");
  const bytes = Buffer.from(value, "base64url");
  assert.strictEqual(bytes[0], 2, "a V2 macaroon");
  let at = 1;
  const varint = function () {
    let out = 0;
    let shift = 0;
    let byte;
    do {
      byte = bytes[at];
      at += 1;
      out += (byte & 0x7f) * Math.pow(2, shift);
      shift += 7;
    } while (byte & 0x80);
    return out;
  };
  const identifiers = [];
  let signature = null;
  while (at < bytes.length) {
    const type = varint();
    if (type !== 0) {
      const length = varint();
      const data = bytes.subarray(at, at + length);
      at += length;
      if (type === 2) {
        identifiers.push(data);
      } else if (type === 6) {
        signature = data;
      }
    }
  }
  log.debug("Leaving macaroonParts().");
  return { identifiers: identifiers, signature: signature };
}

// Whether the macaroon was minted under `root`: its HMAC chain, recomputed.
function mintedUnder(value, root) {
  log.debug("Entering mintedUnder().");
  const parts = macaroonParts(value);
  const mac = function (key, data) {
    return nodeCrypto.createHmac("sha256", key).update(data).digest();
  };
  let sig = mac("macaroons-key-generator", Buffer.from(root, "base64url"));
  parts.identifiers.forEach(function (one) {
    sig = mac(sig, one);
  });
  log.debug("Leaving mintedUnder().");
  return sig.equals(parts.signature);
}

async function rootKey() {
  log.debug("Entering rootKey().");
  const r = await K.ok(h.realmApi + "/applications/reveal-secret", {
    application: RS, secret: "gnapMacaroonKey" }, "the root key on the entry");
  assert.ok(r.value, "the entry carries no root key");
  log.debug("Leaving rootKey().");
  return r.value;
}

async function rotated() {
  log.debug("Entering rotated().");
  const r = await K.send(K.rb(realm) + "/admin-api/keys/rotate",
                         { json: { units: ["refresh:enc"] } });
  assert.strictEqual(r.status, HttpStatus.ACCEPTED, K.shown(r));
  let detail = null;
  for (let i = 0; i < 150; i += 1) {
    const d = await K.send(K.rb(realm) + "/admin-api/scheduler?run=" +
                           encodeURIComponent(r.json.runId));
    detail = (d.json && d.json.detail) || null;
    if (detail && /^(succeeded|failed)$/.test(detail.state)) {
      break;
    }
    await K.sleep(200);
  }
  assert.strictEqual((detail || {}).state, "succeeded",
                     JSON.stringify(detail).slice(0, 400));
  log.debug("Leaving rotated().");
}

async function issued(references) {
  log.debug("Entering issued().");
  const out = {};
  for (const format of FORMATS) {
    const c = G.client();
    const done = await h.redirectGrant(c, OWNER, { access_token: {
      access: [references[format]] } });
    out[format] = done.released.access_token.value;
  }
  log.debug("Leaving issued().");
  return out;
}

async function active(set, what) {
  log.debug("Entering active().");
  for (const format of FORMATS) {
    const r = await G.introspect(h, rs, set[format]);
    K.check(what + ": the " + format + " token is active", function () {
      assert.strictEqual(r.status, HttpStatus.OK, r.text);
      assert.strictEqual(r.json.active, true, r.text);
      assert.strictEqual(r.json.format, format);
    });
  }
  log.debug("Leaving active().");
}

async function rotation() {
  log.debug("Entering rotation().");
  log.info("=== A to C. the realm's secret is rotated ===");
  const references = {};
  for (const format of FORMATS) {
    const r = await rs.send("POST", h.realmBase + "/gnap/resource", { json: {
      access: [{ type: TYPE, actions: ["read"] }],
      resource_server: { key: rs.keyObject() },
      token_formats_supported: [format] } });
    assert.strictEqual(r.status, HttpStatus.OK, r.text);
    references[format] = r.json.resource_reference;
  }
  const before = await rootKey();
  const first = await issued(references);
  await active(first, "A. before a rotation");
  K.check("A. and the macaroon is minted under the key on the resource " +
          "server's entry", function () {
    assert.ok(mintedUnder(first.macaroon, before));
  });
  await rotated();
  await active(first, "B. after one rotation");
  const second = await issued(references);
  await active(second, "C. issued after it");
  const after = await rootKey();
  K.check("C. the new macaroon is minted under a new root key, which the " +
          "entry now carries, and not under the old one", function () {
    assert.notStrictEqual(after, before);
    assert.ok(mintedUnder(second.macaroon, after));
    assert.ok(!mintedUnder(second.macaroon, before));
  });
  await rotated();
  await active(first, "B. after a second rotation, the first generation");
  await active(second, "B. after a second rotation, the second generation");
  log.debug("Leaving rotation().");
}

// A grant request whose finish is a push to `uri`.
function pushing(at, c, uri) {
  log.debug("Entering pushing().");
  log.debug("Leaving pushing().");
  return c.send("POST", at.GRANT, { json: at.grantBody(c, {
    access_token: { access: [{ type: TYPE, actions: ["read"] }] },
    interact: { start: ["redirect"],
                finish: { method: "push", uri: uri,
                          nonce: "n-" + K.rand(8) } } }) });
}

async function pushRefused(id, at, c, uri, what) {
  log.debug("Entering pushRefused().");
  const r = await K.coded(id, "STS-GNAP-0606", function () {
    return pushing(at, c, uri);
  });
  K.check("D. " + what + " is refused (STS-GNAP-0606)", function () {
    assert.strictEqual(G.errorOf(r.answer), "invalid_interaction",
                       r.answer.status + " " + r.answer.text);
    assert.ok(r.rose >= 1, "no STS-GNAP-0606 row");
  });
  log.debug("Leaving pushRefused().");
}

async function push() {
  log.debug("Entering push().");
  log.info("=== D. where a push finish may go ===");
  const seen = [];
  const listener = http.createServer(function (req, res) {
    seen.push(req.url);
    req.resume();
    res.writeHead(HttpStatus.NO_CONTENT);
    res.end();
  });
  await new Promise(function (resolve) {
    listener.listen(0, "127.0.0.1", resolve);
  });
  try {
    const loopback = "http://127.0.0.1:" + listener.address().port + "/push";
    const c = G.client();
    await K.set(realm, "gnap.pushFinish", true);
    await K.set(realm, "gnap.pushAllowHttp", true);
    const taken = await pushing(h, c, loopback);
    K.check("D. a loopback push finish URI is taken under the default list",
    function () {
      assert.strictEqual(taken.status, HttpStatus.OK, taken.text);
      assert.ok(taken.json.interact);
    });
    await K.set(realm, "security.outboundAllowedHosts", "elsewhere.example");
    await pushRefused(realm, h, c, "https://not-listed.example/push",
                      "a host the list leaves out");
    await K.unset(realm, "security.outboundAllowedHosts");
    await K.set(realm, "federation.outbound", false);
    await pushRefused(realm, h, c, loopback,
                      "any push with federation.outbound off");
    await K.unset(realm, "federation.outbound");
    const p = await G.gnapRealm("grp-p", "product",
                                { "gnap.pushFinish": true,
                                  "gnap.pushAllowHttp": true }, PASSWORD);
    const pc = G.client();
    await G.resourceServer(p.h, "grp-prs-" + K.STAMP, G.client(), RS_URI,
                           [{ type: TYPE, actions: ["read"] }]);
    await G.entry(p.h, "grp-pc-" + K.STAMP, "gnap-client", pc, {
      gnapFinishUri: [loopback, "https://8.8.8.8/push"] });
    await pushRefused(p.id, p.h, pc, "https://8.8.8.8/push",
                      "a literal public IP address in product");
    await K.set(p.id, "security.outboundAllowedHosts", "private");
    await pushRefused(p.id, p.h, pc, loopback,
                      "loopback in product where the list leaves it out");
    await K.unset(p.id, "security.outboundAllowedHosts");
    K.check("D. and nothing reached the listener", function () {
      assert.deepStrictEqual(seen, []);
    });
  } finally {
    listener.close();
  }
  log.debug("Leaving push().");
}

async function test() {
  log.debug("Entering test().");
  const made = await G.gnapRealm("grp", "development", {}, PASSWORD);
  realm = made.id;
  h = made.h;
  await h.ensurePerson(OWNER);
  rs = G.client();
  await G.resourceServer(h, RS, rs, RS_URI, [{ type: TYPE,
                                               actions: ["read"] }]);
  await push();
  await rotation();
  log.debug("Leaving test().");
}

K.main(test, 18);
