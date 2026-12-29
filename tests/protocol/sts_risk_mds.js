// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//
// File: sts_risk_mds.js
//
// ===========================================================================
// THE FIDO METADATA SERVICE'S BLOB, OVER THE WIRE (#62 P5, #1080; #444 D12).
//
// `tests/risk_mds.js` drives the import and the lookup in process. Here a
// BLOB that this job signs under a root of its own (nothing of FIDO's is in
// this repository) is imported at `/admin-api/risk/import`:
//
//   1. one whose payload was changed, one with no chain and one under
//      somebody else's root are refused, and none is active;
//   2. one under the realm's anchor is active, a row for every key a model
//      is listed under;
//   3. THE LOOKUP: a model by its AAGUID however it is typed, with its
//      reports and no icon; and why nothing is said of the others;
//   4. an older one is refused, and a newer one takes its place;
//   5. A SESSION made with a key whose model is revoked puts its person at
//      HIGH at the next `risk.rescore`, on `authenticator-compromised`.
//
// The dataset is the whole service's, so the models have identifiers of
// this run's own, and what was imported is removed at the end.
//
// OWNED HERE (local: true). Its realm is removed only on a private probe.
// ===========================================================================

const assert = require("assert");
const nodeCrypto = require("crypto");
const K = require("./oauth_wire_kit.js").kit("sts_risk_mds");
const risk = require("./risk_wire_kit.js").riskKit(K);
const keys = require("./passkey_wire_kit.js").kit("sts_risk_mds");
const gnap = require("./gnap_wire_kit.js").gnapKit(K);
const mint = require("../tools/trust_kit.js");
const HttpStatus = require('../../common/http_status');

const log = K.log;
const DATASET = "fido.mds3";
const REVOKED = nodeCrypto.randomBytes(16);
const CERTIFIED = nodeCrypto.randomBytes(16);
const KEY_IDS = [nodeCrypto.randomBytes(20).toString("hex"),
                 nodeCrypto.randomBytes(20).toString("hex").toUpperCase()];
// Newer than whatever another run left.
const SERIAL = Math.floor(Date.now() / 1000);
const loaded = [];
let R = null;

function uuidOf(bytes) {
  log.debug("Entering uuidOf().");
  log.debug("Leaving uuidOf().");
  return bytes.toString("hex")
    .replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, "$1-$2-$3-$4-$5");
}

function payloadOf(no) {
  log.debug("Entering payloadOf().");
  log.debug("Leaving payloadOf().");
  return { legalHeader: "A synthetic BLOB for a test.", no: no,
    nextUpdate: new Date(Date.now() + 30 * mint.DAY).toISOString()
      .slice(0, 10),
    entries: [
      { aaguid: uuidOf(REVOKED),
        metadataStatement: { description: "Synthetic, since revoked",
                             protocolFamily: "fido2", icon: "data:,x" },
        statusReports: [
          { status: "FIDO_CERTIFIED_L1", effectiveDate: "2021-01-01" },
          { status: "REVOKED", effectiveDate: "2025-06-01" }] },
      { aaguid: uuidOf(CERTIFIED),
        attestationCertificateKeyIdentifiers: KEY_IDS,
        metadataStatement: { description: "Synthetic, certified",
                             protocolFamily: "fido2" },
        statusReports: [
          { status: "FIDO_CERTIFIED_L2", effectiveDate: "2022-01-01" }] }
    ] };
}

function encoded(o) {
  log.debug("Entering encoded().");
  log.debug("Leaving encoded().");
  return Buffer.from(JSON.stringify(o)).toString("base64url");
}

// A BLOB: an RS256 JWS over the payload, its chain in `x5c`.
function blobOf(under, payload, withoutChain) {
  log.debug("Entering blobOf().");
  const header = { alg: "RS256", typ: "JWT" };
  if (!withoutChain) {
    header.x5c = [under.signer, under.root].map(function (one) {
      return one.pem.replace(/-----[^-]+-----|\s+/g, "");
    });
  }
  const said = encoded(header) + "." + encoded(payload);
  log.debug("Leaving blobOf().");
  return said + "." + nodeCrypto.sign("sha256", Buffer.from(said),
                                      under.signer.key).toString("base64url");
}

async function authority(name) {
  log.debug("Entering authority(). " + name);
  const root = await mint.mint({ cn: name + " root " + K.STAMP, ca: true });
  const signer = await mint.mint({ cn: name + " signer " + K.STAMP,
                                   issuer: root });
  log.debug("Leaving authority().");
  return { root: root, signer: signer };
}

async function load(content, version) {
  log.debug("Entering load().");
  loaded.push(version);
  const r = await K.send(K.rb(R) + "/admin-api/risk/import",
    { json: { dataset: DATASET, format: "fido-mds3-jwt", content: content,
              version: version } });
  log.debug("Leaving load(). " + r.status);
  return r;
}

async function asked(key) {
  log.debug("Entering asked().");
  const r = await K.send(K.rb(R) + "/admin-api/risk?authenticator=" +
                         encodeURIComponent(key));
  assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
  log.debug("Leaving asked().");
  return r.json.authenticatorLookup;
}

async function activeVersion() {
  log.debug("Entering activeVersion().");
  const r = await K.send(K.base + "/admin-api/risk");
  log.debug("Leaving activeVersion().");
  return (r.json.datasets.find(function (one) {
    return one.dataset === DATASET;
  }) || {}).activeVersion || "";
}

async function verified(ours) {
  log.debug("Entering verified().");
  const before = await activeVersion();
  const parts = blobOf(ours, payloadOf(SERIAL)).split(".");
  const theirs = await authority("Somebody Else");
  const bad = [
    await load([parts[0], encoded(payloadOf(SERIAL + 9)), parts[2]].join("."),
               K.STAMP + "-changed"),
    await load(blobOf(ours, payloadOf(SERIAL), true), K.STAMP + "-bare"),
    await load(blobOf(theirs, payloadOf(SERIAL)), K.STAMP + "-other")];
  const after = await activeVersion();
  K.check("1. a changed payload, no chain and somebody else's root are " +
          "each refused, and nothing changes", function () {
    bad.forEach(function (r) {
      assert.strictEqual(r.status, HttpStatus.BAD_REQUEST, K.shown(r));
      assert.ok(!/STS-/.test(r.text), r.text);
    });
    assert.strictEqual(after, before);
  });
  const good = await load(parts.join("."), K.STAMP + "-a");
  K.check("2. one under the anchor is active, with a row for every key a " +
          "model is listed under", function () {
    assert.strictEqual(good.status, HttpStatus.OK, K.shown(good));
    assert.strictEqual(good.json.activated, true);
    assert.strictEqual(good.json.rows, 4);
  });
  log.debug("Leaving verified().");
}

async function lookups() {
  log.debug("Entering lookups().");
  const typed = await asked("{" + REVOKED.toString("hex").toUpperCase() +
                            "}");
  const byKey = await asked(KEY_IDS[1]);
  K.check("3. a model is found by its AAGUID however it is typed, and by a " +
          "key identifier", function () {
    assert.strictEqual(typed.listed, true, JSON.stringify(typed));
    assert.deepStrictEqual([typed.keyKind, typed.key],
                           ["aaguid", uuidOf(REVOKED)]);
    assert.strictEqual(typed.model.compromised, true);
    assert.strictEqual(typed.model.certificationLevel, "FIDO_CERTIFIED_L1");
    assert.strictEqual(typed.model.statusReports.length, 2);
    assert.strictEqual(typed.model.metadataStatement.icon, undefined);
    assert.deepStrictEqual([byKey.listed, byKey.keyKind,
                            byKey.model.compromised],
                           [true, "acki", false]);
  });
  const why = [];
  for (const key of [uuidOf(nodeCrypto.randomBytes(16)),
                     "00000000-0000-0000-0000-000000000000", "4E4E#4005",
                     "not a key"]) {
    const one = await asked(key);
    why.push([one.listed, one.keyKind, one.why]);
  }
  K.check("3. and why nothing is said of the others", function () {
    assert.deepStrictEqual(why, [[false, "aaguid", "not-listed"],
      [false, "aaguid", "all-zero"], [false, "aaid", "not-listed"],
      [false, "", "not-a-key"]]);
  });
  log.debug("Leaving lookups().");
}

async function newer(ours) {
  log.debug("Entering newer().");
  const older = await load(blobOf(ours, payloadOf(SERIAL - 1)),
                           K.STAMP + "-older");
  const next = await load(blobOf(ours, payloadOf(SERIAL + 1)),
                          K.STAMP + "-b");
  const now = await activeVersion();
  K.check("4. an older one is refused, and a newer one takes its place",
  function () {
    assert.strictEqual(older.status, HttpStatus.BAD_REQUEST, K.shown(older));
    assert.ok(older.text.indexOf(String(SERIAL - 1)) > 0, older.text);
    assert.strictEqual(next.status, HttpStatus.OK, K.shown(next));
    assert.strictEqual(now, next.json.version);
  });
  log.debug("Leaving newer().");
}

// A person who signs in with a key of that model and nothing else, and holds
// the session.
async function withKey(who, aaguid) {
  log.debug("Entering withKey(). " + who);
  await K.person(R, who, risk.PASSWORD);
  const key = keys.authenticator({ aaguid: aaguid });
  await risk.atThePortal(R, who, async function (session) {
    const made = await keys.enrol(session, key, {});
    assert.ok(made.done && made.done.json && made.done.json.ok !== false,
              JSON.stringify((made.done || made.begun).json));
  });
  const tried = await risk.attempt(R, who, { unassessed: true,
    fields: { password: "", webauthn_only: "1" } });
  const opened = await risk.step(tried);
  const done = await keys.ceremony(opened, function (armed) {
    return key.assert(armed.challenge);
  });
  assert.strictEqual(done.next, "redirect", done.text);
  risk.keep(tried.browser, done.setCookies);
  await risk.newer(R, who, 0);
  log.debug("Leaving withKey().");
}

async function signedIn() {
  log.debug("Entering signedIn().");
  await withKey("rms-ann", REVOKED);
  await withKey("rms-bob", CERTIFIED);
  await gnap.runJob(R, "risk.rescore");
  const ann = await risk.standing(R, "rms-ann", "HIGH");
  const why = JSON.stringify((await risk.standingOf(R, "rms-ann")).reason);
  const bob = String((await risk.standingOf(R, "rms-bob")).level);
  K.check("5. whoever holds a session made with a key whose model is revoked " +
          "is put at HIGH by risk.rescore, and one with a certified model " +
          "is not", function () {
    assert.strictEqual(ann, "HIGH");
    assert.ok(/authenticator-compromised/.test(why), why);
    assert.notStrictEqual(bob, "HIGH");
  });
  log.debug("Leaving signedIn().");
}

async function test() {
  log.debug("Entering test().");
  R = await risk.riskRealm("rms");
  const ours = await authority("Synthetic FIDO");
  await K.set(R, "risk.mdsTrustAnchors", ours.root.pem);
  await K.ok(K.rb(R) + "/admin-api/risk/accept-terms",
             { provider: "fido-mds3" }, "accepted the terms");
  try {
    await verified(ours);
    await lookups();
    await newer(ours);
    await signedIn();
  } finally {
    const left = await activeVersion();
    if (left.indexOf(K.STAMP) === 0 || left === "no-" + (SERIAL + 1)) {
      await K.send(K.base + "/admin-api/risk/delete",
                   { json: { dataset: DATASET, version: left } });
    }
  }
  log.debug("Leaving test().");
}

K.main(test, 6);
