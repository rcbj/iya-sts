// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_paranoid_pki_attestation.js
//
// ===========================================================================
// PARANOID PKI MODE AT A FEDERATED AUTHORITY (#1360, Phase 5).
//
// `local: true`. In a realm of its own, with the master forced on, a federated
// SPIFFE bundle's authority is held to its fields when it is accepted: a leaf
// and an expired CA are refused at `/admin-api/spiffe/federation-set`, a good
// CA is taken, and with the row off the expired one is taken too. A FIDO MDS
// BLOB whose signer may not sign is refused, and loaded with its row off.
//
// The rest of Phase 5 needs a wallet, an agent or an authenticator, and each is
// driven beside its own coverage: `sts_webauthn_attestation.js` section 1b over
// HTTP; `tests/vc_mdoc.js` section 5, `tests/oid4vp_wallet_mfa.js` 4g to 4i and
// `tests/spiffe_attestors.js` in process; every path rule in
// `tests/certificate_trust.js` section N.
// ===========================================================================

const assert = require("assert");
const https = require("https");
const nodeCrypto = require("crypto");
const { Command, Option } = require("commander");
const kit = require("../tools/trust_kit.js");
const HttpStatus = require('../../common/http_status');

var appconfig;
let appconfigProblem = null;
try {
  appconfig = require(process.env.CONFIG_FILE);
} catch (e) {
  // The launchers always set CONFIG_FILE; a hand-run without one must still
  // load, the arrangement tests/protocol/wait_for.js has.
  appconfigProblem = e;
  appconfig = {};
}

var bunyan = require("bunyan");
var log = bunyan.createLogger({ name: "sts_paranoid_pki_attestation",
                                level: appconfig.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug("CONFIG_FILE could not be read, so the configuration is empty: " +
            appconfigProblem.message);
}

var stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
var base = String(process.env.OID4VCI_ISSUER_URL ||
                  stsUrl.replace(/\/sts\/?$/, "")).replace(/\/+$/, "");
const STAMP = Date.now().toString(36);
const REALM = "paranoid-att-" + STAMP;

let checks = 0;
function check(what, fn) {
  log.debug("Entering check().");
  fn();
  checks += 1;
  log.info("  [ok] " + what);
  log.debug("Leaving check().");
}

function send(method, path, payload) {
  log.debug("Entering send(). " + method + " " + path);
  const target = new URL(base + path);
  const headers = { accept: "application/json" };
  const body = payload === undefined ? "" : JSON.stringify(payload);
  if (body) {
    headers["content-type"] = "application/json";
    headers["content-length"] = Buffer.byteLength(body);
  }
  log.debug("Leaving send().");
  return new Promise(function (resolve, reject) {
    const transport = target.protocol === "http:" ? require("http") : https;
    const req = transport.request({
      method: method, hostname: target.hostname, port: target.port,
      path: target.pathname + target.search, headers: headers
    }, function (res) {
      const chunks = [];
      res.on("data", function (c) {
        chunks.push(c);
      });
      res.on("end", function () {
        const raw = Buffer.concat(chunks).toString("utf8");
        let json = null;
        try {
          json = JSON.parse(raw);
        } catch (e) {
          log.debug("Caught in send(): " + ((e && e.message) || e));
          json = null;
        }
        resolve({ status: res.statusCode, raw: raw, json: json });
      });
    });
    req.on("error", reject);
    req.end(body);
  });
}

function api() {
  log.debug("Entering api().");
  log.debug("Leaving api().");
  return "/realm/" + REALM + "/admin-api";
}

async function setRow(setting, value) {
  log.debug("Entering setRow(). " + setting);
  const out = await send("POST", api() + "/pki/trust/set-row",
                         { setting: setting, value: value });
  assert.strictEqual(out.status, HttpStatus.OK, out.raw.slice(0, 300));
  log.debug("Leaving setRow().");
}

function bundleOf(cert) {
  log.debug("Entering bundleOf().");
  log.debug("Leaving bundleOf().");
  return { keys: [{ kty: "RSA", use: "x509-svid",
                    x5c: [cert.pem.replace(/-----[^-]+-----|\s+/g, "")] }],
           spiffe_sequence: 1, spiffe_refresh_hint: 300 };
}

function federate(name, cert) {
  log.debug("Entering federate(). " + name);
  log.debug("Leaving federate().");
  return send("POST", api() + "/spiffe/federation-set",
              { trustDomain: name, document: bundleOf(cert) });
}

async function aFederatedAuthority() {
  log.debug("Entering aFederatedAuthority().");
  const now = Date.now();
  const root = await kit.mint({ cn: "federated root " + STAMP, ca: true });
  const leaf = await kit.mint({ cn: "federated leaf " + STAMP, issuer: root });
  const expired = await kit.mint({ cn: "federated old " + STAMP, ca: true,
    notBefore: now - 3 * kit.DAY, notAfter: now - kit.DAY });
  await setRow("pki.paranoid", "on");
  const asLeaf = await federate("leaf.example", leaf);
  check("a certificate that is no authority is refused", function () {
    assert.strictEqual(asLeaf.status, HttpStatus.BAD_REQUEST, asLeaf.raw
      .slice(0, 300));
    assert.ok(/certificate authority/.test(asLeaf.raw),
              asLeaf.raw.slice(0, 300));
    assert.ok(!/STS-/.test(asLeaf.raw), "an error code left the service");
  });
  const asOld = await federate("old.example", expired);
  check("an expired authority is refused", function () {
    assert.strictEqual(asOld.status, HttpStatus.BAD_REQUEST, asOld.raw.slice(0,
      300));
    assert.ok(/expired/.test(asOld.raw), asOld.raw.slice(0, 300));
  });
  const asGood = await federate("good.example", root);
  check("a good authority is taken", function () {
    assert.strictEqual(asGood.status, HttpStatus.OK, asGood.raw.slice(0, 300));
  });
  await setRow("pki.paranoidSpiffeSvid", false);
  const rowOff = await federate("old.example", expired);
  check("with the row off the expired one is taken", function () {
    assert.strictEqual(rowOff.status, HttpStatus.OK, rowOff.raw.slice(0, 300));
  });
  log.debug("Leaving aFederatedAuthority().");
}

// A BLOB: an RS256 JWS over a small payload, with the chain in x5c.
function blobOf(signer, root) {
  log.debug("Entering blobOf().");
  const der = function (pem) {
    log.debug("Entering der().");
    log.debug("Leaving der().");
    return pem.replace(/-----[^-]+-----|\s+/g, "");
  };
  const b64u = function (o) {
    log.debug("Entering b64u().");
    log.debug("Leaving b64u().");
    return Buffer.from(JSON.stringify(o)).toString("base64url");
  };
  const head = b64u({ alg: "RS256", typ: "JWT",
                      x5c: [der(signer.pem), der(root.pem)] });
  const body = b64u({ legalHeader: "A synthetic BLOB for a test.", no: 1,
    nextUpdate: new Date(Date.now() + 30 * kit.DAY).toISOString().slice(0, 10),
    entries: [{ aaguid: "66666666-7777-4888-9999-aaaaaaaaaaaa",
                metadataStatement: { description: "Synthetic",
                                     protocolFamily: "fido2" },
                statusReports: [{ status: "FIDO_CERTIFIED_L1",
                                  effectiveDate: "2022-01-01" }] }] });
  const signature = nodeCrypto.sign("sha256", Buffer.from(head + "." + body),
                                    signer.key).toString("base64url");
  log.debug("Leaving blobOf().");
  return head + "." + body + "." + signature;
}

async function aFidoSigner() {
  log.debug("Entering aFidoSigner().");
  log.info("=== b. the FIDO MDS BLOB's signer ===");
  const root = await kit.mint({ cn: "fido root " + STAMP, ca: true });
  const signer = await kit.mint({ cn: "fido signer " + STAMP, issuer: root,
                                  usages: ["keyEncipherment"] });
  await send("POST", api() + "/config/set",
             { key: "risk.mdsTrustAnchors", value: root.pem });
  await send("POST", api() + "/config/set",
             { key: "pki.revocationCheck", value: "soft-fail" });
  // A contract the operator accepts, which this realm's job accepts for itself.
  const terms = await send("POST", api() + "/risk/accept-terms",
                           { provider: "fido-mds3" });
  assert.strictEqual(terms.status, HttpStatus.OK, terms.raw.slice(0, 300));
  const load = function (version) {
    log.debug("Entering load().");
    log.debug("Leaving load().");
    return send("POST", api() + "/risk/import",
                { dataset: "fido.mds3", format: "fido-mds3-jwt",
                  content: blobOf(signer, root), version: version });
  };
  const refused = await load("paranoid-" + STAMP + "-a");
  check("in force, a BLOB whose signer's keyUsage forbids signing is refused",
        function () {
    assert.ok(/does not permit digitalSignature/.test(refused.raw),
              refused.status + " " + refused.raw.slice(0, 400));
    assert.ok(!/STS-/.test(refused.raw), "an error code left the service");
  });
  await setRow("pki.paranoidFidoMds", false);
  const loaded = await load("paranoid-" + STAMP + "-b");
  check("with the row off the same BLOB is loaded", function () {
    assert.strictEqual(loaded.status, HttpStatus.OK, loaded.raw.slice(0, 400));
    assert.ok(!/does not verify/.test(loaded.raw), loaded.raw.slice(0, 400));
  });
  await send("POST", api() + "/risk/delete",
             { dataset: "fido.mds3", version: "paranoid-" + STAMP + "-b" });
  log.debug("Leaving aFidoSigner().");
}

async function test() {
  log.debug("Entering test().");
  log.info("Paranoid PKI at a federated authority, " + base);
  const made = await send("POST", "/admin-api/realms/create", {
    id: REALM, domain: REALM + ".example.net", name: REALM });
  assert.strictEqual(made.status, HttpStatus.OK, made.raw.slice(0, 300));
  await aFederatedAuthority();
  await aFidoSigner();
  assert.ok(checks >= 6, "only " + checks + " checks ran; a section has " +
                                          "stopped being called.");
  log.info(checks + " check(s) passed.");
  log.info("Test completed successfully.");
  log.debug("Leaving test().");
}

const program = new Command();
program
  .name("sts_paranoid_pki_attestation")
  .description("Paranoid PKI at a federated authority (#1360).")
  .addOption(new Option("-u, --url <url>", "base url (unused: this test " +
                                           "needs no browser)"))
  .parse(process.argv);

test().then(function () {
  process.exit(0);
}, function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
