// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_tls_ocsp_stapling.js
//
// ---------------------------------------------------------------------------
// THE MAIN PORT STAPLES AN OCSP RESPONSE ABOUT ITS OWN CERTIFICATE (#2254,
// ASVS 5.0.0 12.1.4), OVER A REAL HANDSHAKE.
//
// `tests/tls_ocsp_stapling.js` holds every listener kind, the refresh and
// the failures in process. Asked of the running service, with
// `tls.ocspStapling` on:
//
//   1. a client that sends `status_request` is given a response;
//   2. `openssl ocsp` verifies it against the chain the port presents, and
//      it says `good` about the certificate presented, which means this
//      service's own responder knows the certificate;
//   3. with the setting off the same handshake completes without one.
//
// The setting belongs to the process (`exclusive`) and is put back. Not
// asked of a deployment whose certificate an outside authority issued, which
// is not stapled by decision.
//
// OWNED HERE (local: true): this repository's own TLS listener.
// ---------------------------------------------------------------------------

const assert = require("assert");
const childProcess = require("child_process");
const fs = require("fs");
const nodeCrypto = require("crypto");
const os = require("os");
const path = require("path");
const tls = require("tls");
const K = require("./oauth_wire_kit.js").kit("sts_tls_ocsp_stapling");
const serviceTrust = require("../tools/service_trust.js");
const log = K.log;

const FLOOR = 3;
const SETTING = "tls.ocspStapling";

function check(what, fn) {
  log.debug("Entering check().");
  K.check(what, fn);
  log.debug("Leaving check().");
}

// One handshake that asks for the certificate status: the response, null for
// none, and the chain, leaf first, as PEM.
function handshake() {
  log.debug("Entering handshake().");
  const url = new URL(K.base);
  return new Promise(function (resolve, reject) {
    let stapled = null;
    const socket = tls.connect({ host: url.hostname,
      port: Number(url.port || 443), servername: url.hostname,
      requestOCSP: true, ca: serviceTrust.trustedCa() });
    socket.on("OCSPResponse", function (der) {
      stapled = der && der.length ? der : null;
    });
    socket.on("secureConnect", function () {
      const chain = [];
      const seen = {};
      let one = socket.getPeerCertificate(true);
      while (one && one.raw && !seen[one.fingerprint256]) {
        seen[one.fingerprint256] = true;
        chain.push(new nodeCrypto.X509Certificate(one.raw).toString());
        one = one.issuerCertificate;
      }
      socket.end();
      log.debug("Leaving handshake(). " + (stapled ? stapled.length : 0));
      resolve({ stapled: stapled, chain: chain });
    });
    socket.on("error", reject);
  });
}

// OpenSSL's verdict on a response, an implementation this service does not
// share: the signature against the presented chain, and the leaf's status.
function verdict(got) {
  log.debug("Entering verdict().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "staple-"));
  try {
    const at = function (name, content) {
      const file = path.join(dir, name);
      fs.writeFileSync(file, content);
      return file;
    };
    const r = childProcess.spawnSync("openssl", ["ocsp", "-respin",
      at("staple.der", got.stapled), "-issuer", at("issuer.pem", got.chain[1]),
      "-cert", at("leaf.pem", got.chain[0]), "-CAfile",
      at("ca.pem", got.chain.slice(1).join("\n")), "-no_nonce"],
      { encoding: "utf8" });
    log.debug("Leaving verdict().");
    return String(r.stdout || "") + String(r.stderr || "") +
           (r.error ? String(r.error.message) : "");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

// A setting reaches the other nodes behind a balancer a moment later.
async function until(wanted) {
  log.debug("Entering until().");
  const end = Date.now() + 20000;
  let got = await handshake();
  while (!wanted(got) && Date.now() < end) {
    await new Promise(function (resolve) {
      setTimeout(resolve, 500);
    });
    got = await handshake();
  }
  log.debug("Leaving until().");
  return got;
}

async function test() {
  log.debug("Entering test().");
  await K.setProcess(SETTING, "on");
  try {
    const on = await until(function (got) {
      return !!got.stapled;
    });
    check("1. a client that asks for the certificate status is stapled one",
          function () {
      assert.ok(on.stapled, "no response was stapled");
    });
    const said = verdict(on);
    check("2. it verifies against the chain presented and says good",
          function () {
      assert.ok(/Response verify OK/.test(said), said.slice(0, 600));
      assert.ok(/leaf\.pem: good/.test(said), said.slice(0, 600));
    });
    await K.setProcess(SETTING, "off");
    const off = await until(function (got) {
      return !got.stapled;
    });
    check("3. with the setting off the handshake completes without one",
          function () {
      assert.strictEqual(off.stapled, null);
      assert.ok(off.chain.length >= 2);
    });
  } finally {
    await K.resetProcess(SETTING);
  }
  log.debug("Leaving test().");
}

K.main(test, FLOOR);
