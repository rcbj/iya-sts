// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_credential_fuzz.js
//
// ===========================================================================
// PHASE 2 CREDENTIAL FUZZING (#2248), ON THE ISOLATED PRODUCT STACK.
//
// The OAuth/OIDC, SAML, GNAP and Kerberos adapters issue actual
// credentials in throwaway product realms and drive each mutation at its
// consuming endpoint. The common kit asserts refusal and reads the
// operator audit separately.
// ===========================================================================

const assert = require("assert");
const { Command } = require("commander");
const expectation = require("./expectation.js");
const oauth = require("./credential_fuzz_oauth.js");
const saml = require("./credential_fuzz_saml.js");
const gnap = require("./credential_fuzz_gnap.js");
const kerberos = require("./credential_fuzz_kerberos.js");
const bunyan = require("bunyan");
const log = bunyan.createLogger({ name: "sts_credential_fuzz",
  level: process.env.LOG_LEVEL || "info" });

function serviceBase() {
  const stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
  return String(process.env.OID4VCI_ISSUER_URL ||
    stsUrl.replace(/\/sts\/?$/, "")).replace(/\/+$/, "");
}

async function test() {
  if (!process.env.STS_TEST_FUZZ) {
    expectation.declineToRun(log, "not the fuzz mode: this job requires the " +
      "dedicated, product-mode, network-isolated stack");
    return;
  }
  const lanes = String(process.env.STS_SCHEMATHESIS_LANES || "").split(",")
    .filter(Boolean);
  if (lanes.length && lanes.indexOf("fuzz-base") < 0) {
    expectation.declineToRun(log, "credential fuzz runs on the " +
      "fuzz-base lane only; this runner owns " + lanes.join(","));
    return;
  }
  const note = function (message) {
    log.info(message);
  };
  const base = serviceBase();
  const oauthResults = await oauth.run(base, note);
  const samlResults = await saml.run(base, note);
  const gnapResults = await gnap.run(base, note);
  const kerberosResults = await kerberos.run(base, note);
  const results = oauthResults.concat(samlResults, gnapResults,
    kerberosResults);
  assert.ok(oauthResults.length > 0, "OAuth/OIDC credential mutations ran");
  assert.ok(samlResults.length > 0, "SAML credential mutations ran");
  assert.ok(gnapResults.length > 0, "GNAP credential mutations ran");
  assert.ok(kerberosResults.length > 0,
    "Kerberos credential mutations ran");
  results.forEach(function (one) {
    log.info("[credential-fuzz] refused and audited " + one.kind + " / " +
      one.mutation + " at " + one.target + " (" + one.code + ")");
  });
  log.info("[credential-fuzz] " + results.length +
    " OAuth/OIDC, SAML, GNAP and Kerberos mutation cases passed.");
}

new Command().name("sts_credential_fuzz").description(
  "Credential mutation fuzzing in the isolated product stack (#2248)")
  .parse(process.argv);

test().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
