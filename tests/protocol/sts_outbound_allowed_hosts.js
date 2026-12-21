// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_outbound_allowed_hosts.js
//
// ===========================================================================
// THE HOSTS THIS SERVICE MAY DIAL, SET THROUGH /admin-api AND OBSERVED AT
// THE FAR END (#2474, #2481).
//
// `security.outboundAllowedHosts` decides whether a domain name or a public
// IP address is dialled at all (`federation/federation_http.ts`'s
// `outboundListPermits()`, asked in both modes). The in-process files ask
// the function; this job asks the running service, in a throwaway
// DEVELOPMENT realm whose list it writes with the realm's own
// `POST /admin-api/config/set`, and reads what reached the far party:
//
//   1. the partner is `oidc_partner_kit.js`'s stand-in OpenID Provider, in
//      this job's process at OUTBOUND_TEST_HOST, registered as an inbound
//      OpenID Connect relationship whose key set the console's
//      `check-partner` act fetches;
//   2. with a list that names another host, `check-partner` is refused
//      naming `security.outboundAllowedHosts`, and the partner records no
//      request — the refusal is before the dial;
//   3. with a list that names the partner's host, the same act reads the key
//      set, and the partner records the `jwks` request;
//   4. the same host written in upper case with a trailing dot still names
//      it (the list is compared in one spelling).
//
// The list governs a domain name, and a private IP literal needs no entry:
// where OUTBOUND_TEST_HOST is an IP address (the default `127.0.0.1` of a
// run with no peer host), sections 2 and 4 are skipped, saying so, and
// section 3 still asserts that a private address is dialled whatever the
// list names.
//
// THE REALM IS REMOVED WHEN THE JOB PASSES and left standing when it fails,
// so a failure can be read (tests/CLAUDE.md). OWNED HERE (local: true).
// ===========================================================================

const assert = require("assert");
const net = require("net");
const K = require("./oauth_wire_kit.js").kit("sts_outbound_allowed_hosts");
const P = require("./oidc_partner_kit.js");
const HttpStatus = require('../../common/http_status');

const log = K.log;
const RELATIONSHIP = "oah-partner";

let REALM = null;
let OP = null;

function api(path, body) {
  log.debug("Entering api(). " + path);
  log.debug("Leaving api().");
  return K.send(K.rb(REALM) + "/admin-api" + path,
                body === undefined ? {} : { json: body });
}

// The realm's list, through its own config/set.
async function setList(value) {
  log.debug("Entering setList(). " + value);
  const r = await api("/config/set",
                      { key: "security.outboundAllowedHosts", value: value });
  assert.strictEqual(r.status, HttpStatus.OK, "config/set " + value + ": " +
                     r.text.slice(0, 300));
  log.debug("Leaving setList().");
}

async function makeRelationship() {
  log.debug("Entering makeRelationship().");
  const base = OP.base;
  const made = await api("/federation/create", { id: RELATIONSHIP,
    role: "service-provider", protocol: "oidc", peer: base });
  assert.strictEqual(made.status, HttpStatus.OK, made.text.slice(0, 300));
  const fields = { fedClientId: "oah-client",
    fedClientSecret: "oah-secret-" + K.STAMP, fedSsoUrl: base + "authorize",
    fedTokenUrl: base + "token", fedJwksUri: base + "jwks",
    fedUserinfoUrl: base + "userinfo", fedScope: "openid" };
  for (const field of Object.keys(fields)) {
    const r = await api("/federation/set", { id: RELATIONSHIP, field: field,
                                             value: fields[field] });
    assert.strictEqual(r.status, HttpStatus.OK, field + ": " + r.text.slice(0,
      300));
  }
  const on = await api("/federation/enable", { id: RELATIONSHIP });
  assert.strictEqual(on.status, HttpStatus.OK, on.text.slice(0, 300));
  log.debug("Leaving makeRelationship().");
}

// `check-partner`, with the partner's record of what reached it.
async function checkPartner() {
  log.debug("Entering checkPartner().");
  OP.op.calls = [];
  const r = await api("/federation/check-partner", { id: RELATIONSHIP });
  const reached = OP.op.calls.map(function (c) {
    return c.path;
  });
  log.debug("Leaving checkPartner(). " + r.status);
  return { r: r, reached: reached };
}

async function test() {
  log.debug("Entering test().");
  OP = await P.partner(K, { sub: "oah-person" });
  try {
    REALM = await K.realm("oah", "development", {
      "federation.outboundAllowHttp": "true",
      "federation.outboundSkipTlsVerification": "true" });
    await makeRelationship();
    const host = new URL(OP.base).hostname.replace(/^\[|\]$/g, "");
    const isAddress = net.isIP(host) !== 0;

    if (isAddress) {
      log.info("SKIPPED (sections 2 and 4): OUTBOUND_TEST_HOST is the IP " +
               "address " + host + ", which the list does not govern; a " +
               "run with a peer host name asks them.");
    } else {
      log.info("=== 2. a list that names another host ===");
      await setList("elsewhere.example.test");
      const refused = await checkPartner();
      K.check("2a. check-partner is refused, naming " +
              "security.outboundAllowedHosts", function () {
        assert.strictEqual(refused.r.status >= HttpStatus.BAD_REQUEST, true,
                           K.shown(refused.r));
        assert.ok(/security\.outboundAllowedHosts/.test(refused.r.text),
                  refused.r.text.slice(0, 300));
      });
      K.check("2b. and nothing reached the partner", function () {
        assert.deepStrictEqual(refused.reached, []);
      });
    }

    log.info("=== 3. a list that names the partner's host ===");
    await setList(isAddress ? "elsewhere.example.test" : host);
    const dialled = await checkPartner();
    K.check("3a. check-partner reads the partner's key set", function () {
      assert.strictEqual(dialled.r.status, HttpStatus.OK, K.shown(dialled.r));
      assert.strictEqual(dialled.r.json && dialled.r.json.ok, true,
                         dialled.r.text.slice(0, 300));
      assert.ok(dialled.r.json.keys >= 1, dialled.r.text.slice(0, 300));
    });
    K.check("3b. and the partner was asked for it", function () {
      assert.ok(dialled.reached.indexOf("/op/jwks") >= 0,
                JSON.stringify(dialled.reached));
    });

    if (!isAddress) {
      log.info("=== 4. the same host in another spelling ===");
      await setList(host.toUpperCase() + ".");
      const spelled = await checkPartner();
      K.check("4. an upper-case entry with a trailing dot names it too",
              function () {
                assert.strictEqual(spelled.r.status, HttpStatus.OK,
                                   K.shown(spelled.r));
                assert.ok(spelled.reached.indexOf("/op/jwks") >= 0,
                          JSON.stringify(spelled.reached));
              });
    }
  } finally {
    OP.close();
  }
  // Removed on a pass only: an assertion above throws first, and a failed
  // job's realm is left standing to be read.
  const removed = await K.send(K.base + "/admin-api/realms/remove",
                               { json: { id: REALM } });
  log.info("removed the realm " + REALM + " (" + removed.status + ")");
  log.debug("Leaving test().");
}

K.main(test, 3);
