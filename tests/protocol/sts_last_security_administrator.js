// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// File: sts_last_security_administrator.js
//
// ===========================================================================
// THE LAST SECURITY ADMINISTRATOR DOES NOT CLOSE THEIR OWN ACCOUNT (#3345),
// OVER HTTP.
//
// #3072 holds that nobody removes a realm's last Security Administrator. The
// user portal's own "ask for your account to be deleted" disables the
// account at once, which left the realm with nobody able to grant the role
// again. In a realm of its own, with self-service deletion on:
//
//   1. the only holder is refused, 409, and nothing is changed: they are
//      enabled, and the session they asked from still answers;
//   2. a second holder whose account is DISABLED is not somebody who is
//      left: still refused;
//   3. a person without the role closes their account as before;
//   4. with a second holder who can sign in, the last two ask AT ONCE: one
//      account is closed and the other is refused;
//   5. the one who is left asks again and is refused.
//
// `local: true`: the roster and the self-service page are this service's.
// ===========================================================================

"use strict";

const assert = require("assert");
const wire = require("./passkey_wire_kit.js");
const portalSignin = require("./portal_signin.js");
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
var log = bunyan.createLogger({ name: "sts_last_security_administrator",
                                level: appconfig.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug("CONFIG_FILE could not be read, so the configuration is empty: " +
            appconfigProblem.message);
}

const K = wire.kit("sts_last_security_administrator", { log: log });
const check = K.check;
const PASSWORD = "Last-sec-" + K.STAMP + "-Aa1!";

function close(client) {
  log.debug("Entering close(). " + client.user);
  log.debug("Leaving close().");
  return client.act("/portal/self-service/deletion", { confirm: true });
}

async function post(realm, path, body) {
  log.debug("Entering post(). " + path);
  const r = await K.call(realm, "POST", path, body);
  assert.strictEqual(r.status, HttpStatus.OK,
                     path + ": " + r.status + " " + r.raw.slice(0, 300));
  log.debug("Leaving post().");
  return r.body;
}

// Whether the person's own session still answers, which a closed account's
// does not.
async function answers(client) {
  log.debug("Entering answers(). " + client.user);
  const r = await client.api("GET", "/account-api/me");
  log.debug("Leaving answers(). " + r.status);
  return r.status === HttpStatus.OK;
}

async function signedIn(realm, name) {
  log.debug("Entering signedIn(). " + name);
  await K.person(realm, name, PASSWORD);
  const client = await portalSignin.signInToThePortal(realm.base, name, null,
    { password: PASSWORD });
  log.debug("Leaving signedIn().");
  return client;
}

function refused(reply) {
  log.debug("Entering refused().");
  assert.strictEqual(reply.status, HttpStatus.CONFLICT,
                     reply.status + " " + reply.text.slice(0, 300));
  assert.strictEqual(reply.json && reply.json.ok, false, reply.text);
  assert.ok(!/STS-[A-Z]+-\d/.test(reply.text),
            "an error code reached the person: " + reply.text);
  log.debug("Leaving refused().");
}

async function test() {
  log.debug("Entering test().");
  log.info("Driving the last Security Administrator's own account at " +
           K.root);
  const realm = await K.realm("lastsec", "development");
  await K.mustSet(realm, "selfService.enabled", true);
  await K.mustSet(realm, "selfService.accountDeletion", true);
  const name = function (what) {
    return ("ls-" + what + "-" + K.STAMP).slice(0, 40);
  };
  const [ann, bob, carl] = [
    await signedIn(realm, name("ann")), await signedIn(realm, name("bob")),
    await signedIn(realm, name("carl"))];
  const grant = function (client) {
    return post(realm, "/rbac/grant", { username: client.user,
                                        role: "security" });
  };

  await grant(ann);
  const only = await close(ann);
  const annStays = await answers(ann);
  check("1. the only Security Administrator does not close their own " +
        "account, 409, and stays signed in", function () {
    refused(only);
    assert.ok(/Security Administrator/.test(only.text), only.text);
    assert.strictEqual(annStays, true);
  });

  await grant(bob);
  await post(realm, "/users/disable", { user: bob.user });
  const besideDisabled = await close(ann);
  const annStaysToo = await answers(ann);
  check("2. a second holder whose account is disabled is not somebody who " +
        "is left", function () {
    refused(besideDisabled);
    assert.strictEqual(annStaysToo, true);
  });

  const plain = await close(carl);
  const carlStays = await answers(carl);
  check("3. a person without the role closes their account as before",
        function () {
    assert.strictEqual(plain.status, HttpStatus.OK, plain.text);
    assert.strictEqual(plain.json.signedOut, true, plain.text);
    assert.strictEqual(carlStays, false);
  });

  const dora = await signedIn(realm, name("dora"));
  await grant(dora);
  const both = await Promise.all([close(ann), close(dora)]);
  const stay = [await answers(ann), await answers(dora)];
  check("4. the last two who can sign in ask at once: one account is " +
        "closed and the other is refused", function () {
    const said = JSON.stringify(both.map(function (r) {
      return [r.status, r.text.slice(0, 200)];
    }));
    const closed = both.filter(function (r) {
      return r.status === HttpStatus.OK;
    });
    assert.strictEqual(closed.length, 1, said);
    refused(both[0].status === HttpStatus.OK ? both[1] : both[0]);
    assert.deepStrictEqual(stay, both.map(function (r) {
      return r.status !== HttpStatus.OK;
    }), said + " " + JSON.stringify(stay));
  });

  const left = stay[0] ? ann : dora;
  const again = await close(left);
  const leftStays = await answers(left);
  check("5. the one who is left asks again and is refused", function () {
    refused(again);
    assert.strictEqual(leftStays, true);
  });
  log.debug("Leaving test().");
}

K.main(test);
