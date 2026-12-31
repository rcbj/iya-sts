// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_pki_async_build.js
//
// ---------------------------------------------------------------------------
// A CERTIFICATE AUTHORITY BUILD THAT ANSWERS AT ONCE, OVER THE WIRE (#1651).
//
// What `tests/pki_async_build.js` cannot ask, because it has one process and
// a simulated scheduler: that a run queued by whichever worker took the
// request is started by the real leader, runs on a worker, and is answered,
// finished, to a caller whose polls land anywhere.
//
//   A. `POST /admin-api/pki/build` with `async` is 201 with a `runId` and a
//      `Location`; `GET /admin-api/pki/run` answers it to `done`, and the
//      chain in its answer is the one `GET /admin-api/pki` then has;
//   B. a build refused for what it asks is a 400, with nothing queued;
//   C. another realm does not have the run (404, STS-PKI-0343);
//   D. without `async` the answer is 200 with the chain, as it always was;
//   E. with two-person approval on, `build-scope` with `async` is held (202)
//      and its approval queues the run.
//
// OWNED HERE (local: true): this repository's own certificate authority.
// ---------------------------------------------------------------------------

const assert = require("assert");
const K = require("./oauth_wire_kit.js").kit("sts_pki_async_build");
const consoleSignIn = require("./console_signin.js");
const HttpStatus = require('../../common/http_status');
const log = K.log;

const FLOOR = 9;
// The scheduler's tick, the act and a loaded machine.
const WAIT_MS = 180000;

function check(what, fn) {
  log.debug("Entering check().");
  K.check(what, fn);
  log.debug("Leaving check().");
}

function ask(realm, body) {
  log.debug("Entering ask().");
  log.debug("Leaving ask().");
  return K.send(K.rb(realm) + "/admin-api/pki/build", { json: body });
}

function runOf(realm, runId) {
  log.debug("Entering runOf().");
  log.debug("Leaving runOf().");
  return K.send(K.rb(realm) + "/admin-api/pki/run?run=" +
                encodeURIComponent(runId));
}

// Polls the address the answer named, as a caller does.
async function finished(asked) {
  log.debug("Entering finished().");
  const at = new URL(asked.location, K.base + "/").toString();
  log.debug("finished(): polling " + at);
  const until = Date.now() + WAIT_MS;
  let last = null;
  while (Date.now() < until) {
    last = await K.send(at);
    assert.strictEqual(last.status, HttpStatus.OK, K.shown(last));
    if (last.json.answer) {
      log.debug("Leaving finished().");
      return last;
    }
    await K.sleep(1000);
  }
  throw new Error(at + " did not finish: " + K.shown(last));
}

async function test() {
  log.debug("Entering test().");
  const realm = await K.realm("pkiasync");
  const other = await K.realm("pkiasyncb");

  const asked = await ask(realm, { organisation: "Async " + K.STAMP,
                                   async: true });
  check("A1. an async build is 201 with its run and where to follow it",
        function () {
    assert.strictEqual(asked.status, HttpStatus.CREATED, K.shown(asked));
    assert.ok(asked.json.accepted && asked.json.runId, K.shown(asked));
    // The realm's own address: the default realm answers 404 for this run.
    assert.strictEqual(asked.json.run, "/realm/" + realm +
      "/admin-api/pki/run?run=" + encodeURIComponent(asked.json.runId));
    assert.strictEqual(asked.location, asked.json.run);
  });
  const run = await finished(asked);
  const held = await K.send(K.rb(realm) + "/admin-api/pki");
  check("A2. it is done, and its chain is the hierarchy the realm has",
        function () {
    assert.strictEqual(run.json.state, "done", K.shown(run));
    const chain = run.json.answer.chain;
    assert.strictEqual(chain.organisation, "Async " + K.STAMP);
    assert.deepStrictEqual(chain.tiers.map(function (one) {
      return one.thumbprint;
    }), held.json.chain.tiers.map(function (one) {
      return one.thumbprint;
    }));
    assert.ok(!/PRIVATE KEY/.test(run.text), "a private key was sent");
  });

  const bad = await ask(realm, { keyAlg: "rsa-2048", async: true,
                                 signatureAlg: "sha256-ecdsa" });
  check("B. a build refused for what it asks is refused at once, unqueued",
        function () {
    assert.strictEqual(bad.status, HttpStatus.BAD_REQUEST, K.shown(bad));
    assert.ok(!bad.json.runId, K.shown(bad));
    assert.ok(!/STS-[A-Z]+-\d{4}/.test(bad.text), K.shown(bad));
  });

  const foreign = await K.coded(other, "STS-PKI-0343", function () {
    return runOf(other, asked.json.runId);
  });
  check("C. another realm does not have the run", function () {
    assert.strictEqual(foreign.answer.status, HttpStatus.NOT_FOUND,
                       K.shown(foreign.answer));
    assert.ok(foreign.rose >= 1, "STS-PKI-0343 rows: " + foreign.rose);
  });

  const sync = await ask(realm, { organisation: "Sync " + K.STAMP });
  check("D1. without async the build answers 200 with its chain",
        function () {
    assert.strictEqual(sync.status, HttpStatus.OK, K.shown(sync));
    assert.strictEqual(sync.json.chain.organisation, "Sync " + K.STAMP);
  });
  const old = await runOf(realm, asked.json.runId);
  check("D2. and the first run still answers the chain it built",
        function () {
    assert.strictEqual(old.json.state, "done", K.shown(old));
    assert.strictEqual(old.json.answer.chain.organisation,
                       "Async " + K.STAMP);
  });
  await heldThenQueued();
  log.debug("Leaving test().");
}

// E. `async` DOES NOT GET ROUND TWO-PERSON APPROVAL: the act is held as it
// is without it, and the approval is what queues it. The realm's own setting,
// so no other job's acts are held. The run's credential asks and a person of
// the realm approves, signed in before the setting is on, since granting them
// a role is itself an act it would hold.
async function heldThenQueued() {
  log.debug("Entering heldThenQueued().");
  const realm = await K.realm("pkiheld");
  const at = K.rb(realm);
  // Serving a realm's console registers its callback.
  await K.send(at + "/admin");
  const second = await consoleSignIn.signInToTheConsole(at,
    "second-" + K.STAMP, log, { grant: "write" });
  const approve = function (held) {
    log.debug("Entering approve().");
    log.debug("Leaving approve().");
    return second.api("POST", at + "/admin-api/approvals/approve",
                      { id: held.json.approval.id });
  };
  await K.set(realm, "admin.dualControl", true);
  // Development asks no second administrator (#3670), so the realm is in
  // product mode for E; leaving it would be held in turn.
  await K.set(realm, "global.mode", "product");

  const held = await K.send(at + "/admin-api/pki/build-scope",
                            { json: { async: true } });
  check("E1. with two-person approval on, an async build-scope is 202 held, " +
        "with no run", function () {
    assert.strictEqual(held.status, HttpStatus.ACCEPTED, K.shown(held));
    assert.ok(held.json.pending && held.json.approval, K.shown(held));
    assert.ok(!held.json.runId && !held.json.accepted, K.shown(held));
  });
  const approved = await approve(held);
  const said = JSON.stringify(approved.json).slice(0, 600);
  check("E2. approving it queues the run, and says so", function () {
    assert.strictEqual(approved.status, HttpStatus.OK, said);
    const result = approved.json.result;
    assert.ok(result.accepted && result.runId, said);
    assert.strictEqual(approved.json.approval.outcome.status,
                       HttpStatus.CREATED, said);
    assert.strictEqual(approved.json.approval.outcome.run, result.runId, said);
    assert.strictEqual(result.run, "/realm/" + realm +
      "/admin-api/pki/run?run=" + encodeURIComponent(result.runId));
  });
  const run = await finished({ location: approved.json.result.run });
  check("E3. and the run is done", function () {
    assert.strictEqual(run.json.state, "done", K.shown(run));
    assert.strictEqual(run.json.action, "build-scope");
  });

  // Off again, which is an act it holds, so the realm can be removed.
  let off = await K.send(K.base + "/admin-api/realms/set", { json: {
    id: realm, key: "admin.dualControl", value: "false" } });
  if (off.status === HttpStatus.ACCEPTED) {
    off = await approve(off);
  }
  assert.ok(off.status === HttpStatus.OK && off.json && off.json.ok !== false,
            "two-person approval is still on in " + realm + ": " + off.status +
            " " + JSON.stringify(off.json).slice(0, 400));
  log.debug("Leaving heldThenQueued().");
}

K.main(test, FLOOR);
