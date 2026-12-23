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
//   A. `POST /admin-api/pki/build` with `async` is 202 with a `runId` and a
//      `Location`; `GET /admin-api/pki/run` answers it to `done`, and the
//      chain in its answer is the one `GET /admin-api/pki` then has;
//   B. a refused build is a `failed` run with the reason and no code;
//   C. another realm does not have the run (404, STS-PKI-0336);
//   D. without `async` the answer is 200 with the chain, as it always was.
//
// OWNED HERE (local: true): this repository's own certificate authority.
// ---------------------------------------------------------------------------

const assert = require("assert");
const K = require("./oauth_wire_kit.js").kit("sts_pki_async_build");
const HttpStatus = require('../../common/http_status');
const log = K.log;

const FLOOR = 6;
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

async function finished(realm, runId) {
  log.debug("Entering finished(). " + runId);
  const until = Date.now() + WAIT_MS;
  let last = null;
  while (Date.now() < until) {
    last = await runOf(realm, runId);
    assert.strictEqual(last.status, HttpStatus.OK, K.shown(last));
    if (last.json.answer) {
      log.debug("Leaving finished().");
      return last;
    }
    await K.sleep(1000);
  }
  throw new Error("run " + runId + " did not finish: " + K.shown(last));
}

async function test() {
  log.debug("Entering test().");
  const realm = await K.realm("pkiasync");
  const other = await K.realm("pkiasyncb");

  const asked = await ask(realm, { organisation: "Async " + K.STAMP,
                                   async: true });
  check("A1. an async build is 202 with its run and where to follow it",
        function () {
    assert.strictEqual(asked.status, HttpStatus.ACCEPTED, K.shown(asked));
    assert.ok(asked.json.accepted && asked.json.runId, K.shown(asked));
    assert.ok(asked.json.run.endsWith(
      encodeURIComponent(asked.json.runId)), K.shown(asked));
  });
  const run = await finished(realm, asked.json.runId);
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
  const failed = await finished(realm, bad.json.runId);
  check("B. a refused build is a failed run with the reason and no code",
        function () {
    assert.strictEqual(failed.json.state, "failed", K.shown(failed));
    assert.strictEqual(failed.json.answer.ok, false);
    assert.ok(failed.json.answer.errors.join("").length > 10);
    assert.ok(!/STS-[A-Z]+-\d{4}/.test(failed.text), K.shown(failed));
  });

  const foreign = await K.coded(other, "STS-PKI-0336", function () {
    return runOf(other, asked.json.runId);
  });
  check("C. another realm does not have the run", function () {
    assert.strictEqual(foreign.answer.status, HttpStatus.NOT_FOUND,
                       K.shown(foreign.answer));
    assert.ok(foreign.rose >= 1, "STS-PKI-0336 rows: " + foreign.rose);
  });

  const sync = await ask(realm, { organisation: "Sync " + K.STAMP });
  check("D1. without async the build answers 200 with its chain",
        function () {
    assert.strictEqual(sync.status, HttpStatus.OK, K.shown(sync));
    assert.strictEqual(sync.json.chain.organisation, "Sync " + K.STAMP);
  });
  const old = await runOf(realm, asked.json.runId);
  check("D2. and the first run no longer answers a chain that is gone",
        function () {
    assert.strictEqual(old.json.state, "done", K.shown(old));
    assert.ok(!old.json.answer.chain, "the replaced chain is still answered");
  });
  log.debug("Leaving test().");
}

K.main(test, FLOOR);
