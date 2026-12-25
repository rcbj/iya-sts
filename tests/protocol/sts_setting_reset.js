// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_setting_reset.js
//
// ---------------------------------------------------------------------------
// A SETTING'S RESET ON A CONSOLE PAGE, OVER HTTP. The button posts the whole
// section it is in, with the setting named in `reset`, to `config/set-many`.
// So the answer has to fit that operation's model: one that does not is a 500,
// and what was done is undone. In the default realm and in one of its own.
//
// OWNED HERE (local: true).
// ---------------------------------------------------------------------------

const assert = require("assert");
const { Command, Option } = require("commander");
const names = require("./random_username.js");
// The values common/http_status names on a later line.
const HttpStatus = { OK: 200, BAD_REQUEST: 400 };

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
var log = bunyan.createLogger({ name: "sts_setting_reset",
                                level: appconfig.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug("CONFIG_FILE could not be read, so the configuration is empty: " +
            appconfigProblem.message);
}

var stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
var base = String(process.env.OID4VCI_ISSUER_URL ||
                  stsUrl.replace(/\/sts\/?$/, "")).replace(/\/+$/, "");
const STAMP = names.runStamp();
const REALM = ("reset-" + STAMP).toLowerCase().replace(/[^a-z0-9-]/g, "")
                                              .slice(0, 31);
const KEY = "backupCodes.count";
const VALUE = "11";

async function call(method, url, body) {
  log.debug("Entering call(). " + method + " " + url);
  const r = await fetch(url, { method: method, redirect: "manual",
    headers: body ? { "content-type": "application/json" } : {},
    body: body ? JSON.stringify(body) : undefined });
  const text = await r.text();
  log.debug("Leaving call(). " + r.status);
  return { status: r.status, text: text };
}

async function must(url, body) {
  log.debug("Entering must().");
  const r = await call("POST", url, body);
  assert.strictEqual(r.status, HttpStatus.OK, url + ": " + r.text);
  log.debug("Leaving must().");
}

// The section KEY is in, as the service has it.
async function section(at) {
  log.debug("Entering section().");
  const r = await call("GET", at + "/admin-api/config");
  assert.strictEqual(r.status, HttpStatus.OK, r.text);
  const group = JSON.parse(r.text).groups.filter(function (one) {
    return one.settings.some(function (row) {
      return row.key === KEY;
    });
  })[0];
  assert.ok(group, "no section holds " + KEY);
  log.debug("Leaving section().");
  return group.settings;
}

async function text(at) {
  log.debug("Entering text().");
  const row = (await section(at)).filter(function (one) {
    return one.key === KEY;
  })[0];
  log.debug("Leaving text().");
  return String(row.text);
}

// What the button sends: every field of its form a browser submits, and the
// setting it is beside.
async function pressReset(at) {
  log.debug("Entering pressReset().");
  const body = { from: "/admin/backup-codes", reset: KEY };
  (await section(at)).forEach(function (row) {
    if (row.editable) {
      body[row.key] = String(row.text);
    }
  });
  const answer = await call("POST", at + "/admin-api/config/set-many", body);
  log.debug("Leaving pressReset().");
  return answer;
}

async function theReset(where, at) {
  log.debug("Entering theReset(). " + where);
  const before = await text(at);
  assert.notStrictEqual(before, VALUE, "the value set has to be another one");
  await must(at + "/admin-api/config/set", { key: KEY, value: VALUE });
  try {
    assert.strictEqual(await text(at), VALUE);
    const answer = await pressReset(at);
    const after = await text(at);
    log.info(where + ": answered " + answer.status + " " +
             answer.text.slice(0, 300) + "; the setting is " + after);
    assert.strictEqual(answer.status, HttpStatus.OK, answer.text);
    const json = JSON.parse(answer.text);
    assert.strictEqual(json.ok, true);
    assert.deepStrictEqual(json.changed, [KEY]);
    assert.strictEqual(after, before);
    const again = await pressReset(at);
    assert.strictEqual(again.status, HttpStatus.BAD_REQUEST,
                       "one that is not set is refused: " + again.text);
  } finally {
    // Later jobs assert that no override is in force.
    if (await text(at) !== before) {
      await must(at + "/admin-api/config/reset", { key: KEY });
    }
    // One that was in force before this job is put back.
    if (await text(at) !== before) {
      await must(at + "/admin-api/config/set", { key: KEY, value: before });
    }
  }
  log.info("  [ok] a Reset puts the setting back: " + where);
  log.debug("Leaving theReset().");
}

async function test() {
  log.debug("Entering test().");
  await must(base + "/admin-api/realms/create", { id: REALM });
  const failed = [];
  for (const [where, at] of [["the default realm", base],
    ["another realm", base + "/realm/" + REALM]]) {
    try {
      await theReset(where, at);
    } catch (e) {
      log.error(where + ": " + (e.stack || e.message));
      failed.push(where);
    }
  }
  assert.deepStrictEqual(failed, []);
  // Left standing after a failure, to be looked at.
  await must(base + "/admin-api/realms/remove", { id: REALM });
  log.info("Test completed successfully.");
  log.debug("Leaving test().");
}

const program = new Command();
program
  .name("sts_setting_reset")
  .description("A setting's Reset on a console page puts the setting back.")
  .addOption(new Option("-u, --url <url>", "base url (unused: this test " +
                                           "needs no browser)"))
  .parse(process.argv);

test().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
