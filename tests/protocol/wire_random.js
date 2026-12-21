// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: wire_random.js
//
// ===========================================================================
// A RECORDED `<random>` ACCEPTS ANY RANDOM VALUE IN ITS PLACE (#2654) — A
// HELPER, NOT A JOB.
//
// Every `*_model_wire` test holds a conversation to a snapshot after
// replacing what differs per run with a placeholder, and the last of its
// patterns, `random`, finds a value it has no name for by its look: a run of
// base64 or base64url characters that holds a capital AND a digit. The
// guard is what keeps real words and identifiers (`AuthnContextClassRef`,
// `draft-ietf-oauth-v2-1`, `KRB_AP_ERR_BADKEYVER`) out of it, and it is
// also what a random value sometimes lacks: about one in 36 of 22
// characters has no digit or no capital (measured on #2654), about one in
// 1600 of 43. Such a value was left in the page, and the test
// failed once in a while with nothing wrong — #2030's consent handle,
// #2645's SLH-DSA `pub`, #2653's session sid, each fixed by name as it
// turned up.
//
// No pattern settles it: a looser look either lets random values through
// or swallows real words (both measured on #2654). The SNAPSHOT settles
// it. A place where it holds `<random>` held a random value when it was
// recorded, so `matches(recorded, now)` reads every `<random>` in the
// recorded string as "a placeholder, or any run of those characters", with
// the text around it held exactly. A random value the pattern missed this
// run then matches; a real word anywhere else is still compared byte for
// byte. Each test's `firstDifference()` asks this before it reports two
// strings as different, and says so when it was the reason they matched, so
// a member that wants a name of its own is visible in the log.
//
// What it cannot cover: a value the pattern missed in the run that WROTE
// the snapshot is recorded raw, and every later run differs from it — a
// failure on the first run after recording, not a flake, and the printed
// difference names the place.
//
// OWNED HERE (MANIFEST.js's LOCAL_HELPERS).
// ===========================================================================

const log = require("bunyan").createLogger({ name: "wire_random",
  level: process.env.LOG_LEVEL || "info" });

const PLACEHOLDER = "<random>";

// The union of every test's `random` alphabet: base64url, and base64's `+`,
// `/` and `=` for the SAML and WS-Trust pages. Sixteen is the shortest any
// test masks (`saml_model_wire`'s consent handle).
const VALUE = "(?:<random>|[A-Za-z0-9_+/=-]{16,})";

const escape = function (text) {
  log.debug("Entering escape().");
  log.debug("Leaving escape().");
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
};

// Whether `now` is `recorded` with every recorded `<random>` standing for
// one random value. Only for two strings, and only when the recorded one
// holds a placeholder; anything else is a difference as before.
const matches = function (recorded, now) {
  log.debug("Entering matches().");
  if (typeof recorded !== "string" || typeof now !== "string" ||
      recorded.indexOf(PLACEHOLDER) < 0) {
    log.debug("Leaving matches(). Not a recorded placeholder.");
    return false;
  }
  const shape = new RegExp("^" +
    recorded.split(PLACEHOLDER).map(escape).join(VALUE) + "$");
  const found = shape.test(now);
  log.debug("Leaving matches().");
  return found;
};

module.exports = { matches: matches, PLACEHOLDER: PLACEHOLDER };
