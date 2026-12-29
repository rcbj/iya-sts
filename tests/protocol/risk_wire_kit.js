// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: risk_wire_kit.js
//
// ===========================================================================
// THE PLUMBING OF THE D12 RISK JOBS (#444) — A HELPER, NOT A JOB.
//
// The risk jobs carry the in-process `tests/risk_*.js` files over the wire.
// Each works in a development realm of its own, whose assessments and lists
// are its own, and what each needs is here over `oauth_wire_kit.js`: a
// sign-in at the authorization endpoint from a browser that names itself as
// the job says, the assessment that sign-in left
// (`GET /admin-api/risk`), the person's standing, the realm's operator
// lists, and whether a browser's session is still one the service knows.
//
// An operator list here holds EVERY address, because a job does not know
// which one the service sees it come from.
//
// OWNED HERE (MANIFEST.js's LOCAL_HELPERS).
// ===========================================================================

const assert = require("assert");
const nodeCrypto = require("crypto");
const portal = require("./portal_signin.js");
const authnSignin = require("./authn_signin.js");
const HttpStatus = require('../../common/http_status');

const EVERYWHERE = "0.0.0.0/0\n::/0\n";
const NOWHERE = "192.0.2.250\n";
const CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) " +
  "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36";
const FIREFOX = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) " +
  "Gecko/20100101 Firefox/140.0";
const SCRIPT = "curl/8.5.0";
const DENY = "iplist.operator-deny";
const ALLOW = "iplist.operator-allow";
// How long a change another part of the service makes is waited for.
const TRIES = 60;
const PAUSE_MS = 250;

function riskKit(K) {
  const log = K.log;
  log.debug("Entering riskKit().");
  const APP = "risk-app";
  const BACK = "https://risk.example.net/cb";
  const PASSWORD = "Risk-Passw0rd!-" + K.rand(3);
  let versions = 0;

  // A development realm that assesses its sign-ins from the second on, with
  // an application to sign in to and `settings` over that.
  async function riskRealm(prefix, settings) {
    log.debug("Entering riskRealm(). " + prefix);
    const id = await K.realm(prefix, "development");
    const all = Object.assign({ "risk.minimumHistory": 1,
                                "risk.listsMatchSpecialPurpose": true },
                              settings || {}, { "risk.assessSignIns": true });
    for (const key of Object.keys(all)) {
      await K.set(id, key, all[key]);
    }
    await K.app(id, APP, { oauthClientId: [APP], oauthRedirectUri: [BACK],
      oauthTokenEndpointAuthMethod: "none" });
    log.debug("Leaving riskRealm(). " + id);
    return id;
  }

  // An authorization request; `more` may name another client and its address.
  function authorize(id, b, agent, more) {
    log.debug("Entering authorize().");
    log.debug("Leaving authorize().");
    return b.go(K.rb(id) + "/oauth2/authorize?" + new URLSearchParams(
      Object.assign({ client_id: APP, response_type: "code",
                      scope: "openid", redirect_uri: BACK,
                      state: K.rand(6), code_challenge: K.pkce().challenge,
                      code_challenge_method: "S256" }, more || {}))
      .toString(), { headers: { "User-Agent": agent || CHROME } });
  }

  // ONE SIGN-IN with a password: `o` may name the agent, the password, more
  // of the form's fields, and a browser to do it in. Answers the browser,
  // the status, the service's own answer and the assessment it left.
  async function attempt(id, who, o) {
    log.debug("Entering attempt(). " + who);
    const opts = o || {};
    const agent = opts.agent || CHROME;
    const b = opts.browser || K.browser();
    const known = await rowsOf(id, who);
    const begun = opts.begun ||
      await authorize(id, b, agent, opts.browser ? { prompt: "login" } : {});
    assert.ok(K.toSignIn(begun), K.shown(begun));
    const at = new URL(begun.location, K.base).toString();
    const r = await authnSignin.signInWithJar(K.rb(id), at, Object.assign(
      { action: "login", username: who, password: opts.password || PASSWORD },
      opts.fields || {}), b.jar, { headers: { "User-Agent": agent } });
    const assessed = opts.unassessed ? null
      : await newer(id, who, known.length);
    log.debug("Leaving attempt(). " + r.status);
    return { browser: b, status: r.status, text: r.text, at: r.location,
             answer: r.answer, assessed: assessed };
  }

  // A person's assessments, the newest first.
  async function rowsOf(id, who) {
    log.debug("Entering rowsOf(). " + who);
    const r = await K.send(K.rb(id) + "/admin-api/risk?per=100");
    assert.strictEqual(r.status, HttpStatus.OK, K.shown(r));
    log.debug("Leaving rowsOf().");
    return r.json.assessments.rows.filter(function (row) {
      return row.username === who;
    });
  }

  // The newest once there are more than `had`: an assessment nobody waits
  // for is written after the answer.
  async function newer(id, who, had) {
    log.debug("Entering newer(). " + who);
    let rows = await rowsOf(id, who);
    for (let i = 0; i < TRIES && rows.length <= had; i += 1) {
      await K.sleep(PAUSE_MS);
      rows = await rowsOf(id, who);
    }
    assert.ok(rows.length > had, "no assessment of " + who);
    log.debug("Leaving newer().");
    return rows[0];
  }

  function signal(row, name) {
    log.debug("Entering signal(). " + name);
    log.debug("Leaving signal().");
    return (row.signals || []).find(function (one) {
      return one.signal === name;
    }) || null;
  }

  // What raised or lowered it: every signal but the model's.
  function evidence(row) {
    log.debug("Entering evidence().");
    log.debug("Leaving evidence().");
    return (row.signals || []).map(function (one) {
      return one.signal;
    }).filter(function (name) {
      return name !== "model" && name !== "new-tls-stack";
    }).sort();
  }

  async function standingOf(id, who) {
    log.debug("Entering standingOf().");
    const r = await K.send(K.rb(id) + "/admin-api/users?user=" + who);
    log.debug("Leaving standingOf().");
    return (r.json && r.json.risk) || null;
  }

  // The level of a person's standing once it is `wanted`, or what it is
  // after a while.
  async function standing(id, who, wanted) {
    log.debug("Entering standing(). " + wanted);
    let now = await standingOf(id, who);
    for (let i = 0; i < TRIES && (now || {}).level !== wanted; i += 1) {
      await K.sleep(PAUSE_MS);
      now = await standingOf(id, who);
    }
    log.debug("Leaving standing().");
    return String((now || {}).level || "");
  }

  // One of the realm's operator lists, replaced.
  async function list(id, dataset, content) {
    log.debug("Entering list(). " + dataset);
    versions += 1;
    await K.ok(K.rb(id) + "/admin-api/risk/import", { dataset: dataset,
      realm: id, format: "ip-list", content: content,
      version: "wire-" + versions }, "imported " + dataset);
    log.debug("Leaving list().");
  }

  // Whether this browser's session is one the service still knows: `code`,
  // or the error a browser that is not to be shown anything is answered.
  async function silently(id, b, agent) {
    log.debug("Entering silently().");
    const r = await authorize(id, b, agent, { prompt: "none" });
    const at = new URL(r.location || "/", K.base);
    const said = at.searchParams.get("code") ? "code"
      : String(at.searchParams.get("error") || r.status);
    log.debug("Leaving silently(). " + said);
    return said;
  }

  // The same once it is `wanted`, or what it says after a while.
  async function eventually(id, b, wanted) {
    log.debug("Entering eventually(). " + wanted);
    let said = await silently(id, b);
    for (let i = 0; i < TRIES && said !== wanted; i += 1) {
      await K.sleep(PAUSE_MS);
      said = await silently(id, b);
    }
    log.debug("Leaving eventually(). " + said);
    return said;
  }

  // RFC 6238, for the secret the set-up view shows (base32, grouped);
  // `ahead` is how many steps from now, because a code is spent once.
  function totpCode(secret, ahead) {
    log.debug("Entering totpCode().");
    const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let bits = "";
    for (const c of String(secret).toUpperCase().replace(/[^A-Z2-7]/g, "")) {
      bits += letters.indexOf(c).toString(2).padStart(5, "0");
    }
    const key = Buffer.from((bits.match(/[01]{8}/g) || []).map(function (b) {
      return parseInt(b, 2);
    }));
    const counter = Buffer.alloc(8);
    counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000) +
                                    (ahead || 0)));
    const mac = nodeCrypto.createHmac("sha1", key).update(counter).digest();
    const at = mac[mac.length - 1] & 0x0f;
    log.debug("Leaving totpCode().");
    return String((mac.readUInt32BE(at) & 0x7fffffff) % 1000000)
      .padStart(6, "0");
  }

  // The portal for a person, with nothing assessed while they are in it:
  // what a job sets up there is not history it means to make.
  async function atThePortal(id, who, act) {
    log.debug("Entering atThePortal(). " + who);
    await K.set(id, "risk.assessSignIns", false);
    const session = await portal.signInToThePortal(K.rb(id), who, null,
                                                   { password: PASSWORD });
    const made = await act(session);
    await K.set(id, "risk.assessSignIns", true);
    log.debug("Leaving atThePortal().");
    return made;
  }

  // An authenticator app, enrolled as `/portal/mfa` enrols one: in the
  // portal's session, and for somebody who has none open yet.
  async function totpIn(session) {
    log.debug("Entering totpIn().");
    await session.act("/portal/mfa", { action: "start" });
    const view = await session.page("/portal/mfa");
    const secret = ((view.json || {}).setup || {}).grouped || "";
    const done = await session.act("/portal/mfa", { action: "confirm",
      code: totpCode(secret) });
    assert.ok(done.json && done.json.ok !== false && secret,
              "the authenticator app: " + String(done.text).slice(0, 300));
    log.debug("Leaving totpIn().");
    return secret;
  }

  function enrolTotp(id, who) {
    log.debug("Entering enrolTotp(). " + who);
    log.debug("Leaving enrolTotp().");
    return atThePortal(id, who, totpIn);
  }

  // A second factor's step, opened as the page a sign-in was sent to opens
  // it, and what is posted there.
  async function step(tried, page) {
    log.debug("Entering step().");
    const opened = await authnSignin.step(
      new URL(tried.at, K.base).toString(), { page: page,
        headers: { "User-Agent": CHROME }, cookie: cookieOf(tried.browser) });
    keep(tried.browser, opened.setCookies);
    log.debug("Leaving step(). " + opened.status);
    return opened;
  }

  async function stepAct(tried, opened, op, body) {
    log.debug("Entering stepAct(). " + op);
    const answer = await authnSignin.stepAct(opened, op, body,
      { headers: { "User-Agent": CHROME } });
    keep(tried.browser, answer.setCookies);
    log.debug("Leaving stepAct().");
    return answer;
  }

  function cookieOf(b) {
    log.debug("Entering cookieOf().");
    log.debug("Leaving cookieOf().");
    return Object.keys(b.jar).map(function (name) {
      return name + "=" + b.jar[name];
    }).join("; ");
  }

  function keep(b, lines) {
    log.debug("Entering keep().");
    (lines || []).forEach(function (line) {
      const pair = String(line).split(";")[0];
      const at = pair.indexOf("=");
      if (at > 0) {
        b.jar[pair.slice(0, at)] = pair.slice(at + 1);
      }
    });
    log.debug("Leaving keep().");
  }

  log.debug("Leaving riskKit().");
  return { APP: APP, BACK: BACK, PASSWORD: PASSWORD, CHROME: CHROME,
           FIREFOX: FIREFOX, SCRIPT: SCRIPT, DENY: DENY, ALLOW: ALLOW,
           EVERYWHERE: EVERYWHERE, NOWHERE: NOWHERE,
           riskRealm: riskRealm, authorize: authorize, attempt: attempt,
           rowsOf: rowsOf, newer: newer, signal: signal, evidence: evidence,
           standingOf: standingOf, standing: standing, list: list,
           silently: silently, eventually: eventually,
           totpCode: totpCode, atThePortal: atThePortal,
           totpIn: totpIn,
           enrolTotp: enrolTotp, step: step, stepAct: stepAct, keep: keep };
}

module.exports = { riskKit: riskKit };
