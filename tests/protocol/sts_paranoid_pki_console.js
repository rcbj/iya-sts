// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_paranoid_pki_console.js
//
// ===========================================================================
// /admin/pki/trust, DRAWN BY THE CONSOLE'S OWN RUNTIME (#1360).
//
// `local: true`: this repository's console, in a browser. The four tabs; the
// signer truststore's Add through the page's form with a CA this job mints, its
// row drawn, a leaf refused by name, and Remove through the row's button; the
// inventory's empty state and Recheck; and `pki.pins.audit` run through
// `/admin-api/scheduler` and writing what the page draws.
//
// **THE DEFAULT REALM, WITH WHAT THIS JOB ADDS REMOVED IN A `finally`.** A realm's
// console is reached through the switcher, which is `sts_xacml_editor.js`'s
// business; the store is per realm, so nothing here reaches another job's realm,
// and only this job's own CA is asserted against.
// ===========================================================================

const assert = require("assert");
const { Command, Option } = require("commander");
const { Builder, By, logging } = require("selenium-webdriver");
const chrome = require("selenium-webdriver/chrome");
const browserFlags = require("./browser_flags.js");
const credentials = require("../tools/pep-credential.js");
// What the console asks for after a Save — a recent sign-in (#2173), the
// write scope by a popup (#2189) — completed as an administrator would
// (#2196).
const consoleSteps = require("./console_steps.js");
// A password the person holds as their own (#2160).
const ownPassword = require("./own_password.js");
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
var log = bunyan.createLogger({ name: "sts_paranoid_pki_console",
                                level: appconfig.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug("CONFIG_FILE could not be read, so the configuration is empty: " +
            appconfigProblem.message);
}

var stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
var base = String(process.env.OID4VCI_ISSUER_URL ||
                  stsUrl.replace(/\/sts\/?$/, "")).replace(/\/+$/, "");
const STAMP = Date.now().toString(36);
const USER = "paranoid-console-" + STAMP;
const PASSWORD = "Paranoid-console-Passw0rd!-" + STAMP;
const PAGE = "/admin/pki/trust";

let checks = 0;
function check(what, fn) {
  log.debug("Entering check().");
  fn();
  checks += 1;
  log.info("  [ok] " + what);
  log.debug("Leaving check().");
}

async function api(method, path, payload) {
  log.debug("Entering api(). " + method + " " + path);
  const reply = await fetch(base + path, {
    method: method,
    headers: payload === undefined ? {} :
      { "content-type": "application/json" },
    body: payload === undefined ? undefined : JSON.stringify(payload)
  });
  const raw = await reply.text();
  let json = null;
  try {
    json = JSON.parse(raw);
  } catch (e) {
    log.debug("Caught in api(): " + ((e && e.message) || e));
  }
  log.debug("Leaving api().");
  return { status: reply.status, raw: raw, json: json };
}

async function waitForDrawn(driver) {
  log.debug("Entering waitForDrawn().");
  await driver.wait(async function () {
    const now = await driver.executeScript(`
      if (document.readyState !== 'complete') { return ''; }
      const lede = document.querySelector('p.lede');
      if (lede && /^Signing in/.test(lede.textContent)) { return ''; }
      return document.querySelector('.pagehead') ? 'drawn' : '';
    `).catch(function (e) {
      // A document torn down under the probe: asked again.
      log.debug("Caught in waitForDrawn(): " + ((e && e.message) || e));
      return "";
    });
    return now || false;
  }, 20000, "the console never drew the page");
  log.debug("Leaving waitForDrawn().");
}

async function signIn(driver) {
  log.debug("Entering signIn().");
  await driver.get(base + "/admin?realm=default");
  await driver.wait(async function () {
    return (await driver.findElements(By.css("input[name='username']")))
      .length > 0;
  }, 15000, "the sign-in screen never drew its form.");
  await (await driver.findElement(By.css("input[name='username']")))
    .sendKeys(USER);
  await (await driver.findElement(By.css("input[name='password']")))
    .sendKeys(PASSWORD);
  await (await driver.findElement(By.id("kc-login"))).click();
  let clickedAt = 0;
  await driver.wait(async function () {
    const at = await driver.getCurrentUrl();
    if (at.indexOf("/authn/login") < 0 && at.indexOf("/authn/mfa-setup") < 0) {
      return true;
    }
    const ignore = await driver.findElements(By.id("mfa-setup-ignore"));
    if (ignore.length && Date.now() - clickedAt > 5000) {
      clickedAt = Date.now();
      await ignore[0].click().catch(function (e) {
        // A button the page redrew between the find and the click.
        log.debug("Caught in signIn(): " + ((e && e.message) || e));
      });
    }
    return false;
  }, 20000, "signing in left the browser on the sign-in screen.");
  await waitForDrawn(driver);
  log.debug("Leaving signIn().");
}

// The text of one tab, opened: a hidden panel is not in innerText.
async function tabText(driver, tab) {
  log.debug("Entering tabText(). " + tab);
  const url = base + PAGE + "#pki-trust-tab-" + tab;
  await driver.get("about:blank");
  await driver.get(url);
  await waitForDrawn(driver);
  const text = await driver.executeScript(
    "const panel = document.getElementById('pki-trust-tab-" + tab + "');" +
    "return panel ? panel.innerText : '';");
  log.debug("Leaving tabText().");
  return String(text);
}

// ---------------------------------------------------------------------------
// A PRESS THAT IS SEEN TO LAND, AND A FAILURE THAT SAYS WHY (GitHub runs
// 44025839154, single-node, and 44121709873, memory).
//
// Both runs pressed Add or Remove and waited 30 s for an answer that never
// came, and the second run's diagnostic showed that NOTHING was sent: the page
// was where it was pressed, the form still in it, no sign-in-again bar, no
// request after the page's own (not even the OpenAPI document the console
// fetches before it sends a form), no error and no rejected promise in the
// page's console, and in memory mode a service with nothing else to do. The
// console's own ways of sending nothing were ruled out by reading
// `admin-ui/web_runtime.ts`: `onSubmit()` returns without claiming the event
// only for an action off the console's paths, and `submit()` returns before
// its first request only for an ordered choice with nothing ticked
// (`[data-ordered-none]`), the two passkey forms, a field search, a round
// trip and the new person's Fill — none of which this page draws — and
// neither form here has a field the browser validates. Any of them failing
// would have been in the console as an uncaught error, which the browser
// records (checked). What is left is the press itself: the browser's
// `click` never activated the button, so no `submit` event was fired, and
// 22 local runs (Chrome 157 and the suite image's 152, CPU-throttled, with
// the realm switcher's long list) never showed it again.
//
// AND THE PRESS WAS NOT IT (GitHub run 44544256231, memory): with the press
// watched, it landed, the form fired `submit` and the console claimed it,
// and what was left in flight was `GET /admin-api/openapi.json`. That run's
// record is the first that sees a request still in flight, which the two
// runs above could not (resource timing lists only finished requests). The
// cause was the service's: Chrome sometimes stopped handing that 7 MB body
// to the page part-way over HTTP/2, and it is now sent compressed
// (`ShellDocument.compressDocument()`, `tests/http2_large_body.js` E).
//
// SO THE PRESS IS NO LONGER TAKEN ON TRUST:
//   * BEFORE IT, the form is waited for until it is SUBMITTABLE as the
//     console sees it — valid, its button enabled and not inert, none of the
//     conditions above, the sign-in-again bar down, and the button itself the
//     element at its own centre once it is brought to the middle of the
//     window (the console's `.flash` strip is sticky at the top, which is why
//     `sts_admin_console.js`'s `clickInView()` does the same).
//   * THE PRESS IS WATCHED from the window's capture phase: where the
//     `click` landed, whether the form's `submit` was fired, and whether the
//     console claimed it (`defaultPrevented` when it reaches the window,
//     after the console's document listener). WebDriver's click returns once
//     the browser has handled its input, so this is read straight after it.
//   * A PRESS WHOSE CLICK NEVER REACHED THE BUTTON IS PRESSED AGAIN, at most
//     twice more, and says so in the log: nothing can have been sent by a
//     click the button never had, so a second press cannot send anything
//     twice. A click that reached the button and fired no `submit`, or a
//     `submit` the console did not claim, fails AT ONCE with the reason.
//   * A FAILURE CARRIES what the page was doing: `checkValidity()` and each
//     invalid field's name and `validationMessage`, which of the console's
//     reasons to send nothing held, what the press saw, every request the
//     browser STARTED after it with whether it finished (the performance
//     log, which unlike resource timing sees a request still in flight),
//     the page's last requests and its console.
// ---------------------------------------------------------------------------

// The form's state as the console's onSubmit() and submit() would read it,
// and the press last watched. The button is brought to the middle first.
const FORM_STATE = `
  const form = arguments[0];
  const button = arguments[1];
  const describe = function (el) {
    if (!el || !el.tagName) { return String(el); }
    return el.tagName.toLowerCase() + (el.id ? '#' + el.id : '') +
      (el.className && typeof el.className === 'string'
        ? '.' + el.className.trim().split(/\\s+/).join('.') : '') +
      ' "' + String(el.textContent || '').trim().slice(0, 30) + '"';
  };
  if (arguments[2] && document.contains(button)) {
    button.scrollIntoView({ block: 'center' });
  }
  const out = { at: location.href, attached: document.contains(form),
                buttonAttached: document.contains(button),
                valid: form.checkValidity(), early: [] };
  out.invalid = Array.from(form.elements).filter(function (el) {
    return el.willValidate && !el.checkValidity();
  }).map(function (el) {
    return (el.name || describe(el)) + ': ' + el.validationMessage;
  });
  const prefix = (/^(.*?)\\/admin(\\/|$)/.exec(location.pathname) ||
                  ['', ''])[1];
  const target = new URL(form.getAttribute('action') || location.href,
                         location.href);
  const rest = target.pathname.slice(prefix.length);
  if (target.origin !== location.origin) {
    out.early.push('its action is on ' + target.origin);
  }
  if (target.pathname.indexOf(prefix + '/admin') !== 0 ||
      !/^\\/admin(\\/|$)/.test(rest) || /^\\/admin-api(\\/|$)/.test(rest)) {
    out.early.push('its action ' + target.pathname +
                   ' is not a console page');
  }
  if (String(form.getAttribute('method') || 'get').toLowerCase() !==
      'post') {
    out.early.push('it is not a POST form');
  }
  if (form.querySelector('[data-ordered-none]:not([hidden])')) {
    out.early.push('an ordered choice in it has nothing ticked');
  }
  if (form.getAttribute('data-admin-passkey-upgrade') === 'true' ||
      form.getAttribute('data-admin-passkey-enrolment') === 'true') {
    out.early.push('it is a passkey form');
  }
  if (button.matches(':disabled')) {
    out.early.push('its button is disabled');
  }
  if (button.closest('[inert]')) {
    out.early.push('its button is inert');
  }
  if (document.querySelector('[data-reauth]')) {
    out.early.push('the sign-in-again bar is up');
  }
  const box = button.getBoundingClientRect();
  out.box = [Math.round(box.left), Math.round(box.top),
             Math.round(box.width), Math.round(box.height)];
  if (!box.width || !box.height) {
    out.early.push('its button has no box');
  } else {
    const hit = document.elementFromPoint(box.left + box.width / 2,
                                          box.top + box.height / 2);
    if (!hit || (hit !== button && !button.contains(hit))) {
      out.early.push('its button is under ' + describe(hit));
    }
  }
  out.scrollY = Math.round(window.scrollY);
  out.visibility = document.visibilityState;
  out.focused = document.hasFocus();
  const press = window.__stsPress;
  out.press = press ? { clicked: press.clicked, submitted: press.submitted,
                        taken: press.taken, events: press.events } : null;
  return out;
`;

// Watches the next press: every pointer event from the window's capture
// phase, the form's submit, and whether the console claimed it.
const WATCH_PRESS = `
  const form = arguments[0];
  const button = arguments[1];
  if (!window.__stsPressWired) {
    window.__stsPressWired = true;
    const describe = function (el) {
      if (!el || !el.tagName) { return String(el); }
      return el.tagName.toLowerCase() + (el.id ? '#' + el.id : '') +
        ' "' + String(el.textContent || '').trim().slice(0, 20) + '"';
    };
    ['pointerdown', 'mousedown', 'mouseup', 'click'].forEach(function (k) {
      window.addEventListener(k, function (e) {
        const p = window.__stsPress;
        if (!p) { return; }
        p.events.push(k + ' ' + describe(e.target) + ' at ' +
                      Math.round(e.clientX) + ',' + Math.round(e.clientY));
        if (k === 'click' &&
            (e.target === p.button || p.button.contains(e.target))) {
          p.clicked = true;
        }
      }, true);
    });
    window.addEventListener('submit', function (e) {
      const p = window.__stsPress;
      if (p && e.target === p.form) { p.submitted = true; }
    }, true);
    window.addEventListener('submit', function (e) {
      const p = window.__stsPress;
      if (p && e.target === p.form) { p.taken = e.defaultPrevented; }
    }, false);
  }
  window.__stsPress = { form: form, button: button, events: [],
                        clicked: false, submitted: false, taken: null };
`;

async function formState(driver, form, button, centre) {
  log.debug("Entering formState().");
  const state = await driver.executeScript(FORM_STATE, form, button,
                                           !!centre)
    .catch(function (e) {
      // A form the page has drawn again, or a document torn down under the
      // probe: said, rather than thrown.
      log.debug("Caught in formState(): " + ((e && e.message) || e));
      return { error: String((e && e.message) || e) };
    });
  if (state.error) {
    // The press as it was watched is still the window's, form or no form.
    state.press = await driver.executeScript(
      "const p = window.__stsPress;" +
      "return p ? { clicked: p.clicked, submitted: p.submitted," +
      " taken: p.taken, events: p.events } : null;")
      .catch(function (e) {
        log.debug("Caught in formState(): " + ((e && e.message) || e));
        return null;
      });
  }
  log.debug("Leaving formState().");
  return state;
}

// Until the console would send the form: what a person sees before pressing.
async function waitSubmittable(driver, form, button) {
  log.debug("Entering waitSubmittable().");
  let last = null;
  await driver.wait(async function () {
    last = await formState(driver, form, button, true);
    return !last.error && last.valid && last.early.length === 0;
  }, 15000).catch(function (e) {
    log.debug("Caught in waitSubmittable(): " + ((e && e.message) || e));
    throw new Error("the form never became one the console would send: " +
                    JSON.stringify(last));
  });
  log.debug("Leaving waitSubmittable().");
}

// The browser's own record of the requests it STARTED, finished or not.
async function networkSince(driver) {
  log.debug("Entering networkSince().");
  const entries = await driver.manage().logs().get(logging.Type.PERFORMANCE)
    .catch(function (e) {
      log.debug("Caught in networkSince(): " + ((e && e.message) || e));
      return [];
    });
  const started = [];
  const ended = {};
  entries.forEach(function (entry) {
    let message = null;
    try {
      message = JSON.parse(entry.message).message;
    } catch (e) {
      // Not an event this reads.
      log.debug("Caught in networkSince(): " + ((e && e.message) || e));
      return;
    }
    const params = (message && message.params) || {};
    if (message.method === "Network.requestWillBeSent" && params.request &&
        /\/admin-api\/|\/oauth2\//.test(String(params.request.url))) {
      started.push({ id: params.requestId,
                     what: params.request.method + " " +
                           String(params.request.url)
                             .replace(/^https?:\/\/[^/]+/, "") });
    } else if (message.method === "Network.loadingFinished") {
      ended[params.requestId] = "finished";
    } else if (message.method === "Network.loadingFailed") {
      ended[params.requestId] = "failed: " + params.errorText;
    }
  });
  log.debug("Leaving networkSince().");
  return started.map(function (one) {
    return one.what + " (" + (ended[one.id] || "STILL IN FLIGHT") + ")";
  });
}

// Presses the button and reads what the press did; again where its click
// never reached the button.
async function press(driver, form, button) {
  log.debug("Entering press().");
  let seen = null;
  for (let attempt = 1; attempt <= 3; attempt++) {
    await driver.executeScript(WATCH_PRESS, form, button);
    await button.click();
    seen = await formState(driver, form, button, false);
    if (seen.error) {
      throw new Error("the page could not be read after the press: " +
                      seen.error);
    }
    if (!seen.press || seen.press.clicked) {
      break;
    }
    log.info("press " + attempt + " never reached the button, so nothing " +
             "was sent; pressed again: " + JSON.stringify(seen));
  }
  if (!seen.press || !seen.press.clicked) {
    throw new Error("three presses never reached the button: " +
                    JSON.stringify(seen));
  }
  if (!seen.press.submitted) {
    throw new Error("the button was clicked and the form fired no submit " +
                    "event: " + JSON.stringify(seen));
  }
  if (seen.press.taken !== true) {
    throw new Error("the form's submit was not claimed by the console: " +
                    JSON.stringify(seen));
  }
  log.debug("Leaving press().");
}

// THE STEPS AFTER A PRESS (#2196), completed by `console_steps.js`; set in
// test() once there is a driver.
let steps = null;

// Whether the browser has the answer to this trust action: a response for
// its path that is not a challenge (`challenge` false), or one that is —
// a 401 or a 403, which the step after it sends again (`challenge` true).
// The flag is read into `want` first: inside the `some()` callback
// `arguments[1]` is the entry's INDEX, so the comparison was never true and
// every press waited out the steps' quiet period as "no answer yet".
function answered(driver, action, challenge) {
  log.debug("Entering answered().");
  log.debug("Leaving answered().");
  return driver.executeScript(
    "const path = '/admin-api/pki/trust/' + arguments[0];" +
    "const want = arguments[1];" +
    "return performance.getEntriesByType('resource')" +
    ".some(function (one) { return one.name.endsWith(path) &&" +
    " ([401, 403].indexOf(one.responseStatus) >= 0) === want; });",
    action, !!challenge).catch(function (e) {
      log.debug("Caught in answered(): " + ((e && e.message) || e));
      return false;
    });
}

// Submits the form on the open tab that holds this field.
async function submitFormHolding(driver, tab, selector, fields, answerMs,
                                 pressedAgain) {
  log.debug("Entering submitFormHolding(). " + selector);
  await driver.wait(async function () {
    return (await driver.findElements(
      By.css("#pki-trust-tab-" + tab + " " + selector))).length > 0;
  }, 15000, "no form holding " + selector);
  const field = await driver.findElement(
    By.css("#pki-trust-tab-" + tab + " " + selector));
  const form = await field.findElement(By.xpath("ancestor::form"));
  for (const name of Object.keys(fields || {})) {
    await driver.executeScript(
      "arguments[0].querySelector('[name=\"" + name + "\"]').value = " +
      "arguments[1];", form, fields[name]);
  }
  const before = await driver.getCurrentUrl();
  const action = await (await form.findElement(
    By.css("input[name='action']"))).getAttribute("value");
  const button = await form.findElement(By.css("button[type='submit']"));
  await waitSubmittable(driver, form, button);
  // What the page loaded is read and dropped, so the record a failure
  // reports holds only what the press started.
  await networkSince(driver);
  const start = await steps.before();
  await press(driver, form, button);
  // WHAT THE CONSOLE ASKS FOR FIRST (#2196): a popup, a Continue, a sign-in
  // again, done as the person does it. A page that left to sign in sent
  // nothing, and is pressed again.
  const stepped = await steps.after(start, {
    settled: function () {
      return answered(driver, action, false);
    },
    stepping: function () {
      return answered(driver, action, true);
    }
  });
  if (stepped.leftToSignIn && !pressedAgain) {
    await waitForDrawn(driver);
    log.info("the " + action + " form was not sent: the console signed in " +
             "again on the page. Pressed again.");
    await submitFormHolding(driver, tab, selector, fields, answerMs, true);
    log.debug("Leaving submitFormHolding(). Pressed again.");
    return;
  }
  // UNTIL THE ANSWER HAS ARRIVED, NOT FOR A FIXED TIME. The console fetches the
  // API document before it sends a form, about 0.8s on an idle stack. After a
  // fixed 1.5s on a busy machine the next read found Remove not yet done, and
  // a navigation that soon cancels the request. The browser records the POST
  // when its answer is in, refused or not.
  await driver.wait(function () {
    return driver.executeScript(
      "const path = '/admin-api/pki/trust/' + arguments[0];" +
      "return performance.getEntriesByType('resource')" +
      ".some(function (one) { return one.name.endsWith(path); });", action);
  }, answerMs || 30000, "no answer to the " + action + " form")
    .catch(async function (e) {
      // WHAT THE PAGE WAS DOING, rather than a bare timeout (GitHub run
      // 44025839154, single-node: Remove had no answer after 30 s and the
      // service logged nothing for it): the form as the console reads it
      // and the press (above), the requests the press started and whether
      // each finished, the last requests the page completed, and its
      // console.
      log.debug("Caught waiting for the answer: " + ((e && e.message) || e));
      const state = await formState(driver, form, button, false);
      const started = await networkSince(driver);
      const seen = await driver.executeScript(
        "return { text: document.body.innerText.slice(0, 300)," +
        " requests: performance.getEntriesByType('resource')" +
        ".slice(-15).map(function (one) {" +
        " return one.name.replace(location.origin, '') + ' ' +" +
        " Math.round(one.duration) + 'ms'; }) };")
        .catch(function (err) {
          return { error: String((err && err.message) || err) };
        });
      const pageConsole = await driver.manage().logs()
        .get(logging.Type.BROWSER).then(function (entries) {
          return entries.slice(-15).map(function (one) {
            return one.level.name + " " + one.message;
          });
        }, function (err) {
          return ["(no console: " + ((err && err.message) || err) + ")"];
        });
      throw new Error("no answer to the " + action + " form: " +
                      JSON.stringify(state) + " started: " +
                      JSON.stringify(started) + " page: " +
                      JSON.stringify(seen) + " console: " +
                      JSON.stringify(pageConsole));
    });
  await waitForDrawn(driver);
  log.debug("Leaving submitFormHolding(). From " + before);
}

// RENEW ON /admin/pki RUNS AFTER ITS ANSWER (#1651): the page says how the
// run stands under the form, its button waiting, and then draws what the act
// answered. A renewal, because it keeps the authority and the keys, so
// nothing else in the run loses what it holds. What the status line says is
// recorded by an observer, since a fast run is over between two polls here.
async function renewAndFollow(driver) {
  log.debug("Entering renewAndFollow().");
  await driver.get("about:blank");
  await driver.get(base + "/admin/pki");
  await waitForDrawn(driver);
  const field = await driver.findElement(By.css(
    "form input[name='action'][value='recertify']"));
  const form = await field.findElement(By.xpath("ancestor::form"));
  const button = await form.findElement(By.css("button[type='submit']"));
  // The tab it is on, opened as its link opens it, and any disclosure.
  await driver.executeScript(
    "for (let at = arguments[0]; at; at = at.parentElement) {" +
    "  if (at.tagName === 'DETAILS') { at.open = true; }" +
    "  if (at.id && document.querySelector('a[href$=\"#' + at.id + '\"]') &&" +
    "      getComputedStyle(at).display === 'none') {" +
    "    location.hash = at.id;" +
    "  }" +
    "}", form);
  await driver.executeScript(
    "window.__stsRun = { said: [], waited: false };" +
    "const form = arguments[0];" +
    "const button = arguments[1];" +
    "new MutationObserver(function () {" +
    "  const line = form.querySelector('[data-pki-run][role=status]');" +
    "  const text = line ? line.textContent : '';" +
    "  if (text && window.__stsRun.said.indexOf(text) < 0) {" +
    "    window.__stsRun.said.push(text);" +
    "    window.__stsRun.waited = button.disabled;" +
    "  }" +
    "}).observe(form, { childList: true, subtree: true," +
    " characterData: true });", form, button);
  await waitSubmittable(driver, form, button);
  const start = await steps.before();
  await press(driver, form, button);
  const queued = function () {
    log.debug("Entering queued().");
    log.debug("Leaving queued().");
    return driver.executeScript(
      "return performance.getEntriesByType('resource').some(" +
      "function (one) { return one.name.endsWith(" +
      "'/admin-api/pki/recertify') && one.responseStatus === 201; });");
  };
  await steps.after(start, { settled: queued });
  const wasQueued = await driver.wait(queued, 15000).catch(function (e) {
    // The check below reports it.
    log.debug("Caught in renewAndFollow(): " + ((e && e.message) || e));
    return false;
  });
  // The scheduler's tick, the renewal, and a loaded machine.
  let page = "";
  await driver.wait(async function () {
    page = String(await driver.executeScript(
      "return document.body.innerText;"));
    return /were renewed under the same/.test(page);
  }, 120000).catch(function (e) {
    // The checks below report what the page said instead.
    log.debug("Caught in renewAndFollow(): " + ((e && e.message) || e));
  });
  const seen = await driver.executeScript("return window.__stsRun;");
  check("Renew is answered 201, a run made and not an act done", function () {
    assert.strictEqual(wasQueued, true, JSON.stringify(seen));
  });
  check("Renew is answered at once and the page says how the run stands, " +
        "its button waiting", function () {
    assert.ok(seen && seen.said.length >= 1, JSON.stringify(seen));
    assert.ok(seen.waited, "the button could be pressed again");
  });
  check("and then draws what the act answered", function () {
    assert.ok(/were renewed under the same/.test(page), page.slice(0, 600));
  });
  log.debug("Leaving renewAndFollow().");
}

async function test() {
  log.debug("Entering test().");
  log.info("/admin/pki/trust at " + base);
  // THE PASSWORD IS THE PERSON'S OWN (#2160): typed by an administrator it
  // is temporary in product, so it is a temporary one, and the person
  // chooses PASSWORD (`own_password.js`).
  const temporary = ownPassword.temporaryFor(PASSWORD);
  const created = await api("POST", "/admin-api/users/create", {
    username: USER, invent: false,
    attributes: { cn: USER, givenName: "Paranoid", sn: "Console",
                  mail: USER + "@paranoid.test" },
    credential: "password", password: temporary });
  assert.ok(created.status === HttpStatus.OK, created.raw.slice(0, 300));
  await ownPassword.chooseOwn(base, USER, temporary, PASSWORD,
    function (who, value) {
      log.debug("Entering setPassword().");
      log.debug("Leaving setPassword().");
      return api("POST", "/admin-api/users/set-password",
                 { user: who, password: value });
    });
  const granted = await api("POST", "/admin-api/rbac/grant",
                            { username: USER, role: "write" });
  assert.strictEqual(granted.status, HttpStatus.OK, granted.raw.slice(0, 300));
  // RSA-3072 (#2479): product holds a new truststore anchor to
  // keys.peerRsaMinBits, and an RSA-2048 Root is refused STS-PKI-0232.
  const minted = await credentials.mint({ crlBase: "", keyAlg: "rsa-3072",
    rootSubject: "CN=paranoid console " + STAMP + ",O=iya-sts tests",
    subject: "CN=paranoid-console-leaf-" + STAMP + ",O=iya-sts tests" });
  const commonName = "paranoid console " + STAMP;
  const leafName = "paranoid-console-leaf-" + STAMP;

  const options = new chrome.Options();
  // The page's console, read only when a form has no answer.
  const prefs = new logging.Preferences();
  prefs.setLevel(logging.Type.BROWSER, logging.Level.ALL);
  // And the requests the browser started, which a form with no answer
  // reports whether or not they finished (`networkSince()`).
  prefs.setLevel(logging.Type.PERFORMANCE, logging.Level.ALL);
  options.setLoggingPrefs(prefs);
  options.addArguments("--headless=new", "--no-sandbox",
      "--disable-dev-shm-usage", "--window-size=1400,1200");
  browserFlags.addBrowserAccessFlags(options, base);
  const driver = await new Builder().forBrowser("chrome")
      .setChromeOptions(options).build();
  steps = consoleSteps.forDriver(driver, {
    credentials: function () {
      return { username: USER, password: PASSWORD };
    },
    log: log
  });
  try {
    await signIn(driver);

    log.info("=== a. the four tabs ===");
    const paranoid = await tabText(driver, "paranoid");
    const signers = await tabText(driver, "signers");
    const pins = await tabText(driver, "pins");
    const client = await tabText(driver, "client");
    // THE MASTER AS THE API ANSWERS IT, not a literal (2026-11-10): every
    // appconfig file this repository packages forces it `off`
    // (env/local.js), and a stack on another file may say `auto`.
    const trustView = await api("GET", "/admin-api/pki/trust");
    assert.strictEqual(trustView.status, HttpStatus.OK, trustView.raw.slice(0,
      300));
    const master = JSON.parse(trustView.raw).master.value;
    check("Paranoid PKI draws the master and every use case", function () {
      assert.ok(paranoid.indexOf(master) >= 0,
                master + " in " + paranoid.slice(0, 300));
      ["tls-client", "saml-signer", "fido-mds"].forEach(function (id) {
        assert.ok(paranoid.indexOf(id) >= 0, id);
      });
    });
    check("the signer truststore tab draws its add form", function () {
      assert.ok(signers.length > 50, signers.slice(0, 200));
    });
    check("the inventory tab draws its table", function () {
      assert.ok(pins.length > 50, pins.slice(0, 200));
    });
    check("the client truststore tab says what it is", function () {
      assert.ok(client.length > 20, client);
    });
    const link = await driver.executeScript(
      "const a = document.querySelector(" +
      "'#pki-trust-tab-client a[href$=\"/admin/tls/trust\"]');" +
      "return a ? a.getAttribute('href') : '';");
    check("and the link is that page", function () {
      assert.ok(/\/admin\/tls\/trust$/.test(String(link)), String(link));
    });

    log.info("=== b. add and remove through the page ===");
    await tabText(driver, "signers");
    await submitFormHolding(driver, "signers", "textarea[name='certificates']",
                            { certificates: minted.anchorPem });
    const afterAdd = await tabText(driver, "signers");
    check("Add draws the CA in the table", function () {
      assert.ok(afterAdd.indexOf(commonName) >= 0, afterAdd.slice(0, 500));
    });
    const held = await api("GET", "/admin-api/pki/trust");
    const row = held.json.truststore.entries.filter(function (entry) {
      return entry.subject.indexOf(commonName) >= 0;
    })[0];
    check("and the API reads the same row, an anchor from this door",
          function () {
      assert.ok(row, held.raw.slice(0, 400));
      assert.strictEqual(row.kind, "anchor");
      assert.strictEqual(row.source, "runtime");
      assert.strictEqual(row.addedBy, USER);
    });
    await tabText(driver, "signers");
    await submitFormHolding(driver, "signers", "textarea[name='certificates']",
                            { certificates: minted.certPem });
    // The refusal is drawn just after its answer arrives.
    await driver.wait(async function () {
      return /is a leaf/.test(String(await driver.executeScript(
        "return document.body.innerText;")));
    }, 15000).catch(function (e) {
      // The check below reports what the page said instead.
      log.debug("Caught waiting for the refusal: " + ((e && e.message) || e));
    });
    const leafRefused = await driver.executeScript(
      "return document.body.innerText;");
    check("a leaf is refused by name, and is not in the table", function () {
      assert.ok(/is a leaf/.test(String(leafRefused)),
                String(leafRefused).slice(0, 500));
    });
    const after = await api("GET", "/admin-api/pki/trust");
    check("the API agrees", function () {
      assert.ok(!after.json.truststore.entries.some(function (entry) {
        return entry.subject.indexOf(leafName) >= 0;
      }));
    });
    await tabText(driver, "signers");
    await submitFormHolding(driver, "signers",
      "input[name='fingerprint'][value='" + row.fingerprint256 + "']");
    const afterRemove = await api("GET", "/admin-api/pki/trust");
    check("Remove takes the row away", function () {
      assert.ok(!afterRemove.json.truststore.entries.some(function (entry) {
        return entry.fingerprint256 === row.fingerprint256;
      }));
    });

    log.info("=== c. the inventory and the job ===");
    await tabText(driver, "pins");
    // RECHECK IS THE WHOLE AUDIT, ANSWERED WHEN IT IS DONE: every pin of the
    // default realm (one per AWS region and the rest) and every truststore
    // entry assessed afresh (`CertificateTrust.auditRealm()`). On the two-cell
    // stack under the suite's load that was over the 30 s an add or a remove
    // gets (GitHub Actions run 43884417831, cells mode), so it gets 120 s.
    await submitFormHolding(driver, "pins", "input[value='recheck']",
                            undefined, 120000);
    const rechecked = await api("GET", "/admin-api/pki/trust");
    check("Recheck writes what the page draws", function () {
      assert.ok(rechecked.json.assessedAt > 0, rechecked.raw.slice(0, 300));
    });
    const queued = await api("POST", "/admin-api/scheduler/run",
                             { job: "pki.pins.audit", realm: "default" });
    check("pki.pins.audit is queued by hand", function () {
      assert.strictEqual(queued.status, HttpStatus.ACCEPTED, queued.raw.slice(0,
        300));
      assert.ok(queued.json.runId, queued.raw.slice(0, 300));
    });
    let state = "";
    for (let i = 0; i < 60 && state !== "succeeded" && state !== "failed";
         i++) {
      const seen = await api("GET", "/admin-api/scheduler?run=" +
                                    encodeURIComponent(queued.json.runId));
      state = seen.json && seen.json.detail && seen.json.detail.state || "";
      if (state !== "succeeded" && state !== "failed") {
        await new Promise(function (resolve) {
          setTimeout(resolve, 1000);
        });
      }
    }
    const afterJob = await api("GET", "/admin-api/pki/trust");
    check("and it succeeds, and moves the audit's moment", function () {
      assert.strictEqual(state, "succeeded");
      assert.ok(afterJob.json.assessedAt >= rechecked.json.assessedAt);
    });

    log.info("=== d. an act the page follows to its answer (#1651) ===");
    await renewAndFollow(driver);
  } finally {
    await driver.quit();
    const held = await api("GET", "/admin-api/pki/trust");
    for (const entry of (held.json && held.json.truststore.entries) || []) {
      if (entry.subject.indexOf(STAMP) >= 0) {
        await api("POST", "/admin-api/pki/trust/remove",
                  { fingerprint: entry.fingerprint256 });
      }
    }
  }
  assert.ok(checks >= 10, "only " + checks + " checks ran; a section has " +
                                            "stopped being called.");
  log.info(checks + " check(s) passed.");
  log.info("Test completed successfully.");
  log.debug("Leaving test().");
}

const program = new Command();
program
  .name("sts_paranoid_pki_console")
  .description("/admin/pki/trust in a browser (#1360).")
  .addOption(new Option("-u, --url <url>", "base url (this test reads it " +
                                           "from the environment)"))
  .parse(process.argv);

test().then(function () {
  process.exit(0);
}, function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
