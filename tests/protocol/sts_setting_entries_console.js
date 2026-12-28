// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_setting_entries_console.js
//
// ===========================================================================
// A SETTING THAT IS A LIST, EDITED IN THE CONSOLE, IN A BROWSER (#3256).
//
// `local: true`: this repository's console, in Chrome, in a THROWAWAY REALM.
// `tests/setting_entries.js` holds the editor's parts in process. This holds
// what only a page can show:
//
//   1. Server settings is tabs, and its box finds a setting by its words and
//      links to the page and the tab that edits it;
//   2. on that page a line is added with the keyboard, the cursor is in it,
//      the change is marked as not saved, and a look at another tab keeps it;
//   3. Save stores the text the setting always had, read from the realm's
//      /admin-api, and nothing but that setting;
//   4. an entry the editor cannot read is drawn as it is stored, and is
//      there after another line is saved;
//   5. a line is removed with the keyboard, and the focus stays in the list;
//   6. an old address opens the tab that holds its setting;
//   7. at the width of a telephone, and from the right in Arabic, the page
//      does not scroll sideways.
//
// STS_TEST_SCREENSHOT_DIR keeps a picture of each. Nothing is asserted about
// a picture.
//
// **A THROWAWAY REALM**, created here and removed by the runner once the job
// passes; the console account this job makes is deleted in a `finally`.
// ===========================================================================

const assert = require("assert");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { Command, Option } = require("commander");
const { Builder, By, Key } = require("selenium-webdriver");
const chrome = require("selenium-webdriver/chrome");
const browserFlags = require("./browser_flags.js");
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
var log = bunyan.createLogger({ name: "sts_setting_entries_console",
                                level: appconfig.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug("CONFIG_FILE could not be read, so the configuration is empty: " +
            appconfigProblem.message);
}

var stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
var base = String(process.env.OID4VCI_ISSUER_URL ||
                  stsUrl.replace(/\/sts\/?$/, "")).replace(/\/+$/, "");
const STAMP = Date.now().toString(36);
const REALM = "entries-" + STAMP;
const PREFIX = "/realm/" + REALM;
const USER = "entries-" + STAMP;
const PASSWORD = "Entries-Passw0rd!-" + STAMP;
const KEY = "risk.signalFactors";
const LIST = "[data-entries='" + KEY + "']";
const LINES = LIST + " li:not([hidden])";
const PICTURES = process.env.STS_TEST_SCREENSHOT_DIR || "";

const PRESSED_MS = 45000;
const PRESS_MARK = "__stsSettingEntriesPress";

let checks = 0;
function check(what, fn) {
  log.debug("Entering check().");
  fn();
  checks += 1;
  log.info("  [ok] " + what);
  log.debug("Leaving check().");
}

async function api(method, p, payload) {
  log.debug("Entering api(). " + method + " " + p);
  const reply = await fetch(base + p, {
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

async function apiOk(method, p, payload) {
  log.debug("Entering apiOk(). " + method + " " + p);
  const r = await api(method, p, payload);
  assert.ok(r.status === HttpStatus.OK && !(r.json && r.json.ok === false),
            method + " " + p + " answered " + r.status + " " +
            r.raw.slice(0, 400));
  log.debug("Leaving apiOk().");
  return r;
}

async function evidence(driver) {
  log.debug("Entering evidence().");
  const shown = await driver.executeScript(`
    const strip = Array.from(document.querySelectorAll(
      '.flash, .err, .error, [role=alert]')).map(function (e) {
        return e.textContent.trim();
      }).filter(Boolean).join(' | ');
    return location.href + ' ' + strip.slice(0, 600) + ' BODY: ' +
           document.body.textContent.replace(/\\s+/g, ' ').slice(0, 600);
  `).catch(function (e) {
    log.debug("Caught in evidence(): " + ((e && e.message) || e));
    return "(the page could not be read)";
  });
  log.debug("Leaving evidence().");
  return String(shown);
}

// Waits until a script answers something truthy, and answers it.
async function until(driver, script, args, what, ms) {
  log.debug("Entering until(). " + what);
  let scriptError = "";
  const got = await driver.wait(async function () {
    const now = await driver.executeScript(script, ...(args || []))
      .catch(function (e) {
        // A document being replaced under the probe: asked again.
        log.debug("Caught in until(): " + ((e && e.message) || e));
        scriptError = String((e && e.message) || e).slice(0, 300);
        return null;
      });
    return now || false;
  }, ms || 20000, what).catch(async function (e) {
    log.debug("Caught in until(): " + ((e && e.message) || e));
    throw new Error(((e && e.message) || e) +
                    (scriptError ? ". The probe's last error: " +
                                   scriptError : "") +
                    ". The page: " + await evidence(driver));
  });
  log.debug("Leaving until().");
  return got;
}

async function waitForDrawn(driver) {
  log.debug("Entering waitForDrawn().");
  await until(driver, `
    if (document.readyState !== 'complete') { return ''; }
    const lede = document.querySelector('p.lede');
    if (lede && /^Signing in/.test(lede.textContent)) { return ''; }
    return document.querySelector('.pagehead') ? 'drawn' : '';
  `, [], "the console never drew the page");
  log.debug("Leaving waitForDrawn().");
}

// The sign-in screen: a username and a password, the authenticator-app
// offer passed over.
// Who the browser is signed in as, for a sign-in the console asks for again.
let signedInAs = "";

async function signInAt(driver, url, username) {
  log.debug("Entering signInAt(). " + url);
  signedInAs = username;
  await driver.get(url);
  await driver.wait(async function () {
    return (await driver.findElements(By.css("input[name='username']")))
      .length > 0;
  }, 15000, "the sign-in screen never drew its form at " + url);
  await (await driver.findElement(By.css("input[name='username']")))
    .sendKeys(username);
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
        log.debug("Caught in signInAt(): " + ((e && e.message) || e));
      });
    }
    return false;
  }, 20000, "signing in left the browser on the sign-in screen.");
  log.debug("Leaving signInAt().");
}

// THE STEPS AFTER A PRESS (#2196), completed by `console_steps.js`; set in
// test() once there is a driver.
let steps = null;

// Whether the press marked `arguments[1]` has been answered: a drawn frame
// that is not the marked one. Runs in the browser.
const FRAME_ANSWERED = `
  const frame = document.querySelector('.shell');
  if (document.readyState !== 'complete' || !frame) { return false; }
  if (frame[arguments[0]] === arguments[1]) { return false; }
  const lede = document.querySelector('p.lede');
  if (lede && /^Signing in/.test(lede.textContent)) { return false; }
  return !!document.querySelector('.pagehead');
`;

// THE PRESS IS SEEN TO BE ANSWERED: the console frame is marked, the button
// pressed in the same script, and the wait is for a drawn frame that is not
// the marked one (`sts_cert_sign_in_editors.js`'s arrangement).
//
// WHAT THE CONSOLE ASKS FOR FIRST (#2196) — a popup, a Continue, a sign-in
// again — is done in between as the person does it, and a page that left to
// sign in, which sent nothing, is pressed again.
async function pressAndWait(driver, find, args, what, pressedAgain) {
  log.debug("Entering pressAndWait(). " + what);
  const start = await steps.before();
  const token = STAMP + "-" + crypto.randomBytes(8).toString("hex");
  const pressed = await driver.executeScript(
    "const found = (function () { " + find + " }).apply(null, " +
    "arguments[2]);" +
    "if (!found || typeof found === 'string') {" +
    "  return found || 'nothing to press'; }" +
    "const frame = document.querySelector('.shell');" +
    "if (!frame) { return 'no console frame on ' + location.href; }" +
    "frame[arguments[0]] = arguments[1];" +
    "found.click(); return '';", PRESS_MARK, token, args || []);
  assert.strictEqual(pressed, "", what + ": " + pressed);
  const stepped = await steps.after(start, {
    settled: function () {
      return driver.executeScript(FRAME_ANSWERED, PRESS_MARK, token)
        .catch(function (e) {
          log.debug("Caught in pressAndWait(): " + ((e && e.message) || e));
          return false;
        });
    }
  });
  if (stepped.leftToSignIn && !pressedAgain) {
    await waitForDrawn(driver);
    log.info(what + " was not sent: the console signed in again on the " +
             "page. Pressed again.");
    await pressAndWait(driver, find, args, what, true);
    log.debug("Leaving pressAndWait(). Pressed again.");
    return;
  }
  await until(driver, FRAME_ANSWERED, [PRESS_MARK, token],
              what + " was pressed and its answer was never drawn",
              PRESSED_MS);
  log.debug("Leaving pressAndWait().");
}

// A page of the throwaway realm, through the shell's realm switcher, which
// draws it in place with the console's token.
async function openInRealm(driver, to) {
  log.debug("Entering openInRealm(). " + to);
  await driver.get(base + "/admin?realm=default");
  await waitForDrawn(driver);
  await pressAndWait(driver, `
    const f = document.querySelector('form.realmpick');
    if (!f) { return 'no realm switcher on ' + location.href; }
    const pick = f.querySelector('select[name=realm]');
    pick.value = arguments[0];
    if (pick.value !== arguments[0]) {
      return 'the switcher does not offer ' + arguments[0];
    }
    f.querySelector('input[name=to]').value = arguments[1];
    return f.querySelector('button');
  `, [REALM, to], "the switch to " + REALM + to);
  const at = await driver.getCurrentUrl();
  assert.ok(at.indexOf(PREFIX + "/admin") >= 0,
            "the switch to " + REALM + " left the browser at " + at);
  log.debug("Leaving openInRealm().");
}

async function picture(driver, name) {
  log.debug("Entering picture(). " + name);
  if (PICTURES) {
    fs.mkdirSync(PICTURES, { recursive: true });
    fs.writeFileSync(path.join(PICTURES, "settings-" + name + ".png"),
                     await driver.takeScreenshot(), "base64");
  }
  log.debug("Leaving picture().");
}

// What the realm stores for the setting, and every key it overrides.
async function stored() {
  log.debug("Entering stored().");
  const r = await apiOk("GET", PREFIX + "/admin-api/config");
  let text = null;
  const overridden = [];
  (r.json.groups || []).forEach(function (group) {
    group.settings.forEach(function (one) {
      if (one.key === KEY) {
        text = one.text;
      }
      // `overridden` is the process's own; a realm's value says so in `source`.
      if (one.overridden || one.source === "realm") {
        overridden.push(one.key);
      }
    });
  });
  log.debug("Leaving stored().");
  return { text: text, overridden: overridden.sort() };
}

function lines(driver) {
  log.debug("Entering lines().");
  log.debug("Leaving lines().");
  return driver.executeScript(`
    return Array.from(document.querySelectorAll(arguments[0])).map(
      function (li) {
        return Array.from(li.querySelectorAll('input')).map(function (i) {
          return i.value;
        }).join('=');
      });
  `, LINES);
}

function active(driver, script) {
  log.debug("Entering active().");
  log.debug("Leaving active().");
  return driver.executeScript("const e = document.activeElement; " + script);
}

// Presses a key on the element a selector finds, focused as Tab would.
async function keyOn(driver, css, key) {
  log.debug("Entering keyOn(). " + css);
  await driver.executeScript("const e = document.querySelector(" +
    "arguments[0]); e.scrollIntoView({ block: 'center' }); e.focus();", css);
  await driver.switchTo().activeElement().sendKeys(key);
  log.debug("Leaving keyOn().");
}

// The setting is on the screen: its page and its tab are open.
function shown(driver) {
  log.debug("Entering shown().");
  log.debug("Leaving shown().");
  return until(driver, `
    const e = document.querySelector(arguments[0]);
    return e && e.getBoundingClientRect().height > 0;
  `, [LIST], "the list of " + KEY + " was never on the screen");
}

async function save(driver) {
  log.debug("Entering save().");
  await pressAndWait(driver, `
    const list = document.querySelector(arguments[0]);
    const form = list && list.closest('form');
    return form && Array.from(form.querySelectorAll('button')).filter(
      function (b) {
        return b.type === 'submit' && !b.hasAttribute('formaction') &&
          !b.classList.contains('default-submit');
      })[0] || 'no Save beside the list';
  `, [LIST], "Save");
  await shown(driver);
  log.debug("Leaving save().");
}

// Fills the last line, as a person types it.
async function fill(driver, name, factor) {
  log.debug("Entering fill(). " + name);
  await driver.switchTo().activeElement().sendKeys(name, Key.TAB, factor);
  log.debug("Leaving fill().");
}

async function theFinder(driver) {
  log.debug("Entering theFinder().");
  log.info("=== 1. Server settings, and finding a setting ===");
  await openInRealm(driver, "/admin/config");
  const tabs = await until(driver, `
    return Array.from(document.querySelectorAll('.tabbar a')).filter(
      function (a) { return a.offsetParent; }).map(function (a) {
        return a.textContent.trim();
      });
  `, [], "Server settings drew no tabs");
  check("1a. the groups of Server settings are tabs", function () {
    assert.ok(tabs.length >= 4, JSON.stringify(tabs));
  });
  await picture(driver, "tabs");
  await (await driver.findElement(By.id("config-find")))
    .sendKeys("signal factor");
  const found = await until(driver, `
    const a = Array.from(document.querySelectorAll('#config-find-results a'));
    return a.length ? a.map(function (one) { return one.textContent; }) : 0;
  `, [], "the box found nothing");
  const said = await driver.executeScript(
    "return document.getElementById('config-find-status').textContent;");
  check("1b. the box finds the setting, and says how many it found",
        function () {
          assert.ok(found.indexOf(KEY) >= 0, JSON.stringify(found));
          assert.ok(/[0-9]/.test(said), said);
        });
  await picture(driver, "find");
  await driver.executeScript(`
    const key = arguments[0];
    Array.from(document.querySelectorAll('#config-find-results a')).filter(
      function (a) { return a.textContent === key; })[0].click();
  `, KEY);
  await shown(driver);
  const at = await driver.getCurrentUrl();
  check("1c. and its link opens the page and the tab, in the realm",
        function () {
          assert.ok(at.indexOf(PREFIX + "/admin/risk") >= 0, at);
        });
  log.debug("Leaving theFinder().");
}

async function theList(driver) {
  log.debug("Entering theList().");
  log.info("=== 2 to 5. the list ===");
  const before = await stored();
  assert.ok(!before.text, "a new realm has no factors: " + before.text);
  await keyOn(driver, LIST + " [data-entry-add]", Key.ENTER);
  const inIt = await active(driver, "return !!e.closest(" +
    JSON.stringify(LINES) + ") && /\\.key$/.test(e.name || '');");
  const one = await lines(driver);
  check("2a. Add, from the keyboard, makes a line with the cursor in it",
        function () {
          assert.strictEqual(one.length, 1, JSON.stringify(one));
          assert.strictEqual(inIt, true);
        });
  await fill(driver, "tor-exit", "8");
  const marked = await until(driver, `
    const row = document.querySelector(arguments[0]).closest('tr');
    return row.classList.contains('cfg-unsaved') &&
      document.querySelectorAll('.tabbar a.cfg-unsaved').length;
  `, [LIST], "the change was never marked as not saved");
  check("2b. the setting and its tab are marked as not saved", function () {
    assert.ok(marked >= 1, String(marked));
  });
  await picture(driver, "list");
  const tab = await driver.executeScript(`
    const links = Array.from(document.querySelectorAll('.tabbar a'))
      .filter(function (a) { return a.offsetParent; });
    const other = links.filter(function (a) {
      return !a.classList.contains('cfg-unsaved'); })[0];
    other.click();
    return other.textContent;
  `);
  await until(driver, "return !document.querySelector(arguments[0])" +
    ".getBoundingClientRect().height;", [LIST], tab + " never opened");
  await driver.executeScript(
    "document.querySelector('.tabbar a.cfg-unsaved').click();");
  await shown(driver);
  const kept = await lines(driver);
  check("2c. a look at another tab keeps what was typed", function () {
    assert.deepStrictEqual(kept, ["tor-exit=8"]);
  });

  await save(driver);
  const after = await stored();
  check("3. Save stores the setting's own text, and that setting only",
        function () {
          assert.strictEqual(after.text, "tor-exit=8");
          assert.deepStrictEqual(after.overridden.filter(function (key) {
            return before.overridden.indexOf(key) < 0;
          }), [KEY]);
        });

  // Stored by another door: the console's own would have asked for a name.
  await apiOk("POST", PREFIX + "/admin-api/config/set",
              { key: KEY, value: "tor-exit=8, not a pair" });
  await openInRealm(driver, "/admin/risk");
  await driver.executeScript(
    "location.hash = arguments[0];", "#cfg-risk-signalFactors");
  await shown(driver);
  const both = await lines(driver);
  await picture(driver, "unread");
  await keyOn(driver, LIST + " [data-entry-add]", Key.ENTER);
  await fill(driver, "new-device", "1.5");
  await save(driver);
  const survived = await stored();
  check("4. an entry it cannot read is drawn, and outlives another's save",
        function () {
          assert.deepStrictEqual(both, ["tor-exit=8", "not a pair"]);
          assert.deepStrictEqual(survived.text.split(/\s*,\s*/),
            ["tor-exit=8", "not a pair", "new-device=1.5"]);
        });

  await keyOn(driver, LINES.replace("li:not", "li:nth-child(2):not") +
              " [data-entry-remove]", Key.ENTER);
  const left = await lines(driver);
  const near = await active(driver, "return !!e.closest(" +
                                    JSON.stringify(LIST) + ");");
  await save(driver);
  const last = await stored();
  check("5. Remove, from the keyboard, takes that line and keeps the focus " +
        "in the list", function () {
          assert.deepStrictEqual(left, ["tor-exit=8", "new-device=1.5"]);
          assert.strictEqual(near, true);
          assert.deepStrictEqual(last.text.split(/\s*,\s*/), left);
        });

  // Enter in a box presses the form's first submit button.
  await pressAndWait(driver, `
    const list = document.querySelector(arguments[0]);
    list.querySelector('input[type=number]').value = '9';
    return Array.from(list.closest('form').elements).filter(function (e) {
      return e.type === 'submit'; })[0] || 'no button in the form';
  `, [LIST], "Enter");
  const entered = await stored();
  check("5a. Enter in a box saves, and resets nothing", function () {
    assert.deepStrictEqual(entered.text.split(/\s*,\s*/),
      ["tor-exit=9", "new-device=1.5"]);
  });
  await shown(driver);
  await pressAndWait(driver, `
    return document.querySelector(arguments[0]) || 'no Reset on the row';
  `, ["button[formaction*='reset=" + KEY + "']"], "Reset");
  const back = await stored();
  check("5b. Reset puts a value the realm set back", function () {
    assert.ok(!back.text, "still set: " + back.text);
    assert.ok(back.overridden.indexOf(KEY) < 0, "still the realm's own");
  });
  log.debug("Leaving theList().");
}

async function theOldAddress(driver) {
  log.debug("Entering theOldAddress().");
  await openInRealm(driver, "/admin/config");
  const anchor = await driver.executeScript(`
    const rows = Array.from(document.querySelectorAll('tr[data-setting]'))
      .filter(function (r) { return !r.getBoundingClientRect().height; });
    const at = rows.length && (rows[rows.length - 1].id ? rows[rows.length - 1]
      : rows[rows.length - 1].querySelector('[id^="cfg-"]'));
    if (at) { location.hash = at.id; }
    return at ? at.id : '';
  `);
  assert.ok(anchor, "no setting in a closed tab of Server settings");
  const open = await until(driver, `
    const e = document.getElementById(arguments[0]);
    return e && (e.closest('tr') || e).getBoundingClientRect().height > 0;
  `, [anchor], "#" + anchor + " did not open the tab of its setting");
  check("6. the address of a setting opens the tab that holds it",
        function () {
          assert.strictEqual(open, true);
        });
  log.debug("Leaving theOldAddress().");
}

// What is wider than the window, by element: the page's own, not a table
// that scrolls inside its box.
const TOO_WIDE = `
  const root = document.documentElement;
  if (root.scrollWidth <= window.innerWidth + 1) { return []; }
  return Array.from(document.querySelectorAll('body *')).filter(
    function (e) {
      const r = e.getBoundingClientRect();
      return r.width && (r.right > window.innerWidth + 1 || r.left < -1);
    }).slice(0, 8).map(function (e) {
      return e.tagName + '.' + e.className;
    }).concat([root.scrollWidth + ' in ' + window.innerWidth]);
`;

async function theWidths(driver, name) {
  log.debug("Entering theWidths(). " + name);
  for (const page of ["/admin/config", "/admin/risk"]) {
    await openInRealm(driver, page);
    if (page === "/admin/risk") {
      await driver.executeScript(
        "location.hash = arguments[0];", "#cfg-risk-signalFactors");
      await shown(driver);
      await driver.executeScript("document.querySelector(arguments[0])" +
        ".scrollIntoView({ block: 'center' });", LIST);
    }
    const wide = await driver.executeScript(TOO_WIDE);
    const drawn = await driver.executeScript(
      "return document.documentElement.dir + ' ' + " +
      "document.documentElement.lang;");
    await picture(driver, name + page.replace(/\//g, "-"));
    check("7. " + page + " fits its window: " + name + " (" + drawn + ")",
          function () {
            assert.deepStrictEqual(wide, []);
            if (name === "arabic") {
              assert.ok(/^rtl ar/.test(drawn), drawn);
            }
          });
  }
  log.debug("Leaving theWidths().");
}

// What the browser sent since this was last asked, and what became of each:
// the browser's own record, which has a request that is still waiting and a
// page that was loaded again.
async function sentSince(driver) {
  log.debug("Entering sentSince().");
  const sent = new Map();
  (await driver.manage().logs().get("performance")).forEach(function (entry) {
    const event = JSON.parse(entry.message).message;
    const about = event.params || {};
    if (event.method === "Network.requestWillBeSent") {
      sent.set(about.requestId, { from: entry.timestamp, said: "no answer",
        what: about.type + " " + about.request.method + " " +
              about.request.url.split("?")[0] });
    }
    const row = sent.get(about.requestId);
    if (!row) {
      return;
    }
    if (event.method === "Network.responseReceived") {
      row.said = about.response.status + " after " +
        (entry.timestamp - row.from) + " ms";
    }
    if (event.method === "Network.loadingFinished") {
      row.said += ", whole after " + (entry.timestamp - row.from) + " ms (" +
        about.encodedDataLength + " bytes)";
    }
    if (event.method === "Network.loadingFailed") {
      row.said = about.errorText + " after " +
        (entry.timestamp - row.from) + " ms";
    }
  });
  log.debug("Leaving sentSince(). " + sent.size);
  return Array.from(sent.values()).map(function (row) {
    return "  " + new Date(row.from).toISOString() + " " + row.what + ": " +
      row.said;
  });
}

// Chosen on the page: a person's own language goes before the browser's. In
// the realm the person is of, where their entry is that keeps it.
async function inArabic(driver) {
  log.debug("Entering inArabic().");
  await driver.get(base + "/admin/config?realm=default");
  await waitForDrawn(driver);
  await sentSince(driver);
  const chosen = await driver.executeScript(`
    const list = document.getElementById('console-language');
    list.value = 'ar-EG';
    list.dispatchEvent(new Event('change', { bubbles: true }));
    return list.value;
  `);
  assert.strictEqual(chosen, "ar-EG", "the chooser offers no ar-EG");
  try {
    await driver.wait(function () {
      return driver.executeScript(
        "return document.documentElement.dir === 'rtl';");
    }, 20000, "the page was not drawn in Arabic");
  } catch (e) {
    throw new Error(e.message + ": " + (await driver.getAllWindowHandles())
      .length + " window(s), and the page says " + await driver.executeScript(
      "return location.href + ' ' + document.documentElement.lang + ' ' + " +
      // Whether a sign-in is waited for.
      "((document.getElementById('reauth-bar') || {}).innerText || " +
      "'no sign-in asked for') + ' ' + " +
      "Array.from(document.querySelectorAll('.err, .ok, .warn'))" +
      ".map(function (one) { return one.innerText; }).join(' | ');") +
      "\nSent since the choice:\n" + (await sentSince(driver)).join("\n"),
    { cause: e });
  }
  await waitForDrawn(driver);
  log.debug("Leaving inArabic().");
}

function browser(language, width) {
  log.debug("Entering browser(). " + language);
  const options = new chrome.Options();
  options.addArguments("--headless=new", "--no-sandbox",
      "--disable-dev-shm-usage", "--window-size=" + width + ",1200");
  options.setUserPreferences({ "intl.accept_languages": language });
  options.setLoggingPrefs({ performance: "ALL" });
  browserFlags.addBrowserAccessFlags(options, base);
  log.debug("Leaving browser().");
  return new Builder().forBrowser("chrome").setChromeOptions(options)
    .build();
}

async function during(language, width, work) {
  log.debug("Entering during(). " + language);
  const driver = await browser(language, width);
  try {
    steps = consoleSteps.forDriver(driver, {
      credentials: function () {
        return { username: signedInAs, password: PASSWORD };
      },
      log: log
    });
    await signInAt(driver, base + "/admin?realm=default", USER);
    await waitForDrawn(driver);
    await work(driver);
  } finally {
    await driver.quit().catch(function (e) {
      log.debug("Caught in during() quitting: " + ((e && e.message) || e));
    });
    log.debug("Leaving during().");
  }
}

async function setUp() {
  log.debug("Entering setUp().");
  await apiOk("POST", "/admin-api/realms/create", {
    id: REALM, domain: REALM + ".example.net",
    // Longer than a narrow window is wide, in the chooser of the realms.
    name: "Setting entries test realm, whose name is a whole sentence so " +
      "that the list of realms is wider than a narrow window is",
    description: "Created by tests/protocol/sts_setting_entries_console.js " +
                 "(#3256); the runner removes it once the job passes."
  });
  const temporary = ownPassword.temporaryFor(PASSWORD);
  await apiOk("POST", "/admin-api/users/create", {
    username: USER, invent: false,
    attributes: { cn: USER, givenName: "Setting", sn: "Entries",
                  mail: USER + "@setting-entries.test" },
    credential: "password", password: temporary });
  await ownPassword.chooseOwn(base, USER, temporary, PASSWORD,
    function (who, value) {
      log.debug("Entering setPassword().");
      log.debug("Leaving setPassword().");
      return api("POST", "/admin-api/users/set-password",
                 { user: who, password: value });
    });
  await apiOk("POST", "/admin-api/rbac/grant",
              { username: USER, role: "write" });
  log.debug("Leaving setUp().");
}

async function test() {
  log.debug("Entering test().");
  log.info("a setting that is a list, in the console at " + base +
           ", realm " + REALM);
  try {
    await setUp();
    await during("en-US,en", 1400, async function (driver) {
      await theFinder(driver);
      await theList(driver);
      await theOldAddress(driver);
    });
    // Chrome's own window is never narrower than 500.
    await during("en-US,en", 500, function (driver) {
      return theWidths(driver, "narrow");
    });
    await during("en-US,en", 1400, async function (driver) {
      await inArabic(driver);
      await theWidths(driver, "arabic");
    });
  } finally {
    await api("POST", "/admin-api/users/delete", { user: USER });
  }
  assert.ok(checks >= 13, "only " + checks + " checks ran; a section has " +
                                            "stopped being called.");
  log.info(checks + " check(s) passed.");
  log.info("Test completed successfully.");
  log.debug("Leaving test().");
}

const program = new Command();
program
  .name("sts_setting_entries_console")
  .description("A setting that is a list, edited in the console (#3256).")
  .addOption(new Option("-u, --url <url>", "base url (this test reads it " +
                                           "from the environment)"))
  .parse(process.argv);

test().then(function () {
  process.exit(0);
}, function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
