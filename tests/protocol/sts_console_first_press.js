// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_console_first_press.js
//
// ===========================================================================
// THE FIRST PRESS OF A FORM'S BUTTON AFTER A FIELD'S SEARCH (#3443).
//
// `local: true`: this repository's console, in a browser. A field's search
// shows only while its cell is in use, so pressing the form's own button
// folds it away. It used to fold as the pointer went down: the button moved
// up, the release landed below it, and the first press did nothing.
//
// The pointer is a real one (WebDriver actions: move, down, up), because a
// `click()` from a script has no moment between down and up and never showed
// the fault. The form's `submit` is caught before the console sees it, so
// nothing is saved. Both ways a search is open are pressed: by the focus in
// its cell, and holding a search's results. Last, the page is on a fragment
// above the field, as a tab's is, and a Find leaves the field where it stood.
// And the search folds away also after a press whose end never came (released
// where the page does not see it), a touch, and the keyboard alone.
// ===========================================================================

const assert = require("assert");
const { Command, Option } = require("commander");
const { Builder, By, Key } = require("selenium-webdriver");
const chrome = require("selenium-webdriver/chrome");
const browserFlags = require("./browser_flags.js");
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
var log = bunyan.createLogger({ name: "sts_console_first_press",
                                level: appconfig.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug("CONFIG_FILE could not be read, so the configuration is empty: " +
            appconfigProblem.message);
}

var stsUrl = process.env.WSTRUST_STS_URL || "https://localhost:8081/sts";
var base = String(process.env.OID4VCI_ISSUER_URL ||
                  stsUrl.replace(/\/sts\/?$/, "")).replace(/\/+$/, "");
const STAMP = Date.now().toString(36);
const USER = "first-press-" + STAMP;
const PASSWORD = "First-press-Passw0rd!-" + STAMP;
const APPLICATION = "first-press-app-" + STAMP;
// The fragment opens the tab this field is on.
const FIELD = "fgc-appMayAct";
const PAGE = "/admin/applications?application=" + APPLICATION + "#" + FIELD;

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

// Finds the last visible field with a search on the page and its form's
// own button, brings the button into view, and catches that button's submit.
const FIND = `
  const seen = function (el) { return el.getClientRects().length > 0; };
  const cells = Array.from(document.querySelectorAll('form .fg-search'))
    .filter(seen);
  const cell = cells[cells.length - 1];
  if (!cell) { return null; }
  const form = cell.closest('form');
  const button = Array.from(form.querySelectorAll('button')).filter(
    function (one) {
      return seen(one) && !one.closest('.fg-cell') && !one.name &&
        (one.type || 'submit') === 'submit' &&
        !one.classList.contains('default-submit') &&
        !one.hasAttribute('formaction') &&
        one.getBoundingClientRect().top > cell.getBoundingClientRect().bottom;
    })[0];
  if (!button) { return null; }
  window.__press = { hit: null, sent: 0 };
  if (!window.__pressWired) {
    window.__pressWired = true;
    window.addEventListener('click', function (e) {
      window.__press.hit = e.target.textContent.trim().slice(0, 40);
    }, true);
    window.addEventListener('submit', function (e) {
      if (e.submitter && !e.submitter.hasAttribute('formaction')) {
        e.preventDefault();
        e.stopImmediatePropagation();
        window.__press.sent += 1;
      }
    }, true);
  }
  cell.scrollIntoView({ block: 'center' });
  return { cell: cell, button: button, id: cell.id,
           label: button.textContent.trim().slice(0, 40) };
`;

const FOLDED = "const f = arguments[0].querySelector('.fg-find');" +
  "return !f || f.getClientRects().length === 0;";

// Presses the form's button once with the pointer, and reads what came of it.
async function pressOnce(driver, found) {
  log.debug("Entering pressOnce().");
  const top = "return arguments[0].getBoundingClientRect().top;";
  const before = await driver.executeScript(top, found.button);
  await driver.actions({ async: false }).move({ origin: found.button })
    .press().perform();
  // The press is held long enough for a redraw to show.
  await driver.sleep(150);
  const during = await driver.executeScript(top, found.button);
  await driver.actions().release().perform();
  await driver.sleep(300);
  const result = await driver.executeScript("return window.__press;");
  result.moved = Math.round(during - before);
  result.folded = await driver.executeScript(FOLDED, found.cell);
  log.debug("Leaving pressOnce().");
  return result;
}

async function test() {
  log.debug("Entering test().");
  log.info(PAGE + " at " + base);
  const temporary = ownPassword.temporaryFor(PASSWORD);
  const created = await api("POST", "/admin-api/users/create", {
    username: USER, invent: false,
    attributes: { cn: USER, givenName: "First", sn: "Press",
                  mail: USER + "@press.test" },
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
  const made = await api("POST", "/admin-api/applications/create",
                         { identifier: APPLICATION, protocols: ["oauth2"] });
  assert.ok(made.status === HttpStatus.OK ||
            made.status === HttpStatus.CREATED, made.raw.slice(0, 300));

  const options = new chrome.Options();
  // Tall enough that the field and the form's button are both in view.
  options.addArguments("--headless=new", "--no-sandbox",
      "--disable-dev-shm-usage", "--window-size=1400,3000");
  browserFlags.addBrowserAccessFlags(options, base);
  const driver = await new Builder().forBrowser("chrome")
      .setChromeOptions(options).build();
  try {
    await signIn(driver);
    await driver.get(base + PAGE);
    await waitForDrawn(driver);
    // The field may be on the form's advanced view.
    await driver.executeScript(`
      const form = document.getElementById(arguments[0]).closest('form');
      const all = form.querySelector('input[name=view][value=advanced]');
      if (all && !all.checked) { all.click(); }`, FIELD);
    await driver.sleep(500);

    log.info("=== a. the search is open because the field is in use ===");
    let found = await driver.executeScript(FIND);
    assert.ok(found, "no visible field with a search above a button on " +
                     PAGE);
    log.info("the field " + found.id + ", the button " + found.label);
    await (await found.cell.findElement(
      By.css("input:not([type=hidden]):not([type=checkbox])"))).click();
    assert.strictEqual(await driver.executeScript(FOLDED, found.cell), false,
                       "the search did not open");
    const first = await pressOnce(driver, found);
    check("the first press of the button is the form's submit", function () {
      assert.strictEqual(first.sent, 1, JSON.stringify(first));
    });
    check("the button stays where it is while the pointer is down",
          function () {
      assert.strictEqual(first.moved, 0, JSON.stringify(first));
    });
    check("and the search folds away once it is up", function () {
      assert.strictEqual(first.folded, true, JSON.stringify(first));
    });

    log.info("=== b. the search is open because it holds results ===");
    await (await found.cell.findElement(
      By.css("input:not([type=hidden]):not([type=checkbox])"))).click();
    const box = await found.cell.findElement(
      By.css(".fg-find input[type=text], .fg-find input[type=search], " +
             ".fg-find input:not([type])"));
    // Typed on the keyboard: sendKeys() to the element takes the focus from
    // the field first, and the search folds away for that moment.
    await box.click();
    await driver.actions().sendKeys("sts").perform();
    await (await found.cell.findElement(By.css(".fg-find button"))).click();
    await driver.wait(async function () {
      return (await driver.findElements(By.css(".fg-search-open"))).length > 0;
    }, 20000, "the search never showed its results");
    await driver.sleep(500);
    // The page was drawn again: the elements are new.
    found = await driver.executeScript(FIND);
    const second = await pressOnce(driver, found);
    check("the first press after a search is the form's submit", function () {
      assert.strictEqual(second.sent, 1, JSON.stringify(second));
    });
    check("and the results fold away once the pointer is up", function () {
      assert.strictEqual(second.moved, 0, JSON.stringify(second));
      assert.strictEqual(second.folded, true, JSON.stringify(second));
    });

    log.info("=== c. a search leaves the reader where they are ===");
    await driver.manage().window().setRect({ width: 1400, height: 900 });
    // The page stands on the fragment of the tab the field is in.
    const anchor = await driver.executeScript("const e = document" +
      ".getElementById(arguments[0]).closest('.subpanel[id], " +
      ".tabpanel[id]'); if (e) { history.replaceState(history.state, '', " +
      "location.pathname + location.search + '#' + e.id); }" +
      "return e ? e.id : '';", found.id);
    assert.ok(anchor, "the field is in no tab");
    log.info("standing on #" + anchor);
    await (await driver.executeScript(FIND)).cell.findElement(
      By.css("input:not([type=hidden]):not([type=checkbox])")).click();
    const place = "const c = document.getElementById(arguments[0]);" +
      "return Math.round(c.getBoundingClientRect().top);";
    await driver.executeScript(
      "document.getElementById(arguments[0]).scrollIntoView(" +
      "{ block: 'center' });", found.id);
    await driver.sleep(300);
    const at = await driver.executeScript(place, found.id);
    await driver.executeScript(
      "document.getElementById(arguments[0]).__before = true;", found.id);
    await driver.findElement(
      By.css("#" + found.id + " .fg-find button")).click();
    await driver.wait(async function () {
      return driver.executeScript(
        "const c = document.getElementById(arguments[0]);" +
        "return !!c && !c.__before && !!c.closest('form');", found.id);
    }, 20000, "the page was never drawn again");
    await driver.sleep(500);
    const after = await driver.executeScript(place, found.id);
    check("the field stands where it stood before the search", function () {
      assert.ok(Math.abs(after - at) <= 2, at + " became " + after);
    });

    log.info("=== d. a press that never ends, a touch, the keyboard ===");
    await driver.manage().window().setRect({ width: 1400, height: 3000 });
    const typed = By.css("#" + found.id +
                         " input:not([type=hidden]):not([type=checkbox])");
    // Drawn afresh, so that no search holds results.
    const fresh = async function () {
      log.debug("Entering fresh().");
      await driver.get("about:blank");
      await driver.get(base + PAGE);
      await waitForDrawn(driver);
      await driver.executeScript(`
        const form = document.getElementById(arguments[0]).closest('form');
        const all = form.querySelector('input[name=view][value=advanced]');
        if (all && !all.checked) { all.click(); }`, FIELD);
      await driver.sleep(500);
      const got = await driver.executeScript(FIND);
      await driver.findElement(typed).click();
      assert.strictEqual(await driver.executeScript(FOLDED, got.cell), false,
                         "the search did not open");
      log.debug("Leaving fresh().");
      return got;
    };
    const middle = async function (element) {
      log.debug("Entering middle().");
      const at = await driver.executeScript("const r = arguments[0]" +
        ".getBoundingClientRect(); return { x: r.x + r.width / 2, " +
        "y: r.y + r.height / 2 };", element);
      log.debug("Leaving middle().");
      return at;
    };
    const mouse = async function (type, at, button) {
      log.debug("Entering mouse(). " + type);
      await driver.sendDevToolsCommand("Input.dispatchMouseEvent",
        { type: type, x: at.x, y: at.y, button: button, clickCount: 1 });
      log.debug("Leaving mouse().");
    };
    const folds = async function (cell) {
      log.debug("Entering folds().");
      await driver.sleep(300);
      const is = await driver.executeScript(FOLDED, cell);
      log.debug("Leaving folds().");
      return is;
    };

    let got = await fresh();
    await mouse("mousePressed", await middle(got.button), "left");
    await driver.actions().sendKeys(Key.TAB).perform();
    const abandoned = await folds(got.cell);
    check("a press whose end never came is over at the next key",
          function () {
      assert.strictEqual(abandoned, true);
    });

    got = await fresh();
    const menuAt = await middle(got.button);
    await mouse("mousePressed", menuAt, "right");
    const menu = await folds(got.cell);
    await mouse("mouseReleased", menuAt, "right");
    check("a context menu ends the press", function () {
      assert.strictEqual(menu, true);
    });

    // Two fingers: the second one's press neither replaces nor ends the
    // first one's.
    got = await fresh();
    const two = await driver.executeScript(`
      const [cell, button] = arguments;
      const point = (name, id, primary) => button.dispatchEvent(
        new PointerEvent(name, { pointerId: id, isPrimary: primary,
          pointerType: 'touch', bubbles: true }));
      const open = () => cell.querySelector('.fg-find')
        .getClientRects().length > 0;
      const out = [];
      point('pointerdown', 11, true);
      button.focus();
      point('pointerdown', 12, false);
      point('pointerup', 12, false);
      out.push(open());
      point('pointerup', 11, true);
      return new Promise((done) => setTimeout(() => {
        out.push(open()); done(out); }, 100));`, got.cell, got.button);
    check("a second finger neither ends the press nor keeps the search open",
          function () {
      assert.deepStrictEqual(two, [true, false]);
    });

    got = await fresh();
    const where = await middle(got.button);
    await driver.sendDevToolsCommand("Emulation.setTouchEmulationEnabled",
                                     { enabled: true });
    await driver.sendDevToolsCommand("Input.dispatchTouchEvent",
      { type: "touchStart", touchPoints: [where] });
    await driver.sendDevToolsCommand("Input.dispatchTouchEvent",
      { type: "touchEnd", touchPoints: [] });
    const touchFolds = await folds(got.cell);
    const touched = await driver.executeScript("return window.__press;");
    check("the first touch of the button is the form's submit", function () {
      assert.strictEqual(touched.sent, 1, JSON.stringify(touched));
    });
    check("and the search folds away after it", function () {
      assert.strictEqual(touchFolds, true);
    });
    await driver.sendDevToolsCommand("Emulation.setTouchEmulationEnabled",
                                     { enabled: false });

    got = await fresh();
    for (let i = 0; i < 8 && await driver.executeScript(
      "return arguments[0].contains(document.activeElement);", got.cell);
      i++) {
      await driver.actions().sendKeys(Key.TAB).perform();
    }
    const keyed = await folds(got.cell);
    check("the keyboard alone leaves the field, and the search folds away",
          function () {
      assert.strictEqual(keyed, true);
    });
  } finally {
    await driver.quit();
    await api("POST", "/admin-api/applications/forget",
              { application: APPLICATION });
    await api("POST", "/admin-api/users/delete", { user: USER });
  }
  assert.ok(checks >= 12, "only " + checks + " checks ran; a section has " +
                                            "stopped being called.");
  log.info(checks + " check(s) passed.");
  log.info("Test completed successfully.");
  log.debug("Leaving test().");
}

const program = new Command();
program
  .name("sts_console_first_press")
  .description("The first press of a button after a search (#3443).")
  .addOption(new Option("-u, --url <url>", "base url (this test reads it " +
                                           "from the environment)"))
  .parse(process.argv);

test().then(function () {
  process.exit(0);
}, function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
