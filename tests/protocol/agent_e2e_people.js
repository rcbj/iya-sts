// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_e2e_people.js
//
// ---------------------------------------------------------------------------
// THE PEOPLE OF AN AGENT SCENARIO (#3028): each a headless browser of their
// own on this service's own pages, signed in as themselves.
//
// `person()` answers one. What a person can do is what a page lets them:
//
//   anybody           `open(path)`, `press(what, form)`, `shows(css)`,
//                     `visit(address, ends)`, `screenshot()`
//   in the portal     `grant()`, `delegation(id, act)`, `answer(id, act)` for
//                     an approval, `enrol()` for a passkey of a virtual
//                     authenticator
//   in the console    `register()`, `agent(id, action)`, `audit(filter)`
//
// NOTHING HERE CALLS AN API. A step the service asks for in between, a new
// sign-in or a permission, is done as `console_steps.js` does it.
//
// A browser starts at the person's first act, so a scenario pays for the
// people it uses.
//
// Not a job.
// ---------------------------------------------------------------------------

const assert = require('assert');
const crypto = require('crypto');
const { Builder, By } = require('selenium-webdriver');
const chrome = require('selenium-webdriver/chrome');
const { Credential, VirtualAuthenticatorOptions, Transport, Protocol } =
  require('selenium-webdriver/lib/virtual_authenticator');
const browserFlags = require('./browser_flags.js');
const consoleSteps = require('./console_steps.js');

const log = require('bunyan').createLogger({ name: 'agent_e2e_people',
  level: process.env.LOG_LEVEL || 'info' });

// These are people at a desktop. Headless Chrome's own name says that it is a
// program, which is a high risk, and product mode signs none in.
const AGENT = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 ' +
  '(KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36';
// Said, and not left to the browser: the suite's launcher gives every browser
// that names none a person's (`tests/tools/browser-user-agent.js`).
const PROGRAM = AGENT.replace(' Chrome/', ' HeadlessChrome/');
const DRAWN_MS = 30000;
const MARK = '__agentE2e';
const PORTAL = '/portal/agent-delegations';
const CONSOLE = '/admin/agents';

// What a page draws anew each time, in any surface.
const FRAME = '.shell, #report nav';

// The frame of any surface, once it is drawn and is not the one marked
// `arguments[1]`. Runs in the browser.
const DRAWN = `
  const frame = document.querySelector('${FRAME}');
  if (document.readyState !== 'complete' || !frame) { return ''; }
  if (arguments[1] && frame[arguments[0]] === arguments[1]) { return ''; }
  const lede = document.querySelector('p.lede');
  if (lede && /^Signing in/.test(lede.textContent)) { return ''; }
  return document.querySelector(
    '.pagehead, .side nav, #report nav') ? 'drawn' : '';
`;

const TEXT = `
  const root = arguments[0] ? document.querySelector(arguments[0])
    : (document.querySelector('.shell') || document.body);
  if (!root) { return ''; }
  const side = root.querySelector('.side');
  const all = root.innerText;
  return (side && !arguments[0] ? all.replace(side.innerText, '') : all)
    .replace(/[ \\t]+/g, ' ');
`;

/**
 * One person's browser.
 *
 * @param {object} who - `{ base, username, password, name, factor }`; `base`
 *   is the realm's, and `factor` is that the realm wants a second factor of
 *   everybody: this person has a device, and adds its passkey when the
 *   sign-in asks for one. `automated` gives the browser the name that a
 *   headless Chrome has by itself, which says that a program drives it
 * @returns {object} the person
 */
function person(who) {
  log.debug('Entering person(). ' + who.name);
  let driver = null;
  let steps = null;
  let signedIn = false;
  const unsent = [];
  const presses = [];
  let windowless = '';
  // The passkey, and the authenticator that holds it in each window.
  let passkey = null;
  const holders = {};
  let declined = '';

  function script(text) {
    log.debug('Entering script().');
    const args = Array.prototype.slice.call(arguments, 1);
    log.debug('Leaving script().');
    return driver.executeScript.apply(driver, [text].concat(args));
  }

  async function evidence() {
    log.debug('Entering evidence().');
    const url = await driver.getCurrentUrl();
    const text = await script(TEXT, '').catch(function (e) {
      log.debug('Caught in evidence(): ' + ((e && e.message) || e));
      return '(the page could not be read)';
    });
    log.debug('Leaving evidence().');
    return ' ' + who.name + ' is at ' + url.split('?')[0] + ': ' +
      String(text).replace(/\s+/g, ' ').slice(0, 900);
  }

  // Polls `probe` until it is true, or fails saying what the page shows.
  async function until(what, probe, ms) {
    log.debug('Entering until(). ' + what);
    const end = Date.now() + (ms || DRAWN_MS);
    let last = '';
    while (Date.now() < end) {
      try {
        const got = await probe();
        if (got) {
          log.debug('Leaving until().');
          return got;
        }
      } catch (e) {
        // A document replaced under the probe. It is asked again.
        log.debug('Caught in until(): ' + ((e && e.message) || e));
        last = String((e && e.message) || e).slice(0, 200);
      }
      await new Promise(function (resolve) {
        setTimeout(resolve, 150);
      });
    }
    log.debug('Leaving until(). Given up.');
    throw new Error(what + '.' + (last ? ' (' + last + ')' : '') +
      await evidence());
  }

  async function begin() {
    log.debug('Entering begin().');
    if (!driver) {
      const options = new chrome.Options();
      options.addArguments('--headless=new', '--no-sandbox',
        '--disable-dev-shm-usage', '--window-size=1400,1300');
      options.addArguments('--user-agent=' +
        (who.automated ? PROGRAM : AGENT));
      browserFlags.addBrowserAccessFlags(options, new URL(who.base).origin);
      driver = await new Builder().forBrowser('chrome')
        .setChromeOptions(options).build();
      if (who.factor) {
        await authenticator();
      }
      steps = consoleSteps.forDriver(driver, { log: log,
        credentials: function () {
          return { username: who.username, password: who.password };
        },
        passkey: function () {
          return passkey ? ready() : null;
        } });
    }
    log.debug('Leaving begin().');
  }

  function present(css) {
    log.debug('Entering present().');
    log.debug('Leaving present().');
    return script('return !!document.querySelector(arguments[0]);', css);
  }

  // The sign-in screen, wherever the browser met it. `seen` is what counts
  // as having got through.
  async function signInHere(seen) {
    log.debug('Entering signInHere().');
    await until('the sign-in screen is drawn', async function () {
      return await present('#username') || await seen();
    });
    if (await present('#username')) {
      // The screen holds the name already where the page asked for this person
      // again, and another name typed after it is another person.
      const name = await driver.findElement(By.css('#username'));
      await name.clear();
      await name.sendKeys(who.username);
      await driver.findElement(By.css('input[name=password]'))
        .sendKeys(who.password);
      await driver.findElement(By.id('kc-login')).click();
    }
    let pressed = 0;
    await until('signing in as ' + who.name + ' gets through',
      async function () {
        if (Date.now() - pressed > 4000) {
          for (const css of [who.factor ? '#mfa-setup-webauthn'
            : '#mfa-setup-ignore', '#wa-go']) {
            if (await present(css)) {
              if (passkey && css === '#wa-go') {
                await ready();
              }
              pressed = Date.now();
              await driver.findElement(By.css(css)).click();
            }
          }
        }
        return seen();
      }, 60000);
    if (who.factor && !passkey) {
      passkey = (await driver.getCredentials())[0].toDict();
    }
    signedIn = true;
    log.debug('Leaving signInHere().');
  }

  /**
   * Opens a page of the realm, signing in where that is asked.
   *
   * @param {string} path - the path under the realm, as `/portal/...`
   */
  async function open(path) {
    log.debug('Entering open(). ' + path);
    await begin();
    if (path.indexOf('#') >= 0) {
      // An address with a fragment that the browser is at already is not
      // loaded again, and the page would be the old one.
      await driver.get('about:blank');
    }
    await driver.get(who.base + path);
    const drawn = async function () {
      return await script(DRAWN, MARK, '') === 'drawn' &&
        (await driver.getCurrentUrl()).indexOf('/authn/') < 0;
    };
    await until('the page is drawn, or asks who this is', async function () {
      return await present('#username') || await drawn();
    });
    if (await present('#username')) {
      await signInHere(drawn);
      // A sign-in lands where it was asked for, and a console page's query is
      // kept; this holds it either way.
      if ((await driver.getCurrentUrl()).indexOf(path) < 0) {
        await driver.get(who.base + path);
        await until('the page is drawn', drawn);
      }
    }
    log.debug('Leaving open().');
  }

  /**
   * An authorization address somebody sent this person to, as a gateway
   * does: they sign in where asked, consent, and go where it ends.
   *
   * @param {string} address - the address
   * @param {string} ends - what the last address has in it
   * @returns {Promise<string>} that address
   */
  async function visit(address, ends) {
    log.debug('Entering visit().');
    await begin();
    await driver.get(address);
    const there = async function () {
      const at = await driver.getCurrentUrl();
      return at.indexOf(ends) >= 0 && at.indexOf(who.base) < 0;
    };
    // Consent, and product mode's page that says where they are sent next.
    const goOn = function (press) {
      log.debug('Entering goOn(). ' + press);
      log.debug('Leaving goOn().');
      return script('const b = Array.from(document.querySelectorAll(' +
        '"button")).filter(function (one) { return /^(allow|approve|' +
        'accept|consent|yes|continue)/i.test(one.textContent.trim()); })' +
        '[0]; if (b && arguments[0]) { b.click(); } return !!b;', press);
    };
    await until('the visit gets somewhere', async function () {
      return await present('#username') || await goOn(false) ||
        await there();
    });
    if (await present('#username')) {
      await signInHere(async function () {
        return await there() || (await driver.getCurrentUrl())
          .indexOf('/authn/') < 0;
      });
    }
    let pressed = 0;
    await until('the visit ends at ' + ends, async function () {
      if (!await there() && Date.now() - pressed > 4000) {
        pressed = await goOn(true) ? Date.now() : pressed;
      }
      return there();
    }, 60000);
    log.debug('Leaving visit().');
    return driver.getCurrentUrl();
  }

  /**
   * Fills a form and presses its button, and waits for the page that
   * answers.
   *
   * @param {string} what - for the message where it goes wrong
   * @param {object} asked - `form`, a selector; `hidden`, what its hidden
   *   fields hold; `values`, what to write in it, a list where it has
   *   several boxes of one name; `button`, a selector where it has several
   * @returns {Promise<string>} what the page then says
   */
  async function press(what, asked) {
    log.debug('Entering press(). ' + what);
    let mark = '';
    const once = async function () {
      const note = await shows('#not-sent');
      if (note) {
        unsent.push(note);
      }
      presses.push(await script('const f = document.querySelector(' +
        'arguments[0]); const said = document.querySelector(".shell .ok");' +
        ' return { said: said ? said.innerText : "", ticked: Array.from(' +
        'f ? f.elements : []).filter(function (one) { return one.checked; })' +
        '.map(function (one) { return one.name; }) };',
      asked.form || 'form'));
      mark = crypto.randomBytes(8).toString('hex');
      const said = await script(`
        const asked = arguments[0];
        const forms = Array.from(document.querySelectorAll(
          asked.form || 'form')).filter(function (one) {
          return Object.keys(asked.hidden || {}).every(function (name) {
            const field = one.elements[name];
            return field && field.value === asked.hidden[name];
          });
        });
        // Two forms of a page may do one act, each with fields of its own,
        // and each answer to one question may be a form with its own button.
        const form = forms.filter(function (one) {
          return (!asked.button || one.querySelector(asked.button)) &&
            Object.keys(asked.values || {}).every(function (name) {
              return one.elements[name];
            });
        })[0] || forms[0];
        if (!form) { return 'there is no such form'; }
        for (const name of Object.keys(asked.values || {})) {
          const field = form.elements[name];
          if (!field) { return 'the form has no ' + name; }
          const value = asked.values[name];
          if (Array.isArray(value)) {
            // Several boxes of one name, one value in each. What is left over
            // of them is emptied.
            const boxes = field.length === undefined || field.options
              ? [field] : Array.from(field);
            if (boxes.length < value.length) {
              return name + ' has ' + boxes.length + ' boxes';
            }
            boxes.forEach(function (box, i) {
              box.value = i < value.length ? String(value[i]) : '';
            });
            continue;
          }
          if (field.type === 'checkbox') {
            if (field.checked !== value) { field.click(); }
          } else {
            field.value = String(value);
            if (field.value !== String(value)) {
              return name + ' does not take ' + value;
            }
            field.dispatchEvent(new Event('input', { bubbles: true }));
            field.dispatchEvent(new Event('change', { bubbles: true }));
          }
        }
        const button = form.querySelector(asked.button ||
          'button[type=submit], button:not([type])');
        if (!button) { return 'the form has no button'; }
        if (button.disabled) { return 'the button is off'; }
        if (!button.formNoValidate && !form.checkValidity()) {
          return 'the form is not complete';
        }
        const frame = document.querySelector('${FRAME}');
        frame[arguments[1]] = arguments[2];
        button.click();
        return '';
      `, asked, MARK, mark);
      assert.strictEqual(said, '', what + ': ' + said + '.' +
        (said ? await evidence() : ''));
    };
    await steps.press(once, {
      settled: async function () {
        return await script(DRAWN, MARK, mark) === 'drawn';
      },
      // No press of these people ends at a sign-in on purpose, so one seen
      // there is a step of the press, also where no window opened first.
      stepping: function () {
        return script('return /\\/authn\\//.test(location.pathname);');
      }
    });
    await until(what + ' is answered', async function () {
      return await script(DRAWN, MARK, mark) === 'drawn';
    });
    log.debug('Leaving press().');
    return shows();
  }

  /** Opens an address outside the realm, as it is. */
  async function at(address) {
    log.debug('Entering at().');
    await begin();
    await driver.get(address);
    log.debug('Leaving at().');
  }

  /** What the page, or one part of it, says. */
  function shows(css) {
    log.debug('Entering shows().');
    log.debug('Leaving shows().');
    return script(TEXT, css || '');
  }

  /** The page's own word on the last act: `{ ok, error }`. */
  async function told() {
    log.debug('Entering told().');
    log.debug('Leaving told().');
    return { ok: await shows('.shell .ok'), error: await shows('.shell .err') };
  }

  /** The size of this person's window. */
  async function size(width, height) {
    log.debug('Entering size(). ' + width);
    await begin();
    await driver.manage().window().setRect({ width: width, height: height });
    log.debug('Leaving size().');
  }

  async function screenshot() {
    log.debug('Entering screenshot().');
    log.debug('Leaving screenshot().');
    return Buffer.from(await driver.takeScreenshot(), 'base64');
  }

  // --- the portal -------------------------------------------------------

  /**
   * Delegates to an agent, on the portal's form.
   *
   * @param {object} terms - the form's fields: `agent`, `scopes`,
   *   `audiences`, `resources`, `operations`, `delegates`, `expiresInDays`,
   *   `depth`, `approval`, `unattended`, a yes or no; a list is written with
   *   spaces
   * @returns {Promise<string>} the delegation's id
   */
  async function grant(terms) {
    log.debug('Entering grant().');
    await open(PORTAL);
    const ids = 'return Array.from(document.querySelectorAll(' +
      '"tr.agent-row")).map(function (r) { return r.dataset.id; });';
    const before = await script(ids);
    const values = {};
    Object.keys(terms).forEach(function (name) {
      // The agent is the page's, and its form has it already.
      if (name === 'agent') {
        return;
      }
      values[name] = typeof terms[name] === 'boolean' ? terms[name]
        : [].concat(terms[name]).join(' ');
    });
    // The typed form is folded, on the agent's own page.
    await open(PORTAL + '?agent=' + encodeURIComponent(terms.agent));
    await script('document.querySelectorAll("#agent-by-hand").forEach(' +
      'function (one) { one.open = true; });');
    await press('the grant', { form: '#agent-by-hand form',
                               values: values });
    const problem = (await told()).error;
    assert.strictEqual(problem, '', 'the grant was refused: ' + problem);
    if ((await driver.getCurrentUrl()).indexOf(PORTAL + '?') >= 0 ||
        !await present('tr.agent-row')) {
      await open(PORTAL);
    }
    const made = (await script(ids)).filter(function (id) {
      return before.indexOf(id) < 0;
    });
    assert.strictEqual(made.length, 1, 'the list has ' + made.length +
      ' new rows.' + await evidence());
    log.debug('Leaving grant(). ' + made[0]);
    return made[0];
  }

  /**
   * One delegation's own page, and an act on it.
   *
   * @param {string} id - the delegation
   * @param {string} [act] - `suspend`, `resume` or `revoke`
   * @returns {Promise<string>} what the page then says
   */
  async function delegation(id, act) {
    log.debug('Entering delegation(). ' + act);
    const at = PORTAL + '/delegation?id=' + encodeURIComponent(id);
    await open(at);
    if (act) {
      await press(act + ' the delegation', { hidden: { action: act } });
      const problem = (await told()).error;
      assert.strictEqual(problem, '', act + ' was refused: ' + problem);
      await open(at);
    }
    log.debug('Leaving delegation().');
    return shows();
  }

  /**
   * Answers what waits for this person.
   *
   * @param {string} id - the approval's id, or '' for the only one
   * @param {string} act - `approve`, `deny` or `deny-end`
   * @param {object} [values] - what else the form is given
   * @returns {Promise<string>} what the page showed of it BEFORE the answer
   */
  async function answer(id, act, values) {
    log.debug('Entering answer(). ' + act);
    const css = '.agent-approval' + (id ? '[data-id="' + id + '"]' : '');
    await open('/portal/agent-approvals');
    await until('what waits is shown', function () {
      return present(css);
    });
    const shown = await shows(css);
    const button = 'button[data-act="' + act + '"]';
    const once = function () {
      return press(act, { form: css + ' form', values: values || {},
                          button: button });
    };
    await once();
    for (let i = 0; i < 2 && await present(css + ' ' + button); i++) {
      // It asked for the passkey first, or for permission with no window to
      // ask in. The page is back, and what waits still waits: the person
      // answers it now.
      await once();
    }
    await until('it was answered', async function () {
      return !await present(css + ' ' + button);
    });
    log.debug('Leaving answer().');
    return shown;
  }

  /**
   * Runs a script in each page this person opens, before the page's own.
   *
   * @param {string} source - the script
   * @returns {Promise<string>} its id, to take it away by
   */
  async function everyPage(source) {
    log.debug('Entering everyPage().');
    await begin();
    await driver.sendDevToolsCommand('Page.enable', {});
    const added = await driver.sendAndGetDevToolsCommand(
      'Page.addScriptToEvaluateOnNewDocument', { source: source });
    log.debug('Leaving everyPage().');
    return added.identifier;
  }

  /**
   * Takes `window.open` away from this person's browser, or gives it back.
   *
   * @param {boolean} gone - whether it is gone from the next page on
   */
  async function noWindows(gone) {
    log.debug('Entering noWindows(). ' + gone);
    if (gone) {
      windowless = await everyPage('window.open = undefined;');
    } else {
      await driver.sendDevToolsCommand(
        'Page.removeScriptToEvaluateOnNewDocument',
        { identifier: windowless });
    }
    log.debug('Leaving noWindows().');
  }

  // An authenticator in this window, in place of the one it had.
  async function authenticator() {
    log.debug('Entering authenticator().');
    const here = await driver.getWindowHandle();
    if (holders[here]) {
      driver.authenticatorId_ = holders[here];
      await driver.removeVirtualAuthenticator();
    }
    const options = new VirtualAuthenticatorOptions();
    options.setProtocol(Protocol.CTAP2);
    options.setTransport(Transport.INTERNAL);
    options.setHasResidentKey(true);
    options.setHasUserVerification(true);
    options.setIsUserVerified(true);
    options.setIsUserConsenting(true);
    await driver.addVirtualAuthenticator(options);
    holders[here] = driver.virtualAuthenticatorId();
    log.debug('Leaving authenticator().');
  }

  // Has the passkey in this window. Its counter is the clock, so that it
  // rises from one window to the next as one authenticator's would.
  async function hold() {
    log.debug('Entering hold().');
    await authenticator();
    await driver.addCredential(Credential.prototype.fromDict(Object.assign(
      {}, passkey, { signCount: Math.floor(Date.now() / 1000) })));
    log.debug('Leaving hold().');
  }

  // Before the button is pressed: the passkey is in this window. Where the
  // test asked for it, one use fails first, as it does for a person who
  // dismisses the browser's question; `declined` is what the page says then.
  async function ready() {
    log.debug('Entering ready().');
    await hold();
    if (declined === null) {
      declined = '';
      await script('const c = navigator.credentials;' +
        'c.get = function () { delete c.get; return Promise.reject(' +
        'new DOMException("dismissed", "NotAllowedError")); };');
      await driver.findElement(By.id('wa-go')).click();
      await until('the page says that the passkey was not used',
        async function () {
          declined = await script('const e = document.getElementById(' +
            '"authn-error"); return e && ' +
            'document.getElementById("wa-go") ? e.textContent : "";');
          return declined;
        });
    }
    log.debug('Leaving ready().');
  }

  /** Has this person's next use of the passkey fail once. */
  function declineOnce() {
    log.debug('Entering declineOnce().');
    declined = null;
    log.debug('Leaving declineOnce().');
  }

  /**
   * Gives this person a passkey, held by a virtual authenticator. One with a
   * `factor` has theirs from their first sign-in, and the page lists it.
   */
  async function enrol() {
    log.debug('Entering enrol().');
    await begin();
    if (!who.factor) {
      await authenticator();
    }
    await open('/portal/keys');
    const listed = function () {
      return script('return document.querySelectorAll("li > .ico").length;');
    };
    if (who.factor) {
      await until('the page lists the passkey', listed);
      log.debug('Leaving enrol(). Held already.');
      return;
    }
    const before = await listed();
    await driver.findElement(By.css('button[name="kind"][value="passkey"]'))
      .click();
    // The realm has it when the page lists it. The authenticator has it before
    // that, and a page left in between never sends it.
    await until('the page lists the passkey', async function () {
      return await listed() > before;
    });
    passkey = (await driver.getCredentials())[0].toDict();
    log.debug('Leaving enrol().');
  }

  // --- the console ------------------------------------------------------

  /**
   * Registers an agent and makes it active.
   *
   * @param {object} fields - `displayName`, `purpose`, `owner`, `sponsor`,
   *   `description`, `expiresAt`
   * @returns {Promise<string>} the agent's id
   */
  async function register(fields) {
    log.debug('Entering register(). ' + fields.displayName);
    await open(CONSOLE + '/new');
    await press('registering an agent', { hidden: { action: 'create' },
                                          values: fields });
    const problem = (await told()).error;
    assert.strictEqual(problem, '', 'registering was refused: ' + problem);
    await open(CONSOLE + '?q=' + encodeURIComponent(fields.displayName));
    const id = await script('const a = document.querySelector(' +
      '"main a[href*=\\"agent=\\"], .main a[href*=\\"agent=\\"], ' +
      'td a[href*=\\"agent=\\"]"); return a ? new URL(a.href).searchParams' +
      '.get("agent") : "";');
    assert.ok(id, 'the agent is not listed.' + await evidence());
    log.debug('Leaving register(). ' + id);
    return id;
  }

  // What the page says on each of its tabs, as somebody reads who opens them
  // one after the other. It ends on the first.
  async function tabs() {
    log.debug('Entering tabs().');
    const said = [await shows()];
    const ids = await script('return Array.from(document.querySelectorAll(' +
      '".subtabs > .subbar a")).map(function (one) {' +
      ' return new URL(one.href).hash.slice(1); });');
    for (const id of ids.concat(ids.slice(0, 1))) {
      await script('document.querySelector(\'.subtabs > .subbar a[href$="#' +
                   id + '"]\').click();');
      await until('the tab ' + id + ' is open', async function () {
        return !!await shows('#' + id);
      });
      said.push(await shows('#' + id));
    }
    log.debug('Leaving tabs(). ' + ids.length);
    return said.join('\n');
  }

  /**
   * Presses one of an agent's forms.
   *
   * @param {string} id - the agent
   * @param {string} action - the form's: `activate`, `suspend`, `revoke`,
   *   `issueCredential`...
   * @param {object} [values] - what to write in it
   * @param {object} [which] - hidden fields that tell it from the others of
   *   that action, as `credential`
   * @returns {Promise<string>} what the agent's page then says
   */
  async function agent(id, action, values, which) {
    log.debug('Entering agent(). ' + action);
    const at = CONSOLE + '?agent=' + encodeURIComponent(id);
    await open(at);
    if (action) {
      await press(action, { hidden: Object.assign({ action: action,
                                                    id: id }, which || {}),
                            values: values || {} });
      const problem = (await told()).error;
      assert.strictEqual(problem, '', action + ' was refused: ' + problem);
      await open(at);
    }
    log.debug('Leaving agent().');
    return tabs();
  }

  /**
   * The audit log's rows, as the console's table draws them.
   *
   * @param {object} filter - the page's own: `session`, `q`, `action`,
   *   `outcome`, `actor`, `code`
   * @returns {Promise<string[]>} each row's text
   */
  async function audit(filter) {
    log.debug('Entering audit().');
    await open('/admin/audit?' + new URLSearchParams(Object.assign({
      per: '200' }, filter)).toString() + '#audit-tab-events');
    const rows = await script('return Array.from(document' +
      '.querySelectorAll("#audit-tab-events tbody tr, table tbody tr"))' +
      '.filter(function (r) { return r.querySelector("td.num") && ' +
      'r.querySelector("td code"); }).map(function (r) { return ' +
      'r.textContent.replace(/\\s+/g, " ").trim(); });');
    log.debug('Leaving audit(). ' + rows.length);
    return rows;
  }

  async function close() {
    log.debug('Entering close().');
    if (driver) {
      await driver.quit();
      driver = null;
    }
    log.debug('Leaving close().');
  }

  log.debug('Leaving person().');
  return { name: who.name, username: who.username, password: who.password,
    open: open, at: at, visit: visit, press: press, shows: shows, told: told,
    screenshot: screenshot, size: size, until: until, script: script, grant: grant,
    delegation: delegation, answer: answer, enrol: enrol,
    register: register, agent: agent, audit: audit, close: close,
    started: function () {
      return !!driver;
    },
    signedIn: function () {
      return signedIn;
    },
    // What the portal said of an act that a sign-in interrupted, each time
    // this person pressed a button and it was there to read.
    unsent: function () {
      return unsent.slice();
    },
    noWindows: noWindows, everyPage: everyPage, signsIn: signInHere,
    // Each press: the page's word before it, and the boxes ticked in the
    // form before this person ticked any.
    declineOnce: declineOnce,
    declined: function () {
      return declined;
    },
    presses: function () {
      return presses.slice();
    } };
}

module.exports = { person: person };
