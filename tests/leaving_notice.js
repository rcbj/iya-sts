// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/leaving_notice.js
//
// THE LEAVING NOTICE (ASVS 5.0.0 3.7.3, 2026-11-30): a link on a static
// surface that goes to a site outside this service asks first, with
// Continue and Cancel (`common/web_leaving.ts`), and the hosts the realm
// trusts are the outbound gate's (`security.outboundAllowedHosts`), drawn on
// the shell only while `security.leavingNoticeTrustsOutboundHosts` is on
// (`common/leaving_notice.ts`).
//
//   A. `decide()`: the page's own origin, a relative path, another scheme,
//      this service's other origins and a trusted host stay; anything else
//      leaves; and `hostListed()` reads the list as the outbound gate does
//      (compared with `federation_http.vetHost()` in development, where a
//      listed host is answered without a lookup).
//   B. The shell: with nothing configured it carries neither attribute;
//      with the gate's list set and the switch off, still no trusted hosts
//      (3.7.3's default); with the switch on, the list; a configured
//      public base is an own origin.
//   C. The press, over a small stand-in for a document: a link that leaves
//      is held and the dialog names the whole address as text, Cancel goes
//      nowhere, Continue goes there (a new tab, without an opener, for
//      `target="_blank"`, a modified click or the middle button); a link
//      that stays, a download and a trusted host are not held; the words
//      come from the page's translator, else English; and `install()`
//      listens once, in the capture phase.
//   D. The catalogs: every base locale of `browser` has the six words.
//   E. As source: the portal, the console, the reports application and the
//      front page install it, and the sign-in surfaces do not; only those
//      four shells ask for the notice's facts.
//   F. /authn/login's shell, drawn by `Authn.signInShell()`, carries
//      neither attribute with the switch on and a list set.

const fs = require('fs');
const path = require('path');

delete process.env.CONFIG_FILE;

const ROOT = path.join(__dirname, '..');
const log = require('bunyan').createLogger({ name: 'leaving_notice',
  level: process.env.LOG_LEVEL || 'info' });

const HERE = 'https://sts.example.test/portal/applications';

// --- A. the decision -----------------------------------------------------
async function checkDecide(t) {
  log.debug("Entering checkDecide().");
  const WebLeaving = require(ROOT + '/common/web_leaving');
  const own = ['https://admin.sts.example.test:9443'];
  const trusted = ['docs.partner.test', '.partner.example'];
  const leaves = function (href) {
    return WebLeaving.decide(href, HERE, own, trusted).leaves;
  };
  t.equal(leaves('/portal/keys'), false, 'A1. a relative path stays');
  t.equal(leaves('https://sts.example.test/admin'), false,
          'A2. the page\'s own origin stays');
  t.equal(leaves('https://admin.sts.example.test:9443/admin'), false,
          'A3. another of this service\'s origins stays');
  t.equal(leaves('https://Docs.Partner.Test/x'), false,
          'A4. an exactly listed host stays, whatever its case');
  t.equal(leaves('https://a.b.partner.example/x'), false,
          'A5. a host under a listed domain stays');
  t.equal(leaves('https://partner.example/x'), true,
          'A6. the domain itself is not under its leading-dot entry');
  t.equal(leaves('https://github.com/rcbj/iya-sts'), true,
          'A7. an outside site leaves');
  t.equal(leaves('http://sts.example.test/portal'), true,
          'A8. another scheme on the same host is another origin');
  t.equal(leaves('https://sts.example.test:8443/'), true,
          'A9. another port is another origin');
  t.equal(leaves('openid-credential-offer://?credential_offer=x'), false,
          'A10. a wallet scheme is not a site, and is left to the browser');
  t.equal(leaves('mailto:a@example.test') ||
          leaves('data:text/plain,x') || leaves('javascript:void(0)'), false,
          'A11. mailto:, data: and javascript: are not asked about');
  t.equal(WebLeaving.decide('https://x.example/p?q=1#f', HERE, [], [])
            .url, 'https://x.example/p?q=1#f',
          'A12. the decision carries the whole address');
  t.equal(WebLeaving.decide('https://x.example/', 'not a url', [], [])
            .leaves, false, 'A13. an unreadable page address asks nothing');
  t.equal(leaves('https://docs.partner.test.evil.example/'), true,
          'A14. a listed name as a prefix of another host is not listed');
  t.equal(JSON.stringify(
    WebLeaving.parseList(' A.example , .B.example  c.example ')),
          JSON.stringify(['a.example', '.b.example', 'c.example']),
          'A15. a list is comma or space separated, lower case');
  // THE SAME GRAMMAR AS THE OUTBOUND GATE.
  const config = require(ROOT + '/common/config');
  const LeavingNotice = require(ROOT + '/common/leaving_notice');
  const http = require(ROOT + '/federation/federation_http');
  config.setOverride('security.outboundAllowedHosts',
                     'idp.example.test, .partner.example');
  try {
    const list = LeavingNotice.outboundAllowedHosts();
    const hosts = ['idp.example.test', 'IDP.example.test',
                   'a.partner.example', 'partner.example',
                   'elsewhere.example', 'idp.example.test.evil'];
    let agree = true;
    const seen = [];
    for (const host of hosts) {
      const gate = (await http.vetHost(host)).ok === true;
      const mine = WebLeaving.hostListed(host, list);
      seen.push(host + ': gate ' + gate + ', notice ' + mine);
      agree = agree && gate === mine;
    }
    t.check(agree, 'A16. the notice reads the list as vetHost() does',
            seen.join('; '));
  } finally {
    config.clearOverride('security.outboundAllowedHosts');
  }
  log.debug("Leaving checkDecide().");
}

// --- B. the shell --------------------------------------------------------
function checkShell(t) {
  log.debug("Entering checkShell().");
  const config = require(ROOT + '/common/config');
  const ShellDocument = require(ROOT + '/common/shell_document');
  const spec = { title: 'T', stylesheets: ['/x.css'], script: '/x.js',
                 open: '<div>', close: '</div>', noscript: '<p>N</p>',
                 loading: '<p>L</p>', footer: false, browserCheck: false,
                 leavingNotice: true };
  const draw = function (extra) {
    log.debug("Entering draw().");
    log.debug("Leaving draw().");
    return ShellDocument.document(Object.assign({}, spec, extra || {}));
  };
  const plain = draw();
  t.check(plain.indexOf('data-sts-own-origins') < 0 &&
          plain.indexOf('data-sts-trusted-hosts') < 0,
          'B1. with nothing configured the shell carries neither attribute');
  config.setOverride('security.outboundAllowedHosts',
                     'docs.partner.test,.partner.example');
  try {
    t.check(draw().indexOf('data-sts-trusted-hosts') < 0,
            'B2. the gate\'s list alone trusts nothing: every outside site ' +
            'asks by default');
    config.setOverride('security.leavingNoticeTrustsOutboundHosts', 'true');
    t.check(draw().indexOf(
      'data-sts-trusted-hosts="docs.partner.test,.partner.example"') > 0,
            'B3. with the switch on the shell carries the gate\'s list');
    const unasked = draw({ leavingNotice: undefined });
    t.check(unasked.indexOf('data-sts-trusted-hosts') < 0 &&
            unasked.indexOf('data-sts-own-origins') < 0,
            'B3a. a shell that does not ask for the notice carries neither ' +
            'attribute, the switch on or not');
  } finally {
    config.clearOverride('security.leavingNoticeTrustsOutboundHosts');
    config.clearOverride('security.outboundAllowedHosts');
  }
  config.setOverride('global.publicBaseUrl', 'https://Id.Example.Test:8443/');
  try {
    t.check(draw().indexOf(
      'data-sts-own-origins="https://id.example.test:8443"') > 0,
            'B4. a configured public base is one of this service\'s origins');
    t.check(draw({ leavingNotice: false }).indexOf('data-sts-own-origins') < 0,
            'B4a. and only on a shell that asks for the notice');
  } finally {
    config.clearOverride('global.publicBaseUrl');
  }
  t.equal(draw(), plain, 'B5. the shell is the bytes it was once cleared');
  log.debug("Leaving checkShell().");
}

// --- C. the press --------------------------------------------------------
// A small stand-in for the parts of a document the notice touches.
function fakeEnv(attributes) {
  log.debug("Entering fakeEnv().");
  const went = [];
  const opened = [];
  const listeners = [];
  const byId = {};
  const makeNode = function (tag) {
    const node = {
      tagName: String(tag).toUpperCase(), children: [], attrs: {},
      textContent: '', id: '', className: '', type: '', listeners: {},
      open: false, removed: false,
      setAttribute: function (name, value) {
        this.attrs[name] = String(value);
      },
      appendChild: function (child) {
        this.children.push(child);
        if (child.id) {
          byId[child.id] = child;
        }
        (child.children || []).forEach(function (one) {
          if (one.id) {
            byId[one.id] = one;
          }
          (one.children || []).forEach(function (two) {
            if (two.id) {
              byId[two.id] = two;
            }
          });
        });
        return child;
      },
      addEventListener: function (name, fn) {
        this.listeners[name] = fn;
      },
      focus: function () {
        doc.focused = this;
      },
      remove: function () {
        this.removed = true;
        delete byId[this.id];
      },
      showModal: function () {
        this.open = true;
      },
      close: function () {
        this.open = false;
        if (this.listeners.close) {
          this.listeners.close();
        }
      }
    };
    return node;
  };
  const doc = {
    documentElement: { getAttribute: function (name) {
      return attributes[name] || null;
    } },
    body: makeNode('body'),
    createElement: makeNode,
    createTextNode: function (text) {
      return { textContent: text, children: [] };
    },
    getElementById: function (id) {
      return byId[id] || null;
    },
    addEventListener: function (name, fn, capture) {
      listeners.push({ name: name, fn: fn, capture: capture });
    }
  };
  const env = {
    document: doc,
    location: { href: HERE, assign: function (url) {
      went.push(url);
    } },
    window: { open: function (url, target, features) {
      opened.push([url, target, features]);
    } }
  };
  log.debug("Leaving fakeEnv().");
  return { env: env, went: went, opened: opened, listeners: listeners,
           byId: byId };
}

function link(href, extra) {
  log.debug("Entering link().");
  const attrs = Object.assign({ href: href }, extra || {});
  log.debug("Leaving link().");
  return {
    getAttribute: function (name) {
      return attrs[name] === undefined ? null : attrs[name];
    },
    hasAttribute: function (name) {
      return attrs[name] !== undefined;
    }
  };
}

function press(target, extra) {
  log.debug("Entering press().");
  const event = Object.assign({
    button: 0, defaultPrevented: false, stopped: false,
    target: { closest: function () {
      return target;
    } },
    preventDefault: function () {
      this.defaultPrevented = true;
    },
    stopPropagation: function () {
      this.stopped = true;
    }
  }, extra || {});
  log.debug("Leaving press().");
  return event;
}

function checkPress(t) {
  log.debug("Entering checkPress().");
  const WebLeaving = require(ROOT + '/common/web_leaving');
  const ID = WebLeaving.DIALOG_ID;
  // C1-C4: a link that leaves is held, and Cancel goes nowhere.
  let f = fakeEnv({});
  const out = 'https://github.com/rcbj/iya-sts?x=<b>';
  let ev = press(link(out));
  t.equal(WebLeaving.onPress(f.env, null, ev), true,
          'C1. a press on a link that leaves is held');
  t.check(ev.defaultPrevented && ev.stopped,
          'C2. the navigation is prevented and the router never sees it');
  const dialog = f.byId[ID];
  t.check(dialog && dialog.open && f.byId[ID + '-url'] &&
          f.byId[ID + '-url'].textContent === new URL(out).href,
          'C3. the dialog is open and names the whole address as text',
          f.byId[ID + '-url'] && f.byId[ID + '-url'].textContent);
  t.equal(f.env.document.focused, f.byId[ID + '-cancel'],
          'C4. Cancel has the focus');
  f.byId[ID + '-cancel'].listeners.click();
  t.check(!dialog.open && dialog.removed && f.went.length === 0 &&
          f.opened.length === 0, 'C5. Cancel closes it and goes nowhere');
  // Continue, in the same tab.
  f = fakeEnv({});
  WebLeaving.onPress(f.env, null, press(link(out)));
  f.byId[ID + '-continue'].listeners.click();
  t.equal(JSON.stringify(f.went),
          JSON.stringify([new URL(out).href]),
              'C6. Continue goes there, in the same tab');
  // A new tab, three ways.
  [['target _blank', link(out, { target: '_blank' }), {}],
   ['a control-click', link(out), { ctrlKey: true }],
   ['the middle button', link(out), { button: 1 }]]
    .forEach(function (one) {
      const g = fakeEnv({});
      WebLeaving.onPress(g.env, null, press(one[1], one[2]));
      g.byId[ID + '-continue'].listeners.click();
      t.check(g.went.length === 0 && g.opened.length === 1 &&
              g.opened[0][1] === '_blank' &&
              g.opened[0][2] === 'noopener,noreferrer',
              'C7. ' + one[0] + ' opens a new tab without an opener',
              JSON.stringify(g.opened));
    });
  // What is not held.
  f = fakeEnv({ 'data-sts-trusted-hosts': '.github.com',
                'data-sts-own-origins': 'https://admin.example.test' });
  [['a relative link', link('/portal/keys')],
   ['a download', link(out, { download: 'x' })],
   ['a trusted host', link('https://api.github.com/x')],
   ['another of this service\'s origins',
    link('https://admin.example.test/admin')]].forEach(function (one) {
    const e = press(one[1]);
    t.check(WebLeaving.onPress(f.env, null, e) === false &&
            !e.defaultPrevented, 'C8. ' + one[0] + ' is not held');
  });
  t.equal(WebLeaving.onPress(f.env, null, press(null)), false,
          'C9. a press on no link is not held');
  t.equal(WebLeaving.onPress(f.env, null,
                             press(link(out), { altKey: true })), false,
          'C9a. an Alt-click, which saves the link, is left to the browser');
  // A named target opens that window, without an opener.
  let named = fakeEnv({});
  WebLeaving.onPress(named.env, null,
                     press(link(out, { target: 'docs' })));
  named.byId[ID + '-continue'].listeners.click();
  t.check(named.went.length === 0 && named.opened.length === 1 &&
          named.opened[0][1] === 'docs' &&
          named.opened[0][2] === 'noopener,noreferrer',
          'C9b. a named target opens its own window', JSON.stringify(
            named.opened));
  named = fakeEnv({});
  WebLeaving.onPress(named.env, null,
                     press(link(out, { target: '_top' })));
  named.byId[ID + '-continue'].listeners.click();
  t.check(named.went.length === 1 && named.opened.length === 0,
          'C9c. _top, _parent and _self go there in this tab');
  // An SVG link whose address is xlink:href.
  named = fakeEnv({});
  const svgLink = {
    getAttribute: function () {
      return null;
    },
    getAttributeNS: function (ns, name) {
      return ns === 'http://www.w3.org/1999/xlink' && name === 'href'
        ? out : null;
    },
    hasAttribute: function () {
      return false;
    }
  };
  const svgPress = press(svgLink);
  t.check(WebLeaving.onPress(named.env, null, svgPress) === true &&
          named.byId[ID + '-url'].textContent === new URL(out).href,
          'C9d. an SVG link\'s xlink:href that leaves is held too');
  const already = press(link(out));
  already.defaultPrevented = true;
  t.equal(WebLeaving.onPress(f.env, null, already), false,
          'C10. a press something else already handled is left alone');
  // The words.
  f = fakeEnv({});
  const t2 = { has: function (key) {
    return key === 'browser.leaving.title';
  }, text: function () {
    return 'Vous quittez ce service';
  } };
  WebLeaving.onPress(f.env, t2, press(link(out)));
  const title = f.byId[ID].children[0].textContent;
  const cont = f.byId[ID + '-continue'].textContent;
  t.check(title === 'Vous quittez ce service' && cont === 'Continue',
          'C11. the words are the page\'s translator\'s, else English',
          title + ' / ' + cont);
  // No <dialog>: the browser's own confirmation.
  f = fakeEnv({});
  const plainCreate = f.env.document.createElement;
  f.env.document.createElement = function (tag) {
    const node = plainCreate(tag);
    delete node.showModal;
    return node;
  };
  let asked = '';
  f.env.window.confirm = function (text) {
    asked = text;
    return true;
  };
  WebLeaving.onPress(f.env, null, press(link(out)));
  t.check(asked.indexOf(new URL(out).href) > 0 &&
          f.went[0] === new URL(out).href,
          'C12. with no <dialog>, the browser\'s confirmation asks the same');
  // install(): once, in the capture phase, for click and auxclick.
  f = fakeEnv({});
  WebLeaving.install(f.env, function () {
    return null;
  });
  WebLeaving.install(f.env, function () {
    return null;
  });
  const names = f.listeners.map(function (one) {
    return one.name + ':' + one.capture;
  }).sort();
  t.equal(JSON.stringify(names),
          JSON.stringify(['auxclick:true', 'click:true']),
              'C13. install() listens once, in the capture phase');
  log.debug("Leaving checkPress().");
}

// --- D. the catalogs -----------------------------------------------------
function checkCatalogs(t) {
  log.debug("Entering checkCatalogs().");
  const dir = path.join(ROOT, 'common', 'locales', 'browser');
  const keys = ['leaving.title', 'leaving.text', 'leaving.address',
                'leaving.newTab', 'leaving.continue', 'leaving.cancel'];
  const missing = [];
  fs.readdirSync(dir).filter(function (one) {
    return /^[a-z]{2,3}(-Han[st])?\.json$/.test(one);
  }).forEach(function (file) {
    const words = JSON.parse(fs.readFileSync(path.join(dir, file), 'utf8'));
    keys.forEach(function (key) {
      if (typeof words[key] !== 'string' || !words[key]) {
        missing.push(file + ' ' + key);
      }
    });
  });
  t.check(missing.length === 0,
          'D1. every base catalog of browser has the notice\'s six words',
          missing.join(', '));
  log.debug("Leaving checkCatalogs().");
}

// --- E. who installs it --------------------------------------------------
function checkInstalled(t) {
  log.debug("Entering checkInstalled().");
  const read = function (file) {
    log.debug("Entering read().");
    log.debug("Leaving read().");
    return fs.readFileSync(path.join(ROOT, file), 'utf8');
  };
  ['portal/web_portal_runtime.ts', 'admin-ui/web_runtime.ts',
   'report/web_report_pages.ts'].forEach(function (file) {
    t.check(/WebLeaving\.install\(this\.env,/.test(read(file)),
            'E1. ' + file + ' installs the notice');
  });
  t.check(/leavingNotice: true/.test(read('home/web_home.ts')),
          'E2. the front page asks for it');
  // Every runtime that could ask for it, by source: only the front page
  // does, so no sign-in surface (a wallet's or a partner's link is a
  // protocol's own hand-off) holds a link.
  const askers = [];
  const walk = function (dir) {
    log.debug("Entering walk(). " + dir);
    fs.readdirSync(path.join(ROOT, dir), { withFileTypes: true })
      .forEach(function (one) {
        const rel = path.join(dir, one.name);
        if (one.isDirectory()) {
          if (['node_modules', 'tests', 'docs', 'debugger', 'rust', 'sdk',
               'deploy', '.git', '.claude'].indexOf(one.name) < 0) {
            walk(rel);
          }
        } else if (/^web_.*\.ts$/.test(one.name) &&
                   /leavingNotice: true/.test(read(rel))) {
          askers.push(rel);
        }
      });
    log.debug("Leaving walk().");
  };
  walk('.');
  t.equal(JSON.stringify(askers), JSON.stringify(['home/web_home.ts']),
          'E3. only the front page among the public surfaces asks for it');
  // And on the server: only those four shells carry the notice's facts.
  const shells = [];
  const scan = function (dir) {
    log.debug("Entering scan(). " + dir);
    fs.readdirSync(path.join(ROOT, dir), { withFileTypes: true })
      .forEach(function (one) {
        const rel = path.join(dir, one.name);
        if (one.isDirectory()) {
          if (['node_modules', 'tests', 'docs', 'rust', 'sdk', 'deploy',
               '.git', '.claude', 'node-ldapjs'].indexOf(one.name) < 0) {
            scan(rel);
          }
        } else if (/\.ts$/.test(one.name) && !/^web_/.test(one.name)) {
          const text = read(rel);
          let at = text.indexOf('ShellDocument.document({');
          while (at >= 0) {
            if (/leavingNotice: true/.test(text.slice(at, at + 400))) {
              shells.push(rel);
            }
            at = text.indexOf('ShellDocument.document({', at + 1);
          }
        }
      });
    log.debug("Leaving scan().");
  };
  scan('.');
  t.equal(JSON.stringify(shells.sort()),
          JSON.stringify(['admin-ui/admin.ts', 'home/home.ts',
                          'portal/portal.ts', 'report/report_app.ts']),
          'E4. only the console, the front page, the portal and the reports ' +
          'application draw the notice\'s facts on their shells');
  log.debug("Leaving checkInstalled().");
}

// --- F. the sign-in screen's shell ----------------------------------------
function checkSignInShell(t) {
  log.debug("Entering checkSignInShell().");
  const config = require(ROOT + '/common/config');
  const authn = require(ROOT + '/authn/authn');
  let body = '';
  const res = {
    headers: {},
    set: function (name, value) {
      this.headers[String(name).toLowerCase()] = value;
      return this;
    },
    status: function () {
      return this;
    },
    type: function () {
      return this;
    },
    send: function (text) {
      body = String(text);
      return this;
    }
  };
  const req = { headers: {}, query: {}, cookies: {}, path: '/authn/login',
                url: '/authn/login', originalUrl: '/authn/login',
                method: 'GET', protocol: 'https',
                get: function (name) {
                  return this.headers[String(name).toLowerCase()];
                } };
  config.setOverride('security.outboundAllowedHosts', 'docs.partner.test');
  config.setOverride('security.leavingNoticeTrustsOutboundHosts', 'true');
  config.setOverride('global.publicBaseUrl', 'https://id.example.test');
  try {
    authn.signInShell(req, res, '');
  } finally {
    config.clearOverride('global.publicBaseUrl');
    config.clearOverride('security.leavingNoticeTrustsOutboundHosts');
    config.clearOverride('security.outboundAllowedHosts');
  }
  t.check(body.indexOf('<html') >= 0 &&
          body.indexOf('data-sts-trusted-hosts') < 0 &&
          body.indexOf('data-sts-own-origins') < 0,
          'F1. /authn/login\'s shell carries neither attribute with the ' +
          'switch on and a list set', body.slice(0, 300));
  log.debug("Leaving checkSignInShell().");
}

async function run(t) {
  log.debug("Entering run().");
  await checkDecide(t);
  checkShell(t);
  checkPress(t);
  checkCatalogs(t);
  checkInstalled(t);
  checkSignInShell(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'leaving_notice',
  describe: 'a link that leaves this service asks first (ASVS 5.0.0 3.7.3)',
  run: run
};
