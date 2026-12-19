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
//   D. The catalogs: every base locale of `browser` has the seven words.
//   E. As source: the portal, the console, the reports application and the
//      front page install it, and the sign-in surfaces do not; only those
//      four shells ask for the notice's facts.
//   F. /authn/login's shell, drawn by `Authn.signInShell()`, carries
//      neither attribute with the switch on and a list set.
//   H. A Continue remembered (#2982): the shell's switch follows
//      `security.leavingNoticeRemember`; the box is drawn unticked; an
//      unticked Continue keeps nothing; a ticked one keeps the ORIGIN, so a
//      later link to it is not held while another origin still is; another
//      subject, another realm, the switch off and a sign-out (`forget()`)
//      ask again; Cancel never keeps; the list is bounded; storage that
//      throws asks; and the runtimes hand their subject in.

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
  config.setOverride('security.outboundAllowedHosts', '*');
  try {
    const star = LeavingNotice.outboundAllowedHosts();
    const starGate = (await http.vetHost('elsewhere.example')).ok === true;
    const starMine = WebLeaving.hostListed('elsewhere.example', star);
    t.equal(starGate && starMine, true,
            'A16a. * matches a host in both grammars');
  } finally {
    config.clearOverride('security.outboundAllowedHosts');
  }
  config.setOverride('security.outboundAllowedHosts', '');
  try {
    const none = LeavingNotice.outboundAllowedHosts();
    const noneGate = (await http.vetHost('elsewhere.example')).ok === true;
    const noneMine = WebLeaving.hostListed('elsewhere.example', none);
    t.equal(noneGate || noneMine, false,
            'A16b. an empty list matches nothing in either grammar');
  } finally {
    config.clearOverride('security.outboundAllowedHosts');
  }
  // The list's address entries (#2587) are not host names a link can
  // name: a group word or a CIDR is left off the trusted hosts, and a host
  // beside them stays.
  config.setOverride('security.outboundAllowedHosts',
                     'private,loopback,10.0.0.0/8,docs.partner.test');
  try {
    t.equal(JSON.stringify(LeavingNotice.outboundAllowedHosts()),
            JSON.stringify(['docs.partner.test']),
            'A16c. groups and CIDRs are not trusted hosts; a name is');
  } finally {
    config.clearOverride('security.outboundAllowedHosts');
  }
  log.debug("Leaving checkDecide().");
}

// A document's CSP nonce is fresh per response (#2402): sixteen random
// bytes, twenty-two base64url characters. Two shells that differ only
// there are the same document. Nothing else is rewritten.
function stableNonce(html) {
  log.debug("Entering stableNonce().");
  const stable = String(html)
    .replace(/nonce="[A-Za-z0-9_-]{22}"/g, 'nonce="NONCE"')
    .replace(/'nonce-[A-Za-z0-9_-]{22}'/g, "'nonce-NONCE'");
  log.debug("Leaving stableNonce().");
  return stable;
}

// --- B. the shell --------------------------------------------------------
function checkShell(t) {
  log.debug("Entering checkShell().");
  const config = require(ROOT + '/common/config');
  const ShellDocument = require(ROOT + '/common/shell_document');
  const spec = { title: 'T', stylesheets: ['/x.css'], script: '/x.js',
                 open: '<div>', close: '</div>', noscript: '<p>N</p>',
                 loading: '<p>L</p>', footer: false, browserCheck: false,
                 leavingNotice: true,
                 // ONE SCRIPT SET FOR EVERY DRAWING (#2402): each set has a
                 // nonce of its own, and these compare documents byte for
                 // byte.
                 scripts: ShellDocument.scripts() };
  const draw = function (extra) {
    log.debug("Entering draw().");
    log.debug("Leaving draw().");
    return ShellDocument.document(Object.assign({}, spec, extra || {}));
  };
  const plain = draw();
  t.check(plain.indexOf('data-sts-own-origins') < 0 &&
          plain.indexOf('data-sts-trusted-hosts') < 0,
          'B1. with nothing configured the shell carries neither attribute');
  config.setOverride('security.leavingNoticeTrustsOutboundHosts', 'true');
  try {
    t.check(draw().indexOf('data-sts-trusted-hosts="*"') > 0,
            'B1a. with the switch on and the default list, the shell ' +
            'trusts every host');
  } finally {
    config.clearOverride('security.leavingNoticeTrustsOutboundHosts');
  }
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
  t.equal(stableNonce(draw()), stableNonce(plain),
          'B5. the shell is the bytes it was once cleared, its script ' +
          'nonce aside');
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
                'leaving.newTab', 'leaving.continue', 'leaving.cancel',
                'leaving.remember'];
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
          'D1. every base catalog of browser has the notice\'s seven words',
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

// --- G. the sign-in surfaces: only the page's own outside links ----------
function checkMarked(t) {
  log.debug("Entering checkMarked().");
  const WebLeaving = require(ROOT + '/common/web_leaving');
  const WebSurface = require(ROOT + '/common/web_surface');
  const WebClientDisplay = require(ROOT + '/authn/web_client_display');
  const ID = WebLeaving.DIALOG_ID;
  const MARK = {};
  MARK[WebLeaving.MARK_ATTRIBUTE] = WebLeaving.MARK_VALUE;
  const policy = 'https://client.example/policy';
  // G1-G2: what the sign-in and consent screens draw carries the mark.
  const tr = { html: function (key) {
    return key;
  } };
  ['authn', 'consent'].forEach(function (ns) {
    const drawn = WebClientDisplay.render({ name: 'C', policy: policy,
      tos: 'https://client.example/tos' }, tr, ns);
    const marked = drawn.match(/data-sts-leaving="ask"/g) || [];
    t.check(marked.length === 2 && /id="client-policy"[^>]*data-sts-leaving/
      .test(drawn) && /id="client-tos"[^>]*data-sts-leaving/.test(drawn),
            'G1. ' + ns + ': the client\'s policy and terms links are marked',
            drawn);
  });
  const header = WebSurface.brandHeader({ name: 'Acme',
    logo: '/web/branding/logo?v=1', alt: 'Acme',
    link: 'https://acme.example/' });
  t.check(/<a class="sts-brand-link"[^>]*data-sts-leaving="ask"/.test(header),
          'G2. the realm logo\'s link is marked', header);
  t.equal(WebLeaving.MARK_ATTRIBUTE + '=' + WebLeaving.MARK_VALUE,
          'data-sts-leaving=ask',
          'G2a. the mark web_client_display.ts writes is WebLeaving\'s');
  // G3: a marked link that leaves is held, the dialog names it, and
  // Continue opens it in a new tab as the link would have.
  let f = fakeEnv({});
  let ev = press(link(policy, Object.assign({ target: '_blank' }, MARK)));
  t.equal(WebLeaving.onPress(f.env, null, ev, true), true,
          'G3. a marked link that leaves is held where only marked ask');
  t.check(f.byId[ID + '-url'] &&
          f.byId[ID + '-url'].textContent === policy,
          'G3a. the notice names the client\'s address');
  f.byId[ID + '-continue'].listeners.click();
  t.check(f.went.length === 0 && f.opened.length === 1 &&
          f.opened[0][0] === policy && f.opened[0][1] === '_blank',
          'G3b. Continue opens it in a new tab', JSON.stringify(f.opened));
  // G4: an unmarked outside link — a wallet's or a partner's hand-off — is
  // left alone.
  ['https://wallet.example/authorize?request_uri=x',
   'https://partner.example/saml2/sso'].forEach(function (out) {
    const g = fakeEnv({});
    const e = press(link(out));
    t.check(WebLeaving.onPress(g.env, null, e, true) === false &&
            !e.defaultPrevented && !g.byId[ID],
            'G4. an unmarked outside link is not held: ' + out);
  });
  // G5: a marked link asks even for a host the realm trusts, which a
  // sign-in shell never draws; the whole notice still honours the list.
  f = fakeEnv({ 'data-sts-trusted-hosts': 'client.example' });
  t.equal(WebLeaving.onPress(f.env, null, press(link(policy, MARK)), true),
          true, 'G5. a marked link asks for every outside site');
  t.equal(WebLeaving.onPress(f.env, null, press(link(policy, MARK))), false,
          'G5a. the whole notice still skips a trusted host');
  // G6: a marked link to this page's own origin is not held.
  f = fakeEnv({});
  t.equal(WebLeaving.onPress(f.env, null,
                             press(link('/authn/login', MARK)), true),
          false, 'G6. a marked link that stays is not held');
  // G7: installMarked() listens once, and stands aside for install().
  f = fakeEnv({});
  WebLeaving.installMarked(f.env, null);
  WebLeaving.installMarked(f.env, null);
  t.equal(f.listeners.length, 2,
          'G7. installMarked() listens once, for click and auxclick');
  const marked = f.listeners[0];
  ev = press(link('https://elsewhere.example/', MARK));
  marked.fn(ev);
  t.check(ev.defaultPrevented && f.byId[ID],
          'G7a. its listener holds a marked press');
  f = fakeEnv({});
  WebLeaving.installMarked(f.env, null);
  WebLeaving.install(f.env, null);
  t.equal(f.listeners.length, 4, 'G7b. both may be installed on one page');
  ev = press(link('https://elsewhere.example/', MARK));
  f.listeners[0].fn(ev);
  t.check(!ev.defaultPrevented,
          'G7c. the marked listener stands aside where install() is on');
  f.listeners[2].fn(ev);
  t.check(ev.defaultPrevented, 'G7d. and install()\'s holds the press');
  // G8: every WebSurface without the whole notice installs the marked one.
  const src = fs.readFileSync(path.join(ROOT, 'common', 'web_surface.ts'),
                              'utf8');
  t.check(/\} else \{[\s\S]{0,200}WebLeaving\.installMarked\(this\.env,/
    .test(src), 'G8. WebSurface.start() installs installMarked() where ' +
          'leavingNotice is off');
  log.debug("Leaving checkMarked().");
}

// --- H. a Continue remembered (#2982) -----------------------------------
// The tab's sessionStorage, as the notice touches it.
function fakeStorage(throws) {
  log.debug("Entering fakeStorage().");
  const items = {};
  const store = {
    get length() {
      return Object.keys(items).length;
    },
    key: function (i) {
      return Object.keys(items)[i] || null;
    },
    getItem: function (name) {
      if (throws) {
        throw new Error('SecurityError');
      }
      return Object.prototype.hasOwnProperty.call(items, name)
        ? items[name] : null;
    },
    setItem: function (name, value) {
      if (throws) {
        throw new Error('QuotaExceededError');
      }
      items[name] = String(value);
    },
    removeItem: function (name) {
      delete items[name];
    },
    items: items
  };
  log.debug("Leaving fakeStorage().");
  return store;
}

// A page with the switch on, a storage and a subject the runtime names.
function rememberingEnv(subject, storage, attributes, here) {
  log.debug("Entering rememberingEnv().");
  const f = fakeEnv(Object.assign({ 'data-sts-leaving-remember': 'on' },
                                  attributes || {}));
  f.env.sessionStorage = storage || fakeStorage(false);
  if (here) {
    f.env.location.href = here;
    f.env.location.pathname = new URL(here).pathname;
  } else {
    f.env.location.pathname = new URL(HERE).pathname;
  }
  f.env.document.stsLeavingSubject = function () {
    return subject;
  };
  log.debug("Leaving rememberingEnv().");
  return f;
}

function checkRemember(t) {
  log.debug("Entering checkRemember().");
  const config = require(ROOT + '/common/config');
  const ShellDocument = require(ROOT + '/common/shell_document');
  const WebLeaving = require(ROOT + '/common/web_leaving');
  const ID = WebLeaving.DIALOG_ID;
  const spec = { title: 'T', stylesheets: ['/x.css'], script: '/x.js',
                 open: '<div>', close: '</div>', noscript: '<p>N</p>',
                 loading: '<p>L</p>', footer: false, browserCheck: false,
                 leavingNotice: true, scripts: ShellDocument.scripts() };
  t.check(ShellDocument.document(spec)
    .indexOf('data-sts-leaving-remember="on"') > 0,
          'H1. by default the shell lets a Continue be remembered');
  config.setOverride('security.leavingNoticeRemember', 'false');
  try {
    t.check(ShellDocument.document(spec)
      .indexOf('data-sts-leaving-remember') < 0,
            'H2. with the setting off the shell draws no switch');
  } finally {
    config.clearOverride('security.leavingNoticeRemember');
  }
  t.check(ShellDocument.document(Object.assign({}, spec,
    { leavingNotice: false })).indexOf('data-sts-leaving-remember') < 0,
          'H3. a shell that does not ask for the notice draws no switch');

  const out = 'https://github.com/rcbj/iya-sts?x=1';
  const sameOrigin = 'https://github.com/other/path#f';
  const other = 'https://docs.example.org/x';
  const storage = fakeStorage(false);
  // An unticked Continue keeps nothing.
  let f = rememberingEnv('urn:uuid:alice', storage);
  WebLeaving.onPress(f.env, null, press(link(out)));
  const box = f.byId[ID + '-remember'];
  t.check(box && box.type === 'checkbox' && box.checked === false,
          'H4. the dialog draws the box, not ticked');
  f.byId[ID + '-continue'].listeners.click();
  t.equal(Object.keys(storage.items).length, 0,
          'H5. Continue with the box unticked keeps nothing');
  f = rememberingEnv('urn:uuid:alice', storage);
  t.equal(WebLeaving.onPress(f.env, null, press(link(out))), true,
          'H6. so the next press on the same link asks again');
  // Cancel, with the box ticked, keeps nothing.
  f.byId[ID + '-remember'].checked = true;
  f.byId[ID + '-cancel'].listeners.click();
  t.equal(Object.keys(storage.items).length, 0,
          'H7. Cancel keeps nothing, even with the box ticked');
  // A ticked Continue keeps the origin.
  f = rememberingEnv('urn:uuid:alice', storage);
  WebLeaving.onPress(f.env, null, press(link(out)));
  f.byId[ID + '-remember'].checked = true;
  f.byId[ID + '-continue'].listeners.click();
  t.equal(JSON.stringify(f.went), JSON.stringify([new URL(out).href]),
          'H8. a ticked Continue still goes there');
  const kept = JSON.parse(storage.items[WebLeaving.STORE_KEY] || 'null');
  t.equal(JSON.stringify(kept),
          JSON.stringify({ s: 'urn:uuid:alice', o: ['https://github.com'] }),
          'H9. and keeps the origin alone, under the subject: no path, ' +
          'no token');
  f = rememberingEnv('urn:uuid:alice', storage);
  let ev = press(link(sameOrigin));
  t.check(WebLeaving.onPress(f.env, null, ev) === false &&
          !ev.defaultPrevented && !f.byId[ID],
          'H10. a later link to that origin, any path, is left to the ' +
          'browser with no dialog');
  ev = press(link(other));
  t.check(WebLeaving.onPress(f.env, null, ev) === true &&
          ev.defaultPrevented,
          'H11. another origin still asks');
  t.equal(WebLeaving.onPress(f.env, null,
    press(link('http://github.com/rcbj'))), true,
          'H12. another scheme on the same host is another origin, and asks');
  // show(), the dialog a JSON hop opens, goes straight there.
  f = rememberingEnv('urn:uuid:alice', storage);
  WebLeaving.show(f.env, null, sameOrigin, '');
  t.check(!f.byId[ID] && f.went[0] === sameOrigin,
          'H13. show() for a remembered origin goes there with no dialog');
  // Another person in the same tab.
  f = rememberingEnv('urn:uuid:bob', storage);
  t.equal(WebLeaving.onPress(f.env, null, press(link(out))), true,
          'H14. another subject in the same tab is asked');
  f = rememberingEnv('', storage);
  t.equal(WebLeaving.onPress(f.env, null, press(link(out))), true,
          'H15. a page that knows nobody is asked: the anonymous entry is ' +
          'its own');
  // Another realm.
  f = rememberingEnv('urn:uuid:alice', storage, {},
                     'https://sts.example.test/realm/acme/portal/x');
  t.equal(WebLeaving.onPress(f.env, null, press(link(out))), true,
          'H16. another realm\'s pages are asked');
  // The switch off: what was kept is not read.
  f = rememberingEnv('urn:uuid:alice', storage,
                     { 'data-sts-leaving-remember': '' });
  t.equal(WebLeaving.onPress(f.env, null, press(link(out))), true,
          'H17. with the switch off a kept origin asks again');
  t.check(!f.byId[ID + '-remember'],
          'H18. and the dialog draws no box');
  // A sign-out forgets it.
  WebLeaving.forget({ sessionStorage: storage });
  t.equal(Object.keys(storage.items).length, 0,
          'H19. forget() removes every kept entry');
  f = rememberingEnv('urn:uuid:alice', storage);
  t.equal(WebLeaving.onPress(f.env, null, press(link(out))), true,
          'H20. so after a sign-out the link asks again');
  // The bound.
  const many = fakeStorage(false);
  for (let i = 0; i <= WebLeaving.REMEMBER_CAP; i++) {
    const g = rememberingEnv('urn:uuid:alice', many);
    WebLeaving.remember(g.env, 'https://h' + i + '.example/');
  }
  const bounded = JSON.parse(many.items[WebLeaving.STORE_KEY]).o;
  t.check(bounded.length === WebLeaving.REMEMBER_CAP &&
          bounded.indexOf('https://h0.example') < 0 &&
          bounded[bounded.length - 1] ===
            'https://h' + WebLeaving.REMEMBER_CAP + '.example',
          'H21. at most ' + WebLeaving.REMEMBER_CAP + ' origins, the ' +
          'oldest dropped', String(bounded.length));
  // Storage that throws.
  f = rememberingEnv('urn:uuid:alice', fakeStorage(true));
  t.equal(WebLeaving.onPress(f.env, null, press(link(out))), true,
          'H22. storage that throws asks');
  f.byId[ID + '-remember'].checked = true;
  f.byId[ID + '-continue'].listeners.click();
  t.equal(f.went.length, 1,
          'H23. and a ticked Continue still goes there');
  // As source: the runtimes hand their subject in; a sign-out forgets.
  const read = function (file) {
    return fs.readFileSync(path.join(ROOT, file), 'utf8');
  };
  ['admin-ui/web_runtime.ts', 'portal/web_portal_runtime.ts',
   'report/web_report_pages.ts'].forEach(function (file) {
    t.check(/WebLeaving\.install\(this\.env, function \(\)[^{]*\{\s*return self\.t;\s*\}, function \(\): string \{[\s\S]{0,200}return self\.subject;/
      .test(read(file)), 'H24. ' + file + ' hands install() its subject');
  });
  t.check(/json && json\.ok\)\s*\{\s*WebLeaving\.forget\(this\.env\)/
    .test(read('logout/web_signout.ts')),
          'H25. a successful sign-out forgets what the tab kept');
  log.debug("Leaving checkRemember().");
}

async function run(t) {
  log.debug("Entering run().");
  await checkDecide(t);
  checkShell(t);
  checkPress(t);
  checkCatalogs(t);
  checkInstalled(t);
  checkSignInShell(t);
  checkMarked(t);
  checkRemember(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'leaving_notice',
  describe: 'a link that leaves this service asks first (ASVS 5.0.0 3.7.3)',
  run: run
};
