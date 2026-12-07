// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';
//
// File: tests/portal_phone_layout.js
//
// ---------------------------------------------------------------------------
// THE SMARTPHONE LAYOUT OF THE PORTAL AND THE CARD SURFACES (#2466). The
// layout is chosen by the screen's width in the stylesheet, so what can be
// held in process is the markup, the menu button's behaviour and where each
// rule sits. The geometry is what a browser measures, and was measured in
// headless Chrome at 390 and 1280 pixels on the branch.
//   1. The portal's frame draws the menu button inside the column, before
//      the column's card, closed, naming the card it controls — and the
//      column itself in full: every page the column lists is still a link
//      (nothing is lost on a phone).
//   2. A click on the button (or on its icon) opens the column and a second
//      closes it, `aria-expanded` following; a click anywhere else is not
//      the button's.
//   3. The runtime's click handler takes the button's click and does not
//      navigate.
//   4. THE DESKTOP IS UNTOUCHED: outside the phone query the stylesheet says
//      only that the button is not displayed, and every other rule naming
//      the button, the open column or the phone's padding is inside the
//      query; the card's phone rules are one block, inside its query, last
//      before the dark palette.
//   5. Every full portal catalog carries the button's words.
// ---------------------------------------------------------------------------
delete process.env.CONFIG_FILE;
const fs = require('fs');
const path = require('path');
const PortalShell = require('../portal/web_portal_shell');
const PortalRuntime = require('../portal/web_portal_runtime');
const kit = require('../portal/web_portal_kit');
const WebCardCss = require('../common/web_card_css');
const WebDarkPalette = require('../common/web_dark_palette');
const log = require('bunyan').createLogger({ name: 'portal_phone_layout',
  level: process.env.LOG_LEVEL || 'info' });
// A translator that answers each key as itself.
const T = {
  html: function (key) {
    return key;
  },
  text: function (key) {
    return key;
  },
  has: function () {
    return true;
  },
  locale: 'en', lang: 'en', dir: 'ltr'
};
const ME = { user: { username: 'phone-tester' }, locale: { offered: [] },
             version: { version: '0.0.0', buildInfo: '' } };
const PHONE = '@media (max-width:40rem){';

// A stand-in for an element: its classes, attributes and parent.
function fakeElement(classes, parent) {
  log.debug('Entering fakeElement().');
  const set = classes.slice();
  const attrs = {};
  const el = {
    parentElement: parent || null,
    classList: {
      contains: function (name) {
        return set.indexOf(name) >= 0;
      },
      add: function (name) {
        if (set.indexOf(name) < 0) {
          set.push(name);
        }
      },
      remove: function (name) {
        const at = set.indexOf(name);
        if (at >= 0) {
          set.splice(at, 1);
        }
      }
    },
    setAttribute: function (name, value) {
      attrs[name] = String(value);
    },
    getAttribute: function (name) {
      return name in attrs ? attrs[name] : null;
    },
    attrs: attrs
  };
  log.debug('Leaving fakeElement().');
  return el;
}

// The block a `@media` opened at `from` holds, without its braces.
function mediaBlock(css, from) {
  log.debug('Entering mediaBlock().');
  let depth = 0;
  for (let i = css.indexOf('{', from); i < css.length; i++) {
    if (css[i] === '{') {
      depth++;
    } else if (css[i] === '}') {
      depth--;
      if (depth === 0) {
        log.debug('Leaving mediaBlock().');
        return { inner: css.slice(css.indexOf('{', from) + 1, i),
                 end: i + 1 };
      }
    }
  }
  log.debug('Leaving mediaBlock().');
  return null;
}

// The stylesheet with every phone block taken out.
function withoutPhone(css) {
  log.debug('Entering withoutPhone().');
  let out = css;
  let at = out.indexOf(PHONE);
  while (at >= 0) {
    const block = mediaBlock(out, at);
    out = out.slice(0, at) + out.slice(block.end);
    at = out.indexOf(PHONE);
  }
  log.debug('Leaving withoutPhone().');
  return out;
}

async function run(t) {
  log.debug('Entering run().');
  // 1. THE FRAME.
  const html = PortalShell.frame(ME, { active: kit.BASE, query: {},
    message: '', error: '', cards: '<div class="card"></div>', prefix: '',
    t: T, openSection: null });
  const side = html.indexOf('<div class="side">');
  const button = html.indexOf('<button type="button" class="navtoggle"');
  const card = html.indexOf('<div class="card" id="' +
    PortalShell.NAV_CARD_ID + '">');
  const nav = html.indexOf('<nav ');
  t.check(side > 0 && button > side && card > button && nav > card &&
          html.indexOf('aria-expanded="false"', button) > button &&
          html.indexOf('aria-controls="' + PortalShell.NAV_CARD_ID + '"',
                       button) > button &&
          html.indexOf('portal.shell.menu', button) > button,
          '1. the menu button is drawn closed in the column, before the ' +
          'card it controls', html.slice(side, nav + 40));
  const listed = PortalShell.visibleNav(null).reduce(function (all, s) {
    return all.concat(s.items.map(function (item) {
      return item.path;
    }));
  }, []);
  const missing = listed.filter(function (one) {
    return one !== kit.BASE && html.indexOf('href="' + one + '"') < 0;
  });
  t.check(listed.length > 10 && missing.length === 0,
          '1. every page the column lists is still a link in the frame',
          missing.join(', '));
  // 2. THE BUTTON.
  const sideEl = fakeElement(['side']);
  const buttonEl = fakeElement(['navtoggle'], sideEl);
  const icon = fakeElement(['navtoggleicon'], buttonEl);
  const opened = PortalShell.toggleMenu(buttonEl);
  const wasOpen = sideEl.classList.contains(PortalShell.NAV_OPEN) &&
    buttonEl.attrs['aria-expanded'] === 'true';
  const closed = PortalShell.toggleMenu(icon);
  t.check(opened && wasOpen && closed &&
          !sideEl.classList.contains(PortalShell.NAV_OPEN) &&
          buttonEl.attrs['aria-expanded'] === 'false',
          '2. a click opens the column and a second, on the icon, closes ' +
          'it, aria-expanded following');
  const link = fakeElement([], fakeElement(['card'], sideEl));
  t.check(!PortalShell.toggleMenu(link) && !PortalShell.toggleMenu(null) &&
          !sideEl.classList.contains(PortalShell.NAV_OPEN),
          '2. a click anywhere else is not the button\'s');
  // 3. THE RUNTIME.
  const rt = new PortalRuntime({
    location: { pathname: kit.BASE, search: '', hash: '',
                origin: 'https://x', href: 'https://x/portal' },
    document: { body: {}, querySelectorAll: function () {
      return [];
    }, querySelector: function () {
      return null;
    }, getElementById: function () {
      return null;
    } }
  });
  let went = null;
  rt.go = function (to) {
    went = to;
  };
  let prevented = false;
  const side2 = fakeElement(['side']);
  rt.onClick({ button: 0, target: fakeElement(['navtoggle'], side2),
               defaultPrevented: false, preventDefault: function () {
                 prevented = true;
               } });
  t.check(prevented && went === null &&
          side2.classList.contains(PortalShell.NAV_OPEN),
          '3. the runtime takes the button\'s click and goes nowhere');
  // 4. THE DESKTOP IS UNTOUCHED.
  const style = kit.STYLE;
  const desktop = withoutPhone(style);
  t.check(style.indexOf(PHONE) > 0 &&
          desktop.indexOf('.navtoggle{display:none}') >= 0 &&
          desktop.replace('.navtoggle{display:none}', '')
            .search(/navtoggle|navopen/) < 0,
          '4. outside the phone query the portal\'s stylesheet only hides ' +
          'the button');
  // The block that holds the menu's rules: the stylesheet has an older
  // phone block of its own (the one-line cells' widths), first.
  let phone = '';
  for (let at = style.indexOf(PHONE); at >= 0;
       at = style.indexOf(PHONE, at + 1)) {
    const inner = mediaBlock(style, at).inner;
    if (inner.indexOf('.navtoggle{') >= 0) {
      phone = inner;
    }
  }
  t.check(/\.side>\.card\{display:none\}/.test(phone) &&
          /\.side\.navopen>\.card\{display:block/.test(phone) &&
          /\.navtoggle\{display:flex/.test(phone),
          '4. inside it the column folds behind the button and opens with it',
          phone.slice(0, 200));
  const cardCss = WebCardCss.CARD_CSS;
  const phoneCss = WebCardCss.themed(WebCardCss.PHONE_CSS);
  t.check(WebCardCss.PHONE_CSS.indexOf(PHONE) === 0 &&
          mediaBlock(WebCardCss.PHONE_CSS, 0).end ===
            WebCardCss.PHONE_CSS.length &&
          cardCss.endsWith(phoneCss + WebDarkPalette.BLOCK) &&
          withoutPhone(cardCss).indexOf(PHONE) < 0,
          '4. the card\'s phone rules are one block inside the phone query, ' +
          'last before the dark palette');
  // 5. THE CATALOGS.
  const dir = path.join(__dirname, '..', 'common', 'locales', 'portal');
  const lacking = fs.readdirSync(dir).filter(function (name) {
    const json = JSON.parse(fs.readFileSync(path.join(dir, name), 'utf8'));
    return 'shell.signOut' in json &&
      !(json['shell.menu'] && json['shell.menuTitle']);
  });
  t.check(lacking.length === 0,
          '5. every full portal catalog carries the menu button\'s words',
          lacking.join(', '));
  log.debug('Leaving run().');
}

module.exports = {
  name: 'portal_phone_layout',
  describe: 'the portal and the card surfaces on a smartphone (#2466): the ' +
            'portal menu folded behind a button, every page still listed, ' +
            'and every phone rule inside the width query',
  run: run
};
