// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: form_choices.js
//
// ===========================================================================
// A CHOICE KEPT ACROSS A SIGN-IN GOES BACK ONLY INTO THE FORM IT WAS MADE IN.
//
// Two rows of one page have forms with the same address and the same box, and
// differ in a hidden id. The person ticks the second one, the page leaves to
// sign in, and a second runtime on the same session storage is the page that
// comes back:
//
//   A  the same rows: the tick is on its own row
//   B  the list has moved: the tick is on its own row still
//   C  another row took the place: no tick anywhere, and the page says that a
//      value could not be put back, and not that the choices were
//   D  one field drawn otherwise is another form; so are two that are the
//      same, also where only one of them is left
//   E  no id and nothing typed is stored
// ===========================================================================

const fs = require('fs');
const nodeCrypto = require('crypto');
const path = require('path');
const ConsoleRuntime = require('../admin-ui/web_runtime');
const PortalRuntime = require('../portal/web_portal_runtime');
const ReportRuntime = require('../report/web_report_pages');
const messages = require('../common/web_messages');

const log = require('bunyan').createLogger({ name: 'form_choices',
  level: process.env.LOG_LEVEL || 'info' });

const ORIGIN = 'https://sts.example';

const SURFACES = [
  { what: 'the console', Runtime: ConsoleRuntime, page: '/admin/gnap',
    leave: 'leaveToSignIn' },
  { what: 'the portal', Runtime: PortalRuntime, page: '/portal/ciba',
    leave: 'leaveForStepUp' },
  { what: 'the reports application', Runtime: ReportRuntime,
    page: '/report/definitions', leave: 'leaveForStepUp' }
];

function translator() {
  log.debug('Entering translator().');
  const flat = {};
  ['browser', 'consoleRuntime'].forEach(function (name) {
    const words = JSON.parse(fs.readFileSync(path.join(__dirname, '..',
      'common', 'locales', name, 'en.json'), 'utf8'));
    Object.keys(words).forEach(function (key) {
      flat[name + '.' + key] = words[key];
    });
  });
  log.debug('Leaving translator().');
  return messages.WebTranslator.fromData({ catalogs: { en: flat } });
}

function field(name, type, value, drawn, checked) {
  log.debug('Entering field().');
  log.debug('Leaving field().');
  return { name: name, type: type, value: value, defaultValue: drawn,
    checked: !!checked, defaultChecked: false, disabled: false,
    getAttribute: function () {
      return null;
    } };
}

// One row's form. `more` is `{ ticked, note, typed }`.
function row(id, more) {
  log.debug('Entering row().');
  const is = Object.assign({ note: 'drawn' }, more);
  log.debug('Leaving row().');
  return { elements: [field('id', 'hidden', id, id),
    field('note', 'text', is.typed || is.note, is.note),
    field('again', 'checkbox', 'yes', 'yes', is.ticked)],
  getAttribute: function (name) {
    return name === 'action' ? '/act' : null;
  } };
}

// A surface's runtime on its page, with these forms.
function onPage(surface, held, forms) {
  log.debug('Entering onPage().');
  const said = [];
  const main = { insertAdjacentHTML: function (where, html) {
    said.push(html);
  }, querySelector: function () {
    return null;
  } };
  const rt = new surface.Runtime({
    crypto: nodeCrypto.webcrypto,
    now: function () {
      return 1000000;
    },
    sessionStorage: { getItem: function (k) {
      return k in held ? held[k] : null;
    }, setItem: function (k, v) {
      held[k] = String(v);
    }, removeItem: function (k) {
      delete held[k];
    } },
    location: { pathname: surface.page, search: '', hash: '', origin: ORIGIN,
      href: ORIGIN + surface.page },
    document: { querySelectorAll: function (css) {
      return css === 'form' ? forms : [];
    }, querySelector: function (css) {
      return css === '.main' ? main : null;
    }, getElementById: function (id) {
      return id === 'report' ? main : null;
    } }
  });
  rt.subject = 'sub-ann';
  rt.view = { page: { path: surface.page }, json: {}, query: {} };
  rt.t = translator();
  rt.beginSignIn = function () {
    return Promise.resolve();
  };
  log.debug('Leaving onPage().');
  return { rt: rt, said: function () {
    // Without the button that closes a message.
    return said.join('|').replace(/<button.*?<\/button>/g, '')
      .replace(/<[^>]*>/g, '').trim();
  }, ok: function () {
    return /class="ok"/.test(said.join('|'));
  } };
}

// Leaves the page holding `before`, comes back to `after`.
async function across(surface, before, after) {
  log.debug('Entering across(). ' + surface.what);
  const held = {};
  await onPage(surface, held, before).rt[surface.leave]('write', '');
  const kept = JSON.stringify(held);
  const back = onPage(surface, held, after);
  await back.rt.restorePageState();
  log.debug('Leaving across().');
  return { kept: kept, said: back.said(), ok: back.ok(),
    ticks: after.map(function (form) {
      return form.elements[2].checked ? 'on' : 'off';
    }).join() };
}

async function checkSurface(t, surface) {
  log.debug('Entering checkSurface(). ' + surface.what);
  const before = function () {
    return [row('one'), row('two', { ticked: true, typed: 'typed words' })];
  };
  // All that the page says where nothing was put back.
  const lost = /^1 value could not be put back[^.]*\.$/;
  const same = await across(surface, before(), [row('one'), row('two')]);
  t.check(same.ticks === 'off,on' && /nothing was sent/.test(same.said) &&
          !/could not/.test(same.said) && same.ok,
          'A. ' + surface.what + ': the tick is back on its own row',
          JSON.stringify(same));
  t.check(!/typed words|"one"|"two"|drawn/.test(same.kept),
          'E. ' + surface.what + ': no id and nothing typed is stored',
          same.kept);
  const moved = await across(surface, before(), [row('two'), row('three')]);
  t.check(moved.ticks === 'on,off' && !/could not/.test(moved.said),
          'B. ' + surface.what + ': also where the list has moved',
          JSON.stringify(moved));
  const gone = await across(surface, before(), [row('one'), row('three')]);
  t.check(gone.ticks === 'off,off' && lost.test(gone.said) && !gone.ok,
          'C. ' + surface.what + ': it is on no row that took its place, ' +
          'and the page says so', JSON.stringify(gone));
  const other = await across(surface, before(),
                             [row('one'), row('two', { note: 'other' })]);
  t.check(other.ticks === 'off,off' && lost.test(other.said),
          'D. ' + surface.what + ': nor on a form with another field',
          JSON.stringify(other));
  const pair = await across(surface, before(), [row('two'), row('two')]);
  t.check(pair.ticks === 'off,off' && lost.test(pair.said),
          'D. ' + surface.what + ': nor on either of two that are the same',
          JSON.stringify(pair));
  const left = await across(surface,
    [row('two'), row('two', { ticked: true })], [row('two')]);
  t.check(left.ticks === 'off' && lost.test(left.said),
          'D. ' + surface.what + ': nor on the one of them that is left',
          JSON.stringify(left));
  const some = await across(surface,
    [row('one', { ticked: true }), row('two', { ticked: true })],
    [row('one'), row('three')]);
  t.check(some.ticks === 'on,off' && !some.ok &&
          /were put back|was put back/.test(some.said) &&
          /1 value could not be put back/.test(some.said),
          'F. ' + surface.what + ': one back and one not is said as that',
          JSON.stringify(some));
  log.debug('Leaving checkSurface().');
}

async function run(t) {
  log.debug('Entering run().');
  for (const surface of SURFACES) {
    await checkSurface(t, surface);
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'form_choices',
  describe: 'A choice kept across a sign-in goes back only into the form it ' +
            'was made in',
  run: run
};
