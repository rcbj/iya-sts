// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
// File: algorithm_pickers.js
// ===========================================================================
// EVERY LIST OF ALGORITHMS IS PICKED, NEVER TYPED (2026-12-08).
//
// rcbj: "I don't want people to have to know the algorithm identifiers to be
// able to configure iya-sts." The settings pages already had the control —
// `webauthn.algorithms`' box and order number per value (2026-10-01,
// `SettingsForms.orderedChoiceControl()`) — but a list row drew it only when
// it was marked `ordered`, and `keys.signingAlgorithms` (the realm's token
// signing algorithms), `federation.jwtAlgorithms`,
// `tls.certificateAlgorithms`, `tls.signatureAlgorithms`,
// `keys.encryptionKemAlgs` and `oid4vp.responseEncryptionKeyAlgs` were not:
// each was a comma-separated text box. Directory → Policies drew every
// policy list (the passkey policy's registration and attestation algorithms
// among them) as a text box too. So:
//
//   A. every closed list of algorithms in config.js is an ordered row;
//   B. each is drawn as the picker on the page its group is homed on, with
//      no text box of its name;
//   C. `tls.signatureAlgorithms`, OpenSSL's colon list, is split on colons,
//      its marker says so and is disabled with its boxes (the row is
//      restart-only), and the fold joins it with colons;
//   D. a save of `keys.signingAlgorithms` through the picker stores the
//      ticked values in the order numbered;
//   E. Directory → Policies draws every passkey policy list as boxes and
//      order numbers, with the row's empty word on the marker;
//   F. the console runtime folds a picked policy list into the one value
//      the save takes, in order, and nothing ticked into the empty word.
// ===========================================================================

delete process.env.CONFIG_FILE;

const path = require('path');
const config = require('../common/config');
const admin = require('../admin-ui/admin');
const adminViews = require('../admin-core/admin_views');
const AdminActions = require('../admin-core/admin_actions').AdminActions;
const errorCodes = require('../common/error_codes');
const consolePage = require('./tools/console_page')
  .consolePage(path.join(__dirname, '..'));
const WebForms = require('../admin-ui/web_forms');
const adminApi = require('../mgmt-api/admin_api');
const SettingsForms = require('../admin-ui/web_settings');
const PoliciesPage = require('../admin-ui/web_policies');
const kit = require('../admin-ui/web_kit');
const ConsoleRuntime = require('../admin-ui/web_runtime');

// The Signing keys page needs the crypto reporter `crypto_metadata` fills
// (at 20a in a running service); `setting_homes_drawn.js` does the same.
require('../admin-ui/crypto_metadata');

const log = require('bunyan').createLogger({
  name: 'algorithm_pickers',
  level: process.env.LOG_LEVEL || 'info' });

// A row is a list of algorithms by its name.
const ALGORITHM_KEY = /alg|algorithm|cryptosuite|ciphersuite/i;

// The rows this change made pickers, each named so a regression says which.
const MADE_PICKERS = ['keys.signingAlgorithms', 'federation.jwtAlgorithms',
                      'tls.certificateAlgorithms', 'tls.signatureAlgorithms',
                      'keys.encryptionKemAlgs',
                      'oid4vp.responseEncryptionKeyAlgs'];

function rowOf(key) {
  log.debug("Entering rowOf(). " + key);
  const row = config.SETTINGS.filter(function (one) {
    return one.key === key;
  })[0] || null;
  log.debug("Leaving rowOf().");
  return row;
}

// The closed lists of algorithms: a list row with a closed set, named for
// algorithms.
function algorithmLists() {
  log.debug("Entering algorithmLists().");
  const rows = config.SETTINGS.filter(function (row) {
    return (row.type === 'csv' || row.type === 'string') &&
      Array.isArray(row.csvValues) && ALGORITHM_KEY.test(row.key);
  });
  log.debug("Leaving algorithmLists(). " + rows.length);
  return rows;
}

// group → the pages SETTING_HOMES draws it on.
function pagesOf(group) {
  log.debug("Entering pagesOf().");
  const home = admin.settingHomes().filter(function (row) {
    return row.group === group;
  })[0];
  log.debug("Leaving pagesOf().");
  return home ? home.pages : [];
}

async function post(fields) {
  log.debug("Entering post().");
  const operation = WebForms.resolve(
    WebForms.table(adminApi.operationSummaries()), '/admin/config',
    fields.action);
  const answer = await consolePage.act(operation, fields);
  log.debug("Leaving post(). " + answer.status);
  return { status: answer.status,
           body: answer.text || JSON.stringify(answer.json || {}) };
}

async function runBody(t) {
  log.debug("Entering runBody().");

  t.log.info('=== A. every closed list of algorithms is ordered ===');
  const lists = algorithmLists();
  const unordered = lists.filter(function (row) {
    return !row.ordered;
  }).map(function (row) { return row.key; });
  t.check(lists.length >= 20 && unordered.length === 0,
          'A1. every closed list of algorithms in config.js is an ordered ' +
          'row (' + lists.length + ')', unordered.join(', '));
  const missing = MADE_PICKERS.filter(function (key) {
    const row = rowOf(key);
    return !row || !row.ordered || !Array.isArray(row.csvValues);
  });
  t.check(missing.length === 0,
          'A2. the six rows that were text boxes are ordered, closed lists',
          missing.join(', '));

  t.log.info('=== B. each is drawn as the picker on its home page ===');
  const drawn = {};
  const problems = [];
  for (const row of lists) {
    const pages = pagesOf(row.group);
    if (!pages.length) {
      problems.push(row.key + ': group ' + row.group + ' has no home');
      continue;
    }
    const page = pages[0];
    if (drawn[page] === undefined) {
      try {
        const answer = await consolePage.draw(page, {});
        drawn[page] = answer.status === 200 ? answer.html : '';
      } catch (e) {
        log.debug("Caught in runBody(): " + ((e && e.message) || e));
        drawn[page] = '';
      }
    }
    const html = drawn[page];
    if (!html) {
      problems.push(row.key + ': ' + page + ' was not drawn');
    } else if (html.indexOf('name="' + row.key + '.ordered"') < 0) {
      problems.push(row.key + ': no picker on ' + page);
    } else if (html.indexOf('name="' + row.key + '"') >= 0) {
      problems.push(row.key + ': a text box as well on ' + page);
    }
  }
  t.check(problems.length === 0,
          'B1. every closed list of algorithms is drawn as boxes and order ' +
          'numbers on its home page, and never as a text box',
          problems.join('; '));

  t.log.info('=== C. tls.signatureAlgorithms is a colon list ===');
  const sigalgs = config.describe(rowOf('tls.signatureAlgorithms'));
  const text = String(config.value('tls.signatureAlgorithms') || '');
  const control = SettingsForms.orderedChoiceControl(
    Object.assign({}, sigalgs, { text: text, editable: false }),
    'cfg-tls-signatureAlgorithms');
  const firstTwo = text.split(':').slice(0, 2);
  const at = function (value) {
    return control.indexOf('name="tls.signatureAlgorithms.pick.' + value +
                           '"');
  };
  t.check(firstTwo.length === 2 && at(firstTwo[0]) > 0 &&
          at(firstTwo[1]) > at(firstTwo[0]) &&
          /name="tls\.signatureAlgorithms\.pick\.[^"]+" value="1"[^>]* checked/
            .test(control),
          'C1. the picker splits the configured value on colons, ticked and ' +
          'in its order', firstTwo.join(' then '));
  t.check(/name="tls\.signatureAlgorithms\.ordered" value=":" disabled/
            .test(control),
          'C2. its marker says colon, and is disabled with the boxes of a ' +
          'restart-only row, so a Save of the section is not refused for it');
  const actions = { deps: { log: log, errorCodes: errorCodes } };
  const colonBody = { 'tls.signatureAlgorithms.ordered': ':',
                      'tls.signatureAlgorithms.pick.ed25519': '1',
                      'tls.signatureAlgorithms.rank.ed25519': '2',
                      'tls.signatureAlgorithms.pick.mldsa65': '1',
                      'tls.signatureAlgorithms.rank.mldsa65': '1' };
  const colonRefused = AdminActions.prototype.foldOrderedChoices.call(
    actions, colonBody);
  t.check(colonRefused === null &&
          colonBody['tls.signatureAlgorithms'] === 'mldsa65:ed25519' &&
          Object.keys(colonBody).length === 1,
          'C3. the fold joins a colon list with colons, in the order ' +
          'numbered', JSON.stringify(colonBody));
  const commaBody = { 'keys.signingAlgorithms.ordered': '1',
                      'keys.signingAlgorithms.pick.RS256': '1',
                      'keys.signingAlgorithms.rank.RS256': '2',
                      'keys.signingAlgorithms.pick.ES256': '1',
                      'keys.signingAlgorithms.rank.ES256': '1' };
  AdminActions.prototype.foldOrderedChoices.call(actions, commaBody);
  t.check(commaBody['keys.signingAlgorithms'] === 'ES256,RS256',
          'C4. every other ordered row is still joined with commas',
          JSON.stringify(commaBody));

  t.log.info('=== D. a save through the picker stores the order ===');
  const KEY = 'keys.signingAlgorithms';
  try {
    const fields = { action: 'set-many', from: '/admin/keys' };
    fields[KEY + '.ordered'] = '1';
    fields[KEY + '.pick.RS256'] = '1';
    fields[KEY + '.rank.RS256'] = '2';
    fields[KEY + '.pick.ES384'] = '1';
    fields[KEY + '.rank.ES384'] = '1';
    fields[KEY + '.rank.PS256'] = '3';
    const saved = await post(fields);
    t.check(saved.status < 300 &&
            String(config.value(KEY)) === 'ES384,RS256',
            'D1. ticking ES384 (1) and RS256 (2) stores ES384,RS256, and an ' +
            'unticked number is ignored',
            saved.status + ' ' + String(config.value(KEY)) + ' ' +
            saved.body.slice(0, 200));
  } finally {
    config.clearOverride(KEY);
  }

  t.log.info('=== E. Directory → Policies draws the passkey lists ===');
  const view = adminViews.policiesView({});
  const html = PoliciesPage.body(kit.context(), view);
  const lists2 = ['registrationAlgorithms', 'attestationAlgorithms',
                  'passkeyHints', 'securityKeyHints', 'signInHints'];
  const undrawn = lists2.filter(function (key) {
    return html.indexOf('name="' + key + '.chosen"') < 0 ||
           html.indexOf('name="' + key + '.choose.') < 0 ||
           html.indexOf('name="' + key + '.order.') < 0 ||
           new RegExp('<input type="text"[^>]* name="' + key + '"')
             .test(html);
  });
  t.check(undrawn.length === 0,
          'E1. every passkey policy list is boxes and order numbers, with ' +
          'no text box', undrawn.join(', '));
  t.check(/name="registrationAlgorithms\.chosen" value="realm"/.test(html) &&
          /name="passkeyHints\.chosen" value="none"/.test(html),
          'E2. the marker carries the row\'s empty word: realm for the ' +
          'registration algorithms, none for the rest');
  const field = { key: 'attestationAlgorithms', value: 'RS256,ES256',
                  values: ['ES256', 'RS256', 'EdDSA'], empty: '' };
  const one = PoliciesPage.chosenListControl(field, 'pp-x', '',
                                             kit.context().t);
  const pos = function (value) {
    return one.indexOf('name="attestationAlgorithms.choose.' + value + '"');
  };
  t.check(pos('RS256') > 0 && pos('ES256') > pos('RS256') &&
          pos('EdDSA') > pos('ES256') &&
          /choose\.RS256" value="1" id="pp-x" checked/.test(one) &&
          !/choose\.EdDSA" value="1" checked/.test(one),
          'E3. the chosen values are drawn first, ticked, in their order, ' +
          'then the rest unticked');
  const off = PoliciesPage.chosenListControl(field, 'pp-y', ' disabled',
                                             kit.context().t);
  t.check(/name="attestationAlgorithms\.chosen" value="none" disabled/
            .test(off),
          'E4. a disabled list disables its marker too, so it posts nothing');

  t.log.info('=== F. the runtime folds a picked policy list ===');
  const fields = ConsoleRuntime.foldChosenLists({
    action: 'save-passkey-policy',
    'registrationAlgorithms.chosen': 'realm',
    'registrationAlgorithms.choose.ES256': '1',
    'registrationAlgorithms.order.ES256': '2',
    'registrationAlgorithms.choose.ML-DSA-65': '1',
    'registrationAlgorithms.order.ML-DSA-65': '1',
    'registrationAlgorithms.order.RS256': '3',
    'passkeyHints.chosen': 'none',
    'passkeyHints.order.hybrid': '1'
  });
  t.check(fields.registrationAlgorithms === 'ML-DSA-65,ES256' &&
          fields.passkeyHints === 'none' &&
          Object.keys(fields).sort().join(',') ===
            'action,passkeyHints,registrationAlgorithms',
          'F1. ticked values are folded in the order numbered, nothing ' +
          'ticked is the empty word, and no picker field is left',
          JSON.stringify(fields));
  log.debug("Leaving runBody().");
}

module.exports = {
  name: 'algorithm_pickers',
  describe: 'every list of algorithms — settings and policy fields — is ' +
            'boxes and order numbers, never a typed list of identifiers',
  run: runBody
};
