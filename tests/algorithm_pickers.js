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
//
// AND EVERY LIST OF ENCRYPTION ALGORITHMS TOO (#2546, 2026-12-08). rcbj: "There
// are several places where encryption algorithms are set by adding a comma
// separated list of algorithm identifiers." This file found a list of
// algorithms BY ITS NAME, and `krb5.enctypes` and the two OpenID4VCI
// `…EncryptionEncValues` rows are named for what they encrypt with, not for
// "algorithms" — so they stayed text boxes, and nothing here said so. Now:
//
//   A. a row is a list of algorithms by its name (enctypes, enc values,
//      ciphers and KEMs too) OR by its values (a JOSE, COSE, TLS or ML-KEM
//      identifier among them); A3 names the three rows #2546 made pickers;
//      A4 holds every list of algorithms that is NOT closed to the ones
//      argued open — OpenSSL's cipher string and its group tuples, whose
//      grammar (`HIGH:!aNULL`, `X25519:P-256 / X448`) no box can draw;
//   G. `krb5.enctypes` draws each RFC 3961 number with its name, so nobody
//      has to know that 20 is aes256-cts-hmac-sha384-192;
//   D2. a save of an OpenID4VCI content encryption list through the picker
//      stores the order numbered;
//   H. every algorithm an application or a federation relationship names
//      (`oauth*EncryptedResponseAlg`/`Enc`, `saml2KeyTransportAlgorithm`,
//      `fedContentEncryptionAlgorithm`, …) is ONE value from a closed set,
//      drawn as a choice and never as a text box.
//
// AND THE TWO OPENSSL STRINGS TOO (#2546, 2026-12-09). rcbj: "convert
// tls.ciphers and tls.groups to pickers too" — the two rows A4 had argued
// open. They are closed, ordered `string` rows now, and still accept every
// value they took (the console draws the list; nothing refuses a value
// outside it). So A4 holds that no list of algorithms is open at all, and:
//
//   I. every cipher and group the pickers offer builds a TLS context on
//      this node's OpenSSL; the defaults are drawn ticked in their order;
//      what the boxes cannot show (a keyword, an exclusion, the tuples of
//      a group list) is drawn as set beside them; such a value is still
//      accepted; and every row of the two is restart-only, so the console
//      never posts it and a Save cannot fold the tuples or the keywords
//      away.
//
// AND NOTHING TICKED IS A VALUE WHERE EMPTY IS ONE (2026-12-09). The pickers
// refused an empty list everywhere (STS-ADMIN-0840), so on a default install
// no setting of Key material could be saved; and each picker's handler took
// the FORM'S first note, so a section of two showed the wrong one and
// `submit()` sent nothing without a word. So:
//
//   J. every ordered row whose default is empty takes nothing ticked as the
//      empty value, on the page and in the fold; a row whose default is a
//      list still refuses it; a Key material Save with both lists unticked
//      is taken; and, in a document built from the markup drawn, two
//      pickers in one form each show and hide only their own note, a Save
//      held by both is released only when both are satisfied, and a stopped
//      submit announces the note and focuses its picker.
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
const HttpStatus = require('../common/http_status');
const WebForms = require('../admin-ui/web_forms');
const adminApi = require('../mgmt-api/admin_api');
const SettingsForms = require('../admin-ui/web_settings');
const PoliciesPage = require('../admin-ui/web_policies');
const kit = require('../admin-ui/web_kit');
const ConsoleRuntime = require('../admin-ui/web_runtime');
const applications = require('../common/applications');
const federation = require('../federation/federation');

// The Signing keys page needs the crypto reporter `crypto_metadata` fills
// (at 20a in a running service); `setting_homes_drawn.js` does the same.
require('../admin-ui/crypto_metadata');

const log = require('bunyan').createLogger({
  name: 'algorithm_pickers',
  level: process.env.LOG_LEVEL || 'info' });

// A row is a list of algorithms by its name. `enctype`, `encvalues`,
// `cipher` and `kem` since #2546: the encryption lists are named for what
// they encrypt with.
const ALGORITHM_KEY =
  /alg|algorithm|cryptosuite|ciphersuite|cipher|enctype|encvalues|kem/i;

// …or by its values (#2546): a closed set holding a JOSE, COSE, TLS,
// post-quantum or XML Encryption identifier is a list of algorithms
// whatever its row is called.
const ALGORITHM_VALUE = new RegExp('^(A(128|192|256)(GCM|KW|GCMKW|CBC-HS' +
  '(256|384|512))|RSA-OAEP(-256)?|ECDH-ES(\\+A(128|192|256)KW)?|' +
  'HPKE-|ML-KEM|ML-DSA|mldsa|ml-dsa|[RPE]S(256|384|512|256K)$|EdDSA$|' +
  'Ed25519$|Ed448$|TLS_|ssh-|ecdsa-|rsa-|http://www\\.w3\\.org/|' +
  'X25519MLKEM|MLKEM|ECDHE-)');

// THE TWO OPENSSL STRINGS (#2546, 2026-12-09) and every listener's copy
// (`listenerMain.ciphers`). Until then they were the lists of algorithms
// that stayed typed; `groups` is not named for algorithms, so this finds
// them by key as well as A finds them by their values.
const OPENSSL_STRINGS = /^(tls|listener[A-Z]\w*)\.(ciphers|groups)$/;

// An application's or a relationship's attribute that names ONE algorithm.
const ALGORITHM_ATTRIBUTE = /(Alg|Enc|Algorithm|KeyType)$/;

// The rows this change made pickers, each named so a regression says which.
const MADE_PICKERS = ['keys.signingAlgorithms', 'federation.jwtAlgorithms',
                      'tls.certificateAlgorithms', 'tls.signatureAlgorithms',
                      'keys.encryptionKemAlgs',
                      'oid4vp.responseEncryptionKeyAlgs'];

// The encryption lists #2546 made pickers.
const MADE_PICKERS_2546 = ['oid4vci.requestEncryptionEncValues',
                           'oid4vci.responseEncryptionEncValues',
                           'krb5.enctypes'];

function rowOf(key) {
  log.debug("Entering rowOf(). " + key);
  const row = config.SETTINGS.filter(function (one) {
    return one.key === key;
  })[0] || null;
  log.debug("Leaving rowOf().");
  return row;
}

// Whether a row's closed set holds an algorithm's identifier (#2546).
function holdsAlgorithms(row) {
  log.debug("Entering holdsAlgorithms().");
  const found = Array.isArray(row.csvValues) &&
    row.csvValues.some(function (value) {
      return ALGORITHM_VALUE.test(String(value));
    });
  log.debug("Leaving holdsAlgorithms(). " + found);
  return found;
}

// The closed lists of algorithms: a list row with a closed set, named for
// algorithms or holding them.
function algorithmLists() {
  log.debug("Entering algorithmLists().");
  const rows = config.SETTINGS.filter(function (row) {
    return (row.type === 'csv' || row.type === 'string') &&
      Array.isArray(row.csvValues) &&
      (ALGORITHM_KEY.test(row.key) || holdsAlgorithms(row));
  });
  log.debug("Leaving algorithmLists(). " + rows.length);
  return rows;
}

// The OPEN lists named for algorithms: a list row with no closed set, which
// the settings page can only draw as a text box (#2546).
function openAlgorithmLists() {
  log.debug("Entering openAlgorithmLists().");
  const rows = config.SETTINGS.filter(function (row) {
    return (row.type === 'csv' || row.type === 'string') &&
      !Array.isArray(row.csvValues) &&
      (ALGORITHM_KEY.test(row.key) || OPENSSL_STRINGS.test(row.key));
  });
  log.debug("Leaving openAlgorithmLists(). " + rows.length);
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
  const listed = lists.map(function (row) { return row.key; });
  const missed = MADE_PICKERS_2546.filter(function (key) {
    const row = rowOf(key);
    return !row || !row.ordered || listed.indexOf(key) < 0;
  });
  t.check(missed.length === 0,
          'A3. the three encryption lists that were text boxes ' +
          '(krb5.enctypes and the OpenID4VCI enc values) are ordered, and ' +
          'the widened rule finds them', missed.join(', '));
  const open = openAlgorithmLists().map(function (row) {
    return row.key;
  });
  const strings = config.SETTINGS.filter(function (row) {
    return OPENSSL_STRINGS.test(row.key);
  });
  const notPicked = strings.filter(function (row) {
    return !row.ordered || !Array.isArray(row.csvValues) ||
      listed.indexOf(row.key) < 0;
  }).map(function (row) { return row.key; });
  t.check(open.length === 0 && strings.length >= 13 &&
          notPicked.length === 0,
          'A4. no list of algorithms is open (a text box) — tls.ciphers, ' +
          'tls.groups and every listener\'s copy (' + strings.length +
          ') are ordered too, and A finds them',
          open.concat(notPicked).join(', '));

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
        drawn[page] = answer.status === HttpStatus.OK ? answer.html : '';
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
    t.check(saved.status < HttpStatus.MULTIPLE_CHOICES &&
            String(config.value(KEY)) === 'ES384,RS256',
            'D1. ticking ES384 (1) and RS256 (2) stores ES384,RS256, and an ' +
            'unticked number is ignored',
            saved.status + ' ' + String(config.value(KEY)) + ' ' +
            saved.body.slice(0, 200));
  } finally {
    config.clearOverride(KEY);
  }

  t.log.info('=== D2. a content encryption list saves in its order ===');
  const ENC = 'oid4vci.requestEncryptionEncValues';
  try {
    const home = pagesOf(rowOf(ENC).group)[0];
    const fields = { action: 'set-many', from: home };
    fields[ENC + '.ordered'] = '1';
    fields[ENC + '.pick.A128GCM'] = '1';
    fields[ENC + '.rank.A128GCM'] = '2';
    fields[ENC + '.pick.A256GCM'] = '1';
    fields[ENC + '.rank.A256GCM'] = '1';
    const saved = await post(fields);
    t.check(saved.status < HttpStatus.MULTIPLE_CHOICES &&
            String(config.value(ENC)) === 'A256GCM,A128GCM',
            'D2. ticking A256GCM (1) and A128GCM (2) on ' + home +
            ' stores A256GCM,A128GCM',
            saved.status + ' ' + String(config.value(ENC)) + ' ' +
            saved.body.slice(0, 200));
  } finally {
    config.clearOverride(ENC);
  }

  t.log.info('=== G. an enctype is drawn with its name ===');
  const enctypes = config.describe(rowOf('krb5.enctypes'));
  const krb = SettingsForms.orderedChoiceControl(
    Object.assign({}, enctypes, { text: '20,19', editable: true }),
    'cfg-krb5-enctypes');
  const NAMES = { 17: 'aes128-cts-hmac-sha1-96',
                  18: 'aes256-cts-hmac-sha1-96',
                  19: 'aes128-cts-hmac-sha256-128',
                  20: 'aes256-cts-hmac-sha384-192', 23: 'rc4-hmac' };
  const unnamed = Object.keys(NAMES).filter(function (n) {
    return !new RegExp('<code>' + n + '</code></td><td class="sub">' +
                       NAMES[n]).test(krb);
  });
  t.check(unnamed.length === 0 &&
          krb.indexOf('name="krb5.enctypes.pick.20"') <
            krb.indexOf('name="krb5.enctypes.pick.19"') &&
          krb.indexOf('name="krb5.enctypes.pick.19"') <
            krb.indexOf('name="krb5.enctypes.pick.18"'),
          'G1. every RFC 3961 number is drawn beside its name, the ' +
          'configured ones first in their order', unnamed.join(', '));

  t.log.info('=== H. an application or a relationship picks ONE ===');
  const loose = [];
  const fieldsSeen = applications.applicationFields().filter(function (row) {
    return ALGORITHM_ATTRIBUTE.test(row.attribute);
  });
  fieldsSeen.forEach(function (row) {
    const typed = adminViews.typedField(row);
    if (typed.type !== 'enum' || !(typed.choices || []).length) {
      loose.push(row.attribute + ' (' + typed.type + ')');
    }
  });
  t.check(fieldsSeen.length >= 15 && loose.length === 0,
          'H1. every algorithm an application names (' + fieldsSeen.length +
          ') is drawn as a choice from a closed set, never a text box',
          loose.join(', '));
  const fedSeen = federation.editableFields('set').filter(function (row) {
    return ALGORITHM_ATTRIBUTE.test(row.name);
  });
  const fedLoose = fedSeen.filter(function (row) {
    return !Array.isArray(row.enum) || !row.enum.length;
  }).map(function (row) { return row.name; });
  t.check(fedSeen.length >= 6 && fedLoose.length === 0,
          'H2. every algorithm a federation relationship names (' +
          fedSeen.length + ') is a select from a closed set',
          fedLoose.join(', '));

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

  opensslStrings(t);
  await emptyLists(t);
  twoPickersInOneForm(t);
  log.debug("Leaving runBody().");
}

// J. NOTHING TICKED, WHERE EMPTY IS A VALUE (2026-12-09). The pickers took
// `webauthn.algorithms`' refusal of an empty list (STS-ADMIN-0840) over to
// every row, and `keys.signingAlgorithms` and `keys.encryptionKemAlgs` are
// empty on a default install: no setting of Key material could be saved.
// The rule is `SettingsForms.emptyAllowed()` — the row's default, or its
// value now, is empty — asked by the page and by the server's fold alike.
async function emptyLists(t) {
  log.debug("Entering emptyLists().");
  t.log.info('=== J. nothing ticked is saved empty where empty is legal ===');
  const EMPTY_LEGAL = config.SETTINGS.filter(function (row) {
    return row.ordered && String(row.dflt === undefined ? 'x'
                                                        : row.dflt) === '';
  }).map(function (row) { return row.key; });
  t.check(EMPTY_LEGAL.indexOf('keys.signingAlgorithms') >= 0 &&
          EMPTY_LEGAL.indexOf('keys.encryptionKemAlgs') >= 0 &&
          EMPTY_LEGAL.every(function (key) {
            return SettingsForms.emptyAllowed(config.describe(rowOf(key)));
          }),
          'J1. every ordered row whose default is empty (' +
          EMPTY_LEGAL.length + ') takes an empty list', EMPTY_LEGAL.join(', '));
  const REFUSING = ['webauthn.algorithms', 'federation.jwtAlgorithms',
                    'tls.tls13CipherSuites', 'openpgp.algorithms'];
  const lax = REFUSING.filter(function (key) {
    return SettingsForms.emptyAllowed(config.describe(rowOf(key)));
  });
  t.check(lax.length === 0,
          'J2. a row whose default is a list, holding one now, still ' +
          'refuses nothing ticked', lax.join(', '));

  const actions = { deps: { log: log, errorCodes: errorCodes,
                            config: config } };
  const body = { action: 'set-many',
                 'keys.signingAlgorithms.ordered': '1',
                 'keys.signingAlgorithms.rank.RS256': '1',
                 'keys.encryptionKemAlgs.ordered': '1' };
  const refused = AdminActions.prototype.foldOrderedChoices.call(actions,
                                                                 body);
  t.check(refused === null && body['keys.signingAlgorithms'] === '' &&
          body['keys.encryptionKemAlgs'] === '' &&
          Object.keys(body).length === 3,
          'J3. the fold turns nothing ticked into the empty value for both ' +
          'Key material lists, with no STS-ADMIN-0840',
          JSON.stringify(refused || body));
  const webauthn = { 'webauthn.algorithms.ordered': '1' };
  const still = AdminActions.prototype.foldOrderedChoices.call(actions,
                                                               webauthn);
  t.check(!!still && errorCodes.codeOf(still) === 'STS-ADMIN-0840' &&
          webauthn['webauthn.algorithms'] === undefined,
          'J4. webauthn.algorithms with nothing ticked is still refused ' +
          '(STS-ADMIN-0840)', JSON.stringify(still));

  const home = pagesOf(rowOf('keys.signingAlgorithms').group)[0];
  const page = await consolePage.draw(home, {});
  const html = page.status === HttpStatus.OK ? page.html : '';
  t.check(/data-ordered-empty="keys\.signingAlgorithms"(?! hidden)/
            .test(html) &&
          /data-ordered-empty="keys\.encryptionKemAlgs"(?! hidden)/
            .test(html) &&
          !/data-ordered-none="keys\.(signingAlgorithms|encryptionKemAlgs)"/
            .test(html),
          'J5. ' + home + ' draws each empty Key material list\'s note ' +
          'saying it is saved empty, and no "choose at least one"',
          page.status + '');

  // A SAVE OF THE WHOLE SECTION, nothing ticked in either list, beside a
  // setting of its own: what was impossible on a default install.
  const ROTATE = 'keys.encryptionKeyRotationIntervalDays';
  try {
    const fields = { action: 'set-many', from: home };
    fields['keys.signingAlgorithms.ordered'] = '1';
    fields['keys.encryptionKemAlgs.ordered'] = '1';
    fields[ROTATE] = '90';
    const saved = await post(fields);
    t.check(saved.status < HttpStatus.MULTIPLE_CHOICES && Number(config
      .value(ROTATE)) === 90 &&
            String(config.value('keys.signingAlgorithms')) === '' &&
            String(config.value('keys.encryptionKemAlgs')) === '' &&
            saved.body.indexOf('STS-ADMIN-0840') < 0,
            'J6. a Key material Save with both lists unticked is taken: ' +
            ROTATE + ' is 90 and both lists stay empty',
            saved.status + ' ' + saved.body.slice(0, 200));
  } finally {
    config.clearOverride(ROTATE);
    config.clearOverride('keys.signingAlgorithms');
    config.clearOverride('keys.encryptionKemAlgs');
  }
  log.debug("Leaving emptyLists().");
}

// A DOCUMENT FOR `wireOrderedChoices()` AND `submit()`, built from the
// markup `orderedChoiceControl()` really draws: each `<input>`, `<p>` and
// `<button>` becomes an element with its attributes, and the form answers
// the few selectors the runtime asks. Nothing else of the DOM is modelled.
function fakeForm(html) {
  log.debug("Entering fakeForm().");
  const decode = function (v) {
    return String(v).replace(/&quot;/g, '"').replace(/&#39;/g, "'")
      .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
  };
  const form = { elements: [] };
  const re = /<(input|p|button)\b([^>]*)>/g;
  let m;
  while ((m = re.exec(html)) !== null) {
    const attrs = {};
    const are = /([\w-]+)(?:="([^"]*)")?/g;
    let a;
    while ((a = are.exec(m[2])) !== null) {
      attrs[a[1]] = a[2] === undefined ? '' : decode(a[2]);
    }
    const el = {
      tag: m[1], form: form, attrs: attrs, listeners: {},
      name: attrs.name || '', type: attrs.type || '',
      checked: attrs.checked !== undefined,
      disabled: attrs.disabled !== undefined,
      hidden: attrs.hidden !== undefined, focused: false,
      getAttribute: function (n) {
        return this.attrs[n] === undefined ? null : this.attrs[n];
      },
      setAttribute: function (n, v) { this.attrs[n] = String(v); },
      removeAttribute: function (n) { delete this.attrs[n]; },
      addEventListener: function (type, fn) {
        (this.listeners[type] = this.listeners[type] || []).push(fn);
      },
      fire: function (type) {
        (this.listeners[type] || []).forEach(function (fn) { fn(); });
      },
      focus: function () { this.focused = true; },
      scrollIntoView: function () {}
    };
    form.elements.push(el);
  }
  const attrOf = /^\[([\w-]+)\]$/;
  form.querySelectorAll = function (sel) {
    return form.elements.filter(function (el) {
      if (sel === 'input[type="checkbox"]') {
        return el.tag === 'input' && el.type === 'checkbox';
      }
      if (sel === 'button') {
        return el.tag === 'button';
      }
      const one = attrOf.exec(sel);
      return !!one && el.getAttribute(one[1]) !== null;
    });
  };
  form.querySelector = function (sel) {
    if (sel === '[data-ordered-none]:not([hidden])') {
      return form.elements.filter(function (el) {
        return el.getAttribute('data-ordered-none') !== null && !el.hidden;
      })[0] || null;
    }
    return form.querySelectorAll(sel)[0] || null;
  };
  const doc = {
    querySelectorAll: function (sel) {
      return sel === 'input[data-ordered-all]'
        ? form.elements.filter(function (el) {
          return el.getAttribute('data-ordered-all') !== null;
        }) : [];
    },
    getElementsByName: function (name) {
      return form.elements.filter(function (el) {
        return el.name === name;
      });
    }
  };
  log.debug("Leaving fakeForm().");
  return { form: form, doc: doc };
}

// J7–J9. TWO PICKERS IN ONE FORM (2026-12-09). Each handler took the form's
// FIRST note, and a button held by one picker was released by it whatever
// the other said, so a section holding two (Key material) showed the wrong
// note and `submit()` then sent nothing without a word.
function twoPickersInOneForm(t) {
  log.debug("Entering twoPickersInOneForm().");
  t.log.info('=== J7. two pickers in one form keep to their own notes ===');
  const draw = function (key, text) {
    return SettingsForms.orderedChoiceControl(
      Object.assign({}, config.describe(rowOf(key)),
                    { text: text, editable: true }),
      'cfg-' + key.replace(/\./g, '-'));
  };
  const A = 'webauthn.algorithms';
  const B = 'federation.jwtAlgorithms';
  const built = fakeForm(draw(A, 'ES256') + draw(B, 'RS256') +
                         '<button type="submit">Save</button>');
  const form = built.form;
  ConsoleRuntime.prototype.wireOrderedChoices.call(
    { env: { document: built.doc }, dirty: false });
  const box = function (key, value) {
    return form.elements.filter(function (el) {
      return el.name === key + '.pick.' + value;
    })[0];
  };
  const note = function (key) {
    return form.elements.filter(function (el) {
      return el.getAttribute('data-ordered-none') === key;
    })[0];
  };
  const save = form.querySelectorAll('button')[0];
  const set = function (key, value, on) {
    const el = box(key, value);
    el.checked = on;
    el.fire('change');
  };
  const state = function () {
    return 'A ' + (note(A).hidden ? 'hidden' : 'shown') + ', B ' +
      (note(B).hidden ? 'hidden' : 'shown') + ', save ' +
      (save.disabled ? 'disabled' : 'enabled') + ' held "' +
      (save.getAttribute('data-ordered-held') || '') + '"';
  };
  const seen = [];
  set(B, 'RS256', false);
  seen.push(state());
  const bOnly = note(A).hidden && !note(B).hidden && save.disabled;
  set(A, 'ES256', false);
  seen.push(state());
  const both = !note(A).hidden && !note(B).hidden && save.disabled &&
    save.getAttribute('data-ordered-held') === B + ' ' + A;
  set(A, 'ES256', true);
  seen.push(state());
  const stillB = note(A).hidden && !note(B).hidden && save.disabled &&
    save.getAttribute('data-ordered-held') === B;
  t.check(bOnly && both && stillB,
          'J7. unticking the SECOND picker shows its own note, not the ' +
          'first\'s; a Save held by both stays disabled until both are ' +
          'satisfied', seen.join(' | '));

  form.elements.forEach(function (el) {
    el.focused = false;
  });
  let threw = '';
  ConsoleRuntime.prototype.submit.call({}, form, null)
    .catch(function (e) {
      threw = (e && e.message) || String(e);
    });
  t.check(note(B).getAttribute('role') === 'alert' &&
          box(B, 'RS256').focused && !box(A, 'ES256').focused &&
          threw === '',
          'J8. a submit stopped by the second picker\'s note announces that ' +
          'note and puts the focus in that picker, rather than returning ' +
          'without a word', threw);

  set(B, 'RS256', true);
  seen.push(state());
  t.check(note(A).hidden && note(B).hidden && !save.disabled &&
          save.getAttribute('data-ordered-held') === null,
          'J9. with both satisfied the Save is enabled again and holds ' +
          'nothing', seen.join(' | '));

  t.log.info('=== J10. two empty-legal pickers hold nothing ===');
  const keys = fakeForm(draw('keys.signingAlgorithms', '') +
                        draw('keys.encryptionKemAlgs', '') +
                        '<button type="submit">Save</button>');
  ConsoleRuntime.prototype.wireOrderedChoices.call(
    { env: { document: keys.doc }, dirty: false });
  const empties = keys.form.elements.filter(function (el) {
    return el.getAttribute('data-ordered-empty') !== null;
  });
  const keySave = keys.form.querySelectorAll('button')[0];
  const firstBox = keys.form.elements.filter(function (el) {
    return el.name.indexOf('keys.encryptionKemAlgs.pick.') === 0;
  })[0];
  firstBox.checked = true;
  firstBox.fire('change');
  t.check(empties.length === 2 && !keySave.disabled &&
          keys.form.querySelector('[data-ordered-none]') === null &&
          !empties[0].hidden && empties[1].hidden &&
          empties[1].getAttribute('data-ordered-empty') ===
            'keys.encryptionKemAlgs',
          'J10. Key material\'s two lists, both empty, draw the "saved ' +
          'empty" note each, hold no Save, and ticking the second hides ' +
          'only its own note', empties.map(function (el) {
            return el.getAttribute('data-ordered-empty') + ':' +
              (el.hidden ? 'hidden' : 'shown');
          }).join(', '));
  log.debug("Leaving twoPickersInOneForm().");
}

// I. tls.ciphers and tls.groups as pickers (#2546, 2026-12-09).
function opensslStrings(t) {
  log.debug("Entering opensslStrings().");
  t.log.info('=== I. tls.ciphers and tls.groups are pickers ===');
  const tls = require('tls');
  const builds = function (options) {
    try {
      tls.createSecureContext(options);
      return true;
    } catch (e) {
      log.debug("Caught in opensslStrings(): " + ((e && e.message) || e));
      return false;
    }
  };
  const ciphers = rowOf('tls.ciphers');
  const groups = rowOf('tls.groups');
  const badCiphers = ciphers.csvValues.filter(function (name) {
    return !builds({ ciphers: name });
  });
  const badGroups = groups.csvValues.filter(function (name) {
    return !builds({ ecdhCurve: name });
  });
  // The check has to be able to fail: a name OpenSSL does not know is
  // refused by both options.
  const refuses = !builds({ ciphers: 'NOT-A-CIPHER' }) &&
    !builds({ ecdhCurve: 'NOT-A-GROUP' });
  t.check(refuses && badCiphers.length === 0 && badGroups.length === 0 &&
          ciphers.csvValues.length >= 20 && groups.csvValues.length >= 11,
          'I1. every one of the ' + ciphers.csvValues.length + ' ciphers ' +
          'and ' + groups.csvValues.length + ' groups the pickers offer ' +
          'builds a TLS context on this node\'s OpenSSL (' +
          process.versions.openssl + '), which refuses a name it does not ' +
          'know', badCiphers.concat(badGroups).join(', '));
  const noted = ciphers.csvValues.concat(groups.csvValues)
    .filter(function (name) {
      return !(ciphers.csvValueNotes[name] || groups.csvValueNotes[name]);
    });
  t.check(noted.length === 0,
          'I1b. every cipher and group carries a note saying what it is',
          noted.join(', '));

  const draw = function (row, text) {
    return SettingsForms.orderedChoiceControl(
      Object.assign({}, config.describe(row), { text: text,
                                                editable: false }),
      'cfg-' + row.key.replace(/\./g, '-'));
  };
  const ticked = function (html, key) {
    const out = [];
    const re = new RegExp('name="' + key.replace(/\./g, '\\.') +
                          '\\.pick\\.([^"]+)" value="1"([^>]*)>', 'g');
    let m;
    while ((m = re.exec(html)) !== null) {
      if (/ checked/.test(m[2])) {
        out.push(m[1]);
      }
    }
    return out;
  };
  const AS_SET = 'class="note cfg-ordered-as-set"';
  const cipherDefault = String(ciphers.dflt);
  const cipherHtml = draw(ciphers, cipherDefault);
  t.check(ticked(cipherHtml, 'tls.ciphers').join(':') === cipherDefault &&
          cipherHtml.indexOf(AS_SET) < 0,
          'I2. tls.ciphers\' default is drawn as its four suites, ticked in ' +
          'its order, and nothing is drawn as set beside them',
          ticked(cipherHtml, 'tls.ciphers').join(':'));
  const groupDefault = String(groups.dflt);
  const groupHtml = draw(groups, groupDefault);
  const groupOrder = groupDefault.split(/[:/]/).map(function (one) {
    return one.trim();
  });
  t.check(ticked(groupHtml, 'tls.groups').join(':') ===
            groupOrder.join(':') &&
          groupHtml.indexOf(AS_SET) >= 0 &&
          groupHtml.indexOf('<code>' + groupDefault + '</code>') >= 0,
          'I3. tls.groups\' default is drawn ticked in its order across ' +
          'the tuples, and its tuples are drawn as set beside the boxes',
          ticked(groupHtml, 'tls.groups').join(':'));
  const keywords = 'ECDHE-RSA-AES128-GCM-SHA256:HIGH:!aNULL:@SECLEVEL=2';
  const keywordHtml = draw(ciphers, keywords);
  t.check(ticked(keywordHtml, 'tls.ciphers').join(':') ===
            'ECDHE-RSA-AES128-GCM-SHA256' &&
          keywordHtml.indexOf('<code>' + keywords + '</code>') >= 0 &&
          keywordHtml.indexOf(AS_SET) >= 0,
          'I4. a cipher string with keywords ticks the suite it names and ' +
          'draws the whole value as set, never dropping HIGH or !aNULL',
          ticked(keywordHtml, 'tls.ciphers').join(':'));
  const takes = [['tls.ciphers', keywords],
                 ['tls.groups', groupDefault],
                 ['tls.groups', 'X25519:brainpoolP256r1']]
    .map(function (pair) {
      return [pair[0], config.checkWrite(pair[0], pair[1])];
    }).filter(function (pair) {
      return /must be one of/.test(String(pair[1] || ''));
    });
  t.check(takes.length === 0,
          'I5. a value outside the list — keywords, tuples, a group the ' +
          'list does not offer — is still taken: the list closes what is ' +
          'drawn, not what is accepted', JSON.stringify(takes));
  const rows = config.SETTINGS.filter(function (row) {
    return OPENSSL_STRINGS.test(row.key);
  });
  const posted = rows.filter(function (row) {
    return row.runtime !== false ||
      /name="[^"]+\.ordered" value=":"(?! disabled)/
        .test(draw(row, String(row.dflt || '')));
  }).map(function (row) { return row.key; });
  t.check(rows.length >= 13 && posted.length === 0,
          'I6. every row of the two (' + rows.length + ') is restart-only ' +
          'and its marker is disabled with its boxes, so the console never ' +
          'posts it and cannot fold a value it draws as set into one it ' +
          'does not', posted.join(', '));
  log.debug("Leaving opensslStrings().");
}

module.exports = {
  name: 'algorithm_pickers',
  describe: 'every list of algorithms — settings, encryption lists and ' +
            'policy fields — is ' +
            'boxes and order numbers, never a typed list of identifiers',
  run: runBody
};
