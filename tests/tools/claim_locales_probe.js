#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/claim_locales_probe.js
//
// The selection and the write door, in a process of their own. The suite
// loads every tests/*.js in one process, and setDirectory replaces the
// slot ldap filled, so this file is spawned and is not a suite itself.
// ---------------------------------------------------------------------------

const assert = require('assert');
const bunyan = require('bunyan');
const claimLocales = require('../../common/claim_locales');
const realms = require('../../common/realms');

const log = bunyan.createLogger({ name: 'claim_locales_probe',
                                  level: process.env.LOG_LEVEL || 'info' });

function fail(what) {
  log.debug("Entering fail().");
  log.debug("Leaving fail().");
  throw new Error(what);
}

function eq(actual, expected, what) {
  log.debug("Entering eq().");
  const detail = what + ': ' + JSON.stringify(actual);
  log.debug("Leaving eq().");
  assert.strictEqual(actual, expected, detail);
}

function select(claims, locales, doc) {
  log.debug("Entering select().");
  const body = JSON.parse(JSON.stringify(claims));
  claimLocales.select(body, locales, doc || {});
  log.debug("Leaving select().");
  return body;
}

function install(store) {
  log.debug("Entering install().");
  claimLocales.setDirectory({
    read: function (username) {
      const key = String(username || '');
      if (!Object.prototype.hasOwnProperty.call(store, key)) {
        return null;
      }
      return store[key];
    },
    write: function (username, text) {
      const key = String(username || '');
      if (!Object.prototype.hasOwnProperty.call(store, key)) {
        return false;
      }
      // null deletes the attribute. The person remains, so the next
      // read is '' rather than a missing entry.
      store[key] = (text == null || text === '{}') ? '' : text;
      return true;
    },
    eachRaw: function (fn) {
      Object.keys(store).forEach(function (key) {
        if (store[key]) {
          fn(store[key]);
        }
      });
    }
  });
  log.debug("Leaving install().");
}

function main() {
  log.debug("Entering main().");
  const parsed = claimLocales.parseLocales('en-us fr en-US !!!');
  eq(parsed.join(','), 'en-US,fr', 'parse keeps canonical tags once');
  eq(claimLocales.parseLocales(null).length, 0, 'null is no list');
  eq(claimLocales.parseLocales('').length, 0, 'empty is no list');
  eq(claimLocales.parseLocales(['en-us', 'de']).join(','), 'en-US,de',
    'an array is joined and parsed');

  const doc = {
    family_name: { fr: 'Durand', 'ja-Kana-JP': 'ヤマダ' },
    name: { fr: 'Nom' },
    address: { fr: { locality: 'Lyon', country: 'FR' } },
    email: { fr: 'nope@example' }
  };
  const plain = select({ family_name: 'Smith', name: 'Ada',
    'family_name#de': 'marker', email: 'ada@example' }, [], doc);
  eq(plain.family_name, 'Smith', 'no locales leaves the untagged value');
  eq(plain['family_name#de'], undefined, 'an unstored tag is deleted');
  eq(plain.email, 'ada@example', 'a claim outside the eight is untouched');

  const marked = select({ 'family_name#fr': 'marker' }, [], doc);
  eq(marked['family_name#fr'], 'Durand',
    'a stored tag replaces the marker');

  const one = select({ family_name: 'Smith', name: 'Ada',
    'family_name#fr': 'marker' }, ['fr'], doc);
  eq(one.family_name, 'Durand', 'one language replaces the untagged claim');
  eq(one.name, 'Nom', 'one language replaces every stored claim');
  eq(one['family_name#fr'], 'Durand',
    'a 5.5 request that named the tag keeps it');
  eq(one['name#fr'], undefined, 'one language adds no new tag member');

  const missed = select({ family_name: 'Smith' }, ['de'], doc);
  eq(missed.family_name, 'Smith',
    'one language that is not stored leaves the untagged value');
  eq(missed['family_name#de'], undefined, 'and adds no tag member');

  const many = select({ family_name: 'Smith', name: 'Ada' },
    ['de', 'fr', 'ja-Kana-JP'], doc);
  eq(many.family_name, 'Durand',
    'several languages use the first stored preference');
  eq(many['family_name#fr'], 'Durand', 'and return each stored tag');
  eq(many['family_name#ja-Kana-JP'], 'ヤマダ', 'including the later tag');
  eq(many['family_name#de'], undefined, 'an unstored tag is not added');
  eq(many.name, 'Nom', 'name uses the first stored tag');
  eq(many['name#fr'], 'Nom', 'name is tagged for the stored language');
  eq(many['name#ja-Kana-JP'], undefined, 'name has no Japanese value');

  const address = select({
    address: { formatted: '1 Road', locality: 'Testville', country: 'US' }
  }, ['fr', 'de'], doc);
  eq(address.address.locality, 'Lyon', 'address overlays a stored member');
  eq(address.address.country, 'FR', 'and another stored member');
  eq(address.address.formatted, '1 Road',
    'an unstored address member stays');
  eq(address['address#fr'].locality, 'Lyon', 'the tagged address overlays');
  eq(address['address#fr'].formatted, '1 Road',
    'the tagged address keeps the original members');
  eq(address['address#de'], undefined, 'an unstored address tag is absent');

  const bare = select({ 'address#fr': 'marker' }, [], doc);
  eq(bare['address#fr'].locality, 'Lyon',
    'a tag with no address object overlays onto an empty one');

  const store = { ada: '' };
  install(store);
  let wrote = claimLocales.writeCell('ada', { claim: 'nickname',
    locale: 'en-us', value: 'Adda' });
  eq(wrote.ok, true, 'en-us is a well-formed tag');
  eq(wrote.claims.nickname['en-US'], 'Adda', 'the tag is canonical');

  wrote = claimLocales.writeCell('ada', { claim: 'nope', locale: 'fr',
    value: 'x' });
  eq(wrote.ok, false, 'a claim outside the eight is refused');
  eq(wrote.error, 'Name a claim this service stores a language for.',
    'and names the claim');

  wrote = claimLocales.writeCell('ada', { claim: 'name', locale: '!!!',
    value: 'x' });
  eq(wrote.error, 'That language tag is not well-formed.', 'a bad tag');

  wrote = claimLocales.writeCell('ada', { claim: 'name', locale: 'fr',
    value: 'x'.repeat(4001) });
  eq(wrote.error, 'A value may be at most 4000 characters.', 'the cap');

  wrote = claimLocales.writeCell('ada', { claim: 'profile', locale: 'fr',
    value: 'not a url' });
  eq(wrote.error, 'A profile or website value must be an http or https URL.',
    'profile is a URL on the write');

  wrote = claimLocales.writeCell('ada', { claim: 'address', locale: 'fr',
    value: 'ignored', locality: 'Lyon', country: 'FR' });
  eq(wrote.ok, true, 'an address is the six fields');
  eq(wrote.claims.address.fr.locality, 'Lyon', 'locality was stored');
  eq(wrote.claims.address.fr.value, undefined, 'value is not an address');

  wrote = claimLocales.writeCell('ada', { claim: 'address', locale: 'fr',
    value: 'still ignored' });
  eq(wrote.ok, true, 'a blank address removes the language');
  eq(wrote.claims.address, undefined, 'the address claim is gone');

  wrote = claimLocales.writeCell('ada', { claim: 'nickname', locale: 'fr',
    value: 'Nom' });
  eq(wrote.ok, true, 'a nickname was stored');
  wrote = claimLocales.writeCell('ada', { claim: 'nickname', locale: 'fr',
    remove: 'true' });
  eq(wrote.claims.nickname.fr, undefined, 'remove true deletes the cell');
  eq(wrote.claims.nickname['en-US'], 'Adda', 'the other language stays');

  wrote = claimLocales.writeCell('ada', { claim: 'nickname',
    locale: 'en-US', value: '' });
  eq(wrote.claims.nickname, undefined, 'an empty value deletes the cell');

  const regions = ['US', 'GB', 'CA', 'AU', 'NZ', 'IE', 'ZA', 'IN', 'SG',
    'HK', 'FR', 'DE', 'ES', 'IT', 'PT', 'NL', 'SE', 'NO', 'DK', 'FI',
    'PL', 'CZ', 'AT', 'CH', 'BE', 'JP', 'KR', 'CN', 'TW', 'BR', 'MX',
    'AR', 'PH'];
  let capped = null;
  for (let i = 0; i < regions.length; i++) {
    capped = claimLocales.writeCell('ada', { claim: 'name',
      locale: 'en-' + regions[i], value: 'n' + i });
    if (!capped.ok) {
      break;
    }
  }
  eq(capped && capped.error, 'A claim may hold at most 32 languages.',
    'the 33rd language is refused');

  const bulky = { ada: '' };
  install(bulky);
  let huge = null;
  for (let i = 0; i < 20; i++) {
    huge = claimLocales.writeCell('ada', { claim: 'website',
      locale: 'en-' + regions[i],
      value: 'https://example.test/' + 'a'.repeat(3900) });
    if (!huge.ok) {
      break;
    }
  }
  eq(huge && huge.error, 'The language document may be at most 64 KB.',
    'the document cap is the write');

  const kept = { ada: JSON.stringify({ name: { fr: 'x'.repeat(5000),
    'not-a-tag': 1 } }) };
  install(kept);
  const read = claimLocales.read('ada');
  eq(read.ok, true, 'a stored document is read');
  eq(read.claims.name.fr, 'x'.repeat(5000),
    'a read keeps a value the write would now refuse');
  eq(read.claims.name['not-a-tag'], undefined, 'a bad stored tag is skipped');

  const missing = claimLocales.read('nobody');
  eq(missing.reason, 'missing', 'a missing person is not an empty slot');
  eq(missing.error, 'That person is not in this realm.', 'and says so');
  const refused = claimLocales.writeCell('nobody', { claim: 'name',
    locale: 'fr', value: 'x' });
  eq(refused.error, 'That person is not in this realm.',
    'a write names the same absence');
  eq(claimLocales.writeCell('', { claim: 'name', locale: 'fr',
    value: 'x' }).error, 'Name the person.', 'an empty name is refused');

  claimLocales.setDirectory(null);
  const closed = claimLocales.writeCell('ada', { claim: 'name',
    locale: 'fr', value: 'x' });
  eq(closed.reason, 'noslot', 'an empty slot refuses a write');
  eq(closed.error, 'Localized claims cannot be written yet.',
    'and says the write is not ready');
  eq(claimLocales.read('ada').error, 'Localized claims cannot be read yet.',
    'and a read says so too');
  const offerOnly = claimLocales.supported().slice();
  eq(offerOnly[0], 'en-US', 'an empty slot still publishes the offer');

  const scanned = { ada: JSON.stringify({ family_name: { fr: 'Durand',
    'ja-Kana-JP': 'ヤマダ' } }) };
  install(scanned);
  const supported = claimLocales.supported();
  eq(supported[0], 'en-US', 'the offer stays first');
  assert.ok(supported.indexOf('fr') > 0, 'a stored tag is added: ' +
    supported.join(','));
  assert.ok(supported.indexOf('ja-Kana-JP') > supported.indexOf('fr'),
    'stored tags keep scan order: ' + supported.join(','));

  let boom = true;
  claimLocales.setDirectory({
    read: function () { return null; },
    write: function () { return false; },
    eachRaw: function () {
      if (boom) {
        boom = false;
        throw new Error('scan failed');
      }
    }
  });
  claimLocales.invalidate();
  const afterFailure = claimLocales.supported().slice();
  eq(afterFailure.indexOf('fr'), -1, 'a failed scan is not cached');
  const again = claimLocales.supported();
  eq(again[0], 'en-US', 'the next discovery asks again');

  if (offerOnly.indexOf('fr') >= 0) {
    fail('the empty-slot answer was cached and later grew a stored tag');
  }
  appliedElsewhere();
  log.debug("Leaving main().");
}

// #2596: a change ANOTHER process made reaches this one through the
// directory's persistence hooks, never through the entry observer. The
// store below is changed behind the module's back, as a change-log pull
// changes a worker's directory, and only appliedElsewhere() is called.
function appliedElsewhere() {
  log.debug("Entering appliedElsewhere().");
  const realm = realms.currentId();
  const store = { 'uid=ada': JSON.stringify({ family_name: { fr: 'Durand' } }),
                  'uid=bob': '' };
  let scans = 0;
  const keyed = function (named) {
    return {
      read: function () { return null; },
      write: function () { return false; },
      eachRaw: function (fn) {
        scans += 1;
        Object.keys(store).forEach(function (key) {
          if (store[key]) {
            if (named) {
              fn(store[key], key);
            } else {
              fn(store[key]);
            }
          }
        });
      }
    };
  };
  claimLocales.setDirectory(keyed(true));
  claimLocales.invalidate();
  assert.ok(claimLocales.supported().indexOf('fr') > 0, 'scanned fr');
  eq(scans, 1, 'the first discovery scans');

  store['uid=bob'] = JSON.stringify({ name: { de: 'Bob' } });
  eq(claimLocales.supported().indexOf('de'), -1,
    'a change made elsewhere is not seen until it is applied here');
  claimLocales.appliedElsewhere(realm, 'uid=carol', false);
  claimLocales.supported();
  eq(scans, 1, 'an entry that never held the attribute leaves the set');
  claimLocales.appliedElsewhere(realm, 'uid=bob', true);
  assert.ok(claimLocales.supported().indexOf('de') > 0,
    'an applied entry that holds the attribute marks the set dirty');
  eq(scans, 2, 'and the next discovery scans again');

  store['uid=ada'] = '';
  claimLocales.appliedElsewhere(realm, 'uid=ada', false);
  eq(claimLocales.supported().indexOf('fr'), -1,
    'a scanned holder whose attribute was removed elsewhere marks it dirty');
  eq(scans, 3, 'a removal is rescanned too');

  claimLocales.appliedElsewhere('some-other-realm', 'uid=bob', true);
  claimLocales.supported();
  eq(scans, 3, 'another realm\'s change leaves this realm\'s set');

  claimLocales.setDirectory(keyed(false));
  claimLocales.invalidate();
  claimLocales.supported();
  eq(scans, 4, 'a directory that names no key is scanned');
  claimLocales.appliedElsewhere(realm, 'uid=carol', false);
  claimLocales.supported();
  eq(scans, 5, 'and with its holders unknown any applied change rescans');

  claimLocales.realmReplaced(realm);
  claimLocales.supported();
  eq(scans, 6, 'a realm replaced from the store is rescanned');
  log.debug("Leaving appliedElsewhere().");
}

try {
  main();
} catch (e) {
  process.stderr.write((e && e.stack) || String(e));
  process.stderr.write('\n');
  process.exit(1);
}
