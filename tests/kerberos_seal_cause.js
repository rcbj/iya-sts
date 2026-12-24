// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: kerberos_seal_cause.js
//
// ===========================================================================
// A KERBEROS KEY THAT CANNOT BE STORED SAYS WHY (#3028).
//
// Whether a key is stored only encrypted is asked of the ambient REALM's mode
// and the key-encryption key is the PROCESS's, read once at start. So a realm
// in product mode, in a service started in development mode, refuses every
// Kerberos key it is asked to store. The refusal said only that the key could
// not be encrypted, which reads as a broken key. Here, in this process, which
// is a development one and holds no key-encryption key:
//
//   S. a service principal's key in a product realm is refused, nothing is
//      stored, and the refusal names the cause and the two settings that end
//      it; the same act in a development realm stores the key;
//   T. so is a trust with another Kerberos realm, both ways;
//   P. `keystore.sealProblem()` names the missing key only while there is
//      none, so another failure is not sent after a setting.
//   M. the rows of the mode report for `transactions.enforce` and
//      `security.protocolLeavingNotice` name settings that exist and say the
//      default each mode has.
//
// IN PROCESS: a stack here starts its service in one mode, and what is asked
// is what a service holds in memory.
// ===========================================================================

delete process.env.CONFIG_FILE;

const config = require('../common/config');
require('../common/app');
require('../ldap/ldap_server');
const realms = require('../common/realms');
const mode = require('../common/mode');
const keystore = require('../common/keystore');
const personKeys = require('../kerberos/krb5_person_keys');
const principals = require('../kerberos/krb5_principals.js');
const adminActions = require('../admin-core/admin_actions');

const log = require('bunyan').createLogger({
  name: 'kerberos_seal_cause',
  level: process.env.LOG_LEVEL || 'info' });

const PRODUCT = 'ksc-product';
const DEVELOPMENT = 'ksc-development';
const SPN = 'HTTP/seal-cause.example.com';
const CAUSE = /started without persisted keys.*no key-encryption key/;
const REMEDY = /global\.mode=product, or keys\.source=persisted/;

function inRealm(id, body) {
  log.debug("Entering inRealm().");
  log.debug("Leaving inRealm().");
  return realms.run(realms.get(id), body);
}

function makeRealm(t, id, wanted) {
  log.debug("Entering makeRealm().");
  const made = realms.create({ id: id, name: id,
    description: 'Created by ' + __filename,
    overrides: { 'krb5.realm': id.toUpperCase() + '.TEST',
                 'krb5.enabled': 'true', 'global.mode': wanted } });
  t.check(made.ok && inRealm(id, function () {
    return mode.current() === wanted;
  }), 'precondition: the realm ' + id + ' is in ' + wanted + ' mode',
          JSON.stringify(made.errors || []));
  log.debug("Leaving makeRealm().");
}

function createService(id) {
  log.debug("Entering createService().");
  log.debug("Leaving createService().");
  return inRealm(id, function () {
    const answer = adminActions.kerberosPrincipalsAction(
      { action: 'create-service', spn: SPN }, { actor: 'test', via: 'api' });
    const held = personKeys.currentDirectory()
      .readService(SPN + '@' + principals.REALM);
    return { ok: answer.ok, errors: (answer.errors || []).join(' '),
             keytab: !!answer.keytab, stored: !!(held && held.keys) };
  });
}

function addTrust(id) {
  log.debug("Entering addTrust().");
  log.debug("Leaving addTrust().");
  return inRealm(id, function () {
    const answer = adminActions.kerberosTrustsAction({ action: 'add',
      partnerRealm: 'SEAL-CAUSE.EXAMPLE', direction: 'bidirectional',
      keySource: 'generate', attributes: ['quarantined'],
      // The two that product mode allows; the default list has others too.
      enctypes: ['20', '19'],
      suffixes: 'seal-cause.example' }, { actor: 'test', via: 'api' });
    return { ok: answer.ok, errors: JSON.stringify(answer.errors || []) };
  });
}

function defaultOf(id, key) {
  log.debug("Entering defaultOf().");
  log.debug("Leaving defaultOf().");
  return inRealm(id, function () {
    return config.value(key);
  });
}

function rowsSection(t) {
  log.debug("Entering rowsSection().");
  const rows = {};
  mode.REQUIREMENTS.forEach(function (row) {
    rows[row.id] = row;
  });
  [{ id: 'transaction-identifiers', key: 'transactions.enforce',
     product: 'on', development: 'warn' },
   { id: 'protocol-leaving-notice', key: 'security.protocolLeavingNotice',
     product: true, development: false }].forEach(function (one) {
    const row = rows[one.id] || { product: '', development: '' };
    const said = function (text, value) {
      const word = value === true ? 'on' : (value === false ? 'off' : value);
      return text.indexOf(one.key + ' is ' + word + ' by default') === 0;
    };
    t.check(defaultOf(PRODUCT, one.key) === one.product &&
            defaultOf(DEVELOPMENT, one.key) === one.development &&
            said(row.product, one.product) &&
            said(row.development, one.development),
            'M. the mode report\'s row ' + one.id + ' says the default ' +
            one.key + ' has in each mode',
            JSON.stringify([defaultOf(PRODUCT, one.key),
              defaultOf(DEVELOPMENT, one.key), row]));
  });
  const introspection = rows.introspection || { what: '', product: '' };
  t.check(/only of tokens meant for it/.test(introspection.what) &&
          /active: false/.test(introspection.product),
          'M. the introspection row says a token meant for somebody else is ' +
          'answered as inactive', introspection.product);
  log.debug("Leaving rowsSection().");
}

module.exports = {
  name: 'kerberos_seal_cause',
  describe: 'a Kerberos key that cannot be stored encrypted is refused with ' +
            'its cause, and the mode report names three differences it left ' +
            'out',
  run: async function (t) {
    log.debug("Entering run().");
    makeRealm(t, PRODUCT, 'product');
    makeRealm(t, DEVELOPMENT, 'development');
    t.check(keystore.sealed() === false,
            'precondition: this process holds no key-encryption key');

    const refused = createService(PRODUCT);
    t.check(refused.ok === false && !refused.stored && !refused.keytab,
            'S1. a service key in the product realm is refused, and nothing ' +
            'is stored or handed out', JSON.stringify(refused));
    t.check(CAUSE.test(refused.errors) && REMEDY.test(refused.errors),
            'S2. the refusal names the cause and what ends it',
            refused.errors);
    t.check(!/STS-[A-Z]+-\d/.test(refused.errors),
            'S3. and no error code', refused.errors);
    const stored = createService(DEVELOPMENT);
    t.check(stored.ok === true && stored.stored,
            'S4. the same act in the development realm stores the key',
            JSON.stringify(stored));

    const trust = addTrust(PRODUCT);
    t.check(trust.ok === false && CAUSE.test(trust.errors) &&
            REMEDY.test(trust.errors),
            'T1. a trust in the product realm is refused with the same cause',
            trust.errors);
    const added = addTrust(DEVELOPMENT);
    t.check(added.ok === true, 'T2. and is added in the development realm',
            added.errors);

    rowsSection(t);

    t.check(CAUSE.test(keystore.sealProblem()),
            'P1. with no key-encryption key, that is the cause named');
    keystore.useEphemeralKek(
      require('crypto').randomBytes(32).toString('hex'));
    try {
      t.check(keystore.sealed() === true &&
              !CAUSE.test(keystore.sealProblem()) &&
              keystore.sealProblem().length > 0,
              'P2. with one, another cause is', keystore.sealProblem());
    } finally {
      keystore.reset();
    }
    [PRODUCT, DEVELOPMENT].forEach(function (id) {
      if (!t.failures().length) {
        realms.remove(id);
      }
    });
    log.debug("Leaving run().");
  }
};
