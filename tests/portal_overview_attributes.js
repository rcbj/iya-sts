// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: portal_overview_attributes.js
//
// ===========================================================================
// OVERVIEW EDITS DIRECTORY ATTRIBUTES ONLY WHEN ASKED (#2452).
//
// Both switches are on by default. This test pins them off, then turns
// each one on. Core is an attribute the account is required to hold,
// except uid, dn and cn. Extended is every other text attribute Overview
// shows. A password, a binary value and mail stay locked. A custom
// attribute the definition already lets the person edit stays editable
// with both switches off; a visible one the definition does not becomes
// editable only while the matching switch is on, and only through the
// custom-attribute door.
// ===========================================================================

delete process.env.CONFIG_FILE;

const realms = require('../common/realms');
const config = require('../common/config');
const errorCodes = require('../common/error_codes');
const attributePolicy = require('../common/attribute_policy');
const ldap = require('../ldap/ldap_server');
const accountOverview = require('../portal/account_overview');

const log = require('bunyan').createLogger({
  name: 'portal_overview_attributes',
  level: process.env.LOG_LEVEL || 'info' });

function attributeOf(name, attribute) {
  log.debug('Entering attributeOf().');
  const view = ldap.objectFor(name);
  const attributes = (view && view.entry && view.entry.attributes) || {};
  const key = Object.keys(attributes).filter(function (one) {
    return one.toLowerCase() === attribute.toLowerCase();
  })[0];
  const out = key ? [].concat(attributes[key]).map(String).sort() : [];
  log.debug('Leaving attributeOf().');
  return out;
}

function contextStub() {
  log.debug('Entering contextStub().');
  const ctx = {
    PORTAL: '/portal',
    errorCodes: errorCodes,
    translatorFor: function translatorFor() {
      log.debug('Entering translatorFor().');
      log.debug('Leaving translatorFor().');
      return { text: function text(key) {
        log.debug('Entering text().');
        log.debug('Leaving text().');
        return key;
      } };
    },
    json: function json(res, status, body) {
      log.debug('Entering json().');
      res.status = status;
      res.body = body;
      log.debug('Leaving json().');
      return res;
    },
    refuse: function refuse(res, status, code, errors) {
      log.debug('Entering refuse().');
      res.status = status;
      res.code = code;
      res.body = { ok: false, errors: [].concat(errors) };
      log.debug('Leaving refuse().');
      return res;
    }
  };
  log.debug('Leaving contextStub().');
  return ctx;
}

function callerFor(username) {
  log.debug('Entering callerFor().');
  const caller = { username: username, sub: 'urn:uuid:test-' + username,
                   session: { user: {}, expires: Date.now() + 60000 },
                   signOn: {} };
  log.debug('Leaving callerFor().');
  return caller;
}

function rowOf(view, name) {
  log.debug('Entering rowOf(). ' + name);
  let found = null;
  const classes = (view.directory && view.directory.classes) || [];
  classes.forEach(function (klass) {
    (klass.rows || []).forEach(function (one) {
      if (String(one.ldap || '').toLowerCase() === name.toLowerCase()) {
        found = one;
      }
    });
  });
  log.debug('Leaving rowOf(). ' + !!found);
  return found;
}

function customOf(view, name) {
  log.debug('Entering customOf(). ' + name);
  const found = (view.customAttributes || []).filter(function (one) {
    return one.name === name;
  })[0] || null;
  log.debug('Leaving customOf(). ' + !!found);
  return found;
}

async function run(t) {
  log.debug('Entering run().');
  const tag = require('crypto').randomBytes(3).toString('hex');
  const product = realms.create({ id: 'poa-' + tag, name: 'poa-' + tag,
    description: 'Created by ' + __filename,
    overrides: { 'global.mode': 'product' } });
  const touched = [];
  try {
    t.check(product.ok !== false, 'a product realm was made',
            JSON.stringify(product.errors));
    realms.run(product.realm, function () {
      log.debug('Entering run() in the product realm.');
      try {
        checks(t, tag, touched);
      } finally {
        touched.forEach(function (key) {
          config.clearOverride(key);
        });
        attributePolicy.reset('default');
      }
      log.debug('Leaving run() in the product realm.');
    });
  } finally {
    realms.remove(product.realm ? product.realm.id : 'poa-' + tag);
  }
  log.debug('Leaving run().');
}

function turn(touched, key, value) {
  log.debug('Entering turn(). ' + key);
  if (touched.indexOf(key) < 0) {
    touched.push(key);
  }
  const written = config.setOverride(key, value);
  log.debug('Leaving turn().');
  return written;
}

function checks(t, tag, touched) {
  log.debug('Entering checks().');
  const overview = new accountOverview.AccountOverview(
    accountOverview.AccountOverview.defaultDeps());
  const kind = function (name) {
    log.debug('Entering kind().');
    const out = overview.editKind(name);
    log.debug('Leaving kind().');
    return out;
  };
  t.check(kind('sn') === 'core' && kind('givenName') === 'core' &&
          kind('title') === 'extended' && kind('displayName') ===
            'extended' &&
          kind('uid') === 'locked' && kind('dn') === 'locked' &&
          kind('cn') === 'locked' && kind('mail') === 'locked' &&
          kind('userPassword') === 'locked' &&
          kind('jpegPhoto') === 'locked' && kind('noSuchAttr') === 'none',
          'A. core is a required attribute except uid, dn and cn; the ' +
          'rest Overview shows is extended; a secret, a binary value ' +
          'and mail are locked',
          [kind('sn'), kind('title'), kind('mail'),
           kind('jpegPhoto')].join(','));

  const nick = attributePolicy.define({ name: 'nickName',
    label: 'Nicknames', multiValued: true, portalEditable: true });
  const colour = attributePolicy.define({ name: 'badgeColour',
    label: 'Badge colour', portalVisible: 'true' });
  t.check(nick.ok === true && colour.ok === true &&
          kind('badgeColour') === 'extended' &&
          kind('nickName') === 'extended',
          'A. a visible custom attribute is extended',
          JSON.stringify([nick.errors, colour.errors, kind('badgeColour')]));
  const marked = attributePolicy.save('default', { requiredAttributes:
    ['givenName', 'sn', 'mail', 'title'] });
  t.check(marked.ok === true && kind('title') === 'core',
          'A. an attribute the policy requires moves from extended to core',
          JSON.stringify([marked.errors, kind('title')]));
  attributePolicy.reset('default');
  t.check(kind('title') === 'extended',
          'A. and resetting the policy puts it back', kind('title'));

  const person = 'poa-' + tag;
  const made = ldap.createUser(person, { invent: false,
    attributes: { givenName: 'Ada', sn: 'Lovelace',
                  mail: 'ada@poa.example.test' } });
  t.check(made.ok === true, 'a person is created',
          JSON.stringify(made.errors));
  const ctx = contextStub();
  const caller = callerFor(person);
  const postDir = function (body) {
    log.debug('Entering postDir().');
    const out = overview.setDirectoryAttribute(ctx, {}, caller, body);
    log.debug('Leaving postDir().');
    return out;
  };
  const postCustom = function (body) {
    log.debug('Entering postCustom().');
    const out = overview.setCustomAttribute(ctx, {}, caller, body);
    log.debug('Leaving postCustom().');
    return out;
  };

  const coreOff = turn(touched, 'portalPages.overview.updateCore', false);
  const extendedOff = turn(touched,
    'portalPages.overview.updateExtended', false);
  t.check(coreOff.ok === true && extendedOff.ok === true,
          'B. both switches are pinned off',
          JSON.stringify([coreOff.errors, extendedOff.errors]));
  const offSn = postDir({ attribute: 'sn', values: ['Byron'] });
  const offTitle = postDir({ attribute: 'title', values: ['Poet'] });
  t.check(offSn.status === 403 && offSn.code === 'STS-PORTAL-0640' &&
          offTitle.status === 403 && offTitle.code === 'STS-PORTAL-0640' &&
          JSON.stringify(attributeOf(person, 'sn')) === '["Lovelace"]' &&
          attributeOf(person, 'title').length === 0,
          'B. both switches off, a core write and an extended write are ' +
          '0640 and nothing is written',
          JSON.stringify([offSn.code, offTitle.code]));
  const offView = overview.overview(caller);
  const badge = customOf(offView, 'badgeColour');
  const nickRow = customOf(offView, 'nickName');
  const nickWrite = postCustom({ attribute: 'nickName', values: ['Ada'] });
  const badgeWrite = postCustom({ attribute: 'badgeColour',
                                  values: ['blue'] });
  t.check(badge && badge.editable === false &&
          nickRow && nickRow.editable === true &&
          nickWrite.status === 200 &&
          badgeWrite.status === 403 &&
          badgeWrite.code === 'STS-PORTAL-0628',
          'B. a custom attribute the definition lets them edit still ' +
          'writes; one it does not stays 0628',
          JSON.stringify([badge, nickWrite.status, badgeWrite.code]));
  t.check(!rowOf(offView, 'sn').editable && !rowOf(offView, 'title').editable,
          'B. and the directory table stays read-only',
          JSON.stringify([rowOf(offView, 'sn').editable,
                          rowOf(offView, 'title').editable]));

  const coreOn = turn(touched, 'portalPages.overview.updateCore', true);
  const snWrite = postDir({ attribute: 'sn', values: ['Byron'] });
  const cnWrite = postDir({ attribute: 'cn', values: ['Ada Byron'] });
  const mailWrite = postDir({ attribute: 'mail',
                              values: ['other@poa.example.test'] });
  const secretWrite = postDir({ attribute: 'userPassword',
                                values: ['secret'] });
  const binaryWrite = postDir({ attribute: 'jpegPhoto', values: ['abcd'] });
  const titleOff = postDir({ attribute: 'title', values: ['Poet'] });
  const customDoor = postDir({ attribute: 'badgeColour', values: ['red'] });
  const coreView = overview.overview(caller);
  t.check(coreOn.ok === true && snWrite.status === 200 &&
          JSON.stringify(attributeOf(person, 'sn')) === '["Byron"]' &&
          cnWrite.status === 400 && cnWrite.code === 'STS-PORTAL-0641' &&
          mailWrite.code === 'STS-PORTAL-0641' &&
          secretWrite.code === 'STS-PORTAL-0641' &&
          binaryWrite.code === 'STS-PORTAL-0641' &&
          titleOff.code === 'STS-PORTAL-0640' &&
          customDoor.code === 'STS-PORTAL-0641' &&
          rowOf(coreView, 'sn').editable === true &&
          !rowOf(coreView, 'cn').editable &&
          !rowOf(coreView, 'title').editable &&
          attributeOf(person, 'title').length === 0,
          'C. core on writes sn, refuses cn, mail, a secret, a binary ' +
          'value, an extended attribute and a custom name',
          JSON.stringify([snWrite.status, cnWrite.code, mailWrite.code,
                          titleOff.code, customDoor.code]));

  const coreBack = turn(touched, 'portalPages.overview.updateCore', false);
  const extendedOn = turn(touched,
    'portalPages.overview.updateExtended', true);
  const titleWrite = postDir({ attribute: 'title', values: ['Poet'] });
  const snOff = postDir({ attribute: 'sn', values: ['King'] });
  const extendedView = overview.overview(caller);
  const badgeOn = customOf(extendedView, 'badgeColour');
  const badgeNow = postCustom({ attribute: 'badgeColour',
                                values: ['blue'] });
  t.check(coreBack.ok === true && extendedOn.ok === true &&
          titleWrite.status === 200 &&
          JSON.stringify(attributeOf(person, 'title')) === '["Poet"]' &&
          snOff.status === 403 && snOff.code === 'STS-PORTAL-0640' &&
          JSON.stringify(attributeOf(person, 'sn')) === '["Byron"]' &&
          rowOf(extendedView, 'title').editable === true &&
          !rowOf(extendedView, 'sn').editable &&
          badgeOn && badgeOn.editable === true &&
          badgeNow.status === 200 &&
          JSON.stringify(attributeOf(person, 'badgeColour')) === '["blue"]',
          'D. extended on writes title and a visible custom attribute, ' +
          'and a core attribute stays 0640',
          JSON.stringify([titleWrite.status, snOff.code, badgeNow.status,
                          badgeNow.body]));
  log.debug('Leaving checks().');
}

module.exports = {
  name: 'portal_overview_attributes',
  describe: 'Overview edits core and extended directory attributes only ' +
            'while the matching switch is on (#2452).',
  run: run
};
