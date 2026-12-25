// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_wstrust_saml.js
//
// ===========================================================================
// THE WS-TRUST SAML DELEGATES (#3028). buildToken for SAML 2.0 and
// SAML 1.1 asks issuedAct. SAML names parties least to most recent,
// so the stored chain for child C, parent P and human H is H then P.
// The subject is not an entry. Reversing a control fails the check
// that names it. The JWT token type is not asked.
//
// xmlEscape leaves H, P and EVIL unchanged: none holds `&`, `<`,
// `>`, `"` or `'`. The document text is the nameId. The same
// extraction reads every case: SAML 2.0 each del:Delegate NameID,
// SAML 1.1 each AttributeValue of the delegates attribute the model
// names (wst.delegates).
//
// 1. A person DN is not walked. delegatorsOf stays at zero, list is
//    not called, and the delegate values are the RST's (EVIL).
// 2. An agent DN under ou=agents with a live parent names H then P.
//    EVIL is absent. The calls are the child, then the parent, then
//    the human, and list is not called.
// 3. That agent with no rows keeps the RST delegate, and
//    delegatorsOf was called. Listing the store fails it.
// 4. A throw from delegatorsOf still returns a token whose delegate
//    is the RST's. The throw is not skipped.
// 5. delegatorsOf and list are the real functions again, after both
//    token types. A stub left in place fails it.
// ===========================================================================

delete process.env.CONFIG_FILE;

const wstrust = require('../ws-trust/wstrust');
const delegations = require('../common/agent_delegations');
const WsModel = require('../ws-trust/ws_model');

const log = require('bunyan').createLogger({
  name: 'agent_wstrust_saml',
  level: process.env.LOG_LEVEL || 'info'
});

const BASE = 'dc=example,dc=com';
const H = 'uid=helen,ou=users,' + BASE;
const P = 'urn:uuid:00000000-0000-4000-8000-0000000000aa';
const C = 'urn:uuid:00000000-0000-4000-8000-0000000000cc';
const C_DN = 'cn=00000000-0000-4000-8000-0000000000cc,ou=agents,' +
  BASE;
const CLIENT_URN = 'urn:sts:client:portal';
const ISS = 'https://idp.example/realm';
const EVIL = 'urn:uuid:00000000-0000-4000-8000-0000000000ee';
const FUTURE = '2099-01-01T00:00:00Z';
const AUDIENCE = 'https://tool.example/api';
const SAML2 = WsModel.term('wst.tokenType', 'saml2');
const SAML11 = WsModel.term('wst.tokenType', 'saml11');
const DELEGATES_NAME = WsModel.term('wst.delegates', 'attributeName');
const DELEGATES_NS = WsModel.term('wst.delegates', 'attributeNamespace');
const TYPES = [
  { label: 'SAML 2.0', tokenType: SAML2 },
  { label: 'SAML 1.1', tokenType: SAML11 }
];

function hop(delegator, delegate, extra) {
  log.debug('Entering hop().');
  const body = {
    delegator: delegator,
    delegate: delegate,
    status: 'active',
    expiresAt: FUTURE
  };
  const over = extra || {};
  Object.keys(over).forEach(function (key) {
    if (over[key] === null) {
      delete body[key];
    } else {
      body[key] = over[key];
    }
  });
  log.debug('Leaving hop().');
  return body;
}

function attrEquals(attrs, key, value) {
  log.debug('Entering attrEquals().');
  const needle = key + '="' + value + '"';
  const yes = String(attrs || '').indexOf(needle) >= 0;
  log.debug('Leaving attrEquals(). ' + yes);
  return yes;
}

function saml2Names(xml) {
  log.debug('Entering saml2Names().');
  const names = [];
  const re = /<del:Delegate\b[^>]*>\s*<saml:NameID\b[^>]*>([^<]*)</g;
  let found = re.exec(xml);
  while (found) {
    names.push(found[1]);
    found = re.exec(xml);
  }
  log.debug('Leaving saml2Names(). ' + names.length);
  return names;
}

function saml11Names(xml) {
  log.debug('Entering saml11Names().');
  const names = [];
  const re = /<saml:Attribute\b([^>]*)>([\s\S]*?)<\/saml:Attribute>/g;
  const values = /<saml:AttributeValue\b[^>]*>([^<]*)<\//g;
  let found = re.exec(xml);
  while (found) {
    if (attrEquals(found[1], 'AttributeName', DELEGATES_NAME) &&
        attrEquals(found[1], 'AttributeNamespace', DELEGATES_NS)) {
      let one = values.exec(found[2]);
      while (one) {
        names.push(one[1]);
        one = values.exec(found[2]);
      }
      values.lastIndex = 0;
    }
    found = re.exec(xml);
  }
  log.debug('Leaving saml11Names(). ' + names.length);
  return names;
}

function namesOf(tokenType, xml) {
  log.debug('Entering namesOf().');
  let names = [];
  if (tokenType === SAML11) {
    names = saml11Names(xml);
  } else if (tokenType === SAML2) {
    names = saml2Names(xml);
  }
  log.debug('Leaving namesOf(). ' + names.length);
  return names;
}

function tokenFor(tokenType, subject) {
  log.debug('Entering tokenFor().');
  let built = null;
  let failed = '';
  const delegates = [{ nameId: EVIL }];
  try {
    built = wstrust.buildToken(tokenType, subject, AUDIENCE, 5,
      '', delegates, '', undefined, ISS);
  } catch (e) {
    // A throw is a failed issuance. The case asserts the token, so
    // the error is recorded and the check fails it. It is not skipped.
    log.debug('Caught in tokenFor(): ' + ((e && e.message) || e));
    failed = (e && e.message) || String(e);
    built = null;
  }
  const xml = built && typeof built.xml === 'string' ? built.xml : '';
  const names = xml ? namesOf(tokenType, xml) : [];
  log.debug('Leaving tokenFor().');
  return { built: built, failed: failed, names: names };
}

function emptyOf(state) {
  log.debug('Entering emptyOf().');
  delegations.delegatorsOf = function (who) {
    state.calls.push(who);
    return { ok: true, authority: false, relationships: [] };
  };
  log.debug('Leaving emptyOf().');
}

function liveOf(state) {
  log.debug('Entering liveOf().');
  delegations.delegatorsOf = function (who) {
    state.calls.push(who);
    let relationships = [];
    if (who === C || who === C_DN) {
      relationships = [hop(CLIENT_URN, C), hop(P, C)];
    } else if (who === P) {
      relationships = [hop(H, P)];
    }
    return {
      ok: true,
      authority: false,
      relationships: relationships
    };
  };
  log.debug('Leaving liveOf().');
}

function throwOf() {
  log.debug('Entering throwOf().');
  delegations.delegatorsOf = function () {
    throw new Error('down');
  };
  log.debug('Leaving throwOf().');
}

function person(t, state, spec) {
  log.debug('Entering person().');
  t.log.info('=== 1. ' + spec.label + ' a person DN is not walked ===');
  state.calls.length = 0;
  state.lists = 0;
  emptyOf(state);
  const got = tokenFor(spec.tokenType, H);
  const names = got.names;
  t.check(!got.failed && !!got.built && state.calls.length === 0 &&
    state.lists === 0 &&
    JSON.stringify(names) === JSON.stringify([EVIL]),
    '1. ' + spec.label + ' a person DN does not call delegatorsOf ' +
    'and the delegate is the RST name',
    JSON.stringify(names) + ' calls=' + state.calls.join(',') +
    ' lists=' + state.lists + ' ' + got.failed);
  log.debug('Leaving person().');
}

function liveParent(t, state, spec) {
  log.debug('Entering liveParent().');
  t.log.info('=== 2. ' + spec.label +
    ' an agent DN with a live parent ===');
  state.calls.length = 0;
  state.lists = 0;
  liveOf(state);
  const got = tokenFor(spec.tokenType, C_DN);
  const names = got.names;
  const text = JSON.stringify(names);
  const calls = state.calls.join(',');
  t.check(!got.failed && text === JSON.stringify([H, P]) &&
    text.indexOf(EVIL) < 0 &&
    calls === [C_DN, P, H].join(',') && state.lists === 0,
    '2. ' + spec.label + ' the stored chain is H then P and the ' +
    'walk does not list',
    text + ' ' + calls + ' lists=' + state.lists + ' ' + got.failed);
  log.debug('Leaving liveParent().');
}

function noParent(t, state, spec) {
  log.debug('Entering noParent().');
  t.log.info('=== 3. ' + spec.label +
    ' an agent DN with no live parent ===');
  state.calls.length = 0;
  state.lists = 0;
  emptyOf(state);
  const got = tokenFor(spec.tokenType, C_DN);
  const names = got.names;
  t.check(!got.failed && state.calls.length > 0 && state.lists === 0 &&
    JSON.stringify(names) === JSON.stringify([EVIL]),
    '3. ' + spec.label + ' no rows keeps the RST delegate and ' +
    'delegatorsOf was called',
    JSON.stringify(names) + ' calls=' + state.calls.join(',') +
    ' lists=' + state.lists + ' ' + got.failed);
  log.debug('Leaving noParent().');
}

function threw(t, state, spec) {
  log.debug('Entering threw().');
  t.log.info('=== 4. ' + spec.label + ' delegatorsOf throws ===');
  state.calls.length = 0;
  state.lists = 0;
  throwOf();
  const got = tokenFor(spec.tokenType, C_DN);
  const names = got.names;
  t.check(!got.failed && !!got.built && state.lists === 0 &&
    JSON.stringify(names) === JSON.stringify([EVIL]),
    '4. ' + spec.label + ' a throw from delegatorsOf still returns ' +
    'a token whose delegate is the RST name',
    JSON.stringify(names) + ' lists=' + state.lists + ' ' +
    got.failed);
  log.debug('Leaving threw().');
}

function casesFor(t, state, spec) {
  log.debug('Entering casesFor().');
  person(t, state, spec);
  liveParent(t, state, spec);
  noParent(t, state, spec);
  threw(t, state, spec);
  log.debug('Leaving casesFor().');
}

function run(t) {
  log.debug('Entering run().');
  const previousOf = delegations.delegatorsOf;
  const previousList = delegations.list;
  const state = { calls: [], lists: 0 };
  try {
    delegations.list = function () {
      state.lists += 1;
      return { ok: true, authority: false, relationships: [] };
    };
    TYPES.forEach(function (spec) {
      casesFor(t, state, spec);
    });
  } finally {
    delegations.delegatorsOf = previousOf;
    delegations.list = previousList;
  }
  t.check(delegations.delegatorsOf === previousOf &&
    delegations.list === previousList,
    '5. delegatorsOf and list are restored',
    typeof delegations.delegatorsOf);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_wstrust_saml',
  describe: 'WS-Trust SAML delegates are the stored agent chain ' +
    '(#3028), least to most recent, and a person keeps the RST ' +
    'delegates',
  run: run
};
