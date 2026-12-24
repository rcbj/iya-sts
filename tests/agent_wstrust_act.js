// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_wstrust_act.js
//
// ===========================================================================
// THE WS-TRUST JWT act (#3028). buildToken for the JWT token type nests
// the RST delegates, then issuedAct. Reversing a control fails the
// check that names it. SAML is not asked.
//
// 1. A person DN is not walked. delegatorsOf stays at zero and act.sub
//    stays the delegate nameId, issued by this issuer. Walking that DN,
//    or replacing the delegate, fails it.
// 2. An agent DN under ou=agents with a live parent carries the stored
//    chain. The presented name is absent. The calls are the child, then
//    the parent, then the human, and list is not called. Keeping the
//    presented act, reversing the chain, or listing, fails it.
// 3. That agent with no live parent keeps the presented act, and
//    delegatorsOf was called. Dropping the act, or not asking, fails it.
// 4. A throw from delegatorsOf still returns a token whose act.sub is
//    the delegate. The throw is not the failure. An escaping throw, or
//    a replaced act, fails it.
// 5. delegatorsOf and list are the real functions again. A stub left
//    in place fails it.
// ===========================================================================

delete process.env.CONFIG_FILE;

const wstrust = require('../ws-trust/wstrust');
const delegations = require('../common/agent_delegations');

const log = require('bunyan').createLogger({
  name: 'agent_wstrust_act',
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
const EVIL_ISS = 'https://evil.example';
const FUTURE = '2099-01-01T00:00:00Z';
const JWT = 'urn:ietf:params:oauth:token-type:jwt';
const AUDIENCE = 'https://tool.example/api';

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

function claimsOf(xml) {
  log.debug('Entering claimsOf().');
  const text = typeof xml === 'string' ? xml : '';
  const close = '</wsse:BinarySecurityToken>';
  const end = text.indexOf(close);
  const start = text.lastIndexOf('>', end);
  let claims = null;
  if (end > start && start >= 0) {
    const token = text.slice(start + 1, end).trim();
    const parts = token.split('.');
    if (parts.length >= 2 && parts[1]) {
      try {
        claims = JSON.parse(Buffer.from(parts[1], 'base64url')
          .toString('utf8'));
      } catch (e) {
        // Not a compact JWS payload. The case wants the claims, so a
        // decode failure is no act and the check fails it.
        log.debug('Caught in claimsOf(): ' + ((e && e.message) || e));
        claims = null;
      }
    }
  }
  log.debug('Leaving claimsOf().');
  return claims;
}

function tokenFor(subject) {
  log.debug('Entering tokenFor().');
  let built = null;
  let failed = '';
  const delegates = [{ nameId: EVIL }];
  try {
    built = wstrust.buildToken(JWT, subject, AUDIENCE, 5,
      '', delegates, '', undefined, ISS);
  } catch (e) {
    // A throw is a failed issuance. The case asserts the token, so
    // the error is recorded and the check fails it. It is not skipped.
    log.debug('Caught in tokenFor(): ' + ((e && e.message) || e));
    failed = (e && e.message) || String(e);
    built = null;
  }
  const claims = built ? claimsOf(built.xml) : null;
  log.debug('Leaving tokenFor().');
  return { built: built, failed: failed, claims: claims };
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

function person(t, state) {
  log.debug('Entering person().');
  t.log.info('=== 1. a person DN is not walked ===');
  state.calls.length = 0;
  emptyOf(state);
  const got = tokenFor(H);
  const act = got.claims && got.claims.act;
  t.check(!got.failed && state.calls.length === 0 && !!act &&
    typeof act === 'object' && !Array.isArray(act) &&
    act.sub === EVIL && act.iss === ISS,
    '1. a person DN does not call delegatorsOf and act names the ' +
    'delegate',
    JSON.stringify(act) + ' calls=' + state.calls.join(',') + ' ' +
    got.failed);
  log.debug('Leaving person().');
}

function liveParent(t, state) {
  log.debug('Entering liveParent().');
  t.log.info('=== 2. an agent DN with a live parent ===');
  state.calls.length = 0;
  state.lists = 0;
  liveOf(state);
  const got = tokenFor(C_DN);
  const act = got.claims && got.claims.act;
  const want = {
    sub: P,
    iss: ISS,
    act: { sub: H, iss: ISS }
  };
  const text = JSON.stringify(act || null);
  const calls = state.calls.join(',');
  t.check(!got.failed && text === JSON.stringify(want) &&
    text.indexOf(EVIL) < 0 && text.indexOf(EVIL_ISS) < 0 &&
    calls === [C_DN, P, H].join(',') && state.lists === 0,
    '2. the stored chain replaces the presented act and the walk ' +
    'does not list',
    text + ' ' + calls + ' lists=' + state.lists + ' ' + got.failed);
  log.debug('Leaving liveParent().');
}

function noParent(t, state) {
  log.debug('Entering noParent().');
  t.log.info('=== 3. an agent DN with no live parent ===');
  state.calls.length = 0;
  emptyOf(state);
  const got = tokenFor(C_DN);
  const act = got.claims && got.claims.act;
  t.check(!got.failed && state.calls.length > 0 && !!act &&
    act.sub === EVIL,
    '3. no live parent keeps the presented act and delegatorsOf ' +
    'was called',
    JSON.stringify(act) + ' calls=' + state.calls.join(',') + ' ' +
    got.failed);
  log.debug('Leaving noParent().');
}

function threw(t) {
  log.debug('Entering threw().');
  t.log.info('=== 4. delegatorsOf throws ===');
  throwOf();
  const got = tokenFor(C_DN);
  const act = got.claims && got.claims.act;
  t.check(!got.failed && !!got.built && !!act && act.sub === EVIL,
    '4. a throw from delegatorsOf still returns a token whose ' +
    'act.sub is the delegate',
    JSON.stringify(act) + ' ' + got.failed);
  log.debug('Leaving threw().');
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
    person(t, state);
    liveParent(t, state);
    noParent(t, state);
    threw(t);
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
  name: 'agent_wstrust_act',
  describe: 'WS-Trust JWT act is the stored agent chain (#3028), ' +
    'not the RST delegates, and only for an agent',
  run: run
};
