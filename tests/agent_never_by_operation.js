// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_never_by_operation.js
//
// ===========================================================================
// AN OPERATION BARRED BY NAME IS BARRED HOWEVER ITS SCOPE IS WRITTEN (#3028,
// section 23), through the real registers, policies and doors.
//
// An API declares two permissions, `shred` and `file`, under its base. The
// never list (the realm's `agents.neverOperations`, or an agent's own
// `forbiddenOperations`) names `shred`. A delegation lists the permission in
// one of four spellings: the bare name, the whole identifier, the identifier
// with its scheme and host in upper case, and the identifier with a trailing
// `/`. For each spelling, at every door:
//
//   * issue: a token exchange, and the last question before an approval is
//     spent;
//   * approval: whether a person may be asked about it;
//   * use: what introspection reads of a token (`agent_renewal.use()`), a
//     refresh, an AuthZEN question and an external authorization check;
//
//   1. with nothing barred, each door answers as it would;
//   2. barred by name, `shred` is refused in every spelling at every door,
//      and `file` is answered as in 1;
//   3. barred by an agent's own list, the same.
//
// A door's answer is the code it refused with, `dropped` where it issued
// without that scope, or '' for a yes.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const world = require('./tools/agent_authz_world');

const log = require('bunyan').createLogger({ name: 'agent_never_by_operation',
  level: process.env.LOG_LEVEL || 'info' });

const API = world.RESOURCE;
const BASE = API + '/';
const NEVER_OP = 'agents.neverOperations';
const NEVER = 'STS-AGENT-0710';
const APPLICATION = 'nbo-vault';
const CALLER = { kind: 'application', name: 'nbo-pep', door: 'bearer',
                 identifier: 'nbo-pep', clientId: 'nbo-pep',
                 roles: ['AUTHZEN_PEPS'] };

// The four ways a delegation may write one permission.
const SPELLINGS = Object.freeze({
  bare: (name) => name,
  identifier: (name) => BASE + name,
  // RFC 3986 section 6.2.2.1: the scheme and the host have no case.
  'upper case': (name) => BASE.replace(/^https:\/\/[^/]+/, (whole) =>
    whole.toUpperCase()) + name,
  'trailing slash': (name) => BASE + name + '/'
});

function set(key, value) {
  log.debug('Entering set(). ' + key);
  world.must(require('../common/config').setOverride(key, value), key);
  log.debug('Leaving set().');
}

// The API, its two permissions, and every spelling given a class that runs
// alone: AuthZEN asks the class of an operation as the question writes it,
// so only the never list can refuse here.
function api(k) {
  log.debug('Entering api().');
  world.must(k.applications.createApplication({ identifier: APPLICATION,
    kind: 'oauth2-client', name: APPLICATION, protocols: ['oauth2'],
    fields: { oauthClientId: [APPLICATION], oauthAudience: [API],
      oauthPermissionBaseUri: BASE,
      oauthPermission: ['shred|Shred a record', 'file|File a record'] } }),
  'application');
  const classes = ['read=read', 'openid=read'];
  Object.keys(SPELLINGS).forEach(function (spelling) {
    ['shred', 'file'].forEach(function (name) {
      classes.push(SPELLINGS[spelling](name) + '=read');
    });
  });
  set('agents.operationClasses', classes.join(','));
  log.debug('Leaving api().');
}

// An agent on a delegation that lists both permissions in one spelling.
function delegated(k, spelling) {
  log.debug('Entering delegated(). ' + spelling);
  const both = ['shred', 'file'].map(SPELLINGS[spelling]);
  log.debug('Leaving delegated().');
  return world.ready(k, { scopes: ['openid'].concat(both),
                          operations: ['read'].concat(both) });
}

function external() {
  log.debug('Entering external().');
  const authzen = require('../authzen/authzen');
  const ext = require('../authzen/ext_authz');
  const deps = authzen.AuthzenSurface.defaultDeps();
  const surface = new authzen.AuthzenSurface(Object.assign({}, deps, {
    caller: Object.assign(Object.create(deps.caller), {
      applicationOf: function () {
        return { application: APPLICATION };
      } }) }));
  // The realm's own XACML policy says yes: the agent's verdict is what is
  // asked here.
  surface.decideEvaluation = function () {
    return { outcome: { fault: false, decision: true, why: '',
      xacmlDecision: 'Permit', discharged: [], undischargeable: [],
      obligations: [], obligationProblems: [], advice: [] }, faultCode: '',
    decidedBy: null };
  };
  log.debug('Leaving external().');
  return new ext.ExtAuthz(Object.assign({}, ext.ExtAuthz.defaultDeps(),
    { authzen: function () {
      return surface;
    } }));
}

// Each door's answer about one scope, as `w` would use it.
function doors(k, w, scope) {
  log.debug('Entering doors().');
  const renewal = require('../oauth-oidc/agent_renewal');
  const issuance = require('../common/agent_issuance');
  const OAuth2 = require('../oauth-oidc/oauth2');
  const claims = { agentId: w.agent.urn, relationshipId: w.relationship,
                   sessionId: w.session };
  const asking = Object.assign({ audience: API, audiences: [API],
    hostIds: [w.agent.host], door: 'oauth', grant: '' }, claims);
  const coded = function (refused) {
    return refused ? String(k.errorCodes.codeOf(refused) || 'refused') : '';
  };
  const out = {
    'token exchange': async function () {
      const got = await world.exchange(w, { scope: 'openid ' + scope });
      return got.refused ? String(got.code)
        : (String(got.scope || '').split(' ').indexOf(scope) >= 0 ? ''
          : 'dropped');
    },
    'approval spent': async function () {
      return coded(issuance.mayIssue(Object.assign({ scopes: ['openid'],
        approval: { operation: scope, resource: API } }, asking)));
    },
    'approval asked': async function () {
      return coded(issuance.mayAsk(Object.assign({
        transaction: { operation: scope, resource: API } }, asking)));
    },
    'authorization details': async function () {
      // As the token endpoint asks: what a detail may ride on is judged
      // after.
      const details = [{ type: 'agent_transaction', actions: [scope],
        identifier: API,
        transaction_id: 'tx-' + nodeCrypto.randomBytes(5).toString('hex') }];
      const got = new OAuth2.OAuth2Server(OAuth2.OAuth2Server.defaultDeps())
        .withoutStrayTransaction(await world.exchange(w, { details: details }),
          details);
      return got.refused ? String(got.code) : '';
    },
    'use': async function () {
      const got = renewal.use(Object.assign({ scope: 'openid ' + scope,
        aud: API, sts_agent: w.agent.urn }, claims));
      return got.code || (got.scopes.indexOf(scope) >= 0 ? '' : 'dropped');
    },
    'refresh': async function () {
      const got = renewal.refusal(Object.assign({ renews: {
        scopes: [scope], targets: [API] } }, claims), [w.agent.client]);
      return got ? got.code : '';
    },
    'AuthZEN': async function () {
      return world.ask(k, w.agent.urn, { operation: scope,
        asker: { application: APPLICATION, own: [APPLICATION] } }).code;
    },
    'external authorization': async function () {
      const got = await external().ask(scope, 'api', API, {
        subject: { type: 'agent', id: w.agent.urn },
        agent: { delegation: w.relationship, session: w.session },
        claims: { exp: Math.floor(Date.now() / 1000) + 300 } }, CALLER,
      APPLICATION, 'request-1', null);
      return got ? String(got.code || got.said) : '';
    }
  };
  log.debug('Leaving doors().');
  return out;
}

async function answers(k, w, scope) {
  log.debug('Entering answers().');
  const out = {};
  const all = doors(k, w, scope);
  for (const name of Object.keys(all)) {
    out[name] = await all[name]();
  }
  log.debug('Leaving answers().');
  return out;
}

// What each door answers where nothing refuses: a yes, and for a detail
// whose operation runs alone, that nobody is asked about it.
const YES = Object.freeze({ 'token exchange': '', 'approval spent': '',
  'approval asked': '', 'authorization details': 'STS-AGENT-0490', use: '',
  refresh: '', AuthZEN: '', 'external authorization': '' });

// What each door answers about an operation that is barred: a token is
// issued, or still good, without that scope, and every other door refuses.
const BARRED = Object.freeze({ 'token exchange': 'dropped',
  'approval spent': NEVER, 'approval asked': NEVER,
  'authorization details': NEVER, use: 'dropped', refresh: NEVER,
  AuthZEN: NEVER, 'external authorization': 'access_denied' });

function says(t, got, want, what) {
  log.debug('Entering says().');
  Object.keys(want).forEach(function (door) {
    t.equal(got[door], want[door], what + ': ' + door);
  });
  log.debug('Leaving says().');
}

async function spellings(t, k, number, bar, unbar) {
  log.debug('Entering spellings(). ' + number);
  for (const spelling of Object.keys(SPELLINGS)) {
    const w = delegated(k, spelling);
    const shred = SPELLINGS[spelling]('shred');
    const file = SPELLINGS[spelling]('file');
    const what = number + '. ' + spelling + ' (' + shred + ')';
    if (number === 2) {
      says(t, await answers(k, w, shred), YES, '1. nothing barred, ' +
        spelling + ' (' + shred + ')');
      says(t, await answers(k, w, file), YES, '1. nothing barred, ' +
        spelling + ' (' + file + ')');
    }
    bar(w);
    try {
      says(t, await answers(k, w, shred), BARRED, what + ' is barred');
      says(t, await answers(k, w, file), YES, what + ': ' + file +
        ' is not');
    } finally {
      unbar(w);
    }
  }
  log.debug('Leaving spellings().');
}

async function run(t) {
  log.debug('Entering run().');
  const k = world.registers();
  await world.inRealm(k, 'nbo', async function () {
    api(k);
    t.log.info('=== 1, 2. the realm\'s never list names shred ===');
    await spellings(t, k, 2, () => set(NEVER_OP, 'shred'),
      () => set(NEVER_OP, ''));
    t.log.info('=== 3. the agent\'s own never list names shred ===');
    const own = function (list) {
      return function (w) {
        world.must(k.agents.act('update', { id: w.agent.id,
          forbiddenOperations: list }, 'the-admin'), 'never list');
      };
    };
    await spellings(t, k, 3, own(['shred']), own([]));
  });
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_never_by_operation',
  describe: 'an operation barred by name is barred however its scope is ' +
            'written, at every door (#3028)',
  run: run
};
