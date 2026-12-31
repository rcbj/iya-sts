// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_never_kit.js
//
// ---------------------------------------------------------------------------
// THE APIS, THE SPELLINGS AND THE DOORS OF `tests/agent_never_by_operation*.js`
// (#3028, section 23; #3690). What is asked, and why, is in the header of
// `tests/agent_never_by_operation.js`; the files differ only in which API and
// which owner of the identifier entry they ask about, so that they run beside
// each other and each is well inside the time a file is given.
//
// `inApis()` runs a body in a realm that has every one of the six APIs, in
// every file: an address is resolved among all of them, so a file that left
// out the ones it does not ask about would be asking an easier question.
// ---------------------------------------------------------------------------

const nodeCrypto = require('crypto');
const world = require('./agent_authz_world');

const log = require('bunyan').createLogger({ name: 'agent_never_kit',
  level: process.env.LOG_LEVEL || 'info' });

const NEVER_OP = 'agents.neverOperations';
const NEVER = 'STS-AGENT-0710';
const CALLER = { kind: 'application', name: 'nbo-pep', door: 'bearer',
                 identifier: 'nbo-pep', clientId: 'nbo-pep',
                 roles: ['AUTHZEN_PEPS'] };

// The two APIs: each one's audience, and its permission base.
const PAYROLL = Object.freeze({ application: 'nbo-vault',
  audience: world.RESOURCE, base: world.RESOURCE + '/' });
const LEDGER = Object.freeze({ application: 'nbo-ledger',
  audience: 'https://ledger.example/api',
  base: 'https://ledger.example/api/' });
// An API whose audience is its bare origin, its permissions declared under
// a base elsewhere: a resource beneath it is at it by its origin alone.
const ORIGIN = Object.freeze({ application: 'nbo-origin',
  audience: 'https://cee.example', base: 'https://cee.example/perms/' });
// An API whose audience has a host in capitals, its base elsewhere: an
// audience is matched exactly, so a resource beneath it is at it by the
// origin as written.
const UPPER = Object.freeze({ application: 'nbo-upper',
  audience: 'https://Upper.example/api',
  base: 'https://Upper.example/perms/' });
// Two APIs on one host: one at its bare origin, one at a path beneath it
// whose host is written in capitals. An address beneath the second, its
// host in lower case, is at the second: the nearer prefix, found with the
// host folded, wins over the shorter one found exactly.
const ORDA = Object.freeze({ application: 'nbo-ord-a',
  audience: 'https://ord.example', base: 'https://ord.example/a-perms/' });
const ORDB = Object.freeze({ application: 'nbo-ord-b',
  audience: 'https://Ord.example/api', base: 'https://Ord.example/b-perms/' });

// The ways a delegation may write one permission of one API.
const SPELLINGS = Object.freeze({
  bare: (api, name) => name,
  identifier: (api, name) => api.base + name,
  // RFC 3986 section 6.2.2.1: the scheme and the host have no case.
  'upper case': (api, name) => api.base.replace(/^https:\/\/[^/]+/,
    (whole) => whole.toUpperCase()) + name,
  'trailing slash': (api, name) => api.base + name + '/',
  query: (api, name) => api.base + name + '?v=1',
  fragment: (api, name) => api.base + name + '#v',
  'user information': (api, name) => api.base.replace('https://',
    'https://u@') + name,
  'double slash': (api, name) => api.base + '/' + name,
  // RFC 3986 section 6.2.3: a default port is the same as none, and a
  // host's trailing dot names the same host.
  'default port': (api, name) => api.base.replace(/^(https:\/\/[^/]+)/,
    '$1:443') + name,
  'trailing dot': (api, name) => api.base.replace(/^(https:\/\/[^/]+)/,
    '$1.') + name,
  'escaped slash': (api, name) => api.base.replace(/\/$/, '%2F') + name
});

// Where `/` is escaped, the value names no permission, and is answered as
// though nothing were barred.
const NO_PERMISSION = Object.freeze(['escaped slash']);

function set(key, value) {
  log.debug('Entering set(). ' + key);
  world.must(require('../../common/config').setOverride(key, value), key);
  log.debug('Leaving set().');
}

// Both APIs, their permissions, and every spelling given a class that runs
// alone: AuthZEN asks the class of an operation as the question writes it,
// so only the never list can refuse here.
function apis(k) {
  log.debug('Entering apis().');
  const classes = ['read=read', 'openid=read', 'shred=read', 'file=read'];
  [PAYROLL, LEDGER, ORIGIN, UPPER, ORDA, ORDB].forEach(function (api) {
    world.must(k.applications.createApplication({
      identifier: api.application, kind: 'oauth2-client',
      name: api.application, protocols: ['oauth2'],
      fields: { oauthClientId: [api.application],
        oauthAudience: [api.audience], oauthPermissionBaseUri: api.base,
        oauthPermission: ['shred|Shred a record', 'file|File a record'] } }),
    'application ' + api.application);
    Object.keys(SPELLINGS).filter((one) => one !== 'bare')
      .forEach(function (spelling) {
        ['shred', 'file'].forEach(function (name) {
          classes.push(SPELLINGS[spelling](api, name) + '=read');
        });
      });
  });
  set('agents.operationClasses', classes.join(','));
  log.debug('Leaving apis().');
}

// An agent on a delegation that lists both permissions of one API in one
// spelling, at its audience and at its permission base.
function delegated(k, api, spelling, variants = []) {
  log.debug('Entering delegated(). ' + spelling);
  const both = ['shred', 'file'].map((name) =>
    SPELLINGS[spelling](api, name));
  const places = [api.audience, api.base].concat(variants);
  log.debug('Leaving delegated().');
  return world.ready(k, { scopes: ['openid'].concat(both),
    operations: ['read'].concat(both), audiences: places,
    resources: places });
}

function external(api) {
  log.debug('Entering external().');
  const authzen = require('../../authzen/authzen');
  const ext = require('../../authzen/ext_authz');
  const deps = authzen.AuthzenSurface.defaultDeps();
  const surface = new authzen.AuthzenSurface(Object.assign({}, deps, {
    caller: Object.assign(Object.create(deps.caller), {
      applicationOf: function () {
        return { application: api.application };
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

// Each door's answer about one scope, as `w` would use it at `place`.
function doors(k, w, api, scope, place) {
  log.debug('Entering doors().');
  const renewal = require('../../oauth-oidc/agent_renewal');
  const issuance = require('../../common/agent_issuance');
  const gnap = require('../../gnap/gnap_grants');
  const OAuth2 = require('../../oauth-oidc/oauth2');
  const claims = { agentId: w.agent.urn, relationshipId: w.relationship,
                   sessionId: w.session };
  const asking = Object.assign({ audience: place, audiences: [place],
    hostIds: [w.agent.host], door: 'oauth', grant: '' }, claims);
  const coded = function (refused) {
    return refused ? String(k.errorCodes.codeOf(refused) || 'refused') : '';
  };
  const right = [{ type: 'api', actions: [scope], locations: [place] }];
  const out = {
    'token exchange': async function () {
      const got = await world.exchange(w, { scope: 'openid ' + scope,
        audiences: [place], resources: [place] });
      return got.refused ? String(got.code)
        : (String(got.scope || '').split(' ').indexOf(scope) >= 0 ? ''
          : 'dropped');
    },
    'GNAP grant': async function () {
      const app = require('../../common/applications').get(w.agent.client);
      const got = new gnap.GnapGrants(gnap.GnapGrants.defaultDeps())
        .projectDerived({ client: { identifier: w.agent.client,
          instanceId: w.agent.client } }, app,
        { sub: w.owner.name, username: w.owner.name,
          jti: 'jti-' + nodeCrypto.randomUUID() }, [{ access: right }], {},
        '');
      return got.ok ? ((got.kept.scopes || []).length ? '' : 'dropped')
        : String(got.code);
    },
    'approval spent': async function () {
      return coded(issuance.mayIssue(Object.assign({ scopes: ['openid'],
        approval: { operation: scope, resource: place } }, asking)));
    },
    'approval asked': async function () {
      return coded(issuance.mayAsk(Object.assign({
        transaction: { operation: scope, resource: place } }, asking)));
    },
    'authorization details': async function () {
      // As the token endpoint asks: what a detail may ride on is judged
      // after.
      const details = [{ type: 'agent_transaction', actions: [scope],
        identifier: place,
        transaction_id: 'tx-' + nodeCrypto.randomBytes(5).toString('hex') }];
      const got = new OAuth2.OAuth2Server(OAuth2.OAuth2Server.defaultDeps())
        .withoutStrayTransaction(await world.exchange(w, { details: details,
          audiences: [place], resources: [place] }), details);
      return got.refused ? String(got.code) : '';
    },
    'use': async function () {
      const got = renewal.use(Object.assign({ scope: 'openid ' + scope,
        aud: place, sts_agent: w.agent.urn }, claims));
      return got.code || (got.scopes.indexOf(scope) >= 0 ? '' : 'dropped');
    },
    'GNAP use': async function () {
      const got = renewal.use(Object.assign({ access: right,
        aud: api.application, sts_agent: w.agent.urn }, claims));
      return got.code || (got.scopes.length ? '' : 'dropped');
    },
    'refresh': async function () {
      const got = renewal.refusal(Object.assign({ renews: {
        scopes: [scope], targets: [place] } }, claims), [w.agent.client]);
      return got ? got.code : '';
    },
    'AuthZEN': async function () {
      return world.ask(k, w.agent.urn, { operation: scope, resource: place,
        asker: { application: api.application, own: [api.application] } })
        .code;
    },
    'external authorization': async function () {
      const got = await external(api).ask(scope, 'api', place, {
        subject: { type: 'agent', id: w.agent.urn },
        agent: { delegation: w.relationship, session: w.session },
        claims: { exp: Math.floor(Date.now() / 1000) + 300 } }, CALLER,
      api.application, 'request-1', null);
      return got ? String(got.code || got.said) : '';
    }
  };
  log.debug('Leaving doors().');
  return out;
}

async function answers(k, w, api, scope, place) {
  log.debug('Entering answers().');
  const out = {};
  const all = doors(k, w, api, scope, place);
  for (const name of Object.keys(all)) {
    out[name] = await all[name]();
  }
  log.debug('Leaving answers().');
  return out;
}

// What each door answers at an API's audience where nothing refuses: a yes,
// and for a detail whose operation runs alone, that nobody is asked about
// it.
const YES = Object.freeze({ 'token exchange': '', 'GNAP grant': '',
  'approval spent': '', 'approval asked': '',
  'authorization details': 'STS-AGENT-0490', use: '', 'GNAP use': '',
  refresh: '', AuthZEN: '', 'external authorization': '' });

// What each door answers about an operation that is barred: a token is
// issued, or still good, without that scope, and every other door refuses.
const BARRED = Object.freeze({ 'token exchange': 'dropped',
  'GNAP grant': NEVER, 'approval spent': NEVER, 'approval asked': NEVER,
  'authorization details': NEVER, use: 'dropped', 'GNAP use': NEVER,
  refresh: NEVER, AuthZEN: NEVER, 'external authorization': 'access_denied' });

// A resource beneath an API is asked about by the spellings a delegation
// names its permissions in. A token exchange refuses an address its
// delegation does not list before the never list is asked, and still does;
// every other door is asked about it. A door that refuses the address
// without a never list too (an approval or a GNAP grant at an address the
// delegation does not list; use and AuthZEN at an audience the token names
// only in another spelling of its host) answers the never list's refusal
// or its own, and either refuses; one that allows it must refuse it now.
const DEEP = Object.freeze(['bare', 'identifier', 'query']);
const ASKED_BENEATH = Object.freeze(['GNAP grant', 'approval spent',
  'approval asked', 'authorization details', 'use', 'GNAP use', 'refresh',
  'AuthZEN', 'external authorization']);

function beneath(before, got, listed) {
  log.debug('Entering beneath().');
  const out = Object.assign({}, before);
  // An address the delegation lists is asked at the token exchange too.
  const doors = ASKED_BENEATH.concat(listed ? ['token exchange'] : []);
  doors.forEach(function (door) {
    out[door] = before[door] !== YES[door] && got[door] === before[door]
      ? before[door] : BARRED[door];
  });
  log.debug('Leaving beneath().');
  return out;
}

// An API's audience with its host written another way: in capitals, in
// lower case, with its default port, with a trailing dot. A delegation that
// names it so, and a resource beneath it, are at that API: the host has no
// case, and these name the same host.
function hosts(api) {
  log.debug('Entering hosts().');
  const at = (host) => api.audience.replace(/^https:\/\/[^/]+/,
    'https://' + host);
  const host = api.audience.replace(/^https:\/\//, '').replace(/\/.*$/, '');
  const out = [at(host.toUpperCase()), at(host.toLowerCase()),
    at(host + ':443'), at(host + '.')];
  log.debug('Leaving hosts().');
  return out;
}

function says(t, got, want, what) {
  log.debug('Entering says().');
  Object.keys(want).forEach(function (door) {
    t.equal(got[door], want[door], what + ': ' + door);
  });
  log.debug('Leaving says().');
}

// The realm's never list, or the agent's own.
function barring(k, own) {
  log.debug('Entering barring(). ' + own);
  log.debug('Leaving barring().');
  return function (w, entry) {
    if (own) {
      world.must(k.agents.act('update', { id: w.agent.id,
        forbiddenOperations: entry ? [entry] : [] }, 'the-admin'),
      'never list');
    } else {
      set(NEVER_OP, entry);
    }
  };
}

// One API's permissions in one spelling, at its audience and at its
// permission base, against an entry by name and one by the payroll
// identifier, on one list.
async function spelled(t, k, api, spelling, lists, owner = PAYROLL,
    variants = []) {
  log.debug('Entering spelled(). ' + spelling);
  const w = delegated(k, api, spelling, variants);
  const shred = SPELLINGS[spelling](api, 'shred');
  const file = SPELLINGS[spelling](api, 'file');
  const named = NO_PERMISSION.indexOf(spelling) < 0;
  const places = [api.audience, api.base].concat(DEEP.indexOf(spelling) >= 0
    ? [api.base + 'records/42', api.audience.replace(/\/$/, '') +
      '/records/42'].concat(variants, variants.map((one) =>
        one + '/records/42')) : [])
    .filter((one, i, all) => all.indexOf(one) === i);
  for (const place of places) {
    const deep = place !== api.audience && place !== api.base;
    const where = api.application + ', ' + spelling + ' (' + shred +
      ') at ' + place;
    const before = { shred: await answers(k, w, api, shred, place),
                     file: await answers(k, w, api, file, place) };
    if (deep) {
      // Doors that allow it without a never list, so the list is what
      // refuses there.
      const asked = ASKED_BENEATH.filter((door) =>
        before.shred[door] === YES[door]);
      t.check(asked.length >= 3, '1. asked beneath the API: ' + where,
        asked.join());
    }
    if (place === api.audience) {
      says(t, before.shred, YES, '1. nothing barred: ' + where);
      says(t, before.file, YES, '1. nothing barred: ' + where + ', file');
    }
    for (const list of lists) {
      for (const entry of ['shred', owner.base + 'shred']) {
        const bars = named && (entry === 'shred' || api === owner);
        const number = (entry === 'shred' ? 2 : 4) + (list.own ? 1 : 0);
        const what = number + '. ' + entry + ' on the ' + list.name +
          ' list: ' + where;
        list.bar(w, entry);
        try {
          const got = await answers(k, w, api, shred, place);
          says(t, got,
            !bars ? before.shred : (deep ? beneath(before.shred, got,
              variants.indexOf(place) >= 0) : BARRED),
            what + (bars ? ' is barred' : ' is answered as before'));
          says(t, await answers(k, w, api, file, place), before.file,
            what + ', file is answered as before');
        } finally {
          list.bar(w, '');
        }
      }
    }
  }
  log.debug('Leaving spelled().');
}

// A body in a realm of its own that has the six APIs, handed the registers
// and the two never lists.
async function inApis(body) {
  log.debug('Entering inApis().');
  const k = world.registers();
  await world.inRealm(k, 'nbo', async function () {
    apis(k);
    await body(k, {
      realm: { name: 'realm\'s', own: false, bar: barring(k, false) },
      own: { name: 'agent\'s', own: true, bar: barring(k, true) } });
  });
  log.debug('Leaving inApis().');
}

// Every spelling of one API's permissions, `variants` being its audience
// written other ways. The agent's own list is asked of the three spellings
// of `DEEP`: it is compared by the same code as the realm's.
async function everySpelling(t, k, lists, api, owner, variants) {
  log.debug('Entering everySpelling(). ' + api.application);
  for (const spelling of Object.keys(SPELLINGS)) {
    await spelled(t, k, api, spelling, DEEP.indexOf(spelling) >= 0
      ? [lists.realm, lists.own] : [lists.realm], owner, variants);
  }
  log.debug('Leaving everySpelling().');
}

// Beneath ORDB with its host in lower case, against the identifier entry of
// one of the two APIs on that host.
async function onOneHost(t, k, lists, owner) {
  log.debug('Entering onOneHost(). ' + owner.application);
  for (const spelling of DEEP) {
    await spelled(t, k, ORDB, spelling, [lists.realm, lists.own], owner,
      hosts(ORDB));
  }
  log.debug('Leaving onOneHost().');
}

module.exports = {
  NEVER: NEVER,
  PAYROLL: PAYROLL,
  LEDGER: LEDGER,
  ORIGIN: ORIGIN,
  UPPER: UPPER,
  ORDA: ORDA,
  ORDB: ORDB,
  SPELLINGS: SPELLINGS,
  delegated: delegated,
  doors: doors,
  hosts: hosts,
  inApis: inApis,
  everySpelling: everySpelling,
  onOneHost: onOneHost
};
