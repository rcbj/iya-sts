// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_never_by_operation.js
//
// ===========================================================================
// AN OPERATION BARRED BY NAME IS BARRED HOWEVER ITS SCOPE IS WRITTEN, AND ONE
// BARRED BY ITS IDENTIFIER IS THAT API'S ONLY (#3028, section 23), through
// the real registers, policies and doors.
//
// Two APIs each declare the permissions `shred` and `file` under a base of
// their own. A never list (the realm's `agents.neverOperations`, or an
// agent's own `forbiddenOperations`) names `shred`, or the payroll API's
// `shred` by its whole identifier. A delegation lists both permissions in
// one spelling: the bare name, the identifier, the identifier with its
// scheme and host in upper case, with a trailing `/`, with a query, with a
// fragment, with user information, or with `//` in its path. An identifier
// whose `/` is escaped (`%2F`) names no permission, and nothing bars it.
// Each is asked for at the API's audience and at its permission base (the
// `aud` a token carries), at every door:
//
//   * issue: a token exchange, a GNAP grant, and the last question before
//     an approval is spent;
//   * approval: whether a person may be asked, and an authorization detail;
//   * use: what introspection reads of a token (`agent_renewal.use()`) and
//     of a GNAP token, a refresh, an AuthZEN question and an external
//     authorization check.
//
//   1. with nothing barred, each door answers as it would;
//   2. barred by name, `shred` is refused in every spelling at every door,
//      at either API, and `file` is answered as in 1;
//   3. barred by name on the agent's own list, the same;
//   4. barred by the payroll identifier, the payroll `shred` is refused in
//      every spelling, its bare name included, and the ledger API's `shred`
//      is answered as in 1;
//   5. barred by that identifier on the agent's own list, the same;
//   6. where the permissions cannot be read, a question is refused;
//   7. a token's scope one of whose spellings is barred is not good for it;
//   8. an address's written origin is used only where a parser reads it;
//   9. two applications one folded key names are warned of.
//
// A resource beneath an API (`https://payroll.example/api/records/42`) is
// asked about at every door that takes one, for three of the spellings: it
// is at the API whose base its path begins with.
//
// A door's answer is the code it refused with, `dropped` where it issued
// without that scope, or '' for a yes.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const world = require('./tools/agent_authz_world');

const log = require('bunyan').createLogger({ name: 'agent_never_by_operation',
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
  world.must(require('../common/config').setOverride(key, value), key);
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
  const authzen = require('../authzen/authzen');
  const ext = require('../authzen/ext_authz');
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
  const renewal = require('../oauth-oidc/agent_renewal');
  const issuance = require('../common/agent_issuance');
  const gnap = require('../gnap/gnap_grants');
  const OAuth2 = require('../oauth-oidc/oauth2');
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
      const app = require('../common/applications').get(w.agent.client);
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

// The origin an address wrote is used only where it is the one a URL parser
// reads but for case: a parser reads a `\` as a `/`.
function origins(t) {
  log.debug('Entering origins().');
  const ops = require('../common/agent_operations');
  t.check(ops.writtenOrigin('https://Upper.example/api') ===
    'https://Upper.example', '8. an origin written in capitals is kept');
  t.check(ops.writtenOrigin('https://u@Upper.example/api') ===
    'https://Upper.example', '8. without its user information');
  t.check(ops.writtenOrigin('https://y.example\\@x.example/z') === '',
    '8. an origin a parser reads as another host is not used',
    ops.writtenOrigin('https://y.example\\@x.example/z'));
  const app = ops.applicationAt('https://cee.example\\@Upper.example/api/r');
  t.check(!!app && app.identifier === ORIGIN.application,
    '8. that address is at the host the parser reads',
    app ? app.identifier : 'none');
  log.debug('Leaving origins().');
}

// Two applications whose audiences, and two whose permission bases, differ
// only in how the host is written: a folded lookup finds both, answers the
// first and warns as an exact duplicate does.
function duplicates(t, k) {
  log.debug('Entering duplicates().');
  const applications = require('../common/applications');
  [['nbo-dup-1', 'https://Dup.example/api', 'https://Dup.example/p/'],
    ['nbo-dup-2', 'https://dup.example/api', 'https://dup.example/p/']]
    .forEach(function (one) {
      world.must(k.applications.createApplication({
        identifier: one[0], kind: 'oauth2-client', name: one[0],
        protocols: ['oauth2'], fields: { oauthClientId: [one[0]],
          oauthAudience: [one[1]], oauthPermissionBaseUri: one[2],
          oauthPermission: ['shred|Shred a record'] } }), one[0]);
    });
  const proto = require('bunyan').createLogger({ name: 'probe' })
    .constructor.prototype;
  const warn = proto.warn;
  const logged = [];
  proto.warn = function (msg) {
    logged.push(String(msg));
    return warn.apply(this, arguments);
  };
  let audience = null;
  let base = null;
  let permission = null;
  try {
    audience = applications.forAudienceKey('https://DUP.EXAMPLE/api');
    base = applications.forPermissionBaseKey('https://DUP.EXAMPLE/p/');
    permission = applications.forPermissionKey('https://DUP.EXAMPLE/p/shred');
  } finally {
    proto.warn = warn;
  }
  const warned = (what) => logged.filter((line) =>
    /STS-REG-0026/.test(line) && line.indexOf('the ' + what + ' "') >= 0 &&
    /nbo-dup-1, nbo-dup-2|Dup\.example\/p\/shred, https/.test(line)).length;
  t.check(!!audience && audience.identifier === 'nbo-dup-1' &&
    warned('audience') === 1, '9. two audiences one folded key: the first, ' +
    'and STS-REG-0026', JSON.stringify(logged.filter((line) =>
      /STS-REG-0026/.test(line))));
  t.check(!!base && base.identifier === 'nbo-dup-1' &&
    warned('permission base') === 1, '9. two permission bases one folded ' +
    'key: the first, and STS-REG-0026');
  t.check(!!permission && warned('permission') === 1, '9. two permissions ' +
    'one folded key: one, and STS-REG-0026');
  ['nbo-dup-1', 'nbo-dup-2'].forEach(function (one) {
    k.applications.deleteApplication(one, { actor: 'test' });
  });
  log.debug('Leaving duplicates().');
}

// What a register that cannot be read is refused with.
const UNKNOWN = 'STS-AGENT-0123';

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

// A declared permission that cannot be read refuses the question.
async function unreadable(t, k) {
  log.debug('Entering unreadable().');
  const applications = require('../common/applications');
  const w = delegated(k, PAYROLL, 'identifier');
  const file = SPELLINGS.identifier(PAYROLL, 'file');
  const real = applications.forPermission;
  applications.forPermission = function () {
    throw new Error('the test: the permissions cannot be read');
  };
  // The doors whose question is the verdict's alone. A token exchange reads
  // the permissions before it asks, and is refused there.
  const asked = ['AuthZEN', 'use', 'approval asked', 'refresh'];
  const all = doors(k, w, PAYROLL, file, PAYROLL.audience);
  const got = {};
  try {
    for (const name of asked) {
      got[name] = await all[name]();
    }
  } finally {
    applications.forPermission = real;
  }
  asked.forEach((name) => t.check(!!got[name],
    '6. unreadable permissions refuse: ' + name, JSON.stringify(got[name])));
  // The others read the permissions before they ask, and refuse there. An
  // approval is asked about the operation alone, so the verdict reads them.
  t.equal(got['approval asked'], UNKNOWN, '6. an approval is refused as a ' +
    'verdict nobody can act on');
  log.debug('Leaving unreadable().');
}

// A token whose identifier spelling a never list barred and whose bare
// name the verdict kept is not good for that scope: either spelling barred
// bars it. The verdict is stubbed to drop only the identifier.
async function eitherSpelling(t) {
  log.debug('Entering eitherSpelling().');
  const issuance = require('../common/agent_issuance');
  const renewal = require('../oauth-oidc/agent_renewal');
  const id = PAYROLL.base + 'shred';
  const real = issuance.mayUse;
  issuance.mayUse = function () {
    return { ok: true, refused: null, policy: null, advice: [],
      kept: [{ scope: 'openid' }, { scope: 'shred' },
        { target: PAYROLL.base }],
      dropped: [{ question: { scope: id }, reason: 'never', code: NEVER,
        why: 'the test' }] };
  };
  let got = null;
  try {
    got = renewal.use({ relationshipId: 'a-delegation', sessionId: 's',
      sts_agent: 'urn:uuid:an-agent', scope: 'openid shred',
      aud: PAYROLL.base });
  } finally {
    issuance.mayUse = real;
  }
  t.check(!!got && got.code === '' && got.scope === 'openid',
    '7. the bare name kept and the identifier barred: the token is not ' +
    'good for it', JSON.stringify(got));
  log.debug('Leaving eitherSpelling().');
}

async function run(t) {
  log.debug('Entering run().');
  const k = world.registers();
  await world.inRealm(k, 'nbo', async function () {
    apis(k);
    const realm = { name: 'realm\'s', own: false, bar: barring(k, false) };
    const own = { name: 'agent\'s', own: true, bar: barring(k, true) };
    for (const api of [PAYROLL, LEDGER]) {
      for (const spelling of Object.keys(SPELLINGS)) {
        // The agent's own list is asked of three spellings: it is compared
        // by the same code as the realm's.
        await spelled(t, k, api, spelling, ['bare', 'identifier', 'query']
          .indexOf(spelling) >= 0 ? [realm, own] : [realm]);
      }
    }
    // An API at its bare origin, and one whose host is in capitals: each
    // one's identifier entry is its own, asked at a resource beneath its
    // audience.
    for (const api of [ORIGIN, UPPER]) {
      for (const spelling of Object.keys(SPELLINGS)) {
        await spelled(t, k, api, spelling, DEEP.indexOf(spelling) >= 0
          ? [realm, own] : [realm], api, hosts(api));
      }
    }
    // Beneath ORDB with its host in lower case: ORDB's identifier entry
    // bars it there, and ORDA's does not.
    for (const owner of [ORDB, ORDA]) {
      for (const spelling of DEEP) {
        await spelled(t, k, ORDB, spelling, [realm, own], owner,
          hosts(ORDB));
      }
    }
    origins(t);
    duplicates(t, k);
    await unreadable(t, k);
    await eitherSpelling(t);
  });
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_never_by_operation',
  describe: 'an operation barred by name is barred however its scope is ' +
            'written, and one barred by its identifier is that API\'s ' +
            'only, at every door (#3028)',
  run: run
};
