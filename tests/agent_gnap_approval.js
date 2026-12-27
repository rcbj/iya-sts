// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_gnap_approval.js
//
// ===========================================================================
// ONE GNAP GRANT, MANY APPROVED TRANSACTIONS (#3028, sections 12 and 13).
//
// The real grant engine, grant store, request parser, approvals and standing
// approvals. What a signature, a policy, a token format and the delegation
// register would answer is stood in for; `sts_agent_gnap_approval.js` has
// those over HTTP.
//
//   A  the request: one whole transaction, on one token, and never in a
//      resource set
//   B  a release asks a person and waits; approved, the token says what was
//      approved, lives as long as that needs, and is issued once
//   C  a modification asks for the next transaction on the same grant, and
//      a refused one ends nothing
//   D  a standing approval answers a run at once; outside it the grant is
//      pending again
//   E  a transaction with no approval to spend, and an approval with no
//      transaction, issue nothing
//   F  a hold keeps the grant, an ended delegation ends it, and a standing
//      approval hears of the error
//   G  a derived grant waits, and is refused once the original token ended
//   H  a claim store nobody can ask: 503, the grant goes on, and the same
//      transaction is issued once the store is back
// ===========================================================================

delete process.env.CONFIG_FILE;

const errorCodes = require('../common/error_codes');
const HttpStatus = require('../common/http_status');
const approvals = require('../common/agent_approvals');
const standing = require('../common/agent_standing');
const kit = require('./tools/agent_standing_kit');
const holds = require('../common/agent_holds');
const renewal = require('../oauth-oidc/agent_renewal');
const issuance = require('../common/agent_issuance');
const store = require('../gnap/gnap_store');
const request = require('../gnap/gnap_request');
const Grants = require('../gnap/gnap_grants').GnapGrants;

const log = require('bunyan').createLogger({ name: 'agent_gnap_approval',
  level: process.env.LOG_LEVEL || 'info' });

const TYPE = 'agent_transaction';
const AGENT = 'urn:uuid:99999999-9999-4999-8999-999999999999';
const HELD = holds.constructor.CODE_HELD;
const REQ = { method: 'POST', headers: {}, get: function () {
  return '';
} };

const state = { approval: 'ciba', stopped: '', alive: null, minted: [],
                noted: [], toldOf: [] };
let ids = 0;

function right() {
  log.debug('Entering right().');
  log.debug('Leaving right().');
  return { type: 'crm', actions: ['read'], locations: ['https://crm.test'] };
}

function transaction(id, over) {
  log.debug('Entering transaction().');
  log.debug('Leaving transaction().');
  return Object.assign({ type: TYPE, transaction_id: id,
    actions: ['export'], identifier: 'https://crm.test/contacts',
    details: { format: 'csv' } }, over || {});
}

function next() {
  log.debug('Entering next().');
  ids += 1;
  log.debug('Leaving next().');
  return 'gnap-run-' + ids;
}

function engine() {
  log.debug('Entering engine().');
  const real = Grants.defaultDeps();
  const deps = Object.assign({}, real, {
    gate: Object.assign({}, real.gate, { check: function () {
      return { allowed: true };
    } }),
    rights: Object.assign({}, real.rights, {
      STAGES: real.rights.STAGES,
      owners: function () {
        return Promise.resolve({});
      },
      conformanceRefusal: function () {
        return null;
      },
      limitsRaised: function () {
        return null;
      },
      judge: function (tokens) {
        return { ok: true, tokens: tokens, narrowed: [],
                 requirement: { byRight: {} } };
      }
    }),
    revocation: Object.assign({}, real.revocation, {
      tokenProblem: function () {
        return null;
      },
      revokeTokens: function (grant) {
        grant.tokens.forEach(function (jti) {
          state.minted.forEach(function (one) {
            one.revoked = one.revoked || one.model.jti === jti;
          });
        });
        return grant.tokens.length;
      }
    }),
    signals: { grantModified: function () {} },
    delegation: Object.assign({}, real.delegation, {
      actorChainFor: function () {
        return { ok: true, act: null };
      },
      decide: function () {
        return { ok: true, decided: [] };
      },
      record: function (question, decided, outcome, tokens) {
        state.recorded = tokens;
      }
    }),
    tokens: Object.assign({}, real.tokens, {
      isRevokedJti: function () {
        return false;
      },
      mint: function (format, model) {
        state.minted.push({ model: model, revoked: false });
        return Promise.resolve({ value: 'minted-' + state.minted.length });
      }
    })
  });
  const made = new Grants(deps);
  // The delegation register's answers.
  made.callerAgent = function () {
    return { ok: true, agentId: AGENT, name: 'app' };
  };
  made.agentRefusal = function (grant, app, bound) {
    return state.stopped && bound ? made.refusal(state.stopped, 'Stopped.',
      'request_denied', 403) : null;
  };
  made.noResourceServerRefusal = function () {
    return null;
  };
  made.unregisteredLocationRefusal = function () {
    return null;
  };
  made.resourceServersFor = function () {
    return ['https://crm.test'];
  };
  made.chooseFormat = function () {
    return 'jwt-signed';
  };
  made.projectDerived = function (grant, app, existing) {
    state.existing = existing;
    const out = { applies: true, ok: true, code: '', why: '',
      kept: { scopes: ['read'], targets: ['https://crm.test'] },
      situation: 'agent-for-person',
      relationshipId: state.rel, sessionId: 'session-1' };
    return state.approval === 'none' ? out : Object.assign(out, {
      approval: { relationship: { id: state.rel, approval: state.approval },
                  agentId: AGENT, hostId: 'host-1', risk: 'LOW',
                  audiences: ['https://crm.test'] } });
  };
  log.debug('Leaving engine().');
  return made;
}

// The approvals' own surroundings: alice may answer everything.
function surround() {
  log.debug('Entering surround().');
  // The files after this one in the process have the real ones back.
  const before = { deps: Object.assign({}, approvals.deps),
    standing: Object.assign({}, standing.deps), root: renewal.root,
    ended: renewal.ended, mayIssue: issuance.mayIssue,
    mayAsk: issuance.mayAsk };
  state.rel = 'rel-gnap-' + Date.now();
  Object.assign(approvals.deps, {
    covers: function () {
      return true;
    },
    kindOf: function () {
      return 'ciba';
    },
    ended: function () {
      return null;
    },
    approvers: { of: function () {
      return { person: 'alice', group: '' };
    }, agents: function () {
      return ['urn:uuid:one'];
    }, nameOf: function () {
      return '';
    }, available: function () {
      return true;
    } },
    mail: function () {
      return { send: function () {} };
    },
    // Its agent is in no register.
    schemas: function () {
      return require('./tools/agent_schemas_open');
    }
  });
  Object.assign(standing.deps, kit.deps({ policy: kit.CHOOSING }));
  const note = standing.noteError.bind(standing);
  standing.noteError = function (id, code) {
    state.noted.push(code);
    state.toldOf.push(id);
    return note(id, code);
  };
  renewal.root = function () {
    return 'uid=alice';
  };
  renewal.ended = function () {
    return state.alive;
  };
  // What may still be issued at the spend: `agent_token_approval.js`.
  issuance.mayIssue = function () {
    return null;
  };
  issuance.mayAsk = function () {
    return null;
  };
  log.debug('Leaving surround().');
  return function () {
    Object.assign(approvals.deps, before.deps);
    Object.assign(standing.deps, before.standing);
    delete standing.noteError;
    Object.assign(renewal, { root: before.root, ended: before.ended });
    issuance.mayIssue = before.mayIssue;
    issuance.mayAsk = before.mayAsk;
  };
}

function parsed(body) {
  log.debug('Entering parsed().');
  log.debug('Leaving parsed().');
  return request.parseModification({ access_token: body });
}

function made(id, over, details) {
  log.debug('Entering made().');
  const asked = parsed({ access: [right()].concat(id
    ? [transaction(id, details)] : []) }).request;
  const grant = store.newGrant(Object.assign({
    state: 'pending',
    request: { tokens: asked.tokens, multiple: false,
               transaction: asked.transaction },
    ro: { username: 'alice', sessionId: null, amr: [] },
    approval: 'interaction', tokens: [],
    client: { identifier: 'app', key: { proof: 'httpsig', jwk: {} } },
    grantEndpoint: 'https://sts.test/gnap' }, over || {}));
  store.decide(grant, { approved: true, tokens: asked.tokens,
                        subject: false });
  store.issueContinuation(grant);
  store.saveGrant(grant, 'made');
  log.debug('Leaving made().');
  return grant;
}

function asks(grants, grant, id, over) {
  log.debug('Entering asks().');
  log.debug('Leaving asks().');
  return grants.modifyGrant(REQ, grant, { json: { access_token: {
    access: [right(), transaction(id, over)] } } });
}

function answer(id, approve, terms) {
  log.debug('Entering answer().');
  const row = approvals.waitingFor('alice').filter(function (one) {
    return one.transactionId === id;
  })[0];
  log.debug('Leaving answer().');
  return approvals.answer(row && row.id, 'alice', approve, terms || {});
}

function brief(value) {
  log.debug('Entering brief().');
  log.debug('Leaving brief().');
  return JSON.stringify(value).slice(0, 500);
}

// Refused with a code, and the grant can go on.
function kept(result, code) {
  log.debug('Entering kept().');
  log.debug('Leaving kept().');
  return result.ok === false && errorCodes.codeOf(result) === code &&
    !!(result.extra && result.extra.continue);
}

function requests(t) {
  log.debug('Entering requests().');
  const good = parsed({ access: [right(), transaction('t1')] });
  t.check(good.ok && good.request.transaction.transaction_id === 't1' &&
    brief(good.request.tokens).indexOf(TYPE) < 0,
  'A. the transaction is read and is no right of the request',
  brief(good));
  const refused = function (body, what) {
    const got = parsed(body);
    t.check(!got.ok && errorCodes.codeOf(got) === 'STS-AGENT-0490',
      'A. refused: ' + what, brief(got));
  };
  refused({ access: [right(), transaction('t1'), transaction('t2')] },
    'two transactions');
  refused({ access: [right(), transaction('t1', { note: 'x' })] },
    'a member nobody would be shown');
  refused([{ label: 'a', access: [right(), transaction('t1')] },
           { label: 'b', access: [right()] }], 'one of two tokens');
  const set = request.parseRegistration({
    access: [transaction('t1')], resource_server: 'rs' });
  t.check(!set.ok && errorCodes.codeOf(set) === 'STS-AGENT-0490',
    'A. refused: a resource set that holds one', brief(set));
  log.debug('Leaving requests().');
}

async function once(t, grants) {
  log.debug('Entering once().');
  const id = next();
  const grant = made(id);
  const first = await grants.settle(REQ, grant);
  t.check(first.ok && !first.body.access_token && first.body.continue &&
    grant.state === 'pending' && !state.minted.length,
  'B. nothing is issued until a person answered', brief(first));
  t.check(first.body.continue.wait * 59 >= 3600, 'B. the wait lets the ' +
    'polls last as long as the request does', first.body.continue.wait);
  const again = await grants.settle(REQ, grant);
  t.check(again.ok && !again.body.access_token &&
    grant.state === 'pending' && approvals.waitingFor('alice')
    .filter(function (one) {
      return one.transactionId === id;
    }).length === 1, 'B. a poll asks nobody again', brief(again));
  await answer(id, true);
  const given = await grants.settle(REQ, grant);
  const access = given.body.access_token && given.body.access_token.access;
  t.check(!!access && access.length === 2 && access[1].type === TYPE &&
    access[1].transaction_id === id && access[1].details.format === 'csv' &&
    given.body.access_token.expires_in <= 300 && grant.state === 'approved',
  'B. approved, the token carries what was approved and is short',
  brief(given));
  t.check(brief(state.minted[0].model.access) === brief(access) &&
    brief(grant.approvedAccess).indexOf(TYPE) < 0,
  'B. in the token itself, and not among the grant\'s rights');
  t.check(kept(await asks(grants, grant, id), 'STS-AGENT-0495') &&
    state.minted.length === 1, 'B. it is spent once');
  log.debug('Leaving once().');
  return grant;
}

// What a resource server is told of the token, by what the delegation still
// passes on.
function told(t, grants) {
  log.debug('Entering told().');
  const id = next();
  const access = [right(), transaction(id)];
  const kept = function (scopes, targets) {
    return JSON.stringify(grants.accessWithin(access,
      { scopes: scopes, targets: targets }));
  };
  t.equal(kept(['read'], ['https://crm.test']), JSON.stringify(access),
    'B. a resource server is told what was approved');
  t.equal(kept(['write'], ['https://crm.test']), '[]',
    'B. and nothing once no right is left beside it');
  t.equal(kept(['read'], ['https://other.test']), '[]',
    'B. nor when the right is for another place');
  t.equal(JSON.stringify(grants.accessWithin([transaction(id)],
    { scopes: ['export'], targets: ['https://crm.test/contacts'] })), '[]',
  'B. an action is not a scope');
  t.equal(JSON.stringify(grants.accessWithin(['read', 'write'],
    { scopes: ['read'], targets: [] })), '["read"]',
  'B. a right that is a reference is kept or not');
  log.debug('Leaving told().');
}

async function another(t, grants, grant) {
  log.debug('Entering another().');
  const denied = next();
  const asked = await asks(grants, grant, denied);
  t.check(asked.ok && !asked.body.access_token && asked.body.continue &&
    grant.state === 'pending', 'C. the next one is asked about on the same ' +
    'grant', brief(asked));
  t.check(state.minted[0].revoked === false, 'C. the token of the one ' +
    'before is left alone');
  await answer(denied, false);
  const no = await grants.settle(REQ, grant);
  t.check(kept(no, 'STS-AGENT-0493') && no.gnapError === 'user_denied' &&
    grant.state === 'approved', 'C. denied: the client is told, and the ' +
    'grant goes on', brief(no));
  const wider = await grants.modifyGrant(REQ, grant, { json: {
    access_token: { access: [{ type: 'crm', actions: ['read', 'write'],
      locations: ['https://crm.test'] }, transaction(next())] } } });
  t.check(errorCodes.codeOf(wider) === 'STS-GNAP-0141', 'C. a right nobody ' +
    'approved is not added with a transaction', brief(wider));
  log.debug('Leaving another().');
}

async function repeats(t, grants, grant) {
  log.debug('Entering repeats().');
  const first = next();
  await asks(grants, grant, first);
  const said = await answer(first, true, { standing: { days: 7, runs: 5 } });
  t.check(said.ok === true && !!said.standing, 'D. approved and let repeat',
    brief(said));
  const given = await grants.settle(REQ, grant);
  t.check(!!given.body.access_token, 'D. the first run', brief(given));
  const run = await asks(grants, grant, next());
  t.check(run.ok && !!run.body.access_token && grant.state === 'approved',
    'D. the next run is in the answer to the modification', brief(run));
  const outside = await asks(grants, grant, next(),
    { details: { format: 'xls' } });
  t.check(outside.ok && !outside.body.access_token &&
    outside.body.continue && grant.state === 'pending',
  'D. outside the limits the grant is pending again', brief(outside));
  log.debug('Leaving repeats().');
  return said.standing.id;
}

async function strays(t, grants) {
  log.debug('Entering strays().');
  const count = state.minted.length;
  const bare = made('');
  state.noted.length = 0;
  t.check(kept(await grants.settle(REQ, bare), 'STS-AGENT-0490'),
    'E. an approval with no transaction');
  t.equal(state.noted.join(), 'STS-AGENT-0490',
    'E. which its standing approvals are told');
  state.approval = 'none';
  const stray = made(next());
  t.check(kept(await grants.settle(REQ, stray), 'STS-AGENT-0490') &&
    state.minted.length === count, 'E. a transaction nobody is asked about');
  state.approval = 'ciba';
  log.debug('Leaving strays().');
}

async function stops(t, grants, standingId) {
  log.debug('Entering stops().');
  // Outside the standing approval, so a person has to be asked.
  const other = { details: { format: 'xls' } };
  const grant = made(next(), {}, other);
  await grants.settle(REQ, grant);
  t.equal(grant.state, 'pending', 'F. it waits');
  // What the policies say of a delegation that is held: that, and not that
  // it is over.
  state.stopped = HELD;
  state.alive = HELD;
  t.check(kept(await grants.settle(REQ, grant), HELD) &&
    grant.state === 'approved', 'F. a hold leaves the grant');
  state.stopped = '';
  state.alive = null;
  t.check((await asks(grants, grant, next(), other)).ok === true,
    'F. which goes on when it is lifted');
  t.equal(standing.get(standingId).state, 'active',
    'F. a hold ends no standing approval');
  state.stopped = 'STS-AGENT-0352';
  state.alive = 'STS-AGENT-0395';
  const over = await grants.settle(REQ, grant);
  t.check(errorCodes.codeOf(over) === 'STS-AGENT-0352' && !over.extra &&
    grant.state === 'finalized', 'F. an ended delegation ends it',
  brief(over));
  t.check(state.noted.indexOf('STS-AGENT-0352') >= 0 &&
    standing.get(standingId).state === 'ended', 'F. and a new error ends ' +
    'the standing approval', brief(standing.get(standingId)));
  state.stopped = '';
  state.alive = null;
  log.debug('Leaving stops().');
}

async function derived(t, grants) {
  log.debug('Entering derived().');
  const at = Math.floor(Date.now() / 1000);
  const token = store.putToken({ jti: 'gnap-original', aud: [], access: [],
    username: 'alice', instanceId: 'web', exp: at + 600, revoked: false },
  'gnap-original-value');
  const id = next();
  const grant = made(id, { approval: 'derived', agentApproval: true,
    derivedFrom: token.jti, agentClaims: { relationshipId: state.rel,
                                           sessionId: 'session-1' } });
  await grants.settle(REQ, grant);
  await answer(id, true);
  const given = await grants.settle(REQ, grant);
  t.check(!!given.body.access_token && state.existing.jti === token.jti &&
    state.recorded.length === 1, 'G. a derivation waits and is issued, and ' +
    'the delegation is recorded with its token', brief(given));
  const late = next();
  const other = made(late, { approval: 'derived', agentApproval: true,
    derivedFrom: token.jti });
  await grants.settle(REQ, other);
  await answer(late, true);
  token.revoked = true;
  store.saveToken(token);
  const gone = await grants.settle(REQ, other);
  t.check(errorCodes.codeOf(gone) === 'STS-GNAP-0511' &&
    other.state === 'finalized', 'G. not once the original token ended',
  brief(gone));
  log.debug('Leaving derived().');
}

// A grant that was never released names no delegation of its own yet.
async function firstRefusal(t, grants) {
  log.debug('Entering firstRefusal().');
  const real = grants.projectDerived;
  grants.projectDerived = function () {
    return { applies: true, ok: false, code: 'STS-AGENT-0352',
      why: 'Stopped.', kept: { scopes: [], targets: [] },
      refusedOn: state.rel };
  };
  state.noted.length = 0;
  state.toldOf.length = 0;
  try {
    const got = await grants.settle(REQ, made(next()));
    t.check(errorCodes.codeOf(got) === 'STS-AGENT-0352' &&
      state.noted.join() === 'STS-AGENT-0352' &&
      state.toldOf.join() === state.rel, 'H. a first request that is ' +
      'refused is told of too', brief([got, state.noted]));
  } finally {
    grants.projectDerived = real;
  }
  log.debug('Leaving firstRefusal().');
}

async function unavailable(t, grants) {
  log.debug('Entering unavailable().');
  const id = next();
  const grant = made(id);
  await grants.settle(REQ, grant);
  await answer(id, true);
  const minted = state.minted.length;
  const real = approvals.deps.claims;
  approvals.deps.claims = Object.assign({}, real, { claim: function () {
    return Promise.resolve({ ok: false, reason: 'store' });
  } });
  let refused = null;
  try {
    refused = await grants.settle(REQ, grant);
  } finally {
    approvals.deps.claims = real;
  }
  t.check(kept(refused, 'STS-AGENT-0496') &&
    refused.status === HttpStatus.SERVICE_UNAVAILABLE &&
    refused.gnapError === 'request_denied' && state.minted.length === minted,
  'H. a store nobody can ask is said to be that, and the grant goes on',
  brief(refused));
  const later = await asks(grants, grant, id);
  t.check(later.ok && !!later.body.access_token, 'H. and then it is issued',
    brief(later));
  log.debug('Leaving unavailable().');
}

async function run(t) {
  log.debug('Entering run().');
  const restore = surround();
  try {
    const grants = engine();
    requests(t);
    const grant = await once(t, grants);
    told(t, grants);
    await another(t, grants, grant);
    const standingId = await repeats(t, grants, grant);
    await stops(t, grants, standingId);
    await strays(t, grants);
    await derived(t, grants);
    await firstRefusal(t, grants);
    await unavailable(t, grants);
  } finally {
    restore();
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_gnap_approval',
  describe: 'a GNAP grant asks a person about each transaction, and a ' +
            'standing approval answers a run (#3028)',
  run: run
};
