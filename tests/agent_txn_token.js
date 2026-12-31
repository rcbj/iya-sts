// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_txn_token.js
//
// ===========================================================================
// WHAT A TRANSACTION TOKEN RESTS ON, AND THE COUNT OF ITS REPLACEMENTS
// (#3028, section 22).
//
// The real `oauth-oidc/transaction_token.ts`, registers, policies, engine,
// signer and claim store of this process, in a realm of its own. What a test
// replaces is what it breaks.
// `tests/protocol/sts_agent_txn_token.js` is the same over HTTP; what is here
// is what HTTP cannot time or break.
//
//   A  each thing one rests on, ended or unreadable, at issue and at
//      replacement, a delegation that lists no operation, and each policy
//      changed while nothing else is
//   B  what ends while a replacement is being counted issues nothing
//   C  two processes and one count, and a count that cannot be made
//   D  a lower limit of the policy, or a shorter lifetime, is in effect at
//      the next replacement
//   E  the token is in no audit row and no log line
//   F  the verifier tells the two kinds of token apart, both ways
//   G  with oauth2.actorProfile on, the chain a subject token names is
//      carried with the requester outermost; nobody is named where it names
//      nobody, and a chain that is not one is refused (#3513)
// ===========================================================================

delete process.env.CONFIG_FILE;

const claims = require('../cluster/cluster_claims');
const config = require('../common/config');
const credentials = require('../common/credentials');
const helpers = require('../common/helpers');
const TransactionToken = require('../oauth-oidc/transaction_token');
const world = require('./tools/agent_authz_world');

const log = require('bunyan').createLogger({ name: 'agent_txn_token',
  level: process.env.LOG_LEVEL || 'info' });

const ISSUER = 'https://sts.example';
const PERSON = 'urn:uuid:22222222-2222-4222-8222-222222222222';
const POLICY = 'transaction-token-issuance';
const LIMIT = 8;
const AT_ONCE = 20;
const BOTH = 'openid profile';
const ACTION = { transaction_id: 'one', actions: ['read'],
                 identifier: world.RESOURCE, details: { month: 'May' } };

// An agent with a delegation and a session, and what a test may take away.
function setting(k, terms) {
  log.debug('Entering setting().');
  const w = Object.assign(world.ready(k, Object.assign({
    scopes: ['openid', 'profile'] }, terms || {})), {
    k: k, revoked: false, live: true, home: '', claim: claims.claim,
    lifetime: 300, audits: [], links: [] });
  w.deps = {
    claims: {
      claim: function (opts) {
        return w.claim(opts);
      },
      release: claims.release
    },
    setting: function () {
      return w.lifetime;
    },
    isRevoked: function () {
      return w.revoked;
    },
    endedTokenCode: function () {
      return w.ended || '';
    },
    audit: function () {
      return { record: function (row) {
        w.audits.push(row);
      } };
    },
    correlation: function () {
      return { append: function () {
        w.links.push(Array.from(arguments));
      } };
    }
  };
  w.tokens = new TransactionToken(w.deps);
  log.debug('Leaving setting().');
  return w;
}

// Writes the realm's own Transaction Token policy.
function edit(k, params, enabled) {
  log.debug('Entering edit().');
  const built = world.must(k.templates.build(POLICY, params || {},
    { name: POLICY }), 'template');
  world.must(k.store.write(POLICY, k.xml.writePolicy(built.policy),
    { enabled: enabled !== false, isRoot: false }), 'policy');
  log.debug('Leaving edit().');
}

function request(w, body) {
  log.debug('Entering request().');
  log.debug('Leaving request().');
  return { body: Object.assign({ scope: 'openid',
    requested_token_type: TransactionToken.TYPE, audience: ISSUER }, body),
  audiences: [ISSUER], details: null, clientId: w.agent.client,
  authenticated: true, issuer: ISSUER, algorithm: 'RS256',
  authorization: '', sessionIsLive: function () {
    return w.live;
  }, homeRefusal: function (claims) {
    w.askedOf = claims;
    return Promise.resolve(w.home);
  } };
}

async function access(w, extra) {
  log.debug('Entering access().');
  const now = Math.floor(Date.now() / 1000);
  const token = await helpers.signJwtAsOffLoop(Object.assign({ iss: ISSUER,
    sub: PERSON, aud: world.RESOURCE, client_id: w.agent.client,
    typ: 'Bearer', scope: BOTH, jti: 'jti-' + now, iat: now,
    exp: now + 600, sts_agent: w.agent.urn, relationshipId: w.relationship,
    sessionId: w.session }, extra || {}), 'RS256', undefined,
  { header: { typ: 'at+jwt' } });
  log.debug('Leaving access().');
  return token;
}

function issue(w, token, extra) {
  log.debug('Entering issue().');
  log.debug('Leaving issue().');
  return w.tokens.exchange(request(w, Object.assign({ subject_token: token,
    subject_token_type: 'urn:ietf:params:oauth:token-type:access_token' },
  extra || {})));
}

function replace(w, token, tokens) {
  log.debug('Entering replace().');
  log.debug('Leaving replace().');
  return (tokens || w.tokens).exchange(request(w, { subject_token: token,
    subject_token_type: TransactionToken.TYPE }));
}

function said(answer) {
  log.debug('Entering said().');
  log.debug('Leaving said().');
  return answer.refused ? answer.refused.code
    : answer.response && answer.response.access_token ? 'issued' : 'neither';
}

function read(answer) {
  log.debug('Entering read().');
  const token = answer.response.access_token;
  log.debug('Leaving read().');
  return JSON.parse(Buffer.from(token.split('.')[1], 'base64url')
    .toString('utf8'));
}

async function standing(t, k) {
  log.debug('Entering standing().');
  const broken = function (register, answer) {
    const Question = require('../common/agent_question').AgentQuestion;
    return new Question(Object.assign(Question.defaultDeps(), {
      [register]: answer }));
  };
  const ways = [
    ['a revoked subject token', ['0646', '0646'], function (w) {
      w.revoked = true;
    }],
    // #3426: the replacement rests on the Transaction Token, which lives
    // minutes and was issued before the end.
    ['a subject whose client\'s tokens ended', ['STS-OAUTH-1060', 'issued'],
      function (w) {
        w.ended = 'STS-OAUTH-1060';
      }],
    ['a revoked delegation', ['0077', '0077'], function (w) {
      k.delegations.revoke(w.relationship);
    }],
    ['a terminated session', ['0092', '0352'], function (w) {
      k.sessions.terminate(w.session);
    }],
    ['a suspended agent', ['0072', '0072'], function (w) {
      world.must(k.agents.act('suspend', { id: w.agent.id }, 'the-admin'),
                 'suspend');
    }],
    ['a suspended agent whose delegation still says active',
      ['0302', '0302'], function (w) {
        const row = credentials.delegationStore('readDelegationEntry',
          [w.relationship]).attributes;
        world.must(k.agents.act('suspend', { id: w.agent.id }, 'the-admin'),
                   'suspend');
        world.must({ ok: credentials.delegationStore('writeDelegationEntry',
          [w.relationship, row]) }, 'the delegation as it was');
      }],
    ['a hold', ['0223', '0223'], async function (w) {
      world.must(await k.holds.place({ userId: w.owner.dn, hostId: w.agent.host,
        hosts: [{ id: w.agent.host }] },
      { administrator: true, name: 'the-admin' }), 'hold');
    }],
    ['a HIGH risk', ['0122', '0122'], function (w) {
      world.must(k.facts.record({ subject: w.agent.urn, score: 1000,
        realm: k.realms.currentId() }), 'risk');
    }],
    ['a sign-on session that cannot be looked up', ['0871', 'issued'],
      function () {
        k.realms.setOnDemandReader({
          active: function (handle) {
            return handle === 'admin_stats.tokens';
          },
          journalled: function () {
            return false;
          },
          // As the store's reader: a failure is thrown to who asks strictly.
          read: function (handle, realmId, key, strict) {
            if (strict) {
              throw new Error('the store is away');
            }
            return null;
          }
        });
      }],
    ['a risk that cannot be read', ['0436', '0436'], function (w) {
      w.deps.question = function () {
        return broken('risk', function () {
          return { evaluate: function () {
            return { ok: false };
          } };
        });
      };
    }],
    ['a register that throws', ['0442', '0442'], function (w) {
      w.deps.question = function () {
        return broken('delegations', function () {
          throw new Error('the directory is away');
        });
      };
    }]
  ];
  for (const way of ways) {
    const w = setting(k);
    const token = await access(w);
    const good = await issue(w, token);
    t.equal(said(good), 'issued', 'A. issued before ' + way[0]);
    await way[2](w);
    w.tokens = new TransactionToken(w.deps);
    const got = [said(await issue(w, token)),
      said(await replace(w, good.response && good.response.access_token))];
    k.realms.setOnDemandReader(null);
    // A replacement reads no session: the token it replaces carries it.
    t.equal(got.join(), way[1].map(function (one) {
      return one === 'issued' || one.indexOf('STS-') === 0 ? one
        : 'STS-AGENT-' + one;
    }).join(), 'A. and with it ' + (way[1][1] === 'issued'
      ? 'not issued' : 'neither issued nor replaced'));
  }
  log.debug('Leaving standing().');
}

// Takes the operations off a stored delegation, as one written before they
// were required has none, and answers the way to put them back.
function unlisted(id) {
  log.debug('Entering unlisted(). ' + id);
  const row = credentials.delegationStore('readDelegationEntry', [id]);
  const less = Object.assign({}, row.attributes);
  const name = Object.keys(less).filter(function (one) {
    return one.toLowerCase() === 'stsdelegationoperation';
  })[0];
  if (!name) {
    throw new Error('fixture: the delegation lists no operation');
  }
  delete less[name];
  const write = function (attributes) {
    if (credentials.delegationStore('writeDelegationEntry',
        [id, attributes]) !== true) {
      throw new Error('fixture: the delegation was not written');
    }
  };
  write(less);
  log.debug('Leaving unlisted().');
  return function () {
    write(row.attributes);
  };
}

// A delegation that lists no operation carries no token, whichever link of
// the chain it is.
async function operations(t, k) {
  log.debug('Entering operations().');
  const w = setting(k);
  const above = world.agent(k, w.owner);
  const below = world.agent(k, w.owner);
  const top = world.grant(k, w.owner.dn, above.urn, { depth: 2,
    scopes: ['openid', 'profile'], delegates: [below.urn] });
  const link = world.grant(k, above.urn, below.urn, { parent: top.id,
    scopes: ['openid', 'profile'], sponsor: w.owner.dn });
  const chained = Object.assign(setting(k), { agent: below,
    owner: w.owner, relationship: link.id,
    session: world.session(k, below.urn, link.id) });
  const cases = [['the only link', w, w.relationship],
                 ['the last link of two', chained, link.id],
                 ['the first link of two', chained, top.id]];
  for (const one of cases) {
    const token = await access(one[1]);
    const good = await issue(one[1], token);
    t.equal(said(good), 'issued', 'A. every link lists operations');
    const back = unlisted(one[2]);
    const now = [await issue(one[1], token),
      await replace(one[1], good.response && good.response.access_token)];
    t.equal(now.map(said).join(), 'STS-AGENT-0420,STS-AGENT-0420',
      'A. none is listed by ' + one[0] + ': neither issued nor replaced');
    back();
    t.equal(said(await issue(one[1], token)), 'issued',
      'A. and issued once it lists them again');
  }
  log.debug('Leaving operations().');
}

// A delegation that asks for an approval, and what was approved.
async function approvals(t, k) {
  log.debug('Entering approvals().');
  const w = setting(k, { approval: 'ciba' });
  let found = null;
  w.deps.approvals = function () {
    return { constructor: { TYPE: 'agent_transaction' },
      evidence: function (query) {
        w.query = query;
        return found && { approvalId: 'approval-1', standingId: '',
                          transaction: found };
      } };
  };
  w.tokens = new TransactionToken(w.deps);
  const token = await access(w, { authorization_details: [{
    type: 'agent_transaction', transaction_id: 'one' }] });
  t.equal(said(await issue(w, token)), 'STS-AGENT-0353',
    'A. an approval that is not there');
  found = ACTION;
  const good = await issue(w, token);
  t.equal(said(good), 'issued', 'A. and with it');
  t.check(good.response && w.query.transactionId === 'one' &&
    JSON.stringify(read(good).tctx.transaction) === JSON.stringify({
      id: 'one', operation: 'read', resource: world.RESOURCE,
      details: { month: 'May' } }), 'A. says what was approved',
  JSON.stringify(w.query));
  const next = await replace(w, good.response.access_token);
  t.check(said(next) === 'issued' && w.query.approvalId === 'approval-1',
    'A. and is replaced on the same approval', said(next));
  found = Object.assign({}, ACTION, { actions: ['delete'] });
  t.check(!!(await issue(w, token)).refused,
    'A. an approval of what the delegation does not cover is not one');
  found = null;
  t.check(!!(await replace(w, good.response.access_token)).refused,
    'A. nor is it replaced once the approval is gone');
  log.debug('Leaving approvals().');
}

async function people(t, k) {
  log.debug('Entering people().');
  const w = setting(k);
  const alone = { sts_agent: undefined, relationshipId: undefined,
                  sessionId: undefined };
  t.equal(said(await issue(w, await access(w, alone))), 'STS-AGENT-0398',
    'A. a token of an agent\'s client that does not say so');
  const plain = 'plain-' + w.agent.client;
  world.application(k, plain);
  const own = Object.assign({ client_id: plain, sid: 'sign-on',
                              aud: w.agent.client }, alone);
  const mine = await access(w, own);
  const first = await issue(w, mine);
  t.equal(said(first), 'issued', 'A. a person\'s own token');
  t.check(first.response && !read(first).tctx.agent &&
    !read(first).tctx.risk, 'A. which says nothing of an agent');
  const unverified = await issue(w, await access(w, Object.assign({
    sts_unverified_subject: true }, own)));
  const after = unverified.response ? await replace(w,
    unverified.response.access_token) : {};
  t.check(first.response && !('sts_unverified_subject' in read(first)) &&
    unverified.response && read(unverified).sts_unverified_subject === true &&
    after.response && read(after).sts_unverified_subject === true,
  'A. and from a token whose subject nobody verified it says so, as its ' +
    'replacement does', said(unverified) + ' ' + said(after));
  w.live = false;
  t.equal(said(await issue(w, mine)) + ' ' +
    said(await replace(w, first.response.access_token)),
  'STS-AGENT-0653 STS-AGENT-0653', 'A. and not after the sign-out');
  w.live = true;
  w.home = 'Homed elsewhere.';
  t.equal(said(await issue(w, await access(w, Object.assign({
    username: 'alice' }, own)))), 'STS-AGENT-0653',
  'A. a person homed in another cell');
  t.equal(w.askedOf.sub, PERSON, 'A. asked about by their subject');
  log.debug('Leaving people().');
}

// One thing changes, a policy, and the answer changes with it.
async function policies(t, k) {
  log.debug('Entering policies().');
  const w = setting(k);
  const token = await access(w);
  const good = (await issue(w, token)).response.access_token;
  const both = async function () {
    return said(await issue(w, token)) + ' ' + said(await replace(w, good));
  };
  edit(k, { boundClients: 'no' });
  t.equal(await both(), 'STS-AGENT-0641 STS-AGENT-0641',
    'A. policy: no client on a host');
  edit(k, { boundClients: 'no', clients: w.agent.client });
  t.equal(await both(), 'issued issued', 'A. policy: that client by name');
  edit(k, {}, false);
  t.equal(await both(), 'STS-AGENT-0641 STS-AGENT-0641',
    'A. policy: disabled');
  edit(k, { maximumReplacements: '0' });
  t.equal(await both(), 'issued STS-AGENT-0655',
    'A. policy: no replacement');
  k.store.remove(POLICY);
  t.equal(await both(), 'issued issued', 'A. policy: the built-in one');
  world.editPolicy(k, { deniedOperations: 'issue' });
  t.equal(await both(), 'STS-AGENT-0122 issued',
    'A. the agents\' policy: nothing is issued');
  world.editPolicy(k, { deniedOperations: 'renew' });
  t.equal(await both(), 'issued STS-AGENT-0122',
    'A. the agents\' policy: nothing is replaced');
  world.editPolicy(k);
  const narrow = setting(k, { scopes: ['openid'] });
  const wide = await access(narrow);
  t.equal(said(await issue(narrow, wide)) + ' ' +
    said(await issue(narrow, wide, { scope: BOTH })),
  'issued STS-AGENT-0106', 'A. a scope the delegation does not have');
  t.equal(said(await issue(narrow, wide, { scope: 'openid email' })),
    'STS-AGENT-0648', 'A. nor one the token does not have');
  t.equal(said(await issue(w, await access(w, {
    aud: 'https://another.example' }))), 'STS-AGENT-0106',
  'A. an API the delegation does not have');
  log.debug('Leaving policies().');
}

// A client asks for a permission by its identifier, and its access token has
// the bare name beside the one API that defines it.
async function permissions(t, k) {
  log.debug('Entering permissions().');
  const API = 'https://ledger.example/';
  const OTHER = 'https://archive.example/';
  for (const at of [[API, 'ledger'], [OTHER, 'archive']]) {
    world.must(k.applications.createApplication({ identifier: at[1],
      protocols: ['oauth2'], fields: { oauthPermissionBaseUri: at[0],
        oauthPermission: ['read|Read', 'write|Write'] } }), at[1]);
  }
  const w = setting(k, { scopes: [API + 'read', API + 'write'],
                         audiences: [world.RESOURCE, API],
                         resources: [world.RESOURCE, API] });
  w.session = world.session(k, w.agent.urn, w.relationship, API);
  const token = await access(w, { aud: API, scope: 'read write' });
  const both = await issue(w, token,
    { scope: API + 'read ' + API + 'write' });
  t.equal(both.response ? read(both).scope : said(both), 'read write',
    'A. permissions asked for by identifier are on it by name');
  const less = await w.tokens.exchange(request(w, {
    subject_token: both.response && both.response.access_token,
    subject_token_type: TransactionToken.TYPE, scope: API + 'read' }));
  t.equal(less.response ? read(less).scope : said(less), 'read',
    'A. and a replacement narrows them the same way');
  t.equal(said(await issue(w, token, { scope: OTHER + 'read' })),
    'STS-AGENT-0648', 'A. the same name at another API is not on the token');
  t.equal(said(await issue(w, await access(w, { aud: API, scope: 'read' }),
    { scope: API + 'write' })), 'STS-AGENT-0648',
  'A. nor is a permission of this one that the token does not have');
  log.debug('Leaving permissions().');
}

// Work that began at another issuer says so in the token and in every
// replacement, for no longer than that issuer's word for it.
async function beginnings(t, k) {
  log.debug('Entering beginnings().');
  const w = setting(k);
  const pair = { iss: 'https://partner.example', sub: 'worker-7' };
  const now = Math.floor(Date.now() / 1000);
  const token = await access(w, { sts_origin: pair, exp: now + 90 });
  const mine = JSON.stringify({ sts_origin: { iss: 'https://mine.example',
                                              sub: 'me' } });
  const added = { request_details: mine, request_context: mine,
                  sts_origin: mine };
  const good = await issue(w, token, added);
  t.equal(JSON.stringify(good.response && read(good).sts_origin),
    JSON.stringify(pair), 'A. the originator, whatever the caller adds');
  t.equal(good.response && read(good).exp, now + 90,
    'A. and no longer than the token it is made from');
  const next = await replace(w, good.response.access_token);
  const last = await replace(w, next.response.access_token);
  t.equal(JSON.stringify([read(next), read(last)].map(function (one) {
    return [one.sts_origin, one.exp];
  })), JSON.stringify([[pair, now + 90], [pair, now + 90]]),
  'A. and so does every replacement');
  // The clients an access token descends from (#3426), the same way.
  const list = [{ client_id: 'txn-source', at: now * 1000 }];
  const from = await issue(w, await access(w, { sts_origin_clients: list }));
  t.equal(JSON.stringify([read(from), read(await replace(w,
    from.response.access_token))].map(function (one) {
    return one.sts_origin_clients;
  })), JSON.stringify([list, list]), 'A. the clients its access token ' +
    'descends from are on it and on its replacement');
  t.check(!('sts_origin_clients' in read(good)),
    'A. and none where it descends from none');
  // One issuer with several tenants: the subject is somebody else in each.
  const tenanted = Object.assign({ tenant: 'north' }, pair);
  const north = await issue(w, await access(w, { sts_origin: tenanted }));
  t.equal(JSON.stringify(north.response && read(north).sts_origin),
    JSON.stringify(tenanted), 'A. with its tenant, where it has one');
  t.equal(JSON.stringify(read(await replace(w,
    north.response.access_token)).sts_origin), JSON.stringify(tenanted),
  'A. and in a replacement');
  const here = await issue(w, await access(w), added);
  t.check(here.response && !('sts_origin' in read(here)),
    'A. work that began here has none, whatever the caller adds');
  t.check(!('sts_origin' in read(await replace(w,
    here.response.access_token))), 'A. nor has its replacement');
  const wrong = [null, 'x', [], {}, { iss: pair.iss }, { sub: pair.sub },
    { iss: '', sub: pair.sub }, { iss: pair.iss, sub: 7 },
    Object.assign({ role: 'admin' }, pair),
    Object.assign({ tenant: '' }, pair), Object.assign({ tenant: 7 }, pair),
    { iss: pair.iss, tenant: 'north' },
    Object.assign({ role: 'admin' }, tenanted)];
  for (const one of wrong) {
    t.equal(said(await issue(w, await access(w, { sts_origin: one }))),
      'STS-AGENT-0662', 'A. not carried: ' + JSON.stringify(one));
  }
  // One this realm signed whose originator is not whole.
  const broken = await helpers.signJwtAsOffLoop(Object.assign(read(good),
    { sts_origin: { iss: pair.iss } }), 'RS256', undefined,
  { header: { typ: helpers.TRANSACTION_TOKEN_TYPE } });
  t.equal(said(await replace(w, broken)), 'STS-AGENT-0662',
    'A. nor in a replacement');
  const local = await access(w);
  const both = async function () {
    return [await issue(w, token), await replace(w,
      good.response.access_token), await issue(w, local)].map(said).join();
  };
  edit(k, { outsideIssuers: 'none' });
  t.equal(await both(), 'STS-AGENT-0663,STS-AGENT-0663,issued',
    'A. policy: no outside issuer');
  edit(k, { outsideIssuers: 'https://another.example' });
  t.equal(await both(), 'STS-AGENT-0663,STS-AGENT-0663,issued',
    'A. policy: another outside issuer');
  edit(k, { outsideIssuers: 'https://another.example, ' + pair.iss });
  t.equal(await both(), 'issued,issued,issued',
    'A. policy: that issuer by name');
  k.store.remove(POLICY);
  log.debug('Leaving beginnings().');
}

async function meanwhile(t, k) {
  log.debug('Entering meanwhile().');
  const ends = {
    'a session': function (w) {
      k.sessions.terminate(w.session);
    },
    'a delegation': function (w) {
      k.delegations.revoke(w.relationship);
    },
    'the token it came from': function (w) {
      w.revoked = true;
    }
  };
  for (const name of Object.keys(ends)) {
    const w = setting(k);
    const good = await issue(w, await access(w));
    w.claim = async function (opts) {
      const got = await claims.claim(opts);
      ends[name](w);
      return got;
    };
    const out = await replace(w, good.response.access_token);
    t.check(!!out.refused && !out.response && w.audits.length === 1,
      'B. ended while it was counted: ' + name, said(out));
  }
  log.debug('Leaving meanwhile().');
}

async function counting(t, k) {
  log.debug('Entering counting().');
  const w = setting(k);
  const token = await access(w);
  const good = (await issue(w, token)).response.access_token;
  // Another process: the same store, and nothing else in common.
  const there = new TransactionToken(w.deps);
  const all = await Promise.all(Array.from({ length: AT_ONCE },
    function (_, i) {
      return replace(w, good, i % 2 ? there : w.tokens);
    }));
  const won = all.filter(function (one) {
    return said(one) === 'issued';
  }).map(read);
  t.equal(won.length, LIMIT, 'C. twenty at once are eight');
  t.equal(won.map(function (one) {
    return one.replacements;
  }).sort().join(), '1,2,3,4,5,6,7,8', 'C. each with a number of its own');
  t.equal(said(await replace(w, good, there)), 'STS-AGENT-0655',
    'C. and no more');
  // A refused replacement takes no number from the ones that are allowed.
  const spared = setting(k);
  const kept = (await issue(spared, await access(spared))).response
    .access_token;
  let counted = 0;
  spared.claim = function (opts) {
    counted += 1;
    return claims.claim(opts);
  };
  edit(k, { maximumReplacements: '0' });
  const no = said(await replace(spared, kept));
  k.store.remove(POLICY);
  t.equal(no + ' ' + counted, 'STS-AGENT-0655 0',
    'C. one the policy refuses is not counted');
  t.equal(read(await replace(spared, kept)).replacements, 1,
    'C. so the next one is the first');
  const down = setting(k);
  const other = (await issue(down, await access(down))).response.access_token;
  down.claim = function () {
    return Promise.resolve({ ok: false, reason: 'store' });
  };
  const lost = await replace(down, other);
  t.equal(said(lost) + ' ' + lost.refused.error,
    'STS-AGENT-0656 temporarily_unavailable',
    'C. a count that cannot be made replaces nothing');
  log.debug('Leaving counting().');
}

async function lowered(t, k) {
  log.debug('Entering lowered().');
  const w = setting(k);
  const token = await access(w);
  const good = await issue(w, token);
  edit(k, { maximumReplacements: '1' });
  w.lifetime = 20;
  const one = await replace(w, good.response.access_token);
  const two = await replace(w, one.response.access_token);
  t.check(read(one).exp - read(one).iat === 20 &&
    read(one).exp < read(good).exp, 'D. the shorter lifetime');
  t.equal(said(two), 'STS-AGENT-0655', 'D. the lower limit');
  k.store.remove(POLICY);
  w.lifetime = 300;
  const three = await replace(w, one.response.access_token);
  t.equal(read(three).exp, read(one).exp,
    'D. a longer lifetime does not extend one');
  log.debug('Leaving lowered().');
}

async function written(t, k) {
  log.debug('Entering written().');
  const w = setting(k);
  const token = await access(w);
  const lines = [];
  const stream = { write: function (line) {
    lines.push(String(line));
  } };
  helpers.log.addStream({ level: 'debug', stream: stream });
  const good = await issue(w, token);
  const next = await replace(w, good.response.access_token);
  helpers.log.streams.pop();
  const rows = JSON.stringify([w.audits, w.links]);
  const sent = [token, good.response.access_token,
                next.response.access_token];
  t.check(lines.length > 0 && w.audits.length === 2 && sent.every(
    function (one) {
      const signature = one.split('.')[2];
      return rows.indexOf(signature) < 0 && !lines.some(function (line) {
        return line.indexOf(signature) >= 0;
      });
    }), 'E. no token in an audit row or a log line');
  t.check(w.audits.every(function (row) {
    return row.detail.txn === read(good).txn &&
      row.detail.sessionId === w.session;
  }) && w.links.length === 2, 'E. the txn is, beside the session');
  log.debug('Leaving written().');
}

function verifies(token, opts) {
  log.debug('Entering verifies().');
  let out = true;
  try {
    helpers.verifyOwnJws(token, opts);
  } catch (e) {
    log.debug('Caught in verifies(): ' + e.message);
    out = false;
  }
  log.debug('Leaving verifies(). ' + out);
  return out;
}

async function kinds(t, k) {
  log.debug('Entering kinds().');
  const w = setting(k);
  const token = await access(w);
  const txn = (await issue(w, token)).response.access_token;
  t.equal([verifies(token), verifies(txn),
    verifies(token, { transactionToken: true }),
    verifies(txn, { transactionToken: true })].join(),
  'true,false,false,true', 'F. each verifies only as what it is');
  const compact = function (one, opts) {
    try {
      return !!helpers.verifyOwnCompactJws(one, Object.assign({
        algorithms: ['RS256'] }, opts || {}));
    } catch (e) {
      log.debug('Caught in kinds(): ' + e.message);
      return false;
    }
  };
  t.equal([compact(token), compact(txn),
    compact(txn, { transactionToken: true })].join(), 'true,false,true',
  'F. and so where only the signature is checked first');
  // The kind in another case and with its prefix is the same kind.
  const now = Math.floor(Date.now() / 1000);
  for (const typ of ['TXNTOKEN+JWT', 'application/txntoken+jwt']) {
    const odd = await helpers.signJwtAsOffLoop({ iss: ISSUER, sub: PERSON,
      iat: now, exp: now + 60 }, 'RS256', undefined,
    { header: { typ: typ } });
    t.equal(verifies(odd), false, 'F. and so written ' + typ);
  }
  log.debug('Leaving kinds().');
}

async function actors(t, k) {
  log.debug('Entering actors().');
  const w = setting(k);
  const before = { iss: 'https://other.example', sub: 'assistant' };
  const mine = { iss: ISSUER, sub: w.agent.client, sub_profile: 'ai_agent' };
  const plain = await access(w);
  const chained = await access(w, { jti: 'jti-acted', act: before });
  t.equal(read(await issue(w, chained)).act, undefined,
          'G. with the profile off, a Transaction Token has no act');
  config.setOverride('oauth2.actorProfile', '00');
  try {
    const made = await issue(w, chained);
    t.equal(JSON.stringify(read(made).act),
            JSON.stringify(Object.assign({}, mine, { act: before })),
            'G. with it on, the requester is outside the chain it was given');
    t.equal(JSON.stringify(read(await replace(w,
      made.response.access_token)).act),
    JSON.stringify(Object.assign({}, mine, { act: before })),
    'G. and a replacement by the same workload adds nobody');
    t.equal(read(await issue(w, plain)).act, undefined,
            'G. a token that names no actor is not made a delegation');
    const odd = await issue(w, await access(w, { jti: 'jti-odd',
      act: { iss: 'https://other.example' } }));
    t.equal(said(odd) + ' ' + odd.refused.error,
            'STS-AGENT-0951 invalid_request',
            'G. an actor with no sub is refused, not dropped');
  } finally {
    config.clearOverride('oauth2.actorProfile');
  }
  log.debug('Leaving actors().');
}

async function run(t) {
  log.debug('Entering run().');
  const k = world.registers();
  await world.inRealm(k, 'txn', async function () {
    await standing(t, k);
    await operations(t, k);
    await approvals(t, k);
    await people(t, k);
    await policies(t, k);
    await permissions(t, k);
    await beginnings(t, k);
    await meanwhile(t, k);
    await counting(t, k);
    await lowered(t, k);
    await written(t, k);
    await kinds(t, k);
    await actors(t, k);
  });
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_txn_token',
  describe: 'a Transaction Token rests on live registers and is replaced a ' +
            'limited number of times (#3028)',
  run: run
};
