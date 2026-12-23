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
// The real `oauth-oidc/transaction_token.ts`, the real signer and verifier
// and the real claim store in this process, over registers this file fills.
// `tests/protocol/sts_agent_txn_token.js` is the same over HTTP; what is here
// is what HTTP cannot time or break.
//
//   A  each thing one rests on, missing or unreadable, at issue and at
//      replacement
//   B  what ends while a replacement is being counted issues nothing
//   C  two processes and one count, and a count that cannot be made
//   D  a lower limit or lifetime is in effect at the next replacement
//   E  the token is in no audit row and no log line
//   F  the verifier tells the two kinds of token apart, both ways
// ===========================================================================

delete process.env.CONFIG_FILE;

const claims = require('../cluster/cluster_claims');
const helpers = require('../common/helpers');
const TransactionToken = require('../oauth-oidc/transaction_token');

const log = require('bunyan').createLogger({ name: 'agent_txn_token',
  level: process.env.LOG_LEVEL || 'info' });

const ISSUER = 'https://sts.example';
const AGENT = 'urn:uuid:11111111-1111-4111-8111-111111111111';
const PERSON = 'urn:uuid:22222222-2222-4222-8222-222222222222';
const LIMIT = 8;
const AT_ONCE = 20;
const DETAIL = 'agent_transaction';

// Registers in which everything stands, each fact of which a test can take
// away.
function world() {
  log.debug('Entering world().');
  const w = { revoked: false, live: true, ended: '', hold: null,
    level: 'LOW', approval: '', evidence: null, permit: true,
    scope: null, home: '', claim: claims.claim, limit: LIMIT,
    lifetime: 300, audits: [], links: [] };
  w.deps = {
    claims: {
      claim: function (opts) {
        return w.claim(opts);
      },
      release: claims.release
    },
    setting: function (key) {
      return key === 'agents.transactionTokenLifetimeS' ? w.lifetime
        : w.limit;
    },
    isRevoked: function () {
      return w.revoked;
    },
    opaque: function () {
      return { lookup: function () {
        return { kind: 'unknown' };
      } };
    },
    delegations: function () {
      return { liveById: function () {
        return w.live ? { ok: true, relationship: { delegate: AGENT,
          approval: w.approval } } : { ok: false };
      } };
    },
    approvals: function () {
      return { constructor: { TYPE: DETAIL },
        requiresApproval: function (row) {
          return !!row.approval;
        },
        evidence: function () {
          return w.evidence;
        } };
    },
    hosts: function () {
      return { hostForClient: function () {
        return 'host-1';
      } };
    },
    renewal: function () {
      return {
        ended: function () {
          return w.ended;
        },
        hold: function () {
          return w.hold;
        },
        scopeNow: function (subject) {
          return w.scope === null ? subject.scope : w.scope;
        }
      };
    },
    facts: function () {
      return { evaluate: function () {
        if (w.level === 'broken') {
          throw new Error('no risk facts');
        }
        return { ok: true, level: w.level };
      } };
    },
    policy: function () {
      return { judge: function () {
        return { permit: w.permit, why: 'this test says so' };
      } };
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
  log.debug('Leaving world().');
  return w;
}

function request(w, body) {
  log.debug('Entering request().');
  log.debug('Leaving request().');
  return { body: Object.assign({ scope: 'read',
    requested_token_type: TransactionToken.TYPE, audience: ISSUER }, body),
  audiences: [ISSUER], details: null, clientId: 'worker',
  authenticated: true, issuer: ISSUER, algorithm: 'RS256',
  authorization: '', sessionIsLive: function () {
    return w.live;
  }, homeRefusal: function () {
    return Promise.resolve(w.home);
  } };
}

async function access(extra) {
  log.debug('Entering access().');
  const now = Math.floor(Date.now() / 1000);
  const token = await helpers.signJwtAsOffLoop(Object.assign({ iss: ISSUER,
    sub: PERSON, aud: 'https://tool.example', client_id: 'worker',
    typ: 'Bearer', scope: 'read write', jti: 'jti-' + now, iat: now,
    exp: now + 600, sts_agent: AGENT, relationshipId: 'rel-1',
    sessionId: 'session-1' }, extra || {}), 'RS256', undefined,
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

async function standing(t, token) {
  log.debug('Entering standing().');
  const ways = [
    ['a revoked subject token', 'STS-AGENT-0646', { revoked: true }],
    ['a delegation that is not live', 'STS-AGENT-0653', { live: false }],
    ['a session or an agent that ended', 'STS-AGENT-0653',
     { ended: 'STS-AGENT-0400' }],
    ['a hold', 'STS-AGENT-0653', { hold: { ok: false, errors: ['held'] } }],
    ['a risk that is not known', 'STS-AGENT-0660', { level: '' }],
    ['risk facts that throw', 'STS-AGENT-0660', { level: 'broken' }],
    ['an approval that is not there', 'STS-AGENT-0654',
     { approval: 'ciba' }],
    ['no scope left of the delegation\'s', 'STS-AGENT-0647', { scope: '' }],
    ['a scope the delegation lost', 'STS-AGENT-0648', { scope: 'write' }],
    ['a policy that refuses', 'STS-AGENT-0641', { permit: false }]
  ];
  for (const way of ways) {
    const w = world();
    const good = await issue(w, token);
    t.equal(said(good), 'issued', 'A. issued before ' + way[0]);
    Object.assign(w, way[2]);
    t.equal(said(await issue(w, token)), way[1], 'A. and not with it');
    t.equal(said(await replace(w, good.response.access_token)), way[1],
      'A. nor replaced');
  }
  const w = world();
  w.home = 'Homed elsewhere.';
  t.equal(said(await issue(w, await access({ username: 'alice' }))),
    'STS-AGENT-0653', 'A. a person homed in another cell');
  const own = world();
  const mine = await access({ sts_agent: undefined, sid: 'sign-on',
    relationshipId: undefined, sessionId: undefined });
  const first = await issue(own, mine);
  t.equal(said(first), 'issued', 'A. a person\'s own token');
  own.live = false;
  t.equal(said(await issue(own, mine)) + ' ' +
    said(await replace(own, first.response.access_token)),
  'STS-AGENT-0653 STS-AGENT-0653', 'A. and not after the sign-out');
  const bare = await access({ relationshipId: undefined,
                              sessionId: undefined });
  t.equal(said(await issue(world(), bare)), 'STS-AGENT-0653',
    'A. an agent\'s token that names no delegation');
  log.debug('Leaving standing().');
}

async function meanwhile(t, token) {
  log.debug('Entering meanwhile().');
  for (const end of [{ ended: 'STS-AGENT-0400' }, { revoked: true },
    { hold: { ok: false, errors: ['held'] } }]) {
    const w = world();
    const good = await issue(w, token);
    w.claim = async function (opts) {
      const got = await claims.claim(opts);
      Object.assign(w, end);
      return got;
    };
    t.check(said(await replace(w, good.response.access_token)) !== 'issued' &&
      w.audits.length === 1, 'B. ended while it was counted: ' +
      Object.keys(end)[0]);
  }
  log.debug('Leaving meanwhile().');
}

async function counting(t, token) {
  log.debug('Entering counting().');
  const w = world();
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
  const down = world();
  const other = (await issue(down, token)).response.access_token;
  down.claim = function () {
    return Promise.resolve({ ok: false, reason: 'store' });
  };
  const lost = await replace(down, other);
  t.equal(said(lost) + ' ' + lost.refused.error,
    'STS-AGENT-0656 temporarily_unavailable',
    'C. a count that cannot be made replaces nothing');
  log.debug('Leaving counting().');
}

async function lowered(t, token) {
  log.debug('Entering lowered().');
  const w = world();
  const good = await issue(w, token);
  w.limit = 1;
  w.lifetime = 20;
  const one = await replace(w, good.response.access_token);
  const two = await replace(w, one.response.access_token);
  t.check(read(one).exp - read(one).iat === 20 &&
    read(one).exp < read(good).exp, 'D. the shorter lifetime');
  t.equal(said(two), 'STS-AGENT-0655', 'D. the lower limit');
  w.limit = LIMIT;
  w.lifetime = 300;
  const three = await replace(w, one.response.access_token);
  t.equal(read(three).exp, read(one).exp,
    'D. a longer lifetime does not extend one');
  log.debug('Leaving lowered().');
}

async function written(t, token) {
  log.debug('Entering written().');
  const w = world();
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
      row.detail.sessionId === 'session-1';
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

async function kinds(t, token) {
  log.debug('Entering kinds().');
  const txn = (await issue(world(), token)).response.access_token;
  t.equal([verifies(token), verifies(txn),
    verifies(token, { transactionToken: true }),
    verifies(txn, { transactionToken: true })].join(),
  'true,false,false,true', 'F. each verifies only as what it is');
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

async function run(t) {
  log.debug('Entering run().');
  const token = await access();
  await standing(t, token);
  await meanwhile(t, token);
  await counting(t, token);
  await lowered(t, token);
  await written(t, token);
  await kinds(t, token);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_txn_token',
  describe: 'a Transaction Token rests on live registers and is replaced a ' +
            'limited number of times (#3028)',
  run: run
};
