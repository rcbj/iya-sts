// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_txn_self_signed.js
//
// ===========================================================================
// A SCHEDULED RUN'S SELF-SIGNED SUBJECT (#3028, section 22;
// draft-ietf-oauth-transaction-tokens-11 sections 8.2 and 11.2.1).
//
// The real `oauth-oidc/self_signed_subject.ts` and the real reading and
// verifying of a client's registered keys, over a register of standing
// approvals this file fills. `sts_agent_txn_token.js` is the same over HTTP.
//
//   A  whose word it is: the client's key, issuer, audience and lifetime
//   B  whom it may name: a person whose standing approval, for this agent on
//      this host, covers this one action
//   C  a run is taken once, however often the token is asked for
//   D  it never puts a question to the person
//   E  a run that is refused is told to the standing approval it is under
// ===========================================================================

delete process.env.CONFIG_FILE;

const crypto = require('crypto');
const errorCodes = require('../common/error_codes');
const helpers = require('../common/helpers');
const SelfSignedSubject = require('../oauth-oidc/self_signed_subject');

const log = require('bunyan').createLogger({ name: 'agent_txn_self_signed',
  level: process.env.LOG_LEVEL || 'info' });

const ISSUER = 'https://sts.example';
const CLIENT = 'nightly';
const AGENT = 'urn:uuid:11111111-1111-4111-8111-111111111111';
const PERSON = 'urn:uuid:22222222-2222-4222-8222-222222222222';
const OTHER = 'urn:uuid:33333333-3333-4333-8333-333333333333';
const ACTION = { transaction_id: 'run-1', actions: ['delete'],
  identifier: 'https://tool.example/exports',
  details: { reason: 'expired', megabytes: '500' } };

const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
const stranger = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });

function world() {
  log.debug('Entering world().');
  const w = { agent: AGENT, host: 'host-1', covers: true,
    denies: '', asked: [], opened: 0,
    session: true, revokedKey: false, settled: 0, known: null, asks: 0,
    told: [],
    row: { agentId: AGENT, operation: 'delete',
      resource: ACTION.identifier, relationshipId: 'rel-1',
      scopes: ['read'], audiences: ['https://tool.example'] } };
  const jwk = Object.assign(pair.publicKey.export({ format: 'jwk' }),
                            { kid: 'job', use: 'sig', alg: 'ES256' });
  const answers = {
    applications: { clientConfigOf: function (id) {
      return id === CLIENT ? { jwks: JSON.stringify({ keys: [jwk] }) }
        : null;
    } },
    revocation: { registeredKeyVerdictFor: function () {
      return Promise.resolve({ refused: w.revokedKey });
    } },
    agents: { agentForOauthClient: function () {
      return w.agent ? { ok: true, agentId: w.agent } : { ok: false };
    } },
    hosts: { hostForClient: function () {
      return w.host;
    } },
    delegations: { AgentDelegations: { party: function (id) {
      return { kind: 'agent', identity: id };
    } } },
    sessions: { resolve: function () {
      w.opened += 1;
      return w.session ? { ok: true, session: { id: 'session-1' } }
        : errorCodes.mark({ ok: false, errors: ['full'] }, 'STS-AGENT-0090');
    } },
    approvals: {
      readTransaction: function (detail) {
        return { transaction: detail && detail.actions ? detail : null };
      },
      evidence: function () {
        return w.known;
      },
      sessionOf: function () {
        return '';
      },
      settle: function (request) {
        if (w.covers) {
          w.settled += 1;
          w.known = { standingId: 'standing-1', approvalId: 'approval-1',
                      transaction: request.transaction };
          return Promise.resolve({ ok: true });
        }
        w.asks += 1;
        return Promise.resolve({ ok: false });
      }
    },
    standing: {
      forPersonOnHost: function (person, host) {
        return person === 'alice' && host === 'host-1' ? ['standing-1'] : [];
      },
      get: function () {
        return w.row;
      },
      noteError: function (relationshipId, code) {
        w.told.push(relationshipId + ' ' + code);
        return Promise.resolve(1);
      },
      covering: function () {
        return Promise.resolve(w.covers ? 'standing-1' : '');
      }
    }
  };
  const deps = { nameFor: function (sub) {
    return sub === PERSON ? 'alice' : '';
  } };
  Object.keys(answers).forEach(function (name) {
    deps[name] = function () {
      return answers[name];
    };
  });
  w.subject = new SelfSignedSubject(deps);
  log.debug('Leaving world().');
  return w;
}

function signed(changed, header, key) {
  log.debug('Entering signed().');
  const now = Math.floor(Date.now() / 1000);
  const claims = Object.assign({ iss: CLIENT, sub: PERSON, aud: ISSUER,
    iat: now, exp: now + 120 }, changed || {});
  const text = [Object.assign({ alg: 'ES256', kid: 'job', typ: 'JWT' },
                              header || {}), claims].map(function (one) {
    return Buffer.from(JSON.stringify(one)).toString('base64url');
  }).join('.');
  log.debug('Leaving signed().');
  return text + '.' + crypto.sign('sha256', Buffer.from(text),
    { key: key || pair.privateKey, dsaEncoding: 'ieee-p1363' })
    .toString('base64url');
}

async function ask(w, token, details, client) {
  log.debug('Entering ask().');
  const out = await w.subject.read({ token: token,
    clientId: client || CLIENT, issuer: ISSUER,
    details: details || [ACTION], permits: function (run) {
      w.asked.push(run);
      return { risk: 'LOW', principal: 'uid=alice', approvalKind: 'ciba',
        refused: w.denies === run.action ? { code: 'STS-AGENT-0122',
          sentence: 'no', error: 'invalid_request' } : null };
    } });
  log.debug('Leaving ask().');
  return out.ok === true ? 'taken'
    : (out.refused ? out.refused.code : errorCodes.codeOf(out));
}

async function whose(t) {
  log.debug('Entering whose().');
  const now = Math.floor(Date.now() / 1000);
  t.equal(await ask(world(), signed()), 'taken', 'A. the client\'s own');
  const own = await helpers.signJwtAsOffLoop({ iss: CLIENT, sub: PERSON,
    aud: ISSUER, iat: now, exp: now + 60 }, 'RS256');
  const wrong = {
    'another key': signed({}, {}, stranger.privateKey),
    'another key under its own kid': signed({}, { kid: 'x' },
                                            stranger.privateKey),
    'this service\'s own key': own,
    'another issuer': signed({ iss: 'somebody' }),
    'another audience': signed({ aud: 'https://tool.example' }),
    'two audiences': signed({ aud: [ISSUER, 'https://tool.example'] }),
    'no expiry': signed({ exp: undefined }),
    'no time of issue': signed({ iat: undefined }),
    'an expired one': signed({ iat: now - 200, exp: now - 1 }),
    'one from the future': signed({ iat: now + 200, exp: now + 300 }),
    'one that lives an hour': signed({ exp: now + 3600 }),
    'no subject': signed({ sub: undefined }),
    'a subject by another name': signed({ sub: 'alice' }),
    'one that calls itself a Transaction Token':
      signed({}, { typ: 'txntoken+jwt' }),
    'an unsigned one': signed({}, { alg: 'none' }),
    'no token at all': 'x'
  };
  for (const name of Object.keys(wrong)) {
    t.equal(await ask(world(), wrong[name]), 'STS-AGENT-0658',
      'A. refused: ' + name);
  }
  t.equal(await ask(world(), signed(), null, 'another'), 'STS-AGENT-0658',
    'A. refused: another client\'s');
  const says = world();
  t.equal(await ask(says, signed({ sts_origin: { iss: 'https://x.example',
    sub: 'me' } })) + ' ' + says.opened, 'STS-AGENT-0662 0',
  'A. refused: one that says where the work began');
  const w = world();
  w.revokedKey = true;
  t.equal(await ask(w, signed()), 'STS-AGENT-0658',
    'A. refused: a key whose certificate is revoked');
  log.debug('Leaving whose().');
}

async function whom(t) {
  log.debug('Entering whom().');
  t.equal(await ask(world(), signed({ sub: OTHER })), 'STS-AGENT-0659',
    'B. a person who approved nothing');
  const ways = {
    'a client that is no agent\'s': { agent: '' },
    'a client on no host': { host: '' },
    'a client on another host': { host: 'host-2' },
    'another agent': { agent: OTHER },
    'one that no longer covers it': { covers: false }
  };
  for (const name of Object.keys(ways)) {
    const w = Object.assign(world(), ways[name]);
    t.equal(await ask(w, signed()) + ' ' + w.settled + ' ' + w.asks,
      'STS-AGENT-0659 0 0', 'B. ' + name + ', and nobody is asked');
  }
  let w = Object.assign(world(), { denies: 'open-session' });
  t.equal(await ask(w, signed()) + ' ' + w.opened + ' ' + w.settled,
    'STS-AGENT-0122 0 0', 'B. denied a session: none is opened');
  w = Object.assign(world(), { denies: 'issue' });
  t.equal(await ask(w, signed()) + ' ' + w.settled, 'STS-AGENT-0122 0',
    'B. denied the token: no run is taken');
  t.equal(JSON.stringify(w.asked[1].approval), JSON.stringify({
    operation: 'delete', resource: ACTION.identifier }),
  'B. it was asked about the action the approval is for');
  w = Object.assign(world(), { session: false });
  t.equal(await ask(w, signed()) + ' ' + w.settled, 'STS-AGENT-0090 0',
    'B. a session that cannot be opened');
  const details = {
    'another operation': [Object.assign({}, ACTION,
                                        { actions: ['archive'] })],
    'another resource': [Object.assign({}, ACTION,
                                       { identifier: 'https://x.example' })],
    'no action': [{}],
    'two actions': [ACTION, ACTION]
  };
  for (const name of Object.keys(details)) {
    w = world();
    t.equal(await ask(w, signed(), details[name]) + ' ' + w.settled + ' ' +
      w.asks, 'STS-AGENT-0659 0 0', 'B. ' + name);
  }
  log.debug('Leaving whom().');
}

async function once(t) {
  log.debug('Entering once().');
  const w = world();
  await ask(w, signed());
  const again = await ask(w, signed());
  t.equal(again + ' ' + w.settled, 'taken 1', 'C. one transaction, one run');
  const reordered = Object.assign({}, ACTION,
    { details: { megabytes: '500', reason: 'expired' } });
  t.equal(await ask(w, signed(), [reordered]), 'taken',
    'C. whatever order its details come in');
  const other = Object.assign({}, ACTION,
    { details: { reason: 'expired', megabytes: '1' } });
  t.equal(await ask(w, signed(), [other]) + ' ' + w.settled,
    'STS-AGENT-0659 1', 'C. its id with other details is not that run');
  w.known = Object.assign({}, w.known, { standingId: '' });
  t.equal(await ask(w, signed()), 'STS-AGENT-0659',
    'D. an approval given once is not a standing one');
  log.debug('Leaving once().');
}

async function told(t) {
  log.debug('Entering told().');
  for (const action of ['open-session', 'issue']) {
    const w = Object.assign(world(), { denies: action });
    await ask(w, signed());
    t.equal(w.told.join(), 'rel-1 STS-AGENT-0122',
      'E. a run denied ' + action + ' is told, by its code');
  }
  const w = world();
  await ask(w, signed());
  await ask(w, signed({ sub: OTHER }));
  await ask(Object.assign(w, { covers: false, known: null }), signed());
  t.equal(w.told.length, 0, 'E. one that is taken, one that names somebody ' +
    'else and one that is not covered are not');
  log.debug('Leaving told().');
}

async function run(t) {
  log.debug('Entering run().');
  await whose(t);
  await whom(t);
  await once(t);
  await told(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_txn_self_signed',
  describe: 'a scheduled run signs its own subject, for a person whose ' +
            'standing approval covers the action (#3028)',
  run: run
};
