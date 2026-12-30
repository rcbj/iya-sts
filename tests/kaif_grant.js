// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: kaif_grant.js
//
// ===========================================================================
// A KAIF GRANT IS ISSUED INSIDE A DELEGATION, AND NEVER WITHOUT ONE (#3625).
//
// The real `oauth-oidc/kaif_grant.ts`, registers, policy and signer, in a
// realm of its own. What a test replaces is what it breaks.
//
//   A  what a grant says, and that it verifies as nothing but a grant
//   B  an ID token alone makes no authority: no delegation, one to somebody
//      else, one that ended, was suspended or narrowed, a suspended agent
//   C  scopes: only the delegation's, patterns by whole segments
//   D  the ID token: whose, for whom, of what kind, expired, revoked, ended
//   E  the time asked for, and that no grant outlives its delegation
//   F  the agent's name, and several SPIFFE IDs
//   G  the request's shape
//   H  every refusal about the agent reads the same, and what cannot be
//      read refuses
//   I  many at once are each their own, and make no second delegation
// ===========================================================================

delete process.env.CONFIG_FILE;

const helpers = require('../common/helpers');
const errorCodes = require('../common/error_codes');
const KaifGrant = require('../oauth-oidc/kaif_grant');
const oauth2 = require('../oauth-oidc/oauth2');
const world = require('./tools/agent_authz_world');

const log = require('bunyan').createLogger({ name: 'kaif_grant',
  level: process.env.LOG_LEVEL || 'info' });

const ISSUER = 'https://sts.example';
const CLIENT = 'kaif-operator-app';
const HELD = ['invoke:completion', 'vault:read:*'];
const server = new oauth2.OAuth2Server(oauth2.OAuth2Server.defaultDeps());

function bind(k, agent, ref) {
  log.debug('Entering bind().');
  const made = world.must(k.agents.act('issueCredential', { id: agent.id,
    kind: 'spiffe', ref: ref }, 'the-admin'), 'a SPIFFE ID');
  log.debug('Leaving bind().');
  return made;
}

// A person, an agent with a SPIFFE ID and a delegation of the KAIF scopes.
function setting(k, terms) {
  log.debug('Entering setting().');
  const w = Object.assign(world.ready(k, Object.assign({ scopes: HELD },
    terms || {})), { k: k, audits: [], live: true, revoked: false,
                     ended: '' });
  w.spiffe = 'spiffe://kaif.example/agent/' + w.agent.id;
  bind(k, w.agent, w.spiffe);
  w.deps = {
    isRevoked: () => w.revoked,
    endedTokenCode: () => w.ended,
    audit: () => ({ record: (row) => w.audits.push(Object.assign({}, row,
      row.linked(''))) })
  };
  log.debug('Leaving setting().');
  return w;
}

async function idToken(w, over, typ) {
  log.debug('Entering idToken().');
  const now = Math.floor(Date.now() / 1000);
  const out = await helpers.signJwtAsOffLoop(Object.assign({ iss: ISSUER,
    sub: helpers.subjectForName(w.owner.name), aud: CLIENT, azp: CLIENT,
    iat: now, exp: now + 300, jti: 'idt-' + Math.random(), sid: 's-1' },
  over || {}), 'RS256', undefined, { header: { typ: typ || 'JWT' } });
  log.debug('Leaving idToken().');
  return out;
}

async function ask(w, body, over) {
  log.debug('Entering ask().');
  const grants = new KaifGrant(Object.assign({}, w.deps, w.broken || {}));
  const out = await grants.provision(Object.assign({
    body: Object.assign({ id_token: await idToken(w),
      agent_id: w.agent.id, scope: 'invoke:completion', ttl_seconds: 600 },
    body || {}),
    clientId: CLIENT, issuer: ISSUER, algorithm: 'RS256',
    tokenKind: (token, claims) => server.ownTokenKind(token, claims),
    boundIdTokenRefusal: () => null,
    sessionIsLive: (sid, name) => w.live && sid === 's-1' &&
      name === (w.signedIn || w.owner.name), homeRefusal: async () => w.home || '',
    personOf: (claims) => helpers.nameForSubject(claims.sub),
    emailOf: (name) => name + '@example.test' }, over || {}));
  log.debug('Leaving ask().');
  return out;
}

function code(out) {
  log.debug('Entering code().');
  log.debug('Leaving code().');
  return out.refused ? out.refused.code : 'issued';
}

function read(out) {
  log.debug('Entering read().');
  log.debug('Leaving read().');
  return helpers.verifyOwnJws(out.response.delegation_token,
                              { kaifGrant: true });
}

async function says(t, k) {
  log.debug('Entering says().');
  const w = setting(k);
  const out = await ask(w, { scope: 'invoke:completion vault:read:key' });
  t.equal(code(out), 'issued', 'A. a grant inside the delegation is issued');
  const claims = read(out);
  t.equal([claims.iss, claims.sub, claims.aud, claims.may_act.sub,
    claims.scope, claims.delegation_id, claims.email, claims.client_id,
    claims.may_sub_delegate, claims.exp - claims.iat].join(' '),
  [ISSUER, helpers.subjectForName(w.owner.name), w.spiffe, w.spiffe,
    'invoke:completion vault:read:key', w.relationship,
    w.owner.name + '@example.test', CLIENT, false, 600].join(' '),
  'A. it names the person, the agent, the scopes and the delegation');
  t.check(claims.sub.indexOf('@') < 0, 'A. sub is no address', claims.sub);
  t.equal(JSON.stringify(Object.keys(out.response).sort()),
          JSON.stringify(['agent_id', 'delegation_id', 'delegation_token',
            'expires_at', 'scope']), 'A. the answer is the draft\'s');
  t.equal(out.response.expires_at, claims.exp, 'A. and its end the grant\'s');
  let other = '';
  try {
    helpers.verifyOwnJws(out.response.delegation_token);
  } catch (e) {
    log.debug('Caught in says(): ' + e.message);
    other = e.message;
  }
  t.check(/KAIF/.test(other), 'A. no other door reads it', other);
  const row = w.audits[0];
  const signature = out.response.delegation_token.split('.')[2];
  t.check(w.audits.length === 1 && row.action === 'agent.kaif.provisioned' &&
    row.detail.relationshipId === w.relationship &&
    JSON.stringify(row).indexOf(signature) < 0,
  'A. one audit row, without the grant', JSON.stringify(row));
  log.debug('Leaving says().');
}

async function authority(t, k) {
  log.debug('Entering authority().');
  const w = setting(k);
  const other = world.person(k, 'other-' + w.agent.id.slice(0, 6));
  const theirs = { id_token: await idToken(w, {
    sub: helpers.subjectForName(other.name) }) };
  t.equal(code(await ask(w, theirs)), 'STS-KAIF-0004',
    'B. a session of somebody else is no sign-in');
  w.signedIn = other.name;
  t.equal(code(await ask(w, theirs)), 'STS-KAIF-0006',
    'B. a person who delegated nothing gets nothing');
  w.signedIn = '';
  t.equal(k.delegations.delegatesOf(other.dn).relationships.length, 0,
          'B. and no delegation is made for them');
  const second = world.agent(k, w.owner);
  bind(k, second, 'spiffe://kaif.example/agent/' + second.id);
  t.equal(code(await ask(w, { agent_id: second.id })), 'STS-KAIF-0006',
          'B. nor for an agent the person named nothing for');
  world.must(k.delegations.suspend(w.relationship), 'suspend');
  t.equal(code(await ask(w)), 'STS-KAIF-0006', 'B. suspended, none');
  world.must(k.delegations.resume(w.relationship), 'resume');
  t.equal(code(await ask(w)), 'issued', 'B. resumed, one');
  world.must(k.delegations.narrow(w.relationship,
    { scopes: ['vault:read:*'] }), 'narrow');
  t.equal(code(await ask(w)), 'STS-KAIF-0007',
          'B. narrowed, not what was taken away');
  world.must(k.delegations.revoke(w.relationship), 'revoke');
  t.equal(code(await ask(w, { scope: 'vault:read:key' })), 'STS-KAIF-0006',
          'B. revoked, none');
  const v = setting(k);
  world.must(k.agents.act('suspend', { id: v.agent.id }, 'the-admin'),
             'suspend the agent');
  t.check(/^STS-KAIF-000[568]$/.test(code(await ask(v))),
          'B. a suspended agent gets none', code(await ask(v)));
  log.debug('Leaving authority().');
}

async function scopes(t, k) {
  log.debug('Entering scopes().');
  const w = setting(k);
  for (const [scope, wanted] of [
    ['vault:read:key', 'issued'], ['vault:read:*', 'issued'],
    ['invoke:completion vault:read:a vault:read:b', 'issued'],
    ['vault:read:key:old', 'STS-KAIF-0007'],
    ['vault:write:key', 'STS-KAIF-0007'], ['vault:*:key', 'STS-KAIF-0007'],
    ['invoke:*', 'STS-KAIF-0007'], ['*', 'STS-KAIF-0007'],
    ['invoke:completion admin:revoke', 'STS-KAIF-0007']]) {
    t.equal(code(await ask(w, { scope: scope })), wanted, 'C. ' + scope);
  }
  const v = setting(k, { depth: 1 });
  t.equal(code(await ask(v, { may_sub_delegate: true })), 'STS-KAIF-0009',
          'C. it may not be passed on where the delegation may not');
  const deep = setting(k, { depth: 2 });
  t.equal(read(await ask(deep, { may_sub_delegate: true })).may_sub_delegate,
          true, 'C. and may where it may');
  log.debug('Leaving scopes().');
}

async function tokens(t, k) {
  log.debug('Entering tokens().');
  const w = setting(k);
  const now = Math.floor(Date.now() / 1000);
  const bad = {
    'not a token': 'nothing',
    'for another client': await idToken(w, { aud: 'x', azp: 'x' }),
    'of another issuer': await idToken(w, { iss: 'https://else.example' }),
    'an access token': await idToken(w, {}, 'at+jwt'),
    'one that names no sign-in': await idToken(w, { sid: undefined }),
    'one from an exchange': await idToken(w, { sts_origin_clients:
      [{ client_id: 'another', at: now * 1000 }] }),
    'one whose origins are sealed': await idToken(w, { sts_oc: 'x' }),
    'expired past the skew': await idToken(w, { exp: now - 11 }),
    'with no jti': await idToken(w, { jti: undefined }),
    'a grant': (await ask(w)).response.delegation_token,
    'of nobody here': await idToken(w, { sub:
      'urn:uuid:99999999-9999-4999-8999-999999999999' })
  };
  for (const what of Object.keys(bad)) {
    const out = await ask(w, { id_token: bad[what] });
    t.equal(code(out) + ' ' + (out.refused || {}).error,
            'STS-KAIF-0004 invalid_grant', 'D. ' + what);
  }
  t.equal(code(await ask(w, { id_token: await idToken(w,
    { exp: now - 5 }) })), 'issued', 'D. expired within the skew');
  t.equal(code(await ask(w, {}, { clientId: '' })), 'STS-KAIF-0004',
          'D. no client');
  t.equal(code(await ask(w, {}, { boundIdTokenRefusal: () => ({}) })),
          'STS-KAIF-0004', 'D. key-bound, without its key');
  for (const [what, name, value, was] of [
    ['revoked', 'revoked', true, false],
    ['of a client withdrawn since', 'ended', 'STS-X', ''],
    ['of a session that ended', 'live', false, true]]) {
    w[name] = value;
    t.equal(code(await ask(w)), 'STS-KAIF-0004', 'D. ' + what);
    w[name] = was;
  }
  w.home = 'elsewhere';
  t.equal(code(await ask(w)), 'STS-KAIF-0011',
          'D. of somebody their home cell does not confirm');
  w.home = '';
  t.equal(code(await ask(w)), 'issued', 'D. and otherwise issued');
  log.debug('Leaving tokens().');
}

async function times(t, k) {
  log.debug('Entering times().');
  const w = setting(k);
  for (const [ttl, wanted] of [[60, 'issued'], [86400, 'issued'],
    ['600', 'issued'], [59, 'STS-KAIF-0003'], [86401, 'STS-KAIF-0003'],
    [undefined, 'STS-KAIF-0003'], [600.5, 'STS-KAIF-0003'],
    [-600, 'STS-KAIF-0003'], ['1e3', 'STS-KAIF-0003']]) {
    t.equal(code(await ask(w, { ttl_seconds: ttl })), wanted, 'E. ' + ttl);
  }
  const end = Math.floor(Date.now() / 1000) + 120;
  const short = setting(k, { expiresAt: new Date(end * 1000)
    .toISOString() });
  t.equal(read(await ask(short, { ttl_seconds: 86400 })).exp, end,
          'E. a grant ends with its delegation');
  log.debug('Leaving times().');
}

async function names(t, k) {
  log.debug('Entering names().');
  const w = setting(k);
  for (const name of [w.agent.urn, w.agent.id.toUpperCase(), w.spiffe]) {
    t.equal(code(await ask(w, { agent_id: name })), 'issued', 'F. ' + name);
  }
  for (const name of ['lyra', 'spiffe://kaif.example/nobody',
    w.spiffe.replace('kaif.example', 'KAIF.example'),
    '99999999-9999-4999-8999-999999999999', '../' + w.agent.id]) {
    t.equal(code(await ask(w, { agent_id: name })), 'STS-KAIF-0005',
            'F. ' + name);
  }
  bind(k, w.agent, w.spiffe + '/second');
  t.equal(code(await ask(w)), 'STS-KAIF-0005',
          'F. of two SPIFFE IDs, none is guessed');
  t.equal(read(await ask(w, { agent_id: w.spiffe + '/second' })).aud,
          w.spiffe + '/second', 'F. and the one named is used');
  const bare = world.ready(k, { scopes: HELD });
  t.equal(code(await ask(Object.assign(bare, { deps: w.deps, live: true }))),
          'STS-KAIF-0005', 'F. an agent with none has no grant');
  log.debug('Leaving names().');
}

async function shapes(t, k) {
  log.debug('Entering shapes().');
  const w = setting(k);
  for (const body of [{ id_token: '' }, { agent_id: undefined },
    { scope: ' ' }, { scope: ['invoke:completion'] }, { agent_id: {} },
    { scope: 'vault::read' }, { scope: 'vault:re*' }, { scope: 'a"b' },
    { scope: Array(65).fill('invoke:completion').join(' ') },
    { may_sub_delegate: 'yes' }]) {
    const out = await ask(w, body);
    t.equal(code(out) + ' ' + (out.refused || {}).status,
            'STS-KAIF-0002 400', 'G. ' + JSON.stringify(body).slice(0, 60));
  }
  log.debug('Leaving shapes().');
}

async function sentences(t, k) {
  log.debug('Entering sentences().');
  const w = setting(k);
  const said = [await ask(w, { agent_id: 'lyra' }),
    await ask(w, { scope: 'admin:revoke' }),
    await ask(w, { may_sub_delegate: true }),
    await ask(w, { agent_id: '99999999-9999-4999-8999-999999999999' })]
    .map((one) => JSON.stringify([one.refused.error, one.refused.status,
      one.refused.sentence]));
  t.equal(new Set(said).size, 1, 'H. each reads the same to the client');
  const broken = {
    'agents': { agents: () => {
      throw new Error('unreadable');
    } },
    'delegations': { delegations: () => ({ live: () => {
      throw new Error('unreadable');
    } }) },
    'revocations': { isRevoked: () => {
      throw new Error('unreadable');
    } }
  };
  for (const what of Object.keys(broken)) {
    w.broken = broken[what];
    const out = await ask(w);
    t.equal(code(out) + ' ' + (out.refused || {}).status,
            'STS-KAIF-0010 503', 'H. ' + what + ' that cannot be read');
  }
  const away = () => errorCodes.mark({ ok: false, errors: [''] },
    'STS-AGENT-0330');
  for (const [what, name, from] of [['delegations', 'intersect',
    k.delegations], ['agents', 'issuanceRefusal', k.agents]]) {
    w.broken = { [what]: () => Object.assign(Object.create(from),
      { [name]: away }) };
    t.equal(code(await ask(w)), 'STS-KAIF-0010', 'H. ' + name +
      '() that says it could not read');
  }
  w.broken = null;
  t.equal(code(await ask(w, {}, { homeRefusal: async () => {
    throw new Error('no answer');
  } })), 'STS-KAIF-0010', 'H. a home cell that did not answer');
  log.debug('Leaving sentences().');
}

async function together(t, k) {
  log.debug('Entering together().');
  const w = setting(k);
  const all = await Promise.all(Array(20).fill(0).map(() => ask(w)));
  t.equal(all.filter((one) => code(one) === 'issued').length, 20,
          'I. twenty at once are issued');
  t.equal(new Set(all.map((one) => read(one).jti)).size, 20,
          'I. each with an id of its own');
  t.equal(k.delegations.delegatesOf(w.owner.dn).relationships.length, 1,
          'I. on the one delegation there was');
  log.debug('Leaving together().');
}

async function run(t) {
  log.debug('Entering run().');
  const k = world.registers();
  await world.inRealm(k, 'kaif', async function () {
    for (const part of [says, authority, scopes, tokens, times, names,
      shapes, sentences, together]) {
      await part(t, k);
    }
  });
  log.debug('Leaving run().');
}

module.exports = {
  name: 'kaif_grant',
  describe: 'a KAIF grant is issued inside a delegation in force, and ' +
    'never without one',
  run: run
};
