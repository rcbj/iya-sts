// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: kaif_exchange.js
//
// ===========================================================================
// WHAT A KAIF EXCHANGE IS MINTED WITH, AND WHAT REFUSES IT (#3625).
//
// The real `oauth-oidc/kaif_exchange.ts`, `kaif_grant.ts`, registers and
// policies, in a realm of its own. The SVID is `agent_proof.ts`'s to verify,
// so its answer is given here; `tests/protocol/sts_kaif_exchange.js` has a
// real one.
//
//   A  the draft's worked case: person, agent, tier, depth, life
//   B  the life ends with the first of the tier, the grant, the SVID and
//      the delegation
//   C  scopes, by the grant and by the delegation
//   D  what cannot be read is 503, and never a yes
//   E  passing on: the flag, both tiers, the depth, no second turn
//   F  a token ends with what it came from, and with the switch; a scope
//      inside a pattern of the delegation is still good
//   G  the request's shape, and the client
//   H  only a KAIF token is one
//   I  a pattern the delegation lists hides nothing: the never list and the
//      classes are asked about the scope, and about all a pattern is good for
// ===========================================================================

delete process.env.CONFIG_FILE;

const helpers = require('../common/helpers');
const config = require('../common/config');
const errorCodes = require('../common/error_codes');
const KaifExchange = require('../oauth-oidc/kaif_exchange');
const KaifGrant = require('../oauth-oidc/kaif_grant');
const renewal = require('../oauth-oidc/agent_renewal');
const world = require('./tools/agent_authz_world');

const log = require('bunyan').createLogger({ name: 'kaif_exchange',
  level: process.env.LOG_LEVEL || 'info' });

const ISSUER = 'https://sts.example';
const PATTERN = 'vault:read:*';
const KEY = 'vault:read:key';
const TYPE = 'urn:ietf:params:oauth:token-type:';
const AT = world.RESOURCE;

function now() {
  log.debug('Entering now().');
  log.debug('Leaving now().');
  return Math.floor(Date.now() / 1000);
}

function spiffeOf(k, agent) {
  log.debug('Entering spiffeOf().');
  const id = 'spiffe://kaif.example/agent/' + agent.id;
  world.must(k.agents.act('issueCredential', { id: agent.id, kind: 'spiffe',
    ref: id }, 'the-admin'), 'a SPIFFE ID');
  log.debug('Leaving spiffeOf().');
  return id;
}

function rate(k, agent, tier) {
  log.debug('Entering rate().');
  world.must(k.agents.act('setAuthorizationTier', { id: agent.id,
    tier: tier }, 'the-admin'), 'a tier');
  log.debug('Leaving rate().');
}

function setting(k, terms) {
  log.debug('Entering setting().');
  const w = Object.assign(world.ready(k, Object.assign({
    scopes: [PATTERN] }, terms || {})), { k: k, revoked: [], broken: {},
    until: now() + 3600 });
  w.agent.spiffe = spiffeOf(k, w.agent);
  log.debug('Leaving setting().');
  return w;
}

// A grant by the real issuer, whose own checks are `tests/kaif_grant.js`'s.
async function granted(w, body, agent) {
  log.debug('Entering granted().');
  const idToken = await helpers.signJwtAsOffLoop({ iss: ISSUER,
    sub: helpers.subjectForName(w.owner.name), aud: 'web', azp: 'web',
    iat: now(), exp: now() + 300, jti: 'idt-' + Math.random(), sid: 's-1' },
  'RS256', undefined, { header: { typ: 'JWT' } });
  const out = await new KaifGrant().provision({
    body: Object.assign({ id_token: idToken,
      agent_id: (agent || w.agent).spiffe, scope: PATTERN,
      ttl_seconds: 600 }, body || {}),
    clientId: 'web', issuer: ISSUER, algorithm: 'RS256',
    tokenKind: () => 'id_token', boundIdTokenRefusal: () => null,
    sessionIsLive: () => true, homeRefusal: async () => '',
    personOf: (claims) => helpers.nameForSubject(claims.sub),
    emailOf: (name) => name + '@example.test' });
  if (out.refused) {
    throw new Error('fixture: no grant: ' + JSON.stringify(out.refused));
  }
  log.debug('Leaving granted().');
  return out.response.delegation_token;
}

async function ask(w, subject, body, over, agent) {
  log.debug('Entering ask().');
  const who = agent || w.agent;
  const proved = async () => w.proof || { ok: true, agent: who.urn,
    host: who.host, hosts: [who.host], via: 'svid', credential: 'c',
    spiffeId: who.spiffe, expiresAt: w.until };
  const exchange = new KaifExchange(Object.assign({
    isRevoked: (jti) => w.revoked.indexOf(jti) >= 0,
    proof: () => ({ agentOf: proved, svidAgent: proved }) }, w.broken));
  const out = await exchange.exchange(Object.assign({
    body: Object.assign({ subject_token: subject,
      subject_token_type: TYPE + 'access_token', actor_token: 'an.svid.x',
      actor_token_type: TYPE + 'jwt', scope: KEY }, body || {}),
    audiences: [AT], detailed: false, clientId: who.client,
    clientAuthenticated: true, issuer: ISSUER, base: ISSUER,
    ownAccessToken: () => w.presented || null,
    personOf: (claims) => helpers.nameForSubject(claims.sub),
    homeRefusal: async () => w.home || '',
    policyRefusal: () => w.policy || null,
    emailOf: (name) => name + '@example.test' }, over || {}));
  log.debug('Leaving ask().');
  return out;
}

function code(out) {
  log.debug('Entering code().');
  log.debug('Leaving code().');
  return out.refused ? out.refused.code + ' ' + out.refused.error + ' ' +
    out.refused.status : 'issued';
}

// The claims `oauth2.ts` puts on the token, as an exchange reads them back.
function minted(w, grant) {
  log.debug('Entering minted().');
  log.debug('Leaving minted().');
  return { iss: ISSUER, sub: grant.user.sub, aud: grant.audience,
    exp: now() + grant.lifetimeCapS, jti: 'at-' + Math.random(),
    scope: grant.scope, act: grant.act, sts_agent: grant.sts_agent,
    relationshipId: grant.relationshipId, sessionId: grant.sessionId,
    kaif: grant.kaif.claims, actor: grant.kaif.actor,
    may_sub_delegate: grant.kaif.maySubDelegate };
}

async function worked(t, k) {
  log.debug('Entering worked().');
  const w = setting(k);
  rate(k, w.agent, '0.65');
  const token = await granted(w);
  const out = await ask(w, token);
  t.equal(code(out), 'issued', 'A. the grant and the SVID are enough');
  const g = out.grant;
  t.equal(g.kaif.claims.authorization_tier + ' ' +
    g.kaif.claims.authorization_tier_value, 'STANDARD 0.65', 'A. its tier');
  t.equal(g.kaif.claims.delegation_depth, 0, 'A. directly from the person');
  t.equal(g.kaif.claims.delegation_id, w.relationship,
    'A. the delegation it is issued on');
  t.equal(g.relationshipId, w.relationship, 'A. which every use reads again');
  t.equal(g.kaif.claims.principal_chain.join(), g.user.sub,
    'A. the person alone is behind it');
  t.equal(g.kaif.actor.sub, w.agent.spiffe, 'A. the actor is the agent');
  t.equal(g.act.sub, w.agent.urn, 'A. and act names the same one');
  t.equal(g.lifetimeCapS, 600, 'A. STANDARD is 600 seconds at most');
  t.equal(g.scope, KEY, 'A. the scope asked for, not the pattern');
  t.equal(g.withRefresh, false, 'A. and no refresh token');
  t.equal(g.noIdToken, true, 'A. nor an ID token to ask for a grant with');
  log.debug('Leaving worked().');
}

async function life(t, k) {
  log.debug('Entering life().');
  const w = setting(k);
  const token = await granted(w);
  t.equal((await ask(w, token)).grant.lifetimeCapS, 300,
    'B. PROVISIONAL is 300');
  w.until = now() + 60;
  const bySvid = (await ask(w, token)).grant.lifetimeCapS;
  t.check(bySvid > 50 && bySvid <= 60, 'B. no longer than the SVID');
  w.until = now() + 3600;
  const short = (await ask(w, await granted(w, { ttl_seconds: 120 })))
    .grant.lifetimeCapS;
  t.check(short > 110 && short <= 120, 'B. nor than the grant');
  const soon = setting(k, { expiresAt: new Date((now() + 90) * 1000)
    .toISOString().replace(/\.\d+Z$/, 'Z') });
  const by = (await ask(soon, await granted(soon))).grant.lifetimeCapS;
  t.check(by > 80 && by <= 90, 'B. nor than the delegation');
  w.until = now() - 4;
  const late = (await ask(w, token)).grant.lifetimeCapS;
  t.check(late > 3 && late <= 6, 'B. what ended within the clock skew is ' +
    'good for the rest of it', late);
  w.until = now() - 10;
  t.equal(code(await ask(w, token)), 'STS-KAIF-0024 invalid_grant 400',
    'B. and past it leaves nothing');
  log.debug('Leaving life().');
}

async function scopes(t, k) {
  log.debug('Entering scopes().');
  const w = setting(k);
  const NO = 'STS-KAIF-0020 invalid_scope 400';
  const narrow = await granted(w, { scope: KEY });
  t.equal(code(await ask(w, narrow)), 'issued', 'C. what the grant names');
  t.equal(code(await ask(w, narrow, { scope: 'vault:read:other' })), NO,
    'C. the delegation has more, the grant does not');
  t.equal(code(await ask(w, narrow, { scope: PATTERN })), NO,
    'C. a pattern is more than one key');
  t.equal((await ask(w, narrow, { scope: '' })).grant.scope, KEY,
    'C. none asked for is the grant\'s');
  const wide = await granted(w);
  world.must(k.delegations.revoke(w.relationship), 'revoked');
  t.check(/^STS-KAIF-0023 /.test(code(await ask(w, wide))),
    'C. and a delegation revoked since allows none of it');
  log.debug('Leaving scopes().');
}

async function unread(t, k) {
  log.debug('Entering unread().');
  const w = setting(k);
  const token = await granted(w);
  const away = function () {
    throw new Error('the register is away');
  };
  const LATER = 'STS-KAIF-0026 temporarily_unavailable 503';
  for (const name of ['isRevoked', 'agents', 'delegations', 'issue',
    'endedTokenCode']) {
    w.broken = { [name]: away };
    t.equal(code(await ask(w, token)), LATER, 'D. ' + name);
  }
  w.broken = {};
  w.proof = { ok: false, code: 'STS-AGENT-1044', sentence: '', errors: [] };
  t.equal(code(await ask(w, token)), LATER, 'D. which agent it is');
  w.proof = { ok: false, code: 'STS-AGENT-1035', sentence: '', errors: [] };
  t.equal(code(await ask(w, token)), 'STS-AGENT-1035 invalid_client 401',
    'D. and an SVID that is no good is the actor\'s fault');
  w.proof = null;
  const marked = (from, name) => () => Object.assign(Object.create(from),
    { [name]: () => errorCodes.mark({ ok: false, errors: [''] },
      'STS-AGENT-0330') });
  for (const name of ['read', 'live']) {
    w.broken = { delegations: marked(k.delegations, name) };
    t.equal(code(await ask(w, token)), LATER, 'D. a delegation, by ' + name);
  }
  w.broken = {};
  w.home = 'not known there';
  t.equal(code(await ask(w, token)), 'STS-KAIF-0025 invalid_grant 400',
    'D. a home cell that says no');
  log.debug('Leaving unread().');
}

async function passing(t, k) {
  log.debug('Entering passing().');
  const owner = world.person(k, 'owner-' + Math.random().toString(36)
    .slice(2, 8));
  const b = world.agent(k, owner);
  b.spiffe = spiffeOf(k, b);
  const w = setting(k, { depth: 3, delegates: [b.urn] });
  const under = world.grant(k, w.agent.urn, b.urn, { scopes: [PATTERN],
    sponsor: w.owner.dn, parent: w.relationship, depth: 2 });
  rate(k, w.agent, '0.9');
  rate(k, b, '0.9');
  const yes = await granted(w, { may_sub_delegate: true });
  const first = await ask(w, yes);
  t.equal(code(first), 'issued', 'E. the first agent\'s token');
  w.presented = minted(w, first.grant);
  const second = await ask(w, 'x.y.z', {}, {}, b);
  t.equal(code(second), 'issued', 'E. and the second\'s, from it');
  t.equal(second.grant.kaif.claims.delegation_depth, 1, 'E. one deeper');
  t.equal(second.grant.relationshipId, under.id,
    'E. on the delegation between the two');
  t.equal(second.grant.kaif.claims.principal_chain.join(' '),
    w.presented.sub + ' ' + w.agent.spiffe, 'E. who is behind it');
  t.equal(second.grant.kaif.claims.derived_from.length, 2,
    'E. the grant and the token above');
  const TIER = 'STS-KAIF-0021 insufficient_trust 403';
  const DEEP = 'STS-KAIF-0022 delegation_depth_exceeded 403';
  rate(k, w.agent, '0.6');
  t.equal(code(await ask(w, 'x.y.z', {}, {}, b)), TIER,
    'E. the first one rated lower since');
  rate(k, w.agent, '0.9');
  rate(k, b, '0.6');
  t.equal(code(await ask(w, 'x.y.z', {}, {}, b)), DEEP,
    'E. a second one whose tier goes no deeper');
  rate(k, b, '0.9');
  const kept = w.presented;
  let reads = 0;
  for (const [what, last] of [['delegation between them', 1],
    ['one above it', 2]]) {
    reads = 0;
    w.broken = { delegations: () => Object.assign(Object.create(
      k.delegations), { read: function (id) {
      reads += 1;
      return reads < last ? k.delegations.read(id) : errorCodes.mark(
        { ok: false, errors: [''] }, 'STS-AGENT-0330');
    } }) };
    t.equal(code(await ask(w, 'x.y.z', {}, {}, b)),
      'STS-KAIF-0026 temporarily_unavailable 503', 'E. the ' + what +
      ' that cannot be read is not a no');
  }
  w.broken = {};
  w.presented = Object.assign({}, kept, { may_sub_delegate: false });
  t.equal(code(await ask(w, 'x.y.z', {}, {}, b)), DEEP, 'E. not said to');
  w.presented = Object.assign({}, kept, { act: { sub: w.agent.urn,
    act: { sub: b.urn } } });
  t.equal(code(await ask(w, 'x.y.z', {}, {}, b)), DEEP,
    'E. nobody has a second turn');
  w.presented = Object.assign({}, kept, { kaif: Object.assign({}, kept.kaif,
    { delegation_depth: 3 }) });
  t.equal(code(await ask(w, 'x.y.z', {}, {}, b)), DEEP,
    'E. nor goes past the deepest tier');
  w.presented = Object.assign({}, kept, { kaif: Object.assign({}, kept.kaif,
    { authorization_tier_value: 0.6 }) });
  t.equal(code(await ask(w, 'x.y.z', {}, {}, b)), TIER,
    'E. a token issued at a lower tier stays there');
  w.presented = null;
  t.equal(code(await ask(w, 'x.y.z', {}, {}, b)),
    'STS-KAIF-0017 invalid_grant 400', 'E. a token that is not good now');
  log.debug('Leaving passing().');
}

async function endings(t, k) {
  log.debug('Entering endings().');
  const w = setting(k);
  const out = await ask(w, await granted(w));
  const claims = minted(w, out.grant);
  t.equal(renewal.ended(claims) || '', '', 'F. good while all of it stands');
  t.equal(renewal.scopeNow(claims), KEY,
    'F. with the scope that a pattern of the delegation covers');
  t.check(!!renewal.ended(Object.assign({}, claims, { scope: 'vault:x:y' })),
    'F. and not one that none covers');
  const revoked = new KaifExchange({ isRevoked: (jti) =>
    jti === claims.kaif.derived_from[0] });
  t.equal(revoked.ended(claims), 'STS-KAIF-0027', 'F. the grant revoked');
  t.equal(new KaifExchange({ isRevoked: () => false }).ended(
    Object.assign({}, claims, { kaif: {} })), 'STS-KAIF-0027',
  'F. a token that does not say what it came from');
  world.must(config.setOverride('oauth2.kaif', 'off'), 'off');
  t.equal(renewal.ended(claims), 'STS-KAIF-0027', 'F. KAIF turned off');
  world.must(config.setOverride('oauth2.kaif', '00'), 'on');
  log.debug('Leaving endings().');
}

async function shapes(t, k) {
  log.debug('Entering shapes().');
  const w = setting(k);
  const token = await granted(w);
  const BAD = 'STS-KAIF-0016 invalid_request 400';
  const each = [['another subject type', { subject_token_type: TYPE + 'jwt' }],
    ['no actor', { actor_token: '' }],
    ['another actor type', { actor_token_type: TYPE + 'access_token' }],
    ['the grant as the actor', { actor_token: token }],
    ['a refresh token asked for', { requested_token_type: TYPE +
      'refresh_token' }],
    ['a scope with an empty segment', { scope: 'vault::key' }]];
  for (const [what, body] of each) {
    t.equal(code(await ask(w, token, body)), BAD, 'G. ' + what);
  }
  t.equal(code(await ask(w, token, {}, { audiences: [] })), BAD,
    'G. no audience');
  t.equal(code(await ask(w, token, {}, { audiences: [AT, 'https://b/'] })),
    BAD, 'G. two audiences');
  t.equal(code(await ask(w, token, {}, { detailed: true })), BAD,
    'G. authorization_details');
  const CLIENT = 'STS-KAIF-0018 invalid_client 401';
  t.equal(code(await ask(w, token, {}, { clientAuthenticated: false })),
    CLIENT, 'G. a client that did not authenticate');
  t.equal(code(await ask(w, token, {}, { clientId: '' })), CLIENT,
    'G. no client');
  world.must(config.setOverride('oauth2.kaifClientAuthentication',
    'optional'), 'optional');
  const bare = await ask(w, token, {}, { clientId: '',
                                        clientAuthenticated: false });
  t.equal(code(bare), 'issued', 'G. unless the realm takes the SVID alone');
  t.equal(code(await ask(w, token, {}, { clientAuthenticated: false })),
    CLIENT, 'G. though a client that is named still authenticates');
  t.equal(bare.grant.token_client_id, w.agent.spiffe,
    'G. and the token\'s client is then the SPIFFE ID');
  world.must(config.setOverride('oauth2.kaifClientAuthentication',
    'required'), 'required');
  w.policy = { target: false };
  t.equal(code(await ask(w, token)), 'STS-KAIF-0029 invalid_grant 400',
    'G. the delegation policy says no');
  w.policy = { target: true };
  t.equal(code(await ask(w, token)), 'STS-KAIF-0029 invalid_target 400',
    'G. or not there');
  w.policy = null;
  const other = world.agent(k, w.owner);
  other.spiffe = spiffeOf(k, other);
  t.equal(code(await ask(w, token, {}, {}, other)),
    'STS-KAIF-0019 invalid_grant 400', 'G. another agent\'s grant');
  log.debug('Leaving shapes().');
}

async function kinds(t, k) {
  log.debug('Entering kinds().');
  const w = setting(k);
  const token = await granted(w);
  const jwt = (claims) => 'e30.' + Buffer.from(JSON.stringify(claims))
    .toString('base64url') + '.x';
  const is = (body) => KaifExchange.isPresented(body);
  t.check(is({ subject_token: token }), 'H. a grant');
  t.check(is({ subject_token: 'a.b.c', actor_token: token }),
    'H. a grant as the actor, to be refused');
  t.check(is({ subject_token: jwt({ iss: ISSUER, kaif: {} }) }),
    'H. an access token that says kaif');
  t.check(is({ subject_token: jwt({ iss: 'https://else', kaif: {} }) }),
    'H. another issuer\'s too, to be refused');
  world.must(config.setOverride('oauth2.kaif', 'off'), 'off');
  t.check(is({ subject_token: token }), 'H. a grant where KAIF is off');
  const said = await helpers.signJwtAsOffLoop({ iss: ISSUER, kaif: {} },
    'RS256', undefined, { header: { typ: 'at+jwt' } });
  t.check(is({ subject_token: said }), 'H. and this realm\'s own token');
  t.check(!is({ subject_token: jwt({ iss: 'https://else', kaif: {} }) }),
    'H. but not another issuer\'s, which the claim says nothing of');
  world.must(config.setOverride('oauth2.kaif', '00'), 'on');
  t.check(!is({ subject_token: jwt({ iss: ISSUER }) }),
    'H. nor any other token');
  t.check(!is({ subject_token: 'x' }) && !is({}), 'H. nor what is none');
  log.debug('Leaving kinds().');
}

async function patterns(t, k) {
  log.debug('Entering patterns().');
  const DELETE = 'vault:delete:key';
  const ALL = 'vault:*:*';
  const NEVER = 'agents.neverOperations';
  const CLASSES = 'agents.operationClasses';
  const w = setting(k, { scopes: [ALL] });
  const token = await granted(w, { scope: ALL });
  const tried = async function (what, body) {
    const said = [];
    for (const scope of [DELETE, ALL, 'vault:delete:*', KEY]) {
      said.push((await ask(w, token, { scope: scope })).refused ? 'no'
        : 'yes');
    }
    t.equal(said.join(' '), body, 'I. ' + what);
  };
  await tried('nothing said of any of them', 'yes yes yes yes');
  const held = minted(w, (await ask(w, token, { scope: ALL })).grant);
  const both = minted(w, (await ask(w, token, { scope: KEY + ' ' + DELETE }))
    .grant);
  const was = config.value(CLASSES);
  world.must(config.setOverride(CLASSES, [].concat(was).join(',') + ',' +
    DELETE + '=consequential'), 'a class');
  await tried('one that needs an approval', 'no no no yes');
  t.equal((await ask(w, token, { scope: KEY + ' ' + DELETE })).refused.code,
    'STS-KAIF-0020', 'I. nor beside one that does not');
  world.must(config.setOverride(CLASSES, [].concat(was).join(',')), 'back');
  world.must(config.setOverride(NEVER, DELETE.toUpperCase()), 'never');
  await tried('one no agent may do, in any case', 'no no no yes');
  t.check(!!renewal.ended(held), 'I. a token for all of them has ended');
  t.equal(renewal.scopeNow(both), KEY, 'I. and one for two has the other');
  t.equal(code(await ask(w, await granted(w, { scope: DELETE }),
    { scope: '' })).split(' ')[1], 'invalid_grant',
  'I. a grant that names it alone buys nothing');
  world.must(config.setOverride(NEVER, 'vault:delete:*'), 'a pattern');
  await tried('all of a pattern no agent may do', 'no no no yes');
  t.equal(renewal.scopeNow(both), KEY, 'I. and of a token\'s scopes');
  world.must(config.setOverride(NEVER, ''), 'none');
  world.must(config.setOverride(CLASSES, [].concat(was).join(',') +
    ',vault:delete:*=consequential'), 'a pattern\'s class');
  await tried('all of a pattern that needs an approval', 'no no no yes');
  world.must(config.setOverride(CLASSES, [].concat(was).join(',')), 'back');
  const any = setting(k, { scopes: ['*:*', 'report:use'] });
  const wide = await granted(any, { scope: 'account:manage report:use a:b' });
  t.equal(code(await ask(any, wide, { scope: 'a:b' })), 'issued',
    'I. a pattern is good for what nobody guards');
  t.equal(code(await ask(any, wide, { scope: 'account:manage' })),
    'STS-KAIF-0020 invalid_scope 400', 'I. and for nothing that is guarded');
  t.equal(code(await ask(any, await granted(any, { scope: '*:*' }),
    { scope: '*:*' })), 'STS-KAIF-0020 invalid_scope 400',
  'I. so the pattern itself is not');
  await tried('and all again once it is not', 'yes yes yes yes');
  log.debug('Leaving patterns().');
}

async function run(t) {
  log.debug('Entering run().');
  const k = world.registers();
  await world.inRealm(k, 'kaifx', async function () {
    world.must(config.setOverride('oauth2.kaif', '00'), 'on');
    for (const part of [worked, life, scopes, unread, passing, endings,
      shapes, kinds, patterns]) {
      await part(t, k);
    }
  });
  log.debug('Leaving run().');
}

module.exports = {
  name: 'kaif_exchange',
  describe: 'a KAIF exchange is held to the grant, the agent\'s proof, its ' +
    'tier and the delegation',
  run: run
};
