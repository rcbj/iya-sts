// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_credential.js
//
// ===========================================================================
// AN AGENT'S CREDENTIAL AND A DELEGATION'S (#3028, section 20), OVER HTTP:
// OpenID4VCI to issue one, the status list, and OpenID4VP to present it.
//
// 1. Off by default: not in the issuer metadata.
// 2. On: issued to the agent, to its owner and to an administrator, and not
//    to a stranger, whatever the request says.
// 3. It is signed by the realm, of its own type, and about the agent.
// 4. Presented, it is accepted while the register holds the agent as live.
//    A suspension and a revocation refuse the same credential, and the
//    published status list says so too.
//
// This file is the wallet: every key and proof here is node's own `crypto`.
// `local: true`. The realm is removed.
// ===========================================================================

const assert = require('assert');
const crypto = require('crypto');
const zlib = require('zlib');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const door = require('./agent_door_kit.js');

const log = require('bunyan').createLogger({ name: 'sts_agent_credential',
  level: process.env.LOG_LEVEL || 'info' });

const stsUrl = process.env.WSTRUST_STS_URL || 'https://localhost:8081/sts';
const root = String(process.env.OID4VCI_ISSUER_URL ||
  stsUrl.replace(/\/sts\/?$/, '')).replace(/\/+$/, '');
const VCT = 'urn:iya:sts:sd-jwt-vc:agent';
const DELEGATION_VCT = 'urn:iya:sts:sd-jwt-vc:delegation';
const AGENT = 'agent_credential';
const DELEGATION = 'delegation_credential';
const VALID = 0;
const INVALID = 1;
const SUSPENDED = 2;
const job = kit.counter(log);

const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
const holderJwk = pair.publicKey.export({ format: 'jwk' });

function sign(header, payload) {
  log.debug('Entering sign().');
  const input = [header, payload].map(function (one) {
    return Buffer.from(JSON.stringify(one)).toString('base64url');
  }).join('.');
  log.debug('Leaving sign().');
  return input + '.' + crypto.sign('sha256', Buffer.from(input), {
    key: pair.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url');
}

function part(jwt, i) {
  log.debug('Entering part().');
  log.debug('Leaving part().');
  return JSON.parse(Buffer.from(String(jwt).split('~')[0].split('.')[i],
    'base64url').toString('utf8'));
}

function seconds() {
  log.debug('Entering seconds().');
  log.debug('Leaving seconds().');
  return Math.floor(Date.now() / 1000);
}

// The value of one index of a Token Status List, read as a verifier would.
async function statusOf(credential) {
  log.debug('Entering statusOf().');
  const ref = part(credential, 1).status.status_list;
  const response = await fetch(ref.uri, { headers: {
    accept: 'application/statuslist+jwt' } });
  const text = await response.text();
  assert.strictEqual(response.status, HttpStatus.OK, text.slice(0, 300));
  const list = part(text, 1).status_list;
  const bytes = zlib.inflateSync(Buffer.from(list.lst, 'base64url'));
  const per = 8 / list.bits;
  const value = (bytes[Math.floor(ref.idx / per)] >>
    ((ref.idx % per) * list.bits)) & ((1 << list.bits) - 1);
  log.debug('Leaving statusOf(). ' + value);
  return value;
}

// One presentation to the realm's Verifier: whether it was accepted.
async function present(R, credential) {
  log.debug('Entering present().');
  const started = await kit.call('POST', R.base +
    '/admin-api/verifications/start', { by: 'reference',
    format: 'dc+sd-jwt' });
  assert.strictEqual(started.status, HttpStatus.OK,
    started.text.slice(0, 400));
  const uri = new URL(started.json.walletUrl).searchParams
    .get('request_uri');
  const request = part((await kit.call('GET', uri)).text, 1);
  const query = request.dcql_query.credentials[0];
  const parts = String(credential).split('~');
  const bytes = parts.slice(0, 1).concat(parts.slice(1).filter(
    function (one) {
      return one && JSON.parse(Buffer.from(one, 'base64url')
        .toString('utf8'))[1] === 'agent_purpose';
    })).join('~') + '~';
  const presentation = bytes + sign({ alg: 'ES256', typ: 'kb+jwt' }, {
    iat: seconds(), nonce: request.nonce, aud: request.client_id,
    sd_hash: crypto.createHash('sha256').update(bytes)
      .digest('base64url') });
  const answer = await kit.call('POST', request.response_uri,
    new URLSearchParams({ state: request.state,
      vp_token: JSON.stringify({ [query.id]: [presentation] }) }));
  const verdict = await kit.call('GET', R.base +
    '/admin-api/verifications?state=' + encodeURIComponent(request.state));
  log.info('presented: ' + answer.status + ' ' +
    JSON.stringify(verdict.json).slice(0, 1500));
  log.debug('Leaving present().');
  return { accepted: answer.status === HttpStatus.OK,
           text: answer.text + verdict.text };
}

async function test() {
  log.debug('Entering test().');
  const R = await door.realm(root, 'agvc', [AGENT, DELEGATION]);
  const owner = await R.person('owner');
  const other = await R.person('other');
  const provisioner = await R.client('provisioner');
  await kit.admin(R.base, '/roles/add-member', { role: 'ADMIN_WRITE',
    kind: 'application', member: provisioner });
  const client = await R.client('agent');
  const agent = await kit.agent(R.base, owner.username, client, 'tours');
  await kit.host(R.base, owner.dn, client);
  await kit.admin(R.base, '/applications/create', { identifier: 'agvc-api',
    kind: 'oauth2-client', name: 'agvc-api', protocols: ['oauth2'],
    fields: { oauthClientId: ['agvc-api'],
              oauthAudience: ['https://a.example.com'] } });
  const relationship = await kit.delegate(R.base, other.dn, agent.urn,
    owner.dn, { scopes: ['openid'], heldScopes: ['openid'],
      audiences: ['https://a.example.com'] });

  const metadata = async function () {
    const r = await kit.call('GET', root +
      '/.well-known/openid-credential-issuer/realm/' + R.id);
    assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
    return r.json;
  };
  const off = (await metadata()).credential_configurations_supported;
  job.check('1. off by default: neither is offered', function () {
    assert.ok(!off.AgentCredential && !off.DelegationCredential);
  });
  await R.set('oid4vci.agentCredentials', true);
  await R.set('oid4vp.expectedVct', VCT);
  await kit.admin(R.base, '/verifier-request/select',
    { claims: ['agent_purpose'] });
  const meta = await metadata();
  job.check('1. on: both are, by their types and scopes', function () {
    const both = meta.credential_configurations_supported;
    assert.strictEqual(both.AgentCredential.vct, VCT);
    assert.strictEqual(both.AgentCredential.scope, AGENT);
    assert.strictEqual(both.DelegationCredential.vct, DELEGATION_VCT);
  });

  const ask = async function (token, configId, extra) {
    const nonce = (await kit.call('POST', meta.nonce_endpoint, {})).json;
    const proof = sign({ alg: 'ES256', typ: 'openid4vci-proof+jwt',
      jwk: holderJwk }, { aud: meta.credential_issuer, iat: seconds(),
      nonce: nonce.c_nonce });
    return kit.call('POST', meta.credential_endpoint, Object.assign({
      credential_configuration_id: configId, proofs: { jwt: [proof] } },
    extra || {}), { authorization: 'Bearer ' + token });
  };
  const got = function (r, what) {
    assert.ok(r.status === HttpStatus.OK && r.json.credentials, what + ': ' +
      r.status + ' ' + r.text.slice(0, 400));
    return r.json.credentials[0].credential;
  };
  const denied = function (r) {
    return r.status === HttpStatus.BAD_REQUEST && !r.json.credentials &&
      r.json.error === 'credential_request_denied';
  };
  const both = AGENT + ' ' + DELEGATION;
  const itself = await R.clientToken(client, both);
  const credential = got(await ask(itself, 'AgentCredential'), 'the agent');
  const named = { agent_id: agent.id };
  got(await ask(await R.personToken(owner.username, both),
    'AgentCredential', named), 'its owner');
  got(await ask(await R.clientToken(provisioner, both), 'AgentCredential',
    named), 'an administrator');
  job.check('2. issued to the agent, its owner and an administrator',
    function () {});
  const stranger = await R.personToken(other.username, both);
  for (const extra of [named, Object.assign({ caller: owner.dn,
    administrator: true }, named)]) {
    await kit.refusedAs(R.base, 'STS-AGENT-0675', function () {
      return ask(stranger, 'AgentCredential', extra);
    }, denied);
  }
  job.check('2. and not to a stranger, whatever the request says',
    function () {});
  const ownerToken = await R.personToken(owner.username, both);
  await R.policy('access-control', { agentCredentialRelations: 'self' });
  await kit.refusedAs(R.base, 'STS-AGENT-0675', function () {
    return ask(ownerToken, 'AgentCredential', named);
  }, denied);
  await R.policy('access-control', null);
  job.check('2. nor to its owner where the access policy leaves owners out',
    function () {});
  const delegated = got(await ask(itself, 'DelegationCredential',
    { delegation_id: relationship.id }), 'the delegation\'s delegate');

  const jwks = (await kit.call('GET', R.base + '/oauth2/jwks')).json;
  const header = part(credential, 0);
  const claims = part(credential, 1);
  const key = (jwks.keys || []).filter(function (one) {
    return one.kid === header.kid;
  })[0];
  job.check('3. signed by the realm, of its own type, about the agent',
    function () {
      assert.ok(key, 'no published key ' + header.kid);
      const segments = credential.split('~')[0].split('.');
      const hash = { ES256: 'sha256', ES384: 'sha384', ES512: 'sha512',
        RS256: 'sha256' }[header.alg];
      assert.ok(hash, header.alg);
      assert.ok(crypto.verify(hash, Buffer.from(segments[0] + '.' +
        segments[1]), { key: crypto.createPublicKey({ key: key,
        format: 'jwk' }), dsaEncoding: 'ieee-p1363' },
      Buffer.from(segments[2], 'base64url')), 'the signature');
      assert.strictEqual(header.typ, 'dc+sd-jwt');
      assert.strictEqual(claims.vct, VCT);
      assert.strictEqual(claims.sub, agent.urn);
      assert.strictEqual(claims.scope, undefined);
      assert.strictEqual(part(delegated, 1).vct, DELEGATION_VCT);
    });

  const states = [];
  const look = async function () {
    const shown = await present(R, credential);
    states.push([shown.accepted, await statusOf(credential)]);
    assert.strictEqual(shown.text.indexOf('STS-'), -1, shown.text);
  };
  await look();
  // Only the realm's policy about agents changes, and the register does not:
  // the Verifier asks it, and the status list says what the register does.
  await R.policy('agent-authorization', { lifecycles: 'restricted' });
  await look();
  // The agent's own token is good for nothing now, so its owner asks.
  await kit.refusedAs(R.base, 'STS-AGENT-0433', function () {
    return ask(ownerToken, 'AgentCredential', named);
  }, denied);
  await R.policy('agent-authorization', {});
  await kit.admin(R.base, '/agents/suspend', { id: agent.id });
  await look();
  await kit.admin(R.base, '/agents/resume', { id: agent.id });
  await look();
  await kit.admin(R.base, '/agents/revoke', { id: agent.id });
  await look();
  states.push(await statusOf(delegated));
  job.check('4. accepted while the policy permits and the agent is live, ' +
    'and the status list follows the register', function () {
    assert.deepStrictEqual(states, [[true, VALID], [false, VALID],
      [false, SUSPENDED],
      [true, VALID], [false, INVALID], INVALID]);
  });
  log.info(job.checks + ' checks passed.');
  log.debug('Leaving test().');
  return R;
}

door.main(log, test);
