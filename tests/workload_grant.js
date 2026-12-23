// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: workload_grant.js
//
// ===========================================================================
// A WORKLOAD AUTHORIZATION GRANT: WHICH ONE IS VALID, AND WHAT IS TRUE OF IT
// (#3028, section 20). `AgentPlatformGrant.gather()` in process.
//
// 1. With nothing registered, or the registration suspended, none is.
// 2. Every validity check, one assertion each, each wrong in one thing.
// 3. A tenant is part of who the workload is.
// 4. A local identifier in `sub` is nobody here.
// 5. One assertion is good once, also for requests that arrive together.
// 6. The facts are the records' own state. Nothing in them is a decision:
//    a suspended agent and a delegation that is gone are answered, not
//    refused, because the refusal is the policy's.
//
// The example is a records service, not the ticket's.
// ===========================================================================

const kit = require('./agent_grant_kit.js');

function childMain() {
  const nodeCrypto = require('crypto');
  require(process.env.AGK_ROOT + '/tests/agent_grant_kit.js').inChild(
    async function (w) {
      const note = w.note;
      const TYP = { typ: w.outside.WAG };
      const issuer = w.outside.issuer('https://platform.agk.test/' + w.stamp);
      const SUB = 'worker/Night-Shift 7';
      const robot = w.agent('robot');
      const wag = function (claims, header, from) {
        return (from || issuer).sign(Object.assign({ sub: SUB,
          aud: w.ISSUER }, claims || {}), Object.assign({}, TYP,
          header || {}));
      };

      // --- 1. Nothing registered.
      const none = await w.refusedFor('1. with no registration a grant',
        'STS-AGENT-0600', wag());
      note(none.error === 'invalid_grant' && none.status === 400,
        '1. as an invalid grant', JSON.stringify(none));
      const platform = w.register({ name: 'Night', profile: 'wag',
        issuer: issuer.issuer, jwks: JSON.stringify(issuer.jwks),
        sponsor: 'alice-' + w.stamp, host: robot.host });
      w.must(w.agents.act('issueCredential', { id: robot.id,
        kind: 'workload', issuer: issuer.issuer, subject: SUB }, 'agk'),
      'the agent\'s workload');
      const row = w.delegate(w.alice, robot);
      const first = await w.accepted('1. once registered it is valid',
        wag());
      note(first && first.agent.id === robot.urn, '1. and it is the agent ' +
        'that workload was recorded for', JSON.stringify(first));
      const other = w.outside.issuer(issuer.issuer);
      w.platforms.act('suspend', { id: platform.id }, 'agk');
      await w.refusedFor('1. with the registration suspended a grant',
        'STS-AGENT-0600', wag());
      w.platforms.act('resume', { id: platform.id }, 'agk');

      // --- 2. One thing wrong at a time.
      const now = Math.floor(Date.now() / 1000);
      await w.refusedFor('2. an assertion of the other kind',
        'STS-AGENT-0600', wag({}, { typ: w.outside.ID_JAG }));
      await w.refusedFor('2. an assertion declaring no kind',
        'STS-AGENT-0600', wag({}, { typ: 'JWT' }));
      await w.refusedFor('2. one from an issuer nobody registered',
        'STS-AGENT-0600', wag({ iss: 'https://other.agk.test' }));
      await w.refusedFor('2. one signed with another key under the ' +
        'registered kid', 'STS-AGENT-0614',
      wag({}, { kid: issuer.kid }, other));
      await w.refusedFor('2. one carrying its own key', 'STS-AGENT-0614',
        wag({}, { kid: undefined, jwk: other.jwks.keys[0] }, other));
      const cert = w.load('common/crypto').selfSignedRsaCertificate({
        commonName: 'agk', bits: 3072 });
      const b64u = function (value) {
        return Buffer.from(JSON.stringify(value)).toString('base64url');
      };
      const body = b64u({ alg: 'RS256', typ: w.outside.WAG,
        x5c: [cert.certPem.replace(/-----[^-]+-----|\s/g, '')] }) + '.' +
        b64u({ iss: issuer.issuer, sub: SUB, aud: w.ISSUER, iat: now,
               exp: now + 60, jti: nodeCrypto.randomUUID() });
      await w.refusedFor('2. one carrying its own certificate',
        'STS-AGENT-0614', body + '.' + nodeCrypto.sign('sha256',
          Buffer.from(body), cert.privateKeyPem).toString('base64url'));
      await w.refusedFor('2. one with no signature', 'STS-AGENT-0613',
        wag({}, { alg: 'none' }));
      await w.refusedFor('2. one signed with a shared secret',
        'STS-AGENT-0613', wag({}, { alg: 'HS256' }));
      await w.refusedFor('2. one with an extension it calls critical',
        'STS-AGENT-0614', wag({}, { crit: ['agk'], agk: 1 }));
      for (const claim of ['sub', 'jti']) {
        await w.refusedFor('2. one with no ' + claim, 'STS-AGENT-0613',
          wag({ [claim]: undefined }));
        await w.refusedFor('2. one whose ' + claim + ' is not text',
          'STS-AGENT-0613', wag({ [claim]: [SUB] }));
      }
      await w.refusedFor('2. one whose scope is a list', 'STS-AGENT-0613',
        wag({ scope: [w.READ] }));
      const audiences = { 'no audience': undefined,
        'the token endpoint as its audience': w.ISSUER + '/oauth2/token',
        'two audiences': [w.ISSUER, 'https://another.agk.test'],
        'this issuer with a slash': w.ISSUER + '/' };
      for (const what of Object.keys(audiences)) {
        await w.refusedFor('2. one with ' + what, 'STS-AGENT-0615',
          wag({ aud: audiences[what] }));
      }
      const times = { 'no expiry': { exp: undefined },
        'no issue time': { iat: undefined },
        'an expiry that is text': { exp: String(now + 60) },
        'an expiry in the past': { iat: now - 7200, exp: now - 3600 },
        'an issue time ahead': { iat: now + 3600, exp: now + 3660 },
        'a not-before ahead': { nbf: now + 3600 },
        'a life of a year': { exp: now + 31536000 } };
      for (const what of Object.keys(times)) {
        await w.refusedFor('2. one with ' + what, 'STS-AGENT-0616',
          wag(times[what]));
      }
      await w.refusedFor('2. one with no key proven', 'STS-AGENT-0617',
        wag(), { jkt: '' });
      await w.refusedFor('2. one bound to another key', 'STS-AGENT-0617',
        wag({ cnf: { jkt: 'B'.repeat(43) } }));
      await w.refusedFor('2. one bound in a way not known here',
        'STS-AGENT-0617', wag({ cnf: { kid: 'x' } }));
      await w.refusedFor('2. one bound in two ways of which one is proven',
        'STS-AGENT-0617', wag({ cnf: { jkt: w.JKT, kid: 'x' } }));
      await w.refusedFor('2. one with an empty confirmation',
        'STS-AGENT-0617', wag({ cnf: {} }));
      await w.accepted('2. one bound to the proven key is valid',
        wag({ cnf: { jkt: w.JKT } }));
      await w.accepted('2. and to a proven certificate',
        wag({ cnf: { 'x5t#S256': 'C'.repeat(43) } }),
        { jkt: '', x5t: 'C'.repeat(43) });

      // --- 3. Tenants.
      const shared = w.outside.issuer('https://shared.agk.test/' + w.stamp);
      ['north', 'south'].forEach(function (tenant) {
        w.register({ name: tenant, profile: 'wag', issuer: shared.issuer,
          jwks: JSON.stringify(shared.jwks), tenantClaim: 'org',
          tenantValue: tenant, sponsor: 'alice-' + w.stamp,
          host: robot.host });
      });
      const north = w.agent('north');
      w.must(w.agents.act('issueCredential', { id: north.id,
        kind: 'workload', issuer: shared.issuer, subject: SUB,
        tenant: 'north' }, 'agk'), 'a workload of one tenant');
      const mine = await w.accepted('3. a tenant\'s own workload is known',
        wag({ org: 'north' }, {}, shared));
      note(mine && mine.agent.id === north.urn, '3. as its agent',
        JSON.stringify(mine));
      const theirs = await w.accepted('3. another tenant\'s grant is valid',
        wag({ org: 'south' }, {}, shared));
      note(theirs && theirs.agent.id === '', '3. and the same subject ' +
        'there is not that agent', JSON.stringify(theirs));
      await w.refusedFor('3. one naming no tenant', 'STS-AGENT-0600',
        wag({}, {}, shared));
      await w.refusedFor('3. one naming a tenant nobody registered',
        'STS-AGENT-0600', wag({ org: 'east' }, {}, shared));

      // --- 4. A local identifier is nobody.
      for (const sub of [robot.urn, robot.id, robot.client, w.alice,
        SUB.toUpperCase(), ' ' + SUB]) {
        const got = await w.accepted('4. a grant for the subject "' + sub +
          '" is valid', wag({ sub: sub }));
        note(got && got.agent.id === '' && got.delegation === null,
          '4. and it is no agent here', JSON.stringify(got));
      }

      // --- 5. Once.
      const once = wag();
      const many = await Promise.all([0, 1, 2, 3, 4, 5].map(function () {
        return w.ask(once);
      }));
      note(many.filter(function (one) {
        return one.ok === true;
      }).length === 1 && many.filter(function (one) {
        return one.code === 'STS-AGENT-0618';
      }).length === 5, '5. of six requests with one assertion one is ' +
        'answered', JSON.stringify(many.map(function (one) {
        return one.code || 'ok';
      })));
      await w.refusedFor('5. a used assertion', 'STS-AGENT-0618', once);

      // --- 6. Facts.
      const facts = await w.accepted('6. a grant is valid for a scope the ' +
        'delegation does not cover', wag({ scope: w.READ }),
      { scope: w.READ + ' ' + w.WRITE });
      note(facts && facts.requested.scopes.join(' ') === w.READ + ' ' +
        w.WRITE && facts.delegation.scopes.join(' ') === w.READ &&
        facts.assertion.scopes.join(' ') === w.READ &&
        facts.platform.id === platform.id &&
        facts.principal.kind === 'person' &&
        facts.delegation.id === row && facts.delegation.status === 'active' &&
        facts.host.id === robot.host && facts.host.held === false &&
        facts.agent.lifecycle === 'active' &&
        facts.agent.evidenceStale === false &&
        facts.client.authenticated === false && facts.client.proof === 'dpop',
      '6. and the facts say what was asked, asserted, registered and ' +
      'delegated, each by itself', JSON.stringify(facts));
      w.agents.act('suspend', { id: robot.id }, 'agk');
      const asleep = await w.accepted('6. a suspended agent\'s grant is ' +
        'valid', wag());
      note(asleep && asleep.agent.lifecycle === 'suspended', '6. and the ' +
        'facts say it is suspended', JSON.stringify(asleep && asleep.agent));
      w.agents.act('resume', { id: robot.id }, 'agk');
      w.delegations.revoke(row);
      const alone = await w.accepted('6. a grant is valid after its ' +
        'delegation was revoked', wag());
      note(alone && (!alone.delegation ||
        alone.delegation.status === 'revoked'), '6. and the facts say so',
      JSON.stringify(alone && alone.delegation));
    });
}

module.exports = {
  name: 'workload_grant',
  describe: 'A workload authorization grant is valid only from a ' +
    'registered platform, once, for this issuer and a proven key (#3028)',
  run: kit.child(childMain, 'agk-wag', 70)
};
