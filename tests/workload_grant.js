// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: workload_grant.js
//
// ===========================================================================
// A WORKLOAD AUTHORIZATION GRANT: WHICH ONE IS VALID, AND WHAT IT IS ISSUED
// (#3028, section 20). `AgentPlatformGrant.redeem()` in process.
//
// 1. With nothing registered, or the registration suspended, none is.
// 2. Every validity check, one assertion each, each wrong in one thing.
// 3. A tenant is part of who the workload is.
// 4. A local identifier in `sub` is nobody here.
// 5. One assertion is good once, also for requests that arrive together.
// 6. What a valid one is issued: what the registration, the delegation, the
//    sponsor and the assertion all pass on. Each of them is changed alone,
//    and so is the realm's policy, and the answer changes with it.
// 7. An agent made at its first use: only where the registration says so,
//    once however many ask together, and no more than its limit. What would
//    refuse the agent refuses first, and none is made.
//
// 8. Whose keys, who may present one, and what its claims allow (#3517): the
//    issuer's own metadata and nothing else that answers for it, each
//    binding, and rules that only take away.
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
      const HttpStatus = w.load('common/http_status');
      const none = await w.refusedFor('1. with no registration a grant',
        'STS-AGENT-0600', wag());
      note(none.error === 'invalid_grant' &&
        none.status === HttpStatus.BAD_REQUEST,
        '1. as an invalid grant', JSON.stringify(none));
      const Grant = w.load('oauth-oidc/agent_platform_grant');
      note(Grant.profiles() === undefined, '1. and the realm names no ' +
        'grant profile', JSON.stringify(Grant.profiles()));
      const platform = w.register({ name: 'Night', profile: 'wag',
        issuer: issuer.issuer, jwks: JSON.stringify(issuer.jwks),
        sponsor: 'alice-' + w.stamp, host: robot.host });
      const known = w.must(w.agents.act('issueCredential', { id: robot.id,
        kind: 'workload', issuer: issuer.issuer, subject: SUB }, 'agk'),
      'the agent\'s workload').agent.credentials.filter(function (one) {
        return one.kind === 'workload';
      })[0];
      const row = w.delegate(w.alice, robot);
      const first = await w.accepted('1. once registered it is valid',
        wag());
      note(JSON.stringify(Grant.profiles()) ===
        '["urn:ietf:params:oauth:grant-profile:wag"]',
      '1. and the realm names its profile', JSON.stringify(Grant.profiles()));
      note(first && first.sts_agent === robot.urn, '1. and it is the agent ' +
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

      // A registration of this realm's own issuer matches nothing: what this
      // realm signs is judged as its own.
      w.register({ name: 'Itself', profile: 'wag', issuer: w.ISSUER,
        jwks: JSON.stringify(issuer.jwks), sponsor: 'alice-' + w.stamp,
        host: robot.host });
      await w.refusedFor('2. one this realm issued itself',
        'STS-AGENT-0600', wag({ iss: w.ISSUER }));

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
      w.delegate(w.alice, north);
      const mine = await w.accepted('3. a tenant\'s own workload is known',
        wag({ org: 'north' }, {}, shared));
      note(mine && mine.sts_agent === north.urn, '3. as its agent',
        JSON.stringify(mine));
      note(mine && JSON.stringify(mine.origin) === JSON.stringify({
        iss: shared.issuer, sub: SUB, tenant: 'north' }),
      '3. and where it began names the tenant', JSON.stringify(mine));
      const Agents = w.agents.Agents;
      const acting = function (iss, tenant) {
        const parties = Agents.partiesOf({ iss: w.ISSUER,
          act: { iss: iss, sub: SUB } });
        return w.agents.actorIsAgent({ name: 'agk',
          realm: w.load('common/realms').currentId(), parties: tenant
          ? [Object.assign({ tenant: tenant }, parties[0])] : parties });
      };
      note(acting(shared.issuer, 'north') === true,
        '3. an actor of that tenant is an agent');
      note(acting(shared.issuer, 'south') === false,
        '3. the same subject in another tenant is another actor');
      note(acting(shared.issuer) === true, '3. an actor whose tenant is not ' +
        'said is taken for the agent it may be');
      note(acting('https://other.agk.test') === false,
        '3. and under another issuer for nobody');
      await w.refusedFor('3. the same subject in another tenant, where it ' +
        'is not that agent,', 'STS-AGENT-0625',
      wag({ org: 'south' }, {}, shared));
      const south = w.agent('south');
      w.must(w.agents.act('issueCredential', { id: south.id,
        kind: 'workload', issuer: shared.issuer, subject: SUB,
        tenant: 'south' }, 'agk'), 'the same subject in the other tenant');
      w.delegate(w.alice, south);
      const theirs = await w.accepted('3. once registered it is valid',
        wag({ org: 'south' }, {}, shared));
      note(theirs && theirs.sts_agent === south.urn &&
        theirs.origin.tenant === 'south' && acting(shared.issuer, 'south'),
      '3. and the two are two agents', JSON.stringify(theirs));
      await w.refusedFor('3. one naming no tenant', 'STS-AGENT-0600',
        wag({}, {}, shared));
      await w.refusedFor('3. one naming a tenant nobody registered',
        'STS-AGENT-0600', wag({ org: 'east' }, {}, shared));

      // --- 4. A local identifier is nobody.
      for (const sub of [robot.urn, robot.id, robot.client, w.alice,
        SUB.toUpperCase(), ' ' + SUB]) {
        await w.refusedFor('4. a grant for the subject "' + sub + '", who ' +
          'is no agent here,', 'STS-AGENT-0625', wag({ sub: sub }));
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

      // --- 6. What decides.
      const BOTH = { scope: w.READ + ' ' + w.WRITE };
      const issued = await w.accepted('6. a scope the delegation does not ' +
        'cover is left out', wag(), BOTH);
      note(issued && issued.scope === w.READ &&
        issued.audience === w.AUDIENCE && issued.relationshipId === row &&
        issued.user.sub === robot.urn && issued.withRefresh === false &&
        issued.situation === 'agent-for-sponsor' && !!issued.sessionId &&
        issued.lifetimeCapS > 0 && issued.lifetimeCapS <= 120,
      '6. and the token is the agent\'s, on that delegation, with no ' +
      'refresh token and no longer life than the assertion',
      JSON.stringify(issued));
      const beside = w.agent('beside');
      await w.refusedFor('6. a grant through another agent\'s client',
        'STS-AGENT-0352', wag(), { clientId: beside.client,
          clientAuthenticated: true });
      await w.accepted('6. a client that is no agent\'s, on no host, carries ' +
        'one: the platform\'s host is the host', wag(),
      { clientId: 'agk-tool-' + w.stamp, clientAuthenticated: true });
      await w.refusedFor('6. a client that is only named, on whose ' +
        'permissions the token would be', 'STS-AGENT-0621', wag(),
      { clientId: 'agk-tool-' + w.stamp });
      const joined = await w.accepted('6. another grant is valid', wag());
      note(joined && issued && joined.sessionId === issued.sessionId,
        '6. and runs in the session that is open');
      const narrow = function (what, code, error, change, back, claims,
          extra) {
        return Promise.resolve(change()).then(function () {
          return w.refusedFor('6. ' + what, code, wag(claims), extra);
        }).then(function (got) {
          note(got.error === error, '6. as ' + error, got.error);
          return back();
        }).then(function () {
          return w.accepted('6. and it is issued without that', wag());
        });
      };
      const nothing = function () {};
      await narrow('a scope nobody delegated', 'STS-AGENT-0106',
        'invalid_scope', nothing, nothing, {}, { scope: w.WRITE });
      await narrow('a scope the assertion leaves out', 'STS-AGENT-0106',
        'invalid_scope', nothing, nothing, { scope: w.WRITE },
        { scope: w.READ });
      await narrow('a resource the assertion leaves out', 'STS-AGENT-0106',
        'invalid_target', nothing, nothing,
        { resource: 'https://other.example' });
      const update = function (body) {
        return function () {
          w.must(w.platforms.act('update', Object.assign({
            id: platform.id }, body), 'agk'), 'a changed registration');
        };
      };
      await narrow('a scope the registration does not allow',
        'STS-AGENT-0106', 'invalid_scope', update({ scopes: [w.WRITE] }),
        update({ scopes: [w.READ, w.WRITE] }));
      await narrow('a resource the registration does not allow',
        'STS-AGENT-0106', 'invalid_target',
        update({ audiences: ['https://other.example'] }),
        update({ audiences: [w.AUDIENCE] }));
      const act = function (action, body) {
        return function () {
          w.must(w.agents.act(action, Object.assign({ id: robot.id },
            body || {}), 'agk'), action);
        };
      };
      // Suspending an agent suspends its delegations, which is what is read
      // first.
      await narrow('a suspended agent\'s grant', 'STS-AGENT-0072',
        'access_denied', act('suspend'), function () {
          w.revive(robot, row);
        });
      await narrow('a grant whose workload is suspended here',
        'STS-AGENT-0626', 'access_denied',
        act('suspendCredential', { credential: known.id }),
        act('activateCredential', { credential: known.id }));
      const holds = w.load('common/agent_holds');
      let hold = null;
      await narrow('a grant while a hold is in force at the platform\'s host',
        'STS-AGENT-0223', 'access_denied', async function () {
          hold = w.must(await holds.place({ userId: w.alice, hostId: robot.host,
            hosts: [{ id: robot.host }] },
            { administrator: true, name: 'agk', realm: 'example' }),
          'a hold').hold;
        }, function () {
          return holds.restore({ holdId: hold.id, id: hold.id,
            hosts: [{ id: robot.host }] },
          { administrator: true, name: 'agk', realm: 'example' })
            .then(function (lifted) {
              w.must(lifted, 'the hold is lifted');
            });
        });
      await narrow('a grant the realm\'s policy denies', 'STS-AGENT-0122',
        'access_denied', function () {
          w.policy({ refuseRisk: 'LOW' });
        }, function () {
          w.policy();
        });
      await narrow('a grant in a realm whose policy is off',
        'STS-AGENT-0431', 'access_denied', function () {
          w.policy({}, false);
        }, function () {
          w.policy();
        });
      // An RSTR cannot say where the work began, so WS-Trust refuses it.
      const Trust = w.load('ws-trust/wstrust').WsTrust;
      const trust = new Trust(Trust.defaultDeps());
      ['sts_origin', 'other'].forEach(function (claim) {
        trust.readOwnJwt = function () {
          return { ok: true, subject: 'x', claims: { sub: 'x',
            [claim]: { iss: issuer.issuer, sub: SUB } } };
        };
        const read = trust.delegatedJwt({ textContent: 'x' }, 'ActAs');
        note(claim === 'other' ? !read.refused && read.subject === 'x'
          : read.errorCode === 'STS-AGENT-0632' && !read.subject,
        '6. WS-Trust ' + (claim === 'other' ? 'takes a token without it'
          : 'refuses a token with sts_origin'), JSON.stringify(read));
      });
      const details = await w.refusedFor('6. a grant naming ' +
        'authorization_details', 'STS-AGENT-0631', wag(),
      { details: [{ type: 'x' }] });
      note(details.error === 'invalid_request', '6. as an invalid request');
      const back = w.unlisted('Delegation', row,
        'stsDelegationOperation');
      const empty6 = await w.refusedFor('6. a grant on a delegation that ' +
        'lists no operations', 'STS-AGENT-0420', wag());
      note(empty6.error === 'access_denied', '6. as access denied');
      back();
      await w.accepted('6. and it is issued once the delegation lists them',
        wag());
      w.delegations.revoke(row);
      const alone = await w.ask(wag());
      note(alone.ok === false && alone.error === 'access_denied',
        '6. a grant after its delegation was revoked is refused',
      JSON.stringify(alone));

      // --- 7. First use. What would refuse the agent makes none.
      const early = w.outside.issuer('https://early.agk.test/' + w.stamp);
      const gate = w.register({ name: 'Early', profile: 'wag',
        issuer: early.issuer, jwks: JSON.stringify(early.jwks),
        sponsor: 'alice-' + w.stamp, host: robot.host, scopes: [w.READ],
        firstUse: true, operations: ['read'], agentLimit: 5 });
      const before = async function (what, code, change, back, claims,
          extra) {
        await change();
        await w.refusedFor('7. a first use ' + what, code,
          wag(Object.assign({ sub: what }, claims), {}, early), extra);
        note(w.agents.madeBy(gate.id) === 0, '7. and no agent is made of ' +
          'it', w.agents.madeBy(gate.id));
        await back();
      };
      const operator = { administrator: true, name: 'agk',
                         realm: 'example' };
      let early1 = null;
      await before('while a hold is in force', 'STS-AGENT-0223',
        async function () {
          early1 = w.must(await holds.place({ userId: w.alice,
            hostId: robot.host, hosts: [{ id: robot.host }] }, operator),
          'a hold').hold;
        }, async function () {
          w.must(await holds.restore({ holdId: early1.id, id: early1.id,
            hosts: [{ id: robot.host }] }, operator), 'the hold is lifted');
        });
      await before('for a scope the registration does not allow',
        'STS-AGENT-0106', nothing, nothing, {}, { scope: w.WRITE });
      await before('for a scope the assertion leaves out',
        'STS-AGENT-0106', nothing, nothing, { scope: w.WRITE });
      await before('for a resource the registration does not allow',
        'STS-AGENT-0106', nothing, nothing, {},
        { resources: ['https://other.example'] });
      await before('through another agent\'s client', 'STS-AGENT-0352',
        nothing, nothing, {}, { clientId: beside.client,
          clientAuthenticated: true });
      await before('in another agent\'s session', 'STS-AGENT-0394',
        nothing, nothing, {}, { agentSession: issued.sessionId });
      await before('the realm\'s policy denies', 'STS-AGENT-0122',
        function () {
          w.policy({ refuseRisk: 'LOW' });
        }, function () {
          w.policy();
        });
      const config = w.load('common/config');
      await before('where the realm requires workload evidence',
        'STS-AGENT-0372', function () {
          config.setOverride('agents.requireAttestation', true);
        }, function () {
          config.clearOverride('agents.requireAttestation');
        });
      await before('where the realm refuses an agent nobody assessed',
        'STS-AGENT-0537', function () {
          config.setOverride('agents.unassessedRisk', 'refuse');
        }, function () {
          config.clearOverride('agents.unassessedRisk');
        });
      await w.accepted('7. and it is made when nothing refuses it',
        wag({ sub: 'last' }, {}, early));
      note(w.agents.madeBy(gate.id) === 1, '7. as one agent');

      const fresh = w.outside.issuer('https://fresh.agk.test/' + w.stamp);
      const site = w.register({ name: 'Fresh', profile: 'wag',
        issuer: fresh.issuer, jwks: JSON.stringify(fresh.jwks),
        sponsor: 'alice-' + w.stamp, host: robot.host,
        firstUse: true, operations: ['read'], agentLimit: 2 });
      const newcomer = function (name) {
        return w.ask(wag({ sub: name, nickname: 'Desk ' + name }, {},
          fresh));
      };
      const count = function () {
        return w.agents.madeBy(site.id);
      };
      const together = await Promise.all([0, 1, 2, 3].map(function () {
        return newcomer('first');
      }));
      const went = together.filter(function (one) {
        return one.ok === true;
      });
      note(went.length >= 1 && count() === 1 &&
        together.every(function (one) {
          return one.ok === true || one.code === 'STS-AGENT-0629';
        }), '7. four first uses of one agent together make one',
      count() + ' ' + JSON.stringify(together).slice(0, 500));
      const again = await newcomer('first');
      note(again.ok === true && went[0] &&
        again.grant.sts_agent === went[0].grant.sts_agent && count() === 1,
      '7. and it is that agent from then on', JSON.stringify(again));
      const second = await newcomer('second');
      const third = await newcomer('third');
      note(second.ok === true && third.ok === false &&
        third.code === 'STS-AGENT-0628' && count() === 2,
      '7. no more than its limit are made', JSON.stringify([second, third]));
      const kept = w.delegations.liveById(went[0].grant.relationshipId)
        .relationship;
      note(!!kept && [].concat(kept.operations).join() === 'read',
        '7. the delegation made with it lists the registration\'s operations',
        JSON.stringify(kept));
      const bare = w.unlisted('AgentPlatform', site.id,
        'stsAgentPlatformOperation');
      const empty = await newcomer('fifth');
      note(empty.ok === false && count() === 2,
        '7. a registration that lists no operations makes no agent',
        JSON.stringify(empty));
      bare();
      w.must(w.platforms.act('update', { id: site.id, firstUse: false },
        'agk'), 'first use is off');
      const off = await newcomer('fourth');
      note(off.code === 'STS-AGENT-0625' && off.error === 'invalid_grant' &&
        count() === 2, '7. and none once the registration says no',
      JSON.stringify(off));
      // --- 8. Metadata, binding and rules (#3517).
      const http = w.load('federation/federation_http');
      const Metadata = w.load('oauth-oidc/issuer_metadata');
      const real = http.fetchPublished;
      let published = {};
      let asked = [];
      http.fetchPublished = function (url) {
        asked.push(url);
        const found = published[url];
        return Promise.resolve({ ok: !!found,
          status: found ? HttpStatus.OK : 0,
          why: found ? '' : 'nobody is there', contentType: '', kind: '',
          url: url, body: Buffer.from(typeof found === 'string' ? found
            : JSON.stringify(found || '')) });
      };
      const far = w.outside.issuer('https://far.agk.test/' + w.stamp);
      const RFC8414 = 'https://far.agk.test/.well-known/' +
        'oauth-authorization-server/' + w.stamp;
      const OIDC = far.issuer + '/.well-known/openid-configuration';
      const KEYS = 'https://far.agk.test/keys';
      const distant = w.agent('distant');
      const remote = w.register({ name: 'Far', profile: 'wag',
        issuer: far.issuer, issuerMetadata: true,
        sponsor: 'alice-' + w.stamp, host: distant.host });
      w.must(w.agents.act('issueCredential', { id: distant.id,
        kind: 'workload', issuer: far.issuer, subject: SUB }, 'agk'),
      'the distant workload');
      w.delegate(w.alice, distant);
      const farther = function (claims, header) {
        return wag(claims, header, far);
      };
      const good = { issuer: far.issuer, jwks_uri: KEYS };
      const serve = function (documents) {
        Metadata.forget(far.issuer);
        published = Object.assign({ [KEYS]: far.jwks }, documents);
        asked = [];
      };
      note(remote.issuerMetadata === true && !remote.jwks &&
        !remote.jwksUri, '8. a registration needs no key of its own',
      JSON.stringify(remote));
      serve({ [RFC8414]: good });
      await w.accepted('8. its keys are found from RFC 8414 metadata',
        farther());
      await w.accepted('8. and again', farther());
      note(JSON.stringify(asked) === JSON.stringify([RFC8414, KEYS]),
        '8. and each document is fetched once', JSON.stringify(asked));
      serve({ [OIDC]: good });
      await w.accepted('8. or from OpenID Connect Discovery', farther());
      note(asked.indexOf(RFC8414) === 0 && asked.indexOf(OIDC) === 1,
        '8. which is asked second', JSON.stringify(asked));
      serve({ [RFC8414]: '<html>not here</html>', [OIDC]: good });
      await w.accepted('8. also where the first answers a page', farther());
      const unusable = {
        'names another issuer': { issuer: far.issuer + '/', jwks_uri: KEYS },
        'names no issuer': { jwks_uri: KEYS },
        'names no keys': { issuer: far.issuer },
        'names keys that are not at an https URL': { issuer: far.issuer,
          jwks_uri: 'http://far.agk.test/keys' } };
      for (const what of Object.keys(unusable)) {
        serve({ [RFC8414]: unusable[what], [OIDC]: good });
        const got = await w.refusedFor('8. a grant whose issuer\'s metadata ' +
          what, 'STS-AGENT-0980', farther());
        note(got.status === HttpStatus.SERVICE_UNAVAILABLE &&
          !got.help && asked.length === 1,
        '8. as something to ask again, and nobody else is asked',
        JSON.stringify([got, asked]));
      }
      serve({});
      await Promise.all([0, 1, 2].map(function () {
        return w.ask(farther());
      }));
      await w.ask(farther());
      note(asked.length === 2, '8. an issuer that does not answer is not ' +
        'asked again for each grant', JSON.stringify(asked));
      serve({ [RFC8414]: good });
      await w.refusedFor('8. a grant signed with a key its metadata does ' +
        'not lead to', 'STS-AGENT-0614', wag({ iss: far.issuer },
        { kid: undefined }, issuer));
      http.fetchPublished = real;

      // Who may present one. The registration is changed and nothing else.
      const day = w.outside.issuer('https://day.agk.test/' + w.stamp);
      const clerk = w.agent('clerk');
      const desk = w.register({ name: 'Day', profile: 'wag',
        issuer: day.issuer, jwks: JSON.stringify(day.jwks),
        sponsor: 'alice-' + w.stamp, host: clerk.host });
      w.must(w.agents.act('issueCredential', { id: clerk.id,
        kind: 'workload', issuer: day.issuer, subject: SUB }, 'agk'),
      'the clerk\'s workload');
      w.delegate(w.alice, clerk, { scopes: [w.READ, w.WRITE] });
      const daily = function (claims) {
        return wag(claims, {}, day);
      };
      const set = function (body) {
        return w.must(w.platforms.act('update', Object.assign({
          id: desk.id }, body), 'agk'), 'a changed desk').platform;
      };
      note(desk.binding === 'request', '8. a registration that does not say ' +
        'who may present a grant means whoever proves a key',
      JSON.stringify(desk));
      const NOBODY = { jkt: '' };
      const NAMED = { cnf: { jkt: w.JKT } };
      set({ binding: 'assertion' });
      const unnamed = await w.refusedFor('8. where a grant has to name a ' +
        'key, one that does not', 'STS-AGENT-0979', daily());
      note(unnamed.error === 'invalid_grant' &&
        /\bcnf\b/.test(unnamed.sentence) &&
        /agent-tokens\.html#when-a-workload-grant-is-refused$/
          .test(unnamed.help), '8. saying which member, and where to read on',
      JSON.stringify(unnamed));
      await w.accepted('8. and one that names the proven key is valid',
        daily(NAMED));
      await w.refusedFor('8. one that names a key nobody proved',
        'STS-AGENT-0617', daily(NAMED), NOBODY);
      set({ binding: 'none' });
      await w.accepted('8. where no key is needed, a grant with none is ' +
        'valid', daily(), NOBODY);
      await w.refusedFor('8. and one that names a key is still only its ' +
        'holder\'s', 'STS-AGENT-0617', daily(NAMED), NOBODY);
      await w.refusedFor('8. and not another key\'s', 'STS-AGENT-0617',
        daily(NAMED), { jkt: 'B'.repeat(43) });
      set({ binding: 'request' });
      await w.refusedFor('8. and with the request\'s key needed again, none',
        'STS-AGENT-0617', daily(), NOBODY);

      // What its claims allow.
      const RULES = [{ claim: 'roles', value: 'reader', scopes: [w.READ] },
        { claim: 'level', value: '2', scopes: [w.WRITE],
          audiences: ['https://other.example'] }];
      const whole = await w.accepted('8. with no rules a claim changes ' +
        'nothing', daily({ roles: ['nobody'] }), BOTH);
      note(whole && whole.scope.split(' ').sort().join(' ') ===
        [w.READ, w.WRITE].sort().join(' '), '8. and both scopes are issued',
      JSON.stringify(whole));
      set({ rules: RULES });
      const reads = await w.accepted('8. a rule\'s scope is issued to an ' +
        'agent with its claim', daily({ roles: ['x', 'reader'] }), BOTH);
      note(reads && reads.scope === w.READ, '8. and no other scope',
        JSON.stringify(reads));
      const unsaid = await w.accepted('8. a request that names no scope',
        daily({ roles: 'reader' }), { scope: '' });
      note(unsaid && unsaid.scope === w.READ, '8. is for the rule\'s',
        JSON.stringify(unsaid));
      const none8 = await w.refusedFor('8. an agent for whom no rule holds',
        'STS-AGENT-0978', daily({ roles: ['Reader'] }), BOTH);
      note(none8.error === 'access_denied', '8. as access denied');
      await w.refusedFor('8. an agent that says nothing',
        'STS-AGENT-0978', daily(), BOTH);
      await w.refusedFor('8. a rule for another audience does not count ' +
        'here: that agent', 'STS-AGENT-0978', daily({ level: '2' }), BOTH);
      await w.refusedFor('8. nor beside another rule: its scope',
        'STS-AGENT-0106', daily({ level: '2', roles: ['reader'] }),
        { scope: w.WRITE });
      set({ rules: [{ claim: 'roles', value: 'reader',
        scopes: [w.READ, 'records.erase'] }] });
      await w.refusedFor('8. a rule adds no scope the registration leaves ' +
        'out', 'STS-AGENT-0106', daily({ roles: 'reader' }),
      { scope: 'records.erase' });
      note(set({ rules: [] }).rules.length === 0,
        '8. and the rules can be taken off');
      // A rule the register would have refused, already in the directory.
      for (const bad of ['{not a rule', '{"claim":"roles"}']) {
        const back = w.stored('AgentPlatform', desk.id,
          'stsAgentPlatformRule', [bad]);
        await w.refusedFor('8. with the stored rule ' + bad + ' the ' +
          'registration is none, and its grant', 'STS-AGENT-0600',
        daily({ roles: 'reader' }));
        back();
      }
      await w.accepted('8. and it is one again without it', daily());
      note(once && !/STS-/.test(JSON.stringify(unnamed.sentence)),
        '8. no refusal says its code');
    });
}

module.exports = {
  name: 'workload_grant',
  describe: 'A workload authorization grant is valid only from a ' +
    'registered platform, once, for this issuer and a proven key (#3028)',
  run: kit.child(childMain, 'agk-wag', 70)
};
