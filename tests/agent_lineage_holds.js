// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_lineage_holds.js
//
// ===========================================================================
// A STOP REACHES EVERY TOKEN DOWN AN AGENT'S DELEGATION LINEAGE (#3028;
// rcbj, 2026-12-29: "a hold should stop the gateway's tokens too").
//
// A child process runs the whole protocol stack on an http listener of its
// own, and every token here is asked for and introspected over HTTP. Only
// the fixtures (the person, the agents, their clients and hosts, their
// delegations, the holds) are written in process, and the AuthZEN question
// is asked of `authzen/agent_decision.ts`, which `/access/v1/evaluation` and
// the external authorization both ask.
//
// THE AGENT FORM. Alice delegates to a worker agent on one host; the
// worker's delegation has a child delegation to a gateway that is an agent,
// on a host of its own; and that one a child to a bridge below the gateway.
// The gateway exchanges the worker's token and keeps what it is issued.
//
// 1. A hold for Alice on the worker's host: the gateway's kept token is not
//    active at introspection, is no subject token for the bridge's exchange,
//    and the AuthZEN decision about the gateway is a denial under its own
//    code. The gateway's host is not held. A token issued below the gateway,
//    to the bridge, is not active, and the gateway's renewal is refused. A
//    hold for another person there stops none of it. Lifted, all of it is
//    good again.
// 2. The worker suspended: the same three are refused. Resumed with its
//    delegations, the token the gateway kept stays refused, because the
//    suspension ended the execution session it was issued in.
// 3. The worker's delegation suspended: the same. Resumed, the kept token
//    stays ended with its session, and one the gateway asks for afresh is
//    good.
// 4. The worker's delegation revoked: the same three are refused for good.
// 5. The worker reported compromised: refused while it is suspended, and
//    still refused once it and its delegations are resumed with the mark;
//    the gateway's next use on its own delegation is refused under its own
//    code, and the same use below an agent nobody marked is good.
//
// THE APPLICATION FORM. A gateway that is an application stands in for the
// worker on the worker's own delegation.
//
// 6. A hold on the worker's host stops the token the gateway was issued, and
//    the next exchange; lifted, the token is good again. It runs after 1,
//    on the same worker.
//
// 7. The worker's client credential revoked under the hold: the gateway's
//    kept token stays refused, at introspection and at AuthZEN.
// 8. A hold on the host of an outside platform the worker runs on stops
//    the gateway's kept token the same way, and lifted, it is good again.
// ===========================================================================

// The operations the agents here run with nobody asked (`agent_class_rule.ts`).
process.env.STS_AGENTS_OPERATION_CLASSES = 'read=read';

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');
const bunyan = require('bunyan');

const log = bunyan.createLogger({ name: 'agent_lineage_holds',
  level: process.env.STS_LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

// Runs in the child, as the program of `node -e`: exempt from the
// Entering/Leaving rule, as a child's program is.
function childMain() {
  const ROOT_DIR = process.env.ALH_ROOT;
  const OUT = process.env.ALH_OUT;
  const fs = require('fs');
  const http = require('http');
  const HttpStatus = require(ROOT_DIR + '/common/http_status');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }
  let port = 0;
  function send(method, where, form) {
    return new Promise(function (resolve, reject) {
      const body = new URLSearchParams(form || {}).toString();
      const req = http.request({ host: '127.0.0.1', port: port,
        path: where, method: method,
        headers: { 'Content-Type': 'application/x-www-form-urlencoded',
                   Accept: 'application/json',
                   'Content-Length': Buffer.byteLength(body) } },
      function (res) {
        let text = '';
        res.on('data', function (d) {
          text += d;
        });
        res.on('end', function () {
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {
            // Not JSON; the finding reports the text.
            json = null;
          }
          resolve({ status: res.statusCode, text: text, json: json || {} });
        });
      });
      req.on('error', reject);
      req.end(body);
    });
  }
  const claimsOf = function (value) {
    return value ? JSON.parse(Buffer.from(value.split('.')[1],
      'base64url').toString()) : {};
  };
  const brief = function (r) {
    return r.status + ' ' + r.text.slice(0, 300);
  };

  (async function () {
    require(ROOT_DIR + '/common/protocol_stack');
    const app = require(ROOT_DIR + '/common/app');
    const ldap = require(ROOT_DIR + '/ldap/ldap_server');
    const applications = require(ROOT_DIR + '/common/applications');
    const agents = require(ROOT_DIR + '/common/agents');
    const delegations = require(ROOT_DIR + '/common/agent_delegations');
    const hosts = require(ROOT_DIR + '/common/agent_hosts');
    const holds = require(ROOT_DIR + '/common/agent_holds');
    const decision = require(ROOT_DIR + '/authzen/agent_decision');
    const issuance = require(ROOT_DIR + '/common/agent_issuance');
    const platforms = require(ROOT_DIR + '/common/agent_platforms');
    const errorCodes = require(ROOT_DIR + '/common/error_codes');
    const bound = require(ROOT_DIR + '/common/agent_bound_hosts');
    // A token issued before the hosts an agent was issued on were written
    // down is one whose agent has no row: SKIPPED names such agents while a
    // lineage is issued.
    const skipped = new Set();
    const recordAll = bound.record;
    bound.record = function (agentId, hostIds) {
      if (skipped.has(String(agentId || '').toLowerCase())) {
        return undefined;
      }
      return recordAll.call(bound, agentId, hostIds);
    };
    const nodeCrypto = require('crypto');
    const chain = require(ROOT_DIR +
      '/tests/protocol/token_exchange_chain_kit.js');

    const server = http.createServer(app);
    await new Promise(function (r) {
      server.listen(0, '127.0.0.1', r);
    });
    port = server.address().port;
    const stamp = Date.now().toString(36);
    const ALICE = 'alh-alice-' + stamp;
    const AUDIENCE = 'https://tools.example/alh-' + stamp;
    const GATEWAY_AUDIENCE = 'https://gateway.example/alh-' + stamp;
    const READ = 'alh.read';
    const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
    const ACCESS = 'urn:ietf:params:oauth:token-type:access_token';
    const ADMIN = { administrator: true, name: 'alh', realm: 'example' };
    const dn = ldap.createUser(ALICE, { invent: false, attributes: {
      cn: ALICE, givenName: 'A', sn: 'Lineage',
      mail: ALICE + '@example.test' } }).dn;
    const BOB = 'alh-bob-' + stamp;
    const bobDn = ldap.createUser(BOB, { invent: false, attributes: {
      cn: BOB, givenName: 'B', sn: 'Lineage',
      mail: BOB + '@example.test' } }).dn;

    // `identifier` names the application otherwise than its client id: a
    // client id that leaves it then leaves every name the application has
    // (#3586), where the same name would stay as its identifier.
    const clientOf = function (name, more, identifier) {
      const id = 'alh-' + name + '-' + stamp;
      const made = applications.createApplication({
        identifier: identifier || id,
        protocols: ['oauth2', 'oidc'], fields: Object.assign({
          oauthClientId: [id],
          oauthClientSecret: 'secret-' + id,
          oauthTokenEndpointAuthMethod: 'client_secret_post',
          oauthRedirectUri: ['https://client.example/' + id],
          oauthAllowedScope: [READ],
          oauthGrantType: [EXCHANGE, 'authorization_code', 'refresh_token']
        }, more || {}) });
      note(made.ok === true, 'fixture: the client ' + name,
        JSON.stringify(made.errors));
      return id;
    };
    // The tool server introspects with a client of its own.
    const tool = clientOf('tool', { oauthAudience: [AUDIENCE] });
    const plain = clientOf('web');
    const agentOf = function (name, more, apart) {
      const app = apart ? 'alh-app-' + name + '-' + stamp : '';
      const client = clientOf(name, more, app);
      const id = agents.act('create', { owner: ALICE, sponsor: ALICE,
        purpose: name + ' ' + stamp }, 'alh').agent.id;
      const host = hosts.create(ADMIN, { displayName: 'host ' + name,
        owners: [dn], clientId: client });
      const ready = [agents.act('activate', { id: id }, 'alh'),
        agents.act('issueCredential', { id: id, kind: 'oauth-client',
          ref: client }, 'alh'), host];
      note(ready.every(function (one) {
        return one.ok === true;
      }), 'fixture: the agent "' + name + '", its client and its host',
      JSON.stringify(ready).slice(0, 400));
      return { id: id, urn: 'urn:uuid:' + id, client: client,
               app: app || client,
               host: host.ok ? String(host.host.id) : '' };
    };
    const grant = function (from, to, extra) {
      const made = delegations.grant(Object.assign({ delegator: from,
        delegate: to.urn, sponsor: dn, scopes: [READ], heldScopes: [READ],
        audiences: [AUDIENCE, GATEWAY_AUDIENCE],
        resources: [AUDIENCE, GATEWAY_AUDIENCE], operations: ['read'],
        expiresAt: '2099-01-01T00:00:00Z' }, extra));
      note(made.ok === true, 'fixture: a delegation to ' + to.client,
        JSON.stringify(made));
      return made.ok ? String(made.relationship.id) : '';
    };
    const as = function (client, form) {
      return send('POST', '/oauth2/token', Object.assign({ client_id: client,
        client_secret: 'secret-' + client }, form));
    };
    const personToken = async function () {
      const redirectUri = 'https://client.example/' + plain;
      const granted = await chain.authorizationCode(
        'http://127.0.0.1:' + port, { clientId: plain,
          redirectUri: redirectUri, username: ALICE, password: 'x',
          scope: READ, extra: { resource: AUDIENCE } });
      const got = await as(plain, { grant_type: 'authorization_code',
        code: granted.code, code_verifier: granted.verifier,
        redirect_uri: redirectUri });
      note(!!got.json.access_token, 'fixture: the person\'s own token',
        brief(got));
      return got.json.access_token;
    };
    const exchange = function (client, subject, audience) {
      return as(client, { grant_type: EXCHANGE, subject_token: subject,
        subject_token_type: ACCESS, requested_token_type: ACCESS,
        resource: audience || AUDIENCE, scope: READ });
    };
    const taken = function (r, what) {
      note(r.status === HttpStatus.OK && !!r.json.access_token,
        'fixture: ' + what, brief(r));
      return r.json.access_token || '';
    };
    const active = async function (value) {
      const r = await send('POST', '/oauth2/introspect', { token: value,
        client_id: tool, client_secret: 'secret-' + tool });
      return r.status === HttpStatus.OK && r.json.active === true;
    };
    // The worker, the gateway that is an agent below it, and a bridge below
    // the gateway, each on a host of its own.
    // `apart` is a worker whose application is named otherwise than its
    // client id.
    const lineage = async function (tag, unrecorded, apart) {
      const worker = agentOf(tag + '-worker', undefined, apart);
      const gateway = agentOf(tag + '-gateway');
      const bridge = agentOf(tag + '-bridge');
      skipped.clear();
      (unrecorded ? unrecorded(worker, gateway, bridge) : [])
        .forEach(function (one) {
          skipped.add(one.urn.toLowerCase());
        });
      const top = grant(dn, worker, { depth: 3,
        delegates: [gateway.urn, bridge.urn] });
      const middle = grant(worker.urn, gateway, { parent: top, depth: 2,
        delegates: [bridge.urn] });
      grant(gateway.urn, bridge, { parent: middle, depth: 1 });
      const own = taken(await exchange(worker.client, await personToken()),
        tag + ': the worker\'s token');
      const kept = taken(await exchange(gateway.client, own),
        tag + ': the token the gateway keeps');
      const claims = claimsOf(kept);
      note(claims.relationshipId === middle &&
        (claims.act || {}).sub === gateway.urn &&
        ((claims.act || {}).act || {}).sub === worker.urn,
      'fixture: ' + tag + ': the gateway\'s token is on its own delegation, ' +
        'below the worker\'s', JSON.stringify(claims));
      skipped.clear();
      return { worker: worker, gateway: gateway, bridge: bridge, top: top,
        middle: middle, own: own, kept: kept, claims: claims };
    };
    const decide = function (world) {
      const answer = decision.decide({
        subject: { type: 'agent', id: world.gateway.urn },
        action: { name: 'read' }, resource: { type: 'api', id: AUDIENCE },
        agent: { session: world.claims.sessionId,
                 delegation: world.claims.relationshipId } }, null);
      return (answer && answer.verdict) || { permit: false, code: 'none' };
    };
    // The three doors, as one finding each.
    const doors = async function (world, label, good, code) {
      const live = await active(world.kept);
      note(live === good, label + ': the gateway\'s kept token is ' +
        (good ? '' : 'not ') + 'active at introspection');
      const onward = await exchange(world.bridge.client, world.kept);
      note(good ? onward.status === HttpStatus.OK && !!onward.json.access_token
        : onward.status === HttpStatus.BAD_REQUEST &&
          !onward.json.access_token && onward.text.indexOf('STS-') < 0,
      label + ': the bridge\'s exchange of it is ' +
        (good ? 'answered' : 'refused'), brief(onward));
      const said = decide(world);
      note(good ? said.permit === true : said.permit === false &&
        (!code || said.code === code), label + ': the AuthZEN decision ' +
        'about the gateway is ' + (good ? 'a permit' : 'a denial' +
          (code ? ' under ' + code : '')), JSON.stringify(said));
    };
    const place = async function (hostId, userId) {
      const placed = await holds.place({ userId: userId || dn,
        hostId: hostId,
        hosts: [{ id: hostId }], reason: 'agent_lineage_holds' },
      'alh-admin');
      note(placed && placed.ok === true, 'fixture: a hold is placed',
        JSON.stringify(placed));
      return placed && placed.ok ? placed.hold.id : '';
    };
    // Suspending an agent suspends the delegations that name it, and
    // resuming it resumes none of them: somebody resumes each.
    const resumeChain = function (world) {
      [world.top, world.middle].forEach(function (id) {
        const back = delegations.resume(id);
        note(back && back.ok === true, 'fixture: a delegation of the ' +
          'chain is resumed', JSON.stringify(back));
      });
    };
    const refresh = async function (world, tag) {
      world.own = taken(await exchange(world.worker.client,
        await personToken()), tag + ': the worker\'s next token');
      world.kept = taken(await exchange(world.gateway.client, world.own),
        tag + ': the gateway\'s next token');
      world.claims = claimsOf(world.kept);
    };
    const holdIdHost = new Map();
    const lift = async function (holdId) {
      const back = await holds.restore({ holdId: holdId,
        hosts: [{ id: holdIdHost.get(holdId) }] }, 'alh-admin');
      note(back && back.ok === true, 'fixture: the hold is lifted',
        JSON.stringify(back));
    };
    const held = async function (hostId, userId) {
      const id = await place(hostId, userId);
      holdIdHost.set(id, hostId);
      return id;
    };

    // --- 1. A hold on the worker's host.
    const one = await lineage('hold');
    await doors(one, '1. before any hold', true);
    const bridged = taken(await exchange(one.bridge.client, one.kept),
      '1. the bridge\'s token, below the gateway');
    // The gateway's renewal on its delegation, in its session.
    const renews = function () {
      return issuance.mayRenew({ agentId: one.gateway.urn,
        relationshipId: one.middle, sessionId: one.claims.sessionId,
        door: 'renew', grant: 'refresh_token' }, [{ scope: READ }]);
    };
    note(renews() === null, '1. before any hold the gateway may renew');
    const bobs = await held(one.worker.host, bobDn);
    await doors(one, '1. a hold for another person on the worker\'s host',
      true);
    await lift(bobs);
    const hold = await held(one.worker.host);
    note(!(await active(bridged)), '1. the bridge\'s token, two below the ' +
      'worker, is not active');
    const renewal = renews();
    note(!!renewal && errorCodes.codeOf(renewal) === 'STS-AGENT-0986',
      '1. the gateway\'s renewal is refused', JSON.stringify(renewal));
    const ownHost = holds.check({ agentId: one.gateway.urn, userId: dn,
      hostId: one.gateway.host, hosts: [{ id: one.gateway.host }] });
    note(ownHost && ownHost.ok === true,
      '1. the gateway\'s own host is not held', JSON.stringify(ownHost));
    note(!(await active(one.own)),
      '1. the worker\'s own token is not active');
    await doors(one, '1. a hold on the worker\'s host', false,
      'STS-AGENT-0986');
    await lift(hold);
    await doors(one, '1. the hold lifted', true);
    note(await active(bridged), '1. the hold lifted, the bridge\'s token is ' +
      'active again');
    note(renews() === null, '1. and the gateway may renew again');

    // --- 7. The worker's client credential revoked while the hold is in
    // force: its host is still the worker's.
    const seven = await lineage('credential');
    const hold7 = await held(seven.worker.host);
    await doors(seven, '7. a hold on the worker\'s host', false,
      'STS-AGENT-0986');
    const creds = agents.evidenceOf(agents.one(seven.worker.id)).credentials
      .filter(function (c) {
        return c.kind === 'oauth-client';
      });
    const revoked = agents.act('revokeCredential', { id: seven.worker.id,
      credential: creds.length ? creds[0].id : '' }, 'alh');
    note(revoked && revoked.ok === true, 'fixture: the worker\'s client ' +
      'credential is revoked', JSON.stringify(revoked));
    note(!(await active(seven.kept)), '7. with the worker\'s credential ' +
      'revoked, the gateway\'s kept token is still not active');
    const said7 = decide(seven);
    note(said7.permit === false && said7.code === 'STS-AGENT-0986',
      '7. and the AuthZEN decision about the gateway is still a denial',
      JSON.stringify(said7));
    await lift(hold7);

    // --- 8. A hold on the host of a platform the worker runs on.
    const eight = await lineage('platform');
    const issuerUrl = 'https://platform-' + stamp + '.example';
    const jwk = Object.assign(nodeCrypto.generateKeyPairSync('ec',
      { namedCurve: 'P-256' }).publicKey.export({ format: 'jwk' }),
    { kid: 'alh-' + stamp, alg: 'ES256', use: 'sig' });
    const platformHost = hosts.create(ADMIN, { displayName: 'the platform',
      owners: [dn], clientId: clientOf('platform-host') });
    const site = platforms.act('register', { name: 'alh platform ' + stamp,
      profile: 'wag', issuer: issuerUrl, jwks: JSON.stringify({ keys: [jwk] }),
      sponsor: ALICE, host: platformHost.ok ? platformHost.host.id : '',
      scopes: [READ], audiences: [AUDIENCE], operations: ['read'] }, 'alh');
    const workload = agents.act('issueCredential', { id: eight.worker.id,
      kind: 'workload', issuer: issuerUrl, subject: 'worker' }, 'alh');
    note(platformHost.ok === true && site && site.ok === true &&
      workload && workload.ok === true, 'fixture: the worker runs on a ' +
      'registered platform with a host of its own',
    JSON.stringify([platformHost, site, workload]).slice(0, 600));
    await doors(eight, '8. before any hold', true);
    const hold8 = await held(platformHost.ok ? platformHost.host.id : '');
    await doors(eight, '8. a hold on the host of the worker\'s platform',
      false, 'STS-AGENT-0986');
    await lift(hold8);
    await doors(eight, '8. that hold lifted', true);

    // --- 6. The application form, on the same worker. Its client names the
    // gateway, and the worker's token is addressed to the gateway.
    const standIn = clientOf('stand-in', {
      oauthAudience: [GATEWAY_AUDIENCE] });
    const named = applications.updateApplication(one.worker.client, {
      attribute: 'oauthDownstreamDelegationActor', mode: 'add', value: standIn,
      actor: 'alh' });
    note(named && named.ok === true, 'fixture: the worker\'s application ' +
      'names the gateway', JSON.stringify(named));
    const toGateway = taken(await exchange(one.worker.client,
      await personToken(), GATEWAY_AUDIENCE),
    '6. the worker\'s token for the gateway');
    const stood = taken(await exchange(standIn, toGateway),
      '6. the token the gateway that is an application is issued');
    const stoodClaims = claimsOf(stood);
    note(stoodClaims.relationshipId === one.top &&
      stoodClaims.actor === one.worker.urn &&
      (stoodClaims.act || {}).sub === standIn,
    '6. it is on the worker\'s own delegation', JSON.stringify(stoodClaims));
    note(await active(stood), '6. before any hold it is active');
    const again = await held(one.worker.host);
    note(!(await active(stood)), '6. a hold on the worker\'s host stops it');
    const next = await exchange(standIn, toGateway);
    note(next.status === HttpStatus.BAD_REQUEST && !next.json.access_token,
      '6. and the next exchange', brief(next));
    await lift(again);
    note(await active(stood), '6. the hold lifted, it is active again');

    // --- 2. The worker suspended, and resumed. Suspending it ends the
    // execution sessions of the delegations that name it, so the token the
    // gateway kept is not good again: it asks afresh.
    const off = agents.act('suspend', { id: one.worker.id }, 'alh');
    note(off && off.ok === true, 'fixture: the worker is suspended',
      JSON.stringify(off));
    await doors(one, '2. the worker suspended', false);
    const on = agents.act('resume', { id: one.worker.id }, 'alh');
    note(on && on.ok === true, 'fixture: the worker is resumed',
      JSON.stringify(on));
    resumeChain(one);
    await doors(one, '2. the worker and its delegations resumed, the ' +
      'session the token was kept in ended', false);

    // --- 3. The worker's delegation suspended, and resumed.
    const four = await lineage('pause');
    await doors(four, '3. before the suspension', true);
    const paused = delegations.suspend(four.top);
    note(paused && paused.ok === true, 'fixture: the worker\'s delegation ' +
      'is suspended', JSON.stringify(paused));
    await doors(four, '3. the worker\'s delegation suspended', false);
    const resumed = delegations.resume(four.top);
    note(resumed && resumed.ok === true, 'fixture: the worker\'s delegation ' +
      'is resumed', JSON.stringify(resumed));
    note(!(await active(four.kept)), '3. resumed, the token the gateway ' +
      'kept stays ended with the session it was issued in');
    await refresh(four, 'pause');
    await doors(four, '3. the worker\'s delegation resumed, a token the ' +
      'gateway asks for afresh', true);

    // --- 4. The worker's delegation revoked.
    const two = await lineage('revoke');
    await doors(two, '4. before the revocation', true);
    const gone = delegations.revoke(two.top);
    note(gone && gone.ok === true, 'fixture: the worker\'s delegation is ' +
      'revoked', JSON.stringify(gone));
    await doors(two, '4. the worker\'s delegation revoked', false);

    // --- 5. The worker reported compromised.
    const three = await lineage('compromise');
    await doors(three, '5. before the report', true);
    const reported = agents.compromised(three.worker.urn,
      { actor: 'alh-admin' });
    note(reported && reported.ok === true, 'fixture: the worker is reported ' +
      'compromised', JSON.stringify(reported));
    await doors(three, '5. the worker reported compromised', false);
    const back = agents.act('resume', { id: three.worker.id }, 'alh');
    note(back && back.ok === true, 'fixture: the worker is resumed with the ' +
      'mark', JSON.stringify(back));
    resumeChain(three);
    await doors(three, '5. the worker and its delegations resumed, still ' +
      'marked', false);
    // The gateway's own next use on its delegation, with nothing ended: the
    // mark above it is the refusal.
    const use = issuance.mayUse({ agentId: three.gateway.urn,
      relationshipId: three.middle, sessionId: '', door: 'use', grant: '' },
    [{ scope: READ }]);
    note(use.ok === false && use.refused && use.refused.code ===
      'STS-AGENT-0987', '5. the gateway\'s next use is refused, because ' +
      'the worker above it is marked', JSON.stringify(use.refused));
    const other = await lineage('unmarked');
    const fine = issuance.mayUse({ agentId: other.gateway.urn,
      relationshipId: other.middle, sessionId: '', door: 'use', grant: '' },
    [{ scope: READ }]);
    note(fine.ok === true, '5. and the same use below an agent nobody ' +
      'marked is good', JSON.stringify(fine.refused));

    // --- 9. A held host stays, with its application, until the hold is
    // lifted: deleting it or naming another application is refused.
    const nine = await lineage('kept-host');
    const elsewhere = clientOf('elsewhere');
    const hold9 = await held(nine.worker.host);
    const keptHost = await hosts.deleteClaimed(ADMIN, nine.worker.host);
    note(keptHost.ok === false &&
      errorCodes.codeOf(keptHost) === 'STS-AGENT-0988',
    '9. the held worker\'s host is not deleted', JSON.stringify(keptHost));
    const keptApp = await hosts.updateClaimed(ADMIN, nine.worker.host,
      { application: elsewhere });
    note(keptApp.ok === false &&
      errorCodes.codeOf(keptApp) === 'STS-AGENT-0989',
    '9. the held worker\'s host is not given another application',
    JSON.stringify(keptApp));
    const keptClient = await hosts.updateClaimed(ADMIN, nine.worker.host,
      { clientId: elsewhere });
    note(keptClient.ok === false &&
      errorCodes.codeOf(keptClient) === 'STS-AGENT-0989',
    '9. the held worker\'s host is not given another client id',
    JSON.stringify(keptClient));
    const renamed = await hosts.updateClaimed(ADMIN, nine.worker.host,
      { displayName: 'held host ' + stamp });
    note(renamed.ok === true &&
      renamed.host.application === nine.worker.client,
    '9. a change that keeps the application is answered',
      JSON.stringify(renamed));
    await doors(nine, '9. after the refused delete and move', false,
      'STS-AGENT-0986');
    await lift(hold9);
    await doors(nine, '9. the hold lifted', true);
    const movedNow = await hosts.updateClaimed(ADMIN, nine.worker.host,
      { application: elsewhere });
    note(movedNow.ok === true && movedNow.host.application === elsewhere,
      '9. the hold lifted, the host may name another application',
      JSON.stringify(movedNow));
    const deletedNow = await hosts.deleteClaimed(ADMIN, nine.worker.host);
    note(deletedNow.ok === true && deletedNow.id === nine.worker.host,
      '9. the hold lifted, the host may be deleted',
      JSON.stringify(deletedNow));

    // --- 10. The worker's application deleted under a hold: the hosts the
    // worker was issued on still hold its tokens and those below it.
    const ten = await lineage('app-gone');
    const hold10 = await held(ten.worker.host);
    const appGone = applications.deleteApplication(ten.worker.client);
    note(appGone && appGone.ok !== false && !hosts.hostsOfClient(
      ten.worker.client).length,
    'fixture: the worker\'s application is deleted, and its client is on ' +
      'no host', JSON.stringify(appGone));
    await doors(ten, '10. the worker\'s application deleted under a hold',
      false, 'STS-AGENT-0986');
    note(!(await active(ten.own)), '10. the worker\'s own token is not ' +
      'active');
    await lift(hold10);

    // --- 11. The worker's client id taken off its application, and only
    // then a hold on the host: the host it was issued on still counts.
    const eleven = await lineage('client-gone', null, true);
    const off11 = applications.updateApplication(eleven.worker.app,
      { attribute: 'oauthClientId', mode: 'remove',
        value: eleven.worker.client, actor: 'alh' });
    note(off11 && off11.ok !== false && !hosts.hostsOfClient(
      eleven.worker.client).length,
    'fixture: the worker\'s client id is off its application, and on no host',
    JSON.stringify(off11));
    const hold11 = await held(eleven.worker.host);
    await doors(eleven, '11. a hold placed after the client id was taken ' +
      'off', false, 'STS-AGENT-0986');
    note(!(await active(eleven.own)), '11. the worker\'s own token is not ' +
      'active');
    await lift(hold11);
    // The client id the worker was issued under is a name its application
    // gave up, so what was issued under it, and below it, ended with it
    // (#3426): the gateway's kept token stays refused once the hold is
    // lifted. The decision about the gateway, which asks about the agent and
    // its hosts and no token, is a permit again.
    note(!(await active(eleven.kept)), '11. the hold lifted, the gateway\'s ' +
      'kept token stays inactive, ended with the client id given up');
    const onward11 = await exchange(eleven.bridge.client, eleven.kept);
    note(onward11.status === HttpStatus.BAD_REQUEST &&
      !onward11.json.access_token, '11. the hold lifted, the bridge\'s ' +
      'exchange of it is still refused', brief(onward11));
    const said11 = decide(eleven);
    note(said11.permit === true, '11. the hold lifted, the AuthZEN ' +
      'decision about the gateway is a permit', JSON.stringify(said11));

    // --- 12. A hold that reaches a host after the delete has asked: the
    // delete answers, the hold is kept, still holds, and can be lifted.
    const twelve = await lineage('race');
    const hold12 = await held(twelve.worker.host);
    const unaware = new hosts.constructor({ heldAt: function () {
      return false;
    } });
    const raced = unaware.delete(ADMIN, twelve.worker.host);
    const kept12 = holds.forgetHost(twelve.worker.host);
    const still = holds.get(hold12);
    note(raced.ok === true && kept12 === 1 && still.ok === true &&
      still.hold.status === 'held', '12. a hold in force at a host deleted ' +
      'under it is kept', JSON.stringify([raced, kept12, still]));
    await doors(twelve, '12. the host deleted under the hold', false,
      'STS-AGENT-0986');
    note(!(await active(twelve.own)), '12. the worker\'s own token is not ' +
      'active');
    const holdsApi = require(ROOT_DIR + '/mgmt-api/agent_holds_api');
    const door = new holdsApi.AgentHoldsApi(
      holdsApi.AgentHoldsApi.defaultDeps());
    const where = door.restoreList(still);
    const lifted12 = await holds.restore({ holdId: hold12, hosts: where },
      'alh-admin');
    note(where.length === 1 && where[0].id === twelve.worker.host &&
      lifted12.ok === true, '12. the hold whose host is gone is lifted ' +
      'where it stands', JSON.stringify([where, lifted12]));
    await doors(twelve, '12. that hold lifted', true);
    const cleared12 = holds.forgetHost(twelve.worker.host);
    note(cleared12 === 0 && holds.get(hold12).ok === false,
      '12. a cleared hold of a deleted host is dropped');

    // --- 13. No agent of the lineage has a row of the hosts it was issued
    // on, and the worker's application is deleted under a hold.
    const all = function (w, g, b) {
      return [w, g, b];
    };
    const thirteen = await lineage('unrecorded', all);
    note(bound.hostsOf(thirteen.worker.urn).length === 0 &&
      bound.hostsOf(thirteen.gateway.urn).length === 0,
    'fixture: 13. no agent of the lineage has a row');
    const hold13 = await held(thirteen.worker.host);
    const gone13 = applications.deleteApplication(thirteen.worker.client);
    note(gone13 && gone13.ok !== false, 'fixture: 13. the worker\'s ' +
      'application is deleted', JSON.stringify(gone13));
    await doors(thirteen, '13. no rows, the application deleted under a hold',
      false, 'STS-AGENT-0986');
    note(!(await active(thirteen.own)), '13. the worker\'s own token is not ' +
      'active');
    await lift(hold13);

    // --- 14. Only the worker has no row, and its application is deleted
    // under a hold: the gateway's row does not name the worker's host.
    const fourteen = await lineage('worker-unrecorded', function (w) {
      return [w];
    });
    const hold14 = await held(fourteen.worker.host);
    const gone14 = applications.deleteApplication(fourteen.worker.client);
    note(gone14 && gone14.ok !== false, 'fixture: 14. the worker\'s ' +
      'application is deleted', JSON.stringify(gone14));
    await doors(fourteen, '14. the worker unrecorded, its application ' +
      'deleted under a hold', false, 'STS-AGENT-0986');
    note(!(await active(fourteen.own)), '14. the worker\'s own token is not ' +
      'active');
    await lift(hold14);

    // --- 15. Only the worker has no row, its client id is taken off its
    // application, and only then is a hold placed.
    const fifteen = await lineage('worker-moved', function (w) {
      return [w];
    });
    const off15 = applications.updateApplication(fifteen.worker.client,
      { attribute: 'oauthClientId', mode: 'remove',
        value: fifteen.worker.client, actor: 'alh' });
    note(off15 && off15.ok !== false, 'fixture: 15. the worker\'s client id ' +
      'is off its application', JSON.stringify(off15));
    const hold15 = await held(fifteen.worker.host);
    await doors(fifteen, '15. the worker unrecorded, a hold placed after ' +
      'its client id was taken off', false, 'STS-AGENT-0986');
    note(!(await active(fifteen.own)), '15. the worker\'s own token is not ' +
      'active');
    await lift(hold15);
    await doors(fifteen, '15. the hold lifted', true);

    // --- 16. The worker unrecorded runs on a platform, whose registration
    // then names another host; a hold at the host it named still stops it.
    const sixteen = await lineage('platform-moved', function (w) {
      return [w];
    });
    const issuer16 = 'https://platform-moved-' + stamp + '.example';
    const key16 = Object.assign(nodeCrypto.generateKeyPairSync('ec',
      { namedCurve: 'P-256' }).publicKey.export({ format: 'jwk' }),
    { kid: 'alh16-' + stamp, alg: 'ES256', use: 'sig' });
    const firstHost = hosts.create(ADMIN, { displayName: 'platform before',
      owners: [dn], clientId: clientOf('platform-before') });
    const nextHost = hosts.create(ADMIN, { displayName: 'platform after',
      owners: [dn], clientId: clientOf('platform-after') });
    const site16 = platforms.act('register', { name: 'alh moved ' + stamp,
      profile: 'wag', issuer: issuer16,
      jwks: JSON.stringify({ keys: [key16] }), sponsor: ALICE,
      host: firstHost.ok ? firstHost.host.id : '', scopes: [READ],
      audiences: [AUDIENCE], operations: ['read'] }, 'alh');
    const work16 = agents.act('issueCredential', { id: sixteen.worker.id,
      kind: 'workload', issuer: issuer16, subject: 'worker' }, 'alh');
    const moved16 = site16 && site16.ok ? platforms.act('update', {
      id: site16.platform.id, host: nextHost.ok ? nextHost.host.id : '' },
    'alh') : null;
    note(firstHost.ok === true && nextHost.ok === true && work16 &&
      work16.ok === true && moved16 && moved16.ok === true &&
      platforms.hostFor(issuer16, '') === nextHost.host.id,
    'fixture: 16. the worker\'s platform names another host',
    JSON.stringify([site16, work16, moved16]).slice(0, 600));
    const hold16 = await held(firstHost.ok ? firstHost.host.id : '');
    await doors(sixteen, '16. a hold at the host the platform named before',
      false, 'STS-AGENT-0986');
    await lift(hold16);

    // --- 17. A host that is gone and holds nobody leaves a row once it can
    // never be held again, and not before.
    const Bound = bound.constructor;
    let clock = 1000;
    const goneIds = ['h-gone', 'h-gone-held', 'h-unknown'];
    const own17 = new Bound({ rows: Bound.localStore(),
      gone: function (id) {
        return id === 'h-unknown' ? null : goneIds.indexOf(id) >= 0;
      },
      heldAt: function (id) {
        return id === 'h-gone-held';
      },
      now: function () {
        return clock;
      } });
    own17.record('urn:uuid:a17', ['h-live', 'h-gone', 'h-gone-held',
      'h-unknown']);
    const first17 = own17.hostsOf('urn:uuid:a17');
    clock += Bound.GONE_GRACE_MS - 1;
    const soon17 = own17.hostsOf('urn:uuid:a17');
    clock += 1;
    const late17 = own17.hostsOf('urn:uuid:a17');
    const after17 = own17.hostsOf('urn:uuid:a17');
    note(first17.length === 4 && soon17.length === 4 &&
      late17.join(' ') === 'h-gone-held h-live h-unknown' &&
      after17.join(' ') === late17.join(' '),
    '17. a deleted host nobody holds leaves the row after the grace, and a ' +
      'held or unknown one stays', JSON.stringify([first17, soon17, late17]));
    own17.record('urn:uuid:a17', ['h-live']);
    note(own17.hostsOf('urn:uuid:a17').length === 3,
      '17. a host already on the row is not added again');

    // --- 18. Where that cannot be recorded, the change is refused and
    // nothing moves.
    const eighteen = await lineage('not-kept', null, true);
    const keepAll = bound.keepClients;
    const keepPlace = bound.keepPlatform;
    bound.keepClients = function () {
      throw new Error('the store could not be written');
    };
    bound.keepPlatform = bound.keepClients;
    const offNot = applications.updateApplication(eighteen.worker.app,
      { attribute: 'oauthClientId', mode: 'remove',
        value: eighteen.worker.client, actor: 'alh' });
    const goneNot = applications.deleteApplication(eighteen.worker.app);
    const movedNot = site16 && site16.ok ? platforms.act('update', {
      id: site16.platform.id, host: firstHost.ok ? firstHost.host.id : '' },
    'alh') : null;
    bound.keepClients = keepAll;
    bound.keepPlatform = keepPlace;
    const still18 = hosts.hostsOfClient(eighteen.worker.client);
    note(offNot && offNot.ok === false && goneNot && goneNot.ok === false &&
      still18.indexOf(eighteen.worker.host) >= 0,
    '18. a client id is neither taken off nor deleted with its application ' +
      'when where its agent ran cannot be recorded',
    JSON.stringify([offNot, goneNot, still18]).slice(0, 600));
    note(movedNot && movedNot.ok === false &&
      errorCodes.codeOf(movedNot) === 'STS-AGENT-1007' &&
      platforms.hostFor(issuer16, '') === nextHost.host.id,
    '18. nor does a platform name another host',
    JSON.stringify(movedNot));


    // --- 19. The same over the directory's own socket: a modify, a rename
    // and a delete of an application entry on 389, bound as Alice, and a
    // rename (a change of cn, a protected field) as an operator who holds
    // ADMIN_WRITE.
    const ldapjs = require('ldapjs');
    const OPERATOR = 'alh-operator-' + stamp;
    const operatorDn = ldap.createUser(OPERATOR, { invent: false,
      attributes: { cn: OPERATOR, givenName: 'O', sn: 'Lineage',
        mail: OPERATOR + '@example.test' } }).dn;
    require(ROOT_DIR + '/admin-ui/admin_rbac').grant(OPERATOR, 'write',
      { via: 'agent_lineage_holds', actor: 'alh' });
    const opened = ldap.listen();
    const ready = await opened.whenReady;
    const LDAP_MS = 10000;
    const onSocket = function (act, who) {
      return new Promise(function (resolve) {
        const client = ldapjs.createClient({
          url: 'ldap://127.0.0.1:' + ready.port, reconnect: false,
          timeout: LDAP_MS, connectTimeout: LDAP_MS });
        let done = false;
        const finish = function (answer) {
          if (done) {
            return;
          }
          done = true;
          clearTimeout(timer);
          client.destroy();
          resolve(answer);
        };
        const timer = setTimeout(function () {
          finish({ code: 'timeout', diagnostic: '' });
        }, LDAP_MS * 2);
        client.on('error', function (e) {
          finish({ code: 'error', diagnostic: (e && e.message) || String(e) });
        });
        client.bind(who || dn, 'x', function (e) {
          if (e) {
            finish({ code: 'bind ' + e.code, diagnostic: '' });
            return;
          }
          act(client, function (err, entries) {
            finish({ code: err ? err.code : 0,
                     diagnostic: err ? String(err.diagnosticMessage || '') :
                       '', entries: entries || [] });
          });
        });
      });
    };
    const change = function (operation, type, values) {
      return new ldapjs.Change({ operation: operation,
        modification: new ldapjs.Attribute({ type: type, values: values }) });
    };
    const modify = function (target, changes) {
      return onSocket(function (client, back) {
        client.modify(target, changes, back);
      });
    };
    const rename = function (target, next) {
      return onSocket(function (client, back) {
        client.modifyDN(target, next, back);
      }, operatorDn);
    };
    const remove = function (target) {
      return onSocket(function (client, back) {
        client.del(target, back);
      });
    };
    // The application entries that register `client`, as the socket reads
    // them: [{ dn, clientIds, description }].
    const entriesOf = function (client) {
      return onSocket(function (c, back) {
        c.search(ldap.applicationsDn(), { scope: 'one',
          filter: '(oauthClientId=' + client + ')',
          attributes: ['oauthClientId', 'description'] }, function (e, res) {
          if (e) {
            back(e);
            return;
          }
          const found = [];
          res.on('searchEntry', function (entry) {
            const one = { dn: String(entry.objectName || entry.dn),
                          clientIds: [], description: [] };
            (entry.attributes || []).forEach(function (a) {
              const name = String(a.type).toLowerCase();
              const values = (a.values || a.vals || []).map(String);
              if (name === 'oauthclientid') {
                one.clientIds = values;
              } else if (name === 'description') {
                one.description = values;
              }
            });
            found.push(one);
          });
          res.on('error', function (err) {
            back(err);
          });
          res.on('end', function () {
            back(null, found);
          });
        });
      });
    };
    // The refusal's own sentence, and no error code: a code is recorded,
    // never sent.
    const noCode = function (answer) {
      const said = answer.diagnostic || '';
      return said.indexOf('could not be recorded') >= 0 &&
        !/STS-[A-Z0-9]+-\d{4}/.test(said);
    };
    note(!!ready.port, 'fixture: 19. the directory listens on 389',
      JSON.stringify(ready));
    const nineteen = await lineage('socket', function (w) {
      return [w];
    });
    const read19 = await entriesOf(nineteen.worker.client);
    const appDn = ((read19.entries || [])[0] || {}).dn || '';
    note(read19.code === 0 && appDn !== '', 'fixture: 19. the worker\'s ' +
      'application entry is read over the socket', JSON.stringify(read19));
    const l0 = await modify(appDn, [change('replace', 'description',
      ['socket ' + stamp])]);
    note(l0.code === 0, '19. L0. replacing description on the application ' +
      'entry is answered success (0)', JSON.stringify(l0));
    const l1 = await modify(appDn, [change('delete', 'oauthClientId',
      [nineteen.worker.client])]);
    note(l1.code === 0 && bound.clientHostsOf(nineteen.worker.client)
      .indexOf(nineteen.worker.host) >= 0, '19. L1. deleting the worker\'s ' +
      'client id over the socket is answered 0, and the host it ran on is ' +
      'recorded first', JSON.stringify([l1,
      bound.clientHostsOf(nineteen.worker.client)]));
    const hold19 = await held(nineteen.worker.host);
    note(!(await active(nineteen.kept)), '19. L1. a hold placed afterwards: ' +
      'the gateway\'s kept token is not active at introspection');
    const said19 = decide(nineteen);
    note(said19.permit === false && said19.code === 'STS-AGENT-0986',
      '19. L1. and the AuthZEN decision about the gateway is a denial under ' +
      'STS-AGENT-0986', JSON.stringify(said19));
    await lift(hold19);

    // Where that cannot be recorded, each of the three is answered 53,
    // unwillingToPerform, and the entry stays as it was.
    const stuck = clientOf('socket-stuck');
    const stuckDn = ((((await entriesOf(stuck)).entries) || [])[0] || {})
      .dn || '';
    const keepAll19 = bound.keepClients;
    bound.keepClients = function () {
      throw new Error('the store could not be written');
    };
    const l2 = await modify(stuckDn, [change('delete', 'oauthClientId',
      [stuck])]);
    const renamed2 = await rename(stuckDn, 'cn=alh-stuck-moved-' + stamp +
      ',' + ldap.applicationsDn());
    const deleted2 = await remove(stuckDn);
    bound.keepClients = keepAll19;
    const after2 = await entriesOf(stuck);
    const same2 = (after2.entries || []).length === 1 &&
      after2.entries[0].dn === stuckDn &&
      after2.entries[0].clientIds.indexOf(stuck) >= 0;
    note(stuckDn !== '' && l2.code === 53 && noCode(l2) && same2,
      '19. L2. a modify deleting a client id that cannot be recorded first ' +
      'is answered 53 with its sentence and no error code, and leaves the ' +
      'entry as it was',
      JSON.stringify([l2, after2]));
    note(renamed2.code === 53 && noCode(renamed2) && same2,
      '19. L2. and so is a rename of the entry', JSON.stringify(renamed2));
    note(deleted2.code === 53 && noCode(deleted2) && same2,
      '19. L2. and a delete of it', JSON.stringify(deleted2));

    // A rename and a delete that can record first are answered 0, and
    // record the host first.
    const moving = clientOf('socket-moving');
    const movingHost = hosts.create(ADMIN, { displayName: 'host moving',
      owners: [dn], clientId: moving });
    const going = clientOf('socket-going');
    const goingHost = hosts.create(ADMIN, { displayName: 'host going',
      owners: [dn], clientId: going });
    const movingDn = ((((await entriesOf(moving)).entries) || [])[0] || {})
      .dn || '';
    const goingDn = ((((await entriesOf(going)).entries) || [])[0] || {})
      .dn || '';
    note(movingHost.ok === true && goingHost.ok === true && movingDn !== '' &&
      goingDn !== '', 'fixture: 19. two applications with a host each',
    JSON.stringify([movingHost, goingHost]).slice(0, 400));
    const renamed3 = await rename(movingDn, 'cn=alh-moved-' + stamp + ',' +
      ldap.applicationsDn());
    note(renamed3.code === 0 && movingHost.ok &&
      bound.clientHostsOf(moving).indexOf(String(movingHost.host.id)) >= 0,
    '19. a rename of an application entry is answered 0 and records its ' +
      'client\'s host first', JSON.stringify([renamed3,
      bound.clientHostsOf(moving)]));
    const deleted3 = await remove(goingDn);
    note(deleted3.code === 0 && goingHost.ok &&
      bound.clientHostsOf(going).indexOf(String(goingHost.host.id)) >= 0 &&
      ((await entriesOf(going)).entries || []).length === 0,
    '19. a delete of an application entry is answered 0 and records its ' +
      'client\'s host first', JSON.stringify([deleted3,
      bound.clientHostsOf(going)]));
    ldap.close();

    bound.record = recordAll;
    server.close();
    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    note(false, 'the child process ran to the end', e && e.stack);
    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

async function run(t) {
  log.debug('Entering run().');
  const out = path.join(os.tmpdir(), 'alh-' + process.pid + '-' +
    Date.now() + '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', '(' + childMain.toString() + ')()'], {
      // Section 19 binds the directory's sockets, on ports of their own.
      env: Object.assign(clean, { LOG_LEVEL: 'fatal',
        STS_LOG_LEVEL: 'fatal', ALH_ROOT: ROOT, ALH_OUT: out,
        LDAP_PORT: '0', LDAPS_PORT: '0',
        STS_AGENTS_OPERATION_CLASSES:
          process.env.STS_AGENTS_OPERATION_CLASSES }),
      encoding: 'utf8', timeout: 180000, cwd: ROOT
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
    fs.unlinkSync(out);
  } catch (e) {
    log.debug('Caught in run(): ' + ((e && e.message) || e));
  }
  if (t.check(Array.isArray(findings) && findings.length >= 60,
    'the child process reported every finding',
    'exit ' + result.status + ' ' + (findings || []).length + ' ' +
      String(result.stderr || '').slice(-800)) || findings) {
    findings.forEach(function (one) {
      t.check(one.ok, one.what, one.detail);
    });
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_lineage_holds',
  describe: 'A hold, a suspension, a revocation and a compromise above an ' +
    'agent stop every token down its delegation lineage, a gateway\'s kept ' +
    'token included, at introspection, exchange and AuthZEN, and a held ' +
    'host is neither deleted nor moved to another application; the hosts an ' +
    'agent was issued on hold it whatever its application says (#3028)',
  run: require('./tools/operation_classes').during('read=read', run)
};
