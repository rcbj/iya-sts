// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_moved_clock.js
//
// ===========================================================================
// WHAT HAPPENS TO AN AGENT WHEN MINUTES PASS (#3028), OVER HTTP, IN A SERVICE
// THIS JOB STARTS AND WHOSE CLOCK IT MOVES (`agent_own_service_kit.js`).
//
// 1. An emailed evidence link works until its fifteen minutes are over, and
//    not after: nothing is read and nothing recorded.
// 2. An agent in quarantine counts against its platform's limit. A place is
//    held for ten minutes after an agent is made, so that nothing but the
//    count refuses the next one is seen once those have passed. An agent that
//    is terminated leaves its place.
//
// `local: true`: the operations and the page are ours. It is not run against
// the stack's service, whose clock nobody can move, and it skips where there
// is no compiled tree to start.
// ===========================================================================

// First: it moves this process's clock too.
const own = require('./agent_own_service_kit.js');
const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const { declineToRun } = require('./expectation.js');
const kit = require('./agent_job_kit.js');
const exchanges = require('./agent_exchange_kit.js');
const platforms = require('./agent_platform_kit.js');
const portalSignin = require('./portal_signin.js');

const log = require('bunyan').createLogger({ name: 'sts_agent_moved_clock',
  level: process.env.LOG_LEVEL || 'info' });

const MINUTE = 60 * 1000;
const PAGE = '/portal/agent-evidence';
const FOLLOWED = '/account-api/agent-evidence';
const job = kit.counter(log);

// The link in the message this development realm kept instead of sending.
async function linkTo(base, username) {
  log.debug('Entering linkTo().');
  const outbox = base + '/admin-api/mail/outbox';
  let link = '';
  for (let i = 0; i < 40 && !link; i += 1) {
    const listed = await kit.call('GET', outbox + '?per=50&q=' + username);
    for (const row of listed.json.rows || []) {
      const one = await kit.call('GET', outbox + '?message=' + row.id);
      const found = one.text.match(
        /https?:[^\s"\\]+agent-evidence[^\s"\\<]*/);
      link = link || (found || [''])[0];
    }
    if (!link) {
      await new Promise(function (resolve) {
        setTimeout(resolve, 250);
      });
    }
  }
  assert.ok(link, 'no message with a link was kept for ' + username);
  log.debug('Leaving linkTo().');
  return new URLSearchParams(new URL(link).hash.slice(1)).get('token');
}

async function evidenceLink(base, world) {
  log.debug('Entering evidenceLink().');
  const agent = await world.agent('witnessed');
  const bound = await kit.admin(base, '/agents/issueCredential', {
    id: agent.id, kind: 'spiffe',
    ref: 'spiffe://example.test/witnessed/' + world.stamp });
  const credential = bound.agent.credentials.filter(function (one) {
    return one.kind === 'spiffe';
  })[0].id;
  await kit.admin(base, '/agent-evidence/offer', { agentId: agent.id,
    addresseeDn: world.username });
  const token = await linkTo(base, world.username);
  // A session of its own at each hour: one does not last as long either.
  const follow = async function () {
    const session = await portalSignin.signInToThePortal(base, world.username,
      log, { password: world.password });
    return { session: session, shown: await session.api('GET', FOLLOWED,
      undefined, { 'X-Link-Token': token }) };
  };
  await own.forward(14 * MINUTE);
  const inTime = await follow();
  job.check('1. a link is good fourteen minutes after it was sent',
    function () {
      assert.strictEqual(inTime.shown.status, HttpStatus.OK,
        inTime.shown.text.slice(0, 300));
      assert.strictEqual(inTime.shown.json.agent, agent.id);
    });
  await own.forward(2 * MINUTE);
  const late = await follow();
  await kit.refusedAs(base, 'STS-AGENT-0269', function () {
    return late.session.act(PAGE, { token: token, credential: credential,
      text: 'too late', expiresInDays: 7 });
  }, function (r) {
    return r.status === HttpStatus.BAD_REQUEST;
  });
  const now = await kit.call('GET', base + '/admin-api/agents?agent=' +
    agent.id);
  job.check('1. and not after sixteen: it shows nothing and records nothing',
    function () {
      assert.strictEqual(late.shown.status, HttpStatus.BAD_REQUEST,
        late.shown.text.slice(0, 300));
      assert.ok(late.shown.text.indexOf(agent.id) < 0);
      assert.deepStrictEqual(now.json.agent.attestations || [], []);
    });
  log.debug('Leaving evidenceLink().');
}

async function limit(base, world) {
  log.debug('Entering limit().');
  const platform = platforms.issuer('https://limit-' + world.stamp +
    '.example.com');
  const holder = platforms.issuer('holder');
  const client = await world.client('platform-host');
  const machine = await kit.host(base, world.dn, client);
  await kit.admin(base, '/agent-platforms/register', { name: 'One at a time',
    profile: 'wag', issuer: platform.issuer,
    jwks: JSON.stringify(platform.jwks), sponsor: world.username,
    host: machine.id, scopes: [exchanges.SCOPE], audiences: [world.audience],
    firstUse: true, operations: ['read'], agentLimit: 1 });
  const redeem = function (sub) {
    const target = base + '/oauth2/token';
    return kit.call('POST', target, new URLSearchParams({
      grant_type: platforms.GRANT, scope: exchanges.SCOPE,
      resource: world.audience, assertion: platform.sign({ aud: base,
        sub: sub }, { typ: platforms.WAG }) }), { DPoP: holder.proof(target) });
  };
  const full = function (sub) {
    return kit.refusedAs(base, 'STS-AGENT-0628', function () {
      return redeem(sub);
    }, function (r) {
      return !exchanges.issued(r);
    });
  };
  const made = await redeem('first');
  assert.ok(exchanges.issued(made), made.text.slice(0, 400));
  const id = exchanges.claimsOf(made.json.access_token).sub
    .replace('urn:uuid:', '');
  await kit.admin(base, '/agents/quarantine', { id: id, reason: 'a test' });
  await own.forward(11 * MINUTE);
  await full('second');
  job.check('2. an agent in quarantine still counts against the limit of its ' +
    'platform', function () {});
  await kit.admin(base, '/agents/terminate', { id: id });
  const next = await redeem('second');
  job.check('2. and once it is terminated another is made', function () {
    assert.ok(exchanges.issued(next), next.text.slice(0, 400));
  });
  log.debug('Leaving limit().');
}

async function test() {
  log.debug('Entering test().');
  if (!own.runnable()) {
    declineToRun(log, 'this tree is not compiled, and the job starts a ' +
      'service of its own from it.');
    log.debug('Leaving test(). Skipped.');
    return;
  }
  const service = await own.start();
  try {
    const world = await exchanges.world(service.base);
    await evidenceLink(service.base, world);
    await limit(service.base, world);
  } finally {
    await service.stop();
  }
  assert.ok(job.checks >= 4, 'only ' + job.checks + ' checks ran');
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving test().');
}

test().catch(function (e) {
  log.error('Test failed: ' + ((e && e.stack) || e));
  process.exit(1);
});
