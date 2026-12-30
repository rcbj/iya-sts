// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_risk.js
//
// ===========================================================================
// THE RISK OF AN AGENT DECIDES WHAT IT GETS NEXT (#3028, section 15), OVER
// HTTP. Everything is done through the service's own doors: the scores by
// /admin-api and by the token endpoint's own refusals, the questions by an
// exchange and by introspection.
//
// 1. An administrator gives a score and never a level.
// 2. HIGH denies the next exchange and the token the agent holds; LOW again,
//    both work. Only the policy changes, and MEDIUM is denied too.
// 3. A low score beside a Deny is a Deny, and beside no delegation it is
//    still a refusal.
// 4. HIGH ends the execution session only where the policy says so, and what
//    was issued in it stays refused.
// 5. The assessment is on the audit row and in the record of the session.
// 6. An agent nobody assessed: the realm's setting, and one agent's own.
// 7. A compromised agent is refused at any score, until the mark is off.
// 8. After more assessments than are kept the risk still moves.
// 9. Refused credentials raise it to MEDIUM, by this service, and no
//    further.
// 10. What is not an agent, and what is no score, is refused.
// 11. What an agent nobody assessed counts as is a Security Administrator's,
//     at every door that writes it, and Admin Write's policy does not lift
//     `refuse`.
// 12. Whether a person may delegate to an agent directly (#3676) is a
//     Security Administrator's to say, and the agent's view shows it.
//
// `local: true`. The realm is left standing; its agents are terminated.
// ===========================================================================

const assert = require('assert');
const ldapjs = require('ldapjs');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const worlds = require('./agent_exchange_kit.js');
const chain = require('./token_exchange_chain_kit.js');
const registry = require('./sts_applications.js');

let appconfig;
let appconfigProblem = null;
try {
  appconfig = require(process.env.CONFIG_FILE);
} catch (e) {
  // The launchers always set CONFIG_FILE; a hand run without one still loads.
  appconfigProblem = e;
  appconfig = {};
}

const log = require('bunyan').createLogger({ name: 'sts_agent_risk',
  level: (appconfig && appconfig.LOG_LEVEL) || 'info' });
if (appconfigProblem) {
  log.debug('CONFIG_FILE could not be read, so the configuration is ' +
    'empty: ' + appconfigProblem.message);
}

const ROOT = chain.serviceBase();
const REALM = ('agr' + kit.stamp()).replace(/[^a-z0-9]/g, '').slice(0, 30);
const BASE = ROOT + '/realm/' + REALM;
const POLICY = 'agent-authorization';
const DENIED = 'STS-AGENT-0122';
const UNASSESSED = 'STS-AGENT-0537';
const SETTING = 'agents.unassessedRisk';
// More than an agent keeps.
const MANY = 130;
const NO_ACCESS = 50;

const job = kit.counter(log);

function policy(params) {
  log.debug('Entering policy().');
  const body = { template: POLICY, name: POLICY };
  Object.keys(params || {}).forEach(function (name) {
    body['p_' + name] = params[name];
  });
  log.debug('Leaving policy().');
  return kit.admin(BASE, '/xacml/create-from-template', body);
}

async function risk(id) {
  log.debug('Entering risk().');
  const r = await kit.call('GET', BASE + '/admin-api/agent-risk?agent=' +
    encodeURIComponent(id));
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  log.debug('Leaving risk().');
  return r.json.risk;
}

async function assess(id, score) {
  log.debug('Entering assess(). ' + score);
  const made = await kit.admin(BASE, '/agent-risk/assess',
    { agent: id, score: score, reason: 'a test' });
  log.debug('Leaving assess().');
  return made.risk;
}

async function active(w, token) {
  log.debug('Entering active().');
  const said = await w.introspect(token);
  log.debug('Leaving active(). ' + said.active);
  return said.active === true;
}

async function gets(w, agent, what) {
  log.debug('Entering gets().');
  const r = await w.exchange(agent.client, await w.signIn());
  job.check(what, function () {
    assert.ok(worlds.issued(r), r.text.slice(0, 400));
  });
  log.debug('Leaving gets().');
  return r.json.access_token;
}

async function denied(w, agent, code, what) {
  log.debug('Entering denied(). ' + code);
  await kit.refusedAs(BASE, code, async function () {
    return w.exchange(agent.client, await w.signIn());
  }, function (r) {
    return !worlds.issued(r);
  });
  job.check(what, function () {});
  log.debug('Leaving denied().');
}

function claims(token) {
  log.debug('Entering claims().');
  log.debug('Leaving claims().');
  return JSON.parse(Buffer.from(token.split('.')[1], 'base64url')
    .toString('utf8'));
}

async function decides(w, agent) {
  log.debug('Entering decides().');
  const token = await gets(w, agent, '2. an agent nobody assessed has its ' +
    'token');
  const said = await kit.call('POST', BASE + '/admin-api/agent-risk/assess',
    { agent: agent.id, score: 10, level: 'LOW' });
  const still = await risk(agent.id);
  job.check('1. a level beside a score is refused, and nothing is recorded',
    function () {
      assert.strictEqual(said.status, HttpStatus.BAD_REQUEST, said.text);
      assert.strictEqual(still.unassessed, true);
    });
  const high = await assess(agent.id, 10);
  job.check('1. a score of 10 is HIGH, given by a named administrator',
    function () {
      assert.strictEqual(high.level, 'HIGH');
      assert.strictEqual(high.assessments[0].source, 'administrator');
      assert.ok(high.assessments[0].by, 'nobody gave it');
    });
  await denied(w, agent, DENIED, '2. HIGH denies the next exchange');
  const used = await active(w, token);
  const row = await kit.auditRows(BASE, 'per=50&q=' +
    encodeURIComponent('agent.risk.assessed'), function (all, text) {
    return text.indexOf(high.assessmentId) >= 0;
  });
  job.check('2. and the use of the token it holds', function () {
    assert.strictEqual(used, false);
  });
  job.check('5. the audit row names the assessment', function () {
    assert.ok(row.text.indexOf(high.assessmentId) >= 0,
              row.text.slice(0, 500));
  });
  await assess(agent.id, 1);
  const again = await active(w, token);
  job.check('2. LOW again, that token is good', function () {
    assert.strictEqual(again, true);
  });
  const medium = await assess(agent.id, 3);
  const next = await gets(w, agent, '2. MEDIUM is permitted as shipped');
  const session = await kit.session(BASE, claims(next).sessionId);
  job.check('5. and the session\'s record names the assessment', function () {
    assert.ok(JSON.stringify(session).indexOf('MEDIUM ' +
      medium.assessmentId) >= 0, 'not ' + medium.assessmentId + ' in ' +
      JSON.stringify(session.correlation.events));
  });
  await policy({ refuseRisk: 'MEDIUM,HIGH' });
  await denied(w, agent, DENIED, '2. and denied where the policy names it');
  await policy();
  log.debug('Leaving decides().');
}

async function permitsNothing(w, agent) {
  log.debug('Entering permitsNothing().');
  await assess(agent.id, 0);
  await policy({ deniedOperations: 'read' });
  const kept = await w.exchange(agent.client, await w.signIn());
  await policy({ refuseRisk: 'LOW' });
  await denied(w, agent, DENIED, '3. a score of 0 beside a Deny is a Deny');
  await policy();
  job.check('3. nor does it bring back an operation the policy denies',
    function () {
      const left = worlds.issued(kept)
        ? [].concat(claims(kept.json.access_token).operations || []) : [];
      assert.ok(left.indexOf('read') < 0, kept.text.slice(0, 300));
    });
  const alone = await w.agent('alone', true);
  await assess(alone.id, 0);
  const none = await w.exchange(alone.client, await w.signIn());
  job.check('3. and beside no delegation it is still a refusal', function () {
    assert.ok(!worlds.issued(none), none.text.slice(0, 300));
  });
  log.debug('Leaving permitsNothing().');
  return alone;
}

async function sessions(w, agent) {
  log.debug('Entering sessions().');
  await assess(agent.id, 1);
  const token = await gets(w, agent, '4. (a session to end)');
  const id = claims(token).sessionId;
  await assess(agent.id, 10);
  const kept = (await kit.session(BASE, id)).session;
  await assess(agent.id, 1);
  await policy({ endSessionRisk: 'HIGH' });
  await assess(agent.id, 10);
  const ended = (await kit.session(BASE, id)).session;
  await policy();
  await assess(agent.id, 1);
  const used = await active(w, token);
  job.check('4. as shipped HIGH ends no session', function () {
    assert.strictEqual(kept.live, true, JSON.stringify(kept));
  });
  job.check('4. where the policy says so it does', function () {
    assert.strictEqual(ended.live, false, JSON.stringify(ended));
    assert.strictEqual(ended.endReason, 'risk');
  });
  job.check('4. and its token stays refused once the risk is LOW again',
    function () {
      assert.strictEqual(used, false);
    });
  await gets(w, agent, '4. though the agent has a new one in a new session');
  log.debug('Leaving sessions().');
}

async function nobody(w) {
  log.debug('Entering nobody().');
  const one = await w.agent('fresh');
  const set = (value) => kit.admin(BASE, '/config/set',
    { key: SETTING, value: value });
  const own = (value) => kit.admin(BASE, '/agents/setUnassessedRisk',
    { id: one.id, risk: value });
  await set('refuse');
  try {
    await denied(w, one, UNASSESSED, '6. refuse refuses an agent nobody ' +
      'assessed');
    await set('HIGH');
    await denied(w, one, DENIED, '6. and HIGH is put to the policy');
    await own('LOW');
    await gets(w, one, '6. one agent\'s own takes its place');
  } finally {
    await kit.admin(BASE, '/config/reset', { key: SETTING });
  }
  await own('refuse');
  await denied(w, one, UNASSESSED, '6. and can be the stricter of the two');
  await assess(one.id, 1);
  await gets(w, one, '6. which ends once somebody assessed the agent');
  const wanted = ['agent.update ' + one.id,
    'admin.security.setting ' + SETTING];
  const saying = (all) => all.map((row) =>
    [row.action, row.target].join(' '));
  const said = saying((await kit.auditRows(BASE, 'per=200&q=' +
    encodeURIComponent('unassessedRisk'), (all) => wanted.every((want) =>
    saying(all).some((row) => row.indexOf(want) >= 0)))).rows);
  job.check('6. both changes are on the audit log', function () {
    wanted.forEach(
      (want) => assert.ok(said.some((row) => row.indexOf(want) >= 0),
                          want + ' is not in ' + said.join('; ')));
  });
  log.debug('Leaving nobody().');
  return one;
}

// A token of the machine client with these scopes and no others.
async function machine(scope) {
  log.debug('Entering machine(). ' + scope);
  const secret = process.env.STS_ADMIN_API_CLIENT_SECRET ||
    process.env.ADMIN_API_CLIENT_SECRET || '';
  assert.ok(secret, 'STS_ADMIN_API_CLIENT_SECRET is set');
  const minted = await kit.call('POST', ROOT + '/oauth2/token',
    new URLSearchParams({ grant_type: 'client_credentials',
      client_id: 'sts-api-client', client_secret: secret,
      scope: scope, resource: ROOT + '/admin-api' }));
  assert.ok(minted.json.access_token, minted.text.slice(0, 300));
  log.debug('Leaving machine().');
  return { Authorization: 'Bearer ' + minted.json.access_token };
}

function overLdaps(client, how, args) {
  log.debug('Entering overLdaps(). ' + how);
  log.debug('Leaving overLdaps().');
  return new Promise(function (resolve) {
    client[how].apply(client, args.concat(function (e) {
      resolve(e ? e.code || String(e.message) : 0);
    }));
  });
}

// One agent's own over the directory's socket, by a holder of Admin Write.
async function overTheSocket(agent) {
  log.debug('Entering overTheSocket().');
  const name = 'agr-writer-' + kit.stamp();
  const password = 'Agr-' + kit.stamp() + '-Writer-1';
  await registry.ensurePerson(BASE, name, password);
  await kit.admin(BASE, '/rbac/grant', { username: name, role: 'write' });
  const dn = await kit.personDn(BASE, name);
  const target = 'cn=' + agent.id + ',ou=agents,' +
    dn.split(',').slice(2).join(',');
  const host = new URL(ROOT).hostname;
  const client = ldapjs.createClient({ url: process.env.STS_LDAPS_URL ||
    'ldaps://' + host + ':' + (process.env.STS_LDAPS_PORT || 636),
  reconnect: false, timeout: 20000, connectTimeout: 15000,
  // Verified where the launcher has the run verify; `sts_ldaps.js` asserts it.
  tlsOptions: { servername: host, rejectUnauthorized:
    process.env.NODE_TLS_REJECT_UNAUTHORIZED !== '0' } });
  client.on('error', function (e) {
    // The operation in flight reports it.
    log.debug('The LDAP client emitted an error: ' + e.message);
  });
  const write = function (type, value) {
    log.debug('Entering write(). ' + type);
    log.debug('Leaving write().');
    return overLdaps(client, 'modify', [target, new ldapjs.Change({
      operation: 'replace', modification: new ldapjs.Attribute({
        type: type, values: [value] }) })]);
  };
  try {
    const bound = await overLdaps(client, 'bind', [dn, password]);
    assert.strictEqual(bound, 0, 'the bind over LDAPS: ' + bound);
    const plain = await write('description', 'a note');
    const risky = await write('stsAgentUnassessedRisk', 'LOW');
    job.check('11. over LDAPS Admin Write writes a note, and not what the ' +
      'agent counts as', function () {
      assert.deepStrictEqual([plain, risky], [0, NO_ACCESS]);
    });
  } finally {
    client.destroy();
  }
  log.debug('Leaving overTheSocket().');
}

async function whoSays(w) {
  log.debug('Entering whoSays().');
  const weak = await machine('admin:read admin:write');
  const strong = await machine('admin:read admin:security');
  const fresh = await w.agent('unscored');
  // Realms are the service's.
  const post = (path, body, who) => kit.call('POST',
    (/^\/realms/.test(path) ? ROOT : BASE) + '/admin-api' + path, body, who);
  const rows = [
    ['/config/set', { key: SETTING, value: 'HIGH' }],
    ['/config/reset', { key: SETTING }],
    ['/config/set-many', { [SETTING]: 'refuse' }],
    ['/config/reset-all', {}],
    ['/realms/set', { id: REALM, key: SETTING, value: 'refuse' }],
    ['/realms/unset', { id: REALM, key: SETTING }],
    ['/agents/setUnassessedRisk', { id: fresh.id, risk: 'HIGH' }]];
  for (const row of rows) {
    // For the two resets there is something to clear.
    if (/reset/.test(row[0])) {
      await kit.admin(BASE, '/config/set', { key: SETTING, value: 'HIGH' });
    }
    const no = await post(row[0], row[1], weak);
    const yes = row[0] === '/config/reset-all' ? null :
      await post(row[0], row[1], strong);
    job.check('11. ' + row[0] + ' needs admin:security', function () {
      assert.strictEqual(no.status, HttpStatus.FORBIDDEN,
                         no.text.slice(0, 300));
      assert.ok(!yes || yes.status === HttpStatus.OK,
                yes && yes.text.slice(0, 300));
    });
  }
  // Whether a person may delegate to an agent directly is a Security
  // Administrator's too (#3676), and what is stored is on the agent's view.
  const onwardNo = await post('/agents/setOnwardOnly',
    { id: fresh.id, onwardOnly: true }, weak);
  const onwardYes = await post('/agents/setOnwardOnly',
    { id: fresh.id, onwardOnly: true }, strong);
  const onwardOff = await post('/agents/setOnwardOnly',
    { id: fresh.id, onwardOnly: false }, strong);
  job.check('12. marking an agent onward only needs admin:security',
    function () {
      assert.strictEqual(onwardNo.status, HttpStatus.FORBIDDEN,
                         onwardNo.text.slice(0, 300));
      assert.strictEqual(onwardYes.status, HttpStatus.OK,
                         onwardYes.text.slice(0, 300));
      assert.strictEqual(onwardYes.json.agent.onwardOnly, true,
                         onwardYes.text.slice(0, 300));
      assert.strictEqual(onwardOff.status, HttpStatus.OK,
                         onwardOff.text.slice(0, 300));
      assert.strictEqual(onwardOff.json.agent.onwardOnly, false,
                         onwardOff.text.slice(0, 300));
    });
  const made = await post('/realms/create', { id: REALM + 'x',
    domain: REALM + 'x.example.net', overrides: { [SETTING]: 'LOW' } }, weak);
  job.check('11. and so does a new realm that sets it', function () {
    assert.strictEqual(made.status, HttpStatus.FORBIDDEN,
                       made.text.slice(0, 300));
  });
  const reader = await machine('admin:read');
  for (const act of ['assess', 'compromise', 'clearCompromise']) {
    const r = await post('/agent-risk/' + act,
      Object.assign({ agent: fresh.id }, act === 'assess' ? { score: 1 } : {}),
      reader);
    job.check('11. ' + act + ' needs admin:write', function () {
      assert.strictEqual(r.status, HttpStatus.FORBIDDEN,
                         r.text.slice(0, 300));
    });
  }
  await overTheSocket(fresh);

  // Admin Write's own policy does not take the refusal away.
  await kit.admin(BASE, '/agents/setUnassessedRisk',
    { id: fresh.id, risk: 'refuse' });
  const eased = await kit.call('POST', BASE +
    '/admin-api/xacml/create-from-template', { template: POLICY,
    name: POLICY, p_refuseRisk: 'none' }, weak);
  assert.strictEqual(eased.status, HttpStatus.OK, eased.text.slice(0, 300));
  await denied(w, fresh, UNASSESSED, '11. a policy of Admin Write\'s that ' +
    'refuses no risk does not lift refuse');
  await policy();
  log.debug('Leaving whoSays().');
  return fresh;
}

async function compromised(w, agent) {
  log.debug('Entering compromised().');
  const token = await gets(w, agent, '7. (a token to refuse)');
  await kit.admin(BASE, '/agent-risk/compromise', { agent: agent.id,
    reason: 'a test' });
  await assess(agent.id, 0);
  const listed = await kit.call('GET', BASE + '/admin-api/agents?agent=' +
    agent.id);
  job.check('7. marking an agent suspends it', function () {
    assert.strictEqual(listed.json.agent.lifecycle, 'suspended',
                       listed.text.slice(0, 300));
  });
  // Active again, so that only the mark can refuse it.
  await kit.admin(BASE, '/agents/resume', { id: agent.id });
  const asked = await w.exchange(agent.client, await w.signIn());
  const used = await active(w, token);
  const shown = await risk(agent.id);
  job.check('7. a compromised agent is refused at a score of 0', function () {
    assert.ok(!worlds.issued(asked), asked.text.slice(0, 300));
    assert.strictEqual(used, false);
    assert.strictEqual(shown.compromised, true);
  });
  const byWriter = await kit.call('POST', BASE +
    '/admin-api/agent-risk/clearCompromise', { agent: agent.id },
  await machine('admin:read admin:write'));
  const still = await risk(agent.id);
  const list = await kit.call('GET', BASE + '/admin-api/agent-risk');
  job.check('7. admin:write does not take the mark off', function () {
    assert.strictEqual(byWriter.status, HttpStatus.FORBIDDEN,
                       byWriter.text.slice(0, 300));
    assert.strictEqual(still.compromised, true);
  });
  job.check('7. the list of the marked agents has it', function () {
    assert.ok(list.json.compromised.some((one) => one.agentId === agent.id),
              list.text.slice(0, 300));
  });
  const cleared = await kit.call('POST', BASE +
    '/admin-api/agent-risk/clearCompromise', { agent: agent.id },
  await machine('admin:read admin:security'));
  job.check('7. admin:security does, without admin:write', function () {
    assert.strictEqual(cleared.status, HttpStatus.OK,
                       cleared.text.slice(0, 300));
  });
  const after = await risk(agent.id);
  job.check('7. admin:security does', function () {
    assert.strictEqual(after.compromised, false);
  });
  log.debug('Leaving compromised().');
}

async function many(agent) {
  log.debug('Entering many().');
  for (let i = 0; i < MANY; i += 1) {
    await assess(agent.id, 1);
  }
  const high = await assess(agent.id, 10);
  const low = await assess(agent.id, 1);
  job.check('8. after ' + MANY + ' assessments the risk still moves',
    function () {
      assert.strictEqual(high.level, 'HIGH');
      assert.strictEqual(low.level, 'LOW');
      assert.ok(low.assessments.length <= 256, low.assessments.length);
    });
  log.debug('Leaving many().');
}

async function refusals(w) {
  log.debug('Entering refusals().');
  const one = await w.agent('guessed');
  // Development checks no client's secret, and RFC 9700 mode does.
  await kit.admin(BASE, '/config/set', { key: 'oauth2.rfc9700',
                                         value: 'true' });
  for (let i = 0; i < 12; i += 1) {
    const r = await w.token(one.client, { grant_type: 'client_credentials',
      client_secret: 'not-' + kit.stamp() });
    assert.strictEqual(r.status, HttpStatus.UNAUTHORIZED,
                       r.text.slice(0, 300));
  }
  await kit.admin(BASE, '/config/reset', { key: 'oauth2.rfc9700' });
  let now = await risk(one.id);
  for (let i = 0; i < 40 && now.unassessed; i += 1) {
    await new Promise(function (resolve) {
      setTimeout(resolve, 250);
    });
    now = await risk(one.id);
  }
  job.check('9. refused credentials are scored by this service', function () {
    assert.strictEqual(now.level, 'MEDIUM', JSON.stringify(now));
    assert.strictEqual(now.assessments[0].source, 'service');
    assert.deepStrictEqual(now.assessments[0].signals, ['account-failures']);
  });
  await gets(w, one, '9. and do not stop the agent whose client was named');
  log.debug('Leaving refusals().');
  return one;
}

async function refused(agent) {
  log.debug('Entering refused().');
  const post = (act, body) => kit.call('POST', BASE +
    '/admin-api/agent-risk/' + act, body);
  const cases = [
    ['assess', { agent: 'nobody', score: 1 }, HttpStatus.NOT_FOUND],
    ['assess', { agent: agent.id }, HttpStatus.BAD_REQUEST],
    ['assess', { agent: agent.id, score: -1 }, HttpStatus.BAD_REQUEST],
    ['compromise', { agent: 'nobody' }, HttpStatus.NOT_FOUND],
    ['clearCompromise', { agent: agent.id }, HttpStatus.BAD_REQUEST]];
  for (const row of cases) {
    const r = await post(row[0], row[1]);
    job.check('10. ' + row[0] + ' of ' + Object.keys(row[1]).join(', ') +
      ' is refused with ' + row[2], function () {
      assert.strictEqual(r.status, row[2], r.text.slice(0, 300));
      assert.ok(r.json.errors.length === 1 && r.text.indexOf('STS-') < 0,
                r.text.slice(0, 300));
    });
  }
  log.debug('Leaving refused().');
}

async function test() {
  log.debug('Entering test().');
  await kit.admin(ROOT, '/realms/create', { id: REALM,
    domain: REALM + '.example.net', name: 'agent risk (#3028)',
    // The two lines a score is read by. The suite's stack moves them.
    overrides: { 'mail.transport': 'off',
      'risk.mediumScorePercent': 300, 'risk.highScorePercent': 1000 } });
  const w = await worlds.world(BASE);
  const agent = await w.agent('one');
  const made = [agent];
  await decides(w, agent);
  made.push(await permitsNothing(w, agent));
  await sessions(w, agent);
  made.push(await nobody(w));
  made.push(await whoSays(w));
  await compromised(w, agent);
  await many(agent);
  made.push(await refusals(w));
  await refused(agent);
  for (const one of made) {
    await kit.admin(BASE, '/agents/terminate', { id: one.id });
  }
  assert.ok(job.checks >= 52, 'only ' + job.checks + ' checks ran');
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving test().');
}

test().catch(function (e) {
  log.error('Test failed: ' + ((e && e.stack) || e));
  process.exitCode = 1;
});
