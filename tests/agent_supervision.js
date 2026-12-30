// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_supervision.js
//
// ===========================================================================
// THE AGENT SUPERVISOR (#3271), over the real directory, agent register,
// holds, delegations, access-control policy, audit log and portal
// operations, in a realm of its own.
//
// 1. A group of the usual name gives nobody the role until the realm names
//    it. Then its members hold it, a person of another realm does not, and
//    the portal offers the page to them alone.
// 2. They suspend, resume, quarantine, release and review an agent, and
//    suspend and resume a delegation, and place and lift a hold. Each act
//    names them in the audit log.
// 3. What is theirs: they stop it, and lift nothing on it.
// 4. A delegation its delegator paused is not theirs to resume.
// 5. Two at once: one act is done, and the other is told who was first.
// 6. What waits is counted and read from the index, a page at a time.
// 7. They are told in the administrators' place. With none, none enabled,
//    or no answer, the administrators are.
// ===========================================================================

delete process.env.CONFIG_FILE;

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const nodeCrypto = require('crypto');
const ldap = require('../ldap/ldap_server');
const rbac = require('../admin-ui/admin_rbac');
const accountState = require('../common/account_state');
const agents = require('../common/agents');
const applications = require('../common/applications');
const audit = require('../common/audit');
const delegations = require('../common/agent_delegations');
const hosts = require('../common/agent_hosts');
const HttpStatus = require('../common/http_status');
const i18n = require('../common/i18n');
const notices = require('../common/agent_notices');
const Offers = require('../portal/portal_offers');
const portal = require('../portal/portal_agent_supervision');
const realms = require('../common/realms');
const supervisors = require('../common/agent_supervisors');
const messages = require('../common/web_messages');
const Pages = require('../portal/web_agent_supervision');
const AccountApiSpec = require('../account-api/account_api_spec');
const { ResponseModels } = require('../common/response_models');

const log = require('bunyan').createLogger({ name: 'agent_supervision',
  level: process.env.LOG_LEVEL || 'info' });

const STAMP = nodeCrypto.randomBytes(4).toString('hex');
const REALM = 'sup' + STAMP;
const GROUP = 'agent-supervisors';
const SETTING = 'roles.agentSupervisorGroup';
const ADMIN = { name: 'the-admin', kind: 'person', administrator: true };
const FUTURE = '2099-01-01T00:00:00Z';
const AUDIENCE = 'https://records.example';
const MOVED = 'STS-AGENT-0882';

function personOf(name) {
  log.debug('Entering personOf(). ' + name);
  const made = ldap.createUser(name, { invent: false, attributes: {
    cn: name, givenName: 'Super', sn: 'Visor',
    mail: name + '@example.test' } });
  log.debug('Leaving personOf().');
  assert.ok(made && made.dn, JSON.stringify(made));
  return made.dn;
}

function operations() {
  log.debug('Entering operations().');
  log.debug('Leaving operations().');
  return portal.accountOperations({ BASE: '/account-api',
                                    PORTAL: '/portal' });
}

const models = new ResponseModels({
  log: { debug: function () {}, error: function () {} },
  mark: function () {}
});
const published = models.installed(function () {
  return AccountApiSpec.document({});
});

// Why the service would not send this answer, or ''.
function unsent(row, status, body) {
  log.debug('Entering unsent(). ' + row.operationId);
  const problem = models.problemOf(published,
    { method: row.method, baseUrl: '', path: row.path },
    { statusCode: status, get: function () {
      return 'application/json';
    } }, JSON.stringify(body));
  log.debug('Leaving unsent().');
  return problem ? row.operationId + ' ' + status + ' ' +
    JSON.stringify(problem) : '';
}

// One operation as the account API calls it: { status, code, body }. Its
// answer is held to the published model, as the service holds it.
async function call(operationId, who, input) {
  log.debug('Entering call(). ' + operationId + ' as ' + who);
  const out = { status: 0, code: '', body: null };
  const ctx = { BASE: '/account-api', PORTAL: '/portal',
    translatorFor: function () {
      return i18n.translator(['en']);
    },
    json: function (res, status, body) {
      out.status = status;
      out.body = body;
    },
    refuse: function (res, status, code, errors, extra) {
      out.status = status;
      out.code = code;
      out.body = Object.assign({ ok: false, errors: errors }, extra || {});
    } };
  const row = portal.accountOperations(ctx).find(function (one) {
    return one.operationId === operationId;
  });
  await row.handler({}, {}, { username: who }, input);
  assert.strictEqual(unsent(row, out.status, out.body), '');
  log.debug('Leaving call(). ' + out.status + ' ' + out.code);
  return out;
}

function act(who, body) {
  log.debug('Entering act().');
  log.debug('Leaving act().');
  return call('superviseAgent', who, { body: body });
}

async function one(who, agent) {
  log.debug('Entering one().');
  const got = await call('getSupervisedAgent', who, { query: { id: agent } });
  log.debug('Leaving one().');
  assert.strictEqual(got.status, HttpStatus.OK, JSON.stringify(got));
  return got.body;
}

async function onAgent(who, agent, what, extra) {
  log.debug('Entering onAgent(). ' + what);
  const view = await one(who, agent);
  log.debug('Leaving onAgent().');
  return act(who, Object.assign({ on: 'agent', act: what, id: agent,
    seen: view.agent.seen }, extra || {}));
}

function agentOf(owner, sponsor, extra) {
  log.debug('Entering agentOf().');
  const made = agents.act('create', Object.assign({ owner: owner,
    sponsor: sponsor, purpose: 'supervised ' + STAMP }, extra || {}), ADMIN);
  assert.ok(made.ok, JSON.stringify(made));
  const started = agents.act('activate', { id: made.agent.id }, ADMIN);
  assert.ok(started.ok, JSON.stringify(started));
  log.debug('Leaving agentOf().');
  return made.agent.id;
}

function stateOf(agent) {
  log.debug('Entering stateOf().');
  log.debug('Leaving stateOf().');
  return agents.one(agent).lifecycle;
}

function lastAct() {
  log.debug('Entering lastAct().');
  log.debug('Leaving lastAct().');
  return audit.list().find(function (row) {
    return row.action === 'agent.supervision';
  }) || {};
}

function refused(t, answer, code, what) {
  log.debug('Entering refused(). ' + code);
  t.check(answer.status >= HttpStatus.BAD_REQUEST && answer.code === code &&
    JSON.stringify(answer.body).indexOf('STS-') < 0, what,
  JSON.stringify(answer));
  log.debug('Leaving refused().');
}

async function theRole(t, cast) {
  log.debug('Entering theRole().');
  t.log.info('=== 1. who holds the role ===');
  const made = ldap.createGroup(GROUP, { members: [cast.sue, cast.sam] });
  t.check(made && made.ok !== false, 'fixture: the group',
          JSON.stringify(made));
  refused(t, await call('getAgentSupervision', 'sue', {}), 'STS-AGENT-0886',
    '1. a group of that name gives nobody the role until it is named');
  t.check(supervisors.list(10).names.length === 0 &&
    (await Offers.forPerson('sue')).pages.agentSupervision === false,
  '1. nor is the page offered');
  realms.setOverride(REALM, SETTING, GROUP);
  const seen = await call('getAgentSupervision', 'sue', {});
  t.check(seen.status === HttpStatus.OK && seen.body.kind === 'supervision',
    '1. a member of the group the realm names reads the page',
    JSON.stringify(seen));
  const offered = [await Offers.forPerson('sue'),
                   await Offers.forPerson('own')];
  t.check(typeof offered[0].waiting.agentSupervision === 'number' &&
    offered[1].waiting.agentSupervision === undefined,
  '1. a supervisor is told how much waits, and nobody else is',
  JSON.stringify(offered.map((one) => one.waiting)));
  t.check((await Offers.forPerson('sue')).pages.agentSupervision === true &&
    (await Offers.forPerson('own')).pages.agentSupervision === false,
  '1. and is offered it, and an agent\'s owner is not');
  refused(t, await call('getAgentSupervision', 'own', {}), 'STS-AGENT-0886',
    '1. an agent\'s owner is refused it');
  refused(t, await onAgentAs('own', cast.agent, 'suspend'),
    'STS-AGENT-0886', '1. and does nothing through it');
  log.debug('Leaving theRole().');
}

// An act by somebody who cannot read the page, with the true mark.
async function onAgentAs(who, agent, what) {
  log.debug('Entering onAgentAs().');
  const view = await one('sue', agent);
  log.debug('Leaving onAgentAs().');
  return act(who, { on: 'agent', act: what, id: agent,
                    seen: view.agent.seen });
}

async function theActs(t, cast) {
  log.debug('Entering theActs().');
  t.log.info('=== 2. what a supervisor does ===');
  for (const [what, after] of [['suspend', 'suspended'],
    ['resume', 'active'], ['quarantine', 'quarantined'],
    ['releaseQuarantine', 'suspended'], ['resume', 'active']]) {
    const done = await onAgent('sue', cast.agent, what,
                               { reason: 'why ' + what });
    const row = lastAct();
    t.check(done.status === HttpStatus.OK && done.body.ok === true &&
      stateOf(cast.agent) === after && row.actor === 'sue' &&
      row.target === cast.agent && row.protocol === 'User portal' &&
      row.detail.act === what && row.detail.reason === 'why ' + what,
    '2. ' + what + ': the agent is ' + after + ', and the audit log names ' +
      'the supervisor', JSON.stringify([done, row]));
  }
  // An agent that is resumed resumes no delegation.
  const first = (await one('sue', cast.agent)).delegations[0];
  const again = await act('sue', { on: 'delegation', act: 'resume',
    id: first.id, seen: first.seen });
  t.check(first.status === 'suspended' && !first.maySuspend &&
    again.status === HttpStatus.OK, '2. its delegation is resumed by itself',
  JSON.stringify([first, again]));
  const view = await one('sue', cast.agent);
  t.check(view.may.suspend && view.may.quarantine && view.may.review &&
    !view.may.resume && !view.may.releaseQuarantine && view.own === false &&
    view.delegations.length === 1 && view.delegations[0].maySuspend,
  '2. the page offers what the policy would let them do now',
  JSON.stringify(view));
  const line = view.delegations[0];
  const off = await act('sue', { on: 'delegation', act: 'suspend',
    id: line.id, seen: line.seen });
  const between = (await one('sue', cast.agent)).delegations[0];
  refused(t, await act('sam', { on: 'delegation', act: 'resume',
    id: line.id, seen: line.seen }), MOVED,
  '2. a page drawn before a delegation was suspended is told so');
  const on = await act('sam', { on: 'delegation', act: 'resume',
    id: line.id, seen: between.seen });
  t.check(off.status === HttpStatus.OK && between.status === 'suspended' &&
    between.mayResume && on.status === HttpStatus.OK &&
    delegations.read(line.id).relationship.status === 'active',
  '2. a delegation is suspended by one and resumed by another',
  JSON.stringify([off, between, on]));
  const some = await onAgent('sue', cast.agent, 'review',
                             { answer: 'confirm' });
  refused(t, some, 'STS-AGENT-0722',
    '2. a review that leaves a delegation out is refused');
  const whole = await onAgent('sue', cast.agent, 'review',
    { answer: 'confirm', delegations: 'confirm:' + line.id });
  t.check(whole.status === HttpStatus.OK &&
    agents.list({ agent: cast.agent }).agent.review.last.by === 'sue',
  '2. a whole review is recorded as theirs', JSON.stringify(whole));
  const placed = await act('sue', { on: 'hold', act: 'place',
    person: 'own', host: cast.host, reason: 'odd' });
  const held = await call('getAgentSupervision', 'sam',
                          { query: { show: 'held' } });
  const row = held.body.rows[0] || {};
  t.check(placed.status === HttpStatus.OK && row.state === 'held' &&
    row.name === 'own' && row.by === 'sue' && row.reason === 'odd' &&
    row.hostName === 'Gateway' && row.mayRestore === true,
  '2. a hold is placed, and another supervisor sees who placed it',
  JSON.stringify([placed, held]));
  cast.hold = row.id;
  refused(t, await act('sue', { on: 'agent', act: 'terminate',
    id: cast.agent }), 'STS-AGENT-0883', '2. no other act is a supervisor\'s');
  log.debug('Leaving theActs().');
}

async function theirOwn(t, cast) {
  log.debug('Entering theirOwn().');
  t.log.info('=== 3. what is their own ===');
  for (const [name, agent] of [['owns', cast.owned],
    ['sponsors', cast.sponsored]]) {
    const view = await one('sue', agent);
    t.check(view.own === true && view.may.suspend === true &&
      view.may.review === false, '3. an agent the supervisor ' + name +
      ' is shown as theirs', JSON.stringify(view.may));
    await onAgent('sam', agent, 'quarantine');
    refused(t, await onAgent('sue', agent, 'releaseQuarantine'),
      'STS-AGENT-0880', '3. they do not release it from quarantine');
    const other = await onAgent('sam', agent, 'releaseQuarantine');
    t.check(other.status === HttpStatus.OK, '3. another supervisor does',
      JSON.stringify(other));
    refused(t, await onAgent('sue', agent, 'review', { answer: 'confirm' }),
      'STS-AGENT-0880', '3. nor do they review it');
  }
  await act('sam', { on: 'hold', act: 'place', person: 'sue',
                     host: cast.host });
  const rows = (await call('getAgentSupervision', 'sue',
    { query: { show: 'held' } })).body.rows;
  const own = rows.find(function (row) {
    return row.name === 'sue';
  });
  t.check(own && own.mayRestore === false,
    '3. the hold on themselves has no button', JSON.stringify(rows));
  refused(t, await act('sue', { on: 'hold', act: 'restore', id: own.id }),
    'STS-AGENT-0880', '3. and they do not lift it');
  t.check((await act('sam', { on: 'hold', act: 'restore', id: own.id }))
    .status === HttpStatus.OK, '3. another supervisor does');
  log.debug('Leaving theirOwn().');
}

// The page's words, as the browser reads them.
function english() {
  log.debug('Entering english().');
  const flat = {};
  ['portalAgents', 'reasons'].forEach(function (name) {
    const words = JSON.parse(fs.readFileSync(path.join(__dirname, '..',
      'common', 'locales', name, 'en.json'), 'utf8'));
    Object.keys(words).forEach(function (key) {
      flat[name + '.' + key] = words[key];
    });
  });
  log.debug('Leaving english().');
  return messages.WebTranslator.fromData({ locale: 'en',
                                           catalogs: { en: flat } });
}

// An agent with more delegations than the page draws says so, with the number.
async function tooMany(t, cast) {
  log.debug('Entering tooMany().');
  t.log.info('=== 5a. more delegations than the page shows ===');
  const T = english();
  const drawn = function (view) {
    return Pages.one(view, { t: T });
  };
  const line = function (n) {
    // One delegator gives an agent one delegation.
    const made = agents.delegate({ delegator: personOf('many' + n),
      delegate: 'urn:uuid:' + cast.many, sponsor: cast.own, scopes: [],
      audiences: [AUDIENCE], resources: [AUDIENCE],
      operations: ['records.read'], expiresAt: FUTURE });
    return made.ok === true;
  };
  // A form is sent to the operation that mirrors its address.
  await act('sue', { on: 'hold', act: 'place', person: 'own',
                     host: cast.host });
  const listed = Pages.list((await call('getAgentSupervision', 'sam',
    { query: { show: 'held' } })).body, { t: T });
  const mirrors = operations().filter(function (row) {
    return row.method === 'POST';
  }).map(function (row) {
    return row.mirrors;
  });
  [['the list', listed], ['an agent\'s page',
    drawn(await one('sue', cast.agent))]].forEach(function (page) {
    const posts = (page[1].match(/<form method="post" action="[^"]*"/g) || [])
      .map(function (form) {
        return 'POST ' + form.split('"')[3];
      });
    t.check(posts.length > 0 && posts.every(function (at) {
      return mirrors.indexOf(at) >= 0;
    }), '5a. every form of ' + page[0] + ' has its operation',
    JSON.stringify([posts, mirrors]));
  });
  cast.many = agentOf('own', 'own');
  let made = 0;
  while (made < 200 && line(made)) {
    made += 1;
  }
  const full = await one('sue', cast.many);
  t.check(made === 200 && full.delegationsTotal === 200 &&
    drawn(full).indexOf('id="not-reviewed"') < 0 &&
    drawn(full).indexOf('value="review"') >= 0,
  '5a. with 200 it is reviewed on the page', made + ' ' +
    full.delegationsTotal);
  line(made);
  const over = await one('sue', cast.many);
  const html = drawn(over);
  t.check(over.delegationsTotal === 201 && over.delegations.length === 200 &&
    /id="not-reviewed"><strong>Not reviewed here: .*201 .*200\./.test(html) &&
    html.indexOf('value="review"') < 0,
  '5a. with 201 the page says it is not reviewed, and how many there are',
  over.delegationsTotal + ' ' + over.delegations.length);
  over.may.review = false;
  t.check(drawn(over).indexOf('id="not-reviewed"') >= 0,
    '5a. to somebody who may not review it as well');
  refused(t, await onAgent('sue', cast.many, 'review', { answer: 'confirm',
    delegations: over.delegations.map(function (row) {
      return 'confirm:' + row.id;
    }) }), 'STS-AGENT-0722', '5a. and a review of the 200 is refused');
  log.debug('Leaving tooMany().');
}

// An OAuth client, and an agent host it runs at.
function clientAt(t, cast, name) {
  log.debug('Entering clientAt().');
  const client = name + '-' + STAMP;
  const app = applications.createApplication({ identifier: client,
    protocols: ['oauth2'], fields: { oauthClientId: [client] } });
  const host = hosts.create(ADMIN, { displayName: 'Host of ' + name,
    owners: [cast.own], clientId: client });
  t.check(app.ok && host.ok, 'fixture: the client ' + name + ' and its host',
    JSON.stringify([app, host]).slice(0, 400));
  log.debug('Leaving clientAt().');
  return { client: client, host: host.host.id };
}

// A resume of the agent activates no credential and resumes no delegation,
// so its page may not say "Active" and nothing else.
async function stillStopped(t, cast) {
  log.debug('Entering stillStopped().');
  t.log.info('=== 5b. what a resume of the agent leaves suspended ===');
  const T = english();
  const agent = agentOf('own', 'own');
  const live = clientAt(t, cast, 'live');
  const gone = clientAt(t, cast, 'gone');
  const bind = function (client) {
    const made = agents.act('issueCredential', { id: agent,
      kind: 'oauth-client', ref: client }, ADMIN);
    assert.ok(made.ok, JSON.stringify(made));
    return agents.credentialViews(agents.one(agent)).find(function (one) {
      return one.ref === client;
    }).id;
  };
  const kept = bind(live.client);
  const revoked = agents.act('revokeCredential', { id: agent,
    credential: bind(gone.client) }, ADMIN);
  // What the agent itself passed on is suspended with it, too.
  const next = agentOf('own', 'own', { displayName: 'Next in line' });
  const line = agents.delegate({ delegator: cast.own,
    delegate: 'urn:uuid:' + agent, sponsor: cast.own, scopes: [],
    audiences: [AUDIENCE], resources: [AUDIENCE],
    operations: ['records.read'], expiresAt: FUTURE, depth: 2,
    delegates: ['urn:uuid:' + next] });
  const passed = delegations.grant({ delegator: 'urn:uuid:' + agent,
    delegate: 'urn:uuid:' + next, sponsor: cast.own, scopes: [],
    heldScopes: [], parent: line.relationship.id,
    audiences: [AUDIENCE], resources: [AUDIENCE],
    operations: ['records.read'], expiresAt: FUTURE });
  t.check(revoked.ok && line.ok && passed.ok, 'fixture: a credential that ' +
    'is revoked, a delegation, and one the agent passed on',
  JSON.stringify([revoked, line, passed]).slice(0, 600));
  const listed = async function () {
    const view = (await call('getAgentSupervision', 'sue',
      { query: { find: agent } })).body;
    return Pages.list(view, { t: T });
  };
  const hostIds = function (view) {
    return view.hosts.map(function (one) {
      return one.id;
    });
  };
  const whole = await one('sue', agent);
  t.check(whole.agent.stillSuspended.credentials.length === 0 &&
    whole.agent.stillSuspended.delegations === 0 &&
    Pages.one(whole, { t: T }).indexOf('still-suspended') < 0 &&
    (await listed()).indexOf('still-suspended') < 0,
  '5b. nothing is said where nothing is suspended',
  JSON.stringify(whole.agent));

  await onAgent('sue', agent, 'suspend');
  const off = await one('sue', agent);
  t.check(off.agent.state === 'suspended' &&
    off.agent.stillSuspended.credentials.length === 0 &&
    Pages.one(off, { t: T }).indexOf('still-suspended') < 0,
  '5b. nor where the agent itself is', JSON.stringify(off.agent));
  t.equal(hostIds(off).join(' '), live.host,
    '5b. its page has the host of a suspended credential, and not of a ' +
    'revoked one');
  t.check(off.hosts[0].mayPlace === true && Pages.one(off, { t: T })
    .indexOf('name="host" value="' + live.host + '"') >= 0,
  '5b. and the form for a hold there', JSON.stringify(off.hosts));

  await onAgent('sue', agent, 'resume');
  const on = await one('sue', agent);
  const still = on.agent.stillSuspended;
  const html = Pages.one(on, { t: T });
  t.check(on.agent.state === 'active' && still.credentials.length === 1 &&
    still.credentials[0].ref === live.client &&
    still.credentials[0].by === 'sue' && still.delegations === 1 &&
    on.delegations[0].resumedBy === 'you' &&
    JSON.stringify(still.passedOn) ===
      JSON.stringify([{ id: next, name: 'Next in line' }]),
  '5b. after a resume the answer names what is still suspended',
  JSON.stringify(on));
  t.check(html.indexOf('id="still-suspended"') >= 0 &&
    html.indexOf('<code>' + live.client + '</code>') >= 0 &&
    /an administrator, or the owner or an operator/.test(html) &&
    /class="still-suspended"/.test(await listed()),
  '5b. and the page and the list say so, and who can bring it back', html);

  const back = agents.act('activateCredential', { id: agent,
    credential: kept }, ADMIN);
  const half = (await one('sue', agent)).agent.stillSuspended;
  t.check(back.ok && half.credentials.length === 0 && half.delegations === 1,
    '5b. an activated credential is no longer named',
    JSON.stringify([back, half]).slice(0, 600));
  const row = (await one('sue', agent)).delegations[0];
  await act('sue', { on: 'delegation', act: 'resume', id: row.id,
                     seen: row.seen });
  const onward = (await one('sue', next)).delegations[0];
  await act('sue', { on: 'delegation', act: 'resume', id: onward.id,
                     seen: onward.seen });
  const done = await one('sue', agent);
  t.check(done.agent.stillSuspended.delegations === 0 &&
    done.agent.stillSuspended.passedOn.length === 0 &&
    Pages.one(done, { t: T }).indexOf('still-suspended') < 0,
  '5b. and with both delegations resumed the page says active alone',
  JSON.stringify(done.agent));
  log.debug('Leaving stillStopped().');
}

async function paused(t, cast) {
  log.debug('Entering paused().');
  t.log.info('=== 4. what its delegator paused ===');
  const line = (await one('sue', cast.agent)).delegations[0];
  delegations.suspend(line.id, { actor: 'own', through: 'portal' });
  const now = (await one('sue', cast.agent)).delegations[0];
  t.check(now.status === 'suspended' && now.mayResume === false &&
    now.resumedBy === 'delegator',
  '4. it has no button, and the page says who resumes it', JSON.stringify(now));
  const tried = await act('sue', { on: 'delegation', act: 'resume',
                                   id: now.id, seen: now.seen });
  t.check(tried.status === HttpStatus.FORBIDDEN &&
    delegations.read(line.id).relationship.status === 'suspended',
  '4. and is not resumed', JSON.stringify(tried));
  log.debug('Leaving paused().');
}

async function atOnce(t, cast) {
  log.debug('Entering atOnce().');
  t.log.info('=== 5. two at once ===');
  const seen = (await one('sue', cast.agent)).agent.seen;
  const body = { on: 'agent', act: 'quarantine', id: cast.agent, seen: seen };
  const two = await Promise.all([act('sue', body), act('sam', body)]);
  const won = two[0].status === HttpStatus.OK ? 0 : 1;
  const lost = two[1 - won];
  t.check(two[won].status === HttpStatus.OK &&
    lost.status === HttpStatus.CONFLICT && lost.code === MOVED &&
    lost.body.changed.by === ['sue', 'sam'][won] &&
    lost.body.changed.state === 'quarantined' && !!lost.body.changed.at,
  '5. one act is done, and the other says who was first',
  JSON.stringify(two));
  const freed = await onAgent('sam', cast.agent, 'releaseQuarantine');
  refused(t, await act('sue', Object.assign({}, body, { act: 'resume' })),
    MOVED, '5. a page drawn before is told so, whatever it asks');
  t.check(freed.status === HttpStatus.OK &&
    stateOf(cast.agent) === 'suspended', '5. and changed nothing');
  const lifts = await Promise.all(['sue', 'sam'].map(function (who) {
    return act(who, { on: 'hold', act: 'restore', id: cast.hold });
  }));
  const codes = lifts.map(function (one) {
    return one.status + one.code;
  }).sort();
  t.check(codes[0] === '200' && codes[1] === '409' + MOVED,
    '5. one hold is lifted once', JSON.stringify(lifts));
  log.debug('Leaving atOnce().');
}

async function waiting(t, cast) {
  log.debug('Entering waiting().');
  t.log.info('=== 6. what waits ===');
  const counts = async function () {
    const view = (await call('getAgentSupervision', 'sue', {})).body;
    return view.waiting.reduce(function (out, row) {
      out[row.show] = row.count;
      return out;
    }, {});
  };
  const before = await counts();
  const made = [];
  for (let i = 0; i < 21; i += 1) {
    made.push(agentOf('own', 'own'));
    agents.act('quarantine', { id: made[i] }, ADMIN);
  }
  const after = await counts();
  t.check(after.quarantined === before.quarantined + 21 &&
    after.suspended === before.suspended, '6. each kind is counted',
  JSON.stringify([before, after]));
  const pages = [];
  for (const page of ['1', '2']) {
    pages.push((await call('getAgentSupervision', 'sue',
      { query: { show: 'quarantined', page: page } })).body);
  }
  const ids = pages[0].rows.concat(pages[1].rows).map(function (row) {
    return row.id;
  });
  t.check(pages[0].rows.length === 20 && pages[0].paging.pages === 2 &&
    new Set(ids).size === after.quarantined &&
    ids.length === after.quarantined && made.every(function (id) {
    return ids.indexOf(id) >= 0;
  }), '6. twenty to a page, and each agent on one page',
  JSON.stringify([ids.length, pages[1].paging]));
  agents.act('releaseQuarantine', { id: made[0] }, ADMIN);
  const last = await counts();
  t.check(last.quarantined === after.quarantined - 1 &&
    last.suspended === after.suspended + 1,
  '6. an agent that is released leaves the one list for the other',
  JSON.stringify(last));
  const found = (await call('getAgentSupervision', 'sue',
    { query: { find: 'sue' } })).body;
  t.check(found.show === 'found' && found.rows.some(function (row) {
    return row.id === cast.owned;
  }) && !found.rows.some(function (row) {
    return row.id === cast.agent;
  }), '6. a person\'s agents are found by the person',
  JSON.stringify(found.rows));
  log.debug('Leaving waiting().');
}

function told(ref, extra) {
  log.debug('Entering told(). ' + ref);
  notices.announce(Object.assign({ person: 'own', kind: 'agent-state',
    ref: ref, actor: 'root', values: { agent: 'A', state: 'suspended',
      reason: 'odd' } }, extra || {}));
  const out = ['own', 'sue', 'sam', 'adm'].filter(function (name) {
    return notices.list(name).some(function (row) {
      return row.ref === ref;
    });
  }).join(' ');
  log.debug('Leaving told(). ' + out);
  return out;
}

function theNotices(t) {
  log.debug('Entering theNotices().');
  t.log.info('=== 7. who is told ===');
  const granted = rbac.grant('adm', 'write', { via: 'agent_supervision.js',
                                               realm: REALM });
  t.check(granted.ok === true, 'fixture: an administrator',
          JSON.stringify(granted));
  const console = rbac.rolesOf('sue', REALM);
  t.check(console.groups.length === 0 && console.roles.length === 0,
    '7. a supervisor holds no console role', JSON.stringify(console));
  t.equal(told('n-1'), 'own sue sam',
    '7. the supervisors are told, and the administrator is not');
  t.equal(told('n-2', { kind: 'sponsor-missing', values: { agent: 'A' } }),
    'own adm', '7. what only an administrator can settle is told to them');
  accountState.setDisabled('sam', true);
  t.equal(told('n-7'), 'own sue', '7. one who is disabled is not');
  accountState.setDisabled('sam', false);
  realms.setOverride(REALM, SETTING, 'nobody-' + STAMP);
  t.equal(told('n-3'), 'own adm',
    '7. with no supervisor the administrator is told');
  realms.setOverride(REALM, SETTING, '');
  t.equal(told('n-4'), 'own adm', '7. and where the realm names no group');
  realms.setOverride(REALM, SETTING, GROUP);
  const read = ldap.readGroupEntry;
  ldap.readGroupEntry = function () {
    throw new Error('the directory is down');
  };
  let blind = '';
  try {
    blind = told('n-5');
  } finally {
    ldap.readGroupEntry = read;
  }
  t.check(blind === 'own adm' && audit.list().some(function (row) {
    return row.action === 'agent.notice.failed' && row.target === 'n-5' &&
      row.errorCode === 'STS-AGENT-0881';
  }), '7. and where nobody can say, which is recorded', blind);
  t.check(told('n-6') === 'own sue sam',
    '7. and the supervisors again after that');
  log.debug('Leaving theNotices().');
}

async function run(t) {
  log.debug('Entering run().');
  const made = realms.create({ id: REALM, domain: REALM + '.example.net',
    name: 'agent supervision (#3271)' });
  t.check(made.ok !== false, 'fixture: a realm', JSON.stringify(made));
  await realms.run(REALM, async function () {
    const cast = {};
    ['sue', 'sam', 'own', 'adm'].forEach(function (name) {
      cast[name] = personOf(name);
    });
    // A host names the application that registers its client (#3521).
    const runs = applications.createApplication({ identifier: 'gw-' + STAMP,
      protocols: ['oauth2'], fields: { oauthClientId: ['gw-' + STAMP] } });
    const host = hosts.create(ADMIN, { displayName: 'Gateway',
      owners: [cast.own], clientId: 'gw-' + STAMP });
    t.check(runs.ok && host.ok, 'fixture: an agent host',
      JSON.stringify([runs, host]));
    cast.host = host.host.id;
    cast.agent = agentOf('own', 'own');
    cast.owned = agentOf('sue', 'own');
    cast.sponsored = agentOf('own', 'sue');
    const line = agents.delegate({ delegator: cast.own,
      delegate: 'urn:uuid:' + cast.agent, sponsor: cast.own, scopes: [],
      audiences: [AUDIENCE], resources: [AUDIENCE],
      operations: ['records.read'], expiresAt: FUTURE });
    t.check(line.ok, 'fixture: a delegation', JSON.stringify(line));
    await theRole(t, cast);
    await theActs(t, cast);
    await theirOwn(t, cast);
    await paused(t, cast);
    await atOnce(t, cast);
    await waiting(t, cast);
    await tooMany(t, cast);
    await stillStopped(t, cast);
    theNotices(t);
  });
  realms.remove(REALM);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_supervision',
  describe: 'an Agent Supervisor of the realm stops, lifts and reviews ' +
    'agents in the user portal, lifts nothing on their own, and is told in ' +
    'the administrators\' place (#3271)',
  run: run
};
