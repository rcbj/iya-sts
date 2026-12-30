// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_delegation_portal.js
//
// ===========================================================================
// A PERSON'S OWN DELEGATIONS, AND WHAT IS RECORDED OF EACH CHANGE (#3028,
// section 6), in process.
//
// The directory, the roles, the agents, the register, the audit log and the
// sessions are the real modules, and each portal operation is the one
// `/account-api` serves, its body checked by the model first. Only the
// account API's answer helpers are a fixture.
//
//  1. A person grants as themselves: the delegator and the sponsor are the
//     caller whatever the body says, and an expiry is required.
//  2. A list and a read are the person's own. Another person's delegation is
//     missing, to read and to change.
//  3. Suspend, resume and revoke. A person does not resume what an
//     administrator or the directory suspended.
//  4. Every change writes one audit row and one history entry, naming who
//     made it and by which door, and a revoke ends the sessions opened on
//     the relationship and on every one under it. No other session ends.
//  5. A person who is not in the directory, a missing scope, something that
//     is not an agent, and one too many are refused.
//  6. How many agents in a row is at most what the realm allows a person.
//  7. The form offers what is configured: the person's own agents by name,
//     the permissions its client may ask for in the application's words, and
//     what the realm's rules ask about each time. A grant of one names no
//     audience and has the right ones, and the page draws no id and no
//     address outside its folded part.
//  8. An agent's gateway that is also registered as an agent (#3028): where
//     the agent's application names it in `oauthAgentGateway`, the form
//     offers its permissions and a grant has its audience, and it is still
//     the agent the requests go through. Another application whose client
//     an agent holds is only that agent, and a gateway the agent's
//     application does not name is not offered.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const ldap = require('../ldap/ldap_server');
const agents = require('../common/agents');
const audit = require('../common/audit');
const config = require('../common/config');
const delegations = require('../common/agent_delegations');
const sessions = require('../common/agent_sessions');
const signals = require('../ssf/agent_signals');
const errorCodes = require('../common/error_codes');
const HttpStatus = require('../common/http_status');
const PortalProperties = require('../portal/properties');
const portal = require('../portal/portal_agent_delegations');

const log = require('bunyan').createLogger({
  name: 'agent_delegation_portal',
  level: process.env.LOG_LEVEL || 'info'
});

const RUN = nodeCrypto.randomBytes(4).toString('hex');
const ADMIN = 'adp-admin-' + RUN;
const AUDIENCE = 'https://adp-' + RUN + '.example';
const LIST = '/account-api/agent-delegations';
const ONE = LIST + '/delegation';

function person(tag) {
  log.debug('Entering person().');
  const name = 'adp-' + tag + '-' + RUN;
  const made = ldap.createUser(name, { invent: false, attributes: {
    givenName: 'Ada', sn: tag, cn: 'Ada ' + tag,
    mail: name + '@example.test' } });
  log.debug('Leaving person().');
  return { name: name, dn: made && made.dn ? made.dn : '' };
}

function agentOf(owner, purpose) {
  log.debug('Entering agentOf().');
  const made = agents.act('create', { owner: owner.dn, sponsor: owner.dn,
    purpose: purpose, displayName: purpose }, ADMIN);
  const id = made && made.agent ? made.agent.id : '';
  agents.act('activate', { id: id }, ADMIN);
  log.debug('Leaving agentOf().');
  return 'urn:uuid:' + id;
}

// `/account-api`'s own operations, over answer helpers that keep the answer.
function door() {
  log.debug('Entering door().');
  let last = null;
  const operations = portal.accountOperations({
    BASE: '/account-api', PORTAL: '/portal', errorCodes: errorCodes,
    translatorFor: function () {
      return { text: function (key) {
        return key;
      } };
    },
    json: function (_res, status, body) {
      last = { status: status, body: body, code: '' };
      return body;
    },
    refuse: function (_res, status, code, errors) {
      last = { status: status, body: { ok: false, errors: errors },
               code: code };
      return last.body;
    }
  });
  const ask = function (who, method, path, given) {
    log.debug('Entering ask(). ' + method + ' ' + path);
    const op = operations.filter(function (one) {
      return one.method === method && one.path === path;
    })[0];
    const schema = method === 'GET' ? op.query : op.body;
    const read = schema.safeParse(given || {});
    last = { status: HttpStatus.BAD_REQUEST, body: null, code: 'the model' };
    if (read.success) {
      const input = { query: method === 'GET' ? read.data : {},
                      body: method === 'GET' ? {} : read.data };
      op.handler({}, {}, { username: who.name, realm: 'default' }, input);
    }
    log.debug('Leaving ask(). ' + last.status);
    return last;
  };
  log.debug('Leaving door().');
  return ask;
}

function terms(agent, extra) {
  log.debug('Entering terms().');
  log.debug('Leaving terms().');
  return Object.assign({ agent: agent, scopes: ['openid'],
    operations: ['read'], audiences: [AUDIENCE], expiresInDays: 30 }, extra || {});
}

// The audit rows of one relationship, oldest first.
function rowsOf(id) {
  log.debug('Entering rowsOf().');
  const rows = audit.list().filter(function (row) {
    return row.target === id && /^delegation\./.test(row.action);
  }).reverse();
  log.debug('Leaving rowsOf().');
  return rows;
}

function granting(t, ask, alice, bob) {
  log.debug('Entering granting().');
  t.log.info('=== 1. a person grants as themselves ===');
  const agent = agentOf(alice, 'grant ' + RUN);
  const forged = ask(alice, 'POST', LIST, terms(agent, {
    delegator: bob.dn, sponsor: bob.dn }));
  const made = forged.status === HttpStatus.OK ? forged :
    ask(alice, 'POST', LIST, terms(agent));
  t.equal(made.status, HttpStatus.OK, '1. a person grants a delegation',
    JSON.stringify(made));
  const row = delegations.read(made.body.id).relationship;
  t.check(row.delegator === alice.dn && row.sponsor === alice.dn &&
    row.delegate === agent, '1. from themselves, whatever the body names',
  JSON.stringify(row));
  t.check(row.depth === 1 && row.resources.join() === AUDIENCE,
    '1. one hop, and the audiences are the resources left out',
    JSON.stringify(row));
  const days = (Date.parse(row.expiresAt) - Date.now()) / 86400000;
  t.check(days > 29.9 && days <= 30, '1. for the days asked for',
    String(days));
  const endless = terms(agentOf(alice, 'endless ' + RUN));
  delete endless.expiresInDays;
  t.equal(ask(alice, 'POST', LIST, endless).status, HttpStatus.BAD_REQUEST,
    '1. no expiry is refused');
  t.equal(ask(alice, 'POST', LIST, Object.assign(endless,
    { expiresInDays: 366 })).status, HttpStatus.BAD_REQUEST,
  '1. and so is over a year');
  log.debug('Leaving granting().');
  return made.body.id;
}

function owning(t, ask, alice, bob, id) {
  log.debug('Entering owning().');
  t.log.info('=== 2. each person has their own ===');
  const hers = ask(alice, 'GET', LIST).body;
  const his = ask(bob, 'GET', LIST).body;
  t.check(hers.rows.length === 1 && hers.rows[0].id === id &&
    his.rows.length === 0, '2. a list is the caller\'s own',
  JSON.stringify([hers, his]));
  t.equal(ask(alice, 'GET', ONE, { id: id }).body.delegation.status,
    'active', '2. and so is a read');
  const missing = ask(bob, 'GET', ONE, { id: nodeCrypto.randomUUID() });
  const theirs = ask(bob, 'GET', ONE, { id: id });
  t.check(theirs.status === HttpStatus.NOT_FOUND &&
    theirs.code === 'STS-AGENT-0411' &&
    JSON.stringify(theirs) === JSON.stringify(missing),
  '2. somebody else\'s reads like one that is not there',
  JSON.stringify(theirs));
  ['suspend', 'revoke', 'resume'].forEach(function (action) {
    t.equal(ask(bob, 'POST', ONE, { id: id, action: action }).status,
      HttpStatus.NOT_FOUND,
      '2. nor can they ' + action + ' it');
  });
  t.equal(delegations.read(id).relationship.status, 'active',
    '2. and it is as it was');
  log.debug('Leaving owning().');
}

function changing(t, ask, alice, id) {
  log.debug('Entering changing().');
  t.log.info('=== 3. suspend, resume and revoke ===');
  const act = function (action) {
    return ask(alice, 'POST', ONE, { id: id, action: action });
  };
  const row = delegations.read(id).relationship;
  t.equal(act('suspend').body.view.delegation.status, 'suspended',
    '3. suspended');
  t.check(!delegations.liveById(id).ok, '3. and not usable');
  t.equal(act('resume').body.view.delegation.status, 'active',
    '3. resumed');
  t.check(delegations.liveById(id).ok, '3. and usable');
  // An administrator takes over what the person suspended.
  act('suspend');
  delegations.suspend(id, { actor: ADMIN, through: 'management' });
  const denied = act('resume');
  t.check(denied.status === HttpStatus.FORBIDDEN &&
    denied.code === 'STS-AGENT-0413' &&
    delegations.read(id).relationship.status === 'suspended',
  '3. a person does not resume what an administrator suspended',
  JSON.stringify(denied));
  delegations.resume(id, { actor: ADMIN, through: 'management' });
  // Suspending the agent suspends its delegations.
  const agentId = row.delegate.slice('urn:uuid:'.length);
  agents.act('suspend', { id: agentId }, ADMIN);
  agents.act('resume', { id: agentId }, ADMIN);
  t.equal(delegations.read(id).relationship.status, 'suspended',
    'fixture: the agent\'s suspension stays on the relationship');
  t.equal(act('resume').status, HttpStatus.FORBIDDEN,
    '3. nor what the agent\'s own suspension suspended');
  const history = delegations.read(id).relationship.history;
  t.equal(history.map(function (one) {
    return [one.act, one.through].join(':');
  }).join(' '), 'grant:portal suspend:portal resume:portal ' +
    'suspend:portal suspend:management resume:management ' +
    'suspend:lifecycle', '4. the history says each change and its door');
  const audited = rowsOf(id);
  t.equal(audited.map(function (one) {
    return one.action + ':' + one.actor + ':' + one.outcome;
  }).join(' '), history.map(function (one) {
    return 'delegation.' + one.act + ':' + one.actor + ':success';
  }).join(' '), '4. and the audit log the same, with who did it');
  t.check(history[0].actor === alice.name && history[4].actor === ADMIN,
    '4. who is the person, or the administrator',
    JSON.stringify(history));
  const unnamed = ask(alice, 'GET', ONE, {});
  t.check(unnamed.status === HttpStatus.OK &&
    unnamed.body.kind === 'delegation' && unnamed.body.delegation === null &&
    !unnamed.body.onward.length,
    '4. no id is an empty page', JSON.stringify(unnamed.body));
  const seen = JSON.stringify(ask(alice, 'GET', ONE, { id: id }).body);
  t.check(seen.indexOf(ADMIN) < 0,
    '4. the portal does not name the administrator', seen);
  const detail = JSON.stringify(audited[0]);
  t.check([row.delegator, row.delegate, AUDIENCE, row.expiresAt].every(
    function (one) {
      return detail.indexOf(one) >= 0;
    }), '4. a row carries the parties and the constraints', detail);
  t.equal(act('revoke').body.view.delegation.status, 'revoked',
    '3. a person revokes what they cannot resume');
  t.equal(act('resume').code, 'STS-AGENT-0077',
    '3. and a revoked one does not come back');
  log.debug('Leaving changing().');
}

function ending(t, ask, alice) {
  log.debug('Entering ending().');
  t.log.info('=== 4. what a revoke ends ===');
  const a = agentOf(alice, 'parent ' + RUN);
  const b = agentOf(alice, 'child ' + RUN);
  const top = ask(alice, 'POST', LIST, terms(a, { delegates: [b] }));
  const child = agents.delegate({ delegator: a, delegate: b,
    sponsor: alice.dn, parent: top.body.id, scopes: ['openid'],
    audiences: [AUDIENCE] });
  const other = ask(alice, 'POST', LIST, terms(b));
  t.check(top.status === HttpStatus.OK && child.ok === true &&
    other.status === HttpStatus.OK,
    'fixture: a chain of two, and the child\'s own delegation',
    JSON.stringify([top, child, other]));
  const pages = require('../portal/web_agent_delegations');
  const said = ask(alice, 'GET', ONE, { id: top.body.id }).body.delegation;
  const table = pages.render({ kind: 'delegation', delegation: said },
    { t: { html: String }, query: {} }).split('<details')[0];
  t.equal(ask(alice, 'GET', LIST, { agent: a }).body.offer.backupGroup, '',
    '4. no group is chosen for somebody who never named one');
  t.check(said.delegateNames.length === 1 &&
    said.delegateNames[0].indexOf('urn:') < 0 &&
    table.indexOf(said.delegateNames[0]) > 0 && table.indexOf(b) < 0,
  '4. the page names the agent it may be passed to', JSON.stringify(said));
  const open = function (agent, id) {
    return sessions.open({ agentId: agent, delegationId: id,
      audience: AUDIENCE }).session.id;
  };
  const opened = [open(a, top.body.id),
    open(b, child.relationship.id), open(b, other.body.id)];
  const live = function () {
    return opened.map(function (id) {
      return sessions.get(id).session.live;
    }).join();
  };
  t.equal(live(), 'true,true,true', 'fixture: three sessions');
  const seen = [];
  const emit = signals.emit;
  signals.emit = function (event) {
    seen.push(event.type + ' ' + event.subject);
    return emit.apply(this, arguments);
  };
  try {
    ask(alice, 'POST', ONE, { id: top.body.id, action: 'revoke' });
  } finally {
    signals.emit = emit;
  }
  t.equal(live(), 'false,false,true',
    '4. a revoke ends the session of the chain\'s two agents, and no other');
  t.equal(seen.filter(function (one) {
    return one.indexOf('delegation-') === 0;
  }).sort().join(), [top.body.id, child.relationship.id].map(
    function (id) {
      return 'delegation-revoked ' + id;
    }).sort().join(), '4. each is signalled once');
  t.equal(seen.filter(function (one) {
    return one.indexOf('session-ended ') === 0;
  }).length, 2, '4. and so is each session that ended with it');
  const under = rowsOf(child.relationship.id).pop();
  t.check(under.action === 'delegation.revoke' &&
    under.actor === alice.name &&
    JSON.stringify(under).indexOf(top.body.id) >= 0,
  '4. the child\'s row names who revoked it and what it ended with',
  JSON.stringify(under));
  log.debug('Leaving ending().');
}

function refusing(t, ask, alice) {
  log.debug('Entering refusing().');
  t.log.info('=== 5. what is refused ===');
  const nobody = { name: 'nobody-' + RUN };
  t.equal(ask(nobody, 'GET', LIST).code, 'STS-AGENT-0410',
    '5. somebody who is not in the directory');
  t.equal(ask(alice, 'POST', LIST, terms(alice.dn)).code,
    'STS-AGENT-0414', '5. a delegate that is not an agent');
  t.equal(ask(alice, 'POST', LIST,
    terms('urn:uuid:' + nodeCrypto.randomUUID())).code, 'STS-AGENT-0302',
  '5. an agent that is not registered');
  const agent = agentOf(alice, 'refused ' + RUN);
  t.equal(ask(alice, 'POST', LIST, terms(agent, { scopes: [] })).code,
    'STS-AGENT-0412', '5. no scope');
  t.equal(ask(alice, 'POST', LIST, terms(agent,
    { scopes: ['scim:write'] })).code, 'STS-AGENT-0079',
  '5. a scope the person does not hold');
  const real = PortalProperties.DELEGATIONS_MAX;
  PortalProperties.DELEGATIONS_MAX = 1;
  try {
    t.equal(ask(alice, 'POST', LIST, terms(agent)).code, 'STS-AGENT-0415',
      '5. one more than a person may have');
  } finally {
    PortalProperties.DELEGATIONS_MAX = real;
  }
  t.equal(ask(alice, 'POST', LIST, terms(agent)).status, HttpStatus.OK,
    '5. and with room it is granted');
  log.debug('Leaving refusing().');
}

// How many agents in a row a person may allow: the realm's to say, and the
// policy's to hold (#3028).
function depth(t, ask, alice) {
  log.debug('Entering depth().');
  t.log.info('=== 6. how many agents in a row ===');
  const next = agentOf(alice, 'next ' + RUN);
  const grant = function (extra) {
    log.debug('Entering grant().');
    const r = ask(alice, 'POST', LIST, terms(agentOf(alice, 'depth ' +
      nodeCrypto.randomUUID()), extra));
    log.debug('Leaving grant(). ' + r.status);
    return r;
  };
  const depthOf = function (r) {
    log.debug('Entering depthOf().');
    log.debug('Leaving depthOf().');
    return r.status === HttpStatus.OK
      ? delegations.read(r.body.id).relationship.depth : r.code;
  };
  t.equal(ask(alice, 'GET', LIST).body.depthLimit, 2,
    '6. the list says two, the default');
  t.equal(depthOf(grant({ delegates: [next] })), 2,
    '6. an agent it may be passed to is one more');
  t.equal(depthOf(grant({ delegates: [next], depth: 1 })), 1,
    '6. fewer may be asked for');
  t.equal(depthOf(grant({ delegates: [next], depth: 3 })),
    'STS-AGENT-0770', '6. and three are refused');
  config.setOverride('agents.personDelegationDepth', 3);
  try {
    t.equal(ask(alice, 'GET', LIST).body.depthLimit, 3,
      '6. a realm that allows three says so');
    t.equal(depthOf(grant({ delegates: [next], depth: 3 })), 3,
      '6. and three are granted');
    t.equal(depthOf(grant({ delegates: [next] })), 2,
      '6. and one who does not ask still gets two');
    t.equal(depthOf(grant({ delegates: [next], depth: 4 })),
      'STS-AGENT-0770', '6. and four are refused');
    config.setOverride('agents.personDelegationDepth', 1);
    t.equal(depthOf(grant({ delegates: [next] })), 'STS-AGENT-0770',
      '6. where it allows one, nothing is passed on');
    t.equal(depthOf(grant({})), 1, '6. and the agent alone is granted');
  } finally {
    config.clearOverride('agents.personDelegationDepth');
  }
  log.debug('Leaving depth().');
}

function offering(t, ask, alice, bob) {
  log.debug('Entering offering().');
  t.log.info('=== 7. the form offers what is configured ===');
  const applications = require('../common/applications');
  const actions = require('../admin-core/admin_actions');
  const pages = require('../portal/web_agent_delegations');
  const at = function (name) {
    log.debug('Entering at().');
    log.debug('Leaving at().');
    return 'https://adp-' + name + '-' + RUN + '.example/';
  };
  const app = function (name, more) {
    log.debug('Entering app().');
    const id = 'adp-' + name + '-' + RUN;
    actions.applicationsAction(Object.assign({ action: 'create',
      identifier: id, name: name, 'field.oauthClientId': id,
      'field.oauthAudience': at(name) }, more), ['oauth2']);
    log.debug('Leaving app().');
    return id;
  };
  const add = function (id, attribute, value) {
    log.debug('Entering add().');
    const said = actions.applicationsAction({ action: 'add',
      application: id, attribute: attribute, value: value });
    log.debug('Leaving add().');
    return said;
  };
  const payroll = app('payroll', { 'field.oauthPermissionBaseUri':
    at('payroll'), 'field.oauthPermission': 'read|Read payroll entries' });
  add(payroll, 'oauthPermission', 'pay|Pay somebody');
  add(payroll, 'oauthPermission', 'close|Close the books');
  const bridge = app('bridge', {});
  const client = app('client', {});
  // Another agent's client, which this one's requests go through.
  const middle = app('middle', {});
  const other = agentOf(bob, 'between ' + RUN);
  agents.act('issueCredential', { id: other.replace('urn:uuid:', ''),
    kind: 'oauth-client', ref: middle }, ADMIN);
  [payroll, bridge, middle].forEach(function (one) {
    add(client, 'appAllowedToDelegateTo', one);
  });
  ['read', 'pay'].forEach(function (one) {
    add(client, 'oauthDelegatedPermission', at('payroll') + one);
  });
  t.check(applications.permissionsOf(applications.get(payroll)).length === 3,
    'fixture: an application with three permissions');
  const urn = agentOf(alice, 'offered ' + RUN);
  agents.act('issueCredential', { id: urn.replace('urn:uuid:', ''),
    kind: 'oauth-client', ref: client }, ADMIN);
  config.setOverride('agents.operationClasses',
                     'read=read,pay=consequential');
  try {
    const list = ask(alice, 'GET', LIST).body;
    t.check(list.offer === null && list.agents.some(function (one) {
      return one.id === urn && one.name === 'offered ' + RUN;
    }), '7. her agent is there by its name', JSON.stringify(list.agents));
    t.check(!ask(bob, 'GET', LIST).body.agents.some((one) => one.id === urn),
      '7. and is not in another person\'s list');
    const view = ask(alice, 'GET', LIST, { agent: urn }).body;
    const offer = view.offer || { permissions: [], operations: [] };
    t.equal(offer.permissions.map((one) => one.description + '=' +
      one.scopes.join()).sort().join(' '),
    'Pay somebody=' + at('payroll') + 'pay Read payroll entries=' +
      at('payroll') + 'read',
    '7. what its client may ask for, as the application describes it, and ' +
      'not what it may not');
    t.equal(offer.operations.map((one) => [one.name, one.class,
      one.asks].join(':')).join(' '), 'read:read:false ' +
      'pay:consequential:true', '7. with what she is asked about each time');
    t.check(offer.through.length === 1, '7. and what it passes through',
      JSON.stringify(offer.through));
    t.equal((offer.agents || []).map((one) => one.id).join(), other,
      '7. and the agent it works through, which is not a place');
    const html = pages.render(view, { t: { html: (key, values) => key + ' ' +
      Object.values(values || {}).join(' ') }, query: {} });
    const exact = html.indexOf('id="agent-by-hand"');
    const form = html.slice(html.indexOf('id="agent-offer"'), exact);
    t.check(form.indexOf('Read payroll entries') > 0 &&
      (form.match(/<input type="text"[^>]*>/g) || []).every((one) =>
        !/ name=/.test(one)) &&
      form.replace(/<[^>]*>/g, ' ').indexOf('https://') < 0,
    '7. nothing that is typed is sent, and the form shows no address', form);
    const typed = html.slice(exact);
    t.check(exact > 0 && /<details id="agent-by-hand">/.test(html) &&
      typed.indexOf('type="hidden" name="agent" value="' + urn) > 0 &&
      typed.indexOf('<option value="' + at('payroll') + 'pay">Pay ' +
        'somebody<') > 0 &&
      typed.indexOf('<option value="' + other + '">between ') > 0 &&
      ['scopes', 'operations', 'delegates'].every((one) =>
        typed.indexOf('<select data-adds="' + one + '"') > 0),
    '7. exact values are folded, and what is known is added from lists',
    typed);
    const lost = pages.render(list, { t: { html: (key, values) => key + ' ' +
      Object.values(values || {}).join(' ') },
    query: { agent: 'nobody' } });
    t.check(lost.indexOf('portalAgents.offer.unknown nobody') > 0 &&
      lost.indexOf('<details id="agent-other" open>') > 0 &&
      lost.indexOf('name="scopes"') < 0,
    '7. an id nobody has is said to be unknown, and asked for again', lost);
    adding(t);
    const made = ask(alice, 'POST', LIST, { agent: urn,
      scopes: [at('payroll') + 'read'], operations: ['read'],
      expiresInDays: 1 });
    const row = made.status === HttpStatus.OK ?
      delegations.read(made.body.id).relationship : { audiences: [] };
    const next = String((made.body || {}).go || '');
    const words = { t: { html: (key, values) => key + ' ' +
      Object.values(values || {}).join(' ') }, query: {} };
    const listed = next === '/portal/agent-delegations' ? pages.render(
      ask(alice, 'GET', LIST).body, words) : '';
    t.check(made.body.view === undefined &&
      listed.indexOf('data-id="' + made.body.id) > 0 &&
      listed.indexOf('portalAgents.offer.unknown') < 0,
    '7. a grant leads to the list, which has it and names no unknown agent',
    next + ' ' + listed);
    t.equal(row.audiences.slice().sort().join(' '),
      [at('bridge'), at('payroll')].join(' '),
      '7. a grant that names no audience has the right ones');
    const shown = made.status === HttpStatus.OK ?
      ask(alice, 'GET', ONE, { id: made.body.id }).body.delegation : {};
    t.equal([shown.allows, shown.places && shown.places.length].join('/'),
      'Read payroll entries/2', '7. and is read back in words');
    const passed = { agent: 'urn:uuid:to', agentName: 'The second',
      by: 'urn:uuid:from', byName: 'The first', status: 'active',
      scopes: ['urn:scope'], allows: ['Read payroll entries'] };
    const drawn = pages.render({ kind: 'delegation', onward: [passed,
      Object.assign({}, passed, { agentName: '', agent: 'urn:uuid:none' })],
    delegation: Object.assign({}, shown, { agentName: 'The first' }) },
    { t: { html: (key, values) => key + ' ' +
      Object.values(values || {}).join(' ') }, query: {} });
    const table = drawn.slice(drawn.lastIndexOf('<table>'));
    t.check(/The first.*The second.*Read payroll entries/.test(table) &&
      !/urn:(scope|uuid:(to|from))/.test(table) &&
      table.indexOf('urn:uuid:none') > 0,
    '7. what was passed on is in names and words, and an agent with no ' +
      'name by its id', table);
    t.equal(ask(alice, 'POST', LIST, { agent: urn, scopes: [],
      operations: ['read'], expiresInDays: 1 }).code, 'STS-AGENT-0412',
    '7. a form with no box checked is refused');
    t.check(ask(alice, 'GET', LIST, { agent: nodeCrypto.randomUUID() })
      .body.offer === null, '7. an id nobody has offers nothing');
  } finally {
    config.clearOverride('agents.operationClasses');
  }
  log.debug('Leaving offering().');
}

// An agent's gateway, registered as an agent too.
function gatewayed(t, ask, alice, bob) {
  log.debug('Entering gatewayed().');
  t.log.info('=== 8. a gateway that is also an agent is a place too ===');
  const actions = require('../admin-core/admin_actions');
  const at = function (name) {
    log.debug('Entering at().');
    log.debug('Leaving at().');
    return 'https://adp-' + name + '-' + RUN + '.example/';
  };
  const app = function (name, more) {
    log.debug('Entering app().');
    const id = 'adp-' + name + '-' + RUN;
    actions.applicationsAction(Object.assign({ action: 'create',
      identifier: id, name: name, 'field.oauthClientId': id,
      'field.oauthAudience': at(name) }, more), ['oauth2']);
    log.debug('Leaving app().');
    return id;
  };
  const change = function (action, id, attribute, value) {
    log.debug('Entering change().');
    const said = actions.applicationsAction({ action: action,
      application: id, attribute: attribute, value: value });
    log.debug('Leaving change().');
    return said;
  };
  const holds = function (owner, purpose, ref) {
    log.debug('Entering holds().');
    const urn = agentOf(owner, purpose);
    agents.act('issueCredential', { id: urn.replace('urn:uuid:', ''),
      kind: 'oauth-client', ref: ref }, ADMIN);
    log.debug('Leaving holds().');
    return urn;
  };
  // Three applications: the assistant's, the gateway's and a service's
  // (here, the gateway's own permission stands for the service's). A fourth,
  // `side`, is another agent's client with a permission of its own.
  const gateway = app('gw', { 'field.oauthPermissionBaseUri': at('gw'),
    'field.oauthPermission': 'call|Call a tool' });
  const side = app('side', { 'field.oauthPermissionBaseUri': at('side'),
    'field.oauthPermission': 'peek|Look at the books' });
  const assistant = app('assistant', {});
  [gateway, side].forEach(function (one) {
    change('add', assistant, 'appAllowedToDelegateTo', one);
  });
  change('add', assistant, 'oauthDelegatedPermission', at('gw') + 'call');
  change('add', assistant, 'oauthDelegatedPermission', at('side') + 'peek');
  const gatewayAgent = holds(bob, 'gateway ' + RUN, gateway);
  const sideAgent = holds(bob, 'side ' + RUN, side);
  const urn = holds(alice, 'assisted ' + RUN, assistant);
  const offered = function () {
    log.debug('Entering offered().');
    const offer = ask(alice, 'GET', LIST, { agent: urn }).body.offer ||
      { permissions: [], agents: [] };
    log.debug('Leaving offered().');
    return { permissions: offer.permissions.map((one) =>
      one.description).sort().join(' '),
    agents: (offer.agents || []).map((one) => one.id).sort().join(' ') };
  };
  const both = [gatewayAgent, sideAgent].sort().join(' ');
  const before = offered();
  t.check(before.permissions === '' && before.agents === both,
    '8. a gateway the agent\'s application does not name is only an agent',
    JSON.stringify(before));
  change('add', assistant, 'oauthAgentGateway', gateway);
  const named = offered();
  t.equal(named.permissions, 'Call a tool',
    '8. the gateway it names offers its permissions, and the other agent ' +
    'none');
  t.equal(named.agents, both,
    '8. and both are still the agents its requests go through');
  const made = ask(alice, 'POST', LIST, { agent: urn,
    scopes: [at('gw') + 'call'], operations: ['read'], expiresInDays: 1,
    delegates: [gatewayAgent, sideAgent] });
  const row = made.status === HttpStatus.OK ?
    delegations.read(made.body.id).relationship : { audiences: [] };
  t.equal(row.audiences.join(' '), at('gw'),
    '8. a grant that names no audience has the gateway\'s, and not the ' +
    'other agent\'s', JSON.stringify(made));
  change('remove', assistant, 'oauthAgentGateway', gateway);
  change('add', assistant, 'oauthAgentGateway', 'urn:sts:client:' + gateway);
  t.equal(offered().permissions, 'Call a tool',
    '8. a gateway named by its client\'s subject form is the same one');
  change('remove', assistant, 'oauthAgentGateway',
         'urn:sts:client:' + gateway);
  change('add', assistant, 'oauthAgentGateway', side + '-nobody');
  t.equal(offered().permissions, '',
    '8. a gateway name that is no application here offers nothing');
  log.debug('Leaving gatewayed().');
}

// A list that adds to a text field: what is chosen is written once.
function adding(t) {
  log.debug('Entering adding().');
  const AddsField = require('../portal/web_adds_field');
  let chosen = null;
  const field = { value: 'typed', addEventListener: () => undefined };
  const under = {};
  const list = { value: '', form: { elements: { scopes: field } },
    options: [{ value: '', textContent: 'Choose' },
      { value: 'a b', textContent: 'Read' },
      { value: 'c', textContent: 'Pay' }],
    closest: () => ({ querySelector: () => under }),
    getAttribute: () => 'scopes',
    addEventListener: (name, fn) => { chosen = fn; } };
  t.equal(AddsField.wire({ querySelectorAll: () => [list] }), 1,
          '7. a list is wired');
  ['a b', 'b', ''].forEach(function (one) {
    list.value = one;
    chosen();
  });
  t.equal(field.value + '/' + list.value, 'typed a b/',
          '7. what is chosen is added once, beside what was typed');
  t.equal(under.textContent, 'Read',
          '7. and what the field holds is named under it');
  t.equal(AddsField.list('scopes', [], {}), '',
          '7. and no list is drawn with nothing to add');
  log.debug('Leaving adding().');
}

function run(t) {
  log.debug('Entering run().');
  const alice = person('alice');
  const bob = person('bob');
  t.check(!!alice.dn && !!bob.dn, 'fixture: two people');
  const ask = door();
  const id = granting(t, ask, alice, bob);
  owning(t, ask, alice, bob, id);
  changing(t, ask, alice, id);
  ending(t, ask, alice);
  refusing(t, ask, alice);
  depth(t, ask, alice);
  offering(t, ask, alice, bob);
  gatewayed(t, ask, alice, bob);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_delegation_portal',
  describe: 'A person\'s own delegations over the account API, and what ' +
    'is recorded and ended by each change (#3028)',
  run: run
};
