// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_client_index.js
//
// ===========================================================================
// THE AGENT OF AN OAUTH CLIENT IS LOOKED UP, NOT SEARCHED FOR (#3028).
//
// The directory and the register are the real modules.
//
// 1. Asking never lists the register, and reads again only what was written.
// 2. Adding, activating, suspending, resuming and revoking a credential, and
//    deleting nothing else, are each seen by the next question.
// 3. A write by another process, applied from the change log, is seen, and
//    so is an entry that process removed.
// 4. A trust realm's agents are its own.
// 5. An entry whose records cannot be read refuses the client it named and
//    a client it still mentions, and nobody else's. A directory that cannot
//    answer refuses.
// 6. Another client id of the same application is the same agent's.
// 7. The client an agent has is answered by the agent's id, one in use before
//    one that is not, and none that was revoked or is another realm's.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const ldap = require('../ldap/ldap_server');
const applications = require('../common/applications');
const credentials = require('../common/credentials');
const agents = require('../common/agents');
const realms = require('../common/realms');
const errorCodes = require('../common/error_codes');

const log = require('bunyan').createLogger({
  name: 'agent_client_index',
  level: process.env.LOG_LEVEL || 'info'
});

const ACTOR = 'index-3028-admin';
const STAMP = process.pid + 'x' + nodeCrypto.randomBytes(3).toString('hex');
const INACTIVE = 'STS-AGENT-0351';
const STOPPED = 'STS-AGENT-0161';
const UNREAD = 'STS-AGENT-0350';

function codeFor(clientId) {
  log.debug('Entering codeFor().');
  const block = agents.oauthClientBlock(clientId);
  log.debug('Leaving codeFor().');
  return block ? errorCodes.codeOf(block) : '';
}

function ownerOf(clientId) {
  log.debug('Entering ownerOf().');
  const owner = agents.agentForOauthClient(clientId);
  log.debug('Leaving ownerOf().');
  return owner.ok === true ? owner.agentId : 'refused';
}

function act(action, body) {
  log.debug('Entering act().');
  const done = agents.act(action, body, ACTOR);
  log.debug('Leaving act().');
  return done;
}

function agentOf(owner, purpose) {
  log.debug('Entering agentOf().');
  const made = act('create', { owner: owner, sponsor: owner,
    purpose: purpose });
  const id = made.agent.id;
  act('activate', { id: id });
  log.debug('Leaving agentOf().');
  return { id: id, urn: 'urn:uuid:' + id };
}

function clientOf(name, ids) {
  log.debug('Entering clientOf().');
  const made = applications.createApplication({ identifier: name,
    protocols: ['oauth2'], fields: { oauthClientId: ids || [name] } });
  log.debug('Leaving clientOf().');
  return made.ok === true;
}

function credentialOf(id, ref) {
  log.debug('Entering credentialOf().');
  const rows = agents.list({ agent: id }).agent.credentials;
  const found = rows.filter(function (row) {
    return row.ref === ref;
  }).pop();
  log.debug('Leaving credentialOf().');
  return found || {};
}

function entryOf(id) {
  log.debug('Entering entryOf().');
  const read = credentials.agentStore('readAgentEntry', [id]);
  log.debug('Leaving entryOf().');
  return read;
}

function credentialKey(attributes) {
  log.debug('Entering credentialKey().');
  const key = Object.keys(attributes).filter(function (name) {
    return name.toLowerCase() === 'stsagentcredential';
  })[0];
  log.debug('Leaving credentialKey().');
  return key;
}

// The same entry with its credential document replaced.
function withDocument(id, change) {
  log.debug('Entering withDocument().');
  const read = entryOf(id);
  const attributes = Object.assign({}, read.attributes);
  const key = credentialKey(attributes);
  attributes[key] = [change(String(attributes[key][0]))];
  log.debug('Leaving withDocument().');
  return { dn: read.dn, attributes: attributes };
}

function applied(realmId, dn, attributes) {
  log.debug('Entering applied().');
  ldap.directoryHooks.applyEntry(realmId, dn.toLowerCase(), {
    dn: dn, attributes: attributes, origin: 'other process',
    createdAt: '20261223000000Z', modifiedAt: '20261223000000Z' });
  log.debug('Leaving applied().');
}

// `listAgentEntries` and `describe` counted while `fn` runs.
function reads(fn) {
  log.debug('Entering reads().');
  const real = credentials.agentStore;
  const seen = { listed: 0, described: 0 };
  credentials.agentStore = function (operation, args) {
    let passed = args;
    if (operation === 'listAgentEntries') {
      seen.listed += 1;
    }
    if (operation === 'agentEntriesBySlot') {
      const describe = args[2];
      passed = [args[0], args[1], function (row) {
        seen.described += 1;
        return describe(row);
      }];
    }
    return real.call(credentials, operation, passed);
  };
  try {
    seen.answer = fn();
  } finally {
    credentials.agentStore = real;
  }
  log.debug('Leaving reads().');
  return seen;
}

function changes(t, ctx) {
  log.debug('Entering changes().');
  const client = 'idx-a-' + STAMP;
  const agent = agentOf(ctx.name, 'changes');
  for (let i = 0; i < 5; i += 1) {
    agentOf(ctx.name, 'other ' + i);
  }
  t.check(clientOf(client) && codeFor(client) === '' &&
    ownerOf(client) === '', '2. an ordinary client is nobody\'s');
  const quiet = reads(function () {
    return codeFor(client) + ownerOf(client) + codeFor('idx-none-' + STAMP);
  });
  t.check(quiet.listed === 0 && quiet.described === 0 && quiet.answer === '',
    '1. asking again reads no entry', JSON.stringify(quiet));
  const added = act('issueCredential', { id: agent.id,
    kind: 'oauth-client', ref: client });
  const one = reads(function () {
    return ownerOf(client);
  });
  t.check(added.ok === true && one.answer === agent.urn &&
    one.listed === 0 && one.described <= 1,
  '1. a credential added is found by reading that entry alone',
  JSON.stringify([added, one]));
  const id = credentialOf(agent.id, client).id;
  const step = function (action, code, owner) {
    const done = act(action, { id: agent.id, credential: id });
    t.check(done.ok === true && codeFor(client) === code &&
      ownerOf(client) === owner, '2. ' + action + ' is seen at once',
    JSON.stringify([done.errors, codeFor(client), ownerOf(client)]));
  };
  const second = 'idx-next-' + STAMP;
  clientOf(second);
  act('issueCredential', { id: agent.id, kind: 'oauth-client', ref: second });
  const named = [agents.clientOf(agent.urn), agents.clientOf(agent.id)];
  step('suspendCredential', STOPPED, '');
  const waiting = credentialOf(agent.id, second).id;
  act('activateCredential', { id: agent.id, credential: waiting });
  named.push(agents.clientOf(agent.urn));
  act('revokeCredential', { id: agent.id, credential: waiting });
  named.push(agents.clientOf(agent.urn), agents.clientOf('urn:uuid:none'));
  t.equal(named.join(), [client, client, second, client, ''].join(),
    '7. the client of an agent is found by its id');
  step('activateCredential', '', agent.urn);
  step('revokeCredential', STOPPED, '');
  t.equal(agents.clientOf(agent.urn), '', '7. and a revoked one is not');
  const pending = act('create', { owner: ctx.name, sponsor: ctx.name,
    purpose: 'pending' }).agent.id;
  const idle = 'idx-idle-' + STAMP;
  clientOf(idle);
  act('issueCredential', { id: pending, kind: 'oauth-client', ref: idle });
  t.check(codeFor(idle) === INACTIVE,
    '2. a client of an agent nobody activated is refused', codeFor(idle));
  act('activate', { id: pending });
  t.check(codeFor(idle) === INACTIVE,
    '2. activating the agent does not activate its client', codeFor(idle));
  log.debug('Leaving changes().');
}

function replicated(t, ctx) {
  log.debug('Entering replicated().');
  const client = 'idx-r-' + STAMP;
  const later = 'idx-s-' + STAMP;
  const agent = agentOf(ctx.name, 'replicated');
  clientOf(client);
  clientOf(later);
  act('issueCredential', { id: agent.id, kind: 'oauth-client', ref: client });
  t.check(ownerOf(client) === agent.urn && ownerOf(later) === '',
    'fixture: the agent holds one client');
  const moved = withDocument(agent.id, function (text) {
    return text.split(client).join(later);
  });
  applied('default', moved.dn, moved.attributes);
  t.check(ownerOf(client) === '' && ownerOf(later) === agent.urn,
    '3. another process\'s write moves the client',
    JSON.stringify([ownerOf(client), ownerOf(later)]));
  ldap.directoryHooks.removeEntry('default', moved.dn.toLowerCase());
  t.check(ownerOf(later) === '' && codeFor(later) === '',
    '3. an entry another process removed holds nothing');
  log.debug('Leaving replicated().');
}

function perRealm(t, ctx) {
  log.debug('Entering perRealm().');
  const client = 'idx-t-' + STAMP;
  const agent = agentOf(ctx.name, 'default realm');
  clientOf(client);
  act('issueCredential', { id: agent.id, kind: 'oauth-client', ref: client });
  const realmId = ('idx' + STAMP).replace(/[^a-z0-9]/g, '');
  const made = realms.create({ id: realmId,
    domain: realmId + '.example.net', name: 'index (#3028)' });
  const there = realms.run(realmId, function () {
    return ownerOf(client) + codeFor(client) + agents.clientOf(agent.urn);
  });
  t.check(made.ok !== false && there === '' && ownerOf(client) === agent.urn,
    '4. a client held in one realm is nobody\'s in another',
    JSON.stringify([made, there]));
  realms.run(realmId, function () {
    return ownerOf(client);
  });
  const back = reads(function () {
    return ownerOf(client);
  });
  t.check(back.answer === agent.urn && back.described === 0,
    '4. and asking in the other realm costs this one no reading',
    JSON.stringify(back));
  log.debug('Leaving perRealm().');
}

function unreadable(t, ctx) {
  log.debug('Entering unreadable().');
  const client = 'idx-u-' + STAMP;
  const other = 'idx-v-' + STAMP;
  const agent = agentOf(ctx.name, 'unreadable');
  clientOf(client);
  clientOf(other);
  act('issueCredential', { id: agent.id, kind: 'oauth-client', ref: client });
  ownerOf(client);
  const spoil = function (text) {
    const next = withDocument(agent.id, function () {
      return text;
    });
    credentials.agentStore('writeAgentEntry', [agent.id, next.attributes]);
  };
  const kept = withDocument(agent.id, function (text) {
    return text;
  });
  spoil('{ not json');
  t.check(codeFor(client) === UNREAD && codeFor(other) === '',
    '5. a damaged entry refuses the client it held, and no other',
    JSON.stringify([codeFor(client), codeFor(other)]));
  spoil('{ not json ' + other);
  t.check(codeFor(other) === UNREAD,
    '5. and a client its text still names', codeFor(other));
  credentials.agentStore('writeAgentEntry', [agent.id, kept.attributes]);
  t.check(codeFor(client) === '' && ownerOf(client) === agent.urn &&
    codeFor(other) === '', '5. repaired, it is read again');
  const real = credentials.agentStore;
  credentials.agentStore = function (operation, args) {
    return operation === 'agentEntriesBySlot' ? null
      : real.call(credentials, operation, args);
  };
  let gone = '';
  try {
    gone = codeFor(other);
  } finally {
    credentials.agentStore = real;
  }
  t.equal(gone, UNREAD, '5. a directory that cannot answer refuses');
  log.debug('Leaving unreadable().');
}

function severalNames(t, ctx) {
  log.debug('Entering severalNames().');
  const app = 'idx-app-' + STAMP;
  const first = 'idx-first-' + STAMP;
  const second = 'idx-second-' + STAMP;
  const agent = agentOf(ctx.name, 'several names');
  const made = clientOf(app, [first, second]);
  act('issueCredential', { id: agent.id, kind: 'oauth-client', ref: first });
  t.check(made && ownerOf(first) === agent.urn &&
    ownerOf(second) === agent.urn,
  '6. the application\'s other client id is the same agent\'s',
  JSON.stringify([ownerOf(first), ownerOf(second)]));
  act('suspendCredential', { id: agent.id,
    credential: credentialOf(agent.id, first).id });
  t.check(codeFor(first) === STOPPED && codeFor(second) === STOPPED,
    '6. and is stopped with the first',
    JSON.stringify([codeFor(first), codeFor(second)]));
  log.debug('Leaving severalNames().');
}

function run(t) {
  log.debug('Entering run().');
  const name = 'idx3028' + STAMP;
  const made = ldap.createUser(name, { invent: false, attributes: {
    givenName: 'In', sn: 'Dex', cn: 'In Dex', mail: name + '@example.test'
  } });
  t.check(!!(made && made.dn), 'fixture: a person exists');
  const ctx = { name: name };
  changes(t, ctx);
  replicated(t, ctx);
  perRealm(t, ctx);
  unreadable(t, ctx);
  severalNames(t, ctx);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_client_index',
  describe: 'The agent of an OAuth client is found by an index that ' +
    'follows every write, per realm, and refuses when it cannot say (#3028)',
  run: run
};
