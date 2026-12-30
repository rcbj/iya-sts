// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_hosts.js
//
// ===========================================================================
// AGENT HOSTS (#3028, section 17), in process.
//
// The real store, not a stub and not a scan of its source. An
// administrator creates and deletes. An owner, including one who
// owns the host through a group, configures it. An operator does not
// change owners or operators. A body whose owners are only the caller
// is refused, and so is removing the last owner. A session opens only
// from evidence with authenticated set to true. A string, and a
// session id on the body while that flag is not true, count as
// nothing. Live and unique are counters on the host. A client id is
// not a session. Ending a session frees the live cap. Past 5000
// unique ids, the oldest ended id is dropped and a live id is not.
// ===========================================================================

delete process.env.CONFIG_FILE;

const hosts = require('../common/agent_hosts');
const errorCodes = require('../common/error_codes');

const log = require('bunyan').createLogger({ name: 'agent_hosts',
  level: process.env.LOG_LEVEL || 'info' });

const ALICE = 'cn=Alice,ou=people,dc=example,dc=com';
const BOB = 'cn=Bob,ou=people,dc=example,dc=com';
const CARA = 'cn=Cara,ou=people,dc=example,dc=com';
const DANA = 'cn=Dana,ou=people,dc=example,dc=com';
const ADMIN = 'cn=Admin,ou=people,dc=example,dc=com';
const OPS = 'cn=Ops,ou=groups,dc=example,dc=com';
const DUTY = 'cn=Duty,ou=groups,dc=example,dc=com';
const CLIENT = 'sts-agent-gateway';

const NAME_HOST = 'Name the host.';
const NAME_SESSION = 'Name the session.';
const NAME_OWNER = 'Name an owner.';
const NAME_OWNER_DN = 'Name an owner by distinguished name.';
const ADMIN_CREATE = 'Only an administrator can create a host.';
const ADMIN_DELETE = 'Only an administrator can delete a host.';
const NO_HOST = 'No such host.';
const NO_SESSION = 'No such session.';
const NOT_LIVE = 'That session is not live.';
const OP_OWNERS = 'An operator cannot change the owners.';
const OP_OPERATORS = 'An operator cannot change the operators.';
const ONLY_CALLER = 'The owners cannot be only the caller.';
const LAST_OWNER = 'The last owner cannot be removed.';
const NO_CONFIGURE = 'You cannot configure this host.';
const NOT_AUTH = 'Authenticate the host before opening a session.';
const BODY_SESSION = 'A session id from the body is refused when the ' +
  'host is not authenticated.';
const STRING_ALONE = 'A session is not opened from a string.';
const CLIENT_ID = 'A client id is not a session.';
const LIVE_FULL = 'This host already has 1000 live sessions.';
const TOO_MANY = 'Name at most 64 owners.';

function codeOf(result) {
  log.debug('Entering codeOf().');
  const code = errorCodes.codeOf(result);
  log.debug('Leaving codeOf().');
  return code;
}

function clean(result) {
  log.debug('Entering clean().');
  const text = JSON.stringify(result);
  log.debug('Leaving clean().');
  return text.indexOf('STS-') < 0;
}

function expect(t, result, code, sentence, what) {
  log.debug('Entering expect().');
  const errors = result && result.errors;
  t.check(codeOf(result) === code && result && result.ok === false &&
    errors && errors.length === 1 && errors[0] === sentence &&
    clean(result) && result.live !== true &&
    !(result.session && result.session.live === true) &&
    !(result.host && result.host.live > 0 &&
      result.host.unique > 0 && code === 'STS-AGENT-0258'),
    what, JSON.stringify(result));
  log.debug('Leaving expect().');
}

function fresh() {
  log.debug('Entering fresh().');
  const store = new hosts.constructor(
    hosts.constructor.localStores());
  log.debug('Leaving fresh().');
  return store;
}

function person(dn, extra) {
  log.debug('Entering person().');
  const add = extra || {};
  const caller = {
    dn: dn,
    name: add.name || '',
    sub: add.sub || '',
    administrator: add.administrator === true,
    groups: add.groups || [],
    realm: add.realm || 'example'
  };
  log.debug('Leaving person().');
  return caller;
}

function admin() {
  log.debug('Entering admin().');
  const caller = person(ADMIN, { administrator: true, name: 'admin' });
  log.debug('Leaving admin().');
  return caller;
}

function evidence(sessionId) {
  log.debug('Entering evidence().');
  const out = { authenticated: true, sessionId: sessionId };
  log.debug('Leaving evidence().');
  return out;
}

function makeHost(store, owners, extra) {
  log.debug('Entering makeHost().');
  const body = {
    displayName: 'Gateway',
    owners: owners,
    clientId: CLIENT
  };
  const add = extra || {};
  Object.keys(add).forEach(function (key) {
    body[key] = add[key];
  });
  const made = store.create(admin(), body);
  log.debug('Leaving makeHost().');
  return made;
}

function openMany(store, hostId, count, prefix) {
  log.debug('Entering openMany().');
  const ids = [];
  let failed = null;
  let expected = null;
  for (let i = 0; i < count; i += 1) {
    const sessionId = prefix + '-' + i;
    const opened = store.openSession(hostId, evidence(sessionId));
    if (expected === null && opened && opened.host) {
      expected = opened.host.live;
    }
    if (!opened || opened.ok !== true || !opened.session ||
        opened.session.live !== true ||
        opened.session.id !== sessionId ||
        !opened.host || opened.host.live !== expected) {
      failed = opened;
      break;
    }
    expected += 1;
    ids.push(sessionId);
  }
  log.debug('Leaving openMany().');
  return { ids: ids, failed: failed };
}

function endMany(store, hostId, ids) {
  log.debug('Entering endMany().');
  let failed = null;
  for (let i = 0; i < ids.length; i += 1) {
    const ended = store.endSession(hostId, ids[i]);
    if (!ended || ended.ok !== true || !ended.session ||
        ended.session.live !== false ||
        ended.session.id !== ids[i]) {
      failed = ended;
      break;
    }
  }
  log.debug('Leaving endMany().');
  return failed;
}

function counts(store, hostId) {
  log.debug('Entering counts().');
  const got = store.get(hostId);
  const reported = store.report(hostId);
  const host = got && got.ok ? got.host : null;
  const report = reported && reported.ok ? reported.host : null;
  log.debug('Leaving counts().');
  return { host: host, report: report };
}

function administration(t) {
  log.debug('Entering administration().');
  const store = fresh();
  const other = fresh();
  const body = {
    displayName: 'Gateway',
    owners: [ALICE],
    clientId: CLIENT,
    administrator: true,
    id: 'chosen-by-the-body',
    realm: 'other-realm',
    authenticated: true,
    sessionId: 'from-create',
    live: 4,
    unique: 4
  };
  expect(t, store.create(person(ALICE), body), 'STS-AGENT-0246',
    ADMIN_CREATE, '1a. an owner is not an administrator and cannot ' +
    'create a host');
  expect(t, store.create('the-admin', body), 'STS-AGENT-0246',
    ADMIN_CREATE, '1b. a made-up administrator name cannot create');
  const fake = person(ADMIN, { name: 'admin' });
  fake.administrator = 'true';
  expect(t, store.create(fake, body), 'STS-AGENT-0246', ADMIN_CREATE,
    '1c. the string true is not the administrator fact');
  expect(t, store.create(admin(), null), 'STS-AGENT-0245', NAME_HOST,
    '1d. a create with no body is refused');
  expect(t, store.create(admin(), { owners: [ALICE] }),
    'STS-AGENT-0245', NAME_HOST,
    '1e. a create with no display name is refused');
  expect(t, store.create(admin(), { displayName: 'Gateway' }),
    'STS-AGENT-0249', NAME_OWNER,
    '1f. a create with no owner is refused');
  expect(t, store.create(admin(), {
    displayName: 'Gateway', owners: ['alice']
  }), 'STS-AGENT-0249', NAME_OWNER_DN,
    '1g. a username is not an owner');
  t.check(store.find('').length === 0 &&
    other.find('').length === 0,
    '1h. a refused create leaves no host',
    String(store.find('').length));
  const made = store.create(admin(), body);
  const host = made && made.ok ? made.host : null;
  t.check(made && made.ok === true && host &&
    host.displayName === 'Gateway' &&
    host.owners.length === 1 && host.owners[0] === ALICE &&
    host.clientId === CLIENT && host.realm === 'default' &&
    host.live === 0 && host.unique === 0 &&
    host.id !== 'chosen-by-the-body' && host.id !== CLIENT &&
    host.id !== ALICE && host.id !== 'Gateway' &&
    /^[0-9a-f-]{36}$/.test(host.id) &&
    !made.token && !made.access_token && !made.agent &&
    !host.securityPolicy && other.find('').length === 0,
    '1i. an administrator creates a host, and the body does not ' +
      'choose the id, the realm, or a session',
    JSON.stringify(made));
  expect(t, store.reportSession(host.id, 'from-create'),
    'STS-AGENT-0248', NO_SESSION,
    '1j. a session id on the create body is not a session');
  host.owners.push('cn=Evil,ou=people,dc=example,dc=com');
  host.live = 9;
  const reread = store.get(host.id);
  t.check(reread.ok === true && reread.host.owners.length === 1 &&
    reread.host.owners[0] === ALICE && reread.host.live === 0 &&
    reread.host.unique === 0,
    '1k. a returned host cannot change the record',
    JSON.stringify(reread));
  expect(t, store.delete(person(ALICE), host.id), 'STS-AGENT-0247',
    ADMIN_DELETE, '1l. the owner cannot delete the host');
  t.check(store.get(host.id).ok === true,
    '1m. a refused delete leaves the host',
    JSON.stringify(store.get(host.id)));
  const removed = store.delete(admin(), host.id);
  expect(t, store.get(host.id), 'STS-AGENT-0248', NO_HOST,
    '1n. an administrator deletes the host');
  t.check(removed && removed.ok === true && removed.id === host.id &&
    store.find('').length === 0 &&
    other.find('').length === 0,
    '1o. the deleted host is gone from this store only',
    JSON.stringify(removed));
  expect(t, store.delete(admin(), ''), 'STS-AGENT-0245', NAME_HOST,
    '1p. delete with no id is refused');
  expect(t, store.get(), 'STS-AGENT-0245', NAME_HOST,
    '1q. get with no id is refused');
  expect(t, store.get('no-such-host'), 'STS-AGENT-0248', NO_HOST,
    '1r. an unknown host is not a record');
  const selfOwned = store.create(admin(), {
    displayName: 'Admin owned',
    owners: [ADMIN, ADMIN],
    application: 'admin-owned'
  });
  t.check(selfOwned && selfOwned.ok === true &&
    selfOwned.host.owners.length === 1 &&
    selfOwned.host.owners[0] === ADMIN,
    '1s. an administrator may create a host they alone own',
    JSON.stringify(selfOwned && selfOwned.host));
  if (selfOwned && selfOwned.ok) {
    store.delete(admin(), selfOwned.host.id);
  }
  expect(t, store.create(admin(), {
    displayName: 'Nobody', owners: []
  }), 'STS-AGENT-0249', NAME_OWNER,
    '1t. an empty owners list on create names an owner');
  log.debug('Leaving administration().');
}

function configuration(t) {
  log.debug('Entering configuration().');
  const store = fresh();
  const made = makeHost(store, [OPS], { operators: [DUTY] });
  t.check(made.ok === true, '2 precondition: the group-owned host ' +
    'was created', JSON.stringify(made));
  const id = made.host.id;
  const cara = person(CARA, {
    groups: ['CN=Ops, OU=Groups, DC=Example, DC=Com'],
    name: 'cara'
  });
  const renamed = store.update(cara, id, {
    displayName: 'Gateway West',
    roles: ['gateway'],
    securityPolicy: 'off',
    groups: [DUTY]
  });
  t.check(renamed.ok === true &&
    renamed.host.displayName === 'Gateway West' &&
    renamed.host.roles.length === 1 &&
    renamed.host.roles[0] === 'gateway' &&
    renamed.host.owners.length === 1 &&
    renamed.host.owners[0] === OPS &&
    !renamed.host.securityPolicy &&
    renamed.host.live === 0 && renamed.host.unique === 0,
    '2a. a group owner configures the host, and a policy field is ' +
      'not stored',
    JSON.stringify(renamed));
  expect(t, store.update(person(DANA, {
    groups: ['CN=Duty, OU=Groups, DC=Example, DC=Com']
  }), id, { owners: [DANA] }), 'STS-AGENT-0250', OP_OWNERS,
    '2b. a member of an operator group cannot change owners');
  const operators = store.update(cara, id, { operators: [BOB] });
  t.check(operators.ok === true &&
    operators.host.operators.length === 1 &&
    operators.host.operators[0] === BOB,
    '2c. a group owner may assign an operator',
    JSON.stringify(operators));
  const byName = store.update(person('', { name: 'alice' }), id,
    { displayName: 'By the token name' });
  expect(t, byName, 'STS-AGENT-0254', NO_CONFIGURE,
    '2d. a username is not the owner');
  const byPersonal = store.update(person(CARA, { name: 'Ops' }), id,
    { displayName: 'By a personal name' });
  expect(t, byPersonal, 'STS-AGENT-0254', NO_CONFIGURE,
    '2e. a personal name is not the group that owns the host');
  const tokenDn = store.update(person('', {
    name: 'CN=Ops,OU=Groups,DC=Example,DC=Com',
    sub: 'urn:uuid:cara'
  }), id, { displayName: 'Token DN' });
  t.check(tokenDn.ok === true &&
    tokenDn.host.displayName === 'Token DN',
    '2f. a token whose name is the owner DN may configure',
    JSON.stringify(tokenDn));
  const stranger = store.update(person(DANA), id, {
    displayName: 'Stolen',
    groups: [OPS],
    administrator: true
  });
  expect(t, stranger, 'STS-AGENT-0254', NO_CONFIGURE,
    '2g. groups and administrator on the body do not grant ' +
    'configuration');
  t.check(store.get(id).host.displayName === 'Token DN',
    '2h. a refused update does not rename the host',
    store.get(id).host.displayName);
  const added = store.update(cara, id, { owners: [OPS, ALICE] });
  t.check(added.ok === true && added.host.owners.length === 2,
    '2i. a group owner may add an owner',
    JSON.stringify(added.host.owners));
  expect(t, store.update(person(BOB), id, {
    displayName: 'Operator rename',
    owners: [BOB]
  }), 'STS-AGENT-0250', OP_OWNERS,
    '2j. an operator who also sends a new name does not change ' +
    'either');
  t.check(store.get(id).host.displayName === 'Token DN' &&
    store.get(id).host.owners.length === 2,
    '2k. the operator\'s refused body left the host as it was',
    JSON.stringify(store.get(id).host));
  const opName = store.update(person(BOB), id,
    { displayName: 'Operator may rename' });
  t.check(opName.ok === true &&
    opName.host.displayName === 'Operator may rename' &&
    opName.host.owners.length === 2,
    '2l. an operator may change configuration that is not the ' +
      'owners or the operators',
    JSON.stringify(opName.host));
  expect(t, store.update(person(BOB), id, { operators: [BOB, DANA] }),
    'STS-AGENT-0251', OP_OPERATORS,
    '2m. an operator cannot change the operators');
  t.check(store.get(id).host.operators.length === 1 &&
    store.get(id).host.operators[0] === BOB,
    '2n. the operator list is unchanged',
    JSON.stringify(store.get(id).host.operators));
  log.debug('Leaving configuration().');
}

function onlyTheCaller(t) {
  log.debug('Entering onlyTheCaller().');
  const store = fresh();
  const made = makeHost(store, [ALICE, BOB], { operators: [ALICE] });
  t.check(made.ok === true, '3 precondition: two owners',
    JSON.stringify(made));
  const id = made.host.id;
  expect(t, store.update(person(ALICE), id, { owners: [ALICE] }),
    'STS-AGENT-0252', ONLY_CALLER,
    '3a. an owner cannot set owners to only themselves');
  expect(t, store.update(person(ALICE), id, { owners: ALICE }),
    'STS-AGENT-0252', ONLY_CALLER,
    '3b. a single owners string that is the caller is refused');
  expect(t, store.update(admin(), id, { owners: [ADMIN] }),
    'STS-AGENT-0252', ONLY_CALLER,
    '3c. an administrator cannot set owners to only themselves');
  expect(t, store.update(person(ALICE), id, {
    displayName: 'Collapsed',
    owners: [ALICE, ALICE]
  }), 'STS-AGENT-0252', ONLY_CALLER,
    '3d. duplicates of the caller are still only the caller, and ' +
    'the name is not changed');
  t.check(store.get(id).host.displayName === 'Gateway' &&
    store.get(id).host.owners.length === 2,
    '3e. the owners are still both people',
    JSON.stringify(store.get(id).host.owners));
  const kept = store.update(person(ALICE), id, {
    owners: [ALICE, BOB, DANA]
  });
  t.check(kept.ok === true && kept.host.owners.length === 3 &&
    kept.host.owners[2] === DANA,
    '3f. an owner may add someone, which is not only the caller',
    JSON.stringify(kept.host.owners));
  log.debug('Leaving onlyTheCaller().');
}

function lastOwner(t) {
  log.debug('Entering lastOwner().');
  const store = fresh();
  const made = makeHost(store, [ALICE]);
  t.check(made.ok === true, '4 precondition: one owner',
    JSON.stringify(made));
  const id = made.host.id;
  expect(t, store.update(person(ALICE), id, { owners: [] }),
    'STS-AGENT-0253', LAST_OWNER,
    '4a. an empty owners list is refused');
  expect(t, store.update(person(ALICE), id, { owners: ['   '] }),
    'STS-AGENT-0253', LAST_OWNER,
    '4b. a blank owner is not a remaining owner');
  expect(t, store.update(admin(), id, { owners: [] }),
    'STS-AGENT-0253', LAST_OWNER,
    '4c. an administrator cannot remove the last owner');
  t.check(store.get(id).host.owners.length === 1 &&
    store.get(id).host.owners[0] === ALICE,
    '4d. the last owner is still there',
    JSON.stringify(store.get(id).host.owners));
  const replaced = store.update(person(ALICE), id, { owners: [BOB] });
  t.check(replaced.ok === true && replaced.host.owners.length === 1 &&
    replaced.host.owners[0] === BOB,
    '4e. the last owner may be replaced by a different person',
    JSON.stringify(replaced.host.owners));
  expect(t, store.update(person(ALICE), id, { displayName: 'No' }),
    'STS-AGENT-0254', NO_CONFIGURE,
    '4f. the person who was replaced is no longer an owner');
  const cara = person(CARA, { groups: [OPS] });
  const grouped = makeHost(store, [OPS], { clientId: 'grouped' });
  expect(t, store.update(cara, grouped.host.id, { owners: [CARA] }),
    'STS-AGENT-0252', ONLY_CALLER,
    '4g. a group owner cannot become the only owner');
  const still = store.update(cara, grouped.host.id, { owners: [OPS] });
  t.check(still.ok === true && still.host.owners.length === 1 &&
    still.host.owners[0] === OPS &&
    still.host.displayName === 'Gateway',
    '4h. a group owner may keep the group, which is not the caller',
    JSON.stringify(still.host));
  log.debug('Leaving lastOwner().');
}

function listCap(t) {
  log.debug('Entering listCap().');
  const store = fresh();
  const owners = [];
  for (let i = 0; i < 65; i += 1) {
    owners.push('cn=P' + i + ',ou=people,dc=example,dc=com');
  }
  expect(t, store.create(admin(), {
    displayName: 'Wide', owners: owners
  }), 'STS-AGENT-0249', TOO_MANY,
    '5a. more than 64 owners is refused');
  t.check(store.find('').length === 0,
    '5b. the refused list did not create a host',
    String(store.find('').length));
  owners.pop();
  const made = store.create(admin(), {
    displayName: 'Wide', owners: owners, application: 'wide'
  });
  t.check(made.ok === true && made.host.owners.length === 64,
    '5c. 64 owners are stored',
    made.ok ? String(made.host.owners.length) : JSON.stringify(made));
  log.debug('Leaving listCap().');
}

function sessions(t) {
  log.debug('Entering sessions().');
  const store = fresh();
  const made = makeHost(store, [ALICE]);
  t.check(made.ok === true, '6 precondition: a host',
    JSON.stringify(made));
  const id = made.host.id;
  expect(t, store.openSession('sess-only'), 'STS-AGENT-0257',
    STRING_ALONE, '6a. a string alone does not open a session');
  expect(t, store.openSession(id, 'sess-only'), 'STS-AGENT-0257',
    STRING_ALONE, '6b. a session id string does not open a session');
  expect(t, store.openSession(id), 'STS-AGENT-0257', STRING_ALONE,
    '6c. the host id alone does not open a session');
  expect(t, store.openSession({
    authenticated: true, sessionId: 'no-host'
  }), 'STS-AGENT-0245', NAME_HOST,
    '6d. evidence with no host does not open a session');
  const before = counts(store, id);
  expect(t, store.openSession(id, {
    mechanism: 'urn:ietf:params:oauth:grant-type:device_code',
    sessionId: 'device-1'
  }), 'STS-AGENT-0256', BODY_SESSION,
    '6e. a device-grant label and a session id, without ' +
    'authentication, are refused');
  expect(t, store.openSession(id, {
    authenticated: false, sessionId: 'device-1'
  }), 'STS-AGENT-0256', BODY_SESSION,
    '6f. authenticated false does not take the session id');
  expect(t, store.openSession(id, {
    authenticated: 'true', sessionId: 'device-1'
  }), 'STS-AGENT-0256', BODY_SESSION,
    '6g. the string true is not authenticated');
  expect(t, store.openSession(id, { authenticated: false }),
    'STS-AGENT-0255', NOT_AUTH,
    '6h. missing authentication with no session id is refused');
  expect(t, store.openSession(id, null), 'STS-AGENT-0255', NOT_AUTH,
    '6i. a missing evidence object is refused');
  expect(t, store.openSession('no-such-host', {
    authenticated: true, sessionId: 'ghost'
  }), 'STS-AGENT-0248', NO_HOST,
    '6j. an unknown host is not created by opening a session');
  t.check(before.host.live === 0 && before.host.unique === 0 &&
    store.find('').length === 1 &&
    counts(store, id).host.live === 0 &&
    counts(store, id).host.unique === 0,
    '6k. none of those refusals counted a session',
    JSON.stringify(counts(store, id)));
  expect(t, store.reportSession(id, 'device-1'), 'STS-AGENT-0248',
    NO_SESSION, '6l. the refused session id is not live');
  const opened = store.openSession(id, {
    authenticated: true,
    mechanism: 'urn:ietf:params:oauth:grant-type:device_code',
    sessionId: 'device-1',
    clientId: CLIENT
  });
  t.check(opened.ok === true && opened.session.id === 'device-1' &&
    opened.session.live === true && opened.host.live === 1 &&
    opened.host.unique === 1 && !opened.token &&
    !opened.access_token && !opened.agent,
    '6m. authenticated evidence opens one session and issues nothing',
    JSON.stringify(opened));
  expect(t, store.openSession(id, {
    authenticated: true, id: 'hidden'
  }), 'STS-AGENT-0245', NAME_SESSION,
    '6n. a different property is not the session id');
  expect(t, store.reportSession(id, 'hidden'), 'STS-AGENT-0248',
    NO_SESSION, '6o. the other property was not counted');
  log.debug('Leaving sessions().');
}

// A host is found from its index (#3271).
function search(t) {
  log.debug('Entering search().');
  const store = fresh();
  const other = fresh();
  const name = function (displayName, clientId) {
    log.debug('Entering name().');
    const made = makeHost(store, [ALICE], { displayName: displayName,
                                            clientId: clientId });
    log.debug('Leaving name().');
    return made.host.id;
  };
  const ids = { gate: name('Gateway North', 'gw-north'),
    build: name('Build Farm', 'ci.example'), han: name('北京网关', 'cn') };
  const found = function (q) {
    log.debug('Entering found().');
    const got = store.find(q);
    log.debug('Leaving found().');
    return Object.keys(ids).filter((key) => got.indexOf(ids[key]) >= 0)
      .join();
  };
  const asked = [['', 'gate,build,han'], ['gate', 'gate'],
    ['NORTH gat', 'gate'], ['gw', 'gate'], ['ateway', ''],
    ['gate farm', ''], ['example', 'build'], ['北京', 'han'], ['网', 'han'],
    ['!!', ''], [ids.build, 'build'], ['x'.repeat(5000), '']];
  const wrong = asked.filter((row) => found(row[0]) !== row[1]);
  t.check(wrong.length === 0, '10a. a host is found by the starts of its ' +
    'words, by its client and by its whole id', JSON.stringify(wrong));
  const get = store.deps.hosts.get;
  let read = 0;
  store.deps.hosts.get = function (key) {
    read += 1;
    return get.apply(this, [key]);
  };
  store.find('');
  store.find('gate');
  store.deps.hosts.get = get;
  t.check(read <= 1, '10b. and no host is read for it', String(read));
  store.update(admin(), ids.gate, { displayName: 'Harbor' });
  t.check(found('gateway') === '' && found('harb') === 'gate' &&
    found('gw') === 'gate' && other.find('').length === 0,
    '10c. a host that is renamed is found by its new name');
  store.delete(admin(), ids.build);
  t.check(found('build') === '' && found('') === 'gate,han' &&
    store.reports([ids.build, ids.han]).length === 1,
    '10d. and one that is deleted is not found');
  log.debug('Leaving search().');
}

// What a page shows of a host's live sessions (#3271).
function listing(t) {
  log.debug('Entering listing().');
  const store = fresh();
  const id = makeHost(store, [ALICE]).host.id;
  const other = makeHost(store, [BOB], { clientId: 'second' }).host.id;
  store.openSession(id, evidence('one'));
  store.openSession(id, evidence('two'));
  store.openSession(other, evidence('three'));
  const listed = store.liveSessions(id).map((row) => row.id).sort().join();
  store.endSession(id, 'one');
  const after = store.liveSessions(id);
  t.check(listed === 'one,two' && after.length === 1 &&
    after[0].id === 'two' && store.liveSessions(other).length === 1,
    '10e. the live sessions of a host are its own, without the ended ones',
    JSON.stringify([listed, after]));
  t.check(Object.keys(after[0]).sort().join() === 'how,id,openedAt,usedAt',
    '10f. and say how and when, and hold no token', JSON.stringify(after[0]));
  log.debug('Leaving listing().');
}

function counters(t) {
  log.debug('Entering counters().');
  const store = fresh();
  const made = makeHost(store, [ALICE]);
  const other = makeHost(store, [BOB], { clientId: 'second' });
  t.check(made.ok === true && other.ok === true,
    '7 precondition: two hosts', JSON.stringify([made, other]));
  const id = made.host.id;
  const second = other.host.id;
  const first = store.openSession(id, evidence('s1'));
  const repeat = store.openSession(id, evidence('s1'));
  t.check(first.ok === true && repeat.ok === true &&
    repeat.host.live === 1 && repeat.host.unique === 1 &&
    repeat.session.id === 's1',
    '7a. a repeat id does not increase live or unique',
    JSON.stringify(repeat.host));
  const next = store.openSession(id, evidence('s2'));
  t.check(next.ok === true && next.host.live === 2 &&
    next.host.unique === 2 &&
    counts(store, second).host.live === 0 &&
    counts(store, second).host.unique === 0,
    '7b. a second session increases live and unique, and the other ' +
      'host stays at zero',
    JSON.stringify(next.host));
  const ended = store.endSession(id, 's1');
  const after = counts(store, id);
  t.check(ended.ok === true && ended.session.live === false &&
    ended.host.live === 1 && ended.host.unique === 2 &&
    after.report.live === 1 && after.report.unique === 2 &&
    after.report.ended === 1 && after.report.oldestEnded === 's1',
    '7c. ending a session decreases live and leaves unique',
    JSON.stringify(after));
  expect(t, store.endSession(id, 's1'), 'STS-AGENT-0248', NOT_LIVE,
    '7d. ending a session that is not live is refused');
  t.check(counts(store, id).host.live === 1 &&
    counts(store, id).host.unique === 2,
    '7e. the refused end did not change the counters',
    JSON.stringify(counts(store, id).host));
  const again = store.openSession(id, evidence('s1'));
  t.check(again.ok === true && again.host.live === 2 &&
    again.host.unique === 2,
    '7f. opening an ended id again increases live and not unique',
    JSON.stringify(again.host));
  const clientOnly = store.openSession(id, {
    authenticated: true, clientId: CLIENT
  });
  expect(t, clientOnly, 'STS-AGENT-0258', CLIENT_ID,
    '7g. a client id with no session id is not a session');
  expect(t, store.openSession(id, {
    authenticated: true, sessionId: CLIENT
  }), 'STS-AGENT-0258', CLIENT_ID,
    '7h. the host\'s client id is not a session id');
  expect(t, store.openSession(id, {
    authenticated: true, sessionId: 'same', clientId: 'same'
  }), 'STS-AGENT-0258', CLIENT_ID,
    '7i. a session id that is the body\'s client id is not counted');
  expect(t, store.reportSession(id, CLIENT), 'STS-AGENT-0248',
    NO_SESSION, '7j. the client id is not in the unique set');
  expect(t, store.reportSession(id, 'same'), 'STS-AGENT-0248',
    NO_SESSION, '7k. the paired client id is not in the unique set');
  t.check(counts(store, id).host.live === 2 &&
    counts(store, id).host.unique === 2 &&
    counts(store, second).host.unique === 0,
    '7l. the client-id refusals left both hosts\' counters',
    JSON.stringify(counts(store, id).host));
  const noted = store.update(person(ALICE), id, {
    displayName: 'Still', live: 0, unique: 0, clientId: 'other-client'
  });
  t.check(noted.ok === true && noted.host.displayName === 'Still' &&
    noted.host.live === 2 && noted.host.unique === 2 &&
    noted.host.clientId === 'other-client',
    '7m. counters on the update body do not reset the host',
    JSON.stringify(noted.host));
  const onSecond = store.openSession(second, evidence('s1'));
  t.check(onSecond.ok === true && onSecond.host.live === 1 &&
    onSecond.host.unique === 1 &&
    counts(store, id).host.unique === 2,
    '7n. the same session id on another host is that host\'s own ' +
      'counter',
    JSON.stringify(onSecond.host));
  log.debug('Leaving counters().');
}

function liveCap(t) {
  log.debug('Entering liveCap().');
  const store = fresh();
  const made = makeHost(store, [ALICE]);
  t.check(made.ok === true, '8 precondition: a host',
    JSON.stringify(made));
  const id = made.host.id;
  const filled = openMany(store, id, 1000, 'live');
  t.check(!filled.failed && filled.ids.length === 1000 &&
    counts(store, id).host.live === 1000 &&
    counts(store, id).host.unique === 1000,
    '8a. a host holds 1000 live sessions',
    filled.failed ? JSON.stringify(filled.failed) :
      String(filled.ids.length));
  expect(t, store.openSession(id, evidence('live-1000')),
    'STS-AGENT-0259', LIVE_FULL,
    '8b. the 1001st live session is refused');
  t.check(counts(store, id).host.live === 1000 &&
    counts(store, id).host.unique === 1000,
    '8c. the refused open did not take a slot',
    JSON.stringify(counts(store, id).host));
  expect(t, store.reportSession(id, 'live-1000'), 'STS-AGENT-0248',
    NO_SESSION, '8d. the refused id is not counted');
  const freed = store.endSession(id, filled.ids[0]);
  const reused = store.openSession(id, evidence('live-1000'));
  t.check(freed.ok === true && freed.host.live === 999 &&
    reused.ok === true && reused.host.live === 1000 &&
    reused.host.unique === 1001,
    '8e. ending a session frees the cap',
    JSON.stringify(reused && reused.host));
  const liveNow = filled.ids.slice(1).concat(['live-1000']);
  const ended = endMany(store, id, liveNow);
  const after = counts(store, id);
  t.check(!ended && after.host.live === 0 && after.host.unique === 1001 &&
    after.report.ended === 1001,
    '8f. ended sessions leave the live set and stay in unique',
    ended ? JSON.stringify(ended) : JSON.stringify(after.host));
  const freshOpen = store.openSession(id, evidence('after-end'));
  t.check(freshOpen.ok === true && freshOpen.host.live === 1 &&
    freshOpen.host.unique === 1002 &&
    freshOpen.session.live === true,
    '8g. a new authenticated open succeeds after ended sessions are ' +
      'dropped from the live set',
    JSON.stringify(freshOpen && freshOpen.host));
  log.debug('Leaving liveCap().');
}

function uniqueCap(t) {
  log.debug('Entering uniqueCap().');
  const store = fresh();
  const made = makeHost(store, [ALICE]);
  t.check(made.ok === true, '9 precondition: a host',
    JSON.stringify(made));
  const id = made.host.id;
  const keep = store.openSession(id, evidence('keep'));
  const ids = [];
  let failed = null;
  for (let i = 0; i < 4999; i += 1) {
    const sessionId = 'old-' + i;
    const opened = store.openSession(id, evidence(sessionId));
    const endedOne = opened && opened.ok === true ?
      store.endSession(id, sessionId) : null;
    if (!opened || opened.ok !== true || !endedOne ||
        endedOne.ok !== true || !endedOne.host ||
        endedOne.host.live !== 1 ||
        endedOne.host.unique !== i + 2) {
      failed = endedOne || opened;
      break;
    }
    ids.push(sessionId);
  }
  const full = counts(store, id);
  t.check(keep.ok === true && !failed && ids.length === 4999 &&
    full.host.live === 1 && full.host.unique === 5000 &&
    full.report.ended === 4999 &&
    full.report.oldestEnded === ids[0] &&
    store.reportSession(id, 'keep').live === true,
    '9a. 5000 session ids, one of them still live',
    failed ? JSON.stringify(failed) :
      JSON.stringify(full && full.host));
  const extra = store.openSession(id, evidence('fresh-id'));
  const now = counts(store, id);
  const dropped = store.reportSession(id, ids[0]);
  const kept = store.reportSession(id, ids[1]);
  const still = store.reportSession(id, 'keep');
  t.check(extra.ok === true && extra.session.live === true &&
    now.host.live === 2 && now.host.unique === 5001 &&
    now.report.oldestEnded === ids[1] &&
    dropped.ok === false && dropped.live !== true &&
    kept.ok === true && kept.counted === true && kept.live === false &&
    still.ok === true && still.live === true && still.counted === true,
    '9b. past 5000, the oldest ended id is dropped, the live id ' +
      'stays, and the count of sessions does not fall',
    JSON.stringify({
      extra: extra && extra.ok,
      live: now.host && now.host.live,
      unique: now.host && now.host.unique,
      oldest: now.report && now.report.oldestEnded,
      dropped: dropped && dropped.ok,
      kept: kept && kept.live,
      still: still && still.live
    }));
  const repeated = store.openSession(id, evidence(ids[1]));
  const after = counts(store, id);
  t.check(repeated.ok === true && repeated.host.live === 3 &&
    repeated.host.unique === 5001 &&
    after.report.oldestEnded === ids[2],
    '9c. a repeat of an ended id that is still counted does not ' +
      'increase unique',
    JSON.stringify(repeated && repeated.host));
  log.debug('Leaving uniqueCap().');
}

function run(t) {
  log.debug('Entering run().');
  t.log.info('=== 1. an administrator creates and deletes ===');
  administration(t);
  t.log.info('=== 2. an owner configures, an operator does not ===');
  configuration(t);
  t.log.info('=== 3. owners that are only the caller ===');
  onlyTheCaller(t);
  t.log.info('=== 4. the last owner stays ===');
  lastOwner(t);
  t.log.info('=== 5. the owner list is bounded ===');
  listCap(t);
  t.log.info('=== 6. a session is not a string ===');
  sessions(t);
  t.log.info('=== 7. live and unique counters ===');
  search(t);
  listing(t);
  counters(t);
  t.log.info('=== 8. the live cap ===');
  liveCap(t);
  t.log.info('=== 9. the unique set drops the oldest ended id ===');
  uniqueCap(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_hosts',
  describe: 'Agent hosts (#3028): an administrator creates and ' +
    'deletes, an owner configures, and a session is counted only ' +
    'when the server has authenticated it',
  run: run
};
