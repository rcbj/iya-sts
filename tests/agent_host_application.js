// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_host_application.js
//
// ===========================================================================
// AN AGENT HOST NAMES AN APPLICATION, ALWAYS (#3521), in process.
//
// The real register over stores of its own, and an application register of
// four applications: `payroll` with two client ids, `billing` with one, and
// `twice-a` and `twice-b`, which both register `shared`. A host is refused
// without an application, with one the register does not have, with a client
// id that is not its application's, and with a client id no application, or
// two, register. An application belongs to one host. A host is found by any
// client id of its application. A host stored before #3521, with a client id
// and no application, is found by that client id, counts as naming the
// application that registers it, and is given that application at its next
// change, or refused there when none does.
// ===========================================================================

delete process.env.CONFIG_FILE;

const hosts = require('../common/agent_hosts');
const errorCodes = require('../common/error_codes');

const log = require('bunyan').createLogger({ name: 'agent_host_application',
  level: process.env.LOG_LEVEL || 'info' });

const ADMIN = 'cn=Admin,ou=people,dc=example,dc=com';
const OPS = 'cn=Ops,ou=groups,dc=example,dc=com';

const NAME_APPLICATION = 'Name the application the host runs, by its ' +
  'identifier.';
const NO_APPLICATION = 'No application in this realm has that identifier.';
const CLIENT_NOT_APPLICATION = 'That client id is not one of the ' +
  'application\'s.';
const CLIENT_NO_APPLICATION = 'Name the application: no application, or ' +
  'more than one, registers that client id.';
const APPLICATION_TAKEN = 'Another agent host already has that application.';

// The application register: identifier to client ids.
const APPLICATIONS = {
  payroll: ['payroll-web', 'payroll-cli'],
  billing: ['billing'],
  'twice-a': ['shared'],
  'twice-b': ['shared']
};

const codeOf = errorCodes.codeOf;

function register() {
  log.debug('Entering register().');
  const view = function (identifier) {
    return Object.prototype.hasOwnProperty.call(APPLICATIONS, identifier)
      ? { identifier: identifier,
          fields: { oauthClientId: APPLICATIONS[identifier].slice() } }
      : null;
  };
  log.debug('Leaving register().');
  return {
    get: view,
    everyForClientId: function (clientId) {
      return Object.keys(APPLICATIONS).filter(function (one) {
        return APPLICATIONS[one].indexOf(clientId) >= 0;
      }).map(view);
    }
  };
}

function fresh() {
  log.debug('Entering fresh().');
  const store = new hosts.constructor(Object.assign(
    hosts.constructor.localStores(), { applications: register }));
  log.debug('Leaving fresh().');
  return store;
}

function admin() {
  log.debug('Entering admin().');
  log.debug('Leaving admin().');
  return { dn: ADMIN, name: 'admin', sub: '', administrator: true,
           groups: [], realm: 'example' };
}

function body(extra) {
  log.debug('Entering body().');
  log.debug('Leaving body().');
  return Object.assign({ displayName: 'Host', owners: [OPS] }, extra);
}

function refused(t, result, code, sentence, what) {
  log.debug('Entering refused().');
  const errors = (result && result.errors) || [];
  t.check(result && result.ok === false && codeOf(result) === code &&
    errors.length === 1 && errors[0] === sentence, what,
  JSON.stringify(result));
  log.debug('Leaving refused().');
}

// What a host stored before #3521 is: a client id and no application.
function storedBefore(store, id) {
  log.debug('Entering storedBefore().');
  store.deps.hosts.change(id, function (copy) {
    delete copy.application;
    delete copy.revs.application;
  });
  log.debug('Leaving storedBefore().');
}

function refusals(t) {
  log.debug('Entering refusals().');
  const store = fresh();
  refused(t, store.create(admin(), body({})), 'STS-AGENT-0922',
    NAME_APPLICATION, '1a. a host with no application is refused');
  refused(t, store.create(admin(), body({ application: '  ' })),
    'STS-AGENT-0922', NAME_APPLICATION,
    '1b. and so is one whose application is empty, with no client id');
  refused(t, store.create(admin(), body({ application: 'nope' })),
    'STS-AGENT-0923', NO_APPLICATION,
    '1c. an application the register does not have is refused');
  refused(t, store.create(admin(), body({ application: 'payroll',
    clientId: 'billing' })), 'STS-AGENT-0924', CLIENT_NOT_APPLICATION,
  '1d. a client id that is another application\'s is refused');
  refused(t, store.create(admin(), body({ clientId: 'unknown' })),
    'STS-AGENT-0925', CLIENT_NO_APPLICATION,
    '1e. a client id no application registers is refused');
  refused(t, store.create(admin(), body({ clientId: 'shared' })),
    'STS-AGENT-0925', CLIENT_NO_APPLICATION,
    '1f. and one two applications register');
  refused(t, store.create(admin(), body({ application: 7 })),
    'STS-AGENT-0922', NAME_APPLICATION,
    '1g. an application that is not text is refused');
  t.check(store.deps.hosts.size() === 0, '1h. nothing was made',
    String(store.deps.hosts.size()));
  log.debug('Leaving refusals().');
}

function found(t) {
  log.debug('Entering found().');
  const store = fresh();
  const made = store.create(admin(), body({ clientId: 'payroll-cli' }));
  const id = made.ok === true ? made.host.id : '';
  t.check(made.ok === true && made.host.application === 'payroll' &&
    made.host.clientId === 'payroll-cli',
  '2a. a client id names the application that registers it',
  JSON.stringify(made));
  t.check(store.hostForClient('payroll-cli') === id &&
    store.hostForClient('payroll-web') === id,
  '2b. the host is found by every client id of its application',
  JSON.stringify([store.hostForClient('payroll-cli'),
    store.hostForClient('payroll-web')]));
  t.check(store.hostForClient('billing') === '' &&
    store.hostForClient('') === '',
  '2c. and by no other client id', '');
  t.check(JSON.stringify(store.clientIdsOf(made.host)) ===
    JSON.stringify(['payroll-web', 'payroll-cli']),
  '2d. its agents are those of every client id of the application',
  JSON.stringify(store.clientIdsOf(made.host)));
  refused(t, store.create(admin(), body({ application: 'payroll' })),
    'STS-AGENT-0926', APPLICATION_TAKEN,
    '2e. a second host for the application is refused');
  refused(t, store.create(admin(), body({ clientId: 'payroll-web' })),
    'STS-AGENT-0926', APPLICATION_TAKEN,
    '2f. and so is one by another of its client ids');
  const kept = store.update(admin(), id, { application: '' });
  t.check(kept.ok === true && kept.host.application === 'payroll',
    '2g. an empty application on an update keeps the host\'s',
    JSON.stringify(kept));
  const moved = store.update(admin(), id, { application: 'billing' });
  t.check(moved.ok === true && moved.host.application === 'billing' &&
    moved.host.clientId === '' && store.hostForClient('billing') === id &&
    store.hostForClient('payroll-cli') === '',
  '2h. moved to another application, it leaves the client id that was ' +
    'the first\'s, and is found by the second\'s', JSON.stringify(moved));
  const again = store.create(admin(), body({ application: 'payroll' }));
  t.check(again.ok === true, '2i. the first application can be named again',
    JSON.stringify(again));
  log.debug('Leaving found().');
}

function storedEarlier(t) {
  log.debug('Entering storedEarlier().');
  const store = fresh();
  const made = store.create(admin(), body({ clientId: 'payroll-cli' }));
  const id = made.ok === true ? made.host.id : '';
  storedBefore(store, id);
  t.check(store.hostForClient('payroll-cli') === id,
    '3a. a host stored before #3521 is found by its client id',
    store.hostForClient('payroll-cli'));
  t.check(store.get(id, false).ok === true &&
    store.get(id, false).host.application === '',
  '3b. and names no application', JSON.stringify(store.get(id, false)));
  refused(t, store.create(admin(), body({ application: 'payroll' })),
    'STS-AGENT-0926', APPLICATION_TAKEN,
    '3c. it holds the application that registers its client id');
  const renamed = store.update(admin(), id, { displayName: 'Renamed' });
  t.check(renamed.ok === true && renamed.host.application === 'payroll' &&
    renamed.host.displayName === 'Renamed' &&
    store.hostForClient('payroll-web') === id,
  '3d. its next change gives it that application',
  JSON.stringify(renamed));

  const orphan = store.create(admin(), body({ application: 'billing',
                                              clientId: 'billing' }));
  const other = orphan.ok === true ? orphan.host.id : '';
  storedBefore(store, other);
  store.deps.hosts.change(other, function (copy) {
    copy.clientId = 'orphan';
  });
  refused(t, store.update(admin(), other, { displayName: 'Still' }),
    'STS-AGENT-0922', NAME_APPLICATION,
    '3e. one whose client id no application registers is refused until ' +
      'an application is named');
  const named = store.update(admin(), other, { application: 'billing' });
  t.check(named.ok === true && named.host.application === 'billing' &&
    named.host.clientId === '',
  '3f. naming one is the change that is let through, and the client id ' +
    'no application has is left', JSON.stringify(named));
  log.debug('Leaving storedEarlier().');
}

function twoApplications(t) {
  log.debug('Entering twoApplications().');
  const store = fresh();
  const a = store.create(admin(), body({ application: 'twice-a' }));
  const b = store.create(admin(), body({ application: 'twice-b' }));
  t.check(a.ok === true && b.ok === true &&
    store.hostForClient('shared') === '' &&
    store.hostsOfClient('shared').length === 2,
  '4. a client id two applications register, with a host each, is on no ' +
    'one host, and a hold at either still counts',
  JSON.stringify(store.hostsOfClient('shared')));
  log.debug('Leaving twoApplications().');
}

async function run(t) {
  log.debug('Entering run().');
  t.log.info('=== 1. what is refused ===');
  refusals(t);
  t.log.info('=== 2. found by the application ===');
  found(t);
  t.log.info('=== 3. a host stored before #3521 ===');
  storedEarlier(t);
  t.log.info('=== 4. two applications with one client id ===');
  twoApplications(t);
  t.log.info('=== 5. the claim at the doors ===');
  const store = fresh();
  const made = await store.createClaimed(admin(),
    body({ clientId: 'billing' }));
  refused(t, await store.createClaimed(admin(),
    body({ application: 'billing' })), 'STS-AGENT-0926', APPLICATION_TAKEN,
  '5. the door refuses an application another host has, before it claims');
  t.check(made.ok === true, '5a. and made the first', JSON.stringify(made));
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_host_application',
  describe: 'Agent hosts (#3521): every host names an application, is ' +
    'found by any of its client ids, and one stored before is given its ' +
    'client id\'s',
  run: run
};
