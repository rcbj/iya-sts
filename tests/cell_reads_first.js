// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: cell_reads_first.js
//
// ---------------------------------------------------------------------------
// WHAT ONE CELL ANSWERS ANOTHER RESTS ON WHAT IT STORED. The listener of the
// cells is one process's, and what it is asked about was often written by
// another process or node of its cell, so such an operation first reads what
// the cell stored (`cell_channel.ts`, `registerOp()`'s `reads`).
//
//   1. The read: what counts as done, and that it does not wait for ever.
//   2. Each operation that needs it is not run without it, and is answered
//      503 with STS-CELL-0229. One that only records something is run.
//   3. What the read brings is in the answer: a person's state, a grant, a
//      SAML session, a pushed request to delete.
//   4. The cell that asked: no answer is told apart from "not active".
//   5. EVERY operation of the service is in one of two lists here, so a new
//      one is not left unjudged.
//   6. An operation a sign-in waits for makes no read where nothing was
//      written, and makes one wherever that is not known.
//   7. `revoke-subject` fails while something it holds is not ended, keeps the
//      person until then, and answers when it is done.
//
// The operations are the real ones, reached through `answerOp()` with a
// request and a response made here; the read itself is a stand-in.
//
// In a process of its own (`tools/own_process.js`): it needs the whole stack.
// ---------------------------------------------------------------------------

delete process.env.CONFIG_FILE;

const { EventEmitter } = require('events');
const HttpStatus = require('../common/http_status');
const { ownProcess } = require('./tools/own_process');

const log = require('bunyan').createLogger({ name: 'cell_reads_first',
  level: process.env.LOG_LEVEL || 'info' });

const BEHIND = 'STS-CELL-0229';
const UUID = '5f0c0f3e-2f0a-4c7e-9d53-0a4f3f1f7a01';
// A key a pushed request is held under: a digest, never a reference.
const PUSHED = 'https://sts.example/par/somebody';

// What rests on nothing the cell stored, or is decided by the store itself:
// the reasons are in the table of `common/CLAUDE.md`.
const NO_READ = ['adopt-pushed-request', 'adopt-session', 'cell-ping',
  'cluster-summary', 'gnap-grant-moved', 'kdc-message',
  'projection-write-guarded'];

const READS = ['acme-held', 'adopt-person', 'agent-approval-answer',
  'agent-approval-notice', 'agent-approvals-waiting',
  'conditional-access-signal', 'directory-people', 'drop-pushed-request',
  'federation-link-home', 'federation-partner-signout',
  'federation-provider-notification', 'fetch-attributes', 'gnap-locate',
  'gnap-return-grant', 'gnap-surrender-grant', 'kerberos-client-standing',
  'ldap-bind', 'person-did-document', 'person-standing', 'projection-write',
  'refresh-projection', 'revoke-subject', 'saml-session-holder',
  'scim-client-act', 'scim-client-group-share', 'scim-client-summary',
  'subject-state'];

// The channel the modules registered with, which the module does not export.
function realChannel() {
  log.debug('Entering realChannel().');
  const channel = require('../common/cell_channel');
  const proto = channel.CellChannel.prototype;
  const opNames = proto.opNames;
  let found = null;
  proto.opNames = function () {
    found = this;
    return opNames.call(this);
  };
  try {
    channel.opNames();
  } finally {
    proto.opNames = opNames;
  }
  log.debug('Leaving realChannel().');
  return found;
}

// Asks an operation as cell "b" would, over no network.
function ask(channel, name, body) {
  log.debug('Entering ask(). ' + name);
  log.debug('Leaving ask().');
  return new Promise(function (resolve) {
    const req = new EventEmitter();
    req.method = 'POST';
    const res = {
      writeHead: function (status) {
        res.status = status;
      },
      end: function (text) {
        resolve({ status: res.status, body: JSON.parse(text),
                  code: require('../common/error_codes').codeOf(res) || '' });
      }
    };
    channel.answerOp('b', name, req, res);
    req.emit('data', Buffer.from(JSON.stringify(body)));
    req.emit('end');
  });
}

async function theRead(t) {
  log.debug('Entering theRead().');
  const { CellChannel } = require('../common/cell_channel');
  const store = function (syncNow) {
    return { clusterStore: () => ({}), syncNow: syncNow };
  };
  const said = [];
  for (const one of [store(async () => ({ caughtUp: true })),
    store(async () => ({ caughtUp: false, coordinating: false })),
    { clusterStore: () => null },
    store(async () => ({ caughtUp: false, coordinating: true })),
    store(() => Promise.reject(new Error('no store'))),
    store(() => new Promise(function () {}))]) {
    said.push(await CellChannel.upToDate(one, 50));
  }
  t.equal(said.join(), 'true,true,true,false,false,false',
    '1. read, nobody to hear from, no shared store; behind, no store, late');
  log.debug('Leaving theRead().');
}

async function operations(t) {
  log.debug('Entering operations().');
  const { CellChannel } = require('../common/cell_channel');
  const { CellSessions } = require('../common/cell_sessions');
  const authn = require('../authn/authn');
  const store = require('../gnap/gnap_store');
  const par = require('../oauth-oidc/par');
  require('../gnap/gnap_cells');
  require('../saml/saml_cells');
  const channel = realChannel();
  const entry = { dn: 'uid=reads-first', origin: '', attributes: {} };
  new CellSessions({ channel: () => channel,
    directory: () => ({ entryByUuid: () => entry }) }).install();

  const key = par.keyOf(PUSHED);
  const kept = { upToDate: CellChannel.upToDate,
    sessionsMatching: authn.sessionsMatching,
    holdsTokenDigest: store.holdsTokenDigest };
  let sessions = [];
  let tokens = [];
  authn.sessionsMatching = () => sessions;
  store.holdsTokenDigest = (value) => tokens.indexOf(value) >= 0;
  const asked = {
    'subject-state': { realm: '', uuid: UUID },
    'gnap-locate': { realm: '', kind: 'token', value: 'a-digest' },
    'gnap-surrender-grant': { realm: '', to: 'b', key: 'approve:nothing' },
    'gnap-return-grant': { realm: '', bundle: {} },
    'saml-session-holder': { realm: '', profile: 'saml2',
      party: 'https://sp.example', nameId: 'somebody' },
    'drop-pushed-request': { realm: '', key: key }
  };
  try {
    // --- 2.
    CellChannel.upToDate = async () => false;
    for (const name of Object.keys(asked)) {
      const got = await ask(channel, name, asked[name]);
      t.check(got.status === HttpStatus.SERVICE_UNAVAILABLE &&
        Object.keys(got.body).join() === 'error' &&
        got.body.error.indexOf(BEHIND) < 0,
      '2. ' + name + ' is not answered by a process that is behind',
      JSON.stringify(got));
    }
    const recorded = await ask(channel, 'gnap-grant-moved', { realm: '' });
    t.equal(recorded.status, HttpStatus.OK,
      '2. an operation that rests on nothing stored is run');

    // --- 3.
    CellChannel.upToDate = async () => true;
    const before = {};
    for (const name of ['subject-state', 'gnap-locate', 'saml-session-holder',
                        'drop-pushed-request']) {
      before[name] = (await ask(channel, name, asked[name])).body;
    }
    t.equal(JSON.stringify(before), JSON.stringify({
      'subject-state': { state: 'active' }, 'gnap-locate': { held: false },
      'saml-session-holder': { holds: false },
      'drop-pushed-request': { dropped: false } }),
    '3. what each says while nothing was written elsewhere');
    CellChannel.upToDate = async () => {
      // What another process of this cell had stored.
      entry.attributes = { pwdaccountlockedtime: ['000001010000Z'] };
      sessions = [{ id: 'one' }];
      tokens = ['a-digest'];
      await ask(channel, 'adopt-pushed-request',
        { realm: '', key: key, record: { clientId: 'reads-first' } });
      return true;
    };
    const after = {};
    for (const name of Object.keys(before)) {
      after[name] = (await ask(channel, name, asked[name])).body;
    }
    t.equal(JSON.stringify(after), JSON.stringify({
      'subject-state': { state: 'disabled' }, 'gnap-locate': { held: true },
      'saml-session-holder': { holds: true },
      'drop-pushed-request': { dropped: true } }),
    '3. and what each says of what the read brought');
  } finally {
    CellChannel.upToDate = kept.upToDate;
    authn.sessionsMatching = kept.sessionsMatching;
    store.holdsTokenDigest = kept.holdsTokenDigest;
  }
  log.debug('Leaving operations().');
}

// --- 4.
async function theAskingCell(t) {
  log.debug('Entering theAskingCell().');
  const cells = require('../common/cells');
  const { CellSessions } = require('../common/cell_sessions');
  const kept = { isMulti: cells.isMulti, isProjected:
    CellSessions.prototype.isProjected };
  const ops = {};
  let reply = async () => ({ state: 'active' });
  const visiting = new CellSessions({ directory: () => ({}),
    channel: () => ({ registerOp: (name, fn) => {
      ops[name] = fn;
    }, call: () => reply() }) });
  visiting.install();
  const materialize = CellSessions.materialize;
  const dematerialize = CellSessions.dematerialize;
  const authn = require('../authn/authn');
  const setSession = authn.sessions.set;
  const logout = require('../logout/logout');
  const terminate = logout.terminate;
  try {
    logout.terminate = () => ({ terminated: [] });
    cells.isMulti = () => true;
    CellSessions.prototype.isProjected = () => true;
    CellSessions.materialize = () => {};
    CellSessions.dematerialize = () => {};
    authn.sessions.set = () => {};
    ops['adopt-session']({ realm: '', session: { id: 'reads-first' },
      projection: { uuid: UUID, dn: 'uid=reads-first', name: 'reads-first',
                    home: 'b', attributes: {} } }, { peer: 'b' });
    t.equal((await visiting.confirmSubject('', 'reads-first', true)).ok, true,
      '4. home says active');
    reply = () => Promise.reject(new Error('answered 503'));
    let said = await visiting.confirmSubject('', 'reads-first', true);
    t.check(said.ok === false && said.unanswered === true,
      '4. home did not say: refused, and marked as unanswered',
      JSON.stringify(said));
    reply = async () => ({ state: 'disabled' });
    said = await visiting.confirmSubject('', 'reads-first', true);
    t.check(said.ok === false && !said.unanswered,
      '4. home says disabled: refused, and that is an answer',
      JSON.stringify(said));
  } finally {
    cells.isMulti = kept.isMulti;
    CellSessions.prototype.isProjected = kept.isProjected;
    CellSessions.materialize = materialize;
    CellSessions.dematerialize = dematerialize;
    authn.sessions.set = setSession;
    logout.terminate = terminate;
  }
  log.debug('Leaving theAskingCell().');
}

// --- 5.
async function everyOperation(t) {
  log.debug('Entering everyOperation().');
  const channel = realChannel();
  t.equal(channel.opNames().join(), NO_READ.concat(READS).sort().join(),
    '5. every operation is judged');
  const { CellChannel } = require('../common/cell_channel');
  const upToDate = CellChannel.upToDate;
  try {
    CellChannel.upToDate = async () => false;
    const answered = [];
    for (const name of READS) {
      const got = await ask(channel, name, {});
      if (got.status !== HttpStatus.SERVICE_UNAVAILABLE) {
        answered.push(name + ' ' + got.status);
      }
    }
    t.equal(answered.join(), '',
      '5. and none that needs the read is answered without it');
  } finally {
    CellChannel.upToDate = upToDate;
  }
  log.debug('Leaving everyOperation().');
}

// --- 6.
async function whatItCosts(t) {
  log.debug('Entering whatItCosts().');
  const { CellChannel } = require('../common/cell_channel');
  const pool = require('../common/request_pool');
  const cluster = require('../cluster/cluster');
  const kept = { upToDate: CellChannel.upToDate, heard: pool.writesHeard,
                 enabled: cluster.enabled };
  const channel = realChannel();
  let reads = 0;
  let heard = 7;
  let clustered = false;
  const readsFor = async function (times) {
    reads = 0;
    for (let i = 0; i < times; i += 1) {
      await ask(channel, 'ldap-bind', {});
    }
    return reads;
  };
  try {
    CellChannel.upToDate = async () => {
      reads += 1;
      return true;
    };
    pool.writesHeard = () => heard;
    cluster.enabled = () => clustered;
    t.equal(await readsFor(3), 1, '6. one read, and none while nothing is new');
    heard = 8;
    t.equal(await readsFor(2), 1, '6. a write is read once');
    heard = null;
    t.equal(await readsFor(2), 2, '6. what is not known is read');
    heard = 8;
    clustered = true;
    t.equal(await readsFor(2), 2, '6. and so is every time in a cluster');
  } finally {
    CellChannel.upToDate = kept.upToDate;
    pool.writesHeard = kept.heard;
    cluster.enabled = kept.enabled;
  }
  log.debug('Leaving whatItCosts().');
}

// --- 7.
async function theRevocation(t) {
  log.debug('Entering theRevocation().');
  const cells = require('../common/cells');
  const { CellChannel } = require('../common/cell_channel');
  const { CellSessions } = require('../common/cell_sessions');
  const authn = require('../authn/authn');
  const logout = require('../logout/logout');
  const kept = { isMulti: cells.isMulti, upToDate: CellChannel.upToDate,
    terminate: logout.terminate, set: authn.sessions.set };
  const channel = realChannel();
  const sessions = new CellSessions({ channel: () => channel });
  sessions.install();
  let failing = true;
  try {
    cells.isMulti = () => true;
    CellChannel.upToDate = async () => true;
    authn.sessions.set = () => {};
    const ended = [];
    logout.terminate = function (name, selection, opts) {
      ended.push(name);
      if (failing) {
        opts.failures.push('session:one');
      }
      return { terminated: failing ? [] : [{ id: 'session:one' }] };
    };
    await ask(channel, 'adopt-session', { realm: '',
      session: { id: 'reads-second' }, projection: { uuid: UUID,
        dn: 'uid=reads-second,' + require('../ldap/ldap_server').usersDn(),
        name: 'reads-second', home: 'b', attributes: { uid: ['reads-second'],
          objectclass: ['inetOrgPerson'], entryuuid: [UUID] } } });
    const revoke = { realm: '', uuid: UUID, reason: 'disabled' };
    let got = await ask(channel, 'revoke-subject', revoke);
    t.check(got.status === HttpStatus.INTERNAL_SERVER_ERROR &&
      sessions.isProjected('', 'uuid', UUID),
    '7. something is not ended: a failure, and the person is kept',
    JSON.stringify(got));
    failing = false;
    got = await ask(channel, 'revoke-subject', revoke);
    t.check(got.status === HttpStatus.OK && got.body.ended === 1 &&
      !sessions.isProjected('', 'uuid', UUID),
    '7. the next try ends it, says so, and the person is gone',
    JSON.stringify(got));
    got = await ask(channel, 'revoke-subject', revoke);
    t.check(got.status === HttpStatus.OK && got.body.ended === 0,
      '7. and one more finds nothing to end', JSON.stringify(got));
    t.equal(ended.join(), 'reads-second,reads-second',
      '7. each try being about the person');
  } finally {
    cells.isMulti = kept.isMulti;
    CellChannel.upToDate = kept.upToDate;
    logout.terminate = kept.terminate;
    authn.sessions.set = kept.set;
  }
  log.debug('Leaving theRevocation().');
}

async function inside(t) {
  log.debug('Entering inside().');
  // The whole stack, so that every operation there is is registered.
  require('../common/protocol_stack');
  await theRead(t);
  await operations(t);
  await theAskingCell(t);
  await everyOperation(t);
  await whatItCosts(t);
  await theRevocation(t);
  log.debug('Leaving inside().');
}

module.exports = {
  name: 'cell_reads_first',
  describe: 'an operation of another cell is answered from what this cell ' +
            'stored, or not at all',
  run: function (t) {
    return ownProcess(t, __filename, 22);
  },
  inside: inside
};
