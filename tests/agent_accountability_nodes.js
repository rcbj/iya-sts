// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_accountability_nodes.js
//
// ===========================================================================
// THE SIGNED ACCOUNTABILITY RECORD, FROM TWO NODES AND TWO LIVES (#3028).
//
// This process and another node over the real minted store. The person signs
// through /account-api and an administrator reads through /admin-api, so in
// product two processes answer them.
//
//   A  every agent store of the source is declared when the service loads.
//      One that is declared at its first use hears no other process before
//      that, and is not restored at the start
//   B  a record signed at the other node is the record here, in a process
//      that nobody had asked for it
//   C  a record signed here is the record after a restart on the same store
// ===========================================================================

const fs = require('fs');
const path = require('path');
const harness = require('./tools/two_node_store');
const restarted = require('./tools/restarted_store');

const log = require('bunyan').createLogger({
  name: 'agent_accountability_nodes',
  level: process.env.LOG_LEVEL || 'info' });

const ASSERTIONS = 6;
const RESTART_ASSERTIONS = 4;
const ROOT = path.join(__dirname, '..');
const HANDLE = 'agents.accountability';
const RECORD = 'record';
const SIGNER = 'uid=ada,ou=users,dc=example,dc=net';
const AWAY = /^(node_modules|tests|companion|debugger|deploy|docs|models|sdk)$/;

// Every handle the source gives an agent store, with the file that does.
function declaredIn(dir, out) {
  log.debug('Entering declaredIn().');
  fs.readdirSync(dir, { withFileTypes: true }).forEach(function (one) {
    const file = path.join(dir, one.name);
    if (one.isDirectory()) {
      if (one.name[0] !== '.' && !AWAY.test(one.name)) {
        declaredIn(file, out);
      }
    } else if (/\.js$/.test(one.name)) {
      const re = /^[^\n/]*\bpersist:\s*'((?:agents|risk\.agent)[A-Za-z.]+)'/gm;
      const text = fs.readFileSync(file, 'utf8');
      for (const found of text.matchAll(re)) {
        out.set(found[1], path.relative(ROOT, file));
      }
    }
  });
  log.debug('Leaving declaredIn().');
  return out;
}

async function body(t, node) {
  log.debug('Entering body().');
  require('../common/protocol_stack');
  const held = new Set(require('../common/realms').handles().map(
    function (row) {
      return row.handle;
    }));
  const wanted = declaredIn(ROOT, new Map());
  const late = Array.from(wanted).filter(function (one) {
    return !held.has(one[0]);
  });
  t.check(wanted.size > 10 && wanted.has(HANDLE),
    'A. the scan found the stores', String(wanted.size));
  t.equal(late.map(function (one) {
    return one.join(' in ');
  }).join(', '), '', 'A. each is declared when the service loads');

  const id = 'signed-at-the-other-node';
  const helpers = require('../common/helpers');
  const statement = await helpers.signJwtAsOffLoop({ id: id, digest: 'd-1',
    agents: 1, signer: SIGNER, signedAt: '2026-01-01T00:00:00.000Z' },
  require('../common/signature_policy').defaultJoseAlg(), null, {});
  await node.take([{ handle: HANDLE, realm: 'default', origin: 'node-a',
    kind: 'minted', name: RECORD, body: JSON.stringify({ id: RECORD,
      recordId: id, statement: statement, digest: 'd-1', agents: {} }) }]);
  // The first question this process is asked about the record.
  const seen = await require('../common/agent_accountability').view(
    { check: 'true' });
  t.check(!!seen.record, 'B. the record of the other node is there',
    JSON.stringify(seen).slice(0, 300));
  t.equal(seen.record && seen.record.signer, SIGNER, 'B. with who signed it');
  t.equal(seen.check.state, 'changed',
    'B. and is compared with the agents of now');
  t.equal(seen.check.removed, 1, 'B. one of which is gone');
  log.debug('Leaving body().');
}

async function signed(t, store) {
  log.debug('Entering signed().');
  require('../common/protocol_stack');
  await store.start();
  const record = require('../common/agent_accountability');
  // What sign() writes, without the question who may: no person here has a
  // passkey.
  const done = await new record.AgentAccountability().write(
    { dn: SIGNER, name: 'ada' }, (await record.check()).digest, {});
  t.equal(done.ok, true, 'C. a record is signed');
  await store.stop();
  t.equal(store.kept(HANDLE), 1, 'C. and is in the store');
  log.debug('Leaving signed().');
}

async function startedAgain(t, store) {
  log.debug('Entering startedAgain().');
  require('../common/protocol_stack');
  await store.start();
  const seen = await require('../common/agent_accountability').view(
    { check: 'true' });
  t.equal(seen.check.state, 'signed', 'C. after a restart it is signed');
  t.equal(seen.record && seen.record.signer, SIGNER, 'C. by the same person');
  log.debug('Leaving startedAgain().');
}

function run(t) {
  log.debug('Entering run().');
  harness.runInChild(t, __filename, ASSERTIONS);
  restarted.runLives(t, __filename, 2, RESTART_ASSERTIONS);
  log.debug('Leaving run().');
}

if (require.main === module && process.env[harness.OUT]) {
  harness.childMain(body);
} else if (require.main === module && process.env[restarted.LIFE]) {
  restarted.childMain([signed, startedAgain]);
}

module.exports = {
  name: 'agent_accountability_nodes',
  describe: 'every agent register is declared when the service loads, and a ' +
            'record signed at one node is read at the other and after a ' +
            'restart (#3028)',
  run: run
};
