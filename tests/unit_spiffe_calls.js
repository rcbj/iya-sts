// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: unit_spiffe_calls.js
//
// ===========================================================================
// ONE SPIFFE gRPC CALL IS ONE UNIT OF WORK (ASVS 5.0.0 2.3.3, #1590).
//
// A gRPC answer passes neither `app.js` nor ldapjs, so until 2026-12-16 a
// call opened no unit: one that failed half way left what it had written.
// Through the real wrappers and handlers, in a child process over an ldif
// store:
//
//   A  a batch that breaks at its second entry leaves none of it, and a
//      REFUSED entry keeps the others, as SPIRE's batches answer per item
//   B  the same for a method a request worker runs (`performMethod()`)
//   C  an attestation that breaks after its join token is spent leaves no
//      agent and gives the token back, and the same token then attests; and
//      no unit is open while the evidence is verified
//   D  two agents' calls write no key in common
//   E  of twenty calls at once, the ten that break leave nothing and the ten
//      others stand
//   G  a commit that really fails rolls the call back: AttestAgent's
//      retry with the same join token attests, BatchCreateEntry's retry
//      makes one entry
//   F  a commit that fails answers UNAVAILABLE, a value the store dropped
//      INTERNAL, and a rollback with another operation UNAVAILABLE, each
//      with its code
// ===========================================================================

const childProcess = require('child_process');
const crypto = require('crypto');
const EventEmitter = require('events');
const fs = require('fs');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({ name: 'unit_spiffe_calls',
  level: process.env.LOG_LEVEL || 'info' });

const ASSERTIONS = 11;
// gRPC's status numbers.
const OK = 0;
const INTERNAL = 13;
const UNAVAILABLE = 14;

function fakeCall(request) {
  log.debug("Entering fakeCall().");
  log.debug("Leaving fakeCall().");
  return Object.assign(new EventEmitter(), {
    request: request,
    getPeer: function () {
      return 'unix:/probe';
    },
    getAuthContext: function () {
      return null;
    },
    metadata: { get: function () {
      return [];
    } }
  });
}

function unary(handlers, name, request) {
  log.debug("Entering unary(). " + name);
  log.debug("Leaving unary().");
  return new Promise(function (resolve) {
    handlers[name](fakeCall(request), function (err, reply) {
      resolve({ code: err ? err.code : OK, reply: reply,
                details: err ? err.details : '' });
    });
  });
}

function attest(handlers, token, csr) {
  log.debug("Entering attest().");
  const call = fakeCall(null);
  const answered = new Promise(function (resolve) {
    call.write = function (reply) {
      resolve({ code: OK, reply: reply });
    };
    call.end = function () {
      log.debug("The stream ended.");
    };
    call.on('error', function (err) {
      resolve({ code: err.code, details: err.details });
    });
  });
  handlers.AttestAgent(call);
  call.emit('data', { params: {
    data: { type: 'join_token', payload: Buffer.from(token) },
    params: { csr: csr } } });
  log.debug("Leaving attest().");
  return answered;
}

function entryOf(domain, name) {
  log.debug("Entering entryOf().");
  log.debug("Leaving entryOf().");
  return { spiffe_id: { trust_domain: domain, path: '/' + name },
           parent_id: { trust_domain: domain, path: '/agent' },
           selectors: [{ type: 'unix', value: 'uid:1' }] };
}

async function refusals(check) {
  log.debug("Entering refusals().");
  const rpc = require('../spiffe/spiffe_grpc');
  const errorCodes = require('../common/error_codes');
  const answers = {
    'a commit that fails': { settled: null,
      failed: Object.assign(['down'], { lost: [] }) },
    'a dropped value': { settled: null,
      failed: Object.assign([], { lost: ['a row'] }) },
    'another\'s rollback': { settled: { code: 'STS-STORE-0194', why: 'x' },
      failed: Object.assign([], { lost: [] }) }
  };
  const got = [];
  for (const which of Object.keys(answers)) {
    const barrier = {
      writePosition: function () {
        return {};
      },
      tracked: function (_at, fn) {
        return fn();
      },
      settleAnswered: function () {
        return Promise.resolve(answers[which].settled);
      },
      commitAnswered: function () {
        return Promise.resolve(answers[which].failed);
      }
    };
    const call = {};
    try {
      await new rpc.SpiffeGrpc(Object.assign(rpc.SpiffeGrpc.defaultDeps(), {
        loadClusterBarrier: function () {
          return barrier;
        }
      })).asUnit('a test', call, function () {
        return Promise.resolve(1);
      });
      got.push('answered');
    } catch (e) {
      log.debug("Caught in refusals(): " + ((e && e.message) || e));
      got.push(e.code + ' ' + errorCodes.codeOf(call));
    }
  }
  check(got.join() === [UNAVAILABLE + ' STS-SPIFFE-0159',
                        INTERNAL + ' STS-STORE-0183',
                        UNAVAILABLE + ' STS-STORE-0194'].join(),
        'F. a failed commit, a dropped value and another\'s rollback are ' +
        'each a failed call with its code', got.join());
  log.debug("Leaving refusals().");
}

async function childMain() {
  log.debug("Entering childMain().");
  const out = [];
  const check = function (ok, what, detail) {
    out.push({ ok: !!ok, what: what, detail: String(detail || '') });
  };
  try {
    const writeScope = require('../persistence/write_scope');
    const units = [];
    const begin = writeScope.begin;
    writeScope.begin = function (name, parent) {
      const unit = begin(name, parent);
      units.push(unit);
      return unit;
    };
    require('../common/protocol_stack');
    const api = require('../spiffe/spiffe_api');
    const ca = require('../spiffe/spiffe_ca');
    const rpc = require('../spiffe/spiffe_grpc');
    const registry = require('../spiffe/spiffe_registry');
    const auth = require('../spiffe/spiffe_auth');
    const claims = require('../cluster/cluster_claims');
    const x509 = require('../common/crypto_impl/x509');
    await require('../persistence/persistence').start();
    await ca.ready();
    const domain = ca.trustDomain();
    // The registry of these handlers, which breaks at a name with `break`.
    const faulty = Object.assign({}, registry, {
      createEntry: function (record) {
        if (/break/.test(record.spiffeId)) {
          throw new Error('the test broke it');
        }
        return registry.createEntry.apply(registry, arguments);
      }
    });
    let identity = auth.recordIdentity;
    const own = new api.SpiffeApi(Object.assign(
      api.SpiffeApi.defaultDeps(), { registry: faulty,
        auth: Object.assign({}, auth, { recordIdentity: function () {
          return identity.apply(auth, arguments);
        } }) }));
    const entries = own.buildEntryHandlers();
    const agents = own.buildAgentHandlers();
    const held = function (name) {
      return registry.allEntries().some(function (one) {
        return String(one.spiffeId).endsWith('/' + name);
      });
    };
    const create = function (names) {
      return unary(entries, 'BatchCreateEntry', {
        entries: names.map(function (name) {
          return name ? entryOf(domain, name) : {};
        }) });
    };

    const broke = await create(['a-one', 'a-break']);
    check(broke.code !== OK && !held('a-one'), 'A. a batch that breaks at ' +
          'its second entry leaves none of it',
          JSON.stringify([broke, held('a-one')]));
    const mixed = await create(['a-two', '', 'a-three']);
    check(mixed.code === OK && held('a-two') && held('a-three') &&
          mixed.reply.results[1].status.code !== OK, 'A. a refused entry ' +
          'keeps the others', JSON.stringify(mixed));

    const there = await rpc.performMethod('server', 'Entry.BatchCreateEntry', {
      request: { entries: [entryOf(domain, 'b-one'),
                           entryOf(domain, 'b-break')] },
      caller: null, realm: '' });
    check(there.ok === false && !held('b-one'), 'B. nor does one a request ' +
          'worker runs', JSON.stringify([there.ok, held('b-one')]));

    const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const csr = Buffer.from((await x509.certificationRequest({
      subject: 'CN=probe-agent',
      publicKeyPem: pair.publicKey.export({ type: 'spki', format: 'pem' }),
      privateKeyPem: pair.privateKey.export({ type: 'pkcs8', format: 'pem' })
    })).der);
    const tokenOf = async function () {
      return (await unary(agents, 'CreateJoinToken', { ttl: 600 }))
        .reply.value;
    };
    const token = await tokenOf();
    const before = registry.allAgents().length;
    const claim = claims.claim;
    const open = [];
    claims.claim = function (what) {
      if (what.scope === 'spiffe.join-token') {
        open.push(!!writeScope.current());
      }
      return claim.apply(claims, arguments);
    };
    identity = function () {
      throw new Error('the test broke it');
    };
    const failed = await attest(agents, token, csr);
    identity = auth.recordIdentity;
    check(failed.code !== OK && registry.allAgents().length === before,
          'C. an attestation that breaks at its end leaves no agent',
          JSON.stringify([failed, before, registry.allAgents().length]));
    const again = await attest(agents, token, csr);
    claims.claim = claim;
    check(again.code === OK && registry.allAgents().length === before + 1 &&
          open.join() === 'false,false', 'C. and gives its join token back, ' +
          'which then attests, with no unit open while it is verified',
          JSON.stringify([again.code, again.details, open]));

    const keysOf = async function (fn) {
      const from = units.length;
      const answer = await fn();
      const ids = new Set();
      units.slice(from).forEach(function (unit) {
        unit.ids.forEach(function (_at, id) {
          ids.add(id);
        });
      });
      return { ids: ids, code: answer.code };
    };
    const common = [];
    const codes = [];
    const tokens = [await tokenOf(), await tokenOf()];
    for (const pairOf of [[0, 1].map(function (n) {
      return function () {
        return create(['d-' + n]);
      };
    }), tokens.map(function (one) {
      return function () {
        return attest(agents, one, csr);
      };
    })]) {
      const one = await keysOf(pairOf[0]);
      const two = await keysOf(pairOf[1]);
      codes.push(one.code, two.code, one.ids.size > 0);
      one.ids.forEach(function (id) {
        if (two.ids.has(id)) {
          common.push(id.replace(/\0/g, ' '));
        }
      });
    }
    check(!common.length && codes.join() === '0,0,true,0,0,true',
          'D. two agents\' calls write no key in common',
          JSON.stringify([codes, common]));

    const names = Array.from({ length: 20 }, function (_none, n) {
      return 'e-' + n;
    });
    const all = await Promise.all(names.map(function (name, n) {
      return create(n % 2 ? [name, 'e-break'] : [name]);
    }));
    check(all.every(function (one, n) {
      return (one.code === OK) === !(n % 2) && held(names[n]) === !(n % 2);
    }), 'E. of twenty calls at once the ten that break leave nothing and ' +
        'take none of the others with them', JSON.stringify(
          all.map(function (one) {
            return one.code;
          })));

    // G. A commit that fails rolls the call back, so the retry is clean.
    const store = require('../persistence/persistence');
    const realAfter = store.answersAfterCommit;
    const realThrough = store.commitThrough;
    let failing = 0;
    store.answersAfterCommit = function () {
      return true;
    };
    store.commitThrough = function () {
      return Promise.resolve(realThrough.apply(store, arguments))
        .then(function (results) {
          if (failing > 0) {
            failing -= 1;
            return [{ error: 'the store did not answer, for the test' }];
          }
          return results;
        });
    };
    const counted = function (name) {
      return registry.allEntries().filter(function (one) {
        return String(one.spiffeId).endsWith('/' + name);
      }).length;
    };
    const g = [];
    try {
      const gToken = await tokenOf();
      const agentsBefore = registry.allAgents().length;
      failing = 1;
      const gFirst = await attest(agents, gToken, csr);
      const agentsBetween = registry.allAgents().length;
      const gRetry = await attest(agents, gToken, csr);
      g.push(gFirst.code, agentsBetween - agentsBefore, gRetry.code,
             registry.allAgents().length - agentsBefore);
      failing = 1;
      const cFirst = await create(['g-one']);
      const between = counted('g-one');
      const cRetry = await create(['g-one']);
      g.push(cFirst.code, between, cRetry.code, counted('g-one'));
    } finally {
      store.answersAfterCommit = realAfter;
      store.commitThrough = realThrough;
    }
    check(g.slice(0, 4).join() === [UNAVAILABLE, 0, OK, 1].join(),
          'G. AttestAgent with a join token whose commit fails is answered ' +
          'UNAVAILABLE with nothing kept, and the retry with the same ' +
          'token attests', g.join());
    check(g.slice(4).join() === [UNAVAILABLE, 0, OK, 1].join(),
          'G. BatchCreateEntry whose commit fails keeps no entry, and the ' +
          'retry makes exactly one', g.join());

    await refusals(check);
  } catch (e) {
    log.debug("Caught in childMain(): " + ((e && e.message) || e));
    check(false, 'the child threw', e && e.stack);
  }
  fs.writeSync(1, '\nRESULT ' + JSON.stringify(out) + '\n');
  log.debug("Leaving childMain().");
  process.exit(0);
}

function run(t) {
  log.debug("Entering run().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-usp-'));
  const child = childProcess.spawnSync(process.execPath, [__filename], {
    env: Object.assign({}, process.env, { UNIT_SPIFFE_CALLS_CHILD: '1',
      STS_PERSISTENCE_MODE: 'ldif', STS_PERSISTENCE_DATA_DIR: dir,
      STS_PERSISTENCE_WRITE_DELAY: '0' }),
    encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, timeout: 180000 });
  fs.rmSync(dir, { recursive: true, force: true });
  const line = /RESULT (.*)/.exec(child.stdout || '');
  const rows = line ? JSON.parse(line[1]) : [];
  rows.forEach(function (row) {
    t.check(row.ok, row.what, row.detail);
  });
  t.equal(rows.length, ASSERTIONS - 1, 'every assertion of the child ran',
          String(child.stderr || '').slice(-500));
  log.debug("Leaving run().");
}

module.exports = {
  name: 'unit_spiffe_calls',
  describe: 'a SPIFFE gRPC call that fails half way leaves nothing it wrote ' +
            '(#1590)',
  run: run
};

if (process.env.UNIT_SPIFFE_CALLS_CHILD === '1') {
  childMain();
}
