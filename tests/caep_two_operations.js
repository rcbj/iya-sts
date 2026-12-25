// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: caep_two_operations.js
//
// ===========================================================================
// TWO OPERATIONS THAT SEND CAEP EVENTS ABOUT ONE SESSION (#3295).
//
// An event is counted on the session's row once for each stream it goes to,
// after its signature. Two operations about one session therefore wrote that
// row in turn, which closed a cycle of write dependencies, and the later one
// was rolled back and answered 503 (STS-STORE-0195). The signatures are held
// here and let go one at a time, so the order is the same in every run:
//
//   A  two units send an event about one session over two streams, their
//      signatures ending in turn: both commit, and every SET is counted
//   B  a unit that rolls back after ONE of its SETs was signed: that one is
//      counted, the one signed after the rollback is not, and neither is
//      left on a queue
//
// In a CHILD: it loads the whole stack and changes settings.
// ===========================================================================

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({ name: 'caep_two_operations',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

// Shipped as source with `node -e`, so everything it needs is required inside.
function childMain() {
  const ROOT_DIR = process.env.CTO_ROOT;
  const OUT = process.env.CTO_OUT;
  const fs = require('fs');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }
  function turn() {
    return new Promise(function (r) { setImmediate(r); });
  }

  (async function () {
    require(ROOT_DIR + '/common/protocol_stack');
    const config = require(ROOT_DIR + '/common/config');
    const scope = require(ROOT_DIR + '/persistence/write_scope');
    const streams = require(ROOT_DIR + '/ssf/ssf_streams');
    const events = require(ROOT_DIR + '/ssf/ssf_events');
    const caep = require(ROOT_DIR + '/ssf/caep');
    const ssf = require(ROOT_DIR + '/ssf/ssf');
    const ISS = 'https://sts.example';
    const TYPE = events.CAEP_PREFIX + 'session-presented';
    config.setOverride('ssf.enabled', 'true');
    config.setOverride('caep.enabled', 'true');
    // This service's own receivers have streams too: only the two made here.
    streams.listStreams().forEach(function (one) {
      streams.removeStream(one.stream_id);
    });
    const two = ['one', 'two'].map(function (name) {
      return streams.createStream({ events_requested: [TYPE],
        delivery: { method: streams.DELIVERY_POLL } },
        { issuer: ISS, principal: 'cto-' + name,
          audience: 'https://receiver.example/' + name }).stream;
    });
    const waiting = function (record) {
      return streams.queueOf(record).length;
    };

    // Each signature waits here until it is let go.
    const held = [];
    const sign = events.signSet;
    events.signSet = function () {
      const given = arguments;
      return new Promise(function (go) {
        held.push(go);
      }).then(function () {
        return sign.apply(events, given);
      });
    };
    const asked = async function (count) {
      for (let i = 0; i < 2000 && held.length < count; i++) {
        await turn();
      }
      return held.length;
    };
    const totalOf = function (id) {
      return Number((caep.get(id) || {}).total) || 0;
    };
    // Lets one signature go, and waits until `done()` or for 10 seconds.
    const letGo = async function (index, done) {
      held[index]();
      const end = Date.now() + 10000;
      while (!done() && Date.now() < end) {
        await turn();
      }
    };
    const present = function (id) {
      return ssf.caepAutoEmit({ kind: 'presented', via: 'OIDC',
        session: { id: id, user: { sub: 'cto-user', username: 'cto-user' },
                   acr: '1', amr: ['pwd'] } });
    };
    const outcome = function (promise) {
      return promise.then(function () {
        return 'committed';
      }, function (e) {
        return String((e && (e.code || e.message)) || e);
      });
    };

    // ---- A. in turn --------------------------------------------------------
    const cycles = scope.unitStats().cycles;
    const first = outcome(scope.unit('first', function () {
      return present('cto-a');
    }));
    const second = outcome(scope.unit('second', function () {
      return present('cto-a');
    }));
    note(await asked(4) === 4, 'A1. two operations each have a SET to sign ' +
         'for each of two streams', String(held.length));
    // 0 and 1 are the first operation's, 2 and 3 the second's.
    const order = [0, 2, 1, 3];
    for (let i = 0; i < order.length; i++) {
      await letGo(order[i], function () {
        return totalOf('cto-a') > i || scope.unitStats().cycles > cycles;
      });
    }
    const ended = [await first, await second];
    note(ended.join() === 'committed,committed' &&
         scope.unitStats().cycles === cycles,
         'A2. signed in turn, both are kept: no STS-STORE-0195',
         ended.join() + ', cycles ' + (scope.unitStats().cycles - cycles));
    note(totalOf('cto-a') === 4 && two.every(function (one) {
      return waiting(one) === 2;
    }), 'A3. and every SET is counted and queued', totalOf('cto-a') +
         ' counted, queued ' + two.map(waiting).join());

    // ---- B. rolled back between two signatures ----------------------------
    held.length = 0;
    const undone = scope.begin('undone', null);
    const sending = scope.run(undone, function () {
      return present('cto-b');
    });
    await asked(2);
    await letGo(0, function () { return totalOf('cto-b') > 0; });
    scope.end(undone, 'abort', 'this test aborts it');
    held[1]();
    await sending;
    note(totalOf('cto-b') === 1, 'B1. of an operation rolled back between ' +
         'two signatures, the SET signed before it is counted and the other ' +
         'is not', String(totalOf('cto-b')));
    note(two.every(function (one) { return waiting(one) === 2; }),
         'B2. and neither is left on a queue', two.map(waiting).join());
    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    findings.push({ ok: false, what: 'the child ran to the end',
                    detail: (e && e.stack) || String(e) });
    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(1);
  });
}

async function run(t) {
  log.debug('Entering run().');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cto-'));
  const out = path.join(dir, 'out.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', '(' + childMain.toString() + ')()'], {
      env: Object.assign(clean, { LOG_LEVEL: 'fatal', CTO_ROOT: ROOT,
                                  CTO_OUT: out }),
      encoding: 'utf8', timeout: 180000, cwd: ROOT });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    // The child died before it wrote one, which the check below reports.
    log.debug('Caught in run(): ' + ((e && e.message) || e));
  }
  fs.rmSync(dir, { recursive: true, force: true });
  if (t.check(Array.isArray(findings), 'the child reported its findings',
              'exit ' + result.status + ' ' +
              String(result.stderr || '').slice(-800))) {
    findings.forEach(function (one) {
      t.check(one.ok, one.what, one.detail);
    });
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'caep_two_operations',
  describe: 'two operations sending CAEP events about one session over two ' +
    'streams (#3295): neither is rolled back, and a SET is counted when it ' +
    'is signed',
  run: run
};
