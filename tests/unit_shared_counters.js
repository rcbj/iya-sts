// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: unit_shared_counters.js
//
// ===========================================================================
// REQUESTS THAT HAVE NOTHING TO DO WITH EACH OTHER WRITE NO KEY IN COMMON
// (ASVS 5.0.0 2.3.3, #1590).
//
// A write on a key another open unit wrote makes the second operation depend
// on the first: its answer waits, and it is rolled back with it. A counter
// that every request writes therefore tied every request in flight to every
// other. In a CHILD PROCESS with the whole stack on a loopback port:
//
//   A  two requests of one client, of each kind, share no key of their units
//   B  a request of a client that fails with a 500 while another of the same
//      client is in flight leaves that one alone: 201, and at once
//   C  CONCURRENCY: twenty in flight at once, every other one failing: every
//      one of the rest is answered as it would have been alone
// ===========================================================================

const childProcess = require('child_process');
const fs = require('fs');
const http = require('http');

const HttpStatus = require('../common/http_status');
const log = require('bunyan').createLogger({ name: 'unit_shared_counters',
  level: process.env.LOG_LEVEL || 'info' });

const CLIENT = 'client_id=shared&client_secret=x';
const PAR = CLIENT + '&response_type=code&scope=openid&redirect_uri=' +
  encodeURIComponent('https://client.example/cb') + '&code_challenge=' +
  'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256';
const ASSERTIONS = 7;

function post(port, path, body, type) {
  log.debug("Entering post(). " + path);
  log.debug("Leaving post().");
  return new Promise(function (resolve, reject) {
    const req = http.request({ port: port, host: '127.0.0.1', path: path,
      method: 'POST', headers: { 'content-type': type ||
        'application/x-www-form-urlencoded' } }, function (res) {
      res.resume();
      res.on('end', function () {
        resolve(res.statusCode);
      });
    });
    req.on('error', reject);
    req.end(body);
  });
}

async function noKeyInCommon(check, port, units) {
  log.debug("Entering noKeyInCommon().");
  const kinds = {
    token: ['/oauth2/token', CLIENT + '&grant_type=client_credentials' +
            '&scope=a', null, HttpStatus.OK],
    par: ['/oauth2/par', PAR, null, HttpStatus.CREATED],
    introspect: ['/oauth2/introspect', CLIENT + '&token=abc', null,
                 HttpStatus.OK],
    revoke: ['/oauth2/revoke', CLIENT + '&token=abc', null, HttpStatus.OK],
    register: ['/oauth2/register', JSON.stringify({ client_name: 'shared',
      redirect_uris: ['https://client.example/cb'] }), 'application/json',
               HttpStatus.CREATED]
  };
  for (const kind of Object.keys(kinds)) {
    const ask = async function () {
      const from = units.length;
      const status = await post(port, kinds[kind][0], kinds[kind][1],
                                kinds[kind][2]);
      const ids = new Set();
      units.slice(from).forEach(function (unit) {
        unit.ids.forEach(function (_at, id) {
          ids.add(id);
        });
      });
      return { status: status, ids: ids };
    };
    // What the first request of a process builds is everybody's.
    await ask();
    const one = await ask();
    const two = await ask();
    const common = Array.from(one.ids).filter(function (id) {
      return two.ids.has(id);
    });
    check(one.status === kinds[kind][3] && two.status === kinds[kind][3] &&
          !common.length, 'A. two ' + kind + ' requests of one client ' +
          'write no key in common', one.status + ' ' + two.status + ' ' +
          JSON.stringify(common));
  }
  log.debug("Leaving noKeyInCommon().");
}

async function oneFails(check, port, gate) {
  log.debug("Entering oneFails().");
  const began = new Promise(function (resolve) {
    gate.began = resolve;
  });
  const held = new Promise(function (resolve) {
    gate.open = resolve;
  });
  gate.held = held;
  const failing = post(port, '/unit-shared-counters/fail', '');
  await began;
  const other = post(port, '/oauth2/par', PAR);
  const early = await Promise.race([other, new Promise(function (resolve) {
    setTimeout(resolve, 1000, 'waiting');
  })]);
  gate.open();
  const statuses = [await failing, await other];
  check(early === HttpStatus.CREATED &&
        statuses[0] === HttpStatus.INTERNAL_SERVER_ERROR &&
        statuses[1] === HttpStatus.CREATED, 'B. a request that fails ' +
        'neither holds nor fails another of the same client',
        early + ' / ' + statuses.join(' '));
  gate.began = null;
  gate.held = null;
  const all = await Promise.all(Array.from({ length: 20 },
                                           function (_none, i) {
    return i % 2 ? post(port, '/unit-shared-counters/fail', '')
      : post(port, '/oauth2/par', PAR);
  }));
  check(all.every(function (status, i) {
    return status === (i % 2 ? HttpStatus.INTERNAL_SERVER_ERROR
      : HttpStatus.CREATED);
  }), 'C. of twenty at once, the ten that fail take none of the others ' +
      'with them', all.join(' '));
  log.debug("Leaving oneFails().");
}

async function childMain() {
  log.debug("Entering childMain().");
  const out = [];
  const check = function (ok, what, detail) {
    out.push({ ok: !!ok, what: what, detail: String(detail || '') });
  };
  try {
    require('../persistence/persistence_minted');
    const writeScope = require('../persistence/write_scope');
    const units = [];
    const begin = writeScope.begin;
    writeScope.begin = function (name, parent) {
      const unit = begin(name, parent);
      units.push(unit);
      return unit;
    };
    const app = require('../common/app');
    require('../common/protocol_stack');
    const par = require('../oauth-oidc/par');
    const gate = { began: null, held: null, open: null };
    app.post('/unit-shared-counters/fail', async function (_req, res) {
      par.push({ clientId: 'shared', params: { state: 'fails' } });
      if (gate.began) {
        gate.began();
      }
      await (gate.held || new Promise(function (resolve) {
        setTimeout(resolve, 20);
      }));
      // error-code: none — the failure this test makes.
      res.status(HttpStatus.INTERNAL_SERVER_ERROR).end();
    });
    const server = http.createServer(app);
    await new Promise(function (resolve) {
      server.listen(0, '127.0.0.1', resolve);
    });
    const port = server.address().port;
    await noKeyInCommon(check, port, units);
    await oneFails(check, port, gate);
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
  const child = childProcess.spawnSync(process.execPath, [__filename], {
    env: Object.assign({}, process.env, { UNIT_SHARED_COUNTERS_CHILD: '1' }),
    encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, timeout: 180000 });
  const line = /RESULT (.*)/.exec(child.stdout || '');
  const rows = line ? JSON.parse(line[1]) : [];
  rows.forEach(function (row) {
    t.check(row.ok, row.what, row.detail);
  });
  t.equal(rows.length, ASSERTIONS, 'every assertion of the child ran');
  if (!rows.length) {
    t.log.info(String(child.stderr || child.stdout).slice(-2000));
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'unit_shared_counters',
  describe: 'requests that have nothing to do with each other write no key ' +
            'in common (#1590), so one that fails neither holds nor rolls ' +
            'back another',
  run: run
};

if (process.env.UNIT_SHARED_COUNTERS_CHILD === '1') {
  childMain();
}
