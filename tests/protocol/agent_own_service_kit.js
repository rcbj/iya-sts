// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_own_service_kit.js
//
// ---------------------------------------------------------------------------
// A SERVICE AN AGENT JOB STARTS FOR ITSELF, WITH A CLOCK IT MOVES (#3028).
//
// One child of this container on ports nobody else has, in development mode,
// in memory, over plain HTTP on the loopback, with an environment built from
// a short list: the runner's own names the stack's store and its cluster.
// Its `/admin-api` is asked with a token this kit gets from it, in place of
// the run's, and gets again whenever the clock moves.
//
// The child is preloaded with `tools/moved_clock.js`, and so is the job that
// requires this file, so a proof or an assertion the job signs is in time.
// Require it before anything that keeps `Date`.
//
// `sts_persistence_postgres.js` starts services over a database. Not a job.
// ---------------------------------------------------------------------------

const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');

const CLOCK = path.join(os.tmpdir(), 'moved-clock-' + process.pid + '-' +
  crypto.randomBytes(4).toString('hex'));
process.env.MOVED_CLOCK_FILE = CLOCK;
require('../tools/moved_clock.js');

const net = require('net');
const { spawn } = require('child_process');
const HttpStatus = require('../../common/http_status');
const compiled = require('../../common/compiled_tree');

const log = require('bunyan').createLogger({ name: 'agent_own_service_kit',
  level: process.env.LOG_LEVEL || 'info' });

const SERVICE = path.join(__dirname, '..', '..');
const START_MS = 120000;
const PORTS = ['STS_PORT', 'KRB5_KDC_PORT', 'KRB5_SERVICE_PORT', 'LDAP_PORT',
  'LDAPS_PORT', 'STS_SPIFFE_WORKLOAD_PORT', 'STS_SPIFFE_SERVER_PORT',
  'PKI_HTTP_PORT', 'STS_DEBUGGER_PORT'];

const SECRET = crypto.randomBytes(24).toString('hex');

let ahead = 0;
let address = '';

// The preload adds the token to every call to /admin-api, but only where it
// was given one when it was loaded.
async function authorize() {
  log.debug('Entering authorize().');
  process.env.STS_ADMIN_API_TOKEN = process.env.STS_ADMIN_API_TOKEN || 'none';
  require('../tools/attach-admin-token.js');
  globalThis.stsAdminApiToken.set(
    await require('../tools/admin-api-token.js').mint(address, SECRET));
  log.debug('Leaving authorize().');
}

function wait(ms) {
  log.debug('Entering wait().');
  log.debug('Leaving wait().');
  return new Promise(function (resolve) {
    setTimeout(resolve, ms);
  });
}

function freePort() {
  log.debug('Entering freePort().');
  log.debug('Leaving freePort().');
  return new Promise(function (resolve, reject) {
    const server = net.createServer();
    server.on('error', reject);
    server.listen(0, '127.0.0.1', function () {
      const port = server.address().port;
      server.close(function () {
        resolve(port);
      });
    });
  });
}

/** Whether this tree can run the service at all. */
function runnable() {
  log.debug('Entering runnable().');
  log.debug('Leaving runnable().');
  return compiled.uncompiledSources(SERVICE).found.length === 0;
}

/**
 * Starts the service.
 *
 * @param {object} [more] - environment variables over the kit's
 * @returns {Promise<object>} `{ base, stop }`
 */
async function start(more) {
  log.debug('Entering start().');
  const env = { STS_HTTPS: 'false', STS_LOG_LEVEL: 'warn',
    STS_SPIFFE_WORKLOAD_SOCKET_ENABLED: 'false',
    STS_SPIFFE_SERVER_SOCKET_ENABLED: 'false',
    ADMIN_API_CLIENT_SECRET: SECRET, MOVED_CLOCK_FILE: CLOCK,
    NODE_OPTIONS: '--require ' + path.join(SERVICE, 'tests', 'tools',
                                           'moved_clock.js'),
    CONFIG_FILE: path.join(SERVICE, 'env', 'local.js') };
  ['PATH', 'HOME', 'TMPDIR', 'LANG', 'TZ'].forEach(function (name) {
    if (process.env[name] !== undefined) {
      env[name] = process.env[name];
    }
  });
  for (const name of PORTS) {
    env[name] = String(await freePort());
  }
  const child = spawn(process.execPath, ['server.js'], { cwd: SERVICE,
    env: Object.assign(env, more || {}), stdio: ['ignore', 'pipe', 'pipe'] });
  let said = '';
  const hear = function (chunk) {
    said = (said + chunk).slice(-4000);
  };
  child.stdout.on('data', hear);
  child.stderr.on('data', hear);
  const base = 'http://127.0.0.1:' + env.STS_PORT;
  const stop = async function () {
    log.debug('Entering stop().');
    if (child.exitCode === null && child.signalCode === null) {
      const gone = new Promise(function (resolve) {
        child.once('exit', resolve);
      });
      child.kill('SIGKILL');
      await gone;
    }
    fs.rmSync(CLOCK, { force: true });
    log.debug('Leaving stop().');
  };
  const until = process.uptime() + START_MS / 1000;
  while (process.uptime() < until && child.exitCode === null) {
    try {
      const r = await fetch(base + '/admin-api/status');
      if (r.status === HttpStatus.OK ||
          r.status === HttpStatus.UNAUTHORIZED) {
        address = base;
        await authorize();
        log.debug('Leaving start(). ' + base);
        return { base: base, stop: stop };
      }
    } catch (e) {
      // Not listening yet.
      log.debug('Caught in start(): ' + ((e && e.message) || e));
    }
    await wait(300);
  }
  await stop();
  log.debug('Leaving start(). It never answered.');
  throw new Error('the service of this job did not start: ' + said);
}

/**
 * Moves the clock of the job and of its service on.
 *
 * @param {number} ms - by how much
 */
async function forward(ms) {
  log.debug('Entering forward(). ' + ms);
  ahead += ms;
  fs.writeFileSync(CLOCK, String(ahead));
  // Each reads it every tenth of a second.
  await wait(500);
  await authorize();
  log.debug('Leaving forward().');
}

module.exports = { start: start, forward: forward, runnable: runnable };
