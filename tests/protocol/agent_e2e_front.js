// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_e2e_front.js
//
// ---------------------------------------------------------------------------
// HTTPS IN FRONT OF WHAT AN AGENT SCENARIO HAS ON PLAIN HTTP (#3028).
//
// The companion and the gateway products serve plain http on the stack's
// network. In product mode this service sends no authorization response to
// such an address (RFC 9700 section 2.6) and pushes no signal to one, and
// neither is a thing to turn off for a test. So an operator's arrangement is
// made here: a TLS endpoint in front of each, in the job's own process, with
// a certificate of an authority made for the run. A scenario registers these
// addresses in both modes.
//
// The service is told to trust the authority as an administrator would, by a
// file it can read (`outbound_test_ca.js`, whose directory both sides see).
// The browsers trust the one key, by its pin.
//
// Requests pass through as they are, but for what a proxy in front of a plain
// http service has to do: it says that the browser came over https, and it
// corrects a redirect to the same place that says http. Bifrost builds each of
// its redirects from the connection it sees itself, whatever it is told. What
// is under test is at either end.
//
// Not a job.
// ---------------------------------------------------------------------------

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const https = require('https');
const path = require('path');
const HttpStatus = require('../../common/http_status');
const testCa = require('./outbound_test_ca.js');

const log = require('bunyan').createLogger({ name: 'agent_e2e_front',
  level: process.env.LOG_LEVEL || 'info' });

// The name the service reaches this process by (docker-compose-run-tests.yml,
// "WHERE THE SERVICE DIALS BACK INTO THIS CONTAINER").
const HERE = process.env.GNAP_PUSH_HOST || 'localhost';

/**
 * Starts the endpoints.
 *
 * @param {string} name - what to call the file of the authority, one for each
 *   world, so that two runs do not write one file
 * @returns {Promise<object>} `{ open(address), at(address), pin, caFile,
 *   close }`: `open()` puts an endpoint in front of an address, and `at()`
 *   answers the https address of a plain one, path and all
 */
async function start(name) {
  log.debug('Entering start(). ' + name);
  const ca = await testCa.makeCa();
  const leaf = await testCa.listenerCertificate(ca, HERE);
  const listeners = {};
  const where = testCa.caLocation();
  let local = '';
  let caFile = '';
  if (where) {
    const file = name + '-ca.pem';
    local = path.join(where.dir, file);
    caFile = path.posix.join(path.posix.dirname(where.serviceFile), file);
    fs.mkdirSync(where.dir, { recursive: true });
    fs.writeFileSync(local, ca.certPem, { mode: 0o644 });
  }

  async function listen(origin) {
    log.debug('Entering listen(). ' + origin);
    const target = new URL(origin);
    const listener = https.createServer(leaf, function (req, res) {
      const plain = 'http://' + req.headers.host + '/';
      const onward = http.request({ host: target.hostname, port: target.port,
        method: req.method, path: req.url, headers: Object.assign({},
          req.headers, { 'x-forwarded-proto': 'https' }) },
      function (answer) {
        const headers = Object.assign({}, answer.headers);
        if (String(headers.location || '').startsWith(plain)) {
          headers.location = headers.location.replace('http:', 'https:');
        }
        res.writeHead(answer.statusCode, headers);
        answer.pipe(res);
      });
      onward.on('error', function (e) {
        log.warn('Nothing answered behind the front at ' + origin + ': ' +
          ((e && e.message) || e));
        if (res.headersSent) {
          res.destroy();
          return;
        }
        res.writeHead(HttpStatus.BAD_GATEWAY);
        res.end();
      });
      req.pipe(onward);
    });
    await new Promise(function (resolve, reject) {
      listener.once('error', reject);
      // Of both families: `localhost` is ::1 first where there is one, and
      // the service dials the one address that it checked.
      listener.listen(0, resolve);
    });
    log.debug('Leaving listen().');
    return listener;
  }

  /** Puts an endpoint in front of a service, once. */
  async function open(address) {
    log.debug('Entering open().');
    const origin = new URL(address).origin;
    listeners[origin] = listeners[origin] || await listen(origin);
    log.debug('Leaving open().');
  }

  function at(address) {
    log.debug('Entering at().');
    const url = new URL(address);
    const listener = listeners[url.origin];
    assert.ok(listener, 'there is no front for ' + url.origin);
    log.debug('Leaving at().');
    return 'https://' + HERE + ':' + listener.address().port +
      address.slice(url.origin.length);
  }

  async function close() {
    log.debug('Entering close().');
    for (const origin of Object.keys(listeners)) {
      const listener = listeners[origin];
      delete listeners[origin];
      listener.closeAllConnections();
      await new Promise(function (resolve) {
        listener.close(resolve);
      });
    }
    if (local) {
      fs.rmSync(local, { force: true });
    }
    log.debug('Leaving close().');
  }

  const spki = new crypto.X509Certificate(leaf.cert).publicKey
    .export({ type: 'spki', format: 'der' });
  log.debug('Leaving start().');
  return { open: open, at: at, caFile: caFile, close: close,
    pin: crypto.createHash('sha256').update(spki).digest('base64') };
}

module.exports = { start: start };
