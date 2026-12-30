// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_e2e_program.js
//
// ---------------------------------------------------------------------------
// AN AGENT SCENARIO'S SETUP AS A PROGRAM THAT KNOWS THE MANAGEMENT API'S
// RULES (#3028). A product realm refuses a marked operation that names no
// transaction identifier (#2447), and the suite's helpers name none. So a
// call of this process to ONE realm's `/admin-api` that is answered
// `transaction_required` gets an identifier for that operation, as the
// description of the API names it, and is sent once more with it. Nothing
// was done by the refused one.
//
// Not a job.
// ---------------------------------------------------------------------------

const assert = require('assert');
const HttpStatus = require('../../common/http_status');

const log = require('bunyan').createLogger({ name: 'agent_e2e_program',
  level: process.env.LOG_LEVEL || 'info' });

const HEADER = 'Iya-Transaction-ID';

function pause(seconds) {
  log.debug('Entering pause(). ' + seconds);
  log.debug('Leaving pause().');
  return new Promise(function (resolve) {
    setTimeout(resolve, seconds * 1000);
  });
}

/**
 * Has this process name transactions at one realm.
 *
 * @param {string} base - the realm's base URL
 * @returns {Function} puts things back
 */
function names(base) {
  log.debug('Entering names(). ' + base);
  const plain = globalThis.fetch;
  const api = base + '/admin-api';
  let described = null;

  async function operationAt(target) {
    log.debug('Entering operationAt().');
    described = described || plain(api + '/openapi.json')
      .then(function (r) {
        return r.json();
      });
    const paths = (await described).paths;
    // The realm's prefix comes off the front, and nothing else: at the
    // default realm the base's path is "/", and removing that would take
    // the path's own leading slash with it.
    const prefix = new URL(base).pathname.replace(/\/+$/, '');
    const whole = new URL(target).pathname;
    const path = prefix && whole.indexOf(prefix + '/') === 0 ?
      whole.slice(prefix.length) : whole;
    const found = (paths[path] || paths[path.replace('/admin-api', '')] ||
      {}).post;
    assert.ok(found, 'the API describes no POST ' + path);
    log.debug('Leaving operationAt(). ' + found.operationId);
    return found.operationId;
  }

  async function identifier(target) {
    log.debug('Entering identifier().');
    const operation = await operationAt(target);
    for (;;) {
      const r = await plain(api + '/transactions', { method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ operation: operation, type: 'api' }) });
      if (r.status !== HttpStatus.TOO_MANY_REQUESTS) {
        const text = await r.text();
        assert.strictEqual(r.status, HttpStatus.OK, 'a transaction for ' +
          operation + ': ' + text.slice(0, 300));
        log.debug('Leaving identifier().');
        return JSON.parse(text).transactionId;
      }
      // The realm says when it takes the next one, in its own window.
      await pause(Number(r.headers.get('retry-after') || 1));
    }
  }

  globalThis.fetch = async function (input, init) {
    log.debug('Entering fetch().');
    const target = String((input && input.url) || input);
    const answer = await plain(input, init);
    if (target.indexOf(api + '/') !== 0 ||
        answer.status !== HttpStatus.BAD_REQUEST ||
        !/"transaction_required"/.test(await answer.clone().text())) {
      log.debug('Leaving fetch().');
      return answer;
    }
    const headers = Object.assign({}, (init || {}).headers);
    headers[HEADER] = await identifier(target);
    log.debug('Leaving fetch(). With a transaction.');
    return plain(input, Object.assign({}, init, { headers: headers }));
  };
  log.debug('Leaving names().');
  return function () {
    log.debug('Entering back().');
    globalThis.fetch = plain;
    log.debug('Leaving back().');
  };
}

module.exports = { names: names };
