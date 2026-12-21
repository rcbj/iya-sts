#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
// File: tests/tools/store_cost_bench.js
// ---------------------------------------------------------------------------
// WHAT A WRITE COSTS THE STORE, MEASURED AGAINST A RUNNING SERVICE (#1590).
//
// P0 (#2629) counted every transaction, round trip and connection-hold a
// flush, a minted write and a key row ask of the store, and published the
// counts on `GET /admin-api/persistence` (`status().flush`). The baseline on
// #1590 was taken by hand. This is the same measurement as a tool, so that
// a change to how a flush reaches the store (P4a part 2 (b): the minted rows
// and the key rows inside the flush's one transaction) is measured with the
// same operations before and after it.
//
// It drives ONE service, which must run with every request in the front
// process (`STS_WORKERS_REQUEST_COUNT=0`), because the counters are the
// process's own: a request worker's writes would not be counted where they
// are read. Product mode, so that a certificate authority reaches `sts_keys`.
//
// For each operation it waits for the store to be quiet, reads the counters,
// runs the operation, waits again and reads them again; the difference is
// what the operation cost, plus the two status reads, which cost the same in
// every row (the `idle` row is what they cost alone).
//
// THE STORM is the case the ticket was opened for: certificate authorities
// rebuilt in several realms at once while tokens are issued. It reports the
// latency of both, the answers that were not 200 (a 503 is what the pool
// running dry looked like), and what the store was asked.
//
//   node tests/tools/store_cost_bench.js <base> [--tag=x] [--rounds=5]
//
// The sts-api-client secret is read from STS_ADMIN_API_CLIENT_SECRET.
// Prints one JSON document on stdout.
// ---------------------------------------------------------------------------

const https = require('https');
const tokenTool = require('./admin-api-token.js');
const trust = require('./trust.js');

const log = require('bunyan').createLogger({ name: 'store-cost-bench',
  level: process.env.LOG_LEVEL || 'info' });

const HttpStatus = { OK: 200 };

// Fixed bounds of the measurement.
class BenchProperties {
  static QUIET_MS = 2000;
  static TOKENS = 5;
  static REALMS = 3;
  static STORM_TOKENS = 20;
  static DEFAULT_ROUNDS = 5;
  static PERCENT = 100;
  static P95 = 95;
  static P50 = 50;
}

/**
 * Sends one request to the service under test.
 *
 * @param url - the whole URL
 * @param options - method and headers
 * @param body - the body, or undefined
 * @returns the status, the text and the milliseconds it took
 */
async function send(url, options, body) {
  log.debug("Entering send().");
  const ca = await trust.anchorsFor(url);
  const started = Date.now();
  log.debug("Leaving send().");
  return new Promise(function (resolve, reject) {
    const u = new URL(url);
    const req = https.request({
      host: u.hostname, port: u.port, path: u.pathname + u.search,
      method: options.method || 'GET', headers: options.headers || {}, ca: ca
    }, function (res) {
      const chunks = [];
      res.on('data', function (c) {
        chunks.push(c);
      });
      res.on('end', function () {
        resolve({ status: res.statusCode,
                  text: Buffer.concat(chunks).toString('utf8'),
                  ms: Date.now() - started });
      });
    });
    req.on('error', reject);
    if (body !== undefined) {
      req.write(body);
    }
    req.end();
  });
}

/**
 * Waits.
 *
 * @param ms - how long
 * @returns a promise that settles after it
 */
function pause(ms) {
  log.debug("Entering pause().");
  log.debug("Leaving pause().");
  return new Promise(function (resolve) {
    setTimeout(resolve, ms);
  });
}

/**
 * Finds `status().flush` in the persistence operation's answer.
 *
 * @param body - the parsed answer
 * @returns the counters, or null
 */
function flushOf(body) {
  log.debug("Entering flushOf().");
  if (!body || typeof body !== 'object') {
    log.debug("Leaving flushOf(). Nothing.");
    return null;
  }
  if (body.flush && body.flush.flush) {
    log.debug("Leaving flushOf().");
    return body.flush;
  }
  for (const key of Object.keys(body)) {
    const found = flushOf(body[key]);
    if (found) {
      log.debug("Leaving flushOf(). Nested.");
      return found;
    }
  }
  log.debug("Leaving flushOf(). Not found.");
  return null;
}

/**
 * The difference of two readings of the counters, per kind.
 *
 * @param before - the first reading
 * @param after - the second
 * @returns the counts the interval added
 */
function difference(before, after) {
  log.debug("Entering difference().");
  const out = {};
  for (const kind of Object.keys(after)) {
    const a = after[kind] || {};
    const b = before[kind] || {};
    if (typeof a !== 'object') {
      continue;
    }
    out[kind] = {};
    for (const field of Object.keys(a)) {
      if (typeof a[field] === 'number') {
        out[kind][field] = Math.round((a[field] - (b[field] || 0)) *
                                      BenchProperties.PERCENT) /
                           BenchProperties.PERCENT;
      }
    }
  }
  log.debug("Leaving difference().");
  return out;
}

/**
 * The value at a percentile of a list of milliseconds.
 *
 * @param list - the samples
 * @param p - the percentile
 * @returns the sample, or null for none
 */
function percentile(list, p) {
  log.debug("Entering percentile().");
  if (!list.length) {
    log.debug("Leaving percentile(). Empty.");
    return null;
  }
  const sorted = list.slice().sort(function (x, y) {
    return x - y;
  });
  const at = Math.min(sorted.length - 1,
                      Math.ceil(p / BenchProperties.PERCENT *
                                sorted.length) - 1);
  log.debug("Leaving percentile().");
  return sorted[Math.max(0, at)];
}

/**
 * Runs the measurement and prints it.
 *
 * @returns a promise that settles when it is printed
 */
async function main() {
  log.debug("Entering main().");
  const args = process.argv.slice(2);
  const base = String(args.find(function (a) {
    return !a.startsWith('--');
  }) || 'https://localhost:8081').replace(/\/+$/, '');
  const option = function (name, dflt) {
    const hit = args.find(function (a) {
      return a.startsWith('--' + name + '=');
    });
    return hit ? hit.slice(name.length + 3) : dflt;
  };
  const tag = option('tag', String(Date.now() % 100000));
  const rounds = Number(option('rounds', BenchProperties.DEFAULT_ROUNDS));
  const secret = process.env.STS_ADMIN_API_CLIENT_SECRET || '';
  const token = await tokenTool.mint(base, secret);
  const auth = { authorization: 'Bearer ' + token };
  const realmIds = [];
  for (let i = 0; i < BenchProperties.REALMS; i++) {
    realmIds.push('bench-' + tag + '-' + i);
  }
  const post = function (path, body, headers) {
    const text = JSON.stringify(body || {});
    return send(base + path, {
      method: 'POST',
      headers: Object.assign({ 'content-type': 'application/json',
                               'content-length': Buffer.byteLength(text) },
                             headers || auth)
    }, text);
  };
  const reading = async function () {
    const r = await send(base + '/admin-api/persistence', { headers: auth });
    if (r.status !== HttpStatus.OK) {
      throw new Error('/admin-api/persistence answered ' + r.status + ' ' +
                      r.text.slice(0, 200));
    }
    const found = flushOf(JSON.parse(r.text));
    if (!found) {
      throw new Error('no status().flush in /admin-api/persistence');
    }
    return found;
  };
  const tokenForm = 'grant_type=client_credentials&scope=admin%3Aread' +
    '&resource=' + encodeURIComponent(base + '/admin-api');
  const issueToken = function () {
    return send(base + '/oauth2/token', {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        'content-length': Buffer.byteLength(tokenForm),
        authorization: 'Basic ' +
          Buffer.from('sts-api-client:' + secret).toString('base64')
      }
    }, tokenForm);
  };
  // The service-wide client's token is answered at every realm's door
  // (`mgmt-api/CLAUDE.md`, #28), so one token builds in every realm.
  const buildIn = function (id) {
    return post('/realm/' + id + '/admin-api/pki/build', {});
  };
  const measured = async function (name, work) {
    await pause(BenchProperties.QUIET_MS);
    const before = await reading();
    const started = Date.now();
    const answers = await work();
    const ms = Date.now() - started;
    await pause(BenchProperties.QUIET_MS);
    const after = await reading();
    const statuses = {};
    for (const a of answers) {
      statuses[a.status] = (statuses[a.status] || 0) + 1;
    }
    log.info(name + ': ' + JSON.stringify(statuses) + ' in ' + ms + ' ms');
    return { name: name, wallMs: ms, statuses: statuses,
             latencyMs: answers.map(function (a) {
               return a.ms;
             }),
             cost: difference(before, after) };
  };
  const rows = [];
  rows.push(await measured('idle', async function () {
    return [];
  }));
  rows.push(await measured('realm create x' + BenchProperties.REALMS,
                           async function () {
    const out = [];
    for (const id of realmIds) {
      out.push(await post('/admin-api/realms/create', { id: id }));
    }
    return out;
  }));
  rows.push(await measured('pki/build, ' + BenchProperties.REALMS +
                           ' realms concurrently', function () {
    return Promise.all(realmIds.map(buildIn));
  }));
  rows.push(await measured('token x' + BenchProperties.TOKENS,
                           async function () {
    const out = [];
    for (let i = 0; i < BenchProperties.TOKENS; i++) {
      out.push(await issueToken());
    }
    return out;
  }));
  // THE STORM: every realm rebuilt at once, round after round, with tokens
  // issued alongside.
  const builds = [];
  const tokens = [];
  rows.push(await measured('storm x' + rounds, async function () {
    const out = [];
    for (let r = 0; r < rounds; r++) {
      const work = realmIds.map(function (id) {
        return buildIn(id).then(function (a) {
          builds.push(a.ms);
          return a;
        });
      });
      for (let i = 0; i < BenchProperties.STORM_TOKENS; i++) {
        work.push(issueToken().then(function (a) {
          tokens.push(a.ms);
          return a;
        }));
      }
      for (const a of await Promise.all(work)) {
        out.push(a);
      }
    }
    return out;
  }));
  const storm = rows[rows.length - 1];
  storm.builds = { p50: percentile(builds, BenchProperties.P50),
                   p95: percentile(builds, BenchProperties.P95),
                   max: percentile(builds, BenchProperties.PERCENT) };
  storm.tokens = { p50: percentile(tokens, BenchProperties.P50),
                   p95: percentile(tokens, BenchProperties.P95),
                   max: percentile(tokens, BenchProperties.PERCENT) };
  for (const row of rows) {
    delete row.latencyMs;
  }
  process.stdout.write(JSON.stringify({ base: base, tag: tag,
                                        rows: rows }, null, 1) + '\n');
  log.debug("Leaving main().");
}

main().catch(function (e) {
  log.error('store_cost_bench: ' + ((e && e.stack) || e));
  process.exitCode = 1;
});
