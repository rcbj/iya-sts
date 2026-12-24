// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// ===========================================================================
// tests/tools/admin-api-token.js — MINT THE MANAGEMENT API'S ACCESS TOKEN.
//
// `/admin-api` requires an OAuth 2.0 access token since 2026-09-09: audienced
// to this API, carrying `admin:read` for a read and `admin:write` for anything
// that changes state. Every job that drives it therefore needs one, and this is
// the ONE place a run obtains it — both launchers call it and hand the result
// to `run-report.js` as `STS_ADMIN_API_TOKEN`.
//
// **IT IS A TOOL AND NOT A TEST**, for `tools/`'s stated reason: `run.js`
// discovers a test as any `.js` file in `tests/`, and everything in here is
// deliberately out of that path.
//
// THE CLIENT IS SEEDED, WHICH IS WHY THIS IS SHORT. `common/applications.js`
// puts `sts-api-client` in the registry at startup —
// `client_credentials`, `client_secret_basic`,
// `scope: 'admin:read admin:write admin:security report:use'` (admin:security
// since #645) — so a run does not register
// anything. It was `sts-management-api` until #1139 made that identifier the
// management API's resource object, which is never a client.
// The SECRET is pinned by `adminApi.clientSecret` (`ADMIN_API_CLIENT_SECRET`):
// every launcher chooses one per run, starts the service with it, and hands
// it to this file as `STS_ADMIN_API_CLIENT_SECRET`. Only without that is it
// read back through `/admin-api/applications`, which is itself gated and so
// answers only a service started with `adminApi.authRequired` off. See the
// note on `secretFor()`.
// ===========================================================================

'use strict';

const https = require('https');
const http = require('http');
const trust = require('./trust.js');

// This file's own logger, for the Entering/Leaving lines and the handled
// exceptions the code style asks for. Its level is LOG_LEVEL, which is also
// what the harness's assertion logger reads.
const log = require('bunyan').createLogger({ name: 'admin-api-token',
  level: process.env.LOG_LEVEL || 'info' });
// Not common/http_status: this file also runs where only that module's
// .ts exists (a checkout on the host or a CI runner, /repo inside a
// container, or an image built from its own directory alone), and node
// cannot load it there. The values are that class's.
const HttpStatus = { OK: 200 };

async function request(url, options, body) {
  log.debug("Entering request().");
  // VERIFIED (2026-11-20). The certificate is regenerated on every start and
  // the anchor is the run's own: the runner's bundle once it holds one
  // (tools/service_trust.js, which every caller in a run has), and before
  // that — a launcher minting the run's first token, in the service image
  // with nothing to trust — the service Root its revocation listener
  // publishes. tools/trust.js's anchorsFor() argues both.
  const ca = await trust.anchorsFor(url);
  log.debug("Leaving request().");
  return new Promise(function (resolve, reject) {
    const u = new URL(url);
    const mod = u.protocol === 'http:' ? http : https;
    const opts = Object.assign({
      hostname: u.hostname, port: u.port,
      path: u.pathname + u.search, method: 'GET',
      ca: ca
    }, options || {});
    const r = mod.request(opts, function (res) {
      let text = '';
      res.on('data', function (c) { text += c; });
      res.on('end', function () {
        resolve({ status: res.statusCode, text: text });
      });
    });
    r.on('error', reject);
    if (body) { r.write(body); }
    r.end();
  });
}

// The seeded client's secret, by whichever of its two names the caller was
// given: a launcher and a job have `STS_ADMIN_API_CLIENT_SECRET`, the runner's
// own container `ADMIN_API_CLIENT_SECRET`, which this did not read until #3028
// so that no realm of a passed job was removed there. Otherwise it is read from the running
// service's `/admin-api/applications` with no credential — which answers only
// when `adminApi.authRequired` is off, and is an empty string otherwise.
async function secretFor(base) {
  log.debug("Entering secretFor().");
  const given = process.env.STS_ADMIN_API_CLIENT_SECRET ||
    process.env.ADMIN_API_CLIENT_SECRET;
  if (given) {
    log.debug("Leaving secretFor().");
    return given;
  }
  // The list and a filter below: the operation takes no `identifier` (#1476).
  const reply = await request(base + '/admin-api/applications');
  if (reply.status !== HttpStatus.OK) {
    log.debug("Leaving secretFor().");
    return '';
  }
  try {
    const body = JSON.parse(reply.text);
    const rows = body.applications ||
                 (body.application ? [body.application] : []);
    const row = rows.filter(function (one) {
      return one && one.identifier === 'sts-api-client';
    })[0];
    log.debug("Leaving secretFor().");
    return (row && row.registration && row.registration.client_secret) || '';
  } catch (e) {
    log.debug("Caught in secretFor(): " + ((e && e.message) || e));
    log.debug("Leaving secretFor().");
    return '';
  }
}

// The audience `/admin-api` answers to, which is what a token has to carry.
// Empty configuration means "this service's own /admin-api under the host the
// request arrived on", so the launcher asks for exactly the base it is driving.
function audienceFor(base) {
  log.debug("Entering audienceFor().");
  log.debug("Leaving audienceFor().");
  return String(base).replace(/\/+$/, '') + '/admin-api';
}

// `options` is for the ONE caller that wants a token this run's jobs would not
// otherwise be given: `tests/protocol/sts_admin_api_auth.js`, which asserts the
// gate's refusals and therefore needs a token with ONE scope, or with an
// audience naming somebody else. Both default to what every other caller wants,
// so nothing that was written before this parameter existed changed.
//
// It is a parameter here rather than a second token endpoint call written out
// in that job for the reason this whole file exists: the client id, the grant,
// the authentication scheme and the shape of the form are one fact, and a test
// that restated them would go on passing against a service that had changed
// any of them.
async function mint(base, secret, options) {
  log.debug("Entering mint().");
  const wanted = options || {};
  const audience = wanted.audience || audienceFor(base);
  // admin:security (#645) beside the two: a job that saves a policy or
  // grants the Security Administrator's role needs it, and sts-api-client
  // holds SECURITY_ADMIN as seeded.
  const scope = wanted.scope === undefined
    ? 'admin:read admin:write admin:security' : wanted.scope;
  const form = 'grant_type=client_credentials' +
    '&scope=' + encodeURIComponent(scope) +
    '&resource=' + encodeURIComponent(audience);
  const reply = await request(base + '/oauth2/token', {
    method: 'POST',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      'content-length': Buffer.byteLength(form),
      authorization: 'Basic ' +
        Buffer.from('sts-api-client:' + secret).toString('base64')
    }
  }, form);
  if (reply.status !== HttpStatus.OK) {
    throw new Error('the token endpoint answered ' + reply.status + ' ' +
                    reply.text.slice(0, 300));
  }
  const body = JSON.parse(reply.text);
  if (!body.access_token) {
    throw new Error('the token endpoint answered 200 with no access_token: ' +
                    reply.text.slice(0, 300));
  }
  log.debug("Leaving mint().");
  return body.access_token;
}

async function tokenFor(base, options) {
  log.debug("Entering tokenFor().");
  const secret = await secretFor(base);
  if (!secret) {
    throw new Error('could not read the sts-api-client client secret from ' +
                    base + '. Set STS_ADMIN_API_CLIENT_SECRET, or start the ' +
                    'service with adminApi.authRequired=false to read it.');
  }
  log.debug("Leaving tokenFor().");
  return mint(base, secret, options);
}

module.exports = { tokenFor: tokenFor, audienceFor: audienceFor, mint: mint,
  secretFor: secretFor };

if (require.main === module) {
  const base = process.argv[2] || process.env.WSTRUST_STS_URL ||
    'https://localhost:8081';
  tokenFor(base).then(function (token) {
    process.stdout.write(token + '\n');
  }).catch(function (e) {
    process.stderr.write('admin-api-token: ' + e.message + '\n');
    process.exit(1);
  });
}
