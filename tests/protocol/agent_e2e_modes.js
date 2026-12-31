// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
// ---------------------------------------------------------------------------
// File: agent_e2e_modes.js
//
// ===========================================================================
// WHAT PRODUCT MODE REFUSES AND DEVELOPMENT MODE LETS THROUGH, IN THE REALM
// OF A USE CASE (#3028).
//
// The kit registers everything that product mode asks for, so no use case
// meets these refusals. One of them runs `differences()` at its end. Each
// part asks for one thing that nobody registered and holds the answer to the
// mode: refused in product, under its code on the audit log, and let through
// in development. Where an administrator can put it right, that is done and
// the same request is let through in both.
//
//   1. an exchange by a client that the API does not accept
//   2. a permission asked for by a client that was not given it
//   3. a delegation of a scope that no API declares
//   4. a sign-in by a program
//
// Not a job.
// ===========================================================================

const assert = require('assert');
const crypto = require('crypto');
const kit = require('./agent_job_kit.js');
const registry = require('./sts_applications.js');
const people = require('./agent_e2e_people.js');
const HttpStatus = require('../../common/http_status');

const log = require('bunyan').createLogger({ name: 'agent_e2e_modes',
  level: process.env.LOG_LEVEL || 'info' });

const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const ACCESS = 'urn:ietf:params:oauth:token-type:access_token';
const RELATION = 'STS-OAUTH-0619';
const UNGRANTED = 'STS-OAUTH-0155';
const UNDECLARED = 'STS-AGENT-0740';
const RISK = 'STS-RISK-0016';
const PROGRAM_MS = 60000;

// How many rows of the realm's audit log have this code.
async function recorded(w, code) {
  log.debug('Entering recorded(). ' + code);
  const r = await kit.call('GET', w.base + '/admin-api/audit?' +
    new URLSearchParams({ per: '200', q: code }).toString());
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  log.debug('Leaving recorded().');
  return (r.json.events || []).filter(function (row) {
    return row.errorCode === code;
  }).length;
}

// One request that the modes answer differently. `let` says whether an
// answer let it through.
async function differs(s, name, code, asks, letThrough) {
  log.debug('Entering differs(). ' + name);
  const w = s.world;
  const before = await recorded(w, code);
  const got = await asks();
  const after = await recorded(w, code);
  s.check(name + (w.mode === 'product' ? ' is refused (' + code + ')'
    : ' is let through in development'), function () {
    const said = got.status + ' ' + String(got.location || got.text)
      .slice(0, 500);
    if (w.mode === 'product') {
      assert.strictEqual(letThrough(got), false, said);
      assert.ok(after > before, 'no ' + code + ' on the audit log: ' + said);
      assert.ok(String(got.text).indexOf('STS-') < 0, said);
    } else {
      assert.strictEqual(letThrough(got), true, said);
    }
  });
  log.debug('Leaving differs().');
}

async function relation(s) {
  log.debug('Entering relation().');
  const w = s.world;
  const client = 'e2e-newcomer-' + w.stamp;
  const secret = 'Secret-' + kit.stamp() + kit.stamp();
  await kit.admin(w.base, '/applications/create', { identifier: client,
    kind: 'oauth2-client', name: client, protocols: ['oauth2', 'oidc'],
    fields: { oauthClientId: [client], oauthConfidential: 'TRUE',
      oauthGrantType: [EXCHANGE], oauthAllowedScope: ['openid'],
      oauthTokenEndpointAuthMethod: 'client_secret_post',
      oauthClientSecret: secret } });
  const token = await s.signIn('alice');
  const asks = function () {
    return kit.call('POST', w.base + '/oauth2/token', new URLSearchParams({
      grant_type: EXCHANGE, client_id: client, client_secret: secret,
      subject_token: token, subject_token_type: ACCESS,
      audience: w.audience, scope: 'openid' }));
  };
  const issued = function (got) {
    return got.status === HttpStatus.OK && !!got.json.access_token;
  };
  await differs(s, 'an exchange by a client that the API does not accept',
                RELATION, asks, issued);
  // The API the exchange asks for is the one `w.audience` names: the
  // gateway's own client's application, since the gateway is addressed as
  // itself (#3028).
  await kit.admin(w.base, '/applications/add', {
    application: w.gatewayClient, attribute: 'appAllowedToActOnBehalfOf',
    value: client });
  const accepted = await asks();
  s.check('and once the API accepts it, it is not', function () {
    assert.ok(issued(accepted), accepted.status + ' ' +
      accepted.text.slice(0, 300));
  });
  log.debug('Leaving relation().');
}

async function permission(s) {
  log.debug('Entering permission().');
  const w = s.world;
  const wanted = s.permissions(w.audience, ['payroll.read'])[0];
  const change = function (how) {
    return kit.admin(w.base, '/applications/' + how, { application: w.web,
      attribute: 'oauthDelegatedPermission', value: wanted });
  };
  // Asked as somebody signed in: the realm judges what a client may ask for
  // once it knows whom it would answer about.
  const asks = async function () {
    const at = await s.people.alice.visit(w.metadata.authorization_endpoint +
      '?' + new URLSearchParams({ response_type: 'code', client_id: w.web,
        redirect_uri: w.landing, scope: wanted, resource: w.audience,
        state: crypto.randomBytes(12).toString('hex'),
        code_challenge: crypto.randomBytes(32).toString('base64url'),
        code_challenge_method: 'S256' }), w.landing);
    return { status: HttpStatus.OK, text: '', location: String(at) };
  };
  const begins = function (got) {
    const said = new URL(got.location).searchParams;
    if (!said.has('code')) {
      assert.strictEqual(said.get('error'), 'invalid_scope', got.location);
    }
    return said.has('code');
  };
  await change('remove');
  await differs(s, 'a permission that the client was not given', UNGRANTED,
                asks, begins);
  await change('add');
  const given = await asks();
  s.check('and once it is given, it is not', function () {
    assert.ok(begins(given), given.status + ' ' + given.location);
  });
  log.debug('Leaving permission().');
}

async function scope(s) {
  log.debug('Entering scope().');
  const w = s.world;
  await differs(s, 'a delegation of a scope that no API declares',
    UNDECLARED, function () {
      return kit.call('POST', w.base + '/admin-api/agent-delegations/grant', {
        delegator: s.people.alice.dn, delegate: s.agents.assistant.urn,
        sponsor: s.people.alice.dn, scopes: ['nobody.declares.this'],
        operations: ['read'], audiences: [w.audience],
        resources: [w.audience], depth: 1, approval: 'none',
        expiresAt: new Date(Date.now() + 60 * 1000).toISOString() });
    }, function (got) {
      return got.status === HttpStatus.OK && got.json.ok !== false;
    });
  log.debug('Leaving scope().');
}

// Headless Chrome under its own name, with the right password.
async function program(s) {
  log.debug('Entering program().');
  const w = s.world;
  const username = 'robot-' + w.stamp;
  const password = 'Agent-' + kit.stamp() + '-9a!B';
  await registry.ensurePerson(w.base, username, password);
  const robot = people.person({ base: w.base, name: 'robot',
    username: username, password: password, factor: w.mode === 'product',
    automated: true });
  try {
    await differs(s, 'a sign-in by a program', RISK, async function () {
      const visit = robot.visit(w.metadata.authorization_endpoint + '?' +
        new URLSearchParams({ response_type: 'code', client_id: w.web,
          redirect_uri: w.landing, scope: 'openid', resource: w.site,
          state: crypto.randomBytes(12).toString('hex'),
          code_challenge: crypto.randomBytes(32).toString('base64url'),
          code_challenge_method: 'S256' }), w.landing)
        .then(function (at) {
          return { status: HttpStatus.OK, text: '', location: at };
        }, function (e) {
          log.debug('Caught in program(): ' + ((e && e.message) || e));
          return { status: 0, text: String((e && e.message) || e),
                   location: null };
        });
      const stopped = (async function () {
        const end = Date.now() + PROGRAM_MS;
        while (Date.now() < end) {
          if (await recorded(w, RISK)) {
            return { status: 0, text: 'refused on risk', location: null };
          }
          await new Promise(function (resolve) {
            setTimeout(resolve, 1000);
          });
        }
        return visit;
      }());
      return Promise.race([visit, stopped]);
    }, function (got) {
      return !!got.location && new URL(got.location).searchParams.has('code');
    });
  } finally {
    await robot.close();
  }
  log.debug('Leaving program().');
}

/**
 * Asks for each of the four, in a realm of the kit's.
 *
 * @param {object} s - the stage, with `alice` and an active `assistant`
 */
async function differences(s) {
  log.debug('Entering differences(). ' + s.world.mode);
  await relation(s);
  await permission(s);
  await scope(s);
  await program(s);
  log.debug('Leaving differences().');
}

module.exports = { differences: differences };
