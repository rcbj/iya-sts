// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: unread_revocation.js
//
// ===========================================================================
// THE TOKEN REGISTER THAT CANNOT BE READ, AND WHAT IS NOT DONE THEN.
//
// The whole stack over loopback HTTP, with the token register and the
// refresh bookkeeping on demand from a stand-in store that this test makes
// fail at a chosen moment.
//
//   A. a renewal is refused while the register cannot be read: 503
//      temporarily_unavailable, the same refresh token working once the
//      store answers, its new token on the sign-on session of the first, and
//      one read of the register for an ordinary renewal;
//   B. the RFC 7009 endpoint answers 503 while the grant's tokens cannot be
//      read, and 200, the grant's access token revoked, once they can;
//   C. an administrator's revocation of a subject says it is not finished,
//      and how many it did; done again it is;
//   D. a sign-out and a withdrawn consent whose tokens could not be read end
//      all the same, and the consent's answer says so. Where the service has
//      the job of `oauth-oidc/authorization_revocation.ts`, it revokes the
//      rest once the store answers;
//   E. (that job) a permission taken from a client and a role taken from a
//      person while the index cannot be read, or one row under it cannot:
//      what could be read is revoked at once, the change is recorded as
//      unfinished, a retry before its time asks nothing, one that fails
//      waits longer, and in the end every token is revoked.
//
// In a child process, for the stack's reason.
// ===========================================================================

const childProcess = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const path = require('path');

const HttpStatus = { OK: 200, SERVICE_UNAVAILABLE: 503 };

const log = require('bunyan').createLogger({
  name: 'unread_revocation', level: process.env.LOG_LEVEL || 'info' });

const ID = 'ur-client';
const SECRET = 'ur-client-secret-0123456789abcdef';
const REDIRECT = 'https://ur-client.example/cb';
const API_BASE = 'https://api.ur.example/';
const PERMISSION = API_BASE + 'write';
const TOKENS = 'admin_stats.tokens';
const STORES = [TOKENS, 'oauth2_bcp.refreshTokens', 'oauth2_bcp.grantTokens'];
const HAS_JOB = fs.existsSync(path.join(__dirname, '..', 'oauth-oidc',
                                        'authorization_revocation.js'));

// The clock of the child, moved past the time an unread row is not asked
// again and past a retry's wait.
let skew = 0;
const realNow = Date.now;

function later(ms) {
  log.debug("Entering later().");
  skew += ms;
  log.debug("Leaving later().");
}

function request(port, jar, method, at, form, headers) {
  log.debug("Entering request().");
  log.debug("Leaving request().");
  return new Promise(function (resolve, reject) {
    const body = form ? new URLSearchParams(form).toString() : '';
    const req = http.request({ host: '127.0.0.1', port: port, path: at,
      method: method, headers: Object.assign({
        'content-type': 'application/x-www-form-urlencoded',
        'content-length': Buffer.byteLength(body),
        cookie: Object.keys(jar).map(function (name) {
          return name + '=' + jar[name];
        }).join('; ') }, headers || {}) }, function (res) {
      let text = '';
      (res.headers['set-cookie'] || []).forEach(function (one) {
        const pair = one.split(';')[0];
        jar[pair.slice(0, pair.indexOf('='))] =
          pair.slice(pair.indexOf('=') + 1);
      });
      res.on('data', function (chunk) {
        text += chunk;
      });
      res.on('end', function () {
        let json = null;
        try {
          json = JSON.parse(text);
        } catch (e) {
          log.debug("Caught in request(): " + ((e && e.message) || e));
        }
        resolve({ status: res.statusCode, text: text, json: json || {},
                  location: String(res.headers.location || '') });
      });
    });
    req.on('error', reject);
    req.end(body);
  });
}

// The stand-in store. `index` and `rows` are what cannot be read: true for
// every one, or a function of the key; `unopened` a row that is under its
// index and will not open.
function standIn(realms) {
  log.debug("Entering standIn().");
  const stored = {};
  const fail = { index: false, rows: false, unopened: '' };
  const asked = { reads: [], indexes: [] };
  const fails = function (what, key) {
    return typeof what === 'function' ? what(key) : !!what;
  };
  STORES.forEach(function (handle) {
    stored[handle] = new Map();
  });
  const unread = function (more) {
    return Object.assign(new Error('the store does not answer'), more || {});
  };
  // What is held goes to the store, and is held no longer.
  const settle = function () {
    STORES.forEach(function (handle) {
      const held = realms.handleFor(handle).partition(realms.DEFAULT_ID);
      held.forEach(function (value, key) {
        stored[handle].set(key, JSON.parse(JSON.stringify(value)));
      });
      held.clear();
    });
    asked.reads.length = 0;
    asked.indexes.length = 0;
  };
  realms.setOnDemandReader({
    active: function (handle) {
      return STORES.indexOf(handle) >= 0;
    },
    read: function (handle, realmId, key, strict) {
      asked.reads.push(handle + ' ' + key);
      if (fails(fail.rows, key) || fail.unopened === key) {
        if (strict) {
          throw unread();
        }
        return null;
      }
      return stored[handle].has(key)
        ? { present: true,
            value: JSON.parse(JSON.stringify(stored[handle].get(key))) }
        : { present: false };
    },
    byIndex: function (handle, realmId, indexKey, strict) {
      asked.indexes.push(indexKey);
      if (fails(fail.index, indexKey)) {
        if (strict) {
          throw unread();
        }
        return [];
      }
      const declared = realms.handleFor(handle);
      const rows = [];
      let shut = false;
      stored[handle].forEach(function (value, key) {
        if ((declared.lookupsOf(value, key) || []).indexOf(indexKey) < 0) {
          return;
        }
        if (fail.unopened === key) {
          shut = true;
          return;
        }
        rows.push({ key: key, value: JSON.parse(JSON.stringify(value)) });
      });
      if (strict && shut) {
        throw unread({ rows: rows });
      }
      return rows;
    },
    journalled: function () {
      return false;
    }
  });
  log.debug("Leaving standIn().");
  return { fail: fail, asked: asked, settle: settle, stored: stored };
}

function claimsOf(token) {
  log.debug("Entering claimsOf().");
  log.debug("Leaving claimsOf().");
  return JSON.parse(Buffer.from(String(token).split('.')[1], 'base64url')
    .toString('utf8'));
}

async function sections(check) {
  log.debug("Entering sections().");
  Date.now = function () {
    return realNow.call(Date) + skew;
  };
  require('../common/protocol_stack');
  const app = require('../common/app');
  const applications = require('../common/applications');
  const audit = require('../common/audit');
  const authn = require('../authn/authn');
  const config = require('../common/config');
  const consent = require('../common/consent');
  const errorCodes = require('../common/error_codes');
  const actions = require('../admin-core/admin_actions');
  const ldap = require('../ldap/ldap_server');
  const realms = require('../common/realms');
  const roles = require('../common/roles');
  const stats = require('../common/admin_stats');
  const screen = require('./tools/authn_screen');
  const store = standIn(realms);
  const server = http.createServer(app);
  await new Promise(function (resolve) {
    server.listen(0, '127.0.0.1', resolve);
  });
  const port = server.address().port;
  applications.createApplication({ identifier: 'ur-api',
    protocols: ['oauth2'],
    fields: { oauthClientId: 'ur-api', oauthPermissionBaseUri: API_BASE,
              oauthPermission: ['write|Write to the API'] } });
  applications.createApplication({ identifier: ID, protocols: ['oauth2'],
    fields: { oauthClientId: ID, oauthClientSecret: SECRET,
              oauthRedirectUri: [REDIRECT],
              oauthTokenEndpointAuthMethod: 'client_secret_post',
              oauthDelegatedPermission: [PERMISSION],
              oauthAllowedScope: ['openid', 'offline_access', 'profile'],
              oauthGrantType: ['authorization_code', 'password',
                               'refresh_token'] } });
  ['ur-alice', 'ur-bob', 'ur-carol', 'ur-dave', 'ur-erin', 'ur-frank']
    .forEach(function (name) {
      ldap.createUser(name, { invent: false });
    });
  config.setOverride('oauth2.consentRequired', false);
  const C = { client_id: ID, client_secret: SECRET };

  const post = function (at, form) {
    return request(port, {}, 'POST', at, Object.assign({}, C, form));
  };
  const signIn = async function (username) {
    const jar = {};
    const verifier = crypto.randomBytes(32).toString('base64url');
    let answer = await request(port, jar, 'GET', '/oauth2/authorize?' +
      new URLSearchParams({ client_id: ID, response_type: 'code',
        redirect_uri: REDIRECT, scope: 'openid', state: 's',
        nonce: crypto.randomBytes(8).toString('hex'),
        code_challenge_method: 'S256',
        code_challenge: crypto.createHash('sha256').update(verifier)
          .digest('base64url') }));
    if (/\/authn\/login/.test(answer.location)) {
      const posted = await screen.submit({ port: port, jar: jar,
        at: answer.location, fields: { action: 'login',
          username: username, password: 'anything' } });
      answer = await request(port, jar, 'GET',
        String(posted.headers.location || '')
          .replace(/^https?:\/\/[^/]+/, ''));
    }
    const code = new URLSearchParams(answer.location.split('?')[1] || '')
      .get('code') || '';
    return (await post('/oauth2/token', { grant_type: 'authorization_code',
      code: code, redirect_uri: REDIRECT, code_verifier: verifier })).json;
  };
  const password = async function (username, scope) {
    return (await post('/oauth2/token', { grant_type: 'password',
      username: username, password: 'anything',
      scope: scope || 'openid offline_access' })).json;
  };
  const refresh = function (token) {
    return post('/oauth2/token', { grant_type: 'refresh_token',
                                   refresh_token: String(token) });
  };
  const active = async function (token) {
    return (await post('/oauth2/introspect', { token: token })).json
      .active === true;
  };
  const said = function (answer) {
    return answer.status + ' ' + answer.text.slice(0, 300);
  };
  const answers = function () {
    store.fail.index = false;
    store.fail.rows = false;
    store.fail.unopened = '';
    later(6000);
  };

  // --- A. the refresh ------------------------------------------------------
  const first = await signIn('ur-alice');
  const session = stats.sessionIdOfJti(claimsOf(first.access_token).jti);
  store.settle();
  store.fail.rows = true;
  const down = await refresh(first.refresh_token);
  check(!!session && down.status === HttpStatus.SERVICE_UNAVAILABLE &&
        down.json.error === 'temporarily_unavailable' &&
        !down.json.access_token && !/STS-/.test(down.text),
        'A1. a renewal is refused while the register cannot be read',
        said(down));
  answers();
  store.settle();
  const up = await refresh(first.refresh_token);
  const read = store.asked.reads.filter(function (one) {
    return one.indexOf(TOKENS + ' ') === 0;
  });
  check(up.status === HttpStatus.OK && !!up.json.access_token &&
        stats.sessionIdOfJti(claimsOf(up.json.access_token).jti) === session,
        'A2. the same refresh token works once the store answers, and what ' +
        'it buys is of the same sign-on session', said(up));
  check(read.length === 1, 'A3. an ordinary renewal reads the register once',
        read.join(' | '));

  // --- B. RFC 7009 ---------------------------------------------------------
  const bob = await password('ur-bob');
  store.settle();
  store.fail.index = true;
  const early = await post('/oauth2/revoke', { token: bob.refresh_token });
  check(early.status === HttpStatus.SERVICE_UNAVAILABLE &&
        early.json.error === 'temporarily_unavailable' &&
        !(await active(bob.refresh_token)),
        'B1. the revocation endpoint answers 503 while the grant\'s tokens ' +
        'cannot be read, the token presented revoked', said(early));
  answers();
  const done = await post('/oauth2/revoke', { token: bob.refresh_token });
  check(done.status === HttpStatus.OK && !(await active(bob.access_token)),
        'B2. and 200 when asked again, the access token of the grant revoked',
        said(done));

  // --- C. the administrator ------------------------------------------------
  const carol = [await password('ur-carol'), await password('ur-carol')];
  store.settle();
  store.fail.unopened = claimsOf(carol[0].access_token).jti;
  let act = null;
  try {
    act = actions.tokenAction({ action: 'revoke-subject',
                                subject: 'ur-carol' });
  } catch (e) {
    log.debug("Caught in sections(): " + ((e && e.message) || e));
    act = { ok: null, errors: [String((e && e.message) || e)] };
  }
  check(act.ok === false && errorCodes.codeOf(act) === 'STS-ADMIN-1139' &&
        /not all of them/.test(act.errors.join(' ')) &&
        !(await active(carol[1].access_token)) &&
        (await active(carol[0].access_token)),
        'C1. revoking a subject says it is not finished; what could be read ' +
        'is revoked', JSON.stringify(act));
  answers();
  act = actions.tokenAction({ action: 'revoke-subject',
                              subject: 'ur-carol' });
  check(act.ok === true && !(await active(carol[0].access_token)),
        'C2. and done again it is finished', JSON.stringify(act));

  // --- D. a sign-out and a consent -----------------------------------------
  const revocation = HAS_JOB
    ? require('../oauth-oidc/authorization_revocation') : null;
  const drained = async function () {
    later(6000);
    const out = await revocation.drain('');
    return out;
  };
  config.setOverride('global.mode', 'development');
  const dave = await signIn('ur-dave');
  const daveSession = stats.sessionIdOfJti(claimsOf(dave.access_token).jti);
  store.settle();
  store.fail.index = true;
  const ended = authn.endSessionById(daveSession, 'a test', 'user');
  check(!!ended && !authn.sessionById(daveSession),
        'D1. a session ends though its tokens cannot be read', '');
  answers();
  if (HAS_JOB) {
    const before = await active(dave.refresh_token);
    const out = await drained();
    check(before && out.finished === 1 &&
          !(await active(dave.refresh_token)) &&
          revocation.pendingIn('') === 0,
          'D2. and the job revokes them once it can', JSON.stringify(out));
  }
  config.setOverride('oauth2.consentRequired', true);
  const erin = await password('ur-erin', 'openid profile offline_access');
  const recorded = consent.record('ur-erin', ID, ['profile']);
  store.settle();
  store.fail.index = true;
  let withdrawn = null;
  try {
    withdrawn = consent.revoke('ur-erin', ID, 'profile', 'ur-erin');
  } catch (e) {
    log.debug("Caught in sections(): " + ((e && e.message) || e));
    withdrawn = { ok: null, message: String((e && e.message) || e) };
  }
  check(withdrawn.ok === true && /could be read/.test(withdrawn.message) &&
        !/No live token/.test(withdrawn.message),
        'D3. a consent is withdrawn though its tokens cannot be read, and ' +
        'the answer says so', JSON.stringify([recorded, withdrawn]));
  answers();
  if (HAS_JOB) {
    const before = await active(erin.access_token);
    const out = await drained();
    check(before && !(await active(erin.access_token)) &&
          !(await active(erin.refresh_token)),
          'D4. and the job revokes them once it can', JSON.stringify(out));
  }
  config.setOverride('oauth2.consentRequired', false);

  // --- E. the job ----------------------------------------------------------
  if (HAS_JOB) {
    await changes(check, { store: store, revocation: revocation,
      password: password, active: active, answers: answers,
      applications: applications, roles: roles, audit: audit,
      config: config });
  }
  Date.now = realNow;
  log.debug("Leaving sections().");
}

async function changes(check, on) {
  log.debug("Entering changes().");
  const rowsOf = function (target) {
    return on.audit.list().filter(function (row) {
      return row.action === 'oauth2.authorization-change-revoked' &&
        row.target === target;
    }).map(function (row) {
      return (row.errorCode || 'done') + ':' + row.detail.revoked;
    });
  };
  on.config.setOverride('oauth2.revokeOnAuthorizationChange', 'on');
  on.config.setOverride('oauth2.delegatedPermissionsEnforced', true);
  const writing = await on.password('ur-frank',
                                    PERMISSION + ' offline_access');
  on.store.settle();
  on.store.fail.index = true;
  const taken = on.applications.updateApplication(ID, {
    attribute: 'oauthDelegatedPermission', mode: 'remove',
    value: PERMISSION, actor: 'ur-admin' });
  const kept = await on.active(writing.access_token);
  check(taken && taken.ok && kept && on.revocation.pendingIn('') === 1 &&
        rowsOf(ID).join() === 'STS-OAUTH-1022:0',
        'E1. a permission taken while the index cannot be read: the change ' +
        'is made, recorded as unfinished, and left for the job',
        JSON.stringify([kept, on.revocation.pendingIn(''), rowsOf(ID)]));
  on.store.asked.indexes.length = 0;
  const soon = await on.revocation.drain('');
  check(soon.waiting === 1 && on.store.asked.indexes.length === 0,
        'E2. a run before the retry\'s time asks nothing',
        JSON.stringify(soon));
  later(6000);
  const again = await on.revocation.drain('');
  later(6000);
  const tooSoon = await on.revocation.drain('');
  check(again.slices === 1 && again.finished === 0 && tooSoon.slices === 0 &&
        tooSoon.waiting === 1 && on.revocation.pendingIn('') === 1,
        'E3. a retry that fails too is kept, and waits longer',
        JSON.stringify([again, tooSoon]));
  on.answers();
  const last = await on.revocation.drain('');
  check(last.finished === 1 && !(await on.active(writing.access_token)) &&
        !(await on.active(writing.refresh_token)) &&
        on.revocation.pendingIn('') === 0 &&
        rowsOf(ID)[0] === 'done:2',
        'E4. and once the index answers, every token that carried it is ' +
        'revoked and the change recorded as done',
        JSON.stringify([last, rowsOf(ID)]));

  // One row that cannot be read, beside one that can.
  const ROLE = 'ur-viewer';
  on.roles.write(ROLE, { description: 'a test', users: ['ur-frank'],
                         permissions: [] });
  const two = [await on.password('ur-frank'), await on.password('ur-frank')];
  on.store.settle();
  on.store.fail.unopened = claimsOf(two[0].access_token).jti;
  on.roles.write(ROLE, { description: 'a test', users: [],
                         permissions: [] });
  const half = [await on.active(two[0].access_token),
                await on.active(two[1].access_token)];
  check(half.join() === 'true,false' && on.revocation.pendingIn('') === 1,
        'E5. a role taken while one of the person\'s tokens cannot be read: ' +
        'the other is revoked at once', half.join() + ' ' +
        on.revocation.pendingIn(''));
  on.answers();
  const end = await on.revocation.drain('');
  check(end.finished === 1 && !(await on.active(two[0].access_token)) &&
        on.revocation.pendingIn('') === 0,
        'E6. and that one once it can be', JSON.stringify(end));
  log.debug("Leaving changes().");
}

async function childMain() {
  log.debug("Entering childMain().");
  const out = [];
  const check = function (ok, what, detail) {
    out.push({ ok: !!ok, what: what, detail: String(detail || '') });
  };
  try {
    await sections(check);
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
    env: Object.assign({}, process.env, { UNREAD_REVOCATION_CHILD: '1' }),
    encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, timeout: 180000 });
  const line = /RESULT (.*)/.exec(child.stdout || '');
  const rows = line ? JSON.parse(line[1]) : [];
  rows.forEach(function (row) {
    t.check(row.ok, row.what, row.detail);
  });
  t.equal(rows.length, HAS_JOB ? 17 : 9, 'every assertion of the child ran');
  if (!rows.length) {
    t.log.info(String(child.stderr || child.stdout).slice(-2000));
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'unread_revocation',
  describe: 'while the token register cannot be read a renewal is refused, ' +
            'and a revocation is not counted as done but done again',
  run: run
};

if (process.env.UNREAD_REVOCATION_CHILD === '1') {
  childMain();
}
