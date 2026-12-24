// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: admin_token_paste_kept.js
//
// ===========================================================================
// WHAT AN ADMINISTRATOR PASTES IS KEPT ONLY AS A JTI THIS REALM KNOWS (#2863).
//
// `AdminActions.jtiFrom()` took a pasted value it could not read a jti out of
// as the jti itself, so an opaque handle, another realm's encrypted token or
// a mangled JWT became a key of the persisted `revokedJtis`, a log line and
// a sentence of the answer, in full.
//
//   A  an opaque handle this realm did not issue, five parts that will not
//      open, three that are not a JWT and a JWT with no jti: each refused
//      STS-ADMIN-1133 at revoke and at both restores, and the value is in
//      neither the revoked set, the debug log nor the answer
//   B  what is read still works: the jti of a JWT this realm signed (one it
//      did not is refused), a bare jti the register or the revoked set holds,
//      and an opaque access token this realm issued, read to its jti with
//      the handle nowhere
//
// In a CHILD PROCESS, because it logs at debug and captures every line.
// ===========================================================================

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({ name: 'admin_token_paste_kept',
  level: process.env.LOG_LEVEL || 'info' });

const OUT = 'ADMIN_TOKEN_PASTE_OUT';

async function childMain() {
  log.debug("Entering childMain().");
  const nodeCrypto = require('crypto');
  const helpers = require('../common/helpers');
  const config = require('../common/config');
  const stats = require('../common/admin_stats');
  const opaque = require('../oauth-oidc/opaque_access_token');
  const actions = require('../admin-core/admin_actions');
  // The logout page's acts answer only once the logout model is loaded.
  require('../logout/logout');
  const errorCodes = require('../common/error_codes');
  const records = [];
  helpers.log.addStream({ level: 'debug', type: 'raw',
    stream: { write: function (rec) {
      records.push(JSON.stringify(rec));
    } } });
  helpers.log.level('debug');
  const b64u = function (o) {
    return Buffer.from(JSON.stringify(o)).toString('base64url');
  };
  const random = function () {
    return nodeCrypto.randomBytes(32).toString('base64url');
  };
  const out = { refused: [], read: {} };
  const unreadable = {
    'an opaque handle this realm did not issue': random(),
    'five parts that will not open': [random(), random(), random(),
                                      random(), random()].join('.'),
    'three parts that are not a JWT': [random(), random(),
                                       random()].join('.'),
    'a JWT with no jti': [b64u({ alg: 'ES256' }),
                          b64u({ sub: 'ada', marker: random() }),
                          random()].join('.')
  };
  const acts = [
    function (value) {
      return actions.tokenAction({ action: 'revoke', target: value });
    },
    function (value) {
      return actions.tokenAction({ action: 'restore', target: value });
    },
    function (value) {
      return actions.logoutAction({ action: 'restore-token', user: 'ada',
                                    jti: value });
    }];
  Object.keys(unreadable).forEach(function (what) {
    const value = unreadable[what];
    let revokedNow = false;
    const answers = acts.map(function (act, i) {
      const answer = act(value);
      if (i === 0) {
        // Read right after the revoke: the restores would delete it again.
        revokedNow = stats.isRevoked(value) ||
          value.split('.').some(function (piece) {
            return stats.isRevoked(piece);
          });
      }
      return answer;
    });
    // The secret part of each: the whole value, and its longest piece.
    const pieces = value.split('.').sort(function (a, b) {
      return b.length - a.length;
    });
    const seen = records.join('\n') + JSON.stringify(answers);
    out.refused.push({
      what: what,
      codes: answers.map(function (a) {
        return errorCodes.codeOf(a) + ':' + (a && a.ok);
      }),
      revoked: revokedNow,
      leaked: seen.indexOf(value) >= 0 || seen.indexOf(pieces[0]) >= 0
    });
  });
  // B. A JWT's jti.
  const jwtJti = 'atpk-jwt-' + process.pid;
  // certificate-header: none — a test's token, no use case.
  const jwt = helpers.signJwtAs({ jti: jwtJti, sub: 'ada' }, 'RS256');
  // Another's: not this realm's to revoke, and nothing is kept (#3219).
  const foreignJti = 'atpk-foreign-' + process.pid;
  const foreign = [b64u({ alg: 'ES256' }),
                   b64u({ jti: foreignJti, sub: 'ada' }), random()].join('.');
  const byForeign = actions.tokenAction({ action: 'revoke',
                                          target: foreign });
  out.read.foreign = { code: errorCodes.codeOf(byForeign), ok: byForeign.ok,
                       revoked: stats.isRevoked(foreignJti) };
  const byJwt = actions.tokenAction({ action: 'revoke', target: jwt });
  out.read.jwt = { ok: byJwt.ok, revoked: stats.isRevoked(jwtJti) };
  // A bare jti the revoked set holds, restored by name.
  const restored = actions.tokenAction({ action: 'restore', target: jwtJti });
  out.read.bare = { ok: restored.ok, revoked: stats.isRevoked(jwtJti) };
  // An opaque access token this realm issued.
  config.setOverride('oauth2.accessTokenFormat', 'opaque');
  const now = Math.floor(Date.now() / 1000);
  const opaqueJti = 'atpk-opaque-' + process.pid;
  const handle = opaque.mint({ typ: 'Bearer', jti: opaqueJti, iat: now,
                               exp: now + 3600, sub: 'ada',
                               client_id: 'sts-api-client',
                               scope: 'openid' }, {});
  const before = records.length;
  const byHandle = actions.tokenAction({ action: 'revoke',
                                         target: String(handle) });
  const after = records.slice(before).join('\n') + JSON.stringify(byHandle);
  out.read.opaque = { ok: byHandle.ok, jti: byHandle.jti,
                      revoked: stats.isRevoked(opaqueJti),
                      handleRevoked: stats.isRevoked(String(handle)),
                      leaked: after.indexOf(String(handle)) >= 0 };
  fs.writeFileSync(process.env[OUT], JSON.stringify(out));
  log.debug("Leaving childMain().");
}

async function run(t) {
  log.debug("Entering run().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'atpk-'));
  const file = path.join(dir, 'out.json');
  let out = null;
  try {
    const env = Object.assign({}, process.env, { [OUT]: file });
    delete env.CONFIG_FILE;
    const ran = childProcess.spawnSync(process.execPath, [__filename],
      { env: env, encoding: 'utf8', timeout: 120000,
        maxBuffer: 256 * 1024 * 1024 });
    try {
      out = JSON.parse(fs.readFileSync(file, 'utf8'));
    } catch (e) {
      log.debug("Caught in run(): " + ((e && e.message) || e));
      out = null;
    }
    t.check(!!out, 'the child ran', out ? '' :
            String(ran.stderr || ran.error || '').slice(-2000));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  if (!out) {
    log.debug("Leaving run(). No result.");
    return;
  }
  const wanted = 'STS-ADMIN-1133:false';
  t.check(out.refused.every(function (r) {
    return r.codes.every(function (c) {
      return c === wanted;
    });
  }), 'A1. a value this realm cannot read a jti out of is refused ' +
      'STS-ADMIN-1133 at revoke, at restore and at the logout page\'s restore',
      JSON.stringify(out.refused));
  t.check(out.refused.every(function (r) {
    return !r.revoked;
  }), 'A2. and none of it is in the revoked set',
      JSON.stringify(out.refused));
  t.check(out.refused.every(function (r) {
    return !r.leaked;
  }), 'A3. and none of it is in the debug log or the answer',
      JSON.stringify(out.refused));
  t.check(out.read.jwt.ok && out.read.jwt.revoked,
          'B1. a JWT\'s jti is still read and revoked',
          JSON.stringify(out.read.jwt));
  t.check(!out.read.foreign.ok && !out.read.foreign.revoked &&
          out.read.foreign.code === 'STS-ADMIN-1137',
          'B1. a JWT this realm did not sign is refused, and its jti kept ' +
          'nowhere', JSON.stringify(out.read.foreign));
  t.check(out.read.bare.ok && !out.read.bare.revoked,
          'B2. a bare jti the revoked set holds is still restored by name',
          JSON.stringify(out.read.bare));
  t.check(out.read.opaque.ok && out.read.opaque.revoked &&
          !out.read.opaque.handleRevoked && !out.read.opaque.leaked,
          'B3. an opaque access token this realm issued is revoked by its ' +
          'jti, and the handle is in neither the set, the log nor the answer',
          JSON.stringify(out.read.opaque));
  log.debug("Leaving run().");
}

if (require.main === module) {
  childMain().catch(function (e) {
    log.debug("Caught in childMain(): " + ((e && e.message) || e));
    process.stderr.write(String((e && e.stack) || e) + '\n');
    process.exitCode = 1;
  }).then(function () {
    process.exit(process.exitCode || 0);
  });
}

module.exports = {
  name: 'admin_token_paste_kept',
  describe: 'a value an administrator pastes to revoke or restore is kept, ' +
            'logged and repeated only as a jti this realm knows (#2863)',
  run: run
};
