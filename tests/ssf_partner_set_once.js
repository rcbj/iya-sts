// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: ssf_partner_set_once.js
//
// ===========================================================================
// A PARTNER'S SECURITY EVENT TOKEN IS ACTED ON ONCE, AND AN EVENT GOES ONLY
// TO WHOM IT MAY. In a child process with the whole stack loaded, against
// real relationships in the real directory and a fake partner's keys.
//
//   A. two copies of one SET arriving together: one is acted on, the other
//      is asked for again (or acknowledged), and a later copy is a duplicate;
//   B. a forged SET naming a `jti` does not make the partner's own SET with
//      that `jti` a duplicate, whether it was refused (signatures required)
//      or recorded (development), nor does one with another audience;
//   C. a SET acted on is remembered when the inbox no longer holds it: an
//      account-disabled is not acted on again after the account-enabled
//      that lifted it;
//   D. a SET older than the memory is recorded and not acted on; one with no
//      `iat`, or one in the future, is refused;
//   E. a claim store that cannot be asked is a 503 with Retry-After and no
//      act, and the partner's next attempt acts; so does the attempt after
//      an act that threw;
//   F. an event for a pairwise client whose subject cannot be worked out is
//      not sent, and never with the public subject; a client that has one
//      still gets the event;
//   G. an application registry that cannot be read withholds the event;
//   H. a subject `format` called `constructor` is an unknown format, and
//      `Authorization: Basic` with nothing after it is no user name.
// ===========================================================================

delete process.env.CONFIG_FILE;

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({ name: 'ssf_partner_set_once',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

function childMain() {
  const ROOT_DIR = process.env.SO_ROOT;
  const OUT = process.env.SO_OUT;
  const fsC = require('fs');
  const crypto = require('crypto');
  const findings = [];
  const note = function (ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  };
  (async function () {
    require(ROOT_DIR + '/common/protocol_stack');
    const config = require(ROOT_DIR + '/common/config');
    const errorCodes = require(ROOT_DIR + '/common/error_codes');
    const HttpStatus = require(ROOT_DIR + '/common/http_status');
    const ldap = require(ROOT_DIR + '/ldap/ldap_server');
    const applications = require(ROOT_DIR + '/common/applications');
    const helpers = require(ROOT_DIR + '/common/helpers');
    const federation = require(ROOT_DIR + '/federation/federation');
    const fedLinks = require(ROOT_DIR + '/federation/federation_links');
    const fedBlocks = require(ROOT_DIR + '/federation/federation_blocks');
    const claims = require(ROOT_DIR + '/cluster/cluster_claims');
    const module_ = require(ROOT_DIR + '/ssf/ssf_transmitters');
    config.setOverride('ssf.actOnSignalsInDevelopment', true);
    config.setOverride('ssf.foreignInboxMax', 10);

    const ISS = 'https://tx.test/realm/partner';
    const RISC = 'https://schemas.openid.net/secevent/risc/event-type/';
    const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const other = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const jwk = Object.assign(pair.publicKey.export({ format: 'jwk' }),
                              { kid: 'tx-1', alg: 'ES256', use: 'sig' });
    const sign = function (body, key) {
      const input = [{ alg: 'ES256', kid: 'tx-1', typ: 'secevent+jwt' }, body]
        .map(function (one) {
          return Buffer.from(JSON.stringify(one)).toString('base64url');
        }).join('.');
      return input + '.' + crypto.sign('sha256', Buffer.from(input),
        { key: key || pair.privateKey, dsaEncoding: 'ieee-p1363' })
        .toString('base64url');
    };
    const nowS = Math.floor(Date.now() / 1000);
    const set = function (event, over) {
      return Object.assign({ iss: ISS, aud: 'realm-receiver', iat: nowS,
        jti: crypto.randomBytes(8).toString('hex'),
        sub_id: { format: 'iss_sub', iss: ISS, sub: 'ext-alice' },
        events: { [RISC + event]: {} } }, over || {});
    };
    const revoked = [];
    let claimsAnswer = null;
    let failAct = false;
    const deps = Object.assign(module_.SsfTransmitters.defaultDeps(), {
      jwks: function () {
        return { ensure: function () {
          return new Promise(function (resolve) {
            setImmediate(function () {
              resolve({ ok: true, jwks: { keys: [jwk] }, why: '' });
            });
          });
        }, forget: function () {
          return true;
        } };
      },
      authn: function () {
        return { sessions: new Map(), sessionEnded: function () {
          return false;
        }, sessionsForRelationship: function () {
          return [];
        } };
      },
      logout: function () {
        return { endPartnerSession: function () {
          return { terminated: [] };
        }, terminate: function () {
          return { terminated: [] };
        }, revokeGrantsOf: function (key) {
          revoked.push(key);
          return { terminated: [] };
        } };
      },
      signalPep: function () {
        if (failAct) {
          throw new Error('the policy could not be read');
        }
        return require(ROOT_DIR + '/xacml/xacml_signal_pep');
      },
      clusterClaims: Object.assign({}, claims, {
        claim: function (opts) {
          return claimsAnswer ? Promise.resolve(claimsAnswer)
                              : claims.claim(opts);
        }
      })
    });
    const rx = new module_.SsfTransmitters(deps);

    ldap.createUser('ft-alice', { invent: false,
      attributes: { mail: 'alice@ft.test' } });
    federation.create({ fedId: 'partner', fedRole: 'service-provider',
                        fedProtocol: 'oidc', fedPeer: ISS });
    [['fedEnabled', 'TRUE'], ['fedSignalsEnabled', 'TRUE'],
     ['fedSignalsTokenUrl', 'https://tx.test/token'],
     ['fedSignalsClientId', 'realm-receiver'],
     ['fedSignalsClientSecret', 'shh']].forEach(function (one) {
      federation.update('partner', { field: one[0], value: one[1] });
    });
    federation.writeFederationLink('ft-alice',
      fedLinks.linkValue('partner', ISS, 'ext-alice'), true, {});
    const state = rx.stateOf('partner');
    state.config = { issuer: ISS, jwks_uri: 'https://tx.test/jwks' };
    state.streamId = 's-1';
    state.streamAud = ['realm-receiver'];
    state.delivery = 'push';
    state.pushSecretDigest = module_.SsfTransmitters.digest('Bearer push');
    rx.save(state);
    const rel = function () {
      return federation.get('partner');
    };
    const push = function (body, key) {
      return rx.receive(rel(), sign(body, key), 'push');
    };
    const acts = function () {
      return revoked.length;
    };
    const blocked = function () {
      return !!fedBlocks.blockOf('partner', 'ft-alice');
    };

    // --- A. two copies together -------------------------------------------
    const twice = set('account-disabled');
    const both = await Promise.all([push(twice), push(twice), push(twice)]);
    const later = await push(twice);
    note(acts() === 1 && blocked() && later.ok && later.duplicate &&
         both.filter(function (one) {
           return one.ok && !one.duplicate;
         }).length === 1,
         'A1. three copies of one SET arriving together are acted on once, ' +
         'and a later one is a duplicate',
         JSON.stringify([acts(), both, later]));

    // --- C. the inbox no longer holds it ----------------------------------
    const lifted = await push(set('account-enabled'));
    for (let i = 0; i < 12; i++) {
      await push(set('account-enabled'));
    }
    const inInbox = rx.report({}).received.some(function (row) {
      return row.jti === twice.jti;
    });
    const replay = await push(twice);
    note(lifted.ok && !inInbox && !blocked() && acts() === 1 && replay.ok &&
         replay.duplicate,
         'C1. an account-disabled sent again after the inbox dropped it does ' +
         'not undo the account-enabled that lifted it',
         JSON.stringify([inInbox, blocked(), acts(), replay]));

    // --- B. a forged SET first ---------------------------------------------
    let before = acts();
    config.setOverride('ssf.receiveRequireSignature', true);
    const real1 = set('account-disabled');
    const forged1 = await push(real1, other.privateKey);
    config.clearOverride('ssf.receiveRequireSignature');
    const genuine1 = await push(real1);
    note(!forged1.ok && genuine1.ok && !genuine1.duplicate &&
         acts() === before + 1,
         'B1. the partner\'s SET is acted on after a forged one with its ' +
         'jti was refused', JSON.stringify([forged1, genuine1]));
    before = acts();
    const real2 = set('account-disabled');
    const forged2 = await push(real2, other.privateKey);
    const genuine2 = await push(real2);
    note(forged2.ok && acts() === before + 1 && !genuine2.duplicate,
         'B2. and after one development recorded unverified',
         JSON.stringify([forged2, genuine2]));
    before = acts();
    const real3 = set('account-disabled');
    const wrongAud = await push(Object.assign({}, real3, { aud: 'else' }));
    const genuine3 = await push(real3);
    note(!wrongAud.ok && acts() === before + 1 && !genuine3.duplicate,
         'B3. and after one for another audience',
         JSON.stringify([wrongAud, genuine3]));

    // --- D. how old a SET is ------------------------------------------------
    before = acts();
    const old = set('account-disabled', { iat: nowS - 40 * 86400 });
    const oldAnswer = await push(old);
    const oldRow = rx.report({}).received.filter(function (row) {
      return row.jti === old.jti;
    })[0];
    const weekOld = await push(set('account-disabled',
                                   { iat: nowS - 7 * 86400 }));
    note(oldAnswer.ok && oldRow && acts() === before + 1 && weekOld.ok &&
         !weekOld.duplicate,
         'D1. a SET older than the memory of the ones acted on is recorded ' +
         'and not acted on; one a week late is acted on',
         JSON.stringify([oldAnswer, oldRow && oldRow.why, acts() - before]));
    before = acts();
    const noIat = await push(set('account-disabled', { iat: undefined }));
    const ahead = await push(set('account-disabled',
                                 { iat: nowS + 40 * 86400 }));
    const near = await push(set('account-disabled', { iat: nowS + 120 }));
    note(!noIat.ok && !ahead.ok && near.ok && acts() === before + 1,
         'D2. one with no iat, or an iat weeks ahead, is refused; a clock ' +
         'two minutes fast is not', JSON.stringify([noIat, ahead, near]));

    // --- E. the store cannot be asked, and an act that throws -------------
    const answered = function () {
      const out = { headers: {} };
      out.res = { setHeader: function (name, value) {
        out.headers[name] = value;
      }, status: function (code) {
        out.status = code;
        return out.res;
      }, json: function (body) {
        out.body = body;
        return out.res;
      }, end: function () {
        return undefined;
      } };
      return out;
    };
    before = acts();
    const unsure = set('account-disabled');
    claimsAnswer = { ok: false, reason: 'store', why: 'down' };
    const said = answered();
    await rx.pushRoute({ params: { id: 'partner' }, body: sign(unsure),
      headers: { authorization: 'Bearer push' } }, said.res);
    claimsAnswer = null;
    const whileDown = acts() - before;
    const afterwards = await push(unsure);
    note(said.status === HttpStatus.SERVICE_UNAVAILABLE &&
         Number(said.headers['Retry-After']) > 0 &&
         JSON.stringify(said.body).indexOf('STS-') < 0 && whileDown === 0 &&
         afterwards.ok && !afterwards.duplicate && acts() === before + 1,
         'E1. while the claim store cannot be asked a SET is not acted on ' +
         'and the partner is asked to send it again, and then it is',
         JSON.stringify([said.status, said.headers, said.body, whileDown,
                         afterwards]));
    before = acts();
    const broken = set('account-disabled');
    failAct = true;
    let threw = '';
    try {
      const first = await push(broken);
      threw = 'answered ' + JSON.stringify(first);
    } catch (e) {
      threw = 'threw ' + e.message;
    }
    failAct = false;
    const second = await push(broken);
    note(/^threw/.test(threw) && second.ok && !second.duplicate &&
         acts() === before + 1,
         'E2. an act that threw is made on the next attempt',
         JSON.stringify([threw, second]));

    // --- F. a pairwise client with no sector ------------------------------
    config.setOverride('ssf.enabled', 'true');
    config.setOverride('ssf.applicationStreamScope', 'all');
    const ssf = require(ROOT_DIR + '/ssf/ssf');
    const streams = require(ROOT_DIR + '/ssf/ssf_streams');
    const events = require(ROOT_DIR + '/ssf/ssf_events');
    const publicSub = String(helpers.subjectForName('ft-alice') || '');
    // Registered with no redirect URI, as a receiver that only ever asks for
    // tokens of its own is: a pairwise client whose sector nothing names.
    const client = function (id, uris) {
      const done = applications.createApplication({ identifier: id,
        protocols: ['oauth2', 'oidc'], fields: Object.assign({
          oauthClientId: id, oauthSubjectType: 'pairwise' },
          uris ? { oauthRedirectUri: uris } : {}) });
      return done && done.ok !== false ? '' : JSON.stringify(done);
    };
    const clientErrors = [client('so-no-sector', null),
                          client('so-one-host', ['https://a.test/cb'])];
    const sent = [];
    for (const id of ['so-no-sector', 'so-one-host']) {
      const stream = streams.createStream({ delivery: {
        method: streams.DELIVERY_POLL }, events_requested: [
        events.RISC_PREFIX + 'account-disabled'] },
        { issuer: 'https://sts.test', principal: id }).stream;
      const answer = await ssf.transmit(stream, { uri: events.RISC_PREFIX +
        'account-disabled', payload: {}, subject: { format: 'iss_sub',
          iss: 'https://sts.test', sub: publicSub } });
      sent.push({ ok: answer.ok, code: errorCodes.codeOf(answer),
                  told: JSON.stringify((answer.claims || {}).sub_id || null),
                  queued: streams.queueOf(
                    streams.getStream(stream.stream_id)).length });
    }
    note(publicSub && !clientErrors.join('') &&
         applications.clientConfigOf('so-no-sector').subject_type ===
           'pairwise' && !sent[0].ok && sent[0].queued === 0,
         'F1. an event for a pairwise client with no sector is not sent',
         JSON.stringify([clientErrors, sent]));
    note(sent.every(function (one) {
      return publicSub && one.told.indexOf(publicSub) < 0;
    }) && sent[1].ok && sent[1].queued === 1,
         'F2. neither is told the public subject, and one with a sector ' +
         'still gets the event', JSON.stringify([publicSub, sent]));
    config.clearOverride('ssf.applicationStreamScope');

    // --- G. the registry cannot be read -----------------------------------
    const scopes = require(ROOT_DIR + '/ssf/application_sessions');
    const broken_ = new scopes.ApplicationSessions(Object.assign(
      scopes.ApplicationSessions.defaultDeps(), {
        loadApplications: function () {
          return { ssfAllowedEventsFor: function () {
            throw new Error('the directory cannot be read');
          } };
        } }));
    const person = { format: 'iss_sub', iss: 'https://sts.test',
                     sub: publicSub };
    const scope = broken_.scope({ stream_id: 'x', createdBy: 'some-app' },
                                person);
    note(scope === false, 'G1. where the owner of a stream cannot be read ' +
         'the event is withheld', String(scope));

    // --- H. names every object has ------------------------------------------
    const subjects = require(ROOT_DIR + '/ssf/ssf_subjects');
    const formats = ['constructor', 'toString', '__proto__'].map(
      function (format) {
        try {
          const one = JSON.parse('{"format":"' + format + '","a":"b"}');
          const out = subjects.validateSubjectId(one, { path: 'subject' });
          return [out.ok, subjects.subjectKey(one),
                  subjects.describeSubject(one)].join(' ');
        } catch (e) {
          return 'threw ' + e.message;
        }
      });
    note(formats.every(function (one) {
      return /^false /.test(one);
    }), 'H1. a subject format that is a name every object has is unknown',
         JSON.stringify(formats));
    const auth = require(ROOT_DIR + '/ssf/ssf_auth');
    const bare = ['Basic', 'Basic '].map(function (value) {
      const out = auth.authenticate({ method: 'GET', path: '/ssf/stream',
        headers: { authorization: value } }, 'read');
      return out.ok + ' ' + String(out.principal || '') + ' ' +
        String(errorCodes.codeOf(out) || out.errorCode || '');
    });
    note(bare.every(function (one) {
      return /^false /.test(one);
    }), 'H2. Basic with no credential signs nobody in',
         JSON.stringify(bare));

    fsC.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    findings.push({ ok: false, what: 'the child ran to the end',
                    detail: e && e.stack });
    fsC.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

async function run(t) {
  log.debug("Entering run().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ssf-partner-set-once-'));
  const out = path.join(dir, 'findings.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', '(' + childMain.toString() + ')()'], {
      env: Object.assign(clean, { LOG_LEVEL: 'fatal', SO_ROOT: ROOT,
                                  SO_OUT: out }),
      encoding: 'utf8', timeout: 240000, cwd: ROOT });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    // No report: the child died first; its exit and stderr are below.
    findings = null;
  }
  fs.rmSync(dir, { recursive: true, force: true });
  if (!t.check(Array.isArray(findings) && findings.length > 0,
               'the child process reported its findings', 'exit ' +
               result.status + ' ' +
               String(result.stderr || '').slice(-1200))) {
    log.debug("Leaving run(). No findings.");
    return;
  }
  findings.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  log.debug("Leaving run().");
}

module.exports = {
  name: 'ssf_partner_set_once',
  describe: 'a partner\'s Security Event Token is acted on once, a forged ' +
            'one shadows nothing, and an event is withheld where the ' +
            'receiver\'s own subject or entitlement cannot be worked out',
  run: run
};
