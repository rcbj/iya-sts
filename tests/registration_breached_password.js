// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: registration_breached_password.js
//
// ===========================================================================
// NATIVE SELF-REGISTRATION SCREENS THE CHOSEN PASSWORD AGAINST PWNED
// PASSWORDS (#3035, ASVS 5.0.0 6.2.12), as every other door that sets a
// password does.
//
// Until #3035 `Registration.finishPassword()` called
// `credentials.setPassword()` with nothing screened first, so
// `preparePassword()` found no verdict, logged STS-AUTHN-0223 and set a
// breached password. Driven over HTTP against the whole stack, in product
// mode with `risk.breachCheck` on and the range API STUBBED (nothing here
// dials the internet; the "breached" password is one this file makes up and
// lists in its own fake answer):
//
//   1. step 2 with a password the stub lists is refused 400 with the
//      sentence every other door answers, setPassword's refusal carries
//      STS-AUTHN-0222, and no entry remains for the name (the entry made
//      before the password was set is compensated)
//   2. the range API was asked for that password's prefix, and only the
//      prefix — the screen ran, so setPassword had a verdict to read and
//      did not log STS-AUTHN-0223
//   3. step 2 with a password the stub does not list registers (201), the
//      person exists, and its verdict was remembered (screened, clean)
//
// In a child process on a loopback port, as registration_review.js is,
// because the whole stack is loaded and its settings are changed.
// ===========================================================================

delete process.env.CONFIG_FILE;

const childProcess = require('child_process');
const HttpStatus = require('../common/http_status');
const path = require('path');

const log = require('bunyan').createLogger({
  name: 'registration_breached_password',
  level: process.env.LOG_LEVEL || 'info' });

const CHILD = 'STS_REGISTRATION_BREACHED_CHILD';
// Made up here, and "breached" only because the stub below says so.
const BREACHED = 'Breached-Horse-Battery-3035!';
const CLEAN = 'Unlisted-Horse-Battery-3035!';

async function child() {
  log.debug("Entering child().");
  const http = require('http');
  require('../common/protocol_stack');
  const app = require('../common/app');
  const config = require('../common/config');
  const ldap = require('../ldap/ldap_server');
  const stsCrypto = require('../common/crypto');
  const errorCodes = require('../common/error_codes');
  const Sentence = require('../common/sentence');
  const credentials = require('../common/credentials');
  const breached = require('../common/breached_passwords');
  const federationHttp = require('../federation/federation_http');
  const mailUses = require('../common/mail_uses');
  const mailModule = require('../common/mail');
  const signups = require('../authn/registration_signups').shared();
  const screen = require('./tools/authn_screen');
  const out = {};
  const set = function (key, value) {
    config.setOverride(key, value);
  };
  const server = http.createServer(app);
  await new Promise(function (r) {
    server.listen(0, '127.0.0.1', r);
  });
  const port = server.address().port;
  set('security.rateLimitPerAddress', 10000);
  set('security.rateLimitPerIdentity', 1000);
  set('selfService.attemptsPerAddress', 0);
  // NATIVE REGISTRATION NEEDS A MAIL PROVIDER: the child has no relay, so
  // mail is made ready and nothing is sent (registration_review.js's way).
  mailUses.verificationBlocked = function () {
    return null;
  };
  mailModule.sendToSignupAddress = function () {
    return { ok: true, queued: [{ id: 'stub' }] };
  };
  set('selfService.enabled', true);
  set('selfService.nativeRegistration', true);
  set('selfService.defaultAccountStatus', 'active');

  // THE RANGE API, STUBBED: it lists BREACHED's suffix and a decoy.
  const bad = stsCrypto.pwnedPasswordDigest(BREACHED);
  const good = stsCrypto.pwnedPasswordDigest(CLEAN);
  const asked = [];
  federationHttp.fetchPublished = function (url) {
    asked.push(String(url));
    const prefix = String(url).slice(-5);
    const lines = ['0000000000000000000000000000000000A:3'];
    if (prefix === bad.slice(0, 5)) {
      lines.push(bad.slice(5) + ':42');
    }
    return Promise.resolve({ ok: true, status: HttpStatus.OK,
                             body: Buffer.from(lines.join('\r\n')) });
  };
  // WHAT setPassword ANSWERED, read through, not replaced.
  const setAnswers = [];
  const realSetPassword = credentials.setPassword;
  credentials.setPassword = function (who, password, opts) {
    const answer = realSetPassword.call(credentials, who, password, opts);
    setAnswers.push({ who: String(who), ok: !!(answer && answer.ok),
                      code: errorCodes.codeOf(answer) || '' });
    return answer;
  };

  const arrive = async function () {
    const jar = {};
    await screen.call({ port: port, jar: jar, method: 'GET',
                        path: '/authn/register' });
    const s = await screen.call({ port: port, jar: jar, method: 'GET',
                                  path: '/authn-api/register/status' });
    return { jar: jar, opened: { csrf: s.json && s.json.csrf, prefix: '' } };
  };
  const register = async function (name, password) {
    const a = await arrive();
    const tok = signups.mint(name + '@reg.example').token;
    const r = await screen.act({ port: port, jar: a.jar, opened: a.opened,
      path: '/authn-api/register/native',
      body: { token: tok, username: name, password: password, sn: 'S',
              cn: 'C S', givenName: 'C' } });
    let json = null;
    try {
      json = JSON.parse(String(r.text));
    } catch (e) {
      log.debug("Caught in register(): " + ((e && e.message) || e));
      json = null;
    }
    return { status: r.status || r.apiStatus, json: json,
             text: String(r.text).slice(0, 400) };
  };

  set('global.mode', 'product');
  set('risk.breachCheck', 'on');
  breached.forget();
  try {
    // 1 and 2: a breached password.
    const refused = await register('regbreach', BREACHED);
    out.refused = {
      status: refused.status,
      errors: refused.json ? refused.json.errors : null,
      text: refused.text,
      expected: String(Sentence.say('refusals.password.breached')),
      exists: !!ldap.existingUserEntry('regbreach'),
      set: setAnswers.filter(function (one) {
        return one.who === 'regbreach';
      }),
      askedPrefix: asked.indexOf(String(config.value('risk.breachApiUrl')) +
                                 bad.slice(0, 5)) >= 0,
      leaked: asked.some(function (url) {
        return url.indexOf(bad.slice(5)) >= 0 ||
               url.indexOf(BREACHED) >= 0;
      })
    };
    // 3: a clean one.
    const made = await register('regclean', CLEAN);
    const verdict = breached.verdictOf(CLEAN);
    out.clean = {
      status: made.status,
      text: made.text,
      exists: !!ldap.existingUserEntry('regclean'),
      set: setAnswers.filter(function (one) {
        return one.who === 'regclean';
      }),
      askedPrefix: asked.indexOf(String(config.value('risk.breachApiUrl')) +
                                 good.slice(0, 5)) >= 0,
      verdict: verdict ? { breached: !!verdict.breached } : null
    };
  } finally {
    credentials.setPassword = realSetPassword;
    config.clearOverride('global.mode');
    config.clearOverride('risk.breachCheck');
    breached.forget();
  }
  server.close();
  process.stdout.write('RESULT ' + JSON.stringify(out) + '\n');
  log.debug("Leaving child().");
}

if (process.env[CHILD]) {
  child().then(function () {
    process.exit(0);
  }, function (e) {
    process.stderr.write(String(e && e.stack) + '\n');
    process.exit(2);
  });
}

/**
 * Runs the child and asserts what it saw.
 *
 * @param t - the harness
 * @returns nothing
 */
async function run(t) {
  log.debug("Entering run().");
  const ran = childProcess.spawnSync(process.execPath, [__filename], {
    env: Object.assign({}, process.env, { [CHILD]: '1', LOG_LEVEL: 'fatal',
                                          STS_LOG_LEVEL: 'fatal' }),
    cwd: path.join(__dirname, '..'), encoding: 'utf8', timeout: 300000,
    maxBuffer: 64 * 1024 * 1024 });
  const line = String(ran.stdout || '').split('\n').filter(function (one) {
    return one.indexOf('RESULT ') === 0;
  })[0];
  t.check(!!line, 'the child answered', String(ran.stderr || '').slice(-800));
  if (!line) {
    log.debug("Leaving run(). No answer.");
    return;
  }
  const got = JSON.parse(line.slice(7));
  const say = JSON.stringify;
  const r = got.refused;
  t.check(r.status === HttpStatus.BAD_REQUEST &&
          say(r.errors) === say([r.expected]),
          '1. a breached password is refused 400 with the sentence every ' +
          'other door answers', say(r));
  t.check(r.set.length === 1 && !r.set[0].ok &&
          r.set[0].code === 'STS-AUTHN-0222',
          '1. setPassword refused it with STS-AUTHN-0222', say(r.set));
  t.check(!r.exists, '1. no entry remains for the refused registration ' +
          '(the entry made before the password is compensated)', say(r));
  t.check(r.askedPrefix && !r.leaked, '2. the password was screened ' +
          'first (its five-character prefix asked, nothing more sent), so ' +
          'setPassword read a verdict rather than logging STS-AUTHN-0223',
          say(r));
  const c = got.clean;
  t.check(c.status === HttpStatus.CREATED && c.exists &&
          c.set.length === 1 && c.set[0].ok,
          '3. a password the range API does not list registers', say(c));
  t.check(c.askedPrefix && c.verdict && c.verdict.breached === false,
          '3. the clean password was screened too, and its verdict ' +
          'remembered for setPassword', say(c));
  log.debug("Leaving run().");
}

module.exports = {
  name: 'registration_breached_password',
  describe: 'native self-registration screens the chosen password against ' +
    'Pwned Passwords (stubbed) and refuses a breached one with ' +
    'STS-AUTHN-0222, leaving no entry (#3035, ASVS 5.0.0 6.2.12)',
  run: run
};
