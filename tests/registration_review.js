// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: registration_review.js
//
// ===========================================================================
// THE SECURITY REVIEW OF SELF-REGISTRATION (#1395, PR #2754), ONE CHECK PER
// FINDING.
//
// The review found nine blockers and a list of the same round's faults, and
// no test failed for any of them. Each is driven here the way the reviewer
// drove it: the anonymous doors over HTTP against the whole stack, the
// signed-in and administrator operations through their own instances, and
// the jobs through theirs.
//
//   B1  the anonymous JSON social finish is gone: posting a provider subject
//       creates nobody
//   B2  a registration that names an address creates the person
//   B3  every /account-api/self-service operation asks for a recent
//       sign-in, and linkStart refuses as the portal's connect refuses
//   B4  `MAIL` is the address: the domain check, the existence check and
//       the create read it, and a body naming it twice is refused
//   B5  one sign-up link submitted six times at once makes ONE person
//       (the others refused for the link, never the address), and four
//       links naming one username make one
//   B6  the expiry job reads a person again under the person's lock and
//       spares one who became active since the scan; approve and reject
//       race to exactly one decision; a status changed between the read
//       and the write is refused (compare-and-set)
//   B7  enabling an account cancels its deletion request, and the
//       retention job spares an account that is enabled again
//   B8  the expiry job's interval is fixed, whatever the default realm's
//       expiration says
//   S1  RegistrationGate.blocks() blocks when the lookup throws
//   S2  a person cannot set a claim source (title, employeeType,
//       employeeNumber, departmentNumber, uid) at registration or on the
//       profile, and a profile write that fails changes nothing
//   S3  reserved usernames, their lookalikes, and names that are not plain
//       ASCII are refused
//   S4  the hosted page's consent boxes are drawn for the provider buttons
//       and sent with a provider start
//   S5  approve and reject are in the management API's recent-sign-in
//       families
//
// AND THE SECOND ROUND (D1 to D9), each a check that failed before its fix:
//
//   D1  an address given as a list (`['', victim]`, `[null, victim]`), and
//       an empty or null value in any field, are refused, and the victim's
//       address gains no holder
//   D5  an enable through SCIM cancels the deletion request, and a later
//       disable does not let the retention job delete the account
//   D6  a verify while the expiry job holds the person's lock is refused,
//       at the mailed link's door and the registration door, and works
//       after (round three: the lock is in MailUses.completeVerification())
//   D7  a name that differs from a person's only in case and separators,
//       and a reserved word with digits at its edges, are refused; the
//       fold is asked of the username index (round three)
//   D8  a forbidden name under `attributes`, `attributes` as a list, and a
//       `__proto__` key are refused, not dropped
//   D9  the address claim alone keeps six concurrent social registrations
//       to one holder (the directory lookup made blind, the claim held longer);
//       approve's compare-and-set refuses a status changed under it; the
//       provider finish refuses another browser, a context is spent once,
//       and the link is the verified subject; isDisabled() fails closed;
//       a profile write waits for the person's registration lock
//
// AND THE THIRD ROUND:
//
//   R2-5  the retention job keeps an account it cannot tell is disabled
//   R2-6  the anonymous resend answers one 202 for every address and mails
//         only a registration waiting for verification
//
// AND THE FOURTH:
//
//   R4-2  past selfService.maxPendingRegistrations a registration that
//         would add an unactivated account is refused; an administrator's
//         create is not; activating one frees a place; 0 is no limit
//
// AND THE SIXTH, EMAIL-FIRST NATIVE REGISTRATION (rcbj): the decoy answer,
// its name reservations and its equalised work are gone (B9, D2, D3, D4,
// R2-2 and R4-1 tested them), and every native registration here is step
// 2 of a link minted for its address.
//
//   E1  step 1 answers a free, a held, a disabled and a pending address
//       alike and writes nobody; the free one is mailed a link, the
//       others' holders the notice; the record holds the token's digest,
//       never the token; the link makes the person, verified, once
//   E3  step 2 says a name is taken and leaves the link to be retried;
//       five refused submits spend it
//   E4  native registration cannot be turned on without a mail provider
//       (STS-SREG-0033); mail removed later refuses both steps and the
//       discovery document stops offering it
//   E5  a social sign-up with no mail provider succeeds
//   E6  two nodes open one link at once: one holds it; a link another
//       node spent is refused by its spent mark; a link past its time is
//       refused at the read
//   E7  step 2 against an administrator's create of the same name on
//       another node makes nobody
//   E8  at selfService.maxSignupsPerHour step 1 is refused whatever the
//       address
//   R9-1 to R9-3 (round nine, rcbj's rolling window): with an injected
//       clock and a claim store of postgres's semantics, a limit of N
//       admits N, refuses the next and admits again an hour after the
//       first; spent links give no place back and no fixed boundary
//       admits N more; two nodes at the edge admit exactly the limit
//
// D9's and R2-5's "cannot be read" cases STUB the credential read to answer
// `unknown`, which is what Credentials.accountDisabledState() answers when
// the directory's read throws (#2865, merged from develop).
//
// In a child process on a loopback port, as authorization_details_par.js
// is, because the whole stack is loaded and its settings are changed.
// ===========================================================================

delete process.env.CONFIG_FILE;

const childProcess = require('child_process');
const HttpStatus = require('../common/http_status');
const path = require('path');

const log = require('bunyan').createLogger({
  name: 'registration_review',
  level: process.env.LOG_LEVEL || 'info' });

const CHILD = 'STS_REGISTRATION_REVIEW_CHILD';
const PASSWORD = 'Correct-Horse-Battery-1395!';

/**
 * The fake response a management or account operation is handed.
 *
 * @returns the response
 */
function fakeRes() {
  log.debug("Entering fakeRes().");
  const res = {
    locals: {}, statusCode: HttpStatus.OK, body: null, headersSent: false,
    status: function (code) {
      this.statusCode = code;
      return this;
    },
    type: function () {
      return this;
    },
    headers: {},
    set: function (name, value) {
      this.headers[String(name).toLowerCase()] = value;
      return this;
    },
    append: function () {
      return this;
    },
    end: function () {
      this.headersSent = true;
      return this;
    },
    send: function (body) {
      this.body = typeof body === 'string' ? JSON.parse(body) : body;
      this.headersSent = true;
      return this;
    },
    json: function (body) {
      this.body = body;
      this.headersSent = true;
      return this;
    }
  };
  log.debug("Leaving fakeRes().");
  return res;
}

/**
 * The account API helpers an operation is handed, recording what it said.
 *
 * @param said - the list each answer is pushed onto
 * @returns the helpers
 */
function fakeCtx(said) {
  log.debug("Entering fakeCtx().");
  const ctx = {
    BASE: '/account-api',
    json: function (res, status, body) {
      said.push({ status: status, body: body });
      return undefined;
    },
    refuse: function (res, status, code, message) {
      said.push({ status: status, code: code, message: message });
      return undefined;
    },
    baseUrlOf: function () {
      return 'https://sts.example';
    },
    // The answers are the person's language since #1395's follow-up; the
    // key stands for the sentence here.
    translatorFor: function () {
      return { text: function (key) {
        return key;
      } };
    }
  };
  log.debug("Leaving fakeCtx().");
  return ctx;
}

async function child() {
  log.debug("Entering child().");
  const http = require('http');
  require('../common/protocol_stack');
  const app = require('../common/app');
  const config = require('../common/config');
  const ldap = require('../ldap/ldap_server');
  const gate = require('../common/registration_gate');
  const jobs = require('../common/registration_jobs');
  const lock = require('../common/registration_lock');
  const accountState = require('../common/account_state');
  const portal = require('../portal/portal_registration');
  const regApi = require('../mgmt-api/registration_api');
  const adminApi = require('../mgmt-api/admin_api');
  const mailUses = require('../common/mail_uses');
  const policy = require('../common/registration_policy');
  const login = require('../authn/web_authn_login');
  const screen = require('./tools/authn_screen');
  const out = {};
  const say0 = function (value) {
    return JSON.stringify(value);
  };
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
  // NATIVE REGISTRATION NEEDS A MAIL PROVIDER (round six): the child has
  // no relay and no public base URL, so mail is made ready, and every
  // sign-up link step 1 sends is kept here instead of mailed.
  const realBlockedTop = mailUses.verificationBlocked;
  const notBlocked = function () {
    return null;
  };
  const blockedNoMail = function () {
    return require('../common/error_codes').mark({ ok: false,
      errors: ['No verification link was sent: no mail transport is ' +
               'configured.'] }, 'STS-MAIL-0001');
  };
  mailUses.verificationBlocked = notBlocked;
  const mailModule = require('../common/mail');
  const realSignupSend = mailModule.sendToSignupAddress;
  const signupMails = [];
  const stubSignupSend = function (spec) {
    signupMails.push({ address: String(spec.address),
                       link: String((spec.links || {}).link || '') });
    return { ok: true, queued: [{ id: 'stub-' + signupMails.length }] };
  };
  mailModule.sendToSignupAddress = stubSignupSend;
  // Step 1 and the resend answer first and work after (round seven).
  const regModule = require('../authn/registration');
  const idle = function () {
    return regModule.whenIdle();
  };
  const signupsMod = require('../authn/registration_signups');
  const signups = signupsMod.shared();
  set('selfService.enabled', true);
  set('selfService.nativeRegistration', true);
  set('selfService.socialRegistration', true);
  set('selfService.defaultAccountStatus', 'active');
  const arrive = async function () {
    const jar = {};
    await screen.call({ port: port, jar: jar, method: 'GET',
                        path: '/authn/register' });
    const s = await screen.call({ port: port, jar: jar, method: 'GET',
                                  path: '/authn-api/register/status' });
    return { jar: jar, opened: { csrf: s.json && s.json.csrf, prefix: '' } };
  };
  const post = async function (where, body, arrived) {
    const a = arrived || await arrive();
    const r = await screen.act({ port: port, jar: a.jar, opened: a.opened,
                                 path: where, body: body });
    let json = null;
    try {
      json = JSON.parse(String(r.text));
    } catch (e) {
      log.debug("Caught in post(): " + ((e && e.message) || e));
      json = null;
    }
    return { status: r.status || r.apiStatus, text: String(r.text), json: json,
             a: a };
  };
  const native = '/authn-api/register/native';
  const start = '/authn-api/register/start';
  const body = function (name, extra) {
    return Object.assign({ username: name, password: PASSWORD, sn: 'S',
                           cn: 'C S', givenName: 'C' }, extra || {});
  };
  // The address a step-2 body's link is minted for: the one it names, or
  // one made from its username.
  const addressOf = function (b) {
    if (typeof b === 'string') {
      const named = /"mail":"([^"]+)"/.exec(b);
      const user = /"username":"([^"]+)"/.exec(b);
      return named ? named[1] : (user ? user[1] : 'x') + '@reg.example';
    }
    const nested = b && b.attributes && typeof b.attributes === 'object' ?
      b.attributes : {};
    const given = [b.mail, b.MAIL, b.email, nested.mail, nested.MAIL]
      .filter(function (one) {
        return typeof one === 'string' && one;
      })[0];
    return given || String(b.username || 'x').toLowerCase() + '@reg.example';
  };
  const tokenOfLink = function (link) {
    return decodeURIComponent(String(link).slice(
      String(link).indexOf('#token=') + 7));
  };
  // STEP 2 with a link minted for the body's address (or the token
  // given): what step 1 would have mailed.
  const nat = async function (b, arrived, token) {
    const tok = token || signups.mint(addressOf(b)).token;
    const sent = typeof b === 'string' ?
      '{"token":' + JSON.stringify(tok) + ',' + b.slice(1) :
      Object.assign({ token: tok }, b);
    return post(native, sent, arrived);
  };
  const entry = function (name) {
    const e = ldap.existingUserEntry(name);
    return e ? e.attributes : null;
  };

  // B1
  const forged = await post('/authn-api/register/social/finish', body(
    'forger', { provider: 'google', subject: '110169484474386276334' }));
  out.b1 = { status: forged.status, created: !!entry('forger'),
             unrouted: /Cannot POST/.test(forged.text) };

  // B2
  const withMail = await nat(body('mailone',
    { mail: 'mailone@x.example' }));
  out.b2 = { status: withMail.status,
             mail: entry('mailone') ? entry('mailone').mail : null,
             verified: String(((entry('mailone') || {}).stsmailverified ||
                               [''])[0]) };

  // E1: STEP 1 answers a free, a held, a disabled and a pending address
  // alike and writes nothing to the directory; the free one is mailed a
  // link, the others' holders the notice. Then the free one's link makes
  // the person, the address verified.
  const told = [];
  const realNotice = mailUses.notice;
  mailUses.notice = function (kind, who) {
    told.push(kind + ':' + who);
    return { ok: true };
  };
  ldap.createUser('heldone', { invent: false, attributes: { sn: 'H',
    cn: 'H', mail: 'held1@x.example' } });
  ldap.createUser('offone', { invent: false, attributes: { sn: 'O',
    cn: 'O', mail: 'off1@x.example' } });
  accountState.setDisabled('offone', true, { actor: 'admin', via: 'api' });
  ldap.createUser('pendone', { invent: false, attributes: { sn: 'P',
    cn: 'P', mail: 'pend1@x.example' } });
  ldap.setRegistrationFacts('pendone', { status: 'pending-verification' });
  signupMails.length = 0;
  const e1 = [];
  for (const address of ['free1@x.example', 'Held1@X.example',
                         'off1@x.example', 'pend1@x.example']) {
    const r = await post(start, { mail: address });
    e1.push(r.status + ' ' + r.text);
  }
  await idle();
  mailUses.notice = realNotice;
  const mailed = signupMails.slice();
  const e1rows = signupsMod.testOnlyRows();
  const freeLink = mailed.length ? mailed[0].link : '';
  const freeToken = tokenOfLink(freeLink);
  const writtenBefore = ldap.peopleByMail('free1@x.example').length;
  const finishedE1 = await nat(body('freeone'), null, freeToken);
  const again = await nat(body('freeone2'), null, freeToken);
  out.e1 = {
    answers: e1, told: told.sort(), mailed: mailed.map(function (one) {
      return one.address + ' ' + /^\/authn\/register#token=/.test(one.link);
    }),
    writtenBefore: writtenBefore,
    noRawToken: !!freeToken && e1rows.every(function (one) {
      return String(one.key) !== freeToken &&
        JSON.stringify(one.row).indexOf(freeToken) === -1;
    }) && e1rows.length > 0,
    finished: finishedE1.status,
    verified: String(((entry('freeone') || {}).stsmailverified ||
                      [''])[0]),
    mail: String(((entry('freeone') || {}).mail || [''])[0]),
    again: again.status
  };

  // B4
  set('selfService.allowedEmailDomains', 'ok.example');
  const upper = await nat(body('case1',
    { MAIL: 'victim@corp.example' }));
  set('selfService.allowedEmailDomains', '');
  const twice = await nat(body('case2',
    { mail: 'me@ok.example', attributes: { MAIL: 'other@corp.example' } }));
  const upperHeld = await nat(body('case3',
    { MAIL: 'MAILONE@x.example' }));
  out.b4 = { upper: upper.status, upperCreated: !!entry('case1'),
             twice: twice.status, twiceCreated: !!entry('case2'),
             upperHeld: upperHeld.status, upperHeldCreated: !!entry('case3') };

  // B5
  // B5 and E2: ONE LINK submitted six times at once makes one person;
  // the others are refused for the link (held, or spent), never for the
  // address. Four links naming one username make one.
  const arrivals = await Promise.all([0, 1, 2, 3, 4, 5].map(function () {
    return arrive();
  }));
  const raceToken = signups.mint('race@x.example').token;
  const raced = await Promise.all(arrivals.map(function (a, k) {
    return nat(body('race' + k), a, raceToken);
  }));
  const names = await Promise.all([0, 1, 2, 3].map(function () {
    return arrive();
  }));
  const nameTokens = [0, 1, 2, 3].map(function (k) {
    return signups.mint('samename' + k + '@x.example').token;
  });
  const sameName = await Promise.all(names.map(function (a, k) {
    return nat(body('samename'), a, nameTokens[k]);
  }));
  out.b5 = { mailStatuses: raced.map(function (r) {
    return r.status + ' ' + String((r.json && r.json.errors &&
      r.json.errors[0]) || '');
  }), holders: ldap.peopleByMail('race@x.example').length,
             nameStatuses: sameName.map(function (r) {
               return r.status;
             }).sort() };

  // S3
  const reserved = [];
  for (const name of ['admin', 'Adm1n', 'ADMINISTRATOR', 'krbtgt', 'root',
                      'post.master', 'admin2']) {
    const r = await nat(body(name, {}));
    reserved.push(name + '=' + r.status + (entry(name) &&
      String((entry(name).stsregistrationstatus || [''])[0]) ? '+created'
      : ''));
  }
  const shapes = [];
  for (const name of ['аdmin', 'a@b.example', 'x​z', '-lead']) {
    const r = await nat(body(name, {}));
    shapes.push(r.status);
  }
  // An application's name, read as its service account where a name and a
  // password are taken, is not one a person gives themselves.
  const appName = 'revapp' + process.pid;
  const appMade = require('../common/applications').createApplication({
    identifier: appName, protocols: ['oauth2'],
    fields: { oauthClientId: appName } });
  const asApp = await nat(body(appName, {}));
  out.s3app = { made: !!(appMade && appMade.ok), status: asApp.status,
                created: !!entry(appName) };
  out.s3 = { reserved: reserved, shapes: shapes,
             plain: policy.usernameProblem('alice.smith') };

  // S2 at registration
  const titled = await nat(body('titled', { title: 'CFO' }));
  const typed = await nat(body('typed',
    { attributes: { employeeType: 'admin' } }));
  const uid = await nat(body('aliased',
    { attributes: { uid: ['aliased', 'ceo'] } }));
  out.s2reg = { title: titled.status, employeeType: typed.status,
                uid: uid.status, created: !!entry('titled') ||
                  !!entry('typed') || !!entry('aliased') };

  // S2 on the profile, and a write that fails half way
  set('selfService.profileManagement', true);
  ldap.createUser('eve', { invent: false, attributes: { sn: 'V', cn: 'V',
    givenName: 'Eve', mail: 'eve@x.example', employeeNumber: '7' } });
  const inst = new portal.PortalRegistration(
    portal.PortalRegistration.defaultDeps());
  const said = [];
  const ctx = fakeCtx(said);
  const caller = { username: 'eve', sessionId: 's1' };
  await inst.updateProfile(ctx, {}, {}, caller,
    { attributes: { employeeNumber: '1' } });
  await inst.updateProfile(ctx, {}, {}, caller,
    { attributes: { title: 'CEO' } });
  await inst.updateProfile(ctx, {}, {}, caller,
    { attributes: { mail: 'q@x.example' } });
  await inst.updateProfile(ctx, {}, {}, caller,
    { attributes: { givenName: 'Evelyn', c: 'Not a country' } });
  const afterBad = entry('eve');
  const realEditor = inst.deps.editor;
  let writes = 0;
  inst.deps.editor = function () {
    const editor = realEditor();
    return {
      checkCreateValues: editor.checkCreateValues,
      replaceValues: function (who, name, values, seen, context) {
        writes += 1;
        if (writes === 2) {
          return { ok: false, errors: ['the store said no'] };
        }
        return editor.replaceValues(who, name, values, seen, context);
      }
    };
  };
  await inst.updateProfile(ctx, {}, {}, caller,
    { attributes: { givenName: 'Evangeline', telephoneNumber: '+1 555' } });
  inst.deps.editor = realEditor;
  const afterHalf = entry('eve');
  await inst.updateProfile(ctx, {}, {}, caller,
    { attributes: { telephoneNumber: '+1 555 0100' } });
  out.s2profile = {
    said: said.map(function (one) {
      return one.status + (one.code ? ' ' + one.code : '');
    }),
    employeeNumber: (afterBad.employeenumber || [])[0] || '',
    title: (afterBad.title || [])[0] || '',
    mail: (afterBad.mail || [])[0] || '',
    givenAfterBad: (afterBad.givenname || [])[0] || '',
    givenAfterHalf: (afterHalf.givenname || [])[0] || '',
    phone: ((entry('eve').telephonenumber || [])[0]) || ''
  };

  // B3
  const ops = inst.accountOperations(ctx);
  const linkSaid = [];
  const linkCtx = fakeCtx(linkSaid);
  set('selfService.identityLinking', true);
  const old = Math.floor(Date.now() / 1000) - 24 * 60 * 60;
  inst.linkStart(linkCtx, {}, fakeRes(), { username: 'eve', sessionId: '' },
    { relationship: 'google' });
  inst.linkStart(linkCtx, {}, fakeRes(), { username: 'eve', sessionId: 's1',
    signOn: { authTime: Math.floor(Date.now() / 1000),
              risk: { level: 'HIGH' } } }, { relationship: 'google' });
  inst.linkStart(linkCtx, {}, fakeRes(), { username: 'eve', sessionId: 's1',
    signOn: { authTime: old, events: [{ at: old }] } },
    { relationship: 'google' });
  out.b3 = {
    unmarked: ops.filter(function (op) {
      return op.recentAuth !== true;
    }).map(function (op) {
      return op.operationId;
    }),
    count: ops.length,
    link: linkSaid.map(function (one) {
      return one.status + ' ' + (one.code ||
        (one.body && one.body.stepUp ? 'stepUp' : ''));
    })
  };

  // S1
  const keep = ldap.locateEntry;
  ldap.locateEntry = function () {
    throw new Error('the store is down');
  };
  out.s1 = { blocksWhenThrown: gate.blocks('eve') };
  ldap.locateEntry = keep;
  out.s1.blocksActive = gate.blocks('eve');

  // B6: the expiry job, a person activated between the scan and the delete
  set('selfService.registrationExpiration', 1);
  const old20 = '20200101000000Z';
  const pending = function (name) {
    ldap.createUser(name, { invent: false,
                            attributes: { sn: 'P', cn: 'P' } });
    ldap.setRegistrationFacts(name, { status: 'pending' });
    ldap.existingUserEntry(name).attributes.createtimestamp = [old20];
  };
  pending('slow1');
  pending('gone1');
  const job = new jobs.RegistrationJobs(jobs.RegistrationJobs.defaultDeps());
  const realLock = job.deps.lock;
  job.deps.lock = function () {
    return {
      withLock: function (who, fn) {
        // The person verifies on another node after the scan, before the
        // job's lock: the job must read them again and spare them.
        if (who === 'slow1') {
          ldap.setRegistrationFacts('slow1', { status: 'active',
            mailVerified: '20261217000000Z' });
        }
        return realLock().withLock(who, fn);
      }
    };
  };
  const expired = await job.expireAsync();
  job.deps.lock = realLock;
  // A held lock: the job does not act on that person at all.
  pending('held1');
  const holding = await lock.acquire('held1');
  const whileHeld = await job.expireAsync();
  await lock.release(holding);
  out.b6job = { expired: expired && expired.acted,
                slow1: !!entry('slow1'), gone1: !!entry('gone1'),
                whileHeld: whileHeld && whileHeld.acted,
                held1: !!entry('held1') };
  set('selfService.registrationExpiration', 0);

  // B6: approve and reject at once, and the compare-and-set
  ldap.createUser('waiting', { invent: false,
                               attributes: { sn: 'W', cn: 'W' } });
  ldap.setRegistrationFacts('waiting', { status: 'pending-approval' });
  const api = new regApi.RegistrationApi(regApi.RegistrationApi.defaultDeps());
  const r1 = fakeRes();
  const r2 = fakeRes();
  await Promise.all([api.approve(r1, { username: 'waiting' }),
                     api.reject(r2, { username: 'waiting' })]);
  const cas = ldap.setRegistrationFacts('waiting',
    { status: 'active', expectStatus: 'pending' });
  out.b6api = { statuses: [r1.statusCode, r2.statusCode].sort(),
                final: String((entry('waiting').stsregistrationstatus ||
                               [''])[0]),
                cas: cas };

  // B7
  set('selfService.accountDeletion', true);
  ldap.createUser('leaver', { invent: false,
                              attributes: { sn: 'L', cn: 'L' } });
  const delSaid = [];
  inst.requestDeletion(fakeCtx(delSaid), {}, { username: 'leaver',
                                               sessionId: 's' },
                       { confirm: true });
  const stamped = !!(entry('leaver').stsdeletionrequestedat || []).length;
  accountState.setDisabled('leaver', false,
                           { actor: 'admin', via: 'api' });
  const cleared = !(entry('leaver').stsdeletionrequestedat || []).length;
  ldap.createUser('stale', { invent: false,
                             attributes: { sn: 'S', cn: 'S' } });
  ldap.setRegistrationFacts('stale',
    { deletionRequestedAt: '20200101000000Z' });
  set('selfService.deletionRetentionDays', 0);
  const deleted = await job.deletionAsync();
  out.b7 = { stamped: stamped, cleared: cleared,
             leaver: !!entry('leaver'), stale: !!entry('stale'),
             staleStamp: (entry('stale') &&
               (entry('stale').stsdeletionrequestedat || []).length) || 0,
             acted: deleted && deleted.acted };

  // B8
  const scheduler = require('../cluster/scheduler');
  const spec = scheduler.job ? scheduler.job(jobs.EXPIRE_JOB) : null;
  set('selfService.registrationExpiration', 0);
  const atZero = spec && typeof spec.everyMs === 'function' ?
    spec.everyMs() : null;
  set('selfService.registrationExpiration', 1440);
  const atDay = spec && typeof spec.everyMs === 'function' ?
    spec.everyMs() : null;
  out.b8 = { atZero: atZero, atDay: atDay };

  // S4
  const t = {
    html: function (key) {
      return key;
    }
  };
  out.s4 = {
    consent: login.registerConsent({ terms: { required: true,
      version: '2026-12', url: 'https://example.com/terms' },
      privacy: { required: true, version: 'p7' } }, t),
    native: login.registerForm({ terms: { required: true,
      version: '2026-12' } }, t)
  };
  const shell = require('../authn/web_authn');
  const Ctor = shell.WebAuthn || shell;
  const proto = Ctor && Ctor.prototype ? Ctor.prototype : null;
  out.s4.consentOf = proto && typeof proto.consentOf === 'function' ?
    proto.consentOf.call({}, { termsVersion: '2026-12',
                               privacyVersion: 'p7', marketing: true },
                         { provider: 'google' }) : null;

  // S5
  // One row of two actions since #3064: each action is asked by name.
  out.s5 = [];
  adminApi.ROUTES.filter(function (row) {
    return row.method === 'POST' &&
      String(row.route || row.path) === '/admin-api/registration/:action';
  }).forEach(function (row) {
    ['approve', 'reject'].forEach(function (action) {
      out.s5.push(String(adminApi.AdminApi.recentSignInFamilyOf(row,
                                                                action)));
    });
  });


  // ===== THE SECOND ROUND =====
  const sleep = function (ms) {
    return new Promise(function (r) {
      setTimeout(r, ms);
    });
  };
  const stsCrypto = require('../common/crypto');
  const claims = require('../cluster/cluster_claims');
  const credentials = require('../common/credentials');

  // D1
  ldap.createUser('victim', { invent: false, attributes: { sn: 'V',
    cn: 'V', mail: 'victim@corp.example' } });
  const d1 = [];
  for (const extra of [{ mail: ['', 'victim@corp.example'] },
                       { attributes: { mail: ['', 'victim@corp.example'] } },
                       { mail: [' ', 'victim@corp.example'] },
                       { mail: [null, 'victim@corp.example'] },
                       { givenName: null }, { sn: ['S', ''] }]) {
    const k = d1.length;
    const r = await nat(body('listy' + k, extra));
    d1.push(r.status + (entry('listy' + k) ? '+created' : ''));
  }
  out.d1 = { statuses: d1,
             holders: ldap.peopleByMail('victim@corp.example').length };

  // D8
  const d8 = [];
  const d8bodies = [
    body('hidden0', { attributes: { userPassword: 'x' } }),
    body('hidden1', { attributes: { memberOf: 'cn=admins' } }),
    body('hidden2', { attributes: ['sn', 'X'] }),
    '{"username":"hidden3","password":"' + PASSWORD + '","sn":"S",' +
      '"cn":"C S","__proto__":{"admin":true}}',
    '{"username":"hidden4","password":"' + PASSWORD + '","sn":"S",' +
      '"cn":"C S","attributes":{"__proto__":{"title":"CEO"}}}'];
  for (let k = 0; k < d8bodies.length; k++) {
    const r = await nat(d8bodies[k]);
    d8.push(r.status + (entry('hidden' + k) ? '+created' : ''));
  }
  out.d8 = d8;

  // E3: AT STEP 2 A TAKEN NAME IS SAID, and the refused submit leaves
  // the link to be tried again; five refused submits spend it. A link for
  // an address that gained an account since step 1 is refused as such.
  await nat(body('takenname'));
  const retryToken = signups.mint('retry@x.example').token;
  const takenOnce = await nat(body('takenname'), null, retryToken);
  const retried = await nat(body('retryname'), null, retryToken);
  const tiredToken = signups.mint('tired@x.example').token;
  const tired = [];
  for (let k = 0; k < 6; k++) {
    const r = await nat(body('takenname'), null, tiredToken);
    tired.push(r.status);
  }
  const tiredLast = await nat(body('tiredname'), null, tiredToken);
  out.e3 = { taken: takenOnce.status + ' ' + say0(takenOnce.json &&
                                                 takenOnce.json.errors),
             retried: retried.status, tired: tired,
             tiredLast: tiredLast.status + ' ' + say0(tiredLast.json &&
                                                     tiredLast.json.errors),
             tiredCreated: !!entry('tiredname') };

  // E4: NO MAIL PROVIDER, NO NATIVE REGISTRATION. Turning it on is
  // refused; mail removed after it was on refuses both steps and the
  // discovery document stops offering it. Social is unaffected (below).
  mailUses.verificationBlocked = blockedNoMail;
  const offAgain = config.setOverride('selfService.nativeRegistration',
    false);
  const onWithout = config.setOverride('selfService.nativeRegistration',
    true);
  mailUses.verificationBlocked = notBlocked;
  const onWith = config.setOverride('selfService.nativeRegistration', true);
  mailUses.verificationBlocked = blockedNoMail;
  const noMailToken = signups.mint('nomail2@x.example').token;
  const startNoMail = await post(start, { mail: 'nomail@x.example' });
  const nativeNoMail = await nat(body('nomail2'), null, noMailToken);
  const discNoMail = await screen.call({ port: port, method: 'GET',
    path: '/authn-api/register/discovery' });
  mailUses.verificationBlocked = notBlocked;
  const discMail = await screen.call({ port: port, method: 'GET',
    path: '/authn-api/register/discovery' });
  const parsed = function (r) {
    try {
      return JSON.parse(String(r.text));
    } catch (e) {
      log.debug("Caught in child(): " + ((e && e.message) || e));
      return {};
    }
  };
  out.e4 = {
    off: !!(offAgain && offAgain.ok !== false),
    onWithout: (onWithout && onWithout.ok === false) + ' ' +
      require('../common/error_codes').codeOf(onWithout),
    onWith: !!(onWith && onWith.ok !== false),
    start: startNoMail.status, native: nativeNoMail.status,
    nativeCreated: !!entry('nomail2'),
    offered: [parsed(discNoMail).nativeRegistration,
              parsed(discMail).nativeRegistration]
  };

  // D7 and R2-3: against the people already here, case and separators
  // only, through the username index; the reserved list, aggressively.
  ldap.createUser('alice', { invent: false, attributes: { sn: 'A',
    cn: 'A' } });
  ldap.createUser('bill', { invent: false, attributes: { sn: 'B',
    cn: 'B' } });
  const realNames = ldap.personNames;
  const realFold = ldap.personFoldTaken;
  let namesListed = 0;
  let folded = 0;
  ldap.personNames = function () {
    namesListed += 1;
    return realNames.apply(this, arguments);
  };
  ldap.personFoldTaken = function () {
    folded += 1;
    return realFold.apply(this, arguments);
  };
  const d7 = [];
  for (const name of ['Al.ice', 'al_ice', '0admin', 'root2', 'guest1',
                      'sts-admin2', 'alice2', 'bili', 'a1ice']) {
    const r = await nat(body(name, {}));
    d7.push(name + '=' + r.status);
  }
  ldap.personNames = realNames;
  ldap.personFoldTaken = realFold;
  out.d7 = { names: d7, listed: namesListed, folded: folded };

  // K: a name written like another person's as a Kerberos principal (#3349).
  const kerberos = require('../kerberos/krb5_principals');
  const suffix = '@' + kerberos.REALM.toLowerCase();
  const plain = { invent: false, attributes: { sn: 'K', cn: 'K' } };
  const address = ldap.createUser('karla' + suffix, plain);
  const free = await nat(body('karlb', {}));
  ldap.setRegistrationFacts('karlb', { status: 'pending-approval' });
  const alike = await nat(body('karla', {}));
  const same = await nat(body('alice', {}));
  const beside = ldap.createUser('karlb' + suffix, plain);
  out.k = { made: address.ok, free: free.status, alike: alike.status,
            alikeText: alike.text, sameText: same.text,
            created: ldap.existingUserEntry('karla') !== null,
            pending: !!ldap.existingUserEntry('karlb'),
            beside: beside.ok, code:
              require('../common/error_codes').codeOf(beside) };

  // D9: approve's compare-and-set, the status changed between its read
  // and its write by something that did not take the lock.
  ldap.createUser('casper', { invent: false,
                              attributes: { sn: 'C', cn: 'C' } });
  ldap.setRegistrationFacts('casper', { status: 'pending-approval' });
  const realFacts = ldap.setRegistrationFacts;
  let changedUnder = false;
  ldap.setRegistrationFacts = function (who, _facts) {
    if (who === 'casper' && !changedUnder) {
      changedUnder = true;
      realFacts.call(this, 'casper', { status: 'rejected' });
    }
    return realFacts.apply(this, arguments);
  };
  const casRes = fakeRes();
  await api.approve(casRes, { username: 'casper' });
  ldap.setRegistrationFacts = realFacts;
  out.d9cas = { status: casRes.statusCode,
                final: String((entry('casper').stsregistrationstatus ||
                               [''])[0]) };

  // D9: the provider finish
  const fedSp = require('../federation/federation_sp');
  const registration = require('../authn/registration');
  const realProviders = fedSp.registrationProviders;
  fedSp.registrationProviders = function () {
    return [{ id: 'reg-idp', name: 'IdP', protocol: 'oidc' }];
  };
  const record = { fedId: 'reg-idp', fedProtocol: 'oidc',
                   fedPeer: 'https://idp.example' };
  const otherBrowser = fakeRes();
  await fedSp.testOnlyFinishRegistration({ headers: {} }, otherBrowser, record,
    { connect: { purpose: 'registration', bindingHash: 'not-this-one',
                 username: 'socother', attributes: { sn: 'S', cn: 'C' } },
      subject: 'sub-other', issuer: 'https://idp.example', bag: {} });
  const handle = fedSp.putContext({ id: 'reg-idp', protocol: 'oidc',
    connect: { purpose: 'registration', username: 'socspent' } });
  const once = fedSp.takeContext(handle);
  const twice2 = fedSp.takeContext(handle);
  const finished = fakeRes();
  await registration.finishFromProvider({ headers: {} }, finished, record,
    { connect: { purpose: 'registration', username: 'socok',
                 attributes: { sn: 'S', cn: 'C' }, mail: '',
                 subject: 'forged-subject', issuer: 'https://evil.example' },
      subject: 'verified-sub', issuer: 'https://idp.example', bag: {} });
  // D9: the address claim alone, on the social finish now (a native step
  // 2 names a link, and one address has one link). The directory is made
  // blind to the address (another node's write not replicated yet), and
  // every claim is held a second longer, so only the claim keeps them
  // apart.
  const realByMail = ldap.peopleByMail;
  const realRelease = claims.release;
  ldap.peopleByMail = function () {
    return [];
  };
  claims.release = async function (handle) {
    await sleep(1000);
    return realRelease.call(this, handle);
  };
  const blind = [0, 1, 2, 3, 4, 5].map(function () {
    return fakeRes();
  });
  await Promise.all(blind.map(function (r, k) {
    return registration.finishFromProvider({ headers: {} }, r, record,
      { connect: { purpose: 'registration', username: 'blind' + k,
                   attributes: { sn: 'S', cn: 'C' },
                   mail: 'blind@x.example' },
        subject: 'blind-sub-' + k, issuer: 'https://idp.example',
        bag: {} });
  }));
  ldap.peopleByMail = realByMail;
  claims.release = realRelease;
  out.d9claim = { statuses: blind.map(function (r) {
    return r.statusCode;
  }), holders: ldap.peopleByMail('blind@x.example').length,
    made: [0, 1, 2, 3, 4, 5].filter(function (k) {
      return !!entry('blind' + k);
    }).length };

  // E5: SOCIAL SIGN-UP WITHOUT MAIL SUCCEEDS (rcbj, round six): native
  // needs a mail provider, a provider's sign-up does not.
  mailUses.verificationBlocked = blockedNoMail;
  const noMailSocial = fakeRes();
  await registration.finishFromProvider({ headers: {} }, noMailSocial,
    record, { connect: { purpose: 'registration', username: 'socnomail',
                         attributes: { sn: 'S', cn: 'C' },
                         mail: 'socnomail@x.example' },
              subject: 'nomail-sub', issuer: 'https://idp.example',
              bag: {} });
  mailUses.verificationBlocked = notBlocked;
  out.e5 = { status: noMailSocial.statusCode,
             location: String(noMailSocial.headers.location || ''),
             created: !!entry('socnomail'),
             status2: String(((entry('socnomail') || {})
               .stsregistrationstatus || [''])[0]) };
  fedSp.registrationProviders = realProviders;
  const socEntry = entry('socok');
  out.d9finish = {
    other: otherBrowser.statusCode + ' ' +
      String(otherBrowser.headers.location || ''),
    otherCreated: !!entry('socother'),
    spent: [!!once, !!twice2],
    created: finished.statusCode + ' ' + !!socEntry,
    verified: /verified-sub/.test(JSON.stringify(socEntry || {})),
    forged: /forged-subject|evil\.example/.test(JSON.stringify(socEntry ||
                                                              {}))
  };

  // D9: isDisabled() fails closed
  const realDisabled = credentials.accountDisabledState;
  credentials.accountDisabledState = function () {
    return 'unknown';
  };
  out.d9closed = accountState.isDisabled('eve');
  credentials.accountDisabledState = realDisabled;

  // D9: a profile write waits for the person's lock
  const profileSaid = [];
  const held2 = await lock.acquire('eve');
  await inst.updateProfile(fakeCtx(profileSaid), {}, {}, caller,
    { attributes: { telephoneNumber: '+1 555 0199' } });
  await lock.release(held2);
  out.d9profile = { said: profileSaid.map(function (one) {
    return one.status + (one.code ? ' ' + one.code : '');
  }), phone: ((entry('eve').telephonenumber || [])[0]) || '' };

  // D5: enabled through SCIM, then disabled again: the request is gone
  ldap.createUser('scim-caller', { invent: false });
  ldap.createUser('leaver2', { invent: false,
                               attributes: { sn: 'L', cn: 'L' } });
  inst.requestDeletion(fakeCtx([]), {}, { username: 'leaver2',
                                          sessionId: 's' },
                       { confirm: true });
  const scimHeaders = { authorization: 'Basic ' +
    Buffer.from('scim-caller:anything').toString('base64'),
    'content-type': 'application/scim+json' };
  const listed = await screen.call({ port: port, method: 'GET',
    path: '/scim/v2/Users?filter=' + encodeURIComponent(
      'userName eq "leaver2"'), headers: scimHeaders });
  let scimId = '';
  try {
    scimId = JSON.parse(String(listed.text)).Resources[0].id;
  } catch (e) {
    log.debug("Caught in child(): " + ((e && e.message) || e));
    scimId = '';
  }
  const scimPut = function (active) {
    return screen.call({ port: port, method: 'PUT',
      path: '/scim/v2/Users/' + scimId, headers: scimHeaders,
      body: JSON.stringify({ schemas: [
        'urn:ietf:params:scim:schemas:core:2.0:User'],
        // The name the entry holds, sent back unchanged: cn and sn are
        // protected fields (#2971), and a PUT that left them out would
        // change them, which this SCIM caller may not.
        userName: 'leaver2', name: { formatted: 'L', familyName: 'L' },
        active: active }) });
  };
  const stampedBefore = !!(entry('leaver2').stsdeletionrequestedat ||
                           []).length;
  const on = await scimPut(true);
  await sleep(300);
  const clearedByScim = !(entry('leaver2').stsdeletionrequestedat ||
                          []).length;
  const off = await scimPut(false);
  await sleep(300);
  set('selfService.deletionRetentionDays', 0);
  await job.deletionAsync();
  out.d5 = { id: !!scimId, stampedBefore: stampedBefore,
             put: [on.status, off.status], cleared: clearedByScim,
             kept: !!entry('leaver2') };

  // D6 and R2-1: a verify while the expiry job holds the person's lock,
  // at the mailed link's door and at the registration door. The job
  // holds the lock while it reads and deletes; a verify that went ahead
  // would be the one another node could not yet see.
  set('selfService.registrationExpiration', 1);
  const stsMail = require('../common/mail');
  const realSend = stsMail.send;
  const realAvailable = stsMail.available;
  const links = {};
  stsMail.available = function () {
    return true;
  };
  stsMail.send = function (message) {
    links[message.username] = String((message.links || {}).link || '');
    return { ok: true, refused: [] };
  };
  const tokenOf = function (who) {
    const link = links[who] || '';
    return decodeURIComponent(link.slice(link.indexOf('#token=') + 7));
  };
  const d6 = {};
  for (const door of ['link', 'json']) {
    const who = 'racer' + door;
    ldap.createUser(who, { invent: false, attributes: { sn: 'R', cn: 'R',
      mail: who + '@x.example' } });
    ldap.setRegistrationFacts(who, { status: 'pending-verification' });
    ldap.existingUserEntry(who).attributes.createtimestamp = [old20];
    mailUses.startVerification(who, 'registration', who);
    const token = tokenOf(who);
    const spend = function () {
      if (door === 'json') {
        return post('/authn/register/verify',
          { username: who, token: token });
      }
      return screen.call({ port: port, method: 'POST',
        path: '/account-api/verify-email',
        headers: { 'content-type': 'application/json',
                   origin: 'http://127.0.0.1:' + port },
        body: JSON.stringify({ user: who, token: token }) });
    };
    const jobHeld = await lock.acquire(who);
    const whileHeld = await spend();
    await lock.release(jobHeld);
    const after = await spend();
    const swept = await job.expireAsync();
    d6[door] = { whileHeld: whileHeld.status, after: after.status,
                 sweptAfter: swept && swept.acted, kept: !!entry(who),
                 verified: String(((entry(who) || {}).stsmailverified ||
                                   [''])[0]) };
  }
  stsMail.send = realSend;
  stsMail.available = realAvailable;
  set('selfService.registrationExpiration', 0);
  out.d6 = d6;

  // R2-5: the retention job, when whether the account is disabled cannot
  // be read.
  ldap.createUser('unreadable', { invent: false, attributes: { sn: 'U',
    cn: 'U' } });
  inst.requestDeletion(fakeCtx([]), {}, { username: 'unreadable',
                                          sessionId: 's' },
                       { confirm: true });
  set('selfService.deletionRetentionDays', 0);
  const realDisabled2 = credentials.accountDisabledState;
  credentials.accountDisabledState = function (who) {
    if (String(who).toLowerCase() === 'unreadable') {
      return 'unknown';
    }
    return realDisabled2.apply(this, arguments);
  };
  await job.deletionAsync();
  credentials.accountDisabledState = realDisabled2;
  out.r25 = { kept: !!entry('unreadable') };

  // R4-2: the quota on registrations nobody has activated.
  set('selfService.defaultAccountStatus', 'inactive');
  const before = ldap.unactivatedRegistrationCount(1000);
  set('selfService.maxPendingRegistrations', before + 1);
  const q1 = await nat(body('quota1', {}));
  const q2 = await nat(body('quota2',
    { mail: 'quota2@x.example' }));
  const adminMade = ldap.createUser('quotaadmin', { invent: false,
    attributes: { sn: 'Q', cn: 'Q' } });
  const qApprove = fakeRes();
  await api.approve(qApprove, { username: 'quota1' });
  const q4 = await nat(body('quota4', {}));
  set('selfService.maxPendingRegistrations', 0);
  const q5 = await nat(body('quota5', {}));
  set('selfService.maxPendingRegistrations', 200);
  set('selfService.defaultAccountStatus', 'active');
  out.r42 = { before: before, first: q1.status,
              full: q2.status + ' ' + q2.text,
              fullCreated: !!entry('quota2'), admin: !!adminMade &&
                !!entry('quotaadmin'),
              approved: qApprove.statusCode, afterApprove: q4.status,
              unlimited: q5.status,
              status: String(((entry('quota1') || {}).stsregistrationstatus ||
                              [''])[0]) };

  // R2-6: the anonymous resend.
  set('selfService.emailVerificationRequired', true);
  set('selfService.registrationExpiration', 0);
  stsMail.available = function () {
    return true;
  };
  const resent = [];
  stsMail.send = function (message) {
    resent.push(String(message.username) + ':' + String(message.template));
    return { ok: true, refused: [] };
  };
  ldap.createUser('resender', { invent: false, attributes: { sn: 'W',
    cn: 'W', mail: 'resender@x.example' } });
  ldap.setRegistrationFacts('resender', { status: 'pending-verification' });
  const resend = '/authn-api/register/resend';
  const rAnswers = [];
  for (const address of ['resender@x.example', 'mailone@x.example',
                         'nobody-at-all@x.example']) {
    const r = await post(resend, { mail: address });
    rAnswers.push(r.status + ' ' + r.text);
  }
  const rBad = await post(resend, { mail: ['a@x.example', 'b@x.example'] });
  await idle();
  stsMail.send = realSend;
  stsMail.available = realAvailable;
  set('selfService.emailVerificationRequired', false);
  out.r26 = { answers: rAnswers, mailed: resent, bad: rBad.status };

  // E6: TWO NODES, ONE LINK. Two instances over one claim registry (a
  // stub with the store's semantics, slow enough that both ask at once):
  // one opens it, the other is told it is busy; once spent, it is gone. A
  // link another node spent, its delete not replicated here yet, is
  // refused by the spent mark. A link past its time is refused at the
  // read, whenever the job last ran.
  const shared = (function () {
    const held = new Map();
    return {
      held: held,
      claim: async function (o) {
        await sleep(30);
        const k = o.scope + '|' + o.value;
        if (held.has(k)) {
          return { ok: false, reason: 'used' };
        }
        held.set(k, true);
        return { ok: true, handle: k };
      },
      isClaimed: async function (o) {
        return held.has(o.scope + '|' + o.value);
      },
      release: async function (h) {
        held.delete(h);
      }
    };
  })();
  const Signups = signupsMod.RegistrationSignups;
  const node = function (shift) {
    return new Signups(Object.assign(Signups.defaultDeps(), {
      claims: function () {
        return shared;
      },
      now: function () {
        return Date.now() + (shift || 0);
      }
    }));
  };
  const nodeA = node(0);
  const nodeB = node(0);
  const twoToken = nodeA.mint('nodes@x.example').token;
  const both = await Promise.all([nodeA.open(twoToken),
                                  nodeB.open(twoToken)]);
  const winner = both[0].ok ? both[0] : both[1];
  const spentMark = winner.ok ? await (both[0].ok ? nodeA : nodeB)
    .spend(winner) : false;
  const afterSpend = await nodeB.open(twoToken);
  const lagToken = nodeA.mint('lag@x.example').token;
  shared.held.set(signupsMod.SPENT_SCOPE + '|' +
    stsCrypto.credentialDigest(lagToken), true);
  const lagged = await nodeB.open(lagToken);
  const lagRow = signupsMod.testOnlyRows().some(function (one) {
    return String(one.row && one.row.mail) === 'lag@x.example';
  });
  const oldToken = nodeA.mint('late@x.example').token;
  const late = await node(nodeA.lifetimeMs() + 60000).open(oldToken);
  const lateRow = signupsMod.testOnlyRows().some(function (one) {
    return String(one.row && one.row.mail) === 'late@x.example';
  });
  out.e6 = {
    both: both.map(function (one) {
      return one.ok ? 'ok' : one.reason + ' ' + one.code;
    }).sort(),
    spent: spentMark, afterSpend: afterSpend.ok + ' ' + afterSpend.code,
    lagged: lagged.ok + ' ' + lagged.code, lagRow: lagRow,
    late: late.ok + ' ' + late.code, lateRow: lateRow
  };

  // E7: STEP 2 AGAINST AN ADMINISTRATOR'S CREATE of the same name, held
  // on another node (its directory create claim, which step 2 takes too):
  // nobody is made here, and the name is said to be taken.
  const realClaimCreate = ldap.claimCreate;
  ldap.claimCreate = async function (o) {
    if (String(o && o.username).toLowerCase() === 'adminrace') {
      return { ok: false, reason: 'used' };
    }
    return realClaimCreate.apply(this, arguments);
  };
  const adminRace = await nat(body('adminrace'));
  ldap.claimCreate = realClaimCreate;
  out.e7 = { status: adminRace.status, created: !!entry('adminrace'),
             said: say0(adminRace.json && adminRace.json.errors) };

  // E8: THE SIGN-UP LIMIT. At selfService.maxSignupsPerHour step-1
  // attempts in the last hour step 1 is refused, whatever the address,
  // and nothing older is dropped.
  const loopbacks = ['127.0.0.1', '::ffff:127.0.0.1', '::1'];
  const heldBy = async function (byClient) {
    if (!byClient) {
      return signupsMod.testOnlyWindowHeld('', 10000);
    }
    let n = 0;
    for (const ip of loopbacks) {
      n += await signupsMod.testOnlyWindowHeld(ip, 10000);
    }
    return n;
  };
  if ((await heldBy(false)) < 1) {
    await post(start, { mail: 'capfill@x.example' });
    await idle();
  }
  const waiting = signups.count();
  set('selfService.maxSignupsPerHour', await heldBy(false));
  signupMails.length = 0;
  const capped = await post(start, { mail: 'capped@x.example' });
  const cappedHeld = await post(start, { mail: 'held1@x.example' });
  await idle();
  const keptAfter = signups.count();
  set('selfService.maxSignupsPerHour', 500);
  out.e8 = { status: capped.status, held: cappedHeld.status,
             mailed: signupMails.length, kept: keptAfter >= waiting };

  // ===== THE SEVENTH ROUND =====
  // R7-4: one client makes selfService.maxSignupsPerHourPerClient step-1
  // attempts in an hour at most; past it its step 1 is refused before any
  // lookup. Room for three more than this hour has used (every request
  // here comes from this listener's loopback, and every step 1 so far
  // took a permit).
  set('selfService.maxSignupsPerHourPerClient', (await heldBy(true)) + 3);
  const r74 = [];
  for (let k = 0; k < 4; k++) {
    const r = await post(start, { mail: 'junk' + k + '@x.example' });
    await idle();
    r74.push(r.status);
  }
  set('selfService.maxSignupsPerHourPerClient', 10000);
  out.r74 = r74;

  // R7-1 and R7-7: AT THE DEFAULT MAIL CEILINGS, the real mail module.
  // Seven step-1 posts for one address: past the ceiling nothing more is
  // mailed, and the last link that WAS mailed still works. The bodies of
  // the links dropped and spent are cleared from the outbox.
  mailModule.sendToSignupAddress = realSignupSend;
  const mailRows = function (address) {
    return mailModule.list({ q: address }).filter(function (one) {
      return one.template === 'registration-signup';
    }).sort(function (x, y) {
      return String(x.queuedAt).localeCompare(String(y.queuedAt)) ||
        String(x.id).localeCompare(String(y.id));
    });
  };
  const bodyOf = function (id) {
    const one = mailModule.message(id);
    return String((one && one.text) || '');
  };
  // Whether the stored row still holds a body, whatever its state.
  const keptOf = function (id) {
    const one = mailModule.message(id);
    return one && one.bodyKept ? 1 : 0;
  };
  const victim = 'victim7@x.example';
  for (let k = 0; k < 7; k++) {
    await post(start, { mail: victim });
    await idle();
  }
  const victimRows = mailRows(victim);
  const liveFor = signupsMod.testOnlyRows().filter(function (one) {
    return one.row && one.row.mail === victim &&
      Number(one.row.expiresAt) > Date.now();
  }).length;
  // A link still held — whichever of the three live ones.
  const keptRow = victimRows.filter(function (one) {
    return bodyOf(one.id);
  })[0] || {};
  const lastToken = tokenOfLink((/\/authn\/register#token=[^\s"<]+/
    .exec(bodyOf(keptRow.id)) || [''])[0]);
  const bodiesBefore = victimRows.map(function (one) {
    return keptOf(one.id);
  });
  const victimMade = await nat(body('victim7'), null, lastToken);
  const bodiesAfter = victimRows.map(function (one) {
    return keptOf(one.id);
  });
  // A sign-up mail that dies keeps no body: a captured row finished dead
  // by an instance over the same outbox.
  const mailInst = new mailModule.Mail(mailModule.Mail.defaultDeps());
  const deadRow = function (id, template) {
    return { id: id, realm: require('../common/realms').currentId(),
      username: 'x', to: 'dies7@x.example', category: 'account',
      template: template, lang: 'en', subject: 's', from: 'f',
      messageId: '', via: 'test', actor: '', state: 'pending',
      transport: 'capture', generation: 1, attempts: 1, inFlight: 0,
      fenceAt: 0, holder: '', errorCode: '', why: '', queuedAt: Date.now(),
      nextAttemptAt: 0, lastAttemptAt: 0, finishedAt: 0, updatedAt: 0,
      text: 'x /authn/register#token=y', html: '' };
  };
  mailInst.finish(deadRow('dead-signup-7', 'registration-signup'), 'dead',
    'STS-MAIL-0019', 'test');
  mailInst.finish(deadRow('dead-other-7', 'address-verification'), 'dead',
    'STS-MAIL-0019', 'test');
  const deadBody = keptOf('dead-signup-7') + '|' + keptOf('dead-other-7');
  // R8-4: A SIGN-UP MAIL OLDER THAN ITS LINK'S LIFETIME LOSES ITS BODY in
  // the outbox sweep, whatever removed the link — a database store's
  // expiry purge deletes the record without reading it. A captured row
  // queued two lifetimes ago, and a fresh one beside it.
  const ttlMs = Number(require('../common/config').value(
    'mail.verificationTtlMinutes')) * 60000;
  const capturedRow = function (id, queuedAt) {
    return Object.assign(deadRow(id, 'registration-signup'),
      { state: 'captured', queuedAt: queuedAt, finishedAt: queuedAt });
  };
  mailInst.writeRow(capturedRow('old-signup-8', Date.now() - 2 * ttlMs));
  mailInst.writeRow(capturedRow('new-signup-8', Date.now()));
  await mailInst.sweep();
  const swept = keptOf('old-signup-8') + '|' + keptOf('new-signup-8');
  mailModule.sendToSignupAddress = stubSignupSend;
  const sum = function (xs) {
    return xs.reduce(function (a, b) {
      return a + b;
    }, 0);
  };
  out.r71 = { mailed: victimRows.length, live: liveFor,
              made: victimMade.status, token: !!lastToken,
              before: sum(bodiesBefore), after: sum(bodiesAfter),
              states: victimRows.map(function (one) {
                return one.state;
              }).join(','), deadBody: deadBody, swept: swept };

  // R7-5: ONE MAILBOX, ONE BUCKET. `bomb+N@` share the per-address limit.
  set('selfService.attemptsPerAddress', 3);
  const r75 = [];
  for (let k = 1; k <= 4; k++) {
    const r = await post(start, { mail: 'bomb+' + k + '@x.example' });
    r75.push(r.status);
  }
  await idle();
  set('selfService.attemptsPerAddress', 0);
  out.r75 = { statuses: r75,
              key: mailModule.mailboxKey('Bomb+7@X.Example') };

  // R7-6: A WRITE INTO ANOTHER REALM IS JUDGED BY THAT REALM'S MAIL. The
  // real mail check: this realm can mail, `other7` has no transport.
  const realms = require('../common/realms');
  mailUses.verificationBlocked = realBlockedTop;
  const hereReady = mailUses.verificationBlocked() === null;
  const made7 = realms.create({ id: 'regother', name: 'regother',
    description: 'Created by ' + __filename,
    overrides: { 'mail.transport': 'off' } });
  const across = realms.setOverride('regother',
    'selfService.nativeRegistration', true);
  mailUses.verificationBlocked = notBlocked;
  out.r76 = { hereReady: hereReady, made: !!(made7 && made7.ok !== false),
              madeErrors: (made7 && made7.errors) || [],
              across: (across && across.ok === false) + ' ' +
                require('../common/error_codes').codeOf(across) };

  // R8-5: A SLOT KEEPS ITS CLIENT AS A KEYED MAC, never a digest anybody
  // can recompute. Over IPv4 an unsalted sha256 is a 2^32 lookup table.
  // The stored value is the MAC under the registration-client secret,
  // bound to the realm, and no plain digest of the loopback address is
  // among the stored values.
  const RS = signupsMod.RegistrationSignups;
  const cryptoMod = require('../common/crypto');
  const storedClients = signupsMod.testOnlyRows().map(function (one) {
    return String((one.row && one.row.client) || '');
  }).filter(function (one) {
    return !!one;
  });
  const plainDigests = [];
  loopbacks.forEach(function (ip) {
    plainDigests.push(cryptoMod.digest('sha256', 'signup-client\n' + ip,
      'base64url').slice(0, 22));
    plainDigests.push(cryptoMod.digest('sha256', ip, 'base64url')
      .slice(0, 22));
  });
  const macHere = loopbacks.map(function (ip) {
    return RS.clientKey(ip);
  });
  const macThere = realms.run('regother', function () {
    return loopbacks.map(function (ip) {
      return RS.clientKey(ip);
    });
  });
  const otherKey = Buffer.alloc(32, 7);
  out.r85 = {
    stored: storedClients.length,
    ours: storedClients.some(function (one) {
      return macHere.indexOf(one) >= 0;
    }),
    plain: storedClients.some(function (one) {
      return plainDigests.indexOf(one) >= 0;
    }),
    perRealm: macHere.every(function (one, i) {
      return one !== macThere[i];
    }),
    keyed: RS.clientKey('127.0.0.1', otherKey) !== macHere[0]
  };

  // R7-8: A FOLD NOT YET KNOWN IS NOT FREE. The store's answer while its
  // fold keys are still being written is null: step 2 is refused with a
  // sentence to try again, and the same link works once it is known.
  const realFold8 = ldap.personFoldTaken;
  ldap.personFoldTaken = function () {
    return null;
  };
  const foldToken = signups.mint('fold8@x.example').token;
  // Six refusals while the fold is not known: none counts against the
  // link (round eight), which five counted failures would have spent.
  let unknownFold = null;
  for (let k = 0; k < 6; k++) {
    unknownFold = await nat(body('foldeight'), null, foldToken);
  }
  ldap.personFoldTaken = realFold8;
  const knownFold = await nat(body('foldeight'), null, foldToken);
  out.r78 = { unknown: unknownFold.status + ' ' + say0(unknownFold.json &&
                unknownFold.json.errors),
              createdWhileUnknown: false, known: knownFold.status };

  // #3024: THE MARK IS ASKED BEFORE A MISS IS JUDGED. A process that had
  // never read the fold backfill's done mark answered its first step 2
  // "not known" on a store whose keys were long complete. Here the fold is
  // "not known" until the mark's read has answered, as `personFoldTaken()`
  // is in such a process; step 2 must await that read and then pass.
  const backfill = require('../persistence/fold_index_backfill');
  const realPrime = backfill.primeAsync;
  let markSeen = false;
  let primed = 0;
  backfill.primeAsync = function () {
    primed += 1;
    return new Promise(function (resolve) {
      setImmediate(function () {
        markSeen = true;
        resolve(true);
      });
    });
  };
  const realFoldMark = ldap.personFoldTaken;
  ldap.personFoldTaken = function () {
    return markSeen ? realFoldMark.apply(this, arguments) : null;
  };
  const markToken = signups.mint('foldmark@x.example').token;
  const afterMark = await nat(body('foldmark'), null, markToken);
  ldap.personFoldTaken = realFoldMark;
  backfill.primeAsync = realPrime;
  out.mark3024 = { status: afterMark.status, primed: primed };

  // R8-1: THE TIME TO THE ANSWER AT THE CLIENT, over HTTP to this
  // listener: step 1 for a held and a free address, the resend for a
  // pending registration and an unknown address. Each sample has its own
  // session opened beforehand, so only the act is timed; the kinds are
  // interleaved so drift falls on both. Medians in milliseconds, and the
  // AUC (the chance a sample of the first kind is slower than one of the
  // second; 0.5 is no difference). Round seven's figures were taken in
  // the server and missed what held the answer after it was handed over.
  const median = function (xs) {
    const v = (xs || []).slice().sort(function (x, y) {
      return x - y;
    });
    return v.length ? v[Math.floor(v.length / 2)] : -1;
  };
  const auc = function (xs, ys) {
    let wins = 0;
    xs.forEach(function (x) {
      ys.forEach(function (y) {
        wins += x > y ? 1 : (x === y ? 0.5 : 0);
      });
    });
    return xs.length && ys.length ? wins / (xs.length * ys.length) : -1;
  };
  set('selfService.maxSignupsPerHour', 10000);
  set('selfService.maxSignupsPerHourPerClient', 10000);
  mailModule.sendToSignupAddress = realSignupSend;
  ldap.createUser('timedpend', { invent: false, attributes: { sn: 'T',
    cn: 'T', mail: 'timedpend@x.example' } });
  ldap.setRegistrationFacts('timedpend', { status: 'pending-verification' });
  // THE CLIENT IS ANOTHER PROCESS. A client in this one shares the
  // server's event loop, so it charges the work done AFTER the answer —
  // which is exactly what the answer must not wait for — to the answer's
  // time; round eight's first measurement here read 74 ms for a pending
  // resend whose answer the server had finished at 2 ms. The child opens a
  // session, then times one act, and says how long it took; the next one
  // is asked for only once the work after the answer here is done.
  const timingClient = childProcess.spawn(process.execPath, ['-e',
    "const screen = require('./tools/authn_screen');" +
    "const rl = require('readline').createInterface(" +
    "{ input: process.stdin });" +
    "rl.on('line', async function (line) {" +
    "  const c = JSON.parse(line);" +
    "  const jar = {};" +
    "  await screen.call({ port: c.port, jar: jar, method: 'GET'," +
    "                      path: '/authn/register' });" +
    "  const s = await screen.call({ port: c.port, jar: jar," +
    "    method: 'GET', path: '/authn-api/register/status' });" +
    "  const t0 = process.hrtime.bigint();" +
    "  const r = await screen.act({ port: c.port, jar: jar," +
    "    opened: { csrf: s.json && s.json.csrf, prefix: '' }," +
    "    path: c.where, body: c.payload });" +
    "  const ms = Number(process.hrtime.bigint() - t0) / 1e6;" +
    "  process.stdout.write('@@' + JSON.stringify({ ms: ms," +
    "    status: r.status || r.apiStatus }) + '\\n');" +
    "});"],
    { cwd: __dirname, stdio: ['pipe', 'pipe', 'ignore'],
      env: Object.assign({}, process.env, { LOG_LEVEL: 'fatal' }) });
  let clientBuffer = '';
  const clientWaiting = [];
  timingClient.stdout.on('data', function (chunk) {
    clientBuffer += String(chunk);
    let at = clientBuffer.indexOf('\n');
    while (at >= 0) {
      const line = clientBuffer.slice(0, at);
      clientBuffer = clientBuffer.slice(at + 1);
      if (line.indexOf('@@') === 0) {
        const waiter = clientWaiting.shift();
        if (waiter) {
          waiter(JSON.parse(line.slice(2)));
        }
      }
      at = clientBuffer.indexOf('\n');
    }
  });
  const timed = async function (where, payload) {
    const answer = await new Promise(function (resolve) {
      clientWaiting.push(resolve);
      timingClient.stdin.write(JSON.stringify({ port: port, where: where,
        payload: payload }) + '\n');
    });
    await idle();
    return answer;
  };
  // Each kind asks about ONE address throughout, so what differs is
  // only what the service knows of it (a fresh address each time costs a
  // new limiter bucket, which is not the question).
  const SAMPLES = 120;
  // THE ORDER IS SHUFFLED EACH ROUND (seeded, so a run repeats): the work
  // after one answer — a pending resend's hash and what it leaves for the
  // collector — lands on whatever request comes next, and a fixed order
  // gave each kind a fixed predecessor, which the AUC then read as the
  // kind's own time. Shuffled, every kind follows every other as often.
  let seed = 1395;
  const nextRandom = function () {
    seed = (seed * 1103515245 + 12345) % 2147483648;
    return seed / 2147483648;
  };
  const shuffled = function (kinds) {
    const out = kinds.slice();
    for (let i = out.length - 1; i > 0; i--) {
      const j = Math.floor(nextRandom() * (i + 1));
      const swap = out[i];
      out[i] = out[j];
      out[j] = swap;
    }
    return out;
  };
  const measure = async function () {
    const times = { free: [], held: [], resendPending: [], resendFree: [] };
    const statuses = {};
    for (let k = 0; k < SAMPLES; k++) {
      const order = shuffled(['free', 'held', 'resendPending',
                              'resendFree']);
      for (const kind of order) {
        const one = kind === 'free' ?
          await timed(start, { mail: 'tfree@x.example' }) :
          kind === 'held' ? await timed(start, { mail: 'held1@x.example' }) :
          kind === 'resendPending' ?
            await timed('/authn-api/register/resend',
              { mail: 'timedpend@x.example' }) :
            await timed('/authn-api/register/resend',
              { mail: 'tnobody@x.example' });
        times[kind].push(one.ms);
        statuses[kind + ' ' + one.status] = true;
      }
    }
    return { free: median(times.free), held: median(times.held),
             resendPending: median(times.resendPending),
             resendFree: median(times.resendFree),
             aucStart: auc(times.held, times.free),
             aucResend: auc(times.resendPending, times.resendFree),
             n: times.free.length,
             statuses: Object.keys(statuses).sort().join(',') };
  };
  const plainTiming = await measure();
  // THE SAME, WITH EVERY WRITING ANSWER HELD FOR ITS COMMIT, as a database
  // store holds it (cluster/cluster_barrier.js rule 2): a persistence
  // double with no positions whose commit takes a turn of the loop. This
  // is where round seven's work, run in the request's context, landed in
  // the answer's time — the reviewer's 80 ms against 1.5 ms.
  const store = require('../persistence/persistence');
  const realStore = { answersAfterCommit: store.answersAfterCommit,
    writeGeneration: store.writeGeneration,
    pendingWrites: store.pendingWrites, flush: store.flush,
    flushMinted: store.flushMinted };
  const aTurn = function () {
    return new Promise(function (resolve) {
      setImmediate(resolve);
    }).then(function () {
      return {};
    });
  };
  store.answersAfterCommit = function () {
    return true;
  };
  store.writeGeneration = undefined;
  store.pendingWrites = function () {
    return true;
  };
  store.flush = aTurn;
  store.flushMinted = aTurn;
  let heldTiming = null;
  try {
    heldTiming = await measure();
  } finally {
    Object.assign(store, realStore);
  }
  timingClient.stdin.end();
  timingClient.kill();
  mailModule.sendToSignupAddress = stubSignupSend;
  set('selfService.maxSignupsPerHour', 10000);
  out.timing = { plain: plainTiming, held: heldTiming };

  // R8-2: THE CAPS SAY NOTHING ABOUT AN ADDRESS. With room for exactly
  // ten, nine junk addresses, the candidate, then one more junk: the
  // answers are the same whether the candidate is held or free, for the
  // per-client cap and for the realm's. Round seven counted only the
  // links a FREE address minted, so the eleventh answered 202 after a
  // held candidate and 429 (or 503) after a free one.
  const probe = async function (capKey, candidate, tag) {
    set(capKey, (await heldBy(/PerClient$/.test(capKey))) + 10);
    const got = [];
    for (let k = 0; k < 9; k++) {
      got.push((await post(start, { mail: 'probe' + tag + k +
        '@x.example' })).status);
      await idle();
    }
    got.push((await post(start, { mail: candidate })).status);
    await idle();
    got.push((await post(start, { mail: 'probe' + tag + 'z@x.example' }))
      .status);
    await idle();
    return got.join(',');
  };
  set('selfService.maxSignupsPerHourPerClient', 10000);
  set('selfService.maxSignupsPerHour', 10000);
  const clientHeld = await probe('selfService.maxSignupsPerHourPerClient',
    'held1@x.example', 'ch');
  const clientFree = await probe('selfService.maxSignupsPerHourPerClient',
    'probefree1@x.example', 'cf');
  set('selfService.maxSignupsPerHourPerClient', 10000);
  const realmHeld = await probe('selfService.maxSignupsPerHour',
    'held1@x.example', 'rh');
  const realmFree = await probe('selfService.maxSignupsPerHour',
    'probefree2@x.example', 'rf');
  set('selfService.maxSignupsPerHour', 10000);
  out.r82 = { clientHeld: clientHeld, clientFree: clientFree,
              realmHeld: realmHeld, realmFree: realmFree };


  // ===== ROUND NINE: THE ONE-HOUR ROLLING WINDOW =====
  // rcbj on PR #2754 (2026-12-17): the sign-up limits count the step-1
  // attempts of the last sixty minutes, not the live records. Driven
  // through RegistrationSignups with an injected clock and a claim store
  // of postgres's semantics (one atomic check-and-insert, an expiry by its
  // own clock, `existing.expiresAt` on a refusal), in a realm of its own so
  // the process's real window is untouched. Each case starts hours after
  // the last, so no case sees another's permits.
  const made9 = realms.create({ id: 'regwin', name: 'regwin',
    description: 'Created by ' + __filename,
    overrides: { 'selfService.maxSignupsPerHour': 1000,
                 'selfService.maxSignupsPerHourPerClient': 3 } });
  const HOUR = 60 * 60 * 1000;
  const MINUTE = 60 * 1000;
  const clock = { now: Date.now() + 24 * HOUR };
  const claimStore = function () {
    const held = new Map();
    let n = 0;
    return {
      claim: async function (o) {
        const key = String(o.scope) + '\u0000' + String(o.value);
        // A round trip, so concurrent callers interleave here...
        await new Promise(function (r) {
          setImmediate(r);
        });
        // ...and the check and the insert are one step, as the database's
        // INSERT ... ON CONFLICT is.
        const row = held.get(key);
        if (row && row.expiresAt > clock.now) {
          return { ok: false, reason: 'used',
                   existing: { expiresAt: row.expiresAt } };
        }
        n += 1;
        held.set(key, { expiresAt: clock.now + Number(o.ttlMs),
                        reservation: n });
        return { ok: true, handle: { key: key, reservation: n } };
      },
      release: async function (handle) {
        const row = handle && held.get(handle.key);
        if (row && row.reservation === handle.reservation) {
          held.delete(handle.key);
        }
        return { ok: true };
      },
      isClaimed: async function (o) {
        const row = held.get(String(o.scope) + '\u0000' + String(o.value));
        return !!row && row.expiresAt > clock.now;
      }
    };
  };
  const nodeOver = function (store) {
    return new RS(Object.assign(RS.defaultDeps(), {
      now: function () {
        return clock.now;
      },
      claims: function () {
        return store;
      }
    }));
  };
  // One step 1 as postStart takes it: the window, then the slot.
  const step1 = async function (inst, client, address) {
    const admitted = await inst.admit(client);
    if (!admitted.ok) {
      return admitted.code;
    }
    const slot = inst.mint('', client);
    if (address && slot.ok) {
      inst.assign(slot.digest, address);
    }
    return slot.ok ? 'ok' : 'full';
  };
  const r9 = await realms.run('regwin', async function () {
    const got = {};
    // R9-1: THE EDGE. Three allowed, the fourth refused, still refused
    // half an hour on, and allowed again sixty-one minutes after the
    // first. The same for the realm's limit (set to three here).
    let store = claimStore();
    let a = nodeOver(store);
    const edge = [];
    for (let k = 0; k < 4; k++) {
      edge.push(await step1(a, '198.51.100.1'));
    }
    clock.now += 30 * MINUTE;
    edge.push(await step1(a, '198.51.100.1'));
    clock.now += 31 * MINUTE;
    edge.push(await step1(a, '198.51.100.1'));
    got.edgeClient = edge.join(',');
    clock.now += 10 * HOUR;
    realms.setOverride('regwin', 'selfService.maxSignupsPerHour', 3);
    realms.setOverride('regwin', 'selfService.maxSignupsPerHourPerClient',
      1000);
    store = claimStore();
    a = nodeOver(store);
    const realmEdge = [];
    for (let k = 0; k < 4; k++) {
      realmEdge.push(await step1(a, '198.51.100.' + (10 + k)));
    }
    clock.now += 30 * MINUTE;
    realmEdge.push(await step1(a, '198.51.100.20'));
    clock.now += 31 * MINUTE;
    realmEdge.push(await step1(a, '198.51.100.21'));
    got.edgeRealm = realmEdge.join(',');
    realms.setOverride('regwin', 'selfService.maxSignupsPerHour', 1000);
    realms.setOverride('regwin', 'selfService.maxSignupsPerHourPerClient',
      3);

    // R9-2: NO SECOND ALLOWANCE IN ONE HOUR. What the live-record count
    // allowed: three links opened and spent gave their places back, and a
    // fourth step 1 ten minutes later was admitted. The window counts the
    // attempts, so it is refused. And no boundary: three at minute fifty,
    // a fourth at minute sixty-one (a fixed hourly window would have
    // started again) is refused, and admitted at minute one hundred and
    // eleven.
    clock.now += 10 * HOUR;
    store = claimStore();
    a = nodeOver(store);
    const spentStep = [];
    for (let k = 0; k < 3; k++) {
      const admitted = await a.admit('198.51.100.2');
      const slot = admitted.ok ? a.mint('', '198.51.100.2') : null;
      if (slot && slot.ok) {
        a.assign(slot.digest, 'spent' + k + '@x.example');
        const opened = await a.open(slot.token);
        spentStep.push(opened.ok && await a.spend(opened) ? 'spent' :
          'open ' + opened.code);
      } else {
        spentStep.push(admitted.code || 'full');
      }
    }
    clock.now += 10 * MINUTE;
    spentStep.push(await step1(a, '198.51.100.2'));
    got.spent = spentStep.join(',');
    clock.now += 10 * HOUR;
    const hourStart = clock.now;
    store = claimStore();
    a = nodeOver(store);
    const boundary = [];
    clock.now = hourStart + 50 * MINUTE;
    for (let k = 0; k < 3; k++) {
      boundary.push(await step1(a, '198.51.100.3'));
    }
    clock.now = hourStart + 61 * MINUTE;
    boundary.push(await step1(a, '198.51.100.3'));
    clock.now = hourStart + 111 * MINUTE;
    boundary.push(await step1(a, '198.51.100.3'));
    got.boundary = boundary.join(',');

    // R9-3: TWO NODES AT THE LIMIT AT ONCE. Two instances over one claim
    // store: one client with two of its three used, one step 1 at each
    // node at the same moment — exactly one is admitted. Then the realm's
    // limit of five, twenty step 1s from twenty clients spread over both
    // nodes at once: exactly five.
    clock.now += 10 * HOUR;
    store = claimStore();
    a = nodeOver(store);
    const b = nodeOver(store);
    await step1(a, '198.51.100.4');
    await step1(b, '198.51.100.4');
    const pair = await Promise.all([step1(a, '198.51.100.4'),
                                    step1(b, '198.51.100.4')]);
    got.pair = pair.slice().sort().join(',');
    clock.now += 10 * HOUR;
    realms.setOverride('regwin', 'selfService.maxSignupsPerHour', 5);
    store = claimStore();
    const nodes = [nodeOver(store), nodeOver(store)];
    const crowd = [];
    for (let k = 0; k < 20; k++) {
      crowd.push(step1(nodes[k % 2], '203.0.113.' + k));
    }
    const crowdGot = await Promise.all(crowd);
    got.crowd = crowdGot.filter(function (one) {
      return one === 'ok';
    }).length;
    realms.setOverride('regwin', 'selfService.maxSignupsPerHour', 1000);
    return got;
  });
  out.r9 = Object.assign({ made: !!(made9 && made9.ok !== false) }, r9);

  mailUses.verificationBlocked = realBlockedTop;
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

  t.check(got.b1.unrouted && !got.b1.created, 'B1. the anonymous JSON ' +
          'social finish is not routed, and a forged provider subject ' +
          'creates nobody', say(got.b1));
  t.check(got.b2.status === HttpStatus.CREATED && say(got.b2.mail) ===
          say(['mailone@x.example']) && got.b2.verified !== '',
          'B2. step 2 of a link for a free address creates the person ' +
          'with it, verified', say(got.b2));
  t.check(got.b3.count === 13 && got.b3.unmarked.length === 0,
          'B3. all thirteen self-service operations ask for a recent sign-in',
          say(got.b3));
  t.check(say(got.b3.link) === say(['400 STS-PORTAL-0610',
          '403 STS-PORTAL-0611', '200 stepUp']), 'B3. linkStart refuses ' +
          'no sign-on session, a doubted session, and a stale sign-in ' +
          '(a step-up), as the portal\'s connect does', say(got.b3.link));
  t.check(got.b4.upper === 400 && !got.b4.upperCreated,
          'B4. MAIL is the address: a domain not allowed is refused',
          say(got.b4));
  t.check(got.b4.twice === 400 && !got.b4.twiceCreated,
          'B4. a body naming the address twice is refused', say(got.b4));
  t.check(got.b4.upperHeld === 409 && !got.b4.upperHeldCreated,
          'B4. MAIL naming a held address is found held: nobody created',
          say(got.b4));
  const wins = got.b5.mailStatuses.filter(function (one) {
    return /^201 /.test(one);
  });
  t.check(got.b5.holders === 1 && wins.length === 1 &&
          got.b5.mailStatuses.every(function (one) {
            return /^201 /.test(one) ||
              /^409 This link is being used/.test(one) ||
              /^400 This link is not valid/.test(one);
          }), 'B5/E2. one link submitted six times at once makes one ' +
          'person; the others are refused for the link, never the address',
          say(got.b5));
  t.check(say(got.b5.nameStatuses) === say([201, 409, 409, 409]),
          'B5. four registrations of one name at once: one created',
          say(got.b5));
  t.check(got.b6job.slow1 && !got.b6job.gone1 && got.b6job.expired === 1,
          'B6. the expiry job reads a person again under the lock: one ' +
          'activated after the scan is kept, the other expired one goes',
          say(got.b6job));
  t.check(got.b6job.held1 && got.b6job.whileHeld === 0,
          'B6. a person whose registration lock is held is not deleted',
          say(got.b6job));
  t.check(say(got.b6api.statuses) === say([200, 409]) &&
          got.b6api.cas && got.b6api.cas.ok === false &&
          got.b6api.cas.changed === true,
          'B6. approve and reject at once make one decision, and a write ' +
          'whose expected status no longer holds is refused', say(got.b6api));
  t.check(got.b7.stamped && got.b7.cleared && got.b7.leaver,
          'B7. enabling an account clears its deletion request, and the ' +
          'retention job keeps it', say(got.b7));
  t.check(got.b7.stale && got.b7.staleStamp === 0,
          'B7. an enabled account still stamped is kept by the job, and ' +
          'its stale request cleared', say(got.b7));
  t.check(got.b8.atZero === 300000 && got.b8.atDay === 300000,
          'B8. the expiry job runs every five minutes whatever the default ' +
          'realm says', say(got.b8));
  t.check(got.e1.answers.length === 4 && /^202 /.test(got.e1.answers[0]) &&
          got.e1.answers.every(function (one) {
            return one === got.e1.answers[0];
          }), 'E1. step 1 answers a free, a held, a disabled and a pending ' +
          'address alike', say(got.e1.answers));
  t.check(got.e1.writtenBefore === 0 && say(got.e1.mailed) ===
          say(['free1@x.example true']) && say(got.e1.told) ===
          say(['registration-attempted:heldone',
               'registration-attempted:offone',
               'registration-attempted:pendone']),
          'E1. step 1 writes nobody; the free address is mailed a link, ' +
          'the others\' holders the notice', say(got.e1));
  t.check(got.e1.noRawToken === true, 'E1. the sign-up record holds the ' +
          'token\'s digest, never the token', say(got.e1));
  t.check(got.e1.finished === 201 && got.e1.verified !== '' &&
          got.e1.mail === 'free1@x.example' && got.e1.again === 400,
          'E1. the mailed link makes the person with its address ' +
          'verified, once', say(got.e1));
  t.check(got.s1.blocksWhenThrown === true && got.s1.blocksActive === false,
          'S1. the registration gate blocks when the lookup throws',
          say(got.s1));
  t.check(got.s2reg.title === 400 && got.s2reg.employeeType === 400 &&
          got.s2reg.uid === 400 && !got.s2reg.created,
          'S2. a registration cannot set title, employeeType or uid',
          say(got.s2reg));
  t.check(got.s2profile.employeeNumber === '7' && got.s2profile.title ===
          '' && got.s2profile.mail === 'eve@x.example',
          'S2. a profile write cannot set a claim source or the address',
          say(got.s2profile));
  t.check(got.s2profile.givenAfterBad === 'Eve',
          'S2. a profile write with one bad value changes nothing',
          say(got.s2profile));
  t.check(got.s2profile.givenAfterHalf === 'Eve',
          'S2. a profile write that fails half way is put back',
          say(got.s2profile));
  t.check(got.s2profile.phone === '+1 555 0100',
          'S2. a self-asserted attribute is still written',
          say(got.s2profile));
  t.check(got.s3.reserved.every(function (one) {
    return /=409$/.test(one);
  }), 'S3. reserved usernames and their lookalikes are refused, and none ' +
          'is created', say(got.s3));
  t.check(got.s3app.made && got.s3app.status === HttpStatus.CONFLICT &&
          !got.s3app.created,
          'S3. and so is the name of an application', say(got.s3app));
  t.check(got.s3.shapes.every(function (s) {
    return s === 400;
  }) && got.s3.plain === '', 'S3. a username that is not plain ASCII, or ' +
          'is an address, is refused; an ordinary one is not', say(got.s3));
  t.check(/id="reg-terms" name="termsVersion" value="2026-12"/.test(
    got.s4.consent) && /value="p7"/.test(got.s4.consent) &&
          !/reg-terms/.test(got.s4.native),
          'S4. the consent boxes are drawn apart from the native form, each ' +
          'carrying the version it accepts', say(got.s4));
  t.check(got.s4.consentOf && got.s4.consentOf.termsVersion === '2026-12' &&
          got.s4.consentOf.privacyVersion === 'p7' &&
          got.s4.consentOf.provider === 'google',
          'S4. a provider start carries the boxes the person ticked',
          say(got.s4.consentOf));
  t.check(got.d1.statuses.every(function (one) {
    return one === '400';
  }) && got.d1.holders === 1, 'D1. an address given as a list, and an ' +
          'empty or null value, are refused; the victim\'s address gains ' +
          'no holder', say(got.d1));
  t.check(got.d8.every(function (one) {
    return one === '400';
  }), 'D8. userPassword or memberOf under attributes, attributes as a ' +
          'list, and a __proto__ key are refused, not dropped', say(got.d8));
  t.check(/^409 \["That username is taken/.test(got.e3.taken) &&
          got.e3.retried === 201, 'E3. step 2 says a name is taken, and ' +
          'the link can be tried again', say(got.e3));
  t.check(say(got.e3.tired) === say([409, 409, 409, 409, 409, 400]) &&
          /^400 \["This link is not valid/.test(got.e3.tiredLast) &&
          !got.e3.tiredCreated, 'E3. five refused submits spend the link',
          say(got.e3));
  t.check(got.e4.off && got.e4.onWithout === 'true STS-SREG-0033' &&
          got.e4.onWith, 'E4. native registration cannot be turned on ' +
          'without a mail provider (STS-SREG-0033), and can with one',
          say(got.e4));
  t.check(got.e4.start === 403 && got.e4.native === 403 &&
          !got.e4.nativeCreated && say(got.e4.offered) ===
          say([false, true]), 'E4. mail removed later refuses both ' +
          'steps and the discovery document stops offering native ' +
          'registration', say(got.e4));
  t.check(got.d5.id && got.d5.stampedBefore && got.d5.cleared &&
          got.d5.kept && say(got.d5.put) === say([200, 200]),
          'D5. an enable through SCIM cancels the deletion request, and a ' +
          'later disable does not let the retention job delete', say(got.d5));
  ['link', 'json'].forEach(function (door) {
    const d = got.d6[door] || {};
    t.check(d.whileHeld >= 400 && d.after === 200 && d.kept &&
            d.verified !== '',
            'D6. at the ' + (door === 'link' ? 'mailed link\'s door' :
            'registration door') + ', a verify is refused while the expiry ' +
            'job holds the person\'s lock, the link still works after, and ' +
            'the verified person is kept', say(d));
  });
  t.check(say(got.d7.names) === say(['Al.ice=409', 'al_ice=409',
          '0admin=409', 'root2=409', 'guest1=409', 'sts-admin2=409',
          'alice2=201', 'bili=201', 'a1ice=201']),
          'D7. a name that differs from a person\'s only in case and ' +
          'separators is taken; bili beside bill is not, nor a1ice beside ' +
          'alice; a reserved word with digits at its edges is refused',
          say(got.d7));
  t.check(got.d7.listed === 0 && got.d7.folded >= 9,
          'D7. the fold is asked of the username index, never by listing ' +
          'the realm\'s names', say(got.d7));
  t.check(got.k.made && got.k.alike === 409 && !got.k.created &&
          got.k.alikeText === got.k.sameText,
          'K1. a username written like another person\'s Kerberos principal ' +
          'gets the answer of a taken username, word for word', say(got.k));
  t.check(got.k.free === 201 && got.k.pending && got.k.beside === false &&
          got.k.code === 'STS-LDAP-0312',
          'K2. a registration that is not activated yet holds its name too',
          say(got.k));
  t.check(got.r42.first === 201 && /^409 /.test(got.r42.full) &&
          !got.r42.fullCreated,
          'R4-2. past selfService.maxPendingRegistrations a registration ' +
          'that would add an unactivated account is refused', say(got.r42));
  t.check(got.r42.admin === true, 'R4-2. an administrator\'s create is ' +
          'not refused by the quota', say(got.r42));
  t.check(got.r42.approved === 200 && got.r42.afterApprove === 201 &&
          got.r42.unlimited === 201, 'R4-2. activating one frees a place, ' +
          'and 0 is no limit', say(got.r42));
  t.check(got.r25.kept === true, 'R2-5. the retention job keeps an account ' +
          'when the disabled read cannot tell (stubbed, as for D9)', say(got.r25));
  t.check(got.r26.answers.length === 3 && /^202 /.test(got.r26.answers[0]) &&
          got.r26.answers.every(function (one) {
            return one === got.r26.answers[0];
          }), 'R2-6. the resend answers the same 202 for a pending, an ' +
          'active and an unknown address', say(got.r26.answers));
  t.check(say(got.r26.mailed) === say(['resender:address-verification']),
          'R2-6. the resend mails only the registration waiting for ' +
          'verification', say(got.r26.mailed));
  t.check(got.r26.bad === 400, 'R2-6. a body that is not one address is ' +
          'refused', say(got.r26.bad));
  t.check(got.d9claim.holders === 1 && got.d9claim.made === 1 &&
          got.d9claim.statuses.every(function (s) {
            return s === 303;
          }), 'D9. the address claim alone keeps six concurrent social ' +
          'registrations to one holder', say(got.d9claim));
  t.check(got.e5.created && got.e5.status === HttpStatus.SEE_OTHER &&
          got.e5.status2 !== '', 'E5. a social sign-up in a realm with no ' +
          'mail provider succeeds', say(got.e5));
  t.check(say(got.e6.both) === say(['busy STS-SREG-0037', 'ok']) &&
          got.e6.spent === true && got.e6.afterSpend ===
          'false STS-SREG-0035', 'E6. two nodes open one link at once: ' +
          'one holds it, the other is told it is busy; spent, it is gone',
          say(got.e6));
  t.check(got.e6.lagged === 'false STS-SREG-0035' && got.e6.lagRow,
          'E6. a link another node spent, its delete not here yet, is ' +
          'refused by the spent mark', say(got.e6));
  t.check(got.e6.late === 'false STS-SREG-0035' && !got.e6.lateRow,
          'E6. a link past its time is refused at the read and deleted',
          say(got.e6));
  t.check(got.e7.status === HttpStatus.CONFLICT && !got.e7.created &&
          /That username is taken/.test(got.e7.said), 'E7. step 2 against ' +
          'an administrator\'s create of the name on another node: nobody ' +
          'is made, the name is taken', say(got.e7));
  t.check(got.e8.status === HttpStatus.SERVICE_UNAVAILABLE &&
          got.e8.held === HttpStatus.SERVICE_UNAVAILABLE &&
          got.e8.mailed === 0 && got.e8.kept, 'E8. at ' +
          'selfService.maxSignupsPerHour step 1 is refused whatever the ' +
          'address, and nothing older is dropped', say(got.e8));
  t.check(got.d9cas.status === HttpStatus.CONFLICT &&
          got.d9cas.final === 'rejected',
          'D9. approve refuses a status changed between its read and its ' +
          'write', say(got.d9cas));
  t.check(/^303 \/authn\/register$/.test(got.d9finish.other) &&
          !got.d9finish.otherCreated,
          'D9. the provider finish refuses another browser\'s binding',
          say(got.d9finish));
  t.check(say(got.d9finish.spent) === say([true, false]),
          'D9. a registration context is spent once', say(got.d9finish));
  t.check(got.d9finish.verified && !got.d9finish.forged,
          'D9. the link is the verified subject, never the connect\'s',
          say(got.d9finish));
  t.check(got.d9closed === true, 'D9. isDisabled() answers disabled when ' +
          'the credential read cannot tell (stubbed to answer unknown, as ' +
          'Credentials.accountDisabledState() does when the directory ' +
          'throws)', say(got.d9closed));
  t.check(say(got.d9profile.said) === say(['409 STS-SREG-0015']) &&
          got.d9profile.phone === '+1 555 0100',
          'D9. a profile write waits for the person\'s registration lock',
          say(got.d9profile));
  t.check(got.s5.length === 2 && got.s5.every(function (family) {
    return /^\/registration\/:action (approve|reject)$/.test(family);
  }), 'S5. approve and reject ask for a recent administrator sign-in',
          say(got.s5));
  t.check(say(got.r74) === say([202, 202, 202, 429]),
          'R7-4. one client makes selfService.maxSignupsPerHourPerClient ' +
          'step-1 attempts in an hour at most; past it its step 1 is ' +
          'refused',
          say(got.r74));
  t.check(got.r71.mailed === 5 && got.r71.live === 3 && got.r71.token &&
          got.r71.made === 201, 'R7-1. at the default mail ceiling, seven ' +
          'step-1 posts mail five links, three stay live, and the last one ' +
          'mailed still makes the account', say(got.r71));
  t.check(got.r71.before === 3 && got.r71.after === 0,
          'R7-7. the outbox keeps no body for a link that was dropped, and ' +
          'none for any of the address\'s links once one is spent',
          say(got.r71));
  t.check(got.r71.swept === '0|1', 'R8-4. the outbox sweep withdraws the ' +
          'body of a sign-up mail older than its link\'s lifetime, and ' +
          'keeps a fresh one\'s', say(got.r71.swept));
  t.check(got.r71.deadBody === '0|1', 'R7-7. a sign-up mail that dies ' +
          'keeps no body; another template\'s dead letter still does',
          say(got.r71.deadBody));
  t.check(say(got.r75.statuses) === say([202, 202, 202, 429]) &&
          got.r75.key === 'bomb@x.example', 'R7-5. bomb+N@ addresses are ' +
          'one mailbox: one per-address bucket, one ceiling key',
          say(got.r75));
  t.check(got.r76.hereReady && got.r76.made &&
          got.r76.across === 'true STS-SREG-0033', 'R7-6. turning native ' +
          'registration on in another realm is judged by THAT realm\'s mail',
          say(got.r76));
  t.check(got.r9 && got.r9.made &&
          got.r9.edgeClient === 'ok,ok,ok,STS-SREG-0039,STS-SREG-0039,ok' &&
          got.r9.edgeRealm === 'ok,ok,ok,STS-SREG-0036,STS-SREG-0036,ok',
          'R9-1. a limit of three admits three, refuses the fourth and ' +
          'still refuses half an hour on, and admits again sixty-one ' +
          'minutes after the first: per client and per realm',
          say(got.r9));
  t.check(got.r9 && got.r9.spent === 'spent,spent,spent,STS-SREG-0039' &&
          got.r9.boundary === 'ok,ok,ok,STS-SREG-0039,ok',
          'R9-2. no second allowance in one hour: links spent give no ' +
          'place back, and three at minute fifty refuse a fourth at minute ' +
          'sixty-one (no fixed boundary) until minute one hundred and ' +
          'eleven', say(got.r9));
  t.check(got.r9 && got.r9.pair === 'STS-SREG-0039,ok' &&
          got.r9.crowd === 5,
          'R9-3. two nodes at the limit at once: one of two is admitted ' +
          'for the client\'s last place, and five of twenty for a realm ' +
          'limit of five', say(got.r9));
  t.check(got.r85.stored > 0 && got.r85.ours && !got.r85.plain &&
          got.r85.perRealm && got.r85.keyed, 'R8-5. a slot keeps its ' +
          'client as a MAC under the registration-client secret, bound to ' +
          'the realm, and never as a plain digest of the address',
          say(got.r85));
  t.check(/^503 \["The directory is being indexed/.test(got.r78.unknown) &&
          got.r78.known === 201, 'R7-8 and R8-3. a name whose fold is not ' +
          'yet known is refused six times with a sentence to try again, ' +
          'none counted against the link, which works once it is known',
          say(got.r78));
  t.check(got.mark3024 && got.mark3024.status === HttpStatus.CREATED &&
          got.mark3024.primed >= 1, '#3024. step 2 reads the fold ' +
          'backfill\'s done mark before it judges a miss, so a process ' +
          'that had not yet seen the mark does not refuse 503',
          say(got.mark3024));
  // THE AUC'S BOUNDS. An answer that waits for its branch's work reads
  // 1.0 here (the resend's hash: 74 ms against 2 ms); a clean run reads
  // 0.40 to 0.51, with a bias of a tenth of a millisecond that the
  // shuffled order does not remove and a shared CI runner widens. The
  // bounds are wide enough for that and far from what a leak reads.
  const AUC_LOW = 0.3;
  const AUC_HIGH = 0.7;
  ['plain', 'held'].forEach(function (mode) {
    const one = got.timing[mode] || {};
    t.check(one.n === 120 && Math.abs(one.held - one.free) < 1 &&
            one.aucStart > AUC_LOW && one.aucStart < AUC_HIGH,
            'R8-1. at the client (' + mode + ' answers), step 1 answers a ' +
            'held and a free address in the same time (medians of 120 ms, ' +
            'and the AUC)', say(one));
    t.check(Math.abs(one.resendPending - one.resendFree) < 1 &&
            one.aucResend > AUC_LOW && one.aucResend < AUC_HIGH,
            'R8-1. at the client (' + mode + ' answers), the resend answers ' +
            'a pending registration and an unknown address in the same ' +
            'time (medians, AUC)', say(one));
  });
  t.check(got.r82.clientHeld === got.r82.clientFree &&
          got.r82.realmHeld === got.r82.realmFree &&
          /,429$/.test(got.r82.clientFree) &&
          /,503$/.test(got.r82.realmFree),
          'R8-2. nine junk, the candidate, one junk: the per-client and ' +
          'the realm cap answer the same for a held and a free candidate',
          say(got.r82));
  log.debug("Leaving run().");
}

module.exports = {
  name: 'registration_review',
  describe: 'every finding of the self-registration security review, ' +
    'each driven the way the reviewer drove it (#1395, PR #2754)',
  run: run
};
