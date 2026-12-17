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
//   B5  six registrations of one address at once make ONE person, and four
//       of one name make one
//   B6  the expiry job reads a person again under the person's lock and
//       spares one who became active since the scan; approve and reject
//       race to exactly one decision; a status changed between the read
//       and the write is refused (compare-and-set)
//   B7  enabling an account cancels its deletion request, and the
//       retention job spares an account that is enabled again
//   B8  the expiry job's interval is fixed, whatever the default realm's
//       expiration says
//   B9  an address already held gets the same answer as a new one, nobody
//       is created, and the holder is sent the notice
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
//   D2  a username a held-address answer was given is reserved: using it
//       again with a fresh address answers 409, as after a real create
//   D3  the held-address answer hashes the password as a create does
//   D4  a relay that cannot mail, and a link that could not be queued,
//       answer a held address and a new one alike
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
//   D9  the address claim alone keeps six concurrent registrations to one
//       holder (the directory lookup made blind, the claim held longer);
//       approve's compare-and-set refuses a status changed under it; the
//       provider finish refuses another browser, a context is spent once,
//       and the link is the verified subject; isDisabled() fails closed;
//       a profile write waits for the person's registration lock
//
// AND THE THIRD ROUND:
//
//   R2-2  a decoy reserves at most three names per held address, each for
//         a day at most, and a name registers once its hold lapses
//   R2-5  the retention job keeps an account it cannot tell is disabled
//   R2-6  the anonymous resend answers one 202 for every address and mails
//         only a registration waiting for verification
//
// AND THE FOURTH:
//
//   R4-1  with verification required, the held-address answer hashes a
//         link token as a new registration does (counted, not timed)
//   R4-2  past selfService.maxPendingRegistrations a registration that
//         would add an unactivated account is refused alike, held address
//         or not; an administrator's create is not; activating one frees a
//         place; 0 is no limit
//
// D9's and R2-5's "cannot be read" cases STUB the credential read to throw.
// Credentials.accountDisabled() itself answers false when the directory
// throws (older code, a separate ticket), so they show what this code does
// with a throw, not that a real directory failure reaches it.
//
// In a child process on a loopback port, as authorization_details_par.js
// is, because the whole stack is loaded and its settings are changed.
// ===========================================================================

delete process.env.CONFIG_FILE;

const childProcess = require('child_process');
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
    locals: {}, statusCode: 200, body: null, headersSent: false,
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
  const body = function (name, extra) {
    return Object.assign({ username: name, password: PASSWORD, sn: 'S',
                           cn: 'C S', givenName: 'C' }, extra || {});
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
  const withMail = await post(native, body('mailone',
    { mail: 'mailone@x.example' }));
  out.b2 = { status: withMail.status,
             mail: entry('mailone') ? entry('mailone').mail : null };

  // B9: an address already held, and one nobody holds.
  const told = [];
  const realNotice = mailUses.notice;
  mailUses.notice = function (kind, who) {
    told.push(kind + ':' + who);
    return { ok: true };
  };
  const fresh = await post(native, body('oracle1',
    { mail: 'nobody-yet@x.example' }));
  const held = await post(native, body('oracle2',
    { mail: 'MailOne@X.example' }));
  mailUses.notice = realNotice;
  out.b9 = { fresh: fresh.status + ' ' + JSON.stringify(fresh.json),
             held: held.status + ' ' + JSON.stringify(held.json),
             created: !!entry('oracle2'), told: told };

  // B4
  set('selfService.allowedEmailDomains', 'ok.example');
  const upper = await post(native, body('case1',
    { MAIL: 'victim@corp.example' }));
  set('selfService.allowedEmailDomains', '');
  const twice = await post(native, body('case2',
    { mail: 'me@ok.example', attributes: { MAIL: 'other@corp.example' } }));
  const upperHeld = await post(native, body('case3',
    { MAIL: 'MAILONE@x.example' }));
  out.b4 = { upper: upper.status, upperCreated: !!entry('case1'),
             twice: twice.status, twiceCreated: !!entry('case2'),
             upperHeld: upperHeld.status, upperHeldCreated: !!entry('case3') };

  // B5
  const arrivals = await Promise.all([0, 1, 2, 3, 4, 5].map(function () {
    return arrive();
  }));
  const raced = await Promise.all(arrivals.map(function (a, k) {
    return post(native, body('race' + k, { mail: 'race@x.example' }), a);
  }));
  const names = await Promise.all([0, 1, 2, 3].map(function () {
    return arrive();
  }));
  const sameName = await Promise.all(names.map(function (a) {
    return post(native, body('samename'), a);
  }));
  out.b5 = { mailStatuses: raced.map(function (r) {
    return r.status;
  }), holders: ldap.peopleByMail('race@x.example').length,
             nameStatuses: sameName.map(function (r) {
               return r.status;
             }).sort() };

  // S3
  const reserved = [];
  for (const name of ['admin', 'Adm1n', 'ADMINISTRATOR', 'krbtgt', 'root',
                      'post.master', 'admin2']) {
    const r = await post(native, body(name, {}));
    reserved.push(name + '=' + r.status + (entry(name) &&
      String((entry(name).stsregistrationstatus || [''])[0]) ? '+created'
      : ''));
  }
  const shapes = [];
  for (const name of ['аdmin', 'a@b.example', 'x​z', '-lead']) {
    const r = await post(native, body(name, {}));
    shapes.push(r.status);
  }
  out.s3 = { reserved: reserved, shapes: shapes,
             plain: policy.usernameProblem('alice.smith') };

  // S2 at registration
  const titled = await post(native, body('titled', { title: 'CFO' }));
  const typed = await post(native, body('typed',
    { attributes: { employeeType: 'admin' } }));
  const uid = await post(native, body('aliased',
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
  out.s5 = adminApi.ROUTES.filter(function (row) {
    return row.method === 'POST' &&
      /\/registration\/(approve|reject)$/.test(String(row.path));
  }).map(function (row) {
    return String(adminApi.AdminApi.recentSignInFamilyOf(row, ''));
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
    const r = await post(native, body('listy' + k, extra));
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
    const r = await post(native, d8bodies[k]);
    d8.push(r.status + (entry('hidden' + k) ? '+created' : ''));
  }
  out.d8 = d8;

  // D2 and D3: a held address, then the same name with a fresh one; a
  // new address, then the same name with a fresh one. The hash count.
  const realHash = stsCrypto.hashPassword;
  let hashes = 0;
  stsCrypto.hashPassword = function () {
    hashes += 1;
    return realHash.apply(this, arguments);
  };
  hashes = 0;
  const heldFirst = await post(native, body('reuser1',
    { mail: 'mailone@x.example' }));
  const heldHashes = hashes;
  const heldAgain = await post(native, body('reuser1',
    { mail: 'reuser1-b@x.example' }));
  hashes = 0;
  const newFirst = await post(native, body('reuser2',
    { mail: 'reuser2-a@x.example' }));
  const newHashes = hashes;
  const newAgain = await post(native, body('reuser2',
    { mail: 'reuser2-b@x.example' }));
  stsCrypto.hashPassword = realHash;
  out.d2 = { held: [heldFirst.status, heldAgain.status],
             fresh: [newFirst.status, newAgain.status],
             heldCreated: !!entry('reuser1') };
  out.d3 = { held: heldHashes, fresh: newHashes };

  // D4: emailVerificationRequired, and a link that could not be queued
  set('selfService.emailVerificationRequired', true);
  set('selfService.registrationExpiration', 0);
  const realStart = mailUses.startVerification;
  const realBlocked = mailUses.verificationBlocked;
  const realNotice2 = mailUses.notice;
  mailUses.notice = function () {
    return { ok: true };
  };
  mailUses.verificationBlocked = function () {
    return null;
  };
  mailUses.startVerification = function () {
    return { ok: false, errors: ['No verification link was sent: the ' +
      'relay is down.'] };
  };
  const relayNew = await post(native, body('relay1',
    { mail: 'relay1@x.example' }));
  const relayHeld = await post(native, body('relay2',
    { mail: 'mailone@x.example' }));
  mailUses.startVerification = realStart;
  mailUses.verificationBlocked = function () {
    return require('../common/error_codes').mark({ ok: false,
      errors: ['No verification link was sent: no mail transport is ' +
               'configured.'] }, 'STS-MAIL-0001');
  };
  const downNew = await post(native, body('relay3',
    { mail: 'relay3@x.example' }));
  const downHeld = await post(native, body('relay4',
    { mail: 'mailone@x.example' }));
  mailUses.verificationBlocked = realBlocked;
  mailUses.notice = realNotice2;
  set('selfService.emailVerificationRequired', false);
  out.d4 = { queued: [relayNew.status + ' ' + say0(relayNew.json),
                      relayHeld.status + ' ' + say0(relayHeld.json)],
             down: [downNew.status + ' ' + say0(downNew.json),
                    downHeld.status + ' ' + say0(downHeld.json)] };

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
    const r = await post(native, body(name, {}));
    d7.push(name + '=' + r.status);
  }
  ldap.personNames = realNames;
  ldap.personFoldTaken = realFold;
  out.d7 = { names: d7, listed: namesListed, folded: folded };

  // D9: the address claim alone. The directory is made blind to the
  // address (another node's write not replicated yet), and every claim
  // is held a second longer, so only the claim keeps them apart.
  const realByMail = ldap.peopleByMail;
  const realRelease = claims.release;
  ldap.peopleByMail = function () {
    return [];
  };
  claims.release = async function (handle) {
    await sleep(1000);
    return realRelease.call(this, handle);
  };
  const blindArrivals = await Promise.all([0, 1, 2, 3, 4, 5].map(
    function () {
      return arrive();
    }));
  const blind = await Promise.all(blindArrivals.map(function (a, k) {
    return post(native, body('blind' + k, { mail: 'blind@x.example' }), a);
  }));
  ldap.peopleByMail = realByMail;
  claims.release = realRelease;
  out.d9claim = { statuses: blind.map(function (r) {
    return r.status;
  }), holders: ldap.peopleByMail('blind@x.example').length };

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
  const realDisabled = credentials.accountDisabled;
  credentials.accountDisabled = function () {
    throw new Error('the directory is down');
  };
  out.d9closed = accountState.isDisabled('eve');
  credentials.accountDisabled = realDisabled;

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
        userName: 'leaver2', active: active }) });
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

  // R2-2: a decoy's reservation is capped per held address, held at most
  // a day, and lapses.
  const claimsMod = require('../cluster/cluster_claims');
  const realClaim = claimsMod.claim;
  const decoyTtls = [];
  claimsMod.claim = function (opts) {
    if (opts && opts.scope === 'registration.decoy-name') {
      decoyTtls.push(opts.ttlMs);
    }
    return realClaim.apply(this, arguments);
  };
  ldap.createUser('capholder', { invent: false, attributes: { sn: 'C',
    cn: 'C', mail: 'cap@x.example' } });
  const capFirst = [];
  for (let k = 0; k < 4; k++) {
    const r = await post(native, body('capname' + k,
      { mail: 'cap@x.example' }));
    capFirst.push(r.status);
  }
  claimsMod.claim = realClaim;
  const capAgain = [];
  for (let k = 0; k < 4; k++) {
    const r = await post(native, body('capname' + k,
      { mail: 'capname' + k + '@x.example' }));
    capAgain.push(r.status);
  }
  // Another name reserved, then the clock a day and an hour on.
  ldap.createUser('lapseholder', { invent: false, attributes: { sn: 'L',
    cn: 'L', mail: 'lapse@x.example' } });
  await post(native, body('lapsename', { mail: 'lapse@x.example' }));
  const lapseHeld = await post(native, body('lapsename',
    { mail: 'lapse1@x.example' }));
  const realNow = Date.now;
  const skew = 25 * 60 * 60 * 1000;
  Date.now = function () {
    return realNow() + skew;
  };
  let lapsed = null;
  try {
    lapsed = await post(native, body('lapsename',
      { mail: 'lapse2@x.example' }));
  } finally {
    Date.now = realNow;
  }
  out.r22 = { first: capFirst, again: capAgain, ttls: decoyTtls,
              held: lapseHeld.status, lapsed: lapsed && lapsed.status,
              created: !!entry('lapsename') };

  // R2-5: the retention job, when whether the account is disabled cannot
  // be read.
  ldap.createUser('unreadable', { invent: false, attributes: { sn: 'U',
    cn: 'U' } });
  inst.requestDeletion(fakeCtx([]), {}, { username: 'unreadable',
                                          sessionId: 's' },
                       { confirm: true });
  set('selfService.deletionRetentionDays', 0);
  const realDisabled2 = credentials.accountDisabled;
  credentials.accountDisabled = function (who) {
    if (String(who).toLowerCase() === 'unreadable') {
      throw new Error('the directory is down');
    }
    return realDisabled2.apply(this, arguments);
  };
  await job.deletionAsync();
  credentials.accountDisabled = realDisabled2;
  out.r25 = { kept: !!entry('unreadable') };

  // R4-1: with verification required, the held-address answer does the
  // link's hashing as a new registration does.
  set('selfService.emailVerificationRequired', true);
  set('selfService.registrationExpiration', 0);
  stsMail.available = function () {
    return true;
  };
  stsMail.send = function () {
    return { ok: true, refused: [] };
  };
  const realSecret = stsCrypto.hashSecret;
  let secrets = 0;
  stsCrypto.hashSecret = function () {
    secrets += 1;
    return realSecret.apply(this, arguments);
  };
  secrets = 0;
  const linkFresh = await post(native, body('linkfresh',
    { mail: 'linkfresh@x.example' }));
  const freshSecrets = secrets;
  ldap.createUser('linkholder', { invent: false, attributes: { sn: 'L',
    cn: 'L', mail: 'linkheld@x.example' } });
  secrets = 0;
  const linkHeld = await post(native, body('linkheld',
    { mail: 'linkheld@x.example' }));
  const heldSecrets = secrets;
  stsCrypto.hashSecret = realSecret;
  stsMail.send = realSend;
  stsMail.available = realAvailable;
  set('selfService.emailVerificationRequired', false);
  out.r41 = { statuses: [linkFresh.status, linkHeld.status],
              fresh: freshSecrets, held: heldSecrets };

  // R4-2: the quota on registrations nobody has activated.
  set('selfService.defaultAccountStatus', 'inactive');
  const before = ldap.unactivatedRegistrationCount(1000);
  set('selfService.maxPendingRegistrations', before + 1);
  const q1 = await post(native, body('quota1', {}));
  const q2 = await post(native, body('quota2',
    { mail: 'quota2@x.example' }));
  const q3 = await post(native, body('quota3',
    { mail: 'mailone@x.example' }));
  const adminMade = ldap.createUser('quotaadmin', { invent: false,
    attributes: { sn: 'Q', cn: 'Q' } });
  const qApprove = fakeRes();
  await api.approve(qApprove, { username: 'quota1' });
  const q4 = await post(native, body('quota4', {}));
  set('selfService.maxPendingRegistrations', 0);
  const q5 = await post(native, body('quota5', {}));
  set('selfService.maxPendingRegistrations', 200);
  set('selfService.defaultAccountStatus', 'active');
  out.r42 = { before: before, first: q1.status,
              full: [q2.status + ' ' + q2.text, q3.status + ' ' + q3.text],
              heldCreated: !!entry('quota3'), admin: !!adminMade &&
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
  stsMail.send = realSend;
  stsMail.available = realAvailable;
  set('selfService.emailVerificationRequired', false);
  out.r26 = { answers: rAnswers, mailed: resent, bad: rBad.status };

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
  t.check(got.b2.status === 201 && say(got.b2.mail) ===
          say(['mailone@x.example']), 'B2. a registration naming a free ' +
          'address creates the person with it', say(got.b2));
  t.check(got.b3.count === 10 && got.b3.unmarked.length === 0,
          'B3. all ten self-service operations ask for a recent sign-in',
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
  t.check(got.b4.upperHeld === 201 && !got.b4.upperHeldCreated,
          'B4. MAIL naming a held address is found held: nobody created',
          say(got.b4));
  t.check(got.b5.holders === 1 && got.b5.mailStatuses.every(function (s) {
    return s === 201;
  }), 'B5. six registrations of one address at once: one holder, six ' +
          'identical answers', say(got.b5));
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
  const fresh = String(got.b9.fresh).replace(/^\d+ /, '');
  const held = String(got.b9.held).replace(/^\d+ /, '');
  t.check(String(got.b9.fresh).slice(0, 3) === '201' &&
          String(got.b9.held).slice(0, 3) === '201' && fresh === held,
          'B9. an address already held gets the answer a new one gets',
          say(got.b9));
  t.check(!got.b9.created && say(got.b9.told) ===
          say(['registration-attempted:mailone']),
          'B9. nobody is created for a held address, and its holder is ' +
          'sent the notice', say(got.b9));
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
  t.check(say(got.d2.held) === say([201, 409]) &&
          say(got.d2.fresh) === say([201, 409]) && !got.d2.heldCreated,
          'D2. a name a held-address answer was given answers 409 when ' +
          'used again, as after a real create', say(got.d2));
  t.check(got.d3.fresh >= 1 && got.d3.held === got.d3.fresh,
          'D3. the held-address answer does the hash a create does',
          say(got.d3));
  t.check(got.d4.queued[0] === got.d4.queued[1] &&
          /^201 /.test(got.d4.queued[0]),
          'D4. a link that could not be queued answers a held address and ' +
          'a new one alike', say(got.d4));
  t.check(got.d4.down[0] === got.d4.down[1] && /^409 /.test(got.d4.down[0]),
          'D4. a relay that cannot mail refuses a held address and a new ' +
          'one alike', say(got.d4));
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
  t.check(say(got.r22.first) === say([201, 201, 201, 201]) &&
          say(got.r22.again) === say([409, 409, 409, 201]),
          'R2-2. one held address reserves at most three names; past the ' +
          'cap the answer is still 201 and nothing is reserved', say(got.r22));
  t.check(got.r22.ttls.length > 0 && got.r22.ttls.every(function (ms) {
    return ms > 0 && ms <= 86400000;
  }), 'R2-2. a decoy reservation is held a day at most', say(got.r22.ttls));
  t.check(say(got.r41.statuses) === say([201, 201]) && got.r41.fresh >= 1 &&
          got.r41.held === got.r41.fresh, 'R4-1. with verification ' +
          'required, a held address costs the token hashes a new one does',
          say(got.r41));
  t.check(got.r42.first === 201 && /^409 /.test(got.r42.full[0]) &&
          got.r42.full[0] === got.r42.full[1] && !got.r42.heldCreated,
          'R4-2. past selfService.maxPendingRegistrations every registration ' +
          'that would add an unactivated account is refused alike, the ' +
          'address held or not', say(got.r42));
  t.check(got.r42.admin === true, 'R4-2. an administrator\'s create is ' +
          'not refused by the quota', say(got.r42));
  t.check(got.r42.approved === 200 && got.r42.afterApprove === 201 &&
          got.r42.unlimited === 201, 'R4-2. activating one frees a place, ' +
          'and 0 is no limit', say(got.r42));
  t.check(got.r22.held === 409 && got.r22.lapsed === 201 && got.r22.created,
          'R2-2. after the hold lapses the name registers', say(got.r22));
  t.check(got.r25.kept === true, 'R2-5. the retention job keeps an account ' +
          'when the disabled read throws (stubbed, as for D9)', say(got.r25));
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
  t.check(got.d9claim.holders === 1 && got.d9claim.statuses.every(
    function (s) {
      return s === 201;
    }), 'D9. the address claim alone keeps six concurrent registrations ' +
          'to one holder', say(got.d9claim));
  t.check(got.d9cas.status === 409 && got.d9cas.final === 'rejected',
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
          'the credential read throws (it is stubbed to throw: ' +
          'Credentials.accountDisabled() itself answers false on a ' +
          'directory failure, a separate ticket)', say(got.d9closed));
  t.check(say(got.d9profile.said) === say(['409 STS-SREG-0015']) &&
          got.d9profile.phone === '+1 555 0100',
          'D9. a profile write waits for the person\'s registration lock',
          say(got.d9profile));
  t.check(got.s5.length === 2 && got.s5.every(function (family) {
    return /^\/registration\/(approve|reject)$/.test(family);
  }), 'S5. approve and reject ask for a recent administrator sign-in',
          say(got.s5));
  log.debug("Leaving run().");
}

module.exports = {
  name: 'registration_review',
  describe: 'every finding of the self-registration security review, ' +
    'each driven the way the reviewer drove it (#1395, PR #2754)',
  run: run
};
