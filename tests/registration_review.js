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
    set: function () {
      return this;
    },
    append: function () {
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
