// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: self_service_portal.js
//
// ===========================================================================
// THE HOSTED SELF-SERVICE PAGE (#1395 phase 3): `/portal/self-service` over
// `GET /account-api/self-service`, and the download of the export.
//
// In process, against `portal_registration.ts` built over stub
// dependencies (the switches and every store are the test's) and against
// the page's renderer and the runtime's pure `typedFields()`:
//
//   1. with the master switch off the view is a 200 that offers nothing,
//      and reads nothing a section would have read;
//   2. with every switch on, each section carries what it draws: the
//      profile's names and values, the mechanisms, the links and the
//      providers, the sessions (the current one marked), deletion, export,
//      and a marketing withdrawal only while the latest marketing line is
//      an acceptance;
//   3. a section that is on but cannot be read says so, and the rest of the
//      page is still drawn;
//   4. the download carries the export's record as a JSON file, with no
//      secret attribute, records the export's audit row, and is refused
//      403 STS-SREG-0001 with the master switch off;
//   5. a deletion request answers `signedOut`, so the page signs out;
//   6. the page draws one card per offered section, every form posting to
//      the `/portal/self-service/<act>` the operation mirrors, a profile
//      attribute as its own form, values escaped;
//   7. the runtime types the page's fields: `data-lines`, `data-boolean`
//      and `data-object` reach the operation as it takes them;
//   8. the page is in the bundle and the column, and its offer key is
//      `selfService`;
//   9. marketing both ways (rcbj, 2026-12-19): the opt-in appends a
//      versioned line, a change to what is already the choice appends
//      nothing, two at once append one line, the withdrawal its twin, the
//      opt-in refused while `selfService.marketingConsent` is off;
//  10. a marketing change whose person's lock is held is 409
//      STS-SREG-0047 and writes nothing;
//  11. every answer is the translator's: no fixed English sentence is
//      left in a refusal or a message, and each `say` key is in every
//      base catalog — the editor library's refusals too (rcbj,
//      2026-12-19): the rule it names is the sentence's key, its English
//      stays on the audit row, and every format it checks has one.
// ===========================================================================

delete process.env.CONFIG_FILE;

const HttpStatus = require('../common/http_status');
const log = require('bunyan').createLogger({ name: 'self_service_portal',
  level: process.env.LOG_LEVEL || 'info' });

const T = {
  html: function (key) {
    return key;
  },
  text: function (key) {
    return key;
  },
  has: function () {
    return true;
  },
  date: String,
  locale: 'en', lang: 'en', dir: 'ltr'
};

const ALL_ON = {
  enabled: true, nativeRegistration: false, socialRegistration: false,
  identityLinking: true, profileManagement: true,
  authenticationManagement: true, emailVerificationRequired: false,
  administratorApprovalRequired: false, termsAcceptanceRequired: false,
  privacyConsentRequired: false, marketingConsent: true,
  botProtection: false, accountDeletion: true, sessionManagement: true,
  risk: false
};

/**
 * A context that keeps every answer.
 *
 * @param said - where each answer goes
 * @returns the context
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
    translatorFor: function () {
      return T;
    }
  };
  log.debug("Leaving fakeCtx().");
  return ctx;
}

/**
 * The stub dependencies: one person, `erin`, and counters for what was
 * read.
 *
 * @param state - the switches, the consent lines and what fails
 * @returns `{ deps, reads, audits }`
 */
function stubs(state) {
  log.debug("Entering stubs().");
  const RegistrationPolicy = require('../common/registration_policy');
  const errorCodes = require('../common/error_codes');
  const reads = { directory: 0, mechanisms: 0, links: 0, sessions: 0 };
  const audits = [];
  const attributes = {
    uid: ['erin'], sn: ['Example'], givenname: ['Erin'],
    telephonenumber: ['+1 555 0100', '+1 555 0101'],
    userpassword: ['{SSHA}secret'], mail: ['erin@x.example'],
    stsregistrationconsent: state.consent || [],
    federationlink: []
  };
  const deps = {
    log: log,
    errorCodes: errorCodes,
    audit: { audit: function (row) {
      audits.push(row);
    } },
    policy: {
      switches: function () {
        return state.switches;
      },
      allowed: RegistrationPolicy.allowed,
      selfEditableNames: function () {
        return ['givenname', 'sn', 'telephonenumber'];
      },
      canonicalName: RegistrationPolicy.canonicalName,
      integer: function () {
        return 5;
      }
    },
    now: function () {
      return Date.UTC(2026, 11, 19, 12, 0, 0);
    },
    directory: function () {
      return {
        existingUserEntry: function () {
          reads.directory += 1;
          return { attributes: attributes, origin: 'self-registration' };
        },
        locateEntry: function () {
          reads.directory += 1;
          return { stored: { attributes: attributes } };
        },
        securityRosterClosingRefusal: function () {
          return state.roster ? state.roster() : null;
        },
        setRegistrationFacts: function (who, facts) {
          // The directory's append, so a later read sees the line.
          (facts && facts.consent || []).forEach(function (line) {
            attributes.stsregistrationconsent =
              attributes.stsregistrationconsent.concat([String(line)]);
          });
          return { ok: true };
        }
      };
    },
    credentials: function () {
      return {
        mechanismsFor: function () {
          reads.mechanisms += 1;
          if (state.mechanismsFail) {
            throw new Error('the store is down');
          }
          return { password: true, primaryKeys: 1, totp: true,
                   keys: [{ credentialId: 'k1', name: 'Laptop <key>' }] };
        }
      };
    },
    editor: function () {
      return state.editor || {};
    },
    federation: function () {
      return {};
    },
    federationSp: function () {
      return {};
    },
    connected: function () {
      return {
        linksOf: function () {
          reads.links += 1;
          return [{ relationship: 'google', value: 'google|sub-1' }];
        },
        view: function () {
          return { providers: [{ id: 'google', name: 'Google' },
                               { id: 'github', name: 'GitHub' }] };
        }
      };
    },
    accountState: function () {
      return { setDisabled: function () {
        reads.locks = (reads.locks || 0) + 1;
        return { ok: true };
      } };
    },
    authn: function () {
      return { sessionsOf: function () {
        reads.sessions += 1;
        return [{ id: 's1', startedAt: 1000, lastSeenAt: 2000 },
                { id: 's2', startedAt: 3000, lastSeenAt: 4000 }];
      } };
    },
    links: function () {
      return { parse: function (value) {
        const parts = String(value).split('|');
        return { relationship: parts[0], subject: parts[1] };
      } };
    }
  };
  log.debug("Leaving stubs().");
  return { deps: deps, reads: reads, audits: audits,
           attributes: attributes };
}

module.exports = {
  name: 'self_service_portal',
  describe: 'the hosted self-service page (#1395): its view, the export ' +
            'download, the renderer and the typed form fields',
  run: async function (t) {
    log.debug('Entering run().');
    const portal = require('../portal/portal_registration');
    const DirectorySecrets = require('../ldap/directory_secrets');
    const Page = require('../portal/web_self_service');
    const PortalPages = require('../portal/web_portal_pages');
    const PortalRuntime = require('../portal/web_portal_runtime');
    const PortalShell = require('../portal/web_portal_shell');
    const caller = { username: 'erin', sessionId: 's2' };

    t.log.info('=== 1. the master switch off ===');
    const off = stubs({ switches: Object.assign({}, ALL_ON,
                                                { enabled: false }) });
    const offSaid = [];
    new portal.PortalRegistration(off.deps)
      .selfServiceView(fakeCtx(offSaid), {}, caller);
    const offView = offSaid[0] && offSaid[0].body;
    t.check(offSaid.length === 1 && offSaid[0].status === HttpStatus.OK &&
            offView.ok === true && offView.enabled === false &&
            offView.profile.offered === false &&
            offView.mechanisms.offered === false &&
            offView.links.offered === false &&
            offView.sessions.offered === false &&
            offView.deletion.offered === false &&
            offView.exportOffered === false &&
            offView.marketing.offered === false,
            '1. off is a 200 that offers nothing', JSON.stringify(offSaid));
    t.check(off.reads.directory === 0 && off.reads.mechanisms === 0 &&
            off.reads.links === 0 && off.reads.sessions === 0,
            '1. and reads nothing a section would have read',
            JSON.stringify(off.reads));

    t.log.info('=== 2. every switch on ===');
    const on = stubs({ switches: ALL_ON,
      consent: ['20261201000000Z terms 1', '20261201000000Z marketing 1'] });
    const onSaid = [];
    new portal.PortalRegistration(on.deps)
      .selfServiceView(fakeCtx(onSaid), {}, caller);
    const v = onSaid[0] && onSaid[0].body;
    t.check(!!v && v.enabled === true && v.profile.offered === true &&
            v.profile.names.join(',') === 'givenName,sn,telephoneNumber' &&
            v.profile.values.givenName[0] === 'Erin' &&
            v.profile.values.telephoneNumber.length === 2,
            '2. the profile: the names a person may change, canonically ' +
            'spelled, with every value', JSON.stringify(v && v.profile));
    t.check(v.mechanisms.offered && v.mechanisms.readable &&
            v.mechanisms.password === true && v.mechanisms.totp === true &&
            v.mechanisms.keys.length === 1 &&
            v.mechanisms.keys[0].id === 'k1',
            '2. the mechanisms', JSON.stringify(v.mechanisms));
    t.check(v.links.offered && v.links.unlink === true &&
            v.links.linked.length === 1 &&
            v.links.linked[0].subject === 'sub-1' &&
            v.links.providers.length === 2,
            '2. the links and the providers that can be connected',
            JSON.stringify(v.links));
    t.check(v.sessions.offered && v.sessions.rows.length === 2 &&
            v.sessions.rows[1].current === true &&
            v.sessions.rows[0].current === false,
            '2. the sessions, the current one marked',
            JSON.stringify(v.sessions));
    t.check(v.deletion.offered === true && v.exportOffered === true &&
            v.marketing.offered === true && v.marketing.accepted === true,
            '2. deletion, export and a marketing withdrawal',
            JSON.stringify([v.deletion, v.exportOffered, v.marketing]));
    const withdrawn = stubs({ switches: ALL_ON, consent: [
      '20261201000000Z marketing 1',
      '20261202000000Z marketing-withdrawn withdrawn'] });
    const wSaid = [];
    new portal.PortalRegistration(withdrawn.deps)
      .selfServiceView(fakeCtx(wSaid), {}, caller);
    t.check(wSaid[0].body.marketing.accepted === false &&
            wSaid[0].body.marketing.canAccept === true &&
            portal.PortalRegistration.marketingAccepted([]) === false &&
            portal.PortalRegistration.marketingAccepted([
              'a marketing-withdrawn x', 'b marketing 1']) === true &&
            portal.PortalRegistration.marketingAccepted([
              'a marketing 2026-01']) === true &&
            portal.PortalRegistration.marketingAccepted([
              'a marketing 0']) === false,
            '2. no withdrawal once the latest line withdrew: the opt-in ' +
            'instead; any version but 0 is a yes',
            JSON.stringify(wSaid[0].body.marketing));
    const noOffer = stubs({ switches: Object.assign({}, ALL_ON,
      { marketingConsent: false }) });
    const nSaid = [];
    new portal.PortalRegistration(noOffer.deps)
      .selfServiceView(fakeCtx(nSaid), {}, caller);
    t.check(nSaid[0].body.marketing.offered === false &&
            nSaid[0].body.marketing.canAccept === false,
            '2. no opt-in while the realm does not offer marketing consent',
            JSON.stringify(nSaid[0].body.marketing));
    const unlinkOff = stubs({ switches: Object.assign({}, ALL_ON,
      { authenticationManagement: false }) });
    const uSaid = [];
    new portal.PortalRegistration(unlinkOff.deps)
      .selfServiceView(fakeCtx(uSaid), {}, caller);
    t.check(uSaid[0].body.links.offered === true &&
            uSaid[0].body.links.unlink === false &&
            uSaid[0].body.mechanisms.offered === false &&
            unlinkOff.reads.mechanisms === 0,
            '2. a section whose switch is off is not read, and unlinking ' +
            'needs authentication management too',
            JSON.stringify(uSaid[0].body));

    t.log.info('=== 3. a section that cannot be read ===');
    const broken = stubs({ switches: ALL_ON, mechanismsFail: true });
    const bSaid = [];
    new portal.PortalRegistration(broken.deps)
      .selfServiceView(fakeCtx(bSaid), {}, caller);
    t.check(bSaid[0].status === HttpStatus.OK &&
            bSaid[0].body.mechanisms.offered === true &&
            bSaid[0].body.mechanisms.readable === false &&
            bSaid[0].body.sessions.readable === true,
            '3. the mechanisms say they could not be read, the rest is ' +
            'drawn', JSON.stringify(bSaid[0].body.mechanisms));

    t.log.info('=== 4. the download ===');
    const dl = stubs({ switches: ALL_ON, consent: ['x marketing 1'] });
    const dSaid = [];
    new portal.PortalRegistration(dl.deps)
      .exportDownload(fakeCtx(dSaid), {}, caller);
    const file = dSaid[0] && dSaid[0].body && dSaid[0].body.files &&
      dSaid[0].body.files[0];
    let record = null;
    try {
      record = JSON.parse(Buffer.from(file.base64, 'base64')
        .toString('utf8'));
    } catch (e) {
      log.debug('Caught in run(): ' + ((e && e.message) || e));
      record = null;
    }
    t.check(dSaid[0].status === HttpStatus.OK && file &&
            file.name === 'account-export.json' &&
            file.mime === 'application/json' && record &&
            record.username === 'erin' &&
            record.attributes.givenname[0] === 'Erin' &&
            !Object.prototype.hasOwnProperty.call(record.attributes,
                                                  'userpassword') &&
            record.provenance.origin === 'self-registration',
            '4. the record as a JSON file, without the password',
            JSON.stringify(record));
    t.check(dl.audits.some(function (row) {
      return row.action === 'registration.export' &&
        row.outcome === 'success';
    }), '4. the export\'s audit row');
    // Every attribute the directory withholds, asked by the directory's own
    // list, so a credential added there is never carried here.
    const withheld = DirectorySecrets.SECRET_ATTRIBUTES;
    const carried = withheld.filter(function (name) {
      return !portal.PortalRegistration.secretName(name);
    });
    t.check(withheld.length > 0 && carried.length === 0,
            '4. no attribute the directory withholds is in the export',
            JSON.stringify(carried));
    const credentialRows = ['userPassword', 'stsTotpCredential',
      'stsHotpCredential', 'stsYubiOtpCredential', 'stsBackupCodes',
      'stsAppPassword', 'stsCibaUserCode', 'stsActivationToken'];
    const unlisted = credentialRows.filter(function (name) {
      return !DirectorySecrets.isSecret(name);
    });
    t.check(unlisted.length === 0,
            '4. the directory withholds each of a person\'s shared secrets ' +
            'and verifiers', JSON.stringify(unlisted));
    const dOff = stubs({ switches: Object.assign({}, ALL_ON,
                                                 { enabled: false }) });
    const dOffSaid = [];
    new portal.PortalRegistration(dOff.deps)
      .exportDownload(fakeCtx(dOffSaid), {}, caller);
    t.check(dOffSaid.length === 1 &&
            dOffSaid[0].status === HttpStatus.FORBIDDEN &&
            dOffSaid[0].code === 'STS-SREG-0001' &&
            dOff.reads.directory === 0,
            '4. refused with the master switch off',
            JSON.stringify(dOffSaid));

    t.log.info('=== 5. deletion signs out ===');
    const del = stubs({ switches: ALL_ON });
    const delSaid = [];
    new portal.PortalRegistration(del.deps)
      .requestDeletion(fakeCtx(delSaid), {}, caller, { confirm: true });
    t.check(delSaid[0] && delSaid[0].status === HttpStatus.OK &&
            delSaid[0].body.signedOut === true,
            '5. a deletion request answers signedOut',
            JSON.stringify(delSaid));

    // #3345: a roster that cannot be read, and one somebody else is changing.
    const rosters = [['cannot be read', 'STS-SREG-0015', function () {
      throw new Error('the directory is down');
    }], ['is being changed elsewhere', 'STS-ADMIN-1136', function () {
      return { ok: false, reason: 'security-roster-claim' };
    }]];
    for (const [what, code, roster] of rosters) {
      const kept = stubs({ switches: ALL_ON, roster: roster });
      const keptSaid = [];
      await new portal.PortalRegistration(kept.deps)
        .requestDeletion(fakeCtx(keptSaid), {}, caller, { confirm: true });
      t.check(keptSaid.length === 1 &&
              keptSaid[0].status === HttpStatus.CONFLICT &&
              keptSaid[0].code === code && !kept.reads.locks,
              '5. no account is closed while the Security Administrators\' ' +
              'roster ' + what, JSON.stringify(keptSaid));
    }

    t.log.info('=== 6. the page ===');
    t.check(Page.render({ enabled: false }, { t: T })
      .indexOf('portalSelfService.off') >= 0,
            '6. off draws the one sentence');
    const html = Page.render(v, { t: T });
    const actions = (html.match(/<form[^>]*action="([^"]+)"/g) || [])
      .map(function (f) {
        return /action="([^"]+)"/.exec(f)[1];
      });
    const expected = ['/portal/self-service/profile',
                      '/portal/self-service/mechanisms/remove',
                      '/portal/self-service/links/unlink',
                      '/portal/self-service/links/start',
                      '/portal/self-service/sessions/end',
                      '/portal/self-service/export',
                      '/portal/self-service/marketing/withdraw',
                      '/portal/self-service/deletion'];
    t.check(expected.every(function (a) {
      return actions.indexOf(a) >= 0;
    }) && actions.every(function (a) {
      return expected.indexOf(a) >= 0;
    }), '6. every act posts where its operation mirrors',
            JSON.stringify(actions));
    t.check(actions.filter(function (a) {
      return a === '/portal/self-service/profile';
    }).length === 3 &&
            html.indexOf('data-lines="attributes.telephoneNumber" ' +
                         'data-object="attributes"') >= 0 &&
            html.indexOf('+1 555 0100\n+1 555 0101</textarea>') >= 0,
            '6. one form per attribute, a value held twice on two lines');
    t.check(html.indexOf('data-boolean="confirm"') >= 0 &&
            html.indexOf('name="confirm" value="true" required') >= 0 &&
            html.indexOf('Laptop &lt;key&gt;') >= 0 &&
            html.indexOf('Laptop <key>') < 0 &&
            html.indexOf('name="back" value="/portal/self-service"') >= 0,
            '6. deletion asks for the box, values are escaped, a connect ' +
            'comes back here');

    t.log.info('=== 7. typed fields ===');
    const form = { getAttribute: function (name) {
      return { 'data-lines': 'attributes.telephoneNumber',
               'data-object': 'attributes',
               'data-boolean': 'confirm' }[name] || null;
    } };
    const fields = { 'attributes.telephoneNumber': ' +1 1 \r\n\n+1 2 ',
                     confirm: 'true' };
    PortalRuntime.typedFields(form, fields);
    const unchecked = {};
    PortalRuntime.typedFields({ getAttribute: function (name) {
      return name === 'data-boolean' ? 'confirm' : null;
    } }, unchecked);
    t.check(JSON.stringify(fields) === JSON.stringify({ confirm: true,
      attributes: { telephoneNumber: ['+1 1', '+1 2'] } }) &&
            unchecked.confirm === false,
            '7. lines, a box and an object reach the operation typed',
            JSON.stringify([fields, unchecked]));

    t.log.info('=== 8. the bundle and the column ===');
    const row = PortalPages.find('/portal/self-service');
    const nav = PortalPages.kit.navPages().map(function (item) {
      return item.path;
    });
    t.check(!!row && row.operation === '/account-api/self-service' &&
            nav.indexOf('/portal/self-service') >= 0 &&
            PortalShell.offerKeyOf('/portal/self-service') === 'selfService',
            '8. the page, its column entry and its offer key',
            JSON.stringify(row || null));

    t.log.info('=== 9. marketing both ways ===');
    const linesOf = function (k) {
      return k.attributes.stsregistrationconsent.filter(function (line) {
        return /^\S+ marketing(-withdrawn)? /.test(line);
      });
    };
    const mk = stubs({ switches: ALL_ON, consent: ['x terms 1'] });
    const mkSaid = [];
    const reg = new portal.PortalRegistration(mk.deps);
    await reg.acceptMarketing(fakeCtx(mkSaid), {}, caller,
                              { version: '2026-01' });
    await reg.acceptMarketing(fakeCtx(mkSaid), {}, caller, {});
    t.check(mkSaid.length === 2 && mkSaid[0].status === HttpStatus.OK &&
            mkSaid[1].status === HttpStatus.OK &&
            mkSaid[0].body.message ===
              'portalSelfService.say.marketingAccepted' &&
            linesOf(mk).join('|') ===
              '20261219120000Z marketing 2026-01',
            '9. the opt-in appends one versioned line, and asking again ' +
            'appends nothing', JSON.stringify([mkSaid, linesOf(mk)]));
    t.check(mk.audits.filter(function (row) {
      return row.action === 'registration.consent';
    }).length === 1, '9. one audit row, for the line written');
    const two = stubs({ switches: ALL_ON, consent: [] });
    const twoSaid = [];
    const twoReg = new portal.PortalRegistration(two.deps);
    await Promise.all([
      twoReg.acceptMarketing(fakeCtx(twoSaid), {}, caller, {}),
      twoReg.acceptMarketing(fakeCtx(twoSaid), {}, caller, {})]);
    t.check(linesOf(two).length === 1 && twoSaid.every(function (one) {
      return one.status === HttpStatus.OK || one.status === HttpStatus.CONFLICT;
    }), '9. two tabs agreeing at once write one line',
            JSON.stringify([twoSaid, linesOf(two)]));
    const wd = [];
    await reg.withdrawMarketing(fakeCtx(wd), {}, caller, {});
    await reg.withdrawMarketing(fakeCtx(wd), {}, caller, {});
    t.check(wd[0].status === HttpStatus.OK && wd[1].status === HttpStatus.OK &&
            wd[0].body.message ===
              'portalSelfService.say.marketingWithdrawn' &&
            linesOf(mk).join('|') === '20261219120000Z marketing ' +
              '2026-01|20261219120000Z marketing-withdrawn withdrawn',
            '9. the withdrawal is the twin: one line, and once only',
            JSON.stringify([wd, linesOf(mk)]));
    const offM = stubs({ switches: Object.assign({}, ALL_ON,
      { marketingConsent: false }), consent: ['x marketing 1'] });
    const offMSaid = [];
    const offReg = new portal.PortalRegistration(offM.deps);
    await offReg.acceptMarketing(fakeCtx(offMSaid), {}, caller, {});
    await offReg.withdrawMarketing(fakeCtx(offMSaid), {}, caller, {});
    t.check(offMSaid[0].status === HttpStatus.FORBIDDEN &&
            offMSaid[0].code === 'STS-SREG-0001' &&
            offMSaid[0].message === 'portalSelfService.say.unavailable' &&
            offMSaid[1].status === HttpStatus.OK,
            '9. the opt-in is refused while the realm does not offer ' +
            'marketing consent, and the withdrawal still answers',
            JSON.stringify(offMSaid));
    const page = Page.render(wSaid[0].body, { t: T });
    t.check(page.indexOf('action="/portal/self-service/marketing/accept"')
              >= 0 &&
            page.indexOf('/portal/self-service/marketing/withdraw') < 0,
            '9. the page draws the opt-in where the withdrawal is not');

    t.log.info('=== 10. the lock ===');
    const RegistrationLock = require('../common/registration_lock');
    const busy = stubs({ switches: ALL_ON, consent: [] });
    const held = await RegistrationLock.acquire('erin');
    const bSaid2 = [];
    try {
      await new portal.PortalRegistration(busy.deps)
        .acceptMarketing(fakeCtx(bSaid2), {}, caller, {});
    } finally {
      await RegistrationLock.release(held);
    }
    t.check(held.ok === true && bSaid2.length === 1 &&
            bSaid2[0].status === HttpStatus.CONFLICT &&
            bSaid2[0].code === 'STS-SREG-0047' &&
            linesOf(busy).length === 0,
            '10. a held lock is 409 STS-SREG-0047, and nothing is written',
            JSON.stringify([held.ok, bSaid2, linesOf(busy)]));

    t.log.info('=== 11. in the person\'s language ===');
    const fs = require('fs');
    const path = require('path');
    const source = fs.readFileSync(path.join(__dirname, '..', 'portal',
      'portal_registration.ts'), 'utf8');
    const fixed =
      /(ctx\.refuse\([^;]*?|message: )'[A-Z][^']*\.'/g;
    const english = source.match(fixed) || [];
    const keys = (source.match(/say\(ctx, caller,\s*'([A-Za-z]+)'/g) || [])
      .map(function (one) {
        return /'([A-Za-z]+)'/.exec(one)[1];
      });
    const dir = path.join(__dirname, '..', 'common', 'locales',
                          'portalSelfService');
    const missing = [];
    fs.readdirSync(dir).forEach(function (file) {
      const catalog = JSON.parse(fs.readFileSync(path.join(dir, file),
                                                 'utf8'));
      keys.concat(['marketingAccepted', 'marketingWithdrawn'])
        .forEach(function (key) {
          if (!catalog['say.' + key]) {
            missing.push(file + ':' + key);
          }
        });
    });
    const reasons = portal.PortalRegistration.EDITOR_REASONS;
    const editorSource = fs.readFileSync(path.join(__dirname, '..', 'ldap',
      'person_editor.ts'), 'utf8');
    const hints = /const FORMAT_HINTS[^{]*\{([^}]*)\}/.exec(editorSource);
    const formats = ((hints && hints[1]) || '').match(/^\s*([a-z]+):/gm) ||
      [];
    t.check(formats.length >= 8 && formats.every(function (one) {
      return reasons.indexOf('format.' + one.trim().replace(':', '')) >= 0;
    }), '11. every format the editor checks has its sentence',
            JSON.stringify(formats));
    fs.readdirSync(dir).forEach(function (file) {
      const catalog = JSON.parse(fs.readFileSync(path.join(dir, file),
                                                 'utf8'));
      reasons.forEach(function (key) {
        if (!catalog['say.editor.' + key]) {
          missing.push(file + ':editor.' + key);
        }
      });
    });
    const refusing = function (reason) {
      return stubs({ switches: ALL_ON, editor: {
        checkCreateValues: function () {
          return { error: 'The value for sn is not English here.',
                   reason: reason };
        } } });
    };
    const named = refusing({ key: 'format.date', params: { name: 'sn' } });
    const namedSaid = [];
    await new portal.PortalRegistration(named.deps).updateProfile(
      fakeCtx(namedSaid), {}, {}, caller, { attributes: { sn: ['x'] } });
    const odd = refusing({ key: 'notARule', params: {} });
    const oddSaid = [];
    await new portal.PortalRegistration(odd.deps).updateProfile(
      fakeCtx(oddSaid), {}, {}, caller, { attributes: { sn: ['x'] } });
    t.check(namedSaid[0] && namedSaid[0].status === HttpStatus.BAD_REQUEST &&
            namedSaid[0].message ===
              'portalSelfService.say.editor.format.date' &&
            named.audits.some(function (row) {
              return JSON.stringify(row).indexOf('not English here') >= 0;
            }) &&
            oddSaid[0] && oddSaid[0].message === 'portalSelfService.say.field',
            '11. the editor\'s refusal is said by its rule, its English kept ' +
            'for the audit row; a rule with no sentence is say.field',
            JSON.stringify([namedSaid, oddSaid]));
    t.check(english.length === 0 && keys.length >= 20 &&
            missing.length === 0,
            '11. no fixed English sentence is answered, and every say key ' +
            'is in every catalog', JSON.stringify([english, missing]));
    log.debug('Leaving run().');
  }
};
