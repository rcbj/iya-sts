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
//      `selfService`.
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
        setRegistrationFacts: function () {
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
      return {};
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
  return { deps: deps, reads: reads, audits: audits };
}

module.exports = {
  name: 'self_service_portal',
  describe: 'the hosted self-service page (#1395): its view, the export ' +
            'download, the renderer and the typed form fields',
  run: async function (t) {
    log.debug('Entering run().');
    const portal = require('../portal/portal_registration');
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
    t.check(wSaid[0].body.marketing.offered === false &&
            portal.PortalRegistration.marketingAccepted([]) === false &&
            portal.PortalRegistration.marketingAccepted([
              'a marketing-withdrawn x', 'b marketing 1']) === true,
            '2. no withdrawal is offered once the latest line withdrew',
            JSON.stringify(wSaid[0].body.marketing));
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
    log.debug('Leaving run().');
  }
};
