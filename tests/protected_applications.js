// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: protected_applications.js
//
// ===========================================================================
// A REALM'S OWN APPLICATIONS CANNOT BE REMOVED (#1393).
//
// Forgetting sts-admin-console takes the console offline until a restart
// could reseed it. Every identifier internalApplications() names is the
// same kind of entry. The doors that remove an application refuse one:
//
//   A. deleteApplication, including undo. An unknown identifier is still
//      STS-REG-0021, asked first. The refusal does not read
//      applications.seedInternal.
//   B. The console's forget action, which keeps the owner's code.
//   C. An LDAP delete, an LDAP rename, and an LDAP delete or replace of
//      appIdentifier. A description replace is still a configuration
//      change. An entry whose identifier attribute is already gone is
//      still recognised by the DN the registry files it under. The
//      applications container is not an application.
//   D. A registry edit of the description, restored afterwards.
//   E. An ordinary application can still be deleted. absentForReseed
//      refuses an identifier that is not one of these.
//   F. sts-debugger-api is not one of these: a seeded copy is still
//      retired, and an operator's row under that name can still be
//      deleted.
//   G. Withdrawing the dynamic registration leaves the entry. It is
//      exercised on the debugger's client and the entry is reseeded,
//      because the withdrawal drops the secret and the seed does not
//      overwrite an entry that is still there.
//   H. Inbound SCIM declares User and Group, not an application.
//
// The console's own entry is never removed here: the directory slot's
// delete also drops the roles, certificates and bindings the entry held,
// and a reseed does not put those back.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const path = require('path');
const nodeCrypto = require('crypto');

const realms = require('../common/realms');
const applications = require('../common/applications');
const adminActions = require('../admin-core/admin_actions');
const audit = require('../common/audit');
const config = require('../common/config');
const errorCodes = require('../common/error_codes');
const ldap = require('../ldap/ldap_server');

const log = require('bunyan').createLogger({ name: 'protected_applications',
  level: process.env.LOG_LEVEL || 'info' });

const CONSOLE = 'sts-admin-console';
const DEBUGGER_UI = 'sts-debugger-ui';
const RETIRED_API = 'sts-debugger-api';
const RUN = nodeCrypto.randomBytes(3).toString('hex');

function inDefault(fn) {
  log.debug("Entering inDefault().");
  const answer = realms.run(realms.get(realms.DEFAULT_ID), fn);
  log.debug("Leaving inDefault().");
  return answer;
}

function rowsSince(since) {
  log.debug("Entering rowsSince().");
  const rows = audit.list().filter(function (row) {
    return row.errorCode === 'STS-REG-0380' && Number(row.at) >= since;
  });
  log.debug("Leaving rowsSince(). " + rows.length);
  return rows;
}

function ldapModify(dn, operation, type, values) {
  log.debug("Entering ldapModify(). " + operation + " " + type);
  const answer = ldap.performOperation('modify', {
    dn: dn, boundDn: '', channel: 'ldaps',
    changes: [{ operation: operation, modification: {
      type: type, values: values } }]
  });
  log.debug("Leaving ldapModify().");
  return answer;
}

async function run(t) {
  log.debug("Entering run().");
  inDefault(function () {
    const sentence = applications.protectedApplicationSentence(CONSOLE);
    const consoleDn = applications.get(CONSOLE).dn;

    // --- A. The registry -------------------------------------------------
    const sinceForget = Date.now();
    const forgotten = applications.deleteApplication(CONSOLE,
                                                     { actor: 'test' });
    t.check(forgotten && forgotten.ok === false &&
            errorCodes.codeOf(forgotten) === 'STS-REG-0380' &&
            forgotten.errors && forgotten.errors[0] === sentence &&
            !!applications.get(CONSOLE) &&
            rowsSince(sinceForget).length >= 1,
            'A. deleteApplication refuses a seeded application and the ' +
            'entry stays',
            JSON.stringify(forgotten && forgotten.errors));
    const undone = applications.deleteApplication(CONSOLE, {
      actor: 'test', undo: true, undoes: 'create' });
    t.check(undone && undone.ok === false &&
            errorCodes.codeOf(undone) === 'STS-REG-0380' &&
            !!applications.get(CONSOLE),
            'A. undo does not bypass the refusal');
    const unknown = applications.deleteApplication('pa-no-such-' + RUN);
    t.check(unknown && unknown.ok === false &&
            errorCodes.codeOf(unknown) === 'STS-REG-0021',
            'A. an identifier that is not here is still STS-REG-0021',
            JSON.stringify(unknown && unknown.errors));
    const appsSource = fs.readFileSync(path.join(__dirname, '..', 'common',
                                                 'applications.js'), 'utf8');
    const fnAt = appsSource.indexOf('function deleteApplication(');
    const fnEnd = appsSource.indexOf('\nfunction ', fnAt + 1);
    const fn = appsSource.slice(fnAt, fnEnd);
    t.check(fn.indexOf('isInternalIdentifier(identifier)') >= 0 &&
            fn.indexOf('applications.seedInternal') < 0 &&
            fn.indexOf("'STS-REG-0380'") >= 0,
            'A. the refusal is the seeded-identifier list, not the ' +
            'seeding setting');
    const override = config.setOverride('applications.seedInternal', false);
    try {
      if (override && override.ok !== false &&
          config.value('applications.seedInternal') === false) {
        const whileOff = applications.deleteApplication(CONSOLE,
                                                        { actor: 'test' });
        t.check(whileOff && whileOff.ok === false &&
                errorCodes.codeOf(whileOff) === 'STS-REG-0380' &&
                !!applications.get(CONSOLE),
                'A. applications.seedInternal off does not make the name ' +
                'deletable');
      } else {
        t.check(true,
                'A. applications.seedInternal is restart-only, so the ' +
                'running value stays, and the refusal does not read it',
                JSON.stringify(override && override.errors));
      }
    } finally {
      config.clearOverride('applications.seedInternal');
    }

    // --- B. The console's forget -----------------------------------------
    const acted = adminActions.applicationsAction({
      action: 'forget', application: CONSOLE
    }, undefined, { actor: 'test' });
    t.check(acted && acted.ok === false &&
            errorCodes.codeOf(acted) === 'STS-REG-0380' &&
            acted.errors && acted.errors[0] === sentence &&
            !!applications.get(CONSOLE),
            'B. the console forget keeps STS-REG-0380',
            JSON.stringify(acted && acted.errors));

    // --- C. LDAP ---------------------------------------------------------
    const sinceDelete = Date.now();
    const deleted = ldap.performOperation('del', {
      dn: consoleDn, boundDn: '', channel: 'ldaps', remoteAddress: '' });
    t.check(deleted && deleted.ok === false &&
            deleted.errorName === 'UnwillingToPerformError' &&
            String(deleted.error).indexOf('cannot be removed') >= 0 &&
            rowsSince(sinceDelete).length >= 1 &&
            applications.get(CONSOLE).dn === consoleDn,
            'C. an LDAP delete is refused and the entry stays',
            JSON.stringify({ ok: deleted && deleted.ok,
                             errorName: deleted && deleted.errorName,
                             error: deleted && deleted.error }));
    // Bound as an administrator: an application's cn is a protected field
    // (#2971), so an anonymous rename is refused for that first, and this
    // asks for the protected application's own refusal, which an
    // administrator meets too.
    ldap.createUser('pa-operator', { invent: false,
      attributes: { cn: 'Op', givenName: 'Op', sn: 'Op',
                    mail: 'pa-operator@example.test' } });
    require('../admin-ui/admin_rbac').grant('pa-operator', 'write',
      { via: 'test', actor: 'test' });
    const sinceRename = Date.now();
    const renamed = ldap.performOperation('modifyDN', {
      dn: consoleDn, boundDn: ldap.objectFor('pa-operator').entry.dn,
      channel: 'ldaps',
      newRdn: 'cn=not-the-console', newSuperior: '', deleteOldRdn: true });
    t.check(renamed && renamed.ok === false &&
            renamed.errorName === 'UnwillingToPerformError' &&
            rowsSince(sinceRename).length >= 1 &&
            applications.get(CONSOLE).dn === consoleDn,
            'C. an LDAP rename is refused and the DN stays',
            JSON.stringify({ ok: renamed && renamed.ok,
                             errorName: renamed && renamed.errorName }));
    const sinceStrip = Date.now();
    const stripped = ldapModify(consoleDn, 'delete', 'appIdentifier', []);
    t.check(stripped && stripped.ok === false &&
            stripped.errorName === 'UnwillingToPerformError' &&
            rowsSince(sinceStrip).length >= 1 &&
            !!applications.get(CONSOLE),
            'C. deleting appIdentifier is refused',
            JSON.stringify({ ok: stripped && stripped.ok,
                             error: stripped && stripped.error }));
    const replaced = ldapModify(consoleDn, 'replace', 'appIdentifier',
                                [CONSOLE]);
    t.check(replaced && replaced.ok === false &&
            replaced.errorName === 'UnwillingToPerformError' &&
            !!applications.get(CONSOLE),
            'C. replacing appIdentifier, even with the same value, is ' +
            'refused',
            JSON.stringify({ ok: replaced && replaced.ok }));
    const original = applications.get(CONSOLE).description;
    const overLdap = ldapModify(consoleDn, 'replace', 'description',
                                ['edited over LDAP']);
    t.check(overLdap && overLdap.ok === true &&
            String(applications.get(CONSOLE).description)
              .indexOf('edited over LDAP') >= 0,
            'C. a description replace is still allowed',
            JSON.stringify({ ok: overLdap && overLdap.ok,
                             error: overLdap && overLdap.error,
                             description: applications.get(CONSOLE) &&
                               applications.get(CONSOLE).description }));
    const restoredLdap = adminActions.applicationsAction({
      action: 'set', application: CONSOLE, attribute: 'description',
      value: original
    }, undefined, { actor: 'test' });
    t.check(restoredLdap && restoredLdap.ok !== false &&
            applications.get(CONSOLE).description === original,
            'C. the description is restored',
            JSON.stringify(restoredLdap && restoredLdap.errors));
    t.check(ldap.isProtectedApplicationEntry({
      dn: consoleDn, attributes: { cn: [CONSOLE] }
    }), 'C. an entry at the seeded DN with no appIdentifier is still ' +
        'protected');
    t.check(ldap.isProtectedApplicationEntry({
      dn: ldap.applicationsDn(), attributes: {}
    }) === false, 'C. the applications container is not an application');
    t.check(applications.internalIdentifiers().indexOf(CONSOLE) >= 0 &&
            applications.internalIdentifiers().indexOf(RETIRED_API) < 0,
            'C. the list is the seeded identifiers, not sts-debugger-api');

    // --- D. A registry edit ----------------------------------------------
    const edited = adminActions.applicationsAction({
      action: 'set', application: CONSOLE, attribute: 'description',
      value: 'edited by the registry'
    }, undefined, { actor: 'test' });
    t.check(edited && edited.ok === true &&
            applications.get(CONSOLE).description ===
              'edited by the registry',
            'D. a description set on a seeded application is allowed',
            JSON.stringify(edited && edited.errors));
    const restored = adminActions.applicationsAction({
      action: 'set', application: CONSOLE, attribute: 'description',
      value: original
    }, undefined, { actor: 'test' });
    t.check(restored && restored.ok !== false &&
            applications.get(CONSOLE).description === original,
            'D. and the original description is put back',
            JSON.stringify(restored && restored.errors));

    // --- E. An ordinary application --------------------------------------
    const ordinary = 'pa-ordinary-' + RUN;
    const made = applications.createApplication({
      identifier: ordinary, protocols: ['oauth2'],
      fields: { oauthClientId: ordinary } });
    t.check(made && made.ok !== false, 'E. an ordinary application is made',
            JSON.stringify(made && made.errors));
    t.check(applications.absentForReseed(ordinary) === false &&
            !!applications.get(ordinary),
            'E. absentForReseed refuses an identifier that is not seeded');
    const gone = applications.deleteApplication(ordinary, { actor: 'test' });
    t.check(gone && gone.ok === true && !applications.get(ordinary),
            'E. and deleteApplication still removes it',
            JSON.stringify(gone && gone.errors));

    // --- F. The retired debugger api -------------------------------------
    applications.seedInternalApplication({
      identifier: RETIRED_API, name: 'Protocol debugger api',
      kinds: ['oauth2-client'], protocols: ['OAuth 2.0'],
      realmScope: 'default', description: 'seeded at startup (test)',
      attributes: { oauthPermissionBaseUri: 'urn:sts:debugger-api:' },
      registration: { client_id: RETIRED_API,
                      client_name: 'Protocol debugger api',
                      redirect_uris: [], grant_types: [],
                      response_types: [], scope: '',
                      token_endpoint_auth_method: 'client_secret_basic' }
    });
    const retired = applications.retireDebuggerApiApplication();
    t.check(retired >= 1 && !applications.get(RETIRED_API),
            'F. a seeded sts-debugger-api is still retired',
            String(retired));
    const handmade = applications.createApplication({
      identifier: RETIRED_API, name: 'Hand made',
      protocols: ['oauth2'],
      fields: { oauthClientId: RETIRED_API } });
    t.check(handmade && handmade.ok !== false,
            'F. an operator can still make a row under that name',
            JSON.stringify(handmade && handmade.errors));
    const removed = applications.deleteApplication(RETIRED_API,
                                                   { actor: 'test' });
    t.check(removed && removed.ok === true && !applications.get(RETIRED_API),
            'F. and can still delete it',
            JSON.stringify(removed && removed.errors));

    // --- G. Registration withdrawal, then the debugger client restored ---
    applications.absentForReseed(DEBUGGER_UI);
    const missing = applications.deleteApplication(DEBUGGER_UI,
                                                   { actor: 'test' });
    t.check(missing && missing.ok === false &&
            errorCodes.codeOf(missing) === 'STS-REG-0021' &&
            !applications.get(DEBUGGER_UI),
            'G. a seeded name that is not in the directory is STS-REG-0021',
            JSON.stringify(missing && missing.errors));
    applications.seedInternalApplications({ scope: 'default' });
    t.check(!!applications.get(DEBUGGER_UI),
            'G. the debugger client is seeded again');
    const withdrew = applications.forgetRegistration(DEBUGGER_UI);
    t.check(withdrew === true && !!applications.get(DEBUGGER_UI) &&
            applications.get(DEBUGGER_UI).registered === false,
            'G. withdrawing the registration leaves the entry');
    applications.absentForReseed(DEBUGGER_UI);
    applications.seedInternalApplications({ scope: 'default' });
    t.check(!!applications.get(DEBUGGER_UI) &&
            applications.get(DEBUGGER_UI).registered === true,
            'G. the debugger client is restored, registered');
    t.check(!!applications.get(CONSOLE) &&
            applications.get(CONSOLE).description === original,
            'G. the console entry was not removed');
  });

  // --- H. Inbound SCIM ---------------------------------------------------
  const scim = fs.readFileSync(path.join(__dirname, '..', 'scim',
                                         'scim.ts'), 'utf8');
  t.check(scim.indexOf(
            'SCIMMY.Resources.declare(SCIMMY.Resources.User)') >= 0 &&
          scim.indexOf(
            'SCIMMY.Resources.declare(SCIMMY.Resources.Group)') >= 0 &&
          scim.indexOf('Resources.Application') < 0,
          'H. inbound SCIM declares User and Group, not an application');
  log.debug("Leaving run().");
}

module.exports = {
  name: 'protected applications',
  describe: 'a realm\'s seeded applications cannot be removed, through ' +
            'the registry, the console or LDAP (#1393)',
  run: run
};
