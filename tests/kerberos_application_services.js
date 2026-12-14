// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
// File: kerberos_application_services.js
// ===========================================================================
// ONE APPLICATION ENTRY IS THE WHOLE APPLICATION ACROSS PROTOCOLS (#2668,
// rcbj 2026-12-12). An application that lists an SPN on
// `krb5ServicePrincipalName` IS that Kerberos service: its keys go on THAT
// entry, the KDC finds them there, the delegation policy is read off it,
// and the register and the map name it. Driven through the key register's
// own doors and `kdc.handleMessage()` with `tests/protocol/krb5_wire.js`,
// in development mode:
//
//   A. KEYS ON THE APPLICATION: create-service for an SPN an application
//      lists stores the key on the application's entry, makes no
//      `SPN@REALM` entry, answers `application`, and the principals list
//      names both; the KDC issues under that key (a TGT by the keytab, a
//      ticket the keytab opens).
//   B. A CHAIN ACROSS THREE APPLICATIONS: S4U2Self by the first,
//      S4U2Proxy to the second (`appAllowedToDelegateTo` naming the
//      application by its IDENTIFIER) and on to the third (naming it by
//      `SPN@REALM`); the PAC's S4U_DELEGATION_INFO still names the
//      transited services by `SPN@REALM`.
//   C. RESOURCE-BASED delegation into an application whose
//      `appAllowedToActOnBehalfOf` names the front end by its identifier;
//      ok-as-delegate from `krb5TrustedForDelegation` on the application.
//   D. THE REGISTER AND THE MAP name the applications, one box each, never
//      a box for the SPN; the KDC's policy table lists the pairs.
//   E. AMBIGUITY REFUSED: two applications listing one SPN, and an
//      `SPN@REALM` entry beside an application listing it (STS-ADMIN-1103);
//      the precedence the KDC answers by; one key per entry
//      (STS-ADMIN-1104).
//   F. CONCURRENCY: two creates of one application's service at once —
//      exactly one key, the other refused (STS-ADMIN-0604).
//   G. rotate, drop and delete on the application's entry.
// ===========================================================================

delete process.env.CONFIG_FILE;

require('../common/config');
require('../common/app');
require('../ldap/ldap_server');
const applications = require('../common/applications');
const errorCodes = require('../common/error_codes');
const principals = require('../kerberos/krb5_principals.js');
const personKeys = require('../kerberos/krb5_person_keys');
const kdc = require('../kerberos/krb5_kdc.js');
const kcrypto = require('../kerberos/krb5_crypto.js');
const kpac = require('../kerberos/krb5_pac.js');
const wire = require('./protocol/krb5_wire.js');
const config = require('../common/config');

const log = require('bunyan').createLogger({
  name: 'kerberos_application_services',
  level: process.env.LOG_LEVEL || 'info' });

const msgs = wire.msgs;
const REALM = principals.REALM;
const DOMAIN = REALM.toLowerCase();
const T = {
  label: 'in-process',
  send: function (bytes) {
    log.debug("Entering send().");
    log.debug("Leaving send().");
    return kdc.handleMessage(bytes);
  }
};

// The applications this job makes, removed at the end.
const made = [];

function hostSpn(host) {
  log.debug("Entering hostSpn().");
  log.debug("Leaving hostSpn().");
  return 'HTTP/' + host + '.' + DOMAIN;
}

function snameOf(spnText) {
  log.debug("Entering snameOf().");
  log.debug("Leaving snameOf().");
  return { type: 3, name: spnText.split('/') };
}

function makeApplication(t, identifier, fields) {
  log.debug("Entering makeApplication(). " + identifier);
  const r = applications.createApplication({
    identifier: identifier, kind: 'kerberos-service', protocols: ['krb5'],
    fields: fields, actor: __filename });
  t.check(r && r.ok, 'precondition: the application ' + identifier +
          ' is created', JSON.stringify(r && r.errors));
  made.push(identifier);
  log.debug("Leaving makeApplication().");
  return r;
}

function keysOf(keytabB64) {
  log.debug("Entering keysOf().");
  const keys = {};
  const kvnos = {};
  wire.readKeytab(Buffer.from(String(keytabB64), 'base64'))
    .forEach(function (one) {
      if (kvnos[one.etype] === undefined || one.kvno > kvnos[one.etype]) {
        kvnos[one.etype] = one.kvno;
        keys[one.etype] = one.key;
      }
    });
  log.debug("Leaving keysOf().");
  return keys;
}

// Opens a service ticket with the keytab's key, as the service would, and
// answers the enc-part and its PAC's S4U_DELEGATION_INFO.
async function opened(ticket, keys) {
  log.debug("Entering opened().");
  const encPart = ticket.encPart;
  const key = keys[encPart.etype];
  if (!key) {
    log.debug("Leaving opened(). No key of the enctype.");
    return null;
  }
  const profile = kcrypto.etypeById(encPart.etype);
  const part = msgs.readEncTicketPart(await profile.decrypt(key,
    kcrypto.KEY_USAGE.KDC_REP_TICKET, encPart.cipher));
  const pacs = kpac.findPacs(part.authorizationData || []);
  const entry = pacs.length ? kpac.bufferOfType(kpac.parsePac(pacs[0].bytes),
    kpac.TYPE.DELEGATION_INFO) : null;
  log.debug("Leaving opened().");
  return { part: part, delegation: entry ? entry.parsed : null };
}

function forwardable(r) {
  log.debug("Entering forwardable().");
  log.debug("Leaving forwardable().");
  return !!r.ok && r.flagNames.indexOf('forwardable') >= 0;
}

function codeOf(result) {
  log.debug("Entering codeOf().");
  log.debug("Leaving codeOf().");
  return errorCodes.codeOf(result);
}

async function keysSection(t, cast) {
  log.debug("Entering keysSection().");
  t.log.info('=== A. keys on the application ===');
  const created = personKeys.createServicePrincipal(cast.a.spn,
    { actor: 'tester', via: 'api' });
  const result = await Promise.resolve(created);
  t.check(result.ok && result.application === cast.a.id &&
          result.principal === cast.a.spn + '@' + REALM && !!result.keytab,
          'A1. create-service for an SPN an application lists answers its ' +
          'keytab and names the application that holds the key',
          JSON.stringify({ ok: result.ok, application: result.application,
                           principal: result.principal,
                           errors: result.errors }));
  const directory = personKeys.currentDirectory();
  const onApp = directory.readService(cast.a.id);
  t.check(!!(onApp && onApp.keys) &&
          !applications.get(cast.a.spn + '@' + REALM),
          'A2. the key is on the application\'s entry and no entry ' +
          cast.a.spn + '@' + REALM + ' was made',
          JSON.stringify({ keyed: !!(onApp && onApp.keys) }));
  const row = personKeys.listServices().filter(function (one) {
    return one.application === cast.a.id;
  })[0];
  t.check(!!row && row.principal === cast.a.spn + '@' + REALM &&
          row.spn === cast.a.spn && row.held === true,
          'A3. the principals list names the principal and the application',
          JSON.stringify(row || null));
  cast.a.keys = keysOf(result.keytab);
  ['b', 'c', 'd'].forEach(function (name) {
    const one = personKeys.createServicePrincipal(cast[name].spn,
      { actor: 'tester', via: 'api' });
    cast[name].pending = one;
  });
  for (const name of ['b', 'c', 'd']) {
    const one = await Promise.resolve(cast[name].pending);
    t.check(one.ok && one.application === cast[name].id,
            'precondition: ' + cast[name].spn + ' is keyed on ' +
            cast[name].id, JSON.stringify(one.errors || one.application));
    cast[name].keys = one.ok ? keysOf(one.keytab) : {};
  }
  const tgt = await wire.asExchange(T, REALM, cast.a.spn,
                                    { keys: cast.a.keys });
  t.check(!!tgt.tgt, 'A4. the KDC issues a TGT to ' + cast.a.spn + ' under ' +
          'the key on the application (as `kinit -k`)',
          JSON.stringify(tgt.second || tgt.first));
  cast.a.tgt = tgt.tgt;
  const alice = await wire.asExchange(T, REALM, 'alice',
    { password: String(config.value('krb5.userPassword')) });
  cast.alice = alice.tgt;
  const toA = alice.tgt
    ? await wire.tgsExchange(T, alice.tgt, snameOf(cast.a.spn), REALM)
    : { ok: false, error: 'no TGT for alice' };
  const seen = toA.ok ? await opened(toA.ticket, cast.a.keys) : null;
  t.check(!!seen && seen.part.cname.name.join('/') === 'alice',
          'A5. a ticket to ' + cast.a.spn + ' is sealed in the key on the ' +
          'application: its keytab opens it', String(toA.error || ''));
  const listed = applications.forServicePrincipal(cast.a.spn + '@' + REALM);
  t.check(!!listed && listed.identifier === cast.a.id,
          'A6. the registry answers the application for the SPN (the PAC\'s ' +
          'application claims and the role eligibility read this)',
          JSON.stringify(listed && listed.identifier));
  log.debug("Leaving keysSection().");
}

async function chainSection(t, cast) {
  log.debug("Entering chainSection().");
  t.log.info('=== B. a chain across three applications ===');
  const tgtB = await wire.asExchange(T, REALM, cast.b.spn,
                                     { keys: cast.b.keys });
  cast.b.tgt = tgtB.tgt;
  if (!cast.a.tgt || !cast.b.tgt) {
    t.check(false, 'precondition: TGTs for the first two applications', '');
    log.debug("Leaving chainSection(). No TGTs.");
    return null;
  }
  let r = await wire.tgsExchange(T, cast.a.tgt, cast.a.tgt.client, REALM, {
    padata: async function () {
      return [await wire.paForUser(cast.a.tgt, 'alice', REALM)];
    }
  });
  t.check(forwardable(r), 'B1. S4U2Self by ' + cast.a.id + ' (allowed ' +
          'impersonation on ITS entry): forwardable',
          JSON.stringify(r.ok ? r.flagNames : String(r.error)));
  const evidence = r.ticket;
  r = await wire.tgsExchange(T, cast.a.tgt, snameOf(cast.b.spn), REALM, {
    kdcOptions: [msgs.KDC_OPTION.CNAME_IN_ADDL_TKT],
    additionalTickets: [evidence]
  });
  t.check(forwardable(r), 'B2. S4U2Proxy by ' + cast.a.id + ' to ' +
          cast.b.spn + ', allowed by appAllowedToDelegateTo naming the ' +
          'application ' + cast.b.id + ' by its identifier',
          JSON.stringify(r.ok ? r.flagNames : String(r.error)));
  const toB = r.ok ? await opened(r.ticket, cast.b.keys) : null;
  t.check(!!toB && toB.part.cname.name.join('/') === 'alice',
          'B3. ' + cast.b.id + '\'s keytab opens it', '');
  r = r.ok ? await wire.tgsExchange(T, cast.b.tgt, snameOf(cast.c.spn),
    REALM, { kdcOptions: [msgs.KDC_OPTION.CNAME_IN_ADDL_TKT],
             additionalTickets: [r.ticket] })
    : r;
  t.check(r.ok, 'B4. and on: S4U2Proxy by ' + cast.b.id + ' to ' +
          cast.c.spn + ', allowed by appAllowedToDelegateTo naming it by ' +
          'SPN@REALM', String(r.error || ''));
  const toC = r.ok ? await opened(r.ticket, cast.c.keys) : null;
  const transited = toC && toC.delegation
    ? [].concat(toC.delegation.transitedServices || []) : [];
  t.check(!!toC && toC.part.cname.name.join('/') === 'alice' &&
          transited.indexOf(cast.a.spn + '@' + REALM) >= 0 &&
          transited.indexOf(cast.b.spn + '@' + REALM) >= 0,
          'B5. the third application opens a ticket for alice whose ' +
          'S4U_DELEGATION_INFO names both services transited by SPN@REALM ' +
          '(the wire format is unchanged)',
          JSON.stringify(toC && toC.delegation));
  // The rule removed from the first entry: the next answer refuses.
  const removed = applications.updateApplication(cast.a.id, {
    attribute: 'appAllowedToDelegateTo', mode: 'remove', value: cast.b.id,
    actor: __filename });
  r = await wire.tgsExchange(T, cast.a.tgt, snameOf(cast.b.spn), REALM, {
    kdcOptions: [msgs.KDC_OPTION.CNAME_IN_ADDL_TKT],
    additionalTickets: [evidence]
  });
  t.check(removed.ok && !r.ok && r.error.code === 13,
          'B6. the entry is the truth: without the rule on ' + cast.a.id +
          ' the same request is refused', String(r.error || ''));
  applications.updateApplication(cast.a.id, {
    attribute: 'appAllowedToDelegateTo', mode: 'add', value: cast.b.id,
    actor: __filename });
  log.debug("Leaving chainSection().");
  return evidence;
}

async function rbcdSection(t, cast, evidence) {
  log.debug("Entering rbcdSection().");
  t.log.info('=== C. resource-based, and ok-as-delegate ===');
  let r = await wire.tgsExchange(T, cast.a.tgt, snameOf(cast.d.spn), REALM, {
    kdcOptions: [msgs.KDC_OPTION.CNAME_IN_ADDL_TKT],
    additionalTickets: [evidence], padata: [wire.paPacOptionsRbcd()]
  });
  const toD = r.ok ? await opened(r.ticket, cast.d.keys) : null;
  t.check(r.ok && !!toD, 'C1. resource-based S4U2Proxy into ' + cast.d.id +
          ', whose appAllowedToActOnBehalfOf names ' + cast.a.id + ' by its ' +
          'identifier', String(r.error || ''));
  r = await wire.tgsExchange(T, cast.a.tgt, snameOf(cast.d.spn), REALM, {
    kdcOptions: [msgs.KDC_OPTION.CNAME_IN_ADDL_TKT],
    additionalTickets: [evidence]
  });
  t.check(!r.ok && r.error.code === 13, 'C2. and classic to it, which no ' +
          'appAllowedToDelegateTo allows, is refused', String(r.error || ''));
  r = cast.alice
    ? await wire.tgsExchange(T, cast.alice, snameOf(cast.c.spn), REALM)
    : { ok: false, error: 'no TGT for alice' };
  t.check(r.ok && r.flagNames.indexOf('ok-as-delegate') >= 0,
          'C3. krb5TrustedForDelegation on the application puts ' +
          'ok-as-delegate on tickets to its SPN',
          JSON.stringify(r.ok ? r.flagNames : String(r.error)));
  r = cast.alice
    ? await wire.tgsExchange(T, cast.alice, snameOf(cast.b.spn), REALM)
    : { ok: false, error: 'no TGT for alice' };
  t.check(r.ok && r.flagNames.indexOf('ok-as-delegate') < 0,
          'C4. and its absence does not',
          JSON.stringify(r.ok ? r.flagNames : String(r.error)));
  log.debug("Leaving rbcdSection().");
}

function mapSection(t, cast) {
  log.debug("Entering mapSection().");
  t.log.info('=== D. the register and the map ===');
  const view = require('../admin-core/admin_views')
    .delegationView({ protocol: 'Kerberos v5' });
  const nodes = [].concat(view.graph.nodes || []);
  const boxes = function (id) {
    log.debug("Entering boxes().");
    log.debug("Leaving boxes().");
    return nodes.filter(function (n) {
      return n.application === id;
    }).length;
  };
  const spnBoxes = nodes.filter(function (n) {
    return [cast.a, cast.b, cast.c, cast.d].some(function (one) {
      return String(n.application || n.id || '').indexOf(one.spn) >= 0;
    });
  });
  t.check(boxes(cast.a.id) === 1 && boxes(cast.b.id) === 1 &&
          boxes(cast.c.id) === 1 && spnBoxes.length === 0,
          'D1. the map draws one box per application and none for an SPN',
          JSON.stringify(nodes.map(function (n) {
            return [n.id, n.application];
          })));
  const ours = view.filtered.filter(function (row) {
    return row.intermediary && row.intermediary.application === cast.a.id;
  });
  const classic = ours.filter(function (row) {
    return row.type === 'krb5-s4u2proxy-classic' && row.outcome === 'issued';
  })[0];
  const self = ours.filter(function (row) {
    return row.type === 'krb5-s4u2self' && row.outcome === 'issued';
  })[0];
  t.check(!!self && !!classic &&
          classic.target.application === cast.b.id &&
          String(classic.authorizedBy).indexOf('appAllowedToDelegateTo on ' +
                                               cast.a.id) === 0 &&
          String(classic.authorizedBy).indexOf('the evidence ticket was ' +
            'issued to "' + cast.a.id + '"') >= 0,
          'D2. the acts are recorded under the applications\' identifiers ' +
          '(middle, target, the rule\'s entry and the evidence ticket)',
          JSON.stringify(classic ? classic.authorizedBy : ours.length));
  const policy = principals.delegationPolicy();
  t.check(policy.pairs.some(function (one) {
    return one.frontEnd === cast.a.id && one.target === cast.b.id &&
           one.attribute === 'appAllowedToDelegateTo';
  }) && policy.pairs.some(function (one) {
    return one.frontEnd === cast.b.id &&
           one.target === cast.c.spn + '@' + REALM &&
           one.attribute === 'appAllowedToDelegateTo';
  }) && policy.pairs.some(function (one) {
    return one.mechanism === 'rbcd' && one.target === cast.d.id;
  }) && (policy.warnings || []).every(function (one) {
    return String(one).indexOf(cast.a.id) < 0 &&
           String(one).indexOf(cast.b.id) < 0;
  }), 'D3. the KDC\'s policy table lists the applications\' pairs, either ' +
    'naming form, and warns about none of them',
          JSON.stringify({ pairs: policy.pairs.map(function (one) {
            return [one.frontEnd, one.target, one.mechanism];
          }), warnings: policy.warnings }));
  log.debug("Leaving mapSection().");
}

async function ambiguitySection(t) {
  log.debug("Entering ambiguitySection().");
  t.log.info('=== E. ambiguity refused ===');
  const twice = hostSpn('kas-twice');
  makeApplication(t, 'kas-twice-1', { krb5ServicePrincipalName:
                                      [twice + '@' + REALM] });
  makeApplication(t, 'kas-twice-2', { krb5ServicePrincipalName: [twice] });
  const resolved = applications.kerberosServiceOf(twice + '@' + REALM, REALM);
  let r = await Promise.resolve(personKeys.createServicePrincipal(twice,
    { actor: 'tester', via: 'api' }));
  t.check(!r.ok && codeOf(r) === 'STS-ADMIN-1103' &&
          resolved.via === 'none' && resolved.conflicting.length === 2 &&
          !applications.get(twice + '@' + REALM),
          'E1. two applications listing one SPN (one by SPN@REALM, one ' +
          'bare): create-service refused (STS-ADMIN-1103), nobody is the ' +
          'service, and no entry is made', JSON.stringify({ r: r.errors,
            code: codeOf(r), resolved: resolved.via }));
  const readers = [applications.forServicePrincipal(twice + '@' + REALM),
                   applications.forServicePrincipal(twice)];
  t.check(readers[0] === null && readers[1] === null,
          'E1b. and the registry answers no application for it either ' +
          'spelling, so the PAC\'s claims and the role eligibility agree ' +
          'with the KDC (#2737)', JSON.stringify(readers.map(function (one) {
            return one && one.identifier;
          })));
  const own = hostSpn('kas-own');
  r = await Promise.resolve(personKeys.createServicePrincipal(own,
    { actor: 'tester', via: 'api' }));
  made.push(own + '@' + REALM);
  const ownKeys = r.ok ? keysOf(r.keytab) : {};
  t.check(r.ok && r.application === own + '@' + REALM,
          'precondition: an SPN no application lists gets its own entry, ' +
          'as before', JSON.stringify(r.errors || r.application));
  makeApplication(t, 'kas-own-app', { krb5ServicePrincipalName: [own] });
  const after = applications.kerberosServiceOf(own + '@' + REALM, REALM);
  r = await Promise.resolve(personKeys.rotateServicePrincipal(own,
    { actor: 'tester', via: 'api' }));
  t.check(!r.ok && codeOf(r) === 'STS-ADMIN-1103' &&
          after.via === 'entry' && after.identifier === own + '@' + REALM &&
          after.conflicting.indexOf('kas-own-app') >= 0,
          'E2. an SPN@REALM entry and an application listing the SPN: the ' +
          'entry of its own is the service, and a rotation is refused until ' +
          'one remains (STS-ADMIN-1103)', JSON.stringify({ code: codeOf(r),
            via: after.via }));
  const tgt = await wire.asExchange(T, REALM, own, { keys: ownKeys });
  t.check(!!tgt.tgt, 'E3. the KDC still answers under the entry\'s own key',
          JSON.stringify(tgt.second || tgt.first));
  const two = [hostSpn('kas-two-1'), hostSpn('kas-two-2')];
  makeApplication(t, 'kas-two', { krb5ServicePrincipalName: two });
  const first = await Promise.resolve(personKeys.createServicePrincipal(
    two[0], { actor: 'tester', via: 'api' }));
  const second = await Promise.resolve(personKeys.createServicePrincipal(
    two[1], { actor: 'tester', via: 'api' }));
  const quiet = await personKeys.serviceKeys(two[1]);
  t.check(first.ok && !second.ok && codeOf(second) === 'STS-ADMIN-1104' &&
          !quiet,
          'E4. one entry holds one service key: the second SPN of one ' +
          'application is refused (STS-ADMIN-1104), and the KDC holds no ' +
          'key for it', JSON.stringify({ first: first.errors,
            second: second.errors, code: codeOf(second) }));
  log.debug("Leaving ambiguitySection().");
}

async function concurrencySection(t) {
  log.debug("Entering concurrencySection().");
  t.log.info('=== F. two creates at once ===');
  const spnText = hostSpn('kas-race');
  makeApplication(t, 'kas-race', { krb5ServicePrincipalName: [spnText] });
  const answers = await Promise.all([
    Promise.resolve(personKeys.createServicePrincipal(spnText,
      { actor: 'one', via: 'api' })),
    Promise.resolve(personKeys.createServicePrincipal(spnText,
      { actor: 'two', via: 'api' }))
  ]);
  const won = answers.filter(function (one) {
    return one.ok;
  });
  const lost = answers.filter(function (one) {
    return !one.ok;
  });
  const kept = won.length ? keysOf(won[0].keytab) : {};
  const tgt = await wire.asExchange(T, REALM, spnText, { keys: kept });
  t.check(won.length === 1 && lost.length === 1 &&
          codeOf(lost[0]) === 'STS-ADMIN-0604' && !!tgt.tgt,
          'F1. two creates of one application\'s service at once: one key, ' +
          'the winner\'s keytab opens the KDC, the other refused ' +
          '(STS-ADMIN-0604)', JSON.stringify(answers.map(function (one) {
            return one.ok ? 'ok' : codeOf(one);
          })));
  log.debug("Leaving concurrencySection().");
}

async function lifecycleSection(t, cast) {
  log.debug("Entering lifecycleSection().");
  t.log.info('=== G. rotate, drop and delete on the application ===');
  const directory = personKeys.currentDirectory();
  let r = await Promise.resolve(personKeys.rotateServicePrincipal(cast.a.spn,
    { actor: 'tester', via: 'api' }));
  t.check(r.ok && r.application === cast.a.id && r.kvno >= 2,
          'G1. rotate-service rotates the key on the application',
          JSON.stringify(r.errors || [r.application, r.kvno]));
  r = await Promise.resolve(personKeys.dropPreviousServiceKeys(cast.a.spn,
    { actor: 'tester', via: 'api' }));
  t.check(r.ok && r.application === cast.a.id,
          'G2. drop-previous-service-keys works on the application\'s entry',
          JSON.stringify(r.errors || r.application));
  r = await Promise.resolve(personKeys.deleteServicePrincipal(cast.a.spn,
    { actor: 'tester', via: 'api' }));
  const left = directory.readService(cast.a.id);
  t.check(r.ok && r.application === cast.a.id && !!left && !left.keys &&
          !!applications.get(cast.a.id),
          'G3. delete-service removes the key and leaves the application',
          JSON.stringify(r.errors || r.application));
  log.debug("Leaving lifecycleSection().");
}

async function run(t) {
  log.debug("Entering run().");
  const cast = {};
  ['a', 'b', 'c', 'd'].forEach(function (name) {
    cast[name] = { id: 'kas-app-' + name,
                   spn: hostSpn('kas-' + name) };
  });
  makeApplication(t, cast.a.id, {
    krb5ServicePrincipalName: [cast.a.spn + '@' + REALM],
    appDelegationSemantics: ['impersonation', 'delegation'],
    appAllowedToDelegateTo: [cast.b.id] });
  makeApplication(t, cast.b.id, {
    krb5ServicePrincipalName: [cast.b.spn],
    appDelegationSemantics: ['delegation'],
    appAllowedToDelegateTo: [cast.c.spn + '@' + REALM] });
  makeApplication(t, cast.c.id, {
    krb5ServicePrincipalName: [cast.c.spn + '@' + REALM],
    krb5TrustedForDelegation: 'TRUE' });
  makeApplication(t, cast.d.id, {
    krb5ServicePrincipalName: [cast.d.spn],
    appAllowedToActOnBehalfOf: [cast.a.id] });
  try {
    await keysSection(t, cast);
    const evidence = await chainSection(t, cast);
    if (evidence) {
      await rbcdSection(t, cast, evidence);
    }
    mapSection(t, cast);
    await ambiguitySection(t);
    await concurrencySection(t);
    await lifecycleSection(t, cast);
  } finally {
    made.forEach(function (identifier) {
      try {
        applications.deleteApplication(identifier, { actor: __filename });
      } catch (e) {
        log.debug("Caught in run(): " + ((e && e.message) || e));
        // Clean-up only: an entry left behind is the next run's precondition
        // failure, not this one's.
      }
    });
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'kerberos_application_services',
  describe: 'An application listing an SPN on krb5ServicePrincipalName IS ' +
            'that Kerberos service: its keys, tickets, delegation, register ' +
            'and map, and the ambiguity refused (#2668)',
  run: run
};
