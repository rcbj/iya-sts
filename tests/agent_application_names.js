// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_application_names.js
//
// ===========================================================================
// AN APPLICATION'S NAMES ARE ITS OWN, AND ON A HOST WITH RULES OF ITS OWN
// THEY ARE A SECURITY ADMINISTRATOR'S TO CHANGE (#3586).
//
// A credential finds its agent's host through whichever application answers
// to the name it carries: an OAuth client id, an identifier or a GNAP
// instance identifier (`agent_hosts.ts`, `hostsOfClient()`). The real
// registers and doors, in a realm of their own.
//
// 1. A create through /admin-api that names another application's
//    identifier, GNAP instance identifier or client id is refused
//    (STS-AGENT-1030), each way round; a create with names of its own is
//    not, and nor is an application's own name given twice.
// 2. A set and an add through /admin-api, the same.
// 3. The console's form (`update-fields`), the same.
// 4. An LDIF import, the same.
// 5. An LDAP add, a modify and a rename over the socket: constraintViolation
//    (19), with the sentence, and the entry as it was.
// 6. An entry that shares a name already is not refused another change.
// 7. A registry that cannot be read refuses (STS-AGENT-1031; LDAP 52).
// 8. Where several processes write one store, each door claims the names
//    first: a writer holding one makes the door wait, and when it has
//    written and let go the door refuses (1030) — never both.
// 9. The index of names is trimmed as the question is.
// 10. On an application whose host names Agent Supervisors of its own, a
//    change of its names is a Security Administrator's act at /admin-api;
//    the same values sent back, and a host naming none, are not.
// 11. Under two-person approval those changes are REFUSED at /admin-api,
//    never held (STS-AGENT-1047, a row of dual_control.ts's REFUSED, so
//    the published list of held acts does not grow), with the way through
//    named, and nothing changes; nothing else is refused; with it off the
//    same act runs.
// 12. Over the socket: under two-person approval such a modify is refused
//    (STS-AGENT-1032, 53) and a rename that keeps the names is not; where
//    writes are authorized, an Admin Write bind is refused it and a
//    Security Administrator's is not.
// 13. A host keeps naming an application after it is forgotten, so a
//    forget and a create of the same identifier are a re-point in two acts:
//    on a host naming Agent Supervisors of its own the forget, the create
//    and the LDIF import are each a Security Administrator's act and
//    refused under two-person approval (1047; the forget through /admin-api,
//    the application kept, and run with it off), and an LDAP add and delete
//    are refused
//    under it (53) and need the role where writes are authorized (50); on a
//    host naming none, nothing is.
// 14. An OpenID Federation registration claims its client_id first: a
//    writer holding the name makes it wait, and once that writer has
//    written it the registration is refused, never both.
// 15. The other ways onto such a host over the socket: an entry moved INTO
//    ou=applications as the forgotten application, and an add of one with
//    no appIdentifier, filed under its cn as the registry files it, are
//    refused under two-person approval (53) and need the role where writes
//    are authorized (50); and a refused delete names the way through, the
//    host's own change, which a second administrator approves.
// 16. An entry with no appIdentifier is the application of its cn, so that
//    name is checked as an identifier is: an LDAP add of one whose cn is
//    another application's instance identifier, and a rename moving one in
//    whose cn is another's client id, are constraintViolation (19); one with
//    a cn nobody has is added.
// 17. An application is a direct child of ou=applications: an LDAP add, a
//    modify and a rename that would put an application's names on an entry
//    below one are namingViolation (64, STS-AGENT-1034) and write nothing,
//    so no entry the registry would read as an application escapes the
//    checks above; an add of a direct child, and of a nameless entry below
//    one, is not refused.
// 18. With the claims active, a refused write leaves none behind: an add and
//    a modify naming an attribute `constructor` or `__proto__`, and a rename
//    to the first, are undefinedAttributeType (17), and a modify or an
//    add whose value the console does not take is refused (19), before any
//    name is claimed; the names of either refused inside its claim can be
//    claimed at once. An add naming a type twice, once with nothing, claims
//    the value it stores.
// ===========================================================================

const nodeCrypto = require('crypto');
const kit = require('./tools/agent_authz_world');
const { ownProcess } = require('./tools/own_process');
const HttpStatus = require('../common/http_status');

const log = require('bunyan').createLogger({
  name: 'agent_application_names', level: process.env.LOG_LEVEL || 'info' });

const ADMIN = { administrator: true, name: 'the-admin' };
const CLASH = 'STS-AGENT-1030';
const UNREADABLE = 'STS-AGENT-1031';
const HOST_FIRST = 'STS-AGENT-1047';
const ROUTE = '/admin-api/applications/:action';
const LDAP_MS = 10000;
// LDAP result codes (RFC 4511 section 4.1.9).
const LDAP_SUCCESS = 0;
const LDAP_INSUFFICIENT_ACCESS = 50;
const LDAP_UNAVAILABLE = 52;
const LDAP_UNWILLING = 53;
const LDAP_UNDEFINED_TYPE = 17;
const LDAP_CONSTRAINT = 19;
const LDAP_NAMING = 64;

function hex() {
  log.debug('Entering hex().');
  log.debug('Leaving hex().');
  return nodeCrypto.randomBytes(4).toString('hex');
}

// --- /admin-api, through its own handler --------------------------------
function responseFor(req) {
  log.debug('Entering responseFor().');
  const captured = { status: 0, text: '' };
  const res = {
    req: req,
    locals: { apiCaller: { kind: 'person', name: 'aan-admin',
                           sub: 'aan-admin', clientId: 'sts-admin-console' } },
    status: function status(code) {
      log.debug('Entering status().');
      captured.status = code;
      log.debug('Leaving status().');
      return res;
    },
    type: function type() {
      log.debug('Entering type().');
      log.debug('Leaving type().');
      return res;
    },
    set: function set() {
      log.debug('Entering set().');
      log.debug('Leaving set().');
      return res;
    },
    setHeader: function setHeader() {
      log.debug('Entering setHeader().');
      log.debug('Leaving setHeader().');
      return res;
    },
    send: function send(text) {
      log.debug('Entering send().');
      captured.text = String(text || '');
      log.debug('Leaving send().');
      return res;
    }
  };
  log.debug('Leaving responseFor().');
  return { res: res, captured: captured };
}

async function api(action, payload) {
  log.debug('Entering api(). ' + action);
  const adminApi = require('../mgmt-api/admin_api');
  const errorCodes = require('../common/error_codes');
  const handler = (adminApi.ROUTES || []).filter(function (entry) {
    return entry.method === 'POST' &&
      String(entry.path || entry.route || '') === ROUTE;
  })[0].handler;
  const req = { method: 'POST', params: { action: action }, query: {},
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(payload), path: '' };
  const built = responseFor(req);
  const answered = handler(req, built.res);
  if (answered && typeof answered.then === 'function') {
    await answered;
  }
  for (let i = 0; i < 400 && !built.captured.status; i++) {
    await new Promise(function (resolve) {
      setTimeout(resolve, 5);
    });
  }
  let body = {};
  try {
    body = JSON.parse(built.captured.text || '{}');
  } catch (e) {
    log.debug('Caught in api(): ' + ((e && e.message) || e));
    body = { raw: built.captured.text };
  }
  log.debug('Leaving api(). ' + built.captured.status);
  return { status: built.captured.status, body: body,
           code: errorCodes.codeOf(built.res) };
}

function refusedAs(got, code) {
  log.debug('Entering refusedAs().');
  log.debug('Leaving refusedAs().');
  return got.status === HttpStatus.BAD_REQUEST && got.code === code &&
    !!got.body && got.body.ok === false;
}

function show(got) {
  log.debug('Entering show().');
  log.debug('Leaving show().');
  return JSON.stringify({ status: got.status, code: got.code,
    errors: got.body && got.body.errors }).slice(0, 500);
}

// Through the POST wrapper's two-person check, as every /admin-api write
// meets it: `stopped` when it answered (held or refused) rather than let the
// handler run. The caller is `responseFor()`'s, so the realm's Security
// Administrator is somebody else who could decide.
function twoPerson(action, payload) {
  log.debug('Entering twoPerson(). ' + action);
  const adminApi = require('../mgmt-api/admin_api');
  const errorCodes = require('../common/error_codes');
  const entry = (adminApi.ROUTES || []).filter(function (one) {
    return one.method === 'POST' &&
      String(one.path || one.route || '') === ROUTE;
  })[0];
  const req = { method: 'POST', params: { action: action }, query: {},
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(payload), path: '/applications/' + action };
  const built = responseFor(req);
  const stopped = adminApi.holdForSecondAdministrator(entry, ROUTE, req,
    built.res);
  let body = {};
  try {
    body = JSON.parse(built.captured.text || '{}');
  } catch (e) {
    log.debug('Caught in twoPerson(): ' + ((e && e.message) || e));
    body = { raw: built.captured.text };
  }
  log.debug('Leaving twoPerson(). ' + stopped);
  return { stopped: stopped, status: built.captured.status, body: body,
           code: errorCodes.codeOf(built.res) };
}

// Under two-person approval in this realm, for the length of `fn`, asking
// as product does: development asks no second administrator, so it would
// refuse nothing (#3670).
async function underTwo(on, fn) {
  log.debug('Entering underTwo(). ' + on);
  const realms = require('../common/realms');
  const here = realms.currentId();
  realms.setOverride(here, 'admin.dualControl', on);
  const putBack = require('./dual_control_kit').asksAsProduct();
  try {
    return await fn();
  } finally {
    putBack();
    realms.setOverride(here, 'admin.dualControl', false);
    log.debug('Leaving underTwo().');
  }
}

// Refused for the host's change first, and answered 400 with the sentence.
function refusedForHost(got) {
  log.debug('Entering refusedForHost().');
  log.debug('Leaving refusedForHost().');
  return got.stopped === true && refusedAs(got, HOST_FIRST) &&
    /agent-hosts\/update/.test(String((got.body.errors || [])[0])) &&
    /second administrator/.test(String((got.body.errors || [])[0]));
}

// A GNAP application and an OAuth one, each with names of its own.
function apps(k) {
  log.debug('Entering apps().');
  const out = { gnap: 'aan-gnap-' + hex(), instance: 'aan-inst-' + hex(),
                oauth: 'aan-oauth-' + hex(), client: 'aan-client-' + hex() };
  kit.must(k.applications.createApplication({ identifier: out.gnap,
    kind: 'gnap-client', name: out.gnap, protocols: ['gnap'],
    fields: { gnapInstanceId: [out.instance] } }), 'the GNAP application');
  kit.must(k.applications.createApplication({ identifier: out.oauth,
    kind: 'oauth2-client', name: out.oauth,
    fields: { oauthClientId: [out.client] } }), 'the OAuth application');
  log.debug('Leaving apps().');
  return out;
}

function namesOf(k, identifier) {
  log.debug('Entering namesOf().');
  const row = k.applications.get(identifier);
  const fields = (row && row.fields) || {};
  log.debug('Leaving namesOf().');
  return row ? [].concat(fields.gnapInstanceId || [],
                         fields.oauthClientId || []).map(String).sort() : null;
}

async function creates(t, k) {
  log.debug('Entering creates().');
  const a = apps(k);
  const tries = [
    ['an instance identifier that is another\'s identifier',
     { gnapInstanceId: a.gnap }],
    ['an instance identifier that is another\'s instance identifier',
     { gnapInstanceId: a.instance }],
    ['an instance identifier that is another\'s client id',
     { gnapInstanceId: a.client }],
    ['a client id that is another\'s identifier', { oauthClientId: a.gnap }],
    ['a client id that is another\'s instance identifier',
     { oauthClientId: a.instance }]
  ];
  for (const one of tries) {
    const fresh = 'aan-new-' + hex();
    const body = { identifier: fresh, name: fresh, protocols: ['gnap'] };
    Object.keys(one[1]).forEach(function (name) {
      body['field.' + name] = one[1][name];
    });
    const got = await api('create', body);
    t.check(refusedAs(got, CLASH) && !k.applications.get(fresh),
      '1. a create naming ' + one[0] + ' is refused (' + CLASH + ') and ' +
      'nothing is created', show(got));
  }
  for (const taken of [a.instance, a.client]) {
    const got = await api('create', { identifier: taken, name: taken,
                                      protocols: ['gnap'] });
    t.check(refusedAs(got, CLASH) && !k.applications.get(taken),
      '1. a create whose identifier is another\'s ' +
      (taken === a.client ? 'client id' : 'instance identifier') +
      ' is refused', show(got));
  }
  const own = 'aan-own-' + hex();
  const fine = await api('create', { identifier: own, name: own,
    protocols: ['gnap'], 'field.gnapInstanceId': 'aan-own-inst-' + hex(),
    'field.oauthClientId': own });
  t.check(fine.status === HttpStatus.OK && !!k.applications.get(own),
    '1. a create with names of its own, its client id its own identifier, ' +
    'is not refused', show(fine));
  t.check(JSON.stringify(namesOf(k, a.gnap)) ===
    JSON.stringify([a.instance]), '1. the other application is as it was',
  JSON.stringify(namesOf(k, a.gnap)));
  log.debug('Leaving creates().');
}

async function sets(t, k) {
  log.debug('Entering sets().');
  const a = apps(k);
  const set = await api('set', { application: a.oauth,
    attribute: 'gnapInstanceId', value: a.instance });
  t.check(refusedAs(set, CLASH) && namesOf(k, a.oauth).indexOf(a.instance) <
    0, '2. a set of another\'s instance identifier is refused', show(set));
  const added = await api('add', { application: a.oauth,
    attribute: 'oauthClientId', value: a.instance });
  t.check(refusedAs(added, CLASH) && namesOf(k, a.oauth).indexOf(a.instance) <
    0, '2. an add of a client id that is another\'s instance identifier is ' +
    'refused', show(added));
  const setName = await api('add', { application: a.gnap,
    attribute: 'oauthClientId', value: a.oauth });
  t.check(refusedAs(setName, CLASH), '2. an add of a client id that is ' +
    'another\'s identifier is refused', show(setName));
  const self = await api('add', { application: a.gnap,
    attribute: 'oauthClientId', value: a.gnap });
  t.check(self.status === HttpStatus.OK &&
    namesOf(k, a.gnap).indexOf(a.gnap) >= 0, '2. an application\'s own ' +
    'identifier as its client id is not', show(self));
  log.debug('Leaving sets().');
}

async function form(t, k) {
  log.debug('Entering form().');
  const a = apps(k);
  const saved = await api('update-fields', { application: a.oauth,
    present: 'gnapInstanceId', 'field.gnapInstanceId': a.gnap });
  t.check(saved.status === HttpStatus.BAD_REQUEST &&
    namesOf(k, a.oauth).indexOf(a.gnap) < 0 &&
    JSON.stringify(saved.body).indexOf('already names') >= 0,
  '3. the console\'s form giving another\'s identifier is refused, with the ' +
    'sentence', show(saved));
  log.debug('Leaving form().');
}

async function imported(t, k) {
  log.debug('Entering imported().');
  const a = apps(k);
  const spare = 'aan-ldif-' + hex();
  kit.must(k.applications.createApplication({ identifier: spare,
    kind: 'gnap-client', name: spare, protocols: ['gnap'] }), 'the spare');
  const exported = kit.must(k.applications.exportApplicationLdif(spare, {}),
    'the export');
  kit.must(k.applications.deleteApplication(spare, { actor: 'the-admin' }),
    'the spare deleted');
  // A GNAP client is created with its identifier as its instance
  // identifier, so the file carries one, and the file is changed to name the
  // other's.
  const text = String(exported.ldif).replace(/^gnapInstanceId: .*$/m,
    'gnapInstanceId: ' + a.instance);
  const got = await api('import-ldif', { ldif: text });
  const made = k.applications.get(spare);
  t.check(refusedAs(got, CLASH) && !made,
    '4. an LDIF import naming another\'s instance identifier is refused',
    show(got) + ' ' + JSON.stringify(made && made.fields) + ' ' +
    JSON.stringify(text));
  if (made) {
    k.applications.deleteApplication(spare, { actor: 'the-admin' });
  }
  const plain = await api('import-ldif', { ldif: String(exported.ldif) });
  t.check(plain.status === HttpStatus.OK && !!k.applications.get(spare),
    '4. the same file without it is imported', show(plain));
  log.debug('Leaving imported().');
}

// --- the directory's own socket ------------------------------------------
function socketOf(ldap, port) {
  log.debug('Entering socketOf().');
  const ldapjs = require('ldapjs');
  const on = function (who, act) {
    return new Promise(function (resolve) {
      const client = ldapjs.createClient({ url: 'ldap://127.0.0.1:' + port,
        reconnect: false, timeout: LDAP_MS, connectTimeout: LDAP_MS });
      let done = false;
      const finish = function (answer) {
        if (done) {
          return;
        }
        done = true;
        clearTimeout(timer);
        client.destroy();
        resolve(answer);
      };
      const timer = setTimeout(function () {
        finish({ code: 'timeout', diagnostic: '' });
      }, LDAP_MS * 2);
      client.on('error', function (e) {
        finish({ code: 'error', diagnostic: (e && e.message) || String(e) });
      });
      client.bind(who, 'x', function (e) {
        if (e) {
          finish({ code: 'bind ' + e.code, diagnostic: '' });
          return;
        }
        act(client, function (err) {
          finish({ code: err ? err.code : LDAP_SUCCESS,
                   diagnostic: err ? String(err.diagnosticMessage || '') :
                     '' });
        });
      });
    });
  };
  const change = function (operation, type, values) {
    return new ldapjs.Change({ operation: operation,
      modification: new ldapjs.Attribute({ type: type, values: values }) });
  };
  log.debug('Leaving socketOf().');
  return {
    add: function (who, dn, attributes) {
      return on(who, function (c, back) {
        c.add(dn, attributes, back);
      });
    },
    // `rows` are [type, values], in the order sent.
    addRows: function (who, dn, rows) {
      return on(who, function (c, back) {
        c.add(dn, rows.map(function (one) {
          return new ldapjs.Attribute({ type: one[0], values: one[1] });
        }), back);
      });
    },
    // `rows` are [operation, type, values].
    modifyRows: function (who, dn, rows) {
      return on(who, function (c, back) {
        c.modify(dn, rows.map(function (one) {
          return change(one[0], one[1], one[2]);
        }), back);
      });
    },
    modify: function (who, dn, operation, type, values) {
      return on(who, function (c, back) {
        c.modify(dn, [change(operation, type, values)], back);
      });
    },
    rename: function (who, dn, next) {
      return on(who, function (c, back) {
        c.modifyDN(dn, next, back);
      });
    },
    del: function (who, dn) {
      return on(who, function (c, back) {
        c.del(dn, back);
      });
    }
  };
}

function entryOf(k, identifier) {
  log.debug('Entering entryOf().');
  const row = k.applications.get(identifier);
  log.debug('Leaving entryOf().');
  return row ? String(row.dn) : '';
}

async function overTheSocket(t, k, s, operator) {
  log.debug('Entering overTheSocket().');
  const a = apps(k);
  const fresh = 'aan-sock-' + hex();
  const dn = 'cn=' + fresh + ',' + k.ldap.applicationsDn();
  const added = await s.add(operator, dn, { objectclass: ['top',
    'applicationProcess'], cn: [fresh], appIdentifier: [fresh],
  gnapInstanceId: [a.gnap] });
  t.check(added.code === LDAP_CONSTRAINT &&
    added.diagnostic.indexOf('already names') >= 0 &&
    !/STS-[A-Z0-9]+-\d{4}/.test(added.diagnostic) &&
    !k.applications.get(fresh), '5. an LDAP add naming another\'s ' +
    'identifier as its instance identifier is constraintViolation (19), ' +
    'with the sentence and no code, and adds nothing',
  JSON.stringify(added));
  const modified = await s.modify(operator, entryOf(k, a.oauth), 'add',
    'gnapInstanceId', [a.instance]);
  t.check(modified.code === LDAP_CONSTRAINT &&
    namesOf(k, a.oauth).indexOf(a.instance) < 0, '5. an LDAP modify adding ' +
    'another\'s instance identifier is refused (19) and changes nothing',
  JSON.stringify(modified));
  const replaced = await s.modify(operator, entryOf(k, a.oauth), 'replace',
    'appIdentifier', [a.instance]);
  t.check(replaced.code === LDAP_CONSTRAINT &&
    !!k.applications.get(a.oauth), '5. an LDAP modify renaming the ' +
    'identifier to another\'s instance identifier is refused',
  JSON.stringify(replaced));
  const elsewhere = 'cn=' + fresh + ',' + k.ldap.groupsDn();
  kit.must({ ok: (await s.add(operator, elsewhere, { objectclass: ['top',
    'applicationProcess'], cn: [fresh], appIdentifier: [fresh],
  gnapInstanceId: [a.client] })).code === LDAP_SUCCESS },
  'an entry outside ou=applications');
  const moved = await s.rename(operator, elsewhere, 'cn=' + fresh + ',' +
    k.ldap.applicationsDn());
  t.check(moved.code === LDAP_CONSTRAINT && !k.applications.get(fresh),
    '5. an LDAP rename moving into ou=applications an entry naming ' +
    'another\'s client id is refused (19), and it stays where it was',
  JSON.stringify(moved));
  log.debug('Leaving overTheSocket().');
}

// Writes that the registry's lookups do not see: a name two applications
// shared before #3586.
function unchecked(k, fn) {
  log.debug('Entering unchecked().');
  const real = { name: k.applications.everyForName,
                 client: k.applications.everyForClientId };
  k.applications.everyForName = function () {
    return [];
  };
  k.applications.everyForClientId = function () {
    return [];
  };
  try {
    return fn();
  } finally {
    k.applications.everyForName = real.name;
    k.applications.everyForClientId = real.client;
    log.debug('Leaving unchecked().');
  }
}

async function shared(t, k) {
  log.debug('Entering shared().');
  const a = apps(k);
  const other = 'aan-shared-' + hex();
  unchecked(k, function () {
    return kit.must(k.applications.createApplication({ identifier: other,
      kind: 'gnap-client', name: other, protocols: ['gnap'],
      fields: { gnapInstanceId: [a.gnap] } }), 'a name shared before');
  });
  const got = await api('set', { application: other,
    attribute: 'description', value: 'still here ' + hex() });
  t.check(got.status === HttpStatus.OK, '6. an entry that shares a name ' +
    'already is not refused another change', show(got));
  log.debug('Leaving shared().');
}

async function unreadable(t, k, s, operator) {
  log.debug('Entering unreadable().');
  const a = apps(k);
  const real = k.applications.everyForName;
  k.applications.everyForName = function () {
    throw new Error('the registry is away');
  };
  let got = null;
  let sock = null;
  try {
    got = await api('set', { application: a.oauth,
      attribute: 'gnapInstanceId', value: 'aan-any-' + hex() });
    sock = await s.modify(operator, entryOf(k, a.oauth), 'replace',
      'gnapInstanceId', ['aan-any-' + hex()]);
  } finally {
    k.applications.everyForName = real;
  }
  t.check(refusedAs(got, UNREADABLE) && namesOf(k, a.oauth).length === 1,
    '7. a registry that cannot be read refuses the add (' + UNREADABLE + ')',
    show(got));
  // A modify of a name asks first where the entry's agents ran, through
  // the same lookups (#3028), so it is refused there, before anything is
  // written: unwillingToPerform (53), or unavailable (52).
  t.check([LDAP_UNAVAILABLE, LDAP_UNWILLING].indexOf(sock.code) >= 0 &&
    namesOf(k, a.oauth).length === 1,
  '7. and the LDAP modify is refused before anything is written',
  JSON.stringify(sock));
  log.debug('Leaving unreadable().');
}

// Claims that the doors must take, decided in this process's memory as an
// active-active store would decide them: the module's facades, which every
// door asks, forward to an instance whose store is a double.
function activeClaims() {
  log.debug('Entering activeClaims().');
  const claims = require('../ldap/directory_create_claims');
  const DCC = claims.DirectoryCreateClaims;
  const double = new DCC(Object.assign(DCC.defaultDeps(), {
    isActiveActive: function () {
      return true;
    },
    clusterMode: function () {
      return 'active-active';
    },
    loadPersistence: function () {
      return { clusterStore: function () {
        return {};
      }, syncNow: function () {
        return Promise.resolve();
      }, flushWhenReleased: function () {
        return Promise.resolve({});
      } };
    }
  }));
  const real = { active: claims.active, claim: claims.claim };
  claims.active = function () {
    return double.active();
  };
  claims.claim = function (spec) {
    return double.claim(spec);
  };
  log.debug('Leaving activeClaims().');
  return { double: double, restore: function () {
    claims.active = real.active;
    claims.claim = real.claim;
  } };
}

async function raced(t, k, s, operator) {
  log.debug('Entering raced().');
  const { double, restore } = activeClaims();
  try {
    const doors = {
      '/admin-api create': function (name) {
        const fresh = 'aan-race-' + hex();
        return api('create', { identifier: fresh, name: fresh,
          protocols: ['gnap'], 'field.gnapInstanceId': name })
          .then(function (got) {
            return { refused: refusedAs(got, CLASH), said: show(got) };
          });
      },
      'LDAP add': function (name) {
        const fresh = 'aan-race-' + hex();
        return s.add(operator, 'cn=' + fresh + ',' + k.ldap.applicationsDn(),
          { objectclass: ['top', 'applicationProcess'], cn: [fresh],
            appIdentifier: [fresh], gnapInstanceId: [name] })
          .then(function (got) {
            return { refused: got.code === LDAP_CONSTRAINT,
                     said: JSON.stringify(got) };
          });
      },
      'LDAP modify': function (name, a) {
        return s.modify(operator, entryOf(k, a.oauth), 'add',
          'gnapInstanceId', [name]).then(function (got) {
          return { refused: got.code === LDAP_CONSTRAINT,
                   said: JSON.stringify(got) };
        });
      }
    };
    for (const door of Object.keys(doors)) {
      const a = apps(k);
      const name = 'aan-raced-' + hex();
      // ANOTHER WRITER holds the name: claimed, and its application written
      // while it holds it.
      const held = await double.claim({ applicationNames: [name],
        realm: require('../common/realms').currentId(), waitMs: 0 });
      kit.must(held, 'the other writer\'s claim');
      let answeredAt = 0;
      const pending = doors[door](name, a).then(function (got) {
        answeredAt = Date.now();
        return got;
      });
      await new Promise(function (resolve) {
        setTimeout(resolve, 200);
      });
      const waited = answeredAt === 0;
      const winner = 'aan-winner-' + hex();
      kit.must(k.applications.createApplication({ identifier: winner,
        kind: 'gnap-client', name: winner, protocols: ['gnap'],
        fields: { gnapInstanceId: [name] } }), 'the other writer\'s write');
      const releasedAt = Date.now();
      await held.settle(true);
      const got = await pending;
      t.check(waited && answeredAt >= releasedAt && got.refused,
        '8. ' + door + ': it waits for the writer holding the name, and ' +
        'once that one has written it is refused (' + CLASH + ')',
      JSON.stringify({ waited: waited, after: answeredAt - releasedAt,
                       got: got }));
      const holders = k.applications.everyForName(name).concat(
        k.applications.everyForClientId(name)).map((one) => one.identifier);
      t.check(JSON.stringify(holders) === JSON.stringify([winner]),
        '8. ' + door + ': and only the writer that held it has the name',
        JSON.stringify(holders));
    }
  } finally {
    restore();
    log.debug('Leaving raced().');
  }
}

async function givenBack(t, k, s, operator) {
  log.debug('Entering givenBack().');
  const { double, restore } = activeClaims();
  const claims = require('../ldap/directory_create_claims');
  const realm = require('../common/realms').currentId();
  const asked = [];
  const taking = claims.claim;
  claims.claim = function (spec) {
    // An add also claims its DN, which brings no name.
    if ((spec.applicationNames || []).length) {
      asked.push(spec.applicationNames.slice(0));
    }
    return taking(spec);
  };
  // Whether another writer can have the name now, without waiting.
  const free = async function (name) {
    const held = await double.claim({ applicationNames: [name], realm: realm,
                                      waitMs: 0 });
    if (held.ok) {
      await held.settle(false);
    }
    return held.ok;
  };
  const entry = function (fresh, more) {
    return [['objectclass', ['top', 'applicationProcess']], ['cn', [fresh]],
            ['appIdentifier', [fresh]]].concat(more);
  };
  try {
    const a = apps(k);
    const container = k.ldap.applicationsDn();
    for (const type of ['constructor', '__proto__']) {
      const fresh = 'aan-back-' + hex();
      const name = 'aan-back-inst-' + hex();
      asked.length = 0;
      const added = await s.addRows(operator, 'cn=' + fresh + ',' + container,
        entry(fresh, [['gnapInstanceId', [name]], [type, ['x']]]));
      t.check(added.code === LDAP_UNDEFINED_TYPE &&
        !asked.length && !k.applications.get(fresh) && await free(name) &&
        await free(fresh),
      '18. an add naming ' + type + ' is refused (17) and claims no name',
      JSON.stringify([added, asked]));
      asked.length = 0;
      const modified = await s.modifyRows(operator, entryOf(k, a.oauth), [
        ['add', 'gnapInstanceId', [name]], ['add', type, ['x']]]);
      t.check(modified.code === LDAP_UNDEFINED_TYPE && !asked.length &&
        namesOf(k, a.oauth).indexOf(name) < 0,
      '18. a modify naming ' + type + ' is refused (17) and claims nothing',
      JSON.stringify([modified, asked]));
    }
    // Not `__proto__`: the client library does not write such a DN.
    asked.length = 0;
    const renamed = await s.rename(operator, entryOf(k, a.oauth),
      'constructor=x,' + container);
    t.check(renamed.code === LDAP_UNDEFINED_TYPE && !asked.length &&
      !!k.applications.get(a.oauth),
    '18. a rename to constructor= is refused (17) and claims nothing',
    JSON.stringify([renamed, asked]));
    const wrong = 'aan-back-' + hex();
    asked.length = 0;
    const valued = await s.modifyRows(operator, entryOf(k, a.oauth), [
      ['add', 'gnapInstanceId', [wrong]],
      ['replace', 'oauthSubjectType', ['neither']]]);
    t.check(valued.code === LDAP_CONSTRAINT && !asked.length &&
      namesOf(k, a.oauth).indexOf(wrong) < 0,
    '18. a modify whose value the console does not take is refused (19) ' +
      'and claims nothing', JSON.stringify([valued, asked]));
    asked.length = 0;
    const valuedAdd = await s.addRows(operator, 'cn=' + wrong + ',' +
      container, entry(wrong, [['oauthSubjectType', ['neither']]]));
    t.check(valuedAdd.code === LDAP_CONSTRAINT && !asked.length &&
      !k.applications.get(wrong) && await free(wrong),
    '18. and so is an add, which claims no name',
    JSON.stringify([valuedAdd, asked]));
    const clash = 'aan-back-' + hex();
    const clashed = await s.modifyRows(operator, entryOf(k, a.oauth), [
      ['add', 'gnapInstanceId', [clash, a.instance]]]);
    t.check(clashed.code === LDAP_CONSTRAINT && asked.length === 1 &&
      asked[0].indexOf(clash) >= 0 && await free(clash) &&
      await free(a.instance),
    '18. one naming another\'s name is refused inside its claim, which is ' +
      'given back', JSON.stringify([clashed, asked]));
    asked.length = 0;
    const addClash = 'aan-back-' + hex();
    const clashedAdd = await s.addRows(operator, 'cn=' + addClash + ',' +
      container, entry(addClash, [['gnapInstanceId', [a.instance]]]));
    t.check(clashedAdd.code === LDAP_CONSTRAINT && asked.length === 1 &&
      await free(addClash) && await free(a.instance),
    '18. and an add of one the same',
    JSON.stringify([clashedAdd, asked]));
    const twice = 'aan-back-' + hex();
    const first = 'aan-back-' + hex();
    asked.length = 0;
    const both = await s.addRows(operator, 'cn=' + twice + ',' + container,
      entry(twice, [['gnapInstanceId', [first]], ['gnapinstanceid', []]]));
    t.check(both.code === LDAP_SUCCESS && asked.length === 1 &&
      asked[0].indexOf(first) >= 0 && asked[0].indexOf(twice) >= 0,
    '18. an add naming a type twice, once with nothing, claims the value ' +
      'it stores',
    JSON.stringify([both, asked]));
  } finally {
    claims.claim = taking;
    restore();
    log.debug('Leaving givenBack().');
  }
}

async function trimmed(t, k, s, operator) {
  log.debug('Entering trimmed().');
  const fresh = 'aan-trim-' + hex();
  const padded = 'aan-padded-' + hex();
  const got = await s.add(operator, 'cn=' + fresh + ',' +
    k.ldap.applicationsDn(), { objectclass: ['top', 'applicationProcess'],
    cn: [fresh], appIdentifier: [fresh], gnapInstanceId: [' ' + padded +
      ' '] });
  const found = k.applications.everyForName(padded);
  t.check(got.code === LDAP_SUCCESS && found.length === 1 &&
    found[0].identifier === fresh && k.applications.everyForName(' ' +
    padded).length === 1, '9. a GNAP instance identifier stored with spaces ' +
    'is found by the name, trimmed either side', JSON.stringify([got,
    found.map((one) => one.identifier)]));
  log.debug('Leaving trimmed().');
}

// --- a host with rules of its own ----------------------------------------
function bound(k, supervisors) {
  log.debug('Entering bound().');
  const owner = kit.person(k, 'aan-owner-' + hex());
  const a = apps(k);
  kit.must(k.hosts.create(ADMIN, Object.assign({ displayName: 'aan host',
    owners: [owner.dn], application: a.gnap }, supervisors
    ? { supervisors: [kit.person(k, 'aan-watch-' + hex()).dn] } : {})),
  'the host');
  log.debug('Leaving bound().');
  return a;
}

function gate(path, body) {
  log.debug('Entering gate(). ' + path);
  const adminApi = require('../mgmt-api/admin_api');
  const asked = new adminApi.AdminApi(adminApi.AdminApi.defaultDeps());
  const change = asked.securityChangeOf({ method: 'POST', query: {},
    path: path, headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body) });
  log.debug('Leaving gate().');
  return change ? change.kind : null;
}

function securityActs(t, k) {
  log.debug('Entering securityActs().');
  const a = bound(k, true);
  const plain = bound(k, false);
  const acts = [
    ['an add of a GNAP instance identifier', '/applications/add',
     { application: a.gnap, attribute: 'gnapInstanceId',
       value: 'aan-x-' + hex() }],
    ['a removal of one', '/applications/remove',
     { application: a.gnap, attribute: 'gnapInstanceId', value: a.instance }],
    ['an add of an OAuth client id', '/applications/add',
     { application: a.gnap, attribute: 'oauthClientId',
       value: 'aan-c-' + hex() }],
    ['a rename of the identifier', '/applications/set',
     { application: a.gnap, attribute: 'appIdentifier',
       value: 'aan-r-' + hex() }],
    ['the form changing them', '/applications/update-fields',
     { application: a.gnap, present: 'gnapInstanceId',
       'field.gnapInstanceId': 'aan-f-' + hex() }]
  ];
  acts.forEach(function (one) {
    const kind = gate(one[1], one[2]);
    t.check(kind === 'agent-operations', '10. on a host naming Agent ' +
      'Supervisors of its own, ' + one[0] + ' is a Security ' +
      'Administrator\'s act', String(kind));
  });
  t.equal(gate('/applications/update-fields', { application: a.gnap,
    present: 'gnapInstanceId', 'field.gnapInstanceId': a.instance }), null,
  '10. the form sending them back as they are is not');
  t.equal(gate('/applications/add', { application: plain.gnap,
    attribute: 'gnapInstanceId', value: 'aan-y-' + hex() }), null,
  '10. nor is the same add on a host that names none');
  t.equal(gate('/applications/set', { application: a.gnap,
    attribute: 'description', value: 'x' }), null,
  '10. nor another attribute of the bound application');
  log.debug('Leaving securityActs().');
  return { a: a, plain: plain };
}

async function refusedForTwo(t, k, cast) {
  log.debug('Entering refusedForTwo().');
  const dualControl = require('../admin-core/dual_control');
  const on = new dualControl.DualControl(
    dualControl.DualControl.defaultDeps());
  on.on = function () {
    return true;
  };
  const caught = function (operationId, body) {
    return !!on.heldRowFor({ operationId: operationId, body: body });
  };
  const a = cast.a;
  const refusedRows = dualControl.REFUSED.map((one) => one.operationId);
  const heldRows = dualControl.HELD.map((one) => one.operationId);
  const seven = ['setApplicationAttribute', 'addApplicationValue',
    'removeApplicationValue', 'updateApplicationFields', 'createApplication',
    'importApplicationLdif', 'deleteApplication'];
  t.check(seven.every((one) => refusedRows.indexOf(one) >= 0 &&
    heldRows.indexOf(one) < 0), '11. the seven acts on an application\'s ' +
    'names are rows of REFUSED and none of HELD, so no approval can carry ' +
    'one', JSON.stringify(seven.filter((one) =>
    refusedRows.indexOf(one) < 0 || heldRows.indexOf(one) >= 0)));
  t.check(caught('addApplicationValue', { application: a.gnap,
    attribute: 'gnapInstanceId', value: 'aan-h-' + hex() }) &&
    caught('removeApplicationValue', { application: a.gnap,
      attribute: 'gnapInstanceId', value: a.instance }) &&
    caught('setApplicationAttribute', { application: a.gnap,
      attribute: 'oauthClientId', value: 'aan-h-' + hex() }) &&
    caught('updateApplicationFields', { application: a.gnap,
      present: 'gnapInstanceId', 'field.gnapInstanceId': 'aan-h-' + hex() }),
  '11. under two-person approval each change of the names of an ' +
    'application on such a host meets its row');
  t.check(!caught('updateApplicationFields', { application: a.gnap,
    present: 'gnapInstanceId', 'field.gnapInstanceId': a.instance }) &&
    !caught('setApplicationAttribute', { application: a.gnap,
      attribute: 'description', value: 'x' }) &&
    !caught('addApplicationValue', { application: cast.plain.gnap,
      attribute: 'gnapInstanceId', value: 'aan-h-' + hex() }),
  '11. the names sent back, another attribute, and a host naming none do ' +
    'not');
  // Through the wrapper every /admin-api write meets, on an application of
  // its own, so the ones the later parts ask about are as they were.
  const b = bound(k, true);
  const value = 'aan-r-' + hex();
  // gnapInstanceId holds one value, so it is set.
  const add = { application: b.gnap, attribute: 'gnapInstanceId',
                value: value };
  const refused = await underTwo(true, function () {
    return twoPerson('set', add);
  });
  t.check(refusedForHost(refused) &&
    JSON.stringify(namesOf(k, b.gnap)) === JSON.stringify([b.instance]),
  '11. under two-person approval /admin-api refuses the set (400, ' +
    HOST_FIRST + '), naming the host\'s change first, and nothing changes',
  show(refused));
  const other = await underTwo(true, function () {
    return twoPerson('set', { application: b.gnap, attribute: 'description',
                              value: 'aan described' });
  });
  t.check(other.stopped === false, '11. another attribute of it is not ' +
    'refused', show(other));
  const free = await underTwo(false, function () {
    return twoPerson('set', add);
  });
  const ran = free.stopped === false ? await api('set', add) : null;
  t.check(free.stopped === false && !!ran && ran.status === HttpStatus.OK &&
    namesOf(k, b.gnap).indexOf(value) >= 0,
  '11. and with it off the same set runs', JSON.stringify([free.stopped,
    ran && show(ran), namesOf(k, b.gnap)]));
  log.debug('Leaving refusedForTwo().');
}

async function socketActs(t, k, s, cast, operator, security) {
  log.debug('Entering socketActs().');
  const realms = require('../common/realms');
  const mode = require('../common/mode');
  const a = cast.a;
  const here = realms.currentId();
  realms.setOverride(here, 'admin.dualControl', true);
  let moved = null;
  let kept = null;
  try {
    moved = await s.modify(operator, entryOf(k, a.gnap), 'replace',
      'gnapInstanceId', ['aan-s-' + hex()]);
    kept = await s.rename(operator, entryOf(k, a.gnap), 'cn=aan-moved-' +
      hex() + ',' + k.ldap.applicationsDn());
  } finally {
    realms.setOverride(here, 'admin.dualControl', false);
  }
  t.check(moved.code === LDAP_UNWILLING &&
    /two-person/i.test(moved.diagnostic) &&
    JSON.stringify(namesOf(k, a.gnap)) === JSON.stringify([a.instance]),
  '12. under two-person approval an LDAP modify of its names is ' +
    'unwillingToPerform (53) and changes nothing', JSON.stringify([moved,
    namesOf(k, a.gnap), a.instance]));
  t.check(kept.code === LDAP_SUCCESS, '12. and a rename that keeps them is ' +
    'not refused', JSON.stringify(kept));
  const real = mode.authorizesDirectoryWrites;
  mode.authorizesDirectoryWrites = function () {
    return true;
  };
  let writer = null;
  let securityAdmin = null;
  const next = 'aan-v-' + hex();
  try {
    writer = await s.modify(operator, entryOf(k, a.gnap), 'replace',
      'gnapInstanceId', ['aan-w-' + hex()]);
    writer.names = namesOf(k, a.gnap);
    securityAdmin = await s.modify(security, entryOf(k, a.gnap), 'replace',
      'gnapInstanceId', [next]);
  } finally {
    mode.authorizesDirectoryWrites = real;
  }
  t.check(writer.code === LDAP_INSUFFICIENT_ACCESS &&
    JSON.stringify(writer.names) === JSON.stringify([a.instance]),
  '12. where writes are authorized, an Admin Write bind is refused it (50)',
  JSON.stringify([writer, a.instance]));
  t.check(securityAdmin.code === LDAP_SUCCESS &&
    JSON.stringify(namesOf(k, a.gnap)) === JSON.stringify([next]),
  '12. and a Security Administrator\'s bind is not',
  JSON.stringify([securityAdmin, namesOf(k, a.gnap)]));
  log.debug('Leaving socketActs().');
}

// --- an application forgotten and made again ------------------------------
async function remade(t, k, s, operator) {
  log.debug('Entering remade().');
  const realms = require('../common/realms');
  const mode = require('../common/mode');
  const dualControl = require('../admin-core/dual_control');
  const on = new dualControl.DualControl(
    dualControl.DualControl.defaultDeps());
  on.on = function () {
    return true;
  };
  const caught = function (operationId, body) {
    return !!on.heldRowFor({ operationId: operationId, body: body });
  };
  const a = bound(k, true);
  const plain = bound(k, false);
  // The forget, while it is still there.
  t.equal(gate('/applications/forget', { application: a.gnap }),
    'agent-operations', '13. forgetting an application a host with Agent ' +
    'Supervisors of its own names is a Security Administrator\'s act');
  t.check(caught('deleteApplication', { application: a.gnap }),
    '13. and meets its row under two-person approval');
  const refusedForget = await underTwo(true, function () {
    return twoPerson('forget', { application: a.gnap });
  });
  t.check(refusedForHost(refusedForget) && !!k.applications.get(a.gnap),
    '13. which /admin-api refuses (400, ' + HOST_FIRST + '), naming the ' +
    'host\'s change first, and the application stays',
  show(refusedForget));
  t.check(gate('/applications/forget', { application: plain.gnap }) ===
    null && !caught('deleteApplication', { application: plain.gnap }),
  '13. forgetting one a host naming none names is neither');
  // Forgotten, and the host still names it.
  const exported = kit.must(k.applications.exportApplicationLdif(a.gnap, {}),
    'the export');
  const freeForget = await underTwo(false, function () {
    return twoPerson('forget', { application: a.gnap });
  });
  const forgot = freeForget.stopped === false
    ? await api('forget', { application: a.gnap }) : null;
  t.check(freeForget.stopped === false && !!forgot &&
    forgot.status === HttpStatus.OK && !k.applications.get(a.gnap),
  '13. with two-person approval off the same forget runs',
  JSON.stringify([freeForget.stopped, forgot && show(forgot)]));
  const create = { identifier: a.gnap, name: a.gnap, protocols: ['gnap'],
                   'field.gnapInstanceId': 'aan-again-' + hex() };
  t.equal(gate('/applications/create', create), 'agent-operations',
    '13. a create of the same identifier is a Security Administrator\'s act');
  t.check(caught('createApplication', create),
    '13. and meets its row under two-person approval');
  const ldif = { ldif: String(exported.ldif) };
  t.equal(gate('/applications/import-ldif', ldif), 'agent-operations',
    '13. an LDIF import of it is a Security Administrator\'s act');
  t.check(caught('importApplicationLdif', ldif),
    '13. and meets its row under two-person approval');
  const fresh = 'aan-fresh-' + hex();
  const other = { identifier: fresh, name: fresh, protocols: ['gnap'] };
  t.check(gate('/applications/create', other) === null &&
    !caught('createApplication', other),
  '13. a create of an identifier no such host names is neither');
  // Over the socket.
  const dn = 'cn=' + a.gnap + ',' + k.ldap.applicationsDn();
  const entry = { objectclass: ['top', 'applicationProcess'], cn: [a.gnap],
                  appIdentifier: [a.gnap],
                  gnapInstanceId: ['aan-again-' + hex()] };
  const deleting = bound(k, true);
  const here = realms.currentId();
  realms.setOverride(here, 'admin.dualControl', true);
  let added = null;
  let deleted = null;
  try {
    added = await s.add(operator, dn, entry);
    deleted = await s.del(operator, entryOf(k, deleting.gnap));
  } finally {
    realms.setOverride(here, 'admin.dualControl', false);
  }
  t.check(added.code === LDAP_UNWILLING && !k.applications.get(a.gnap),
    '13. under two-person approval an LDAP add of it is unwillingToPerform ' +
    '(53) and adds nothing', JSON.stringify(added));
  t.check(deleted.code === LDAP_UNWILLING &&
    !!k.applications.get(deleting.gnap), '13. and an LDAP delete of one ' +
    'such a host names is too, and deletes nothing', JSON.stringify(deleted));
  const real = mode.authorizesDirectoryWrites;
  mode.authorizesDirectoryWrites = function () {
    return true;
  };
  let writerAdd = null;
  let writerDelete = null;
  try {
    writerAdd = await s.add(operator, dn, entry);
    writerDelete = await s.del(operator, entryOf(k, deleting.gnap));
  } finally {
    mode.authorizesDirectoryWrites = real;
  }
  t.check(writerAdd.code === LDAP_INSUFFICIENT_ACCESS &&
    writerDelete.code === LDAP_INSUFFICIENT_ACCESS &&
    !k.applications.get(a.gnap) && !!k.applications.get(deleting.gnap),
  '13. where writes are authorized, an Admin Write bind is refused both (50)',
  JSON.stringify([writerAdd, writerDelete]));
  realms.setOverride(here, 'admin.dualControl', true);
  let plainDelete = null;
  try {
    plainDelete = await s.del(operator, entryOf(k, plain.gnap));
  } finally {
    realms.setOverride(here, 'admin.dualControl', false);
  }
  t.check(plainDelete.code === LDAP_SUCCESS && !k.applications.get(plain.gnap),
    '13. an LDAP delete of one a host naming none names is not refused',
    JSON.stringify(plainDelete));
  log.debug('Leaving remade().');
}

// --- an OpenID Federation registration -------------------------------------
async function federated(t, k) {
  log.debug('Entering federated().');
  const { double, restore } = activeClaims();
  const oauth2 = require('../oauth-oidc/oauth2');
  const server = oauth2;
  const name = 'https://aan-rp-' + hex() + '.example';
  // The shape `withdrawn_doors.js` registers with.
  const metadata = { redirect_uris: [name + '/cb'], client_name: 'aan' };
  const req = { protocol: 'http', headers: { host: '127.0.0.1' },
                get: function (header) {
                  return String(header).toLowerCase() === 'host'
                    ? '127.0.0.1' : '';
                } };
  try {
    const held = await double.claim({ applicationNames: [name],
      realm: require('../common/realms').currentId(), waitMs: 0 });
    kit.must(held, 'the other writer\'s claim');
    let finished = false;
    const registering = server.registerFederatedClient(req, name, metadata,
      { type: 'automatic', expiresAt: Math.floor(Date.now() / 1000) + 3600,
        trustAnchor: 'https://aan-anchor.example' }).then(function (got) {
      finished = true;
      return got;
    });
    await new Promise(function (resolve) {
      setTimeout(resolve, 200);
    });
    t.check(!finished, '14. an OpenID Federation registration waits while ' +
      'another writer holds its client_id');
    kit.must(k.applications.createApplication({ identifier: 'aan-fed-' +
      hex(), kind: 'gnap-client', protocols: ['gnap'],
      fields: { gnapInstanceId: [name] } }), 'the other writer\'s write');
    held.settle(true);
    const got = await registering;
    const holders = k.applications.everyForName(name).concat(
      k.applications.everyForClientId(name)).map((one) => one.identifier);
    t.check(got && got.ok === false && holders.length === 1 &&
      holders[0].indexOf('aan-fed-') === 0, '14. and once that writer has ' +
      'written it, it is refused, and only the writer has the name',
    JSON.stringify([got, holders]));
  } finally {
    restore();
    log.debug('Leaving federated().');
  }
}

// --- the other ways onto such a host --------------------------------------
async function movedIn(t, k, s, operator) {
  log.debug('Entering movedIn().');
  const realms = require('../common/realms');
  const mode = require('../common/mode');
  const here = realms.currentId();
  // H1: an entry outside, named as the forgotten application, moved in.
  const a = bound(k, true);
  kit.must(k.applications.deleteApplication(a.gnap, { actor: 'the-admin' }),
    'the first application forgotten');
  const outside = 'cn=' + a.gnap + ',' + k.ldap.groupsDn();
  kit.must({ ok: (await s.add(operator, outside, { objectclass: ['top',
    'applicationProcess'], cn: [a.gnap], appIdentifier: [a.gnap],
  gnapInstanceId: ['aan-in-' + hex()] })).code === LDAP_SUCCESS },
  'an entry outside ou=applications');
  // H2: an add with no appIdentifier, which the registry files by its cn.
  const b = bound(k, true);
  kit.must(k.applications.deleteApplication(b.gnap, { actor: 'the-admin' }),
    'the second application forgotten');
  const bare = 'cn=' + b.gnap + ',' + k.ldap.applicationsDn();
  const bareEntry = { objectclass: ['top', 'applicationProcess'],
                      cn: [b.gnap], gnapInstanceId: ['aan-bare-' + hex()] };
  realms.setOverride(here, 'admin.dualControl', true);
  let moved = null;
  let added = null;
  try {
    moved = await s.rename(operator, outside, 'cn=' + a.gnap + ',' +
      k.ldap.applicationsDn());
    added = await s.add(operator, bare, bareEntry);
  } finally {
    realms.setOverride(here, 'admin.dualControl', false);
  }
  t.check(moved.code === LDAP_UNWILLING && !k.applications.get(a.gnap),
    '15. under two-person approval a rename moving an entry into ' +
    'ou=applications as an application such a host names is ' +
    'unwillingToPerform (53), and it stays where it was',
  JSON.stringify(moved));
  t.check(added.code === LDAP_UNWILLING && !k.applications.get(b.gnap),
    '15. and so is an add of one with no appIdentifier, filed under its cn',
    JSON.stringify(added));
  const real = mode.authorizesDirectoryWrites;
  mode.authorizesDirectoryWrites = function () {
    return true;
  };
  let writerMove = null;
  let writerAdd = null;
  try {
    writerMove = await s.rename(operator, outside, 'cn=' + a.gnap + ',' +
      k.ldap.applicationsDn());
    writerAdd = await s.add(operator, bare, bareEntry);
  } finally {
    mode.authorizesDirectoryWrites = real;
  }
  t.check(writerMove.code === LDAP_INSUFFICIENT_ACCESS &&
    !k.applications.get(a.gnap), '15. where writes are authorized, an Admin ' +
    'Write bind is refused the move (50)', JSON.stringify(writerMove));
  t.check(writerAdd.code === LDAP_INSUFFICIENT_ACCESS &&
    !k.applications.get(b.gnap), '15. and the add with no appIdentifier (50)',
  JSON.stringify(writerAdd));
  // H3: a refused delete names the way through.
  const c = bound(k, true);
  const refused = await underTwo(true, function () {
    return twoPerson('forget', { application: c.gnap });
  });
  t.check(refusedForHost(refused) &&
    /Agent Supervisors and operation classes/.test(
      String((refused.body.errors || [])[0])) &&
    !!k.applications.get(c.gnap),
  '15. a refused delete names the way through: change the host first, ' +
    'which a second administrator approves', show(refused));
  log.debug('Leaving movedIn().');
}

// --- an entry with no appIdentifier ---------------------------------------
async function namedByCn(t, k, s, operator) {
  log.debug('Entering namedByCn().');
  const a = apps(k);
  const bare = function (cn) {
    return { objectclass: ['top', 'applicationProcess'], cn: [cn],
             description: ['aan no identifier'] };
  };
  const added = await s.add(operator, 'cn=' + a.instance + ',' +
    k.ldap.applicationsDn(), bare(a.instance));
  t.check(added.code === LDAP_CONSTRAINT &&
    added.diagnostic.indexOf('already names') >= 0,
  '16. an LDAP add with no appIdentifier whose cn is another\'s instance ' +
    'identifier is constraintViolation (19)', JSON.stringify(added));
  const outside = 'cn=' + a.client + ',' + k.ldap.groupsDn();
  kit.must({ ok: (await s.add(operator, outside, bare(a.client))).code ===
    LDAP_SUCCESS }, 'an entry outside ou=applications');
  const moved = await s.rename(operator, outside, 'cn=' + a.client + ',' +
    k.ldap.applicationsDn());
  t.check(moved.code === LDAP_CONSTRAINT &&
    moved.diagnostic.indexOf('already names') >= 0,
  '16. a rename moving one in whose cn is another\'s client id is ' +
    'constraintViolation (19)', JSON.stringify(moved));
  const fresh = 'aan-cn-' + hex();
  const plain = await s.add(operator, 'cn=' + fresh + ',' +
    k.ldap.applicationsDn(), bare(fresh));
  t.check(plain.code === LDAP_SUCCESS, '16. and one with a cn nobody has ' +
    'is added', JSON.stringify(plain));
  log.debug('Leaving namedByCn().');
}

// --- below an application ----------------------------------------------------
async function nested(t, k, s, operator) {
  log.debug('Entering nested().');
  const a = bound(k, true);
  kit.must(k.applications.deleteApplication(a.gnap, { actor: 'the-admin' }),
    'the application forgotten');
  const nest = 'aan-nest-' + hex();
  const nestDn = 'cn=' + nest + ',' + k.ldap.applicationsDn();
  const direct = await s.add(operator, nestDn, { objectclass: ['top',
    'applicationProcess'], cn: [nest], appIdentifier: [nest] });
  t.check(direct.code === LDAP_SUCCESS && !!k.applications.get(nest),
    '17. an LDAP add of a direct child of ou=applications is not refused',
    JSON.stringify(direct));
  const entry = { objectclass: ['top', 'applicationProcess'], cn: [a.gnap],
                  appIdentifier: [a.gnap],
                  gnapInstanceId: ['aan-deep-' + hex()] };
  const below = 'cn=' + a.gnap + ',' + nestDn;
  const added = await s.add(operator, below, entry);
  t.check(added.code === LDAP_NAMING && !k.applications.get(a.gnap),
    '17. an add below an application is namingViolation (64) and adds ' +
    'nothing', JSON.stringify(added));
  const outside = 'cn=' + a.gnap + ',' + k.ldap.groupsDn();
  kit.must({ ok: (await s.add(operator, outside, entry)).code ===
    LDAP_SUCCESS }, 'an entry outside ou=applications');
  const moved = await s.rename(operator, outside, below);
  t.check(moved.code === LDAP_NAMING && !k.applications.get(a.gnap),
    '17. and so is a rename moving an entry below one, which stays where ' +
    'it was', JSON.stringify(moved));
  const nameless = 'cn=aan-nameless-' + hex() + ',' + nestDn;
  const plain = await s.add(operator, nameless, { objectclass: ['top'],
    cn: [nameless.split(',')[0].slice(3)] });
  t.check(plain.code === LDAP_SUCCESS, '17. an entry below one that ' +
    'carries none of an application\'s names is not refused',
  JSON.stringify(plain));
  const namelessCn = nameless.split(',')[0].slice(3);
  const byCnFound = [k.applications.get(namelessCn),
    k.applications.everyForName(namelessCn).length,
    k.applications.everyForClientId(namelessCn).length];
  t.check(!byCnFound[0] && byCnFound[1] === 0 && byCnFound[2] === 0,
    '17. and the registry finds no application by its cn, so no host ' +
    'lookup does', JSON.stringify(byCnFound));
  const named = await s.modify(operator, nameless, 'add',
    'objectclass', ['applicationProcess']);
  const given = await s.modify(operator, nameless, 'add', 'appIdentifier',
    [a.gnap]);
  t.check(named.code === LDAP_SUCCESS && given.code === LDAP_NAMING &&
    !k.applications.get(a.gnap), '17. and a modify giving it one is ' +
    'namingViolation (64)', JSON.stringify([named, given]));
  log.debug('Leaving nested().');
}

async function inside(t) {
  log.debug('Entering inside().');
  require('../common/protocol_stack');
  const k = kit.registers();
  const rbac = require('../admin-ui/admin_rbac');
  await kit.inRealm(k, 'aannames', async function () {
    const operator = kit.person(k, 'aan-operator-' + hex());
    const realm = require('../common/realms').currentId();
    kit.must(rbac.grant(operator.name, 'write', {
      via: 'agent_application_names', actor: 'aan', realm: realm }),
    'Admin Write');
    const security = kit.person(k, 'aan-security-' + hex());
    for (const role of ['write', 'security']) {
      kit.must(rbac.grant(security.name, role, {
        via: 'agent_application_names', actor: 'aan', realm: realm }), role);
    }
    const opened = k.ldap.listen();
    const ready = await opened.whenReady;
    const s = socketOf(k.ldap, ready.port);
    let cast = null;
    const parts = [
      creates, sets, form, imported,
      function socket() {
        return overTheSocket(t, k, s, operator.dn);
      },
      shared,
      function cannotRead() {
        return unreadable(t, k, s, operator.dn);
      },
      function race() {
        return raced(t, k, s, operator.dn);
      },
      function back() {
        return givenBack(t, k, s, operator.dn);
      },
      function trim() {
        return trimmed(t, k, s, operator.dn);
      },
      function acts() {
        cast = securityActs(t, k);
      },
      function two() {
        return refusedForTwo(t, k, cast);
      },
      function overSocket() {
        return socketActs(t, k, s, cast, operator.dn, security.dn);
      },
      function again() {
        return remade(t, k, s, operator.dn);
      },
      function federation() {
        return federated(t, k);
      },
      function intoTheContainer() {
        return movedIn(t, k, s, operator.dn);
      },
      function byCn() {
        return namedByCn(t, k, s, operator.dn);
      },
      function belowOne() {
        return nested(t, k, s, operator.dn);
      }
    ];
    try {
      for (const part of parts) {
        try {
          await part(t, k);
        } catch (e) {
          log.debug('Caught in inside(): ' + ((e && e.message) || e));
          t.check(false, part.name + ' ran to its end', e && e.stack);
        }
      }
    } finally {
      k.ldap.close();
    }
  });
  log.debug('Leaving inside().');
}

function run(t) {
  log.debug('Entering run().');
  ownProcess(t, __filename, 88);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_application_names',
  describe: 'An application\'s names are its own, and on a host with rules ' +
    'of its own a Security Administrator changes them (#3586)',
  run: run,
  inside: inside,
  // The doors, for `client_id_name_claim.js`.
  api: api,
  socketOf: socketOf
};
