// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: dual_control_one_word.js
//
// ===========================================================================
// WHEN A TWO-PERSON ACT GOES THROUGH ON ONE ADMINISTRATOR'S WORD (#3670,
// rcbj 2026-12-30), in process, with `admin.dualControl` on throughout:
//
//   A. DEVELOPMENT MODE: a grant of Admin Write is not held although two
//      people could decide it; the audit row says nobody else approved it
//      and why (STS-ADMIN-1161), and the state reads not in force
//   B. PRODUCT MODE, the default realm with two administrators: it is held
//   C. PRODUCT MODE, the default realm's roster with one administrator, as
//      in a fresh configuration: it runs, recorded STS-ADMIN-0976; with two,
//      it is held
//   D. ANOTHER REALM, its own administrator asking: held in product, because
//      the service's administrators may decide it too; run on one word in
//      development (STS-ADMIN-1161)
//   E. AN ACT THAT TOUCHES A PRODUCT REALM waits, though it is asked in a
//      development one (`asksSecondAdministrator()` over `realm` and `also`)
//   F. THE DIRECTORY'S DOORS: a member added to Admin Write's group over
//      SCIM is refused in product and made in development, recorded
//      STS-ADMIN-1161
//   G. A WRITE THAT TAKES A REALM OUT OF PRODUCT is held, since it would
//      otherwise be the way round every held act, and says so to the
//      approver; a value the write refuses anyway is not held
//   H. A REALM CREATED OUTSIDE PRODUCT MODE, or with the control off or
//      its lifetime changed, is refused while the default realm is in
//      product (STS-ADMIN-1164), and goes on in development
//   E3. #3591'S REFUSALS take the same answer as a hold
//
// Each half fails on its own when the half of the change it covers is
// reverted: A, D's second half, E's first and F's second on the mode check;
// B, C, D's first and E's on the holding that stays.
// ===========================================================================

delete process.env.CONFIG_FILE;

const crypto = require('crypto');

const log = require('bunyan').createLogger({
  name: 'dual_control_one_word',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

const ldap = require('../ldap/ldap_server');
const audit = require('../common/audit');
const config = require('../common/config');
const realms = require('../common/realms');
const rbac = require('../admin-ui/admin_rbac');
const adminApi = require('../mgmt-api/admin_api');
const dualControl = require('../admin-core/dual_control');
const ProtectedFields = require('../common/protected_fields');

const RBAC_ROUTE = '/admin-api/rbac/:action';

function entryFor(route) {
  log.debug("Entering entryFor(). " + route);
  const found = (adminApi.ROUTES || []).filter(function (entry) {
    return entry.method === 'POST' &&
      String(entry.route || entry.path || '') === route;
  })[0] || null;
  log.debug("Leaving entryFor(). " + !!found);
  return found;
}

// The locals the gate writes for a person's token.
function callerOf(name, realm) {
  log.debug("Entering callerOf(). " + name);
  log.debug("Leaving callerOf().");
  return { kind: 'person', name: name, sub: name,
           clientId: 'sts-admin-console', realm: realm || 'default',
           authTime: Math.floor(Date.now() / 1000),
           scopes: ['admin:write'], roles: ['ADMIN_WRITE'] };
}

function requestOf(action, payload, base) {
  log.debug("Entering requestOf(). " + action);
  log.debug("Leaving requestOf().");
  return { method: 'POST', params: { action: action }, query: {},
           headers: { 'content-type': 'application/json' },
           body: JSON.stringify(payload), path: '',
           originalUrl: (base || '/admin-api/rbac/') + action };
}

function responseFor(req, caller) {
  log.debug("Entering responseFor().");
  const captured = { status: 0, text: '' };
  const res = {
    req: req,
    locals: { apiCaller: caller },
    status: function status(code) {
      log.debug("Entering status().");
      captured.status = code;
      log.debug("Leaving status().");
      return res;
    },
    type: function type() {
      log.debug("Entering type().");
      log.debug("Leaving type().");
      return res;
    },
    set: function set() {
      log.debug("Entering set().");
      log.debug("Leaving set().");
      return res;
    },
    send: function send(text) {
      log.debug("Entering send().");
      captured.text = String(text || '');
      log.debug("Leaving send().");
      return res;
    }
  };
  log.debug("Leaving responseFor().");
  return { res: res, captured: captured };
}

// The POST wrapper's step for a grant: whether it answered (held), and how.
function tryGrant(caller, username) {
  log.debug("Entering tryGrant(). " + username);
  const req = requestOf('grant', { username: username, role: 'write' });
  const built = responseFor(req, caller);
  const answered = adminApi.holdForSecondAdministrator(
    entryFor(RBAC_ROUTE), RBAC_ROUTE, req, built.res);
  log.debug("Leaving tryGrant(). " + answered);
  return { answered: answered, status: built.captured.status,
           text: built.captured.text.slice(0, 400) };
}

// The same step for any route's action: whether the gate answered, how,
// and what it said.
function tryAct(caller, route, action, payload) {
  log.debug("Entering tryAct(). " + route + ' ' + action);
  const req = requestOf(action, payload, route.replace(/:action$/, ''));
  const built = responseFor(req, caller);
  const answered = adminApi.holdForSecondAdministrator(
    entryFor(route), route, req, built.res);
  log.debug("Leaving tryAct(). " + answered);
  return { answered: answered, status: built.captured.status,
           text: built.captured.text.slice(0, 600) };
}

function lastSeq() {
  log.debug("Entering lastSeq().");
  let top = 0;
  audit.list().forEach(function (row) {
    top = Math.max(top, Number(row.seq) || 0);
  });
  log.debug("Leaving lastSeq(). " + top);
  return top;
}

// The proceeded rows since a point, carrying one code.
function proceededSince(seq, code) {
  log.debug("Entering proceededSince(). " + code);
  const out = audit.list().filter(function (row) {
    return (Number(row.seq) || 0) > seq &&
      row.action === 'admin.dual-control.proceeded' &&
      row.errorCode === code;
  });
  log.debug("Leaving proceededSince(). " + out.length);
  return out;
}

// A store of the test's own, with the parts the library uses.
function memoryStore() {
  log.debug("Entering memoryStore().");
  const map = new Map();
  log.debug("Leaving memoryStore().");
  return {
    get: function get(key) {
      log.debug("Entering get().");
      log.debug("Leaving get().");
      return map.get(key);
    },
    set: function set(key, value) {
      log.debug("Entering set().");
      map.set(key, value);
      log.debug("Leaving set().");
      return this;
    },
    delete: function del(key) {
      log.debug("Entering del().");
      log.debug("Leaving del().");
      return map.delete(key);
    },
    forEach: function forEach(fn) {
      log.debug("Entering forEach().");
      map.forEach(fn);
      log.debug("Leaving forEach().");
    }
  };
}

function inMode(value) {
  log.debug("Entering inMode(). " + value);
  config.setOverride('global.mode', value);
  log.debug("Leaving inMode().");
}

async function run(t) {
  log.debug("Entering run().");
  const stamp = crypto.randomBytes(3).toString('hex');
  const ann = 'dc3670a' + stamp;
  const ben = 'dc3670b' + stamp;
  const cy = 'dc3670c' + stamp;
  const realmAdmin = 'dc3670r' + stamp;
  const other = 'dc3670' + stamp;
  [ann, ben, cy].forEach(function (name) {
    ldap.createUser(name, { invent: false });
  });
  const modeBefore = config.value('global.mode');
  const controlBefore = config.value('admin.dualControl');
  let made = false;
  try {
    dualControl.resetForTests();
    config.setOverride('admin.dualControl', true);
    rbac.grant(ann, 'write', { via: 'test' });
    rbac.grant(ben, 'write', { via: 'test' });

    // A. DEVELOPMENT MODE, two people who could decide.
    inMode('development');
    const seqA = lastSeq();
    const dev = tryGrant(callerOf(ann), cy);
    const devRows = proceededSince(seqA, 'STS-ADMIN-1161');
    const devState = dualControl.state();
    t.check(dev.answered === false && devRows.length === 1 &&
            devRows[0].actor === ann &&
            /development mode/.test(String(devRows[0].summary)) &&
            dualControl.list().length === 0 &&
            devState.on === true && devState.inForce === false &&
            /development mode/.test(devState.why) &&
            devState.authorities.every(function (one) {
              return one.inForce === false;
            }),
            'A. in development mode the grant is not held though ben ' +
            'could decide it: one audit row, STS-ADMIN-1161, names ann ' +
            'and the reason, and the state reads on but not in force',
            JSON.stringify({ dev: dev, rows: devRows.length,
                             state: devState }).slice(0, 700));

    // B. PRODUCT MODE, the default realm with two administrators.
    inMode('product');
    const seqB = lastSeq();
    const prod = tryGrant(callerOf(ann), cy);
    t.check(prod.answered === true && prod.status === HttpStatus.ACCEPTED &&
            proceededSince(seqB, 'STS-ADMIN-1161').length === 0 &&
            dualControl.list().length === 1 &&
            dualControl.state().authorities.some(function (one) {
              return one.authority === 'ADMIN_WRITE' && one.inForce;
            }),
            'B. in product mode, with ann and ben holding Admin Write in ' +
            'the default realm, the grant is held (202) and nothing says ' +
            'it ran', JSON.stringify(prod));
    dualControl.resetForTests();

    // C. PRODUCT MODE, the default realm's roster as a fresh configuration
    // has it — one administrator — and then with a second. A library of the
    // test's own reads that roster, since this process's default realm
    // holds whatever other files granted.
    const rosterOf = function (names) {
      return function () {
        return { rosterFor: function () {
          return { members: names.map(function (one) {
            return { username: one, kind: 'person', present: true };
          }) };
        } };
      };
    };
    const askOf = function (names) {
      const lib = new dualControl.DualControl(Object.assign(
        dualControl.DualControl.defaultDeps(),
        { requests: memoryStore(), loadRbac: rosterOf(names) }));
      return lib.hold({ row: lib.rowOf('grantAdminRole'),
                        operationId: 'grantAdminRole', route: RBAC_ROUTE,
                        action: 'grant',
                        body: { username: cy, role: 'write' },
                        caller: callerOf(ann), authority: 'ADMIN_WRITE' });
    };
    const seqC = lastSeq();
    const alone = askOf([ann]);
    t.check(alone.held === false && alone.code === 'STS-ADMIN-0976' &&
            proceededSince(seqC, 'STS-ADMIN-0976').length === 1 &&
            proceededSince(seqC, 'STS-ADMIN-1161').length === 0,
            'C1. in product mode, with ann the default realm\'s one ' +
            'administrator, as in a fresh configuration, the grant runs on ' +
            'her word, recorded STS-ADMIN-0976', JSON.stringify(alone));
    const seqC2 = lastSeq();
    const two = askOf([ann, ben]);
    t.check(two.held === true && two.request && two.request.id &&
            proceededSince(seqC2, 'STS-ADMIN-0976').length === 0,
            'C2. with ben beside her in that roster, it is held',
            JSON.stringify(two).slice(0, 300));

    // D. ANOTHER REALM: its own administrator, and the service's.
    realms.create({ id: other, name: other });
    made = true;
    const there = realms.get(other);
    const inOther = function (fn) {
      return realms.run(there, fn);
    };
    inOther(function () {
      config.setOverride('admin.dualControl', true);
      config.setOverride('global.mode', 'product');
      ldap.createUser(realmAdmin, { invent: false });
      ldap.createUser(cy, { invent: false });
      rbac.grant(realmAdmin, 'write', { via: 'test' });
    });
    const realmProd = inOther(function () {
      const seqD = lastSeq();
      const out = tryGrant(callerOf(realmAdmin, other), cy);
      out.pending = dualControl.list().length;
      out.rows = proceededSince(seqD, 'STS-ADMIN-0976').length;
      return out;
    });
    t.check(realmProd.answered === true &&
            realmProd.status === HttpStatus.ACCEPTED &&
            realmProd.pending === 1 && realmProd.rows === 0,
            'D1. in a product realm whose one administrator asks, the act ' +
            'is held: the service\'s administrators may decide it, so ' +
            'there are always two', JSON.stringify(realmProd));
    inOther(function () {
      dualControl.resetForTests();
      config.setOverride('global.mode', 'development');
    });
    // The audit log is the realm's own.
    const realmDev = inOther(function () {
      const seqD2 = lastSeq();
      const out = tryGrant(callerOf(realmAdmin, other), cy);
      out.pending = dualControl.list().length;
      out.rows = proceededSince(seqD2, 'STS-ADMIN-1161').length;
      return out;
    });
    t.check(realmDev.answered === false && realmDev.pending === 0 &&
            realmDev.rows === 1,
            'D2. in a development realm the same act runs on its ' +
            'administrator\'s word, recorded STS-ADMIN-1161',
            JSON.stringify(realmDev));

    // E. AN ACT THAT TOUCHES A PRODUCT REALM waits wherever it is asked.
    inMode('development');
    inOther(function () {
      config.setOverride('global.mode', 'product');
    });
    const touches = {
      none: dualControl.asksSecondAdministrator({}),
      runsThere: dualControl.asksSecondAdministrator({ realm: other }),
      alsoThere: dualControl.asksSecondAdministrator({ also: other }),
      gone: dualControl.asksSecondAdministrator({ realm: 'nx' + stamp })
    };
    // The one answer a path that refuses instead of holding asks (#3591).
    touches.oneWordHere = dualControl.runsOnOneWord({}, [ben]);
    touches.oneWordThere = dualControl.runsOnOneWord({ realm: other },
                                                     [ben]);
    inMode('product');
    touches.oneWordAlone = dualControl.runsOnOneWord({}, []);
    touches.oneWordTwo = dualControl.runsOnOneWord({}, [ben]);
    inMode('development');
    t.check(touches.oneWordHere === true && touches.oneWordThere === false &&
            touches.oneWordAlone === true && touches.oneWordTwo === false,
            'E2. runsOnOneWord() is yes in development and for a lone ' +
            'administrator in product, and no for an act touching a ' +
            'product realm or with somebody else to decide it',
            JSON.stringify(touches));
    // E3. THE REFUSALS THAT STAND IN FOR A HOLD (#3591's rows, an agent
    // host's application act) take the same answer: refusesForSecond() is
    // runsOnOneWord()'s negation, and hold() reaches it only after both.
    const lib = new dualControl.DualControl(
      dualControl.DualControl.defaultDeps());
    const appRow = lib.rowOf('deleteApplication');
    const askApp = function (approvers) {
      lib.decidersOf = function () {
        return approvers;
      };
      return lib.hold({ row: appRow, operationId: 'deleteApplication',
        route: '/admin-api/applications/:action', action: 'forget',
        body: { application: 'dc3670-app' + stamp },
        caller: callerOf(ann), authority: 'SECURITY_ADMIN' });
    };
    inMode('development');
    const apps = { dev: askApp([ben]),
                   devSays: lib.refusesForSecond({}, [ben]) };
    inMode('product');
    apps.alone = askApp([]);
    apps.aloneSays = lib.refusesForSecond({}, []);
    apps.two = askApp([ben]);
    apps.twoSays = lib.refusesForSecond({}, [ben]);
    inMode('development');
    t.check(!!appRow && dualControl.REFUSED.indexOf(appRow) >= 0 &&
            apps.dev.refused !== true && apps.dev.code === 'STS-ADMIN-1161' &&
            apps.alone.refused !== true &&
            apps.alone.code === 'STS-ADMIN-0976' &&
            apps.two.refused === true && apps.two.code === 'STS-AGENT-1047' &&
            apps.devSays === false && apps.aloneSays === false &&
            apps.twoSays === true,
            'E3. an agent host\'s application act, a refusal standing in ' +
            'for a hold, is not refused in development nor for a lone ' +
            'administrator in product, and is refused (STS-AGENT-1047) ' +
            'with somebody else to decide it; refusesForSecond() says the ' +
            'same', JSON.stringify(apps).slice(0, 700));
    t.check(touches.none === false && touches.runsThere === true &&
            touches.alsoThere === true && touches.gone === true,
            'E. in the development default realm an act asks nobody else, ' +
            'and one that runs in, or is also decided in, a product ' +
            'realm, or names a realm that is not there, waits',
            JSON.stringify(touches));

    // G. LEAVING PRODUCT MODE is held, or it would be the way round all of
    // it; entering it, or writing it as it is, is not.
    inMode('product');
    const modeWrite = function (body, operationId) {
      return !!dualControl.heldRowFor({ operationId: operationId ||
        'setSetting', route: '/admin-api/config/:action', body: body });
    };
    const writes = {
      toDevelopment: modeWrite({ key: 'global.mode',
                                 value: 'development' }),
      reset: modeWrite({ reset: 'global.mode' }),
      many: modeWrite({ 'global.mode': 'development' }, 'setSettings'),
      asItIs: modeWrite({ key: 'global.mode', value: 'product' }),
      toProduct: modeWrite({ key: 'global.mode', value: 'product' },
                           'setSettings')
    };
    t.check(writes.toDevelopment && writes.reset && writes.many &&
            !writes.asItIs && !writes.toProduct,
            'G. with the control on, a write that takes the realm out of ' +
            'product mode is held, one that leaves it in product is not',
            JSON.stringify(writes));
    // A value the write itself refuses is refused at once by its handler,
    // never held for an approval that could only end in that refusal.
    const badValues = {
      capital: modeWrite({ key: 'global.mode', value: 'Development' }),
      nonsense: modeWrite({ 'global.mode': 'staging' }, 'setSettings')
    };
    t.check(!badValues.capital && !badValues.nonsense,
            'G2. a value global.mode does not take ("Development", ' +
            '"staging") is not held', JSON.stringify(badValues));
    // The approver is told what they would be agreeing to.
    dualControl.resetForTests();
    const told = tryAct(callerOf(ann), '/admin-api/config/:action', 'set',
                        { key: 'global.mode', value: 'development' });
    const toldRow = dualControl.list()[0] || {};
    t.check(told.answered === true && told.status === HttpStatus.ACCEPTED &&
            /out of product mode/.test(String(toldRow.what)) &&
            /no second administrator/.test(String(toldRow.what)),
            'G3. the held switch says it takes the realm out of product ' +
            'mode, after which nobody else is asked',
            JSON.stringify({ told: told, what: toldRow.what }).slice(0, 600));
    dualControl.resetForTests();

    // H. A REALM BORN OUTSIDE PRODUCT MODE (rcbj 2026-12-30): with the
    // default realm in product it is refused, and made in product it is
    // not; a value the create refuses anyway is left to it; with the
    // default realm in development it runs on one word.
    const REALMS_ROUTE = '/admin-api/realms/:action';
    const born = 'dc3670n' + stamp;
    const create = function (overrides) {
      return tryAct(callerOf(ann), REALMS_ROUTE, 'create',
                    overrides ? { id: born, overrides: overrides }
                      : { id: born });
    };
    inMode('product');
    const seqH = lastSeq();
    const births = {
      development: create({ 'global.mode': 'development' }),
      spaced: create({ ' global.mode ': 'development' }),
      product: create({ 'global.mode': 'product' }),
      inherited: create(null),
      invalid: create({ 'global.mode': 'Development' })
    };
    const refusedRows = audit.list().filter(function (row) {
      return (Number(row.seq) || 0) > seqH &&
        row.errorCode === 'STS-ADMIN-1164';
    });
    t.check(births.development.answered === true &&
            births.development.status === HttpStatus.BAD_REQUEST &&
            /outside product mode/.test(births.development.text) &&
            /setRealmSetting/.test(births.development.text) &&
            births.spaced.answered === true &&
            refusedRows.length === 2 && refusedRows[0].actor === ann &&
            dualControl.list().length === 0 && !realms.get(born),
            'H1. in product, with ben able to decide, a realm created in ' +
            'development is refused (STS-ADMIN-1164), says how to do it ' +
            'with a second administrator, and is not made',
            JSON.stringify({ births: births, rows: refusedRows.length })
              .slice(0, 900));
    // H4. ANY OVERRIDE THE CONTROL HOLDS ON A REALM THAT EXISTS, not only
    // the mode: its off switch, its lifetime.
    const seqH4 = lastSeq();
    const undone = {
      off: create({ 'admin.dualControl': false }),
      offText: create({ 'admin.dualControl': 'false' }),
      lifetime: create({ 'admin.dualControlLifetimeHours': 48 }),
      on: create({ 'admin.dualControl': true }),
      unrelated: create({ 'saml.organizationName': 'Acme' })
    };
    const undoneRows = audit.list().filter(function (row) {
      return (Number(row.seq) || 0) > seqH4 &&
        row.errorCode === 'STS-ADMIN-1164';
    });
    t.check(undone.off.answered === true &&
            undone.off.status === HttpStatus.BAD_REQUEST &&
            undone.offText.answered === true &&
            undone.lifetime.answered === true &&
            undone.on.answered === false &&
            undone.unrelated.answered === false &&
            undoneRows.length === 3 && !realms.get(born),
            'H4. a realm created with two-person approval off, or its ' +
            'lifetime changed, is refused the same way; one with it on, or ' +
            'with another override, is not',
            JSON.stringify(undone).slice(0, 700));
    t.check(births.product.answered === false &&
            births.inherited.answered === false &&
            births.invalid.answered === false,
            'H2. one created in product, or reading the product default ' +
            'realm\'s mode, goes on; so does a value the create refuses ' +
            'itself', JSON.stringify(births).slice(0, 600));
    inMode('development');
    const seqH3 = lastSeq();
    const devBirth = create({ 'global.mode': 'development' });
    t.check(devBirth.answered === false &&
            proceededSince(seqH3, 'STS-ADMIN-1161').length === 1,
            'H3. with the default realm in development, it goes on, ' +
            'recorded STS-ADMIN-1161', JSON.stringify(devBirth));

    // F. THE DIRECTORY'S DOORS: SCIM adding a member to Admin Write's group.
    const groupDn = ldap.groupDnFor(String(config.value('admin.writeGroup')));
    const overScim = function () {
      const kept = ldap.readGroupEntry(groupDn);
      const members = [].concat(kept.attributes.member || [])
        .concat(['uid=' + cy + ',' + ldap.usersDn()]);
      return ProtectedFields.as({ door: 'scim', who: 'dc3670-scim',
        holdsAdminWrite: function () {
          return true;
        } }, function () {
        return ldap.writeGroupEntry(groupDn, { cn: [String(config.value(
          'admin.writeGroup'))], objectClass: ['top', 'groupOfNames'],
        member: members });
      });
    };
    inMode('product');
    const scimProd = overScim();
    t.check(scimProd.ok === false &&
            scimProd.reason === 'two-person-approval' &&
            !rbac.rolesOf(cy).write,
            'F1. in product mode SCIM may not add a member to Admin ' +
            'Write\'s group', JSON.stringify(scimProd).slice(0, 300));
    inMode('development');
    const seqF = lastSeq();
    const scimDev = overScim();
    const scimRows = proceededSince(seqF, 'STS-ADMIN-1161');
    t.check(scimDev.ok !== false && !!rbac.rolesOf(cy).write &&
            scimRows.length === 1 && scimRows[0].protocol === 'SCIM' &&
            scimRows[0].actor === 'dc3670-scim' &&
            (scimRows[0].detail || {}).door === 'SCIM',
            'F2. in development mode the member is added, and the audit ' +
            'log says once, naming SCIM and its caller, that nobody else ' +
            'approved it (STS-ADMIN-1161)',
            JSON.stringify({ written: scimDev, rows: scimRows })
              .slice(0, 600));
  } finally {
    if (made) {
      realms.remove(other);
    }
    if (realms.get('dc3670n' + stamp)) {
      realms.remove('dc3670n' + stamp);
    }
    rbac.revoke(cy, 'write', { via: 'test' });
    config.setOverride('admin.dualControl', controlBefore === true);
    if (modeBefore) {
      config.setOverride('global.mode', modeBefore);
    } else {
      config.clearOverride('global.mode');
    }
    dualControl.resetForTests();
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'dual_control_one_word',
  describe: 'two-person acts on one administrator\'s word: development ' +
            'mode, product mode, a default realm with one administrator ' +
            'and with two, and another realm (#3670)',
  run: run
};
