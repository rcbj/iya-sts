// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';
// ===========================================================================
// AN OPERATION THAT REFUSES AFTER IT HAS WRITTEN IS ROLLED BACK BY ITS UNIT
// (#1590 P8, ASVS 5.0.0 2.3.3).
//
// Five operations undid their own earlier step by hand when a later one
// failed: SCIM's create (STS-SCIM-0010 after the entry was written), a
// service account that could not be flagged (STS-SVCACCT-0069), an LDIF
// import whose secrets would not be written (STS-REG-0352), a product
// realm whose administrator got no password (STS-ADMIN-0998), and a
// registration that did not finish. Each now asks its unit first
// (`writeScope.undoOperation()`), and undoes by hand only where the unit
// cannot. The tests of the hand path (`admin_typed_password_temporary.js`,
// `application_ldif.js`, `scim.js`) call the actions with no unit open and
// keep passing through it; this file runs the same refusals INSIDE a unit,
// in a child process on the ldif store (the directory's before-images come
// from the store's shadow, which the memory mode does not keep):
//
//   A. the helper: no unit, units off, a key this unit did not write, a
//      tag it does not hold — false, and the unit commits; a key it
//      created — true, the answer stands, and the unit's end undoes it.
//   B. a service account that cannot be flagged: refused as before, the
//      person gone at the unit's end, and no hand delete
//      (`ldap.deletePerson` is not called).
//   C. a product realm whose administrator cannot be given a password:
//      refused as before, the realm gone at the unit's end, removed by its
//      creation's own compensation and not by `realms.remove()`.
//   D. an LDIF import whose secrets cannot be written: refused as before,
//      the application and its policy gone, and no `application.delete`
//      compensation row (the unit writes its rollback row instead).
//   E. a SCIM create refused after the entry was written, over HTTP
//      through the barrier: 400 as before, the person gone, no delete.
//
// The registration's undo (`Registration.compensate()`) is the same call
// with the same key and is held by A.
// ===========================================================================

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({
  name: 'unit_retires_compensations',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

function childMain() {
  /* eslint-disable no-console */
  const ROOT_DIR = process.env.URC_ROOT;
  const OUT = process.env.URC_OUT;
  const http = require('http');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }
  function call(port, method, urlPath, headers, body) {
    return new Promise(function (resolve) {
      const data = body === undefined ? null
        : Buffer.from(JSON.stringify(body));
      const head = Object.assign({ accept: 'application/scim+json' },
                                 headers);
      if (data) {
        head['content-type'] = 'application/scim+json';
        head['content-length'] = String(data.length);
      }
      const req = http.request({ host: '127.0.0.1', port: port,
                                 method: method, path: urlPath,
                                 headers: head }, function (res) {
        let raw = '';
        res.on('data', function (d) { raw += d; });
        res.on('end', function () {
          resolve({ status: res.statusCode, raw: raw });
        });
      });
      req.on('error', function (e) {
        resolve({ status: 0, raw: String(e && e.message) });
      });
      if (data) {
        req.write(data);
      }
      req.end();
    });
  }
  const settle = function () {
    return new Promise(function (r) { setTimeout(r, 50); });
  };

  (async function () {
    require(ROOT_DIR + '/common/protocol_stack');
    const app = require(ROOT_DIR + '/common/app');
    const config = require(ROOT_DIR + '/common/config');
    const realms = require(ROOT_DIR + '/common/realms');
    const persistence = require(ROOT_DIR + '/persistence/persistence');
    const writeScope = require(ROOT_DIR + '/persistence/write_scope');
    const ldap = require(ROOT_DIR + '/ldap/ldap_server');
    const errorCodes = require(ROOT_DIR + '/common/error_codes');
    const credentials = require(ROOT_DIR + '/common/credentials');
    const serviceAccounts = require(ROOT_DIR + '/common/service_accounts');
    const applications = require(ROOT_DIR + '/common/applications');
    const actions = require(ROOT_DIR + '/admin-core/admin_actions');
    const audit = require(ROOT_DIR + '/common/audit');
    const scimMap = require(ROOT_DIR + '/scim/scim_map');
    const HttpStatus = require(ROOT_DIR + '/common/http_status');
    await persistence.start();
    config.setOverride('adminApi.authRequired', false);
    const stamp = String(process.pid);
    const context = { via: 'api', actor: 'urc-tester' };
    const undone = function () {
      return writeScope.unitStats().undoneByUnit;
    };
    const dnOf = function (name) {
      const found = ldap.objectFor(name);
      return found && found.entry ? found.entry.dn : '';
    };
    // The dormant-account review's rows naming a user (#2934): filed by a
    // watcher in a promise job after the create, which outlived a
    // savepoint's rollback before #2937.
    const accountReview = require(ROOT_DIR + '/common/account_review');
    const reviewRowsOf = function (name) {
      const found = [];
      accountReview.store.forEach(function (row) {
        if (row && String(row.username) === name) {
          found.push(row);
        }
      });
      return found.length;
    };
    const rolledBackRows = function () {
      return audit.list().filter(function (row) {
        return row.action === 'persistence.unit-rolled-back';
      }).length;
    };
    // Every hand delete of a person, counted: the unit's path makes none.
    let personDeletes = 0;
    const realDelete = ldap.deletePerson;
    ldap.deletePerson = function () {
      personDeletes += 1;
      return realDelete.apply(ldap, arguments);
    };

    // --- A. the helper ------------------------------------------------------
    note(writeScope.undoOperation('no unit', [['d', 'cn=x']]) === false,
         'A1. with no unit open nothing is done, and the caller undoes');
    const A2 = 'urc-a2-' + stamp;
    let a2 = null;
    const before2 = undone();
    await writeScope.unit('urc A2', function () {
      ldap.createUser(A2, { invent: false });
      a2 = writeScope.undoOperation('the test refused it',
                                    [['d', dnOf(A2)]]);
      return a2;
    });
    await settle();
    note(a2 === true && !dnOf(A2) && undone() === before2 + 1,
         'A2. a key this unit created: true, and the unit\'s end undoes it',
         JSON.stringify({ a2: a2, still: dnOf(A2) }));
    const A3 = 'urc-a3-' + stamp;
    ldap.createUser(A3, { invent: false });
    const A3B = 'urc-a3b-' + stamp;
    let a3 = null;
    await writeScope.unit('urc A3', function () {
      ldap.createUser(A3B, { invent: false });
      a3 = writeScope.undoOperation('the test refused it',
                                    [['d', dnOf(A3)]]);
      return a3;
    });
    await settle();
    note(a3 === false && !!dnOf(A3B),
         'A3. a key this unit did not write: false, and the unit commits',
         JSON.stringify({ a3: a3 }));
    let a4 = null;
    const A4 = 'urc-a4-' + stamp;
    await writeScope.unit('urc A4', function () {
      ldap.createUser(A4, { invent: false });
      a4 = writeScope.undoOperation('the test refused it',
                                    [['d', dnOf(A4)]], ['no such tag']);
      return a4;
    });
    await settle();
    note(a4 === false && !!dnOf(A4),
         'A4. a compensation the unit does not hold: false, and it commits');
    config.setOverride('persistence.atomicUnits', false);
    let a5 = null;
    const A5 = 'urc-a5-' + stamp;
    try {
      await writeScope.unit('urc A5', function () {
        ldap.createUser(A5, { invent: false });
        a5 = writeScope.undoOperation('the test refused it',
                                      [['d', dnOf(A5)]]);
        return a5;
      });
    } finally {
      config.clearOverride('persistence.atomicUnits');
    }
    note(a5 === false && !!dnOf(A5),
         'A5. persistence.atomicUnits off: false, the caller undoes');

    // --- B. a service account that cannot be flagged ------------------------
    const B = 'urc-sa-' + stamp;
    const realSet = serviceAccounts.set;
    serviceAccounts.set = function (name) {
      if (name === B) {
        return { ok: false, errors: ['refused by the test'] };
      }
      return realSet.apply(serviceAccounts, arguments);
    };
    const deletesB = personDeletes;
    const beforeB = undone();
    let made = null;
    try {
      made = await writeScope.unit('urc B', function () {
        return actions.usersAction({ action: 'create', username: B,
          invent: false, serviceAccount: 'on', owners: [dnOf(A3)],
          credential: 'generate',
          attributes: { cn: 'urc', sn: 'service' } }, context);
      });
    } finally {
      serviceAccounts.set = realSet;
    }
    await settle();
    note(made && made.ok === false &&
         errorCodes.codeOf(made) === 'STS-SVCACCT-0069' &&
         /Nobody was created/.test((made.errors || []).join(' ')),
         'B1. a service account that cannot be flagged is refused as before',
         JSON.stringify(made));
    note(!dnOf(B) && personDeletes === deletesB && undone() === beforeB + 1,
         'B2. the person is gone at the unit\'s end, undone by the unit, ' +
         'with no hand delete', JSON.stringify({ still: dnOf(B),
           deletes: personDeletes - deletesB, undone: undone() - beforeB }));

    // --- C. a product realm whose administrator gets no password -----------
    config.setOverride('global.mode', 'product');
    const C = 'urcr' + stamp;
    const realSetPassword = credentials.setPassword;
    credentials.setPassword = function () {
      return { ok: false, errors: ['refused by the test'] };
    };
    let handRemoves = 0;
    const realRemove = realms.remove;
    realms.remove = function () {
      handRemoves += 1;
      return realRemove.apply(realms, arguments);
    };
    const beforeC = undone();
    let realmMade = null;
    try {
      realmMade = await writeScope.unit('urc C', function () {
        return actions.realmsAction({ action: 'create', id: C, name: C },
                                    context);
      });
    } finally {
      credentials.setPassword = realSetPassword;
      realms.remove = realRemove;
      config.clearOverride('global.mode');
    }
    await settle();
    note(realmMade && realmMade.ok === false &&
         errorCodes.codeOf(realmMade) === 'STS-ADMIN-0998',
         'C1. a product realm whose administrator cannot be given a ' +
         'password is refused as before', JSON.stringify(realmMade));
    note(!realms.get(C) && handRemoves === 0 && undone() === beforeC + 1,
         'C2. the realm is gone at the unit\'s end, removed by its ' +
         'creation\'s compensation, not by hand',
         JSON.stringify({ still: !!realms.get(C), handRemoves: handRemoves }));
    if (realms.get(C)) {
      realRemove(C);
    }

    // --- D. an LDIF import whose secrets cannot be written -----------------
    const APP = 'urc-app-' + stamp;
    const HALF = APP + '-half';
    applications.createApplication({ identifier: APP, name: 'URC probe',
      protocols: ['oauth2'],
      fields: { oauthClientId: APP,
                oauthClientSecret: 'urc-secret-0123456789abcdef-' + stamp,
                oauthRedirectUri: 'https://urc.example.com/cb',
                oauthTokenEndpointAuthMethod: 'client_secret_basic' } });
    const exported = await actions.applicationsAction(
      { action: 'export-ldif', application: APP, credentials: 'on' }, [], {});
    const fullText = (exported && exported.ldif) || '';
    const real = applications.directoryInstalled();
    const refusing = Object.assign({}, real, {
      writeApplication: function (identifier, attributes, how) {
        if (identifier === HALF && attributes &&
            [].concat(attributes.oauthClientSecret || []).length) {
          return false;
        }
        return real.writeApplication(identifier, attributes, how);
      }
    });
    const rowsBefore = audit.list ? audit.list().length : 0;
    const beforeD = undone();
    applications.setDirectory(refusing);
    let half = null;
    try {
      half = await writeScope.unit('urc D', function () {
        return actions.applicationsAction({ action: 'import-ldif',
          ldif: fullText.split(APP).join(HALF) }, [], {});
      });
    } finally {
      applications.setDirectory(real);
    }
    await settle();
    note(half && half.ok === false &&
         errorCodes.codeOf(half) === 'STS-REG-0352' &&
         /Nothing was imported/.test((half.errors || []).join(' ')),
         'D1. a file whose secrets cannot be written is refused as before',
         JSON.stringify(half));
    const fgaLeft = require(ROOT_DIR + '/xacml/xacml_store').fgaPolicies()
      .filter(function (row) {
        return row.application === HALF;
      });
    const compensationRows = (audit.list ? audit.list() : [])
      .slice(rowsBefore).filter(function (row) {
        return row && row.action === 'application.delete';
      });
    note(!applications.get(HALF) && fgaLeft.length === 0 &&
         compensationRows.length === 0 && undone() === beforeD + 1,
         'D2. the application and its policy are gone, undone by the unit ' +
         'and not by a hand delete', JSON.stringify({
           still: !!applications.get(HALF), policies: fgaLeft.length,
           deletes: compensationRows.length, undone: undone() - beforeD }));

    // --- E. a SCIM create refused after the entry was written --------------
    const server = http.createServer(app);
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const port = server.address().port;
    ldap.createUser('urc-scim-caller', { invent: false });
    const E = 'urc-scim-' + stamp;
    const realFrom = scimMap.fromScimUser;
    scimMap.fromScimUser = function (data) {
      const out = realFrom.apply(scimMap, arguments);
      if (data && data.userName === E) {
        out.errors = out.errors.concat(['refused by the test']);
      }
      return out;
    };
    const deletesE = personDeletes;
    const beforeE = undone();
    const auditE = rolledBackRows();
    let scim = null;
    try {
      scim = await call(port, 'POST', '/scim/v2/Users', {
        authorization: 'Basic ' +
          Buffer.from('urc-scim-caller:anything').toString('base64') },
        { schemas: ['urn:ietf:params:scim:schemas:core:2.0:User'],
          userName: E });
    } finally {
      scimMap.fromScimUser = realFrom;
    }
    await settle();
    note(scim && scim.status === HttpStatus.BAD_REQUEST,
         'E1. a SCIM create refused after the entry was written is a 400 ' +
         'as before', scim && (scim.status + ' ' + scim.raw.slice(0, 300)));
    note(!dnOf(E) && personDeletes === deletesE && undone() === beforeE + 1,
         'E2. the person is gone, undone by the request\'s unit, with no ' +
         'hand delete', JSON.stringify({ still: dnOf(E),
           deletes: personDeletes - deletesE, undone: undone() - beforeE }));
    note(reviewRowsOf(E) === 0,
         'E3. and no dormant-account review row names them: what the ' +
         'create set off went with it (#2934)',
         JSON.stringify({ rows: reviewRowsOf(E) }));
    note(rolledBackRows() === auditE + 1,
         'E4. the undone create is on the audit log once ' +
         '(persistence.unit-rolled-back), as when it was its request\'s ' +
         'unit', JSON.stringify({ rows: rolledBackRows() - auditE }));
    // --- F. a SCIM Bulk: one refused create undoes only itself ------------
    // RFC 7644 section 3.7 answers each operation on its own; the review of
    // #2933 found a Bulk of a, b, c with b refused after its write answered
    // a and c 201 and then lost both, the whole Bulk being one unit.
    const F = ['urc-bulk-a-' + stamp, 'urc-bulk-b-' + stamp,
               'urc-bulk-c-' + stamp];
    scimMap.fromScimUser = function (data) {
      const out = realFrom.apply(scimMap, arguments);
      if (data && data.userName === F[1]) {
        out.errors = out.errors.concat(['refused by the test']);
      }
      return out;
    };
    let bulk = null;
    try {
      bulk = await call(port, 'POST', '/scim/v2/Bulk', {
        authorization: 'Basic ' +
          Buffer.from('urc-scim-caller:anything').toString('base64') },
        { schemas: ['urn:ietf:params:scim:api:messages:2.0:BulkRequest'],
          Operations: F.map(function (name, i) {
            return { method: 'POST', path: '/Users', bulkId: 'op' + i,
                     data: { schemas: [
                       'urn:ietf:params:scim:schemas:core:2.0:User'],
                             userName: name } };
          }) });
    } finally {
      scimMap.fromScimUser = realFrom;
    }
    await settle();
    let statuses = [];
    try {
      statuses = (JSON.parse(bulk.raw).Operations || []).map(function (op) {
        return String(op.status);
      });
    } catch (e) {
      statuses = ['unreadable: ' + ((e && e.message) || e)];
    }
    note(bulk && bulk.status === HttpStatus.OK &&
         statuses.join(',') === [HttpStatus.CREATED, HttpStatus.BAD_REQUEST,
                                 HttpStatus.CREATED].join(','),
         'F1. a Bulk of three creates, the second refused after its write, ' +
         'answers 201, 400, 201', JSON.stringify({ status: bulk.status,
           statuses: statuses, raw: String(bulk.raw).slice(0, 400) }));
    note(!!dnOf(F[0]) && !dnOf(F[1]) && !!dnOf(F[2]),
         'F2. AND THE TWO IT ANSWERED 201 STAND: only the refused one is ' +
         'undone', JSON.stringify(F.map(dnOf)));
    note(reviewRowsOf(F[0]) === 1 && reviewRowsOf(F[1]) === 0 &&
         reviewRowsOf(F[2]) === 1,
         'F3. the dormant-account review files the two that stand and not ' +
         'the one undone (#2934)', JSON.stringify(F.map(reviewRowsOf)));
    server.close();

    // --- G. an attempt's count stands when its operation is undone ---------
    // The review of #2933: a registration refused after its write is undone
    // by its unit, and the failed attempt it counted afterwards went with it.
    const signupsMod = require(ROOT_DIR + '/authn/registration_signups');
    const signups = new signupsMod.RegistrationSignups(
      signupsMod.RegistrationSignups.defaultDeps());
    const minted = signups.mint('urc-g-' + stamp + '@example.test');
    const G = 'urc-g-' + stamp;
    let attempts = null;
    await writeScope.unit('urc G', async function () {
      ldap.createUser(G, { invent: false });
      writeScope.undoOperation('the test refused it', [['d', dnOf(G)]]);
      const opened = await signups.open(minted.token);
      await signups.failed(opened);
    });
    await settle();
    const rows = signupsMod.testOnlyRows ? signupsMod.testOnlyRows() : null;
    const row = (rows || []).filter(function (one) {
      return one.key === minted.digest;
    }).map(function (one) {
      return one.row;
    })[0];
    attempts = row ? row.attempts : null;
    note(!dnOf(G) && attempts === 1,
         'G1. the entry is undone and the failed attempt still counts ' +
         '(1)', JSON.stringify({ still: dnOf(G), attempts: attempts }));

    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    findings.push({ ok: false, what: 'the child ran to the end',
                    detail: String((e && e.stack) || e) });
    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

async function run(t) {
  log.debug("Entering run().");
  const out = path.join(os.tmpdir(), 'urc-' + process.pid + '-' +
                        Date.now() + '.json');
  const data = fs.mkdtempSync(path.join(os.tmpdir(), 'urc-data-'));
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$|ADMIN_API_)/
        .test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', 'const fs = require("fs");\n(' + childMain.toString() + ')()'], {
      env: Object.assign(clean, { LOG_LEVEL: 'fatal', STS_LOG_LEVEL: 'fatal',
        URC_ROOT: ROOT, URC_OUT: out, STS_PERSISTENCE_MODE: 'ldif',
        STS_PERSISTENCE_DATA_DIR: data, STS_PERSISTENCE_WRITE_DELAY: '0' }),
      encoding: 'utf8', timeout: 300000, cwd: ROOT
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    findings = null;
  }
  try {
    fs.unlinkSync(out);
    fs.rmSync(data, { recursive: true, force: true });
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
  }
  if (!t.check(Array.isArray(findings),
               'the child process reported its findings',
               'exit ' + result.status + ' ' +
               String(result.stderr || '').slice(-800))) {
    log.debug("Leaving run().");
    return;
  }
  findings.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  log.debug("Leaving run().");
}

module.exports = {
  name: 'unit_retires_compensations',
  describe: 'an operation refused after it wrote is rolled back by its ' +
            'unit, and its hand undo runs only where the unit cannot ' +
            '(#1590 P8)',
  run: run
};
