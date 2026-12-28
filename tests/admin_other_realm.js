// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
// File: tests/admin_other_realm.js
// ===========================================================================
// WHO A MANAGEMENT API CALLER IS IN THE REALM A REQUEST IS ABOUT (#539).
//
// `/admin-api` asks `common/caller_identity.ts` who the caller is where it
// needs a person. An administrator of the default realm who works in another
// realm is a person of the default realm.
//
// In a CHILD PROCESS with the whole stack (`admin_api_me.js`'s reason) and
// one throwaway realm. Every group of rows is asked by administrators of the
// default realm (TWIN, ALONE), and the controls by the realm's own.
//
// The rows are lettered in groups, each with its controls beside it. A reads
// the audit rows, which say which realm such an actor is of, and G is the
// guard: nothing in the management API resolves the caller's bare name in the
// ambient realm.
// ===========================================================================

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');
const bunyan = require('bunyan');
const { sourceFilesIn } = require('./tools/source_file');
const HttpStatus = require('../common/http_status');

const log = bunyan.createLogger({ name: 'admin_other_realm',
  level: process.env.STS_LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

function childMain() {
  /* eslint-disable no-console */
  const ROOT_DIR = process.env.AG_ROOT;
  // The console's DPoP key, and the tokens minted bound to it (#446).
  // Made when first used, once the stack is built: requiring the key's
  // modules first would build their instances before the composition root.
  let dpopKit = null;
  const DPOP = {
    get jkt() {
      dpopKit = dpopKit || require(ROOT_DIR + '/tests/tools/console_dpop')
        .consoleDpop(ROOT_DIR);
      return dpopKit.jkt;
    },
    headers: function (method, url, token) {
      dpopKit = dpopKit || require(ROOT_DIR + '/tests/tools/console_dpop')
        .consoleDpop(ROOT_DIR);
      return dpopKit.headers(method, url, token);
    }
  };
  const BOUND = {};
  const OUT = process.env.AG_OUT;
  const http = require('http');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }
  function call(port, method, urlPath, token, body) {
    return new Promise(function (resolve, reject) {
      const text = body === undefined ? null : JSON.stringify(body);
      const headers = { accept: 'application/json' };
      // A CONSOLE token is DPoP-bound since the cutover (#446) and goes
      // with its proof; any other is a Bearer token as it always was.
      if (token && BOUND[token]) {
        Object.assign(headers, DPOP.headers(method, 'http://127.0.0.1:' +
                                            port + urlPath.split('?')[0],
                                            token));
      } else if (token) {
        headers.authorization = 'Bearer ' + token;
      }
      if (text) {
        headers['content-type'] = 'application/json';
        headers['content-length'] = Buffer.byteLength(text);
      }
      const req = http.request({ host: '127.0.0.1', port: port,
                                 path: urlPath, method: method,
                                 headers: headers }, function (res) {
        let raw = '';
        res.on('data', function (d) { raw += d; });
        res.on('end', function () {
          let json = null;
          try {
            json = JSON.parse(raw);
          } catch {
            // Not JSON; the finding reports the text.
            json = null;
          }
          resolve({ status: res.statusCode, text: raw, json: json });
        });
      });
      req.on('error', reject);
      if (text) {
        req.write(text);
      }
      req.end();
    });
  }

  (async function () {
    require(ROOT_DIR + '/common/protocol_stack');
    const app = require(ROOT_DIR + '/common/app');
    const realms = require(ROOT_DIR + '/common/realms');
    const rbac = require(ROOT_DIR + '/admin-ui/admin_rbac');
    const oauth2 = require(ROOT_DIR + '/oauth-oidc/oauth2');
    const ldap = require(ROOT_DIR + '/ldap/ldap_server');
    const localePolicy = require(ROOT_DIR + '/common/locale_policy');
    const editor = require(ROOT_DIR + '/ldap/person_editor');
    const applications = require(ROOT_DIR + '/common/applications');

    const stamp = String(process.pid);
    const ALONE = 'cl-alone-' + stamp;
    const TWIN = 'cl-twin-' + stamp;
    const OTHER = 'cl-other-' + stamp;
    const POINT = 'cl-point-' + stamp;
    const ROBOT = 'cl-robot-' + stamp;
    const R = 'cl' + stamp;
    let BASE = '';
    const PATH = '/admin-api/console/language';
    const inRealm = function (id, fn) {
      return realms.run(realms.get(id), fn);
    };
    const languageIn = function (id, name) {
      return inRealm(id, function () {
        return String(localePolicy.preferredLanguageOf(name) || '');
      });
    };
    const existsIn = function (id, name) {
      return inRealm(id, function () {
        return !!ldap.locateEntry(name).stored;
      });
    };
    const made = realms.create({ id: R, name: 'The language operation' });
    inRealm(realms.DEFAULT_ID, function () {
      [ALONE, TWIN].forEach(function (name) {
        ldap.createUser(name, { invent: false });
        rbac.grant(name, 'write', { via: 'test' });
        rbac.grant(name, 'read', { via: 'test' });
      });
    });
    const speaks = function (id, name, tag) {
      return inRealm(id, function () {
        return editor.update(name, { attribute: 'preferredLanguage',
                                     mode: 'set', value: tag },
                             { actor: 'test', via: 'test' });
      });
    };
    inRealm(R, function () {
      ldap.createUser(TWIN, { invent: false });
    });
    speaks(R, TWIN, 'de');
    speaks(realms.DEFAULT_ID, TWIN, 'en');
    const granted = rbac.grant(TWIN, 'write', { via: 'test', realm: R });
    note(made && made.ok !== false && granted && granted.ok &&
         !existsIn(R, ALONE) && existsIn(R, TWIN) &&
         languageIn(R, TWIN) === 'de' &&
         languageIn(realms.DEFAULT_ID, TWIN) === 'en',
         'precondition: a name in the default realm alone, and one in both ' +
         'realms whose entry in the realm says de',
         JSON.stringify([made && made.ok, granted, languageIn(R, TWIN)]));

    const server = http.createServer(app);
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const port = server.address().port;
    BASE = 'http://127.0.0.1:' + port + '/realm/' + R;
    const mint = async function (realmId, claims) {
      const base = 'http://127.0.0.1:' + port +
        (realmId === realms.DEFAULT_ID ? '' : '/realm/' + realmId);
      const token = await inRealm(realmId, function () {
        return oauth2.accessTokenAsync(base, Object.assign({
          jkt: DPOP.jkt, audience: base + '/admin-api',
          client_id: 'sts-admin-console',
          scope: 'admin:read admin:write admin:console' }, claims));
      });
      BOUND[token] = true;
      return token;
    };
    const person = function (realmId, name) {
      return mint(realmId, { username: name, sub: name });
    };
    const alone = await person(realms.DEFAULT_ID, ALONE);
    const twin = await person(realms.DEFAULT_ID, TWIN);
    const realmTwin = await person(R, TWIN);
    const THERE = '/realm/' + R;
    const said = function (r) {
      const locale = (r.json && r.json.locale) || {};
      return r.status + ' ' + JSON.stringify({
        locale: (locale.negotiated || {}).locale,
        errors: r.json && r.json.errors });
    };
    const spoken = function (r) {
      return String((((r.json || {}).locale || {}).negotiated || {}).locale ||
                    '');
    };
    const state = function () {
      return JSON.stringify({ own: languageIn(realms.DEFAULT_ID, TWIN),
                              realm: languageIn(R, TWIN) });
    };

    // --- L1. a name only the caller's own realm holds -----------------------
    let r = await call(port, 'POST', THERE + PATH, alone, { lang: 'es' });
    note(r.status === HttpStatus.OK, 'L1a. an administrator of the default ' +
         'realm looking at another realm chooses a language', said(r));
    note(languageIn(realms.DEFAULT_ID, ALONE) === 'es',
         'L1b. it is on their own entry, in the default realm',
         languageIn(realms.DEFAULT_ID, ALONE));
    note(!existsIn(R, ALONE), 'L1c. and nobody was made in the realm they ' +
         'look at');

    // --- L2. the other administrator ----------------------------------------
    r = await call(port, 'POST', THERE + PATH, twin, { lang: 'fr' });
    note(r.status === HttpStatus.OK && spoken(r) === 'fr',
         'L2a. the same for the other administrator, answered in the ' +
         'language chosen', said(r));
    note(languageIn(realms.DEFAULT_ID, TWIN) === 'fr',
         'L2b. the caller\'s own entry has it', state());
    note(languageIn(R, TWIN) === 'de',
         'L2c. the realm\'s own entry keeps its language', state());

    // --- L3. what the console is drawn in -----------------------------------
    r = await call(port, 'GET', THERE + '/admin-api/console?catalogs=files',
                   twin);
    note(r.status === HttpStatus.OK && spoken(r) === 'fr',
         'L3. the console of the other realm is drawn in the caller\'s ' +
         'language', said(r));

    // --- L4. following the browser again ------------------------------------
    r = await call(port, 'POST', THERE + PATH, twin, { lang: '' });
    note(r.status === HttpStatus.OK &&
         languageIn(realms.DEFAULT_ID, TWIN) === '',
         'L4a. an empty language takes the caller\'s own away',
         said(r) + ' ' + state());
    note(languageIn(R, TWIN) === 'de',
         'L4b. and leaves the realm\'s own entry', state());

    // --- L5. the controls ---------------------------------------------------
    r = await call(port, 'POST', PATH, twin, { lang: 'es' });
    note(r.status === HttpStatus.OK && spoken(r) === 'es' &&
         languageIn(realms.DEFAULT_ID, TWIN) === 'es' &&
         languageIn(R, TWIN) === 'de',
         'L5a. at the default realm\'s own address the caller\'s entry is ' +
         'written', said(r) + ' ' + state());
    r = await call(port, 'POST', THERE + PATH, realmTwin, { lang: 'fr' });
    note(r.status === HttpStatus.OK && spoken(r) === 'fr' &&
         languageIn(R, TWIN) === 'fr' &&
         languageIn(realms.DEFAULT_ID, TWIN) === 'es',
         'L5b. the realm\'s own administrator writes the realm\'s entry, ' +
         'and not the default realm\'s', said(r) + ' ' + state());
    const program = await mint(realms.DEFAULT_ID, {
      sub: 'sts-admin-console' });
    r = await call(port, 'POST', THERE + PATH, program, { lang: 'de' });
    note(r.status >= HttpStatus.BAD_REQUEST && languageIn(R, TWIN) === 'fr' &&
         languageIn(realms.DEFAULT_ID, TWIN) === 'es',
         'L5c. an application\'s token is refused and writes nothing',
         said(r) + ' ' + state());

    // --- P. who the caller is ------------------------------------------------
    const AccessRequests = require(ROOT_DIR +
      '/authzen/authzen_access_request');
    const xacmlStore = require(ROOT_DIR + '/xacml/xacml_store');
    const templates = require(ROOT_DIR + '/xacml/xacml_templates');
    const audit = require(ROOT_DIR + '/common/audit');
    const tasks = AccessRequests.AccessRequests.defaultDeps().tasks;
    const APPROVERS = 'cl-approvers';
    inRealm(R, function () {
      ldap.createUser(OTHER, { invent: false });
      ldap.createGroup(APPROVERS, { member: TWIN });
      ldap.addGroupMember(APPROVERS, TWIN);
    });
    let counter = 0;
    const request = function (subject, more) {
      counter++;
      const now = Math.floor(Date.now() / 1000);
      const id = 'cl-task-' + stamp + '-' + counter;
      inRealm(R, function () {
        tasks.set(id, Object.assign({ id: id, status: 'pending',
          requester: 'cl-pep', client: null, application: 'cl-app',
          subject: { type: 'user', id: subject },
          action: { name: 'read' }, resource: { type: 'record', id: '1' },
          context: {}, justification: '', createdAt: now,
          expiresAt: now + 600, finishedAt: 0, decidedBy: '', base: BASE,
          approval: null, callback: null,
          terms: { roles: [], groups: [APPROVERS], owners: false,
                   maxSeconds: 60 } }, more || {}));
      });
      return id;
    };
    const taskOf = function (id) {
      return inRealm(R, function () {
        return tasks.get(id) || {};
      });
    };
    const act = function (token, action, id) {
      return call(port, 'POST', THERE + '/admin-api/xacml/authzen/' + action,
                  token, { request: id });
    };
    const answered = function (r, id) {
      return r.status + ' ' + r.text.replace(/\s+/g, ' ').slice(0, 160) +
        ' ' + JSON.stringify({ status: taskOf(id).status,
          decidedBy: taskOf(id).decidedBy });
    };
    const APPROVE = 'approve-access-request';
    const REVOKE = 'revoke-access-request';
    let id = request(TWIN);
    r = await act(twin, APPROVE, id);
    note(r.status === HttpStatus.OK && taskOf(id).status === 'approved',
         'P1. an administrator of the default realm ' +
         'decides as themselves', answered(r, id));
    id = request(TWIN);
    r = await act(alone, APPROVE, id);
    note(r.status === HttpStatus.OK && taskOf(id).status === 'approved',
         'P2. and so does another one', answered(r, id));
    id = request(TWIN);
    r = await act(realmTwin, APPROVE, id);
    note(r.status === HttpStatus.BAD_REQUEST &&
         taskOf(id).status === 'pending',
         'P3. control: the realm\'s own administrator is the ' +
         'request\'s subject', answered(r, id));
    // Whose approval it is.
    id = request(OTHER);
    await act(twin, APPROVE, id);
    const mine = function () {
      return inRealm(R, function () {
        return AccessRequests.grantedBy(TWIN).filter(function (one) {
          return one.id === id;
        }).length;
      });
    };
    const portalRevoke = inRealm(R, function () {
      return AccessRequests.decide(id, 'revoke',
                                   { username: TWIN, door: 'portal' });
    });
    note(mine() === 0 && portalRevoke.ok === false &&
         !(taskOf(id).approval || {}).revokedAt,
         'P4. what the caller did is recorded as theirs',
         mine() + ' ' + JSON.stringify(portalRevoke.errors || 'revoked'));
    // Under a policy that leaves the decision to the approvers named.
    const built = templates.build('access-control',
      { permitAdministratorApproval: 'no' }, { name: 'access-control' });
    const stored = inRealm(R, function () {
      return xacmlStore.write('access-control',
        require(ROOT_DIR + '/xacml/xacml_xml').writePolicy(built.policy),
        { enabled: true });
    });
    note(stored && stored.ok !== false, 'precondition: the realm\'s policy ' +
         'leaves a decision to the approvers a request names',
         JSON.stringify(stored).slice(0, 200));
    id = request(OTHER);
    r = await act(alone, APPROVE, id);
    note(r.status === HttpStatus.BAD_REQUEST &&
         taskOf(id).status === 'pending',
         'P5. where the realm\'s policy is narrower, an ' +
         'administrator of the default realm is refused', answered(r, id));
    r = await act(twin, APPROVE, id);
    note(r.status === HttpStatus.BAD_REQUEST &&
         taskOf(id).status === 'pending',
         'P6. and the other one alike', answered(r, id));
    r = await act(twin, 'deny-access-request', id);
    note(r.status === HttpStatus.BAD_REQUEST &&
         taskOf(id).status === 'pending',
         'P7. in the other direction too',
         answered(r, id));
    r = await act(realmTwin, APPROVE, id);
    note(r.status === HttpStatus.OK && taskOf(id).status === 'approved',
         'P8. control: the realm\'s own person is permitted',
         answered(r, id));
    r = await act(twin, REVOKE, id);
    note(r.status === HttpStatus.BAD_REQUEST &&
         !(taskOf(id).approval || {}).revokedAt,
         'P9. and the other is refused still', answered(r, id));

    // A policy of the realm may name somebody of another realm by their own
    // subject.
    const model = require(ROOT_DIR + '/xacml/xacml_model');
    const B = templates.PolicyBuilders;
    const aloneIs = inRealm(realms.DEFAULT_ID, function () {
      return require(ROOT_DIR + '/common/helpers').subjectForName(ALONE);
    });
    built.policy.rules.unshift({
      id: built.policy.id + ':rule:named', effect: model.EFFECT.PERMIT,
      description: 'One person of another realm decides here.',
      target: B.targetOf([[
        B.match('urn:oasis:names:tc:xacml:1.0:function:string-equal',
                B.value(model.TYPE.STRING, aloneIs),
                B.designator(model.CATEGORY.ACCESS_SUBJECT,
                             model.ATTRIBUTE.SUBJECT_ID,
                             model.TYPE.STRING))], [
        B.match('urn:oasis:names:tc:xacml:1.0:function:string-equal',
                B.value(model.TYPE.STRING, APPROVE),
                B.designator(model.CATEGORY.ACTION,
                             model.ATTRIBUTE.ACTION_ID,
                             model.TYPE.STRING))]]),
      condition: null, obligations: [], advice: [] });
    const named = inRealm(R, function () {
      return xacmlStore.write('access-control',
        require(ROOT_DIR + '/xacml/xacml_xml').writePolicy(built.policy),
        { enabled: true });
    });
    id = request(OTHER);
    r = await act(twin, APPROVE, id);
    note(/^urn:uuid:/.test(aloneIs) && named && named.ok !== false &&
         r.status === HttpStatus.BAD_REQUEST &&
         taskOf(id).status === 'pending', 'P10. where the realm\'s policy ' +
         'names one administrator of the default realm, another is refused',
         JSON.stringify(named).slice(0, 120) + answered(r, id));
    r = await act(alone, APPROVE, id);
    note(r.status === HttpStatus.OK && taskOf(id).status === 'approved' &&
         taskOf(id).approval.approver === aloneIs,
         'P11. and the one it names decides, recorded as who they are',
         answered(r, id));

    // --- U. the subject a policy is asked about names nobody here ------------
    // It is looked up as an entryUUID alone, and a subject with no entry here
    // is in no group.
    const refusedName = inRealm(R, function () {
      return ldap.createUser(aloneIs, { invent: false });
    });
    const EMPTY = 'cl-empty';
    const looked = inRealm(R, function () {
      const base = ldap.usersDn();
      const dn = 'uid=' + aloneIs + ',' + base;
      ldap.adoptEntry(dn, { objectclass: ['top', 'person', 'inetOrgPerson'],
                            uid: [aloneIs], cn: [aloneIs], sn: ['x'] }, 'test');
      const groups = 'ou=groups,' + base.split(',').slice(1).join(',');
      ldap.adoptEntry('cn=' + EMPTY + ',' + groups,
                      { objectclass: ['top', 'groupOfNames'], cn: [EMPTY],
                        member: ['', dn] }, 'test');
      const held = ldap.groupsOfUser(aloneIs);
      return { stored: !!ldap.locateEntry(aloneIs).stored,
               there: !!ldap.locateEntry(dn).stored,
               groups: held.groups.length };
    });
    note(refusedName && refusedName.ok === false,
         'U1. a subject is no username',
         JSON.stringify(refusedName).slice(0, 200));
    note(looked.there && !looked.stored && looked.groups === 0,
         'U2. a subject with no entry here is found nowhere and in no ' +
         'group', JSON.stringify(looked));
    id = request(OTHER, { terms: { roles: [], groups: [EMPTY],
                                   owners: false, maxSeconds: 60 } });
    r = await act(twin, APPROVE, id);
    note(r.status === HttpStatus.BAD_REQUEST &&
         taskOf(id).status === 'pending', 'U3. and decides nothing',
         answered(r, id));

    // --- K. membership -------------------------------------------------------
    const config = require(ROOT_DIR + '/common/config');
    const KEEPERS = String(config.value('roles.pivKeyRecoveryGroup'));
    inRealm(R, function () {
      ldap.createGroup(KEEPERS, {});
      ldap.addGroupMember(KEEPERS, TWIN);
    });
    const keep = function (token) {
      return call(port, 'POST', THERE +
                  '/admin-api/hardware-tokens/recover-key', token,
                  { username: OTHER, serial: '0a' });
    };
    const kept = function (r) {
      return r.status + ' ' + r.text.replace(/\s+/g, ' ').slice(0, 200);
    };
    r = await keep(alone);
    note(r.status === HttpStatus.FORBIDDEN,
         'K1. an administrator of the default realm is in no group ' +
         'of this one', kept(r));
    r = await keep(twin);
    note(r.status === HttpStatus.FORBIDDEN,
         'K2. nor is the other one', kept(r));
    // Permitted by the policy: there is no such certificate to answer.
    r = await keep(realmTwin);
    note(r.status === HttpStatus.NOT_FOUND,
         'K3. control: the realm\'s own member of it is', kept(r));

    // --- E. a client ---------------------------------------------------------
    const peps = require(ROOT_DIR + '/xacml/xacml_pep_registry');
    const PEPS = String(config.value('roles.remotePepGroup'));
    [realms.DEFAULT_ID, R].forEach(function (realmId) {
      inRealm(realmId, function () {
        ldap.createUser(POINT, { invent: false });
        ldap.addGroupMember(PEPS, POINT);
        peps.register({ name: POINT });
      });
    });
    const pointToken = function (realmId) {
      return mint(realmId, { client_id: 'sts-remote-pep', username: POINT,
                             sub: POINT, scope: 'xacml:pep-audit' });
    };
    const push = async function (token, prefix, instance) {
      const got = await call(port, 'POST', prefix + '/admin-api/pep-audit',
        token, { instance: instance, events: [{ seq: 1,
          at: new Date().toISOString(), kind: 'enforcement',
          decision: 'Deny', allowed: false, subject: 'somebody',
          resource: 'r', action: 'read' }] });
      got.rows = inRealm(R, function () {
        return audit.list().filter(function (one) {
          return one.detail && one.detail.instance === instance;
        }).length;
      });
      return got;
    };
    const point = await pointToken(realms.DEFAULT_ID);
    r = await push(point, THERE, 'e1' + stamp);
    note(r.status === HttpStatus.NOT_FOUND && r.rows === 0,
         'E1. a client of the default realm is a client of that ' +
         'realm', r.rows + ' ' + kept(r));
    r = await push(await pointToken(R), THERE, 'e2' + stamp);
    note(r.status === HttpStatus.OK && r.rows === 1,
         'E2. control: the realm\'s own is taken', r.rows + ' ' + kept(r));
    r = await push(point, '', 'e3' + stamp);
    note(r.status === HttpStatus.OK, 'E3. control: and the default realm\'s ' +
         'in its own', kept(r));

    // --- M. the caller, described --------------------------------------------
    const photos = require(ROOT_DIR + '/common/profile_photo');
    const Photo = photos.ProfilePhoto || photos;
    const realRecordOf = Photo.recordOf;
    Photo.recordOf = function (name) {
      return { rid: realms.currentId() + '-' + name };
    };
    try {
      r = await call(port, 'GET', THERE + '/admin-api/me', twin);
      note(r.status === HttpStatus.OK && r.json.photo === '',
           'M1. the caller\'s own description shows nothing of ' +
         'another realm\'s',
           JSON.stringify(r.json && r.json.photo));
      r = await call(port, 'GET', THERE + '/admin-api/me', realmTwin);
      note(r.status === HttpStatus.OK && /cl/.test(r.json.photo),
           'M2. control: the realm\'s own administrator has theirs',
           JSON.stringify(r.json && r.json.photo));
    } finally {
      Photo.recordOf = realRecordOf;
    }
    const preview = async function (token) {
      const got = await call(port, 'GET', THERE +
        '/admin-api/applications?application=sts-user-portal', token);
      const shown = ((got.json || {}).claimSelections || {}).preview || {};
      return got.status + ' ' + (shown.user === TWIN);
    };
    const theirs = await preview(realmTwin);
    const others = await preview(twin);
    note(theirs === '200 true' && others === '200 false',
         'M2b. an application\'s preview is of the realm\'s administrator, ' +
         'and of nobody for one of another realm', theirs + ', ' + others);
    inRealm(R, function () {
      ldap.createUser(ROBOT, { invent: false });
      const own = require(ROOT_DIR + '/common/service_accounts');
      own.set(ROBOT, { serviceAccount: true, owners: [
        ldap.locateEntry(TWIN).dn, ldap.locateEntry(OTHER).dn] }, {});
    });
    const disown = function (token) {
      return call(port, 'POST', THERE +
                  '/admin-api/users/remove-service-account-owner', token,
                  { user: ROBOT, owner: inRealm(R, function () {
                    return ldap.locateEntry(TWIN).dn;
                  }) });
    };
    r = await disown(realmTwin);
    note(r.status === HttpStatus.BAD_REQUEST,
         'M3. control: an owner is held to an owner\'s rule', kept(r));
    r = await disown(twin);
    note(r.status === HttpStatus.OK,
         'M4. and an administrator of the default realm to an ' +
         'administrator\'s',
         kept(r));

    // --- D. every door says which realm verified its caller ------------------
    const CallerIdentity = require(ROOT_DIR + '/common/caller_identity');
    const realEnd = http.ServerResponse.prototype.end;
    let caught = null;
    http.ServerResponse.prototype.end = function () {
      caught = (this.locals && this.locals.apiCaller) || caught;
      return realEnd.apply(this, arguments);
    };
    const doors = [];
    const door = async function (what, prefix, urlPath, realmId, claims) {
      caught = null;
      const base = 'http://127.0.0.1:' + port +
        (realmId === realms.DEFAULT_ID ? '' : '/realm/' + realmId);
      const token = await mint(realmId, Object.assign({
        audience: base + '/' + urlPath.split('/')[1] }, claims));
      const got = await call(port, 'GET', prefix + urlPath, token);
      doors.push({ what: what, status: got.status, wanted: realmId,
                   realm: caught && caught.realm });
    };
    const D = realms.DEFAULT_ID;
    const one = { username: TWIN, sub: TWIN };
    const robot = { client_id: 'sts-api-client', sub: 'sts-api-client',
                      scope: 'admin:read' };
    const reads = Object.assign({ client_id: 'sts-report',
                                  scope: 'report:use' }, one);
    const own = Object.assign({ client_id: 'sts-user-portal',
                                scope: 'account:manage' }, one);
    try {
      await door('a person', '', '/admin-api/me', D, one);
      await door('a person elsewhere', THERE, '/admin-api/me', D, one);
      await door('a realm\'s person', THERE, '/admin-api/me', R, one);
      await door('an application', '', '/admin-api/me', D, robot);
      await door('an application elsewhere', THERE, '/admin-api/me', D,
                 robot);
      await door('a report\'s reader', '', '/report-api/me', D, reads);
      await door('one elsewhere', THERE, '/report-api/me', D, reads);
      await door('a realm\'s', THERE, '/report-api/me', R, reads);
      await door('a person\'s own account', THERE, '/account-api/me', R, own);
    } finally {
      http.ServerResponse.prototype.end = realEnd;
    }
    note(doors.length === 9 && doors.every(function (at) {
      return at.status === HttpStatus.OK && at.realm === at.wanted;
    }), 'D1. every verified caller carries the realm that verified it',
         JSON.stringify(doors));
    const unsaid = inRealm(R, function () {
      const caller = { kind: 'person', name: TWIN, sub: TWIN };
      return [CallerIdentity.isHere(caller), CallerIdentity.nameHere(caller),
              CallerIdentity.principal(caller), CallerIdentity.nameHere(null),
              CallerIdentity.nameHere(Object.assign({ realm: R }, caller))];
    });
    note(JSON.stringify(unsaid) === JSON.stringify([false, '', '', '', TWIN]),
         'D2. and one that carries none is nobody here',
         JSON.stringify(unsaid));
    // A realm that is not known here, as one deleted while the request ran.
    const { AdminApi } = require(ROOT_DIR + '/mgmt-api/admin_api');
    const api = new AdminApi(AdminApi.defaultDeps());
    const codes = require(ROOT_DIR + '/common/error_codes');
    const unknown = { status: 0, body: null, ran: false, passed: '' };
    const res = { locals: {}, setHeader: function () { return res; },
                  set: function () { return res; },
                  type: function () { return res; },
                  status: function (n) { unknown.status = n; return res; } };
    api.sendJson = function (to, status, body) {
      unknown.status = status;
      unknown.body = body;
    };
    api.aboutCaller(res, function () {
      CallerIdentity.inOwnRealm({ kind: 'person', name: TWIN,
                                  realm: 'gone' + stamp }, function () {
        unknown.ran = true;
      });
    });
    try {
      api.aboutCaller(res, function () {
        throw new Error('another failure');
      });
    } catch (e) {
      unknown.passed = e.message;
    }
    note(unknown.status === HttpStatus.FORBIDDEN && !unknown.ran &&
         codes.codeOf(res) === 'STS-CORE-0195' &&
         unknown.passed === 'another failure',
         'D3. nothing is done for a caller whose realm is not known here ' +
         '(0195), and another failure is passed on',
         JSON.stringify(unknown));

    // The same answer from the acts that ask a policy about the caller.
    const { AuthzenApi } = require(ROOT_DIR + '/mgmt-api/authzen_api');
    const { HardwareTokensApi } = require(ROOT_DIR +
                                          '/mgmt-api/hardware_tokens_api');
    const gone = { kind: 'person', name: TWIN, realm: 'gone' + stamp };
    // An API's sendJson(), kept on the response instead of sent.
    const keepAnswer = function (res) {
      return function (to, status, body) {
        res.answer({ status: status, body: body, code: codes.codeOf(to) });
      };
    };
    const answerOf = function (fn) {
      return new Promise(function (resolve, reject) {
        inRealm(R, function () {
          Promise.resolve(fn({ answer: resolve })).catch(reject);
        });
      });
    };
    const authzenApi = new AuthzenApi(AuthzenApi.defaultDeps());
    const approval = await answerOf(function (res) {
      authzenApi.sendJson = keepAnswer(res);
      const row = authzenApi.buildRoutes().find(function (one) {
        return one.method === 'POST' &&
          /approve-access-request|:action/.test(String(one.path ||
                                                       one.route));
      });
      return row.handler({ params: { action: 'approve-access-request' },
                           headers: { 'content-type': 'application/json' },
                           body: JSON.stringify({ request: 'arq_none' }),
                           adminApiCaller: gone }, res);
    });
    note(approval.status === HttpStatus.FORBIDDEN &&
         approval.code === 'STS-CORE-0195',
         'D4. an access request\'s approval answers it so too (403, 0195)',
         JSON.stringify(approval));
    const pivApi = new HardwareTokensApi(HardwareTokensApi.defaultDeps());
    const recovery = await answerOf(function (res) {
      pivApi.sendJson = keepAnswer(res);
      pivApi.pivAct(res, 'recover-key', TWIN, { username: TWIN,
                                                serial: '01' }, [], gone);
    });
    note(recovery.status === HttpStatus.FORBIDDEN &&
         recovery.code === 'STS-CORE-0195',
         'D5. a PIV key recovery answers it so too (403, 0195)',
         JSON.stringify(recovery));

    // --- A. the audit rows -------------------------------------------------
    const rowsBy = inRealm(R, function () {
      return audit.list().filter(function (one) {
        return one.actor === TWIN && one.channel === 'http';
      });
    });
    const from = function (realmId) {
      return rowsBy.filter(function (one) {
        return String((one.detail || {}).actorRealm || '') === realmId;
      }).length;
    };
    note(from(realms.DEFAULT_ID) > 0 && from('') > 0 &&
         from(realms.DEFAULT_ID) + from('') === rowsBy.length,
         'A1. a row of the realm\'s audit log names the realm of an actor ' +
         'who is not of this one, and only then',
         JSON.stringify({ all: rowsBy.length,
                          other: from(realms.DEFAULT_ID), own: from('') }));

    // --- H. an agent's register and the guards about agents -----------------
    const agents = require(ROOT_DIR + '/common/agents');
    const { AgentAdministration } = require(ROOT_DIR +
                                            '/common/agent_administration');
    const stewards = require(ROOT_DIR + '/common/agent_stewards');
    const CLIENT = 'cl-client-' + stamp;
    const FAR = 'cl-far-' + stamp;
    const agentIn = function (id, client) {
      return inRealm(id, function () {
        const owner = ldap.locateEntry(TWIN).dn;
        const born = agents.act('create', { owner: owner, sponsor: owner,
          purpose: 'admin_other_realm' }, 'the-admin');
        applications.createApplication({ identifier: client,
          kind: 'oauth2-client', protocols: ['oauth2'],
          fields: { oauthClientId: [client] } });
        const bound = agents.act('issueCredential', { id: born.agent.id,
          kind: 'oauth-client', ref: client }, 'the-admin');
        return bound.ok ? born.agent.id : JSON.stringify(bound);
      });
    };
    const near = agentIn(R, CLIENT);
    const far = agentIn(D, FAR);
    const asked = [];
    const administration = new AgentAdministration(Object.assign(
      AgentAdministration.defaultDeps(), { check: function (question) {
        asked.push(question.subject);
        return { allowed: true, decision: 'Permit' };
      } }));
    // Who they are to R and to its agent, and who its policy is asked about.
    const seenAs = function (who) {
      return inRealm(R, function () {
        const caller = administration.describe(Object.assign({
          kind: 'person', standing: ['administrator'] }, who));
        administration.decide({ kind: 'agent', id: near, act: 'update',
                                caller: caller });
        return [caller.kind, administration.objectFacts(caller, 'agent',
          near).relations.join(), asked.pop()];
      });
    };
    const subjectOf = function (id, name) {
      return inRealm(id, function () {
        return require(ROOT_DIR + '/common/helpers').subjectForName(name);
      });
    };
    let who = seenAs({ name: TWIN, sub: subjectOf(D, TWIN), realm: D });
    note(who[0] === 'person-elsewhere' && who[1] === '' &&
         who[2].name === subjectOf(D, TWIN) && who[2].label === TWIN,
         'H1. an administrator of the default realm owns no agent of the ' +
         'realm, and its policy is asked about their own subject',
         JSON.stringify(who));
    who = seenAs({ name: TWIN, sub: subjectOf(R, TWIN), realm: R });
    note(who[0] === 'person' && who[1] === 'owner,sponsor' &&
         who[2].name === TWIN,
         'H2. control: the realm\'s own administrator owns it, and ' +
         'sponsors it',
         JSON.stringify(who));
    const kinds = [
      seenAs({ name: ALONE, clientId: CLIENT, realm: D }),
      seenAs({ name: TWIN, clientId: CLIENT, realm: R }),
      seenAs({ name: FAR, kind: 'application', clientId: FAR, realm: D }),
      seenAs({ name: 'x', sub: 'urn:uuid:' + near, realm: D })
    ].map(function (each) {
      return each[0];
    });
    note(kinds.join() === 'person-elsewhere,agent,agent,agent',
         'H3. a client id is one of the realm that issued the token; an ' +
         'agent of that realm, and one named by its UUID, is an agent here',
         kinds.join());
    const guarded = function (clientId, realm, sub) {
      return inRealm(R, function () {
        const refused = stewards.applicationRefusal({ name: CLIENT,
          act: 'update', door: 'admin-api', actor: { name: ALONE,
            kind: 'person', sub: sub || '', clientId: clientId,
            realm: realm, parties: [] } });
        return refused ? codes.codeOf(refused) : 'Permit';
      });
    };
    const guards = [guarded(CLIENT, D), guarded(CLIENT, R)];
    note(guards[0] === 'Permit' && guards[1] === 'STS-AGENT-0681',
         'H4. and the guard of an agent\'s own client asks the same',
         guards.join());
    const lost = inRealm(R, function () {
      const real = AgentAdministration.defaultDeps();
      const asks = new AgentAdministration(real);
      const caller = asks.describe({ name: TWIN, kind: 'person',
        realm: 'gone' + stamp, standing: ['administrator'] });
      return [caller.kind, codes.codeOf(asks.decide({ kind: 'agent',
        id: near, act: 'update', caller: caller }) || {})];
    });
    note(lost.join() === 'unreadable,STS-AGENT-0875',
         'H6. a caller whose realm is not known is refused (0875)',
         lost.join());
    // A directory that does not answer is a fault, and is asked again.
    const faulty = inRealm(R, function () {
      const asks = new AgentAdministration(Object.assign(
        AgentAdministration.defaultDeps(), { agents: function () {
          throw new Error('not now');
        } }));
      const caller = asks.describe({ name: TWIN, kind: 'person', realm: R,
                                     standing: ['administrator'] });
      return codes.codeOf(asks.decide({ kind: 'agent', id: near,
        act: 'update', caller: caller }) || {});
    });
    const { AgentsApi } = require(ROOT_DIR + '/mgmt-api/agents_api');
    const AgentDoor = require(ROOT_DIR + '/mgmt-api/agent_door');
    const statusOf = function (code) {
      const said = [];
      const res = { locals: {}, set: function () {
        return res;
      }, type: function () {
        return res;
      }, send: function () {
        return res;
      }, status: function (one) {
        said.push(one);
        return res;
      } };
      new AgentsApi(AgentsApi.defaultDeps()).sendRefusal(res, code, ['x']);
      new AgentDoor(AgentDoor.defaultDeps()).deny(res, { name: TWIN },
        { refusedAs: 'agent.refused', act: 'x' },
        codes.mark({ ok: false, errors: ['x'] }, code));
      return said.join();
    };
    note(faulty === 'STS-AGENT-0519' && statusOf(faulty) === '503,503' &&
         statusOf('STS-AGENT-0875') === '403,403',
         'H7. a register that cannot say who asks is a 503, and a caller ' +
         'who cannot be decided a 403', [faulty, statusOf(faulty),
           statusOf('STS-AGENT-0875')].join());
    let lookups = 0;
    const counted = function (realm) {
      lookups = 0;
      inRealm(R, function () {
        new AgentAdministration(Object.assign(
          AgentAdministration.defaultDeps(), { agents: function () {
            return { actorIsAgent: function () {
              lookups += 1;
              return false;
            } };
          } })).describe({ name: TWIN, kind: 'person', realm: realm });
      });
      return lookups;
    };
    note(counted(R) === 1 && counted(D) === 2,
         'H8. a caller of this realm is looked up once, and one of another ' +
         'realm in both', counted(R) + ' ' + counted(D));
    // A realm that is not here is met by every request of its administrators.
    const helpers = require(ROOT_DIR + '/common/helpers');
    const realError = helpers.log.error;
    let lines = 0;
    let thrown = 0;
    helpers.log.error = function (line) {
      lines += String(line).indexOf('STS-CORE-0195') >= 0 ? 1 : 0;
    };
    try {
      for (let i = 0; i < 5; i += 1) {
        try {
          CallerIdentity.inOwnRealm({ name: TWIN, realm: 'gone' + stamp },
                                    () => true);
        } catch (e) {
          thrown += codes.codeOf(e) === 'STS-CORE-0195' ? 1 : 0;
        }
      }
    } finally {
      helpers.log.error = realError;
    }
    note(thrown === 5 && lines <= 1,
         'H10. each is refused, and the log says it once a minute',
         thrown + ' ' + lines);
    // Whose request an approver answers.
    const AgentApprovals = require(ROOT_DIR +
      '/common/agent_approvals').constructor;
    const approver = function (realm) {
      const named = [];
      const book = new AgentApprovals(Object.assign(
        AgentApprovals.defaultDeps(), { administration: function () {
          return { decide: function () {
            return null;
          } };
        } }));
      book.rowOf = () => ({ id: 'x', state: 'pending' });
      book.relationsTo = function (row, name) {
        named.push(name);
        return [];
      };
      inRealm(R, function () {
        book.refusalOf('x', { name: TWIN, realm: realm }, 'approve');
      });
      return named.join();
    };
    note(approver(D) === '' && approver(R) === TWIN,
         'H11. an approver is a person of this realm, and not a namesake ' +
         'of another', approver(D) + '|' + approver(R));
    // Whose application a client is, for the credential of an agent: what
    // the policy is told of the caller who binds it.
    const OWN = 'cl-own-' + stamp;
    inRealm(R, function () {
      applications.createApplication({ identifier: OWN,
        kind: 'oauth2-client', protocols: ['oauth2'],
        fields: { oauthClientId: [OWN] } });
      applications.addOwner(OWN, TWIN, {});
    });
    const register = new agents.Agents(agents.Agents.defaultDeps());
    const facade = require(ROOT_DIR + '/common/agent_administration');
    const binding = function (realm) {
      const real = facade.decide;
      let told = null;
      facade.decide = function (question) {
        told = question;
        return null;
      };
      try {
        inRealm(R, function () {
          register.bindingRefusal({ identifier: near }, 'issueCredential',
            'oauth-client', OWN, administration.describe({ name: TWIN,
              kind: 'person', realm: realm, standing: ['owner'] }));
        });
      } finally {
        facade.decide = real;
      }
      return told.state.filter(function (one) {
        return one.indexOf('client-') === 0;
      }).join(' ');
    };
    const bindings = [binding(D), binding(R)];
    note(bindings.join() === ',client-owned',
         'H9. a client is its owner\'s to bind, and not a namesake\'s of ' +
         'another realm', JSON.stringify(bindings));

    // A caller that carries no realm is of none, whoever builds it.
    const unplaced = inRealm(R, function () {
      const here = agents.Agents.actorHere({ name: TWIN, kind: 'person',
        sub: 'cn=x', clientId: CLIENT, realm: '', parties: ['x'] });
      const caller = administration.describe({ name: TWIN, kind: 'person',
        sub: subjectOf(R, TWIN), standing: ['administrator'] });
      const refused = new AgentAdministration(
        AgentAdministration.defaultDeps()).decide({ kind: 'agent',
        id: near, act: 'update', caller: caller });
      return [here.name, here.sub, here.clientId, here.parties.join(),
        caller.kind, caller.dn, codes.codeOf(refused || {})].join('|');
    });
    note(unplaced === '||||unreadable||STS-AGENT-0875',
         'H12. a caller that carries no realm has no name here, and is ' +
         'refused', unplaced);
    const placed = inRealm(R, function () {
      return ['open', 'portal', 'itself'].map(function (which) {
        const caller = which === 'open'
          ? administration.fromManagement({}, {})
          : which === 'portal'
            ? administration.fromPortal({ username: TWIN })
            : register.callerOf(TWIN);
        return caller.realm + ' ' + caller.kind;
      }).join('|');
    });
    note(placed === [R + ' nobody', R + ' person', R + ' person'].join('|'),
         'H13. the open management API, the portal and an act of the ' +
         'service\'s own are of the realm they answer in', placed);
    // The portal's answer to a caller who cannot be decided.
    const { PortalAgentSponsorships } = require(ROOT_DIR +
      '/portal/portal_agent_sponsorships');
    const statuses = [];
    for (const code of ['STS-AGENT-0875', 'STS-AGENT-0519']) {
      const page = new PortalAgentSponsorships(Object.assign(
        PortalAgentSponsorships.defaultDeps(), { handover: function () {
          return { answer: async function () {
            return codes.mark({ ok: false, errors: ['x'] }, code);
          } };
        } }));
      page.admitted = () => true;
      await inRealm(R, function () {
        return page.answer({ refuse: function (res, status) {
          statuses.push(status);
        } }, {}, { username: TWIN }, { action: 'accept', id: 'x' });
      });
    }
    note(statuses.join() === '403,503', 'K1. a sponsorship answer of a ' +
         'caller who cannot be decided is a 403, and a fault a 503',
         statuses.join());

    // --- I. who the exported trail of an agent names ------------------------
    const { AgentAuditTrail } = require(ROOT_DIR +
                                        '/common/agent_audit_trail');
    const trailOf = function (actorRealm) {
      const row = { at: Date.now() - 1000, seq: 1, origin: 'n',
        action: 'agent.lifecycle', target: near, actor: TWIN,
        outcome: 'success', detail: { from: 'active', to: 'suspended' } };
      if (actorRealm) {
        row.detail.actorRealm = actorRealm;
      }
      return inRealm(R, async function () {
        const out = await new AgentAuditTrail({ on: () => true,
          audit: async () => [row] }).export({ agent: near });
        const said = (out.records || []).filter(function (one) {
          return one.action_detail.service_event === 'agent.lifecycle';
        })[0];
        return said ? said.principal.principal_type + ' ' +
          said.principal.principal_id : JSON.stringify(out);
      });
    };
    const credited = [await trailOf(D), await trailOf(''),
                      await trailOf('gone' + stamp)];
    note(credited[0] === 'human ' + subjectOf(D, TWIN) &&
         credited[1] === 'human ' + subjectOf(R, TWIN) &&
         /^service urn:iya-sts:actor:unknown-realm:sha256:/.test(credited[2]),
         'I1. an act is its own administrator\'s: of the realm the row ' +
         'names, of this one where it names none, and nobody\'s where that ' +
         'realm is not known', credited.join(' | '));

    // --- J. a SPIFFE ID, and realms that share a trust domain ---------------
    const authority = require(ROOT_DIR + '/spiffe/spiffe_ca');
    const domain = authority.trustDomain(R);
    const workload = 'spiffe://' + domain + '/w';
    const keptOf = function (id, realm) {
      return inRealm(R, function () {
        const one = agents.Agents.actorHere({ name: '', sub: id,
          clientId: '', realm: realm, parties: [id] });
        return one.sub === id && one.parties.length === 1;
      });
    };
    const single = [keptOf(workload, D), keptOf(workload, R),
                   keptOf('spiffe://nobodys-' + stamp + '.example/w', D)];
    const S = R + '-s';
    const shares = realms.create({ id: S, name: S,
      overrides: { 'spiffe.trustDomain': domain } });
    const shared = [keptOf(workload, D), keptOf(workload, R)];
    // A third realm with a trust domain of its own.
    const T = R + '-t';
    const third = realms.create({ id: T, name: T });
    const thirdId = 'spiffe://' + authority.trustDomain(T) + '/w';
    const thirds = [D, T, ''].map((id) => keptOf(thirdId, id));
    note(third.ok && thirds.join() === 'false,true,false',
         'J3. one in the trust domain of a third realm means nobody, for a ' +
         'caller neither of that realm nor of this one', thirds.join());
    realms.remove(T);
    note(shares.ok && authority.trustDomain(S) === domain &&
         single.join() === 'true,true,false',
         'J1. a SPIFFE ID in the trust domain of one realm means the same ' +
         'workload to every realm, and one of no realm\'s nobody',
         JSON.stringify([shares.errors, single]));
    note(shared.join() === 'false,true',
         'J2. in a trust domain two realms share it means one to the realm ' +
         'that issued the credential, and nobody to another',
         shared.join());
    realms.remove(S);
    // --- S. the SCIM door says which realm its caller is of -----------------
    const { Scim } = require(ROOT_DIR + '/scim/scim');
    const scimDoor = new Scim(Scim.defaultDeps());
    const guardLimits = require(ROOT_DIR + '/common/agent_limits');
    const atDoor = function (realm) {
      return inRealm(realm, function () {
        const caller = scimDoor.callerActor({ scimAuth: { principal: TWIN,
          isClient: false } });
        const without = Object.assign({}, caller, { realm: '' });
        return [caller.realm === realm].concat([caller, without]
          .map(function (one) {
            const said = guardLimits.routeRefusal(one, '/config/set',
              { key: 'mail.fromName' });
            return said ? codes.codeOf(said) : 'Permit';
          })).join(' ');
      });
    };
    const scimDoors = [atDoor(R), atDoor(D)];
    note(scimDoors.join() === ['true Permit STS-AGENT-0689',
      'true Permit STS-AGENT-0689'].join(),
         'S1. a SCIM caller is of the realm that verified them, and one ' +
         'that carries no realm is refused', scimDoors.join());

    const party = agents.Agents.actorHere({ name: TWIN, kind: 'person',
      sub: 'urn:sts:client:' + CLIENT, clientId: CLIENT, realm: 'x' + stamp,
      parties: ['urn:sts:client:' + CLIENT, CLIENT, 'urn:uuid:' + near,
        { issuer: 'https://a.example', subject: 'x' }] });
    note(party.name === '' && party.sub === '' && party.clientId === '' &&
         party.parties.length === 2 &&
         party.parties.indexOf('urn:uuid:' + near) === 0,
         'H5. what is left of another realm\'s caller here is what means ' +
         'them anywhere', JSON.stringify(party));

    realms.remove(R);
    inRealm(D, function () {
      agents.act('terminate', { id: far, reason: 'admin_other_realm' },
                 'the-admin');
      applications.deleteApplication(FAR, { actor: 'test' });
    });
    server.close();
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    note(false, 'the child process ran to the end', e && e.stack);
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

// ---------------------------------------------------------------------------
// G. THE GUARD. The management API may hand the caller's bare name to an audit
// row (`actor:`, `requestedBy:`), and nothing else may be done with it: who
// the caller is to THIS realm is `common/caller_identity.ts`'s answer. Every
// other use is listed here with its reason, so a new one fails this test
// until somebody has asked whose name it is.
// ---------------------------------------------------------------------------
const NAME = new RegExp('callerNameOf\\(|callerPersonOf\\(|' +
  '\\bcaller\\s*(?:&&\\s*caller\\s*)?\\.name\\b|\\bverified\\.name\\b', 'g');
const FOR_A_ROW = new RegExp('(?:actor: |const actor = |requestedBy: )' +
  '(?:self\\.|this\\.|String\\(\\(?(?:caller && )?)?$');
const KNOWN = [
  // [the text around the use, why it looks nobody up in the ambient realm]
  ["'client:' + String(caller.clientId || ", 'a counter\'s key'],
  [': String(caller.sub || ', 'a counter\'s key, with the caller\'s realm'],
  ['serviceAccounts.isServiceAccountName(', 'run in the caller\'s realm'],
  ['requests: dualControl.list(), you: this.', 'shown to the caller'],
  ['parseBody(req)), self.', 'an audit actor, by position'],
  ['explorer.who = String(', 'shown to the caller'],
  ['admin: self.', 'handed on with its realm, for CallerIdentity'],
  ['return required; } ', 'the function itself'],
  ['log.debug("Entering AdminApi.', 'a log line'],
  ['log.debug("Leaving AdminApi.', 'a log line'],
  ['const name = caller ? String(', 'callerNameOf() itself'],
  ["(name || '(nobody)')); return name; } ", 'the function itself'],
  ["caller.kind === 'person' && ", 'callerPersonOf() itself'],
  ['caller.name ? { username: String(', 'callerPersonOf(), with its realm'],
  ["username: me.caller ? String(me.", 'shown to the caller'],
  ["caller.kind === 'person' ? String(", 'consoleLocale(), in inOwnRealm()'],
  ['const who = String(', 'consoleSetLanguage(), in inOwnRealm()'],
  ['roster = rbac.rolesOf(', 'asked with the caller\'s realm'],
  ['{ kind: caller.kind, name: ', 'shown to the caller'],
  ["caller.kind + ' ' + ", 'a log line'],
  ["door: 'admin-api', who: String(", 'for a sentence'],
  ['AdminApi.agentActorOf()."); return { name: ',
   'handed on with its realm, for Agents.actorHere()'],
  ['BrandingApi.callerOf()."); return caller ? String(', 'an audit actor'],
  ['ConditionalAccessApi.callerOf()."); return caller ? String(',
   'an audit actor']
];
// A lookup by the name an act was handed for its audit rows.
const LOOKUP = new RegExp('\\b(?:locateEntry|locate|groupsOf|groupsOfUser|' +
  'identityOf|rolesOf|owns|ownsAnything|preferredLanguageOf|languageOf|' +
  'pathFor|subjectForName)\\(\\s*(?:String\\(\\s*)?(?:ctx\\.|who\\.|opts\\.|' +
  'context\\.|s\\.)?actor\\b', 'g');
// And one by a caller's name, in the code about agents.
const BY_NAME = new RegExp(LOOKUP.source.replace(/actor\\b$/,
  'caller\\.name\\b') +
  // as the second argument of what asks a relation,
  '|\\b(?:relationsTo|answerable)\\([^;{}]*?\\bcaller\\.name\\b' +
  // or handed on as a caller, without the realm it is a name of.
  '|\\{ name: (?:String\\()?caller\\.name\\b(?![^{}]*\\brealm\\b)', 'g');
// What a file gives the caller's name to, to look it up afterwards.
const HELD = new RegExp('\\b(?:const|let|var) (\\w+)(?:: string)? = ' +
  '(?:String\\(\\s*)?\\(?(?:caller (?:&&|\\?) )?caller\\.name\\b|' +
  '\\b(?:const|let|var) \\{[^{}]*?\\bname: (\\w+)[^{}]*\\} = caller\\b', 'g');

// Every lookup by a caller's name in the code of a file about agents.
function lookedUpIn(code) {
  log.debug("Entering lookedUpIn().");
  const out = (code.match(LOOKUP) || []).concat(code.match(BY_NAME) || []);
  Array.from(code.matchAll(HELD)).forEach(function (held) {
    // As far as the end of the function, near enough: a name is used close
    // to where it is taken.
    const after = code.slice(held.index + held[0].length,
                             held.index + 2000);
    const name = held[1] || held[2];
    const asked = new RegExp(LOOKUP.source.replace(/\(\?:ctx.*$/,
      name + '\\b') + '|\\brelationsTo\\([^;{}]*?\\b' + name + '\\b');
    const found = after.match(asked);
    if (found) {
      out.push(held[0] + ' … ' + found[0]);
    }
  });
  log.debug("Leaving lookedUpIn(). " + out.length);
  return out;
}

function codeOf(file) {
  log.debug("Entering codeOf(). " + file);
  const text = fs.readFileSync(path.join(ROOT, file), 'utf8');
  log.debug("Leaving codeOf().");
  return text.replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/(^|[^:'"])\/\/.*$/gm, '$1').replace(/\s+/g, ' ');
}

function bareNamesIn(code) {
  log.debug("Entering bareNamesIn().");
  const out = [];
  NAME.lastIndex = 0;
  let m = NAME.exec(code);
  while (m) {
    const before = code.slice(Math.max(0, m.index - 120), m.index);
    if (!FOR_A_ROW.test(before) && !KNOWN.some(function (one) {
      return before.endsWith(one[0]);
    })) {
      out.push(before.slice(-60) + m[0]);
    }
    m = NAME.exec(code);
  }
  log.debug("Leaving bareNamesIn(). " + out.length);
  return out;
}

function guard(t) {
  log.debug("Entering guard().");
  const sources = function (dir) {
    log.debug("Entering sources().");
    log.debug("Leaving sources().");
    return sourceFilesIn(fs.readdirSync(path.join(ROOT, dir)))
      .map(function (name) {
        return dir + '/' + name;
      });
  };
  const api = sources('mgmt-api');
  const found = [];
  api.forEach(function (file) {
    bareNamesIn(codeOf(file)).forEach(function (one) {
      found.push(file + ': ' + one);
    });
  });
  t.check(api.length > 10 && found.length === 0,
          'G1. nothing in the management API uses the caller\'s bare name ' +
          'but for an audit row (ask common/caller_identity.ts)',
          found.join(' | '));
  const looked = [];
  api.concat(sources('admin-core'), ['authzen/authzen_admin.ts',
    'common/piv_enrolment.ts', 'common/service_accounts.ts'])
    .forEach(function (file) {
      (codeOf(file).match(LOOKUP) || []).forEach(function (one) {
        looked.push(file + ': ' + one);
      });
    });
  const about = [].concat(...['common', 'xacml', 'portal'].map(sources))
    .filter(function (file) {
      return /\/(?:portal_)?agents?[_.]/.test(file);
    }).concat(sources('authzen'), sources('account-api'));
  about.forEach(function (file) {
    lookedUpIn(codeOf(file)).forEach(function (one) {
      looked.push(file + ': ' + one);
    });
  });
  t.check(about.length > 30 && looked.length === 0,
          'G2. no act looks anybody up by the name it was handed for its ' +
          'audit rows', looked.join(' | '));
  t.check(bareNamesIn('x = require("a").pathFor(String(caller.name));')
    .length === 1 && 'groupsOf(actor)'.match(LOOKUP) !== null &&
          ['owns(caller.name, 1)', 'this.relationsTo(row, caller.name)',
            'const owner = caller.name; if (owns(owner, 1)) {',
            'const who = String(caller.name || ""); relationsTo(row, who)',
            'const { name: owner } = caller; if (owns(owner, 1)) {',
            'const who = caller ? caller.name : ""; relationsTo(row, who)',
            'const by = { name: caller.name, sub: caller.sub };']
            .every(function (one) {
              return lookedUpIn(one).length > 0;
            }) &&
          ['const actor = String(caller.name || ""); act(body, actor);',
            '{ name: caller.name, realm: caller.realm, sub: caller.sub }']
            .every(function (one) {
              return lookedUpIn(one).length === 0;
            }) &&
          bareNamesIn('{ via: 1, actor: self.callerNameOf(res) }')
            .length === 0,
          'G3. and the guard sees one when there is one');
  const agents = codeOf('common/agents.ts');
  t.check(['actorIsAgent', 'agentsOf'].every(function (name) {
    const at = agents.indexOf(' ' + name + '(given: Actor)');
    const end = agents.indexOf('Leaving Agents.' + name, at);
    const body = agents.slice(at, end);
    return at > 0 && end > at &&
      /const actor = Agents\.actorHere\(given\);/.test(body) &&
      (body.match(/\bgiven\b/g) || []).length === 2;
  }), 'G4. whether a caller is an agent is asked of who they are here, and ' +
      'of nothing else they came with');
  log.debug("Leaving guard().");
}

async function run(t) {
  log.debug("Entering run().");
  guard(t);
  const out = path.join(os.tmpdir(), 'aor-' + process.pid + '-' + Date.now() +
                        '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$|ADMIN_API_)/
        .test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', 'const HttpStatus = require(' +
      JSON.stringify(require('path').join(__dirname, '..',
        'common', 'http_status')) +
      ');\n(' + childMain.toString() + ')()'], {
      env: Object.assign(clean, { LOG_LEVEL: 'fatal', STS_LOG_LEVEL: 'fatal',
                                  AG_ROOT: ROOT, AG_OUT: out }),
      encoding: 'utf8', timeout: 180000, cwd: ROOT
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
  name: 'admin_other_realm',
  describe: 'Who a management API caller is in the realm a request is ' +
            'about (#539)',
  run: run
};
