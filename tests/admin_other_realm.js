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
        return String(one.actor).split(' ')[0] === TWIN &&
          one.channel === 'http';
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
    // Whatever reads the log by the actor tells the two apart.
    const LABEL = TWIN + ' (realm ' + realms.DEFAULT_ID + ')';
    note(rowsBy.every(function (one) {
      return one.actor === ((one.detail || {}).actorRealm ? LABEL : TWIN);
    }), 'A2. and its actor carries that realm',
         JSON.stringify(rowsBy.slice(0, 3).map(function (one) {
           return [one.actor, one.detail];
         })));
    const views = require(ROOT_DIR + '/admin-core/admin_views');
    const found = inRealm(R, function () {
      return [LABEL, TWIN].map(function (actor) {
        const view = views.auditView({ actor: actor });
        return { rows: view.filtered.length,
                 other: view.filtered.filter(function (one) {
                   return one.actor !== TWIN;
                 }).length,
                 linked: Object.keys(view.json.knownActors || {}) };
      });
    });
    note(found[0].rows > 0 && found[0].rows === found[0].other &&
         found[1].rows > found[0].rows &&
         found.every(function (one) {
           return one.linked.indexOf(LABEL) < 0;
         }), 'A3. the console\'s actor search finds the one by their realm, ' +
         'and links them to nobody\'s page of this one',
         JSON.stringify(found));

    realms.remove(R);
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
  '\\b(?:caller|apiCaller|adminApiCaller)\\s*(?:&&\\s*caller\\s*)?' +
  '\\.(?:name|username)\\b', 'g');
// And whatever a file calls the caller: `const verified = req.adminApiCaller`.
const ALIAS = new RegExp('\\b(?:const|let|var) (\\w+)(?:: [^=;]+)? = ' +
  '[^;]{0,120}?(?:\\bapiCaller|adminApiCaller|callerPersonOf\\()[^;]*;', 'g');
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
  ['BrandingApi.callerOf()."); return caller ? String(', 'an audit actor'],
  ['ConditionalAccessApi.callerOf()."); return caller ? String(',
   'an audit actor']
];
// A lookup by the name an act was handed for its audit rows.
const LOOKUP = new RegExp('\\b(?:locateEntry|locate|groupsOf|groupsOfUser|' +
  'identityOf|rolesOf|owns|ownsAnything|preferredLanguageOf|languageOf|' +
  'pathFor|subjectForName|entryOf|dnOf|personEntryOf)\\(\\s*' +
  '(?:String\\(\\s*\\(?)?(?:\\w+ && )?(?:\\w+\\.)*actor\\b', 'g');

// This service's own modules a source requires: what it can hand an actor to.
function requiredBy(file) {
  log.debug("Entering requiredBy(). " + file);
  const out = [];
  const text = codeOf(file);
  const asked = new RegExp('require\\(\'(\\.\\.?/[^\']+)\'\\)', 'g');
  let m = asked.exec(text);
  while (m) {
    const base = path.normalize(path.join(path.dirname(file), m[1]));
    const found = [base + '.ts', base + '.js'].filter(function (one) {
      return fs.existsSync(path.join(ROOT, one));
    });
    out.push.apply(out, found);
    m = asked.exec(text);
  }
  log.debug("Leaving requiredBy(). " + out.length);
  return out;
}

function codeOf(file) {
  log.debug("Entering codeOf(). " + file);
  const text = fs.readFileSync(path.join(ROOT, file), 'utf8');
  log.debug("Leaving codeOf().");
  return text.replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/(^|[^:'"])\/\/.*$/gm, '$1').replace(/\s+/g, ' ');
}

// What the caller is called in this source: NAME, and the file's own aliases.
function namesOfCaller(code) {
  log.debug("Entering namesOfCaller().");
  const aliases = [];
  ALIAS.lastIndex = 0;
  let m = ALIAS.exec(code);
  while (m) {
    if (aliases.indexOf(m[1]) < 0) {
      aliases.push(m[1]);
    }
    // From just behind the name: one declaration may hold the next.
    ALIAS.lastIndex = m.index + 6;
    m = ALIAS.exec(code);
  }
  log.debug("Leaving namesOfCaller(). " + aliases.length);
  return aliases.length ? new RegExp(NAME.source + '|\\b(?:' +
    aliases.join('|') + ')\\.(?:name|username)\\b', 'g')
    : new RegExp(NAME.source, 'g');
}

function bareNamesIn(code) {
  log.debug("Entering bareNamesIn().");
  const out = [];
  const names = namesOfCaller(code);
  let m = names.exec(code);
  while (m) {
    const before = code.slice(Math.max(0, m.index - 120), m.index);
    if (!FOR_A_ROW.test(before) && !KNOWN.some(function (one) {
      return before.endsWith(one[0]);
    })) {
      out.push(before.slice(-60) + m[0]);
    }
    m = names.exec(code);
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
  const given = {};
  api.concat(sources('admin-core'), ['authzen/authzen_admin.ts',
    'common/piv_enrolment.ts', 'common/service_accounts.ts']).forEach(function (
    file) {
    given[file] = true;
  });
  api.forEach(function (file) {
    requiredBy(file).forEach(function (one) {
      given[one] = true;
    });
  });
  Object.keys(given).forEach(function (file) {
    (codeOf(file).match(LOOKUP) || []).forEach(function (one) {
      looked.push(file + ': ' + one);
    });
  });
  t.check(Object.keys(given).length > 100 && looked.length === 0,
          'G2. no act looks anybody up by the name it ' +
          'was handed for its audit rows', looked.join(' | '));
  t.check(bareNamesIn('x = require("a").pathFor(String(caller.name));')
    .length === 1 && 'groupsOf(actor)'.match(LOOKUP) !== null &&
          bareNamesIn('{ via: 1, actor: self.callerNameOf(res) }')
            .length === 0,
          'G3. and the guard sees one when there is one');
  t.check(['f(res.locals.apiCaller.name)', 'f(req.adminApiCaller.name)',
           'f(me.caller.name)', 'const it = req.adminApiCaller; f(it.name);',
           'const p = self.callerPersonOf(res); const n = 1; f(p.username);']
    .every(function (one) {
      return bareNamesIn(one).some(function (use) {
        return /name$/.test(use);
      });
    }) && 'dnOf(spec.actor)'.match(LOOKUP) !== null,
          'G4. whatever the caller is called there');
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
