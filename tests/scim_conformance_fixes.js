// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/scim_conformance_fixes.js
//
// ---------------------------------------------------------------------------
// THE REGRESSION CHECKS FOR WHAT THE TWO SCIM HARNESSES FOUND (#206).
//
// tests/protocol/sts_scim_conformance.js runs python-scim's scim2-tester and
// scim2/test-suite against a running service; this holds each defect they
// found, in process and over HTTP to /scim/v2 of the default realm, so that a
// change to scim/ that brings one back fails `npm test` without either
// harness installed. One check per fix, named for what it holds:
//
//   S. the published schemas say what the directory holds (no nickName,
//      roles …, no members.display, the canonical types), and `schemas` is
//      returned under `?attributes=`;
//   M. a manager goes out as an id with a $ref, never as a DN;
//   G. a Group member has a $ref and no DN `display`, and a removed
//      `members` is left out rather than sent as [];
//   D. a duplicate email is stored once; a `home` email is refused;
//      `primary` is not invented;
//   F. a filter ignores case where the attribute does, and ordering a
//      boolean is refused invalidFilter (STS-SCIM-0082);
//   P. If-Match on a write is 412 (STS-SCIM-0081) and `*` is not;
//   U. an unknown path under /scim/v2 is a SCIM 404 (STS-SCIM-0080);
//   X. a PATCH on a whole extension: a value naming its own schema, and a
//      remove of every attribute;
//   L. an add of a value the resource already holds changes nothing, so
//      meta.lastModified does not move (RFC 7644 section 3.5.2.1) — asked
//      across a second boundary, where the write used to show;
//   I. scim.inventOnCreate: on, a development-mode create is filled in;
//      off, it holds only what was sent;
//   B. a startIndex past totalResults is an empty page with itemsPerPage
//      0, for Users, Groups and .search (#354, RFC 7644 section 3.4.2.4);
//   K. a userName written like another person's as a Kerberos principal is
//      409 uniqueness, on a create and on a change of userName (#3349).
//
// A CHILD PROCESS, as tests/stable_subject.js runs one: the protocol stack
// and a listener are loaded once, fresh, and nothing leaks into the runner.
// ---------------------------------------------------------------------------

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({ name: 'scim_conformance_fixes',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

const ROOT = path.join(__dirname, '..');

// The child's whole program, serialised with toString() and run by `node -e`
// — so it may use nothing from this file's scope, and (root CLAUDE.md, Code
// style) it is exempt from the Entering/Leaving rule and carries its errors
// on the result it writes.
function childMain() {
  /* eslint-disable no-console */
  const ROOT = process.env.SC_ROOT;
  const OUT = process.env.SC_OUT;
  const http = require('http');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }
  function request(port, method, urlPath, opts) {
    const o = opts || {};
    return new Promise(function (resolve) {
      const body = o.json !== undefined ? JSON.stringify(o.json) : '';
      const headers = Object.assign({}, o.headers || {});
      if (o.json !== undefined) {
        headers['content-type'] = 'application/scim+json';
        headers['content-length'] = Buffer.byteLength(body);
      }
      const req = http.request({ host: '127.0.0.1', port: port, path: urlPath,
                                 method: method, headers: headers },
                               function (res) {
        let text = '';
        res.on('data', function (c) {
          text += c;
        });
        res.on('end', function () {
          let parsed = null;
          try {
            parsed = JSON.parse(text);
          } catch (e) {
            parsed = { parseError: e.message };
          }
          resolve({ status: res.statusCode, text: text, json: parsed,
                    type: String(res.headers['content-type'] || '') });
        });
      });
      req.end(body);
    });
  }

  (async function () {
    require(ROOT + '/common/protocol_stack');
    const app = require(ROOT + '/common/app');
    const config = require(ROOT + '/common/config');
    const realms = require(ROOT + '/common/realms');
    const audit = require(ROOT + '/common/audit');
    const ldap = require(ROOT + '/ldap/ldap_server');
    const server = http.createServer(app);
    await new Promise(function (r) {
      server.listen(0, '127.0.0.1', r);
    });
    const port = server.address().port;
    const USER = 'urn:ietf:params:scim:schemas:core:2.0:User';
    const GROUP = 'urn:ietf:params:scim:schemas:core:2.0:Group';
    const ENT = 'urn:ietf:params:scim:schemas:extension:enterprise:2.0:User';
    const PATCH = 'urn:ietf:params:scim:api:messages:2.0:PatchOp';
    const lastCode = function (target) {
      const row = audit.list().filter(function (event) {
        return String(event.target || '').indexOf(target) >= 0 &&
               event.errorCode;
      })[0];
      return row ? row.errorCode : '';
    };

    await realms.run(realms.DEFAULT_REALM, async function () {
      ldap.createUser('sc-client', { invent: false });
      // An administrator: G2 takes a Group's members away, a protected
      // field a SCIM caller changes only holding ADMIN_WRITE (#2971).
      require(ROOT + '/admin-ui/admin_rbac').grant('sc-client', 'write',
        { via: 'test', actor: 'test' });
      const auth = { authorization: 'Basic ' +
        Buffer.from('sc-client:whatever').toString('base64') };
      const scim = function (method, p, json, extra) {
        return request(port, method, '/scim/v2' + p, {
          json: json,
          headers: Object.assign({}, auth, extra || {}) });
      };
      config.setOverride('scim.inventOnCreate', 'false');

      // S. THE SCHEMAS
      let r = await scim('GET', '/Schemas/' + USER);
      const names = ((r.json && r.json.attributes) || []).map(function (a) {
        return a.name;
      });
      const sub = function (attr, name) {
        const one = ((r.json && r.json.attributes) || []).filter(function (a) {
          return a.name === attr;
        })[0];
        return one && (one.subAttributes || []).filter(function (a) {
          return a.name === name;
        })[0];
      };
      note(names.indexOf('userName') >= 0 &&
           ['nickName', 'locale', 'timezone', 'ims', 'photos', 'roles',
            'entitlements', 'x509Certificates'].every(function (n) {
             return names.indexOf(n) < 0;
           }),
           'S1. /Schemas lists no User attribute the directory cannot hold',
           names.join(','));
      const emailType = sub('emails', 'type');
      note(emailType && JSON.stringify(emailType.canonicalValues) ===
           '["work"]' && !sub('emails', 'primary') &&
           !sub('emails', 'display') && !sub('name', 'middleName'),
           'S2. emails.type offers only "work", and no primary, display or ' +
           'middleName is published',
           JSON.stringify(emailType));
      r = await scim('GET', '/Schemas/' + GROUP);
      const members = ((r.json && r.json.attributes) || []).filter(
        function (a) {
          return a.name === 'members';
        })[0];
      note(members && !(members.subAttributes || []).some(function (a) {
        return a.name === 'display';
      }), 'S3. a Group member has no display in /Schemas (RFC 7643 8.7.1)',
      JSON.stringify(members && members.subAttributes.map(function (a) {
        return a.name;
      })));

      // M. THE MANAGER
      r = await scim('POST', '/Users', { schemas: [USER],
                                         userName: 'sc-manager' });
      const managerId = r.json && r.json.id;
      r = await scim('POST', '/Users', { schemas: [USER, ENT],
        userName: 'sc-report', [ENT]: { manager: { value: managerId } } });
      const reportId = r.json && r.json.id;
      const manager = r.json && r.json[ENT] && r.json[ENT].manager;
      note(r.status === HttpStatus.CREATED && manager && manager
        .value === managerId &&
           /\/scim\/v2\/Users\//.test(String(manager.$ref)),
           'M1. a manager goes out as the manager\'s id, with a $ref, and ' +
           'never as a DN', r.status + ' ' + JSON.stringify(manager));

      // S4. `schemas` under ?attributes=
      r = await scim('GET', '/Users/' + reportId + '?attributes=userName');
      note(r.status === HttpStatus.OK && Array.isArray(r.json.schemas) &&
           r.json.userName === 'sc-report',
           'S4. ?attributes=userName still returns schemas',
           r.status + ' ' + r.text.slice(0, 200));

      // G. GROUP MEMBERS
      r = await scim('POST', '/Groups', { schemas: [GROUP],
        displayName: 'sc-group', members: [{ value: reportId }] });
      const groupId = r.json && r.json.id;
      const member = r.json && r.json.members && r.json.members[0];
      note(r.status === HttpStatus.CREATED && member && member
        .value === reportId &&
           member.display === undefined && member.type === 'User' &&
           /\/scim\/v2\/Users\//.test(String(member.$ref)),
           'G1. a member carries a $ref and no DN display',
           r.status + ' ' + JSON.stringify(member));
      r = await scim('PATCH', '/Groups/' + groupId, { schemas: [PATCH],
        Operations: [{ op: 'remove', path: 'members' }] });
      note(r.status === HttpStatus.OK && r.json && r.json.members === undefined,
           'G2. a removed members is left out, not sent as []',
           r.status + ' ' + r.text.slice(0, 300));

      // D. MULTI-VALUED MEMBERS
      r = await scim('POST', '/Users', { schemas: [USER],
        userName: 'sc-dup', emails: [
          { value: 'dup@example.test', type: 'work' },
          { value: 'DUP@example.test', type: 'work' }],
        phoneNumbers: [{ value: '+1 555 0100', type: 'work',
                         primary: false }] });
      note(r.status === HttpStatus.CREATED && (r.json.emails || [])
        .length === 1 &&
           r.json.phoneNumbers && r.json.phoneNumbers[0].primary === undefined,
           'D1. a duplicate email is stored once, and primary is not ' +
           'invented', r.status + ' ' + JSON.stringify(r.json &&
             [r.json.emails, r.json.phoneNumbers]));
      r = await scim('POST', '/Users', { schemas: [USER],
        userName: 'sc-home', emails: [{ value: 'h@example.test',
                                        type: 'home' }] });
      note(r.status === HttpStatus.BAD_REQUEST && r.json && r.json
        .scimType === 'invalidValue',
           'D2. an email of a type the directory cannot hold is refused',
           r.status + ' ' + r.text.slice(0, 200));

      // F. FILTERS
      r = await scim('GET', '/Users?filter=' +
        encodeURIComponent('userName eq "SC-REPORT"'));
      note(r.status === HttpStatus.OK && r.json.totalResults === 1,
           'F1. userName (caseExact false) matches without regard to case',
           r.status + ' ' + r.text.slice(0, 200));
      r = await scim('GET', '/Users?filter=' +
        encodeURIComponent('id eq "' + reportId.toUpperCase() + '"'));
      note(r.status === HttpStatus.OK && r.json.totalResults === 0,
           'F2. id (caseExact true) still compares exactly',
           r.status + ' ' + r.text.slice(0, 200));
      r = await scim('GET', '/Users?filter=' +
        encodeURIComponent('active gt true'));
      note(r.status === HttpStatus.BAD_REQUEST && r.json
        .scimType === 'invalidFilter' &&
           lastCode('/scim/v2/Users') === 'STS-SCIM-0082',
           'F3. ordering a boolean is refused invalidFilter, STS-SCIM-0082',
           r.status + ' ' + lastCode('/scim/v2/Users') + ' ' +
           r.text.slice(0, 200));

      // P. IF-MATCH
      r = await scim('PUT', '/Users/' + reportId, { schemas: [USER],
        userName: 'sc-report' }, { 'if-match': 'W/"1"' });
      note(r.status === HttpStatus.PRECONDITION_FAILED &&
           lastCode('/scim/v2/Users/') ===
           'STS-SCIM-0081',
           'P1. If-Match on a write is 412, STS-SCIM-0081',
           r.status + ' ' + lastCode('/scim/v2/Users/'));
      r = await scim('PUT', '/Users/' + reportId, { schemas: [USER],
        userName: 'sc-report' }, { 'if-match': '*' });
      note(r.status === HttpStatus.OK, 'P2. If-Match: * is performed', r
        .status);

      // U. UNKNOWN PATHS
      r = await scim('GET', '/NoSuchThing');
      note(r.status === HttpStatus.NOT_FOUND && /scim\+json/.test(r.type) && r
        .json &&
           Array.isArray(r.json.schemas) &&
           lastCode('/scim/v2/NoSuchThing') === 'STS-SCIM-0080',
           'U1. an unknown path under /scim/v2 is a SCIM 404, STS-SCIM-0080',
           r.status + ' ' + r.type + ' ' + r.text.slice(0, 120));

      // X. WHOLE-EXTENSION PATCH
      r = await scim('PATCH', '/Users/' + reportId, { schemas: [PATCH],
        Operations: [{ op: 'add', path: ENT, value: { schemas: [ENT],
          employeeNumber: '42' } }] });
      note(r.status === HttpStatus.OK && r.json[ENT] &&
           r.json[ENT].employeeNumber === '42',
           'X1. an extension value naming its own schema is applied',
           r.status + ' ' + r.text.slice(0, 200));
      r = await scim('PATCH', '/Users/' + reportId, { schemas: [PATCH],
        Operations: [{ op: 'remove', path: ENT }] });
      note(r.status === HttpStatus.OK && r.json[ENT] === undefined,
           'X2. removing a whole extension removes every attribute of it',
           r.status + ' ' + r.text.slice(0, 200));

      // L. AN ADD OF AN EXISTING VALUE CHANGES NOTHING (2026-09-26): the
      // PATCH rewrote the entry and moved modifyTimestamp whenever the
      // rewrite crossed a second, which scim2/test-suite caught once in a
      // full run. The wait makes this check cross one every time.
      r = await scim('POST', '/Users', { schemas: [USER],
        userName: 'sc-addexist', displayName: 'Existing Value' });
      const addId = r.json && r.json.id;
      const lastBefore = r.json && r.json.meta && r.json.meta.lastModified;
      await new Promise(function (done) { setTimeout(done, 1200); });
      r = await scim('PATCH', '/Users/' + addId, { schemas: [PATCH],
        Operations: [{ op: 'add', path: 'displayName',
                       value: 'Existing Value' }] });
      const patchStatus = r.status;
      r = await scim('GET', '/Users/' + addId);
      note((patchStatus === 200 || patchStatus === 204) && lastBefore &&
           r.json && r.json.meta && r.json.meta.lastModified === lastBefore,
           'L1. adding a value the user already holds leaves lastModified ' +
           'where it was',
           patchStatus + ' ' + lastBefore + ' -> ' +
           (r.json && r.json.meta && r.json.meta.lastModified));

      // I. scim.inventOnCreate
      r = await scim('POST', '/Users', { schemas: [USER],
                                         userName: 'sc-plain' });
      note(r.status === HttpStatus.CREATED && r.json.emails === undefined &&
           r.json.name === undefined,
           'I1. off, a create holds only what was sent',
           r.status + ' ' + r.text.slice(0, 200));
      config.setOverride('scim.inventOnCreate', 'true');
      r = await scim('POST', '/Users', { schemas: [USER],
                                         userName: 'sc-invented' });
      note(r.status === HttpStatus.CREATED && Array.isArray(r.json.emails),
           'I2. on (the default), a development-mode create is filled in',
           r.status + ' ' + r.text.slice(0, 200));

      // B. A startIndex PAST totalResults IS AN EMPTY PAGE (#354).
      // scimmy's ListResponse returns the first rows again once startIndex
      // is past the list; forTheWire() empties that page. An in-range page
      // keeps its rows, and its itemsPerPage is how many it returned rather
      // than the count asked for (rcbj on #695).
      config.setOverride('scim.inventOnCreate', 'false');
      const SEARCH = 'urn:ietf:params:scim:api:messages:2.0:SearchRequest';
      const pageUsers = ['sc-page-a', 'sc-page-b', 'sc-page-c', 'sc-page-d'];
      let madeUsers = 0;
      for (let i = 0; i < pageUsers.length; i++) {
        r = await scim('POST', '/Users', { schemas: [USER],
                                           userName: pageUsers[i] });
        if (r.status === HttpStatus.CREATED) {
          madeUsers += 1;
        }
      }
      note(madeUsers === 4, 'B0. the four page users were created',
           String(madeUsers));
      const pageFilter = encodeURIComponent('userName sw "sc-page-"');
      const namesOf = function (response) {
        const body = response && response.json;
        return ((body && body.Resources) || []).map(function (one) {
          return one.userName || one.displayName || '';
        });
      };
      const pageShape = function (response) {
        const body = response && response.json;
        return response.status + ' total=' +
          (body && body.totalResults) + ' start=' +
          (body && body.startIndex) + ' per=' +
          (body && body.itemsPerPage) + ' [' +
          namesOf(response).join(',') + ']';
      };
      r = await scim('GET', '/Users?filter=' + pageFilter +
                     '&count=1000&startIndex=1');
      const order = namesOf(r);
      note(r.status === HttpStatus.OK && r.json.totalResults === 4 &&
           order.length === 4,
           'B1. startIndex 1 returns the four names once',
           pageShape(r));
      r = await scim('GET', '/Users?filter=' + pageFilter +
                     '&count=1000&startIndex=5');
      note(r.status === HttpStatus.OK && r.json.totalResults === 4 &&
           r.json.startIndex === 5 && namesOf(r).length === 0 &&
           r.json.itemsPerPage === 0,
           'B2. startIndex 5 of 4 Users is an empty page',
           pageShape(r));
      r = await scim('GET', '/Users?attributes=userName&filter=' +
                     pageFilter + '&count=2&startIndex=100');
      note(r.status === HttpStatus.OK && r.json.totalResults === 4 &&
           r.json.startIndex === 100 && namesOf(r).length === 0 &&
           r.json.itemsPerPage === 0,
           'B3. startIndex 100 with count 2 is empty, not the first 2',
           pageShape(r));
      r = await scim('GET', '/Users?filter=' + pageFilter +
                     '&count=2&startIndex=3');
      note(r.status === HttpStatus.OK && r.json.totalResults === 4 &&
           r.json.startIndex === 3 && r.json.itemsPerPage === 2 &&
           namesOf(r).join(',') === order.slice(2).join(','),
           'B4. startIndex 3 count 2 is the third and fourth names',
           pageShape(r) + ' vs ' + order.slice(2).join(','));
      r = await scim('GET', '/Users?filter=' + pageFilter +
                     '&count=10&startIndex=3');
      note(r.status === HttpStatus.OK && r.json.totalResults === 4 &&
           r.json.startIndex === 3 && r.json.itemsPerPage === 2 &&
           namesOf(r).join(',') === order.slice(2).join(','),
           'B5. a short in-range page says how many it returned (#695)',
           pageShape(r));
      r = await scim('GET', '/Users?filter=' + pageFilter +
                     '&count=10&startIndex=4');
      note(r.status === HttpStatus.OK && r.json.totalResults === 4 &&
           r.json.startIndex === 4 && r.json.itemsPerPage === 1 &&
           namesOf(r).length === 1 && namesOf(r)[0] === order[3],
           'B6. startIndex equal to totalResults is the last name',
           pageShape(r));
      const pageGroups = ['sc-page-g1', 'sc-page-g2', 'sc-page-g3'];
      let madeGroups = 0;
      for (let g = 0; g < pageGroups.length; g++) {
        r = await scim('POST', '/Groups', { schemas: [GROUP],
                                            displayName: pageGroups[g] });
        if (r.status === HttpStatus.CREATED) {
          madeGroups += 1;
        }
      }
      note(madeGroups === 3, 'B7. the three page groups were created',
           String(madeGroups));
      const groupFilter = encodeURIComponent('displayName sw "sc-page-"');
      r = await scim('GET', '/Groups?filter=' + groupFilter +
                     '&count=2&startIndex=9');
      note(r.status === HttpStatus.OK && r.json.totalResults === 3 &&
           r.json.startIndex === 9 && namesOf(r).length === 0 &&
           r.json.itemsPerPage === 0,
           'B8. a Group startIndex past the end is an empty page',
           pageShape(r));
      r = await scim('POST', '/Users/.search', { schemas: [SEARCH],
        filter: 'userName sw "sc-page-"', startIndex: 5, count: 1000 });
      note(r.status === HttpStatus.OK && r.json.totalResults === 4 &&
           r.json.startIndex === 5 && namesOf(r).length === 0 &&
           r.json.itemsPerPage === 0,
           'B9. POST /Users/.search past the end is an empty page',
           pageShape(r));
      r = await scim('POST', '/.search', { schemas: [SEARCH],
                                           startIndex: 100000, count: 2 });
      note(r.status === HttpStatus.OK && r.json.startIndex === 100000 &&
           r.json.totalResults > 0 && r.json.totalResults < 100000 &&
           namesOf(r).length === 0 && r.json.itemsPerPage === 0,
           'B10. POST /.search past the end is empty, not the first rows',
           pageShape(r));
      r = await scim('GET', '/Users?filter=' +
                     encodeURIComponent('userName eq "sc-page-nobody"') +
                     '&count=10');
      note(r.status === HttpStatus.OK && r.json.totalResults === 0 &&
           namesOf(r).length === 0 && r.json.itemsPerPage === 0,
           'B11. a filter that matches nobody has itemsPerPage 0',
           pageShape(r));
      r = await scim('GET', '/Users?filter=' + pageFilter + '&count=0');
      note(r.status === HttpStatus.OK && r.json.totalResults === 4 &&
           namesOf(r).length === 0 && r.json.itemsPerPage === 0,
           'B12. count 0 is an empty page and the match is still counted',
           pageShape(r));
      // RFC 7644 section 3.4.2.4: "A value less than 1 SHALL be interpreted
      // as 1" (#695: no case sent one).
      const lowStarts = ['0', '-1'];
      for (let k = 0; k < lowStarts.length; k++) {
        r = await scim('GET', '/Users?filter=' + pageFilter +
                       '&count=2&startIndex=' + lowStarts[k]);
        note(r.status === HttpStatus.OK && r.json.totalResults === 4 &&
             r.json.startIndex === 1 &&
             namesOf(r).join(',') === order.slice(0, 2).join(','),
             'B' + (13 + k) + '. startIndex ' + lowStarts[k] +
             ' is read as 1: the first two names',
             pageShape(r) + ' vs ' + order.slice(0, 2).join(','));
      }

      // R. A CREATE REFUSED AFTER ITS ENTRY WAS WRITTEN LEAVES NOTHING
      // (ASVS 5.0.0 2.3.3): the write that merges the resource is made to
      // refuse, and the same userName must then be creatable, not a 409.
      const realWrite = ldap.writePerson;
      ldap.writePerson = function () {
        return { ok: false, reason: 'refused for the test' };
      };
      try {
        r = await scim('POST', '/Users', { schemas: [USER],
                                           userName: 'sc-undone' });
      } finally {
        ldap.writePerson = realWrite;
      }
      note(r.status === HttpStatus.BAD_REQUEST,
           'R1. a create refused after its entry was written is refused',
           r.status + ' ' + r.text.slice(0, 160));
      r = await scim('POST', '/Users', { schemas: [USER],
                                         userName: 'sc-undone' });
      note(r.status === HttpStatus.CREATED,
           'R2. and left no entry behind: the same userName is created ' +
           'again rather than meeting a 409',
           r.status + ' ' + r.text.slice(0, 160));

      // K. THE FIRST HOLDER OF A NAME KEEPS IT.
      const suffix = '@' + require(ROOT + '/kerberos/krb5_principals')
        .REALM.toLowerCase();
      const alike = function (got) {
        return got.status === HttpStatus.CONFLICT &&
          got.json.scimType === 'uniqueness' &&
          /cannot be a username here/.test(got.json.detail) &&
          !/STS-/.test(got.text);
      };
      r = await scim('POST', '/Users', { schemas: [USER],
                                         userName: 'sc-kerb' });
      note(r.status === HttpStatus.CREATED, 'K0. the first holder',
           r.status + ' ' + r.text.slice(0, 160));
      r = await scim('POST', '/Users', { schemas: [USER],
                                         userName: 'sc-kerb' + suffix });
      note(alike(r) && !ldap.existingUserEntry('sc-kerb' + suffix),
           'K1. a create of a userName written like theirs is 409',
           r.status + ' ' + r.text.slice(0, 200));
      r = await scim('POST', '/Users', { schemas: [USER],
                                         userName: 'sc-other' });
      const otherId = r.json.id;
      r = await scim('PUT', '/Users/' + otherId, { schemas: [USER],
        id: otherId, userName: 'sc-kerb' + suffix });
      note(alike(r) && !ldap.existingUserEntry('sc-kerb' + suffix),
           'K2. and so is a change of userName to it',
           r.status + ' ' + r.text.slice(0, 200));
      r = await scim('PATCH', '/Users/' + otherId, {
        schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
        Operations: [{ op: 'replace', path: 'userName',
                       value: 'sc-kerb' + suffix }] });
      note(alike(r) && !ldap.existingUserEntry('sc-kerb' + suffix),
           'K2b. and by PATCH', r.status + ' ' + r.text.slice(0, 200));
      // Two people from while the realm had no KDC are still updated.
      config.setOverride('krb5.enabled', 'false');
      const beside = await scim('POST', '/Users', { schemas: [USER],
                                         userName: 'sc-kerb' + suffix });
      config.clearOverride('krb5.enabled');
      r = await scim('PUT', '/Users/' + beside.json.id, { schemas: [USER],
        id: beside.json.id, userName: 'sc-kerb' + suffix,
        displayName: 'Beside' });
      note(beside.status === HttpStatus.CREATED &&
           r.status === HttpStatus.OK && r.json.displayName === 'Beside',
           'K3. an update that leaves the userName as it was is not asked',
           beside.status + ' ' + r.status + ' ' + r.text.slice(0, 200));
    });
    server.close();
    require('fs').writeFileSync(OUT, JSON.stringify({ findings: findings }));
    process.exit(0);
  })().catch(function (e) {
    findings.push({ ok: false, what: 'the child ran to the end',
                    detail: e && e.stack });
    require('fs').writeFileSync(OUT, JSON.stringify({ findings: findings }));
    process.exit(0);
  });
}

function run(t) {
  log.debug("Entering run().");
  const out = path.join(os.tmpdir(), 'scim-conformance-fixes-' +
                        process.pid + '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|SCIM_|OAUTH2_|LDAP_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', 'const HttpStatus = require(' +
      JSON.stringify(require('path').join(__dirname, '..',
        'common', 'http_status')) +
      ');\n(' + childMain.toString() + ')()'], {
      env: Object.assign(clean,
                         { LOG_LEVEL: 'fatal', SC_ROOT: ROOT, SC_OUT: out }),
      encoding: 'utf8', timeout: 240000, cwd: ROOT
    });
  let report = null;
  try {
    report = JSON.parse(fs.readFileSync(out, 'utf8'));
    fs.unlinkSync(out);
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    report = null;
  }
  if (t.check(!!report, 'the child process reported',
              'exit ' + result.status + ' ' +
              String(result.stderr || '').slice(-800))) {
    report.findings.forEach(function (one) {
      t.check(one.ok, one.what, one.detail);
    });
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'scim_conformance_fixes',
  describe: 'what the SCIM conformance harnesses found (#206): the published ' +
            'schemas, the manager id, member $ref, duplicates and canonical ' +
            'types, case-insensitive filters and invalidFilter, If-Match ' +
            '412, the SCIM 404, whole-extension PATCH, scim.inventOnCreate, ' +
            'and a startIndex past totalResults as an empty page (#354)',
  run: run
};
