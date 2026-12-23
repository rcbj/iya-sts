// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/scim_protect_administrators.js
//
// ---------------------------------------------------------------------------
// ADMINISTRATORS ARE NOT WRITTEN OVER SCIM, BY DEFAULT (#2733).
//
// Over HTTP to /scim/v2 of the default realm, in a child process (the
// arrangement of tests/scim_conformance_fixes.js), with a caller holding no
// console role:
//
//   A. a PATCH adding a member to the Admin Write group, a PUT of it and a
//      DELETE of it are refused 403 (STS-SCIM-0091), and the group is as it
//      was;
//   B. a POST of a group named as a role group (roles.remotePepGroup), and
//      a PUT renaming an ordinary group onto the Admin Write group's cn, are
//      refused 403;
//   C. a PATCH and a DELETE of the User of an Admin Write holder are
//      refused 403, and the person is as they were;
//   D. reads are unchanged: both are read back 200;
//   E. inside a Bulk the role group's PATCH is refused 403 alone, and an
//      ordinary operation beside it succeeds;
//   F. an ordinary person and group are written as before;
//   G. scim.protectAdministrators off: the holder's User and the Admin Write
//      group are writable again, and the Security Administrator's group is
//      still refused to a caller without SECURITY_ADMIN (#645,
//      STS-SCIM-0086).
// ---------------------------------------------------------------------------

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({
  name: 'scim_protect_administrators',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

// The child's whole program, serialised with toString() and run by `node -e`
// — so it may use nothing from this file's scope, and (root CLAUDE.md, Code
// style) it is exempt from the Entering/Leaving rule and carries its errors
// on the result it writes.
function childMain() {
  /* eslint-disable no-console */
  const ROOT = process.env.SPA_ROOT;
  const OUT = process.env.SPA_OUT;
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
          resolve({ status: res.statusCode, text: text, json: parsed });
        });
      });
      req.end(body);
    });
  }

  (async function () {
    require(ROOT + '/common/protocol_stack');
    const app = require(ROOT + '/common/app');
    const HttpStatus = require(ROOT + '/common/http_status');
    const config = require(ROOT + '/common/config');
    const realms = require(ROOT + '/common/realms');
    const audit = require(ROOT + '/common/audit');
    const ldap = require(ROOT + '/ldap/ldap_server');
    const server = http.createServer(app);
    await new Promise(function (r) {
      server.listen(0, '127.0.0.1', r);
    });
    const port = server.address().port;
    const GROUP = 'urn:ietf:params:scim:schemas:core:2.0:Group';
    const PATCH = 'urn:ietf:params:scim:api:messages:2.0:PatchOp';
    const BULK = 'urn:ietf:params:scim:api:messages:2.0:BulkRequest';
    const codeFor = function (target) {
      const row = audit.list().filter(function (event) {
        return event.errorCode &&
               String(event.target || '').indexOf(target) >= 0;
      })[0];
      return row ? row.errorCode : '';
    };

    await realms.run(realms.DEFAULT_REALM, async function () {
      const writeGroup = String(config.value('admin.writeGroup') || '');
      const pepGroup = String(config.value('roles.remotePepGroup') || '');
      const securityGroup = String(config.value('admin.securityGroup') ||
                                   '');
      ldap.createUser('spa-client', { invent: false });
      ldap.createUser('spa-admin', { invent: false });
      ldap.createUser('spa-plain', { invent: false });
      [writeGroup, securityGroup].forEach(function (cn) {
        if (cn && !ldap.readGroupEntry(ldap.groupDnFor(cn))) {
          ldap.createGroup(cn, { members: [] });
        }
      });
      ldap.addGroupMember(writeGroup, 'spa-admin', { actor: 'test' });
      // The SCIM caller holds Admin Write too: a Group's members are a
      // protected field (#2971), which a caller without ADMIN_WRITE never
      // changes, so without it every membership write below would be
      // refused for that reason and not for the one this file is about.
      ldap.addGroupMember(writeGroup, 'spa-client', { actor: 'test' });
      ldap.createGroup('spa-ordinary', { members: [] });
      const auth = { authorization: 'Basic ' +
        Buffer.from('spa-client:whatever').toString('base64') };
      const scim = function (method, p, json) {
        return request(port, method, '/scim/v2' + p,
                       { json: json, headers: auth });
      };
      const idOf = async function (type, attribute, value) {
        const r = await scim('GET', '/' + type + '?filter=' +
          encodeURIComponent(attribute + ' eq "' + value + '"'));
        return (((r.json || {}).Resources || [])[0] || {}).id || '';
      };
      const adminGroupId = await idOf('Groups', 'displayName', writeGroup);
      const securityId = await idOf('Groups', 'displayName', securityGroup);
      const ordinaryId = await idOf('Groups', 'displayName', 'spa-ordinary');
      const adminId = await idOf('Users', 'userName', 'spa-admin');
      const plainId = await idOf('Users', 'userName', 'spa-plain');
      note(adminGroupId && ordinaryId && adminId && plainId,
           'the fixtures have SCIM ids', [adminGroupId, ordinaryId, adminId,
                                          plainId].join(' '));
      const refused = function (r) {
        return r.status === HttpStatus.FORBIDDEN &&
          /scim\.protectAdministrators/.test(String((r.json || {}).detail));
      };
      const membersOf = function (cn) {
        const g = ldap.readGroupEntry(ldap.groupDnFor(cn));
        return ((g && g.members) || []).length;
      };
      const before = membersOf(writeGroup);

      // A. THE ADMIN WRITE GROUP
      let r = await scim('PATCH', '/Groups/' + adminGroupId, {
        schemas: [PATCH], Operations: [{ op: 'add', path: 'members',
                                         value: [{ value: plainId }] }] });
      note(refused(r) && membersOf(writeGroup) === before,
           'A1. a PATCH adding a member to the Admin Write group is ' +
           'refused 403, and nobody joined', r.status + ' ' + r.text);
      note(codeFor(adminGroupId) === 'STS-SCIM-0091' ||
           audit.list().some(function (row) {
             return row.errorCode === 'STS-SCIM-0091';
           }), 'A2. the refusal is recorded as STS-SCIM-0091');
      r = await scim('PUT', '/Groups/' + adminGroupId, { schemas: [GROUP],
        displayName: writeGroup, members: [{ value: plainId }] });
      note(refused(r), 'A3. a PUT of the Admin Write group is refused 403',
           r.status + ' ' + r.text);
      r = await scim('DELETE', '/Groups/' + adminGroupId);
      note(refused(r) && !!ldap.readGroupEntry(ldap.groupDnFor(writeGroup)),
           'A4. a DELETE of the Admin Write group is refused 403, and it ' +
           'is still there', r.status + ' ' + r.text);

      // B. A ROLE GROUP BY NAME
      r = await scim('POST', '/Groups', { schemas: [GROUP],
                                          displayName: pepGroup });
      note(refused(r), 'B1. a POST naming a role group (' + pepGroup +
           ') is refused 403', r.status + ' ' + r.text);
      r = await scim('PUT', '/Groups/' + ordinaryId,
                     { schemas: [GROUP], displayName: writeGroup });
      note(refused(r), 'B2. a PUT renaming an ordinary group onto the Admin ' +
           'Write group\'s cn is refused 403', r.status + ' ' + r.text);

      // C. THE HOLDER'S USER
      r = await scim('PATCH', '/Users/' + adminId, { schemas: [PATCH],
        Operations: [{ op: 'replace', path: 'active', value: false }] });
      note(refused(r), 'C1. a PATCH of an Admin Write holder\'s User is ' +
           'refused 403', r.status + ' ' + r.text);
      r = await scim('DELETE', '/Users/' + adminId);
      note(refused(r) && !!ldap.existingUserEntry('spa-admin'),
           'C2. a DELETE of an Admin Write holder\'s User is refused 403, ' +
           'and they are still there', r.status + ' ' + r.text);

      // D. READS
      const readUser = await scim('GET', '/Users/' + adminId);
      const readGroup = await scim('GET', '/Groups/' + adminGroupId);
      note(readUser.status === HttpStatus.OK &&
           readGroup.status === HttpStatus.OK,
           'D1. both are still read 200',
           readUser.status + ' ' + readGroup.status);

      // E. BULK
      r = await scim('POST', '/Bulk', { schemas: [BULK], Operations: [
        { method: 'PATCH', path: '/Groups/' + adminGroupId,
          data: { schemas: [PATCH], Operations: [{ op: 'add',
            path: 'members', value: [{ value: plainId }] }] } },
        { method: 'PATCH', path: '/Groups/' + ordinaryId,
          data: { schemas: [PATCH], Operations: [{ op: 'add',
            path: 'members', value: [{ value: plainId }] }] } }] });
      const ops = (r.json && r.json.Operations) || [];
      note(ops.length === 2 && String(ops[0].status) === '403' &&
           /^2/.test(String(ops[1].status)) &&
           membersOf(writeGroup) === before,
           'E1. inside a Bulk the role group\'s PATCH alone is refused 403',
           r.status + ' ' + JSON.stringify(ops));

      // F. ORDINARY WRITES
      r = await scim('PATCH', '/Users/' + plainId, { schemas: [PATCH],
        Operations: [{ op: 'replace', path: 'displayName',
                       value: 'Plain' }] });
      note(r.status === HttpStatus.OK,
           'F1. an ordinary person is patched as before',
           r.status + ' ' + r.text);

      // G. THE SETTING OFF
      config.setOverride('scim.protectAdministrators', 'false');
      try {
        r = await scim('PATCH', '/Users/' + adminId, { schemas: [PATCH],
          Operations: [{ op: 'replace', path: 'displayName',
                         value: 'Ada' }] });
        note(r.status === HttpStatus.OK,
             'G1. off, an Admin Write holder\'s User is patched',
             r.status + ' ' + r.text);
        r = await scim('PATCH', '/Groups/' + adminGroupId, {
          schemas: [PATCH], Operations: [{ op: 'add', path: 'members',
                                           value: [{ value: plainId }] }] });
        note(r.status === HttpStatus.OK && membersOf(writeGroup) === before + 1,
             'G2. off, the Admin Write group takes a member over SCIM ' +
             '(8a\'s door)', r.status + ' ' + r.text);
        if (securityId) {
          r = await scim('PATCH', '/Groups/' + securityId, {
            schemas: [PATCH], Operations: [{ op: 'add', path: 'members',
                                             value: [{ value: plainId }] }] });
          note(r.status === HttpStatus.FORBIDDEN &&
               !/scim\.protectAdministrators/.test(String((r.json || {})
                 .detail)),
               'G3. off, the Security Administrator\'s group is still ' +
               'refused to a caller without SECURITY_ADMIN (#645)',
               r.status + ' ' + r.text);
          r = await scim('PATCH', '/Groups/' + ordinaryId, {
            schemas: [PATCH], Operations: [{ op: 'replace',
              path: 'displayName', value: securityGroup }] });
          note(r.status === HttpStatus.FORBIDDEN,
               'G4. off, an ordinary group is not renamed onto it either',
               r.status + ' ' + r.text);
        }

        // H. THE LAST SECURITY ADMINISTRATOR (#3072), over SCIM: the
        // caller holds SECURITY_ADMIN now. One holder taken off goes
        // through the roster's claim; a write leaving nobody present, and
        // a DELETE of the group, are 400 mutability, STS-ADMIN-1135.
        if (securityId) {
          ldap.addGroupMember(securityGroup, 'spa-client', { actor: 'test' });
          ldap.addGroupMember(securityGroup, 'spa-plain', { actor: 'test' });
          const rosterDn = ldap.groupDnFor(securityGroup);
          const present = function () {
            const g = ldap.readGroupEntry(rosterDn);
            return ((g && g.members) || []).filter(function (m) {
              return m.present && m.kind === 'entry' &&
                /^uid=/i.test(String(m.dn || ''));
            }).length;
          };
          const holdersBefore = present();
          r = await scim('PATCH', '/Groups/' + securityId, {
            schemas: [PATCH], Operations: [{ op: 'remove',
              path: 'members[value eq "' + plainId + '"]' }] });
          note(r.status === HttpStatus.OK &&
               present() === holdersBefore - 1,
               'H1. a PATCH taking one Security Administrator off is ' +
               'made, through the roster\'s claim',
               r.status + ' ' + r.text);
          const mutability = function (answer) {
            return answer.status === HttpStatus.BAD_REQUEST &&
              (answer.json || {}).scimType === 'mutability';
          };
          r = await scim('PUT', '/Groups/' + securityId, { schemas: [GROUP],
            displayName: securityGroup,
            members: [{ value: ordinaryId }] });
          note(mutability(r) && present() === holdersBefore - 1 &&
               audit.list().some(function (row) {
                 return row.errorCode === 'STS-ADMIN-1135';
               }),
               'H2. a PUT leaving no Security Administrator is 400 ' +
               'mutability, STS-ADMIN-1135', r.status + ' ' + r.text);
          r = await scim('DELETE', '/Groups/' + securityId);
          note(mutability(r) && !!ldap.readGroupEntry(rosterDn),
               'H3. a DELETE of the Security Administrator\'s group is ' +
               '400 mutability, and it stays', r.status + ' ' + r.text);
        }
      } finally {
        config.setOverride('scim.protectAdministrators', 'true');
      }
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
  const out = path.join(os.tmpdir(), 'scim-protect-administrators-' +
                        process.pid + '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|SCIM_|OAUTH2_|LDAP_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', '(' + childMain.toString() + ')()'], {
      env: Object.assign(clean,
                         { LOG_LEVEL: 'fatal', SPA_ROOT: ROOT, SPA_OUT: out }),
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
  name: 'scim_protect_administrators',
  describe: 'scim.protectAdministrators (#2733): /scim/v2 refuses every ' +
            'write of a role group and of an administrator\'s User, in a ' +
            'Bulk too, reads unchanged; off, 8a\'s door and #645\'s rule',
  run: run
};
