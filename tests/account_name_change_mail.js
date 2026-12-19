// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';

// ===========================================================================
// tests/account_name_change_mail.js — A PERSON IS TOLD THEIR SIGN-IN NAME
// CHANGED (ASVS 5.0.0 6.3.7, 2026-11-30).
//
// A rename of a person (an LDAP modifyDN) and an administrator's
// `set-pseudonyms` (`writePseudonyms()`) sent no notice. Both reach
// `ldap_server.js`'s `noteCredentialAttributes()` now, which hands
// `mail_uses.ts`'s `credentialChanged()` a `username` or `sign-in-names`
// line: the existing `credential-changed` notice, its batch and its dedup.
// In a child, because requiring the directory loads the protocol stack.
//
//   1. A rename with deleteOldRdn is ONE `username` line, `changed`, naming
//      the old and the new name, for the person under the new name.
//   2. A rename keeping the old uid is told too (`added`).
//   3. A modify of anything else, and a modify that only ADDS a uid (a
//      sign-in folding a name onto an entry), tell nothing of a username;
//      a uid only REMOVED is labelled with the name alone. A rename by the
//      person — the actor their former username or DN — is by them; by
//      anybody else, by an administrator.
//   4. `set-pseudonyms` adding and removing a sign-in name: one
//      `sign-in-names` line each, naming no name.
//   5. Through the real channel, on a capturing transport the test sets:
//      the notice is queued to the address the entry holds after the
//      rename, captured, and names the old and new name; and nothing at
//      all with no transport.
// ===========================================================================

delete process.env.CONFIG_FILE;

const path = require('path');
const os = require('os');
const fs = require('fs');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'account_name_change_mail',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

function childMain() {
  /* eslint-disable no-console */
  const ROOT = process.env.NC_ROOT;
  const OUT = process.env.NC_OUT;
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }

  (async function () {
    require(ROOT + '/common/protocol_stack');
    const realms = require(ROOT + '/common/realms');
    const config = require(ROOT + '/common/config');
    const ldap = require(ROOT + '/ldap/ldap_server');
    const uses = require(ROOT + '/common/mail_uses');
    const mail = require(ROOT + '/common/mail');
    const told = [];
    const original = uses.credentialChanged;
    uses.credentialChanged = function (item) {
      told.push(Object.assign({}, item));
      return original.apply(uses, arguments);
    };
    const tell = function (kind) {
      return told.filter(function (one) {
        return one.kind === kind;
      });
    };

    await realms.run(realms.DEFAULT_REALM, async function () {
      const made = ldap.createUser('nc-bob', {});
      note(made && made.ok, 'created the person',
           JSON.stringify(made && made.ok ? { ok: true } : made));
      if (!made || !made.ok) {
        return;
      }
      const bobDn = ldap.objectFor('nc-bob').entry.dn;
      // A RENAME CHANGES A PROTECTED FIELD (#2971): a person's uid, which an
      // LDAP connection changes only bound as somebody holding Admin Write,
      // in development too. The renames that are not the person's own are
      // this operator's; the person's own (3c) are made as an administrator
      // of their own, granted before it.
      ldap.createUser('nc-operator', { invent: false,
        attributes: { cn: 'Op', givenName: 'Op', sn: 'Op',
                      mail: 'nc-operator@example.test' } });
      const adminRbac = require(ROOT + '/admin-ui/admin_rbac');
      adminRbac.grant('nc-operator', 'write', { via: 'test', actor: 'test' });
      const OPERATOR = ldap.objectFor('nc-operator').entry.dn;
      let r = ldap.performOperation('modify', {
        dn: bobDn, boundDn: '', channel: 'ldaps',
        changes: [{ operation: 'replace', modification: {
          type: 'mail', values: ['nc-person@example.com'] } }] });
      note(r.ok !== false, 'the address set', JSON.stringify(r));
      told.length = 0;

      // 1. A rename, the old name gone.
      r = ldap.performOperation('modifyDN', {
        dn: bobDn, boundDn: OPERATOR, channel: 'ldaps', newRdn: 'uid=nc-robert',
        newSuperior: '', deleteOldRdn: true });
      let lines = tell('username');
      note(r.ok !== false && lines.length === 1 &&
           lines[0].change === 'changed' &&
           lines[0].username === 'nc-robert' &&
           lines[0].label === 'nc-bob → nc-robert' &&
           lines[0].by === 'admin',
           '1. a rename is one username line, changed, from the old name ' +
           'to the new, for the person under the new name',
           JSON.stringify(told));
      const robertDn = ldap.objectFor('nc-robert').entry.dn;

      // 2. A rename keeping the old uid.
      told.length = 0;
      r = ldap.performOperation('modifyDN', {
        dn: robertDn, boundDn: OPERATOR, channel: 'ldaps', newRdn: 'uid=nc-rob',
        newSuperior: '', deleteOldRdn: false });
      lines = tell('username');
      note(r.ok !== false && lines.length === 1 &&
           lines[0].change === 'added' && lines[0].username === 'nc-rob' &&
           lines[0].label === 'nc-rob',
           '2. a rename that keeps the old uid is told too, as added',
           JSON.stringify(told));
      const robDn = ldap.objectFor('nc-rob').entry.dn;

      // 3. Nothing of a username for another modify, or a uid only added.
      told.length = 0;
      ldap.performOperation('modify', {
        dn: robDn, boundDn: '', channel: 'ldaps',
        changes: [{ operation: 'replace', modification: {
          type: 'title', values: ['Foreman'] } }] });
      ldap.performOperation('modify', {
        dn: robDn, boundDn: OPERATOR, channel: 'ldaps',
        changes: [{ operation: 'add', modification: {
          type: 'uid', values: ['nc-another'] } }] });
      note(tell('username').length === 0,
           '3. a modify of another attribute, and a uid only added, tell ' +
           'nothing of a username', JSON.stringify(told));
      told.length = 0;
      ldap.performOperation('modify', {
        dn: robDn, boundDn: OPERATOR, channel: 'ldaps',
        changes: [{ operation: 'delete', modification: {
          type: 'uid', values: ['nc-another'] } }] });
      lines = tell('username');
      note(lines.length === 1 && lines[0].change === 'removed' &&
           lines[0].label === 'nc-another',
           '3a. a uid taken away by a modify is told (removed), the label ' +
           'the name alone with no arrow', JSON.stringify(told));

      // 3b. A person who renames themselves is told it was them: the actor
      // is their former bare username (a door that names its writer so; no
      // LDAP operation does, so the notice is asked directly), or the DN
      // they bound with (3c, over the operation).
      const robEntry = ldap.entries.get(ldap.normalizeDn(robDn));
      const snapshot = JSON.parse(JSON.stringify(robEntry.attributes));
      const renamedTo = Object.assign({}, snapshot, { uid: ['nc-rob-new'] });
      told.length = 0;
      ldap.noteCredentialAttributes(robDn.replace(/^uid=nc-rob,/,
                                                  'uid=nc-rob-new,'),
        snapshot, renamedTo,
        { renamed: true, oldDn: robDn, actor: 'nc-rob' });
      lines = tell('username');
      note(lines.length === 1 && lines[0].by === 'user',
           '3b. a rename by the person, named by their former username, is ' +
           'by you', JSON.stringify(told));
      told.length = 0;
      ldap.performOperation('modifyDN', {
        dn: robDn, boundDn: OPERATOR, channel: 'ldaps', newRdn: 'uid=nc-self',
        newSuperior: '', deleteOldRdn: true });
      const selfDn = ldap.objectFor('nc-self').entry.dn;
      // Over LDAP the writer is the DN the connection bound as, which is
      // the entry's DN before the rename. An administrator renaming
      // themselves, since a uid is a protected field (#2971).
      adminRbac.grant('nc-self', 'write', { via: 'test', actor: 'test' });
      told.length = 0;
      ldap.performOperation('modifyDN', {
        dn: selfDn, boundDn: selfDn, channel: 'ldaps', newRdn: 'uid=nc-rob',
        newSuperior: '', deleteOldRdn: true });
      lines = tell('username');
      note(lines.length === 1 && lines[0].by === 'user',
           '3c. and by the DN they had before the rename',
           JSON.stringify(told));
      told.length = 0;
      ldap.performOperation('modifyDN', {
        dn: ldap.objectFor('nc-rob').entry.dn,
        boundDn: OPERATOR,
        channel: 'ldaps', newRdn: 'uid=nc-rob2', newSuperior: '',
        deleteOldRdn: true });
      lines = tell('username');
      note(lines.length === 1 && lines[0].by === 'admin',
           '3d. a rename by anybody else (bound as another DN) is by an ' +
           'administrator',
           JSON.stringify(told));
      told.length = 0;
      ldap.performOperation('modifyDN', {
        dn: ldap.objectFor('nc-rob2').entry.dn, boundDn: OPERATOR,
        channel: 'ldaps', newRdn: 'uid=nc-rob', newSuperior: '',
        deleteOldRdn: true });

      // 4. set-pseudonyms, through the directory function it calls.
      told.length = 0;
      const added = await ldap.writePseudonyms('nc-rob', {
        op: 'add', value: 'NC.Other', source: 'admin' });
      lines = tell('sign-in-names');
      note(added && added.ok === true && lines.length === 1 &&
           lines[0].change === 'added' && lines[0].label === '' &&
           lines[0].username === 'nc-rob',
           '4. an administrator adding a sign-in name is one sign-in-names ' +
           'line, naming no name', JSON.stringify(told));
      told.length = 0;
      const removed = await ldap.writePseudonyms('nc-rob', {
        op: 'remove', value: 'NC.Other', source: 'admin' });
      lines = tell('sign-in-names');
      note(removed && removed.ok === true && lines.length === 1 &&
           lines[0].change === 'removed',
           '4a. and removing it is one more, removed', JSON.stringify(told));

      // 5. The real channel, on a capturing transport this test sets, so
      // it can always check: the row queued, delivered to the capture by
      // an attempt made here (the mail.deliver job does not run in this
      // process), and its body read back.
      config.setOverride('mail.securityNotices', 'true');
      config.setOverride('mail.transport', 'capture');
      try {
        const available = mail.available();
        note(available, '5. the capturing transport is available');
        ldap.performOperation('modifyDN', {
          dn: robDn, boundDn: OPERATOR, channel: 'ldaps',
          newRdn: 'uid=nc-roberta',
          newSuperior: '', deleteOldRdn: true });
        const ours = mail.list().filter(function (row) {
          return row.template === 'credential-changed' &&
                 row.username === 'nc-roberta';
        });
        let outcome = '';
        if (ours.length === 1) {
          outcome = await mail.attempt(ours[0].realm ||
                                       realms.currentId(), ours[0].id);
        }
        const shown = ours.length === 1 ? mail.message(ours[0].id) : null;
        const text = String((shown && shown.text) || '');
        note(ours.length === 1 &&
             String(ours[0].to).indexOf('nc-person@example.com') >= 0 &&
             outcome === 'captured' && /username/.test(text) &&
             /nc-rob \u2192 nc-roberta/.test(text),
             '5a. the notice is queued to the address the entry holds ' +
             'after the rename, captured, and names the old and new name',
             JSON.stringify(ours.map(function (row) {
               return { to: row.to, username: row.username,
                        state: row.state };
             })) + ' ' + outcome + ' ' + text.slice(0, 300));
        // No transport: nothing queued.
        const realAvailable = mail.available;
        mail.available = function () {
          return false;
        };
        const queued = mail.list().length;
        try {
          ldap.performOperation('modifyDN', {
            dn: ldap.objectFor('nc-roberta').entry.dn, boundDn: OPERATOR,
            channel: 'ldaps', newRdn: 'uid=nc-bobbie', newSuperior: '',
            deleteOldRdn: true });
        } finally {
          mail.available = realAvailable;
        }
        note(mail.list().length === queued,
             '5b. with no transport nothing is queued',
             queued + ' then ' + mail.list().length);
      } finally {
        config.clearOverride('mail.transport');
        config.clearOverride('mail.securityNotices');
      }
    });
  })().then(function () {
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  }, function (e) {
    note(false, 'the child threw', (e && e.stack) || e);
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

function inAChild(t) {
  log.debug("Entering inAChild().");
  const out = path.join(os.tmpdir(), 'account-name-change-' + process.pid +
                        '-' + require('crypto').randomBytes(8)
                          .toString('hex') + '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|ADMIN_|CONFIG_FILE$)/
        .test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', '(' + childMain.toString() + ')()'], {
      env: Object.assign(clean, { LOG_LEVEL: 'fatal', NC_ROOT: ROOT,
                                  NC_OUT: out }),
      encoding: 'utf8', timeout: 240000, cwd: ROOT
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in inAChild(): " + ((e && e.message) || e));
    findings = null;
  }
  try {
    fs.unlinkSync(out);
  } catch (e) {
    log.debug("Caught in inAChild(): " + ((e && e.message) || e));
  }
  if (!t.check(Array.isArray(findings),
               'the child process reported its findings',
               'exit ' + result.status + ' ' +
               String(result.stderr || '').slice(-800))) {
    log.debug("Leaving inAChild().");
    return;
  }
  findings.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  log.debug("Leaving inAChild().");
}

async function run(t) {
  log.debug("Entering run().");
  inAChild(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'account_name_change_mail',
  describe: 'a rename of a person and set-pseudonyms send the ' +
            'credential-changed notice (ASVS 5.0.0 6.3.7)',
  run: run
};
