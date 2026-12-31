// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/ldap_secret_names.js
//
// ---------------------------------------------------------------------------
// A CREDENTIAL ATTRIBUTE IS WITHHELD UNDER EVERY NAME IT HAS (2026-12-30).
//
// An attribute description is a type in any case, with options, and the type
// may be its object identifier (RFC 4512 section 2.5). `DirectorySecrets.
// typeOf()` says which attribute a name means, and this file puts a value
// under each kind of name on an entry and asks every door for it, in a child
// process per mode, with a real ldapjs client:
//
//   A. THE NAMES: what `typeOf()` and `isSecret()` answer.
//   B. A SEARCH returns none of them in product mode, whether asked for by
//      name, by `*` or not at all, and in both modes never the key material
//      the page withholds too.
//   C. A FILTER cannot see one. The library's filter reader takes neither an
//      option nor an identifier, so such a filter is a protocol error that
//      ends the connection; under the attribute's plain name nothing matches.
//      A COMPARE is refused (50), STS-LDAP-0075.
//   D. THE CONSOLE'S ANSWERS mask them, and a search of the console's
//      directory pages does not look inside them.
//   E. THE OTHER READERS of the list: what a cell keeps at home, what an
//      outside source may write, an LDIF export, the audit log.
//   F. A WRITE of a credential attribute under such a name is refused as one
//      of its own name is (53, STS-LDAP-0111); taking one away is done.
//   G. AN ORDINARY ATTRIBUTE with an option is returned, compared, written
//      and shown as before.
//
// The values are invented text and stand for no credential.
// ---------------------------------------------------------------------------

delete process.env.CONFIG_FILE;

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({
  name: 'ldap_secret_names',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');
const GOOD = 'Sn-' + process.pid + '-Correct.Horse.Battery.Staple.42';
const ARC = '1.3.6.1.4.1.67607.1.1.';

// What the child does, in the mode its environment names.
async function inTheChild() {
  log.debug('Entering inTheChild().');
  const findings = [];
  function note(ok, what, detail) {
    log.debug('Entering note().');
    findings.push({ ok: !!ok, what: what, detail: detail || '' });
    log.debug('Leaving note().');
  }
  try {
    require('../common/protocol_stack');
    const ldapjs = require('ldapjs');
    const audit = require('../common/audit');
    const config = require('../common/config');
    const credentials = require('../common/credentials');
    const CellSessions = require('../common/cell_sessions');
    const SourcedAttributes = require('../common/sourced_attributes');
    const DirectorySecrets = require('../ldap/directory_secrets');
    const personLdif = require('../ldap/person_ldif');
    const ldap = require('../ldap/ldap_server');
    const adminRbac = require('../admin-ui/admin_rbac');
    const register = JSON.parse(fs.readFileSync(path.join(ROOT, 'models',
      'directory', 'oid_register.json'), 'utf8')).attributes;
    const product = config.value('global.mode') === 'product';
    const usersDn = ldap.usersDn();

    // --- A. the names -------------------------------------------------------
    // Typed here rather than built by the code under test.
    const oidOf = function (name) {
      log.debug('Entering oidOf().');
      log.debug('Leaving oidOf().');
      return name === 'userPassword' ? '2.5.4.35' : ARC + register[name];
    };
    const secrets = ['userPassword', 'stsTotpCredential', 'stsBackupCodes',
                     'stsKrb5Keys', 'stsEnrolledPrivateKey',
                     'stsPreviousPassword', 'oauthClientSecret',
                     'fedEncryptionKey'];
    secrets.forEach(function (name) {
      const wrong = [name, name.toUpperCase(), name + ';x-old',
        name.toUpperCase() + ';lang-en;x-old', ' ' + name + ' ',
        oidOf(name), 'oid.' + oidOf(name), 'OID.' + oidOf(name) + ';x-old']
        .filter(function (one) { return !DirectorySecrets.isSecret(one); });
      note(!wrong.length, 'A. ' + name + ' is a secret under every name',
           wrong.join(' | '));
    });
    const open = ['description', 'description;x-old', 'usercertificate;binary',
                  '2.5.4.13', 'userpasswordhint', '', ';userpassword',
                  'mail', '1.2.3']
      .filter(function (one) { return DirectorySecrets.isSecret(one); });
    note(!open.length, 'A. and other names are not', open.join(' | '));

    // --- the entries --------------------------------------------------------
    function make(name) {
      log.debug('Entering make().');
      ldap.createUser(name, { invent: false, attributes: {
        givenName: 'Secret', sn: 'Names', mail: name + '@secretnames.test' } });
      log.debug('Leaving make().');
      return ldap.existingUserEntry(name).dn;
    }
    function held(dn) {
      log.debug('Entering held().');
      log.debug('Leaving held().');
      return ldap.entries.get(ldap.normalizeDn(dn)).attributes;
    }
    const admin = 'snadmin-' + process.pid;
    const adminDn = make(admin);
    credentials.setPassword(admin, GOOD);
    adminRbac.grant(admin, 'write', { via: 'test' });
    const who = 'snperson-' + process.pid;
    const dn = make(who);
    // Placed in the store itself: a write of most of them is refused (F).
    const planted = [];
    secrets.forEach(function (name) {
      [name.toLowerCase() + ';x-old', oidOf(name),
       'oid.' + oidOf(name) + ';x-old'].forEach(function (key) {
        const value = 'planted' + process.pid + 'n' + planted.length + 'end';
        held(dn)[key] = [value];
        planted.push({ name: name, key: key, value: value });
      });
    });
    held(dn)['description;x-old'] = ['shown-' + process.pid];
    held(dn)['usercertificate;binary'] = ['certificate-' + process.pid];
    function valuesIn(answer) {
      log.debug('Entering valuesIn().');
      const text = JSON.stringify(answer);
      log.debug('Leaving valuesIn().');
      return planted.filter(function (one) {
        return text.indexOf(one.value) >= 0;
      }).map(function (one) { return one.key; });
    }

    const ready = await ldap.listen().whenReady;
    function connect() {
      log.debug('Entering connect().');
      const client = ldapjs.createClient({
        url: product ? 'ldaps://127.0.0.1:' + ready.ldapsPort
                     : 'ldap://127.0.0.1:' + ready.port, reconnect: false,
        tlsOptions: {
          ca: require('../tls/tls_server').trustAnchorPems() } });
      client.on('error', function (e) {
        // ldapjs calls the operation back as well as emitting.
        log.debug('The client emitted: ' + ((e && e.message) || e));
      });
      log.debug('Leaving connect().');
      return client;
    }
    const wire = connect();
    // The entries a filter brings back on a connection of its own, or -1
    // when the bind failed. A filter the server cannot read ends that
    // connection, and the library may then never answer the search.
    function alone(filter) {
      log.debug('Entering alone().');
      log.debug('Leaving alone().');
      return new Promise(function (resolve) {
        const client = connect();
        let rows = 0;
        const over = function () {
          clearTimeout(timer);
          client.destroy();
          resolve(rows);
        };
        const timer = setTimeout(over, 15000);
        client.bind(adminDn, GOOD, function (e) {
          if (e) {
            rows = -1;
            over();
            return;
          }
          client.on('close', over);
          client.search(dn, { scope: 'base', filter: filter },
                        function (failed, res) {
            if (failed) {
              over();
              return;
            }
            res.on('searchEntry', function () { rows++; });
            res.on('error', over);
            res.on('end', over);
          });
        });
      });
    }
    function ask(operation) {
      log.debug('Entering ask(). ' + operation);
      const rest = Array.prototype.slice.call(arguments, 1);
      log.debug('Leaving ask().');
      return new Promise(function (resolve) {
        wire[operation].apply(wire, rest.concat(function (e, matched) {
          resolve({ code: e ? e.code || String(e.name) : 0,
                    matched: matched });
        }));
      });
    }
    function search(filter, attributes) {
      log.debug('Entering search().');
      log.debug('Leaving search().');
      return new Promise(function (resolve) {
        const rows = [];
        wire.search(dn, { scope: 'base', filter: filter,
                          attributes: attributes }, function (e, res) {
          if (e) {
            resolve({ rows: rows, code: e.code || String(e.name) });
            return;
          }
          res.on('searchEntry', function (entry) {
            rows.push(entry.pojo || entry);
          });
          res.on('error', function (error) {
            resolve({ rows: rows, code: error.code || String(error.name) });
          });
          res.on('end', function () { resolve({ rows: rows, code: 0 }); });
        });
      });
    }
    // THE CODE OF THE ROW ONE OPERATION WROTE: the refusal of the entry it was
    // about, and each row once. Rows of other work, a key kept for a person or
    // a sweep, are written meanwhile.
    const seenRows = new Set();
    function codeFor(target) {
      log.debug('Entering codeFor().');
      const wanted = ldap.normalizeDn(target);
      const row = audit.list().filter(function (event) {
        return event.errorCode && event.action === 'protocol.failure' &&
          /^LDAPS?$/.test(event.protocol) && !seenRows.has(event.seq) &&
          ldap.normalizeDn(event.target || '') === wanted;
      })[0];
      audit.list().forEach(function (event) {
        seenRows.add(event.seq);
      });
      log.debug('Leaving codeFor().');
      return row ? row.errorCode : '';
    }
    const bound = await ask('bind', adminDn, GOOD);
    note(bound.code === 0, 'an administrator binds', 'result ' + bound.code);

    // --- B. a search --------------------------------------------------------
    // The key material no answer shows, in development either.
    const never = ['stsKrb5Keys', 'stsEnrolledPrivateKey',
                   'fedEncryptionKey'];
    for (const row of [['nothing asked for', []], ['*', ['*']],
                       ['each name', planted.map(function (one) {
                         return one.key;
                       }).filter(function (key) {
                         // The library sends no bare identifier here.
                         return !/^\d/.test(key);
                       })]]) {
      const found = await search('(objectClass=*)', row[1]);
      const seen = valuesIn(found.rows);
      const wrong = planted.filter(function (one) {
        const back = seen.indexOf(one.key) >= 0;
        if (row[0] === 'each name' && /^\d/.test(one.key)) {
          return back;
        }
        return product || never.indexOf(one.name) >= 0 ? back : !back;
      }).map(function (one) { return one.key; });
      note(found.rows.length === 1 && !wrong.length, 'B. a search, ' +
           row[0] + ': ' + (product ? 'none of them is returned'
             : 'the key material is not returned, and the rest is as in ' +
               'development'),
           found.rows.length + ' entries, ' + wrong.join(' | '));
    }

    // --- C. a filter and a compare ------------------------------------------
    if (product) {
      const matched = [];
      const compared = [];
      const control = await alone(new ldapjs.EqualityFilter({
        attribute: 'uid', value: who }));
      note(control === 1, 'C. a filter on an ordinary attribute matches',
           String(control));
      const three = function (attribute, value) {
        log.debug('Entering three().');
        log.debug('Leaving three().');
        return [
          new ldapjs.EqualityFilter({ attribute: attribute, value: value }),
          new ldapjs.SubstringFilter({ attribute: attribute,
                                       initial: value.slice(0, 9) }),
          new ldapjs.PresenceFilter({ attribute: attribute })];
      };
      for (const one of planted) {
        for (const filter of three(one.name, one.value)) {
          if ((await search(filter, ['uid'])).rows.length) {
            matched.push(one.name);
          }
        }
        // One attribute stands for all here: the filter is refused before
        // anything asks which attribute it names.
        if (one.name === 'stsTotpCredential') {
          for (const filter of three(one.key, one.value)) {
            const rows = await alone(filter);
            if (rows) {
              matched.push(one.key + ' ' + rows);
            }
          }
        }
        const answer = await ask('compare', dn, one.key, one.value);
        const code = codeFor(dn);
        if (answer.code !== 50 || code !== 'STS-LDAP-0075') {
          compared.push(one.key + ' ' + answer.code + ' ' + answer.matched);
        }
      }
      note(!matched.length, 'C. no filter matches on one',
           matched.length + ': ' + matched.slice(0, 6).join(' '));
      note(!compared.length, 'C. every compare of one is refused (50), ' +
           'STS-LDAP-0075', compared.slice(0, 6).join(' | '));
    }

    // --- D. the console -----------------------------------------------------
    function view(query) {
      log.debug('Entering view().');
      log.debug('Leaving view().');
      return Promise.resolve(ldap.ldapDirectoryView({
        query: Object.assign({ per: '100' }, query), headers: {} }))
        .then(function (answer) { return answer.json; });
    }
    const page = await view({ q: who });
    const entry = page.entries.filter(function (row) {
      return row.dn === dn;
    })[0];
    note(!!entry && !valuesIn(page).length,
         'D. the directory page masks them', valuesIn(page).join(' | '));
    note(!!entry && planted.every(function (one) {
      return Object.keys(entry.attributes).some(function (name) {
        return name.toLowerCase() === one.key &&
               entry.attributes[name][0] === DirectorySecrets.MASK;
      });
    }), 'D. and still says that each is set');
    const hits = [];
    for (const one of planted) {
      if ((await view({ q: one.value })).matched) {
        hits.push(one.key);
      }
    }
    note(!hits.length, 'D. its search does not look inside them',
         hits.join(' | '));
    held(dn).ststotpcredential = ['plain' + process.pid + 'end'];
    const plainHit = (await view({ q: 'plain' + process.pid + 'end' })).matched;
    note(plainHit === 0, 'D. nor inside one under its own name',
         String(plainHit));
    delete held(dn).ststotpcredential;
    const shownHit = (await view({ q: 'shown-' + process.pid })).matched;
    note(shownHit === 1, 'D. and finds an ordinary value', String(shownHit));
    const read = DirectorySecrets.withoutSecrets(ldap.objectFor(who));
    note(!valuesIn(read).length, 'D. the person\'s own answer masks them',
         valuesIn(read).join(' | '));

    // THE ROLES' PAGE, and every other one that answers entries.
    const roles = require('../common/roles');
    const roleName = 'snrole-' + process.pid;
    roles.write(roleName, { description: 'secret names' });
    const roleEntry = Array.from(ldap.entries.values()).filter(function (e) {
      return e.dn.toLowerCase().indexOf(roleName) >= 0;
    })[0];
    if (roleEntry) {
      planted.forEach(function (one) {
        roleEntry.attributes[one.key] = [one.value];
      });
    }
    const adminViews = require('../admin-core/admin_views');
    const rolesPage = await adminViews.directoryPageJson('roles', {
      query: { q: roleName, per: '100' }, headers: {} });
    const roleRow = JSON.stringify(rolesPage.roles);
    note(!!roleEntry && rolesPage.roles.length === 1 &&
         !valuesIn(rolesPage).length &&
         roleRow.indexOf(DirectorySecrets.MASK) >= 0,
         'D. the roles page masks them',
         rolesPage.roles.length + ' rows, ' + valuesIn(rolesPage).join(' | '));

    // --- E. the other readers -----------------------------------------------
    // `fedEncryptionKey` is a relationship's and is on no person.
    const away = CellSessions.credentialFree(held(dn));
    note(valuesIn(away).every(function (key) {
      return planted.some(function (one) {
        return one.key === key && one.name === 'fedEncryptionKey';
      });
    }) && !!away['description;x-old'],
         'E. another cell is given none of them', valuesIn(away).join(' | '));
    const writable = planted.filter(function (one) {
      return (one.name === 'userPassword' || /^sts/.test(one.name)) &&
             SourcedAttributes.refusal(one.key) === '';
    }).map(function (one) { return one.key; });
    note(!writable.length && SourcedAttributes.refusal('title') === '' &&
         SourcedAttributes.refusal('title;lang-en') === '',
         'E. an outside source may write none of them', writable.join(' | '));
    const exported = [false, true].map(function (withCredentials) {
      return personLdif.exportPerson(who, { credentials: withCredentials,
                                            actor: 'test' });
    });
    note(exported[0].ok && exported[1].ok && !valuesIn(exported).length,
         'E. an LDIF export carries none of them',
         valuesIn(exported).join(' | '));

    // --- F. a write ---------------------------------------------------------
    function change(operation, type, values) {
      log.debug('Entering change().');
      log.debug('Leaving change().');
      return new ldapjs.Change({ operation: operation,
        modification: new ldapjs.Attribute({ type: type,
                                             values: values || [] }) });
    }
    for (const name of ['stsTotpCredential', 'stsBackupCodes', 'stsKrb5Keys',
                        'stsWebauthnCredential', 'stsAssertionPrivateKey']) {
      for (const spelled of [name, name.toUpperCase() + ';x-new',
                             oidOf(name), 'oid.' + oidOf(name)]) {
        const before = JSON.stringify(held(dn));
        const modified = await ask('modify', dn,
                                   change('add', spelled, ['new-value']));
        const modifyCode = codeFor(dn);
        const added = 'uid=snadd-' + process.pid + ',' + usersDn;
        const add = await ask('add', added, { objectClass: ['inetOrgPerson'],
          cn: 'snadd', sn: 'Names', givenName: 'Add',
          mail: 'snadd@secretnames.test', [spelled]: 'new-value' });
        const addCode = codeFor(added);
        note(modified.code === 53 && modifyCode === 'STS-LDAP-0111' &&
             add.code === 53 && addCode === 'STS-LDAP-0111' &&
             JSON.stringify(held(dn)) === before &&
             !ldap.entries.get(ldap.normalizeDn(added)),
             'F. ' + spelled + ' written by a modify and an add: refused ' +
             '(53), STS-LDAP-0111', 'results ' + modified.code + ' ' +
             modifyCode + ', ' + add.code + ' ' + addCode);
        if (ldap.entries.get(ldap.normalizeDn(added))) {
          await ask('del', added);
        }
      }
    }
    const removed = await ask('modify', dn,
                              change('delete', 'stsTotpCredential;x-old'));
    const emptied = await ask('modify', dn,
                              change('replace', oidOf('stsBackupCodes')));
    note(removed.code === 0 && emptied.code === 0 &&
         !held(dn)['ststotpcredential;x-old'] &&
         !held(dn)[oidOf('stsBackupCodes')],
         'F. one already there under an option or its identifier is taken ' +
         'away', 'results ' + removed.code + ' ' + emptied.code);
    const plain = await ask('modify', dn,
                            change('delete', 'stsTotpCredential'));
    note(plain.code === 53, 'F. and a delete under its own name still goes ' +
         'to its own door (53)', 'result ' + plain.code);

    // --- G. an ordinary attribute -------------------------------------------
    const ordinary = await search('(uid=' + who + ')',
                                  ['description;x-old', 'userCertificate']);
    const text = JSON.stringify(ordinary.rows);
    const same = await ask('compare', dn, 'description;x-old',
                           'shown-' + process.pid);
    const written = await ask('modify', dn,
      change('add', 'description;x-new', ['written']));
    note(ordinary.rows.length === 1 && text.indexOf('shown-') > 0 &&
         /usercertificate;binary/i.test(text) && same.matched === true &&
         written.code === 0,
         'G. one with an option is returned, compared and written',
         ordinary.rows.length + ' entries, ' + same.code + ' ' + same.matched +
         ', ' + written.code);
    note(!!entry && Object.keys(entry.attributes).some(function (name) {
      return name.toLowerCase() === 'description;x-old' &&
             entry.attributes[name][0] === 'shown-' + process.pid;
    }), 'G. and shown on the directory page');
    wire.unbind(function () {});
  } catch (e) {
    log.debug('Caught in inTheChild(): ' + ((e && e.message) || e));
    note(false, 'the child finished',
         String((e && e.stack) || e).split(GOOD).join('…'));
  }
  fs.writeFileSync(process.env.SECRETNAMES_REPORT, JSON.stringify(findings));
  log.debug('Leaving inTheChild().');
  process.exit(0);
}

function aChild(t, mode) {
  log.debug('Entering aChild(). ' + mode);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ldap-secretnames-'));
  const report = path.join(dir, 'findings.json');
  const env = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(KRB5_|STS_|LDAP_|LDAPS_|CONFIG_FILE$)/.test(key)) {
      env[key] = process.env[key];
    }
  });
  const ran = childProcess.spawnSync(process.execPath, ['-e',
    'require(' + JSON.stringify(__filename) + ').inTheChild()'], {
    env: Object.assign(env, { LOG_LEVEL: 'fatal', STS_LOG_LEVEL: 'fatal',
      STS_MODE: mode, STS_AUTHN_ALLOW_OPTIONAL_SECOND_FACTOR: 'true',
      STS_AUTHN_ALLOW_OPTIONAL_ATTESTED_HARDWARE: 'true',
      STS_HOST: '127.0.0.1', LDAP_PORT: '0', LDAPS_PORT: '0',
      SECRETNAMES_REPORT: report }),
    encoding: 'utf8', timeout: 240000, cwd: ROOT
  });
  let findings = [];
  try {
    findings = JSON.parse(fs.readFileSync(report, 'utf8'));
  } catch (e) {
    log.debug('Caught in aChild(): ' + ((e && e.message) || e));
  }
  fs.rmSync(dir, { recursive: true, force: true });
  t.check(findings.length > 0, mode + ': the child reported',
          String(ran.stderr || '').slice(-600));
  findings.forEach(function (one) {
    t.check(one.ok, mode + ': ' + one.what, one.detail);
  });
  log.debug('Leaving aChild().');
}

function run(t) {
  log.debug('Entering run().');
  aChild(t, 'product');
  aChild(t, 'development');
  log.debug('Leaving run().');
}

module.exports = {
  name: 'ldap_secret_names',
  describe: 'a credential attribute is withheld, masked and refused under ' +
            'an option, in any case and by its object identifier, as under ' +
            'its own name',
  run: run,
  inTheChild: inTheChild
};
