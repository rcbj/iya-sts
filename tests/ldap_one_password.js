// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/ldap_one_password.js
//
// ---------------------------------------------------------------------------
// AN ENTRY HAS ONE PASSWORD, UNDER ITS OWN NAME, AND IT IS STORED AS A HASH
// (2026-12-30).
//
// An attribute description is a type in any case, with options, and the type
// may be its OID (RFC 4512 section 2.5). `ldap_server.js`'s
// `passwordNameRefusal()` and `clearPasswordRefusal()` ask about a password
// under all of those names, and this file writes it under each of them with
// a real ldapjs client, in a child process per mode:
//
//   A. ADD. One password: the person is made, the stored value is a hash and
//      it binds. Two of them under any mix of spellings, repeats, options and
//      OIDs, an acceptable one first and last: constraintViolation (19),
//      STS-LDAP-0010, and no entry. One under an option or the OID: the same.
//   B. pwdHistory and pwdChangedTime under those names and their own:
//      STS-LDAP-0009 in product mode.
//   C. A person further beneath ou=users is held to the policy as one
//      directly under it is.
//   D. MODIFY. Whatever the changes are, the entry holds one value, a hash.
//      A delete is never refused for its name.
//   E. THE ENTRY'S NAME: an add or a rename that puts a password in any RDN
//      of the DN is refused, and so is a new RDN that is two, a parent that is
//      not there, and a name made of an attribute a modify may not write. A
//      person moved out of ou=users and back keeps what they had. The log at
//      `info` and the audit rows hold none of the passwords.
//   F. PRODUCT: a clear password on an entry that is not a person, and an
//      entry holding one moved under ou=users: STS-LDAP-0314. DEVELOPMENT
//      keeps the first, as a directory with no password check does.
//   G. THE STORE'S OWN CHECK, and the writers inside the service: a person
//      written with a clear password is refused in product mode, and a
//      password set through `credentials` is a hash that verifies.
//
// NO PASSWORD IS IN A FINDING: a stored value is reported as `hash`, `clear`
// or `none`, and a refusal by its result and its code.
// ---------------------------------------------------------------------------

delete process.env.CONFIG_FILE;

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({
  name: 'ldap_one_password',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');
const GOOD = 'Op-' + process.pid + '-Correct.Horse.Battery.Staple.42';
const GOOD2 = 'Op-' + process.pid + '-Another.Horse.Battery.Staple.43';
const THIRD = 'Op-' + process.pid + '-Third.Horse.Battery.Staple.44';
// The policy of product mode refuses it: short, and one kind of character.
const BAD = 'abcd';
const OID = '2.5.4.35';

// Every way two values can be given, `[label, first name, second name]`. A
// null second name is one attribute with both values.
const PAIRS = [
  ['another case', 'userPassword', 'USERPASSWORD'],
  ['lower case', 'userPassword', 'userpassword'],
  ['the same name twice', 'userPassword', 'userPassword'],
  ['two values', 'userPassword', null],
  ['an option', 'userPassword', 'userPassword;x-one'],
  ['an option and another case', 'userPassword', 'USERPASSWORD;lang-en'],
  ['two options', 'userPassword;x-one', 'userPassword;x-two'],
  ['the OID', 'userPassword', OID],
  ['the OID with a prefix', 'userPassword', 'OID.' + OID]
];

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
    // THE LOG AT `info`, KEPT RATHER THAN PRINTED: every logger here writes
    // to the process's standard output.
    const logged = [];
    process.stdout.write = function (chunk) {
      logged.push(String(chunk));
      const done = arguments[arguments.length - 1];
      if (typeof done === 'function') {
        done();
      }
      return true;
    };
    require('../common/protocol_stack');
    const ldapjs = require('ldapjs');
    const messages = require('@ldapjs/messages');
    const audit = require('../common/audit');
    const config = require('../common/config');
    const credentials = require('../common/credentials');
    const stsCrypto = require('../common/crypto');
    const ldap = require('../ldap/ldap_server');
    const adminRbac = require('../admin-ui/admin_rbac');
    const product = config.value('global.mode') === 'product';
    const usersDn = ldap.usersDn();
    const base = usersDn.split(',').slice(1).join(',');
    let made = 0;

    function named(prefix) {
      log.debug('Entering named().');
      made += 1;
      log.debug('Leaving named().');
      return prefix + made + '-' + process.pid;
    }
    function held(dn) {
      log.debug('Entering held().');
      log.debug('Leaving held().');
      return ldap.entries.get(ldap.normalizeDn(dn));
    }
    // What an entry has under every name of the attribute, never the value.
    function kinds(dn) {
      log.debug('Entering kinds().');
      const entry = held(dn);
      const found = [];
      Object.keys(entry ? entry.attributes : {}).forEach(function (key) {
        const type = key.split(';')[0].trim().toLowerCase();
        if (type === 'userpassword' || /(^|\.)2\.5\.4\.35$/.test(type)) {
          [].concat(entry.attributes[key]).forEach(function (value) {
            found.push(stsCrypto.isHashedSecret(String(value)) ? 'hash'
                                                               : 'clear');
          });
        }
      });
      log.debug('Leaving kinds().');
      return entry ? found.join(',') || 'none' : 'no entry';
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
    function attribute(type, values) {
      log.debug('Entering attribute().');
      log.debug('Leaving attribute().');
      return new ldapjs.Attribute({ type: type,
                                    values: [].concat(values) });
    }
    function person(name, more) {
      log.debug('Entering person().');
      log.debug('Leaving person().');
      return [attribute('objectClass', ['top', 'inetOrgPerson']),
              attribute('cn', name), attribute('sn', 'One'),
              attribute('givenName', 'Password'),
              attribute('mail', name + '@onepassword.test')].concat(more);
    }

    const admin = named('opadmin');
    ldap.createUser(admin, { invent: false, attributes: {
      givenName: 'One', sn: 'Admin', mail: admin + '@onepassword.test' } });
    credentials.setPassword(admin, GOOD);
    adminRbac.grant(admin, 'write', { via: 'test' });
    const adminDn = ldap.existingUserEntry(admin).dn;
    const ready = await ldap.listen().whenReady;
    const anchors = require('../tls/tls_server').trustAnchorPems();
    function connect() {
      log.debug('Entering connect().');
      const client = ldapjs.createClient({
        url: product ? 'ldaps://127.0.0.1:' + ready.ldapsPort
                     : 'ldap://127.0.0.1:' + ready.port,
        reconnect: false, tlsOptions: { ca: anchors } });
      client.on('error', function (e) {
        // ldapjs calls the operation back as well as emitting.
        log.debug('The client emitted: ' + ((e && e.message) || e));
      });
      log.debug('Leaving connect().');
      return client;
    }
    // The result code of one operation over the socket.
    function ask(client, operation) {
      log.debug('Entering ask(). ' + operation);
      const rest = Array.prototype.slice.call(arguments, 2);
      log.debug('Leaving ask().');
      return new Promise(function (resolve) {
        client[operation].apply(client, rest.concat(function (e) {
          resolve(e ? e.code || String(e.name) : 0);
        }));
      });
    }
    async function binds(dn, password) {
      log.debug('Entering binds().');
      // Set by an administrator, so to be changed first: not the question.
      delete held(dn).attributes.pwdreset;
      const client = connect();
      const code = await ask(client, 'bind', dn, password);
      client.unbind(function () {});
      log.debug('Leaving binds().');
      return code;
    }
    const wire = connect();
    const bound = await ask(wire, 'bind', adminDn, GOOD);
    note(bound === 0, 'an administrator binds', 'result ' + bound);

    // --- A. add -------------------------------------------------------------
    async function addPerson(label, rows, code) {
      log.debug('Entering addPerson().');
      const name = named('op');
      const dn = 'uid=' + name + ',' + usersDn;
      const result = await ask(wire, 'add', dn, person(name, rows));
      const recorded = codeFor(dn);
      note(result === 19 && recorded === code && !held(dn),
           'A. ' + label + ': refused (19), ' + code + ', nothing stored',
           'result ' + result + ', ' + recorded + ', ' + kinds(dn));
      log.debug('Leaving addPerson().');
    }
    const ordinary = 'uid=' + named('op') + ',' + usersDn;
    const ordinaryName = ordinary.split(',')[0].slice(4);
    const one = await ask(wire, 'add', ordinary,
      person(ordinaryName, [attribute('userPassword', GOOD)]));
    note(one === 0 && kinds(ordinary) === 'hash',
         'A. one password: added, stored as a hash',
         'result ' + one + ', ' + kinds(ordinary));
    if (held(ordinary)) {
      const right = await binds(ordinary, GOOD);
      note(right === 0, 'A. and it binds', 'result ' + right);
      if (product) {
        const wrong = await binds(ordinary, GOOD2);
        note(wrong === 49, 'A. and another does not', 'result ' + wrong);
      }
    }
    const upper = 'uid=' + named('op') + ',' + usersDn;
    const upperResult = await ask(wire, 'add', upper,
      person(upper.split(',')[0].slice(4), [attribute('USERPASSWORD',
                                                      GOOD)]));
    note(upperResult === 0 && kinds(upper) === 'hash',
         'A. one password in another case: stored as a hash',
         'result ' + upperResult + ', ' + kinds(upper));
    for (const pair of PAIRS) {
      for (const order of [[GOOD, BAD, 'acceptable first'],
                           [BAD, GOOD, 'acceptable last'],
                           [GOOD, GOOD, 'the same value']]) {
        await addPerson(pair[0] + ', ' + order[2], pair[2] === null
          ? [attribute(pair[1], [order[0], order[1]])]
          : [attribute(pair[1], order[0]), attribute(pair[2], order[1])],
          'STS-LDAP-0010');
      }
    }
    for (const name of ['userPassword;x-one', OID, 'oid.' + OID]) {
      await addPerson('only ' + name, [attribute(name, GOOD)],
                      'STS-LDAP-0010');
    }
    // IN PROCESS, where the names arrive as written: the parser of the socket
    // lower-cases the names of an add, and the handler does not rest on it.
    async function handed(rows) {
      log.debug('Entering handed().');
      const name = named('op');
      const dn = 'uid=' + name + ',' + usersDn;
      const outcome = await ldap.performOperation('add', { dn: dn,
        boundDn: adminDn, channel: 'ldaps',
        attributes: person(name, []).map(function (one) {
          return { type: one.type, values: one.values };
        }).concat(rows) });
      log.debug('Leaving handed().');
      return { dn: dn, ok: outcome.ok, error: outcome.errorName,
               code: outcome.ok ? '' : codeFor(dn) };
    }
    for (const names of [['userPassword', 'USERPASSWORD'],
                         ['USERPASSWORD', 'userPassword']]) {
      for (const values of [[GOOD, BAD], [BAD, GOOD]]) {
        const two = await handed([{ type: names[0], values: [values[0]] },
                                  { type: names[1], values: [values[1]] }]);
        note(two.ok === false && two.code === 'STS-LDAP-0010' &&
             !held(two.dn), 'A. handed to the handler as ' +
             names.join(' and ') + ', acceptable ' +
             (values[0] === GOOD ? 'first' : 'last') + ': STS-LDAP-0010, ' +
             'nothing stored', two.error + ', ' + two.code + ', ' +
             kinds(two.dn));
      }
      // An attribute with no value beside one that has it: one password.
      const empty = await handed([{ type: names[0], values: [] },
                                  { type: names[1], values: [GOOD] }]);
      note(empty.ok === true && kinds(empty.dn) === 'hash', 'A. ' +
           names[0] + ' with no value beside ' + names[1] +
           ': stored as a hash', empty.error + ', ' + empty.code + ', ' +
           kinds(empty.dn));
    }

    // --- B. what the policy maintains ---------------------------------------
    if (product) {
      for (const name of ['pwdHistory', 'PWDHISTORY', 'pwdHistory;x-one',
        '1.3.6.1.4.1.42.2.27.8.1.20', 'pwdChangedTime',
        'pwdChangedTime;x-one', '1.3.6.1.4.1.42.2.27.8.1.16']) {
        await addPerson(name + ' beside a password', [
          attribute('userPassword', GOOD),
          attribute(name, '20200101000000Z')], 'STS-LDAP-0009');
        const before = JSON.stringify(held(ordinary).attributes);
        const result = await ask(wire, 'modify', ordinary,
          new ldapjs.Change({ operation: 'replace',
            modification: attribute(name, '20200101000000Z') }));
        const recorded = codeFor(ordinary);
        note(result === 19 && recorded === 'STS-LDAP-0009' &&
             JSON.stringify(held(ordinary).attributes) === before,
             'B. a modify of ' + name + ': refused (19), STS-LDAP-0009',
             'result ' + result + ', ' + recorded);
      }
    }

    // --- C. further beneath ou=users ----------------------------------------
    const branchName = named('op');
    const branch = 'uid=' + branchName + ',' + usersDn;
    const branchMade = await ask(wire, 'add', branch, person(branchName, []));
    const beneathName = named('op');
    const beneath = 'uid=' + beneathName + ',' + branch;
    const beneathMade = await ask(wire, 'add', beneath,
      person(beneathName, [attribute('userPassword', GOOD)]));
    note(branchMade === 0 && beneathMade === 0 && kinds(beneath) === 'hash',
         'C. a person further beneath ou=users: stored as a hash',
         'results ' + branchMade + ' ' + beneathMade + ', ' +
         kinds(beneath));

    // --- D. modify ----------------------------------------------------------
    function change(operation, type, values) {
      log.debug('Entering change().');
      log.debug('Leaving change().');
      return new ldapjs.Change({ operation: operation,
        modification: attribute(type, values === undefined ? [] : values) });
    }
    const target = ordinary;
    for (const row of [
      ['two spellings, acceptable first', [
        change('replace', 'userPassword', GOOD2),
        change('replace', 'USERPASSWORD', BAD)]],
      ['two spellings, acceptable last', [
        change('replace', 'USERPASSWORD', BAD),
        change('replace', 'userPassword', GOOD2)]],
      ['delete, then add twice', [
        change('delete', 'userPassword'),
        change('add', 'userPassword', GOOD),
        change('add', 'USERPASSWORD', BAD)], 19],
      ['a second value', [change('add', 'USERPASSWORD', GOOD2)], 19],
      ['an option', [change('add', 'userPassword;x-one', BAD)], 19],
      ['an option beside its own name', [
        change('replace', 'userPassword', GOOD2),
        change('replace', 'userPassword;x-one', BAD)], 19],
      ['the OID', [change('replace', OID, BAD)], 19]]) {
      const was = String(held(target).attributes.userpassword);
      const result = await ask(wire, 'modify', target, row[1]);
      const same = String(held(target).attributes.userpassword) === was;
      note(kinds(target) === 'hash' && (result === 0 || same) &&
           (row[2] === undefined || result === row[2]),
           'D. a modify, ' + row[0] + ': one value, a hash' +
           (row[2] ? ', and refused' : ''),
           'result ' + result + ', ' + kinds(target) + ', unchanged ' + same);
    }
    // One already there under an option can be taken away.
    held(target).attributes['userpassword;x-old'] = ['old'];
    const cleaned = await ask(wire, 'modify', target,
                              change('delete', 'userPassword;x-old'));
    note(cleaned === 0 && kinds(target) === 'hash',
         'D. a delete of a value under an option is done',
         'result ' + cleaned + ', ' + kinds(target));
    // One already there in clear, given again.
    const againName = named('op');
    ldap.createUser(againName, { invent: false, attributes: {
      givenName: 'One', sn: 'Again', mail: againName + '@onepassword.test' } });
    const again = ldap.existingUserEntry(againName).dn;
    held(again).attributes.userpassword = [GOOD2];
    const titled = await ask(wire, 'modify', again,
                             change('replace', 'title', 'Reader'));
    note(titled === 0, 'D. an entry already holding a clear value can be ' +
         'edited', 'result ' + titled);
    const resent = await ask(wire, 'modify', again,
                             change('replace', 'userPassword', GOOD2));
    const resentCode = codeFor(again);
    note(product ? resent === 19 && resentCode === 'STS-AUTHN-0057'
                 : resent === 0 && kinds(again) === 'hash',
         'D. and that value given again is ' + (product
           ? 'the current password, which the policy refuses (19)'
           : 'stored as a hash'),
         'result ' + resent + ', ' + resentCode + ', ' + kinds(again));
    const renewed = await ask(wire, 'modify', again,
                              change('replace', 'userPassword', GOOD));
    note(renewed === 0 && kinds(again) === 'hash',
         'D. and a new password is stored as a hash',
         'result ' + renewed + ', ' + kinds(again));

    // --- E. the entry's name ------------------------------------------------
    const rdnAdd = await ask(wire, 'add', 'userPassword=' + GOOD + ',' +
      usersDn, person(named('op'), []));
    const rdnAddCode = codeFor('userPassword=(withheld),' + usersDn);
    note(rdnAdd === 19 && rdnAddCode === 'STS-LDAP-0010' &&
         !held('userPassword=' + GOOD + ',' + usersDn),
         'E. an add named by a password: refused (19), STS-LDAP-0010',
         'result ' + rdnAdd + ', ' + rdnAddCode);
    const rdnMove = await ask(wire, 'modifyDN', ordinary,
                              'userPassword=' + GOOD + ',' + usersDn);
    const rdnMoveCode = codeFor(ordinary);
    note(rdnMove === 19 && rdnMoveCode === 'STS-LDAP-0010' &&
         kinds(ordinary) === 'hash',
         'E. a rename to one: refused (19), STS-LDAP-0010, not renamed',
         'result ' + rdnMove + ', ' + rdnMoveCode + ', ' + kinds(ordinary));
    // A rename as the wire carries it: the new RDN and the new parent are two
    // texts, and either may hold more than the client library would send.
    function rename(from, newRdn, newSuperior, keepOld) {
      log.debug('Entering rename().');
      const request = new messages.ModifyDnRequest({
        entry: ldapjs.parseDN(from), deleteOldRdn: !keepOld });
      const raw = function (text) {
        const dn = ldapjs.parseDN('cn=x');
        dn.toString = function () { return text; };
        return dn;
      };
      request.newRdn = raw(newRdn);
      if (newSuperior !== undefined) {
        request.newSuperior = raw(newSuperior);
      }
      log.debug('Leaving rename().');
      return new Promise(function (resolve) {
        wire._send(request, [0], null, function (e) {
          resolve(e ? e.code || String(e.name) : 0);
        });
      });
    }
    const ownRdn = ordinary.split(',')[0];
    for (const row of [
      ['a new parent named by a password', ownRdn,
       'userPassword=' + GOOD + ',' + usersDn, 19, 'STS-LDAP-0010'],
      ['a new parent named by one under the OID', ownRdn,
       OID + '=' + GOOD + ',' + usersDn, 19, 'STS-LDAP-0010'],
      ['one RDN with a password beside the name', ownRdn + '+userPassword=' +
       GOOD, undefined, 19, 'STS-LDAP-0010'],
      ['two RDNs, the second a password, after a backslash',
       'cn=a\\\\,userPassword=' + GOOD, undefined, 19, 'STS-LDAP-0010'],
      ['two RDNs, neither a password', 'cn=a,ou=b', undefined, 34,
       'STS-LDAP-0315'],
      ['a new parent that is not there', ownRdn,
       'ou=absent-' + process.pid + ',' + base, 32, 'STS-LDAP-0006'],
      ['the entry as its own parent', 'uid=child', ordinary, 32,
       'STS-LDAP-0006']]) {
      const result = await rename(ordinary, row[1], row[2]);
      const recorded = codeFor(ordinary);
      note(result === row[3] && recorded === row[4] && !!held(ordinary),
           'E. a rename to ' + row[0] + ': refused (' + row[3] + '), ' +
           row[4] + ', not renamed', 'result ' + result + ', ' + recorded);
    }
    const deepAdd = await ask(wire, 'add', 'uid=x,userPassword=' + GOOD + ',' +
      usersDn, person(named('op'), []));
    const deepCode = codeFor('uid=x,userPassword=(withheld),' + usersDn);
    note(deepAdd === 19 && deepCode === 'STS-LDAP-0010',
         'E. an add beneath a name with a password: refused (19), ' +
         'STS-LDAP-0010', 'result ' + deepAdd + ', ' + deepCode);
    // WHAT A RENAME WRITES IS WHAT A MODIFY MAY WRITE.
    const kept = named('op');
    const keptDn = 'cn=' + kept + ',' + base;
    const keptMade = await ask(wire, 'add', keptDn, person(kept, []));
    for (const row of [
      ['stsTotpCredential', 53, 'STS-LDAP-0111'],
      ['stsBackupCodes', 53, 'STS-LDAP-0111'],
      ['stsAppPassword', 53, 'STS-LDAP-0111'],
      ['stsWebauthnCredential', 53, 'STS-LDAP-0111'],
      ['stsAssertionPrivateKey', 53, 'STS-LDAP-0111'],
      ['stsPseudonym', 19, 'STS-LDAP-0198'],
      ['pwdHistory', 19, 'STS-LDAP-0009', true],
      ['pwdChangedTime', 19, 'STS-LDAP-0009', true]]) {
      if (row[3] && !product) {
        continue;
      }
      for (const from of [ordinary, keptDn]) {
        const before = JSON.stringify((held(from) || {}).attributes);
        // A password only where the attribute is a credential.
        const result = await rename(from, row[0] + '=' +
          (row[2] === 'STS-LDAP-0111' ? GOOD2 : '20200101000000Z'),
          undefined, true);
        const recorded = codeFor(from);
        note(keptMade === 0 && result === row[1] && recorded === row[2] &&
             JSON.stringify((held(from) || {}).attributes) === before,
             'E. a rename of ' + (from === ordinary ? 'a person'
               : 'another entry') + ' to a name of ' + row[0] +
             ': refused (' + row[1] + '), ' + row[2] + ', nothing written',
             'result ' + result + ', ' + recorded);
      }
      if (row[3]) {
        const set = await ask(wire, 'modify', keptDn,
          new ldapjs.Change({ operation: 'replace',
            modification: attribute(row[0], '20200101000000Z') }));
        const setCode = codeFor(keptDn);
        note(set === 19 && setCode === row[2], 'E. nor is ' + row[0] +
             ' written to an entry that is not a person',
             'result ' + set + ', ' + setCode);
      }
    }
    // What an older version left under another name does not come along.
    for (const name of ['userpassword;x-old', 'ststotpcredential;x-old',
                        '2.5.4.35']) {
      held(keptDn).attributes[name] = ['old'];
      const result = await rename(keptDn, 'uid=' + kept, usersDn);
      note(result !== 0 && !!held(keptDn), 'E. an entry holding ' + name +
           ' is not moved under ou=users', 'result ' + result);
      delete held(keptDn).attributes[name];
    }
    // A person moved out and back has what they had.
    const place0 = 'ou=' + named('rest') + ',' + base;
    const rested = await ask(wire, 'add', place0, [
      attribute('objectClass', ['top', 'organizationalUnit'])]);
    held(ordinary).attributes.ststotpcredential = ['kept'];
    const went = await rename(ordinary, ownRdn, place0);
    const cameBack = await rename(ownRdn + ',' + place0, ownRdn, usersDn);
    const back = (held(ordinary) || { attributes: {} }).attributes;
    note(rested === 0 && went === 0 && cameBack === 0 &&
         String(back.ststotpcredential) === 'kept' &&
         kinds(ordinary) === 'hash' && !!back.pwdchangedtime,
         'E. a person moved out and back keeps their credentials',
         'results ' + rested + ' ' + went + ' ' + cameBack + ', ' +
         kinds(ordinary));
    delete back.ststotpcredential;
    const sought = await new Promise(function (resolve) {
      wire.search('userPassword=' + GOOD + ',' + usersDn,
                  { filter: '(userPassword=' + GOOD + ')' },
                  function (e, res) {
        if (e) {
          resolve(String(e.name));
          return;
        }
        res.on('searchEntry', function () {});
        res.on('error', function (error) { resolve(String(error.name)); });
        res.on('end', function () { resolve('ended'); });
      });
    });
    const text = JSON.stringify(audit.list()) + logged.join('');
    note([GOOD, GOOD2, THIRD].every(function (one) {
      return text.indexOf(one) < 0;
    }) && logged.length > 0,
         'E. no audit row and no line of the log holds a password',
         sought + ', ' + logged.length + ' lines, ' + logged.filter(
           function (line) {
             return [GOOD, GOOD2, THIRD].some(function (one) {
               return line.indexOf(one) >= 0;
             });
           }).concat(audit.list().filter(function (event) {
             return JSON.stringify(event).indexOf(GOOD) >= 0;
           }).map(JSON.stringify)).slice(0, 3).join(' ').split(GOOD).join('…')
           .split(GOOD2).join('…').split(THIRD).join('…'));
    // A name the DN parser cannot read ends the connection, and what is
    // logged of it is not the parser's text.
    const lines = logged.length;
    await new Promise(function (resolve) {
      const lost = connect();
      const timer = setTimeout(resolve, 10000);
      lost.on('close', function () {
        clearTimeout(timer);
        resolve();
      });
      lost.bind(adminDn, GOOD, function () {
        const request = new messages.ModifyDnRequest({
          entry: ldapjs.parseDN(ordinary), deleteOldRdn: true });
        const dn = ldapjs.parseDN('cn=x');
        dn.toString = function () { return 'userPassword;x=' + GOOD; };
        request.newRdn = dn;
        lost._send(request, [0], null, function () { lost.destroy(); });
      });
    });
    const since = logged.slice(lines).join('');
    note(/STS-LDAP-002[56]/.test(since) && since.indexOf(GOOD) < 0,
         'E. a message that could not be read is logged without its text',
         String((/STS-LDAP-002[56]/.exec(since) || [])[0]));

    // --- F. entries that are not people -------------------------------------
    const place = 'ou=' + named('place') + ',' + base;
    const placed = await ask(wire, 'add', place, [
      attribute('objectClass', ['top', 'organizationalUnit'])]);
    const outName = named('op');
    const outside = 'uid=' + outName + ',' + place;
    const out = await ask(wire, 'add', outside,
      person(outName, [attribute('userPassword', GOOD)]));
    const outCode = codeFor(outside);
    note(placed === 0 && (product
      ? out === 19 && outCode === 'STS-LDAP-0314' && !held(outside)
      : out === 0 && kinds(outside) === 'clear'),
         'F. a clear password outside ou=users: ' + (product
           ? 'refused (19), STS-LDAP-0314' : 'kept in development'),
         'results ' + placed + ' ' + out + ', ' + outCode + ', ' +
         kinds(outside));
    if (product) {
      const plain = await ask(wire, 'add', outside, person(outName, []));
      const set = await ask(wire, 'modify', outside,
                            change('replace', 'userPassword', GOOD));
      const setCode = codeFor(outside);
      note(plain === 0 && set === 19 && setCode === 'STS-LDAP-0314' &&
           kinds(outside) === 'none',
           'F. set there by a modify: refused (19), STS-LDAP-0314',
           'results ' + plain + ' ' + set + ', ' + setCode + ', ' +
           kinds(outside));
      held(outside).attributes.userpassword = [GOOD];
      const inside = outside.split(',')[0] + ',' + usersDn;
      const moved = await ask(wire, 'modifyDN', outside, inside);
      const movedCode = codeFor(outside);
      note(moved === 19 && movedCode === 'STS-LDAP-0314' && !held(inside),
           'F. an entry holding one, moved under ou=users: refused (19), ' +
           'STS-LDAP-0314', 'result ' + moved + ', ' + movedCode + ', ' +
           kinds(inside));
      delete held(outside).attributes.userpassword;
      const free = await ask(wire, 'modifyDN', outside, inside);
      note(free === 0 && !!held(inside), 'F. and without it, moved',
           'result ' + free);
    }
    wire.unbind(function () {});

    // --- G. the store's own check, and the writers inside -------------------
    const direct = 'uid=' + named('op') + ',' + usersDn;
    const writeDirect = function (password) {
      log.debug('Entering writeDirect().');
      const name = direct.split(',')[0].slice(4);
      log.debug('Leaving writeDirect().');
      return ldap.writePerson(direct, { objectclass: ['inetOrgPerson'],
        uid: [name], cn: [name], sn: ['One'], givenname: ['Direct'],
        mail: [name + '@onepassword.test'], userPassword: [password] });
    };
    const written = writeDirect(GOOD);
    note(product ? written.ok === false && !held(direct)
                 : written.ok === true,
         'G. a person written with a clear password: ' +
         (product ? 'refused' : 'written in development'),
         'ok ' + written.ok + ', ' + written.reason + ', ' + kinds(direct));
    const hashed = writeDirect(stsCrypto.hashSecret(GOOD));
    note(hashed.ok === true && kinds(direct) === 'hash',
         'G. and with a hash: written', 'ok ' + hashed.ok + ', ' +
         hashed.reason + ', ' + kinds(direct));
    const setWell = credentials.setPassword(againName, THIRD);
    note(setWell && setWell.ok !== false && kinds(again) === 'hash' &&
         (await binds(again, THIRD)) === 0,
         'G. a password set inside the service is a hash that binds',
         kinds(again));
  } catch (e) {
    log.debug('Caught in inTheChild(): ' + ((e && e.message) || e));
    note(false, 'the child finished', String((e && e.stack) || e)
      .split(GOOD).join('…').split(GOOD2).join('…')
      .split(THIRD).join('…'));
  }
  fs.writeFileSync(process.env.ONEPW_REPORT, JSON.stringify(findings));
  log.debug('Leaving inTheChild().');
  process.exit(0);
}

function aChild(t, mode) {
  log.debug('Entering aChild(). ' + mode);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ldap-onepw-'));
  const report = path.join(dir, 'findings.json');
  const env = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(KRB5_|STS_|LDAP_|LDAPS_|CONFIG_FILE$)/.test(key)) {
      env[key] = process.env[key];
    }
  });
  const ran = childProcess.spawnSync(process.execPath, ['-e',
    'require(' + JSON.stringify(__filename) + ').inTheChild()'], {
    env: Object.assign(env, { LOG_LEVEL: 'fatal', STS_LOG_LEVEL: 'info',
      STS_MODE: mode, STS_AUTHN_ALLOW_OPTIONAL_SECOND_FACTOR: 'true',
      STS_AUTHN_ALLOW_OPTIONAL_ATTESTED_HARDWARE: 'true',
      STS_HOST: '127.0.0.1', LDAP_PORT: '0', LDAPS_PORT: '0',
      ONEPW_REPORT: report }),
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
  name: 'ldap_one_password',
  describe: 'an entry has one userPassword, under its own name and stored as ' +
            'a hash, however a directory client writes it',
  run: run,
  inTheChild: inTheChild
};
