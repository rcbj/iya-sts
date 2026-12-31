// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/ldap_credential_text.js
//
// ---------------------------------------------------------------------------
// WHAT THE LOG AND THE AUDIT ROWS SAY OF A NAME OR A FILTER A DIRECTORY
// CLIENT SENT (2026-12-30): `ldap/credential_text.ts` and its callers in
// `ldap/ldap_server.js`.
//
//   A. THE TEXTS: a value given to a credential attribute is left out of a
//      parsed DN, of a text with no parsed DN and of a filter, and everything
//      else reads as it was sent.
//   B. THE COST. Each scan of a client's text, with the input that is worst
//      for it, is timed at one length and at four times that length. Four
//      times the text may take about four times as long; sixteen times is
//      what a scan within a scan takes. The two times are of one process, one
//      after the other, so a busy machine slows both.
//   C. EVERY DOOR, over the socket and handed to the handlers as a request
//      worker is handed them: a bind, a search's base and filter, a compare,
//      an add, a modify, a delete and a rename whose names give a password
//      holding each character RFC 4514 escapes. Neither end of the value is in
//      the log at `info` or in an audit row.
//      Also an operation of a connection bound under such a name, a modify
//      and a delete that are done on an entry stored under one, and a write
//      of an attribute that has a door of its own.
//   D. THE COST OF AN OPERATION, a bind above all, by the size of its name:
//      handed to the handler, and a bind over the socket, the parser of the
//      directory library with it.
//
// No password is in a finding: only which character it held.
// ---------------------------------------------------------------------------

delete process.env.CONFIG_FILE;

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({
  name: 'ldap_credential_text',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');
const OID = '2.5.4.35';
// Below what a scan within a scan costs (16), above what a linear one does
// (4) with the noise of a shared machine.
const MOST = 9;

// `unit` repeated to `n` characters.
function filled(unit, n) {
  log.debug('Entering filled().');
  log.debug('Leaving filled().');
  return unit.repeat(Math.ceil(n / unit.length)).slice(0, n);
}

function took(work, times) {
  log.debug('Entering took().');
  const from = process.hrtime.bigint();
  for (let i = 0; i < times; i++) {
    work();
  }
  log.debug('Leaving took().');
  return Number(process.hrtime.bigint() - from) / 1e6;
}

// How many times longer `work` takes on four times the input: the least of
// several measures of each, tried again when it is over the bound.
function growth(make, work, n) {
  log.debug('Entering growth().');
  const small = make(n);
  const large = make(4 * n);
  const once = Math.max(took(function () {
    work(small);
  }, 3) / 3, 0.0005);
  const times = Math.min(2000, Math.max(1, Math.ceil(4 / once)));
  let least = Infinity;
  for (let tried = 0; tried < 4 && least > MOST; tried++) {
    let a = Infinity;
    let b = Infinity;
    for (let i = 0; i < 5; i++) {
      a = Math.min(a, took(function () {
        work(small);
      }, times));
      b = Math.min(b, took(function () {
        work(large);
      }, times));
    }
    least = Math.min(least, b / a);
  }
  log.debug('Leaving growth(). ' + least);
  return least;
}

// The inputs, each the worst for some scan.
const TEXTS = [
  ['one long name', function (n) { return filled('a', n); }],
  ['one long name and =', function (n) { return filled('a', n) + '='; }],
  ['only =', function (n) { return filled('=', n); }],
  ['many short names', function (n) { return filled('a=', n); }],
  ['many names almost a credential\'s', function (n) {
    return filled('userpasswor=', n);
  }],
  ['many escaped separators before a name', function (n) {
    return filled('\\2ca=', n);
  }],
  ['commas', function (n) { return 'a=' + filled(',', n); }],
  ['backslashes', function (n) { return 'a=' + filled('\\', n); }],
  ['backslash and comma', function (n) { return 'a=' + filled('\\,', n); }],
  ['spaces before =', function (n) { return 'a' + filled(' ', n) + '='; }],
  ['options', function (n) { return 'a' + filled(';', n) + '='; }],
  ['open parentheses', function (n) { return filled('(', n); }],
  ['filter items', function (n) { return filled('(a=b)', n); }],
  ['filter items left open', function (n) { return filled('(a:=', n); }],
  ['a long matching rule', function (n) {
    return '(' + filled(':', n) + '=b)';
  }],
  ['filter items with a DN', function (n) {
    return filled('(a=b=c,d=e)', n);
  }],
  ['filter operators', function (n) { return '(' + filled('~', n) + '=b)'; }]
];

// A parsed DN of one RDN of many attributes, or of many RDNs.
function dnOf(rdns, pairs) {
  log.debug('Entering dnOf().');
  const names = [];
  for (let i = 0; i < pairs; i++) {
    names.push('a' + i);
  }
  const rdn = { keys: function () { return names.values(); },
                toString: function () { return names.join('=b+') + '=b'; } };
  log.debug('Leaving dnOf().');
  return { length: rdns, rdnAt: function () { return rdn; } };
}

function theTexts(t) {
  log.debug('Entering theTexts().');
  const CredentialText = require('../ldap/credential_text');
  const DirectorySecrets = require('../ldap/directory_secrets');
  const ldapjs = require('ldapjs');
  const asks = function (name) {
    return DirectorySecrets.isSecret(name);
  };
  const shown = function (text) {
    return CredentialText.shown(ldapjs.parseDN(text), asks);
  };
  const scanned = function (text, known) {
    return CredentialText.scanned(text, asks, known);
  };
  [
    ['cn=a,userPassword=V,dc=b', 'cn=a,userPassword=(withheld),dc=b'],
    ['cn=a+userPassword=V,dc=b',
     'cn=(withheld)+userPassword=(withheld),dc=b'],
    [OID + '=V,dc=b', OID + '=(withheld),dc=b'],
    ['cn=a\\\\,userPassword=V,dc=b', 'cn=a\\,userPassword=(withheld),dc=b'],
    ['cn=a,dc=b', 'cn=a,dc=b'], ['', '']
  ].forEach(function (row) {
    t.equal(shown(row[0]), row[1], 'A. a parsed DN: ' + row[1]);
  });
  [
    ['an add of cn=a,userPassword=V,dc=b was',
     'an add of cn=a,userPassword=(withheld)'],
    ['cn=a, USERPASSWORD;x-one =V', 'cn=a, USERPASSWORD;x-one =(withheld)'],
    ['oid.' + OID + '=V', 'oid.' + OID + '=(withheld)'],
    ['cn=a;userPassword=V', 'cn=a;userPassword=(withheld)'],
    ['cn=a\\2cuserPassword=V', 'cn=a\\2cuserPassword=(withheld)'],
    ['userPassword=(withheld)V', 'userPassword=(withheld)'],
    ['cn=userPasswords,dc=b', 'cn=userPasswords,dc=b'],
    ['no name at all', 'no name at all'], [null, ''], [undefined, '']
  ].forEach(function (row) {
    t.equal(scanned(row[0]), row[1], 'A. a text: ' + row[1]);
  });
  const known = [CredentialText.known('cn=a+userPassword=V,dc=b', 'SHOWN')];
  [
    ['an add of cn=a+userPassword=V,dc=b was refused',
     'an add of SHOWN was refused'],
    ['cn=a+userPassword=V,dc=b to cn=a+userPassword=V,dc=b', 'SHOWN to SHOWN'],
    // Longer names that begin or end as the known one does.
    ['cn=a+userPassword=V,dc=bb', 'cn=a+userPassword=(withheld)'],
    ['xcn=a+userPassword=V,dc=b', 'xcn=a+userPassword=(withheld)'],
    ['cn=a+userPassword=V,dc=b,userPassword=W',
     'SHOWN,userPassword=(withheld)']
  ].forEach(function (row) {
    t.equal(scanned(row[0], known), row[1],
            'A. a text with a name of the request: ' + row[1]);
  });
  [
    ['(userPassword=V)', '(userPassword=(withheld))'],
    ['(&(cn=a)(userPassword=V*W)(sn=b))',
     '(&(cn=a)(userPassword=(withheld))(sn=b))'],
    ['(userPassword=*)', '(userPassword=*)'],
    ['(userPassword>=V)', '(userPassword>=(withheld))'],
    ['(userPassword~=V)', '(userPassword~=(withheld))'],
    ['(userPassword:dn:2.5.13.5:=V)',
     '(userPassword:dn:2.5.13.5:=(withheld))'],
    ['(!(' + OID + '=V\\29W))', '(!(' + OID + '=(withheld)))'],
    ['(cn=userPassword=V)', '(cn=userPassword=(withheld))'],
    ['(member=userPassword=V,dc=b)', '(member=userPassword=(withheld))'],
    ['(&(member=cn=a+' + OID + '=V)(cn=b))',
     '(&(member=cn=a+' + OID + '=(withheld))(cn=b))'],
    ['(member=cn=a,dc=b)', '(member=cn=a,dc=b)'],
    // No attribute at all: the value is asked of every one.
    ['(:caseExactMatch:=V)', '(:caseExactMatch:=(withheld))'],
    ['(:dn:2.5.13.5:=V)', '(:dn:2.5.13.5:=(withheld))'],
    ['(cn:caseExactMatch:=V)', '(cn:caseExactMatch:=V)'],
    ['(userPassword=V', '(userPassword=(withheld)'], ['', '']
  ].forEach(function (row) {
    t.equal(CredentialText.filter(row[0], asks), row[1],
            'A. a filter: ' + row[1]);
  });
  const unread = CredentialText.ofListenerError(new Error(
    'Parser error for 10.0.0.1:99: userPassword=V'));
  t.equal(unread, 'a message from 10.0.0.1:99 could not be read (its text ' +
          'is not logged)', 'A. a message that could not be read');
  t.equal(CredentialText.ofListenerError(Object.assign(new Error('in use'),
                                                       { code: 'EADDRINUSE' })),
          'in use', 'A. an error of the socket reads as it is');

  // --- B. the cost ---------------------------------------------------------
  const bounded = function (what, make, work, n) {
    const ratio = growth(make, work, n || 30000);
    t.check(ratio <= MOST, 'B. ' + what + ': four times the text, about ' +
            'four times the time', 'it took ' + ratio.toFixed(1) + ' times');
  };
  TEXTS.forEach(function (row) {
    bounded('a text of ' + row[0], row[1], function (text) {
      scanned(text);
    });
    bounded('a filter of ' + row[0], row[1], function (text) {
      CredentialText.filter(text, asks);
    });
    bounded('an attribute name of ' + row[0], row[1], asks);
  });
  bounded('a name almost the request\'s, at every =', function (n) {
    return { known: [CredentialText.known(filled('a=', n) + 'b', 'SHOWN')],
             text: filled('a=', n) + 'c' };
  }, function (one) {
    scanned(one.text, one.known);
  });
  bounded('a message that could not be read', function (n) {
    return { message: 'Parser error for ' + filled('a', n) };
  }, CredentialText.ofListenerError);
  [['one RDN of many attributes', 1, 4], ['many RDNs', 4, 1]]
    .forEach(function (row) {
      const make = function (n) {
        return row[1] === 1 ? dnOf(1, n / 8) : dnOf(n / 8, 1);
      };
      bounded('the types of ' + row[0], make, function (dn) {
        CredentialText.names(CredentialText.typesOf(dn), asks);
      });
      bounded('what is shown of ' + row[0], make, function (dn) {
        CredentialText.shown(dn, asks);
      });
    });
  log.debug('Leaving theTexts().');
}

// --- the child: a directory in the mode its environment names ---------------
// Every character RFC 4514 section 2.4 escapes, and a few more.
const CHARACTERS = [
  ['a comma', '\\,', ','], ['a plus', '\\+', '+'], ['a quote', '\\"', '"'],
  ['a backslash', '\\\\', '\\'],
  ['a backslash and a comma', '\\\\\\,', '\\,'],
  ['a less-than', '\\<', '<'], ['a greater-than', '\\>', '>'],
  ['a semicolon', '\\;', ';'], ['an equals sign', '=', '='],
  ['a hash', '#', '#'], ['a space', ' ', ' '], ['a newline', '\\0a', '\n'],
  ['a parenthesis', ')', ')'], ['a letter outside ASCII', 'é', 'é'],
  ['a name of a password', '\\,userPassword=', ',userPassword=']
];

async function inTheChild() {
  log.debug('Entering inTheChild().');
  const findings = [];
  function note(ok, what, detail) {
    log.debug('Entering note().');
    findings.push({ ok: !!ok, what: what, detail: detail || '' });
    log.debug('Leaving note().');
  }
  try {
    let logged = [];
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
    const ldap = require('../ldap/ldap_server');
    const pip = require('../xacml/xacml_pip');
    const adminRbac = require('../admin-ui/admin_rbac');
    const product = config.value('global.mode') === 'product';
    const usersDn = ldap.usersDn();
    const admin = 'ctadmin-' + process.pid;
    const GOOD = 'Ct-' + process.pid + '-Correct.Horse.Battery.Staple.42';
    ldap.createUser(admin, { invent: false, attributes: { givenName: 'Text',
      sn: 'Admin', mail: admin + '@credentialtext.test' } });
    credentials.setPassword(admin, GOOD);
    adminRbac.grant(admin, 'write', { via: 'test' });
    const adminDn = ldap.existingUserEntry(admin).dn;
    const ready = await ldap.listen().whenReady;
    const anchors = require('../tls/tls_server').trustAnchorPems();
    const connect = function () {
      const client = ldapjs.createClient({
        url: product ? 'ldaps://127.0.0.1:' + ready.ldapsPort
                     : 'ldap://127.0.0.1:' + ready.port,
        reconnect: false, tlsOptions: { ca: anchors } });
      client.on('error', function (e) {
        // ldapjs calls the operation back as well as emitting.
        log.debug('The client emitted: ' + ((e && e.message) || e));
      });
      return client;
    };
    // A DN as the wire carries it, which the client library would not write.
    const raw = function (text) {
      const dn = ldapjs.parseDN('cn=x');
      dn.toString = function () { return text; };
      return dn;
    };
    const send = function (client, request) {
      return new Promise(function (resolve) {
        const settle = setTimeout(function () {
          resolve('no answer');
        }, 20000);
        client._send(request, [0], null, function (e, res) {
          const end = function (answer) {
            clearTimeout(settle);
            resolve(answer);
          };
          if (e || !res || typeof res.on !== 'function') {
            return end(e ? e.code || String(e.name) : 0);
          }
          res.on('error', function (error) {
            end(error.code || String(error.name));
          });
          return res.on('end', function () {
            end(0);
          });
        });
      });
    };
    const wire = connect();
    const bound = await new Promise(function (resolve) {
      wire.bind(adminDn, GOOD, function (e) {
        resolve(e ? e.code || String(e.name) : 0);
      });
    });
    note(bound === 0, 'C. an administrator binds', 'result ' + bound);

    // --- C. every door -----------------------------------------------------
    const HEAD = 'ctHead' + process.pid;
    const TAIL = 'ctTail' + process.pid;
    // Which rows and lines hold either end, named by their kind. Each is
    // looked at once.
    let last = 0;
    const leaks = function () {
      const holds = function (text) {
        return text.indexOf(HEAD) >= 0 || text.indexOf(TAIL) >= 0;
      };
      const rows = audit.list().filter(function (event) {
        return event.seq > last;
      });
      last = Math.max.apply(null, [last].concat(rows.map(function (event) {
        return event.seq;
      })));
      const kinds = rows.filter(function (event) {
        return holds(JSON.stringify(event));
      }).map(function (event) {
        return 'row ' + event.action + ' ' + Object.keys(event).filter(
          function (key) {
            return holds(JSON.stringify(event[key]) || '');
          }).join(',');
      }).concat(logged.filter(holds).map(function (line) {
        return 'line ' + line.replace(/^.*"msg":"/, '').slice(0, 40);
      }));
      logged = [];
      return Array.from(new Set(kinds));
    };
    const change = new ldapjs.Change({ operation: 'replace',
      modification: new ldapjs.Attribute({ type: 'sn', values: ['x'] }) });
    const attributes = [
      new ldapjs.Attribute({ type: 'objectClass', values: ['device'] }),
      new ldapjs.Attribute({ type: 'cn', values: ['x'] })];
    for (const row of CHARACTERS) {
      for (const shape of [
        ['the whole name', 'userPassword=', ''],
        ['beside another value', 'cn=x+userPassword=', ''],
        ['after a value ending in a backslash', 'cn=a\\\\,userPassword=', ''],
        ['by its OID', OID + '=', '']]) {
        const name = shape[1] + HEAD + row[1] + TAIL;
        const dn = name + ',' + usersDn;
        const other = connect();
        const answers = {
          bind: await send(other, new messages.BindRequest({
            name: dn, credentials: 'x' }))
        };
        other.unbind(function () {});
        answers.search = await send(wire, new messages.SearchRequest({
          baseObject: raw(dn), scope: 'sub',
          filter: ldapjs.parseFilter('(objectClass=*)') }));
        answers.compare = await send(wire, new messages.CompareRequest({
          entry: raw(dn), attribute: 'cn', value: 'x' }));
        answers.add = await send(wire, new messages.AddRequest({
          entry: raw(dn), attributes: attributes }));
        answers.modify = await send(wire, new messages.ModifyRequest({
          object: raw(dn), changes: [change] }));
        answers.del = await send(wire, new messages.DeleteRequest({
          entry: raw(dn) }));
        const renaming = new messages.ModifyDnRequest({
          entry: ldapjs.parseDN(adminDn), deleteOldRdn: true });
        renaming.newRdn = raw(name);
        renaming.newSuperior = raw(dn);
        answers.rename = await send(wire, renaming);
        const silent = Object.keys(answers).filter(function (door) {
          return answers[door] === 'no answer';
        });
        const found = leaks();
        note(!found.length && !silent.length && answers.add === 19 &&
             answers.rename === 19 && answers.compare !== 0,
             'C. ' + row[0] + ' in a password, ' + shape[0] + ': no door ' +
             'logs or records either end', found.join('; ') + ' ' +
             JSON.stringify(answers));
        // As a request worker is handed them, through what crosses to one.
        const parsed = ldapjs.parseDN(dn);
        for (const operation of ['bind', 'search', 'compare', 'del']) {
          const crossed = JSON.parse(JSON.stringify(ldap.operationRequest(
            operation, { dn: parsed, scope: 2, attributes: [],
              connection: { encrypted: product, ldap: { bindDN: adminDn } },
              filter: ldapjs.parseFilter('(objectClass=*)'),
              credentials: 'x', attribute: 'cn', value: 'x' })));
          const outcome = await ldap.performOperation(operation, crossed);
          answers['worker ' + operation] = outcome.ok || outcome.errorName;
        }
        const kept = leaks();
        note(!kept.length, 'C. and handed to a worker: ' + row[0] + ', ' +
             shape[0], kept.join('; ') + ' ' + JSON.stringify(answers));
      }
      const sought = await send(wire, new messages.SearchRequest({
        baseObject: ldapjs.parseDN(usersDn), scope: 'sub',
        filter: new ldapjs.EqualityFilter({ attribute: 'userPassword',
          value: HEAD + row[2] + TAIL }) }));
      const said = leaks();
      note(sought === 0 && !said.length, 'C. ' + row[0] + ' in a ' +
           'password a filter asks for', 'result ' + sought + ' ' +
           said.join('; '));
    }
    // An entry an earlier version stored under such a name.
    const oldDn = 'cn=ct old+userPassword=' + HEAD + TAIL + ',' + usersDn;
    ldap.adoptEntry(oldDn, { objectclass: ['device'], cn: ['ct old'] });
    leaks();
    const modified = await send(wire, new messages.ModifyRequest({
      object: raw(oldDn), changes: [new ldapjs.Change({
        operation: 'replace', modification: new ldapjs.Attribute({
          type: 'description', values: ['x'] }) })] }));
    const modifySaid = leaks();
    const deleted = await send(wire, new messages.DeleteRequest({
      entry: raw(oldDn) }));
    const deleteSaid = leaks();
    note(modified === 0 && deleted === 0 && !modifySaid.length &&
         !deleteSaid.length, 'C. a modify and a delete that are done on an ' +
         'entry stored under such a name', 'results ' + modified + ', ' +
         deleted + ' ' + modifySaid.concat(deleteSaid).join('; '));

    // Who is bound. Development binds any name; product none of these.
    for (const name of ['userPassword=' + HEAD + '\\,' + TAIL,
                        'cn=x+userPassword=' + HEAD + TAIL,
                        OID + '=' + HEAD + TAIL]) {
      const other = connect();
      const answers = { bind: await send(other, new messages.BindRequest({
        name: name + ',' + usersDn, credentials: 'x' })) };
      answers.search = await send(other, new messages.SearchRequest({
        baseObject: ldapjs.parseDN(usersDn), scope: 'base',
        filter: ldapjs.parseFilter('(objectClass=*)') }));
      answers.compare = await send(other, new messages.CompareRequest({
        entry: ldapjs.parseDN(adminDn), attribute: 'cn', value: 'x' }));
      answers.add = await send(other, new messages.AddRequest({
        entry: raw('cn=ct bound,' + usersDn), attributes: attributes }));
      answers.modify = await send(other, new messages.ModifyRequest({
        object: raw('cn=ct bound,' + usersDn), changes: [change] }));
      answers.refused = await send(other, new messages.ModifyRequest({
        object: raw('cn=ct bound,' + usersDn), changes: [
          new ldapjs.Change({ operation: 'replace',
            modification: new ldapjs.Attribute({ type: 'entryUUID',
                                                 values: ['x'] }) })] }));
      answers.del = await send(other, new messages.DeleteRequest({
        entry: raw('cn=ct bound,' + usersDn) }));
      // As a worker is handed what this connection asks.
      const crossed = JSON.parse(JSON.stringify(ldap.operationRequest(
        'compare', { dn: ldapjs.parseDN(adminDn), attribute: 'cn',
          value: 'x', connection: { encrypted: product,
            ldap: { bindDN: name + ',' + usersDn } } })));
      answers.worker = (await ldap.performOperation('compare', crossed))
        .errorName || 'done';
      other.unbind(function () {});
      await new Promise(function (resolve) {
        setTimeout(resolve, 200);
      });
      const said = leaks();
      note(!said.length && (product ? answers.bind !== 0
        : answers.bind === 0 && answers.add === 0 && answers.del === 0),
           'C. what a connection bound under such a name does: ' +
           name.split('=')[0], said.join('; ') + ' ' +
           JSON.stringify(answers));
    }

    // The attributes whose door this file does not own, over the socket.
    const outsideDn = 'cn=ct outside,' + usersDn.replace(/^ou=users,/, '');
    const outside = await send(wire, new messages.AddRequest({
      entry: raw(outsideDn), attributes: attributes }));
    note(outside === 0, 'C. an entry outside ou=users is added',
         'result ' + outside);
    for (const type of ['stsActivationToken', 'stsActivationExpires',
      'stsPasswordResetToken', 'stsPasswordResetExpires',
      'stsPasswordResetSource', 'stsMailVerifyToken', 'stsMailVerifyExpires',
      'stsMailVerifyAddress', 'krb5ServiceKeys', 'krb5ServiceKeyInfo']) {
      const answers = [];
      for (const dn of [adminDn, outsideDn]) {
        answers.push(await send(wire, new messages.ModifyRequest({
          object: raw(dn), changes: [new ldapjs.Change({
            operation: 'replace', modification: new ldapjs.Attribute({
              type: type, values: ['x'] }) })] })));
      }
      answers.push(await send(wire, new messages.AddRequest({
        entry: raw('cn=ct with,' + usersDn), attributes: attributes.concat([
          new ldapjs.Attribute({ type: type + ';x-a', values: ['x'] })]) })));
      const renaming = new messages.ModifyDnRequest({
        entry: ldapjs.parseDN(outsideDn), deleteOldRdn: false });
      renaming.newRdn = raw(type + '=x');
      answers.push(await send(wire, renaming));
      note(answers.every(function (one) {
        return one === 53;
      }), 'C. ' + type + ' is written by no modify, add or rename',
           'results ' + answers.join(', '));
    }
    await send(wire, new messages.DeleteRequest({ entry: raw(outsideDn) }));
    logged = [];
    const plainRows = audit.list().length;
    const plain = await send(wire, new messages.DeleteRequest({
      entry: raw('cn=ct plain,' + usersDn) }));
    note(plain === 32 && plainRows > 0 &&
         logged.join('').indexOf('cn=ct plain,' + usersDn) >= 0 &&
         audit.list().some(function (event) {
           return String(event.target).indexOf('cn=ct plain,') === 0 &&
             String(event.summary).indexOf('cn=ct plain,') > 0;
         }), 'C. a name with no password is logged and recorded whole',
         'result ' + plain);
    wire.unbind(function () {});

    // --- D. the cost of an operation ---------------------------------------
    // Without the parser: it is the library's, and reads the name once.
    const cost = async function (operation, make, n) {
      const handed = async function (size) {
        const shape = { dn: make(size), credentials: 'x', scope: 2,
          boundDn: operation === 'bind' ? '' : adminDn,
          channel: 'ldaps', attribute: 'cn', value: 'x', shown: {} };
        let least = Infinity;
        for (let i = 0; i < 5; i++) {
          const from = process.hrtime.bigint();
          for (let j = 0; j < 4; j++) {
            await ldap.performOperation(operation, shape);
          }
          least = Math.min(least,
                           Number(process.hrtime.bigint() - from) / 1e6);
          logged = [];
        }
        return least;
      };
      let ratio = Infinity;
      for (let tried = 0; tried < 4 && ratio > MOST; tried++) {
        const small = await handed(n);
        ratio = Math.min(ratio, await handed(4 * n) / small);
      }
      return ratio;
    };
    for (const row of [
      ['one long value', function (n) { return 'cn=' + filled('a', n); }],
      ['many = in a value', function (n) { return 'cn=' + filled('a=', n); }],
      ['a long password', function (n) {
        return 'userPassword=' + filled('a=', n);
      }],
      ['many RDNs', function (n) { return filled('cn=a,', n) + 'cn=b'; }],
      ['backslashes', function (n) { return 'cn=' + filled('\\\\', n); }]]) {
      for (const operation of ['bind', 'compare']) {
        const ratio = await cost(operation, function (n) {
          return row[1](n - n % 10) + ',' + usersDn;
        }, 25000);
        note(ratio <= MOST, 'D. a ' + operation + ' with ' + row[0] +
             ': four times the name, about four times the time',
             'it took ' + ratio.toFixed(1) + ' times');
      }
    }
    // Over the socket, on one connection: a bind is refused and may be asked
    // again. Under the size of a message before a bind (128 KiB).
    const binding = connect();
    const socketBind = async function (make, n) {
      const request = function () {
        return new messages.BindRequest({ name: make(n) + ',' + usersDn,
                                          credentials: 'x' });
      };
      let least = Infinity;
      let answer = '';
      for (let i = 0; i < 5; i++) {
        const from = process.hrtime.bigint();
        for (let j = 0; j < 3; j++) {
          answer = await send(binding, request());
        }
        least = Math.min(least, Number(process.hrtime.bigint() - from) / 1e6);
        logged = [];
      }
      return { took: least, answer: answer };
    };
    for (const row of [
      ['many pairs in one RDN', function (n) {
        return filled('cn=a+', n) + 'cn=b';
      }],
      ['many RDNs', function (n) { return filled('cn=a,', n) + 'cn=b'; }],
      ['one long value', function (n) { return 'cn=' + filled('a', n); }]]) {
      let ratio = Infinity;
      let answers = [];
      for (let tried = 0; tried < 4 && ratio > MOST; tried++) {
        const small = await socketBind(row[1], 25000);
        const large = await socketBind(row[1], 100000);
        ratio = Math.min(ratio, large.took / small.took);
        answers = [small.answer, large.answer];
      }
      note(ratio <= MOST && answers.indexOf('no answer') < 0,
           'D. a bind over the socket with ' + row[0] + ': four times the ' +
           'name, about four times the time', 'it took ' +
           ratio.toFixed(1) + ' times, answers ' + answers.join(', '));
    }
    binding.unbind(function () {});
    for (const row of TEXTS) {
      const ratio = growth(row[1], function (text) {
        pip.directoryAttributeFor(text);
      }, 30000);
      note(ratio <= MOST, 'D. a policy that reads an attribute named by ' +
           row[0] + ': the same', 'it took ' + ratio.toFixed(1) + ' times');
    }
  } catch (e) {
    log.debug('Caught in inTheChild(): ' + ((e && e.message) || e));
    note(false, 'the child finished', String((e && e.stack) || e));
  }
  fs.writeFileSync(process.env.CREDTEXT_REPORT, JSON.stringify(findings));
  log.debug('Leaving inTheChild().');
  process.exit(0);
}

function aChild(t, mode) {
  log.debug('Entering aChild(). ' + mode);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ldap-credtext-'));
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
      CREDTEXT_REPORT: report }),
    encoding: 'utf8', timeout: 300000, cwd: ROOT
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
  theTexts(t);
  aChild(t, 'product');
  aChild(t, 'development');
  log.debug('Leaving run().');
}

module.exports = {
  name: 'ldap_credential_text',
  describe: 'the log and the audit rows hold no credential out of a name or ' +
            'a filter, and reading one costs in proportion to its length',
  run: run,
  inTheChild: inTheChild
};
