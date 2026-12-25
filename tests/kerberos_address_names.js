// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
// File: kerberos_address_names.js
// ===========================================================================
// A USER NAME THAT HOLDS AN '@' IN KERBEROS (#3349), such as
// `pat@people.example.com`: keys and tickets like anybody else's, and never
// one name for two people. Driven through `kdc.handleMessage()` with the
// suite's own client:
//
//   A. TICKETS: the AS and TGS exchanges, `kinit -E`, the acceptor and the
//      name SPNEGO signs in, S4U2Self, PKINIT and `mintTicket()` (what
//      WS-Trust and the token exchange issue through), a name with two '@',
//      and twelve people's requests at once.
//   B. THE IMPLICIT UPN: `x@<this realm>` beside a person `x`, in both
//      orders of creation, refused at every one of those doors
//      (STS-KRB-0282), and no longer refused once a rename ends it. Such a
//      pair is one from while the KDC was off: see H.
//   C. ANOTHER PERSON'S userPrincipalName: refused for an enterprise name
//      only. A person's own UPN, and anybody's mail, refuse nothing.
//   D. A TRUSTED REALM'S NAME as the suffix, in any case: refused while the
//      trust is there, and an address in a domain under it is not.
//   E. WHAT THE KDC ASKS ABOUT A PERSON is asked about these too: a disabled
//      account, a second factor, a directory that cannot be read.
//   F. WHAT A REFUSAL SAYS: never who else has the name, and never that
//      somebody who is in the directory is not; and its log line is once a
//      minute.
//   G. S4U2SELF ACROSS REALMS, decided by the user's realm from its own
//      directory: a trust realm of this service, paired with this one.
//
//   H. THE FIRST HOLDER KEEPS THE NAME: a new user name written like another
//      person's principal is refused in either direction, at every door that
//      writes one (STS-LDAP-0310), and not where the realm has no KDC.
//   I. THE KEYS ARE THE USER NAME'S, whatever was typed at the sign-in: a
//      pseudonym and another letter case are no principals (product).
//
// IN A CHILD PROCESS FOR EACH MODE, because the principal database is built
// in the mode the process starts in; in process at all because the UPN is
// written straight onto the entry and a trust through the register.
// ===========================================================================

const childProcess = require('child_process');
const fs = require('fs');
const nodeCrypto = require('crypto');
const os = require('os');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const CHILD_FLAG = 'KERBEROS_ADDRESS_NAMES_CHILD';
const MARK = 'KERBEROS_ADDRESS_NAMES_ROWS ';
const log = require('bunyan').createLogger({
  name: 'kerberos_address_names', level: process.env.LOG_LEVEL || 'info' });

const RUN = nodeCrypto.randomBytes(3).toString('hex');
const PEOPLE = 'people-' + RUN + '.test';
const PARTNER = 'PART-' + RUN.toUpperCase() + '.TEST';

async function childBody() {
  log.debug("Entering childBody().");
  const rows = [];
  const product = process.env.STS_MODE === 'product';
  const check = function (ok, what, detail) {
    log.debug("Entering check().");
    rows.push({ ok: !!ok, what: (product ? 'product ' : 'development ') + what,
                detail: String(detail === undefined ? '' : detail) });
    log.debug("Leaving check().");
  };
  if (product) {
    const keystore = require('../common/keystore');
    keystore.reset();
    keystore.setStore({
      loadKeys: function () { return Promise.resolve([]); },
      saveKeys: function () { return Promise.resolve(); },
      deleteKeys: function () { return Promise.resolve(); }
    });
    await keystore.start();
  }
  const c = require('./kerberos_pkinit').makeClient();
  const wire = require('./protocol/krb5_wire');
  const config = require('../common/config');
  const credentials = require('../common/credentials');
  const accountState = require('../common/account_state');
  const personKeys = require('../kerberos/krb5_person_keys');
  const acceptor = require('../kerberos/krb5_service');
  const spnego = require('../kerberos/spnego_authn');
  const trusts = require('../kerberos/krb5_trusts');
  const ldap = c.ldap;
  const principals = c.principals;
  const kdc = c.kdc;
  const REALM = principals.REALM;
  const DOMAIN = REALM.toLowerCase();
  const ENTERPRISE = wire.msgs.NAME_TYPE.ENTERPRISE;
  const PW = product ? 'Correct-Horse-Battery-9!'
    : String(config.value('krb5.userPassword'));
  const T = {
    label: 'in-process',
    send: function (bytes) {
      log.debug("Entering send().");
      log.debug("Leaving send().");
      return kdc.handleMessage(bytes);
    }
  };
  check(require('../common/mode').isProduct() === product,
        '0. the child runs in the mode asked for');
  if (!c.pki.hasRoot()) {
    await c.pki.start({});
  }
  await c.pki.ensureScope(c.realms.currentId());

  // --- the instruments --------------------------------------------------
  const storedOf = function (name) {
    log.debug("Entering storedOf(). " + name);
    const entry = ldap.existingUserEntry(name);
    log.debug("Leaving storedOf().");
    return entry && (entry.stored || entry);
  };
  // What `fn` does while this realm has no KDC, which is how two people whose
  // names are written alike come to be here.
  const withoutKdc = async function (fn) {
    log.debug("Entering withoutKdc().");
    config.setOverride('krb5.enabled', 'false');
    try {
      return await fn();
    } finally {
      config.clearOverride('krb5.enabled');
      log.debug("Leaving withoutKdc().");
    }
  };
  let made = 0;
  const create = function (name, more) {
    log.debug("Entering create(). " + name);
    made += 1;
    log.debug("Leaving create().");
    return ldap.createUser(name, Object.assign({ invent: false, attributes: {
      givenName: 'Addr', sn: 'Person', mail: (more && more.mail) ||
        'box' + made + '@mail-' + RUN + '.test' } }, more && more.options));
  };
  const person = async function (name, more) {
    log.debug("Entering person(). " + name);
    const r = more && more.beside ? await withoutKdc(function () {
      return create(name, more);
    }) : create(name, more);
    const stored = storedOf(name);
    if (more && more.upn) {
      stored.attributes.userprincipalname = [more.upn];
    }
    if (product) {
      credentials.setPassword(name, PW);
      await personKeys.idle();
    }
    if (!r.ok || !stored) {
      check(false, 'precondition: ' + name + ' is made', JSON.stringify(r));
    }
    log.debug("Leaving person().");
    return stored;
  };
  const brief = function (got) {
    log.debug("Entering brief().");
    const error = (got.second && got.second.error) || (!got.tgt && got.first &&
                                                       got.first.error);
    log.debug("Leaving brief().");
    return got.tgt ? { name: got.tgt.client.name.join('/'),
                       type: got.tgt.client.type }
      : { code: error && error.code, eText: error && error.eText };
  };
  const as = async function (name, enterprise) {
    log.debug("Entering as(). " + name);
    const got = await wire.asExchange(T, REALM, name,
      { password: PW, nameType: enterprise ? ENTERPRISE : undefined });
    log.debug("Leaving as().");
    return Object.assign(brief(got), { tgt: got.tgt });
  };
  const says = function (r) {
    log.debug("Entering says().");
    log.debug("Leaving says().");
    return JSON.stringify(Object.assign({}, r, { tgt: undefined,
                                                 ticket: undefined }));
  };
  const mint = async function (name) {
    log.debug("Entering mint(). " + name);
    const r = await kdc.mintTicket({
      client: { name: [name], realm: REALM },
      service: { name: ['krbtgt', REALM] } });
    log.debug("Leaving mint().");
    return r;
  };
  // A service of this realm that asks for S4U2Self, and its TGT.
  const HOST = 'HTTP/addr-' + RUN + '.' + DOMAIN;
  const front = await (async function () {
    log.debug("Entering front().");
    if (!product) {
      const got = await wire.asExchange(T, REALM, 'HTTP/frontend.' + DOMAIN,
        { password: 'frontend-service-password' });
      log.debug("Leaving front().");
      return got.tgt;
    }
    const created = await personKeys.createServicePrincipal(HOST,
      { actor: 'test', via: 'api' });
    const keys = {};
    wire.readKeytab(Buffer.from(String(created.keytab || ''), 'base64'))
      .forEach(function (one) {
        keys[one.etype || one.enctype] = one.key;
      });
    const got = await wire.asExchange(T, REALM, HOST, { keys: keys });
    log.debug("Leaving front().");
    return got.tgt || { why: JSON.stringify([created.errors, brief(got)]) };
  })();
  check(front && front.ticket, 'precondition: a TGT for the service that ' +
        'asks for S4U2Self', front && front.why);
  const self = async function (name, enterprise) {
    log.debug("Entering self(). " + name);
    const r = await wire.tgsExchange(T, front, front.client, REALM, {
      padata: async function () {
        return [await wire.paForUser(front, name, REALM,
                                     enterprise ? ENTERPRISE : undefined)];
      } });
    log.debug("Leaving self().");
    return r.ok ? { name: r.client.name.join('/') }
      : { code: r.error && r.error.code, eText: r.error && r.error.eText };
  };
  const notUnique = function (r) {
    log.debug("Entering notUnique().");
    log.debug("Leaving notUnique().");
    return r.code === 8 && /is not unique/.test(String(r.eText));
  };

  // A rename changes a protected field, which takes Admin Write (#2971).
  ldap.createUser('op-' + RUN, { invent: false, attributes: {
    cn: 'Op', givenName: 'Op', sn: 'Op',
    mail: 'op-' + RUN + '@mail-' + RUN + '.test' } });
  require('../admin-ui/admin_rbac').grant('op-' + RUN, 'write',
                                          { via: 'test', actor: 'test' });
  const OPERATOR = storedOf('op-' + RUN).dn;

  // --- A. tickets -------------------------------------------------------
  const PAT = 'pat-' + RUN + '@' + PEOPLE;
  await person(PAT);
  let r = await as(PAT);
  const patTgt = r.tgt;
  check(r.name === PAT && r.type === 1, 'A1. AS: a person whose user name is ' +
        'an address gets a TGT under that name', says(r));
  const STS = { type: 3, name: principals.servicePrincipal() };
  check(principals.serviceAccount().available ||
        principals.find(STS.name, REALM), 'precondition: the acceptor has a ' +
        'key', JSON.stringify(principals.serviceAccount()));
  const service = patTgt ? await wire.tgsExchange(T, patTgt, STS, REALM)
    : { ok: false };
  check(service.ok && service.client.name.join('/') === PAT,
        'A2. TGS: and a service ticket under it', String(service.error));
  if (service.ok) {
    const built = await wire.apRequest(service);
    const accepted = await acceptor.acceptRaw(built.token, { record: false });
    const ticket = accepted.ticket || {};
    const presented = ((ticket.cname && ticket.cname.name) || []).join('/') +
      '@' + ticket.crealm;
    check(accepted.ok && presented === PAT + '@' + REALM,
          'A3. the acceptor takes the ticket', JSON.stringify(
            (accepted.checks || []).filter(function (one) {
              return !one.ok;
            })));
    check(spnego.usernameFor(presented) === PAT, 'A4. SPNEGO signs in the ' +
          'whole user name: one realm comes off the principal, not two',
          spnego.usernameFor(presented));
  }
  r = await as(PAT, true);
  check(r.name === PAT && r.type === 1, 'A5. kinit -E with the user name: ' +
        'the same person', says(r));
  r = await as(PAT + '@' + REALM, true);
  check(r.name === PAT, 'A6. kinit -E with its implicit UPN, two "@": the ' +
        'same person', says(r));
  const TWO = 'two@at-' + RUN + '@' + PEOPLE;
  await person(TWO);
  r = await as(TWO);
  check(r.name === TWO, 'A7. a user name with two "@" gets a TGT', says(r));
  r = await as(TWO, true);
  check(r.name === TWO, 'A8. and by kinit -E', says(r));
  r = await self(PAT);
  check(r.name === PAT, 'A9. S4U2Self for them', says(r));
  r = await self(PAT, true);
  check(r.name === PAT, 'A10. and by the enterprise name', says(r));
  r = await mint(PAT);
  check(r.ok, 'A11. a ticket minted for WS-Trust and the token exchange',
        r.reason);
  const patCert = await c.enrol(PAT);
  const bare = await c.asReq(PAT, patCert, { bare: true });
  r = await c.asReq(PAT, patCert, { token: bare.token });
  check(patCert.ok && r.ok, 'A12. PKINIT', patCert.why + ' ' + r.code + ' ' +
        r.eText);
  const many = [];
  for (let i = 0; i < 4; i++) {
    many.push('m' + i + '-' + RUN + '@' + PEOPLE);
    await person(many[i]);
  }
  const all = many.concat(many, many);
  const answers = await Promise.all(all.map(function (one, i) {
    return i % 2 ? as(one, true) : as(one);
  }));
  check(answers.every(function (one, i) {
    return one.name === all[i];
  }), 'A13. twelve requests of four people at once: each its own person',
        JSON.stringify(answers.map(function (one) {
          return one.name || one.code;
        })));

  // --- B. the implicit UPN ----------------------------------------------
  const pair = async function (label, short, first) {
    log.debug("Entering pair(). " + label);
    const long = short + '@' + DOMAIN;
    await person(first === 'short' ? short : long);
    r = await as(first === 'short' ? short : long);
    check(r.name === (first === 'short' ? short : long), label + 'a. the ' +
          'first of the two, alone, has a ticket', says(r));
    await person(first === 'short' ? long : short, { beside: true });
    r = await as(long);
    check(notUnique(r), label + 'b. AS: the name with "@" is refused ' +
          'KDC_ERR_PRINCIPAL_NOT_UNIQUE', says(r));
    r = await as(long, true);
    check(notUnique(r), label + 'c. and as an enterprise name', says(r));
    r = await self(long);
    check(notUnique(r), label + 'd. and in S4U2Self', says(r));
    r = await self(long, true);
    check(r.code === 8, label + 'e. and there as an enterprise name', says(r));
    r = await mint(long);
    check(!r.ok && r.errorCode === 'STS-KRB-0282', label + 'f. and minted ' +
          'for nobody (STS-KRB-0282)', r.errorCode + ' ' + r.reason);
    const cert = await c.enrol(long);
    r = await c.asReq(long, cert, { bare: true });
    check(notUnique(r), label + 'g. and to PKINIT', r.code + ' ' + r.eText);
    r = await as(short);
    check(r.name === short, label + 'h. the person without "@" keeps their ' +
          'tickets', says(r));
    log.debug("Leaving pair().");
    return long;
  };
  await pair('B1', 'kim-' + RUN, 'short');
  const leeLong = await pair('B2', 'lee-' + RUN, 'long');
  const renamed = await ldap.performOperation('modifyDN', {
    dn: storedOf('lee-' + RUN).dn, newRdn: 'uid=lena-' + RUN,
    boundDn: OPERATOR, channel: 'ldaps', newSuperior: '',
    deleteOldRdn: true });
  check(!!storedOf('lena-' + RUN) && !storedOf('lee-' + RUN),
        'precondition: the person without "@" is renamed',
        JSON.stringify(renamed));
  r = await as(leeLong);
  check(r.name === leeLong, 'B3. a rename that ends the conflict: the next ' +
        'request has its ticket', says(r));
  const renameBack = function () {
    log.debug("Entering renameBack().");
    log.debug("Leaving renameBack().");
    return ldap.performOperation('modifyDN', {
      dn: storedOf('lena-' + RUN).dn, newRdn: 'uid=lee-' + RUN,
      boundDn: OPERATOR, channel: 'ldaps', newSuperior: '',
      deleteOldRdn: true });
  };
  await renameBack();
  check(!storedOf('lee-' + RUN) && !!storedOf('lena-' + RUN), 'B4. a rename ' +
        'to a name written like another person\'s is refused');
  await withoutKdc(renameBack);
  r = await as(leeLong);
  check(!!storedOf('lee-' + RUN) && notUnique(r), 'B5. and one made while ' +
        'the realm had no KDC is decided at the request', says(r));

  // --- C. userPrincipalName and mail -------------------------------------
  const UPN_A = 'upna-' + RUN + '@' + PEOPLE;
  await person(UPN_A);
  await person('other-a-' + RUN, { upn: UPN_A.toUpperCase() });
  const UPN_B = 'upnb-' + RUN + '@' + PEOPLE;
  await person('other-b-' + RUN, { upn: UPN_B });
  r = await as(UPN_B, true);
  check(r.name === 'other-b-' + RUN, 'C1. a UPN nobody has as a user name ' +
        'names its holder, as before', says(r));
  await person(UPN_B);
  for (const [label, name] of [['C2', UPN_A], ['C3', UPN_B]]) {
    r = await as(name, true);
    check(notUnique(r), label + 'a. a user name that is another person\'s ' +
          'userPrincipalName is refused as an enterprise name', says(r));
    r = await self(name, true);
    check(r.code === 8, label + 'b. and in S4U2Self', says(r));
    r = await as(name);
    check(r.name === name, label + 'c. an ordinary name is the user name: ' +
          'its person has a ticket', says(r));
  }
  const OWN = 'own-' + RUN + '@' + PEOPLE;
  await person(OWN, { upn: OWN, mail: OWN });
  r = await as(OWN, true);
  check(r.name === OWN, 'C4. a person\'s own userPrincipalName and mail are ' +
        'no conflict', says(r));
  const BOX = 'boxed-' + RUN + '@' + PEOPLE;
  await person('mailer-' + RUN, { mail: BOX });
  r = await as(BOX, true);
  check(r.name === 'mailer-' + RUN, 'C5. a mail nobody has as a user name ' +
        'names its holder, as before', says(r));
  await person(BOX);
  r = await as(BOX, true);
  check(r.name === BOX, 'C6. once somebody has it as a user name, that ' +
        'person is named by it, and nobody is refused', says(r));
  r = await as(BOX);
  check(r.name === BOX, 'C7. and by the ordinary name', says(r));

  // --- D. a trusted realm's name ------------------------------------------
  const LOWER = 'bob-' + RUN + '@' + PARTNER.toLowerCase();
  const UPPER = 'eve-' + RUN + '@' + PARTNER;
  const UNDER = 'sue-' + RUN + '@mail.' + PARTNER.toLowerCase();
  const ENDS = 'ann-' + RUN + '@x' + PARTNER.toLowerCase();
  for (const one of [LOWER, UPPER, UNDER, ENDS]) {
    await person(one);
  }
  r = await as(LOWER);
  check(r.name === LOWER, 'D1. with no such trust the name has a ticket',
        says(r));
  const added = trusts.add({ partnerRealm: PARTNER,
    attributes: ['quarantined'],
    outgoing: { generate: true } });
  check(added.ok, 'precondition: the trust', JSON.stringify(added.errors));
  try {
    for (const [label, name] of [['D2', LOWER], ['D3', UPPER]]) {
      r = await as(name);
      check(notUnique(r), label + 'a. under a trusted realm\'s name (' +
            (name === LOWER ? 'in another case' : 'as configured') +
            '): refused', says(r));
      r = await as(name, true);
      check(notUnique(r), label + 'b. as an enterprise name', says(r));
      r = await self(name);
      check(notUnique(r), label + 'c. in S4U2Self', says(r));
      r = await mint(name);
      check(r.errorCode === 'STS-KRB-0282', label + 'd. minted for nobody',
            r.errorCode);
    }
    r = await as('nobody-' + RUN + '@' + PARTNER);
    check(notUnique(r), 'D4. and the same answer for a name nobody has',
          says(r));
    for (const [label, name] of [['D5', UNDER], ['D6', ENDS]]) {
      r = await as(name);
      check(r.name === name, label + '. an address whose domain only ends in ' +
            'the realm\'s name has its ticket', says(r));
    }
  } finally {
    trusts.remove(PARTNER);
  }
  r = await as(LOWER);
  check(r.name === LOWER, 'D7. the trust removed: the next request has its ' +
        'ticket', says(r));

  // --- E. what is asked about a person ------------------------------------
  const GONE = 'gone-' + RUN + '@' + PEOPLE;
  await person(GONE);
  check((await as(GONE)).name === GONE, 'E1. before: a ticket');
  accountState.setDisabled(GONE, true, { actor: 'test', via: 'test' });
  r = await as(GONE);
  check(r.code === 18, 'E2. a disabled account is KDC_ERR_CLIENT_REVOKED',
        says(r));
  r = await as(GONE, true);
  check(r.code === 18, 'E3. by the enterprise name too', says(r));
  r = await self(GONE);
  check(r.code === 18, 'E4. and in S4U2Self', says(r));
  r = await mint(GONE);
  check(r.errorCode === 'STS-KRB-0246', 'E5. and minted for nobody',
        r.errorCode);
  const SPACED = 'sp ' + RUN;
  await person(SPACED);
  accountState.setDisabled(SPACED, true, { actor: 'test', via: 'test' });
  r = await as(SPACED);
  check(r.code === 18, 'E6. a disabled person whose name cannot be a ' +
        'Kerberos name is refused as disabled', says(r));
  const TWOFA = 'mfa-' + RUN + '@' + PEOPLE;
  await person(TWOFA);
  credentials.setMfaRequired(TWOFA, true);
  check(principals.personSecondFactor([TWOFA], REALM).needed === true,
        'E7. a second factor they owe is seen',
        JSON.stringify(principals.personSecondFactor([TWOFA], REALM)));
  if (product) {
    r = await as(TWOFA);
    check(r.code === 12, 'E8. and the password alone is KDC_ERR_POLICY',
          says(r));
  }
  const directory = personKeys.currentDirectory();
  personKeys.setDirectory(Object.assign({}, directory, {
    readPerson: function () {
      throw new Error('the directory is away');
    }
  }));
  try {
    r = await as('kim-' + RUN + '@' + DOMAIN);
    check(r.code === 6 && /could not be asked/.test(r.eText), 'E9. a ' +
          'directory that cannot be read: refused as that, not as nobody ' +
          'and not as unique', says(r));
  } finally {
    personKeys.setDirectory(directory);
  }
  personKeys.setDirectory(Object.assign({}, directory, {
    peopleNamed: function () {
      return null;
    }
  }));
  try {
    r = await as(PAT, true);
    check(r.code === 6 && /could not be asked/.test(r.eText), 'E10. a UPN ' +
          'that cannot be asked about yet: the enterprise name is refused',
          says(r));
    r = await as(PAT);
    check(r.name === PAT, 'E11. and the ordinary name is not', says(r));
  } finally {
    personKeys.setDirectory(directory);
  }

  // --- F. what a refusal says ---------------------------------------------
  r = await as(UPN_A, true);
  check(r.eText.indexOf('other-a') < 0 && !/STS-/.test(r.eText),
        'F1. the client is not told who else has the name, nor a code',
        r.eText);
  if (product) {
    const upper = await as(PAT.toUpperCase());
    const nobody = await as(PAT.toUpperCase().replace('PAT', 'NOT'));
    check(upper.code === 6 && upper.eText === nobody.eText &&
          /spelled exactly so/.test(upper.eText),
          'F2. a user name in another case, and a name nobody has: one true ' +
          'sentence for both', upper.eText + ' | ' + nobody.eText);
    const held = 'held ' + RUN;
    await person(held);
    const some = await as(held);
    const none = await as('none ' + RUN);
    check(some.code === 6 && some.eText === none.eText &&
          /cannot be the Kerberos name/.test(some.eText), 'F3. a name with a ' +
          'space: told so, the same whether or not somebody has it',
          some.eText + ' | ' + none.eText);
  }
  check(require('../common/log_interval').due('STS-KRB-0282') === null,
        'F4. the refusals above had their log line within the minute, so ' +
        'another is counted and not logged');

  // --- H. the first holder of a name keeps it ------------------------------
  const errorCodes = require('../common/error_codes');
  const refusedAlike = function (got) {
    log.debug("Entering refusedAlike().");
    log.debug("Leaving refusedAlike().");
    return !got.ok && errorCodes.codeOf(got) === 'STS-LDAP-0310' &&
      !/STS-/.test((got.errors || []).join(' '));
  };
  const FIRST = 'fay-' + RUN;
  await person(FIRST);
  for (const suffix of [DOMAIN, REALM]) {
    r = create(FIRST + '@' + suffix);
    check(refusedAlike(r) && !storedOf(FIRST + '@' + suffix), 'H1. "x@' +
          suffix + '" beside a person "x" is refused', JSON.stringify(r));
  }
  const AFTER = 'gus-' + RUN;
  await person(AFTER + '@' + DOMAIN);
  r = create(AFTER);
  check(refusedAlike(r) && !storedOf(AFTER), 'H2. and "x" beside a person ' +
        '"x@' + DOMAIN + '"', JSON.stringify(r));
  r = create(AFTER.toUpperCase());
  check(refusedAlike(r), 'H3. in any letter case', JSON.stringify(r));
  r = await as(AFTER + '@' + DOMAIN);
  check(r.name === AFTER + '@' + DOMAIN, 'H4. the first holder keeps their ' +
        'tickets', says(r));
  r = create(FIRST + '@' + PEOPLE);
  check(r.ok, 'H5. an address of another domain is nobody\'s principal but ' +
        'its own', JSON.stringify(r));
  const added2 = await ldap.performOperation('add', {
    dn: 'uid=' + AFTER + ',' + ldap.usersDn(), boundDn: OPERATOR,
    channel: 'ldaps', attributes: [
      { type: 'objectClass', values: ['top', 'person', 'inetOrgPerson'] },
      { type: 'uid', values: [AFTER] }, { type: 'cn', values: ['Gus'] },
      { type: 'sn', values: ['Gus'] }, { type: 'givenName', values: ['Gus'] },
      { type: 'mail', values: ['gus@mail-' + RUN + '.test'] }] });
  check(!storedOf(AFTER) && added2.errorName === 'EntryAlreadyExistsError',
        'H6. an LDAP add is refused as entryAlreadyExists',
        JSON.stringify(added2));
  const twice = await Promise.all(['@' + DOMAIN, ''].map(function (suffix) {
    return Promise.resolve('ivy-' + RUN + suffix).then(function (name) {
      return create(name);
    });
  }));
  check(twice.filter(function (one) {
    return one.ok;
  }).length === 1, 'H7. two creations at once: one of the two is made',
        JSON.stringify(twice));
  const newcomer = function (name) {
    log.debug("Entering newcomer(). " + name);
    const detail = { key: name, protocol: 'SAML 2.0',
                     federation: { id: 'partner-' + RUN, create: true,
                       attributes: { givenName: 'New', sn: 'Comer',
                         cn: 'New Comer', mail: 'new-' + made + '@mail-' +
                           RUN + '.test' } } };
    made += 1;
    const entry = ldap.autoCreateUser(detail);
    log.debug("Leaving newcomer().");
    return { made: !!entry, code: detail.federation.refusedWith };
  };
  const federated = [newcomer(AFTER), newcomer('jo-' + RUN)];
  check(!federated[0].made && federated[0].code === 'STS-LDAP-0310' &&
        federated[1].made, 'H10. nor is a federated newcomer created with ' +
        'such a name', JSON.stringify(federated));
  await withoutKdc(function () {
    r = create(AFTER);
  });
  check(r.ok && !!storedOf(AFTER), 'H8. in a realm without a KDC neither is ' +
        'a principal, and nothing is refused', JSON.stringify(r));
  const LONGER = AFTER + '@' + DOMAIN;
  const edited = await ldap.performOperation('modify', {
    dn: storedOf(LONGER).dn, boundDn: OPERATOR, channel: 'ldaps',
    changes: [{ operation: 'replace', modification: {
      type: 'displayName', values: ['Edited'] } }] });
  check(String(storedOf(LONGER).attributes.displayname) === 'Edited', 'H9. ' +
        'and the two of them can still be changed', JSON.stringify(edited));

  // --- I. the keys are the user name's --------------------------------------
  if (product) {
    const SAM = 'sam-' + RUN;
    const ALIAS = 'sam-' + RUN + '@alias-' + RUN + '.test';
    await person(SAM);
    const alias = await ldap.writePseudonyms(SAM, { op: 'add', value: ALIAS,
                                                    source: 'admin' });
    check(alias.ok && storedOf(ALIAS) === storedOf(SAM),
          'precondition: a live pseudonym', JSON.stringify(alias));
    for (const [label, typed] of [['I1', ALIAS], ['I2', SAM.toUpperCase()],
                                  ['I3', SAM]]) {
      const said = credentials.verify(typed, PW);
      await personKeys.idle();
      r = await as(SAM);
      check(said.ok && r.name === SAM, label + 'a. after a sign-in as "' +
            typed + '" the user name has its ticket', says(r));
      r = await as(ALIAS);
      check(r.code === 6, label + 'b. the pseudonym is no principal', says(r));
      r = await as(SAM.toUpperCase());
      check(r.code === 6, label + 'c. nor is another letter case', says(r));
    }
    const cert = await c.enrol(SAM);
    for (const typed of [ALIAS, SAM.toUpperCase()]) {
      r = await mint(typed);
      check(!r.ok, 'I4. nothing is minted for "' + typed + '"', r.reason);
      r = await c.asReq(typed, cert, { bare: true });
      check(r.code === 6, 'I5. nor does PKINIT answer it', r.code + ' ' +
            r.eText);
    }
    // Somebody with no keys yet, and with keys from an older password.
    const UNA = 'una-' + RUN;
    create(UNA);
    r = await mint(UNA.toUpperCase());
    check(!r.ok, 'I6. a person with no keys is not named in another case',
          r.reason);
    r = await personKeys.personKeytab(SAM.toUpperCase(), PW,
                                      { actor: 'test', via: 'api' });
    check(r.ok && r.principal === SAM + '@' + REALM, 'I7. a keytab asked for ' +
          'in another case is the user name\'s',
          JSON.stringify([r.principal, r.errors]));
  }

  // --- G. across realms ----------------------------------------------------
  const FAR = 'FAR-' + RUN.toUpperCase() + '.TEST';
  const farId = 'far-' + RUN;
  const farMade = c.realms.create({ id: farId, name: farId,
    description: 'Created by ' + __filename,
    overrides: { 'krb5.realm': FAR, 'krb5.enabled': 'true',
                 'krb5.domainSid': 'S-1-5-21-3349-3350-3351' } });
  const paired = trusts.pair(farId, { attributes: ['quarantined'] });
  check(farMade.ok && paired.ok, 'precondition: another realm of this ' +
        'service, and a trust each way',
        JSON.stringify([farMade.errors, paired.errors]));
  const inFar = function (fn) {
    log.debug("Entering inFar().");
    log.debug("Leaving inFar().");
    return c.realms.run(c.realms.get(farId), fn);
  };
  const across = async function (name, enterprise) {
    log.debug("Entering across(). " + name);
    const ask = function (tgt, realm) {
      log.debug("Entering ask(). " + realm);
      log.debug("Leaving ask().");
      return wire.tgsExchange(T, tgt, front.client, realm, {
        padata: async function () {
          return [await wire.paForUser(tgt, name, FAR,
                                       enterprise ? ENTERPRISE : undefined)];
        } });
    };
    const referral = await ask(front, REALM);
    const got = referral.ok ? await ask(referral, FAR) : referral;
    log.debug("Leaving across().");
    return got.ok ? { to: got.sname.name.join('/') }
      : { code: got.error && got.error.code,
          eText: got.error && got.error.eText };
  };
  const NEAR = 'zoe-' + RUN;
  const LONG = NEAR + '@' + FAR.toLowerCase();
  await inFar(function () {
    return person(LONG);
  });
  r = await across(LONG);
  check(r.to === 'krbtgt/' + REALM, 'G1. the user\'s realm answers for a ' +
        'user name that is an address', says(r));
  await person(NEAR);
  r = await across(LONG);
  check(r.to === 'krbtgt/' + REALM, 'G2. a person of the asking realm is ' +
        'no conflict', says(r));
  // The one name asked no question (`principalNamesake()`): the bootstrap
  // administrator's.
  await inFar(function () {
    return person(NEAR, { options: {
      requiredExempt: 'bootstrap administrator' } });
  });
  r = await across(LONG);
  check(notUnique(r), 'G3. one of the user\'s realm is: refused there',
        says(r));
  r = await across(LONG, true);
  check(r.code === 8, 'G4. and as an enterprise name', says(r));
  r = await across(NEAR);
  check(r.to === 'krbtgt/' + REALM, 'G5. the person without "@" is ' +
        'answered for', says(r));
  log.debug("Leaving childBody().");
  return rows;
}

function inAChild(t, mode) {
  log.debug("Entering inAChild(). " + mode);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'krb5-address-'));
  // A key-encryption key made at run time and removed with the directory.
  const kekFile = path.join(dir, 'kek');
  fs.writeFileSync(kekFile, nodeCrypto.randomBytes(32).toString('base64'),
                   { encoding: 'utf8', mode: 0o600 });
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(KRB5_|STS_|LDAP_|LDAPS_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  Object.assign(clean, { LOG_LEVEL: 'fatal', STS_HTTPS: 'false' },
    mode === 'product' ? {
      STS_MODE: 'product', STS_AUTHN_ALLOW_OPTIONAL_SECOND_FACTOR: 'true',
      STS_AUTHN_ALLOW_OPTIONAL_ATTESTED_HARDWARE: 'true',
      STS_ADMIN_LOG_BOOTSTRAP_PASSWORD: 'true',
      STS_OAUTH2_ALLOW_CONFIDENTIAL_WITHOUT_PKCE: 'true',
      STS_CRYPTO_ALLOW_LEGACY_HASHES: 'true',
      STS_SECURITY_ALLOW_UNSCOPED_PEOPLE: 'true',
      STS_ADMIN_ALLOW_DEFAULT_USERNAME: 'true',
      KRB5_ALLOW_SHA1_ENCTYPES: 'true',
      STS_KEYS_SOURCE: 'persisted', STS_KEYS_KEK_PROVIDER: 'file',
      STS_SECRETS_ALLOW_LOCAL_SECRETS: 'true',
      STS_KEYS_KEK_FILE: kekFile } : {});
  clean[CHILD_FLAG] = '1';
  const run = childProcess.spawnSync(process.execPath, [__filename], {
    cwd: ROOT, env: clean, encoding: 'utf8', timeout: 300000,
    maxBuffer: 64 * 1024 * 1024 });
  try {
    fs.rmSync(dir, { recursive: true, force: true });
  } catch (e) {
    // Best effort: a temporary directory left behind is litter.
    log.debug("Caught in inAChild(): " + ((e && e.message) || e));
  }
  const line = String(run.stdout || '').split('\n').filter(function (one) {
    return one.indexOf(MARK) === 0;
  })[0];
  t.check(!!line, 'the ' + mode + ' child ran to the end', 'exit ' +
          run.status + ' ' + String(run.stderr || '').slice(-3000));
  (line ? JSON.parse(line.slice(MARK.length)) : []).forEach(function (row) {
    t.check(row.ok, row.what, row.detail);
  });
  log.debug("Leaving inAChild().");
}

if (process.env[CHILD_FLAG] === '1' && require.main === module) {
  delete process.env.CONFIG_FILE;
  childBody().then(function (rows) {
    process.stdout.write('\n' + MARK + JSON.stringify(rows) + '\n', () => {
      process.exit(0);
    });
  }, function (e) {
    process.stderr.write('child failed: ' + String((e && e.stack) || e) + '\n',
      () => {
        process.exit(1);
      });
  });
}

module.exports = {
  name: 'kerberos_address_names',
  describe: 'a user name that holds an "@" in Kerberos, in both modes: keys ' +
            'and tickets at every door, and a name that is two people\'s ' +
            'refused at each request (#3349)',
  run: function (t) {
    log.debug("Entering run().");
    inAChild(t, 'development');
    inAChild(t, 'product');
    log.debug("Leaving run().");
  }
};
