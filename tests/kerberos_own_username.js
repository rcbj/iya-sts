// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
// File: kerberos_own_username.js
// ===========================================================================
// Kerberos keys are kept only under a person's own username, as the directory
// spells it (#3419). In product mode, through `kdc.handleMessage()` with the
// suite's own client:
//
//   A. After every sign-in the username has its ticket, and every other
//      spelling has none: by password, minted, and by PKINIT.
//   B. The same for a person with no keys, and with keys from an older
//      password.
//   C. A keytab is for the person's own username.
//   D. Keys kept under another spelling before: the next sign-in keeps them
//      under the username, and none under the other.
//   E. Several sign-ins at once leave one set of keys, under the username.
//   F. An NT-ENTERPRISE name (where this line has them) and S4U2Self: the
//      username is answered, and every other spelling as somebody unknown.
//   G. A disabled person: no ticket and no keytab under any spelling.
//   H. Tickets are only under a person's own username too: the TGS, a
//      renewal, S4U2Proxy's evidence, user-to-user and the acceptor.
//   J. A ticket is of the person whose username it carries, with a PAC and
//      without one, here and in another realm of this service.
//   K. Two copies of a principal's record, merged.
//
// And in development mode: which account a disabled person's is, and whose
// PAC claims a ticket has.
//
// IN A CHILD PROCESS, because the principal database is built in the mode
// the process starts in.
// ===========================================================================

const childProcess = require('child_process');
const fs = require('fs');
const nodeCrypto = require('crypto');
const os = require('os');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const CHILD_FLAG = 'KERBEROS_OWN_USERNAME_CHILD';
const MARK = 'KERBEROS_OWN_USERNAME_ROWS ';
const log = require('bunyan').createLogger({
  name: 'kerberos_own_username', level: process.env.LOG_LEVEL || 'info' });

const RUN = nodeCrypto.randomBytes(3).toString('hex');

// Development: disabling an account disables the one with its username.
async function developmentBody(check) {
  log.debug("Entering developmentBody().");
  require('../common/protocol_stack');
  const wire = require('./protocol/krb5_wire');
  const kdc = require('../kerberos/krb5_kdc');
  const ldap = require('../ldap/ldap_server');
  const REALM = require('../kerberos/krb5_principals').REALM;
  const T = {
    label: 'in-process',
    send: function (bytes) {
      log.debug("Entering send().");
      log.debug("Leaving send().");
      return kdc.handleMessage(bytes);
    }
  };
  const name = 'dev-' + RUN;
  ldap.createUser(name, { invent: false, attributes: {} });
  const added = await ldap.writePseudonyms(name, { op: 'add',
    value: 'second-' + name, source: 'admin' });
  require('../common/account_state').setDisabled(name, true,
    { actor: 'test', via: 'test' });
  const codeOf = async function (who) {
    log.debug("Entering codeOf(). " + who);
    const got = await wire.asExchange(T, REALM, who, { password: 'any' });
    log.debug("Leaving codeOf().");
    return got.first && got.first.error ? got.first.error.code : 'none';
  };
  const own = await codeOf(name);
  const other = await codeOf('second-' + name);
  const nobody = await codeOf('second-nobody-' + RUN);
  check(added.ok && own === 18, 'I1. development: a disabled person\'s ' +
        'username is refused as revoked', own);
  check(other === nobody && other !== 18, 'I2. development: every other ' +
        'spelling is answered as any other name', other + ' ' + nobody);

  const stats = require('../common/admin_stats');
  const kpac = require('../kerberos/krb5_pac');
  require('../common/config').setOverride('krb5.pacClaims', true);
  stats.setClaimSet('kerberos-pac', [
    { name: 'mailclaim', attribute: 'mail', type: 'string' }]);
  const has = 'has-' + RUN;
  ldap.createUser(has, { invent: false, attributes: {
    mail: has + '@mail-' + RUN + '.test' } });
  await ldap.writePseudonyms(has, { op: 'add', value: 'second-' + has,
                                    source: 'admin' });
  const claimsOf = async function (who) {
    log.debug("Entering claimsOf(). " + who);
    const got = await wire.asExchange(T, REALM, who, { password:
      String(require('../common/config').value('krb5.userPassword')) });
    const principals = require('../kerberos/krb5_principals');
    const sealed = got.tgt ? got.tgt.ticket.encPart : null;
    const part = sealed && wire.msgs.readEncTicketPart(
      await require('../kerberos/krb5_crypto').etypeById(sealed.etype).decrypt(
        await principals.longTermKey(principals.find(['krbtgt', REALM], REALM),
                                     sealed.etype), 2, sealed.cipher));
    const pacs = part ? kpac.findPacs(part.authorizationData || []) : [];
    const claims = pacs.length ? kpac.bufferOfType(
      kpac.parsePac(pacs[0].bytes), kpac.TYPE.CLIENT_CLAIMS) : null;
    log.debug("Leaving claimsOf().");
    return pacs.length ? JSON.stringify(claims && claims.parsed.claims) || ''
      : 'no PAC: ' + JSON.stringify(got.second || got.first);
  };
  let claims = await claimsOf(has);
  check(claims.indexOf(has + '@mail-') !== -1, 'I3. a ticket under the ' +
        'username has the person\'s PAC claims', claims);
  claims = await claimsOf('second-' + has);
  check(claims.indexOf('no PAC') === -1 && claims.indexOf('@mail-') === -1,
        'I4. and one under any other spelling has nobody\'s', claims);
  log.debug("Leaving developmentBody().");
}

async function childBody() {
  log.debug("Entering childBody().");
  const rows = [];
  const check = function (ok, what, detail) {
    log.debug("Entering check().");
    rows.push({ ok: !!ok, what: what,
                detail: String(detail === undefined ? '' : detail) });
    log.debug("Leaving check().");
  };
  const keystore = require('../common/keystore');
  keystore.reset();
  keystore.setStore({
    loadKeys: function () { return Promise.resolve([]); },
    saveKeys: function () { return Promise.resolve(); },
    deleteKeys: function () { return Promise.resolve(); }
  });
  await keystore.start();
  if (!require('../common/mode').isProduct()) {
    await developmentBody(check);
    log.debug("Leaving childBody(). Development.");
    return rows;
  }
  const c = require('./kerberos_pkinit').makeClient();
  const wire = require('./protocol/krb5_wire');
  const credentials = require('../common/credentials');
  const personKeys = require('../kerberos/krb5_person_keys');
  const ldap = c.ldap;
  const kdc = c.kdc;
  const REALM = c.principals.REALM;
  const PW = 'Correct-Horse-Battery-9!';
  const PW2 = 'Correct-Horse-Battery-8!';
  const T = {
    label: 'in-process',
    send: function (bytes) {
      log.debug("Entering send().");
      log.debug("Leaving send().");
      return kdc.handleMessage(bytes);
    }
  };
  check(require('../common/mode').isProduct(), '0. the child runs in ' +
        'product mode');
  if (!c.pki.hasRoot()) {
    await c.pki.start({});
  }
  await c.pki.ensureScope(c.realms.currentId());

  // --- the instruments --------------------------------------------------
  // A person with a second name, and the spellings that are not theirs.
  const person = async function (tag, keyless) {
    log.debug("Entering person(). " + tag);
    const name = tag + '-' + RUN;
    const second = 'second-' + name;
    const address = 'third-' + name + '@elsewhere-' + RUN + '.test';
    const made = ldap.createUser(name, { invent: false, attributes: {
      givenName: 'Own', sn: 'Name', mail: name + '@mail-' + RUN + '.test' } });
    if (!keyless) {
      credentials.setPassword(name, PW);
      await personKeys.idle();
    }
    const added = await ldap.writePseudonyms(name, { op: 'add', value: second,
                                                     source: 'admin' });
    const third = await ldap.writePseudonyms(name, { op: 'add',
      value: address, source: 'admin' });
    check(made.ok && added.ok && third.ok, 'precondition: ' + tag,
          JSON.stringify([made.errors, added.errors, third.errors]));
    log.debug("Leaving person().");
    return { name: name, others: [second, name.toUpperCase()],
             second: second, address: address };
  };
  const as = async function (name, password) {
    log.debug("Entering as(). " + name);
    const got = await wire.asExchange(T, REALM, name,
                                      { password: password || PW });
    const error = (got.second && got.second.error) ||
      (got.first && got.first.error) || {};
    log.debug("Leaving as().");
    return got.tgt ? { name: got.tgt.client.name.join('/') }
      : { code: error.code, eText: error.eText };
  };
  const mint = async function (name) {
    log.debug("Entering mint(). " + name);
    const got = await kdc.mintTicket({
      client: { name: [name], realm: REALM },
      service: { name: ['krbtgt', REALM] } });
    log.debug("Leaving mint().");
    return got;
  };
  const signIn = async function (name, password) {
    log.debug("Entering signIn(). " + name);
    const said = credentials.verify(name, password || PW);
    await personKeys.idle();
    log.debug("Leaving signIn().");
    return said.ok;
  };
  const only = async function (label, who, password) {
    log.debug("Entering only(). " + label);
    let r = await as(who.name, password);
    check(r.name === who.name, label + ' the username has its ticket',
          JSON.stringify(r));
    for (const other of who.others) {
      r = await as(other, password);
      check(r.code === 6, label + ' every other spelling has no ticket',
            JSON.stringify(r));
      r = await mint(other);
      check(!r.ok, label + ' every other spelling has no minted ticket',
            r.reason);
    }
    log.debug("Leaving only().");
  };

  // --- A. after every sign-in ----------------------------------------------
  const SAM = await person('sam');
  await only('A0.', SAM);
  for (const [i, one] of SAM.others.concat(SAM.name).entries()) {
    check(await signIn(one), 'A' + (i + 1) + '. a sign-in');
    await only('A' + (i + 1) + '.', SAM);
  }
  const cert = await c.enrol(SAM.name);
  const byCertificate = async function (name) {
    log.debug("Entering byCertificate(). " + name);
    const bare = await c.asReq(name, cert, { bare: true });
    log.debug("Leaving byCertificate().");
    return bare.token ? c.asReq(name, cert, { token: bare.token }) : bare;
  };
  let r = await byCertificate(SAM.name);
  check(r.ok, 'A4. PKINIT for the username', cert.why + ' ' + r.code + ' ' +
        r.eText);
  for (const other of SAM.others) {
    r = await byCertificate(other);
    check(!r.ok && r.code === 6, 'A4. every other spelling has none by PKINIT',
          r.code + ' ' + r.eText);
  }

  // --- B. no keys, and older keys -------------------------------------------
  const UNA = await person('una', true);
  const directory = personKeys.currentDirectory();
  const OLD = await person('old');
  // Keys from an older password: the entry's hash is another one.
  const withOlderKeys = async function (fn) {
    log.debug("Entering withOlderKeys().");
    personKeys.setDirectory(Object.assign({}, directory, {
      readPerson: function (name) {
        const found = directory.readPerson(name);
        return found && Object.assign({}, found, {
          passwordHash: found.passwordHash + 'x' });
      }
    }));
    try {
      await fn();
    } finally {
      personKeys.setDirectory(directory);
    }
    log.debug("Leaving withOlderKeys().");
  };
  const noneOf = async function (label, who) {
    log.debug("Entering noneOf(). " + label);
    for (const other of who.others) {
      r = await mint(other);
      check(!r.ok, label + ' every other spelling has no minted ticket',
            r.reason);
      r = await c.asReq(other, cert, { bare: true });
      check(r.code === 6, label + ' every other spelling has none by PKINIT',
            r.code + ' ' + r.eText);
    }
    log.debug("Leaving noneOf().");
  };
  r = await mint(UNA.name);
  check(r.ok, 'B1. a person with no keys, by their username', r.reason);
  await noneOf('B1.', UNA);
  await withOlderKeys(async function () {
    r = await mint(OLD.name);
    check(r.ok, 'B2. a person with older keys, by their username', r.reason);
    await noneOf('B2.', OLD);
  });

  // --- C. a keytab -----------------------------------------------------------
  for (const one of SAM.others.concat(SAM.name)) {
    r = await personKeys.personKeytab(one, PW, { actor: 'test', via: 'api' });
    check(r.ok && r.principal === SAM.name + '@' + REALM, 'C1. a keytab is ' +
          'for the person\'s own username',
          JSON.stringify([r.principal, r.errors]));
    check(personKeys.personKerberosState(one).principal === SAM.name + '@' +
          REALM, 'C2. and so is the principal shown',
          personKeys.personKerberosState(one).principal);
  }

  // --- D. keys kept under another spelling before ----------------------------
  for (const [label, at] of [['D1.', 0], ['D2.', 1]]) {
    for (const again of [0, 1, 2]) {
      const who = await person('dan' + at + again);
      const before = who.others[at];
      personKeys.setDirectory(Object.assign({}, directory, {
        readPerson: function (name) {
          const found = directory.readPerson(name);
          return found && Object.assign({}, found, { names: [before] });
        }
      }));
      try {
        await signIn(before);
        r = await as(before);
        check(r.name === before, label + ' precondition: keys under another ' +
              'spelling', JSON.stringify(r));
      } finally {
        personKeys.setDirectory(directory);
      }
      r = await as(who.name);
      check(!r.name, label + ' until the next sign-in the username has no ' +
            'ticket', JSON.stringify(r));
      check(await signIn(who.others.concat(who.name)[again]),
            label + ' the next sign-in');
      await only(label, who);
    }
  }
  const MOE = await person('moe');
  personKeys.setDirectory(Object.assign({}, directory, {
    readPerson: function (name) {
      const found = directory.readPerson(name);
      return found && Object.assign({}, found, { names: [MOE.others[1]] });
    }
  }));
  await signIn(MOE.others[1]);
  personKeys.setDirectory(directory);
  await withOlderKeys(async function () {
    check(personKeys.personKeys(MOE.others[1]).state === 'unknown',
          'D4. older keys under another case are nobody\'s',
          personKeys.personKeys(MOE.others[1]).state);
    r = await mint(MOE.others[1]);
    check(!r.ok, 'D4. and that spelling has no minted ticket', r.reason);
  });
  const NEW = await person('eve');
  credentials.setPassword(NEW.others[1], PW2);
  await personKeys.idle();
  await only('D3. a password set:', NEW, PW2);

  // --- E. several at once --------------------------------------------------
  const MANY = await person('max');
  const names = MANY.others.concat(MANY.name);
  names.concat(names, names).forEach(function (one) {
    credentials.verify(one, PW);
  });
  await personKeys.idle();
  await only('E1.', MANY);

  // --- F. enterprise names and S4U2Self --------------------------------------
  const DOMAIN = REALM.toLowerCase();
  const HOST = 'HTTP/own-' + RUN + '.' + DOMAIN;
  const service = await personKeys.createServicePrincipal(HOST,
    { actor: 'test', via: 'api' });
  const keys = {};
  wire.readKeytab(Buffer.from(String(service.keytab || ''), 'base64'))
    .forEach(function (one) {
      keys[one.etype || one.enctype] = one.key;
    });
  const front = (await wire.asExchange(T, REALM, HOST, { keys: keys })).tgt;
  check(!!front, 'precondition: a TGT for a service',
        JSON.stringify(service.errors));
  const enterprise = typeof c.principals.resolveEnterpriseName === 'function'
    ? 10 : undefined;
  // An error as the client reads it, without its times and with the name
  // asked for written the same in each.
  const errorOf = function (e, asked) {
    log.debug("Entering errorOf().");
    const raw = Object.assign({}, (e && e.raw) || {});
    Object.keys(raw).forEach(function (key) {
      if (/^(stime|susec|ctime|cusec|eData|bytes|raw)$/.test(key)) {
        delete raw[key];
      }
    });
    log.debug("Leaving errorOf().");
    return e ? JSON.stringify([e.code, e.eText, raw])
      .split(asked.split('@')[0]).join('NAME') : 'none';
  };
  const asEnterprise = async function (name) {
    log.debug("Entering asEnterprise(). " + name);
    const got = await wire.asExchange(T, REALM, name,
                                      { password: PW, nameType: enterprise });
    log.debug("Leaving asEnterprise().");
    return got.tgt ? got.tgt.client.name.join('/')
      : errorOf((got.second || got.first || {}).error, name);
  };
  const self = async function (name, type) {
    log.debug("Entering self(). " + name);
    const got = await wire.tgsExchange(T, front, front.client, REALM, {
      padata: async function () {
        return [await wire.paForUser(front, name, REALM, type)];
      } });
    log.debug("Leaving self().");
    return got.ok ? got.client.name.join('/') : errorOf(got.error, name);
  };
  const selfX509 = async function (name) {
    log.debug("Entering selfX509(). " + name);
    const got = await wire.tgsExchange(T, front, front.client, REALM, {
      subkeyEtype: front.etype,
      padata: async function (nonce, subkey) {
        return [await wire.paS4uX509User(front, { nonce: nonce, realm: REALM,
          name: name, nameType: enterprise }, false, subkey)];
      } });
    log.debug("Leaving selfX509().");
    return got.ok ? got.client.name.join('/') : errorOf(got.error, name);
  };
  const doors = [['F1. S4U2Self', self, [['', '']]]];
  if (enterprise) {
    const forms = [['', ''], ['@' + DOMAIN, '']];
    doors.push(['F2. an enterprise name, AS', asEnterprise, forms],
               ['F3. an enterprise name, S4U2Self', function (name) {
                 log.debug("Entering F3.");
                 log.debug("Leaving F3.");
                 return self(name, enterprise);
               }, forms],
               ['F4. an enterprise name, PA-S4U-X509-USER', selfX509, forms]);
  }
  for (const [label, ask, forms] of doors) {
    for (const [suffix] of forms) {
      r = await ask(SAM.name + suffix);
      check(r === SAM.name, label + ': the username is answered', r);
      const second = await ask(SAM.second + suffix);
      const nobody = await ask('second-nobody-' + RUN + suffix);
      check(second === nobody && /NAME|^\[6/.test(second), label + ': every ' +
            'other spelling is answered as somebody unknown',
            second + ' / ' + nobody);
    }
    r = await ask(SAM.address);
    const nobody = await ask('third-nobody-' + RUN + '@elsewhere-' + RUN +
                             '.test');
    check(r === nobody, label + ': and so is one with a suffix',
          r + ' / ' + nobody);
  }

  // --- G. a disabled person --------------------------------------------------
  const OFF = await person('off');
  const before = await as('second-nobody-' + RUN);
  require('../common/account_state').setDisabled(OFF.name, true,
    { actor: 'test', via: 'test' });
  r = await as(OFF.name);
  check(r.code === 18, 'G1. a disabled person\'s username is refused as ' +
        'revoked', JSON.stringify(r));
  r = await as(OFF.second);
  check(r.code === before.code && r.eText === before.eText, 'G2. every other ' +
        'spelling is answered as somebody unknown',
        JSON.stringify([r, before]));
  for (const one of OFF.others.concat(OFF.name)) {
    r = await mint(one);
    check(!r.ok, 'G3. no minted ticket for a disabled person', r.reason);
    r = await personKeys.personKeytab(one, PW, { actor: 'test', via: 'api' });
    check(!r.ok, 'G4. no keytab for a disabled person',
          JSON.stringify(r.errors));
  }

  // --- H. tickets ------------------------------------------------------------
  const acceptor = require('../kerberos/krb5_service');
  const msgs = wire.msgs;
  const STS = { type: 3, name: c.principals.servicePrincipal() };
  await personKeys.createServicePrincipal(STS.name.join('/'),
                                          { actor: 'test', via: 'api' });
  const tgsError = function (got) {
    log.debug("Entering tgsError().");
    log.debug("Leaving tgsError().");
    return got.ok ? 0 : (got.error && got.error.code) || String(got.error);
  };
  // What each door answers for a TGT and a service ticket: 0 is served.
  const doorsOf = async function (tgt, service, evidence) {
    log.debug("Entering doorsOf().");
    const out = {};
    out.tgs = tgsError(await wire.tgsExchange(T, tgt, STS, REALM));
    out.renewal = tgsError(await wire.tgsExchange(T, tgt,
      { type: 2, name: ['krbtgt', REALM] }, REALM, { renew: true }));
    const taken = service.ok ? await acceptor.acceptRaw(
      (await wire.apRequest(service)).token, { record: false }) : {};
    out.acceptor = taken.ok ? 0 : taken.errorCode || 'refused';
    // Refused for its delegation where the name is accepted: which of the
    // two is what is asked here.
    const proxied = await wire.tgsExchange(T, front, STS, REALM, {
      kdcOptions: [msgs.KDC_OPTION.CNAME_IN_ADDL_TKT],
      additionalTickets: [evidence.ticket] });
    out.evidence = tgsError(proxied);
    const between = await wire.tgsExchange(T, front, tgt.client, REALM, {
      kdcOptions: [msgs.KDC_OPTION.ENC_TKT_IN_SKEY],
      additionalTickets: [tgt.ticket] });
    out.userToUser = tgsError(between);
    log.debug("Leaving doorsOf().");
    return out;
  };
  const ticketsOf = async function (name) {
    log.debug("Entering ticketsOf(). " + name);
    const tgt = (await wire.asExchange(T, REALM, name, { password: PW })).tgt;
    const out = { tgt: tgt,
      service: await wire.tgsExchange(T, tgt, STS, REALM),
      evidence: await wire.tgsExchange(T, tgt, front.client, REALM) };
    check(tgt && out.service.ok && out.evidence.ok, 'precondition: tickets ' +
          'under ' + name, String(out.service.error) + ' ' +
          String(out.evidence.error));
    log.debug("Leaving ticketsOf().");
    return out;
  };
  const listed = function (name) {
    log.debug("Entering listed().");
    log.debug("Leaving listed().");
    return c.principals.describeAll().some(function (row) {
      return row.principal === name + '@' + REALM;
    });
  };
  for (const at of [0, 1]) {
    const who = await person('tom' + at);
    const other = who.others[at];
    const own = await ticketsOf(who.name);
    const rid = c.principals.find([who.name], REALM).pac.rid;
    personKeys.setDirectory(Object.assign({}, directory, {
      readPerson: function (name) {
        const found = directory.readPerson(name);
        return found && Object.assign({}, found, { names: [other] });
      }
    }));
    let old;
    try {
      await signIn(other);
      old = await ticketsOf(other);
    } finally {
      personKeys.setDirectory(directory);
    }
    const label = 'H' + (at + 1) + '.';
    if (at === 0) {
      r = await doorsOf(old.tgt, old.service, old.evidence);
      check(r.tgs === 6 && r.renewal === 6 && r.evidence === 6 &&
            r.userToUser === 6 && r.acceptor === 'STS-KRB-0103',
            label + ' before the next sign-in: no door takes a ticket under ' +
            'another spelling', JSON.stringify(r));
    }
    check(await signIn(who.name), label + ' the next sign-in');
    r = await doorsOf(old.tgt, old.service, old.evidence);
    check(r.tgs === 6 && r.renewal === 6 && r.evidence === 6 &&
          r.userToUser === 6 && r.acceptor === 'STS-KRB-0103',
          label + ' no door takes a ticket under another spelling',
          JSON.stringify(r));
    check(!listed(other) && listed(who.name), label + ' the principals ' +
          'listed are usernames');
    r = await doorsOf(own.tgt, own.service, own.evidence);
    check(r.tgs === 0 && r.renewal === 0 && r.acceptor === 0 &&
          r.userToUser === 0 && r.evidence !== 6, label + ' a ticket under ' +
          'the username is served at every door', JSON.stringify(r));
    check(c.principals.find([who.name], REALM).pac.rid === rid,
          label + ' and the username keeps its RID');
  }
  // Read again each time, so an answer that cannot be read is a refusal.
  const TIM = await person('tim');
  const timTickets = await ticketsOf(TIM.name);
  personKeys.setDirectory(Object.assign({}, directory, {
    readPerson: function () {
      throw new Error('cannot be read');
    }
  }));
  try {
    r = await doorsOf(timTickets.tgt, timTickets.service,
                      timTickets.evidence);
  } finally {
    personKeys.setDirectory(directory);
  }
  check(r.tgs === 29 && r.renewal === 29 && r.evidence === 29 &&
        r.userToUser === 29 && r.acceptor === 'STS-KRB-0272',
        'H3. a directory that cannot be read: every door says the service ' +
        'is unavailable', JSON.stringify(r));
  r = tgsError(await wire.tgsExchange(T, timTickets.tgt, STS, REALM));
  check(r === 0, 'H3. and serves it when it answers again', r);
  r = await wire.tgsExchange(T, front, STS, REALM);
  check(r.ok, 'H4. a service\'s own ticket is served', String(r.error || ''));

  // --- J. a ticket is of the person whose username it carries ----------------
  const principals = c.principals;
  const dnOf = function (name) {
    log.debug("Entering dnOf().");
    log.debug("Leaving dnOf().");
    return ldap.existingUserEntry(name).dn;
  };
  ldap.createUser('op-' + RUN, { invent: false, attributes: {
    givenName: 'Own', sn: 'Name',
    mail: 'op-' + RUN + '@mail-' + RUN + '.test' } });
  require('../admin-ui/admin_rbac').grant('op-' + RUN, 'write',
                                          { via: 'test', actor: 'test' });
  const OPERATOR = dnOf('op-' + RUN);
  const rename = async function (from, to) {
    log.debug("Entering rename().");
    await ldap.performOperation('modifyDN', { dn: dnOf(from),
      newRdn: 'uid=' + to, boundDn: OPERATOR, channel: 'ldaps',
      newSuperior: '', deleteOldRdn: true });
    check(!!ldap.existingUserEntry(to) && !ldap.existingUserEntry(from),
          'precondition: a rename');
    log.debug("Leaving rename().");
  };
  const remove = async function (name) {
    log.debug("Entering remove().");
    check(ldap.deletePerson(dnOf(name)).ok, 'precondition: a delete');
    log.debug("Leaving remove().");
  };
  const newPerson = async function (name) {
    log.debug("Entering newPerson().");
    const made = ldap.createUser(name, { invent: false, attributes: {
      givenName: 'New', sn: 'Name', mail: name + '@new-' + RUN + '.test' } });
    credentials.setPassword(name, PW);
    await personKeys.idle();
    check(made.ok, 'precondition: a new person', JSON.stringify(made.errors));
    log.debug("Leaving newPerson().");
  };
  // Refused for its name, or for a sign-out.
  const taken = function (got) {
    log.debug("Entering taken().");
    log.debug("Leaving taken().");
    return [got.tgs, got.renewal, got.evidence, got.userToUser]
      .every(function (one) {
        return one === 6 || one === 20;
      }) && /^STS-KRB-(0103|0280)$/.test(got.acceptor);
  };
  const free = function (got) {
    log.debug("Entering free().");
    log.debug("Leaving free().");
    return got.tgs === 0 && got.renewal === 0 && got.acceptor === 0 &&
      got.userToUser === 0 && got.evidence !== 6 && got.evidence !== 20;
  };
  const GIVEN = [['J1.', 'ann', remove],
                 ['J2.', 'ben', function (name) {
                   log.debug("Entering J2.");
                   log.debug("Leaving J2.");
                   return rename(name, name + '-now');
                 }],
                 ['J3.', 'cat',
                  async function (name) {
                    log.debug("Entering J3.");
                    await newPerson(name + '-other');
                    await rename(name, name + '-now');
                    await rename(name + '-other', name);
                    log.debug("Leaving J3.");
                  }]];
  for (const [label, tag, give] of GIVEN) {
    const who = await person(tag);
    const theirs = await ticketsOf(who.name);
    r = await doorsOf(theirs.tgt, theirs.service, theirs.evidence);
    check(free(r), label + ' a ticket is served', JSON.stringify(r));
    await give(who.name);
    if (tag !== 'cat') {
      await newPerson(who.name);
    }
    r = await doorsOf(theirs.tgt, theirs.service, theirs.evidence);
    check(taken(r), label + ' every other ticket is refused',
          JSON.stringify(r));
    check(await signIn(who.name), label + ' a sign-in');
    const own = await ticketsOf(who.name);
    r = await doorsOf(theirs.tgt, theirs.service, theirs.evidence);
    check(taken(r), label + ' every other ticket is still refused',
          JSON.stringify(r));
    r = await doorsOf(own.tgt, own.service, own.evidence);
    check(free(r), label + ' the person\'s own are served', JSON.stringify(r));
    if (tag !== 'ann') {
      check(await signIn(who.name + '-now'), label + ' a sign-in under ' +
            'another username');
      const now = await ticketsOf(who.name + '-now');
      r = await doorsOf(now.tgt, now.service, now.evidence);
      check(free(r), label + ' and is served under it',
            JSON.stringify(r));
    }
  }

  // A ticket with no PAC.
  const ago = function (seconds) {
    log.debug("Entering ago().");
    log.debug("Leaving ago().");
    return new Date(Math.floor(Date.now() / 1000) * 1000 - seconds * 1000);
  };
  const refusalOf = function (name, at, realm, started) {
    log.debug("Entering refusalOf().");
    const got = principals.ticketNameRefusal({ crealm: realm || REALM,
      cname: { type: 1, name: [name] }, authtime: at,
      starttime: started || at,
      authorizationData: [] });
    log.debug("Leaving refusalOf().");
    return got ? got.code + ' ' + got.errorCode : 'none';
  };
  const cat = 'cat-' + RUN;
  r = [refusalOf(cat, ago(3600)), refusalOf(cat, ago(-2)),
       refusalOf(TIM.name, ago(3600)), refusalOf(TIM.name, ago(-2))];
  check(r.join() === '6 STS-KRB-0103,none,6 STS-KRB-0103,none', 'J4. a ' +
        'ticket with no PAC is held to when it was issued',
        r.join());

  // To the second, and by the sign-in, which a renewal keeps.
  const held = new Date(Math.floor(new Date(
    principals.find([cat], REALM).heldSince).getTime() / 1000) * 1000);
  const added = String(personKeys.nameStanding(TIM.name).created).replace(
    /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d).*$/, '$1-$2-$3T$4:$5:$6Z');
  r = [refusalOf(cat, held), refusalOf(cat, held, REALM, ago(-2)),
       refusalOf(cat, new Date(held.getTime() + 1000)),
       refusalOf(TIM.name, new Date(added))];
  check(r.join() === '6 STS-KRB-0103,6 STS-KRB-0103,none,none', 'J4. to the ' +
        'second, and by when its person signed in', r.join() + ' ' + added);

  // Another realm of this service: asked there, whichever realm is asked.
  const FAR = 'FAR-' + RUN.toUpperCase() + '.TEST';
  const farId = 'far-' + RUN;
  const farMade = c.realms.create({ id: farId, name: farId,
    description: 'Created by ' + __filename,
    overrides: { 'krb5.realm': FAR, 'krb5.enabled': 'true',
                 'krb5.domainSid': 'S-1-5-21-3419-3420-3421' } });
  const paired = require('../kerberos/krb5_trusts').pair(farId,
    { attributes: ['quarantined'] });
  check(farMade.ok && paired.ok, 'precondition: another realm of this ' +
        'service, and a trust each way',
        JSON.stringify([farMade.errors, paired.errors]));
  const inFar = function (fn) {
    log.debug("Entering inFar().");
    log.debug("Leaving inFar().");
    return c.realms.run(c.realms.get(farId), fn);
  };
  const dee = 'dee-' + RUN;
  await inFar(function () {
    return newPerson(dee);
  });
  const farTgt = (await wire.asExchange(T, FAR, dee, { password: PW })).tgt;
  const crossing = await wire.tgsExchange(T, farTgt,
    { type: 2, name: ['krbtgt', REALM] }, FAR);
  check(crossing.ok, 'precondition: a referral', String(crossing.error));
  const arrive = async function () {
    log.debug("Entering arrive().");
    const got = await wire.tgsExchange(T, crossing, STS, REALM);
    log.debug("Leaving arrive().");
    return tgsError(got);
  };
  r = await arrive();
  check(r !== 6, 'J5. a ticket of another realm of this service is ' +
        'served', r);
  await inFar(async function () {
    await remove(dee);
    await newPerson(dee);
  });
  r = await arrive();
  check(r === 6, 'J5. every other one is refused', r);
  check(refusalOf('nobody-here-' + RUN, ago(0), 'ELSEWHERE.TEST') === 'none',
        'J6. a realm that is not served here is not asked');

  // --- K. two copies of one record -------------------------------------------
  const merge = principals.mergeRecords;
  const copy = function (rid, more) {
    log.debug("Entering copy().");
    log.debug("Leaving copy().");
    return Object.assign({ name: ['x'], directoryKeys: true,
                           pac: { rid: rid } }, more || {});
  };
  const fresh = copy(6000, { retiredRids: [5000], kvno: 3 });
  const stamp = '2026-12-01T00:00:00.000Z';
  for (const stale of [copy(5000), copy(5000, { retired: true,
                                               retiredRids: [5000] })]) {
    stale.signedOutAt = stamp;
    for (const pairOf of [[stale, fresh], [fresh, stale]]) {
      const got = merge(pairOf[0], pairOf[1]);
      check(got.pac.rid === 6000 && !got.retired && got.kvno === 3 &&
            got.signedOutAt === stamp &&
            JSON.stringify(merge(got, pairOf[1])) === JSON.stringify(got),
            'K1. the present person\'s record stays, with the later sign-out',
            JSON.stringify(got));
    }
  }
  r = [merge(copy(5000), copy(5000, { retired: true, retiredRids: [5000] })),
       merge(copy(5000, { retired: true, retiredRids: [5000] }), copy(5000))];
  check(r[0].retired && r[1].retired, 'K2. a retired record stays retired',
        JSON.stringify(r));
  r = merge(copy(5000, { kvno: 2 }), copy(5000, { kvno: 1 }));
  check(r.kvno === 2, 'K3. otherwise the later write is taken',
        JSON.stringify(r));
  log.debug("Leaving childBody().");
  return rows;
}

function inAChild(t, mode) {
  log.debug("Entering inAChild(). " + mode);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'krb5-own-name-'));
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
  name: 'kerberos_own_username',
  describe: 'Kerberos keys are kept only under a person\'s own username, as ' +
            'the directory spells it (#3419)',
  run: function (t) {
    log.debug("Entering run().");
    inAChild(t, 'product');
    inAChild(t, 'development');
    log.debug("Leaving run().");
  }
};
