// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
// File: kerberos_home_realm.js
// ===========================================================================
// Each realm of this service answers for its own people's Kerberos tickets,
// whichever realm a ticket is shown to (#3440).
//
// Two trust realms with a trust each way, in product mode, through
// `kdc.handleMessage()` and the acceptor with the suite's own client. For a
// person of each: a sign-out, a disabled account, a realm that cannot be read,
// one that is being removed, one that is not served now and, in several cells,
// a person whose home is another cell. The doors are the TGS, a renewal,
// S4U2Proxy's evidence and the acceptor.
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
const CHILD_FLAG = 'KERBEROS_HOME_REALM_CHILD';
const MARK = 'KERBEROS_HOME_REALM_ROWS ';
const log = require('bunyan').createLogger({
  name: 'kerberos_home_realm', level: process.env.LOG_LEVEL || 'info' });

const RUN = nodeCrypto.randomBytes(3).toString('hex');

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
  const c = require('./kerberos_pkinit').makeClient();
  const wire = require('./protocol/krb5_wire');
  const config = require('../common/config');
  const credentials = require('../common/credentials');
  const accountState = require('../common/account_state');
  const logout = require('../logout/logout');
  const personKeys = require('../kerberos/krb5_person_keys');
  const acceptor = require('../kerberos/krb5_service');
  const ldap = c.ldap;
  const principals = c.principals;
  const REALM = principals.REALM;
  const PW = 'Correct-Horse-Battery-9!';
  const T = {
    label: 'in-process',
    send: function (bytes) {
      log.debug("Entering send().");
      log.debug("Leaving send().");
      return c.kdc.handleMessage(bytes);
    }
  };
  check(require('../common/mode').isProduct(), '0. the child runs in ' +
        'product mode');
  if (!c.pki.hasRoot()) {
    await c.pki.start({});
  }
  await c.pki.ensureScope(c.realms.currentId());

  // --- the instruments -------------------------------------------------------
  const FAR = 'FAR-' + RUN.toUpperCase() + '.TEST';
  const farId = 'far-' + RUN;
  const made = c.realms.create({ id: farId, name: farId,
    description: 'Created by ' + __filename,
    overrides: { 'krb5.realm': FAR, 'krb5.enabled': 'true',
                 'krb5.domainSid': 'S-1-5-21-3419-3420-3422' } });
  const paired = require('../kerberos/krb5_trusts').pair(farId,
    { attributes: ['quarantined'] });
  check(made.ok && paired.ok, 'precondition: two realms, and a trust each way',
        JSON.stringify([made.errors, paired.errors]));
  const HOMES = {
    here: { krb: REALM,
            run: function (fn) {
              log.debug("Entering here.run().");
              log.debug("Leaving here.run().");
              return fn();
            } },
    far: { krb: FAR,
           run: function (fn) {
             log.debug("Entering far.run().");
             log.debug("Leaving far.run().");
             return c.realms.run(c.realms.get(farId), fn);
           } }
  };
  const STS = { type: 3, name: principals.servicePrincipal() };
  await personKeys.createServicePrincipal(STS.name.join('/'),
                                          { actor: 'test', via: 'api' });
  const HOST = 'HTTP/home-' + RUN + '.' + REALM.toLowerCase();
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

  const person = async function (home, name, more) {
    log.debug("Entering person(). " + name);
    await home.run(async function () {
      const one = ldap.createUser(name, { invent: false,
        attributes: Object.assign({ givenName: 'Home', sn: 'Name',
          mail: name + '@mail-' + RUN + '.test' }, more || {}) });
      credentials.setPassword(name, PW);
      await personKeys.idle();
      check(one.ok, 'precondition: a person', JSON.stringify(one.errors));
    });
    log.debug("Leaving person().");
    return name;
  };
  const codeOf = function (got) {
    log.debug("Entering codeOf().");
    log.debug("Leaving codeOf().");
    return got.ok ? 0 : (got.error && got.error.code) || String(got.error);
  };
  // A person's tickets: the TGT this realm's KDC is shown, which for a person
  // of the other realm is a referral, and two service tickets from it.
  const ticketsOf = async function (home, name) {
    log.debug("Entering ticketsOf(). " + name);
    const own = (await wire.asExchange(T, home.krb, name,
                                       { password: PW })).tgt;
    const tgt = home.krb === REALM ? own : await wire.tgsExchange(T, own,
      { type: 2, name: ['krbtgt', REALM] }, home.krb);
    const out = { own: own, tgt: tgt,
      service: await wire.tgsExchange(T, tgt, STS, REALM),
      evidence: await wire.tgsExchange(T, tgt, front.client, REALM) };
    check(own && out.service.ok && out.evidence.ok, 'precondition: tickets',
          String(out.service.error) + ' ' + String(out.evidence.error));
    log.debug("Leaving ticketsOf().");
    return out;
  };
  // What each door answers: 0 is served. `home` and `renewal` are the
  // person's own KDC, the others are this realm's. The evidence is refused
  // for its delegation where the ticket is accepted.
  const doorsOf = async function (home, held) {
    log.debug("Entering doorsOf().");
    const out = {};
    out.home = codeOf(await wire.tgsExchange(T, held.own,
      { type: 2, name: ['krbtgt', home.krb === REALM ? FAR : REALM] },
      home.krb));
    out.renewal = codeOf(await wire.tgsExchange(T, held.own,
      { type: 2, name: ['krbtgt', home.krb] }, home.krb, { renew: true }));
    out.tgs = codeOf(await wire.tgsExchange(T, held.tgt, STS, REALM));
    out.evidence = codeOf(await wire.tgsExchange(T, front, STS, REALM, {
      kdcOptions: [wire.msgs.KDC_OPTION.CNAME_IN_ADDL_TKT],
      additionalTickets: [held.evidence.ticket] }));
    const taken = await acceptor.acceptRaw(
      (await wire.apRequest(held.service)).token, { record: false });
    out.acceptor = taken.ok ? 0 : taken.errorCode || 'refused';
    log.debug("Leaving doorsOf().");
    return out;
  };
  const served = function (got) {
    log.debug("Entering served().");
    log.debug("Leaving served().");
    return got.home === 0 && got.tgs === 0 && got.renewal === 0 &&
      got.acceptor === 0 && got.evidence !== 20;
  };
  const refused = function (got) {
    log.debug("Entering refused().");
    log.debug("Leaving refused().");
    return got.home === 20 && got.tgs === 20 && got.renewal === 20 &&
      (got.evidence === 20 || got.evidence === 18) &&
      got.acceptor === 'STS-KRB-0280';
  };
  const signOut = function (name) {
    log.debug("Entering signOut().");
    logout.terminate(name, [], { actor: name, channel: 'test' });
    log.debug("Leaving signOut().");
  };
  const disable = function (name) {
    log.debug("Entering disable().");
    accountState.setDisabled(name, true, { actor: 'test', via: 'test' });
    log.debug("Leaving disable().");
  };

  // --- A, B. a sign-out, and a disabled account ------------------------------
  let r;
  const unasked = {};
  for (const where of ['here', 'far']) {
    const home = HOMES[where];
    const label = where === 'here' ? 'the realm that answers'
      : 'the other realm';
    const ann = await person(home, 'ann-' + where + '-' + RUN);
    const ben = await person(home, 'ben-' + where + '-' + RUN);
    const cat = await person(home, 'cat-' + where + '-' + RUN);
    const held = { ann: await ticketsOf(home, ann),
                   ben: await ticketsOf(home, ben),
                   cat: await ticketsOf(home, cat) };
    r = [await doorsOf(home, held.ann), await doorsOf(home, held.ben)];
    check(r.every(served), 'A0. ' + label + ': tickets are served',
          JSON.stringify(r));
    home.run(function () {
      signOut(ann);
    });
    r = await doorsOf(home, held.ann);
    check(refused(r), 'A1. ' + label + ': no door takes a ticket from before ' +
          'a sign-out', JSON.stringify(r));
    r = await doorsOf(home, await ticketsOf(home, ann));
    check(served(r), 'A2. ' + label + ': and one from after it is served',
          JSON.stringify(r));
    r = await doorsOf(home, held.ben);
    check(served(r), 'A3. ' + label + ': so is anybody else\'s',
          JSON.stringify(r));
    home.run(function () {
      disable(ben);
    });
    r = await doorsOf(home, held.ben);
    check(refused(r), 'B1. ' + label + ': no door takes a disabled ' +
          'person\'s ticket', JSON.stringify(r));
    // With the setting off, a sign-out leaves the KDC alone.
    config.setOverride('logout.kerberosSignOut', false);
    try {
      home.run(function () {
        disable(cat);
      });
      unasked[where] = await doorsOf(home, held.cat);
    } finally {
      config.setOverride('logout.kerberosSignOut', true);
    }
  }
  check([unasked.here, unasked.far].every(function (got) {
    return [got.home, got.tgs, got.renewal].every(function (one) {
      return one === 12 || one === 18;
    });
  }) && unasked.far.evidence === 18 &&
        unasked.here.acceptor === 'STS-KRB-0129' &&
        unasked.far.acceptor === 'STS-KRB-0129', 'B2. with ' +
        'logout.kerberosSignOut off a disabled person has no ticket either',
        JSON.stringify(unasked));

  // --- C. one name in both realms --------------------------------------------
  const both = 'dee-' + RUN;
  await person(HOMES.here, both);
  await person(HOMES.far, both);
  const here = await ticketsOf(HOMES.here, both);
  const far = await ticketsOf(HOMES.far, both);
  signOut(both);
  r = [await doorsOf(HOMES.here, here), await doorsOf(HOMES.far, far)];
  check(refused(r[0]) && served(r[1]), 'C1. a sign-out is of one realm\'s ' +
        'person', JSON.stringify(r));
  HOMES.far.run(function () {
    signOut(both);
  });
  r = [await doorsOf(HOMES.here, await ticketsOf(HOMES.here, both)),
       await doorsOf(HOMES.far, far)];
  check(served(r[0]) && refused(r[1]), 'C2. in either direction',
        JSON.stringify(r));
  check(principals.signedOutAt(['nobody-' + RUN], 'ELSEWHERE.TEST') === null,
        'C3. a realm that is not served here says nothing');
  // A service's own claims, on a ticket of its own and on one a front end
  // gets with a person's ticket.
  const applications = require('../common/applications');
  const kpac = require('../kerberos/krb5_pac');
  const BACK = 'HTTP/claims-' + RUN + '.' + REALM.toLowerCase();
  const back = { type: 3, name: BACK.split('/') };
  await personKeys.createServicePrincipal(BACK, { actor: 'test', via: 'api' });
  require('../kerberos/krb5_delegation').ensureSeeded();
  const ivy = 'ivy-' + RUN;
  await person(HOMES.here, ivy, { title: 'Of here' });
  await person(HOMES.far, ivy, { title: 'Of far' });
  // What this realm keeps of a person of the other one it has seen.
  const seen = ldap.createUser(ivy + '@' + FAR, { invent: false,
    attributes: { givenName: 'Home', sn: 'Name', title: 'Seen here',
                  mail: 'seen-' + RUN + '@mail-' + RUN + '.test' } });
  const known = require('../common/roles').write('claims-' + RUN,
    { users: [ivy, ivy + '@' + FAR] });
  const onEntry = function (spn, attribute, mode, value) {
    log.debug("Entering onEntry(). " + mode + " " + attribute);
    const got = applications.updateApplication(spn + '@' + REALM, {
      attribute: attribute, value: value, mode: mode, actor: 'test' });
    log.debug("Leaving onEntry(). " + got.ok);
    return got;
  };
  r = [onEntry(BACK, 'krb5ClaimsPac', 'set', JSON.stringify([
         { name: 'post', type: 'string', attribute: 'title' },
         { name: 'who', type: 'string', value: '${username}' }])),
       onEntry(BACK, 'appRequiredRole', 'add', 'claims-' + RUN),
       onEntry(HOST, 'appRequiredRole', 'add', 'claims-' + RUN),
       onEntry(BACK, 'appAllowedToActOnBehalfOf', 'add', HOST + '@' + REALM)];
  check(known.ok && seen.ok && r.every(function (one) {
    return one.ok;
  }), 'precondition: a service with claims of its own, and a front end',
        JSON.stringify([known.errors, seen.errors, r]));
  const claimsIn = async function (got) {
    log.debug("Entering claimsIn().");
    if (!got.ok) {
      log.debug("Leaving claimsIn(). No ticket.");
      return codeOf(got);
    }
    const etype = got.ticket.encPart.etype;
    const part = wire.msgs.readEncTicketPart(
      await require('../kerberos/krb5_crypto').etypeById(etype).decrypt(
        await principals.longTermKey(principals.find(back.name, REALM), etype),
        2, got.ticket.encPart.cipher));
    const buffer = kpac.bufferOfType(kpac.parsePac(
      kpac.findPacs(part.authorizationData || [])[0].bytes),
                                     kpac.TYPE.CLIENT_CLAIMS);
    log.debug("Leaving claimsIn().");
    return buffer && buffer.parsed ? buffer.parsed.claims.map(function (one) {
      return one.id.replace(/^.*\/|:.*$/g, '') + '=' + one.values.join(',');
    }).sort().join(' ') : 'none';
  };
  config.setOverride('krb5.pacClaims', true);
  try {
    r = [];
    for (const home of [HOMES.here, HOMES.far]) {
      const held = await ticketsOf(home, ivy);
      r.push(await claimsIn(await wire.tgsExchange(T, held.tgt, back, REALM)));
      r.push(await claimsIn(await wire.tgsExchange(T, front, back, REALM, {
        kdcOptions: [wire.msgs.KDC_OPTION.CNAME_IN_ADDL_TKT],
        padata: [wire.paPacOptionsRbcd()],
        additionalTickets: [held.evidence.ticket] })));
    }
  } finally {
    config.setOverride('krb5.pacClaims', false);
    onEntry(HOST, 'appRequiredRole', 'remove', 'claims-' + RUN);
  }
  check(r[0] === 'post=Of here roles=claims-' + RUN + ' who=' + ivy &&
        r[1] === r[0],
        'C4. a service\'s own claims are those of the person here',
        JSON.stringify(r));
  check(r[2] === 'post=Seen here who=' + ivy + '@' + FAR &&
        r[3] === r[2],
        'C5. and never those of somebody else with the name, by whichever ' +
        'way the ticket came', JSON.stringify(r));

  // --- D. what the other realm answers, and what it costs --------------------
  const eli = await person(HOMES.far, 'eli-' + RUN);
  const fay = await person(HOMES.here, 'fay-' + RUN);
  const theirs = await ticketsOf(HOMES.far, eli);
  const ours = await ticketsOf(HOMES.here, fay);
  const directory = personKeys.currentDirectory();
  let reads = [];
  let away = '';
  personKeys.setDirectory(Object.assign({}, directory, {
    readPerson: function (name) {
      const where = c.realms.currentId();
      reads.push(where + ' ' + name);
      if (where === away) {
        throw new Error('cannot be read');
      }
      return directory.readPerson(name);
    }
  }));
  try {
    r = codeOf(await wire.tgsExchange(T, theirs.tgt, STS, REALM));
    check(r === 0 && reads.length > 0 && reads.length <= 3 &&
          reads.every(function (one) {
            return one === farId + ' ' + eli;
          }), 'D1. a ticket costs at most three reads, all of its own person ' +
          'in their own realm', r + ' ' + JSON.stringify(reads));
    away = farId;
    r = [await doorsOf(HOMES.far, theirs), await doorsOf(HOMES.here, ours)];
    check(r[0].tgs === 29 && r[0].evidence === 29 &&
          r[0].acceptor === 'STS-KRB-0272' && served(r[1]), 'D2. a realm ' +
          'that cannot be read: its people wait, and nobody else',
          JSON.stringify(r));
    away = '';
    reads = [];
    r = await doorsOf(HOMES.far, theirs);
    check(served(r), 'D2. and are served when it answers',
          JSON.stringify(r));
  } finally {
    personKeys.setDirectory(directory);
  }
  const realm = c.realms.get(farId);
  realm.retiringSince = Date.now();
  try {
    check(c.realms.isRetiring(farId), 'precondition: a realm being removed');
    r = [await doorsOf(HOMES.far, theirs), await doorsOf(HOMES.here, ours)];
    check(r[0].tgs === 12 && r[0].evidence === 12 &&
          r[0].acceptor === 'STS-CORE-0121' && r[1].tgs === 0 &&
          r[1].acceptor === 0, 'D3. a realm that is being removed: its ' +
          'people get nothing new', JSON.stringify(r));
  } finally {
    delete realm.retiringSince;
  }

  // --- F. a person whose home is another cell (before E, which removes the
  // other realm) -------------------------------------------------------------
  // This process is the visiting cell while `place` is `usw2`: it holds
  // neither the person's entry nor their principal. While it is `cac1` it is
  // the home cell, with both put back, and answers what the other one sends.
  const cells = require('../common/cells');
  const channel = require('../common/cell_channel');
  const routing = require('../common/cell_routing');
  const krb5Home = require('../kerberos/krb5_home');
  const records = c.realms.handleFor('krb5.principals');
  const abroad = [];
  let place = '';
  let link = 'up';
  let index = true;
  let lookups = 0;
  let carried = [];
  const isAbroad = function (realmId, name) {
    log.debug("Entering isAbroad().");
    log.debug("Leaving isAbroad().");
    return abroad.some(function (one) {
      return one.realmId === realmId && one.name === name;
    });
  };
  const goTo = function (where) {
    log.debug("Entering goTo(). " + where);
    abroad.forEach(function (one) {
      const held = records.partition(one.realmId);
      const key = one.name + '@' + one.krb;
      if (where === 'usw2' && place !== 'usw2') {
        one.record = held.get(key);
        held.delete(key);
      } else if (where !== 'usw2' && place === 'usw2') {
        held.delete(key);
        if (one.record) {
          held.set(key, one.record);
        }
      }
    });
    place = where;
    log.debug("Leaving goTo().");
  };
  const savedCells = { isMulti: cells.isMulti, id: cells.id, get: cells.get };
  const savedCall = channel.call;
  const savedRelay = channel.relay;
  const savedHomeOf = routing.homeOf;
  const directoryNow = personKeys.currentDirectory();
  const plainSend = T.send;
  Object.assign(cells, {
    isMulti: function () {
      return place !== '';
    },
    id: function () {
      return place;
    },
    get: function (id) {
      return ['usw2', 'cac1'].indexOf(id) !== -1 ? { id: id } : null;
    }
  });
  krb5Home.install(c.kdc);
  goTo('usw2');
  krb5Home.install(c.kdc);
  goTo('');
  routing.homeOf = function (realmId, kind, name, strict) {
    lookups += 1;
    if (index === 'unreadable') {
      return strict ? Promise.reject(new Error('the index is away'))
        : Promise.resolve('');
    }
    return Promise.resolve(index && isAbroad(realmId, name) ? 'cac1' : '');
  };
  channel.call = async function (cell, op, body) {
    carried.push({ op: op, body: body });
    if (link === 'down') {
      throw new Error('the cell cannot be reached');
    }
    if (link === 'old' && op !== krb5Home.KDC_MESSAGE_OP) {
      throw new Error('cells: "' + op + '" at cell "' + cell + '" answered ' +
                      '404: no operation "' + op + '"');
    }
    const asked = JSON.parse(JSON.stringify(body));
    goTo(cell);
    try {
      return JSON.parse(JSON.stringify(op === krb5Home.KDC_MESSAGE_OP
        ? await krb5Home.answerRelayed(asked, { peer: 'usw2' })
        : await krb5Home.answerStanding(asked, { peer: 'usw2' })));
    } finally {
      goTo('usw2');
    }
  };
  personKeys.setDirectory(Object.assign({}, directoryNow, {
    readPerson: function (name) {
      return place === 'usw2' && isAbroad(c.realms.currentId(), name) ? null
        : directoryNow.readPerson(name);
    }
  }));
  // Port 88 as its sockets answer it: the router first, then this KDC.
  T.send = async function (bytes) {
    const relayed = place === 'usw2' ? await krb5Home.routeMessage(bytes,
      { transport: 'tcp', peer: { address: '127.0.0.1', port: 1 } }) : null;
    return relayed ? relayed.reply || relayed : plainSend(bytes);
  };
  // A realm's own /KdcProxy: where its route sends the message.
  const asn1 = require('../kerberos/krb5_asn1');
  let sentTo = '';
  const PINNED = {
    label: 'pinned',
    send: async function (bytes) {
      log.debug("Entering PINNED.send().");
      const framed = Buffer.alloc(4 + bytes.length);
      framed.writeUInt32BE(bytes.length, 0);
      Buffer.from(bytes).copy(framed, 4);
      sentTo = '';
      await new Promise(function (resolve) {
        channel.relay = function (req, res, cell) {
          sentTo = cell;
          resolve();
          return Promise.resolve();
        };
        new krb5Home.Krb5Home().handle({
          body: Buffer.from(asn1.encSequence([asn1.encContext(0,
            asn1.encOctetString(framed))])),
          realm: c.realms.DEFAULT_REALM, headers: {} },
          { headersSent: false }, resolve);
      });
      const cell = place;
      goTo(sentTo || cell);
      try {
        return await c.kdc.handleMessage(bytes,
                                         { realm: c.realms.DEFAULT_REALM });
      } finally {
        goTo(cell);
      }
    }
  };
  const askedAbout = function () {
    log.debug("Entering askedAbout().");
    log.debug("Leaving askedAbout().");
    return carried.filter(function (one) {
      return one.op === krb5Home.STANDING_OP;
    });
  };
  try {
    for (const where of ['here', 'far']) {
      const home = HOMES[where];
      const label = where === 'here' ? 'the realm that answers'
        : 'the other realm';
      const realmId = home.run(function () {
        return c.realms.currentId();
      });
      const gus = await person(home, 'gus-' + where + '-' + RUN);
      const hal = await person(home, 'hal-' + where + '-' + RUN);
      const ida = await person(home, 'ida-' + where + '-' + RUN);
      const held = { gus: await ticketsOf(home, gus),
                     hal: await ticketsOf(home, hal),
                     ida: await ticketsOf(home, ida) };
      home.run(function () {
        signOut(gus);
      });
      config.setOverride('logout.kerberosSignOut', false);
      try {
        home.run(function () {
          disable(hal);
        });
      } finally {
        config.setOverride('logout.kerberosSignOut', true);
      }
      [gus, hal, ida].forEach(function (name) {
        abroad.push({ realmId: realmId, name: name, krb: home.krb });
      });
      goTo('usw2');
      carried = [];
      r = [await doorsOf(home, held.gus), await doorsOf(home, held.hal),
           await doorsOf(home, held.ida)];
      check(refused(r[0]) && r[1].acceptor === 'STS-KRB-0129' &&
            [12, 18].indexOf(r[1].tgs) !== -1 &&
            (where === 'here' || r[1].evidence === 18) && served(r[2]),
            'F1. ' + label + ': another cell answers for a person as their ' +
            'home cell does', JSON.stringify(r));
      const keysAsked = askedAbout().map(function (one) {
        return Object.keys(one.body).sort().join(' ');
      });
      check(keysAsked.length === 6 && keysAsked.every(function (one) {
        return one === 'account authtime crealm issued name named realm rid';
      }), 'F1. with one question for each ticket shown', keysAsked.join(' | '));
      r = [];
      for (const who of ['gus', 'hal', 'ida']) {
        r.push(codeOf(await wire.tgsExchange(PINNED, held[who].tgt, STS,
                                             REALM)) + ' ' + sentTo);
      }
      check(r[0] === '20 cac1' && /^1[28] cac1$/.test(r[1]) &&
            r[2] === '0 cac1', 'F2. ' + label + ': and so over the ' +
            'realm\'s own /KdcProxy', JSON.stringify(r));
      link = 'down';
      r = await doorsOf(home, held.ida);
      check(r.tgs === 29 && r.evidence === 29 &&
            r.acceptor === 'STS-KRB-0207', 'F3. ' + label + ': a home cell ' +
            'that cannot be reached is not a yes', JSON.stringify(r));
      link = 'old';
      r = await doorsOf(home, held.ida);
      check(r.tgs === 0 && r.evidence === 29 &&
            r.acceptor === 'STS-KRB-0207', 'F4. ' + label + ': nor is one ' +
            'that does not know the question', JSON.stringify(r));
      link = 'up';
      index = false;
      r = await doorsOf(home, held.ida);
      check(r.tgs === 29 && r.evidence === 29 &&
            r.acceptor === 'STS-KRB-0207', 'F5. ' + label + ': nor is a ' +
            'home nobody knows', JSON.stringify(r));
      index = true;
      goTo('');
    }
    // An index that cannot be read is not one that knows nobody.
    goTo('usw2');
    index = 'unreadable';
    carried = [];
    r = [await doorsOf(HOMES.here, ours), await doorsOf(HOMES.far, theirs)];
    check(r.every(function (one) {
      return one.tgs === 29 && one.evidence === 29 &&
        one.acceptor === 'STS-KRB-0207';
    }) && carried.length === 0, 'F11. nor is an index that cannot be read, ' +
          'whatever this cell holds', JSON.stringify(r));
    r = await Promise.all([undefined, true].map(function (strict) {
      return savedHomeOf(c.realms.currentId(), 'name', 'nobody-' + RUN, strict)
        .then(function (cell) {
          return 'cell "' + cell + '"';
        }, function () {
          return 'cannot say';
        });
    }));
    check(r.join() === 'cell "",cannot say', 'F12. which is told apart for ' +
          'who asks it to be', r.join());
    index = true;
    goTo('');

    // Who is not asked about.
    goTo('usw2');
    carried = [];
    r = [await doorsOf(HOMES.here, ours), await doorsOf(HOMES.far, theirs)];
    check(r.every(served) && carried.length === 0, 'F6. nothing is asked ' +
          'about a person this cell holds', JSON.stringify([r, carried]));
    r = await principals.refusalAtHome({ crealm: 'ELSEWHERE.TEST',
      cname: { name: [eli] }, authtime: new Date() }, { issued: new Date() });
    check(r === null && carried.length === 0, 'F7. nor about a person of ' +
          'another service', JSON.stringify(r));
    const question = { realm: c.realms.currentId(), crealm: FAR, name: eli,
                       authtime: new Date().toISOString(), issued: '',
                       rid: null, account: false, named: false };
    r = await krb5Home.answerStanding(question, { peer: 'cac1' })
      .then(function (said) {
        return JSON.stringify(said);
      }, function () {
        return 'cannot say';
      });
    check(r === 'cannot say', 'F8. a cell does not answer for a person who ' +
          'is not at home there', r);
    // A service that names the person: routed by them, in either padata.
    const idaFar = 'ida-far-' + RUN;
    r = [];
    for (const how of ['paForUser', 'paS4uX509User']) {
      let bytes = null;
      await wire.tgsExchange({ label: 'kept', send: function (sent) {
        bytes = sent;
        return plainSend(sent);
      } }, front, front.client, REALM, { padata: async function (nonce) {
        return [how === 'paForUser' ? await wire.paForUser(front, idaFar, FAR)
          : await wire.paS4uX509User(front, { name: idaFar, realm: FAR,
                                              nonce: nonce })];
      } });
      r.push(await krb5Home.clientOf(bytes, c.realms.DEFAULT_REALM));
    }
    check(r.every(function (one) {
      return one && one.realmId === farId && one.name === idaFar;
    }), 'F9. a request that names a person of the other realm goes to their ' +
        'home cell', JSON.stringify(r));
    goTo('');
    lookups = 0;
    carried = [];
    r = await doorsOf(HOMES.far, theirs);
    check(served(r) && lookups === 0 && carried.length === 0, 'F10. one cell ' +
          'looks nothing up and asks nobody', r.tgs + ' ' + lookups);
  } finally {
    goTo('');
    T.send = plainSend;
    personKeys.setDirectory(directoryNow);
    Object.assign(cells, savedCells);
    routing.homeOf = savedHomeOf;
    channel.call = savedCall;
    channel.relay = savedRelay;
    principals.setHomeAsker(null);
  }

  // --- E. a person named by a service, and a realm in any state --------------
  const audit = require('../common/audit');
  const trusts = require('../kerberos/krb5_trusts');
  // S4U2Self for a person of the other realm: each step's answer.
  const selfFor = async function (name, spelled, between) {
    log.debug("Entering selfFor(). " + name);
    let tgt = front;
    let realm = REALM;
    let got = null;
    for (let i = 0; i < 3; i++) {
      const shown = tgt;
      const last = i === 2;
      if (last && between) {
        between();
      }
      got = await wire.tgsExchange(T, shown, front.client, realm, {
        padata: async function () {
          return [await wire.paForUser(shown, name, last ? spelled : FAR)];
        } });
      if (!got.ok) {
        break;
      }
      tgt = got;
      realm = got.sname.name[1];
    }
    log.debug("Leaving selfFor().");
    return got;
  };
  const gia = await person(HOMES.far, 'gia-' + RUN);
  await ticketsOf(HOMES.far, gia);
  require('../kerberos/krb5_delegation').ensureSeeded();
  r = require('../common/applications').updateApplication(
    HOST + '@' + REALM, { attribute: 'krb5S4uSelfRealm', mode: 'add',
                          value: FAR, actor: 'test' });
  check(r.ok, 'precondition: a service that lists the other realm',
        JSON.stringify(r.errors));
  r = await selfFor(gia, FAR);
  check(r.ok && r.realm === FAR, 'E1. a service of one realm has a ticket ' +
        'for a person of the other', codeOf(r) + ' ' + r.realm);
  r = await selfFor(gia, FAR.toLowerCase());
  check(r.ok ? r.realm === FAR : codeOf(r) === 12, 'E2. which names their ' +
        'realm as that realm is spelled', codeOf(r) + ' ' + r.realm);
  config.setOverride('logout.kerberosSignOut', false);
  try {
    r = await selfFor(gia, FAR, function () {
      HOMES.far.run(function () {
        disable(gia);
      });
    });
  } finally {
    config.setOverride('logout.kerberosSignOut', true);
  }
  check(codeOf(r) === 18, 'E3. and none once their realm has disabled them',
        codeOf(r));

  // What a ticket naming a realm is told, whoever shows it.
  const toldOf = function (crealm) {
    log.debug("Entering toldOf(). " + crealm);
    const got = principals.ticketNameRefusal({ crealm: crealm,
      cname: { type: 1, name: [eli] }, authtime: new Date() });
    log.debug("Leaving toldOf().");
    return got ? got.code + ' ' + got.errorCode : 'served';
  };
  r = [toldOf(FAR), toldOf(FAR.toLowerCase()), toldOf(REALM.toLowerCase()),
       toldOf('ELSEWHERE.TEST'), toldOf('PARTNER.COM')];
  check(r[0] === 'served' && r[1] === '12 STS-KRB-0228' && r[2] === r[1] &&
        r[3] === 'served' && r[4] === 'served', 'E4. a realm of this ' +
        'service in another spelling is refused, a realm of another service ' +
        'is not asked about', JSON.stringify(r));

  // A person whose registration keeps them out: one row, not one a ticket.
  const hob = await person(HOMES.far, 'hob-' + RUN);
  const waits = await ticketsOf(HOMES.far, hob);
  HOMES.far.run(function () {
    ldap.setRegistrationFacts(hob, { status: 'pending-verification' });
  });
  const rowsNow = function () {
    log.debug("Entering rowsNow().");
    log.debug("Leaving rowsNow().");
    return HOMES.far.run(function () {
      return audit.list().filter(function (event) {
        return event.errorCode === 'STS-SREG-0014';
      }).length;
    });
  };
  const rowsAtFirst = rowsNow();
  r = [];
  for (let i = 0; i < 3; i++) {
    r.push(codeOf(await wire.tgsExchange(T, waits.tgt, STS, REALM)));
  }
  check(r.every(function (one) {
    return one === 18;
  }) && rowsNow() - rowsAtFirst === 1, 'E5. three tickets of a person who ' +
        'is kept out are refused, with one audit row',
        JSON.stringify(r) + ' ' + (rowsNow() - rowsAtFirst));

  // The other realm with its Kerberos off, then under another name, then
  // removed; and a realm behind it, which this one trusts only through it.
  const settings = function (more) {
    log.debug("Entering settings().");
    const got = c.realms.update(farId, { overrides: Object.assign({
      'krb5.realm': FAR, 'krb5.enabled': 'true',
      'krb5.domainSid': 'S-1-5-21-3419-3420-3422' }, more) });
    check(got.ok, 'precondition: the realm\'s settings',
          JSON.stringify(got.errors));
    log.debug("Leaving settings().");
  };
  const NEXT = 'NEXT-' + RUN.toUpperCase() + '.TEST';
  const nextId = 'next-' + RUN;
  const next = c.realms.create({ id: nextId, name: nextId,
    description: 'Created by ' + __filename,
    overrides: { 'krb5.realm': NEXT, 'krb5.enabled': 'true',
                 'krb5.domainSid': 'S-1-5-21-3419-3420-3423' } });
  r = [next, HOMES.far.run(function () {
    return trusts.pair(nextId, { attributes: ['quarantined'] });
  }), trusts.update(FAR, { suffixes: [NEXT.toLowerCase()] })];
  check(r.every(function (one) {
    return one.ok;
  }), 'precondition: a third realm behind the second', JSON.stringify(
    r.map(function (one) {
      return one.errors;
    })));
  const states = async function () {
    log.debug("Entering states().");
    const got = await doorsOf(HOMES.far, theirs);
    log.debug("Leaving states().");
    return [got.tgs, got.evidence, got.acceptor];
  };
  const WAITS = JSON.stringify([29, 29, 'STS-KRB-0272']);
  settings({ 'krb5.enabled': 'false' });
  r = [await states(), toldOf(FAR)];
  check(JSON.stringify(r[0]) === WAITS, 'E6. a realm whose Kerberos is off: ' +
        'its people wait', JSON.stringify(r));
  settings({ 'krb5.realm': 'MOVED-' + FAR });
  r = [await states(), toldOf(FAR)];
  check(JSON.stringify(r[0]) === WAITS, 'E7. and one with another name now',
        JSON.stringify(r));
  settings({ 'krb5.enabled': 'false' });
  settings({});
  check(toldOf(FAR) === 'served', 'E7. until it has its name again',
        toldOf(FAR));
  r = [];
  c.realms.update(nextId, { overrides: { 'krb5.realm': NEXT,
                                         'krb5.enabled': 'false' } });
  r.push(toldOf(NEXT));
  c.realms.remove(nextId);
  r.push(toldOf(NEXT));
  check(r[0] === '29 STS-KRB-0272' && r[1] === '12 STS-CORE-0121', 'E8. so ' +
        'with a realm that is trusted through another', JSON.stringify(r));
  c.realms.remove(farId);
  r = await states();
  check(r[0] === 12 && r[1] === 12 && r[2] === 'STS-CORE-0121', 'E9. a ' +
        'realm that was removed: its people get nothing new',
        JSON.stringify(r));
  log.debug("Leaving childBody().");
  return rows;
}

function inAChild(t) {
  log.debug("Entering inAChild().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'krb5-home-realm-'));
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
  Object.assign(clean, { LOG_LEVEL: 'fatal', STS_HTTPS: 'false',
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
      STS_KEYS_KEK_FILE: kekFile });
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
  t.check(!!line, 'the child ran to the end', 'exit ' +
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
  name: 'kerberos_home_realm',
  describe: 'Each realm of this service answers for its own people\'s ' +
            'Kerberos tickets (#3440)',
  run: function (t) {
    log.debug("Entering run().");
    inAChild(t);
    log.debug("Leaving run().");
  }
};
