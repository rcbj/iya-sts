// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// Tickets from a Kerberos partner of another service (#3440): what its KDC may
// say, in the forms Active Directory, MIT and earlier releases of Iya-STS
// write, and what refuses. The partner, OUT.TEST, is this file: it holds the
// trust key and builds every ticket itself.
//
//   P. an honest partner, one row per kind of trust record and per form;
//   N. a PAC that does not name the ticket's client;
//   S. SIDs of a realm served here;
//   L. the delegation list;
//   R. a record that calls a realm of this service somebody else's;
//   O. the order of the checks, and the path an issued ticket records;
//   K. a record that says the partner is a realm of this service: the key
//      that opened the ticket has to be one that realm holds for this one;
//      Pair gives both realms new keys, a ticket that does not decrypt is
//      answered one way whatever the two records say, and no two records
//      differ only in case (K13-K15).

'use strict';

const config = require('../common/config');
require('../common/app');
const directory = require('../ldap/ldap_server');
const realms = require('../common/realms');
const applications = require('../common/applications');
const principals = require('../kerberos/krb5_principals.js');
const kdc = require('../kerberos/krb5_kdc.js');
const kcrypto = require('../kerberos/krb5_crypto.js');
const kpac = require('../kerberos/krb5_pac.js');
const trusts = require('../kerberos/krb5_trusts');
const roles = require('../common/roles');
const grants = require('./tools/cross_realm_grants');
const wire = require('./protocol/krb5_wire.js');
// The role a service requires is asked about, as in the whole service.
require('../xacml/xacml_role_pep');

const log = require('bunyan').createLogger({ name: 'kerberos_partner_tickets',
  level: process.env.LOG_LEVEL || 'info' });

const msgs = wire.msgs;
const T = {
  label: 'in-process',
  send: function (bytes) {
    log.debug("Entering send().");
    log.debug("Leaving send().");
    return kdc.handleMessage(bytes);
  }
};

const HOME = 'HOME.TEST';
const PEER = 'PEER.TEST';
const IDLE = 'IDLE.TEST';
const OUT = 'OUT.TEST';
const THIRD = 'SUB.OUT.TEST';
const IDS = { 'HOME.TEST': 'pt-home', 'PEER.TEST': 'pt-peer',
              'IDLE.TEST': 'pt-idle' };
const SID = { 'HOME.TEST': 'S-1-5-21-4001-4002-4003',
              'PEER.TEST': 'S-1-5-21-5001-5002-5003',
              'IDLE.TEST': 'S-1-5-21-6001-6002-6003',
              'OUT.TEST': 'S-1-5-21-7001-7002-7003',
              'SUB.OUT.TEST': 'S-1-5-21-8001-8002-8003' };
const SHARED = 'a shared inter-realm trust password';
const WEB = { type: 3, name: ['HTTP', 'web.home.test'] };
const FRONT = { type: 3, name: ['HTTP', 'frontend.home.test'] };
const TARGET = { type: 3, name: ['HTTP', 'rbcd.home.test'] };
const THEIRS = { type: 3, name: ['HTTP', 'front.out.test'] };
// A service of theirs that is served as a client, which this realm then holds
// as a client; THEIRS is only ever a front end.
const CALLER = { type: 3, name: ['HTTP', 'caller.out.test'] };
const VISITOR = { type: 1, name: ['visitor'] };
const ALICE = { type: 1, name: ['alice'] };
const RECORD = { type: 'external', suffixes: ['out.test'], attributes: [],
                 partnerSid: '' };

function inRealm(name, fn) {
  log.debug("Entering inRealm(). " + name);
  log.debug("Leaving inRealm().");
  return realms.run(realms.get(IDS[name]), fn);
}

function say(r) {
  log.debug("Entering say().");
  log.debug("Leaving say().");
  return r.ok ? r.client.name.join('/') + '@' + r.realm + ' for ' +
    r.sname.name.join('/') : String(r.error);
}

function refused(r, code, pattern) {
  log.debug("Entering refused().");
  log.debug("Leaving refused().");
  return !r.ok && r.error.code === code && pattern.test(r.error.eText);
}

// ---------------------------------------------------------------------------
// A PAC AS THE PARTNER WRITES IT. `client` is PAC_CLIENT_INFO's name (null:
// none), `upn` and `domain` UPN_DNS_INFO's, `sid` the logon domain, `list` the
// delegation information. `mit`: neither logon information nor a UPN.
// ---------------------------------------------------------------------------
async function pacOf(spec, authtime, key) {
  log.debug("Entering pacOf().");
  const s = spec || {};
  const name = s.person || 'visitor';
  const realm = s.realm || OUT;
  let bytes = await kpac.buildPac({
    serverKey: key, kdcKey: key,
    logonInfo: {
      logonTime: authtime, effectiveName: s.effective || name, userId: 1104,
      primaryGroupId: 513, groups: [{ relativeId: 513 }],
      logonDomainName: 'OUT', logonDomainId: s.sid || SID[realm],
      extraSids: (s.extra || []).map(function (sid) {
        return { sid: sid, attributes: 7 };
      }),
      resourceGroupDomainSid: s.resource || null,
      resourceGroups: s.resource ? [{ relativeId: 1200 }] : []
    },
    clientInfo: { name: s.client || name,
                  clientId: s.clientId || authtime },
    upnDns: { upn: s.upn || name + '@' + realm.toLowerCase(),
              dnsDomainName: s.domain || realm }
  });
  const dropped = (s.mit ? [kpac.TYPE.LOGON_INFO, kpac.TYPE.UPN_DNS_INFO] : [])
    .concat(s.client === null ? [kpac.TYPE.CLIENT_INFO] : []);
  const entries = kpac.parsePac(bytes).buffers.filter(function (one) {
    return dropped.indexOf(one.type) === -1;
  }).map(function (one) {
    return { type: one.type, bytes: one.bytes };
  });
  if (s.list) {
    entries.push({ type: kpac.TYPE.DELEGATION_INFO,
                   bytes: kpac.encodeDelegationInfo(s.list) });
  }
  bytes = kpac.assemblePac(entries).bytes;
  log.debug("Leaving pacOf().");
  return bytes;
}

// krbtgt/HOME.TEST@<issuer>, issued to `cname`@`crealm`: what the client of
// tests/protocol/krb5_wire.js presents as its TGT.
async function ticket(cname, crealm, pac, opts) {
  log.debug("Entering ticket(). " + cname.name.join('/'));
  const o = opts || {};
  const issuer = o.issuer || OUT;
  const out = await inRealm(HOME, async function () {
    const held = principals.find(['krbtgt', HOME], issuer);
    const etype = 18;
    const longTerm = held ? await principals.longTermKey(held, etype)
                          : kcrypto.randomBytes(32);
    const key = { etype: etype, key: longTerm };
    const authtime = new Date(Math.floor(Date.now() / 1000) * 1000 - 60000);
    const session = kcrypto.randomBytes(32);
    // Read once: seal() runs twice, for the placeholder the ticket signature
    // covers and for the ticket itself, and a KerberosTime is whole seconds.
    // Read in each call, the two crossed a second now and then, the ticket
    // was not the one signed, and the KDC refused it as modified (41).
    const endtime = new Date(Date.now() + 3600000);
    const renewTill = new Date(Date.now() + 7200000);
    const F = msgs.TICKET_FLAG;
    const seal = function (ad) {
      return msgs.encEncTicketPart({
        flags: [F.FORWARDABLE, F.RENEWABLE, F.PRE_AUTHENT],
        key: { etype: etype, key: session }, crealm: crealm, cname: cname,
        transited: { type: o.transitedType || 1,
                     contents: o.transited || new Uint8Array(0) },
        authtime: authtime, starttime: authtime,
        endtime: endtime, renewTill: renewTill, authorizationData: ad });
    };
    let ad = null;
    if (pac) {
      const signed = await kpac.resignPac(await pacOf(pac, authtime, key), {
        serverKey: key, kdcKey: key, includeTicketSignature: true,
        includeExtendedKdcSignature: false,
        ticketBytes: seal(kpac.wrapPacAsAuthorizationData(
          new Uint8Array([0]))) });
      ad = kpac.wrapPacAsAuthorizationData(signed);
    }
    const cipher = await kcrypto.etypeById(etype).encrypt(longTerm,
      kcrypto.KEY_USAGE.KDC_REP_TICKET, seal(ad));
    return { ok: true, ticket: { realm: issuer,
      sname: { type: 2, name: ['krbtgt', HOME] },
      encPart: { etype: etype, kvno: held ? held.kvno : 1, cipher: cipher } },
      sessionKey: session, etype: etype, client: cname, realm: crealm };
  });
  log.debug("Leaving ticket().");
  return out;
}

// The issued ticket, opened by the service it is for.
async function opened(r, sname) {
  log.debug("Entering opened().");
  const out = await inRealm(HOME, async function () {
    const key = await principals.longTermKey(principals.find(sname.name),
                                             r.ticket.encPart.etype);
    return msgs.readEncTicketPart(await kcrypto.etypeById(
      r.ticket.encPart.etype).decrypt(key, kcrypto.KEY_USAGE.KDC_REP_TICKET,
                                      r.ticket.encPart.cipher));
  });
  const pacs = kpac.findPacs(out.authorizationData || []);
  const pac = pacs.length ? kpac.parsePac(pacs[0].bytes) : null;
  const of = function (type) {
    const one = pac ? kpac.bufferOfType(pac, type) : null;
    return one ? one.parsed : null;
  };
  log.debug("Leaving opened().");
  return { part: out, client: of(kpac.TYPE.CLIENT_INFO),
           logon: of(kpac.TYPE.LOGON_INFO),
           list: of(kpac.TYPE.DELEGATION_INFO) };
}

// THE THREE FLOWS.
async function plain(pac, opts) {
  log.debug("Entering plain().");
  const o = opts || {};
  const tgt = await ticket(o.cname || VISITOR, o.crealm || OUT, pac, o);
  log.debug("Leaving plain().");
  return wire.tgsExchange(T, tgt, WEB, HOME);
}

// HTTP/frontend.home.test, back from the partner with its person's PAC.
async function self(pac, opts) {
  log.debug("Entering self().");
  const o = opts || {};
  const tgt = await ticket(o.cname || FRONT, HOME, pac, o);
  const out = await wire.tgsExchange(T, tgt, o.cname || FRONT, HOME, {
    padata: [await wire.paForUser(tgt, o.person || 'visitor',
                                  o.personRealm || OUT)] });
  log.debug("Leaving self().");
  return out;
}

// HTTP/front.out.test@OUT.TEST with evidence for its person.
async function proxy(pac, opts) {
  log.debug("Entering proxy().");
  const o = opts || {};
  const own = await ticket(THEIRS, OUT, { person: 'HTTP/front.out.test',
    mit: true, client: o.first ? 'HTTP' : 'HTTP/front.out.test' });
  const evidence = await ticket(o.cname || VISITOR, OUT, pac, o);
  const out = await wire.tgsExchange(T, own, TARGET, HOME, {
    kdcOptions: [msgs.KDC_OPTION.CNAME_IN_ADDL_TKT],
    additionalTickets: [evidence.ticket], padata: [wire.paPacOptionsRbcd()] });
  log.debug("Leaving proxy().");
  return out;
}

function record(fields) {
  log.debug("Entering record().");
  const out = inRealm(HOME, function () {
    return trusts.update(OUT, Object.assign({ forestTrustInfo: null }, RECORD,
                                            fields || {}));
  });
  log.debug("Leaving record().");
  return out;
}

function setUp(t) {
  log.debug("Entering setUp().");
  [[HOME, true], [PEER, true], [IDLE, false]].forEach(function (one) {
    const id = IDS[one[0]];
    realms.remove(id);
    const made = realms.create({ id: id, name: id,
      description: 'Created by ' + __filename,
      overrides: { 'krb5.realm': one[0], 'krb5.domainSid': SID[one[0]],
                   'krb5.enabled': 'true' } });
    t.check(made.ok, 'precondition: trust realm ' + id + ' answers as ' +
            one[0], JSON.stringify(made.errors || []));
  });
  realms.setOverride(IDS[IDLE], 'krb5.enabled', 'false');
  const added = inRealm(HOME, function () {
    require('../kerberos/krb5_delegation').ensureSeeded();
    const app = function (host, attribute, value) {
      return applications.updateApplication('HTTP/' + host + '.home.test@' +
        HOME, { attribute: attribute, mode: 'add', value: value,
                actor: 'tests/kerberos_partner_tickets.js' });
    };
    const trust = trusts.add(Object.assign({ partnerRealm: OUT,
      incoming: { password: SHARED }, outgoing: { password: SHARED } },
      RECORD));
    return [trust, app('frontend', 'krb5S4uSelfRealm', OUT),
            app('rbcd', 'appAllowedToActOnBehalfOf',
                'HTTP/front.out.test@' + OUT)];
  });
  t.check(added.every(function (one) {
    return one.ok;
  }), 'precondition: ' + HOME + ' trusts ' + OUT + ', a realm of another ' +
      'service, and its services admit it', JSON.stringify(added));
  const admitted = grants.admitPartners(realms.get(IDS[HOME]), [SID[OUT]],
    ['HTTP/web.home.test', 'HTTP/frontend.home.test', 'HTTP/rbcd.home.test'],
    HOME);
  const named = inRealm(HOME, function () {
    return roles.write(grants.ROLE, { description: 'Created by ' + __filename,
      users: ['visitor@' + OUT, 'visitor@' + THIRD, 'alice@' + PEER,
              'alice@LATER.TEST', 'HTTP/front.out.test@' + OUT,
              'HTTP/caller.out.test@' + OUT,
              'HTTP/web.peer.test@' + PEER] });
  });
  t.check(!admitted.length && named.ok, 'precondition: its services admit ' +
          'them by name', JSON.stringify([admitted, named.errors]));
  log.debug("Leaving setUp().");
}

// ---------------------------------------------------------------------------
// P. AN HONEST PARTNER.
// ---------------------------------------------------------------------------
async function honestSection(t) {
  log.debug("Entering honestSection().");
  t.log.info('=== P. an honest partner ===');
  const sid = SID[OUT];
  const forest = { domains: [{ sid: sid, dnsName: 'out.test',
                               netbiosName: 'OUT' }] };
  const records = [
    ['external', {}], ['external, its SID known', { partnerSid: sid }],
    ['quarantined', { attributes: ['quarantined'] }],
    ['quarantined, its SID known',
     { attributes: ['quarantined'], partnerSid: sid }],
    ['cross-forest', { attributes: ['forest-transitive'], partnerSid: sid,
                       forestTrustInfo: forest }],
    ['treated as external', { attributes: ['forest-transitive',
                                           'treat-as-external'] }],
    ['privileged identity management', { attributes: ['forest-transitive',
      'treat-as-external', 'pim-trust'] }],
    ['within the forest', { attributes: ['within-forest'],
                            partnerSid: sid }],
    ['non-transitive', { attributes: ['non-transitive'] }],
    ['cross-organization', { attributes: ['cross-organization'] }]];
  let n = 0;
  for (const row of records) {
    n += 1;
    const set = record(row[1]);
    const got = [await plain({}), await self({ client: 'visitor@' + OUT }),
                 await proxy({})];
    t.check(set.ok && got.every(function (r) {
      return r.ok && r.client.name.join('/') === 'visitor' && r.realm === OUT;
    }), 'P1.' + n + '. a trust record that is ' + row[0] + ': its visitor ' +
        'is served, by S4U2Self and S4U2Proxy too',
            JSON.stringify([set.errors || 'ok'].concat(got.map(say))));
  }
  record();
  const forms = [
    ['P2. as Active Directory writes it, a canonicalized logon name and ' +
     'UPN of its own', { effective: 'visitor.person',
                         upn: 'visitor@mail.out.test' }, 'visitor@' + OUT],
    ['P3. as MIT writes it: neither logon information nor a UPN',
     { mit: true }, 'visitor@' + OUT],
    ['P4. as an Iya-STS of release 1.2.0 writes it: the bare name, for ' +
     'S4U2Self too', {}, 'visitor']];
  for (const row of forms) {
    const older = row[2] === 'visitor';
    const list = older ? undefined
      : { s4u2proxyTarget: TARGET.name.join('/'),
          transitedServices: ['HTTP/front.out.test@' + OUT] };
    const got = [await plain(row[1]),
      await self(Object.assign({}, row[1], { client: row[2] })),
      await proxy(Object.assign({}, row[1], { list: list }),
                  { first: older })];
    t.check(got.every(function (r) {
      return r.ok && r.client.name.join('/') === 'visitor';
    }), row[0], JSON.stringify(got.map(say)));
    if (got[1].ok) {
      const seen = await opened(got[1], FRONT);
      t.equal(seen.client && seen.client.name, 'visitor', row[0].slice(0, 3) +
              'b. and the ticket the service gets names its client as the ' +
              'account ([MS-PAC] 2.7)');
    }
  }
  const service = await plain({ person: 'HTTP/caller.out.test', mit: true,
                                client: 'HTTP' }, { cname: CALLER });
  const whole = await plain({ person: 'HTTP/caller.out.test', mit: true },
                            { cname: CALLER });
  t.check(service.ok && whole.ok, 'P5. a service of the partner\'s, named ' +
          'whole, and by its first component as release 1.2.0 writes it',
          say(service) + ', ' + say(whole));
  const asks = await ticket(CALLER, OUT, { person: 'HTTP/caller.out.test',
                                           mit: true, client: 'HTTP' });
  const referred = await wire.tgsExchange(T, asks, CALLER, HOME, {
    padata: [await wire.paForUser(asks, 'alice', HOME)] });
  t.check(referred.ok && referred.sname.name.join('/') === 'krbtgt/' + OUT,
          'P6. and that service asks S4U2Self here for alice@' + HOME,
          say(referred));
  const third = await plain({ realm: THIRD }, { crealm: THIRD });
  const thirdSelf = await self({ realm: THIRD, client: 'visitor@' + THIRD },
                               { personRealm: THIRD });
  t.check(third.ok && refused(thirdSelf, 12, /krb5S4uSelfRealm/),
          'P7. a person of a realm behind the partner\'s: served, and in ' +
          'S4U2Self the policy\'s to decide', say(third) + ', ' +
          say(thirdSelf));
  const bare = await plain(null);
  t.check(bare.ok, 'P8. a ticket with no PAC is served as before', say(bare));
  const own = [{ s4u2proxyTarget: 'HTTP/first.out.test', transitedServices:
                 ['HTTP/zero.out.test', 'HTTP/front.out.test@' + OUT] },
               { s4u2proxyTarget: 'HTTP/first.out.test@' + OUT,
                 transitedServices: ['HTTP/front.out.test@' + OUT] },
               { s4u2proxyTarget: 'http/RBCD.home.test@home.test',
                 transitedServices: ['HTTP/front.out.test@' + OUT] }];
  for (let i = 0; i < own.length; i++) {
    const r = await proxy({ list: own[i] });
    t.check(r.ok, 'P9.' + (i + 1) + '. evidence delegated to ' +
            own[i].s4u2proxyTarget + ' ([MS-SFU] 3.2.5.2.4)', say(r));
  }
  log.debug("Leaving honestSection().");
}

// ---------------------------------------------------------------------------
// N. WHOM THE PAC NAMES.
// ---------------------------------------------------------------------------
async function nameSection(t) {
  log.debug("Entering nameSection().");
  t.log.info('=== N. whom the PAC names ===');
  const not = /does not name|does not say|not of the sign-in|names the domain/;
  const wrong = [
    ['N1. no client information', { client: null }],
    ['N2. another person of the partner\'s', { person: 'guest' }],
    ['N3. a person of ' + PEER, { person: 'alice', realm: PEER,
                                  sid: SID[OUT] }],
    ['N4. another realm beside the name', { client: 'visitor@' + PEER }],
    ['N5. another sign-in', { clientId: new Date(Date.now() - 86400000) }],
    ['N6. a DNS domain of a realm served here', { domain: 'peer.test' }],
    ['N7. a UPN in a realm served here', { upn: 'alice@Peer.Test' }],
    ['N8. a UPN in a realm whose Kerberos is off', { upn: 'a@idle.test' }],
    ['N9. a DNS domain not the client\'s', { domain: THIRD }],
    ['N10. the name in another case', { client: 'Visitor' }]];
  for (const row of wrong) {
    const got = [await plain(row[1]), await proxy(row[1])];
    t.check(got.every(function (r) {
      return refused(r, 12, not);
    }), row[0] + ' is refused, as evidence too (STS-KRB-0284)',
            JSON.stringify(got.map(say)));
  }
  const selfRows = [
    ['N11. the bare name of a person of a realm behind the partner\'s',
     { realm: THIRD }, { personRealm: THIRD }],
    ['N12. another sign-in, in the bare form',
     { clientId: new Date(Date.now() - 86400000) }, {}],
    ['N13. a DNS domain of a realm served here',
     { client: 'visitor@' + OUT, domain: HOME }, {}],
    ['N14. a person of a realm served here',
     { client: 'alice@' + PEER, person: 'alice', realm: PEER },
     { person: 'alice', personRealm: PEER }]];
  for (const row of selfRows) {
    const r = await self(row[1], row[2]);
    t.check(!r.ok && (r.error.code === 12 ? not.test(r.error.eText)
                                          : r.error.code === 28),
            row[0] + ' is refused in S4U2Self', say(r));
  }
  const first = [await plain({ person: 'visitor', client: 'vis' }),
    await plain({ client: 'HTTP', mit: true },
                { cname: CALLER, crealm: THIRD })];
  t.check(first.every(function (r) {
    return refused(r, 12, not);
  }), 'N15. a first component stands for nobody but a service of the ' +
      'partner\'s own realm', JSON.stringify(first.map(say)));
  const minted = [];
  for (const row of [['visitor', 'visitor'], ['visitor', 'visitor@' + OUT],
                     ['visitor', 'alice'], ['visitor', 'visitor@' + PEER]]) {
    const key = { etype: 18, key: kcrypto.randomBytes(32) };
    const bytes = await pacOf({ person: row[0], client: row[1] }, new Date(),
                              key);
    const m = await inRealm(HOME, function () {
      return kdc.mintTicket({ client: { name: [row[0]], realm: OUT },
        service: { name: WEB.name }, carriedPac: bytes });
    });
    minted.push(m.ok ? 'minted' : m.errorCode);
  }
  t.equal(JSON.stringify(minted), JSON.stringify(['minted', 'minted',
    'STS-KRB-0284', 'STS-KRB-0284']), 'N16. and no ticket is minted around ' +
          'a PAC that names somebody else');
  log.debug("Leaving nameSection().");
}

// ---------------------------------------------------------------------------
// S. SIDS OF A REALM SERVED HERE, whatever the trust record says.
// ---------------------------------------------------------------------------
async function sidSection(t) {
  log.debug("Entering sidSection().");
  t.log.info('=== S. SIDs of a realm served here ===');
  const setups = [{}, { partnerSid: SID[OUT] },
    { attributes: ['quarantined'] },
    { attributes: ['quarantined'], partnerSid: SID[OUT] },
    { attributes: ['within-forest'] },
    { attributes: ['forest-transitive', 'treat-as-external', 'pim-trust'] }];
  let n = 0;
  for (const fields of setups) {
    n += 1;
    const set = record(fields);
    const label = JSON.stringify(fields.attributes || []) +
      (fields.partnerSid ? ' with its SID' : '');
    const got = [];
    for (const sid of [SID[HOME], SID[PEER], SID[IDLE], 'S-1-5-32']) {
      got.push(await plain({ sid: sid }), await proxy({ sid: sid }));
    }
    t.check(set.ok && got.every(function (r) {
      return refused(r, 12, /may not cross/);
    }), 'S1.' + n + '. ' + label + ': a logon domain of a realm served ' +
        'here, on or off, or of no domain, is refused (STS-KRB-0239)',
            JSON.stringify(got.map(say)));
    const extra = [SID[HOME] + '-1104', SID[PEER] + '-512',
                   SID[PEER] + '-1104', SID[IDLE] + '-1104', 'S-1-5-32-544',
                   'S-1-5-9'];
    const r = await plain({ extra: extra.concat([SID[OUT] + '-1300']),
                            resource: SID[PEER] });
    const seen = r.ok ? await opened(r, WEB) : null;
    const kept = seen ? (seen.logon.extraSids || []).map(function (one) {
      return one.text;
    }) : [say(r)];
    t.check(!!seen && !extra.some(function (sid) {
      return kept.indexOf(sid) !== -1 &&
        !(sid === 'S-1-5-9' && n === 5);
    }) && (n === 3 || kept.indexOf(SID[OUT] + '-1300') !== -1) &&
            !(seen.logon.resourceGroups || []).length,
            'S2.' + n + '. ' + label + ': an extra SID and a resource group ' +
            'of one are taken out, and the partner\'s own stay unless it is ' +
            'quarantined with no SID recorded',
            JSON.stringify(kept));
  }
  record();
  log.debug("Leaving sidSection().");
}

// ---------------------------------------------------------------------------
// L. THE DELEGATION LIST.
// ---------------------------------------------------------------------------
async function listSection(t) {
  log.debug("Entering listSection().");
  t.log.info('=== L. the delegation list ===');
  const target = TARGET.name.join('/');
  const front = 'HTTP/front.out.test@' + OUT;
  const lists = [
    ['L1. a service of ' + PEER, target, ['HTTP/web.peer.test@' + PEER, front]],
    ['L2. in another case', target, ['http/WEB.peer.test@Peer.Test']],
    ['L3. with no realm written', target, ['HTTP/web.peer.test']],
    ['L4. of this realm', target, ['HTTP/web.home.test@' + HOME]],
    ['L5. of a realm whose Kerberos is off', target,
     ['HTTP/web.idle.test@' + IDLE]],
    ['L6. delegated to another service of this realm', 'HTTP/web.home.test',
     [front]],
    ['L7. delegated to one of ' + PEER, 'HTTP/web.peer.test@' + PEER,
     [front]],
    ['L8. delegated to the service asked for, of another realm', target +
     '@' + PEER, [front]]];
  for (const row of lists) {
    const list = { s4u2proxyTarget: row[1], transitedServices: row[2] };
    const got = [await proxy({ list: list }),
                 await plain({ list: Object.assign({}, list, row[1] === target
                   ? { s4u2proxyTarget: WEB.name.join('/') }
                   : { s4u2proxyTarget: 'HTTP/other.home.test' }) })];
    t.check(got.every(function (r) {
      return refused(r, 12, /delegation list|was delegated to/);
    }), row[0] + ' is refused (STS-KRB-0285)', JSON.stringify(got.map(say)));
  }
  const own = await plain({ list: { s4u2proxyTarget: WEB.name.join('/'),
                                    transitedServices: [front] } });
  const seen = own.ok ? await opened(own, WEB) : {};
  t.check(own.ok && !seen.list, 'L9. a list of the partner\'s own services ' +
          'in a ticket that is not evidence is not passed on: this realm ' +
          'verified no such delegation', say(own) + ' ' +
          JSON.stringify(seen.list || null));
  const chain = await proxy({ list: { s4u2proxyTarget: 'HTTP/first.out.test',
    transitedServices: ['HTTP/zero.out.test@' + OUT] } });
  const after = chain.ok ? await opened(chain, TARGET) : {};
  t.equal(JSON.stringify(after.list && [after.list.s4u2proxyTarget,
                                        after.list.transitedServices]),
          JSON.stringify([target, ['HTTP/zero.out.test@' + OUT, front]]),
          'L10. in evidence it is, and the service that asked here, which ' +
          'this realm verified, is written last');
  log.debug("Leaving listSection().");
}

// ---------------------------------------------------------------------------
// R. A RECORD THAT CALLS A REALM OF THIS SERVICE SOMEBODY ELSE'S.
// ---------------------------------------------------------------------------
async function recordSection(t) {
  log.debug("Entering recordSection().");
  t.log.info('=== R. an external record with a realm\'s name ===');
  const add = function (name) {
    return inRealm(HOME, function () {
      return trusts.add({ partnerRealm: name, type: 'external',
        attributes: [], incoming: { password: SHARED }, outgoing: null });
    });
  };
  const answers = [PEER, 'peer.test', IDLE, 'Idle.Test'].map(function (name) {
    const got = add(name);
    inRealm(HOME, function () {
      return trusts.remove(name);
    });
    return got.ok ? 'written' : got.errors[0].code;
  });
  t.equal(JSON.stringify(answers), JSON.stringify(['STS-KRB-0214',
    'STS-KRB-0214', 'STS-KRB-0214', 'STS-KRB-0214']), 'R1. a realm of this ' +
          'service is no external partner, in any spelling, its Kerberos on ' +
          'or off');
  // The other order: the record first, the realm afterwards.
  const LATER = 'LATER.TEST';
  const first = add(LATER);
  const before = await plain({ person: 'alice', realm: LATER, sid: SID[OUT] },
                             { cname: ALICE, issuer: LATER, crealm: LATER });
  IDS[LATER] = 'pt-later';
  realms.remove(IDS[LATER]);
  const made = realms.create({ id: IDS[LATER], name: IDS[LATER],
    description: 'Created by ' + __filename,
    overrides: { 'krb5.realm': LATER, 'krb5.enabled': 'true',
                 'krb5.domainSid': 'S-1-5-21-9001-9002-9003' } });
  const after = await plain({ person: 'alice', realm: LATER, sid: SID[OUT] },
                            { cname: ALICE, issuer: LATER, crealm: LATER });
  const kinds = inRealm(HOME, function () {
    return trusts.health(trusts.get(LATER)).map(function (one) {
      return one.kind;
    });
  });
  t.check(first.ok && before.ok && made.ok && !after.ok,
          'R2. a realm made afterwards with the name of a partner answers ' +
          'for its own people, and the partner no longer does',
          JSON.stringify([first.errors, say(before), made.errors,
                          say(after)]));
  t.check(kinds.indexOf('partnerServed') !== -1,
          'R3. and the record says why it is not used',
          JSON.stringify(kinds));
  const off = inRealm(HOME, function () {
    return [trusts.setEnabled(LATER, false), trusts.setEnabled(LATER, true),
            trusts.remove(LATER)];
  });
  t.check(off[0].ok && !off[1].ok && off[2].ok,
          'R4. it can be disabled and removed, and not enabled again',
          JSON.stringify(off.map(function (one) {
            return one.errors || 'ok';
          })));
  realms.remove(IDS[LATER]);
  const spoken = inRealm(HOME, function () {
    return trusts.outsideVoucher(OUT, ['idle.test']);
  });
  t.equal(spoken && spoken.code, 'STS-KRB-0228', 'R5. nor does a partner ' +
          'answer for a realm whose Kerberos is off');
  log.debug("Leaving recordSection().");
}

// ---------------------------------------------------------------------------
// O. THE ORDER OF THE CHECKS, AND THE PATH A TICKET RECORDS.
// ---------------------------------------------------------------------------
async function orderSection(t) {
  log.debug("Entering orderSection().");
  t.log.info('=== O. the path of an S4U2Self request ===');
  const held = function (name) {
    return inRealm(HOME, function () {
      const got = principals.find([name], HOME);
      return !!got;
    });
  };
  const nobody = 'neverbefore';
  const r = await self({ person: 'visitor' }, { person: nobody,
                                               personRealm: HOME });
  t.check(refused(r, 28, /./) && !held(nobody),
          'O1. a request whose path is refused creates nobody',
          say(r) + ', ' + (held(nobody) ? 'created' : 'not created'));
  const typed = await proxy({}, { transitedType: 2,
                                  transited: new Uint8Array([65, 66]) });
  t.check(refused(typed, 28, /transited field is of type 2/),
          'O2. evidence whose transited is in an encoding not read here is ' +
          'refused, as a ticket\'s is (STS-KRB-0228)', say(typed));
  const got = await self({ client: 'visitor@' + OUT });
  const seen = got.ok ? await opened(got, FRONT) : null;
  t.check(!!seen && seen.part.transited.contents.length === 0 &&
          got.flagNames.indexOf('transited-policy-checked') !== -1,
          'O3. a ticket from S4U2Self records the person\'s own path, ' +
          'checked', say(got));
  log.debug("Leaving orderSection().");
}

// ---------------------------------------------------------------------------
// K. A TRUST-REALM RECORD AND THE KEY THE PARTNER REALM HOLDS.
// ---------------------------------------------------------------------------
async function keySection(t) {
  log.debug("Entering keySection().");
  t.log.info('=== K. a trust-realm record, and the partner realm\'s key ===');
  const OTHER = 'another inter-realm trust password';
  const own = { person: 'alice', realm: PEER };
  const from = { cname: ALICE, issuer: PEER, crealm: PEER };
  const trust = function (where, partner, fields) {
    return inRealm(where, function () {
      trusts.remove(partner);
      return trusts.add(Object.assign({ partnerRealm: partner,
        type: 'trust-realm', partnerTrustRealm: IDS[partner], attributes: [],
        incoming: { password: SHARED }, outgoing: { password: SHARED } },
        fields || {}));
    });
  };
  const forget = function (where, partner) {
    return inRealm(where, function () {
      return trusts.remove(partner);
    });
  };
  const made = function () {
    return ticket(ALICE, PEER, own, { issuer: PEER });
  };
  const show = function (tgt) {
    return wire.tgsExchange(T, tgt, WEB, HOME);
  };
  const no = function (r) {
    return refused(r, 28, /holds no such key for this realm/);
  };
  inRealm(PEER, function () {
    return principals.findOrCreateUser(['alice'], PEER);
  });
  const crossed = async function () {
    const back = await self(own, Object.assign({}, from, { cname: FRONT,
      person: 'alice', personRealm: PEER }));
    const evidence = await ticket(ALICE, PEER, own, { issuer: PEER });
    const front = await ticket({ type: 3, name: ['HTTP', 'web.peer.test'] },
      PEER, { person: 'HTTP/web.peer.test', realm: PEER, client: 'HTTP' },
      { issuer: PEER });
    const across = await wire.tgsExchange(T, front, TARGET, HOME, {
      kdcOptions: [msgs.KDC_OPTION.CNAME_IN_ADDL_TKT],
      additionalTickets: [evidence.ticket],
      padata: [wire.paPacOptionsRbcd()] });
    return [await show(await made()), back, across];
  };
  const alone = trust(HOME, PEER);
  const allowed = inRealm(HOME, function () {
    return [['frontend', 'krb5S4uSelfRealm', PEER],
            ['rbcd', 'appAllowedToActOnBehalfOf',
             'HTTP/web.peer.test@' + PEER]].map(function (one) {
      return applications.updateApplication('HTTP/' + one[0] + '.home.test@' +
        HOME, { attribute: one[1], mode: 'add', value: one[2],
                actor: 'tests/kerberos_partner_tickets.js' });
    });
  });
  t.check(allowed.every(function (one) {
    return one.ok;
  }), 'precondition: the services of ' + HOME + ' admit ' + PEER +
          '\'s people and front end', JSON.stringify(allowed));
  let got = await crossed();
  t.check(alone.ok && got.every(no), 'K1. a record written in ' + HOME +
          ' alone: no ticket under its key is taken for ' + PEER + '\'s, in ' +
          'any of the three flows (STS-KRB-0286)',
          JSON.stringify([alone.errors].concat(got.map(say))));
  let kinds = inRealm(HOME, function () {
    return trusts.health(trusts.get(PEER));
  });
  t.check(kinds.some(function (one) {
    return one.kind === 'unpaired' && /not accepted/.test(one.text);
  }), 'K2. and the trusts page says so', JSON.stringify(kinds));
  trust(PEER, HOME, { incoming: { password: OTHER },
                      outgoing: { password: OTHER } });
  got = await crossed();
  t.check(got.every(no), 'K3. nor where ' + PEER + ' holds another key',
          JSON.stringify(got.map(say)));
  kinds = inRealm(HOME, function () {
    return trusts.health(trusts.get(PEER));
  });
  t.check(kinds.some(function (one) {
    return one.kind === 'keysDiffer';
  }), 'K4. which the trusts page says too', JSON.stringify(kinds));
  trust(PEER, HOME);
  got = await crossed();
  t.check(got.every(function (one) {
    return one.ok && one.client.name.join('/') === 'alice';
  }), 'K5. both halves written by hand with one password are a genuine ' +
          'pair, in all three', JSON.stringify(got.map(say)));
  // Rotations, with a ticket under way.
  let away = await made();
  const turn = function (where, partner, input) {
    return inRealm(where, function () {
      return trusts.rotateKey(partner, input);
    });
  };
  let turned = turn(PEER, HOME, { side: 'outgoing', generate: true });
  let r = await show(away);
  t.check(turned.ok && r.ok, 'K6. ' + PEER + ' rotates its outgoing key ' +
          'alone: a ticket under way is still taken',
          JSON.stringify(turned.errors || 'ok') + ' ' + say(r));
  realms.setOverride(IDS[PEER], 'krb5.trustKeyGraceSeconds', '1');
  await new Promise(function (resolve) {
    setTimeout(resolve, 1500);
  });
  r = await show(away);
  realms.clearOverride(IDS[PEER], 'krb5.trustKeyGraceSeconds');
  t.check(no(r), 'K7. for as long as ' + PEER + ' keeps the key, and no ' +
          'longer', say(r));
  forget(PEER, HOME);
  forget(HOME, PEER);
  const paired = inRealm(HOME, function () {
    return trusts.pair(IDS[PEER], { attributes: [], generate: true });
  });
  got = [await show(await made())];
  away = await made();
  turned = turn(HOME, PEER, { mirror: true, generate: true });
  got.push(await show(away), await show(await made()));
  t.check(paired.ok && turned.ok && got.every(function (one) {
    return one.ok;
  }), 'K8. a pair, and a rotation of both sides with a ticket under way',
          JSON.stringify([paired.errors, turned.errors]
            .concat(got.map(say))));
  inRealm(PEER, function () {
    return trusts.setEnabled(HOME, false);
  });
  r = await show(away);
  inRealm(PEER, function () {
    return trusts.setEnabled(HOME, true);
  });
  t.check(r.ok, 'K9. ' + PEER + ' disabling its record refers nobody more, ' +
          'and what it issued before is its own', say(r));
  // What cannot be read is not absent.
  const held = inRealm(PEER, function () {
    return Array.from(directory.entries.values()).filter(function (one) {
      return String(one.dn).toLowerCase()
        .indexOf('cn=home.test,ou=kerberostrusts,') === 0;
    })[0];
  });
  const keys = Object.keys(held.attributes).filter(function (name) {
    return name.toLowerCase() === 'stskrb5trustkeys';
  })[0];
  const kept = held.attributes[keys];
  held.attributes[keys] = ['not JSON'];
  r = await show(away);
  held.attributes[keys] = kept;
  t.check(refused(r, 29, /try again/), 'K10. a record of ' + PEER + '\'s ' +
          'that cannot be read is "try again"', say(r));
  t.check((await show(away)).ok, 'K10b. and is taken when it can be again');
  realms.setOverride(IDS[PEER], 'krb5.enabled', 'false');
  r = await show(away);
  realms.setOverride(IDS[PEER], 'krb5.enabled', 'true');
  t.check(refused(r, 29, /./), 'K11. ' + PEER + ' with its Kerberos off: ' +
          '"try again", as before', say(r));
  await pairSection(t, { made: made, show: show, no: no, trust: trust,
                         forget: forget, crossed: crossed });
  // A realm the record names that is gone by the time it is asked (found
  // once, for the record's name, and not again): "try again", and no other
  // realm is asked in its place.
  const asked = await inRealm(HOME, async function () {
    const held = principals.find(['krbtgt', HOME], PEER);
    const key = await principals.longTermKey(held, 18);
    const realmsGet = realms.get;
    let lookups = 0;
    realms.get = function (id) {
      lookups += id === IDS[PEER] ? 1 : 0;
      return id === IDS[PEER] && lookups > 1 ? undefined :
        realmsGet.apply(realms, arguments);
    };
    try {
      return await trusts.partnerHolds(held, 18, held.kvno, key);
    } finally {
      realms.get = realmsGet;
    }
  });
  t.check(!!asked && asked.kdc === 29 && asked.code === 'STS-KRB-0272',
          'K12b. a partner realm that cannot be found is "try again" ' +
          '(STS-KRB-0272)', JSON.stringify(asked));
  realms.remove(IDS[PEER]);
  r = await show(away);
  t.check(!r.ok, 'K12. ' + PEER + ' removed: refused', say(r));
  log.debug("Leaving keySection().");
}

// ---------------------------------------------------------------------------
// K13-K15. PAIR GIVES BOTH REALMS NEW KEYS, A TICKET THAT DOES NOT DECRYPT
// IS ANSWERED ONE WAY, AND ONE NAME IS ONE RECORD (#3440). Run inside
// keySection(), whose helpers it is given, while HOME and PEER are paired.
// ---------------------------------------------------------------------------
async function pairSection(t, k) {
  log.debug("Entering pairSection().");
  t.log.info('=== K13. Pair, and a ticket that does not decrypt ===');
  const alice = function (one) {
    return one.ok && one.client.name.join('/') === 'alice';
  };
  // HOME's current incoming key for PEER, as the KDC opens tickets with it.
  // HOME's key for one direction of the trust: incoming (krbtgt/HOME@PEER)
  // by default, or outgoing (krbtgt/PEER@HOME).
  const keyOf = function (outgoing) {
    log.debug("Entering keyOf().");
    log.debug("Leaving keyOf().");
    return inRealm(HOME, async function () {
      const held = outgoing ? principals.find(['krbtgt', PEER], HOME)
                            : principals.find(['krbtgt', HOME], PEER);
      return Buffer.from(await principals.longTermKey(held, 18))
        .toString('base64');
    });
  };
  const kvnoOf = function () {
    log.debug("Entering kvnoOf().");
    log.debug("Leaving kvnoOf().");
    return inRealm(HOME, function () {
      return trusts.get(PEER).incoming.kvno;
    });
  };
  const pairFrom = function (input) {
    log.debug("Entering pairFrom().");
    log.debug("Leaving pairFrom().");
    return inRealm(HOME, function () {
      return trusts.mirror(PEER, input);
    });
  };
  const health = function () {
    log.debug("Entering health().");
    log.debug("Leaving health().");
    return inRealm(HOME, function () {
      return trusts.health(trusts.get(PEER)).map(function (one) {
        return one.kind;
      });
    });
  };
  // A TICKET THAT DOES NOT DECRYPT: a TGS-REQ's, and S4U2Proxy evidence
  // beside a front end of OUT's. The KRB-ERROR, its e-text and the code
  // the KDC recorded, which is never sent.
  const codes = [];
  const W = {
    label: 'in-process, the refusal kept',
    send: async function (bytes) {
      log.debug("Entering send().");
      const reply = await kdc.handleMessage(bytes);
      const refusal = kdc.refusalOf(reply);
      codes.push(refusal ? refusal.code : '');
      log.debug("Leaving send().");
      return reply;
    }
  };
  const junked = function (r) {
    log.debug("Entering junked().");
    r.ticket.encPart.cipher = kcrypto.randomBytes(
      r.ticket.encPart.cipher.length);
    log.debug("Leaving junked().");
    return r;
  };
  const junk = async function () {
    log.debug("Entering junk().");
    codes.length = 0;
    const tgs = await wire.tgsExchange(W, junked(await k.made()), WEB, HOME);
    const own = await ticket(THEIRS, OUT, { person: 'HTTP/front.out.test',
      mit: true, client: 'HTTP/front.out.test' });
    const evidence = junked(await ticket(ALICE, PEER,
      { person: 'alice', realm: PEER }, { issuer: PEER }));
    const s4u = await wire.tgsExchange(W, own, TARGET, HOME, {
      kdcOptions: [msgs.KDC_OPTION.CNAME_IN_ADDL_TKT],
      additionalTickets: [evidence.ticket],
      padata: [wire.paPacOptionsRbcd()] });
    log.debug("Leaving junk().");
    return [tgs, s4u].map(function (r, i) {
      return { kdc: r.ok ? 0 : r.error.code,
               eText: r.ok ? '' : String(r.error.eText || ''),
               code: codes[i] || '' };
    });
  };
  // HOME's record written alone, with a password.
  k.forget(PEER, HOME);
  const unpaired = await junk();
  const lone = k.trust(HOME, PEER);
  const known = await k.made();
  const knownKey = await keyOf();
  const first = pairFrom();
  const now = await keyOf();
  const nowOut = await keyOf(true);
  t.check(lone.ok && first.ok && first.created === true && !first.shown &&
          now !== knownKey && nowOut !== knownKey && now !== nowOut,
          'K13a. ' + HOME + '\'s record written alone with a password, ' +
          'then Pair: both realms get new generated keys, none of them the ' +
          'password\'s, and the answer carries no key',
          JSON.stringify(first.errors || 'ok'));
  let r = await k.show(known);
  t.check(k.no(r), 'K13b. a ticket under that password is refused ' +
          '(STS-KRB-0286)', say(r));
  let got = await k.crossed();
  t.check(got.every(alice), 'K13c. one under the new keys is accepted, in ' +
          'all three flows', JSON.stringify(got.map(say)));
  let kinds = health();
  t.check(kinds.indexOf('paired') !== -1 &&
          kinds.indexOf('keysDiffer') === -1, 'K13d. and the trusts page ' +
          'says the two are paired', JSON.stringify(kinds));
  // Pair again, with a ticket under way.
  const away = await k.made();
  const again = pairFrom();
  got = [await k.show(away), await k.show(await k.made())];
  const nowAgain = await keyOf();
  t.check(again.ok && again.created === false && !again.shown &&
          nowAgain !== now &&
          got.every(alice), 'K13e. Pair where both hold a record gives ' +
          'both new keys again; a ticket under way is still taken for the ' +
          'grace, and one under the new keys is',
          JSON.stringify([again.errors || 'ok'].concat(got.map(say))));
  const kvno = kvnoOf();
  const password = pairFrom({ keySource: 'password', password: SHARED });
  t.check(!password.ok && password.errors[0].code === 'STS-KRB-0287' &&
          kvnoOf() === kvno, 'K13f. Pair takes no password, and changes ' +
          'nothing (STS-KRB-0287)', JSON.stringify(password.errors));
  // Two Pairs and a mirrored rotation from the other side, at once.
  const acts = [function () {
    return pairFrom();
  }, function () {
    return pairFrom();
  }, function () {
    return inRealm(PEER, function () {
      return trusts.rotateKey(HOME, { mirror: true, generate: true });
    });
  }];
  const raced = await Promise.all(acts.map(function (act) {
    return Promise.resolve().then(act);
  }));
  kinds = health();
  r = await k.show(await k.made());
  t.check(raced.every(function (one) {
    return one.ok;
  }) && kinds.indexOf('keysDiffer') === -1 && alice(r),
          'K13g. two Pairs and a rotation at once leave both realms with ' +
          'one set of keys', JSON.stringify(raced.map(function (one) {
            return one.errors || 'ok';
          }).concat([kinds, say(r)])));
  const paired = await junk();
  t.check(JSON.stringify(unpaired) === JSON.stringify(paired) &&
          unpaired[0].kdc === 31 && unpaired[0].code === 'STS-KRB-0029' &&
          unpaired[1].code === 'STS-KRB-0009',
          'K14. a ticket and S4U2Proxy evidence that do not decrypt get ' +
          'one answer and one code whether ' + PEER + ' holds a record ' +
          'for ' + HOME + ' or not', JSON.stringify([unpaired, paired]));
  const spelled = inRealm(HOME, function () {
    return trusts.add({ partnerRealm: PEER.toLowerCase(),
      incoming: { generate: true } });
  });
  t.check(!spelled.ok && spelled.errors.some(function (one) {
    return one.code === 'STS-KRB-0215';
  }), 'K15. no second record whose name differs only in case ' +
          '(STS-KRB-0215)', JSON.stringify(spelled.errors));
  log.debug("Leaving pairSection().");
}

async function run(t) {
  log.debug("Entering run().");
  t.check(!!config.value('krb5.enabled'), 'precondition: Kerberos is on');
  setUp(t);
  try {
    await honestSection(t);
    await nameSection(t);
    await sidSection(t);
    await listSection(t);
    await recordSection(t);
    await orderSection(t);
    await keySection(t);
  } finally {
    Object.keys(IDS).forEach(function (name) {
      realms.remove(IDS[name]);
    });
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'kerberos_partner_tickets',
  describe: 'tickets from a Kerberos partner of another service (#3440): the ' +
            'forms an honest one writes, whom its PAC names, the SIDs and ' +
            'the delegation list it may carry, and which realms it may be',
  run: run
};
