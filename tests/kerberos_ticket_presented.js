// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
// File: kerberos_ticket_presented.js
// ===========================================================================
// WHEN A PRESENTED KERBEROS TICKET IS REFUSED FOR ITS TIME.
//
//   A. A SIGN-OUT REACHES THIS SERVICE'S OWN ACCEPTOR: a service ticket
//      authenticated before the sign-out is refused KDC_ERR_TGT_REVOKED (20),
//      again when it is presented again, and takes no place in the replay
//      cache; one from a new AS exchange is accepted, and the old one stays
//      refused after it. Another person's ticket, `logout.kerberosSignOut`
//      off, and the development-only undo each leave a ticket accepted.
//   B. A TICKET THAT HAS NOT STARTED is KRB_AP_ERR_TKT_NYV (33) at the
//      acceptor: a start ahead by more than the skew, no start and an
//      authtime ahead, the INVALID flag. One ahead by less is accepted.
//      What counts is when the ticket was ISSUED: one a service got in the
//      person's name carries the service's own authtime, and is accepted when
//      it was issued after the sign-out.
//   D. A SERVICE CANNOT GO ON ACTING FOR SOMEBODY WHO SIGNED OUT: an S4U2Proxy
//      whose evidence ticket was issued before the sign-out is refused 20,
//      whether the person obtained that ticket or the service did (S4U2Self).
//      Evidence issued after it is accepted, though the service's own sign-in
//      is older than the sign-out.
//   C. THE KDC HOLDS A TGT, AND USER-TO-USER'S ADDITIONAL TICKET, TO THE SAME.
//
// IN PROCESS because this KDC issues no postdated or INVALID ticket, so each
// one is a genuine ticket opened and sealed again with a key only the inside
// holds. The clock that decides is the acceptor's and the KDC's own.
// ===========================================================================

delete process.env.CONFIG_FILE;

const config = require('../common/config');
require('../common/app');
// The directory, whose entries say who may delegate to whom.
require('../ldap/ldap_server');
const realms = require('../common/realms');
const principals = require('../kerberos/krb5_principals.js');
const kdc = require('../kerberos/krb5_kdc.js');
const krb5Service = require('../kerberos/krb5_service.js');
const kcrypto = require('../kerberos/krb5_crypto.js');
const wire = require('./protocol/krb5_wire.js');

const log = require('bunyan').createLogger({
  name: 'kerberos_ticket_presented', level: process.env.LOG_LEVEL || 'info' });

const msgs = wire.msgs;
const REALM = principals.REALM;
const HOUR = 3600000;
const FRONT_PASSWORD = 'frontend-service-password';
const T = {
  label: 'in-process',
  send: function (bytes) {
    log.debug("Entering send().");
    log.debug("Leaving send().");
    return kdc.handleMessage(bytes);
  }
};

function pause(ms) {
  log.debug("Entering pause().");
  log.debug("Leaving pause().");
  return new Promise(function (resolve) {
    setTimeout(resolve, ms);
  });
}

async function tgtFor(name) {
  log.debug("Entering tgtFor(). " + name);
  const r = await wire.asExchange(T, REALM, name,
    { password: String(config.value('krb5.userPassword')) });
  log.debug("Leaving tgtFor().");
  return r.tgt;
}

function serviceTicket(tgt, opts) {
  log.debug("Entering serviceTicket().");
  log.debug("Leaving serviceTicket().");
  return wire.tgsExchange(T, tgt, { type: msgs.NAME_TYPE.SRV_HST,
    name: krb5Service.SERVICE_PRINCIPAL }, REALM, opts);
}

// The acceptor's answer to a fresh AP-REQ over a ticket: 'ok', or the
// Kerberos error code with this service's own.
async function presented(ticket) {
  log.debug("Entering presented().");
  const r = await krb5Service.accept(
    Buffer.from((await wire.apRequest(ticket)).token), { record: false });
  log.debug("Leaving presented().");
  return r.ok ? 'ok'
    : msgs.readKrbError(r.reply).errorCode + ' ' + r.errorCode;
}

function kdcAnswer(r) {
  log.debug("Entering kdcAnswer().");
  log.debug("Leaving kdcAnswer().");
  return r.ok ? 'ok' : String(r.error && r.error.code);
}

// `held` with its ticket opened by its service's key, altered, sealed again.
async function altered(held, change) {
  log.debug("Entering altered().");
  const enc = held.ticket.encPart;
  const profile = kcrypto.etypeById(enc.etype);
  const usage = kcrypto.KEY_USAGE.KDC_REP_TICKET;
  const key = await principals.longTermKey(
    principals.find(held.ticket.sname.name, REALM), enc.etype);
  const part = msgs.readEncTicketPart(
    await profile.decrypt(key, usage, enc.cipher));
  change(part);
  const ticket = Object.assign({}, held.ticket, {
    encPart: Object.assign({}, enc, {
      cipher: await profile.encrypt(key, usage,
                                    msgs.encEncTicketPart(part)) }) });
  delete ticket.raw;
  log.debug("Leaving altered().");
  return Object.assign({}, held, { ticket: ticket });
}

function ahead(ms) {
  log.debug("Entering ahead().");
  log.debug("Leaving ahead().");
  return new Date(Math.floor((Date.now() + ms) / 1000) * 1000);
}

async function signedOut(t, name, other) {
  log.debug("Entering signedOut().");
  const old = await serviceTicket(await tgtFor(name));
  const theirs = await serviceTicket(await tgtFor(other));
  t.check(await presented(old) === 'ok',
          'A0. precondition: the ticket is accepted before the sign-out');
  // An authtime in the sign-out's own second is older than it by the rule;
  // the pause keeps the undo case below apart from that one.
  await pause(1100);
  principals.signOut([name], REALM);
  const before = krb5Service.replayCache.size;
  const refused = [await presented(old), await presented(old)];
  t.check(refused.join() === '20 STS-KRB-0280,20 STS-KRB-0280',
          'A1. A SERVICE TICKET FROM BEFORE THE SIGN-OUT IS REFUSED here, ' +
          'each time it is presented', refused.join());
  t.check(krb5Service.replayCache.size === before,
          'A2. and takes no place in the replay cache');
  t.check(await presented(theirs) === 'ok',
          'A3. another person\'s ticket is untouched');
  config.setOverride('logout.kerberosSignOut', false);
  try {
    t.check(await presented(old) === 'ok',
            'A4. with logout.kerberosSignOut off it is accepted');
  } finally {
    config.clearOverride('logout.kerberosSignOut');
  }
  const fresh = await serviceTicket(await tgtFor(name));
  const both = [await presented(fresh), await presented(old)];
  t.check(both.join() === 'ok,20 STS-KRB-0280',
          'A5. after a new sign-in the new ticket is accepted and the old ' +
          'one still refused', both.join());
  const held = await altered(old, function (part) {
    log.debug("Entering issuedSince().");
    part.starttime = principals.signOutBoundary(
      principals.signedOutAt([name], REALM));
    log.debug("Leaving issuedSince().");
  });
  t.check(await presented(held) === 'ok',
          'A5b. a ticket issued since the sign-out is accepted, whatever its ' +
          'authtime: a service that acts for somebody signed in earlier');
  principals.clearSignOut([name], REALM);
  t.check(await presented(old) === 'ok',
          'A6. the development-only undo puts it back into service');
  log.debug("Leaving signedOut().");
}

async function notStarted(t, name) {
  log.debug("Entering notStarted().");
  const tgt = await tgtFor(name);
  const good = await serviceTicket(tgt);
  const skewMs = Number(config.value('krb5.clockSkew')) * 1000;
  const early = function (part) {
    log.debug("Entering early().");
    part.starttime = ahead(HOUR);
    log.debug("Leaving early().");
  };
  const noStart = function (part) {
    log.debug("Entering noStart().");
    delete part.starttime;
    part.authtime = ahead(HOUR);
    log.debug("Leaving noStart().");
  };
  const invalid = function (part) {
    log.debug("Entering invalid().");
    part.flags = (part.flags || []).concat([msgs.TICKET_FLAG.INVALID]);
    log.debug("Leaving invalid().");
  };
  const within = function (part) {
    log.debug("Entering within().");
    part.starttime = ahead(skewMs / 2);
    log.debug("Leaving within().");
  };
  const same = function () {
    log.debug("Entering same().");
    log.debug("Leaving same().");
  };
  const at = [];
  for (const change of [same, within, early, noStart, invalid]) {
    at.push(await presented(await altered(good, change)));
  }
  t.check(at[0] === 'ok' && at[1] === 'ok',
          'B1. a ticket sealed again unchanged, and one starting inside the ' +
          'clock skew, are accepted', at.join());
  t.check(at.slice(2).every(function (one) {
    return one === '33 STS-KRB-0279';
  }), 'B2. a start an hour ahead, no start and an authtime an hour ahead, ' +
      'and INVALID are each KRB_AP_ERR_TKT_NYV', at.join());

  const tgts = [];
  for (const change of [same, within, early, noStart, invalid]) {
    tgts.push(kdcAnswer(await serviceTicket(await altered(tgt, change))));
  }
  t.check(tgts.join() === 'ok,ok,33,33,33',
          'C1. the KDC holds a TGT to the same', tgts.join());
  const u2u = [];
  for (const change of [same, within, early, noStart, invalid]) {
    const additional = (await altered(tgt, change)).ticket;
    u2u.push(kdcAnswer(await wire.tgsExchange(T, tgt, tgt.client, REALM, {
      kdcOptions: [msgs.KDC_OPTION.ENC_TKT_IN_SKEY],
      additionalTickets: [additional] })));
  }
  t.check(u2u.join() === 'ok,ok,33,33,33',
          'C2. and the additional ticket of a user-to-user request',
          u2u.join());
  log.debug("Leaving notStarted().");
}

async function delegated(t, name) {
  log.debug("Entering delegated().");
  const spn = function (host) {
    log.debug("Entering spn().");
    log.debug("Leaving spn().");
    return { type: msgs.NAME_TYPE.SRV_HST,
             name: ['HTTP', host + '.' + REALM.toLowerCase()] };
  };
  const front = (await wire.asExchange(T, REALM,
    spn('frontend').name.join('/'),
    { password: FRONT_PASSWORD })).tgt;
  if (!t.check(!!front, 'D0. precondition: a TGT for the front end')) {
    log.debug("Leaving delegated(). No TGT.");
    return;
  }
  const own = async function () {
    log.debug("Entering own().");
    const got = await wire.tgsExchange(T, await tgtFor(name),
                                       spn('frontend'), REALM);
    log.debug("Leaving own().");
    return got.ticket;
  };
  const inTheirName = async function () {
    log.debug("Entering inTheirName().");
    const got = await wire.tgsExchange(T, front, front.client, REALM, {
      padata: async function () {
        return [await wire.paForUser(front, name, REALM)];
      } });
    log.debug("Leaving inTheirName().");
    return got.ticket;
  };
  const proxied = async function (evidence) {
    log.debug("Entering proxied().");
    const got = await wire.tgsExchange(T, front, spn('backend'), REALM, {
      kdcOptions: [msgs.KDC_OPTION.CNAME_IN_ADDL_TKT],
      additionalTickets: [evidence] });
    log.debug("Leaving proxied().");
    return kdcAnswer(got);
  };
  const before = [await own(), await inTheirName()];
  let said = [await proxied(before[0]), await proxied(before[1])];
  t.check(said.join() === 'ok,ok',
          'D1. precondition: both kinds of evidence are accepted', said.join());
  await pause(1100);
  principals.signOut([name], REALM);
  said = [await proxied(before[0]), await proxied(before[1])];
  t.check(said.join() === '20,20',
          'D2. EVIDENCE FROM BEFORE THE SIGN-OUT IS REFUSED, the person\'s ' +
          'own ticket and the service\'s S4U2Self one', said.join());
  config.setOverride('logout.kerberosSignOut', false);
  try {
    said = [await proxied(before[0]), await proxied(before[1])];
    t.check(said.join() === 'ok,ok',
            'D3. with logout.kerberosSignOut off both are accepted',
            said.join());
  } finally {
    config.clearOverride('logout.kerberosSignOut');
  }
  await pause(1100);
  said = [await proxied(await own()), await proxied(await inTheirName()),
          await proxied(before[0])];
  t.check(said.join() === 'ok,ok,20',
          'D4. evidence issued since is accepted on the front end\'s old ' +
          'TGT, and the old evidence is still refused', said.join());
  log.debug("Leaving delegated().");
}

module.exports = {
  name: 'kerberos_ticket_presented',
  describe: 'a Kerberos ticket from before a sign-out is refused by this ' +
            'service\'s own acceptor, and one that has not started is ' +
            'refused wherever it is presented',
  run: async function (t) {
    log.debug("Entering run().");
    const tag = 'presented-' + process.pid + '-';
    const names = ['a', 'b', 'c', 'd'].map(function (one) {
      return tag + one;
    });
    try {
      await signedOut(t, names[0], names[1]);
      await notStarted(t, names[2]);
      await delegated(t, names[3]);
    } finally {
      names.forEach(function (name) {
        realms.handleFor('krb5.principals').remove('', name + '@' + REALM);
      });
    }
    log.debug("Leaving run().");
  }
};
