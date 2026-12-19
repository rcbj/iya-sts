// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
// File: kerberos_enterprise_names.js
// ===========================================================================
// NT-ENTERPRISE NAMES (#2705; RFC 6806 section 5, [MS-SFU] 2.2.1 and 2.2.2).
//
// An enterprise name is one component, `user@suffix` — a UPN — and MIT's
// `kvno -U user@REALM` and `kinit -E`, and Windows services doing S4U2Self,
// send one. Until #2705 the KDC read the component as a username. Driven
// here through `kdc.handleMessage()` with the suite's own client, in
// development mode:
//
//   A. THE RESOLVER: not an enterprise name, or another realm's, is left
//      alone; a bare name is itself; two components and an empty half are
//      refused (STS-KRB-0273).
//   B. THE AS EXCHANGE (`kinit -E`): a userPrincipalName (any case), the
//      implicit UPN `<username>@<REALM>` and a mail each get a TGT for the
//      PERSON, the canonical name in the reply; an address two people hold
//      is KDC_ERR_PRINCIPAL_NOT_UNIQUE (STS-KRB-0274); a suffix nobody holds
//      and no trust routes is KDC_ERR_C_PRINCIPAL_UNKNOWN (STS-KRB-0273); a
//      suffix a trust routes is KDC_ERR_WRONG_REALM naming the partner in
//      `crealm` (STS-KRB-0276, RFC 6806 section 4).
//   C. S4U2SELF: PA-FOR-USER naming the implicit UPN, forwardable as alice,
//      and the S4U2Proxy after it accepted (what failed in #2705);
//      PA-S4U-X509-USER keyed by the subkey (MIT's `kvno -U`) naming a UPN
//      in another case, the reply's PA-S4U-X509-USER naming the CANONICAL
//      person under a checksum that verifies; a mail; an unknown name
//      refused; a routed suffix referred toward the partner.
//   D. CONCURRENTLY: twelve enterprise S4U2Self requests for three people
//      at once, each answered as its own person.
//
// IN PROCESS because the directory's userPrincipalName is written straight
// onto the entry (an ldapmodify's effect), and the trust record is added
// through the register.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const config = require('../common/config');
require('../common/app');
const ldap = require('../ldap/ldap_server');
const principals = require('../kerberos/krb5_principals.js');
const kdc = require('../kerberos/krb5_kdc.js');
const trusts = require('../kerberos/krb5_trusts');
const wire = require('./protocol/krb5_wire.js');

const log = require('bunyan').createLogger({
  name: 'kerberos_enterprise_names',
  level: process.env.LOG_LEVEL || 'info' });

const msgs = wire.msgs;
const REALM = principals.REALM;
const DOMAIN = REALM.toLowerCase();
const ENTERPRISE = msgs.NAME_TYPE.ENTERPRISE;
const RUN = nodeCrypto.randomBytes(3).toString('hex');
const PAT = 'ent-pat-' + RUN;
const LEE = 'ent-lee-' + RUN;
const DUP_A = 'ent-dupa-' + RUN;
const DUP_B = 'ent-dupb-' + RUN;
const PAT_UPN = 'Pat.' + RUN + '@Corp-' + RUN + '.Test';
const PAT_MAIL = 'pat-' + RUN + '@mail-' + RUN + '.test';
const DUP_MAIL = 'dup-' + RUN + '@mail-' + RUN + '.test';
const PARTNER = 'ENT-' + RUN.toUpperCase() + '.TEST';
const PARTNER_SUFFIX = 'ent-' + RUN + '.test';
const T = {
  label: 'in-process',
  send: function (bytes) {
    log.debug("Entering send().");
    log.debug("Leaving send().");
    return kdc.handleMessage(bytes);
  }
};

function spn(host) {
  log.debug("Entering spn().");
  log.debug("Leaving spn().");
  return { type: 3, name: ['HTTP', host + '.' + DOMAIN] };
}

// A person with the given attributes written onto the entry, as an
// ldapmodify would (`tests/certificate_binding.js`'s arrangement).
function person(name, attributes) {
  log.debug("Entering person(). " + name);
  ldap.createUser(name, { invent: false, attributes: {} });
  const entry = ldap.existingUserEntry(name);
  const stored = entry.stored || entry;
  Object.keys(attributes).forEach(function (key) {
    stored.attributes[key] = [attributes[key]];
  });
  log.debug("Leaving person().");
}

function refused(r, code) {
  log.debug("Entering refused().");
  log.debug("Leaving refused().");
  return !r.ok && !!r.error && r.error.code === code;
}

function forwardable(r) {
  log.debug("Entering forwardable().");
  log.debug("Leaving forwardable().");
  return !!r.ok && r.flagNames.indexOf('forwardable') >= 0;
}

// S4U2Self by `tgt` naming `user` as an enterprise name in PA-FOR-USER.
function forUser(tgt, user) {
  log.debug("Entering forUser(). " + user);
  log.debug("Leaving forUser().");
  return wire.tgsExchange(T, tgt, tgt.client, REALM, {
    padata: async function () {
      return [await wire.paForUser(tgt, user, REALM, ENTERPRISE)];
    }
  });
}

// S4U2Self by `tgt` naming `user` as an enterprise name in
// PA-S4U-X509-USER, keyed by the Authenticator's subkey as MIT's `kvno -U`
// keys it.
function x509User(tgt, user) {
  log.debug("Entering x509User(). " + user);
  log.debug("Leaving x509User().");
  return wire.tgsExchange(T, tgt, tgt.client, REALM, {
    subkeyEtype: tgt.etype,
    padata: async function (nonce, subkey) {
      return [await wire.paS4uX509User(tgt, { nonce: nonce, realm: REALM,
        name: user, nameType: ENTERPRISE }, false, subkey)];
    }
  });
}

function resolverSection(t) {
  log.debug("Entering resolverSection().");
  t.log.info('=== A. the resolver ===');
  t.check(principals.resolveEnterpriseName({ type: 1, name: ['x@y.test'] },
                                           REALM) === null,
          'A1. an NT-PRINCIPAL name is left alone, @ or not');
  t.check(principals.resolveEnterpriseName(
    { type: ENTERPRISE, name: ['alice@' + REALM] }, 'OTHER.TEST') === null,
          'A2. an enterprise name sent in a realm this KDC is not is left ' +
          'alone');
  const bare = principals.resolveEnterpriseName(
    { type: ENTERPRISE, name: ['alice'] }, REALM);
  t.check(!!bare && bare.outcome === 'person' &&
          bare.name.name.join('/') === 'alice' && bare.name.type === 1,
          'A3. a bare name (MIT before 1.20 parses `kvno -U bob` as one) is ' +
          'itself, as NT-PRINCIPAL', JSON.stringify(bare));
  const two = principals.resolveEnterpriseName(
    { type: ENTERPRISE, name: ['a', 'b@c.test'] }, REALM);
  const empty = principals.resolveEnterpriseName(
    { type: ENTERPRISE, name: ['@' + DOMAIN] }, REALM);
  t.check(!!two && two.outcome === 'refused' &&
          two.errorCode === 'STS-KRB-0273' && !!empty &&
          empty.outcome === 'refused' && empty.errorCode === 'STS-KRB-0273',
          'A4. two components, and an empty user part, are refused ' +
          '(STS-KRB-0273)', JSON.stringify([two, empty]));
  log.debug("Leaving resolverSection().");
}

async function asSection(t, userPassword) {
  log.debug("Entering asSection().");
  t.log.info('=== B. the AS exchange (kinit -E) ===');
  const asked = async function (name) {
    log.debug("Entering asked(). " + name);
    log.debug("Leaving asked().");
    return wire.asExchange(T, REALM, name,
                           { password: userPassword, nameType: ENTERPRISE });
  };
  let got = await asked(PAT_UPN.toUpperCase());
  t.check(!!got.tgt && got.tgt.client.name.join('/') === PAT &&
          got.tgt.client.type === 1 && got.tgt.realm === REALM,
          'B1. a userPrincipalName, in another case: a TGT for the person, ' +
          'the canonical NT-PRINCIPAL name in the reply',
          JSON.stringify(got.tgt ? got.tgt.client : got.second || got.first));
  got = await asked('alice@' + REALM);
  t.check(!!got.tgt && got.tgt.client.name.join('/') === 'alice',
          'B2. the implicit UPN, alice@' + REALM + ': a TGT for alice',
          JSON.stringify(got.tgt ? got.tgt.client : got.second || got.first));
  got = await asked(PAT_MAIL);
  t.check(!!got.tgt && got.tgt.client.name.join('/') === PAT,
          'B3. a mail: a TGT for its one holder',
          JSON.stringify(got.tgt ? got.tgt.client : got.second || got.first));
  got = await asked(DUP_MAIL);
  t.check(!got.tgt && got.first && got.first.error.code === 8 &&
          /more than one/.test(got.first.error.eText),
          'B4. an address two people hold: KDC_ERR_PRINCIPAL_NOT_UNIQUE ' +
          '(STS-KRB-0274), never one of them',
          JSON.stringify(got.first));
  got = await asked('nobody-' + RUN + '@nowhere-' + RUN + '.test');
  t.check(!got.tgt && got.first && got.first.error.code === 6 &&
          /no trust routes/.test(got.first.error.eText),
          'B5. a suffix nobody holds and no trust routes: ' +
          'KDC_ERR_C_PRINCIPAL_UNKNOWN (STS-KRB-0273), not an account made ' +
          'on first sight', JSON.stringify(got.first));
  got = await asked('someone@' + PARTNER_SUFFIX);
  const crealm = got.first && got.first.error.raw
    ? got.first.error.raw.crealm : '';
  t.check(!got.tgt && got.first && got.first.error.code === 68 &&
          crealm === PARTNER,
          'B6. a suffix a trust routes: KDC_ERR_WRONG_REALM with the ' +
          'partner in crealm, RFC 6806 section 4\'s client referral ' +
          '(STS-KRB-0276)', JSON.stringify([got.first, crealm]));
  log.debug("Leaving asSection().");
}

async function selfSection(t, front) {
  log.debug("Entering selfSection().");
  t.log.info('=== C. S4U2Self ===');
  let r = await forUser(front, 'alice@' + REALM);
  t.check(forwardable(r) && r.client.name.join('/') === 'alice' &&
          r.client.type === 1,
          'C1. PA-FOR-USER naming alice@' + REALM + ' as an enterprise ' +
          'name: a FORWARDABLE ticket for alice — not an account named ' +
          '"alice@' + REALM + '" nobody may impersonate',
          JSON.stringify(r.ok ? [r.client, r.flagNames] : String(r.error)));
  const proxied = r.ok ? await wire.tgsExchange(T, front, spn('backend'),
    REALM, { kdcOptions: [msgs.KDC_OPTION.CNAME_IN_ADDL_TKT],
             additionalTickets: [r.ticket] }) : { ok: false };
  t.check(proxied.ok && proxied.client.name.join('/') === 'alice',
          'C2. and the S4U2Proxy after it, to the back end: a ticket as ' +
          'alice (what #2705 was refused KDC_ERR_BADOPTION)',
          String(proxied.error || ''));
  r = await x509User(front, PAT_UPN.toLowerCase());
  const reply = r.ok ? await wire.s4uReplyVerifies(r, r.subkey) : null;
  t.check(forwardable(r) && r.client.name.join('/') === PAT &&
          reply.present && reply.verifies && reply.name === PAT &&
          reply.realm === REALM,
          'C3. PA-S4U-X509-USER keyed by the subkey (kvno -U) naming a UPN ' +
          'in another case: a ticket for the person, and the reply\'s ' +
          'PA-S4U-X509-USER names the CANONICAL person under a checksum ' +
          'that verifies, which MIT then expects in the ticket',
          JSON.stringify(r.ok ? [r.client, reply] : String(r.error)));
  r = await forUser(front, PAT_MAIL);
  t.check(r.ok && r.client.name.join('/') === PAT,
          'C4. a mail: a ticket for its holder',
          JSON.stringify(r.ok ? r.client : String(r.error)));
  r = await x509User(front, 'nobody-' + RUN + '@nowhere-' + RUN + '.test');
  t.check(refused(r, 6) && /no person here/.test(r.error.eText),
          'C5. an enterprise name nobody holds: KDC_ERR_C_PRINCIPAL_UNKNOWN ' +
          '(STS-KRB-0273)', String(r.error));
  r = await forUser(front, DUP_MAIL);
  t.check(refused(r, 8), 'C6. an address two people hold: ' +
          'KDC_ERR_PRINCIPAL_NOT_UNIQUE (STS-KRB-0274)', String(r.error));
  r = await forUser(front, 'someone@' + PARTNER_SUFFIX);
  t.check(r.ok && r.sname.name.join('/') === 'krbtgt/' + PARTNER,
          'C7. a suffix a trust routes: referred toward the partner, a ' +
          'TGT for krbtgt/' + PARTNER + ' ([MS-SFU] 4.2 step 2)',
          JSON.stringify(r.ok ? r.sname : String(r.error)));
  log.debug("Leaving selfSection().");
}

async function concurrentSection(t, front) {
  log.debug("Entering concurrentSection().");
  t.log.info('=== D. concurrently ===');
  const asks = [];
  for (let i = 0; i < 4; i++) {
    asks.push(['alice@' + REALM, 'alice'], [PAT_UPN, PAT],
              [LEE + '@' + DOMAIN, LEE]);
  }
  const answers = await Promise.all(asks.map(function (one, index) {
    return index % 2 ? forUser(front, one[0]) : x509User(front, one[0]);
  }));
  const wrong = answers.map(function (r, index) {
    return r.ok && r.client.name.join('/') === asks[index][1]
      ? null : [asks[index][0], r.ok ? r.client.name.join('/')
                                     : String(r.error)];
  }).filter(Boolean);
  t.check(!wrong.length, 'D1. twelve enterprise S4U2Self requests for ' +
          'three people at once, by both padata: each answered as its own ' +
          'person', JSON.stringify(wrong));
  log.debug("Leaving concurrentSection().");
}

async function run(t) {
  log.debug("Entering run().");
  const userPassword = String(config.value('krb5.userPassword'));
  person(PAT, { userprincipalname: PAT_UPN, mail: PAT_MAIL });
  person(LEE, {});
  person(DUP_A, { mail: DUP_MAIL });
  person(DUP_B, { mail: DUP_MAIL.toUpperCase() });
  const added = trusts.add({ partnerRealm: PARTNER,
    suffixes: [PARTNER_SUFFIX],
    outgoing: { password: 'enterprise-trust-' + RUN + '-password' } });
  t.check(added.ok, 'precondition: a trust routing ' + PARTNER_SUFFIX,
          JSON.stringify(added.errors || ''));
  try {
    resolverSection(t);
    await asSection(t, userPassword);
    const got = await wire.asExchange(T, REALM, 'HTTP/frontend.' + DOMAIN,
      { password: 'frontend-service-password' });
    t.check(!!got.tgt, 'precondition: a TGT for the front end',
            JSON.stringify(got.second || got.first));
    if (got.tgt) {
      await selfSection(t, got.tgt);
      await concurrentSection(t, got.tgt);
    }
  } finally {
    trusts.remove(PARTNER);
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'kerberos_enterprise_names',
  describe: 'NT-ENTERPRISE names resolved by userPrincipalName, the ' +
            'implicit UPN and mail in the AS exchange and S4U2Self, with ' +
            'the canonical name answered and a routed suffix referred ' +
            '(#2705)',
  run: run
};
