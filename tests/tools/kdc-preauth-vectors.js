// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// File: kdc-preauth-vectors.js
//
// KERBEROS PRE-AUTHENTICATION (#444, phase 9): what `kerberos/krb5_fast.ts`
// makes of a broad set of requests, good, hostile and malformed, for
// `sts-kdc`'s `tests/kdc_preauth_vectors.rs` to reproduce, and whole
// exchanges through the KDC with it for `tests/kdc_vectors.rs`.
// `crypto-vectors.js` runs it and writes the answer.
//
// The class is built over a world this file makes up, so that every question
// it asks and every byte it draws is in the row. What it seals has a random
// confounder; a row holds what was sealed, under which key and usage.
//
// Nothing here is secret: every key is derived from a fixed string.
// A tool, so it logs nothing.

'use strict';

const path = require('path');
const nodeCrypto = require('crypto');
const kdcVectors = require('./kdc-vectors.js');
const pkinit = require('./kdc-pkinit-vectors.js');

const { hex, keyFor, spoil, NOW } = kdcVectors.helpers;
const R = 'EXAMPLE.COM';
const PARTNER = 'PARTNER.COM';

const utf8 = function (s) { return new Uint8Array(Buffer.from(s, 'utf8')); };
const key = function (etype, name) {
  return { etype: etype, key: keyFor(etype, name) };
};
const person = function (name, type) {
  return { type: type || 1, name: [].concat(name) };
};
const shownKey = function (k) {
  return k ? { etype: k.etype, key: hex(k.key) } : null;
};
const shownPa = function (list) {
  return (list || []).map(function (pa) {
    return { type: pa.type, value: hex(pa.value) };
  });
};
const shownPrincipal = function (p) {
  return p ? { name: p.name, type: p.type, realm: p.realm, salt: p.salt,
    password: p.password || null, etypes: p.etypes, kvno: p.kvno,
    directoryKeys: !!p.directoryKeys, iterations: p.iterations || {},
    keys: Array.from(p.keys || []).map(function (one) {
      return [one[0], hex(one[1])];
    }),
    retained: (p.retainedKeys || []).map(function (one) {
      return { kvno: one.kvno, expiresAt: one.expiresAt,
        keys: Array.from(one.keys).map(function (k) {
          return [k[0], hex(k[1])];
        }) };
    }) } : null;
};
const shownFast = function (fast) {
  return { armorKey: shownKey(fast.armorKey), nonce: fast.nonce,
           realm: fast.realm, fastOptions: fast.fastOptions,
           cookie: fast.cookie ? shownPa([fast.cookie])[0] : null,
           armorClient: fast.armorClient };
};
const refusalOf = function (r) {
  return { refused: { code: r.code, errorCode: r.errorCode, eText: r.eText,
                      eData: r.eData ? hex(r.eData) : null } };
};

// The world: what the provider asks, answered from `W`, and written down.
const makeWorld = function (ROOT) {
  const at = function (file) { return require(path.join(ROOT, file)); };
  const crypto = at('common/crypto.js');
  const real = at('kerberos/krb5_principals.js');
  const quiet = function () {};
  const W = {};
  const seen = { asked: [], sealed: [], random: [] };
  const held = [];
  const patch = function (object, name, make) {
    const before = object[name];
    held.push(function () { object[name] = before; });
    object[name] = make(before);
  };
  let draws = 0;
  const draw = function (n) {
    draws += 1;
    const out = [];
    for (let i = 0; out.length < n; i++) {
      out.push.apply(out, nodeCrypto.createHash('sha512')
        .update('preauth draw ' + draws + ' ' + i).digest());
    }
    seen.random.push(hex(Buffer.from(out.slice(0, n))));
    return new Uint8Array(out.slice(0, n));
  };
  patch(Date, 'now', function () { return function () { return W.now; }; });
  const encrypt = crypto.krb5Encrypt;
  patch(crypto, 'krb5Encrypt', function () {
    return function (etype, k, usage, plain) {
      seen.sealed.push({ etype: etype, key: hex(k), usage: usage,
                         plain: hex(plain) });
      return encrypt.apply(crypto, arguments);
    };
  });
  patch(crypto, 'randomBytes', function () {
    return function (n) { return Buffer.from(draw(n)); };
  });
  patch(crypto, 'krb5RandomKey', function (before) {
    return function (etype) { return draw(before(etype).length); };
  });
  const permitted = function (etype) { return !(W.product && etype === 23); };
  const principals = {
    realmsServed: function () { return W.served; },
    find: function (name, realm) {
      return W.krbtgt && name[0] === 'krbtgt' && name[1] === realm
        ? W.krbtgt : null;
    },
    krbtgtUnavailableReason: function () { return W.unavailable || ''; },
    etypePermitted: permitted,
    supportedEtypes: function (p) {
      return W.configured.filter(function (id) {
        return permitted(id) && p.etypes.includes(id);
      });
    },
    retainedKeyFor: function (p, etype, kvno) {
      const one = (p.directoryKeys && permitted(etype) &&
        p.retainedKeys || []).filter(function (v) {
        return v.kvno === kvno && v.expiresAt > W.now && v.keys.has(etype);
      })[0];
      return one ? { key: one.keys.get(etype), kvno: one.kvno } : null;
    },
    longTermKey: async function (p, etype) {
      if (!permitted(etype)) {
        throw new Error('withheld');
      }
      if (p.keys && p.keys.has(etype)) {
        return p.keys.get(etype);
      }
      if (p.directoryKeys || !p.password) {
        throw new Error('no such key');
      }
      return crypto.krb5StringToKey(etype, p.password, utf8(p.salt), null);
    },
    keyS2kparams: real.keyS2kparams
  };
  const deps = {
    log: { debug: quiet, info: quiet, warn: quiet, error: quiet },
    config: { value: function (name) { return W.cfg[name]; } },
    cryptoLib: crypto,
    mode: { valueInForce: function () { return W.offset; },
            allowsLegacyHashes: function () { return W.legacy; } },
    errorCodes: at('common/error_codes.js'),
    credentials: {
      secondFactorDemand: function (name) {
        seen.asked.push(['holds', name]);
        if (W.holds === 'broken') {
          throw new Error('the directory is away');
        }
        return { totp: W.holds };
      },
      verifyTotpAsync: async function (name, code) {
        seen.asked.push(['spend', name, code]);
        if (W.code === 'broken') {
          throw new Error('the store is away');
        }
        return W.code === 'good' ? { ok: true, counter: 5 }
          : { ok: false, reason: W.code };
      }
    },
    claims: { claim: async function (one) {
      seen.asked.push(['claim', one.scope, one.value, one.ttlMs]);
      return W.claim === 'fresh' ? { ok: true }
        : { ok: false, reason: W.claim };
    } },
    kbytes: at('kerberos/krb5_bytes.js'),
    asn1: at('kerberos/krb5_asn1.js'),
    msgs: at('kerberos/krb5_messages.js'),
    principals: principals,
    codec: at('kerberos/krb5_fast_codec.js')
  };
  const krbtgt = { name: ['krbtgt', R], type: 2, realm: R, kvno: 3,
    salt: R + 'krbtgt' + R, etypes: [17, 18, 19, 20, 23],
    keys: new Map([17, 18, 19, 20, 23].map(function (etype) {
      return [etype, keyFor(etype, 'krbtgt')];
    })), directoryKeys: true, retainedKeys: [
      { kvno: 2, expiresAt: NOW + 60000, keys: new Map([
        [18, keyFor(18, 'krbtgt old')]]) },
      { kvno: 1, expiresAt: NOW - 1, keys: new Map([
        [18, keyFor(18, 'krbtgt older')]]) }] };
  const enter = function (world) {
    Object.keys(W).forEach(function (k) { delete W[k]; });
    Object.assign(W, { now: NOW + 250, offset: 0, product: false,
      legacy: true, served: [R], configured: [18, 17, 20, 19, 23],
      krbtgt: krbtgt, unavailable: '', holds: true, code: 'good',
      claim: 'fresh' }, world);
    W.cfg = Object.assign({ 'krb5.clockSkew': 300 }, (world || {}).cfg);
    seen.asked = [];
    seen.sealed = [];
    seen.random = [];
  };
  return { at: at, crypto: crypto, deps: deps, W: W, seen: seen,
    enter: enter, krbtgt: krbtgt, encrypt: encrypt, principals: principals,
    undo: function () {
      held.reverse().forEach(function (one) { one(); });
    },
    row: function (o) {
      return Object.assign(o, { world: { now: W.now, offset: W.offset,
        product: W.product, legacy: W.legacy, served: W.served,
        configured: W.configured, krbtgt: shownPrincipal(W.krbtgt),
        unavailable: W.unavailable, holds: W.holds, code: W.code,
        claim: W.claim, settings: W.cfg }, asked: seen.asked,
      sealed: seen.sealed, random: seen.random });
    } };
};

// ---- FAST, the encrypted challenge, OTP and the indicators ---------------

// What a client of FAST sends, with every part of it to be got wrong.
const fastClient = function (world) {
  const { crypto, encrypt, deps, krbtgt } = world;
  const { msgs, asn1, codec } = deps;
  const profile = function (etype) { return crypto.krb5Etype(etype); };
  const sealed = async function (k, usage, plain, over) {
    const cipher = await encrypt(k.etype, k.key, usage, plain);
    return Object.assign({ etype: k.etype, cipher: cipher }, over);
  };
  const apReq = async function (o) {
    const session = o.session || key(18, 'session');
    const realm = o.realm || R;
    const sname = o.sname || ['krbtgt', realm];
    const etype = o.ticketEtype || 18;
    const part = Object.assign({ flags: [10], key: session, crealm: R,
      cname: person('armor'), transited: { type: 1,
        contents: new Uint8Array(0) }, authtime: new Date(NOW - 60000),
      starttime: new Date(NOW - 60000), endtime: new Date(NOW + 3600000),
      renewTill: null, caddr: null }, o.part);
    const ticketKey = { etype: etype, key: o.ticketKey ||
      krbtgt.keys.get(etype) };
    const auth = Object.assign({ crealm: part.crealm, cname: part.cname,
      ctime: new Date(NOW), cusec: 7, subkey: key(18, 'subkey') }, o.auth);
    return msgs.encApReq({ apOptions: [], ticket: { realm: realm,
      sname: person(sname, 2), encPart: await sealed(ticketKey, 2,
        o.ticketPlain || msgs.encEncTicketPart(part),
        { kvno: o.kvno === undefined ? 3 : o.kvno }) },
    authenticator: await sealed(o.authKey || session, 11, o.authPlain ||
      msgs.encAuthenticator(auth), o.authOver) });
  };
  const armorKey = function (session, subkey) {
    return crypto.krbFxCf2(subkey || key(18, 'subkey'), session ||
      key(18, 'session'), 'subkeyarmor', 'ticketarmor');
  };
  const body = function (over) {
    return msgs.encKdcReqBody(Object.assign({ kdcOptions: [1],
      cname: person('alice'), realm: R, sname: person(['krbtgt', R], 2),
      till: new Date(NOW + 3600000), nonce: 77, etypes: [18, 17] }, over));
  };
  // PA-FX-FAST-REQUEST over `covered`, which is the outer body or an AP-REQ.
  const armored = async function (o, armor, k, covered) {
    const type = profile(k.etype).checksumType;
    const inner = o.innerPlain || codec.encFastReq({
      fastOptions: o.fastOptions || [], padata: o.padata || [],
      reqBody: { raw: o.inner || body({ nonce: 78 }) } });
    return { type: codec.PA.FX_FAST, value: codec.encFastRequest({
      armor: armor, reqChecksum: { type: o.sumType || type,
        checksum: await crypto.krb5Checksum(k.etype, k.key, o.sumUsage || 50,
                                            covered) },
      encFastReq: await sealed(o.encKey || k, o.encUsage || 51, inner,
                               o.encOver) }) };
  };
  return { apReq: apReq, armorKey: armorKey, body: body, armored: armored,
           sealed: sealed, asn1: asn1 };
};

const buildFast = async function (ROOT) {
  const world = makeWorld(ROOT);
  const { deps, seen, enter, row, crypto } = world;
  const { msgs, codec, asn1 } = deps;
  const client = fastClient(world);
  const Fast = world.at('kerberos/krb5_fast.js');
  const fast = new Fast(deps);
  const out = { opened: [], errors: [], offers: [], challenges: [], otp: [],
                finished: [], indicators: [], carried: [], shaped: [] };
  const opened = function (got) {
    return got.ok ? { ok: { fast: shownFast(got.fast),
      padata: shownPa(got.padata), body: hex(got.reqBody.raw) } }
      : refusalOf(got);
  };
  const openAs = async function (name, sent, covered, over) {
    enter(over);
    const got = await fast.openAsRequest({ reqBody: { raw: covered } }, sent);
    out.opened.push(row({ name: name, kind: 'as', sent: hex(sent.value),
      covered: hex(covered), got: opened(got) }));
    return got;
  };
  const openTgs = async function (name, sent, ctx, over) {
    enter(over);
    const got = await fast.openTgsRequest(sent, ctx);
    out.opened.push(row({ name: name, kind: 'tgs', sent: hex(sent.value),
      covered: hex(ctx.apReqBytes), ticketKey: shownKey(ctx.ticketKey),
      subkey: shownKey(ctx.subkey), realm: ctx.realm, client: ctx.client,
      got: opened(got) }));
  };
  try {
    const outer = client.body();
    // One armored AS-REQ, whatever is different about it.
    const as = async function (name, o, over) {
      const value = o.armorValue || await client.apReq(o);
      const k = o.armorKey || client.armorKey(o.session,
                                              (o.auth || {}).subkey);
      const sent = await client.armored(o, o.armor === undefined
        ? { type: 1, value: value } : o.armor, k, o.covered || outer);
      return openAs(name, sent, outer, over);
    };
    const at = function (ms) { return new Date(NOW + ms); };
    await as('good', { padata: [{ type: codec.PA.FX_COOKIE,
      value: utf8('mine') }, { type: 5, value: utf8('x') }] });
    await as('hide the client', { fastOptions: [1] });
    await as('options nobody has to know', { fastOptions: [1, 16, 31] });
    await as('critical options', { fastOptions: [0, 1, 2, 15, 16] });
    for (const session of [17, 18, 19, 20, 23]) {
      for (const sub of [17, 18, 19, 20, 23]) {
        for (const product of [false, true]) {
          await as('session ' + session + ', subkey ' + sub,
                   { session: key(session, 'session'),
                     auth: { subkey: key(sub, 'subkey') } },
                   { product: product });
        }
      }
      await as('ticket ' + session, { ticketEtype: session });
      await as('ticket ' + session + ', product', { ticketEtype: session },
               { product: true });
    }
    await as('a subkey of an enctype nobody has', { armorKey: key(18, 'x'),
      auth: { subkey: { etype: 16, key: utf8('k'.repeat(24)) } } });
    await as('a subkey too short', { armorKey: key(18, 'x'),
      auth: { subkey: { etype: 18, key: utf8('short') } } });
    await as('no armor', { armor: null });
    await as('armor of another type', { armor: { type: 2,
                                                 value: utf8('?') } });
    await as('armor of no type', { armor: { type: 0, value: utf8('?') } });
    await as('armor that is no AP-REQ', { armorValue: utf8('?') });
    await as('armor for a service', { sname: ['HTTP', 'web'] });
    await as('armor for a referral', { sname: ['krbtgt', 'OTHER'] });
    await as('armor for krbtgt alone', { sname: ['krbtgt'] });
    await as('armor of another realm', { realm: 'OTHER' });
    await as('armor of the partner realm served', { realm: PARTNER,
      inner: client.body({ realm: PARTNER }) }, { served: [R, PARTNER] });
    await as('armor of the partner realm, for this one', { realm: PARTNER },
             { served: [R, PARTNER] });
    await as('a request for another realm', { inner: client.body(
      { realm: 'OTHER' }) });
    await as('nobody serves', {}, { served: [] });
    await as('no krbtgt', {}, { krbtgt: null });
    await as('no krbtgt, and why', {}, { krbtgt: null,
      unavailable: 'the key store is closed' });
    const old = { ticketKey: keyFor(18, 'krbtgt old') };
    await as('the version before', Object.assign({ kvno: 2 }, old));
    await as('the version before, expired', Object.assign({ kvno: 2 }, old),
             { now: NOW + 60000 });
    await as('a version dropped', { kvno: 1,
      ticketKey: keyFor(18, 'krbtgt older') });
    await as('a version to come', { kvno: 4 });
    await as('no version', { kvno: null });
    await as('the version before, in another enctype', { kvno: 2,
                                                         ticketEtype: 17 });
    const derived = Object.assign({}, world.krbtgt, { directoryKeys: false });
    await as('versions a derived krbtgt has not', { kvno: 9 },
             { krbtgt: derived });
    await as('a ticket another key sealed', { ticketKey: keyFor(18, 'z') });
    await as('a ticket of rubbish', { ticketPlain: utf8('0') });
    for (const [name, part] of [['expired', { endtime: at(-301000) }],
      ['expired just now', { endtime: at(-300000) }],
      ['about to expire', { endtime: at(-299000) }],
      ['not yet valid', { starttime: at(302000) }],
      ['valid soon enough', { starttime: at(300000) }],
      ['no start', { starttime: null }]]) {
      await as('a ticket ' + name, { part: part });
      await as('a ticket ' + name + ', the KDC ahead', { part: part },
               { offset: 3600 });
      await as('a ticket ' + name + ', no skew', { part: part },
               { cfg: { 'krb5.clockSkew': 0 } });
      await as('a ticket ' + name + ', a skew of ten', { part: part },
               { cfg: { 'krb5.clockSkew': 10 } });
    }
    await as('an Authenticator another key sealed', {
      authKey: key(18, 'z') });
    await as('an Authenticator of another enctype', { authKey: { etype: 20,
      key: keyFor(18, 'session') } });
    await as('an Authenticator of rubbish', { authPlain: utf8('0') });
    for (const [name, auth] of [['another client', { cname: person('eve') }],
      ['another realm\'s client', { crealm: 'OTHER' }],
      ['another kind of name', { cname: person('armor', 10) }],
      ['a clock behind', { ctime: at(-300000) }],
      ['a clock just right', { ctime: at(-299000) }],
      ['a clock ahead', { ctime: at(301000) }],
      ['a clock ahead, just right', { ctime: at(300000) }],
      ['no subkey', { subkey: null }]]) {
      await as('an Authenticator with ' + name, { auth: auth,
        armorKey: auth.subkey === null ? key(18, 'x') : null });
    }
    await as('another body', { covered: client.body({ nonce: 5 }) });
    await as('a checksum of another type', { sumType: 15 });
    await as('a checksum for another use', { sumUsage: 6 });
    await as('a request another key sealed', { encKey: key(18, 'z') });
    await as('a request in another enctype', { encKey: key(17, 'z') });
    await as('a request that says another enctype', { encOver: {
      etype: 20 } });
    await as('a request for another use', { encUsage: 52 });
    await as('a request of rubbish', { innerPlain: utf8('0') });
    await as('an empty request', { innerPlain: new Uint8Array(0) });

    // The TGS-REQ, whose armor is its own ticket.
    const apReqBytes = utf8('the AP-REQ as it was sent');
    const tgs = async function (name, o, over) {
      const ctx = Object.assign({ apReqBytes: apReqBytes,
        ticketKey: key(18, 'tgt'), subkey: key(18, 'tgs sub'), realm: R,
        client: 'alice@' + R }, o.ctx);
      let k = o.armorKey;
      if (!k) {
        k = o.explicit ? client.armorKey() : crypto.krbFxCf2(ctx.subkey,
          ctx.ticketKey, 'subkeyarmor', 'ticketarmor');
      }
      const armor = o.armor || (o.explicit
        ? { type: 1, value: await client.apReq(o) } : null);
      return openTgs(name, await client.armored(o, armor, k, o.covered ||
        apReqBytes), ctx, over);
    };
    await tgs('TGS: good', { fastOptions: [1] });
    for (const session of [17, 20, 23]) {
      for (const product of [false, true]) {
        await tgs('TGS: ticket ' + session, { ctx: { ticketKey: key(session,
          'tgt') } }, { product: product });
        await tgs('TGS: subkey ' + session, { ctx: { subkey: key(session,
          'tgs sub') } }, { product: product });
      }
    }
    await tgs('TGS: no subkey', { ctx: { subkey: null },
                                  armorKey: key(18, 'x') });
    await tgs('TGS: a subkey nobody can use', { armorKey: key(18, 'x'),
      ctx: { subkey: { etype: 3, key: utf8('12345678') } } });
    await tgs('TGS: another AP-REQ', { covered: utf8('another') });
    await tgs('TGS: another realm inside', { inner: client.body(
      { realm: PARTNER }) });
    await tgs('TGS: critical options', { fastOptions: [3] });
    await tgs('TGS: explicit armor', { explicit: true });
    await tgs('TGS: explicit armor, another key sealed', { explicit: true,
      ticketKey: keyFor(18, 'z') });
    await tgs('TGS: explicit armor of the partner', { explicit: true,
      realm: PARTNER }, { served: [R, PARTNER] });
    await tgs('TGS: armor of another type', { armor: { type: 9,
                                                       value: utf8('?') } });
    await openTgs('TGS: rubbish', { value: utf8('0') }, { subkey: null,
      apReqBytes: apReqBytes, ticketKey: key(18, 'tgt'), realm: R,
      client: 'x' });

    // Whatever is damaged is refused as Node refuses it.
    const plain = codec.encFastReq({ fastOptions: [1], padata: [{ type: 5,
      value: utf8('x') }], reqBody: { raw: client.body() } });
    for (const inner of spoil(plain, 60)) {
      await as('damaged inside', { innerPlain: inner });
    }
    const whole = await client.armored({}, { type: 1,
      value: await client.apReq({}) }, client.armorKey(), outer);
    for (const value of spoil(whole.value, 220)) {
      await openAs('damaged', { value: value }, outer);
    }

    // ---- KRB-ERRORs in the armor.
    const state = function (etype, options) {
      return { armorKey: key(etype, 'armor'), nonce: 4242, realm: R,
               fastOptions: options || [], cookie: null,
               armorClient: 'armor@' + R };
    };
    const base = { stime: new Date(NOW), susec: 250000, errorCode: 25,
                   realm: R, sname: person(['krbtgt', R], 2) };
    const methods = asn1.encSequenceOf([msgs.encPaData({ type: 19,
      value: utf8('salt') }), msgs.encPaData({ type: 2,
      value: new Uint8Array(0) })]);
    for (const [name, over] of [['bare', {}],
      ['with methods', { eData: methods, eText: 'NEEDED_PREAUTH' }],
      ['with data that is no list', { eData: utf8('?') }],
      ['with empty data', { eData: new Uint8Array(0) }],
      ['with a client', { crealm: R, cname: person('alice') }],
      ['with a realm alone', { crealm: R }],
      ['with a name alone', { cname: person('alice') }],
      ['with the client\'s time', { ctime: new Date(NOW - 5000), cusec: 9 }],
      ['with microseconds alone', { cusec: 9 }]]) {
      const bytes = msgs.encKrbError(Object.assign({}, base, over));
      for (const [etype, options] of [[18, []], [18, [1]], [17, [1, 16]],
        [20, []], [19, [1]], [23, []]]) {
        enter({});
        const given = state(etype, options);
        out.errors.push(row({ name: 'an error ' + name, sent: hex(bytes),
          fast: shownFast(given),
          got: hex(await fast.wrapError(bytes, given)) }));
      }
    }

    // ---- What is offered, and the challenge a client answers.
    const alice = { name: ['alice'], type: 1, realm: R, salt: R + 'alice',
      password: 'correct horse', etypes: [18, 17, 23], kvno: 1 };
    const raised = Object.assign({}, alice, { directoryKeys: true, password:
      null, etypes: [18, 17], iterations: { 18: 5000, 17: 4096 },
    keys: new Map([[18, await crypto.krb5StringToKey(18, 'correct horse',
      utf8(alice.salt), new Uint8Array([0, 0, 0x13, 0x88]))],
    [17, await crypto.krb5StringToKey(17, 'correct horse', utf8(alice.salt),
                                      null)]]) });
    const offered = async function (name, who, given, otp, over) {
      enter(over);
      const got = await fast.offers(who, given, { otp: otp });
      out.offers.push(row({ name: name, client: shownPrincipal(who),
        fast: shownFast(given), otp: otp, got: shownPa(got) }));
      return got;
    };
    for (const etype of [17, 18, 19, 20, 23]) {
      for (const otp of [false, true]) {
        await offered('armor ' + etype, alice, state(etype), otp);
      }
    }
    await offered('no krbtgt', alice, state(18), true, { krbtgt: null });
    await offered('a derived krbtgt', alice, state(18), true, {
      krbtgt: Object.assign({}, world.krbtgt, { directoryKeys: false }) });
    await offered('another first enctype', alice, state(18), true, {
      configured: [20, 18] });
    await offered('RC4 alone, product', alice, state(18), true, {
      configured: [23], product: true });
    await offered('a name of two parts, and odd', Object.assign({}, alice,
      { name: ['a"\\', '\u00e9\u2028\u0001'] }), state(18), true);
    await offered('the KDC ahead', alice, state(18), true, { offset: 9000 });

    const challenge = async function (name, o, over) {
      const who = o.client || alice;
      const given = state(o.armor || 18);
      enter(over);
      const long = o.key || { etype: o.etype || 18,
        key: await deps.principals.longTermKey(Object.assign({}, who),
                                               o.etype || 18) };
      const k = crypto.krbFxCf2(given.armorKey, long,
        o.kdcSide ? 'kdcchallengearmor' : 'clientchallengearmor',
        'challengelongterm');
      const pa = o.sent || { value: msgs.encEncryptedData(
        await client.sealed(k, o.usage || 54, o.plain || msgs.encPaEncTsEnc(
          o.when || new Date(NOW), 3), o.over)) };
      seen.sealed = [];
      const got = await fast.checkEncryptedChallenge(who, o.asked || 18, pa,
                                                     given);
      out.challenges.push(row({ name: name, client: shownPrincipal(who),
        etype: o.asked || 18, sent: hex(pa.value), fast: shownFast(given),
        got: got.ok ? { ok: { etype: got.etype,
          padata: shownPa(got.kdcPadata) } } : refusalOf(got) }));
    };
    await challenge('good', {});
    for (const armor of [17, 18, 19, 20, 23]) {
      for (const etype of [17, 18, 23]) {
        await challenge('armor ' + armor + ', key ' + etype,
                        { armor: armor, etype: etype });
      }
    }
    await challenge('raised iterations', { client: raised });
    await challenge('the first key asked for', { asked: 17, etype: 17 });
    await challenge('a key asked for that is not held', { asked: 20 });
    await challenge('RC4 in product', { etype: 23, asked: 23,
      key: { etype: 23, key: await crypto.krb5StringToKey(23,
        'correct horse', utf8(''), null) } }, { product: true });
    await challenge('a wrong key', { key: key(18, 'guess') });
    await challenge('the KDC\'s own half', { kdcSide: true });
    await challenge('for another use', { usage: 55 });
    await challenge('of another enctype', { over: { etype: 17 } });
    await challenge('of rubbish', { plain: utf8('0') });
    await challenge('no EncryptedData', { sent: { value: utf8('0') } });
    await challenge('nothing', { sent: { value: new Uint8Array(0) } });
    for (const seconds of [-300, -299, 300, 301]) {
      await challenge('at ' + seconds, { when: at(seconds * 1000) });
      await challenge('at ' + seconds + ', the KDC ahead',
                      { when: at(seconds * 1000) }, { offset: 300 });
      await challenge('at ' + seconds + ', a skew of ten',
                      { when: at(seconds * 1000) },
                      { cfg: { 'krb5.clockSkew': 10 } });
    }
    await challenge('used before', {}, { claim: 'used' });
    await challenge('no claims', {}, { claim: 'store' });
    const goodKey = crypto.krbFxCf2(state(18).armorKey, { etype: 18,
      key: await crypto.krb5StringToKey(18, alice.password, utf8(alice.salt),
                                        null) },
    'clientchallengearmor', 'challengelongterm');
    for (const plainText of spoil(msgs.encPaEncTsEnc(new Date(NOW), 3),
                                  40)) {
      await challenge('damaged inside', { plain: plainText });
    }
    for (const value of spoil(msgs.encEncryptedData(await client.sealed(
      goodKey, 54, msgs.encPaEncTsEnc(new Date(NOW), 3))), 60)) {
      await challenge('damaged', { sent: { value: value } });
    }

    // ---- The one-time password.
    const withField = function (der, fields) {
      const t = asn1.readTlv(der, 0);
      return asn1.encSequence(asn1.readChildren(t.value).map(function (one) {
        return one.raw;
      }).concat(fields));
    };
    const otp = async function (name, o, over) {
      const who = o.client || alice;
      const given = state(o.armor || 18);
      const cookies = await offered('for OTP', o.cookieFor || who,
        Object.assign({}, given, o.cookieRealm), o.offerOtp !== false,
        o.offerWorld);
      const find = function (type) {
        return cookies.filter(function (pa) { return pa.type === type; })[0];
      };
      given.cookie = o.cookie === undefined ? find(codec.PA.FX_COOKIE)
        : o.cookie;
      let nonce = o.nonce;
      if (!nonce && find(codec.PA.OTP_CHALLENGE)) {
        nonce = codec.readOtpChallenge(find(codec.PA.OTP_CHALLENGE).value)
          .nonce;
      }
      enter(over);
      const encData = await client.sealed(o.key || given.armorKey,
        o.usage || 45, o.plain || (o.when
          ? msgs.encPaEncTsEnc(o.when, 1) : codec.encOtpEncRequest(nonce)),
        o.over);
      let value = codec.encOtpRequest(Object.assign({ flags: [], nonce: null,
        encData: encData, value: '123456', pin: 'correct horse' },
      o.request));
      if (o.fields) {
        value = withField(value, o.fields);
      }
      const pa = { value: o.damage ? o.damage(value) : value };
      const got = await fast.checkOtpRequest(who, o.etype || 18, pa, given);
      out.otp.push(row({ name: name, client: shownPrincipal(who),
        etype: o.etype || 18, sent: hex(pa.value), fast: shownFast(given),
        got: got.ok ? { ok: { replyKey: shownKey(got.replyKey),
          indicators: got.indicators } } : refusalOf(got) }));
      return pa.value;
    };
    await otp('good', {});
    for (const etype of [17, 19, 20, 23]) {
      await otp('armor ' + etype, { armor: etype });
    }
    await otp('raised iterations', { client: raised });
    await otp('another enctype', { etype: 17 });
    await otp('RC4', { etype: 23 });
    await otp('RC4 in product', { etype: 23 }, { product: true });
    await otp('an enctype not held', { client: raised, etype: 20 });
    for (const pin of ['wrong', '', null, 'Correct horse', 'correct horse ',
      'corr\u00e9ct', 'x'.repeat(2000)]) {
      await otp('the PIN ' + String(pin).slice(0, 20), { request: {
        pin: pin } });
    }
    const values = ['123456', '12345', '1234567890', '12345678901',
      ' 123 456 ', '123-456', '12345a', '', '١٢٣٤٥٦', '\u00a0123456',
      '\u0085123456', 'correct horse', 'c'.repeat(32), 'C'.repeat(44),
      'c'.repeat(33), 'c'.repeat(50), 'cbdefghijklnrtuv'.repeat(2),
      'a'.repeat(32), 'cbde-'.repeat(8)];
    for (const value of values) {
      out.shaped.push({ value: value, got: Fast.codeShaped(value) });
      await otp('the code ' + value, { request: { value: value } });
    }
    // A byte that is a space in one language and not in the other.
    await otp('a code after 0x85', { request: { value: null }, fields: [
      Buffer.concat([Buffer.from([0x85, 7, 0x85]), Buffer.from('123456')])] });
    await otp('no code', { request: { value: null } });
    await otp('a hashed code', { fields: [new Uint8Array([0xa3, 0])] });
    await otp('iterations', { fields: [new Uint8Array([0x84, 1, 5])] });
    await otp('no iterations', { fields: [new Uint8Array([0x84, 1, 0])] });
    for (const verdict of ['none', 'mismatch', 'replay', 'store', 'broken']) {
      await otp('a code that is ' + verdict, {}, { code: verdict });
    }
    await otp('no codes held', {}, { holds: false });
    await otp('nobody knows', {}, { holds: 'broken' });
    await otp('a service', { client: Object.assign({}, alice, {
      name: ['HTTP', 'web'] }) });
    await otp('the time instead', { when: new Date(NOW) });
    await otp('an old time', { when: at(-301000) });
    await otp('a time to come', { when: at(301000) });
    await otp('no cookie', { cookie: null });
    await otp('a cookie of rubbish', { cookie: { type: 133,
                                                 value: utf8('STS1') } });
    await otp('a cookie of another KDC', { cookie: { type: 133,
      value: utf8('MIT1x') } });
    await otp('a cookie that opens to nothing', { cookie: { type: 133,
      value: utf8('STS10') } });
    await otp('a cookie for another', { cookieFor: Object.assign({}, alice,
      { name: ['bob'] }) });
    await otp('a cookie of another realm', { cookieRealm: {
      realm: PARTNER } });
    await otp('a cookie with no nonce', { offerOtp: false,
                                          nonce: utf8('x') });
    await otp('a cookie with no nonce, none sent', { offerOtp: false,
      nonce: new Uint8Array(0) });
    await otp('another nonce', { nonce: utf8('another') });
    for (const ms of [599999, 600000, -1000]) {
      await otp('answered after ' + ms, { offerWorld: { now: NOW } },
                { now: NOW + ms });
    }
    await otp('a cookie under the version before', { offerWorld: {
      krbtgt: Object.assign({}, world.krbtgt, { kvno: 2,
        keys: world.krbtgt.retainedKeys[0].keys }) } });
    await otp('a cookie under a version dropped', { offerWorld: {
      krbtgt: Object.assign({}, world.krbtgt, { kvno: 1,
        keys: world.krbtgt.retainedKeys[1].keys }) } });
    await otp('a cookie under a derived krbtgt', { offerWorld: {
      krbtgt: derived } }, { krbtgt: derived });
    await otp('no krbtgt any more', {}, { krbtgt: null });
    await otp('another key', { key: key(18, 'z') });
    await otp('another enctype\'s key', { key: key(17, 'z') });
    await otp('for another use', { usage: 44 });
    await otp('of rubbish', { plain: utf8('0') });
    await otp('neither a nonce nor a time', { plain: asn1.encSequence([
      asn1.encInteger(1)]) });
    await otp('nothing', { damage: function () {
      return new Uint8Array(0);
    } });
    const sample = await otp('good again', {});
    for (let i = 0; i < spoil(sample, 50).length; i++) {
      await otp('damaged ' + i, { damage: function (value) {
        return spoil(value, 50)[i] || new Uint8Array(0);
      } });
    }

    // ---- The end of a reply.
    const ticket = { realm: R, sname: person(['krbtgt', R], 2), encPart: {
      etype: 18, kvno: 3, cipher: utf8('a ticket') } };
    for (const etype of [17, 18, 19, 20, 23]) {
      for (const reply of [17, 18, 19, 20, 23]) {
        enter({ offset: etype });
        const given = state(etype);
        const o = { fast: given, ticket: ticket, crealm: R,
          cname: person('alice'), replyKey: key(reply, 'reply'),
          padata: etype === 17 ? [] : [{ type: 138,
                                         value: utf8('kdc') }] };
        const got = await fast.finishAsReply(o);
        out.finished.push(row({ name: 'armor ' + etype + ', reply ' + reply,
          fast: shownFast(given), ticket: hex(msgs.encTicket(ticket)),
          crealm: R, cname: o.cname, replyKey: shownKey(o.replyKey),
          sent: shownPa(o.padata), got: { padata: shownPa(got.padata),
            replyKey: shownKey(got.replyKey) } }));
      }
    }

    // ---- Indicators, and what a ticket presented says of them.
    const part = { flags: [9, 10], key: key(18, 'session'), crealm: R,
      cname: person('alice'), transited: { type: 1,
        contents: new Uint8Array(0) }, authtime: new Date(NOW),
      starttime: new Date(NOW), endtime: at(3600000), renewTill: null,
      caddr: null, authorizationData: null };
    const made = [];
    for (const list of [[], [''], ['otp'], ['pkinit', 'pkinit-hardware'],
      ['\u00e9', '', 'otp']]) {
      for (const [kdc, svc] of [[18, 18], [17, 20], [19, 23], [20, 17]]) {
        const got = await fast.indicatorAuthData({ indicators: list,
          kdcKey: key(kdc, 'kdc'), serviceKey: key(svc, 'svc'),
          encodeTicketPart: function (elements) {
            return msgs.encEncTicketPart(Object.assign({}, part,
              { authorizationData: elements }));
          } });
        out.indicators.push({ name: list.join() + ' ' + kdc + ' ' + svc,
          indicators: list, part: hex(msgs.encEncTicketPart(part)),
          kdcKey: shownKey(key(kdc, 'kdc')),
          serviceKey: shownKey(key(svc, 'svc')),
          got: got.map(function (one) {
            return { type: one.type, value: hex(one.data) };
          }) });
        if (got.length) {
          made.push([got, key(svc, 'svc')]);
        }
      }
    }
    const carried = async function (name, data, k) {
      out.carried.push({ name: name, key: shownKey(k),
        data: data.map(function (one) {
          return { type: one.type, value: hex(one.data) };
        }), got: await fast.ticketIndicators(data, k) });
    };
    for (const [data, k] of made) {
      await carried('as made', data, k);
      await carried('under another key', data, key(k.etype, 'z'));
      await carried('twice', data.concat(data), k);
      await carried('out of its wrapping', msgs.readAuthorizationData(
        asn1.readTlv(data[0].data, 0)), k);
      await carried('beside others', made[0][0].concat(data), k);
    }
    const svc = key(18, 'svc');
    const cammac = async function (elements, over) {
      const bytes = msgs.encAuthorizationData(elements);
      const mac = { type: 16, checksum: await crypto.krb5Checksum(18,
        svc.key, 64, bytes) };
      return [{ type: 96, data: codec.encCammac(Object.assign({
        elementsBytes: bytes, svcVerifier: { enctype: 18, mac: mac } },
      over)) }];
    };
    const says = { type: 97, data: codec.encIndicators(['x', 'x', 'y']) };
    await carried('nothing', [], svc);
    await carried('nothing that matters', [{ type: 128, data: utf8('x') },
      { type: 1, data: utf8('0') }], svc);
    await carried('no svc-verifier', await cammac([says], { svcVerifier:
      null }), svc);
    await carried('the KDC\'s verifier alone', await cammac([says], {
      svcVerifier: null, kdcVerifier: { enctype: 18, mac: { type: 16,
        checksum: await crypto.krb5Checksum(18, svc.key, 64,
          msgs.encAuthorizationData([says])) } } }), svc);
    await carried('another checksum type', await cammac([says], {
      svcVerifier: { enctype: 18, mac: { type: 15, checksum: await crypto
        .krb5Checksum(18, svc.key, 64, msgs.encAuthorizationData([says]))
      } } }), svc);
    await carried('indicators of rubbish', await cammac([{ type: 97,
      data: utf8('0') }, says]), svc);
    await carried('something else', await cammac([{ type: 5,
      data: utf8('0') }]), svc);
    await carried('indicators outside', [says], svc);
    for (const data of spoil((await cammac([says]))[0].data, 60)) {
      await carried('damaged', [{ type: 96, data: data }], svc);
    }
  } finally {
    world.undo();
  }
  return out;
};

// ---- Whole exchanges, through the KDC with this provider in it ------------

const buildExchanges = function (ROOT) {
  return kdcVectors.buildKdcVectors(ROOT, async function (k) {
    const { at, W, put, ask, person, service, encrypting } = k;
    const crypto = at('common/crypto.js');
    const msgs = at('kerberos/krb5_messages.js');
    const codec = at('kerberos/krb5_fast_codec.js');
    const Fast = at('kerberos/krb5_fast.js');
    const quiet = function () {};
    const base = {
      log: { debug: quiet, info: quiet, warn: quiet, error: quiet },
      config: at('common/config.js'), cryptoLib: crypto,
      mode: at('common/mode.js'), errorCodes: at('common/error_codes.js'),
      credentials: {
        secondFactorDemand: function (name) {
          return { totp: ask('codeHeld', name, (W.second || {}).totp ===
                                               true) };
        },
        verifyTotpAsync: async function (name, code) {
          const reason = ask('code', [name, code], (W.second || {}).code ||
                                                   'good');
          return reason === 'good' ? { ok: true, counter: 1 }
            : { ok: false, reason: reason };
        }
      },
      claims: { claim: async function (one) {
        const got = ask('claim', [one.scope, one.value, one.ttlMs],
                        (W.second || {}).claim || 'fresh');
        return got === 'fresh' ? { ok: true } : { ok: false, reason: got };
      } },
      kbytes: at('kerberos/krb5_bytes.js'),
      asn1: at('kerberos/krb5_asn1.js'), msgs: msgs,
      principals: at('kerberos/krb5_principals.js'), codec: codec
    };
    const provider = new Fast(base);
    const sealed = async function (key_, usage, plain) {
      return { etype: key_.etype,
               cipher: await encrypting(key_.etype, key_.key, usage, plain) };
    };
    // PA-FX-FAST over `covered`, under an armor key.
    const armored = async function (armorKey, armor, covered, o) {
      return { type: codec.PA.FX_FAST, value: codec.encFastRequest({
        armor: armor, reqChecksum: {
          type: crypto.krb5Etype(armorKey.etype).checksumType,
          checksum: await crypto.krb5Checksum(armorKey.etype, armorKey.key,
                                              50, covered) },
        encFastReq: await sealed(armorKey, 51, codec.encFastReq({
          fastOptions: o.fastOptions || [], padata: o.inside || [],
          reqBody: { raw: o.body } })) }) };
    };
    // Alice's machine's ticket is alice's own: any TGT will do.
    const plainPut = function (name, bytes, world) {
      return put(name, bytes, Object.assign({ realFast: provider }, world));
    };
    const first = await plainPut('the ticket that armors', k.asReq({
      cname: person('alice'), padata: [await k.stamp('alice', 18)] }));
    const armorTgt = k.ticketOf(first);
    const as = async function (name, o, world) {
      const t = o.tgt || armorTgt;
      const subkey = key(o.subkey || 18, 'as subkey');
      const armorKey = crypto.krbFxCf2(subkey, t.session, 'subkeyarmor',
                                       'ticketarmor');
      const apReq = msgs.encApReq({ apOptions: [], ticket: t.ticket,
        authenticator: await sealed(o.authKey || t.session, 11,
          msgs.encAuthenticator({ crealm: t.crealm, cname: t.cname,
            ctime: new Date(NOW), cusec: 1, subkey: subkey })) });
      const inner = Object.assign({ cname: person('alice') }, o.body);
      const outer = msgs.encKdcReqBody(k.bodyOf(Object.assign({}, inner,
                                                              o.outer)));
      const inside = [];
      for (const one of o.padata || []) {
        inside.push(typeof one === 'function' ? await one(armorKey) : one);
      }
      const got = await plainPut(name, msgs.encKdcReq({ msgType: 10,
        reqBody: { raw: outer }, padata: [await armored(armorKey, { type: 1,
          value: apReq }, o.covered || outer, { inside: inside, fastOptions:
          o.fastOptions, body: msgs.encKdcReqBody(k.bodyOf(inner)) })] }),
      world);
      return { got: got, armorKey: armorKey };
    };
    // What a KrbFastResponse in a KRB-ERROR's e-data offered.
    const offeredIn = async function (one) {
      const list = msgs.readKrbError(one.got.reply).eDataPaData;
      const response = codec.readFastResponse(await crypto.krb5Decrypt(
        one.armorKey.etype, one.armorKey.key, 52,
        codec.readFastReply(list[0].value).cipher));
      const of = function (type) {
        return response.padata.filter(function (pa) {
          return pa.type === type;
        })[0];
      };
      return { cookie: of(codec.PA.FX_COOKIE), challenge:
        codec.readOtpChallenge(of(codec.PA.OTP_CHALLENGE).value) };
    };
    const challenge = function (name, etype, wrong) {
      return async function (armorKey) {
        const long = { etype: etype, key: wrong ? keyFor(etype, 'guess')
          : await k.longTerm([name], etype) };
        return { type: codec.PA.ENCRYPTED_CHALLENGE, value:
          msgs.encEncryptedData(await sealed(crypto.krbFxCf2(armorKey, long,
            'clientchallengearmor', 'challengelongterm'), 54,
          msgs.encPaEncTsEnc(new Date(NOW), 9))) };
      };
    };
    const otp = function (offer, pin, code) {
      return async function (armorKey) {
        return { type: codec.PA.OTP_REQUEST, value: codec.encOtpRequest({
          flags: [], value: code || '123456', pin: pin, encData: await sealed(
            armorKey, 45, codec.encOtpEncRequest(offer.challenge.nonce)) }) };
      };
    };
    const holds = { product: true, second: { totp: true }, factor: {
      needed: true, holds: true, byUser: true, totp: true } };
    const password = at(
      'kerberos/krb5_principals.js').all().filter(function (one) {
      return one.name[0] === 'alice';
    })[0].password;

    await as('nothing proved', {});
    await as('nothing proved, in product', {}, { product: true });
    await as('nothing proved, hidden', { fastOptions: [1] });
    await as('another client outside', { outer: { cname: person('x') },
      padata: [await k.stamp('alice', 18)] });
    await as('a timestamp', { padata: [await k.stamp('alice', 18)] });
    await as('nobody', { body: { cname: person('unknown') },
                         fastOptions: [1] });
    await as('no krbtgt', {}, { gone: ['krbtgt/' + R + '@' + R] });
    await as('armor another key sealed', { authKey: key(18, 'z') });
    await as('another body', { covered: utf8('?') });
    await as('a critical option', { fastOptions: [2] });
    for (const etype of [17, 18]) {
      for (const subkey of [17, 18, 19, 20, 23]) {
        await as('a challenge, ' + etype + ' under ' + subkey, {
          subkey: subkey, padata: [challenge('alice', etype)],
          body: { etypes: [etype] } });
      }
    }
    await as('a challenge, hidden', { fastOptions: [1],
      padata: [challenge('alice', 18)] });
    await as('a challenge for a service', { padata: [challenge('alice', 18)],
      body: { sname: service(k.web) } });
    await as('a wrong challenge', { padata: [challenge('alice', 18,
                                                       true)] });
    await as('a challenge used before', { padata: [challenge('alice', 18)] },
             { second: { claim: 'used' } });
    await as('a challenge nobody can prove unused', { padata: [
      challenge('alice', 18)] }, { second: { claim: 'store' } });
    await as('a challenge where a code is due', { padata: [
      challenge('alice', 18)] }, holds);
    await as('a challenge, disabled', { padata: [challenge('alice', 18)] },
             { disabled: ['alice@' + R] });
    await as('RC4 armor in product', { subkey: 23, padata: [
      challenge('alice', 18)] }, { product: true });

    const offer = await offeredIn(await as('a code is due', {}, holds));
    const hidden = await as('a code', { fastOptions: [1],
      padata: [offer.cookie, otp(offer, password)] }, holds);
    await as('a wrong password', { padata: [offer.cookie, otp(offer,
                                                              'no')] },
             holds);
    await as('a wrong code', { padata: [offer.cookie, otp(offer,
      password)] }, Object.assign({}, holds, { second: { totp: true,
                                                         code: 'x' } }));
    await as('a code used before', { padata: [offer.cookie, otp(offer,
      password)] }, Object.assign({}, holds, { second: { totp: true,
                                                         code: 'replay' } }));
    await as('a code with no cookie', { padata: [otp(offer, password)] },
             holds);
    await as('a code, the cookie another client\'s', { body: {
      cname: person('bob') }, padata: [offer.cookie, otp(offer, password)] },
    holds);
    await as('a code nobody asked for', { padata: [offer.cookie,
      otp(offer, password)] });
    const strong = await as('a code, unhidden', { padata: [offer.cookie,
      otp(offer, password)] }, holds);

    // The TGS exchange with those tickets.
    const tgs = async function (name, t, o, world) {
      const subkey = o.subkey === undefined ? key(18, 'tgs subkey')
        : o.subkey;
      const options = Object.assign({ sname: service(k.web) }, o.body);
      const inner = msgs.encKdcReqBody(k.bodyOf(Object.assign({
        cname: null }, options, o.inner)));
      await plainPut('TGS: ' + name, await k.tgsReq(t, Object.assign({
        subkey: subkey, over: async function (apReq, session) {
          if (o.bare) {
            return [];
          }
          const armorKey = crypto.krbFxCf2(subkey || key(18, 'x'), session,
                                           'subkeyarmor', 'ticketarmor');
          return [await armored(armorKey, null, o.covered || apReq, {
            fastOptions: o.fastOptions, body: inner,
            inside: o.padata })];
        } }, options)), world);
    };
    const proven = k.ticketOf(strong.got);
    // Its outer reply names nobody; the client knows who it is.
    const unseen = Object.assign(k.ticketOf(hidden.got), { crealm: R,
      cname: person('alice') });
    await tgs('bare', proven, { bare: true });
    await tgs('armored', armorTgt, {});
    await tgs('armored, hidden', armorTgt, { fastOptions: [1] });
    await tgs('with an indicator', proven, {});
    await tgs('with an indicator, another TGT', proven, { body: {
      sname: service(['krbtgt', R]) } });
    await tgs('with an indicator, product', unseen, {}, holds);
    await tgs('another service inside', armorTgt, { inner: {
      sname: service(['krbtgt', R]) } });
    await tgs('no such service', armorTgt, { body: { sname: service(
      ['HTTP', 'nowhere.' + R.toLowerCase()]) } }, { product: true });
    await tgs('no such enctype', armorTgt, { body: { etypes: [3] } });
    await tgs('no subkey', armorTgt, { subkey: null });
    await tgs('an RC4 subkey in product', armorTgt, {
      subkey: key(23, 's') }, { product: true });
    await tgs('another AP-REQ', armorTgt, { covered: utf8('?') });
    await tgs('a critical option', armorTgt, { fastOptions: [0] });
    const undo = [];
    try {
      await pkinit.pkinitExchanges(k, Object.assign({}, base, {
        pki: at('common/pki.js') }), function (object, name, make) {
        const before = object[name];
        undo.push(function () { object[name] = before; });
        object[name] = make(before);
      });
    } finally {
      undo.reverse().forEach(function (one) { one(); });
    }
  });
};

const build = async function (ROOT) {
  return { fast: await buildFast(ROOT),
           pkinit: await pkinit.buildPkinit(ROOT, makeWorld),
           exchanges: await buildExchanges(ROOT) };
};

module.exports = { build: build };
