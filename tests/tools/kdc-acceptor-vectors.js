// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// File: kdc-acceptor-vectors.js
//
// THE KERBEROS ACCEPTOR AND SPNEGO OVER HTTP (#444, phase 9): what
// `kerberos/krb5_service.js` makes of AP-REQs and `spnego_exchange.js` of
// Authorization headers, good, hostile and malformed, for `sts-kdc`'s
// `tests/acceptor_vectors.rs` to reproduce. `crypto-vectors.js` runs it and
// writes the answer.
//
// The two modules answer over a world this file makes up, so that every
// question they ask and every byte they draw is in the row.
//
// Nothing here is secret: every key is derived from a fixed string.
// A tool, so it logs nothing.

'use strict';

const path = require('path');

const { hex, keyFor, spoil, NOW } = require('./kdc-vectors.js').helpers;
const R = 'EXAMPLE.COM';
const DOOR = '/authn/spnego';
const NTLM = '1.3.6.1.4.1.311.2.2.10';
const RealDate = Date;

const utf8 = function (s) { return new Uint8Array(Buffer.from(s, 'utf8')); };
const plain = function (v) {
  return v === undefined ? null : JSON.parse(JSON.stringify(v,
    function (name, value) {
      const raw = this[name];
      return raw instanceof Uint8Array ? hex(raw) : value;
    }));
};

const build = async function (ROOT) {
  const at = function (file) { return require(path.join(ROOT, file)); };
  const config = at('common/config.js');
  const mode = at('common/mode.js');
  const crypto = at('common/crypto.js');
  const realms = at('common/realms.js');
  const stats = at('common/admin_stats.js');
  const applications = at('common/applications.js');
  const claims = at('cluster/cluster_claims.js');
  const p = at('kerberos/krb5_principals.js');
  const kc = at('kerberos/krb5_crypto.js');
  const msgs = at('kerberos/krb5_messages.js');
  const gss = at('kerberos/krb5_gss.js');
  const sp = at('kerberos/krb5_spnego.js');
  const asn1 = at('kerberos/krb5_asn1.js');
  const fast = at('kerberos/krb5_fast.js');
  const service = at('kerberos/krb5_service.js');
  // The exchange keeps its map to itself: taken as it is declared.
  let PENDING = null;
  const declared = realms.map;
  realms.map = function (spec) {
    const map = declared.apply(realms, arguments);
    PENDING = spec && spec.persist === 'spnego.pending' ? map : PENDING;
    return map;
  };
  const exchange = at('kerberos/spnego_exchange.js');
  realms.map = declared;
  const provider = new fast(fast.defaultDeps());
  const W = {};
  const held = [];
  let asked = null;
  const patch = function (object, name, make) {
    const before = object[name];
    held.push(function () { object[name] = before; });
    object[name] = make(before);
  };

  // ---- The world.
  patch(global, 'Date', function () {
    return class extends RealDate {
      constructor(...args) {
        super(...(args.length ? args : [W.now]));
      }
      static now() { return W.now; }
    };
  });
  patch(config, 'value', function (before) {
    return function (key) {
      return W.cfg && Object.prototype.hasOwnProperty.call(W.cfg, key)
        ? W.cfg[key] : before.apply(config, arguments);
    };
  });
  patch(mode, 'autoCreates', function () {
    return function () { return !W.product; };
  });
  patch(p, 'etypePermitted', function () {
    return function (etype) { return !(W.product && etype === 23); };
  });
  patch(p, 'serviceAccount', function () {
    return function () {
      return { spn: W.spn, available: !W.reason, reason: W.reason || '' };
    };
  });
  patch(p, 'servicePrincipal', function () {
    return function () { return W.spn.split('/'); };
  });
  patch(p, 'servedIn', function () { return function () { return W.serves; }; });
  patch(p, 'trustRealmFor', function () {
    return function (name) {
      return W.routes[name] ? { id: W.routes[name] } : null;
    };
  });
  patch(p, 'preauthProvider', function () {
    return function () { return provider; };
  });
  patch(p, 'longTermKey', function () {
    return async function (who, etype) {
      if (W.product && etype === 23) {
        throw new Error('krb5: arcfour-hmac-md5 is not used in product mode (RFC ' +
          '8429 deprecates it), so no key of that type is derived or used ' +
          'for ' + who.name.join('/') + '@' + who.realm);
      }
      return keyFor(etype, who.name.join('/') + who.kvno);
    };
  });
  // Node reads the principal again here; this one is always fresh.
  patch(p, 'retainedKeyFor', function () {
    return function (who, etype, kvno) {
      const one = who.retainedKeys.filter(function (old) {
        return old.kvno === Number(kvno) && old.expiresAt > W.now &&
               old.keys.has(etype) && p.etypePermitted(etype);
      })[0];
      return one ? { key: one.keys.get(etype), kvno: one.kvno,
                     expiresAt: one.expiresAt } : null;
    };
  });
  patch(p, 'findOrCreateService', function () {
    return function (name) {
      const one = W.accounts[name.join('/')];
      return one ? Object.assign({ name: name, realm: R, directoryKeys: true },
        one, { retainedKeys: (one.retained || []).map(function (old) {
          return { kvno: old.kvno, expiresAt: old.expiresAt,
                   keys: new Map(old.etypes.map(function (etype) {
                     return [etype, keyFor(etype, name.join('/') +
                                                   old.kvno)];
                   })) };
        }) }) : null;
    };
  });
  patch(realms, 'currentId', function () {
    return function () { return W.id; };
  });
  patch(realms, 'run', function (before) {
    return function (realm) {
      if (W.routes) {
        throw Object.assign(new Error('elsewhere'), { elsewhere: realm.id });
      }
      return before.apply(realms, arguments);
    };
  });
  patch(claims, 'claim', function () {
    return async function (what) {
      asked.claims.push({ scope: what.scope, value: what.value,
                          ttlMs: what.ttlMs });
      return W.claim ? { ok: false, reason: W.claim === 'used' ? 'used'
        : 'store', why: W.claim === 'used' ? '' : W.claim } : { ok: true };
    };
  });
  patch(stats, 'recordAuthentication', function () {
    return function (row) { asked.recorded.push(plain(row)); };
  });
  patch(applications, 'seen', function () {
    return function (row) { asked.seen.push(plain(row)); };
  });
  patch(applications, 'kerberosServiceOf', function () {
    return function (name) { return { identifier: name }; };
  });
  let draws = 0;
  const drawn = function (n) {
    draws += 1;
    const bytes = Buffer.concat([keyFor(18, 'drawn ' + draws),
                                 keyFor(20, 'drawn ' + draws)]).subarray(0, n);
    asked.random.push(hex(bytes));
    return bytes;
  };
  // What the acceptor draws itself; a confounder is the cipher's own.
  patch(crypto, 'krb5RandomBytes', function () {
    return function (n) { return new Uint8Array(drawn(n)); };
  });
  patch(crypto, 'randomBytes', function () { return drawn; });

  // Put, never read through the realm: the two stores as plain maps.
  const enter = function (world) {
    Object.keys(W).forEach(function (k) { delete W[k]; });
    Object.assign(W, {
      now: NOW, id: 'default', serves: [R, 'PARTNER.COM'],
      routes: { [R]: 'default', 'PARTNER.COM': 'default',
                'ACME.EXAMPLE': 'acme' },
      spn: 'HTTP/web.example.com', reason: '', product: false, claim: '',
      accounts: {
        'HTTP/web.example.com': { kvno: 3 },
        'HTTP/localhost': { kvno: 1, autoCreated: true },
        'host/ws01.example.com': { kvno: 1 }
      },
      cfg: {}
    }, world || {});
    asked = { claims: [], recorded: [], seen: [], random: [] };
  };
  const shownWorld = function () {
    const o = Object.assign({}, W, {
      realm: p.REALM,
      domains: Array.from(p.SERVICE_DOMAINS),
      skew: config.value('krb5.clockSkew'),
      maxToken: config.value('krb5.serviceMaxTokenBytes'),
      maxReplays: config.value('krb5.replayCacheMaxEntries'),
      pendingTtl: config.value('krb5.spnegoPendingTtlSeconds'),
      maxPending: config.value('krb5.spnegoMaxPending'),
      hosts: Array.from(p.ADVERTISED_SERVICE_HOSTS),
      keys: Object.keys(W.accounts).map(function (name) {
        const one = W.accounts[name];
        const versions = [one.kvno].concat((one.retained || []).map(
          function (old) { return old.kvno; }));
        return { name: name, versions: versions.map(function (kvno) {
          return { kvno: kvno, keys: [17, 18, 19, 20, 23].map(
            function (etype) {
              return [etype, hex(keyFor(etype, name + kvno))];
            }) };
        }) };
      })
    });
    delete o.cfg;
    return plain(o);
  };
  const clear = function (map) {
    Array.from(map.keys()).forEach(function (key) { map.delete(key); });
  };

  // ---- Tickets and what is sent with them.
  const HOUR = 3600000;
  const name = function (type, parts) { return { type: type, name: parts }; };
  const ticket = async function (o) {
    const spec = Object.assign({ etype: 18, session: 18, kvno: 3, realm: R,
      sname: ['HTTP', 'web.example.com'], cname: ['alice'], crealm: R,
      flags: [1, 10], end: HOUR, ad: [] }, o);
    const key = { etype: spec.etype, key: spec.key || keyFor(spec.etype,
      spec.sname.join('/') + (spec.sealedKvno || spec.kvno)) };
    const session = { etype: spec.session, key: keyFor(spec.session,
                                                       'session') };
    const partOf = function (ad) {
      return msgs.encEncTicketPart({ flags: spec.flags, key: session,
        crealm: spec.crealm, cname: name(1, spec.cname),
        authtime: new RealDate(NOW - HOUR),
        starttime: spec.start === undefined ? new RealDate(NOW - HOUR)
          : spec.start,
        endtime: new RealDate(NOW + spec.end),
        renewTill: spec.renew ? new RealDate(NOW + 9 * HOUR) : undefined,
        authorizationData: ad && ad.length ? ad : undefined });
    };
    let ad = spec.ad;
    if (spec.indicators) {
      ad = ad.concat(await provider.indicatorAuthData({
        indicators: spec.indicators, kdcKey: { etype: 18, key: keyFor(18,
          'krbtgt') }, serviceKey: spec.verifier || key,
        encodeTicketPart: partOf }));
    }
    const cipher = await kc.etypeById(spec.etype).encrypt(key.key, 2,
      spec.part || partOf(ad));
    return { session: session, spec: spec, ticket: { realm: spec.realm,
      sname: name(2, spec.sname), encPart: { etype: spec.wireEtype ||
        spec.etype, kvno: spec.wireKvno === undefined ? spec.kvno
        : spec.wireKvno, cipher: cipher } } };
  };
  let count = 0;
  const apReq = async function (t, o) {
    const opts = Object.assign({ mutual: true, gssFlags: [2, 16, 32],
                                 subkey: 18, offset: 0 }, o);
    count += 1;
    const subkey = opts.subkey ? { etype: opts.subkey,
      key: keyFor(opts.subkey, 'subkey') } : undefined;
    const proof = msgs.encAuthenticator({ crealm: opts.crealm ||
        t.spec.crealm, cname: name(1, opts.cname || t.spec.cname),
      cksum: opts.cksum === undefined ? { type: gss.CHECKSUM_TYPE_GSS,
        checksum: gss.buildGssChecksum({ flags: opts.gssFlags,
          channelBindings: opts.bindings || null, delegation: null }) }
        : opts.cksum || undefined,
      cusec: opts.cusec === undefined ? count : opts.cusec,
      ctime: new RealDate(NOW + opts.offset), subkey: subkey,
      seqNumber: 7 });
    const inner = msgs.encApReq({ apOptions: opts.mutual ? [2] : [],
      ticket: t.ticket, authenticator: { etype: opts.wireEtype ||
        t.session.etype, cipher: await kc.etypeById(t.session.etype)
        .encrypt(opts.authKey || t.session.key, 11, opts.proof || proof) } });
    return { inner: inner, subkey: subkey || t.session, session: t.session,
             profile: t.spec.etype,
             token: gss.encodeInitialContextToken(gss.TOK_ID.AP_REQ, inner) };
  };

  // An AP-REP opened with the session key: its confounder is the cipher's.
  const openedRep = async function (reply, session, profile) {
    if (!reply) {
      return null;
    }
    const rep = msgs.readApRep(gss.decodeInitialContextToken(reply).inner);
    return { etype: rep.encPart.etype, part: hex(await kc.etypeById(profile)
      .decrypt(session.key, 12, rep.encPart.cipher)) };
  };
  const resultOf = async function (r, sent) {
    return { ok: r.ok, checks: plain(r.checks), errorCode: r.errorCode ||
        null, error: r.ok ? null : hex(r.reply), client: r.client || null,
      ticketFlags: r.ticketFlags || null, indicators: r.authIndicators ||
        null, gss: plain(r.gss || null), mutual: !!r.mutual,
      acceptorSubkey: plain(r.acceptorSubkey || null),
      initiatorSubkey: r.initiatorSubkey ? { etype: r.initiatorSubkey.etype,
        key: hex(r.initiatorSubkey.key) } : null,
      sessionKey: r.sessionKey ? hex(r.sessionKey) : null,
      ticket: plain(r.ticket || null), trustRealm: r.trustRealm || null,
      rep: r.ok ? await openedRep(r.reply, sent.session, sent.profile)
        : null };
  };

  const accepts = [];
  const accept = async function (label, sent, world, opts) {
    enter(world);
    clear(service.replayCache);
    (W.seen || []).forEach(function (one) {
      service.replayCache.set(one[0], one[1]);
    });
    const row = { name: label, token: hex(sent.token),
      session: sent.session ? { key: hex(sent.session.key),
                                profile: sent.profile } : null,
      opts: Object.assign({ via: 'a test', record: true,
                            realmRouted: false }, opts) };
    try {
      row.got = await resultOf(await service.accept(sent.token, row.opts),
                               sent);
    } catch (e) {
      row.got = e.elsewhere ? { elsewhere: e.elsewhere }
        : { threw: e.message };
    }
    row.world = shownWorld();
    row.asked = asked;
    row.replays = Array.from(service.replayCache.entries());
    accepts.push(row);
  };

  const negotiations = [];
  const negotiate = async function (label, request, door, world, keep) {
    enter(world);
    clear(service.replayCache);
    if (!keep) {
      clear(PENDING);
    }
    const headers = Object.assign({}, request.headers);
    const before = Array.from(PENDING.entries());
    const options = Object.assign({ door: DOOR, record: false }, door);
    const v = await exchange.negotiate({ headers: headers,
      ip: request.ip || '127.0.0.1', connection: {},
      get: function (n) { return headers[n.toLowerCase()]; } }, options);
    const set = [];
    exchange.applyVerdict({ req: { secure: !!request.secure },
      locals: {}, set: function (n, value) { set.push([n, value]); },
      append: function (n, value) { set.push([n, value]); },
      status: function (n) { set.push(['status', n]); } }, v);
    const match = /^Negotiate (\S+)$/.exec(v.wwwAuthenticate);
    const token = match ? sp.decodeNegotiationToken(new Uint8Array(
      Buffer.from(match[1], 'base64'))) : null;
    const reply = token && token.responseToken;
    const refused = reply && !v.ok && v.code !== 'request-mic';
    negotiations.push(plain({ name: label, request: { authorization:
          headers.authorization || '', cookie: headers.cookie || '',
        address: request.ip || '127.0.0.1', secure: !!request.secure },
      door: options, session: request.session ? { key: hex(request.session
        .key), profile: request.profile } : null,
      world: shownWorld(), asked: asked, before: before,
      after: Array.from(PENDING.entries()),
      headers: set.filter(function (one) {
        return one[0] !== 'WWW-Authenticate' && one[0] !== 'status';
      }),
      got: { code: v.code, status: v.status, bare: v.wwwAuthenticate ===
          'Negotiate', reason: v.reason, errorCode: v.errorCode || null,
        checks: v.checks || null, client: v.client || null,
        ticketFlags: v.ticketFlags || [], indicators: v.authIndicators || [],
        selected: v.selected || null, micVerified: !!v.micVerified,
        rawKerberos: !!v.rawKerberos, requirement: v.requirement || null,
        mutualOff: !!v.mutualOff, continuation: !!v.continuation,
        mutual: !!v.mutual, pendingId: v.pendingId || null,
        pendingSpent: !!v.pendingSpent },
      token: token ? { negState: token.negState, supportedMech:
          token.supportedMech, mic: token.mechListMic ? hex(token.mechListMic)
          : null, error: refused ? hex(reply) : null,
        rep: reply && !refused ? await openedRep(reply, request.session,
                                                 request.profile) : null }
        : null }));
    return v;
  };
  // What a ticket says of how its client signed in, in every combination.
  const tokens = at('kerberos/krb5_tokens.js');
  const factors = [];
  for (let bits = 0; bits < 64; bits += 1) {
    const pick = function (from, names) {
      return names.filter(function (one, i) {
        return bits & (1 << (from + i));
      });
    };
    const row = { flags: pick(0, ['pre-authent', 'hw-authent']),
                  indicators: pick(2, ['pkinit', 'pkinit-smartcard', 'otp']),
                  own: !!(bits & 32) };
    row.got = tokens.factorsFor(row.flags, row.indicators, row.own, 'It');
    factors.push(row);
  }

  const out = { accepts: accepts, negotiations: negotiations,
                factors: factors };
  try {
    await acceptRows();
    await negotiationRows();
  } finally {
    held.reverse().forEach(function (undo) { undo(); });
  }
  return out;

  async function acceptRows() {
    enter();
    const good = await ticket({});
    const send = async function (label, t, o, world, opts) {
      const sent = await apReq(t, o);
      await accept(label, sent, world, opts);
      return sent;
    };
    for (const etype of [17, 18, 19, 20, 23]) {
      for (const session of [17, 18, 19, 20, 23]) {
        const t = await ticket({ etype: etype, session: session });
        await send('ticket ' + etype + ', session ' + session, t,
                   { subkey: session });
        await send('in product, ticket ' + etype + ', session ' + session, t,
                   { subkey: 18 }, { product: true });
      }
    }
    for (const subkey of [0, 17, 23]) {
      await send('subkey ' + subkey, good, { subkey: subkey });
      await send('subkey ' + subkey + ' in product', good,
                 { subkey: subkey }, { product: true });
    }
    await send('no mutual option, the GSS flag', good, { mutual: false });
    await send('no mutual at all', good, { mutual: false, gssFlags: [32] });
    await send('the option alone', good, { gssFlags: [] });
    await send('no record', good, {}, {}, { record: false });
    await send('bindings', good, { bindings: keyFor(17, 'bindings') });
    await send('no checksum', good, { cksum: null });
    await send('no checksum, no mutual', good, { cksum: null,
                                                 mutual: false });
    await send('another checksum', good, { cksum: { type: 16,
                                                    checksum: utf8('x') } });
    await send('a short checksum', good, { cksum: {
      type: gss.CHECKSUM_TYPE_GSS, checksum: utf8('short') } });
    await send('a checksum of another end', good, { cksum: {
      type: gss.CHECKSUM_TYPE_GSS, checksum: new Uint8Array(24) } });

    // The ticket, and whose it is.
    for (const flags of [[], [1, 2, 3, 4, 8, 9, 10, 11, 13], [10, 11]]) {
      await send('flags ' + flags.join(), await ticket({ flags: flags,
        renew: true }), {});
    }
    for (const list of [['pkinit'], ['pkinit', 'hardware'], ['otp', 'x']]) {
      await send('indicators ' + list, await ticket({ indicators: list }),
                 {});
      await send('forged indicators ' + list, await ticket({
        indicators: list, verifier: { etype: 18, key: keyFor(18, 'z') } }),
      {});
    }
    await send('rubbish in authorization data', await ticket({ ad: [
      { type: 1, data: utf8('?') }, { type: 96, data: utf8('?') },
      { type: 128, data: utf8('pac') }] }), {});
    await send('another client', good, { cname: ['bob'] });
    await send('another client\'s realm', good, { crealm: 'OTHER' });
    await send('a client of two parts', await ticket({
      cname: ['host', 'x'] }), {});
    for (const offset of [-299000, 299000, -300000, -301000, 301000,
                          -1200000, 86400000]) {
      await send('a clock out by ' + offset, good, { offset: offset });
    }
    await send('half a second', good, { offset: -1000 },
               { now: NOW + 500 });
    await send('another tolerance', good, { offset: -30000 },
               { cfg: { 'krb5.clockSkew': 10 } });
    for (const end of [0, -1000, 1000, -HOUR]) {
      await send('a ticket ending at ' + end, await ticket({ end: end }), {});
    }
    await send('a ticket not begun', await ticket({
      start: new RealDate(NOW + HOUR) }), {});
    await send('no start', await ticket({ start: null }), {});

    // Whose service.
    const host = await ticket({ sname: ['host', 'ws01.example.com'],
                                kvno: 1 });
    const local = await ticket({ sname: ['HTTP', 'localhost'], kvno: 1 });
    const gone = await ticket({ sname: ['HTTP', 'elsewhere.invalid'],
                                kvno: 1 });
    for (const world of [{}, { product: true }, { reason: 'none was set' },
      { product: true, reason: 'none was set' }]) {
      const said = JSON.stringify(world);
      await send('another account ' + said, host, {}, world);
      await send('on demand ' + said, local, {}, world);
      await send('nobody ' + said, gone, {}, world);
      await send('no account ' + said, good, {}, Object.assign({
        accounts: {} }, world));
    }
    const kept = { accounts: { 'HTTP/web.example.com': { kvno: 6,
      retained: [{ kvno: 5, expiresAt: NOW + 9e6, etypes: [18] },
                 { kvno: 4, expiresAt: NOW - 1, etypes: [18] },
                 { kvno: 2, expiresAt: NOW + 5, etypes: [17] }] } } };
    for (const kvno of [6, 5, 4, 3, 2]) {
      await send('a stored key, version ' + kvno, await ticket({
        kvno: kvno }), {}, kept);
      await send('one version held, version ' + kvno, await ticket({
        kvno: kvno }), {});
    }
    await send('no version', await ticket({ wireKvno: null }), {});
    await send('another key', await ticket({ sealedKvno: 9 }), {});
    await send('another enctype named', await ticket({ wireEtype: 17 }), {});
    await send('no such enctype', await ticket({ wireEtype: 99 }), {});
    await send('DES', await ticket({ wireEtype: 3 }), {});
    await send('no ticket part inside', await ticket({
      part: utf8('nothing') }), {});
    await send('another session key', good, { authKey: keyFor(18, 'z') });
    await send('an authenticator of no enctype', good, { wireEtype: 99 });
    await send('an authenticator of another enctype', good,
               { wireEtype: 17 });
    await send('no authenticator inside', good, { proof: utf8('nothing') });

    // Once.
    const twice = await apReq(good, { cusec: 77 });
    const key = 'EXAMPLE.COM/alice/' + NOW + '/77';
    await accept('seen now', twice, { seen: [[key, NOW]] });
    await accept('seen inside the window', twice, { seen: [[key, NOW -
      600000]] });
    await accept('seen before it', twice, { seen: [[key, NOW - 600001]] });
    await accept('a full cache', twice, { seen: [['a', NOW], ['b', NOW]],
      cfg: { 'krb5.replayCacheMaxEntries': 2 } });
    await accept('a full cache of old ones', twice, { seen: [['a', 1],
      ['b', NOW]], cfg: { 'krb5.replayCacheMaxEntries': 2 } });
    await accept('accepted on another node', twice, { claim: 'used' });
    await accept('nobody can say', twice, { claim: 'the store is away' });

    // Whose realm.
    const acme = { id: 'acme', serves: ['ACME.EXAMPLE'] };
    const theirs = await ticket({ realm: 'ACME.EXAMPLE' });
    const nobodys = await ticket({ realm: 'NOWHERE.EXAMPLE' });
    for (const [label, t] of [['ours', good], ['theirs', theirs],
                              ['nobody\'s', nobodys]]) {
      await send(label + ' at the default realm', t, {});
      await send(label + ' at theirs', t, {}, acme);
      await send(label + ', routed', t, {}, acme, { realmRouted: true });
      await send(label + ' where nothing is served', t, {},
                 { id: 'acme', serves: [] });
      await send(label + ' with no KDC', t, {}, { serves: [], routes: {} });
    }
    await send('claimed by two', theirs, {}, Object.assign({ routes: {
      'ACME.EXAMPLE': 'first' } }, acme));

    // What is no AP-REQ.
    const whole = await apReq(good, { cusec: 5 });
    await accept('a limit', whole, { cfg: {
      'krb5.serviceMaxTokenBytes': whole.token.length } });
    await accept('over the limit', whole, { cfg: {
      'krb5.serviceMaxTokenBytes': whole.token.length - 1 } });
    for (const [label, bytes] of [['nothing', new Uint8Array(0)],
      ['a bare AP-REQ', whole.inner], ['text', utf8('hello there')],
      ['an AP-REP', gss.encodeInitialContextToken(gss.TOK_ID.AP_REP,
                                                  whole.inner)],
      ['a KRB-ERROR', gss.encodeInitialContextToken(gss.TOK_ID.KRB_ERROR,
                                                    utf8('x'))],
      ['a token nobody knows', gss.encodeInitialContextToken(
        new Uint8Array([9, 9]), whole.inner)],
      ['a mechanism token of nothing', gss.encodeInitialContextToken(
        gss.TOK_ID.AP_REQ, new Uint8Array(0))],
      ['SPNEGO', sp.encodeNegTokenInit({ mechToken: whole.token }).token]]) {
      await accept(label, { token: bytes });
    }
    for (const bytes of spoil(whole.token, 150)) {
      await accept('damaged', { token: bytes, session: whole.session,
                                profile: whole.profile });
    }
  }

  async function negotiationRows() {
    enter();
    const K = sp.KRB5_MECH_OID;
    const M = sp.MS_KRB5_MECH_OID;
    const good = await ticket({});
    const header = function (sent, token, more) {
      return Object.assign({ session: sent && sent.session,
        profile: sent && sent.profile, headers: { authorization:
          'Negotiate ' + Buffer.from(token).toString('base64') } }, more);
    };
    const micOf = async function (sent, der, o) {
      return await sp.computeMechListMic(Object.assign({
        key: sent.subkey.key, etype: sent.subkey.etype, role: 'initiator',
        mechListDer: der, sequenceNumber: 0 }, o));
    };
    const init = async function (mechs, o, mic) {
      const sent = await apReq(good, o);
      const der = sp.mechTypeListDer(mechs);
      const made = sp.encodeNegTokenInit({ mechTypes: mechs,
        mechToken: sent.token, mechListMic: mic ? await mic(sent, der)
          : null });
      return { sent: sent, der: der, request: header(sent, made.token) };
    };

    for (const text of ['', 'Negotiate', 'Negotiate ', ' ', 'Basic YTpi',
      'negotiate YQ==', 'NEGOTIATE\tYQ==', 'Negotiate  YQ== ',
      'Negotiate YQ== x', 'Negotiate Y-_=', 'NegotiateYQ==', 'Negotiate =',
      'Negotiate YQ==YQ==', 'Negotiate YQ', 'Negotiate YIIB', ' Bearer x',
      '\u00a0Negotiate\u00a0YQ==', 'Negotiate \u00e9']) {
      await negotiate('header ' + JSON.stringify(text), { headers: {
        authorization: text } });
      await negotiate('in product, ' + JSON.stringify(text), { headers: {
        authorization: text }, secure: true }, {}, { product: true });
    }
    for (const mechs of [[K], [M], [K, M, NTLM], [M, K], [NTLM, K],
                         [NTLM], ['1.2.3']]) {
      const said = 'offering ' + mechs.join();
      await negotiate(said, (await init(mechs)).request);
      await negotiate(said + ' with a MIC', (await init(mechs, {},
                                                        micOf)).request);
      await negotiate(said + ', no token', header(null, sp
        .encodeNegTokenInit({ mechTypes: mechs }).token));
      await negotiate(said + ', mutual off', (await init(mechs)).request,
                      { mutualOff: true });
      for (const only of [[], [M], [NTLM]]) {
        await negotiate(said + ' where only [' + only + '] is done',
                        (await init(mechs)).request, { supported: only });
      }
    }
    await negotiate('a MIC over the tag', (await init([K], {},
      function (sent, der) {
        return micOf(sent, asn1.encContext(0, der));
      })).request);
    await negotiate('a MIC of the acceptor\'s role', (await init([K], {},
      function (sent, der) {
        return micOf(sent, der, { role: 'acceptor' });
      })).request);
    await negotiate('a MIC of nothing', (await init([K], {}, async function () {
      return new Uint8Array(3);
    })).request);
    await negotiate('a MIC in the session key', (await init([K],
      { subkey: 0 }, micOf)).request);
    const raw = await apReq(good, {});
    await negotiate('bare Kerberos', header(raw, raw.token));
    await negotiate('bare Kerberos, a MIC wanted', header(raw, raw.token),
                    { wantMic: true });
    const quiet = await apReq(good, { mutual: false, gssFlags: [] });
    await negotiate('no mutual', header(quiet, sp.encodeNegTokenInit({
      mechToken: quiet.token }).token));
    const late = await apReq(good, { offset: -1200000 });
    await negotiate('a refused ticket', header(late, sp.encodeNegTokenInit({
      mechToken: late.token }).token));
    const odd = await apReq(await ticket({ wireEtype: 99 }), {});
    await negotiate('an acceptor that throws', header(odd, sp
      .encodeNegTokenInit({ mechToken: odd.token }).token));
    await negotiate('recorded by the acceptor', (await init([K])).request,
                    { record: true, via: 'a door of its own' });

    // The second round.
    const wants = { wantMic: true };
    const round = async function (label, o) {
      const first = await init([K, NTLM], o.ap);
      const v = await negotiate(label + ': first', Object.assign(
        first.request, { ip: '10.0.0.1' }), Object.assign({}, wants,
        o.door), {}, o.keep);
      const mic = o.mic ? await o.mic(first.sent, first.der)
        : o.mic === null ? null : await micOf(first.sent, first.der);
      const next = header(first.sent, sp.encodeNegTokenResp({
        mechListMic: mic }), { ip: o.ip || '10.0.0.1', secure: o.secure });
      if (o.cookie !== false) {
        next.headers.cookie = 'a=b; sts_spnego_negotiation=' + (o.cookie ||
          v.pendingId) + '; c=d';
      }
      const world = Object.assign({}, o.world);
      await negotiate(label + ': second', next, Object.assign({}, wants,
        o.next), world, true);
      if (o.again) {
        await negotiate(label + ': again', next, wants, {}, true);
      }
      return next;
    };
    await round('with the cookie', { again: true, secure: true });
    await round('without it', { cookie: false, again: true });
    await round('from another address', { cookie: false, ip: '10.9.9.9' });
    await round('another cookie', { cookie: 'x'.repeat(24) });
    await round('no cookie\'s value', { cookie: 'short' });
    await round('no MIC', { mic: null });
    await round('no MIC, no cookie', { mic: null, cookie: false });
    await round('a wrong MIC', { mic: async function () {
      return new Uint8Array(28);
    } });
    await round('a wrong MIC, no cookie', { cookie: false,
      mic: async function (sent, der) {
        return micOf(sent, der, { key: keyFor(18, 'z') });
      } });
    await round('another door', { next: { door: '/elsewhere' } });
    await round('mutual off', { door: { mutualOff: true } });
    await round('no mutual', { ap: { mutual: false, gssFlags: [] } });
    await round('too late', { world: { now: NOW + 86400000 } });
    await round('used elsewhere', { world: { claim: 'used' } });
    await round('unprovable', { world: { claim: 'the store is away' } });
    await round('one of two waiting, first', { cookie: false,
                                              ap: { subkey: 17 } });
    await round('one of two waiting, second', { cookie: false, keep: true,
      mic: null });
    await round('one of three waiting', { cookie: false, keep: true });
    await negotiate('nothing waiting', header(null, sp.encodeNegTokenResp({
      mechListMic: new Uint8Array(16) })));
    const base = (await init([K, NTLM], { cusec: 9 }, micOf));
    const bytes = new Uint8Array(Buffer.from(base.request.headers
      .authorization.slice(10), 'base64'));
    for (const one of spoil(bytes, 60)) {
      await negotiate('damaged', header(base.sent, one));
    }
  }
};

module.exports = { build: build };
