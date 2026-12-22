// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// File: kdc-vectors.js
//
// THE KERBEROS KDC (#444, phase 9): what `kerberos/`'s service modules make
// of a broad set of inputs, good, hostile and malformed, for `sts-kdc`'s
// `tests/kdc_vectors.rs` to reproduce. `crypto-vectors.js` runs it and
// writes the answer; it is kept here because that file is long enough.
//
// Nothing here is secret: every key is derived from a fixed string.
// A tool, so it logs nothing.

'use strict';

const path = require('path');
const nodeCrypto = require('crypto');

const hex = function (b) { return Buffer.from(b).toString('hex'); };

const keyFor = function (etype, name) {
  const size = { 17: 16, 18: 32, 19: 16, 20: 32, 23: 16 }[etype];
  return new Uint8Array(nodeCrypto.createHash('sha256')
    .update('kdc ' + etype + ' ' + name).digest().subarray(0, size));
};

// Node's answer as JSON: bytes as hex, a Date as ISO 8601, `undefined`
// dropped. A lone surrogate is written as U+FFFD, because that is what
// `sts-kdc` shows of one; the code units are compared through the bytes.
const norm = function (v) {
  if (v === null || v === undefined) {
    return v === null ? null : undefined;
  }
  if (v instanceof Uint8Array) {
    return hex(v);
  }
  if (v instanceof Date) {
    return v.toISOString();
  }
  if (typeof v === 'string') {
    return v.toWellFormed();
  }
  if (Array.isArray(v)) {
    return v.map(function (e) { return norm(e === undefined ? null : e); });
  }
  if (typeof v === 'object') {
    const out = {};
    Object.keys(v).forEach(function (k) {
      const n = norm(v[k]);
      if (n !== undefined) {
        out[k] = n;
      }
    });
    return out;
  }
  return v;
};

// A specification handed to a builder, as `sts-kdc`'s test reads it back: a
// Date as its milliseconds, and a string that is not well-formed UTF-16 as
// its code units.
const specOf = function (v) {
  if (v instanceof Date) {
    return v.getTime();
  }
  if (v instanceof Uint8Array) {
    return hex(v);
  }
  if (typeof v === 'string' && !v.isWellFormed()) {
    return Array.from({ length: v.length }, function (_, i) {
      return v.charCodeAt(i);
    });
  }
  if (Array.isArray(v)) {
    return v.map(specOf);
  }
  if (v && typeof v === 'object') {
    const out = {};
    Object.keys(v).forEach(function (k) {
      out[k] = specOf(v[k]);
    });
    return out;
  }
  return v;
};

const attempt = async function (f) {
  try {
    return { ok: norm(await f()) };
  } catch (e) {
    return { error: ((e && e.message) || String(e)).toWellFormed() };
  }
};

// Every way a run of bytes is spoiled for the readers: each length cut, and
// each byte changed in three ways. `limit` keeps a long input's set small by
// stepping through it.
const spoil = function (bytes, limit) {
  const b = new Uint8Array(bytes);
  const step = Math.max(1, Math.floor(b.length / limit));
  const out = [];
  for (let n = 0; n < b.length; n += step) {
    out.push(b.slice(0, n));
    [0xff, 0x01, 0x80].forEach(function (mask) {
      const c = b.slice();
      c[n] ^= mask;
      out.push(c);
    });
  }
  return out;
};

// ---- NDR and the PAC ------------------------------------------------------

const DOMAIN = 'S-1-5-21-1004336348-1177238915-682003330';
const AT = new Date('2026-03-04T05:06:07Z');

const logonSpecs = function () {
  return {
    minimal: { userId: 1105, primaryGroupId: 513 },
    alice: {
      logonTime: AT, passwordLastSet: new Date(AT.getTime() - 86400000),
      effectiveName: 'alice', fullName: 'Alice Ä 漢 𝄞', logonServer: 'DC01',
      logonDomainName: 'EXAMPLE', logonDomainId: DOMAIN, userId: 1105,
      primaryGroupId: 513, logonCount: 1,
      groups: [{ relativeId: 513 }, { relativeId: 512, attributes: 0x1f },
        { relativeId: 1200, attributes: 0xe0000067 }],
      extraSids: [{ sid: 'S-1-18-1' },
        { sid: 'S-1-5-21-1-2-3-512', attributes: 0x30 }],
      userAccountControl: 0x210
    },
    everything: {
      logonTime: AT, logoffTime: AT, kickOffTime: null,
      passwordLastSet: AT, passwordCanChange: AT, passwordMustChange: AT,
      effectiveName: '', fullName: 'a\ud800b', logonScript: 'x.cmd',
      profilePath: '\\\\srv\\p', homeDirectory: 'H', homeDirectoryDrive: 'H:',
      logonCount: 70000, badPasswordCount: 3, userId: 0, primaryGroupId: 514,
      userFlags: 0x3fef, userSessionKey: new Uint8Array(16).fill(7),
      logonServer: 'S', logonDomainName: 'D', logonDomainId: 'S-1-5',
      userAccountControl: 0xffffffff, subAuthStatus: 9,
      lastSuccessfulILogon: AT, lastFailedILogon: 'never',
      failedILogonCount: 2, resourceGroupDomainSid: DOMAIN,
      resourceGroups: [{ relativeId: 2000 }, { relativeId: 2001,
                                                attributes: 1 }]
    },
    flagsWithoutSids: { userId: 5, primaryGroupId: 5, userFlags: 0x220 },
    sidsWithoutFlag: { userId: 5, primaryGroupId: 5, userFlags: 0,
      extraSids: [{ sid: 'S-1-5-32-544' }],
      resourceGroups: [{ relativeId: 1 }] },
    oldTimes: { userId: 5, primaryGroupId: 5, logonTime: new Date(-1e13),
      logoffTime: new Date(4e12 + 123), kickOffTime: new Date(1.5) },
    badDomain: { userId: 5, primaryGroupId: 5, logonDomainId: 'EXAMPLE' },
    badExtra: { userId: 5, primaryGroupId: 5,
      extraSids: [{ sid: 'S-1-5-' }] },
    longSid: { userId: 5, primaryGroupId: 5,
      logonDomainId: 'S-1-5' + '-1'.repeat(16) },
    spacedSid: { userId: 5, primaryGroupId: 5,
      logonDomainId: ' ' + DOMAIN + '\n' }
  };
};

const CLAIMS = {
  mixed: { arrays: [{ claims: [
    { id: 'ad://ext/department', type: 3, values: ['Sales', 'é漢'] },
    { id: 'ad://ext/level', type: 1, values: [-5, '9223372036854775807',
      ' -9223372036854775808 '] },
    { id: 'ad://ext/count', type: 2, values: ['18446744073709551615', 7,
      '0007'] },
    { id: 'ad://ext/on', type: 6, values: [true, 'false', 1, '0'] }] },
  { sourceType: 2, claims: [{ id: 'cert', type: 3, values: [12, true] }] },
  { sourceType: 9, claims: [] }] },
  none: { arrays: [] },
  noId: { arrays: [{ claims: [{ id: '', type: 3, values: ['a'] }] }] },
  badType: { arrays: [{ claims: [{ id: 'x', type: 4, values: ['a'] }] }] },
  noValues: { arrays: [{ claims: [{ id: 'x', type: 3, values: [] }] }] },
  nullValue: { arrays: [{ claims: [{ id: 'x', type: 3, values: [null] }] }] },
  nul: { arrays: [{ claims: [{ id: 'x', type: 3, values: ['a\u0000'] }] }] },
  badBool: { arrays: [{ claims: [{ id: 'x', type: 6, values: ['yes'] }] }] },
  fraction: { arrays: [{ claims: [{ id: 'x', type: 1, values: [1.5] }] }] },
  words: { arrays: [{ claims: [{ id: 'x', type: 1, values: ['1e3'] }] }] },
  tooBig: { arrays: [{ claims: [{ id: 'x', type: 1,
                                  values: ['0009223372036854775808'] }] }] },
  negative: { arrays: [{ claims: [{ id: 'x', type: 2, values: [-1] }] }] },
  minusZero: { arrays: [{ claims: [{ id: 'x', type: 2, values: ['-0'] }] }] },
  huge: { arrays: [{ claims: [{ id: 'x', type: 2, values: [1e30] }] }] }
};

// An XPRESS-Huffman stream written by hand: every symbol of `text` as a
// literal under a flat nine-bit code, which 512 symbols fill exactly.
const flatHuffman = function (bytes) {
  const words = [];
  let acc = 0;
  let bits = 0;
  bytes.forEach(function (b) {
    acc = (acc << 9) | b;
    bits += 9;
    while (bits >= 16) {
      words.push((acc >>> (bits - 16)) & 0xffff);
      bits -= 16;
      acc &= (1 << bits) - 1;
    }
  });
  words.push((acc << (16 - bits)) & 0xffff, 0, 0);
  const out = new Uint8Array(256 + words.length * 2);
  out.fill(0x99, 0, 256);
  words.forEach(function (w, i) {
    out[256 + i * 2] = w & 0xff;
    out[257 + i * 2] = w >> 8;
  });
  return out;
};

const buildPacVectors = async function (K) {
  const kpac = require(path.join(K, 'krb5_pac.js'));
  const ndr = require(path.join(K, 'krb5_ndr.js'));
  const msgs = require(path.join(K, 'krb5_messages.js'));
  const out = { logon: [], claims: [], sids: [], signed: [], resigned: [],
                parsed: [], claimsInfo: [], inflated: [], found: [] };

  const specs = logonSpecs();
  for (const name of Object.keys(specs)) {
    out.logon.push({ name: name, spec: specOf(specs[name]),
                     got: await attempt(function () {
      return kpac.encodeLogonInfo(specs[name]);
    }) });
  }
  for (const name of Object.keys(CLAIMS)) {
    out.claims.push({ name: name, spec: norm(CLAIMS[name]),
      set: await attempt(function () {
        return kpac.encodeClaimsSet(CLAIMS[name]);
      }),
      metadata: await attempt(function () {
        return kpac.encodeClaimsSetMetadata(CLAIMS[name]);
      }) });
  }
  for (const text of ['S-1-5', DOMAIN, 'S-1-281474976710655-4294967295',
    's-1-5', 'S-1', 'S-1-5-', 'S-1-5-x', '', ' S-1-5-1 ', '\ufeffS-1-5',
    '\u0085S-1-5', 'S-1-5' + '-1'.repeat(15), 'S-1-5' + '-1'.repeat(16)]) {
    out.sids.push({ text: text, parsed: await attempt(function () {
      return ndr.parseSidText(text);
    }), requestor: await attempt(function () {
      return kpac.encodeRequestorSid(text);
    }) });
  }

  // Signed PACs: every pairing of key etypes, with and without each of the
  // optional signatures.
  const contents = function () {
    return {
      logonInfo: specs.alice,
      clientInfo: { clientId: AT, name: 'alice' },
      upnDns: { upn: 'alice@example.com', dnsDomainName: 'EXAMPLE.COM',
                samName: 'alice', sid: DOMAIN + '-1105' },
      clientClaims: CLAIMS.mixed, attributes: 1,
      requestorSid: DOMAIN + '-1105',
      delegationInfo: { s4u2proxyTarget: 'HTTP/a.example.com',
        transitedServices: ['HTTP/b@EXAMPLE.COM', 'HTTP/c@EXAMPLE.COM'] }
    };
  };
  const ticket = new Uint8Array(100).fill(0x5a);
  const pacs = {};
  for (const [serverEtype, kdcEtype] of [[18, 18], [17, 18], [23, 23],
    [19, 20], [20, 19], [18, 23], [16, 18], [18, 99]]) {
    for (const mode of [0, 1, 2, 3]) {
      const signing = {
        serverKey: { etype: serverEtype, key: keyFor(serverEtype, 'server') },
        kdcKey: { etype: kdcEtype, key: keyFor(kdcEtype, 'krbtgt') },
        includeTicketSignature: (mode & 1) !== 0,
        includeExtendedKdcSignature: (mode & 2) !== 0,
        ticketBytes: mode === 3 || serverEtype !== 18 ? ticket : undefined,
        rodcIdentifier: mode === 2 ? 0x1234 : undefined
      };
      const spec = Object.assign(contents(), signing);
      const got = await attempt(function () { return kpac.buildPac(spec); });
      out.signed.push({ serverEtype: serverEtype, kdcEtype: kdcEtype,
        serverKey: norm(signing.serverKey.key), kdcKey: norm(
          signing.kdcKey.key), ticket: norm(signing.ticketBytes) || null,
        mode: mode, rodc: signing.rodcIdentifier || null, got: got });
      if (got.ok) {
        pacs[serverEtype + '-' + kdcEtype + '-' + mode] =
          Buffer.from(got.ok, 'hex');
      }
    }
  }
  const bare = await kpac.buildPac({ logonInfo: specs.minimal,
    clientInfo: { clientId: null, name: '' }, upnDns: { constructedUpn: true,
      upn: 'x@y', dnsDomainName: null }, attributes: undefined,
    serverKey: { etype: 18, key: keyFor(18, 'server') },
    kdcKey: { etype: 18, key: keyFor(18, 'krbtgt') } });

  // Re-signing: each source under new keys, with the claims kept, removed
  // and replaced, and the delegation information kept and replaced.
  const sources = { full: pacs['17-18-3'], rc4: pacs['23-23-1'], bare: bare,
    junk: new Uint8Array(40).fill(1), empty: new Uint8Array(0),
    signaturesOnly: kpac.assemblePac([{ type: 6, bytes: new Uint8Array(16) }])
      .bytes };
  const again = { serverKey: { etype: 18, key: keyFor(18, 'other') },
    kdcKey: { etype: 17, key: keyFor(17, 'other krbtgt') },
    ticketBytes: ticket, includeTicketSignature: true,
    includeExtendedKdcSignature: true };
  out.again = norm(again);
  for (const name of Object.keys(sources)) {
    for (const claims of ['keep', 'remove', 'replace', 'bad']) {
      for (const delegation of [false, true]) {
        const spec = Object.assign({}, again);
        if (claims !== 'keep') {
          spec.clientClaims = { remove: null, replace: CLAIMS.mixed,
                                bad: CLAIMS.badType }[claims];
        }
        if (delegation) {
          spec.delegationInfo = { s4u2proxyTarget: null,
                                  transitedServices: [] };
        }
        out.resigned.push({ source: norm(sources[name]), claims: claims,
          delegation: delegation, got: await attempt(function () {
            return kpac.resignPac(sources[name], spec);
          }) });
      }
    }
  }

  // Reading, and each signature's verdict: whole PACs, PACs read with the
  // wrong keys, and every kind of damage.
  const read = async function (bytes, keys) {
    const got = await attempt(function () { return kpac.parsePac(bytes); });
    const row = { bytes: norm(bytes), got: got };
    if (keys) {
      const pac = kpac.parsePac(bytes);
      row.keys = norm(keys);
      row.verdicts = norm(await kpac.verifySignatures(pac, keys));
    }
    out.parsed.push(row);
  };
  const right = { serverKey: { etype: 17, key: keyFor(17, 'server') },
    kdcKey: { etype: 18, key: keyFor(18, 'krbtgt') }, ticketBytes: ticket };
  const full = pacs['17-18-3'];
  await read(full, right);
  await read(full, { serverKey: right.serverKey });
  await read(full, { kdcKey: right.kdcKey });
  await read(full, {});
  await read(full, { serverKey: right.kdcKey, kdcKey: right.serverKey,
                     ticketBytes: ticket });
  await read(full, { serverKey: { etype: 17, key: keyFor(17, 'wrong') },
    kdcKey: { etype: 18, key: keyFor(18, 'wrong') },
    ticketBytes: new Uint8Array(3) });
  await read(pacs['23-23-3'], { serverKey: { etype: 23,
    key: keyFor(23, 'server') }, kdcKey: { etype: 23,
    key: keyFor(23, 'krbtgt') }, ticketBytes: ticket });
  await read(pacs['19-20-2'], { serverKey: { etype: 19,
    key: keyFor(19, 'server') }, kdcKey: { etype: 20,
    key: keyFor(20, 'krbtgt') } });
  await read(bare, right);
  const short = kpac.assemblePac([{ type: 6, bytes: new Uint8Array(2) },
    { type: 7, bytes: new Uint8Array([1, 2, 3, 4, 5]) },
    { type: 16, bytes: new Uint8Array(30) }]).bytes;
  await read(short, right);
  // Every buffer type by itself, with empty and odd contents.
  const guid = Uint8Array.from({ length: 18 }, function (_, i) {
    return i * 11;
  });
  const oddities = [];
  for (let type = 0; type <= 21; type++) {
    [new Uint8Array(0), new Uint8Array(1), guid,
      new Uint8Array(64).fill(0xff)].forEach(function (bytes) {
      oddities.push({ type: type, bytes: bytes });
    });
  }
  await read(kpac.assemblePac(oddities.slice(0, 60)).bytes);
  await read(kpac.assemblePac(oddities.slice(60)).bytes);
  await read(kpac.assemblePac(oddities).bytes);
  for (const name of Object.keys(specs)) {
    if (!out.logon.find(function (l) { return l.name === name; }).got.ok) {
      continue;
    }
    const bytes = kpac.encodeLogonInfo(specs[name]);
    await read(kpac.assemblePac([{ type: 1, bytes: bytes },
      { type: 1, bytes: bytes }, { type: 10, bytes: kpac.encodeClientInfo({
        clientId: AT, name: 'a\udc00' }) }]).bytes);
    for (const bad of spoil(bytes, 60)) {
      await read(kpac.assemblePac([{ type: 1, bytes: bad }]).bytes);
    }
  }
  const pieces = [
    [10, kpac.encodeClientInfo({ clientId: AT, name: 'alice' })],
    [12, kpac.encodeUpnDnsInfo({ upn: 'a@b', dnsDomainName: 'B',
                                 samName: 'a', sid: DOMAIN })],
    [12, kpac.encodeUpnDnsInfo({ upn: 'a@b', dnsDomainName: 'B',
                                 samName: null })],
    [17, kpac.encodeAttributesInfo(0xf2)],
    [18, kpac.encodeRequestorSid(DOMAIN + '-500')],
    [11, kpac.encodeDelegationInfo({ s4u2proxyTarget: 'HTTP/x',
      transitedServices: ['a', 'bb', null] })],
    [13, kpac.encodeClaimsSetMetadata(CLAIMS.mixed)]];
  for (const [type, bytes] of pieces) {
    for (const bad of [bytes].concat(spoil(bytes, 150))) {
      await read(kpac.assemblePac([{ type: type, bytes: bad }]).bytes);
    }
  }
  for (const bad of spoil(full.subarray(0, 200), 200)) {
    await read(bad);
  }

  // Claims sets by themselves, compressed ones included.
  const set = kpac.encodeClaimsSet(CLAIMS.mixed);
  for (const bad of [set].concat(spoil(set, 300))) {
    out.claimsInfo.push({ bytes: norm(bad), got: await attempt(function () {
      return kpac.parseClaimsSet(bad);
    }) });
  }
  const metadata = kpac.encodeClaimsSetMetadata(CLAIMS.mixed);
  const wrapped = function (inner, size, format) {
    // The metadata around other contents: its sizes and format replaced.
    const m = new Uint8Array(64 + inner.length);
    m.set(metadata.subarray(0, 56));
    const v = new DataView(m.buffer);
    v.setUint32(20, inner.length, true);
    v.setUint16(28, format, true);
    v.setUint32(32, size, true);
    v.setUint32(48, inner.length, true);
    m.set(inner, 52);
    return m;
  };
  const packed = flatHuffman(set);
  const inflate = [[packed, set.length], [packed, set.length - 1],
    [packed, 0], [packed, 11 * 1024 * 1024], [packed.subarray(0, 200), 10],
    [new Uint8Array(300), 10], [new Uint8Array(300).fill(0x11), 10],
    [new Uint8Array(300).fill(0x99), 70000]];
  // Symbols past 255 are matches; a table of two one-bit symbols, a literal
  // and a match of each kind, reaches every branch of the length code.
  [256, 257, 256 + 15, 256 + 16, 256 + 0x1f, 256 + 0xf0].forEach(
    function (symbol) {
      const table = new Uint8Array(256);
      table[65 >> 1] |= 0x10;
      table[symbol >> 1] |= symbol & 1 ? 0x10 : 0x01;
      [[0, 0x80, 0, 0, 5], [0x55, 0x55, 0x55, 0x55, 0xff, 0x20, 0, 9],
        [0, 0x40, 0, 0, 0xff, 0, 0, 0x40, 0, 0, 0],
        [0, 0x40, 0, 0, 0xff, 3, 0], [0xff, 0x7f, 0xff, 0xff, 1, 2, 3]]
        .forEach(function (stream) {
          const all = new Uint8Array(256 + 40);
          all.set(table);
          all.set(stream, 256);
          [1, 20, 300].forEach(function (size) {
            inflate.push([all, size]);
          });
        });
    });
  for (const [bytes, size] of inflate) {
    out.inflated.push({ bytes: norm(bytes), size: size,
      got: await attempt(function () {
        return kpac.decompressXpressHuffman(bytes, size);
      }) });
  }
  for (const [inner, size, format] of [[packed, set.length, 4], [set, 0, 0],
    [set, 0, 2], [set, 0, 3], [set, 0, 7], [packed, 3, 4]]) {
    await read(kpac.assemblePac([{ type: 15,
      bytes: wrapped(inner, size, format) }]).bytes);
  }

  // The PAC inside a ticket's authorization data.
  const ad = function (type, data) { return { type: type, data: data }; };
  const nest = function (depth, type, list) {
    let data = list;
    for (let i = 0; i < depth; i++) {
      data = [ad(type, msgs.encAuthorizationData(data))];
    }
    return data;
  };
  const one = [ad(128, new Uint8Array([1, 2, 3]))];
  const many = [];
  for (let i = 0; i < 70; i++) {
    many.push(ad(128, new Uint8Array([i])));
  }
  for (const list of [[], one, kpac.wrapPacAsAuthorizationData(ticket),
    nest(4, 1, one), nest(5, 1, one), nest(2, 8, one.concat(one)),
    nest(1, 4, one), [ad(1, new Uint8Array([1, 2]))].concat(one),
    nest(1, 1, many), many, [ad(142, ticket), ad(1, new Uint8Array(0))]]) {
    out.found.push({ list: norm(list), got: norm(kpac.findPacs(list)) });
  }
  return out;
};

// ---- The rules about principals -------------------------------------------

// A repeatable stream of choices: the same rows at every run.
const chooser = function (seed) {
  let n = 0;
  return function (list) {
    n += 1;
    const d = nodeCrypto.createHash('sha256').update(seed + ' ' + n).digest();
    return list[d.readUInt32BE(0) % list.length];
  };
};

// `krb5_principals.js` with its settings and its mode answered from a table,
// and the table each row was answered under.
const withPrincipals = async function (ROOT, body) {
  const config = require(path.join(ROOT, 'common/config.js'));
  const mode = require(path.join(ROOT, 'common/mode.js'));
  const p = require(path.join(ROOT, 'kerberos/krb5_principals.js'));
  const held = { value: config.value, allows: mode.allowsValue,
                 now: Date.now };
  const cfg = {};
  const answers = { product: false };
  config.value = function (key) {
    return Object.prototype.hasOwnProperty.call(cfg, key) ? cfg[key]
      : held.value.apply(config, arguments);
  };
  mode.allowsValue = function (key, value) {
    return key === 'krb5.enctypes'
      ? !(answers.product && [].concat(value).map(String).includes('23'))
      : held.allows.apply(mode, arguments);
  };
  try {
    return await body(p, cfg, answers);
  } finally {
    config.value = held.value;
    mode.allowsValue = held.allows;
    Date.now = held.now;
    p.setKeySource({ personKeys: function () { return { state: 'unknown' }; },
                     serviceKeys: function () { return null; } });
  }
};

const principalOf = function (p) {
  return { name: p.name, type: p.type, realm: p.realm, salt: p.salt,
           password: p.password || null, etypes: p.etypes, kvno: p.kvno,
           iterations: p.iterations || {},
           directoryKeys: !!p.directoryKeys, rid: p.pac.rid,
           retiredRids: p.retiredRids || [] };
};

const buildPrincipalVectors = function (ROOT) {
  return withPrincipals(ROOT, async function (p, cfg, answers) {
    const out = { parsed: [], etypes: [], keys: [], rids: [], names: [],
                  enterprise: [], signOut: [], retained: [], salts: [] };
    for (const list of [['18', '17'], ['18', '18', ' 17 '], [], ['', ' '],
      ['3'], ['aes'], ['018'], ['18.0'], ['+18'], ['23', '16', 'x'],
      ['99999999999999999999'], ['1e1'], ['\ufeff18']]) {
      out.parsed.push({ list: list, got: p.parseEtypes(list) });
    }
    const all = p.all();
    out.configured = p.KDC_ETYPES;
    out.principals = all.map(principalOf);
    const shapes = all.concat([
      Object.assign({}, all[1], { iterations: { 17: 4096, 18: 600000,
                                                20: 5000000000, 19: 0 } }),
      Object.assign({}, all[1], { iterations: { 17: -5, 18: 4096,
                                                20: 32768, 19: 1 },
                                  etypes: [17, 18, 19, 20, 23] })]);
    for (const shape of shapes) {
      for (const product of [false, true]) {
        for (const send of ['omit', 'SEND', '']) {
          answers.product = product;
          cfg['krb5.s2kparams'] = send;
          for (const asked of [null, [], [18, 17], [17, 18, 17], [23],
            [23, 18], [1, 3], [23, 23], [20, 19, 18, 17, 23, 16]]) {
            out.etypes.push({ principal: principalOf(shape),
              product: product, send: send, asked: asked,
              supported: p.supportedEtypes(shape),
              info: norm(p.etypeInfo2For(shape, asked || undefined)),
              chosen: p.chooseEtype(shape, asked),
              withheld: p.onlyWithheldEtypes(asked) });
          }
        }
      }
    }
    for (const one of all) {
      for (const product of [false, true]) {
        for (const etype of [17, 18, 19, 20, 23]) {
          answers.product = product;
          out.keys.push({ principal: principalOf(one), product: product,
            etype: etype, got: await attempt(function () {
              return p.longTermKey(one, etype);
            }) });
        }
      }
    }
    answers.product = false;

    // RIDs: beside the fixtures, and past one another.
    const holders = all.map(function (one) {
      return { key: one.name.join('/') + '@' + one.realm, rid: one.pac.rid,
               retired: one.retiredRids || [] };
    });
    for (const name of [['dave'], ['dave', 'x'], ['Ünï'], [''], ['alice']]) {
      for (const retired of [[], [5000], [5000, 5000, 7], [1, 2, 3, 4]]) {
        out.rids.push({ name: name, realm: 'EXAMPLE.COM', holders: holders,
          retired: retired, got: p.autoRidFor(name, 'EXAMPLE.COM',
                                              retired) });
      }
      const first = p.autoRidFor(name, 'EXAMPLE.COM', []);
      const label = p.autoRidFor(name, 'EXAMPLE.COM', [first]);
      out.rids.push({ name: name, realm: 'EXAMPLE.COM', holders: holders,
        retired: [first, label, label + 1], got: p.autoRidFor(name,
          'EXAMPLE.COM', [first, label, label + 1]) });
      // The next one along is held by somebody.
      const third = p.autoRidFor(name, 'EXAMPLE.COM', [9]);
      const blocker = all[1];
      const was = blocker.pac.rid;
      blocker.pac.rid = third;
      blocker.retiredRids = [third + 1];
      out.rids.push({ name: name, realm: 'EXAMPLE.COM',
        holders: holders.map(function (h, i) {
          return i === 1 ? { key: h.key, rid: third, retired: [third + 1] }
            : h;
        }), retired: [9], got: p.autoRidFor(name, 'EXAMPLE.COM', [9]) });
      blocker.pac.rid = was;
      blocker.retiredRids = [];
    }

    // Names of services, by the seeded trust and this realm's own domain.
    const register = p.trustRegister();
    out.trusts = register.seedEntries().map(function (e) {
      return { dn: 'cn=' + e.cn, data: e.attributes.stsKrb5TrustData,
               keys: e.attributes.stsKrb5TrustKeys };
    });
    out.realm = { id: 'default', realm: p.REALM, domain: p.DOMAIN,
                  domainSid: p.DOMAIN_SID, serviceDomains: p.SERVICE_DOMAINS,
                  served: p.realmsServed() };
    for (const host of ['web.' + p.DOMAIN, p.DOMAIN, 'WEB.' +
      p.DOMAIN.toUpperCase(), 'x' + p.DOMAIN, 'app.partner.com',
      'partner.com', 'apartner.com', 'localhost', '', '.', 'a.b.PARTNER.com',
      'partner.com.', p.DOMAIN + '.partner.com']) {
      for (const name of [['HTTP', host], ['HTTP', host, 'x'], [host],
        ['x', 'y', host]]) {
        out.names.push({ name: name, realm: p.realmForService(name) });
      }
    }
    out.sids = [p.REALM, 'PARTNER.COM', 'OTHER', ''].map(function (r) {
      return { realm: r, sid: p.domainSidFor(r) };
    });
    for (const [realm, name, domain] of [['R', 'n', 'd'],
      ['EXAMPLE.COM', 'WS01', 'Example.Com'], ['', '', '']]) {
      out.salts.push({ realm: realm, name: name, domain: domain,
        user: p.userSalt(realm, name), host: p.hostSalt(realm, name,
                                                        domain) });
    }

    // NT-ENTERPRISE names, under every kind of directory.
    const people = {
      'upn:one@example.com': ['one'], 'upn:two@example.com': ['a', 'b'],
      'upn:x@partner.com': ['xavier'], 'username:implied': ['implied'],
      'username:many': ['m1', 'm2'], 'mail:post@elsewhere.org': ['poster'],
      'mail:both@elsewhere.org': ['p', 'q'],
      'mail:implied@example.com': ['wrong']
    };
    const sources = {
      none: null,
      answers: function (kind, value) {
        return people[kind + ':' + value] || [];
      },
      silent: function () { return null; },
      broken: function () { throw new Error('the store is away'); }
    };
    const D = p.DOMAIN;
    for (const how of Object.keys(sources)) {
      const source = { personKeys: function () { return null; },
                       serviceKeys: function () { return null; } };
      if (sources[how]) {
        source.peopleNamed = function (kind, value) {
          return sources[how](kind, value.replace('@' + D, '@example.com'));
        };
      }
      p.setKeySource(source);
      for (const type of [10, 1]) {
        for (const name of [['one@' + D], ['two@' + D], ['x@partner.com'],
          ['y@PARTNER.COM'], ['y@app.partner.com'], ['implied@' + D],
          ['many@' + D], ['nobody@' + D.toUpperCase()],
          ['post@elsewhere.org'], ['both@elsewhere.org'],
          ['who@nowhere.org'], ['bare'], ['@x'], ['x@'], ['@'], [''], [],
          ['a', 'b'], ['a@b@' + D], ['a@partner.com@' + D]]) {
          for (const realm of ['', p.REALM, 'OTHER']) {
            if (type === 1 && realm) {
              continue;
            }
            out.enterprise.push({ how: how, type: type, name: name,
              realm: realm, got: norm(p.resolveEnterpriseName(
                { type: type, name: name }, realm || undefined)) });
          }
        }
      }
    }
    out.people = people;

    // The sign-out instants, and what is in force of them.
    const at = Date.parse('2026-03-04T05:06:07.250Z');
    out.lifetimes = {};
    ['krb5.ticketLifetimeSeconds', 'krb5.renewLifetimeSeconds',
     'krb5.clockSkew'].forEach(function (key) {
      out.lifetimes[key] = Number(require(path.join(ROOT,
        'common/config.js')).value(key));
    });
    for (const ms of [at, at - 250, at + 749, 1, 999, 1000, -1, -1000,
      -1001]) {
      out.signOut.push({ boundaryOf: ms,
        boundary: p.signOutBoundary(new Date(ms)).getTime() });
    }
    const subject = p.find(['bob'], p.REALM);
    const instants = [null, at - 1000, at, at + 1000];
    for (const signedOut of instants) {
      for (const cleared of instants) {
        for (const horizon of instants) {
          for (const other of [null, at - 1000, at + 5000]) {
            const one = { signedOutAt: signedOut && new Date(signedOut),
              signOutClearedAt: cleared && new Date(cleared),
              signOutHorizon: horizon && new Date(horizon) };
            const merged = p.mergeSignOut(Object.assign({}, one),
              { signedOutAt: other && new Date(other),
                signOutHorizon: other && new Date(other) });
            Object.assign(subject, one);
            Date.now = function () { return at; };
            const inForce = p.signedOutAt(['bob'], p.REALM);
            out.signOut.push({ given: specOf(one), other: other, now: at,
              merged: specOf(merged), inForce: specOf(inForce) });
          }
        }
      }
    }
    Object.assign(subject, { signedOutAt: null, signOutHorizon: null,
                             signOutClearedAt: null });
    Date.now = function () { return at; };
    const gone = p.signOut(['bob'], p.REALM, new Date(at));
    out.horizon = { at: at, got: gone.signOutHorizon.getTime() };
    Object.assign(subject, { signedOutAt: null, signOutHorizon: null,
                             signOutClearedAt: null });

    // A stored service key and the versions a rotation kept.
    const retained = [
      { kvno: 3, expiresAt: at + 1, keys: [[18, keyFor(18, 'r3')]] },
      { kvno: 4, expiresAt: at, keys: [[18, keyFor(18, 'r4')]] },
      { kvno: 5, expiresAt: at + 9, keys: [[23, keyFor(23, 'r5')],
                                           [18, keyFor(18, 'r5')]] },
      { kvno: 3, expiresAt: at + 1, keys: [[17, keyFor(17, 'r3b')]] }];
    p.setKeySource({ personKeys: function () { return null; },
      serviceKeys: function () {
        return { kvno: 6, keys: [[18, keyFor(18, 'r6')]],
                 retained: retained };
      } });
    out.versions = norm(retained);
    const stored = p.find(['HTTP', 'web.' + D], p.REALM);
    for (const product of [false, true]) {
      for (const etype of [17, 18, 23, 20]) {
        for (const kvno of [null, 2, 3, 4, 5, 6]) {
          answers.product = product;
          out.retained.push({ product: product, etype: etype, kvno: kvno,
            now: at, got: norm(p.retainedKeyFor(stored, etype, kvno)) });
        }
      }
    }
    return out;
  });
};

// ---- Trusts, transited paths and SID filtering ----------------------------

const PARTNER_SID = 'S-1-5-21-10-20-30';
const FOREST_SID = 'S-1-5-21-40-50-60';
const CHILD_SID = 'S-1-5-21-70-80-90';

// `Krb5Trusts` over a directory, settings and a mode of the row's own.
const trustsOver = function (ROOT, row, audited) {
  const { Krb5Trusts } = require(path.join(ROOT, 'kerberos/krb5_trusts.js'));
  const deps = Krb5Trusts.defaultDeps();
  const trusts = new Krb5Trusts(Object.assign({}, deps, {
    config: { value: function (key) { return row.settings[key]; } },
    mode: { requiresSidFilteringOnTrusts: function () {
      return row.product;
    }, seedsDemoData: function () { return false; } },
    keystore: function () {
      return { persists: function () { return false; },
               open: function () { return null; } };
    },
    audit: function () {
      return { audit: function (event) { audited.push(event); } };
    }
  }));
  trusts.setDirectory({
    listKerberosTrustEntries: function () {
      return row.records.map(function (r) {
        return { dn: r.dn, attributes: { stsKrb5TrustData: r.data,
                                         stsKrb5TrustKeys: r.keys } };
      });
    },
    writeKerberosTrustEntry: function () { return false; },
    deleteKerberosTrustEntry: function () { return false; }
  });
  return trusts;
};

const NOW = Date.parse('2026-03-04T05:06:07Z');

const trustRow = function (pick, partner, sid) {
  const flags = [];
  ['non-transitive', 'quarantined', 'quarantined', 'forest-transitive',
   'cross-organization', 'within-forest', 'treat-as-external',
   'no-tgt-delegation', 'pim-trust', 'enable-tgt-delegation'].forEach(
    function (flag) {
      if (pick([true, false, false]) && !flags.includes(flag)) {
        flags.push(flag);
      }
    });
  const side = function () {
    return pick([null, { kvno: pick([0, 1, 7]), source: 'password',
                         setAt: '2026-01-01T00:00:00.000Z' },
                 { kvno: 2, source: 'generated' }]);
  };
  const secret = function (label) {
    return pick([null, { password: 'a shared password ' + label },
      { keys: { 18: Buffer.from(keyFor(18, label)).toString('base64'),
                23: Buffer.from(keyFor(23, label)).toString('base64')
                  .replace(/=+$/, '') } }]);
  };
  const lower = partner.toLowerCase();
  const data = {
    v: 1, partnerRealm: partner, netbiosName: 'P', partnerSid: sid,
    type: pick(['external', 'trust-realm']), attributes: flags,
    suffixes: pick([[lower], [], [lower, 'corp.example'], ['example'],
                    ['b.' + lower, 'sub.example.com']]),
    enctypes: pick([[18, 17], [23], [18, 23]]),
    incoming: side(), outgoing: side(),
    forestTrustInfo: pick([null, { domains: [{ sid: FOREST_SID },
      { sid: PARTNER_SID, sidEnabled: pick([true, false]) }],
      topLevelNames: [] }]),
    claimsTransformation: pick(['drop-all', 'allow-all', undefined]),
    previousIncoming: pick([null, { kvno: 1, source: 'password',
      retiredAt: new Date(NOW - pick([10, 3700, 1e7]) * 1000)
        .toISOString() }, { kvno: 1, retiredAt: '' }]),
    enabled: pick([true, true, true, false, undefined])
  };
  return { dn: 'cn=' + partner, data: JSON.stringify(data),
    keys: JSON.stringify({ incoming: secret('in'), outgoing: secret('out'),
                           previousIncoming: secret('before') }) };
};

const buildTrustVectors = async function (ROOT) {
  const { Krb5Trusts } = require(path.join(ROOT, 'kerberos/krb5_trusts.js'));
  const kpac = require(path.join(ROOT, 'kerberos/krb5_pac.js'));
  const out = { sets: [], filtered: [], encoded: [], decoded: [] };
  const pick = chooser('trusts');
  const OUR = 'EXAMPLE.COM';
  const realNow = Date.now;
  const broken = [
    { dn: 'cn=junk', data: '{', keys: '{}' },
    { dn: 'cn=nobody', data: '{"v":1}', keys: '{}' },
    { dn: 'cn=null', data: 'null', keys: '{}' },
    { dn: 'cn=five', data: '5', keys: '{}' },
    { dn: 'cn=nokeys', data: '{"partnerRealm":"NOKEYS","incoming":' +
      '{"kvno":1},"outgoing":{"kvno":1}}', keys: '' },
    { dn: 'cn=badkeys', data: '{"partnerRealm":"BADKEYS"}', keys: 'x' },
    { dn: 'cn=nullkeys', data: '{"partnerRealm":"NULLKEYS","outgoing":' +
      '{"kvno":1},"suffixes":["null.example"]}', keys: 'null' }];
  const paths = [];
  for (const crealm of ['PARTNER.COM', 'A.PARTNER.COM', 'ELSEWHERE', OUR]) {
    for (const issuer of ['', OUR, 'PARTNER.COM', 'CORP.EXAMPLE',
      'NOKEYS']) {
      for (const transited of [[], ['B.PARTNER.COM'], ['X', 'Y'], [OUR]]) {
        for (const onward of [false, true]) {
          paths.push({ crealm: crealm, issuer: issuer, ourRealm: OUR,
            transited: { realms: transited,
              elided: transited.length === 2 && crealm === 'ELSEWHERE' },
            onward: onward });
        }
      }
    }
  }
  try {
    Date.now = function () { return NOW; };
    for (let i = 0; i < 60; i++) {
      const row = {
        product: pick([false, true]),
        settings: {
          'krb5.requireSidFilteringInProduct': pick([true, false]),
          'krb5.maxReferralHops': pick([1, 2, 5]),
          'krb5.trustKeyGraceSeconds': pick([0, 3600]),
          'krb5.ticketLifetimeSeconds': 36000, 'krb5.clockSkew': 300
        },
        records: [trustRow(pick, 'PARTNER.COM', PARTNER_SID),
          trustRow(pick, 'CORP.EXAMPLE', pick(['', FOREST_SID])),
          trustRow(pick, 'EU.CORP.EXAMPLE', CHILD_SID)].concat(
          i % 3 ? [] : broken)
      };
      const trusts = trustsOver(ROOT, row, []);
      row.realms = ['PARTNER.COM', 'partner.com', 'A.PARTNER.COM',
        'APARTNER.COM', 'EU.CORP.EXAMPLE', 'X.EU.CORP.EXAMPLE', 'EXAMPLE',
        'X.EXAMPLE', OUR, '', 'NOKEYS', 'NULLKEYS', 'BADKEYS'].map(
        function (name) {
          return { name: name, accepts: trusts.acceptsRealm(name),
            next: trusts.nextHopForRealm(name),
            facts: trusts.policyFacts(name),
            tgt: trusts.tgtDelegationAllowed(name) };
        });
      row.hosts = ['partner.com', 'web.PARTNER.com', 'x.b.partner.com',
        'xpartner.com', 'web.example.com', 'a.sub.example.com',
        'eu.corp.example', 'q.eu.corp.example', 'w.example', '', '.',
        'example.com'].map(function (host) {
        return { host: host, got: ['example.com', 'example', '',
          'EU.corp.example'].map(function (own) {
          return trusts.routeHost(host, own);
        }) };
      });
      row.principals = [];
      for (const [name, realm] of [[['krbtgt', 'PARTNER.COM'], OUR],
        [['krbtgt', OUR], 'PARTNER.COM'], [['krbtgt', 'CORP.EXAMPLE'], OUR],
        [['krbtgt', OUR], 'CORP.EXAMPLE'], [['krbtgt', OUR], OUR],
        [['krbtgt', 'A'], 'B'], [['krbtgt'], OUR], [['KRBTGT', 'A'], OUR],
        [['krbtgt', OUR], 'NOKEYS'], [['krbtgt', 'NULLKEYS'], OUR],
        [['krbtgt', ''], OUR], [['krbtgt', OUR], '']]) {
        const made = trusts.trustPrincipal(name, realm, OUR);
        const previous = [];
        if (made) {
          for (const etype of [17, 18, 23]) {
            for (const kvno of [1, 2]) {
              const key = await trusts.previousKey(made, etype, kvno);
              previous.push({ etype: etype, kvno: kvno,
                              got: key ? hex(key.key) : null });
            }
          }
        }
        row.principals.push({ name: name, realm: realm,
          why: trusts.unavailableReason(name, realm, OUR),
          got: made ? Object.assign(principalOf(made), {
            description: made.description, trustKey: made.trustKey,
            keys: norm(Array.from(made.keys)) }) : null,
          previous: previous });
      }
      row.paths = paths.map(function (one) {
        return Object.assign({}, one, { got: trusts.pathProblem(one) });
      });
      out.sets.push(row);
    }
  } finally {
    Date.now = realNow;
  }

  // The transited field, both ways.
  const names = ['A', 'EXAMPLE.COM', 'B.EXAMPLE.COM', 'C.B.EXAMPLE.COM',
    'XEXAMPLE.COM', '/COM/DEC', '/COM/DEC/X', 'a,b', 'c\\d', '', '.', ',',
    'É.EXAMPLE.COM', '.EXAMPLE.COM'];
  for (let i = 0; i < 300; i++) {
    const list = [];
    for (let n = pick([0, 1, 2, 3, 4]); n > 0; n--) {
      list.push(pick(names));
    }
    const wire = Krb5Trusts.encodeTransited(list);
    out.encoded.push({ list: list, wire: hex(wire) });
    out.decoded.push({ wire: hex(wire),
      got: Krb5Trusts.decodeTransited(wire, 'CREALM', 'SREALM') });
  }
  for (const raw of [',', ',,', ',,,', 'A,,B', ',A.', 'A,B.,C.', 'A,/x',
    '/x', 'x.', '\\', 'a\\', 'a\\,b', '\\\\,x', 'a,', ',a', '\\,', ' ',
    'é,x.', '𝄞\\𝄞,']) {
    const wire = Buffer.from(raw, 'utf8');
    out.decoded.push({ wire: hex(wire),
      got: Krb5Trusts.decodeTransited(wire, 'CREALM', 'SREALM') });
  }
  out.decoded.push({ wire: 'ff2c80',
    got: Krb5Trusts.decodeTransited(Buffer.from('ff2c80', 'hex'), 'C',
                                    'S') });

  // SID filtering: every boundary, over PACs from every kind of domain.
  const extra = ['S-1-0-0', 'S-1-1-0', 'S-1-2-1', 'S-1-3-1', 'S-1-4-7',
    'S-1-5', 'S-1-5-9', 'S-1-5-9-1', 'S-1-5-15', 'S-1-5-15-3',
    'S-1-5-11', 'S-1-5-32-544', 'S-1-5-21', 'S-1-5-21-1-2-3',
    'S-1-5-21-0-0-0-496', 'S-1-5-21-0-0-0-497', 'S-1-5-21-0-0-0-498',
    'S-1-5-21-1-2-3-4-5', 'S-1-5-1000', 'S-1-5-1001-5', 'S-1-5-999',
    'S-1-6-1', 'S-1-9-1', 'S-1-10-1', 'S-1-11-1', 'S-1-15-2', 'S-1-16-1',
    'S-1-18-1', 'S-1-18-2', 'S-1-281474976710655-1'];
  [DOMAIN, PARTNER_SID, FOREST_SID, CHILD_SID, 'S-1-5-21-7-7-7'].forEach(
    function (domain) {
      extra.push(domain + '-512', domain + '-999', domain + '-1000',
                 domain + '-4294967295');
    });
  const pacs = [];
  for (const domain of [DOMAIN, PARTNER_SID, FOREST_SID, CHILD_SID,
    'S-1-5-21-7-7-7', null]) {
    for (const resources of [null, FOREST_SID, PARTNER_SID]) {
      const logon = { userId: 1105, primaryGroupId: 513,
        effectiveName: 'eve', logonDomainName: domain ? 'CORP' : null,
        logonTime: AT, passwordLastSet: AT, logonCount: 3,
        badPasswordCount: 2, userAccountControl: 0x210,
        logonDomainId: domain, groups: [{ relativeId: 513 },
          { relativeId: 1200, attributes: 0xe0000067 }],
        extraSids: resources === PARTNER_SID ? [] : extra.map(
          function (sid, i) {
            return { sid: sid, attributes: i % 2 ? 7 : 0x20000007 };
          }) };
      if (resources) {
        logon.resourceGroupDomainSid = resources;
        logon.resourceGroups = [{ relativeId: 512 }, { relativeId: 2000,
                                                       attributes: 7 }];
      }
      pacs.push(await kpac.buildPac({ logonInfo: logon,
        clientInfo: { clientId: AT, name: 'eve' },
        clientClaims: resources ? CLAIMS.mixed : undefined,
        requestorSid: (domain || PARTNER_SID) + '-1105',
        serverKey: { etype: 18, key: keyFor(18, 'server') },
        kdcKey: { etype: 18, key: keyFor(18, 'krbtgt') } }));
    }
  }
  // One with no logon information, one with a device's, one that is no PAC.
  const parsed = kpac.parsePac(pacs[0]);
  const entries = parsed.buffers.map(function (b) {
    return { type: b.type, bytes: b.bytes };
  });
  pacs.push(kpac.assemblePac(entries.filter(function (e) {
    return e.type !== 1;
  })).bytes);
  pacs.push(kpac.assemblePac(kpac.parsePac(pacs[3]).buffers.map(
    function (b) {
      return { type: b.type, bytes: b.bytes };
    }).concat([{ type: 14, bytes: new Uint8Array(8) },
               { type: 15, bytes: new Uint8Array(8) }])).bytes);
  pacs.push(new Uint8Array([1, 2, 3]), new Uint8Array(0));
  out.pacs = pacs.map(hex);
  const flags = ['quarantined', 'within-forest', 'forest-transitive',
                 'treat-as-external', 'pim-trust', 'cross-organization'];
  for (let mask = 0; mask < 64; mask++) {
    const record = { partnerRealm: 'PARTNER.COM', attributes: flags.filter(
      function (_, i) { return mask & (1 << i); }),
      partnerSid: mask % 5 ? PARTNER_SID : '',
      claimsTransformation: pick(['drop-all', 'allow-all', undefined]),
      forestTrustInfo: pick([null, { domains: [{ sid: FOREST_SID },
        { sid: 'S-1-5-21-7-7-7', sidEnabled: false }] }]) };
    const child = { partnerRealm: 'CHILD', attributes: ['within-forest'],
                    partnerSid: CHILD_SID };
    const row = { product: false, settings: {}, records: [record, child]
      .map(function (r) {
        return { dn: 'cn=x', data: JSON.stringify(r), keys: '' };
      }), got: [] };
    const audited = [];
    const trusts = trustsOver(ROOT, row, audited);
    for (let i = 0; i < pacs.length; i++) {
      for (const partner of mask ? ['PARTNER.COM'] : ['PARTNER.COM',
        'STRANGER']) {
        for (const principal of i % 4 ? [undefined] : [undefined, 'eve@X']) {
          audited.length = 0;
          const answer = await attempt(function () {
            const f = trusts.sidFilter(pacs[i], partner, DOMAIN, principal);
            return { boundary: f.boundary, refused: f.refused,
              removed: f.removed, added: f.added || [],
              dropped: f.droppedBuffers || [], sids: f.sids || null,
              bytes: f.bytes };
          });
          row.got.push({ pac: i, partner: partner,
            principal: principal || null, answer: answer,
            summary: audited.length ? audited[0].summary : null });
        }
      }
    }
    out.filtered.push(row);
  }
  return out;
};

// ---- The grace for old-count keys -----------------------------------------

const buildGraceVectors = async function (ROOT) {
  const config = require(path.join(ROOT, 'common/config.js'));
  const grace = require(path.join(ROOT, 'kerberos/krb5_s2k_grace.js'));
  const held = { value: config.value, now: Date.now };
  const out = [];
  let days = 30;
  config.value = function (key) {
    return key === 'krb5.s2kIterationsGraceDays' ? days
      : held.value.apply(config, arguments);
  };
  const row = function (now) {
    const record = grace.record();
    for (days of [30, 0, -3, 1.9, '7', 'x', 365]) {
      out.push({ days: Number(days), record: record, now: now,
                 got: grace.state(now) });
    }
  };
  try {
    row(NOW);
    await grace.startOnce({ anywhere: true });
    const at = Date.parse(grace.record().at);
    [0, -1, 1, 1.9 * 86400000, 86400000, 86399999, 7 * 86400000,
     30 * 86400000 - 1, 30 * 86400000, 1e12].forEach(function (after) {
      row(at + after);
    });
  } finally {
    config.value = held.value;
    Date.now = held.now;
  }
  return out;
};

// ---- Who may act for whom -------------------------------------------------

const buildDelegationVectors = async function (ROOT) {
  const K = path.join(ROOT, 'kerberos');
  const applications = require(path.join(ROOT, 'common/applications.js'));
  const policy = require(path.join(ROOT, 'common/delegation_policy.js'));
  const certificates = require(path.join(ROOT,
    'common/tls_client_certificates.js'));
  const principals = require(path.join(K, 'krb5_principals.js'));
  const delegation = require(path.join(K, 'krb5_delegation.js'));
  const kpac = require(path.join(K, 'krb5_pac.js'));
  const msgs = require(path.join(K, 'krb5_messages.js'));
  const asn1 = require(path.join(K, 'krb5_asn1.js'));
  const R = principals.REALM;
  const out = { realm: R, parties: [], relations: [], questions: [],
                evidence: [], x509: [], certificates: [] };

  // A register of entries, one of which is another protocol's application
  // that lists a service principal name, and a policy that says what it was
  // asked.
  const entries = {
    ['HTTP/own@' + R]: { fields: { krb5TrustedForDelegation: 'TRUE',
      appAllowedToDelegateTo: ['HTTP/back@' + R, 'web-app'] } },
    ['HTTP/back@' + R]: { fields: { krb5TrustedForDelegation: ['true'],
      appAllowedToActOnBehalfOf: 'HTTP/front@PARTNER.COM' } },
    'web-app': { fields: { krb5TrustedForDelegation: 'FALSE',
      appAllowedToDelegateTo: ['HTTP/own@' + R],
      appAllowedToActOnBehalfOf: ['web-app', 'HTTP/own@' + R] } },
    ['person-like@' + R]: { fields: {} }
  };
  Object.keys(entries).forEach(function (id) {
    entries[id].identifier = id;
  });
  const listed = { ['HTTP/listed@' + R]: 'web-app' };
  const facts = {
    ['HTTP/own@' + R]: { delegatesTo: ['HTTP/back@' + R, 'web-app'],
                         accepts: [] },
    ['HTTP/back@' + R]: { delegatesTo: [],
                          accepts: ['HTTP/front@PARTNER.COM', 'web-app'] },
    'web-app': { delegatesTo: ['HTTP/own@' + R], accepts: ['web-app',
      'HTTP/own@' + R] },
    'nobody': {}
  };
  const held = { service: applications.kerberosServiceOf,
    get: applications.get, available: applications.registryAvailable,
    facts: policy.partyFacts, guarded: policy.subjectProtected,
    decide: policy.decide, identity: certificates.identityOf };
  let asked = null;
  applications.registryAvailable = function () { return false; };
  applications.get = function (id) { return entries[id] || null; };
  applications.kerberosServiceOf = function (principal) {
    if (principal.startsWith('HTTP/broken')) {
      throw new Error('the register is away');
    }
    const id = entries[principal] && principal.includes('/') ? principal
      : listed[principal];
    return { identifier: id || principal, via: id ? 'entry' : 'none',
             application: id ? entries[id] : null };
  };
  policy.partyFacts = function (name) { return facts[name] || null; };
  policy.subjectProtected = function (name) {
    return ['alice', 'web-app', 'carol@PARTNER.COM'].includes(name);
  };
  policy.decide = function (question) {
    asked = question;
    return { allowed: true };
  };
  out.entries = entries;
  out.listed = listed;
  out.facts = facts;
  try {
    const names = [['HTTP', 'own'], ['HTTP', 'back'], ['HTTP', 'listed'],
      ['HTTP', 'nowhere'], ['HTTP', 'broken'], ['alice'], ['bob'],
      ['person-like'], ['carol'], ['HTTP', 'front']];
    for (const name of names) {
      for (const realm of [R, 'PARTNER.COM']) {
        out.parties.push({ name: name, realm: realm,
          id: delegation.serviceIdOf(name, realm),
          guarded: delegation.isProtected(name, realm),
          trusted: delegation.trustedForDelegation(name, realm) });
      }
      for (const other of names) {
        for (const frontRealm of [undefined, 'PARTNER.COM']) {
          out.relations.push({ front: name, back: other,
            frontRealm: frontRealm || null, got: delegation.relationship(
              name, other, R, frontRealm) });
        }
      }
    }
    for (const mechanism of ['self', 'proxy', 'forwarded']) {
      for (const requester of [['HTTP', 'listed'], ['HTTP', 'front']]) {
        for (const subject of [['alice'], ['person-like'], ['HTTP', 'own']]) {
          for (const across of [{}, { requesterRealm: 'PARTNER.COM' },
            { trustPartner: 'PARTNER.COM', subjectRealm: 'PARTNER.COM',
              subjectSids: ['S-1-5-21-1-2-3-4'] },
            { trustPartner: 'STRANGER', requesterRealm: 'STRANGER',
              targetRealm: 'STRANGER' }]) {
            const question = Object.assign({ mechanism: mechanism,
              requester: requester, subject: subject,
              target: ['HTTP', 'back'], realm: R,
              rbcd: mechanism === 'proxy' }, across);
            delegation.decide(question);
            out.questions.push({ asked: question, got: norm(asked) });
          }
        }
      }
    }
    out.trusts = principals.trustRegister().seedEntries().map(function (e) {
      return { dn: 'cn=' + e.cn, data: e.attributes.stsKrb5TrustData,
               keys: e.attributes.stsKrb5TrustKeys };
    });

    // Evidence: a ticket whose PAC was signed over it, then changed.
    const kdcKey = { etype: 18, key: keyFor(18, 'krbtgt') };
    const ticketOf = async function (flags, etype, serverKey) {
      const part = { flags: flags, key: { etype: 18, key: keyFor(18, 's') },
        crealm: R, cname: { type: 1, name: ['alice'] },
        transited: { type: 1, contents: new Uint8Array(0) }, authtime: AT,
        starttime: null, endtime: new Date(AT.getTime() + 36e6),
        renewTill: null, caddr: null, authorizationData:
          kpac.wrapPacAsAuthorizationData(new Uint8Array([0])) };
      const kdc = { etype: etype, key: keyFor(etype, 'krbtgt') };
      const pac = await kpac.buildPac({ logonInfo: logonSpecs().alice,
        clientInfo: { clientId: AT, name: 'alice' }, attributes: 1,
        includeTicketSignature: true, includeExtendedKdcSignature: true,
        ticketBytes: msgs.encEncTicketPart(part),
        serverKey: serverKey || { etype: 18, key: keyFor(18, 'front') },
        kdcKey: kdc });
      return Object.assign({}, part, {
        authorizationData: kpac.wrapPacAsAuthorizationData(pac) });
    };
    const evidenceRow = async function (part, key, across) {
      let wire = null;
      let got = null;
      try {
        wire = msgs.encEncTicketPart(part);
        got = await delegation.verifyEvidence(msgs.readEncTicketPart(wire),
          key, across ? { realm: across } : undefined);
      } catch (e) {
        throw new Error('an evidence row: ' + e.message);
      }
      out.evidence.push({ part: hex(wire), key: norm(key),
        across: across || null, got: got });
    };
    for (const flags of [[1, 10], [], [1, 2, 9]]) {
      for (const etype of [18, 17, 23]) {
        const key = { etype: etype, key: keyFor(etype, 'krbtgt') };
        for (const both of [false, true]) {
          const good = await ticketOf(flags, etype, both ? key : null);
          for (const across of [null, 'PARTNER.COM']) {
            await evidenceRow(good, key, across);
            await evidenceRow(good, kdcKey, across);
            await evidenceRow(Object.assign({}, good, { flags: [1, 10, 3] }),
                              key, across);
            await evidenceRow(Object.assign({}, good, {
              cname: { type: 1, name: ['mallory'] } }), key, across);
            await evidenceRow(Object.assign({}, good, {
              authorizationData: null }), key, across);
            const twice = good.authorizationData.concat(
              good.authorizationData);
            await evidenceRow(Object.assign({}, good, {
              authorizationData: twice }), key, across);
            await evidenceRow(Object.assign({}, good, { authorizationData:
              good.authorizationData.concat([{ type: 5,
                data: new Uint8Array([1]) }]) }), key, across);
          }
        }
      }
    }
    const good = await ticketOf([1, 10], 18, kdcKey);
    const pac = kpac.findPacs(good.authorizationData)[0].bytes;
    for (const bytes of spoil(pac, 120)) {
      for (const across of [null, 'PARTNER.COM']) {
        await evidenceRow(Object.assign({}, good, { authorizationData:
          kpac.wrapPacAsAuthorizationData(bytes) }), kdcKey, across);
      }
    }

    // PA-S4U-X509-USER.
    const userId = function (o) {
      return asn1.encTaggedSequence([
        { tag: 0, value: asn1.encInteger(o.nonce) },
        { tag: 1, value: o.cname ? msgs.encPrincipalName(o.cname) : null },
        { tag: 2, value: asn1.encGeneralString(o.crealm) },
        { tag: 3, value: o.cert ? asn1.encOctetString(o.cert) : null },
        { tag: 4, value: o.options ? asn1.encFlags(o.options) : null }]);
    };
    const crypto = require(path.join(ROOT, 'common/crypto.js'));
    const wires = [];
    for (const o of [{ nonce: 7, crealm: R },
      { nonce: 2147483647, crealm: '', cname: { type: 1, name: ['bob'] },
        options: [2] },
      { nonce: -1, crealm: 'É', cert: new Uint8Array([48, 0]),
        options: [0, 2, 31] },
      { nonce: 0, crealm: R, cname: { type: 10, name: ['a@b', 'c'] },
        cert: new Uint8Array(0), options: [] }]) {
      for (const etype of [17, 18, 19, 20, 23]) {
        const key = { etype: etype, key: keyFor(etype, 'session') };
        const raw = userId(o);
        const checksum = await crypto.krb5Checksum(etype, key.key, 26, raw);
        const wire = asn1.encTaggedSequence([{ tag: 0, value: raw },
          { tag: 1, value: msgs.encChecksum({ type: 7,
                                              checksum: checksum }) }]);
        wires.push([wire, key]);
        wires.push([wire, { etype: etype, key: keyFor(etype, 'other') }]);
      }
    }
    for (const bytes of spoil(wires[20][0], 200).concat(
      spoil(wires[39][0], 200))) {
      wires.push([bytes, wires[20][1]]);
    }
    for (const [wire, key] of wires) {
      out.x509.push({ wire: hex(wire), key: norm(key),
        got: await attempt(async function () {
          const p = delegation.readS4uX509User(wire);
          const other = await attempt(function () {
            return delegation.withUser(p, { type: 1, name: ['x', 'y'] },
                                       'OTHER');
          });
          return { read: p, valid: await delegation.verifyS4uX509User(p, key),
            reply: (await delegation.replyS4uX509User(p, key)).value,
            other: other };
        }) });
    }

    for (const identity of [null, { accepted: true, username: 'alice' },
      { accepted: true, username: 'alice', realm: 'default' },
      { accepted: true, username: 'alice', realm: 'acme' },
      { accepted: true, username: '', realm: 'default' },
      { accepted: true, kind: 'application', username: 'app' },
      { accepted: false, username: 'alice', why: 'it was revoked' },
      { accepted: false, username: 'alice' }]) {
      certificates.identityOf = function () {
        if (!identity) {
          throw new Error('no certificate');
        }
        return identity;
      };
      out.certificates.push({ identity: identity,
        got: delegation.userFromCertificate(new Uint8Array([48, 0])) });
    }
  } finally {
    applications.kerberosServiceOf = held.service;
    applications.get = held.get;
    applications.registryAvailable = held.available;
    policy.partyFacts = held.facts;
    policy.subjectProtected = held.guarded;
    policy.decide = held.decide;
    certificates.identityOf = held.identity;
  }
  return out;
};

const build = async function (ROOT) {
  const K = path.join(ROOT, 'kerberos');
  return { pac: await buildPacVectors(K),
           principals: await buildPrincipalVectors(ROOT),
           trusts: await buildTrustVectors(ROOT),
           grace: await buildGraceVectors(ROOT),
           delegation: await buildDelegationVectors(ROOT) };
};

module.exports = { build: build };
