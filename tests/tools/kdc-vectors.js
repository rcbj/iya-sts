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

// ---- The exchanges --------------------------------------------------------

const PA = { TGS: 1, TIMESTAMP: 2, PK: 16, PAC: 128, FOR_USER: 129,
             X509: 130, FAST: 136, CHALLENGE: 138, OTP: 142, ENC_PA_REP: 149,
             OPTIONS: 167 };
const utf8 = function (s) { return new Uint8Array(Buffer.from(s, 'utf8')); };
const CORP = 'CORP.EXAMPLE';

const fullPrincipal = function (p) {
  if (!p) {
    return null;
  }
  return Object.assign(principalOf(p), {
    requiresPreAuth: p.requiresPreAuth !== false, revoked: !!p.revoked,
    passwordExpired: !!p.passwordExpired, pac: specOf(p.pac),
    storedKeys: p.directoryKeys
      ? norm(Array.from(p.keys || [])) : [],
    retained: norm((p.retainedKeys || []).map(function (one) {
      return { kvno: one.kvno, expiresAt: one.expiresAt,
               keys: Array.from(one.keys) };
    })),
    signOut: specOf({ at: p.signedOutAt || null,
                      horizon: p.signOutHorizon || null,
                      cleared: p.signOutClearedAt || null }) });
};

// What the KDC is told of FAST and PKINIT, which are ports of `sts-kdc`: two
// providers that do the least that shows every value they are given.
const fakeProviders = function (W, ask, msgs) {
  const state = { armorKey: { etype: 18, key: keyFor(18, 'armor') },
                  tag: 'fast' };
  const open = function (value) {
    if (!value.length || value[0] === 0) {
      return { ok: false, code: 24, errorCode: 'STS-KRB-0016',
               eText: 'the armor does not open' };
    }
    let inner = null;
    try {
      inner = msgs.readKdcReq(value);
    } catch (e) {
      return { ok: false, code: 60, errorCode: 'STS-KRB-0016',
               eText: 'the armor holds ' + e.message };
    }
    return { ok: true, fast: state, padata: inner.padata,
             reqBody: inner.reqBody };
  };
  const word = function (pa) { return Buffer.from(pa.value).toString(); };
  const fast = {
    openAsRequest: async function (request, pa) { return open(pa.value); },
    openTgsRequest: async function (pa, given) {
      ask('openTgs', norm({ apReq: given.apReqBytes, key: given.ticketKey,
        subkey: given.subkey ? { etype: given.subkey.etype,
                                 key: given.subkey.key } : null,
        realm: given.realm, client: given.client }), null);
      return open(pa.value);
    },
    offers: async function (client, given, offer) {
      return [{ type: PA.FAST, value: utf8(given.tag) }].concat(offer.otp
        ? [{ type: 141, value: utf8(client.name.join('/')) }] : []);
    },
    outerAdvertisement: function () {
      return { type: PA.FAST, value: new Uint8Array(0) };
    },
    checkOtpRequest: async function (client, etype, pa) {
      return word(pa) === 'good'
        ? { ok: true, indicators: ['otp', 'x'],
            replyKey: { etype: etype, key: keyFor(etype, 'otp') } }
        : { ok: false, code: word(pa) === 'late' ? 37 : 24,
            errorCode: 'STS-KRB-0016', eText: 'the code is ' + word(pa) };
    },
    checkEncryptedChallenge: async function (client, etype, pa) {
      return word(pa) === 'good'
        ? { ok: true, etype: 17,
            kdcPadata: [{ type: PA.CHALLENGE, value: utf8('kdc') }] }
        : { ok: false, code: word(pa) === 'late' ? 37 : 24,
            errorCode: 'STS-KRB-0016', eText: 'the challenge is ' +
              word(pa) };
    },
    wrapError: async function (reply) {
      if (W.wrapFails) {
        throw new Error('no armor left');
      }
      return new Uint8Array(Buffer.concat([utf8('armored:'), reply]));
    },
    finishAsReply: async function (given) {
      return { padata: [{ type: PA.FAST, value: utf8(given.crealm + '|' +
          given.cname.name.join('/') + '|' + given.ticket.realm) }]
          .concat(given.padata),
        replyKey: { etype: given.replyKey.etype,
          key: given.replyKey.key.map(function (b) { return b ^ 0x5a; }) } };
    },
    outerClient: function (given, crealm, cname) {
      return { crealm: 'HIDDEN.' + crealm,
               cname: { type: 11, name: ['hidden'].concat(cname.name) } };
    },
    ticketIndicators: async function (data, key) {
      ask('ticketIndicators', norm({ entries: data.length,
        key: { etype: key.etype, key: key.key } }), null);
      return { indicators: W.indicators || [],
               problem: W.indicatorProblem || '' };
    },
    indicatorAuthData: async function (given) {
      return [{ type: 97, data: new Uint8Array(Buffer.concat([
        utf8(given.indicators.join(',')), given.kdcKey.key,
        given.serviceKey.key, given.encodeTicketPart(null)])) }];
    }
  };
  const pkinit = {
    enabled: function () { return true; },
    anonymousEnabled: function () { return W.anonymous !== false; },
    offers: async function (request, realm) {
      return [{ type: PA.PK, value: utf8(realm) }];
    },
    checkRequest: async function (given) {
      const said = word(given.pa);
      if (!said.startsWith('good')) {
        return { ok: false, code: 65, errorCode: 'STS-KRB-0016',
                 eText: 'the certificate is ' + said,
                 eData: said === 'bad' ? utf8('td') : null };
      }
      return { ok: true, method: 'a certificate' +
          (given.anonymous ? ' of nobody' : ''),
        indicators: said === 'good' ? [] : ['pkinit'],
        replyKey: { etype: given.etype, key: keyFor(given.etype, 'dh') },
        kdcPadata: [{ type: 17, value: utf8('kdc') }],
        hardware: said === 'good card',
        notAfter: said === 'good short' ? new Date(NOW + 60000) : null,
        verifiedCas: said === 'good card'
          ? { type: 9, data: utf8('cas') } : null,
        sessionKeyFor: async function (etype) {
          return { sessionKey: keyFor(etype, 'kx'),
                   padata: { type: 147, value: utf8('kx') } };
        } };
    }
  };
  return { fast: fast, pkinit: pkinit };
};

// `more`, when given, puts its own requests to the same KDC in place of the
// ones below: kdc-preauth-vectors.js, with providers that are not made up.
const buildKdcVectors = async function (ROOT, more) {
  const at = function (file) { return require(path.join(ROOT, file)); };
  const config = at('common/config.js');
  const mode = at('common/mode.js');
  const crypto = at('common/crypto.js');
  const stats = at('common/admin_stats.js');
  const applications = at('common/applications.js');
  const register = at('common/delegation.js');
  const policy = at('common/delegation_policy.js');
  const certificates = at('common/tls_client_certificates.js');
  const gate = at('common/issuance_gate.js');
  const audit = at('common/audit.js');
  const websecurity = at('common/websecurity.js');
  const credentials = at('common/credentials.js');
  const selection = at('authn/role_selection.js');
  const p = at('kerberos/krb5_principals.js');
  const kpac = at('kerberos/krb5_pac.js');
  const msgs = at('kerberos/krb5_messages.js');
  const asn1 = at('kerberos/krb5_asn1.js');
  const kdc = at('kerberos/krb5_kdc.js');
  const R = p.REALM;
  const D = p.DOMAIN;
  const web = ['HTTP', 'web.' + D];
  const front = ['HTTP', 'frontend.' + D];
  const back = ['HTTP', 'backend.' + D];
  const rbcd = ['HTTP', 'rbcd.' + D];
  const far = ['HTTP', 'app.corp.example'];
  const spn = function (name, realm) {
    return name.join('/') + '@' + (realm || R);
  };

  // The register of applications, whose links the S4U requests follow.
  const entries = {
    [spn(web)]: { fields: { krb5TrustedForDelegation: 'TRUE' } },
    [spn(front)]: { fields: { appAllowedToDelegateTo: [spn(back),
      spn(far, CORP)] } },
    [spn(back)]: { fields: {} },
    'rbcd-app': { fields: { appAllowedToActOnBehalfOf: [spn(front)] } }
  };
  Object.keys(entries).forEach(function (id) {
    entries[id].identifier = id;
  });
  const listed = { [spn(rbcd)]: 'rbcd-app' };
  const facts = {
    [spn(front)]: { delegatesTo: [spn(back), spn(far, CORP)], accepts: [] },
    'rbcd-app': { delegatesTo: [], accepts: [spn(front),
      spn(['HTTP', 'svc.corp.example'], CORP)] }
  };
  const guarded = ['sensitive'];

  // One world the calls are answered from, and what was asked of it.
  const W = {};
  let asked = [];
  let events = [];
  let sealed = [];
  let random = [];
  let draws = 0;
  const seen = new Set();
  const cfg = {};
  const ask = function (kind, question, answer) {
    asked.push({ kind: kind, q: norm(question), a: norm(answer) });
    return answer;
  };
  const held = [];
  const patch = function (object, name, make) {
    const before = object[name];
    held.push(function () { object[name] = before; });
    object[name] = make(before);
  };
  const nameKey = function (name, realm) {
    return (name || []).join('/') + '@' + (realm || R);
  };
  patch(Date, 'now', function () { return function () { return W.now; }; });
  patch(config, 'value', function (before) {
    return function (key) {
      if (/^(krb5|logout)\./.test(key)) {
        seen.add(key);
      }
      return Object.prototype.hasOwnProperty.call(cfg, key) ? cfg[key]
        : before.apply(config, arguments);
    };
  });
  patch(mode, 'allowsValue', function (before) {
    return function (key, value) {
      return key === 'krb5.enctypes'
        ? !(W.product && [].concat(value).map(String).includes('23'))
        : before.apply(mode, arguments);
    };
  });
  patch(mode, 'valueInForce', function (before) {
    return function (key) {
      return key === 'krb5.clockOffset' ? W.offset || 0
        : before.apply(mode, arguments);
    };
  });
  [['issuesTicketsOnPasswordAlone', false], ['verifiesCredentials', true],
   ['inventsClaimValues', false],
   ['requiresSidFilteringOnTrusts', true]].forEach(function (one) {
    patch(mode, one[0], function () {
      return function () { return W.product ? one[1] : !one[1]; };
    });
  });
  patch(mode, 'allowsLegacyHashes', function () {
    return function () { return W.legacy !== false; };
  });

  // The database: what it answered, a record of its state at that moment.
  patch(p, 'find', function (before) {
    return function (name, realm) {
      const out = W.gone && W.gone.includes(nameKey(name, realm)) ? null
        : before(name, realm);
      if (name && name.length && !(name.length === 2 &&
          name[0] === 'krbtgt' && name[1] !== (realm || R) &&
          ((realm || R) === R || name[1] === R))) {
        ask('find', nameKey(name, realm), fullPrincipal(out));
      }
      return out;
    };
  });
  patch(p, 'lookupUser', function (before) {
    return function (name, realm) {
      const out = W.lookup ? { principal: null, refusal: W.lookup }
        : before(name, realm);
      ask('lookup', nameKey(name, realm), { principal:
        fullPrincipal(out.principal), refusal: out.refusal || null });
      return out;
    };
  });
  patch(p, 'findOrCreateUser', function (before) {
    return function (name, realm) {
      const out = before(name, realm);
      ask('lookup', nameKey(name, realm), { principal: fullPrincipal(out),
                                            refusal: null });
      return out;
    };
  });
  patch(p, 'signedOutAt', function (before) {
    return function (name, realm) {
      ask('find', nameKey(name, realm), fullPrincipal(p.all().filter(
        function (one) {
          return nameKey(one.name, one.realm) === nameKey(name, realm);
        })[0] || null));
      return before(name, realm);
    };
  });
  ['findOrCreateService', 'certificatePerson'].forEach(function (method) {
    patch(p, method, function (before) {
      return function (name, realm) {
        const out = method === 'certificatePerson' && W.keyless
          ? before.call(p, ['bob'], realm) || p.all().filter(function (one) {
            return one.name[0] === 'bob';
          })[0] : before(name, realm);
        ask(method, nameKey(name, realm), fullPrincipal(out));
        return out;
      };
    });
  });
  patch(p, 'personDisabled', function () {
    return function (name, realm) {
      return ask('personDisabled', nameKey(name, realm),
                 (W.disabled || []).includes(nameKey(name, realm)));
    };
  });
  patch(p, 'personSecondFactor', function () {
    return function (name, realm) {
      return ask('secondFactor', nameKey(name, realm), W.factor ||
        { needed: false, holds: false, byUser: false, totp: false });
    };
  });
  patch(p, 'outdatedKeyRefusal', function () {
    return function (client, etype) {
      return ask('outdatedKey', { client: nameKey(client.name, client.realm),
                                  etype: etype }, W.outdated || null);
    };
  });
  // Node asks for every client, and its own function answers only for a
  // person of this realm; `sts-kdc` asks its port only for those.
  patch(p, 'decideSignIn', function () {
    return async function (name, realm, detail) {
      if (name.length !== 1 || !name[0] || realm !== R) {
        return null;
      }
      return ask('signIn', { name: nameKey(name, realm), detail: detail },
                 W.risk || null);
    };
  });
  patch(p, 'preauthProvider', function () {
    return function () {
      return W.realFast || (W.fast ? providers.fast : null);
    };
  });
  patch(p, 'pkinitProvider', function () {
    return function () {
      return W.realPkinit || (W.pkinit ? providers.pkinit : null);
    };
  });
  const providers = fakeProviders(W, ask, msgs);

  // The policy, the register and the limits.
  patch(applications, 'registryAvailable', function () {
    return function () { return false; };
  });
  patch(applications, 'get', function () {
    return function (id) { return entries[id] || null; };
  });
  patch(applications, 'kerberosServiceOf', function () {
    return function (principal) {
      const id = entries[principal] ? principal : listed[principal];
      return { identifier: id || principal, via: id ? 'entry' : 'none',
               application: id ? entries[id] : null };
    };
  });
  patch(policy, 'partyFacts', function () {
    return function (name) { return facts[name] || null; };
  });
  patch(policy, 'subjectProtected', function () {
    return function (name) { return guarded.includes(name); };
  });
  patch(policy, 'decide', function () {
    return function (question) {
      return ask('decide', question, W.decide ||
        { allowed: true, refusal: '', why: '', authorizedBy: 'the policy.' });
    };
  });
  patch(certificates, 'identityOf', function () {
    return function (one) {
      return { accepted: one.leaf[0] === 48, kind: 'person',
               why: 'it is odd',
               username: Buffer.from(one.leaf.slice(1)).toString() };
    };
  });
  patch(gate, 'check', function () {
    return function (q) {
      const refused = W.gate && (!W.gateFor ||
                                 W.gateFor === q.subject.name);
      return ask('gate', { application: q.application, name: q.subject.name,
        crossRealm: !!q.subject.crossRealm, sids: q.subject.sids || [],
        actor: q.actor || null }, { allowed: !refused,
                                    why: refused ? W.gate : '' });
    };
  });
  patch(selection, 'noBrowserRefusal', function () {
    return function (q) {
      return ask('roleChoice', { username: q.username,
        application: q.application || null }, W.choice
        ? { why: W.choice } : null);
    };
  });
  patch(credentials, 'passwordResetRequired', function () {
    return function (name) {
      return ask('passwordReset', name, !!W.reset);
    };
  });
  patch(websecurity, 'doorBlocked', function () {
    return function (what, req, who) {
      return ask('blocked', who, !!W.blocked);
    };
  });
  patch(websecurity, 'doorFailed', function () {
    return function (what, req, who) { ask('failed', who, null); };
  });
  patch(websecurity, 'doorSucceeded', function () {
    return function (what, req, who) { ask('succeeded', who, null); };
  });
  patch(stats, 'kerberosPacClaims', function () {
    return function (context) {
      if (W.personClaims === 'broken') {
        throw new Error('the claims are away');
      }
      return ask('personClaims', context.username, W.personClaims || []);
    };
  });
  patch(stats, 'kerberosApplicationPacClaims', function () {
    return function (name, context) {
      return ask('applicationClaims', { spn: name,
        username: context.username }, W.applicationClaims || []);
    };
  });

  // What happened.
  patch(stats, 'recordRefusedAuthentication', function () {
    return function (o) {
      events.push({ refused: o.presented, error: o.note,
                    code: o.errorCode });
    };
  });
  patch(stats, 'recordTicket', function () {
    return function (kind, o) {
      events.push(Object.assign({ ticket: kind, claimSet: '', username: '',
                                  pacClaims: 0 }, o));
    };
  });
  patch(stats, 'recordAuthentication', function () {
    return function (o) {
      events.push({ authenticated: o.presented, method: o.method,
                    application: o.application || null, note: o.note });
    };
  });
  patch(stats, 'noteActivityForReview', function () {
    return function (username) { events.push({ activity: username }); };
  });
  patch(register, 'record', function () {
    return function (o) {
      const out = norm(o);
      delete out.protocol;
      events.push({ delegation: out });
    };
  });
  patch(applications, 'seen', function () {
    return function (o) {
      events.push({ seen: o.identifier, user: o.user,
        spn: o.fields.krb5ServicePrincipalName || null });
    };
  });
  patch(audit, 'audit', function () {
    return function (o) {
      if (o.action === 'krb5.trust.sid-filtered') {
        events.push({ filtered: o.summary });
      }
    };
  });

  // Every key drawn is written down, and so is everything sealed.
  const draw = function (n) {
    draws += 1;
    const out = new Uint8Array(nodeCrypto.createHash('sha512')
      .update('draw ' + draws).digest().subarray(0, n));
    random.push(hex(out));
    return out;
  };
  patch(crypto, 'krb5RandomBytes', function () { return draw; });
  patch(crypto, 'krb5RandomKey', function (before) {
    return function (etype) { return draw(before(etype).length); };
  });
  patch(crypto, 'randomBytes', function (before) {
    return function (n) {
      return W.realFast || W.realPkinit ? Buffer.from(draw(n)) : before(n);
    };
  });
  let encrypting = null;
  patch(crypto, 'krb5Encrypt', function (before) {
    encrypting = before;
    return function (etype, key, usage, plain) {
      sealed.push({ etype: etype, key: hex(key), usage: usage,
                    plain: hex(plain) });
      return before.apply(crypto, arguments);
    };
  });

  // The trusts: PARTNER.COM as development seeds it, and one of our own
  // with a forest nobody here serves.
  const seeded = p.trustRegister().seedEntries().map(function (e) {
    return { dn: 'cn=' + e.cn, data: e.attributes.stsKrb5TrustData,
             keys: e.attributes.stsKrb5TrustKeys };
  });
  const b64 = function (label) {
    return { keys: { 18: Buffer.from(keyFor(18, label)).toString('base64'),
                     17: Buffer.from(keyFor(17, label)).toString('base64') } };
  };
  const corpTrust = function (over) {
    return seeded.concat([{ dn: 'cn=corp', data: JSON.stringify(Object.assign(
      { v: 1, partnerRealm: CORP, netbiosName: 'CORP', partnerSid: FOREST_SID,
        type: 'external', attributes: [], suffixes: ['corp.example'],
        enctypes: [18, 17], incoming: { kvno: 2 }, outgoing: { kvno: 3 },
        previousIncoming: { kvno: 1, source: 'password',
          retiredAt: new Date(NOW - 60000).toISOString() },
        claimsTransformation: 'allow-all', enabled: true }, over)),
      keys: JSON.stringify({ incoming: b64('corp in'),
        outgoing: b64('corp out'), previousIncoming: b64('corp old') }) }]);
  };
  p.trustRegister().setDirectory({
    listKerberosTrustEntries: function () {
      return W.trusts.map(function (r) {
        return { dn: r.dn, attributes: { stsKrb5TrustData: r.data,
                                         stsKrb5TrustKeys: r.keys } };
      });
    },
    writeKerberosTrustEntry: function () { return false; },
    deleteKerberosTrustEntry: function () { return false; }
  });

  const rows = [];
  const out = { realm: { id: 'default', realm: R, domain: D,
    domainSid: p.DOMAIN_SID, serviceDomains: p.SERVICE_DOMAINS },
    configured: p.KDC_ETYPES, served: p.realmsServed(), entries: entries,
    listed: listed, facts: facts, guarded: guarded, rows: rows, minted: [],
    settings: {}, keys: {} };
  const enter = function (world) {
    Object.keys(W).forEach(function (k) { delete W[k]; });
    Object.keys(cfg).forEach(function (k) { delete cfg[k]; });
    Object.assign(W, { now: NOW + 250, trusts: corpTrust({}) }, world);
    Object.assign(cfg, W.cfg || {});
    asked = [];
    events = [];
    sealed = [];
    random = [];
  };
  const leave = function (row, into) {
    into.push(Object.assign(row, W.extra ? W.extra() : {}, {
      now: W.now, product: !!W.product, offset: W.offset || 0,
      legacy: W.legacy !== false, fast: !!W.fast, pkinit: !!W.pkinit,
      anonymous: W.anonymous !== false,
      realFast: !!W.realFast, realPkinit: !!W.realPkinit,
      second: W.second || {},
      wrapFails: !!W.wrapFails, indicators: W.indicators || [],
      indicatorProblem: W.indicatorProblem || '',
      claimsBroken: W.personClaims === 'broken',
      trusts: W.trusts, settings: W.cfg || {}, asked: asked,
      events: norm(events), sealed: sealed, random: random }));
  };

  // One message put to the KDC, and what it said to it.
  const put = async function (name, bytes, world) {
    enter(world);
    const reply = await kdc.handleMessage(bytes, W.pinned
      ? { realm: at('common/realms.js').DEFAULT_REALM } : undefined);
    const got = { reply: reply, sealed: sealed };
    leave({ name: name, request: hex(bytes), pinned: !!W.pinned,
            reply: hex(reply), refusal: norm(kdc.refusalOf(reply)) }, rows);
    return got;
  };
  // The ticket a reply brought and the key to use it with.
  const ticketOf = function (got) {
    const rep = msgs.readKdcRep(got.reply);
    const part = msgs.readEncKdcRepPart(Buffer.from(
      got.sealed[got.sealed.length - 1].plain, 'hex'));
    return { ticket: rep.ticket, session: { etype: part.key.etype,
      key: part.key.key }, crealm: rep.crealm, cname: rep.cname };
  };
  const hours = function (n) { return new Date(NOW + n * 3600000); };
  const person = function (name, type) {
    return { type: type || 1, name: [].concat(name) };
  };
  const service = function (name) { return { type: 2, name: name }; };
  const longTerm = function (name, etype, realm) {
    return p.longTermKey(p.all().filter(function (one) {
      return nameKey(one.name, one.realm) === nameKey(name, realm);
    })[0], etype);
  };
  const stamp = async function (name, etype, when, realm, key) {
    const value = msgs.encPaEncTsEnc(when || new Date(NOW), 0);
    return { type: PA.TIMESTAMP, value: msgs.encEncryptedData({ etype: etype,
      cipher: await encrypting(etype, key ||
        await longTerm([].concat(name), etype, realm), 1, value) }) };
  };
  const bodyOf = function (o) {
    return { kdcOptions: o.options || [1, 8], cname: o.cname,
             realm: o.realm || R, sname: o.sname === undefined
               ? service(['krbtgt', o.realm || R]) : o.sname,
             till: o.till || hours(8), rtime: o.rtime || null,
             nonce: o.nonce === undefined ? 77 : o.nonce,
             etypes: o.etypes || [18, 17],
             additionalTickets: o.additional || null };
  };
  const asReq = function (o) {
    return msgs.encKdcReq({ msgType: 10, padata: o.padata || [],
                            reqBody: bodyOf(o) });
  };
  const tgsReq = async function (t, o) {
    const body = msgs.encKdcReqBody(bodyOf(Object.assign({ cname: null },
                                                         o)));
    const etype = o.authEtype || t.session.etype;
    const cksum = { type: 16, checksum: await crypto.krb5Checksum(etype,
      t.session.key, 6, o.cksum === 'bad' ? utf8('x') : body) };
    const auth = msgs.encAuthenticator({ crealm: o.asRealm || t.crealm,
      cname: o.as || t.cname, cksum: o.cksum === 'none' ? null : cksum,
      ctime: o.ctime || new Date(NOW), cusec: 5, subkey: o.subkey || null,
      authorizationData: o.authData || null });
    const apReq = msgs.encApReq({ ticket: t.ticket, authenticator: {
      etype: etype, cipher: await encrypting(etype, o.authKey ||
        t.session.key, 7, auth) } });
    return msgs.encKdcReq({ msgType: 12, reqBody: { raw: body },
      padata: (o.noTicket ? [] : [{ type: PA.TGS,
        value: o.brokenApReq || apReq }]).concat(o.padata || [],
        o.over ? await o.over(apReq, t.session) : []) });
  };
  // A ticket made by hand, under a key this KDC or its partner holds.
  const made = async function (o) {
    const session = o.session || { etype: 18, key: keyFor(18, 'session') };
    const sname = o.sname || ['krbtgt', R];
    const etype = o.etype || 18;
    const key = o.key || await longTerm(sname, etype, o.realm);
    const part = Object.assign({ flags: [1, 8, 10], key: session,
      crealm: o.crealm || R, cname: o.cname || person('alice'),
      transited: { type: 1, contents: new Uint8Array(0) },
      authtime: new Date(NOW - 60000), starttime: new Date(NOW - 60000),
      endtime: hours(6), renewTill: hours(100), caddr: null }, o.part);
    const sign = o.signer || { etype: etype, key: key };
    const blank = msgs.encEncTicketPart(Object.assign({}, part, {
      authorizationData: kpac.wrapPacAsAuthorizationData(
        new Uint8Array([0])) }));
    const pac = o.pac === null ? null : o.pac || await kpac.buildPac(
      Object.assign({ logonInfo: Object.assign({}, logonSpecs().alice, {
        effectiveName: part.cname.name[0],
        logonDomainId: o.domain || p.DOMAIN_SID }),
      clientInfo: { clientId: part.authtime, name: o.about ||
        part.cname.name.join('/') },
      upnDns: { upn: 'x@y', dnsDomainName: o.aboutRealm || part.crealm },
      serverKey: { etype: etype, key: key }, kdcKey: sign,
      includeTicketSignature: true, includeExtendedKdcSignature:
        sname[0] !== 'krbtgt', ticketBytes: blank }, o.pacSpec));
    const data = (pac ? kpac.wrapPacAsAuthorizationData(pac) : [])
      .concat(o.extra || []);
    const plain = msgs.encEncTicketPart(Object.assign({}, part, {
      authorizationData: data.length ? data : null }));
    const cipher = await encrypting(etype, key, 2, plain);
    if (o.spoil) {
      cipher[cipher.length - 1] ^= 1;
    }
    return { ticket: { realm: o.realm || R, sname: service(sname),
      encPart: { etype: etype, kvno: o.kvno === undefined ? null : o.kvno,
                 cipher: cipher } },
      session: session, crealm: part.crealm, cname: part.cname };
  };
  const forUser = async function (t, name, realm, over) {
    const user = Object.assign({ userName: person(name),
      userRealm: realm || R, authPackage: 'Kerberos' }, over);
    const covered = Buffer.concat([Buffer.from([user.userName.type, 0, 0,
      0])].concat(user.userName.name.map(utf8), [utf8(user.userRealm),
      utf8(user.authPackage || 'Kerberos')]));
    const sum = await crypto.krb5Checksum(23, t.session.key, 17, covered);
    if (user.wrong) {
      sum[0] ^= 1;
    }
    return { type: PA.FOR_USER, value: msgs.encPaForUser(Object.assign(
      { cksum: { type: user.sumType || -138, checksum: sum } }, user)) };
  };
  const x509User = async function (key, o) {
    const raw = asn1.encTaggedSequence([
      { tag: 0, value: asn1.encInteger(o.nonce === undefined ? 77
        : o.nonce) },
      { tag: 1, value: o.cname ? msgs.encPrincipalName(o.cname) : null },
      { tag: 2, value: asn1.encGeneralString(o.crealm || R) },
      { tag: 3, value: o.cert ? asn1.encOctetString(o.cert) : null },
      { tag: 4, value: asn1.encFlags([2]) }]);
    return { type: PA.X509, value: asn1.encTaggedSequence([
      { tag: 0, value: raw }, { tag: 1, value: msgs.encChecksum({ type: 16,
        checksum: await crypto.krb5Checksum(key.etype, key.key, 26,
                                            raw) }) }]) };
  };
  const wantsRbcd = { type: PA.OPTIONS, value: msgs.encPaPacOptions([3]) };

  // What every row's own settings lie over, and the providers' keys.
  const settle = function () {
    enter({});
    seen.forEach(function (key) { out.settings[key] = config.value(key); });
    ['armor', 'otp', 'dh', 'kx'].forEach(function (label) {
      [17, 18, 19, 20, 23].forEach(function (etype) {
        out.keys[label + ' ' + etype] = hex(keyFor(etype, label));
      });
    });
  };

  try {
    // The world the helpers build their tickets in is nobody's: what they
    // ask is thrown away by the next `enter()`.
    enter({});
    if (more) {
      await more({ at: at, W: W, put: put, enter: enter, ask: ask, asReq:
        asReq, tgsReq: tgsReq, bodyOf: bodyOf, ticketOf: ticketOf, stamp:
        stamp, person: person, service: service, longTerm: longTerm, made:
        made, hours: hours, out: out, web: web,
      encrypting: function () { return encrypting.apply(null, arguments); },
      sealed: function () { return sealed; } });
      settle();
      return out;
    }

    // ---- The AS exchange.
    const alice = { cname: person('alice') };
    const proof = await stamp('alice', 18);
    const good = Object.assign({ padata: [proof] }, alice);
    const asRows = [
      ['no pre-authentication', alice, {}],
      ['old enctypes only', Object.assign({ etypes: [23, 3] }, alice), {}],
      ['product, old enctypes only', Object.assign({ etypes: [23, 3] },
                                                   alice), { product: true }],
      ['no common enctype', Object.assign({ etypes: [3, 16] }, alice), {}],
      ['good', good, {}],
      ['good, product', good, { product: true }],
      ['every option', Object.assign({}, good, { options: [1, 2, 8, 27],
        rtime: hours(50) }), {}],
      ['renewable-ok', Object.assign({}, good, { options: [27],
        till: hours(40) }), {}],
      ['a till gone by', Object.assign({}, good, { till: hours(-4),
        nonce: 0 }), {}],
      ['a checksum asked for', Object.assign({}, good, { padata: [proof,
        { type: PA.ENC_PA_REP, value: new Uint8Array(0) }] }), {}],
      ['the same, with FAST spoken', Object.assign({}, good, { padata: [
        proof, { type: PA.ENC_PA_REP, value: new Uint8Array(0) }] }),
      { fast: true }],
      ['no PAC', Object.assign({}, good, { padata: [proof, { type: PA.PAC,
        value: msgs.encPaPacRequest(false) }] }), {}],
      ['a PAC', Object.assign({}, good, { padata: [proof, { type: PA.PAC,
        value: msgs.encPaPacRequest(true) }] }), {}],
      ['a PAC request nobody can read', Object.assign({}, good, { padata: [
        proof, { type: PA.PAC, value: utf8('?') }] }), {}],
      ['claims', good, { cfg: { 'krb5.pacClaims': true }, personClaims: [
        { id: 'ad://ext/a', type: 'string', values: ['x', 'y'] },
        { id: 'ad://ext/n', type: 'int64', values: ['5'] }] }],
      ['claims that cannot be carried', good, { cfg: { 'krb5.pacClaims':
        true }, personClaims: [{ id: 'ad://ext/a', type: 'string',
                                 values: [] }] }],
      ['claims that are too long', good, { cfg: { 'krb5.pacClaims': true },
        personClaims: [{ id: 'ad://ext/a', type: 'string',
                         values: ['é'.repeat(40000)] }] }],
      ['claims nobody could read', good, { cfg: { 'krb5.pacClaims': true },
                                           personClaims: 'broken' }],
      ['a service at the AS', Object.assign({}, good, {
        sname: service(web) }), { cfg: { 'krb5.pacClaims': true },
        applicationClaims: [{ id: 'app', type: 'string',
                              values: ['1'] }] }],
      ['refused a role', Object.assign({}, good, { sname: service(web) }),
       { gate: 'no role for it' }],
      ['a role to choose', good, { choice: 'choose one first' }],
      ['a risk', good, { risk: { refused: true, errorCode: 'STS-KRB-0135',
                                 eText: 'too risky' } }],
      ['a wrong key', Object.assign({}, alice, { padata: [await stamp(
        'alice', 18, null, R, keyFor(18, 'guess'))] }), {}],
      ['another enctype', Object.assign({}, alice, { padata: [await stamp(
        'alice', 17)] }), {}],
      ['a timestamp that is none', Object.assign({}, alice, { padata: [
        { type: PA.TIMESTAMP, value: utf8('0') }] }), {}],
      ['a timestamp of rubbish', Object.assign({}, alice, { padata: [
        { type: PA.TIMESTAMP, value: msgs.encEncryptedData({ etype: 18,
          cipher: await encrypting(18, await longTerm(['alice'], 18), 1,
                                   utf8('no')) }) }] }), {}],
      ['an old timestamp', Object.assign({}, alice, { padata: [await stamp(
        'alice', 18, new Date(NOW - 301000))] }), {}],
      ['a timestamp just in time', Object.assign({}, alice, { padata: [
        await stamp('alice', 18, new Date(NOW - 299000))] }), {}],
      ['a clock that is ahead', good, { offset: 3600 }],
      ['blocked', good, { blocked: true }],
      ['a reset due', good, { product: true, reset: true }],
      ['a reset due, in development', good, { reset: true }],
      ['an old key', good, { outdated: { errorCode: 'STS-KRB-0104',
                                         eText: 'derived too weakly' } }],
      ['a factor held', good, { product: true, factor: { needed: true,
        holds: true, byUser: true, totp: true } }],
      ['a factor asked of them', good, { product: true, factor: {
        needed: true, holds: false, byUser: true, totp: false } }],
      ['a factor asked of everybody', good, { product: true, factor: {
        needed: true, holds: false, byUser: false, totp: false } }],
      ['a factor in development', good, { factor: { needed: true,
        holds: true, byUser: true, totp: true } }],
      ['disabled', good, { disabled: ['alice@' + R] }],
      ['no client', { cname: null }, {}],
      ['no service', Object.assign({}, good, { sname: null }), {}],
      ['a service nobody has', Object.assign({}, good, { sname: service(
        ['HTTP', 'nowhere.' + D]) }), {}],
      ['another realm', Object.assign({}, good, { realm: 'ELSEWHERE' }), {}],
      ['the partner realm', { cname: person('carol'), realm: 'PARTNER.COM',
        padata: [await stamp('carol', 18, null, 'PARTNER.COM')] }, {}],
      ['a referral at the AS', Object.assign({}, good, { sname: service(
        ['krbtgt', 'PARTNER.COM']) }), {}],
      ['a reserved name', { cname: person('unknown') }, {}],
      ['a service name', { cname: person(['a', 'b']) }, {}],
      ['no krbtgt', Object.assign({}, good, { sname: service(web) }),
       { gone: ['krbtgt/' + R + '@' + R] }],
      ['created on sight', { cname: person('newcomer') }, {}],
      ['no key in the directory', alice, { lookup: { errorCode:
        'STS-KRB-0104', eText: 'no Kerberos key yet' } }],
      ['the same, with a certificate possible', alice, { pkinit: true,
        keyless: true, lookup: { errorCode: 'STS-KRB-0104',
                                 eText: 'no Kerberos key yet' } }],
      ['the same, with a password', good, { pkinit: true, keyless: true,
        lookup: { errorCode: 'STS-KRB-0104', eText: 'no key yet' } }],
      ['an enterprise name for a trust', { cname: person('x@partner.com',
                                                         10) }, {}],
      ['an enterprise name', { cname: person('alice@' + D, 10),
                               padata: [proof] }, {}],
      ['pinned here', good, { pinned: true }],
      ['pinned here, for another', Object.assign({}, good, {
        realm: 'ELSEWHERE' }), { pinned: true }],
      ['a certificate', Object.assign({ padata: [{ type: PA.PK,
        value: utf8('good') }] }, alice), { pkinit: true }],
      ['a card', Object.assign({ options: [1, 8, 27], padata: [{
        type: PA.PK, value: utf8('good card') }] }, alice),
      { pkinit: true, fast: true }],
      ['a certificate about to end', Object.assign({ options: [8],
        padata: [{ type: PA.PK, value: utf8('good short') }] }, alice),
      { pkinit: true }],
      ['a bad certificate', Object.assign({ padata: [{ type: PA.PK,
        value: utf8('bad') }] }, alice), { pkinit: true }],
      ['a worse certificate', Object.assign({ padata: [{ type: PA.PK,
        value: utf8('worse') }] }, alice), { pkinit: true }],
      ['a certificate where none is taken', Object.assign({ padata: [{
        type: PA.PK, value: utf8('good') }] }, alice), {}]];
    ['noreauth', 'locked', 'expired', 'aesonly', 'rc4only', 'sensitive',
     'bob'].forEach(function (name) {
      [[18, 17], [23], [17, 23, 18]].forEach(function (etypes) {
        [false, true].forEach(function (product) {
          asRows.push([name + ' ' + etypes, { cname: person(name),
            etypes: etypes }, { product: product }]);
        });
      });
    });
    asRows.push(['sensitive, proven', { cname: person('sensitive'),
      padata: [await stamp('sensitive', 18)] }, {}],
    ['rc4only, proven', { cname: person('rc4only'), etypes: [23],
      padata: [await stamp('rc4only', 23)] }, {}]);
    const nobody = { cname: { type: 11, name: ['WELLKNOWN', 'ANONYMOUS'] },
                     options: [16] };
    const agreed = [{ type: PA.PK, value: utf8('good') }];
    [['anonymous', { padata: agreed }, {}],
     ['anonymous, off', { padata: agreed }, { anonymous: false }],
     ['anonymous, no option', { padata: agreed, options: [1] }, {}],
     ['anonymous, a service', { padata: agreed, sname: service(web) }, {}],
     ['anonymous, no service', { padata: agreed, sname: null }, {}],
     ['anonymous, no padata', {}, {}],
     ['anonymous, RC4', { padata: agreed, etypes: [23] }, {}],
     ['anonymous, refused', { padata: [{ type: PA.PK,
                                         value: utf8('bad') }] }, {}],
     ['anonymous, no krbtgt', { padata: agreed },
      { gone: ['krbtgt/' + R + '@' + R] }]].forEach(function (one) {
      asRows.push([one[0], Object.assign({}, nobody, one[1]),
                   Object.assign({ pkinit: true }, one[2])]);
    });
    asRows.push(['anonymous, no PKINIT', Object.assign({ padata: agreed },
                                                       nobody), {}]);
    for (const [name, o, world] of asRows) {
      await put('AS: ' + name, asReq(o), world);
    }
    // The same, armored.
    const outer = function (inner) {
      return asReq({ cname: person('outer'), padata: [{ type: PA.FAST,
        value: inner }] });
    };
    for (const [name, o, world] of [
      ['a service at the AS', Object.assign({}, good, {
        sname: service(web) }), {}],
      ['nothing', alice, { factor: { needed: true, totp: true } }],
      ['nothing, PKINIT too', alice, { pkinit: true }],
      ['a timestamp', good, {}],
      ['the anonymous', Object.assign({ padata: agreed }, nobody),
       { pkinit: true }],
      ['a wrong timestamp', Object.assign({ padata: [await stamp('alice',
        18, null, R, keyFor(18, 'guess'))] }, alice), {}],
      ['the same, armor gone', Object.assign({ padata: [await stamp('alice',
        18, null, R, keyFor(18, 'guess'))] }, alice), { wrapFails: true }]]
      .concat([PA.OTP, PA.CHALLENGE].flatMap(function (type) {
        return ['good', 'late', 'bad'].map(function (word) {
          return [type + ' ' + word, Object.assign({ padata: [{ type: type,
            value: utf8(word) }] }, alice), { product: true,
            factor: { needed: true, holds: true, totp: true } }];
        }).concat([[type + ' good, no factor', Object.assign({ padata: [{
          type: type, value: utf8('good') }] }, alice), {}]]);
      }))) {
      await put('armored AS: ' + name, outer(asReq(o)),
                Object.assign({ fast: true }, world));
    }
    await put('armor that is none', outer(new Uint8Array(3)),
              { fast: true });
    await put('armor that breaks', outer(utf8('zz')), { fast: true });
    await put('armor nobody opens', outer(asReq(good)), {});

    // A sign-out in the very second is refused from before it.
    const who = p.all().filter(function (one) {
      return nameKey(one.name, one.realm) === 'alice@' + R;
    })[0];
    const signedOut = function (ms, horizon) {
      Object.assign(who, { signedOutAt: ms === null ? null : new Date(ms),
        signOutHorizon: horizon ? new Date(horizon) : null,
        signOutClearedAt: null });
    };
    const byHand = await made({});
    for (const [name, ms, horizon] of [['before', NOW - 90000, 0],
      ['after', NOW - 30000, 0], ['after, and past', NOW - 30000, NOW],
      ['far ahead', NOW + 5000, 0]]) {
      for (const on of [true, false]) {
        const world = { cfg: { 'logout.kerberosSignOut': on } };
        signedOut(ms, horizon);
        await put('signed out ' + name + ': AS', asReq(good), world);
        await put('signed out ' + name + ': TGS', await tgsReq(byHand,
          { sname: service(web) }), world);
      }
    }
    signedOut(null);

    // ---- The TGS exchange.
    const tgt = ticketOf(await put('a TGT to use', asReq(good), {}));
    const sub = { etype: 17, key: keyFor(17, 'subkey') };
    const toWeb = { sname: service(web) };
    const claimsOn = { 'krb5.pacClaims': true };
    const claimed = ticketOf(await put('a TGT with claims', asReq(good), {
      cfg: claimsOn, personClaims: [
        { id: 'ad://ext/a', type: 'string', values: ['x'] },
        { id: 'ad://ext/b', type: 'boolean', values: [true] }] }));
    const noPac = await made({ pac: null });
    const renewable = await made({ part: { endtime: hours(1),
                                           renewTill: hours(20) } });
    const rc4 = { etype: 23, key: keyFor(23, 'session') };
    const short = { etype: 17, key: keyFor(17, 'session') };
    const tgsRows = [
      ['a service', tgt, toWeb, {}],
      ['a service, product', tgt, toWeb, { product: true }],
      ['with a subkey', tgt, Object.assign({ subkey: sub }, toWeb), {}],
      ['a session key of another enctype', await made({ session: short }),
       toWeb, {}],
      ['the same, with a subkey', await made({ session: short }),
       Object.assign({ subkey: sub }, toWeb), {}],
      ['a checksum asked for', tgt, Object.assign({ padata: [{
        type: PA.ENC_PA_REP, value: new Uint8Array(0) }] }, toWeb), {}],
      ['one made by hand', byHand, toWeb, {}],
      ['no PAC', noPac, toWeb, {}],
      ['a PAC of rubbish', await made({ pac: utf8('rubbish') }), toWeb, {}],
      ['the same, with claims', await made({ pac: utf8('rubbish') }), toWeb,
       { cfg: claimsOn }],
      ['a client nobody has', await made({ cname: person('ghost') }), toWeb,
       {}],
      ['claims carried', claimed, toWeb, { cfg: claimsOn }],
      ['claims carried and own', claimed, toWeb, { cfg: claimsOn,
        applicationClaims: [{ id: 'ad://ext/a', type: 'int64',
                              values: ['4'] }] }],
      ['a TGT again', tgt, {}, { cfg: claimsOn }],
      ['a service created on sight', tgt, { sname: service(['HTTP',
        'fresh.' + D]) }, {}],
      ['a service nobody has', tgt, { sname: service(['HTTP',
        'x.nowhere.org']) }, {}],
      ['no service', tgt, { sname: null }, {}],
      ['a one-part service', tgt, { sname: service(['bob']) }, {}],
      ['old enctypes', tgt, Object.assign({ etypes: [3] }, toWeb), {}],
      ['RC4', tgt, Object.assign({ etypes: [23] }, toWeb), {}],
      ['RC4 in product', tgt, Object.assign({ etypes: [23] }, toWeb),
       { product: true }],
      ['an RC4 session', await made({ session: rc4 }), toWeb, {}],
      ['an RC4 session in product', await made({ session: rc4 }), toWeb,
       { product: true }],
      ['an RC4 subkey in product', tgt, Object.assign({ subkey: rc4 },
        toWeb), { product: true }],
      ['another realm', tgt, Object.assign({ realm: 'ELSEWHERE' }, toWeb),
       {}],
      ['no ticket', tgt, Object.assign({ noTicket: true }, toWeb), {}],
      ['an AP-REQ of rubbish', tgt, Object.assign({ brokenApReq:
        utf8('rubbish') }, toWeb), {}],
      ['a spoiled ticket', await made({ spoil: true }), toWeb, {}],
      ['a ticket for nobody', await made({ sname: ['HTTP', 'gone'],
        key: keyFor(18, 'x') }), toWeb, {}],
      ['a ticket from a stranger', await made({ realm: 'STRANGER',
        crealm: 'STRANGER', key: keyFor(18, 'x') }), toWeb, {}],
      ['a service ticket', await made({ sname: web }), { sname: service(
        back) }, {}],
      ['an Authenticator in another key', tgt, Object.assign({
        authKey: keyFor(18, 'other') }, toWeb), {}],
      ['an Authenticator of another', tgt, Object.assign({
        as: person('mallory') }, toWeb), {}],
      ['an Authenticator of another realm', tgt, Object.assign({
        asRealm: 'X' }, toWeb), {}],
      ['an old Authenticator', tgt, Object.assign({ ctime: new Date(NOW -
        400000) }, toWeb), {}],
      ['no checksum', tgt, Object.assign({ cksum: 'none' }, toWeb), {}],
      ['a wrong checksum', tgt, Object.assign({ cksum: 'bad' }, toWeb), {}],
      ['an expired ticket', await made({ part: { endtime: hours(-1) } }),
       toWeb, {}],
      ['a ticket for later', await made({ part: { starttime: hours(1) } }),
       toWeb, {}],
      ['an anonymous ticket', await made({ part: { flags: [16] } }), toWeb,
       {}],
      ['armor as a ticket', await made({ extra: [{ type: 71,
        data: utf8('x') }] }), toWeb, {}],
      ['armor inside', await made({ extra: [{ type: 1,
        data: msgs.encAuthorizationData([{ type: 71, data: utf8('x') }])
      }] }), toWeb, {}],
      ['FAST once used', tgt, Object.assign({ authData: [{ type: 72,
        data: utf8('x') }] }, toWeb), {}],
      ['refused a role', tgt, toWeb, { gate: 'no role' }],
      ['a role to choose', tgt, toWeb, { choice: 'choose first' }],
      ['no krbtgt here', tgt, toWeb, { gone: ['krbtgt/' + R + '@' + R] }],
      ['forwarded', tgt, { options: [1, 2] }, {}],
      ['forwarded, not forwardable', await made({ part: { flags: [10] } }),
       { options: [2] }, {}],
      ['forwarded, protected', await made({ cname: person('sensitive') }),
       { options: [2] }, {}],
      ['a renewal', renewable, { options: [30], till: hours(90) }, {}],
      ['a renewal for longer', renewable, { options: [8, 30],
                                            till: hours(5) }, {}],
      ['a renewal of what cannot be', await made({ part: { flags: [1] } }),
       { options: [30] }, {}],
      ['a renewal with no end', await made({ part: { renewTill: null } }),
       { options: [30] }, {}],
      ['a renewal too late', await made({ part: { renewTill: hours(-1) } }),
       { options: [30] }, {}],
      ['a renewal for another', renewable, Object.assign({ options: [30] },
                                                         toWeb), {}],
      ['a service ticket renewed', await made({ sname: web }),
       Object.assign({ options: [30] }, toWeb), {}],
      ['not renewable', await made({ part: { flags: [1] } }),
       Object.assign({ options: [8] }, toWeb), {}],
      ['renewable to a time', tgt, Object.assign({ options: [8],
        rtime: hours(30) }, toWeb), {}],
      ['to a trust', tgt, { sname: service(far) }, {}],
      ['to a trust, no enctype', tgt, { sname: service(far),
                                        etypes: [23] }, {}],
      ['to a trust that is off', tgt, { sname: service(far) },
       { trusts: corpTrust({ enabled: false }) }],
      ['to a trust, by name', tgt, { sname: service(['krbtgt', CORP]) },
       {}],
      ['to a trust that lets TGTs over', tgt, { sname: service(far) },
       { trusts: corpTrust({ attributes: ['enable-tgt-delegation'] }) }],
      ['to the partner', tgt, { sname: service(['HTTP',
        'app.partner.com']) }, {}]];
    for (const [name, t, o, world] of tgsRows) {
      await put('TGS: ' + name, await tgsReq(t, o), world);
    }

    // Across a trust: from the partner this KDC serves too, and from the
    // forest it does not.
    const corpKey = keyFor(18, 'corp in');
    const corpUser = { realm: CORP, crealm: CORP, key: corpKey, kvno: 2,
      cname: person('eve'), domain: FOREST_SID };
    const eve = await made(corpUser);
    const drop = corpTrust({ claimsTransformation: 'drop-all' });
    const corpClaims = await made(Object.assign({ pacSpec: {
      clientClaims: CLAIMS.mixed } }, corpUser));
    const transited = at('kerberos/krb5_trusts.js').Krb5Trusts
      .encodeTransited(['MID.CORP.EXAMPLE']);
    for (const [name, t, o, world] of [
      ['a service', eve, toWeb, {}],
      ['a service that may delegate', await made(Object.assign({ part: {
        flags: [1, 8, 10, 13] } }, corpUser)), toWeb, {}],
      ['the same, refused', await made(Object.assign({ part: {
        flags: [1, 8, 10, 13] } }, corpUser)), toWeb, { decide: {
        allowed: false, refusal: 'tgt-delegation', why: 'no' } }],
      ['forwarded', eve, { options: [2] }, {}],
      ['forwarded, refused', eve, { options: [2] }, { decide: {
        allowed: false, refusal: 'trust-disabled', why: 'off' } }],
      ['forwarded, refused by a rule', eve, { options: [2] }, { decide: {
        allowed: false, refusal: 'rule', why: 'a rule' } }],
      ['refused a role', eve, toWeb, { gate: 'no role' }],
      ['back out by name', eve, { sname: service(['krbtgt', CORP]) }, {}],
      ['onward', eve, { sname: service(['HTTP', 'app.partner.com']) }, {}],
      ['onward, transitive', eve, { sname: service(['HTTP',
        'app.partner.com']) }, { trusts: corpTrust({ attributes: [
        'forest-transitive'] }) }],
      ['a TGT here', eve, {}, {}],
      ['claims', corpClaims, toWeb, { cfg: claimsOn }],
      ['claims dropped', corpClaims, toWeb, { cfg: claimsOn,
                                              trusts: drop }],
      ['claims dropped, one of its own', corpClaims, toWeb, { cfg: claimsOn,
        trusts: drop, applicationClaims: [{ id: 'own', type: 'string',
                                            values: ['1'] }] }],
      ['the old key', await made(Object.assign({}, corpUser, { kvno: 1,
        key: keyFor(18, 'corp old') })), toWeb, {}],
      ['a key nobody kept', await made(Object.assign({}, corpUser, {
        kvno: 9 })), toWeb, {}],
      ['the trust off', eve, toWeb, { trusts: corpTrust({
        enabled: false }) }],
      ['a SID of ours', await made(Object.assign({}, corpUser, {
        domain: p.DOMAIN_SID })), toWeb, {}],
      ['a SID of a stranger', await made(Object.assign({}, corpUser, {
        domain: CHILD_SID })), toWeb, {}],
      ['quarantined', eve, toWeb, { trusts: corpTrust({ attributes: [
        'quarantined'] }), product: true }],
      ['no PAC', await made(Object.assign({}, corpUser, { pac: null })),
       toWeb, {}],
      ['a PAC of rubbish', await made(Object.assign({}, corpUser, {
        pac: utf8('?') })), toWeb, {}],
      ['through another realm', await made(Object.assign({}, corpUser, {
        crealm: 'X.CORP.EXAMPLE', part: { transited: { type: 1,
          contents: transited } } })), toWeb, { trusts: corpTrust({
        attributes: ['forest-transitive'] }) }],
      ['through another realm, not transitive', await made(Object.assign({},
        corpUser, { crealm: 'X.CORP.EXAMPLE', part: { transited: { type: 1,
          contents: transited } } })), toWeb, { trusts: corpTrust({
        attributes: ['non-transitive'] }) }],
      ['a path of another kind', await made(Object.assign({}, corpUser, {
        part: { transited: { type: 2, contents: utf8('x') } } })), toWeb,
      {}],
      ['one of ours, from there', await made(Object.assign({}, corpUser, {
        crealm: R, cname: person('alice') })), toWeb, {}]]) {
      await put('across: ' + name, await tgsReq(t, o), world);
    }
    const referred = ticketOf(await put('a referral to the partner',
      await tgsReq(tgt, { sname: service(['HTTP', 'app.partner.com']) }),
      {}));
    await put('the partner answers it', await tgsReq(referred, {
      realm: 'PARTNER.COM', sname: service(['HTTP', 'app.partner.com']) }),
    {});
    const carol = ticketOf(await put('carol\'s TGT', asReq({
      cname: person('carol'), realm: 'PARTNER.COM', padata: [await stamp(
        'carol', 18, null, 'PARTNER.COM')] }), {}));
    const toUs = await put('carol\'s referral', await tgsReq(carol, {
      realm: 'PARTNER.COM', sname: service(['krbtgt', R]) }), {});
    await put('carol here', await tgsReq(ticketOf(toUs), toWeb), {});

    // User-to-user.
    const bobs = await made({ cname: person('bob') });
    const u2u = function (extra, name) {
      return { options: [28], sname: service([].concat(name || 'bob')),
               additional: extra ? [extra] : null };
    };
    for (const [name, o, world] of [
      ['good', u2u(bobs.ticket), {}], ['nothing sent', u2u(null), {}],
      ['a service ticket', u2u((await made({ sname: web })).ticket), {}],
      ['another\'s', u2u(byHand.ticket), {}],
      ['expired', u2u((await made({ cname: person('bob'), part: {
        endtime: hours(-1) } })).ticket), {}],
      ['spoiled', u2u((await made({ cname: person('bob'),
                                    spoil: true })).ticket), {}],
      ['RC4 in product', u2u((await made({ cname: person('bob'),
        session: rc4 })).ticket), { product: true }],
      ['for a service', u2u(bobs.ticket, web), {}]]) {
      await put('user-to-user: ' + name, await tgsReq(tgt, o), world);
    }

    // FAST at the TGS, and what the TGT says about the sign-in.
    const inner = function (o) {
      return msgs.encKdcReq({ msgType: 12, padata: o.padata || [],
        reqBody: bodyOf(Object.assign({ cname: null }, o)) });
    };
    const cas = await made({ extra: [{ type: 1,
      data: msgs.encAuthorizationData([{ type: 9, data: utf8('cas') }]) },
    { type: 1, data: utf8('?') }] });
    for (const [name, t, value, o, world] of [
      ['good', tgt, inner(toWeb), { subkey: sub }, {}],
      ['a realm hidden outside', tgt, inner(toWeb), { realm: 'HIDDEN' }, {}],
      ['a realm hidden inside', tgt, inner(Object.assign({
        realm: 'ELSEWHERE' }, toWeb)), {}, {}],
      ['a refusal', tgt, inner({ sname: service(['HTTP', 'x.org']) }), {},
       {}],
      ['a refusal, armor gone', tgt, inner({ sname: service(['HTTP',
        'x.org']) }), {}, { wrapFails: true }],
      ['armor that is none', tgt, new Uint8Array(1), {}, {}]]) {
      await put('armored TGS: ' + name, await tgsReq(t, Object.assign({
        padata: [{ type: PA.FAST, value: value }] }, o)),
      Object.assign({ fast: true }, world));
    }
    for (const [name, t, o, world] of [
      ['carried', tgt, toWeb, { indicators: ['otp', 'pkinit'] }],
      ['not believed', tgt, toWeb, { indicatorProblem: 'a forged MAC' }],
      ['with the CAs', cas, toWeb, { indicators: ['pkinit'] }],
      ['not across a trust', eve, toWeb, { indicators: ['otp'] }]]) {
      await put('indicators: ' + name, await tgsReq(t, o),
                Object.assign({ fast: true }, world));
    }

    // ---- S4U.
    const frontTgt = await made({ cname: service(front), pacSpec: {
      clientInfo: { clientId: AT, name: front.join('/') } } });
    const toSelf = { sname: service(front) };
    const refusedBy = function (refusal) {
      return { decide: { allowed: false, refusal: refusal,
                         why: 'the rule says ' + refusal,
                         authorizedBy: '' } };
    };
    const cert = function (text) {
      return new Uint8Array(Buffer.concat([Buffer.from([48]),
                                           utf8(text)]));
    };
    const selfRows = [];
    for (const [name, user, realm, over, world] of [
      ['bob', 'bob', R, {}, {}], ['refused by policy', 'bob', R, {},
                                  refusedBy('rule')],
      ['sensitive', 'sensitive', R, {}, {}],
      ['disabled', 'bob', R, {}, { disabled: ['bob@' + R] }],
      ['reserved', 'unknown', R, {}, {}],
      ['created on sight', 'another', R, {}, {}],
      ['a wrong checksum', 'bob', R, { wrong: true }, {}],
      ['a checksum of another type', 'bob', R, { sumType: 7 }, {}],
      ['no package', 'bob', R, { authPackage: '' }, {}],
      ['no old hashes', 'bob', R, {}, { legacy: false }],
      ['by an enterprise name', 'alice@' + D, R, { userName: person(
        'alice@' + D, 10) }, {}],
      ['by one that is routed', 'x@corp.example', R, { userName: person(
        'x@corp.example', 10) }, {}],
      ['a role refused', 'bob', R, {}, { gate: 'no', gateFor: 'bob' }],
      ['a role asked of the service', 'bob', R, {}, { gate: 'no',
        gateFor: 'bob', cfg: { 'krb5.s4uRoleSubject': 'service' } }],
      ['somebody of the forest', 'eve', CORP, {}, {}],
      ['somebody of nowhere', 'eve', 'NOWHERE', {}, {}],
      ['a name of two parts', 'x', R, { userName: person(['x', 'y']) }, {}],
      ['somebody of the forest, no key to it', 'eve', CORP, {}, { trusts:
        corpTrust({ outgoing: null }) }],
      ['claims', 'bob', R, {}, { cfg: claimsOn, personClaims: [
        { id: 'a', type: 'string', values: ['b'] }] }]]) {
      selfRows.push([name, [await forUser(frontTgt, user, realm, over)],
                     {}, world]);
    }
    selfRows.push(['rubbish', [{ type: PA.FOR_USER, value: utf8('?') }], {},
                   {}],
    ['both halves', [await forUser(frontTgt, 'bob')], { options: [14] }, {}],
    ['for another service', [await forUser(frontTgt, 'bob')], toWeb, {}],
    ['for no service', [await forUser(frontTgt, 'bob')], { sname: null },
     {}]);
    for (const [name, o, over] of [
      ['by name', { cname: person('bob') }, {}],
      ['by name, with a subkey', { cname: person('bob') }, { subkey: sub }],
      ['by certificate', { cert: cert('bob') }, {}],
      ['by both', { cert: cert('bob'), cname: person('bob') }, {}],
      ['by two', { cert: cert('bob'), cname: person('alice') }, {}],
      ['by an odd certificate', { cert: utf8('x') }, {}],
      ['by both, enterprise', { cert: cert('alice'), cname: person(
        'alice@' + D, 10) }, {}],
      ['by an enterprise name', { cname: person('alice@' + D, 10) }, {}],
      ['by nothing', {}, {}],
      ['another nonce', { cname: person('bob'), nonce: 4 }, {}]]) {
      selfRows.push(['X509 ' + name, [await x509User(over.subkey ||
        frontTgt.session, o)], over, {}]);
      if (name === 'by name') {
        selfRows.push(['X509 armored', [await x509User(frontTgt.session, o)],
                       {}, {}],
        ['X509 in another key', [await x509User(sub, o)], {}, {}]);
      }
    }
    selfRows.push(['X509 rubbish', [{ type: PA.X509, value: utf8('?') }], {},
                   {}]);
    for (const [name, padata, o, world] of selfRows) {
      await put('S4U2Self: ' + name, await tgsReq(frontTgt, Object.assign({
        padata: padata }, toSelf, o)), world);
    }

    const krbtgtKey = { etype: 18, key: await longTerm(['krbtgt', R], 18) };
    const evidence = async function (o) {
      return (await made(Object.assign({ sname: front, signer: krbtgtKey,
        cname: person('bob') }, o))).ticket;
    };
    const proven = await evidence({});
    const proxy = function (target, ticket, padata, options) {
      return { sname: service(target), options: options || [1, 14],
               additional: ticket ? [ticket] : null, padata: padata || [] };
    };
    const viaCorp = await made({ realm: CORP, crealm: CORP, key: corpKey,
      kvno: 2, cname: service(['HTTP', 'svc.corp.example']),
      domain: FOREST_SID });
    const corpProof = async function (o) {
      return (await made(Object.assign({}, corpUser, o))).ticket;
    };
    const eves = await corpProof({});
    for (const [name, t, o, world] of [
      ['classic', frontTgt, proxy(back, proven), {}],
      ['classic, by policy not', frontTgt, proxy(back, proven),
       refusedBy('rule')],
      ['classic, target refused', frontTgt, proxy(back, proven),
       refusedBy('target')],
      ['classic, not to be passed on', frontTgt, proxy(back, proven, [],
                                                       [14]), {}],
      ['classic, a role refused', frontTgt, proxy(back, proven),
       { gate: 'no', gateFor: 'bob' }],
      ['classic, claims', frontTgt, proxy(back, proven), { cfg: claimsOn,
        applicationClaims: [{ id: 'own', type: 'string',
                              values: ['1'] }] }],
      ['resource-based', frontTgt, proxy(rbcd, proven, [wantsRbcd]), {}],
      ['resource-based, not said', frontTgt, proxy(rbcd, proven), {}],
      ['resource-based, options of rubbish', frontTgt, proxy(rbcd, proven,
        [{ type: PA.OPTIONS, value: utf8('?') }]), {}],
      ['resource-based, not forwardable', frontTgt, proxy(rbcd,
        await evidence({ part: { flags: [10] } }), [wantsRbcd]), {}],
      ['neither', frontTgt, proxy(web, proven), {}],
      ['no evidence', frontTgt, proxy(back, null), {}],
      ['evidence for another', frontTgt, proxy(back, (await made({
        sname: web })).ticket), {}],
      ['evidence spoiled', frontTgt, proxy(back, await evidence({
        spoil: true })), {}],
      ['evidence not forwardable', frontTgt, proxy(back, await evidence({
        part: { flags: [10] } })), {}],
      ['evidence long expired', frontTgt, proxy(back, await evidence({
        part: { endtime: hours(-5) } })), {}],
      ['evidence signed by the service', frontTgt, proxy(back,
        await evidence({ signer: null })), {}],
      ['evidence without a PAC', frontTgt, proxy(back, await evidence({
        pac: null })), {}],
      ['evidence delegated before', frontTgt, proxy(back, await evidence({
        pacSpec: { delegationInfo: { s4u2proxyTarget: 'a',
          transitedServices: ['HTTP/first@' + R] } } })), {}],
      ['evidence of the protected', frontTgt, proxy(back, await evidence({
        cname: person('sensitive') })), {}],
      ['evidence of somebody afar', frontTgt, proxy(back, await evidence({
        crealm: CORP, domain: FOREST_SID })), {}],
      ['to the forest', frontTgt, proxy(far, proven), {}],
      ['to the forest, refused', frontTgt, proxy(far, proven),
       refusedBy('classic-across-realms')],
      ['to the forest, resource-based', frontTgt, proxy(['HTTP',
        'other.corp.example'], proven, [wantsRbcd]), {}],
      ['to the forest, off', frontTgt, proxy(far, proven), { trusts:
        corpTrust({ outgoing: null }) }],
      ['from the forest', viaCorp, proxy(back, eves), {}],
      ['from the forest, refused', viaCorp, proxy(back, eves),
       refusedBy('classic-across-realms')],
      ['from the forest, resource-based', viaCorp, proxy(rbcd, eves,
                                                         [wantsRbcd]), {}],
      ['from the forest, no PAC', viaCorp, proxy(back, await corpProof({
        pac: null })), {}],
      ['from the forest, the PAC changed', viaCorp, proxy(back,
        await corpProof({ signer: { etype: 18, key: keyFor(18, 'z') } })),
      {}],
      ['from the forest, a SID of ours', viaCorp, proxy(back,
        await corpProof({ domain: p.DOMAIN_SID })), {}],
      ['from the forest, the trust off', frontTgt, proxy(back, eves),
       { trusts: corpTrust({ enabled: false }) }],
      ['ours with their evidence', frontTgt, proxy(back, eves), {}]]) {
      await put('S4U2Proxy: ' + name, await tgsReq(t, o), world);
    }

    // S4U2Self over a trust: a service of the forest asks about one of
    // ours, and one of ours gets the forest's user back.
    for (const [name, t, user, realm, o, world] of [
      ['their service, our user', viaCorp, 'bob', R, {}, {}],
      ['their service, a protected user', viaCorp, 'sensitive', R, {}, {}],
      ['their service, a disabled user', viaCorp, 'bob', R, {},
       { disabled: ['bob@' + R] }],
      ['their service, nobody', viaCorp, 'unknown', R, {}, {}],
      ['their service, a name of two parts', viaCorp, ['x', 'y'], R, {},
       {}],
      ['back with their user', await made({ realm: CORP, key: corpKey,
        kvno: 2, cname: service(front), domain: FOREST_SID, about: 'eve',
        aboutRealm: CORP }), 'eve', CORP, toSelf, {}],
      ['the same, refused', await made({ realm: CORP, key: corpKey, kvno: 2,
        cname: service(front), domain: FOREST_SID, about: 'eve',
        aboutRealm: CORP }), 'eve', CORP, toSelf, refusedBy('self-realm')],
      ['the same, not by policy', await made({ realm: CORP, key: corpKey,
        kvno: 2, cname: service(front), domain: FOREST_SID, about: 'eve',
        aboutRealm: CORP }), 'eve', CORP, toSelf, refusedBy('rule')]]) {
      await put('S4U2Self across: ' + name, await tgsReq(t, Object.assign({
        sname: t.cname, padata: [await forUser(t, user, realm)] }, o)),
      world);
    }

    // A stored key and the versions its rotation kept.
    p.setKeySource({ personKeys: function () { return null; },
      serviceKeys: function (name) {
        return [].concat(name).join('/').includes('web.') ? { kvno: 6,
          keys: [[18, keyFor(18, 'r6')]], retained: [
            { kvno: 5, expiresAt: NOW + 9e6, keys: [[18, keyFor(18,
                                                              'r5')]] },
            { kvno: 4, expiresAt: NOW - 1, keys: [[18, keyFor(18,
                                                             'r4')]] }] }
          : null;
      } });
    for (const kvno of [6, 5, 4, 1, undefined]) {
      const t = await made({ sname: web, kvno: kvno, key: keyFor(18,
        'r' + (kvno || 6)) });
      await put('a stored key, version ' + kvno, await tgsReq(t,
        Object.assign({ options: [30] }, toWeb)), {});
    }
    await put('a ticket in a stored key', await tgsReq(tgt, toWeb), {});
    p.setKeySource({ personKeys: function () {
      return { state: 'unknown' };
    }, serviceKeys: function () { return null; } });

    // ---- What is no request at all, and requests that were damaged.
    for (const [name, bytes] of [['nothing', new Uint8Array(0)],
      ['a byte', utf8('0')], ['no tag', utf8('hello there')],
      ['an AP-REQ', msgs.encApReq({ ticket: tgt.ticket,
        authenticator: { etype: 18, cipher: utf8('x') } })],
      ['a reply', msgs.encKrbError({ stime: AT, susec: 0, errorCode: 6,
        realm: R, sname: service(web) })],
      ['an empty AS-REQ', new Uint8Array([0x6a, 0])],
      ['an empty TGS-REQ', new Uint8Array([0x6c, 0])]]) {
      await put('no request: ' + name, bytes, {});
    }
    const damaged = [asReq(good), await tgsReq(tgt, Object.assign({
      subkey: sub }, toWeb)), await tgsReq(frontTgt, Object.assign({
      padata: [await forUser(frontTgt, 'bob')] }, toSelf)),
    await tgsReq(frontTgt, proxy(back, proven))];
    for (let i = 0; i < damaged.length; i++) {
      for (const bytes of spoil(damaged[i], 60)) {
        await put('damaged ' + i, bytes, {});
      }
    }

    // Any combination of them.
    const pick = chooser('exchanges');
    const tickets = [tgt, byHand, claimed, noPac, renewable, eve, corpClaims,
                     frontTgt, carol, viaCorp];
    const names = [web, front, back, rbcd, far, ['krbtgt', R],
      ['krbtgt', 'PARTNER.COM'], ['krbtgt', CORP], ['bob'],
      ['HTTP', 'app.partner.com']];
    for (let i = 0; i < 400; i++) {
      const options = [1, 2, 8, 14, 27, 28, 30].filter(function (bit) {
        return pick([true, false, false, bit === 1 || bit === 8]);
      });
      const world = { product: pick([true, false]), fast: pick([true, false]),
        pkinit: pick([true, false]), indicators: pick([[], ['otp']]),
        gate: pick(['', '', '', 'no']), legacy: pick([true, true, false]),
        trusts: corpTrust({ attributes: pick([[], ['forest-transitive'],
          ['quarantined'], ['enable-tgt-delegation']]),
        claimsTransformation: pick(['drop-all', 'allow-all']) }),
        applicationClaims: pick([[], [{ id: 'own', type: 'string',
                                        values: ['1'] }]]),
        cfg: { 'krb5.pacClaims': pick([true, false]),
               'krb5.s4uRoleSubject': pick(['user', 'service']),
               'krb5.renewLifetimeSeconds': pick([3600, 604800]) } };
      const o = { options: options, etypes: pick([[18, 17], [17], [23, 18],
        [23], [20, 19, 18]]), till: hours(pick([-1, 1, 9, 400])),
      rtime: pick([null, hours(3), hours(900)]), nonce: pick([1, 0,
        2147483647]) };
      if (pick([true, false, false])) {
        const user = pick(['alice', 'bob', 'sensitive', 'noreauth']);
        await put('AS mix ' + i, asReq(Object.assign(o, {
          cname: person(user), sname: service(pick(names)),
          padata: pick([[], [await stamp(user, pick([18, 17]))]]) })),
        world);
      } else {
        const t = pick(tickets);
        await put('TGS mix ' + i, await tgsReq(t, Object.assign(o, {
          sname: service(pick(names)), realm: t === carol ? 'PARTNER.COM'
            : pick([R, R, 'PARTNER.COM']), subkey: pick([null, sub]),
          additional: pick([null, [proven], [bobs.ticket], [eves]]),
          padata: pick([[], [], [wantsRbcd], [await forUser(t, 'bob')]])
        })), world);
      }
    }

    // ---- A ticket nobody asked the KDC for.
    const theirPac = await kpac.buildPac({ logonInfo: logonSpecs().alice,
      clientInfo: { clientId: AT, name: 'eve' }, attributes: 1,
      requestorSid: FOREST_SID + '-1105',
      serverKey: { etype: 18, key: keyFor(18, 'a') },
      kdcKey: { etype: 18, key: keyFor(18, 'b') } });
    for (const [name, spec, world] of [
      ['a service', { service: web, forwardable: true }, {}],
      ['claims', { service: web }, { cfg: claimsOn, personClaims: [
        { id: 'a', type: 'string', values: ['b'] }] }],
      ['a TGT', { service: ['krbtgt', R], forwarded: true,
                  forwardable: true }, {}],
      ['a referral', { service: ['krbtgt', CORP] }, {}],
      ['nobody\'s service', { service: ['HTTP', 'gone'] }, {}],
      ['a wanted enctype', { service: web, etypes: [3, 17] }, {}],
      ['no such enctype', { service: web, etypes: [3] }, {}],
      ['RC4 in product', { service: web, etypes: [23] }, { product: true }],
      ['a protected client', { client: ['sensitive'], service: web,
                               forwardable: true }, {}],
      ['a disabled client', { service: web }, { disabled: ['alice@' + R] }],
      ['no client', { client: ['unknown'], service: web }, {}],
      ['an unusable client', { service: web }, { lookup: { errorCode:
        'STS-KRB-0104', eText: 'no key yet' } }],
      ['another realm\'s', { client: ['eve'], realm: CORP, service: web },
       {}],
      ['another realm\'s, with a PAC', { client: ['eve'], realm: CORP,
        service: web, pac: theirPac }, {}],
      ['delegated', { service: back, lifetime: 60, authtime: NOW - 5000,
        delegation: { s4u2proxyTarget: 'HTTP/x', transitedServices: [
          'HTTP/y@' + R] } }, {}],
      ['for too long', { service: back, lifetime: 1e9 }, {}],
      ['no krbtgt', { service: web }, { gone: ['krbtgt/' + R + '@' +
                                               R] }]]) {
      enter(world);
      const got = await kdc.mintTicket({ client: { name: spec.client ||
          ['alice'], realm: spec.realm }, service: { name: spec.service },
        etypes: spec.etypes, forwardable: spec.forwardable,
        forwarded: spec.forwarded, lifetimeSeconds: spec.lifetime,
        authtime: spec.authtime ? new Date(spec.authtime) : undefined,
        carriedPac: spec.pac, delegationInfo: spec.delegation });
      leave({ name: 'mint: ' + name, spec: norm(spec), got: got.ok
        ? specOf({ ticket: msgs.encTicket(got.ticket), session:
          got.sessionKey, flags: got.flagBits, authtime: got.authtime,
          starttime: got.starttime, endtime: got.endtime,
          crealm: got.crealm, cname: got.cname })
        : { code: got.errorCode, reason: got.reason } }, out.minted);
    }
    settle();
  } finally {
    held.reverse().forEach(function (undo) { undo(); });
  }
  return out;
};

const build = async function (ROOT) {
  const K = path.join(ROOT, 'kerberos');
  return { pac: await buildPacVectors(K),
           principals: await buildPrincipalVectors(ROOT),
           trusts: await buildTrustVectors(ROOT),
           grace: await buildGraceVectors(ROOT),
           delegation: await buildDelegationVectors(ROOT),
           kdc: await buildKdcVectors(ROOT) };
};

module.exports = { build: build, buildKdcVectors: buildKdcVectors,
  // What kdc-preauth-vectors.js builds its own rows with.
  helpers: { hex: hex, keyFor: keyFor, spoil: spoil, NOW: NOW } };
