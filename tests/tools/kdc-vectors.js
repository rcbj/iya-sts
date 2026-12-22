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

const build = async function (ROOT) {
  const K = path.join(ROOT, 'kerberos');
  return { pac: await buildPacVectors(K) };
};

module.exports = { build: build };
