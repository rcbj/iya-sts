// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: application_did_pq.js
//
// ---------------------------------------------------------------------------
// A POST-QUANTUM KEY FOR AN APPLICATION'S GENERATED DID (#2714).
//
// `generate-did-key` takes ML-DSA-44, -65 and -87 (RFC 9964) and the seven
// JOSE composites of draft-ietf-jose-pq-composite-sigs beside ES256, ES384
// and EdDSA; ES256 stays the default. The key is published as an AKP JWK,
// kept sealed as one whose `priv` is the seed, handed back once as that JWK
// and as a seed-form PKCS#8 PEM, and signs the application's Domain Linkage
// Credential. Asserted, in a CHILD PROCESS serving the stack on a loopback
// port, with every signature checked by an implementation that is not the
// service's (noble's ML-DSA, node's OpenSSL):
//
//   A. EACH ALGORITHM: the act answers the algorithm asked for; the DID
//      document publishes an AKP JWK whose `pub` has the algorithm's length,
//      whose kid is the RFC 7638 thumbprint over `alg`, `kty` and `pub`
//      (RFC 9964 section 4) computed here, with no private member; the
//      private PEM is PKCS#8 under the algorithm's OID holding the JWK's
//      `priv` (as RFC 9881's seed arm for ML-DSA), and for ML-DSA node reads
//      it and signs what noble verifies with the published key.
//   B. THE DOMAIN LINKAGE CREDENTIAL, signed with each: its header names the
//      algorithm and the method, and it verifies with the published key —
//      ML-DSA by noble AND by node, a composite by noble's ML-DSA and node's
//      ECDSA or EdDSA over M' (draft-ietf-jose-pq-composite-sigs section 5).
//   C. ROTATION: generate with replace leaves the new key alone and the
//      linkage signs with it; generate without replace adds a second; a
//      replace back to ES256 signs ES256.
//   D. keys.postQuantumSigning OFF: a post-quantum choice is refused
//      (STS-ADMIN-0837) and changes nothing, the offered list is the
//      classical three, a linkage whose only kept key is post-quantum is
//      refused (STS-VC-0115) naming the switch, and one with a classical
//      kept key beside it signs with that.
//   E. THE CLASSICAL DEFAULT UNCHANGED: no algorithm is ES256 on P-256 with
//      a PEM node reads, and its linkage verifies under ES256.
//   F. TWO GENERATIONS AT ONCE: one overtaken by another process's commit
//      (the store's guard answering `held: false` with the winner's values
//      put back) reads again, merges and writes again, so every key is
//      kept; overtaken on every attempt it is refused (STS-ADMIN-0837) and
//      the winner's keys are untouched.
// ---------------------------------------------------------------------------

delete process.env.CONFIG_FILE;

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'application_did_pq',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

function childMain() {
  const ROOT = process.env.ADPQ_ROOT;
  const OUT = process.env.ADPQ_OUT;
  const noble = require(process.env.ADPQ_NOBLE);
  const http = require('http');
  const nodeCrypto = require('crypto');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }
  function get(port, urlPath) {
    return new Promise(function (resolve) {
      http.get({ host: '127.0.0.1', port: port, path: urlPath },
               function (res) {
        let text = '';
        res.on('data', function (c) { text += c; });
        res.on('end', function () {
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {
            // Not JSON: the fallback below is what is read.
            json = null;
          }
          resolve({ status: res.statusCode, json: json });
        });
      });
    });
  }

  // --- The independent side, written from the specifications -------------
  const ML = {
    'ML-DSA-44': { scheme: noble.ml_dsa44, pub: 1312, sig: 2420,
                   oid: '2.16.840.1.101.3.4.3.17' },
    'ML-DSA-65': { scheme: noble.ml_dsa65, pub: 1952, sig: 3309,
                   oid: '2.16.840.1.101.3.4.3.18' },
    'ML-DSA-87': { scheme: noble.ml_dsa87, pub: 2592, sig: 4627,
                   oid: '2.16.840.1.101.3.4.3.19' }
  };
  // draft-ietf-jose-pq-composite-sigs: the ML-DSA set, the traditional
  // half, the prehash and the label; -07's five and -03's two Edwards ones.
  const COMPOSITE = {
    'ML-DSA-44-ES256': ['ML-DSA-44', 'P-256', 'sha256',
                        'COMPSIG-MLDSA44-ECDSA-P256-SHA256'],
    'ML-DSA-65-ES256': ['ML-DSA-65', 'P-256', 'sha512',
                        'COMPSIG-MLDSA65-ECDSA-P256-SHA512'],
    'ML-DSA-65-ES384': ['ML-DSA-65', 'P-384', 'sha512',
                        'COMPSIG-MLDSA65-ECDSA-P384-SHA512'],
    'ML-DSA-87-ES384': ['ML-DSA-87', 'P-384', 'sha512',
                        'COMPSIG-MLDSA87-ECDSA-P384-SHA512'],
    'ML-DSA-44-Ed25519': ['ML-DSA-44', 'Ed25519', 'sha512',
                          'COMPSIG-MLDSA44-Ed25519-SHA512'],
    'ML-DSA-65-Ed25519': ['ML-DSA-65', 'Ed25519', 'sha512',
                          'COMPSIG-MLDSA65-Ed25519-SHA512'],
    'ML-DSA-87-Ed448': ['ML-DSA-87', 'Ed448', 'shake256',
                        'COMPSIG-MLDSA87-Ed448-SHAKE256']
  };
  const TRAD_PUB = { 'P-256': 65, 'P-384': 97, Ed25519: 32, Ed448: 57 };
  const ALL = Object.keys(ML).concat(Object.keys(COMPOSITE));

  function derLength(n) {
    if (n < 128) {
      return Buffer.from([n]);
    }
    const bytes = [];
    let left = n;
    while (left > 0) {
      bytes.unshift(left & 0xff);
      left = left >> 8;
    }
    return Buffer.from([0x80 | bytes.length].concat(bytes));
  }
  function tlv(tag, body) {
    return Buffer.concat([Buffer.from([tag]), derLength(body.length), body]);
  }
  function oidBytes(dotted) {
    const arcs = dotted.split('.').map(Number);
    const out = [40 * arcs[0] + arcs[1]];
    arcs.slice(2).forEach(function (arc) {
      const chunk = [arc & 0x7f];
      let left = Math.floor(arc / 128);
      while (left > 0) {
        chunk.unshift(0x80 | (left & 0x7f));
        left = Math.floor(left / 128);
      }
      Array.prototype.push.apply(out, chunk);
    });
    return tlv(0x06, Buffer.from(out));
  }
  // One TLV read off a buffer: tag, the value, and where the next begins.
  function readTlv(buf, at) {
    const tag = buf[at];
    let len = buf[at + 1];
    let start = at + 2;
    if (len & 0x80) {
      const n = len & 0x7f;
      len = 0;
      for (let i = 0; i < n; i++) {
        len = len * 256 + buf[at + 2 + i];
      }
      start = at + 2 + n;
    }
    return { tag: tag, value: buf.subarray(start, start + len),
             next: start + len };
  }
  // A PKCS#8 OneAsymmetricKey's algorithm OID (DER) and private octets.
  function pkcs8Parts(pem) {
    const der = Buffer.from(String(pem).replace(/-----[^-]+-----/g, '')
      .replace(/\s+/g, ''), 'base64');
    const outer = readTlv(der, 0);
    const version = readTlv(outer.value, 0);
    const algId = readTlv(outer.value, version.next);
    const oid = readTlv(algId.value, 0);
    const key = readTlv(outer.value, algId.next);
    return { oid: Buffer.concat([Buffer.from([0x06, oid.value.length]),
                                 oid.value]),
             octets: key.value };
  }
  function nodeMlPublic(alg, pub) {
    const spki = tlv(0x30, Buffer.concat([
      tlv(0x30, oidBytes(ML[alg].oid)),
      tlv(0x03, Buffer.concat([Buffer.from([0]), pub]))]));
    return nodeCrypto.createPublicKey({ key: spki, format: 'der',
                                        type: 'spki' });
  }
  // noble's ML-DSA verify, in either argument order its versions have taken
  // (`(sig, msg, pub, opts)` and `(pub, msg, sig, ctx)`).
  function mlVerifies(scheme, pub, msg, sig, context) {
    try {
      if (scheme.verify(sig, msg, pub, context ? { context: context }
                                               : undefined)) {
        return true;
      }
    } catch {
      // The other order, below.
    }
    try {
      return !!scheme.verify(pub, msg, sig, context);
    } catch {
      // A signature that does not verify is the answer, not an error.
      return false;
    }
  }
  // RFC 7638 over RFC 9964 section 4's required members, in order.
  function akpThumbprint(jwk) {
    return nodeCrypto.createHash('sha256').update(JSON.stringify(
      { alg: jwk.alg, kty: 'AKP', pub: jwk.pub }), 'utf8').digest('base64url');
  }
  // Whether a compact JWS verifies under an AKP key: [noble, node] for
  // ML-DSA; [both halves] for a composite.
  function independent(jws, jwk) {
    const parts = String(jws).split('.');
    const input = Buffer.from(parts[0] + '.' + parts[1], 'ascii');
    const sig = Buffer.from(parts[2], 'base64url');
    const pub = Buffer.from(jwk.pub, 'base64url');
    if (ML[jwk.alg]) {
      let byNode = false;
      try {
        byNode = nodeCrypto.verify(null, input, nodeMlPublic(jwk.alg, pub),
                                   sig);
      } catch {
        // A signature that does not verify is the answer, not an error.
        byNode = false;
      }
      return [mlVerifies(ML[jwk.alg].scheme, pub, input, sig), byNode];
    }
    const row = COMPOSITE[jwk.alg];
    const ml = ML[row[0]];
    const label = Buffer.from(row[3], 'ascii');
    const ph = row[2] === 'shake256'
      ? nodeCrypto.createHash('shake256', { outputLength: 64 }).update(input)
        .digest()
      : nodeCrypto.createHash(row[2]).update(input).digest();
    const mPrime = Buffer.concat([
      Buffer.from('CompositeAlgorithmSignatures2025', 'ascii'), label,
      Buffer.from([0]), ph]);
    const mlPub = pub.subarray(0, ml.pub);
    const tradPub = pub.subarray(ml.pub);
    const mlSig = sig.subarray(0, ml.sig);
    const tradSig = sig.subarray(ml.sig);
    const mlOk = mlVerifies(ml.scheme, mlPub, mPrime, mlSig, label);
    let tradOk = false;
    try {
      if (row[1] === 'P-256' || row[1] === 'P-384') {
        const size = row[1] === 'P-256' ? 32 : 48;
        const ec = nodeCrypto.createPublicKey({ format: 'jwk', key: {
          kty: 'EC', crv: row[1],
          x: tradPub.subarray(1, 1 + size).toString('base64url'),
          y: tradPub.subarray(1 + size).toString('base64url') } });
        tradOk = nodeCrypto.verify(row[1] === 'P-256' ? 'sha256' : 'sha384',
          mPrime, { key: ec, dsaEncoding: 'der' }, tradSig);
      } else {
        const ed = nodeCrypto.createPublicKey({ format: 'jwk', key: {
          kty: 'OKP', crv: row[1], x: tradPub.toString('base64url') } });
        tradOk = nodeCrypto.verify(null, mPrime, ed, tradSig);
      }
    } catch {
      // A signature that does not verify is the answer, not an error.
      tradOk = false;
    }
    return [mlOk, tradOk];
  }
  function headerOf(jws) {
    return JSON.parse(Buffer.from(String(jws).split('.')[0], 'base64url')
      .toString('utf8'));
  }

  (async function () {
    require(ROOT + '/common/protocol_stack');
    const app = require(ROOT + '/common/app');
    const config = require(ROOT + '/common/config');
    const applications = require(ROOT + '/common/applications');
    const actions = require(ROOT + '/admin-core/admin_actions');
    const errorCodes = require(ROOT + '/common/error_codes');
    const stsCrypto = require(ROOT + '/common/crypto');
    const registry = require(ROOT + '/common/crypto_impl/algorithm_registry');
    const server = http.createServer(app);
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const port = server.address().port;
    const docPath = function (id) {
      return '/applications/' + encodeURIComponent(id) + '/did.json';
    };
    const act = function (body) {
      return actions.applicationsAction(body, [],
        { base: 'http://127.0.0.1:' + port });
    };
    const ORIGIN = 'https://app.example.com';
    const declare = function (id) {
      applications.createApplication({ identifier: id, protocols: ['did'],
        fields: { didService: ['LinkedDomains|' + ORIGIN] } });
    };
    const link = function (id) {
      const done = act({ action: 'sign-domain-linkage', application: id,
                         origin: ORIGIN });
      return { done: done,
               jwt: ((done.didConfiguration || {}).linked_dids || [])[0] ||
                    '' };
    };

    // --- A and B. Each algorithm ------------------------------------------
    for (const alg of ALL) {
      const id = 'adpq-' + alg.toLowerCase();
      declare(id);
      const g = await act({ action: 'generate-did-key', application: id,
                      algorithm: alg });
      const r = await get(port, docPath(id));
      const doc = r.json || {};
      const vm = (doc.verificationMethod || [])[0] || {};
      const jwk = vm.publicKeyJwk || {};
      const pubLen = Buffer.from(String(jwk.pub || ''), 'base64url').length;
      const wantLen = ML[alg] ? [ML[alg].pub]
        : [ML[COMPOSITE[alg][0]].pub + TRAD_PUB[COMPOSITE[alg][1]]];
      note(g.ok === true && g.algorithm === alg && r.status === HttpStatus.OK &&
           (doc.verificationMethod || []).length === 1,
           'A1. ' + alg + ': generate-did-key makes the key asked for and ' +
           'the document is advertised', JSON.stringify(g.errors || ''));
      note(jwk.kty === 'AKP' && jwk.alg === alg &&
           wantLen.indexOf(pubLen) >= 0 && jwk.priv === undefined &&
           jwk.d === undefined,
           'A2. ' + alg + ': the document publishes an AKP JWK with its alg ' +
           'and a pub of ' + wantLen[0] + ' octets, and no private member',
           jwk.kty + ' ' + jwk.alg + ' ' + pubLen);
      note(g.kid === akpThumbprint(jwk) && jwk.kid === g.kid &&
           vm.id === doc.id + '#' + g.kid &&
           (doc.assertionMethod || [])[0] === vm.id,
           'A3. ' + alg + ': the kid is the thumbprint over alg, kty and pub ' +
           '(RFC 9964 section 4) and names the method', g.kid);
      const priv = Buffer.from(String((g.privateJwk || {}).priv || ''),
                               'base64url');
      const parts = /PRIVATE KEY/.test(String(g.privateKeyPem || ''))
        ? pkcs8Parts(g.privateKeyPem) : null;
      const wantOid = oidBytes(ML[alg] ? ML[alg].oid
                                       : registry.spelling(alg, 'oid'));
      const wantOctets = ML[alg]
        ? Buffer.concat([Buffer.from([0x80, 0x20]), priv]) : priv;
      note(g.privateJwk && g.privateJwk.kty === 'AKP' &&
           g.privateJwk.pub === jwk.pub && priv.length >= 32 && !!parts &&
           parts.oid.equals(wantOid) && parts.octets.equals(wantOctets),
           'A4. ' + alg + ': the private PEM is PKCS#8 under its OID ' +
           'holding the JWK\'s priv' + (ML[alg] ? ' as the seed arm' : ''),
           parts ? parts.oid.toString('hex') : 'no PEM');
      if (ML[alg]) {
        let ok = false;
        try {
          const key = nodeCrypto.createPrivateKey(g.privateKeyPem);
          const msg = Buffer.from('adpq ' + alg);
          const sig = nodeCrypto.sign(null, msg, key);
          const pub = Buffer.from(jwk.pub, 'base64url');
          ok = mlVerifies(ML[alg].scheme, pub, msg, sig);
        } catch (e) {
          ok = false;
          note(false, 'A5. ' + alg + ': node read the PEM', e.message);
        }
        note(ok, 'A5. ' + alg + ': node reads the PEM and signs what noble ' +
             'verifies with the published key');
      }
      const l = link(id);
      const header = l.jwt ? headerOf(l.jwt) : {};
      const verdict = l.jwt ? independent(l.jwt, jwk) : [false, false];
      note(l.done.ok === true && header.alg === alg &&
           header.kid === vm.id && header.typ === undefined,
           'B1. ' + alg + ': the Domain Linkage Credential is signed with ' +
           'it, its header naming the algorithm and the method',
           JSON.stringify(l.done.errors || header));
      note(verdict[0] && verdict[1],
           'B2. ' + alg + ': it verifies with the published key, ' +
           (ML[alg] ? 'by noble and by node'
                    : 'both halves, by noble\'s ML-DSA and node'),
           JSON.stringify(verdict));
    }

    // --- C. Rotation and regeneration -----------------------------------
    const rot = 'adpq-rotate';
    declare(rot);
    const first = await act({ action: 'generate-did-key', application: rot,
                        algorithm: 'ML-DSA-65' });
    const second = await act({ action: 'generate-did-key', application: rot,
                         algorithm: 'ML-DSA-87', replace: 'yes' });
    let r = await get(port, docPath(rot));
    let l = link(rot);
    note(first.ok && second.ok && second.kid !== first.kid &&
         (r.json.verificationMethod || []).length === 1 &&
         r.json.verificationMethod[0].id === second.verificationMethod &&
         headerOf(l.jwt).kid === second.verificationMethod &&
         headerOf(l.jwt).alg === 'ML-DSA-87' &&
         independent(l.jwt, r.json.verificationMethod[0].publicKeyJwk)
           .every(Boolean),
         'C1. a replace leaves only the new key, and the linkage signs ' +
         'with it', (r.json.verificationMethod || []).length);
    const kept = JSON.parse(String(applications.get(rot).fields
      .didPrivateKeys || '[]'));
    note(Array.isArray(kept) && kept.length === 1 &&
         kept[0].kid === second.kid && kept[0].kty === 'AKP' &&
         !!kept[0].priv,
         'C2. only the new key\'s private half is kept, as an AKP JWK');
    const third = await act({ action: 'generate-did-key', application: rot,
                        algorithm: 'ML-DSA-44-ES256' });
    r = await get(port, docPath(rot));
    note(third.ok && (r.json.verificationMethod || []).length === 2,
         'C3. a second key without replace leaves two',
         (r.json.verificationMethod || []).length);
    const back = await act({ action: 'generate-did-key', application: rot,
                       algorithm: 'ES256', replace: true });
    r = await get(port, docPath(rot));
    l = link(rot);
    note(back.ok && (r.json.verificationMethod || []).length === 1 &&
         headerOf(l.jwt).alg === 'ES256' &&
         headerOf(l.jwt).kid === back.verificationMethod,
         'C4. a replace back to ES256 signs the linkage with ES256');

    // --- D. keys.postQuantumSigning off ---------------------------------
    const off = 'adpq-off';
    declare(off);
    const pqKept = await act({ action: 'generate-did-key', application: off,
                         algorithm: 'ML-DSA-65' });
    config.setOverride('keys.postQuantumSigning', false);
    try {
      const before = (await get(port, docPath(off))).json;
      const refused = await act({ action: 'generate-did-key', application: off,
                            algorithm: 'ML-DSA-87', replace: 'yes' });
      const after = (await get(port, docPath(off))).json;
      note(refused.ok === false &&
           errorCodes.codeOf(refused) === 'STS-ADMIN-0837' &&
           /keys\.postQuantumSigning/.test(String((refused.errors || [])[0])) &&
           JSON.stringify(before) === JSON.stringify(after),
           'D1. a post-quantum choice is refused while ' +
           'keys.postQuantumSigning is off, and nothing changes',
           JSON.stringify(refused.errors));
      note(JSON.stringify(actions.AdminActions.didKeyAlgorithms(false)) ===
           JSON.stringify(['ES256', 'ES384', 'EdDSA']) &&
           actions.AdminActions.didKeyAlgorithms(true).length === 13,
           'D2. the page offers the classical three; the act still knows ' +
           'all thirteen');
      const onlyPq = link(off);
      note(pqKept.ok && onlyPq.done.ok === false &&
           errorCodes.codeOf(onlyPq.done) === 'STS-VC-0115' &&
           /keys\.postQuantumSigning/.test(
             String((onlyPq.done.errors || [])[0])),
           'D3. a linkage whose only kept key is post-quantum is refused, ' +
           'naming the switch', JSON.stringify(onlyPq.done.errors));
      const ec = await act({ action: 'generate-did-key', application: off,
                       algorithm: 'ES384' });
      const both = link(off);
      note(ec.ok && both.done.ok && headerOf(both.jwt).alg === 'ES384' &&
           headerOf(both.jwt).kid === ec.verificationMethod,
           'D4. with a classical kept key beside it, that key signs');
    } finally {
      config.clearOverride('keys.postQuantumSigning');
    }

    // --- F. Two generations at once (#2714) ---------------------------
    // The store's guard is what decides a race between two processes, and
    // one process cannot race itself, so the slot's `guardWrite` is
    // replaced by one that answers as the store does when ANOTHER process's
    // generation committed first: the winner's values put back in this
    // process's memory, then `held: false`. Both generations read the old
    // state; the winner's key is written into the "store" only after the
    // loser has written its own.
    const real = applications.directoryInstalled();
    const putBack = function (id, publics, privates) {
      [].concat(applications.get(id).fields.didPublicKeyJwk || [])
        .forEach(function (old) {
          applications.updateApplication(id, { mode: 'remove',
            attribute: 'didPublicKeyJwk', value: old });
        });
      publics.forEach(function (one) {
        applications.updateApplication(id, { mode: 'add',
          attribute: 'didPublicKeyJwk', value: JSON.stringify(one) });
      });
      applications.updateApplication(id, { mode: 'set',
        attribute: 'didPrivateKeys', value: JSON.stringify(privates) });
    };
    const race = 'adpq-race';
    declare(race);
    const base = await act({ action: 'generate-did-key', application: race,
                             algorithm: 'ES256' });
    const oldPrivate = JSON.parse(String(applications.get(race).fields
      .didPrivateKeys || '[]'));
    const winner = stsCrypto.generateSigningJwkPair('ML-DSA-44');
    let asked = 0;
    applications.setDirectory(Object.assign({}, real, {
      guardWrite: function () {
        asked += 1;
        if (asked === 1) {
          putBack(race, [base.publicJwk, winner.publicJwk],
                  oldPrivate.concat([winner.privateJwk]));
          return Promise.resolve({ held: false,
            conflicts: ['didprivatekeys', 'didpublickeyjwk'] });
        }
        return Promise.resolve({ held: true, conflicts: [] });
      }
    }));
    let loser = null;
    try {
      loser = await act({ action: 'generate-did-key', application: race,
                          algorithm: 'ML-DSA-65' });
    } finally {
      applications.setDirectory(real);
    }
    const raced = (await get(port, docPath(race))).json || {};
    const raceKept = JSON.parse(String(applications.get(race).fields
      .didPrivateKeys || '[]')).map(function (one) {
      return one.kid;
    });
    const raceKids = (raced.verificationMethod || []).map(function (m) {
      return m.id.slice(raced.id.length + 1);
    });
    note(loser.ok === true && asked === 2 &&
         [base.kid, winner.kid, loser.kid].every(function (kid) {
           return raceKept.indexOf(kid) >= 0 && raceKids.indexOf(kid) >= 0;
         }) && raceKept.length === 3,
         'F1. a generation overtaken by another reads again and writes ' +
         'again: the first key, the winner\'s and its own are all kept ' +
         'and published', JSON.stringify({ asked: asked, kept: raceKept }));
    const lostLink = link(race);
    note(lostLink.done.ok === true,
         'F2. and the application still signs its linkage');
    // Overtaken every time: refused, and nothing of it kept.
    const before = JSON.parse(String(applications.get(race).fields
      .didPrivateKeys || '[]'));
    const beforePublic = [].concat(applications.get(race).fields
      .didPublicKeyJwk || []).map(function (text) {
      return JSON.parse(text);
    });
    asked = 0;
    applications.setDirectory(Object.assign({}, real, {
      guardWrite: function () {
        asked += 1;
        putBack(race, beforePublic, before);
        return Promise.resolve({ held: false, conflicts: [] });
      }
    }));
    let refusedRace = null;
    try {
      refusedRace = await act({ action: 'generate-did-key',
                                application: race, algorithm: 'ML-DSA-87',
                                replace: 'yes' });
    } finally {
      applications.setDirectory(real);
    }
    const after = JSON.parse(String(applications.get(race).fields
      .didPrivateKeys || '[]'));
    note(refusedRace.ok === false &&
         errorCodes.codeOf(refusedRace) === 'STS-ADMIN-0837' &&
         asked === actions.AdminActions.DID_KEY_ATTEMPTS &&
         JSON.stringify(after) === JSON.stringify(before),
         'F3. overtaken on every attempt, it is refused (STS-ADMIN-0837) ' +
         'and the keys kept are the other generations\', untouched',
         JSON.stringify({ asked: asked, errors: refusedRace.errors }));

    // A private half the store refuses (#2737): the act refuses, and the
    // public keys are as they were — replace's removals put back, the new
    // public half taken off — so nothing is published that cannot sign.
    const publicsOf = function (id) {
      return [].concat(applications.get(id).fields.didPublicKeyJwk || [])
        .map(String).sort();
    };
    const publicBefore = publicsOf(race);
    const privateBefore = String(applications.get(race).fields
      .didPrivateKeys || '');
    const realUpdate = applications.updateApplication;
    applications.updateApplication = function (id, change) {
      if (change && change.attribute === 'didPrivateKeys') {
        return { ok: false, errors: ['refused, for the test'] };
      }
      return realUpdate.apply(this, arguments);
    };
    let refusedKeep = null;
    try {
      refusedKeep = await act({ action: 'generate-did-key',
                                application: race, algorithm: 'ES256',
                                replace: 'yes' });
    } finally {
      applications.updateApplication = realUpdate;
    }
    note(refusedKeep.ok === false &&
         errorCodes.codeOf(refusedKeep) === 'STS-ADMIN-0837' &&
         JSON.stringify(publicsOf(race)) === JSON.stringify(publicBefore) &&
         String(applications.get(race).fields.didPrivateKeys || '') ===
           privateBefore,
         'F4. a private half the store refuses is refused (STS-ADMIN-0837) ' +
         'and the public keys are as they were, replace\'s included',
         JSON.stringify({ errors: refusedKeep.errors,
                          publics: publicsOf(race).length,
                          before: publicBefore.length }));

    // --- E. The classical default ------------------------------------
    const plain = 'adpq-default';
    declare(plain);
    const g = await act({ action: 'generate-did-key', application: plain });
    r = await get(port, docPath(plain));
    const vm = (r.json.verificationMethod || [])[0] || {};
    l = link(plain);
    const parts = l.jwt.split('.');
    let verified = false;
    try {
      verified = nodeCrypto.verify('sha256',
        Buffer.from(parts[0] + '.' + parts[1]),
        { key: nodeCrypto.createPublicKey({ key: vm.publicKeyJwk,
                                            format: 'jwk' }),
          dsaEncoding: 'ieee-p1363' }, Buffer.from(parts[2], 'base64url'));
    } catch {
      // A signature that does not verify is the answer, not an error.
      verified = false;
    }
    note(g.ok && g.algorithm === 'ES256' && vm.publicKeyJwk &&
         vm.publicKeyJwk.kty === 'EC' && vm.publicKeyJwk.crv === 'P-256' &&
         nodeCrypto.createPrivateKey(g.privateKeyPem).asymmetricKeyType ===
           'ec',
         'E1. no algorithm is still ES256 on P-256, with a PEM node reads');
    note(headerOf(l.jwt).alg === 'ES256' && verified,
         'E2. and its linkage verifies under ES256');
    note(JSON.stringify(stsCrypto.SIGNING_JWK_PAIR_ALGS) ===
         JSON.stringify(['ES256', 'ES384', 'EdDSA']),
         'E3. the default list is still the classical three');
    server.close();
  })().catch(function (e) {
    note(false, 'the child ran to the end', e && e.stack);
  }).then(function () {
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

function inAChild(t) {
  log.debug("Entering inAChild().");
  const out = path.join(os.tmpdir(), 'application-did-pq-' + process.pid +
                        '-' + require('crypto').randomBytes(8)
                          .toString('hex') + '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', 'const HttpStatus = require(' +
      JSON.stringify(require('path').join(__dirname, '..',
        'common', 'http_status')) +
      ');\n(' + childMain.toString() + ')()'], {
      env: Object.assign(clean, { LOG_LEVEL: 'fatal', ADPQ_ROOT: ROOT,
        ADPQ_OUT: out,
        ADPQ_NOBLE: require.resolve('@noble/post-quantum/ml-dsa.js') }),
      encoding: 'utf8', timeout: 300000, cwd: ROOT
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in inAChild(): " + ((e && e.message) || e));
    findings = null;
  }
  try {
    fs.unlinkSync(out);
  } catch (e) {
    log.debug("Caught in inAChild(): " + ((e && e.message) || e));
  }
  if (!t.check(Array.isArray(findings), 'the child process reported its ' +
                                        'findings',
               'exit ' + result.status + ' ' +
               String(result.stderr || '').slice(-1200))) {
    log.debug("Leaving inAChild().");
    return;
  }
  findings.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  log.debug("Leaving inAChild().");
}

function run(t) {
  log.debug("Entering run().");
  inAChild(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'application_did_pq',
  describe: 'a post-quantum key for an application\'s generated DID ' +
            '(#2714): each ML-DSA set and JOSE composite published as an ' +
            'AKP JWK, a seed-form PEM, the Domain Linkage Credential ' +
            'verified independently, rotation, the switch off, and the ' +
            'classical default unchanged',
  run: run
};
