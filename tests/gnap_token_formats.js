// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: gnap_token_formats.js
//
// ===========================================================================
// THE THREE STRUCTURED GNAP TOKEN FORMATS — MACAROON, BISCUIT, ZCAP — AND THE
// ACCESS-RIGHTS MATCHER THEY SHARE (RFC 9767 SECTION 2, RFC 9635 SECTION 8).
//
// ---------------------------------------------------------------------------
// WHY IN PROCESS, WHICH IS THE QUESTION tests/CLAUDE.md ASKS FIRST.
//
//   * **A ROUND TRIP IS A PROPERTY OF TWO FUNCTIONS, NOT OF AN ENDPOINT.** Over
//     HTTP a token that loses its `label` or its `nbf` on the way through a
//     format is a token whose introspection response lacks a member — which
//     looks exactly like a model that never had one. Here every field of a
//     fully populated model is compared, per format.
//   * **THE REFUSALS ARE THE POINT, AND THEY ARE A MATRIX.** Expiry,
//     not-before, audience, binding, access, tamper, wrong key and attenuation,
//     for each of three formats — and all but attenuation for the two JWT
//     formats, below — is a matrix; over HTTP each cell is a grant, a token
//     and a request.
//   * **ATTENUATION HAS NO ENDPOINT AT ALL.** RFC 9767 section 2.2's sub-token
//     is made by a resource server offline; the only way to hold a narrowed
//     macaroon or biscuit is to call the library.
//   * **THE MATCHER IS A TABLE OF CASES.** `accessCovers()` is section 8's
//     cross-product sentence, and its edges (a union covering what no single
//     grant does, an empty dimension that must not be vacuous) are argued in
//     `gnap/gnap_access.ts` and pinned here.
//
// Every refusal is asserted by CODE, and the code is asserted to be MARKED on
// the refusal object as well as named on it, because the route module reads
// the mark.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const macaroonLib = require('macaroon');
const errorCodes = require('../common/error_codes');
const gnapAccess = require('../gnap/gnap_access');
const macaroon = require('../gnap/token_macaroon');
const biscuit = require('../gnap/token_biscuit');
const zcap = require('../gnap/token_zcap');

// This file's own logger, for the Entering/Leaving lines and the handled
// exceptions the code style asks for. Its level is LOG_LEVEL, which is also
// what the harness's assertion logger reads.
const log = require('bunyan').createLogger({ name: 'gnap_token_formats',
  level: process.env.LOG_LEVEL || 'info' });

const NOW = 2000000000;
const JKT = nodeCrypto.createHash('sha256')
                      .update('client key')
                      .digest('base64url');
const X5T = nodeCrypto.createHash('sha256')
                      .update('client certificate')
                      .digest('base64url');

function fullModel(extra) {
  log.debug("Entering fullModel().");
  log.debug("Leaving fullModel().");
  return Object.assign({
    jti: 'tok-"full" 1',
    iss: 'https://as.example/realm/acme/gnap',
    sub: 'alice@example.com',
    aud: ['https://rs1.example/api', 'https://rs2.example/api'],
    instanceId: 'client-instance-7',
    access: [
      { type: 'photo-api', actions: ['read', 'write'],
        locations: ['https://rs1.example/api'],
        datatypes: ['metadata', 'images'], privileges: [
          'admin'], identifier: 'album-9',
        geolocation: [{ lat: -32.364, lng: 153.207 }] },
      'dolphin-metadata',
      { type: 'financial-transaction', actions: ['withdraw'],
        identifier: 'account-14-32-32-3',
        currency: 'USD' },
      // #432 phase 5: a right's LIMITS, every member with a meaning, which
      // each format must carry where only the authorization server writes.
      { type: 'payments', actions: ['spend'], identifier: 'acct-1',
        limits: { amount: '250.00', currency: 'EUR', count: 3,
                  receiver: ['bob', 'carol "c"'],
                  interval: 'R30/2026-10-01T00:00:00Z/P1D',
                  window: { notBefore: '2026-10-01T00:00:00Z',
                            notAfter: '2026-12-31T00:00:00Z' } } }
    ],
    flags: ['durable'],
    cnf: { jkt: JKT },
    iat: NOW - 60,
    nbf: NOW - 30,
    exp: NOW + 3600,
    label: 'photos token',
    // #432: a token derived twice (RFC 9767 section 4) — the most recent
    // deriving resource server outermost, RFC 8693 section 4.1's nesting;
    // since #526 each entry may carry the issuer that wrote it, and one
    // here does not, so both shapes round-trip through every format.
    act: { sub: 'rs-downstream "b"', iss: 'https://as.example/gnap',
           act: { sub: 'https://rs1.example/api' } },
    // #432 phase 5: the grant the limits are counted against.
    grant: 'grant-"9"'
  }, extra || {});
}

function bearerModel() {
  log.debug("Entering bearerModel().");
  log.debug("Leaving bearerModel().");
  return {
    jti: 'tok-min', iss: 'https://as.example/gnap', sub: null, aud: [],
    instanceId: 'ci-1',
    access: ['read'], flags: ['bearer'], cnf: null, iat: NOW -
        10, nbf: null, exp: NOW + 60,
    label: null, act: null, grant: null
  };
}

const FIELDS = ['jti', 'iss', 'sub', 'aud', 'instanceId', 'access', 'flags',
                'cnf',
                'iat', 'nbf', 'exp', 'label', 'act', 'grant'];

function refused(t, result, code, what) {
  log.debug("Entering refused().");
  const ok = !!result && result.ok === false && result.errorCode === code;
  t.check(ok, what, 'expected ' + code + ', got ' + JSON.stringify(result));
  if (ok) {
    t.equal(errorCodes.codeOf(result), code, what + ' — and the code is ' +
                                                    'MARKED on the refusal');
  }
  log.debug("Leaving refused().");
}

function accepted(t, result, what) {
  log.debug("Entering accepted().");
  log.debug("Leaving accepted().");
  return t.check(!!result && result.ok === true, what, JSON.stringify(result));
}

function sameModel(t, got, want, what) {
  log.debug("Entering sameModel().");
  FIELDS.forEach(function (f) {
    t.equal(gnapAccess.canonicalJson(got && got[f]),
            gnapAccess.canonicalJson(want[f]),
            what + ': ' + f + ' survives the round trip');
  });
  log.debug("Leaving sameModel().");
}

// Flip one base64url character of a value somewhere in its middle.
function flipOne(value) {
  log.debug("Entering flipOne().");
  const bytes = Buffer.from(value, 'base64url');
  bytes[Math.floor(bytes.length / 2)] ^= 0x01;
  log.debug("Leaving flipOne().");
  return bytes.toString('base64url');
}

function accessCases(t) {
  log.debug("Entering accessCases().");
  t.log.info('=== accessCovers(): RFC 9635 section 8 as points ===');
  const cover = gnapAccess.accessCovers;
  t.check(cover(['read', 'write'], ['read']), 'a reference string is covered ' +
                                              'by the identical string');
  t.check(!cover(['read'], ['Read']), 'a reference string is compared by ' +
                                      'exact bytes');
  t.check(!cover([{ type: 'read' }], ['read']), 'an object never covers a ' +
                                                'reference string');
  t.check(!cover(['photo-api'], [{ type: 'photo-api' }]), 'a reference ' +
      'string never covers an object');
  t.check(!cover([{ type: 'photo-api', actions: ['read'] }],
                 [{ type: 'Photo-api', actions: ['read'] }]),
          'a type mismatch is not covered (exact bytes, no normalisation)');
  t.check(cover([{ type: 'p', actions: ['read', 'write'] }],
                [{ type: 'p', actions: ['read'] }]),
          'a subset of actions is covered');
  t.check(!cover([{ type: 'p', actions: ['read'] }],
                 [{ type: 'p', actions: ['read', 'delete'] }]),
          'a superset of actions is not covered');
  t.check(cover([{ type: 'p', actions: ['read'], locations: ['A'] },
                 { type: 'p', actions: ['write'], locations: ['A'] }],
                [{ type: 'p', actions: ['read', 'write'], locations: ['A'] }]),
          'the UNION of two grants covers a cross-product neither covers ' +
          'alone');
  t.check(!cover([{ type: 'p', actions: ['read'], locations: ['A'] },
                  { type: 'p', actions: ['write'], locations: ['B'] }],
                 [{ type: 'p', actions: ['read', 'write'],
                    locations: ['A', 'B'] }]),
          'a cross-product with an uncovered point (write at A) is not ' +
          'covered');
  t.check(cover([{ type: 'p', actions: ['read'],
                   datatypes: ['images', 'metadata'] }],
                [{ type: 'p', actions: ['read'], datatypes: ['images'],
                   locations: ['https://x'] }]),
          'a dimension the grant does not list is unrestricted');
  t.check(cover([{ type: 'p', actions: ['read'], locations: ['A'] }],
                [{ type: 'p', actions: ['read'] }]),
          'a dimension the requirement does not list is not asked about');
  t.check(!cover([{ type: 'p', identifier: 'acct-1' }],
                 [{ type: 'p', identifier: 'acct-2' }]),
          'identifier is compared exactly');
  t.check(cover([{ type: 'f', currency: 'USD' }],
                [{ type: 'f', currency: 'USD', actions: ['withdraw'] }]) &&
          !cover([{ type: 'f', currency: 'USD' }],
                 [{ type: 'f', currency: 'EUR' }]),
          'an API-specific member must be deep-equal when the grant carries ' +
          'it');
  t.check(!cover([{ type: 'other' }], [{ type: 'p', actions: [] }]),
          'an EMPTY dimension in a requirement is not vacuously covered — ' +
          'the type still has to match');
  t.check(cover([{ type: 'p' }], []) && cover([{ type: 'p' }], null),
          'an absent or empty requirement is covered');
  t.check(!cover('read', ['read']) && !cover(['read'], [42]), 'malformed ' +
      'input is not covered');
  const many = [];
  for (let i = 0; i < 40; i++) {
    many.push('v' + i);
  }
  const big = { type: 'p', actions: many, locations: many };
  t.check(cover([{ type: 'p', actions: many, locations: many }], [big]),
          'a requirement past MAX_POINTS falls back to one grant covering it ' +
          'whole — and that grant does');
  t.check(!cover([{ type: 'p', actions: many.slice(0, 20), locations: many },
                  { type: 'p', actions: many.slice(20), locations: many }],
                 [big]),
          'past MAX_POINTS a union of two grants is (conservatively) not ' +
          'enough');

  t.log.info('=== normalise(), dedupe(), intersect(), union() ===');
  refused(t, gnapAccess.normalise('read'), 'STS-GNAP-0300', 'normalise ' +
      'refuses a non-array');
  refused(t, gnapAccess.normalise([]), 'STS-GNAP-0300', 'normalise refuses ' +
                                                        'an empty array');
  refused(t, gnapAccess.normalise([{ actions: ['read'] }]), 'STS-GNAP-0301',
          'normalise refuses an object with no type');
  refused(t, gnapAccess.normalise([{ type: 'p', actions: 'read' }]),
          'STS-GNAP-0302',
          'normalise refuses a dimension that is not an array of strings');
  const n = gnapAccess.normalise([{ type: 'p', actions: ['r'] },
                                  { actions: ['r'], type: 'p' }, 'x', 'x']);
  t.equal(n.ok && n.access.length, 2, 'normalise deduplicates rights that ' +
                                      'differ only in member order');
  t.equal(JSON.stringify(gnapAccess.intersect([{ type: 'p',
                                                 actions: ['read'] }],
                                              [{ type: 'p', actions: ['read'] },
                                               { type: 'p',
                                                 actions: ['write'] }, 'z'])),
          JSON.stringify([{ type: 'p', actions: ['read'] }]),
          'intersect keeps the requested rights the grant covers, whole');
  t.equal(gnapAccess.union(['a', 'b'], ['b', 'c']).join(','), 'a,b,c',
          'union ' +
      'deduplicates');
  refused(t,
          gnapAccess.validateModel(Object.assign(bearerModel(), { flags: [] })),
          'STS-GNAP-0303',
          'a model whose bearer flag and cnf disagree is not a model');
  refused(t,
          gnapAccess.validateModel(Object.assign(fullModel(),
                                                 { flags: ['bearer',
                                                           'durable'] })),
          'STS-GNAP-0303', 'a bound model carrying the bearer flag is not a ' +
                           'model');

  t.log.info('=== the actor chain (act, #432) ===');
  t.equal(JSON.stringify(gnapAccess.actorChain(fullModel().act)),
          JSON.stringify([{ sub: 'rs-downstream "b"',
                            iss: 'https://as.example/gnap' },
                          { sub: 'https://rs1.example/api' }]),
          'actorChain() flattens act into its entries, the most recent ' +
          'actor first, an iss kept where there is one (#526)');
  t.equal(JSON.stringify(gnapAccess.nestActors([{ sub: 'b', iss: 'i' },
                                                { sub: 'a' }])),
          JSON.stringify({ sub: 'b', iss: 'i', act: { sub: 'a' } }),
          'nestActors() nests them back, RFC 8693 section 4.1\'s way');
  t.equal(gnapAccess.nestActors([]), null, 'no actors is no act');
  refused(t, gnapAccess.validateModel(Object.assign(fullModel(),
                                                    { act: { sub: '' } })),
          'STS-GNAP-0303', 'an act with an empty sub is not a model');
  refused(t, gnapAccess.validateModel(Object.assign(fullModel(),
    { act: { sub: 'a', client_id: 'x' } })), 'STS-GNAP-0303',
          'an act with a member other than sub, iss and act is not a model ' +
          '— no format could write it back');
  refused(t, gnapAccess.validateModel(Object.assign(fullModel(),
    { act: { sub: 'a', iss: '' } })), 'STS-GNAP-0303',
          'an act entry with an empty iss is not a model (#526)');
  let deep = null;
  for (let i = 0; i <= gnapAccess.MAX_ACTOR_CHAIN; i++) {
    deep = deep ? { sub: 'rs' + i, act: deep } : { sub: 'rs' + i };
  }
  refused(t, gnapAccess.validateModel(Object.assign(fullModel(),
                                                    { act: deep })),
          'STS-GNAP-0303', 'a chain deeper than MAX_ACTOR_CHAIN is not a ' +
                           'model');
  log.debug("Leaving accessCases().");
}

// The matrix every format answers identically.
async function commonCases(t, fmt, keys, wrongKeys, tamper) {
  log.debug("Entering commonCases().");
  const name = fmt.FORMAT;
  t.log.info('=== ' + name + ': round trip, time, audience, binding, access, ' +
                             'tamper, key ===');
  const d = fmt.describe();
  t.check(d.name === name && d.libraries.length > 0 &&
          d.libraries.every(function (l) { return l.version && l.license; }) &&
          d.algorithms.length > 0 && d.carries.length === 14,
          name + ': describe() names the format, its libraries with versions ' +
                 'and licences, and 14 carried fields (the actor chain and ' +
                 'the grant, #432)',
          JSON.stringify(d.libraries));

  const full = fullModel();
  const minted = await fmt.mint(full, keys);
  t.check(minted && typeof minted.value === 'string' &&
          minted.format === name && minted.jti === full.jti,
          name + ': mint() returns a value, the format and the jti');
  t.check(/^[A-Za-z0-9._~+/-]+=*$/.test(minted.value), name + ': the value ' +
      'is token68 (RFC 9110 section 11.2)');
  const ctx = { now: NOW, audience: 'https://rs2.example/api',
                presentedKey: { jkt: JKT },
                requiredAccess: [{ type: 'photo-api', actions: ['read'],
                                   datatypes: ['images'] }] };
  const v = await fmt.verify(minted.value, keys, ctx);
  if (accepted(t, v, name + ': a fully populated bound token verifies')) {
    sameModel(t, v.model, full, name + ' full');
  }

  const min = bearerModel();
  const mintedMin = await fmt.mint(min, keys);
  const vMin = await fmt.verify(mintedMin.value, keys,
                                { now: NOW, audience: 'https://any.rs',
                                  presentedKey: null });
  if (accepted(t, vMin, name + ': a minimal bearer token with no audience ' +
                               'verifies at any RS')) {
    sameModel(t, vMin.model, min, name + ' minimal');
  }
  accepted(t,
           await fmt.verify(mintedMin.value, keys,
                            { now: NOW, audience: null,
                              presentedKey: { jkt: JKT } }),
           name + ': a bearer token presented alongside a key is still ' +
                  'accepted (RFC 9635 section 7.2)');

  refused(t,
          await fmt.mint(Object.assign(fullModel(),
                                       { exp: NOW - 100, iat: NOW }), keys),
          'STS-GNAP-0303', name + ': mint() refuses a model whose exp is ' +
                                  'before its iat');
  refused(t,
          await fmt.verify(minted.value, keys,
                           Object.assign({}, ctx, { now: full.exp })),
          'STS-GNAP-0304', name + ': a token is expired AT exp');
  refused(t,
          await fmt.verify(minted.value, keys,
                           Object.assign({}, ctx, { now: full.nbf - 1 })),
          'STS-GNAP-0305', name + ': a token is not valid a second before nbf');
  accepted(t,
           await fmt.verify(minted.value, keys,
                            Object.assign({}, ctx, { now: full.nbf })),
           name + ': a token is valid AT nbf');
  refused(t,
          await fmt.verify(minted.value, keys,
                           Object.assign({}, ctx,
                                         { audience:
                                             'https://rs3.example/api' })),
          'STS-GNAP-0306', name + ': an RS the audience does not name is ' +
                                  'refused');
  accepted(t,
           await fmt.verify(minted.value, keys,
                            Object.assign({}, ctx, { audience: null })),
           name + ': a verifier that is not an RS (audience null) asks ' +
                  'nothing of the audience');
  refused(t,
          await fmt.verify(minted.value, keys,
                           Object.assign({}, ctx, { presentedKey: null })),
          'STS-GNAP-0307', name + ': a bound token presented with no key is ' +
                                  'refused');
  refused(t,
          await fmt.verify(minted.value, keys,
                           Object.assign({}, ctx,
                                         { presentedKey: { jkt: X5T } })),
          'STS-GNAP-0307', name + ': a bound token presented with another ' +
                                  'key is refused');
  refused(t,
          await fmt.verify(minted.value, keys,
                           Object.assign({}, ctx,
                                         { presentedKey: {
                                           'x5t#S256': JKT } })),
          'STS-GNAP-0307', name + ': the right thumbprint under the wrong ' +
                                  'member is refused');
  const x5tMinted = await fmt.mint(fullModel({ jti: 'x5t-tok',
                                               cnf: { 'x5t#S256': X5T } }),
                                   keys);
  accepted(t,
           await fmt.verify(x5tMinted.value, keys,
                            Object.assign({}, ctx,
                                          { presentedKey: {
                                            'x5t#S256': X5T } })),
           name + ': an x5t#S256-bound token verifies with its certificate ' +
                  'thumbprint');
  const kidMinted = await fmt.mint(fullModel({ jti: 'kid-tok',
                                               cnf: { kid: 'client ' +
      'key/7' } }), keys);
  const kidV = await fmt.verify(kidMinted.value, keys,
                                Object.assign({}, ctx,
                                              { presentedKey: { kid: 'client ' +
      'key/7' } }));
  t.check(kidV.ok && kidV.model.cnf.kid === 'client key/7',
          name + ': a key-reference-bound token verifies and carries the ' +
                 'reference', JSON.stringify(kidV));
  accepted(t, await fmt.verify(minted.value, keys, Object.assign({}, ctx, {
    requiredAccess: ['dolphin-metadata',
                     { type: 'financial-transaction', actions: ['withdraw'],
                       currency: 'USD' }]
  })), name + ': a requirement the access covers is accepted');
  refused(t, await fmt.verify(minted.value, keys, Object.assign({}, ctx, {
    requiredAccess: [{ type: 'photo-api', actions: ['delete'] }]
  })), 'STS-GNAP-0308', name + ': a requirement the access does not cover is ' +
                               'refused');

  const tampered = tamper(minted.value);
  const tv = await fmt.verify(tampered.value, keys, ctx);
  refused(t, tv, tampered.code, name + ': a tampered token is refused as ' +
                                       'tampered');
  const wrong = await fmt.verify(minted.value, wrongKeys, ctx);
  refused(t, wrong, tampered.wrongKeyCode, name + ': a token verified with ' +
                                                  'another AS key is refused');
  refused(t, await fmt.verify('not a token!', keys, ctx), tampered.garbageCode,
          name + ': a value that is not the format at all is refused');
  log.debug("Leaving commonCases().");
  return minted;
}

async function macaroonCases(t) {
  log.debug("Entering macaroonCases().");
  const keys = { rootKey: nodeCrypto.randomBytes(32),
                 location: 'https://as.example/gnap' };
  const wrongKeys = { rootKey: nodeCrypto.randomBytes(32) };
  // A bearer macaroon under the same root key, for the appended-binding case.
  const mintedBearer = await macaroon.mint(bearerModel(), keys);
  const minted = await commonCases(t, macaroon, keys, wrongKeys,
                                   function (value) {
    const text = Buffer.from(value, 'base64url').toString('latin1');
    const swapped = text.replace('gnap:sub=alice@example.com',
                                 'gnap:sub=mallo@example.com');
    return { value: Buffer.from(swapped, 'latin1').toString('base64url'),
             code: 'STS-GNAP-0314',
             wrongKeyCode: 'STS-GNAP-0314', garbageCode: 'STS-GNAP-0311' };
  });
  t.log.info('=== macaroon: the serialiser, the grammar, and attenuation ===');
  const small = macaroonLib.newMacaroon({ identifier: 'gnap:v1:x',
                                          location: 'https://as',
                                          rootKey: new Uint8Array(32) });
  small.addFirstPartyCaveat('gnap:iss=https://as');
  small.addFirstPartyCaveat('gnap:iat=1');
  t.check(Buffer.compare(Buffer.from(small.exportBinary()),
                         macaroon.encodeBinaryV2(small)) === 0,
          'macaroon: encodeBinaryV2() writes the library\'s own v2 bytes ' +
          '(compared where the library can still export)');
  refused(t,
          await macaroon.mint(fullModel(),
                              { rootKey: nodeCrypto.randomBytes(16) }),
          'STS-GNAP-0310',
          'macaroon: a root key shorter than 32 bytes is refused');
  refused(t, await macaroon.mint(fullModel({ aud: ['https://rs one'] }), keys),
          'STS-GNAP-0310',
          'macaroon: an audience the grammar cannot spell (whitespace) is ' +
          'refused at mint');

  const ctx = { now: NOW, audience: 'https://rs1.example/api',
                presentedKey: { jkt: JKT } };
  const narrowed = await macaroon.attenuate(minted.value, [
    { aud: ['https://rs2.example/api'] },
    { access: [{ type: 'photo-api', actions: ['read'] }, 'dolphin-metadata'] },
    'gnap:exp<' + (NOW + 100)
  ]);
  accepted(t, narrowed, 'macaroon: attenuate() adds aud, access and exp ' +
                        'caveats with no key');
  refused(t, await macaroon.verify(narrowed.value, keys, ctx), 'STS-GNAP-0306',
          'macaroon: an attenuating aud caveat narrows — rs1 is in the ' +
          'authority list and not the added one');
  const rs2 = Object.assign({}, ctx, { audience: 'https://rs2.example/api' });
  const nv = await macaroon.verify(narrowed.value, keys, rs2);
  t.check(nv.ok && nv.attenuated === true, 'macaroon: the narrowed token ' +
                                           'verifies at rs2 and says it was ' +
                                           'attenuated',
          JSON.stringify(nv));
  if (nv.ok) {
    sameModel(t, nv.model, fullModel(), 'macaroon attenuated (the model is ' +
                                        'the AUTHORITY\'s)');
  }
  refused(t,
          await macaroon.verify(narrowed.value, keys, Object.assign({}, rs2, {
    requiredAccess: [{ type: 'photo-api', actions: ['write'] }]
  })), 'STS-GNAP-0308', 'macaroon: an attenuating access caveat narrows — ' +
                        'write is in the authority list only');
  refused(t,
          await macaroon.verify(narrowed.value, keys,
                                Object.assign({}, rs2, { now: NOW + 100 })),
          'STS-GNAP-0304', 'macaroon: an attenuating exp caveat narrows — ' +
                           'the earliest exp wins');

  // Removing the last caveat while keeping the signature: the chain must break.
  const imported = macaroonLib.importMacaroon(new Uint8Array(
      Buffer.from(narrowed.value, 'base64url')));
  const cut = { identifier: imported.identifier, location: imported.location,
                caveats: imported.caveats.slice(0, -1),
                signature: imported.signature };
  refused(t,
          await macaroon.verify(macaroon.encodeBinaryV2(cut)
                                        .toString('base64url'), keys, rs2),
          'STS-GNAP-0314', 'macaroon: REMOVING a caveat breaks the HMAC chain');

  function appendRaw(value, caveat) {
    log.debug("Entering appendRaw().");
    const m = macaroonLib.importMacaroon(new Uint8Array(
        Buffer.from(value, 'base64url')));
    m.addFirstPartyCaveat(caveat);
    log.debug("Leaving appendRaw().");
    return macaroon.encodeBinaryV2(m).toString('base64url');
  }
  refused(t,
          await macaroon.verify(appendRaw(minted.value, 'gnap:sub=mallory'),
                                keys, ctx), 'STS-GNAP-0316',
          'macaroon: a subject APPENDED after the authority section is ' +
          'refused, not believed');
  refused(t,
          await macaroon.verify(appendRaw(mintedBearer.value, 'gnap:act=' +
            Buffer.from(JSON.stringify({ sub: 'mallory' }))
              .toString('base64url')), keys,
                                { now: NOW, presentedKey: null }),
          'STS-GNAP-0316', 'macaroon: an actor chain APPENDED by a holder is ' +
          'refused — only the authority section says who acted (#432)');
  refused(t,
          await macaroon.verify(appendRaw(mintedBearer.value,
                                          'gnap:cnf=jkt:' + JKT), keys,
                                   { now: NOW, presentedKey: { jkt: JKT } }),
          'STS-GNAP-0316', 'macaroon: a binding appended to a bearer token ' +
                           'is refused');
  refused(t,
          await macaroon.verify(appendRaw(minted.value, 'time < 2030'), keys,
                                ctx), 'STS-GNAP-0315',
          'macaroon: a caveat outside the grammar makes verification FAIL ' +
          'rather than being skipped');
  refused(t, await macaroon.attenuate(minted.value, ['gnap:label=mine']),
          'STS-GNAP-0317',
          'macaroon: attenuate() refuses a caveat that is not exp, nbf, aud ' +
          'or access');
  const third = macaroonLib.importMacaroon(new Uint8Array(
      Buffer.from(minted.value, 'base64url')));
  third.addThirdPartyCaveat(nodeCrypto.randomBytes(32), 'discharge-me',
                            'https://third.example');
  refused(t,
          await macaroon.verify(macaroon.encodeBinaryV2(third)
                                        .toString('base64url'), keys, ctx),
          'STS-GNAP-0313', 'macaroon: a third-party caveat is refused before ' +
                           'the chain is walked');
  const wrongId = macaroonLib.newMacaroon({ identifier: 'other:' + 'x',
                                            rootKey: keys.rootKey });
  refused(t,
          await macaroon.verify(macaroon.encodeBinaryV2(wrongId)
                                        .toString('base64url'), keys, ctx),
          'STS-GNAP-0312', 'macaroon: an identifier that is not ' +
                           'gnap:v1:<jti> is refused');
  log.debug("Leaving macaroonCases().");
}

async function biscuitCases(t) {
  log.debug("Entering biscuitCases().");
  const pair = nodeCrypto.generateKeyPairSync('ed25519');
  const other = nodeCrypto.generateKeyPairSync('ed25519');
  const keys = { privateKey: pair.privateKey, publicKey: pair.publicKey };
  const wrongKeys = { publicKey: other.publicKey };
  const minted = await commonCases(t, biscuit, keys, wrongKeys,
                                   function (value) {
    return { value: flipOne(value), code: 'STS-GNAP-0322',
             wrongKeyCode: 'STS-GNAP-0322',
             garbageCode: 'STS-GNAP-0322' };
  });
  t.log.info('=== biscuit: attenuation blocks ===');
  const ctx = { now: NOW, audience: 'https://rs1.example/api',
                presentedKey: { jkt: JKT },
                requiredAccess: [{ type: 'photo-api', actions: ['read'] }] };
  const onlyRs2 = await biscuit.attenuate(minted.value, 'check if rs({rs});',
                                          keys,
                                          { rs: 'https://rs2.example/api' });
  accepted(t, onlyRs2, 'biscuit: attenuate() appends a block of checks');
  refused(t, await biscuit.verify(onlyRs2.value, keys, ctx), 'STS-GNAP-0324',
          'biscuit: an appended block check that fails (rs is rs1, the block ' +
          'wants rs2) makes verification fail');
  const at2 = await biscuit.verify(onlyRs2.value, keys,
                                   Object.assign({}, ctx,
                                                 { audience: 'https://rs2.example/api' }));
  t.check(at2.ok && at2.attenuated === true, 'biscuit: the same token ' +
                                             'verifies at rs2 and says it ' +
                                             'was attenuated',
          JSON.stringify(at2));
  if (at2.ok) {
    sameModel(t, at2.model, fullModel(), 'biscuit attenuated (no block fact ' +
                                         'reaches the model)');
  }
  const readOnly = await biscuit.attenuate(minted.value, 'reject if ' +
      'request_action($i, $a), $a != "read";', keys);
  accepted(t, await biscuit.verify(readOnly.value, keys, ctx), 'biscuit: a ' +
      'read-only block lets a read through');
  refused(t, await biscuit.verify(readOnly.value, keys, Object.assign({}, ctx, {
    requiredAccess: [{ type: 'photo-api', actions: ['write'] }]
  })), 'STS-GNAP-0324', 'biscuit: a read-only block refuses a write the ' +
                        'authority block grants');
  const forged = await biscuit.attenuate(minted.value, 'access(0, ' +
                                                       '"{\\"type\\":\\"everything\\"}' +
                                                       '"); ' +
                                                       'gnap_token("forged");',
                                         keys);
  const fv = await biscuit.verify(forged.value, keys,
                                  Object.assign({}, ctx,
                                                { requiredAccess: [
                                                  { type: 'everything' }] }));
  refused(t, fv, 'STS-GNAP-0308', 'biscuit: access facts in an attenuation ' +
                                  'block never reach the model');
  refused(t, await biscuit.attenuate(minted.value, 'check if ((((', keys),
          'STS-GNAP-0326',
          'biscuit: a block that does not parse is refused');
  refused(t, await biscuit.attenuate(minted.value, 'allow if true;', keys),
          'STS-GNAP-0326',
          'biscuit: a block cannot carry a policy');
  // #2413: the refusal token_biscuit's own parameter check makes reaches
  // the caller as that refusal, not as whatever the engine would say about
  // a block nobody built.
  const badParam = await biscuit.attenuate(minted.value, 'check if rs({rs});',
                                           keys, { rs: { not: 'a term' } });
  refused(t, badParam, 'STS-GNAP-0326',
          'biscuit: an attenuation parameter that is not a term is refused');
  t.check(String(badParam && badParam.why)
            .indexOf('attenuation parameter "rs"') === 0,
          'biscuit: ... by the parameter check, which names it',
          JSON.stringify(badParam));

  // #2413: crypto.js hands the engine the caller's run limits and reports a
  // query the limits stopped. A token whose rule makes 1000 facts, read
  // under max_facts 100: the first query is refused TooManyFacts, nothing
  // is answered and authorization is not run.
  const stsCrypto = require('../common/crypto');
  const manyFacts = await stsCrypto.biscuitMint(keys.privateKey, function () {
    return { source: 'n(0); n(1); n(2); n(3); n(4); n(5); n(6); n(7); ' +
                     'n(8); n(9); p($a, $b, $c) <- n($a), n($b), n($c);',
             params: {} };
  });
  t.check(manyFacts.ok === true, 'biscuit: crypto.js mints a token with a rule',
          JSON.stringify(manyFacts));
  const limited = await stsCrypto.biscuitAuthorize(manyFacts.value,
                                                   keys.publicKey, {
    authorizer: function () {
      return { source: 'allow if true;', params: {} };
    },
    queries: ['data($v) <- n($v)'],
    limits: { max_facts: 100, max_iterations: 100, max_time_micro: 250000 }
  });
  t.equal(JSON.stringify(limited.queryError), '{"RunLimit":"TooManyFacts"}',
          'biscuit: a query past the caller\'s max_facts is reported as its ' +
          'RunLimit');
  t.check(limited.ok === true && limited.rows.length === 0 &&
          limited.authorizeError === undefined,
          'biscuit: ... with no rows and no authorization run',
          JSON.stringify(limited));
  const roomy = await stsCrypto.biscuitAuthorize(manyFacts.value,
                                                 keys.publicKey, {
    authorizer: function () {
      return { source: 'allow if true;', params: {} };
    },
    queries: ['data($v) <- n($v)'],
    limits: { max_facts: 5000, max_iterations: 100, max_time_micro: 250000 }
  });
  t.check(roomy.ok === true && !roomy.queryError &&
          roomy.rows.length === 1 && roomy.rows[0].length === 10 &&
          roomy.authorizeError === null,
          'biscuit: the same token under max_facts 5000 answers the query ' +
          'and authorizes', JSON.stringify(roomy));
  // The token is verified before the authorizer is built, as it was on the
  // reference engine: a token that does not verify is a `parse` answer even
  // when the authorizer could not have been built either.
  const unverified = await stsCrypto.biscuitAuthorize(flipOne(manyFacts.value),
                                                      keys.publicKey, {
    authorizer: function () {
      throw new Error('never built');
    },
    queries: [],
    limits: { max_facts: 100, max_iterations: 100, max_time_micro: 250000 }
  });
  t.check(unverified.ok === false && unverified.stage === 'parse',
          'biscuit: a token that does not verify is refused before the ' +
          'authorizer is built', JSON.stringify(unverified));
  refused(t,
          await biscuit.mint(fullModel(),
                             { privateKey: nodeCrypto.generateKeyPairSync('ec',
                                                                          { namedCurve: 'P-256' }).privateKey }),
          'STS-GNAP-0320', 'biscuit: a key that is not Ed25519 is refused');
  await engineShapesCase(t, keys);
  await preUpgradeCase(t, keys);
  log.debug("Leaving biscuitCases().");
}

// #2413's integration review, S6: a token minted BEFORE the upgrade — by
// the WebAssembly library, from token_biscuit.ts's own authority program
// for the full model — is read by the native engine as it was: it verifies
// through TokenBiscuit.verify() and crypto.biscuitAuthorize(), its model is
// the model, and the revocation identifiers the engine computes for it are
// the ones the store recorded at mint (what the revoked-biscuit list
// publishes). And the other way: the identifiers recorded for a native mint
// are the reference's reading of that token. The program is CAPTURED from
// token_biscuit.ts as it mints, never copied here.
async function preUpgradeCase(t, keys) {
  log.debug("Entering preUpgradeCase().");
  const stsCrypto = require('../common/crypto');
  const oracleKit = require('./tools/biscuit_oracle');
  if (!oracleKit.installed()) {
    t.bad('biscuit: the reference implementation (the tests\' oracle) is ' +
          'installed', '@biscuit-auth/biscuit-wasm');
    log.debug("Leaving preUpgradeCase(). No oracle.");
    return;
  }
  const bg = await oracleKit.oracle();
  const original = stsCrypto.biscuitMint;
  let captured = null;
  stsCrypto.biscuitMint = function (privateKey, prepare) {
    return original(privateKey, function () {
      captured = prepare();
      return captured;
    });
  };
  let native;
  try {
    native = await biscuit.mint(fullModel(), keys);
  } finally {
    stsCrypto.biscuitMint = original;
  }
  t.check(!!captured && typeof captured.source === 'string' &&
          !!native && typeof native.value === 'string',
          'biscuit: token_biscuit.ts\'s own authority program was captured ' +
          'as it minted', JSON.stringify(native).slice(0, 200));
  if (!captured) {
    log.debug("Leaving preUpgradeCase(). Nothing captured.");
    return;
  }
  // The pre-upgrade mint: crypto.js before #2413, which handed the
  // reference library the same source and parameters.
  const d = Buffer.from(keys.privateKey.export({ format: 'jwk' }).d,
                        'base64url');
  const builder = bg.Biscuit.builder();
  builder.addCodeWithParameters(captured.source, captured.params, {});
  const old = builder.build(bg.PrivateKey.fromBytes(new Uint8Array(d),
                                                     bg.SignatureAlgorithm
                                                       .Ed25519));
  const oldValue = old.toBase64();
  const oldIds = [].concat(old.getRevocationIdentifiers() || [])
    .map(String);
  old.free();
  const ctx = { now: NOW, audience: 'https://rs2.example/api',
                presentedKey: { jkt: JKT },
                requiredAccess: [{ type: 'photo-api', actions: ['read'],
                                   datatypes: ['images'] }] };
  const v = await biscuit.verify(oldValue, keys, ctx);
  if (accepted(t, v, 'biscuit: a token the WebAssembly library minted ' +
               'before the upgrade verifies through TokenBiscuit.verify()')) {
    sameModel(t, v.model, fullModel(), 'biscuit pre-upgrade');
  }
  // The authority block's own checks (the key, the expiry, the audience)
  // are met by what a presentation states.
  const nowIso = new Date(NOW * 1000).toISOString().replace('.000Z', 'Z');
  const direct = await stsCrypto.biscuitAuthorize(oldValue, keys.publicKey, {
    authorizer: function () {
      return { source: 'time(' + nowIso + '); presented_key("jkt", "' +
                       JKT + '"); rs("https://rs2.example/api"); ' +
                       'allow if true;', params: {} };
    },
    queries: ['data($v) <- gnap_token($v)', 'data($v) <- expires($v)'],
    limits: biscuit.LIMITS
  });
  t.check(direct.ok && direct.authorizeError === null &&
          JSON.stringify(direct.rows[0]) ===
            JSON.stringify([[fullModel().jti]]) &&
          direct.rows[1][0][0] instanceof Date &&
          direct.rows[1][0][0].getTime() === fullModel().exp * 1000,
          'biscuit: ... and through crypto.biscuitAuthorize(), its jti a ' +
          'string and its expiry a Date', JSON.stringify(direct).slice(0, 300));
  const engine = require('../common/crypto_impl/biscuit/biscuit.node');
  const x = Buffer.from(keys.publicKey.export({ format: 'jwk' }).x,
                        'base64url');
  const seen = JSON.parse(await engine.inspect(oldValue, 0, x));
  t.equal(JSON.stringify(seen.revocationIds), JSON.stringify(oldIds),
          'biscuit: the engine reads the pre-upgrade token\'s revocation ' +
          'identifiers as the identifiers recorded at its mint, so the ' +
          'revoked-biscuit list still names it');
  const theirs = bg.Biscuit.fromBase64(native.value, bg.PublicKey.fromBytes(
    new Uint8Array(x), bg.SignatureAlgorithm.Ed25519));
  const theirIds = [].concat(theirs.getRevocationIdentifiers() || [])
    .map(String);
  theirs.free();
  t.equal(JSON.stringify(native.revocationIds), JSON.stringify(theirIds),
          'biscuit: the identifiers recorded for a native mint are the ' +
          'reference\'s reading of that token');
  log.debug("Leaving preUpgradeCase().");
}


// #2413's integration review: what the engine throws or rejects is a
// refusal with a stage, never a rejection of crypto.js's own promise (S3);
// and the engine's jobs share libuv's pool through a per-thread cap (S5).
async function engineShapesCase(t, keys) {
  log.debug("Entering engineShapesCase().");
  const stsCrypto = require('../common/crypto');
  const minted = await stsCrypto.biscuitMint(keys.privateKey, function () {
    return { source: 'a(1);', params: {} };
  });
  const run = function (authorizer) {
    log.debug("Entering run().");
    log.debug("Leaving run().");
    return stsCrypto.biscuitAuthorize(minted.value, keys.publicKey, {
      authorizer: authorizer, queries: [],
      limits: { max_facts: 100, max_iterations: 10, max_time_micro: 250000 }
    });
  };
  // The real addon's TypeErrors, each a stage of its own.
  const long = await stsCrypto.biscuitAuthorize('A'.repeat(1100 * 1024),
                                                keys.publicKey, {
    authorizer: function () {
      return { source: 'allow if true;', params: {} };
    },
    queries: [], limits: {}
  });
  t.check(long.ok === false && long.stage === 'parse',
          'biscuit: a token over 1 MiB is refused at parse, not thrown',
          JSON.stringify(long).slice(0, 200));
  const before1970 = await run(function () {
    return { source: 't({d}); allow if true;',
             params: { d: { date: '1969-12-31T00:00:00Z' } } };
  });
  t.check(before1970.ok === false && before1970.stage === 'build',
          'biscuit: a date parameter before 1970 is refused at build, not ' +
          'thrown', JSON.stringify(before1970).slice(0, 200));
  const manyParams = {};
  for (let i = 0; i < 4100; i++) {
    manyParams['p' + i] = 'x';
  }
  const tooMany = await run(function () {
    return { source: 'allow if true;', params: manyParams };
  });
  t.check(tooMany.ok === false && tooMany.stage === 'build',
          'biscuit: more than 4096 parameters is refused at build, not ' +
          'thrown', JSON.stringify(tooMany).slice(0, 200));
  const attLong = await stsCrypto.biscuitAttenuate('A'.repeat(1100 * 1024),
                                                   keys.publicKey,
                                                   function () {
    return { source: 'check if true;', params: {} };
  });
  t.check(attLong.ok === false && attLong.stage === 'parse',
          'biscuit: attenuating a token over 1 MiB is refused at parse',
          JSON.stringify(attLong).slice(0, 200));
  const attDate = await stsCrypto.biscuitAttenuate(minted.value,
                                                   keys.publicKey,
                                                   function () {
    return { source: 'check if t({d});',
             params: { d: { date: '1969-12-31T00:00:00Z' } } };
  });
  t.check(attDate.ok === false && attDate.stage === 'library',
          'biscuit: an attenuation parameter the addon throws on is a ' +
          'library refusal, not thrown', JSON.stringify(attDate).slice(0, 200));

  // An integer past 2^53 comes back exact, as a BigInt, and bytes as a
  // Buffer (N8): a Number would have lost the last digits.
  const wide = await stsCrypto.biscuitMint(keys.privateKey, function () {
    return { source: 'n(9007199254740993); n(7); b(hex:0102ff);',
             params: {} };
  });
  const terms = await stsCrypto.biscuitAuthorize(wide.value, keys.publicKey, {
    authorizer: function () {
      return { source: 'allow if true;', params: {} };
    },
    queries: ['data($x) <- n($x)', 'data($x) <- b($x)'],
    limits: { max_facts: 100, max_iterations: 10, max_time_micro: 250000 }
  });
  const ints = terms.ok ? terms.rows[0].map(function (r) {
    return r[0];
  }) : [];
  t.check(ints.some(function (v) {
    return v === BigInt('9007199254740993');
  }) && ints.indexOf(7) >= 0 && terms.rows[1][0][0] instanceof Buffer &&
          terms.rows[1][0][0].toString('hex') === '0102ff',
          'biscuit: an integer past 2^53 is an exact BigInt, a small one a ' +
          'number, and bytes a Buffer', String(ints));
  // A rejection, a synchronous throw and the pool cap, through a fake
  // addon in a fresh process (the real one is loaded in this one).
  const childProcess = require('child_process');
  const path = require('path');
  const program = '(' + function (root) {
    const nodeCrypto = require('crypto');
    const addon = require('path').join(root, 'common', 'crypto_impl',
                                       'biscuit', 'biscuit.node');
    let running = 0;
    let most = 0;
    const fake = {
      inspect: function () {
        return Promise.resolve('{"ok":true}');
      },
      authorize: function (token) {
        if (token === 'reject') {
          return Promise.reject(new Error('out of memory'));
        }
        if (token === 'throw') {
          throw new TypeError('a string argument is too long');
        }
        if (token === 'garbage') {
          return Promise.resolve('not json');
        }
        running++;
        most = Math.max(most, running);
        return new Promise(function (resolve) {
          setTimeout(function () {
            running--;
            resolve('{"ok":true,"blocks":1,"rows":[],"queryError":null,' +
                    '"authorizeError":null,"work":1}');
          }, 30);
        });
      }
    };
    require.cache[addon] = { id: addon, filename: addon, loaded: true,
                             exports: fake, children: [], paths: [] };
    const stsCrypto = require(root + '/common/crypto');
    const pub = nodeCrypto.generateKeyPairSync('ed25519').publicKey;
    const ask = function (token) {
      return stsCrypto.biscuitAuthorize(token, pub, {
        authorizer: function () {
          return { source: 'allow if true;', params: {} };
        }, queries: [], limits: {}
      });
    };
    (async function () {
      const shapes = {
        reject: await ask('reject'),
        throw: await ask('throw'),
        garbage: await ask('garbage')
      };
      const all = await Promise.all(Array.from({ length: 12 }, function () {
        return ask('slow');
      }));
      process.stdout.write(JSON.stringify({
        stages: { reject: shapes.reject.stage, throw: shapes.throw.stage,
                  garbage: shapes.garbage.stage },
        okAll: all.every(function (a) {
          return a.ok === true;
        }),
        most: most,
        status: stsCrypto.biscuitPoolStatus()
      }));
      process.exit(0);
    })().catch(function (e) {
      process.stdout.write(JSON.stringify({ rejected: String(e) }));
      process.exit(0);
    });
  }.toString() + ')(' + JSON.stringify(path.join(__dirname, '..')) + ')';
  const out = childProcess.spawnSync(process.execPath, ['-e', program],
    { encoding: 'utf8', timeout: 60000,
      env: Object.assign({}, process.env, { LOG_LEVEL: 'fatal',
                                            UV_THREADPOOL_SIZE: '8' }) });
  let answer = {};
  try {
    answer = JSON.parse(String(out.stdout || '').trim().split('\n').pop());
  } catch (e) {
    log.debug("Caught in engineShapesCase(): " + ((e && e.message) || e));
    // No answer: the checks below fail and show stderr.
    answer = { stderr: String(out.stderr || '').slice(-400) };
  }
  t.check(answer.stages && answer.stages.reject === 'library' &&
          answer.stages.throw === 'build' &&
          answer.stages.garbage === 'library',
          'biscuit: an engine rejection and unreadable JSON are library ' +
          'refusals, a synchronous throw a build refusal; nothing rejects',
          JSON.stringify(answer).slice(0, 400));
  const st = answer.status || {};
  t.check(answer.okAll === true && st.pool === 8 &&
          st.cap === Math.max(1, Math.floor((8 - 1) / st.threads)) &&
          answer.most === st.cap && st.peak === st.cap &&
          st.running === 0 && st.waiting === 0,
          'biscuit: twelve authorizations at once run at most the cap ' +
          '(floor((UV_THREADPOOL_SIZE - 1) / threads)) at a time and all ' +
          'answer', JSON.stringify(answer).slice(0, 400));
  log.debug("Leaving engineShapesCase().");
}


// ---------------------------------------------------------------------------
// ZCAP IN EVERY SUITE `gnap.zcapCryptosuite` OFFERS (#43).
//
// The matrix runs once per suite, and a JCS proof is then checked a SECOND
// way, by code in this file that is not the service's — RFC 8785 written out
// below, SHA-256, and node's Ed25519 or noble's ML-DSA / SLH-DSA directly —
// so that "the proof verifies" is not the service agreeing with itself.
// ---------------------------------------------------------------------------
const ZCAP_SUITES = ['eddsa-jcs-2022', 'mldsa44-jcs-2024', 'slhdsa128-jcs-2024',
                     'Ed25519Signature2020'];
const PQ_ALG_OF = { 'mldsa44-jcs-2024': 'ML-DSA-44',
                    'slhdsa128-jcs-2024': 'SLH-DSA-SHA2-128s' };

// RFC 8785: members sorted by UTF-16 code unit, primitives as JSON.stringify
// serialises them (the RFC adopts ECMAScript's number and string forms).
function jcsOf(value) {
  log.debug("Entering jcsOf().");
  let out;
  if (value === null || typeof value !== 'object') {
    out = JSON.stringify(value);
  } else if (Array.isArray(value)) {
    out = '[' + value.map(jcsOf).join(',') + ']';
  } else {
    out = '{' + Object.keys(value).sort().map(function (k) {
      return JSON.stringify(k) + ':' + jcsOf(value[k]);
    }).join(',') + '}';
  }
  log.debug("Leaving jcsOf().");
  return out;
}

function base58Decode(text) {
  log.debug("Entering base58Decode().");
  const alphabet =
      '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  let n = 0n;
  for (const ch of text) {
    const i = alphabet.indexOf(ch);
    if (i < 0) {
      throw new Error('not base58: ' + ch);
    }
    n = n * 58n + BigInt(i);
  }
  let hex = n.toString(16);
  if (hex.length % 2) {
    hex = '0' + hex;
  }
  const zeros = /^1*/.exec(text)[0].length;
  log.debug("Leaving base58Decode().");
  return Buffer.concat([Buffer.alloc(zeros),
                        n === 0n ? Buffer.alloc(0) : Buffer.from(hex, 'hex')]);
}

// The Data Integrity JCS verification of EdDSA 3.3.2 / Quantum-Resistant
// 3.3.2 and 3.4.2, done here: proof @context a prefix of the document's,
// hashData = SHA-256(JCS(proof config)) || SHA-256(JCS(document)).
function independentJcsVerify(doc, suite, publicJwk) {
  log.debug("Entering independentJcsVerify().");
  const proof = doc.proof;
  const unsecured = Object.assign({}, doc);
  delete unsecured.proof;
  const config = Object.assign({}, proof);
  delete config.proofValue;
  if (jcsOf(config['@context']) !== jcsOf(doc['@context'])) {
    log.debug("Leaving independentJcsVerify(). Context.");
    return false;
  }
  const sha = function (text) {
    return nodeCrypto.createHash('sha256').update(text, 'utf8').digest();
  };
  const hashData = Buffer.concat([sha(jcsOf(config)), sha(jcsOf(unsecured))]);
  const value = String(proof.proofValue);
  const signature = value.charAt(0) === 'z' ? base58Decode(value.slice(1))
                                            : Buffer.from(value.slice(1),
                                                          'base64url');
  let ok;
  if (suite === 'eddsa-jcs-2022') {
    ok = value.charAt(0) === 'z' && signature.length === 64 &&
         nodeCrypto.verify(null, hashData,
                           nodeCrypto.createPublicKey({ key: publicJwk,
                                                        format: 'jwk' }),
                           signature);
  } else if (suite === 'mldsa44-jcs-2024') {
    const { ml_dsa44 } = require('@noble/post-quantum/ml-dsa.js');
    ok = value.charAt(0) === 'u' &&
         ml_dsa44.verify(Buffer.from(publicJwk.pub, 'base64url'), hashData,
                         signature);
  } else {
    const { slh_dsa_sha2_128s } = require('@noble/post-quantum/slh-dsa.js');
    ok = value.charAt(0) === 'u' &&
         slh_dsa_sha2_128s.verify(Buffer.from(publicJwk.pub, 'base64url'),
                                  hashData, signature);
  }
  log.debug("Leaving independentJcsVerify(). " + ok);
  return ok;
}

// Two keys of the kind a suite signs with, in the shape gnap_tokens.ts
// hands `token_zcap.ts`.
function zcapKeysFor(suite, controller) {
  log.debug("Entering zcapKeysFor(). suite=" + suite);
  const pqJose = require('../common/pq_jose');
  const make = function (fragment) {
    const alg = PQ_ALG_OF[suite];
    if (alg) {
      const pair = pqJose.generate(alg);
      return { cryptosuite: suite, privateKey: pair.priv,
               publicJwk: pqJose.akpPublicJwk(alg, pair.pub, fragment),
               controller: controller, keyId: controller + '#' + fragment };
    }
    const pair = nodeCrypto.generateKeyPairSync('ed25519');
    return { cryptosuite: suite, privateKey: pair.privateKey,
             publicKey: pair.publicKey,
             publicJwk: pair.publicKey.export({ format: 'jwk' }),
             controller: controller, keyId: controller + '#' + fragment };
  };
  const keys = make('as-1');
  const other = make('as-1');
  log.debug("Leaving zcapKeysFor().");
  return { keys: keys,
           wrongKeys: Object.assign({}, keys, { publicKey: other.publicKey,
                                                publicJwk: other.publicJwk }) };
}

async function zcapCases(t) {
  log.debug("Entering zcapCases().");
  const controller = 'https://as.example/realm/acme/gnap/zcap/controller';
  const minted = {};
  for (const suite of ZCAP_SUITES) {
    minted[suite] = await zcapSuiteCases(t, suite, controller);
  }
  t.log.info('=== zcap: a realm accepts only the suite it is set to ===');
  const eddsa = minted['eddsa-jcs-2022'];
  const legacy = minted['Ed25519Signature2020'];
  const mldsa = minted['mldsa44-jcs-2024'];
  refused(t,
          await zcap.verify(eddsa.value, Object.assign({}, legacy.keys),
                            { now: NOW, presentedKey: { jkt: JKT } }),
          'STS-GNAP-0336', 'zcap: an eddsa-jcs-2022 token is refused where ' +
                           'the compatibility suite is set');
  refused(t,
          await zcap.verify(legacy.value, Object.assign({}, eddsa.keys),
                            { now: NOW, presentedKey: { jkt: JKT } }),
          'STS-GNAP-0336', 'zcap: an Ed25519Signature2020 token is refused ' +
                           'under eddsa-jcs-2022 — no silent downgrade to ' +
                           'the RDF-canonicalized suite');
  refused(t,
          await zcap.verify(mldsa.value, Object.assign({}, eddsa.keys),
                            { now: NOW, presentedKey: { jkt: JKT } }),
          'STS-GNAP-0336', 'zcap: a post-quantum token is refused where ' +
                           'eddsa-jcs-2022 is set');
  // The same Ed25519 key under the other Ed25519 suite: what refuses it is
  // the suite, not the key.
  refused(t,
          await zcap.verify(eddsa.value,
                            Object.assign({}, eddsa.keys,
                                          { cryptosuite:
                                              'Ed25519Signature2020' }),
                            { now: NOW, presentedKey: { jkt: JKT } }),
          'STS-GNAP-0336', 'zcap: the same key under the other Ed25519 suite ' +
                           'is refused — the suite decides, not the key');
  const set = JSON.parse(Buffer.from(eddsa.value, 'base64url')
                               .toString('utf8'));
  set.proof = [set.proof, set.proof];
  refused(t,
          await zcap.verify(Buffer.from(JSON.stringify(set))
                                  .toString('base64url'), eddsa.keys,
                            { now: NOW, presentedKey: { jkt: JKT } }),
          'STS-GNAP-0336', 'zcap: a proof set is refused — this format ' +
                           'writes exactly one proof');
  refused(t,
          await zcap.mint(fullModel(), Object.assign({}, eddsa.keys,
                                                     { cryptosuite:
                                                         'eddsa-rdfc-2022' })),
          'STS-GNAP-0330', 'zcap: a suite that is not one of the four is ' +
                           'refused rather than guessed');
  refused(t,
          await zcap.mint(fullModel(), Object.assign({}, mldsa.keys,
                                                     { cryptosuite:
                                                         'eddsa-jcs-2022' })),
          'STS-GNAP-0330', 'zcap: an ML-DSA-44 key is refused for ' +
                           'eddsa-jcs-2022');
  const defaulted = Object.assign({}, mldsa.keys);
  delete defaulted.cryptosuite;
  const d = await zcap.mint(fullModel(), defaulted);
  t.check(d.cryptosuite === 'mldsa44-jcs-2024' &&
          zcap.DEFAULT_CRYPTOSUITE === 'mldsa44-jcs-2024',
          'zcap: with no suite named, a token is signed mldsa44-jcs-2024',
          JSON.stringify(d).slice(0, 200));
  log.debug("Leaving zcapCases().");
}

async function zcapSuiteCases(t, suite, controller) {
  log.debug("Entering zcapSuiteCases(). suite=" + suite);
  const legacy = suite === 'Ed25519Signature2020';
  const made = zcapKeysFor(suite, controller);
  const keys = made.keys;
  const started = Date.now();
  t.log.info('=== zcap (' + suite + ') ===');
  const minted = await commonCases(t, zcap, keys, made.wrongKeys,
                                   function (value) {
    const doc = JSON.parse(Buffer.from(value, 'base64url').toString('utf8'));
    doc.gnapAccess[0].actions.push('delete');
    return { value: Buffer.from(JSON.stringify(doc), 'utf8')
                          .toString('base64url'), code: 'STS-GNAP-0333',
             wrongKeyCode: 'STS-GNAP-0333', garbageCode: 'STS-GNAP-0332' };
  });
  t.log.info('=== zcap (' + suite + '): the capability shape, the pinned ' +
             'context, the controller document ===');
  const doc = JSON.parse(Buffer.from(minted.value, 'base64url')
                               .toString('utf8'));
  const root = 'urn:zcap:root:' + encodeURIComponent('https://rs1.example/api');
  t.check(doc.invocationTarget === 'https://rs1.example/api' &&
          doc.parentCapability === root &&
          doc.controller === 'urn:ietf:params:oauth:jwk-thumbprint:sha-256:' +
                             JKT &&
          JSON.stringify(doc.allowedAction) === JSON.stringify(
              ['read', 'write', 'withdraw', 'spend']) &&
          doc.proof && doc.proof.proofPurpose === 'capabilityDelegation',
          'zcap (' + suite + '): target is aud[0], parent is its root, ' +
          'controller is the RFC 9278 jkt URN, allowedAction is the union of ' +
          'actions', JSON.stringify(doc).slice(0, 400));
  t.check(gnapAccess.canonicalJson(doc['@context']) ===
          gnapAccess.canonicalJson(legacy ? zcap.LEGACY_CONTEXT :
                                            zcap.CONTEXT) &&
          doc['@context'][0] === 'https://w3id.org/zcap/v1' &&
          doc['@context'][1] === (legacy ?
            'https://w3id.org/security/suites/ed25519-2020/v1' :
            'https://w3id.org/security/data-integrity/v2'),
          'zcap (' + suite + '): @context is zcap/v1, then the proof\'s ' +
          'vocabulary (ZCAP-LD v0.4.0-rc.6\'s form for a JCS suite), then ' +
          'the GNAP terms', JSON.stringify(doc['@context']).slice(0, 200));
  if (legacy) {
    t.check(doc.proof.type === 'Ed25519Signature2020',
            'zcap (' + suite + '): the proof is Ed25519Signature2020');
  } else {
    t.check(doc.proof.type === 'DataIntegrityProof' &&
            doc.proof.cryptosuite === suite &&
            JSON.stringify(doc.proof.capabilityChain) ===
              JSON.stringify([root]) &&
            doc.proof.verificationMethod === keys.keyId &&
            doc.proof.created === '2033-05-18T03:32:20Z',
            'zcap (' + suite + '): a DataIntegrityProof naming the suite, ' +
            'the chain [root], the AS key and created = iat',
            JSON.stringify(doc.proof).slice(0, 300));
    t.check(independentJcsVerify(doc, suite, keys.publicJwk),
            'zcap (' + suite + '): the proof verifies by THIS FILE\'s ' +
            'RFC 8785 and signature check, not the service\'s');
    const touched = JSON.parse(JSON.stringify(doc));
    touched.gnapLabel = 'photos token!';
    t.check(!independentJcsVerify(touched, suite, keys.publicJwk),
            'zcap (' + suite + '): and a changed member does not');
  }
  const swapped = JSON.parse(JSON.stringify(doc));
  swapped['@context'][2].gnapLabel = 'gnap:sub';
  refused(t,
          await zcap.verify(Buffer.from(JSON.stringify(swapped))
                                  .toString('base64url'), keys,
                               { now: NOW, presentedKey: { jkt: JKT } }),
          'STS-GNAP-0332', 'zcap (' + suite + '): a capability whose ' +
                           '@context is not exactly the pinned one is refused');
  refused(t,
          await zcap.verify(minted.value, keys,
                            { now: NOW + 3600 + 31536000,
                              presentedKey: { jkt: JKT } }),
          'STS-GNAP-0304', 'zcap (' + suite + '): a capability a year past ' +
          'expiry is refused — the ZCAP library checks a PARENT\'s expires ' +
          'and never the verified capability\'s own, so this check is the ' +
          'only one');
  const extra = Object.assign({}, doc, { gnapExtra: 1 });
  refused(t,
          await zcap.verify(Buffer.from(JSON.stringify(extra))
                                  .toString('base64url'), keys,
                               { now: NOW, presentedKey: { jkt: JKT } }),
          'STS-GNAP-0332', 'zcap (' + suite + '): a member this format does ' +
                           'not write is refused');
  refused(t,
          await zcap.verify(minted.value,
                               Object.assign({}, keys,
                                             { keyId: controller + '#as-2' }),
                               { now: NOW, presentedKey: { jkt: JKT } }),
          'STS-GNAP-0333', 'zcap (' + suite + '): a proof naming a key this ' +
                           'AS does not hold is refused');
  const bearer = await zcap.mint(bearerModel(), keys);
  const bdoc = JSON.parse(Buffer.from(bearer.value, 'base64url')
                                .toString('utf8'));
  t.check(bdoc.invocationTarget === 'urn:gnap:as:https://as.example/gnap' &&
          bdoc.controller === 'urn:gnap:bearer' &&
          bdoc.allowedAction === undefined,
          'zcap (' + suite + '): with no audience the target is the AS, a ' +
          'bearer controller is urn:gnap:bearer, and no actions means no ' +
          'allowedAction');
  // A resource server's identifier is an application entry's name, which is
  // usually not a URI. Minting refused every such token until 2026-09-12 — the
  // in-process audiences above were all URLs, so only sts_gnap_rs.js saw it.
  const named = await zcap.mint(fullModel({ aud: ['photo-rs'] }), keys);
  const ndoc = named.value ?
               JSON.parse(Buffer.from(named.value, 'base64url')
                                .toString('utf8')) : {};
  t.check(ndoc.invocationTarget === 'urn:gnap:rs:photo-rs',
          'zcap (' + suite + '): an audience that is not a URI is carried as ' +
          'urn:gnap:rs:<id> rather than refused',
          JSON.stringify(named).slice(0, 300));
  const namedBack = named.value ?
                    await zcap.verify(named.value, keys,
                                      { now: NOW, presentedKey: { jkt: JKT },
                                        audience: 'photo-rs' }) : {};
  t.check(namedBack.ok && namedBack.model.aud[0] === 'photo-rs',
          'zcap (' + suite + '): and it verifies back to the same audience',
          JSON.stringify(namedBack).slice(0, 300));
  const cdKeys = legacy ? { cryptosuite: suite, privateKey: keys.privateKey,
                            controller: controller, keyId: keys.keyId }
                        : Object.assign({}, keys);
  const cd = await zcap.controllerDocument(cdKeys);
  const vm = (cd.verificationMethod || [])[0] || {};
  t.check(cd.id === controller && cd.capabilityDelegation[0] === keys.keyId &&
          vm.id === keys.keyId && vm.controller === controller,
          'zcap (' + suite + '): controllerDocument() publishes the AS key ' +
          'for capabilityDelegation', JSON.stringify(cd).slice(0, 300));
  if (legacy) {
    t.check(vm.type === 'Ed25519VerificationKey2020',
            'zcap (' + suite + '): as an Ed25519VerificationKey2020');
  } else {
    const di = require('../oid4vc/vc_data_integrity');
    t.check(JSON.stringify(cd['@context']) ===
              JSON.stringify(['https://www.w3.org/ns/cid/v1']) &&
            vm.type === 'Multikey' &&
            vm.publicKeyMultibase === di.multikeyOf(keys.publicJwk) &&
            vm.publicKeyMultibase.charAt(0) ===
              (suite === 'eddsa-jcs-2022' ? 'z' : 'u') &&
            (suite !== 'eddsa-jcs-2022' || /^z6Mk/.test(vm.publicKeyMultibase)),
            'zcap (' + suite + '): as a Multikey in a Controlled Identifiers ' +
            'v1.0 document — base58-btc for Ed25519, base64url for the ' +
            'post-quantum keys', JSON.stringify(vm).slice(0, 200));
  }
  refused(t,
          await zcap.mint(fullModel(),
                          Object.assign({}, keys,
                                        { keyId: 'https://elsewhere#k' })),
          'STS-GNAP-0330', 'zcap (' + suite + '): a keyId outside the ' +
                           'controller document is refused');
  t.log.info('zcap (' + suite + ') in ' + (Date.now() - started) + 'ms');
  log.debug("Leaving zcapSuiteCases().");
  return { value: minted.value, keys: keys };
}

// ---------------------------------------------------------------------------
// THE TWO JWT FORMATS, THROUGH THE SAME MATRIX (2026-09-12).
//
// They had no in-process case at all: the three library formats each have a
// module of their own with `mint(model, keys)` / `verify(value, keys, ctx)`,
// and the JWT formats live inside `gnap/gnap_tokens.ts`'s dispatcher, keyed by
// the ambient REALM's signing key rather than by a key handed in. So an adapter
// gives them the library shape — `keys.realm` is the realm the token is minted
// and verified in, and "another AS key" is another realm, which is exactly what
// another authorization server's key is here.
// ---------------------------------------------------------------------------
function jwtFormat(format, extra) {
  log.debug("Entering jwtFormat().");
  const realms = require('../common/realms');
  const tokens = require('../gnap/gnap_tokens');
  log.debug("Leaving jwtFormat().");
  return {
    FORMAT: format,
    describe: function () {
      log.debug("Entering describe().");
      log.debug("Leaving describe().");
      return { name: format,
               libraries: [gnapAccess.libraryInfo('jsonwebtoken')],
               algorithms: [['JWS', ['RS256']]].concat(
                   format === 'jwt-encrypted' ? [['JWE', ['dir', 'A256GCM']]] :
                   []),
               carries: FIELDS.slice() };
    },
    mint: async function (model, keys) {
      log.debug("Entering mint().");
      try {
        log.debug("Leaving mint().");
        return await realms.run(keys.realm, function () {
          return tokens.mint(format, model,
                             Object.assign({ base: 'https://as.example' },
                                           extra || {}));
        });
      } catch (e) {
        // A JWT mint REFUSES by throwing (gnap_tokens.js's mintedOrThrow()
        // header); the matrix reads a refusal object, so the code is carried
        // over.
        const code = e.errorCode || errorCodes.codeOf(e) || 'none';
        log.debug("Leaving mint().");
        return errorCodes.mark({ ok: false, errorCode: code, why: e.message },
                               code);
      }
    },
    verify: function (value, keys, ctx) {
      log.debug("Entering verify().");
      log.debug("Leaving verify().");
      return realms.run(keys.realm, function () {
        return tokens.verify(format, value,
                             Object.assign({ base: 'https://as.example' }, ctx,
                                                          keys.rsPrivateKey ?
                                                              { rsPrivateKey: keys.rsPrivateKey } : {}));
      });
    }
  };
}

async function jwtCases(t) {
  log.debug("Entering jwtCases().");
  const realms = require('../common/realms');
  const idA = 'gnapjwt-a-' + Date.now().toString(36);
  const idB = 'gnapjwt-b-' + Date.now().toString(36);
  realms.create({ id: idA });
  realms.create({ id: idB });
  try {
    const keys = { realm: realms.get(idA) };
    const wrongKeys = { realm: realms.get(idB) };
    const signed = await commonCases(t, jwtFormat('jwt-signed'), keys,
                                     wrongKeys, function (value) {
      const parts = value.split('.');
      const claims = JSON.parse(Buffer.from(parts[1], 'base64url')
                                      .toString('utf8'));
      claims.sub = 'mallory@example.com';
      parts[1] = Buffer.from(JSON.stringify(claims)).toString('base64url');
      return { value: parts.join('.'), code: 'STS-GNAP-0342',
               wrongKeyCode: 'STS-GNAP-0342',
               garbageCode: 'STS-GNAP-0342' };
    });
    t.log.info('=== jwt-signed: the header and the claims ===');
    const header = JSON.parse(Buffer.from(signed.value.split('.')[0],
                                          'base64url').toString('utf8'));
    const claims = JSON.parse(Buffer.from(signed.value.split('.')[1],
                                          'base64url').toString('utf8'));
    t.check(header.alg === 'RS256' && header.typ === 'gnap-at+jwt' &&
            claims.typ === 'GNAP' &&
            claims.client_id === 'client-instance-7' &&
            Array.isArray(claims.aud) && claims.cnf.jkt === JKT,
            'jwt-signed: RS256, header typ gnap-at+jwt (#157), payload typ ' +
            'GNAP, client_id is the instance, aud kept as an array, cnf.jkt ' +
            'carried',
            JSON.stringify({ header: header, claims: claims }));
    const oauthLike = await realms.run(keys.realm, function () {
      return require('../common/helpers').signJwt(
          { typ: 'Bearer', sub: 'alice', iss: 'x', exp: NOW + 60 });
    });
    refused(t,
            await jwtFormat('jwt-signed').verify(oauthLike, keys,
                                                 { now: NOW, audience: null,
                                                   presentedKey: null }),
            'STS-GNAP-0343', 'jwt-signed: an OAuth access token signed by ' +
                             'the SAME key is not a GNAP token');
    // #157: the HEADER is the type. The GNAP claim set signed by the same key
    // under the generic `typ: JWT` is refused, and so is another claim set
    // under the GNAP header.
    const untyped = await realms.run(keys.realm, function () {
      return require('../common/helpers').signJwt(claims);
    });
    refused(t,
            await jwtFormat('jwt-signed').verify(untyped, keys,
                                                 { now: NOW, audience: null,
                                                   presentedKey: null }),
            'STS-GNAP-0343', 'jwt-signed: the GNAP claims under header typ ' +
                             'JWT are not a GNAP token (#157)');
    const mislabelled = await realms.run(keys.realm, function () {
      return require('../common/helpers').signJwt(
          { typ: 'Bearer', sub: 'alice', iss: 'x', exp: NOW + 60 }, null,
          { header: { typ: 'gnap-at+jwt' } });
    });
    refused(t,
            await jwtFormat('jwt-signed').verify(mislabelled, keys,
                                                 { now: NOW, audience: null,
                                                   presentedKey: null }),
            'STS-GNAP-0343', 'jwt-signed: the GNAP header over another ' +
                             'claim set is not a GNAP token (#157)');

    await commonCases(t, jwtFormat('jwt-encrypted'), keys, wrongKeys,
                      function (value) {
      const parts = value.split('.');
      parts[3] = flipOne(parts[3]);
      return { value: parts.join('.'), code: 'STS-GNAP-0341',
               wrongKeyCode: 'STS-GNAP-0341',
               garbageCode: 'STS-GNAP-0341' };
    });
    t.log.info('=== jwt-encrypted: to a resource server\'s own key ===');
    const rsPair = nodeCrypto.generateKeyPairSync('rsa',
                                                  { modulusLength: 2048 });
    const rsJwk = Object.assign(rsPair.publicKey.export({ format: 'jwk' }),
                                { alg: 'RSA-OAEP-256' });
    const toRs = jwtFormat('jwt-encrypted',
                           { rs: { identity: 'photo-rs', jweKey: rsJwk } });
    const minted = await toRs.mint(fullModel(), keys);
    const jweHeader = JSON.parse(Buffer.from(minted.value.split('.')[0],
                                             'base64url').toString('utf8'));
    t.check(jweHeader.alg === 'RSA-OAEP-256' && jweHeader.enc === 'A256GCM' &&
            jweHeader.cty === 'JWT',
            'jwt-encrypted: a resource server with a gnapJweKey gets ' +
            'RSA-OAEP-256 + A256GCM, cty JWT',
            JSON.stringify(jweHeader));
    const ctx = { now: NOW, audience: 'https://rs1.example/api',
                  presentedKey: { jkt: JKT } };
    refused(t, await toRs.verify(minted.value, keys, ctx), 'STS-GNAP-0340',
            'jwt-encrypted: a token encrypted to a resource server\'s key is ' +
            'opaque to this AS');
    const opened = await toRs.verify(minted.value,
                                     Object.assign({}, keys,
                                                   { rsPrivateKey: rsPair.privateKey }), ctx);
    if (accepted(t, opened, 'jwt-encrypted: the resource server\'s private ' +
                            'key opens it and the JWS inside verifies')) {
      sameModel(t, opened.model, fullModel(), 'jwt-encrypted to an RS');
    }
    const otherRs = nodeCrypto.generateKeyPairSync('rsa',
                                                   { modulusLength: 2048 });
    refused(t,
            await toRs.verify(minted.value,
                              Object.assign({}, keys,
                                            { rsPrivateKey:
                                                otherRs.privateKey }), ctx),
            'STS-GNAP-0341', 'jwt-encrypted: another resource server\'s ' +
                             'private key does not');
  } finally {
    realms.remove(idA);
    realms.remove(idB);
  }
  log.debug("Leaving jwtCases().");
}

// THE FIRST VERIFICATION IN A FRESH PROCESS (#432). The biscuit library's
// first rule-applying evaluation after load could be refused on its run
// limits whatever the budget, so the first token WITH AN AUDIENCE verified in
// a process could be refused STS-GNAP-0325. This file's own biscuit cases
// cannot see it: by then the module has evaluated plenty. So TWENTY-FIVE
// children each load `token_biscuit` and verify such a token first. One
// module per process. The children's program runs under `node -e`, so the
// code style's Entering/Leaving lines do not apply to it.
function firstVerifyCase(t) {
  log.debug("Entering firstVerifyCase().");
  const childProcess = require('child_process');
  const path = require('path');
  const program = '(' + function (root) {
    const nodeCrypto = require('crypto');
    const biscuit = require(root + '/gnap/token_biscuit');
    const pair = nodeCrypto.generateKeyPairSync('ed25519');
    const now = Math.floor(Date.now() / 1000);
    (async function () {
      const minted = await biscuit.mint({ jti: 'first', iss:
        'https://as.example/gnap', sub: null, aud: ['rs-b'],
        instanceId: 'c', access: ['x'], flags: ['bearer'], cnf: null,
        iat: now, nbf: null, exp: now + 300, label: null, act: null },
                                        { privateKey: pair.privateKey });
      const v = await biscuit.verify(minted.value,
                                     { publicKey: pair.publicKey }, {});
      process.stdout.write(JSON.stringify({ ok: v.ok,
                                            code: v.errorCode || '' }));
      process.exit(0);
    })().catch(function (e) {
      process.stdout.write(JSON.stringify({ ok: false, code: String(e) }));
      process.exit(0);
    });
  }.toString() + ')(' + JSON.stringify(path.join(__dirname, '..')) + ')';
  const refused = [];
  for (let i = 0; i < 25; i++) {
    const out = childProcess.spawnSync(process.execPath, ['-e', program],
      { encoding: 'utf8', timeout: 60000,
        env: Object.assign({}, process.env, { LOG_LEVEL: 'fatal' }) });
    let answer = null;
    try {
      answer = JSON.parse(String(out.stdout || '').trim().split('\n').pop());
    } catch (e) {
      log.debug("Caught in firstVerifyCase(): " + ((e && e.message) || e));
      // No answer: recorded as a refusal, with stderr.
      answer = { ok: false, code: String(out.stderr || '').slice(-300) };
    }
    if (!answer.ok) {
      refused.push(i + ': ' + answer.code);
    }
  }
  t.check(!refused.length, 'biscuit: the FIRST verification in each of ' +
          'twenty-five fresh processes, of a token with an audience, is ' +
          'accepted (the run clock is primed at load, #432)',
          refused.join('; '));
  log.debug("Leaving firstVerifyCase().");
}

async function run(t) {
  log.debug("Entering run().");
  firstVerifyCase(t);
  accessCases(t);
  const started = Date.now();
  await macaroonCases(t);
  await biscuitCases(t);
  await zcapCases(t);
  await jwtCases(t);
  t.log.info('five formats in ' + (Date.now() - started) + 'ms');
  log.debug("Leaving run().");
}

module.exports = {
  name: 'gnap_token_formats',
  describe: 'GNAP macaroon, biscuit and zcap token formats round-trip the ' +
            'RFC 9767 model and refuse what they must',
  run: run
};
