// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: refresh_token_encryption.js
//
// ===========================================================================
// EVERY REFRESH TOKEN IS A SIGNED JWT ENCRYPTED TO ITS OWN REALM (2026-09-12).
//
// `oauth-oidc/refresh_token_crypto.ts` argues the design. What is held here:
//
//   1. the settings table's enum lists ARE `common/crypto.js`'s JWE tables —
//      `config.js` cannot require that module, so they are written out twice
//      and this is what stops the copy drifting;
//   2. every (alg, enc) pair the JWE module implements seals and opens —
//      sixteen key management algorithms by six content encryptions — as a
//      nested JWT naming the realm key it used;
//   3. the refusals, each with its code: an unencrypted refresh token, a
//      tampered one, one sealed under ANOTHER realm's keys, and a JWE whose
//      content is not a signed JWT;
//   4. a change of algorithm strands no token already issued;
//   5. the keys travel: serialised and restored with the key set, counted by
//      the enrichment rule, and backfilled into a set written before them;
//   6. THE ENDPOINTS, in a child process on an ephemeral port: the token
//      endpoint hands out a JWE, the refresh grant redeems it, introspection
//      and revocation read it, the SIGNED JWT inside it is refused on its own
//      at both, and a token minted in one realm is refused in another;
//      a named authorization server's own alg and enc seal its tokens
//      (#2712);
//   7. the CNSA 1.0 defaults (A256KW, A256GCM, RSA 3072, P-384, #2712), and
//      a realm whose keys were made under the old ones (2048, P-256) still
//      opening its tokens after the move and after a rotation.
//
// **SECTION 6 IS IN A CHILD** for `tests/oauth_oid4vc_hardcoded.js`'s reason:
// loading the whole protocol stack into `run.js`'s one process builds a
// certificate authority and registers every route on the shared app, which
// changes what later files see.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

// This file's own logger, for the Entering/Leaving lines and the handled
// exceptions the code style asks for. Its level is LOG_LEVEL, which is also
// what the harness's assertion logger reads.
const log = require('bunyan').createLogger({ name: 'refresh_token_encryption',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

const ROOT = path.join(__dirname, '..');

const config = require('../common/config');
const stsCrypto = require('../common/crypto');
const errorCodes = require('../common/error_codes');
const realms = require('../common/realms');
const helpers = require('../common/helpers');
const keystore = require('../common/keystore');
const rt = require('../oauth-oidc/refresh_token_crypto');

// A structurally valid JWS — the module encrypts and decrypts bytes and never
// verifies, so a real signature is not what these sections are about.
const INNER = [Buffer.from('{"alg":"RS256","typ":"JWT"}').toString('base64url'),
               Buffer.from('{"jti":"rt-probe","typ":"Refresh"}')
                     .toString('base64url'),
               'c2lnbmF0dXJl'].join('.');

function headerOf(compact) {
  log.debug("Entering headerOf().");
  log.debug("Leaving headerOf().");
  return JSON.parse(Buffer.from(String(compact).split('.')[0], 'base64url')
                          .toString('utf8'));
}

function codeThrown(fn) {
  log.debug("Entering codeThrown().");
  try {
    fn();
    log.debug("Leaving codeThrown().");
    return '(nothing thrown)';
  } catch (e) {
    log.debug("Leaving codeThrown().");
    return errorCodes.codeOf(e) || ('(uncoded: ' + e.message + ')');
  }
}

function settingRow(key) {
  log.debug("Entering settingRow().");
  log.debug("Leaving settingRow().");
  return config.SETTINGS.filter(function (row) {
    return row.key === key;
  })[0] || null;
}

function childMain() {
  /* eslint-disable no-console */
  const ROOT_DIR = process.env.RT_ROOT;
  const OUT = process.env.RT_OUT;
  const http = require('http');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }

  function post(port, urlPath, form) {
    return new Promise(function (resolve) {
      const body = new URLSearchParams(form).toString();
      const req = http.request({ host: '127.0.0.1', port: port, path: urlPath,
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded',
                   'content-length': Buffer.byteLength(body) } }, function (
                       res) {
        let text = '';
        res.on('data', function (c) { text += c; });
        res.on('end', function () {
          let json = null;
          let parseError = null;
          try {
            json = JSON.parse(text);
          } catch (e) {
            // Not JSON; the raw text is kept for the detail, and so is the
            // reason. This runs in a `node -e` child with no logger, so the
            // reason travels on the result.
            parseError = e.message;
            json = null;
          }
          resolve({ status: res.statusCode, text: text, json: json,
                    parseError: parseError });
        });
      });
      req.end(body);
    });
  }

  (async function () {
    require(ROOT_DIR + '/common/protocol_stack');
    const app = require(ROOT_DIR + '/common/app');
    const realmsMod = require(ROOT_DIR + '/common/realms');
    const ldap = require(ROOT_DIR + '/ldap/ldap_server');
    const applications = require(ROOT_DIR + '/common/applications');
    const server = http.createServer(app);
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const port = server.address().port;
    const client = { client_id: 'rt-client',
                     client_secret: 'rt-client-secret-0123456789' };
    const registration = { identifier: 'rt-client', protocols: ['oauth2'],
      fields: { oauthClientId: 'rt-client',
                oauthClientSecret: client.client_secret,
                oauthTokenEndpointAuthMethod: 'client_secret_post',
                oauthGrantType: ['password', 'refresh_token'] } };
    ldap.createUser('rt-alice', { invent: false });
    applications.createApplication(registration);
    realmsMod.create({ id: 'rtrealm' });
    realmsMod.run(realmsMod.get('rtrealm'), function () {
      ldap.createUser('rt-alice', { invent: false });
      applications.createApplication(registration);
    });

    const issue = function (prefix) {
      return post(port, prefix + '/oauth2/token', Object.assign({
        grant_type: 'password', username: 'rt-alice', password: 'anything',
        scope: 'openid offline_access' }, client));
    };

    let r = await issue('');
    const refresh = r.json && r.json.refresh_token;
    note(r.status === HttpStatus.OK && typeof refresh === 'string' &&
         refresh.split('.').length === 5,
         '6a. the token endpoint hands out a refresh token that is a ' +
         'five-part JWE',
         r.status + ' ' + String(refresh).split('.').length + ' part(s)');
    note(r.json && String(r.json.access_token || '').split('.').length === 3,
         '6b. and the access token beside it is still a plain JWS',
         String(r.json && r.json.access_token).split('.').length);

    const ins = await post(port, '/oauth2/introspect', { token: refresh });
    note(ins.json && ins.json.active === true &&
         ins.json.token_type === 'refresh_token' &&
         ins.json.username === 'rt-alice',
         '6c. introspection opens it: active, a refresh_token, for the right ' +
         'person',
         ins.text.slice(0, 200));

    const inner = require(ROOT_DIR + '/oauth-oidc/refresh_token_crypto').open(
        refresh);
    const plain = await post(port, '/oauth2/token', Object.assign({
      grant_type: 'refresh_token', refresh_token: inner }, client));
    note(plain.status === HttpStatus.BAD_REQUEST && plain.json &&
         plain.json.error === 'invalid_grant',
         '6d. the SIGNED JWT inside it, presented on its own, is refused as ' +
         'invalid_grant',
         plain.status + ' ' + plain.text.slice(0, 200));
    const plainIns = await post(port, '/oauth2/introspect', { token: inner });
    note(plainIns.json && plainIns.json.active === false,
         '6e. and introspection calls that unencrypted refresh token inactive',
         plainIns.text.slice(0, 120));

    const redeemed = await post(port, '/oauth2/token', Object.assign({
      grant_type: 'refresh_token', refresh_token: refresh }, client));
    const next = redeemed.json && redeemed.json.refresh_token;
    note(redeemed.status === HttpStatus.OK && redeemed.json && redeemed.json
      .access_token,
         '6f. the refresh grant decrypts it and issues', redeemed.status + ' ' +
         redeemed.text.slice(0, 160));
    note(typeof next === 'string' && next.split('.').length === 5 &&
         next !== refresh,
         '6g. and the refresh token it hands back is encrypted too',
         String(next).split('.').length + ' part(s)');

    const tampered = refresh.split('.');
    tampered[3] = Buffer.from('not the ciphertext at all')
                        .toString('base64url');
    const bad = await post(port, '/oauth2/token', Object.assign({
      grant_type: 'refresh_token', refresh_token: tampered.join('.') },
                                                                client));
    note(bad.status === HttpStatus.BAD_REQUEST && bad.json && bad.json
      .error === 'invalid_grant',
         '6h. a tampered refresh token is invalid_grant',
         bad.status + ' ' + bad.text.slice(0, 160));

    const other = await issue('/realm/rtrealm');
    const otherRefresh = other.json && other.json.refresh_token;
    const across = await post(port, '/oauth2/token', Object.assign({
      grant_type: 'refresh_token', refresh_token: otherRefresh }, client));
    note(other.status === HttpStatus.OK && typeof otherRefresh === 'string' &&
         across.status === HttpStatus.BAD_REQUEST &&
         across.json && across.json.error === 'invalid_grant',
         '6i. a refresh token minted in another realm does not open in this ' +
         'one',
         other.status + ' / ' + across.status + ' ' +
         across.text.slice(0, 160));
    const home = await post(port, '/realm/rtrealm/oauth2/token', Object.assign({
      grant_type: 'refresh_token', refresh_token: otherRefresh }, client));
    note(home.status === HttpStatus.OK,
         '6j. while it redeems in the realm that minted it',
         home.status + ' ' + home.text.slice(0, 160));

    if (next) {
      await post(port, '/oauth2/revoke', { token: next });
      const revoked = await post(port, '/oauth2/token', Object.assign({
        grant_type: 'refresh_token', refresh_token: next }, client));
      note(revoked.status === HttpStatus.BAD_REQUEST,
           '6k. revocation reads an encrypted refresh token: once revoked it ' +
           'no longer redeems',
           revoked.status + ' ' + revoked.text.slice(0, 160));
    }

    // A NAMED AUTHORIZATION SERVER'S OWN JWE (#2712): its two members
    // refuse what the realm settings do not offer, each under its own code,
    // and seal its refresh tokens when set; removing them follows the realm.
    const servers = require(ROOT_DIR + '/oauth-oidc/authorization_servers');
    const codes = require(ROOT_DIR + '/common/error_codes');
    servers.create({ id: 'rt-named' });
    const badAlg = servers.setMember('rt-named',
      'refresh_token_encryption_alg', 'PBES2-HS256+A128KW');
    const badEnc = servers.setMember('rt-named',
      'refresh_token_encryption_enc', 'A512GCM');
    note(badAlg.ok === false && codes.codeOf(badAlg) === 'STS-ADMIN-1130' &&
         badEnc.ok === false && codes.codeOf(badEnc) === 'STS-ADMIN-1131',
         '6l. a named server\'s refresh_token_encryption_alg and _enc refuse ' +
         'a value the realm settings do not offer (STS-ADMIN-1130, -1131)',
         JSON.stringify([badAlg, badEnc]).slice(0, 300));
    const okAlg = servers.setMember('rt-named',
      'refresh_token_encryption_alg', 'ECDH-ES+A256KW');
    const okEnc = servers.setMember('rt-named',
      'refresh_token_encryption_enc', 'A192GCM');
    const named = await issue('/rt-named');
    const namedRefresh = named.json && named.json.refresh_token;
    const namedHeader = namedRefresh ? JSON.parse(Buffer.from(
      namedRefresh.split('.')[0], 'base64url').toString('utf8')) : {};
    note(okAlg.ok && okEnc.ok && named.status === HttpStatus.OK &&
         namedHeader.alg === 'ECDH-ES+A256KW' && namedHeader.enc === 'A192GCM',
         '6m. a named server\'s refresh tokens are sealed under its own alg ' +
         'and enc',
         named.status + ' ' + JSON.stringify(namedHeader));
    const namedRedeemed = await post(port, '/rt-named/oauth2/token',
      Object.assign({ grant_type: 'refresh_token',
                      refresh_token: namedRefresh }, client));
    note(namedRedeemed.status === HttpStatus.OK,
         '6n. and redeem there', namedRedeemed.status + ' ' +
         namedRedeemed.text.slice(0, 160));
    servers.resetMember('rt-named', 'refresh_token_encryption_alg');
    servers.resetMember('rt-named', 'refresh_token_encryption_enc');
    const followed = await issue('/rt-named');
    const followedHeader = followed.json && followed.json.refresh_token
      ? JSON.parse(Buffer.from(followed.json.refresh_token.split('.')[0],
                               'base64url').toString('utf8')) : {};
    const stillOpens = await post(port, '/rt-named/oauth2/token',
      Object.assign({ grant_type: 'refresh_token',
                      refresh_token: namedRedeemed.json &&
                        namedRedeemed.json.refresh_token }, client));
    note(followedHeader.alg === 'A256KW' && followedHeader.enc === 'A256GCM' &&
         stillOpens.status === HttpStatus.OK,
         '6o. with the members reset it follows the realm (A256KW / ' +
         'A256GCM), and a token sealed under its old choice still redeems',
         JSON.stringify(followedHeader) + ' / ' + stillOpens.status);

    server.close();
    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    findings.push({ ok: false, what: 'the endpoint half threw',
                    detail: e.stack });
    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

function run(t) {
  log.debug("Entering run().");
  // -------------------------------------------------------------------------
  t.log.info('=== 1. the settings table is the JWE module\'s table ===');
  const algRow = settingRow('oauth2.refreshTokenEncryptionAlg');
  const encRow = settingRow('oauth2.refreshTokenEncryptionEnc');
  t.check(!!algRow &&
          JSON.stringify((algRow.enumValues || []).slice().sort()) ===
          JSON.stringify(stsCrypto.JWE_ALGS.filter(function (alg) {
            return !/^PBES2-/.test(alg);
          }).sort()),
          'oauth2.refreshTokenEncryptionAlg offers exactly ' +
          'common/crypto.js\'s JWE_ALGS but PBES2 (11.4.4)',
          JSON.stringify(algRow && algRow.enumValues));
  t.check(!!encRow &&
          JSON.stringify((encRow.enumValues || []).slice().sort()) ===
          JSON.stringify(Object.keys(stsCrypto.JWE_ENCS).sort()),
          'oauth2.refreshTokenEncryptionEnc offers exactly ' +
          'common/crypto.js\'s JWE_ENCS',
          JSON.stringify(encRow && encRow.enumValues));

  // -------------------------------------------------------------------------
  t.log.info('=== 2. every algorithm pair seals and opens ===');
  const keys = helpers.refreshTokenKeysFor();
  const failures = [];
  const kidsWrong = [];
  // Every JWE alg but PBES2, which refresh tokens do not use (11.4.4).
  const SEALING_ALGS = stsCrypto.JWE_ALGS.filter(function (alg) {
    return !/^PBES2-/.test(alg);
  });
  SEALING_ALGS.forEach(function (alg) {
    Object.keys(stsCrypto.JWE_ENCS).forEach(function (enc) {
      try {
        const sealed = rt.seal(INNER, null, { alg: alg, enc: enc });
        const header = headerOf(sealed);
        const kind = rt.kindOf(alg);
        // An ML-KEM or HPKE alg (#82) seals to a key pair derived from the
        // realm's secret, named by the secret's kid and the alg; an HPKE
        // Integrated alg carries no `enc` at all.
        const expectedKid = kind === 'secret' ? keys.secretKid :
                            kind === 'kem' ? rt.kemKeyFor(keys, alg)
                              .publicJwk.kid :
                            keys[kind].publicJwk.kid;
        const expectedEnc = stsCrypto.isIntegratedJweAlg(alg) ? undefined
          : enc;
        if (header.alg !== alg || header.enc !== expectedEnc ||
            header.cty !== 'JWT' || header.kid !== expectedKid) {
          kidsWrong.push(alg + '/' + enc + ' ' + JSON.stringify(header));
        }
        if (rt.open(sealed) !== INNER) {
          failures.push(alg + '/' + enc + ' opened to something else');
        }
      } catch (e) {
        failures.push(alg + '/' + enc + ': ' + e.message);
      }
    });
  });
  t.check(!failures.length, 'all ' + SEALING_ALGS.length * 6 + ' (alg, ' +
          'enc) pairs round-trip', failures.slice(0, 8).join('; '));
  t.check(!kidsWrong.length, 'and every JWE is a nested JWT (cty JWT) naming ' +
          'the realm key of the right kind', kidsWrong.slice(0, 4).join('; '));
  t.check(rt.symmetricBytes('A128KW', 'A256GCM') === 16 &&
          rt.symmetricBytes('A256GCMKW', 'A128GCM') === 32 &&
          rt.symmetricBytes('dir', 'A256CBC-HS512') === 64 &&
          rt.symmetricBytes('dir', 'A128GCM') === 16,
          'a symmetric key is derived at exactly the size its algorithm needs');
  // NO TWO ALGORITHMS SHARE KEY BYTES — and the pairs chosen are the ones that
  // would: HKDF's output at 16 bytes is the PREFIX of its output at 32 under
  // the same info, so a derivation that left the algorithm out of `info` would
  // hand A128KW the first half of A256KW's key. It survived a mutation round
  // before this assertion existed.
  const k = function (alg, enc) {
    log.debug("Entering k().");
    log.debug("Leaving k().");
    return rt.symmetricKeyFor(keys.secret, alg, enc).toString('hex');
  };
  t.check(k('A128KW', 'A128GCM') !== k('A128GCMKW', 'A128GCM') &&
          k('A128KW', 'A128GCM') !== k('dir', 'A128GCM') &&
          k('A256KW', 'A256GCM').indexOf(k('A128KW', 'A256GCM')) !== 0 &&
          k('A256KW', 'A128GCM') !== k('A256KW', 'A256GCM'),
          'no two (alg, enc) pairs derive the same key, or one key the ' +
          'prefix of another');

  // -------------------------------------------------------------------------
  t.log.info('=== 3. the refusals ===');
  t.equal(codeThrown(function () { rt.open(INNER); }), 'STS-OAUTH-0237',
          'an unencrypted refresh token is refused');
  t.equal(codeThrown(function () { rt.open('not.a.token.at.all.really'); }),
          'STS-OAUTH-0238',
          'something that is not a JWE is refused');
  const sealed = rt.seal(INNER);
  const parts = sealed.split('.');
  parts[3] = Buffer.from('tampered ciphertext').toString('base64url');
  t.equal(codeThrown(function () { rt.open(parts.join('.')); }),
          'STS-OAUTH-0238',
          'a tampered refresh token is refused');
  // A256KW BY DEFAULT (2026-10-21, #820), and a token sealed under the old
  // default, RSA-OAEP-256, still opens: open() reads each token's own alg.
  const byDefault = rt.seal(INNER);
  const defaultAlg = JSON.parse(Buffer.from(byDefault.split('.')[0],
                                            'base64url').toString('utf8')).alg;
  t.equal(defaultAlg, 'A256KW', 'a refresh token is sealed under A256KW by ' +
          'default');
  const underRsa = rt.seal(INNER, undefined, { alg: 'RSA-OAEP-256',
                                               enc: 'A256GCM' });
  t.check(rt.open(underRsa) === INNER,
          'and one sealed under RSA-OAEP-256 before the change still opens');
  const notJwt = stsCrypto.encryptJweCompact('just some text', {
    alg: 'RSA-OAEP-256', enc: 'A256GCM', cty: 'JWT', jwk: keys.rsa.publicJwk });
  t.equal(codeThrown(function () { rt.open(notJwt); }), 'STS-OAUTH-0239',
          'a JWE whose content is not a signed JWT is refused');

  const realmA = 'rt-a-' + Date.now().toString(36);
  const realmB = 'rt-b-' + Date.now().toString(36);
  realms.create({ id: realmA });
  realms.create({ id: realmB });
  try {
    const setA = helpers.stsKeysFor.of(realmA);
    const setB = helpers.stsKeysFor.of(realmB);
    const kA = helpers.refreshTokenKeysFor(setA);
    const kB = helpers.refreshTokenKeysFor(setB);
    t.check(kA.rsa.publicJwk.kid !== kB.rsa.publicJwk.kid &&
            kA.ec.publicJwk.kid !== kB.ec.publicJwk.kid &&
            kA.secretKid !== kB.secretKid &&
            !Buffer.from(kA.secret).equals(Buffer.from(kB.secret)),
            'two realms hold different RSA keys, EC keys and secrets',
            [kA.rsa.publicJwk.kid, kB.rsa.publicJwk.kid].join(' / '));
    ['RSA-OAEP-256', 'ECDH-ES+A256KW', 'A256GCMKW', 'dir', 'A256KW']
      .forEach(function (alg) {
        const inA = rt.seal(INNER, setA, { alg: alg, enc: 'A256GCM' });
        t.equal(codeThrown(function () { rt.open(inA, setB); }),
                'STS-OAUTH-0238',
                alg + ': a token sealed in one realm does not open in another');
        t.check(rt.open(inA, setA) === INNER, alg + ': and opens in its own');
      });

    t.equal(codeThrown(function () {
      rt.seal(INNER, setA, { alg: 'PBES2-HS256+A128KW', enc: 'A256GCM' });
    }), 'STS-OAUTH-0240',
    'PBES2 is not a refresh-token algorithm: the secret is random, and ' +
    'stretching it would cost a PBKDF2 run at every refresh (11.4.4)');

    // -----------------------------------------------------------------------
    t.log.info('=== 5. the keys travel with the set ===');
    const blob = keystore.serialise(setA);
    t.check(!!(blob.refreshTokenEncKeys && blob.refreshTokenEncKeys.rsa &&
               /PRIVATE KEY/.test(blob.refreshTokenEncKeys.rsa.privateKeyPem) &&
               blob.refreshTokenEncKeys.secret),
            'the serialised set carries the refresh-token keys, secret ' +
            'included');
    const restored = keystore.deserialise(JSON.parse(JSON.stringify(blob)));
    t.check(!!restored.refreshTokenEncKeys &&
            restored.refreshTokenEncKeys.rsa.publicJwk.kid === kA.rsa.publicJwk.kid &&
            Buffer.from(restored.refreshTokenEncKeys.secret)
                  .equals(Buffer.from(kA.secret)),
            'and come back through JSON with the same kid and the same ' +
            'secret bytes');
    const viaRestored = rt.seal(INNER, setA,
                                { alg: 'A128KW', enc: 'A128CBC-HS256' });
    t.check(rt.open(viaRestored,
                    { realm: realmA,
                      refreshTokenEncKeys:
                        restored.refreshTokenEncKeys }) === INNER,
            'a token sealed before a restore opens with the restored keys');
    const without = Object.assign({}, blob, { refreshTokenEncKeys: null });
    t.check(keystore.enriches(blob, without) === true &&
            keystore.enriches(without, blob) === false,
            'the enrichment rule counts the refresh-token keys: a set ' +
            'gaining them enriches, losing them does not');
    // A realm NOBODY has made keys for, so the backfill takes its generating
    // branch rather than finding keys a process already holds — the first
    // version used realmB and passed with the assignment deleted.
    const legacy = { realm: 'rt-never-' + Date.now().toString(36),
                     certB64: 'x' };
    const backfilled = helpers.refreshTokenKeysFor(legacy);
    t.check(!!(backfilled && backfilled.rsa &&
               legacy.refreshTokenEncKeys === backfilled),
            'a key set written before the keys existed is backfilled');
  } finally {
    realms.remove(realmA);
    realms.remove(realmB);
  }

  // -------------------------------------------------------------------------
  t.log.info('=== 4. a change of algorithm strands nothing ===');
  const before = rt.seal(INNER);
  config.setOverride('oauth2.refreshTokenEncryptionAlg', 'A256KW');
  config.setOverride('oauth2.refreshTokenEncryptionEnc', 'A128CBC-HS256');
  try {
    const after = rt.seal(INNER);
    t.equal(headerOf(after).alg + '/' + headerOf(after).enc,
            'A256KW/A128CBC-HS256',
            'a new token is sealed under the new setting');
    t.check(rt.open(before) === INNER,
            'and a token sealed under the old one still opens');
  } finally {
    config.clearOverride('oauth2.refreshTokenEncryptionAlg');
    config.clearOverride('oauth2.refreshTokenEncryptionEnc');
  }

  // -------------------------------------------------------------------------
  t.log.info('=== 7. the CNSA 1.0 defaults, and keys made before them ===');
  // rcbj, 2026-12-12 (#2712): the JWE defaults follow CNSA 1.0 — AES-256,
  // RSA 3072 or larger, ECDH on P-384 — in EVERY mode, and stay classical.
  const row = function (key) {
    log.debug("Entering row().");
    log.debug("Leaving row().");
    return settingRow(key) || {};
  };
  t.equal([row('oauth2.refreshTokenEncryptionAlg').dflt,
           row('oauth2.refreshTokenEncryptionEnc').dflt,
           row('oauth2.refreshTokenEncryptionKeyBits').dflt,
           row('oauth2.refreshTokenEncryptionCurve').dflt].join(' '),
          'A256KW A256GCM 3072 P-384',
          '7a. the four defaults are CNSA 1.0\'s, as literals (no ' +
          'development-mode weakening)');
  t.check(row('oauth2.refreshTokenEncryptionKeyBits').min === 2048 &&
          (row('oauth2.refreshTokenEncryptionCurve').enumValues || [])
            .indexOf('P-256') >= 0 &&
          /below/.test(row('oauth2.refreshTokenEncryptionKeyBits')
                         .description) &&
          /below/.test(row('oauth2.refreshTokenEncryptionCurve').description),
          '7b. 2048 and P-256 stay selectable, and each description says ' +
          'they are below CNSA 1.0');
  t.check(!/^(ML-KEM|HPKE)/.test(String(config.value(
            'oauth2.refreshTokenEncryptionAlg'))),
          '7c. the default is not post-quantum or hybrid');
  const jwkBits = function (jwk) {
    log.debug("Entering jwkBits().");
    log.debug("Leaving jwkBits().");
    return Buffer.from(String(jwk.n || ''), 'base64url').length * 8;
  };
  const fresh = helpers.makeRefreshTokenEncryptionKeys();
  t.equal(jwkBits(fresh.rsa.publicJwk) + ' ' + fresh.ec.publicJwk.crv,
          '3072 P-384', '7d. a key set made now holds RSA 3072 and EC P-384');

  // A REALM WHOSE KEYS WERE MADE UNDER THE OLD DEFAULTS (2048, P-256): its
  // tokens still open after the settings move, because nothing remakes a
  // key that exists, and after a ROTATION, because the set it replaces is
  // retired and still opens what it sealed.
  const realmOld = 'rt-old-' + Date.now().toString(36);
  config.setOverride('oauth2.refreshTokenEncryptionKeyBits', '2048');
  config.setOverride('oauth2.refreshTokenEncryptionCurve', 'P-256');
  let oldSealed = [];
  let oldKeys = null;
  try {
    realms.create({ id: realmOld });
    oldKeys = helpers.refreshTokenKeysFor(helpers.stsKeysFor.of(realmOld));
    oldSealed = ['RSA-OAEP-256', 'ECDH-ES', 'ECDH-ES+A256KW', 'A256KW']
      .map(function (alg) {
        return rt.seal(INNER, helpers.stsKeysFor.of(realmOld),
                       { alg: alg, enc: 'A256GCM' });
      });
  } finally {
    config.clearOverride('oauth2.refreshTokenEncryptionKeyBits');
    config.clearOverride('oauth2.refreshTokenEncryptionCurve');
  }
  try {
    t.equal(jwkBits(oldKeys.rsa.publicJwk) + ' ' + oldKeys.ec.publicJwk.crv,
            '2048 P-256', '7e. the old realm\'s keys were made under the ' +
            'old defaults');
    const now = helpers.refreshTokenKeysFor(helpers.stsKeysFor.of(realmOld));
    t.check(now.rsa.publicJwk.kid === oldKeys.rsa.publicJwk.kid &&
            now.ec.publicJwk.kid === oldKeys.ec.publicJwk.kid,
            '7f. moving the defaults remakes no key the realm holds');
    const openAll = function () {
      log.debug("Entering openAll().");
      const out = oldSealed.map(function (one) {
        try {
          return rt.open(one, helpers.stsKeysFor.of(realmOld)) === INNER;
        } catch (e) {
          log.debug("Caught in openAll(): " + ((e && e.message) || e));
          return e.message;
        }
      });
      log.debug("Leaving openAll().");
      return out;
    };
    t.equal(JSON.stringify(openAll()), '[true,true,true,true]',
            '7g. and every token sealed under them still opens');
    const turned = helpers.rotateRefreshTokenKeys(realmOld, 3600 * 1000,
                                                  '#2712 test');
    const after = helpers.refreshTokenKeysFor(helpers.stsKeysFor.of(realmOld));
    t.check(turned.ok && jwkBits(after.rsa.publicJwk) === 3072 &&
            after.ec.publicJwk.crv === 'P-384' &&
            after.rsa.publicJwk.kid !== oldKeys.rsa.publicJwk.kid,
            '7h. a rotation makes the realm a CNSA 1.0 set (RSA 3072, P-384)',
            JSON.stringify(turned) + ' ' + jwkBits(after.rsa.publicJwk) +
            ' ' + after.ec.publicJwk.crv);
    t.equal(JSON.stringify(openAll()), '[true,true,true,true]',
            '7i. and a token sealed under the retired 2048 / P-256 set ' +
            'still opens at refresh, under every kind of key');
    const sealedNow = rt.seal(INNER, helpers.stsKeysFor.of(realmOld),
                              { alg: 'ECDH-ES', enc: 'A256GCM' });
    t.check(headerOf(sealedNow).kid === after.ec.publicJwk.kid &&
            rt.open(sealedNow, helpers.stsKeysFor.of(realmOld)) === INNER,
            '7j. while a new one is sealed under the new P-384 key');
  } finally {
    realms.remove(realmOld);
  }

  // -------------------------------------------------------------------------
  t.log.info('=== 6. the endpoints, in a child process ===');
  const out = path.join(os.tmpdir(), 'rt-enc-' + process.pid + '-' +
                        require('crypto').randomBytes(8).toString('hex') +
                        '.json');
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
      env: Object.assign(clean,
                         { LOG_LEVEL: 'fatal', RT_ROOT: ROOT, RT_OUT: out }),
      encoding: 'utf8', timeout: 180000, cwd: ROOT
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    // No report: the child died before writing one; reported below.
    findings = null;
  }
  try {
    fs.unlinkSync(out);
  } catch (e) {
    // Never written, which the read above has already reported.
    log.debug("Caught in run(): " + ((e && e.message) || e));
  }
  if (!t.check(Array.isArray(findings), 'the child process reported its ' +
                                        'findings',
               'exit ' + result.status + ' ' +
               String(result.stderr || '').slice(-800))) {
    log.debug("Leaving run().");
    return;
  }
  findings.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  log.debug("Leaving run().");
}

module.exports = {
  name: 'refresh_token_encryption',
  describe: 'refresh tokens are signed JWTs encrypted to their own realm, ' +
            'under every JWE algorithm, and every reader decrypts first',
  run: run
};
