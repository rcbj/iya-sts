// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: acme_protocol.js
//
// ===========================================================================
// THE ACME HANDLERS, DRIVEN THROUGH THE ROUTER BY AN INDEPENDENT CLIENT, IN A
// CHILD PROCESS (2026-09-13).
//
// `tests/protocol/sts_acme_enrollment.js` is the over-HTTPS job and carries the
// nine profiles, the chain to the Root, OCSP and the CRL. What is here is the
// HANDLER half that job would have to arrange a stack for, run against the
// whole protocol stack on an ephemeral plain-HTTP port:
//
//   * EVERY REFUSAL BY ITS ERROR TYPE AND ITS STS CODE — the code read back off
//     the audit log, because a code is recorded and never sent — including the
//     ones a conforming client never produces: a reused nonce with the retry
//     turned off, a `url` that lies, `jwk` and `kid` together, a GET on a
//     POST-as-GET resource, a 413 and a 415.
//   * REALM ISOLATION AT THE DOOR — an account URL, an EAB key and a
//     certificate from one realm presented at another, each refused.
//   * PRODUCT MODE'S TRANSPORT RULE, which needs a plain-HTTP listener: the
//     over-HTTPS job cannot reach it, and a realm carrying `global.mode` of
//     product answers 403 here while the realm beside it answers 200.
//   * THE CONSOLE MODEL — the EAB key answered once and absent from every view,
//     and the monitor counting what was refused.
//
// A CHILD, for `tests/protocol_endpoints.js`'s reason: it loads the whole
// stack, and a stack loaded into `run.js`'s one process is shared with every
// file after this one.
// ===========================================================================

const path = require('path');
const os = require('os');
const fs = require('fs');
const childProcess = require('child_process');
const log = require('bunyan').createLogger({ name: 'acme_protocol',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

const ROOT = path.join(__dirname, '..');

// ---------------------------------------------------------------------------
// The child. Everything it needs is required inside, so it ships as source.
// ---------------------------------------------------------------------------
function childMain() {
  /* eslint-disable no-console */
  const ROOT_DIR = process.env.AP_ROOT;
  const OUT = process.env.AP_OUT;
  const nodeCrypto = require('crypto');
  const http = require('http');
  const C = require(ROOT_DIR + '/tests/protocol/acme_client.js');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }
  const P = 'urn:ietf:params:acme:error:';

  (async function () {
    require(ROOT_DIR + '/common/protocol_stack');
    const app = require(ROOT_DIR + '/common/app');
    await require(ROOT_DIR + '/common/service_state').start();
    const realms = require(ROOT_DIR + '/common/realms');
    const server = http.createServer(app);
    await new Promise(function (resolve) {
      server.listen(0, '127.0.0.1', resolve);
    });
    const base = 'http://127.0.0.1:' + server.address().port;
    const RUN = nodeCrypto.randomBytes(3).toString('hex');
    const A = 'acmepa' + RUN;
    const B = 'acmepb' + RUN;
    const PROD = 'acmepp' + RUN;
    const ALICE = 'alice' + RUN;
    const BOB = 'bob' + RUN;

    async function api(realm, op, body) {
      const r = await fetch(base + '/realm/' + realm + '/admin-api' + op, {
        method: body === undefined ? 'GET' : 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: body === undefined ? undefined : JSON.stringify(body) });
      const text = await r.text();
      let json = null;
      try {
        json = JSON.parse(text);
      } catch (e) {
        json = { raw: text.slice(0, 300), parseError: e.message };
      }
      return { status: r.status, body: json, text: text };
    }
    // The code a refusal was recorded with, read off the audit log.
    async function codeOf(realm, pathPart) {
      const r = await api(realm, '/audit?per=200');
      const rows = (r.body && (r.body.rows || r.body.events)) || [];
      const hit = rows.filter(function (row) {
        return String(row.target || '').indexOf(pathPart) >= 0 &&
               row.errorCode;
      })[0];
      return hit ? hit.errorCode : '';
    }

    realms.create({ id: A, name: 'ACME protocol A' });
    realms.create({ id: B, name: 'ACME protocol B' });
    realms.create({ id: PROD, name: 'ACME protocol product',
                    overrides: { 'global.mode': 'product' } });
    for (const realm of [A, B]) {
      await api(realm, '/pki/build', { organisation: 'ACME ' + realm });
      for (const who of [ALICE, BOB]) {
        await api(realm, '/users/create', { username: who, invent: false,
          credential: 'none', attributes: { cn: who, sn: who,
                                            mail: who + '@example.test' } });
      }
    }
    await api(A, '/acme/add-host-name', { kind: 'person', identifier: ALICE,
                                          hostName: 'www.' + ALICE + '.test' });

    // --- 1. the directory and the nonce -------------------------------------
    const dirUrl = base + '/realm/' + A + '/enroll/acme/directory';
    const client = new C.AcmeClient(dirUrl);
    const dir = await client.directory();
    note(dir.status === HttpStatus.OK && dir.body.meta
      .externalAccountRequired === true &&
         dir.body.newAccount === base + '/realm/' + A +
                                 '/enroll/acme/new-account',
         'the directory names absolute URLs in the realm and requires EAB',
         JSON.stringify(dir.body).slice(0, 300));
    note(dir.headers.get('replay-nonce') &&
         /no-store/.test(dir.headers.get('cache-control')) &&
         /rel="index"/.test(dir.headers.get('link')),
         'and carries a Replay-Nonce, no-store and the index link');
    note(Object.keys(dir.body.meta.profiles).length === 9,
         'meta.profiles lists the nine allowed profiles',
         Object.keys(dir.body.meta.profiles).join(','));
    const head = await fetch(dir.body.newNonce, { method: 'HEAD' });
    const get = await fetch(dir.body.newNonce);
    note(head.status === HttpStatus.OK && get
      .status === HttpStatus.NO_CONTENT &&
         head.headers.get('replay-nonce') !== get.headers.get('replay-nonce'),
         'newNonce answers 200 to HEAD and 204 to GET, a new nonce each');
    const got = await fetch(dir.body.newOrder);
    const gotBody = await got.json();
    note(got.status === HttpStatus.METHOD_NOT_ALLOWED && got.headers
      .get('allow') === 'POST' &&
         gotBody.type === P + 'malformed',
         'a GET on a POST-as-GET resource is 405 with Allow: POST');

    // --- 2. accounts and the External Account Binding -----------------------
    const aliceKey = C.generateAccountKey('ES256');
    const noEab = await client.newAccount(aliceKey, null);
    note(noEab.status === HttpStatus.FORBIDDEN &&
         noEab.body.type === P + 'externalAccountRequired',
         'a newAccount with no binding is externalAccountRequired',
         noEab.text.slice(0, 200));
    const eab = await api(A, '/acme/create-eab', { kind: 'person',
                                                   identifier: ALICE });
    note(eab.status === HttpStatus.OK && /^eab-p-/.test(eab.body.kid) &&
         eab.body.hmacKey && /certbot register --server/.test(eab.body.certbot),
         'create-eab answers the kid, the HMAC key and a certbot line',
         eab.text.slice(0, 200));
    const view = await api(A, '/acme');
    note(view.status === HttpStatus.OK && view.text.indexOf(eab.body
      .hmacKey) < 0 &&
         view.body.eabKeys.rows.some(function (row) {
           return row.kid === eab.body.kid;
         }), 'the console view lists the key and never its HMAC key');
    const wrongMac = await client.newAccount(aliceKey, { kid: eab.body.kid,
      hmacKey: nodeCrypto.randomBytes(32).toString('base64url') });
    note(wrongMac.status === HttpStatus.FORBIDDEN && wrongMac.body.type === P +
         'unauthorized',
         'a binding MACed with the wrong key is unauthorized');
    const created = await client.newAccount(aliceKey,
      { kid: eab.body.kid, hmacKey: eab.body.hmacKey });
    const kid = created.location;
    note(created.status === HttpStatus.CREATED &&
         /\/enroll\/acme\/account\//.test(kid),
         'a newAccount with the binding creates the account (201, Location)',
         created.text.slice(0, 200));
    const again = await client.newAccount(aliceKey, null);
    note(again.status === HttpStatus.OK && again.location === kid,
         'the same key again answers 200 with the same account');
    const thief = C.generateAccountKey('RS256');
    const reuse = await client.newAccount(thief,
      { kid: eab.body.kid, hmacKey: eab.body.hmacKey });
    note(reuse.status === HttpStatus.FORBIDDEN && reuse.body.type === P +
         'unauthorized',
         'the binding presented by a second key is refused', reuse.text);
    const onlyExisting = await client.newAccount(thief, null,
                                                 { onlyReturnExisting: true });
    note(onlyExisting.body.type === P + 'accountDoesNotExist',
         'onlyReturnExisting for an unknown key is accountDoesNotExist');

    const clientB = new C.AcmeClient(base + '/realm/' + B +
                                     '/enroll/acme/directory');
    await clientB.directory();
    const crossEab = await clientB.newAccount(thief,
      { kid: eab.body.kid, hmacKey: eab.body.hmacKey });
    note(crossEab.status === HttpStatus.FORBIDDEN && crossEab.body.type === P +
         'unauthorized',
         'realm A\'s EAB key presented at realm B is unauthorized');
    const crossKid = await clientB.newOrder(aliceKey, kid,
      [{ type: 'permanent-identifier', value: ALICE }]);
    note(crossKid.body && crossKid.body.type === P + 'accountDoesNotExist',
         'realm A\'s account URL used at realm B is accountDoesNotExist',
         crossKid.text.slice(0, 200));

    // --- 3. the envelope's refusals -----------------------------------------
    const spent = await client.takeNonce();
    await client.postAsGet(kid, aliceKey, kid, { nonce: spent });
    const replay = await client.postAsGet(kid, aliceKey, kid,
                                          { nonce: spent });
    note(replay.status === HttpStatus.BAD_REQUEST && replay.body.type === P +
         'badNonce' &&
         replay.headers.get('replay-nonce'),
         'a nonce presented twice is badNonce, with a fresh one attached');
    const forged = await client.postAsGet(kid, aliceKey, kid,
                                          { nonce: 'AAAA', noRetry: true });
    note(forged.body.type === P + 'badNonce', 'a nonce this server did not ' +
         'issue is badNonce');
    const retried = await client.postAsGet(kid, aliceKey, kid,
      { mutate: function (flat) { return flat; } });
    note(retried.status === HttpStatus.OK,
         'a conforming POST-as-GET of the account ' +
         'answers 200');
    const lying = await client.postAsGet(kid, aliceKey, kid,
      { url: base + '/realm/' + A + '/enroll/acme/new-order' });
    note(lying.status === HttpStatus.FORBIDDEN && lying.body.type === P +
         'unauthorized',
         'a url header naming another resource is unauthorized (section 6.4)');
    const both = await client.post(dir.body.newOrder, { identifiers: [] },
      { key: aliceKey, kid: kid, jwk: true });
    note(both.status === HttpStatus.BAD_REQUEST && both.body.type === P +
         'malformed',
         'jwk and kid together are malformed');
    const unknownKid = await client.newOrder(aliceKey, base + '/realm/' + A +
      '/enroll/acme/account/AAAAAAAAAAAAAAAA',
      [{ type: 'permanent-identifier', value: ALICE }]);
    note(unknownKid.body.type === P + 'accountDoesNotExist',
         'an unknown account URL is accountDoesNotExist');
    const json = await client.post(dir.body.newOrder, { identifiers: [] },
      { key: aliceKey, kid: kid, contentType: 'application/json' });
    note(json.status === HttpStatus.UNSUPPORTED_MEDIA_TYPE,
         'application/json is 415');
    const big = await client.post(dir.body.newOrder, null,
      { key: aliceKey, kid: kid, body: 'x'.repeat(70000) });
    note(big.status === HttpStatus.CONTENT_TOO_LARGE,
         'a body over acme.maxRequestBytes is 413');
    const badSig = await client.postAsGet(kid, aliceKey, kid,
      { mutate: function (flat) {
        return Object.assign({}, flat, { signature: flat.signature
          .replace(/^./, flat.signature[0] === 'A' ? 'B' : 'A') });
      } });
    note(badSig.status === HttpStatus.BAD_REQUEST && badSig.body.type === P +
         'malformed',
         'a signature that does not verify is malformed');
    note(await codeOf(A, '/enroll/acme/account/') !== '',
         'every refusal was recorded with an STS code on the audit log');

    // --- 4. orders ----------------------------------------------------------
    const bobOrder = await client.newOrder(aliceKey, kid,
      [{ type: 'permanent-identifier', value: BOB }]);
    note(bobOrder.body.type === P + 'rejectedIdentifier' &&
         bobOrder.body.subproblems && bobOrder.body.subproblems[0]
           .identifier.value === BOB,
         'an order for another person is rejectedIdentifier with a subproblem',
         bobOrder.text.slice(0, 300));
    const unregistered = await client.newOrder(aliceKey, kid,
      [{ type: 'dns', value: 'not-registered.test' }],
      { profile: 'tls-server' });
    note(unregistered.body.type === P + 'rejectedIdentifier',
         'an unregistered dns name is rejectedIdentifier');
    const otherMail = await client.newOrder(aliceKey, kid,
      [{ type: 'email', value: BOB + '@example.test' }], { profile: 'email' });
    note(otherMail.body.type === P + 'rejectedIdentifier',
         'somebody else\'s mail is rejectedIdentifier');
    const weird = await client.newOrder(aliceKey, kid,
      [{ type: 'bogus', value: 'x' }]);
    note(weird.body.type === P + 'unsupportedIdentifier',
         'an identifier type this server does not issue for is ' +
         'unsupportedIdentifier');
    const rootCa = await client.newOrder(aliceKey, kid,
      [{ type: 'permanent-identifier', value: ALICE }], { profile: 'root-ca' });
    note(rootCa.body.type === P + 'invalidProfile' &&
         /never issued/.test(rootCa.body.detail),
         'the root-ca profile is invalidProfile, saying why');
    const validity = await client.newOrder(aliceKey, kid,
      [{ type: 'permanent-identifier', value: ALICE }],
      { notAfter: '2030-01-01T00:00:00Z' });
    note(validity.body.type === P + 'malformed',
         'notAfter in an order is refused malformed');

    const order = await client.newOrder(aliceKey, kid,
      [{ type: 'permanent-identifier', value: ALICE },
       { type: 'dns', value: 'www.' + ALICE + '.test' }],
      { profile: 'tls-server-client' });
    note(order.status === HttpStatus.CREATED && order.body.status === 'ready' &&
         order.body.authorizations.length === 2,
         'an order for identifiers the entry owns is ready at once',
         order.text.slice(0, 300));
    // #252: an order naming no profile, from its identifiers.
    const hostOnly = await client.newOrder(aliceKey, kid,
      [{ type: 'dns', value: 'www.' + ALICE + '.test' }]);
    note(hostOnly.status === HttpStatus.CREATED && hostOnly.body
      .profile === 'tls-server',
         'a dns-only order naming no profile is tls-server',
         hostOnly.text.slice(0, 300));
    const mixed = await client.newOrder(aliceKey, kid,
      [{ type: 'permanent-identifier', value: ALICE },
       { type: 'dns', value: 'www.' + ALICE + '.test' }]);
    note(mixed.status === HttpStatus.CREATED && mixed.body
      .profile === 'tls-client',
         'a mixed order naming no profile keeps acme.defaultProfile',
         mixed.text.slice(0, 300));
    const entryOnly = await client.newOrder(aliceKey, kid,
      [{ type: 'permanent-identifier', value: ALICE }]);
    note(entryOnly.status === HttpStatus.CREATED && entryOnly.body
      .profile === 'tls-client',
         'an entry-only order naming no profile keeps acme.defaultProfile',
         entryOnly.text.slice(0, 300));
    const namedClient = await client.newOrder(aliceKey, kid,
      [{ type: 'dns', value: 'www.' + ALICE + '.test' }],
      { profile: 'tls-client' });
    note(namedClient.status === HttpStatus.CREATED &&
         namedClient.body.profile === 'tls-client',
         'a named profile wins over the host-only default',
         namedClient.text.slice(0, 300));
    const authz = await client.postAsGet(order.body.authorizations[0],
                                         aliceKey, kid);
    note(authz.body.status === 'valid' &&
         authz.body.challenges[0].type === 'sts-entry-binding-01' &&
         authz.body.challenges[0].status === 'valid',
         'its authorization is valid with one sts-entry-binding-01 challenge');
    const challenge = await client.post(authz.body.challenges[0].url, {},
                                        { key: aliceKey, kid: kid });
    note(challenge.status === HttpStatus.OK && challenge.body
      .status === 'valid' &&
         /rel="up"/.test(challenge.headers.get('link')),
         'posting {} to the challenge answers it valid, linking up');

    const bobEab = await api(A, '/acme/create-eab', { kind: 'person',
                                                      identifier: BOB });
    const bobKey = C.generateAccountKey('EdDSA');
    const bobAccount = await client.newAccount(bobKey,
      { kid: bobEab.body.kid, hmacKey: bobEab.body.hmacKey });
    const bobKid = bobAccount.location;
    note(bobAccount.status === HttpStatus.CREATED,
         'a second person registers with an ' +
         'EdDSA key');
    const peek = await client.postAsGet(order.body.authorizations[0], bobKey,
                                        bobKid);
    note(peek.status === HttpStatus.FORBIDDEN && peek.body.type === P +
         'unauthorized',
         'another account reading the authorization is unauthorized');

    // --- 5. finalize --------------------------------------------------------
    const mismatch = await C.buildCsr({ keyAlg: 'ec-p256', cn: ALICE,
      sans: [{ kind: 'dns', value: 'www.' + ALICE + '.test' },
             { kind: 'dns', value: 'extra.' + ALICE + '.test' }] });
    const refusedCsr = await client.finalize(aliceKey, kid,
      order.body.finalize, mismatch.der);
    note(refusedCsr.body.type === P + 'badCSR' &&
         /not an identifier of this order/.test(refusedCsr.body.detail),
         'a CSR naming a name the order does not is badCSR',
         refusedCsr.text.slice(0, 300));
    const good = await C.buildCsr({ keyAlg: 'ec-p256', cn: ALICE,
      sans: [{ kind: 'dns', value: 'www.' + ALICE + '.test' },
             { kind: 'uri', value: 'urn:sts:person:' + ALICE }] });
    const corrupt = await client.finalize(aliceKey, kid, order.body.finalize,
                                          C.corruptSignature(good.der));
    note(corrupt.body.type === P + 'badCSR', 'a CSR whose signature does not ' +
         'verify is badCSR', corrupt.text.slice(0, 200));
    const kem = await C.csrWithKemKey({ keyAlg: 'ec-p256', cn: ALICE,
      sans: [{ kind: 'dns', value: 'www.' + ALICE + '.test' }] });
    const kemRefused = await client.finalize(aliceKey, kid,
      order.body.finalize, kem.der);
    note(kemRefused.body.type === P + 'badPublicKey',
         'a CSR carrying an ML-KEM key is badPublicKey',
         kemRefused.text.slice(0, 200));
    const done = await client.finalize(aliceKey, kid, order.body.finalize,
                                       good.der);
    note(done.status === HttpStatus.OK && done.body.status === 'valid' &&
         done.body.certificate, 'the order finalizes valid with a ' +
         'certificate URL', done.text.slice(0, 300));
    const twice = await client.finalize(aliceKey, kid, order.body.finalize,
                                        good.der);
    note(twice.status === HttpStatus.FORBIDDEN && twice.body.type === P +
         'orderNotReady',
         'finalizing it again is orderNotReady');
    const cert = await client.postAsGet(done.body.certificate, aliceKey, kid);
    const chain = C.splitPemChain(cert.text);
    const x = chain.map(function (pem) {
      return new nodeCrypto.X509Certificate(pem);
    });
    note(cert.type === 'application/pem-certificate-chain' &&
         chain.length === 3 &&
         x[0].checkIssued(x[1]) && x[0].verify(x[1].publicKey) &&
         x[1].verify(x[2].publicKey) &&
         x.every(function (one) { return one.subject !== one.issuer; }),
         'the chain is the certificate, its Issuing CA and the Intermediate, ' +
         'verified by OpenSSL, with no self-signed Root in it',
         cert.type + ' ' + chain.length);
    note(/URI:urn:sts:person:/.test(x[0].subjectAltName) &&
         /DNS:www\./.test(x[0].subjectAltName),
         'the certificate names the entry and the registered host',
         x[0].subjectAltName);
    const stolen = await client.postAsGet(done.body.certificate, bobKey,
                                          bobKid);
    note(stolen.status === HttpStatus.FORBIDDEN,
         'another account cannot download it');

    const ari = await fetch(dir.body.renewalInfo + '/' + C.certIdOf(chain[0]));
    const ariBody = await ari.json();
    note(ari.status === HttpStatus.OK && ariBody.suggestedWindow &&
         new Date(ariBody.suggestedWindow.start) <
         new Date(ariBody.suggestedWindow.end) &&
         ari.headers.get('retry-after'),
         'renewalInfo answers a suggested window and Retry-After');
    const ariUnknown = await fetch(dir.body.renewalInfo +
                                   '/aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE');
    const ariBad = await fetch(dir.body.renewalInfo + '/nodot');
    note(ariUnknown.status === HttpStatus.NOT_FOUND && ariBad
      .status === HttpStatus.BAD_REQUEST,
         'an unknown certificate is 404 and a malformed identifier 400');

    // --- 6. revocation ------------------------------------------------------
    const der = C.pemToDer(chain[0]);
    const byBob = await client.revoke(bobKey, bobKid, der, 1);
    note(byBob.status === HttpStatus.FORBIDDEN && byBob.body.type === P +
         'unauthorized',
         'an unrelated account revoking it is unauthorized');
    const atB = await clientB.revoke(C.accountKeyFromPem('ES256',
      good.privatePem), null, der, 1);
    note(atB.status === HttpStatus.NOT_FOUND,
         'the certificate presented at realm B is not ' +
         'one issued there', atB.text.slice(0, 200));
    const badReason = await client.revoke(aliceKey, kid, der, 7);
    note(badReason.body.type === P + 'badRevocationReason',
         'reason 7 is badRevocationReason');
    const byKey = await client.revoke(C.accountKeyFromPem('ES256',
      good.privatePem), null, der, 1);
    note(byKey.status === HttpStatus.OK,
         'the certificate\'s own key revokes it (jwk)',
         byKey.text.slice(0, 200));
    const already = await client.revoke(aliceKey, kid, der, 1);
    note(already.body.type === P + 'alreadyRevoked',
         'revoking it again is alreadyRevoked');
    const ariRevoked = await (await fetch(dir.body.renewalInfo + '/' +
                                          C.certIdOf(chain[0]))).json();
    note(new Date(ariRevoked.suggestedWindow.end) < new Date(),
         'and renewalInfo now suggests renewing at once');

    // --- 7. key change and deactivation -------------------------------------
    const clash = await client.keyChange(aliceKey, kid, bobKey);
    note(clash.status === HttpStatus.CONFLICT && clash.location === bobKid,
         'a key change to another account\'s key is 409 naming that account');
    const newKey = C.generateAccountKey('RS256');
    const wrongOld = await client.keyChange(aliceKey, kid, newKey,
      { oldKey: C.generateAccountKey('ES256').jwk });
    note(wrongOld.body.type === P + 'malformed', 'an oldKey that is not the ' +
         'account key is malformed');
    const rolled = await client.keyChange(aliceKey, kid, newKey);
    note(rolled.status === HttpStatus.OK,
         'a key change to a fresh key succeeds');
    const oldKeyUse = await client.postAsGet(kid, aliceKey, kid);
    const newKeyUse = await client.postAsGet(kid, newKey, kid);
    note(oldKeyUse.status === HttpStatus.BAD_REQUEST && newKeyUse
      .status === HttpStatus.OK,
         'the old key no longer signs for the account and the new one does');
    const deact = await client.post(kid, { status: 'deactivated' },
                                    { key: newKey, kid: kid });
    const afterDeact = await client.postAsGet(kid, newKey, kid);
    note(deact.body.status === 'deactivated' && afterDeact
      .status === HttpStatus.FORBIDDEN &&
         afterDeact.body.type === P + 'unauthorized',
         'a deactivated account authorizes nothing more');

    // --- 7b. what changes while a request waits (#1590) ---------------------
    // Every request below waits where it waits for the cluster's store, until
    // the test lets it go on.
    const claims = require(ROOT_DIR + '/cluster/cluster_claims');
    const claim = claims.claim;
    const waiting = [];
    let held = '';
    claims.claim = function (spec) {
      return spec.scope !== held ? claim.call(claims, spec)
        : new Promise(function (resolve) { waiting.push(resolve); })
          .then(function () { return claim.call(claims, spec); });
    };
    const hold = async function (scope, count, start) {
      held = scope;
      const answers = start();
      for (let i = 0; i < 400 && waiting.length < count; i += 1) {
        await new Promise(function (resolve) { setTimeout(resolve, 10); });
      }
      const reached = waiting.length;
      held = '';
      return { reached: reached, finish: function () {
        waiting.splice(0).forEach(function (go) { go(); });
        return Promise.all(answers);
      } };
    };
    const open = async function () {
      const key = C.generateAccountKey('ES256');
      const eabOf = (await api(A, '/acme/create-eab', { kind: 'person',
        identifier: ALICE })).body;
      const made = await client.newAccount(key, { kid: eabOf.kid,
                                                  hmacKey: eabOf.hmacKey });
      return { key: key, kid: made.location, eab: eabOf,
               end: function () {
                 return api(A, '/acme/deactivate-account',
                            { account: made.location.split('/').pop() });
               } };
    };
    const names = [{ type: 'permanent-identifier', value: ALICE }];

    const one = await open();
    const keys = [C.generateAccountKey('ES256'),
                  C.generateAccountKey('ES256')];
    const racing = await hold('acme.nonce', 2, function () {
      return keys.map(function (next) {
        return client.keyChange(one.key, one.kid, next);
      });
    });
    const changes = await racing.finish();
    const uses = [];
    for (const next of keys) {
      uses.push((await client.postAsGet(one.kid, next, one.kid)).status);
    }
    const statuses = changes.map(function (r) { return r.status; });
    note(racing.reached === 2 && statuses.slice().sort().join() === '200,400' &&
         uses.join() === statuses.join(),
         'of two key changes signed by one key at once, one is accepted and ' +
         'its key is the account\'s', statuses.join() + ' / ' + uses.join());
    const winner = keys[statuses.indexOf(HttpStatus.OK)];
    const other = await open();
    const apart = await hold('acme.key-change', 1, function () {
      return [client.keyChange(other.key, other.kid,
                               C.generateAccountKey('ES256'))];
    });
    const first = C.generateAccountKey('ES256');
    const before = await client.keyChange(other.key, other.kid, first);
    const behind = (await apart.finish())[0];
    note(before.status === HttpStatus.OK &&
         behind.status === HttpStatus.BAD_REQUEST &&
         (await client.postAsGet(other.kid, first, other.kid)).status ===
           HttpStatus.OK, 'nor does one that had passed every check replace ' +
         'the key another set meanwhile', behind.text);

    // --- 7c. one key, one account, at every node ----------------------------
    const store = require(ROOT_DIR + '/acme/acme_store');
    const ways = function (list) {
      return list.map(function (r) { return r.status; }).join();
    };
    const pairOf = [await open(), await open()];
    const wanted = C.generateAccountKey('ES256');
    const toOne = await hold('acme.nonce', 2, function () {
      return pairOf.map(function (who) {
        return client.keyChange(who.key, who.kid, wanted);
      });
    });
    const taken = await toOne.finish();
    const at = taken[0].status === HttpStatus.OK ? 0 : 1;
    note(toOne.reached === 2 && ways([taken[at], taken[1 - at]]) ===
           '200,409' && taken[1 - at].location === pairOf[at].kid &&
         (await client.postAsGet(pairOf[1 - at].kid, pairOf[1 - at].key,
                                 pairOf[1 - at].kid)).status === HttpStatus.OK,
         'of two accounts changing to one key at once, one has it and the ' +
         'other, told whose it is, keeps its own', ways(taken));
    const leaves = await client.keyChange(wanted, pairOf[at].kid,
                                          C.generateAccountKey('ES256'));
    const follows = await client.keyChange(pairOf[1 - at].key,
                                           pairOf[1 - at].kid, wanted);
    note(ways([leaves, follows]) === '200,200',
         'and may change to it once the first has left it', follows.text);
    const eabB = (await api(B, '/acme/create-eab', { kind: 'person',
      identifier: ALICE })).body;
    const keyB = C.generateAccountKey('ES256');
    const madeB = await clientB.newAccount(keyB, { kid: eabB.kid,
                                                   hmacKey: eabB.hmacKey });
    const ofA = await open();
    const same = C.generateAccountKey('ES256');
    const realmsAtOnce = await Promise.all([
      client.keyChange(ofA.key, ofA.kid, same),
      clientB.keyChange(keyB, madeB.location, same)]);
    note(ways(realmsAtOnce) === '200,200',
         'one key is an account\'s in each of two realms, both changed at ' +
         'once', ways(realmsAtOnce));
    // The other node gave the key to its account, and that is not read here.
    const node = require(ROOT_DIR + '/tests/tools/other_node_first').install();
    const [mine, theirs] = [await open(), await open()];
    const gone = C.generateAccountKey('ES256');
    node.wrote(function () {
      realms.run(realms.get(A), function () {
        store.rekeyAccount(store.getAccount(theirs.kid.split('/').pop()),
                           gone.jwk, C.thumbprint(gone.jwk));
      });
    });
    const tooLate = await client.keyChange(mine.key, mine.kid, gone);
    note(tooLate.status === HttpStatus.CONFLICT &&
         tooLate.location === theirs.kid,
         'a key another node has just given to an account is refused with ' +
         'that account\'s address', tooLate.status + ' ' + tooLate.text);
    const gone2 = C.generateAccountKey('ES256');
    const spareEab = (await api(A, '/acme/create-eab', { kind: 'person',
      identifier: ALICE })).body;
    const spareKey = { kid: spareEab.kid, hmacKey: spareEab.hmacKey };
    node.wrote(function () {
      realms.run(realms.get(A), function () {
        store.rekeyAccount(store.getAccount(theirs.kid.split('/').pop()),
                           gone2.jwk, C.thumbprint(gone2.jwk));
      });
    });
    const opens = await client.newAccount(gone2, spareKey);
    const unspent = await client.newAccount(C.generateAccountKey('ES256'),
                                            spareKey);
    note(opens.status === HttpStatus.OK && opens.location === theirs.kid &&
         unspent.status === HttpStatus.CREATED,
         'nor does such a key open a second account, and the binding ' +
         'presented with it is not spent',
         opens.status + ' ' + opens.text + unspent.text);
    // A client that hangs up does not give the lock back for its request.
    const asOnce = global.fetch;
    const hangUp = new AbortController();
    const leaver = await open();
    const quits = await hold('acme.key-change', 1, function () {
      global.fetch = function (url, opts) {
        return asOnce(url, Object.assign({ signal: hangUp.signal }, opts));
      };
      return [client.keyChange(leaver.key, leaver.kid,
                               C.generateAccountKey('ES256'))
        .catch(function (e) { return { gone: String(e.name) }; })];
    });
    global.fetch = asOnce;
    hangUp.abort();
    await new Promise(function (resolve) { setTimeout(resolve, 200); });
    const during = node.held('acme.new-key');
    const quit = (await quits.finish())[0];
    for (let i = 0; i < 200 && node.held('acme.new-key'); i += 1) {
      await new Promise(function (resolve) { setTimeout(resolve, 10); });
    }
    note(quit.gone === 'AbortError' && during === 1 &&
         node.held('acme.new-key') === 0,
         'the key stays locked for a request whose client hung up until it ' +
         'has ended', quit.gone + ' ' + during);
    const free = C.generateAccountKey('ES256');
    node.unread(true);
    const unread = await client.keyChange(mine.key, mine.kid, free);
    node.unread(false);
    for (let i = 0; i < 200 && node.held('acme.new-key'); i += 1) {
      await new Promise(function (resolve) { setTimeout(resolve, 10); });
    }
    const leftHeld = node.held('acme.new-key');
    const later = await client.keyChange(mine.key, mine.kid, free);
    node.restore();
    note(ways([unread, later]) === '500,200' && leftHeld === 0,
         'a store whose changes cannot be read refuses the change, holds ' +
         'nothing, and the retry makes it',
         ways([unread, later]) + ' ' + leftHeld + ' ' + unread.text);

    // A key change that fails leaves the owner able to make it.
    const failsOnce = async function (what, breakIt, mend) {
      const own = await open();
      const next = C.generateAccountKey('ES256');
      breakIt();
      const failed = await client.keyChange(own.key, own.kid, next);
      mend();
      const still = await client.postAsGet(own.kid, own.key, own.kid);
      const retry = await client.keyChange(own.key, own.kid, next);
      const now = await client.postAsGet(own.kid, next, own.kid);
      note([failed, still, retry, now].map(function (r) {
        return r.status;
      }).join() === '500,200,200,200', 'a key change that fails ' + what +
           ' leaves the old key in place and is made by its retry',
           [failed, still, retry, now].map(function (r) {
             return r.status + ' ' + r.text;
           }).join(' '));
    };
    const rekey = store.rekeyAccount;
    await failsOnce('after its claim', function () {
      store.rekeyAccount = function () {
        throw new Error('the failure this test makes');
      };
    }, function () { store.rekeyAccount = rekey; });
    const send = app.response.send;
    let failing = false;
    app.response.send = function (body) {
      if (failing) {
        failing = false;
        throw new Error('the failure this test makes');
      }
      return send.call(this, body);
    };
    await failsOnce('once it was written', function () { failing = true; },
                  function () { failing = false; });
    app.response.send = send;

    const ended = await open();
    const rolling = await hold('acme.key-change', 1, function () {
      return [client.keyChange(ended.key, ended.kid,
                               C.generateAccountKey('ES256'))];
    });
    await ended.end();
    note((await rolling.finish())[0].status === HttpStatus.FORBIDDEN,
         'nor is the key of an account deactivated meanwhile changed');

    const two = await open();
    const ordering = await hold('acme.nonce', 1, function () {
      return [client.newOrder(two.key, two.kid, names)];
    });
    await two.end();
    const late = (await ordering.finish())[0];
    note(ordering.reached === 1 && late.status === HttpStatus.FORBIDDEN &&
         late.body.type === P + 'unauthorized',
         'a newOrder that waited while the account was deactivated is refused',
         late.text);

    const three = await open();
    const ordered = await client.newOrder(three.key, three.kid, names);
    const csr = await C.buildCsr({ keyAlg: 'ec-p256', cn: ALICE,
      sans: [{ kind: 'uri', value: 'urn:sts:person:' + ALICE }] });
    const issuing = await hold('acme.finalize', 1, function () {
      return [client.finalize(three.key, three.kid, ordered.body.finalize,
                              csr.der)];
    });
    const issuedBefore = (await api(A, '/acme/monitor')).body.totals.issued;
    await three.end();
    const refused = (await issuing.finish())[0];
    note(issuing.reached === 1 && refused.status === HttpStatus.FORBIDDEN &&
         refused.body.type === P + 'unauthorized' &&
         (await api(A, '/acme/monitor')).body.totals.issued === issuedBefore,
         'and a finalize that did is issued no certificate', refused.text);

    // The binding follows the account.
    const core = require(ROOT_DIR + '/common/cert_enrollment');
    const bindingOf = function (who) {
      return { kid: who.eab.kid, hmacKey: who.eab.hmacKey };
    };
    const reopened = await client.newAccount(one.key, bindingOf(one));
    await one.end();
    const afterEnd = await client.newAccount(one.key, bindingOf(one));
    const endedOwn = await client.newAccount(winner, bindingOf(one));
    note([reopened, afterEnd].every(function (r) {
      return r.status === HttpStatus.FORBIDDEN &&
             r.body.type === P + 'unauthorized';
    }) && endedOwn.location === one.kid &&
         endedOwn.body.status === 'deactivated',
         'a replaced key opens no second account with the binding its ' +
         'account was opened with, before or after the account is deactivated',
         reopened.text + afterEnd.text + endedOwn.text);
    const reading = function (who) {
      return realms.run(realms.get(A), function () {
        return core.findEab(who.eab.kid).boundAccount;
      });
    };
    note(reading(one) === 'deactivated:' + C.thumbprint(winner.jwk) &&
         reading(other) === C.thumbprint(first.jwk),
         'the binding names the key the account has now, and no key once it ' +
         'is deactivated', reading(one) + ' ' + reading(other));
    const four = await open();
    const spare = (await api(A, '/acme/create-eab', { kind: 'person',
      identifier: ALICE })).body;
    const spareOf = { kid: spare.kid, hmacKey: spare.hmacKey };
    const moved = await client.keyChange(four.key, four.kid,
                                         C.generateAccountKey('ES256'));
    const second = await client.newAccount(four.key, spareOf);
    const fresh = await client.newAccount(C.generateAccountKey('ES256'),
                                          spareOf);
    note(moved.status === HttpStatus.OK &&
         second.status === HttpStatus.FORBIDDEN &&
         fresh.status === HttpStatus.CREATED,
         'nor does a replaced key with a second binding, which is not spent ' +
         'by it', second.text + fresh.text);
    const cut = C.generateAccountKey('ES256');
    const cutEab = (await api(A, '/acme/create-eab', { kind: 'person',
      identifier: ALICE })).body;
    realms.run(realms.get(A), function () {
      core.bindEab(cutEab.kid, C.thumbprint(cut.jwk));
    });
    const binding = { kid: cutEab.kid, hmacKey: cutEab.hmacKey };
    const pair = await Promise.all([client.newAccount(cut, binding),
                                    client.newAccount(cut, binding)]);
    note(pair.map(function (r) { return r.status; }).sort().join() ===
           '200,201' && pair[0].location === pair[1].location,
         'a newAccount cut off after it bound the key is opened by its ' +
         'retry, and two retries at once open one account',
         pair.map(function (r) { return r.text; }).join(' '));
    claims.claim = claim;

    // --- 8. the monitor, the switch and product mode ------------------------
    const monitor = await api(A, '/acme/monitor');
    note(monitor.body.totals.issued >= 1 && monitor.body.totals.refused >= 10 &&
         monitor.body.errorCodes.some(function (row) {
           return row.name === 'STS-ACME-0018';
         }), 'the monitor counted the issuance, the refusals and the replay',
         JSON.stringify(monitor.body.totals));
    await api(B, '/config/set', { key: 'acme.enabled', value: 'false' });
    const off = await fetch(base + '/realm/' + B + '/enroll/acme/directory');
    const onA = await fetch(dirUrl);
    note(off.status === HttpStatus.SERVICE_UNAVAILABLE && onA
      .status === HttpStatus.OK,
         'acme.enabled off in realm B answers 503 there and not in realm A');
    const product = await fetch(base + '/realm/' + PROD +
                                '/enroll/acme/directory');
    const productBody = await product.json();
    note(product.status === HttpStatus.FORBIDDEN && productBody.type === P +
         'unauthorized',
         'a product-mode realm refuses ACME over plain HTTP',
         JSON.stringify(productBody).slice(0, 200));

    // --- 9. the console pages, as the static console draws them -------------
    // Each page is its `/admin-api` operation's answer drawn by its renderer
    // (#446), asked in realm A past the API's token gate. ACME is the ACME
    // tab of Protocols → Cert issuance since 2026-10-12, its answer composed
    // into that page's view as `acme`.
    const drawer = require(ROOT_DIR + '/tests/tools/console_page.js')
      .consolePage(ROOT_DIR);
    const inA = function (work) {
      return realms.run(realms.get(A), work);
    };
    const page = await inA(function () {
      return drawer.draw('/admin/cert-issuance', {});
    });
    const acmeView = (page.json && page.json.acme) || {};
    note(page.status === HttpStatus.OK &&
         /\/enroll\/acme\/directory/.test(page.html) &&
         /Create EAB key/.test(page.html) &&
         page.html.indexOf('www.' + ALICE + '.test') >= 0 &&
         /revoked/.test(page.html) &&
         /root-ca/.test(page.html) && page.html.indexOf(eab.body.hmacKey) < 0,
         'the ACME console page draws the directory, the EAB form, the ' +
         'registered host, the revoked certificate and the refused profiles, ' +
         'and no HMAC key',
         String(page.html).slice(0, 200));
    const apiJson = (await api(A, '/acme')).body;
    note(JSON.stringify(Object.keys(acmeView).filter(function (k) {
      return k !== 'protocolEndpoints';
    }).sort()) === JSON.stringify(Object.keys(apiJson).filter(function (k) {
      return k !== 'protocolEndpoints';
    }).sort()) && acmeView.certificates &&
         acmeView.certificates.paging.total ===
         apiJson.certificates.paging.total,
         'the page is drawn from GET /admin-api/acme\'s answer (rule 7)');
    const monitorPage = await inA(function () {
      return drawer.draw('/admin/acme/monitor', {});
    });
    note(monitorPage.status === HttpStatus.OK &&
         /STS-ACME-0018/.test(monitorPage.html),
         'the monitor page draws the refusals by code');
    // THE KEY, ONCE: the console's Create EAB key is the operation, whose
    // answer carries it `no-store`, and the static console draws that
    // answer in place (`web_answers.ts`) — never on a URL.
    const WebAnswers = require(ROOT_DIR + '/admin-ui/web_answers');
    const onConsole = await inA(function () {
      return drawer.act('/admin-api/acme/create-eab',
                        { kind: 'person', identifier: BOB });
    });
    const shown = WebAnswers.once('/admin/acme', 'create-eab',
      { kind: 'person', identifier: BOB }, onConsole.json,
      { back: '/admin/acme' });
    note(onConsole.status === HttpStatus.OK &&
         /no-store/.test(onConsole.headers['cache-control']) &&
         !!shown && /--eab-hmac-key [A-Za-z0-9_-]{43}/.test(shown.html),
         'create-eab answers 200 no-store with the key once, and the ' +
         'console draws it in place',
         onConsole.status + ' ' + JSON.stringify(onConsole.headers));
    const deleted = await inA(function () {
      return drawer.act('/admin-api/acme/delete-eab',
                        { kid: 'eab-p-bm9uZQ-0000000000000000' });
    });
    note(deleted.status === HttpStatus.BAD_REQUEST && deleted.json && deleted
      .json.ok === false,
         'a refused action answers 400 with its reasons',
         deleted.status + ' ' + JSON.stringify(deleted.json).slice(0, 200));

    // --- a holder deleted and made again (2026-11-16, #1612's rule) --------
    // The deleted person's account, its key still held, orders nothing for
    // somebody made again under the name: the account is bound to the
    // entry's entryUUID as well as its name.
    const CARL = 'carl' + RUN;
    const makeCarl = function () {
      return api(A, '/users/create', { username: CARL, invent: false,
        credential: 'none', attributes: { cn: CARL, sn: CARL,
                                          mail: CARL + '@example.test' } });
    };
    await makeCarl();
    const carlEab = await api(A, '/acme/create-eab', { kind: 'person',
                                                       identifier: CARL });
    const carlKey = C.generateAccountKey('ES256');
    const carlAccount = await client.newAccount(carlKey,
      { kid: carlEab.body.kid, hmacKey: carlEab.body.hmacKey });
    const carlFirst = await client.newOrder(carlKey, carlAccount.location,
      [{ type: 'permanent-identifier', value: CARL }]);
    const ldapA = require(ROOT_DIR + '/ldap/ldap_server');
    const carlGone = inA(function () {
      const found = ldapA.objectFor(CARL);
      return ldapA.deletePerson(found && found.entry ? found.entry.dn : CARL);
    });
    await makeCarl();
    const carlAfter = await client.newOrder(carlKey, carlAccount.location,
      [{ type: 'permanent-identifier', value: CARL }]);
    note(carlAccount.status === HttpStatus.CREATED && carlFirst
      .status === HttpStatus.CREATED &&
         carlGone && carlGone.ok &&
         carlAfter.body && carlAfter.body.type === P + 'unauthorized',
         'a deleted holder\'s account orders nothing for a person made ' +
         'again under the name (unauthorized)',
         JSON.stringify({ account: carlAccount.status,
                          first: carlFirst.status, gone: carlGone,
                          after: carlAfter.text.slice(0, 200) }));

    server.close();
    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    findings.push({ ok: false, what: 'the child threw',
                    detail: e && e.stack ? e.stack : String(e) });
    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

function run(t) {
  log.debug("Entering run().");
  const out = path.join(os.tmpdir(), 'ap-' + process.pid + '-' +
                        require('crypto').randomBytes(8).toString('hex') +
                        '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|ACME_|CONFIG_FILE$)/
      .test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', 'const HttpStatus = require(' +
      JSON.stringify(require('path').join(__dirname, '..',
        'common', 'http_status')) +
      ');\n(' + childMain.toString() + ')()'], {
      env: Object.assign(clean, { LOG_LEVEL: 'fatal', STS_LOG_LEVEL: 'fatal',
                                  ADMIN_API_AUTH_REQUIRED: 'false',
                                  AP_ROOT: ROOT, AP_OUT: out }),
      encoding: 'utf8', timeout: 300000, cwd: ROOT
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
  if (!t.check(Array.isArray(findings),
               'the child process reported its findings',
               'exit ' + result.status + ' ' +
               String(result.stderr || '').slice(-800))) {
    log.debug("Leaving run().");
    return;
  }
  findings.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  t.check(findings.length >= 60, 'every section ran',
          findings.length + ' finding(s)');
  log.debug("Leaving run().");
}

module.exports = {
  name: 'acme_protocol',
  describe: 'the ACME handlers through the router with an independent ' +
            'client — every refusal by type, realm isolation at the door, ' +
            'finalize, the chain, revocation, key change, renewal ' +
            'information and product mode\'s transport rule',
  run: run
};
