// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/capture-token-enrollments.js
//
// ===========================================================================
// THE HALF OF docs/v1.2.x/token-samples.md THAT NEEDS A CLIENT OF ITS OWN
// (#3229): a certificate over ACME and one over SCEP, the two SVIDs, a
// Credential Offer redeemed, and the Token Status List as a CWT. Started by
// capture-token-certificates.sh, which takes the rest with curl and OpenSSL.
//
//   node tests/tools/capture-token-enrollments.js https://127.0.0.1:38081 \
//     127.0.0.1:38092 out ML-DSA-65
//
// The last argument is the algorithm the status list is signed in. It
// changes that setting and issues certificates, so like
// capture-token-samples.js it is for a throwaway container and refuses any
// host but a loopback one.
// ===========================================================================

const fs = require('fs');
const path = require('path');
const nodeCrypto = require('crypto');
const grpc = require('@grpc/grpc-js');
const protoLoader = require('@grpc/proto-loader');
const acme = require('../protocol/acme_client.js');
const scep = require('../protocol/scep_client.js');
const portal = require('../protocol/portal_signin.js');
const log = require('bunyan').createLogger({
  name: 'capture-token-enrollments', level: process.env.LOG_LEVEL || 'info' });

const BASE = String(process.argv[2] || '').replace(/\/+$/, '');
const SPIFFE = String(process.argv[3] || '');
const OUT = process.argv[4];
const ALG = process.argv[5];
const PRE_AUTH = 'urn:ietf:params:oauth:grant-type:pre-authorized_code';

/**
 * Writes one captured value.
 *
 * @param {string} name - the file
 * @param {string|Buffer|object} value - a text, bytes, or an object as JSON
 * @returns {void}
 */
function keep(name, value) {
  log.debug("Entering keep(). " + name);
  const raw = typeof value === 'string' || Buffer.isBuffer(value);
  fs.writeFileSync(path.join(OUT, name),
                   raw ? value : JSON.stringify(value, null, 2));
  log.info('kept ' + name);
  log.debug("Leaving keep().");
}

/**
 * A POST, refused loudly.
 *
 * @param {string} where - the path
 * @param {string} type - the content type
 * @param {string} body - the body
 * @param {object} [headers] - more headers
 * @returns {Promise<any>} the JSON answered
 */
async function post(where, type, body, headers) {
  log.debug("Entering post(). " + where);
  const r = await fetch(BASE + where, { method: 'POST', body: body,
    headers: Object.assign({ 'content-type': type }, headers || {}) });
  const text = await r.text();
  if (!r.ok) {
    throw new Error(where + ' answered ' + r.status + ' ' +
                    text.slice(0, 300));
  }
  log.debug("Leaving post().");
  return JSON.parse(text);
}

/**
 * The Token Status List as a CWT.
 *
 * @param {Function} admin - an /admin-api act
 * @returns {Promise<void>} when it is kept
 */
async function statusList(admin) {
  log.debug("Entering statusList().");
  await admin('/config/set', { key: 'oid4vci.credentialSigningAlgorithm',
                               value: ALG });
  const r = await fetch(BASE + '/oid4vci/status-lists/1',
                        { headers: { accept: 'application/statuslist+cwt' } });
  const bytes = Buffer.from(await r.arrayBuffer());
  if (!r.ok) {
    throw new Error('the status list answered ' + r.status + ' ' + bytes);
  }
  keep('status-list.cwt', bytes);
  log.debug("Leaving statusList().");
}

/**
 * A certificate over ACME, for alice.
 *
 * @param {Function} admin - an /admin-api act
 * @returns {Promise<void>} when it is kept
 */
async function overAcme(admin) {
  log.debug("Entering overAcme().");
  const client = new acme.AcmeClient(BASE + '/enroll/acme/directory');
  await client.directory();
  const eab = await admin('/acme/create-eab',
                          { kind: 'person', identifier: 'alice' });
  const key = acme.generateAccountKey('ES256');
  const account = await client.newAccount(key, { kid: eab.kid,
                                                 hmacKey: eab.hmacKey });
  const order = await client.newOrder(key, account.location,
    [{ type: 'permanent-identifier', value: 'alice' }],
    { profile: 'tls-client' });
  const csr = await acme.buildCsr({ cn: 'alice' });
  const done = await client.finalize(key, account.location,
                                     order.body.finalize, csr.der);
  if (!done.body || !done.body.certificate) {
    throw new Error('the order was not finalized: ' + done.text);
  }
  const cert = await client.postAsGet(done.body.certificate, key,
                                      account.location);
  keep('acme.json', { order: order.body, finalized: done.body });
  keep('acme.pem', acme.splitPemChain(cert.text)[0]);
  log.debug("Leaving overAcme().");
}

/**
 * A certificate over SCEP, for alice.
 *
 * @param {Function} admin - an /admin-api act
 * @returns {Promise<void>} when it is kept
 */
async function overScep(admin) {
  log.debug("Entering overScep().");
  const challenge = await admin('/scep/create-challenge', { kind: 'person',
    identifier: 'alice', profile: 'tls-client' });
  const key = scep.rsaKey(3072);
  const own = scep.selfSigned(key, 'alice');
  const ca = await scep.getCaCert(challenge.url);
  const ra = ca.ra;
  const message = scep.signedMessage({
    content: scep.envelope(scep.csr(key, { commonName: 'alice',
      challenge: challenge.challenge }), ra),
    signerCertPem: own, signerKeyPem: key.privateKeyPem,
    messageType: '19',
    transactionID: 'tx-' + nodeCrypto.randomBytes(8).toString('hex'),
    senderNonce: nodeCrypto.randomBytes(16) });
  const r = await scep.pkiOperation(challenge.url, message, {});
  const reply = scep.readCertRep(r.body, ra);
  if (reply.pkiStatus !== '0') {
    throw new Error('SCEP answered pkiStatus ' + reply.pkiStatus + ' ' +
                    reply.failInfoName);
  }
  keep('scep.json', challenge);
  keep('scep.pem', scep.certsOnly(scep.openReply(reply.content, key, own)
    .inner).certificates[0]);
  log.debug("Leaving overScep().");
}

/**
 * A Credential Offer alice makes for her own wallet, redeemed.
 *
 * @returns {Promise<void>} when it is kept
 */
async function offer() {
  log.debug("Entering offer().");
  const client = await portal.signInToThePortal(BASE, 'alice', null,
                                                { password: 'x' });
  const made = await client.act('/portal/wallet',
    { configuration: 'IdentityCredential', mode: 'cross-device' });
  const one = made.json && made.json.offer;
  if (!one) {
    throw new Error('no offer: ' + made.status + ' ' +
                    made.text.slice(0, 300));
  }
  const code = one.credentialOffer.grants[PRE_AUTH]['pre-authorized_code'];
  const token = await post('/oauth2/token',
    'application/x-www-form-urlencoded', new URLSearchParams({
      grant_type: PRE_AUTH, 'pre-authorized_code': code,
      tx_code: one.txCode }).toString());
  keep('offer.json', { offer: one, token: token });
  log.debug("Leaving offer().");
}

/**
 * The JWT-SVID and the X509-SVID, from the Workload API.
 *
 * @returns {Promise<void>} when they are kept
 */
function svids() {
  log.debug("Entering svids().");
  const api = grpc.loadPackageDefinition(protoLoader.loadSync(
    'workloadapi.proto', { keepCase: true, longs: String, enums: String,
      defaults: true, oneofs: true,
      includeDirs: [path.join(__dirname, '../../spiffe/protos')] }));
  const client = new (/** @type {any} */ (api).SpiffeWorkloadAPI)(SPIFFE,
    grpc.credentials.createInsecure());
  const metadata = new grpc.Metadata();
  metadata.set('workload.spiffe.io', 'true');
  log.debug("Leaving svids().");
  return new Promise(function (resolve, reject) {
    client.FetchJWTSVID({ audience: ['https://api.example.org'] }, metadata,
                        function (error, answer) {
      if (error) {
        reject(error);
        return;
      }
      keep('jwtsvid.json', answer);
      const stream = client.FetchX509SVID({}, metadata);
      stream.on('data', function (message) {
        keep('svid.der', message.svids[0].x509_svid);
        stream.cancel();
        client.close();
        resolve(undefined);
      });
      // Cancelling it, above, is reported as an error after the resolve.
      stream.on('error', reject);
    });
  });
}

/**
 * Captures everything.
 *
 * @returns {Promise<void>} when it is all kept
 */
async function main() {
  log.debug("Entering main().");
  if (['127.0.0.1', 'localhost', '[::1]']
    .indexOf(new URL(BASE).hostname) < 0) {
    log.debug("Leaving main(). Not a loopback service.");
    throw new Error('only a loopback service is captured from');
  }
  const token = (await post('/oauth2/token',
    'application/x-www-form-urlencoded',
    'grant_type=client_credentials&scope=admin:read%20admin:write&resource=' +
    encodeURIComponent(BASE + '/admin-api'),
    { authorization: 'Basic ' + Buffer.from('sts-api-client:' +
      process.env.STS_ADMIN_API_CLIENT_SECRET).toString('base64') }))
    .access_token;
  const admin = function (act, body) {
    return post('/admin-api' + act, 'application/json', JSON.stringify(body),
                { authorization: 'Bearer ' + token });
  };
  await statusList(admin);
  await overAcme(admin);
  await overScep(admin);
  await svids();
  await offer();
  log.debug("Leaving main().");
}

main().catch(function (e) {
  log.error(String((e && e.stack) || e));
  process.exitCode = 1;
});
