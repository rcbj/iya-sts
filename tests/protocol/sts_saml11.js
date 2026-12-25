// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/sts_saml11.js
//
// ===========================================================================
// THE MOCK STS'S SAML 1.1 BROWSER PROFILES, END TO END, OVER HTTP, WITH NO
// BROWSER.
//
// It sits here beside the other tests that drive that service DIRECTLY —
// `sts_dpop.js`, `vc_did.js`, `sts_saml_encryption.js` — rather than in
// the mock's own repository, where it was written on 2026-08-25 and from where
// it was moved the same day. The reason for the move is not tidiness: a second
// suite, with a second runner, a second report and a second reason to be
// forgotten, is how a test stops being run. Everything in this file that is not
// about SAML 1.1 — the `--url` option nothing reads, the bunyan level off
// `CONFIG_FILE`, the generated username — is that move rather than the profile.
//
// **NOTHING IN THE DEBUGGER IS UNDER TEST HERE**, and that is the whole point
// of the file rather than a limitation of it. It is named `sts_saml11.js` for
// the same reason `sts_dpop.js` and `sts_saml_encryption.js` are named as they
// are:
// the mock is the thing under test.
//
// **It was called `saml11_sso.js` until the debugger grew a SAML 1.1 service
// provider**, at which point that name belonged to the Selenium job that drives
// it — `tests/saml11_sso.js`, which is `saml_sso.js`'s sibling and runs the
// same round trip through the pages. The two are complementary and neither
// replaces the other:
//
//   * This file writes its OWN relying party, in the spirit of `sts_dpop.js`
//     writing its own DPoP client rather than importing the wallet's: if both
//     ends of the exchange came from one implementation, a shared
//     misunderstanding would pass and interoperate with nobody. It is also
//     almost entirely negatives, which a browser cannot easily reach — a
//     one-shot artifact resolved twice, an `InResponseTo` on a profile with no
//     request, a signature reference through the real `AssertionID`.
//   * `saml11_sso.js` proves the DEBUGGER builds a request that identity
//     provider accepts and renders the answer, which this file cannot say
//     anything about.
//
// The header sentence that used to be here — that the debugger's SAML workflow
// is SAML 2.0 SP-initiated and that selecting 1.1 returns an XML comment where
// a request would be — was true when this was written and is not true now.
//
// Needs the STS mock and nothing else — no browser, no Keycloak — so it is
// skipped only when there is no STS to talk to.
//
// ---------------------------------------------------------------------------
// WHAT IT IS FOR, WHICH IS NOT "THE HAPPY PATH WORKS".
//
// A SAML 1.1 identity provider that hands a working relying party a signed
// assertion looks finished and can be worth very little: the assertion verifies,
// somebody is signed in, and four of the things this profile most easily gets
// wrong are invisible. `tests/sts_dpop.js` says the same thing about DPoP and is
// almost entirely negatives; this file is written the same way. The four:
//
//   1. **THE CONFIRMATION METHOD.** saml-profile-1.1 section 4.1.1.4 requires
//      `cm:artifact` for Browser/Artifact and section 4.2.1.4 requires
//      `cm:bearer` for Browser/POST. A relying party that does not check works
//      perfectly with either, so nothing fails until it meets one that does —
//      and then the assertion is refused for a reason that reads like a
//      signature problem.
//   2. **THE SIGNATURE REFERENCE.** SAML 1.1 spells its ids `AssertionID` and
//      `ResponseID`, which xml-crypto does not know: told nothing, it INVENTS
//      `Id="_0"` and points the reference at that instead. It still verifies,
//      which is how it survived in that repository for years — until a document
//      carried TWO signatures and both got `Id="_0"`. The checks below verify
//      each signature THROUGH THE REAL ATTRIBUTE, which is the only way that
//      regression shows.
//   3. **`InResponseTo` ON A PROFILE WITH NO REQUEST.** Porting SAML 2.0 code
//      puts one there. It names a RequestID nobody minted, and a strict relying
//      party rejects it.
//   4. **THE ONE-SHOT ARTIFACT.** Section 3.2.3 makes an artifact resolvable
//      exactly once. Resolving twice is the single easiest thing to get wrong
//      and the hardest to notice, because the happy path passes either way.
//
// ---------------------------------------------------------------------------
// RUNNING IT
//
//   node tests/saml11_sso.js                    # with an STS mock listening
//
// `WSTRUST_STS_URL` or `OID4VCI_ISSUER_URL` — which every launcher here already
// sets — locates the service, exactly as the other four STS tests take theirs;
// `SAML11_IDP_URL` overrides both. The `--url` the runner hands every job is
// accepted and ignored: this test needs no browser.
//
// **IT RESTORES EVERYTHING IT CHANGES**, and restores it with
// `/admin-api/config/reset` rather than by writing the old value back. That
// distinction is `tests/CLAUDE.md`'s and it has already cost a run: the mock
// records where each value came from, a `set` always produces `source:
// override` even when the value is byte-identical, and the mock's own "no
// runtime override should be in force" check then fails on the NEXT run against
// that same container, naming settings and no test at all. A setting that was
// ALREADY an override when this test arrived is put back with a `set`, because
// for that one an override is what it goes back to.
//
// **IT MUST SURVIVE BEING RUN TWICE, and the first version did not.** The mock
// holds everything in memory and never restarts between jobs, so the three
// profile counters are asserted as DELTAS against a baseline read at the top of
// the run rather than as absolutes, and the flow the `defaultProfile` check
// starts is COMPLETED and its artifact spent — an incomplete one was held for
// ten minutes and failed the second run on `flowsHeldForSignIn`.
//
// **THE USERNAMES AND THE RELYING PARTY IDENTIFIER ARE GENERATED**, from
// `random_username.js`, for the reason that module exists: nothing in the mock's
// user table, audit log or applications registry is ever pruned, so a fixed name
// makes every run of every test one person and a leftover row says nothing about
// which file put it there.
//
// **THE RELYING PARTIES ARE NOT THE SERVICE'S OWN MOCKS (#586).** Until #585
// the addresses this job registered were `/saml11/rp`, `/wsfed/rp` and the
// SSO check asked `/saml2/sp` — the service's own demo endpoints, which were
// development only from that ticket and deleted by #592. The relying party this job plays
// itself now registers an address under `example.test` that nothing dials
// (the job reads every answer at the identity provider, which is the point
// of it), and the parties that must RECEIVE something are the TEST PEER's
// (tests/peer/): a SAML 1.1 relying party that consumes a Browser/POST
// response and resolves a Browser/Artifact artifact at the responder with a
// request its own key signs, a SAML 2.0 service provider whose SP-initiated
// request the session answers without a sign-in, and a WS-Federation relying
// party the sign-in response is posted to — each registered here as an
// ordinary application, and each read back from the peer. With no peer (an
// AWS target) those checks skip, saying so; everything else runs.
//
// IT DOES NOT CHECK THAT ANYBODY IS WHO THEY SAY THEY ARE, because the service
// does not: any username signs in, and the assertion describes whoever was
// typed. A test that asserted otherwise would be asserting a bug.
// ===========================================================================

// An address compared by parsing it, not searched for as text
// (`url_match.js`).
const urls = require('./url_match.js');
// The sign-in screen over `/authn-api` (#571).
const authnSignin = require('./authn_signin');
const assert = require('assert');
const http = require('http');
const https = require('https');
const crypto = require('crypto');
const { URL } = require('url');
const { Command, Option } = require('commander');
const { usernameFor, runStamp } = require('./random_username.js');
const registry = require('./sts_applications.js');
const testPeer = require('./test_peer.js');
var appconfig = require(process.env.CONFIG_FILE);
const { declineToRun } = require('./expectation');
const bunyan = require('bunyan');
const { DOMParser } = require('@xmldom/xmldom');
const { SignedXml } = require('xml-crypto');
const HttpStatus = require('../../common/http_status');

const log = bunyan.createLogger({ name: 'saml11_sso',
                                  level: appconfig.LOG_LEVEL || 'info' });
log.info('Log initialized. logLevel=' + log.level());

// The base URL, in the order the other four STS tests take theirs. Trimming a
// trailing /sts means WSTRUST_STS_URL — which every launcher here already sets —
// locates this service without a third variable being invented.
const BASE = (process.env.SAML11_IDP_URL ||
              process.env.OID4VCI_ISSUER_URL ||
              (process.env.WSTRUST_STS_URL || '').replace(/\/sts\/?$/, '') ||
              'https://localhost:8081').replace(/\/$/, '');

// The relying party this run uses, and the three identities it signs in as.
// Both carry this process's stamp: nothing here is ever deleted from the mock's
// directory, so two runs against one instance would otherwise read each other's
// registry entry — and a row left behind names the file that made it.
const RP = 'urn:test:saml11:' + runStamp();

// THE PARTIES THAT RECEIVE (#586): the test peer, as a SAML 1.1 relying
// party, a SAML 2.0 service provider and a WS-Federation relying party, each
// a tenant of its own and an application of its own in the default realm.
// Null where this run has no peer.
const RP_PEER = 'urn:test:saml11:peer:' + runStamp();
const SP_PEER = 'urn:test:saml2:peer:' + runStamp();
const WSFED_REALM = 'urn:test:wsfed:' + runStamp();
let peer11 = null;
let peer2 = null;
let peerWsfed = null;

const PASSWORD = 'Saml11-' + crypto.randomBytes(9).toString('base64url') + '-Aa1!';
const USER_POST = usernameFor('saml11-post');
// Whether the service is in PRODUCT mode, where a return address nobody
// registered is refused rather than guessed at (set in main()).
let PRODUCT = false;

const USER_ARTIFACT = usernameFor('saml11-artifact');

const USER_UNREGISTERED = usernameFor('saml11-unregistered');

const CLAIM_NS = 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims';

const NS_SAML = 'urn:oasis:names:tc:SAML:1.0:assertion';

const NS_SAMLP = 'urn:oasis:names:tc:SAML:1.0:protocol';
const NS_SAMLP11 = 'urn:oasis:names:tc:SAML:1.1:protocol';

const CM_BEARER = 'urn:oasis:names:tc:SAML:1.0:cm:bearer';

const CM_ARTIFACT = 'urn:oasis:names:tc:SAML:1.0:cm:artifact';

// ---------------------------------------------------------------------------
// The harness. Every check is RECORDED rather than thrown, and the assert comes
// once at the end — because a profile test that dies on the first failure hides
// how much else is broken, and the useful output of a run against a half-built
// change is the whole list.
// ---------------------------------------------------------------------------
let passed = 0;
const failures = [];
let section = '';

function heading(title) {
  section = title;
  log.info('== ' + title + ' ==');
}

function check(name, ok, detail) {
  if (ok) {
    passed++;
    log.info('  ok   ' + name);
    return true;
  }
  failures.push(section + ' :: ' + name + (detail ? ' :: ' + detail : ''));
  log.error('  FAIL ' + name + (detail === undefined ? '' : ' :: ' + detail));
  return false;
}

// --- HTTP, with a cookie jar, and NO redirect following by default ---------
// Not following redirects is the point rather than a limitation: the artifact
// profile's answer IS a redirect, and a client that followed it would test the
// relying party instead of the identity provider. `signIn()` below follows
// exactly the hops of the sign-in dance and stops at the first one that leaves
// it.
let cookie = '';

function request(method, path, body, headers) {
  return new Promise(function (resolve, reject) {
    const url = new URL(path.indexOf('http') === 0 ? path : BASE + path);
    const opts = {
      method: method,
      headers: Object.assign({}, headers || {})
    };
    if (cookie) {
      opts.headers.Cookie = cookie;
    }
    if (body) {
      opts.headers['Content-Length'] = Buffer.byteLength(body);
    }
    const lib = url.protocol === 'https:' ? https : http;
    const req = lib.request(url, opts, function (res) {
      let data = '';
      res.on('data', function (chunk) { data += chunk; });
      res.on('end', function () {
        const set = res.headers['set-cookie'];
        if (set) {
          cookie = set.map(function (c) { return c.split(';')[0]; }).join('; ');
        }
        resolve({ status: res.statusCode, headers: res.headers, body: data });
      });
    });
    req.on('error', reject);
    if (body) {
      req.write(body);
    }
    req.end();
  });
}

// THE SIGN-IN SCREEN OVER `/authn-api` (#571), through the one helper: the
// screen's address, a name and PASSWORD, answered as the form's POST was — a
// 303 to where the flow goes on, or the refusal's status and text — with
// this job's cookie kept.
async function screenSignIn(location, username) {
  const signed = await authnSignin.submit(BASE, location,
    { action: 'login', username: username, password: PASSWORD },
    { cookie: cookie });
  cookie = signed.cookie;
  return signed.next === 'redirect'
    ? { status: HttpStatus.SEE_OTHER, headers: { location: signed.location },
      body: '' }
    : { status: signed.status, headers: {},
        body: typeof signed.text === 'string' ? signed.text
                                              : JSON.stringify(signed.json) };
}

function form(obj) {
  return Object.keys(obj).map(function (k) {
    return encodeURIComponent(k) + '=' + encodeURIComponent(obj[k]);
  }).join('&');
}

const FORM = { 'Content-Type': 'application/x-www-form-urlencoded' };

const XML = { 'Content-Type': 'text/xml; charset=utf-8' };

const JSON_H = { 'Content-Type': 'application/json' };

function api(path, payload) {
  return request('POST', path, JSON.stringify(payload), JSON_H);
}

// --- XML ------------------------------------------------------------------
function parse(xml) {
  return new DOMParser().parseFromString(xml, 'text/xml');
}

function byLocal(root, name) {
  const els = root.getElementsByTagNameNS('*', name);
  return els && els.length ? els[0] : null;
}

function textOf(root, name) {
  const el = byLocal(root, name);
  return el ? (el.textContent || '').trim() : '';
}

// A DIRECT child by local name. Not `byLocal`, which searches the whole subtree
// — and on a Response wrapping an Assertion the two answer different questions:
// the Response's own signature and the assertion's are both `Signature`, and
// searching finds whichever comes first in the document.
function childByLocal(el, name) {
  for (let i = 0; el && i < el.childNodes.length; i++) {
    const child = el.childNodes[i];
    if (child.nodeType === 1 && child.localName === name) {
      return child;
    }
  }
  return null;
}

// **THE REGRESSION GUARD FOR THE `Id="_0"` BUG**, and the reason this function
// takes an id attribute name at all.
//
// xml-crypto resolves a reference URI against `Id`, `ID` and `id` only. SAML 1.1
// uses neither on either document — `AssertionID` on an assertion, `ResponseID`
// on a response — so a verifier that is not told the name resolves `#_abc` to
// nothing and reports a good signature as broken. Naming it is also what proves
// the SIGNER did the right thing: if the signer left it unnamed, xml-crypto
// invented `Id="_0"` and pointed the reference there, and verifying through the
// real attribute then fails. So this one function catches both halves.
//
// It is safe to name these two because neither is already on that default list.
// Naming `ID` — SAML 2.0's — would unshift a DUPLICATE onto it and trip
// xml-crypto's signature-wrapping guard on a healthy document.
function verifySignature(xml, rootLocalName, idAttribute, certPem) {
  const doc = parse(xml);
  const root = rootLocalName === 'Response'
    ? doc.documentElement
    : byLocal(doc.documentElement, 'Assertion');
  if (!root) {
    return { ok: false, present: false, why: 'there is no <' + rootLocalName + '>' };
  }
  const sigEl = childByLocal(root, 'Signature');
  if (!sigEl) {
    return { ok: false, present: false,
             why: 'the ' + rootLocalName + ' carries no ds:Signature' };
  }
  try {
    const sig = new SignedXml({ publicCert: certPem, idAttribute: idAttribute });
    sig.loadSignature(sigEl);
    const ok = sig.checkSignature(xml);
    return { ok: !!ok, present: true, why: ok ? '' : 'the signature did not verify' };
  } catch (e) {
    // xml-crypto throws rather than returning false for most failures, and the
    // message names which — an unresolvable reference reads quite differently
    // from a digest mismatch, and that distinction is the diagnosis.
    return { ok: false, present: true, why: e.message };
  }
}

// The signing certificate, off the identity provider's own metadata. Taken from
// there rather than from a file so the test needs no fixture and cannot go stale
// against a key that is regenerated on every start.
let signingCertPem = '';

function pemOf(b64) {
  return '-----BEGIN CERTIFICATE-----\n' +
    (b64.match(/.{1,64}/g) || []).join('\n') + '\n-----END CERTIFICATE-----\n';
}

// ---------------------------------------------------------------------------
// Sign in at the inter-site transfer service and stop at whatever it answers
// with. `username` is somebody this job created, with PASSWORD (2026-09-18): a
// product-mode service checks the password and invents nobody, so a name that
// was only typed signs in nowhere.
//
// The hops followed are exactly the sign-in dance — /authn/* and back to
// /saml11/sso — and NOTHING ELSE. The redirect OUT to the assertion consumer is
// the artifact profile's answer and is returned rather than followed.
// ---------------------------------------------------------------------------
async function signIn(query, username) {
  cookie = '';
  return resume('/saml11/sso?' + form(query), username);
}

// The same, keeping whatever session the cookie jar already holds — which is how
// single sign-on is tested: a second flow that never sees the screen.
async function resume(path, username) {
  let res = await request('GET', path);
  if (res.status === HttpStatus.SEE_OTHER && /\/authn\/login/.test(res.headers
    .location || '')) {
    res = await screenSignIn(res.headers.location, username);
  }
  let hops = 0;
  while ((res.status === HttpStatus.FOUND || res
    .status === HttpStatus.SEE_OTHER) && hops++ < 8) {
    const where = (res.headers.location || '').replace(BASE, '');
    if (!/^(\/authn\/|\/saml11\/sso)/.test(where)) {
      break;
    }
    res = await request('GET', where);
  }
  return res;
}

function samlResponseIn(page) {
  const m = /name="SAMLResponse" value="([^"]+)"/.exec(page);
  return m ? Buffer.from(m[1], 'base64').toString('utf8') : '';
}

function soap(inner) {
  return '<?xml version="1.0" encoding="UTF-8"?>' +
    '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">' +
    '<soap:Body>' + inner + '</soap:Body></soap:Envelope>';
}

// THE RELYING PARTY SIGNS WHAT IT SENDS THE RESPONDER (2026-09-18).
// saml-bindings-1.1 section 3.1.3 asks the responder to authenticate the
// requester before it hands over an artifact's assertion, and a product-mode
// service does: an enveloped signature on the <samlp:Request>, checked against
// the relying party's registered samlSigningCertificate. So the relying party
// this job provisions carries a certificate made for this run, and every
// request is signed with its key — in both modes, because a development-mode
// service that verifies a present signature must accept this one too.
const rpSigning = (function () {
  const forge = require('node-forge');
  // 3072: product holds a key that signs XML to
  // saml.xmlSignatureMinRsaBits (#2479).
  const pair = crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
  const privateKeyPem = pair.privateKey.export({ type: 'pkcs8', format: 'pem' });
  const cert = forge.pki.createCertificate();
  cert.publicKey = forge.pki.publicKeyFromPem(
    pair.publicKey.export({ type: 'spki', format: 'pem' }));
  cert.serialNumber = '01' + crypto.randomBytes(8).toString('hex');
  cert.validity.notBefore = new Date(Date.now() - 60000);
  cert.validity.notAfter = new Date(Date.now() + 24 * 3600 * 1000);
  const name = [{ name: 'commonName', value: 'saml11-rp.example.com' }];
  cert.setSubject(name);
  cert.setIssuer(name);
  cert.sign(forge.pki.privateKeyFromPem(privateKeyPem), forge.md.sha256.create());
  const certB64 = forge.util.encode64(
    forge.asn1.toDer(forge.pki.certificateToAsn1(cert)).getBytes());
  return { privateKeyPem: privateKeyPem, certB64: certB64 };
})();

function signRequest(xml) {
  const where = "//*[local-name(.)='Request']";
  const sig = new SignedXml({
    privateKey: rpSigning.privateKeyPem, idAttribute: 'RequestID',
    canonicalizationAlgorithm: 'http://www.w3.org/2001/10/xml-exc-c14n#',
    signatureAlgorithm: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256'
  });
  sig.addReference({
    xpath: where,
    transforms: ['http://www.w3.org/2000/09/xmldsig#enveloped-signature',
                 'http://www.w3.org/2001/10/xml-exc-c14n#'],
    digestAlgorithm: 'http://www.w3.org/2001/04/xmlenc#sha256'
  });
  // First child: RequestAbstractType puts ds:Signature before the query.
  sig.computeSignature(xml, { location: { reference: where, action: 'prepend' } });
  return sig.getSignedXml();
}

function samlRequest(inner, id) {
  return soap(signRequest('<samlp:Request xmlns:samlp="' + NS_SAMLP + '" ' +
    'xmlns:saml="' + NS_SAML + '" RequestID="' + (id || ('_r' + Date.now())) + '" ' +
    'MajorVersion="1" MinorVersion="1" IssueInstant="' + new Date().toISOString() + '">' +
    inner + '</samlp:Request>'));
}

// A SAML 1.1 relying party's metadata: its signing key, and each assertion
// consumer WITH its profile — what samlAcsEndpoint is written from, and so
// what the shire a request names is answered by. `endpoints` is a list of
// [profile, location], the profile `browser-post` or `artifact-01`.
function saml11Metadata(entityId, certB64, endpoints) {
  log.debug('Entering saml11Metadata(). ' + entityId);
  const consumers = endpoints.map(function (one, i) {
    return '<md:AssertionConsumerService index="' + (i + 1) + '" ' +
      'Binding="urn:oasis:names:tc:SAML:1.0:profiles:' + one[0] + '" ' +
      'Location="' + one[1] + '"/>';
  }).join('');
  log.debug('Leaving saml11Metadata().');
  return '<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:' +
    'metadata" entityID="' + entityId + '"><md:SPSSODescriptor ' +
    'protocolSupportEnumeration="' + NS_SAMLP11 + '"><md:KeyDescriptor ' +
    'use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/' +
    'xmldsig#"><ds:X509Data><ds:X509Certificate>' + certB64 +
    '</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>' +
    consumers + '</md:SPSSODescriptor></md:EntityDescriptor>';
}

function statusOf(doc) {
  const el = byLocal(doc, 'StatusCode');
  return el ? (el.getAttribute('Value') || '') : '';
}

// A setting, changed and remembered so the end of the run can put it back.
//
// The SOURCE is remembered beside the value, and that is not bookkeeping for
// its own sake — it is the whole of the difference between restoring a setting
// and merely covering it. See restoreSettings().
const changedSettings = {};

async function setSetting(key, value) {
  if (!(key in changedSettings)) {
    const before = await request('GET', '/admin-api/config');
    const all = JSON.parse(before.body);
    // The rows are the groups' `settings`; a top-level `settings` is the
    // page's settings BLOCK since #446 (an object), not a list of rows.
    const row = (all.groups || []).reduce(function (rows, g) {
      return rows.concat(g.settings || []);
    }, Array.isArray(all.settings) ? all.settings : [])
      .filter(function (s) { return s.key === key; })[0];
    changedSettings[key] = { value: row ? row.value : undefined,
                             wasOverride: !!row && row.source === 'override' };
  }
  const body = {};
  body[key] = value;
  return api('/admin-api/config/set-many', body);
}

// ---------------------------------------------------------------------------
// PUTTING A SETTING BACK IS `reset`, NOT `set` WITH THE OLD VALUE, and the
// difference has already cost a run in this suite.
//
// The mock records where every value came from — `appconfig` for one the
// process started with, `override` for one changed at runtime — and a `set`
// always produces the second, even when the value written back is byte
// identical to what was there. A test that "restored" its settings with `set`
// therefore leaves a row reading `source: override` on a live container for
// ever, and the mock's own "no runtime override should be in force before
// this check runs" check then fails on the NEXT run against that same
// container, naming settings and no test at all. `spiffe_protocol.js` did
// exactly that with four of them.
//
// So `reset` is the operation that undoes an override rather than covering it,
// and the ONE exception is a setting that was ALREADY an override when this
// test arrived: for that one an override is what it goes back to, so it is put
// back with a `set`. `reset` also refuses a key with no override in force
// rather than reporting success, which is why the two cases are told apart here
// instead of being tried in turn.
// ---------------------------------------------------------------------------
async function restoreSettings() {
  const keys = Object.keys(changedSettings);
  if (!keys.length) {
    return;
  }
  const putBack = keys.filter(function (k) {
    return changedSettings[k].wasOverride;
  });
  const dropped = keys.filter(function (k) {
    return !changedSettings[k].wasOverride;
  });
  if (putBack.length) {
    const body = {};
    putBack.forEach(function (k) { body[k] = changedSettings[k].value; });
    await api('/admin-api/config/set-many', body);
  }
  for (const key of dropped) {
    await api('/admin-api/config/reset', { key: key });
  }
  log.info('restored ' + keys.length + ' setting(s): ' + dropped.length +
           ' reset' + (putBack.length ? ', ' + putBack.length +
           ' put back as the override each already was' : '') + ' :: ' +
           keys.join(', '));
}

// ===========================================================================
// ---------------------------------------------------------------------------
// THE TEST PEER (#586): three tenants of it, one per role, each registered
// in the default realm — where this job runs — as an ordinary application,
// with the peer's own entityID, return address and signing certificate. A
// run with no peer leaves all three null, and the sections that need them
// skip, saying so.
// ---------------------------------------------------------------------------
async function setUpPeer() {
  log.debug('Entering setUpPeer().');
  if (!testPeer.available()) {
    log.info(testPeer.skipReason('the SAML 1.1, SAML 2.0 and WS-Federation ' +
                                 'parties that receive'));
    log.debug('Leaving setUpPeer(). No peer.');
    return;
  }
  peer11 = await testPeer.tenant(testPeer.tenantId('saml11-rp'), BASE, BASE,
                                 { saml: { entityId: RP_PEER } });
  await registry.provision(registry.baseOf(BASE), {
    identifier: RP_PEER, name: 'The test peer as a SAML 1.1 relying party',
    protocols: ['saml11'], fields: testPeer.saml11Fields(peer11),
    why: 'the relying party that receives the Browser/POST response and ' +
         'resolves the Browser/Artifact artifact (#586)'
  });
  peer2 = await testPeer.tenant(testPeer.tenantId('saml2-sp'), BASE, BASE,
                                { saml: { entityId: SP_PEER } });
  await registry.provision(registry.baseOf(BASE), {
    identifier: SP_PEER, name: 'The test peer as a SAML 2.0 service provider',
    protocols: ['saml2'], fields: testPeer.saml2Fields(peer2),
    why: 'the service provider whose request the shared session answers (#586)'
  });
  peerWsfed = await testPeer.tenant(testPeer.tenantId('wsfed-rp'), BASE, BASE,
                                    { wsfed: { realm: WSFED_REALM } });
  log.debug('Leaving setUpPeer().');
}

// Hidden form fields of a page, decoded.
function hiddenFieldsOf(page) {
  log.debug('Entering hiddenFieldsOf().');
  const out = {};
  const re = /<input[^>]*type="hidden"[^>]*>/gi;
  let m = re.exec(page);
  while (m) {
    const name = /name="([^"]+)"/.exec(m[0]);
    const value = /value="([^"]*)"/.exec(m[0]);
    if (name) {
      out[name[1]] = value ? value[1].replace(/&quot;/g, '"')
        .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&#39;/g, "'")
        .replace(/&amp;/g, '&') : '';
    }
    m = re.exec(page);
  }
  log.debug('Leaving hiddenFieldsOf().');
  return out;
}

// The action of a page's first form, decoded.
function formActionOf(page) {
  log.debug('Entering formActionOf().');
  const m = /<form[^>]*action="([^"]*)"/i.exec(page);
  log.debug('Leaving formActionOf().');
  return m ? m[1].replace(/&amp;/g, '&') : '';
}

// The last record of `role` on a peer tenant after `since`.
async function peerSaw(view, role, since) {
  log.debug('Entering peerSaw().');
  const got = await testPeer.received(view.tenant, role, since);
  log.debug('Leaving peerSaw().');
  return got.events[got.events.length - 1] || null;
}

// SAML 1.1 at a relying party that is NOT this job: the Browser/POST
// response posted to the peer, which verifies it through ResponseID and
// AssertionID against the metadata's key; and a Browser/Artifact artifact
// the peer resolves itself, at the responder, with a request its own
// registered key signs.
async function theTestPeerRelyingParty(target) {
  log.debug('Entering theTestPeerRelyingParty().');
  if (!peer11) {
    log.info(testPeer.skipReason('the SAML 1.1 relying party that receives'));
    log.debug('Leaving theTestPeerRelyingParty(). No peer.');
    return;
  }
  // The peer registers each consumer with its profile (saml11Fields()), so
  // the shire picks it: /saml11/acs is Browser/POST and /saml11/artifact
  // Browser/Artifact. Both requests are Shibboleth's: lower-case `target`.
  const acs = peer11.urls.saml11Acs;
  const artifactAcs = peer11.urls.saml11Artifact;
  let since = await testPeer.mark(peer11.tenant);
  let res = await signIn({ providerId: RP_PEER, shire: acs, target: target,
                           time: String(Math.floor(Date.now() / 1000)) },
                         USER_POST);
  const fields = hiddenFieldsOf(res.body);
  check('the Browser/POST page posts to the peer\'s assertion consumer',
        res.status === HttpStatus.OK && formActionOf(res.body) === acs &&
        !!fields.SAMLResponse, 'status ' + res.status + ' ' +
        formActionOf(res.body));
  res = await request('POST', acs, form({ SAMLResponse: fields.SAMLResponse,
                                          TARGET: fields.TARGET || '' }),
                      FORM);
  let seen = await peerSaw(peer11, 'saml11', since);
  check('THE PEER ACCEPTED THE Browser/POST RESPONSE: both signatures ' +
        'verified through ResponseID and AssertionID, bearer, no ' +
        'InResponseTo, addressed to it, for the person who signed in',
        res.status === HttpStatus.OK && !!seen && seen.ok === true &&
        seen.profile === 'post' && seen.responseSignatureValid === true &&
        seen.assertionSignatureValid === true &&
        seen.nameIdentifier === USER_POST &&
        seen.audiences.indexOf(RP_PEER) >= 0,
        'status ' + res.status + ' ' + JSON.stringify(seen).slice(0, 600));
  since = await testPeer.mark(peer11.tenant);
  res = await signIn({ providerId: RP_PEER, shire: artifactAcs,
                       target: target,
                       time: String(Math.floor(Date.now() / 1000)) },
                     USER_ARTIFACT);
  const location = res.headers.location || '';
  check('the shire registered on artifact-01 redirects to the peer\'s ' +
        'artifact consumer',
        res.status === HttpStatus.SEE_OTHER && !!artifactAcs &&
        urls.isAt(location, artifactAcs) &&
        /[?&]SAMLart=/.test(location), 'status ' + res.status + ' ' + location);
  res = await request('GET', location);
  seen = await peerSaw(peer11, 'saml11', since);
  check('THE PEER RESOLVED THE ARTIFACT ITSELF, at the responder, with a ' +
        'request its own registered key signed, and got the cm:artifact ' +
        'assertion for the person who signed in',
        res.status === HttpStatus.OK && !!seen && seen.ok === true &&
        seen.profile === 'artifact' &&
        seen.confirmationMethods.indexOf(CM_ARTIFACT) >= 0 &&
        seen.nameIdentifier === USER_ARTIFACT,
        'status ' + res.status + ' ' + JSON.stringify(seen).slice(0, 600));
  log.debug('Leaving theTestPeerRelyingParty().');
}

// SINGLE SIGN-ON INTO SAML 2.0, from a service provider that is not this
// job: the peer's SP-initiated AuthnRequest (redirect binding, signed by its
// registered key) followed with this job's cookie jar, answered with no
// sign-in screen, and the Response posted back to the peer, which verifies
// it and records who it names. Without a peer it skips, saying so, in both
// modes: the development realm's own mock service provider it fell back on
// was deleted (#592).
async function theSaml2SessionIsShared(who) {
  log.debug('Entering theSaml2SessionIsShared().');
  if (!peer2) {
    log.info(testPeer.skipReason('the SAML 2.0 service provider the ' +
                                 'session is shared with'));
    log.debug('Leaving theSaml2SessionIsShared(). No peer.');
    return;
  }
  const since = await testPeer.mark(peer2.tenant);
  let res = await request('GET', peer2.urls.saml2Login + '?binding=post');
  const start = res.headers.location || '';
  check('the peer starts SP-initiated SAML 2.0 with a redirect to this ' +
        'identity provider', res.status === HttpStatus.FOUND &&
        urls.isAt(start, BASE + '/saml2/sso') &&
        new URL(start).search !== '', 'status ' + res.status +
        ' ' + start.slice(0, 160));
  res = await request('GET', start);
  for (let hops = 0; (res.status === HttpStatus.FOUND || res
    .status === HttpStatus.SEE_OTHER) && hops < 8;
       hops++) {
    const where = res.headers.location || '';
    if (!/^(\/authn\/|\/saml2\/sso)/.test(where.replace(BASE, ''))) {
      break;
    }
    res = await request('GET', where);
  }
  const fields = hiddenFieldsOf(res.body);
  check('THE SAME SESSION ANSWERS IT: a SAML 2.0 Response with no sign-in ' +
        'screen, posted to the peer',
        res.status === HttpStatus.OK && !!fields.SAMLResponse &&
        !/\/authn\/signin\.js/.test(res.body) &&
        formActionOf(res.body) === peer2.urls.saml2Acs,
        'status ' + res.status + ' ' + formActionOf(res.body));
  res = await request('POST', peer2.urls.saml2Acs, form(fields), FORM);
  const seen = await peerSaw(peer2, 'saml2', since);
  check('and the peer accepted it: signed, in response to its own request, ' +
        'addressed to it, naming the person the session belongs to',
        res.status === HttpStatus.OK && !!seen && seen.ok === true &&
        seen.solicited === true && seen.nameId !== '' &&
        (seen.nameId === who || PRODUCT),
        'status ' + res.status + ' ' + JSON.stringify(seen).slice(0, 600));
  log.debug('Leaving theSaml2SessionIsShared().');
}

// WS-FEDERATION AT A RELYING PARTY THAT RECEIVES: a sign-in, and the
// sign-in response posted to the peer, which verifies the token against the
// federation metadata's key and records whom it names and for which realm.
async function theWsfedRelyingPartyReceives(wreply, who) {
  log.debug('Entering theWsfedRelyingPartyReceives().');
  if (!peerWsfed) {
    log.info(testPeer.skipReason('the WS-Federation relying party that ' +
                                 'receives'));
    log.debug('Leaving theWsfedRelyingPartyReceives(). No peer.');
    return;
  }
  const since = await testPeer.mark(peerWsfed.tenant);
  cookie = '';
  let res = await request('GET', '/wsfed?' + form({ wa: 'wsignin1.0',
    wtrealm: WSFED_REALM, wreply: wreply, wctx: 'ctx-' + runStamp() }));
  for (let hops = 0; hops < 10; hops++) {
    if ((res.status === HttpStatus.FOUND || res
      .status === HttpStatus.SEE_OTHER) &&
        /\/authn\/login/.test(res.headers.location || '')) {
      res = await screenSignIn(res.headers.location, who);
      continue;
    }
    const where = (res.headers.location || '').replace(BASE, '');
    if ((res.status === HttpStatus.FOUND || res
      .status === HttpStatus.SEE_OTHER) &&
        /^(\/authn\/|\/wsfed)/.test(where)) {
      res = await request('GET', where);
      continue;
    }
    break;
  }
  const fields = hiddenFieldsOf(res.body);
  check('the sign-in response is a form posting a wresult to the peer',
        res.status === HttpStatus.OK && !!fields.wresult &&
        formActionOf(res.body) === wreply,
        'status ' + res.status + ' ' + formActionOf(res.body));
  res = await request('POST', wreply, form(fields), FORM);
  const seen = await peerSaw(peerWsfed, 'wsfed', since);
  check('THE PEER ACCEPTED THE TOKEN: its signature verified against the ' +
        'federation metadata, for this realm, naming the person who signed ' +
        'in, with wctx returned', res.status === HttpStatus.OK && !!seen &&
        seen.ok === true && seen.signatureValid === true &&
        seen.audiences.indexOf(WSFED_REALM) >= 0 &&
        seen.subject !== '' && /^ctx-/.test(seen.wctx || ''),
        'status ' + res.status + ' ' + JSON.stringify(seen).slice(0, 600));
  log.debug('Leaving theWsfedRelyingPartyReceives().');
}

async function main() {
  log.debug('Entering main().');
  log.info('driving the SAML 1.1 browser profiles at ' + BASE +
           '. relyingParty=' + RP);

  // NOTHING LISTENING IS A SKIP; A SERVICE WITHOUT THE PROFILE IS A FAILURE.
  // The two are different facts and collapsing them loses the one that matters.
  // `sts_dpop.js` skips the same way and for the same reason — an environment
  // with no STS in it has not failed this test — but a service that ANSWERS and
  // has no /saml11 on it is a submodule pinned before the profile landed, and a
  // job that skipped there would report a whole protocol family as green while
  // never having exercised a line of it.
  let reachable = null;
  try {
    reachable = await request('GET', '/saml11');
  } catch (e) {
    declineToRun(log, 'nothing is listening at ' + BASE + ' (' + e.message +
                 '). Set WSTRUST_STS_URL or OID4VCI_ISSUER_URL, or start ' +
                 'the sts service.');
    log.debug('Leaving main().');
    return;
  }
  assert.strictEqual(reachable.status, HttpStatus.OK,
    'GET /saml11 answered ' + reachable.status + ' at ' + BASE + '. This is a ' +
    'mock STS without the SAML 1.1 browser profiles on it — they landed in ' +
    'that repository on 2026-08-24, so the sts/ submodule is pinned before ' +
    'them. Bump the gitlink (see sts/docs/parent-project-migration.md) or ' +
    'point WSTRUST_STS_URL at a service that has them.');

  // The three profile counters BEFORE this run touches anything. They are
  // asserted as deltas below rather than as absolutes, and that is not
  // fastidiousness: the instance may be one somebody else is already driving,
  // and an earlier run of this very file leaves assertions cached by design.
  // Absolutes made the second run against one instance fail, which is the
  // failure that produced this baseline.
  let baseline = { artifactsAwaitingResolution: 0, assertionsHeldByReference: 0,
                   flowsHeldForSignIn: 0 };
  try {
    baseline = JSON.parse((await request('GET', '/admin-api/saml11')).body);
  } catch (e) {
    // The management API is not gated, so this should not fail — but a baseline
    // of zeroes only makes the deltas below stricter, never looser, so there is
    // nothing to abandon the run over.
    log.warn('could not read the counter baseline (' + e.message + '); using zeroes.');
  }

  // -------------------------------------------------------------------------
  heading('the pages a person reaches by clicking');
  // SINCE #584 THE PAGE IS DRAWN IN THE BROWSER: the shell carries the
  // profile's description as its view in data-sts-state, and the sentences
  // a person reads come from the page's catalog, served as static JSON under
  // /web. Both halves are asserted, the words from the English catalog.
  const stateMatch = /data-sts-state="([^"]*)"/.exec(reachable.body);
  let described = null;
  try {
    described = stateMatch ? JSON.parse(stateMatch[1].replace(/&quot;/g, '"')
      .replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>')
      .replace(/&amp;/g, '&')) : null;
  } catch (e) {
    log.debug('Caught in main(): ' + ((e && e.message) || e));
    described = null;
  }
  const profileView = (described && described.view) || {};
  const words = await request('GET',
                              '/web/locales/describeSaml11/en.json');
  check('GET /saml11 describes the profile',
        profileView.kind === 'saml11' && profileView.paths &&
        /\/saml11\/sso/.test(String(profileView.paths.sso)) &&
        /inter-site transfer service/i.test(words.body),
        JSON.stringify(profileView).slice(0, 200));
  check('it says up front that SAML 1.1 has no request message',
        /no request message/i.test(words.body), 'catalog ' + words.status);
  let res = await request('GET', '/saml11/sso');
  check('GET /saml11/sso with no parameters describes itself rather than 400ing',
        res.status === HttpStatus.OK && /TARGET/.test(res.body), 'status ' + res
          .status);
  res = await request('GET', '/saml11/responder');
  check('GET on the responder describes it rather than 405ing',
        res.status === HttpStatus.OK && /AssertionArtifact/.test(res.body),
          'status ' + res.status);
  check('the responder page says nothing authenticates a caller',
        /Nothing authenticates a caller/i.test(res.body));

  // -------------------------------------------------------------------------
  heading('the metadata');
  res = await request('GET', '/saml11/metadata');
  check('it answers 200', res.status === HttpStatus.OK, 'status ' + res.status);
  check('its content type is application/samlmetadata+xml',
        /samlmetadata/.test(res.headers['content-type'] || ''),
        res.headers['content-type']);
  // The signing key is regenerated on every start, so a cached copy describes a
  // key that is gone and the failure looks like a broken signature.
  check('it is served no-store', res.headers['cache-control'] === 'no-store',
        res.headers['cache-control']);
  let doc = parse(res.body);
  const unscopedEntityId = doc.documentElement.getAttribute('entityID');
  // ONE ISSUER PER REALM (iya-sts #523): the providerID is the realm's OAuth
  // issuer, the `issuer` its authorization server metadata publishes.
  const asMeta = await request('GET', '/.well-known/oauth-authorization-server');
  const oauthIssuer = asMeta.status === HttpStatus.OK
    ? String(JSON.parse(asMeta.body).issuer || '') : '';
  check('the providerID is the realm\'s OAuth issuer (#523)',
        !!oauthIssuer && unscopedEntityId === oauthIssuer,
        unscopedEntityId + ' vs ' + oauthIssuer);
  // #523: the one document for both SAML versions — the enumeration is a
  // list, and SAML 1.1 is in it.
  check('protocolSupportEnumeration names the SAML 1.1 PROTOCOL',
        /protocolSupportEnumeration="[^"]*urn:oasis:names:tc:SAML:1\.1:protocol[\s"]/
          .test(res.body));
  check('there is an IDPSSODescriptor', !!byLocal(doc, 'IDPSSODescriptor'));
  // A Shibboleth service provider looks for its attribute authority in the
  // second descriptor and will not find it inside the first.
  check('there is an AttributeAuthorityDescriptor for the query half',
        !!byLocal(doc, 'AttributeAuthorityDescriptor'));
  check('it advertises Browser/POST',
        res.body.indexOf('urn:oasis:names:tc:SAML:1.0:profiles:browser-post') >= 0);
  check('it advertises Browser/Artifact',
        res.body.indexOf('urn:oasis:names:tc:SAML:1.0:profiles:artifact-01') >= 0);
  check('it advertises Shibboleth\'s AuthnRequest profile',
        res.body.indexOf('urn:mace:shibboleth:1.0:profiles:AuthnRequest') >= 0);
  check('it publishes an AttributeService over the SOAP binding',
        /AttributeService Binding="urn:oasis:names:tc:SAML:1.0:bindings:SOAP-binding"/.test(res.body));
  // Not an omission: SAML 1.1 has no Single Logout. Since #523 the document
  // is SAML 2.0's as well, so its SingleLogoutServices are there — every one
  // on a SAML 2.0 binding, none on a 1.x one.
  check('no SingleLogoutService on a SAML 1.x binding, because SAML 1.1 has ' +
        'no Single Logout',
        !/SingleLogoutService Binding="urn:oasis:names:tc:SAML:1\./
          .test(res.body));
  check('ds:Signature is the FIRST child of EntityDescriptor',
        doc.documentElement.firstChild &&
        doc.documentElement.firstChild.localName === 'Signature',
        doc.documentElement.firstChild ? doc.documentElement.firstChild.localName : 'nothing');
  const certEl = byLocal(doc, 'X509Certificate');
  check('it publishes a signing certificate', !!certEl);
  if (certEl) {
    signingCertPem = pemOf((certEl.textContent || '').replace(/\s+/g, ''));
  }

  // IN PRODUCT MODE A PROVIDER NOBODY REGISTERED GETS NO DOCUMENT (iya-sts
  // #112): /saml11/metadata/{rp} answers 404 for a name no application
  // registers, so the scoped-document checks below run where a document is
  // minted — development, or a product sts from before #112 — and product
  // asserts the refusal instead. `RP` is registered further down.
  const productHere = await registry.isProduct(registry.baseOf(BASE));
  let scopedEntityId = null;
  // The relying party's path segment, read off the endpoints its document
  // publishes (the providerID is no longer per relying party, #523).
  let slug = null;
  const slugIn = function (body) {
    const m = /\/saml11\/sso\/([^"?<]+)/.exec(body || '');
    return m ? decodeURIComponent(m[1]) : null;
  };
  res = await request('GET', '/saml11/metadata/' + encodeURIComponent(RP));
  if (productHere && res.status === HttpStatus.NOT_FOUND) {
    check('product: an unregistered relying party gets no metadata document (404)',
          res.status === HttpStatus.NOT_FOUND, 'status ' + res.status);
  } else {
    doc = parse(res.body);
    scopedEntityId = doc.documentElement.getAttribute('entityID');
    slug = slugIn(res.body);
    check('a scoped document names the SAME providerID, the realm\'s one ' +
          'issuer (#523)', scopedEntityId === unscopedEntityId,
          scopedEntityId + ' vs ' + unscopedEntityId);
    check('its endpoints carry the same path segment',
          res.body.indexOf('/saml11/sso/') >= 0 && res.body.indexOf('/saml11/responder/') >= 0);
  }
  // In development the ask is what registers it: a relying party can be
  // pointed at this service before anything at all has been provisioned.
  res = await request('GET', '/saml11/metadata/' + encodeURIComponent('urn:test:never:seen'));
  if (productHere) {
    check('product: no document for an identifier nobody registered (404; 200 before #112)',
          res.status === HttpStatus.NOT_FOUND || res.status === HttpStatus.OK,
            'status ' + res.status);
  } else {
    check('a document is minted for an identifier nobody registered', res
      .status === HttpStatus.OK,
          'status ' + res.status);
  }

  // -------------------------------------------------------------------------
  heading('Browser/POST, end to end');
  const target = BASE + '/done?x=1';
  // THIS JOB IS THE RELYING PARTY, and it reads every answer at the identity
  // provider, so its assertion consumer is an address nothing dials — the
  // service's own `/saml11/rp` was deleted (#592).
  const acs = 'https://rp-' + runStamp() + '.saml11.example.test/SAML/POST';
  // ITS ARTIFACT CONSUMER, AT A LOCATION OF ITS OWN. Nothing in a SAML 1.1
  // request picks the profile: the binding registered for the shire does
  // (samlAcsEndpoint, from consumed metadata), so this relying party's
  // metadata names `acs` browser-post and `artifactAcs` artifact-01, the way
  // a Shibboleth SP's /SAML/POST and /SAML/Artifact are. `unboundAcs` is
  // registered with no binding, so saml11.defaultProfile answers it.
  const artifactAcs = 'https://rp-' + runStamp() +
                      '.saml11.example.test/SAML/Artifact/rp';
  const unboundAcs = 'https://rp-' + runStamp() +
                     '.saml11.example.test/SAML/Unbound';

  // THE RELYING PARTY, IN THE REGISTRY, BEFORE THE FIRST FLOW.
  //
  // It goes here rather than at the top of main() because `acs` is what makes
  // it worth registering, and this is the line that settles it. The section
  // just above proved the OTHER half of the same fact — that a metadata
  // document is minted for an identifier nobody registered — and the two are
  // not in tension: the mock REQUIRES no registration, and an entry created by
  // a sighting knows the identifier and nothing else. This one knows where a
  // response is posted and what family this party was declared for.
  //
  // `RP` carries this process's stamp, so nothing here is shared with another
  // run and every assertion below is still on this job's own litter.
  PRODUCT = await registry.isProduct(registry.baseOf(BASE));
  for (const who of [USER_POST, USER_ARTIFACT, USER_UNREGISTERED, 'erin', 'frank',
                     'grace', 'heidi', 'ivan', 'judy', 'lana']) {
    await registry.ensurePerson(registry.baseOf(BASE), who, PASSWORD);
  }
  await registry.provision(registry.baseOf(BASE), {
    identifier: RP,
    name: 'SAML 1.1 protocol test relying party',
    protocols: ['saml11'],
    fields: {
      samlEntityId: [RP],
      samlAssertionConsumerService: [acs, artifactAcs, unboundAcs],
      samlSigningCertificate: [rpSigning.certB64],
      samlSpMetadata: saml11Metadata(RP, rpSigning.certB64, [
        ['browser-post', acs], ['artifact-01', artifactAcs]])
    },
    why: 'the relying party providerId names in every flow below'
  });
  await setUpPeer();

  heading('SAML 1.1-only service-provider metadata');
  const metadataRp = RP + ':metadata';
  const metadataAcs = 'https://rp-' + runStamp() +
                      '.saml11.example.test/SAML/Artifact';
  const newApplication = await request('GET',
    '/admin-api/applications/new');
  const newApplicationFields = JSON.parse(newApplication.body).fields || [];
  const metadataField = newApplicationFields.filter(function (one) {
    return one.attribute === 'samlSpMetadata';
  })[0];
  check('the new-application form offers metadata for SAML 1.1',
        metadataField &&
        Array.isArray(metadataField.families) &&
        metadataField.families.indexOf('saml11') >= 0,
        JSON.stringify(metadataField || null));
  await registry.provision(registry.baseOf(BASE), {
    identifier: metadataRp,
    name: 'SAML 1.1 metadata-only relying party',
    protocols: ['saml11'],
    fields: { samlEntityId: [metadataRp] },
    why: 'the metadata-only relying party used to test SAML 1.1 descriptor ' +
         'consumption'
  });
  const metadataDocument =
    '<md:EntityDescriptor xmlns:md="' +
    'urn:oasis:names:tc:SAML:2.0:metadata" entityID="' + metadataRp + '">' +
    '<md:SPSSODescriptor protocolSupportEnumeration="' + NS_SAMLP11 + '">' +
    '<md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="' +
    'http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>' +
    rpSigning.certB64 + '</ds:X509Certificate></ds:X509Data></ds:KeyInfo>' +
    '</md:KeyDescriptor><md:AssertionConsumerService index="0" ' +
    'isDefault="true" Binding="urn:oasis:names:tc:SAML:1.0:profiles:' +
    'artifact-01" Location="' + metadataAcs + '"/>' +
    '</md:SPSSODescriptor></md:EntityDescriptor>';
  const createdMetadataRp = metadataRp + ':create';
  const createdMetadataAcs = metadataAcs + '-create';
  const createdMetadataDocument = metadataDocument
    .replace(metadataRp, createdMetadataRp)
    .replace(metadataAcs, createdMetadataAcs);
  const createdMetadata = await registry.provision(
    registry.baseOf(BASE), {
      identifier: createdMetadataRp,
      name: 'SAML 1.1 metadata configured at creation',
      protocols: ['saml11'],
      fields: { samlEntityId: [createdMetadataRp],
                samlSpMetadata: createdMetadataDocument },
      why: 'the new-application form consumes supplied SAML 1.1 metadata'
    });
  const createdMetadataAcsValue = registry.valuesOf(
    createdMetadata.attributes.samlAcsEndpoint).join(' ');
  check('creating a SAML 1.1 application consumes its metadata field',
        urls.holds(createdMetadataAcsValue, createdMetadataAcs) &&
        registry.valuesOf(createdMetadata.attributes.samlSigningCertificate)
          .indexOf(rpSigning.certB64) >= 0,
        createdMetadataAcsValue);
  res = await api('/admin-api/saml2/upload-metadata',
                  { sp: metadataRp, document: metadataDocument });
  const metadataUpload = JSON.parse(res.body);
  check('SAML 1.1-only metadata upload is consumed',
        res.status === HttpStatus.OK && metadataUpload.ok,
        'status ' + res.status + ' ' +
        JSON.stringify(metadataUpload.errors || metadataUpload.message));
  check('its ACS and signing certificate are registered',
        metadataUpload.assertionConsumerServices &&
        urls.holds(metadataUpload.assertionConsumerServices, metadataAcs) &&
        metadataUpload.signingCertificates === 1,
        JSON.stringify(metadataUpload));

  const metadataFlow = await signIn({
    providerId: metadataRp, shire: metadataAcs, TARGET: target
  }, USER_ARTIFACT);
  const metadataLocation = metadataFlow.headers.location || '';
  const metadataArtifact = decodeURIComponent(
    (/[?&]SAMLart=([^&]+)/.exec(metadataLocation) || [])[1] || '');
  check('the registered artifact binding selects Browser/Artifact',
        metadataFlow.status === HttpStatus.SEE_OTHER && !!metadataArtifact,
        'status ' + metadataFlow.status + ' ' + metadataLocation);
  if (metadataArtifact) {
    const metadataRequestId = '_metadata' + Date.now();
    const metadataResolve = await request('POST', '/saml11/responder',
      samlRequest('<samlp:AssertionArtifact>' + metadataArtifact +
                  '</samlp:AssertionArtifact>', metadataRequestId), XML);
    const metadataAssertion = byLocal(parse(metadataResolve.body), 'Assertion');
    check('the metadata-registered signing key resolves the artifact',
          metadataResolve.status === HttpStatus.OK &&
          statusOf(parse(metadataResolve.body)) === 'samlp:Success' &&
          !!metadataAssertion,
          'status ' + metadataResolve.status + ' ' +
          statusOf(parse(metadataResolve.body)));
    check('the resolved assertion is bound to the artifact',
          !!metadataAssertion &&
          textOf(metadataAssertion, 'ConfirmationMethod') === CM_ARTIFACT,
          metadataAssertion ? textOf(metadataAssertion, 'ConfirmationMethod')
                            : 'no assertion');
  }

  // THE SHIBBOLETH 1.3 FORM WITH A POST BINDING CONSUMED FROM METADATA
  // (#293, WP5, 2026-10-13). The artifact case above shows the profile chosen
  // by a consumed binding; this is the other one, and the form as the
  // Shibboleth SP 1.3 sends it — `providerId`, `shire`, lower-case `target`
  // and `time`. `time` is accepted and ignored
  // (saml11_sso.ts), so a stale one is answered exactly as a current one.
  heading('the Shibboleth 1.3 form, its profile from a consumed POST binding');
  const postRp = RP + ':metadata-post';
  const postAcs = 'https://rp-' + runStamp() +
                  '.saml11.example.test/SAML/POST';
  await registry.provision(registry.baseOf(BASE), {
    identifier: postRp,
    name: 'SAML 1.1 metadata-only relying party (POST)',
    protocols: ['saml11'],
    fields: { samlEntityId: [postRp] },
    why: 'the relying party whose consumed binding is Browser/POST'
  });
  res = await api('/admin-api/saml2/upload-metadata', { sp: postRp,
    document: metadataDocument.replace(metadataRp, postRp)
      .replace('urn:oasis:names:tc:SAML:1.0:profiles:artifact-01',
               'urn:oasis:names:tc:SAML:1.0:profiles:browser-post')
      .replace(metadataAcs, postAcs) });
  const postUpload = JSON.parse(res.body);
  check('SAML 1.1 metadata naming a browser-post endpoint is consumed',
        res.status === HttpStatus.OK && postUpload.ok &&
        urls.holds(postUpload.assertionConsumerServices, postAcs),
        'status ' + res.status + ' ' + JSON.stringify(postUpload));
  const postTarget = 'https://rp-' + runStamp() +
                     '.saml11.example.test/landing?x=1&y=2';
  for (const [when, time] of [
    ['a current time', String(Math.floor(Date.now() / 1000))],
    ['a stale time, which is ignored', '1']]) {
    const postFlow = await signIn({ providerId: postRp, shire: postAcs,
                                    target: postTarget, time: time },
                                  USER_POST);
    const posted = hiddenFieldsOf(postFlow.body);
    check('the Shibboleth 1.3 form with ' + when + ' ends ' +
          'on the Browser/POST page the consumed binding selects, posting ' +
          'to the shire with the lower-case target as TARGET',
          postFlow.status === HttpStatus.OK && formActionOf(postFlow
            .body) === postAcs &&
          !!posted.SAMLResponse && posted.TARGET === postTarget,
          'status ' + postFlow.status + ' ' + formActionOf(postFlow.body) +
          ' ' + JSON.stringify(Object.keys(posted)));
    const assertion = byLocal(parse(samlResponseIn(postFlow.body) ||
                                    '<x/>'), 'Assertion');
    check('and its assertion is a bearer one for that relying party (' +
          when + ')',
          !!assertion && textOf(assertion, 'ConfirmationMethod') ===
            'urn:oasis:names:tc:SAML:1.0:cm:bearer' &&
          textOf(assertion, 'Audience') === postRp,
          assertion ? textOf(assertion, 'ConfirmationMethod') + ' ' +
                      textOf(assertion, 'Audience') : 'no assertion');
  }

  if (!scopedEntityId) {
    // Product (#112): the scoped document exists now that `RP` is registered.
    res = await request('GET', '/saml11/metadata/' + encodeURIComponent(RP));
    scopedEntityId = res.status === HttpStatus.OK
      ? parse(res.body).documentElement.getAttribute('entityID') : null;
    slug = res.status === HttpStatus.OK ? slugIn(res.body) : null;
    check('product: the registered relying party gets its scoped document, ' +
          'under the realm\'s one providerID (#523)',
          !!scopedEntityId && scopedEntityId === unscopedEntityId && !!slug,
          'status ' + res.status + ' ' + scopedEntityId);
  }
  res = await signIn({ providerId: RP, shire: acs, TARGET: target }, USER_POST);
  check('the flow ends on the auto-post page',
        res.status === HttpStatus.OK && /saml11-form/.test(res.body),
          'status ' + res.status);
  const csp = res.headers['content-security-policy'] || '';
  const scriptSrc = (/script-src ([^;]*)/.exec(csp) || [])[1] || '';
  // The exception is exactly as wide as the scripts the page drew and no
  // wider. The whole family of reflected-content problems depends on it
  // staying that way. Since ASVS 5.0.0 3.4.3 (#2402) a scripted page names
  // its script by the response's nonce and the sha384 hash of its bytes,
  // never by 'self' (common/script_integrity.ts): nothing else may appear —
  // no 'self', no 'unsafe-inline', no host or scheme source.
  check('script-src is the response\'s nonce and sha384 hashes, no wider',
        /^'nonce-[\w-]+'( 'sha384-[\w+/=]+')+$/.test(scriptSrc.trim()),
        'script-src ' + scriptSrc);
  // RFC 9700 §4.14, and the clause has no fallback from default-src — a page
  // that sets the whole header can lose it with nothing failing.
  check('frame-ancestors survived the relaxation', /frame-ancestors/.test(csp), csp);
  // With scripting off the button is the whole mechanism, so it is a real
  // control and not a hidden fallback.
  check('the page carries a real submit button', /<button type="submit">/.test(res.body));
  check('the form posts to the shire', res.body.indexOf('action="' + acs + '"') >= 0);
  // SAML 1.1's RelayState. An identity provider that decoded and re-encoded it
  // produces the same symptom as a lost session.
  check('TARGET is echoed back byte for byte',
        res.body.indexOf('value="' + target.replace(/&/g, '&amp;') + '"') >= 0 ||
        res.body.indexOf('value="' + target + '"') >= 0);

  const postXml = samlResponseIn(res.body);
  check('there is a SAMLResponse', !!postXml);
  doc = parse(postXml);
  let root = doc.documentElement;
  check('it is a samlp:Response in the 1.0 PROTOCOL namespace — 1.1 renamed neither schema',
        root.localName === 'Response' && root.namespaceURI === NS_SAMLP, root.namespaceURI);
  check('it is identified by ResponseID, not ID',
        !!root.getAttribute('ResponseID') && !root.getAttribute('ID'));
  check('the version is two attributes, MajorVersion and MinorVersion',
        root.getAttribute('MajorVersion') === '1' && root.getAttribute('MinorVersion') === '1');
  // §4.2.1.4. It is what stops a response being replayed at another relying
  // party.
  check('Recipient names the assertion consumer', root.getAttribute('Recipient') === acs,
        root.getAttribute('Recipient'));
  // Trap 3. Porting SAML 2.0 code puts one here, naming a RequestID nobody minted.
  check('InResponseTo is ABSENT — there was no request to be in response to',
        !root.getAttribute('InResponseTo'), root.getAttribute('InResponseTo'));
  // Trap: a SAML 1.1 status is a QName resolved against the document's
  // namespaces, not a URI. The 2.0 spelling resolves to nothing at all.
  check('the status is the QName samlp:Success, not a URI',
        statusOf(doc) === 'samlp:Success', statusOf(doc));
  check('ds:Signature is the FIRST child of the Response',
        root.firstChild && root.firstChild.localName === 'Signature',
        root.firstChild ? root.firstChild.localName : 'nothing');

  let assertionEl = byLocal(root, 'Assertion');
  check('it carries an assertion', !!assertionEl);
  check('the assertion is in the 1.0 assertion namespace',
        assertionEl.namespaceURI === NS_SAML, assertionEl.namespaceURI);
  check('the assertion is identified by AssertionID, not ID',
        !!assertionEl.getAttribute('AssertionID') && !assertionEl.getAttribute('ID'));
  // The bug this whole file exists partly to guard: an invented Id attribute
  // that the schema does not have and that the reference then points at.
  check('the assertion carries NO invented Id attribute',
        !assertionEl.getAttribute('Id'), assertionEl.getAttribute('Id'));
  check('the Response carries no invented Id attribute either',
        !root.getAttribute('Id'), root.getAttribute('Id'));
  const refUri = (/<(?:ds:)?Reference URI="([^"]*)"/.exec(postXml) || [])[1] || '';
  check('the first signature reference names a real id, not #_0',
        refUri !== '#_0' && refUri.length > 1, refUri);
  // The Issuer is an ATTRIBUTE in SAML 1.1. A 2.0-shaped reader looking for a
  // child element finds nothing.
  check('the Issuer is an ATTRIBUTE of Assertion, not a child element',
        !!assertionEl.getAttribute('Issuer') && !childByLocal(assertionEl, 'Issuer'),
        assertionEl.getAttribute('Issuer'));
  check('the issuer is the realm\'s one providerID, its OAuth issuer (#523)',
        assertionEl.getAttribute('Issuer') === scopedEntityId &&
        assertionEl.getAttribute('Issuer') === oauthIssuer,
        assertionEl.getAttribute('Issuer') + ', expected ' + scopedEntityId);
  check('ds:Signature is the LAST child of the assertion',
        assertionEl.lastChild && assertionEl.lastChild.localName === 'Signature',
        assertionEl.lastChild ? assertionEl.lastChild.localName : 'nothing');
  check('the condition is AudienceRestrictionCondition, not AudienceRestriction',
        !!byLocal(assertionEl, 'AudienceRestrictionCondition'));
  check('the audience is the relying party', textOf(assertionEl, 'Audience') === RP,
        textOf(assertionEl, 'Audience'));
  // Trap 1.
  check('the confirmation method is cm:bearer for Browser/POST',
        textOf(assertionEl, 'ConfirmationMethod') === CM_BEARER,
        textOf(assertionEl, 'ConfirmationMethod'));
  // The single-use policy (oasis-sstc-saml-bindings-1.1 section 4.1.2) is
  // the RELYING PARTY's to keep, so a DoNotCacheCondition is optional: iya-sts
  // sends none by default since #189 (saml11.doNotCacheCondition), because a
  // stock Shibboleth SP refuses it. Either form is correct, which also keeps
  // this job green against an sts pinned from before #189.
  const doNotCache = byLocal(assertionEl, 'DoNotCacheCondition');
  check('a DoNotCacheCondition, when present, sits in the Conditions',
        !doNotCache || (doNotCache.parentNode &&
                        doNotCache.parentNode.localName === 'Conditions'));
  check('there is a SubjectLocality recording where the browser was',
        !!byLocal(assertionEl, 'SubjectLocality'));
  check('there is an AuthenticationStatement',
        !!byLocal(assertionEl, 'AuthenticationStatement'));
  const nameIdEl = byLocal(assertionEl, 'NameIdentifier');
  check('the subject is whoever was typed at the screen',
        (nameIdEl.textContent || '').trim() === USER_POST);
  check('the NameIdentifier carries a NameQualifier',
        !!nameIdEl.getAttribute('NameQualifier'), nameIdEl.getAttribute('NameQualifier'));
  const attrEls = assertionEl.getElementsByTagNameNS('*', 'Attribute');
  check('attributes are AttributeName + AttributeNamespace pairs, not one Name',
        attrEls.length > 0 && !!attrEls[0].getAttribute('AttributeName') &&
        !!attrEls[0].getAttribute('AttributeNamespace') && !attrEls[0].getAttribute('Name'),
        attrEls.length + ' attribute(s)');
  let sawMace = false;
  for (let i = 0; i < attrEls.length; i++) {
    // Two spellings of the same urn:mace attribute: the namespace-and-name
    // split sts sent before #189, and the whole URN under Shibboleth's URI
    // namespace, which a stock Shibboleth attribute map reads (#189).
    const ns = attrEls[i].getAttribute('AttributeNamespace') || '';
    const name = attrEls[i].getAttribute('AttributeName') || '';
    if (ns.indexOf('urn:mace:dir') === 0 ||
        (ns === 'urn:mace:shibboleth:1.0:attributeNamespace:uri' &&
         name.indexOf('urn:mace:dir:attribute-def:') === 0)) {
      sawMace = true;
    }
  }
  // Sent beside the AD FS claim URIs so the mock is usable against a service
  // provider configured for either without a mapper being written first.
  check('the Shibboleth urn:mace attributes are sent as well as the claim URIs', sawMace);

  // Trap 2, both halves at once.
  heading('the signatures, resolved through the attributes SAML 1.1 actually uses');
  let sig = verifySignature(postXml, 'Response', 'ResponseID', signingCertPem);
  check('the Response signature verifies through ResponseID', sig.ok,
        sig.present ? sig.why : 'unsigned');
  sig = verifySignature(postXml, 'Assertion', 'AssertionID', signingCertPem);
  check('the assertion signature verifies through AssertionID', sig.ok,
        sig.present ? sig.why : 'unsigned');
  // Two signed elements in one document is exactly what used to make xml-crypto
  // refuse both, reporting a signature-wrapping attack on a document this
  // service built itself. Both verifying above is the regression guard; this
  // says why it is two rather than one.
  check('BOTH documents are signed, which is the case the Id="_0" collision broke',
        !!childByLocal(root, 'Signature') && !!childByLocal(assertionEl, 'Signature'));

  // -------------------------------------------------------------------------
  heading('Browser/Artifact, end to end');
  res = await signIn({ providerId: RP, shire: artifactAcs, TARGET: target },
                     USER_ARTIFACT);
  check('the artifact profile answers with a redirect, not a form',
        res.status === HttpStatus.SEE_OTHER, 'status ' + res.status);
  const location = res.headers.location || '';
  check('the redirect carries SAMLart', /[?&]SAMLart=/.test(location));
  check('the redirect carries TARGET', /[?&]TARGET=/.test(location));
  const artifact = decodeURIComponent((/[?&]SAMLart=([^&]+)/.exec(location) || [])[1] || '');
  const raw = Buffer.from(artifact, 'base64');
  // SAML 2.0's is 44 bytes and type 0x0004: it added a two-byte EndpointIndex
  // that 1.1 has no field for. A relying party assuming the newer layout reads
  // the SourceID two bytes late and matches no identity provider it knows.
  check('the artifact is 42 bytes, not SAML 2.0\'s 44', raw.length === 42, raw.length + ' bytes');
  check('its type code is 0x0001, not 0x0004', raw.length >= 2 && raw.readUInt16BE(0) === 1,
        raw.length >= 2 ? '0x' + raw.readUInt16BE(0).toString(16) : 'too short');
  check('its SourceID is the SHA-1 of the issuing providerID',
        raw.length === 42 &&
        raw.slice(2, 22).equals(crypto.createHash('sha1').update(scopedEntityId, 'utf8').digest()));

  const requestId = '_req' + Date.now();
  const resolveBody = samlRequest('<samlp:AssertionArtifact>' + artifact +
                                  '</samlp:AssertionArtifact>', requestId);
  // A RESPONDER ANSWERS ONLY FOR ITS OWN SourceID (rcbj/iya-sts#160,
  // saml-bindings-1.1 section 4.1.1.6). Since #523 that is the realm's one
  // providerID, checked above, so the relying party's own responder answers
  // it — as the unscoped one would; one entity, one SourceID.
  const scopedResponder = '/saml11/responder/' + encodeURIComponent(slug);
  res = await request('POST', scopedResponder, resolveBody, XML);
  check('the responder answers 200', res.status === HttpStatus.OK, 'status ' +
        res.status);
  check('the answer is a SOAP envelope', /soap:Envelope/i.test(res.body));
  doc = parse(res.body);
  check('the resolved status is samlp:Success', statusOf(doc) === 'samlp:Success', statusOf(doc));
  // The Response is built AT RESOLUTION TIME, which is what lets it name the
  // SOAP request. Stashing a pre-built one — what porting the SAML 2.0 code
  // does — cannot.
  check('the Response names the SOAP request in InResponseTo',
        byLocal(doc, 'Response').getAttribute('InResponseTo') === requestId,
        byLocal(doc, 'Response').getAttribute('InResponseTo'));
  const artAssertion = byLocal(doc, 'Assertion');
  check('an assertion came back', !!artAssertion);
  // Trap 1, the other half. These two values are not interchangeable.
  check('the confirmation method is cm:artifact, NOT bearer',
        textOf(artAssertion, 'ConfirmationMethod') === CM_ARTIFACT,
        textOf(artAssertion, 'ConfirmationMethod'));
  check('there is NO DoNotCacheCondition — it never passed through the browser',
        !byLocal(artAssertion, 'DoNotCacheCondition'));
  check('the subject is the person who signed in',
        (byLocal(artAssertion, 'NameIdentifier').textContent || '').trim() === USER_ARTIFACT);
  sig = verifySignature(res.body, 'Assertion', 'AssertionID', signingCertPem);
  check('the artifact-borne assertion\'s signature verifies', sig.ok,
        sig.present ? sig.why : 'unsigned');

  // Trap 4. Resolvable exactly once (section 3.2.3) — and since #160 an
  // artifact this responder does not hand over, a spent one included, is the
  // empty response: Success with no assertion and no StatusMessage, rather
  // than a Requester refusal that tells a caller which artifacts existed.
  res = await request('POST', scopedResponder, resolveBody, XML);
  doc = parse(res.body);
  check('resolving the same artifact a second time hands over NOTHING',
        statusOf(doc) === 'samlp:Success' && !byLocal(doc, 'Assertion'),
        statusOf(doc));
  check('the empty response carries no StatusMessage',
        !byLocal(doc, 'StatusMessage'), textOf(doc, 'StatusMessage'));
  check('the empty response still names the SOAP request',
        byLocal(doc, 'Response').getAttribute('InResponseTo') === requestId);

  // -------------------------------------------------------------------------
  heading('a relying party that is not this job: the test peer (#586)');
  await theTestPeerRelyingParty(target);

  // -------------------------------------------------------------------------
  heading('the SAML responder: the other three request types');
  const heldId = artAssertion.getAttribute('AssertionID');
  res = await request('POST', '/saml11/responder',
                      samlRequest('<samlp:AssertionIDReference>' + heldId +
                                  '</samlp:AssertionIDReference>', '_r2'), XML);
  doc = parse(res.body);
  check('an AssertionIDReference returns the assertion',
        statusOf(doc) === 'samlp:Success' &&
        byLocal(doc, 'Assertion').getAttribute('AssertionID') === heldId, statusOf(doc));
  res = await request('POST', '/saml11/responder',
                      samlRequest('<samlp:AssertionIDReference>' + heldId +
                                  '</samlp:AssertionIDReference>', '_r3'), XML);
  doc = parse(res.body);
  // NOT one-shot, and the difference from an artifact is the point: a reference
  // is not a credential, because whoever holds it holds the assertion already.
  check('an AssertionIDReference is NOT one-shot, unlike an artifact',
        statusOf(doc) === 'samlp:Success', statusOf(doc));
  res = await request('POST', '/saml11/responder',
                      samlRequest('<samlp:AssertionIDReference>_no_such_assertion' +
                                  '</samlp:AssertionIDReference>', '_r3b'), XML);
  doc = parse(res.body);
  check('an unknown AssertionID is refused', statusOf(doc) === 'samlp:Requester', statusOf(doc));

  // A PRODUCT-mode service answers neither query: nothing authenticates the
  // caller, and an answer would disclose a named person's attributes or
  // sign-in history to anybody who can reach the port. That refusal is what
  // is asserted there.
  if (await registry.isProduct(registry.baseOf(BASE))) {
    for (const [what, q] of [
      ['AttributeQuery', '<samlp:AttributeQuery Resource="' + RP + '"><saml:Subject>' +
        '<saml:NameIdentifier>carol</saml:NameIdentifier></saml:Subject></samlp:AttributeQuery>'],
      ['AuthenticationQuery', '<samlp:AuthenticationQuery><saml:Subject>' +
        '<saml:NameIdentifier>' + USER_ARTIFACT + '</saml:NameIdentifier></saml:Subject>' +
        '</samlp:AuthenticationQuery>']]) {
      res = await request('POST', '/saml11/responder', samlRequest(q, '_rq' + what), XML);
      doc = parse(res.body);
      check('an ' + what + ' is REFUSED in product mode',
            statusOf(doc) === 'samlp:Requester' &&
            /PRODUCT mode/.test(textOf(doc, 'StatusMessage')), textOf(doc, 'StatusMessage'));
      check('and the refusal carries no assertion', !byLocal(doc, 'Assertion'));
    }
  } else {
    res = await request('POST', '/saml11/responder', samlRequest(
      '<samlp:AttributeQuery Resource="' + RP + '"><saml:Subject>' +
      '<saml:NameIdentifier>carol</saml:NameIdentifier></saml:Subject>' +
      '</samlp:AttributeQuery>', '_r4'), XML);
    doc = parse(res.body);
    check('an AttributeQuery is answered', statusOf(doc) === 'samlp:Success', statusOf(doc));
    check('it is about the subject that was asked for',
          (byLocal(doc, 'NameIdentifier').textContent || '').trim() === 'carol');
    check('it carries an AttributeStatement', !!byLocal(doc, 'AttributeStatement'));
    check('the audience is the query\'s Resource',
          textOf(byLocal(doc, 'Assertion'), 'Audience') === RP,
          textOf(byLocal(doc, 'Assertion'), 'Audience'));
    // The posture, asserted rather than left to be discovered: nobody
    // authenticated to ask this, and the subject never signed in.
    check('a query about somebody who never signed in is ANSWERED, not refused',
          !!byLocal(doc, 'Assertion'));

    // ABOUT SOMEBODY WHO REALLY SIGNED IN — the artifact profile's user, earlier
    // in this file. It asked about `dave`, who never had, and that was right
    // while the responder answered an AuthenticationQuery for anybody with a
    // password AuthenticationStatement at the instant of the query. Since
    // 2026-09-12 the mock answers it from a session that EXISTS — a signed
    // statement that somebody just typed a password, about somebody who was never
    // there, is a falsehood no mode should sign — so `dave` now gets Success with
    // no assertion. Asking about a real session keeps this check true of the
    // pinned mock and of the current one alike.
    res = await request('POST', '/saml11/responder', samlRequest(
      '<samlp:AuthenticationQuery><saml:Subject>' +
      '<saml:NameIdentifier>' + USER_ARTIFACT + '</saml:NameIdentifier></saml:Subject>' +
      '</samlp:AuthenticationQuery>', '_r5'), XML);
    doc = parse(res.body);
    check('an AuthenticationQuery is answered', statusOf(doc) === 'samlp:Success', statusOf(doc));
    check('it carries an AuthenticationStatement and NO AttributeStatement',
          !!byLocal(doc, 'AuthenticationStatement') && !byLocal(doc, 'AttributeStatement'));
  }

  res = await request('POST', '/saml11/responder',
                      samlRequest('<samlp:AuthorizationDecisionQuery/>', '_r6'), XML);
  doc = parse(res.body);
  check('an AuthorizationDecisionQuery is refused BY NAME',
        statusOf(doc) === 'samlp:Requester' &&
        /AuthorizationDecision/i.test(textOf(doc, 'StatusMessage')), textOf(doc, 'StatusMessage'));
  res = await request('POST', '/saml11/responder', '<not xml at all <<<', XML);
  doc = parse(res.body);
  // A SOAP fault is an HTTP-layer failure and this is a SAML-layer refusal;
  // collapsing the two makes a client throw a transport error where it should be
  // reading a status code.
  check('a body that is not XML is a SAML status and still HTTP 200',
        res.status === HttpStatus.OK && statusOf(doc) === 'samlp:Requester',
          'status ' + res.status);
  res = await request('POST', '/saml11/responder',
                      soap('<samlp:ArtifactResolve xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"/>'),
                      XML);
  doc = parse(res.body);
  check('a SAML 2.0 ArtifactResolve is refused and pointed at /saml2/ars',
        /saml2\/ars/.test(textOf(doc, 'StatusMessage')), textOf(doc, 'StatusMessage'));

  // -------------------------------------------------------------------------
  heading('the scoped endpoints the per-relying-party metadata publishes');
  // Driven through resume() rather than signIn(), because signIn() always starts
  // at the unscoped path and the scoped one is the whole point here.
  cookie = '';
  res = await resume('/saml11/sso/' + encodeURIComponent(slug) + '?' +
                     form({ shire: acs, TARGET: target }), 'erin');
  const scopedXml = samlResponseIn(res.body);
  check('a scoped inter-site transfer service answers', !!scopedXml, 'status ' + res.status);
  if (scopedXml) {
    // The path segment is what names the relying party when nothing else does —
    // which matters more here than in SAML 2.0, where the request's own Issuer
    // always could.
    check('the path segment named the relying party with no providerId sent',
          textOf(parse(scopedXml), 'Audience') === RP, textOf(parse(scopedXml), 'Audience'));
  }
  res = await request('POST', '/saml11/responder/' + encodeURIComponent(slug),
                      samlRequest('<samlp:AssertionIDReference>' + heldId +
                                  '</samlp:AssertionIDReference>', '_r7'), XML);
  check('a scoped responder answers the same as the unscoped one',
        statusOf(parse(res.body)) === 'samlp:Success', statusOf(parse(res.body)));

  // -------------------------------------------------------------------------
  heading('the NameIdentifier formats');
  // SAML 1.1 has no NameIDPolicy to ask in, so the relying party's entry
  // decides (saml11NameIdFormat, over the service's saml11.nameIdFormat):
  // one relying party per format, and every one of them is a branch that
  // would otherwise never run.
  const formats = [
    ['urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress', function (v) {
      return v.indexOf('@') > 0; }, 'a mail address'],
    ['urn:oasis:names:tc:SAML:1.1:nameid-format:X509SubjectName', function (v) {
      return v.indexOf('CN=') === 0; }, 'an X.509 subject name'],
    ['urn:oasis:names:tc:SAML:1.1:nameid-format:WindowsDomainQualifiedName', function (v) {
      return v.indexOf('\\') > 0; }, 'a domain-qualified name'],
    ['urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified', function (v) {
      return v === 'frank'; }, 'the username']
  ];
  for (const [format, ok, what] of formats) {
    const formatRp = RP + ':format:' + format.split(':').pop();
    await registry.provision(registry.baseOf(BASE), {
      identifier: formatRp,
      name: 'SAML 1.1 relying party answered in ' + format.split(':').pop(),
      protocols: ['saml11'],
      fields: { samlEntityId: [formatRp],
                samlAssertionConsumerService: [acs],
                saml11NameIdFormat: format },
      why: 'the relying party whose entry names the NameIdentifier format'
    });
    cookie = '';
    res = await resume('/saml11/sso?' + form({ providerId: formatRp, shire: acs,
                                               TARGET: target }), 'frank');
    const xml = samlResponseIn(res.body);
    const el = xml ? byLocal(parse(xml), 'NameIdentifier') : null;
    const value = el ? (el.textContent || '').trim() : '';
    check('saml11NameIdFormat ' + format.split(':').pop() +
          ' on the entry is answered with ' + what,
          !!el && el.getAttribute('Format') === format && ok(value), value);
  }
  // NOT SHIBBOLETH'S REQUEST PROFILE, SO IGNORED. A `format` or a `profile`
  // parameter chose these once; neither is in the request profile, and a
  // parameter nobody defines is ignored rather than honoured: the entry's
  // format and the shire's registered binding (browser-post) still decide.
  cookie = '';
  const x509Rp = RP + ':format:X509SubjectName';
  res = await resume('/saml11/sso?' + form({ providerId: x509Rp, shire: acs,
                                             TARGET: target,
                                             profile: 'artifact',
                                             format: 'urn:made:up' }),
                     'frank');
  const ignored = samlResponseIn(res.body);
  const ignoredFormat = ignored
    ? byLocal(parse(ignored), 'NameIdentifier').getAttribute('Format') : '';
  check('`profile` and `format` parameters are ignored: Browser/POST, as ' +
        'the shire is registered, in the entry\'s format',
        res.status === HttpStatus.OK && !!ignored &&
        ignoredFormat === 'urn:oasis:names:tc:SAML:1.1:nameid-format:' +
                          'X509SubjectName',
        'status ' + res.status + ' ' + ignoredFormat);

  // -------------------------------------------------------------------------
  heading('the custom attributes reach a browser-profile assertion');
  // THE POINT OF NOT WRITING A SECOND BUILDER. The 1.1 set on
  // /admin/saml-attributes has always reached WS-Federation and WS-Trust
  // assertions; if the browser profiles had their own builder this would pass
  // there and silently fail here, and nothing would say so.
  let added = false;
  res = await api('/admin-api/saml-attributes/add',
                  { set: 'saml11', name: 'dept', value: 'engineering' });
  added = res.status === HttpStatus.OK;
  check('a custom SAML 1.1 attribute can be configured', added, res.body.slice(0, 120));
  if (added) {
    cookie = '';
    res = await resume('/saml11/sso?' +
                       form({ providerId: RP, shire: acs, TARGET: target }),
                       'grace');
    const xml = samlResponseIn(res.body);
    const els = xml ? parse(xml).getElementsByTagNameNS('*', 'Attribute') : [];
    let found = null;
    for (let i = 0; i < els.length; i++) {
      if (els[i].getAttribute('AttributeName') === 'dept') {
        found = els[i];
      }
    }
    check('it appears in an assertion issued by the browser profile', !!found);
    check('its value is what was configured',
          !!found && (found.textContent || '').trim() === 'engineering',
          found ? found.textContent : '');
    check('it carries the default SAML 1.1 namespace',
          !!found && found.getAttribute('AttributeNamespace') === CLAIM_NS,
          found ? found.getAttribute('AttributeNamespace') : '');
    await api('/admin-api/saml-attributes/remove', { set: 'saml11', name: 'dept' });
  }

  // -------------------------------------------------------------------------
  heading('single sign-on across the flows and the other protocols');
  cookie = '';
  res = await resume('/saml11/sso?' +
                     form({ providerId: RP, shire: acs, TARGET: target }),
                     'heidi');
  check('the first flow signs somebody in', !!samlResponseIn(res.body));
  // The same cookie jar, and no username typed. A second screen here would mean
  // this profile had a session of its own, which is exactly what it must not
  // have.
  const before = cookie;
  res = await request('GET', '/saml11/sso?' + form({ providerId: RP, shire: acs,
                                                     TARGET: target }));
  const second = samlResponseIn(res.body);
  check('a second flow in the same session never sees the sign-in screen',
        res.status === HttpStatus.OK && !!second, 'status ' + res.status);
  check('and it is the same person',
        !!second && (byLocal(parse(second), 'NameIdentifier').textContent || '').trim() === 'heidi');
  check('the session cookie was not replaced', cookie === before);
  // The session is authn.js's, shared with OAuth, WS-Federation and SAML 2.0:
  // the test peer's SAML 2.0 service provider starts a request, and the
  // same session answers it with no sign-in (#586; this asked `/saml2/sp`,
  // which #592 deleted).
  await theSaml2SessionIsShared('heidi');

  // -------------------------------------------------------------------------
  heading('refusals at the inter-site transfer service');
  cookie = '';
  res = await request('GET', '/saml11/sso?' + form({ providerId: RP, shire: '/relative' }));
  // Product mode refuses it as an address nobody registered, before it asks
  // whether it is absolute; either sentence is a refusal of the same request.
  check('a relative assertion consumer URL is refused',
        res.status === HttpStatus.BAD_REQUEST && (/absolute/i.test(res.body) ||
                               (PRODUCT && /regist/i.test(res.body))),
        'status ' + res.status + ' ' + res.body.slice(0, 160));
  res = await request('GET', '/saml11/sso?' + form({ fid: 'no-such-flow-id' }));
  check('a held flow that has expired says so rather than starting a new one',
        res.status === HttpStatus.BAD_REQUEST && /expired/i.test(res.body),
          'status ' + res.status);

  // -------------------------------------------------------------------------
  heading('the guess this service makes out loud');
  // With no providerId and no scoped path, the audience comes from the origin of
  // the TARGET. It is the one thing in the assertion that is not a fact, and a
  // relying party expecting its own name refuses the assertion inside a
  // signature check with nothing saying why.
  if (PRODUCT) {
    // PRODUCT mode makes no guess: a flow naming no relying party has no
    // registered return address to answer at, so it is refused, and nothing is
    // recorded under the guessed origin.
    cookie = '';
    res = await request('GET', '/saml11/sso?' + form({
      TARGET: 'https://guessed.example.com/app/page', shire: acs }));
    // 403 since #496: a relying party nobody registered — and none named
    // is none registered — is refused before its address is read.
    check('a flow naming no relying party is REFUSED in product mode',
          res.status === HttpStatus.FORBIDDEN && /not registered/.test(res
            .body) &&
          !samlResponseIn(res.body),
          'status ' + res.status + ' ' + res.body.slice(0, 160));
  } else {
    cookie = '';
    res = await resume('/saml11/sso?' + form({ TARGET: 'https://guessed.example.com/app/page',
                                               shire: acs }), 'ivan');
    const guessedXml = samlResponseIn(res.body);
    check('a flow naming no relying party still completes', !!guessedXml, 'status ' + res.status);
    if (guessedXml) {
      check('the audience is the ORIGIN of the TARGET, and not its full URL',
            textOf(parse(guessedXml), 'Audience') === 'https://guessed.example.com',
            textOf(parse(guessedXml), 'Audience'));
    }
    res = await request('GET', '/admin-api/saml11?rp=' +
                        encodeURIComponent('https://guessed.example.com'));
    const guessedRow = JSON.parse(res.body);
    check('the console flags a bare-origin identifier as probably guessed',
          guessedRow.identifierLooksGuessed === true, JSON.stringify(guessedRow.identifierLooksGuessed));
  }

  // -------------------------------------------------------------------------
  heading('the registry');
  res = await request('GET', '/admin-api/saml11');
  const view = JSON.parse(res.body);
  const mine = (view.relyingParties || []).filter(function (r) {
    return r.identifier === RP;
  })[0];
  check('the relying party was registered on sight', !!mine);
  if (mine) {
    check('its assertion consumer was recorded',
          urls.holds(mine.assertionConsumerServices, acs),
          JSON.stringify(mine.assertionConsumerServices));
    check('BOTH browser profiles it used were recorded',
          (mine.profiles || []).length === 2, JSON.stringify(mine.profiles));
    check('its metadata URL is a per-row fact, not a constant',
          !!mine.metadataUrl && mine.metadataUrl.indexOf('/saml11/metadata/') >= 0,
          mine.metadataUrl);
    check('the slug is the SAME one the SAML 2.0 profile uses for this application',
          mine.slug === slug, mine.slug + ' vs ' + slug);
  }
  // A count that only ever rises is a leak. Read as DELTAS against the baseline
  // taken at the top, so that another run's state cannot make this pass or fail.
  // The middle one is capped rather than swept, so sitting at its ceiling is its
  // healthy state and only the direction is worth asserting.
  check('this run left no artifact unresolved',
        view.artifactsAwaitingResolution - baseline.artifactsAwaitingResolution === 0,
        view.artifactsAwaitingResolution + ' now, ' + baseline.artifactsAwaitingResolution +
        ' before');
  check('assertions are held for AssertionIDReference', view.assertionsHeldByReference > 0,
        String(view.assertionsHeldByReference));
  check('this run left no flow held for sign-in',
        // Did not GROW: on a service others are using, flows held by somebody
        // else expire during the run, so the count may fall.
        view.flowsHeldForSignIn - baseline.flowsHeldForSignIn <= 0,
        view.flowsHeldForSignIn + ' now, ' + baseline.flowsHeldForSignIn + ' before');

  // -------------------------------------------------------------------------
  heading('the settings, one at a time');
  // An unsigned assertion being ACCEPTED by a relying party is the finding that
  // matters, and no happy path shows it. Each of these is restored at the end.
  // IN PRODUCT MODE THESE TWO ARE DEVELOPMENT-ONLY (iya-sts #181): a write
  // turning either off is refused and the service keeps signing both, which
  // is what the SAML 1.1 Browser/POST profile requires of the Response.
  // Against a product-mode sts from before #181 the write still takes, so
  // both outcomes are accepted there; development asserts the old behaviour.
  let wrote = await setSetting('saml11.signAssertion', false);
  let refused = wrote.status !== HttpStatus.OK ||
                /refus|development only|STS-CORE-0103/i.test(wrote.body || '');
  cookie = '';
  res = await resume('/saml11/sso?' +
                     form({ providerId: RP, shire: acs, TARGET: target }),
                     'judy');
  let xml = samlResponseIn(res.body);
  if (PRODUCT && refused) {
    check('product: saml11.signAssertion=false is refused and the assertion is still SIGNED',
          !!xml && !!childByLocal(byLocal(parse(xml), 'Assertion'), 'Signature'));
  } else {
    check('saml11.signAssertion=false issues an UNSIGNED assertion',
          !!xml && !childByLocal(byLocal(parse(xml), 'Assertion'), 'Signature'));
  }
  check('and the Response around it is still signed',
        !!xml && !!childByLocal(parse(xml).documentElement, 'Signature'));
  await setSetting('saml11.signAssertion', true);

  wrote = await setSetting('saml11.signResponse', false);
  refused = wrote.status !== HttpStatus.OK ||
            /refus|development only|STS-CORE-0103/i.test(wrote.body || '');
  cookie = '';
  res = await resume('/saml11/sso?' +
                     form({ providerId: RP, shire: acs, TARGET: target }),
                     'judy');
  xml = samlResponseIn(res.body);
  if (PRODUCT && refused) {
    check('product: saml11.signResponse=false is refused and the Response is still SIGNED',
          !!xml && !!childByLocal(parse(xml).documentElement, 'Signature'));
  } else {
    check('saml11.signResponse=false issues an unsigned Response',
          !!xml && !childByLocal(parse(xml).documentElement, 'Signature'));
  }
  check('and the assertion inside it is still signed',
        !!xml && !!childByLocal(byLocal(parse(xml), 'Assertion'), 'Signature'));
  await setSetting('saml11.signResponse', true);


  await setSetting('saml11.defaultProfile', 'artifact');
  cookie = '';
  // A shire registered with NO binding: the setting is what decides, because
  // nothing in SAML 1.1 lets a relying party ask. The flow is COMPLETED
  // rather than abandoned at the sign-in screen — an earlier version of this
  // check stopped at the redirect and left a held flow behind, which made the
  // SECOND run against one instance fail. A test that leaks state is a test
  // that has to be run first.
  res = await resume('/saml11/sso?' + form({ providerId: RP, shire: unboundAcs,
                                             TARGET: target }), 'lana');
  const wentByArtifact = res.status === HttpStatus.SEE_OTHER && /[?&]SAMLart=/.test(res.headers.location || '');
  check('saml11.defaultProfile decides the profile for a shire with no ' +
        'registered binding',
        wentByArtifact, 'status ' + res.status);
  if (wentByArtifact) {
    // Spend it, so this run leaves the artifact store as it found it.
    const spent = decodeURIComponent(
      (/[?&]SAMLart=([^&]+)/.exec(res.headers.location) || [])[1] || '');
    await request('POST', '/saml11/responder',
                  samlRequest('<samlp:AssertionArtifact>' + spent +
                              '</samlp:AssertionArtifact>', '_r8'), XML);
  }
  // And a shire registered on browser-post is answered on it whatever the
  // setting says: the registered binding comes first.
  res = await request('GET', '/saml11/sso?' + form({ providerId: RP, shire: acs,
                                                     TARGET: target }));
  check('the shire\'s registered binding (browser-post) wins over ' +
        'saml11.defaultProfile=artifact',
        res.status === HttpStatus.OK && !!samlResponseIn(res.body),
        'status ' + res.status);
  await setSetting('saml11.defaultProfile', 'post');

  await setSetting('saml11.autocreateApplications', false);
  const unregistered = 'urn:test:not:registered:' + process.pid;
  cookie = '';
  res = await resume('/saml11/sso?' + form({ providerId: unregistered, shire: acs,
                                             TARGET: target }),
                     USER_UNREGISTERED);
  // Product mode answers only a registered relying party (#496: a 403 page
  // before its return address is read), so it is refused there.
  check(PRODUCT ? 'autocreateApplications=false: an unregistered relying party is REFUSED'
                : 'autocreateApplications=false still ANSWERS the flow',
        PRODUCT ? (res.status === HttpStatus.FORBIDDEN && !samlResponseIn(res
          .body))
                : !!samlResponseIn(res.body),
        'status ' + res.status);
  res = await request('GET', '/admin-api/saml11?rp=' + encodeURIComponent(unregistered));
  check('it simply records nothing', JSON.parse(res.body).registered === false,
        res.body.slice(0, 120));
  await setSetting('saml11.autocreateApplications', true);

  // -------------------------------------------------------------------------
  heading('the other two doors still carry the same builder');
  // The browser profiles and WS-Federation share `saml11.js`. This is the check
  // that a change made for one has not broken the other — which is not
  // hypothetical: fixing the reference attribute for these profiles changed
  // every WS-Federation assertion this service issues.
  // Registered first: a product-mode service answers a wreply only when it is
  // registered on the application the wtrealm names.
  // The reply address is the test peer's WS-Federation relying party where
  // there is one (#586), and otherwise an address nothing dials — the
  // service's own `/wsfed/rp` was deleted (#592).
  const wreply = peerWsfed ? peerWsfed.urls.wsfedReply
    : 'https://rp-' + runStamp() + '.wsfed.example.test/';
  await registry.provision(registry.baseOf(BASE), {
    identifier: WSFED_REALM, name: 'SAML 1.1 test WS-Federation realm',
    protocols: ['wsfed'],
    fields: { wsfedRealm: [WSFED_REALM], wsfedReplyUrl: [wreply] },
    why: 'the WS-Federation realm this job signs in to, to show that door still answers'
  });
  cookie = '';
  res = await request('GET', '/wsfed?' + form({ wa: 'wsignin1.0',
                                                wtrealm: WSFED_REALM,
                                                wreply: wreply }));
  check('WS-Federation still answers', res.status === HttpStatus.OK || res
    .status === HttpStatus.SEE_OTHER,
        'status ' + res.status);
  await theWsfedRelyingPartyReceives(wreply, 'judy');
  res = await request('GET', '/saml2/metadata');
  check('the SAML 2.0 profile still publishes its metadata', res
    .status === HttpStatus.OK,
        'status ' + res.status);
  // The drift checks the mock's own sts-metadata test enforces — it drove that
  // page from this suite until 2026-08-28 and drives it from the submodule's
  // now. Even with no such test here, a 200 with the group on it says the
  // endpoints were described rather than silently added.
  res = await request('GET', '/admin-api/sts-metadata');
  if (res.status === HttpStatus.OK) {
    check('every /saml11 route is described on /admin/sts-metadata',
          res.body.indexOf('/saml11/sso') >= 0 && res.body.indexOf('/saml11/responder') >= 0);
  }

  await restoreSettings();

  // -------------------------------------------------------------------------
  log.info('===============================');
  log.info(passed + ' passed, ' + failures.length + ' failed');
  if (failures.length) {
    log.error('FAILURES:');
    failures.forEach(function (f) { log.error('  - ' + f); });
  }
  assert.strictEqual(failures.length, 0,
    failures.length + ' SAML 1.1 check(s) failed. The list is above.');
  log.info('SAML 1.1 browser profiles: ' + passed + ' checks passed.');
  log.info('Test completed successfully.');
  log.debug('Leaving main().');
}

const program = new Command();
program
  .name('saml11_sso')
  .description('Drive the mock STS\'s SAML 1.1 browser profiles — ' +
      'Browser/POST, Browser/Artifact, the SOAP responder and the metadata — ' +
      'over HTTP with no browser.')
  // Accepted and ignored: run-report.js passes --url to every job, and
  // commander exits 1 on an option it has not been told about.
  .addOption(new Option('-u, --url <url>',
      'base url (unused: this test needs no browser)'))
  .parse(process.argv);

main().then(function () {
  // The code declineToRun() set, when it did.
  process.exit(process.exitCode || 0);
}).catch(async function (e) {
  // Settings are restored even on the way out, so a run that dies half way
  // through does not leave an instance somebody else is using in a state they
  // did not choose.
  try {
    await restoreSettings();
  } catch (restoreError) {
    // Nothing useful to do about it, and the original failure is what matters —
    // but saying so beats a silent second failure inside the first.
    log.error('could not restore settings: ' + restoreError.message);
  }
  log.error(e && e.stack ? e.stack : (e && e.message ? e.message : e));
  process.exit(1);
});
