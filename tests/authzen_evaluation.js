// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/authzen_evaluation.js
//
// ---------------------------------------------------------------------------
// POST /access/v1/evaluation, IN PROCESS, OVER REAL HANDSHAKES (#563 phase 2,
// #1161).
//
// The whole stack in a child process (`stored_certificates.js`'s reason: it
// builds a certificate authority and registers every route), a listener with
// the main port's posture over the client truststore, and a throwaway realm
// whose root policy this file wrote. What it holds:
//
//   M. THE CERTIFICATE DOOR, the default: none (401, and no Bearer
//      challenge on a door of certificates alone), one stored nowhere (401),
//      a stored one whose entry lacks AUTHZEN_PEPS (403 on the policy), one
//      admitted and scoped to no application (403), and one admitted and
//      scoped.
//   D. THE RESULT MAPPING through the realm's root policy: Permit true,
//      Deny false, NotApplicable false, X-Request-ID echoed, an undeclared
//      property 400, an application out of scope 403, a PIP-resolved
//      subject type deciding on the person's directory entry and another
//      type with the same id not, the reasons only when asked for, and a
//      root policy that will not load answered 500 rather than false.
//   B. THE TOKEN DOOR: a client_credentials token for /access/v1 carrying
//      authzen:evaluate, from a client in the AUTHZEN_PEPS group (true); no
//      token (401 with WWW-Authenticate: Bearer realm=...); the same client
//      out of the group (403).
//   W. THE METADATA (#1163): both forms, the identifier the URL was built
//      from, every advertised URL a registered route, nothing unimplemented
//      advertised, 404 for a path naming no realm, 403 while off (#2208).
//   E. THE BATCH (#1164): every semantic, an item's failure in its own
//      context.error, the defaults overridden per item, no items as one
//      evaluation, both bounds, the switch, and the batch id on each row.
//   K. THE CATALOGUE A REMOTE PEP PULLS (#1179): GET
//      /xacml/pep/authzen-catalogue behind REMOTE_PEPS (no certificate and
//      an AUTHZEN_PEPS caller both refused), the rows the evaluation maps
//      with, the settings, the ETag and ?since= 304, a token that moves with
//      a row and a setting, and /xacml/pep/policies' token that does not;
//      since #564's P7, the applications that enforce fine-grained
//      authorization (fgaApplications), a switch that moves the token, and
//      the policies' token that does not.
//   P. THE CALLERS A REMOTE PEP PULLS (#1189): GET
//      /xacml/pep/authzen-callers behind REMOTE_PEPS, each admitted caller
//      named EXACTLY as the certificate door names it on a real handshake
//      (the audit row's actor), the SHA-256 of each certificate's DER, the
//      scope and the endpoints; a member outside the group absent; the ETag
//      and ?since= 304; a token that moves with a membership, a stored
//      certificate, a scope, an issued certificate and its revocation, and
//      the realm's door; and the policies' and the catalogue's tokens that
//      do not.
//   X. THE CONTROL PLANE IS THE MODEL'S (#1830): register, heartbeat, the
//      five pulls, a refusal and two validation doors, each real answer held
//      to xacml-pep/openapi/pep-control-plane.json (tests/tools/
//      pep_model.js), whose objects are closed.
//   O. OFF: authzen.enabled off answers 403 (#2208; 501 before).
// ---------------------------------------------------------------------------

delete process.env.CONFIG_FILE;

const childProcess = require('child_process');
const https = require('https');
const nodeCrypto = require('crypto');
const path = require('path');
const HttpStatus = require('../common/http_status');

const ROOT = path.join(__dirname, '..');
const CHILD_FLAG = 'STS_AUTHZEN_EVALUATION_CHILD';
const MARK = 'AUTHZEN-EVALUATION-CHILD ';
const REALM = 'azeval';
const PREFIX = '/realm/' + REALM;
const CLIENT = 'azeval-pep-client';
const SECRET = 'azeval-secret-0123456789abcdef';

const CA_PEM = { value: '' };

const log = require('bunyan').createLogger({ name: 'authzen_evaluation',
  level: process.env.LOG_LEVEL || 'info' });

// THE ROOT POLICY: readers of an internal document, staff writers (read off
// the subject's own directory entry), no deletes — and an `explode` whose
// condition is a PROCESSING ERROR when `tags` carries two values, which is
// how a fault the PDP reaches is made without breaking the repository.
const POLICY = [
  'namespace azeval {',
  '    attribute act { category = actionCat',
  '        id = "urn:oasis:names:tc:xacml:1.0:action:action-id"',
  '        type = string }',
  '    attribute protocol { category = environmentCat',
  '        id = "urn:sts:xacml:protocol" type = string }',
  '    attribute classification { category = resourceCat',
  '        id = "urn:example:classification" type = string }',
  '    attribute staff { category = subjectCat id = "employeeType"',
  '        type = string }',
  '    attribute tags { category = resourceCat id = "urn:example:tags"',
  '        type = string }',
  '    attribute rtype { category = resourceCat',
  '        id = "urn:sts:xacml:authzen:resource-type" type = string }',
  '    attribute caller { category = environmentCat',
  '        id = "urn:sts:xacml:authzen:caller" type = string }',
  '    attribute app { category = environmentCat',
  '        id = "urn:sts:xacml:authzen:application" type = string }',
  '    attribute resourceId { category = resourceCat',
  '        id = "urn:oasis:names:tc:xacml:1.0:resource:resource-id"',
  '        type = string }',
  '    policy azevalRoot {',
  '        id = "urn:test:azeval-root"',
  '        apply firstApplicable',
  '        target clause protocol == "authzen"',
  '        rule readInternal {',
  '            permit',
  '            target clause act == "read"',
  '            target clause classification == "internal"',
  '        }',
  '        rule staffWrite {',
  '            permit',
  '            target clause act == "write"',
  '            target clause staff == "staff"',
  '        }',
  '        rule noDelete {',
  '            deny',
  '            target clause act == "delete"',
  '        }',
  '        rule inspectApplications {',
  '            permit',
  '            target clause act == "inspect"',
  '            target clause rtype == "application" or rtype == "api"',
  '        }',
  '        rule followDelegation {',
  '            permit',
  '            target clause act == "follow"',
  '            target clause rtype == "delegation"',
  '        }',
  '        rule reportOwnerAudits {',
  '            permit',
  '            target clause act == "audit"',
  '            target clause caller == "azalice"',
  '            target clause app == "sts-report"',
  '        }',
  '        rule approve {',
  '            permit',
  '            target clause act == "approve"',
  '            on permit {',
  '                obligation "urn:sts:xacml:authzen:obligation:step-up" {',
  '                    "acr_value" = "phr"',
  '                }',
  '            }',
  '        }',
  '        rule explode {',
  '            permit',
  '            target clause act == "explode"',
  '            condition stringEqual(stringOneAndOnly(tags), "x")',
  '        }',
  // A resource type this service has no objects of (#936): its candidates
  // are the resource ids the policy names, rec-1 permitted, rec-2 denied.
  '        rule peekRecord {',
  '            permit',
  '            target clause act == "peek" and resourceId == "rec-1"',
  '        }',
  '        rule noPeekRecord2 {',
  '            deny',
  '            target clause act == "peek" and resourceId == "rec-2"',
  '        }',
  '    }',
  '}'
].join('\n');


function recorder() {
  log.debug("Entering recorder().");
  const rows = [];
  log.debug("Leaving recorder().");
  return {
    rows: rows,
    check: function (ok, what, detail) {
      log.debug("Entering check().");
      rows.push({ ok: !!ok, what: what,
                  detail: detail === undefined ? '' : String(detail) });
      log.debug("Leaving check().");
    }
  };
}

function request(port, method, urlPath, cred, body, headers) {
  log.debug("Entering request().");
  log.debug("Leaving request().");
  return new Promise(function (resolve) {
    const text = body === undefined ? ''
      : (typeof body === 'string' ? body : JSON.stringify(body));
    const sent = Object.assign({ 'content-type': 'application/json',
                                 'content-length': Buffer.byteLength(text) },
                               headers || {});
    // A header given as null is not sent at all (#936's absent
    // Content-Type).
    Object.keys(sent).forEach(function (name) {
      if (sent[name] === null) {
        delete sent[name];
      }
    });
    const req = https.request({ host: '127.0.0.1', port: port,
      path: urlPath, method: method, headers: sent, ca: CA_PEM.value,
      cert: cred ? cred.certPem : undefined,
      key: cred ? cred.keyPem : undefined, agent: false }, function (res) {
      let raw = '';
      res.on('data', function (chunk) {
        raw += chunk;
      });
      res.on('end', function () {
        let json = null;
        try {
          json = JSON.parse(raw);
        } catch (e) {
          log.debug("Caught in request(): " + e.message);
          json = null;
        }
        resolve({ status: res.statusCode, headers: res.headers, text: raw,
                  json: json });
      });
    });
    req.on('error', function (e) {
      log.debug("Caught in request(): " + e.message);
      resolve({ status: 0, headers: {}, text: '', json: null,
                error: e.message });
    });
    req.end(text);
  });
}

// One evaluation request, and whatever `extra` adds to its members.
function evaluation(extra) {
  log.debug("Entering evaluation().");
  const out = {
    subject: { type: 'user', id: 'azalice' },
    action: { name: 'read' },
    resource: { type: 'document', id: 'doc-1',
                properties: { classification: 'internal' } }
  };
  Object.keys(extra || {}).forEach(function (key) {
    out[key] = Object.assign({}, out[key] || {}, extra[key]);
  });
  log.debug("Leaving evaluation().");
  return out;
}

async function childBody() {
  log.debug("Entering childBody().");
  const t = recorder();
  require(ROOT + '/common/protocol_stack');
  const app = require(ROOT + '/common/app');
  const keystore = require(ROOT + '/common/keystore');
  const pki = require(ROOT + '/common/pki');
  const helpers = require(ROOT + '/common/helpers');
  const realms = require(ROOT + '/common/realms');
  const config = require(ROOT + '/common/config');
  const applications = require(ROOT + '/common/applications');
  const errorCodes = require(ROOT + '/common/error_codes');
  const tls = require(ROOT + '/tls/tls_server');
  const ldap = require(ROOT + '/ldap/ldap_server');
  const adminActions = require(ROOT + '/admin-core/admin_actions');
  const store = require(ROOT + '/xacml/xacml_store');
  const xml = require(ROOT + '/xacml/xacml_xml');
  const alfa = require(ROOT + '/xacml/xacml_alfa');
  const testCa = require('./protocol/outbound_test_ca');
  const outsideCa = require('./tools/pep-credential.js');

  const marks = [];
  const mark = errorCodes.mark;
  errorCodes.mark = function (res, code) {
    marks.push(code);
    return mark.apply(this, arguments);
  };
  const markedSince = function (since, code) {
    log.debug("Entering markedSince().");
    log.debug("Leaving markedSince().");
    return marks.slice(since).indexOf(code) >= 0;
  };

  await keystore.start();
  if (!realms.get(REALM)) {
    realms.create({ id: REALM, name: REALM });
  }
  await pki.start({ realmIds: ['', REALM],
    keySetFor: function (id) {
      log.debug("Entering keySetFor().");
      log.debug("Leaving keySetFor().");
      return helpers.stsKeysFor.of(id);
    },
    keySetHeldFor: function () {
      log.debug("Entering keySetHeldFor().");
      log.debug("Leaving keySetHeldFor().");
      return false;
    } });
  const inRealm = function (fn) {
    log.debug("Entering inRealm().");
    log.debug("Leaving inRealm().");
    return realms.run(realms.get(REALM), fn);
  };

  // THE PEOPLE AND THE CALLERS, in the realm. `azalice` is the subject a
  // question is about (staff, on her own entry); `azpep` and `azother` are
  // callers, each storing an outside authority's certificate; only `azpep`
  // is in authzen-peps.
  const mint = function (subject) {
    log.debug("Entering mint().");
    log.debug("Leaving mint().");
    return outsideCa.mint({ subject: subject, crlBase: '' });
  };
  const pepCred = await mint('CN=azpep,O=Outside');
  const otherCred = await mint('CN=azother,O=Outside');
  const strayCred = await mint('CN=azstray,O=Outside');
  const pullCred = await mint('CN=azpull,O=Outside');
  const added = tls.addAnchors([pepCred, otherCred, strayCred, pullCred]
    .map(function (one) {
      return one.anchorPem;
    }).join(''));
  t.check(added && added.added === 4,
          'setup: the outside Root CAs are in the client truststore',
          JSON.stringify(added));
  const derOf = function (minted) {
    log.debug("Entering derOf().");
    log.debug("Leaving derOf().");
    return new nodeCrypto.X509Certificate(minted.leaf.pem).raw;
  };
  const group = String(config.value('roles.authzenPepGroup'));
  let catalogued = null;
  let client = null;
  inRealm(function () {
    ['azalice', 'azpep', 'azother', 'azpull'].forEach(function (name) {
      ldap.createUser(name, { invent: false });
    });
    ldap.locateEntry('azalice').stored.attributes.employeetype = ['staff'];
    ldap.changeStoredCertificate('person', 'azpep', { add: derOf(pepCred) });
    ldap.changeStoredCertificate('person', 'azother',
                                 { add: derOf(otherCred) });
    adminActions.groupsAction({ action: 'add-member', group: group,
                                member: 'azpep' });
    // `azpull` is a remote PEP (REMOTE_PEPS), the catalogue's reader (K).
    ldap.changeStoredCertificate('person', 'azpull',
                                 { add: derOf(pullCred) });
    adminActions.groupsAction({ action: 'add-member',
      group: String(config.value('roles.remotePepGroup')),
      member: 'azpull' });
    catalogued = applications.updateApplication('sts-authzen-api', {
      mode: 'add', attribute: 'authzenAttribute',
      value: JSON.stringify({ object: 'resource',
        property: 'classification',
        attributeId: 'urn:example:classification' }) });
    applications.updateApplication('sts-authzen-api', {
      mode: 'add', attribute: 'authzenAttribute',
      value: JSON.stringify({ object: 'resource', property: 'tags',
        multiplicity: 'bag', attributeId: 'urn:example:tags' }) });
    const policy = alfa.parse(POLICY);
    store.write('azeval-root', xml.writePolicy(policy),
                { enabled: true, isRoot: true });
    client = applications.createApplication({ identifier: CLIENT,
      protocols: ['oauth2'],
      fields: { oauthClientId: CLIENT, oauthClientSecret: SECRET,
                oauthGrantType: ['client_credentials'],
                oauthTokenEndpointAuthMethod: 'client_secret_basic',
                oauthDelegatedPermission:
                  ['urn:sts:authzen-api:authzen:evaluate'],
                appAuthzenApplication: ['todo-app'] } });
  });
  t.check(catalogued && catalogued.ok,
          'setup: a catalogue row is written onto sts-authzen-api',
          JSON.stringify(catalogued));
  t.check(client && client.ok !== false,
          'setup: the OAuth caller is created', JSON.stringify(client));
  const reserved = inRealm(function () {
    return applications.updateApplication('sts-authzen-api', {
      mode: 'add', attribute: 'authzenAttribute',
      value: JSON.stringify({ object: 'subject', property: 'roles',
                              attributeId: 'urn:sts:xacml:role' }) });
  });
  t.check(reserved && !reserved.ok &&
          errorCodes.codeOf(reserved) === 'STS-AUTHZEN-0011',
          'C1. a catalogue row onto urn:sts:xacml:role is refused at the ' +
          'write (STS-AUTHZEN-0011)', JSON.stringify(reserved));

  // THE LISTENER, with the main port's posture over the client truststore.
  const serverCa = await testCa.makeCa();
  const serverLeaf = await testCa.listenerCertificate(serverCa, '127.0.0.1');
  CA_PEM.value = serverCa.certPem;
  const listener = https.createServer(Object.assign({
    cert: serverLeaf.cert, key: serverLeaf.key,
    ca: tls.clientTruststoreOptions().ca
  }, tls.clientAuthOptions('optional'), tls.protocolOptions()), app);
  tls.trustClientCertificatesOn(listener,
    'the authzen_evaluation listener', function () {
      log.debug("Entering the listener's certificateOf().");
      log.debug("Leaving the listener's certificateOf().");
      return { key: serverLeaf.key, cert: serverLeaf.cert };
    });
  await new Promise(function (ok) {
    listener.listen(0, '127.0.0.1', ok);
  });
  const port = listener.address().port;
  const URL = PREFIX + '/access/v1/evaluation';
  const brief = function (r) {
    log.debug("Entering brief().");
    log.debug("Leaving brief().");
    return r.status + ' ' + String(r.text || '').slice(0, 300);
  };

  // -------------------------------------------------------------------------
  // M. THE CERTIFICATE DOOR
  // -------------------------------------------------------------------------
  let since = marks.length;
  let r = await request(port, 'POST', URL, null, evaluation());
  t.check(r.status === HttpStatus.UNAUTHORIZED && markedSince(since,
    'STS-AUTHZEN-0015') &&
          !r.headers['www-authenticate'] && r.json && r.json.error &&
          r.json.error.status === HttpStatus.UNAUTHORIZED,
          'M1. no certificate is 401 (STS-AUTHZEN-0015), with no Bearer ' +
          'challenge on a door of certificates alone', brief(r));
  since = marks.length;
  r = await request(port, 'POST', URL, strayCred, evaluation());
  t.check(r.status === HttpStatus.UNAUTHORIZED && markedSince(since,
    'STS-AUTHZEN-0017'),
          'M2. a verified certificate stored on no entry is 401 ' +
          '(STS-AUTHZEN-0017)', brief(r));
  since = marks.length;
  r = await request(port, 'POST', URL, otherCred, evaluation());
  t.check(r.status === HttpStatus.FORBIDDEN && markedSince(since,
                                                           'STS-AUTHZEN-0024') &&
          /AUTHZEN_PEPS/.test(r.text),
          'M3. a stored certificate whose entry lacks AUTHZEN_PEPS is 403 ' +
          'on the policy (STS-AUTHZEN-0024)', brief(r));
  since = marks.length;
  r = await request(port, 'POST', URL, pepCred, evaluation());
  t.check(r.status === HttpStatus.FORBIDDEN && markedSince(since,
                                                           'STS-AUTHZEN-0026'),
          'M4. admitted and scoped to no application is 403 ' +
          '(STS-AUTHZEN-0026)', brief(r));
  // The scope an administrator sets (#1162 gives it a door; the attribute
  // is what is read).
  inRealm(function () {
    ldap.locateEntry('azpep').stored.attributes.stsauthzenapplication =
      ['todo-app', 'wiki'];
  });
  since = marks.length;
  r = await request(port, 'POST', URL, pepCred, evaluation());
  t.check(r.status === HttpStatus.BAD_REQUEST && markedSince(since,
    'STS-AUTHZEN-0027'),
          'M5. scoped to two and naming neither is 400 (STS-AUTHZEN-0027)',
          brief(r));

  // -------------------------------------------------------------------------
  // D. THE RESULT MAPPING
  // -------------------------------------------------------------------------
  const asked = function (extra) {
    log.debug("Entering asked().");
    log.debug("Leaving asked().");
    return evaluation(Object.assign({ context: { application: 'todo-app' } },
                                    extra || {}));
  };
  r = await request(port, 'POST', URL, pepCred, asked(),
                    { 'x-request-id': 'az-req-1' });
  t.check(r.status === HttpStatus.OK && r.json && r.json.decision === true &&
          r.headers['x-request-id'] === 'az-req-1' && !r.json.context,
          'D1. a Permit is 200 decision true, X-Request-ID is echoed, and ' +
          'no context is sent while authzen.returnReasons is off', brief(r));
  r = await request(port, 'POST', URL, pepCred,
                    asked({ action: { name: 'delete' } }));
  t.check(r.status === HttpStatus.OK && r.json && r.json.decision === false,
          'D2. a Deny is 200 decision false', brief(r));
  r = await request(port, 'POST', URL, pepCred,
                    asked({ action: { name: 'archive' } }));
  t.check(r.status === HttpStatus.OK && r.json && r.json.decision === false,
          'D3. NotApplicable is 200 decision false', brief(r));
  since = marks.length;
  r = await request(port, 'POST', URL, pepCred,
    asked({ resource: { properties: { classification: 'internal',
                                      colour: 'red' } } }));
  t.check(r.status === HttpStatus.BAD_REQUEST && markedSince(since,
    'STS-AUTHZEN-0004'),
          'D4. an undeclared property is 400 (STS-AUTHZEN-0004)', brief(r));
  since = marks.length;
  r = await request(port, 'POST', URL, pepCred,
                    evaluation({ context: { application: 'payroll' } }));
  t.check(r.status === HttpStatus.FORBIDDEN && markedSince(since,
                                                           'STS-AUTHZEN-0025'),
          'D5. an application out of the caller\'s scope is 403 ' +
          '(STS-AUTHZEN-0025)', brief(r));
  r = await request(port, 'POST', URL, pepCred,
                    asked({ action: { name: 'write' } }));
  const resolved = r;
  r = await request(port, 'POST', URL, pepCred,
                    asked({ action: { name: 'write' },
                            subject: { type: 'service' } }));
  t.check(resolved.json && resolved.json.decision === true &&
          r.json && r.json.decision === false,
          'D6. a user subject is decided on the person\'s directory entry ' +
          '(staff), and a service subject with the same id is not that ' +
          'person', brief(resolved) + ' / ' + brief(r));
  inRealm(function () {
    config.setOverride('authzen.returnReasons', true);
  });
  r = await request(port, 'POST', URL, pepCred,
                    asked({ action: { name: 'delete' } }));
  inRealm(function () {
    config.setOverride('authzen.returnReasons', false);
  });
  t.check(r.status === HttpStatus.OK && r.json && r.json.decision === false &&
          r.json.context && r.json.context.xacml_decision === 'Deny',
          'D7. with authzen.returnReasons on, the context names the XACML ' +
          'decision', brief(r));
  since = marks.length;
  r = await request(port, 'POST', URL, pepCred,
    asked({ action: { name: 'explode' },
            resource: { properties: { classification: 'internal',
                                      tags: ['a', 'b'] } } }));
  t.check(r.status === HttpStatus.INTERNAL_SERVER_ERROR && markedSince(since,
    'STS-AUTHZEN-0028') &&
          !(r.json && r.json.decision === false),
          'D8. a processing error the PDP reaches is 500 ' +
          '(STS-AUTHZEN-0028), never decision false', brief(r));

  // -------------------------------------------------------------------------
  // B. THE TOKEN DOOR
  // -------------------------------------------------------------------------
  inRealm(function () {
    config.setOverride('authzen.callerAuthentication', 'bearer');
  });
  since = marks.length;
  r = await request(port, 'POST', URL, null, asked());
  t.check(r.status === HttpStatus.UNAUTHORIZED && markedSince(since,
    'STS-AUTHZEN-0018') &&
          /^Bearer realm="[^"]+"/.test(String(r.headers['www-authenticate'])),
          'B1. no token is 401 (STS-AUTHZEN-0018) with WWW-Authenticate: ' +
          'Bearer realm="<issuer>" (section 11.3)', brief(r) + ' ' +
          r.headers['www-authenticate']);
  const base = 'https://127.0.0.1:' + port + PREFIX;
  const tokenResponse = await request(port, 'POST', PREFIX + '/oauth2/token',
    null, 'grant_type=client_credentials&scope=authzen%3Aevaluate' +
          '&resource=' + encodeURIComponent(base + '/access/v1'),
    { 'content-type': 'application/x-www-form-urlencoded',
      authorization: 'Basic ' + Buffer.from(CLIENT + ':' + SECRET)
        .toString('base64') });
  const token = tokenResponse.json && tokenResponse.json.access_token;
  t.check(!!token, 'setup: a client_credentials token for /access/v1 ' +
          'carrying authzen:evaluate is issued', brief(tokenResponse));
  since = marks.length;
  r = await request(port, 'POST', URL, null, asked(),
                    { authorization: 'Bearer ' + token });
  t.check(r.status === HttpStatus.FORBIDDEN && markedSince(since,
                                                           'STS-AUTHZEN-0024'),
          'B2. the client out of authzen-peps is refused on the policy',
          brief(r));
  const entry = inRealm(function () {
    return applications.get(CLIENT);
  });
  inRealm(function () {
    adminActions.groupsAction({ action: 'add-member', group: group,
                                member: entry.dn });
  });
  r = await request(port, 'POST', URL, null, asked(),
                    { authorization: 'Bearer ' + token });
  t.check(r.status === HttpStatus.OK && r.json && r.json.decision === true,
          'B3. its own token, with its entry in authzen-peps and scoped to ' +
          'todo-app, is decided: true', brief(r));
  r = await request(port, 'POST', URL, null,
                    evaluation({ context: { application: CLIENT } }),
                    { authorization: 'Bearer ' + token });
  t.check(r.status === HttpStatus.OK,
          'B4. a client\'s own application is always in its scope',
          brief(r));
  inRealm(function () {
    config.setOverride('authzen.callerAuthentication', 'mtls');
  });

  // -------------------------------------------------------------------------
  // B2. THE OBLIGATIONS PROFILE (#1177)
  // -------------------------------------------------------------------------
  r = await request(port, 'POST', URL, pepCred,
                    asked({ action: { name: 'approve' } }));
  t.check(r.status === HttpStatus.OK && r.json && r.json.decision === false &&
          !r.json.context,
          'G1. a Permit with a step-up obligation, asked by a PEP that ' +
          'declared none, is false', brief(r));
  r = await request(port, 'POST', URL, pepCred,
    asked({ action: { name: 'approve' },
            context: { application: 'todo-app',
                       supported_obligations: ['step-up'] } }));
  const handed = (r.json && r.json.context &&
                  r.json.context.obligations) || [];
  t.check(r.status === HttpStatus.OK && r.json.decision === true &&
          handed.length === 1 && handed[0].type === 'step-up' &&
          handed[0].properties.acr_value === 'phr',
          'G2. declared, it is true with the step-up in context.obligations',
          brief(r));

  // -------------------------------------------------------------------------
  // S. THE THREE SEARCHES (#1175)
  // -------------------------------------------------------------------------
  inRealm(function () {
    applications.createApplication({ identifier: 'azeval-front',
      protocols: ['oauth2'],
      fields: { oauthClientId: 'azeval-front',
                appAllowedToDelegateTo: ['azeval-back'] } });
  });
  const SEARCH = PREFIX + '/access/v1/search/';
  r = await request(port, 'POST', SEARCH + 'subject', pepCred, {
    subject: { type: 'user' }, action: { name: 'write' },
    resource: { type: 'document', id: 'doc-1' },
    context: { application: 'todo-app' } });
  let ids = ((r.json && r.json.results) || []).map(function (one) {
    return one.type + ':' + one.id;
  });
  t.check(r.status === HttpStatus.OK && ids.indexOf('user:azalice') >= 0 &&
          ids.indexOf('user:azpep') < 0 && r.json.page &&
          typeof r.json.page.next_token === 'string' &&
          Object.keys(r.json)[0] === 'page',
          'S1. Subject Search answers the directory people the policy ' +
          'permits (staff azalice, not azpep), the page first', brief(r));
  r = await request(port, 'POST', SEARCH + 'subject', pepCred, {
    subject: { type: 'service', id: 'ignored' }, action: { name: 'write' },
    resource: { type: 'document', id: 'doc-1' },
    context: { application: 'todo-app' } });
  t.check(r.status === HttpStatus.OK && r.json.results.length === 0,
          'S2. a subject type this realm does not resolve has no candidates, ' +
          'and an id sent is ignored', brief(r));
  r = await request(port, 'POST', SEARCH + 'resource', pepCred, {
    subject: { type: 'user', id: 'azalice' }, action: { name: 'inspect' },
    resource: { type: 'application' },
    context: { application: 'todo-app' } });
  ids = ((r.json && r.json.results) || []).map(function (one) {
    return one.id;
  });
  t.check(r.status === HttpStatus.OK && ids.indexOf('azeval-front') >= 0 &&
          ids.indexOf('sts-authzen-api') >= 0 &&
          r.json.results.every(function (one) {
            return one.type === 'application';
          }),
          'S3. Resource Search answers the realm\'s applications, all of the ' +
          'searched type', brief(r));
  r = await request(port, 'POST', SEARCH + 'resource', pepCred, {
    subject: { type: 'user', id: 'azalice' }, action: { name: 'inspect' },
    resource: { type: 'api' }, context: { application: 'todo-app' } });
  ids = ((r.json && r.json.results) || []).map(function (one) {
    return one.id;
  });
  t.check(r.status === HttpStatus.OK && ids.indexOf('sts-authzen-api') >= 0 &&
          ids.indexOf('azeval-front') < 0,
          'S4. the api type is the resource-server objects alone', brief(r));
  r = await request(port, 'POST', SEARCH + 'resource', pepCred, {
    subject: { type: 'user', id: 'azalice' }, action: { name: 'follow' },
    resource: { type: 'delegation' }, context: { application: 'todo-app' } });
  t.check(r.status === HttpStatus.OK && r.json.results.length === 1 &&
          r.json.results[0].id === 'azeval-front|azeval-back',
          'S5. the delegation type is each declared relationship, ' +
          '<source>|<target>', brief(r));
  r = await request(port, 'POST', SEARCH + 'action', pepCred, {
    subject: { type: 'user', id: 'azalice' },
    resource: { type: 'document', id: 'doc-1',
                properties: { classification: 'internal' } },
    context: { application: 'todo-app' } });
  const names = ((r.json && r.json.results) || []).map(function (one) {
    return one.name;
  });
  t.check(r.status === HttpStatus.OK && names.indexOf('read') >= 0 &&
          names.indexOf('write') >= 0 && names.indexOf('delete') < 0 &&
          names.indexOf('approve') < 0,
          'S6. Action Search answers the policy\'s actions the subject is ' +
          'permitted (read, write; not delete, nor approve whose ' +
          'obligation was not declared)', brief(r));
  // AuthZEN 1.0 sections 8.6.1 and 10.1.1 (#936): an Action Search's
  // `action` is an unknown member, ignored, and the answer is S6's.
  r = await request(port, 'POST', SEARCH + 'action', pepCred, {
    subject: { type: 'user', id: 'azalice' }, action: { name: 'read' },
    resource: { type: 'document', id: 'doc-1',
                properties: { classification: 'internal' } },
    context: { application: 'todo-app' }, futureField: { nested: true } });
  const ignoredNames = ((r.json && r.json.results) || []).map(function (one) {
    return one.name;
  });
  t.check(r.status === HttpStatus.OK &&
          ignoredNames.join() === names.join(),
          'S7. an Action Search carrying action, and an unknown member, ' +
          'ignores both and answers what S6 answered', brief(r));
  const paged = { subject: { type: 'user', id: 'azalice' },
                  action: { name: 'inspect' },
                  resource: { type: 'application' },
                  context: { application: 'todo-app' },
                  page: { limit: 1 } };
  const first = await request(port, 'POST', SEARCH + 'resource', pepCred,
                              paged);
  const pageToken = first.json && first.json.page &&
                    first.json.page.next_token;
  const second = await request(port, 'POST', SEARCH + 'resource', pepCred,
    Object.assign({}, paged, { page: { limit: 1, token: pageToken } }));
  t.check(first.status === HttpStatus.OK && first.json.results.length === 1 &&
          !!pageToken && second.status === HttpStatus.OK &&
          second.json.results.length === 1 &&
          second.json.results[0].id !== first.json.results[0].id &&
          first.json.page.total === second.json.page.total,
          'S8. page.limit pages, and next_token continues to the next page',
          brief(first) + ' / ' + brief(second));
  since = marks.length;
  r = await request(port, 'POST', SEARCH + 'resource', pepCred,
    Object.assign({}, paged, { action: { name: 'follow' },
                               page: { limit: 1, token: pageToken } }));
  t.check(r.status === HttpStatus.BAD_REQUEST && markedSince(since,
    'STS-AUTHZEN-0043'),
          'S9. a token continued with a changed request is refused ' +
          '(STS-AUTHZEN-0043)', brief(r));
  inRealm(function () {
    config.setOverride('authzen.searchMaxCandidates', 1);
  });
  r = await request(port, 'POST', SEARCH + 'resource', pepCred,
                    Object.assign({}, paged, { page: undefined }));
  inRealm(function () {
    config.setOverride('authzen.searchMaxCandidates', 1000);
    config.setOverride('authzen.searchEnabled', false);
  });
  t.check(r.status === HttpStatus.OK && r.json.context &&
          r.json.context.incomplete === true,
          'S10. past authzen.searchMaxCandidates the answer says it is ' +
          'incomplete', brief(r));
  since = marks.length;
  r = await request(port, 'POST', SEARCH + 'subject', pepCred, {
    subject: { type: 'user' }, action: { name: 'write' },
    resource: { type: 'document', id: 'doc-1' },
    context: { application: 'todo-app' } });
  inRealm(function () {
    config.setOverride('authzen.searchEnabled', true);
  });
  t.check(r.status === HttpStatus.FORBIDDEN && markedSince(since,
                                                           'STS-AUTHZEN-0044'),
          'S11. authzen.searchEnabled off answers 403', brief(r));
  // A resource type this service has no objects of (#936): the candidates
  // are the resource ids the policy names, each decided as that type.
  r = await request(port, 'POST', SEARCH + 'resource', pepCred, {
    subject: { type: 'user', id: 'azalice' }, action: { name: 'peek' },
    resource: { type: 'record' }, context: { application: 'todo-app' } });
  ids = ((r.json && r.json.results) || []).map(function (one) {
    return one.type + ':' + one.id;
  });
  t.check(r.status === HttpStatus.OK && ids.join() === 'record:rec-1',
          'S12. a resource type with no objects here is searched over the ' +
          'resource ids the policy names: rec-1 permitted, rec-2 denied ' +
          'and not a result', brief(r));
  r = await request(port, 'POST', SEARCH + 'resource', pepCred, {
    subject: { type: 'user', id: 'azalice' }, action: { name: 'read' },
    resource: { type: 'record' }, context: { application: 'todo-app' } });
  t.check(r.status === HttpStatus.OK && r.json.results.length === 0,
          'S13. a resource id the policy names is a result only where the ' +
          'policy permits it', brief(r));

  // -------------------------------------------------------------------------
  // C. CONTENT-TYPE: application/json, AuthZEN 1.0 section 10.1 (#936)
  // -------------------------------------------------------------------------
  const kinds = [['evaluation', URL, asked()],
                 ['evaluations', PREFIX + '/access/v1/evaluations',
                  { subject: { type: 'user', id: 'azalice' },
                    action: { name: 'read' },
                    context: { application: 'todo-app' },
                    evaluations: [{ resource: evaluation().resource }] }],
                 ['search', SEARCH + 'resource',
                  { subject: { type: 'user', id: 'azalice' },
                    action: { name: 'inspect' },
                    resource: { type: 'application' },
                    context: { application: 'todo-app' } }]];
  for (let i = 0; i < kinds.length; i += 1) {
    const kind = kinds[i];
    since = marks.length;
    r = await request(port, 'POST', kind[1], pepCred, kind[2],
                      { 'content-type': 'text/plain' });
    t.check(r.status === HttpStatus.UNSUPPORTED_MEDIA_TYPE && markedSince(since,
      'STS-AUTHZEN-0117') &&
            r.json && r.json.error && r.json.error
              .status === HttpStatus.UNSUPPORTED_MEDIA_TYPE,
            'C' + (i + 1) + '. a request to the ' + kind[0] + ' endpoint ' +
            'sent as text/plain is 415 (STS-AUTHZEN-0117)', brief(r));
  }
  since = marks.length;
  r = await request(port, 'POST', URL, pepCred, asked(),
                    { 'content-type': null });
  t.check(r.status === HttpStatus.UNSUPPORTED_MEDIA_TYPE && markedSince(since,
    'STS-AUTHZEN-0117'),
          'C4. a request with no Content-Type is 415', brief(r));
  r = await request(port, 'POST', URL, pepCred, asked(),
                    { 'content-type': 'Application/JSON; charset=utf-8' });
  t.check(r.status === HttpStatus.OK && r.json && r.json.decision === true,
          'C5. application/json with a charset, in any case, is answered',
          brief(r));
  since = marks.length;
  r = await request(port, 'POST', URL, null, evaluation(),
                    { 'content-type': 'text/plain' });
  t.check(r.status === HttpStatus.UNAUTHORIZED && markedSince(since,
    'STS-AUTHZEN-0015') &&
          !markedSince(since, 'STS-AUTHZEN-0117'),
          'C6. a caller nobody admitted is told 401 before the media type',
          brief(r));

  // -------------------------------------------------------------------------
  // R. THE SEARCHES AS REPORT SOURCES (#1176): run as the report's owner,
  //    the caller of the search, with `sts-report` the application — the
  //    `reportOwnerAudits` rule permits `audit` for azalice there only.
  // -------------------------------------------------------------------------
  const reportSources = require(ROOT + '/report/sources');
  const ReportQuery = require(ROOT + '/report/query');
  const ReportCatalog = require(ROOT + '/report/catalog');
  const reportRun = async function (source, inputs, owner, ownerRealm,
                                    ownerKind) {
    log.debug("Entering reportRun().");
    const args = Object.keys(inputs).map(function (key) {
      return { op: 'eq', field: key, value: inputs[key] };
    });
    const validated = new ReportQuery({ catalog: new ReportCatalog() })
      .validate({ source: source, where: { op: 'and', args: args },
                  select: ['subjectType', 'subjectId', 'action',
                           'resourceType', 'resourceId'],
                  limit: 500 });
    if (!validated.ok) {
      log.debug("Leaving reportRun(). Invalid.");
      return validated;
    }
    const read = await inRealm(function () {
      return reportSources.read(validated.plan, {
        startedMs: Date.now(), budgetMs: 60000, execution: 'sync',
        owner: owner, ownerRealm: ownerRealm || '',
        ownerKind: ownerKind === undefined ? 'user' : ownerKind });
    });
    log.debug("Leaving reportRun().");
    return read;
  };
  const column = function (read, name) {
    return ((read && read.rows) || []).map(function (row) {
      return row[name];
    });
  };
  const catalogIds = new ReportCatalog().list().map(function (one) {
    return one.id;
  });
  t.check(['authzenSubjects', 'authzenResources', 'authzenActions']
            .every(function (id) {
              return catalogIds.indexOf(id) >= 0;
            }), 'R1. the catalog carries the three search sources');
  let read = await reportRun('authzenResources', { subjectType: 'user',
    subjectId: 'azalice', action: 'audit', resourceType: 'application' },
    'azalice');
  t.check(read.ok && column(read, 'resourceId').indexOf('azeval-front') >= 0 &&
          column(read, 'resourceId').indexOf('sts-authzen-api') >= 0 &&
          column(read, 'subjectId').every(function (id) {
            return id === 'azalice';
          }),
          'R2. a resource search answers what the policy permits the ' +
          'OWNER, each row carrying the inputs', JSON.stringify(read).
            slice(0, 300));
  read = await reportRun('authzenResources', { subjectType: 'user',
    subjectId: 'azalice', action: 'audit', resourceType: 'application' },
    'azpep');
  t.check(read.ok && read.rows.length === 0,
          'R3. the same report owned by somebody else answers nothing: it ' +
          'runs with its owner\'s permissions', JSON.stringify(read).
            slice(0, 300));
  read = await reportRun('authzenActions', { subjectType: 'user',
    subjectId: 'azalice', resourceType: 'application',
    resourceId: 'azeval-front' }, 'azalice');
  t.check(read.ok && column(read, 'action').indexOf('audit') >= 0 &&
          column(read, 'action').indexOf('inspect') >= 0 &&
          column(read, 'action').indexOf('delete') < 0,
          'R4. an action search answers the permitted action names',
          JSON.stringify(column(read, 'action')));
  read = await reportRun('authzenSubjects', { subjectType: 'user',
    action: 'audit', resourceType: 'application',
    resourceId: 'azeval-front' }, 'azalice');
  t.check(read.ok && column(read, 'subjectId').indexOf('azalice') >= 0 &&
          column(read, 'resourceId').every(function (id) {
            return id === 'azeval-front';
          }), 'R5. a subject search answers the realm\'s people',
          JSON.stringify(column(read, 'subjectId')).slice(0, 300));
  read = await reportRun('authzenResources', { subjectType: 'user',
    action: 'audit', resourceType: 'application' }, 'azalice');
  t.check(!read.ok && read.code === 'STS-REPORT-0054' &&
          /subjectId/.test(read.description),
          'R6. a missing input is refused, the input named', read.code);
  read = await reportRun('authzenResources', { subjectType: 'user',
    subjectId: 'azalice', action: 'audit', resourceType: 'application' },
    'azalice', 'another-realm');
  t.check(!read.ok && read.code === 'STS-REPORT-0055' &&
          read.error === 'forbidden',
          'R7. an owner from another realm is refused rather than asked ' +
          'about', read.code);
  const ASKED = { subjectType: 'user', subjectId: 'azalice', action: 'audit',
                  resourceType: 'application' };
  for (const kind of ['application', '']) {
    read = await reportRun('authzenResources', ASKED, 'azalice', '', kind);
    t.check(!read.ok && read.code === 'STS-REPORT-0055' &&
            read.error === 'forbidden' && !read.rows,
            'R7b. an owner recorded as ' + (kind || 'no kind at all') +
            ' is refused rather than asked about',
            JSON.stringify(read).slice(0, 300));
  }
  // THE SAME THROUGH A JOB, asked for and scheduled (#3203): the kind the
  // row records is what the search is told.
  const reportJobs = require(ROOT + '/report/jobs');
  const reportStores = require(ROOT + '/report/stores');
  const reportRights = require(ROOT + '/report/rights');
  const searchDocument = {
    source: 'authzenResources', select: ['resourceId'], limit: 500,
    mode: 'async', format: 'csv',
    where: { op: 'and', args: Object.keys(ASKED).map(function (key) {
      return { op: 'eq', field: key, value: ASKED[key] };
    }) }
  };
  const ranJob = async function (id) {
    log.debug("Entering ranJob().");
    await reportSources.runOne(reportStores.getJob(id), {});
    const job = reportStores.getJob(id) || {};
    const kept = job.status === 'completed'
      ? await reportStores.getArtifact(id) : null;
    log.debug("Leaving ranJob().");
    return { status: job.status, error: job.error, ownerKind: job.ownerKind,
             text: kept ? kept.bytes.toString('utf8') : '' };
  };
  const asJob = function (owner, kind) {
    log.debug("Entering asJob().");
    log.debug("Leaving asJob().");
    return inRealm(function () {
      const plan = new ReportQuery({ catalog: new ReportCatalog() })
        .validate(searchDocument).plan;
      const made = reportJobs.submit({ owner: owner, ownerKind: kind,
        ownerRealm: '', document: searchDocument, parameters: null,
        plan: plan });
      return ranJob(made.job.id);
    });
  };
  const alice = inRealm(function () {
    return helpers.subjectForName('azalice');
  });
  let ran = await asJob(alice, 'user');
  t.check(ran.status === 'completed' && /azeval-front/.test(ran.text),
          'R7c. a person\'s job answers what the policy permits them',
          JSON.stringify(ran).slice(0, 300));
  ran = await asJob('azalice', 'application');
  t.check(ran.status === 'failed' && ran.error === 'forbidden' && !ran.text,
          'R7d. an application\'s job is refused',
          JSON.stringify(ran).slice(0, 300));
  ran = await asJob('azalice', undefined);
  t.check(ran.status === 'failed' && ran.error === 'forbidden' &&
          ran.ownerKind === '' && !ran.text,
          'R7e. a job whose owner\'s kind nobody gave is refused, and ' +
          'records no kind', JSON.stringify(ran).slice(0, 300));
  const asSchedule = function (owner, kind, at) {
    log.debug("Entering asSchedule().");
    log.debug("Leaving asSchedule().");
    return inRealm(async function () {
      reportRights.installOwnerCheck(function () {
        return { ok: true, username: 'azalice' };
      });
      try {
        const saved = reportJobs.save({ owner: owner, ownerKind: kind,
          name: 'a search, ' + kind, document: searchDocument,
          schedule: '* * * * *', scheduleEnabled: true });
        await reportJobs.scheduleNow(at);
        const queued = reportStores.listJobs().filter(function (job) {
          return job.definitionId === saved.definition.id;
        })[0];
        reportStores.deleteDefinition(saved.definition.id);
        return queued ? await ranJob(queued.id) : { status: 'not queued' };
      } finally {
        reportRights.installOwnerCheck(null);
      }
    });
  };
  ran = await asSchedule(alice, 'user', Date.now());
  t.check(ran.status === 'completed' && /azeval-front/.test(ran.text),
          'R7f. a person\'s schedule answers what the policy permits them',
          JSON.stringify(ran).slice(0, 300));
  ran = await asSchedule('azalice', 'application', Date.now());
  t.check(ran.status === 'failed' && ran.error === 'forbidden' && !ran.text,
          'R7g. an application\'s schedule is refused',
          JSON.stringify(ran).slice(0, 300));
  inRealm(function () {
    config.setOverride('authzen.searchEnabled', false);
  });
  read = await reportRun('authzenResources', { subjectType: 'user',
    subjectId: 'azalice', action: 'audit', resourceType: 'application' },
    'azalice');
  inRealm(function () {
    config.setOverride('authzen.searchEnabled', true);
  });
  t.check(!read.ok && read.code === 'STS-REPORT-0055' &&
          read.error === 'unavailable',
          'R8. with the search APIs off the source is refused', read.code);
  read = await reportRun('authzenResources', { subjectType: 'user',
    subjectId: 'azalice', action: 'no such action',
    resourceType: 'application' }, 'azalice');
  t.check(read.ok && read.rows.length === 0,
          'R9. an action no rule names answers no rows', read.code);
  const searchRows = inRealm(function () {
    return require(ROOT + '/common/audit').list().filter(function (row) {
      return row.action === 'authzen.search' && row.actor === 'azalice' &&
        /^report searched/.test(String(row.summary || ''));
    });
  });
  t.check(searchRows.length >= 4,
          'R10. each run is one authzen.search audit row, the owner its ' +
          'actor and the reports application its place',
          String(searchRows.length));

  // -------------------------------------------------------------------------
  // W. THE METADATA (#1163)
  // -------------------------------------------------------------------------
  const fromRoot = await request(port, 'GET',
    '/.well-known/authzen-configuration' + PREFIX, null);
  const appended = await request(port, 'GET',
    PREFIX + '/.well-known/authzen-configuration', null);
  const own = 'https://127.0.0.1:' + port + PREFIX;
  const doc = fromRoot.json || {};
  t.check(fromRoot.status === HttpStatus.OK && doc
    .policy_decision_point === own &&
          doc.access_evaluation_endpoint === own + '/access/v1/evaluation' &&
          /no-store/.test(String(fromRoot.headers['cache-control'])),
          'W1. the inserted form names the realm\'s PDP by the base it is ' +
          'fetched under (section 9.2.3)', brief(fromRoot));
  t.check(appended.status === HttpStatus.OK && appended.json &&
          appended.json.policy_decision_point === own,
          'W2. the appended form answers the same document', brief(appended));
  const advertised = Object.keys(doc).filter(function (key) {
    return /_endpoint$/.test(key);
  });
  t.check(Array.isArray(doc.supported_obligations) &&
          doc.supported_obligations.indexOf('step-up') >= 0,
          'W0. the metadata advertises supported_obligations (#1177)',
          JSON.stringify(doc));
  // The access request endpoint and its capability since #1180, the first
  // capability this document names; nothing else.
  t.check(advertised.every(function (key) {
    return ['access_evaluation_endpoint', 'access_evaluations_endpoint',
            'search_subject_endpoint', 'search_resource_endpoint',
            'search_action_endpoint',
            'access_request_endpoint'].indexOf(key) >= 0;
  }) && advertised.length === 6 && Array.isArray(doc.capabilities) &&
          doc.capabilities.join() ===
            'urn:openid:authzen:capability:access-request',
          'W3. every implemented endpoint is advertised, the three searches ' +
          'and the access request endpoint among them, and the one ' +
          'capability implemented', JSON.stringify(doc));
  for (let i = 0; i < advertised.length; i += 1) {
    const at = String(doc[advertised[i]]).replace(/^https?:\/\/[^/]+/, '');
    const answered = await request(port, 'POST', at, null, {});
    t.check(answered.status !== HttpStatus.NOT_FOUND && answered.status !== 0,
            'W4. ' + advertised[i] + ' is a registered route (' + at + ')',
            brief(answered));
  }
  let signedClaims = null;
  try {
    signedClaims = inRealm(function () {
      return helpers.verifyOwnJws(String(doc.signed_metadata || ''));
    });
  } catch (e) {
    log.debug("Caught in childBody(): " + ((e && e.message) || e));
    signedClaims = null;
  }
  t.check(!!signedClaims && signedClaims.iss === own &&
          signedClaims.policy_decision_point === own &&
          signedClaims.access_evaluation_endpoint ===
            doc.access_evaluation_endpoint &&
          signedClaims.signed_metadata === undefined,
          'W7. signed_metadata verifies with the realm\'s key, iss is the ' +
          'PDP identifier, and its claims are the plain members (#1178)',
          JSON.stringify(signedClaims));
  inRealm(function () {
    config.setOverride('authzen.signedMetadata', false);
  });
  r = await request(port, 'GET', '/.well-known/authzen-configuration' +
                    PREFIX, null);
  inRealm(function () {
    config.setOverride('authzen.signedMetadata', true);
  });
  t.check(r.json && r.json.signed_metadata === undefined,
          'W8. authzen.signedMetadata off leaves it out', brief(r));
  r = await request(port, 'GET',
                    '/.well-known/authzen-configuration/realm/nowhere', null);
  t.check(r.status === HttpStatus.NOT_FOUND,
          'W5. a path naming no realm is a 404', brief(r));
  inRealm(function () {
    config.setOverride('authzen.enabled', false);
  });
  r = await request(port, 'GET', '/.well-known/authzen-configuration' +
                    PREFIX, null);
  inRealm(function () {
    config.setOverride('authzen.enabled', true);
  });
  t.check(r.status === HttpStatus.FORBIDDEN,
          'W6. with the API off the document answers ' +
          '403 rather than advertising an endpoint that does not', brief(r));

  // -------------------------------------------------------------------------
  // E. THE BATCH (#1164)
  // -------------------------------------------------------------------------
  const BATCH = PREFIX + '/access/v1/evaluations';
  const audit = require(ROOT + '/common/audit');
  const top = { subject: { type: 'user', id: 'azalice' },
                resource: { type: 'document', id: 'doc-1',
                            properties: { classification: 'internal' } },
                context: { application: 'todo-app' } };
  const items = function (names) {
    log.debug("Entering items().");
    log.debug("Leaving items().");
    return names.map(function (name) {
      return name === 'bad'
        ? { action: { name: 'read' },
            resource: { type: 'document', id: 'doc-2',
                        properties: { colour: 'red' } } }
        : { action: { name: name } };
    });
  };
  r = await request(port, 'POST', BATCH, pepCred,
    Object.assign({ evaluations: items(['read', 'delete', 'bad']) }, top),
    { 'x-request-id': 'az-batch-1' });
  const all = (r.json && r.json.evaluations) || [];
  t.check(r.status === HttpStatus.OK && all.length === 3 &&
          all[0].decision === true &&
          all[1].decision === false && all[2].decision === false &&
          all[2].context && all[2].context.error &&
          all[2].context.error.status === HttpStatus.BAD_REQUEST &&
          r.headers['x-request-id'] === 'az-batch-1',
          'E1. execute_all answers every item in order, an item\'s own ' +
          'failure in its context.error and never hidden by the 200',
          brief(r));
  const rows = inRealm(function () {
    return audit.list();
  }).filter(function (row) {
    return row && row.action === 'authzen.decision' &&
           /request az-batch-1#\d/.test(String(row.summary || ''));
  });
  t.check(rows.length === 2,
          'E2. each item decided is its own audit row carrying the batch id',
          rows.length + ' row(s)');
  r = await request(port, 'POST', BATCH, pepCred, Object.assign({
    evaluations: items(['read', 'delete', 'read']),
    options: { evaluations_semantic: 'deny_on_first_deny' } }, top));
  t.check(r.status === HttpStatus.OK && r.json && r.json.evaluations
    .length === 2 &&
          r.json.evaluations[1].decision === false,
          'E3. deny_on_first_deny stops at the first false', brief(r));
  r = await request(port, 'POST', BATCH, pepCred, Object.assign({
    evaluations: items(['delete', 'read', 'delete']),
    options: { evaluations_semantic: 'permit_on_first_permit' } }, top));
  t.check(r.status === HttpStatus.OK && r.json && r.json.evaluations
    .length === 2 &&
          r.json.evaluations[1].decision === true,
          'E4. permit_on_first_permit stops at the first true', brief(r));
  r = await request(port, 'POST', BATCH, pepCred,
                    Object.assign({ action: { name: 'read' } }, top));
  t.check(r.status === HttpStatus.OK && r.json && r.json.decision === true &&
          !r.json.evaluations,
          'E5. no evaluations is one evaluation, answered as the single ' +
          'endpoint answers it', brief(r));
  since = marks.length;
  r = await request(port, 'POST', BATCH, pepCred, Object.assign({
    evaluations: items(['read']),
    options: { evaluations_semantic: 'sometimes' } }, top));
  t.check(r.status === HttpStatus.BAD_REQUEST && markedSince(since,
    'STS-AUTHZEN-0036'),
          'E6. an unknown semantic is 400 (STS-AUTHZEN-0036)', brief(r));
  inRealm(function () {
    config.setOverride('authzen.maxEvaluations', 2);
  });
  since = marks.length;
  r = await request(port, 'POST', BATCH, pepCred, Object.assign({
    evaluations: items(['read', 'read', 'read']) }, top));
  inRealm(function () {
    config.setOverride('authzen.maxEvaluations', 64);
    config.setOverride('authzen.maxBodyBytes', 1024);
  });
  t.check(r.status === HttpStatus.BAD_REQUEST && markedSince(since,
    'STS-AUTHZEN-0038'),
          'E7. a batch over authzen.maxEvaluations is 400 for the whole ' +
          'batch (STS-AUTHZEN-0038)', brief(r));
  since = marks.length;
  const padded = items(['read']);
  r = await request(port, 'POST', BATCH, pepCred, Object.assign({}, top, {
    evaluations: padded, context: { application: 'todo-app',
                                    padding: 'x'.repeat(2048) } }));
  inRealm(function () {
    config.setOverride('authzen.maxBodyBytes', 262144);
  });
  t.check(r.status === HttpStatus.BAD_REQUEST && markedSince(since,
    'STS-AUTHZEN-0037'),
          'E8. a body over authzen.maxBodyBytes is 400 unread ' +
          '(STS-AUTHZEN-0037)', brief(r));
  r = await request(port, 'GET', '/.well-known/authzen-configuration' +
                    PREFIX, null);
  const withBatch = r.json || {};
  inRealm(function () {
    config.setOverride('authzen.batchEnabled', false);
  });
  since = marks.length;
  const off = await request(port, 'POST', BATCH, pepCred, Object.assign({
    evaluations: items(['read']) }, top));
  const without = await request(port, 'GET',
    '/.well-known/authzen-configuration' + PREFIX, null);
  inRealm(function () {
    config.setOverride('authzen.batchEnabled', true);
  });
  t.check(withBatch.access_evaluations_endpoint === own +
            '/access/v1/evaluations' &&
          off.status === HttpStatus.FORBIDDEN && markedSince(since,
            'STS-AUTHZEN-0039') &&
          without.json && !without.json.access_evaluations_endpoint,
          'E9. the metadata names the batch endpoint while it is on, and ' +
          'with authzen.batchEnabled off the route answers 403 and the ' +
          'metadata leaves it out', JSON.stringify([withBatch, off.status,
                                                    without.json]));

  // -------------------------------------------------------------------------
  // K. THE CATALOGUE A REMOTE PEP PULLS (#1179)
  // -------------------------------------------------------------------------
  const CATALOGUE = PREFIX + '/xacml/pep/authzen-catalogue';
  // PHASE 4 OF #1827's FOLLOW-UP MADE `token` THE DEFAULT of
  // xacml.pepAuthentication. Under it a certificate that WOULD be admitted
  // is refused alone (401, STS-XACML-0289), and the description names
  // `either` — what an upgraded deployment whose PEPs still present a
  // certificate meets first. The rest of K drives the certificate door, so
  // the realm opts in to `either`, the operator's choice it stays.
  inRealm(function () {
    t.check(config.value('xacml.pepAuthentication') === 'token',
            'K0. xacml.pepAuthentication defaults to token',
            String(config.value('xacml.pepAuthentication')));
  });
  since = marks.length;
  r = await request(port, 'GET', CATALOGUE, pullCred);
  t.check(r.status === HttpStatus.UNAUTHORIZED && markedSince(since,
    'STS-XACML-0289') &&
          /under either/.test(r.text) &&
          /PEP_ASSERTION_KEY/.test(r.text),
          'K0a. under the default an admitted certificate alone is refused ' +
          '(401, STS-XACML-0289), naming either and the assertion key',
          brief(r));
  inRealm(function () {
    config.setOverride('xacml.pepAuthentication', 'either');
  });
  since = marks.length;
  r = await request(port, 'GET', CATALOGUE, null);
  t.check(r.status === HttpStatus.FORBIDDEN && markedSince(since,
                                                           'STS-XACML-0007'),
          'K1. the catalogue is behind the pull\'s gate: no certificate is ' +
          '403 (STS-XACML-0007)', brief(r));
  since = marks.length;
  r = await request(port, 'GET', CATALOGUE, pepCred);
  t.check(r.status === HttpStatus.FORBIDDEN && markedSince(since,
                                                           'STS-XACML-0009'),
          'K2. an AuthZEN caller is not a remote PEP: AUTHZEN_PEPS without ' +
          'REMOTE_PEPS is 403 (STS-XACML-0009)', brief(r));
  // #1827's follow-up: the PEP door reads a TOKEN where one is presented.
  // Over a real handshake with a certificate that would be admitted, a
  // token that does not hold decides (401, a DPoP challenge, STS-XACML-0291)
  // rather than being passed over for the certificate; with
  // xacml.pepAuthentication certificate the header is not read and the
  // certificate decides. tests/remote_pep_token_door.js drives a real token.
  const notAToken = { Authorization: 'DPoP not.a.token', DPoP: 'x' };
  since = marks.length;
  r = await request(port, 'GET', CATALOGUE, pullCred, undefined, notAToken);
  t.check(r.status === HttpStatus.UNAUTHORIZED && markedSince(since,
    'STS-XACML-0291') &&
          /^DPoP /.test(String(r.headers['www-authenticate'] || '')),
          'K2a. a token beside an admitted certificate decides: one that ' +
          'does not verify is 401 with a DPoP challenge (STS-XACML-0291)',
          brief(r));
  inRealm(function () {
    config.setOverride('xacml.pepAuthentication', 'certificate');
  });
  r = await request(port, 'GET', CATALOGUE, pullCred, undefined, notAToken);
  inRealm(function () {
    config.setOverride('xacml.pepAuthentication', 'either');
  });
  t.check(r.status === HttpStatus.OK,
          'K2b. under xacml.pepAuthentication certificate the header is not ' +
          'read and the certificate admits the pull', brief(r));
  const pulled = await request(port, 'GET', CATALOGUE, pullCred);
  const pulledRows = (pulled.json && pulled.json.rows) || [];
  const classification = pulledRows.filter(function (row) {
    return row.property === 'classification';
  })[0] || {};
  const settings = (pulled.json && pulled.json.settings) || {};
  const tokenOf = function (answer) {
    log.debug("Entering tokenOf().");
    log.debug("Leaving tokenOf().");
    return answer.json ? String(answer.json.syncToken || '') : '';
  };
  const firstToken = tokenOf(pulled);
  t.check(pulled.status === HttpStatus.OK && pulledRows.length === 2 &&
          classification.object === 'resource' &&
          classification.attributeId === 'urn:example:classification' &&
          classification.category ===
            'urn:oasis:names:tc:xacml:3.0:attribute-category:resource' &&
          classification.dataType ===
            'http://www.w3.org/2001/XMLSchema#string' &&
          classification.multiplicity === 'single' &&
          pulled.json.realm === REALM &&
          pulled.json.apiObject === 'sts-authzen-api',
          'K3. a remote PEP is sent the realm\'s rows, as the evaluation ' +
          'reads them (URIs, defaults written in)', brief(pulled));
  t.check(settings.enabled === true && settings.batchEnabled === true &&
          settings.returnReasons === false &&
          settings.obligationsProfile === true &&
          settings.tokenExchange === false &&
          Array.isArray(settings.tokenExchangeDetailTypes) &&
          Array.isArray(settings.tokenExchangeTokenTypes) &&
          settings.tokenExchangeTokenTypes.indexOf('access_token') >= 0 &&
          settings.maxEvaluations === 64 &&
          settings.maxBodyBytes === 262144 &&
          JSON.stringify(settings.resolveSubjectTypes) === '["user"]',
          'K4. and the settings that change the mapping or the answer',
          JSON.stringify(settings));
  t.check(!!firstToken && pulled.headers.etag === '"' + firstToken + '"' &&
          /no-store/.test(String(pulled.headers['cache-control'])),
          'K5. with a sync token, in an ETag too, and Cache-Control: ' +
          'no-store', JSON.stringify(pulled.headers));
  r = await request(port, 'GET', CATALOGUE + '?since=' +
                    encodeURIComponent(firstToken), pullCred);
  t.check(r.status === HttpStatus.NOT_MODIFIED && r.text === '',
          'K6. ?since=<token> of an unchanged catalogue is 304', brief(r));
  const policiesBefore = await request(port, 'GET',
    PREFIX + '/xacml/pep/policies', pullCred);
  inRealm(function () {
    applications.updateApplication('sts-authzen-api', {
      mode: 'add', attribute: 'authzenAttribute',
      value: JSON.stringify({ object: 'context', property: 'region',
        attributeId: 'urn:example:region' }) });
  });
  r = await request(port, 'GET', CATALOGUE + '?since=' +
                    encodeURIComponent(firstToken), pullCred);
  const policiesAfter = await request(port, 'GET',
    PREFIX + '/xacml/pep/policies', pullCred);
  const secondToken = tokenOf(r);
  t.check(r.status === HttpStatus.OK && secondToken &&
          secondToken !== firstToken &&
          ((r.json && r.json.rows) || []).length === 3,
          'K7. a new row moves the token, and ?since= of the old one is ' +
          'answered whole', brief(r));
  t.check(policiesBefore.status === HttpStatus.OK && policiesAfter
    .status === HttpStatus.OK &&
          tokenOf(policiesBefore) === tokenOf(policiesAfter),
          'K8. /xacml/pep/policies\' own token does not move with the ' +
          'catalogue: the two pulls are two contracts',
          tokenOf(policiesBefore) + ' / ' + tokenOf(policiesAfter));
  inRealm(function () {
    config.setOverride('authzen.returnReasons', true);
  });
  r = await request(port, 'GET', CATALOGUE, pullCred);
  inRealm(function () {
    config.setOverride('authzen.returnReasons', false);
  });
  t.check(r.status === HttpStatus.OK && tokenOf(r) !== secondToken && r.json &&
          r.json.settings.returnReasons === true,
          'K9. a setting that changes the answer moves the token too',
          brief(r));
  // THE APPLICATIONS THAT ENFORCE FINE-GRAINED AUTHORIZATION (#564, P7):
  // named in the catalogue so the edge forwards their evaluations, inside
  // the token so a switch flip is pulled, and never in /xacml/pep/policies'
  // token, which withholds their policies.
  r = await request(port, 'GET', CATALOGUE, pullCred);
  const thirdToken = tokenOf(r);
  const fgaBefore = r.json ? r.json.fgaApplications : null;
  const policiesBeforeFga = await request(port, 'GET',
    PREFIX + '/xacml/pep/policies', pullCred);
  inRealm(function () {
    applications.setFgaState('azeval-front', { enforced: true },
                             { actor: 'test' });
  });
  r = await request(port, 'GET', CATALOGUE + '?since=' +
                    encodeURIComponent(thirdToken), pullCred);
  const policiesAfterFga = await request(port, 'GET',
    PREFIX + '/xacml/pep/policies', pullCred);
  inRealm(function () {
    applications.setFgaState('azeval-front', { enforced: false },
                             { actor: 'test' });
  });
  const fgaAfter = r.json ? r.json.fgaApplications : null;
  t.check(Array.isArray(fgaBefore) &&
          fgaBefore.indexOf('azeval-front') < 0 && r.status === HttpStatus.OK &&
          Array.isArray(fgaAfter) && fgaAfter.indexOf('azeval-front') >= 0 &&
          tokenOf(r) !== thirdToken,
          'K10. the applications that enforce fine-grained authorization ' +
          'are named (fgaApplications), and switching one on moves the ' +
          'token', JSON.stringify([fgaBefore, fgaAfter]));
  t.check(policiesBeforeFga.status === HttpStatus.OK &&
          tokenOf(policiesBeforeFga) === tokenOf(policiesAfterFga),
          'K11. /xacml/pep/policies\' token does not move with the switch',
          tokenOf(policiesBeforeFga) + ' / ' + tokenOf(policiesAfterFga));
  r = await request(port, 'GET', CATALOGUE + '?since=' +
                    encodeURIComponent(thirdToken), pullCred);
  t.check(r.status === HttpStatus.NOT_MODIFIED,
          'K12. switching it off again restores the catalogue the edge ' +
          'held, token and all', brief(r));

  // WHETHER THE REALM HAS AN AI AGENT (#3028): what sends an agent's
  // question here instead of to the policies an edge holds. In the token, so
  // the first agent registered is pulled.
  const beforeAgent = r = await request(port, 'GET', CATALOGUE, pullCred);
  const none = r.json ? r.json.agentSubjects : null;
  const registry = require(ROOT + '/common/agents');
  const createdAgent = inRealm(function () {
    return registry.act('create', { owner: 'azalice', sponsor: 'azalice',
                                    purpose: 'the edge catalogue' }, 'test');
  });
  r = await request(port, 'GET', CATALOGUE + '?since=' +
                    encodeURIComponent(tokenOf(beforeAgent)), pullCred);
  const some = r.json ? r.json.agentSubjects : null;
  t.check(!!none && none.held === false && createdAgent.ok === true &&
          r.status === HttpStatus.OK && !!some && some.held === true &&
          some.personTypes.indexOf('user') >= 0 &&
          some.personTypes.indexOf('agent') < 0 &&
          some.personTypes.indexOf('client') < 0,
          'K13. the realm\'s first agent turns agentSubjects.held on and ' +
          'moves the token', JSON.stringify([none, createdAgent, some]));
  const decision = require(ROOT + '/authzen/agent_decision');
  const unread = new decision.AgentDecision(Object.assign({},
    decision.AgentDecision.defaultDeps(), { hasAgents: function () {
      throw new Error('the register cannot be read');
    } })).forEdge();
  t.check(unread.held === true,
          'K14. a register that cannot be read is "it may", never "none"',
          JSON.stringify(unread));

  // -------------------------------------------------------------------------
  // P. THE CALLERS A REMOTE PEP PULLS (#1189)
  // -------------------------------------------------------------------------
  const CALLERS = PREFIX + '/xacml/pep/authzen-callers';
  const hex = function (minted) {
    log.debug("Entering hex().");
    log.debug("Leaving hex().");
    return nodeCrypto.createHash('sha256').update(derOf(minted))
      .digest('hex');
  };
  const callerNamed = function (answer, name) {
    log.debug("Entering callerNamed().");
    log.debug("Leaving callerNamed().");
    return ((answer.json && answer.json.callers) || [])
      .filter(function (one) {
        return String(one.name).toLowerCase() === String(name).toLowerCase();
      })[0] || null;
  };
  // THE NAME THE DOOR GAVE: the actor of the evaluation rows a person's
  // certificate made over a real handshake — one name, or none.
  const actorOf = function (person) {
    log.debug("Entering actorOf().");
    const names = [];
    inRealm(function () {
      return audit.list();
    }).forEach(function (row) {
      const actor = String((row && row.actor) || '');
      if (row && row.action === 'authzen.decision' &&
          actor.toLowerCase().indexOf(person) >= 0 &&
          names.indexOf(actor) < 0) {
        names.push(actor);
      }
    });
    log.debug("Leaving actorOf(). " + names.length);
    return names.length === 1 ? names[0] : '';
  };
  since = marks.length;
  r = await request(port, 'GET', CALLERS, null);
  const noCert = r;
  r = await request(port, 'GET', CALLERS, pepCred);
  t.check(noCert.status === HttpStatus.FORBIDDEN && r
    .status === HttpStatus.FORBIDDEN &&
          markedSince(since, 'STS-XACML-0007') &&
          markedSince(since, 'STS-XACML-0009'),
          'P1. the callers are behind the pull\'s gate: no certificate and ' +
          'an AUTHZEN_PEPS caller without REMOTE_PEPS are both 403',
          brief(noCert) + ' / ' + brief(r));
  const pepName = actorOf('azpep');
  const listed = await request(port, 'GET', CALLERS, pullCred);
  const pepEntry = callerNamed(listed, pepName) || {};
  const pepDigests = (pepEntry.certificates || []).map(function (one) {
    return one.sha256;
  });
  t.check(listed.status === HttpStatus.OK && !!pepName && pepEntry
    .name === pepName &&
          JSON.stringify(pepDigests) === JSON.stringify([hex(pepCred)]) &&
          pepEntry.certificates[0].source === 'stored' &&
          JSON.stringify(pepEntry.applications) ===
            JSON.stringify(['todo-app', 'wiki']) &&
          JSON.stringify(pepEntry.endpoints) ===
            JSON.stringify(['evaluation', 'evaluations']) &&
          listed.json.door === 'mtls' && listed.json.realm === REALM &&
          listed.json.role === 'AUTHZEN_PEPS',
          'P2. an admitted caller is named exactly as the certificate door ' +
          'named it on a handshake (' + pepName + '), with the SHA-256 of ' +
          'its stored certificate\'s DER, its scope and both endpoints',
          brief(listed));
  const otherDn = inRealm(function () {
    return ldap.locateEntry('azother').stored.dn;
  });
  t.check(!callerNamed(listed, otherDn) && listed.json.callers.length === 1,
          'P3. a person storing a certificate and outside the group is not ' +
          'listed', JSON.stringify(listed.json.callers));
  const callersToken = tokenOf(listed);
  t.check(!!callersToken &&
          listed.headers.etag === '"' + callersToken + '"' &&
          /no-store/.test(String(listed.headers['cache-control'])),
          'P4. with a sync token, in an ETag too, and Cache-Control: no-store',
          JSON.stringify(listed.headers));
  r = await request(port, 'GET', CALLERS + '?since=' +
                    encodeURIComponent(callersToken), pullCred);
  t.check(r.status === HttpStatus.NOT_MODIFIED && r.text === '',
          'P5. ?since=<token> of an unchanged list is 304', brief(r));
  const policiesToken = tokenOf(await request(port, 'GET',
    PREFIX + '/xacml/pep/policies', pullCred));
  const catalogueToken = tokenOf(await request(port, 'GET', CATALOGUE,
                                               pullCred));
  // A MEMBERSHIP.
  inRealm(function () {
    adminActions.groupsAction({ action: 'add-member', group: group,
                                member: 'azother' });
  });
  r = await request(port, 'GET', CALLERS + '?since=' +
                    encodeURIComponent(callersToken), pullCred);
  const afterMember = tokenOf(r);
  const otherEntry = callerNamed(r, otherDn) || {};
  t.check(r.status === HttpStatus.OK && afterMember &&
          afterMember !== callersToken &&
          ((otherEntry.certificates || [])[0] || {}).sha256 ===
            hex(otherCred) &&
          JSON.stringify(otherEntry.applications) === '[]',
          'P6. a member added to the group moves the token and is listed, ' +
          'scoped to nothing', brief(r));
  // A CERTIFICATE.
  inRealm(function () {
    ldap.changeStoredCertificate('person', 'azpep',
                                 { add: derOf(strayCred) });
  });
  r = await request(port, 'GET', CALLERS, pullCred);
  const afterCert = tokenOf(r);
  t.check(afterCert && afterCert !== afterMember &&
          ((callerNamed(r, pepName) || {}).certificates || []).length === 2,
          'P7. a certificate stored on a caller\'s entry moves the token, ' +
          'and both are listed', brief(r));
  // A SCOPE.
  inRealm(function () {
    ldap.locateEntry('azpep').stored.attributes.stsauthzenapplication =
      ['todo-app'];
  });
  r = await request(port, 'GET', CALLERS, pullCred);
  const afterScope = tokenOf(r);
  t.check(afterScope && afterScope !== afterCert &&
          JSON.stringify((callerNamed(r, pepName) || {}).applications) ===
            JSON.stringify(['todo-app']),
          'P8. a scope set on a caller moves the token', brief(r));
  // A CERTIFICATE THIS REALM ISSUED: listed, named as the door names it
  // on a real handshake, and gone when revoked.
  const tlsClient = require(ROOT + '/common/tls_client_certificates');
  inRealm(function () {
    ldap.createUser('azissued', { invent: false });
    ldap.locateEntry('azissued').stored.attributes.stsauthzenapplication =
      ['todo-app'];
    adminActions.groupsAction({ action: 'add-member', group: group,
                                member: 'azissued' });
  });
  const issued = await inRealm(function () {
    return tlsClient.issue(undefined, { username: 'azissued',
                                        label: 'edge', keyAlg: 'ec-p256' });
  });
  const issuedCred = issued && issued.ok ? {
    certPem: issued.issued.certificatePem + issued.issued.chainPem.join(''),
    keyPem: issued.issued.privateKeyPem } : null;
  r = await request(port, 'POST', URL, issuedCred, asked());
  const issuedAnswer = r;
  const issuedName = actorOf('azissued');
  r = await request(port, 'GET', CALLERS, pullCred);
  const afterIssue = tokenOf(r);
  const issuedEntry = callerNamed(r, issuedName) || {};
  const issuedDigest = issued && issued.ok
    ? nodeCrypto.createHash('sha256').update(
      new nodeCrypto.X509Certificate(issued.issued.certificatePem).raw)
      .digest('hex') : '';
  t.check(issuedAnswer.status === HttpStatus.OK && !!issuedName &&
          issuedEntry.name === issuedName && afterIssue !== afterScope &&
          ((issuedEntry.certificates || [])[0] || {}).sha256 ===
            issuedDigest &&
          issuedEntry.certificates[0].source === 'issued',
          'P9. a TLS client certificate this realm issued a member is ' +
          'listed, under the name the door gave it on a handshake (' +
          issuedName + ')', brief(issuedAnswer) + ' / ' + brief(r));
  const revoked = issued && issued.ok ? inRealm(function () {
    return tlsClient.revoke(undefined, 'azissued', issued.issued.serialHex,
                            'keyCompromise');
  }) : null;
  r = await request(port, 'GET', CALLERS, pullCred);
  t.check(revoked && revoked.ok && tokenOf(r) !== afterIssue &&
          !callerNamed(r, issuedName),
          'P10. revoked in the register, it leaves the list on the next ' +
          'pull', brief(r));
  const afterRevoke = tokenOf(r);
  // THE REALM'S DOOR.
  inRealm(function () {
    config.setOverride('authzen.callerAuthentication', 'bearer');
  });
  r = await request(port, 'GET', CALLERS, pullCred);
  inRealm(function () {
    config.setOverride('authzen.callerAuthentication', 'mtls');
  });
  t.check(r.status === HttpStatus.OK && r.json && r.json.door === 'bearer' &&
          r.json.callers.length === 0 && tokenOf(r) !== afterRevoke,
          'P11. a realm whose door is a token lists no caller: a ' +
          'certificate alone does not meet it', brief(r));
  t.check(tokenOf(await request(port, 'GET', PREFIX + '/xacml/pep/policies',
                                pullCred)) === policiesToken &&
          tokenOf(await request(port, 'GET', CATALOGUE, pullCred)) ===
            catalogueToken,
          'P12. the policies\' and the catalogue\'s tokens do not move with ' +
          'the callers: three pulls, three contracts', policiesToken + ' / ' +
          catalogueToken);

  // -------------------------------------------------------------------------
  // X. THE CONTROL PLANE IS THE MODEL'S (#1830)
  //
  // `models/pep/pep_control_plane.tsp` describes what this service answers a
  // remote PEP, and `sts-model-pep` is generated from it for the PEP to read
  // with. Each real answer below is held to the generated document, whose
  // objects are closed: a member written here and not modelled, or modelled
  // as required and not written, fails.
  // -------------------------------------------------------------------------
  const pepModel = require('./tools/pep_model');
  const heldToModel = function (label, operationId, answer) {
    log.debug("Entering heldToModel().");
    const wrong = answer.json === null ? ['not JSON: ' + brief(answer)] :
      pepModel.problems('pep-control-plane.json', operationId,
        answer.status, answer.json);
    t.check(wrong.length === 0, label + ': ' + operationId + ' ' +
            answer.status + ' is the model\'s answer', wrong.join('; '));
    log.debug("Leaving heldToModel().");
  };
  r = await request(port, 'POST', PREFIX + '/xacml/pep/register', pullCred,
    { name: 'azpull', notifyUrl: '', bias: 'deny-biased', resource: '',
      version: '0.0.0', description: '' });
  heldToModel('X1', 'postRegister', r);
  r = await request(port, 'POST', PREFIX + '/xacml/pep/heartbeat', pullCred,
    { name: 'azpull', syncToken: '', policyCount: 0, decisions: 0,
      allowed: 0, refused: 0, undischargeable: 0, bias: 'deny-biased',
      resource: '', version: '0.0.0', notifyUrl: '' });
  heldToModel('X2', 'postHeartbeat', r);
  for (const one of [['X3', 'getPolicies', '/xacml/pep/policies'],
    ['X4', 'getAuthzenCatalogue', '/xacml/pep/authzen-catalogue'],
    ['X5', 'getAuthzenCallers', '/xacml/pep/authzen-callers'],
    ['X6', 'getSettings', '/xacml/pep/settings'],
    ['X7', 'getProxy', '/xacml/pep/proxy']]) {
    r = await request(port, 'GET', PREFIX + one[2], pullCred);
    t.check(r.status === HttpStatus.OK, one[0] + '. ' + one[2] + ' answers 200',
            brief(r));
    heldToModel(one[0], one[1], r);
  }
  r = await request(port, 'GET', PREFIX + '/xacml/pep/policies', null);
  heldToModel('X8 (a refusal)', 'getPolicies', r);
  r = await request(port, 'POST', PREFIX + '/xacml/pep/session', pullCred,
    { sid: 'no-such-session' });
  heldToModel('X9', 'postSession', r);
  r = await request(port, 'POST', PREFIX + '/xacml/pep/introspect',
    pullCred, { token: 'not-a-token' });
  heldToModel('X10', 'postIntrospect', r);

  // X11. `?pep=` NAMES NOBODY WHEN A CERTIFICATE WAS PRESENTED (#1830): a
  // pull by `azpull` naming another PEP's row touches azpull's, never the
  // other one's.
  const pepRegistry = require(ROOT + '/xacml/xacml_pep_registry');
  const seenOf = function (name) {
    log.debug("Entering seenOf().");
    log.debug("Leaving seenOf().");
    return inRealm(function () {
      const row = pepRegistry.read(name);
      return row ? row.lastSeen : null;
    });
  };
  const foreign = inRealm(function () {
    return pepRegistry.register({ name: 'azforeign', authenticated: false });
  });
  t.check(foreign && foreign.ok, 'X11. setup: another PEP\'s row exists',
          JSON.stringify(foreign));
  const foreignSeen = seenOf('azforeign');
  const pullSeen = seenOf('azpull');
  await new Promise(function (ok) {
    setTimeout(ok, 5);
  });
  r = await request(port, 'GET',
                    PREFIX + '/xacml/pep/policies?pep=azforeign', pullCred);
  t.check(r.status === HttpStatus.OK && seenOf('azforeign') === foreignSeen &&
          seenOf('azpull') !== pullSeen,
          'X11. a pull naming another PEP with ?pep= touches the ' +
          'certificate\'s row (azpull) and leaves the named one alone',
          JSON.stringify({ status: r.status, foreign: [foreignSeen,
            seenOf('azforeign')], own: [pullSeen, seenOf('azpull')] }));
  inRealm(function () {
    pepRegistry.remove('azforeign');
  });

  // X12. IF-NONE-MATCH IS READ (#1830), on all five pulls, by RFC 9110's
  // rule: the ETag as sent, weak, in a list, and `*` answer 304; another
  // tag answers 200; `?since=` still answers 304 on its own.
  for (const one of [['getPolicies', '/xacml/pep/policies'],
    ['getAuthzenCatalogue', '/xacml/pep/authzen-catalogue'],
    ['getAuthzenCallers', '/xacml/pep/authzen-callers'],
    ['getSettings', '/xacml/pep/settings'],
    ['getProxy', '/xacml/pep/proxy']]) {
    const full = await request(port, 'GET', PREFIX + one[1], pullCred);
    const etag = String(full.headers.etag || '');
    const bare = etag.replace(/^"|"$/g, '');
    const asked = [etag, 'W/' + etag, '"other", ' + etag, '*'];
    const answers = [];
    for (const field of asked) {
      const got = await request(port, 'GET', PREFIX + one[1], pullCred,
                                undefined, { 'if-none-match': field });
      answers.push(got.status + (got.headers.etag === etag ? '' : '!etag'));
    }
    const other = await request(port, 'GET', PREFIX + one[1], pullCred,
                                undefined, { 'if-none-match': '"other"' });
    const since = await request(port, 'GET', PREFIX + one[1] + '?since=' +
                                encodeURIComponent(bare), pullCred);
    t.check(full.status === HttpStatus.OK && /^"[^"]+"$/.test(etag) &&
            answers.join() === '304,304,304,304' && other
              .status === HttpStatus.OK &&
            since.status === HttpStatus.NOT_MODIFIED,
            'X12. ' + one[1] + ' answers 304 to If-None-Match (as sent, ' +
            'weak, in a list, *), 200 to another tag, and 304 to ?since=',
            JSON.stringify({ etag: etag, answers: answers,
                             other: other.status, since: since.status }));
    heldToModel('X12', one[0], other);
  }

  // X13. THE HEARTBEAT AND THE REGISTRATION ANSWER THE REGISTRY'S STATUS
  // (#1830): 404 for a row that is gone, 503 with no directory — which
  // was 404 and 400 until then.
  const beat = { syncToken: '', policyCount: 0, decisions: 0, allowed: 0,
                 refused: 0, undischargeable: 0 };
  inRealm(function () {
    pepRegistry.remove('azpull');
  });
  since = marks.length;
  r = await request(port, 'POST', PREFIX + '/xacml/pep/heartbeat', pullCred,
                    beat);
  t.check(r.status === HttpStatus.NOT_FOUND && markedSince(since,
                                                           'STS-XACML-0021'),
          'X13. a heartbeat from a PEP that is not registered is 404 ' +
          '(STS-XACML-0021)', brief(r));
  heldToModel('X13', 'postHeartbeat', r);
  const directoryWas = pepRegistry.directoryInstalled();
  pepRegistry.setDirectory(null);
  since = marks.length;
  const noDirBeat = await request(port, 'POST',
    PREFIX + '/xacml/pep/heartbeat', pullCred, beat);
  const sinceRegister = marks.length;
  const noDirRegister = await request(port, 'POST',
    PREFIX + '/xacml/pep/register', pullCred, { name: 'azpull' });
  pepRegistry.setDirectory(directoryWas);
  t.check(noDirBeat.status === HttpStatus.SERVICE_UNAVAILABLE &&
          markedSince(since, 'STS-XACML-0026') &&
          noDirRegister.status === HttpStatus.SERVICE_UNAVAILABLE &&
          markedSince(sinceRegister, 'STS-XACML-0026'),
          'X13. with no directory the heartbeat and the registration are ' +
          '503 (STS-XACML-0026), not 404 and 400',
          brief(noDirBeat) + ' / ' + brief(noDirRegister));
  heldToModel('X13', 'postHeartbeat', noDirBeat);
  heldToModel('X13', 'postRegister', noDirRegister);
  r = await request(port, 'POST', PREFIX + '/xacml/pep/register', pullCred,
                    { name: 'azpull' });
  t.check(r.status === HttpStatus.CREATED, 'X13. and azpull registers again',
          brief(r));

  // X14. POST /xacml/pip ANSWERS THE GATE AND THE OFF SWITCH IN ITS OWN XML
  // (#1830), as it does its own refusals; the codes recorded are the same.
  const pipRefusal = function (answer, status, error) {
    log.debug("Entering pipRefusal().");
    log.debug("Leaving pipRefusal().");
    return answer.status === status && answer.json === null &&
      /^application\/xml/.test(String(answer.headers['content-type'])) &&
      new RegExp('<PIPError xmlns="urn:sts:xacml:pip:1\\.0" error="' +
                 error + '">').test(answer.text);
  };
  const pipAsked = '<PIPRequest xmlns="urn:sts:xacml:pip:1.0"/>';
  const xmlType = { 'content-type': 'application/xml' };
  since = marks.length;
  r = await request(port, 'POST', PREFIX + '/xacml/pip', null, pipAsked,
                    xmlType);
  t.check(pipRefusal(r, 403, 'access_denied') &&
          markedSince(since, 'STS-XACML-0007'),
          'X14. the gate\'s refusal at /xacml/pip is a 403 PIPError, ' +
          'access_denied (STS-XACML-0007)', brief(r));
  r = await request(port, 'GET', PREFIX + '/xacml/pep/policies', null);
  t.check(r.status === HttpStatus.FORBIDDEN && r.json && r.json
    .error === 'access_denied',
          'X14. and the same refusal on /xacml/pep/* stays JSON', brief(r));
  inRealm(function () {
    config.setOverride('xacml.remotePeps', false);
  });
  since = marks.length;
  r = await request(port, 'POST', PREFIX + '/xacml/pip', pullCred, pipAsked,
                    xmlType);
  const offPolicies = await request(port, 'GET',
    PREFIX + '/xacml/pep/policies', pullCred);
  inRealm(function () {
    config.setOverride('xacml.remotePeps', true);
  });
  t.check(pipRefusal(r, 501, 'not_implemented') &&
          markedSince(since, 'STS-XACML-0002') &&
          offPolicies.status === HttpStatus.NOT_IMPLEMENTED && offPolicies
            .json &&
          offPolicies.json.error === 'not_implemented',
          'X14. with remote PEPs off /xacml/pip is a 501 PIPError, ' +
          'not_implemented (STS-XACML-0002), and /xacml/pep/* a JSON 501',
          brief(r) + ' / ' + brief(offPolicies));

  // -------------------------------------------------------------------------
  // O. OFF
  // -------------------------------------------------------------------------
  inRealm(function () {
    config.setOverride('authzen.enabled', false);
  });
  since = marks.length;
  r = await request(port, 'POST', URL, pepCred, asked());
  inRealm(function () {
    config.setOverride('authzen.enabled', true);
  });
  t.check(r.status === HttpStatus.FORBIDDEN && markedSince(since,
                                                           'STS-AUTHZEN-0013') &&
          !/STS-/.test(String(r.text || '')),
          'O1. authzen.enabled off is 403 (STS-AUTHZEN-0013, never sent), ' +
          'the route ' +
          'still registered', brief(r));
  r = await request(port, 'POST', '/access/v1/evaluation', pepCred, asked());
  t.check(r.status === HttpStatus.UNAUTHORIZED || r
    .status === HttpStatus.FORBIDDEN,
          'O2. the default realm\'s door is another realm\'s: azpep is ' +
          'nobody there', brief(r));

  await new Promise(function (ok) {
    listener.close(ok);
  });
  log.debug("Leaving childBody().");
  return t.rows;
}

function spawnChild() {
  log.debug("Entering spawnChild().");
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(KRB5_|STS_|LDAP_|LDAPS_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  clean[CHILD_FLAG] = '1';
  clean.LOG_LEVEL = 'fatal';
  const result = childProcess.spawnSync(process.execPath, [__filename], {
    cwd: ROOT, env: clean, encoding: 'utf8', timeout: 300000,
    maxBuffer: 64 * 1024 * 1024
  });
  const line = String(result.stdout || '').split('\n').filter(function (one) {
    return one.indexOf(MARK) === 0;
  })[0];
  if (!line) {
    log.debug("Leaving spawnChild(). No result.");
    return { error: 'the child produced no result (exit ' + result.status +
                    '): ' + String(result.stderr || '').slice(-1500) };
  }
  log.debug("Leaving spawnChild().");
  return { rows: JSON.parse(line.slice(MARK.length)) };
}

function run(t) {
  log.debug("Entering run().");
  t.log.info('=== POST /access/v1/evaluation (#563, #1161) ===');
  const got = spawnChild();
  if (got.error) {
    t.bad('the child did not run', got.error);
    log.debug("Leaving run(). No child.");
    return;
  }
  got.rows.forEach(function (row) {
    t.check(row.ok, row.what, row.detail);
  });
  log.debug("Leaving run().");
}

if (require.main === module && process.env[CHILD_FLAG]) {
  childBody().then(function (rows) {
    process.stdout.write('\n' + MARK + JSON.stringify(rows) + '\n');
    process.exit(0);
  }, function (e) {
    process.stderr.write('child failed: ' + String((e && e.stack) || e) +
                         '\n');
    process.exit(1);
  });
}

module.exports = {
  name: 'authzen_evaluation',
  describe: 'POST /access/v1/evaluation (#563): the certificate door, the ' +
            'AUTHZEN_PEPS policy, the application scope, the result ' +
            'mapping through a realm\'s root policy, the token door and the ' +
            'off switch, over real handshakes',
  run: run
};
