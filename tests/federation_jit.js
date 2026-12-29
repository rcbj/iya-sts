// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: federation_jit.js
//
// ===========================================================================
// A CREATED FEDERATED ENTRY IS `<relationship>~<subject>` (#358), ON THE
// SIGN-IN PROTOCOLS THE OIDC JOBS DO NOT DRIVE.
//
// OpenID Connect's create and its refusal live in
// `tests/federation_provisioning.js` and `tests/federation_subject_policy.js`.
// This file posts a partner's assertion — or, for plain OAuth 2.0, follows
// the authorization-code redirect to a loopback token endpoint — and reads
// the directory:
//
//   * SAML 2.0, SAML 1.1 (unsolicited, which that protocol's create turns
//     on), WS-Federation and OAuth 2.0 each create one entry, and with
//     `fedAutocreateUsers` off refuse the next (`STS-FED-0090`, the page
//     says the person has not been provisioned);
//   * `alice@a.example` and `alice@b.example` become two entries, not one
//     `rel~alice`;
//   * `fedProvisionCap` refuses the next newcomer once the relationship is
//     already at the count, and the linked person still signs in;
//   * `federation.provision-idle` disables a person whose
//     `federationLastSeen` is old and whose only path is that relationship,
//     and leaves a password, a missing timestamp and a second link alone;
//   * a cap that is not a count is `STS-FED-0163`;
//   * a SAML 1.1 sign-in sends `shire` as the plain ACS URL and its flow
//     handle only on `TARGET`, and the ACS finds the flow from the posted
//     TARGET — and from no TARGET that is another resource (#2979);
//   * plain OAuth 2.0's JWT access token is held to RFC 9068 section 4
//     (#2980): a header typ other than at+jwt is `STS-FED-0272`, an aud
//     without the relationship's `fedAccessTokenAudience` is `STS-FED-0273`,
//     an absolute-URI audience is sent as RFC 8707's `resource` and a name
//     is not, and keys without an audience are not ready.
//
// A development child. Product stores `fedAutocreateUsers` FALSE; this
// file asserts the development default and then drives the switch itself.
// ===========================================================================

delete process.env.CONFIG_FILE;

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({
  name: 'federation_jit', level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

const ROOT = path.join(__dirname, '..');

function childMain() {
  /* eslint-disable no-console */
  const ROOT = process.env.JIT_ROOT;
  const OUT = process.env.JIT_OUT;
  const http = require('http');
  const nodeCrypto = require('crypto');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }

  (async function () {
    require(ROOT + '/common/protocol_stack');
    const app = require(ROOT + '/common/app');
    const config = require(ROOT + '/common/config');
    const ldap = require(ROOT + '/ldap/ldap_server');
    const federation = require(ROOT + '/federation/federation');
    const errorCodes = require(ROOT + '/common/error_codes');
    const credentials = require(ROOT + '/common/credentials');
    const scheduler = require(ROOT + '/cluster/scheduler');
    const provision = require(ROOT + '/federation/federation_provision');
    const xmldsig = require(ROOT + '/tests/protocol/saml_xmldsig');
    const forge = require('node-forge');

    const marks = [];
    const mark = errorCodes.mark;
    errorCodes.mark = function (res, code) {
      marks.push(code);
      return mark.apply(this, arguments);
    };
    function saw(from, code) {
      return marks.slice(from).indexOf(code) >= 0;
    }

    const server = http.createServer(app);
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const port = server.address().port;
    const base = 'http://127.0.0.1:' + port;

    const SAML2 = 'jit-saml2';
    const SAML11 = 'jit-saml11';
    const WSFED = 'jit-wsfed';
    const OAUTH = 'jit-oauth';
    const ENTITY = 'https://jit.example/sp';
    const ISS2 = 'https://partner.example/jit-saml2';
    const ISS11 = 'https://partner.example/jit-saml11';
    const ISSWS = 'https://partner.example/jit-wsfed';
    const ISSOA = 'https://partner.example/jit-oauth';
    const PERSISTENT = 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent';
    const OLD = '20200101000000Z';
    let oauthSubject = 'oauth-first';

    const job = scheduler.job('federation.provision-idle');
    note(!!job && job.kind === 'cluster' &&
         job.owner === 'federation/federation_provision.ts' &&
         job.everyMs() === 300000,
         '0. federation.provision-idle is a cluster job, every five minutes',
         job && (job.id + ' ' + job.kind + ' ' + job.owner));

    config.setOverride('federation.outboundAllowHttp', 'true');

    let jar = {};
    function cookieHeader() {
      return Object.keys(jar).map(function (k) {
        return k + '=' + jar[k];
      }).join('; ');
    }
    function request(method, target, opts) {
      const o = opts || {};
      const url = new URL(target, base);
      const sts = url.hostname === '127.0.0.1' &&
                  String(url.port) === String(port);
      return new Promise(function (resolve) {
        const body = o.form ? new URLSearchParams(o.form).toString() : '';
        const headers = Object.assign({}, o.headers || {});
        if (sts && cookieHeader()) headers.cookie = cookieHeader();
        if (method !== 'GET') {
          headers['content-type'] = 'application/x-www-form-urlencoded';
          headers['content-length'] = Buffer.byteLength(body);
        }
        const req = http.request({
          host: url.hostname, port: url.port, method: method,
          path: url.pathname + url.search, headers: headers
        }, function (res) {
          if (sts) {
            [].concat(res.headers['set-cookie'] || [])
              .forEach(function (line) {
                const pair = String(line).split(';')[0];
                const i = pair.indexOf('=');
                if (i > 0) {
                  const name = pair.slice(0, i).trim();
                  const value = pair.slice(i + 1).trim();
                  if (value) jar[name] = value;
                  else delete jar[name];
                }
              });
          }
          let text = '';
          res.on('data', function (c) { text += c; });
          res.on('end', function () {
            resolve({ status: res.statusCode, headers: res.headers,
                      text: text });
          });
        });
        req.on('error', function (e) {
          resolve({ status: 0, headers: {},
                    text: (e && e.message) || String(e) });
        });
        req.end(body);
      });
    }
    function snippet(r) {
      return r.status + ' ' + String(r.text || '').replace(/\s+/g, ' ')
        .slice(0, 280);
    }

    function person(name) {
      return ldap.existingUserEntry(name);
    }

    function locked(name) {
      const entry = person(name);
      return !!(entry && (entry.attributes.pwdaccountlockedtime || [])
        .length);
    }

    function linksOf(name) {
      const entry = person(name);
      return entry ? (entry.attributes.federationlink || []).slice() : [];
    }

    function uid(rel, subject) {
      return rel + '~' + subject;
    }

    function selfSigned(keys, cn) {
      const cert = forge.pki.createCertificate();
      cert.publicKey = keys.publicKey;
      cert.serialNumber = '01' + nodeCrypto.randomBytes(8).toString('hex');
      cert.validity.notBefore = new Date(Date.now() - 60000);
      cert.validity.notAfter = new Date(Date.now() + 3600 * 1000);
      cert.setSubject([{ name: 'commonName', value: cn }]);
      cert.setIssuer([{ name: 'commonName', value: cn }]);
      cert.sign(keys.privateKey, forge.md.sha256.create());
      const pem = forge.pki.certificateToPem(cert);
      return { der: pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, ''),
               privateKeyPem: forge.pki.privateKeyToPem(keys.privateKey) };
    }
    const partnerKey = selfSigned(
      forge.pki.rsa.generateKeyPair(2048), 'jit-partner');

    function makeRel(id, protocol, fields) {
      const made = federation.create({
        fedId: id, fedRole: 'service-provider', fedProtocol: protocol });
      const problems = [];
      function set(field, value) {
        const out = federation.update(id, { field: field, value: value });
        if (!out.ok) {
          problems.push(field + ' ' + (out.errors || []).join(' '));
        }
        return out;
      }
      Object.keys(fields).forEach(function (field) {
        set(field, fields[field]);
      });
      const enabled = set('fedEnabled', 'TRUE');
      return { made: made, enabled: enabled, problems: problems,
               record: federation.get(id) };
    }

    function xmlFields(issuer, opts) {
      const o = opts || {};
      const fields = {
        fedPeer: issuer,
        fedSsoUrl: issuer + '/sso',
        fedSigningCertificate: partnerKey.der,
        fedLocalEntityId: ENTITY
      };
      // SAML 1.1 has no encryption construct, so the field does not apply.
      if (o.unencrypted !== false) fields.fedAllowUnencrypted = 'TRUE';
      if (o.unsolicited) fields.fedAllowUnsolicited = 'TRUE';
      return fields;
    }

    function sign2(issuer, subject, at) {
      const built = xmldsig.buildAssertion({
        issuer: issuer, subject: subject, audience: ENTITY,
        recipient: base + '/federation/acs/' + at,
        nameIdFormat: PERSISTENT, authnStatement: true });
      return xmldsig.sign(built, partnerKey.privateKeyPem, '');
    }

    function saml2Document(signed) {
      const id = '_r' + nodeCrypto.randomBytes(4).toString('hex');
      return '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:' +
        'protocol" ID="' + id + '" Version="2.0" IssueInstant="' +
        new Date().toISOString() + '"><samlp:Status><samlp:StatusCode ' +
        'Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>' +
        '</samlp:Status>' + signed + '</samlp:Response>';
    }

    function postSaml(id, xml, extra) {
      return request('POST', '/federation/acs/' + id, { form: Object.assign({
        SAMLResponse: Buffer.from(xml).toString('base64') }, extra || {}) });
    }

    async function created(id, issuer, subject, version, extra) {
      const from = marks.length;
      const name = uid(id, subject);
      let xml;
      if (version === '1.1') {
        const built = xmldsig.buildAssertion11({
          issuer: issuer, subject: subject, audience: ENTITY });
        const signed = xmldsig.sign(built, partnerKey.privateKeyPem, '',
                                     { at: 'end' });
        const rid = '_r' + nodeCrypto.randomBytes(4).toString('hex');
        xml = '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:1.0:' +
          'protocol" ResponseID="' + rid + '" MajorVersion="1" ' +
          'MinorVersion="1" IssueInstant="' + new Date().toISOString() +
          '"><samlp:Status><samlp:StatusCode Value="samlp:Success"/>' +
          '</samlp:Status>' + signed + '</samlp:Response>';
      } else if (version === 'wsfed') {
        const signed = sign2(issuer, subject, id);
        xml = '<trust:RequestSecurityTokenResponse xmlns:trust=' +
          '"http://schemas.xmlsoap.org/ws/2005/02/trust">' +
          '<trust:RequestedSecurityToken>' + signed +
          '</trust:RequestedSecurityToken>' +
          '</trust:RequestSecurityTokenResponse>';
      } else {
        xml = saml2Document(sign2(issuer, subject, id));
      }
      const r = version === 'wsfed'
        ? await request('POST', '/federation/acs/' + id, { form: {
          wa: 'wsignin1.0', wresult: xml } })
        : await postSaml(id, xml, extra);
      return { r: r, name: name, entry: person(name),
               marked: saw(from, 'STS-FED-0090'), from: from };
    }

    const saml2 = makeRel(SAML2, 'saml2',
                          xmlFields(ISS2, { unsolicited: true }));
    note(saml2.made.ok && saml2.enabled.ok && saml2.record &&
         saml2.record.fedAutocreateUsers === 'TRUE',
         '0b. a new relationship stores fedAutocreateUsers on, in ' +
         'development',
         (saml2.record && saml2.record.fedAutocreateUsers) + ' ' +
         saml2.problems.join('; '));

    const first = await created(SAML2, ISS2, 'saml2-first', '2.0');
    const firstOld = person(SAML2 + '~saml2');
    note(first.r.status === HttpStatus.OK && first.entry && !firstOld &&
         linksOf(first.name).length === 1,
         '1a. SAML 2.0 creates ' + first.name,
         snippet(first.r) + ' links=' + linksOf(first.name).length);

    const off = federation.update(SAML2, {
      field: 'fedAutocreateUsers', value: 'FALSE' });
    const absent = await created(SAML2, ISS2, 'saml2-second', '2.0');
    note(off.ok && absent.r.status === HttpStatus.FORBIDDEN && absent.marked &&
         /not been provisioned/.test(absent.r.text) && !absent.entry,
         '1b. SAML 2.0 with fedAutocreateUsers off refuses STS-FED-0090 ' +
         'and creates nothing',
         snippet(absent.r) + ' marked=' + absent.marked);
    federation.update(SAML2, {
      field: 'fedAutocreateUsers', value: 'TRUE' });

    // Not `alice@`: the default realm already has alice, and link-at-first
    // confirms that mapped local-part instead of creating. `jit-ada@` maps
    // to nobody, so the two subjects are created whole.
    const aliceA = await created(SAML2, ISS2, 'jit-ada@a.example', '2.0');
    const aliceB = await created(SAML2, ISS2, 'jit-ada@b.example', '2.0');
    const collapsed = person(SAML2 + '~jit-ada');
    function storedUid(entry) {
      return entry ? String((entry.attributes.uid || [])[0] || '') : '';
    }
    note(aliceA.r.status === HttpStatus.OK && aliceB.r
      .status === HttpStatus.OK &&
         aliceA.entry && aliceB.entry && aliceA.name !== aliceB.name &&
         storedUid(aliceA.entry) === aliceA.name &&
         storedUid(aliceB.entry) === aliceB.name && !collapsed,
         '2. two email subjects that share a local-part are two entries',
         'uidA=' + storedUid(aliceA.entry) + ' uidB=' +
         storedUid(aliceB.entry) + ' collapsed=' +
         (collapsed ? storedUid(collapsed) : '') + ' ' +
         snippet(aliceA.r) + ' || ' + snippet(aliceB.r));

    const count = federation.provisionedCount(SAML2);
    const capSet = federation.update(SAML2, {
      field: 'fedProvisionCap', value: String(count) });
    const capped = await created(SAML2, ISS2, 'saml2-capped', '2.0');
    const again = await created(SAML2, ISS2, 'saml2-first', '2.0');
    note(capSet.ok && count > 0 && capped.r.status === HttpStatus.FORBIDDEN &&
         capped.marked && /not been provisioned/.test(capped.r.text) &&
         !capped.entry && again.r.status === HttpStatus.OK && again.entry,
         '3. fedProvisionCap refuses the next newcomer and the linked ' +
         'person still signs in',
         'count=' + count + ' ' + snippet(capped.r) + ' || ' +
         snippet(again.r));

    const aged = person(first.name);
    const agedAttrs = {};
    Object.keys(aged.attributes).forEach(function (key) {
      const value = aged.attributes[key];
      agedAttrs[key] = Array.isArray(value) ? value.slice() : [String(value)];
    });
    agedAttrs.federationlastseen = [OLD];
    const agedWrite = ldap.writePerson(aged.dn, agedAttrs);
    function plant(name, opts) {
      const made = ldap.createUser(name, { invent: false });
      let password = null;
      if (opts.password) {
        password = credentials.setPassword(name, opts.password);
      }
      const entry = ldap.existingUserEntry(name);
      const attrs = {};
      Object.keys(entry.attributes).forEach(function (key) {
        const value = entry.attributes[key];
        attrs[key] = Array.isArray(value) ? value.slice() : [String(value)];
      });
      attrs.federationlink = opts.links;
      if (opts.lastSeen) attrs.federationlastseen = [opts.lastSeen];
      else delete attrs.federationlastseen;
      const written = ldap.writePerson(entry.dn, attrs);
      return { made: made, password: password, written: written,
               entry: ldap.existingUserEntry(name) };
    }
    const pass = plant('jit-has-password', {
      password: 'Jit-Local-Passw0rd!',
      lastSeen: OLD,
      links: [SAML2 + ' ' + ISS2 + ' jit-has-password']
    });
    const unseen = plant('jit-no-seen', {
      links: [SAML2 + ' ' + ISS2 + ' jit-no-seen']
    });
    const other = plant('jit-two-links', {
      lastSeen: OLD,
      links: [SAML2 + ' ' + ISS2 + ' jit-two-links',
              'jit-other ' + ISS2 + ' jit-two-links']
    });
    const idleSet = federation.update(SAML2, {
      field: 'fedProvisionIdleMinutes', value: '30' });
    const swept = provision.sweepIdle(Date.now());
    const passHash = pass.entry &&
      (pass.entry.attributes.userpassword || []).length;
    note(agedWrite.ok && idleSet.ok && swept.disabled === 1 &&
         locked(first.name) && linksOf(first.name).length === 1 &&
         pass.written.ok && passHash && !locked('jit-has-password') &&
         unseen.written.ok && !locked('jit-no-seen') &&
         other.written.ok && !locked('jit-two-links') &&
         !locked(aliceA.name) && !locked(aliceB.name),
         '4. the idle sweep disables only the person whose last seen is ' +
         'old and whose only path is this relationship',
         'disabled=' + swept.disabled + ' aged=' + agedWrite.ok +
         ' pass=' + !!(pass.password && pass.password.ok) +
         ' hash=' + passHash + ' unseen=' + unseen.written.ok +
         ' other=' + other.written.ok);
    const againSweep = provision.sweepIdle(Date.now());
    note(againSweep.disabled === 0 && locked(first.name),
         '4b. a second sweep disables nobody already locked',
         'disabled=' + againSweep.disabled);

    const saml11 = makeRel(SAML11, 'saml11',
                           xmlFields(ISS11, { unencrypted: false }));
    note(saml11.made.ok && saml11.record &&
         saml11.record.fedAllowUnsolicited === 'TRUE' &&
         saml11.record.fedAutocreateUsers === 'TRUE',
         '5. SAML 1.1 create turns fedAllowUnsolicited on',
         (saml11.record && saml11.record.fedAllowUnsolicited) + ' ' +
         saml11.problems.join('; '));
    const unsolicited = await created(SAML11, ISS11, 'saml11-first', '1.1');
    note(unsolicited.r.status === HttpStatus.OK && unsolicited.entry,
         '5a. an unsolicited SAML 1.1 response creates ' + unsolicited.name,
         snippet(unsolicited.r));
    federation.update(SAML11, {
      field: 'fedAutocreateUsers', value: 'FALSE' });
    const unsolicitedOff = await created(SAML11, ISS11, 'saml11-second',
                                         '1.1');
    note(unsolicitedOff.r.status === HttpStatus.FORBIDDEN && unsolicitedOff
      .marked &&
         /not been provisioned/.test(unsolicitedOff.r.text) &&
         !unsolicitedOff.entry,
         '5b. SAML 1.1 with the switch off refuses STS-FED-0090',
         snippet(unsolicitedOff.r));

    // THE SHIRE IS THE PLAIN ACS URL, AND THE FLOW COMES BACK IN TARGET
    // (#2979). A product-mode identity provider compares the shire exactly
    // against the address it registered, so it may carry no per-flow handle;
    // the handle rides in TARGET, which the partner posts back unchanged.
    federation.update(SAML11, {
      field: 'fedAutocreateUsers', value: 'TRUE' });
    async function startSaml11(query) {
      const r = await request('GET', '/federation/login/' + SAML11 +
                              (query || ''));
      const location = String(r.headers.location || '');
      let sent = null;
      try {
        sent = new URL(location);
      } catch (e) {
        console.log('Caught in startSaml11(): ' + ((e && e.message) || e));
      }
      return { r: r, location: location,
               shire: sent ? sent.searchParams.get('shire') : null,
               target: sent ? sent.searchParams.get('TARGET') : null,
               providerId: sent ? sent.searchParams.get('providerId') : null };
    }
    const acs = base + '/federation/acs/' + SAML11;
    const started = await startSaml11();
    const targetUrl = started.target ? new URL(started.target) : null;
    const handle = targetUrl ? targetUrl.searchParams.get('fedctx') : '';
    note(started.r.status === HttpStatus.FOUND &&
         started.location.indexOf(ISS11 + '/sso?') === 0 &&
         started.shire === acs && targetUrl &&
         targetUrl.origin + targetUrl.pathname === acs &&
         /^fed-[A-Za-z0-9_-]{1,64}$/.test(String(handle)) &&
         started.providerId === ENTITY,
         '5c. a SAML 1.1 sign-in sends shire as the plain ACS URL and the ' +
         'flow handle only on TARGET',
         started.r.status + ' ' + started.location);

    // The flow is FOUND from TARGET: a sign-in started with a returnTo ends
    // there (303), which only the context the handle names can say. In
    // development no flow cookie binds it, so the browser is not checked.
    const RETURN = '/home/jit-2979';
    function returnedTo(r) {
      return r.status === HttpStatus.SEE_OTHER &&
        String(r.headers.location || '').indexOf(RETURN) >= 0;
    }
    const withReturn = await startSaml11('?returnTo=' +
                                         encodeURIComponent(RETURN));
    const fromTarget = await created(SAML11, ISS11, 'saml11-target', '1.1',
                                     { TARGET: withReturn.target });
    note(withReturn.shire === acs && returnedTo(fromTarget.r) &&
         fromTarget.entry,
         '5d. the ACS reads the flow handle from the posted TARGET and the ' +
         'sign-in ends at its returnTo',
         snippet(fromTarget.r) + ' location=' +
         String(fromTarget.r.headers.location || ''));

    // A TARGET that is not this relationship's ACS address — a partner-
    // initiated sign-in's resource — names no flow, even with a handle on
    // it: the response is served unsolicited, and nothing is spent, so the
    // same handle on the ACS address still finds its flow afterwards.
    const third = await startSaml11('?returnTo=' + encodeURIComponent(RETURN));
    const thirdHandle = new URL(third.target).searchParams.get('fedctx');
    const elsewhere = await created(SAML11, ISS11, 'saml11-elsewhere', '1.1',
      { TARGET: 'https://app.example/landing?fedctx=' +
        encodeURIComponent(thirdHandle) });
    const after = await created(SAML11, ISS11, 'saml11-after', '1.1',
                                { TARGET: third.target });
    note(elsewhere.r.status === HttpStatus.OK && elsewhere.entry &&
         returnedTo(after.r),
         '5e. a TARGET that is another resource is an unsolicited response ' +
         'and spends no flow',
         snippet(elsewhere.r) + ' || ' + snippet(after.r));

    const wsfed = makeRel(WSFED, 'wsfed',
                          xmlFields(ISSWS, { unsolicited: true }));
    const ws = await created(WSFED, ISSWS, 'wsfed-first', 'wsfed');
    note(wsfed.made.ok && ws.r.status === HttpStatus.OK && ws.entry,
         '6a. WS-Federation creates ' + ws.name,
         snippet(ws.r) + ' ' + wsfed.problems.join('; '));
    federation.update(WSFED, {
      field: 'fedAutocreateUsers', value: 'FALSE' });
    const wsOff = await created(WSFED, ISSWS, 'wsfed-second', 'wsfed');
    note(wsOff.r.status === HttpStatus.FORBIDDEN && wsOff.marked &&
         /not been provisioned/.test(wsOff.r.text) && !wsOff.entry,
         '6b. WS-Federation with the switch off refuses STS-FED-0090',
         snippet(wsOff.r));

    const keys = nodeCrypto.generateKeyPairSync('rsa', {
      modulusLength: 2048 });
    const jwk = keys.publicKey.export({ format: 'jwk' });
    jwk.kid = 'jit-oauth';
    jwk.alg = 'RS256';
    jwk.use = 'sig';
    // THE TOKEN'S SHAPE (#2980): RFC 9068's header type and an audience
    // naming the relationship by default; 7c-7f change one at a time.
    const AUDIENCE = 'https://jit.example/api';
    let tokenShape = { typ: 'at+jwt', aud: AUDIENCE };
    let authorizeResource = null;
    let tokenResource = null;
    function accessToken(sub) {
      const head = { alg: 'RS256', kid: 'jit-oauth' };
      if (tokenShape.typ !== undefined) {
        head.typ = tokenShape.typ;
      }
      const header = Buffer.from(JSON.stringify(head)).toString('base64url');
      const now = Math.floor(Date.now() / 1000);
      const claims = { iss: ISSOA, sub: sub, iat: now, exp: now + 300 };
      if (tokenShape.aud !== undefined) {
        claims.aud = tokenShape.aud;
      }
      const body = Buffer.from(JSON.stringify(claims)).toString('base64url');
      const data = header + '.' + body;
      const sig = nodeCrypto.sign('sha256', Buffer.from(data),
                                   keys.privateKey).toString('base64url');
      return data + '.' + sig;
    }
    const mock = http.createServer(function (req, res) {
      const url = new URL(req.url, 'http://127.0.0.1');
      if (url.pathname === '/authorize') {
        authorizeResource = url.searchParams.get('resource');
        const back = url.searchParams.get('redirect_uri') + '?code=jit-code' +
          '&state=' + encodeURIComponent(url.searchParams.get('state') || '');
        res.writeHead(HttpStatus.FOUND, { Location: back });
        res.end();
        return;
      }
      if (url.pathname === '/token') {
        let dumped = '';
        req.on('data', function (c) { dumped += c; });
        req.on('end', function () {
          tokenResource = new URLSearchParams(dumped).get('resource');
          res.writeHead(HttpStatus.OK, { 'content-type': 'application/json' });
          res.end(JSON.stringify({
            access_token: accessToken(oauthSubject), token_type: 'Bearer',
            dumped: dumped.length }));
        });
        return;
      }
      res.writeHead(HttpStatus.NOT_FOUND);
      res.end();
    });
    await new Promise(function (r) { mock.listen(0, '127.0.0.1', r); });
    const mockPort = mock.address().port;
    const oauth = makeRel(OAUTH, 'oauth2', {
      fedPeer: ISSOA,
      fedSsoUrl: 'http://127.0.0.1:' + mockPort + '/authorize',
      fedTokenUrl: 'http://127.0.0.1:' + mockPort + '/token',
      fedClientId: 'jit-oauth-client',
      fedJwks: JSON.stringify({ keys: [jwk] }),
      fedAccessTokenAudience: AUDIENCE,
      fedLocalEntityId: ENTITY
    });
    async function oauthSignIn(subject) {
      oauthSubject = subject;
      jar = {};
      const from = marks.length;
      let r = await request('GET', '/federation/login/' + OAUTH);
      for (let hop = 0; hop < 8; hop += 1) {
        const at = r.headers && r.headers.location;
        if (r.status >= HttpStatus.MULTIPLE_CHOICES && r
          .status < HttpStatus.BAD_REQUEST && at) {
          r = await request('GET', at);
          continue;
        }
        break;
      }
      const name = uid(OAUTH, subject);
      return { r: r, name: name, entry: person(name),
               marked: saw(from, 'STS-FED-0090'),
               codes: marks.slice(from) };
    }
    const oauthIn = await oauthSignIn('oauth-first');
    note(oauth.made.ok && oauth.enabled.ok && oauthIn.r
      .status === HttpStatus.OK &&
         oauthIn.entry,
         '7a. plain OAuth 2.0 creates ' + oauthIn.name,
         snippet(oauthIn.r) + ' ' + oauth.problems.join('; '));
    federation.update(OAUTH, {
      field: 'fedAutocreateUsers', value: 'FALSE' });
    const oauthOff = await oauthSignIn('oauth-second');
    note(oauthOff.r.status === HttpStatus.FORBIDDEN && oauthOff.marked &&
         /not been provisioned/.test(oauthOff.r.text) && !oauthOff.entry,
         '7b. OAuth 2.0 with the switch off refuses STS-FED-0090',
         snippet(oauthOff.r));

    // RFC 9068 SECTION 4 (#2980). 'oauth-first' is linked by 7a, so a sign-in
    // as that person succeeds unless the token itself is refused.
    note(oauthIn.r.status === HttpStatus.OK && authorizeResource === AUDIENCE &&
         tokenResource === AUDIENCE,
         '7c. an absolute-URI fedAccessTokenAudience is sent as RFC 8707 ' +
         'resource in the authorization and the token request',
         authorizeResource + ' ' + tokenResource);
    const typCases = [
      { typ: 'JWT', what: 'typ JWT' },
      { typ: undefined, what: 'no typ' },
      { typ: 'application/at+jwt+x', what: 'typ application/at+jwt+x' }
    ];
    for (let i = 0; i < typCases.length; i += 1) {
      tokenShape = { typ: typCases[i].typ, aud: AUDIENCE };
      const wrong = await oauthSignIn('oauth-first');
      note(wrong.r.status === HttpStatus.UNAUTHORIZED &&
           wrong.codes.indexOf('STS-FED-0272') >= 0,
           '7d. a JWT access token with ' + typCases[i].what + ' is ' +
           'refused (STS-FED-0272, RFC 9068 section 4 step 1)',
           snippet(wrong.r) + ' ' + wrong.codes.join(','));
    }
    tokenShape = { typ: 'Application/AT+JWT', aud: AUDIENCE };
    const mediaType = await oauthSignIn('oauth-first');
    note(mediaType.r.status === HttpStatus.OK,
         '7e. typ application/at+jwt, in any case, is accepted (RFC 7515 ' +
         'section 4.1.9)', snippet(mediaType.r));
    const audCases = [
      { aud: 'https://partner.example/another-api', what: 'another API' },
      { aud: undefined, what: 'no aud' },
      { aud: [AUDIENCE + '/', 'https://partner.example/another-api'],
        what: 'a near miss and another API' }
    ];
    for (let i = 0; i < audCases.length; i += 1) {
      tokenShape = { typ: 'at+jwt', aud: audCases[i].aud };
      const wrong = await oauthSignIn('oauth-first');
      note(wrong.r.status === HttpStatus.UNAUTHORIZED &&
           wrong.codes.indexOf('STS-FED-0273') >= 0,
           '7f. a JWT access token for ' + audCases[i].what + ' is refused ' +
           '(STS-FED-0273, RFC 9068 section 4 step 4)',
           snippet(wrong.r) + ' ' + wrong.codes.join(','));
    }
    tokenShape = { typ: 'at+jwt',
                   aud: ['https://partner.example/another-api', AUDIENCE] };
    const among = await oauthSignIn('oauth-first');
    note(among.r.status === HttpStatus.OK,
         '7g. an aud array containing the audience is accepted',
         snippet(among.r));
    // A NAME RATHER THAN A URI: checked, and not sent, since RFC 8707 takes
    // only an absolute URI.
    federation.update(OAUTH, { field: 'fedAccessTokenAudience',
                               value: 'jit-api' });
    tokenShape = { typ: 'at+jwt', aud: 'jit-api' };
    authorizeResource = 'unset';
    tokenResource = 'unset';
    const named = await oauthSignIn('oauth-first');
    note(named.r.status === HttpStatus.OK && authorizeResource === null &&
         tokenResource === null,
         '7h. an audience that is not an absolute URI is held to and not ' +
         'sent as resource', snippet(named.r) + ' ' + authorizeResource +
         ' ' + tokenResource);
    // KEYS WITHOUT AN AUDIENCE ARE NOT READY: the token would be read as a
    // JWT with nothing to hold its aud to.
    federation.update(OAUTH, { field: 'fedAccessTokenAudience', value: '' });
    const readiness = federation.readinessOf(federation.get(OAUTH));
    note(!readiness.ready && readiness.missing.some(function (one) {
      return /^fedAccessTokenAudience/.test(one);
    }), '7i. fedJwks without fedAccessTokenAudience is not ready',
    JSON.stringify(readiness.missing));
    authorizeResource = 'unset';
    const unready = await oauthSignIn('oauth-first');
    note(unready.r.status !== HttpStatus.OK && authorizeResource === 'unset',
         '7j. and its sign-in does not start', snippet(unready.r));

    const junk = federation.update(SAML2, {
      field: 'fedProvisionCap', value: 'nope' });
    note(!junk.ok && /number of people/.test((junk.errors || []).join(' ')),
         '8. a cap that is not a count is refused (STS-FED-0163)',
         (junk.errors || []).join(' '));

    mock.close();
    server.close();
    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    findings.push({ ok: false, what: 'the child ran to the end',
                    detail: e && e.stack });
    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

function run(t) {
  log.debug("Entering run().");
  const out = path.join(os.tmpdir(), 'federation-jit-' + process.pid +
                        '-' + require('crypto').randomBytes(8).toString('hex') +
                        '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  if (process.env.NODE_V8_COVERAGE) {
    clean.STS_FEDERATION_OUTBOUND_TIMEOUT_MS = '60000';
  }
  const result = childProcess.spawnSync(process.execPath,
    ['-e', 'const HttpStatus = require(' +
      JSON.stringify(require('path').join(__dirname, '..',
        'common', 'http_status')) +
      ');\n(' + childMain.toString() + ')()'], {
      env: Object.assign(clean,
                         { LOG_LEVEL: 'fatal', JIT_ROOT: ROOT, JIT_OUT: out }),
      encoding: 'utf8', timeout: 300000, cwd: ROOT
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    findings = null;
  }
  try {
    fs.unlinkSync(out);
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
  }
  if (t.check(Array.isArray(findings), 'the child process reported',
              'exit ' + result.status + ' ' +
              String(result.stderr || '').slice(-1200))) {
    findings.forEach(function (one) {
      t.check(one.ok, one.what, one.detail);
    });
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'federation_jit',
  describe: 'SAML 2.0, SAML 1.1, WS-Federation and OAuth 2.0 each create a ' +
            'federated entry named <relationship>~<subject>, refuse the ' +
            'next when fedAutocreateUsers is off, keep two email subjects ' +
            'apart, honour fedProvisionCap, and disable an idle federated ' +
            'person whose only path is that relationship',
  run: run
};
