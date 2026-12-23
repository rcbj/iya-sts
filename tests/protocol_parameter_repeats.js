// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: protocol_parameter_repeats.js
//
// ===========================================================================
// A PROTOCOL PARAMETER GIVEN MORE THAN ONCE (#3041, ASVS 5.0.0 15.3.7).
//
// SAML 2.0, SAML 1.1, WS-Federation and the federation service provider's
// and sign-out doors read one value of each parameter. In product a
// parameter repeated in the query, repeated in the body, or present in both
// is refused, 400, STS-CORE-0173, in the shape each door answers a malformed
// request; in development the merge stands. This file is the contract, over
// HTTP, against the whole stack, once per mode:
//
//   A. SAML 2.0, /saml2/sso: SAMLRequest twice in the query; RelayState
//      twice in a form body; RelayState in both. The error page (HTML).
//   B. SAML 1.1, /saml11/sso: TARGET twice in the query.
//   C. WS-Federation, /wsfed: wa twice in the query; wctx twice in a body.
//   D. Federation, a WS-Federation relationship's /federation/acs/{id} with
//      wctx in both, and /federation/slo/{id} with wa twice; an OpenID
//      Connect relationship's /federation/backchannel-logout/{id} with
//      logout_token twice, answered as JSON invalid_request.
//   E. Each door given every parameter once is not refused for a repeat.
//   F. Every other path under /saml2, /saml11 and /wsfed (#3077): the
//      metadata documents, a script, the artifact resolution SOAP
//      endpoint and the attribute authority, with a repeat in the query
//      or a form body, refused as plain text in product and answered in
//      development; a SOAP envelope whose XML would read as a repeat if it
//      were a form is not refused; a path in capitals is still checked.
//      Every refusal of A to F is marked exactly once, so a door and the
//      prefix-wide check never both answer.
//
// The code is read off a wrapper around `errorCodes.mark()`: it is recorded
// and never sent, so a client could not read it.
//
// WHY A CHILD PROCESS: it serves the whole protocol stack on a loopback port
// and changes settings the rest of the in-process suite must not see.
// ===========================================================================

delete process.env.CONFIG_FILE;

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({
  name: 'protocol_parameter_repeats',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

function childMain() {
  /* eslint-disable no-console */
  const ROOT = process.env.PPR_ROOT;
  const OUT = process.env.PPR_OUT;
  const MODE = process.env.PPR_MODE;
  const http = require('http');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: '[' + MODE + '] ' + what,
                    detail: detail === undefined ? '' : String(detail) });
  }

  (async function () {
    require(ROOT + '/common/protocol_stack');
    const app = require(ROOT + '/common/app');
    const config = require(ROOT + '/common/config');
    const errorCodes = require(ROOT + '/common/error_codes');
    const mode = require(ROOT + '/common/mode');
    const federation = require(ROOT + '/federation/federation');
    const repeats = require(ROOT + '/common/protocol_repeats');
    const HttpStatus = require(ROOT + '/common/http_status');

    const marks = [];
    const mark = errorCodes.mark;
    errorCodes.mark = function (res, code) {
      marks.push(code);
      return mark.apply(this, arguments);
    };

    const server = http.createServer(app);
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const base = 'http://127.0.0.1:' + server.address().port;

    function request(method, target, body, type) {
      const url = new URL(target, base);
      const since = marks.length;
      return new Promise(function (resolve) {
        const headers = {};
        if (body !== undefined) {
          headers['content-type'] = type ||
            'application/x-www-form-urlencoded';
          headers['content-length'] = Buffer.byteLength(body);
        }
        const req = http.request({ method: method, hostname: url.hostname,
          port: url.port, path: url.pathname + url.search,
          headers: headers }, function (res) {
          let text = '';
          res.setEncoding('utf8');
          res.on('data', function (chunk) { text += chunk; });
          res.on('end', function () {
            resolve({ status: res.statusCode, text: text,
                      type: String(res.headers['content-type'] || ''),
                      codes: marks.slice(since) });
          });
        });
        req.on('error', function (e) {
          resolve({ status: 0, text: String(e && e.message), type: '',
                    codes: marks.slice(since) });
        });
        if (body !== undefined) {
          req.write(body);
        }
        req.end();
      });
    }

    const product = MODE === 'product';
    if (product) {
      config.setOverride('global.mode', 'product');
    }
    config.setOverride('federation.enabled', true);
    try {
      note(mode.refusesRepeatedProtocolParameters() === product,
           '0. refusesRepeatedProtocolParameters() is ' + product);
      note(repeats.repeatedOf({ method: 'POST', originalUrl: '/x?a=1',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: 'b=1&b=2' }) === 'b' &&
           repeats.repeatedOf({ method: 'POST', originalUrl: '/x?a=1',
             headers: {}, body: 'a=2' }) === 'a' &&
           repeats.repeatedOf({ method: 'GET', originalUrl: '/x?a=1&a=2',
             headers: {} }) === 'a' &&
           repeats.repeatedOf({ method: 'POST', originalUrl: '/x?a=1',
             headers: {}, body: 'b=1' }) === '',
           '0b. a repeat is found in the body, across both, and in the ' +
           'query, and a request without one finds none');

      // A relationship of each kind the federation doors need, usable.
      // A partner's signing certificate as federation_signout.js makes one:
      // self-signed, no extensions, which product accepts on a relationship.
      const forge = require('node-forge');
      const pair = forge.pki.rsa.generateKeyPair(3072);
      const cert = forge.pki.createCertificate();
      cert.publicKey = pair.publicKey;
      cert.serialNumber = '01' + require('crypto').randomBytes(8)
        .toString('hex');
      cert.validity.notBefore = new Date(Date.now() - 60000);
      cert.validity.notAfter = new Date(Date.now() + 3600 * 1000);
      cert.setSubject([{ name: 'commonName', value: 'ppr partner ' + MODE }]);
      cert.setIssuer([{ name: 'commonName', value: 'ppr partner ' + MODE }]);
      cert.sign(pair.privateKey, forge.md.sha256.create());
      const der = forge.pki.certificateToPem(cert)
        .replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
      const WSFED = 'ppr-wsfed-' + MODE;
      const OIDC = 'ppr-oidc-' + MODE;
      const set = function (id, pairs) {
        return pairs.map(function (one) {
          const at = one.indexOf(':');
          return federation.update(id, { field: one.slice(0, at),
                                         value: one.slice(at + 1) });
        });
      };
      const madeWs = federation.create({ fedId: WSFED,
        fedRole: 'service-provider', fedProtocol: 'wsfed' });
      const wsSet = set(WSFED, ['fedPeer:urn:test:ppr-wsfed:' + MODE,
                                'fedSsoUrl:https://wsfed-partner.invalid/sts',
                                'fedSigningCertificate:' + der,
                                'fedAllowUnencrypted:TRUE',
                                'fedEnabled:TRUE']);
      const madeOidc = federation.create({ fedId: OIDC,
        fedRole: 'service-provider', fedProtocol: 'oidc' });
      const oidcSet = set(OIDC, [
        'fedPeer:https://oidc-partner.invalid',
        'fedSsoUrl:https://oidc-partner.invalid/authorize',
        'fedTokenUrl:https://oidc-partner.invalid/token',
        'fedClientId:ppr-client', 'fedEnabled:TRUE']);
      note(madeWs.ok && madeOidc.ok &&
           federation.isUsable(federation.get(WSFED)) &&
           federation.isUsable(federation.get(OIDC)),
           '0c. the two relationships are usable',
           JSON.stringify([federation.readinessOf(federation.get(WSFED)),
                           federation.readinessOf(federation.get(OIDC)),
                           wsSet.concat(oidcSet).filter(function (one) {
                             return one && one.ok === false;
                           })]));

      const refused = function (r) {
        return r.status === HttpStatus.BAD_REQUEST &&
               r.codes.indexOf('STS-CORE-0173') >= 0;
      };
      const notForRepeat = function (r) {
        return r.status !== 0 && r.codes.indexOf('STS-CORE-0173') < 0;
      };
      const expect = function (r, label, html) {
        if (product) {
          note(refused(r) && (!html || /text\/html/.test(r.type)) &&
               r.codes.filter(function (code) {
                 return code === 'STS-CORE-0173';
               }).length === 1,
               label + ': refused, 400, STS-CORE-0173 marked once' +
               (html ? ', on the HTML error page' : ''),
               r.status + ' ' + r.type + ' ' + r.codes.join(',') + ' ' +
               r.text.slice(0, 200));
        } else {
          note(notForRepeat(r), label + ': merged, not refused for a repeat',
               r.status + ' ' + r.codes.join(','));
        }
      };
      const once = function (r, label) {
        note(notForRepeat(r), label + ': given once, not refused for a ' +
             'repeat', r.status + ' ' + r.codes.join(','));
      };

      // A. SAML 2.0.
      expect(await request('GET', '/saml2/sso?SAMLRequest=abc&SAMLRequest=' +
                           'def'), 'A1. SAMLRequest twice in the query', true);
      expect(await request('POST', '/saml2/sso',
                           'SAMLRequest=abc&RelayState=r1&RelayState=r2'),
             'A2. RelayState twice in the body', true);
      expect(await request('POST', '/saml2/sso?RelayState=r1',
                           'SAMLRequest=abc&RelayState=r2'),
             'A3. RelayState in the query and the body', true);
      once(await request('POST', '/saml2/sso', 'SAMLRequest=abc&' +
                         'RelayState=r1'), 'E1. SAML 2.0');

      // B. SAML 1.1.
      expect(await request('GET', '/saml11/sso?TARGET=https%3A%2F%2Fa.' +
                           'invalid%2F&TARGET=https%3A%2F%2Fb.invalid%2F'),
             'B1. TARGET twice in the query', true);
      once(await request('GET', '/saml11/sso?TARGET=https%3A%2F%2Fa.invalid' +
                         '%2F'), 'E2. SAML 1.1');

      // C. WS-Federation.
      expect(await request('GET', '/wsfed?wa=wsignin1.0&wa=wsignin1.0&' +
                           'wtrealm=urn%3Appr'),
             'C1. wa twice in the query', true);
      expect(await request('POST', '/wsfed', 'wa=wsignin1.0&wtrealm=urn%3A' +
                           'ppr&wctx=a&wctx=b'),
             'C2. wctx twice in the body', true);
      once(await request('POST', '/wsfed', 'wa=wsignin1.0&wtrealm=urn%3Appr&' +
                         'wctx=a'), 'E3. WS-Federation');

      // D. Federation.
      expect(await request('POST', '/federation/acs/' + WSFED + '?wctx=a',
                           'wa=wsignin1.0&wresult=x&wctx=b'),
             'D1. the ACS, wctx in the query and the body', true);
      once(await request('POST', '/federation/acs/' + WSFED,
                         'wa=wsignin1.0&wresult=x&wctx=b'), 'E4. the ACS');
      expect(await request('GET', '/federation/slo/' + WSFED +
                           '?wa=wsignoutcleanup1.0&wa=wsignoutcleanup1.0'),
             'D2. single logout, wa twice in the query', true);
      once(await request('GET', '/federation/slo/' + WSFED +
                         '?wa=wsignoutcleanup1.0'), 'E5. single logout');
      const bc = await request('POST', '/federation/backchannel-logout/' +
                               OIDC, 'logout_token=a.b.c&logout_token=d.e.f');
      expect(bc, 'D3. back-channel logout, logout_token twice', false);
      if (product) {
        let answer = null;
        try {
          answer = JSON.parse(bc.text);
        } catch (e) {
          answer = { parse: String(e && e.message) };
        }
        note(/json/.test(bc.type) && answer &&
             answer.error === 'invalid_request',
             'D3b. answered as Back-Channel Logout answers a malformed ' +
             'request: JSON invalid_request', bc.type + ' ' + bc.text);
      }
      once(await request('POST', '/federation/backchannel-logout/' + OIDC,
                         'logout_token=a.b.c'), 'E6. back-channel logout');

      // F. Every other path under the three prefixes (#3077): refused by the
      // one prefix-wide check, as plain text, where no door judges.
      const plain = function (r, label) {
        expect(r, label, false);
        if (product) {
          note(/text\/plain/.test(r.type),
               label + ': as plain text, no door\'s page', r.type);
        }
      };
      const answered = function (r, label) {
        note(r.status === HttpStatus.OK && notForRepeat(r),
             label + ': answered 200', r.status + ' ' + r.codes.join(','));
      };
      for (const at of ['/saml2/metadata', '/saml11/metadata',
                        '/wsfed/autopost.js']) {
        const r = await request('GET', at + '?x=1&x=2');
        plain(r, 'F1. ' + at + ', a parameter twice in the query');
        if (!product) {
          answered(r, 'F1b. ' + at + ' in development');
        }
        answered(await request('GET', at + '?x=1'),
                 'F1c. ' + at + ', each parameter once');
      }
      plain(await request('GET', '/wsfed/metadata/ppr-nobody?x=1&x=2'),
            'F1d. a relying party\'s WS-Federation metadata, a parameter ' +
            'twice in the query');
      const ENVELOPE = '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.' +
        'org/soap/envelope/"><soap:Body><samlp:ArtifactResolve xmlns:samlp=' +
        '"urn:oasis:names:tc:SAML:2.0:protocol" ID="_ppr" Version="2.0" ' +
        'IssueInstant="2026-12-19T00:00:00Z"><samlp:Artifact>AAQAA' +
        '</samlp:Artifact></samlp:ArtifactResolve></soap:Body>' +
        '</soap:Envelope>';
      plain(await request('POST', '/saml2/ars?x=1&x=2', ENVELOPE,
                          'text/xml; charset=utf-8'),
            'F2. the artifact resolution service, a parameter twice in ' +
            'the query');
      plain(await request('POST', '/saml2/aa', 'a=1&a=2'),
            'F3. the attribute authority, a field twice in a form body');
      plain(await request('GET', '/SAML2/METADATA?x=1&x=2'),
            'F4. a path in capitals, which express routes the same');
      once(await request('POST', '/saml2/ars', ENVELOPE.replace('_ppr',
             '_p&amp;y=1&amp;y=2'), 'text/xml; charset=utf-8'),
           'F5. a SOAP envelope is no form: XML that would read as a ' +
           'repeat');
      federation.remove(WSFED);
      federation.remove(OIDC);
    } finally {
      config.clearOverride('federation.enabled');
      config.clearOverride('global.mode');
    }
    server.close();
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    findings.push({ ok: false, what: '[' + MODE + '] the child ran to the end',
                    detail: e && e.stack });
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

function runMode(t, which) {
  log.debug("Entering runMode(). " + which);
  const out = path.join(os.tmpdir(), 'ppr-' + process.pid + '-' + which + '-' +
                        require('crypto').randomBytes(8).toString('hex') +
                        '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|SAML|CONFIG_FILE$)/
        .test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', '(' + childMain.toString() + ')()'], {
      env: Object.assign(clean, { LOG_LEVEL: 'fatal', PPR_ROOT: ROOT,
                                  PPR_OUT: out, PPR_MODE: which }),
      encoding: 'utf8', timeout: 180000, cwd: ROOT
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in runMode(): " + ((e && e.message) || e));
    // No report: the child died before writing one, which the check below
    // reports with its exit status and stderr.
    findings = null;
  }
  try {
    fs.unlinkSync(out);
  } catch (e) {
    // Never written, which the read above has already reported.
    log.debug("Caught in runMode(): " + ((e && e.message) || e));
  }
  if (t.check(Array.isArray(findings),
              '[' + which + '] the child process reported',
              'exit ' + result.status + ' ' +
              String(result.stderr || '').slice(-800))) {
    findings.forEach(function (one) {
      t.check(one.ok, one.what, one.detail);
    });
  }
  log.debug("Leaving runMode().");
}

function run(t) {
  log.debug("Entering run().");
  runMode(t, 'development');
  runMode(t, 'product');
  log.debug("Leaving run().");
}

module.exports = {
  name: 'protocol_parameter_repeats',
  describe: 'a SAML, WS-Federation or federation parameter given more than ' +
            'once — in the query, the body, or both — is refused in product ' +
            '(STS-CORE-0173) in each door\'s own shape, and as plain text ' +
            'on every other path under /saml2, /saml11 and /wsfed, and ' +
            'merged in development (#3041, #3077, ASVS 5.0.0 15.3.7)',
  run: run
};
