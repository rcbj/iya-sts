// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: federation_subject_policy.js
//
// ===========================================================================
// WHICH PEOPLE A FEDERATION PARTNER MAY ASSERT (#109, 2026-09-22).
//
// Until #109 a service-provider-side relationship signed in whichever local
// entry had the NAME the partner asserted, and it wrote the partner's
// attributes onto that entry inside `authn.startSession()` BEFORE anything
// could refuse — so a partner whose signature verified could sign in `admin`
// and overwrite admin's `mail` on the way. OpenID Connect Core section 5.7
// makes `iss` + `sub` the only stable identifier a relying party may rely on,
// and SAML 2.0 Core section 8.3.7 LINKS a persistent NameID to a local account
// rather than matching one. rcbj's decisions on the issue:
//
//   * a person carries `federationLink` values, `<relationship> <issuer>
//     <subject>`, and a linked subject signs in the person it is linked to;
//   * `fedSubjectPolicy` decides what happens to an unlinked subject:
//       link-at-first-sign-in (default) — the person it names signs in HERE
//         first (password, and a second factor where held or required), and
//         only then is the link recorded and the partner's attributes written;
//       pre-linked — refused;
//       jit-namespaced — a NEW entry `<relationship>~sub-<uuid>`, never an
//         existing person;
//       any-existing — the old name match, development only;
//   * group, domain and DN-pattern rules on top of every policy, and a console
//     administrator refused unless the relationship allows it — a link
//     included;
//   * links set and removed on the console, through /admin-api and through a
//     SCIM extension; an unlink ends the sessions that partner made.
//
// WHAT IS DRIVEN IS A REAL FEDERATED SIGN-IN, twice over — once with the
// service provider's realm in DEVELOPMENT mode and once in PRODUCT mode — in
// one process per mode: the DEFAULT realm is the OpenID Provider, a realm of
// this file's own is the service provider, and an OIDC relationship joins
// them (code flow, PKCE, the back channel, the ID Token verified against the
// partner's published keys, UserInfo). The linking sign-in is the SP realm's
// own sign-in screen, and the second factor is a real RFC 6238 code.
//
// WHY A CHILD PROCESS: it loads the whole protocol stack, serves it on a
// loopback port, creates realms and flips settings.
// ===========================================================================

delete process.env.CONFIG_FILE;

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({
  name: 'federation_subject_policy', level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

const ROOT = path.join(__dirname, '..');

function childMain() {
  /* eslint-disable no-console */
  const ROOT = process.env.FSP_ROOT;
  const OUT = process.env.FSP_OUT;
  const MODE = process.env.FSP_MODE;
  const https = require('https');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: '[' + MODE + '] ' + what,
                    detail: detail === undefined ? '' : String(detail) });
  }

  (async function () {
    require(ROOT + '/common/protocol_stack');
    const app = require(ROOT + '/common/app');
    const config = require(ROOT + '/common/config');
    const realms = require(ROOT + '/common/realms');
    const audit = require(ROOT + '/common/audit');
    const ldap = require(ROOT + '/ldap/ldap_server');
    const helpers = require(ROOT + '/common/helpers');
    const mode = require(ROOT + '/common/mode');
    const credentials = require(ROOT + '/common/credentials');
    const totp = require(ROOT + '/common/totp');
    const rbac = require(ROOT + '/admin-ui/admin_rbac');
    const authn = require(ROOT + '/authn/authn');
    const actions = require(ROOT + '/admin-core/admin_actions');
    const views = require(ROOT + '/admin-core/admin_views');
    const federation = require(ROOT + '/federation/federation');
    const fedSp = require(ROOT + '/federation/federation_sp');
    const errorCodes = require(ROOT + '/common/error_codes');
    // Every code put on a response, so a refusal page's own code can be
    // asserted (#358 with #396: the attribute policy's STS-FED-0158).
    const marks = [];
    const markOriginal = errorCodes.mark;
    errorCodes.mark = function (res, code) {
      marks.push(code);
      return markOriginal.apply(this, arguments);
    };

    // HTTPS UNDER A CA OF THIS CHILD'S OWN (#171). The relationship is to
    // this service's own OpenID Provider, and product mode refuses a plain
    // http back channel whatever federation.outboundAllowHttp says — so the
    // listener serves a certificate from a CA this child makes now (the
    // shared run-time CA helper, `tests/protocol/outbound_test_ca.js`), and
    // federation.outboundCaFile names the CA, which is how product reaches a
    // privately certified partner.
    const testCa = require(ROOT + '/tests/protocol/outbound_test_ca');
    const ca = await testCa.makeCa();
    const leaf = await testCa.listenerCertificate(ca, '127.0.0.1');
    const caPem = ca.certPem;
    const caFile = require('path').join(require('os').tmpdir(),
      'fsp-ca-' + process.pid + '.crt');
    require('fs').writeFileSync(caFile, caPem);
    config.setOverride('federation.outboundCaFile', caFile);
    const server = https.createServer({ key: leaf.key, cert: leaf.cert },
                                      app);
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const port = server.address().port;
    const base = 'https://127.0.0.1:' + port;
    const authnScreen = require(ROOT + '/tests/tools/authn_screen');
    const SP = 'fsp' + (MODE === 'product' ? 'p' : 'd');
    const REL = 'fsp-oidc';
    const PASSWORD = 'Fed-Link-Passw0rd!2026';
    const IDP_PASSWORD = 'x';

    // --- a cookie jar, and a request that keeps it --------------------------
    let jar = {};
    // Every flow cookie (#1497) set and cleared on an answer (#2139).
    const flowLines = { set: 0, cleared: 0 };
    function flowCookiesInJar() {
      return Object.keys(jar).filter(function (k) {
        return /sts_fed_flow_/.test(k);
      });
    }
    function cookieHeader() {
      return Object.keys(jar).map(function (k) {
        return k + '=' + jar[k];
      }).join('; ');
    }
    function request(method, target, opts) {
      const o = opts || {};
      const url = new URL(target, base);
      return new Promise(function (resolve) {
        const body = o.json !== undefined ? JSON.stringify(o.json)
          : (o.form ? new URLSearchParams(o.form).toString() : '');
        const headers = Object.assign({ cookie: cookieHeader() },
                                      o.headers || {});
        if (method !== 'GET') {
          headers['content-type'] = o.json !== undefined
            ? 'application/scim+json' : 'application/x-www-form-urlencoded';
          headers['content-length'] = Buffer.byteLength(body);
        }
        const req = https.request({ host: '127.0.0.1', port: port,
          ca: caPem,
          path: url.pathname + url.search, method: method, headers: headers },
        function (res) {
          [].concat(res.headers['set-cookie'] || []).forEach(function (line) {
            const pair = String(line).split(';')[0];
            const i = pair.indexOf('=');
            if (i > 0) {
              const name = pair.slice(0, i).trim();
              const value = pair.slice(i + 1).trim();
              if (/sts_fed_flow_/.test(name)) {
                flowLines[value ? 'set' : 'cleared'] += 1;
              }
              if (value) {
                jar[name] = value;
              } else {
                delete jar[name];
              }
            }
          });
          let text = '';
          res.on('data', function (c) { text += c; });
          res.on('end', function () {
            let json = null;
            try {
              json = JSON.parse(text);
            } catch (e) {
              json = { parseError: e.message };
            }
            resolve({ status: res.statusCode, headers: res.headers,
                      text: text, json: json, path: url.pathname });
          });
        });
        req.end(body);
      });
    }
    // THE LINKING STEP'S PAGES ARE THE FEDERATION PAGES' SHELL SINCE #580:
    // a refusal or the signed-in page at /federation/link/{handle} carries
    // its view in `data-sts-state` and the browser draws it. The view, or
    // null for a page the server drew (the assertion consumer service's).
    function viewOf(r) {
      const m = /<html[^>]* data-sts-state="([^"]*)"/.exec(String(
        (r && r.text) || ''));
      if (!m) {
        return null;
      }
      return JSON.parse(m[1].replace(/&quot;/g, '"').replace(/&#39;/g, "'")
        .replace(/&lt;/g, '<').replace(/&gt;/g, '>')
        .replace(/&amp;/g, '&')).view;
    }
    function inSp(fn) {
      return realms.run(realms.get(SP), fn);
    }
    function entryOf(name) {
      return inSp(function () { return ldap.existingUserEntry(name); });
    }
    function attr(entry, name) {
      return entry ? (entry.attributes[name.toLowerCase()] || []) : [];
    }
    function codesSince(mark) {
      return inSp(function () { return audit.list(); })
        .slice(0, Math.max(0, inSp(function () {
          return audit.list();
        }).length - mark))
        .map(function (event) { return event.errorCode; })
        .filter(Boolean);
    }
    function auditCount() {
      return inSp(function () { return audit.list().length; });
    }
    function fedSessionsOf(name) {
      return inSp(function () {
        return authn.sessionsOf(name).filter(function (s) {
          return (s.events || []).some(function (e) {
            return e.authority && e.authority.kind === 'federation' &&
                   e.authority.id === REL;
          });
        });
      });
    }
    function wait(ms) {
      return new Promise(function (r) { setTimeout(r, ms); });
    }

    // THE WHOLE FEDERATED SIGN-IN, hop by hop. `idpUser` is who signs in at
    // the partner. At the SP realm's own sign-in screen — the linking screen —
    // `o.link` decides: 'password' posts `o.password`, 'cancel' cancels,
    // 'stop' returns the screen. A one-time code page is answered with
    // `o.totpSecret` when given. Returns the final answer and what happened.
    async function signIn(idpUser, o) {
      const opts = o || {};
      if (!opts.keepJar) {
        jar = {};
      }
      const trail = { linkScreens: 0, linkScreen: '', linkView: null,
                      linkId: '', totp: 0, setup: 0 };
      let r = await request('GET', '/realm/' + SP + '/federation/login/' +
                                   REL);
      // THE SIGN-IN SCREENS ARE A STATIC SURFACE OVER `/authn-api` SINCE
      // #571: a redirect to one is answered as its page does — the view,
      // then the act — and the act's answer followed. A REFUSAL is the
      // screen drawn again, so it counts as the next screen.
      let linkAt = '';
      let opened = null;
      for (let hop = 0; hop < 30; hop += 1) {
        // The flow's cookie gone: a different browser (#1497).
        if (opts.dropFlowCookie) {
          Object.keys(jar).filter(function (k) {
            return /sts_fed_flow_/.test(k);
          }).forEach(function (k) {
            delete jar[k];
          });
        }
        const at = String(r.headers.location || '');
        const screenAt = r.status >= HttpStatus.MULTIPLE_CHOICES && r
          .status < HttpStatus.BAD_REQUEST &&
          /\/authn\/login(?:\?app=[^#]*)?[?#]authn=/.test(at)
          ? new URL(at, base) : null;
        // A SECOND-FACTOR STEP IS A PAGE OF THE SAME SURFACE SINCE #572:
        // opened as the browser opens it (its shell, then its view), and
        // answered through its act below.
        if (r.status >= HttpStatus.MULTIPLE_CHOICES && r
          .status < HttpStatus.BAD_REQUEST &&
            /\/authn\/(totp|webauthn|mfa-setup|backup-code|password-factor|email-code|email-link)\?/
              .test(at)) {
          r = await authnScreen.openStep({ port: port, ca: caPem, jar: jar,
            at: new URL(at, base).pathname + new URL(at, base).search +
              new URL(at, base).hash });
          r.isStep = true;
        }
        if (screenAt &&
            screenAt.pathname.indexOf('/realm/' + SP + '/') === 0) {
          linkAt = screenAt.pathname + screenAt.search + screenAt.hash;
          opened = await authnScreen.open({ port: port, ca: caPem, jar: jar,
                                           at: linkAt });
          trail.linkScreens += 1;
          trail.linkScreen = linkAt;
          trail.linkView = opened.view;
          trail.linkId = opened.id;
          if (opts.link === 'stop') {
            return { r: opened, trail: trail };
          }
        } else if (screenAt) {
          r = await authnScreen.submit({ port: port, ca: caPem, jar: jar,
            at: screenAt.pathname + screenAt.search + screenAt.hash,
            fields: { action: 'login', username: idpUser,
                      password: IDP_PASSWORD } });
          if (r.next !== 'redirect') {
            return { r: r, trail: trail };
          }
          r = await request('GET', r.location);
          continue;
        } else if (r.status >= HttpStatus.MULTIPLE_CHOICES && r
          .status < HttpStatus.BAD_REQUEST && at) {
          r = await request('GET', at);
          continue;
        }
        if (screenAt || (r.next === 'refused' && opened)) {
          if (!screenAt) {
            trail.linkScreens += 1;
          }
          if (trail.linkScreens > (opts.linkAttempts || 1)) {
            return { r: r, trail: trail };
          }
          r = await authnScreen.submit({ port: port, ca: caPem, jar: jar,
            at: linkAt, opened: opened,
            fields: { action: opts.link === 'cancel' ? 'cancel' : 'login',
                      username: 'somebody-else-typed',
                      password: opts.password || PASSWORD } });
          // A next step on a page of its own (#572) is a 303-shaped answer
          // the loop opens; a redirect or the forced change is followed.
          if (r.next === 'redirect' || r.next === 'password-change') {
            r = await request('GET', r.location);
          }
          continue;
        }
        if (r.isStep && r.view && r.view.page === 'totp') {
          trail.totp += 1;
          if (!opts.totpSecret || trail.totp > 1) {
            return { r: r, trail: trail };
          }
          r = await authnScreen.stepAct({ port: port, ca: caPem, jar: jar,
            opened: r, op: 'totp',
            body: { code: totp.codeAt(opts.totpSecret) } });
          continue;
        }
        if (r.isStep && r.view) {
          trail.setup += 1;
          return { r: r, trail: trail };
        }
        return { r: r, trail: trail };
      }
      return { r: r, trail: trail };
    }

    function setRel(field, value) {
      return inSp(function () {
        return federation.update(REL, { field: field, value: value });
      });
    }
    function addRel(field, value) {
      return inSp(function () {
        return federation.update(REL, { field: field, value: value,
                                        mode: 'add' });
      });
    }
    function removeRel(field, value) {
      return inSp(function () {
        return federation.update(REL, { field: field, value: value,
                                        mode: 'remove' });
      });
    }
    // A person in the SP realm, with a password that verifies in product.
    // The realm's attribute policy (#396) requires givenName, sn and mail of
    // every person in product mode.
    function makePerson(name, mail) {
      return inSp(function () {
        const made = ldap.createUser(name, { invent: false, attributes: {
          givenName: 'Subject', sn: name,
          mail: mail || name + '@sp.example' } });
        const stored = ldap.existingUserEntry(name);
        if (stored && mail) {
          ldap.writePerson(stored.dn, Object.assign({}, stored.attributes,
                                                    { mail: [mail] }));
        }
        credentials.setPassword(name, PASSWORD, {});
        return made;
      });
    }
    // The partner's subject for somebody: the IdP realm's `sub` for them,
    // which is `urn:uuid:` of their entry there. Made on demand.
    function partnerSubjectOf(name) {
      return realms.run(realms.DEFAULT_REALM, function () {
        if (!ldap.existingUserEntry(name)) {
          ldap.createUser(name, { invent: true });
        }
        return helpers.subjectForName(name);
      });
    }
    function linkAs(name, subject, issuer) {
      return inSp(function () {
        return actions.usersAction({ action: 'federation-link', user: name,
                                     relationship: REL, subject: subject,
                                     issuer: issuer },
                                   { via: 'console', actor: 'fsp-test' });
      });
    }
    function unlinkAs(name, link) {
      return inSp(function () {
        return actions.usersAction({ action: 'federation-unlink', user: name,
                                     link: link },
                                   { via: 'api', actor: '' });
      });
    }

    // --- the partner, the realm and the relationship ------------------------
    config.setOverride('oauth2.consentRequired', 'false');
    config.setOverride('security.rateLimitPerAddress', '100000');
    config.setOverride('security.rateLimitPerIdentity', '100000');
    const discovery = await request('GET',
                                    '/.well-known/openid-configuration');
    const ISSUER = discovery.json.issuer;
    realms.create({ id: SP });
    inSp(function () {
      config.setOverride('security.rateLimitPerAddress', '100000');
      config.setOverride('security.rateLimitPerIdentity', '100000');
      if (MODE === 'product') {
        config.setOverride('global.mode', 'product');
        config.setOverride('security.allowUnscopedPeople', 'true');
        config.setOverride('authn.allowOptionalSecondFactor', 'true');
        config.setOverride('authn.allowOptionalAttestedHardware', 'true');
        config.setOverride('totp.window', '1');
      }
    });
    const created = inSp(function () {
      const made = federation.create({ fedId: REL,
        fedRole: 'service-provider', fedProtocol: 'oidc' });
      const set = function (field, value) {
        return federation.update(REL, { field: field, value: value });
      };
      set('fedPeer', ISSUER);
      set('fedSsoUrl', discovery.json.authorization_endpoint);
      set('fedTokenUrl', discovery.json.token_endpoint);
      set('fedUserinfoUrl', discovery.json.userinfo_endpoint);
      set('fedJwksUri', discovery.json.jwks_uri);
      set('fedClientId', 'fsp-client-' + MODE);
      set('fedScope', 'openid profile email');
      set('fedUsernameSource', 'preferred_username');
      const enabled = set('fedEnabled', 'TRUE');
      return { made: made, enabled: enabled, record: federation.get(REL) };
    });
    note(created.made.ok && created.enabled.ok,
         '0a. an OIDC relationship to this service\'s own OpenID Provider',
         JSON.stringify(created.enabled.errors || created.made.errors || []));
    note(created.record.fedSubjectPolicy === 'link-at-first-sign-in' &&
         created.record.fedMayAssertAdministrators === 'FALSE',
         '0b. a new relationship is created link-at-first-sign-in, with ' +
         'administrators refused',
         JSON.stringify({ p: created.record.fedSubjectPolicy,
                          a: created.record.fedMayAssertAdministrators }));
    note(inSp(function () { return mode.matchesFederatedNames(); }) ===
         (MODE !== 'product'),
         '0c. mode.matchesFederatedNames() is ' + (MODE !== 'product') +
         ' in ' + MODE + ' mode');
    note(inSp(function () {
      return mode.defaultsFederatedAutocreate();
    }) ===
         (MODE !== 'product') &&
         created.record.fedAutocreateUsers ===
           (MODE === 'product' ? 'FALSE' : 'TRUE'),
         '0c-ii. a new relationship stores fedAutocreateUsers ' +
         (MODE === 'product' ? 'off' : 'on') +
         ' (mode.defaultsFederatedAutocreate)',
         created.record.fedAutocreateUsers);
    // The cases below that CREATE still do, in both modes. The stored
    // default is what 0c-ii holds; product would otherwise refuse them.
    setRel('fedAutocreateUsers', 'TRUE');
    // AND IN PRODUCT THE REALM'S ATTRIBUTE POLICY (#396) requires givenName,
    // sn and mail of every person a sign-in creates, so the relationship
    // maps them from the partner's claims explicitly rather than relying on
    // the default map. 1m-0 below is the case that leaves them out.
    if (MODE === 'product') {
      ['given_name=givenName', 'family_name=sn', 'email=mail']
        .forEach(function (mapping) {
          const added = addRel('fedAttributeMap', mapping);
          note(added.ok, '0d. the product relationship maps ' + mapping,
               JSON.stringify(added.errors || []));
        });
    }

    // The pattern validator (unit): bounded and anchored.
    note(federation.subjectPatternProblem('uid=[^,]+,ou=users,.*') === '' &&
         /quantifier/.test(federation.subjectPatternProblem('(a+)+')) &&
         /backreference/.test(federation.subjectPatternProblem('(a)\\1')) &&
         /at most/.test(federation.subjectPatternProblem('x'.repeat(300))) &&
         federation.subjectPatternMatches('uid=a.*', 'uid=alice,ou=users') &&
         !federation.subjectPatternMatches('ou=users', 'uid=a,ou=users'),
         '0d. fedSubjectPattern refuses a nested quantifier, a backreference ' +
         'and a long pattern, and matches the WHOLE value');
    note(!setRel('fedSubjectPolicy', 'everybody').ok &&
         !setRel('fedSubjectPattern', '(x+)+').ok,
         '0e. a policy that is not one of the four, and a pattern that could ' +
         'backtrack, are refused at the relationship');

    // =======================================================================
    // 1. LINK AT FIRST SIGN-IN
    // =======================================================================
    const ALICE = 'fsp-alice-' + MODE;
    makePerson(ALICE, 'local-alice@sp.example');
    let mark = auditCount();
    let got = await signIn(ALICE, { link: 'stop' });
    let alice = entryOf(ALICE);
    // The screen's view (#571): the name locked — drawn readonly — and no
    // passwordless key (never offered on a locked screen), no usernameless
    // passkey and no anonymous session.
    const linkView = got.trail.linkView || {};
    note(got.trail.linkScreens === 1 && linkView.locked === ALICE &&
         linkView.hint === ALICE && !linkView.passkey &&
         !linkView.anonymous,
         '1a. an unlinked subject naming an existing person is sent to the ' +
         'SP realm\'s sign-in screen, the name fixed, no passwordless key ' +
         'and no anonymous session offered',
         got.r.status + ' ' + JSON.stringify(linkView).slice(0, 200));
    note(attr(alice, 'federationLink').length === 0 &&
         JSON.stringify(attr(alice, 'mail')) ===
           '["local-alice@sp.example"]' &&
         attr(alice, 'federationRelationship').length === 0 &&
         fedSessionsOf(ALICE).length === 0,
         '1b. NOTHING is written onto the entry before linking: no link, ' +
         'the local mail, no relationship recorded, no session',
         JSON.stringify(alice && alice.attributes));

    got = await signIn(ALICE, { link: 'password', password: 'invalid',
                                linkAttempts: 1 });
    alice = entryOf(ALICE);
    note(got.trail.linkScreens === 2 &&
         /Authentication failed/.test(got.r.text) &&
         attr(alice, 'federationLink').length === 0 &&
         JSON.stringify(attr(alice, 'mail')) === '["local-alice@sp.example"]',
         '1c. a WRONG PASSWORD at the linking screen links nothing and ' +
         'writes nothing', got.r.status + ' ' + got.r.text.slice(0, 120));
    if (MODE === 'product') {
      got = await signIn(ALICE, { link: 'password',
                                  password: 'Not-Her-Passw0rd!',
                                  linkAttempts: 1 });
      alice = entryOf(ALICE);
      note(got.trail.linkScreens === 2 &&
           attr(alice, 'federationLink').length === 0,
           '1c-ii. product verifies the password: a plausible wrong one ' +
           'links nothing either');
    }

    got = await signIn(ALICE, { link: 'password' });
    alice = entryOf(ALICE);
    const aliceSub = partnerSubjectOf(ALICE);
    const aliceLink = REL + ' ' + ISSUER + ' ' + aliceSub;
    note(got.r.status === HttpStatus.OK && viewOf(got.r) &&
         viewOf(got.r).kind === 'signedIn' &&
         viewOf(got.r).username === ALICE && got.trail.linkScreens === 1,
         '1d. the right password at the linking screen signs the person in',
         got.r.status + ' ' + got.r.text.replace(/\s+/g, ' ').slice(0, 200));
    note(JSON.stringify(attr(alice, 'federationLink')) ===
           JSON.stringify([aliceLink]),
         '1e. and records the PAIRED link <relationship> <iss> <sub>',
         JSON.stringify(attr(alice, 'federationLink')) + ' vs ' + aliceLink);
    note((attr(alice, 'mail')[0] || '') !== 'local-alice@sp.example' &&
         attr(alice, 'federationRelationship').indexOf(REL) >= 0 &&
         attr(alice, 'federationSubject').length === 0,
         '1f. only then are the partner\'s attributes written; ' +
         'federationSubject is gone', JSON.stringify(attr(alice, 'mail')));
    note(fedSessionsOf(ALICE).length >= 1,
         '1g. the session is the federated one');
    got = await signIn(ALICE, { link: 'stop' });
    note(got.r.status === HttpStatus.OK && got.trail.linkScreens === 0 &&
         /Signed in through/.test(got.r.text),
         '1h. the next sign-in finds the link and asks for nothing',
         got.r.status + ' screens=' + got.trail.linkScreens);

    // ANOTHER BROWSER: the linking screen's address handed to somebody else.
    // Account-linking CSRF — the victim's own password would link the
    // partner account that started the flow — so the step is bound to the
    // browser the partner's response arrived in.
    const VICTIM = 'fsp-victim-' + MODE;
    makePerson(VICTIM, 'local-victim@sp.example');
    got = await signIn(VICTIM, { link: 'stop' });
    const handedOver = got.trail.linkId;
    jar = {};
    mark = auditCount();
    let other = await authnScreen.submit({ port: port, ca: caPem, jar: jar,
      at: got.trail.linkScreen,
      fields: { action: 'login', username: VICTIM, password: PASSWORD } });
    if (other.next === 'redirect') {
      other = await request('GET', other.location);
    }
    for (let hop = 0; hop < 5 && other.status >= HttpStatus.MULTIPLE_CHOICES &&
         other.status < HttpStatus.BAD_REQUEST;
         hop += 1) {
      other = await request('GET', other.headers.location);
    }
    // Product binds every sign-in step to its browser (#1454), so there the
    // second browser is stopped before the federation's own check is reached.
    const refusedElsewhere = MODE === 'product'
      ? other.status === HttpStatus.BAD_REQUEST &&
        codesSince(mark).indexOf('STS-AUTHN-0552') >= 0
      : other.status === HttpStatus.FORBIDDEN && viewOf(other) &&
        viewOf(other).kind === 'refused' &&
        /different browser/.test(viewOf(other).why) &&
        codesSince(mark).indexOf('STS-FED-0111') >= 0;
    note(handedOver && refusedElsewhere &&
         attr(entryOf(VICTIM), 'federationLink').length === 0,
         '1i-0. the linking screen completed in ANOTHER browser is refused ' +
         'and links nothing', other.status + ' ' +
         JSON.stringify(codesSince(mark)));

    // A FLOW FINISHED IN ANOTHER BROWSER THAN STARTED IT (#1497).
    if (MODE === 'product') {
      const WANDERER = 'fsp-wander-' + MODE;
      makePerson(WANDERER, 'local-wander@sp.example');
      mark = auditCount();
      got = await signIn(WANDERER, { dropFlowCookie: true });
      note(got.r.status === HttpStatus.UNAUTHORIZED &&
           codesSince(mark).indexOf('STS-FED-0237') >= 0,
           '1i-00. a federated answer that arrives in another browser is ' +
           'refused (STS-FED-0237)', got.r.status + ' ' +
           JSON.stringify(codesSince(mark)));
    }

    // CANCEL
    const CAROL = 'fsp-carol-' + MODE;
    makePerson(CAROL, 'local-carol@sp.example');
    mark = auditCount();
    const flowBefore = { set: flowLines.set, cleared: flowLines.cleared };
    got = await signIn(CAROL, { link: 'cancel' });
    // THE FLOW'S COOKIE IS CLEARED BY THE ANSWER THAT ENDS IT (#2139): the
    // partner's answer at the assertion consumer service, which hands the
    // person on to the linking screen, clears it.
    if (MODE === 'product') {
      note(flowLines.set - flowBefore.set === 1 &&
           flowLines.cleared - flowBefore.cleared === 1 &&
           flowCookiesInJar().length === 0,
           '1i-000. a flow\'s cookie is set at its start and cleared by the ' +
           'answer that ends it (#2139)', JSON.stringify({
             set: flowLines.set - flowBefore.set,
             cleared: flowLines.cleared - flowBefore.cleared,
             left: flowCookiesInJar() }));
    }
    const carol = entryOf(CAROL);
    note(got.r.status === HttpStatus.FORBIDDEN && viewOf(got.r) &&
         viewOf(got.r).what === 'The account was not linked' &&
         codesSince(mark).indexOf('STS-FED-0099') >= 0 &&
         attr(carol, 'federationLink').length === 0 &&
         JSON.stringify(attr(carol, 'mail')) === '["local-carol@sp.example"]',
         '1i. Cancel at the linking screen: refused 403 (STS-FED-0099), ' +
         'nothing linked or written',
         got.r.status + ' ' + JSON.stringify(codesSince(mark)));

    // THE PARTNER'S ERROR ENDS THE FLOW TOO, AND STARTS DO NOT ACCUMULATE
    // (#2139).
    if (MODE === 'product') {
      jar = {};
      const started = await request('GET', '/realm/' + SP +
                                    '/federation/login/' + REL);
      const state = new URL(String(started.headers.location || ''), base)
        .searchParams.get('state') || '';
      const heldAtStart = flowCookiesInJar().length;
      const refused = await request('GET', '/realm/' + SP +
        '/federation/acs/' + REL + '?error=access_denied&state=' +
        encodeURIComponent(state));
      note(state && heldAtStart === 1 && refused
        .status === HttpStatus.BAD_REQUEST &&
           flowCookiesInJar().length === 0,
           '1i-0000. a partner\'s error answer clears the flow\'s cookie ' +
           '(#2139)', JSON.stringify({ state: !!state, heldAtStart: heldAtStart,
             status: refused.status, left: flowCookiesInJar() }));
      jar = {};
      const counts = [];
      let first = '';
      for (let i = 0; i < 11; i += 1) {
        await request('GET', '/realm/' + SP + '/federation/login/' + REL);
        counts.push(flowCookiesInJar().length);
        first = first || flowCookiesInJar()[0] || '';
        // Apart by a millisecond at least, so that the names order by age.
        await wait(2);
      }
      note(Math.max.apply(null, counts) === 8 && counts[10] === 8 &&
           counts[0] === 1 && first && jar[first] === undefined,
           '1i-00000. eleven starts in one browser leave at most eight live ' +
           'flow cookies, the oldest cleared (#2139)', JSON.stringify(counts));
      jar = {};
    }

    // A SECOND FACTOR HELD
    const DAVE = 'fsp-dave-' + MODE;
    makePerson(DAVE, 'local-dave@sp.example');
    const begun = inSp(function () {
      return credentials.beginTotpEnrolment(DAVE, {});
    });
    const confirmed = inSp(function () {
      return credentials.confirmTotpEnrolment(DAVE,
        totp.codeAt(begun.secret, Date.now() - 30000));
    });
    if (!confirmed.ok && MODE === 'product') {
      // A product-mode realm SEALS an authenticator's secret under the
      // key-encryption key, and an in-process stack has none — so the app
      // cannot be stored here. 1l below is the product half of the second
      // factor at the linking screen.
      note(/could not be encrypted/.test((confirmed.errors || []).join(' ')),
           '1j. (an authenticator app cannot be stored in process without a ' +
           'key-encryption key; the required-factor case below covers ' +
           'product)', JSON.stringify(confirmed.errors));
    } else {
      got = await signIn(DAVE, { link: 'password' });
      let dave = entryOf(DAVE);
      note(got.trail.totp === 1 && attr(dave, 'federationLink').length === 0,
           '1j. somebody holding a second factor is asked for it after the ' +
           'password, and nothing is linked while it is outstanding',
           'totp=' + got.trail.totp + ' ' + got.r.status + ' ' +
           JSON.stringify({ begun: begun.ok !== false && !!begun.secret,
                            errors: begun.errors,
                            confirmed: confirmed }).slice(0, 400));
      got = await signIn(DAVE, { link: 'password', totpSecret: begun.secret });
      dave = entryOf(DAVE);
      note(got.r.status === HttpStatus.OK && attr(dave, 'federationLink')
        .length === 1,
           '1k. with the one-time code too, they are linked and signed in',
           got.r.status + ' ' + got.r.text.replace(/\s+/g, ' ').slice(0, 160));
      // A LINK IS NOT A CREATION (2026-10-20): the native person who
      // linked a partner carries no `stsProvisionedBy`, so they are still
      // native — and found by /portal/delegate's search.
      note(attr(dave, 'federationLink').length === 1 &&
           !attr(dave, 'stsProvisionedBy').length,
           '1k-ii. a native person who links a partner is not stamped as ' +
           'provisioned by it', JSON.stringify(attr(dave, 'stsProvisionedBy')));
    }

    // A SECOND FACTOR REQUIRED, and none held: the enrolment step.
    const EVE = 'fsp-eve-' + MODE;
    makePerson(EVE, 'local-eve@sp.example');
    inSp(function () {
      return actions.usersAction({ action: 'require-mfa', user: EVE },
                                 { via: 'console', actor: 'fsp-test' });
    });
    got = await signIn(EVE, { link: 'password' });
    note(got.trail.setup === 1 &&
         attr(entryOf(EVE), 'federationLink').length === 0,
         '1l. somebody a second factor is REQUIRED of meets the enrolment ' +
         'step, and nothing is linked', 'setup=' + got.trail.setup);

    // PRODUCT, AND A PARTNER THAT SENDS NO NAMES OR ADDRESS. The realm's
    // attribute policy (#396) would refuse to create the newcomer, and since
    // #701 this ENTERPRISE partner's newcomer is ASKED for exactly what is
    // missing, on the form #729 built for consumer providers
    // (`/federation/profile/{handle}`, STS-FED-0188), and created from the
    // values given; the address they type is unverified. The refusal,
    // STS-FED-0158 — not #358's, and not the generic "the directory
    // declined" (STS-FED-0090) — is what is left when a required attribute
    // is not one a person can be given a value of, which 1m-0-iv makes by
    // stubbing the person editor's answer for `sn`. The scope is cut to
    // `openid`, so the partner releases none of the three.
    if (MODE === 'product') {
      const viewOf = function (r) {
        const m = /data-sts-state="([^"]*)"/.exec(String((r && r.text) ||
                                                         ''));
        if (!m) {
          return null;
        }
        const text = m[1].replace(/&quot;/g, '"').replace(/&#39;/g, "'")
          .replace(/&lt;/g, '<').replace(/&gt;/g, '>')
          .replace(/&amp;/g, '&');
        try {
          return JSON.parse(text).view;
        } catch (e) {
          // A `node -e` child has no logger: the failure is carried on the
          // view the assertion prints.
          return { kind: 'unreadable', error: String((e && e.message) || e) };
        }
      };
      const follow = async function (r) {
        for (let hop = 0; hop < 12; hop += 1) {
          const at = String(r.headers.location || '');
          if (r.status >= HttpStatus.MULTIPLE_CHOICES && r
            .status < HttpStatus.BAD_REQUEST && at) {
            r = await request('GET', at);
            continue;
          }
          return r;
        }
        return r;
      };
      const BARE = 'fsp-bare-' + MODE;
      const bareSub = partnerSubjectOf(BARE);
      const bareName = REL + '~sub-' +
        bareSub.replace(/^urn:uuid:/i, '').toLowerCase();
      const scoped = setRel('fedScope', 'openid');
      try {
        let markAt = marks.length;
        got = await signIn(BARE, {});
        let bareMarks = marks.slice(markAt);
        const form = viewOf(got.r);
        const names = form && Array.isArray(form.fields)
          ? form.fields.map(function (f) {
            return f.name;
          }).sort().join(',') : '';
        note(scoped.ok && got.r.status === HttpStatus.OK &&
             /\/federation\/profile\/fed-/.test(got.r.path) &&
             form && form.kind === 'profile' &&
             names === 'givenName,mail,sn' &&
             bareMarks.indexOf('STS-FED-0188') >= 0 &&
             bareMarks.indexOf('STS-FED-0158') < 0 && !entryOf(bareName),
             '1m-0. product: an enterprise partner that sends no givenName, ' +
             'sn or mail sends its newcomer to /federation/profile, asked ' +
             'for exactly those three, and nobody is created yet (#701)',
             got.r.status + ' ' + got.r.path + ' ' + names + ' marks=' +
             JSON.stringify(bareMarks));
        const prefix = '/realm/' + SP;
        const done = form ? await follow(await request('POST',
          prefix + form.action,
          { form: { csrf: form.csrf, givenName: 'Bare', sn: 'Newcomer',
                    mail: 'bare@typed.example', title: 'Smuggled' } }))
          : { status: 0, text: '' };
        const created = entryOf(bareName);
        note(done.status === HttpStatus.OK && !!created &&
             attr(created, 'givenName')[0] === 'Bare' &&
             attr(created, 'sn')[0] === 'Newcomer' &&
             attr(created, 'mail')[0] === 'bare@typed.example' &&
             !attr(created, 'stsMailVerified').length &&
             !attr(created, 'title').length &&
             attr(created, 'cn').length > 0 &&
             attr(created, 'federationLink').length === 1,
             '1m-0-ii. the values given finish the sign-in: the entry is ' +
             'created and linked with them, a cn made of the names, the ' +
             'typed address unverified, and nothing the form did not ask',
             done.status + ' ' +
             JSON.stringify(created && created.attributes).slice(0, 400));
        // A RETURNING person is not asked: the entry now holds everything.
        markAt = marks.length;
        got = await signIn(BARE, {});
        bareMarks = marks.slice(markAt);
        note(got.r.status === HttpStatus.OK && !/\/federation\/profile\//.test(
               String(got.r.path || '')) &&
             bareMarks.indexOf('STS-FED-0188') < 0,
             '1m-0-iii. the same person signing in again is not asked',
             got.r.status + ' ' + got.r.path + ' ' +
             JSON.stringify(bareMarks));
        // A NAME NOBODY CAN BE ASKED FOR keeps the refusal: the person
        // editor is made to disown `sn` for the length of one sign-in.
        const OTHER = 'fsp-bare2-' + MODE;
        const otherSub = partnerSubjectOf(OTHER);
        const otherName = REL + '~sub-' +
          otherSub.replace(/^urn:uuid:/i, '').toLowerCase();
        const editor = require(ROOT + '/ldap/person_editor');
        const realCheck = editor.checkCreateValues;
        editor.checkCreateValues = function (name) {
          if (String(name).toLowerCase() === 'sn') {
            return null;
          }
          return realCheck.apply(this, arguments);
        };
        markAt = marks.length;
        const auditAt = auditCount();
        try {
          got = await signIn(OTHER, {});
        } finally {
          editor.checkCreateValues = realCheck;
        }
        bareMarks = marks.slice(markAt);
        note(got.r.status === HttpStatus.FORBIDDEN && !entryOf(otherName) &&
             bareMarks.indexOf('STS-FED-0158') >= 0 &&
             bareMarks.indexOf('STS-FED-0188') < 0 &&
             bareMarks.indexOf('STS-FED-0090') < 0 &&
             codesSince(auditAt).indexOf('STS-AUTHN-0180') >= 0,
             '1m-0-iv. product: a required attribute nobody can be asked ' +
             'for keeps the refusal, STS-FED-0158, and creates nobody',
             got.r.status + ' marks=' + JSON.stringify(bareMarks) + ' ' +
             String(got.r.text || '').replace(/\s+/g, ' ').slice(0, 200));
      } finally {
        setRel('fedScope', 'openid profile email');
      }
    }

    // NOBODY OF THAT NAME: a namespaced entry under the partner's subject.
    const NEWBIE = 'fsp-new-' + MODE;
    const newbieSub = partnerSubjectOf(NEWBIE);
    const newbieName = REL + '~sub-' +
      newbieSub.replace(/^urn:uuid:/i, '').toLowerCase();
    got = await signIn(NEWBIE, {});
    const namespaced = entryOf(newbieName);
    // IN BOTH MODES since #325, once the switch is on (0c-ii). The name is
    // the subject since #358, not the mapped username.
    note(got.r.status === HttpStatus.OK && namespaced && !entryOf(NEWBIE) &&
         !entryOf(REL + '~' + NEWBIE) &&
         attr(namespaced, 'federationLink').length === 1,
         '1m. a subject naming nobody gets a NAMESPACED entry, ' +
         newbieName + ', linked at creation',
         got.r.status + ' ' + !!namespaced);
    // AND STAMPED BY THE SIGN-IN THAT CREATED IT (2026-10-20), once: the
    // relationship, never a value the partner sent.
    note(attr(namespaced, 'stsProvisionedBy').join('|') ===
           'federation:' + REL,
         '1m-ii. the entry a federated sign-in created carries ' +
         'stsProvisionedBy federation:' + REL,
         JSON.stringify(attr(namespaced, 'stsProvisionedBy')));

    // #325's refusal was this shape, which 1m never makes. The username
    // source is the subject (the default, and what an OpenID Federation
    // relationship leaves empty), the partner's sub is urn:uuid:, and the
    // entry is <relationship>~sub-<uuid>. Product mode, and a realm whose
    // ldap.autocreateUsers is off, still create it when the relationship
    // switch is on. Restored in a `finally`: later sections match on
    // preferred_username, and a sign-in that throws must not leave the
    // overrides on for them (tests/CLAUDE.md's rule).
    const cleared = setRel('fedUsernameSource', '');
    inSp(function () {
      config.setOverride('ldap.autocreateUsers', 'false');
    });
    try {
      const UMA = 'fsp-sub-' + MODE;
      const sub = partnerSubjectOf(UMA);
      got = await signIn(UMA, {});
      const uuid = String(sub || '').replace(/^urn:uuid:/i, '').toLowerCase();
      const expected = REL + '~sub-' + uuid;
      const made = entryOf(expected);
      note(cleared.ok && /^urn:uuid:/i.test(String(sub || '')) &&
           got.r.status === HttpStatus.OK && made && !entryOf(UMA) &&
           !entryOf(REL + '~' + UMA) &&
           attr(made, 'federationLink').length === 1 &&
           attr(made, 'uid')[0] === expected,
           '1n. a partner urn:uuid subject is filed as ' + expected +
           ' and signed in, with ldap.autocreateUsers off',
           got.r.status + ' ' + String(sub) + ' ' + !!made);
    } finally {
      setRel('fedUsernameSource', 'preferred_username');
      inSp(function () {
        config.clearOverride('ldap.autocreateUsers');
      });
    }

    // =======================================================================
    // 2. ADMINISTRATORS
    // =======================================================================
    const ADMIN = 'fsp-admin-' + MODE;
    makePerson(ADMIN, 'local-admin@sp.example');
    const granted = rbac.grant(ADMIN, 'write',
                               { realm: SP, via: 'console', actor: 'test' });
    const adminSub = partnerSubjectOf(ADMIN);
    const adminLinked = linkAs(ADMIN, adminSub);
    mark = auditCount();
    got = await signIn(ADMIN, {});
    let admin = entryOf(ADMIN);
    note(granted.ok && adminLinked.ok && got.r
      .status === HttpStatus.FORBIDDEN &&
         /may not sign in an administrator/.test(got.r.text) &&
         codesSince(mark).indexOf('STS-FED-0093') >= 0 &&
         JSON.stringify(attr(admin, 'mail')) === '["local-admin@sp.example"]',
         '2a. a console administrator is refused (STS-FED-0093) even with a ' +
         'valid link, and their entry is not written',
         JSON.stringify({ g: granted.ok, l: adminLinked.ok, s: got.r.status,
                          c: codesSince(mark) }));
    setRel('fedMayAssertAdministrators', 'TRUE');
    got = await signIn(ADMIN, {});
    admin = entryOf(ADMIN);
    note(got.r.status === HttpStatus.OK &&
         (attr(admin, 'mail')[0] || '') !== 'local-admin@sp.example',
         '2b. with fedMayAssertAdministrators on, the same partner signs ' +
         'them in', got.r.status);
    setRel('fedMayAssertAdministrators', 'FALSE');

    // =======================================================================
    // 3. PRE-LINKED
    // =======================================================================
    setRel('fedSubjectPolicy', 'pre-linked');
    const FRANK = 'fsp-frank-' + MODE;
    makePerson(FRANK, 'local-frank@sp.example');
    mark = auditCount();
    got = await signIn(FRANK, {});
    note(got.r.status === HttpStatus.FORBIDDEN && got.trail.linkScreens === 0 &&
         codesSince(mark).indexOf('STS-FED-0091') >= 0 &&
         JSON.stringify(attr(entryOf(FRANK), 'mail')) ===
           '["local-frank@sp.example"]',
         '3a. pre-linked: an unlinked existing person is refused ' +
         '(STS-FED-0091) and nothing is written', got.r.status);
    const frankLinked = linkAs(FRANK, partnerSubjectOf(FRANK), '');
    got = await signIn(FRANK, {});
    note(frankLinked.ok && got.r.status === HttpStatus.OK,
         '3b. linked by an administrator (issuer omitted: the ' +
         'relationship\'s fedPeer), they sign in',
         JSON.stringify(frankLinked.errors || '') + ' ' + got.r.status);
    const refusedLink = linkAs(CAROL, partnerSubjectOf(FRANK), '');
    note(!refusedLink.ok && /already carried by/.test(
           (refusedLink.errors || []).join(' ')),
         '3c. the same link on a SECOND person is refused (STS-FED-0107)',
         JSON.stringify(refusedLink.errors));
    const wrongIssuer = linkAs(CAROL, 'someone', 'https://elsewhere.example');
    note(!wrongIssuer.ok,
         '3d. a link naming an issuer the relationship does not verify is ' +
         'refused', JSON.stringify(wrongIssuer.errors));

    // =======================================================================
    // 4. JIT-NAMESPACED
    // =======================================================================
    setRel('fedSubjectPolicy', 'jit-namespaced');
    const GINA = 'fsp-gina-' + MODE;
    makePerson(GINA, 'local-gina@sp.example');
    const ginaSub = partnerSubjectOf(GINA);
    const ginaName = REL + '~sub-' +
      ginaSub.replace(/^urn:uuid:/i, '').toLowerCase();
    got = await signIn(GINA, {});
    const ginaSpace = entryOf(ginaName);
    // IN BOTH MODES since #325, as 1m. The name is the subject (#358).
    note(got.r.status === HttpStatus.OK && ginaSpace && !entryOf(REL + '~' +
      GINA) &&
         JSON.stringify(attr(entryOf(GINA), 'mail')) ===
           '["local-gina@sp.example"]' &&
         attr(entryOf(GINA), 'federationLink').length === 0,
         '4a. jit-namespaced gives the subject a NEW entry and never the ' +
         'existing person of that name', got.r.status + ' ' + ginaName);

    // =======================================================================
    // 5. ANY-EXISTING (development only)
    // =======================================================================
    const HANK = 'fsp-hank-' + MODE;
    makePerson(HANK, 'local-hank@sp.example');
    if (MODE === 'product') {
      const refusedSet = setRel('fedSubjectPolicy', 'any-existing');
      note(!refusedSet.ok, '5a. product refuses setting any-existing ' +
           '(STS-FED-0095)', JSON.stringify(refusedSet.errors));
      // An entry written by `ldapmodify` while the realm was in development.
      inSp(function () { config.clearOverride('global.mode'); });
      setRel('fedSubjectPolicy', 'any-existing');
      inSp(function () { config.setOverride('global.mode', 'product'); });
      mark = auditCount();
      got = await signIn(HANK, {});
      note(got.r.status === HttpStatus.FORBIDDEN &&
           codesSince(mark).indexOf('STS-FED-0094') >= 0 &&
           JSON.stringify(attr(entryOf(HANK), 'mail')) ===
             '["local-hank@sp.example"]',
           '5b. and a relationship that carries it anyway is refused at the ' +
           'sign-in (STS-FED-0094), writing nothing', got.r.status);
    } else {
      setRel('fedSubjectPolicy', 'any-existing');
      got = await signIn(HANK, {});
      note(got.r.status === HttpStatus.OK && got.trail.linkScreens === 0 &&
           (attr(entryOf(HANK), 'mail')[0] || '') !==
             'local-hank@sp.example' &&
           attr(entryOf(HANK), 'federationLink').length === 1,
           '5a. any-existing, development only: the name match of old signs ' +
           'the person in directly (and records the link)', got.r.status);
    }

    // =======================================================================
    // 6. THE RULES ON TOP
    // =======================================================================
    setRel('fedSubjectPolicy', '');
    addRel('fedSubjectDomain', 'nowhere.example');
    mark = auditCount();
    got = await signIn(ALICE, {});
    note(got.r.status === HttpStatus.FORBIDDEN &&
         codesSince(mark).indexOf('STS-FED-0092') >= 0,
         '6a. a domain rule refuses even a LINKED person whose partner ' +
         'address is elsewhere (STS-FED-0092)', got.r.status);
    removeRel('fedSubjectDomain', 'nowhere.example');
    setRel('fedSubjectPattern', 'uid=nobody-matches,.*');
    got = await signIn(ALICE, {});
    note(got.r.status === HttpStatus.FORBIDDEN && /fedSubjectPattern/.test(got.r
      .text),
         '6b. a DN pattern the entry does not match refuses', got.r.status);
    setRel('fedSubjectPattern', 'uid=fsp-alice-[a-z]+,.*');
    got = await signIn(ALICE, {});
    note(got.r.status === HttpStatus.OK, '6c. and one it matches admits',
         got.r.status);
    setRel('fedSubjectPattern', '');
    addRel('fedSubjectGroup', 'fsp-partners');
    got = await signIn(ALICE, {});
    note(got.r.status === HttpStatus.FORBIDDEN && /fedSubjectGroup/.test(got.r
      .text),
         '6d. a group rule refuses somebody outside the group', got.r.status);
    removeRel('fedSubjectGroup', 'fsp-partners');

    // =======================================================================
    // 7. UNLINKING ENDS THE PARTNER'S SESSIONS
    // =======================================================================
    got = await signIn(ALICE, {});
    const before = fedSessionsOf(ALICE).length;
    const unlinked = unlinkAs(ALICE, aliceLink);
    await wait(200);
    const after = fedSessionsOf(ALICE).length;
    note(before >= 1 && unlinked.ok && after === 0 &&
         attr(entryOf(ALICE), 'federationLink').length === 0,
         '7a. an unlink through the API action ends every session that ' +
         'partner signed the person in to', before + ' -> ' + after);
    got = await signIn(ALICE, { link: 'stop' });
    note(got.trail.linkScreens === 1,
         '7b. and the next sign-in is treated as unlinked again');

    // =======================================================================
    // 8. SCIM CARRIES THE LINK
    // =======================================================================
    const SCIMMER = 'fsp-scim-' + MODE;
    makePerson(SCIMMER, '');
    const scimAuth = { authorization: 'Basic ' +
      Buffer.from(SCIMMER + ':' + PASSWORD).toString('base64') };
    const IVY = 'fsp-ivy-' + MODE;
    const ivySub = partnerSubjectOf(IVY);
    const EXT = 'urn:ietf:params:scim:schemas:extension:iya-sts:2.0:User';
    // name and emails: the attribute policy (#396), in product mode — on
    // the create and on every PUT, which replaces the whole resource.
    const ivyNames = { name: { givenName: 'Ivy', familyName: IVY },
                       emails: [{ value: IVY + '@sp.example',
                                  type: 'work' }] };
    const scimBody = Object.assign({
      schemas: ['urn:ietf:params:scim:schemas:core:2.0:User', EXT],
      userName: IVY }, ivyNames);
    scimBody[EXT] = { federationLinks: [{ relationship: REL,
                                          subject: ivySub }] };
    jar = {};
    let scim = await request('POST', '/realm/' + SP + '/scim/v2/Users', {
      headers: scimAuth, json: scimBody });
    note(scim.status === HttpStatus.CREATED &&
         JSON.stringify(attr(entryOf(IVY), 'federationLink')) ===
           JSON.stringify([REL + ' ' + ISSUER + ' ' + ivySub]) &&
         JSON.stringify(scim.json[EXT + ':federationLinks'] ||
                        (scim.json[EXT] || {}).federationLinks || []) !==
           '[]',
         '8a. a person created over SCIM with the iya-sts extension carries ' +
         'the link, and the resource returns it',
         scim.status + ' ' + scim.text.slice(0, 300));
    setRel('fedSubjectPolicy', 'pre-linked');
    got = await signIn(IVY, {});
    note(got.r.status === HttpStatus.OK,
         '8b. and a pre-linked relationship signs ' +
         'them in', got.r.status + ' ' + got.r.text.slice(0, 200));
    const bad = { schemas: scimBody.schemas, userName: 'fsp-bad-' + MODE,
                  name: { givenName: 'Bad', familyName: 'fsp-bad-' + MODE },
                  emails: [{ value: 'fsp-bad-' + MODE + '@sp.example',
                             type: 'work' }] };
    bad[EXT] = { federationLinks: [{ relationship: 'no-such-rel',
                                     subject: 'x' }] };
    jar = {};
    scim = await request('POST', '/realm/' + SP + '/scim/v2/Users', {
      headers: scimAuth, json: bad });
    note(scim.status === HttpStatus.BAD_REQUEST && !entryOf('fsp-bad-' + MODE),
         '8c. a link through no relationship is refused 400 and creates ' +
         'nobody', scim.status + ' ' + scim.text.slice(0, 200));
    const ivyId = attr(entryOf(IVY), 'entryUUID')[0];
    const put = Object.assign({ schemas: scimBody.schemas, userName: IVY },
                              ivyNames);
    // The name the entry holds NOW, sent back unchanged: the sign-in in 8b
    // may have rewritten cn and sn, which are protected fields (#2971) this
    // SCIM caller may not change, and this step is about the links.
    put.name = Object.assign({}, ivyNames.name, {
      formatted: (attr(entryOf(IVY), 'cn') || [])[0],
      familyName: (attr(entryOf(IVY), 'sn') || [])[0] || IVY });
    put[EXT] = { federationLinks: [] };
    const sessionsBefore = fedSessionsOf(IVY).length;
    jar = {};
    scim = await request('PUT', '/realm/' + SP + '/scim/v2/Users/' + ivyId, {
      headers: scimAuth, json: put });
    await wait(200);
    note(scim.status === HttpStatus.OK &&
         attr(entryOf(IVY), 'federationLink').length === 0 &&
         sessionsBefore >= 1 && fedSessionsOf(IVY).length === 0,
         '8d. a SCIM PUT with no links removes the link and ends the ' +
         'partner\'s sessions', scim.status + ' ' + sessionsBefore);
    setRel('fedSubjectPolicy', '');

    // =======================================================================
    // 9. THE VIEWS THE CONSOLE AND /admin-api READ
    // =======================================================================
    const frankView = inSp(function () {
      return views.userDetailJson({ query: {} }, FRANK);
    });
    note(frankView && frankView.json.federationLinks.length === 1 &&
         frankView.json.federationLinks[0].relationship === REL &&
         frankView.json.federationLinksPaging,
         '9a. the person view lists their links, paged',
         JSON.stringify(frankView && frankView.json.federationLinks));
    const relView = inSp(function () {
      return views.federationDetailJson({ query: {}, headers: {},
        protocol: 'http', get: function () { return '127.0.0.1'; } }, REL);
    });
    note(relView.json.links.some(function (one) {
      return one.username === FRANK;
    }) && relView.json.linksPaging,
         '9b. the relationship view lists who is linked through it, paged');
    note(typeof fedSp.subjectDecision === 'function',
         '9c. subjectDecision() is exported for the tests');

    server.close();
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    findings.push({ ok: false, what: '[' + MODE + '] the child ran to the ' +
                                     'end', detail: e && e.stack });
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

function runMode(t, modeName) {
  log.debug("Entering runMode(). " + modeName);
  const out = path.join(os.tmpdir(), 'federation-subject-policy-' +
                        process.pid + '-' + modeName + '-' +
                        require('crypto').randomBytes(8).toString('hex') +
                        '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  // federation_provisioning.js's reason: the partner's first JWKS is slow
  // under coverage.
  if (process.env.NODE_V8_COVERAGE) {
    clean.STS_FEDERATION_OUTBOUND_TIMEOUT_MS = '60000';
  }
  const result = childProcess.spawnSync(process.execPath,
    ['-e', 'const HttpStatus = require(' +
      JSON.stringify(require('path').join(__dirname, '..',
        'common', 'http_status')) +
      ');\n(' + childMain.toString() + ')()'], {
      env: Object.assign(clean, {
        STS_SECURITY_FILE_ROOTS: os.tmpdir(),
        LOG_LEVEL: 'fatal', FSP_ROOT: ROOT,
                                  FSP_OUT: out, FSP_MODE: modeName }),
      encoding: 'utf8', timeout: 300000, cwd: ROOT
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in runMode(): " + ((e && e.message) || e));
    findings = null;
  }
  try {
    fs.unlinkSync(out);
  } catch (e) {
    log.debug("Caught in runMode(): " + ((e && e.message) || e));
  }
  if (t.check(Array.isArray(findings), '[' + modeName + '] the child ' +
              'process reported',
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
  name: 'federation_subject_policy',
  describe: 'which people a federation partner may assert (#109), in ' +
            'development and product: link-at-first-sign-in with a password, ' +
            'a wrong one, a second factor and a cancel, nothing written ' +
            'before the link, pre-linked, jit-namespaced, any-existing ' +
            'refused in product, the rules, the administrator refusal and ' +
            'its override, an unlink ending sessions, and the link set ' +
            'through the admin action and SCIM',
  run: run
};
