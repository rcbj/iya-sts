// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
// File: tests/withdrawn_doors.js
// ===========================================================================
// THE DOORS THAT VERIFY A TOKEN THEMSELVES ASK WHETHER ITS CLIENT'S TOKENS
// ENDED (#3426).
//
// `tests/withdrawn_registrations.js` holds the resource servers that go
// through `dpop.presentedAccessToken()`. These doors read a token without
// it, so each asks the same question itself, or through
// `common/token_standing.ts`. In a CHILD PROCESS with the whole stack on an
// ephemeral port, development mode, the default realm; each client is an
// application entry made here, deleted, and made again under the same name,
// so a token from before the deletion is refused and one issued since is not:
//
//   D1. `/admin-api` with a client's own client_credentials token (the
//       client a member of ADMIN_READ);
//   D2. `/account-api` with a person's token of a deleted client, and the
//       question `/report-api` and Envoy's external authorization ask
//       (`TokenStanding.refusal()`);
//   D3. AuthZEN's token door (`authzen.callerAuthentication` bearer);
//   D4. the remote PEP's token door;
//   D5. an ID Token with several audiences and no `azp` ends when ANY of
//       them has ended;
//   D6. the slot unfilled: in product a token is refused (STS-OAUTH-1062),
//       in development nothing is, and the stack does not start without it.
//   D7. a token or an AuthZEN approval judged by `iat` in the second its
//       client was made again counts as before the end, unless the
//       register or `approved_at` says the millisecond;
//   D8. at `applications.tokenEndsMax` a registration a client makes for
//       itself is refused (STS-REG-0386), and a withdrawal and a deletion
//       are not.
//   D9. an identity assertion (an ID-JAG) is not issued from an ID Token
//       issued before its client's entry was deleted.
//   D10. one issued before is refused where it is redeemed
//       (`AgentPlatformGrant.notEnded()`, which `validated()` asks).
//   D11. what is issued from another client's token ends with that client
//       (`oauth-oidc/token_origins.ts`): at a door, an identity assertion
//       that carries it, and a GNAP grant made from an ID Token.
// ===========================================================================

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');
const bunyan = require('bunyan');

const log = bunyan.createLogger({ name: 'withdrawn_doors',
  level: process.env.STS_LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');
// The child's table of status codes (`spawn()` puts it in the program).
const HttpStatus = require('../common/http_status');

// The child's program: data, run by `node -e`.
function childMain() {
  const ROOT_DIR = process.env.WD_ROOT;
  const OUT = process.env.WD_OUT;
  const http = require('http');
  const findings = [];
  const note = function (ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
      detail: typeof detail === 'string' ? detail : JSON.stringify(detail) });
  };
  const errorCodes = require(ROOT_DIR + '/common/error_codes');
  let marks = [];
  const mark = errorCodes.mark;
  errorCodes.mark = function (res, code) {
    marks.push(code);
    return mark.apply(errorCodes, arguments);
  };
  const call = function (port, method, at, token, body) {
    marks = [];
    return new Promise(function (resolve, reject) {
      const text = body === undefined ? null : JSON.stringify(body);
      const headers = { accept: 'application/json' };
      if (token) {
        headers.authorization = 'Bearer ' + token;
      }
      if (text) {
        headers['content-type'] = 'application/json';
        headers['content-length'] = Buffer.byteLength(text);
      }
      const req = http.request({ host: '127.0.0.1', port: port, path: at,
        method: method, headers: headers }, function (res) {
        let raw = '';
        res.on('data', function (d) {
          raw += d;
        });
        res.on('end', function () {
          resolve({ status: res.statusCode, text: raw,
                    codes: marks.slice() });
        });
      });
      req.on('error', reject);
      req.end(text || undefined);
    });
  };
  const brief = function (r) {
    return r.status + ' [' + r.codes.join(',') + '] ' +
      r.text.replace(/\s+/g, ' ').slice(0, 140);
  };

  (async function () {
    require(ROOT_DIR + '/common/protocol_stack');
    const app = require(ROOT_DIR + '/common/app');
    const config = require(ROOT_DIR + '/common/config');
    const realms = require(ROOT_DIR + '/common/realms');
    const rbac = require(ROOT_DIR + '/admin-ui/admin_rbac');
    const oauth2 = require(ROOT_DIR + '/oauth-oidc/oauth2');
    const dpop = require(ROOT_DIR + '/oauth-oidc/dpop');
    const ldap = require(ROOT_DIR + '/ldap/ldap_server');
    const helpers = require(ROOT_DIR + '/common/helpers');
    const applications = require(ROOT_DIR + '/common/applications');
    const adminActions = require(ROOT_DIR + '/admin-core/admin_actions');
    const TokenStanding = require(ROOT_DIR + '/common/token_standing');

    const stamp = String(process.pid);
    const inDefault = function (fn) {
      return realms.run(realms.DEFAULT_REALM, fn);
    };
    const server = http.createServer(app);
    await new Promise(function (r) {
      server.listen(0, '127.0.0.1', r);
    });
    const port = server.address().port;
    const base = 'http://127.0.0.1:' + port;
    const stats = require(ROOT_DIR + '/common/admin_stats');
    const make = function (id, fields) {
      return inDefault(function () {
        const made = applications.createApplication({ identifier: id,
          protocols: ['oauth2'],
          fields: Object.assign({ oauthClientId: id }, fields || {}) });
        return !!made && made.ok !== false;
      });
    };
    const drop = function (id) {
      return inDefault(function () {
        const gone = applications.deleteApplication(id);
        return !!gone && gone.ok !== false;
      });
    };
    // An entry deleted and made again under the same name.
    const again = function (id, fields) {
      return drop(id) && make(id, fields);
    };
    // The deletion's own revocation taken back, so what refuses the token
    // is the check at use (the act's walk is bounded, and reaches only what
    // this cell minted).
    const unrevoke = function (token) {
      return inDefault(function () {
        const jti = String(helpers.verifyOwnJws(token).jti || '');
        stats.restore(jti);
        return !!jti && !stats.isRevoked(jti);
      });
    };
    const mint = function (claims) {
      return inDefault(function () {
        return oauth2.accessTokenAsync(base, claims);
      });
    };
    const claimsOf = function (token) {
      return JSON.parse(Buffer.from(String(token).split('.')[1], 'base64url')
        .toString('utf8'));
    };

    // --- D1. /admin-api, a client's own client_credentials token ---------
    const MACHINE = 'wd-machine-' + stamp;
    const member = function () {
      return inDefault(function () {
        const r = adminActions.rolesAction({ action: 'add-member',
          role: 'ADMIN_READ', kind: 'application', member: MACHINE },
          { actor: 'test', via: 'test' });
        return !!r && r.ok !== false;
      });
    };
    const machineToken = function () {
      return mint({ audience: base + '/admin-api', scope: 'admin:read',
                    client_id: MACHINE, sub: MACHINE });
    };
    const READ = '/admin-api/groups?per=1';
    const SCOPED = {
      oauthDelegatedPermission: ['urn:sts:admin-api:admin:read'] };
    const machineMade = make(MACHINE, SCOPED) && member();
    const oldMachine = await machineToken();
    const machineBefore = await call(port, 'GET', READ, oldMachine);
    const machineAgain = again(MACHINE, SCOPED) && member() &&
      unrevoke(oldMachine);
    const machineAfter = await call(port, 'GET', READ, oldMachine);
    const machineNow = await call(port, 'GET', READ, await machineToken());
    note(machineMade && machineAgain &&
         machineBefore.status === HttpStatus.OK &&
         machineAfter.status === HttpStatus.UNAUTHORIZED &&
         machineAfter.codes.indexOf('STS-API-0122') >= 0 &&
         machineNow.status === HttpStatus.OK,
         'D1. /admin-api refuses a client_credentials token issued before ' +
         'its client\'s entry was deleted, once the client is made again, ' +
         'and takes one issued since',
         [machineMade, machineAgain, brief(machineBefore),
          brief(machineAfter), brief(machineNow)]);

    // --- D2. /account-api, and the question the other doors ask ----------
    const PERSON = 'wd-person-' + stamp;
    inDefault(function () {
      ldap.createUser(PERSON, { invent: false });
      rbac.grant(PERSON, 'read', { via: 'test' });
    });
    const PORTAL = 'wd-portal-' + stamp;
    const portalMade = make(PORTAL);
    const personToken = await mint({ audience: base + '/account-api',
      scope: 'account:manage', client_id: PORTAL, username: PERSON,
      sub: helpers.subjectForName(PERSON) });
    const accountBefore = await call(port, 'GET', '/account-api/me',
                                     personToken);
    const standingBefore = TokenStanding.refusal(claimsOf(personToken), '');
    const portalAgain = again(PORTAL) && unrevoke(personToken);
    const accountAfter = await call(port, 'GET', '/account-api/me',
                                    personToken);
    const standingAfter = TokenStanding.refusal(claimsOf(personToken), '');
    note(portalMade && portalAgain &&
         accountBefore.codes.indexOf('STS-ACCOUNT-0007') < 0 &&
         accountAfter.status === HttpStatus.UNAUTHORIZED &&
         accountAfter.codes.indexOf('STS-ACCOUNT-0007') >= 0,
         'D2. /account-api refuses a token issued before its client\'s entry ' +
         'was deleted', [portalMade, portalAgain, brief(accountBefore),
                         brief(accountAfter)]);
    note(standingBefore === '' && standingAfter === 'revoked',
         'D2. and so does the question /report-api and Envoy\'s external ' +
         'authorization ask (TokenStanding.refusal())',
         [standingBefore, standingAfter]);

    // --- D3. AuthZEN's token door -----------------------------------------
    inDefault(function () {
      config.setOverride('authzen.callerAuthentication', 'bearer');
    });
    const ASKER = 'wd-asker-' + stamp;
    const askerMade = make(ASKER);
    const askerToken = await mint({ audience: base + '/access/v1',
      scope: 'authzen:evaluate', client_id: ASKER, sub: ASKER });
    const QUESTION = { subject: { type: 'user', id: PERSON },
                       resource: { type: 'document', id: 'wd-1' },
                       action: { name: 'read' } };
    const askedBefore = await call(port, 'POST', '/access/v1/evaluation',
                                   askerToken, QUESTION);
    const askerAgain = again(ASKER) && unrevoke(askerToken);
    const askedAfter = await call(port, 'POST', '/access/v1/evaluation',
                                  askerToken, QUESTION);
    inDefault(function () {
      config.setOverride('authzen.callerAuthentication', 'mtls');
    });
    note(askerMade && askerAgain &&
         askedBefore.codes.indexOf('STS-OAUTH-1060') < 0 &&
         askedAfter.status === HttpStatus.UNAUTHORIZED &&
         askedAfter.codes.indexOf('STS-OAUTH-1060') >= 0,
         'D3. AuthZEN\'s token door refuses a token issued before its ' +
         'client\'s entry was deleted',
         [askerMade, askerAgain, brief(askedBefore), brief(askedAfter)]);

    // --- D4. the remote PEP's token door -----------------------------------
    const PEP = 'wd-pep-' + stamp;
    const pepMade = make(PEP);
    const pepToken = await mint({ audience: base + '/xacml/pep',
      scope: 'xacml:pep', client_id: PEP, sub: PEP });
    const pepBefore = await call(port, 'GET', '/xacml/pep/policies',
                                 pepToken);
    const pepAgain = again(PEP) && unrevoke(pepToken);
    const pepAfter = await call(port, 'GET', '/xacml/pep/policies',
                                pepToken);
    note(pepMade && pepAgain &&
         pepBefore.codes.indexOf('STS-XACML-0294') >= 0 &&
         pepAfter.status === HttpStatus.UNAUTHORIZED &&
         pepAfter.codes.indexOf('STS-XACML-0291') >= 0,
         'D4. the remote PEP\'s token door refuses a token issued before its ' +
         'client\'s entry was deleted, before it asks whose client it is',
         [pepMade, pepAgain, brief(pepBefore), brief(pepAfter)]);

    // --- D5. an ID Token for several audiences and no azp ------------------
    const ONE = 'wd-one-' + stamp;
    const TWO = 'wd-two-' + stamp;
    const both = make(ONE) && make(TWO);
    const idToken = { iss: base, sub: helpers.subjectForName(PERSON),
                      aud: [ONE, TWO], iat: Math.floor(Date.now() / 1000) };
    const idBefore = inDefault(function () {
      return dpop.endedTokenCode(idToken, 'id_token');
    });
    const twoAgain = again(TWO);
    const idAfter = inDefault(function () {
      return dpop.endedTokenCode(idToken, 'id_token');
    });
    const oneOnly = inDefault(function () {
      return dpop.endedTokenCode(Object.assign({}, idToken, { aud: [ONE] }),
                                 'id_token');
    });
    note(both && twoAgain && idBefore === '' &&
         idAfter === 'STS-OAUTH-1060' && oneOnly === '',
         'D5. an ID Token for several audiences and no azp ends when any of ' +
         'them has ended', [both, twoAgain, idBefore, idAfter, oneOnly]);

    // --- D7. within the second a name registered again in ----------------
    // The instant the entry was made again, found from the record of the
    // end itself: before it, a token is ended, from it on, it is not.
    const againAt = function (id, near) {
      let lo = near - 60000;
      let hi = near + 1;
      while (hi - lo > 1) {
        const mid = Math.floor((lo + hi) / 2);
        if (inDefault(function () {
          return applications.tokensEnded(id, mid);
        })) {
          lo = mid;
        } else {
          hi = mid;
        }
      }
      return hi;
    };
    const SECOND = 'wd-second-' + stamp;
    const secondMade = make(SECOND) && again(SECOND);
    const reAt = againAt(SECOND, Date.now());
    const inSecond = Math.floor(reAt / 1000);
    const AccessRequests = require(ROOT_DIR +
      '/authzen/authzen_access_request').AccessRequests;
    const requests = new AccessRequests(AccessRequests.defaultDeps());
    const endedApproval = function (claims) {
      return inDefault(function () {
        return requests.applicationEnded(Object.assign({
          application: SECOND, iat: inSecond }, claims));
      });
    };
    const bareSecond = endedApproval({});
    const approvedSince = endedApproval({
      approved_at: new Date(reAt).toISOString() });
    const approvedBefore = endedApproval({
      approved_at: new Date(reAt - 1).toISOString() });
    note(secondMade && bareSecond === true && approvedSince === false &&
         approvedBefore === true,
         'D7. an AuthZEN binding token or approval state signed in the ' +
         'second its application was made again counts as before the end, ' +
         'unless approved_at says it came after',
         [secondMade, reAt, bareSecond, approvedSince, approvedBefore]);
    const OAuth2Server = oauth2.OAuth2Server;
    // Asked of a tree without it too, so the row says so and the rows after
    // it still run.
    const preciseOf = function (claims) {
      return typeof OAuth2Server.endedPreciseOf === 'function'
        ? OAuth2Server.endedPreciseOf(claims, stats) : undefined;
    };
    const fromIat = { client_id: SECOND, iat: inSecond,
                      jti: 'wd-unheld-' + stamp };
    const refreshEnded = inDefault(function () {
      return applications.tokensEnded(SECOND,
        OAuth2Server.endedInstantOf(fromIat), preciseOf(fromIat));
    });
    const granted = inDefault(function () {
      const claims = Object.assign({}, fromIat, { grant_at: reAt });
      return applications.tokensEnded(SECOND,
        OAuth2Server.endedInstantOf(claims), preciseOf(claims));
    });
    note(refreshEnded === true && granted === false &&
         typeof preciseOf(fromIat) === 'function' &&
         preciseOf({ grant_at: reAt }) === undefined,
         'D7. a token judged by iat in that second, and not in the register, ' +
         'counts as before the end at every door that asks',
         [refreshEnded, granted]);

    // --- D8. the bound on the records of ends -----------------------------
    const register = function () {
      return new Promise(function (resolve, reject) {
        const text = JSON.stringify({ client_name: 'wd',
          redirect_uris: ['https://wd.example/cb'] });
        marks = [];
        const req = http.request({ host: '127.0.0.1', port: port,
          path: '/oauth2/register', method: 'POST',
          headers: { 'content-type': 'application/json',
                     'content-length': Buffer.byteLength(text) } },
        function (res) {
          let raw = '';
          res.on('data', function (d) {
            raw += d;
          });
          res.on('end', function () {
            resolve({ status: res.statusCode, text: raw,
                      codes: marks.slice() });
          });
        });
        req.on('error', reject);
        req.end(text);
      });
    };
    const kept = await register();
    const keptDoc = kept.status === HttpStatus.CREATED
      ? JSON.parse(kept.text) : {};
    config.setOverride('applications.tokenEndsMax', 1);
    const full = await register();
    const federated = await inDefault(function () {
      return oauth2.registerFederatedClient({ protocol: 'http',
        headers: { host: '127.0.0.1:' + port },
        get: function (name) {
          return name.toLowerCase() === 'host' ? '127.0.0.1:' + port : '';
        } }, 'https://wd-rp-' + stamp + '.example',
      { redirect_uris: ['https://wd-rp-' + stamp + '.example/cb'],
        client_name: 'wd' },
      { type: 'automatic', trustAnchor: base,
        expiresAt: Math.floor(Date.now() / 1000) + 600 });
    });
    const withdrawn = await new Promise(function (resolve, reject) {
      const at = new URL(String(keptDoc.registration_client_uri ||
                                base + '/oauth2/register/none'));
      const req = http.request({ host: '127.0.0.1', port: port,
        path: at.pathname, method: 'DELETE', headers: {
          authorization: 'Bearer ' +
            String(keptDoc.registration_access_token || '') } },
      function (res) {
        res.resume();
        res.on('end', function () {
          resolve(res.statusCode);
        });
      });
      req.on('error', reject);
      req.end();
    });
    const FULL = 'wd-full-' + stamp;
    const deletedAtCap = make(FULL) && drop(FULL);
    config.setOverride('applications.tokenEndsMax', 100000000);
    const room = await register();
    note(kept.status === HttpStatus.CREATED &&
         full.status === HttpStatus.SERVICE_UNAVAILABLE &&
         /temporarily_unavailable/.test(full.text) &&
         full.codes.indexOf('STS-REG-0386') >= 0 &&
         federated && federated.ok === false &&
         federated.code === 'STS-REG-0386' &&
         federated.error === 'temporarily_unavailable' &&
         withdrawn === 204 && deletedAtCap &&
         room.status === HttpStatus.CREATED,
         'D8. at applications.tokenEndsMax a registration a client makes ' +
         'for itself is refused, through RFC 7591 and an OpenID Federation, ' +
         'and a withdrawal and a deletion are not',
         [brief(kept), brief(full), federated, withdrawn, deletedAtCap,
          brief(room)]);

    // --- D9. an identity assertion issued from an ID Token ---------------
    const JAG = 'wd-jag-' + stamp;
    const IdentityAssertionIssue = require(ROOT_DIR +
      '/oauth-oidc/identity_assertion_issue');
    const jagIdToken = function () {
      return inDefault(function () {
        const now = Math.floor(Date.now() / 1000);
        // A person of this realm: an assertion names one it can tell the
        // other server of.
        return helpers.signJwt({ iss: base,
          sub: helpers.subjectForName(PERSON),
          aud: [JAG], azp: JAG, jti: helpers.randomId(8), iat: now,
          exp: now + 300 }, { client_id: JAG });
      });
    };
    const jag = function (token) {
      return inDefault(function () {
        // The token endpoint's own questions, asked as it asks them.
        const oauth2 = require(ROOT_DIR + '/oauth-oidc/oauth2');
        return IdentityAssertionIssue.issue({ profileId: 'default',
          issuer: base, clientId: JAG, clientAuthenticated: true,
          audiences: ['https://wd-ras.example'],
          permittedAudiences: applications.identityAssertionAudiencesOf(JAG),
          subjectToken: token,
          subjectTokenType: 'urn:ietf:params:oauth:token-type:id_token',
          tokenKind: function (presented, claims) {
            return oauth2.ownTokenKind(presented, claims);
          },
          boundIdTokenRefusal: function (claims) {
            return oauth2.boundIdTokenRefusal(claims, '');
          } });
      });
    };
    // The authorization server the assertion is for is one the client's
    // own entry lists (`oauthIdentityAssertionAudience`), which the token
    // endpoint passes to issue() as `permittedAudiences`.
    const JAG_AUDIENCE = { oauthIdentityAssertionAudience:
      'https://wd-ras.example' };
    const jagMade = make(JAG, JAG_AUDIENCE);
    const jagOld = jagIdToken();
    const jagBefore = jag(jagOld);
    const jagAgain = again(JAG, JAG_AUDIENCE);
    const jagAfter = jag(jagOld);
    await new Promise(function (r) {
      setTimeout(r, 1100);
    });
    const jagNow = jag(jagIdToken());
    // --- D10. and the assertion issued before is not redeemed after ------
    const AgentPlatformGrant = require(ROOT_DIR +
      '/oauth-oidc/agent_platform_grant');
    const redeemedCode = function (assertion) {
      return inDefault(function () {
        const claims = JSON.parse(Buffer.from(String(assertion).split('.')[1],
          'base64url').toString('utf8'));
        try {
          AgentPlatformGrant.notEnded({ assertion: assertion }, claims);
          return '';
        } catch (e) {
          return String((e && e.code) || e);
        }
      });
    };
    // A refused issuance is a failed check, and not a crash here.
    const redeemedOf = function (made) {
      return made.ok === true ? redeemedCode(made.response.access_token)
        : 'not issued: ' + made.code;
    };
    const oldRedeemed = redeemedOf(jagBefore);
    const newRedeemed = redeemedOf(jagNow);
    const foreign = inDefault(function () {
      const now = Math.floor(Date.now() / 1000);
      return helpers.signJwtAs({ iss: 'https://wd-foreign.example',
        sub: 'wd-jag-person', client_id: JAG, iat: now - 3600,
        exp: now + 300 }, 'HS256', 'wd-foreign-secret-' + stamp +
        '-0123456789abcdef');
    });
    const foreignRedeemed = redeemedCode(foreign);
    const validatedAsks =
      /verified\(input, platform\);\s*const own = AgentPlatformGrant\.notEnded\(/
        .test(require('fs').readFileSync(ROOT_DIR +
          '/oauth-oidc/agent_platform_grant.js', 'utf8'));
    note(oldRedeemed === 'STS-OAUTH-1060' && newRedeemed === '' &&
         foreignRedeemed === '' && validatedAsks,
         'D10. an identity assertion this realm issued before its client\'s ' +
         'entry was deleted is refused at redemption after the client is ' +
         'made again, one issued since is not, and another issuer\'s is ' +
         'not asked about',
         [oldRedeemed, newRedeemed, foreignRedeemed, validatedAsks]);
    note(jagMade && jagAgain && jagBefore.ok === true &&
         jagAfter.ok === false && jagAfter.code === 'STS-OAUTH-1060' &&
         jagNow.ok === true,
         'D9. an identity assertion is not issued from an ID Token issued ' +
         'before its client\'s entry was deleted, and is from one issued ' +
         'since', [jagMade, jagAgain, jagBefore.ok, jagAfter, jagNow.ok]);

    // --- D11. what is issued from another client's token ends with it ----
    // (rcbj, 2026-12-28): `sts_origin_clients`, asked at every door.
    const TokenOrigins = require(ROOT_DIR + '/oauth-oidc/token_origins');
    const merged = TokenOrigins.from([
      { origins: [{ client_id: 'wd-x', at: 5 }] },
      { origins: [{ client_id: 'wd-x', at: 3 }, { client_id: 'wd-y', at: 9 }] }
    ], stats);
    const many = [];
    for (let i = 0; i < 17; i += 1) {
      many.push({ client_id: 'wd-many-' + i, at: 1 });
    }
    const overCap = TokenOrigins.from([{ origins: many }], stats);
    note(JSON.stringify(merged) === JSON.stringify([
      { client_id: 'wd-x', at: 3 }, { client_id: 'wd-y', at: 9 }]) &&
         overCap === null,
         'D11. a client listed twice keeps its earlier instant, and a list ' +
         'past the cap is refused rather than cut', [merged, overCap]);
    const ORIGIN = 'wd-origin-' + stamp;
    const originMade = make(ORIGIN);
    const beforeEnd = Date.now();
    const fromOrigin = function (at) {
      return [{ client_id: ORIGIN, at: at }];
    };
    const jagFrom = function (at) {
      const idToken = inDefault(function () {
        const now = Math.floor(Date.now() / 1000);
        // A person of this realm, as D9's.
        const claims = { iss: base, sub: helpers.subjectForName(PERSON),
                         aud: [JAG], azp: JAG, jti: helpers.randomId(8),
                         iat: now, exp: now + 300 };
        TokenOrigins.stamp(claims, fromOrigin(at));
        return helpers.signJwt(claims, { client_id: JAG });
      });
      const issued = jag(idToken);
      const assertion = issued.ok ? issued.response.access_token : '';
      return { ok: issued.ok, code: issued.code || '', assertion: assertion,
               carried: assertion ? TokenOrigins.of(claimsOf(assertion))
                                  : null };
    };
    // Issued while the client it descends from stands.
    const jagPre = jagFrom(beforeEnd);
    const originAgain = again(ORIGIN);
    await new Promise(function (r) {
      setTimeout(r, 20);
    });
    const sinceAgain = Date.now();
    const nowSec = Math.floor(Date.now() / 1000);
    const atDoor = function (at) {
      return inDefault(function () {
        return dpop.endedTokenCode({ client_id: JAG, iat: nowSec,
          sts_origin_clients: fromOrigin(at) });
      });
    };
    const doorOld = atDoor(beforeEnd);
    const doorNew = atDoor(sinceAgain);
    note(originMade && originAgain && doorOld === 'STS-OAUTH-1060' &&
         doorNew === '',
         'D11. a token that descends from a client issued before that ' +
         'client\'s entry was deleted is refused at a door, and one from ' +
         'a token of the entry made again is not', [doorOld, doorNew]);
    const jagPreRedeemed = jagPre.assertion ? redeemedCode(jagPre.assertion)
                                            : 'none';
    const jagRefused = jagFrom(beforeEnd);
    const jagNewOrigin = jagFrom(sinceAgain);
    const jagNewRedeemed = jagNewOrigin.assertion
      ? redeemedCode(jagNewOrigin.assertion) : 'none';
    note(jagPre.ok && Array.isArray(jagPre.carried) &&
         jagPre.carried[0].client_id === ORIGIN &&
         jagPreRedeemed === 'STS-OAUTH-1060' && jagRefused.ok === false &&
         jagRefused.code === 'STS-OAUTH-1060' && jagNewOrigin.ok &&
         jagNewRedeemed === '',
         'D11. an identity assertion carries the clients its subject_token ' +
         'descends from, is refused at redemption when one of them ended ' +
         'since, and is not issued from a subject_token that descends ' +
         'from one before its end', [jagPre.ok, jagPre.carried,
           jagPreRedeemed, jagRefused.code, jagNewOrigin.ok,
           jagNewRedeemed]);
    const gnapStore = require(ROOT_DIR + '/gnap/gnap_store');
    const gnapRevocation = require(ROOT_DIR + '/gnap/gnap_revocation');
    const gnapCode = function (at) {
      return inDefault(function () {
        const grant = gnapStore.newGrant({ client: { identifier: JAG,
          classInstance: true }, sts_origin_clients: fromOrigin(at) });
        const problem = gnapRevocation.tokenProblem({ grantId: grant.id });
        return problem ? problem.code : '';
      });
    };
    const gnapOld = gnapCode(beforeEnd);
    const gnapNew = gnapCode(sinceAgain);
    note(gnapOld === 'STS-OAUTH-1060' && gnapNew === '',
         'D11. a GNAP grant made from an ID Token that descends from a ' +
         'client ends with that client', [gnapOld, gnapNew]);

    // --- D12. nothing beneath the protocol layer names the list -----------
    // (#3426): a claim set, a resource server or an assertion carrying
    // `sts_oc` or `sts_origin_clients` copied from another token does not
    // replace what this token was stamped with, a token carrying both forms
    // is read as ended, and a sealed list and a refresh token never open as
    // each other.
    const refreshCrypto = require(ROOT_DIR +
      '/oauth-oidc/refresh_token_crypto');
    const sealedFrom = function (list) {
      return inDefault(function () {
        config.setOverride('oauth2.sealOriginClients', true);
        try {
          const p = {};
          TokenOrigins.stamp(p, list);
          return String(p.sts_oc || '');
        } finally {
          config.clearOverride('oauth2.sealOriginClients');
        }
      });
    };
    const CLEAN = 'wd-clean-' + stamp;
    const cleanList = [{ client_id: CLEAN, at: Date.now() }];
    const cleanSealed = sealedFrom(cleanList);
    const lowerLayer = { sts_oc: cleanSealed, sts_origin_clients: cleanList };
    const mintedWith = async function (sealed) {
      if (sealed) {
        config.setOverride('oauth2.sealOriginClients', true);
      }
      try {
        const token = await mint({ audience: base + '/wd-d12',
          scope: '', client_id: JAG, sub: 'urn:sts:client:' + JAG,
          origin_clients: fromOrigin(beforeEnd),
          assertionClaims: Object.assign({}, lowerLayer) });
        return claimsOf(token);
      } finally {
        config.clearOverride('oauth2.sealOriginClients');
      }
    };
    const plainMinted = await mintedWith(false);
    const sealedMinted = await mintedWith(true);
    const listOf = function (claims) {
      return inDefault(function () {
        return TokenOrigins.of(claims).map(function (one) {
          return one.client_id;
        }).join(',');
      });
    };
    const endedOf = function (claims) {
      return inDefault(function () {
        return dpop.endedTokenCode(Object.assign({ client_id: JAG,
          iat: nowSec }, claims));
      });
    };
    note(plainMinted.sts_oc === undefined &&
         listOf(plainMinted) === ORIGIN &&
         endedOf(plainMinted) === 'STS-OAUTH-1060' &&
         sealedMinted.sts_origin_clients === undefined &&
         typeof sealedMinted.sts_oc === 'string' &&
         sealedMinted.sts_oc !== cleanSealed &&
         listOf(sealedMinted) === ORIGIN &&
         endedOf(sealedMinted) === 'STS-OAUTH-1060',
         'D12. an sts_oc or sts_origin_clients an assertion carries onto an ' +
         'access token does not replace the list it was stamped with, ' +
         'plain or sealed, and the token still ends with its client',
         [Object.keys(plainMinted), listOf(plainMinted),
          endedOf(plainMinted), Object.keys(sealedMinted),
          listOf(sealedMinted), endedOf(sealedMinted)]);
    const keptPlain = { sts_oc: 'copied', other: 1 };
    TokenOrigins.keepStamped(keptPlain, { sts_origin_clients: fromOrigin(1) });
    const keptSealed = { sts_origin_clients: cleanList };
    TokenOrigins.keepStamped(keptSealed, { sts_oc: 'stamped' });
    note(keptPlain.sts_oc === undefined && keptPlain.other === 1 &&
         keptPlain.sts_origin_clients[0].client_id === ORIGIN &&
         keptSealed.sts_origin_clients === undefined &&
         keptSealed.sts_oc === 'stamped',
         'D12. after the layers are merged, the list is the protocol ' +
         'layer\'s form alone (the ID Token is merged the same way)',
         [keptPlain, keptSealed]);
    const bothCodes = [
      endedOf({ sts_oc: cleanSealed }),
      endedOf({ sts_origin_clients: cleanList }),
      endedOf({ sts_oc: cleanSealed, sts_origin_clients: cleanList }),
      endedOf({ sts_oc: '' })];
    note(bothCodes[0] === '' && bothCodes[1] === '' &&
         bothCodes[2] === 'STS-OAUTH-1060' &&
         bothCodes[3] === 'STS-OAUTH-1060',
         'D12. a token carrying both forms of the list is read as ended, ' +
         'and so is an empty sts_oc, while either form alone is not',
         bothCodes);
    const assertionGrant = require(ROOT_DIR + '/oauth-oidc/assertion_grant');
    const samlAssertionGrant = require(ROOT_DIR +
      '/oauth-oidc/saml_assertion_grant');
    const carriedJwt = assertionGrant.extraClaimsFrom({ department: 'x',
      sts_oc: cleanSealed, sts_origin_clients: cleanList });
    const carriedSaml = samlAssertionGrant.extraClaimsFrom({
      department: ['x'], sts_oc: [cleanSealed], sts_origin_clients: [CLEAN] });
    note(JSON.stringify(Object.keys(carriedJwt)) === '["department"]' &&
         JSON.stringify(Object.keys(carriedSaml)) === '["department"]',
         'D12. an RFC 7523 or RFC 7522 assertion\'s other claims never ' +
         'carry either form of the list', [carriedJwt, carriedSaml]);
    const claimSetRefused = inDefault(function () {
      return ['access_token', 'id_token'].map(function (set) {
        return ['sts_oc', 'sts_origin_clients'].map(function (name) {
          const done = stats.setClaimSet(set, [{ name: name, value: 'x' }]);
          return !!done && done.ok === false;
        }).every(Boolean);
      });
    });
    note(claimSetRefused.every(Boolean),
         'D12. a JWT claim set refuses either name of the list',
         claimSetRefused);
    const crossOpened = inDefault(function () {
      const refreshToken = refreshCrypto.seal(helpers.signJwt({ iss: base,
        sub: 'wd-refresh', typ: 'Refresh', iat: nowSec, exp: nowSec + 60 },
        { client_id: JAG }));
      const outcome = function (fn) {
        try {
          fn();
          return 'opened';
        } catch (e) {
          // The refusal is what is asked about.
          helpers.log.debug("Caught in crossOpened(): " +
                            ((e && e.message) || e));
          return 'refused';
        }
      };
      return [
        outcome(function () {
          return refreshCrypto.openValue(refreshToken,
                                         'sts-origin-clients+json');
        }),
        outcome(function () {
          return refreshCrypto.open(cleanSealed);
        }),
        TokenOrigins.unreadable({ sts_oc: refreshToken })];
    });
    note(crossOpened[0] === 'refused' && crossOpened[1] === 'refused' &&
         crossOpened[2] === true,
         'D12. a refresh token does not open as a sealed list, nor a sealed ' +
         'list as a refresh token, and a refresh token as sts_oc is read ' +
         'as ended', crossOpened);
    // --- D13. a name that holds no client is never an entry's (#3426) ----
    const NC_HOLDER = 'wd-nc-holder-' + stamp;
    const ncHolderMade = make(NC_HOLDER);
    const NO_CLIENT = 'urn:sts:oid4vci:anonymous-wallet';
    const noClientRefused = inDefault(function () {
      const asIdentifier = applications.createApplication({
        identifier: NO_CLIENT, protocols: ['oauth2'] });
      const asField = applications.createApplication({
        identifier: 'wd-noclient-' + stamp, protocols: ['oauth2'],
        fields: { oauthClientId: NO_CLIENT } });
      const asEdit = applications.updateApplication(NC_HOLDER, {
        mode: 'add', attribute: 'oauthClientId', value: NO_CLIENT,
        actor: 'wd' });
      const asPrefix = applications.createApplication({
        identifier: 'wd-noclient-p-' + stamp, protocols: ['oauth2'],
        fields: { oauthClientId: 'urn:sts:agent-platform:wd-' + stamp } });
      return [asIdentifier.ok === false, asField.ok === false,
              asField.code || asField.errorCode || '',
              asEdit.ok === false, asPrefix.ok === false];
    });
    note(ncHolderMade && noClientRefused[0] && noClientRefused[1] &&
         noClientRefused[3] && noClientRefused[4],
         'D13. the name a token issued to no client carries is refused as ' +
         'an identifier and as an oauthClientId, at a create and at an ' +
         'edit, and so is an agent platform\'s',
         noClientRefused);

    // --- D6. the slot is filled, as the stack requires ---------------------
    note(dpop.hasEndedCheck() === true,
         'D6. the composition root filled the ended-client slot',
         String(dpop.hasEndedCheck()));

    await new Promise(function (r) {
      server.close(r);
    });
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    note(false, 'the child process ran to the end', e && e.stack);
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

// The slot UNFILLED, in a process that loads `dpop.ts` alone: product
// refuses and development does not.
function unfilledMain() {
  const ROOT_DIR = process.env.WD_ROOT;
  const config = require(ROOT_DIR + '/common/config');
  const dpop = require(ROOT_DIR + '/oauth-oidc/dpop');
  const claims = { client_id: 'wd-anyone', iat: 1 };
  const development = dpop.endedTokenCode(claims);
  config.setOverride('global.mode', 'product');
  const product = dpop.endedTokenCode(claims);
  process.stdout.write('WD-UNFILLED ' + JSON.stringify({
    filled: dpop.hasEndedCheck(),
    development: development, product: product }) + '\n');
  process.exit(0);
}

function spawn(main, out) {
  log.debug("Entering spawn().");
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$|ADMIN_API_)/
        .test(key)) {
      clean[key] = process.env[key];
    }
  });
  const ran = childProcess.spawnSync(process.execPath,
    // The child's program is data, so the table it names is required
    // into it as this file requires it.
    ['-e', 'const HttpStatus = require(' +
      JSON.stringify(path.join(ROOT, 'common', 'http_status')) +
      ');\n(' + main.toString() + ')()'], {
      env: Object.assign(clean, { LOG_LEVEL: 'fatal', STS_LOG_LEVEL: 'fatal',
                                  STS_HOST: '127.0.0.1', LDAP_PORT: '0',
                                  LDAPS_PORT: '0', WD_ROOT: ROOT,
                                  WD_OUT: out || '' }),
      encoding: 'utf8', timeout: 240000, cwd: ROOT,
      maxBuffer: 64 * 1024 * 1024 });
  log.debug("Leaving spawn().");
  return ran;
}

async function run(t) {
  log.debug("Entering run().");
  const out = path.join(os.tmpdir(), 'wd-' + process.pid + '-' + Date.now() +
                        '.json');
  const ran = spawn(childMain, out);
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
  if (t.check(Array.isArray(findings), 'the child process reported its ' +
              'findings', 'exit ' + ran.status + ' ' +
              String(ran.stderr || '').slice(-800))) {
    findings.forEach(function (one) {
      t.check(one.ok, one.what, one.detail);
    });
  }
  const alone = spawn(unfilledMain);
  let said = null;
  try {
    const line = String(alone.stdout || '').split('\n').filter(function (one) {
      return one.indexOf('WD-UNFILLED ') === 0;
    })[0] || '';
    said = JSON.parse(line.slice('WD-UNFILLED '.length));
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    said = null;
  }
  t.check(!!said && said.filled === false && said.development === '' &&
          said.product === 'STS-OAUTH-1062',
          'D6. the slot unfilled refuses every token in product ' +
          '(STS-OAUTH-1062) and none in development',
          JSON.stringify(said) + ' ' + String(alone.stderr || '').slice(-400) +
          String(alone.stdout || '').slice(-400));
  log.debug("Leaving run().");
}

module.exports = {
  name: 'withdrawn_doors',
  describe: 'the doors that verify a token themselves refuse one whose ' +
            'client\'s tokens ended',
  run: run
};
