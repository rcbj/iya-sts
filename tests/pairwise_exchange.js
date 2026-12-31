// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';
//
// File: tests/pairwise_exchange.js
//
// A TOKEN THAT NAMES A PERSON BY A SUBJECT ONLY ITS CLIENT IS TOLD IS
// EXCHANGED FOR THAT PERSON. A client registered for pairwise or ephemeral
// subjects (OIDC Core section 8) is given an ID Token whose `sub` the
// directory does not know. What an RFC 8693 exchange issues from it, and what
// that is renewed as and exchanged for again, is decided on the person's own
// account, roles and delegation settings, and goes on naming nobody.
//
// In a CHILD PROCESS serving the stack on a loopback port, for the reason
// token_exchange_declared_type.js gives. The ID Tokens are minted in
// development, which has the password grant, and every check runs in
// development and then in product, each refusal beside a control accepted.

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'pairwise_exchange',
  level: process.env.LOG_LEVEL || 'info' });

function child() {
  const ROOT = process.env.PWX_ROOT;
  const findings = [];
  const note = function (ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  };
  (async function () {
    require(ROOT + '/common/protocol_stack');
    const app = require(ROOT + '/common/app');
    const HttpStatus = require(ROOT + '/common/http_status');
    const config = require(ROOT + '/common/config');
    const applications = require(ROOT + '/common/applications');
    const audit = require(ROOT + '/common/audit');
    const stats = require(ROOT + '/common/admin_stats');
    const helpers = require(ROOT + '/common/helpers');
    const roles = require(ROOT + '/common/roles');
    const credentials = require(ROOT + '/common/credentials');
    const directory = require(ROOT + '/ldap/ldap_server');
    const actions = require(ROOT + '/admin-core/admin_actions');
    const consent = require(ROOT + '/common/consent');
    const server = require('http').createServer(app);
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const at = 'http://127.0.0.1:' + server.address().port;

    const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
    const T = 'urn:ietf:params:oauth:token-type:';
    const SECRET = 'pwx-confidential-secret-0123456789abcdef';
    const PEOPLE = ['pwx-alice', 'pwx-bob', 'pwx-carol', 'pwx-dan', 'pwx-erin',
                    'pwx-frank', 'pwx-grace', 'pwx-heidi', 'pwx-ivan',
                    'pwx-judy'];
    const GATED = 'https://hr.pwx.example/hr.read';
    const clientOf = function (id, fields) {
      return applications.createApplication({ identifier: id,
        protocols: ['oauth2', 'oidc'],
        fields: Object.assign({ oauthClientId: id, oauthClientSecret: SECRET,
          oauthTokenEndpointAuthMethod: 'client_secret_post',
          oauthRedirectUri: ['https://' + id + '.example/cb'],
          oauthAllowedScope: ['openid', 'offline_access'],
          oauthGlobalConsent: ['openid', 'offline_access'],
          oauthTokenExchangeRefreshToken: 'always',
          oauthGrantType: ['password', 'refresh_token', EXCHANGE] },
        fields) });
    };
    const made = [
      clientOf('pwx-pairwise', { oauthSubjectType: 'pairwise' }),
      clientOf('pwx-ephemeral', { oauthSubjectType: 'ephemeral' }),
      clientOf('pwx-public', {}),
      clientOf('pwx-gated', { oauthSubjectType: 'pairwise',
                              appRequiredRole: ['pwx-members'] }),
      clientOf('pwx-quantum', { oauthSubjectType: 'pairwise',
                                oauthIdTokenSignedResponseAlg: 'ML-DSA-44' }),
      applications.createApplication({ identifier: 'pwx-api',
        protocols: ['oauth2'],
        fields: { oauthPermissionBaseUri: 'https://hr.pwx.example/',
                  oauthPermission: ['hr.read|Read'],
                  oauthRoleGatedPermission: ['hr.read'] } })];
    ['pwx-pairwise', 'pwx-public'].forEach(function (one) {
      made.push(applications.updateApplication(one, { mode: 'add',
        attribute: 'oauthDelegatedPermission', value: GATED }));
    });
    PEOPLE.forEach(function (one) {
      directory.createUser(one, { invent: false });
    });
    made.push(roles.write('pwx-members', { users: PEOPLE, groups: [] }));
    note(made.every(function (one) { return one && one.ok; }),
         'precondition: the clients and the role', JSON.stringify(made)
           .slice(0, 400));

    const post = async function (client, form) {
      const res = await fetch(at + '/oauth2/token', { method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams(Object.assign({ client_id: client,
          client_secret: SECRET }, form)).toString() });
      const text = await res.text();
      let json = {};
      try {
        json = JSON.parse(text);
      } catch (e) {
        json = { parseError: e.message };
      }
      return { status: res.status, json: json, text: text };
    };
    const exchange = function (client, token, type) {
      return post(client, { grant_type: EXCHANGE, subject_token: token,
                            subject_token_type: T + (type || 'id_token'),
                            audience: client });
    };
    const exchangeFor = function (client, token, scope) {
      return post(client, { grant_type: EXCHANGE, subject_token: token,
                            subject_token_type: T + 'id_token',
                            audience: client, scope: scope });
    };
    const refresh = function (client, token) {
      return post(client, { grant_type: 'refresh_token',
                            refresh_token: token });
    };
    const claimsOf = function (jwt) {
      return JSON.parse(Buffer.from(String(jwt || '.e30').split('.')[1],
                                    'base64url').toString('utf8'));
    };
    const subjects = {};
    PEOPLE.forEach(function (one) {
      subjects[one] = String(helpers.subjectForName(one) || '');
    });
    // Nothing the client is handed says who this is.
    const unnamed = function (who, answer) {
      const told = answer.text + JSON.stringify(
        [answer.json.access_token, answer.json.id_token].map(claimsOf));
      return !!subjects[who] && told.indexOf(who) < 0 &&
             told.indexOf(subjects[who]) < 0;
    };
    const marked = function (code) {
      return audit.list().filter(function (row) {
        return row.errorCode === code;
      }).length;
    };
    const idTokenOf = async function (client, who) {
      const r = await post(client, { grant_type: 'password', username: who,
        password: 'anything', scope: 'openid' });
      return String(r.json.id_token || '');
    };
    const issued = function (r) {
      return r.status === HttpStatus.OK && !!r.json.access_token;
    };
    const refused = async function (what, who, code, error, attempt) {
      const before = marked(code);
      const r = await attempt();
      note(r.status === HttpStatus.BAD_REQUEST && r.json.error === error &&
           !r.json.access_token && marked(code) > before, what + ': refused ' +
           error + ', ' + code, r.status + ' ' + r.text.slice(0, 300) + ' ' +
           (marked(code) - before));
      note(unnamed(who, r), what + ': and the refusal names nobody',
           r.text.slice(0, 300));
    };

    // Every token first, in development.
    const tokens = { development: {}, product: {} };
    for (const m of Object.keys(tokens)) {
      for (const client of ['pwx-pairwise', 'pwx-ephemeral', 'pwx-public',
                            'pwx-gated', 'pwx-quantum']) {
        for (const who of PEOPLE) {
          tokens[m][client + ' ' + who] = await idTokenOf(client, who);
        }
      }
    }
    const first = claimsOf(tokens.development['pwx-pairwise pwx-alice']);
    note(!!first.sub && first.sub !== subjects['pwx-alice'] &&
         claimsOf(tokens.development['pwx-public pwx-alice']).sub ===
           subjects['pwx-alice'],
         'precondition: the pairwise client is told a subject of its own, ' +
         'and the public one the person\'s', JSON.stringify(first));

    const checks = async function (m) {
      const product = m === 'product';
      const P = m + ': ';
      const of = function (client, who) {
        return tokens[m][client + ' ' + who];
      };
      for (const client of ['pwx-pairwise', 'pwx-ephemeral']) {
        const own = of(client, 'pwx-alice');
        const got = await exchange(client, own);
        const access = claimsOf(got.json.access_token);
        note(issued(got) && access.sub === claimsOf(own).sub &&
             !('username' in access) && unnamed('pwx-alice', got),
             P + client + ' 1. exchanged for a token about the same subject, ' +
             'naming nobody', got.text.slice(0, 300) + JSON.stringify(access));
        const renewed = await refresh(client, got.json.refresh_token);
        note(issued(renewed) && unnamed('pwx-alice', renewed) &&
             claimsOf(renewed.json.access_token).sub === claimsOf(own).sub,
             P + client + ' 2. and so is its renewal',
             renewed.text.slice(0, 300));
        const again = await exchange(client, got.json.access_token,
                                     'access_token');
        note(issued(again) && unnamed('pwx-alice', again),
             P + client + ' 3. and what it is exchanged for again',
             again.text.slice(0, 300));

        // A person's own delegation setting.
        credentials.setNotDelegated('pwx-dan', true);
        if (product) {
          await refused(P + client + ' 4. a person never delegated',
            'pwx-dan', 'STS-OAUTH-0618', 'invalid_request', function () {
              return post(client, { grant_type: EXCHANGE,
                subject_token: of(client, 'pwx-dan'),
                subject_token_type: T + 'id_token',
                audience: 'pwx-public' });
            });
        }

        // The account disabled: nothing already held goes on.
        credentials.setAccountDisabled('pwx-alice', true);
        await refused(P + client + ' 5. the ID Token of a disabled person',
          'pwx-alice', 'STS-OAUTH-0551', 'invalid_grant', function () {
            return exchange(client, own);
          });
        await refused(P + client + ' 6. what was exchanged from it, renewed',
          'pwx-alice', 'STS-OAUTH-0551', 'invalid_grant', function () {
            return refresh(client, renewed.json.refresh_token ||
                                   got.json.refresh_token);
          });
        await refused(P + client + ' 7. and exchanged again',
          'pwx-alice', 'STS-OAUTH-0551', 'invalid_grant', function () {
            return exchange(client, again.json.access_token, 'access_token');
          });
        credentials.setAccountDisabled('pwx-alice', false);
        note(issued(await exchange(client, own)),
             P + client + ' 8. enabled again, exchanged again');

        // A token the register says nothing about, from before it did.
        const old = of(client, 'pwx-erin');
        const row = stats.tokenRecordOf(claimsOf(old).jti);
        note(!!row && row.person === subjects['pwx-erin'],
             P + client + ' 9. the register says whom the ID Token is about',
             JSON.stringify(row && row.person));
        if (row) {
          delete row.person;
        }
        if (client === 'pwx-pairwise' && product) {
          await refused(P + client + ' 10. one that names nobody known',
            'pwx-erin', 'STS-OAUTH-1131', 'invalid_request', function () {
              return exchange(client, old);
            });
        } else {
          note(issued(await exchange(client, old)), P + client +
               ' 10. one the register says nothing about is still exchanged');
        }

        // An administrator ending everything of one person's.
        const ended = await actions.tokenAction({ action: 'revoke-user',
                                                  user: 'pwx-frank' });
        await refused(P + client + ' 11. a person\'s tokens all revoked',
          'pwx-frank', 'STS-OAUTH-0557', 'invalid_request', function () {
            return exchange(client, of(client, 'pwx-frank'));
          });
        note(ended && ended.ok, P + client + ' 11b. the act answered',
             JSON.stringify(ended));
      }

      // The roles decided on are the person's.
      note(issued(await exchange('pwx-gated', of('pwx-gated', 'pwx-bob'))),
           P + '12. a client that requires a role the person holds is ' +
           'issued the token');
      roles.write('pwx-members', { users: PEOPLE.filter(function (one) {
        return one !== 'pwx-bob';
      }), groups: [] });
      const without = await exchange('pwx-gated', of('pwx-gated', 'pwx-bob'));
      note(!issued(without) && unnamed('pwx-bob', without),
           P + '13. and is refused, naming nobody, where they do not hold it',
           without.status + ' ' + without.text.slice(0, 300));
      roles.write('pwx-members', { users: PEOPLE, groups: [] });

      // A permission only a role gives.
      for (const client of ['pwx-public', 'pwx-pairwise']) {
        const held = await exchangeFor(client, of(client, 'pwx-bob'), GATED);
        note(!issued(held) && held.json.error === 'invalid_scope' &&
             (client === 'pwx-public' || (unnamed('pwx-bob', held) &&
              held.text.indexOf('pwx-members') < 0)),
             P + '14a. ' + client + ': a permission the person holds no ' +
             'role for is refused' + (client === 'pwx-public' ? ''
          : ', naming neither them nor their roles'),
             held.status + ' ' + held.text.slice(0, 300));
      }

      // An ID Token with a post-quantum signature.
      const quantum = of('pwx-quantum', 'pwx-bob');
      note(issued(await exchange('pwx-quantum', quantum)),
           P + '14b. an ML-DSA ID Token is exchanged');
      credentials.setAccountDisabled('pwx-bob', true);
      await refused(P + '14c. and refused once the person is disabled',
        'pwx-bob', 'STS-OAUTH-0551', 'invalid_grant', function () {
          return exchange('pwx-quantum', quantum);
        });
      credentials.setAccountDisabled('pwx-bob', false);

      for (const client of ['pwx-public', 'pwx-pairwise']) {
        // The one party the person named may act for them, and nobody else.
        credentials.setMayAct('pwx-grace', 'uid=pwx-dan,' +
                                           directory.usersDn());
        const before = await exchange(client, of(client, 'pwx-grace'));
        const after = await exchange(client, before.json.access_token,
                                     'access_token');
        note(issued(before) && !issued(after) && (client === 'pwx-public' ||
             (unnamed('pwx-grace', after) && unnamed('pwx-dan', after) &&
              unnamed('pwx-dan', before))),
             P + '14d. ' + client + ': an access token of a person who ' +
             'named another party is not exchanged',
             after.status + ' ' + after.text.slice(0, 300));
        credentials.setMayAct('pwx-grace', '');

        // Consent withdrawn after the exchange.
        const who = product ? 'pwx-heidi' : 'pwx-ivan';
        consent.record(who, client, ['openid', 'offline_access']);
        const granted = await exchangeFor(client, of(client, who),
                                          'openid offline_access');
        const kept = await refresh(client, granted.json.refresh_token);
        note(issued(kept) && claimsOf(kept.json.id_token).sub ===
               claimsOf(granted.json.access_token).sub,
             P + '14e. ' + client + ': the renewed ID Token has the ' +
             'subject the client was told', JSON.stringify([
          claimsOf(granted.json.access_token).sub,
          claimsOf(kept.json.id_token).sub]) + kept.text.slice(0, 200));
        // The grant's instant is a whole second.
        await new Promise(function (r) { setTimeout(r, 1100); });
        const withdrawn = consent.revokeApplication(who, client);
        const later = await refresh(client, kept.json.refresh_token);
        note(later.json.error === 'invalid_grant' && !issued(later) &&
             (client === 'pwx-public' || unnamed(who, later)),
             P + '14f. ' + client + ': and none follows a withdrawn consent',
             later.status + ' ' + later.text.slice(0, 300) +
             JSON.stringify(withdrawn));
        note(stats.isRevoked(claimsOf(kept.json.access_token).jti),
             P + '14g. ' + client + ': which revoked what was issued');
      }

      // The register not read: nothing is decided.
      const read = stats.restsOnOrThrow;
      stats.restsOnOrThrow = function () {
        throw new Error('the store did not answer');
      };
      const unread = await exchange('pwx-pairwise',
                                    of('pwx-pairwise', 'pwx-judy'));
      stats.restsOnOrThrow = read;
      note(unread.status === HttpStatus.SERVICE_UNAVAILABLE &&
           !issued(unread),
           P + '14h. an unread register is answered as unavailable',
           unread.status + ' ' + unread.text.slice(0, 200));

      // A person deleted between the exchange and its renewal.
      if (!product) {
        const chain = await exchange('pwx-pairwise',
                                     of('pwx-pairwise', 'pwx-judy'));
        directory.deletePerson('uid=pwx-judy,' + directory.usersDn());
        const gone = await refresh('pwx-pairwise', chain.json.refresh_token);
        note(issued(chain) && !issued(gone) && unnamed('pwx-judy', gone),
             P + '14i. a deleted person\'s grant is not renewed',
             gone.status + ' ' + gone.text.slice(0, 300));
      }

      // The person's page in the console, which lists these tokens, is still
      // one its model describes.
      if (!product) {
        config.setOverride('adminApi.authRequired', false);
        const page = await fetch(at + '/admin-api/users?user=pwx-bob');
        const drawn = await page.text();
        config.clearOverride('adminApi.authRequired');
        note(page.status === HttpStatus.OK &&
             drawn.indexOf('pwx-pairwise') > 0,
             P + '14j. their page lists the pairwise client\'s tokens',
             page.status + ' ' + drawn.slice(0, 300));
      }

      // The control the pairwise client is held to.
      credentials.setAccountDisabled('pwx-alice', true);
      const open = await exchange('pwx-public', of('pwx-public', 'pwx-alice'));
      note(open.json.error === 'invalid_grant' && !issued(open),
           P + '14. a public subject\'s ID Token is refused the same way',
           open.text.slice(0, 300));
      credentials.setAccountDisabled('pwx-alice', false);
    };
    await checks('development');
    config.setOverride('global.mode', 'product');
    await checks('product');
    // Last, for nothing brings her back.
    directory.deletePerson('uid=pwx-carol,' + directory.usersDn());
    for (const client of ['pwx-pairwise', 'pwx-ephemeral', 'pwx-public']) {
      const gone = await exchange(client,
                                  tokens.product[client + ' pwx-carol']);
      note(!issued(gone) && unnamed('pwx-carol', gone),
           'product: 15. ' + client + ': a deleted person\'s ID Token is ' +
           'refused', gone.status + ' ' + gone.text.slice(0, 300));
    }
    // The client's own tokens ended: its entry deleted and made again.
    applications.deleteApplication('pwx-pairwise');
    await new Promise(function (r) { setTimeout(r, 1100); });
    clientOf('pwx-pairwise', { oauthSubjectType: 'pairwise' });
    await refused('product: 16. an ended client\'s ID Token of a person who ' +
      'is still here', 'pwx-dan', 'STS-OAUTH-1060', 'invalid_request',
    function () {
      return exchange('pwx-pairwise', tokens.product['pwx-pairwise pwx-dan']);
    });
    await refused('product: 17. and of one who was deleted', 'pwx-carol',
      'STS-OAUTH-1131', 'invalid_request', function () {
        return exchange('pwx-pairwise',
                        tokens.product['pwx-pairwise pwx-carol']);
      });
    config.clearOverride('global.mode');
    server.close();
  })().catch(function (e) {
    note(false, 'the child ran to the end', e && e.stack);
  }).then(function () {
    require('fs').writeFileSync(process.env.PWX_OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

function run(t) {
  log.debug("Entering run().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-pwx-'));
  const out = path.join(dir, 'findings.json');
  const env = Object.assign({}, process.env, { PWX_OUT: out,
    PWX_ROOT: path.join(__dirname, '..'), STS_HTTPS: 'false' });
  delete env.CONFIG_FILE;
  const result = childProcess.spawnSync(process.execPath,
    ['-e', '(' + child.toString() + ')()'], { cwd: env.PWX_ROOT, env: env,
      encoding: 'utf8', timeout: 180000, maxBuffer: 256 * 1024 * 1024 });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    // The child died before writing a report; said below with its status.
    log.debug("Caught in run(): " + ((e && e.message) || e));
  }
  fs.rmSync(dir, { recursive: true, force: true });
  if (t.check(Array.isArray(findings), 'the child reported its findings',
              'status=' + result.status + ' ' +
              String(result.stderr || '').slice(-2000))) {
    findings.forEach(function (one) {
      t.check(one.ok, one.what, one.detail);
    });
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'pairwise_exchange',
  describe: 'a token with a pairwise or ephemeral subject is exchanged, ' +
            'renewed and refused for the person it is about, and names nobody',
  run: run
};
